// pfSense: client for one firewall and the dialogs shared by its page and the instances

import { formDialog, alertBox, toastError } from '../ui.js';
import { cloud, cloudRequest } from '../api.js';
import { isCidr4, isIp4, isIp6, ipv4Net } from '../util.js';

export const AREAS = { interfaces: 'Schnittstellen', firewall: 'Firewall', dhcp: 'DHCP', dns: 'DNS' };
export const FAMILIES = { inet: 'IPv4', inet6: 'IPv6', inet46: 'IPv4+IPv6' };
const PROTOCOLS = ['tcp', 'udp', 'tcp/udp', 'icmp', 'esp', 'ah', 'gre', 'igmp', 'ospf', 'pim', 'carp', 'pfsync', 'ipv6'].map((p) => [p, p.toUpperCase()]);
const ICMP_TYPES = [
  ['any', 'Alle'], ['echoreq', 'Echo-Anfrage (Ping)'], ['echorep', 'Echo-Antwort'], ['unreach', 'Ziel nicht erreichbar'], ['timex', 'Zeit überschritten'], ['trace', 'Traceroute'],
  ['paramprob', 'Ungültiger Header'], ['redir', 'Umleitung'], ['routeradv', 'Router-Ankündigung'], ['routersol', 'Router-Anfrage'], ['timereq', 'Zeitstempel-Anfrage'], ['timerep', 'Zeitstempel-Antwort'],
];
const PORTS = [['22', 'SSH'], ['25', 'SMTP'], ['53', 'DNS'], ['80', 'HTTP'], ['443', 'HTTPS'], ['3389', 'RDP']];
export const hasPorts = (v) => /tcp|udp/.test(v.protocol || '');
const MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;
const NAME_RE = /^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$/i;
const DESCR = { name: 'descr', label: 'Beschreibung', optional: true };

/** Names, separated by commas or spaces. */
const words = (text) => String(text || '').split(/[\s,;]+/).filter(Boolean);
const allIps = (isIp, max) => (v) => (words(v).length > max ? `Höchstens ${max} Adressen` : words(v).every(isIp) ? null : 'Nur IP-Adressen, durch Komma getrennt');

/** Client for a registered firewall. Lists are kept until something is changed. */
export function firewall(entry) {
  const base = `/cloud/pfsense/${entry.id}`;
  const cache = new Map();
  const ref = ({ id, parent_id, rev }) => ({ id, parent_id, rev });
  const changed = (result) => { cache.clear(); return result; };
  const pf = {
    ...entry,
    get(kind) {
      if (!cache.has(kind)) {
        const request = cloud.get(`${base}/${kind}`);
        cache.set(kind, request);
        request.catch(() => cache.delete(kind));
      }
      return cache.get(kind);
    },
    reload(kind) { cache.delete(kind); return pf.get(kind); },
    /** List that only helps to choose: empty if the API key must not read it. */
    choices: (kind) => pf.get(kind).catch(() => []),
    overview: () => cloud.get(`${base}/overview`),
    pending: () => cloud.get(`${base}/pending`),
    save: (kind, row, values, extra) => (row ? cloud.put(`${base}/${kind}`, { ...ref(row), values }) : cloud.post(`${base}/${kind}`, { ...extra, values })).finally(changed),
    move: (kind, row, move) => cloud.put(`${base}/${kind}`, { ...ref(row), move }).finally(changed),
    remove: (kind, row) => cloudRequest('DELETE', `${base}/${kind}`, ref(row)).finally(changed),
    service: (row, action) => cloud.post(`${base}/services`, { ...ref(row), action }),
    apply: (groups) => cloud.post(`${base}/apply`, { groups }),
  };
  return pf;
}

/* ------------------------------------------------------------------------
   Addresses and ports of rules
   ------------------------------------------------------------------------ */
const CUSTOM = '=';

/** Fields for the source or destination of a rule: well-known choices or any address, optionally inverted, with its `port`. */
function addressFields(name, label, value, { ifs, aliases }, port) {
  const plain = (value || 'any').replace(/^!/, '');
  const options = [
    ['any', 'Beliebig'], [CUSTOM, 'Adresse oder Netz …'], ['(self)', 'Diese Firewall (alle Adressen)'],
    ...ifs.flatMap((i) => [[i.ref, `${i.descr} – Netz`], [`${i.ref}:ip`, `${i.descr} – Adresse der Firewall`]]),
    ...aliases.filter((a) => a.type !== 'port').map((a) => [a.name, `Alias ${a.name}`]),
  ];
  const known = options.some(([v]) => v === plain);
  return [
    { name, label, type: 'select', options, value: known ? plain : CUSTOM, half: true },
    {
      name: `${name}_text`, label: 'Adresse oder Netz', value: known ? '' : plain, required: true, half: true, placeholder: '10.0.0.5 oder 10.0.0.0/24', showIf: (v) => v[name] === CUSTOM,
      validate: (v) => (v === plain || isIp4(v) || isCidr4(v) || isIp6(v.split('/')[0]) ? null : 'IP-Adresse oder Netz (CIDR) eingeben'),
    },
    port, { name: `${name}_not`, type: 'checkbox', label: 'Umkehren: alles außer dieser Adresse', value: !!value?.startsWith('!'), showIf: (v) => v[name] !== 'any' },
  ];
}
const addressValue = (v, name) => (v[`${name}_not`] ? '!' : '') + (v[name] === CUSTOM ? v[`${name}_text`] : v[name]);

function portField(name, label, value, aliases, opts) {
  const names = aliases.filter((a) => a.type === 'port').map((a) => a.name);
  return {
    name, label, value: (value || '').replace(':', '-'), half: true, showIf: hasPorts, placeholder: '443, 8000-8010 oder Alias',
    suggest: [...names.map((n) => [n, 'Alias']), ...PORTS],
    validate: (v) => {
      const range = v.split(/[-:]/);
      const valid = range.length <= 2 && range.every((p) => /^\d+$/.test(p) && p >= 1 && p <= 65535) && Number(range[0]) <= Number(range.at(-1));
      return valid || names.includes(v) || v === value ? null : 'Port, Bereich (8000-8010) oder Name eines Port-Alias';
    },
    ...opts,
  };
}
const portValue = (v) => (/^\d/.test(v || '') ? v.replace('-', ':') : v || null);

/* ------------------------------------------------------------------------
   Rules, port forwards, aliases
   ------------------------------------------------------------------------ */
const RULE = { type: 'pass', interface: [], ipprotocol: 'inet', protocol: 'tcp', source: 'any', destination: 'any', statetype: 'keep state', direction: 'any' };

/** Adds a rule (`row` null, `preset` fills the form) or changes one; true if it was saved. */
export async function ruleDialog(pf, row, preset) {
  const [ifs, aliases, groups, gateways, schedules] = await Promise.all([pf.get('interfaces'), ...['aliases', 'groups', 'gateways', 'schedules'].map(pf.choices)]);
  const rule = { ...RULE, ...(row || preset) };
  const { floating } = rule;
  const where = [...ifs.map((i) => [i.ref, i.descr]), ...groups.map((g) => [g.ifname, `Gruppe ${g.ifname}`]), ...(floating ? [['any', 'Alle Schnittstellen']] : []), ['openvpn', 'OpenVPN'], ['enc0', 'IPsec']];
  const ctx = { ifs, aliases };
  return formDialog({
    title: row ? 'Regel bearbeiten' : floating ? 'Übergreifende Regel hinzufügen' : 'Regel hinzufügen', icon: 'shield', size: 'lg', submitText: row ? 'Speichern' : 'Hinzufügen', done: 'Regel gespeichert',
    fields: [
      { name: 'type', label: 'Aktion', type: 'segmented', options: [['pass', 'Erlauben'], ['block', 'Verwerfen'], ['reject', 'Ablehnen']], value: rule.type },
      floating ? { name: 'interface', label: 'Schnittstellen', type: 'multiselect', options: where, value: rule.interface, required: true, height: '150px' }
        : { name: 'interface', label: 'Schnittstelle', type: 'select', options: where, value: rule.interface[0], half: true, help: 'Auf der die Pakete eintreffen' },
      { name: 'ipprotocol', label: 'IP-Version', type: 'select', options: Object.entries(FAMILIES), value: rule.ipprotocol, half: true },
      { name: 'protocol', label: 'Protokoll', type: 'select', empty: 'Alle', options: PROTOCOLS, value: rule.protocol || '', half: true },
      ...(floating ? [
        { name: 'direction', label: 'Richtung', type: 'select', options: [['any', 'Beide'], ['in', 'Eingehend'], ['out', 'Ausgehend']], value: rule.direction, half: true },
        { name: 'quick', type: 'checkbox', label: 'Sofort anwenden, ohne weitere Regeln zu prüfen (Quick)', value: rule.quick ?? true },
      ] : []),
      { name: 'icmptype', label: 'ICMP-Typen', type: 'multiselect', options: ICMP_TYPES, value: rule.icmptype || ['any'], required: true, height: '150px', showIf: (v) => v.protocol === 'icmp' },
      { type: 'section', label: 'Quelle' }, ...addressFields('source', 'Quelle', rule.source, ctx,
        portField('source_port', 'Quell-Port', rule.source_port, aliases, { optional: true, help: 'In der Regel leer lassen' })),
      { type: 'section', label: 'Ziel' }, ...addressFields('destination', 'Ziel', rule.destination, ctx,
        portField('destination_port', 'Ziel-Port', rule.destination_port, aliases, { optional: true })),
      { type: 'section', label: 'Weiteres' },
      { ...DESCR, value: rule.descr },
      { name: 'gateway', label: 'Gateway', type: 'select', empty: 'Standard (Routing-Tabelle)', options: gateways.map((g) => g.name), value: rule.gateway || '', half: true },
      { name: 'sched', label: 'Zeitplan', type: 'select', empty: 'Immer', options: schedules.map((s) => s.name), value: rule.sched || '', half: true },
      { name: 'enabled', type: 'checkbox', label: 'Regel aktiv', value: !rule.disabled },
      { name: 'log', type: 'checkbox', label: 'Treffer protokollieren', value: rule.log },
      row || floating ? null : { name: 'top', type: 'checkbox', label: 'Ganz oben einfügen (vor allen Regeln dieser Schnittstelle)', value: false },
    ],
    onSubmit: ({ enabled, top, ...v }) => pf.save('rules', row, {
      type: v.type, interface: [].concat(v.interface), ipprotocol: v.ipprotocol, protocol: v.protocol || null,
      source: addressValue(v, 'source'), destination: addressValue(v, 'destination'),
      ...(hasPorts(v) && { source_port: portValue(v.source_port), destination_port: portValue(v.destination_port) }),
      ...(v.protocol === 'icmp' && { icmptype: v.icmptype }),
      ...(floating && { direction: v.direction, quick: v.quick }), ...(!row && { floating: !!floating }),
      descr: v.descr, gateway: v.gateway || null, sched: v.sched || null, disabled: !enabled, log: v.log,
    }, { top }),
  });
}

const hostAliases = (aliases) => aliases.filter((a) => a.type === 'host').map((a) => [a.name, 'Alias']);

/** Port forward (destination NAT); `extra` are fields and a step after saving of the instance dialogs. */
export async function forwardDialog(pf, row, preset, extra) {
  const [ifs, aliases] = await Promise.all([pf.get('interfaces'), pf.choices('aliases')]);
  const wan = ifs.find((i) => i.id === 'wan') || ifs[0];
  const nat = { interface: wan?.ref, ipprotocol: 'inet', protocol: 'tcp', source: 'any', destination: `${wan?.ref}:ip`, associated_rule_id: 'new', ...(row || preset) };
  const linked = nat.associated_rule_id;
  return formDialog({
    title: row ? 'Portweiterleitung bearbeiten' : 'Portweiterleitung hinzufügen', icon: 'route', size: 'lg', submitText: row ? 'Speichern' : 'Hinzufügen', done: 'Portweiterleitung gespeichert',
    fields: [
      { name: 'interface', label: 'Schnittstelle', type: 'select', options: [...ifs.map((i) => [i.ref, i.descr]), ['openvpn', 'OpenVPN'], ['enc0', 'IPsec']], value: nat.interface, half: true, help: 'Auf der die Anfragen eintreffen, meist WAN' },
      { name: 'protocol', label: 'Protokoll', type: 'select', options: [...PROTOCOLS.slice(0, 9), ['any', 'Alle']], value: nat.protocol, half: true },
      { name: 'ipprotocol', label: 'IP-Version', type: 'select', options: Object.entries(FAMILIES).slice(0, 2), value: nat.ipprotocol, half: true },
      { type: 'section', label: 'Von außen' }, ...addressFields('destination', 'Öffentliche Adresse', nat.destination, { ifs, aliases },
        portField('destination_port', 'Öffentlicher Port', nat.destination_port, aliases, { required: true })),
      { type: 'section', label: 'Nach innen' },
      { name: 'target', label: 'Interne IP-Adresse', value: nat.target, required: true, half: true, placeholder: '10.0.0.50 oder Alias', suggest: hostAliases(aliases) },
      portField('local_port', 'Interner Port', nat.local_port, aliases, { required: true, placeholder: '443', help: 'Bei einem Bereich der erste Port' }),
      { type: 'section', label: 'Zugriff' }, ...addressFields('source', 'Erlaubte Quelle', nat.source, { ifs, aliases }),
      {
        name: 'associated_rule_id', label: 'Firewall-Regel', type: 'select', empty: 'Keine – Regel selbst anlegen', value: linked,
        options: [linked && !['new', 'pass'].includes(linked) ? [linked, 'Verknüpfte Regel'] : ['new', 'Passende Regel automatisch anlegen'], ['pass', 'Ohne Regel durchlassen']],
      },
      { name: 'natreflection', label: 'Zugriff aus dem internen Netz über die öffentliche Adresse', type: 'select', empty: 'Systemvorgabe', options: [['purenat', 'Ja, reines NAT'], ['enable', 'Ja, NAT und Proxy'], ['disable', 'Nein']], value: nat.natreflection || '' },
      { ...DESCR, value: nat.descr },
      { name: 'enabled', type: 'checkbox', label: 'Weiterleitung aktiv', value: !nat.disabled },
      ...(extra?.fields || []),
    ],
    onSubmit: async (v) => {
      await pf.save('forwards', row, {
        interface: v.interface, protocol: v.protocol, ipprotocol: v.ipprotocol, source: addressValue(v, 'source'), destination: addressValue(v, 'destination'),
        ...(hasPorts(v) && { destination_port: portValue(v.destination_port), local_port: portValue(v.local_port) }),
        target: v.target, associated_rule_id: v.associated_rule_id, natreflection: v.natreflection || null, descr: v.descr, disabled: !v.enabled,
      });
      await extra?.saved(v);
    },
  });
}

export const ALIAS_TYPES = { host: 'Hosts', network: 'Netze', port: 'Ports' };

export const aliasDialog = (pf, row) => formDialog({
  title: row ? `Alias ${row.name}` : 'Alias hinzufügen', icon: 'tag', submitText: row ? 'Speichern' : 'Hinzufügen', done: 'Alias gespeichert',
  fields: [
    { name: 'name', label: 'Name', value: row?.name, required: true, disabled: !!row, half: true, pattern: /^(?=.*[A-Za-z])\w{1,31}$/, patternMsg: 'Buchstaben, Ziffern und _ (höchstens 31 Zeichen)' },
    { name: 'type', label: 'Art', type: 'select', options: Object.entries(ALIAS_TYPES), value: row?.type, disabled: !!row, half: true },
    {
      name: 'entries', label: 'Einträge', type: 'textarea', rows: 7, mono: true, help: 'Ein Eintrag je Zeile, dahinter mit Leerzeichen eine Beschreibung. Hosts: IP-Adresse oder Name, Netze: CIDR, Ports: 443 oder 8000-8010.',
      placeholder: '10.0.0.50 Webserver', value: row?.address.map((a, i) => `${a} ${row.detail?.[i] || ''}`.trim()).join('\n'),
    },
    { ...DESCR, value: row?.descr },
  ],
  onSubmit: (v) => {
    const list = v.entries.split('\n').map((l) => l.trim()).filter(Boolean).map((l) => /^(\S+)\s*(.*)$/.exec(l));
    return pf.save('aliases', row, {
      ...(!row && { name: v.name, type: v.type }), descr: v.descr,
      address: list.map(([, a]) => (v.type === 'port' && /^\d/.test(a) ? portValue(a) : a)), detail: list.map(([, , text]) => text),
    });
  },
});

/* ------------------------------------------------------------------------
   DHCP and DNS
   ------------------------------------------------------------------------ */
export const netOf = (iface) => ipv4Net(`${iface?.ipaddr}/${iface?.subnet}`);
const LEASE = { type: 'number', min: 60, suffix: 's', optional: true, half: true };

/** DHCP server of an interface; without `row` a new one for the interface `iface`. */
export async function dhcpDialog(pf, row, iface) {
  const ip = { half: true, optional: true, validate: (v) => (isIp4(v) ? null : 'IPv4-Adresse eingeben') };
  const active = { required: true, optional: false, showIf: (v) => v.enable };
  return formDialog({
    title: `DHCP-Server ${iface.descr}`, icon: 'network', done: 'DHCP-Server gespeichert', intro: `Netz ${netOf(iface) || 'unbekannt'}, Adresse der Firewall ${iface.ipaddr || '–'}`,
    values: row ? { ...row, dnsserver: row.dnsserver?.join(', '), ntpserver: row.ntpserver?.join(', '), denyunknown: row.denyunknown || '' } : {},
    fields: [
      { name: 'enable', type: 'checkbox', label: 'Adressen in diesem Netz vergeben', value: true },
      { name: 'range_from', label: 'Von', ...ip, ...active }, { name: 'range_to', label: 'Bis', ...ip, ...active },
      { name: 'gateway', label: 'Gateway', ...ip, placeholder: iface.ipaddr, validate: (v) => (v === 'none' || isIp4(v) ? null : 'IPv4-Adresse eingeben') },
      { name: 'domain', label: 'Domain', optional: true, half: true },
      { name: 'dnsserver', label: 'DNS-Server', optional: true, half: true, placeholder: 'pfSense', validate: allIps(isIp4, 4) },
      { name: 'ntpserver', label: 'Zeitserver', optional: true, half: true },
      { name: 'defaultleasetime', label: 'Standard-Laufzeit', ...LEASE, placeholder: '7200' }, { name: 'maxleasetime', label: 'Maximale Laufzeit', ...LEASE, placeholder: '86400' },
      { name: 'denyunknown', label: 'Unbekannte Geräte', type: 'select', empty: 'Erhalten eine Adresse', options: [['enabled', 'Nur Geräte mit Reservierung auf irgendeiner Schnittstelle'], ['class', 'Nur Geräte mit Reservierung auf dieser Schnittstelle']] },
    ],
    onSubmit: (v) => pf.save('dhcp', row, {
      ...v, ...(!row && { interface: iface.ref }), dnsserver: words(v.dnsserver), ntpserver: words(v.ntpserver),
      defaultleasetime: v.defaultleasetime ?? null, maxleasetime: v.maxleasetime ?? null, denyunknown: v.denyunknown || null,
    }),
  });
}

/** Fixed address for a network card. */
export async function mappingDialog(pf, row, preset, extra) {
  const [servers, ifs] = await Promise.all([pf.get('dhcp'), pf.get('interfaces')]);
  if (!servers.length) throw new Error('Auf dieser pfSense ist kein DHCP-Server eingerichtet.');
  const map = { ...(row || preset) };
  const ifOf = (id) => ifs.find((i) => i.id === id);
  // the network the current address of the instance belongs to
  const server = map.parent_id ?? servers.find((s) => map.ipaddr && netOf(ifOf(s.id)) && netOf(ifOf(s.id)) === ipv4Net(`${map.ipaddr}/${ifOf(s.id).subnet}`))?.id;
  const range = (id) => servers.find((s) => s.id === id);
  return formDialog({
    title: row ? 'DHCP-Reservierung bearbeiten' : 'DHCP-Reservierung hinzufügen', icon: 'network', submitText: row ? 'Speichern' : 'Hinzufügen', done: 'DHCP-Reservierung gespeichert',
    fields: [
      { name: 'parent_id', label: 'Netz', type: 'select', options: servers.map((s) => [s.id, `${ifOf(s.id)?.descr || s.id} · ${netOf(ifOf(s.id)) || ''}`]), value: server, disabled: !!row },
      { type: 'info', content: ({ parent_id: id }) => { const s = range(id); return s?.range_from ? `Die Adresse muss im Netz, aber außerhalb des Bereichs ${s.range_from} – ${s.range_to} liegen.` : 'Die Adresse muss im gewählten Netz liegen.'; } },
      { name: 'mac', label: 'MAC-Adresse', value: map.mac, required: true, half: true, pattern: MAC_RE, patternMsg: 'z. B. bc:24:11:00:00:01' },
      { name: 'ipaddr', label: 'IPv4-Adresse', value: map.ipaddr, optional: true, half: true, validate: (v) => (isIp4(v) ? null : 'IPv4-Adresse eingeben') },
      { name: 'hostname', label: 'Hostname', value: map.hostname, optional: true, half: true, pattern: NAME_RE },
      { ...DESCR, value: map.descr, half: true },
      ...(extra?.fields || []),
    ],
    onSubmit: async (v) => {
      await pf.save('mappings', row, { mac: v.mac.toLowerCase(), ipaddr: v.ipaddr || null, hostname: v.hostname || null, descr: v.descr }, { parent_id: v.parent_id });
      await extra?.saved(v);
    },
  });
}

/** Name in the DNS resolver. */
export const hostDialog = (pf, row, preset, extra) => {
  const host = { ...(row || preset) };
  return formDialog({
    title: row ? 'DNS-Eintrag bearbeiten' : 'DNS-Eintrag hinzufügen', icon: 'globe', submitText: row ? 'Speichern' : 'Hinzufügen', done: 'DNS-Eintrag gespeichert',
    fields: [
      { name: 'host', label: 'Hostname', value: host.host, optional: true, half: true, pattern: NAME_RE, help: 'Leer: die Domain selbst' },
      { name: 'domain', label: 'Domain', value: host.domain, required: true, half: true, pattern: NAME_RE, placeholder: 'intern.example.com' },
      { name: 'ip', label: 'IP-Adressen', value: host.ip?.join(', '), required: true, validate: allIps((ip) => isIp4(ip) || isIp6(ip), 32) },
      { ...DESCR, value: host.descr },
      ...(extra?.fields || []),
    ],
    onSubmit: async (v) => {
      await pf.save('hosts', row, { host: v.host, domain: v.domain, ip: words(v.ip), descr: v.descr });
      await extra?.saved(v);
    },
  });
};

/* ------------------------------------------------------------------------
   Interfaces and VLANs
   ------------------------------------------------------------------------ */
export async function interfaceDialog(pf, row) {
  const [ports, gateways] = await Promise.all([pf.get('ports'), pf.choices('gateways')]);
  const free = ports.filter((p) => !p.in_use_by || p.if === row?.if);
  const isStatic = (v) => v.typev4 === 'static';
  return formDialog({
    title: row ? `Schnittstelle ${row.descr}` : 'Schnittstelle hinzufügen', icon: 'network', submitText: row ? 'Speichern' : 'Hinzufügen', done: 'Schnittstelle gespeichert',
    intro: row && alertBox('warning', 'Läuft die Verbindung der Appliance über diese Schnittstelle, kann eine falsche Einstellung den Zugriff auf die pfSense unterbrechen.'),
    fields: [
      { name: 'descr', label: 'Name', value: row?.descr, required: true, half: true, validate: (v) => (v === row?.descr || /^\w{1,128}$/.test(v) ? null : 'Buchstaben, Ziffern und _') },
      { name: 'if', label: 'Anschluss', type: 'select', options: free.map((p) => [p.if, p.mac ? `${p.if} · ${p.mac}` : p.if]), value: row?.if, required: true, half: true },
      { name: 'enable', type: 'checkbox', label: 'Schnittstelle aktiv', value: row ? row.enable : true },
      { name: 'typev4', label: 'IPv4', type: 'segmented', options: [['static', 'Statisch'], ['dhcp', 'DHCP'], ['none', 'Keine']], value: row?.typev4 },
      { name: 'cidr', label: 'IPv4-Adresse mit Netzmaske', value: row?.typev4 === 'static' ? `${row.ipaddr}/${row.subnet}` : '', required: true, half: true, placeholder: '10.20.0.1/24', showIf: isStatic, validate: (v) => (isCidr4(v) ? null : 'z. B. 10.20.0.1/24') },
      { name: 'gateway', label: 'Übergeordnetes Gateway', type: 'select', empty: 'Keines (lokales Netz)', options: gateways.filter((g) => g.ipprotocol === 'inet').map((g) => g.name), value: row?.gateway || '', half: true, showIf: isStatic, help: 'Nur für Internetanschlüsse' },
      { name: 'mtu', label: 'MTU', type: 'number', min: 1280, max: 8192, value: row?.mtu, optional: true, half: true },
      { name: 'blockpriv', type: 'checkbox', label: 'Private Netze (RFC 1918) an diesem Anschluss sperren', value: row?.blockpriv, help: 'Nur für Internetanschlüsse' },
      { name: 'blockbogons', type: 'checkbox', label: 'Nicht vergebene Netze (Bogons) sperren', value: row?.blockbogons },
    ],
    onSubmit: ({ cidr, gateway, ...v }) => {
      const [ipaddr, bits] = (cidr || '').split('/');
      return pf.save('interfaces', row, { ...v, mtu: v.mtu ?? null, ...(isStatic(v) ? { ipaddr, subnet: Number(bits), gateway: gateway || null } : v.typev4 === 'dhcp' && { ipaddr: 'dhcp' }) });
    },
  });
}

export async function vlanDialog(pf, row) {
  const ports = await pf.get('ports');
  return formDialog({
    title: row ? `VLAN ${row.if}.${row.tag}` : 'VLAN hinzufügen', icon: 'tag', submitText: row ? 'Speichern' : 'Hinzufügen', done: 'VLAN gespeichert',
    fields: [
      { name: 'if', label: 'Übergeordneter Anschluss', type: 'select', options: ports.map((p) => p.if).filter((p) => !/\.\d+$/.test(p)), value: row?.if, required: true, disabled: !!row, half: true },
      { name: 'tag', label: 'VLAN-Tag', type: 'number', min: 1, max: 4094, value: row?.tag, required: true, half: true },
      { ...DESCR, value: row?.descr },
    ],
    onSubmit: (v) => pf.save('vlans', row, { ...(!row && { if: v.if }), tag: v.tag, descr: v.descr }),
  });
}

/* ------------------------------------------------------------------------
   Actions for a network card of an instance
   ------------------------------------------------------------------------ */
let registered = null;

/** Registered firewalls, [] if there are none or the user must not see them. */
export const loadFirewalls = (fresh) => {
  if (fresh || !registered) {
    registered = cloud.get('/cloud/pfsense', null, { noAuthHandler: true }).catch(() => { registered = null; return []; });
  }
  return registered;
};

/** Menu entries that create an object for the instance; `guest()` resolves to { name, mac, ip }. */
export function guestActions(firewalls, guest) {
  const open = (area, dialog) => async () => {
    let entry = firewalls[0];
    if (firewalls.length > 1) {
      const choice = await formDialog({ title: 'pfSense auswählen', icon: 'shield', submitText: 'Weiter', fields: [{ name: 'id', label: 'pfSense', type: 'select', options: firewalls.map((f) => [f.id, f.name]) }] });
      if (!choice) return;
      entry = firewalls.find((f) => f.id === choice.id);
    }
    const pf = firewall(entry);
    await dialog(pf, await guest(), {
      fields: [{ name: 'activate', type: 'checkbox', label: `Sofort auf „${entry.name}“ anwenden`, value: true, help: `Aktiviert auch andere gespeicherte Änderungen im Bereich ${AREAS[area]}.` }],
      saved: async ({ activate }) => {
        if (!activate) return;
        // the entry itself is saved: close the dialog so that it is not added once more
        await pf.apply([area]).catch((e) => toastError(e, 'Gespeichert, aber nicht angewendet'));
      },
    });
  };
  return [
    { label: 'Portweiterleitung (pfSense)', icon: 'route', onClick: open('firewall', (pf, g, extra) => forwardDialog(pf, null, { target: g.ip, descr: g.name }, extra)) },
    { label: 'DHCP-Reservierung (pfSense)', icon: 'network', onClick: open('dhcp', (pf, g, extra) => mappingDialog(pf, null, { mac: g.mac, ipaddr: g.ip, hostname: g.name, descr: g.name }, extra)) },
    { label: 'DNS-Eintrag (pfSense)', icon: 'globe', onClick: open('dns', (pf, g, extra) => hostDialog(pf, null, { host: g.name, ip: g.ip && [g.ip] }, extra)) },
  ];
}
