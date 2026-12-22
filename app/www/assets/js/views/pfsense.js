// pfSense firewalls: state, rules, port forwards, aliases, DHCP, DNS, interfaces, services

import {
  h, mount, btn, iconBtn, moreMenu, menuButton, refreshBtn, card, cell2, faint, badge, statusEl, switchToggle, pageHeader, tabsNav, createTable, stat, meter,
  formDialog, confirmAction, alertBox, errorBox, emptyState, loading, toastOk,
} from '../ui.js';
import { can, cloud } from '../api.js';
import { enc, fmtBytes, fmtPct, sortBy } from '../util.js';
import {
  AREAS, FAMILIES, ALIAS_TYPES, hasPorts, netOf, firewall, loadFirewalls,
  ruleDialog, forwardDialog, aliasDialog, dhcpDialog, mappingDialog, hostDialog, interfaceDialog, vlanDialog,
} from './pfsense-dialogs.js';

const TABS = [['overview', 'Übersicht'], ['rules', 'Regeln'], ['forwards', 'Portweiterleitungen'], ['aliases', 'Aliase'], ['dhcp', 'DHCP'], ['dns', 'DNS'], ['interfaces', 'Schnittstellen'], ['services', 'Dienste']];
const PACKAGE = 'https://github.com/pfrest/pfSense-pkg-RESTAPI';
const mono = (text) => h('span', { class: 'mono small' }, text);
const url = ({ host, port }) => `https://${host.includes(':') ? `[${host}]` : host}${port === 443 ? '' : `:${port}`}/`;

/* ------------------------------------------------------------------------
   Registered firewalls
   ------------------------------------------------------------------------ */
/** Adds a firewall or changes its connection: address first, then certificate and API key. */
async function connectDialog(entry) {
  const address = await formDialog({
    title: entry ? 'Verbindung bearbeiten' : 'pfSense hinzufügen', icon: 'shield', submitText: 'Zertifikat abrufen', values: entry,
    intro: entry ? null : alertBox('info', h('div', null,
      'Auf der pfSense muss das Paket ', h('a', { href: PACKAGE, target: '_blank', rel: 'noopener' }, 'pfSense-pkg-RESTAPI'), ' (Version 2) installiert sein. ',
      'Danach unter System → REST API die Anmeldung per API-Schlüssel („API Key“) erlauben und unter „Keys“ einen Schlüssel erstellen.'), 'Voraussetzung'),
    fields: [
      { name: 'name', label: 'Anzeigename', optional: true, placeholder: 'z. B. Firewall Berlin' },
      { name: 'host', label: 'Hostname oder IP-Adresse', required: true, placeholder: '10.0.0.1', half: true },
      { name: 'port', label: 'Port', type: 'number', min: 1, max: 65535, value: 443, required: true, half: true },
    ],
    onSubmit: async (v) => ({ ...v, fingerprint: (await cloud.post('/cloud/connections/probe', { host: v.host, port: v.port })).fingerprint }),
  });
  if (!address) return null;
  const known = entry?.fingerprint === address.fingerprint;
  return formDialog({
    title: entry ? 'Verbindung bearbeiten' : 'pfSense verbinden', icon: 'shield', submitText: 'Prüfen und speichern', done: entry ? 'Verbindung gespeichert' : 'pfSense hinzugefügt',
    intro: h('div', null, h('strong', null, `${address.host} · Port ${address.port}`),
      h('p', null, known ? 'Das Zertifikat ist unverändert.' : 'Bitte den SHA-256-Fingerabdruck mit dem Zertifikat der pfSense vergleichen (System → Zertifikate).'),
      h('div', { class: 'mono small', style: { overflowWrap: 'anywhere' } }, address.fingerprint)),
    fields: [{
      name: 'key', label: 'API-Schlüssel', type: 'password', required: !entry, optional: !!entry, autocomplete: 'off',
      help: entry ? 'Leer lassen, um den gespeicherten Schlüssel zu behalten.' : 'Hat die Rechte des Benutzers, der ihn erstellt hat. Er bleibt auf der Appliance und wird nie an den Browser übertragen.',
    }],
    onSubmit: (v) => (entry ? cloud.put(`/cloud/pfsense/${entry.id}`, { ...address, ...v }) : cloud.post('/cloud/pfsense', { ...address, ...v })),
  });
}

export default async function pfsensePage(ctx) {
  ctx.setTitle('pfSense');
  const modify = can('appliance', 'Sys.Modify');
  const entries = await cloud.get('/cloud/pfsense');
  loadFirewalls(true); // for the menus of the instances
  if (!ctx.alive) return;
  const open = (id, tab = 'overview') => ctx.openPage(`/pfsense/${enc(id)}/${tab}`);
  const add = async () => { const saved = await connectDialog(); if (saved) open(saved.id); };
  const entry = entries.find((e) => e.id === ctx.params.id) || entries[0];
  if (!entry) {
    mount(ctx.el, pageHeader({ title: 'pfSense' }), card({ body: emptyState({
      icon: 'shieldcheck', title: 'Noch keine pfSense verbunden', text: 'Regeln, Portweiterleitungen, DHCP und DNS der Firewall direkt neben den Instanzen verwalten.',
      action: modify ? btn('pfSense hinzufügen', { kind: 'primary', icon: 'plus', onClick: add }) : null,
    }) }));
    return;
  }

  const pf = firewall(entry);
  const tab = TABS.some(([id]) => id === ctx.params.tab) ? ctx.params.tab : 'overview';
  const picker = entries.length < 2 ? null : h('select', { class: 'input', style: { width: 'auto', maxWidth: '100%' }, 'aria-label': 'pfSense', value: entry.id, onchange: (e) => open(e.target.value, tab) },
    entries.map((e) => h('option', { value: e.id }, e.name)));
  const banner = h('div', { class: 'hidden' });
  const body = h('div', { class: 'flex-col gap-16' }, loading());

  const apply = async (groups) => {
    await pf.apply(groups);
    toastOk('Änderungen angewendet', groups.map((g) => AREAS[g]).join(', '));
    await showPending();
  };
  async function showPending() {
    const groups = await pf.pending();
    if (!ctx.alive) return;
    banner.classList.toggle('hidden', !groups.length);
    mount(banner, alertBox('warning', `Gespeichert, aber noch nicht aktiv: ${groups.map((g) => AREAS[g]).join(', ')}.`, 'Ausstehende Änderungen',
      modify ? btn('Jetzt anwenden', { size: 'sm', kind: 'primary', icon: 'check', onClick: () => apply(groups) }) : null));
  }
  const remove = async () => {
    if (await confirmAction({ title: `${entry.name} entfernen?`, message: 'Die Appliance löscht nur ihren Eintrag und den API-Schlüssel. Die Einstellungen der pfSense bleiben unverändert.', confirmText: 'Entfernen', done: 'pfSense entfernt' },
      () => cloud.del(`/cloud/pfsense/${entry.id}`))) ctx.openPage('/pfsense');
  };

  mount(ctx.el, pageHeader({
    title: entry.name, icon: 'shieldcheck', subtitle: [`pfSense ${entry.version || ''}`, h('span', { class: 'sep' }), h('a', { href: url(entry), target: '_blank', rel: 'noopener' }, url(entry))],
    actions: [picker, modify ? menuButton('Aktionen', [
      { label: 'Firewall-Regeln neu laden', icon: 'refresh', onClick: () => apply(['firewall']) },
      { label: 'Verbindung bearbeiten', icon: 'edit', onClick: async () => { if (await connectDialog(entry)) open(entry.id, tab); } },
      { label: 'Weitere pfSense hinzufügen', icon: 'plus', onClick: add },
      'sep',
      { label: 'Aus Inventar entfernen', icon: 'trash', danger: true, onClick: remove },
    ]) : null],
  }), tabsNav(TABS.map(([id, label]) => ({ id, label, href: `#/pfsense/${enc(entry.id)}/${id}` })), tab), h('div', { class: 'flex-col gap-16' }, banner, body));

  /** Waits for a dialog or an action and shows the new state. */
  const after = async (promise, reload) => {
    let done = true;
    try { done = await promise; } finally { if (done) { reload(); showPending().catch(() => {}); } }
  };
  showPending().catch(() => {}); // the tab reports the error
  try {
    await RENDER[tab]({ ctx, pf, modify, body, after });
  } catch (e) {
    console.error(e);
    if (ctx.alive) mount(body, errorBox(e, () => open(entry.id, tab)));
  }
}

/**
 * Card with the objects of one kind. `dialog(pf, row?)` adds or changes one, `name(row)` is its name in messages,
 * `items(row, run)` are more menu entries; run(promise) reloads after a change. Locked rows cannot be changed here.
 */
function objectList({ pf, modify, after }, { kind, title, subtitle, columns, dialog, name, items, load, locked, warning, typed, addLabel, ...table }) {
  const reload = () => list.load(async () => (load ? load(await pf.reload(kind)) : pf.reload(kind)));
  const run = (promise) => after(promise, reload);
  const remove = (row) => run(confirmAction({
    title: `${name(row)} löschen?`, message: warning?.(row) || 'Der Eintrag wird auf der pfSense gelöscht.', typeToConfirm: typed?.(row), done: 'Gelöscht',
  }, () => pf.remove(kind, row)));
  const edit = (row) => run(dialog(pf, row));
  const menu = (row) => (locked?.(row) ? items?.(row, run) || [] : [
    { label: 'Bearbeiten', icon: 'edit', onClick: () => edit(row) }, ...(items?.(row, run) || []), 'sep',
    { label: 'Löschen', icon: 'trash', danger: true, onClick: () => remove(row) },
  ]);
  const list = createTable({
    rowKey: (r) => `${r.parent_id ?? ''}/${r.id}`, columns, search: true, ...table,
    rowActions: modify ? (row) => [locked?.(row) ? null : iconBtn('Bearbeiten', 'edit', () => edit(row)), menu(row).length ? moreMenu(() => menu(row)) : null] : undefined,
  });
  reload();
  return {
    el: card({ title, subtitle, actions: [refreshBtn(reload), modify && addLabel ? btn(addLabel, { kind: 'primary', size: 'sm', icon: 'plus', onClick: () => run(dialog(pf)) }) : null], body: list.el, flush: true }),
    list, reload, run,
  };
}

/** Switch that turns an entry on or off; run() is the one of its list. */
const activeColumn = (kind, { pf, modify }, run) => ({
  key: 'disabled', title: 'Aktiv',
  render: (row) => switchToggle(!row.disabled, (on) => run()(pf.save(kind, row, { disabled: !on })), { disabled: !modify || (kind === 'rules' && !!row.associated_rule_id), title: 'Aktiv' }),
});

/* ------------------------------------------------------------------------
   Overview
   ------------------------------------------------------------------------ */
function overviewTab({ ctx, pf, body }) {
  const load = async () => {
    let data;
    try { data = await pf.overview(); } catch (e) { if (ctx.alive) mount(body, errorBox(e, load)); return; }
    if (!ctx.alive) return;
    const { system: sys, states, version, errors } = data;
    const missing = (part) => alertBox('info', errors[part] || 'Keine Angaben');
    const usage = (label, value) => (value === null || value === undefined ? null : meter({ label, frac: value / 100, text: fmtPct(value / 100, 0) }));
    const table = (part, columns, rowKey) => {
      if (!data[part]) return h('div', { class: 'card-body' }, missing(part));
      const t = createTable({ columns, rowKey, footer: false, compact: true });
      t.setRows(data[part]);
      return t.el;
    };
    mount(body,
      h('div', { class: 'grid grid-4' },
        stat({ label: 'Version', icon: 'shield', value: String(version.version || '–').replace(/-RELEASE$/, ''), sub: sys?.platform }),
        stat({ label: 'Laufzeit', icon: 'clock', value: uptime(sys?.uptime), sub: sys?.temp_c ? `Temperatur ${sys.temp_c} °C` : null }),
        stat({ label: 'Verbindungen', icon: 'activity', value: states ? states.currentstates.toLocaleString('de-DE') : '–', sub: states && `von höchstens ${states.maximumstates.toLocaleString('de-DE')}` }),
        stat({ label: 'Prozessor', icon: 'cpu', value: sys ? fmtPct((sys.cpu_usage || 0) / 100, 0) : '–', sub: sys && `${sys.cpu_count} Kerne · Last ${(sys.cpu_load_avg || []).map((n) => Number(n).toLocaleString('de-DE')).join(' / ')}` })),
      sys ? card({ title: 'Auslastung', body: h('div', { class: 'grid grid-3' }, usage('Arbeitsspeicher', sys.mem_usage), usage('Datenträger', sys.disk_usage), usage('Auslagerung', sys.swap_usage)) }) : missing('system'),
      card({ title: 'Gateways', flush: true, body: table('gateways', [
        { key: 'name', title: 'Name', render: (g) => cell2(g.name, g.srcip) },
        { key: 'status', title: 'Status', render: (g) => gatewayStatus(g) },
        { key: 'monitorip', title: 'Prüfadresse', render: (g) => mono(g.monitorip) },
        { key: 'delay', title: 'Antwortzeit', align: 'right', render: (g) => `${Number(g.delay || 0).toLocaleString('de-DE')} ms` },
        { key: 'loss', title: 'Verlust', align: 'right', render: (g) => `${Number(g.loss || 0).toLocaleString('de-DE')} %` },
      ], (g) => g.name) }),
      card({ title: 'Schnittstellen', flush: true, body: table('interfaces', [
        { key: 'descr', title: 'Name', render: (i) => cell2(i.descr || i.name, i.hwif) },
        { key: 'status', title: 'Status', render: (i) => statusEl({ up: 'Verbunden', associated: 'Verbunden' }[i.status] || (i.enable ? 'Getrennt' : 'Deaktiviert'), ['up', 'associated'].includes(i.status) ? 'ok' : i.enable ? 'err' : '') },
        { key: 'ipaddr', title: 'IPv4', render: (i) => (i.ipaddr ? mono(i.subnet ? `${i.ipaddr}/${i.subnet}` : i.ipaddr) : null) },
        { key: 'media', title: 'Anschluss', render: (i) => i.media && h('span', { class: 'small' }, i.media) },
        { key: 'inbytes', title: 'Empfangen', align: 'right', render: (i) => fmtBytes(i.inbytes) },
        { key: 'outbytes', title: 'Gesendet', align: 'right', render: (i) => fmtBytes(i.outbytes) },
      ], (i) => i.name) }));
  };
  ctx.poll(load, 15000);
}

/** "12 Days 03 Hours 11 Minutes 05 Seconds"; other languages of the pfSense are shown as they are. */
function uptime(text) {
  const [d, hours, min] = ['Day', 'Hour', 'Minute'].map((unit) => Number(new RegExp(`(\\d+) ${unit}`).exec(text || '')?.[1] || 0));
  if (!d && !hours && !min) return text || '–';
  return d ? `${d} T ${hours} Std` : hours ? `${hours} Std ${min} Min` : `${min} Min`;
}

const gatewayStatus = ({ status, substatus }) => (status === 'online'
  ? statusEl(substatus && substatus !== 'none' ? 'Online, eingeschränkt' : 'Online', substatus && substatus !== 'none' ? 'warn' : 'ok')
  : statusEl(/down|offline/.test(status) ? 'Offline' : status || 'Unbekannt', /down|offline/.test(status) ? 'err' : 'warn'));

/* ------------------------------------------------------------------------
   Rules, port forwards, aliases
   ------------------------------------------------------------------------ */
/** Readable addresses and ports of rules. */
async function describer(pf) {
  const [ifs, aliases] = await Promise.all([pf.get('interfaces'), pf.choices('aliases')]);
  const names = new Map([['any', 'beliebig'], ['(self)', 'Diese Firewall'], ['openvpn', 'OpenVPN'], ['enc0', 'IPsec'], ...ifs.flatMap((i) => [[i.ref, `${i.descr}-Netz`], [`${i.ref}:ip`, `${i.descr}-Adresse`]])]);
  const alias = (value) => aliases.find((a) => a.name === value);
  const hint = (value) => { const a = alias(value); return a && h('span', { title: a.address.join('\n') || 'leer', class: 'small strong' }, value); };
  return {
    ifs,
    iface: (ref) => ifs.find((i) => i.ref === ref)?.descr || (ref === 'any' ? 'Alle' : names.get(ref) || ref),
    address(value) {
      const plain = String(value || 'any').replace(/^!/, '');
      return h('span', { class: plain === 'any' ? 'faint' : 'small' }, value?.startsWith('!') ? 'nicht ' : null, hint(plain) || names.get(plain) || mono(plain));
    },
    ports: (value) => (value ? hint(value) || mono(value.replace(':', '-')) : faint('alle')),
    service: (r) => `${r.ipprotocol === 'inet' ? '' : `${FAMILIES[r.ipprotocol] || ''} `}${r.protocol && r.protocol !== 'any' ? r.protocol.toUpperCase() : 'Alle'}`,
  };
}

const moveItems = (pf, kind, row, peers, run) => {
  const first = row === peers[0];
  const last = row === peers.at(-1);
  const move = (label, icon, to, disabled) => ({ label, icon, disabled, onClick: () => run(pf.move(kind, row, to)) });
  return [move('Nach oben', 'arrowUp', 'up', first), move('Nach unten', 'arrowDown', 'down', last), move('Ganz nach oben', 'chevronUp', 'top', first), move('Ganz nach unten', 'chevronDown', 'bottom', last)];
};

async function rulesTab(view) {
  const { ctx, pf, body } = view;
  const show = await describer(pf);
  if (!ctx.alive) return;
  const FLOATING = 'floating';
  const group = (r) => (r.floating ? FLOATING : r.interface[0]);
  let scope = ctx.query.get('if') || show.ifs[0]?.ref || FLOATING;
  const select = h('select', { class: 'input', style: { width: 'auto' }, 'aria-label': 'Schnittstelle' });
  select.onchange = () => { scope = select.value; ctx.setQuery({ if: scope }); rules.list.setFilter((r) => group(r) === scope); };
  const peers = () => rules.list.rows.filter((r) => group(r) === scope);
  const rules = objectList(view, {
    kind: 'rules', title: 'Regeln', subtitle: 'Die erste zutreffende Regel entscheidet. Was keine Regel erlaubt, verwirft die pfSense.',
    toolbar: select, filter: (r) => group(r) === scope, rowKey: (r) => r.tracker || r.id,
    load(rows) {
      const count = (ref) => rows.filter((r) => group(r) === ref).length;
      const known = show.ifs.map((i) => i.ref);
      const more = [...new Set(rows.map(group))].filter((ref) => ref !== FLOATING && !known.includes(ref));
      const options = [...known, ...more, FLOATING];
      if (!options.includes(scope)) scope = options[0];
      select.replaceChildren(...options.map((ref) => h('option', { value: ref }, `${ref === FLOATING ? 'Übergreifend (Floating)' : show.iface(ref)} (${count(ref)})`)));
      select.value = scope;
      rules.list.setFilter((r) => group(r) === scope);
      return rows;
    },
    columns: [
      activeColumn('rules', view, () => rules.run),
      { key: 'type', title: 'Aktion', render: (r) => badge(...({ pass: ['Erlauben', 'success'], block: ['Verwerfen', 'danger'], reject: ['Ablehnen', 'warning'] }[r.type] || [r.type])) },
      { key: 'protocol', title: 'Protokoll', render: (r) => show.service(r) },
      { key: 'source', title: 'Quelle', render: (r) => [show.address(r.source), r.source_port ? [' : ', show.ports(r.source_port)] : null] },
      { key: 'destination', title: 'Ziel', render: (r) => show.address(r.destination) },
      { key: 'destination_port', title: 'Port', render: (r) => (hasPorts(r) ? show.ports(r.destination_port) : null) },
      {
        key: 'descr', title: 'Beschreibung', search: (r) => r.descr,
        render: (r) => [h('span', { class: 'small' }, r.descr), r.floating ? h('div', { class: 'cell-sub' }, r.interface.map(show.iface).join(', ')) : null,
          [r.associated_rule_id && 'aus Portweiterleitung', r.gateway && `Gateway ${r.gateway}`, r.sched && `Zeitplan ${r.sched}`, r.log && 'protokolliert'].filter(Boolean).map((t) => [' ', badge(t)])],
      },
    ],
    name: (r) => `Regel „${r.descr || show.service(r)}“`,
    // pfSense overwrites these rules with the data of their port forward
    locked: (r) => !!r.associated_rule_id,
    dialog: (_pf, row) => ruleDialog(pf, row, { floating: scope === FLOATING, interface: scope === FLOATING ? [] : [scope], source: show.ifs.some((i) => i.ref === scope && i.id !== 'wan') ? scope : 'any' }),
    items: (r, run) => [
      ...moveItems(pf, 'rules', r, peers(), run),
      ...(r.associated_rule_id ? [] : ['sep', { label: 'Duplizieren', icon: 'copy', onClick: () => run(ruleDialog(pf, null, r)) }]),
    ],
    addLabel: 'Regel hinzufügen',
    empty: () => emptyState({ icon: 'shield', title: 'Keine Regeln', text: 'Ohne Regeln verwirft die pfSense alle Verbindungen, die an dieser Schnittstelle eintreffen.' }),
  });
  mount(body, rules.el);
}

async function forwardsTab(view) {
  const { ctx, pf, body } = view;
  const show = await describer(pf);
  if (!ctx.alive) return;
  const list = objectList(view, {
    kind: 'forwards', title: 'Portweiterleitungen', subtitle: 'Macht Dienste interner Instanzen über die öffentliche Adresse erreichbar.', addLabel: 'Weiterleitung hinzufügen', dialog: forwardDialog,
    columns: [
      activeColumn('forwards', view, () => list.run),
      { key: 'interface', title: 'Schnittstelle', render: (r) => show.iface(r.interface) },
      { key: 'protocol', title: 'Protokoll', render: (r) => show.service(r) },
      { key: 'source', title: 'Erlaubte Quelle', render: (r) => show.address(r.source) },
      { key: 'destination', title: 'Öffentlich', render: (r) => [show.address(r.destination), hasPorts(r) ? [' : ', show.ports(r.destination_port)] : null] },
      { key: 'target', title: 'Intern', render: (r) => [show.address(r.target), hasPorts(r) ? [' : ', show.ports(r.local_port)] : null] },
      { key: 'descr', title: 'Beschreibung', render: (r) => [h('span', { class: 'small' }, r.descr), r.nordr ? [' ', badge('keine Umleitung')] : null] },
    ],
    name: (r) => `Portweiterleitung „${r.descr || r.target}“`,
    warning: (r) => (r.associated_rule_id && r.associated_rule_id !== 'pass' ? 'Die verknüpfte Firewall-Regel wird ebenfalls gelöscht.' : null),
    items: (r, run) => [...moveItems(pf, 'forwards', r, list.list.rows, run), 'sep', { label: 'Duplizieren', icon: 'copy', onClick: () => run(forwardDialog(pf, null, { ...r, associated_rule_id: r.associated_rule_id && 'new' })) }],
    empty: 'Keine Portweiterleitungen.',
  });
  mount(body, list.el);
}

async function aliasesTab(view) {
  mount(view.body, objectList(view, {
    kind: 'aliases', title: 'Aliase', subtitle: 'Namen für Adressen, Netze und Ports zur Verwendung in Regeln.', addLabel: 'Alias hinzufügen', dialog: aliasDialog,
    defaultSort: { key: 'name', dir: 'asc' },
    columns: [
      { key: 'name', title: 'Name', sort: true, render: (a) => h('span', { class: 'strong' }, a.name) },
      { key: 'type', title: 'Art', sort: true, render: (a) => ALIAS_TYPES[a.type] || a.type },
      { key: 'address', title: 'Einträge', search: (a) => [...a.address, ...(a.detail || [])].join(' '), render: (a) => h('span', { title: a.address.join('\n') }, mono(a.address.slice(0, 5).join(', ')), a.address.length > 5 ? faint(` und ${a.address.length - 5} weitere`) : null) },
      { key: 'descr', title: 'Beschreibung' },
    ],
    name: (a) => `Alias „${a.name}“`, locked: (a) => !ALIAS_TYPES[a.type], empty: 'Keine Aliase.',
  }).el);
}

/* ------------------------------------------------------------------------
   DHCP and DNS
   ------------------------------------------------------------------------ */
async function dhcpTab(view) {
  const { ctx, pf, body, modify } = view;
  const ifs = await pf.get('interfaces');
  if (!ctx.alive) return;
  const ifOf = (id) => ifs.find((i) => i.id === id) || { id, descr: id };
  const servers = createTable({
    rowKey: (i) => i.id, footer: false, empty: 'Keine Schnittstelle mit statischer IPv4-Adresse.',
    columns: [
      { key: 'descr', title: 'Schnittstelle', render: (i) => cell2(i.descr, netOf(i)) },
      { key: 'enable', title: 'Status', render: ({ server }) => (server?.enable ? statusEl('Aktiv', 'ok') : statusEl(server ? 'Deaktiviert' : 'Nicht eingerichtet', '')) },
      { key: 'range', title: 'Bereich', render: ({ server }) => (server?.range_from ? mono(`${server.range_from} – ${server.range_to}`) : null) },
      { key: 'gateway', title: 'Gateway', render: ({ server, ipaddr }) => (server ? mono(server.gateway || ipaddr) : null) },
      { key: 'dns', title: 'DNS-Server', render: ({ server }) => (server ? server.dnsserver?.length ? mono(server.dnsserver.join(', ')) : 'pfSense' : null) },
    ],
    rowActions: modify ? (i) => [btn(i.server ? 'Bearbeiten' : 'Einrichten', { size: 'sm', icon: i.server ? 'edit' : 'plus', onClick: () => view.after(dhcpDialog(pf, i.server, i), loadServers) })] : undefined,
  });
  const loadServers = () => servers.load(async () => {
    const list = await pf.reload('dhcp');
    return ifs.map((i) => ({ ...i, server: list.find((s) => s.id === i.id) })).filter((i) => i.typev4 === 'static' || i.server);
  });

  const mappings = objectList(view, {
    kind: 'mappings', title: 'Reservierungen', subtitle: 'Feste Adressen für bekannte Geräte', addLabel: 'Reservierung hinzufügen', dialog: mappingDialog, defaultSort: { key: 'ipaddr', dir: 'asc' },
    columns: [
      { key: 'ipaddr', title: 'IPv4-Adresse', sort: true, render: (m) => (m.ipaddr ? mono(m.ipaddr) : faint('dynamisch')) },
      { key: 'mac', title: 'MAC-Adresse', sort: true, render: (m) => mono(m.mac) },
      { key: 'hostname', title: 'Hostname', sort: true },
      { key: 'parent_id', title: 'Schnittstelle', sort: true, render: (m) => ifOf(m.parent_id).descr },
      { key: 'descr', title: 'Beschreibung' },
    ],
    name: (m) => `Reservierung ${m.ipaddr || m.mac}`, empty: 'Keine Reservierungen.',
  });

  // pfSense translates these states into its own language
  const isStatic = (l) => /^stati/i.test(l.active_status || '');
  const leases = createTable({
    rowKey: (l) => `${l.ip}/${l.mac}`, search: true, defaultSort: { key: 'ip', dir: 'asc' }, empty: 'Keine vergebenen Adressen.',
    columns: [
      { key: 'ip', title: 'IPv4-Adresse', sort: true, render: (l) => mono(l.ip) },
      { key: 'mac', title: 'MAC-Adresse', sort: true, render: (l) => mono(l.mac) },
      { key: 'hostname', title: 'Hostname', sort: true, render: (l) => cell2(l.hostname || '–', l.descr) },
      { key: 'if', title: 'Schnittstelle', render: (l) => ifs.find((i) => i.ref === l.if || i.id === l.if)?.descr || l.if },
      { key: 'online_status', title: 'Status', render: (l) => (/online/i.test(l.online_status || '') ? statusEl('Online', 'ok') : statusEl(isStatic(l) ? 'Reserviert' : /^a[ck]tive?$/i.test(l.active_status || '') ? 'Vergeben' : 'Abgelaufen', '')) },
      { key: 'ends', title: 'Gültig bis', render: (l) => l.ends && h('span', { class: 'small' }, l.ends) },
    ],
    rowActions: modify ? (l) => [isStatic(l) ? null : btn('Reservieren', { size: 'sm', onClick: () => mappings.run(mappingDialog(pf, null, { mac: l.mac, hostname: l.hostname, descr: l.hostname, parent_id: ifs.find((i) => i.ref === l.if || i.id === l.if)?.id })) })] : undefined,
  });
  const loadLeases = () => leases.load(() => pf.reload('leases'));
  loadServers();
  loadLeases();
  mount(body, card({ title: 'DHCP-Server', actions: [refreshBtn(loadServers)], body: servers.el, flush: true }), mappings.el,
    card({ title: 'Vergebene Adressen', actions: [refreshBtn(loadLeases)], body: leases.el, flush: true }));
}

async function dnsTab(view) {
  mount(view.body, objectList(view, {
    kind: 'hosts', title: 'DNS-Einträge', subtitle: 'Eigene Namen im DNS-Resolver der pfSense', addLabel: 'Eintrag hinzufügen', dialog: hostDialog, defaultSort: { key: 'host', dir: 'asc' },
    columns: [
      { key: 'host', title: 'Name', sort: (r) => `${r.host}.${r.domain}`, search: (r) => `${r.host}.${r.domain}`, render: (r) => h('span', { class: 'strong' }, [r.host, r.domain].filter(Boolean).join('.')) },
      { key: 'ip', title: 'Adressen', search: (r) => r.ip.join(' '), render: (r) => mono(r.ip.join(', ')) },
      { key: 'descr', title: 'Beschreibung' },
    ],
    name: (r) => `Eintrag ${[r.host, r.domain].filter(Boolean).join('.')}`, empty: 'Keine eigenen Einträge.',
  }).el);
}

/* ------------------------------------------------------------------------
   Interfaces and services
   ------------------------------------------------------------------------ */
const TYPES = { static: 'Statisch', dhcp: 'DHCP', none: 'Keine' };

async function interfacesTab(view) {
  const dialIn = (i) => i.typev4 === 'none' && i.ipaddr && i.ipaddr !== 'none';
  mount(view.body, objectList(view, {
    kind: 'interfaces', title: 'Schnittstellen', addLabel: 'Schnittstelle hinzufügen', dialog: interfaceDialog, search: false,
    columns: [
      { key: 'descr', title: 'Name', render: (i) => cell2(i.descr, i.id) },
      { key: 'enable', title: 'Status', render: (i) => (i.enable ? statusEl('Aktiv', 'ok') : statusEl('Deaktiviert', '')) },
      { key: 'if', title: 'Anschluss', render: (i) => mono(i.if) },
      { key: 'typev4', title: 'IPv4', render: (i) => (dialIn(i) ? String(i.ipaddr).toUpperCase() : i.typev4 === 'static' ? mono(`${i.ipaddr}/${i.subnet}`) : TYPES[i.typev4] || i.typev4) },
      { key: 'mtu', title: 'MTU', render: (i) => i.mtu || faint('Standard') },
    ],
    name: (i) => `Schnittstelle ${i.descr}`, typed: (i) => i.descr, locked: dialIn,
    warning: (i) => `${i.descr} (${i.if}) wird sofort abgeschaltet. Regeln, Portweiterleitungen und DHCP-Einstellungen dieser Schnittstelle gehen verloren.`,
  }).el, objectList(view, {
    kind: 'vlans', title: 'VLANs', subtitle: 'Werden sofort angelegt. Danach einer Schnittstelle zuweisen.', addLabel: 'VLAN hinzufügen', dialog: vlanDialog, search: false,
    columns: [
      { key: 'if', title: 'VLAN', render: (v) => mono(`${v.if}.${v.tag}`) }, { key: 'tag', title: 'Tag' }, { key: 'descr', title: 'Beschreibung' },
    ],
    name: (v) => `VLAN ${v.if}.${v.tag}`, warning: () => 'Das VLAN wird sofort entfernt.', empty: 'Keine VLANs.',
  }).el);
}

async function servicesTab({ pf, body, modify }) {
  const load = () => table.load(async () => sortBy(await pf.reload('services'), (s) => (s.description || s.name).toLowerCase()));
  const run = async (row, action) => {
    if (action === 'stop') {
      if (!await confirmAction({ title: `${row.description || row.name} stoppen?`, message: 'Der Dienst steht bis zum nächsten Start nicht zur Verfügung.', confirmText: 'Stoppen', done: 'Dienst gestoppt' }, () => pf.service(row, action))) return;
    } else {
      await pf.service(row, action);
      toastOk(action === 'start' ? 'Dienst gestartet' : 'Dienst neu gestartet');
    }
    await load();
  };
  const table = createTable({
    rowKey: (s) => s.id, search: true, empty: 'Keine Dienste.',
    columns: [
      { key: 'description', title: 'Dienst', render: (s) => cell2(s.description || s.name, s.name) },
      { key: 'status', title: 'Status', render: (s) => (s.status ? statusEl('Läuft', 'ok') : statusEl(s.enabled ? 'Gestoppt' : 'Deaktiviert', s.enabled ? 'err' : '')) },
    ],
    rowActions: modify ? (s) => (s.status ? [btn('Neu starten', { size: 'sm', icon: 'restart', onClick: () => run(s, 'restart') }), btn('Stoppen', { size: 'sm', icon: 'stop', onClick: () => run(s, 'stop') })]
      : [btn('Starten', { size: 'sm', icon: 'play', onClick: () => run(s, 'start') })]) : undefined,
  });
  mount(body, card({ title: 'Dienste', actions: [refreshBtn(load)], body: table.el, flush: true }));
  await load();
}

const RENDER = { overview: overviewTab, rules: rulesTab, forwards: forwardsTab, aliases: aliasesTab, dhcp: dhcpTab, dns: dnsTab, interfaces: interfacesTab, services: servicesTab };
