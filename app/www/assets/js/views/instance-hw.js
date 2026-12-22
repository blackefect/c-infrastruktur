// Instance "Ressourcen" (hardware) and "Cloud-Init" tabs

import { h, mount, btn, card, cell2, createTable, menuButton, moreMenu, refreshBtn, formDialog, confirmAction, toastOk, alertBox, badge, icon, emptyState, createForm, infoDialog } from '../ui.js';
import { api, can, errorText } from '../api.js';
import { trackTask, myTenant, fetchNicIps } from '../store.js';
import { buildPropString, buildQemuNet, CPU_TYPES, decodeSshKeys, encodeSshKeys, fmtBytes, guestUrl, isIp4, parsePropString, parseQemuNet, parseSize, parseSshKeys, updateParams, validSshKey, volName } from '../util.js';
import {
  bridgeOptions, storageOptions, isoOptions, sshKeysControl, splitNetChoice, netChoice, isFixedVlan, ipFields, ipConfig,
} from './common.js';
import { powerAction } from './guest-actions.js';
import { guestActions, loadFirewalls } from './pfsense-dialogs.js';

const DISK_RE = /^(ide|sata|scsi|virtio)(\d+)$/;
const BUS_MAX = { scsi: 31, virtio: 16, sata: 6, ide: 4 };
const BUSES = [['scsi', 'SCSI'], ['virtio', 'VirtIO Block'], ['sata', 'SATA'], ['ide', 'IDE']];
const MAC = { label: 'MAC-Adresse', placeholder: 'automatisch', optional: true, half: true, pattern: /^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$/, patternMsg: 'Format: AA:BB:CC:DD:EE:FF' };
const RATE = { name: 'rate', label: 'Bandbreitenlimit', type: 'number', min: 0, step: 0.1, suffix: 'MB/s', optional: true, half: true };
const PATH = { name: 'path', label: 'Pfad im Container', required: true, placeholder: '/mnt/data', pattern: /^\/.+/, patternMsg: 'Absoluter Pfad erforderlich' };
const BACKUP = { name: 'backup', type: 'checkbox', label: 'In Backups einbeziehen' };
const DISCARD = { name: 'discard', type: 'checkbox', label: 'Discard / TRIM' };
const VGA = [['std', 'Standard VGA'], ['virtio', 'VirtIO-GPU'], ['qxl', 'SPICE (qxl)'], ['vmware', 'VMware-kompatibel'], ['serial0', 'Serielles Terminal 0'], ['none', 'Keines']];
const SCSI_HW = [['virtio-scsi-single', 'VirtIO SCSI single (empfohlen)'], ['virtio-scsi-pci', 'VirtIO SCSI'], ['lsi', 'LSI 53C895A'], ['lsi53c810', 'LSI 53C810'], ['megasas', 'MegaRAID SAS 8708EM2'], ['pvscsi', 'VMware PVSCSI']];

// Proxmox VE keeps the notation of flags inside property strings
const on = (v) => /^(1|on|yes|true)$/i.test(v);
const off = (v) => /^(0|off|no|false)$/i.test(v);
const isCloudInit = (file) => String(file).includes('cloudinit');
const byNumber = (a, b) => a.localeCompare(b, 'en', { numeric: true });

function mib(v) {
  const n = Number(v);
  return n >= 1024 ? `${(n / 1024).toLocaleString('de-DE', { maximumFractionDigits: 2 })} GiB` : `${n} MiB`;
}

/** Runs a request that changes the instance and waits for its task; false = failed (already reported). */
const run = async (request, title) => trackTask(await request, { title, quietSuccess: true });

/* ------------------------------------------------------------------------
   Hardware tab
   ------------------------------------------------------------------------ */
export async function hardwareTab(el, inst) {
  const { type, base, node } = inst;
  const vm = type === 'qemu';
  const volumeKey = vm ? 'file' : 'volume';
  let entries = new Map();
  const alertHost = h('div');
  const firewalls = can('appliance', 'Sys.Modify') ? await loadFirewalls() : [];

  const isPending = (...keys) => (keys.some((k) => entries.get(k)?.pending !== undefined) ? 'Änderung' : null);
  /** Effective value of an option as string (Proxmox VE sends numbers for numeric options). */
  const eff = (key) => {
    const e = entries.get(key) || {};
    const v = e.pending ?? e.value;
    return v === undefined ? undefined : String(v);
  };
  const props = (key, defaultKey) => parsePropString(eff(key), defaultKey);
  const nextFree = (prefix, max) => {
    for (let i = 0; i < max; i++) if (!entries.has(`${prefix}${i}`)) return `${prefix}${i}`;
    throw new Error('Kein freier Steckplatz auf diesem Bus');
  };

  const change = async (request, title) => {
    const ok = await run(request, title);
    await load();
    return ok;
  };
  const put = (params, title) => change(api.put(`${base}/config`, params), title);
  /** Sets options, empty ones are removed. */
  const set = (values) => {
    const p = updateParams(values, Object.fromEntries(Object.keys(values).map((k) => [k, eff(k)])));
    return Object.keys(p).length ? put(p) : true; // Proxmox VE rejects updates without parameters
  };

  const table = createTable({
    rowKey: (r) => r.key,
    footer: false,
    columns: [
      { key: 'label', title: 'Gerät', width: '260px', render: (r) => h('div', { class: 'cell-flex' }, h('span', { class: 'cell-icon' }, icon(r.icon, 15)), cell2(r.label, r.sub && h('span', { class: 'mono' }, r.sub))) },
      {
        key: 'value', title: 'Konfiguration',
        render: (r) => h('div', null,
          h('div', null, r.value),
          r.pending ? h('span', { class: 'pending' }, icon('clock', 12), ' Ausstehend: ', r.pending) : null,
          r.deleting ? h('span', { class: 'pending' }, icon('clock', 12), ' Wird beim nächsten Neustart entfernt') : null),
      },
    ],
    rowActions: ({ actions: [first, ...more] }) => [
      btn(first.label, { size: 'sm', icon: first.icon, kind: first.danger ? 'danger-outline' : null, onClick: first.onClick }),
      more.length ? moreMenu(more, 'Weitere Aktionen') : null,
    ],
  });

  /* ---------- dialogs: qemu ---------- */
  const editQemuMemory = () => formDialog({
    title: 'Arbeitsspeicher', icon: 'memory', done: 'Arbeitsspeicher geändert',
    fields: [
      { name: 'memory', label: 'Arbeitsspeicher', type: 'number', suffix: 'MiB', min: 16, required: true, value: props('memory', 'current').current || 512, help: '1 GiB = 1024 MiB · z. B. 2048, 4096, 8192' },
      { name: 'ballooning', type: 'checkbox', label: 'Ballooning-Gerät aktivieren', value: eff('balloon') !== '0', help: 'Ermöglicht dynamische Speicheranpassung und eine genaue Anzeige des belegten Speichers.' },
      { name: 'balloon', label: 'Minimaler Arbeitsspeicher', type: 'number', suffix: 'MiB', optional: true, min: 0, value: Number(eff('balloon')) || '', showIf: (v) => v.ballooning, validate: (v, all) => (v > all.memory ? 'Darf nicht größer als der Arbeitsspeicher sein' : null) },
    ],
    onSubmit: (v) => set({ memory: v.memory, balloon: v.ballooning ? v.balloon || '' : 0 }),
  });

  const LIMIT = { name: 'cpulimit', label: 'CPU-Limit', type: 'number', min: 0, step: 0.1, optional: true, half: true, help: '0 bzw. leer = unbegrenzt' };
  const UNITS = { name: 'cpuunits', label: 'CPU-Gewichtung', type: 'number', optional: true, half: true, help: 'Standard: 100' };
  const editCpu = () => {
    const cpu = props('cpu', 'cputype');
    return formDialog({
      title: 'Prozessoren', icon: 'cpu', done: 'Prozessor-Konfiguration geändert',
      values: { sockets: eff('sockets') || 1, cores: eff('cores') || (vm ? 1 : ''), cpu: cpu.cputype, cpulimit: eff('cpulimit'), cpuunits: eff('cpuunits'), numa: eff('numa') },
      fields: vm ? [
        { name: 'sockets', label: 'Sockel', type: 'number', min: 1, max: 16, required: true, half: true },
        { name: 'cores', label: 'Kerne pro Sockel', type: 'number', min: 1, max: 256, required: true, half: true },
        { name: 'cpu', label: 'CPU-Typ', type: 'select', options: CPU_TYPES, empty: 'Standard (kvm64)', help: '„host“ bietet maximale Leistung, verhindert aber Live-Migration zwischen unterschiedlichen CPUs.' },
        { ...LIMIT, max: 128 }, { ...UNITS, min: 1, max: 10000 },
        { name: 'numa', type: 'checkbox', label: 'NUMA aktivieren' },
      ] : [
        { name: 'cores', label: 'CPU-Kerne', type: 'number', min: 1, max: 8192, optional: true, help: 'Leer = alle Kerne des Hosts' },
        { ...LIMIT, max: 8192 }, { ...UNITS, min: 0, max: 500000 },
      ],
      onSubmit: (v) => set({ ...v, cpulimit: v.cpulimit || '', cpuunits: v.cpuunits || '', ...(vm && { cpu: v.cpu && buildPropString({ ...cpu, cputype: v.cpu }, 'cputype') }) }),
    });
  };

  const editSelect = (key, title, options, empty, help) => formDialog({
    title, done: `${title} geändert`,
    fields: [{ name: 'type', label: title, type: 'select', options, empty, value: props(key, 'type').type, help }],
    onSubmit: (v) => set({ [key]: v.type && buildPropString({ ...props(key, 'type'), ...v }, 'type') }),
  });

  const resizeDisk = (key, size) => formDialog({
    title: `${key} vergrößern`, icon: 'disk', submitText: 'Vergrößern', done: `${key} wurde vergrößert`,
    intro: `Aktuelle Größe: ${size || 'unbekannt'}. Disks können nur vergrößert werden. Bei Cloud-Images wird das Dateisystem beim nächsten Start automatisch erweitert, sonst muss die Partition im Gast angepasst werden.`,
    fields: [{ name: 'inc', label: 'Vergrößern um', type: 'number', suffix: 'GiB', min: 1, required: true, value: 10 }],
    onSubmit: (v) => change(api.put(`${base}/resize`, { disk: key, size: `+${v.inc}G` }), `${key} vergrößern`),
  });

  const moveDisk = (key) => {
    const [current] = String(props(key, volumeKey)[volumeKey]).split(':');
    return formDialog({
      title: `${key} verschieben`, icon: 'migrate', submitText: 'Verschieben', done: 'Verschieben gestartet',
      intro: `Die Disk liegt aktuell auf „${current}“.`,
      fields: [
        { name: 'storage', label: 'Ziel-Speicher', type: 'select', required: true, options: async () => (await storageOptions(node, vm ? 'images' : 'rootdir')).filter(([s]) => s !== current) },
        { name: 'delete', type: 'checkbox', label: 'Quelle nach dem Verschieben löschen', value: true },
      ],
      onSubmit: async (v) => {
        const upid = await api.post(`${base}/${vm ? 'move_disk' : 'move_volume'}`, { ...v, [vm ? 'disk' : 'volume']: key });
        trackTask(upid, { title: `${key} verschieben` }).then(load);
      },
    });
  };

  const hasIothread = (bus) => bus === 'virtio' || (bus === 'scsi' && eff('scsihw') === 'virtio-scsi-single');
  /** Property string of a disk with the options of the dialog. */
  const diskString = (bus, disk, v) => buildPropString({
    ...disk, discard: v.discard ? 'on' : undefined, backup: v.backup ? undefined : 0,
    ssd: v.ssd && bus !== 'virtio' ? 1 : undefined, iothread: v.iothread && hasIothread(bus) ? 1 : undefined,
  }, 'file');
  const editDiskOptions = (key) => {
    const [, bus] = DISK_RE.exec(key);
    const disk = props(key, 'file');
    return formDialog({
      title: `${key} – Optionen`, icon: 'disk', done: 'Disk-Optionen gespeichert',
      values: { cache: disk.cache, discard: disk.discard === 'on', ssd: on(disk.ssd), iothread: on(disk.iothread), backup: !off(disk.backup) },
      fields: [
        { name: 'cache', label: 'Cache', type: 'select', options: [['', 'Standard (kein Cache)'], ['writeback', 'Write back'], ['writethrough', 'Write through'], ['directsync', 'Direct sync'], ['unsafe', 'Write back (unsicher)'], ['none', 'Kein Cache']] },
        { ...DISCARD, help: 'Gibt freigegebenen Speicher an Thin-Provisioning-Speicher zurück.' },
        bus !== 'virtio' ? { name: 'ssd', type: 'checkbox', label: 'SSD-Emulation' } : null,
        hasIothread(bus) ? { name: 'iothread', type: 'checkbox', label: 'IO-Thread' } : null,
        BACKUP,
      ],
      onSubmit: (v) => put({ [key]: diskString(bus, { ...disk, cache: v.cache }, v) }),
    });
  };

  const detach = (key, label) => confirmAction({
    title: `${label} trennen?`, confirmText: 'Trennen', done: `${label} getrennt`,
    message: vm ? 'Das Gerät wird von der Instanz getrennt. Disks bleiben als „nicht verwendete Disk“ erhalten.'
      : 'Der Mountpoint wird getrennt. Das Volume bleibt als „nicht verwendete Disk“ erhalten und kann später gelöscht oder wieder eingebunden werden.',
  }, () => put({ delete: key }));

  const removeAction = (key, label) => ({
    label: 'Entfernen', icon: 'trash', danger: true,
    onClick: () => confirmAction({ title: `${label} entfernen?`, message: `Das Gerät „${key}“ wird aus der Konfiguration entfernt.`, confirmText: 'Entfernen', done: `${label} entfernt` },
      () => put({ delete: key })),
  });

  const deleteUnused = (key, volid) => confirmAction({
    title: 'Disk endgültig löschen?', message: `Das Volume „${volid}“ wird unwiderruflich gelöscht.`, confirmText: 'Endgültig löschen', typeToConfirm: key, done: 'Disk gelöscht',
  }, () => put({ delete: key }));

  const attachUnused = (key, volid) => (vm ? formDialog({
    title: 'Disk anhängen', done: 'Disk angehängt',
    fields: [{ name: 'bus', label: 'Bus', type: 'select', options: BUSES }],
    onSubmit: (v) => put({ [nextFree(v.bus, BUS_MAX[v.bus])]: volid }),
  }) : formDialog({
    title: 'Volume einbinden', done: 'Volume eingebunden', fields: [PATH],
    onSubmit: (v) => put({ [nextFree('mp', 256)]: `${volid},mp=${v.path}`, delete: key }),
  }));

  const isoField = (value) => ({ name: 'iso', label: 'ISO-Image', type: 'select', empty: 'Kein Medium', options: () => isoOptions(node), value });
  const changeIso = (key) => {
    const drive = props(key, 'file');
    return formDialog({
      title: 'Medium wechseln', icon: 'disc', done: 'Medium gewechselt', fields: [isoField(drive.file === 'none' ? '' : drive.file)],
      onSubmit: (v) => put({ [key]: buildPropString({ ...drive, file: v.iso || 'none', media: 'cdrom' }, 'file') }),
    });
  };

  // Network of a NIC: "bridge" with an optional VLAN tag, or "bridge/tag" (Linux VLAN / VLAN of the tenant).
  // Tenant members only choose among the networks released to their tenant.
  const netFields = (net, half) => {
    const choice = netChoice(net.bridge, net.tag);
    return [
      { name: 'bridge', label: 'Bridge / Netzwerk', type: 'select', options: () => bridgeOptions(node, choice), value: choice, required: true, half },
      { name: 'tag', label: 'VLAN-Tag', type: 'number', min: 1, max: 4094, optional: true, half: true, showIf: (v) => !myTenant() && !isFixedVlan(v.bridge) },
    ];
  };
  const firewallField = (net) => ({ name: 'firewall', type: 'checkbox', label: 'Firewall aktivieren', value: net.firewall === undefined && !net.bridge ? true : on(net.firewall) });
  /** Values of the dialog common to both types; empty ones drop out of the property string. */
  const nicValues = (v) => ({ ...splitNetChoice(v.bridge, v.tag), rate: v.rate || '', mtu: v.mtu || '', firewall: v.firewall ? 1 : '' });

  /** Dialog of a network card; without `key` a new one is added. */
  const nicDialog = (key) => {
    const slot = key || nextFree('net', 32);
    const idx = Number(slot.slice(3));
    const net = vm ? parseQemuNet(eff(slot)) : props(slot);
    const ip = ipFields(key ? net : { ip: idx === 0 ? 'dhcp' : '' });
    return formDialog({
      title: !key ? 'Netzwerkkarte hinzufügen' : vm ? `Netzwerkkarte ${key}` : `Netzwerk ${key}`, icon: 'network', size: vm ? undefined : 'lg',
      submitText: key ? 'Speichern' : 'Hinzufügen', done: !key ? 'Netzwerkkarte hinzugefügt' : vm ? 'Netzwerkkarte gespeichert' : 'Netzwerk gespeichert',
      fields: vm ? [
        { name: 'model', label: 'Modell', type: 'select', options: [['virtio', 'VirtIO (paravirtualisiert, empfohlen)'], ['e1000', 'Intel E1000'], ['e1000e', 'Intel E1000E'], ['rtl8139', 'Realtek RTL8139'], ['vmxnet3', 'VMware vmxnet3']], value: net.model },
        ...netFields(net),
        { ...RATE, value: net.rate },
        { ...MAC, name: 'macaddr', value: net.macaddr },
        { name: 'mtu', label: 'MTU', type: 'number', min: 1, max: 65520, optional: true, value: net.mtu, half: true, help: '1 = MTU der Bridge übernehmen' },
        firewallField(net),
        { name: 'link_down', type: 'checkbox', label: 'Verbindung getrennt (Kabel gezogen)', value: on(net.link_down) },
      ] : [
        { name: 'name', label: 'Name im Container', required: true, value: net.name || `eth${idx}`, half: true, pattern: /^[a-zA-Z0-9_.-]{1,15}$/ },
        ...netFields(net, true),
        { ...MAC, name: 'hwaddr', value: net.hwaddr },
        { type: 'section', label: 'IPv4' }, ip.v4, ip.ip, ip.gw,
        { type: 'section', label: 'IPv6' }, ip.v6, ip.ip6, ip.gw6,
        { type: 'section', label: 'Erweitert' },
        { ...RATE, value: net.rate },
        { name: 'mtu', label: 'MTU', type: 'number', min: 64, max: 65535, optional: true, value: net.mtu, half: true },
        firewallField(net),
      ],
      onSubmit: (v) => put({
        [slot]: vm ? buildQemuNet({ ...net, model: v.model, macaddr: v.macaddr, ...nicValues(v), link_down: v.link_down ? 1 : '' })
          : buildPropString({ ...net, name: v.name, hwaddr: v.hwaddr, ...nicValues(v), ip: '', gw: '', ip6: '', gw6: '', ...ipConfig(v) }),
      }),
    });
  };

  /** What a firewall needs to know about the instance behind a network card. */
  const nicGuest = async (key) => {
    const net = vm ? parseQemuNet(eff(key)) : props(key);
    const mac = net.macaddr || net.hwaddr || '';
    const fixed = vm ? parsePropString(eff(key.replace('net', 'ipconfig'))).ip : net.ip;
    const ips = mac && inst.status.status === 'running' ? await fetchNicIps(inst.g(), mac) : [];
    return { name: inst.config.name || inst.config.hostname, mac, ip: [...ips, String(fixed || '').split('/')[0]].find(isIp4) };
  };

  /* ---------- dialogs: lxc ---------- */
  const editLxcMemory = () => formDialog({
    title: 'Arbeitsspeicher', icon: 'memory', done: 'Arbeitsspeicher geändert',
    values: { memory: eff('memory') ?? 512, swap: eff('swap') ?? 512 },
    fields: [
      { name: 'memory', label: 'Arbeitsspeicher', type: 'number', suffix: 'MiB', min: 16, required: true, half: true },
      { name: 'swap', label: 'Swap', type: 'number', suffix: 'MiB', min: 0, required: true, half: true },
    ],
    onSubmit: (v) => put(v),
  });

  const editLxcDns = () => formDialog({
    title: 'DNS', icon: 'globe', done: 'DNS gespeichert',
    values: { nameserver: eff('nameserver'), searchdomain: eff('searchdomain') },
    fields: [
      { name: 'nameserver', label: 'DNS-Server', optional: true, placeholder: 'vom Host übernehmen', help: 'Mehrere Server durch Leerzeichen trennen' },
      { name: 'searchdomain', label: 'Suchdomäne', optional: true, placeholder: 'vom Host übernehmen' },
    ],
    onSubmit: set,
  });

  /* ---------- add ---------- */
  const addQemuDisk = () => formDialog({
    title: 'Festplatte hinzufügen', icon: 'disk', submitText: 'Hinzufügen', done: 'Festplatte hinzugefügt',
    fields: [
      { name: 'bus', label: 'Bus', type: 'select', options: [['scsi', 'SCSI (empfohlen)'], ...BUSES.slice(1)], half: true },
      { name: 'size', label: 'Größe', type: 'number', suffix: 'GiB', min: 1, required: true, value: 32, half: true },
      { name: 'storage', label: 'Speicher', type: 'select', options: () => storageOptions(node, 'images'), required: true },
      { ...DISCARD, value: true },
      { name: 'ssd', type: 'checkbox', label: 'SSD-Emulation', value: true, showIf: (v) => v.bus !== 'virtio' },
      { name: 'iothread', type: 'checkbox', label: 'IO-Thread', value: true, showIf: (v) => hasIothread(v.bus) },
      { ...BACKUP, value: true },
    ],
    onSubmit: (v) => {
      const key = nextFree(v.bus, BUS_MAX[v.bus]);
      return change(api.post(`${base}/config`, { [key]: diskString(v.bus, { file: `${v.storage}:${v.size}` }, v) }), `Disk ${key} erstellen`);
    },
  });

  const addCdrom = () => formDialog({
    title: 'CD/DVD-Laufwerk hinzufügen', icon: 'disc', submitText: 'Hinzufügen', done: 'CD/DVD-Laufwerk hinzugefügt', fields: [isoField()],
    onSubmit: (v) => put({ [freeDrive((k) => entries.has(k), ['ide0', 'ide1', 'ide2', 'ide3'])]: `${v.iso || 'none'},media=cdrom` }),
  });

  const addSerial = () => {
    const key = nextFree('serial', 4);
    return formDialog({
      title: 'Serielle Schnittstelle hinzufügen', icon: 'terminal', submitText: 'Hinzufügen', done: 'Serielle Schnittstelle hinzugefügt',
      intro: 'Eine serielle Schnittstelle ermöglicht die Text-Konsole (xterm.js) – ideal für Cloud-Images.',
      fields: [key === 'serial0' ? { name: 'vga', type: 'checkbox', label: 'Als Standard-Display verwenden (vga=serial0)', help: 'Dann steht keine grafische Konsole mehr zur Verfügung.' } : null],
      onSubmit: (v) => put({ [key]: 'socket', ...(v.vga && { vga: 'serial0' }) }),
    });
  };

  const addLxcMount = () => {
    const key = nextFree('mp', 256);
    return formDialog({
      title: 'Mountpoint hinzufügen', icon: 'disk', submitText: 'Hinzufügen', done: 'Mountpoint hinzugefügt',
      fields: [
        { name: 'storage', label: 'Speicher', type: 'select', options: () => storageOptions(node, 'rootdir'), required: true, half: true },
        { name: 'size', label: 'Größe', type: 'number', suffix: 'GiB', min: 1, required: true, value: 10, half: true },
        PATH,
        { ...BACKUP, value: true },
      ],
      onSubmit: (v) => put({ [key]: `${v.storage}:${v.size},mp=${v.path}${v.backup ? ',backup=1' : ''}` }, `Mountpoint ${key} erstellen`),
    });
  };

  /* ---------- rows ---------- */
  const diskSize = ({ size }) => (parseSize(size) ? fmtBytes(parseSize(size)) : size || '');
  const strong = (text) => h('span', { class: 'strong' }, text);
  const mono = (text) => h('span', { class: 'mono small' }, text);
  const spaced = (...parts) => h('span', null, parts.filter(Boolean).map((p) => [p, ' ']));

  function buildRows() {
    /** Current and pending value of an option; `fallback` is shown for the default. */
    const view = (key, fmt, fallback) => {
      const { value, pending, delete: del } = entries.get(key) || {};
      return {
        key,
        value: value !== undefined ? fmt(value) : fallback || h('span', { class: 'muted' }, 'neu'),
        pending: pending !== undefined ? fmt(pending) : del && fallback,
        deleting: del && !fallback,
      };
    };
    const sortKeys = (re) => [...entries.keys()].filter((k) => re.test(k)).sort(byNumber);
    const edit = (onClick) => [{ label: 'Bearbeiten', icon: 'edit', onClick }];
    const diskActions = (key, disk, options) => [
      { label: 'Vergrößern', icon: 'arrowUp', onClick: () => resizeDisk(key, diskSize(disk)) },
      ...(options ? [{ label: 'Optionen', icon: 'sliders', onClick: () => editDiskOptions(key) }] : []),
      { label: 'Auf anderen Speicher verschieben', icon: 'migrate', onClick: () => moveDisk(key) },
    ];
    const nicRow = (key, fmt) => ({
      ...view(key, fmt), label: 'Netzwerkkarte', sub: key, icon: 'network', 
      actions: [...edit(() => nicDialog(key)), ...(firewalls.length ? ['sep', ...guestActions(firewalls, () => nicGuest(key)), 'sep'] : []), removeAction(key, `Netzwerkkarte ${key}`)],
    });

    const rows = vm ? qemuRows() : lxcRows();
    for (const key of sortKeys(/^unused\d+$/)) {
      const volid = eff(key);
      rows.push({
        key, label: 'Nicht verwendete Disk', sub: key, icon: 'disk', value: mono(volid),
        actions: [{ label: vm ? 'Anhängen' : 'Einbinden', icon: 'link', onClick: () => attachUnused(key, volid) }, { label: 'Endgültig löschen', icon: 'trash', danger: true, onClick: () => deleteUnused(key, volid) }],
      });
    }
    return rows;

    function qemuRows() {
      const balloon = eff('balloon');
      const s = Number(eff('sockets') || 1);
      const c = Number(eff('cores') || 1);
      const option = (key, label, fallback, fmt, ...args) => ({ ...view(key, fmt, fallback), label, icon: key === 'vga' ? 'vm' : 'settings', actions: edit(() => editSelect(key, label, ...args)) });
      return [
        {
          key: 'memory', label: 'Arbeitsspeicher', icon: 'memory', pending: isPending('memory', 'balloon'), actions: edit(editQemuMemory),
          value: `${mib(props('memory', 'current').current || 512)}${balloon === '0' ? ' · Ballooning aus' : balloon ? ` · min. ${mib(balloon)}` : ''}`,
        },
        {
          key: 'cpu', label: 'Prozessoren', icon: 'cpu', pending: isPending('sockets', 'cores', 'cpu', 'cpulimit', 'cpuunits', 'numa'), actions: edit(editCpu),
          value: `${s * c} vCPU (${s} Sockel × ${c} Kerne) · ${props('cpu', 'cputype').cputype || 'kvm64'}${Number(eff('cpulimit')) ? ` · Limit ${eff('cpulimit')}` : ''}`,
        },
        option('bios', 'BIOS', 'SeaBIOS (Standard)', (v) => (v === 'ovmf' ? 'OVMF (UEFI)' : 'SeaBIOS (Standard)'), [['seabios', 'SeaBIOS'], ['ovmf', 'OVMF (UEFI)']], undefined, 'Für UEFI wird zusätzlich eine EFI-Disk benötigt.'),
        option('machine', 'Maschinentyp', 'i440fx (Standard)', String, [['q35', 'q35 (modern, PCIe)'], ['pc', 'i440fx']], 'Standard (i440fx)'),
        option('scsihw', 'SCSI-Controller', 'lsi (Standard)', String, SCSI_HW, 'Standard (LSI)'),
        option('vga', 'Display', 'Standard', String, VGA, 'Standard'),
        ...sortKeys(DISK_RE).map(driveRow),
        ...['efidisk0', 'tpmstate0'].filter((key) => entries.has(key)).map((key) => {
          const label = key === 'efidisk0' ? 'EFI-Disk' : 'TPM-Status';
          return { ...view(key, (v) => parsePropString(v, 'file').file), label, sub: key, icon: 'lock', actions: [removeAction(key, label)] };
        }),
        ...sortKeys(/^net\d+$/).map((key) => nicRow(key, (v) => {
          const n = parseQemuNet(v);
          return spaced(strong(n.bridge || '–'), `· ${n.model}`, n.tag && `· VLAN ${n.tag}`, '·', mono(n.macaddr || ''), on(n.firewall) && badge('Firewall', 'success'), on(n.link_down) && badge('getrennt', 'warning'));
        })),
        ...sortKeys(/^(serial|usb|hostpci|parallel)\d+$|^(rng0|audio0|watchdog|ivshmem)$/).map((key) => {
          const label = { serial: 'Serielle Schnittstelle', usb: 'USB-Gerät', hostpci: 'PCI-Gerät' }[key.replace(/\d+$/, '')] || key;
          return { ...view(key, String), label, sub: key, icon: key.startsWith('serial') ? 'terminal' : 'link', actions: [removeAction(key, label)] };
        }),
      ];
    }

    function driveRow(key) {
      const drive = props(key, 'file');
      if (isCloudInit(drive.file)) {
        return {
          ...view(key, (v) => parsePropString(v, 'file').file), label: 'Cloud-Init-Laufwerk', sub: key, icon: 'cloud',
          actions: [{ label: 'Konfigurieren', icon: 'edit', onClick: () => { location.hash = guestUrl(inst.g(), 'cloudinit'); } }, removeAction(key, 'Cloud-Init-Laufwerk')],
        };
      }
      if (drive.media === 'cdrom') {
        return {
          ...view(key, (v) => { const { file } = parsePropString(v, 'file'); return file && file !== 'none' ? `ISO: ${volName(file)}` : 'Kein Medium'; }),
          label: 'CD/DVD-Laufwerk', sub: key, icon: 'disc',
          actions: [{ label: 'Medium wechseln', icon: 'disc', onClick: () => changeIso(key) }, removeAction(key, 'CD/DVD-Laufwerk')],
        };
      }
      return {
        ...view(key, (v) => {
          const p = parsePropString(v, 'file');
          return spaced(strong(diskSize(p)), '·', mono(p.file), p.discard === 'on' && badge('discard'), on(p.ssd) && badge('ssd'), on(p.iothread) && badge('iothread'),
            p.cache && badge(`cache=${p.cache}`), off(p.backup) && badge('kein Backup', 'warning'));
        }),
        label: 'Festplatte', sub: key, icon: 'disk',
        actions: [...diskActions(key, drive, true), 'sep', { label: 'Trennen', icon: 'x', danger: true, onClick: () => detach(key, `Festplatte ${key}`) }],
      };
    }

    function lxcRows() {
      return [
        { key: 'memory', label: 'Arbeitsspeicher', icon: 'memory', value: `${mib(eff('memory') || 512)} · Swap ${mib(eff('swap') ?? 512)}`, pending: isPending('memory', 'swap'), actions: edit(editLxcMemory) },
        {
          key: 'cores', label: 'Prozessoren', icon: 'cpu', pending: isPending('cores', 'cpulimit', 'cpuunits'), actions: edit(editCpu),
          value: `${eff('cores') ? `${eff('cores')} Kerne` : 'Alle Kerne'}${Number(eff('cpulimit')) ? ` · Limit ${eff('cpulimit')}` : ''}${eff('cpuunits') ? ` · Gewichtung ${eff('cpuunits')}` : ''}`,
        },
        ...sortKeys(/^(rootfs|mp\d+)$/).sort((a, b) => (b === 'rootfs') - (a === 'rootfs')).map((key) => {
          const root = key === 'rootfs';
          const volume = props(key, 'volume');
          return {
            ...view(key, (v) => {
              const p = parsePropString(v, 'volume');
              return spaced(strong(diskSize(p)), '·', mono(p.volume), p.mp && `→ ${p.mp}`, !root && !on(p.backup) && badge('kein Backup', 'warning'));
            }),
            label: root ? 'Root-Dateisystem' : `Mountpoint ${volume.mp || ''}`, sub: key, icon: 'disk',
            actions: [...diskActions(key, volume), ...(root ? [] : ['sep', { label: 'Trennen', icon: 'x', danger: true, onClick: () => detach(key, `Mountpoint ${key}`) }])],
          };
        }),
        ...sortKeys(/^net\d+$/).map((key) => nicRow(key, (v) => {
          const n = parsePropString(v);
          return spaced(strong(`${n.name || key} → ${n.bridge || '–'}`), n.tag && `· VLAN ${n.tag}`, `· IPv4: ${n.ip || 'keine'}${n.gw ? ` (GW ${n.gw})` : ''}`, n.ip6 && `· IPv6: ${n.ip6}`, on(n.firewall) && badge('Firewall', 'success'));
        })),
        { key: 'dns', label: 'DNS', icon: 'globe', value: `Server: ${eff('nameserver') || 'vom Host'} · Suchdomäne: ${eff('searchdomain') || 'vom Host'}`, pending: isPending('nameserver', 'searchdomain'), actions: edit(editLxcDns) },
      ];
    }
  }

  const load = () => table.load(async () => {
    const list = (await api.get(`${base}/pending`)) || [];
    entries = new Map(list.map((e) => [e.key, e]));
    const changed = list.filter((e) => e.pending !== undefined || e.delete).map((e) => e.key);
    mount(alertHost, changed.length ? h('div', { class: 'mb-16' }, alertBox('warning',
      `Folgende Änderungen sind ausstehend und werden erst nach einem Neustart der Instanz wirksam: ${changed.join(', ')}.`,
      'Ausstehende Änderungen',
      [
        inst.status.status === 'running' ? btn('Jetzt neu starten', { size: 'sm', icon: 'restart', onClick: async () => { await powerAction(inst.g(), 'reboot'); await load(); } }) : null,
        btn('Änderungen verwerfen', { size: 'sm', onClick: async () => { await put({ revert: changed.join(',') }); toastOk('Änderungen verworfen'); } }),
      ])) : null);
    return buildRows();
  });

  const addItems = vm ? [
    { label: 'Festplatte', icon: 'disk', onClick: addQemuDisk },
    { label: 'Netzwerkkarte', icon: 'network', onClick: () => nicDialog() },
    { label: 'CD/DVD-Laufwerk', icon: 'disc', onClick: addCdrom },
    { label: 'Cloud-Init-Laufwerk', icon: 'cloud', onClick: async () => { if (await addCloudInitDrive(inst, (k) => entries.has(k))) await load(); } },
    { label: 'Serielle Schnittstelle', icon: 'terminal', onClick: addSerial },
  ] : [
    { label: 'Mountpoint', icon: 'disk', onClick: addLxcMount },
    { label: 'Netzwerkkarte', icon: 'network', onClick: () => nicDialog() },
  ];

  mount(el, alertHost, card({
    title: 'Ressourcen',
    subtitle: vm ? 'Virtuelle Hardware der VM' : 'Ressourcen und Volumes des Containers',
    actions: [refreshBtn(load), menuButton('Hinzufügen', addItems, { icon: 'plus', kind: 'primary', size: 'sm' })],
    body: table.el, flush: true,
  }));
  await load();
  return { onConfig: load };
}

/** First free slot for a CD drive, `preferred` ones first. */
function freeDrive(used, preferred) {
  const key = [...preferred, ...Array.from({ length: BUS_MAX.sata }, (_x, i) => `sata${i}`)].find((k) => !used(k));
  if (!key) throw new Error('Kein freier IDE/SATA-Steckplatz');
  return key;
}

async function addCloudInitDrive(inst, used) {
  const key = freeDrive(used, ['ide2', 'ide0', 'ide1', 'ide3']);
  const ok = await formDialog({
    title: 'Cloud-Init-Laufwerk hinzufügen', icon: 'cloud', submitText: 'Hinzufügen', done: 'Cloud-Init-Laufwerk hinzugefügt',
    intro: 'Cloud-Init konfiguriert Benutzer, SSH-Schlüssel und Netzwerk beim Start. Das Gastsystem muss cloud-init installiert haben (z. B. offizielle Cloud-Images).',
    fields: [{ name: 'storage', label: 'Speicher', type: 'select', options: () => storageOptions(inst.node, 'images'), required: true }],
    onSubmit: (v) => run(api.post(`${inst.base}/config`, { [key]: `${v.storage}:cloudinit` }), 'Cloud-Init-Laufwerk erstellen'),
  });
  if (ok) await inst.refresh();
  return ok;
}

/* ------------------------------------------------------------------------
   Cloud-Init tab
   ------------------------------------------------------------------------ */
export function cloudInitTab(el, inst) {
  const { base } = inst;

  const render = () => {
    const c = inst.config;
    const drive = Object.keys(c).find((k) => DISK_RE.test(k) && isCloudInit(c[k]));
    if (!drive) {
      mount(el, card({
        body: emptyState({
          icon: 'cloud', title: 'Kein Cloud-Init-Laufwerk',
          text: 'Mit Cloud-Init werden Benutzer, Passwort, SSH-Schlüssel und Netzwerk automatisch beim Start der VM konfiguriert. Voraussetzung ist ein Gastsystem mit installiertem cloud-init.',
          action: btn('Cloud-Init-Laufwerk hinzufügen', { kind: 'primary', icon: 'plus', onClick: async () => { if (await addCloudInitDrive(inst, (k) => k in c)) render(); } }),
        }),
      }));
      return;
    }
    const nets = Object.keys(c).filter((k) => /^net\d+$/.test(k)).sort(byNumber);
    const suffix = (net) => `_${net.slice(3)}`;
    const form = createForm([
      { type: 'section', label: 'Zugang' },
      { name: 'ciuser', label: 'Benutzername', optional: true, placeholder: 'Standard des Images (z. B. debian, ubuntu)', half: true },
      { name: 'cipassword', label: 'Passwort', type: 'password', optional: true, placeholder: c.cipassword ? 'gesetzt – leer lassen zum Beibehalten' : 'kein Passwort', half: true },
      {
        name: 'sshkeys', label: 'Öffentliche SSH-Schlüssel', type: 'custom',
        render: (_f, init) => sshKeysControl(init),
        validate: (v) => { const bad = parseSshKeys(v).find((l) => !validSshKey(l)); return bad ? `Ungültiger Schlüssel: ${bad.slice(0, 40)} …` : null; },
      },
      { name: 'ciupgrade', type: 'checkbox', label: 'Paket-Updates beim ersten Start installieren' },
      { type: 'section', label: 'Netzwerk' },
      ...nets.flatMap((net) => {
        const nic = parseQemuNet(c[net]);
        const f = ipFields(parsePropString(c[`ipconfig${net.slice(3)}`]), suffix(net));
        return [
          { type: 'info', content: h('div', { class: 'strong' }, `${net} · ${nic.bridge || ''}${nic.tag ? ` · VLAN ${nic.tag}` : ''}`) },
          { ...f.v4, half: true }, { ...f.v6, half: true }, f.ip, f.gw, f.ip6, f.gw6,
        ];
      }),
      nets.length ? null : { type: 'info', content: h('div', { class: 'muted' }, 'Die VM hat keine Netzwerkkarte.') },
      { name: 'nameserver', label: 'DNS-Server', optional: true, placeholder: 'vom Host übernehmen', half: true },
      { name: 'searchdomain', label: 'Suchdomäne', optional: true, placeholder: 'vom Host übernehmen', half: true },
      c.cicustom ? { type: 'info', content: alertBox('info', `Benutzerdefinierte Cloud-Init-Dateien aktiv: ${c.cicustom}`) } : null,
    ], { ciuser: c.ciuser, sshkeys: decodeSshKeys(c.sshkeys), ciupgrade: !off(c.ciupgrade), nameserver: c.nameserver, searchdomain: c.searchdomain });
    const errBox = h('div', { class: 'hidden mb-alert' });

    const save = async () => {
      errBox.classList.add('hidden');
      if (!form.validate()) return;
      const v = form.getValues();
      try {
        await api.put(`${base}/config`, {
          ...updateParams({
            ciuser: v.ciuser, nameserver: v.nameserver, searchdomain: v.searchdomain, ciupgrade: v.ciupgrade,
            sshkeys: parseSshKeys(v.sshkeys).length ? encodeSshKeys(v.sshkeys) : '',
            ...Object.fromEntries(nets.map((net) => [`ipconfig${net.slice(3)}`, buildPropString(ipConfig(v, suffix(net)))])),
          }, c),
          cipassword: v.cipassword || undefined, // stays unchanged when left empty
        });
        await inst.refresh();
        toastOk('Cloud-Init gespeichert', `Die Änderungen werden beim nächsten ${inst.status.status === 'running' ? 'Neustart' : 'Start'} übernommen.`);
        render();
      } catch (e) {
        form.setErrors(e.errors);
        mount(errBox, alertBox('danger', errorText(e)));
        errBox.classList.remove('hidden');
      }
    };

    mount(el, card({
      title: 'Cloud-Init',
      subtitle: `Laufwerk ${drive} · ${parsePropString(c[drive], 'file').file}`,
      actions: [
        btn('Benutzerdaten anzeigen', {
          size: 'sm', icon: 'file',
          onClick: async () => infoDialog({ title: 'Cloud-Init Benutzerdaten', size: 'lg', body: h('pre', { class: 'code-block' }, await api.get(`${base}/cloudinit/dump`, { type: 'user' })) }),
        }),
        btn('Image neu generieren', { size: 'sm', icon: 'refresh', onClick: async () => { await api.put(`${base}/cloudinit`); toastOk('Cloud-Init-Image neu generiert'); } }),
      ],
      body: h('div', null, errBox, form.el),
      footer: [h('span', { class: 'small' }, 'Änderungen werden beim nächsten Start der VM angewendet.'), btn('Speichern', { kind: 'primary', icon: 'check', onClick: save })],
    }));
  };
  render();
}
