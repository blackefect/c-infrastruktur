// Formatting & parsing helpers

const nf = (d) => new Intl.NumberFormat('de-DE', { maximumFractionDigits: d, minimumFractionDigits: 0 });
const NF = [nf(0), nf(1), nf(2)];

const noNumber = (n) => n === null || n === undefined || Number.isNaN(Number(n));

export function num(n, digits = 0) {
  if (noNumber(n)) return '–';
  return NF[Math.min(digits, 2)].format(Number(n));
}

export function fmtBytes(n, digits = 1) {
  if (noNumber(n)) return '–';
  n = Number(n);
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
  let i = 0;
  while (Math.abs(n) >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  const d = i === 0 ? 0 : (Math.abs(n) >= 100 ? 0 : digits);
  return `${num(n, d)} ${units[i]}`;
}

export const fmtRate = (n) => (noNumber(n) ? '–' : `${fmtBytes(n)}/s`);

export const fmtPct = (frac, digits = 1) => (noNumber(frac) ? '–' : `${num(frac * 100, digits)} %`);

export function fmtUptime(sec) {
  sec = Number(sec || 0);
  if (!sec) return '–';
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  if (d > 0) return `${d} T ${h} Std`;
  if (h > 0) return `${h} Std ${m} Min`;
  if (m > 0) return `${m} Min`;
  return `${sec} s`;
}

export function fmtDuration(sec) {
  sec = Math.max(0, Math.round(Number(sec || 0)));
  const h = Math.floor(sec / 3600);
  const m = Math.floor((sec % 3600) / 60);
  const s = sec % 60;
  if (h) return `${h}h ${m}m ${s}s`;
  if (m) return `${m}m ${s}s`;
  return `${s}s`;
}

const dtf = new Intl.DateTimeFormat('de-DE', { dateStyle: 'medium', timeStyle: 'short' });
const dtfShort = new Intl.DateTimeFormat('de-DE', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });
const dfmt = new Intl.DateTimeFormat('de-DE', { dateStyle: 'medium' });

export function fmtDate(epoch, short = false) {
  if (!epoch) return '–';
  const d = new Date(Number(epoch) * 1000);
  return (short ? dtfShort : dtf).format(d);
}

export function fmtDay(epoch) {
  if (!epoch) return '–';
  return dfmt.format(new Date(Number(epoch) * 1000));
}

export function fmtRelative(epoch) {
  if (!epoch) return '–';
  const diff = Date.now() / 1000 - Number(epoch);
  if (diff < 0) {
    const f = -diff;
    if (f < 3600) return `in ${Math.max(1, Math.round(f / 60))} Min`;
    if (f < 86400) return `in ${Math.round(f / 3600)} Std`;
    return `in ${Math.round(f / 86400)} T`;
  }
  if (diff < 45) return 'gerade eben';
  if (diff < 3600) return `vor ${Math.max(1, Math.round(diff / 60))} Min`;
  if (diff < 86400) return `vor ${Math.round(diff / 3600)} Std`;
  if (diff < 86400 * 30) return `vor ${Math.round(diff / 86400)} T`;
  return fmtDay(epoch);
}

/** Path segments of requests and links. */
export const enc = encodeURIComponent;

const isEmpty = (v) => v === undefined || v === null || v === '';

/** Parameters of an edit form: empty values are left out – and deleted if `current` has them. */
export function updateParams(values, current) {
  const out = Object.fromEntries(Object.entries(values).filter(([, v]) => !isEmpty(v)));
  const del = Object.keys(values).filter((k) => isEmpty(values[k]) && !isEmpty((current || {})[k]));
  if (del.length) out.delete = del.join(',');
  return out;
}

export const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export function debounce(fn, ms = 200) {
  let t;
  return (...args) => { clearTimeout(t); t = setTimeout(() => fn(...args), ms); };
}

export function uniq(arr) { return [...new Set(arr)]; }

export function sortBy(arr, fn) {
  return [...arr].sort((a, b) => {
    const x = fn(a); const y = fn(b);
    if (typeof x === 'number' && typeof y === 'number') return x - y;
    return String(x ?? '').localeCompare(String(y ?? ''), 'de', { numeric: true });
  });
}

/** Sum of fn over a list; missing values count as 0. */
export const sumBy = (list, fn) => list.reduce((n, x) => n + (Number(fn(x)) || 0), 0);

export function groupBy(arr, fn) {
  const out = new Map();
  for (const x of arr) {
    const k = fn(x);
    if (!out.has(k)) out.set(k, []);
    out.get(k).push(x);
  }
  return out;
}

/** Parses a PVE property string like "virtio=AA:BB,bridge=vmbr0,firewall=1". */
export function parsePropString(str, defaultKey) {
  const out = {};
  if (str === undefined || str === null) return out;
  if (typeof str === 'object') return { ...str }; // some answers contain the parsed form
  String(str).split(',').forEach((part, idx) => {
    if (part === '') return;
    const eq = part.indexOf('=');
    if (eq === -1) {
      if (defaultKey && idx === 0) out[defaultKey] = part;
      else out[part] = '1';
    } else {
      out[part.slice(0, eq)] = part.slice(eq + 1);
    }
  });
  return out;
}

/** Builds a PVE property string; defaultKey value is written first without key. */
export function buildPropString(obj, defaultKey) {
  const parts = [];
  if (defaultKey && obj[defaultKey] !== undefined && obj[defaultKey] !== '') parts.push(String(obj[defaultKey]));
  for (const [k, v] of Object.entries(obj)) {
    if (k === defaultKey || v === undefined || v === null || v === '') continue;
    parts.push(`${k}=${typeof v === 'boolean' ? (v ? 1 : 0) : v}`);
  }
  return parts.join(',');
}

const NIC_MODELS = ['virtio', 'e1000', 'e1000e', 'rtl8139', 'vmxnet3', 'ne2k_pci', 'pcnet', 'i82551', 'i82557b', 'i82559er', 'ne2k_isa', 'e1000-82540em', 'e1000-82544gc', 'e1000-82545em'];

/** Parses a qemu netX value: "virtio=BC:24:11:00:00:01,bridge=vmbr0,firewall=1" */
export function parseQemuNet(str) {
  const p = parsePropString(str);
  const out = { ...p };
  for (const m of NIC_MODELS) {
    if (p[m] !== undefined) { out.model = m; out.macaddr = p[m] === '1' ? '' : p[m]; delete out[m]; }
  }
  if (p.model) out.model = p.model;
  return out;
}

export function buildQemuNet(o) {
  const parts = [o.macaddr ? `${o.model || 'virtio'}=${o.macaddr}` : (o.model || 'virtio')];
  for (const [k, v] of Object.entries(o)) {
    if (['model', 'macaddr'].includes(k) || v === undefined || v === null || v === '' || v === false) continue;
    parts.push(`${k}=${v === true ? 1 : v}`);
  }
  return parts.join(',');
}

export const isUpid = (v) => typeof v === 'string' && v.startsWith('UPID:');

/** Parses "UPID:node:pid:pstart:starttime:type:id:user:" */
export function parseUPID(upid) {
  const p = String(upid || '').split(':');
  if (p.length < 8 || p[0] !== 'UPID') return { node: null };
  return {
    node: p[1], pid: parseInt(p[2], 16), pstart: parseInt(p[3], 16), starttime: parseInt(p[4], 16),
    type: p[5], id: p[6], user: p[7],
  };
}

const TASK_LABELS = {
  qmstart: 'VM starten', qmstop: 'VM stoppen', qmshutdown: 'VM herunterfahren', qmreboot: 'VM neu starten', qmreset: 'VM zurücksetzen',
  qmsuspend: 'VM anhalten', qmresume: 'VM fortsetzen', qmpause: 'VM pausieren', qmcreate: 'VM erstellen', qmclone: 'VM klonen',
  qmdestroy: 'VM löschen', qmigrate: 'VM migrieren', qmsnapshot: 'Snapshot erstellen', qmrollback: 'Snapshot zurücksetzen',
  qmdelsnapshot: 'Snapshot löschen', qmtemplate: 'In Vorlage umwandeln', qmrestore: 'VM wiederherstellen', qmmove: 'Disk verschieben',
  qmconfig: 'VM-Konfiguration', qmresize: 'Disk vergrößern', qmimport: 'Disk importieren', qmrrestore: 'VM wiederherstellen',
  vzstart: 'Container starten', vzstop: 'Container stoppen', vzshutdown: 'Container herunterfahren', vzreboot: 'Container neu starten',
  vzsuspend: 'Container anhalten', vzresume: 'Container fortsetzen', vzcreate: 'Container erstellen', vzclone: 'Container klonen',
  vzdestroy: 'Container löschen', vzmigrate: 'Container migrieren', vzsnapshot: 'Snapshot erstellen', vzrollback: 'Snapshot zurücksetzen',
  vzdelsnapshot: 'Snapshot löschen', vztemplate: 'In Vorlage umwandeln', vzrestore: 'Container wiederherstellen', vzresize: 'Volume vergrößern',
  move_volume: 'Volume verschieben', vzdump: 'Backup', vncproxy: 'Konsole', vncshell: 'Shell', termproxy: 'Terminal', spiceproxy: 'SPICE-Konsole',
  imgcopy: 'Image kopieren', imgdel: 'Volume löschen', download: 'Download', aptupdate: 'Paketlisten aktualisieren', startall: 'Alle starten',
  stopall: 'Alle stoppen', suspendall: 'Alle anhalten', migrateall: 'Alle migrieren', srvstart: 'Dienst starten', srvstop: 'Dienst stoppen',
  srvrestart: 'Dienst neu starten', srvreload: 'Dienst neu laden', reboot: 'Host neu starten', shutdown: 'Host herunterfahren',
  diskinit: 'Disk initialisieren', wipedisk: 'Disk löschen', zfscreate: 'ZFS-Pool erstellen', lvmcreate: 'LVM erstellen',
  lvmthincreate: 'LVM-Thin erstellen', dircreate: 'Verzeichnis erstellen', acmerenew: 'Zertifikat erneuern', acmenewcert: 'Zertifikat bestellen',
  reloadnetworkall: 'SDN anwenden', 'pull_file': 'Datei laden', prunebackups: 'Backups bereinigen', 'pbs-download': 'PBS-Download',
  'qmcreate-import': 'Import', 'hamigrate': 'HA-Migration', 'hastart': 'HA-Start', 'hastop': 'HA-Stopp', 'auth-realm-sync': 'Realm synchronisieren',
  'auth-realm-sync-test': 'Realm-Sync (Test)', 'vzdump-restore': 'Wiederherstellen', 'pvescheduler': 'Scheduler', 'cephcreatemon': 'Ceph-Monitor',
};

export function taskLabel(type) {
  return TASK_LABELS[type] || type || 'Aufgabe';
}

export function taskTitle(t) {
  const label = taskLabel(t.type);
  return t.id ? `${label} ${t.id}` : label;
}

export function taskStatus(t) {
  if (!t.endtime && (t.status === undefined || t.status === 'running' || t.status === '')) return { kind: 'info', label: 'Läuft', running: true };
  const s = t.status || t.exitstatus || '';
  if (s === 'OK') return { kind: 'ok', label: 'OK' };
  if (String(s).startsWith('WARNINGS')) return { kind: 'warn', label: 'Warnungen' };
  return { kind: 'err', label: 'Fehler' };
}

export function guestName(g) {
  return g.name || `${g.type === 'lxc' ? 'CT' : 'VM'} ${g.vmid}`;
}

export function guestUrl(g, tab) {
  return `#/instance/${enc(g.node)}/${g.type}/${g.vmid}${tab ? `/${tab}` : ''}`;
}

export function splitTags(tags) {
  if (!tags) return [];
  return String(tags).split(/[;, ]+/).filter(Boolean);
}

export const OS_TYPES = [
  ['l26', 'Linux (Kernel 2.6 – 6.x)'],
  ['win11', 'Windows 11 / Server 2022 / 2025'],
  ['win10', 'Windows 10 / Server 2016 / 2019'],
  ['win8', 'Windows 8 / Server 2012'],
  ['win7', 'Windows 7 / Server 2008 R2'],
  ['solaris', 'Solaris'],
  ['other', 'Andere'],
];

export function osLabel(ostype) {
  const f = OS_TYPES.find(([k]) => k === ostype);
  return f ? f[1] : (ostype || '–');
}

export const CPU_TYPES = [
  ['x86-64-v2-AES', 'x86-64-v2-AES (Standard)'],
  ['x86-64-v3', 'x86-64-v3'],
  ['x86-64-v4', 'x86-64-v4'],
  ['host', 'host (alle Host-Features)'],
  ['kvm64', 'kvm64'],
  ['qemu64', 'qemu64'],
  ['max', 'max'],
];

export function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) return navigator.clipboard.writeText(text);
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  try { document.execCommand('copy'); } finally { ta.remove(); }
  return Promise.resolve();
}

/** Offers text or bytes as a file to save. */
export function download(filename, content, type = 'text/plain') {
  const url = URL.createObjectURL(new Blob([content], { type }));
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

/** volid "local:iso/debian.iso" -> "debian.iso" */
export function volName(volid) {
  const s = String(volid || '');
  const afterColon = s.includes(':') ? s.slice(s.indexOf(':') + 1) : s;
  return afterColon.split('/').pop();
}

export const isIp4 = (v) => /^\d{1,3}(\.\d{1,3}){3}$/.test(v || '') && v.split('.').every((x) => Number(x) <= 255);
export const isIp6 = (v) => /^[0-9a-fA-F:]+$/.test(v || '') && v.split(':').length > 2;

function isCidr(v, isIp, max) {
  const m = /^(.+)\/(\d{1,3})$/.exec(v || '');
  return !!m && isIp(m[1]) && Number(m[2]) <= max;
}
export const isCidr4 = (v) => isCidr(v, isIp4, 32);
export const isCidr6 = (v) => isCidr(v, isIp6, 128);

/** Network address of "a.b.c.d/bits", null if it is none. */
export function ipv4Net(cidr) {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)\/(\d+)$/.exec(cidr || '');
  if (!m) return null;
  const [, a, b, c, d, bits] = m.map(Number);
  const net = bits === 0 ? 0 : (((a << 24) | (b << 16) | (c << 8) | d) & (~0 << (32 - bits))) >>> 0;
  return `${[24, 16, 8, 0].map((sh) => (net >>> sh) & 255).join('.')}/${bits}`;
}

export function parseSshKeys(text) {
  return String(text || '').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
}

export function validSshKey(line) {
  return /^(ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+[A-Za-z0-9+/=]+(\s.*)?$/.test(line);
}

/** PVE wants qemu sshkeys double URL-encoded (value itself must be URI-encoded). */
export function encodeSshKeys(text) {
  return enc(parseSshKeys(text).join('\n') + '\n').replace(/'/g, '%27');
}

export function decodeSshKeys(value) {
  try { return decodeURIComponent(value || '').trim(); } catch { return value || ''; }
}

/** Parses a PVE size string like "32G", "512M", "1T" into bytes. */
export function parseSize(str) {
  const m = /^(\d+(?:\.\d+)?)([KMGT]?)$/i.exec(String(str || '').trim());
  if (!m) return null;
  const mul = { '': 1, K: 1024, M: 1024 ** 2, G: 1024 ** 3, T: 1024 ** 4 }[m[2].toUpperCase()];
  return Math.round(parseFloat(m[1]) * mul);
}

export function bytesToB64(buf) {
  return btoa(Array.from(new Uint8Array(buf), (b) => String.fromCharCode(b)).join(''));
}

export function initials(name) {
  const base = String(name || '?').split('@')[0];
  const parts = base.split(/[._\-\s]+/).filter(Boolean);
  return ((parts[0] || '?')[0] + (parts[1] ? parts[1][0] : '')).toUpperCase();
}
