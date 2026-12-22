// Shared, polled data: cluster resources, guest IPs, running tasks

import { api, cloud, waitTask, errorText, setContext, context } from './api.js';
import { enc, isUpid, parseUPID, sortBy, taskTitle } from './util.js';
import { btn, toast } from './ui.js';

/* ------------------------------------------------------------------------
   App config (brand, flavors) from the backend
   ------------------------------------------------------------------------ */
export const appConfig = { brand: 'PVE Cloud', version: '', flavors: [], setup: false };

export async function loadAppConfig() {
  Object.assign(appConfig, await cloud.get('/cloud/config.json').catch(() => null)); // else: defaults
}

/* ------------------------------------------------------------------------
   Inventory of the appliance: connected clusters / hosts
   ------------------------------------------------------------------------ */
// Only scope displayed rows. Provisioning and migration need the full inventory.
export const hostView = {
  node: '',
  rows(data) {
    return this.node ? (data || []).filter((row) => row.node === this.node) : (data || []);
  },
};

export const inventory = { connections: [] };

export async function loadConnections() {
  inventory.connections = (await cloud.get('/cloud/connections').catch(() => null)) || [];
  const saved = localStorage.getItem('pvecloud-host-view');
  hostView.node = inventory.connections.some((c) => c.id === context.id && c.nodes?.some((n) => n.node === saved)) ? saved : '';
  setContext(context.id, inventory.connections.map((c) => ({ id: c.id, name: c.name, kind: c.kind })));
}

/** Connection a node belongs to (from the resources of the inventory). */
export function connectionOfNode(node) {
  return resources.nodes().find((n) => n.node === node)?.connection || null;
}

/** Request options that address the connection of a node (default: the selected connection). */
export function connOpts(node) {
  const connection = connectionOfNode(node);
  return connection ? { connection } : {};
}

/* ------------------------------------------------------------------------
   Tenants ("Mandanten"): context of the logged-in user
   ------------------------------------------------------------------------ */
export const TENANT_ROLES = {
  admin: { label: 'Administrator', text: 'Instanzen verwalten und Benutzer des Mandanten verwalten' },
  member: { label: 'Benutzer', text: 'Instanzen erstellen, ändern, bedienen und löschen' },
  viewer: { label: 'Lesezugriff', text: 'Instanzen und Verbrauch ansehen' },
};

export const tenancy = { operator: false, membership: [], tenants: [] };

export async function loadTenancy() {
  Object.assign(tenancy, { operator: false, membership: [], tenants: [] }, await cloud.get('/cloud/tenants').catch(() => null));
}

export function tenantById(id) {
  return tenancy.tenants.find((t) => t.id === id) || null;
}

/** Tenant a pool belongs to (the tenant's pool or one of its sub-pools). */
export function tenantOfPool(pool) {
  if (!pool) return null;
  return tenancy.tenants.find((t) => pool === t.id || pool.startsWith(`${t.id}/`)) || null;
}

/** The tenant the user belongs to ({ tenant, role }) – null for operators and users without tenant. */
export function myTenant() {
  if (tenancy.operator || !tenancy.membership.length) return null;
  const m = tenancy.membership[0];
  const t = tenantById(m.tenant);
  return t ? { tenant: t, role: m.role } : null;
}

/* ------------------------------------------------------------------------
   Cluster resources (polled while subscribed)
   ------------------------------------------------------------------------ */
const POLL_MS = 5000;
const listeners = new Set();
let resData = null;
let resTimer = null;
let resInflight = null;

function fetchResources() {
  resInflight = resInflight || api.get('/cluster/resources')
    .then((d) => { resData = d || []; listeners.forEach((fn) => { try { fn(resData); } catch (e) { console.error(e); } }); return resData; })
    .finally(() => { resInflight = null; });
  return resInflight;
}

export const resources = {
  get data() { return resData; },
  /** New data – not the answer of a request that was already on its way. */
  async refresh() {
    await resInflight?.catch(() => {});
    return fetchResources();
  },
  /** Refresh in the background. */
  touch() { this.refresh().catch(() => {}); },
  async load() { return resData || fetchResources(); },
  subscribe(fn) {
    listeners.add(fn);
    if (resData) fn(resData);
    if (!resTimer) {
      resTimer = setInterval(() => { if (document.visibilityState === 'visible') fetchResources().catch(() => {}); }, POLL_MS);
      fetchResources().catch(() => {});
    }
    return () => {
      listeners.delete(fn);
      if (!listeners.size) { clearInterval(resTimer); resTimer = null; }
    };
  },
  guests(d = resData) { return (d || []).filter((r) => r.type === 'qemu' || r.type === 'lxc'); },
  nodes(d = resData) { return (d || []).filter((r) => r.type === 'node'); },
  onlineNodes(d) { return sortBy(this.nodes(d).filter((n) => n.status === 'online'), (n) => n.node); },
  storages(d = resData) { return (d || []).filter((r) => r.type === 'storage'); },
  pools(d = resData) { return (d || []).filter((r) => r.type === 'pool'); },
  /** Guest by VMID within `scope` ({ node, connection, type }); null if there is none or the ID is ambiguous. */
  guest(vmid, scope = {}, d = resData) {
    const matches = this.guests(d).filter((r) => Number(r.vmid) === Number(vmid)
      && Object.entries(scope).every(([k, v]) => !v || r[k] === v));
    return matches.length === 1 ? matches[0] : null;
  },
};

document.addEventListener('visibilitychange', () => {
  if (document.visibilityState === 'visible' && resTimer) fetchResources().catch(() => {});
});

/** Names of the online hosts (of one connection). */
export async function onlineNodes(connection) {
  const nodes = resources.onlineNodes(await resources.load());
  return nodes.filter((n) => !connection || n.connection === connection).map((n) => n.node);
}

/* ------------------------------------------------------------------------
   Guest IP addresses (guest agent / LXC interfaces), cached
   ------------------------------------------------------------------------ */
const ipCache = new Map();
const ipQueue = [];
let ipActive = 0;
const IP_TTL = 60000;
const IP_FAIL_TTL = 180000;
const ipListeners = new Set();
const ipKey = (g) => `${g.node}/${g.type}/${g.vmid}`;

function extractIps(ifaces) {
  const ips = (ifaces || []).filter((nic) => nic && !/^(lo|docker|veth|br-|virbr|cni|flannel|cali)/.test(nic.name || ''))
    .flatMap((nic) => (nic['ip-addresses'] || []).length ? nic['ip-addresses'].map((a) => a['ip-address']) : [nic.inet, nic.inet6])
    .filter(Boolean).map((ip) => String(ip).split('/')[0])
    .filter((ip) => !/^(127\.|::1$|fe80)/i.test(ip));
  return [...new Set(ips)].sort((a, b) => a.includes(':') - b.includes(':'));
}

function staticIps(cfg) {
  const out = [];
  for (const [k, v] of Object.entries(cfg || {})) {
    if (!/^ipconfig\d+$/.test(k)) continue;
    for (const part of String(v).split(',')) {
      const [pk, pv] = part.split('=');
      if ((pk === 'ip' || pk === 'ip6') && pv && !['dhcp', 'auto', 'manual'].includes(pv)) out.push(pv.split('/')[0]);
    }
  }
  return out;
}

const guestPath = (g) => `/nodes/${enc(g.node)}/${g.type}/${g.vmid}`;

async function fetchGuestNics(g) {
  if (g.type === 'lxc') return api.get(`${guestPath(g)}/interfaces`, null, { noAuthHandler: true });
  return (await api.get(`${guestPath(g)}/agent/network-get-interfaces`, null, { noAuthHandler: true }))?.result;
}

export async function fetchGuestIps(g) {
  try {
    return extractIps(await fetchGuestNics(g));
  } catch (e) {
    if (g.type === 'lxc') throw e;
    // No guest agent: fall back to static cloud-init addresses
    const ips = staticIps(await api.get(`${guestPath(g)}/config`, null, { noAuthHandler: true }).catch(() => null));
    if (ips.length) return ips;
    throw e;
  }
}

/** Addresses of one network card, [] if they are unknown. */
export async function fetchNicIps(g, mac) {
  const nics = await fetchGuestNics(g).catch(() => null);
  return extractIps((nics || []).filter((nic) => String(nic['hardware-address'] || nic.hwaddr).toLowerCase() === mac.toLowerCase()));
}

function pumpIps() {
  while (ipActive < 3 && ipQueue.length) {
    const g = ipQueue.shift();
    ipActive++;
    fetchGuestIps(g).then((ips) => ({ ips, ok: true }), () => ({ ips: [], ok: false })).then((e) => {
      ipCache.set(ipKey(g), { ...e, ts: Date.now() });
      ipActive--;
      ipListeners.forEach((fn) => fn());
      pumpIps();
    });
  }
}

export function guestIps(g) {
  return ipCache.get(ipKey(g))?.ips || null;
}

export function requestIps(guests) {
  const now = Date.now();
  for (const g of guests) {
    if (g.status !== 'running' || g.template) continue;
    const e = ipCache.get(ipKey(g));
    if (e && (e.pending || now - e.ts < (e.ok ? IP_TTL : IP_FAIL_TTL))) continue;
    ipCache.set(ipKey(g), { ips: e ? e.ips : [], pending: true });
    ipQueue.push(g);
  }
  pumpIps();
}

export function onIpUpdate(fn) {
  ipListeners.add(fn);
  return () => ipListeners.delete(fn);
}

/* ------------------------------------------------------------------------
   Task tracking (started in this session) + cluster task list
   ------------------------------------------------------------------------ */
const taskListeners = new Set();
let clusterTasks = [];
let taskTimer = null;
let openTaskLog = null; // set by views/tasks.js to avoid circular imports

export function setTaskLogOpener(fn) { openTaskLog = fn; }
export function showTaskLog(upid) { if (openTaskLog) openTaskLog(upid); }

export async function refreshClusterTasks() {
  try {
    clusterTasks = (await api.get('/cluster/tasks')) || [];
    clusterTasks.sort((a, b) => (b.starttime || 0) - (a.starttime || 0));
    taskListeners.forEach((fn) => fn(clusterTasks));
  } catch { /* next poll */ }
}

export function onTasks(fn) {
  taskListeners.add(fn);
  fn(clusterTasks);
  if (!taskTimer) {
    taskTimer = setInterval(() => { if (document.visibilityState === 'visible') refreshClusterTasks(); }, 8000);
    refreshClusterTasks();
  }
  return () => {
    taskListeners.delete(fn);
    if (!taskListeners.size) { clearInterval(taskTimer); taskTimer = null; }
  };
}

/**
 * Follows a task started by the user: toast on completion, refreshed resources.
 * Resolves to false if the task failed; true also if there was no task (the call was synchronous).
 */
export async function trackTask(upid, { title, quietSuccess = false } = {}) {
  if (!isUpid(upid)) {
    resources.touch();
    return true;
  }
  const label = title || taskTitle(parseUPID(upid));
  const logBtn = (text) => [btn(text, { kind: 'link', size: 'xs', onClick: () => showTaskLog(upid) })];
  setTimeout(refreshClusterTasks, 300);
  try {
    const st = await waitTask(upid);
    const warnings = String(st.exitstatus).startsWith('WARNINGS');
    if (!quietSuccess) toast({ kind: warnings ? 'warning' : 'success', title: `${label} abgeschlossen`, text: warnings ? st.exitstatus : null, actions: logBtn('Protokoll') });
    return true;
  } catch (e) {
    toast({ kind: 'error', title: `${label} fehlgeschlagen`, text: errorText(e), actions: logBtn('Protokoll anzeigen') });
    return false;
  } finally {
    resources.touch();
    refreshClusterTasks();
  }
}
