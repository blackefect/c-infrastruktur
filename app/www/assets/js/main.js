// App bootstrap: session restore, shell, router, global search, task tray

import { h, mount, icon, btn, showMenu, showFloating, closeFloating, closeAllModals, loading, errorBox, emptyState, isDark, setTheme, themeIcon } from './ui.js';
import { session, restoreSession, logout, logoutMessage, onAuthLost, can, context, setContext, onContext } from './api.js';
import { hostView, appConfig, loadAppConfig, resources, onTasks, guestIps, setTaskLogOpener, tenancy, loadTenancy, myTenant, TENANT_ROLES, loadConnections, inventory } from './store.js';
import { renderLogin } from './views/login.js';
import { renderSetupWizard } from './views/setup.js';
import { taskRows } from './views/common.js';
import { enc, guestName, guestUrl, initials, sortBy, taskStatus } from './util.js';

const app = document.getElementById('app');
let contentHost = null;
let navEl = null;
let current = null;

/* ---------------- theme ---------------- */
document.documentElement.dataset.theme = localStorage.getItem('pvecloud-theme')
  || (window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
const toggleTheme = () => setTheme(isDark() ? 'light' : 'dark');

setTaskLogOpener(async (upid) => (await import('./views/tasks.js')).openTaskLog(upid));

/* ---------------- routes ---------------- */
// path → module in views/; ":x" is a parameter, ":x?" an optional one
const ROUTES = Object.entries({
  '/dashboard': 'dashboard',
  '/instances': 'instances',
  '/instances/new': 'create',
  '/instance/:node/:type/:vmid/:tab?': 'instance',
  '/images': 'images',
  '/keys': 'keys',
  '/storage': 'storage',
  '/storage/:node/:storage': 'storage',
  '/pbs': 'pbs',
  '/backups': 'backups',
  '/networks': 'network',
  '/firewall': 'firewall',
  '/pfsense/:id?/:tab?': 'pfsense',
  '/nodes': 'nodes',
  '/node/:node/:tab?': 'nodes',
  '/tasks': 'tasks',
  '/pools': 'pools',
  '/pool/:poolid': 'pools',
  '/tenants': 'tenants',
  '/tenant/:id/:tab?': 'tenants',
  '/iam/:tab?': 'iam',
  '/account': 'account',
  '/connections': 'connections',
  '/connection/:id': 'connections',
  '/appliance/:tab?': 'appliance',
}).map(([path, view]) => [new RegExp(`^${path.replace(/\/:(\w+)\?/g, '(?:/(?<$1>[^/]+))?').replace(/:(\w+)/g, '(?<$1>[^/]+)')}$`), view]);

// Tenant members (customers) see only what concerns their own resources
const isTenantUser = () => !tenancy.operator && tenancy.membership.length > 0;

// `detail`: address of the pages below an entry that do not start with its own path
const NAV = [
  { items: [{ path: '/dashboard', label: 'Übersicht', icon: 'grid' }] },
  {
    section: 'Compute',
    items: [
      { path: '/instances', label: 'Instanzen', icon: 'server', detail: '/instance/' },
      { path: '/images', label: 'Images & Vorlagen', icon: 'layers' },
      { path: '/keys', label: 'SSH-Schlüssel', icon: 'key' },
    ],
  },
  {
    section: 'Speicher',
    items: [
      { path: '/storage', label: 'Speicher & Volumes', icon: 'database', visible: () => !isTenantUser() || can('storage', 'Datastore.Allocate') },
      { path: '/backups', label: 'Backups', icon: 'archive' },
    ],
  },
  {
    section: 'Netzwerk',
    items: [
      { path: '/networks', label: 'Netzwerke', icon: 'network', visible: () => can('nodes', 'Sys.Audit') || can('sdn', 'SDN.Allocate') },
      { path: '/firewall', label: 'Firewall', icon: 'shield', visible: () => can('dc', 'Sys.Audit') },
      { path: '/pfsense', label: 'pfSense', icon: 'shieldcheck', visible: () => can('appliance', 'Sys.Audit') },
    ],
  },
  {
    section: 'Infrastruktur',
    items: [
      { path: '/connections', label: 'Hosts & Cluster', icon: 'globe', detail: '/connection/', visible: () => can('appliance', 'Sys.Audit') },
      { path: '/nodes', label: 'Hosts', icon: 'cpu', detail: '/node/', visible: () => can('nodes', 'Sys.Audit') },
      { path: '/pbs', label: 'Backup Server', icon: 'archive', visible: () => can('appliance', 'Sys.Modify') },
      { path: '/tasks', label: 'Aufgaben', icon: 'activity' },
    ],
  },
  {
    section: 'Verwaltung',
    items: [
      { path: '/tenants', label: 'Mandanten', icon: 'building', detail: '/tenant/', visible: () => tenancy.operator },
      { path: '/tenant/', label: 'Mein Mandant', icon: 'building', visible: () => !!myTenant() },
      { path: '/pools', label: 'Projekte', icon: 'folder', detail: '/pool/', visible: () => !isTenantUser() },
      { path: '/iam', label: 'Zugriff (SSO)', icon: 'users', visible: () => can('access', 'Permissions.Modify') },
      { path: '/appliance', label: 'Appliance', icon: 'settings', visible: () => can('appliance', 'Sys.Audit') },
      { path: '/account', label: 'Mein Konto', icon: 'user' },
    ],
  },
];

const tenantUrl = () => `#/tenant/${enc(myTenant().tenant.id)}`;
const navHref = (it) => (it.path === '/tenant/' ? tenantUrl() : `#${it.path}`);
const isVisible = (it) => !it.visible || it.visible();
const PAGES = () => NAV.flatMap((s) => s.items).concat([
  { path: '/instances/new', label: 'Instanz erstellen', icon: 'plus' },
  { path: '/iam/users', label: 'Benutzer (SSO)', icon: 'user', visible: () => can('access', 'Permissions.Modify') },
  { path: '/iam/groups', label: 'Gruppen (SSO)', icon: 'users', visible: () => can('access', 'Permissions.Modify') },
  { path: '/iam/acl', label: 'Berechtigungen (SSO)', icon: 'lock', visible: () => can('access', 'Permissions.Modify') },
  { path: '/connections?add=1', label: 'Host hinzufügen', icon: 'plus', visible: () => can('appliance', 'Sys.Modify') },
]).filter(isVisible);

function parseHash() {
  const [path, qs] = location.hash.replace(/^#/, '').split('?');
  return { path: !path || path === '/' ? '/dashboard' : path, query: new URLSearchParams(qs || '') };
}

const urlOf = (path, query) => `#${path}${query.size ? `?${query}` : ''}`;

/** Opens a page in place of the current history entry – also the current page again. */
function openPage(path) {
  history.replaceState(null, '', `#${path}`);
  renderRoute();
}

function makeCtx(el, params, query, path) {
  const cleanups = [];
  const ctx = {
    el, params, query, path, alive: true, openPage,
    onCleanup(fn) { cleanups.push(fn); },
    poll(fn, ms) {
      let running = false;
      const run = async () => {
        if (!ctx.alive || running || document.visibilityState !== 'visible') return;
        running = true;
        try { await fn(); } catch (e) { console.warn(e); } finally { running = false; }
      };
      const t = setInterval(run, ms);
      cleanups.push(() => clearInterval(t));
      run();
      return run;
    },
    setTitle(t) { document.title = t ? `${t} · ${appConfig.brand}` : appConfig.brand; },
    setQuery(obj) {
      const q = new URLSearchParams();
      for (const [k, v] of Object.entries(obj || {})) if (v !== null && v !== undefined && v !== '') q.set(k, v);
      history.replaceState(null, '', urlOf(path, q));
      ctx.query = q;
    },
    destroy() {
      ctx.alive = false;
      cleanups.splice(0).forEach((fn) => { try { fn(); } catch (e) { console.warn(e); } });
    },
  };
  return ctx;
}

let lastPath = null;

async function renderRoute() {
  if (!session.username || !contentHost) return;
  const { path, query } = parseHash();
  closeFloating();
  closeAllModals();
  if (current) current.destroy();
  current = null;
  closeMobileNav();
  updateNav(path);
  mount(document.querySelector('.tb-scope'), buildContextSelect());
  const el = h('div', { class: 'content' });
  mount(contentHost, el);
  if (path !== lastPath) window.scrollTo(0, 0);
  lastPath = path;

  const params = {};
  const ctx = makeCtx(el, params, query, path);
  current = ctx;
  ctx.setTitle('');
  const route = ROUTES.find(([re]) => re.test(path));
  if (!route) {
    mount(el, emptyState({ icon: 'alert', title: 'Seite nicht gefunden', text: `Die Adresse „${path}“ existiert nicht.`, action: btn('Zur Übersicht', { kind: 'primary', href: '#/dashboard' }) }));
    return;
  }
  const [re, view] = route;
  el.append(loading());
  try {
    for (const [k, v] of Object.entries(re.exec(path).groups || {})) if (v) params[k] = decodeURIComponent(v);
    const mod = await import(`./views/${view}.js`);
    if (!ctx.alive) return;
    el.replaceChildren();
    await mod.default(ctx);
  } catch (e) {
    console.error(e);
    if (ctx.alive) mount(el, errorBox(e, () => renderRoute()));
  }
}

function updateNav(path) {
  navEl.querySelectorAll('.nav-item').forEach((a) => {
    const { path: own, detail } = a.dataset;
    const active = path === own || path.startsWith(own.endsWith('/') ? own : `${own}/`) || (!!detail && path.startsWith(detail));
    a.classList.toggle('active', active);
    if (active) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  });
}

/* ---------------- shell ---------------- */
// Burger menu: on narrow screens the sidebar slides in over the content,
// on wide screens it is collapsed/expanded (remembered in the browser).
const NAV_KEY = 'pvecloud-nav';
const narrowNav = window.matchMedia('(max-width: 1000px)');
let navToggle = null;
if (localStorage.getItem(NAV_KEY) === 'collapsed') document.body.classList.add('nav-collapsed');

function navVisible() {
  return narrowNav.matches ? document.body.classList.contains('nav-open') : !document.body.classList.contains('nav-collapsed');
}
function syncNavToggle() {
  if (!navToggle) return;
  const open = navVisible();
  navToggle.setAttribute('aria-expanded', String(open));
  navToggle.title = open ? 'Menü ausblenden' : 'Menü einblenden';
}
function closeMobileNav() {
  document.body.classList.remove('nav-open');
  syncNavToggle();
}
function toggleNav() {
  if (narrowNav.matches) {
    document.body.classList.toggle('nav-open');
  } else {
    const collapsed = document.body.classList.toggle('nav-collapsed');
    localStorage.setItem(NAV_KEY, collapsed ? 'collapsed' : 'open');
  }
  syncNavToggle();
  if (narrowNav.matches && navVisible()) (navEl.querySelector('.nav-item.active') || navEl.querySelector('.nav-item')).focus({ preventScroll: true });
}
narrowNav.addEventListener('change', closeMobileNav);
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && document.body.classList.contains('nav-open') && !document.querySelector('.modal-backdrop')) {
    closeMobileNav();
    navToggle?.focus();
  }
});

function buildSidebar() {
  navEl = h('nav', { 'aria-label': 'Hauptnavigation' });
  for (const sec of NAV) {
    const items = sec.items.filter(isVisible);
    if (!items.length) continue;
    if (sec.section) navEl.append(h('div', { class: 'nav-section' }, sec.section));
    for (const it of items) {
      navEl.append(h('a', {
        class: 'nav-item', href: navHref(it), dataset: { path: it.path, detail: it.detail || '' },
        // the current page does not fire hashchange: close the slide-in menu anyway
        onclick: () => { if (narrowNav.matches) closeMobileNav(); },
      }, icon(it.icon, 17), it.label));
    }
  }
  return h('aside', { class: 'sidebar', id: 'sidebar' }, navEl,
    h('div', { class: 'nav-footer' },
      h('div', null, `${appConfig.brand} Appliance ${appConfig.version || ''}`),
      context.list.length ? h('div', { class: 'faint mt-4' }, `${context.list.length} ${context.list.length === 1 ? 'Verbindung' : 'Verbindungen'}`) : null));
}

function buildSearch() {
  const input = h('input', { type: 'search', placeholder: 'Instanzen, IP-Adressen, Hosts, Seiten suchen …', 'aria-label': 'Globale Suche', autocomplete: 'off' });
  const results = h('div', { class: 'search-results hidden', role: 'listbox' });
  const wrap = h('div', { class: 'tb-search' }, icon('search', 15), input, h('kbd', null, '/'), results);
  let items = [];
  let active = 0;
  let fetched = 0;

  const hide = () => results.classList.add('hidden');
  const go = (href) => { hide(); input.value = ''; input.blur(); location.hash = href; };

  function renderResults() {
    const q = input.value.trim().toLowerCase();
    if (!q) { hide(); return; }
    const data = hostView.rows(resources.data);
    const groups = [];
    const has = (text) => String(text || '').toLowerCase().includes(q);
    const group = (title, list, max, item) => { if (list.length) groups.push([title, list.slice(0, max).map(item)]); };
    group('Instanzen', resources.guests(data).filter((g) => [g.name, g.vmid, g.tags, ...(guestIps(g) || [])].some(has)), 8, (g) => ({
      href: guestUrl(g), icon: g.type === 'lxc' ? 'container' : 'vm', label: guestName(g),
      meta: `${g.type === 'lxc' ? 'CT' : 'VM'} ${g.vmid} · ${g.node}`,
    }));
    group('Hosts', resources.nodes(data).filter((n) => has(n.node)), 4, (n) => ({ href: `#/node/${enc(n.node)}`, icon: 'cpu', label: n.node, meta: n.status }));
    group('Verbindungen', can('appliance', 'Sys.Audit') ? context.list.filter((c) => (!hostView.node || c.id === context.id) && has(`${c.name} ${c.id}`)) : [], 4,
      (c) => ({ href: `#/connection/${enc(c.id)}`, icon: 'globe', label: c.name, meta: c.kind === 'cluster' ? 'Cluster' : 'Host' }));
    group('Speicher', resources.storages(data).filter((s) => has(s.storage)), 4,
      (s) => ({ href: `#/storage/${enc(s.node)}/${enc(s.storage)}`, icon: 'database', label: s.storage, meta: s.node }));
    group('Mandanten', tenancy.operator ? tenancy.tenants.filter((t) => has(`${t.name} ${t.id}`)) : [], 4,
      (t) => ({ href: `#/tenant/${enc(t.id)}`, icon: 'building', label: t.name, meta: t.id }));
    group('Seiten', PAGES().filter((p) => has(p.label)), 5, (p) => ({ href: navHref(p), icon: p.icon, label: p.label, meta: '' }));

    items = groups.flatMap(([, list]) => list);
    active = Math.min(active, Math.max(0, items.length - 1));
    results.replaceChildren();
    if (!items.length) {
      results.append(h('div', { class: 'search-empty' }, `Keine Treffer für „${input.value.trim()}“`));
    } else {
      for (const [title, list] of groups) {
        results.append(h('div', { class: 'search-group' }, title), ...list.map((it) => h('a', {
          class: ['search-item', it === items[active] && 'active'], href: it.href, role: 'option',
          onclick: (e) => { e.preventDefault(); go(it.href); },
        }, icon(it.icon, 15), h('span', { class: 'ellipsis' }, it.label), h('span', { class: 'meta' }, it.meta))));
      }
    }
    results.classList.remove('hidden');
  }

  input.addEventListener('input', () => { active = 0; renderResults(); });
  input.addEventListener('focus', () => {
    if (Date.now() - fetched > 15000) { fetched = Date.now(); resources.refresh().then(renderResults).catch(() => {}); }
    renderResults();
  });
  input.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); active = Math.min(items.length - 1, active + 1); renderResults(); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); active = Math.max(0, active - 1); renderResults(); }
    else if (e.key === 'Enter') { e.preventDefault(); if (items[active]) go(items[active].href); }
    else if (e.key === 'Escape') { hide(); input.blur(); }
  });
  document.addEventListener('mousedown', (e) => { if (!wrap.contains(e.target)) hide(); });
  document.addEventListener('keydown', (e) => {
    if (e.key === '/' && !['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName) && !document.querySelector('.modal-backdrop')) {
      e.preventDefault();
      input.focus();
    }
  });
  return wrap;
}

function buildTaskButton() {
  const count = h('span', { class: 'tb-count hidden' });
  const b = h('button', { class: 'tb-btn', type: 'button', title: 'Aufgaben', 'aria-label': 'Aufgaben' }, icon('activity', 17), h('span', { class: 'tb-hide-sm' }, 'Aufgaben'), count);
  let tasks = [];
  onTasks((list) => {
    tasks = list;
    const running = hostView.rows(list).filter((t) => taskStatus(t).running).length;
    count.textContent = String(running);
    count.classList.toggle('hidden', !running);
  });
  b.addEventListener('click', () => {
    showFloating(b, h('div', { class: 'popover', role: 'dialog', 'aria-label': 'Aufgaben' },
      h('div', { class: 'popover-header' }, 'Letzte Aufgaben', h('a', { href: '#/tasks', class: 'small', onclick: () => closeFloating() }, 'Alle anzeigen')),
      h('div', { class: 'popover-body' }, taskRows(tasks, 15))));
  });
  return b;
}

function buildUserMenu() {
  const b = h('button', { class: 'tb-btn', type: 'button', 'aria-haspopup': 'menu', 'aria-label': 'Benutzermenü' },
    h('span', { class: 'tb-avatar' }, initials(session.display || session.username)),
    h('span', { class: 'tb-hide-sm' }, session.display || session.username),
    icon('chevronDown', 14, 'muted'));
  b.addEventListener('click', () => {
    const mt = myTenant();
    showMenu(b, [
      { node: h('div', { class: 'menu-user' }, h('b', null, session.display || session.username), h('span', null, mt ? `${mt.tenant.name} · ${TENANT_ROLES[mt.role].label}` : `${session.username} · Single Sign-on`)) },
      mt ? { label: 'Mein Mandant', icon: 'building', href: tenantUrl() } : null,
      { label: 'Mein Konto', icon: 'user', href: '#/account' },
      { label: isDark() ? 'Helles Design' : 'Dunkles Design', icon: isDark() ? 'sun' : 'moon', onClick: toggleTheme },
      'sep',
      { label: 'Abmelden', icon: 'logout', onClick: () => logout() },
    ]);
  });
  return b;
}

function renderShell() {
  const mt = myTenant();
  navToggle = h('button', { class: 'tb-btn tb-menu-toggle', type: 'button', 'aria-label': 'Menü', 'aria-controls': 'sidebar', onclick: toggleNav }, icon('menu', 18));
  const topbar = h('header', { class: 'topbar' },
    navToggle,
    h('a', { class: 'brand', href: '#/dashboard', title: appConfig.brand }, h('span', { class: 'brand-mark' }), h('span', { class: 'brand-name' }, appConfig.brand)),
    mt ? h('a', { class: 'tb-tenant', href: tenantUrl(), title: `Mandant ${mt.tenant.name}` }, icon('building', 15), h('span', { class: 'ellipsis' }, mt.tenant.name)) : null,
    h('div', { class: 'tb-scope' }),
    buildSearch(),
    h('div', { class: 'tb-right' },
      h('a', { class: 'tb-btn tb-hide-sm', href: '#/instances/new', title: 'Instanz erstellen' }, icon('plus', 17), 'Erstellen'),
      buildTaskButton(),
      h('button', { class: 'tb-btn tb-hide-sm tb-theme', type: 'button', title: 'Design umschalten', 'aria-label': 'Design umschalten', onclick: toggleTheme }, themeIcon()),
      h('span', { class: 'tb-sep tb-hide-sm' }),
      buildUserMenu()));
  contentHost = h('main', { class: 'main', id: 'main' });
  mount(app, topbar, buildSidebar(), h('div', { class: 'nav-backdrop', onclick: closeMobileNav }), contentHost);
  syncNavToggle();
}

function buildContextSelect() {
  const hosts = sortBy(inventory.connections.flatMap((c) => (c.nodes || []).map((n) => ({ ...n, cid: c.id }))), (n) => n.node);
  function choose(node, id) {
    hostView.node = node;
    localStorage.setItem('pvecloud-host-view', node);
    const { path, query } = parseHash();
    if (['/instances', '/tasks'].includes(path)) {
      query.delete('node');
      history.replaceState(null, '', urlOf(path, query));
    }
    if (context.id === id) renderRoute();
    else setContext(id);
  }
  function picker(label, symbol, value, options, change) {
    const sel = h('select', { class: 'input tb-context', 'aria-label': label },
      options.map(([key, text]) => h('option', { value: key }, text)));
    sel.value = value;
    sel.title = label + ' · ' + sel.selectedOptions[0]?.textContent;
    sel.addEventListener('change', () => change(sel.value));
    return h('div', { class: 'tb-context-wrap' }, icon(symbol, 15), sel);
  }
  return [
    hosts.length > 1 || hostView.node ? picker('Hostfilter', 'server', hostView.node,
      [['', 'Alle Hosts'], ...hosts.map((n) => [n.node, n.node])],
      (node) => choose(node, hosts.find((n) => n.node === node)?.cid || context.id)) : null,
    context.list.length > 1 ? picker('Verbindung für Cluster-Einstellungen', 'globe', context.id,
      context.list.map((c) => [c.id, c.name]), (id) => choose('', id)) : null,
  ];
}

onContext(renderRoute);

/* ---------------- auth flow ---------------- */
async function startApp(opts = {}) {
  await Promise.all([loadTenancy(), loadConnections()]);
  if (!session.username) return;
  // first start: the setup wizard runs once, before the console is shown
  if (appConfig.setup === 'pending' && can('appliance', 'Sys.Modify')) {
    document.title = `Ersteinrichtung · ${appConfig.brand}`;
    renderSetupWizard(app, {
      onDone: async () => {
        await loadAppConfig();
        startApp({ firstRun: true });
      },
    });
    return;
  }
  renderShell();
  // fresh appliance: guide the administrator to the inventory first
  if ((opts.firstRun || !inventory.connections.length) && can('appliance', 'Sys.Modify')) {
    openPage(inventory.connections.length ? '/dashboard' : (opts.firstRun ? '/connections' : '/connections?add=1'));
    return;
  }
  renderRoute();
}

onAuthLost(() => logout('Ihre Sitzung ist abgelaufen. Bitte melden Sie sich erneut an.'));
window.addEventListener('hashchange', renderRoute);

async function boot() {
  await loadAppConfig();
  document.title = appConfig.brand;
  try {
    if (await restoreSession()) { await startApp(); return; }
  } catch (e) {
    mount(app, h('div', { class: 'content', style: { maxWidth: '640px', margin: '10vh auto' } },
      errorBox(e, () => location.reload())));
    return;
  }
  document.title = `Anmelden · ${appConfig.brand}`;
  renderLogin(app, { message: logoutMessage(), onSuccess: startApp });
}

boot();
