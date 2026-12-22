// "Instanz erstellen" wizard: VM from cloud image / template / ISO, container from template

import {
  h, mount, btn, card, pageHeader, segmented, createForm, alertBox, badge, tagBadges, icon, emptyState, loading, kv, faint, toastOk, toastError,
} from '../ui.js';
import { api, cloud, waitTask, taskPath, errorText, can, context, connectionName } from '../api.js';
import {
  hostView, resources, onlineNodes, appConfig, connectionOfNode, showTaskLog, refreshClusterTasks, tenancy, loadTenancy, myTenant, tenantById, tenantOfPool,
} from '../store.js';
import { buildPropString, buildQemuNet, CPU_TYPES, enc, encodeSshKeys, fmtBytes, guestName, guestUrl, isUpid, parsePropString, parseQemuNet, parseSize, parseSshKeys, sleep, sortBy, splitTags, validSshKey, volName, ipv4Net } from '../util.js';
import {
  bridgeOptions, storageList, storageOptions, contentList, isoOptions, poolOptions, nextId, sshKeysControl, vmidValidator,
  splitNetChoice, netChoice, isFixedVlan, hostInterfaces, linuxVlans, ipFields, ipConfig,
} from './common.js';
import { CLOUD_IMAGES, AGENT_SNIPPET, catalogByFile, osMonogram, parseCtTemplate } from './catalog.js';
import { tenantRemaining } from './tenants.js';

const GiB = 1024 ** 3;
const DISK_RE = /^(scsi|virtio|sata|ide)\d+$/;

const FALLBACK_FLAVORS = [
  { id: 'xs', name: 'XS', cores: 1, memory: 1024, disk: 10 },
  { id: 's', name: 'S', cores: 1, memory: 2048, disk: 20 },
  { id: 'm', name: 'M', cores: 2, memory: 4096, disk: 40 },
  { id: 'l', name: 'L', cores: 4, memory: 8192, disk: 80 },
];

const ISO_OS = [
  ['l26', 'Linux (Kernel 2.6 – 6.x)'],
  ['win11', 'Windows 11 / Server 2022 / 2025'],
  ['win10', 'Windows 10 / Server 2016 / 2019'],
  ['other', 'Anderes Betriebssystem'],
];

const NAME_RE = /^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;

const gib = (mib) => Number(mib) / 1024;
const fmtGiB = (v) => `${Number(v).toLocaleString('de-DE', { maximumFractionDigits: 2 })} GiB`;
const crumbs = [['Instanzen', '#/instances'], ['Erstellen']];

/** Results of slow requests, kept while the wizard is open; failed ones are tried again. */
function makeLoader() {
  const cache = new Map();
  return (key, fn) => {
    if (!cache.has(key)) cache.set(key, fn().catch((e) => { cache.delete(key); throw e; }));
    return cache.get(key);
  };
}

/** Small drop-down inside a sentence. */
const inlineSelect = (options, value, onChange, attrs) => {
  const sel = h('select', { class: 'input', style: { width: 'auto' }, ...attrs }, options.map(([v, label]) => h('option', { value: v, selected: v === value }, label)));
  sel.addEventListener('change', () => onChange(sel.value));
  return sel;
};

const choiceHead = (mono, title, sub) => h('div', { class: 'choice-head' },
  h('div', { class: 'choice-icon', style: { fontWeight: '700', fontSize: '13px' } }, mono),
  h('div', { style: { minWidth: '0' } }, h('div', { class: 'choice-title' }, title), sub ? h('div', { class: 'choice-sub' }, sub) : null));
const choice = ({ selected, title, sub, mono, specs = [], onClick, disabled }) => h('button', {
  type: 'button', class: ['choice', selected && 'selected', disabled && 'disabled'], disabled, 'aria-pressed': String(!!selected), onclick: onClick,
}, choiceHead(mono, title, sub), specs.some(Boolean) ? h('div', { class: 'choice-specs' }, specs) : null);

export default async function createPage(ctx) {
  ctx.setTitle('Instanz erstellen');
  const q = ctx.query;
  const allNodes = await onlineNodes();
  // placement recommendation of the appliance (memory/CPU headroom, KVM); also limits tenants to their connections
  const ranking = await cloud.get('/cloud/placement', { type: q.get('type') === 'ct' ? 'lxc' : 'qemu', cores: 1, memory: 1024 }).catch(() => []);
  const nodes = ranking.length ? allNodes.filter((n) => ranking.some((r) => r.node === n)) : allNodes;
  const recommended = ranking.find((r) => r.fits && nodes.includes(r.node))?.node;
  const refuse = (kind, text) => mount(ctx.el, pageHeader({ title: 'Instanz erstellen' }), alertBox(kind, text));
  if (!nodes.length) { refuse('danger', 'Es ist kein Host online.'); return; }
  await loadTenancy(); // current usage of the tenant
  const mine = myTenant(); // the user is a member of a tenant (customer view)
  if (mine?.role === 'viewer') {
    refuse('info', `Mit der Rolle „Lesezugriff“ im Mandanten „${mine.tenant.name}“ können Sie keine Instanzen erstellen.`);
    return;
  }
  // Downloading images/templates needs Datastore.AllocateTemplate (tenants usually do not have it)
  const canDownload = can('storage', 'Datastore.AllocateTemplate');
  const presetTenant = mine ? mine.tenant : tenancy.operator && tenantById(q.get('tenant'));
  const flavors = appConfig.flavors?.length ? appConfig.flavors : FALLBACK_FLAVORS;
  const existingIds = () => new Set(resources.guests().filter((g) => g.connection === connectionOfNode(st.node)).map((g) => Number(g.vmid)));
  const load = makeLoader();

  const preTemplate = q.get('template') && resources.guest(q.get('template'), { node: q.get('node'), type: 'qemu' });
  const defFlavor = flavors.find((f) => f.id === 's') || flavors[0];

  const st = {
    kind: q.get('type') === 'ct' ? 'ct' : 'vm',
    node: [preTemplate?.node, q.get('node'), hostView.node, recommended].find((n) => nodes.includes(n)) || nodes[0],
    source: preTemplate ? 'template' : ['image', 'template', 'iso'].includes(q.get('source')) ? q.get('source') : 'image',
    image: null, // { file, catalog, volid, size }
    snippet: null, // vendor data that installs the guest agent
    importStorage: '',
    template: preTemplate?.vmid, templateInfo: null,
    iso: '', isoOs: 'l26', virtioIso: '',
    ct: null, // { volid } | { apl }
    ctStorage: '',
    flavor: defFlavor.id, cores: defFlavor.cores, memory: gib(defFlavor.memory), disk: defFlavor.disk, swap: 512,
    bridge: '', vlan: '', firewall: true,
    v4: 'dhcp', ip: '', gw: '', v6: 'none', ip6: '', gw6: '', nameserver: '', searchdomain: '',
    name: '', user: '', userTouched: false, password: '', sshkeys: '', ciupgrade: false,
    vmid: null, storage: '', pool: presetTenant?.id || '', tags: '', description: '',
    start: true, onboot: false, agent: true, installAgent: true, unprivileged: true, nesting: true,
    cpu: '', noKvm: false,
  };

  let stepIdx = 0;
  let maxReached = 0; // the steps before are valid
  let current = null; // { body, validate() } of the shown step, null while it is loading

  /* ---------- derived ---------- */
  const isVm = () => st.kind === 'vm';
  const usesCloudInit = () => isVm() && (st.source === 'image' || (st.source === 'template' && st.templateInfo?.hasCi));
  const usesIpConfig = () => !isVm() || usesCloudInit();
  // network of the NIC: "bridge" (+ optional VLAN tag) or "bridge/tag" (Linux VLAN / VLAN of the tenant);
  // tenant members only get the networks of their tenant, without free VLAN tags
  const nicNet = () => splitNetChoice(st.bridge, mine ? undefined : st.vlan);
  const netText = () => { const n = nicNet(); return `${n.bridge}${n.tag ? ` · VLAN ${n.tag}` : ''}`; };
  const templateGuest = () => resources.guest(st.template, { node: st.node, type: 'qemu' });
  const catalogItem = () => (isVm() && st.source === 'image' ? st.image?.catalog : null);
  const needsAgentInstall = () => isVm() && st.source === 'image' && !catalogItem()?.agent;
  const minDiskGiB = () => Math.max(1, Math.ceil((!isVm() ? 0 : { template: st.templateInfo?.diskBytes, image: st.image?.size }[st.source] || 0) / GiB));
  const sourceLabel = () => {
    if (!isVm()) return st.ct && (st.ct.apl ? st.ct.apl.headline || st.ct.apl.template : parseCtTemplate(volName(st.ct.volid)).label);
    if (st.source === 'image') return st.image && (catalogItem()?.name || st.image.file);
    if (st.source === 'template') return templateGuest() && `Vorlage ${guestName(templateGuest())}`;
    return st.iso && volName(st.iso);
  };

  /* ---------- tenant (limits, VMID range) ---------- */
  const targetTenant = () => (mine ? mine.tenant : tenantOfPool(st.pool));
  function quotaProblems({ cores, memory, disk } = st) {
    const t = targetTenant();
    if (!t) return [];
    const rem = tenantRemaining(t);
    const free = (key) => fmtBytes(Math.max(0, rem[key]));
    return [
      rem.instances < 1 && `Instanzen: Limit von ${t.limits.instances} erreicht`,
      cores > rem.cpu && `vCPU: ${cores} angefordert, ${Math.max(0, rem.cpu)} frei`,
      memory * GiB > rem.memory && `Arbeitsspeicher: ${fmtGiB(memory)} angefordert, ${free('memory')} frei`,
      disk * GiB > rem.disk && `Disk: ${disk} GiB angefordert, ${free('disk')} frei`,
    ].filter(Boolean);
  }
  function quotaInfo() {
    const t = targetTenant();
    if (!t) return null;
    const rem = tenantRemaining(t);
    const parts = [['instances', String, 'Instanz(en)'], ['cpu', String, 'vCPU'], ['memory', fmtBytes, 'RAM'], ['disk', fmtBytes, 'Disk']]
      .filter(([key]) => rem[key] !== Infinity).map(([key, fmt, unit]) => `${fmt(Math.max(0, rem[key]))} ${unit}`);
    return parts.length ? `Noch verfügbar im Mandanten „${t.name}“: ${parts.join(' · ')}` : null;
  }
  const inRange = (id, t) => !t?.vmid_range || (id >= t.vmid_range[0] && id <= t.vmid_range[1]);
  async function nextIdFor(t) {
    const taken = existingIds();
    if (!t?.vmid_range) {
      let id = await nextId(st.node);
      while (taken.has(id)) id++;
      return id;
    }
    const [low, high] = t.vmid_range;
    for (let id = low, tries = 0; id <= high && tries < 40; id++) {
      if (taken.has(id)) continue;
      tries++;
      // returns the ID if it is free in the whole cluster, fails otherwise
      if (Number(await api.get('/cluster/nextid', { vmid: id, node: st.node }).catch(() => 0)) === id) return id;
    }
    return low;
  }

  const defaultCpu = () => catalogItem()?.cpu || 'x86-64-v2-AES';

  /** Another host: everything that exists only on the previous one has to be chosen again. */
  function setNode(node) {
    if (node === st.node) return;
    if (connectionOfNode(node) !== connectionOfNode(st.node) && !targetTenant()) st.pool = '';
    Object.assign(st, { node, template: null, templateInfo: null, image: null, ct: null, iso: '', virtioIso: '', bridge: '', vlan: '', storage: '', vmid: null });
  }

  /* ---------- layout ---------- */
  const stepsNav = h('nav', { class: 'wizard-steps', 'aria-label': 'Schritte' });
  const stepTitle = h('div', { class: 'card-title' });
  const panelBody = h('div', { class: 'card-body' });
  const navBar = h('div', { class: 'wizard-nav' });
  const summaryBody = h('div');

  mount(ctx.el,
    pageHeader({ title: 'Instanz erstellen', subtitle: 'Virtuelle Maschine oder Container in wenigen Schritten bereitstellen', crumbs }),
    mine && tenantRemaining(mine.tenant).instances < 1
      ? h('div', { class: 'mb-16' }, alertBox('warning', `Ihr Mandant „${mine.tenant.name}“ hat das Limit von ${mine.tenant.limits.instances} Instanz(en) erreicht. Löschen Sie eine nicht mehr benötigte Instanz oder wenden Sie sich an Ihren Administrator, um das Limit zu erhöhen.`, 'Limit erreicht'))
      : null,
    h('div', { class: 'wizard' }, stepsNav,
      h('div', { class: 'card wizard-panel' }, h('div', { class: 'card-header' }, stepTitle), panelBody, navBar),
      h('div', { class: 'wizard-summary' }, card({ title: 'Zusammenfassung', body: summaryBody }))));

  const STEPS = [
    ['Image', stepSource], ['Größe', stepSize], ['Netzwerk', stepNetwork], ['Zugang', stepAccess], ['Optionen', stepOptions], ['Prüfen & Erstellen', stepReview],
  ];

  function renderStepsNav() {
    mount(stepsNav, STEPS.map(([label], i) => h('button', {
      type: 'button',
      class: ['wstep', i === stepIdx && 'active', i < stepIdx && 'done'],
      disabled: i > maxReached,
      onclick: () => { if (i !== stepIdx) go(i); },
    }, h('span', { class: 'num' }, i < stepIdx ? icon('check', 13) : String(i + 1)), label)));
  }

  function go(i) {
    if (i > stepIdx && !current?.validate()) return;
    maxReached = i < stepIdx ? Math.min(maxReached, stepIdx) : Math.max(maxReached, i); // a step left backwards is not checked
    stepIdx = i;
    renderStepsNav();
    mount(navBar,
      i > 0 ? btn('Zurück', { icon: 'chevronLeft', onClick: () => go(i - 1) }) : btn('Abbrechen', { href: '#/instances' }),
      i < STEPS.length - 1
        ? btn('Weiter', { kind: 'primary', icon: 'chevronRight', onClick: () => go(i + 1) })
        : btn(isVm() ? 'VM erstellen' : 'Container erstellen', { kind: 'primary', icon: 'check', onClick: () => { if (current?.validate()) return submit(); } }));
    const [label, render] = STEPS[i];
    stepTitle.textContent = `${i + 1}. ${label}`;
    mount(panelBody, loading());
    current = null;
    const step = render();
    const show = (r) => { if (stepIdx === i && !current) { current = r; mount(panelBody, r.body); } };
    if (step instanceof Promise) step.then(show).catch((e) => { if (stepIdx === i) mount(panelBody, alertBox('danger', errorText(e))); });
    else show(step);
    updateSummary();
    window.scrollTo({ top: 0 });
  }

  /** Step with a form whose values are kept in `st`. */
  function formStep(fields, { onChange, check, extra = [] } = {}) {
    const store = () => Object.assign(st, form.getValues({ all: true }));
    const form = createForm(fields, st, { onChange: () => { store(); if (onChange) onChange(form); updateSummary(); } });
    return { form, body: [extra, form.el], validate: () => { if (!form.validate()) return false; store(); return check ? check() : true; } };
  }

  /* ---------- summary ---------- */
  function updateSummary() {
    const over = quotaProblems();
    const rows = [
      ['Typ', isVm() ? 'Virtuelle Maschine' : 'Container'],
      ['Image', sourceLabel() || faint('nicht gewählt')],
      ['Host', st.node],
      ['Netzwerk', st.bridge && netText()],
      ['IPv4', usesIpConfig() && ({ dhcp: 'DHCP', static: st.ip || '–' }[st.v4] || 'keine')],
      ['Name', st.name], ['ID', st.vmid], ['Speicher', st.storage], ['Mandant', targetTenant()?.name],
    ].filter(([, v]) => v);
    mount(summaryBody,
      over.length ? h('div', { class: 'mb-12' }, alertBox(mine ? 'danger' : 'warning', over.join(' · '), 'Über dem Limit des Mandanten')) : null,
      h('div', { class: 'summary-big' },
        [[st.cores, 'vCPU'], [Number(st.memory || 0).toLocaleString('de-DE', { maximumFractionDigits: 2 }), 'GiB RAM'], [st.disk, 'GiB Disk']]
          .map(([value, unit]) => h('div', null, h('b', null, String(value ?? '–')), h('span', null, unit)))),
      h('dl', { class: 'summary-list' }, rows.map(([k, v]) => [h('dt', null, k), h('dd', null, v)])));
  }

  /* ======================================================================
     Step 1: source
     ====================================================================== */
  /** A changed source invalidates the later steps. */
  function sourceChanged() {
    maxReached = 0;
    renderStepsNav();
    updateSummary();
  }

  function stepSource() {
    const content = h('div');
    let sub = null;

    function renderContent() {
      const body = h('div', null, loading());
      const renderer = isVm() ? { image: vmImages, template: vmTemplates, iso: vmIso }[st.source] : ctTemplates;
      sub = null;
      mount(content,
        isVm() ? h('div', { class: 'mb-16' }, segmented([['image', 'Cloud-Images'], ['template', 'Vorlagen'], ['iso', 'ISO-Installation']], st.source, (v) => {
          Object.assign(st, { source: v, cpu: '' }); sourceChanged(); renderContent();
        }, { size: 'sm' })) : null, body);
      renderer().then((r) => { if (body.isConnected) { sub = r; mount(body, r.body); } }).catch((e) => mount(body, alertBox('danger', errorText(e))));
    }

    const top = h('div', { class: 'flex wrap gap-12 mb-16' },
      segmented([['vm', 'Virtuelle Maschine'], ['ct', 'Container (LXC)']], st.kind, (v) => { Object.assign(st, { kind: v, storage: '' }); sourceChanged(); renderContent(); }),
      nodes.length > 1 ? inlineSelect(
        nodes.map((n) => [n, `Host: ${n}${context.list.length > 1 ? ` · ${connectionName(connectionOfNode(n))}` : ''}${n === recommended ? ' (empfohlen)' : ''}`]), st.node,
        (node) => { setNode(node); sourceChanged(); renderContent(); },
        { 'aria-label': 'Host', title: 'Die Empfehlung berücksichtigt freien Arbeitsspeicher, CPU-Last und Hardware-Virtualisierung' },
      ) : null);
    // the content is rendered once the step is shown
    setTimeout(renderContent);
    return { body: [top, content], validate: () => !!sub?.validate() };
  }

  async function vmImages() {
    const [vols, importStores, snippets] = await Promise.all([
      load(`import:${st.node}`, () => contentList(st.node, 'import')),
      load(`importStores:${st.node}`, () => storageList(st.node, 'import').catch(() => [])),
      load(`snippets:${st.node}`, () => contentList(st.node, 'snippets').catch(() => [])),
    ]);
    st.snippet = snippets.find((v) => volName(v.volid) === AGENT_SNIPPET)?.volid;
    const images = vols.filter((v) => /\.(qcow2|raw|vmdk|img)$/i.test(v.volid));
    const byFile = new Map(images.map((v) => [volName(v.volid), v]));
    if (!importStores.some((s) => s.storage === st.importStorage)) st.importStorage = importStores[0]?.storage || '';

    const select = (catalog, vol) => {
      Object.assign(st, { image: { file: catalog?.file || volName(vol.volid), catalog, volid: vol?.volid, size: vol?.size }, cpu: '' });
      if (!st.userTouched) st.user = catalog?.user || '';
    };
    if (!st.image) {
      const vol = images.find((x) => x.volid === q.get('image'));
      const item = vol ? catalogByFile(volName(vol.volid)) : CLOUD_IMAGES.find((x) => x.id === q.get('catalog'));
      if (vol || item) { select(item, vol || byFile.get(item.file)); updateSummary(); }
    }

    const grid = h('div', { class: 'choice-grid' });
    const custom = h('div');
    const below = h('div', { class: 'mt-16' });
    const pick = (catalog, vol) => () => { select(catalog, vol); sourceChanged(); render(); };
    const render = () => {
      mount(grid, CLOUD_IMAGES.map((c) => {
        const vol = byFile.get(c.file);
        return choice({
          selected: st.image?.file === c.file, title: c.name, sub: c.codename, mono: osMonogram(c.family),
          specs: vol ? [badge('Verfügbar', 'success'), badge(fmtBytes(vol.size))] : [badge(canDownload ? 'Wird geladen beim Erstellen' : 'Nicht bereitgestellt')],
          onClick: pick(c, vol), disabled: !vol && (!importStores.length || !canDownload),
        });
      }));
      const others = images.filter((v) => !catalogByFile(volName(v.volid)));
      mount(custom, others.length ? [
        h('div', { class: 'form-section mt-16' }, 'Eigene Images'),
        h('div', { class: 'choice-grid' }, others.map((v) => choice({
          selected: st.image?.volid === v.volid, title: volName(v.volid), sub: v.storage, mono: osMonogram(volName(v.volid)),
          specs: [badge(fmtBytes(v.size)), badge((v.format || 'Image').toUpperCase())], onClick: pick(null, v),
        }))),
      ] : null);
      mount(below,
        !canDownload && CLOUD_IMAGES.some((c) => !byFile.has(c.file))
          ? h('p', { class: 'small muted' }, 'Nicht bereitgestellte Images kann Ihr Administrator unter „Images & Vorlagen“ herunterladen.') : null,
        !importStores.length && (canDownload
          ? alertBox('warning', 'Auf diesem Host ist kein Speicher für Disk-Images (Inhaltstyp „Import“) eingerichtet. Aktivieren Sie den Inhaltstyp „Import“ bei einem Verzeichnis-Speicher, um Cloud-Images zu nutzen.', null, [btn('Zu den Speichern', { size: 'sm', href: '#/storage' })])
          : alertBox('info', 'Für Sie ist kein Speicher mit Cloud-Images freigegeben. Nutzen Sie eine Vorlage, ein ISO-Image oder einen Container.')),
        importStores.length && st.image && !st.image.volid
          ? alertBox('info', h('div', { class: 'flex wrap gap-8' }, h('span', null, `„${st.image.catalog.name}“ wird beim Erstellen von der offiziellen Quelle heruntergeladen und gespeichert auf`),
            inlineSelect(importStores.map((s) => [s.storage, s.storage]), st.importStorage, (v) => { st.importStorage = v; }),
            h('span', null, '. Weitere Instanzen nutzen das Image danach direkt.'))) : null,
        h('p', { class: 'small muted mt-16' }, 'Cloud-Images sind vorinstallierte Systeme, die per Cloud-Init beim ersten Start konfiguriert werden (Benutzer, SSH-Schlüssel, Netzwerk). Die Disk wird automatisch auf die gewählte Größe erweitert.'));
    };
    render();
    return {
      body: [grid, custom, below],
      validate: () => {
        if (!st.image) mount(below, alertBox('danger', 'Bitte wählen Sie ein Image.'));
        return !!(st.image?.volid || (st.image && st.importStorage));
      },
    };
  }

  /** What the wizard needs to know about a template: { diskKey, diskBytes, hasCi, … } */
  async function readTemplate(g) {
    const cfg = await api.get(`/nodes/${enc(g.node)}/qemu/${g.vmid}/config`);
    const isDisk = (k) => DISK_RE.test(k) && cfg[k] && !/media=cdrom|cloudinit/.test(cfg[k]);
    const diskKey = (parsePropString(cfg.boot, 'legacy').order || '').split(';').find(isDisk) || Object.keys(cfg).find(isDisk);
    return {
      diskKey, diskBytes: diskKey ? parseSize(parsePropString(cfg[diskKey], 'file').size) || 0 : 0,
      hasCi: Object.keys(cfg).some((k) => DISK_RE.test(k) && String(cfg[k]).includes('cloudinit')),
      ostype: cfg.ostype, user: cfg.ciuser, net: cfg.net0 && parseQemuNet(cfg.net0),
      cores: Number(cfg.cores || 1) * Number(cfg.sockets || 1), memory: gib(parsePropString(cfg.memory || '512', 'current').current),
    };
  }

  async function vmTemplates() {
    const all = sortBy(resources.guests().filter((g) => g.template && g.type === 'qemu' && nodes.includes(g.node)), (g) => guestName(g).toLowerCase());
    if (!all.length) {
      return {
        body: emptyState({ icon: 'template', title: 'Keine VM-Vorlagen vorhanden', text: 'Wandeln Sie eine eingerichtete VM in eine Vorlage um (Instanz → Aktionen → In Vorlage umwandeln), um sie hier als Basis zu nutzen.' }),
        validate: () => false,
      };
    }
    const info = h('div', { class: 'mt-16' });
    const grid = h('div', { class: 'choice-grid wide' });
    const isSelected = (g) => Number(st.template) === Number(g.vmid) && st.node === g.node;
    const pick = async (g) => {
      setNode(g.node);
      Object.assign(st, { template: g.vmid, templateInfo: null, cpu: '' });
      sourceChanged();
      render();
      mount(info, loading('Vorlage wird gelesen …'));
      try {
        const t = await readTemplate(g);
        if (!isSelected(g)) return; // another one was chosen meanwhile
        Object.assign(st, { templateInfo: t, cores: t.cores, memory: t.memory, disk: Math.max(Math.ceil(t.diskBytes / GiB), st.disk), flavor: 'custom' });
        if (!st.userTouched) st.user = t.user || '';
        if (t.net && !st.bridge) st.bridge = netChoice(t.net.bridge, t.net.tag);
        showInfo();
        updateSummary();
      } catch (e) {
        mount(info, alertBox('danger', errorText(e)));
      }
    };
    const showInfo = () => {
      const { diskKey, diskBytes, hasCi, ostype } = st.templateInfo;
      mount(info, kv([
        ['Boot-Disk', diskKey ? `${diskKey} · ${fmtBytes(diskBytes)}` : 'keine'],
        ['Cloud-Init', hasCi ? 'vorhanden – Benutzer, SSH-Schlüssel und IP können gesetzt werden' : 'nicht vorhanden'],
        ['Betriebssystem', ostype || '–'],
        ['Host', st.node],
      ]));
    };
    const render = () => mount(grid, all.map((g) => choice({
      selected: isSelected(g), title: guestName(g), sub: `ID ${g.vmid} · ${g.node}`, mono: osMonogram(g.name),
      specs: [badge(`${g.maxcpu} vCPU`), badge(fmtBytes(g.maxmem)), badge(fmtBytes(g.maxdisk))],
      onClick: () => pick(g),
    })));
    render();
    const chosen = all.find(isSelected);
    if (chosen && st.templateInfo) showInfo(); else if (chosen) pick(chosen); else st.templateInfo = null;
    return {
      body: [grid, info],
      validate: () => {
        if (!all.some(isSelected)) mount(info, alertBox('danger', 'Bitte wählen Sie eine Vorlage.'));
        return !!st.templateInfo;
      },
    };
  }

  const vmIso = async () => {
    const step = formStep([
      {
        name: 'iso', label: 'Installations-ISO', type: 'select', required: true, options: () => isoOptions(st.node), empty: '— ISO wählen —',
        help: h('span', null, 'Fehlt ein ISO? ', h('a', { href: '#/images?tab=iso' }, 'ISO hochladen oder herunterladen')),
      },
      { name: 'isoOs', label: 'Betriebssystem', type: 'select', options: ISO_OS },
      {
        name: 'virtioIso', label: 'VirtIO-Treiber-ISO (empfohlen für Windows)', type: 'select', empty: 'Keines', options: () => isoOptions(st.node),
        showIf: (v) => v.isoOs.startsWith('win'),
        help: 'Ohne Treiber-ISO werden SATA und Intel-Netzwerkkarte verwendet, damit das Setup die Hardware erkennt.',
      },
    ]);
    step.body.push(h('p', { class: 'small muted mt-16' }, 'Die VM startet vom ISO und Sie installieren das System über die Konsole. Netzwerk und Benutzer richten Sie während der Installation ein.'));
    return step;
  };

  async function ctTemplates() {
    const [vols, stores, apl] = await Promise.all([
      load(`vztmpl:${st.node}`, () => contentList(st.node, 'vztmpl')),
      load(`vztmplStores:${st.node}`, () => storageList(st.node, 'vztmpl').catch(() => [])),
      load(`aplinfo:${st.node}`, () => api.get(`/nodes/${enc(st.node)}/aplinfo`).catch(() => [])),
    ]);
    if (!stores.some((s) => s.storage === st.ctStorage)) st.ctStorage = stores[0]?.storage || '';
    const local = sortBy(vols, (v) => volName(v.volid));
    const localNames = new Set(local.map((v) => volName(v.volid)));
    const catalog = sortBy((apl || []).filter((a) => a.section === 'system' && (a.architecture || 'amd64') === 'amd64' && !localNames.has(a.template)), (a) => a.template);
    const localGrid = h('div', { class: 'choice-grid' });
    const catGrid = h('div', { class: 'choice-grid' });
    const msg = h('div', { class: 'mt-16' });
    const pick = (ct) => () => { st.ct = ct; sourceChanged(); render(); };
    const render = () => {
      mount(localGrid, local.length ? local.map((v) => {
        const t = parseCtTemplate(volName(v.volid));
        return choice({
          selected: st.ct?.volid === v.volid, title: t.label, sub: volName(v.volid), mono: osMonogram(t.os),
          specs: [badge('Verfügbar', 'success'), badge(fmtBytes(v.size))], onClick: pick({ volid: v.volid }),
        });
      }) : h('div', { class: 'muted small' }, canDownload ? 'Noch keine Container-Vorlagen heruntergeladen – wählen Sie unten eine aus dem Katalog.' : 'Es sind noch keine Container-Vorlagen bereitgestellt. Ihr Administrator kann sie unter „Images & Vorlagen“ herunterladen.'));
      mount(catGrid, catalog.map((a) => {
        const { label } = parseCtTemplate(a.template);
        return choice({
          selected: st.ct?.apl?.template === a.template,
          title: label !== a.template ? label : a.headline || a.template, sub: a.headline || a.template, mono: osMonogram(a.os || a.template),
          specs: [badge(canDownload ? 'Wird geladen beim Erstellen' : 'Nicht bereitgestellt'), badge(a.version)],
          onClick: pick({ apl: a }), disabled: !stores.length || !canDownload,
        });
      }));
      mount(msg,
        st.ct?.apl ? alertBox('info', h('div', { class: 'flex wrap gap-8' }, h('span', null, 'Die Vorlage wird beim Erstellen heruntergeladen auf'),
          inlineSelect(stores.map((s) => [s.storage, s.storage]), st.ctStorage, (v) => { st.ctStorage = v; }))) : null,
        stores.length ? null : alertBox('warning', 'Kein Speicher mit Inhaltstyp „Container-Vorlagen“ verfügbar.'));
    };
    render();
    return {
      body: [h('div', { class: 'form-section' }, 'Verfügbare Vorlagen'), localGrid, catalog.length ? h('div', { class: 'form-section mt-16' }, 'Aus dem Proxmox-Katalog') : null, catGrid, msg],
      validate: () => {
        if (!st.ct) mount(msg, alertBox('danger', 'Bitte wählen Sie eine Vorlage.'));
        return !!st.ct;
      },
    };
  }

  /* ======================================================================
     Step 2: size
     ====================================================================== */
  function stepSize() {
    const minDisk = minDiskGiB();
    st.disk = Math.max(st.disk || 0, minDisk);
    const grid = h('div', { class: 'choice-grid' });
    const err = h('div');
    const info = quotaInfo();
    const matches = (f) => f.cores === st.cores && gib(f.memory) === st.memory && Math.max(f.disk, minDisk) === st.disk;
    const renderGrid = () => {
      if (st.flavor !== 'custom' && !flavors.some((f) => f.id === st.flavor && matches(f))) st.flavor = 'custom';
      mount(grid, flavors.map((f) => {
        const size = { cores: f.cores, memory: gib(f.memory), disk: Math.max(f.disk, minDisk) };
        const over = quotaProblems(size).length > 0;
        return choice({
          selected: st.flavor === f.id, disabled: mine && over, mono: f.name, title: `${f.cores} vCPU · ${fmtGiB(size.memory)}`, sub: `${f.disk} GiB Disk`,
          specs: [f.disk < minDisk ? badge(`Disk wird auf ${minDisk} GiB angehoben`, 'warning') : null, over ? badge('Über dem Limit', mine ? 'danger' : 'warning') : null],
          onClick: () => {
            Object.assign(st, size, { flavor: f.id });
            for (const [k, v] of Object.entries(size)) step.form.set(k, v);
            renderGrid(); updateSummary();
          },
        });
      }), choice({
        selected: st.flavor === 'custom', mono: icon('sliders', 16), title: 'Individuell', sub: 'Werte frei wählen',
        onClick: () => { st.flavor = 'custom'; renderGrid(); step.form.input('cores').focus(); },
      }));
    };
    const step = formStep([
      { type: 'section', label: 'Ressourcen anpassen' },
      { name: 'cores', label: 'vCPU', type: 'number', min: 1, max: 512, required: true, half: true },
      { name: 'memory', label: 'Arbeitsspeicher', type: 'number', min: 0.25, step: 0.25, suffix: 'GiB', required: true, half: true },
      {
        name: 'disk', label: isVm() ? 'Disk' : 'Root-Dateisystem', type: 'number', min: minDisk, suffix: 'GiB', required: true, half: true,
        help: minDisk > 1 ? `Mindestens ${minDisk} GiB (Größe des Images)` : null,
      },
      isVm() ? null : { name: 'swap', label: 'Swap', type: 'number', min: 0, suffix: 'MiB', required: true, half: true },
    ], {
      onChange: () => { st.flavor = flavors.find(matches)?.id || 'custom'; renderGrid(); },
      check: () => {
        const over = mine ? quotaProblems() : [];
        mount(err, over.length ? h('div', { class: 'mt-16' }, alertBox('danger', over.join(' · '), 'Das überschreitet die Limits Ihres Mandanten')) : null);
        return !over.length;
      },
      extra: [
        h('p', { class: 'muted mb-16' }, 'Wählen Sie eine vordefinierte Größe oder passen Sie die Werte individuell an. Alle Werte lassen sich später ändern; Disks können nur vergrößert werden.'),
        info ? h('div', { class: 'mb-16' }, alertBox('info', info)) : null, h('div', { class: 'mb-16' }, grid),
      ],
    });
    step.body.push(err);
    renderGrid();
    return step;
  }

  /* ======================================================================
     Step 3: network
     ====================================================================== */
  function stepNetwork() {
    // Host interfaces (bridges, Linux VLANs) with their address, to show the subnet and suggest the gateway
    let ifaces = [];
    const selectedIface = () => {
      const { bridge, tag } = nicNet();
      const name = tag ? linuxVlans(ifaces).find((x) => x.bridge === bridge && String(x.tag) === tag)?.iface : bridge;
      return ifaces.find((i) => i.iface === name);
    };
    const bridgeHint = (v) => {
      const iface = selectedIface();
      const net = ipv4Net(iface?.cidr);
      return net && h('p', { class: 'small muted' },
        `Netz von ${iface.iface}: ${net}${iface.gateway ? ` · Gateway ${iface.gateway}` : ''}. `,
        v.v4 === 'dhcp' ? 'DHCP setzt einen DHCP-Server in diesem Netz voraus – ohne ihn erhält die Instanz keine IPv4-Adresse. Wählen Sie dann „Statisch“.' : 'Wählen Sie eine freie Adresse aus diesem Netz.');
    };
    let prevV4 = st.v4;
    const f = ipFields();
    const step = formStep([
      {
        name: 'bridge', label: 'Netzwerk (Bridge / VLAN / VNet)', type: 'select', required: true, options: () => bridgeOptions(st.node, st.bridge), half: true,
        onLoad: (form) => { st.bridge = form.get('bridge'); updateSummary(); form.refresh(); },
      },
      // a Linux VLAN already fixes the tag; tenant members only use the networks of their tenant
      { name: 'vlan', label: 'VLAN-Tag', type: 'number', min: 1, max: 4094, optional: true, half: true, showIf: (v) => !mine && !isFixedVlan(v.bridge) },
      { name: 'firewall', type: 'checkbox', label: 'Firewall für diese Netzwerkkarte aktivieren', help: 'Regeln greifen erst, wenn die Firewall auch für die Instanz und im Datacenter aktiv ist.' },
      ...(usesIpConfig() ? [
        { type: 'section', label: 'IPv4' }, f.v4,
        { type: 'info', showIf: (v) => v.v4 !== 'none', content: bridgeHint },
        f.ip, f.gw,
        { type: 'section', label: 'IPv6' }, f.v6, f.ip6, f.gw6,
        { type: 'section', label: 'DNS' },
        { name: 'nameserver', label: 'DNS-Server', optional: true, placeholder: 'vom Host übernehmen', half: true, help: 'Mehrere durch Leerzeichen trennen' },
        { name: 'searchdomain', label: 'Suchdomäne', optional: true, placeholder: 'vom Host übernehmen', half: true },
      ] : [
        { type: 'info', content: h('p', { class: 'small muted' }, st.source === 'template' ? 'Die Vorlage hat kein Cloud-Init-Laufwerk – die IP-Konfiguration erfolgt im Gastsystem.' : 'Die IP-Konfiguration nehmen Sie während der Installation im Gastsystem vor.') },
      ]),
    ], {
      onChange: (form) => {
        // switching to a static address: suggest the gateway of the bridge / Linux VLAN
        const iface = selectedIface();
        if (st.v4 === 'static' && prevV4 !== 'static' && !st.gw && iface?.gateway && ipv4Net(iface.cidr)) {
          st.gw = iface.gateway;
          form.set('gw', st.gw);
        }
        prevV4 = st.v4;
        form.refresh();
      },
    });
    if (usesIpConfig()) hostInterfaces(st.node).then((list) => { ifaces = list; step.form.refresh(); });
    return step;
  }

  /* ======================================================================
     Step 4: access
     ====================================================================== */
  function stepAccess() {
    const ci = usesCloudInit();
    const ct = !isVm();
    const err = h('div');
    const show = (kind, text) => { mount(err, h('div', { class: 'mb-16' }, alertBox(kind, text))); return false; };
    const password = { name: 'password', type: 'password', optional: true, validate: (v) => (v && v.length < 5 ? 'Mindestens 5 Zeichen' : null) };
    const keys = {
      name: 'sshkeys', label: 'Öffentliche SSH-Schlüssel', type: 'custom', optional: true,
      render: (_f, init) => sshKeysControl(init),
      validate: (v) => { const bad = parseSshKeys(v).find((l) => !validSshKey(l)); return bad ? `Ungültiger Schlüssel: ${bad.slice(0, 40)} …` : null; },
      help: 'Empfohlen: Anmeldung per SSH-Schlüssel statt Passwort.',
    };
    return formStep([
      {
        name: 'name', label: ct ? 'Hostname' : 'Name', required: true, placeholder: ct ? 'z. B. web-01' : 'z. B. app-server-01',
        pattern: NAME_RE, patternMsg: 'Nur Buchstaben, Ziffern und Bindestriche (DNS-Name)',
        help: ct ? 'Wird als Hostname im Container gesetzt.' : ci ? 'Wird auch als Hostname im Gastsystem gesetzt.' : null,
      },
      ...(ci ? [
        { type: 'section', label: 'Anmeldung' },
        { name: 'user', label: 'Benutzername', optional: true, placeholder: catalogItem()?.user || 'Standard des Images', half: true, onChange: () => { st.userTouched = true; } },
        { ...password, label: 'Passwort', half: true, placeholder: 'optional' },
        keys,
        { name: 'ciupgrade', type: 'checkbox', label: 'Beim ersten Start alle Paket-Updates installieren', help: 'Dauert je nach Image einige Minuten.' },
      ] : ct ? [
        { type: 'section', label: 'Anmeldung (root)' },
        { ...password, label: 'Root-Passwort', placeholder: 'optional bei SSH-Schlüssel' },
        keys,
      ] : [
        { type: 'info', content: h('p', { class: 'small muted' }, st.source === 'iso' ? 'Benutzer und Passwort legen Sie während der Installation fest.' : 'Die Zugangsdaten entsprechen denen der Vorlage.') },
      ]),
    ], {
      extra: err,
      check: () => {
        mount(err);
        if ((ct || (ci && st.source === 'image')) && !st.password && !parseSshKeys(st.sshkeys).length) {
          return show('warning', 'Bitte ein Passwort oder mindestens einen SSH-Schlüssel angeben – sonst ist keine Anmeldung möglich.');
        }
        if (st.dupOk !== st.name && resources.guests().some((g) => g.name === st.name)) {
          st.dupOk = st.name;
          return show('info', `Es gibt bereits eine Instanz mit dem Namen „${st.name}“. Klicken Sie erneut auf „Weiter“, um trotzdem fortzufahren.`);
        }
        return true;
      },
    });
  }

  /* ======================================================================
     Step 5: options
     ====================================================================== */
  async function stepOptions() {
    const vm = isVm();
    const tenant = targetTenant();
    if (!st.vmid || !inRange(st.vmid, tenant)) st.vmid = await nextIdFor(tenant);
    if (vm) {
      const status = await load(`status:${st.node}`, () => api.get(`/nodes/${enc(st.node)}/status`)).catch(() => null);
      st.noKvm = !!status?.cpuinfo && !status.cpuinfo.hvm;
      if (st.source !== 'template') st.cpu = st.cpu || defaultCpu();
    }
    const idCheck = vmidValidator(existingIds());
    const rangeText = (t) => `${t.vmid_range[0]} – ${t.vmid_range[1]}`;
    const tenantPools = async () => (await poolOptions(st.node)).map(([id, label]) => {
      const t = tenantOfPool(id);
      return [id, t ? (t.id === id ? `Mandant: ${t.name}` : `Mandant ${t.name}: ${id}`) : label];
    });
    let noStorage = false;
    const storageRequired = !(vm && st.source === 'template');
    updateSummary();
    return formStep([
      {
        name: 'vmid', label: 'ID', type: 'number', required: true, min: 100, half: true,
        validate: (v) => idCheck(v) || (inRange(v, targetTenant()) ? null : `Erlaubt im Mandanten: ${rangeText(targetTenant())}`),
        help: tenant?.vmid_range ? `Bereich des Mandanten: ${rangeText(tenant)}` : 'Eindeutige Nummer der Instanz',
      },
      {
        name: 'storage', label: 'Speicher für Disks', type: 'select', half: true, keepUnknown: false,
        required: storageRequired, empty: storageRequired ? undefined : 'Wie Vorlage',
        // only storages on which the user may create disks (Datastore.AllocateSpace)
        options: async () => {
          const opts = await storageOptions(st.node, vm ? 'images' : 'rootdir');
          noStorage = !opts.length;
          return opts;
        },
        onLoad: (form) => { st.storage = form.get('storage'); updateSummary(); },
      },
      mine
        ? { name: 'tenantName', label: 'Mandant', type: 'select', options: [[mine.tenant.id, mine.tenant.name]], disabled: true, half: true, help: 'Neue Instanzen gehören automatisch zu Ihrem Mandanten' }
        : {
          name: 'pool', label: tenancy.tenants.length ? 'Projekt / Mandant' : 'Projekt', type: 'select', empty: 'Kein Projekt', options: tenantPools, half: true, optional: true,
          onChange: async (pool, form) => {
            const t = tenantOfPool(pool);
            if (!inRange(form.get('vmid'), t)) { st.vmid = await nextIdFor(t); form.set('vmid', st.vmid); updateSummary(); }
          },
        },
      {
        type: 'info', showIf: () => noStorage && storageRequired,
        content: alertBox('warning', mine
          ? `Ihrem Mandanten „${mine.tenant.name}“ ist auf ${st.node} kein Speicher für ${vm ? 'VM-Disks' : 'Container'} zugewiesen. Bitte wenden Sie sich an Ihren Administrator.`
          : `Auf ${st.node} gibt es keinen Speicher für ${vm ? 'VM-Disks (Inhaltstyp „Disk-Image“)' : 'Container (Inhaltstyp „Container“)'}, auf dem Sie Disks anlegen dürfen.`,
        'Kein Speicher verfügbar'),
      },
      { name: 'tags', label: 'Tags', optional: true, placeholder: 'z. B. web, produktion', half: true, validate: (v) => (splitTags(v).every((t) => /^[a-z0-9_][a-z0-9_\-+.]*$/i.test(t)) ? null : 'Ungültiges Zeichen in einem Tag') },
      { name: 'description', label: 'Beschreibung / Notizen', type: 'textarea', rows: 2, optional: true },
      { type: 'section', label: 'Verhalten' },
      { name: 'start', type: 'checkbox', label: 'Nach dem Erstellen starten' },
      { name: 'onboot', type: 'checkbox', label: 'Beim Start des Hosts automatisch starten' },
      ...(vm ? [
        { type: 'section', label: 'Virtuelle Maschine' },
        st.noKvm ? { type: 'info', content: alertBox('warning', 'Dieser Host bietet keine Hardware-Virtualisierung (KVM), z. B. weil er selbst virtualisiert ist. Die VM wird per Software emuliert (KVM deaktiviert) und läuft deutlich langsamer.', 'Keine Hardware-Virtualisierung') } : null,
        {
          name: 'cpu', label: 'CPU-Typ', type: 'select', options: CPU_TYPES, half: true, empty: st.source === 'template' ? 'Wie Vorlage' : undefined,
          help: catalogItem()?.cpu ? `${catalogItem().name} benötigt mindestens ${catalogItem().cpu}.` : '„host“ bietet maximale Leistung, verhindert aber Live-Migration auf Hosts mit anderer CPU.',
        },
        { name: 'agent', type: 'checkbox', label: 'QEMU Guest Agent aktivieren', help: 'Ermöglicht IP-Anzeige, sauberes Herunterfahren und konsistente Backups. Der Agent muss im Gast laufen.' },
        !needsAgentInstall() ? null : st.snippet
          ? { name: 'installAgent', type: 'checkbox', label: 'Guest Agent beim ersten Start automatisch installieren', help: `Per Cloud-Init (${st.snippet}). Benötigt Internetzugang der VM.`, showIf: (v) => v.agent }
          : { type: 'info', content: h('p', { class: 'small muted' }, 'Hinweis: Dieses Image enthält keinen QEMU Guest Agent. Installieren Sie das Paket „qemu-guest-agent“ im Gast, damit IP-Adressen angezeigt werden.') },
      ] : [
        { type: 'section', label: 'Container' },
        { name: 'unprivileged', type: 'checkbox', label: 'Unprivilegierter Container (empfohlen)', help: 'Erhöhte Sicherheit: root im Container ist kein root auf dem Host. Nicht nachträglich änderbar.' },
        { name: 'nesting', type: 'checkbox', label: 'Nesting aktivieren', help: 'Erforderlich für aktuelle systemd-Versionen und Docker im Container.' },
      ]),
    ]);
  }

  /* ======================================================================
     Step 6: review
     ====================================================================== */
  function stepReview() {
    const vm = isVm();
    const over = quotaProblems();
    const address = (ip, gw) => `${ip}${gw ? ` · Gateway ${gw}` : ''}`;
    const notes = [
      vm && st.source === 'image' && !st.image.volid && `Das Image „${catalogItem().name}“ wird zuerst heruntergeladen (einige hundert MB).`,
      !vm && st.ct.apl && 'Die Container-Vorlage wird zuerst heruntergeladen.',
      vm && st.noKvm && 'Ohne Hardware-Virtualisierung wird die VM per Software emuliert (langsam).',
    ].filter(Boolean);
    return {
      validate: () => !(mine && over.length),
      body: [
        over.length ? h('div', { class: 'mb-16' }, alertBox(mine ? 'danger' : 'warning', `${over.join(' · ')}.${mine ? '' : ' Als Administrator dürfen Sie die Limits überschreiten.'}`, 'Über dem Limit des Mandanten')) : null,
        notes.length ? h('div', { class: 'mb-16' }, alertBox('info', notes.join(' '))) : null,
        kv([
          ['Typ', vm ? 'Virtuelle Maschine (KVM)' : `Container (LXC, ${st.unprivileged ? 'unprivilegiert' : 'privilegiert'})`],
          ['Image', sourceLabel()],
          ['Name', st.name],
          ['ID', String(st.vmid)],
          ['Host', st.node],
          ['Ressourcen', `${st.cores} vCPU · ${fmtGiB(st.memory)} RAM · ${st.disk} GiB Disk${vm ? '' : ` · ${st.swap} MiB Swap`}`],
          vm && st.cpu ? ['CPU-Typ', st.cpu] : null,
          ['Speicher', st.storage || 'wie Vorlage'],
          ['Netzwerk', `${netText()}${st.firewall ? ' · Firewall' : ''}`],
          ...(usesIpConfig() ? [
            ['IPv4', { dhcp: 'DHCP', none: 'keine' }[st.v4] || address(st.ip, st.gw)],
            ['IPv6', { none: 'keine', auto: 'SLAAC', dhcp: 'DHCPv6' }[st.v6] || address(st.ip6, st.gw6)],
            vm ? ['Benutzer', st.user || catalogItem()?.user || 'Standard'] : null,
            ['Passwort', st.password ? 'gesetzt' : 'nicht gesetzt'],
            ['SSH-Schlüssel', String(parseSshKeys(st.sshkeys).length)],
          ] : []),
          targetTenant() ? ['Mandant', targetTenant().name] : st.pool ? ['Projekt', st.pool] : null,
          st.tags ? ['Tags', tagBadges(st.tags)] : null,
          ['Start', st.start ? 'sofort nach dem Erstellen' : 'manuell'],
        ]),
      ],
    };
  }

  /* ======================================================================
     Creation (undefined parameters are not sent)
     ====================================================================== */
  const ciParams = () => ({
    ipconfig0: buildPropString(ipConfig(st)) || undefined,
    ciuser: st.user || undefined, cipassword: st.password || undefined, sshkeys: parseSshKeys(st.sshkeys).length ? encodeSshKeys(st.sshkeys) : undefined,
    nameserver: st.nameserver || undefined, searchdomain: st.searchdomain || undefined, ciupgrade: st.ciupgrade,
  });
  const commonParams = () => ({
    onboot: st.onboot || undefined, tags: splitTags(st.tags).join(';') || undefined, description: st.description || undefined,
  });

  /** Waits for a task, showing its latest log line as detail. */
  async function follow(upid, setDetail, filter = () => true) {
    if (!isUpid(upid)) return;
    let seen = 0;
    let stop = false;
    (async () => {
      while (!stop) {
        const lines = (await api.get(`${taskPath(upid)}/log`, { start: seen, limit: 500 }).catch(() => null)) || [];
        if (lines.length) {
          seen = lines[lines.length - 1].n;
          const last = lines.map((l) => l.t).filter((t) => t && t !== 'no content' && filter(t)).pop();
          if (last && !stop) setDetail(last.length > 140 ? `${last.slice(0, 140)} …` : last);
        }
        await sleep(1500);
      }
    })();
    try {
      await waitTask(upid, { interval: 1500 });
    } catch (e) {
      throw Object.assign(e, { upid });
    } finally {
      stop = true;
    }
  }

  /** Steps of the creation: { label, run(setDetail) } */
  function buildPlan() {
    const plan = [];
    const vm = isVm();
    const host = `/nodes/${enc(st.node)}`;
    const base = `${host}/${vm ? 'qemu' : 'lxc'}/${st.vmid}`;
    const step = (label, request, filter) => plan.push({ label, run: async (setDetail) => follow(await request(), setDetail, filter) });
    const net = { ...nicNet(), firewall: st.firewall ? 1 : undefined };
    const vmParams = (p) => ({
      vmid: st.vmid, name: st.name, memory: Math.round(st.memory * 1024), cores: st.cores, sockets: 1, cpu: st.cpu, scsihw: 'virtio-scsi-single',
      agent: st.agent ? 'enabled=1' : undefined, kvm: st.noKvm ? 0 : undefined, pool: st.pool || undefined, ...commonParams(), ...p,
    });
    const resize = (key) => plan.push({
      label: `Disk auf ${st.disk} GiB vergrößern`,
      run: async (setDetail) => {
        const cur = parseSize(parsePropString((await api.get(`${base}/config`))[key], 'file').size) || 0;
        if (st.disk * GiB <= cur + 1024 ** 2) { setDetail(`Bereits ${fmtBytes(cur)}`); return; }
        await follow(await api.put(`${base}/resize`, { disk: key, size: `${st.disk}G` }), setDetail);
        setDetail(`${fmtBytes(cur)} → ${st.disk} GiB`);
      },
    });

    if (vm && st.source === 'image') {
      const item = catalogItem();
      const volid = st.image.volid || `${st.importStorage}:import/${item.file}`;
      if (!st.image.volid) {
        step(`Image „${item.name}“ herunterladen`,
          () => api.post(`${host}/storage/${enc(st.importStorage)}/download-url`, { content: 'import', filename: item.file, url: item.url }), (t) => /%|downloaded|MiB|GiB|size/i.test(t));
      }
      step('Virtuelle Maschine erstellen und Image importieren', () => api.post(`${host}/qemu`, vmParams({
        ostype: item?.ostype || 'l26', scsi0: `${st.storage}:0,import-from=${volid},discard=on,ssd=1,iothread=1`, ide2: `${st.storage}:cloudinit`,
        boot: 'order=scsi0', serial0: 'socket', net0: buildQemuNet({ model: 'virtio', ...net }),
        cicustom: st.agent && st.installAgent && needsAgentInstall() && st.snippet ? `vendor=${st.snippet}` : undefined, ...ciParams(),
      })), (t) => /%|transferred|import/i.test(t));
      resize('scsi0');
    } else if (vm && st.source === 'template') {
      const { diskKey, hasCi } = st.templateInfo;
      step('Vorlage klonen', () => api.post(`${host}/qemu/${st.template}/clone`, { newid: st.vmid, name: st.name, full: 1, storage: st.storage || undefined, pool: st.pool || undefined }), (t) => /%|transferred|drive/i.test(t));
      step('Konfiguration anwenden', async () => {
        const cfg = await api.get(`${base}/config`);
        return api.put(`${base}/config`, {
          memory: Math.round(st.memory * 1024), cores: st.cores, sockets: 1, cpu: st.cpu || undefined, kvm: st.noKvm ? 0 : undefined,
          net0: buildQemuNet({ model: 'virtio', ...(cfg.net0 && parseQemuNet(cfg.net0)), ...net }),
          ...(hasCi && ciParams()), ...commonParams(), onboot: st.onboot, agent: `enabled=${st.agent ? 1 : 0}`,
        });
      });
      if (diskKey) resize(diskKey);
    } else if (vm) {
      const win = st.isoOs.startsWith('win');
      const virtio = !win || !!st.virtioIso;
      const bus = virtio ? 'scsi0' : 'sata0';
      step('Virtuelle Maschine erstellen', () => api.post(`${host}/qemu`, vmParams({
        ostype: st.isoOs, [bus]: `${st.storage}:${st.disk},discard=on,ssd=1${virtio ? ',iothread=1' : ''}`, ide2: `${st.iso},media=cdrom`,
        net0: buildQemuNet({ model: virtio ? 'virtio' : 'e1000e', ...net }), boot: `order=${bus};ide2;net0`,
        ...(win && {
          machine: 'q35', bios: 'ovmf', efidisk0: `${st.storage}:1,efitype=4m,pre-enrolled-keys=1`, localtime: 1,
          tpmstate0: st.isoOs === 'win11' ? `${st.storage}:1,version=v2.0` : undefined, ide0: st.virtioIso ? `${st.virtioIso},media=cdrom` : undefined,
        }),
      })));
    } else {
      const { volid = `${st.ctStorage}:vztmpl/${st.ct.apl?.template}`, apl } = st.ct;
      if (apl) step('Container-Vorlage herunterladen', () => api.post(`${host}/aplinfo`, { storage: st.ctStorage, template: apl.template }));
      step('Container erstellen', () => api.post(`${host}/lxc`, {
        vmid: st.vmid, hostname: st.name, ostemplate: volid, memory: Math.round(st.memory * 1024), swap: st.swap, cores: st.cores,
        rootfs: `${st.storage}:${st.disk}`, net0: buildPropString({ name: 'eth0', ...net, ...ipConfig(st) }), unprivileged: st.unprivileged,
        features: st.nesting ? 'nesting=1' : undefined, pool: st.pool || undefined, ...commonParams(),
        password: st.password || undefined, 'ssh-public-keys': parseSshKeys(st.sshkeys).map((k) => `${k}\n`).join('') || undefined,
        nameserver: st.nameserver || undefined, searchdomain: st.searchdomain || undefined,
      }));
    }
    if (st.start) step(vm ? 'VM starten' : 'Container starten', () => api.post(`${base}/status/start`));
    return plan;
  }

  /** Runs the plan; it continues when the user opens another page. */
  async function submit() {
    const vm = isVm();
    const items = buildPlan().map((p) => {
      const stateEl = h('span', { class: 'sp-state' }, h('span', { class: 'small' }, '·'));
      const detail = h('div', { class: 'sp-detail' });
      return { ...p, stateEl, detail, el: h('div', { class: 'sp-item' }, stateEl, h('div', { class: 'sp-text' }, h('div', { class: 'strong' }, p.label), detail)) };
    });
    const resultEl = h('div');
    mount(ctx.el,
      pageHeader({ title: 'Instanz erstellen', crumbs }),
      h('div', { style: { maxWidth: '820px' } }, card({
        title: `${st.name} wird erstellt`,
        subtitle: `${vm ? 'Virtuelle Maschine' : 'Container'} ${st.vmid} auf ${st.node}`,
        body: h('div', null, h('div', { class: 'steps-progress' }, items.map((i) => i.el)), resultEl),
      })));
    window.scrollTo({ top: 0 });

    const target = { node: st.node, type: vm ? 'qemu' : 'lxc', vmid: st.vmid };
    const result = (kind, text, title, actions) => mount(resultEl, h('div', { class: 'mt-16' }, alertBox(kind, text, title, actions)));
    const setState = (it, state, content) => { it.el.className = `sp-item ${state}`; mount(it.stateEl, content); };
    const restart = () => ctx.openPage('/instances/new');
    for (const it of items) {
      setState(it, 'running', h('span', { class: 'spinner', style: { width: '12px', height: '12px' } }));
      try {
        await it.run((t) => { it.detail.textContent = t; });
        setState(it, 'done', icon('check', 13));
      } catch (e) {
        setState(it, 'error', icon('x', 13));
        it.detail.textContent = errorText(e);
        refreshClusterTasks();
        if (!ctx.alive) toastError(e, `${st.name}: „${it.label}“ fehlgeschlagen`);
        await resources.refresh().catch(() => {});
        result('danger', `Schritt „${it.label}“ ist fehlgeschlagen: ${errorText(e)}`, 'Erstellung fehlgeschlagen', [
          e.upid ? btn('Protokoll anzeigen', { size: 'sm', icon: 'list', onClick: () => showTaskLog(e.upid) }) : null,
          resources.guest(st.vmid, target) ? btn('Zur Instanz', { size: 'sm', href: guestUrl(target) }) : null,
          btn('Neu beginnen', { size: 'sm', onClick: restart }),
        ]);
        return;
      }
    }
    resources.touch();
    refreshClusterTasks();
    if (!ctx.alive) { toastOk(`${st.name} wurde erfolgreich erstellt`); return; }
    const sshUser = vm ? st.user || catalogItem()?.user : 'root';
    const tips = [
      vm && usesCloudInit() && 'Cloud-Init richtet das System beim ersten Start ein – das kann ein bis zwei Minuten dauern.',
      vm && st.source === 'iso' && 'Öffnen Sie die Konsole, um die Installation durchzuführen.',
      st.v4 === 'static' && usesIpConfig() && sshUser && `Anmeldung: ssh ${sshUser}@${st.ip.split('/')[0]}`,
    ].filter(Boolean);
    result('success', tips.join(' ') || 'Die Instanz ist bereit.', `${st.name} wurde erfolgreich erstellt`, [
      btn('Zur Instanz', { kind: 'primary', size: 'sm', icon: 'arrowRight', href: guestUrl(target) }),
      btn('Konsole', { size: 'sm', icon: 'terminal', href: guestUrl(target, 'console') }),
      btn('Weitere Instanz erstellen', { size: 'sm', icon: 'plus', onClick: restart }),
    ]);
  }

  go(0);
}
