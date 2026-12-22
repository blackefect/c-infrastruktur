// DOM helpers and UI components

import { icon } from './icons.js';
import { errorText } from './api.js';
import { copyText, fmtPct, splitTags } from './util.js';

export { icon };

/* ------------------------------------------------------------------------
   Hyperscript
   ------------------------------------------------------------------------ */
const BOOL_PROPS = new Set(['checked', 'disabled', 'selected', 'readOnly', 'open']);

export function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs !== null && attrs !== undefined && (typeof attrs !== 'object' || attrs instanceof Node || Array.isArray(attrs))) {
    children.unshift(attrs);
    attrs = null;
  }
  let value;
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = Array.isArray(v) ? v.filter(Boolean).join(' ') : v;
      else if (k === 'style' && typeof v === 'object') {
        for (const [prop, x] of Object.entries(v)) if (prop.startsWith('--')) el.style.setProperty(prop, x); else el.style[prop] = x;
      }
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2).toLowerCase(), v);
      else if (k === 'value') value = v;
      else if (BOOL_PROPS.has(k)) el[k] = !!v;
      else if (v === true) el.setAttribute(k, '');
      else el.setAttribute(k, String(v));
    }
  }
  append(el, children);
  if (value !== undefined) el.value = value;
  return el;
}

export function append(el, children) {
  for (const c of [children].flat(Infinity)) {
    if (c === null || c === undefined || c === false || c === true) continue;
    el.appendChild(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

export function mount(el, ...children) {
  el.replaceChildren();
  append(el, children);
  return el;
}

/* ------------------------------------------------------------------------
   Buttons
   ------------------------------------------------------------------------ */
export function btn(label, opts = {}) {
  const { kind, icon: ic, onClick, disabled, title, size, type = 'button', href, iconOnly, className, caret, target } = opts;
  const isIconOnly = iconOnly || (!label && ic);
  const el = h(href ? 'a' : 'button', {
    class: ['btn', kind && `btn-${kind}`, size && `btn-${size}`, isIconOnly && 'btn-icon', className, href && disabled && 'disabled'],
    type: href ? null : type,
    href,
    target,
    rel: target === '_blank' ? 'noopener' : null,
    title: title || (isIconOnly ? label : null),
    'aria-label': isIconOnly ? label : null,
    disabled: !href && disabled,
  },
  ic ? icon(ic, size === 'sm' || size === 'xs' ? 14 : 16) : null,
  isIconOnly ? null : label,
  caret ? icon('chevronDown', 14, 'caret') : null);
  if (onClick) {
    el.addEventListener('click', async (ev) => {
      if (el.classList.contains('busy')) return;
      const r = onClick(ev, el);
      if (r && typeof r.then === 'function') {
        el.classList.add('busy');
        try { await r; } catch (e) { toastError(e); } finally { el.classList.remove('busy'); }
      }
    });
  }
  return el;
}

/* ------------------------------------------------------------------------
   Status & badges
   ------------------------------------------------------------------------ */
/** Small icon button (toolbars, table rows). */
export const iconBtn = (label, ic, onClick, opts) => btn(label, { iconOnly: true, icon: ic, size: 'sm', kind: 'ghost', onClick, ...opts });
export const refreshBtn = (onClick) => iconBtn('Aktualisieren', 'refresh', onClick, { kind: null });

export const isDark = () => document.documentElement.dataset.theme === 'dark';
export const themeIcon = () => icon(isDark() ? 'sun' : 'moon', 17);
export function setTheme(theme) {
  document.documentElement.dataset.theme = theme;
  localStorage.setItem('pvecloud-theme', theme);
  document.querySelector('.tb-theme')?.replaceChildren(themeIcon());
}

export function statusEl(label, kind, pulse) {
  return h('span', { class: ['status', kind, pulse && 'pulse'] }, label);
}

const LOCKS = {
  backup: 'Backup läuft', clone: 'Wird geklont', create: 'Wird erstellt', migrate: 'Migration', rollback: 'Rollback',
  snapshot: 'Snapshot', 'snapshot-delete': 'Snapshot wird gelöscht', suspended: 'Ruhezustand', suspending: 'Geht in Ruhezustand',
  disk: 'Disk-Operation', mounted: 'Gemountet', destroyed: 'Wird gelöscht', copy: 'Kopiervorgang', fstrim: 'fstrim',
};

export function guestStatus(g) {
  if (g.template) return statusEl('Vorlage', 'info');
  if (g.lock) return statusEl(LOCKS[g.lock] || `Gesperrt (${g.lock})`, 'warn', true);
  switch (g.status) {
    case 'running':
      if (g.qmpstatus === 'paused') return statusEl('Pausiert', 'warn');
      return statusEl('Läuft', 'ok');
    case 'stopped': return statusEl('Gestoppt', '');
    case 'paused': return statusEl('Pausiert', 'warn');
    case 'suspended': return statusEl('Angehalten', 'warn');
    default: return statusEl(g.status ? `Unbekannt (${g.status})` : 'Unbekannt', 'err');
  }
}

export function nodeStatus(n) {
  return n.status === 'online' ? statusEl('Online', 'ok') : statusEl(n.status === 'offline' ? 'Offline' : (n.status || 'Unbekannt'), 'err');
}

export function badge(text, kind) {
  return h('span', { class: ['badge', kind] }, text);
}

/** Several badges: list of texts or tag string of Proxmox VE; null if there are none. */
export function tagBadges(tags) {
  const list = Array.isArray(tags) ? tags : splitTags(tags);
  return list.length ? h('span', { class: 'tags' }, list.map((t) => badge(t))) : null;
}

export const faint = (text = '–') => h('span', { class: 'faint' }, text);

/** Table cell with a main line and a smaller second line. */
export const cell2 = (main, sub, href) => h('div', null,
  h(href ? 'a' : 'div', { class: 'cell-main', href }, main), sub ? h('div', { class: 'cell-sub' }, sub) : null);

export function meter({ frac, label, text, size, title }) {
  const f = Math.max(0, Math.min(1, Number(frac) || 0));
  return h('div', { class: ['meter', size], title },
    (label || text !== undefined) ? h('div', { class: 'meter-top' }, h('span', null, label || ''), h('b', null, text ?? fmtPct(f, 0))) : null,
    h('div', { class: 'meter-track', role: 'meter', 'aria-valuenow': Math.round(f * 100), 'aria-valuemin': 0, 'aria-valuemax': 100, 'aria-label': label || 'Auslastung' },
      h('div', { class: ['meter-fill', f >= 0.9 ? 'crit' : f >= 0.75 ? 'warn' : null], style: { width: `${(f * 100).toFixed(1)}%` } })));
}

/* ------------------------------------------------------------------------
   Layout blocks
   ------------------------------------------------------------------------ */
export function card({ title, subtitle, actions, body, flush, footer, className, id } = {}) {
  return h('section', { class: ['card', className], id },
    (title || actions) ? h('div', { class: 'card-header' },
      h('div', { style: { minWidth: 0 } }, title ? h('div', { class: 'card-title' }, title) : null, subtitle ? h('div', { class: 'card-subtitle' }, subtitle) : null),
      actions ? h('div', { class: 'card-actions' }, actions) : null) : null,
    body !== undefined ? h('div', { class: ['card-body', flush && 'flush'] }, body) : null,
    footer ? h('div', { class: 'card-footer' }, footer) : null);
}

export function pageHeader({ title, subtitle, crumbs, actions, icon: ic, status }) {
  return h('div', { class: 'page-header' },
    h('div', { class: 'page-header-main' },
      crumbs ? h('nav', { class: 'crumbs', 'aria-label': 'Brotkrümel' },
        crumbs.map(([label, href], i) => [i > 0 ? icon('chevronRight', 12) : null, h(href ? 'a' : 'span', { href }, label)])) : null,
      h('h1', { class: 'page-title' }, ic ? h('span', { class: 'page-title-icon' }, icon(ic, 20)) : null, title, status || null),
      subtitle ? h('div', { class: 'page-subtitle' }, subtitle) : null),
    actions ? h('div', { class: 'page-actions' }, actions) : null);
}

export function tabsNav(items, active) {
  return h('nav', { class: 'tabs', role: 'tablist' }, items.filter(Boolean).map((it) => h('a', {
    class: ['tab', it.id === active && 'active'], role: 'tab', 'aria-selected': String(it.id === active), href: it.href,
  }, it.icon ? icon(it.icon, 15) : null, it.label, it.badge !== undefined ? badge(String(it.badge)) : null)));
}

export function segmented(options, value, onChange, { size } = {}) {
  const wrap = h('div', { class: ['seg', size === 'sm' && 'seg-sm'], role: 'radiogroup' });
  const render = (val) => {
    wrap.replaceChildren(...options.map(([v, label]) => h('button', {
      type: 'button', class: v === val ? 'active' : null, role: 'radio', 'aria-checked': v === val ? 'true' : 'false',
      onclick: () => { render(v); onChange(v); },
    }, label)));
  };
  render(value);
  wrap.setValue = render;
  return wrap;
}

export function emptyState({ icon: ic = 'info', title, text, action }) {
  return h('div', { class: 'empty' },
    h('div', { class: 'empty-icon' }, icon(ic, 24)),
    title ? h('div', { class: 'empty-title' }, title) : null,
    text ? h('div', { class: 'empty-text' }, text) : null,
    action || null);
}

export function loading(text = 'Wird geladen …') {
  return h('div', { class: 'loading' }, h('span', { class: 'spinner' }), text);
}

export function alertBox(kind, body, title, actions) {
  const ic = { danger: 'errorCircle', warning: 'alert', success: 'checkCircle' }[kind] || 'info';
  return h('div', { class: ['alert', kind], role: kind === 'danger' ? 'alert' : null },
    icon(ic, 18),
    h('div', { class: 'alert-body' },
      title ? h('div', { class: 'alert-title' }, title) : null,
      typeof body === 'string' ? h('div', { style: { whiteSpace: 'pre-line' } }, body) : body,
      actions ? h('div', { class: 'alert-actions' }, actions) : null));
}

export function errorBox(err, retry) {
  return alertBox('danger', errorText(err), 'Fehler beim Laden', retry ? [btn('Erneut versuchen', { size: 'sm', icon: 'refresh', onClick: retry })] : null);
}

export function kv(pairs) {
  const dl = h('dl', { class: 'kv' });
  for (const p of pairs) {
    if (!p) continue;
    const [label, value] = p;
    dl.append(h('dt', null, label), h('dd', null, value === undefined || value === null || value === '' ? '–' : value));
  }
  return dl;
}

export function stat({ label, value, unit, sub, icon: ic, accent, href }) {
  return h(href ? 'a' : 'div', { class: 'stat', href, style: accent ? { '--accent': accent } : null },
    h('div', { class: 'stat-label' }, ic ? icon(ic, 15) : null, label),
    h('div', { class: 'stat-value' }, value, unit ? h('small', null, unit) : null),
    sub ? h('div', { class: 'stat-sub' }, sub) : null);
}

export function copyBtn(text, label = 'Kopieren') {
  return btn(label, {
    iconOnly: true, icon: 'copy', size: 'xs', kind: 'ghost',
    onClick: async () => { await copyText(typeof text === 'function' ? text() : text); toast({ kind: 'success', title: 'In die Zwischenablage kopiert', timeout: 1800 }); },
  });
}

export function copyInline(text, display) {
  return h('span', { class: 'copy-inline' }, h('span', { class: 'mono', title: String(text) }, display ?? text), copyBtn(text));
}

export function switchToggle(checked, onChange, { disabled, label, title } = {}) {
  const input = h('input', { type: 'checkbox', checked, disabled, 'aria-label': label || title || 'Umschalten' });
  input.addEventListener('change', async () => {
    const prev = !input.checked;
    input.disabled = true;
    try {
      await onChange(input.checked);
    } catch (e) {
      input.checked = prev;
      toastError(e);
    } finally {
      input.disabled = !!disabled;
    }
  });
  return h('label', { class: 'switch', title }, input, label ? h('span', null, label) : null);
}

/* ------------------------------------------------------------------------
   Toasts
   ------------------------------------------------------------------------ */
let toastWrap = null;

export function toast({ kind = 'info', title, text, timeout, actions }) {
  if (!toastWrap || !toastWrap.isConnected) {
    toastWrap = h('div', { class: 'toasts', 'aria-live': 'polite' });
    document.body.append(toastWrap);
  }
  const ic = { success: 'checkCircle', error: 'errorCircle', warning: 'alert' }[kind] || 'info';
  let timer = null;
  const dismiss = () => {
    clearTimeout(timer);
    el.classList.add('leaving');
    setTimeout(() => el.remove(), 180);
  };
  const el = h('div', { class: ['toast', kind], role: kind === 'error' ? 'alert' : 'status' },
    icon(ic, 18),
    h('div', { class: 'toast-main' },
      h('div', { class: 'toast-title' }, title),
      text ? h('div', { class: 'toast-text' }, text) : null,
      actions ? h('div', { class: 'toast-actions' }, actions) : null),
    h('button', { class: 'toast-close', type: 'button', 'aria-label': 'Schließen', onclick: dismiss }, icon('x', 14)));
  toastWrap.append(el);
  while (toastWrap.children.length > 5) toastWrap.firstChild.remove();
  const ms = timeout ?? (kind === 'error' ? 10000 : 4500);
  if (ms > 0) timer = setTimeout(dismiss, ms);
  el.addEventListener('mouseenter', () => clearTimeout(timer));
  el.addEventListener('mouseleave', () => { if (ms > 0) timer = setTimeout(dismiss, 2500); });
}

export function toastError(e, title = 'Fehler') {
  if (!e || e.cancelled) return;
  console.error(e);
  toast({ kind: 'error', title, text: errorText(e) });
}

export function toastOk(title, text) {
  toast({ kind: 'success', title, text });
}

/* ------------------------------------------------------------------------
   Floating: menus & popovers
   ------------------------------------------------------------------------ */
let floatEl = null;
let floatAnchor = null;

export function closeFloating() {
  if (floatEl) floatEl.remove();
  floatEl = null;
  floatAnchor = null;
  document.removeEventListener('mousedown', onOutside, true);
  document.removeEventListener('keydown', onFloatKey, true);
  window.removeEventListener('resize', closeFloating);
}

function onOutside(e) {
  if (!floatEl) return;
  if (!floatEl.contains(e.target) && !floatAnchor?.contains?.(e.target)) closeFloating(); // anchor click toggles
}

function onFloatKey(e) {
  if (!floatEl) return;
  if (e.key === 'Escape') { e.stopPropagation(); const a = floatAnchor; closeFloating(); a?.focus?.(); return; }
  if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
    const items = [...floatEl.querySelectorAll('.menu-item:not([disabled])')];
    if (!items.length) return;
    e.preventDefault();
    const idx = items.indexOf(document.activeElement);
    const next = e.key === 'ArrowDown' ? (idx + 1) % items.length : (idx - 1 + items.length) % items.length;
    items[next].focus();
  }
}

function placeFloating(anchor, el, align) {
  const r = anchor.getBoundingClientRect();
  const w = el.offsetWidth;
  const hgt = el.offsetHeight;
  let left = align === 'left' ? r.left : r.right - w;
  left = Math.max(8, Math.min(left, window.innerWidth - w - 8));
  let top = r.bottom + 4;
  if (top + hgt > window.innerHeight - 8) top = Math.max(8, r.top - hgt - 4);
  el.style.left = `${left}px`;
  el.style.top = `${top}px`;
}

export function showFloating(anchor, el, { align = 'right' } = {}) {
  if (floatEl && floatAnchor === anchor) { closeFloating(); return null; }
  closeFloating();
  document.body.append(el);
  placeFloating(anchor, el, align);
  floatEl = el;
  floatAnchor = anchor;
  document.addEventListener('mousedown', onOutside, true);
  document.addEventListener('keydown', onFloatKey, true);
  window.addEventListener('resize', closeFloating);
  return el;
}

export function showMenu(anchor, items, opts = {}) {
  const menu = h('div', { class: 'menu', role: 'menu' });
  for (const it of items) {
    if (!it) continue;
    if (it === 'sep') { menu.append(h('div', { class: 'menu-sep' })); continue; }
    if (it.header) { menu.append(h('div', { class: 'menu-header' }, it.header)); continue; }
    if (it.node) { menu.append(it.node); continue; }
    const item = h(it.href ? 'a' : 'button', {
      class: ['menu-item', it.danger && 'danger'], role: 'menuitem', href: it.href, target: it.target,
      rel: it.target === '_blank' ? 'noopener' : null, disabled: it.disabled, type: it.href ? null : 'button', title: it.title,
    }, it.icon ? icon(it.icon, 15) : null, it.label, it.hint ? h('span', { class: 'hint' }, it.hint) : null);
    item.addEventListener('click', (e) => {
      closeFloating();
      if (it.onClick) {
        const r = it.onClick(e);
        if (r && typeof r.catch === 'function') r.catch(toastError);
      }
    });
    menu.append(item);
  }
  if (showFloating(anchor, menu, opts)) menu.querySelector('.menu-item:not([disabled])')?.focus({ preventScroll: true });
}

/** Opens a menu at the mouse position (event "contextmenu"). */
export function showContextMenu(e, items) {
  e.preventDefault();
  e.stopPropagation();
  const { clientX: x, clientY: y } = e;
  showMenu({ getBoundingClientRect: () => ({ left: x, right: x + 1, top: y, bottom: y + 1 }) }, items, { align: 'left' });
}

export function menuButton(label, items, opts = {}) {
  const b = btn(label, { ...opts, caret: !opts.iconOnly });
  b.setAttribute('aria-haspopup', 'menu');
  b.addEventListener('click', (e) => {
    e.stopPropagation();
    showMenu(b, typeof items === 'function' ? items() : items, { align: opts.align || 'right' });
  });
  return b;
}

/** "…" button with the actions of a table row. */
export const moreMenu = (items, label = 'Aktionen') => menuButton(label, items, { iconOnly: true, icon: 'more', size: 'sm', kind: 'ghost' });

/* ------------------------------------------------------------------------
   Modals
   ------------------------------------------------------------------------ */
const modalStack = [];

export function closeAllModals() {
  [...modalStack].reverse().forEach((m) => m.close());
}

export function openModal({ title, body, buttons = [], size, onClose, dismissable = true, flush, icon: ic }) {
  const prevFocus = document.activeElement;
  const footerEl = h('div', { class: 'modal-footer' });
  const bodyEl = h('div', { class: ['modal-body', flush && 'flush'] }, body);
  let busy = false;
  let closed = false;
  const close = (result) => {
    if (closed) return;
    closed = true;
    document.removeEventListener('keydown', onKey);
    backdrop.remove();
    modalStack.splice(modalStack.indexOf(api), 1);
    if (onClose) onClose(result);
    if (prevFocus?.isConnected) prevFocus.focus?.({ preventScroll: true });
  };
  const closeBtn = h('button', { class: 'btn btn-ghost btn-sm btn-icon', type: 'button', 'aria-label': 'Schließen', onclick: () => { if (!busy) close(); } }, icon('x', 16));
  const titleEl = h('div', { class: 'modal-title' }, ic ? icon(ic, 18) : null, h('span', { class: 'ellipsis' }, title));
  const dialog = h('div', { class: ['modal', size], role: 'dialog', 'aria-modal': 'true', 'aria-label': typeof title === 'string' ? title : null },
    h('div', { class: 'modal-header' }, titleEl, closeBtn), bodyEl, footerEl);
  const backdrop = h('div', { class: 'modal-backdrop' }, dialog);
  backdrop.addEventListener('mousedown', (e) => { if (e.target === backdrop && dismissable && !busy) close(); });
  function onKey(e) {
    if (e.key === 'Escape' && modalStack.at(-1) === api && dismissable && !busy && !floatEl) {
      e.stopPropagation();
      close();
    }
  }
  const setButtons = (btns) => {
    mount(footerEl, btns);
    footerEl.classList.toggle('hidden', !footerEl.childNodes.length);
  };
  setButtons(buttons);
  document.addEventListener('keydown', onKey);
  document.body.append(backdrop);
  const api = {
    body: bodyEl, close, setButtons,
    setBusy(b) { busy = b; closeBtn.disabled = b; },
    setTitle(t) { titleEl.lastChild.textContent = t; },
    get closed() { return closed; },
  };
  modalStack.push(api);
  requestAnimationFrame(() => {
    const f = dialog.querySelector('.modal-body input:not([type=hidden]):not([type=checkbox]):not([disabled]):not([readonly]), .modal-body select:not([disabled]), .modal-body textarea:not([disabled])')
      || dialog.querySelector('.modal-footer .btn-primary') || closeBtn;
    f.focus({ preventScroll: true });
  });
  return api;
}

/** Resolves to false (cancelled), true or – with `checks` – the state of the checkboxes by name. */
export function confirmDialog({ title, message, confirmText = 'Bestätigen', danger = false, typeToConfirm, checks = [] }) {
  return new Promise((resolve) => {
    let input = null;
    const boxes = checks.map((c) => h('input', { type: 'checkbox', checked: c.checked }));
    const confirmBtn = btn(confirmText, { kind: danger ? 'danger' : 'primary', onClick: () => m.close(true) });
    const body = h('div', { class: 'flex-col gap-12' },
      typeof message === 'string' ? h('div', { style: { whiteSpace: 'pre-line' } }, message) : message,
      checks.length ? h('div', { class: 'flex-col' }, checks.map((c, i) => h('div', null,
        h('label', { class: 'check' }, boxes[i], h('span', null, c.label)), c.help ? h('div', { class: 'check-help' }, c.help) : null))) : null,
      typeToConfirm ? h('div', { class: 'field' },
        h('label', { class: 'field-label' }, 'Zur Bestätigung ', h('code', null, typeToConfirm), ' eingeben'),
        input = h('input', { class: 'input', autocomplete: 'off', spellcheck: 'false' })) : null);
    if (input) {
      confirmBtn.disabled = true;
      input.addEventListener('input', () => { confirmBtn.disabled = input.value.trim() !== String(typeToConfirm); });
      input.addEventListener('keydown', (e) => { if (e.key === 'Enter' && !confirmBtn.disabled) m.close(true); });
    }
    const m = openModal({
      title, body, size: 'sm', icon: danger ? 'alert' : null,
      buttons: [btn('Abbrechen', { onClick: () => m.close() }), confirmBtn],
      onClose: (r) => resolve(r === true && checks.length ? Object.fromEntries(checks.map((c, i) => [c.name, boxes[i].checked])) : r === true),
    });
  });
}

/** Asks before `action(answer)` – by default a deletion – and reports `done`; false if cancelled. */
export async function confirmAction({ done, ...opts }, action) {
  const answer = await confirmDialog({ confirmText: 'Löschen', danger: true, ...opts });
  if (!answer) return false;
  if (await action(answer) !== false && done) toastOk(done);
  return true;
}

export function infoDialog(opts) {
  const m = openModal({ ...opts, buttons: [btn('Schließen', { kind: 'primary', onClick: () => m.close() })] });
}

/* ------------------------------------------------------------------------
   Forms
   ------------------------------------------------------------------------ */
/** Options are values or [value, label] pairs. */
const normOptions = (opts) => (opts || []).map((o) => (Array.isArray(o) ? { value: String(o[0]), label: o[1] ?? String(o[0]) } : { value: String(o), label: String(o) }));
const isOn = (v) => v === true || v === 1 || v === '1';

/** Form from field descriptions; empty entries (null, false) of `fields` are skipped. */
export function createForm(fields, initial = {}, { onChange } = {}) {
  const entries = [];
  const el = h('div', { class: 'form' });
  const api = {};
  const entryOf = (name) => entries.find((e) => e.f.name === name);
  const add = (entry) => { entries.push(entry); el.append(entry.wrap); };

  const refresh = () => {
    const values = api.getValues({ all: true });
    for (const e of entries) {
      if (e.f.showIf) e.wrap.classList.toggle('hidden', !e.f.showIf(values));
      if (e.f.type === 'info' && typeof e.f.content === 'function') mount(e.body, e.f.content(values));
    }
  };
  const changed = (name) => {
    refresh();
    const e = entryOf(name);
    if (e.f.onChange) e.f.onChange(e.get(), api);
    if (onChange) onChange(name, api);
  };

  fields.filter(Boolean).forEach((f) => {
    const { name } = f;
    if (f.type === 'section') { add({ f, wrap: h('div', { class: 'form-section' }, f.label) }); return; }
    if (f.type === 'info') {
      const body = h('div', null, typeof f.content === 'function' ? null : f.content);
      add({ f, body, wrap: h('div', { class: 'form-info' }, body) });
      return;
    }
    const init = initial[name] !== undefined ? initial[name] : f.value;
    const entry = { f, wrap: null, input: null, errEl: h('div', { class: 'field-error hidden' }) };
    let control;
    const id = `f-${name}-${Math.random().toString(36).slice(2, 7)}`;
    switch (f.type) {
      case 'checkbox': {
        const input = h('input', { type: 'checkbox', id, checked: isOn(init), disabled: f.disabled });
        input.addEventListener('change', () => changed(name));
        control = h('label', { class: 'check' }, input, h('span', null, f.label));
        entry.input = input;
        entry.get = () => input.checked;
        entry.set = (v) => { input.checked = isOn(v); };
        break;
      }
      case 'select': {
        const select = h('select', { class: 'input', id, disabled: f.disabled });
        let current = String(init ?? '');
        const fill = (opts) => {
          const list = normOptions(opts);
          select.replaceChildren(
            ...(f.empty !== undefined ? [h('option', { value: '' }, f.empty)] : []),
            ...list.map((o) => h('option', { value: o.value }, o.label)),
          );
          if (current !== '' && !list.some((o) => o.value === current)) {
            if (f.keepUnknown === false) current = '';
            else select.append(h('option', { value: current }, current));
          }
          if (current === '' && f.empty === undefined && list.length) current = list[0].value;
          select.value = current;
        };
        if (typeof f.options === 'function') {
          select.append(h('option', { value: current }, 'Wird geladen …'));
          select.disabled = true;
          Promise.resolve(f.options()).then((opts) => { fill(opts); select.disabled = !!f.disabled; refresh(); if (f.onLoad) f.onLoad(api); })
            .catch((e) => { select.replaceChildren(h('option', { value: '' }, `Fehler: ${e.message}`)); });
        } else {
          fill(f.options);
        }
        select.addEventListener('change', () => { current = select.value; changed(name); });
        control = select;
        entry.input = select;
        entry.get = () => select.value;
        entry.set = (v) => { current = String(v ?? ''); select.value = current; };
        entry.setOptions = fill;
        break;
      }
      case 'multiselect': {
        const box = h('div', { class: 'picker-list', style: { maxHeight: f.height || '200px' } });
        let selected = new Set((Array.isArray(init) ? init : String(init || '').split(/[,;\s]+/)).filter(Boolean).map(String));
        const fill = (opts) => {
          box.replaceChildren(...normOptions(opts).map((o) => {
            const cb = h('input', { type: 'checkbox', checked: selected.has(o.value) });
            cb.addEventListener('change', () => { if (cb.checked) selected.add(o.value); else selected.delete(o.value); changed(name); });
            return h('label', { class: 'check', style: { padding: '7px 12px', display: 'flex', borderBottom: '1px solid var(--border)' } }, cb, h('span', null, o.label));
          }));
          if (!box.childNodes.length) box.append(h('div', { class: 'muted small', style: { padding: '10px 12px' } }, f.emptyText || 'Keine Einträge'));
        };
        if (typeof f.options === 'function') {
          box.append(loading());
          Promise.resolve(f.options()).then(fill).catch((e) => box.replaceChildren(h('div', { class: 'text-danger small', style: { padding: '10px' } }, e.message)));
        } else fill(f.options);
        control = box;
        entry.get = () => [...selected];
        entry.set = (v) => { selected = new Set((v || []).map(String)); };
        break;
      }
      case 'segmented': {
        let val = init ?? normOptions(f.options)[0]?.value;
        control = segmented(normOptions(f.options).map((o) => [o.value, o.label]), String(val), (v) => { val = v; changed(name); });
        entry.get = () => val;
        entry.set = (v) => { val = String(v); control.setValue(val); };
        break;
      }
      case 'textarea': {
        const ta = h('textarea', { class: ['input', f.mono && 'mono'], id, rows: f.rows || 4, placeholder: f.placeholder, disabled: f.disabled, readOnly: f.readonly, spellcheck: f.mono ? 'false' : null });
        ta.value = init ?? '';
        ta.addEventListener('input', () => changed(name));
        control = ta;
        entry.input = ta;
        entry.get = () => ta.value.trim();
        entry.set = (v) => { ta.value = v ?? ''; };
        break;
      }
      case 'custom': {
        const c = f.render(api, init);
        control = c.el;
        entry.get = c.get;
        entry.set = c.set || (() => {});
        entry.input = c.input || null;
        if (c.input) c.input.addEventListener('input', () => changed(name));
        break;
      }
      default: {
        const type = f.type || 'text';
        const input = h('input', {
          class: 'input', id, type, placeholder: f.placeholder, disabled: f.disabled, readOnly: f.readonly,
          min: f.min, max: f.max, step: f.step, autocomplete: f.autocomplete || (type === 'password' ? 'new-password' : 'off'),
          spellcheck: 'false', inputmode: f.inputmode, list: f.suggest && `${id}-list`,
        });
        input.value = String(init ?? '');
        input.addEventListener('input', () => changed(name));
        entry.input = input;
        entry.get = () => {
          const v = type === 'password' ? input.value : input.value.trim();
          if (type === 'number') return v === '' ? undefined : Number(v);
          return v;
        };
        entry.set = (v) => { input.value = String(v ?? ''); };
        const parts = [input];
        if (type === 'password') {
          const eye = h('button', { class: 'btn btn-icon', type: 'button', title: 'Anzeigen', tabindex: '-1' }, icon('eye', 16));
          eye.addEventListener('click', () => {
            input.type = input.type === 'password' ? 'text' : 'password';
            eye.replaceChildren(icon(input.type === 'password' ? 'eye' : 'eyeOff', 16));
          });
          parts.push(eye);
        }
        if (f.suffix) parts.push(h('span', { class: 'addon' }, f.suffix));
        if (f.button) parts.push(f.button(api));
        control = parts.length > 1 ? h('div', { class: 'input-group' }, parts) : input;
      }
    }

    const isCheck = f.type === 'checkbox';
    entry.wrap = h('div', { class: ['field', f.half && 'half'] },
      !isCheck && f.label ? h('label', { class: 'field-label', for: id },
        f.label, f.required ? h('span', { class: 'req', 'aria-hidden': 'true' }, '*') : null,
        f.optional ? h('span', { class: 'opt' }, '(optional)') : null) : null,
      control,
      f.suggest ? h('datalist', { id: `${id}-list` }, f.suggest.map(([value, label]) => h('option', { value }, label))) : null,
      f.help ? h('div', { class: ['field-help', isCheck && 'check-help'] }, f.help) : null,
      entry.errEl);
    add(entry);
  });

  const visible = (e) => !e.wrap.classList.contains('hidden');
  const problem = ({ f }, v, values) => {
    if (v === undefined || v === null || v === '' || (Array.isArray(v) && !v.length)) return f.required ? 'Pflichtfeld' : null;
    if (f.type === 'number') {
      if (Number.isNaN(v)) return 'Ungültige Zahl';
      if (v < f.min) return `Minimum: ${f.min}`;
      if (v > f.max) return `Maximum: ${f.max}`;
    }
    if (f.pattern && !f.pattern.test(v)) return f.patternMsg || 'Ungültiges Format';
    return f.validate ? f.validate(v, values) : null;
  };

  api.el = el;
  /** Values of the visible (or all) fields by name. */
  api.getValues = ({ all = false } = {}) => Object.fromEntries(entries.filter((e) => e.get && (all || visible(e))).map((e) => [e.f.name, e.get()]));
  api.get = (name) => entryOf(name)?.get();
  api.set = (name, v) => { const e = entryOf(name); if (e) { e.set(v); refresh(); } };
  api.setOptions = (name, opts) => entryOf(name)?.setOptions(opts);
  api.input = (name) => entryOf(name)?.input;
  api.refresh = refresh;
  api.setErrors = (errs) => {
    for (const [k, v] of Object.entries(errs || {})) {
      const e = entryOf(k);
      if (!e || !visible(e)) continue;
      e.errEl.textContent = String(v).trim();
      e.errEl.classList.remove('hidden');
      if (e.input) e.input.classList.add('invalid');
    }
  };
  api.validate = () => {
    const values = api.getValues();
    const errors = {};
    for (const e of entries) {
      if (!e.get) continue;
      e.errEl.classList.add('hidden');
      if (e.input) e.input.classList.remove('invalid');
      const msg = visible(e) && problem(e, values[e.f.name], values);
      if (msg) errors[e.f.name] = msg;
    }
    api.setErrors(errors);
    entries.find((e) => errors[e.f.name] && e.input)?.input.focus();
    return !Object.keys(errors).length;
  };
  refresh();
  return api;
}

/** Two password fields that must match (names "password" and "password2"). */
export const passwordFields = (label = 'Passwort', again = 'Wiederholen', opts = {}) => [
  { name: 'password', label, type: 'password', required: true, validate: (v) => (v.length < 8 ? 'Mindestens 8 Zeichen' : null), ...opts },
  { name: 'password2', label: again, type: 'password', required: true, validate: (v, all) => (v !== all.password ? 'Passwörter stimmen nicht überein' : null), ...opts },
];

/**
 * Dialog with a form. Resolves to null (cancelled) or the result of onSubmit – the values of the
 * form if it returns nothing. Errors of onSubmit are shown in the dialog, `done` is the message on success
 * (false = failed, already reported).
 */
export function formDialog({ title, fields, values = {}, submitText = 'Speichern', size, intro, onSubmit, done, danger, icon: ic }) {
  return new Promise((resolve) => {
    const form = createForm(fields, values);
    const errBox = h('div', { class: 'hidden mb-alert' });
    const body = h('div', null,
      intro ? (typeof intro === 'string' ? h('p', { class: 'muted', style: { marginBottom: '16px' } }, intro) : h('div', { class: 'mb-16' }, intro)) : null,
      errBox, form.el);
    const submitBtn = btn(submitText, { kind: danger ? 'danger' : 'primary' });
    const submit = async () => {
      if (submitBtn.classList.contains('busy')) return;
      errBox.classList.add('hidden');
      if (!form.validate()) return;
      const vals = form.getValues();
      submitBtn.classList.add('busy');
      m.setBusy(true);
      try {
        const r = onSubmit ? await onSubmit(vals, form) : vals;
        m.close(r ?? vals);
        if (done && r !== false) toastOk(...[].concat(done));
      } catch (e) {
        form.setErrors(e && e.errors);
        mount(errBox, alertBox('danger', errorText(e)));
        errBox.classList.remove('hidden');
        submitBtn.classList.remove('busy');
        m.setBusy(false);
      }
    };
    submitBtn.addEventListener('click', submit);
    form.el.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && e.target.tagName === 'INPUT' && e.target.type !== 'checkbox') { e.preventDefault(); submit(); }
    });
    const m = openModal({
      title, body, size, icon: ic,
      buttons: [btn('Abbrechen', { onClick: () => m.close() }), submitBtn],
      onClose: (r) => resolve(r ?? null),
    });
  });
}

/* ------------------------------------------------------------------------
   Data table
   ------------------------------------------------------------------------ */
function cmp(a, b) {
  const an = a === null || a === undefined || a === '';
  const bn = b === null || b === undefined || b === '';
  if (an && bn) return 0;
  if (an) return 1;
  if (bn) return -1;
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  return String(a).localeCompare(String(b), 'de', { numeric: true, sensitivity: 'base' });
}

/**
 * Sortable, searchable table. Columns: key, title, render(row), sort (true or value of a row),
 * search(row), align, width, className; empty entries are skipped.
 * `rowActions(row)` returns the buttons at the end of a row, `rowMenu(row)` the items of its context menu,
 * `bulkActions(rows)` the buttons for selected rows.
 */
export function createTable(opts) {
  const {
    rowKey = (r) => r.id, selectable = false, onRowClick, rowActions, rowMenu, empty = 'Keine Einträge vorhanden.',
    search = false, searchPlaceholder = 'Filtern …', toolbar, defaultSort, rowClass, footer = true, compact,
    bulkActions, maxRows = 2000, searchExtra, filter = null,
  } = opts;
  const columns = opts.columns.concat(rowActions && {
    key: 'actions', className: 'col-actions', render: (r) => h('div', { class: 'row-actions' }, rowActions(r)),
  }).filter(Boolean);
  let rows = null; // null: still loading
  let filtered = [];
  let sort = defaultSort || null;
  let filterText = '';
  let extFilter = filter;
  const selected = new Set();
  let error = null;

  const thead = h('thead');
  const tbody = h('tbody');
  const table = h('table', { class: ['table', compact && 'compact'] }, thead, tbody);
  const searchInput = search ? h('input', { class: 'input', type: 'search', placeholder: searchPlaceholder, 'aria-label': 'Tabelle filtern' }) : null;
  if (searchInput) searchInput.addEventListener('input', () => { filterText = searchInput.value.trim().toLowerCase(); render(); });
  const bulkbar = h('div', { class: 'bulkbar hidden' });
  const footerEl = footer ? h('div', { class: 'table-footer' }) : null;
  const toolbarEl = search || toolbar
    ? h('div', { class: 'table-toolbar' },
      search ? h('div', { class: 'table-search' }, icon('search', 15), searchInput) : null,
      toolbar, h('div', { class: 'spacer' }))
    : null;
  const el = h('div', { class: 'table-container' }, toolbarEl, bulkbar, h('div', { class: 'table-wrap' }, table), footerEl);

  function searchText(r) {
    let s = columns.map((c) => {
      if (c.search) return c.search(r);
      const v = r[c.key];
      return typeof v === 'string' || typeof v === 'number' ? v : '';
    }).join(' ');
    if (searchExtra) s += ` ${searchExtra(r)}`;
    return s.toLowerCase();
  }

  function compute() {
    let out = rows || [];
    if (extFilter) out = out.filter(extFilter);
    if (filterText) {
      const terms = filterText.split(/\s+/);
      out = out.filter((r) => { const hay = searchText(r); return terms.every((t) => hay.includes(t)); });
    }
    if (sort) {
      const col = columns.find((c) => c.key === sort.key);
      if (col && col.sort) {
        const fn = typeof col.sort === 'function' ? col.sort : (r) => r[col.key];
        out = [...out].sort((a, b) => cmp(fn(a), fn(b)));
        if (sort.dir === 'desc') out.reverse();
      }
    }
    filtered = out;
  }

  function renderHead() {
    const tr = h('tr');
    if (selectable) {
      const keys = filtered.map(rowKey);
      const count = keys.filter((k) => selected.has(k)).length;
      const cb = h('input', { type: 'checkbox', class: 'cb', 'aria-label': 'Alle auswählen' });
      cb.checked = count > 0 && count === keys.length;
      cb.indeterminate = count > 0 && count < keys.length;
      cb.addEventListener('change', () => {
        keys.forEach((k) => (cb.checked ? selected.add(k) : selected.delete(k)));
        render();
      });
      tr.append(h('th', { class: 'col-check' }, cb));
    }
    for (const col of columns) {
      const sortable = !!col.sort;
      const th = h('th', { class: [col.align === 'right' && 'num', sortable && 'sortable', col.className], style: col.width ? { width: col.width } : null, scope: 'col' }, col.title ?? '');
      if (sortable) {
        if (sort && sort.key === col.key) th.append(h('span', { class: 'sort' }, icon(sort.dir === 'asc' ? 'arrowUp' : 'arrowDown', 11)));
        th.setAttribute('aria-sort', sort && sort.key === col.key ? (sort.dir === 'asc' ? 'ascending' : 'descending') : 'none');
        th.addEventListener('click', () => {
          sort = sort && sort.key === col.key ? { key: col.key, dir: sort.dir === 'asc' ? 'desc' : 'asc' } : { key: col.key, dir: 'asc' };
          render();
        });
      }
      tr.append(th);
    }
    thead.replaceChildren(tr);
  }

  function updateBulk() {
    if (!bulkActions) return;
    const sel = (rows || []).filter((r) => selected.has(rowKey(r)));
    bulkbar.classList.toggle('hidden', !sel.length);
    mount(bulkbar, sel.length ? [
      h('strong', null, `${sel.length} ausgewählt`),
      bulkActions(sel),
      h('span', { class: 'spacer' }),
      btn('Auswahl aufheben', { size: 'sm', kind: 'ghost', onClick: () => api.clearSelection() }),
    ] : null);
  }

  function render() {
    compute();
    renderHead();
    if (!filtered.length) {
      const [content, attrs] = error && !(rows || []).length ? [errorBox(error), { style: { padding: '16px' } }]
        : !rows ? [loading()]
          : [rows.length ? 'Keine Treffer für den aktuellen Filter.' : (typeof empty === 'function' ? empty() : empty), { class: 'table-empty' }];
      mount(tbody, h('tr', null, h('td', { colspan: columns.length + (selectable ? 1 : 0), ...attrs }, content)));
    } else {
      const frag = document.createDocumentFragment();
      for (const r of filtered.slice(0, maxRows)) {
        const key = rowKey(r);
        const tr = h('tr', { class: [onRowClick && 'clickable', selected.has(key) && 'selected', rowClass && rowClass(r)] });
        if (selectable) {
          const cb = h('input', { type: 'checkbox', class: 'cb', checked: selected.has(key), 'aria-label': 'Zeile auswählen' });
          cb.addEventListener('click', (e) => e.stopPropagation());
          cb.addEventListener('change', () => {
            if (cb.checked) selected.add(key); else selected.delete(key);
            tr.classList.toggle('selected', cb.checked);
            renderHead();
            updateBulk();
            updateFooter();
          });
          tr.append(h('td', { class: 'col-check' }, cb));
        }
        for (const col of columns) {
          const v = col.render ? col.render(r) : r[col.key];
          tr.append(h('td', { class: [col.align === 'right' && 'num', col.className] }, v === undefined || v === null || v === '' ? '–' : v));
        }
        if (onRowClick) {
          tr.addEventListener('click', (e) => {
            if (e.target.closest('a,button,input,select,textarea,label,.no-row-click')) return;
            if (String(window.getSelection())) return;
            onRowClick(r);
          });
        }
        if (rowMenu) tr.addEventListener('contextmenu', (e) => showContextMenu(e, rowMenu(r)));
        frag.append(tr);
      }
      tbody.replaceChildren(frag);
    }
    updateFooter();
    updateBulk();
  }

  function updateFooter() {
    if (!footerEl) return;
    const total = (rows || []).length;
    footerEl.replaceChildren(
      h('span', null, filtered.length === total ? `${total} ${total === 1 ? 'Eintrag' : 'Einträge'}` : `${filtered.length} von ${total} Einträgen`),
      selectable && selected.size ? h('span', null, `${selected.size} ausgewählt`) : h('span'),
    );
  }

  const api = {
    el,
    setRows(r) {
      rows = r || [];
      error = null;
      const keys = new Set(rows.map(rowKey));
      for (const k of selected) if (!keys.has(k)) selected.delete(k);
      render();
    },
    /** Runs load() (rows of the table) and shows an error in the table. */
    async load(load) { try { api.setRows(await load()); } catch (e) { api.setError(e); } },
    setError(e) { error = e; render(); },
    setFilter(fn) { extFilter = fn; render(); },
    clearSelection() { selected.clear(); render(); },
    rerender: render,
    get rows() { return rows || []; },
  };
  render();
  return api;
}

/* ------------------------------------------------------------------------
   Misc
   ------------------------------------------------------------------------ */
export function secretBox(value) {
  return h('div', { class: 'secret-box' }, h('code', null, value), btn('Kopieren', {
    icon: 'copy', onClick: async () => { await copyText(value); toast({ kind: 'success', title: 'Kopiert', timeout: 1500 }); },
  }));
}

