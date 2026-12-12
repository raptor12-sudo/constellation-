import {
  Boxes,
  ChevronDown,
  Download,
  LoaderCircle,
  LogOut,
  Map as MapIcon,
  Network,
  Radar,
  ScanSearch,
  ScrollText,
  Search,
  Server,
  Settings as SettingsIcon,
  Table2,
  TriangleAlert,
  Layers,
  X,
  EyeOff,
  Eye,
} from 'lucide';
import { downloadCsv, setToken } from '../api';
import { leaveSettings, navigate, onSettingsRoute } from '../router';
import { deviceById, runningTypes, state, subscribe, update, type Route } from '../state';
import type { ScanType } from '../types';
import { api, ApiError } from '../api';
import { h, icon, isMobile, setChildren } from '../util/dom';
import { netLabel, scanLabel, timeAgo } from '../util/format';
import { brandMark } from './brand';
import { renderDetails } from './details';
import { createLogs } from './logs';
import { createMapView, focusOnMap, mapActions } from './map';
import { openSettings } from './settings';
import { renderTable } from './table';
import { toast } from './toast';

const PAGES: Record<Route, { title: string; desc: string }> = {
  map: { title: 'Carte du réseau', desc: 'Hôtes, conteneurs et réseaux découverts, en direct.' },
  table: { title: 'Inventaire', desc: 'Une ligne par interface réseau : IP, MAC, fabricant, ports.' },
  logs: { title: 'Journal', desc: 'Activité des scans et événements du système.' },
};

const SCAN_MENU: { type: ScanType | 'all'; icon: typeof Radar; desc: string }[] = [
  { type: 'fast', icon: Radar, desc: 'Qui est en ligne ? Ping et ARP, quelques secondes.' },
  { type: 'docker', icon: Boxes, desc: 'Conteneurs, réseaux et IP via Docker.' },
  { type: 'deep', icon: ScanSearch, desc: 'Ports, services et OS. Plus long.' },
  { type: 'all', icon: Layers, desc: 'Découverte, Docker puis approfondi.' },
];

export interface ShellOptions {
  authEnabled: boolean;
  user: string | null;
}

export function mountShell(root: HTMLElement, opts: ShellOptions): void {
  const app = h('div.app', { 'data-route': state.route });

  // ── Sidebar ────────────────────────────────────────────────────────────
  const navItem = (route: Route | 'settings', ic: typeof Radar, label: string): HTMLAnchorElement =>
    h('a.nav-item', { href: `#/${route}`, 'data-nav': route, title: label }, icon(ic), h('span', {}, label), h('span.count'));
  const nav = [navItem('map', MapIcon, 'Carte'), navItem('table', Table2, 'Tableau'), navItem('logs', ScrollText, 'Journal')];
  const settingsNav = navItem('settings', SettingsIcon, 'Réglages');
  const sideStatus = h('div.sidebar-meta');
  const sidebar = h(
    'aside.sidebar',
    { 'aria-label': 'Navigation' },
    h('div.brand', {}, brandMark(), h('span', {}, 'Constellation')),
    h('div.nav-label', {}, 'Réseau'),
    ...nav,
    h('div.nav-label', {}, 'Système'),
    settingsNav,
    h(
      'div.sidebar-foot',
      {},
      sideStatus,
      opts.authEnabled
        ? h('button.nav-item', { onclick: logout, title: 'Se déconnecter' }, icon(LogOut), h('span', {}, opts.user ? `Déconnexion (${opts.user})` : 'Déconnexion'))
        : null,
    ),
  );

  // ── Banner (auth disabled) ─────────────────────────────────────────────
  let banner: HTMLElement | null = null;
  const bannerKey = 'constellation.banner.noauth';
  if (!opts.authEnabled && sessionStorage.getItem(bannerKey) !== '1') {
    banner = h(
      'div.banner',
      { role: 'note' },
      icon(TriangleAlert),
      'Authentification désactivée : toute personne ayant accès à ce port voit l’inventaire du réseau. Définissez AUTH_PASSWORD pour la protéger.',
      h('button', {
        'aria-label': 'Masquer l’avertissement',
        onclick: () => {
          sessionStorage.setItem(bannerKey, '1');
          banner?.remove();
        },
      }, icon(X)),
    );
  }

  // ── Header ─────────────────────────────────────────────────────────────
  const title = h('h1');
  const desc = h('p');
  const pills = h('div.stat-pills');
  const progress = h('div.scan-progress', { hidden: true, role: 'progressbar', 'aria-label': 'Progression du scan' }, h('span'));
  const scanBtnLabel = h('span', {}, 'Scanner');
  const scanBtnIcon = h('span', { style: 'display:grid' }, icon(Radar));
  const scanBtn = h('button.btn.btn-primary', { 'aria-haspopup': 'menu', 'aria-expanded': 'false' }, scanBtnIcon, scanBtnLabel, icon(ChevronDown));
  const scanWrap = h('div', { style: 'position:relative' }, scanBtn);
  let menu: HTMLElement | null = null;
  const closeMenu = (): void => {
    menu?.remove();
    menu = null;
    scanBtn.setAttribute('aria-expanded', 'false');
    document.removeEventListener('pointerdown', outside, true);
  };
  const outside = (e: Event): void => {
    if (menu && !scanWrap.contains(e.target as Node)) closeMenu();
  };
  scanBtn.addEventListener('click', () => {
    if (menu) return closeMenu();
    const running = runningTypes();
    menu = h(
      'div.menu',
      { role: 'menu', style: 'right:0;top:calc(100% + 6px)' },
      SCAN_MENU.map((m, i) => [
        i === 3 ? h('hr') : null,
        h(
          'button',
          {
            role: 'menuitem',
            disabled: m.type === 'all' ? running.size > 0 : running.has(m.type),
            onclick: () => {
              closeMenu();
              void startScan(m.type);
            },
          },
          icon(m.icon),
          h('span', {}, h('span.t', {}, m.type === 'all' ? 'Tout' : scanLabel(m.type)), h('span.d', {}, m.desc)),
        ),
      ]).flat(),
    );
    menu.addEventListener('keydown', (e) => {
      const items = [...(menu?.querySelectorAll<HTMLButtonElement>('button:not(:disabled)') ?? [])];
      const idx = items.indexOf(document.activeElement as HTMLButtonElement);
      if (e.key === 'ArrowDown') (e.preventDefault(), items[(idx + 1) % items.length]?.focus());
      if (e.key === 'ArrowUp') (e.preventDefault(), items[(idx - 1 + items.length) % items.length]?.focus());
      if (e.key === 'Escape') (closeMenu(), scanBtn.focus());
    });
    scanWrap.append(menu);
    scanBtn.setAttribute('aria-expanded', 'true');
    menu.querySelector<HTMLButtonElement>('button:not(:disabled)')?.focus();
    document.addEventListener('pointerdown', outside, true);
  });

  const topbar = h(
    'header.topbar',
    {},
    h('div.page-title', {}, title, desc),
    h('div.brand.topbar-brand', {}, brandMark(), h('span', {}, 'Constellation')),
    pills,
    scanWrap,
    progress,
  );

  // ── Toolbar ────────────────────────────────────────────────────────────
  const search = h('input.input', { type: 'search', placeholder: 'Rechercher un nom, une IP, une MAC…', 'aria-label': 'Rechercher', autocomplete: 'off', spellcheck: 'false' });
  search.addEventListener('input', () => update({ filters: { ...state.filters, query: search.value } }));
  const kindBtn = (kind: 'all' | 'host' | 'container', label: string, ic: typeof Radar): HTMLButtonElement =>
    h('button', { 'aria-pressed': String(state.filters.kind === kind), 'data-kind': kind, onclick: () => update({ filters: { ...state.filters, kind } }) }, icon(ic), label, h('span.n'));
  const kinds = [kindBtn('all', 'Tout', Network), kindBtn('host', 'Hôtes', Server), kindBtn('container', 'Conteneurs', Boxes)];
  const offlineBtn = h('button', { 'aria-pressed': 'true', onclick: () => update({ filters: { ...state.filters, offline: !state.filters.offline } }) });
  const netSelect = h('select.input.select', { 'aria-label': 'Filtrer par réseau' });
  netSelect.addEventListener('change', () => update({ filters: { ...state.filters, network: netSelect.value } }));
  const exportBtn = h(
    'button.btn',
    {
      onclick: () =>
        void downloadCsv().catch((e: unknown) => toast('error', 'Export impossible', e instanceof Error ? e.message : undefined)),
    },
    icon(Download),
    'Exporter CSV',
  );
  const toolbar = h(
    'div.toolbar',
    {},
    h('label.search', {}, icon(Search), search, h('span.kbd', { 'aria-hidden': 'true' }, '/')),
    h('div.segmented', { role: 'group', 'aria-label': 'Type' }, kinds),
    h('div.segmented', {}, offlineBtn),
    netSelect,
    h('span.spacer'),
    exportBtn,
  );

  // ── Workspace ──────────────────────────────────────────────────────────
  const mapView = createMapView();
  const tableView = h('section.view.view-table', { 'aria-label': 'Tableau' });
  const details = h('aside.details', { 'aria-label': 'Détails de l’appareil', hidden: true });
  const workspace = h('div.workspace', {}, mapView, tableView, details);
  const dock = createLogs();

  // ── Mobile: tab bar and bottom sheet ───────────────────────────────────
  const tab = (route: Route | 'settings', ic: typeof Radar, label: string): HTMLAnchorElement =>
    h('a.tab', { href: `#/${route}`, 'data-nav': route }, icon(ic), label);
  const tabs = [tab('map', MapIcon, 'Carte'), tab('table', Table2, 'Tableau'), tab('logs', ScrollText, 'Journal'), tab('settings', SettingsIcon, 'Réglages')];
  const tabbar = h('nav.tabbar', { 'aria-label': 'Navigation' }, tabs);
  const sheetBody = h('div.sheet-body');
  const handle = h('div.sheet-handle', { role: 'button', 'aria-label': 'Agrandir ou réduire les détails', tabindex: 0 });
  const sheet = h('div.sheet', { role: 'dialog', 'aria-label': 'Détails de l’appareil' }, handle, sheetBody);
  setupSheet(sheet, handle, () => update({ selected: null }));

  const main = h('div.main', {}, banner, topbar, toolbar, workspace, dock);
  app.append(sidebar, main, tabbar);
  root.replaceChildren(app, sheet);

  let settingsOpen = false;
  onSettingsRoute(() => {
    if (settingsOpen) return;
    settingsOpen = true;
    markNav();
    void openSettings(() => {
      settingsOpen = false;
      leaveSettings();
      markNav();
    });
  });

  function markNav(): void {
    const current = settingsOpen ? 'settings' : state.route;
    for (const a of [...nav, settingsNav, ...tabs]) {
      if (a.dataset.nav === current) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    }
  }

  async function startScan(type: ScanType | 'all'): Promise<void> {
    try {
      await api.startScan(type);
      toast('info', `${scanLabel(type)} lancé`);
    } catch (e) {
      toast('error', 'Scan non lancé', e instanceof ApiError ? e.message : undefined);
    }
  }

  function logout(): void {
    setToken(null);
    location.reload();
  }

  // ── Rendering ──────────────────────────────────────────────────────────
  const openDevice = (id: string): void => {
    update({ selected: id, route: 'map' });
    navigate('map');
    focusOnMap(id);
  };

  function renderHeader(): void {
    const p = PAGES[state.route];
    title.textContent = p.title;
    desc.textContent = p.desc;
    document.title = `${p.title} · Constellation`;
    app.dataset.route = state.route;
    exportBtn.hidden = state.route !== 'table';
    markNav();
  }

  function renderPills(): void {
    const s = state.snapshot?.stats;
    if (!s) return;
    pills.replaceChildren(
      h('span.pill', { title: 'Hôtes en ligne / connus' }, h('span.dot.online'), h('b', {}, `${s.hosts_online}/${s.hosts}`), 'hôtes'),
      h('span.pill', { title: 'Conteneurs actifs / connus' }, icon(Boxes), h('b', {}, `${s.containers_running}/${s.containers}`), 'conteneurs'),
      h('span.pill', { title: 'Réseaux' }, icon(Network), h('b', {}, String(s.networks)), 'réseaux'),
    );
    nav[1].querySelector('.count')!.textContent = String(s.interfaces);
    nav[0].querySelector('.count')!.textContent = String(s.devices);
  }

  function renderToolbar(): void {
    const snap = state.snapshot;
    const f = state.filters;
    for (const b of kinds) b.setAttribute('aria-pressed', String(b.dataset.kind === f.kind));
    if (snap) {
      const n = { all: snap.stats.devices, host: snap.stats.hosts, container: snap.stats.containers };
      for (const b of kinds) b.querySelector('.n')!.textContent = String(n[b.dataset.kind as keyof typeof n]);
    }
    offlineBtn.setAttribute('aria-pressed', String(f.offline));
    offlineBtn.replaceChildren(icon(f.offline ? Eye : EyeOff), f.offline ? 'Hors ligne visibles' : 'Hors ligne masqués');
    if (snap) {
      const opts = [h('option', { value: '' }, 'Tous les réseaux'), ...snap.networks.map((n) => h('option', { value: n.id, selected: n.id === f.network }, `${n.kind === 'docker' ? 'Docker · ' : ''}${netLabel(n, n.id)}`))];
      netSelect.replaceChildren(...opts);
      netSelect.value = f.network;
    }
  }

  function renderScanState(): void {
    const running = runningTypes();
    const busy = running.size > 0;
    scanBtnIcon.replaceChildren(icon(busy ? LoaderCircle : Radar, busy ? 'spin' : ''));
    let done = 0;
    let total = 0;
    for (const ev of state.scans.values()) if (ev.progress) ((done += ev.progress[0]), (total += ev.progress[1]));
    scanBtnLabel.textContent = busy ? (total ? `Scan… ${done}/${total}` : 'Scan en cours…') : 'Scanner';
    progress.hidden = !busy;
    progress.classList.toggle('indeterminate', busy && !total);
    (progress.firstElementChild as HTMLElement).style.width = total ? `${Math.round((done / total) * 100)}%` : '';
    if (total) progress.setAttribute('aria-valuenow', String(Math.round((done / total) * 100)));
    else progress.removeAttribute('aria-valuenow');

    const last = state.snapshot?.scans.last;
    const latest = last ? Object.values(last).filter(Boolean).sort((a, b) => (b?.finished ?? 0) - (a?.finished ?? 0))[0] : undefined;
    setChildren(sideStatus, 
      h('span', { style: 'display:flex;align-items:center;gap:8px', title: latest?.summary ?? '' }, h(`span.dot${state.connected ? '.online' : ''}`), h('span.ver', {}, busy ? `${[...running].map((t) => scanLabel(t)).join(', ')}…` : latest ? `Dernier scan ${timeAgo(latest.finished)}` : 'En attente')),
      state.snapshot?.demo ? h('span.badge.accent.ver', {}, 'démo') : null,
    );
  }

  function renderDetailsPanels(): void {
    const d = deviceById(state.selected);
    const close = (): void => update({ selected: null });
    if (isMobile()) {
      details.hidden = true;
      sheetBody.replaceChildren(renderDetails(d, close));
      if (d && !sheet.classList.contains('full')) sheet.classList.add('half');
      if (!d) sheet.classList.remove('half', 'full');
    } else {
      details.hidden = !d;
      if (d) details.replaceChildren(renderDetails(d, close));
      sheet.classList.remove('half', 'full');
    }
    requestAnimationFrame(() => window.dispatchEvent(new Event('resize')));
  }

  let lastSelected: string | null = null;
  subscribe((c) => {
    if (c.has('route')) renderHeader();
    if (c.has('snapshot')) renderPills();
    if (c.has('snapshot') || c.has('filters')) renderToolbar();
    if (c.has('snapshot') || c.has('scans') || c.has('connected')) renderScanState();
    if ((c.has('snapshot') || c.has('filters') || c.has('selected') || c.has('route')) && state.route === 'table') renderTable(tableView, openDevice);
    if (c.has('selected') || c.has('snapshot') || c.has('scans')) {
      // Avoid rebuilding the panel on every scan tick unless the device changed.
      if (c.has('selected') || c.has('snapshot') || state.selected !== lastSelected) renderDetailsPanels();
      lastSelected = state.selected;
    }
  });
  window.matchMedia('(max-width: 767px)').addEventListener('change', renderDetailsPanels);

  // ── Keyboard shortcuts ─────────────────────────────────────────────────
  document.addEventListener('keydown', (e) => {
    const t = e.target as HTMLElement;
    const typing = t.closest('input, textarea, select, [contenteditable]') !== null;
    if (document.querySelector('.modal-backdrop')) return;
    if (e.key === 'Escape') {
      if (typing && t === search) {
        search.value = '';
        update({ filters: { ...state.filters, query: '' } });
        search.blur();
      } else if (menu) closeMenu();
      else update({ selected: null });
      return;
    }
    if (typing || e.metaKey || e.ctrlKey || e.altKey) return;
    if (e.key === '/') {
      e.preventDefault();
      search.focus();
      search.select();
    } else if (e.key === 'f' && state.route === 'map') {
      mapActions().fit();
    } else if (e.key === 'r' && state.route === 'map') {
      mapActions().relayout();
    }
  });

  renderHeader();
  renderToolbar();
  renderScanState();
}

/** Bottom sheet: half height on open, drag up for full screen, drag down to close. */
function setupSheet(sheet: HTMLElement, handle: HTMLElement, onClose: () => void): void {
  let startY = 0;
  let startT = 0;
  let dragging = false;
  const height = (): number => sheet.getBoundingClientRect().height;
  const currentT = (): number => (sheet.classList.contains('full') ? 0 : sheet.classList.contains('half') ? 0.5 : 1);
  handle.addEventListener('pointerdown', (e) => {
    dragging = true;
    startY = e.clientY;
    startT = currentT();
    sheet.classList.add('dragging');
    handle.setPointerCapture(e.pointerId);
  });
  handle.addEventListener('pointermove', (e) => {
    if (!dragging) return;
    const t = Math.min(1, Math.max(0, startT + (e.clientY - startY) / height()));
    sheet.style.transform = `translateY(${t * 100}%)`;
  });
  const end = (e: PointerEvent): void => {
    if (!dragging) return;
    dragging = false;
    sheet.classList.remove('dragging');
    sheet.style.transform = '';
    const t = startT + (e.clientY - startY) / height();
    const moved = Math.abs(e.clientY - startY) > 6;
    sheet.classList.remove('half', 'full');
    if (!moved) sheet.classList.add(startT === 0 ? 'half' : 'full');
    else if (t < 0.25) sheet.classList.add('full');
    else if (t < 0.72) sheet.classList.add('half');
    else onClose();
  };
  handle.addEventListener('pointerup', end);
  handle.addEventListener('pointercancel', end);
  handle.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      const full = sheet.classList.contains('full');
      sheet.classList.remove('half', 'full');
      sheet.classList.add(full ? 'half' : 'full');
    }
  });
}
