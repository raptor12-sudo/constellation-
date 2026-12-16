import {
  Bell,
  Boxes,
  ChevronDown,
  Download,
  LoaderCircle,
  LogOut,
  Map as MapIcon,
  Moon,
  Network,
  Radar,
  ScanSearch,
  ScrollText,
  Search,
  Server,
  Settings as SettingsIcon,
  SlidersHorizontal,
  Sun,
  Table2,
  EthernetPort,
  Globe,
  Ellipsis,
  TriangleAlert,
  Layers,
  X,
} from 'lucide';
import { downloadExport, setToken, type ExportFormat } from '../api';
import { leaveSettings, onSettingsRoute } from '../router';
import { deviceById, runningTypes, setShowOffline, state, subscribe, TABLE_ROUTES, update, type Route } from '../state';
import type { ScanType } from '../types';
import { api, ApiError } from '../api';
import { h, icon, isMobile, setChildren } from '../util/dom';
import { netLabel, scanLabel, timeAgo } from '../util/format';
import { toggleTheme } from '../util/theme';
import { brandMark } from './brand';
import { composeGroups, isGroupId } from '../util/groups';
import { renderDetails, renderGroupDetails } from './details';
import { createAlertsView } from './alerts';
import { createLogs } from './logs';
import { createMapView, focusOnMap, mapActions } from './map';
import { openSettings } from './settings';
import { renderTable } from './table';
import { toast } from './toast';

const PAGES: Record<Route, { title: string; desc: string }> = {
  map: { title: 'Carte du réseau', desc: 'Hôtes, conteneurs et réseaux découverts, en direct.' },
  table: { title: 'Appareils', desc: 'Une ligne par interface réseau : IP, MAC, fabricant, ports.' },
  containers: { title: 'Conteneurs', desc: 'Conteneurs Docker : accès, images, mises à jour, journaux.' },
  ports: { title: 'Ports', desc: 'Ports en écoute, publiés et internes, conflits et ports libres.' },
  web: { title: 'Services web', desc: 'Interfaces d’administration, certificats et leur expiration.' },
  alerts: { title: 'Alertes', desc: 'Anomalies détectées sur le réseau, ouvertes et fermées automatiquement.' },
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
  const app = h('div.app', { 'data-route': state.route, 'data-table': String(TABLE_ROUTES.includes(state.route)) });

  // ── Banner (auth disabled) ─────────────────────────────────────────────
  let banner: HTMLElement | null = null;
  const bannerKey = 'constellation.banner.noauth';
  if (!opts.authEnabled && localStorage.getItem(bannerKey) !== '1') {
    banner = h(
      'div.banner',
      { role: 'note' },
      icon(TriangleAlert),
      h('span.long', {}, 'Authentification désactivée : toute personne ayant accès à ce port voit l’inventaire du réseau. Définissez AUTH_PASSWORD pour la protéger.'),
      h('span.short', {}, 'Pas de mot de passe : définissez AUTH_PASSWORD.'),
      h('button', {
        'aria-label': 'Masquer l’avertissement',
        onclick: () => {
          localStorage.setItem(bannerKey, '1');
          banner?.remove();
        },
      }, icon(X)),
    );
  }

  // ── Top bar ────────────────────────────────────────────────────────────
  const navItem = (route: Route, ic: typeof Radar, label: string): HTMLAnchorElement =>
    h('a.nav-item', { href: `#/${route}`, 'data-nav': route, title: label }, icon(ic), h('span', {}, label), h('span.count'));
  const nav = [
    navItem('map', MapIcon, 'Carte'),
    navItem('table', Table2, 'Appareils'),
    navItem('containers', Boxes, 'Conteneurs'),
    navItem('ports', EthernetPort, 'Ports'),
    navItem('web', Globe, 'Services web'),
    navItem('alerts', Bell, 'Alertes'),
    navItem('logs', ScrollText, 'Journal'),
  ];
  const navByRoute = (r: Route): HTMLAnchorElement => nav.find((a) => a.dataset.nav === r) ?? nav[0];
  const conn = h('span.conn.hide-mobile');
  const progress = h('div.scan-progress', { hidden: true, role: 'progressbar', 'aria-label': 'Progression du scan' }, h('span'));
  const scanBtnLabel = h('span.hide-mobile', {}, 'Scanner');
  const scanBtnIcon = h('span', { style: 'display:grid' }, icon(Radar));
  const scanBtn = h('button.btn.btn-primary', { 'aria-haspopup': 'menu', 'aria-expanded': 'false', 'aria-label': 'Lancer un scan' }, scanBtnIcon, scanBtnLabel, icon(ChevronDown));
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

  const themeBtn = h('button.icon-btn.theme-btn', { 'aria-label': 'Basculer thème clair / sombre', title: 'Thème clair / sombre', onclick: toggleTheme }, icon(Moon, 'sun'), icon(Sun, 'moon'));
  const settingsLink = h('a.icon-btn.hide-mobile', { href: '#/settings', 'aria-label': 'Réglages', title: 'Réglages', 'data-nav': 'settings' }, icon(SettingsIcon));
  const logoutBtn = opts.authEnabled
    ? h('button.icon-btn.hide-mobile', { onclick: logout, 'aria-label': 'Se déconnecter', title: opts.user ? `Se déconnecter (${opts.user})` : 'Se déconnecter' }, icon(LogOut))
    : null;
  const topbar = h(
    'header.topbar',
    {},
    h('a.brand', { href: '#/map' }, brandMark(), h('span', {}, 'Constellation')),
    h('nav.nav', { 'aria-label': 'Navigation' }, nav),
    h('span.spacer'),
    conn,
    themeBtn,
    settingsLink,
    logoutBtn,
    h('span.vsep.hide-mobile'),
    scanWrap,
    progress,
  );

  // ── Toolbar ────────────────────────────────────────────────────────────
  const search = h('input.input', { type: 'search', placeholder: 'Rechercher un nom, une IP, une MAC…', 'aria-label': 'Rechercher', autocomplete: 'off', spellcheck: 'false' });
  search.addEventListener('input', () => update({ filters: { ...state.filters, query: search.value } }));
  const kindBtn = (kind: 'all' | 'host' | 'container', label: string, ic: typeof Radar): HTMLButtonElement =>
    h('button', { 'aria-pressed': String(state.filters.kind === kind), 'data-kind': kind, onclick: () => update({ filters: { ...state.filters, kind } }) }, icon(ic), label, h('span.n'));
  const kinds = [kindBtn('all', 'Tout', Network), kindBtn('host', 'Hôtes', Server), kindBtn('container', 'Conteneurs', Boxes)];
  const kindsM = [kindBtn('all', 'Tout', Network), kindBtn('host', 'Hôtes', Server), kindBtn('container', 'Conteneurs', Boxes)];

  const offlineInput = h('input', { type: 'checkbox', role: 'switch', checked: state.filters.offline, 'aria-label': 'Afficher les appareils hors ligne' });
  offlineInput.addEventListener('change', () => setShowOffline(offlineInput.checked));
  const netSelect = h('select.input.select', { 'aria-label': 'Filtrer par réseau' });
  netSelect.addEventListener('change', () => update({ filters: { ...state.filters, network: netSelect.value } }));
  const filterCount = h('span.n', { hidden: true });
  const filterBtn = h('button.btn.filter-btn', { 'aria-haspopup': 'dialog', 'aria-expanded': 'false' }, icon(SlidersHorizontal), h('span.hide-mobile', {}, 'Filtres'), filterCount);
  const filterPop = h(
    'div.menu.popover',
    { hidden: true, role: 'dialog', 'aria-label': 'Filtres', style: 'top:calc(100% + 6px);left:0' },
    h('div.kinds-m', {}, h('div.segmented', { role: 'group', 'aria-label': 'Type' }, kindsM)),
    h('label.row', {}, 'Anciens réseaux et hors ligne', h('span.switch', {}, offlineInput, h('span'))),
    h('div', { style: 'display:grid;gap:6px' }, h('span.lbl', {}, 'Réseau'), netSelect),
  );
  const filterWrap = h('div', { style: 'position:relative' }, filterBtn, filterPop);
  const closeFilters = (): void => {
    filterPop.hidden = true;
    filterBtn.setAttribute('aria-expanded', 'false');
    document.removeEventListener('pointerdown', outsideFilters, true);
  };
  const outsideFilters = (e: Event): void => {
    if (!filterWrap.contains(e.target as Node)) closeFilters();
  };
  filterBtn.addEventListener('click', () => {
    if (!filterPop.hidden) return closeFilters();
    filterPop.hidden = false;
    filterBtn.setAttribute('aria-expanded', 'true');
    document.addEventListener('pointerdown', outsideFilters, true);
  });

  const summary = h('div.summary');
  const exportItem = (format: ExportFormat, label: string, hint: string): HTMLElement =>
    h(
      'button',
      {
        role: 'menuitem',
        onclick: (e: Event) => {
          (e.currentTarget as HTMLElement).closest('details')?.removeAttribute('open');
          void downloadExport(format).catch((err: unknown) => toast('error', 'Export impossible', err instanceof Error ? err.message : undefined));
        },
      },
      h('b', {}, label),
      h('span', {}, hint),
    );
  const exportBtn = h(
    'details.export-menu',
    {},
    h('summary.btn.export', { 'aria-haspopup': 'menu' }, icon(Download), 'Exporter'),
    h(
      'div.export-list',
      { role: 'menu' },
      exportItem('csv', 'CSV', 'Tableur, GLPI, NetBox (une ligne par interface)'),
      exportItem('json', 'JSON', 'Inventaire complet, pour un script'),
      exportItem('ssh', '~/.ssh/config', 'Hôtes Linux ou avec SSH ouvert'),
    ),
  );
  const toolbar = h(
    'div.toolbar',
    {},
    h('label.search', {}, icon(Search), search, h('span.kbd.hide-mobile', { 'aria-hidden': 'true' }, '/')),
    h('div.segmented.kinds', { role: 'group', 'aria-label': 'Type' }, kinds),
    filterWrap,
    h('span.spacer'),
    summary,
    exportBtn,
  );

  // ── Workspace ──────────────────────────────────────────────────────────
  const mapView = createMapView();
  const tableView = h('section.view.view-table', { 'aria-label': 'Tableau' });
  const details = h('aside.details', { 'aria-label': 'Détails de l’appareil', hidden: true });
  const alertsView = createAlertsView((id) => openDevice(id));
  const workspace = h('div.workspace', {}, mapView, tableView, alertsView, details);
  const dock = createLogs();

  // ── Mobile: tab bar and bottom sheet ───────────────────────────────────
  const tab = (route: Route | 'settings', ic: typeof Radar, label: string): HTMLAnchorElement =>
    h('a.tab', { href: `#/${route}`, 'data-nav': route }, icon(ic), label);
  const tabs = [tab('map', MapIcon, 'Carte'), tab('table', Table2, 'Appareils'), tab('containers', Boxes, 'Conteneurs'), tab('alerts', Bell, 'Alertes')];
  // Phones: four tabs and a "Plus" menu for the rest.
  const moreItems = [tab('ports', EthernetPort, 'Ports'), tab('web', Globe, 'Services web'), tab('logs', ScrollText, 'Journal'), tab('settings', SettingsIcon, 'Réglages')];
  const moreMenu = h('div.more-menu', { hidden: true, role: 'menu' }, moreItems);
  const moreBtn = h('button.tab', { 'aria-haspopup': 'menu', 'aria-expanded': 'false' }, icon(Ellipsis), 'Plus') as HTMLButtonElement;
  const setMore = (open: boolean): void => {
    moreMenu.hidden = !open;
    moreBtn.setAttribute('aria-expanded', String(open));
  };
  moreBtn.addEventListener('click', () => setMore(moreMenu.hidden === true));
  for (const a of moreItems) a.addEventListener('click', () => setMore(false));
  const tabbar = h('nav.tabbar', { 'aria-label': 'Navigation' }, tabs, moreBtn, moreMenu);
  const sheetBody = h('div.sheet-body');
  const handle = h('div.sheet-handle', { role: 'button', 'aria-label': 'Agrandir ou réduire les détails', tabindex: 0 });
  const sheet = h('div.sheet', { role: 'dialog', 'aria-label': 'Détails de l’appareil' }, handle, sheetBody);
  setupSheet(sheet, handle, () => update({ selected: null }));

  const main = h('div.main', {}, banner, topbar, toolbar, workspace, dock);
  app.append(main, tabbar);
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
    for (const a of [...nav, settingsLink, ...tabs, ...moreItems]) {
      if (a.dataset.nav === current) a.setAttribute('aria-current', 'page');
      else a.removeAttribute('aria-current');
    }
    if (moreItems.some((a) => a.dataset.nav === current)) moreBtn.setAttribute('aria-current', 'page');
    else moreBtn.removeAttribute('aria-current');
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
  // Opens the details panel where the user is; the map also centers on the device.
  const openDevice = (id: string): void => {
    update({ selected: id });
    if (state.route === 'map') focusOnMap(id);
  };

  function renderHeader(): void {
    document.title = `${PAGES[state.route].title} · Constellation`;
    app.dataset.route = state.route;
    exportBtn.hidden = state.route !== 'table';
    app.dataset.table = String(TABLE_ROUTES.includes(state.route));
    markNav();
  }

  function renderPills(): void {
    const s = state.snapshot?.stats;
    if (!s) return;
    setChildren(
      summary,
      h('span', { title: 'Hôtes en ligne / connus' }, h('b', {}, `${s.hosts_online}/${s.hosts}`), ' hôtes'),
      h('span', { title: 'Conteneurs actifs / connus' }, h('b', {}, `${s.containers_running}/${s.containers}`), ' conteneurs'),
      h('span', {}, h('b', {}, String(s.open_ports)), ' ports ouverts'),
    );
    navByRoute('table').querySelector('.count')!.textContent = String(s.interfaces);
    navByRoute('map').querySelector('.count')!.textContent = String(s.devices);
    navByRoute('containers').querySelector('.count')!.textContent = String(s.containers);
    const a = state.snapshot?.alerts;
    const live = a ? a.critical + a.warning + a.info : 0;
    for (const el of [navByRoute('alerts'), tabs[3]]) {
      let c = el.querySelector<HTMLElement>('.count');
      if (!c) c = el.appendChild(h('span.count'));
      c.textContent = live ? String(live) : '';
      c.classList.toggle('crit', !!a?.critical);
      c.classList.toggle('warn', !a?.critical && !!a?.warning);
    }
  }

  function renderToolbar(): void {
    const snap = state.snapshot;
    const f = state.filters;
    for (const b of [...kinds, ...kindsM]) b.setAttribute('aria-pressed', String(b.dataset.kind === f.kind));
    if (snap) {
      const n = { all: snap.stats.devices, host: snap.stats.hosts, container: snap.stats.containers };
      for (const b of [...kinds, ...kindsM]) b.querySelector('.n')!.textContent = String(n[b.dataset.kind as keyof typeof n]);
    }
    offlineInput.checked = f.offline;
    const active = (f.offline ? 1 : 0) + (f.network ? 1 : 0) + (isMobile() && f.kind !== 'all' ? 1 : 0);
    filterCount.hidden = active === 0;
    filterCount.textContent = String(active);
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
    setChildren(
      conn,
      h(`span.dot${state.connected ? '.online' : ''}`, { title: state.connected ? 'Connecté en direct' : 'Reconnexion…' }),
      h('span.label', { title: latest?.summary ?? '' }, busy ? `${[...running].map((t) => scanLabel(t)).join(', ')}…` : latest ? `Scan ${timeAgo(latest.finished)}` : 'En attente'),
      state.snapshot?.demo ? h('span.badge', {}, 'démo') : null,
    );
  }

  let renderedFor: string | null = null;
  function renderDetailsPanels(): void {
    // Typing in the card (notes): a background refresh must not wipe the text or the focus.
    const active = document.activeElement;
    if (renderedFor === state.selected && active instanceof HTMLElement && active.matches('input, textarea') && active.closest('.details, .sheet')) return;
    renderedFor = state.selected;
    const g = isGroupId(state.selected) ? composeGroups(state.snapshot?.devices ?? []).get(state.selected) : undefined;
    const d = g ? undefined : deviceById(state.selected);
    const close = (): void => update({ selected: null });
    const shown = !!(d || g);
    const body = (): HTMLElement => (g ? renderGroupDetails(g, close) : renderDetails(d, close));
    if (isMobile()) {
      details.hidden = true;
      sheetBody.replaceChildren(body());
      if (shown && !sheet.classList.contains('full')) sheet.classList.add('half');
      if (!shown) sheet.classList.remove('half', 'full');
    } else {
      details.hidden = !shown;
      if (shown) details.replaceChildren(body());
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
    if ((c.has('snapshot') || c.has('filters') || c.has('selected') || c.has('route') || c.has('expanded')) && TABLE_ROUTES.includes(state.route)) renderTable(tableView, openDevice);
    if (c.has('selected') || c.has('snapshot') || c.has('scans') || c.has('expanded')) {
      // Avoid rebuilding the panel on every scan tick unless the device changed.
      if (c.has('selected') || c.has('snapshot') || c.has('expanded') || state.selected !== lastSelected) renderDetailsPanels();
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
