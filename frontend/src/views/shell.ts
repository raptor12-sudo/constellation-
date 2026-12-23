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
  ArrowUpCircle,
  PanelLeft,
  LayoutDashboard,
  Activity,
  ArrowLeftRight,
  ShieldCheck,
  History,
} from 'lucide';
import { downloadExport, setToken, type ExportFormat } from '../api';
import { deviceById, runningTypes, setDockerLayer, setShowOffline, state, subscribe, TABLE_ROUTES, TOOLBAR_ROUTES, update, type Route } from '../state';
import type { ScanType } from '../types';
import { api, ApiError } from '../api';
import { h, icon, isMobile, setChildren } from '../util/dom';
import { netLabel, plural, scanLabel, timeAgo } from '../util/format';
import { toggleTheme } from '../util/theme';
import { brandMark } from './brand';
import { composeGroups, isGroupId } from '../util/groups';
import { renderDetails, renderGroupDetails } from './details';
import { createAlertsView } from './alerts';
import { createLogs } from './logs';
import { createMapView, focusOnMap, mapActions } from './map';
import { renderSettingsPage } from './settings';
import { createOverview } from './overview';
import { openPalette, type Command } from './palette';
import { createMonitoring } from './monitoring';
import { createTraffic } from './traffic';
import { createSecurity } from './security';
import { createScans } from './scans';
import { renderTable } from './table';
import { toast } from './toast';

const PAGES: Record<Route, { title: string; desc: string }> = {
  overview: { title: 'Vue d’ensemble', desc: 'État général du réseau.' },
  devices: { title: 'Appareils', desc: 'Inventaire des appareils : IP, MAC, fabricant, ports.' },
  containers: { title: 'Conteneurs', desc: 'Conteneurs Docker : accès, images, mises à jour, journaux.' },
  web: { title: 'Services web', desc: 'Interfaces d’administration, certificats et leur expiration.' },
  map: { title: 'Carte du réseau', desc: 'Cartographie des hôtes, conteneurs et réseaux.' },
  ports: { title: 'Scanner de ports', desc: 'Analyse des ports : en écoute, publiés, conflits, ports libres.' },
  monitoring: { title: 'Supervision', desc: 'Disponibilité et performances.' },
  traffic: { title: 'Trafic', desc: 'Statistiques et protocoles.' },
  security: { title: 'Sécurité', desc: 'Constats et recommandations.' },
  alerts: { title: 'Alertes', desc: 'Événements et notifications.' },
  scans: { title: 'Historique des scans', desc: 'Historique.' },
  settings: { title: 'Réglages', desc: 'Configuration et utilisateurs.' },
  logs: { title: 'Journal', desc: 'Activité des scans et événements du système.' },
};

/** The ten sections, in the order of the sidebar. */
const SECTIONS: { route: Route; icon: typeof Radar; label: string; group: string; also?: Route[] }[] = [
  { route: 'overview', icon: LayoutDashboard, label: 'Vue d’ensemble', group: 'Réseau' },
  { route: 'devices', icon: Table2, label: 'Appareils', group: 'Réseau', also: ['containers', 'web'] },
  { route: 'map', icon: MapIcon, label: 'Carte du réseau', group: 'Réseau' },
  { route: 'ports', icon: EthernetPort, label: 'Scanner de ports', group: 'Réseau' },
  { route: 'monitoring', icon: Activity, label: 'Supervision', group: 'Analyse' },
  { route: 'traffic', icon: ArrowLeftRight, label: 'Trafic', group: 'Analyse' },
  { route: 'security', icon: ShieldCheck, label: 'Sécurité', group: 'Analyse' },
  { route: 'alerts', icon: Bell, label: 'Alertes', group: 'Analyse' },
  { route: 'scans', icon: History, label: 'Historique des scans', group: 'Analyse' },
  { route: 'settings', icon: SettingsIcon, label: 'Réglages', group: 'Système' },
];
/** Section highlighted for a route (sub-pages light up their parent). */
const sectionOf = (r: Route): Route => SECTIONS.find((x) => x.route === r || x.also?.includes(r))?.route ?? r;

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

  // ── Sidebar ────────────────────────────────────────────────────────────
  const navItem = (route: Route, ic: typeof Radar, label: string): HTMLAnchorElement =>
    h('a.nav-item', { href: `#/${route}`, 'data-nav': route, title: label }, icon(ic), h('span.label', {}, label), h('span.count'));
  const nav = SECTIONS.map((x) => navItem(x.route, x.icon, x.label));
  const navByRoute = (r: Route): HTMLAnchorElement => nav.find((a) => a.dataset.nav === r) ?? nav[0];
  const journalLink = navItem('logs', ScrollText, 'Journal');
  const groups = [...new Set(SECTIONS.map((x) => x.group))];
  const navGroups = groups.map((g) =>
    h(
      'div.nav-group',
      {},
      h('div.nav-group-label', {}, g),
      h(
        'nav.nav',
        { 'aria-label': g },
        SECTIONS.flatMap((x, i) => (x.group === g ? [nav[i]] : [])),
        g === 'Système' ? journalLink : null,
      ),
    ),
  );
  const updateNote = h('a.update-note', { href: '#/settings', hidden: true }, icon(ArrowUpCircle), h('span', {}, h('b', {}, 'Nouvelle version'), h('span.v')));
  const initials = (opts.user ?? 'C').slice(0, 2).toUpperCase();
  const userBlock = h(
    'div.user-block',
    {},
    h('span.avatar', { 'aria-hidden': 'true' }, opts.authEnabled ? initials : icon(TriangleAlert)),
    h('span.user-text', {}, h('b', {}, opts.authEnabled ? (opts.user ?? 'Administrateur') : 'Sans mot de passe'), h('span.version')),
    opts.authEnabled ? h('button.icon-btn', { onclick: logout, 'aria-label': 'Se déconnecter', title: 'Se déconnecter' }, icon(LogOut)) : null,
  );
  const sidebar = h(
    'aside.sidebar',
    {},
    h('a.brand', { href: '#/overview' }, h('span.brand-box', {}, brandMark()), h('span.brand-text', {}, h('b', {}, 'Constellation'), h('span', {}, 'Réseau et Docker'))),
    h('div.sidebar-scroll', {}, navGroups),
    h('div.sidebar-foot', {}, updateNote, userBlock),
  );
  const COLLAPSE_KEY = 'constellation.sidebar.collapsed';
  const setCollapsed = (on: boolean): void => {
    app.classList.toggle('sidebar-collapsed', on);
    try {
      localStorage.setItem(COLLAPSE_KEY, on ? '1' : '0');
    } catch {
      /* storage disabled */
    }
  };
  if (localStorage.getItem(COLLAPSE_KEY) === '1') app.classList.add('sidebar-collapsed');
  const toggleSidebar = h('button.icon-btn.sidebar-toggle', { 'aria-label': 'Replier ou déplier le menu', title: 'Replier / déplier le menu', onclick: () => setCollapsed(!app.classList.contains('sidebar-collapsed')) }, icon(PanelLeft));
  const crumbParent = h('a.crumb', { href: '#/devices', hidden: true });
  const pageTitle = h('h1.topbar-title');
  const breadcrumb = h('nav.breadcrumb', { 'aria-label': 'Fil d’Ariane' }, h('a.crumb.hide-mobile', { href: '#/overview' }, 'Constellation'), h('span.crumb-sep.hide-mobile', { 'aria-hidden': 'true' }, '/'), crumbParent, h('span.crumb-sep.parent-sep', { 'aria-hidden': 'true', hidden: true }, '/'), pageTitle);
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
  const searchBtn = h('button.btn.global-search', { 'aria-label': 'Rechercher partout (Ctrl K)', 'aria-haspopup': 'dialog', onclick: () => openSearch(searchBtn) }, icon(Search), h('span.hide-mobile', {}, 'Rechercher partout'), h('kbd.hide-mobile', {}, 'Ctrl K'));
  const go = (route: Route): (() => void) => () => (location.hash = `#/${route}`);
  const page = (route: Route, ic: typeof Radar): Command => ({ group: 'Pages', label: PAGES[route].title, icon: ic, run: go(route) });
  const commands: Command[] = [
    ...SECTIONS.map((x) => page(x.route, x.icon)),
    page('containers', Boxes),
    page('web', Globe),
    page('logs', ScrollText),
    { group: 'Actions', label: 'Lancer une découverte rapide', icon: Radar, run: () => void startScan('fast') },
    { group: 'Actions', label: 'Lancer un scan approfondi', icon: ScanSearch, run: () => void startScan('deep') },
    { group: 'Actions', label: 'Basculer le thème clair ou sombre', icon: Moon, run: toggleTheme },
  ];
  const openSearch = (from: HTMLElement): void => openPalette(from, commands, (id) => openDevice(id));
  const topbar = h(
    'header.topbar',
    {},
    h('a.brand.brand-m', { href: '#/overview', 'aria-label': 'Vue d’ensemble' }, brandMark()),
    toggleSidebar,
    h('span.vsep.hide-mobile.sep-toggle'),
    breadcrumb,
    h('span.spacer'),
    conn,
    searchBtn,
    themeBtn,
    h('span.vsep.hide-mobile'),
    scanWrap,
    progress,
  );

  // ── Toolbar ────────────────────────────────────────────────────────────
  const search = h('input.input', { type: 'search', placeholder: 'Filtrer : nom, IP ou MAC', 'aria-label': 'Filtrer cette page', autocomplete: 'off', spellcheck: 'false' });
  search.addEventListener('input', () => update({ filters: { ...state.filters, query: search.value } }));
  const kindBtn = (kind: 'all' | 'host' | 'container', label: string, ic: typeof Radar): HTMLButtonElement =>
    h('button', { 'aria-pressed': String(state.filters.kind === kind), 'data-kind': kind, onclick: () => update({ filters: { ...state.filters, kind } }) }, icon(ic), label, h('span.n'));
  const kinds = [kindBtn('all', 'Tout', Network), kindBtn('host', 'Hôtes', Server), kindBtn('container', 'Conteneurs', Boxes)];
  const kindsM = [kindBtn('all', 'Tout', Network), kindBtn('host', 'Hôtes', Server), kindBtn('container', 'Conteneurs', Boxes)];

  const dockerCount = h('span.n');
  const dockerBtn = h(
    'button.btn.docker-layer',
    { role: 'switch', onclick: () => setDockerLayer(!state.filters.docker) },
    icon(Boxes),
    'Docker',
    dockerCount,
    h('span.switch', { 'aria-hidden': 'true' }, h('span')),
  );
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
  const map = createMapView();
  const toolbar = h(
    'div.toolbar',
    {},
    h('label.search', {}, icon(Search), search, h('span.kbd.hide-mobile', { 'aria-hidden': 'true' }, '/')),
    h('div.segmented.kinds', { role: 'group', 'aria-label': 'Type' }, kinds),
    map.switcher,
    dockerBtn,
    filterWrap,
    h('span.spacer'),
    summary,
    exportBtn,
  );

  // ── Workspace ──────────────────────────────────────────────────────────
  const tableView = h('section.view.view-table', { 'aria-label': 'Tableau' });
  const details = h('aside.details', { 'aria-label': 'Détails de l’appareil', hidden: true });
  const alertsView = createAlertsView((id) => openDevice(id));
  const settingsView = h('section.view.view-page.view-settings', { 'aria-label': 'Réglages' });
  const pages = [
    createOverview((id) => openDevice(id)),
    createMonitoring((id) => openDevice(id)),
    createTraffic((id) => openDevice(id)),
    createSecurity((id) => openDevice(id)),
    createScans(),
    settingsView,
  ];
  const workspace = h('div.workspace', {}, map.view, tableView, alertsView, ...pages, details);
  const dock = createLogs();

  // ── Mobile: tab bar and bottom sheet ───────────────────────────────────
  const tab = (route: Route | 'settings', ic: typeof Radar, label: string): HTMLAnchorElement =>
    h('a.tab', { href: `#/${route}`, 'data-nav': route }, icon(ic), label);
  const tabs = [tab('overview', LayoutDashboard, 'Accueil'), tab('devices', Table2, 'Appareils'), tab('map', MapIcon, 'Carte'), tab('alerts', Bell, 'Alertes')];
  // Phones: four tabs and a "Plus" menu for the other sections.
  const moreItems = [
    tab('ports', EthernetPort, 'Scanner de ports'),
    tab('monitoring', Activity, 'Supervision'),
    tab('traffic', ArrowLeftRight, 'Trafic'),
    tab('security', ShieldCheck, 'Sécurité'),
    tab('scans', History, 'Historique des scans'),
    tab('logs', ScrollText, 'Journal'),
    tab('settings', SettingsIcon, 'Réglages'),
  ];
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
  app.append(sidebar, main, tabbar);
  root.replaceChildren(app, sheet);

  function markNav(): void {
    const current = sectionOf(state.route);
    for (const a of [...nav, journalLink, ...tabs, ...moreItems]) {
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
    // Sub-pages of Devices read "Appareils / Conteneurs".
    const sub = sectionOf(state.route) !== state.route;
    crumbParent.hidden = !sub;
    breadcrumb.querySelector<HTMLElement>('.parent-sep')!.hidden = !sub;
    if (sub) {
      crumbParent.textContent = PAGES[sectionOf(state.route)].title;
      crumbParent.setAttribute('href', `#/${sectionOf(state.route)}`);
    }
    pageTitle.textContent = PAGES[state.route].title;
    app.dataset.route = state.route;
    exportBtn.hidden = state.route !== 'devices';
    app.dataset.table = String(TABLE_ROUTES.includes(state.route));
    app.dataset.toolbar = String(TOOLBAR_ROUTES.includes(state.route));
    markNav();
    if (state.route === 'settings') void renderSettingsPage(settingsView, { authEnabled: opts.authEnabled, user: opts.user });
    if (state.route !== 'map' && state.route !== 'devices' && state.route !== 'containers' && state.route !== 'web' && state.route !== 'ports' && state.route !== 'alerts') update({ selected: null });
  }

  function renderPills(): void {
    const s = state.snapshot?.stats;
    if (!s) return;
    const avail = state.snapshot?.features?.update_available;
    updateNote.hidden = !avail;
    updateNote.querySelector('.v')!.textContent = avail ? ` ${avail} disponible` : '';
    const version = state.snapshot?.features?.version ?? '';
    userBlock.querySelector('.version')!.textContent = `${version ? `v${version}` : ''}${state.snapshot?.demo ? ' · démo' : ''}`;
    setChildren(
      summary,
      h('span', { title: 'Hôtes en ligne / connus' }, h('b', {}, `${s.hosts_online}/${s.hosts}`), ' hôtes'),
      h('span', { title: 'Conteneurs actifs / connus' }, h('b', {}, `${s.containers_running}/${s.containers}`), ' conteneurs'),
      h('span', {}, h('b', {}, String(s.open_ports)), ' ports ouverts'),
    );
    navByRoute('devices').querySelector('.count')!.textContent = String(s.devices);
    const a = state.snapshot?.alerts;
    const live = a?.active ?? 0;
    for (const el of [navByRoute('alerts'), tabs[3]]) {
      let c = el.querySelector<HTMLElement>('.count');
      if (!c) c = el.appendChild(h('span.count'));
      c.textContent = live ? String(live) : '';
      c.classList.toggle('on', live > 0);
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
    dockerBtn.setAttribute('aria-checked', String(f.docker));
    const boxes = snap?.stats.containers ?? 0;
    dockerCount.textContent = String(boxes);
    dockerBtn.setAttribute('aria-label', `Afficher Docker, ${plural(boxes, 'conteneur', 'conteneurs')}`);
    offlineInput.checked = f.offline;
    const active = (f.offline ? 1 : 0) + (f.network ? 1 : 0) + (isMobile() && state.route !== 'map' && f.kind !== 'all' ? 1 : 0);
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
    if (c.has('snapshot') || c.has('filters') || c.has('route')) renderToolbar();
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
    if ((e.ctrlKey || e.metaKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      openSearch(t === document.body ? searchBtn : t);
      return;
    }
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
