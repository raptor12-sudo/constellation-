import { ChevronDown, ChevronUp, LoaderCircle, Maximize, Network, Orbit, RefreshCw, ZoomIn, ZoomOut } from 'lucide';
import type { GraphApi } from '../graph/graph';
import { deviceById, setDockerLayer, setMapMode, state, subscribe, toggleGroup, update, type MapMode } from '../state';
import { h, icon, isMobile, setChildren } from '../util/dom';
import { timeAgo } from '../util/format';
import { api } from '../api';
import { newCount } from './device-extras';
import { toast } from './toast';
import { createTree, type TreeApi } from './tree';

let graph: GraphApi | null = null;
/** False while the only layout ran in a hidden (zero-size) container. */
let laidOutVisible = false;
let pendingFocus: string | null = null;
let tree: TreeApi | null = null;
/** Phones: the tree reads without zoom, the graph is one tap away. */
let phoneView: 'tree' | 'graph' = 'tree';
const treeShown = (): boolean => isMobile() && phoneView === 'tree';

/** Selects a device on the map and centers it (from the table, or after a route change). */
export function focusOnMap(id: string): void {
  // A container cannot be centered while its layer is hidden.
  if (deviceById(id)?.kind === 'container' && !state.filters.docker) setDockerLayer(true);
  if (treeShown()) tree?.reveal(id);
  if (graph) graph.select(id, true);
  else pendingFocus = id;
}

export function mapActions(): { fit: () => void; relayout: () => void } {
  return { fit: () => graph?.fit(), relayout: () => graph?.relayout() };
}

function legendItem(shape: string, color: string, label: string): HTMLElement {
  return h('li', {}, h(`span.sw.${shape}`, { style: `--c: var(${color})` }), label);
}

export function createMapView(): { view: HTMLElement; switcher: HTMLElement } {
  const canvas = h('div.map-canvas', { role: 'application', 'aria-label': 'Carte du réseau. La page Appareils donne la même liste au clavier.' });
  const grid = h('div.map-grid');
  const tip = h('div.map-tip', { hidden: true });
  const loading = h('div.map-loading', {}, h('span', { style: 'display:flex;gap:8px;align-items:center' }, icon(LoaderCircle, 'spin'), 'Chargement de la carte…'));
  const statsBox = h('div.map-panel.mini-stats', { 'aria-live': 'off' });

  // Collapsed unless the user opened it: it covers part of the map.
  const LEGEND_KEY = 'constellation.legend.open';
  let legendCollapsed = (() => {
    try {
      return window.localStorage.getItem(LEGEND_KEY) !== '1';
    } catch {
      return true;
    }
  })();
  const legendList = h(
    'ul',
    {},
    legendItem('circle', '--color-node-subnet', 'Sous-réseau'),
    legendItem('rect', '--color-node-docker', 'Réseau Docker'),
    legendItem('hex', '--color-node-self', 'Cet hôte'),
    legendItem('diamond', '--color-node-gateway', 'Passerelle'),
    legendItem('circle', '--color-category-computer', 'Appareil (couleur par type)'),
    legendItem('rect', '--color-node-container-from', 'Conteneur'),
    legendItem('rect.stack', '--color-node-container-from', 'Projet compose'),
    legendItem('circle', '--color-status-info', 'Nouveau, à valider'),
    legendItem('circle', '--color-status-warning', 'Alerte (avertissement)'),
    legendItem('circle', '--color-status-error', 'Alerte critique'),
    legendItem('circle.double', '--color-status-error', 'Alerte de sécurité'),
    h('li', {}, h('span.sw.line'), 'Câble (port du switch)'),
    h('li', {}, h('span.sw.line.dotted'), 'Wi-Fi (SSID, signal)'),
    h('li', {}, h('span.sw.dashed'), 'Hors ligne / arrêté'),
  );
  const legendBtn = h('button', { 'aria-label': 'Afficher ou masquer la légende', 'aria-expanded': String(!legendCollapsed) }, icon(legendCollapsed ? ChevronUp : ChevronDown));
  const legend = h('div.map-panel.legend', { class: legendCollapsed ? 'collapsed' : '' }, h('h4', {}, 'Légende', legendBtn), legendList);
  legendBtn.addEventListener('click', () => {
    legendCollapsed = !legendCollapsed;
    legend.classList.toggle('collapsed', legendCollapsed);
    legendBtn.setAttribute('aria-expanded', String(!legendCollapsed));
    legendBtn.replaceChildren(icon(legendCollapsed ? ChevronUp : ChevronDown));
    try {
      window.localStorage.setItem(LEGEND_KEY, legendCollapsed ? '0' : '1');
    } catch {
      /* storage disabled */
    }
  });

  const ctl = (ic: Parameters<typeof icon>[0], label: string, fn: () => void): HTMLElement =>
    h('button', { 'aria-label': label, title: label, onclick: fn }, icon(ic));
  const modeBtn = (m: MapMode, ic: Parameters<typeof icon>[0], label: string): HTMLElement =>
    h('button', { 'aria-label': label, title: label, 'aria-pressed': String(state.mapMode === m), 'data-mode': m, onclick: () => setMapMode(m) }, icon(ic));
  const modes = h('div', { role: 'group', 'aria-label': 'Disposition de la carte', style: 'display:contents' }, modeBtn('organic', Orbit, 'Vue organique'), modeBtn('topology', Network, 'Vue topologie (Internet, passerelle, switchs, points d’accès)'));
  const markMode = (): void => modes.querySelectorAll('button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.mode === state.mapMode)));
  const controls = h(
    'div.map-panel.map-controls',
    {},
    ctl(ZoomIn, 'Zoom avant', () => graph?.zoomBy(1.25)),
    ctl(ZoomOut, 'Zoom arrière', () => graph?.zoomBy(0.8)),
    h('hr'),
    ctl(Maximize, 'Ajuster la vue (f)', () => graph?.fit()),
    ctl(RefreshCw, 'Relancer la disposition (r)', () => graph?.relayout()),
    h('hr'),
    modes,
  );

  const view = h('section.view.view-map', { 'aria-label': 'Carte' }, grid, canvas, loading, statsBox, legend, controls, tip);

  const seg = (v: 'tree' | 'graph', label: string): HTMLElement =>
    h('button', { 'aria-pressed': String(phoneView === v), onclick: () => setPhoneView(v) }, label);
  const segBtns = [seg('tree', 'Arbre'), seg('graph', 'Graphe')];
  const switcher = h('div.segmented.map-switch', { role: 'group', 'aria-label': 'Affichage de la carte' }, segBtns);
  tree = createTree((id) => update({ selected: id }));
  view.append(tree.el);
  view.dataset.view = phoneView;
  const renderTree = (): void => {
    if (state.route === 'map' && treeShown()) tree?.render();
  };
  function setPhoneView(v: 'tree' | 'graph'): void {
    phoneView = v;
    view.dataset.view = v;
    segBtns[0].setAttribute('aria-pressed', String(v === 'tree'));
    segBtns[1].setAttribute('aria-pressed', String(v === 'graph'));
    renderTree();
    if (v === 'graph') graph?.fit();
  }
  window.matchMedia('(max-width: 767px)').addEventListener('change', renderTree);

  const renderStats = (): void => {
    const s = state.snapshot?.stats;
    if (!s) return;
    const last = state.snapshot?.scans.last.fast?.finished;
    setChildren(statsBox, 
      h('span', {}, h('b', {}, `${s.hosts_online}/${s.hosts}`), ' hôtes en ligne'),
      h('span', {}, h('b', {}, `${s.containers_running}`), ' conteneurs actifs'),
      h('span', {}, h('b', {}, `${s.open_ports}`), ' ports ouverts'),
      last ? h('span', { title: 'Dernière découverte' }, `Vu ${timeAgo(last)}`) : null,
      newCount()
        ? h(
            'button.new-pill',
            {
              title: 'Marquer tous les nouveaux appareils comme connus',
              onclick: () =>
                void api
                  .approveAll()
                  .then((r) => toast('ok', `${r.approved} appareil(s) validé(s)`))
                  .catch(() => toast('error', 'Validation impossible')),
            },
            h('b', {}, String(newCount())),
            ' nouveau(x) · Tout valider',
          )
        : null,
    );
  };

  // Cytoscape is loaded lazily so the first paint does not wait for ~500 kB of JS.
  void import('../graph/graph').then(({ createGraph }) => {
    laidOutVisible = state.route === 'map';
    graph = createGraph(canvas, {
      onSelect: (id) => update({ selected: id }),
      onToggleGroup: (id) => toggleGroup(id),
      onViewport: (pan, zoom) => {
        let size = 24 * zoom;
        while (size < 12) size *= 2;
        grid.style.backgroundSize = `${size}px ${size}px`;
        grid.style.backgroundPosition = `${pan.x}px ${pan.y}px`;
      },
      insets: () => {
        const det = document.querySelector<HTMLElement>('.details');
        const sheet = document.querySelector<HTMLElement>('.sheet');
        const mobile = window.matchMedia('(max-width: 767px)').matches;
        return {
          right: !mobile && det && !det.hidden ? det.offsetWidth + 24 : 0,
          bottom: mobile && sheet?.classList.contains('half') ? canvas.clientHeight * 0.45 : 0,
        };
      },
      onHover: (info) => {
        if (!info) {
          tip.hidden = true;
          return;
        }
        setChildren(tip, h('b', {}, info.title), info.sub ? h('span', {}, info.sub) : null);
        tip.style.left = `${info.x}px`;
        tip.style.top = `${info.y}px`;
        tip.hidden = false;
      },
    });
    loading.remove();
    graph.filter(state.filters);
    if (state.snapshot) graph.update(state.snapshot, new Set(), state.expanded, state.mapMode);
    if (pendingFocus) {
      graph.select(pendingFocus, true);
      pendingFocus = null;
    } else if (state.selected) graph.select(state.selected, false);
  });

  let prevSelected = state.selected;
  subscribe((changed) => {
    if (changed.has('snapshot')) renderStats();
    if (changed.has('mapMode')) markMode();
    if (['snapshot', 'filters', 'expanded', 'selected', 'route'].some((k) => changed.has(k as 'route'))) renderTree();
    if ((changed.has('snapshot') || changed.has('expanded') || changed.has('mapMode')) && graph && state.snapshot) {
      graph.update(state.snapshot, changed.has('snapshot') ? state.fresh : new Set(), state.expanded, state.mapMode);
      if (changed.has('expanded') && state.selected) graph.select(state.selected, false);
    }
    if (changed.has('filters')) graph?.filter(state.filters);
    if (changed.has('selected') && state.selected !== prevSelected) {
      prevSelected = state.selected;
      graph?.select(state.selected, false);
    }
    if (changed.has('route') && state.route === 'map')
      requestAnimationFrame(() => {
        graph?.resize();
        // Laid out while hidden (another section was open first): lay out again at the real size.
        if (graph && !laidOutVisible) {
          laidOutVisible = true;
          graph.relayout();
        }
      });
  });
  window.addEventListener('resize', () => graph?.resize());
  const mo = new MutationObserver(() => graph?.retheme());
  mo.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  return { view, switcher };
}
