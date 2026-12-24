// The map itself: a tree by equipment and port that can be moved and zoomed. Nodes are HTML
// buttons over an SVG that only draws the links.
import { ChevronDown, Globe, Maximize, Minus, Network, Plus } from 'lucide';
import { deviceVisual, ICONS } from '../graph/icons';
import { boxTree, curve, FOLD_ABOVE, layout, type Box, type Wire } from '../graph/layout';
import { buildMap, l2Of, type Link, type MapNode, type NetMap, type NodeState, type Rate } from '../graph/links';
import { state } from '../state';
import type { StateSnapshot } from '../types';
import { h, icon, isMobile, keepFocus, setChildren } from '../util/dom';
import { deviceName, ipKey, netLabel, plural, primaryIp, typeLabel } from '../util/format';
import { projectOf } from '../util/groups';

const SVG = 'http://www.w3.org/2000/svg';
const SHAPES: Record<NodeState, string> = {
  ok: '<circle cx="6" cy="6" r="5"/>',
  new: '<path d="M6 .8 11.6 11H.4Z"/>',
  down: '<path d="M1 1h10v10H1z"/>',
  cut: '<path d="M1.8 1.8h8.4v8.4H1.8z" class="hollow"/>',
  absent: '<path d="M1.5 6h9" class="hollow"/>',
};
/** State by shape and colour. */
export function stateMark(s: NodeState): SVGElement {
  const svg = document.createElementNS(SVG, 'svg');
  svg.setAttribute('viewBox', '0 0 12 12');
  svg.setAttribute('class', `state-mark ${s}`);
  svg.setAttribute('aria-hidden', 'true');
  svg.innerHTML = SHAPES[s];
  return svg;
}
export const STATE_LABEL: Record<NodeState, string> = { ok: 'en ligne', new: 'nouveau', down: 'en panne', cut: 'coupé', absent: 'absent' };
const RANK: Record<NodeState, number> = { down: 0, cut: 1, new: 2, ok: 3, absent: 4 };
export const byState = (a: MapNode, b: MapNode): number => RANK[a.state] - RANK[b.state] || ipKey(primaryIp(a.device)).localeCompare(ipKey(primaryIp(b.device)));

/** How a device is plugged in, in a few words. */
export function linkText(l: Link): string {
  if (l.medium === 'wifi') return ['Wi-Fi', l.ssid, typeof l.signal === 'number' ? `${l.signal} %` : ''].filter(Boolean).join(' ');
  return l.port ? `port ${l.port}` : l.medium === 'cable' ? 'câble' : '';
}

export function bitrate(bits: number): string {
  const [v, unit] = bits >= 1e9 ? [bits / 1e9, 'Gbit/s'] : bits >= 1e6 ? [bits / 1e6, 'Mbit/s'] : [bits / 1e3, 'kbit/s'];
  return `${v.toLocaleString('fr-FR', { maximumFractionDigits: v >= 100 ? 0 : 1 })} ${unit}`;
}
export const flow = (r: Rate): string => `↓ ${bitrate(r.down)} · ↑ ${bitrate(r.up)}`;

/** Above this many devices, branches start folded and equipment hangs under its parent. */
const LARGE = 40;
const off = (n: MapNode): boolean => n.state === 'down' || n.state === 'cut' || n.state === 'absent';
const broken = (n: MapNode): boolean => n.state === 'down' || n.state === 'cut';
const portKey = (n: MapNode): string => (n.link?.port ?? '~').padStart(6, '0');
/** By port on a switch, by project for containers, else what needs attention first. */
const order = (a: MapNode, b: MapNode): number =>
  portKey(a).localeCompare(portKey(b)) || (projectOf(a.device) ?? '~').localeCompare(projectOf(b.device) ?? '~') || byState(a, b) || deviceName(a.device).localeCompare(deviceName(b.device));

interface Filter {
  id: string;
  /** Two filters of one group add up; two groups narrow. */
  group: string;
  label: string;
  test: (n: MapNode) => boolean;
}

export const isWeak = (n: MapNode): boolean => {
  const l = l2Of(n.device);
  return !off(n) && l.wireless === true && (l.rssi !== undefined ? l.rssi < -70 : l.signal !== undefined && l.signal < 40);
};

/** Only what the network has: a filter that nothing can match is not offered. */
export function filtersOf(map: NetMap): Filter[] {
  const nodes = [...map.nodes.values()];
  const values = <T>(f: (n: MapNode) => T | undefined): T[] => [...new Set(nodes.map(f).filter((v) => v !== undefined))].sort((a, b) => String(a).localeCompare(String(b), 'fr', { numeric: true })) as T[];
  const ssids = values((n) => n.link?.ssid);
  const vlans = values((n) => l2Of(n.device).vlan);
  const all: Filter[] = [
    ...ssids.map((s) => ({ id: `ssid:${s}`, group: 'link', label: `Wi-Fi ${s}`, test: (n: MapNode) => n.link?.ssid === s })),
    ...(ssids.length ? [{ id: 'cable', group: 'link', label: 'Filaire', test: (n: MapNode) => n.link?.medium === 'cable' }] : []),
    ...(vlans.length > 1 ? vlans.map((v) => ({ id: `vlan:${v}`, group: 'vlan', label: `VLAN ${v}`, test: (n: MapNode) => l2Of(n.device).vlan === v })) : []),
    { id: 'weak', group: 'weak', label: 'Signal faible', test: isWeak },
    { id: 'poe', group: 'poe', label: 'PoE', test: (n) => n.poe !== undefined },
    { id: 'off', group: 'off', label: 'Hors ligne', test: off },
  ];
  return all.filter((f) => nodes.some(f.test));
}

export interface NetMapView {
  el: HTMLElement;
  render(snap: StateSnapshot): NetMap;
  /** Unfolds the branch of a device and centres it. */
  reveal(id: string): void;
  foldAll(fold: boolean): void;
  /** Some branches are long enough to be folded. */
  foldable(): boolean;
  /** Lights a device pointed at from elsewhere (its port in the panel). */
  peek(id: string | null): void;
}

interface Camera {
  x: number;
  y: number;
  k: number;
}

export function createNetMap(onSelect: (id: string | null) => void, onHover: (id: string | null) => void): NetMapView {
  const links = document.createElementNS(SVG, 'svg');
  links.setAttribute('class', 'net-links');
  links.setAttribute('aria-hidden', 'true');
  const nodes = h('div');
  const world = h('div.net-world', {}, links, nodes);
  const zoomBtn = (label: string, i: typeof Plus, onclick: () => void): HTMLElement => h('button.btn.btn-icon', { 'aria-label': label, title: label, onclick }, icon(i));
  const zoom = h('div.net-zoom', {}, zoomBtn('Zoomer', Plus, () => zoomAt(1.3, ...middle(), true)), zoomBtn('Dézoomer', Minus, () => zoomAt(1 / 1.3, ...middle(), true)), zoomBtn('Tout voir', Maximize, () => fit()));
  const view = h('div.net-view', { tabindex: 0, role: 'group', 'aria-label': 'Carte du réseau. Flèches pour se déplacer, plus et moins pour zoomer, zéro pour tout voir.' }, world, zoom);
  const chips = h('div.net-chips', { role: 'group', 'aria-label': 'Filtrer la carte' });
  const count = h('span', { role: 'status' });
  const clear = h('button.btn', { hidden: true, onclick: () => setFilters([]) }, 'Effacer');
  const bar = h('div.net-filters', {}, chips, count, clear);
  const tip = h('div.net-tip', { role: 'tooltip', hidden: true });
  const el = h('div.net', {}, bar, view, tip);

  let map: NetMap = { nodes: new Map(), roots: [], zones: [] };
  let filters: Filter[] = [];
  const active = new Set<string>();
  /** Branches the user folded or unfolded. */
  const folds = new Map<string, boolean>();
  let root: Box | null = null;
  const boxes = new Map<string, Box>();
  let current: string | null = null;
  let hovered: string | null = null;
  let drawn: { snap: StateSnapshot; docker: boolean } | null = null;

  // ── Drawing ────────────────────────────────────────────────────────────
  const place = (b: Box): string => `left:${b.x}px;top:${b.y}px;width:${b.w}px;height:${b.h}px`;

  function deviceBox(b: Box, n: MapNode): HTMLElement {
    const d = n.device;
    const ip = d.kind === 'host' ? primaryIp(d) : null;
    const equipment = b.kind === 'equipment';
    const via = n.link ? linkText(n.link) : '';
    const sub = equipment ? [l2Of(d).model ?? typeLabel(d), b.leaves.length ? plural(b.leaves.length, 'client', 'clients') : ''].filter(Boolean).join(' · ') : (ip ?? projectOf(d) ?? d.image ?? '');
    return h(
      `button.node.${b.kind}.${n.state}`,
      {
        style: place(b),
        'data-id': d.id,
        'data-k': `node-${d.id}`,
        tabindex: d.id === current ? 0 : -1,
        'aria-pressed': 'false',
        'aria-label': [deviceName(d), equipment || !ip ? sub : ip, via, n.state === 'ok' ? 'en ligne' : n.label].filter(Boolean).join(', '),
      },
      h('span.kind', { style: `color:var(${deviceVisual(d).color})` }, icon(ICONS[deviceVisual(d).icon])),
      h('span.t', {}, h('b', {}, deviceName(d)), h(equipment || !ip ? 'small' : 'small.mono', {}, sub)),
      !equipment && n.link?.port ? h('span.at', {}, `P${n.link.port}`) : null,
      stateMark(n.state),
    );
  }

  function groupBox(b: Box): HTMLElement {
    if (b.kind === 'net') return h('div.node.net-cloud', { style: place(b), 'data-id': b.id }, icon(Globe), h('b', {}, 'Internet'));
    if (b.kind === 'docker') return h('div.node.group.docker', { style: place(b), 'data-id': b.id }, icon(ICONS.docker), h('span.t', {}, h('b', {}, 'Docker'), h('small', {}, plural(b.leaves.length, 'conteneur', 'conteneurs'))));
    const id = b.zone?.id ?? '';
    const net = state.snapshot?.networks.find((x) => x.id === id);
    const name = id === 'docker' ? 'Conteneurs' : net ? netLabel(net, id) : 'Sans adresse';
    return h('div.node.group', { style: place(b), 'data-id': b.id }, icon(Network), h('span.t', {}, h('b', {}, name), h('small', {}, id === 'docker' ? 'machine inconnue' : 'branchement inconnu')));
  }

  function pill(b: Box): HTMLElement {
    const bad = b.leaves.filter((x) => broken(x.node!)).length;
    const fresh = b.leaves.filter((x) => x.node!.state === 'new').length;
    const what = b.kind === 'docker' ? plural(b.leaves.length, 'conteneur', 'conteneurs') : plural(b.leaves.length, 'appareil', 'appareils');
    return h(
      'button.pill',
      { style: `left:${b.x + (b.hang ? 34 : 25)}px;top:${b.y + b.h + 6}px`, 'data-pill': b.id, 'data-k': `pill-${b.id}`, 'aria-expanded': String(b.open), 'aria-label': [`${b.open ? 'Replier' : 'Déplier'} ${what}`, bad ? `${bad} en panne ou coupés` : '', fresh ? plural(fresh, 'nouveau', 'nouveaux') : ''].filter(Boolean).join(', ') },
      bad ? h('span', {}, stateMark('down'), String(bad)) : null,
      fresh ? h('span', {}, stateMark('new'), String(fresh)) : null,
      what,
      icon(ChevronDown),
    );
  }

  function linkPaths(w: Wire): SVGElement[] {
    const n = w.to.node;
    const flowing = (n?.rate?.down ?? 0) + (n?.rate?.up ?? 0);
    const kind = w.to.kind === 'zone' || (w.to.parent?.kind === 'zone' && !n?.link) || n?.link?.certain === false ? 'guess' : w.to.kind === 'docker' || n?.link?.medium === 'docker' ? 'docker' : n?.link?.medium === 'wifi' ? 'wifi' : '';
    const d = curve(w.points);
    return ['hit', ['line', kind, n && broken(n) ? 'down' : '', flowing > 200e6 ? 'w3' : flowing > 40e6 ? 'w2' : ''].filter(Boolean).join(' ')].map((cls) => {
      const p = document.createElementNS(SVG, 'path');
      p.setAttribute('d', d);
      p.setAttribute('class', cls);
      p.dataset.link = w.to.id;
      return p;
    });
  }

  let drawing = false;
  function redraw(): void {
    const large = (state.snapshot?.stats.hosts ?? 0) > LARGE;
    root = boxTree(map, order, (id, leaves) => !(folds.get(id) ?? (large && leaves.length > FOLD_ABOVE)));
    const wires = layout(root, isMobile(), large);
    boxes.clear();
    const list: HTMLElement[] = [];
    const visit = (b: Box): void => {
      boxes.set(b.id, b);
      if (b.kind !== 'root') list.push(b.node ? deviceBox(b, b.node) : groupBox(b));
      if (b.leaves.length > FOLD_ABOVE) list.push(pill(b));
      for (const leaf of b.leaves) b.open ? visit(leaf) : boxes.set(leaf.id, leaf);
      b.kids.forEach(visit);
    };
    visit(root);
    for (const w of wires) if (w.label && w.to.node?.link?.port) list.push(h('span.port-tag', { style: `left:${w.label[0]}px;top:${w.label[1]}px`, 'data-tag': w.to.id }, `P${w.to.node.link.port}`));
    drawing = true;
    keepFocus(nodes, () => {
      // Broken links last: links to the same parent share a part of their way.
      const bad = (w: Wire): boolean => !!w.to.node && broken(w.to.node);
      links.replaceChildren(...wires.filter((w) => !bad(w)).flatMap(linkPaths), ...wires.filter(bad).flatMap(linkPaths));
      setChildren(nodes, list);
      if (!shown().some((n) => n.dataset.id === current)) setCurrent(shown()[0]?.dataset.id ?? null);
    });
    drawing = false;
    if (hovered && !boxes.has(hovered)) hover(null);
    paint();
  }

  /** Lights the way from the hovered or selected device to the Internet, else what the filters match. */
  function paint(): void {
    const focus = boxes.get(hovered ?? state.selected ?? '');
    const on = new Set<string>();
    for (let b: Box | null | undefined = focus; b; b = b.parent) on.add(b.id);
    const chosen = filters.filter((f) => active.has(f.id));
    const groups = [...new Set(chosen.map((f) => f.group))];
    const match = chosen.length ? [...map.nodes.values()].filter((n) => groups.every((g) => chosen.some((f) => f.group === g && f.test(n)))) : [];
    const lit = new Set([...on, ...match.map((n) => n.device.id)]);
    world.classList.toggle('dim', !!focus || chosen.length > 0);
    for (const e of nodes.children as HTMLCollectionOf<HTMLElement>) {
      const id = e.dataset.id ?? e.dataset.tag;
      e.classList.toggle('lit', id ? lit.has(id) : !!boxes.get(e.dataset.pill ?? '')?.leaves.some((x) => lit.has(x.id)));
      if (e.matches('button.node')) e.setAttribute('aria-pressed', String(id === state.selected));
    }
    const top: Element[] = [];
    for (const p of links.querySelectorAll<SVGPathElement>('.line')) {
      const id = p.dataset.link ?? '';
      p.classList.toggle('lit', lit.has(id));
      p.classList.toggle('on', on.has(id));
      if (on.has(id)) top.push(p);
    }
    // Drawn last, so another link does not hide a part of the way.
    links.append(...top);
    count.textContent = chosen.length ? (match.length ? plural(match.length, 'appareil correspond', 'appareils correspondent') : 'Aucun appareil ne correspond') : '';
    clear.hidden = !chosen.length;
  }

  function setFilters(ids: string[]): void {
    active.clear();
    for (const id of ids) active.add(id);
    renderChips();
    paint();
  }
  function renderChips(): void {
    keepFocus(chips, () =>
      setChildren(
        chips,
        filters.map((f) => h('button.chip', { 'data-k': f.id, 'aria-pressed': String(active.has(f.id)), onclick: () => setFilters(active.has(f.id) ? [...active].filter((x) => x !== f.id) : [...active, f.id]) }, f.label)),
      ),
    );
    bar.hidden = !filters.length;
  }

  // ── Moving and zooming ─────────────────────────────────────────────────
  const calm = window.matchMedia('(prefers-reduced-motion: reduce)');
  let cam: Camera = { x: 0, y: 0, k: 1 };
  let frame = 0;
  const middle = (): [number, number] => [view.clientWidth / 2, view.clientHeight / 2];
  const bounded = (k: number): number => Math.min(2.5, Math.max(0.2, k));
  function show(): void {
    world.style.transform = `translate(${cam.x}px,${cam.y}px) scale(${cam.k})`;
    view.style.backgroundSize = `${20 * cam.k}px ${20 * cam.k}px`;
    view.style.backgroundPosition = `${cam.x}px ${cam.y}px`;
  }
  function go(to: Camera, smooth = true): void {
    cancelAnimationFrame(frame);
    if (!smooth || calm.matches) {
      cam = to;
      return show();
    }
    const from = { ...cam };
    const start = performance.now();
    const step = (t: number): void => {
      const p = Math.min(1, Math.max(0, (t - start) / 250));
      const e = 1 - (1 - p) ** 3;
      cam = { x: from.x + (to.x - from.x) * e, y: from.y + (to.y - from.y) * e, k: from.k + (to.k - from.k) * e };
      show();
      if (p < 1) frame = requestAnimationFrame(step);
    };
    frame = requestAnimationFrame(step);
  }
  function fitTo(b: { x: number; y: number; w: number; h: number }, max: number, smooth: boolean): void {
    if (!view.clientWidth || !b.w || !b.h) return;
    const narrow = isMobile();
    const pad = narrow ? 12 : 28;
    const kw = (view.clientWidth - 2 * pad) / b.w;
    // On a phone the names stay readable: the width fits, the rest is below.
    const k = bounded(Math.min(max, narrow ? kw : Math.min(kw, (view.clientHeight - 2 * pad) / b.h)));
    go({ k, x: (view.clientWidth - b.w * k) / 2 - b.x * k, y: (narrow ? pad : Math.max(pad, (view.clientHeight - b.h * k) / 2)) - b.y * k }, smooth);
  }
  const fit = (smooth = true): void => {
    if (root) fitTo({ x: 0, y: 0, w: root.tw, h: root.th }, 1.15, smooth);
  };
  function zoomAt(f: number, px: number, py: number, smooth: boolean): void {
    const k = bounded(cam.k * f);
    const r = k / cam.k;
    go({ k, x: px - (px - cam.x) * r, y: py - (py - cam.y) * r }, smooth);
  }
  function centre(b: Box): void {
    if (!view.clientWidth) return;
    const k = Math.max(cam.k, 0.9);
    let height = view.clientHeight;
    if (isMobile()) {
      // The details cover the lower half of the screen.
      view.scrollIntoView({ block: 'start' });
      height = Math.max(120, Math.min(height, window.innerHeight * 0.52 - view.getBoundingClientRect().top));
    }
    go({ k, x: view.clientWidth / 2 - (b.x + b.w / 2) * k, y: height / 2 - (b.y + b.h / 2) * k });
  }
  /** Moves just enough to show a node reached with the keyboard. */
  function nudge(b: Box): void {
    const m = 24;
    const [l, t, r, d] = [b.x * cam.k + cam.x, b.y * cam.k + cam.y, (b.x + b.w) * cam.k + cam.x, (b.y + b.h) * cam.k + cam.y];
    const dx = l < m ? m - l : r > view.clientWidth - m ? view.clientWidth - m - r : 0;
    const dy = t < m ? m - t : d > view.clientHeight - m ? view.clientHeight - m - d : 0;
    if (dx || dy) go({ ...cam, x: cam.x + dx, y: cam.y + dy });
  }

  const pointers = new Map<number, { p: [number, number]; from: [number, number] }>();
  let moved = false;
  let gap = 0;
  const at = (e: MouseEvent): [number, number] => {
    const r = view.getBoundingClientRect();
    return [e.clientX - r.left, e.clientY - r.top];
  };
  view.addEventListener('pointerdown', (e) => {
    // A touch drag has no click after it: the next press starts afresh, on the buttons too.
    if (!pointers.size) moved = false;
    if (e.button || zoom.contains(e.target as Node)) return;
    cancelAnimationFrame(frame);
    pointers.set(e.pointerId, { p: at(e), from: at(e) });
    gap = 0;
  });
  view.addEventListener('pointermove', (e) => {
    const q = pointers.get(e.pointerId);
    if (!q) return;
    const p = at(e);
    if (!moved && pointers.size < 2 && Math.hypot(p[0] - q.from[0], p[1] - q.from[1]) < 5) return;
    if (!moved) {
      moved = true;
      hover(null);
      view.classList.add('drag');
    }
    try {
      view.setPointerCapture(e.pointerId);
    } catch {
      // The pointer is already gone.
    }
    const old = q.p;
    q.p = p;
    if (pointers.size === 1) return go({ ...cam, x: cam.x + p[0] - old[0], y: cam.y + p[1] - old[1] }, false);
    const [a, b] = [...pointers.values()].map((v) => v.p);
    const d = Math.hypot(a[0] - b[0], a[1] - b[1]);
    if (gap) zoomAt(d / gap, (a[0] + b[0]) / 2, (a[1] + b[1]) / 2, false);
    gap = d;
  });
  for (const ev of ['pointerup', 'pointercancel'] as const) {
    window.addEventListener(ev, (e) => {
      pointers.delete(e.pointerId);
      gap = 0;
      if (!pointers.size) view.classList.remove('drag');
    });
  }
  // A drag ends with a click event: that one only is not a click.
  view.addEventListener(
    'click',
    (e) => {
      const dragged = moved;
      moved = false;
      // No detail: pressed with the keyboard or a screen reader.
      if (!dragged || e.detail === 0) return;
      e.stopPropagation();
      e.preventDefault();
    },
    true,
  );
  view.addEventListener(
    'wheel',
    (e) => {
      e.preventDefault();
      hover(null);
      const lines = e.deltaMode === 1 ? 33 : 1;
      zoomAt(Math.exp(-e.deltaY * lines * (e.ctrlKey ? 0.01 : 0.0015)), ...at(e), false);
    },
    { passive: false },
  );
  // The browser scrolls to a focused node by itself: the camera does it.
  view.addEventListener('scroll', () => {
    view.scrollLeft = view.scrollTop = 0;
  });

  // ── Hover and selection ────────────────────────────────────────────────
  function hover(id: string | null, x = 0, y = 0, onLink = false): void {
    const b = id ? boxes.get(id) : undefined;
    const n = b?.node;
    const changed = hovered !== (b ? id : null);
    hovered = b ? id : null;
    tip.hidden = !n;
    if (n) {
      const d = n.device;
      const up = b?.parent?.node;
      const row = (k: string, v: string | null | undefined): Node[] => (v ? [h('dt', {}, k), h('dd', {}, v)] : []);
      setChildren(
        tip,
        h('b', {}, onLink ? 'Liaison' : deviceName(d)),
        h(
          'dl',
          {},
          onLink ? [...row('De', up ? deviceName(up.device) : b?.parent?.kind === 'net' ? 'Internet' : null), ...row('Vers', deviceName(d))] : [...row('État', n.label || STATE_LABEL[n.state]), ...row('Adresse', d.kind === 'host' ? primaryIp(d) : null), ...row('Modèle', l2Of(d).model)],
          row('Branché', !n.link ? null : !n.link.certain ? 'lien supposé' : [onLink || !up ? '' : deviceName(up.device), linkText(n.link)].filter(Boolean).join(', ') + (n.link.old ? ' (dernier connu)' : '')),
          row('Débit moyen', n.rate ? flow(n.rate) : null),
        ),
      );
      const [w, hgt] = [tip.offsetWidth, tip.offsetHeight];
      tip.style.left = `${Math.max(8, x + 16 + w > window.innerWidth ? x - w - 16 : x + 16)}px`;
      tip.style.top = `${Math.max(8, Math.min(y + 16, window.innerHeight - hgt - 8))}px`;
    }
    if (!changed) return;
    onHover(hovered);
    paint();
  }
  // The map moving under a still mouse also says "pointer over": only a real move counts.
  let still = '';
  document.addEventListener('pointermove', (e) => (still = `${e.clientX},${e.clientY}`), true);
  view.addEventListener('pointerover', (e) => {
    if (e.pointerType === 'touch' || pointers.size || still === `${e.clientX},${e.clientY}`) return;
    const t = e.target as HTMLElement;
    hover(t.dataset.link ?? t.closest<HTMLElement>('[data-id]')?.dataset.id ?? null, e.clientX, e.clientY, !!t.dataset.link);
  });
  view.addEventListener('pointerleave', () => hover(null));
  view.addEventListener('focusin', (e) => {
    const t = e.target as HTMLElement;
    const b = boxes.get(t.dataset.id ?? '');
    if (drawing || !b || !t.matches(':focus-visible')) return;
    nudge(b);
    const r = t.getBoundingClientRect();
    hover(b.id, r.right, r.top);
  });
  view.addEventListener('focusout', () => {
    if (!drawing) hover(null);
  });
  view.addEventListener('click', (e) => {
    const t = e.target as HTMLElement;
    if (zoom.contains(t)) return;
    const id = t.closest<HTMLElement>('[data-pill]')?.dataset.pill;
    const before = id ? boxes.get(id) : undefined;
    if (id && before) {
      folds.set(id, before.open);
      redraw();
      // The branch stays where it was clicked, the rest moves around it.
      const after = boxes.get(id);
      if (after) go({ ...cam, x: cam.x + (before.x - after.x) * cam.k, y: cam.y + (before.y - after.y) * cam.k }, false);
      return;
    }
    const node = t.closest<HTMLElement>('button.node')?.dataset.id ?? null;
    hover(null);
    if (node) setCurrent(node);
    onSelect(node);
    const b = node ? boxes.get(node) : undefined;
    if (b && isMobile()) centre(b);
  });
  view.addEventListener('dblclick', (e) => {
    const b = boxes.get((e.target as HTMLElement).closest<HTMLElement>('[data-id]')?.dataset.id ?? '');
    if (b && (b.kids.length || b.leaves.length)) fitTo({ x: b.hang ? b.x : b.x - (b.tw - b.w) / 2, y: b.y, w: b.tw, h: b.th }, 1.6, true);
  });

  // One Tab stop for the devices: up and down follow the order, left goes to the parent and right
  // into the branch. On the map itself, the arrows move it.
  const shown = (): HTMLElement[] => [...nodes.querySelectorAll<HTMLElement>('button.node')];
  function setCurrent(id: string | null): void {
    current = id;
    for (const n of shown()) n.tabIndex = n.dataset.id === id ? 0 : -1;
  }
  view.addEventListener('keydown', (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey || zoom.contains(e.target as Node)) return;
    if (e.key === '+' || e.key === '=') zoomAt(1.3, ...middle(), true);
    else if (e.key === '-') zoomAt(1 / 1.3, ...middle(), true);
    else if (e.key === '0') fit();
    else if (e.key === 'Escape' && !tip.hidden) hover(null);
    else {
      const from = (e.target as HTMLElement).closest<HTMLElement>('button.node');
      const move = { ArrowLeft: [80, 0], ArrowRight: [-80, 0], ArrowUp: [0, 80], ArrowDown: [0, -80] }[e.key];
      if (!from) {
        if (!move || e.target !== view) return;
        go({ ...cam, x: cam.x + move[0], y: cam.y + move[1] });
      } else {
        const all = shown();
        const i = all.indexOf(from);
        const box = boxes.get(from.dataset.id ?? '');
        const find = (id?: string): HTMLElement | undefined => all.find((n) => n.dataset.id === id);
        let up = box?.parent;
        while (up && !up.node) up = up.parent;
        const inside = (b?: Box): Box[] => (b ? [...(b.open ? b.leaves : []), ...b.kids].flatMap((k) => (k.node ? [k] : inside(k))) : []);
        const targets: Record<string, HTMLElement | undefined> = { ArrowDown: all[i + 1], ArrowUp: all[i - 1], Home: all[0], End: all[all.length - 1], ArrowLeft: find(up?.id), ArrowRight: find(inside(box)[0]?.id) };
        if (!(e.key in targets)) return;
        const to = targets[e.key];
        if (to) {
          setCurrent(to.dataset.id ?? null);
          to.focus({ preventScroll: true });
        }
      }
    }
    e.preventDefault();
    e.stopPropagation();
  });

  /** Unfolds what hides a device. */
  function unfold(id: string): boolean {
    const b = boxes.get(id);
    if (!b?.parent || b.kind !== 'leaf' || b.parent.open) return false;
    folds.set(b.parent.id, false);
    return true;
  }

  let width = 0;
  new ResizeObserver(() => {
    // Hidden behind another page: the view is found again as it was left.
    if (!view.clientWidth || Math.abs(view.clientWidth - width) < 2) return;
    width = view.clientWidth;
    if (!root) return;
    // The columns depend on the width of the screen.
    redraw();
    fit(false);
  }).observe(view);

  return {
    el,
    render(snap) {
      const docker = state.filters.docker;
      if (drawn?.snap === snap && drawn.docker === docker) {
        if (state.selected && unfold(state.selected)) redraw();
        else paint();
        return map;
      }
      const reframe = !drawn || drawn.docker !== docker;
      drawn = { snap, docker };
      map = buildMap(snap, docker);
      filters = filtersOf(map);
      for (const id of [...active]) if (!filters.some((f) => f.id === id)) active.delete(id);
      renderChips();
      redraw();
      if (reframe) fit(false);
      return map;
    },
    reveal(id) {
      if (unfold(id)) redraw();
      const b = boxes.get(id);
      if (!b) return;
      setCurrent(id);
      centre(b);
    },
    foldAll(fold) {
      for (const b of boxes.values()) if (b.leaves.length > FOLD_ABOVE) folds.set(b.id, fold);
      redraw();
      fit();
    },
    foldable: () => [...boxes.values()].some((b) => b.leaves.length > FOLD_ABOVE),
    peek(id) {
      hovered = id;
      paint();
    },
  };
}
