// The map itself: a tree by equipment and port, dashed zones for unknown connections. Plain HTML,
// so names stay readable without zoom; only the wires are drawn.
import { Boxes, ChevronDown, ChevronRight } from 'lucide';
import { deviceVisual, ICONS } from '../graph/icons';
import { buildMap, type Link, type MapNode, type NetMap, type NodeState, type Zone } from '../graph/links';
import { state } from '../state';
import type { Device, StateSnapshot } from '../types';
import { h, icon, keepFocus, setChildren } from '../util/dom';
import { CATEGORY_LABEL, deviceName, ipKey, netLabel, plural, primaryIp } from '../util/format';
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

/** Above this many devices, branches without a problem start folded. */
const FOLD_ABOVE = 40;
/** Above this many devices, a zone is sorted by kind. */
const SPLIT_ABOVE = 8;
/** Above this many devices, an open branch takes the whole row. */
const WIDE_ABOVE = 8;
const INFRA = new Set(['router', 'switch', 'ap']);

export interface NetMapView {
  el: HTMLElement;
  render(snap: StateSnapshot): NetMap;
  /** Unfolds the branches above a device and brings it into view. */
  reveal(id: string): void;
  foldAll(fold: boolean): void;
}

export function createNetMap(onSelect: (id: string) => void): NetMapView {
  const body = h('div.net');
  const wires = document.createElementNS(SVG, 'svg');
  wires.setAttribute('class', 'wires');
  wires.setAttribute('aria-hidden', 'true');
  const el = h('div.net-scroll', {}, h('div.net-in', {}, wires, body));
  /** Branches the user folded or unfolded. */
  const folded = new Map<string, boolean>();
  let map: NetMap = { nodes: new Map(), roots: [], zones: [] };
  let current: string | null = null;

  const inside = (kids: MapNode[]): MapNode[] => kids.flatMap((k) => [k, ...inside(k.kids)]);
  const isFolded = (id: string, all: MapNode[]): boolean =>
    folded.get(id) ?? (state.snapshot!.stats.hosts > FOLD_ABOVE && all.length > 0 && all.every((n) => n.state === 'ok' || n.state === 'absent'));

  function card(n: MapNode): HTMLElement {
    const d = n.device;
    const ip = primaryIp(d);
    const via = n.link ? linkText(n.link) : '';
    const word = n.state === 'ok' ? '' : n.label;
    // The equipment that failed is drawn just above.
    const short = n.state === 'cut' ? STATE_LABEL.cut : word;
    const kind = d.role === 'gateway' ? 'Passerelle' : d.role === 'self' ? 'Constellation' : '';
    return h(
      `button.node.${n.state}`,
      {
        'data-id': d.id,
        'data-k': `node-${d.id}`,
        tabindex: d.id === current ? 0 : -1,
        'aria-pressed': String(state.selected === d.id),
        'aria-label': [deviceName(d), kind, d.kind === 'host' ? ip : '', via, word || 'en ligne'].filter(Boolean).join(', '),
        onclick: () => {
          setCurrent(d.id);
          onSelect(d.id);
        },
      },
      stateMark(n.state),
      h('span.nm', {}, deviceName(d)),
      h('span.kind', { style: `color:var(${deviceVisual(d).color})` }, icon(ICONS[deviceVisual(d).icon])),
      h('span.sub', {}, d.kind === 'host' && ip ? h('span.mono', {}, ip) : null, via ? h('span.via', {}, via) : null, kind && !via ? h('span.via', {}, kind) : null, short ? h('span.word', {}, short) : null),
    );
  }

  function foldBtn(id: string, name: string, all: MapNode[], fold: boolean): HTMLElement {
    const bad = all.filter((n) => n.state === 'down' || n.state === 'cut').length;
    const fresh = all.filter((n) => n.state === 'new').length;
    return h(
      'button.fold',
      {
        'data-k': `fold-${id}`,
        'aria-expanded': String(!fold),
        'aria-label': `${fold ? 'Déplier' : 'Replier'} ${name}, ${plural(all.length, 'élément', 'éléments')}`,
        onclick: () => {
          folded.set(id, !fold);
          redraw();
        },
      },
      bad ? h('span.tally', {}, stateMark('down'), String(bad)) : null,
      fresh ? h('span.tally', {}, stateMark('new'), String(fresh)) : null,
      h('span.tally', {}, String(all.length)),
      icon(fold ? ChevronRight : ChevronDown),
    );
  }

  /** Ports in use, in order; free ones are unknown and not drawn. */
  function ports(kids: MapNode[]): HTMLElement | null {
    const used = kids.filter((k) => k.link?.medium === 'cable' && k.link.port && !(k.link.old && k.state === 'absent'));
    if (!used.length) return null;
    used.sort((a, b) => a.link!.port!.localeCompare(b.link!.port!, 'fr', { numeric: true }));
    return h(
      'div.ports-strip',
      { role: 'img', 'aria-label': `Ports utilisés : ${used.map((k) => `${k.link!.port} ${deviceName(k.device)}${k.state === 'ok' ? '' : ` (${k.label})`}`).join(', ')}` },
      h('span.cap', {}, 'Ports utilisés'),
      used.map((k) => h(`span.port-no.${k.state}`, { title: deviceName(k.device) }, k.link!.port!)),
    );
  }

  const portKey = (n: MapNode): string => (n.link?.port ?? '~').padStart(6, '0');
  const cards = (list: MapNode[]): HTMLElement | null => (list.length ? h('div.cards', {}, list.map(card)) : null);

  function children(n: MapNode): (HTMLElement | null)[] {
    const boxes = n.kids.filter((k) => k.link?.medium === 'docker');
    const rest = n.kids.filter((k) => k.link?.medium !== 'docker').sort((a, b) => portKey(a).localeCompare(portKey(b)) || byState(a, b));
    const branches = rest.filter((k) => k.kids.length);
    return [
      ports(rest),
      cards(rest.filter((k) => !k.kids.length)),
      boxes.length ? dockerBox(n.device, boxes) : null,
      branches.length ? h('div.branches', {}, branches.map(branch)) : null,
    ];
  }

  function branch(n: MapNode): HTMLElement {
    const all = inside(n.kids);
    const fold = isFolded(n.device.id, all);
    return h(
      `section.branch.${n.state}${!fold && n.kids.length > WIDE_ABOVE ? '.wide' : ''}`,
      { 'data-from': n.link?.parent ?? null, 'data-wire': n.link?.certain === false ? 'guess' : n.state, 'data-node': n.device.id, 'aria-label': deviceName(n.device) },
      h('div.branch-head', {}, card(n), foldBtn(n.device.id, deviceName(n.device), all, fold)),
      fold ? ports(n.kids) : children(n),
    );
  }

  /** Containers of one machine, by Compose project. */
  function dockerBox(host: Device, boxes: MapNode[]): HTMLElement {
    const id = `docker:${host.id}`;
    const fold = isFolded(id, boxes);
    const by = new Map<string, MapNode[]>();
    for (const b of boxes) by.set(projectOf(b.device) ?? '', [...(by.get(projectOf(b.device) ?? '') ?? []), b]);
    const groups = [...by].sort(([a], [b]) => (a === '' ? 1 : b === '' ? -1 : a.localeCompare(b)));
    return h(
      'section.docker-box',
      { 'aria-label': `Docker sur ${deviceName(host)}`, 'data-from': host.id, 'data-wire': 'docker' },
      h('div.branch-head', {}, h('h3', {}, icon(Boxes), 'Docker'), foldBtn(id, `Docker sur ${deviceName(host)}`, boxes, fold)),
      fold ? null : groups.map(([name, list]) => [groups.length > 1 ? h('h4', {}, name || 'Hors projet Compose') : null, cards(list.sort((a, b) => deviceName(a.device).localeCompare(deviceName(b.device))))]).flat(),
    );
  }

  function zone(z: Zone): HTMLElement {
    const net = state.snapshot?.networks.find((x) => x.id === z.id);
    const name = z.id === 'docker' ? 'Conteneurs sur une machine inconnue' : net ? netLabel(net, z.id) : 'Sans adresse';
    const id = `zone:${z.id}`;
    const all = [...z.members, ...inside(z.members.flatMap((m) => m.kids))];
    const fold = isFolded(id, all);
    const plain = z.members.filter((m) => !m.kids.length).sort(byState);
    const branches = z.members.filter((m) => m.kids.length);
    let groups: [string, MapNode[]][] = [['', plain]];
    if (plain.length > SPLIT_ABOVE) {
      const by = new Map<string, MapNode[]>();
      for (const m of plain) {
        const c = m.device.category ?? 'unknown';
        const label = INFRA.has(c) ? 'Équipements réseau' : (CATEGORY_LABEL[c] ?? 'Inconnu');
        by.set(label, [...(by.get(label) ?? []), m]);
      }
      const last = (s: string): number => (s === 'Équipements réseau' ? 0 : s === 'Inconnu' ? 2 : 1);
      groups = [...by].sort(([a], [b]) => last(a) - last(b) || a.localeCompare(b));
    }
    return h(
      'section.zone',
      { 'data-from': z.parent, 'data-wire': 'guess', 'aria-label': `${name}, branchement inconnu` },
      h('div.branch-head', {}, h('h3', {}, h('span.mono', {}, name), h('small', {}, 'branchement inconnu')), foldBtn(id, name, all, fold)),
      fold ? null : [groups.map(([label, list]) => [label ? h('h4', {}, `${label} (${list.length})`) : null, cards(list)]).flat(), branches.length ? h('div.branches', {}, branches.map(branch)) : null].flat(),
    );
  }

  /** From the parent's left edge down to each branch: solid if known, dashed if supposed. */
  function wire(): void {
    const o = body.getBoundingClientRect();
    wires.setAttribute('width', String(o.width));
    wires.setAttribute('height', String(o.height));
    wires.replaceChildren();
    if (!o.width) return;
    for (const c of body.querySelectorAll<HTMLElement>('[data-from]')) {
      const from = body.querySelector(`[data-id="${CSS.escape(c.dataset.from ?? '')}"]`);
      if (!from) continue;
      const a = from.getBoundingClientRect();
      const b = c.getBoundingClientRect();
      const x = a.left - o.left + 10;
      const top = a.bottom - o.top;
      const left = b.left - o.left;
      const y = b.top - o.top;
      const near = left - x < 28;
      const p = document.createElementNS(SVG, 'path');
      // Next column: along the row's upper edge, then down into the branch.
      p.setAttribute('d', near ? `M${x} ${top}V${y + 22}H${left}` : `M${x} ${top}V${y - 8}H${left + 18}V${y}`);
      p.setAttribute('class', c.dataset.wire ?? '');
      wires.append(p);
    }
  }

  const shown = (): HTMLElement[] => [...body.querySelectorAll<HTMLElement>('.node')];
  function setCurrent(id: string | null): void {
    current = id;
    for (const n of shown()) n.tabIndex = n.dataset.id === id ? 0 : -1;
  }

  function redraw(): void {
    keepFocus(body, () => {
      // Without a known gateway, no equipment is drawn above the others.
      const gw = map.roots.find((n) => n.device.role === 'gateway');
      const others = map.roots.filter((n) => n !== gw);
      const under = gw?.kids.length ? children(gw) : [];
      const zones = map.zones.map(zone);
      setChildren(
        body,
        gw ? h('div.top', {}, card(gw)) : null,
        h('div.under', {}, under, others.map((n) => (n.kids.length ? branch(n) : card(n))), zones),
      );
      if (!shown().some((n) => n.dataset.id === current)) setCurrent(shown()[0]?.dataset.id ?? null);
    });
    wire();
  }

  // One Tab stop for the devices: arrows move between them, in reading order.
  body.addEventListener('keydown', (e) => {
    const at = (e.target as HTMLElement).closest<HTMLElement>('.node');
    if (!at || e.ctrlKey || e.metaKey || e.altKey) return;
    const all = shown();
    const i = all.indexOf(at);
    const box = at.closest('.branch-head');
    const fold = box?.querySelector<HTMLElement>('.fold');
    const open = fold?.getAttribute('aria-expanded') === 'true';
    let to: HTMLElement | undefined;
    if (e.key === 'ArrowDown') to = all[i + 1];
    else if (e.key === 'ArrowUp') to = all[i - 1];
    else if (e.key === 'Home') to = all[0];
    else if (e.key === 'End') to = all[all.length - 1];
    else if (e.key === 'ArrowRight') {
      if (fold && !open) fold.click();
      else to = all[i + 1];
    } else if (e.key === 'ArrowLeft') {
      if (fold && open) fold.click();
      else to = body.querySelector<HTMLElement>(`[data-id="${CSS.escape(map.nodes.get(at.dataset.id ?? '')?.link?.parent ?? '')}"]`) ?? undefined;
    } else return;
    e.preventDefault();
    if (to) {
      setCurrent(to.dataset.id ?? null);
      to.focus();
    }
  });
  new ResizeObserver(() => wire()).observe(body);
  void document.fonts?.ready.then(() => wire());

  return {
    el,
    render(snap) {
      map = buildMap(snap, state.filters.docker);
      redraw();
      return map;
    },
    reveal(id) {
      const n = map.nodes.get(id);
      if (!n) return;
      if (n.link?.medium === 'docker') folded.set(`docker:${n.link.parent}`, false);
      let up: MapNode | undefined = n;
      while (up) {
        const z = map.zones.find((x) => x.members.includes(up as MapNode));
        if (z) folded.set(`zone:${z.id}`, false);
        up = up.link ? map.nodes.get(up.link.parent) : undefined;
        if (up) folded.set(up.device.id, false);
      }
      current = id;
      redraw();
      body.querySelector(`[data-id="${CSS.escape(id)}"]`)?.scrollIntoView({ block: 'center' });
    },
    foldAll(fold) {
      for (const n of map.nodes.values()) if (n.kids.length) folded.set(n.device.id, fold);
      for (const n of map.nodes.values()) if (n.kids.some((k) => k.link?.medium === 'docker')) folded.set(`docker:${n.device.id}`, fold);
      for (const z of map.zones) folded.set(`zone:${z.id}`, fold);
      redraw();
    },
  };
}
