import cytoscape from 'cytoscape';
import fcose from 'cytoscape-fcose';
import type { Filters, MapMode } from '../state';
import type { Device, Health, Severity, StateSnapshot } from '../types';
import { deviceName, isOnline, isUnhealthy, netLabel, primaryIp } from '../util/format';
import { composeGroups, groupOfDevice, isGroupId, type ComposeGroup } from '../util/groups';
import { highlight, pulse, stopEffects } from './effects';
import { isNew } from '../views/device-extras';
import { deviceVisual, netVisual } from './icons';

const SEV_RANK: Record<Severity, number> = { info: 0, warning: 1, critical: 2 };
const worse = (a: Severity | null, b: Severity | null): Severity | null => (!a ? b : !b ? a : SEV_RANK[a] >= SEV_RANK[b] ? a : b);

/** Worst live alert among devices (backend health), for folded Compose projects. */
function worstHealth(devs: Device[]): Health {
  return devs.reduce<Health>((h, d) => ({ alert: worse(h.alert, d.health?.alert ?? null), security: worse(h.security, d.health?.security ?? null), unread: h.unread + (d.health?.unread ?? 0) }), { alert: null, security: null, unread: 0 });
}

/** Map classes from the backend alert engine: ring colour = worst severity, double ring = security. */
function healthClasses(h: Health | undefined): string[] {
  if (!h?.alert || h.alert === 'info') return [];
  return [`alert-${h.alert}`, h.security && h.security !== 'info' ? 'sec' : ''];
}
import { clearPositions, fcoseOptions, FIT_PADDING, loadPositions, savePositions } from './layout';
import { buildStyle, readPalette } from './style';

cytoscape.use(fcose);

export interface HoverInfo {
  x: number;
  y: number;
  title: string;
  sub: string;
}

export interface GraphOptions {
  /** A device id, or a compose group id ("group:<project>"). */
  onSelect: (deviceId: string | null) => void;
  /** Double click on a compose group: show or hide its containers. */
  onToggleGroup: (groupId: string) => void;
  onViewport: (pan: cytoscape.Position, zoom: number) => void;
  onHover: (info: HoverInfo | null) => void;
  /** Space covered by overlays (details card, bottom sheet), in px, so centering avoids it. */
  insets: () => { right: number; bottom: number };
}

export interface GraphApi {
  update(snap: StateSnapshot, fresh: Set<string>, expanded: Set<string>, mode: MapMode): void;
  select(deviceId: string | null, center: boolean): void;
  filter(f: Filters): void;
  fit(): void;
  zoomBy(k: number): void;
  relayout(): void;
  retheme(): void;
  resize(): void;
  destroy(): void;
}

interface Built {
  elements: cytoscape.ElementDefinition[];
  colorKeys: Set<string>;
  /** "colorKey|icon" pairs present in the graph. */
  combos: Set<string>;
  groups: Map<string, ComposeGroup>;
}

const devNode = (id: string): string => `d:${id}`;
const netNode = (id: string): string => `n:${id}`;
const grpNode = (id: string): string => `g:${id}`;

/** Translates a state snapshot into Cytoscape elements (hubs, devices, interface edges). */
interface L2 {
  role?: string;
  uplink_mac?: string;
  uplink_port?: string;
  ssid?: string;
  wireless?: boolean;
  signal?: number;
}

const l2Of = (d: Device): L2 | null => (d.meta?.l2 && typeof d.meta.l2 === 'object' ? (d.meta.l2 as L2) : null);

/** Text on an uplink edge: switch port, or SSID and signal for Wi-Fi. */
function uplinkLabel(l: L2): string {
  if (l.wireless) return [l.ssid, typeof l.signal === 'number' ? `${l.signal} %` : ''].filter(Boolean).join(' · ');
  return l.uplink_port ? `port ${l.uplink_port}` : '';
}

const INTERNET = 'n:internet';

function build(snap: StateSnapshot, expandedIn: Set<string>, mode: MapMode): Built {
  const topo = mode === 'topology';
  // The tree layout cannot place compound boxes: projects stay collapsed in topology mode.
  const expanded = topo ? new Set<string>() : expandedIn;
  const elements: cytoscape.ElementDefinition[] = [];
  const colorKeys = new Set<string>();
  const combos = new Set<string>();
  const hubColor = new Map<string, string>();

  // Networks with an active member now. The others are where this machine used to be plugged
  // in (or empty Docker networks): hidden with offline devices unless asked for.
  const liveNets = new Set<string>();
  for (const d of snap.devices) for (const i of d.interfaces) if (i.status === 'online' && i.network_id) liveNets.add(i.network_id);

  for (const n of snap.networks) {
    // Host / none drivers have no address space: their members link to the Docker host instead.
    if (n.kind === 'docker' && !n.cidr) continue;
    const v = netVisual(n);
    colorKeys.add(v.color);
    combos.add(`${v.color}|${v.icon}`);
    hubColor.set(n.id, v.color);
    const title = n.kind === 'subnet' ? (n.cidr ?? n.id) : netLabel(n, n.id);
    const sub = n.kind === 'subnet' ? (n.name ?? '') : (n.cidr ?? '');
    elements.push({
      group: 'nodes',
      data: { id: netNode(n.id), label: sub ? `${title}\n${sub}` : title, ck: v.color, ic: v.icon, net: n.id, live: liveNets.has(n.id), search: `${title} ${sub}`.toLowerCase() },
      classes: `hub ${n.kind}`,
    });
  }

  const self = snap.devices.find((d) => d.role === 'self');
  const gateway = snap.devices.find((d) => d.role === 'gateway');
  // Topology: MAC → device node, to hang each device from what the controller says it is plugged into.
  const macNode = new Map<string, string>();
  if (topo) {
    for (const d of snap.devices) for (const i of d.interfaces) if (i.mac && d.kind === 'host') macNode.set(i.mac.toLowerCase(), devNode(d.id));
    const ck = '--color-node-gateway';
    colorKeys.add(ck);
    combos.add(`${ck}|internet`);
    elements.push({ group: 'nodes', data: { id: INTERNET, label: 'Internet', ck, ic: 'internet', search: 'internet' }, classes: 'hub internet' });
  }
  const byId = new Map(snap.devices.map((x) => [x.id, x]));
  /** Device running the Docker daemon of a container (remote daemons only). */
  const hostOf = (d: Device): Device | undefined => {
    if (d.kind !== 'container') return undefined;
    const a = (d.meta.docker_host as { anchor?: string } | undefined)?.anchor;
    return a ? byId.get(a) : undefined;
  };
  const seenPairs = new Map<string, cytoscape.ElementDefinition>();

  const addEdge = (source: string, target: string, sKey: string, tKey: string, ip: string, off: boolean, cls = ''): void => {
    const pair = `${source}|${target}`;
    const existing = seenPairs.get(pair);
    if (existing) {
      if (ip) existing.data.ip = existing.data.ip ? `${String(existing.data.ip)}, ${ip}` : ip;
      // Several members on one link: it stays solid while any of them is up.
      if (!off && existing.classes) existing.classes = String(existing.classes).replace(/\boff\b/, '').trim();
      return;
    }
    void sKey;
    const def: cytoscape.ElementDefinition = {
      group: 'edges',
      data: { id: `e:${pair}`, source, target, ip, tk: tKey },
      classes: [off ? 'off' : '', cls].join(' ').trim(),
    };
    seenPairs.set(pair, def);
    elements.push(def);
  };

  // Compose projects: one node per project, or a box around its containers when expanded.
  const groups = composeGroups(snap.devices);
  const collapsedOf = new Map<string, string>(); // device id → collapsed group node
  for (const g of groups.values()) {
    const open = expanded.has(g.id);
    const v = deviceVisual(g.members[0]);
    colorKeys.add(v.color);
    combos.add(`${v.color}|${v.icon}`);
    const online = g.running > 0;
    const nets = [...new Set(g.members.flatMap((m) => m.interfaces.map((i) => i.network_id)))];
    const search = [g.project, ...g.members.map((m) => `${deviceName(m)} ${m.image ?? ''} ${m.interfaces.map((i) => i.ip ?? '').join(' ')}`)].join(' ').toLowerCase();
    const count = `${g.running}/${g.members.length}`;
    elements.push({
      group: 'nodes',
      data: { id: grpNode(g.id), grp: g.id, label: open ? `${g.project} · ${count}` : `${g.project}\n${count} conteneurs`, ck: v.color, ic: v.icon, kind: 'container', online, search, nets: nets.join(' ') },
      // A folded project shows the worst alert of its containers.
      classes: ['container', 'group', open ? 'expanded' : 'collapsed', online ? '' : 'off', g.unhealthy ? 'unhealthy' : '', ...(open ? [] : healthClasses(worstHealth(g.members)))].filter(Boolean).join(' '),
    });
    if (!open) for (const m of g.members) collapsedOf.set(m.id, grpNode(g.id));
  }

  for (const d of snap.devices) {
    const v = deviceVisual(d);
    const folded = collapsedOf.get(d.id);
    if (folded) {
      // Collapsed member: its links are drawn from the group node.
      let linked = false;
      for (const i of d.interfaces) {
        const hub = hubColor.get(i.network_id);
        if (hub) {
          addEdge(netNode(i.network_id), folded, hub, v.color, i.ip ?? '', i.status !== 'online' || !isOnline(d));
          linked = true;
        }
      }
      const ownerF = hostOf(d) ?? self;
      if (!linked && ownerF) addEdge(devNode(ownerF.id), folded, deviceVisual(ownerF).color, v.color, '', !isOnline(d));
      continue;
    }
    const parent = d.kind === 'container' ? groupOfDevice(groups, d.id)?.id : undefined;
    colorKeys.add(v.color);
    combos.add(`${v.color}|${v.icon}`);
    const classes = [d.kind, d.role === 'self' ? 'self' : '', d.role === 'gateway' ? 'gateway' : '', isOnline(d) ? '' : 'off', isUnhealthy(d) ? 'unhealthy' : '', isNew(d) && isOnline(d) ? 'new' : '', ...healthClasses(d.health)];
    const ips = d.interfaces.map((i) => i.ip ?? '').join(' ');
    elements.push({
      group: 'nodes',
      data: {
        id: devNode(d.id),
        dev: d.id,
        label: deviceName(d),
        ck: v.color,
        ic: v.icon,
        kind: d.kind,
        online: isOnline(d),
        search: `${deviceName(d)} ${d.hostname ?? ''} ${ips} ${d.interfaces.map((i) => i.mac ?? '').join(' ')} ${d.vendor ?? ''} ${d.image ?? ''} ${d.os ?? ''}`.toLowerCase(),
        nets: d.interfaces.map((i) => i.network_id).join(' '),
        ...(parent ? { parent: grpNode(parent) } : {}),
      },
      classes: classes.filter(Boolean).join(' '),
    });
    let linked = false;
    const l2 = topo ? l2Of(d) : null;
    const up = l2?.uplink_mac ? macNode.get(l2.uplink_mac.toLowerCase()) : undefined;
    if (topo && up && up !== devNode(d.id)) {
      addEdge(up, devNode(d.id), '', v.color, uplinkLabel(l2 ?? {}), !isOnline(d), l2?.wireless ? 'uplink wifi' : 'uplink');
      linked = true;
    }
    if (topo && d.role === 'gateway') {
      addEdge(INTERNET, devNode(d.id), '', v.color, 'WAN', false, 'uplink wan');
      linked = true;
    }
    for (const i of d.interfaces) {
      const hub = hubColor.get(i.network_id);
      const off = i.status !== 'online' || !isOnline(d);
      // In the tree a subnet hangs from the gateway, and a device known to the controller from its uplink.
      if (topo && hub && i.network_id.startsWith('subnet:')) {
        if (d.role === 'gateway') addEdge(devNode(d.id), netNode(i.network_id), v.color, hub, i.ip ?? '', false, 'uplink');
        if (d.role === 'gateway' || up) continue;
      }
      if (hub) {
        addEdge(netNode(i.network_id), devNode(d.id), hub, v.color, i.ip ?? '', off);
        linked = true;
      }
    }
    const owner = hostOf(d) ?? self;
    if (!linked && owner && d.id !== owner.id) {
      addEdge(devNode(owner.id), devNode(d.id), deviceVisual(owner).color, v.color, d.interfaces.find((i) => i.ip)?.ip ?? '', !isOnline(d));
    }
  }

  // No gateway known: subnets hang directly from Internet.
  if (topo && !gateway) {
    for (const n of snap.networks) if (n.kind === 'subnet' && hubColor.has(n.id)) addEdge(INTERNET, netNode(n.id), '', '', '', false, 'uplink');
  }

  // Docker host → its Docker networks (dashed trunks). Networks of a remote daemon hang from
  // the device running it; older rows without that information belong to this machine.
  for (const n of snap.networks) {
    const hub = hubColor.get(n.id);
    if (n.kind !== 'docker' || !hub) continue;
    const owner = dockerOwner(snap, n.meta) ?? (n.meta.docker_host === undefined ? self : undefined);
    if (owner) addEdge(devNode(owner.id), netNode(n.id), deviceVisual(owner).color, hub, n.gateway ?? '', false, 'trunk');
  }
  return { elements, colorKeys, combos, groups };
}

export function createGraph(container: HTMLElement, opts: GraphOptions): GraphApi {
  const cy = cytoscape({
    container,
    minZoom: 0.15,
    maxZoom: 3,
    wheelSensitivity: 0.25,
    boxSelectionEnabled: false,
    selectionType: 'single',
    pixelRatio: 'auto',
    motionBlur: false,
    textureOnViewport: false,
    hideEdgesOnViewport: false,
  });

  const keys = { colors: new Set<string>(), combos: new Set<string>() };
  let first = true;
  let layout: cytoscape.Layouts | null = null;
  let hovered: cytoscape.NodeSingular | null = null;
  const touch = window.matchMedia('(hover: none)').matches;

  const restyle = (): void => {
    cy.style(buildStyle(readPalette(keys.colors), keys.combos, []));
  };

  const focusNode = (): cytoscape.NodeSingular | null => {
    if (hovered && !hovered.removed()) return hovered;
    const sel = cy.nodes(':selected');
    return sel.nonempty() ? sel.first() : null;
  };

  /** Elements the filters keep. `:visible` can still be out of date right after a filter change. */
  const shown = (): cytoscape.CollectionReturnValue => {
    const nodes = cy.nodes(':not(.hidden)');
    return nodes.union(nodes.edgesWith(nodes));
  };

  let mode: MapMode = 'organic';
  /** Omada-style tree: Internet on top, then gateway, switches, access points, clients. */
  const runTree = (): void => {
    layout?.stop();
    const roots = cy.getElementById(INTERNET);
    layout = shown().layout({
      name: 'breadthfirst',
      directed: true,
      roots: roots.nonempty() ? roots : undefined,
      spacingFactor: 1.05,
      avoidOverlap: true,
      nodeDimensionsIncludeLabels: true,
      animate: !window.matchMedia('(prefers-reduced-motion: reduce)').matches,
      animationDuration: 450,
      fit: true,
      padding: FIT_PADDING,
    } as cytoscape.LayoutOptions);
    layout.run();
  };

  const runLayout = (randomize: boolean, fitAfter = false): void => {
    if (mode === 'topology') return runTree();
    layout?.stop();
    const visible = shown();
    layout = visible.layout(fcoseOptions(cy, randomize));
    layout.one('layoutstop', () => {
      savePositions(cy);
      if (fitAfter && !randomize) cy.animate({ fit: { eles: shown(), padding: FIT_PADDING } }, { duration: 300 });
    });
    layout.run();
  };

  /** Puts a new node next to an already-placed neighbour so incremental layouts stay calm. */
  const seed = (n: cytoscape.NodeSingular): void => {
    const parent = n.parent().first() as unknown as cytoscape.NodeSingular;
    if (parent.nonempty()) {
      const sib = parent.children().filter((m) => m.data('placed') === true).first() as unknown as cytoscape.NodeSingular;
      const b = sib.nonempty() ? sib.position() : parent.position();
      n.position({ x: b.x + (Math.random() - 0.5) * 80, y: b.y + (Math.random() - 0.5) * 80 });
      return;
    }
    const anchor = n.neighborhood('node').filter((m) => m.data('placed') === true).first() as unknown as cytoscape.NodeSingular;
    const base = anchor.nonempty() ? anchor.position() : { x: 0, y: 0 };
    const a = Math.random() * Math.PI * 2;
    n.position({ x: base.x + Math.cos(a) * 90, y: base.y + Math.sin(a) * 90 });
  };

  cy.on('viewport', () => opts.onViewport(cy.pan(), cy.zoom()));
  cy.on('dragfree', 'node', () => mode === 'organic' && savePositions(cy));
  cy.on('tap', 'node', (e) => {
    const n = e.target as cytoscape.NodeSingular;
    const dev = (n.data('dev') ?? n.data('grp')) as string | undefined;
    opts.onSelect(dev ?? null);
    if (!dev) {
      cy.nodes().unselect();
      n.select();
    }
    hovered = null;
    highlight(cy, n);
  });
  cy.on('dbltap', 'node.group', (e) => {
    opts.onToggleGroup(String((e.target as cytoscape.NodeSingular).data('grp')));
  });
  cy.on('tap', (e) => {
    if (e.target === cy) {
      cy.nodes().unselect();
      opts.onSelect(null);
      highlight(cy, null);
    }
  });
  if (!touch) {
    cy.on('mouseover', 'node', (e) => {
      hovered = e.target as cytoscape.NodeSingular;
      highlight(cy, hovered);
      const p = hovered.renderedPosition();
      const h = hovered.renderedHeight();
      const grp = hovered.data('grp') !== undefined;
      const ip = grp ? (hovered.hasClass('expanded') ? 'Double-clic pour regrouper' : 'Double-clic pour détailler') : ((hovered.data('dev') ? primaryIpOf(hovered) : '') ?? '');
      opts.onHover({ x: p.x, y: p.y - h / 2, title: String(hovered.data('label')).split('\n')[0], sub: ip });
      container.style.cursor = 'pointer';
    });
    cy.on('mouseout', 'node', () => {
      hovered = null;
      highlight(cy, focusNode());
      opts.onHover(null);
      container.style.cursor = '';
    });
    cy.on('pan zoom drag', () => opts.onHover(null));
  }

  let snapshot: StateSnapshot | null = null;
  const primaryIpOf = (n: cytoscape.NodeSingular): string | null => {
    const d = snapshot?.devices.find((x) => x.id === n.data('dev'));
    return d ? primaryIp(d) : null;
  };

  let lastFilters: Filters | null = null;
  let groups = new Map<string, ComposeGroup>();
  /** Node showing a device or group: a collapsed group stands for its members. */
  const nodeFor = (id: string): cytoscape.NodeSingular => {
    if (isGroupId(id)) return cy.getElementById(grpNode(id)) as unknown as cytoscape.NodeSingular;
    const n = cy.getElementById(devNode(id));
    if (n.nonempty()) return n as unknown as cytoscape.NodeSingular;
    const g = groupOfDevice(groups, id);
    return cy.getElementById(g ? grpNode(g.id) : devNode(id)) as unknown as cytoscape.NodeSingular;
  };

  const api: GraphApi = {
    update(snap, fresh, expanded, nextMode) {
      snapshot = snap;
      const switched = nextMode !== mode;
      mode = nextMode;
      const b = build(snap, expanded, mode);
      groups = b.groups;
      let newKeys = false;
      for (const k of b.colorKeys) if (!keys.colors.has(k)) (keys.colors.add(k), (newKeys = true));
      for (const k of b.combos) if (!keys.combos.has(k)) (keys.combos.add(k), (newKeys = true));
      if (newKeys || first) restyle();

      const wanted = new Map(b.elements.map((e) => [String(e.data.id), e]));
      const added: cytoscape.NodeSingular[] = [];
      const saved = first ? loadPositions() : {};
      cy.batch(() => {
        cy.elements().forEach((el) => {
          if (!wanted.has(el.id())) el.remove();
        });
        // Nodes first so edges always find their endpoints.
        const ordered = [...wanted.values()].sort((a, b2) => (a.group === b2.group ? 0 : a.group === 'nodes' ? -1 : 1));
        for (const def of ordered) {
          const id = String(def.data.id);
          const el = cy.getElementById(id);
          // A node changing parent (group expanded or collapsed) is re-created.
          if (el.nonempty() && def.group === 'nodes' && (el.data('parent') ?? null) !== (def.data.parent ?? null)) el.remove();
          if (el.nonempty() && !el.removed()) {
            el.data(def.data);
            el.classes(def.classes ?? '');
            if (el.selected()) el.select();
            continue;
          }
          const added1 = cy.add(def);
          if (def.group === 'nodes') {
            const n = added1.first() as unknown as cytoscape.NodeSingular;
            const p = saved[id];
            if (p) {
              n.position(p);
              n.data('placed', true);
            } else added.push(n);
          }
        }
      });
      if (lastFilters) api.filter(lastFilters);
      for (const n of added) seed(n);
      for (const n of added) n.data('placed', true);

      if (first) {
        if (added.length === 0) {
          cy.fit(shown(), FIT_PADDING);
          first = false;
        } else {
          runLayout(added.length === cy.nodes().length, true);
          first = false;
        }
      } else if (added.length > 0 || switched) {
        if (switched && mode === 'organic') {
          // Back from the tree: restore the saved organic positions.
          const pos = loadPositions();
          cy.nodes().forEach((n) => {
            const p = pos[n.id()];
            if (p) n.position(p);
          });
          if (added.length === 0) {
            cy.animate({ fit: { eles: shown(), padding: FIT_PADDING } }, { duration: 300 });
          } else runLayout(false);
        } else runLayout(false, true);
      }
      for (const id of fresh) {
        const n = nodeFor(id);
        if (n.nonempty()) pulse(n);
      }
      highlight(cy, focusNode());
    },

    select(deviceId, center) {
      cy.nodes().unselect();
      if (!deviceId) {
        highlight(cy, null);
        return;
      }
      const n = nodeFor(deviceId);
      if (n.empty()) return;
      n.select();
      highlight(cy, n);
      if (center) {
        // Wait for the details panel to take its width, then center in the remaining canvas.
        requestAnimationFrame(() =>
          requestAnimationFrame(() => {
            cy.resize();
            const z = Math.min(1.4, Math.max(cy.zoom(), 1));
            const ins = opts.insets();
            const p = n.position();
            const w = cy.width() - ins.right;
            const hgt = cy.height() - ins.bottom;
            cy.animate({ zoom: z, pan: { x: w / 2 - p.x * z, y: hgt / 2 - p.y * z } }, { duration: 350, easing: 'ease-out-cubic' });
          }),
        );
      }
    },

    filter(f) {
      const layer = !!lastFilters && lastFilters.docker !== f.docker;
      lastFilters = f;
      const q = f.query.trim().toLowerCase();
      cy.batch(() => {
        cy.nodes().forEach((n) => {
          const dev = (n.data('dev') ?? n.data('grp')) as string | undefined;
          let hidden = false;
          if (dev) {
            if (!f.docker && n.data('kind') === 'container') hidden = true;
            if (!f.offline && !n.data('online')) hidden = true;
            if (f.network && !String(n.data('nets')).split(' ').includes(f.network)) hidden = true;
          } else if (!f.docker && n.hasClass('docker')) {
            hidden = true;
          } else if (f.network && n.data('net') !== f.network) {
            hidden = true;
          } else if (!f.offline && n.data('live') === false) {
            hidden = true;
          }
          n.toggleClass('hidden', hidden);
          n.toggleClass('dim', !!q && !String(n.data('search')).includes(q));
        });
      });
      // The layer was not part of the last layout: place it, or close the gap it leaves.
      if (layer && !first) runLayout(false, true);
    },

    fit() {
      cy.animate({ fit: { eles: shown(), padding: FIT_PADDING } }, { duration: 300 });
    },

    zoomBy(k) {
      const z = Math.min(cy.maxZoom(), Math.max(cy.minZoom(), cy.zoom() * k));
      cy.animate({ zoom: { level: z, renderedPosition: { x: cy.width() / 2, y: cy.height() / 2 } } }, { duration: 180 });
    },

    relayout() {
      if (mode === 'organic') clearPositions();
      runLayout(true);
    },

    retheme() {
      restyle();
    },

    resize() {
      cy.resize();
    },

    destroy() {
      stopEffects();
      layout?.stop();
      cy.destroy();
    },
  };
  return api;
}

export type { Device };

/** Device running the daemon of a Docker network, from its `anchor` meta. */
function dockerOwner(snap: StateSnapshot, meta: Record<string, unknown>): Device | undefined {
  const a = meta.anchor;
  return typeof a === 'string' ? snap.devices.find((d) => d.id === a) : undefined;
}
