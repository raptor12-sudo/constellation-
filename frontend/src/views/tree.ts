import { Boxes, ChevronDown, ChevronRight } from 'lucide';
import { deviceVisual, ICONS } from '../graph/icons';
import { state, toggleGroup } from '../state';
import type { Device, StateSnapshot } from '../types';
import { h, icon, setChildren } from '../util/dom';
import { deviceName, ipKey, isOnline, plural, primaryIp, statusLabel, typeLabel } from '../util/format';
import { composeGroups } from '../util/groups';

interface Node {
  id: string;
  parent: string | null;
  icon: SVGElement;
  color: string;
  name: string;
  sub: string;
  status: string;
  /** Matches the filters by itself (a parent of a shown node is shown anyway). */
  own: boolean;
  sort: string;
}

interface Uplink {
  uplink_mac?: string;
  uplink_port?: string;
  wireless?: boolean;
  signal?: number;
}

const uplink = (d: Device): Uplink => (d.meta?.l2 && typeof d.meta.l2 === 'object' ? (d.meta.l2 as Uplink) : {});

/** Gateway → switches and access points → devices → Compose projects → containers. */
function buildNodes(snap: StateSnapshot): Map<string, Node> {
  const f = state.filters;
  const out = new Map<string, Node>();
  const hosts = snap.devices.filter((d) => d.kind === 'host');
  const containers = f.docker ? snap.devices.filter((d) => d.kind === 'container') : [];
  const gateway = hosts.find((d) => d.role === 'gateway');
  const self = hosts.find((d) => d.role === 'self');
  const byMac = new Map<string, string>();
  for (const d of hosts) for (const i of d.interfaces) if (i.mac) byMac.set(i.mac.toLowerCase(), d.id);
  const own = (d: Device): boolean => (f.offline || isOnline(d)) && (!f.network || d.interfaces.some((i) => i.network_id === f.network));

  const parent = new Map<string, string | null>();
  for (const d of hosts) {
    const up = d === gateway ? undefined : byMac.get(uplink(d).uplink_mac?.toLowerCase() ?? '');
    parent.set(d.id, up && up !== d.id ? up : d === gateway ? null : (gateway?.id ?? null));
  }
  // Two devices that claim to hang from each other: the loop is cut at the gateway.
  for (const d of hosts) {
    const seen = new Set<string>();
    for (let id: string | null = d.id; id; id = parent.get(id) ?? null) {
      if (seen.has(id)) {
        parent.set(id, gateway && id !== gateway.id ? gateway.id : null);
        break;
      }
      seen.add(id);
    }
  }
  const owner = (d: Device): string | null => {
    const a = (d.meta.docker_host as { anchor?: string } | undefined)?.anchor;
    return a && parent.has(a) ? a : (self?.id ?? null);
  };
  const running = new Map<string, number>();
  for (const c of snap.devices) {
    const o = c.kind === 'container' ? owner(c) : null;
    if (o) running.set(o, (running.get(o) ?? 0) + 1);
  }
  const links = new Map<string, number>();
  for (const d of hosts) {
    const p = uplink(d).uplink_mac ? parent.get(d.id) : null;
    if (p && own(d)) links.set(p, (links.get(p) ?? 0) + 1);
  }

  for (const d of hosts) {
    const v = deviceVisual(d);
    const l = uplink(d);
    const n = links.get(d.id) ?? 0;
    const box = f.docker ? (running.get(d.id) ?? 0) : 0;
    const kind = d.role === 'self' ? 'Cette machine' : d.role === 'gateway' || d.category === 'switch' || d.category === 'ap' ? typeLabel(d) : '';
    out.set(d.id, {
      id: d.id,
      parent: parent.get(d.id) ?? null,
      icon: icon(ICONS[v.icon]),
      color: v.color,
      name: deviceName(d),
      sub: [kind, primaryIp(d), !l.wireless && l.uplink_port ? `port ${l.uplink_port}` : ''].filter(Boolean).join(', '),
      status: !isOnline(d)
        ? statusLabel(d).toLowerCase()
        : box
          ? plural(box, 'conteneur', 'conteneurs')
          : d.category === 'ap' && n
            ? plural(n, 'client', 'clients')
            : d.category === 'switch' && n
              ? plural(n, 'lien', 'liens')
              : l.wireless && typeof l.signal === 'number'
                ? `signal ${l.signal} %`
                : statusLabel(d).toLowerCase(),
      own: own(d),
      sort: `${kind && d.role !== 'self' ? 0 : 1}${ipKey(primaryIp(d))}`,
    });
  }
  const groupOf = new Map<string, string>();
  for (const g of composeGroups(containers).values()) {
    for (const m of g.members) groupOf.set(m.id, g.id);
    out.set(g.id, { id: g.id, parent: owner(g.members[0]), icon: icon(Boxes), color: '--color-node-docker', name: g.project, sub: 'Projet Compose', status: `${g.running} sur ${g.members.length}`, own: false, sort: `2${g.project}` });
  }
  for (const d of containers) {
    const v = deviceVisual(d);
    const ports = d.ports.map((p) => p.port);
    out.set(d.id, {
      id: d.id,
      parent: groupOf.get(d.id) ?? owner(d),
      icon: icon(ICONS[v.icon]),
      color: v.color,
      name: deviceName(d),
      sub: ports.length ? `Port${ports.length > 1 ? 's' : ''} ${ports.slice(0, 4).join(', ')}${ports.length > 4 ? '…' : ''}` : 'Conteneur',
      status: statusLabel(d).toLowerCase(),
      own: own(d),
      sort: `3${deviceName(d)}`,
    });
  }
  return out;
}

export interface TreeApi {
  el: HTMLElement;
  render(): void;
  /** Unfolds the parents of a device and brings it into view. */
  reveal(id: string): void;
}

/** The map as a list that reads without zoom; the default on phones. */
export function createTree(onOpen: (id: string) => void): TreeApi {
  const folded = new Set<string>();
  const list = h('ul', { role: 'tree', 'aria-label': 'Réseau' });
  const el = h('div.map-tree', {}, list);
  /** Rows in display order. */
  let rows: { node: Node; level: number; open: boolean | null }[] = [];
  let nodes = new Map<string, Node>();
  let current: string | null = null;

  const isOpen = (id: string): boolean => (id.startsWith('group:') ? state.expanded.has(id) : !folded.has(id));
  const setOpen = (id: string, open: boolean): void => {
    if (id.startsWith('group:')) toggleGroup(id, open);
    else if (open) folded.delete(id);
    else folded.add(id);
    render();
  };
  const open = (n: Node, hasChildren: boolean): void => {
    if (n.id.startsWith('group:') && hasChildren) setOpen(n.id, !isOpen(n.id));
    else onOpen(n.id);
  };

  function render(): void {
    const snap = state.snapshot;
    if (!snap) return;
    nodes = buildNodes(snap);
    const shown = new Set<string>();
    for (const n of nodes.values()) {
      if (!n.own) continue;
      for (let id: string | null = n.id; id && !shown.has(id); id = nodes.get(id)?.parent ?? null) shown.add(id);
    }
    const children = new Map<string | null, Node[]>();
    for (const id of shown) {
      const n = nodes.get(id);
      if (n) children.set(n.parent, [...(children.get(n.parent) ?? []), n]);
    }
    rows = [];
    const walk = (parent: string | null, level: number): void => {
      for (const n of (children.get(parent) ?? []).sort((a, b) => a.sort.localeCompare(b.sort))) {
        const kids = children.has(n.id);
        rows.push({ node: n, level, open: kids ? isOpen(n.id) : null });
        if (kids && isOpen(n.id)) walk(n.id, level + 1);
      }
    };
    walk(null, 1);
    if (!rows.some((r) => r.node.id === current)) current = rows[0]?.node.id ?? null;
    const focused = list.contains(document.activeElement);
    setChildren(
      list,
      rows.map(({ node: n, level, open: o }) =>
        h(
          'li.tree-row',
          {
            role: 'treeitem',
            'aria-level': level,
            'aria-expanded': o === null ? null : String(o),
            'aria-selected': String(state.selected === n.id),
            'aria-label': [n.name, n.sub, n.status].filter(Boolean).join(', '),
            'data-id': n.id,
            tabindex: n.id === current ? 0 : -1,
            style: `--lv:${level - 1};--c:var(${n.color})`,
            onclick: (e: Event) => {
              current = n.id;
              if (o !== null && (e.target as Element).closest('.fold')) setOpen(n.id, !o);
              else open(n, o !== null);
            },
          },
          h('span.fold', {}, o === null ? null : icon(o ? ChevronDown : ChevronRight)),
          h('span.ic', {}, n.icon),
          h('span.name', {}, h('b', {}, n.name), h('small', {}, n.sub)),
          h('span.st', {}, n.status),
        ),
      ),
      rows.length ? null : h('li.none', { role: 'none' }, 'Aucun appareil avec ces filtres.'),
    );
    if (focused) focusRow(current, true);
  }

  const rowEl = (id: string | null): HTMLElement | undefined => [...list.querySelectorAll<HTMLElement>('.tree-row')].find((r) => r.dataset.id === id);
  function focusRow(id: string | null, keepScroll = false): void {
    rowEl(current)?.setAttribute('tabindex', '-1');
    current = id;
    const r = rowEl(id);
    r?.setAttribute('tabindex', '0');
    r?.focus({ preventScroll: keepScroll });
  }

  list.addEventListener('keydown', (e) => {
    const at = rows.findIndex((r) => r.node.id === current);
    const row = rows[at];
    if (!row || e.ctrlKey || e.metaKey || e.altKey) return;
    const go = (i: number): void => focusRow(rows[Math.max(0, Math.min(rows.length - 1, i))].node.id);
    if (e.key === 'ArrowDown') go(at + 1);
    else if (e.key === 'ArrowUp') go(at - 1);
    else if (e.key === 'Home') go(0);
    else if (e.key === 'End') go(rows.length - 1);
    else if (e.key === 'ArrowRight') {
      if (row.open === false) setOpen(row.node.id, true);
      else if (row.open) go(at + 1);
    } else if (e.key === 'ArrowLeft') {
      if (row.open) setOpen(row.node.id, false);
      else if (row.node.parent) focusRow(row.node.parent);
    } else if (e.key === 'Enter' || e.key === ' ') open(row.node, row.open !== null);
    else return;
    e.preventDefault();
  });

  return {
    el,
    render,
    reveal(id) {
      render();
      for (let p = nodes.get(id)?.parent ?? null; p; p = nodes.get(p)?.parent ?? null) {
        folded.delete(p);
        if (p.startsWith('group:')) toggleGroup(p, true);
      }
      current = id;
      render();
      rowEl(id)?.scrollIntoView({ block: 'center' });
    },
  };
}
