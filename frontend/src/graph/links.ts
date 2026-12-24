// What hangs from what, whatever the source. Each source turns its own data into `Link`s; the map
// only knows links, so another controller or protocol is one more function in `SOURCES`.
import type { Device, StateSnapshot } from '../types';
import { deviceName, isOnline, isUnhealthy, statusLabel } from '../util/format';

export interface Link {
  child: string;
  parent: string;
  medium: 'cable' | 'wifi' | 'docker' | 'unknown';
  port?: string;
  ssid?: string;
  /** Wi-Fi signal, 0 to 100. */
  signal?: number;
  /** Reported by equipment or by Docker. Otherwise a guess: drawn dashed, never used to deduce. */
  certain: boolean;
  /** Last known connection of a device the controller no longer lists. */
  old?: boolean;
}

/** Average throughput between the last two scans, in bit/s. */
export interface Rate {
  down: number;
  up: number;
}

export interface PortInfo extends Partial<Rate> {
  port: number;
  link?: boolean;
  /** Mbit/s. */
  speed?: number;
  /** Watts delivered. */
  poe?: number;
  blocked?: boolean;
  wan?: boolean;
  internet?: boolean;
  ip?: string;
}

export interface Radio {
  band: string;
  channel?: string;
  width?: string;
  power?: number;
  busy?: number;
  interference?: number;
}

/** What the Omada controller says of a device (`meta.l2`). A missing field was not reported. */
export interface L2 extends Partial<Rate> {
  role?: string;
  model?: string;
  uplink_mac?: string;
  uplink_name?: string;
  uplink_port?: string;
  ssid?: string;
  wireless?: boolean;
  signal?: number;
  rssi?: number;
  vlan?: number;
  clients?: number;
  site?: string;
  stale?: boolean;
  firmware?: string;
  upgrade?: boolean;
  uptime?: number;
  cpu?: number;
  mem?: number;
  band?: string;
  down_bytes?: number;
  up_bytes?: number;
  ports?: PortInfo[];
  radios?: Radio[];
  /** When traffic, ports and radios were read. */
  read_at?: number;
}

export const l2Of = (d: Device): L2 => (d.meta?.l2 ?? {}) as L2;

export type NodeState = 'ok' | 'new' | 'down' | 'cut' | 'absent';

export interface MapNode {
  device: Device;
  link: Link | null;
  kids: MapNode[];
  state: NodeState;
  label: string;
  /** Only while it is online and the figures are recent. */
  rate?: Rate;
  /** Watts received from the switch. */
  poe?: number;
  /** Date of the figures, when they are too old to be shown as current. */
  readAt?: number;
}

/** Devices of a network whose connection is unknown. */
export interface Zone {
  id: string;
  /** Gateway of the network, if it is known: a supposed link. */
  parent: string | null;
  members: MapNode[];
}

export interface NetMap {
  nodes: Map<string, MapNode>;
  roots: MapNode[];
  zones: Zone[];
}

type Source = (hosts: Device[], containers: Device[]) => Link[];

/** Omada controller (`meta.l2`): switch port or access point of each device. */
const omada: Source = (hosts) => {
  const byMac = new Map<string, string>();
  for (const d of hosts) for (const i of d.interfaces) if (i.mac) byMac.set(i.mac.toLowerCase(), d.id);
  return hosts.flatMap((d): Link[] => {
    const l = l2Of(d);
    const parent = byMac.get(l.uplink_mac?.toLowerCase() ?? '');
    if (!parent) return [];
    const old = l.stale === true ? { old: true } : {};
    return [l.wireless ? { child: d.id, parent, medium: 'wifi', ssid: l.ssid, signal: isOnline(d) ? l.signal : undefined, certain: true, ...old } : { child: d.id, parent, medium: 'cable', port: l.uplink_port, certain: true, ...old }];
  });
};

/** Docker: a container runs on the machine whose daemon lists it. */
const docker: Source = (hosts, containers) => {
  const self = hosts.find((d) => d.role === 'self')?.id;
  return containers.flatMap((c): Link[] => {
    const remote = c.meta?.docker_host as { anchor?: string } | undefined;
    // A remote daemon whose machine is not in the inventory: not attached to the wrong one.
    const parent = remote ? hosts.find((d) => d.id === remote.anchor)?.id : self;
    return parent ? [{ child: c.id, parent, medium: 'docker', certain: true }] : [];
  });
};

const SOURCES: Source[] = [omada, docker];

/** Equipment that never leaves by itself: silent means broken. */
const FIXED = new Set(['router', 'switch', 'ap', 'server', 'nas', 'camera']);

const subnetOf = (d: Device): string | undefined => d.interfaces.find((i) => i.network_id.startsWith('subnet:'))?.network_id;

export function buildMap(snap: StateSnapshot, withDocker: boolean): NetMap {
  const hosts = snap.devices.filter((d) => d.kind === 'host');
  const containers = snap.devices.filter((d) => d.kind === 'container');
  const gateway = hosts.find((d) => d.role === 'gateway');
  const nodes = new Map<string, MapNode>();
  for (const device of withDocker ? [...hosts, ...containers] : hosts) nodes.set(device.id, { device, link: null, kids: [], state: 'ok', label: '' });

  for (const l of SOURCES.flatMap((f) => f(hosts, containers))) {
    const child = nodes.get(l.child);
    const parent = nodes.get(l.parent);
    // The gateway is the top of the map; the first source that knows a device wins.
    if (!child || !parent || child.link || l.child === gateway?.id) continue;
    // Two devices that each claim to hang from the other: the link closing the loop is dropped.
    let up: MapNode | undefined = parent;
    while (up && up !== child) up = up.link ? nodes.get(up.link.parent) : undefined;
    if (up) continue;
    child.link = l;
    parent.kids.push(child);
  }

  /** Three missed scans: beyond that, two silences are not the same event. */
  const together = 3 * snap.settings.intervals.fast;
  /** Something still answers behind it, so it carries traffic even if it is silent itself. */
  const passes = (n: MapNode): boolean => n.kids.some((k) => k.link?.medium !== 'docker' && (isOnline(k.device) || passes(k)));
  const lastDocker = snap.scans.last.docker?.started ?? 0;
  const seen = new Set<string>();
  const setState = (n: MapNode): MapNode => {
    const d = n.device;
    if (seen.has(d.id)) return n;
    seen.add(d.id);
    const parent = n.link ? nodes.get(n.link.parent) : undefined;
    if (parent) setState(parent);
    const box = d.kind === 'container';
    // Docker cannot be asked about a container whose machine stopped answering.
    const lost = box && !!parent && !isOnline(parent.device) && d.last_seen < lastDocker;
    if (isOnline(d) && !lost) {
      if (isUnhealthy(d)) [n.state, n.label] = ['down', 'en erreur'];
      else if (!box && d.role !== 'self' && d.notes?.approved === false) [n.state, n.label] = ['new', 'nouveau'];
      return n;
    }
    if (snap.maintenance[d.id]) [n.state, n.label] = ['absent', 'en maintenance'];
    else if (n.link?.certain && parent && !isOnline(parent.device) && parent.state !== 'absent' && (lost || (!box && d.last_seen >= parent.device.last_seen && d.last_seen <= parent.device.last_seen + together && !passes(parent)))) {
      // It answered until its parent stopped: a device that left earlier is simply absent.
      [n.state, n.label] = ['cut', `coupé, ${deviceName(cause(parent))} en panne`];
    } else if (d.notes?.critical || (box ? d.status === 'dead' || d.status === 'restarting' : d.role === 'gateway' || FIXED.has(d.category ?? '') || n.kids.some((k) => k.link?.medium !== 'docker'))) {
      [n.state, n.label] = ['down', box ? statusLabel(d).toLowerCase() : 'en panne'];
    } else [n.state, n.label] = ['absent', lost ? 'injoignable' : box ? statusLabel(d).toLowerCase() : 'absent'];
    return n;
  };
  /** The broken device at the origin of a cut. */
  const cause = (n: MapNode): Device => {
    const up = n.state === 'cut' && n.link ? nodes.get(n.link.parent) : undefined;
    return up ? cause(up) : n.device;
  };
  nodes.forEach(setState);

  /** Two scans without a new reading: the controller or the equipment stopped answering. */
  const recent = (snap.scans.last.fast?.started ?? 0) - 2 * snap.settings.intervals.fast;
  const fresh = (l: L2): boolean => (l.read_at ?? 0) >= recent;
  const rateOf = (r: Partial<Rate> | undefined): Rate | undefined => (r?.down === undefined && r?.up === undefined ? undefined : { down: r.down ?? 0, up: r.up ?? 0 });
  for (const n of nodes.values()) {
    const l = l2Of(n.device);
    if (l.read_at && !(fresh(l) && isOnline(n.device))) n.readAt = l.read_at;
    if (!isOnline(n.device)) continue;
    const up = n.link?.port ? l2Of(nodes.get(n.link.parent)!.device) : undefined;
    const port = up && fresh(up) ? up.ports?.find((p) => String(p.port) === n.link?.port) : undefined;
    // Two devices on one port (a switch nobody manages): its figures are not those of either. One that left does not count.
    const alone = nodes.get(n.link?.parent ?? '')?.kids.filter((k) => !k.link?.old && k.link?.port === n.link?.port).length === 1;
    const wan = fresh(l) ? (l.ports ?? []).filter((p) => p.wan && rateOf(p)) : [];
    n.rate = (fresh(l) ? rateOf(l) : undefined) ?? (wan.length ? wan.reduce((t, p) => ({ down: t.down + (p.down ?? 0), up: t.up + (p.up ?? 0) }), { down: 0, up: 0 }) : alone ? rateOf(port) : undefined);
    if (alone) n.poe = port?.poe;
  }

  const roots: MapNode[] = [];
  const zones = new Map<string, Zone>();
  const gwNets = new Set(gateway?.interfaces.map((i) => i.network_id));
  for (const n of nodes.values()) {
    if (n.link) continue;
    const net = subnetOf(n.device);
    const gw = gateway && net && gwNets.has(net) ? nodes.get(gateway.id) : undefined;
    if (n.device === gateway) roots.unshift(n);
    else if (n.device.kind === 'host' && n.device.role !== 'self' && n.kids.some((k) => k.link?.medium !== 'docker')) {
      // Equipment with devices behind it, but plugged in somewhere unknown.
      if (gw) {
        n.link = { child: n.device.id, parent: gw.device.id, medium: 'unknown', certain: false };
        gw.kids.push(n);
      } else roots.push(n);
    } else {
      const id = n.device.kind === 'container' ? 'docker' : (net ?? '');
      const z = zones.get(id) ?? { id, parent: gw?.device.id ?? null, members: [] };
      z.members.push(n);
      zones.set(id, z);
    }
  }
  return { nodes, roots, zones: [...zones.values()] };
}
