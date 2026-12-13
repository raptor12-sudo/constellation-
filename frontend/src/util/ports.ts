import type { Device, StateSnapshot } from '../types';
import { deviceName, isOnline } from './format';
import { dockerHostAddress, dockerHostName, hostMetaOf, loopback, parsePublished, wildcard } from './docker';

/** A port this machine listens on (backend `scan/listeners.rs`). */
export interface Listener {
  proto: string;
  port: number;
  addrs: string[];
  process: string | null;
  pid: number | null;
  local_only: boolean;
}

export type PortSource = 'listen' | 'published' | 'internal' | 'scan';

export interface PortRow {
  /** Machine the port is on: `local`, a Docker host key, or `dev:<id>` for scanned devices. */
  hostKey: string;
  hostName: string;
  port: number;
  proto: string;
  /** Bound addresses. */
  binds: string[];
  owner: string;
  /** Container port behind a published one. */
  target?: number;
  deviceId: string | null;
  source: PortSource;
  active: boolean;
  localOnly: boolean;
  url?: string;
  /** Other owners claiming the same port on the same machine. */
  conflicts: string[];
}

const HTTPS = new Set([443, 8443, 9443]);
/** Processes that hold the published ports of containers. */
const DOCKER_PROXIES = new Set(['docker-proxy', 'rootlessport', 'rootlesskit']);

export function listenersOf(d: Device | undefined): Listener[] {
  const l = d?.meta.listeners;
  return Array.isArray(l) ? (l as Listener[]) : [];
}

function strings(v: unknown): string[] {
  return Array.isArray(v) ? v.map(String) : [];
}

function overlap(a: string[], b: string[]): boolean {
  if (!a.length || !b.length) return true;
  if (a.some(wildcard) || b.some(wildcard)) return true;
  return a.some((x) => b.includes(x));
}

function urlFor(addr: string, port: number, target?: number): string {
  const scheme = HTTPS.has(port) || (target !== undefined && HTTPS.has(target)) ? 'https' : 'http';
  return `${scheme}://${addr.includes(':') ? `[${addr}]` : addr}:${port}/`;
}

/** Every known port: this machine's sockets, container bindings and internal ports, scan results. */
export function portInventory(snap: StateSnapshot | null): PortRow[] {
  const devices = snap?.devices ?? [];
  const self = devices.find((d) => d.role === 'self');
  const selfName = self ? deviceName(self) : 'Cette machine';
  const rows: PortRow[] = [];

  // Containers: configured bindings (kept while stopped), else what `docker ps` publishes.
  const containers = devices.filter((d) => d.kind === 'container');
  for (const d of containers) {
    const hm = hostMetaOf(d);
    const hostKey = hm?.key ?? 'local';
    const hostName = hm ? dockerHostName(d) : selfName;
    const configured = strings(d.meta.port_bindings);
    const raw = configured.length ? configured : strings(d.meta.published);
    const merged = new Map<string, PortRow>();
    const publishedTargets = new Set<string>();
    for (const p of raw.map(parsePublished)) {
      if (!p) continue;
      publishedTargets.add(`${p.priv}/${p.proto}`);
      const key = `${p.pub}/${p.proto}`;
      const row = merged.get(key);
      if (row) {
        if (!row.binds.includes(p.bind)) row.binds.push(p.bind);
        row.localOnly &&= loopback(p.bind);
        continue;
      }
      merged.set(key, {
        hostKey,
        hostName,
        port: p.pub,
        proto: p.proto,
        binds: [p.bind],
        owner: deviceName(d),
        target: p.priv,
        deviceId: d.id,
        source: 'published',
        active: isOnline(d),
        localOnly: loopback(p.bind),
        conflicts: [],
      });
    }
    for (const r of merged.values()) {
      if (r.active && r.proto === 'tcp' && !r.localOnly) {
        const bind = r.binds.find((b) => !wildcard(b));
        r.url = urlFor(bind ?? dockerHostAddress(snap, d), r.port, r.target);
      }
      rows.push(r);
    }
    for (const e of strings(d.meta.exposed)) {
      const [n, proto = 'tcp'] = e.split('/');
      const port = Number(n);
      if (!port || publishedTargets.has(`${port}/${proto}`)) continue;
      rows.push({
        hostKey: `ctr:${d.id}`,
        hostName,
        port,
        proto,
        binds: [],
        owner: deviceName(d),
        deviceId: d.id,
        source: 'internal',
        active: isOnline(d),
        localOnly: false,
        conflicts: [],
      });
    }
  }

  // This machine's sockets; those docker-proxy holds for a local container are already listed.
  const localPublished = new Set(rows.filter((r) => r.source === 'published' && r.hostKey === 'local' && r.active).map((r) => `${r.port}/${r.proto}`));
  const listeners = listenersOf(self);
  for (const l of listeners) {
    if (l.process && DOCKER_PROXIES.has(l.process) && localPublished.has(`${l.port}/${l.proto}`)) continue;
    const ip = self?.interfaces.find((i) => i.ip && i.status === 'online')?.ip;
    rows.push({
      hostKey: 'local',
      hostName: selfName,
      port: l.port,
      proto: l.proto,
      binds: l.addrs,
      owner: l.process ?? 'Processus inconnu',
      deviceId: self?.id ?? null,
      source: 'listen',
      active: true,
      localOnly: l.local_only,
      url: l.proto === 'tcp' && !l.local_only && ip ? urlFor(ip, l.port) : undefined,
      conflicts: [],
    });
  }

  // Other devices: ports found by the network scan (this machine's own are its sockets).
  for (const d of devices) {
    if (d.kind !== 'host' || (d.role === 'self' && listeners.length)) continue;
    const ip = d.interfaces.find((i) => i.ip && i.status === 'online')?.ip ?? d.interfaces.find((i) => i.ip)?.ip ?? '';
    for (const p of d.ports) {
      rows.push({
        hostKey: `dev:${d.id}`,
        hostName: deviceName(d),
        port: p.port,
        proto: p.proto,
        binds: ip ? [ip] : [],
        owner: [p.product, p.version].filter(Boolean).join(' ') || p.service || '—',
        deviceId: d.id,
        source: 'scan',
        active: isOnline(d),
        localOnly: false,
        url: p.proto === 'tcp' && ip && /http/.test(p.service ?? '') ? urlFor(ip, p.port) : undefined,
        conflicts: [],
      });
    }
  }

  // Conflicts: two owners claiming one port on one machine (a stopped container cannot start).
  const claims = rows.filter((r) => r.source === 'listen' || r.source === 'published');
  for (const r of claims) {
    r.conflicts = claims
      .filter((o) => o !== r && o.hostKey === r.hostKey && o.port === r.port && o.proto === r.proto && o.owner !== r.owner && overlap(o.binds, r.binds))
      .map((o) => o.owner);
  }
  rows.sort((a, b) => a.port - b.port || a.proto.localeCompare(b.proto) || a.hostName.localeCompare(b.hostName));
  return rows;
}

/** First free ports from `start` on this machine (sockets and every local container binding). */
export function freePorts(rows: PortRow[], proto: string, start: number, count = 5): number[] {
  const used = new Set(rows.filter((r) => r.hostKey === 'local' && r.proto === proto && (r.source === 'listen' || r.source === 'published')).map((r) => r.port));
  const out: number[] = [];
  for (let p = Math.max(1, start); p <= 65535 && out.length < count; p++) if (!used.has(p)) out.push(p);
  return out;
}
