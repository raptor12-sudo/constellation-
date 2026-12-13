import type { Device, StateSnapshot } from '../types';

/** What the container labels say (see backend `scan/docker_labels.rs`). */
export interface ContainerLinks {
  link?: string;
  https_ports?: number[];
  extra_ports?: number[];
  tags?: string[];
  port_ranges?: boolean;
  traefik?: string[];
}

/** One published port, or a range of consecutive ones. */
export interface PortLink {
  label: string;
  /** Absent for ranges and for ports bound to the loopback only. */
  url?: string;
  title: string;
}

/** Ports in a row from which a range is shown instead of single badges (dockpeek default). */
const RANGE_MIN = 5;
const HTTPS_PORTS = new Set([443, 8443, 9443]);

export function linksOf(d: Device): ContainerLinks {
  const l = d.meta.links;
  return l && typeof l === 'object' ? (l as ContainerLinks) : {};
}

/** Address to open published ports on: the Docker host's own IP, else the page's host. */
export function dockerHostAddress(snap: StateSnapshot | null): string {
  const self = snap?.devices.find((x) => x.role === 'self');
  const ip = self?.interfaces.find((i) => i.ip && i.status === 'online')?.ip ?? self?.interfaces.find((i) => i.ip)?.ip;
  return ip ?? location.hostname;
}

interface Published {
  bind: string;
  pub: number;
  priv: number;
  proto: string;
}

/** `0.0.0.0:8080->80/tcp`, `:::8080->80/tcp`, `127.0.0.1:5432->5432/tcp`. */
function parsePublished(s: string): Published | null {
  const m = /^(.*):(\d+)->(\d+)\/(\w+)$/.exec(s);
  if (!m) return null;
  return { bind: m[1], pub: Number(m[2]), priv: Number(m[3]), proto: m[4] };
}

function wildcard(bind: string): boolean {
  return bind === '0.0.0.0' || bind === '::' || bind === '' || bind === '[::]';
}

function loopback(bind: string): boolean {
  return bind.startsWith('127.') || bind === '::1';
}

/** Published ports as links (IPv4 and IPv6 duplicates merged), consecutive ports as ranges. */
export function portLinks(d: Device, host: string): PortLink[] {
  const links = linksOf(d);
  const https = new Set(links.https_ports ?? []);
  const raw = Array.isArray(d.meta.published) ? (d.meta.published as unknown[]).map(String) : [];
  const seen = new Set<string>();
  const ports: Published[] = [];
  for (const p of raw.map(parsePublished)) {
    if (!p) continue;
    const bind = wildcard(p.bind) ? '*' : p.bind;
    const key = `${bind}|${p.pub}|${p.proto}`;
    if (seen.has(key)) continue;
    seen.add(key);
    ports.push({ ...p, bind });
  }
  for (const x of links.extra_ports ?? []) {
    const key = `*|${x}|tcp`;
    if (!seen.has(key)) {
      seen.add(key);
      ports.push({ bind: '*', pub: x, priv: x, proto: 'tcp' });
    }
  }
  ports.sort((a, b) => a.pub - b.pub || a.proto.localeCompare(b.proto));

  const out: PortLink[] = [];
  const grouping = links.port_ranges !== false;
  for (let i = 0; i < ports.length; ) {
    let j = i;
    while (j + 1 < ports.length && ports[j + 1].pub === ports[j].pub + 1 && ports[j + 1].proto === ports[i].proto && ports[j + 1].bind === ports[i].bind) j++;
    if (grouping && j - i + 1 >= RANGE_MIN) {
      out.push({ label: `${ports[i].pub}-${ports[j].pub}/${ports[i].proto}`, title: `${j - i + 1} ports consécutifs` });
      i = j + 1;
      continue;
    }
    const p = ports[i];
    const scheme = https.has(p.pub) || HTTPS_PORTS.has(p.priv) || HTTPS_PORTS.has(p.pub) ? 'https' : 'http';
    const addr = p.bind === '*' ? host : p.bind;
    const label = `${p.pub}${p.pub !== p.priv ? `→${p.priv}` : ''}${p.proto === 'tcp' ? '' : `/${p.proto}`}`;
    if (p.proto !== 'tcp') out.push({ label, title: `Port ${p.proto.toUpperCase()} publié sur ${addr}` });
    else if (loopback(p.bind)) out.push({ label, title: `Publié sur ${p.bind} seulement : accessible depuis l’hôte Docker uniquement` });
    else {
      const url = `${scheme}://${addr.includes(':') ? `[${addr}]` : addr}:${p.pub}/`;
      out.push({ label, url, title: url });
    }
    i++;
  }
  return out;
}

/** Web page of an image on its registry; null when the registry is unknown. */
export function registryUrl(image: string | null): string | null {
  if (!image || image.startsWith('sha256:')) return null;
  const name = image.split('@')[0].replace(/:[^/:]+$/, '');
  const parts = name.split('/');
  const first = parts[0];
  const hasRegistry = parts.length > 1 && (first.includes('.') || first.includes(':') || first === 'localhost');
  if (!hasRegistry) {
    return parts.length === 1 ? `https://hub.docker.com/_/${name}` : `https://hub.docker.com/r/${name}`;
  }
  const path = parts.slice(1).join('/');
  switch (first) {
    case 'docker.io':
    case 'registry-1.docker.io':
      return parts.length === 2 ? `https://hub.docker.com/_/${path}` : `https://hub.docker.com/r/${path}`;
    case 'ghcr.io':
      return `https://ghcr.io/${path}`;
    case 'quay.io':
      return `https://quay.io/repository/${path}`;
    case 'lscr.io':
      return parts[1] === 'linuxserver' && parts[2] ? `https://docs.linuxserver.io/images/docker-${parts[2]}` : null;
    case 'mcr.microsoft.com':
      return `https://mcr.microsoft.com/artifact/mar/${path}`;
    default:
      return null;
  }
}

/** Every URL of a container, for search. */
export function containerSearchText(d: Device): string {
  const l = linksOf(d);
  return [l.link, ...(l.traefik ?? []), ...(l.tags ?? []), d.image ?? ''].filter(Boolean).join(' ');
}
