import {
  Boxes,
  Camera,
  Container,
  Cpu,
  EthernetPort,
  Globe,
  HardDrive,
  Monitor,
  Network,
  Printer,
  Router,
  Server,
  Smartphone,
  Tv,
  Waypoints,
  Wifi,
  CircleQuestionMark,
  type IconNode,
} from 'lucide';
import type { Device, Net } from '../types';

export const ICONS: Record<string, IconNode> = {
  router: Router,
  ap: Wifi,
  switch: EthernetPort,
  internet: Globe,
  nas: HardDrive,
  printer: Printer,
  phone: Smartphone,
  computer: Monitor,
  iot: Cpu,
  server: Server,
  camera: Camera,
  tv: Tv,
  unknown: CircleQuestionMark,
  container: Container,
  subnet: Network,
  docker: Boxes,
  gateway: Router,
  self: Server,
  host: Waypoints,
};

/** Icon key and CSS color variable for a device (used by the map, table and details). */
export function deviceVisual(d: Device): { icon: string; color: string } {
  if (d.kind === 'container') return { icon: 'container', color: '--color-node-container-from' };
  if (d.role === 'self') return { icon: 'self', color: '--color-node-self' };
  if (d.role === 'gateway') return { icon: 'gateway', color: '--color-node-gateway' };
  const cat = d.category ?? 'unknown';
  return { icon: ICONS[cat] ? cat : 'unknown', color: `--color-category-${ICONS[cat] ? cat : 'unknown'}` };
}

export function netVisual(n: Net): { icon: string; color: string } {
  return n.kind === 'subnet'
    ? { icon: 'subnet', color: '--color-node-subnet' }
    : { icon: 'docker', color: '--color-node-docker' };
}

const cache = new Map<string, string>();

/** Converts a Lucide IconNode into an SVG data URI usable as a Cytoscape background image. */
export function iconDataUri(name: string, color = '#ffffff'): string {
  const key = `${name}|${color}`;
  const hit = cache.get(key);
  if (hit) return hit;
  const node = ICONS[name] ?? Network;
  const body = node
    .map(([tag, attrs]) => {
      const a = Object.entries(attrs)
        .map(([k, v]) => `${k}="${String(v)}"`)
        .join(' ');
      return `<${tag} ${a}/>`;
    })
    .join('');
  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="48" height="48" viewBox="0 0 24 24" fill="none" stroke="${color}" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round">${body}</svg>`;
  const uri = `data:image/svg+xml;utf8,${encodeURIComponent(svg)}`;
  cache.set(key, uri);
  return uri;
}
