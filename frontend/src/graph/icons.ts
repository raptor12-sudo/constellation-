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
import type { Device } from '../types';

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
