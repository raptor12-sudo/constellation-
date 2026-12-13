import type { Device, Iface, Net, ScanType } from '../types';

const rtf = new Intl.RelativeTimeFormat('fr', { numeric: 'auto', style: 'short' });

export function timeAgo(ts: number | null | undefined, now = Date.now() / 1000): string {
  if (!ts) return '—';
  const s = Math.max(0, now - ts);
  if (s < 45) return 'à l’instant';
  if (s < 3600) return rtf.format(-Math.round(s / 60), 'minute');
  if (s < 86400) return rtf.format(-Math.round(s / 3600), 'hour');
  return rtf.format(-Math.round(s / 86400), 'day');
}

export function dateTime(ts: number | null | undefined): string {
  if (!ts) return '—';
  return new Date(ts * 1000).toLocaleString('fr-FR', { dateStyle: 'medium', timeStyle: 'short' });
}

export function clock(ts: number): string {
  return new Date(ts * 1000).toLocaleTimeString('fr-FR', { hour12: false });
}

/** Natural IPv4 ordering; non-IPv4 strings sort after, alphabetically. */
export function ipKey(ip: string | null | undefined): string {
  if (!ip) return '~';
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip);
  if (!m) return `~${ip}`;
  return m.slice(1).map((p) => p.padStart(3, '0')).join('.');
}

export function scanLabel(t: ScanType | 'all'): string {
  return { fast: 'Découverte rapide', deep: 'Scan approfondi', docker: 'Scan Docker', all: 'Scan complet' }[t];
}

export const CATEGORY_LABEL: Record<string, string> = {
  router: 'Routeur',
  ap: 'Point d’accès',
  switch: 'Switch',
  nas: 'NAS',
  printer: 'Imprimante',
  phone: 'Téléphone',
  computer: 'Ordinateur',
  iot: 'Objet connecté',
  server: 'Serveur',
  camera: 'Caméra',
  tv: 'Télévision',
  unknown: 'Inconnu',
};

export function isOnline(d: Device): boolean {
  return d.status === 'online' || d.status === 'running';
}

export function isUnhealthy(d: Device): boolean {
  return d.meta?.health === 'unhealthy';
}

export function deviceName(d: Device): string {
  return d.name ?? d.hostname ?? d.interfaces.find((i) => i.ip)?.ip ?? d.id;
}

export function typeLabel(d: Device): string {
  if (d.kind === 'container') return 'Conteneur';
  if (d.role === 'self') return 'Cet hôte';
  if (d.role === 'gateway') return 'Passerelle';
  return CATEGORY_LABEL[d.category ?? 'unknown'] ?? 'Hôte';
}

export function statusLabel(d: Device): string {
  if (isUnhealthy(d)) return 'En erreur';
  return (
    { online: 'En ligne', offline: 'Hors ligne', running: 'Actif', exited: 'Arrêté', stopped: 'Arrêté', paused: 'En pause', created: 'Créé', restarting: 'Redémarre', dead: 'Mort' } as Record<string, string>
  )[d.status] ?? d.status;
}

export function netLabel(n: Net | undefined, id: string): string {
  if (!n) return id.replace(/^(subnet|docker):/, '');
  if (n.kind === 'subnet') return n.cidr ?? n.name ?? id;
  // Networks of another Docker daemon (`docker:h2/media`) carry the name of their host.
  const host = n.id.includes('/') && typeof n.meta.docker_host_name === 'string' ? n.meta.docker_host_name : '';
  return host ? `${n.name ?? id} · ${host}` : (n.name ?? id);
}

export function primaryIp(d: Device): string | null {
  return d.interfaces.find((i) => i.ip && i.network_id.startsWith('subnet:'))?.ip ?? d.interfaces.find((i) => i.ip)?.ip ?? null;
}

export function portsSummary(d: Device): string {
  return d.ports.map((p) => `${p.port}/${p.proto}${p.service ? ` ${p.service}` : ''}`).join(', ');
}

export function ifaceVendor(d: Device, i: Iface): string {
  return d.kind === 'container' ? d.image ?? '' : i.vendor ?? d.vendor ?? '';
}

export function plural(n: number, one: string, many: string): string {
  return `${n} ${n > 1 ? many : one}`;
}
