import type { Alert, Severity, StateSnapshot } from '../types';
import { deviceName } from './format';
import { findings, SEV_ORDER } from './security';

/** Alert kinds about security (mirror of backend `SECURITY_KINDS`): a maintenance never holds them. */
export const SECURITY_KINDS = new Set(['gateway_spoof', 'gateway_mac_changed', 'ip_conflict', 'risky_port', 'new_on_critical']);

/** Whether the alert waits for the end of a maintenance. */
export function isMuted(snap: StateSnapshot | null, a: Alert): boolean {
  return !!a.device_id && !!snap?.maintenance[a.device_id] && !SECURITY_KINDS.has(a.kind);
}

/** One thing to deal with: a finding, or an alert no finding covers. */
export interface Todo {
  /** Finding id, or `alert-<id>`. */
  id: string;
  severity: Severity;
  title: string;
  detail: string;
  devices: string[];
}

/** The finding that says the same thing as an alert, if there is one. */
function findingIds(a: Alert): string[] {
  if (a.kind === 'cert_expiry') return ['cert-expired', 'cert-soon'];
  if (a.kind === 'risky_port') return [`port-tcp/${a.key.split(':').at(-1)}`];
  return [`alert-${a.id}`];
}

/** Findings and alerts merged, each problem once, worst first. */
export function todos(snap: StateSnapshot, alerts: Alert[]): Todo[] {
  const live = alerts.filter((a) => a.status !== 'resolved');
  const active = live.filter((a) => a.status === 'open' && !isMuted(snap, a));
  const byId = new Map(snap.devices.map((d) => [d.id, d]));
  const name = (id: string): string => {
    const d = byId.get(id);
    return d ? deviceName(d) : id;
  };
  const covered = new Set<number>();
  const out: Todo[] = [];
  for (const f of findings(snap, active)) {
    const same = live.filter((a) => a.device_id && f.devices.includes(a.device_id) && findingIds(a).includes(f.id));
    const on = same.filter((a) => active.includes(a));
    for (const a of on) covered.add(a.id);
    // A device whose alerts about this are all ignored or in maintenance is not to be dealt with now.
    const devices = f.devices.filter((id) => !same.some((a) => a.device_id === id) || on.some((a) => a.device_id === id));
    if (f.devices.length && !devices.length) continue;
    const many = devices.length > 1;
    const names = devices.slice(0, 3).map(name).join(', ') + (devices.length > 3 ? ` et ${devices.length - 3} autre${devices.length > 4 ? 's' : ''}` : '');
    out.push({
      id: f.id,
      severity: on.reduce((s, a) => (SEV_ORDER[a.severity] < SEV_ORDER[s] ? a.severity : s), f.severity),
      title: f.short ? `${f.short} sur ${many ? `${devices.length} appareils` : names}` : f.title,
      detail: f.id.startsWith('alert-') || f.id === 'port-conflicts' ? f.detail : [f.hint, many || !f.short ? names || f.detail : f.advice].filter(Boolean).join('. '),
      devices,
    });
  }
  for (const a of active) {
    if (covered.has(a.id) || out.some((t) => t.id === `alert-${a.id}`)) continue;
    out.push({ id: `alert-${a.id}`, severity: a.severity, title: a.title, detail: a.detail, devices: a.device_id ? [a.device_id] : [] });
  }
  // Something that stopped working comes before a weakness of the same severity.
  const down = new Set(active.filter((a) => a.kind === 'critical_down' || a.kind === 'service_down').map((a) => `alert-${a.id}`));
  const rank = (t: Todo): number => SEV_ORDER[t.severity] * 2 + (down.has(t.id) ? 0 : 1);
  return out.sort((x, y) => rank(x) - rank(y));
}
