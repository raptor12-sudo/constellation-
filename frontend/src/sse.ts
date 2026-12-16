import { api, getToken } from './api';
import { pushLog, state, update } from './state';
import type { Alert, LogLine, ScanEvent, StateSnapshot } from './types';
import { notifyAlert } from './util/notify';
import { toast } from './views/toast';
import { scanLabel } from './util/format';

let source: EventSource | null = null;
let reloadTimer: number | undefined;
let lastVersion = -1;
let loading = false;
let again = false;

/** Fetches /api/state and computes the set of newly-appeared devices. */
export async function reloadState(): Promise<void> {
  if (loading) {
    again = true;
    return;
  }
  loading = true;
  try {
    const snap = await api.state();
    applySnapshot(snap);
  } catch {
    /* surfaced via the connection indicator */
  } finally {
    loading = false;
    if (again) {
      again = false;
      void reloadState();
    }
  }
}

function applySnapshot(snap: StateSnapshot): void {
  const prev = state.snapshot;
  const fresh = new Set<string>();
  if (prev) {
    const known = new Set(prev.devices.map((d) => d.id));
    for (const d of snap.devices) {
      if (!known.has(d.id)) fresh.add(d.id);
    }
    const names = snap.devices.filter((d) => fresh.has(d.id)).map((d) => d.name ?? d.id);
    if (names.length === 1) toast('new', 'Nouvel appareil détecté', names[0]);
    else if (names.length > 1)
      toast('new', `${names.length} nouveaux appareils`, names.slice(0, 4).join(', ') + (names.length > 4 ? '…' : ''));
  }
  // Drop progress entries for scans the server no longer reports as running.
  const running = new Set(snap.scans.running.map((r) => r.id));
  for (const id of [...state.scans.keys()]) if (!running.has(id)) state.scans.delete(id);
  let selected = state.selected;
  if (selected && !snap.devices.some((d) => d.id === selected)) selected = null;
  lastVersion = snap.version;
  update({ snapshot: snap, fresh, selected, scans: state.scans });
}

function scheduleReload(): void {
  window.clearTimeout(reloadTimer);
  reloadTimer = window.setTimeout(() => void reloadState(), 400);
}

function onScan(ev: ScanEvent): void {
  const prev = state.scans.get(ev.id);
  state.scans.set(ev.id, ev);
  if (ev.status !== 'running') {
    state.scans.delete(ev.id);
    if (ev.status === 'done') toast('ok', `${scanLabel(ev.type)} terminé`);
    else if (ev.status === 'error') toast('error', `${scanLabel(ev.type)} en échec`, 'Voir le journal pour le détail.');
    else if (prev && ev.status === 'skipped') toast('warn', `${scanLabel(ev.type)} ignoré`);
    scheduleReload();
  }
  update({ scans: state.scans });
}

export async function connect(): Promise<void> {
  disconnect();
  try {
    const initial = await api.logs(300);
    update({ logs: initial.slice(-1000) });
  } catch {
    /* journal stays empty */
  }
  const token = getToken();
  const url = token ? `/api/events?token=${encodeURIComponent(token)}` : '/api/events';
  const es = new EventSource(url);
  source = es;
  es.addEventListener('open', () => update({ connected: true }));
  es.addEventListener('error', () => {
    update({ connected: false });
    // EventSource retries by itself; a 401 closes it for good, so check auth.
    if (es.readyState === EventSource.CLOSED) {
      window.setTimeout(() => {
        if (source === es) void api.me().then(() => connect(), () => undefined);
      }, 3000);
    }
  });
  es.addEventListener('state', (e) => {
    try {
      const { version } = JSON.parse((e as MessageEvent<string>).data) as { version: number };
      if (version !== lastVersion) scheduleReload();
    } catch {
      scheduleReload();
    }
  });
  es.addEventListener('log', (e) => {
    try {
      pushLog(JSON.parse((e as MessageEvent<string>).data) as LogLine);
    } catch {
      /* malformed line */
    }
  });
  es.addEventListener('alert', (e) => {
    try {
      const a = JSON.parse((e as MessageEvent<string>).data) as Alert;
      queueAlertToast(a);
      notifyAlert(a);
      scheduleReload();
    } catch {
      /* malformed event */
    }
  });
  es.addEventListener('scan', (e) => {
    try {
      onScan(JSON.parse((e as MessageEvent<string>).data) as ScanEvent);
    } catch {
      /* malformed event */
    }
  });
}

export function disconnect(): void {
  source?.close();
  source = null;
}

/** Alerts arriving together (a scan often opens several) are shown as one toast; info-level
 *  alerts only go to the Alerts view. */
let pendingAlerts: Alert[] = [];
let alertTimer: number | undefined;
function queueAlertToast(a: Alert): void {
  if (a.severity !== 'critical' && a.severity !== 'warning') return;
  pendingAlerts.push(a);
  window.clearTimeout(alertTimer);
  alertTimer = window.setTimeout(() => {
    const list = pendingAlerts;
    pendingAlerts = [];
    const critical = list.some((x) => x.severity === 'critical');
    if (list.length === 1) toast(critical ? 'error' : 'warn', list[0].title, list[0].detail, 8000);
    else toast(critical ? 'error' : 'warn', `${list.length} nouvelles alertes`, list.slice(0, 3).map((x) => x.title).join(' · ') + (list.length > 3 ? '…' : ''), 8000);
  }, 700);
}
