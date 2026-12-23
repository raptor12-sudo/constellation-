import type { Device, LogLine, ScanEvent, ScanType, StateSnapshot } from './types';
import { loadExpanded, saveExpanded } from './util/groups';

/** The ten sections, plus the Devices sub-pages (containers, web) and the journal. */
export type Route =
  | 'overview'
  | 'devices'
  | 'containers'
  | 'web'
  | 'map'
  | 'ports'
  | 'monitoring'
  | 'traffic'
  | 'security'
  | 'alerts'
  | 'scans'
  | 'settings'
  | 'logs';

/** Routes rendered by the table view, each with its own content. */
export const TABLE_ROUTES: Route[] = ['devices', 'containers', 'ports', 'web'];
/** Routes that use the search and filter toolbar. */
export const TOOLBAR_ROUTES: Route[] = ['devices', 'containers', 'ports', 'web', 'map'];
/** organic: force layout; topology: Omada-style tree, Internet → gateway → switches → APs → clients. */
export type MapMode = 'organic' | 'topology';
const MODE_KEY = 'constellation.mapmode.v1';
const OFFLINE_KEY = 'constellation.showOffline';
const DOCKER_KEY = 'constellation.map.docker';

export interface Filters {
  query: string;
  kind: 'all' | 'host' | 'container';
  offline: boolean; // show offline / stopped devices
  network: string; // '' = all networks
  docker: boolean; // map: containers and Docker networks
}

export interface AppState {
  snapshot: StateSnapshot | null;
  route: Route;
  selected: string | null;
  filters: Filters;
  /** Live progress of running scans, keyed by scan id. */
  scans: Map<number, ScanEvent>;
  logs: LogLine[];
  connected: boolean;
  /** Device ids that appeared since the previous snapshot (drives the pulse effect). */
  fresh: Set<string>;
  /** Compose groups ("group:<project>") shown container by container. */
  expanded: Set<string>;
  mapMode: MapMode;
}

type Key = keyof AppState;
type Listener = (changed: Set<Key>) => void;

const listeners = new Set<Listener>();

export const state: AppState = {
  snapshot: null,
  route: 'overview',
  selected: null,
  filters: { query: '', kind: 'all', offline: readFlag(OFFLINE_KEY), network: '', docker: readFlag(DOCKER_KEY) },
  scans: new Map(),
  logs: [],
  connected: false,
  fresh: new Set(),
  expanded: loadExpanded(),
  mapMode: readMode(),
};

let pending = new Set<Key>();
let scheduled = false;

/** Merges a patch and notifies subscribers once per animation frame. */
export function update(patch: Partial<AppState>): void {
  Object.assign(state, patch);
  for (const k of Object.keys(patch) as Key[]) pending.add(k);
  if (scheduled) return;
  scheduled = true;
  queueMicrotask(() => {
    scheduled = false;
    const changed = pending;
    pending = new Set();
    for (const l of listeners) l(changed);
  });
}

export function subscribe(fn: Listener): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export function deviceById(id: string | null): Device | undefined {
  if (!id) return undefined;
  return state.snapshot?.devices.find((d) => d.id === id);
}

export const MAX_LOGS = 1000;

export function pushLog(line: LogLine): void {
  const logs = state.logs;
  if (logs.length && logs[logs.length - 1].id >= line.id) return;
  logs.push(line);
  if (logs.length > MAX_LOGS) logs.splice(0, logs.length - MAX_LOGS);
  update({ logs });
}

export function runningTypes(): Set<ScanType> {
  const s = new Set<ScanType>();
  for (const ev of state.scans.values()) if (ev.status === 'running') s.add(ev.type);
  for (const r of state.snapshot?.scans.running ?? []) s.add(r.type);
  return s;
}

/** Expands or collapses a compose group on the map and in the table. */
export function toggleGroup(id: string, open?: boolean): void {
  const next = new Set(state.expanded);
  const want = open ?? !next.has(id);
  if (want === next.has(id)) return;
  if (want) next.add(id);
  else next.delete(id);
  saveExpanded(next);
  update({ expanded: next });
}

/** The structured topology view is the default: it reads like a homelab map. */
function readMode(): MapMode {
  try {
    return window.localStorage.getItem(MODE_KEY) === 'organic' ? 'organic' : 'topology';
  } catch {
    return 'topology';
  }
}

/** Both off by default: only current networks and active devices, without the Docker layer. */
function readFlag(key: string): boolean {
  try {
    return window.localStorage.getItem(key) === '1';
  } catch {
    return false;
  }
}

/** Changes a display filter remembered in this browser. */
function setFlag(key: string, filter: 'offline' | 'docker', on: boolean): void {
  try {
    window.localStorage.setItem(key, on ? '1' : '0');
  } catch {
    /* storage disabled */
  }
  update({ filters: { ...state.filters, [filter]: on } });
}

/** Shows or hides old networks and offline devices. */
export const setShowOffline = (on: boolean): void => setFlag(OFFLINE_KEY, 'offline', on);
/** Shows or hides containers and Docker networks on the map. */
export const setDockerLayer = (on: boolean): void => setFlag(DOCKER_KEY, 'docker', on);

export function setMapMode(mode: MapMode): void {
  try {
    window.localStorage.setItem(MODE_KEY, mode);
  } catch {
    /* storage disabled */
  }
  update({ mapMode: mode });
}
