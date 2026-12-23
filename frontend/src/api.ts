import type { Severity, NotifyConfig, NotifyKind, UpdateStatus, MonitoringReport, ScanRow, TrafficReport, Alert, LogLine, NetworkPolicy, ScanType, Settings, SettingsResponse, StateSnapshot, DeviceEvent, Notes, ContainerAction } from './types';

const TOKEN_KEY = 'constellation.token';

export class ApiError extends Error {
  constructor(
    readonly status: number,
    message: string,
  ) {
    super(message);
  }
}

function storage(): Storage | null {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

export function getToken(): string | null {
  return storage()?.getItem(TOKEN_KEY) ?? null;
}

export function setToken(token: string | null): void {
  const s = storage();
  if (!s) return;
  if (token) s.setItem(TOKEN_KEY, token);
  else s.removeItem(TOKEN_KEY);
}

let onUnauthorized: () => void = () => {};
export function setUnauthorizedHandler(fn: () => void): void {
  onUnauthorized = fn;
}

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' };
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res: Response;
  try {
    res = await fetch(path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  } catch {
    throw new ApiError(0, 'Serveur injoignable');
  }
  if (res.status === 401 && !path.startsWith('/api/auth/login')) {
    setToken(null);
    onUnauthorized();
  }
  if (!res.ok) {
    let msg = `Erreur ${res.status}`;
    try {
      const j = (await res.json()) as { error?: string };
      if (j.error) msg = j.error;
    } catch {
      /* non-JSON error body */
    }
    throw new ApiError(res.status, msg);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const api = {
  authConfig: () => request<{ enabled: boolean }>('GET', '/api/auth/config'),
  login: (username: string, password: string) =>
    request<{ token: string; expires_at: number }>('POST', '/api/auth/login', { username, password }),
  me: () => request<{ username: string | null }>('GET', '/api/auth/me'),
  state: () => request<StateSnapshot>('GET', '/api/state'),
  startScan: (type: ScanType | 'all', targets?: string[]) =>
    request<{ scan_id: number }>('POST', '/api/scans', targets ? { type, targets } : { type }),
  logs: (limit = 300) => request<LogLine[]>('GET', `/api/logs?limit=${limit}`),
  forget: (id: string) => request<unknown>('DELETE', `/api/devices/${encodeURIComponent(id)}`),
  saveNotes: (id: string, n: Notes) => request<Notes>('PUT', `/api/devices/${encodeURIComponent(id)}/notes`, n),
  events: (id: string, limit = 100) => request<DeviceEvent[]>('GET', `/api/devices/${encodeURIComponent(id)}/events?limit=${limit}`),
  wake: (id: string) => request<{ sent: number; demo?: boolean }>('POST', `/api/devices/${encodeURIComponent(id)}/wake`),
  containerAction: (id: string, action: ContainerAction) => request<unknown>('POST', `/api/devices/${encodeURIComponent(id)}/action`, { action }),
  checkImages: () => request<{ checked: number }>('POST', '/api/images/check'),
  approveAll: () => request<{ approved: number }>('POST', '/api/devices/approve'),
  alerts: (all = false) => request<Alert[]>('GET', `/api/alerts${all ? '?all=true' : ''}`),
  /** Refused (409) if the alert is now worse than `seen`. */
  ackAlert: (id: number, seen: Severity) => request<{ ok: boolean }>('POST', `/api/alerts/${id}/ack?severity=${seen}`),
  restoreAlert: (id: number) => request<{ ok: boolean }>('POST', `/api/alerts/${id}/restore`),
  startMaintenance: (deviceId: string, hours: 1 | 4 | 24) => request<{ until: number }>('PUT', `/api/devices/${encodeURIComponent(deviceId)}/maintenance`, { hours }),
  stopMaintenance: (deviceId: string) => request<{ ok: boolean }>('DELETE', `/api/devices/${encodeURIComponent(deviceId)}/maintenance`),
  savePolicy: (networkId: string, p: NetworkPolicy) => request<NetworkPolicy>('PUT', `/api/networks/${encodeURIComponent(networkId)}/policy`, p),
  scans: (limit = 200) => request<ScanRow[]>('GET', `/api/scans?limit=${limit}`),
  monitoring: (hours = 24) => request<MonitoringReport>('GET', `/api/monitoring?hours=${hours}`),
  traffic: () => request<TrafficReport>('GET', '/api/traffic'),
  resetTraffic: () => request<unknown>('POST', '/api/traffic/reset'),
  notifications: () => request<NotifyConfig>('GET', '/api/notifications'),
  saveNotifications: (c: NotifyConfig) => request<NotifyConfig>('PUT', '/api/notifications', c),
  testNotification: (channel: NotifyKind, config: NotifyConfig) => request<null>('POST', '/api/notifications/test', { channel, config }),
  updateStatus: () => request<UpdateStatus>('GET', '/api/system/update'),
  checkUpdate: () => request<UpdateStatus>('POST', '/api/system/update/check'),
  applyUpdate: (kind: 'update' | 'rollback') => request<UpdateStatus>('POST', '/api/system/update/apply', { kind }),
  setAutoUpdate: (enabled: boolean) => request<UpdateStatus>('PUT', '/api/system/update/auto', { enabled }),
  settings: () => request<SettingsResponse>('GET', '/api/settings'),
  saveSettings: (s: Settings) => request<SettingsResponse>('PUT', '/api/settings', s),
  resetSettings: () => request<SettingsResponse>('POST', '/api/settings/reset'),
};

export type ExportFormat = 'csv' | 'json' | 'ssh';

/** Downloads an export with the auth header (a plain link could not carry it). */
export async function downloadExport(format: ExportFormat = 'csv'): Promise<void> {
  const headers: Record<string, string> = {};
  const token = getToken();
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(`/api/export?format=${format}`, { headers });
  if (!res.ok) throw new ApiError(res.status, `Erreur ${res.status}`);
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = format === 'ssh' ? 'constellation-ssh-config' : `constellation-${new Date().toISOString().slice(0, 10)}.${format}`;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
