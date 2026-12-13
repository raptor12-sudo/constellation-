// Mirrors of the backend DTOs (backend/src/store/query.rs, api/*).

export type ScanType = 'fast' | 'deep' | 'docker';
export type LogLevel = 'info' | 'warn' | 'error';

export interface Port {
  port: number;
  proto: string;
  service?: string | null;
  product?: string | null;
  version?: string | null;
}

export interface Iface {
  id: number;
  network_id: string;
  ip: string | null;
  ipv6: string | null;
  mac: string | null;
  vendor: string | null;
  iface: string | null;
  gateway: string | null;
  status: string;
  last_seen: number;
}

export interface Device {
  id: string;
  kind: 'host' | 'container';
  role: string | null;
  category: string | null;
  name: string | null;
  hostname: string | null;
  vendor: string | null;
  os: string | null;
  os_family: string | null;
  os_accuracy: number | null;
  image: string | null;
  status: string;
  ports: Port[];
  meta: Record<string, unknown>;
  first_seen: number;
  last_seen: number;
  deep_scanned: number | null;
  interfaces: Iface[];
  notes: Notes;
}

/** What the user wrote about a device; `approved: false` = new, not reviewed yet. */
export interface Notes {
  notes: string;
  tags: string[];
  owner: string;
  critical: boolean;
  approved: boolean;
}

export interface DeviceEvent {
  id: number;
  device_id: string;
  ts: number;
  kind: string;
  message: string;
  data: Record<string, unknown>;
}

export interface Net {
  id: string;
  kind: 'subnet' | 'docker';
  name: string | null;
  cidr: string | null;
  driver: string | null;
  gateway: string | null;
  meta: Record<string, unknown>;
  last_seen: number;
}

export interface Stats {
  devices: number;
  hosts: number;
  hosts_online: number;
  containers: number;
  containers_running: number;
  networks: number;
  interfaces: number;
  open_ports: number;
}

export interface ScanRow {
  id: number;
  type: ScanType;
  trigger: string;
  status: string;
  started: number;
  finished: number | null;
  summary: string | null;
  error: string | null;
}

export interface Settings {
  subnets: string[];
  intervals: Record<ScanType, number>;
  enabled: Record<ScanType, boolean>;
  deep_top_ports: number;
  deep_containers: boolean;
}

export interface SettingsResponse extends Settings {
  detected_subnets: string[];
  env_defaults: Settings;
}

export interface StateSnapshot {
  version: number;
  demo: boolean;
  devices: Device[];
  networks: Net[];
  stats: Stats;
  scans: { running: ScanRow[]; last: Partial<Record<ScanType, ScanRow>> };
  settings: Settings;
}

export interface LogLine {
  id: number;
  ts: number;
  level: LogLevel;
  source: string;
  message: string;
}

export interface ScanEvent {
  id: number;
  type: ScanType;
  status: string;
  progress?: [number, number];
}
