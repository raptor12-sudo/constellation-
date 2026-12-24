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
  /** Locally administered ("private") MAC: may rotate. */
  randomized: boolean;
}

export type Severity = 'info' | 'warning' | 'critical';

/** Live alerts on a device, computed by the backend alert engine. */
export interface Health {
  alert: Severity | null;
  security: Severity | null;
  unread: number;
}

export interface Alert {
  id: number;
  key: string;
  kind: string;
  severity: Severity;
  device_id: string | null;
  title: string;
  detail: string;
  first_ts: number;
  last_ts: number;
  status: 'open' | 'acked' | 'resolved';
  acked_ts: number | null;
  resolved_ts: number | null;
}

export interface AlertCounts {
  critical: number;
  warning: number;
  info: number;
  unread: number;
  /** Neither ignored nor waiting for the end of a maintenance. */
  active: number;
}

export interface NetworkPolicy {
  critical: boolean;
  dhcp_servers: string[];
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
  health: Health;
  services: WebService[];
  announcements: Announcement[];
  /** Image update check (containers, when enabled on the server). */
  update?: ImageCheck | null;
}

export interface ImageCheck {
  status: 'up_to_date' | 'available' | 'unknown' | 'error';
  local_digest: string | null;
  remote_digest: string | null;
  error: string | null;
  checked: number;
}

/** Optional server features (`IMAGE_UPDATE_CHECK`, `DOCKER_ACTIONS`). */
export interface Features {
  image_update_check: boolean;
  docker_actions: boolean;
  traffic_capture?: boolean;
  auth?: boolean;
  /** Newer release found by the last check. */
  update_available?: string | null;
  version?: string;
}

export type ContainerAction = 'start' | 'stop' | 'restart' | 'update';

/** A service the device announces on the LAN (mDNS / DNS-SD, SSDP / UPnP). */
export interface Announcement {
  proto: 'mdns' | 'ssdp';
  service: string;
  instance: string;
  fields: Record<string, string>;
  last_seen: number;
}

/** Certificate served by a device (read by the TLS probe). */
export interface Cert {
  subject: string | null;
  subject_org: string | null;
  issuer: string | null;
  issuer_org: string | null;
  san: string[];
  not_before: number;
  not_after: number;
  self_signed: boolean;
  sha256: string;
  last_seen: number;
}

/** A web endpoint of a device: landing page and, over TLS, its certificate. */
export interface WebService {
  port: number;
  tls: boolean;
  status: number | null;
  title: string | null;
  server: string | null;
  favicon_mmh3: number | null;
  last_seen: number;
  cert: Cert | null;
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
  policy: NetworkPolicy;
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
  features?: FeatureFlags | null;
}

/** Optional features, adjustable in the settings (environment values by default). */
export interface FeatureFlags {
  lan_discovery: boolean;
  image_update_check: boolean;
  docker_actions: boolean;
  traffic_capture?: boolean;
  update_check?: boolean;
}

export interface SettingsResponse extends Settings {
  detected_subnets: string[];
  env_defaults: Settings;
  docker_actions_locked: boolean;
}

export interface StateSnapshot {
  version: number;
  demo: boolean;
  devices: Device[];
  networks: Net[];
  stats: Stats;
  scans: { running: ScanRow[]; last: Partial<Record<ScanType, ScanRow>> };
  settings: Settings;
  alerts: AlertCounts;
  /** Devices in maintenance: id → end (Unix seconds). */
  maintenance: Record<string, number>;
  features?: Features;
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

/** `GET /api/monitoring`: availability and latency per host (backend store/monitor.rs). */
export interface Latency {
  last: number;
  avg: number;
  min: number;
  max: number;
  p95: number;
  samples: number;
}

export interface HostHealth {
  id: string;
  name: string | null;
  ip: string | null;
  status: string;
  uptime: number | null;
  observed: number;
  changes: number;
  last_change: number | null;
  latency: Latency | null;
  /** [bucket start (s), mean rtt (µs)] */
  series: [number, number][];
}

export interface MonitoringReport {
  from: number;
  to: number;
  scans: number;
  hosts: HostHealth[];
}

/** `GET /api/traffic`: passive capture statistics (backend scan/traffic.rs). */
export interface TrafficCount {
  packets: number;
  bytes: number;
}

export interface TrafficReport {
  enabled: boolean;
  running: boolean;
  iface: string | null;
  error: string | null;
  demo: boolean;
  since: number;
  total: TrafficCount;
  local: TrafficCount;
  protocols: (TrafficCount & { name: string; number: number })[];
  services: (TrafficCount & { proto: string; port: number })[];
  hosts: { ip: string; local: boolean; sent: TrafficCount; received: TrafficCount }[];
  flows: (TrafficCount & { client: string; server: string; proto: string; port: number | null; external: boolean; first: number; last: number })[];
  /** [minute start (ms), packets, bytes] */
  timeline: [number, number, number][];
  recent: { ts: number; src: string; sport: number | null; dst: string; dport: number | null; proto: string; len: number }[];
}

/** `GET /api/system/update` (backend update.rs). */
export interface NotesSection {
  version: string;
  lines: string[];
}

export interface UpdateStatus {
  current: string;
  latest: string | null;
  available: boolean;
  checked: number | null;
  check_error: string | null;
  notes: NotesSection[];
  current_notes: NotesSection | null;
  can_update: boolean;
  reason: string | null;
  auto_update: boolean | null;
  previous: boolean;
  job: { kind: 'update' | 'rollback'; from: string; to: string | null; started: number; state: 'running' | 'failed' | 'done'; log: string[] } | null;
  last: { kind: 'update' | 'rollback'; from: string; to: string; ok: boolean; ts: number } | null;
  command: string;
  repo: string;
  demo: boolean;
}

export interface NotifyChannel {
  enabled: boolean;
  url: string;
  topic: string;
  /** Input only: absent keeps the stored token, "" removes it. */
  token?: string | null;
  token_set: boolean;
}

export interface NotifyConfig {
  min_severity: Severity;
  on_resolve: boolean;
  link: string;
  ntfy: NotifyChannel;
  gotify: NotifyChannel;
  webhook: NotifyChannel;
}

export type NotifyKind = 'ntfy' | 'gotify' | 'webhook';

/** An open sign-in, as listed in the settings. */
export interface Session {
  id: string;
  created: number;
  last_seen: number;
  expires: number;
  ip: string;
  agent: string;
  current: boolean;
}
