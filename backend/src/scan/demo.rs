//! Simulated network for `DEMO=true`: no nmap, no Docker. Produces the same result
//! structures as the real scanners so the whole ingest pipeline is exercised.

use std::net::Ipv4Addr;

use ipnet::Ipv4Net;
use serde_json::json;

use super::{
    ContainerNet, ContainerObs, DeepHost, DeepResult, DockerNetwork, DockerResult, FastResult,
    HostObs, LocalIface, LocalInfo, OsGuess, Port, omada,
};

/// Tiny deterministic PRNG (xorshift64*), so tests can pin a seed.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    /// True with probability `p` (0..=1).
    fn chance(&mut self, p: f64) -> bool {
        (self.next() % 10_000) as f64 / 10_000.0 < p
    }
    fn pick(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
}

#[derive(Clone)]
struct DemoHost {
    ip: u8,
    mac: &'static str,
    vendor: &'static str,
    hostname: &'static str,
    ports: &'static [(u16, &'static str, &'static str)],
    os: Option<(&'static str, &'static str, i64)>,
    flaky: bool,
    online: bool,
}

#[derive(Clone)]
struct DemoCtr {
    name: &'static str,
    image: &'static str,
    nets: &'static [(&'static str, u8)],
    ports: &'static [(u16, &'static str, &'static str)],
    published: &'static [&'static str],
    host_mode: bool,
    running: bool,
    health: Option<&'static str>,
}

pub const SUBNET: &str = "10.10.20.0/24";
const SELF_IP: Ipv4Addr = Ipv4Addr::new(10, 10, 20, 5);

macro_rules! host {
    ($ip:expr, $mac:expr, $vendor:expr, $host:expr, [$($p:expr),*], $os:expr, $flaky:expr) => {
        DemoHost { ip: $ip, mac: $mac, vendor: $vendor, hostname: $host, ports: &[$($p),*], os: $os, flaky: $flaky, online: true }
    };
}

fn base_hosts() -> Vec<DemoHost> {
    vec![
        host!(
            1,
            "00:0d:b9:5a:10:01",
            "Deciso B.V.",
            "opnsense.home.lan",
            [
                (22, "ssh", "OpenSSH"),
                (53, "domain", "Unbound"),
                (80, "http", "lighttpd"),
                (443, "https", "lighttpd")
            ],
            Some(("FreeBSD 13.2 - 14.0", "FreeBSD", 96)),
            false
        ),
        host!(
            2,
            "50:3d:d1:20:00:02",
            "TP-Link Corporation Limited",
            "sw-omada-core",
            [(22, "ssh", "Dropbear sshd"), (443, "https", "Omada")],
            Some(("Linux 4.4", "Linux", 92)),
            false
        ),
        host!(
            3,
            "50:3d:d1:20:00:03",
            "TP-Link Corporation Limited",
            "eap-salon",
            [(22, "ssh", "Dropbear sshd"), (443, "https", "Omada EAP")],
            Some(("Linux 3.10 - 4.11", "Linux", 90)),
            false
        ),
        host!(
            10,
            "00:11:32:aa:bb:10",
            "Synology Incorporated",
            "nas.home.lan",
            [
                (22, "ssh", "OpenSSH"),
                (80, "http", "nginx"),
                (443, "https", "nginx"),
                (445, "microsoft-ds", "Samba smbd"),
                (5000, "http", "Synology DSM"),
                (5001, "https", "Synology DSM")
            ],
            Some(("Linux 4.4", "Linux", 97)),
            false
        ),
        host!(
            20,
            "00:1b:a9:77:88:20",
            "Brother Industries",
            "brother-hl-l2350",
            [
                (80, "http", "Debut embedded httpd"),
                (443, "https", "Debut embedded httpd"),
                (515, "printer", ""),
                (631, "ipp", "CUPS"),
                (9100, "jetdirect", "")
            ],
            Some(("Brother HL printer", "embedded", 93)),
            false
        ),
        host!(
            30,
            "a4:83:e7:30:00:30",
            "Apple",
            "iphone-awa",
            [(62078, "iphone-sync", "")],
            Some(("Apple iOS 17", "iOS", 91)),
            true
        ),
        host!(
            31,
            "8c:79:f5:31:00:31",
            "Samsung Electronics",
            "galaxy-s24",
            [],
            Some(("Android 14", "Android", 88)),
            true
        ),
        host!(
            32,
            "64:cc:2e:32:00:32",
            "Xiaomi Communications",
            "redmi-note-13",
            [],
            Some(("Android 13", "Android", 85)),
            true
        ),
        host!(
            40,
            "d4:81:d7:40:00:40",
            "Dell Inc.",
            "pc-bureau",
            [
                (135, "msrpc", "Microsoft Windows RPC"),
                (139, "netbios-ssn", ""),
                (445, "microsoft-ds", ""),
                (3389, "ms-wbt-server", "Microsoft Terminal Services")
            ],
            Some(("Microsoft Windows 11 22H2", "Windows", 96)),
            true
        ),
        host!(
            41,
            "3c:22:fb:41:00:41",
            "Apple",
            "macbook-air",
            [(22, "ssh", "OpenSSH"), (5000, "rtsp", "AirTunes")],
            Some(("Apple macOS 14 (Sonoma)", "Mac OS X", 94)),
            true
        ),
        host!(
            50,
            "d8:3a:dd:50:00:50",
            "Raspberry Pi Trading Ltd",
            "pihole",
            [
                (22, "ssh", "OpenSSH"),
                (53, "domain", "dnsmasq"),
                (80, "http", "lighttpd")
            ],
            Some(("Linux 6.1", "Linux", 97)),
            false
        ),
        host!(
            60,
            "24:0a:c4:60:00:60",
            "Espressif Inc.",
            "esp-salon-temp",
            [(80, "http", "ESPHome")],
            Some(("lwIP", "embedded", 80)),
            false
        ),
        host!(
            61,
            "24:0a:c4:61:00:61",
            "Espressif Inc.",
            "esp-arrosage",
            [(80, "http", "ESPHome")],
            Some(("lwIP", "embedded", 80)),
            true
        ),
    ]
}

fn pool_hosts() -> Vec<DemoHost> {
    vec![
        host!(
            70,
            "f4:f5:d8:70:00:70",
            "Google",
            "chromecast-salon",
            [(8008, "http", ""), (8009, "ajp13", "")],
            Some(("Linux 4.9", "Linux", 89)),
            false
        ),
        host!(
            71,
            "fc:03:9f:71:00:71",
            "Samsung Electronics",
            "tv-samsung",
            [(1900, "upnp", ""), (8001, "http", ""), (8009, "ajp13", "")],
            Some(("Tizen 7", "Linux", 84)),
            false
        ),
        host!(
            72,
            "44:17:93:72:00:72",
            "Shelly",
            "shelly-plug-bureau",
            [(80, "http", "Shelly")],
            None,
            false
        ),
        host!(
            73,
            "bc:ba:c2:73:00:73",
            "Hikvision",
            "cam-entree",
            [(80, "http", "Hikvision"), (554, "rtsp", "Hikvision RTSP")],
            Some(("Linux 3.0", "Linux", 90)),
            false
        ),
        host!(
            74,
            "a4:83:e7:74:00:74",
            "Apple",
            "ipad-maison",
            [],
            Some(("Apple iPadOS 17", "iOS", 88)),
            true
        ),
    ]
}

fn containers() -> Vec<DemoCtr> {
    let c = |name, image, nets, ports, published, host_mode| DemoCtr {
        name,
        image,
        nets,
        ports,
        published,
        host_mode,
        running: true,
        health: None,
    };
    vec![
        c(
            "caddy",
            "caddy:2.10",
            &[("proxy", 2), ("bridge", 2)][..],
            &[(80, "http", "Caddy"), (443, "https", "Caddy")][..],
            &["0.0.0.0:80->80/tcp", "0.0.0.0:443->443/tcp"][..],
            false,
        ),
        c(
            "adguard",
            "adguard/adguardhome:v0.107",
            &[("bridge", 3), ("proxy", 3)][..],
            &[
                (53, "domain", "AdGuard Home"),
                (3000, "http", "AdGuard Home"),
            ][..],
            &["0.0.0.0:53->53/udp"][..],
            false,
        ),
        c(
            "portainer",
            "portainer/portainer-ce:2.27",
            &[("bridge", 4)][..],
            &[(9443, "https", "Portainer")][..],
            &["0.0.0.0:9443->9443/tcp"][..],
            false,
        ),
        c(
            "grafana",
            "grafana/grafana:12.3",
            &[("proxy", 5), ("monitoring", 5)][..],
            &[(3000, "http", "Grafana")][..],
            &[][..],
            false,
        ),
        c(
            "prometheus",
            "prom/prometheus:v3.8",
            &[("monitoring", 6), ("proxy", 6)][..],
            &[(9090, "http", "Prometheus")][..],
            &[][..],
            false,
        ),
        c(
            "node-exporter",
            "prom/node-exporter:v1.10",
            &[("monitoring", 7)][..],
            &[(9100, "http", "Node Exporter")][..],
            &[][..],
            false,
        ),
        c(
            "homeassistant",
            "ghcr.io/home-assistant/home-assistant:2026.12",
            &[][..],
            &[(8123, "http", "Home Assistant")][..],
            &[][..],
            true,
        ),
        c(
            "omada-controller",
            "mbentley/omada-controller:5.15",
            &[("bridge", 9), ("proxy", 9), ("monitoring", 9)][..],
            &[
                (8043, "https", "Omada Controller"),
                (8088, "http", "Omada Controller"),
            ][..],
            &["0.0.0.0:8043->8043/tcp"][..],
            false,
        ),
        // Stopped: its host port is taken by Constellation itself (a port conflict to show).
        DemoCtr {
            running: false,
            ..c(
                "uptime-kuma",
                "louislam/uptime-kuma:1",
                &[("monitoring", 10)][..],
                &[(3001, "http", "Uptime Kuma")][..],
                &["0.0.0.0:8080->3001/tcp"][..],
                false,
            )
        },
    ]
}

/// Simulated output of a container: `tail` past lines, then one line every two seconds while
/// `follow` is set. Lines are made up from the container's role; nothing is read anywhere.
pub fn container_logs(
    name: String,
    tail: usize,
    follow: bool,
) -> impl futures_util::Stream<Item = super::docker::LogLine> + Send + 'static {
    use futures_util::{StreamExt, stream};
    let line = move |name: &str, i: u64, ts: i64| {
        let msgs: &[(&str, &str)] = match name {
            "caddy" => &[
                (
                    "stdout",
                    r#"{"level":"info","logger":"http.log.access","msg":"handled request","status":200,"duration":0.0021}"#,
                ),
                (
                    "stdout",
                    r#"{"level":"info","logger":"tls","msg":"certificate is valid","remaining":5356800}"#,
                ),
            ],
            "grafana" => &[
                (
                    "stdout",
                    "logger=context t=now level=info msg=\"Request Completed\" method=GET path=/api/health status=200",
                ),
                (
                    "stdout",
                    "logger=cleanup level=info msg=\"Completed cleanup jobs\" duration=4.2ms",
                ),
            ],
            "prometheus" => &[
                (
                    "stdout",
                    "level=INFO source=head.go msg=\"Head GC completed\" duration=3.1ms",
                ),
                (
                    "stderr",
                    "level=WARN source=scrape.go msg=\"Scrape failed\" target=http://10.10.20.61:80/metrics err=\"context deadline exceeded\"",
                ),
            ],
            "adguard" => &[
                (
                    "stdout",
                    "[info] dnsproxy: upstream 9.9.9.9:53 answered in 14ms",
                ),
                ("stdout", "[info] filtering: 3 rules updated"),
            ],
            _ => &[
                ("stdout", "INFO service healthy"),
                ("stderr", "WARN slow request (812 ms)"),
            ],
        };
        let (stream, text) = msgs[(i as usize) % msgs.len()];
        let secs = ts.rem_euclid(86_400);
        super::docker::LogLine {
            ts: Some(format!(
                "{}T{:02}:{:02}:{:02}Z",
                crate::store::iso_date(ts),
                secs / 3600,
                (secs / 60) % 60,
                secs % 60
            )),
            stream,
            text: format!("{text} #{i}"),
        }
    };
    let now = crate::store::now();
    let n = name.clone();
    let past: Vec<_> = (0..tail.min(200) as u64)
        .map(|i| line(&n, i, now - 7 * (tail.min(200) as i64 - i as i64)))
        .collect();
    let start = tail.min(200) as u64;
    let live = stream::unfold(start, move |i| {
        let name = name.clone();
        async move {
            if !follow {
                return None;
            }
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            Some((line(&name, i, crate::store::now()), i + 1))
        }
    });
    stream::iter(past).chain(live)
}

/// Labels of the simulated containers: Traefik routes behind the proxy, dockpeek-style display
/// labels on the others.
fn demo_labels(name: &str) -> std::collections::HashMap<String, String> {
    let pairs: &[(&str, &str)] = match name {
        "grafana" => &[
            ("traefik.enable", "true"),
            (
                "traefik.http.routers.grafana.rule",
                "Host(`grafana.home.lan`)",
            ),
            ("traefik.http.routers.grafana.entrypoints", "websecure"),
            ("constellation.tags", "monitoring"),
        ],
        "prometheus" => &[
            (
                "traefik.http.routers.prom.rule",
                "Host(`prometheus.home.lan`)",
            ),
            ("traefik.http.routers.prom.tls", "true"),
            ("constellation.tags", "monitoring"),
        ],
        "portainer" => &[("dockpeek.https", "9443"), ("dockpeek.tags", "admin")],
        "adguard" => &[
            ("dockpeek.link", "https://adguard.home.lan"),
            ("dockpeek.ports", "3000"),
            ("dockpeek.tags", "dns,réseau"),
        ],
        "omada-controller" => &[
            ("constellation.https", "8043"),
            ("constellation.tags", "réseau"),
        ],
        _ => &[],
    };
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

const DOCKER_NETS: &[(&str, [u8; 2])] = &[
    ("bridge", [172, 17]),
    ("proxy", [172, 20]),
    ("monitoring", [172, 21]),
];

fn ctr_ip(net: &str, host: u8) -> Option<Ipv4Addr> {
    DOCKER_NETS
        .iter()
        .find(|(n, _)| *n == net)
        .map(|(_, p)| Ipv4Addr::new(p[0], p[1], 0, host))
}

fn ports(ps: &[(u16, &str, &str)]) -> Vec<Port> {
    ps.iter()
        .map(|(port, svc, product)| Port {
            port: *port,
            proto: if *port == 53 {
                "udp".into()
            } else {
                "tcp".into()
            },
            service: Some(svc.to_string()),
            product: (!product.is_empty()).then(|| product.to_string()),
            version: None,
        })
        .collect()
}

pub struct DemoNet {
    rng: Rng,
    hosts: Vec<DemoHost>,
    pool: Vec<DemoHost>,
    containers: Vec<DemoCtr>,
    ticks: u64,
    /// Simulated container actions: stopped remote containers and updated images,
    /// by (Docker host key, container name).
    stopped: std::collections::HashSet<(String, String)>,
    updated: std::collections::HashSet<(String, String)>,
}

impl DemoNet {
    pub fn new(seed: u64) -> Self {
        Self {
            rng: Rng(seed | 1),
            hosts: base_hosts(),
            pool: pool_hosts(),
            containers: containers(),
            ticks: 0,
            stopped: Default::default(),
            updated: Default::default(),
        }
    }

    /// What the simulated devices announce over mDNS and SSDP (online hosts only).
    pub fn announcements(&self) -> Vec<crate::observe::AnnounceObs> {
        use crate::observe::{AnnounceObs, AnnounceProto};
        let mut out = Vec::new();
        let mut push =
            |ip: Ipv4Addr, proto, service: &str, instance: &str, fields: &[(&str, &str)]| {
                out.push(AnnounceObs {
                    ip,
                    proto,
                    service: service.into(),
                    instance: instance.into(),
                    fields: fields
                        .iter()
                        .map(|(k, v)| (k.to_string(), v.to_string()))
                        .collect(),
                });
            };
        const MDNS: AnnounceProto = AnnounceProto::Mdns;
        const SSDP: AnnounceProto = AnnounceProto::Ssdp;
        for h in self.hosts.iter().filter(|h| h.online) {
            let ip = Ipv4Addr::new(10, 10, 20, h.ip);
            let name = h.hostname.split('.').next().unwrap_or(h.hostname);
            match name {
                "opnsense" => push(
                    ip,
                    SSDP,
                    "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
                    "6b2a8e1c-0d4f-4b8e-9a51-000db95a1001",
                    &[
                        ("server", "FreeBSD/14.0 UPnP/1.1 MiniUPnPd/2.3.3"),
                        ("friendly_name", "OPNsense router"),
                        ("manufacturer", "OPNsense"),
                        ("model_name", "MiniUPnPd"),
                    ],
                ),
                "nas" => {
                    push(
                        ip,
                        MDNS,
                        "_smb._tcp",
                        "nas",
                        &[("port", "445"), ("host", "nas")],
                    );
                    push(
                        ip,
                        MDNS,
                        "_http._tcp",
                        "nas",
                        &[("port", "5000"), ("host", "nas")],
                    );
                    push(ip, MDNS, "_device-info._tcp", "nas", &[("model", "Xserve")]);
                    push(
                        ip,
                        SSDP,
                        "urn:schemas-upnp-org:device:Basic:1",
                        "73796e6f-6c6f-6779-0011-3211aabb10",
                        &[
                            ("server", "Synology/DSM/10.10.20.10"),
                            ("friendly_name", "nas (DS920+)"),
                            ("manufacturer", "Synology"),
                            ("model_name", "DS920+"),
                        ],
                    );
                }
                "brother-hl-l2350" => {
                    let model = "Brother HL-L2350DW series";
                    push(
                        ip,
                        MDNS,
                        "_ipp._tcp",
                        model,
                        &[
                            ("port", "631"),
                            ("host", "BRW001BA97788"),
                            ("ty", model),
                            ("product", "(Brother HL-L2350DW series)"),
                            ("usb_mfg", "Brother"),
                            ("usb_mdl", "HL-L2350DW series"),
                        ],
                    );
                    push(
                        ip,
                        MDNS,
                        "_pdl-datastream._tcp",
                        model,
                        &[("port", "9100"), ("ty", model)],
                    );
                }
                "iphone-awa" => {
                    push(ip, MDNS, "_companion-link._tcp", "iPhone de Awa", &[]);
                    push(
                        ip,
                        MDNS,
                        "_device-info._tcp",
                        "iPhone-de-Awa",
                        &[("model", "iPhone15,2")],
                    );
                }
                "ipad-maison" => {
                    push(ip, MDNS, "_companion-link._tcp", "iPad de la maison", &[]);
                    push(
                        ip,
                        MDNS,
                        "_device-info._tcp",
                        "iPad-maison",
                        &[("model", "iPad13,18")],
                    );
                }
                "macbook-air" => {
                    push(
                        ip,
                        MDNS,
                        "_airplay._tcp",
                        "MacBook Air",
                        &[("model", "Mac14,2")],
                    );
                    push(ip, MDNS, "_smb._tcp", "MacBook Air", &[("port", "445")]);
                    push(
                        ip,
                        MDNS,
                        "_device-info._tcp",
                        "MacBook-Air",
                        &[("model", "Mac14,2")],
                    );
                }
                "esp-salon-temp" | "esp-arrosage" => push(
                    ip,
                    MDNS,
                    "_esphomelib._tcp",
                    name,
                    &[("port", "6053"), ("host", name)],
                ),
                "chromecast-salon" => push(
                    ip,
                    MDNS,
                    "_googlecast._tcp",
                    "Chromecast-6f1c2b9a8d7e4f30",
                    &[("port", "8009"), ("fn", "TV salon"), ("md", "Chromecast")],
                ),
                "tv-samsung" => {
                    push(
                        ip,
                        SSDP,
                        "urn:schemas-upnp-org:device:MediaRenderer:1",
                        "0a1b2c3d-0071-1000-b000-fc039f710071",
                        &[
                            ("server", "SHP, UPnP/1.0, Samsung UPnP SDK/1.0"),
                            ("friendly_name", "[TV] Samsung Q80 Series (55)"),
                            ("manufacturer", "Samsung Electronics"),
                            ("model_name", "QE55Q80C"),
                        ],
                    );
                    push(ip, MDNS, "_airplay._tcp", "Samsung Q80 Series (55)", &[]);
                }
                "shelly-plug-bureau" => {
                    push(
                        ip,
                        MDNS,
                        "_http._tcp",
                        "shellyplugs-bureau",
                        &[("port", "80")],
                    );
                }
                _ => {}
            }
        }
        out
    }

    /// What the web probes would read on the simulated network: page titles and, over TLS,
    /// certificates (some self-signed, a few close to expiry).
    pub fn web(&self, targets: &[super::probes::WebTarget]) -> Vec<crate::observe::Observation> {
        use crate::observe::{CertObs, Observation, WebObs};
        let now = crate::store::now();
        let mut out = Vec::new();
        for t in targets {
            let host = self
                .hosts
                .iter()
                .find(|h| h.online && Ipv4Addr::new(10, 10, 20, h.ip) == t.ip)
                .map(|h| (h.hostname, h.ports));
            let ctr = self
                .containers
                .iter()
                .find(|c| c.running && c.nets.iter().any(|(n, hst)| ctr_ip(n, *hst) == Some(t.ip)))
                .map(|c| (c.name, c.ports));
            let Some((full, ports)) = host.or(ctr) else {
                continue;
            };
            let name = full.split('.').next().unwrap_or(full);
            let product = ports
                .iter()
                .find(|p| p.0 == t.port)
                .map(|p| p.2)
                .unwrap_or("");
            let title = match (name, product) {
                ("opnsense", _) => Some("Login | OPNsense".to_string()),
                ("pihole", _) => Some("Pi-hole Admin Console".to_string()),
                (_, "Synology DSM") => Some(format!("{name} - Synology DiskStation")),
                (_, "Omada" | "Omada EAP") => Some("Omada".to_string()),
                (_, "") | (_, "nginx" | "lighttpd") => None,
                (_, p) => Some(p.to_string()),
            };
            if t.tls {
                let (days, issuer, issuer_o, self_signed) = match name {
                    "opnsense" => (5, None, None, true),
                    "nas" => (21, None, None, true),
                    "caddy" => (62, Some("R11"), Some("Let's Encrypt"), false),
                    "omada-controller" => (3650, None, None, true),
                    _ => (365, None, None, true),
                };
                let cn = format!("{name}.home.lan");
                out.push(Observation::TlsCert(CertObs {
                    ip: t.ip,
                    port: t.port,
                    cert: super::x509::CertInfo {
                        subject_cn: Some(cn.clone()),
                        subject_o: None,
                        issuer_cn: Some(issuer.map(String::from).unwrap_or_else(|| cn.clone())),
                        issuer_o: issuer_o.map(String::from),
                        san: vec![cn, t.ip.to_string()],
                        not_before: now - 300 * 86_400,
                        not_after: now + days * 86_400,
                        self_signed,
                        sha256: format!(
                            "{:064x}",
                            u64::from(t.port) * 7919 + u64::from(t.ip.octets()[3])
                        ),
                    },
                }));
            }
            out.push(Observation::WebPage(WebObs {
                ip: t.ip,
                port: t.port,
                tls: t.tls,
                status: 200,
                title,
                server: (!product.is_empty()).then(|| product.to_string()),
                favicon_mmh3: None,
            }));
        }
        out
    }

    pub fn local(&self) -> LocalInfo {
        LocalInfo {
            hostname: Some("constellation-pi".into()),
            ifaces: vec![LocalIface {
                name: "eth0".into(),
                ip: SELF_IP,
                prefix: 24,
                mac: Some("d8:3a:dd:00:00:05".into()),
            }],
            all_ips: vec![
                SELF_IP,
                Ipv4Addr::new(172, 17, 0, 1),
                Ipv4Addr::new(172, 20, 0, 1),
                Ipv4Addr::new(172, 21, 0, 1),
            ],
            gateway: Some(Ipv4Addr::new(10, 10, 20, 1)),
        }
    }

    pub fn subnet() -> Ipv4Net {
        Ipv4Net::new(Ipv4Addr::new(10, 10, 20, 0), 24).unwrap_or_default()
    }

    /// What an Omada controller would report: the core switch hangs from the gateway, the
    /// access point from switch port 8, phones and IoT on Wi-Fi, the rest on switch ports.
    fn l2(&mut self) -> Vec<omada::L2Info> {
        const WIFI: &[&str] = &[
            "iphone-awa",
            "galaxy-s24",
            "redmi-note-13",
            "macbook-air",
            "esp-salon-temp",
            "esp-arrosage",
            "chromecast-salon",
            "ipad-maison",
            "shelly-plug-bureau",
        ];
        let mac_of = |name: &str, hosts: &[DemoHost]| {
            hosts
                .iter()
                .find(|h| h.hostname == name)
                .map(|h| h.mac.to_string())
        };
        let (gw, sw, ap) = (
            mac_of("opnsense.home.lan", &self.hosts),
            mac_of("sw-omada-core", &self.hosts),
            mac_of("eap-salon", &self.hosts),
        );
        let read_at = Some(crate::store::now());
        // Steady throughput (bit/s) that depends only on the device.
        let traffic = |h: &DemoHost| {
            let n = i64::from(h.ip);
            let (down, up) = match h.hostname {
                "nas.home.lan" => (212_000_000, 46_000_000),
                n if n.starts_with("esp") || n.starts_with("shelly") => (4_000, 9_000),
                _ => (n * 7919 % 260 * 100_000, n * 104_729 % 60 * 100_000),
            };
            omada::Traffic {
                down: h.online.then_some(down),
                up: h.online.then_some(up),
                ..omada::Traffic::default()
            }
        };
        let mut out = Vec::new();
        let mut ports = Vec::new();
        let mut next_port = 0;
        for h in &self.hosts {
            let base = omada::L2Info {
                mac: h.mac.to_string(),
                ip: Some(Ipv4Addr::new(10, 10, 20, h.ip)),
                name: Some(h.hostname.to_string()),
                role: "client".into(),
                model: None,
                uplink_mac: None,
                uplink_name: None,
                uplink_port: None,
                ssid: None,
                wireless: false,
                signal: None,
                rssi: None,
                vlan: Some(1),
                clients: None,
                online: h.online,
                site: "Maison".into(),
                detail: omada::Detail {
                    uptime: Some(3600 * (5 + i64::from(h.ip) * 7)),
                    traffic: traffic(h),
                    read_at,
                    ..omada::Detail::default()
                },
            };
            let e = match h.hostname {
                "opnsense.home.lan" => continue,
                "sw-omada-core" => omada::L2Info {
                    role: "switch".into(),
                    model: Some("SG2428P v5".into()),
                    uplink_mac: gw.clone(),
                    uplink_name: Some("opnsense".into()),
                    clients: Some(9),
                    detail: omada::Detail {
                        firmware: Some("5.0.14".into()),
                        cpu: Some(12),
                        mem: Some(46),
                        traffic: omada::Traffic::default(),
                        ..base.detail.clone()
                    },
                    ..base
                },
                "eap-salon" => omada::L2Info {
                    role: "ap".into(),
                    model: Some("EAP650 v1".into()),
                    uplink_mac: sw.clone(),
                    uplink_name: Some("sw-omada-core".into()),
                    uplink_port: Some("8".into()),
                    clients: Some(WIFI.len() as i64),
                    detail: omada::Detail {
                        firmware: Some("1.0.9".into()),
                        upgrade: Some(true),
                        cpu: Some(9),
                        mem: Some(52),
                        traffic: omada::Traffic::default(),
                        radios: vec![
                            omada::Radio {
                                band: "2,4 GHz",
                                channel: Some("6".into()),
                                width: Some("20MHz".into()),
                                power: Some(20),
                                busy: Some(71),
                                interference: Some(48),
                            },
                            omada::Radio {
                                band: "5 GHz",
                                channel: Some("36".into()),
                                width: Some("80MHz".into()),
                                power: Some(23),
                                busy: Some(18),
                                interference: Some(4),
                            },
                        ],
                        ..base.detail.clone()
                    },
                    ..base
                },
                n if WIFI.contains(&n) => {
                    let signal = 35 + self.rng.pick(60) as i64;
                    omada::L2Info {
                        uplink_mac: ap.clone(),
                        uplink_name: Some("eap-salon".into()),
                        ssid: Some(
                            if n.starts_with("esp") || n.starts_with("shelly") {
                                "Maison-IoT"
                            } else {
                                "Maison"
                            }
                            .into(),
                        ),
                        wireless: true,
                        signal: Some(signal),
                        rssi: Some(-95 + signal / 2),
                        vlan: Some(if n.starts_with("esp") || n.starts_with("shelly") {
                            20
                        } else {
                            1
                        }),
                        detail: omada::Detail {
                            band: Some(if n.starts_with("esp") || n.starts_with("shelly") {
                                "2,4 GHz"
                            } else {
                                "5 GHz"
                            }),
                            ..base.detail.clone()
                        },
                        ..base
                    }
                }
                _ => {
                    // Port 8 powers the access point, the last one goes to the gateway.
                    next_port += if next_port == 7 { 2 } else { 1 };
                    omada::L2Info {
                        uplink_mac: sw.clone(),
                        uplink_name: Some("sw-omada-core".into()),
                        uplink_port: Some(next_port.to_string()),
                        ..base
                    }
                }
            };
            if let Some(port) = e.uplink_port.as_ref().and_then(|p| p.parse().ok()) {
                ports.push(omada::PortInfo {
                    port,
                    link: Some(e.online),
                    speed: e.online.then_some(1000),
                    poe: (e.role == "ap" && e.online).then_some(8.6),
                    traffic: e.detail.traffic.clone(),
                    ..omada::PortInfo::default()
                });
            }
            out.push(e);
        }
        let total = |wifi_only: bool| {
            let sum = |f: fn(&omada::Traffic) -> Option<i64>| {
                out.iter()
                    .filter(|e| e.wireless || !wifi_only)
                    .filter_map(|e| f(&e.detail.traffic))
                    .sum()
            };
            omada::Traffic {
                down: Some(sum(|t| t.down)),
                up: Some(sum(|t| t.up)),
                ..omada::Traffic::default()
            }
        };
        let (all, wifi) = (total(false), total(true));
        if let Some(p) = ports.iter_mut().find(|p| p.poe.is_some()) {
            p.traffic = wifi;
        }
        if let Some(e) = out.iter_mut().find(|e| e.role == "switch") {
            for port in 1..=28 {
                if ports.iter().all(|p| p.port != port) {
                    ports.push(omada::PortInfo {
                        port,
                        link: Some(port == 28),
                        speed: (port == 28).then_some(1000),
                        ..omada::PortInfo::default()
                    });
                }
            }
            ports.sort_by_key(|p| p.port);
            e.detail.ports = ports;
            e.detail.traffic = all;
        }
        out
    }

    /// Addresses of the simulated hosts that are up, for the simulated capture.
    pub fn traffic_hosts(&self) -> Vec<Ipv4Addr> {
        self.hosts
            .iter()
            .filter(|h| h.online)
            .map(|h| Ipv4Addr::new(10, 10, 20, h.ip))
            .chain(std::iter::once(SELF_IP))
            .collect()
    }

    /// Discovery: a few flaky devices change state, a new one shows up now and then.
    pub fn fast(&mut self) -> FastResult {
        self.ticks += 1;
        if self.ticks > 1 {
            for i in 0..self.hosts.len() {
                if self.hosts[i].flaky && self.rng.chance(0.2) {
                    self.hosts[i].online = !self.hosts[i].online;
                }
            }
            if !self.pool.is_empty() && self.rng.chance(0.3) {
                let i = self.rng.pick(self.pool.len());
                self.hosts.push(self.pool.remove(i));
            }
        }
        // Simulated round-trip time: a stable base per host plus some jitter.
        let jitter: Vec<u32> = (0..self.hosts.len())
            .map(|_| (self.rng.next() % 900) as u32)
            .collect();
        let hosts = self
            .hosts
            .iter()
            .zip(jitter)
            .filter(|(h, _)| h.online)
            .map(|(h, j)| HostObs {
                ip: Ipv4Addr::new(10, 10, 20, h.ip),
                mac: Some(h.mac.to_string()),
                vendor: Some(h.vendor.to_string()),
                hostname: Some(h.hostname.to_string()),
                rtt_us: Some(400 + (h.ip as u32 * 977) % 6000 + j + if h.flaky { 9000 } else { 0 }),
            })
            .chain(std::iter::once(HostObs {
                ip: SELF_IP,
                mac: None,
                vendor: None,
                hostname: None,
                rtt_us: None,
            }))
            .collect();
        let l2 = self.l2();
        FastResult {
            subnets: vec![Self::subnet()],
            hosts,
            local: self.local(),
            l2,
            l2_ok: true,
        }
    }

    /// Ports and OS for the requested targets that are currently reachable.
    pub fn deep(&self, targets: &[Ipv4Addr]) -> DeepResult {
        let mut out = Vec::new();
        for t in targets {
            if let Some(h) = self
                .hosts
                .iter()
                .find(|h| h.online && Ipv4Addr::new(10, 10, 20, h.ip) == *t)
            {
                out.push(DeepHost {
                    obs: HostObs {
                        ip: *t,
                        mac: Some(h.mac.into()),
                        vendor: Some(h.vendor.into()),
                        hostname: Some(h.hostname.into()),
                        rtt_us: None,
                    },
                    ports: ports(h.ports),
                    os: h.os.map(|(n, f, a)| OsGuess {
                        name: n.into(),
                        family: Some(f.into()),
                        accuracy: Some(a),
                    }),
                });
                continue;
            }
            let ctr = self
                .containers
                .iter()
                .find(|c| c.running && c.nets.iter().any(|(n, hst)| ctr_ip(n, *hst) == Some(*t)));
            if let Some(c) = ctr {
                out.push(DeepHost {
                    obs: HostObs {
                        ip: *t,
                        mac: None,
                        vendor: None,
                        hostname: None,
                        rtt_us: None,
                    },
                    ports: ports(c.ports),
                    os: None,
                });
            }
        }
        DeepResult { hosts: out }
    }

    /// Docker: portainer gets stopped/started, Home Assistant flips health.
    /// Both simulated Docker daemons: this machine and the NAS.
    pub fn docker_hosts(&mut self) -> Vec<DockerResult> {
        let mut out = vec![self.docker(), remote_docker()];
        for r in &mut out {
            for c in &mut r.containers {
                let key = (r.host.key.clone(), c.name.clone());
                if self.stopped.contains(&key) {
                    c.status = "exited".into();
                    for n in &mut c.networks {
                        n.ip = None;
                        n.mac = None;
                    }
                }
                if self.updated.contains(&key) {
                    c.repo_digests = parse_image_digests(&c.image, &format!("{}+new", c.image));
                }
            }
        }
        out
    }

    /// Listening sockets of the simulated Constellation host (`/proc/net/*` in real mode).
    pub fn listeners(&self) -> Vec<super::listeners::Listener> {
        use super::listeners::Listener;
        let l = |proto: &str, port: u16, addrs: &[&str], process: &str, pid: u32| Listener {
            proto: proto.into(),
            port,
            addrs: addrs.iter().map(|s| s.to_string()).collect(),
            process: Some(process.into()),
            pid: Some(pid),
            local_only: addrs.iter().all(|a| *a == "127.0.0.1" || *a == "::1"),
        };
        let mut out = vec![
            l("tcp", 22, &["0.0.0.0", "::"], "sshd", 612),
            l("tcp", 631, &["127.0.0.1", "::1"], "cupsd", 701),
            l("tcp", 5432, &["127.0.0.1"], "postgres", 845),
            l("tcp", 8080, &["0.0.0.0", "::"], "constellation", 1032),
            l("udp", 123, &["0.0.0.0"], "chronyd", 590),
            l("udp", 5353, &["0.0.0.0"], "avahi-daemon", 577),
            l("udp", 41641, &["0.0.0.0", "::"], "tailscaled", 655),
        ];
        // docker-proxy holds the published ports of running containers.
        let mut pid = 2100;
        for c in self.containers.iter().filter(|c| c.running) {
            for p in c.published {
                let Some((host, rest)) = p.split_once("->") else {
                    continue;
                };
                let port = host.rsplit(':').next().and_then(|p| p.parse().ok());
                let proto = rest.rsplit('/').next().unwrap_or("tcp");
                if let Some(port) = port {
                    out.push(l(proto, port, &["0.0.0.0", "::"], "docker-proxy", pid));
                    pid += 1;
                }
            }
        }
        out.sort_by(|a, b| (a.port, &a.proto).cmp(&(b.port, &b.proto)));
        out
    }

    /// Simulated container action (`DOCKER_ACTIONS` in demo).
    pub fn act(
        &mut self,
        host_key: &str,
        name: &str,
        action: super::docker_actions::Action,
    ) -> anyhow::Result<()> {
        use super::docker_actions::Action;
        let key = (host_key.to_string(), name.to_string());
        let local = self.containers.iter_mut().find(|c| c.name == name);
        match (host_key, local) {
            ("local", Some(c)) => match action {
                Action::Start | Action::Restart => c.running = true,
                Action::Stop => c.running = false,
                Action::Update => {
                    c.running = true;
                    self.updated.insert(key);
                }
            },
            ("local", None) => anyhow::bail!("conteneur introuvable"),
            _ => match action {
                Action::Start | Action::Restart => {
                    self.stopped.remove(&key);
                }
                Action::Stop => {
                    self.stopped.insert(key);
                }
                Action::Update => {
                    self.stopped.remove(&key);
                    self.updated.insert(key);
                }
            },
        }
        Ok(())
    }

    pub fn docker(&mut self) -> DockerResult {
        for c in &mut self.containers {
            if c.name == "portainer" && self.rng.chance(0.15) {
                c.running = !c.running;
            }
            if c.name == "homeassistant" {
                c.health = Some(if self.rng.chance(0.2) {
                    "unhealthy"
                } else {
                    "healthy"
                });
            }
        }
        let networks = DOCKER_NETS
            .iter()
            .map(|(n, p)| DockerNetwork {
                name: n.to_string(),
                driver: Some("bridge".into()),
                cidr: Some(format!("{}.{}.0.0/16", p[0], p[1])),
                gateway: Some(format!("{}.{}.0.1", p[0], p[1])),
                internal: *n == "monitoring",
            })
            .chain([
                DockerNetwork {
                    name: "host".into(),
                    driver: Some("host".into()),
                    cidr: None,
                    gateway: None,
                    internal: false,
                },
                DockerNetwork {
                    name: "none".into(),
                    driver: Some("null".into()),
                    cidr: None,
                    gateway: None,
                    internal: false,
                },
            ])
            .collect();
        let containers = self
            .containers
            .iter()
            .enumerate()
            .map(|(i, c)| ContainerObs {
                name: c.name.into(),
                id: format!("{:012x}", 0x00c0_ffee_0000_u64 + i as u64),
                image: c.image.into(),
                status: if c.running {
                    "running".into()
                } else {
                    "exited".into()
                },
                health: c.health.map(String::from),
                network_mode: Some(if c.host_mode {
                    "host".into()
                } else {
                    "constellation_default".into()
                }),
                networks: c
                    .nets
                    .iter()
                    .filter_map(|(n, h)| {
                        let ip = ctr_ip(n, *h)?;
                        let o = ip.octets();
                        Some(ContainerNet {
                            network: n.to_string(),
                            ip: c.running.then(|| ip.to_string()),
                            ipv6: None,
                            mac: c.running.then(|| {
                                format!("02:42:{:02x}:{:02x}:{:02x}:{:02x}", o[0], o[1], o[2], o[3])
                            }),
                            gateway: Some(format!("{}.{}.0.1", o[0], o[1])),
                            aliases: vec![c.name.into()],
                        })
                    })
                    .collect(),
                os: Some("linux".into()),
                arch: Some("arm64".into()),
                base_image: None,
                compose_project: demo_project(c.name).map(String::from),
                compose_service: demo_project(c.name).map(|_| c.name.into()),
                published: if c.running {
                    c.published.iter().map(|s| s.to_string()).collect()
                } else {
                    Vec::new()
                },
                links: super::docker_labels::links(&demo_labels(c.name)),
                repo_digests: demo_repo_digests(c.image),
                exposed: c
                    .ports
                    .iter()
                    .flat_map(|(p, svc, _)| {
                        let mut v = vec![format!("{p}/tcp")];
                        if *svc == "domain" {
                            v.push(format!("{p}/udp"));
                        }
                        v
                    })
                    .collect(),
                bindings: c.published.iter().map(|s| s.to_string()).collect(),
                details: demo_details(c.name, c.host_mode, c.running),
            })
            .collect();
        DockerResult {
            host: crate::config::DockerHost::default(),
            info: json!({
                "name": "constellation-pi",
                "operating_system": "Debian GNU/Linux 12 (bookworm)",
                "kernel_version": "6.6.62+rpt-rpi-2712",
                "architecture": "aarch64",
                "ncpu": 4,
                "mem_total": 8_455_716_864_u64,
                "server_version": "29.1.2",
            }),
            networks,
            containers,
        }
    }
}

/// Simulated digest of an image, stable for a given text.
fn demo_digest(text: &str) -> String {
    use sha2::{Digest, Sha256};
    let hex: String = Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("sha256:{hex}")
}

/// `RepoDigests` of a simulated image, as `docker image inspect` writes them.
fn demo_repo_digests(image: &str) -> Vec<String> {
    parse_image_digests(image, image)
}

/// `RepoDigests` of `image` whose content is identified by `content`.
fn parse_image_digests(image: &str, content: &str) -> Vec<String> {
    match super::registry::parse_image(image) {
        Some(r) => vec![format!("{}@{}", r.name, demo_digest(content))],
        None => Vec::new(),
    }
}

/// What the registry of a simulated image would answer: a few images have a newer build.
pub fn demo_remote_digest(image: &str) -> String {
    let outdated = ["grafana/", "jellyfin/", "immich-app/", "portainer/"];
    if outdated.iter().any(|o| image.contains(o)) {
        demo_digest(&format!("{image}+new"))
    } else {
        demo_digest(image)
    }
}

/// Second simulated Docker daemon: the NAS, read through a socket proxy over TCP.
fn remote_docker() -> DockerResult {
    let host = crate::config::DockerHost {
        key: "h1".into(),
        url: "tcp://10.10.20.10:2375".into(),
        name: Some("nas".into()),
        public_hostname: None,
        primary: false,
    };
    let net = |name: &str, cidr: &str, gw: &str| DockerNetwork {
        name: name.into(),
        driver: Some("bridge".into()),
        cidr: Some(cidr.into()),
        gateway: Some(gw.into()),
        internal: false,
    };
    let ctr = |name: &str, image: &str, ip: u8, published: &[&str], labels: &[(&str, &str)]| {
        let labels: std::collections::HashMap<String, String> = labels
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        ContainerObs {
            name: name.into(),
            id: format!("{:012x}", 0x00da_7a00_0000_u64 + u64::from(ip)),
            image: image.into(),
            status: "running".into(),
            health: None,
            network_mode: Some("media".into()),
            networks: vec![ContainerNet {
                network: "media".into(),
                ip: Some(format!("172.30.0.{ip}")),
                ipv6: None,
                mac: Some(format!("02:42:ac:1e:00:{ip:02x}")),
                gateway: Some("172.30.0.1".into()),
                aliases: vec![name.into()],
            }],
            os: Some("linux".into()),
            arch: Some("amd64".into()),
            base_image: None,
            compose_project: Some("media".into()),
            compose_service: Some(name.into()),
            published: published.iter().map(|s| s.to_string()).collect(),
            details: demo_details(name, false, true),
            links: super::docker_labels::links(&labels),
            repo_digests: demo_repo_digests(image),
            exposed: published
                .iter()
                .filter_map(|p| p.split_once("->").map(|(_, c)| c.to_string()))
                .collect(),
            bindings: published.iter().map(|s| s.to_string()).collect(),
        }
    };
    DockerResult {
        host,
        info: json!({
            "name": "nas",
            "operating_system": "Synology DSM 7.2",
            "kernel_version": "4.4.302+",
            "architecture": "x86_64",
            "ncpu": 4,
            "mem_total": 8_254_455_808_u64,
            "server_version": "24.0.2",
        }),
        networks: vec![
            net("bridge", "172.17.0.0/16", "172.17.0.1"),
            net("media", "172.30.0.0/16", "172.30.0.1"),
        ],
        containers: vec![
            ctr(
                "jellyfin",
                "jellyfin/jellyfin:10.11",
                2,
                &["0.0.0.0:8096->8096/tcp"],
                &[("dockpeek.tags", "média")],
            ),
            ctr(
                "immich-server",
                "ghcr.io/immich-app/immich-server:v2.3",
                3,
                &["0.0.0.0:2283->2283/tcp"],
                &[("constellation.tags", "photos,média")],
            ),
            ctr(
                "qbittorrent",
                "lscr.io/linuxserver/qbittorrent:5.1",
                4,
                &[
                    "0.0.0.0:8080->8080/tcp",
                    "0.0.0.0:6881->6881/tcp",
                    "0.0.0.0:6882->6882/tcp",
                    "0.0.0.0:6883->6883/tcp",
                    "0.0.0.0:6884->6884/tcp",
                    "0.0.0.0:6885->6885/tcp",
                    "0.0.0.0:6881->6881/udp",
                ],
                &[("dockpeek.tags", "média")],
            ),
        ],
    }
}

/// Plausible `docker inspect` analysis for the simulated containers.
/// Compose project of a demo container (portainer runs standalone).
fn demo_project(name: &str) -> Option<&'static str> {
    match name {
        "grafana" | "prometheus" | "node-exporter" => Some("monitoring"),
        "caddy" | "adguard" => Some("reseau"),
        "homeassistant" => Some("domotique"),
        "omada-controller" => Some("omada"),
        _ => None,
    }
}

fn demo_details(name: &str, host_mode: bool, running: bool) -> serde_json::Value {
    let sock = name == "portainer";
    let mut risks = vec!["root_user"];
    if sock {
        risks.push("docker_socket");
    }
    if host_mode {
        risks.push("host_network");
    }
    let mut mounts = vec![serde_json::json!({
        "type": "volume", "source": format!("{name}_data"), "destination": "/data", "rw": true
    })];
    if sock {
        mounts.push(serde_json::json!({
            "type": "bind", "source": "/var/run/docker.sock",
            "destination": "/var/run/docker.sock", "rw": true
        }));
    }
    serde_json::json!({
        "started_at": if running { Some("2026-12-10T08:00:00Z") } else { None },
        "restart_count": 0,
        "restart_policy": "unless-stopped",
        "user": "root",
        "privileged": false,
        "read_only": false,
        "cap_add": [],
        "memory_limit": null,
        "cpu_limit": null,
        "mounts": mounts,
        "risks": risks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_matches_spec() {
        let mut d = DemoNet::new(42);
        let f = d.fast();
        assert_eq!(f.subnets[0].to_string(), SUBNET);
        assert_eq!(f.hosts.len(), 14); // 13 devices + self
        let dk = d.docker();
        assert_eq!(dk.containers.len(), 9);
        let multi = dk
            .containers
            .iter()
            .filter(|c| c.networks.len() >= 2)
            .count();
        assert!(multi >= 4);
        assert!(dk.containers.iter().any(|c| c.networks.len() == 3));
        let deep = d.deep(&[
            Ipv4Addr::new(10, 10, 20, 10),
            Ipv4Addr::new(172, 20, 0, 2),
            Ipv4Addr::new(10, 10, 20, 99),
        ]);
        assert_eq!(deep.hosts.len(), 2);
        assert_eq!(deep.hosts[0].ports.len(), 6);
    }

    #[test]
    fn evolves_over_time() {
        let mut d = DemoNet::new(7);
        let first = d.fast().hosts.len();
        let mut changed = false;
        for _ in 0..30 {
            if d.fast().hosts.len() != first {
                changed = true;
            }
        }
        assert!(changed);
        assert!(d.pool.len() < pool_hosts().len(), "new devices appear");
    }
}
