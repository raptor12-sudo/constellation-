//! TP-Link Omada controller (software 5.x+, OC200/OC300): layer-2 view of the network.
//!
//! The controller knows what a ping sweep cannot: which switch port or access point each client
//! hangs from, its SSID and signal, and how switches and APs are chained to the gateway.
//! Constellation reads it with a **read-only (Viewer) account** through the controller's web API,
//! the one also used by the Home Assistant integration:
//!
//! - `GET  /api/info` → `omadacId`, `controllerVer` (no auth)
//! - `POST /{id}/api/v2/login` `{username,password}` → `token`, sent back as `Csrf-Token`
//!   (the session itself is a cookie)
//! - `GET  /{id}/api/v2/users/current` → `privilege.sites[] {name,key}`
//! - `GET  /{id}/api/v2/sites/{key}/devices` → gateways, switches, APs
//! - `GET  /{id}/api/v2/sites/{key}/topology` → `topologyArray` tree with `wiredUpInfo`
//! - clients: `GET /{id}/api/v2/sites/{key}/clients` (paged `currentPage`/`currentPageSize`),
//!   or from 6.2 `POST /openapi/v2/{id}/sites/{key}/clients` (paged `page`/`pageSize`)
//! - `GET  /{id}/api/v2/sites/{key}/{switches|eaps|gateways}/{mac}` → ports or radios of one
//!   piece of equipment
//!
//! Every answer is `{errorCode, msg, result}`; `errorCode != 0` is an error. Like other scanners,
//! this module never touches the database: it returns [`L2Info`] records.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use tokio::time::{Instant, timeout, timeout_at};

use super::normalize_mac;

const TIMEOUT: Duration = Duration::from_secs(20);
const PAGE: u64 = 500;
/// Upper bound on client pages, so a misbehaving controller cannot loop forever.
const MAX_PAGES: u64 = 40;
/// Equipment is read one by one: a few at a time, each briefly, and all of it within a budget, so
/// a slow controller never holds the scan. What was not read keeps its previous details.
// shortcut: past the budget, always the same equipment is left out; rotate if a site ever hits it.
const DETAIL_AT_ONCE: usize = 4;
const DETAIL_TIMEOUT: Duration = Duration::from_secs(8);
const DETAIL_BUDGET: Duration = Duration::from_secs(30);
/// No equipment has that many ports; bounds what a misbehaving controller can store.
const MAX_PORTS: usize = 128;

#[derive(Debug, Clone)]
pub struct OmadaConfig {
    pub url: String,
    pub username: String,
    pub password: String,
    /// Accept the controller's self-signed certificate (the usual case on a LAN).
    pub insecure_tls: bool,
}

impl OmadaConfig {
    /// Reads `OMADA_URL`, `OMADA_USERNAME`, `OMADA_PASSWORD`, `OMADA_INSECURE_TLS`.
    /// `None` when the integration is not configured.
    pub fn from_env() -> Option<Self> {
        let get = |k: &str| {
            std::env::var(k)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let url = get("OMADA_URL")?;
        let url = if url.contains("://") {
            url
        } else {
            format!("https://{url}")
        };
        Some(Self {
            url: url.trim_end_matches('/').to_string(),
            username: get("OMADA_USERNAME")?,
            password: get("OMADA_PASSWORD")?,
            insecure_tls: get("OMADA_INSECURE_TLS").is_none_or(|v| v != "false"),
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum OmadaError {
    #[error("adresse du contrôleur Omada invalide : {0}")]
    BadUrl(String),
    #[error("contrôleur Omada injoignable : {0}")]
    Http(#[from] reqwest::Error),
    #[error("contrôleur Omada : {0}")]
    Api(String),
    #[error("version du contrôleur Omada non prise en charge : {0} (5.1 ou plus requis)")]
    Version(String),
}

/// One network element as seen by the controller.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct L2Info {
    pub mac: String,
    #[serde(skip)]
    pub ip: Option<Ipv4Addr>,
    pub name: Option<String>,
    /// gateway | switch | ap | client
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Device this one is plugged into (switch, AP or gateway).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uplink_mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uplink_name: Option<String>,
    /// Port on the uplink device (switch port number or name).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uplink_port: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    pub wireless: bool,
    /// Signal quality 0–100 (wireless clients).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rssi: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vlan: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub clients: Option<i64>,
    pub online: bool,
    pub site: String,
    #[serde(flatten)]
    pub detail: Detail,
}

/// Everything here is optional: what the controller does not say is left out, never guessed.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct Detail {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firmware: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upgrade: Option<bool>,
    /// Seconds since start (equipment) or connection (client).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uptime: Option<i64>,
    /// Percent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cpu: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mem: Option<i64>,
    /// Wi-Fi band of a client.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub band: Option<&'static str>,
    /// Traffic of a client; equipment has it on its ports.
    #[serde(flatten)]
    pub traffic: Traffic,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ports: Vec<PortInfo>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub radios: Vec<Radio>,
    /// When the traffic, ports and radios were read. Absent: this scan could not read them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_at: Option<i64>,
}

/// Seen from the device: `down` goes to it (or, on a WAN port, comes from the Internet).
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct Traffic {
    /// Byte counters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub down_bytes: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up_bytes: Option<i64>,
    /// Average bit/s since the previous scan, worked out by `store::ingest`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub down: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub up: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, serde::Serialize)]
pub struct PortInfo {
    pub port: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<bool>,
    /// Mbit/s.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed: Option<i64>,
    /// Watts delivered.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub poe: Option<f64>,
    /// Blocked by the spanning tree (loop).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub blocked: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub wan: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub internet: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<Ipv4Addr>,
    #[serde(flatten)]
    pub traffic: Traffic,
}

#[derive(Debug, Clone, PartialEq, serde::Serialize)]
pub struct Radio {
    pub band: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<String>,
    /// dBm.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub power: Option<i64>,
    /// Share of the time the channel is busy (received, sent, interference), in percent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub busy: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interference: Option<i64>,
}

fn s(v: &Value, k: &str) -> Option<String> {
    v.get(k)
        .and_then(|x| match x {
            Value::String(s) => Some(s.trim().to_string()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        })
        .filter(|x| !x.is_empty())
}

fn i(v: &Value, k: &str) -> Option<i64> {
    v.get(k)
        .and_then(|x| x.as_i64().or_else(|| x.as_str()?.parse().ok()))
}

/// Yes/no fields come as booleans or as 0/1.
fn flag(v: &Value, k: &str) -> Option<bool> {
    v.get(k)
        .and_then(Value::as_bool)
        .or_else(|| i(v, k).map(|n| n != 0))
}

fn percent(v: &Value, k: &str) -> Option<i64> {
    i(v, k).filter(|n| (0..=100).contains(n))
}

/// Byte counter: never negative.
fn bytes(v: &Value, k: &str) -> Option<i64> {
    i(v, k).filter(|n| *n >= 0)
}

/// `LinkSpeed` of the controller → Mbit/s.
fn speed(v: &Value, k: &str) -> Option<i64> {
    match i(v, k)? {
        1 => Some(10),
        2 => Some(100),
        3 => Some(1000),
        4 => Some(2500),
        5 => Some(10_000),
        _ => None,
    }
}

fn ip(v: &Value) -> Option<Ipv4Addr> {
    s(v, "ip")?.parse().ok()
}

/// Omada device types → our roles.
fn device_role(t: &str) -> Option<&'static str> {
    match t {
        "gateway" => Some("gateway"),
        "switch" => Some("switch"),
        "ap" => Some("ap"),
        _ => None,
    }
}

/// `devices` list: `statusCategory` 1 (or `status` 14–16) means connected.
pub fn parse_devices(result: &Value, site: &str) -> Vec<L2Info> {
    let Some(list) = result.as_array() else {
        return Vec::new();
    };
    list.iter()
        .filter_map(|d| {
            let role = device_role(&s(d, "type")?)?;
            let online = i(d, "statusCategory")
                .map(|c| c == 1)
                .unwrap_or_else(|| matches!(i(d, "status"), Some(14..=16)));
            Some(L2Info {
                mac: normalize_mac(&s(d, "mac")?)?,
                ip: ip(d),
                name: s(d, "name"),
                role: role.into(),
                model: s(d, "showModel").or_else(|| s(d, "model")),
                uplink_mac: None,
                uplink_name: None,
                uplink_port: None,
                ssid: None,
                wireless: false,
                signal: None,
                rssi: None,
                vlan: None,
                clients: i(d, "clientNum").or_else(|| i(d, "clientCount")),
                online,
                site: site.into(),
                // The controller keeps the last figures of equipment it lost.
                detail: if online {
                    Detail {
                        firmware: s(d, "firmwareVersion"),
                        upgrade: flag(d, "needUpgrade"),
                        uptime: bytes(d, "uptimeLong"),
                        cpu: percent(d, "cpuUtil"),
                        mem: percent(d, "memUtil"),
                        ..Detail::default()
                    }
                } else {
                    Detail::default()
                },
            })
        })
        .collect()
}

/// `switches/{mac}`: state, speed, PoE and counters of each port.
pub fn parse_switch_ports(sw: &Value) -> Vec<PortInfo> {
    let ports = sw.get("ports").and_then(Value::as_array);
    ports
        .into_iter()
        .flatten()
        .take(MAX_PORTS)
        .filter_map(|p| {
            let st = p.get("portStatus").unwrap_or(&Value::Null);
            let link = i(st, "linkStatus").filter(|n| *n >= 0).map(|n| n == 1);
            let up = link == Some(true);
            Some(PortInfo {
                port: i(p, "port")?,
                link,
                speed: speed(st, "linkSpeed").filter(|_| up),
                poe: st
                    .get("poePower")
                    .and_then(Value::as_f64)
                    .filter(|w| *w > 0.0 && flag(st, "poe") != Some(false)),
                blocked: flag(st, "stpDiscarding") == Some(true) && up,
                // What the switch sends out of a port goes down to the device.
                traffic: Traffic {
                    down_bytes: bytes(st, "tx"),
                    up_bytes: bytes(st, "rx"),
                    ..Traffic::default()
                },
                ..PortInfo::default()
            })
        })
        .collect()
}

/// `gateways/{mac}`: same for a gateway, whose WAN ports also know if the Internet answers.
pub fn parse_gateway_ports(gw: &Value) -> Vec<PortInfo> {
    let ports = gw.get("portStats").and_then(Value::as_array);
    ports
        .into_iter()
        .flatten()
        .take(MAX_PORTS)
        .filter_map(|p| {
            let link = i(p, "status").filter(|n| *n >= 0).map(|n| n == 1);
            let wan = i(p, "mode") == Some(0);
            let (tx, rx) = (bytes(p, "tx"), bytes(p, "rx"));
            let (down_bytes, up_bytes) = if wan { (rx, tx) } else { (tx, rx) };
            Some(PortInfo {
                port: i(p, "port")?,
                link,
                speed: speed(p, "speed").filter(|_| link == Some(true)),
                wan,
                internet: flag(p, "internetState").filter(|_| wan),
                ip: ip(p).filter(|a| wan && !a.is_unspecified()),
                traffic: Traffic {
                    down_bytes,
                    up_bytes,
                    ..Traffic::default()
                },
                ..PortInfo::default()
            })
        })
        .collect()
}

/// `eaps/{mac}`: live state of each radio the access point has.
pub fn parse_radios(ap: &Value) -> Vec<Radio> {
    [
        ("wp2g", "2,4 GHz"),
        ("wp5g", "5 GHz"),
        ("wp5g2", "5 GHz (2)"),
        ("wp6g", "6 GHz"),
    ]
    .into_iter()
    .filter_map(|(key, band)| {
        let r = ap.get(key).filter(|r| r.is_object())?;
        let used: Vec<i64> = ["rxUtil", "txUtil", "interUtil"]
            .iter()
            .filter_map(|k| percent(r, k))
            .collect();
        Some(Radio {
            band,
            // "6 / 2437MHz": the channel is enough.
            channel: s(r, "actualChannel")
                .and_then(|c| Some(c.split('/').next()?.trim().to_string()))
                .filter(|c| !c.is_empty() && c != "0"),
            width: s(r, "bandWidth"),
            power: i(r, "txPower").filter(|p| *p > 0),
            busy: (used.len() == 3).then(|| used.iter().sum::<i64>().min(100)),
            interference: percent(r, "interUtil"),
        })
    })
    .filter(|r| r.channel.is_some() || r.busy.is_some())
    .collect()
}

/// `topology.topologyArray`: returns `mac → (uplink mac, uplink name, port on the uplink)`.
pub fn parse_topology(result: &Value) -> HashMap<String, (String, Option<String>, Option<String>)> {
    fn walk(node: &Value, out: &mut HashMap<String, (String, Option<String>, Option<String>)>) {
        let Some(mac) = s(node, "mac").and_then(|m| normalize_mac(&m)) else {
            return;
        };
        for child in node
            .get("successors")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            if let Some(cm) = s(child, "mac").and_then(|m| normalize_mac(&m)) {
                let port = child.get("wiredUpInfo").and_then(|w| s(w, "upLinkPort"));
                out.insert(cm, (mac.clone(), s(node, "name"), port));
            }
            walk(child, out);
        }
    }
    let mut out = HashMap::new();
    for root in result
        .get("topologyArray")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        walk(root, &mut out);
    }
    out
}

/// One client: wireless ones hang from `apMac`, wired ones from `switchMac` (else the gateway).
pub fn parse_client(c: &Value, site: &str) -> Option<L2Info> {
    let wireless = c.get("wireless").and_then(Value::as_bool).unwrap_or(false);
    let (up_mac, up_name, port) = if wireless {
        (s(c, "apMac"), s(c, "apName"), None)
    } else if s(c, "switchMac").is_some() {
        (s(c, "switchMac"), s(c, "switchName"), s(c, "port"))
    } else {
        (s(c, "gatewayMac"), s(c, "gatewayName"), s(c, "port"))
    };
    Some(L2Info {
        mac: normalize_mac(&s(c, "mac")?)?,
        ip: ip(c),
        name: s(c, "name").or_else(|| s(c, "hostName")),
        role: "client".into(),
        model: s(c, "deviceCategory").or_else(|| s(c, "osName")),
        uplink_mac: up_mac.and_then(|m| normalize_mac(&m)),
        uplink_name: up_name,
        uplink_port: port,
        ssid: s(c, "ssid").filter(|_| wireless),
        wireless,
        signal: i(c, "signalLevel").filter(|_| wireless),
        rssi: i(c, "rssi").filter(|_| wireless),
        vlan: i(c, "vid"),
        clients: None,
        online: c.get("active").and_then(Value::as_bool).unwrap_or(true),
        site: site.into(),
        detail: Detail {
            uptime: bytes(c, "uptime"),
            band: match i(c, "radioId").filter(|_| wireless) {
                Some(0) => Some("2,4 GHz"),
                Some(1 | 2) => Some("5 GHz"),
                Some(3) => Some("6 GHz"),
                _ => None,
            },
            traffic: Traffic {
                down_bytes: bytes(c, "trafficDown"),
                up_bytes: bytes(c, "trafficUp"),
                ..Traffic::default()
            },
            ..Detail::default()
        },
    })
}

/// `major.minor` comparison of a version string such as `5.14.26.1`.
fn at_least(version: &str, major: u64, minor: u64) -> bool {
    let mut it = version.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    let (a, b) = (it.next().unwrap_or(0), it.next().unwrap_or(0));
    (a, b) >= (major, minor)
}

struct Session {
    http: reqwest::Client,
    base: String,
    id: String,
    token: String,
    version: String,
}

impl Session {
    async fn open(cfg: &OmadaConfig) -> Result<Self, OmadaError> {
        let parsed =
            reqwest::Url::parse(&cfg.url).map_err(|e| OmadaError::BadUrl(e.to_string()))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(OmadaError::BadUrl(cfg.url.clone()));
        }
        let http = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .cookie_store(true)
            .tls_danger_accept_invalid_certs(cfg.insecure_tls)
            .no_proxy()
            .build()?;
        let base = cfg.url.clone();
        let info = unwrap(
            http.get(format!("{base}/api/info"))
                .send()
                .await?
                .json()
                .await?,
        )?;
        let id = s(&info, "omadacId").ok_or_else(|| OmadaError::Api("omadacId absent".into()))?;
        let version = s(&info, "controllerVer").unwrap_or_default();
        if !at_least(&version, 5, 1) {
            return Err(OmadaError::Version(version));
        }
        let login = unwrap(
            http.post(format!("{base}/{id}/api/v2/login"))
                .json(&json!({ "username": cfg.username, "password": cfg.password }))
                .send()
                .await?
                .json()
                .await?,
        )?;
        let token = s(&login, "token")
            .ok_or_else(|| OmadaError::Api("jeton de connexion absent".into()))?;
        Ok(Self {
            http,
            base,
            id,
            token,
            version,
        })
    }

    fn req(&self, m: reqwest::Method, url: String) -> reqwest::RequestBuilder {
        self.http
            .request(m, url)
            .header("Csrf-Token", &self.token)
            .header("Omada-Request-Source", "web-local")
            .header("Referer", format!("{}/", self.base))
            .header("Origin", &self.base)
    }

    async fn get(&self, path: &str) -> Result<Value, OmadaError> {
        let url = format!("{}/{}/api/v2/{path}", self.base, self.id);
        unwrap(
            self.req(reqwest::Method::GET, url)
                .send()
                .await?
                .json()
                .await?,
        )
    }

    /// Completes connected equipment with its ports or radios. One that fails or takes too long is
    /// left as it is, without `read_at`.
    async fn details(&self, site: &str, devices: &mut [L2Info], deadline: Instant) {
        let wanted: Vec<(usize, String)> = devices
            .iter()
            .enumerate()
            .filter(|(_, d)| d.online)
            .filter_map(|(n, d)| {
                let kind = match d.role.as_str() {
                    "switch" => "switches",
                    "ap" => "eaps",
                    "gateway" => "gateways",
                    _ => return None,
                };
                let mac = d.mac.to_uppercase().replace(':', "-");
                Some((n, format!("sites/{site}/{kind}/{mac}")))
            })
            .collect();
        let mut answers = stream::iter(wanted)
            .map(|(n, path)| async move { (n, timeout(DETAIL_TIMEOUT, self.get(&path)).await) })
            .buffer_unordered(DETAIL_AT_ONCE);
        while let Ok(Some((n, answer))) = timeout_at(deadline, answers.next()).await {
            let Ok(Ok(v)) = answer else { continue };
            let d = &mut devices[n];
            match d.role.as_str() {
                "switch" => d.detail.ports = parse_switch_ports(&v),
                "gateway" => d.detail.ports = parse_gateway_ports(&v),
                _ => d.detail.radios = parse_radios(&v),
            }
            d.detail.read_at = Some(crate::store::now());
        }
    }

    async fn clients(&self, site: &str) -> Result<Vec<Value>, OmadaError> {
        let mut out = Vec::new();
        for page in 1..=MAX_PAGES {
            let res = if at_least(&self.version, 6, 2) {
                let url = format!("{}/openapi/v2/{}/sites/{site}/clients", self.base, self.id);
                let body = json!({ "filters": { "active": true }, "sorts": {}, "scope": 1, "page": page, "pageSize": PAGE });
                unwrap(
                    self.req(reqwest::Method::POST, url)
                        .json(&body)
                        .send()
                        .await?
                        .json()
                        .await?,
                )?
            } else {
                let url = format!("{}/{}/api/v2/sites/{site}/clients", self.base, self.id);
                let q = [("currentPage", page), ("currentPageSize", PAGE)];
                unwrap(
                    self.req(reqwest::Method::GET, url)
                        .query(&q)
                        .send()
                        .await?
                        .json()
                        .await?,
                )?
            };
            let data = res
                .get("data")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let total = i(&res, "totalRows").unwrap_or(0);
            let empty = data.is_empty();
            out.extend(data);
            if empty || out.len() as i64 >= total {
                break;
            }
        }
        Ok(out)
    }
}

/// `{errorCode, msg, result}` → `result`.
fn unwrap(v: Value) -> Result<Value, OmadaError> {
    match i(&v, "errorCode") {
        Some(0) => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
        Some(code) => Err(OmadaError::Api(format!(
            "{} (code {code})",
            s(&v, "msg").unwrap_or_else(|| "erreur".into())
        ))),
        None => Err(OmadaError::Api("réponse inattendue".into())),
    }
}

/// Reads every site the account can see. Devices get their uplink from the topology.
pub async fn collect(cfg: &OmadaConfig) -> Result<Vec<L2Info>, OmadaError> {
    let sess = Session::open(cfg).await?;
    let me = sess.get("users/current").await?;
    let sites: Vec<(String, String)> = me
        .pointer("/privilege/sites")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|x| Some((s(x, "key")?, s(x, "name").unwrap_or_default())))
        .collect();
    let mut out = Vec::new();
    let mut budget = DETAIL_BUDGET;
    for (key, name) in sites {
        let mut devices = parse_devices(&sess.get(&format!("sites/{key}/devices")).await?, &name);
        // The topology is a nice-to-have: an old controller without it still gives the lists.
        if let Ok(topo) = sess.get(&format!("sites/{key}/topology")).await {
            let up = parse_topology(&topo);
            for d in &mut devices {
                if let Some((m, n, p)) = up.get(&d.mac) {
                    d.uplink_mac = Some(m.clone());
                    d.uplink_name = n.clone();
                    d.uplink_port = p.clone();
                }
            }
        }
        // The list that places the clients comes first; the details only complete it.
        let clients = sess.clients(&key).await?;
        let read_at = Some(crate::store::now());
        let started = Instant::now();
        sess.details(&key, &mut devices, started + budget).await;
        budget = budget.saturating_sub(started.elapsed());
        out.extend(devices);
        out.extend(clients.iter().filter_map(|c| {
            let mut c = parse_client(c, &name)?;
            c.detail.read_at = read_at;
            Some(c)
        }));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devices_and_topology() {
        let devs = json!([
            {"type": "gateway", "mac": "50-3D-D1-20-00-01", "name": "er605", "model": "ER605", "ip": "10.10.20.1", "statusCategory": 1},
            {"type": "switch", "mac": "50-3D-D1-20-00-02", "name": "sw-core", "showModel": "SG2210P v5", "ip": "10.10.20.2", "statusCategory": 1, "clientNum": 7},
            {"type": "ap", "mac": "50-3D-D1-20-00-03", "name": "eap-salon", "ip": "10.10.20.3", "statusCategory": 0},
            {"type": "olt", "mac": "50-3D-D1-20-00-09"}
        ]);
        let d = parse_devices(&devs, "Maison");
        assert_eq!(d.len(), 3);
        assert_eq!(d[1].role, "switch");
        assert_eq!(d[1].model.as_deref(), Some("SG2210P v5"));
        assert_eq!(d[1].clients, Some(7));
        assert!(!d[2].online);

        let topo = json!({"topologyArray": [{
            "mac": "50-3D-D1-20-00-01", "name": "er605",
            "successors": [{
                "mac": "50-3D-D1-20-00-02", "name": "sw-core", "wiredUpInfo": {"upLinkPort": "2", "port": "10"},
                "successors": [{"mac": "50-3D-D1-20-00-03", "wiredUpInfo": {"upLinkPort": 5}}]
            }]
        }]});
        let up = parse_topology(&topo);
        assert_eq!(
            up["50:3d:d1:20:00:02"],
            (
                "50:3d:d1:20:00:01".into(),
                Some("er605".into()),
                Some("2".into())
            )
        );
        assert_eq!(up["50:3d:d1:20:00:03"].0, "50:3d:d1:20:00:02");
        assert_eq!(up["50:3d:d1:20:00:03"].2.as_deref(), Some("5"));
    }

    #[test]
    fn wired_and_wireless_clients() {
        let w = json!({"mac": "AA-BB-CC-00-00-01", "hostName": "iphone", "ip": "10.10.20.80", "wireless": true,
                       "apMac": "50-3D-D1-20-00-03", "apName": "eap-salon", "ssid": "Maison", "signalLevel": 72, "rssi": -58, "active": true});
        let c = parse_client(&w, "Maison").expect("client");
        assert_eq!(c.name.as_deref(), Some("iphone"));
        assert_eq!(c.uplink_mac.as_deref(), Some("50:3d:d1:20:00:03"));
        assert_eq!(c.ssid.as_deref(), Some("Maison"));
        assert_eq!(c.signal, Some(72));
        assert_eq!(c.ip, Some(Ipv4Addr::new(10, 10, 20, 80)));

        let wired = json!({"mac": "AA-BB-CC-00-00-02", "name": "nas", "wireless": false,
                           "switchMac": "50-3D-D1-20-00-02", "switchName": "sw-core", "port": 4, "vid": 20, "ssid": "x"});
        let c = parse_client(&wired, "Maison").expect("client");
        assert_eq!(c.uplink_port.as_deref(), Some("4"));
        assert_eq!(c.vlan, Some(20));
        assert_eq!(c.ssid, None);
        assert_eq!(c.signal, None);
        assert!(parse_client(&json!({"mac": "bad"}), "x").is_none());
    }

    #[test]
    fn details_of_each_kind_of_equipment() {
        let sw = json!({"portNum": 10, "ports": [
            {"port": 1, "portStatus": {"linkStatus": 1, "linkSpeed": 3, "poe": true, "poePower": 7.4, "tx": 5000, "rx": 100, "stpDiscarding": false}},
            {"port": 2, "portStatus": {"linkStatus": 0, "linkSpeed": 3, "poe": false, "poePower": 0.0, "tx": 0, "rx": 0}},
            {"port": 3, "portStatus": {"linkStatus": 1, "linkSpeed": 9, "stpDiscarding": true, "tx": -1}},
            {"port": 4},
            {"name": "no number"}
        ]});
        let p = parse_switch_ports(&sw);
        assert_eq!(p.len(), 4);
        assert_eq!(
            (p[0].link, p[0].speed, p[0].poe),
            (Some(true), Some(1000), Some(7.4))
        );
        assert_eq!(p[0].traffic.down_bytes, Some(5000));
        // Nothing plugged in: no speed, no power.
        assert_eq!((p[1].link, p[1].speed, p[1].poe), (Some(false), None, None));
        // Unknown speed or counter: left out, not guessed.
        assert!(p[2].blocked && p[2].speed.is_none() && p[2].traffic.down_bytes.is_none());
        assert_eq!(p[3].link, None);

        let gw = json!({"portStats": [
            {"port": 1, "mode": 0, "status": 1, "speed": 4, "internetState": 1, "ip": "203.0.113.7", "tx": 10, "rx": 90},
            {"port": 2, "mode": 1, "status": 1, "speed": 3, "internetState": 0, "tx": 80, "rx": 9}
        ]});
        let p = parse_gateway_ports(&gw);
        assert_eq!(
            (p[0].wan, p[0].internet, p[0].speed),
            (true, Some(true), Some(2500))
        );
        // Down is from the Internet on the WAN side, to the device on the LAN side.
        assert_eq!(p[0].traffic.down_bytes, Some(90));
        assert_eq!(p[1].traffic.down_bytes, Some(80));
        assert_eq!((p[1].internet, p[1].ip), (None, None));

        let ap = json!({
            "wp2g": {"actualChannel": "6 / 2437MHz", "bandWidth": "20MHz", "txPower": 20, "rxUtil": 10, "txUtil": 5, "interUtil": 40},
            "wp5g": {"actualChannel": "36 / 5180MHz", "rxUtil": 1},
            "wp6g": null
        });
        let r = parse_radios(&ap);
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].channel.as_deref(), r[0].busy), (Some("6"), Some(55)));
        assert_eq!(r[1].busy, None);
        for junk in [
            json!(null),
            json!("x"),
            json!({"ports": 3, "portStats": {}}),
        ] {
            assert!(parse_switch_ports(&junk).is_empty());
            assert!(parse_gateway_ports(&junk).is_empty());
            assert!(parse_radios(&junk).is_empty());
        }
    }

    /// A controller where one switch answers, one fails and one never answers.
    #[tokio::test]
    async fn one_bad_switch_does_not_stop_the_others() {
        use axum::{Json, Router, extract::Path, routing::get};
        let app = Router::new().route(
            "/id/api/v2/sites/s/switches/{mac}",
            get(|Path(mac): Path<String>| async move {
                match mac.as_str() {
                    "AA-00-00-00-00-01" => {
                        Json(json!({"errorCode": 0, "result": {"ports": [{"port": 1}]}}))
                    }
                    "AA-00-00-00-00-02" => Json(json!({"errorCode": -1, "msg": "no"})),
                    _ => std::future::pending().await,
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let sess = Session {
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            base,
            id: "id".into(),
            token: "t".into(),
            version: "6.0".into(),
        };
        let list = json!([
            {"type": "switch", "mac": "AA-00-00-00-00-03", "statusCategory": 1},
            {"type": "switch", "mac": "AA-00-00-00-00-02", "statusCategory": 1},
            {"type": "switch", "mac": "AA-00-00-00-00-01", "statusCategory": 1},
            {"type": "switch", "mac": "AA-00-00-00-00-04", "statusCategory": 0}
        ]);
        let mut d = parse_devices(&list, "s");
        let deadline = Instant::now() + Duration::from_secs(1);
        sess.details("s", &mut d, deadline).await;
        let read: Vec<bool> = d.iter().map(|d| d.detail.read_at.is_some()).collect();
        assert_eq!(read, [false, false, true, false]);
        assert_eq!(d[2].detail.ports.len(), 1);
    }

    #[test]
    fn api_envelope_and_versions() {
        assert_eq!(
            unwrap(json!({"errorCode": 0, "result": {"a": 1}})).ok(),
            Some(json!({"a": 1}))
        );
        assert!(
            matches!(unwrap(json!({"errorCode": -30109, "msg": "bad"})), Err(OmadaError::Api(m)) if m.contains("-30109"))
        );
        assert!(unwrap(json!("<html>")).is_err());
        assert!(at_least("5.14.26.1", 5, 1));
        assert!(at_least("6.2.0", 6, 2));
        assert!(!at_least("6.1.9", 6, 2));
        assert!(!at_least("4.4.6", 5, 1));
    }
}
