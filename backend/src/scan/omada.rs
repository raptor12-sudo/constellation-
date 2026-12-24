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
use std::sync::{
    Arc, OnceLock,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;

use futures_util::{StreamExt, stream};
use rustls::{
    DigitallySignedStruct, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::time::{Instant, timeout, timeout_at};

use super::normalize_mac;

const TIMEOUT: Duration = Duration::from_secs(20);
/// Everything together: a slow controller never holds the scan.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(120);
/// A page of 500 clients is about 1 MB.
const MAX_ANSWER: usize = 4 << 20;
const MAX_TOTAL: usize = 64 << 20;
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
    pub tls: Tls,
}

/// How the controller proves who it is.
#[derive(Debug, Clone, PartialEq)]
pub enum Tls {
    /// By a certificate from a known authority.
    Verify,
    /// By this certificate and no other (SHA-256, lowercase hexadecimal). Its certificate is
    /// usually self-signed: `None` accepts the one of the first contact, for `collect` to return.
    Pinned(Option<String>),
}

impl OmadaConfig {
    /// Reads `OMADA_URL`, `OMADA_USERNAME`, `OMADA_PASSWORD`, `OMADA_INSECURE_TLS`,
    /// `OMADA_CERT_SHA256`. `None` when the integration is not configured.
    pub fn from_env() -> Option<Self> {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let get = |k: &str| {
            get(k)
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
            tls: match get("OMADA_CERT_SHA256") {
                // As printed by openssl and browsers. A typo matches nothing: refused.
                Some(f) => Tls::Pinned(Some(f.replace([':', ' '], "").to_lowercase())),
                None if get("OMADA_INSECURE_TLS").is_some_and(|v| v == "false") => Tls::Verify,
                None => Tls::Pinned(None),
            },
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
    #[error(
        "le certificat du contrôleur Omada n'est pas celui attendu, connexion refusée. S'il a été \
         renouvelé ou le contrôleur réinstallé, vérifiez son empreinte puis ajoutez \
         OMADA_CERT_SHA256={0} à la configuration. S'il vient d'une autorité reconnue : \
         OMADA_INSECURE_TLS=false"
    )]
    Certificate(String),
    #[error(
        "le contrôleur Omada ne prouve pas que son certificat est le sien : certificat copié, ou \
         trop ancien (RSA de moins de 2048 bits, X.509 v1). Dans ce cas, renouvelez-le"
    )]
    Signature,
}

/// Accepts one certificate only. The authority, name and dates are not looked at; the handshake
/// signature is, otherwise anyone could show a copy of the certificate.
#[derive(Debug)]
struct Pin {
    accepted: OnceLock<String>,
    refused: OnceLock<String>,
    bad_signature: AtomicBool,
    /// The controller took our password: its certificate can be remembered.
    signed_in: AtomicBool,
    provider: Arc<CryptoProvider>,
}

impl Pin {
    fn new(expected: Option<String>) -> Self {
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        Self {
            accepted: expected.map(OnceLock::from).unwrap_or_default(),
            refused: OnceLock::new(),
            bad_signature: AtomicBool::new(false),
            signed_in: AtomicBool::new(false),
            provider,
        }
    }

    fn client_config(self: &Arc<Self>) -> Result<rustls::ClientConfig, rustls::Error> {
        Ok(
            rustls::ClientConfig::builder_with_provider(self.provider.clone())
                .with_safe_default_protocol_versions()?
                .dangerous()
                .with_custom_certificate_verifier(self.clone())
                .with_no_client_auth(),
        )
    }
}

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let got: String = Sha256::digest(end_entity)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if *self.accepted.get_or_init(|| got.clone()) == got {
            return Ok(ServerCertVerified::assertion());
        }
        let _ = self.refused.set(got);
        Err(rustls::CertificateError::ApplicationVerificationFailure.into())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = &self.provider.signature_verification_algorithms;
        verify_tls12_signature(message, cert, dss, algs)
            .inspect_err(|_| self.bad_signature.store(true, Ordering::Relaxed))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let algs = &self.provider.signature_verification_algorithms;
        verify_tls13_signature(message, cert, dss, algs)
            .inspect_err(|_| self.bad_signature.store(true, Ordering::Relaxed))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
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
    /// Bytes read so far.
    read: AtomicUsize,
}

impl Session {
    async fn open(cfg: &OmadaConfig, pin: Option<&Arc<Pin>>) -> Result<Self, OmadaError> {
        let parsed =
            reqwest::Url::parse(&cfg.url).map_err(|e| OmadaError::BadUrl(e.to_string()))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(OmadaError::BadUrl(cfg.url.clone()));
        }
        let mut http = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .cookie_store(true)
            .no_proxy();
        if let Some(pin) = pin {
            let tls = pin
                .client_config()
                .map_err(|e| OmadaError::Api(e.to_string()))?;
            http = http.tls_backend_preconfigured(tls);
        }
        let http = http.build()?;
        let base = cfg.url.clone();
        let read = AtomicUsize::new(0);
        let info = answer(http.get(format!("{base}/api/info")), &read).await?;
        let id = s(&info, "omadacId").ok_or_else(|| OmadaError::Api("omadacId absent".into()))?;
        let version = s(&info, "controllerVer").unwrap_or_default();
        if !at_least(&version, 5, 1) {
            return Err(OmadaError::Version(version));
        }
        let login = answer(
            http.post(format!("{base}/{id}/api/v2/login"))
                .json(&json!({ "username": cfg.username, "password": cfg.password })),
            &read,
        )
        .await?;
        let token = s(&login, "token")
            .ok_or_else(|| OmadaError::Api("jeton de connexion absent".into()))?;
        // Over plain HTTP, no certificate was seen.
        if let Some(pin) = pin.filter(|_| parsed.scheme() == "https") {
            pin.signed_in.store(true, Ordering::Relaxed);
        }
        Ok(Self {
            http,
            base,
            id,
            token,
            version,
            read,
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
        answer(self.req(reqwest::Method::GET, url), &self.read).await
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

    async fn clients(&self, site: &str, name: &str) -> Result<Vec<L2Info>, OmadaError> {
        let mut out = Vec::new();
        let mut seen = 0;
        for page in 1..=MAX_PAGES {
            let res = if at_least(&self.version, 6, 2) {
                let url = format!("{}/openapi/v2/{}/sites/{site}/clients", self.base, self.id);
                let body = json!({ "filters": { "active": true }, "sorts": {}, "scope": 1, "page": page, "pageSize": PAGE });
                answer(self.req(reqwest::Method::POST, url).json(&body), &self.read).await?
            } else {
                let url = format!("{}/{}/api/v2/sites/{site}/clients", self.base, self.id);
                let q = [("currentPage", page), ("currentPageSize", PAGE)];
                answer(self.req(reqwest::Method::GET, url).query(&q), &self.read).await?
            };
            let data = res
                .get("data")
                .and_then(Value::as_array)
                .map_or(&[][..], Vec::as_slice);
            let total = i(&res, "totalRows").unwrap_or(0);
            seen += data.len();
            out.extend(data.iter().filter_map(|c| parse_client(c, name)));
            if data.is_empty() || seen as i64 >= total {
                break;
            }
        }
        Ok(out)
    }
}

/// Sends a request and reads its answer, within `MAX_ANSWER` and what is left of `MAX_TOTAL`.
async fn answer(req: reqwest::RequestBuilder, read: &AtomicUsize) -> Result<Value, OmadaError> {
    let mut res = req.send().await?;
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await? {
        body.extend_from_slice(&chunk);
        let total = read.fetch_add(chunk.len(), Ordering::Relaxed) + chunk.len();
        if body.len() > MAX_ANSWER || total > MAX_TOTAL {
            return Err(OmadaError::Api("réponse trop volumineuse".into()));
        }
    }
    unwrap(serde_json::from_slice(&body).unwrap_or(Value::Null))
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

/// Reads every site the account can see. Also returns the fingerprint of the certificate to
/// remember, even when the reading fails after the sign-in.
pub async fn collect(cfg: &OmadaConfig) -> (Result<Vec<L2Info>, OmadaError>, Option<String>) {
    let pin = match &cfg.tls {
        Tls::Verify => None,
        Tls::Pinned(p) => Some(Arc::new(Pin::new(p.clone()))),
    };
    let res = timeout(TOTAL_TIMEOUT, read_sites(cfg, pin.as_ref()))
        .await
        .unwrap_or_else(|_| Err(OmadaError::Api("trop lent, lecture abandonnée".into())));
    let Some(pin) = pin else {
        return (res, None);
    };
    let signed_in = pin.signed_in.load(Ordering::Relaxed);
    let cert = pin.accepted.get().filter(|_| signed_in).cloned();
    if let Some(got) = pin.refused.get() {
        return (Err(OmadaError::Certificate(got.clone())), cert);
    }
    if pin.bad_signature.load(Ordering::Relaxed) {
        return (Err(OmadaError::Signature), cert);
    }
    (res, cert)
}

/// Devices get their uplink from the topology.
async fn read_sites(cfg: &OmadaConfig, pin: Option<&Arc<Pin>>) -> Result<Vec<L2Info>, OmadaError> {
    let sess = Session::open(cfg, pin).await?;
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
        let clients = sess.clients(&key, &name).await?;
        let read_at = Some(crate::store::now());
        let started = Instant::now();
        sess.details(&key, &mut devices, started + budget).await;
        budget = budget.saturating_sub(started.elapsed());
        out.extend(devices);
        out.extend(clients.into_iter().map(|mut c| {
            c.detail.read_at = read_at;
            c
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
            read: AtomicUsize::new(0),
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

    // Made for these tests, used nowhere else.
    const CERT: &str = "MIIBYTCCAQagAwIBAgIUcYmRB2/oX44FRCN0AO4fj+OahQ0wCgYIKoZIzj0EAwIwFTETMBEGA1UEAwwKb21hZGEudGVzdDAgFw0yNjEyMjQyMDQwMjNaGA8yMTI2MTEzMDIwNDAyM1owFTETMBEGA1UEAwwKb21hZGEudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABHkg44uiLKKDni/tjdJJw3i9P6OtRTUPdAZVi10bGQDuvtUwNggd/unSUpPlpTj94WRC7lr176qYh2vZxk2jowOjMjAwMB0GA1UdDgQWBBSKxL26LeCZjj+THrcY6P4GkqrkpDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQDyha+d6oIeJ9xw7Od3RXFXa3HSmMPqaQS69icjaDqjSwIhAJ0MHgE0f8PNR8wuJwoHufmNquOwUMerzr/0gS/6X5Dz";
    const KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg5SdIJq5F8BLH5O4yXpTBuT0/dSuFF8hChE1f0knwdpyhRANCAAR5IOOLoiyig54v7Y3SScN4vT+jrUU1D3QGVYtdGxkA7r7VMDYIHf7p0lKT5aU4/eFkQu5a9e+qmIdr2cZNo6MD";
    const OTHER_KEY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg12ghCs0meNI4A0fekqYYTz3fFAm66xTPP0Huzm90RF2hRANCAAQrNRtawXlHG5ua2T9HFrWgXJwHC5NWShwfQP7UXI4757I1ZhK8l9ASiRg+ncmyjuCC3BFH1c5Et2kl/8Pb8G74";

    /// An HTTPS server with `CERT` and any key. Returns its address, and whether each connection
    /// got as far as sending a request.
    fn https(key: &str) -> (String, std::sync::mpsc::Receiver<bool>) {
        use base64::{Engine, engine::general_purpose::STANDARD};
        use rustls::{
            pki_types::PrivateKeyDer,
            server::{ClientHello, ResolvesServerCert},
            sign::CertifiedKey,
        };
        use std::io::{Read, Write};

        #[derive(Debug)]
        struct Fixed(Arc<CertifiedKey>);
        impl ResolvesServerCert for Fixed {
            fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
                Some(self.0.clone())
            }
        }
        let der = PrivateKeyDer::try_from(STANDARD.decode(key).unwrap()).unwrap();
        let provider = Pin::new(None).provider;
        let key = provider.key_provider.load_private_key(der).unwrap();
        let cert = CertificateDer::from(STANDARD.decode(CERT).unwrap());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(Fixed(Arc::new(CertifiedKey::new(
                vec![cert],
                key,
            )))));
        let cfg = Arc::new(cfg);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for mut sock in listener.incoming().map_while(Result::ok) {
                let mut conn = rustls::ServerConnection::new(cfg.clone()).unwrap();
                let mut tls = rustls::Stream::new(&mut conn, &mut sock);
                let asked = tls.read(&mut [0; 4096]).is_ok_and(|n| n > 0);
                if asked {
                    let body = r#"{"errorCode":-7,"msg":"no"}"#;
                    let _ = write!(
                        tls,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = tls.flush();
                }
                if tx.send(asked).is_err() {
                    break;
                }
            }
        });
        (url, rx)
    }

    #[tokio::test]
    async fn only_the_known_certificate_gets_a_request() {
        let cfg = |url: &str, pin: Option<&str>| OmadaConfig {
            url: url.into(),
            username: "u".into(),
            password: "p".into(),
            tls: Tls::Pinned(pin.map(Into::into)),
        };
        let wait = Duration::from_secs(5);
        let (url, asked) = https(KEY);
        // First contact: accepted (this controller then answers with an error).
        let (res, cert) = collect(&cfg(&url, None)).await;
        assert_eq!(cert, None, "not remembered before a sign-in");
        let e = res.unwrap_err();
        assert!(matches!(&e, OmadaError::Api(m) if m.contains("-7")), "{e}");
        assert!(asked.recv_timeout(wait).unwrap());
        // Another certificate than the known one: refused before anything is sent.
        let e = collect(&cfg(&url, Some("00"))).await.0.unwrap_err();
        let OmadaError::Certificate(real) = e else {
            panic!("{e}")
        };
        assert!(!asked.recv_timeout(wait).unwrap());
        // The fingerprint given in the message is the one to configure.
        let e = collect(&cfg(&url, Some(&real))).await.0.unwrap_err();
        assert!(matches!(e, OmadaError::Api(_)), "{e}");
        assert!(asked.recv_timeout(wait).unwrap());
        // A copy of the right certificate without its key.
        let (url, asked) = https(OTHER_KEY);
        let e = collect(&cfg(&url, Some(&real))).await.0.unwrap_err();
        assert!(matches!(e, OmadaError::Signature), "{e}");
        assert!(!asked.recv_timeout(wait).unwrap());
    }

    #[test]
    fn tls_settings() {
        let tls = |extra: &[(&str, &str)]| {
            let base = [
                ("OMADA_URL", "c.lan"),
                ("OMADA_USERNAME", "u"),
                ("OMADA_PASSWORD", "p"),
            ];
            let all: HashMap<&str, &str> = base.iter().chain(extra).copied().collect();
            OmadaConfig::from_lookup(|k| all.get(k).map(|v| v.to_string()))
                .unwrap()
                .tls
        };
        assert_eq!(tls(&[]), Tls::Pinned(None));
        assert_eq!(tls(&[("OMADA_INSECURE_TLS", "true")]), Tls::Pinned(None));
        assert_eq!(tls(&[("OMADA_INSECURE_TLS", "false")]), Tls::Verify);
        assert_eq!(
            tls(&[
                ("OMADA_INSECURE_TLS", "false"),
                ("OMADA_CERT_SHA256", "AB:cd:01")
            ]),
            Tls::Pinned(Some("abcd01".into()))
        );
    }

    #[tokio::test]
    async fn answers_are_limited() {
        use axum::{Router, routing::get};
        let app = Router::new()
            .route("/big", get(|| async { "x".repeat(MAX_ANSWER + 1) }))
            .route("/ok", get(|| async { r#"{"errorCode":0,"result":1}"# }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let get = |path: &str| http.get(format!("{base}/{path}"));
        let read = AtomicUsize::new(0);
        assert_eq!(answer(get("ok"), &read).await.unwrap(), json!(1));
        let e = answer(get("big"), &read).await.unwrap_err().to_string();
        assert!(e.contains("volumineuse"), "{e}");
        let read = AtomicUsize::new(MAX_TOTAL);
        assert!(answer(get("ok"), &read).await.is_err());
    }
}
