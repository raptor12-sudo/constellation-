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
//!
//! Every answer is `{errorCode, msg, result}`; `errorCode != 0` is an error. Like other scanners,
//! this module never touches the database: it returns [`L2Info`] records.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Duration;

use serde_json::{Value, json};

use super::normalize_mac;

const TIMEOUT: Duration = Duration::from_secs(20);
const PAGE: u64 = 500;
/// Upper bound on client pages, so a misbehaving controller cannot loop forever.
const MAX_PAGES: u64 = 40;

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
            })
        })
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
        out.extend(devices);
        out.extend(
            sess.clients(&key)
                .await?
                .iter()
                .filter_map(|c| parse_client(c, &name)),
        );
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
