//! Alert notifications sent to ntfy, Gotify or a webhook.
//!
//! These are outbound calls the user configures and turns on (Settings → Notifications): nothing
//! is sent until a channel is enabled, and demo mode never sends. Alerts opened within a few
//! seconds of each other are grouped, so a scan that raises ten alerts sends one message.
//! Tokens are stored in the settings table and never returned by the API.

use std::{sync::Arc, time::Duration};

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::sync::{RwLock, broadcast::error::RecvError};

use crate::{
    events::{BusEvent, EventBus},
    store::{
        Store,
        alerts::{AlertDto, Severity},
        query,
    },
};

/// Settings-table key of the configuration.
pub const CONFIG_KEY: &str = "notify.config";
/// Alerts arriving within this delay of the first one go into the same message.
const GROUP_DELAY: Duration = Duration::from_secs(3);
/// Alerts listed in a summary.
const SUMMARY_LINES: usize = 10;
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Config {
    /// Least severe alert that is sent.
    pub min_severity: Severity,
    /// Also send a message when an alert resolves itself.
    pub on_resolve: bool,
    /// Address of this Constellation, opened when the notification is clicked ("" = none).
    pub link: String,
    pub ntfy: Channel,
    pub gotify: Channel,
    pub webhook: Channel,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            min_severity: Severity::Warning,
            on_resolve: false,
            link: String::new(),
            ntfy: Channel {
                url: "https://ntfy.sh".into(),
                ..Channel::default()
            },
            gotify: Channel::default(),
            webhook: Channel::default(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Channel {
    pub enabled: bool,
    /// ntfy: server; Gotify: server; webhook: the URL called.
    pub url: String,
    /// ntfy only.
    pub topic: String,
    /// ntfy access token, Gotify application token, webhook bearer token. Never sent to the
    /// browser: on input, absent keeps the stored one and "" removes it.
    pub token: Option<String>,
    /// Output only: a token is stored.
    pub token_set: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Ntfy,
    Gotify,
    Webhook,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Kind::Ntfy, Kind::Gotify, Kind::Webhook];

    pub fn label(self) -> &'static str {
        match self {
            Kind::Ntfy => "ntfy",
            Kind::Gotify => "Gotify",
            Kind::Webhook => "webhook",
        }
    }
}

impl Config {
    pub fn channel(&self, k: Kind) -> &Channel {
        match k {
            Kind::Ntfy => &self.ntfy,
            Kind::Gotify => &self.gotify,
            Kind::Webhook => &self.webhook,
        }
    }

    fn channel_mut(&mut self, k: Kind) -> &mut Channel {
        match k {
            Kind::Ntfy => &mut self.ntfy,
            Kind::Gotify => &mut self.gotify,
            Kind::Webhook => &mut self.webhook,
        }
    }

    /// What the API returns: tokens removed, `token_set` filled in.
    pub fn public(&self) -> Config {
        let mut c = self.clone();
        for k in Kind::ALL {
            let ch = c.channel_mut(k);
            ch.token_set = ch.token.as_deref().is_some_and(|t| !t.is_empty());
            ch.token = None;
        }
        c
    }

    /// Takes the stored tokens where the input has none ("" clears one), then validates. A stored
    /// token only goes to the server it was given for: a new address needs it again.
    pub fn merged(mut self, stored: &Config) -> Result<Config, String> {
        for k in Kind::ALL {
            let old = stored.channel(k);
            let ch = self.channel_mut(k);
            ch.url = ch.url.trim().trim_end_matches('/').to_string();
            ch.token = match ch.token.take() {
                // No address left: nowhere to send the token.
                None if ch.url.is_empty() => None,
                None if old.token.is_some() && !same_server(&old.url, &ch.url) => {
                    return Err(format!(
                        "{} : le serveur a changé, saisissez de nouveau le jeton (ou effacez-le)",
                        k.label()
                    ));
                }
                None => old.token.clone(),
                Some(t) if t.trim().is_empty() => None,
                Some(t) => Some(t.trim().to_string()),
            };
            ch.token_set = false;
            ch.topic = ch.topic.trim().to_string();
        }
        self.link = self.link.trim().trim_end_matches('/').to_string();
        self.validate()?;
        Ok(self)
    }

    fn validate(&self) -> Result<(), String> {
        if !self.link.is_empty() {
            check_url(&self.link).map_err(|e| format!("adresse de Constellation : {e}"))?;
        }
        for k in Kind::ALL {
            let ch = self.channel(k);
            if ch.enabled || !ch.url.is_empty() {
                if ch.url.is_empty() {
                    return Err(format!("{} : adresse manquante", k.label()));
                }
                check_url(&ch.url).map_err(|e| format!("{} : {e}", k.label()))?;
            }
            if let Some(t) = &ch.token
                && (t.len() > 512 || !t.bytes().all(|b| b.is_ascii_graphic()))
            {
                return Err(format!(
                    "{} : jeton invalide (512 caractères au plus, sans espace)",
                    k.label()
                ));
            }
        }
        if (self.ntfy.enabled || !self.ntfy.topic.is_empty()) && !valid_topic(&self.ntfy.topic) {
            return Err(
                "ntfy : sujet invalide (lettres, chiffres, - et _, 64 caractères au plus)".into(),
            );
        }
        if self.gotify.enabled && self.gotify.token.is_none() {
            return Err("Gotify : jeton d’application manquant".into());
        }
        Ok(())
    }

    fn any_enabled(&self) -> bool {
        Kind::ALL.iter().any(|k| self.channel(*k).enabled)
    }
}

fn check_url(s: &str) -> Result<(), String> {
    let u = reqwest::Url::parse(s).map_err(|_| "adresse invalide".to_string())?;
    if !matches!(u.scheme(), "http" | "https") || u.host_str().is_none() {
        return Err("adresse http:// ou https:// attendue".into());
    }
    Ok(())
}

/// Same scheme, host and port.
fn same_server(a: &str, b: &str) -> bool {
    match (reqwest::Url::parse(a), reqwest::Url::parse(b)) {
        (Ok(a), Ok(b)) => a.origin() == b.origin(),
        _ => false,
    }
}

/// Redirects stay on the same machine: reqwest would send `X-Gotify-Key` to any other one.
fn redirects() -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(|a| {
        let from = a.previous().last();
        let same_host = from.is_some_and(|f| f.host_str() == a.url().host_str());
        let downgrade = a.url().scheme() != "https" && from.is_some_and(|f| f.scheme() == "https");
        if same_host && !downgrade && a.previous().len() <= 3 {
            a.follow()
        } else {
            a.stop()
        }
    })
}

fn valid_topic(t: &str) -> bool {
    !t.is_empty()
        && t.len() <= 64
        && t.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// One message, for every channel.
#[derive(Debug, Clone, PartialEq)]
pub struct Message {
    /// alert | resolved | summary | test
    pub event: &'static str,
    pub title: String,
    pub body: String,
    pub severity: Severity,
    pub alerts: Vec<AlertDto>,
}

fn severity_label(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "Critique",
        Severity::Warning => "Attention",
        Severity::Info => "Info",
    }
}

/// An alert that was opened (or escalated), or that resolved itself.
#[derive(Debug, Clone)]
pub struct Item {
    pub alert: AlertDto,
    pub resolved: bool,
}

/// Turns a group of alerts into one message: the alert itself, or a summary listing them.
pub fn compose(items: &[Item]) -> Option<Message> {
    let severity = items
        .iter()
        .filter(|i| !i.resolved)
        .map(|i| i.alert.severity)
        .max()
        .unwrap_or(Severity::Info);
    let alerts: Vec<AlertDto> = items.iter().map(|i| i.alert.clone()).collect();
    let first = items.first()?;
    if items.len() == 1 {
        let a = &first.alert;
        return Some(if first.resolved {
            Message {
                event: "resolved",
                title: format!("Résolu : {}", a.title),
                body: a.detail.clone(),
                severity: Severity::Info,
                alerts,
            }
        } else {
            Message {
                event: "alert",
                title: format!("{} : {}", severity_label(a.severity), a.title),
                body: a.detail.clone(),
                severity: a.severity,
                alerts,
            }
        });
    }
    let opened = items.iter().filter(|i| !i.resolved).count();
    let resolved = items.len() - opened;
    let title = match (opened, resolved) {
        (n, 0) => format!("{n} nouvelles alertes"),
        (0, n) => format!("{n} alertes résolues"),
        (n, r) => format!(
            "{n} nouvelle{} alerte{}, {r} résolue{}",
            plural(n),
            plural(n),
            plural(r)
        ),
    };
    let mut lines: Vec<String> = items
        .iter()
        .take(SUMMARY_LINES)
        .map(|i| {
            if i.resolved {
                format!("• Résolu : {}", i.alert.title)
            } else {
                format!("• {} : {}", severity_label(i.alert.severity), i.alert.title)
            }
        })
        .collect();
    if items.len() > SUMMARY_LINES {
        lines.push(format!("… et {} autres", items.len() - SUMMARY_LINES));
    }
    Some(Message {
        event: "summary",
        title,
        body: lines.join("\n"),
        severity,
        alerts,
    })
}

fn plural(n: usize) -> &'static str {
    if n > 1 { "s" } else { "" }
}

fn test_message() -> Message {
    Message {
        event: "test",
        title: "Constellation : notification de test".into(),
        body: "Les alertes de Constellation arriveront ici.".into(),
        severity: Severity::Info,
        alerts: Vec::new(),
    }
}

/// Builds the request for one channel (no I/O, so it is testable).
pub fn request(
    client: &reqwest::Client,
    kind: Kind,
    ch: &Channel,
    link: &str,
    m: &Message,
) -> reqwest::RequestBuilder {
    let token = ch.token.as_deref().filter(|t| !t.is_empty());
    let click = (!link.is_empty()).then_some(link);
    match kind {
        Kind::Ntfy => {
            // JSON publishing (POST to the server root): UTF-8 titles, unlike headers.
            let (priority, tag) = match (m.event, m.severity) {
                ("resolved", _) => (3, "white_check_mark"),
                ("test", _) => (3, "bell"),
                (_, Severity::Critical) => (5, "rotating_light"),
                (_, Severity::Warning) => (4, "warning"),
                (_, Severity::Info) => (3, "information_source"),
            };
            let mut body = json!({
                "topic": ch.topic,
                "title": m.title,
                "message": if m.body.is_empty() { m.title.clone() } else { m.body.clone() },
                "priority": priority,
                "tags": [tag],
            });
            if let Some(url) = click {
                body["click"] = json!(url);
            }
            let req = client.post(format!("{}/", ch.url)).json(&body);
            match token {
                Some(t) => req.bearer_auth(t),
                None => req,
            }
        }
        Kind::Gotify => {
            let priority = match (m.event, m.severity) {
                ("resolved" | "test", _) => 2,
                (_, Severity::Critical) => 8,
                (_, Severity::Warning) => 5,
                (_, Severity::Info) => 2,
            };
            let mut body = json!({
                "title": m.title,
                "message": if m.body.is_empty() { m.title.clone() } else { m.body.clone() },
                "priority": priority,
            });
            if let Some(url) = click {
                body["extras"] = json!({ "client::notification": { "click": { "url": url } } });
            }
            client
                .post(format!("{}/message", ch.url))
                .header("X-Gotify-Key", token.unwrap_or_default())
                .json(&body)
        }
        Kind::Webhook => {
            let text = if m.body.is_empty() {
                m.title.clone()
            } else {
                format!("{}\n{}", m.title, m.body)
            };
            let body = json!({
                "source": "constellation",
                "event": m.event,
                "severity": m.severity,
                "title": m.title,
                "message": m.body,
                // Read by chat services (Slack and Mattermost: text, Discord: content).
                "text": text,
                "content": text,
                "link": click,
                "alerts": m.alerts,
            });
            let req = client.post(&ch.url).json(&body);
            match token {
                Some(t) => req.bearer_auth(t),
                None => req,
            }
        }
    }
}

async fn send(
    client: &reqwest::Client,
    kind: Kind,
    ch: &Channel,
    link: &str,
    m: &Message,
) -> Result<(), String> {
    let res = request(client, kind, ch, link, m)
        .send()
        .await
        // The URL can hold a secret (webhook paths often do): it stays out of the message.
        .map_err(|e| {
            if e.is_timeout() {
                "pas de réponse en 10 s".to_string()
            } else if e.is_connect() {
                "connexion impossible (adresse, port ou certificat)".to_string()
            } else {
                format!("envoi impossible ({})", e.without_url())
            }
        })?;
    let status = res.status();
    if status.is_success() {
        Ok(())
    } else if status.is_redirection() {
        Err("le serveur redirige vers une autre adresse : indiquez l’adresse finale".into())
    } else {
        Err(format!("réponse HTTP {}", status.as_u16()))
    }
}

pub struct Notifier {
    config: RwLock<Config>,
    client: reqwest::Client,
    demo: bool,
}

impl Notifier {
    /// Loads the saved configuration (default: nothing enabled).
    pub fn new(store: &Store, demo: bool) -> anyhow::Result<Self> {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = store
            .with(|c| query::get_kv::<Config>(c, CONFIG_KEY))
            .ok()
            .flatten()
            .unwrap_or_default();
        let client = reqwest::Client::builder()
            .timeout(TIMEOUT)
            .redirect(redirects())
            .user_agent(concat!("Constellation/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self {
            config: RwLock::new(config),
            client,
            demo,
        })
    }

    pub async fn config(&self) -> Config {
        self.config.read().await.clone()
    }

    /// Validates and stores a new configuration; returns it as the API shows it.
    pub async fn save(&self, store: &Store, input: Config) -> Result<Config, String> {
        let stored = self.config().await;
        let cfg = input.merged(&stored)?;
        let saved = cfg.clone();
        store
            .call(move |c| query::set_kv(c, CONFIG_KEY, &saved))
            .await
            .map_err(|e| format!("enregistrement impossible : {e}"))?;
        *self.config.write().await = cfg.clone();
        Ok(cfg.public())
    }

    /// Sends a test message to one channel, as filled in the form (stored token if none given).
    pub async fn test(&self, input: Config, kind: Kind) -> Result<(), String> {
        if self.demo {
            return Err("mode démo : aucune notification n’est envoyée".into());
        }
        let stored = self.config().await;
        let mut cfg = input.merged(&stored)?;
        cfg.channel_mut(kind).enabled = true;
        cfg.validate()?;
        send(
            &self.client,
            kind,
            cfg.channel(kind),
            &cfg.link,
            &test_message(),
        )
        .await
    }

    /// Sends a message to every enabled channel; failures go to the journal.
    async fn deliver(&self, store: &Store, bus: &EventBus, m: &Message) {
        let cfg = self.config().await;
        for k in Kind::ALL {
            let ch = cfg.channel(k);
            if !ch.enabled {
                continue;
            }
            if let Err(e) = send(&self.client, k, ch, &cfg.link, m).await {
                store
                    .log(
                        bus,
                        "warn",
                        "notify",
                        format!("Notification {} non envoyée : {e}", k.label()),
                    )
                    .await;
            }
        }
    }

    /// Whether this alert event is to be sent with the current configuration.
    fn wanted(cfg: &Config, ev: &BusEvent) -> Option<Item> {
        let (alert, resolved) = match ev {
            BusEvent::Alert(a) => (a, false),
            BusEvent::AlertResolved(a) => (a, true),
            _ => return None,
        };
        if alert.severity < cfg.min_severity || (resolved && !cfg.on_resolve) {
            return None;
        }
        Some(Item {
            alert: alert.clone(),
            resolved,
        })
    }

    /// Follows the event bus and sends alerts, grouped, to the enabled channels.
    pub async fn run(self: Arc<Self>, store: Store, bus: EventBus) {
        let mut rx = bus.subscribe();
        loop {
            let first = match rx.recv().await {
                Ok(ev) => ev,
                Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => return,
            };
            let cfg = self.config().await;
            if self.demo || !cfg.any_enabled() {
                continue;
            }
            let Some(item) = Self::wanted(&cfg, &first) else {
                continue;
            };
            let mut items = vec![item];
            let deadline = tokio::time::sleep(GROUP_DELAY);
            tokio::pin!(deadline);
            loop {
                tokio::select! {
                    _ = &mut deadline => break,
                    r = rx.recv() => match r {
                        Ok(ev) => items.extend(Self::wanted(&cfg, &ev)),
                        Err(RecvError::Lagged(_)) => {}
                        Err(RecvError::Closed) => break,
                    },
                }
            }
            if let Some(m) = compose(&items) {
                // Sent in the background, so the bus keeps being read during slow requests.
                let (me, store, bus) = (self.clone(), store.clone(), bus.clone());
                tokio::spawn(async move { me.deliver(&store, &bus, &m).await });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(id: i64, sev: Severity, title: &str) -> AlertDto {
        AlertDto {
            id,
            key: format!("k{id}"),
            kind: "risky_port".into(),
            severity: sev,
            device_id: None,
            title: title.into(),
            detail: format!("détail {id}"),
            first_ts: 1,
            last_ts: 1,
            status: "open".into(),
            acked_ts: None,
            resolved_ts: None,
        }
    }

    fn client() -> reqwest::Client {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        reqwest::Client::builder().no_proxy().build().unwrap()
    }

    fn opened(id: i64, sev: Severity) -> Item {
        Item {
            alert: alert(id, sev, &format!("alerte {id}")),
            resolved: false,
        }
    }

    #[test]
    fn messages_group_alerts() {
        let one = compose(&[opened(1, Severity::Critical)]).unwrap();
        assert_eq!(one.title, "Critique : alerte 1");
        assert_eq!(one.body, "détail 1");
        assert_eq!(one.event, "alert");

        let gone = compose(&[Item {
            alert: alert(2, Severity::Warning, "SMB ouvert"),
            resolved: true,
        }])
        .unwrap();
        assert_eq!(gone.title, "Résolu : SMB ouvert");
        assert_eq!(gone.event, "resolved");

        let many: Vec<Item> = (0..12).map(|i| opened(i, Severity::Warning)).collect();
        let s = compose(&many).unwrap();
        assert_eq!(s.title, "12 nouvelles alertes");
        assert_eq!(s.severity, Severity::Warning);
        assert!(s.body.ends_with("… et 2 autres"));
        assert_eq!(s.alerts.len(), 12);

        let two = compose(&[opened(1, Severity::Warning), opened(2, Severity::Critical)]).unwrap();
        assert_eq!(two.title, "2 nouvelles alertes");
        assert_eq!(two.severity, Severity::Critical);
        assert!(compose(&[]).is_none());
    }

    #[test]
    fn config_validation_and_token_handling() {
        let stored = Config {
            gotify: Channel {
                enabled: true,
                url: "http://gotify.lan".into(),
                token: Some("Abc.123".into()),
                ..Channel::default()
            },
            ..Config::default()
        };
        // The API never shows the token.
        let public = stored.public();
        assert!(public.gotify.token.is_none() && public.gotify.token_set);

        // No token in the input: the stored one stays.
        let kept = public.clone().merged(&stored).unwrap();
        assert_eq!(kept.gotify.token.as_deref(), Some("Abc.123"));
        // Another path of the same server too; another server, port or scheme needs it again.
        let mut moved = public.clone();
        moved.gotify.url = "http://gotify.lan:80/push/".into();
        let same = moved.clone().merged(&stored).unwrap();
        assert_eq!(same.gotify.token.as_deref(), Some("Abc.123"));
        for url in [
            "http://evil.lan",
            "http://gotify.lan:81",
            "https://gotify.lan",
            "http://gotify.lan@evil.lan",
        ] {
            moved.gotify.url = url.into();
            let e = moved.clone().merged(&stored).unwrap_err();
            assert!(e.contains("jeton"), "{url}: {e}");
        }
        moved.gotify.token = Some("New".into());
        assert!(moved.clone().merged(&stored).is_ok());
        // A cleared address forgets the token, so it cannot follow in two steps.
        moved.gotify = Channel::default();
        assert_eq!(moved.merged(&stored).unwrap().gotify.token, None);
        // "" removes it, and Gotify without a token is refused.
        let mut cleared = public.clone();
        cleared.gotify.token = Some(String::new());
        assert!(cleared.merged(&stored).unwrap_err().contains("jeton"));

        let mut bad = Config::default();
        bad.ntfy.enabled = true;
        bad.ntfy.topic = "a b".into();
        assert!(bad.clone().merged(&stored).is_err());
        bad.ntfy.topic = "constellation-home_1".into();
        assert!(bad.clone().merged(&stored).is_ok());
        bad.ntfy.url = "ftp://x".into();
        assert!(bad.clone().merged(&stored).is_err());
        bad.ntfy.url = "https://ntfy.example.org/".into();
        bad.link = "pas une url".into();
        assert!(bad.clone().merged(&stored).is_err());
        bad.link = String::new();
        bad.webhook.token = Some("with space".into());
        assert!(bad.clone().merged(&stored).is_err());
        bad.webhook.token = None;
        let ok = bad.merged(&stored).unwrap();
        assert_eq!(ok.ntfy.url, "https://ntfy.example.org");
    }

    #[test]
    fn severity_filter_and_resolutions() {
        let cfg = Config::default();
        let warn = BusEvent::Alert(alert(1, Severity::Warning, "w"));
        let info = BusEvent::Alert(alert(2, Severity::Info, "i"));
        let res = BusEvent::AlertResolved(alert(3, Severity::Critical, "c"));
        assert!(Notifier::wanted(&cfg, &warn).is_some());
        assert!(Notifier::wanted(&cfg, &info).is_none());
        assert!(Notifier::wanted(&cfg, &res).is_none());
        let cfg = Config {
            on_resolve: true,
            ..Config::default()
        };
        assert!(Notifier::wanted(&cfg, &res).unwrap().resolved);
    }

    /// Records the requests a channel makes, on a local HTTP server.
    async fn capture(kind: Kind, mut ch: Channel, m: Message) -> (String, String, String) {
        use std::sync::Mutex;

        use axum::{Router, body::Bytes, http::HeaderMap, http::Uri, routing::post};

        let seen: Arc<Mutex<Option<(String, String, String)>>> = Arc::default();
        let s2 = seen.clone();
        let app = Router::new().fallback(post(
            move |uri: Uri, headers: HeaderMap, body: Bytes| async move {
                let auth = headers
                    .get("authorization")
                    .or_else(|| headers.get("x-gotify-key"))
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_string();
                *s2.lock().unwrap() = Some((
                    uri.path().to_string(),
                    auth,
                    String::from_utf8_lossy(&body).into_owned(),
                ));
                "ok"
            },
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });
        ch.url = format!("http://{addr}{}", ch.url);
        let client = client();
        send(&client, kind, &ch, "http://pi.lan:8080", &m)
            .await
            .unwrap();
        seen.lock().unwrap().take().unwrap()
    }

    #[tokio::test]
    async fn channels_send_what_their_servers_expect() {
        let m = compose(&[opened(7, Severity::Critical)]).unwrap();

        let (path, auth, body) = capture(
            Kind::Ntfy,
            Channel {
                topic: "maison".into(),
                token: Some("tk_abc".into()),
                ..Channel::default()
            },
            m.clone(),
        )
        .await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(path, "/");
        assert_eq!(auth, "Bearer tk_abc");
        assert_eq!(v["topic"], "maison");
        assert_eq!(v["title"], "Critique : alerte 7");
        assert_eq!(v["priority"], 5);
        assert_eq!(v["click"], "http://pi.lan:8080");

        let (path, auth, body) = capture(
            Kind::Gotify,
            Channel {
                token: Some("AppTok".into()),
                ..Channel::default()
            },
            m.clone(),
        )
        .await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(path, "/message");
        assert_eq!(auth, "AppTok");
        assert_eq!(v["priority"], 8);
        assert_eq!(
            v["extras"]["client::notification"]["click"]["url"],
            "http://pi.lan:8080"
        );

        let (path, auth, body) = capture(
            Kind::Webhook,
            Channel {
                url: "/hooks/abc".into(),
                ..Channel::default()
            },
            m,
        )
        .await;
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(path, "/hooks/abc");
        assert_eq!(auth, "");
        assert_eq!(v["event"], "alert");
        assert_eq!(v["severity"], "critical");
        assert_eq!(v["text"], "Critique : alerte 7\ndétail 7");
        assert_eq!(v["alerts"][0]["id"], 7);
    }

    #[tokio::test]
    async fn failures_are_reported_without_the_url() {
        let client = client();
        let ch = Channel {
            url: "http://127.0.0.1:9/secret-path".into(),
            ..Channel::default()
        };
        let e = send(&client, Kind::Webhook, &ch, "", &test_message())
            .await
            .unwrap_err();
        assert!(!e.contains("secret-path"), "{e}");
    }

    #[tokio::test]
    async fn close_alerts_are_sent_as_one_message() {
        use std::sync::Mutex;

        use axum::{Router, body::Bytes, routing::post};

        let bodies: Arc<Mutex<Vec<serde_json::Value>>> = Arc::default();
        let b2 = bodies.clone();
        let app = Router::new().route(
            "/hook",
            post(move |body: Bytes| async move {
                b2.lock()
                    .unwrap()
                    .push(serde_json::from_slice(&body).unwrap());
                "ok"
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await });

        let store = Store::open_in_memory().unwrap();
        let mut n = Notifier::new(&store, false).unwrap();
        n.client = client();
        let n = Arc::new(n);
        let mut cfg = Config::default();
        cfg.webhook.enabled = true;
        cfg.webhook.url = format!("http://{addr}/hook");
        n.save(&store, cfg).await.unwrap();

        let bus = EventBus::new();
        tokio::spawn(n.clone().run(store.clone(), bus.clone()));
        tokio::time::sleep(Duration::from_millis(50)).await;
        bus.publish(BusEvent::Alert(alert(1, Severity::Critical, "a")));
        bus.publish(BusEvent::Alert(alert(2, Severity::Info, "filtered")));
        bus.publish(BusEvent::Alert(alert(3, Severity::Warning, "b")));
        bus.publish(BusEvent::AlertResolved(alert(4, Severity::Warning, "c")));
        tokio::time::sleep(GROUP_DELAY + Duration::from_millis(500)).await;

        let got = bodies.lock().unwrap().clone();
        assert_eq!(got.len(), 1, "{got:?}");
        assert_eq!(got[0]["event"], "summary");
        assert_eq!(got[0]["title"], "2 nouvelles alertes");
        assert_eq!(got[0]["severity"], "critical");
    }
}
