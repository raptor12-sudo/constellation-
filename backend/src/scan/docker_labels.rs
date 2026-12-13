//! Container labels that customize how a container is shown, and the public URLs a container
//! declares to Traefik.
//!
//! Display labels use the `constellation.` prefix; the `dockpeek.` names are accepted too so
//! that existing compose files work unchanged:
//! - `link`: URL of the container name (http or https only);
//! - `https`: published ports to open in https;
//! - `ports`: extra ports to show next to the published ones;
//! - `tags`: comma-separated tags;
//! - `port-range-grouping`: group consecutive ports into ranges (true / false).
//!
//! Only these labels and the Traefik router rules are read: other labels may carry secrets
//! (basic-auth hashes, tokens) and are never stored.

use std::collections::{BTreeSet, HashMap};

use serde::Serialize;

const PREFIXES: [&str; 2] = ["constellation.", "dockpeek."];
const MAX_TAGS: usize = 10;
const MAX_TAG_LEN: usize = 32;
const MAX_URL_LEN: usize = 512;

/// What the labels of a container say about its links.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ContainerLinks {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub https_ports: Vec<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extra_ports: Vec<u16>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_ranges: Option<bool>,
    /// Public URLs from Traefik router rules (`Host(...)`, optional `PathPrefix(...)`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub traefik: Vec<String>,
}

impl ContainerLinks {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

fn label<'a>(labels: &'a HashMap<String, String>, key: &str) -> Option<&'a str> {
    PREFIXES
        .iter()
        .find_map(|p| labels.get(&format!("{p}{key}")))
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
}

fn ports(v: Option<&str>) -> Vec<u16> {
    let set: BTreeSet<u16> = v
        .unwrap_or("")
        .split(',')
        .filter_map(|p| p.trim().parse::<u16>().ok())
        .filter(|p| *p > 0)
        .collect();
    set.into_iter().collect()
}

fn web_url(v: &str) -> Option<String> {
    let lower = v.to_ascii_lowercase();
    let ok = (lower.starts_with("http://") || lower.starts_with("https://"))
        && v.len() <= MAX_URL_LEN
        && !v.chars().any(|c| c.is_whitespace() || c.is_control());
    ok.then(|| v.to_string())
}

fn boolean(v: Option<&str>) -> Option<bool> {
    match v?.to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

/// Arguments of every `name(...)` call in a Traefik rule (backtick or double-quote strings).
/// `Host` does not match `HostRegexp` or `HostSNI`.
fn rule_args(rule: &str, name: &str) -> Vec<String> {
    let mut out = Vec::new();
    let pat = format!("{name}(");
    let mut rest = rule;
    while let Some(i) = rest.find(&pat) {
        let before = rest[..i].chars().next_back();
        let call = &rest[i + pat.len()..];
        let end = call.find(')').unwrap_or(call.len());
        if !before.is_some_and(|c| c.is_ascii_alphanumeric()) {
            for part in call[..end].split(',') {
                let s = part.trim().trim_matches(|c| c == '`' || c == '"');
                if !s.is_empty() {
                    out.push(s.to_string());
                }
            }
        }
        rest = &call[end..];
    }
    out
}

fn valid_host(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
}

fn valid_path(p: &str) -> bool {
    p.starts_with('/')
        && p.len() <= 256
        && !p
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '{' || c == '}')
}

/// URLs of the Traefik routers declared by `labels`.
fn traefik_urls(labels: &HashMap<String, String>) -> Vec<String> {
    if labels
        .get("traefik.enable")
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("false"))
    {
        return Vec::new();
    }
    let mut urls = BTreeSet::new();
    for (k, rule) in labels {
        let Some(router) = k
            .strip_prefix("traefik.http.routers.")
            .and_then(|r| r.strip_suffix(".rule"))
        else {
            continue;
        };
        let base = format!("traefik.http.routers.{router}");
        let entrypoints = labels
            .get(&format!("{base}.entrypoints"))
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        let tls = labels
            .get(&format!("{base}.tls"))
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("true"))
            || labels
                .keys()
                .any(|l| l.starts_with(&format!("{base}.tls.")))
            || entrypoints
                .split(',')
                .any(|e| matches!(e.trim(), "websecure" | "https" | "web-secure" | "secure"));
        let scheme = if tls { "https" } else { "http" };
        let paths = rule_args(rule, "PathPrefix");
        let path = match paths.as_slice() {
            [p] if valid_path(p) && p != "/" => p.as_str(),
            _ => "",
        };
        for host in rule_args(rule, "Host").iter().filter(|h| valid_host(h)) {
            urls.insert(format!("{scheme}://{}{path}", host.to_ascii_lowercase()));
        }
    }
    urls.into_iter().collect()
}

/// Reads the display labels and the Traefik routes of a container.
pub fn links(labels: &HashMap<String, String>) -> ContainerLinks {
    let mut tags: Vec<String> = Vec::new();
    for t in label(labels, "tags").unwrap_or("").split(',') {
        let t: String = t.trim().chars().take(MAX_TAG_LEN).collect();
        if !t.is_empty() && !tags.contains(&t) && tags.len() < MAX_TAGS {
            tags.push(t);
        }
    }
    ContainerLinks {
        link: label(labels, "link").and_then(web_url),
        https_ports: ports(label(labels, "https")),
        extra_ports: ports(label(labels, "ports")),
        tags,
        port_ranges: boolean(label(labels, "port-range-grouping")),
        traefik: traefik_urls(labels),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn l(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn reads_constellation_and_dockpeek_labels() {
        let c = links(&l(&[
            ("dockpeek.ports", "9090, 8080,abc,0"),
            ("dockpeek.https", "3001"),
            ("constellation.https", "8443"),
            ("dockpeek.link", "https://grafana.home.lan"),
            ("dockpeek.tags", "monitoring, prod,monitoring,,"),
            ("dockpeek.port-range-grouping", "false"),
            (
                "traefik.http.middlewares.auth.basicauth.users",
                "admin:$apr1$secret",
            ),
        ]));
        assert_eq!(c.extra_ports, [8080, 9090]);
        // The constellation. label wins over the dockpeek. one.
        assert_eq!(c.https_ports, [8443]);
        assert_eq!(c.link.as_deref(), Some("https://grafana.home.lan"));
        assert_eq!(c.tags, ["monitoring", "prod"]);
        assert_eq!(c.port_ranges, Some(false));
        let json = serde_json::to_string(&c).unwrap();
        assert!(!json.contains("apr1"), "other labels are never kept");
    }

    #[test]
    fn rejects_non_web_links() {
        for bad in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "https://a b",
            "",
        ] {
            let c = links(&l(&[("constellation.link", bad)]));
            assert_eq!(c.link, None, "{bad}");
        }
        assert!(links(&l(&[])).is_empty());
    }

    #[test]
    fn extracts_traefik_urls() {
        let c = links(&l(&[
            ("traefik.enable", "true"),
            (
                "traefik.http.routers.app.rule",
                "Host(`App.example.com`) && PathPrefix(`/api`)",
            ),
            ("traefik.http.routers.app.entrypoints", "websecure"),
            (
                "traefik.http.routers.alt.rule",
                "Host(`a.lan`, `b.lan`) || Host(\"c.lan\")",
            ),
            ("traefik.http.routers.alt.tls.certresolver", "le"),
            ("traefik.http.routers.plain.rule", "Host(`plain.lan`)"),
            ("traefik.http.routers.plain.entrypoints", "web"),
            (
                "traefik.http.routers.rx.rule",
                "HostRegexp(`{sub:[a-z]+}.lan`)",
            ),
            ("traefik.tcp.routers.db.rule", "HostSNI(`db.lan`)"),
        ]));
        assert_eq!(
            c.traefik,
            [
                "http://plain.lan",
                "https://a.lan",
                "https://app.example.com/api",
                "https://b.lan",
                "https://c.lan",
            ]
        );
        let off = links(&l(&[
            ("traefik.enable", "false"),
            ("traefik.http.routers.app.rule", "Host(`app.lan`)"),
        ]));
        assert!(off.traefik.is_empty());
    }
}
