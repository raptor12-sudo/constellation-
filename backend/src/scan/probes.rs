//! Active application probes on hosts already in the inventory (and therefore inside the
//! authorized subnets): TLS certificate, web page title, server header and favicon hash.
//!
//! The probe only reads what a browser would get from the landing page: one GET for the page,
//! one for the favicon, a few redirects at most, all on the same host. It never follows a link
//! to another host and never sends credentials.

use std::{net::Ipv4Addr, sync::Arc, time::Duration};

use base64::Engine;
use futures_util::{StreamExt, stream};

use super::{Port, x509};
use crate::observe::{CertObs, Observation, WebObs};

const TIMEOUT: Duration = Duration::from_secs(6);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PAGE: usize = 256 * 1024;
const MAX_ICON: usize = 128 * 1024;
/// Probes running at once.
const CONCURRENCY: usize = 4;

/// Ports that speak TLS when nmap could not name the service.
const TLS_PORTS: &[u16] = &[443, 4443, 5001, 7443, 8006, 8443, 9443, 10443, 8834];
/// Ports that speak plain HTTP when nmap could not name the service.
const HTTP_PORTS: &[u16] = &[
    80, 81, 3000, 5000, 8000, 8008, 8080, 8081, 8088, 8123, 8888, 9000,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WebTarget {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub tls: bool,
}

/// Web endpoints among the open ports of one IP.
pub fn web_targets(ip: Ipv4Addr, ports: &[Port]) -> Vec<WebTarget> {
    ports
        .iter()
        .filter(|p| p.proto == "tcp")
        .filter_map(|p| {
            let svc = p.service.as_deref().unwrap_or("").to_ascii_lowercase();
            let tls = svc.contains("https")
                || svc.starts_with("ssl")
                || svc.contains("tls")
                || (svc.is_empty() || svc == "unknown") && TLS_PORTS.contains(&p.port)
                || TLS_PORTS.contains(&p.port) && svc.starts_with("http");
            let http = svc.starts_with("http")
                || (svc.is_empty() || svc == "unknown") && HTTP_PORTS.contains(&p.port);
            (tls || http).then_some(WebTarget {
                ip,
                port: p.port,
                tls,
            })
        })
        .collect()
}

/// MurmurHash3 x86 32-bit, seed 0, as a signed integer (the Shodan `http.favicon.hash` value).
pub fn mmh3_32(data: &[u8]) -> i32 {
    const C1: u32 = 0xcc9e_2d51;
    const C2: u32 = 0x1b87_3593;
    let mut h: u32 = 0;
    let mut chunks = data.chunks_exact(4);
    for c in &mut chunks {
        let mut k = u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
        h = h.rotate_left(13).wrapping_mul(5).wrapping_add(0xe654_6b64);
    }
    let tail = chunks.remainder();
    let mut k: u32 = 0;
    for (i, b) in tail.iter().enumerate() {
        k |= (*b as u32) << (8 * i);
    }
    if !tail.is_empty() {
        k = k.wrapping_mul(C1).rotate_left(15).wrapping_mul(C2);
        h ^= k;
    }
    h ^= data.len() as u32;
    h ^= h >> 16;
    h = h.wrapping_mul(0x85eb_ca6b);
    h ^= h >> 13;
    h = h.wrapping_mul(0xc2b2_ae35);
    h ^= h >> 16;
    h as i32
}

/// Favicon hash the way Shodan computes it: MurmurHash3 of the base64 text with a newline every
/// 76 characters and at the end (Python's `base64.encodebytes`).
pub fn favicon_hash(icon: &[u8]) -> i32 {
    let b64 = base64::engine::general_purpose::STANDARD.encode(icon);
    let mut text = String::with_capacity(b64.len() + b64.len() / 76 + 1);
    for chunk in b64.as_bytes().chunks(76) {
        text.push_str(&String::from_utf8_lossy(chunk));
        text.push('\n');
    }
    mmh3_32(text.as_bytes())
}

fn decode_entities(s: &str) -> String {
    s.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&#039;", "'")
        .replace("&nbsp;", " ")
}

/// Text of the first `<title>`, whitespace collapsed, at most 200 characters.
pub fn extract_title(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let start = lower.find("<title")?;
    let open_end = start + lower[start..].find('>')? + 1;
    let close = open_end + lower[open_end..].find("</title")?;
    let raw = decode_entities(&html[open_end..close]);
    let t: String = raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(200)
        .collect();
    (!t.is_empty()).then_some(t)
}

/// `href` of the first `<link rel="…icon…">`.
pub fn extract_icon_href(html: &str) -> Option<String> {
    let lower = html.to_ascii_lowercase();
    let mut from = 0;
    while let Some(i) = lower[from..].find("<link") {
        let s = from + i;
        let e = s + lower[s..].find('>')?;
        let tag = &html[s..e];
        let tag_l = &lower[s..e];
        from = e;
        let rel = attr(tag, tag_l, "rel")
            .unwrap_or_default()
            .to_ascii_lowercase();
        if rel.split_whitespace().any(|r| r == "icon") {
            if let Some(h) = attr(tag, tag_l, "href").filter(|h| !h.is_empty()) {
                return Some(decode_entities(&h));
            }
        }
    }
    None
}

fn attr(tag: &str, tag_l: &str, name: &str) -> Option<String> {
    let mut from = 0;
    while let Some(i) = tag_l[from..].find(name) {
        let s = from + i;
        from = s + name.len();
        // Whole attribute name only.
        if s > 0 && !tag_l.as_bytes()[s - 1].is_ascii_whitespace() {
            continue;
        }
        let rest = tag[from..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else {
            continue;
        };
        let rest = rest.trim_start();
        return Some(match rest.chars().next()? {
            q @ ('"' | '\'') => rest[1..].split(q).next()?.to_string(),
            _ => rest
                .split(|c: char| c.is_whitespace() || c == '>')
                .next()?
                .to_string(),
        });
    }
    None
}

/// HTTP client for probes: certificates are inspected, not trusted; redirects stay on the host.
pub fn client() -> anyhow::Result<reqwest::Client> {
    // reqwest is built without a default provider and panics without one; `main` installs ring
    // already, this makes the probe independent of start-up order (no-op if installed).
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let policy = reqwest::redirect::Policy::custom(|a| {
        let same = a
            .previous()
            .first()
            .is_some_and(|p| p.host_str() == a.url().host_str());
        if a.previous().len() >= 3 || !same {
            a.stop()
        } else {
            a.follow()
        }
    });
    Ok(reqwest::Client::builder()
        .timeout(TIMEOUT)
        .connect_timeout(CONNECT_TIMEOUT)
        .tls_danger_accept_invalid_certs(true)
        .tls_info(true)
        .redirect(policy)
        .no_proxy()
        .user_agent(concat!("Constellation/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

async fn read_limited(mut resp: reqwest::Response, max: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    while let Ok(Some(chunk)) = resp.chunk().await {
        let room = max.saturating_sub(buf.len());
        buf.extend_from_slice(&chunk[..chunk.len().min(room)]);
        if buf.len() >= max {
            break;
        }
    }
    buf
}

/// Probes one endpoint. `None` when nothing answered.
pub async fn probe(http: &reqwest::Client, t: WebTarget) -> Vec<Observation> {
    let scheme = if t.tls { "https" } else { "http" };
    let url = format!("{scheme}://{}:{}/", t.ip, t.port);
    let Ok(resp) = http.get(&url).send().await else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if let Some(cert) = resp
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(|i| i.peer_certificate())
        .and_then(x509::parse)
    {
        out.push(Observation::TlsCert(CertObs {
            ip: t.ip,
            port: t.port,
            cert,
        }));
    }
    let status = resp.status().as_u16();
    let server = resp
        .headers()
        .get(reqwest::header::SERVER)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.chars().take(120).collect::<String>());
    let final_url = resp.url().clone();
    let html = String::from_utf8_lossy(&read_limited(resp, MAX_PAGE).await).into_owned();
    let title = extract_title(&html);
    let icon_url = extract_icon_href(&html)
        .and_then(|h| final_url.join(&h).ok())
        .or_else(|| final_url.join("/favicon.ico").ok())
        // Never fetch an icon from another host.
        .filter(|u| u.host_str() == final_url.host_str());
    let mut favicon = None;
    if let Some(u) = icon_url {
        if let Ok(r) = http.get(u).send().await {
            if r.status().is_success() {
                let bytes = read_limited(r, MAX_ICON).await;
                if !bytes.is_empty() && bytes.len() < MAX_ICON {
                    favicon = Some(favicon_hash(&bytes));
                }
            }
        }
    }
    out.push(Observation::WebPage(WebObs {
        ip: t.ip,
        port: t.port,
        tls: t.tls,
        status,
        title,
        server,
        favicon_mmh3: favicon,
    }));
    out
}

/// Probes every target, a few at a time.
pub async fn probe_all(targets: Vec<WebTarget>) -> anyhow::Result<Vec<Observation>> {
    let http = Arc::new(client()?);
    let res: Vec<Vec<Observation>> = stream::iter(targets)
        .map(|t| {
            let http = http.clone();
            async move { probe(&http, t).await }
        })
        .buffer_unordered(CONCURRENCY)
        .collect()
        .await;
    Ok(res.into_iter().flatten().collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn port(p: u16, svc: Option<&str>) -> Port {
        Port {
            port: p,
            proto: "tcp".into(),
            service: svc.map(String::from),
            product: None,
            version: None,
        }
    }

    #[test]
    fn murmur3_reference_vectors() {
        // Values from the reference implementation (Python `mmh3.hash`).
        assert_eq!(mmh3_32(b""), 0);
        assert_eq!(mmh3_32(b"hello"), 613_153_351);
        assert_eq!(mmh3_32(b"Hello, world!"), -1_070_186_941);
        assert_eq!(
            mmh3_32(b"The quick brown fox jumps over the lazy dog"),
            776_992_547
        );
        // `mmh3.hash(base64.encodebytes(bytes(range(256)) * 3))`
        let icon: Vec<u8> = (0..3).flat_map(|_| 0u8..=255).collect();
        assert_eq!(favicon_hash(&icon), 1_836_528_006);
    }

    #[test]
    fn titles_and_icons() {
        let html = r#"<html><head><TITLE>
            Synology&nbsp;DiskStation &amp; co
          </TITLE><link rel="shortcut icon" href='/webman/favicon.ico?v=1'>
          <link rel=stylesheet href=x.css></head>"#;
        assert_eq!(
            extract_title(html).as_deref(),
            Some("Synology DiskStation & co")
        );
        assert_eq!(
            extract_icon_href(html).as_deref(),
            Some("/webman/favicon.ico?v=1")
        );
        assert_eq!(extract_title("<title></title>"), None);
        assert_eq!(
            extract_icon_href("<link rel=apple-touch-icon href=a.png>"),
            None
        );
        assert_eq!(
            extract_icon_href("<link href=i.png rel=icon>").as_deref(),
            Some("i.png")
        );
    }

    fn b64(s: &str) -> Vec<u8> {
        base64::engine::general_purpose::STANDARD
            .decode(s.split_whitespace().collect::<String>())
            .unwrap()
    }

    /// Minimal blocking HTTP(S) server: `/` returns a page with a title and an icon link,
    /// `/static/fav.ico` returns `icon`, anything else 404.
    fn serve(tls: bool, icon: Vec<u8>) -> u16 {
        use std::io::Write;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let config = tls.then(|| {
            let cert = rustls::pki_types::CertificateDer::from(b64(include_str!(
                "testdata/nas-selfsigned.der.b64"
            )));
            let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
                b64(include_str!("testdata/nas-selfsigned.key.b64")).into(),
            );
            #[allow(deprecated)]
            let builder = rustls::ServerConfig::builder();
            Arc::new(
                builder
                    .with_no_client_auth()
                    .with_single_cert(vec![cert], key)
                    .unwrap(),
            )
        });
        std::thread::spawn(move || {
            for stream in listener.incoming().take(4) {
                let Ok(mut tcp) = stream else { continue };
                let handle = |io: &mut dyn ReadWrite| {
                    let mut req = Vec::new();
                    let mut buf = [0u8; 1024];
                    while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                        match io.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => req.extend_from_slice(&buf[..n]),
                        }
                    }
                    let line = String::from_utf8_lossy(&req);
                    let (status, body): (&str, Vec<u8>) = if line.starts_with("GET / ") {
                        ("200 OK", b"<html><head><title>NAS &amp; co</title><link rel=icon href=/static/fav.ico></head></html>".to_vec())
                    } else if line.starts_with("GET /static/fav.ico ") {
                        ("200 OK", icon.clone())
                    } else {
                        ("404 Not Found", Vec::new())
                    };
                    let head = format!(
                        "HTTP/1.1 {status}\r\nServer: test-httpd\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = io.write_all(head.as_bytes());
                    let _ = io.write_all(&body);
                    let _ = io.flush();
                };
                match &config {
                    Some(cfg) => {
                        let Ok(mut conn) = rustls::ServerConnection::new(cfg.clone()) else {
                            continue;
                        };
                        let mut s = rustls::Stream::new(&mut conn, &mut tcp);
                        handle(&mut s);
                        s.conn.send_close_notify();
                        let _ = s.flush();
                    }
                    None => handle(&mut tcp),
                }
            }
        });
        port
    }

    trait ReadWrite: std::io::Read + std::io::Write {}
    impl<T: std::io::Read + std::io::Write> ReadWrite for T {}

    #[tokio::test]
    async fn probes_a_real_https_endpoint() {
        let icon: Vec<u8> = (0..3).flat_map(|_| 0u8..=255).collect();
        let port = serve(true, icon);
        let http = client().unwrap();
        let obs = probe(
            &http,
            WebTarget {
                ip: Ipv4Addr::LOCALHOST,
                port,
                tls: true,
            },
        )
        .await;
        let cert = obs.iter().find_map(|o| match o {
            Observation::TlsCert(c) => Some(c),
            _ => None,
        });
        let cert = cert.expect("certificate read over TLS");
        assert_eq!(cert.cert.subject_cn.as_deref(), Some("nas.home.lan"));
        assert!(cert.cert.self_signed);
        let web = obs.iter().find_map(|o| match o {
            Observation::WebPage(w) => Some(w),
            _ => None,
        });
        let web = web.expect("landing page");
        assert_eq!(web.status, 200);
        assert_eq!(web.title.as_deref(), Some("NAS & co"));
        assert_eq!(web.server.as_deref(), Some("test-httpd"));
        assert_eq!(web.favicon_mmh3, Some(1_836_528_006));
    }

    #[tokio::test]
    async fn plain_http_and_closed_port() {
        let port = serve(false, b"icon".to_vec());
        let http = client().unwrap();
        let obs = probe(
            &http,
            WebTarget {
                ip: Ipv4Addr::LOCALHOST,
                port,
                tls: false,
            },
        )
        .await;
        assert_eq!(obs.len(), 1);
        let Observation::WebPage(w) = &obs[0] else {
            panic!("expected a web page")
        };
        assert_eq!(w.title.as_deref(), Some("NAS & co"));
        assert!(w.favicon_mmh3.is_some());
        // Nothing listening: no observation at all.
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let none = probe(
            &http,
            WebTarget {
                ip: Ipv4Addr::LOCALHOST,
                port: closed,
                tls: false,
            },
        )
        .await;
        assert!(none.is_empty());
    }

    #[test]
    fn web_targets_from_ports() {
        let ip = "10.0.0.5".parse().unwrap();
        let t = web_targets(
            ip,
            &[
                port(22, Some("ssh")),
                port(443, Some("https")),
                port(80, Some("http")),
                port(5001, Some("http")),
                port(8443, None),
                port(9100, Some("jetdirect")),
                port(631, Some("ipp")),
            ],
        );
        let got: Vec<(u16, bool)> = t.iter().map(|t| (t.port, t.tls)).collect();
        assert_eq!(got, [(443, true), (80, false), (5001, true), (8443, true)]);
    }
}
