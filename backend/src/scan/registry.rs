//! Image update check against the image's registry (opt-in: `IMAGE_UPDATE_CHECK=true`).
//!
//! This is the only outbound call Constellation can make, and only when enabled: one `HEAD` of
//! the tag's manifest on the registry named by the image (Docker Hub, ghcr.io, quay.io…), with an
//! anonymous pull token when the registry asks for one. The digest it returns is compared with
//! the digests the local image was pulled with (`RepoDigests`). Nothing else is sent: no
//! credentials, no inventory, no telemetry.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_MANIFEST: usize = 4 << 20;

/// Manifest media types asked for: multi-arch indexes first, so the digest matches what
/// `docker pull <tag>` records in `RepoDigests`.
const ACCEPT: &str = "application/vnd.oci.image.index.v1+json, \
     application/vnd.docker.distribution.manifest.list.v2+json, \
     application/vnd.docker.distribution.manifest.v2+json, \
     application/vnd.oci.image.manifest.v1+json";

/// `registry/repository:tag`, normalized like the Docker CLI does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageRef {
    /// API host, e.g. `registry-1.docker.io`.
    pub registry: String,
    /// e.g. `library/nginx`.
    pub repository: String,
    pub tag: String,
    /// Name as `RepoDigests` writes it (`nginx`, `ghcr.io/owner/app`).
    pub name: String,
}

/// Parses an image reference. `None` for references pinned by digest or not parseable: there
/// is no tag to follow.
pub fn parse_image(image: &str) -> Option<ImageRef> {
    let image = image.trim();
    if image.is_empty() || image.contains('@') || image.starts_with("sha256:") {
        return None;
    }
    let (name, tag) = match image.rsplit_once(':') {
        Some((n, t)) if !t.contains('/') => (n, t),
        _ => (image, "latest"),
    };
    let parts: Vec<&str> = name.split('/').collect();
    let has_registry = parts.len() > 1
        && (parts[0].contains('.') || parts[0].contains(':') || parts[0] == "localhost");
    let (registry, repository, display) = if has_registry {
        let reg = parts[0];
        let repo = parts[1..].join("/");
        if reg == "docker.io" || reg == "index.docker.io" || reg == "registry-1.docker.io" {
            let repo = if parts.len() == 2 {
                format!("library/{repo}")
            } else {
                repo
            };
            let display = repo.strip_prefix("library/").unwrap_or(&repo).to_string();
            ("registry-1.docker.io".to_string(), repo, display)
        } else {
            (reg.to_string(), repo, name.to_string())
        }
    } else if parts.len() == 1 {
        (
            "registry-1.docker.io".to_string(),
            format!("library/{name}"),
            name.to_string(),
        )
    } else {
        (
            "registry-1.docker.io".to_string(),
            name.to_string(),
            name.to_string(),
        )
    };
    let valid = |s: &str| {
        !s.is_empty()
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || "._-/:".contains(c))
    };
    (valid(&registry) && valid(&repository) && valid(tag) && !tag.contains('/')).then(|| ImageRef {
        registry,
        repository,
        tag: tag.to_string(),
        name: display,
    })
}

/// Outcome of a check, as stored and shown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpdateStatus {
    UpToDate,
    Available,
    /// Built locally, pinned by digest, or pulled without a registry digest.
    Unknown,
    Error,
}

impl UpdateStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            UpdateStatus::UpToDate => "up_to_date",
            UpdateStatus::Available => "available",
            UpdateStatus::Unknown => "unknown",
            UpdateStatus::Error => "error",
        }
    }
}

/// Digests of `image` among the image's `RepoDigests` (`name@sha256:…`).
pub fn local_digests<'a>(image: &ImageRef, repo_digests: &'a [String]) -> Vec<&'a str> {
    repo_digests
        .iter()
        .filter_map(|d| d.split_once('@'))
        .filter(|(n, _)| {
            parse_image(n)
                .is_some_and(|r| r.registry == image.registry && r.repository == image.repository)
        })
        .map(|(_, d)| d)
        .collect()
}

pub fn compare(image: &ImageRef, repo_digests: &[String], remote: &str) -> UpdateStatus {
    let local = local_digests(image, repo_digests);
    if local.is_empty() {
        UpdateStatus::Unknown
    } else if local.contains(&remote) {
        UpdateStatus::UpToDate
    } else {
        UpdateStatus::Available
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    #[error("registre injoignable : {0}")]
    Http(#[from] reqwest::Error),
    #[error("réponse du registre : HTTP {0}")]
    Status(u16),
    #[error("authentification du registre refusée")]
    Auth,
    #[error("le registre n'a pas donné d'empreinte")]
    NoDigest,
}

pub fn client() -> anyhow::Result<reqwest::Client> {
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    Ok(reqwest::Client::builder()
        .timeout(TIMEOUT)
        .connect_timeout(TIMEOUT)
        .redirect(reqwest::redirect::Policy::limited(3))
        .user_agent(concat!("Constellation/", env!("CARGO_PKG_VERSION")))
        .build()?)
}

/// `Bearer realm="…",service="…",scope="…"`.
fn bearer_challenge(header: &str) -> Option<Vec<(String, String)>> {
    let rest = header.trim().strip_prefix("Bearer ")?;
    let mut out = Vec::new();
    let mut s = rest;
    while let Some((k, v)) = s.split_once('=') {
        let k = k.trim().trim_start_matches(',').trim().to_string();
        let v = v.trim_start();
        let (val, next) = if let Some(q) = v.strip_prefix('"') {
            let end = q.find('"')?;
            (&q[..end], &q[end + 1..])
        } else {
            let end = v.find(',').unwrap_or(v.len());
            (&v[..end], &v[end..])
        };
        out.push((k, val.to_string()));
        s = next;
    }
    Some(out)
}

#[derive(Deserialize)]
struct TokenResponse {
    token: Option<String>,
    access_token: Option<String>,
}

/// Anonymous pull token from the realm of a `WWW-Authenticate` challenge. The realm must use
/// the scheme of the registry itself (https in production).
async fn anonymous_token(
    client: &reqwest::Client,
    challenge: &str,
    scheme: &str,
    image: &ImageRef,
) -> Result<String, RegistryError> {
    let params = bearer_challenge(challenge).ok_or(RegistryError::Auth)?;
    let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let realm = get("realm").ok_or(RegistryError::Auth)?;
    if !realm.starts_with(&format!("{scheme}://")) {
        return Err(RegistryError::Auth);
    }
    let scope = get("scope").unwrap_or_else(|| format!("repository:{}:pull", image.repository));
    let mut q = vec![("scope", scope)];
    if let Some(s) = get("service") {
        q.push(("service", s));
    }
    let resp = client.get(&realm).query(&q).send().await?;
    if !resp.status().is_success() {
        return Err(RegistryError::Auth);
    }
    let t: TokenResponse = resp.json().await?;
    t.token.or(t.access_token).ok_or(RegistryError::Auth)
}

/// Digest of the manifest `image` points to on its registry. `base` is the registry URL
/// (`https://registry-1.docker.io`; tests use a local http server).
pub async fn remote_digest(
    client: &reqwest::Client,
    base: &str,
    image: &ImageRef,
) -> Result<String, RegistryError> {
    let url = format!("{base}/v2/{}/manifests/{}", image.repository, image.tag);
    let scheme = base.split("://").next().unwrap_or("https");
    let mut token: Option<String> = None;
    for attempt in 0..2 {
        let mut req = client.head(&url).header(reqwest::header::ACCEPT, ACCEPT);
        if let Some(t) = &token {
            req = req.bearer_auth(t);
        }
        let resp = req.send().await?;
        let status = resp.status();
        if status == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
            let challenge = resp
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|v| v.to_str().ok())
                .ok_or(RegistryError::Auth)?
                .to_string();
            token = Some(anonymous_token(client, &challenge, scheme, image).await?);
            continue;
        }
        if status == reqwest::StatusCode::UNAUTHORIZED || status == reqwest::StatusCode::FORBIDDEN {
            return Err(RegistryError::Auth);
        }
        if !status.is_success() {
            return Err(RegistryError::Status(status.as_u16()));
        }
        if let Some(d) = resp
            .headers()
            .get("docker-content-digest")
            .and_then(|v| v.to_str().ok())
            .filter(|d| d.starts_with("sha256:"))
        {
            return Ok(d.to_string());
        }
        // No digest header on HEAD: the digest is the SHA-256 of the manifest bytes.
        let mut req = client.get(&url).header(reqwest::header::ACCEPT, ACCEPT);
        if let Some(t) = &token {
            req = req.bearer_auth(t);
        }
        let mut resp = req.send().await?;
        if !resp.status().is_success() {
            return Err(RegistryError::Status(resp.status().as_u16()));
        }
        let mut hasher = Sha256::new();
        let mut read = 0usize;
        while let Some(chunk) = resp.chunk().await? {
            read += chunk.len();
            if read > MAX_MANIFEST {
                return Err(RegistryError::NoDigest);
            }
            hasher.update(&chunk);
        }
        let hex: String = hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        return Ok(format!("sha256:{hex}"));
    }
    Err(RegistryError::Auth)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_references_like_the_docker_cli() {
        let p = |s: &str| parse_image(s).map(|r| (r.registry, r.repository, r.tag, r.name));
        let hub = |repo: &str, tag: &str, name: &str| {
            Some((
                "registry-1.docker.io".to_string(),
                repo.to_string(),
                tag.to_string(),
                name.to_string(),
            ))
        };
        assert_eq!(p("nginx"), hub("library/nginx", "latest", "nginx"));
        assert_eq!(p("caddy:2.10"), hub("library/caddy", "2.10", "caddy"));
        assert_eq!(
            p("grafana/grafana:12.3"),
            hub("grafana/grafana", "12.3", "grafana/grafana")
        );
        assert_eq!(
            p("docker.io/library/redis:7"),
            hub("library/redis", "7", "redis")
        );
        assert_eq!(
            p("ghcr.io/home-assistant/home-assistant:2026.12"),
            Some((
                "ghcr.io".into(),
                "home-assistant/home-assistant".into(),
                "2026.12".into(),
                "ghcr.io/home-assistant/home-assistant".into()
            ))
        );
        assert_eq!(
            p("localhost:5000/app"),
            Some((
                "localhost:5000".into(),
                "app".into(),
                "latest".into(),
                "localhost:5000/app".into()
            ))
        );
        assert_eq!(p("nginx@sha256:abcd"), None, "pinned by digest");
        assert_eq!(p("sha256:abcd"), None);
        assert_eq!(p(""), None);
    }

    #[test]
    fn compares_with_the_matching_repo_digest_only() {
        let img = parse_image("grafana/grafana:12.3").unwrap();
        let digests = vec![
            "grafana/grafana@sha256:aaa".to_string(),
            "other/image@sha256:bbb".to_string(),
        ];
        assert_eq!(
            compare(&img, &digests, "sha256:aaa"),
            UpdateStatus::UpToDate
        );
        assert_eq!(
            compare(&img, &digests, "sha256:bbb"),
            UpdateStatus::Available
        );
        assert_eq!(compare(&img, &[], "sha256:aaa"), UpdateStatus::Unknown);
        let lib = parse_image("caddy:2.10").unwrap();
        assert_eq!(
            compare(&lib, &["caddy@sha256:ccc".into()], "sha256:ccc"),
            UpdateStatus::UpToDate
        );
    }

    #[test]
    fn parses_bearer_challenges() {
        let c = bearer_challenge(
            r#"Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/nginx:pull""#,
        )
        .unwrap();
        assert_eq!(
            c[0],
            ("realm".into(), "https://auth.docker.io/token".into())
        );
        assert_eq!(c[1], ("service".into(), "registry.docker.io".into()));
        assert_eq!(
            c[2],
            ("scope".into(), "repository:library/nginx:pull".into())
        );
        assert!(bearer_challenge("Basic realm=x").is_none());
    }

    /// A registry that demands a token, like Docker Hub: 401 + challenge, token endpoint, then
    /// the digest header; and one that gives no digest header (the body is hashed).
    #[tokio::test]
    async fn follows_the_token_flow_of_a_real_http_registry() {
        use axum::{
            Router,
            http::{HeaderMap, StatusCode, header},
            response::IntoResponse,
            routing::get,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let realm = format!("{base}/token");
        let manifest = move |headers: HeaderMap| {
            let realm = realm.clone();
            async move {
                let authed = headers
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    == Some("Bearer t0k");
                if !authed {
                    return (
                        StatusCode::UNAUTHORIZED,
                        [(
                            header::WWW_AUTHENTICATE,
                            format!(r#"Bearer realm="{realm}",service="test",scope="repository:library/app:pull""#),
                        )],
                    )
                        .into_response();
                }
                (
                    StatusCode::OK,
                    [("docker-content-digest", "sha256:feed")],
                    "",
                )
                    .into_response()
            }
        };
        let app = Router::new()
            .route("/v2/library/app/manifests/1.0", get(manifest))
            .route(
                "/token",
                get(|q: axum::extract::RawQuery| async move {
                    assert!(
                        q.0.unwrap_or_default()
                            .contains("scope=repository%3Alibrary%2Fapp%3Apull")
                    );
                    axum::Json(serde_json::json!({ "token": "t0k" }))
                }),
            )
            .route(
                "/v2/plain/manifests/2",
                get(|| async { "{\"schemaVersion\":2}" }),
            )
            .route(
                "/v2/missing/manifests/x",
                get(|| async { StatusCode::NOT_FOUND }),
            );
        tokio::spawn(async move { axum::serve(listener, app).await });
        let client = client().unwrap();

        let app_ref = parse_image("app:1.0").unwrap();
        assert_eq!(
            remote_digest(&client, &base, &app_ref).await.unwrap(),
            "sha256:feed"
        );

        let plain = ImageRef {
            registry: "local".into(),
            repository: "plain".into(),
            tag: "2".into(),
            name: "plain".into(),
        };
        let expected: String = Sha256::digest(b"{\"schemaVersion\":2}")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(
            remote_digest(&client, &base, &plain).await.unwrap(),
            format!("sha256:{expected}")
        );

        let missing = ImageRef {
            repository: "missing".into(),
            tag: "x".into(),
            ..plain
        };
        assert!(matches!(
            remote_digest(&client, &base, &missing).await,
            Err(RegistryError::Status(404))
        ));
    }
}
