//! `/api/auth/*` and the authentication middleware.
//!
//! The session is an HttpOnly cookie: no script can read it, and it never appears in a URL.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Instant,
};

use axum::{
    Extension, Json,
    extract::{ConnectInfo, Path, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{AppendHeaders, IntoResponse, Response},
};
use ipnet::IpNet;
use serde::Deserialize;
use serde_json::{Value, json};

use super::AppState;
use crate::{
    auth::{self, FAILURE_DELAY, REMEMBER_TTL},
    error::{AppError, AppResult},
    store::{auth as db, now},
};

/// The `__Host-` name can only be set over HTTPS. The names differ because a browser refuses to
/// replace a Secure cookie from a plain HTTP page of the same machine.
const COOKIE: &str = "constellation_session";
const COOKIE_TLS: &str = "__Host-constellation_session";

type Client = Option<Extension<ConnectInfo<SocketAddr>>>;

/// Who sent the request, inserted by `require_auth`. Both are `None` in the open demo.
#[derive(Clone, Debug)]
pub struct User {
    pub name: Option<String>,
    /// Hash of the session cookie.
    pub session: Option<String>,
}

/// Who to count failures for. `X-Forwarded-For` is only believed from a trusted proxy, and read
/// from its end: each proxy appends the address it saw, what comes before is the client's word.
fn client_ip(st: &AppState, client: Client, headers: &HeaderMap) -> IpAddr {
    let peer = client.map_or(
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        |Extension(ConnectInfo(a))| a.ip(),
    );
    forwarded_ip(peer, headers, &st.cfg.trusted_proxies)
}

fn forwarded_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> IpAddr {
    let is_trusted = |ip: IpAddr| trusted.iter().any(|n| n.contains(&ip));
    let mut ip = peer.to_canonical();
    let hops = headers
        .get_all("x-forwarded-for")
        .iter()
        .rev()
        .flat_map(|v| v.to_str().unwrap_or_default().rsplit(','));
    for hop in hops {
        let Ok(before) = hop.trim().parse::<IpAddr>() else {
            break;
        };
        if !is_trusted(ip) {
            break;
        }
        ip = before.to_canonical();
    }
    ip
}

fn cookie(headers: &HeaderMap, value: &str, max_age: i64) -> String {
    let tls = headers
        .get(header::ORIGIN)
        .is_some_and(|o| o.as_bytes().starts_with(b"https://"));
    let (name, secure) = if tls {
        (COOKIE_TLS, "; Secure")
    } else {
        (COOKIE, "")
    };
    format!("{name}={value}; Path=/; HttpOnly; SameSite=Strict; Max-Age={max_age}{secure}")
}

/// Hashes of the session cookies of a request.
fn session_hashes(headers: &HeaderMap) -> Vec<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .filter(|(k, _)| *k == COOKIE || *k == COOKIE_TLS)
        .take(4)
        .map(|(_, v)| auth::token_hash(v))
        .collect()
}

/// Local names and names already used to sign in. A client without `Host` is not a browser.
async fn known_host(st: &AppState, headers: &HeaderMap) -> AppResult<bool> {
    let Some(name) = auth::host_name(headers) else {
        return Ok(true);
    };
    if auth::is_local_name(&name) {
        return Ok(true);
    }
    Ok(st.store.call(|c| db::hosts(c)).await?.contains(&name))
}

async fn password_hash(st: &AppState) -> AppResult<Option<String>> {
    Ok(st.store.call(|c| db::password(c)).await?.map(|p| p.hash))
}

async fn journal(st: &AppState, level: &str, message: String) {
    st.store.log(&st.bus, level, "auth", message).await;
}

/// `setup`: no password yet, the first-start page is needed.
pub async fn config(State(st): State<AppState>, headers: HeaderMap) -> AppResult<Json<Value>> {
    let setup = st.auth.enabled()
        && password_hash(&st).await?.is_none()
        && known_host(&st, &headers).await?;
    Ok(Json(
        json!({ "enabled": st.auth.enabled(), "setup": setup }),
    ))
}

/// Runs a password check to its end even when the client leaves. Dropped halfway, it would free
/// `gate` while argon2 still runs, and count no failure: a loop of cut connections would then
/// pile up 19 MiB each.
async fn to_the_end<T: Send + 'static>(
    check: impl Future<Output = AppResult<T>> + Send + 'static,
) -> AppResult<T> {
    tokio::spawn(check).await?
}

/// Counts a wrong password or code, waits, and gives the answer to send.
async fn failure(st: &AppState, ip: IpAddr, what: &str) -> AppError {
    let locked = st.auth.record_failure(ip, Instant::now());
    if locked {
        journal(
            st,
            "warn",
            format!("Trop d'échecs de connexion depuis {ip} : bloqué 60 s"),
        )
        .await;
        return AppError::TooManyRequests;
    }
    journal(st, "warn", format!("{what} depuis {ip}")).await;
    AppError::Forbidden(what.to_string())
}

#[derive(Deserialize)]
pub struct LoginBody {
    username: String,
    password: String,
    #[serde(default)]
    remember: bool,
}

pub async fn login(
    State(st): State<AppState>,
    client: Client,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> AppResult<Response> {
    to_the_end(try_login(st, client, headers, body)).await
}

async fn try_login(
    st: AppState,
    client: Client,
    headers: HeaderMap,
    body: LoginBody,
) -> AppResult<Response> {
    if !st.auth.enabled() {
        return Err(AppError::BadRequest("authentification désactivée".into()));
    }
    let ip = client_ip(&st, client, &headers);
    let gate = st.auth.gate.lock().await;
    if st.auth.is_blocked(ip, Instant::now()) {
        return Err(AppError::TooManyRequests);
    }
    let Some(hash) = password_hash(&st).await? else {
        return Err(AppError::Conflict(
            "Aucun mot de passe n'est défini. Ouvrez Constellation par son adresse IP pour le choisir."
                .into(),
        ));
    };
    if !st
        .auth
        .check_credentials(&body.username, body.password, hash.clone())
        .await
    {
        let e = failure(&st, ip, "Échec de connexion").await;
        drop(gate);
        tokio::time::sleep(FAILURE_DELAY).await;
        return Err(match e {
            AppError::Forbidden(_) => AppError::Unauthorized,
            other => other,
        });
    }
    st.auth.record_success(ip);
    drop(gate);

    let ttl = if body.remember {
        REMEMBER_TTL
    } else {
        st.auth.ttl
    };
    let (token, created) = (auth::new_token(), now());
    let session = db::Session {
        id: auth::token_hash(&auth::new_token())[..16].to_string(),
        hash: auth::token_hash(&token),
        created,
        last_seen: created,
        expires: created + ttl,
        ip: ip.to_string(),
        agent: headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .chars()
            .take(200)
            .collect(),
    };
    let learned = auth::host_name(&headers).filter(|h| !h.is_empty() && !auth::is_local_name(h));
    let added = st
        .store
        .call(move |c| {
            let added = db::add_session(c, session, &hash)?;
            if let (true, Some(host)) = (added, learned) {
                db::add_host(c, host)?;
            }
            Ok(added)
        })
        .await?;
    if !added {
        // The password changed while it was being checked.
        return Err(AppError::Unauthorized);
    }
    journal(&st, "info", format!("Connexion réussie depuis {ip}")).await;
    Ok((
        [(header::SET_COOKIE, cookie(&headers, &token, ttl))],
        Json(json!({ "expires_at": created + ttl })),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct SetupBody {
    code: String,
    password: String,
}

/// First start: chooses the password, with the code written in the service's log.
pub async fn setup(
    State(st): State<AppState>,
    client: Client,
    headers: HeaderMap,
    Json(body): Json<SetupBody>,
) -> AppResult<Json<Value>> {
    to_the_end(try_setup(st, client, headers, body)).await
}

async fn try_setup(
    st: AppState,
    client: Client,
    headers: HeaderMap,
    body: SetupBody,
) -> AppResult<Json<Value>> {
    if !st.auth.enabled() || !known_host(&st, &headers).await? {
        return Err(AppError::Unauthorized);
    }
    let ip = client_ip(&st, client, &headers);
    let gate = st.auth.gate.lock().await;
    if st.auth.is_blocked(ip, Instant::now()) {
        return Err(AppError::TooManyRequests);
    }
    if password_hash(&st).await?.is_some() {
        return Err(already_set());
    }
    if !st.auth.check_setup_code(&body.code) {
        let e = failure(&st, ip, "Code de premier démarrage refusé").await;
        drop(gate);
        tokio::time::sleep(FAILURE_DELAY).await;
        return Err(e);
    }
    auth::check_new_password(&body.password).map_err(|m| AppError::BadRequest(m.into()))?;
    let hash = auth::hash(body.password).await?;
    if !st
        .store
        .call(move |c| db::replace_password(c, None, hash))
        .await?
    {
        return Err(already_set());
    }
    st.auth.record_success(ip);
    journal(&st, "info", format!("Mot de passe choisi depuis {ip}")).await;
    Ok(Json(json!({ "username": st.auth.username })))
}

fn already_set() -> AppError {
    AppError::Conflict("Un mot de passe est déjà défini.".into())
}

pub async fn me(Extension(user): Extension<User>) -> Json<Value> {
    Json(json!({ "username": user.name }))
}

/// Closes the sessions matching `which` and cuts their streams.
async fn close(
    st: &AppState,
    which: impl Fn(&db::Session) -> bool + Send + 'static,
) -> AppResult<usize> {
    let n = st
        .store
        .call(move |c| db::close_sessions(c, now(), which))
        .await?;
    st.auth.closed.send_replace(());
    Ok(n)
}

fn signed_in(user: User) -> AppResult<String> {
    user.session
        .ok_or_else(|| AppError::BadRequest("authentification désactivée".into()))
}

pub async fn logout(
    State(st): State<AppState>,
    Extension(user): Extension<User>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let hash = signed_in(user)?;
    close(&st, move |s| s.hash == hash).await?;
    Ok(signed_out(&headers))
}

fn signed_out(headers: &HeaderMap) -> Response {
    (
        StatusCode::NO_CONTENT,
        AppendHeaders([(header::SET_COOKIE, cookie(headers, "", 0))]),
    )
        .into_response()
}

#[derive(Deserialize)]
pub struct PasswordBody {
    current: String,
    new: String,
}

/// Changes the password and closes every session, this one included.
pub async fn change_password(
    State(st): State<AppState>,
    Extension(user): Extension<User>,
    client: Client,
    headers: HeaderMap,
    Json(body): Json<PasswordBody>,
) -> AppResult<Response> {
    signed_in(user)?;
    to_the_end(try_change_password(st, client, headers, body)).await
}

async fn try_change_password(
    st: AppState,
    client: Client,
    headers: HeaderMap,
    body: PasswordBody,
) -> AppResult<Response> {
    auth::check_new_password(&body.new).map_err(|m| AppError::BadRequest(m.into()))?;
    let ip = client_ip(&st, client, &headers);
    let gate = st.auth.gate.lock().await;
    if st.auth.is_blocked(ip, Instant::now()) {
        return Err(AppError::TooManyRequests);
    }
    let old = password_hash(&st).await?.ok_or(AppError::Unauthorized)?;
    if !auth::verify(body.current, old.clone()).await {
        let e = failure(&st, ip, "Mot de passe actuel refusé").await;
        drop(gate);
        tokio::time::sleep(FAILURE_DELAY).await;
        return Err(e);
    }
    st.auth.record_success(ip);
    let hash = auth::hash(body.new).await?;
    if !st
        .store
        .call(move |c| db::replace_password(c, Some(&old), hash))
        .await?
    {
        return Err(AppError::Unauthorized);
    }
    st.auth.closed.send_replace(());
    journal(
        &st,
        "info",
        format!("Mot de passe changé depuis {ip} : toutes les sessions sont fermées"),
    )
    .await;
    Ok(signed_out(&headers))
}

pub async fn sessions(
    State(st): State<AppState>,
    Extension(user): Extension<User>,
) -> AppResult<Json<Value>> {
    let current = signed_in(user)?;
    let all = st.store.call(|c| db::sessions(c, now())).await?;
    let list: Vec<Value> = all
        .iter()
        .map(|s| {
            json!({
                "id": s.id,
                "created": s.created,
                "last_seen": s.last_seen,
                "expires": s.expires,
                "ip": s.ip,
                "agent": s.agent,
                "current": s.hash == current,
            })
        })
        .collect();
    Ok(Json(json!(list)))
}

pub async fn close_session(
    State(st): State<AppState>,
    Extension(user): Extension<User>,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    signed_in(user)?;
    if close(&st, move |s| s.id == id).await? == 0 {
        return Err(AppError::NotFound);
    }
    journal(&st, "info", "Session fermée à distance".into()).await;
    Ok(StatusCode::NO_CONTENT)
}

/// Every request that changes something must come from Constellation's own pages.
pub async fn refuse_other_sites(req: Request, next: Next) -> AppResult<Response> {
    if !req.method().is_safe() && !auth::same_origin(req.headers()) {
        return Err(AppError::Forbidden(
            "Requête refusée : elle vient d'un autre site. Derrière un proxy, transmettez l'en-tête Host d'origine, port compris.".into(),
        ));
    }
    Ok(next.run(req).await)
}

pub async fn require_auth(
    State(st): State<AppState>,
    mut req: Request,
    next: Next,
) -> AppResult<Response> {
    let user = if st.auth.enabled() {
        let hashes = session_hashes(req.headers());
        if hashes.is_empty() || !known_host(&st, req.headers()).await? {
            return Err(AppError::Unauthorized);
        }
        let session = st
            .store
            .call(move |c| db::check_session(c, &hashes, now()))
            .await?
            .ok_or(AppError::Unauthorized)?;
        User {
            name: Some(st.auth.username.clone()),
            session: Some(session),
        }
    } else {
        User {
            name: None,
            session: None,
        }
    };
    req.extensions_mut().insert(user);
    Ok(next.run(req).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_address_only_from_a_trusted_proxy() {
        let trusted: Vec<IpNet> = ["127.0.0.1/32", "10.0.0.0/24", "::1/128"]
            .iter()
            .map(|n| n.parse().unwrap())
            .collect();
        let ip = |peer: &str, xff: &[&str]| {
            let mut h = HeaderMap::new();
            for v in xff {
                h.append("x-forwarded-for", v.parse().unwrap());
            }
            forwarded_ip(peer.parse().unwrap(), &h, &trusted).to_string()
        };
        // Directly connected: the header is the client's invention.
        assert_eq!(ip("192.168.1.9", &["1.1.1.1"]), "192.168.1.9");
        assert_eq!(ip("127.0.0.1", &["192.168.1.9"]), "192.168.1.9");
        assert_eq!(
            ip("::ffff:127.0.0.1", &["::ffff:192.168.1.9"]),
            "192.168.1.9"
        );
        assert_eq!(ip("::1", &["2001:db8::1"]), "2001:db8::1");
        // What the client sent itself comes first and is ignored.
        assert_eq!(ip("127.0.0.1", &["1.1.1.1, 192.168.1.9"]), "192.168.1.9");
        assert_eq!(ip("127.0.0.1", &["1.1.1.1", "192.168.1.9"]), "192.168.1.9");
        // Two proxies in a row.
        assert_eq!(
            ip("127.0.0.1", &["1.1.1.1, 192.168.1.9, 10.0.0.2"]),
            "192.168.1.9"
        );
        // Nothing usable: the proxy itself.
        assert_eq!(ip("127.0.0.1", &[]), "127.0.0.1");
        assert_eq!(ip("127.0.0.1", &["192.168.1.9, unknown"]), "127.0.0.1");
    }
}
