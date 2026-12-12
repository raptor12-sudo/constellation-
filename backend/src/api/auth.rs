//! `/api/auth/*` and the authentication middleware.

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Instant,
};

use axum::{
    Extension, Json,
    extract::{ConnectInfo, Request, State},
    http::header,
    middleware::Next,
    response::Response,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::AppState;
use crate::{
    auth::FAILURE_DELAY,
    error::{AppError, AppResult},
    store::now,
};

/// Authenticated username, inserted by `require_auth`.
#[derive(Clone, Debug)]
pub struct User(pub Option<String>);

pub async fn config(State(st): State<AppState>) -> Json<Value> {
    Json(json!({ "enabled": st.auth.enabled() }))
}

#[derive(Deserialize)]
pub struct LoginBody {
    pub username: String,
    pub password: String,
}

#[derive(Serialize)]
pub struct LoginResponse {
    pub token: String,
    pub expires_at: i64,
}

pub async fn login(
    State(st): State<AppState>,
    conn: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(body): Json<LoginBody>,
) -> AppResult<Json<LoginResponse>> {
    if !st.auth.enabled() {
        return Err(AppError::BadRequest("authentification désactivée".into()));
    }
    let ip: IpAddr = conn
        .map(|Extension(ConnectInfo(a))| a.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    if st.auth.is_blocked(ip, Instant::now()) {
        return Err(AppError::TooManyRequests);
    }
    if st.auth.check_credentials(&body.username, &body.password) {
        st.auth.record_success(ip);
        let (token, expires_at) = st.auth.issue(&body.username, now());
        st.store
            .log(
                &st.bus,
                "info",
                "auth",
                format!("Connexion réussie depuis {ip}"),
            )
            .await;
        return Ok(Json(LoginResponse { token, expires_at }));
    }
    let locked = st.auth.record_failure(ip, Instant::now());
    tokio::time::sleep(FAILURE_DELAY).await;
    if locked {
        st.store
            .log(
                &st.bus,
                "warn",
                "auth",
                format!("Trop d'échecs de connexion depuis {ip} : bloqué 60 s"),
            )
            .await;
        return Err(AppError::TooManyRequests);
    }
    st.store
        .log(
            &st.bus,
            "warn",
            "auth",
            format!("Échec de connexion depuis {ip}"),
        )
        .await;
    Err(AppError::Unauthorized)
}

pub async fn me(Extension(User(user)): Extension<User>) -> Json<Value> {
    Json(json!({ "username": user }))
}

fn bearer(req: &Request) -> Option<&str> {
    req.headers()
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
        .map(str::trim)
}

/// `EventSource` cannot send headers: the SSE endpoint alone accepts `?token=`.
fn query_token(req: &Request) -> Option<String> {
    if req.uri().path() != "/api/events" {
        return None;
    }
    req.uri().query()?.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == "token").then(|| v.to_string())
    })
}

pub async fn require_auth(
    State(st): State<AppState>,
    mut req: Request,
    next: Next,
) -> AppResult<Response> {
    if !st.auth.enabled() {
        req.extensions_mut().insert(User(None));
        return Ok(next.run(req).await);
    }
    let token = bearer(&req)
        .map(str::to_string)
        .or_else(|| query_token(&req));
    let user = token
        .and_then(|t| st.auth.verify(&t, now()))
        .ok_or(AppError::Unauthorized)?;
    req.extensions_mut().insert(User(Some(user)));
    Ok(next.run(req).await)
}
