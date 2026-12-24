//! HTTP API (SPEC §6) and the embedded frontend.

pub mod alerts;
pub mod auth;
pub mod containers;
pub mod devices;
pub mod events;
pub mod logs;
pub mod monitoring;
pub mod notify;
pub mod scans;
pub mod settings;
pub mod state;
pub mod system;
pub mod traffic;

use std::{sync::Arc, time::Duration};

use axum::{
    Router,
    extract::DefaultBodyLimit,
    http::{HeaderValue, StatusCode, Uri, header},
    middleware,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use rust_embed::RustEmbed;
use tokio::sync::{Notify, RwLock, watch};
use tower_http::{compression::CompressionLayer, timeout::TimeoutLayer, trace::TraceLayer};

use crate::{
    auth::Auth,
    config::{Config, Settings},
    events::EventBus,
    scan::runner::Runner,
    store::{Store, now},
};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Clone)]
pub struct AppState {
    pub cfg: Arc<Config>,
    pub store: Store,
    pub bus: EventBus,
    pub auth: Arc<Auth>,
    pub runner: Arc<Runner>,
    pub settings: Arc<RwLock<Settings>>,
    pub settings_changed: Arc<Notify>,
    pub updater: Arc<crate::update::Updater>,
    pub notifier: Arc<crate::notify::Notifier>,
    /// Set to `true` once, when the process stops: ends the endless responses (SSE).
    pub shutdown: watch::Sender<bool>,
}

impl AppState {
    /// Resolves when the process stops. Streams end on it, otherwise the graceful shutdown would
    /// wait for the clients to leave.
    pub fn stopping(&self) -> impl Future<Output = ()> + Send + 'static + use<> {
        let mut rx = self.shutdown.subscribe();
        async move {
            let _ = rx.wait_for(|stop| *stop).await;
        }
    }

    /// Resolves when a stream opened by `user` must end: the process stops, or their session is
    /// closed or expires. The timer covers what this process does not see: the expiry, and a
    /// session closed by `constellation reset-password`.
    pub fn stream_end(
        &self,
        user: &auth::User,
    ) -> impl Future<Output = ()> + Send + 'static + use<> {
        let stopping = self.stopping();
        let mut closed = self.auth.closed.subscribe();
        let store = self.store.clone();
        let session = user.session.clone();
        async move {
            let session_over = async move {
                let Some(hash) = session else {
                    return std::future::pending().await;
                };
                loop {
                    tokio::select! {
                        _ = closed.changed() => {}
                        _ = tokio::time::sleep(SESSION_CHECK) => {}
                    }
                    let hashes = [hash.clone()];
                    let open = store
                        .call(move |c| crate::store::auth::check_session(c, &hashes, now()))
                        .await;
                    if !matches!(open, Ok(Some(_))) {
                        return;
                    }
                }
            };
            tokio::select! { _ = stopping => {}, _ = session_over => {} }
        }
    }
}

/// Password checks wait their turn with their body in memory: keep it small.
const CREDENTIALS_LIMIT: usize = 8 * 1024;

/// How often an open stream checks its session.
const SESSION_CHECK: Duration = Duration::from_secs(10);

/// Frontend build output, embedded at compile time.
/// `allow_missing` lets the backend compile before the frontend has been built.
#[derive(RustEmbed)]
#[folder = "../frontend/dist/"]
#[allow_missing = true]
struct Assets;

pub fn router(state: AppState) -> Router {
    let protected = Router::new()
        .route("/api/auth/me", get(auth::me))
        .route("/api/auth/logout", post(auth::logout))
        .route(
            "/api/auth/password",
            post(auth::change_password).layer(DefaultBodyLimit::max(CREDENTIALS_LIMIT)),
        )
        .route("/api/auth/sessions", get(auth::sessions))
        .route(
            "/api/auth/sessions/{id}",
            axum::routing::delete(auth::close_session),
        )
        .route("/api/state", get(state::get_state))
        .route(
            "/api/devices/{id}",
            get(state::get_device).delete(state::delete_device),
        )
        .route(
            "/api/devices/{id}/notes",
            axum::routing::put(devices::put_notes),
        )
        .route("/api/devices/{id}/events", get(devices::events))
        .route("/api/devices/{id}/wake", post(devices::wake))
        .route("/api/devices/approve", post(devices::approve_all))
        .route("/api/devices/{id}/action", post(containers::action))
        .route("/api/alerts", get(alerts::list))
        .route("/api/alerts/{id}/ack", post(alerts::ack))
        .route("/api/alerts/{id}/restore", post(alerts::restore))
        .route(
            "/api/devices/{id}/maintenance",
            axum::routing::put(alerts::start_maintenance).delete(alerts::stop_maintenance),
        )
        .route(
            "/api/networks/{id}/policy",
            axum::routing::put(alerts::put_policy),
        )
        .route("/api/scans", post(scans::start).get(scans::list))
        .route("/api/logs", get(logs::list))
        .route("/api/monitoring", get(monitoring::get))
        .route("/api/traffic", get(traffic::get))
        .route("/api/traffic/reset", post(traffic::reset))
        .route("/api/notifications", get(notify::get).put(notify::put))
        .route("/api/notifications/test", post(notify::test))
        .route("/api/system/update", get(system::status))
        .route("/api/system/update/check", post(system::check))
        .route("/api/system/update/apply", post(system::apply))
        .route("/api/system/update/auto", axum::routing::put(system::auto))
        .route("/api/settings", get(settings::get).put(settings::put))
        .route("/api/settings/reset", post(settings::reset))
        .route("/api/export", get(state::export))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            Duration::from_secs(30),
        ));

    // SSE must not be subject to the request timeout.
    let streaming = Router::new()
        .route("/api/events", get(events::sse))
        .route("/api/devices/{id}/logs", get(containers::logs))
        // Registries can be slow: the check is outside the request timeout too.
        .route("/api/images/check", post(containers::check_images));

    let authed = protected
        .merge(streaming)
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::require_auth,
        ));

    let public = Router::new()
        .route("/api/health", get(state::health))
        .route("/api/auth/config", get(auth::config))
        .route("/api/auth/login", post(auth::login))
        .route("/api/auth/setup", post(auth::setup))
        .layer(DefaultBodyLimit::max(CREDENTIALS_LIMIT));

    Router::new()
        .merge(public)
        .merge(authed)
        .fallback(static_handler)
        .layer(middleware::from_fn(auth::refuse_other_sites))
        .layer(middleware::map_response(security_headers))
        .layer(CompressionLayer::new())
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Everything comes from this server. Styles may be inline: the interface sets them on elements.
const CSP: &str = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; \
                   object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

async fn security_headers(mut res: Response) -> Response {
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(CSP),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    res
}

/// Serves embedded files, falling back to `index.html` for SPA routes.
async fn static_handler(uri: Uri) -> Response {
    let path = uri.path().trim_start_matches('/');
    if path.starts_with("api/") || path == "api" {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({ "error": "not found" })),
        )
            .into_response();
    }
    let (file, is_index) = match Assets::get(if path.is_empty() { "index.html" } else { path }) {
        Some(f) => (Some(f), path.is_empty() || path == "index.html"),
        None => (Assets::get("index.html"), true),
    };
    match file {
        Some(f) => {
            // Hashed assets are immutable; index.html must always be revalidated.
            let cache = if is_index {
                "no-cache"
            } else {
                "public, max-age=31536000, immutable"
            };
            (
                [
                    (header::CONTENT_TYPE, f.metadata.mimetype().to_string()),
                    (header::CACHE_CONTROL, cache.to_string()),
                ],
                f.data.into_owned(),
            )
                .into_response()
        }
        None => (StatusCode::NOT_FOUND, "frontend not built").into_response(),
    }
}
