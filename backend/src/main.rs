//! Constellation binary: configuration, startup, scheduler, graceful shutdown.

use std::{net::SocketAddr, time::Duration};

use anyhow::Context;
use constellation::{
    api,
    auth::Auth,
    build_state,
    config::Config,
    scan::{nmap, scheduler},
    store::Store,
};

/// How long open requests may take to finish once the process is asked to stop.
const DRAIN: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("LOG_LEVEL")
                .unwrap_or_else(|_| "info,tower_http=warn".into()),
        )
        // Plain text in `docker logs` and journald, colours in a terminal.
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();
    // TLS for the Omada connector (reqwest is built without a default crypto provider). `ring`
    // cross-compiles to static musl with zig, unlike aws-lc-rs; its only deprecation note is the
    // lack of post-quantum key exchange, irrelevant for a LAN controller.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();

    let cfg = Config::from_env()?;
    if let Some(args) = &cfg.deep_args {
        nmap::check_custom_args(args).map_err(|a| {
            anyhow::anyhow!("DEEPSCAN_ARGS: option {a:?} not allowed (file access)")
        })?;
    }
    // Demo data never mixes with a real inventory.
    let db = cfg.data_dir.join(if cfg.demo {
        "constellation-demo.db"
    } else {
        "constellation.db"
    });
    let store = Store::open(&db)?;
    let auth = Auth::from_config(&cfg)?;
    let addr = SocketAddr::new(cfg.bind_addr, cfg.port);
    let demo = cfg.demo;
    let pacing = if demo {
        Duration::from_millis(1200)
    } else {
        Duration::ZERO
    };
    let state = build_state(cfg, store.clone(), auth, pacing)?;

    let mode = if demo { " (mode démo)" } else { "" };
    state
        .store
        .log(
            &state.bus,
            "info",
            "system",
            format!("Constellation v{}{mode} démarré", api::VERSION),
        )
        .await;
    if !state.auth.enabled() {
        state
            .store
            .log(
                &state.bus,
                "warn",
                "auth",
                "Authentification désactivée : l'interface est accessible à tout le réseau (définir AUTH_PASSWORD)",
            )
            .await;
    }

    let deep_delay = if demo {
        Duration::from_secs(10)
    } else {
        Duration::from_secs(60)
    };
    let sched = tokio::spawn(scheduler::run(
        state.runner.clone(),
        state.settings.clone(),
        state.settings_changed.clone(),
        deep_delay,
    ));

    state.runner.apply_traffic().await;
    constellation::update::finalize(&state.store, &state.bus).await;
    let checker = tokio::spawn(constellation::update::periodic_check(
        state.updater.clone(),
        state.settings.clone(),
        state.cfg.clone(),
        state.bus.clone(),
    ));
    let notifier = tokio::spawn(
        state
            .notifier
            .clone()
            .run(state.store.clone(), state.bus.clone()),
    );
    let ticker = tokio::spawn(scheduler::alert_tick(state.runner.clone()));
    let runner = state.runner.clone();
    let stop = state.shutdown.clone();
    let stopping = state.stopping();
    let app = api::router(state);
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .with_context(|| format!("cannot bind {addr}"))?;
    tracing::info!("listening on http://{}", listener.local_addr()?);
    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        stop.send_replace(true);
    })
    .into_future();
    tokio::select! {
        r = server => r?,
        // A stalled client must not prevent the cleanup below (WAL checkpoint).
        _ = async { stopping.await; tokio::time::sleep(DRAIN).await } => {
            tracing::warn!("connections still open after {DRAIN:?}, closing them");
        }
    }

    tracing::info!("shutting down");
    sched.abort();
    checker.abort();
    notifier.abort();
    ticker.abort();
    runner.shutdown();
    store.checkpoint();
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}
