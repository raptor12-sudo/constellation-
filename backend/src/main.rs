//! Constellation binary: configuration, startup, scheduler, graceful shutdown.

use std::{io::IsTerminal, net::SocketAddr, path::Path, process::Command, time::Duration};

use anyhow::Context;
use constellation::{
    api,
    auth::{self, Auth},
    build_state,
    config::Config,
    scan::{nmap, scheduler},
    store::Store,
};

/// How long open requests may take to finish once the process is asked to stop.
const DRAIN: Duration = Duration::from_secs(5);

const USAGE: &str = "usage: constellation [reset-password [data-directory]]";

/// `constellation reset-password`: chooses a new password from the terminal and closes every
/// session. The password is never an argument: other users of the machine could read it.
fn reset_password(data_dir: Option<String>) -> anyhow::Result<()> {
    let dir = data_dir
        .or_else(|| std::env::var("DATA_DIR").ok())
        .unwrap_or_else(|| "/data".into());
    let db = Path::new(&dir).join("constellation.db");
    // Opening would create an empty database, and the real password would not change.
    anyhow::ensure!(
        db.is_file(),
        "base introuvable : {} (indiquez son dossier : constellation reset-password /var/lib/constellation)",
        db.display()
    );
    let password = read_secret("Nouveau mot de passe (12 caractères au moins) : ")?;
    if std::io::stdin().is_terminal() {
        let again = read_secret("Encore une fois : ")?;
        anyhow::ensure!(password == again, "les deux saisies sont différentes");
    }
    auth::reset_password(&Store::open(&db)?, &password)?;
    eprintln!("Mot de passe changé, toutes les sessions sont fermées.");
    Ok(())
}

/// Reads a line without showing it when the input is a terminal.
fn read_secret(prompt: &str) -> anyhow::Result<String> {
    fn echo(on: bool) -> anyhow::Result<()> {
        let status = Command::new("stty")
            .arg(if on { "echo" } else { "-echo" })
            .status()
            .context("cannot run stty")?;
        anyhow::ensure!(status.success(), "stty failed");
        Ok(())
    }
    let terminal = std::io::stdin().is_terminal();
    eprint!("{prompt}");
    if terminal {
        echo(false)?;
    }
    let mut line = String::new();
    let read = std::io::stdin().read_line(&mut line);
    if terminal {
        echo(true)?;
        eprintln!();
    }
    read?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        None => {}
        Some("reset-password") => return reset_password(args.next()),
        Some(_) => anyhow::bail!(USAGE),
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("LOG_LEVEL")
                .unwrap_or_else(|_| "info,tower_http=warn".into()),
        )
        // Plain text in `docker logs` and journald, colours in a terminal.
        .with_ansi(std::io::stdout().is_terminal())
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
    let auth = Auth::from_config(&cfg, &store)?;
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
    if let Some(code) = state.auth.setup_code() {
        // Only in the service's output: reading it proves access to this machine. Not through
        // tracing, which LOG_LEVEL can silence.
        eprintln!(
            "Premier démarrage : ouvrez http://<adresse IP de cette machine>:{} et choisissez un mot de passe avec le code {code}",
            addr.port()
        );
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
