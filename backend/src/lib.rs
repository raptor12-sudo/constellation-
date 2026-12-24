//! Constellation — self-hosted network & Docker discovery dashboard.

pub mod api;
pub mod auth;
pub mod classify;
pub mod config;
pub mod error;
pub mod events;
pub mod notify;
pub mod observe;
pub mod scan;
pub mod store;
pub mod update;
pub mod wol;

use std::{sync::Arc, time::Duration};

use tokio::sync::{Notify, RwLock, watch};

use crate::{
    api::AppState,
    auth::Auth,
    config::{Config, Settings},
    events::EventBus,
    scan::runner::Runner,
    store::{Store, now, query},
};

/// Saved settings win over the environment; invalid saved settings fall back to env.
pub fn initial_settings(store: &Store, cfg: &Config) -> Settings {
    match store.with(|c| query::load_settings(c)) {
        Ok(Some(mut s)) if s.validate().is_ok() => {
            // Saved before features were settings: keep the environment's.
            if s.features.is_none() {
                s.features = cfg.env_settings.features;
            }
            s
        }
        Ok(Some(_)) => {
            tracing::warn!("saved settings are invalid, using environment values");
            cfg.env_settings.clone()
        }
        _ => cfg.env_settings.clone(),
    }
}

/// Wires the shared application state. `pacing` slows simulated (demo) scans down.
pub fn build_state(
    cfg: Config,
    store: Store,
    auth: Auth,
    pacing: Duration,
) -> anyhow::Result<AppState> {
    let _ = store.with(|c| query::interrupt_stale_scans(c, now()));
    let settings = Arc::new(RwLock::new(initial_settings(&store, &cfg)));
    let cfg = Arc::new(cfg);
    let bus = EventBus::new();
    let runner = Runner::new(
        store.clone(),
        bus.clone(),
        cfg.clone(),
        settings.clone(),
        pacing,
    );
    let updater = Arc::new(update::Updater::new(
        cfg.update_repo.clone(),
        cfg.demo,
        cfg.auth_enabled(),
    ));
    let notifier = Arc::new(notify::Notifier::new(&store, cfg.demo)?);
    Ok(AppState {
        cfg,
        store,
        bus,
        auth: Arc::new(auth),
        runner,
        updater,
        notifier,
        settings,
        settings_changed: Arc::new(Notify::new()),
        shutdown: watch::Sender::new(false),
    })
}
