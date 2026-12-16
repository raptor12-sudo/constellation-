//! `GET/PUT /api/settings`, `POST /api/settings/reset`.

use axum::{Json, extract::State};
use serde::Serialize;

use super::AppState;
use crate::{
    config::Settings,
    error::{AppError, AppResult},
    store::query,
};

#[derive(Serialize)]
pub struct SettingsResponse {
    #[serde(flatten)]
    pub settings: Settings,
    /// Subnets found by auto-detection (used when `subnets` is empty).
    pub detected_subnets: Vec<String>,
    /// Values from the environment, restored by "reset".
    pub env_defaults: Settings,
    /// Container actions cannot be turned on from the UI (no password and not allowed by the
    /// environment).
    pub docker_actions_locked: bool,
}

fn response(st: &AppState, mut settings: Settings) -> SettingsResponse {
    // Always show the effective features, even for settings saved before they existed.
    settings.features = Some(settings.flags(&st.cfg));
    SettingsResponse {
        docker_actions_locked: !st.cfg.auth_enabled() && !st.cfg.docker_actions,
        settings,
        detected_subnets: st.runner.detected_subnets(),
        env_defaults: st.cfg.env_settings.clone(),
    }
}

pub async fn get(State(st): State<AppState>) -> Json<SettingsResponse> {
    let s = st.settings.read().await.clone();
    Json(response(&st, s))
}

pub async fn put(
    State(st): State<AppState>,
    Json(mut new): Json<Settings>,
) -> AppResult<Json<SettingsResponse>> {
    let nets = new.validate().map_err(AppError::BadRequest)?;
    // Container actions can stop or replace services: without a password, anyone reaching the
    // port could do it, so only the environment can allow them then.
    if new.flags(&st.cfg).docker_actions && !st.cfg.auth_enabled() && !st.cfg.docker_actions {
        return Err(AppError::BadRequest(
            "définissez AUTH_PASSWORD avant d'activer les actions sur les conteneurs".into(),
        ));
    }
    // Store canonical CIDRs (network address, deduplicated).
    new.subnets = nets.iter().map(ToString::to_string).collect();
    let saved = new.clone();
    st.store
        .call(move |c| query::save_settings(c, &saved))
        .await?;
    *st.settings.write().await = new.clone();
    st.settings_changed.notify_one();
    st.runner.apply_traffic().await;
    st.store
        .log(&st.bus, "info", "system", "Réglages mis à jour")
        .await;
    st.bus.state_changed();
    Ok(Json(response(&st, new)))
}

pub async fn reset(State(st): State<AppState>) -> AppResult<Json<SettingsResponse>> {
    st.store.call(|c| query::clear_settings(c)).await?;
    let env = st.cfg.env_settings.clone();
    *st.settings.write().await = env.clone();
    st.settings_changed.notify_one();
    st.runner.apply_traffic().await;
    st.store
        .log(
            &st.bus,
            "info",
            "system",
            "Réglages réinitialisés aux valeurs d'environnement",
        )
        .await;
    st.bus.state_changed();
    Ok(Json(response(&st, env)))
}
