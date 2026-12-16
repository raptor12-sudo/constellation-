//! `GET/PUT /api/notifications`, `POST /api/notifications/test` (see `crate::notify`).

use axum::{Json, extract::State};
use serde::Deserialize;

use super::AppState;
use crate::{
    error::{AppError, AppResult},
    notify::{Config, Kind},
};

pub async fn get(State(st): State<AppState>) -> Json<Config> {
    Json(st.notifier.config().await.public())
}

pub async fn put(State(st): State<AppState>, Json(input): Json<Config>) -> AppResult<Json<Config>> {
    let saved = st
        .notifier
        .save(&st.store, input)
        .await
        .map_err(AppError::BadRequest)?;
    let on: Vec<&str> = Kind::ALL
        .iter()
        .filter(|k| saved.channel(**k).enabled)
        .map(|k| k.label())
        .collect();
    let msg = if on.is_empty() {
        "Notifications désactivées".to_string()
    } else {
        format!("Notifications enregistrées : {}", on.join(", "))
    };
    st.store.log(&st.bus, "info", "notify", msg).await;
    Ok(Json(saved))
}

#[derive(Deserialize)]
pub struct TestBody {
    pub channel: Kind,
    /// The form as it is (saved or not).
    #[serde(default)]
    pub config: Config,
}

pub async fn test(State(st): State<AppState>, Json(body): Json<TestBody>) -> AppResult<Json<()>> {
    st.notifier
        .test(body.config, body.channel)
        .await
        .map_err(|e| AppError::BadRequest(format!("{} : {e}", body.channel.label())))?;
    st.store
        .log(
            &st.bus,
            "info",
            "notify",
            format!("Notification de test envoyée ({})", body.channel.label()),
        )
        .await;
    Ok(Json(()))
}
