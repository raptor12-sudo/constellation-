//! Updating Constellation from the interface (see `crate::update`).

use axum::{Json, extract::State, http::StatusCode};
use serde::Deserialize;

use super::AppState;
use crate::{
    error::{AppError, AppResult},
    update::{JobKind, Status},
};

pub async fn status(State(st): State<AppState>) -> Json<Status> {
    Json(st.updater.status(&st.store).await)
}

/// Asks github.com for the latest release (an outbound call the user asked for).
pub async fn check(State(st): State<AppState>) -> Json<Status> {
    let c = st.updater.check().await;
    if c.latest.is_some() {
        st.bus.state_changed();
    }
    Json(st.updater.status(&st.store).await)
}

#[derive(Deserialize)]
pub struct ApplyBody {
    #[serde(default = "default_kind")]
    pub kind: JobKind,
}

fn default_kind() -> JobKind {
    JobKind::Update
}

pub async fn apply(
    State(st): State<AppState>,
    Json(body): Json<ApplyBody>,
) -> AppResult<(StatusCode, Json<Status>)> {
    let job = st
        .updater
        .start(&st.store, body.kind)
        .await
        .map_err(AppError::Conflict)?;
    let msg = match (job.kind, &job.to) {
        (JobKind::Update, Some(to)) => format!(
            "Mise à jour lancée depuis l’interface : {} → {to}",
            job.from
        ),
        _ => format!("Retour à la version précédente lancé (depuis {})", job.from),
    };
    st.store.log(&st.bus, "info", "update", msg).await;
    Ok((
        StatusCode::ACCEPTED,
        Json(st.updater.status(&st.store).await),
    ))
}

#[derive(Deserialize)]
pub struct AutoBody {
    pub enabled: bool,
}

pub async fn auto(
    State(st): State<AppState>,
    Json(body): Json<AutoBody>,
) -> AppResult<Json<Status>> {
    st.updater
        .set_auto_update(body.enabled)
        .await
        .map_err(AppError::Conflict)?;
    let msg = if body.enabled {
        "Mise à jour automatique nocturne activée"
    } else {
        "Mise à jour automatique nocturne désactivée"
    };
    st.store.log(&st.bus, "info", "update", msg).await;
    Ok(Json(st.updater.status(&st.store).await))
}
