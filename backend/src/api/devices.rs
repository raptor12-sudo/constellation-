//! Per-device user actions: notes and labels, history, Wake-on-LAN, review.

use axum::{
    Json,
    extract::{Path, Query, State},
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::AppState;
use crate::{
    error::{AppError, AppResult},
    store::{
        now,
        query::{self, Annotations, DeviceEvent},
    },
};

const MAX_NOTES: usize = 4000;
const MAX_FIELD: usize = 120;
const MAX_TAGS: usize = 20;

pub async fn put_notes(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(a): Json<Annotations>,
) -> AppResult<Json<Annotations>> {
    if a.notes.chars().count() > MAX_NOTES || a.owner.chars().count() > MAX_FIELD {
        return Err(AppError::BadRequest("texte trop long".into()));
    }
    if a.tags.len() > MAX_TAGS || a.tags.iter().any(|t| t.chars().count() > 40) {
        return Err(AppError::BadRequest(
            "trop d'étiquettes ou étiquette trop longue".into(),
        ));
    }
    let id2 = id.clone();
    st.store
        .call(move |c| query::get_device(c, &id2))
        .await?
        .ok_or(AppError::NotFound)?;
    let (id2, a2) = (id.clone(), a.clone());
    let saved = st
        .store
        .call(move |c| {
            query::save_annotations(c, &id2, &a2, now())?;
            Ok(query::get_device(c, &id2)?
                .map(|d| d.notes)
                .unwrap_or_default())
        })
        .await?;
    st.bus.state_changed();
    Ok(Json(saved))
}

#[derive(Deserialize)]
pub struct EventsQuery {
    pub limit: Option<i64>,
}

pub async fn events(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Query(q): Query<EventsQuery>,
) -> AppResult<Json<Vec<DeviceEvent>>> {
    let limit = q.limit.unwrap_or(100).clamp(1, 500);
    Ok(Json(
        st.store
            .call(move |c| query::list_events(c, &id, limit))
            .await?,
    ))
}

pub async fn approve_all(State(st): State<AppState>) -> AppResult<Json<Value>> {
    let n = st.store.call(|c| query::approve_all(c, now())).await?;
    st.bus.state_changed();
    Ok(Json(json!({ "approved": n })))
}

/// Wake-on-LAN to every MAC of the device, on the broadcast of each of its subnets.
pub async fn wake(State(st): State<AppState>, Path(id): Path<String>) -> AppResult<Json<Value>> {
    if st.cfg.demo {
        return Ok(Json(json!({ "sent": 0, "demo": true })));
    }
    let dev = st
        .store
        .call(move |c| query::get_device(c, &id))
        .await?
        .ok_or(AppError::NotFound)?;
    if dev.kind != "host" {
        return Err(AppError::BadRequest(
            "le Wake-on-LAN ne concerne que les machines physiques".into(),
        ));
    }
    let subnets = st.runner.authorized_subnets().await;
    let mut sent = 0;
    let mut macs: Vec<&str> = dev
        .interfaces
        .iter()
        .filter_map(|i| i.mac.as_deref())
        .collect();
    macs.sort_unstable();
    macs.dedup();
    if macs.is_empty() {
        return Err(AppError::BadRequest(
            "adresse MAC inconnue pour cet appareil".into(),
        ));
    }
    for mac in macs {
        sent += crate::wol::wake(mac, &subnets)
            .await
            .map_err(|e| AppError::BadRequest(e.to_string()))?;
    }
    let name = dev.name.unwrap_or(dev.id);
    st.store
        .log(
            &st.bus,
            "info",
            "system",
            format!("Wake-on-LAN envoyé à {name}"),
        )
        .await;
    Ok(Json(json!({ "sent": sent })))
}
