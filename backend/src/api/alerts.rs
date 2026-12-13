//! Alert centre and network policies.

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
        alerts::{self, AlertDto, NetworkPolicy},
        now,
    },
};

#[derive(Deserialize)]
pub struct ListQuery {
    /// `true`: resolved alerts too (history).
    #[serde(default)]
    pub all: bool,
    pub limit: Option<i64>,
}

pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> AppResult<Json<Vec<AlertDto>>> {
    let limit = q.limit.unwrap_or(200).clamp(1, 1000);
    let rows = st
        .store
        .call(move |c| alerts::list(c, !q.all, limit))
        .await?;
    Ok(Json(rows))
}

pub async fn ack(State(st): State<AppState>, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    let ok = st.store.call(move |c| alerts::ack(c, id, now())).await?;
    if !ok {
        return Err(AppError::NotFound);
    }
    st.bus.state_changed();
    Ok(Json(json!({ "ok": true })))
}

pub async fn put_policy(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(p): Json<NetworkPolicy>,
) -> AppResult<Json<NetworkPolicy>> {
    if p.dhcp_servers.len() > 8 {
        return Err(AppError::BadRequest("8 serveurs DHCP au plus".into()));
    }
    let id2 = id.clone();
    let exists = st
        .store
        .call(move |c| {
            Ok(
                c.query_row("SELECT 1 FROM networks WHERE id = ?1", [&id2], |_| Ok(()))
                    .is_ok(),
            )
        })
        .await?;
    if !exists {
        return Err(AppError::NotFound);
    }
    let p2 = p.clone();
    st.store
        .call(move |c| alerts::save_policy(c, &id, &p2, now()))
        .await?;
    st.runner.evaluate_alerts().await;
    st.bus.state_changed();
    Ok(Json(p))
}
