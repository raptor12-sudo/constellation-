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
        alerts::{self, AlertDto, NetworkPolicy, Severity},
        now, query,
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

#[derive(Deserialize)]
pub struct AckQuery {
    /// Severity the user was looking at.
    pub severity: Option<Severity>,
}

/// Ignores an alert, unless it got worse than what the user saw: it would stay silent for good.
pub async fn ack(
    State(st): State<AppState>,
    Path(id): Path<i64>,
    Query(q): Query<AckQuery>,
) -> AppResult<Json<Value>> {
    let (ok, worse) = st
        .store
        .call(move |c| {
            let now_is = alerts::open_severity(c, id)?;
            if q.severity.is_some_and(|seen| now_is > Some(seen)) {
                return Ok((false, true));
            }
            Ok((alerts::ack(c, id, now())?, false))
        })
        .await?;
    if worse {
        return Err(AppError::Conflict(
            "cette alerte s’est aggravée, vérifiez-la avant de l’ignorer".into(),
        ));
    }
    if !ok {
        return Err(AppError::NotFound);
    }
    st.bus.state_changed();
    Ok(Json(json!({ "ok": true })))
}

/// Undoes `ack`: an ignored alert asks for attention again.
pub async fn restore(State(st): State<AppState>, Path(id): Path<i64>) -> AppResult<Json<Value>> {
    let ok = st.store.call(move |c| alerts::restore(c, id)).await?;
    if !ok {
        return Err(AppError::NotFound);
    }
    st.bus.state_changed();
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
pub struct MaintenanceRequest {
    pub hours: i64,
}

/// Stops sending the alerts of one device (security ones excepted) for 1, 4 or 24 hours.
pub async fn start_maintenance(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(r): Json<MaintenanceRequest>,
) -> AppResult<Json<Value>> {
    let hours = r.hours;
    if !alerts::MAINTENANCE_HOURS.contains(&hours) {
        return Err(AppError::BadRequest(
            "durée de maintenance : 1, 4 ou 24 heures".into(),
        ));
    }
    let (name, until) = st
        .store
        .call(move |c| {
            let Some(d) = query::get_device(c, &id)? else {
                return Ok(None);
            };
            let until = alerts::start_maintenance(c, &id, hours, now())?;
            Ok(Some((d.name.or(d.hostname).unwrap_or(id), until)))
        })
        .await?
        .ok_or(AppError::NotFound)?;
    st.store
        .log(
            &st.bus,
            "info",
            "alert",
            format!(
                "Maintenance de {name} commencée pour {hours} h : envois coupés, sauf sécurité"
            ),
        )
        .await;
    st.bus.state_changed();
    Ok(Json(json!({ "until": until })))
}

pub async fn stop_maintenance(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<Value>> {
    let ok = st
        .store
        .call(move |c| alerts::stop_maintenance(c, &id, now()))
        .await?;
    if !ok {
        return Err(AppError::NotFound);
    }
    // Logs the end and sends what is still active.
    st.runner.evaluate_alerts().await;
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
