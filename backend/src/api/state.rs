//! Health, state snapshot, devices and export.

use std::collections::BTreeMap;

use axum::{
    Json,
    extract::{Path, Query, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::{AppState, VERSION};
use crate::{
    config::Settings,
    error::{AppError, AppResult},
    store::{
        alerts::{self, AlertCounts},
        now,
        query::{self, DeviceDto, NetworkDto, ScanRow, Stats},
    },
};

pub async fn health(State(st): State<AppState>) -> Json<Value> {
    Json(json!({ "status": "ok", "version": VERSION, "demo": st.cfg.demo }))
}

#[derive(Serialize)]
pub struct LastScans {
    pub fast: Option<ScanRow>,
    pub deep: Option<ScanRow>,
    pub docker: Option<ScanRow>,
}

#[derive(Serialize)]
pub struct ScansState {
    pub running: Vec<ScanRow>,
    pub last: LastScans,
}

#[derive(Serialize)]
pub struct StateResponse {
    pub version: u64,
    pub demo: bool,
    pub devices: Vec<DeviceDto>,
    pub networks: Vec<NetworkDto>,
    pub stats: Stats,
    pub scans: ScansState,
    pub settings: Settings,
    pub alerts: AlertCounts,
    /// Devices in maintenance: id → end (Unix seconds).
    pub maintenance: BTreeMap<String, i64>,
    pub features: Features,
}

/// Optional features the server has turned on (the UI shows their controls only then).
#[derive(Serialize)]
pub struct Features {
    pub image_update_check: bool,
    pub docker_actions: bool,
    pub traffic_capture: bool,
    pub auth: bool,
    /// Newer release found by the last check, if any.
    pub update_available: Option<String>,
    /// Version of this server.
    pub version: &'static str,
}

pub async fn get_state(State(st): State<AppState>) -> AppResult<Json<StateResponse>> {
    // Read the version first: a change during the query will trigger another reload.
    let version = st.bus.version();
    let settings = st.settings.read().await.clone();
    let (devices, networks, running, last, alerts, maintenance) = st
        .store
        .call(|c| {
            let devices = query::load_devices(c)?;
            let networks = query::load_networks(c)?;
            let running = query::running_scans(c)?;
            let last = LastScans {
                fast: query::last_finished_scan(c, "fast")?,
                deep: query::last_finished_scan(c, "deep")?,
                docker: query::last_finished_scan(c, "docker")?,
            };
            let alerts = alerts::counts_at(c, now())?;
            let maintenance = alerts::maintenance(c, now())?;
            Ok((devices, networks, running, last, alerts, maintenance))
        })
        .await?;
    let stats = query::stats(&devices, &networks);
    Ok(Json(StateResponse {
        version,
        demo: st.cfg.demo,
        devices,
        networks,
        stats,
        scans: ScansState { running, last },
        settings,
        alerts,
        maintenance,
        features: Features {
            image_update_check: st.runner.image_checks_enabled().await,
            docker_actions: st.runner.docker_actions_enabled().await,
            traffic_capture: st.runner.flags().await.traffic_capture,
            auth: st.cfg.auth_enabled(),
            update_available: st.updater.available(),
            version: VERSION,
        },
    }))
}

pub async fn get_device(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<Json<DeviceDto>> {
    st.store
        .call(move |c| query::get_device(c, &id))
        .await?
        .map(Json)
        .ok_or(AppError::NotFound)
}

pub async fn delete_device(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    if id == "self" {
        return Err(AppError::BadRequest(
            "la machine qui scanne ne peut pas être oubliée".into(),
        ));
    }
    let id2 = id.clone();
    let dev = st
        .store
        .call(move |c| query::get_device(c, &id2))
        .await?
        .ok_or(AppError::NotFound)?;
    let id2 = id.clone();
    st.store
        .call(move |c| query::delete_device(c, &id2))
        .await?;
    let name = dev.name.unwrap_or(id);
    st.store
        .log(
            &st.bus,
            "info",
            "system",
            format!("Appareil oublié : {name}"),
        )
        .await;
    st.bus.state_changed();
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ExportQuery {
    pub format: Option<String>,
    /// SSH user written in the `ssh` export.
    pub user: Option<String>,
}

pub async fn export(
    State(st): State<AppState>,
    Query(q): Query<ExportQuery>,
) -> AppResult<Response> {
    let format = q.format.unwrap_or_else(|| "json".into());
    if format == "ssh" {
        let user = q.user.filter(|u| !u.is_empty());
        if user.as_ref().is_some_and(|u| {
            u.len() > 32
                || !u
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "._-".contains(c))
        }) {
            return Err(AppError::BadRequest(
                "nom d'utilisateur SSH invalide".into(),
            ));
        }
        let text = st
            .store
            .call(move |c| Ok(query::ssh_config(&query::load_devices(c)?, user.as_deref())))
            .await?;
        return Ok((
            [
                (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"constellation-ssh-config\"",
                ),
            ],
            text,
        )
            .into_response());
    }
    if format != "json" && format != "csv" {
        return Err(AppError::BadRequest("format : json, csv ou ssh".into()));
    }
    let rows = st
        .store
        .call(|c| {
            let d = query::load_devices(c)?;
            let n = query::load_networks(c)?;
            Ok(query::export_rows(&d, &n))
        })
        .await?;
    if format == "csv" {
        return Ok((
            [
                (header::CONTENT_TYPE, "text/csv; charset=utf-8"),
                (
                    header::CONTENT_DISPOSITION,
                    "attachment; filename=\"constellation-inventaire.csv\"",
                ),
            ],
            query::to_csv(&rows),
        )
            .into_response());
    }
    Ok((
        [(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"constellation-inventaire.json\"",
        )],
        Json(rows),
    )
        .into_response())
}
