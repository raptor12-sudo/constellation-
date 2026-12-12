//! `POST /api/scans`, `GET /api/scans`.

use std::net::Ipv4Addr;

use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
};
use serde::Deserialize;
use serde_json::{Value, json};

use super::AppState;
use crate::{
    error::{AppError, AppResult},
    scan::ScanType,
    store::query::{self, ScanRow},
};

const MAX_TARGETS: usize = 256;

#[derive(Deserialize)]
pub struct StartBody {
    #[serde(rename = "type")]
    pub kind: ScanType,
    pub targets: Option<Vec<String>>,
}

pub async fn start(
    State(st): State<AppState>,
    Json(body): Json<StartBody>,
) -> AppResult<(StatusCode, Json<Value>)> {
    let targets = match body.targets {
        None => None,
        Some(_) if body.kind != ScanType::Deep => {
            return Err(AppError::BadRequest(
                "des cibles ne sont possibles que pour un scan approfondi".into(),
            ));
        }
        Some(t) if t.is_empty() || t.len() > MAX_TARGETS => {
            return Err(AppError::BadRequest(format!(
                "entre 1 et {MAX_TARGETS} cibles"
            )));
        }
        Some(t) => {
            // Strict IPv4 parsing: nothing else ever reaches nmap.
            let ips = t
                .iter()
                .map(|s| {
                    s.trim()
                        .parse::<Ipv4Addr>()
                        .map_err(|_| AppError::BadRequest(format!("IP invalide : {s:?}")))
                })
                .collect::<Result<Vec<_>, _>>()?;
            Some(ips)
        }
    };
    if let Some(ips) = &targets {
        let allowed = st.runner.authorized_subnets().await;
        if let Some(ip) = ips
            .iter()
            .find(|ip| !allowed.iter().any(|n| n.contains(*ip)))
        {
            return Err(AppError::BadRequest(format!(
                "{ip} est hors des sous-réseaux scannés"
            )));
        }
    }
    let id = st.runner.start(body.kind, "manual", targets).await?;
    Ok((StatusCode::ACCEPTED, Json(json!({ "scan_id": id }))))
}

#[derive(Deserialize)]
pub struct ListQuery {
    pub limit: Option<i64>,
}

pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<ListQuery>,
) -> AppResult<Json<Vec<ScanRow>>> {
    let limit = q.limit.unwrap_or(50);
    Ok(Json(
        st.store.call(move |c| query::list_scans(c, limit)).await?,
    ))
}
