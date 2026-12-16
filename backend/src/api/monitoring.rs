//! `GET /api/monitoring?hours=24`: availability and latency per host.

use axum::{
    Json,
    extract::{Query, State},
};
use serde::Deserialize;

use super::AppState;
use crate::{
    error::AppResult,
    store::{
        monitor::{self, Report},
        now,
    },
};

#[derive(Deserialize)]
pub struct MonitorQuery {
    /// Window in hours, 1 to 168 (the latency retention).
    pub hours: Option<i64>,
}

pub async fn get(
    State(st): State<AppState>,
    Query(q): Query<MonitorQuery>,
) -> AppResult<Json<Report>> {
    let hours = q.hours.unwrap_or(24).clamp(1, monitor::RETENTION_DAYS * 24);
    let t = now();
    Ok(Json(
        st.store
            .call(move |c| Ok(monitor::report(c, t, hours)?))
            .await?,
    ))
}
