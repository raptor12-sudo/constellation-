//! `GET /api/traffic`: live statistics of the passive capture; `POST /api/traffic/reset`.

use axum::{Json, extract::State, http::StatusCode};

use super::AppState;
use crate::{error::AppResult, scan::traffic::Report};

pub async fn get(State(st): State<AppState>) -> AppResult<Json<Report>> {
    let enabled = st.runner.flags().await.traffic_capture;
    Ok(Json(st.runner.traffic.report(enabled)))
}

pub async fn reset(State(st): State<AppState>) -> StatusCode {
    st.runner.traffic.reset();
    StatusCode::NO_CONTENT
}
