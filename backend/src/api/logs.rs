//! `GET /api/logs?after_id=&limit=&level=`

use axum::{
    Json,
    extract::{Query, State},
};
use serde::Deserialize;

use super::AppState;
use crate::{
    error::{AppError, AppResult},
    events::LogLine,
    store::query,
};

#[derive(Deserialize)]
pub struct LogsQuery {
    pub after_id: Option<i64>,
    pub limit: Option<i64>,
    pub level: Option<String>,
}

pub async fn list(
    State(st): State<AppState>,
    Query(q): Query<LogsQuery>,
) -> AppResult<Json<Vec<LogLine>>> {
    let level = match q.level.as_deref() {
        None | Some("") => None,
        Some(l @ ("info" | "warn" | "error")) => Some(l.to_string()),
        Some(_) => return Err(AppError::BadRequest("niveau : info, warn ou error".into())),
    };
    let limit = q.limit.unwrap_or(200);
    let after = q.after_id;
    Ok(Json(
        st.store
            .call(move |c| query::list_logs(c, after, limit, level.as_deref()))
            .await?,
    ))
}
