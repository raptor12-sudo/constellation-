//! Container endpoints: live logs (`GET /api/devices/{id}/logs`, Server-Sent Events; streamed
//! from the Docker API to the browser and never stored), actions (`POST
//! /api/devices/{id}/action`, `DOCKER_ACTIONS`) and image update checks (`POST
//! /api/images/check`, `IMAGE_UPDATE_CHECK`).

use std::{convert::Infallible, time::Duration};

use axum::{
    Extension, Json,
    extract::{Path, Query, State},
    http::StatusCode,
    response::{
        IntoResponse,
        sse::{Event, KeepAlive, Sse},
    },
};
use futures_util::{StreamExt, stream, stream::BoxStream};
use serde::Deserialize;
use serde_json::json;

use super::{AppState, auth::User};
use crate::{
    error::{AppError, AppResult},
    scan::{demo, docker, docker_actions::Action},
    store::query,
};

const DEFAULT_TAIL: u32 = 300;
const MAX_TAIL: u32 = 5000;

#[derive(Debug, Deserialize)]
pub struct LogQuery {
    tail: Option<u32>,
    follow: Option<bool>,
}

fn line_event(l: &docker::LogLine) -> Event {
    Event::default()
        .event("line")
        .data(serde_json::to_string(l).unwrap_or_default())
}

pub async fn logs(
    State(st): State<AppState>,
    Extension(user): Extension<User>,
    Path(id): Path<String>,
    Query(q): Query<LogQuery>,
) -> AppResult<impl IntoResponse> {
    let dev = st
        .store
        .call(move |c| query::get_device(c, &id))
        .await?
        .ok_or(AppError::NotFound)?;
    if dev.kind != "container" {
        return Err(AppError::BadRequest(
            "les journaux ne concernent que les conteneurs".into(),
        ));
    }
    let name = dev.name.clone().unwrap_or_else(|| dev.id.clone());
    let tail = q.tail.unwrap_or(DEFAULT_TAIL).clamp(1, MAX_TAIL);
    let follow = q.follow.unwrap_or(true);

    let lines: BoxStream<'static, Result<Event, Infallible>> = if st.cfg.demo {
        demo::container_logs(name, tail as usize, follow)
            .map(|l| Ok(line_event(&l)))
            .boxed()
    } else {
        let target = dev
            .meta
            .get("container_id")
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or(name);
        let key = dev
            .meta
            .pointer("/docker_host/key")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let host = st
            .cfg
            .docker_hosts
            .iter()
            .find(|h| h.key == key)
            .or_else(|| st.cfg.docker_hosts.iter().find(|h| h.primary))
            .ok_or_else(|| AppError::Conflict("aucun hôte Docker configuré".into()))?;
        let s = docker::log_stream(host, &target, tail, follow)
            .await
            .map_err(|e| AppError::Conflict(e.to_string()))?;
        s.map(|item| {
            Ok(match item {
                Ok(l) => line_event(&l),
                Err(e) => Event::default()
                    .event("error")
                    .data(json!({ "error": e }).to_string()),
            })
        })
        .boxed()
    };
    let end = stream::once(async { Ok(Event::default().event("end").data("{}")) });
    Ok(
        Sse::new(lines.chain(end).take_until(st.stream_end(&user)).boxed()).keep_alive(
            KeepAlive::new()
                .interval(Duration::from_secs(15))
                .event(Event::default().event("ping").data("")),
        ),
    )
}

#[derive(Debug, Deserialize)]
pub struct ActionBody {
    action: Action,
}

/// Starts an action on a container. 202: the outcome is written to the journal.
pub async fn action(
    State(st): State<AppState>,
    Path(id): Path<String>,
    Json(body): Json<ActionBody>,
) -> AppResult<StatusCode> {
    let dev = st
        .store
        .call(move |c| query::get_device(c, &id))
        .await?
        .ok_or(AppError::NotFound)?;
    st.runner.container_action(&dev, body.action).await?;
    Ok(StatusCode::ACCEPTED)
}

/// Checks every image in use against its registry now (cached results ignored).
pub async fn check_images(State(st): State<AppState>) -> AppResult<Json<serde_json::Value>> {
    if !st.runner.image_checks_enabled().await {
        return Err(AppError::Conflict(
            "vérification des mises à jour désactivée (Réglages → Fonctionnalités)".into(),
        ));
    }
    let checked = st.runner.check_images(true).await?;
    Ok(Json(json!({ "checked": checked })))
}
