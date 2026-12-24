//! `GET /api/events`: Server-Sent Events (`state`, `log`, `scan`, `alert`, `ping` every 15 s).

use std::{convert::Infallible, time::Duration};

use axum::{
    Extension,
    extract::State,
    response::sse::{Event, KeepAlive, Sse},
};
use futures_util::{Stream, StreamExt, stream};
use serde_json::json;
use tokio_stream::wrappers::BroadcastStream;

use super::{AppState, auth::User};
use crate::events::BusEvent;

fn to_event(ev: &BusEvent) -> Option<Event> {
    let (name, data) = match ev {
        BusEvent::State { version } => ("state", json!({ "version": version })),
        BusEvent::Log(l) => ("log", serde_json::to_value(l).ok()?),
        BusEvent::Scan(s) => ("scan", serde_json::to_value(s).ok()?),
        BusEvent::Alert(a) => ("alert", serde_json::to_value(a).ok()?),
        BusEvent::AlertResolved(_) => return None,
    };
    Some(Event::default().event(name).data(data.to_string()))
}

pub async fn sse(
    State(st): State<AppState>,
    Extension(user): Extension<User>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let bus = st.bus.clone();
    // Current version first, so a (re)connecting client knows whether to reload.
    let hello = stream::once(async move {
        Ok::<_, Infallible>(
            Event::default()
                .event("state")
                .data(json!({ "version": bus.version() }).to_string()),
        )
    });
    let bus = st.bus.clone();
    let live = BroadcastStream::new(st.bus.subscribe()).filter_map(move |msg| {
        let out = match msg {
            Ok(ev) => to_event(&ev),
            // Missed events: ask the client to reload the whole state.
            Err(_) => Some(
                Event::default()
                    .event("state")
                    .data(json!({ "version": bus.version() }).to_string()),
            ),
        };
        async move { out.map(Ok) }
    });
    Sse::new(hello.chain(live).take_until(st.stream_end(&user))).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .event(Event::default().event("ping").data("")),
    )
}
