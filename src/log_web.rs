//! Read-only process console REST and SSE API (same trusted-LAN access as dashboard).
use crate::log_buffer;
use axum::{
    extract::Query,
    http::{header, StatusCode},
    response::{
        sse::{Event, KeepAlive, Sse},
        IntoResponse,
    },
    Json,
};
use serde::Deserialize;
use std::{
    convert::Infallible,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::sync::Semaphore;

static STREAMS: OnceLock<Arc<Semaphore>> = OnceLock::new();
#[derive(Default, Deserialize)]
pub struct LogQuery {
    after: Option<u64>,
    run_id: Option<String>,
    limit: Option<usize>,
}
type ApiError = (StatusCode, &'static str);
pub async fn snapshot(Query(q): Query<LogQuery>) -> impl IntoResponse {
    (
        [(header::CACHE_CONTROL, "no-store")],
        Json(log_buffer::snapshot(
            q.after,
            q.run_id.as_deref(),
            q.limit.unwrap_or(256),
        )),
    )
}
pub async fn stream(Query(q): Query<LogQuery>) -> Result<impl IntoResponse, ApiError> {
    let permit = STREAMS
        .get_or_init(|| Arc::new(Semaphore::new(4)))
        .clone()
        .try_acquire_owned()
        .map_err(|_| (StatusCode::TOO_MANY_REQUESTS, "Too many live log streams"))?;
    let limit = q.limit.unwrap_or(128).clamp(1, 256);
    let rows = futures::stream::unfold(
        (q.after, q.run_id, permit, true),
        move |(after, id, permit, first)| async move {
            if !first {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            let page = log_buffer::snapshot(after, id.as_deref(), limit);
            let next = page.next_after;
            let run = page.run_id.clone();
            let event = Event::default()
                .event("logs")
                .id(next.to_string())
                .data(serde_json::to_string(&page).unwrap_or_else(|_| "{}".into()));
            Some((
                Ok::<Event, Infallible>(event),
                (Some(next), Some(run), permit, false),
            ))
        },
    );
    Ok((
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        Sse::new(rows).keep_alive(KeepAlive::default()),
    ))
}
pub async fn export() -> impl IntoResponse {
    (
        [
            (header::CACHE_CONTROL, "no-store"),
            (
                header::CONTENT_DISPOSITION,
                "attachment; filename=aa-proxy-console.txt",
            ),
            (header::CONTENT_TYPE, "text/plain; charset=utf-8"),
        ],
        log_buffer::export_text(),
    )
}
