//! The read-only endpoints: discovery, the key set, liveness and readiness, and the metrics listener's router.
//!
//! Discovery and the JWKS are built from the validated configuration, so they cannot disagree with what the provider does. They carry
//! `Cache-Control: no-store` like every JSON endpoint; relying parties cache them themselves (the identity contract's rule: an
//! unknown `kid` triggers one refresh at most every 30 seconds).

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use serde_json::{Value, json};

use crate::app::Shared;
use crate::error::{ApiError, FailureReason};
use crate::store::Store;

/// `GET /.well-known/openid-configuration`.
pub async fn discovery<S: Store>(State(app): State<Shared<S>>) -> Json<Value> {
    Json(app.discovery())
}

/// `GET /jwks.json`: the current public key and, during a rotation overlap, the previous one.
pub async fn jwks<S: Store>(State(app): State<Shared<S>>) -> Json<Value> {
    Json(app.config.keys.jwks())
}

/// `GET /healthz`: the process is up. It does not touch the database, so a database outage does not restart the pod.
pub async fn healthz() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

/// `GET /readyz`: the database answers. A failure is a 503 so the pod is taken out of rotation, with the uniform error body.
pub async fn readyz<S: Store>(State(app): State<Shared<S>>) -> Response {
    match app.store.ping().await {
        Ok(()) => Json(json!({ "status": "ok" })).into_response(),
        Err(_) => ApiError::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable", "database_unreachable").into_response(),
    }
}

/// `GET /metrics` on the separate listener: Prometheus text.
async fn metrics<S: Store>(State(app): State<Shared<S>>) -> Response {
    let mut response = app.metrics.render().into_response();
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"));
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// The router of the metrics listener: `/metrics` only (and a JSON 404 for anything else). It is never reachable through the ingress.
pub fn metrics_router<S: Store>(app: Shared<S>) -> Router {
    Router::new().route("/metrics", get(metrics::<S>)).fallback(not_found).with_state(app)
}

/// The JSON 404 of every router.
pub async fn not_found() -> Response {
    let mut response = (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" }))).into_response();
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.extensions_mut().insert(FailureReason("not_found"));
    response
}
