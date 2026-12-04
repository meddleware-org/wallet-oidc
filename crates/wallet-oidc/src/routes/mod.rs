//! The routers: the public one (everything relying parties and browsers use) and the metrics one (a separate listener).
//!
//! The public router wraps every route, the fallback included, in the same layers, outermost first: the common middleware
//! ([`crate::middleware`]: request id, security headers, uniform errors, the request log), a process-wide concurrency limit, a
//! timeout and a body-size limit. The metrics router is served on its own address by the deployment and never through the ingress.

use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::StatusCode;
use axum::middleware::from_fn;
use axum::routing::{get, post};
use tower::limit::GlobalConcurrencyLimitLayer;
use tower_http::timeout::TimeoutLayer;

use crate::app::Shared;
use crate::middleware::common;
use crate::store::Store;

/// The `/authorize` endpoint.
pub mod authorize;
/// Discovery, the key set, health, readiness and metrics.
pub mod meta;
/// The challenge and verify endpoints.
pub mod signin;
/// The login page and its static files.
pub mod ui;

/// Requests one process works on at once. Bodies are small (see [`MAX_BODY`]) so the memory this allows is modest; the real bound is the
/// database pool, which queues behind it.
pub const MAX_CONCURRENT_REQUESTS: usize = 64;
/// The longest a request may take before the client gets a 408.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);
/// The largest request body: a token request, a challenge request or a signature is well under 16 KiB.
pub const MAX_BODY: usize = 16 * 1024;

/// The public router.
pub fn public_router<S: Store>(app: Shared<S>) -> Router {
    Router::new()
        .route("/.well-known/openid-configuration", get(meta::discovery::<S>))
        .route("/jwks.json", get(meta::jwks::<S>))
        .route("/authorize", get(authorize::authorize::<S>))
        .route("/challenge", post(signin::challenge::<S>))
        .route("/verify", post(signin::verify::<S>))
        .route("/token", post(crate::token::token::<S>))
        .route("/healthz", get(meta::healthz))
        .route("/readyz", get(meta::readyz::<S>))
        // The login page: `/ui/` and `/ui` are the page itself, `/ui/<file>` its files.
        .route("/ui", get(ui::ui_index::<S>))
        .route("/ui/", get(ui::ui_index::<S>))
        .route("/ui/{*path}", get(ui::ui_file::<S>))
        // Anything else is a JSON 404, not an HTML page.
        .fallback(meta::not_found)
        // The layers below wrap every route and the fallback; the last one added is the outermost.
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, REQUEST_TIMEOUT))
        .layer(GlobalConcurrencyLimitLayer::new(MAX_CONCURRENT_REQUESTS))
        .layer(from_fn(common))
        .with_state(app)
}
