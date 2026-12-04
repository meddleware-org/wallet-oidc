//! The middleware every public response passes through: a request id, the security headers, uniform error bodies and the request log.
//!
//! **Headers.** Every response carries `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src
//! 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`, `X-Content-Type-Options:
//! nosniff`, `Referrer-Policy: no-referrer` and, unless the handler set one (the static files use `no-cache`), `Cache-Control:
//! no-store`. A `Set-Cookie` header is removed if anything ever added one: the provider has no session and sets no cookie.
//!
//! **Uniform errors.** An error answer that did not come from a handler (a body over the limit, a timeout, a wrong method, an
//! extractor rejection) has an empty or plain-text body; it is replaced by the same `{ "error": "<code>" }` JSON every handler
//! produces, so a client never has to parse a second error shape.
//!
//! **Log.** One line per request with a random request id, the method, a fixed label for the route (never the raw path or query,
//! which can hold a `state` or a code), the status, and a failure reason if the handler gave one. Nothing else: no address,
//! signature, message, code, token, assertion or secret is ever available to this code, let alone logged.

use axum::Json;
use axum::extract::Request;
use axum::http::{HeaderValue, Method, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::crypto::random_hex;
use crate::error::{FailureReason, code_for_status};

/// The content security policy of every response: the page may load only its own script, style, images and connections, and nothing
/// may frame it or submit a form elsewhere.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/// A fixed label for the route of a request, so the log never holds a raw path (a path can carry anything an attacker sends).
fn route_label(path: &str) -> &'static str {
    match path {
        "/.well-known/openid-configuration" => "/.well-known/openid-configuration",
        "/jwks.json" => "/jwks.json",
        "/authorize" => "/authorize",
        "/challenge" => "/challenge",
        "/verify" => "/verify",
        "/token" => "/token",
        "/healthz" => "/healthz",
        "/readyz" => "/readyz",
        "/ui" | "/ui/" => "/ui/",
        p if p.starts_with("/ui/") => "/ui/*",
        _ => "other",
    }
}

/// The middleware itself.
pub async fn common(request: Request, next: Next) -> Response {
    // A request id for the log; if the random source fails the id says so rather than the request being refused.
    let request_id = random_hex::<8>().unwrap_or_else(|_| "unavailable".to_owned());
    let method: Method = request.method().clone();
    let route = route_label(request.uri().path());
    let mut response = next.run(request).await;
    let status = response.status();

    // An error that no handler wrote (limits, timeouts, routing, extractors) gets the uniform body.
    let handler_wrote_it = response.extensions().get::<FailureReason>().is_some();
    let content_type = response.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let bare = content_type.is_empty() || content_type.starts_with("text/plain");
    if (status.is_client_error() || status.is_server_error()) && !handler_wrote_it && bare {
        let code = code_for_status(status);
        let mut replacement = (status, Json(json!({ "error": code }))).into_response();
        replacement.extensions_mut().insert(FailureReason(code));
        // Keep the headers that matter for the answer's meaning (for example `Allow` on a 405).
        if let Some(allow) = response.headers().get(header::ALLOW) {
            replacement.headers_mut().insert(header::ALLOW, allow.clone());
        }
        response = replacement;
    }

    let headers = response.headers_mut();
    headers.insert(header::CONTENT_SECURITY_POLICY, HeaderValue::from_static(CONTENT_SECURITY_POLICY));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    // Only a handler that chose a cache policy (the static files) keeps its own; everything else is never cached.
    if !headers.contains_key(header::CACHE_CONTROL) {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    // Defence in depth for the no-cookie rule.
    headers.remove(header::SET_COOKIE);

    let reason = response.extensions().get::<FailureReason>().map_or("", |r| r.0);
    tracing::info!(request_id = %request_id, %method, route, status = status.as_u16(), reason, "request");
    response
}
