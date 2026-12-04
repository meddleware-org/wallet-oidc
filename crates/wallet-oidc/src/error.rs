//! The JSON error answer every API endpoint uses: `{ "error": "<short code>" }` and nothing else.
//!
//! The code is a short fixed word chosen by the handler. It never contains, and is never built from, a signature, an address, a
//! message, a code or a token, so an error body is safe to log, to show and to cache nowhere (`Cache-Control: no-store`). The
//! failure's reason (a second fixed word, for the operator) travels in a response extension so the request logger can write it
//! without it ever reaching the client.

use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde_json::json;

/// Why a request failed, for the request log. A fixed word, never request data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FailureReason(pub &'static str);

/// A refusal with its status, the code the client sees and the reason the operator sees.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiError {
    /// The HTTP status.
    pub status: StatusCode,
    /// The short code in the body (`invalid_request`, `invalid_signature`, ...).
    pub code: &'static str,
    /// The reason for the log (fixed words, no request data).
    pub reason: &'static str,
}

impl ApiError {
    /// A refusal.
    pub const fn new(status: StatusCode, code: &'static str, reason: &'static str) -> Self {
        Self { status, code, reason }
    }

    /// A 400 with the code `invalid_request`.
    pub const fn bad_request(reason: &'static str) -> Self {
        Self::new(StatusCode::BAD_REQUEST, "invalid_request", reason)
    }

    /// The same refusal with a different client-visible code (the reason for the log is kept).
    pub const fn with_code(self, code: &'static str) -> Self {
        Self { code, ..self }
    }

    /// A 500 with the code `server_error`: a failure of the provider itself (storage, randomness, signing).
    pub const fn server(reason: &'static str) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, "server_error", reason)
    }
}

impl IntoResponse for ApiError {
    /// The JSON body, `Cache-Control: no-store`, and the log reason as an extension.
    fn into_response(self) -> Response {
        let mut response = (self.status, Json(json!({ "error": self.code }))).into_response();
        response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        response.extensions_mut().insert(FailureReason(self.reason));
        response
    }
}

/// The error code for an HTTP status that no handler produced (a router fallback, an extractor rejection, a timeout), so even those
/// answers have the uniform body.
pub const fn code_for_status(status: StatusCode) -> &'static str {
    match status.as_u16() {
        404 => "not_found",
        405 => "method_not_allowed",
        408 | 504 => "timeout",
        413 => "payload_too_large",
        415 => "unsupported_media_type",
        429 => "too_many_requests",
        500..=599 => "server_error",
        _ => "invalid_request",
    }
}

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
/// Unit tests for the error answer.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    /// The response has the status, the uniform body, no-store and the reason extension.
    #[test]
    fn an_error_is_uniform() {
        let response = ApiError::bad_request("why").into_response();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(response.extensions().get::<FailureReason>(), Some(&FailureReason("why")));
        assert_eq!(ApiError::server("x").status, StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// Statuses without a handler map to short codes.
    #[test]
    fn statuses_map_to_codes() {
        assert_eq!(code_for_status(StatusCode::NOT_FOUND), "not_found");
        assert_eq!(code_for_status(StatusCode::METHOD_NOT_ALLOWED), "method_not_allowed");
        assert_eq!(code_for_status(StatusCode::REQUEST_TIMEOUT), "timeout");
        assert_eq!(code_for_status(StatusCode::PAYLOAD_TOO_LARGE), "payload_too_large");
        assert_eq!(code_for_status(StatusCode::UNSUPPORTED_MEDIA_TYPE), "unsupported_media_type");
        assert_eq!(code_for_status(StatusCode::TOO_MANY_REQUESTS), "too_many_requests");
        assert_eq!(code_for_status(StatusCode::BAD_GATEWAY), "server_error");
        assert_eq!(code_for_status(StatusCode::UNPROCESSABLE_ENTITY), "invalid_request");
    }
}
