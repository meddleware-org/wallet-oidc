//! `GET /authorize`: validates the authorization request and returns the login page.
//!
//! The provider keeps **no session and sets no cookie**: the request stays in the page's URL, and the page posts it back to
//! `POST /challenge` (which validates it again, exactly as here). The response is the login page (`UI_DIR/index.html`, or a small
//! built-in page when none is installed).
//!
//! Errors follow RFC 6749 section 4.1.2.1: if the client or the redirect URI is not trusted the answer is an error page and never a
//! redirect; every later error redirects to the registered redirect URI with `error`, `error_description`, `state` and `iss` (RFC 9207).

use axum::extract::{RawQuery, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::app::{Metrics, Shared};
use crate::authz::{Params, Rejection, validate};
use crate::error::FailureReason;
use crate::routes::ui::{error_page, login_page};
use crate::store::Store;

/// The error page for an untrusted client or redirect URI.
fn page(app: &crate::app::App<impl Store>, reason: crate::authz::PageReason) -> Response {
    Metrics::inc(&app.metrics.authorize_error_page);
    error_page(StatusCode::BAD_REQUEST, reason.message(), reason.reason())
}

/// `GET /authorize`.
pub async fn authorize<S: Store>(State(app): State<Shared<S>>, RawQuery(query): RawQuery) -> Response {
    let params = match Params::from_query(query.as_deref().unwrap_or("")) {
        Ok(params) => params,
        Err(reason) => return page(&app, reason),
    };
    match validate(&app.config.clients, &params) {
        Ok(_) => {
            Metrics::inc(&app.metrics.authorize_page);
            login_page(&app.config.ui_dir).await
        }
        Err(Rejection::Page(reason)) => page(&app, reason),
        Err(Rejection::Redirect(error)) => {
            Metrics::inc(&app.metrics.authorize_error_redirect);
            let mut response = StatusCode::FOUND.into_response();
            // The location is built from the registered redirect URI and fixed or well-formed values, so it is always a valid header.
            if let Ok(location) = HeaderValue::from_str(&error.location(&app.config.issuer)) {
                response.headers_mut().insert(header::LOCATION, location);
            }
            response.extensions_mut().insert(FailureReason(error.description));
            response
        }
    }
}
