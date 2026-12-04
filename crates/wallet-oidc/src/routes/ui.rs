//! The login page: the pages the provider itself writes (the built-in fallback and the error page) and the static directory.
//!
//! The real page is a separate frontend built in a later phase and served from `UI_DIR` at `/ui/`. Until it is installed the crate
//! works without it: `/ui/...` answers 404 and `/authorize` returns the small built-in page below. Static files are served by this
//! module's own handler (no directory-listing server): a path segment may contain only letters, digits and `-._`, may not start with a
//! dot, and the extension must be on a short list, so nothing outside the directory can be named and nothing unexpected is served.
//! Files are sent `Cache-Control: no-cache` so a new release of the page is picked up at once.

use std::path::{Path, PathBuf};

use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};

use crate::app::Shared;
use crate::error::FailureReason;
use crate::routes::meta::not_found;
use crate::store::Store;

/// The largest static file served (the page and its script are far smaller).
const MAX_FILE: u64 = 2 * 1024 * 1024;

/// The page shown by `GET /authorize` when no login page is installed. It has no script and no style, so it needs no allowance in the
/// content security policy, and it says plainly what is wrong.
const FALLBACK_PAGE: &str = "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>Sign in with your wallet</title>\n</head>\n<body>\n\
<main>\n<h1>Sign in with your wallet</h1>\n<p>The sign-in page is not installed on this server yet, so it cannot ask your wallet to sign.</p>\n\
<p>Nothing has been sent or stored. Go back to the application and try again later.</p>\n</main>\n</body>\n</html>\n";

/// The login page: `index.html` of the UI directory, or the built-in fallback when it is absent or unreadable.
pub async fn login_page(ui_dir: &Path) -> Response {
    let html = match read_file(&ui_dir.join("index.html")).await {
        Some(bytes) => String::from_utf8(bytes).unwrap_or_else(|_| FALLBACK_PAGE.to_owned()),
        None => FALLBACK_PAGE.to_owned(),
    };
    Html(html).into_response()
}

/// An error page with a fixed message (never anything the requester sent, so there is nothing to reflect).
pub fn error_page(status: StatusCode, message: &'static str, reason: &'static str) -> Response {
    let html = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
         <title>Sign-in problem</title>\n</head>\n<body>\n<main>\n<h1>Sign-in problem</h1>\n<p>{message}</p>\n\
         <p>Nothing was signed and nothing was stored. Go back to the application and start again.</p>\n</main>\n</body>\n</html>\n"
    );
    let mut response = (status, Html(html)).into_response();
    response.extensions_mut().insert(FailureReason(reason));
    response
}

/// Reads a file if it exists, is a regular file and is not larger than [`MAX_FILE`].
async fn read_file(path: &Path) -> Option<Vec<u8>> {
    // A directory, a link target that is not a file, or a very large file is never read into memory.
    let metadata = tokio::fs::metadata(path).await.ok()?;
    if !metadata.is_file() || metadata.len() > MAX_FILE {
        return None;
    }
    tokio::fs::read(path).await.ok()
}

/// The content type for a file extension, or `None` for one that is not served.
fn content_type(extension: &str) -> Option<&'static str> {
    Some(match extension {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "json" => "application/json",
        "txt" => "text/plain; charset=utf-8",
        "woff2" => "font/woff2",
        _ => return None,
    })
}

/// Whether a path segment is safe to join to the directory: not empty, no leading dot (so no `..` and no hidden file), and only
/// letters, digits, `-`, `_` and `.`.
fn safe_segment(segment: &str) -> bool {
    !segment.is_empty()
        && !segment.starts_with('.')
        && segment.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Resolves the request path to a file path inside the directory, or `None` when any segment is unsafe.
fn resolve(ui_dir: &Path, path: &str) -> Option<PathBuf> {
    let mut file = ui_dir.to_path_buf();
    for segment in path.split('/') {
        if !safe_segment(segment) {
            return None;
        }
        file.push(segment);
    }
    Some(file)
}

/// `GET /ui/` and `GET /ui`: the login page itself.
pub async fn ui_index<S: Store>(State(app): State<Shared<S>>) -> Response {
    serve(&app.config.ui_dir, "index.html").await
}

/// `GET /ui/{path}`: a static file of the login page.
pub async fn ui_file<S: Store>(State(app): State<Shared<S>>, UrlPath(path): UrlPath<String>) -> Response {
    serve(&app.config.ui_dir, &path).await
}

/// Serves one file with `Cache-Control: no-cache`, or a JSON 404.
async fn serve(ui_dir: &Path, path: &str) -> Response {
    // Resolution refuses every path that could leave the directory before any file is touched.
    let Some(file) = resolve(ui_dir, path) else { return not_found().await };
    let Some(content_type) = file.extension().and_then(|e| e.to_str()).and_then(content_type) else {
        return not_found().await;
    };
    let Some(bytes) = read_file(&file).await else { return not_found().await };
    // The type comes from the extension list, never from the file's content or the request.
    let mut response = bytes.into_response();
    response.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    // `no-cache` (revalidate every time) rather than `no-store`: the page is public, and a conditional request is cheap.
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    response
}

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
/// Unit tests for the path rules.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    /// Only plain segments resolve; traversal, hidden files and odd characters do not.
    #[test]
    fn only_plain_segments_resolve() {
        let dir = Path::new("/srv/ui");
        assert_eq!(resolve(dir, "app.js"), Some(PathBuf::from("/srv/ui/app.js")));
        assert_eq!(resolve(dir, "assets/logo.svg"), Some(PathBuf::from("/srv/ui/assets/logo.svg")));
        for bad in ["", "..", "../etc/passwd", "a/../b", ".hidden", "a//b", "a b", "a\\b", "a%2fb", "a/"] {
            assert_eq!(resolve(dir, bad), None, "{bad:?}");
        }
    }

    /// Only the listed extensions are served.
    #[test]
    fn only_listed_extensions_are_served() {
        assert!(content_type("js").unwrap().starts_with("text/javascript"));
        assert!(content_type("html").is_some() && content_type("woff2").is_some());
        assert!(content_type("php").is_none() && content_type("").is_none());
    }
}
