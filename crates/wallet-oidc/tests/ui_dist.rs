//! The built login page (`ui/dist`) served by the real router: `/authorize` returns the built `index.html` with the provider's security
//! headers, every built file is served from `/ui/` under the provider's own naming and type rules, and the policy the browser tests of the
//! page apply is the one the provider sends.
//!
//! The page is built by `npm run build` in `ui/`. Where `ui/dist` does not exist these tests skip with a note, so `cargo test` works on a
//! machine without Node. CI builds the page first and sets `REQUIRE_UI_DIST=1`, which turns a missing build into a failure.

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

/// The shared harness.
mod common;

use std::path::{Path, PathBuf};

use axum::http::StatusCode;
use common::*;
use wallet_oidc::middleware::CONTENT_SECURITY_POLICY;

/// The built page's folder, or `None` (with a note) when it has not been built. With `REQUIRE_UI_DIST` set, a missing build panics.
fn built_ui() -> Option<PathBuf> {
    let dist = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/dist");
    if dist.join("index.html").is_file() {
        return Some(dist);
    }
    assert!(
        std::env::var_os("REQUIRE_UI_DIST").is_none(),
        "ui/dist is missing: build the page first (cd ui && npm ci && npm run build)"
    );
    eprintln!("SKIPPED-UI: ui/dist is not built; run `npm run build` in ui/ to run this test");
    None
}

/// Every file under a folder, as paths relative to it with `/` separators.
fn files_under(root: &Path) -> Vec<String> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                found.push(path.strip_prefix(root).unwrap().to_string_lossy().replace('\\', "/"));
            }
        }
    }
    found.sort();
    found
}

/// Copies the build into the harness's `UI_DIR` (the provider reads that folder on every request, so a copy is what it serves).
fn install(h: &Harness<wallet_oidc::store::MemoryStore>, dist: &Path) {
    let target = h.dir.join("ui");
    for relative in files_under(dist) {
        let to = target.join(&relative);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(dist.join(&relative), to).unwrap();
    }
}

/// `/authorize` returns the built page, byte for byte, with the provider's headers.
#[tokio::test]
async fn authorize_returns_the_built_page() {
    let Some(dist) = built_ui() else { return };
    let h = Harness::memory().await;
    install(&h, &dist);
    let built = std::fs::read_to_string(dist.join("index.html")).unwrap();

    let response = h.get(&format!("/authorize?{}", AuthzReq::kc().query())).await;
    assert_eq!(response.status, StatusCode::OK);
    assert!(response.header("content-type").unwrap().starts_with("text/html"));
    assert_eq!(response.text(), built, "the provider must return the built index.html unchanged");
    assert_eq!(response.header("content-security-policy"), Some(CONTENT_SECURITY_POLICY));
    assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(response.header("referrer-policy"), Some("no-referrer"));
    assert!(response.headers.get("set-cookie").is_none(), "the page needs no cookie and the provider sets none");
    // It is the real page and not the built-in fallback: it loads its script and stylesheet from /ui/.
    assert!(response.text().contains("/ui/assets/") && response.text().contains("<script type=\"module\""));
    assert!(!response.text().contains("not installed on this server"));
}

/// The page's script and stylesheet, named in the built page, are served from `/ui/assets/` with the right types.
#[tokio::test]
async fn the_script_and_the_stylesheet_are_served() {
    let Some(dist) = built_ui() else { return };
    let h = Harness::memory().await;
    install(&h, &dist);
    let built = std::fs::read_to_string(dist.join("index.html")).unwrap();

    // The names are in the page's own tags, so the test follows what a browser would request.
    let script = built.split("src=\"").nth(1).and_then(|rest| rest.split('"').next()).unwrap();
    let style = built
        .split("rel=\"stylesheet\"")
        .nth(1)
        .and_then(|rest| rest.split("href=\"").nth(1))
        .and_then(|rest| rest.split('"').next())
        .unwrap();
    assert!(script.starts_with("/ui/assets/") && script.ends_with(".js"), "{script}");
    assert!(style.starts_with("/ui/assets/") && style.ends_with(".css"), "{style}");

    let js = h.get(script).await;
    assert_eq!(js.status, StatusCode::OK);
    assert!(js.header("content-type").unwrap().starts_with("text/javascript"));
    assert_eq!(js.header("cache-control"), Some("no-cache"));
    assert_eq!(js.header("content-security-policy"), Some(CONTENT_SECURITY_POLICY));
    assert!(!js.body.is_empty());
    let css = h.get(style).await;
    assert_eq!(css.status, StatusCode::OK);
    assert!(css.header("content-type").unwrap().starts_with("text/css"));

    // `/ui/` is the same page, so the page can also be opened without a request (and then says so).
    for path in ["/ui/", "/ui"] {
        assert_eq!(h.get(path).await.text(), built, "{path}");
    }
}

/// Every file of the build is one the provider will serve: a safe name and a listed type. A file it would answer 404 for is a build
/// that works in `vite preview` and fails in production.
#[tokio::test]
async fn every_built_file_is_served() {
    let Some(dist) = built_ui() else { return };
    let h = Harness::memory().await;
    install(&h, &dist);
    let files = files_under(&dist);
    assert!(files.len() >= 3, "the build has the page, a script and a stylesheet at least: {files:?}");
    for file in files {
        let response = h.get(&format!("/ui/{file}")).await;
        assert_eq!(response.status, StatusCode::OK, "{file} is not served by the provider");
        assert_eq!(response.body, std::fs::read(dist.join(&file)).unwrap(), "{file} is served unchanged");
    }
}

/// The policy the page's browser tests apply (`ui/e2e/fixtures/csp.txt`) is the one the provider sends, so a violation in those tests
/// is a violation in production. `scripts/check-csp-sync.sh` and a unit test in `ui/tests` make the same comparison.
#[test]
fn csp_fixture_matches_the_provider() {
    let fixture =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/e2e/fixtures/csp.txt")).unwrap();
    assert_eq!(fixture.trim(), CONTENT_SECURITY_POLICY);
}
