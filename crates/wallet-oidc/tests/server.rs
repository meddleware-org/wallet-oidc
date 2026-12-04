//! The running provider: both listeners on real sockets, the metrics, the purge task and graceful shutdown, and what the endpoints do
//! when the storage fails (every failure is a uniform `server_error`, never a stack, a message from the database or a half-made code).

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

/// The shared harness.
mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use axum::http::StatusCode;
use common::*;
use serde_json::json;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wallet_oidc::app::Metrics;
use wallet_oidc::store::{Admission, ChallengeRecord, CodeRecord, Limits, MemoryStore, Purged, Store, StoreError};
use wallet_siwx::Chain;

/// A store that delegates to the in-memory one until told to fail, then fails every call like a database outage would.
#[derive(Default)]
struct Flaky {
    /// The working store.
    inner: MemoryStore,
    /// Whether every call fails.
    broken: Arc<AtomicBool>,
}

impl Flaky {
    /// `Err` while broken.
    fn check(&self) -> Result<(), StoreError> {
        if self.broken.load(Ordering::SeqCst) { Err(StoreError::Backend) } else { Ok(()) }
    }
}

impl Store for Flaky {
    /// Adds a challenge unless a cap is reached, after removing this address's expired ones.
    async fn add_challenge(
        &self,
        record: &ChallengeRecord,
        limits: Limits,
        now: OffsetDateTime,
    ) -> Result<Admission, StoreError> {
        self.check()?;
        self.inner.add_challenge(record, limits, now).await
    }

    /// Removes and returns a challenge: one call wins, every other gets `None`.
    async fn take_challenge(&self, nonce: &str) -> Result<Option<ChallengeRecord>, StoreError> {
        self.check()?;
        self.inner.take_challenge(nonce).await
    }

    /// Finds the wallet's subject, creating it from the candidate if the wallet is new.
    async fn wallet_sub(&self, chain: Chain, address: &str, candidate_sub: &str) -> Result<String, StoreError> {
        self.check()?;
        self.inner.wallet_sub(chain, address, candidate_sub).await
    }

    /// Stores an authorization code record under the hash of the code.
    async fn add_code(&self, record: &CodeRecord) -> Result<(), StoreError> {
        self.check()?;
        self.inner.add_code(record).await
    }

    /// Removes and returns a code record: one call wins, every other gets `None`.
    async fn take_code(&self, code_hash: &[u8; 32]) -> Result<Option<CodeRecord>, StoreError> {
        self.check()?;
        self.inner.take_code(code_hash).await
    }

    /// Records an assertion id; `false` if it was already recorded (a replay).
    async fn add_assertion_id(
        &self,
        client_id: &str,
        jti: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        self.check()?;
        self.inner.add_assertion_id(client_id, jti, expires_at).await
    }

    /// Removes every expired row and counts them.
    async fn purge_expired(&self, now: OffsetDateTime) -> Result<Purged, StoreError> {
        self.check()?;
        self.inner.purge_expired(now).await
    }

    /// Succeeds while the backend answers.
    async fn ping(&self) -> Result<(), StoreError> {
        self.check()?;
        self.inner.ping().await
    }
}

/// A minimal HTTP/1.1 GET over a plain socket.
async fn http_get(address: std::net::SocketAddr, path: &str) -> String {
    let mut stream = tokio::net::TcpStream::connect(address).await.unwrap();
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    response
}

/// Both listeners answer on real sockets, the metrics are on their own listener only, and shutdown drains and returns.
#[tokio::test]
async fn the_listeners_serve_and_shut_down_gracefully() {
    let h = Harness::memory().await;
    // A flow first, so the counters move.
    let signed = h.sign_in(&AuthzReq::kc(), &wallet(1)).await;
    h.redeem(&signed.code, &AuthzReq::kc(), &Harness::<MemoryStore>::kc_auth()).await;
    h.redeem(&signed.code, &AuthzReq::kc(), &Harness::<MemoryStore>::kc_auth()).await;
    h.get("/authorize?client_id=nobody").await;
    h.challenge(&AuthzReq::kc(), &wallet(2)).await;
    h.post_json("/challenge", &json!({})).await;
    h.verify(&"a".repeat(32), "AAAA").await;
    h.get(&format!("/authorize?{}", AuthzReq::kc().query())).await;
    h.get(&format!("/authorize?{}", AuthzReq::kc().query().replace("S256", "plain"))).await;
    let public = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metrics = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (public_address, metrics_address) = (public.local_addr().unwrap(), metrics.local_addr().unwrap());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let app = h.app.clone();
    let server = tokio::spawn(wallet_oidc::server::serve(app, public, metrics, async move {
        let _ = stopped.await;
    }));
    let health = http_get(public_address, "/healthz").await;
    assert!(health.starts_with("HTTP/1.1 200") && health.contains(r#"{"status":"ok"}"#), "{health}");
    assert!(health.to_lowercase().contains("content-security-policy: default-src 'none'"));
    // The metrics are on their own listener, and not on the public one.
    let text = http_get(metrics_address, "/metrics").await;
    assert!(text.starts_with("HTTP/1.1 200") && text.contains("text/plain; version=0.0.4"), "{text}");
    for expected in [
        "wallet_oidc_tokens_issued_total 1",
        "wallet_oidc_tokens_refused_total 1",
        "wallet_oidc_challenges_issued_total 2",
        "wallet_oidc_challenges_refused_total 1",
        "wallet_oidc_verifications_succeeded_total 1",
        "wallet_oidc_verifications_failed_total 1",
        "wallet_oidc_authorize_page_total 1",
        "wallet_oidc_authorize_error_page_total 1",
        "wallet_oidc_authorize_error_redirect_total 1",
        "wallet_oidc_purged_rows_total 0",
        "wallet_oidc_purge_failures_total 0",
    ] {
        assert!(text.contains(expected), "{expected} is missing from:\n{text}");
    }
    assert!(text.contains("# TYPE wallet_oidc_tokens_issued_total counter"));
    assert!(
        http_get(public_address, "/metrics").await.starts_with("HTTP/1.1 404"),
        "the public listener has no metrics"
    );
    assert!(http_get(metrics_address, "/healthz").await.starts_with("HTTP/1.1 404"));
    // A metrics line has no labels at all, so nothing taken from a request can be in it.
    assert!(!text.contains('{') && !text.contains("0x"));
    stop.send(()).unwrap();
    tokio::time::timeout(std::time::Duration::from_secs(10), server)
        .await
        .expect("shutdown completes")
        .unwrap()
        .unwrap();
}

/// The purge counts what it removes, and a failing purge is counted and survived.
#[tokio::test]
async fn the_purge_counts_and_survives_failure() {
    let store = Flaky::default();
    let broken = store.broken.clone();
    let h = Harness::new(store);
    h.challenge(&AuthzReq::kc(), &wallet(1)).await;
    h.advance(600);
    wallet_oidc::server::purge_once(&h.app).await;
    assert_eq!(h.app.metrics.purged.load(Ordering::Relaxed), 1);
    broken.store(true, Ordering::SeqCst);
    wallet_oidc::server::purge_once(&h.app).await;
    assert_eq!(h.app.metrics.purge_failures.load(Ordering::Relaxed), 1);
    assert_eq!(h.app.metrics.purged.load(Ordering::Relaxed), 1);
    Metrics::add(&h.app.metrics.purged, 2);
    assert!(h.app.metrics.render().contains("wallet_oidc_purged_rows_total 3"));
}

/// When storage fails, every endpoint that needs it answers with the uniform `server_error`, readiness fails, and liveness does not.
#[tokio::test]
async fn storage_failures_are_uniform_server_errors() {
    let store = Flaky::default();
    let broken = store.broken.clone();
    let h = Harness::new(store);
    let (req, wallet_one) = (AuthzReq::kc(), wallet(1));
    // Set up while the store works: a challenge (to verify), a code (to redeem) and a private-key client code.
    let pending = h.challenge(&req, &wallet_one).await.json();
    let signature = wallet_one.sign_message(pending["message"].as_str().unwrap().as_bytes());
    let signed = h.sign_in(&req, &wallet(2)).await;
    let jwt_signed = h.sign_in(&AuthzReq::jwt(), &wallet(3)).await;
    broken.store(true, Ordering::SeqCst);
    let failed = |response: Resp, status: StatusCode| {
        assert_eq!(response.status, status, "{}", response.text());
        assert_eq!(
            response.json()["error"],
            if status == StatusCode::SERVICE_UNAVAILABLE { "unavailable" } else { "server_error" }
        );
        assert!(!response.text().contains("storage"), "the failure's wording is not shown");
    };
    failed(h.get("/readyz").await, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(h.get("/healthz").await.status, StatusCode::OK, "liveness does not depend on the database");
    failed(h.challenge(&req, &wallet(4)).await, StatusCode::INTERNAL_SERVER_ERROR);
    failed(h.verify(pending["challenge_id"].as_str().unwrap(), &signature).await, StatusCode::INTERNAL_SERVER_ERROR);
    // The token endpoint: Basic reaches the store when it redeems the code; an assertion reaches it earlier, to record the jti.
    failed(h.redeem(&signed.code, &req, &Harness::<Flaky>::kc_auth()).await, StatusCode::INTERNAL_SERVER_ERROR);
    failed(
        h.redeem(&jwt_signed.code, &AuthzReq::jwt(), &Auth::Assertion(h.valid_assertion("flaky-1"))).await,
        StatusCode::INTERNAL_SERVER_ERROR,
    );
    // Nothing was half done: after recovery the same code, still unspent in the working store, redeems once.
    broken.store(false, Ordering::SeqCst);
    assert_eq!(h.redeem(&signed.code, &req, &Harness::<Flaky>::kc_auth()).await.status, StatusCode::OK);
    assert_eq!(h.get("/readyz").await.status, StatusCode::OK);
}
