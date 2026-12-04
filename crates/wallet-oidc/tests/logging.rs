//! The log-capture test: a full flow, with failures, through the real router while every log line is captured; none may contain an
//! address, a signature, a code, a token, an assertion, a secret, the signed text or the request's `state` and `nonce`.
//!
//! It runs on a current-thread runtime so the thread-local subscriber sees every event, and at the most verbose level, so a stray
//! `debug!` of a request value would be caught too. It also checks the log is useful: a request id and a failure reason per line.

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

/// The shared harness.
mod common;

use std::io;
use std::sync::{Arc, Mutex};

use common::*;
use serde_json::json;
use tracing_subscriber::fmt::MakeWriter;

/// A writer that collects everything the subscriber writes.
#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl io::Write for Capture {
    /// Appends to the shared buffer.
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    /// Nothing is buffered.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Capture {
    /// The writer an event gets: a handle on the shared buffer.
    type Writer = Capture;

    /// Every event writes into the same buffer.
    fn make_writer(&'a self) -> Capture {
        self.clone()
    }
}

/// Nothing secret reaches the log, whatever succeeds or fails.
#[tokio::test]
async fn the_log_never_holds_a_secret() {
    let capture = Capture::default();
    let subscriber =
        tracing_subscriber::fmt().with_writer(capture.clone()).with_max_level(tracing::Level::TRACE).json().finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let h = Harness::memory().await;
    let (req, signer, stranger) = (AuthzReq::kc(), wallet(1), wallet(2));
    let mut secrets: Vec<String> = vec![
        signer.address(),
        stranger.address(),
        KC_SECRET.into(),
        OTHER_SECRET.into(),
        req.state.clone(),
        "nonce-abcdef".into(),
    ];

    // A successful flow.
    h.get(&format!("/authorize?{}", req.query())).await;
    let challenge = h.challenge(&req, &signer).await.json();
    let message = challenge["message"].as_str().unwrap().to_owned();
    let signature = signer.sign_message(message.as_bytes());
    let verified = h.verify(challenge["challenge_id"].as_str().unwrap(), &signature).await;
    let redirect = url::Url::parse(verified.json()["redirect"].as_str().unwrap()).unwrap();
    let code = redirect.query_pairs().find(|(k, _)| k == "code").unwrap().1.into_owned();
    let tokens = h.redeem(&code, &req, &Harness::<MemoryStoreAlias>::kc_auth()).await.json();
    secrets.extend([
        signature.clone(),
        code.clone(),
        message.clone(),
        challenge["challenge_id"].as_str().unwrap().to_owned(),
    ]);
    secrets
        .extend([tokens["id_token"].as_str().unwrap().to_owned(), tokens["access_token"].as_str().unwrap().to_owned()]);

    // Failures: a wrong signature (the stranger's), a replayed code, a wrong secret, bad requests, and a replayed assertion.
    let again = h.challenge(&req, &signer).await.json();
    let wrong = stranger.sign_message(again["message"].as_str().unwrap().as_bytes());
    h.verify(again["challenge_id"].as_str().unwrap(), &wrong).await;
    secrets.push(wrong);
    h.redeem(&code, &req, &Harness::<MemoryStoreAlias>::kc_auth()).await;
    h.redeem(&code, &req, &Auth::Basic(KC.into(), "wrong-secret-xyz".into())).await;
    secrets.push("wrong-secret-xyz".into());
    h.get("/authorize?client_id=nobody&redirect_uri=https%3A%2F%2Fevil.example%2Fcb").await;
    h.get(&format!("/authorize?{}", req.query().replace("S256", "plain"))).await;
    h.post_json("/challenge", &json!({ "address": signer.address() })).await;
    h.get("/some/path/with/a-secret-looking-part-0123456789abcdef").await;
    let jwt_req = AuthzReq::jwt();
    let jwt_code = h.sign_in(&jwt_req, &signer).await.code;
    let assertion = h.valid_assertion("log-jti-1");
    h.redeem(&jwt_code, &jwt_req, &Auth::Assertion(assertion.clone())).await;
    let replay = h.sign_in(&jwt_req, &signer).await.code;
    h.redeem(&replay, &jwt_req, &Auth::Assertion(assertion.clone())).await;
    secrets.extend([assertion, jwt_code, replay, "log-jti-1".into()]);

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(log.lines().count() > 15, "the requests were logged ({} lines)", log.lines().count());
    for secret in &secrets {
        // Also catch a secret that was merely cut or re-encoded: the first 12 characters are enough to be recognisable.
        let needle: String = secret.chars().take(12).collect();
        assert!(!log.contains(&needle), "the log contains {needle:?}");
    }
    for forbidden in [
        "wants you to sign",
        "0x",
        "code_verifier",
        "client_assertion",
        "Authorization",
        "Bearer",
        "evil.example",
        "/some/path",
    ] {
        assert!(!log.contains(forbidden), "the log contains {forbidden:?}");
    }
    // The log is useful: every request has an id, a route label, a status, and failures say why.
    let events: Vec<serde_json::Value> = log.lines().map(|line| serde_json::from_str(line).unwrap()).collect();
    for event in &events {
        let fields = &event["fields"];
        assert_eq!(fields["message"], "request");
        assert_eq!(fields["request_id"].as_str().unwrap().len(), 16);
        assert!(fields["route"].is_string() && fields["status"].is_number());
    }
    let reasons: Vec<&str> = events.iter().filter_map(|e| e["fields"]["reason"].as_str()).collect();
    for expected in [
        "signature_rejected",
        "unknown_or_used_code",
        "basic_authentication_failed",
        "unknown_client",
        "assertion_replayed",
        "not_found",
    ] {
        assert!(reasons.contains(&expected), "{expected} is not among {reasons:?}");
    }
}

/// The store type of the harness in this file (the in-memory one), named so the associated helper can be called.
type MemoryStoreAlias = wallet_oidc::store::MemoryStore;
