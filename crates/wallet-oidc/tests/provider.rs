//! The provider's behaviour, end to end through the real router, run against BOTH stores: the in-memory one always, and PostgreSQL
//! when `TEST_DATABASE_URL` is set (`REQUIRE_TEST_DATABASE=1` makes a missing database a failure, as in CI).
//!
//! Each scenario is a generic function over the store; [`both_stores!`] turns each name into one test per store. The scenarios are the
//! design's "tests first" list for the provider: PKCE, redirect exactness, error pages against redirects, code replay and binding,
//! challenge and code expiry and single use, `state`, `nonce` and `iss`, both client authentication methods, the ID token, the
//! subject, discovery, the key set, headers and the uniform error bodies.

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

/// The shared harness.
mod common;

use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use serde_json::{Value, json};
use wallet_oidc::middleware::CONTENT_SECURITY_POLICY;
use wallet_oidc::store::Store;

/// The query of an authorization request with one parameter replaced (`Some`) or removed (`None`).
fn query_with(req: &AuthzReq, name: &str, value: Option<&str>) -> String {
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (key, existing) in url::form_urlencoded::parse(req.query().as_bytes()) {
        if key != name {
            serializer.append_pair(&key, &existing);
        }
    }
    if let Some(value) = value {
        serializer.append_pair(name, value);
    }
    serializer.finish()
}

/// The location of a redirect response, parsed.
fn location(response: &Resp) -> url::Url {
    assert_eq!(response.status, StatusCode::FOUND, "expected a redirect, got {}: {}", response.status, response.text());
    url::Url::parse(response.header("location").expect("a Location header")).unwrap()
}

/// One query parameter of a URL.
fn param(url: &url::Url, name: &str) -> Option<String> {
    url.query_pairs().find(|(key, _)| key == name).map(|(_, value)| value.into_owned())
}

/// Asserts an error redirect to the Keycloak-like client's redirect URI with the code, the state (if given) and the issuer.
fn assert_error_redirect(response: &Resp, error: &str, state: Option<&str>) {
    let url = location(response);
    assert_eq!(format!("{}://{}{}", url.scheme(), url.host_str().unwrap(), url.path()), KC_REDIRECT);
    assert_eq!(param(&url, "error").as_deref(), Some(error), "{url}");
    assert!(param(&url, "error_description").is_some_and(|d| !d.is_empty()));
    assert_eq!(param(&url, "state").as_deref(), state);
    assert_eq!(param(&url, "iss").as_deref(), Some(ISSUER), "every authorization response carries iss (RFC 9207)");
}

/// Asserts the uniform error body: exactly `{ "error": code }`.
fn assert_error(response: &Resp, status: StatusCode, code: &str) {
    assert_eq!(response.status, status, "{}", response.text());
    assert_eq!(response.json(), json!({ "error": code }), "the body is the uniform error");
}

/// Asserts the headers every response must carry, and no cookie.
fn assert_secure_headers(response: &Resp) {
    assert_eq!(response.header("content-security-policy"), Some(CONTENT_SECURITY_POLICY));
    assert_eq!(response.header("x-content-type-options"), Some("nosniff"));
    assert_eq!(response.header("referrer-policy"), Some("no-referrer"));
    assert!(response.header("cache-control").is_some(), "every response says how it may be cached");
    assert!(response.headers.get("set-cookie").is_none(), "the provider never sets a cookie");
}

/// The payload of a JWT as JSON, without verifying anything (for the leak checks).
fn payload_of(jwt: &str) -> Value {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(jwt.split('.').nth(1).unwrap()).unwrap()).unwrap()
}

/// Makes a signature for a challenge's text (the ways a signature can be wrong, one closure each).
type Signer = Box<dyn Fn(&str) -> String>;

/// The scenarios, one function each, generic over the store.
mod scenarios {
    use super::*;

    // ---- the authorization endpoint -------------------------------------------------------------------------------------------

    /// A valid request gets the login page, with the security headers and no cookie.
    pub async fn authorize_returns_the_login_page<S: Store>(h: Harness<S>) {
        let response = h.get(&format!("/authorize?{}", AuthzReq::kc().query())).await;
        assert_eq!(response.status, StatusCode::OK);
        assert!(response.header("content-type").unwrap().starts_with("text/html"));
        // No login page is installed in the harness, so this is the built-in fallback, which has no script.
        assert!(response.text().contains("Sign in with your wallet") && !response.text().contains("<script"));
        assert_secure_headers(&response);
        assert_eq!(response.header("cache-control"), Some("no-store"));
        // The request is not echoed into the page: nothing to reflect.
        assert!(!response.text().contains("state-0123456789"));
    }

    /// An installed login page is returned by `/authorize` and served, with its files, from `/ui/` with `no-cache`.
    pub async fn authorize_serves_the_installed_page<S: Store>(h: Harness<S>) {
        let ui = h.dir.join("ui");
        std::fs::create_dir_all(ui.join("assets")).unwrap();
        std::fs::write(ui.join("index.html"), "<!doctype html><title>INSTALLED PAGE</title>").unwrap();
        std::fs::write(ui.join("app.js"), "console.log(1)").unwrap();
        std::fs::write(ui.join("assets/logo.svg"), "<svg xmlns='http://www.w3.org/2000/svg'/>").unwrap();
        std::fs::write(ui.join("notes.php"), "<?php").unwrap();
        std::fs::write(ui.join(".secret"), "x").unwrap();
        let page = h.get(&format!("/authorize?{}", AuthzReq::kc().query())).await;
        assert!(page.text().contains("INSTALLED PAGE"));
        for path in ["/ui/", "/ui"] {
            let index = h.get(path).await;
            assert_eq!(index.status, StatusCode::OK, "{path}");
            assert!(index.text().contains("INSTALLED PAGE"));
            assert_eq!(index.header("cache-control"), Some("no-cache"));
            assert_secure_headers(&index);
        }
        let script = h.get("/ui/app.js").await;
        assert_eq!(script.status, StatusCode::OK);
        assert!(script.header("content-type").unwrap().starts_with("text/javascript"));
        assert_eq!(script.header("cache-control"), Some("no-cache"));
        assert_eq!(h.get("/ui/assets/logo.svg").await.header("content-type"), Some("image/svg+xml"));
        // Nothing outside the allowed names and types is served, and nothing outside the directory can be named.
        for path in [
            "/ui/notes.php",
            "/ui/.secret",
            "/ui/missing.js",
            "/ui/..%2fsigning.pem",
            "/ui/%2e%2e/signing.pem",
            "/ui/assets/",
            "/ui/assets",
        ] {
            assert_error(&h.get(path).await, StatusCode::NOT_FOUND, "not_found");
        }
    }

    /// With no UI directory the crate still works: `/ui/` is a 404 and `/authorize` returns the built-in page.
    pub async fn missing_ui_directory_is_a_404<S: Store>(h: Harness<S>) {
        assert!(!h.dir.join("ui").exists());
        assert_error(&h.get("/ui/").await, StatusCode::NOT_FOUND, "not_found");
        assert_error(&h.get("/ui/app.js").await, StatusCode::NOT_FOUND, "not_found");
        assert_eq!(h.get(&format!("/authorize?{}", AuthzReq::kc().query())).await.status, StatusCode::OK);
    }

    /// PKCE is required, and S256 is the only method: a missing challenge, `plain`, a lower-case name and a missing method are refused.
    pub async fn pkce_is_required_and_only_s256<S: Store>(h: Harness<S>) {
        let req = AuthzReq::kc();
        let cases = [
            query_with(&req, "code_challenge", None),
            query_with(&req, "code_challenge", Some("too-short")),
            query_with(&req, "code_challenge_method", Some("plain")),
            query_with(&req, "code_challenge_method", Some("s256")),
            query_with(&req, "code_challenge_method", None),
            query_with(&req, "code_challenge_method", Some("")),
        ];
        for query in cases {
            let response = h.get(&format!("/authorize?{query}")).await;
            assert_error_redirect(&response, "invalid_request", Some(&req.state));
        }
        // `plain` with the verifier itself as the challenge is the classic downgrade: still refused.
        let plain = format!(
            "{}&code_challenge_method=plain",
            query_with(&req, "code_challenge_method", None).replace(&AuthzReq::code_challenge(), VERIFIER)
        );
        assert_error_redirect(&h.get(&format!("/authorize?{plain}")).await, "invalid_request", Some(&req.state));
        // The challenge endpoint refuses them too (the page cannot bypass /authorize).
        let mut body = req.challenge_body("sui:testnet", &wallet(1).address());
        body["code_challenge_method"] = json!("plain");
        assert_error(&h.post_json("/challenge", &body).await, StatusCode::BAD_REQUEST, "invalid_request");
        body.as_object_mut().unwrap().remove("code_challenge_method");
        body.as_object_mut().unwrap().remove("code_challenge");
        assert_error(&h.post_json("/challenge", &body).await, StatusCode::BAD_REQUEST, "invalid_request");
    }

    /// The redirect URI must equal a registered one exactly: no prefix, other port, trailing slash, other scheme, query or fragment.
    pub async fn redirect_uri_must_match_exactly<S: Store>(h: Harness<S>) {
        let req = AuthzReq::kc();
        let variants = [
            format!("{KC_REDIRECT}/"),
            format!("{KC_REDIRECT}/extra"),
            format!("{KC_REDIRECT}?x=1"),
            format!("{KC_REDIRECT}#fragment"),
            "https://kc.example.org/realms/meddleware/broker/wallet".to_owned(),
            KC_REDIRECT.replace("kc.example.org", "kc.example.org:8443"),
            KC_REDIRECT.replace("https://", "http://"),
            KC_REDIRECT.replace("kc.example.org", "KC.EXAMPLE.ORG"),
            KC_REDIRECT.replace("kc.example.org", "kc.example.org.evil.example"),
            KC_REDIRECT.replace("kc.example.org", "evil.example/@kc.example.org"),
            format!("{KC_REDIRECT} "),
            // Another client's registered address is not this client's.
            OTHER_REDIRECT.to_owned(),
        ];
        for variant in variants {
            let query = query_with(&req, "redirect_uri", Some(&variant));
            let response = h.get(&format!("/authorize?{query}")).await;
            // Never a redirect: an error page.
            assert_eq!(response.status, StatusCode::BAD_REQUEST, "{variant}");
            assert!(response.headers.get("location").is_none(), "{variant} must not redirect");
            assert!(response.header("content-type").unwrap().starts_with("text/html"));
            let mut body = req.challenge_body("sui:testnet", &wallet(1).address());
            body["redirect_uri"] = json!(variant);
            assert_error(&h.post_json("/challenge", &body).await, StatusCode::BAD_REQUEST, "invalid_redirect_uri");
        }
        // The exact string works.
        assert_eq!(h.get(&format!("/authorize?{}", req.query())).await.status, StatusCode::OK);
    }

    /// An unknown or missing client, or a missing redirect URI, is an error page and never a redirect; nothing sent is reflected.
    pub async fn untrusted_requests_are_pages_not_redirects<S: Store>(h: Harness<S>) {
        let req = AuthzReq::kc();
        let cases = [
            query_with(&req, "client_id", Some("<script>alert(1)</script>")),
            query_with(&req, "client_id", Some("nobody")),
            query_with(&req, "client_id", None),
            query_with(&req, "redirect_uri", None),
            format!("{}&state=again", req.query()),
            String::new(),
        ];
        for query in cases {
            let response = h.get(&format!("/authorize?{query}")).await;
            assert_eq!(response.status, StatusCode::BAD_REQUEST, "{query}");
            assert!(response.headers.get("location").is_none());
            assert!(!response.text().contains("script>alert"), "nothing the requester sent is reflected");
            assert_secure_headers(&response);
        }
    }

    /// Errors after the client and redirect URI are trusted go to the redirect URI with `error`, a description, `state` and `iss`.
    pub async fn later_errors_redirect_with_state_and_iss<S: Store>(h: Harness<S>) {
        let req = AuthzReq::kc();
        let state = Some(req.state.as_str());
        let cases: Vec<(String, &str, Option<&str>)> = vec![
            (query_with(&req, "response_type", Some("token")), "unsupported_response_type", state),
            (query_with(&req, "response_type", None), "unsupported_response_type", state),
            (query_with(&req, "scope", Some("email")), "invalid_scope", state),
            (query_with(&req, "scope", Some("wallets")), "invalid_scope", state),
            (query_with(&req, "scope", None), "invalid_scope", state),
            (query_with(&req, "state", None), "invalid_request", None),
            (query_with(&req, "state", Some("has space")), "invalid_request", None),
            (query_with(&req, "nonce", Some("bad nonce")), "invalid_request", state),
            (query_with(&req, "response_mode", Some("fragment")), "invalid_request", state),
            (query_with(&req, "prompt", Some("none")), "login_required", state),
            (format!("{}&request=eyJ", req.query()), "request_not_supported", state),
            (format!("{}&request_uri=https%3A%2F%2Fx", req.query()), "request_uri_not_supported", state),
        ];
        for (query, error, state) in cases {
            assert_error_redirect(&h.get(&format!("/authorize?{query}")).await, error, state);
        }
        // The private-key client has no `wallets` scope: asking for it is `invalid_scope`.
        let mut jwt = AuthzReq::jwt();
        jwt.scope = "openid wallets".into();
        let response = h.get(&format!("/authorize?{}", jwt.query())).await;
        let url = location(&response);
        assert_eq!(param(&url, "error").as_deref(), Some("invalid_scope"));
        assert_eq!(param(&url, "iss").as_deref(), Some(ISSUER));
    }

    /// The `state` is put into the redirect with proper URL encoding and reads back unchanged.
    pub async fn redirects_are_url_encoded<S: Store>(h: Harness<S>) {
        let mut req = AuthzReq::kc();
        req.state = "a&b=c/d+e%f~g".into();
        let response = h.get(&format!("/authorize?{}", query_with(&req, "response_type", Some("token")))).await;
        let url = location(&response);
        assert_eq!(param(&url, "state").as_deref(), Some("a&b=c/d+e%f~g"));
        assert!(response.header("location").unwrap().contains("state=a%26b%3Dc%2Fd%2Be%25f"));
        // The success redirect is encoded the same way.
        let signed = h.sign_in(&req, &wallet(1)).await;
        assert_eq!(signed.param("state").as_deref(), Some("a&b=c/d+e%f~g"));
    }

    // ---- challenge and verify -------------------------------------------------------------------------------------------------

    /// The challenge returns the exact CAIP-122 text built from the server's record, an id and an expiry five minutes ahead.
    pub async fn challenge_returns_the_text_to_sign<S: Store>(h: Harness<S>) {
        let wallet = wallet(1);
        let response = h.challenge(&AuthzReq::kc(), &wallet).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
        assert_eq!(response.header("cache-control"), Some("no-store"));
        let body = response.json();
        let id = body["challenge_id"].as_str().unwrap();
        assert_eq!(id.len(), 32);
        assert_eq!(body["expires_at"], "2026-12-04T12:05:00Z");
        let message = body["message"].as_str().unwrap();
        let address = wallet.address();
        let (head, request_id) = message.rsplit_once("Request ID: ").unwrap();
        assert_eq!(request_id.len(), 32, "a random 128-bit request id");
        assert_eq!(
            head,
            format!(
                "login.example.org wants you to sign in with your Sui account:\n{address}\n\n{KC_STATEMENT}\n\nURI: {ISSUER}\nVersion: 1\n\
                 Chain ID: sui:testnet\nNonce: {id}\nIssued At: 2026-12-04T12:00:00Z\nExpiration Time: 2026-12-04T12:05:00Z\n"
            )
        );
        // Two challenges never share an id, a nonce or a request id.
        let other = h.challenge(&AuthzReq::kc(), &wallet).await.json();
        assert_ne!(other["challenge_id"], body["challenge_id"]);
    }

    /// The challenge endpoint refuses what `/authorize` refuses, and a bad chain, address, body or content type, all with the uniform body.
    pub async fn challenge_validates_everything<S: Store>(h: Harness<S>) {
        let req = AuthzReq::kc();
        let address = wallet(1).address();
        let good = req.challenge_body("sui:testnet", &address);
        let edit = |name: &str, value: Value| {
            let mut body = good.clone();
            body[name] = value;
            body
        };
        let cases = [
            (edit("client_id", json!("nobody")), "invalid_client"),
            (edit("redirect_uri", json!(format!("{KC_REDIRECT}/"))), "invalid_redirect_uri"),
            (edit("state", json!("")), "invalid_request"),
            (edit("scope", json!("openid email")), "invalid_scope"),
            (edit("scope", json!("wallets")), "invalid_scope"),
            (edit("response_type", json!("token")), "unsupported_response_type"),
            (edit("code_challenge", json!("plain-verifier")), "invalid_request"),
            (edit("nonce", json!("two words")), "invalid_request"),
            (edit("chain", json!("sui:devnet")), "unsupported_chain"),
            (edit("chain", json!("eip155:1")), "unsupported_chain"),
            (edit("chain", json!("")), "unsupported_chain"),
            (edit("address", json!(format!("0x{}", "g".repeat(64)))), "invalid_address"),
            (edit("address", json!(format!("0x{}", "1".repeat(65)))), "invalid_address"),
            (edit("address", json!("not an address")), "invalid_address"),
            (edit("address", json!("")), "invalid_address"),
            (edit("extra", json!(true)), "invalid_request"),
            (edit("chain", json!(5)), "invalid_request"),
        ];
        for (body, code) in cases {
            assert_error(&h.post_json("/challenge", &body).await, StatusCode::BAD_REQUEST, code);
        }
        // A body that is not valid JSON, an empty body and a wrong content type.
        assert_error(&h.post_json_text("/challenge", "{").await, StatusCode::BAD_REQUEST, "invalid_request");
        assert_error(&h.post_json_text("/challenge", "").await, StatusCode::BAD_REQUEST, "invalid_request");
        let wrong_type = axum::http::Request::post("/challenge")
            .header("content-type", "text/plain")
            .body(axum::body::Body::from(good.to_string()))
            .unwrap();
        assert_error(&h.send(wrong_type).await, StatusCode::BAD_REQUEST, "invalid_request");
        // A body over the limit is refused with the same body shape.
        let huge = json!({ "address": "x".repeat(20_000) });
        assert_error(&h.post_json("/challenge", &huge).await, StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
        // The address is canonicalised before it is signed: a short form is padded to the 32-byte form.
        let short = h.post_json("/challenge", &edit("address", json!("0x1234"))).await;
        assert!(short.json()["message"].as_str().unwrap().contains(&format!("0x{}1234", "0".repeat(60))));
        // Nothing was stored by any refusal: only the one accepted short-form challenge exists.
        assert_eq!(h.app.store.purge_expired(h.now() + time::Duration::days(1)).await.unwrap().challenges, 1);
    }

    /// Challenges are capped per address and in total; at an address's cap the oldest is dropped so its owner is never locked out, expired ones do not
    /// count, and the table empties as time passes.
    pub async fn outstanding_challenges_are_capped<S: Store>(h: Harness<S>) {
        let req = AuthzReq::kc();
        let one = wallet(1);
        let mut issued = Vec::new();
        for _ in 0..PER_ADDRESS {
            let response = h.challenge(&req, &one).await;
            assert_eq!(response.status, StatusCode::OK);
            issued.push(response.json()["challenge_id"].as_str().unwrap().to_owned());
            // A second apart, so "oldest" is a fact (the test clock does not move by itself).
            h.advance(1);
        }
        // Someone who knows the address has filled its slots; the owner still gets a challenge, and the oldest one is what is dropped.
        let owner = h.challenge(&req, &one).await;
        assert_eq!(owner.status, StatusCode::OK);
        assert_eq!(h.app.store.take_challenge(&issued[0]).await.unwrap(), None, "the oldest challenge was dropped");
        assert!(h.app.store.take_challenge(&issued[1]).await.unwrap().is_some(), "the others are kept");
        assert!(
            h.app.store.take_challenge(owner.json()["challenge_id"].as_str().unwrap()).await.unwrap().is_some(),
            "the owner's challenge is usable"
        );
        // The takes removed two of the four rows: fill the address back to its cap so the global arithmetic below still holds.
        for _ in 0..PER_ADDRESS {
            assert_eq!(h.challenge(&req, &one).await.status, StatusCode::OK);
        }
        // Another wallet is unaffected, up to the global cap (the first wallet already holds PER_ADDRESS rows).
        let remaining = GLOBAL - PER_ADDRESS;
        for n in 0..remaining {
            assert_eq!(h.challenge(&req, &wallet(10 + n as u8)).await.status, StatusCode::OK, "wallet {n}");
        }
        assert_error(&h.challenge(&req, &wallet(100)).await, StatusCode::TOO_MANY_REQUESTS, "too_many_challenges");
        // After the challenges expire, both caps free up (the expired rows are removed on use, before the background purge runs).
        h.advance(301);
        assert_eq!(h.challenge(&req, &one).await.status, StatusCode::OK);
        assert_eq!(h.challenge(&req, &wallet(100)).await.status, StatusCode::OK);
    }

    /// The purge removes expired challenges, codes and assertion ids, and only those.
    pub async fn purge_removes_only_expired_rows<S: Store>(h: Harness<S>) {
        // An unspent challenge, an unspent code, and a recorded assertion id.
        assert_eq!(h.challenge(&AuthzReq::kc(), &wallet(1)).await.status, StatusCode::OK);
        let _unspent = h.sign_in(&AuthzReq::kc(), &wallet(2)).await;
        let spent = h.sign_in(&AuthzReq::jwt(), &wallet(3)).await;
        let assertion = h.valid_assertion("purge-1");
        assert_eq!(h.redeem(&spent.code, &AuthzReq::jwt(), &Auth::Assertion(assertion)).await.status, StatusCode::OK);
        // Nothing has expired yet.
        assert_eq!(h.app.store.purge_expired(h.now()).await.unwrap(), wallet_oidc::store::Purged::default());
        h.advance(600);
        let purged = h.app.store.purge_expired(h.now()).await.unwrap();
        assert_eq!((purged.challenges, purged.codes, purged.assertions), (1, 1, 1));
        assert_eq!(h.app.store.purge_expired(h.now()).await.unwrap(), wallet_oidc::store::Purged::default());
        // The wallets are permanent: the same wallet signs in again with the same subject.
        let again = h.sign_in(&AuthzReq::kc(), &wallet(2)).await;
        assert!(!again.code.is_empty());
    }

    /// A challenge is single use: the second verify fails, and a failed signature consumes it as well.
    pub async fn a_challenge_can_be_used_once<S: Store>(h: Harness<S>) {
        let (req, wallet_one, wallet_two) = (AuthzReq::kc(), wallet(1), wallet(2));
        let body = h.challenge(&req, &wallet_one).await.json();
        let id = body["challenge_id"].as_str().unwrap();
        let signature = wallet_one.sign_message(body["message"].as_str().unwrap().as_bytes());
        assert_eq!(h.verify(id, &signature).await.status, StatusCode::OK);
        assert_error(&h.verify(id, &signature).await, StatusCode::BAD_REQUEST, "invalid_challenge");
        // A failed signature spends the challenge: the right signature afterwards is too late.
        let body = h.challenge(&req, &wallet_one).await.json();
        let id = body["challenge_id"].as_str().unwrap();
        let wrong = wallet_two.sign_message(body["message"].as_str().unwrap().as_bytes());
        assert_error(&h.verify(id, &wrong).await, StatusCode::BAD_REQUEST, "invalid_signature");
        let right = wallet_one.sign_message(body["message"].as_str().unwrap().as_bytes());
        assert_error(&h.verify(id, &right).await, StatusCode::BAD_REQUEST, "invalid_challenge");
    }

    /// Every way a signature can be wrong is refused with the same kind of uniform body, and none of the bodies repeats a secret.
    pub async fn bad_signatures_are_refused_uniformly<S: Store>(h: Harness<S>) {
        let (req, signer) = (AuthzReq::kc(), wallet(1));
        let stranger = wallet(2);
        let address = signer.address();
        let mut bodies = Vec::new();
        let attempts: Vec<(Signer, &str)> = vec![
            (Box::new(|_| "AAAA".to_owned()), "invalid_signature"),
            (Box::new(|_| "not base64 at all !!".to_owned()), "invalid_signature"),
            (Box::new(move |m| stranger.sign_message(m.as_bytes())), "invalid_signature"),
            (Box::new(|_| wallet_siwx::testing::signature_with_flag(3, 64)), "unsupported_scheme"),
            (Box::new(|_| wallet_siwx::testing::signature_with_flag(5, 64)), "unsupported_scheme"),
        ];
        for (make, code) in attempts {
            let challenge = h.challenge(&req, &signer).await.json();
            let message = challenge["message"].as_str().unwrap();
            let signature = make(message);
            let response = h.verify(challenge["challenge_id"].as_str().unwrap(), &signature).await;
            assert_error(&response, StatusCode::BAD_REQUEST, code);
            bodies.push((response.text(), signature, message.to_owned()));
        }
        // A signature over a tampered text is refused (the server verifies against its own record).
        let challenge = h.challenge(&req, &signer).await.json();
        let tampered = signer
            .sign_message(challenge["message"].as_str().unwrap().replace("Sui account", "Sui acc0unt").as_bytes());
        assert_error(
            &h.verify(challenge["challenge_id"].as_str().unwrap(), &tampered).await,
            StatusCode::BAD_REQUEST,
            "invalid_signature",
        );
        for (body, signature, message) in bodies {
            assert!(
                !body.contains(&address) && !body.contains(&signature) && !body.contains("wants you to sign"),
                "{body}"
            );
            assert!(!body.contains(message.lines().nth(1).unwrap_or("-")));
        }
        // Malformed values are refused before the challenge is read, with the same body shape.
        for body in [
            json!({ "challenge_id": "short", "signature": "AAAA" }),
            json!({ "challenge_id": "G".repeat(32), "signature": "AAAA" }),
            json!({ "challenge_id": "a".repeat(32), "signature": "" }),
            json!({ "challenge_id": "a".repeat(32), "signature": "A".repeat(2000) }),
            json!({ "challenge_id": "a".repeat(32) }),
            json!({ "challenge_id": "a".repeat(32), "signature": "AAAA", "extra": 1 }),
        ] {
            assert_error(&h.post_json("/verify", &body).await, StatusCode::BAD_REQUEST, "invalid_request");
        }
        // A well-formed id nobody holds.
        assert_error(&h.verify(&"a".repeat(32), "AAAA").await, StatusCode::BAD_REQUEST, "invalid_challenge");
    }

    /// A challenge stored under another configuration (a client removed, a redirect URI or scope no longer registered, a chain no longer
    /// allowed) is refused at verification, even with a valid signature: the registry is read again when the signature is checked.
    pub async fn a_challenge_from_another_configuration_is_refused<S: Store>(h: Harness<S>) {
        let signer = wallet(1);
        let make = |chain: wallet_siwx::Chain, client: &str, redirect: &str, scope: &str| {
            let challenge = wallet_siwx::Challenge::new(
                "login.example.org",
                ISSUER,
                chain,
                &signer.address(),
                "A statement.",
                "request-1",
                h.now(),
            )
            .unwrap();
            wallet_oidc::store::ChallengeRecord {
                challenge,
                request: wallet_oidc::store::AuthRequest {
                    client_id: client.into(),
                    redirect_uri: redirect.into(),
                    state: "s".into(),
                    nonce: None,
                    code_challenge: AuthzReq::code_challenge(),
                    scope: scope.into(),
                },
            }
        };
        let testnet = wallet_siwx::Chain::Sui(wallet_siwx::SuiNetwork::Testnet);
        let limits = wallet_oidc::store::Limits { per_address: 10, global: 10 };
        let cases = [
            make(testnet, "removed-client", KC_REDIRECT, "openid"),
            make(testnet, KC, "https://kc.example.org/moved", "openid"),
            make(testnet, JWT_CLIENT, JWT_REDIRECT, "openid wallets"),
            make(wallet_siwx::Chain::Sui(wallet_siwx::SuiNetwork::Devnet), KC, KC_REDIRECT, "openid"),
        ];
        for record in cases {
            h.app.store.add_challenge(&record, limits, h.now()).await.unwrap();
            let signature = signer.sign_challenge(&record.challenge);
            assert_error(
                &h.verify(&record.challenge.nonce, &signature).await,
                StatusCode::BAD_REQUEST,
                "invalid_challenge",
            );
        }
        // The same record under the current configuration verifies.
        let fine = make(testnet, KC, KC_REDIRECT, "openid wallets");
        h.app.store.add_challenge(&fine, limits, h.now()).await.unwrap();
        assert_eq!(
            h.verify(&fine.challenge.nonce, &signer.sign_challenge(&fine.challenge)).await.status,
            StatusCode::OK
        );
    }

    /// A challenge that has expired is refused even with a valid signature.
    pub async fn an_expired_challenge_is_refused<S: Store>(h: Harness<S>) {
        let (req, wallet) = (AuthzReq::kc(), wallet(1));
        let body = h.challenge(&req, &wallet).await.json();
        let signature = wallet.sign_message(body["message"].as_str().unwrap().as_bytes());
        h.advance(300);
        assert_error(
            &h.verify(body["challenge_id"].as_str().unwrap(), &signature).await,
            StatusCode::BAD_REQUEST,
            "expired_challenge",
        );
        // Just inside the lifetime it works.
        let body = h.challenge(&req, &wallet).await.json();
        let signature = wallet.sign_message(body["message"].as_str().unwrap().as_bytes());
        h.advance(299);
        assert_eq!(h.verify(body["challenge_id"].as_str().unwrap(), &signature).await.status, StatusCode::OK);
    }

    // ---- the whole flow, the ID token, the subject ----------------------------------------------------------------------------

    /// authorize, challenge, sign, verify, token: the ID token has the designed header and claims and verifies with the JWKS.
    pub async fn full_flow_with_client_secret_basic<S: Store>(h: Harness<S>) {
        let (req, wallet) = (AuthzReq::kc(), wallet(1));
        assert_eq!(h.get(&format!("/authorize?{}", req.query())).await.status, StatusCode::OK);
        let signed = h.sign_in(&req, &wallet).await;
        // The authorization response: code, state and iss, on the registered redirect URI.
        assert_eq!(signed.redirect.as_str().split('?').next(), Some(KC_REDIRECT));
        assert_eq!(signed.param("state").as_deref(), Some(req.state.as_str()));
        assert_eq!(signed.param("iss").as_deref(), Some(ISSUER));
        assert_eq!(signed.code.len(), 43, "256 random bits as base64url");
        let response = h.redeem(&signed.code, &req, &Harness::<S>::kc_auth()).await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text());
        assert_eq!(response.header("cache-control"), Some("no-store"));
        assert_eq!(response.header("pragma"), Some("no-cache"));
        let body = response.json();
        assert_eq!(body["token_type"], "Bearer");
        assert_eq!(body["expires_in"], 300);
        assert_eq!(body["scope"], "openid wallets");
        // The access token is opaque: 256 random bits, nothing to decode.
        assert_eq!(body["access_token"].as_str().unwrap().len(), 43);
        assert!(body.get("refresh_token").is_none());
        let (header, claims) = verify_id_token(body["id_token"].as_str().unwrap(), &h.jwks().await);
        assert_eq!(header["kid"], h.kid.as_str());
        let iat = h.now().unix_timestamp();
        assert_eq!(claims["iss"], ISSUER);
        assert_eq!(claims["aud"], KC);
        assert_eq!(claims["iat"], iat);
        assert_eq!(claims["exp"], iat + 300);
        assert_eq!(claims["auth_time"], iat);
        assert_eq!(claims["nonce"], "nonce-abcdef");
        assert_eq!(claims["amr"], json!(["swk"]));
        assert_eq!(claims["acr"], "urn:meddleware:wallet");
        assert_eq!(claims["wallets"], json!([{ "chain": "sui:testnet", "address": wallet.address() }]));
        let sub = claims["sub"].as_str().unwrap();
        assert!(sub.starts_with("w_") && sub.len() == 24, "an opaque id: w_ and 128 random bits");
        assert_ne!(sub, wallet.address());
        assert!(!sub.contains(&wallet.address()[2..10]));
    }

    /// The `wallets` claim, and the address, appear only when the scope asked for them; the nonce only when sent.
    pub async fn the_wallets_claim_needs_its_scope<S: Store>(h: Harness<S>) {
        let wallet = wallet(1);
        let mut req = AuthzReq::kc();
        req.scope = "openid".into();
        req.nonce = None;
        let signed = h.sign_in(&req, &wallet).await;
        let body = h.redeem(&signed.code, &req, &Harness::<S>::kc_auth()).await.json();
        assert_eq!(body["scope"], "openid");
        let (_, claims) = verify_id_token(body["id_token"].as_str().unwrap(), &h.jwks().await);
        assert!(claims.get("wallets").is_none() && claims.get("nonce").is_none());
        assert!(!claims.to_string().contains(&wallet.address()), "the address is not in the token at all");
        // The same wallet with the scope: the claim is present.
        let with = AuthzReq::kc();
        let signed = h.sign_in(&with, &wallet).await;
        let body = h.redeem(&signed.code, &with, &Harness::<S>::kc_auth()).await.json();
        let (_, claims) = verify_id_token(body["id_token"].as_str().unwrap(), &h.jwks().await);
        assert_eq!(claims["wallets"][0]["address"], wallet.address().as_str());
    }

    /// `sub` is stable for a wallet, distinct between wallets and between chains, and never the address.
    pub async fn the_subject_is_stable_distinct_and_opaque<S: Store>(h: Harness<S>) {
        let sub_of = |signed: SignedIn, req: AuthzReq| {
            let router = h.router.clone();
            async move {
                let request = axum::http::Request::post("/token")
                    .header("content-type", "application/x-www-form-urlencoded")
                    .header(
                        "authorization",
                        format!(
                            "Basic {}",
                            base64::engine::general_purpose::STANDARD.encode(format!("{KC}:{KC_SECRET}"))
                        ),
                    )
                    .body(axum::body::Body::from(format!(
                        "grant_type=authorization_code&code={}&redirect_uri={}&code_verifier={VERIFIER}",
                        signed.code,
                        url::form_urlencoded::byte_serialize(req.redirect_uri.as_bytes()).collect::<String>()
                    )))
                    .unwrap();
                let response = send_on(router, request).await;
                assert_eq!(response.status, StatusCode::OK, "{}", response.text());
                payload_of(response.json()["id_token"].as_str().unwrap())["sub"].as_str().unwrap().to_owned()
            }
        };
        let (req, first, second) = (AuthzReq::kc(), wallet(1), wallet(2));
        let a1 = sub_of(h.sign_in(&req, &first).await, req.clone()).await;
        let a2 = sub_of(h.sign_in(&req, &first).await, req.clone()).await;
        let b = sub_of(h.sign_in(&req, &second).await, req.clone()).await;
        let a_mainnet = sub_of(h.sign_in_on(&req, &first, "sui:mainnet").await, req.clone()).await;
        assert_eq!(a1, a2, "the same wallet keeps its subject");
        assert_ne!(a1, b, "another wallet has another subject");
        assert_ne!(a1, a_mainnet, "the same address on another chain is another account");
        for sub in [&a1, &b, &a_mainnet] {
            assert!(
                sub.starts_with("w_")
                    && !first.address().contains(sub.as_str())
                    && !second.address().contains(sub.as_str())
            );
        }
    }

    /// Concurrent first sign-ins of one wallet all get the same subject.
    pub async fn concurrent_first_sign_ins_share_one_subject<S: Store>(h: Harness<S>) {
        let (req, wallet) = (AuthzReq::kc(), wallet(7));
        // Several challenges for one wallet, each signed, verified at the same moment.
        let mut verifications = Vec::new();
        for _ in 0..PER_ADDRESS {
            let body = h.challenge(&req, &wallet).await.json();
            let signature = wallet.sign_message(body["message"].as_str().unwrap().as_bytes());
            let request =
                json_post("/verify", &json!({ "challenge_id": body["challenge_id"], "signature": signature }));
            verifications.push(tokio::spawn(send_on(h.router.clone(), request)));
        }
        let mut subs = std::collections::HashSet::new();
        for task in verifications {
            let response = task.await.unwrap();
            assert_eq!(response.status, StatusCode::OK, "{}", response.text());
            let redirect = url::Url::parse(response.json()["redirect"].as_str().unwrap()).unwrap();
            let code = param(&redirect, "code").unwrap();
            let body = h.redeem(&code, &req, &Harness::<S>::kc_auth()).await.json();
            subs.insert(payload_of(body["id_token"].as_str().unwrap())["sub"].as_str().unwrap().to_owned());
        }
        assert_eq!(subs.len(), 1, "one wallet, one subject: {subs:?}");
    }

    // ---- the token endpoint ----------------------------------------------------------------------------------------------------

    /// A wrong or missing verifier is refused, a wrong one spends the code, and malformed verifiers are refused before the code is touched.
    pub async fn pkce_is_checked_at_the_token_endpoint<S: Store>(h: Harness<S>) {
        let (req, wallet) = (AuthzReq::kc(), wallet(1));
        let auth = Harness::<S>::kc_auth();
        let signed = h.sign_in(&req, &wallet).await;
        let attempt = |verifier: Option<&'static str>| {
            let mut pairs = vec![
                ("grant_type", "authorization_code"),
                ("code", signed.code.as_str()),
                ("redirect_uri", KC_REDIRECT),
            ];
            if let Some(verifier) = verifier {
                pairs.push(("code_verifier", verifier));
            }
            let auth = auth.clone();
            let h = &h;
            async move { h.token(&pairs, &auth).await }
        };
        // Missing and malformed verifiers do not touch the code.
        for verifier in
            [None, Some("short"), Some("this verifier has spaces and is long enough to pass the length check")]
        {
            let response = attempt(verifier).await;
            assert_eq!(response.status, StatusCode::BAD_REQUEST);
            assert_eq!(response.json()["error"], "invalid_request");
        }
        // A well-formed wrong verifier is `invalid_grant` and spends the code.
        let response = attempt(Some("wrongwrongwrongwrongwrongwrongwrongwrongwrong")).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        assert_eq!(response.json()["error"], "invalid_grant");
        assert_eq!(h.redeem(&signed.code, &req, &auth).await.json()["error"], "invalid_grant", "the code is spent");
    }

    /// A code can be redeemed once; the second redemption fails and no other code is affected.
    pub async fn a_code_is_redeemed_once<S: Store>(h: Harness<S>) {
        let (req, auth) = (AuthzReq::kc(), Harness::<S>::kc_auth());
        let first = h.sign_in(&req, &wallet(1)).await;
        let bystander = h.sign_in(&req, &wallet(2)).await;
        assert_eq!(h.redeem(&first.code, &req, &auth).await.status, StatusCode::OK);
        for _ in 0..2 {
            let again = h.redeem(&first.code, &req, &auth).await;
            assert_eq!(again.status, StatusCode::BAD_REQUEST);
            assert_eq!(again.json()["error"], "invalid_grant");
        }
        assert_eq!(
            h.redeem(&bystander.code, &req, &auth).await.status,
            StatusCode::OK,
            "redeeming one code revokes nothing else"
        );
        // Unknown and malformed codes are `invalid_grant` too.
        for code in ["x", &"A".repeat(43), &"!".repeat(43)] {
            assert_eq!(h.redeem(code, &req, &auth).await.json()["error"], "invalid_grant", "{code}");
        }
    }

    /// A code is bound to the client it was issued to.
    pub async fn a_code_is_bound_to_its_client<S: Store>(h: Harness<S>) {
        let req = AuthzReq::kc();
        let signed = h.sign_in(&req, &wallet(1)).await;
        // Another registered client, authenticated correctly, presents the code (with the other client's own redirect URI too).
        let other = AuthzReq::other();
        let theft = h.redeem(&signed.code, &other, &Auth::Basic(OTHER.into(), OTHER_SECRET.into())).await;
        assert_eq!(theft.status, StatusCode::BAD_REQUEST);
        assert_eq!(theft.json()["error"], "invalid_grant");
        // The attempt spent the code: the rightful client no longer gets a token for it.
        assert_eq!(h.redeem(&signed.code, &req, &Harness::<S>::kc_auth()).await.json()["error"], "invalid_grant");
    }

    /// The redirect URI at the token endpoint must be the one of the authorization request, exactly.
    pub async fn the_token_redirect_uri_must_match<S: Store>(h: Harness<S>) {
        let (req, auth) = (AuthzReq::kc(), Harness::<S>::kc_auth());
        let signed = h.sign_in(&req, &wallet(1)).await;
        let mut wrong = req.clone();
        wrong.redirect_uri = format!("{KC_REDIRECT}/");
        assert_eq!(h.redeem(&signed.code, &wrong, &auth).await.json()["error"], "invalid_grant");
        // Missing redirect_uri is a malformed request and does not touch a code.
        let signed = h.sign_in(&req, &wallet(1)).await;
        let pairs = [("grant_type", "authorization_code"), ("code", signed.code.as_str()), ("code_verifier", VERIFIER)];
        assert_eq!(h.token(&pairs, &auth).await.json()["error"], "invalid_request");
        assert_eq!(h.redeem(&signed.code, &req, &auth).await.status, StatusCode::OK);
    }

    /// A code lives for 60 seconds.
    pub async fn a_code_expires_after_sixty_seconds<S: Store>(h: Harness<S>) {
        let (req, auth) = (AuthzReq::kc(), Harness::<S>::kc_auth());
        let late = h.sign_in(&req, &wallet(1)).await;
        let in_time = h.sign_in(&req, &wallet(2)).await;
        h.advance(59);
        assert_eq!(h.redeem(&in_time.code, &req, &auth).await.status, StatusCode::OK);
        h.advance(1);
        let response = h.redeem(&late.code, &req, &auth).await;
        assert_eq!(response.status, StatusCode::BAD_REQUEST);
        assert_eq!(response.json()["error"], "invalid_grant");
    }

    /// `client_secret_basic` is accepted; every other attempt is `invalid_client` with `WWW-Authenticate` for a Basic attempt.
    pub async fn client_secret_basic_is_checked<S: Store>(h: Harness<S>) {
        let req = AuthzReq::kc();
        let signed = h.sign_in(&req, &wallet(1)).await;
        let refused = |response: Resp, basic: bool| {
            assert_eq!(response.status, StatusCode::UNAUTHORIZED);
            assert_eq!(response.json()["error"], "invalid_client");
            assert_eq!(response.header("www-authenticate").is_some(), basic);
            assert_eq!(response.header("cache-control"), Some("no-store"));
            assert_eq!(response.header("pragma"), Some("no-cache"));
        };
        refused(h.redeem(&signed.code, &req, &Auth::Basic(KC.into(), "wrong-secret".into())).await, true);
        refused(h.redeem(&signed.code, &req, &Auth::Basic(KC.into(), String::new())).await, true);
        refused(h.redeem(&signed.code, &req, &Auth::Basic("nobody".into(), KC_SECRET.into())).await, true);
        // Another client's secret is not this client's.
        refused(h.redeem(&signed.code, &req, &Auth::Basic(KC.into(), OTHER_SECRET.into())).await, true);
        refused(h.redeem(&signed.code, &req, &Auth::None).await, false);
        // The private-key client has no secret: Basic is not its method.
        refused(h.redeem(&signed.code, &req, &Auth::Basic(JWT_CLIENT.into(), KC_SECRET.into())).await, true);
        // A secret in the body is not a supported method; two methods at once is a malformed request.
        let body_secret = h
            .token(
                &[("grant_type", "authorization_code"), ("client_id", KC), ("client_secret", KC_SECRET)],
                &Auth::None,
            )
            .await;
        refused(body_secret, false);
        // Two methods at once (a Basic header and an assertion) is a malformed request, not an authentication.
        let both = axum::http::Request::post("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("authorization", format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{KC}:{KC_SECRET}"))))
            .body(axum::body::Body::from(format!(
                "grant_type=authorization_code&client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer&client_assertion={}",
                h.valid_assertion("both")
            )))
            .unwrap();
        assert_eq!(h.send(both).await.json()["error"], "invalid_request");
        // A client_id in the body must be the authenticated one.
        let mismatch = h
            .token(
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &signed.code),
                    ("redirect_uri", KC_REDIRECT),
                    ("code_verifier", VERIFIER),
                    ("client_id", OTHER),
                ],
                &Harness::<S>::kc_auth(),
            )
            .await;
        refused(mismatch, true);
        // None of the failed attempts spent the code.
        assert_eq!(h.redeem(&signed.code, &req, &Harness::<S>::kc_auth()).await.status, StatusCode::OK);
    }

    /// `private_key_jwt`: accepted with the registered key, refused for every way the assertion can be wrong; a replayed `jti` fails.
    pub async fn private_key_jwt_is_checked<S: Store>(h: Harness<S>) {
        let req = AuthzReq::jwt();
        let signed = h.sign_in(&req, &wallet(1)).await;
        let refused = |response: Resp| {
            assert_eq!(response.status, StatusCode::UNAUTHORIZED, "{}", response.text());
            assert_eq!(response.json()["error"], "invalid_client");
            assert!(response.header("www-authenticate").is_none());
        };
        let claims = |edit: &dyn Fn(&mut Value)| {
            let mut claims = h.assertion_claims(&unique());
            edit(&mut claims);
            claims
        };
        let now = h.now().unix_timestamp();
        let signed_by_registered =
            |claims: &Value, kid: Option<&str>| Auth::Assertion(h.assertion_with(claims, &h.jwt_key, kid));
        let (stranger, _) = generate_key();
        let token_url = format!("{ISSUER}/token");
        // Every failure leaves the code unspent, because the client was never authenticated.
        refused(
            h.redeem(
                &signed.code,
                &req,
                &Auth::Assertion(h.assertion_with(&claims(&|_| {}), &stranger, Some(&h.jwt_kid))),
            )
            .await,
        );
        refused(
            h.redeem(&signed.code, &req, &Auth::Assertion(h.assertion_with(&claims(&|_| {}), &stranger, None))).await,
        );
        refused(
            h.redeem(
                &signed.code,
                &req,
                &signed_by_registered(&claims(&|c| c["aud"] = json!("https://elsewhere.example/token")), None),
            )
            .await,
        );
        refused(
            h.redeem(&signed.code, &req, &signed_by_registered(&claims(&|c| c["exp"] = json!(now - 120)), None)).await,
        );
        refused(
            h.redeem(&signed.code, &req, &signed_by_registered(&claims(&|c| c["exp"] = json!(now + 3600)), None)).await,
        );
        refused(h.redeem(&signed.code, &req, &signed_by_registered(&claims(&|c| c["sub"] = json!(OTHER)), None)).await);
        refused(
            h.redeem(&signed.code, &req, &signed_by_registered(&claims(&|c| c["iss"] = json!("nobody")), None)).await,
        );
        refused(
            h.redeem(
                &signed.code,
                &req,
                &signed_by_registered(
                    &claims(&|c| {
                        c.as_object_mut().unwrap().remove("jti");
                    }),
                    None,
                ),
            )
            .await,
        );
        refused(
            h.redeem(
                &signed.code,
                &req,
                &signed_by_registered(
                    &claims(&|c| {
                        c.as_object_mut().unwrap().remove("exp");
                    }),
                    None,
                ),
            )
            .await,
        );
        // A key id the client has not registered is not tried.
        refused(h.redeem(&signed.code, &req, &signed_by_registered(&claims(&|_| {}), Some("another-kid"))).await);
        // `alg: none` and an HMAC "signature" made with the public key as the secret are refused.
        let unsigned = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#),
            URL_SAFE_NO_PAD.encode(claims(&|_| {}).to_string())
        );
        refused(h.redeem(&signed.code, &req, &Auth::Assertion(unsigned)).await);
        let hs256 = format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256"}"#),
            URL_SAFE_NO_PAD.encode(claims(&|_| {}).to_string()),
            URL_SAFE_NO_PAD.encode([1u8; 32])
        );
        refused(h.redeem(&signed.code, &req, &Auth::Assertion(hs256)).await);
        refused(h.redeem(&signed.code, &req, &Auth::Assertion("not.a.jwt".into())).await);
        refused(h.redeem(&signed.code, &req, &Auth::Assertion("x".into())).await);
        // The wrong assertion type is a malformed request, not an authentication.
        let wrong_type = h
            .token(
                &[
                    ("grant_type", "authorization_code"),
                    ("client_assertion_type", "urn:other"),
                    ("client_assertion", "x"),
                ],
                &Auth::None,
            )
            .await;
        assert_eq!(wrong_type.json()["error"], "invalid_request");
        // A secret client cannot use an assertion, even one signed by a registered key of another client.
        let mut as_other = claims(&|_| {});
        as_other["iss"] = json!(OTHER);
        as_other["sub"] = json!(OTHER);
        refused(h.redeem(&signed.code, &req, &signed_by_registered(&as_other, None)).await);
        // A client_id in the body must be the same client.
        let with_other_id = h.assertion_with(&claims(&|_| {}), &h.jwt_key, None);
        let mismatch = h
            .token(
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &signed.code),
                    ("redirect_uri", JWT_REDIRECT),
                    ("code_verifier", VERIFIER),
                    ("client_id", OTHER),
                ],
                &Auth::Assertion(with_other_id),
            )
            .await;
        refused(mismatch);
        // The registered key works, with and without a kid, and with the issuer as the audience.
        let good = h.redeem(&signed.code, &req, &Auth::Assertion(h.valid_assertion("good-1"))).await;
        assert_eq!(good.status, StatusCode::OK, "{}", good.text());
        let (_, id_claims) = verify_id_token(good.json()["id_token"].as_str().unwrap(), &h.jwks().await);
        assert_eq!(id_claims["aud"], JWT_CLIENT);
        assert!(id_claims.get("wallets").is_none(), "this client may not ask for the wallets scope");
        let next = h.sign_in(&req, &wallet(2)).await;
        let by_issuer = h.assertion_with(&claims(&|c| c["aud"] = json!(ISSUER)), &h.jwt_key, None);
        assert_eq!(h.redeem(&next.code, &req, &Auth::Assertion(by_issuer)).await.status, StatusCode::OK);
        let _ = token_url;
        // The same assertion (the same jti) again is a replay, even with a fresh code.
        let third = h.sign_in(&req, &wallet(3)).await;
        refused(h.redeem(&third.code, &req, &Auth::Assertion(h.valid_assertion("good-1"))).await);
        assert_eq!(
            h.redeem(&third.code, &req, &Auth::Assertion(h.valid_assertion("good-2"))).await.status,
            StatusCode::OK
        );
        // An assertion that has expired cannot be used even if its jti is new.
        let fourth = h.sign_in(&req, &wallet(4)).await;
        let stale = h.assertion_with(&claims(&|_| {}), &h.jwt_key, None);
        h.advance(100);
        refused(h.redeem(&fourth.code, &req, &Auth::Assertion(stale)).await);
    }

    /// Only the authorization code grant exists; a missing grant, another content type or a repeated parameter is a bad request.
    pub async fn only_the_authorization_code_grant_exists<S: Store>(h: Harness<S>) {
        let auth = Harness::<S>::kc_auth();
        for grant in [
            "refresh_token",
            "password",
            "client_credentials",
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "implicit",
        ] {
            let response = h.token(&[("grant_type", grant), ("refresh_token", "x")], &auth).await;
            assert_eq!(response.status, StatusCode::BAD_REQUEST, "{grant}");
            assert_eq!(response.json()["error"], "unsupported_grant_type");
        }
        assert_eq!(h.token(&[("code", "x")], &auth).await.json()["error"], "invalid_request");
        // Not form encoded.
        let request = axum::http::Request::post("/token")
            .header("content-type", "application/json")
            .header("authorization", "Basic a2V5Y2xvYWs6eA==")
            .body(axum::body::Body::from(r#"{"grant_type":"authorization_code"}"#))
            .unwrap();
        assert_eq!(h.send(request).await.json()["error"], "invalid_request");
        // A repeated parameter.
        let request = axum::http::Request::post("/token")
            .header("content-type", "application/x-www-form-urlencoded; charset=UTF-8")
            .header(
                "authorization",
                format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{KC}:{KC_SECRET}"))),
            )
            .body(axum::body::Body::from("grant_type=authorization_code&grant_type=authorization_code"))
            .unwrap();
        assert_eq!(h.send(request).await.json()["error"], "invalid_request");
        // No endpoint takes a GET, and there is no userinfo.
        assert_error(&h.get("/token").await, StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
        for path in ["/userinfo", "/logout", "/register", "/revoke", "/introspect"] {
            assert_error(&h.get(path).await, StatusCode::NOT_FOUND, "not_found");
        }
    }

    /// The opaque access token authorises nothing: no endpoint accepts it, and each response has a fresh one.
    pub async fn the_access_token_is_opaque_and_useless<S: Store>(h: Harness<S>) {
        let (req, auth) = (AuthzReq::kc(), Harness::<S>::kc_auth());
        let first = h.redeem(&h.sign_in(&req, &wallet(1)).await.code, &req, &auth).await.json();
        let second = h.redeem(&h.sign_in(&req, &wallet(1)).await.code, &req, &auth).await.json();
        assert_ne!(first["access_token"], second["access_token"]);
        let access = first["access_token"].as_str().unwrap();
        for path in ["/userinfo", "/token", "/authorize", "/challenge"] {
            let request = axum::http::Request::get(path)
                .header("authorization", format!("Bearer {access}"))
                .body(axum::body::Body::empty())
                .unwrap();
            assert_ne!(h.send(request).await.status, StatusCode::OK, "{path}");
        }
    }

    // ---- discovery, keys, headers, errors -------------------------------------------------------------------------------------

    /// The discovery document states exactly what the provider does, and omits what it does not do.
    pub async fn discovery_states_the_contract<S: Store>(h: Harness<S>) {
        let response = h.get("/.well-known/openid-configuration").await;
        assert_eq!(response.status, StatusCode::OK);
        assert!(response.header("content-type").unwrap().starts_with("application/json"));
        let doc = response.json();
        assert_eq!(doc["issuer"], ISSUER);
        assert_eq!(doc["authorization_endpoint"], format!("{ISSUER}/authorize"));
        assert_eq!(doc["token_endpoint"], format!("{ISSUER}/token"));
        assert_eq!(doc["jwks_uri"], format!("{ISSUER}/jwks.json"));
        assert_eq!(doc["response_types_supported"], json!(["code"]));
        assert_eq!(doc["grant_types_supported"], json!(["authorization_code"]));
        assert_eq!(doc["subject_types_supported"], json!(["public"]));
        assert_eq!(doc["id_token_signing_alg_values_supported"], json!(["ES256"]));
        assert_eq!(doc["code_challenge_methods_supported"], json!(["S256"]));
        // What the OpenID Connect defaults would claim and the provider refuses is said out loud (FU-0268).
        assert_eq!(doc["request_uri_parameter_supported"], json!(false));
        assert_eq!(doc["response_modes_supported"], json!(["query"]));
        assert_eq!(doc["authorization_response_iss_parameter_supported"], true);
        assert_eq!(doc["token_endpoint_auth_methods_supported"], json!(["client_secret_basic", "private_key_jwt"]));
        assert_eq!(doc["token_endpoint_auth_signing_alg_values_supported"], json!(["ES256"]));
        assert_eq!(doc["scopes_supported"], json!(["openid", "wallets"]));
        let claims: Vec<&str> =
            doc["claims_supported"].as_array().unwrap().iter().map(|c| c.as_str().unwrap()).collect();
        for claim in ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "amr", "acr", "wallets"] {
            assert!(claims.contains(&claim), "{claim}");
        }
        for absent in [
            "userinfo_endpoint",
            "end_session_endpoint",
            "registration_endpoint",
            "revocation_endpoint",
            "introspection_endpoint",
        ] {
            assert!(doc.get(absent).is_none(), "{absent} must not be advertised");
        }
        assert!(!doc.to_string().contains("refresh_token"));
        assert_secure_headers(&response);
    }

    /// The key set holds the current key and the previous one, as ES256 signature keys.
    pub async fn the_key_set_has_the_current_and_the_previous_key<S: Store>(h: Harness<S>) {
        let response = h.get("/jwks.json").await;
        assert_eq!(response.status, StatusCode::OK);
        assert_eq!(response.header("cache-control"), Some("no-store"));
        let keys = response.json()["keys"].as_array().unwrap().clone();
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[0]["kid"], h.kid.as_str());
        assert_eq!(keys[1]["kid"], h.previous_kid.as_str());
        assert_ne!(h.kid, h.previous_kid);
        for key in &keys {
            assert_eq!(
                (key["kty"].as_str(), key["crv"].as_str(), key["use"].as_str(), key["alg"].as_str()),
                (Some("EC"), Some("P-256"), Some("sig"), Some("ES256"))
            );
            for coordinate in ["x", "y"] {
                assert_eq!(URL_SAFE_NO_PAD.decode(key[coordinate].as_str().unwrap()).unwrap().len(), 32);
            }
            assert!(key.get("d").is_none(), "no private member is ever published");
        }
    }

    /// Every response of every endpoint, success or failure, carries the security headers and no cookie.
    pub async fn every_response_has_the_security_headers_and_no_cookie<S: Store>(h: Harness<S>) {
        let req = AuthzReq::kc();
        let signed = h.sign_in(&req, &wallet(1)).await;
        let challenge = h.challenge(&req, &wallet(2)).await;
        let mut responses = vec![
            h.get(&format!("/authorize?{}", req.query())).await,
            h.get(&format!("/authorize?{}", query_with(&req, "client_id", None))).await,
            h.get(&format!("/authorize?{}", query_with(&req, "response_type", Some("token")))).await,
            challenge,
            h.post_json("/challenge", &json!({})).await,
            h.verify(&"a".repeat(32), "AAAA").await,
            h.redeem(&signed.code, &req, &Harness::<S>::kc_auth()).await,
            h.redeem(&signed.code, &req, &Harness::<S>::kc_auth()).await,
            h.redeem(&signed.code, &req, &Auth::None).await,
            h.get("/.well-known/openid-configuration").await,
            h.get("/jwks.json").await,
            h.get("/healthz").await,
            h.get("/readyz").await,
            h.get("/nowhere").await,
            h.get("/ui/").await,
            h.get("/challenge").await,
        ];
        responses.push(h.post_json("/challenge", &json!({ "address": "x".repeat(20_000) })).await);
        for response in &responses {
            assert_secure_headers(response);
        }
        // Everything that is not a static file is never cached.
        for response in &responses {
            assert_eq!(response.header("cache-control"), Some("no-store"));
        }
    }

    /// Failures that no handler wrote (an unknown route, a wrong method, an oversized body) have the uniform JSON body too.
    pub async fn router_level_failures_have_the_uniform_body<S: Store>(h: Harness<S>) {
        assert_error(&h.get("/nowhere").await, StatusCode::NOT_FOUND, "not_found");
        assert_error(&h.get("/verify").await, StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
        assert_error(
            &h.post_json("/jwks.json", &json!({})).await,
            StatusCode::METHOD_NOT_ALLOWED,
            "method_not_allowed",
        );
        let big = axum::http::Request::post("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(axum::body::Body::from("a=".to_owned() + &"b".repeat(40_000)))
            .unwrap();
        assert_error(&h.send(big).await, StatusCode::PAYLOAD_TOO_LARGE, "payload_too_large");
    }

    /// Liveness and readiness answer, and the readiness probe reaches the store.
    pub async fn health_endpoints_answer<S: Store>(h: Harness<S>) {
        let live = h.get("/healthz").await;
        assert_eq!((live.status, live.json()), (StatusCode::OK, json!({ "status": "ok" })));
        let ready = h.get("/readyz").await;
        assert_eq!((ready.status, ready.json()), (StatusCode::OK, json!({ "status": "ok" })));
    }
}

/// Generates one test per scenario and per store: the in-memory store always, PostgreSQL when `TEST_DATABASE_URL` is set.
macro_rules! both_stores {
    ($($name:ident),* $(,)?) => {
        /// The scenarios against the in-memory store.
        mod memory {
            use super::*;
            $(
                /// One scenario.
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() {
                    scenarios::$name(Harness::memory().await).await;
                }
            )*
        }
        /// The same scenarios against PostgreSQL (verify-full TLS in CI); skipped without `TEST_DATABASE_URL`.
        mod postgres {
            use super::*;
            $(
                /// One scenario.
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() {
                    let Some(harness) = Harness::postgres().await else { return };
                    scenarios::$name(harness).await;
                }
            )*
        }
    };
}

both_stores!(
    authorize_returns_the_login_page,
    authorize_serves_the_installed_page,
    missing_ui_directory_is_a_404,
    pkce_is_required_and_only_s256,
    redirect_uri_must_match_exactly,
    untrusted_requests_are_pages_not_redirects,
    later_errors_redirect_with_state_and_iss,
    redirects_are_url_encoded,
    challenge_returns_the_text_to_sign,
    challenge_validates_everything,
    outstanding_challenges_are_capped,
    purge_removes_only_expired_rows,
    a_challenge_can_be_used_once,
    bad_signatures_are_refused_uniformly,
    a_challenge_from_another_configuration_is_refused,
    an_expired_challenge_is_refused,
    full_flow_with_client_secret_basic,
    the_wallets_claim_needs_its_scope,
    the_subject_is_stable_distinct_and_opaque,
    concurrent_first_sign_ins_share_one_subject,
    pkce_is_checked_at_the_token_endpoint,
    a_code_is_redeemed_once,
    a_code_is_bound_to_its_client,
    the_token_redirect_uri_must_match,
    a_code_expires_after_sixty_seconds,
    client_secret_basic_is_checked,
    private_key_jwt_is_checked,
    only_the_authorization_code_grant_exists,
    the_access_token_is_opaque_and_useless,
    discovery_states_the_contract,
    the_key_set_has_the_current_and_the_previous_key,
    every_response_has_the_security_headers_and_no_cookie,
    router_level_failures_have_the_uniform_body,
    health_endpoints_answer,
);
