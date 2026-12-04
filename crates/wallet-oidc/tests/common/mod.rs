//! The shared test harness: a real provider (the real router, configuration, keys and client registry) over any [`Store`], with a
//! controllable clock, throwaway key files, and helpers that speak the HTTP the page and the relying party speak.
//!
//! One harness is one provider with its own temporary directory and, for PostgreSQL, its own freshly created database, so tests never
//! share state and can run in parallel. The signing key, the previous key and the private-key client's key are generated here
//! with `ring` (no OpenSSL, no network).

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic, dead_code)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use tower::ServiceExt;
use wallet_oidc::app::{App, Clock};
use wallet_oidc::config::Config;
use wallet_oidc::crypto::{pkce_s256, sha256};
use wallet_oidc::keys::pem_encode;
use wallet_oidc::routes::public_router;
use wallet_oidc::store::{MemoryStore, PgStore, Store};
use wallet_siwx::testing::TestWallet;

/// The issuer of every test provider.
pub const ISSUER: &str = "https://login.example.org";
/// The Keycloak-like client that authenticates with a secret.
pub const KC: &str = "keycloak";
/// Its secret (only its hash is registered).
pub const KC_SECRET: &str = "kc-secret-value-0123456789";
/// Its registered redirect URI.
pub const KC_REDIRECT: &str = "https://kc.example.org/realms/meddleware/broker/wallet/endpoint";
/// The statement the wallet shows for it.
pub const KC_STATEMENT: &str = "Sign in to Meddleware through Keycloak. This shares a stable pseudonymous identifier.";
/// The client that authenticates with a signed assertion (`private_key_jwt`); it may not ask for `wallets`.
pub const JWT_CLIENT: &str = "jwt-app";
/// Its redirect URI.
pub const JWT_REDIRECT: &str = "https://app.example.org/callback";
/// A second secret client, to prove a code is bound to its client.
pub const OTHER: &str = "other-app";
/// Its secret.
pub const OTHER_SECRET: &str = "other-secret-value-9876543210";
/// Its redirect URI.
pub const OTHER_REDIRECT: &str = "https://other.example.org/cb";
/// A PKCE verifier (RFC 7636 appendix B).
pub const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

/// The most challenges one address may hold in the test provider (small, so the cap test is quick).
pub const PER_ADDRESS: u32 = 4;
/// The most challenges in all (small, for the same reason).
pub const GLOBAL: u32 = 12;

/// A response, read fully.
#[derive(Debug)]
pub struct Resp {
    /// The status.
    pub status: StatusCode,
    /// The headers.
    pub headers: HeaderMap,
    /// The body.
    pub body: Vec<u8>,
}

impl Resp {
    /// The body as JSON (`Null` if it is not JSON).
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }

    /// The body as text.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// A header as text.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

/// How a token request authenticates.
#[derive(Debug, Clone)]
pub enum Auth {
    /// `client_secret_basic` with this id and secret.
    Basic(String, String),
    /// `private_key_jwt` with this assertion.
    Assertion(String),
    /// Nothing.
    None,
}

/// The parameters of one authorization request.
#[derive(Debug, Clone)]
pub struct AuthzReq {
    /// The client id.
    pub client_id: String,
    /// The redirect URI.
    pub redirect_uri: String,
    /// The state.
    pub state: String,
    /// The nonce, if any.
    pub nonce: Option<String>,
    /// The scope.
    pub scope: String,
}

impl AuthzReq {
    /// The Keycloak-like client asking for `openid wallets`, with a nonce.
    pub fn kc() -> Self {
        Self {
            client_id: KC.into(),
            redirect_uri: KC_REDIRECT.into(),
            state: "state-0123456789".into(),
            nonce: Some("nonce-abcdef".into()),
            scope: "openid wallets".into(),
        }
    }

    /// The `private_key_jwt` client asking for `openid` only.
    pub fn jwt() -> Self {
        Self {
            client_id: JWT_CLIENT.into(),
            redirect_uri: JWT_REDIRECT.into(),
            state: "jwt-state".into(),
            nonce: None,
            scope: "openid".into(),
        }
    }

    /// The other secret client.
    pub fn other() -> Self {
        Self {
            client_id: OTHER.into(),
            redirect_uri: OTHER_REDIRECT.into(),
            state: "other-state".into(),
            nonce: None,
            scope: "openid".into(),
        }
    }

    /// The PKCE challenge of [`VERIFIER`].
    pub fn code_challenge() -> String {
        pkce_s256(VERIFIER)
    }

    /// The query string of `GET /authorize` for this request.
    pub fn query(&self) -> String {
        let mut pairs = vec![
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", self.redirect_uri.as_str()),
            ("response_type", "code"),
            ("scope", self.scope.as_str()),
            ("state", self.state.as_str()),
        ];
        let challenge = Self::code_challenge();
        pairs.push(("code_challenge", &challenge));
        pairs.push(("code_challenge_method", "S256"));
        if let Some(nonce) = &self.nonce {
            pairs.push(("nonce", nonce));
        }
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in pairs {
            serializer.append_pair(key, value);
        }
        serializer.finish()
    }

    /// The JSON body of `POST /challenge` for this request and wallet.
    pub fn challenge_body(&self, chain: &str, address: &str) -> Value {
        let mut body = json!({
            "client_id": self.client_id, "redirect_uri": self.redirect_uri, "state": self.state,
            "code_challenge": Self::code_challenge(), "scope": self.scope, "chain": chain, "address": address,
        });
        if let Some(nonce) = &self.nonce {
            body["nonce"] = json!(nonce);
        }
        body
    }
}

/// The result of a completed sign-in: the code and the redirect it came in.
#[derive(Debug)]
pub struct SignedIn {
    /// The authorization code.
    pub code: String,
    /// The parsed redirect address.
    pub redirect: url::Url,
}

impl SignedIn {
    /// A query parameter of the redirect.
    pub fn param(&self, name: &str) -> Option<String> {
        self.redirect.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned())
    }
}

/// A provider under test.
pub struct Harness<S: Store> {
    /// The public router.
    pub router: Router,
    /// The shared state (the store, the metrics and the config).
    pub app: Arc<App<S>>,
    /// The test clock.
    now: Arc<Mutex<OffsetDateTime>>,
    /// The temporary directory (key files, registry, the UI directory).
    pub dir: PathBuf,
    /// The private key of the `private_key_jwt` client.
    pub jwt_key: EcdsaKeyPair,
    /// The kid of the `private_key_jwt` client's key.
    pub jwt_kid: String,
    /// The current signing key's id, as the provider reports it.
    pub kid: String,
    /// The previous key's id.
    pub previous_kid: String,
}

/// The time every test provider starts at.
pub fn start_time() -> OffsetDateTime {
    time::macros::datetime!(2026-12-04 12:00 UTC)
}

/// A fresh ES256 key pair and its PKCS#8 bytes.
pub fn generate_key() -> (EcdsaKeyPair, Vec<u8>) {
    let rng = SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
    (pair, pkcs8.as_ref().to_vec())
}

/// The DER `SubjectPublicKeyInfo` of a P-256 public key (built here, independently of the provider's parser).
pub fn spki_der(pair: &EcdsaKeyPair) -> Vec<u8> {
    let mut der = hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
    der.extend_from_slice(pair.public_key().as_ref());
    der
}

/// The JWK of a public key.
pub fn jwk_of(pair: &EcdsaKeyPair, kid: &str) -> Value {
    let point = pair.public_key().as_ref();
    json!({
        "kty": "EC", "crv": "P-256", "kid": kid,
        "x": URL_SAFE_NO_PAD.encode(&point[1..33]), "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
    })
}

/// A unique name for a directory or a database.
pub fn unique() -> String {
    wallet_oidc::crypto::random_hex::<8>().unwrap()
}

impl Harness<MemoryStore> {
    /// A provider over the in-memory store.
    pub async fn memory() -> Self {
        Self::new(MemoryStore::new())
    }
}

impl Harness<PgStore> {
    /// A provider over a fresh PostgreSQL database, or `None` (a skip) when `TEST_DATABASE_URL` is not set.
    /// `REQUIRE_TEST_DATABASE=1` turns the skip into a failure, as in CI.
    pub async fn postgres() -> Option<Self> {
        let store = fresh_postgres().await?;
        Some(Self::new(store))
    }
}

/// A new, empty PostgreSQL database: its name, and the connection URL to it (as the test superuser). `None` when no test database is
/// configured (a skip; `REQUIRE_TEST_DATABASE=1` makes that a failure, as in CI).
pub async fn create_database() -> Option<(String, String)> {
    let Ok(url) = std::env::var("TEST_DATABASE_URL") else {
        assert!(std::env::var("REQUIRE_TEST_DATABASE").as_deref() != Ok("1"), "TEST_DATABASE_URL is required");
        eprintln!("SKIPPED: no TEST_DATABASE_URL");
        return None;
    };
    let admin = wallet_oidc::database::DatabaseSettings::parse(&url, false).unwrap().lazy_pool(2).unwrap();
    let name = format!("wo_{}", unique());
    sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}"))).execute(&admin).await.unwrap();
    Some((name.clone(), url.replacen("/postgres?", &format!("/{name}?"), 1)))
}

/// A store over the database at `url`.
pub fn store_at(url: &str) -> PgStore {
    PgStore::new(wallet_oidc::database::DatabaseSettings::parse(url, false).unwrap().lazy_pool(8).unwrap())
}

/// A migrated PostgreSQL store on a new database, or `None` when no test database is configured.
pub async fn fresh_postgres() -> Option<PgStore> {
    let (_, url) = create_database().await?;
    let store = store_at(&url);
    store.migrate().await.unwrap();
    Some(store)
}

impl<S: Store> Harness<S> {
    /// A provider over `store`: the real configuration path, with generated keys and the three test clients.
    pub fn new(store: S) -> Self {
        let dir = std::env::temp_dir().join(format!("wallet-oidc-test-{}", unique()));
        std::fs::create_dir_all(&dir).unwrap();
        let (_, current_pkcs8) = generate_key();
        let (previous, _) = generate_key();
        let (jwt_key, _) = generate_key();
        let jwt_kid = "jwt-key-1".to_owned();
        std::fs::write(dir.join("signing.pem"), pem_encode(&current_pkcs8, "PRIVATE KEY")).unwrap();
        std::fs::write(dir.join("previous.pem"), pem_encode(&spki_der(&previous), "PUBLIC KEY")).unwrap();
        let clients = json!([
            {
                "client_id": KC, "name": "Keycloak", "redirect_uris": [KC_REDIRECT],
                "auth": { "method": "client_secret_basic", "secret_sha256": hex::encode(sha256(KC_SECRET.as_bytes())) },
                "statement": KC_STATEMENT, "scopes": ["openid", "wallets"]
            },
            {
                "client_id": JWT_CLIENT, "name": "A private-key client", "redirect_uris": [JWT_REDIRECT],
                "auth": { "method": "private_key_jwt", "jwks": { "keys": [jwk_of(&jwt_key, &jwt_kid)] } },
                "statement": "Sign in to the example app.", "scopes": ["openid"]
            },
            {
                "client_id": OTHER, "name": "Another app", "redirect_uris": [OTHER_REDIRECT],
                "auth": { "method": "client_secret_basic", "secret_sha256": hex::encode(sha256(OTHER_SECRET.as_bytes())) },
                "statement": "Sign in to the other app.", "scopes": ["openid", "wallets"]
            }
        ]);
        std::fs::write(dir.join("clients.json"), clients.to_string()).unwrap();
        let env = {
            let dir = dir.clone();
            move |name: &str| -> Option<String> {
                let path = |file: &str| dir.join(file).display().to_string();
                match name {
                    "ISSUER" => Some(ISSUER.into()),
                    "SIGNING_KEY_FILE" => Some(path("signing.pem")),
                    "PREVIOUS_SIGNING_PUBLIC_KEY_FILE" => Some(path("previous.pem")),
                    "CLIENTS_FILE" => Some(path("clients.json")),
                    // The directory does not exist until a test creates it, which is the "no login page installed" case.
                    "UI_DIR" => Some(path("ui")),
                    "CHAINS" => Some("sui:testnet,sui:mainnet".into()),
                    "MAX_CHALLENGES_PER_ADDRESS" => Some(PER_ADDRESS.to_string()),
                    "MAX_CHALLENGES_GLOBAL" => Some(GLOBAL.to_string()),
                    _ => None,
                }
            }
        };
        let config = Config::from_env(env).unwrap();
        let kid = config.keys.kid();
        let previous_kid = config.keys.jwks()["keys"][1]["kid"].as_str().unwrap().to_owned();
        let now = Arc::new(Mutex::new(start_time()));
        let clock = {
            let now = now.clone();
            Clock::from_fn(move || *now.lock().unwrap())
        };
        let app = Arc::new(App::with_clock(config, store, clock));
        Self { router: public_router(app.clone()), app, now, dir, jwt_key, jwt_kid, kid, previous_kid }
    }

    /// The test clock's time.
    pub fn now(&self) -> OffsetDateTime {
        *self.now.lock().unwrap()
    }

    /// Moves the clock forward.
    pub fn advance(&self, seconds: i64) {
        let mut now = self.now.lock().unwrap();
        *now += Duration::seconds(seconds);
    }

    /// Sends a request through the real router.
    pub async fn send(&self, request: Request<Body>) -> Resp {
        send_on(self.router.clone(), request).await
    }

    /// `GET uri`.
    pub async fn get(&self, uri: &str) -> Resp {
        self.send(Request::get(uri).body(Body::empty()).unwrap()).await
    }

    /// `POST uri` with a JSON body.
    pub async fn post_json(&self, uri: &str, body: &Value) -> Resp {
        self.post_json_text(uri, &body.to_string()).await
    }

    /// `POST uri` with a JSON body given as text (for malformed bodies).
    pub async fn post_json_text(&self, uri: &str, body: &str) -> Resp {
        let request = Request::post(uri)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_owned()))
            .unwrap();
        self.send(request).await
    }

    /// `POST /token` with a form body and the given authentication.
    pub async fn token(&self, pairs: &[(&str, &str)], auth: &Auth) -> Resp {
        let mut serializer = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in pairs {
            serializer.append_pair(key, value);
        }
        if let Auth::Assertion(assertion) = auth {
            serializer.append_pair("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer");
            serializer.append_pair("client_assertion", assertion);
        }
        let mut request = Request::post("/token").header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Auth::Basic(id, secret) = auth {
            request =
                request.header(header::AUTHORIZATION, format!("Basic {}", STANDARD.encode(format!("{id}:{secret}"))));
        }
        self.send(request.body(Body::from(serializer.finish())).unwrap()).await
    }

    /// The standard token request for a code and the request it belongs to.
    pub async fn redeem(&self, code: &str, req: &AuthzReq, auth: &Auth) -> Resp {
        self.token(
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", &req.redirect_uri),
                ("code_verifier", VERIFIER),
            ],
            auth,
        )
        .await
    }

    /// The secret authentication of the Keycloak-like client.
    pub fn kc_auth() -> Auth {
        Auth::Basic(KC.into(), KC_SECRET.into())
    }

    /// `POST /challenge` for a wallet on `sui:testnet`.
    pub async fn challenge(&self, req: &AuthzReq, wallet: &TestWallet) -> Resp {
        self.challenge_on(req, wallet, "sui:testnet").await
    }

    /// `POST /challenge` for a wallet on the given chain.
    pub async fn challenge_on(&self, req: &AuthzReq, wallet: &TestWallet, chain: &str) -> Resp {
        self.post_json("/challenge", &req.challenge_body(chain, &wallet.address())).await
    }

    /// `POST /verify` for a challenge response and a signature.
    pub async fn verify(&self, challenge_id: &str, signature: &str) -> Resp {
        self.post_json("/verify", &json!({ "challenge_id": challenge_id, "signature": signature })).await
    }

    /// A whole sign-in on `sui:testnet`: challenge, sign the returned text with the wallet, verify. Panics on any failure.
    pub async fn sign_in(&self, req: &AuthzReq, wallet: &TestWallet) -> SignedIn {
        self.sign_in_on(req, wallet, "sui:testnet").await
    }

    /// A whole sign-in on the given chain.
    pub async fn sign_in_on(&self, req: &AuthzReq, wallet: &TestWallet, chain: &str) -> SignedIn {
        let challenge = self.challenge_on(req, wallet, chain).await;
        assert_eq!(challenge.status, StatusCode::OK, "challenge: {}", challenge.text());
        let body = challenge.json();
        let signature = wallet.sign_message(body["message"].as_str().unwrap().as_bytes());
        let verified = self.verify(body["challenge_id"].as_str().unwrap(), &signature).await;
        assert_eq!(verified.status, StatusCode::OK, "verify: {}", verified.text());
        let redirect = url::Url::parse(verified.json()["redirect"].as_str().unwrap()).unwrap();
        let code = redirect.query_pairs().find(|(k, _)| k == "code").map(|(_, v)| v.into_owned()).unwrap();
        SignedIn { code, redirect }
    }

    /// A signed client assertion for the `private_key_jwt` client with the given claims, signed by `key`.
    pub fn assertion_with(&self, claims: &Value, key: &EcdsaKeyPair, kid: Option<&str>) -> String {
        let mut header = json!({ "alg": "ES256", "typ": "JWT" });
        if let Some(kid) = kid {
            header["kid"] = json!(kid);
        }
        sign_jws(&header, claims, key)
    }

    /// The claims of a valid assertion for the `private_key_jwt` client at the harness's current time.
    pub fn assertion_claims(&self, jti: &str) -> Value {
        let now = self.now().unix_timestamp();
        json!({
            "iss": JWT_CLIENT, "sub": JWT_CLIENT, "aud": format!("{ISSUER}/token"),
            "iat": now, "exp": now + 60, "jti": jti,
        })
    }

    /// A valid assertion for the `private_key_jwt` client, with the given `jti`.
    pub fn valid_assertion(&self, jti: &str) -> String {
        self.assertion_with(&self.assertion_claims(jti), &self.jwt_key, Some(&self.jwt_kid))
    }

    /// Fetches the JWKS through the router.
    pub async fn jwks(&self) -> Value {
        self.get("/jwks.json").await.json()
    }
}

/// Sends a request through a router and reads the whole response (a free function so a spawned task can use a cloned router).
pub async fn send_on(router: Router, request: Request<Body>) -> Resp {
    let response = router.oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    Resp { status: parts.status, headers: parts.headers, body: body.collect().await.unwrap().to_bytes().to_vec() }
}

/// A JSON `POST` request.
pub fn json_post(uri: &str, body: &Value) -> Request<Body> {
    Request::post(uri).header(header::CONTENT_TYPE, "application/json").body(Body::from(body.to_string())).unwrap()
}

/// A compact JWS signed with ES256 (ring), built independently of the provider.
pub fn sign_jws(header: &Value, claims: &Value, key: &EcdsaKeyPair) -> String {
    let input =
        format!("{}.{}", URL_SAFE_NO_PAD.encode(header.to_string()), URL_SAFE_NO_PAD.encode(claims.to_string()));
    let signature = key.sign(&SystemRandom::new(), input.as_bytes()).unwrap();
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
}

/// A software wallet for test number `n`.
pub fn wallet(n: u8) -> TestWallet {
    TestWallet::ed25519(&[n; 32]).unwrap()
}

/// Verifies an ID token the way a relying party does, independently of the provider's own code: the header, the signature against the
/// JWKS key with the token's `kid`, and returns the header and the claims.
pub fn verify_id_token(token: &str, jwks: &Value) -> (Value, Value) {
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "a JWT has three parts");
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).unwrap();
    let header: Value = serde_json::from_slice(&decode(parts[0])).unwrap();
    let claims: Value = serde_json::from_slice(&decode(parts[1])).unwrap();
    assert_eq!(header["alg"], "ES256");
    assert_eq!(header["typ"], "JWT");
    let kid = header["kid"].as_str().unwrap();
    let jwk = jwks["keys"].as_array().unwrap().iter().find(|k| k["kid"] == kid).expect("the kid is in the JWKS");
    let mut point = vec![4u8];
    point.extend(decode(jwk["x"].as_str().unwrap()));
    point.extend(decode(jwk["y"].as_str().unwrap()));
    ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, &point)
        .verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &decode(parts[2]))
        .expect("the ID token signature verifies with the published key");
    (header, claims)
}
