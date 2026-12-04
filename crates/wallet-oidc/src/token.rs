//! `POST /token`: the authorization code grant (RFC 6749 section 4.1.3) with PKCE (RFC 7636) and required client authentication.
//!
//! Client authentication is `client_secret_basic` (the secret's SHA-256 compared in constant time with the registered hash) or
//! `private_key_jwt` (RFC 7523 and OpenID Connect Core section 9: an ES256 assertion from the client's registered key, `iss` and
//! `sub` the client id, `aud` this token endpoint or the issuer, `exp` within five minutes, and a `jti` that is remembered until it
//! expires so an assertion cannot be replayed). A client may use only the method it is registered for, and exactly one method per
//! request.
//!
//! The code is redeemed with one atomic delete-and-return, so a second redemption finds nothing, and the delete happens before the
//! other checks, so a wrong verifier or redirect URI also spends the code (it cannot be guessed at). The response carries an
//! ES256 ID token and an opaque access token (see [`crate::idtoken`]: it authorises nothing).
//!
//! Errors are those of RFC 6749 section 5.2 with fixed descriptions that say nothing about which part of a credential was wrong.

use std::collections::HashMap;

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::app::{App, Metrics, Shared};
use crate::clients::{Client, ClientAuth};
use crate::crypto::{base64url_decode, constant_time_eq, is_code_verifier, pkce_s256, sha256};
use crate::error::FailureReason;
use crate::idtoken::{self, ID_TOKEN_LIFETIME_SECS};
use crate::store::Store;

/// The `client_assertion_type` of a JWT bearer assertion (RFC 7523 section 2.2).
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
/// The longest `exp` an assertion may name, from now: five minutes.
const MAX_ASSERTION_LIFETIME: i64 = 300;
/// How far past `exp` an assertion is still accepted, for clock differences between the client and this provider.
const ASSERTION_LEEWAY: i64 = 30;
/// The longest assertion accepted.
const MAX_ASSERTION: usize = 4096;
/// The longest `jti` accepted (it is stored).
const MAX_JTI: usize = 256;

/// A refused token request (RFC 6749 section 5.2).
#[derive(Debug, Clone, Copy)]
pub struct TokenError {
    /// The HTTP status: 400, or 401 for `invalid_client`.
    status: StatusCode,
    /// The OAuth error code.
    code: &'static str,
    /// The description shown to the client: fixed, and the same for every way a credential can be wrong.
    description: &'static str,
    /// The reason for the log (fixed words, never request data).
    reason: &'static str,
    /// Whether to send `WWW-Authenticate: Basic` (the client tried Basic, RFC 6749 section 5.2).
    basic_challenge: bool,
}

impl TokenError {
    /// `invalid_request`: the request is malformed.
    const fn request(reason: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_request",
            description: "the request is not valid",
            reason,
            basic_challenge: false,
        }
    }

    /// `invalid_client`: authentication failed. The description is the same whatever was wrong.
    const fn client(reason: &'static str, basic_challenge: bool) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            code: "invalid_client",
            description: "client authentication failed",
            reason,
            basic_challenge,
        }
    }

    /// `invalid_grant`: the code, redirect URI or verifier is not valid. The same description for every way.
    const fn grant(reason: &'static str) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_grant",
            description: "the authorization code is not valid",
            reason,
            basic_challenge: false,
        }
    }

    /// `unsupported_grant_type`: only `authorization_code` exists.
    const fn grant_type() -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "unsupported_grant_type",
            description: "only the authorization_code grant is supported",
            reason: "unsupported_grant_type",
            basic_challenge: false,
        }
    }

    /// A failure of the provider itself.
    const fn server(reason: &'static str) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "server_error",
            description: "the server could not complete the request",
            reason,
            basic_challenge: false,
        }
    }

    /// The OAuth error code (for tests and the log).
    pub const fn code(&self) -> &'static str {
        self.code
    }
}

impl IntoResponse for TokenError {
    /// The RFC 6749 section 5.2 body, never cached, with the log reason as an extension.
    fn into_response(self) -> Response {
        let mut response =
            (self.status, Json(json!({ "error": self.code, "error_description": self.description }))).into_response();
        no_cache(&mut response);
        if self.basic_challenge {
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(r#"Basic realm="wallet-oidc", charset="UTF-8""#),
            );
        }
        response.extensions_mut().insert(FailureReason(self.reason));
        response
    }
}

/// Sets the headers RFC 6749 section 5.1 requires on every token response: `Cache-Control: no-store` and `Pragma: no-cache`.
fn no_cache(response: &mut Response) {
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
}

/// The decoded form body, with every parameter at most once.
struct Form(HashMap<String, String>);

impl Form {
    /// Parses `application/x-www-form-urlencoded`; a repeated parameter is refused (RFC 6749 section 3.2).
    fn parse(body: &[u8]) -> Result<Self, TokenError> {
        let mut map = HashMap::new();
        for (key, value) in url::form_urlencoded::parse(body) {
            if map.insert(key.into_owned(), value.into_owned()).is_some() {
                return Err(TokenError::request("duplicate_parameter"));
            }
        }
        Ok(Self(map))
    }

    /// A parameter that is present and not empty.
    fn get(&self, name: &str) -> Option<&str> {
        self.0.get(name).map(String::as_str).filter(|v| !v.is_empty())
    }
}

/// `POST /token`.
pub async fn token<S: Store>(State(app): State<Shared<S>>, headers: HeaderMap, body: Bytes) -> Response {
    // The count is taken here, not inside the exchange, so every outcome is counted exactly once.
    match redeem(&app, &headers, &body).await {
        Ok(response) => {
            Metrics::inc(&app.metrics.tokens_issued);
            let mut response = Json(response).into_response();
            no_cache(&mut response);
            response
        }
        Err(error) => {
            Metrics::inc(&app.metrics.tokens_refused);
            error.into_response()
        }
    }
}

/// The whole exchange: parse, authenticate the client, redeem the code, check it, mint the tokens.
async fn redeem<S: Store>(app: &App<S>, headers: &HeaderMap, body: &[u8]) -> Result<Value, TokenError> {
    // The token endpoint takes only form bodies (RFC 6749 section 3.2); anything else is refused before it is parsed.
    let is_form = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/x-www-form-urlencoded"));
    if !is_form {
        return Err(TokenError::request("not_form_encoded"));
    }
    let form = Form::parse(body)?;
    // One reading of the clock for the whole request, so every expiry below is judged at the same instant.
    let now = app.clock.now();
    // The client is authenticated first, so an unauthenticated caller learns nothing about the grant.
    let client = authenticate(app, headers, &form, now).await?;
    match form.get("grant_type") {
        Some("authorization_code") => {}
        // Every other grant (refresh, password, client credentials) is named and refused, not ignored.
        Some(_) => return Err(TokenError::grant_type()),
        None => return Err(TokenError::request("missing_grant_type")),
    }
    // Format checks before the code is spent: a malformed request is not an attempt to redeem.
    let code = form.get("code").ok_or(TokenError::request("missing_code"))?;
    let redirect_uri = form.get("redirect_uri").ok_or(TokenError::request("missing_redirect_uri"))?;
    let verifier = form.get("code_verifier").ok_or(TokenError::request("missing_code_verifier"))?;
    if !is_code_verifier(verifier) {
        return Err(TokenError::request("malformed_code_verifier"));
    }
    // Only a well-formed code is looked up; anything else cannot be a code this provider made.
    // 32 random bytes are exactly 43 base64url characters, so any other length cannot be a code this provider issued.
    if code.len() != 43 || base64url_decode(code).is_none() {
        return Err(TokenError::grant("malformed_code"));
    }
    // Spend the code now. From here every failure leaves it spent, whatever is wrong with the rest of the request.
    let record = app
        .store
        .take_code(&sha256(code.as_bytes()))
        .await
        .map_err(|_| TokenError::server("storage"))?
        .ok_or(TokenError::grant("unknown_or_used_code"))?;
    // An expired code is refused even though it was found: the record outlives its lifetime until the purge runs.
    if record.expires_at <= now {
        return Err(TokenError::grant("expired_code"));
    }
    // A code is bound to the client it was issued to (RFC 6749 section 4.1.3).
    if record.client_id != client.id {
        return Err(TokenError::grant("code_for_another_client"));
    }
    // Exact match, as at the authorization endpoint (RFC 6749 section 4.1.3).
    if record.redirect_uri != redirect_uri {
        return Err(TokenError::grant("redirect_uri_mismatch"));
    }
    // PKCE: the verifier must hash to the challenge the code is bound to.
    // Both sides are public-length values; the comparison is constant time anyway, so no prefix of a challenge can be learned.
    if !constant_time_eq(pkce_s256(verifier).as_bytes(), record.code_challenge.as_bytes()) {
        return Err(TokenError::grant("pkce_mismatch"));
    }
    // The ID token is signed only after every check has passed, so a refusal never produces a signed value.
    let id_token = app
        .config
        .keys
        .sign_jwt(&idtoken::claims(&app.config.issuer, &record, now))
        .map_err(|_| TokenError::server("signing"))?;
    // Opaque and unstored: it authorises nothing (see the idtoken module). Brokers such as Keycloak refuse a response without one.
    let access_token = crate::crypto::random_base64url::<32>().map_err(|_| TokenError::server("entropy"))?;
    Ok(json!({
        "token_type": "Bearer",
        "expires_in": ID_TOKEN_LIFETIME_SECS,
        "id_token": id_token,
        "access_token": access_token,
        "scope": record.scope,
    }))
}

/// Authenticates the client with exactly one of the two methods, and only the one it is registered for.
async fn authenticate<'a, S: Store>(
    app: &'a App<S>,
    headers: &HeaderMap,
    form: &Form,
    now: OffsetDateTime,
) -> Result<&'a Client, TokenError> {
    // A header that is not text counts as present but unreadable, which fails the Basic parse below.
    let authorization = headers.get(header::AUTHORIZATION).map(|v| v.to_str().unwrap_or(""));
    let assertion = form.get("client_assertion");
    // A secret in the body (`client_secret_post`) is a method this provider does not offer.
    // Refuse the method by name, so a misconfigured client sees a refusal instead of a silent fallback.
    if form.0.contains_key("client_secret") {
        return Err(TokenError::client("client_secret_post_not_supported", false));
    }
    match (authorization, assertion) {
        (Some(_), Some(_)) => Err(TokenError::request("two_authentication_methods")),
        (Some(value), None) => authenticate_basic(app, value, form),
        (None, Some(assertion)) => authenticate_assertion(app, assertion, form, now).await,
        (None, None) => Err(TokenError::client("no_authentication", false)),
    }
}

/// `client_secret_basic`: the id and secret from the `Authorization` header (form-urlencoded inside the base64, RFC 6749 section 2.3.1).
fn authenticate_basic<'a, S: Store>(
    app: &'a App<S>,
    header_value: &str,
    form: &Form,
) -> Result<&'a Client, TokenError> {
    let (id, secret) = basic_credentials(header_value).ok_or(TokenError::client("malformed_basic", true))?;
    // Unknown client and wrong secret must look the same, so the lookup result is only used after the comparison.
    let client = app.config.clients.get(&id);
    // The hash is computed for an unknown client too, so the time taken does not tell a client id that exists from one that does not.
    let presented = sha256(secret.as_bytes());
    let registered = match client.map(|c| &c.auth) {
        Some(ClientAuth::SecretBasic { secret_sha256 }) => Some(secret_sha256),
        _ => None,
    };
    let matches = registered.is_some_and(|expected| constant_time_eq(expected, &presented));
    // A `client_id` in the body must be the same client (RFC 6749 section 3.2.1).
    let same_client = form.get("client_id").is_none_or(|body_id| body_id == id);
    match client {
        Some(client) if matches && same_client => Ok(client),
        _ => Err(TokenError::client("basic_authentication_failed", true)),
    }
}

/// The id and secret of a `Basic` header value, each form-urlencoded-decoded.
fn basic_credentials(value: &str) -> Option<(String, String)> {
    // The scheme name is case-insensitive (RFC 7235 section 2.1).
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = String::from_utf8(STANDARD.decode(encoded.trim()).ok()?).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    Some((form_decode(id)?, form_decode(secret)?))
}

/// Decodes one form-urlencoded component; `None` if it holds a stray `&`.
fn form_decode(component: &str) -> Option<String> {
    let text = format!("v={component}");
    let mut pairs = url::form_urlencoded::parse(text.as_bytes());
    let (_, value) = pairs.next()?;
    pairs.next().is_none().then(|| value.into_owned())
}

/// What the assertion's header and claims say, before the signature is checked.
struct Assertion<'a> {
    /// The `header.payload` text the signature covers.
    signing_input: &'a str,
    /// The header's `kid`, if any.
    kid: Option<String>,
    /// The signature, 64 bytes.
    signature: Vec<u8>,
    /// The `iss` claim (also `sub`).
    client_id: String,
    /// The `jti`.
    jti: String,
    /// The `exp`, Unix seconds.
    exp: i64,
}

/// Parses an assertion and checks the claims that do not need a key: the algorithm, `iss` equals `sub`, the audience, the times and the `jti`.
fn parse_assertion<'a>(text: &'a str, token_endpoint: &str, issuer: &str, now: i64) -> Option<Assertion<'a>> {
    if text.len() > MAX_ASSERTION {
        return None;
    }
    // A compact JWS is exactly three dot-separated parts; the signature covers the first two as written.
    let (signing_input, signature) = text.rsplit_once('.')?;
    let (header, payload) = signing_input.split_once('.')?;
    if payload.contains('.') {
        return None;
    }
    let header: Value = serde_json::from_slice(&base64url_decode(header)?).ok()?;
    let claims: Value = serde_json::from_slice(&base64url_decode(payload)?).ok()?;
    let signature = base64url_decode(signature).filter(|s| s.len() == 64)?;
    // The algorithm is fixed by this provider, never read from the token as a choice, and critical extensions are not understood.
    if header.get("alg")?.as_str()? != "ES256" || header.get("crit").is_some() {
        return None;
    }
    // The key id only narrows which registered key is tried; it is never trusted to name a key the client did not register.
    let kid = header.get("kid").and_then(Value::as_str).map(str::to_owned);
    let iss = claims.get("iss")?.as_str()?;
    if claims.get("sub")?.as_str()? != iss {
        return None;
    }
    // RFC 7523 section 3: the audience names this server, as its token endpoint or its issuer.
    let audience_ok = match claims.get("aud")? {
        Value::String(aud) => aud == token_endpoint || aud == issuer,
        Value::Array(auds) => auds.iter().filter_map(Value::as_str).any(|aud| aud == token_endpoint || aud == issuer),
        _ => false,
    };
    let exp = claims.get("exp")?.as_i64()?;
    // Expired (beyond the leeway), or valid for longer than five minutes from now: both refused.
    if !audience_ok || exp + ASSERTION_LEEWAY <= now || exp > now + MAX_ASSERTION_LIFETIME {
        return None;
    }
    // `iat` and `nbf` are optional; when present they must not be in the future (beyond the leeway).
    for name in ["iat", "nbf"] {
        if let Some(value) = claims.get(name)
            && value.as_i64()? > now + ASSERTION_LEEWAY
        {
            return None;
        }
    }
    // The id is stored until the assertion expires, so its size is bounded.
    let jti = claims.get("jti")?.as_str()?;
    if jti.is_empty() || jti.len() > MAX_JTI {
        return None;
    }
    Some(Assertion { signing_input, kid, signature, client_id: iss.to_owned(), jti: jti.to_owned(), exp })
}

/// `private_key_jwt`: a signed assertion from the client's registered key.
async fn authenticate_assertion<'a, S: Store>(
    app: &'a App<S>,
    assertion: &str,
    form: &Form,
    now: OffsetDateTime,
) -> Result<&'a Client, TokenError> {
    // RFC 7521 section 4.2: the type says how to read the assertion, and only the JWT bearer type is supported.
    if form.get("client_assertion_type") != Some(ASSERTION_TYPE) {
        return Err(TokenError::request("wrong_assertion_type"));
    }
    // Every way an assertion can be wrong gives the same answer, so a client cannot probe which check failed.
    let failed = || TokenError::client("assertion_rejected", false);
    let parsed = parse_assertion(assertion, &app.config.token_endpoint(), &app.config.issuer, now.unix_timestamp())
        .ok_or_else(failed)?;
    let client = app.config.clients.get(&parsed.client_id).ok_or_else(failed)?;
    // A `client_id` in the body must be the same client.
    if form.get("client_id").is_some_and(|body_id| body_id != client.id) {
        return Err(failed());
    }
    // A client registered for another method cannot use this one.
    let ClientAuth::PrivateKeyJwt { keys } = &client.auth else { return Err(failed()) };
    // With a `kid` in the header only the key with that id is tried; without one, each registered key is.
    // The signature is the first thing proven; the replay record below is written only after it.
    let signature_ok = keys
        .iter()
        .filter(|(kid, _)| parsed.kid.is_none() || kid.is_none() || *kid == parsed.kid)
        .any(|(_, key)| key.verify(parsed.signing_input.as_bytes(), &parsed.signature));
    if !signature_ok {
        return Err(failed());
    }
    // Only a correctly signed assertion is recorded, so nobody else can burn a client's `jti`s. It is kept until it could no longer
    // be accepted anyway (its expiry plus the leeway), and a second use is a replay.
    let keep_until = OffsetDateTime::from_unix_timestamp(parsed.exp + ASSERTION_LEEWAY).map_err(|_| failed())?;
    match app.store.add_assertion_id(&client.id, &parsed.jti, keep_until).await {
        Ok(true) => Ok(client),
        Ok(false) => Err(TokenError::client("assertion_replayed", false)),
        Err(_) => Err(TokenError::server("storage")),
    }
}

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
/// Unit tests for the parts that need no store: the Basic header and the assertion's own checks.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use crate::crypto::base64url;

    /// Basic credentials are decoded and form-urlencoded-decoded.
    #[test]
    fn basic_credentials_are_decoded() {
        let header = format!("Basic {}", STANDARD.encode("client:se%2Bcret+x"));
        assert_eq!(basic_credentials(&header), Some(("client".into(), "se+cret x".into())));
        assert_eq!(basic_credentials("basic Y2xpZW50OnNlY3JldA=="), Some(("client".into(), "secret".into())));
        assert_eq!(basic_credentials("Bearer abc"), None);
        assert_eq!(basic_credentials("Basic !!!"), None);
        assert_eq!(basic_credentials(&format!("Basic {}", STANDARD.encode("nocolon"))), None);
        assert_eq!(basic_credentials(&format!("Basic {}", STANDARD.encode("a:b&c"))), None);
        assert_eq!(basic_credentials("Basic"), None);
    }

    /// A syntactically valid assertion for the claims given (the signature is not checked here).
    fn assertion(claims: &Value) -> String {
        let header = base64url(br#"{"alg":"ES256"}"#);
        format!("{header}.{}.{}", base64url(claims.to_string().as_bytes()), base64url(&[0u8; 64]))
    }

    /// The claim rules each refuse on their own.
    #[test]
    fn assertion_claims_are_checked() {
        let (endpoint, issuer, now) = ("https://login.example.org/token", "https://login.example.org", 1_000_000);
        let good = json!({ "iss": "kc", "sub": "kc", "aud": endpoint, "exp": now + 60, "jti": "j1" });
        assert!(parse_assertion(&assertion(&good), endpoint, issuer, now).is_some());
        let with = |name: &str, value: Value| {
            let mut claims = good.clone();
            claims[name] = value;
            parse_assertion(&assertion(&claims), endpoint, issuer, now).is_some()
        };
        assert!(with("aud", json!(issuer)));
        assert!(with("aud", json!(["other", endpoint])));
        assert!(!with("aud", json!("other")));
        assert!(!with("aud", json!(5)));
        assert!(!with("sub", json!("other")));
        assert!(!with("exp", json!(now - 31)));
        assert!(with("exp", json!(now - 10)));
        assert!(!with("exp", json!(now + 301)));
        assert!(!with("exp", json!("soon")));
        assert!(!with("iat", json!(now + 100)));
        assert!(!with("nbf", json!(now + 100)));
        assert!(with("iat", json!(now - 5)));
        assert!(!with("jti", json!("")));
        assert!(!with("jti", json!("j".repeat(257))));
        assert!(!with("jti", json!(7)));
        assert!(parse_assertion("a.b", endpoint, issuer, now).is_none());
        assert!(parse_assertion("a.b.c.d", endpoint, issuer, now).is_none());
        assert!(parse_assertion(&"a".repeat(5000), endpoint, issuer, now).is_none());
        // Another algorithm, and a critical header, are refused.
        let claims = base64url(good.to_string().as_bytes());
        for header in [r#"{"alg":"HS256"}"#, r#"{"alg":"none"}"#, r#"{"alg":"ES256","crit":["x"]}"#, r#"{}"#] {
            let text = format!("{}.{claims}.{}", base64url(header.as_bytes()), base64url(&[0u8; 64]));
            assert!(parse_assertion(&text, endpoint, issuer, now).is_none(), "{header}");
        }
    }
}
