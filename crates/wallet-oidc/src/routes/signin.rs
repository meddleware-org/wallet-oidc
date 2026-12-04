//! `POST /challenge` and `POST /verify`: the wallet sign-in step between the authorization request and the code.
//!
//! **Challenge.** The page posts the authorize parameters again, plus the chain and the address. The server validates all of it
//! exactly as `/authorize` does (it holds no session), canonicalises the address, builds the CAIP-122 challenge with the login domain,
//! the issuer as URI, the client's statement and a random request id, stores it with the request (five minutes; capped per address
//! and in total), and returns the exact text to sign.
//!
//! **Verify.** The page posts the challenge id and the signature. The challenge is loaded and deleted in one atomic step, so it is
//! single use and a failed signature consumes it too. The signature is checked against the *stored* record with the server's clock
//! (the client never supplies text). On success the wallet's opaque `sub` is found or minted, an authorization code is made (256
//! random bits, only its hash stored, valid 60 seconds) and the address to send the browser to is returned.
//!
//! Failure bodies are the uniform `{ "error": "<code>" }`; no body, log line or metric contains a signature, an address or the text.

use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use time::Duration;
use time::format_description::well_known::Rfc3339;
use wallet_siwx::{Chain, Challenge, VerifyError, verify_signature};

use crate::app::{App, Metrics, Shared};
use crate::authz::{Params, append_query, validate};
use crate::crypto::{random_base64url, random_hex, sha256};
use crate::error::ApiError;
use crate::store::{Admission, ChallengeRecord, CodeRecord, Limits, Store};

/// How long an authorization code can be redeemed: 60 seconds.
pub const CODE_LIFETIME: Duration = Duration::seconds(60);
/// The authentication method reference of a wallet sign-in (RFC 8176): a software key. The provider cannot attest hardware.
const AMR_SOFTWARE_KEY: &str = "swk";
/// The longest signature text accepted (Sui signatures are about 130 characters; this is generous and bounded).
const MAX_SIGNATURE: usize = 1024;

/// Reads a JSON body: the content type must be `application/json` and the body must match `T` exactly.
fn json_body<T: DeserializeOwned>(headers: &HeaderMap, body: &[u8]) -> Result<T, ApiError> {
    let is_json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
    if !is_json {
        return Err(ApiError::bad_request("not_json"));
    }
    serde_json::from_slice(body).map_err(|_| ApiError::bad_request("malformed_body"))
}

/// The body of `POST /challenge`: the authorize parameters again, plus the wallet.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeBody {
    /// `client_id`.
    client_id: String,
    /// `redirect_uri`.
    redirect_uri: String,
    /// `state`.
    state: String,
    /// `nonce`, optional.
    nonce: Option<String>,
    /// `code_challenge`.
    code_challenge: String,
    /// `scope`.
    scope: String,
    /// The CAIP-2 chain id, such as `sui:testnet`.
    chain: String,
    /// The wallet address as the wallet shows it.
    address: String,
    /// `response_type`, if the page repeats it; it must be `code`.
    response_type: Option<String>,
    /// `code_challenge_method`, if the page repeats it; it must be `S256`.
    code_challenge_method: Option<String>,
}

/// `POST /challenge`.
pub async fn challenge<S: Store>(State(app): State<Shared<S>>, headers: HeaderMap, body: Bytes) -> Response {
    match issue_challenge(&app, &headers, &body).await {
        Ok(answer) => {
            Metrics::inc(&app.metrics.challenges_issued);
            Json(answer).into_response()
        }
        Err(error) => {
            Metrics::inc(&app.metrics.challenges_refused);
            error.into_response()
        }
    }
}

/// Validates the request, builds and stores the challenge, and returns the text to sign.
async fn issue_challenge<S: Store>(app: &App<S>, headers: &HeaderMap, body: &[u8]) -> Result<Value, ApiError> {
    // `deny_unknown_fields` makes a body with an extra or misspelled member a refusal instead of a silently ignored one.
    let body: ChallengeBody = json_body(headers, body)?;
    // The request is re-validated from scratch because the server keeps no session between `/authorize` and here.
    let params = Params {
        client_id: Some(body.client_id),
        redirect_uri: Some(body.redirect_uri),
        // The page need not repeat these two: they are implied. If it does, they are checked like on `/authorize`.
        response_type: Some(body.response_type.unwrap_or_else(|| "code".to_owned())),
        code_challenge: Some(body.code_challenge),
        code_challenge_method: Some(body.code_challenge_method.unwrap_or_else(|| "S256".to_owned())),
        scope: Some(body.scope),
        state: Some(body.state),
        nonce: body.nonce,
        ..Params::default()
    };
    let valid = validate(&app.config.clients, &params)
        .map_err(|rejection| ApiError::bad_request(rejection.reason()).with_code(rejection.code()))?;
    // Only the chains the operator listed: a testnet wallet cannot sign in to a mainnet provider.
    let chain: Chain = body
        .chain
        .parse()
        .ok()
        .filter(|chain| app.config.chains.contains(chain))
        .ok_or(ApiError::new(StatusCode::BAD_REQUEST, "unsupported_chain", "chain_not_allowed"))?;
    // The request id binds the signature to this challenge; it is random so two requests never share one.
    let request_id = random_hex::<16>().map_err(|_| ApiError::server("entropy"))?;
    let now = app.clock.now();
    let challenge = Challenge::new(
        &app.config.login_domain,
        &app.config.issuer,
        chain,
        &body.address,
        &valid.client.statement,
        &request_id,
        now,
    )
    .map_err(|error| match error {
        VerifyError::InvalidAddress => ApiError::new(StatusCode::BAD_REQUEST, "invalid_address", "invalid_address"),
        VerifyError::Entropy => ApiError::server("entropy"),
        _ => ApiError::server("challenge_not_buildable"),
    })?;
    // The text is built once, from the record that will be stored, so what the wallet signs is what the server will rebuild.
    let message = challenge.message();
    let (nonce, expires_at) = (challenge.nonce.clone(), challenge.expires_at);
    let record = ChallengeRecord { challenge, request: valid.request };
    let limits =
        Limits { per_address: app.config.max_challenges_per_address, global: app.config.max_challenges_global };
    match app.store.add_challenge(&record, limits, now).await.map_err(|_| ApiError::server("storage"))? {
        Admission::Admitted => {}
        Admission::AddressFull => {
            return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too_many_challenges", "address_cap"));
        }
        Admission::GlobalFull => {
            return Err(ApiError::new(StatusCode::TOO_MANY_REQUESTS, "too_many_challenges", "global_cap"));
        }
    }
    Ok(json!({
        "message": message,
        "challenge_id": nonce,
        "expires_at": expires_at.format(&Rfc3339).map_err(|_| ApiError::server("time_format"))?,
    }))
}

/// The body of `POST /verify`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyBody {
    /// The `challenge_id` from `POST /challenge`.
    challenge_id: String,
    /// The wallet's signature over the message, in the chain's wire form.
    signature: String,
}

/// `POST /verify`.
pub async fn verify<S: Store>(State(app): State<Shared<S>>, headers: HeaderMap, body: Bytes) -> Response {
    match check_signature(&app, &headers, &body).await {
        Ok(answer) => {
            Metrics::inc(&app.metrics.verifications_succeeded);
            Json(answer).into_response()
        }
        Err(error) => {
            Metrics::inc(&app.metrics.verifications_failed);
            error.into_response()
        }
    }
}

/// Consumes the challenge, checks the signature and mints the code.
async fn check_signature<S: Store>(app: &App<S>, headers: &HeaderMap, body: &[u8]) -> Result<Value, ApiError> {
    // Both values are bounded text; nothing else in the request is read.
    let body: VerifyBody = json_body(headers, body)?;
    // The shape of both values is checked before anything is read from the store.
    let id_ok =
        body.challenge_id.len() == 32 && body.challenge_id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !id_ok || body.signature.is_empty() || body.signature.len() > MAX_SIGNATURE {
        return Err(ApiError::bad_request("malformed_values"));
    }
    // One atomic delete-and-return: the challenge is spent here, whatever the signature turns out to be.
    let record = app
        .store
        .take_challenge(&body.challenge_id)
        .await
        .map_err(|_| ApiError::server("storage"))?
        .ok_or(ApiError::new(StatusCode::BAD_REQUEST, "invalid_challenge", "unknown_or_used_challenge"))?;
    let now = app.clock.now();
    // The registry and the chain list are read again: a challenge made before a configuration change is not honoured under the new one.
    let client = app
        .config
        .clients
        .get(&record.request.client_id)
        .filter(|client| client.redirect_uris.contains(&record.request.redirect_uri))
        // The granted scopes must still be the client's to ask for (the registry may have been narrowed since).
        .filter(|client| {
            record.request.scope.split(' ').all(|scope| client.scopes.iter().any(|allowed| allowed == scope))
        })
        .filter(|_| app.config.chains.contains(&record.challenge.chain))
        .ok_or(ApiError::new(StatusCode::BAD_REQUEST, "invalid_challenge", "configuration_changed"))?;
    // The text is rebuilt from the stored record: the client supplied only the signature.
    verify_signature(&record.challenge, &body.signature, now).map_err(|error| match error {
        VerifyError::Expired => ApiError::new(StatusCode::BAD_REQUEST, "expired_challenge", "challenge_expired"),
        VerifyError::UnsupportedScheme => {
            ApiError::new(StatusCode::BAD_REQUEST, "unsupported_scheme", "unsupported_scheme")
        }
        _ => ApiError::new(StatusCode::BAD_REQUEST, "invalid_signature", "signature_rejected"),
    })?;

    // The subject: opaque, random, stable per wallet. Concurrent first sign-ins agree because the store keeps the first insert.
    let candidate = format!("w_{}", random_base64url::<16>().map_err(|_| ApiError::server("entropy"))?);
    let sub = app
        .store
        .wallet_sub(record.challenge.chain, &record.challenge.address, &candidate)
        .await
        .map_err(|_| ApiError::server("storage"))?;
    // The code: 256 random bits, only its hash is stored.
    let code = random_base64url::<32>().map_err(|_| ApiError::server("entropy"))?;
    let code_record = CodeRecord {
        code_hash: sha256(code.as_bytes()),
        client_id: client.id.clone(),
        redirect_uri: record.request.redirect_uri.clone(),
        code_challenge: record.request.code_challenge.clone(),
        sub,
        nonce: record.request.nonce.clone(),
        scope: record.request.scope.clone(),
        chain: record.challenge.chain,
        address: record.challenge.address.clone(),
        auth_time: now,
        amr: vec![AMR_SOFTWARE_KEY.to_owned()],
        expires_at: now + CODE_LIFETIME,
    };
    // The code is stored last: if anything above failed, no code exists to be redeemed.
    app.store.add_code(&code_record).await.map_err(|_| ApiError::server("storage"))?;
    // The values are encoded by the query serializer, so nothing in them can add or change a parameter.
    let redirect = append_query(
        &record.request.redirect_uri,
        &[("code", &code), ("state", &record.request.state), ("iss", &app.config.issuer)],
    );
    Ok(json!({ "redirect": redirect }))
}
