//! The ID token (OpenID Connect Core section 2) and the opaque access token.
//!
//! The ID token is the only token that means anything. Its claims are `iss`, `aud` (the client id), `sub` (the wallet's opaque
//! subject, never the address), `iat`, `exp` (five minutes), `auth_time`, `nonce` (when the request had one), `amr` (`["swk"]`: a
//! software key, because the provider cannot attest hardware), `acr` (`urn:meddleware:wallet`) and, only when the `wallets` scope was
//! requested and allowed, `wallets`: the CAIP-2 chain and address of the wallet that signed.
//!
//! The **access token** is a random 256-bit value that authorises nothing. There is no userinfo endpoint, and the server stores
//! nothing about the value. It exists only because OpenID Connect brokers such as Keycloak refuse a token response without an
//! `access_token`. A relying party that tries to use it somewhere finds that nothing accepts it.

use serde_json::{Map, Value, json};
use time::OffsetDateTime;

use crate::store::CodeRecord;

/// How long an ID token is valid: five minutes. A relying party reads it once, straight after the code exchange.
pub const ID_TOKEN_LIFETIME_SECS: i64 = 300;

/// The authentication context class of a wallet sign-in. It names the method; the platform's phishing-resistant level (`phr`, for
/// the consoles) is a different one and is not claimed here.
pub const ACR_WALLET: &str = "urn:meddleware:wallet";

/// The claims of the ID token for a redeemed code, issued at `now`.
pub fn claims(issuer: &str, record: &CodeRecord, now: OffsetDateTime) -> Value {
    let iat = now.unix_timestamp();
    let mut claims = Map::new();
    claims.insert("iss".into(), json!(issuer));
    claims.insert("aud".into(), json!(record.client_id));
    claims.insert("sub".into(), json!(record.sub));
    claims.insert("iat".into(), json!(iat));
    claims.insert("exp".into(), json!(iat + ID_TOKEN_LIFETIME_SECS));
    claims.insert("auth_time".into(), json!(record.auth_time.unix_timestamp()));
    // The nonce is echoed exactly as the relying party sent it, so it can tie the token to its request.
    if let Some(nonce) = &record.nonce {
        claims.insert("nonce".into(), json!(nonce));
    }
    claims.insert("amr".into(), json!(record.amr));
    claims.insert("acr".into(), json!(ACR_WALLET));
    // The address leaves the provider only to a client that asked for it and is allowed it.
    if record.scope.split(' ').any(|scope| scope == "wallets") {
        claims.insert("wallets".into(), json!([{ "chain": record.chain.to_string(), "address": record.address }]));
    }
    Value::Object(claims)
}

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
/// Unit tests for the claims.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use time::macros::datetime;
    use wallet_siwx::{Chain, SuiNetwork};

    /// A code record for the claims.
    fn record(scope: &str, nonce: Option<&str>) -> CodeRecord {
        CodeRecord {
            code_hash: [0; 32],
            client_id: "kc".into(),
            redirect_uri: "https://kc.example.org/cb".into(),
            code_challenge: "c".repeat(43),
            sub: "w_abcdefghijklmnopqrstuv".into(),
            nonce: nonce.map(str::to_owned),
            scope: scope.into(),
            chain: Chain::Sui(SuiNetwork::Testnet),
            address: "0xabc".into(),
            auth_time: datetime!(2026-12-04 12:00 UTC),
            amr: vec!["swk".into()],
            expires_at: datetime!(2026-12-04 12:01 UTC),
        }
    }

    /// The claims have the designed members, and the address appears only with the `wallets` scope.
    #[test]
    fn the_claims_follow_the_design() {
        let now = datetime!(2026-12-04 12:00:30 UTC);
        let plain = claims("https://login.example.org", &record("openid", None), now);
        assert_eq!(plain["iss"], "https://login.example.org");
        assert_eq!(plain["aud"], "kc");
        assert_eq!(plain["exp"].as_i64().unwrap() - plain["iat"].as_i64().unwrap(), 300);
        assert_eq!(plain["amr"], json!(["swk"]));
        assert_eq!(plain["acr"], ACR_WALLET);
        assert!(plain.get("nonce").is_none() && plain.get("wallets").is_none());
        let full = claims("https://login.example.org", &record("openid wallets", Some("n1")), now);
        assert_eq!(full["nonce"], "n1");
        assert_eq!(full["wallets"], json!([{ "chain": "sui:testnet", "address": "0xabc" }]));
    }
}
