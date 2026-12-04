//! The client registry: the relying parties that may start a sign-in, read from the `CLIENTS_FILE` JSON at start-up.
//!
//! Each client has an id, one or more redirect URIs (matched exactly, never by prefix or pattern), one way to authenticate at the
//! token endpoint (`client_secret_basic` with the SHA-256 of the secret, or `private_key_jwt` with ES256 public keys), the sentence the
//! wallet shows when the person signs, and the scopes it may ask for. The file is validated completely before the provider starts, so
//! a registry mistake stops the process instead of weakening a login. The file holds no secret: only the hash of a secret and
//! public keys.

use std::collections::HashMap;

use serde::Deserialize;
use wallet_siwx::{Chain, Challenge, SuiNetwork};

use crate::keys::{PublicKey, jwk_coordinate};

/// The scopes the provider knows: `openid` (required) and `wallets` (the `wallets` claim).
pub const KNOWN_SCOPES: [&str; 2] = ["openid", "wallets"];

/// The longest redirect URI accepted at registration.
const MAX_REDIRECT_URI: usize = 2048;

/// Why the registry was refused. Every message names the client and the problem and repeats no secret.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ClientsError {
    /// The file is not a JSON array of clients in the expected shape.
    #[error("the clients file is not a JSON array of client objects")]
    NotJson,
    /// The file lists no client at all, so nobody could sign in.
    #[error("the clients file lists no client")]
    Empty,
    /// One client is invalid; the text says which and why.
    #[error("client `{client}`: {reason}")]
    Invalid {
        /// The client id as written (an identifier, not a secret).
        client: String,
        /// The problem, in fixed words.
        reason: &'static str,
    },
}

/// How a client proves who it is at the token endpoint.
#[derive(Debug, Clone)]
pub enum ClientAuth {
    /// `client_secret_basic`: the SHA-256 of the secret (the secret itself is never stored).
    SecretBasic {
        /// The SHA-256 of the client secret.
        secret_sha256: [u8; 32],
    },
    /// `private_key_jwt`: a signed assertion checked against these ES256 public keys.
    PrivateKeyJwt {
        /// The keys, each with its optional JWK `kid`.
        keys: Vec<(Option<String>, PublicKey)>,
    },
}

/// A registered relying party.
#[derive(Debug, Clone)]
pub struct Client {
    /// The client id (letters, digits and `-._~`: no colon, which Basic authentication could not carry).
    pub id: String,
    /// A name for operators and logs.
    pub name: String,
    /// The redirect URIs the client may use, compared exactly.
    pub redirect_uris: Vec<String>,
    /// The one way this client authenticates.
    pub auth: ClientAuth,
    /// The sentence the wallet shows: names the relying party and what is granted.
    pub statement: String,
    /// The scopes the client may request (always includes `openid`).
    pub scopes: Vec<String>,
}

/// All registered clients, by id.
#[derive(Debug, Clone, Default)]
pub struct Clients {
    /// The clients keyed by client id.
    by_id: HashMap<String, Client>,
}

/// One client as written in the file.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawClient {
    /// `client_id`.
    client_id: String,
    /// `name`.
    name: String,
    /// `redirect_uris`.
    redirect_uris: Vec<String>,
    /// `auth`.
    auth: RawAuth,
    /// `statement`.
    statement: String,
    /// `scopes`.
    scopes: Vec<String>,
}

/// The `auth` object: tagged by `method`.
#[derive(Deserialize)]
#[serde(tag = "method")]
enum RawAuth {
    /// `{ "method": "client_secret_basic", "secret_sha256": "<hex>" }`.
    #[serde(rename = "client_secret_basic")]
    SecretBasic {
        /// The SHA-256 of the secret as 64 hex digits.
        secret_sha256: String,
    },
    /// `{ "method": "private_key_jwt", "jwks": { "keys": [...] } }`.
    #[serde(rename = "private_key_jwt")]
    PrivateKeyJwt {
        /// The client's public keys.
        jwks: RawJwks,
    },
}

/// A JWK set as written in the file.
#[derive(Deserialize)]
struct RawJwks {
    /// The keys.
    keys: Vec<RawJwk>,
}

/// One JWK of a client; unknown members are ignored (JWKs carry many).
#[derive(Deserialize)]
struct RawJwk {
    /// Key type: must be `EC`.
    kty: String,
    /// Curve: must be `P-256`.
    crv: String,
    /// The x coordinate, base64url.
    x: String,
    /// The y coordinate, base64url.
    y: String,
    /// The key id, if the client sets one.
    kid: Option<String>,
    /// The intended use: absent or `sig`.
    #[serde(rename = "use")]
    key_use: Option<String>,
    /// The algorithm: absent or `ES256`.
    alg: Option<String>,
}

impl Clients {
    /// Parses and validates the registry file.
    ///
    /// `allow_insecure_http` (the `ALLOW_INSECURE_HTTP` test switch) lets redirect URIs use `http` for `localhost`, `127.0.0.1` and
    /// `[::1]` only.
    ///
    /// # Errors
    ///
    /// [`ClientsError`] for malformed JSON, an empty list, a duplicate id, or any invalid client.
    pub fn parse(json: &str, allow_insecure_http: bool) -> Result<Self, ClientsError> {
        let raw: Vec<RawClient> = serde_json::from_str(json).map_err(|_| ClientsError::NotJson)?;
        if raw.is_empty() {
            return Err(ClientsError::Empty);
        }
        let mut by_id = HashMap::new();
        for entry in raw {
            let client = Self::build(entry, allow_insecure_http)?;
            let id = client.id.clone();
            // Two entries with one id would make the later one silently win.
            if by_id.insert(id.clone(), client).is_some() {
                return Err(invalid(&id, "the client id appears twice"));
            }
        }
        Ok(Self { by_id })
    }

    /// The client with this id.
    pub fn get(&self, id: &str) -> Option<&Client> {
        self.by_id.get(id)
    }

    /// How many clients are registered.
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Whether no client is registered (never true for a registry that was parsed).
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// Validates one entry and turns it into a [`Client`].
    fn build(raw: RawClient, allow_insecure_http: bool) -> Result<Client, ClientsError> {
        let id = raw.client_id;
        if !valid_client_id(&id) {
            return Err(invalid(&id, "client_id must be 1 to 128 characters of letters, digits and -._~"));
        }
        if raw.name.is_empty() || raw.name.len() > 128 || raw.name.chars().any(char::is_control) {
            return Err(invalid(&id, "name must be 1 to 128 characters on one line"));
        }
        if raw.redirect_uris.is_empty() || raw.redirect_uris.len() > 16 {
            return Err(invalid(&id, "redirect_uris must list 1 to 16 addresses"));
        }
        for uri in &raw.redirect_uris {
            valid_redirect_uri(uri, allow_insecure_http).map_err(|reason| invalid(&id, reason))?;
        }
        // The statement ends up in the signed text, so it is checked by the one place that builds that text.
        check_statement(&raw.statement).map_err(|_| invalid(&id, "statement must be one line of 1 to 1024 bytes"))?;
        let mut scopes = Vec::new();
        for scope in &raw.scopes {
            if !KNOWN_SCOPES.contains(&scope.as_str()) {
                return Err(invalid(&id, "scopes may contain only openid and wallets"));
            }
            if !scopes.contains(scope) {
                scopes.push(scope.clone());
            }
        }
        // A client that cannot ask for `openid` could never complete a flow.
        if !scopes.iter().any(|s| s == "openid") {
            return Err(invalid(&id, "scopes must include openid"));
        }
        let auth = match raw.auth {
            RawAuth::SecretBasic { secret_sha256 } => {
                let bytes = hex::decode(&secret_sha256).ok().filter(|b| b.len() == 32);
                let bytes = bytes.ok_or_else(|| invalid(&id, "secret_sha256 must be 64 hex digits"))?;
                let mut hash = [0u8; 32];
                for (slot, byte) in hash.iter_mut().zip(&bytes) {
                    *slot = *byte;
                }
                ClientAuth::SecretBasic { secret_sha256: hash }
            }
            RawAuth::PrivateKeyJwt { jwks } => {
                if jwks.keys.is_empty() || jwks.keys.len() > 8 {
                    return Err(invalid(&id, "jwks must hold 1 to 8 keys"));
                }
                let mut keys = Vec::new();
                for jwk in jwks.keys {
                    keys.push(
                        parse_jwk(jwk).ok_or_else(|| invalid(&id, "each key must be an ES256 P-256 public JWK"))?,
                    );
                }
                ClientAuth::PrivateKeyJwt { keys }
            }
        };
        Ok(Client { id, name: raw.name, redirect_uris: raw.redirect_uris, auth, statement: raw.statement, scopes })
    }
}

/// An [`ClientsError::Invalid`] for `client`.
fn invalid(client: &str, reason: &'static str) -> ClientsError {
    ClientsError::Invalid { client: client.chars().take(64).collect(), reason }
}

/// Whether `id` is an acceptable client id: no colon (Basic authentication splits on the first one), no spaces, bounded length.
fn valid_client_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// Reads one JWK of a client: an EC P-256 signature key with valid coordinates.
fn parse_jwk(jwk: RawJwk) -> Option<(Option<String>, PublicKey)> {
    let usable = jwk.kty == "EC"
        && jwk.crv == "P-256"
        && jwk.key_use.as_deref().is_none_or(|u| u == "sig")
        && jwk.alg.as_deref().is_none_or(|a| a == "ES256");
    if !usable {
        return None;
    }
    let key = PublicKey::from_coordinates(&jwk_coordinate(&jwk.x)?, &jwk_coordinate(&jwk.y)?)?;
    Some((jwk.kid, key))
}

/// Checks a statement by building a real challenge with it, so the registry accepts exactly what the signed text will accept.
fn check_statement(statement: &str) -> Result<(), wallet_siwx::VerifyError> {
    // Any well-formed address will do: only the statement is being tested.
    let address = format!("0x{}", "00".repeat(32));
    Challenge::new(
        "login.example.org",
        "https://login.example.org",
        Chain::Sui(SuiNetwork::Mainnet),
        &address,
        statement,
        "probe",
        time::OffsetDateTime::UNIX_EPOCH,
    )
    .map(|_| ())
}

/// Whether a redirect URI may be registered: an absolute `https` URL with a host, no user information, no query, no fragment and no
/// wildcard; `http` only for loopback hosts and only when the test switch is on.
///
/// The request's redirect URI must later equal a registered string exactly, so nothing here is a pattern.
///
/// # Errors
///
/// A fixed phrase saying which rule failed.
pub fn valid_redirect_uri(uri: &str, allow_insecure_http: bool) -> Result<(), &'static str> {
    if uri.len() > MAX_REDIRECT_URI || uri.chars().any(|c| c.is_control() || c.is_whitespace() || c == '*') {
        return Err("a redirect URI must be one short address without spaces, control characters or wildcards");
    }
    let url = url::Url::parse(uri).map_err(|_| "a redirect URI must be an absolute URL")?;
    if url.query().is_some() || url.fragment().is_some() || uri.contains('?') || uri.contains('#') {
        return Err("a redirect URI must have no query and no fragment");
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("a redirect URI must not carry user information");
    }
    let loopback = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
    match url.scheme() {
        "https" if url.host_str().is_some() => Ok(()),
        "http" if allow_insecure_http && loopback => Ok(()),
        _ => Err("a redirect URI must use https (http only for loopback tests with ALLOW_INSECURE_HTTP=1)"),
    }
}

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
/// Unit tests for the registry.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    /// A valid client with a secret hash; tests edit a copy.
    fn good() -> Value {
        json!({
            "client_id": "keycloak", "name": "Keycloak", "redirect_uris": ["https://kc.example.org/realms/r/broker/wallet/endpoint"],
            "auth": { "method": "client_secret_basic", "secret_sha256": "ab".repeat(32) },
            "statement": "Sign in to Meddleware through Keycloak.", "scopes": ["openid", "wallets"]
        })
    }

    /// Parse a registry holding the edited client; the error text if refused.
    fn refused(edit: impl FnOnce(&mut Value)) -> String {
        let mut client = good();
        edit(&mut client);
        Clients::parse(&json!([client]).to_string(), false).unwrap_err().to_string()
    }

    /// A good registry parses, and lookups work.
    #[test]
    fn a_good_registry_parses() {
        let clients = Clients::parse(&json!([good()]).to_string(), false).unwrap();
        assert_eq!(clients.len(), 1);
        assert!(!clients.is_empty());
        assert_eq!(clients.get("keycloak").unwrap().scopes, vec!["openid", "wallets"]);
        assert!(clients.get("other").is_none());
    }

    /// Each rule refuses on its own, and the message names the client.
    #[test]
    fn each_rule_refuses() {
        assert!(refused(|c| c["client_id"] = "a:b".into()).contains("client_id"));
        assert!(refused(|c| c["name"] = "".into()).contains("name"));
        assert!(refused(|c| c["redirect_uris"] = json!([])).contains("redirect_uris"));
        assert!(refused(|c| c["redirect_uris"] = json!(["http://example.org/cb"])).contains("https"));
        assert!(refused(|c| c["redirect_uris"] = json!(["https://example.org/cb?x=1"])).contains("query"));
        assert!(refused(|c| c["redirect_uris"] = json!(["https://example.org/cb#x"])).contains("query"));
        assert!(refused(|c| c["redirect_uris"] = json!(["https://*.example.org/cb"])).contains("wildcard"));
        assert!(refused(|c| c["redirect_uris"] = json!(["https://u:p@example.org/cb"])).contains("user"));
        assert!(refused(|c| c["redirect_uris"] = json!(["/relative"])).contains("absolute"));
        assert!(refused(|c| c["statement"] = "two\nlines".into()).contains("statement"));
        assert!(refused(|c| c["statement"] = "".into()).contains("statement"));
        assert!(refused(|c| c["scopes"] = json!(["openid", "email"])).contains("only openid and wallets"));
        assert!(refused(|c| c["scopes"] = json!(["wallets"])).contains("include openid"));
        assert!(refused(|c| c["auth"]["secret_sha256"] = "abcd".into()).contains("64 hex"));
        assert!(refused(|c| c["auth"] = json!({ "method": "none" })).contains("array"));
        assert!(refused(|c| c["extra"] = true.into()).contains("array"));
        assert!(
            refused(|c| c["auth"] = json!({ "method": "private_key_jwt", "jwks": { "keys": [] } })).contains("jwks")
        );
        assert!(
            refused(|c| c["auth"] = json!({ "method": "private_key_jwt", "jwks": { "keys": [{ "kty": "RSA", "crv": "P-256", "x": "", "y": "" }] } }))
                .contains("ES256")
        );
    }

    /// Empty, malformed and duplicate registries are refused.
    #[test]
    fn empty_malformed_and_duplicate_registries_are_refused() {
        assert_eq!(Clients::parse("[]", false).unwrap_err(), ClientsError::Empty);
        assert_eq!(Clients::parse("{", false).unwrap_err(), ClientsError::NotJson);
        let twice = json!([good(), good()]).to_string();
        assert!(Clients::parse(&twice, false).unwrap_err().to_string().contains("twice"));
    }

    /// `http` loopback redirect URIs are allowed only with the test switch.
    #[test]
    fn http_loopback_needs_the_switch() {
        assert!(valid_redirect_uri("http://127.0.0.1:3000/cb", true).is_ok());
        assert!(valid_redirect_uri("http://localhost/cb", true).is_ok());
        assert!(valid_redirect_uri("http://127.0.0.1:3000/cb", false).is_err());
        assert!(valid_redirect_uri("http://example.org/cb", true).is_err());
        assert!(valid_redirect_uri("ftp://example.org/cb", true).is_err());
    }
}
