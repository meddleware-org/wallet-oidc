//! Validation of an authorization request: the one function `GET /authorize` and `POST /challenge` both apply, so the page and the
//! server can never disagree about what is valid.
//!
//! The order is the security rule of RFC 6749 section 4.1.2.1. The client and the redirect URI are checked first, and a failure
//! there is a [`Rejection::Page`]: an error page, never a redirect, because redirecting to an address nobody vouched for is an
//! open redirect. Every later failure is a [`Rejection::Redirect`] to the now-trusted redirect URI with `error`, a safe
//! `error_description`, the `state` when it was valid, and `iss` (RFC 9207), so a client can tell this provider's answer from
//! another's.
//!
//! PKCE is required and only `S256` is accepted: a missing challenge, `plain` and any other method are refused. `state` is required
//! (the platform's rule). `nonce` is optional and is echoed into the ID token.

use crate::clients::{Client, Clients, KNOWN_SCOPES};
use crate::crypto::is_s256_challenge;
use crate::store::AuthRequest;

/// The longest `state` or `nonce` accepted.
const MAX_OPAQUE: usize = 512;

/// The parameters of an authorization request as received, before any check.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Params {
    /// `client_id`.
    pub client_id: Option<String>,
    /// `redirect_uri`.
    pub redirect_uri: Option<String>,
    /// `response_type`.
    pub response_type: Option<String>,
    /// `code_challenge`.
    pub code_challenge: Option<String>,
    /// `code_challenge_method`.
    pub code_challenge_method: Option<String>,
    /// `scope`.
    pub scope: Option<String>,
    /// `state`.
    pub state: Option<String>,
    /// `nonce`.
    pub nonce: Option<String>,
    /// `response_mode`.
    pub response_mode: Option<String>,
    /// `prompt`.
    pub prompt: Option<String>,
    /// Whether `request` (a request object) was sent.
    pub has_request: bool,
    /// Whether `request_uri` was sent.
    pub has_request_uri: bool,
}

impl Params {
    /// Reads the query string of `GET /authorize`. Unknown parameters are ignored (OpenID Connect Core section 3.1.2.1), but a
    /// recognised one given twice is refused: the request is ambiguous and nothing may be guessed about it.
    ///
    /// # Errors
    ///
    /// [`PageReason::Duplicate`] for a repeated recognised parameter.
    pub fn from_query(query: &str) -> Result<Self, PageReason> {
        let mut params = Self::default();
        let mut seen: Vec<String> = Vec::new();
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            let slot = match &*key {
                "client_id" => &mut params.client_id,
                "redirect_uri" => &mut params.redirect_uri,
                "response_type" => &mut params.response_type,
                "code_challenge" => &mut params.code_challenge,
                "code_challenge_method" => &mut params.code_challenge_method,
                "scope" => &mut params.scope,
                "state" => &mut params.state,
                "nonce" => &mut params.nonce,
                "response_mode" => &mut params.response_mode,
                "prompt" => &mut params.prompt,
                "request" => {
                    params.has_request = true;
                    continue;
                }
                "request_uri" => {
                    params.has_request_uri = true;
                    continue;
                }
                _ => continue,
            };
            if seen.iter().any(|k| k == &*key) {
                return Err(PageReason::Duplicate);
            }
            seen.push(key.into_owned());
            *slot = Some(value.into_owned());
        }
        Ok(params)
    }
}

/// Why a request cannot be answered by redirecting: the client or the redirect URI is not trusted. Shown as an error page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageReason {
    /// No `client_id`.
    MissingClient,
    /// A `client_id` that is not registered.
    UnknownClient,
    /// No `redirect_uri`.
    MissingRedirectUri,
    /// A `redirect_uri` that does not equal a registered one exactly.
    UnknownRedirectUri,
    /// A recognised parameter given twice.
    Duplicate,
}

impl PageReason {
    /// The JSON error code `POST /challenge` answers with.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingClient | Self::UnknownClient => "invalid_client",
            Self::MissingRedirectUri | Self::UnknownRedirectUri => "invalid_redirect_uri",
            Self::Duplicate => "invalid_request",
        }
    }

    /// A fixed word for the log.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::MissingClient => "missing_client_id",
            Self::UnknownClient => "unknown_client",
            Self::MissingRedirectUri => "missing_redirect_uri",
            Self::UnknownRedirectUri => "unknown_redirect_uri",
            Self::Duplicate => "duplicate_parameter",
        }
    }

    /// The sentence the error page shows. It never repeats anything the requester sent.
    pub const fn message(self) -> &'static str {
        match self {
            Self::MissingClient | Self::UnknownClient => {
                "This sign-in link is not valid: the application is not known to this provider."
            }
            Self::MissingRedirectUri | Self::UnknownRedirectUri => {
                "This sign-in link is not valid: the return address is not registered for the application."
            }
            Self::Duplicate => "This sign-in link is not valid: it repeats a parameter.",
        }
    }
}

/// An error to send to the (now trusted) redirect URI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectError {
    /// The registered redirect URI the error goes to.
    pub redirect_uri: String,
    /// The OAuth error code.
    pub error: &'static str,
    /// A fixed, safe description.
    pub description: &'static str,
    /// The request's `state`, only if it was present and well formed.
    pub state: Option<String>,
}

impl RedirectError {
    /// The URL to redirect to: the redirect URI with `error`, `error_description`, `state` (when valid) and `iss` (RFC 9207),
    /// properly encoded.
    pub fn location(&self, issuer: &str) -> String {
        let mut pairs = vec![("error", self.error), ("error_description", self.description)];
        if let Some(state) = &self.state {
            pairs.push(("state", state));
        }
        pairs.push(("iss", issuer));
        append_query(&self.redirect_uri, &pairs)
    }
}

/// Why an authorization request was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rejection {
    /// Do not redirect: show a page (or a JSON error).
    Page(PageReason),
    /// Redirect to the registered redirect URI with an error.
    Redirect(RedirectError),
}

impl Rejection {
    /// The JSON error code for `POST /challenge`.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Page(reason) => reason.code(),
            Self::Redirect(error) => error.error,
        }
    }

    /// A fixed word for the log.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Page(reason) => reason.reason(),
            Self::Redirect(error) => error.description,
        }
    }
}

/// A request that passed every check: the client and the request to store.
#[derive(Debug)]
pub struct Validated<'a> {
    /// The registered client.
    pub client: &'a Client,
    /// The request as it is stored with a challenge.
    pub request: AuthRequest,
}

/// Appends `pairs` to `base` as a properly encoded query string. `base` is a registered redirect URI, which has no query of its own.
pub fn append_query(base: &str, pairs: &[(&str, &str)]) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in pairs {
        query.append_pair(key, value);
    }
    format!("{base}?{}", query.finish())
}

/// Whether `value` is an acceptable opaque `state` or `nonce`: 1 to 512 printable ASCII characters (no controls, no spaces).
fn is_opaque(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_OPAQUE && value.bytes().all(|b| b.is_ascii_graphic())
}

/// Validates an authorization request against the registry.
///
/// # Errors
///
/// [`Rejection::Page`] when the client or the redirect URI cannot be trusted, otherwise [`Rejection::Redirect`].
pub fn validate<'a>(clients: &'a Clients, params: &Params) -> Result<Validated<'a>, Rejection> {
    // 1. The client. Until this and the redirect URI are checked, nothing may be redirected.
    let client_id =
        params.client_id.as_deref().filter(|c| !c.is_empty()).ok_or(Rejection::Page(PageReason::MissingClient))?;
    let client = clients.get(client_id).ok_or(Rejection::Page(PageReason::UnknownClient))?;
    // 2. The redirect URI: an exact string match against the registered list. No prefix, no pattern, no normalisation.
    let redirect_uri = params
        .redirect_uri
        .as_deref()
        .filter(|r| !r.is_empty())
        .ok_or(Rejection::Page(PageReason::MissingRedirectUri))?;
    if !client.redirect_uris.iter().any(|registered| registered == redirect_uri) {
        return Err(Rejection::Page(PageReason::UnknownRedirectUri));
    }

    // From here on the redirect URI is trusted, so errors go there. The state is echoed only if it is well formed.
    let state = params.state.as_deref().filter(|s| is_opaque(s)).map(str::to_owned);
    let fail = |error: &'static str, description: &'static str| {
        Rejection::Redirect(RedirectError {
            redirect_uri: redirect_uri.to_owned(),
            error,
            description,
            state: state.clone(),
        })
    };

    // The platform requires `state`; a missing or malformed one is refused rather than defaulted.
    let Some(request_state) = state.clone() else { return Err(fail("invalid_request", "state is required")) };
    // Request objects are not supported (OpenID Connect Core section 6.1, 6.2), so say so instead of ignoring parts of the request.
    if params.has_request {
        return Err(fail("request_not_supported", "request objects are not supported"));
    }
    if params.has_request_uri {
        return Err(fail("request_uri_not_supported", "request_uri is not supported"));
    }
    if params.response_type.as_deref() != Some("code") {
        return Err(fail("unsupported_response_type", "only response_type=code is supported"));
    }
    // The only response mode of the code flow is the query string.
    if params.response_mode.as_deref().is_some_and(|m| m != "query") {
        return Err(fail("invalid_request", "only response_mode=query is supported"));
    }
    // There is no session to reuse, so a request that must not show a login page cannot be satisfied.
    if params.prompt.as_deref().is_some_and(|p| p.split(' ').any(|v| v == "none")) {
        return Err(fail("login_required", "this provider keeps no session, so prompt=none cannot be satisfied"));
    }
    // PKCE is mandatory and S256 only: `plain` and a missing method are both refused.
    if params.code_challenge_method.as_deref() != Some("S256") {
        return Err(fail("invalid_request", "code_challenge_method must be S256"));
    }
    let code_challenge = params.code_challenge.as_deref().filter(|c| is_s256_challenge(c));
    let Some(code_challenge) = code_challenge else {
        return Err(fail("invalid_request", "a valid S256 code_challenge is required"));
    };
    let nonce = match params.nonce.as_deref() {
        None => None,
        Some(n) if is_opaque(n) => Some(n.to_owned()),
        Some(_) => return Err(fail("invalid_request", "nonce is not valid")),
    };
    let scope =
        normalise_scope(params.scope.as_deref(), client).map_err(|description| fail("invalid_scope", description))?;

    Ok(Validated {
        client,
        request: AuthRequest {
            client_id: client.id.clone(),
            redirect_uri: redirect_uri.to_owned(),
            state: request_state,
            nonce,
            code_challenge: code_challenge.to_owned(),
            scope,
        },
    })
}

/// Checks the requested scopes against the client's and returns them in canonical order (`openid`, then `wallets`).
///
/// # Errors
///
/// A fixed description for a missing `openid`, an unknown scope, or one the client may not request.
fn normalise_scope(requested: Option<&str>, client: &Client) -> Result<String, &'static str> {
    let requested = requested.ok_or("scope is required and must include openid")?;
    let mut wanted = Vec::new();
    for scope in requested.split(' ').filter(|s| !s.is_empty()) {
        if !KNOWN_SCOPES.contains(&scope) {
            return Err("an unsupported scope was requested");
        }
        if !client.scopes.iter().any(|allowed| allowed == scope) {
            return Err("a scope was requested that this client may not use");
        }
        wanted.push(scope);
    }
    if !wanted.contains(&"openid") {
        return Err("scope must include openid");
    }
    // Canonical order and no duplicates, so the stored scope is one string per set.
    Ok(KNOWN_SCOPES.iter().filter(|known| wanted.contains(known)).copied().collect::<Vec<_>>().join(" "))
}

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
/// Unit tests for the validation rules.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A registry with one client that may use both scopes.
    fn clients() -> Clients {
        let client = json!({
            "client_id": "kc", "name": "Keycloak", "redirect_uris": ["https://kc.example.org/cb"],
            "auth": { "method": "client_secret_basic", "secret_sha256": "00".repeat(32) },
            "statement": "Sign in.", "scopes": ["openid", "wallets"]
        });
        Clients::parse(&json!([client]).to_string(), false).unwrap()
    }

    /// A valid query string; tests append or replace parts.
    fn query(extra: &str) -> String {
        let base = "client_id=kc&redirect_uri=https%3A%2F%2Fkc.example.org%2Fcb&response_type=code&scope=openid&state=s1\
                    &code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256";
        format!("{base}{extra}")
    }

    /// The valid query passes and the stored request has the canonical scope.
    #[test]
    fn a_valid_request_passes() {
        let clients = clients();
        let params = Params::from_query(&query("&nonce=n1&unknown=ignored")).unwrap();
        let valid = validate(&clients, &params).unwrap();
        assert_eq!(valid.request.scope, "openid");
        assert_eq!(valid.request.nonce.as_deref(), Some("n1"));
        assert_eq!(valid.request.state, "s1");
    }

    /// A duplicated recognised parameter is refused as a page.
    #[test]
    fn a_repeated_parameter_is_refused() {
        assert_eq!(Params::from_query(&query("&state=s2")).unwrap_err(), PageReason::Duplicate);
        assert_eq!(Params::from_query("client_id=a&client_id=b").unwrap_err(), PageReason::Duplicate);
        // An unknown parameter may repeat: it is ignored.
        assert!(Params::from_query("x=1&x=2").is_ok());
    }

    /// Client and redirect URI failures are pages with codes and fixed messages.
    #[test]
    fn untrusted_clients_and_redirects_are_pages() {
        let clients = clients();
        let page = |q: &str| match validate(&clients, &Params::from_query(q).unwrap()).unwrap_err() {
            Rejection::Page(reason) => reason,
            other => panic!("expected a page, got {other:?}"),
        };
        assert_eq!(page(""), PageReason::MissingClient);
        assert_eq!(page("client_id=nope"), PageReason::UnknownClient);
        assert_eq!(page("client_id=kc"), PageReason::MissingRedirectUri);
        assert_eq!(
            page("client_id=kc&redirect_uri=https%3A%2F%2Fkc.example.org%2Fcb%2F"),
            PageReason::UnknownRedirectUri
        );
        for reason in [
            PageReason::MissingClient,
            PageReason::UnknownClient,
            PageReason::MissingRedirectUri,
            PageReason::UnknownRedirectUri,
            PageReason::Duplicate,
        ] {
            assert!(!reason.message().is_empty() && !reason.reason().is_empty() && !reason.code().is_empty());
            assert_eq!(Rejection::Page(reason).code(), reason.code());
            assert_eq!(Rejection::Page(reason).reason(), reason.reason());
        }
    }

    /// Later failures are redirects whose location carries the error, the state and the issuer, encoded.
    #[test]
    fn later_failures_redirect_with_state_and_issuer() {
        let clients = clients();
        let params = Params::from_query(&query("").replace("S256", "plain")).unwrap();
        let Rejection::Redirect(error) = validate(&clients, &params).unwrap_err() else {
            panic!("expected a redirect")
        };
        assert_eq!(error.error, "invalid_request");
        let location = error.location("https://login.example.org");
        assert!(location.starts_with("https://kc.example.org/cb?error=invalid_request&error_description="));
        assert!(location.contains("&state=s1&iss=https%3A%2F%2Flogin.example.org"));
    }

    /// Each rule has its own error code.
    #[test]
    fn each_rule_has_its_own_code() {
        let clients = clients();
        let code = |q: String| match validate(&clients, &Params::from_query(&q).unwrap()).unwrap_err() {
            Rejection::Redirect(e) => e.error,
            other => panic!("expected a redirect, got {other:?}"),
        };
        let without = |name: &str| {
            url::form_urlencoded::parse(query("").as_bytes())
                .filter(|(k, _)| k != name)
                .fold(url::form_urlencoded::Serializer::new(String::new()), |mut s, (k, v)| {
                    s.append_pair(&k, &v);
                    s
                })
                .finish()
        };
        assert_eq!(code(without("state")), "invalid_request");
        assert_eq!(code(without("code_challenge")), "invalid_request");
        assert_eq!(code(without("code_challenge_method")), "invalid_request");
        assert_eq!(code(without("response_type")), "unsupported_response_type");
        assert_eq!(code(without("scope")), "invalid_scope");
        assert_eq!(code(query("&request=x")), "request_not_supported");
        assert_eq!(code(query("&request_uri=x")), "request_uri_not_supported");
        assert_eq!(code(query("&response_mode=fragment")), "invalid_request");
        assert_eq!(code(query("&prompt=login+none")), "login_required");
        assert_eq!(code(query("&nonce=a%20b")), "invalid_request");
        assert_eq!(code(query("").replace("scope=openid", "scope=wallets")), "invalid_scope");
        assert_eq!(code(query("").replace("scope=openid", "scope=openid+email")), "invalid_scope");
        assert_eq!(code(query("").replace("code_challenge=E9", "code_challenge=short")), "invalid_request");
        // A state that is not well formed is refused and never echoed.
        let params = Params::from_query(&query("").replace("state=s1", "state=a%20b")).unwrap();
        let Rejection::Redirect(error) = validate(&clients, &params).unwrap_err() else {
            panic!("expected a redirect")
        };
        assert_eq!(error.state, None);
    }

    /// Scopes are returned in canonical order without duplicates.
    #[test]
    fn scopes_are_canonical() {
        let clients = clients();
        let params = Params::from_query(&query("").replace("scope=openid", "scope=wallets+openid+wallets")).unwrap();
        assert_eq!(validate(&clients, &params).unwrap().request.scope, "openid wallets");
    }
}
