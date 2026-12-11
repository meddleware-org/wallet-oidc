//! The shared state of one provider process: the settings, the store, the clock and the counters.
//!
//! Handlers receive an `Arc<App<S>>` and nothing else; there is no per-user state in the process, which is what lets any number of
//! replicas serve one sign-in (the challenge and the code are in the store, and the browser keeps the request in the URL).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};
use time::OffsetDateTime;

use crate::config::Config;
use crate::store::Store;

/// A source of the current time. The provider asks this, never the system directly, so a test can move time and every check (expiry
/// of a challenge, a code, an assertion) is exercised without sleeping.
#[derive(Clone)]
pub struct Clock(Arc<dyn Fn() -> OffsetDateTime + Send + Sync>);

impl core::fmt::Debug for Clock {
    /// A clock has nothing to show but its name.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Clock")
    }
}

impl Clock {
    /// The system clock.
    pub fn system() -> Self {
        Self(Arc::new(OffsetDateTime::now_utc))
    }

    /// A clock from a function (the tests pass one that reads a shared instant).
    pub fn from_fn(f: impl Fn() -> OffsetDateTime + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }

    /// The current time.
    pub fn now(&self) -> OffsetDateTime {
        (self.0)()
    }
}

/// The process counters, rendered as Prometheus text at `/metrics` on the separate listener.
///
/// Counters hold no label values taken from a request (no client id, no address), so the metrics cannot leak what the logs must not.
#[derive(Debug, Default)]
pub struct Metrics {
    /// `GET /authorize` that returned the login page.
    pub authorize_page: AtomicU64,
    /// `GET /authorize` answered with an error page (the client or redirect URI could not be trusted).
    pub authorize_error_page: AtomicU64,
    /// `GET /authorize` answered with an error redirect.
    pub authorize_error_redirect: AtomicU64,
    /// Challenges issued.
    pub challenges_issued: AtomicU64,
    /// Challenge requests refused (invalid request) or capped.
    pub challenges_refused: AtomicU64,
    /// Verifications that minted a code.
    pub verifications_succeeded: AtomicU64,
    /// Verifications that failed (signature, expiry, reuse).
    pub verifications_failed: AtomicU64,
    /// Token responses issued.
    pub tokens_issued: AtomicU64,
    /// Token requests refused.
    pub tokens_refused: AtomicU64,
    /// Expired rows removed by the purge.
    pub purged: AtomicU64,
    /// Purge runs that failed.
    pub purge_failures: AtomicU64,
}

impl Metrics {
    /// Adds one to a counter. Relaxed ordering is enough: a counter orders nothing, it is only ever read for display.
    pub fn inc(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Adds `n` to a counter.
    pub fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }

    /// The counters as Prometheus text exposition format 0.0.4.
    pub fn render(&self) -> String {
        use core::fmt::Write;
        let counters = [
            (
                "wallet_oidc_authorize_page_total",
                "Authorization requests answered with the login page",
                &self.authorize_page,
            ),
            (
                "wallet_oidc_authorize_error_page_total",
                "Authorization requests answered with an error page (untrusted client or redirect URI)",
                &self.authorize_error_page,
            ),
            (
                "wallet_oidc_authorize_error_redirect_total",
                "Authorization requests answered with an error redirect",
                &self.authorize_error_redirect,
            ),
            ("wallet_oidc_challenges_issued_total", "Sign-in challenges issued", &self.challenges_issued),
            ("wallet_oidc_challenges_refused_total", "Challenge requests refused or capped", &self.challenges_refused),
            (
                "wallet_oidc_verifications_succeeded_total",
                "Signatures verified and authorization codes minted",
                &self.verifications_succeeded,
            ),
            ("wallet_oidc_verifications_failed_total", "Verification requests that failed", &self.verifications_failed),
            ("wallet_oidc_tokens_issued_total", "Token responses issued", &self.tokens_issued),
            ("wallet_oidc_tokens_refused_total", "Token requests refused", &self.tokens_refused),
            ("wallet_oidc_purged_rows_total", "Expired rows removed by the purge", &self.purged),
            ("wallet_oidc_purge_failures_total", "Purge runs that failed", &self.purge_failures),
        ];
        let mut text = String::new();
        for (name, help, counter) in counters {
            // Writing to a String cannot fail, so the result is ignored.
            let _ = writeln!(
                text,
                "# HELP {name} {help}\n# TYPE {name} counter\n{name} {}",
                counter.load(Ordering::Relaxed)
            );
        }
        text
    }
}

/// Everything a request handler needs.
#[derive(Debug)]
pub struct App<S> {
    /// The validated settings, keys and client registry.
    pub config: Config,
    /// The storage backend.
    pub store: S,
    /// The clock every expiry is judged by.
    pub clock: Clock,
    /// The process counters.
    pub metrics: Metrics,
}

/// The state as the routers share it.
pub type Shared<S> = Arc<App<S>>;

impl<S: Store> App<S> {
    /// Builds the state with the system clock.
    pub fn new(config: Config, store: S) -> Self {
        Self { config, store, clock: Clock::system(), metrics: Metrics::default() }
    }

    /// The same, with a given clock (tests).
    pub fn with_clock(config: Config, store: S, clock: Clock) -> Self {
        Self { config, store, clock, metrics: Metrics::default() }
    }

    /// The discovery document (OpenID Connect Discovery 1.0 section 3).
    ///
    /// It states what the provider does and, by omission, what it does not: there is no userinfo, end-session, registration or
    /// revocation endpoint, no refresh token and no other grant, response type or signing algorithm. Two members say what the defaults would get wrong:
    /// no `request_uri` parameter, and the query response mode only.
    pub fn discovery(&self) -> Value {
        let issuer = &self.config.issuer;
        json!({
            "issuer": issuer,
            "authorization_endpoint": format!("{issuer}/authorize"),
            "token_endpoint": format!("{issuer}/token"),
            "jwks_uri": format!("{issuer}/jwks.json"),
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code"],
            "subject_types_supported": ["public"],
            "id_token_signing_alg_values_supported": ["ES256"],
            "code_challenge_methods_supported": ["S256"],
            // Said out loud because the OpenID Connect defaults would claim support: no request objects by reference, and the code comes back in the query.
            "request_uri_parameter_supported": false,
            "response_modes_supported": ["query"],
            "authorization_response_iss_parameter_supported": true,
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "private_key_jwt"],
            "token_endpoint_auth_signing_alg_values_supported": ["ES256"],
            "scopes_supported": ["openid", "wallets"],
            "claims_supported": ["iss", "sub", "aud", "exp", "iat", "auth_time", "nonce", "amr", "acr", "wallets"],
        })
    }
}
