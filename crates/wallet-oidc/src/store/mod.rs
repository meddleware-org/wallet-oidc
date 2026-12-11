//! Storage: the [`Store`] trait and the records it keeps, with an in-memory implementation and a PostgreSQL one.
//!
//! The provider keeps four kinds of short-lived or small records and nothing else (no session, no cookie, no token):
//!
//! - a **challenge**, from `POST /challenge` until `POST /verify` (at most five minutes), keyed by its nonce;
//! - an **authorization code**, from `POST /verify` until `POST /token` (60 seconds), keyed by the SHA-256 of the code, so a copy of the
//!   table cannot be redeemed;
//! - a **wallet**, forever: the (chain, address) pair and its opaque `sub`;
//! - a **client assertion id** (`jti`), until the assertion's own expiry, so a `private_key_jwt` cannot be replayed.
//!
//! Every statement that spends a record is a single atomic delete-and-return, so two concurrent requests cannot both succeed, and
//! every method takes `now` from the caller, so a test controls the clock and replicas share one rule. Both implementations are run
//! against the same behavioural suite (`tests/`).

use core::future::Future;

use time::OffsetDateTime;
use wallet_siwx::{Chain, Challenge};

/// The in-memory store.
pub mod memory;
/// The PostgreSQL store.
pub mod postgres;

pub use memory::MemoryStore;
pub use postgres::PgStore;

/// A storage failure. It never carries the database's message: that text can quote values (an address, a key), and what reaches a log
/// or a client is only this fixed wording.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// The backend failed (connection, query, constraint).
    #[error("storage failure")]
    Backend,
    /// A stored record could not be read back, which means it was altered or written by another version; it is refused.
    #[error("stored record unreadable")]
    Corrupt,
}

/// The authorization request a challenge belongs to, kept so `POST /verify` can mint the code without any session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthRequest {
    /// The relying party.
    pub client_id: String,
    /// The registered redirect URI the request named (an exact match was required).
    pub redirect_uri: String,
    /// The relying party's `state`, echoed in the response.
    pub state: String,
    /// The relying party's `nonce`, echoed into the ID token; absent when it sent none.
    pub nonce: Option<String>,
    /// The PKCE S256 challenge the token request's verifier must match.
    pub code_challenge: String,
    /// The granted scopes, space-separated in canonical order.
    pub scope: String,
}

/// A challenge with the request it serves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChallengeRecord {
    /// The record `wallet-siwx` signs against (its nonce is the key).
    pub challenge: Challenge,
    /// The authorization request.
    pub request: AuthRequest,
}

/// An authorization code, as stored: bound to everything the token request must match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeRecord {
    /// SHA-256 of the code: the key. The code itself is never stored.
    pub code_hash: [u8; 32],
    /// The client the code was issued to.
    pub client_id: String,
    /// The redirect URI of the request; the token request must repeat it exactly.
    pub redirect_uri: String,
    /// The PKCE S256 challenge.
    pub code_challenge: String,
    /// The wallet's opaque subject.
    pub sub: String,
    /// The `nonce` to echo into the ID token.
    pub nonce: Option<String>,
    /// The granted scopes, space-separated.
    pub scope: String,
    /// The wallet's chain.
    pub chain: Chain,
    /// The wallet's canonical address (put in the `wallets` claim only when the scope asks).
    pub address: String,
    /// When the person signed, for `auth_time`.
    pub auth_time: OffsetDateTime,
    /// The authentication methods (RFC 8176): `["swk"]`, a software key.
    pub amr: Vec<String>,
    /// When the code stops being redeemable.
    pub expires_at: OffsetDateTime,
}

/// The caps on outstanding challenges, so the table cannot be flooded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most unexpired challenges one (chain, address) may hold.
    pub per_address: u32,
    /// The most unexpired challenges in total.
    pub global: u32,
}

/// What adding a challenge did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// The challenge was stored (at an address's cap its oldest challenge was dropped to make room, so a third party filling an address cannot lock its owner out).
    Admitted,
    /// The table already holds its maximum number of unexpired challenges.
    GlobalFull,
}

/// How many expired rows a purge removed from each table.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Purged {
    /// Expired challenges.
    pub challenges: u64,
    /// Expired authorization codes.
    pub codes: u64,
    /// Expired client assertion ids.
    pub assertions: u64,
}

/// The provider's storage.
///
/// The methods return `impl Future + Send` so a generic router over `S: Store` can be served by axum; implementations write them as
/// plain `async fn`.
pub trait Store: Send + Sync + 'static {
    /// Stores a challenge unless a cap is reached. Expired challenges of the same address are removed first, and the caps count only
    /// unexpired ones, so an expired row never blocks a new sign-in.
    fn add_challenge(
        &self,
        record: &ChallengeRecord,
        limits: Limits,
        now: OffsetDateTime,
    ) -> impl Future<Output = Result<Admission, StoreError>> + Send;

    /// Removes and returns the challenge with this nonce (one atomic delete-and-return): a second call, or a call for an unknown
    /// nonce, returns `None`. An expired challenge is returned too; the signature check refuses it by its own expiry.
    fn take_challenge(&self, nonce: &str) -> impl Future<Output = Result<Option<ChallengeRecord>, StoreError>> + Send;

    /// The subject of a wallet, minting it from `candidate_sub` the first time the wallet is seen. Concurrent first calls for one
    /// wallet all return the same subject (the first insert wins and the others read it back).
    fn wallet_sub(
        &self,
        chain: Chain,
        address: &str,
        candidate_sub: &str,
    ) -> impl Future<Output = Result<String, StoreError>> + Send;

    /// Stores an authorization code record.
    fn add_code(&self, record: &CodeRecord) -> impl Future<Output = Result<(), StoreError>> + Send;

    /// Removes and returns the code record with this hash (one atomic delete-and-return): redeemable once, whatever the outcome of the
    /// checks the caller makes afterwards. An expired record is returned too; the caller compares `expires_at` with its clock.
    fn take_code(&self, code_hash: &[u8; 32]) -> impl Future<Output = Result<Option<CodeRecord>, StoreError>> + Send;

    /// Records a client assertion id until `expires_at`. `true` if it was new, `false` if it was already used (a replay).
    fn add_assertion_id(
        &self,
        client_id: &str,
        jti: &str,
        expires_at: OffsetDateTime,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;

    /// Removes every record whose expiry is at or before `now`, and says how many of each kind.
    fn purge_expired(&self, now: OffsetDateTime) -> impl Future<Output = Result<Purged, StoreError>> + Send;

    /// Succeeds when the backend answers (the readiness probe).
    fn ping(&self) -> impl Future<Output = Result<(), StoreError>> + Send;
}
