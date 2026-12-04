//! The sign-in challenge: the record the server keeps, and the exact text the wallet signs.
//!
//! # Message layout, version 1
//!
//! The text follows Sign In With X (CAIP-122) as a profile of the Final EIP-4361 layout that every EVM wallet already signs. CAIP-122 is
//! still in Review, so the layout is pinned here and versioned: **a change to it is a new `version`, never a silent change** (docs/DESIGN.md,
//! "Standards relied on"). Version 1 is, with `\n` as the only line break and no trailing newline:
//!
//! ```text
//! {domain} wants you to sign in with your {family} account:
//! {address}
//!
//! {statement}
//!
//! URI: {uri}
//! Version: 1
//! Chain ID: {chain}
//! Nonce: {nonce}
//! Issued At: {issued_at}
//! Expiration Time: {expires_at}
//! Request ID: {request_id}
//! ```
//!
//! `{family}` is the chain family's name ("Sui"). `{chain}` is the whole CAIP-2 id (`sui:testnet`), not only the reference, so a signature
//! for one namespace can never be mistaken for another that reuses a reference. Timestamps are UTC with whole seconds and a `Z`.
//! The golden test `message_is_pinned` in `tests/challenge.rs` fixes the exact bytes.
//!
//! The server rebuilds this text from its own record; the client only ever supplies the signature.

use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use time::{Duration, OffsetDateTime};

use crate::chain::Chain;
use crate::error::VerifyError;
use crate::timestamp;

/// A challenge is answered within this time.
pub const VALID_FOR: Duration = Duration::minutes(5);

/// How far in the future `issued_at` may be before a challenge counts as not yet valid. A record is written and read by the same
/// service, so this only absorbs clock differences between replicas.
pub const MAX_CLOCK_SKEW: Duration = Duration::seconds(30);

/// The only message layout version this library knows.
pub const MESSAGE_VERSION: &str = "1";

/// The number of random bytes in a nonce (128 bits).
const NONCE_BYTES: usize = 16;
/// The length of a nonce as hex.
const NONCE_HEX_LEN: usize = NONCE_BYTES * 2;
/// The longest domain (a host name is at most 253 characters, plus `:` and a port).
const MAX_DOMAIN: usize = 260;
/// The longest URI.
const MAX_URI: usize = 2048;
/// The longest statement, in bytes.
const MAX_STATEMENT: usize = 1024;
/// The longest request id.
const MAX_REQUEST_ID: usize = 256;

/// What the server remembers about a challenge (stored with it; the client is given the text to sign).
///
/// The JSON form is camelCase with RFC 3339 timestamps and the chain as its CAIP-2 id. The record is not a secret, but `nonce` is a
/// one-time value: the store must consume it atomically on success, and compare a presented nonce only with [`Challenge::nonce_matches`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Challenge {
    /// The host the wallet is asked to sign in to (the provider's host), which the signed text names so a signature for another site is worthless here.
    pub domain: String,
    /// The address of the page or request the sign-in is for.
    pub uri: String,
    /// The chain the account is on, which becomes the chain id in the text.
    pub chain: Chain,
    /// The wallet address in the chain's canonical form.
    pub address: String,
    /// 128 random bits as 32 lower-case hex digits, so each challenge is signed once.
    pub nonce: String,
    /// The sentence the wallet shows the person: what they are signing in to and what is granted.
    pub statement: String,
    /// The message layout version ([`MESSAGE_VERSION`]); a different layout is a different version.
    pub version: String,
    /// The identifier of the authorization request this challenge belongs to, so a signature is bound to one request.
    pub request_id: String,
    /// When the challenge was made.
    #[serde(with = "timestamp")]
    pub issued_at: OffsetDateTime,
    /// When the challenge stops being accepted.
    #[serde(with = "timestamp")]
    pub expires_at: OffsetDateTime,
}

/// True if `s` is non-empty, at most `max` bytes, and has no control characters (so it cannot contain a line break and forge another field).
fn is_single_line(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control)
}

/// True if `s` is non-empty, at most `max` bytes and made only of printable ASCII without spaces (a URI, a request id, a host).
fn is_token(s: &str, max: usize) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|b| b.is_ascii_graphic())
}

impl Challenge {
    /// A challenge for an address on a chain: a random nonce and a lifetime of [`VALID_FOR`].
    ///
    /// `now` is the caller's clock (the library has none, so tests and replays are deterministic). The address is canonicalised by the
    /// chain's adapter; the other fields are checked as [`Challenge::validate`] does, so a record that cannot be signed in a well-formed
    /// text is refused before it exists.
    ///
    /// # Errors
    ///
    /// [`VerifyError::InvalidAddress`] for an address that is not on the chain, [`VerifyError::InvalidChallenge`] for a malformed field,
    /// and [`VerifyError::Entropy`] if the operating system's random source fails.
    pub fn new(
        domain: &str,
        uri: &str,
        chain: Chain,
        address: &str,
        statement: &str,
        request_id: &str,
        now: OffsetDateTime,
    ) -> Result<Self, VerifyError> {
        // A malformed address is refused before any challenge exists.
        let address = chain.adapter().canonical_address(address).ok_or(VerifyError::InvalidAddress)?;
        let mut bytes = [0u8; NONCE_BYTES];
        // The system's CSPRNG (getrandom(2) on Linux); `fill` fails only if the OS has no entropy source, and then no challenge is made.
        SystemRandom::new().fill(&mut bytes).map_err(|_| VerifyError::Entropy)?;
        let challenge = Self {
            domain: domain.into(),
            uri: uri.into(),
            chain,
            address,
            nonce: hex::encode(bytes),
            statement: statement.into(),
            version: MESSAGE_VERSION.into(),
            request_id: request_id.into(),
            issued_at: now,
            // The lifetime is fixed, not chosen by the caller.
            expires_at: now + VALID_FOR,
        };
        challenge.validate()?;
        Ok(challenge)
    }

    /// Checks that the record is well formed: a known version, canonical address, a nonce of 128 random bits as hex, fields that
    /// are single lines of the expected characters, and a lifetime that is positive and no longer than [`VALID_FOR`].
    ///
    /// [`crate::verify_signature`] calls this on every record it is given, so a record that was altered in storage (a newline smuggled
    /// into the statement to forge a field, a lifetime stretched to a year) is refused rather than signed against.
    ///
    /// # Errors
    ///
    /// [`VerifyError::InvalidChallenge`] for any malformed field, [`VerifyError::InvalidAddress`] if the address is not canonical.
    pub fn validate(&self) -> Result<(), VerifyError> {
        // The layout is versioned: a record for another layout is not rebuilt as version 1 text.
        if self.version != MESSAGE_VERSION {
            return Err(VerifyError::InvalidChallenge);
        }
        // The stored address must already be the canonical one, because the text is built from it verbatim.
        match self.chain.adapter().canonical_address(&self.address) {
            Some(canonical) if canonical == self.address => {}
            _ => return Err(VerifyError::InvalidAddress),
        }
        let nonce_ok =
            self.nonce.len() == NONCE_HEX_LEN && self.nonce.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        // A domain is an authority: host name (or bracketed IPv6) and an optional port.
        let domain_ok = self.domain.len() <= MAX_DOMAIN
            && !self.domain.is_empty()
            && self.domain.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b':' | b'[' | b']'));
        // Years outside 0000..=9999 cannot be written in the text.
        let years_ok = (0..=9999).contains(&self.issued_at.year()) && (0..=9999).contains(&self.expires_at.year());
        let lifetime = self.expires_at - self.issued_at;
        let fields_ok = nonce_ok
            && domain_ok
            && is_token(&self.uri, MAX_URI)
            && is_single_line(&self.statement, MAX_STATEMENT)
            && is_token(&self.request_id, MAX_REQUEST_ID)
            && years_ok
            && lifetime.is_positive()
            && lifetime <= VALID_FOR;
        if fields_ok { Ok(()) } else { Err(VerifyError::InvalidChallenge) }
    }

    /// The exact text the wallet signs: the version 1 layout in the module documentation. Call [`Challenge::validate`] first on a record
    /// that did not come from [`Challenge::new`]; [`crate::verify_signature`] does.
    pub fn message(&self) -> String {
        format!(
            "{domain} wants you to sign in with your {family} account:\n{address}\n\n{statement}\n\n\
             URI: {uri}\nVersion: {version}\nChain ID: {chain}\nNonce: {nonce}\nIssued At: {issued}\n\
             Expiration Time: {expires}\nRequest ID: {request_id}",
            domain = self.domain,
            family = self.chain.family_name(),
            address = self.address,
            statement = self.statement,
            uri = self.uri,
            version = self.version,
            chain = self.chain,
            nonce = self.nonce,
            issued = timestamp::text(self.issued_at),
            expires = timestamp::text(self.expires_at),
            request_id = self.request_id,
        )
    }

    /// The CAIP-10 account id the challenge is for (`sui:testnet:0x...`).
    pub fn account_id(&self) -> String {
        self.chain.account_id(&self.address)
    }

    /// Whether `presented` is this challenge's nonce, compared in constant time.
    ///
    /// The server normally finds a challenge *by* the nonce (or a request id) in its store, and the store lookup is the comparison; use
    /// this wherever a presented nonce is compared with a stored one in code, so the comparison time does not reveal how many leading
    /// characters matched.
    pub fn nonce_matches(&self, presented: &str) -> bool {
        // `ct_eq` returns early only on a length difference, which is public (nonces are always 32 characters).
        self.nonce.as_bytes().ct_eq(presented.as_bytes()).into()
    }
}
