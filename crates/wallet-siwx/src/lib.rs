//! wallet-siwx: wallet sign-in challenges and signature verification, the one implementation on the platform.
//!
//! The server makes a [`Challenge`] (domain, chain, address, a 128-bit nonce, a five-minute lifetime), shows the person its
//! [`Challenge::message`], and later calls [`verify_signature`] with the stored record and the signature the wallet returned. The text
//! follows Sign In With X (CAIP-122) with a CAIP-2 chain id and a CAIP-10 account; its layout is pinned and versioned (see
//! [`challenge`]). Each chain family is a [`ChainAdapter`]; Sui (ed25519, secp256k1, secp256r1) is built, and multisig and zkLogin
//! signatures are refused (fail closed).
//!
//! The library has no HTTP, no database, no async runtime and no clock: the caller passes `now`, and stores and consumes the nonce
//! (atomically, once; see [`Challenge::nonce_matches`]). Design: `docs/DESIGN.md`.
//!
//! ```
//! use time::macros::datetime;
//! use wallet_siwx::{Challenge, Chain, SuiNetwork, verify_signature, VerifyError};
//!
//! let now = datetime!(2026-12-04 12:00 UTC);
//! let address = format!("0x{}", "ab".repeat(32));
//! let challenge = Challenge::new(
//!     "login.example.org",
//!     "https://login.example.org/authorize",
//!     Chain::Sui(SuiNetwork::Testnet),
//!     &address,
//!     "Sign in to Example.",
//!     "request-1",
//!     now,
//! )?;
//! // The wallet signs `challenge.message()`; a made-up signature is refused.
//! assert_eq!(verify_signature(&challenge, "AAAA", now), Err(VerifyError::MalformedSignature));
//! # Ok::<(), VerifyError>(())
//! ```

/// The chain adapter trait.
pub mod adapter;
/// Chains: CAIP-2 ids and CAIP-10 accounts.
pub mod chain;
/// The challenge record and the signed text.
pub mod challenge;
/// The error type.
pub mod error;
/// The Sui adapter.
pub mod sui;
/// A software test wallet; compiled only with the `testing` feature, never in a release.
#[cfg(feature = "testing")]
pub mod testing;
/// The timestamp forms of the record (JSON) and the text.
mod timestamp;

use time::OffsetDateTime;

pub use adapter::ChainAdapter;
pub use chain::{Chain, SuiNetwork};
pub use challenge::{Challenge, MAX_CLOCK_SKEW, MESSAGE_VERSION, VALID_FOR};
pub use error::VerifyError;
pub use sui::SuiAdapter;

/// Checks a wallet's signature for a stored challenge.
///
/// The text is rebuilt from `challenge` (the client supplies only `signature`), so the signature is valid only for exactly this
/// domain, chain, address, nonce, statement, request and lifetime. The order is: the record is validated, the clock is checked
/// (expired, or issued in the future beyond [`MAX_CLOCK_SKEW`]), and only then is the signature verified, so an old signature is never
/// even looked at. At exactly `expires_at` the challenge is already expired.
///
/// Checking succeeds only for the right wallet; the caller is still responsible for consuming the challenge (deleting the stored nonce
/// atomically) so one signature cannot be used twice.
///
/// # Errors
///
/// Any [`VerifyError`]; none contains the signature, the address or the text.
pub fn verify_signature(challenge: &Challenge, signature: &str, now: OffsetDateTime) -> Result<(), VerifyError> {
    challenge.validate()?;
    // Expiry first: an old signature is not verified at all.
    if now >= challenge.expires_at {
        return Err(VerifyError::Expired);
    }
    // A challenge dated in the future is a fault or a replay from another clock; a small skew is tolerated.
    if challenge.issued_at - now > MAX_CLOCK_SKEW {
        return Err(VerifyError::NotYetValid);
    }
    challenge.chain.adapter().verify(challenge.message().as_bytes(), signature, &challenge.address)
}
