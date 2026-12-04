//! The errors of wallet sign-in: one small enum for building a challenge and for verifying a signature.
//!
//! Every message is safe to show to a person. None of them contains the signature, the address, the nonce or the text that was signed
//! (the privacy rule of docs/DESIGN.md: nothing is logged or shown but a failure reason), so an error can be logged or returned as it is.

/// Why a wallet sign-in step failed.
///
/// The enum is `#[non_exhaustive]`: a new chain or a new check adds a variant, and callers must keep a catch-all arm, which for an
/// authentication step means "refuse".
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum VerifyError {
    /// The text is not an address on the chain.
    #[error("that is not a valid address for this chain")]
    InvalidAddress,
    /// The chain identifier is not a CAIP-2 id of a chain this library supports.
    #[error("that chain is not supported")]
    UnsupportedChain,
    /// The challenge record is malformed (a field is empty, too long or has a forbidden character, or the version is not one this library knows).
    #[error("the sign-in request is not valid; start again")]
    InvalidChallenge,
    /// The challenge is older than its lifetime.
    #[error("the sign-in request has expired; start again")]
    Expired,
    /// The challenge was issued in the future (beyond the allowed clock skew).
    #[error("the sign-in request is not valid yet; start again")]
    NotYetValid,
    /// The signature is not in the form the chain's wallets produce (not base64, wrong length, unknown scheme byte).
    #[error("the signature could not be read")]
    MalformedSignature,
    /// The signature uses a scheme that is recognised but refused (multisig, zkLogin, passkey): it fails closed.
    #[error("this kind of wallet signature is not supported; sign in with a single-key account")]
    UnsupportedScheme,
    /// The signature is well-formed but is not the address's signature over this challenge.
    #[error("the signature does not match the address")]
    SignatureMismatch,
    /// The operating system's random source failed, so no nonce could be made.
    #[error("a random value could not be made; try again")]
    Entropy,
}
