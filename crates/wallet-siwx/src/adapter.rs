//! The chain adapter interface: what a blockchain family must provide for wallet sign-in.
//!
//! An adapter does two things: it gives an address its one canonical spelling, and it checks that a signature over the message
//! bytes belongs to that address. Everything else (the challenge, the message layout, the clock checks) is chain-independent and lives
//! in [`crate::challenge`] and [`crate::verify_signature`].

use core::fmt::Debug;

use crate::error::VerifyError;

/// A blockchain family's rules for addresses and signatures.
///
/// The trait is object-safe (no generics, no `Self` returns) and `Send + Sync`: [`crate::Chain::adapter`] hands out a
/// `&'static dyn ChainAdapter`, so the provider can hold challenges for several chains without matching on the chain itself, and a
/// new chain is one new implementation. Implementations must be pure (no I/O, no clock) and must fail closed: any doubt is an error.
pub trait ChainAdapter: Debug + Send + Sync {
    /// The address in its one canonical form, or `None` if the text is not an address on this chain.
    ///
    /// Canonicalising makes the stored address, the signed text and the comparison with the signer's address agree byte for byte.
    fn canonical_address(&self, address: &str) -> Option<String>;

    /// Checks that `signature` is the signature of `address` over exactly `message`.
    ///
    /// `signature` is in the chain's own wire form as a wallet returns it (for Sui, base64 of `flag || signature || public key`).
    ///
    /// # Errors
    ///
    /// [`VerifyError::InvalidAddress`] if `address` is not an address on the chain, [`VerifyError::MalformedSignature`] if the signature
    /// cannot be read, [`VerifyError::UnsupportedScheme`] for a scheme that is refused, and [`VerifyError::SignatureMismatch`] if
    /// the signature is valid in form but is not the address's signature over `message`.
    fn verify(&self, message: &[u8], signature: &str, address: &str) -> Result<(), VerifyError>;
}
