//! The Sui adapter: personal-message signatures (ed25519, secp256k1, secp256r1), extracted from Link in Bio's wallet sign-in.
//!
//! The cryptography is `access-gate-gateway-core::sig`, the same verifier the platform's access gate uses, so there is one
//! implementation of Sui's signature rules (low-S, ZIP-215 for ed25519, the BLAKE2b intent digest). This module adds what that crate does
//! not: strict parsing with distinct errors, and the explicit refusal of the schemes it cannot verify (multisig, zkLogin, passkey).

use access_gate_gateway_core::sig;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::adapter::ChainAdapter;
use crate::error::VerifyError;

/// The longest hex part of a Sui address (32 bytes).
const ADDRESS_HEX_LEN: usize = 64;
/// A serialised ed25519 signature: flag (1) + signature (64) + public key (32).
const ED25519_LEN: usize = 97;
/// A serialised secp256k1 or secp256r1 signature: flag (1) + signature (64) + compressed public key (33).
const SECP_LEN: usize = 98;
/// The scheme byte of a Sui passkey (WebAuthn) signature, which this adapter does not verify. The gateway crate has no constant for it.
const FLAG_PASSKEY: u8 = 0x06;

/// Verifier for Sui accounts. A stateless unit struct: the network does not matter to a personal-message signature (the chain id is
/// part of the signed text, not of the signature scheme).
#[derive(Debug, Clone, Copy, Default)]
pub struct SuiAdapter;

impl ChainAdapter for SuiAdapter {
    /// `0x` plus 1 to 64 hex digits becomes `0x` plus exactly 64 lower-case digits (a short address is zero-padded, so one address has one
    /// spelling). Anything else is refused: no `0X`, no missing prefix, no whitespace, nothing longer than 32 bytes.
    fn canonical_address(&self, address: &str) -> Option<String> {
        let hex = address.strip_prefix("0x")?;
        (!hex.is_empty() && hex.len() <= ADDRESS_HEX_LEN && hex.bytes().all(|b| b.is_ascii_hexdigit()))
            .then(|| format!("0x{:0>width$}", hex.to_ascii_lowercase(), width = ADDRESS_HEX_LEN))
    }

    /// See [`ChainAdapter::verify`]. The signature is base64 (standard alphabet, padded, no surrounding whitespace).
    fn verify(&self, message: &[u8], signature: &str, address: &str) -> Result<(), VerifyError> {
        // The address is canonicalised first so the comparison inside the verifier sees one spelling.
        let address = self.canonical_address(address).ok_or(VerifyError::InvalidAddress)?;
        // Strict decoding: the verifier below trims whitespace, but a wallet never produces any, so none is accepted.
        let raw = STANDARD.decode(signature).map_err(|_| VerifyError::MalformedSignature)?;
        let flag = raw.first().copied().ok_or(VerifyError::MalformedSignature)?;
        match flag {
            // The shape is checked here so a truncated or padded signature is "malformed", not merely "wrong".
            sig::FLAG_ED25519 if raw.len() == ED25519_LEN => {}
            sig::FLAG_SECP256K1 | sig::FLAG_SECP256R1 if raw.len() == SECP_LEN => {}
            sig::FLAG_ED25519 | sig::FLAG_SECP256K1 | sig::FLAG_SECP256R1 => {
                return Err(VerifyError::MalformedSignature);
            }
            // Recognised, valid Sui schemes that cannot be verified without the chain (multisig, zkLogin) or without WebAuthn
            // (passkey): refused by name, never by accident, and never treated as "valid".
            sig::FLAG_MULTISIG | sig::FLAG_ZKLOGIN | FLAG_PASSKEY => return Err(VerifyError::UnsupportedScheme),
            _ => return Err(VerifyError::MalformedSignature),
        }
        // The verifier recovers the signer's address from the public key in the signature and compares it with `address`.
        if sig::verify_personal_message_signature(&address, message, signature) {
            Ok(())
        } else {
            Err(VerifyError::SignatureMismatch)
        }
    }
}
