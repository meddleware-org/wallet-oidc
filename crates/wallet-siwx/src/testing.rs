//! A throw-away Sui wallet for tests: it signs a message the way a Sui wallet signs a personal message, for each of the three key types.
//!
//! Behind the `testing` cargo feature, never enabled in a release build. The keys come from caller-chosen seeds so a test is repeatable,
//! and nothing signed here is trusted by anything outside a test. Other crates (the provider, Link in Bio) use it to sign a
//! [`crate::Challenge`] without a real wallet.

use access_gate_gateway_core::sig;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use k256::ecdsa::signature::Signer;
use ring::signature::{Ed25519KeyPair, KeyPair};

use crate::challenge::Challenge;

/// The key a [`TestWallet`] signs with.
enum Key {
    /// An ed25519 key pair (scheme flag 0).
    Ed25519(Ed25519KeyPair),
    /// A secp256k1 signing key (scheme flag 1).
    Secp256k1(k256::ecdsa::SigningKey),
    /// A secp256r1 signing key (scheme flag 2).
    Secp256r1(p256::ecdsa::SigningKey),
}

/// A software wallet with one key.
pub struct TestWallet {
    /// The signing key.
    key: Key,
    /// The scheme flag byte of the key type.
    flag: u8,
    /// The public key as it appears in the serialised signature (32 bytes, or 33 compressed).
    public_key: Vec<u8>,
}

impl TestWallet {
    /// An ed25519 wallet from a 32-byte seed.
    pub fn ed25519(seed: &[u8; 32]) -> Option<Self> {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed).ok()?;
        let public_key = pair.public_key().as_ref().to_vec();
        Some(Self { key: Key::Ed25519(pair), flag: sig::FLAG_ED25519, public_key })
    }

    /// A secp256k1 wallet from a 32-byte seed; `None` if the seed is not a valid scalar (zero, or at least the curve order).
    pub fn secp256k1(seed: &[u8; 32]) -> Option<Self> {
        let key = k256::ecdsa::SigningKey::from_slice(seed).ok()?;
        let public_key = key.verifying_key().to_sec1_point(true).as_bytes().to_vec();
        Some(Self { key: Key::Secp256k1(key), flag: sig::FLAG_SECP256K1, public_key })
    }

    /// A secp256r1 wallet from a 32-byte seed; `None` if the seed is not a valid scalar.
    pub fn secp256r1(seed: &[u8; 32]) -> Option<Self> {
        let key = p256::ecdsa::SigningKey::from_slice(seed).ok()?;
        let public_key = key.verifying_key().to_sec1_point(true).as_bytes().to_vec();
        Some(Self { key: Key::Secp256r1(key), flag: sig::FLAG_SECP256R1, public_key })
    }

    /// The wallet's Sui address (`0x` and 64 hex digits): the BLAKE2b hash of the scheme flag and the public key.
    pub fn address(&self) -> String {
        sig::derive_address(self.flag, &self.public_key)
    }

    /// The signature a Sui wallet returns for `message` as a personal message: base64 of `flag || signature || public key`.
    pub fn sign_message(&self, message: &[u8]) -> String {
        // A personal message is signed as a digest of the message with an intent prefix.
        let digest = sig::signing_digest(message);
        let signature: Vec<u8> = match &self.key {
            Key::Ed25519(pair) => pair.sign(&digest).as_ref().to_vec(),
            // The ECDSA signers hash the digest with SHA-256 themselves, which is what Sui specifies; Sui requires low-S, so the
            // signature is normalised (a no-op if already low-S).
            Key::Secp256k1(key) => {
                let signature: k256::ecdsa::Signature = key.sign(&digest);
                signature.normalize_s().to_bytes().to_vec()
            }
            Key::Secp256r1(key) => {
                let signature: p256::ecdsa::Signature = key.sign(&digest);
                signature.normalize_s().to_bytes().to_vec()
            }
        };
        serialise(self.flag, &signature, &self.public_key)
    }

    /// The malleable twin of [`TestWallet::sign_message`] for the ECDSA key types: the same signature with `s` replaced by `n - s`
    /// (high-S), which is a valid ECDSA signature but one Sui refuses. `None` for an ed25519 wallet, which has no such twin.
    pub fn sign_message_high_s(&self, message: &[u8]) -> Option<String> {
        let digest = sig::signing_digest(message);
        let signature: Vec<u8> = match &self.key {
            Key::Ed25519(_) => return None,
            Key::Secp256k1(key) => {
                let low: k256::ecdsa::Signature = key.sign(&digest);
                let (r, s) = low.normalize_s().split_scalars();
                let flipped = k256::NonZeroScalar::new(-*s).into_option()?;
                k256::ecdsa::Signature::from_scalars(r, flipped).ok()?.to_bytes().to_vec()
            }
            Key::Secp256r1(key) => {
                let low: p256::ecdsa::Signature = key.sign(&digest);
                let (r, s) = low.normalize_s().split_scalars();
                let flipped = p256::NonZeroScalar::new(-*s).into_option()?;
                p256::ecdsa::Signature::from_scalars(r, flipped).ok()?.to_bytes().to_vec()
            }
        };
        Some(serialise(self.flag, &signature, &self.public_key))
    }

    /// The signature of this wallet over a challenge's text.
    pub fn sign_challenge(&self, challenge: &Challenge) -> String {
        self.sign_message(challenge.message().as_bytes())
    }
}

/// The wire form of a Sui signature: base64 of `flag || signature || public key`.
fn serialise(flag: u8, signature: &[u8], public_key: &[u8]) -> String {
    let mut raw = Vec::with_capacity(1 + signature.len() + public_key.len());
    raw.push(flag);
    raw.extend_from_slice(signature);
    raw.extend_from_slice(public_key);
    STANDARD.encode(raw)
}

/// A signature-shaped value that begins with a scheme flag byte followed by `body_len` zero bytes, for the refusal tests (multisig is
/// flag 3, zkLogin flag 5, passkey flag 6). It is not a real signature of anything.
pub fn signature_with_flag(flag: u8, body_len: usize) -> String {
    serialise(flag, &vec![0u8; body_len], &[])
}
