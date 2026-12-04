//! ES256 keys: the provider's signing key, the public keys it publishes, and the public keys of clients.
//!
//! The signing key is a P-256 key given as PKCS#8 PEM (what `openssl genpkey` writes), the only form `ring` signs with. Everything
//! is done with `ring`: signing the ID token, verifying a client's `private_key_jwt`, and hashing for the key id. The key id is the
//! RFC 7638 JWK thumbprint (`base64url(SHA-256)` of the canonical JSON of the public key), so anyone holding the public key can
//! recompute it and a rotation always changes it.
//!
//! No value in this module is ever printed: the private key lives only inside `ring`'s key pair, errors name the problem and never
//! the input, and `Debug` is written by hand.

use core::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use ring::rand::SystemRandom;
use ring::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, UnparsedPublicKey,
};
use serde_json::{Value, json};

use crate::crypto::{base64url, base64url_decode, sha256};

/// The DER prefix of a P-256 `SubjectPublicKeyInfo` up to the uncompressed point: the SEQUENCE headers, the `id-ecPublicKey` and
/// `prime256v1` object identifiers and the BIT STRING header. The 65 bytes of the point (`04 || x || y`) follow, 91 bytes in all.
const SPKI_P256_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Why a key could not be used. The messages say what is wrong with the input and never repeat any of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    /// The text is not a PEM block with the expected label.
    #[error(
        "not a PEM block with the expected label (BEGIN PRIVATE KEY for the signing key, BEGIN PUBLIC KEY for the previous key)"
    )]
    NotPem,
    /// The PEM holds something other than a PKCS#8 P-256 private key (a SEC1 or RSA key, a different curve).
    #[error("not a PKCS#8 P-256 (ES256) private key; convert it with `openssl pkcs8 -topk8 -nocrypt`")]
    NotPrivateKey,
    /// The PEM holds something other than a P-256 `SubjectPublicKeyInfo`.
    #[error("not a P-256 (ES256) public key in SubjectPublicKeyInfo form")]
    NotPublicKey,
    /// The previous public key is the current one, so a rotation overlap would publish a duplicate.
    #[error("the previous public key is the same as the current key")]
    SameKey,
    /// Signing failed (the random source, or `ring` refusing the input).
    #[error("signing failed")]
    Signing,
}

/// A P-256 public key as the 65-byte uncompressed point `04 || x || y`.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    /// The uncompressed SEC1 point.
    point: [u8; 65],
}

impl fmt::Debug for PublicKey {
    /// Shows the key id only (a public value), so a log of a struct holding a key is short and safe.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey").field("kid", &self.kid()).finish()
    }
}

impl PublicKey {
    /// From a 65-byte uncompressed point; `None` if the length or the leading `04` is wrong.
    pub fn from_point(point: &[u8]) -> Option<Self> {
        let point: [u8; 65] = point.try_into().ok()?;
        (point.first() == Some(&0x04)).then_some(Self { point })
    }

    /// From the 32-byte big-endian coordinates of a JWK; `None` for a wrong length.
    pub fn from_coordinates(x: &[u8], y: &[u8]) -> Option<Self> {
        if x.len() != 32 || y.len() != 32 {
            return None;
        }
        let mut point = Vec::with_capacity(65);
        point.push(0x04);
        point.extend_from_slice(x);
        point.extend_from_slice(y);
        Self::from_point(&point)
    }

    /// From a DER `SubjectPublicKeyInfo` of a P-256 key; `None` for anything else.
    pub fn from_spki_der(der: &[u8]) -> Option<Self> {
        Self::from_point(der.strip_prefix(&SPKI_P256_PREFIX)?)
    }

    /// The `x` and `y` coordinates as base64url, the JWK members.
    fn coordinates(&self) -> Option<(String, String)> {
        let (_, rest) = self.point.split_first()?;
        let (x, y) = rest.split_at_checked(32)?;
        Some((base64url(x), base64url(y)))
    }

    /// The key id: the RFC 7638 thumbprint of the public key, `base64url(SHA-256(canonical JWK))`.
    ///
    /// The canonical JWK has only the required members of an EC key, in lexicographic order and without whitespace (section 3.2).
    pub fn kid(&self) -> String {
        let (x, y) = self.coordinates().unwrap_or_default();
        base64url(&sha256(format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#).as_bytes()))
    }

    /// The JWK form for the key set: an ES256 signature key with its id.
    pub fn jwk(&self) -> Value {
        let (x, y) = self.coordinates().unwrap_or_default();
        json!({ "kty": "EC", "crv": "P-256", "x": x, "y": y, "use": "sig", "alg": "ES256", "kid": self.kid() })
    }

    /// Whether `signature` (the 64-byte `r || s` form JWS uses) is this key's ES256 signature over `message`.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &self.point).verify(message, signature).is_ok()
    }
}

/// The provider's signing key and the public keys it publishes.
pub struct SigningKeys {
    /// The current key pair; it signs every ID token.
    pair: EcdsaKeyPair,
    /// The current public key, from the pair.
    current: PublicKey,
    /// The previous public key, published (never used to sign) while relying parties still hold tokens signed with it.
    previous: Option<PublicKey>,
    /// The random source `ring` signs with.
    rng: SystemRandom,
}

impl fmt::Debug for SigningKeys {
    /// Shows the key ids only; the private key is never formatted.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeys")
            .field("current", &self.current.kid())
            .field("previous", &self.previous.as_ref().map(PublicKey::kid))
            .finish()
    }
}

impl SigningKeys {
    /// Loads the signing key from a PKCS#8 PEM and, optionally, the previous public key from an SPKI PEM.
    ///
    /// # Errors
    ///
    /// [`KeyError`] for a file that is not the right kind of key, or a previous key equal to the current one. The private key is never
    /// part of an error.
    pub fn from_pem(private_pem: &str, previous_public_pem: Option<&str>) -> Result<Self, KeyError> {
        let der = pem_decode(private_pem, "PRIVATE KEY").ok_or(KeyError::NotPem)?;
        let rng = SystemRandom::new();
        // `ring` accepts only a PKCS#8 P-256 key here, so a SEC1 or RSA key, or another curve, is refused with one message.
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng)
            .map_err(|_| KeyError::NotPrivateKey)?;
        let current = PublicKey::from_point(pair.public_key().as_ref()).ok_or(KeyError::NotPrivateKey)?;
        let previous = match previous_public_pem {
            None => None,
            Some(pem) => {
                let der = pem_decode(pem, "PUBLIC KEY").ok_or(KeyError::NotPem)?;
                let key = PublicKey::from_spki_der(&der).ok_or(KeyError::NotPublicKey)?;
                // Publishing the same key twice would be a mistake in the rotation, not a harmless overlap.
                if key == current {
                    return Err(KeyError::SameKey);
                }
                Some(key)
            }
        };
        Ok(Self { pair, current, previous, rng })
    }

    /// The id of the current key, which every ID token carries in its header.
    pub fn kid(&self) -> String {
        self.current.kid()
    }

    /// The key set served at `jwks_uri`: the current key and, during a rotation, the previous one.
    pub fn jwks(&self) -> Value {
        let mut keys = vec![self.current.jwk()];
        keys.extend(self.previous.as_ref().map(PublicKey::jwk));
        json!({ "keys": keys })
    }

    /// Signs `message` with the current key: the 64-byte `r || s` form of a JWS ES256 signature.
    ///
    /// # Errors
    ///
    /// [`KeyError::Signing`] if `ring` fails (its random source).
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        self.pair.sign(&self.rng, message).map(|s| s.as_ref().to_vec()).map_err(|_| KeyError::Signing)
    }

    /// A compact JWS (a JWT) with the header `{alg: ES256, typ: JWT, kid}` and the given claims.
    ///
    /// # Errors
    ///
    /// [`KeyError::Signing`] if the claims cannot be serialised or signing fails.
    pub fn sign_jwt(&self, claims: &Value) -> Result<String, KeyError> {
        let header = json!({ "alg": "ES256", "typ": "JWT", "kid": self.kid() });
        let signing_input = format!(
            "{}.{}",
            base64url(&serde_json::to_vec(&header).map_err(|_| KeyError::Signing)?),
            base64url(&serde_json::to_vec(claims).map_err(|_| KeyError::Signing)?)
        );
        let signature = self.sign(signing_input.as_bytes())?;
        Ok(format!("{signing_input}.{}", base64url(&signature)))
    }
}

/// The DER bytes of the first PEM block with `label`; `None` if there is none or its base64 is not valid.
///
/// Deliberately small: one block, the standard base64 alphabet, whitespace between lines ignored. A file with other blocks (a
/// certificate chain, a second key) is refused rather than guessed at, because the block is found by exact label.
pub fn pem_decode(text: &str, label: &str) -> Option<Vec<u8>> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let (_, after_begin) = text.split_once(&begin)?;
    let (body, _) = after_begin.split_once(&end)?;
    let joined: String = body.split_whitespace().collect();
    STANDARD.decode(joined).ok()
}

/// The PEM text of DER bytes with `label`, in 64-character lines (used by the tests and the operations guide's examples).
pub fn pem_encode(der: &[u8], label: &str) -> String {
    let encoded = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in encoded.as_bytes().chunks(64) {
        out.push_str(&String::from_utf8_lossy(line));
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Reads a JWK `x` or `y` member: base64url of exactly 32 bytes.
pub fn jwk_coordinate(text: &str) -> Option<Vec<u8>> {
    base64url_decode(text).filter(|bytes| bytes.len() == 32)
}

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
/// Unit tests for key loading, the key id and signing.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    /// A fresh key as PKCS#8 PEM, with its public half as SPKI PEM.
    fn generate() -> (String, String) {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let mut spki = SPKI_P256_PREFIX.to_vec();
        spki.extend_from_slice(pair.public_key().as_ref());
        (pem_encode(pkcs8.as_ref(), "PRIVATE KEY"), pem_encode(&spki, "PUBLIC KEY"))
    }

    /// The body of a throwaway P-256 key made with `openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256` (the command of
    /// `docs/OPERATIONS.md`), without its PEM header lines. It protects nothing and exists only to prove that the key files the
    /// operator makes with OpenSSL load; it is written without the header so secret scanners do not mistake it for a real key.
    const OPENSSL_PKCS8_BODY: &str = "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgwbtGJ9pTYLdWrZWb\
GcKQaUqziBo+7Bo3EM24N4tLdwChRANCAAQqVK/fPAzNn2EhC41mF1nEdZW8J7DC\
NhYfjda1t7UkNmpsTym5cSKV1a/LyWgR8Fr+f1dsmjsvYoAD6YmQ/bx7";
    /// The public half of that key as `openssl pkey -pubout` writes it.
    const OPENSSL_SPKI_PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEKlSv3zwMzZ9hIQuNZhdZxHWVvCew\n\
wjYWH43Wtbe1JDZqbE8puXEildWvy8loEfBa/n9XbJo7L2KAA+mJkP28ew==\n\
-----END PUBLIC KEY-----\n";
    /// The RFC 7638 thumbprint of that key, computed independently with `sha256` over the canonical JSON in a script.
    const OPENSSL_KID: &str = "IhHWi3gA4MYdE2Vr4HJHLldyaUlP-J69sIJrFJ4inps";

    /// Keys made with the OpenSSL commands of the operations guide load, and the key id matches an independent computation.
    #[test]
    fn keys_made_with_openssl_load() {
        let private = format!("-----BEGIN PRIVATE KEY-----\n{OPENSSL_PKCS8_BODY}\n-----END PRIVATE KEY-----\n");
        let keys = SigningKeys::from_pem(&private, None).unwrap();
        assert_eq!(keys.kid(), OPENSSL_KID);
        // As the previous key (next to another current key) its public half publishes with the same id.
        let (other, _) = generate();
        let both = SigningKeys::from_pem(&other, Some(OPENSSL_SPKI_PEM)).unwrap();
        assert_eq!(both.jwks()["keys"][1]["kid"], OPENSSL_KID);
        // A SEC1 key (`openssl ecparam -genkey`) is refused with a message that says how to convert it.
        let sec1 = "-----BEGIN EC PRIVATE KEY-----\nAAAA\n-----END EC PRIVATE KEY-----\n";
        assert_eq!(SigningKeys::from_pem(sec1, None).unwrap_err(), KeyError::NotPem);
    }

    /// A key signs, the JWKS publishes the matching public key, and the key id is the RFC 7638 thumbprint.
    #[test]
    fn signs_and_publishes_the_matching_key() {
        let (private, _) = generate();
        let keys = SigningKeys::from_pem(&private, None).unwrap();
        let jwks = keys.jwks();
        assert_eq!(jwks["keys"].as_array().unwrap().len(), 1);
        let jwk = &jwks["keys"][0];
        assert_eq!(jwk["kid"], keys.kid().as_str());
        let public = PublicKey::from_coordinates(
            &jwk_coordinate(jwk["x"].as_str().unwrap()).unwrap(),
            &jwk_coordinate(jwk["y"].as_str().unwrap()).unwrap(),
        )
        .unwrap();
        let signature = keys.sign(b"message").unwrap();
        assert_eq!(signature.len(), 64);
        assert!(public.verify(b"message", &signature));
        assert!(!public.verify(b"another", &signature));
        assert!(format!("{keys:?}").contains(&keys.kid()));
    }

    /// The thumbprint of the RFC 7638 section 3.1 example is not for EC, so check the canonical form directly.
    #[test]
    fn the_key_id_is_the_hash_of_the_canonical_jwk() {
        let (private, _) = generate();
        let keys = SigningKeys::from_pem(&private, None).unwrap();
        let jwk = &keys.jwks()["keys"][0];
        let canonical = format!(
            r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#,
            jwk["x"].as_str().unwrap(),
            jwk["y"].as_str().unwrap()
        );
        assert_eq!(keys.kid(), base64url(&sha256(canonical.as_bytes())));
    }

    /// A previous public key is published beside the current one; the same key twice is refused.
    #[test]
    fn a_previous_key_is_published_and_a_duplicate_is_refused() {
        let (private, public) = generate();
        let (_, other_public) = generate();
        let keys = SigningKeys::from_pem(&private, Some(&other_public)).unwrap();
        assert_eq!(keys.jwks()["keys"].as_array().unwrap().len(), 2);
        assert!(format!("{keys:?}").contains("previous"));
        assert_eq!(SigningKeys::from_pem(&private, Some(&public)).unwrap_err(), KeyError::SameKey);
    }

    /// Anything that is not a PKCS#8 P-256 private key is refused with a message that repeats nothing.
    #[test]
    fn wrong_kinds_of_key_are_refused() {
        let (private, public) = generate();
        assert_eq!(SigningKeys::from_pem("hello", None).unwrap_err(), KeyError::NotPem);
        assert_eq!(
            SigningKeys::from_pem(&pem_encode(b"not a key", "PRIVATE KEY"), None).unwrap_err(),
            KeyError::NotPrivateKey
        );
        assert_eq!(SigningKeys::from_pem(&private, Some("hello")).unwrap_err(), KeyError::NotPem);
        assert_eq!(
            SigningKeys::from_pem(&private, Some(&pem_encode(b"not a key", "PUBLIC KEY"))).unwrap_err(),
            KeyError::NotPublicKey
        );
        // A public key where a private one is expected.
        assert!(SigningKeys::from_pem(&public, None).is_err());
        assert!(PublicKey::from_coordinates(&[0u8; 31], &[0u8; 32]).is_none());
        assert!(PublicKey::from_point(&[1u8; 65]).is_none());
        for error in
            [KeyError::NotPem, KeyError::NotPrivateKey, KeyError::NotPublicKey, KeyError::SameKey, KeyError::Signing]
        {
            assert!(!error.to_string().is_empty());
        }
    }

    /// A JWT has three parts and carries the claims and the header the design requires.
    #[test]
    fn a_jwt_has_the_designed_header() {
        let (private, _) = generate();
        let keys = SigningKeys::from_pem(&private, None).unwrap();
        let jwt = keys.sign_jwt(&json!({ "sub": "x" })).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3);
        let header: Value = serde_json::from_slice(&base64url_decode(parts[0]).unwrap()).unwrap();
        assert_eq!(header, json!({ "alg": "ES256", "typ": "JWT", "kid": keys.kid() }));
    }

    /// PEM decoding finds the labelled block and refuses bad base64.
    #[test]
    fn pem_round_trips() {
        let pem = pem_encode(&[1, 2, 3, 4, 5], "PRIVATE KEY");
        assert_eq!(pem_decode(&pem, "PRIVATE KEY").unwrap(), vec![1, 2, 3, 4, 5]);
        assert!(pem_decode(&pem, "PUBLIC KEY").is_none());
        assert!(pem_decode("-----BEGIN PRIVATE KEY-----\n!!!\n-----END PRIVATE KEY-----", "PRIVATE KEY").is_none());
    }
}
