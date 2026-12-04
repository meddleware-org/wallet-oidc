//! Small cryptographic helpers: random values, SHA-256, base64url and the PKCE check.
//!
//! Everything here is a thin wrapper over `ring` (the operating system's random source and SHA-256) and `subtle` (constant-time
//! comparison), so the provider adds no crypto crate of its own. Randomness is never taken from anywhere else: a failure of the
//! system source is an error the caller turns into a refusal, never a fallback to a weaker value.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::digest::{SHA256, digest};
use ring::rand::{SecureRandom, SystemRandom};
use subtle::ConstantTimeEq;

/// The operating system's random source failed, so nothing secret can be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the operating system's random source failed")]
pub struct EntropyError;

/// `N` random bytes from the system's CSPRNG.
///
/// # Errors
///
/// [`EntropyError`] if the operating system has no entropy source; the caller must refuse rather than continue.
pub fn random_bytes<const N: usize>() -> Result<[u8; N], EntropyError> {
    let mut bytes = [0u8; N];
    SystemRandom::new().fill(&mut bytes).map_err(|_| EntropyError)?;
    Ok(bytes)
}

/// `N` random bytes as unpadded base64url (43 characters for 32 bytes): the form of codes and access tokens.
///
/// # Errors
///
/// [`EntropyError`] as for [`random_bytes`].
pub fn random_base64url<const N: usize>() -> Result<String, EntropyError> {
    Ok(base64url(&random_bytes::<N>()?))
}

/// `N` random bytes as lower-case hex (32 characters for 16 bytes): the form of request ids and log request ids.
///
/// # Errors
///
/// [`EntropyError`] as for [`random_bytes`].
pub fn random_hex<const N: usize>() -> Result<String, EntropyError> {
    Ok(hex::encode(random_bytes::<N>()?))
}

/// The SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let hash = digest(&SHA256, data);
    let mut out = [0u8; 32];
    // The digest is always 32 bytes; a zip avoids a slice copy that could panic on a length mistake.
    for (slot, byte) in out.iter_mut().zip(hash.as_ref()) {
        *slot = *byte;
    }
    out
}

/// Unpadded base64url (RFC 4648 section 5), the encoding of JWTs and PKCE.
pub fn base64url(data: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

/// Decodes unpadded base64url; `None` for anything else (padding, the standard alphabet, stray characters).
pub fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

/// The S256 PKCE challenge of a verifier: `base64url(SHA-256(verifier))` (RFC 7636 section 4.2).
pub fn pkce_s256(verifier: &str) -> String {
    base64url(&sha256(verifier.as_bytes()))
}

/// Whether two byte strings are equal, in constant time for equal lengths (lengths are public).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Whether `text` is a valid PKCE `code_challenge` for S256: exactly 43 base64url characters (the encoding of 32 bytes).
pub fn is_s256_challenge(text: &str) -> bool {
    text.len() == 43 && text.bytes().all(is_base64url_byte)
}

/// Whether `text` is a valid PKCE `code_verifier`: 43 to 128 unreserved characters (RFC 7636 section 4.1).
pub fn is_code_verifier(text: &str) -> bool {
    (43..=128).contains(&text.len()) && text.bytes().all(|b| is_base64url_byte(b) || matches!(b, b'.' | b'~'))
}

/// Whether `byte` is in the base64url alphabet (letters, digits, `-` and `_`).
fn is_base64url_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
/// Unit tests for the helpers.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    /// The RFC 7636 appendix B example: the verifier and challenge the RFC publishes.
    #[test]
    fn pkce_matches_the_rfc_example() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        assert_eq!(pkce_s256(verifier), "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
        assert!(is_code_verifier(verifier));
        assert!(is_s256_challenge("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
    }

    /// Verifiers and challenges outside the allowed shape are refused.
    #[test]
    fn malformed_verifiers_and_challenges_are_refused() {
        assert!(!is_code_verifier(&"a".repeat(42)));
        assert!(!is_code_verifier(&"a".repeat(129)));
        assert!(!is_code_verifier(&format!("{}!", "a".repeat(42))));
        assert!(is_code_verifier(&format!("{}.~", "a".repeat(41))));
        assert!(!is_s256_challenge(&"a".repeat(44)));
        assert!(!is_s256_challenge(&format!("{}=", "a".repeat(42))));
        // `.` and `~` are legal in a verifier but not in a base64url challenge.
        assert!(!is_s256_challenge(&format!("{}~", "a".repeat(42))));
    }

    /// Random values have the right shape and differ between calls.
    #[test]
    fn random_values_have_the_right_shape() {
        let a = random_base64url::<32>().unwrap();
        assert_eq!(a.len(), 43);
        assert_ne!(a, random_base64url::<32>().unwrap());
        assert_eq!(random_hex::<16>().unwrap().len(), 32);
        assert_eq!(base64url_decode(&a).unwrap().len(), 32);
        assert!(base64url_decode("AA==").is_none());
    }

    /// The comparison is true only for equal values.
    #[test]
    fn constant_time_eq_compares_values() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
        assert_eq!(sha256(b"")[0], 0xe3);
    }
}
