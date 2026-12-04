//! Tests of signature verification with Sui wallets: each key type, every way a signature can be wrong, the clock, and the refusals.

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

/// The shared fixtures.
mod common;

use access_gate_gateway_core::sig;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use common::{CHAIN, NOW, challenge_for, challenge_on, wallets};
use time::Duration;
use wallet_siwx::testing::{TestWallet, signature_with_flag};
use wallet_siwx::{
    Chain, ChainAdapter, Challenge, MAX_CLOCK_SKEW, SuiAdapter, SuiNetwork, VALID_FOR, VerifyError, verify_signature,
};

/// Every Sui key type signs a challenge and the signature verifies.
#[test]
fn valid_signature_for_each_key_type() {
    for (name, wallet) in wallets() {
        let c = challenge_for(&wallet.address());
        let signature = wallet.sign_challenge(&c);
        assert_eq!(verify_signature(&c, &signature, NOW), Ok(()), "{name}");
        // Still valid one second before expiry.
        assert_eq!(verify_signature(&c, &signature, c.expires_at - Duration::seconds(1)), Ok(()), "{name}");
    }
}

/// The three wallets have three different addresses, each canonical.
#[test]
fn test_wallets_have_distinct_canonical_addresses() {
    let addresses: Vec<String> = wallets().iter().map(|(_, w)| w.address()).collect();
    assert_ne!(addresses[0], addresses[1]);
    assert_ne!(addresses[1], addresses[2]);
    assert_ne!(addresses[0], addresses[2]);
    for a in &addresses {
        assert_eq!(SuiAdapter.canonical_address(a).as_deref(), Some(a.as_str()));
    }
}

/// A signature by another key is not the address's signature.
#[test]
fn wrong_address() {
    let ws = wallets();
    for (name, signer) in &ws {
        for (other_name, owner) in &ws {
            if name == other_name {
                continue;
            }
            // The challenge is for `owner`'s address, signed by `signer`.
            let c = challenge_for(&owner.address());
            assert_eq!(
                verify_signature(&c, &signer.sign_challenge(&c), NOW),
                Err(VerifyError::SignatureMismatch),
                "{name} for {other_name}"
            );
        }
    }
    // The same key type with another seed.
    let a = TestWallet::ed25519(&[1u8; 32]).unwrap();
    let b = TestWallet::ed25519(&[2u8; 32]).unwrap();
    let c = challenge_for(&a.address());
    assert_eq!(verify_signature(&c, &b.sign_challenge(&c), NOW), Err(VerifyError::SignatureMismatch));
}

/// A signature made over a text that differs from the stored record in one field never verifies against the record.
#[test]
fn signed_text_must_equal_the_record() {
    for (name, wallet) in wallets() {
        let record = challenge_for(&wallet.address());
        let sign_altered = |alter: &dyn Fn(&mut Challenge)| {
            let mut altered = record.clone();
            alter(&mut altered);
            wallet.sign_challenge(&altered)
        };
        let altered_signatures = [
            ("chain id", sign_altered(&|c| c.chain = Chain::Sui(SuiNetwork::Mainnet))),
            ("domain", sign_altered(&|c| c.domain = "evil.example.org".into())),
            ("nonce", sign_altered(&|c| c.nonce = "ffffffffffffffffffffffffffffffff".into())),
            ("statement", sign_altered(&|c| c.statement = "Transfer everything.".into())),
            ("uri", sign_altered(&|c| c.uri = "https://evil.example.org/".into())),
            ("request id", sign_altered(&|c| c.request_id = "req-2".into())),
            ("issued at", sign_altered(&|c| c.issued_at += Duration::seconds(1))),
            ("expiry", sign_altered(&|c| c.expires_at += Duration::seconds(1))),
        ];
        for (field, signature) in altered_signatures {
            assert_eq!(
                verify_signature(&record, &signature, NOW),
                Err(VerifyError::SignatureMismatch),
                "{name}: {field}"
            );
        }
    }
}

/// A record whose chain differs from the one the wallet signed for refuses the signature (the chain id is in the text).
#[test]
fn wrong_chain_id_on_the_record() {
    let wallet = TestWallet::ed25519(&[9u8; 32]).unwrap();
    let signed_for = challenge_on(Chain::Sui(SuiNetwork::Devnet), &wallet.address());
    let signature = wallet.sign_challenge(&signed_for);
    assert_eq!(verify_signature(&signed_for, &signature, NOW), Ok(()));
    let mut record = signed_for.clone();
    record.chain = Chain::Sui(SuiNetwork::Mainnet);
    assert_eq!(verify_signature(&record, &signature, NOW), Err(VerifyError::SignatureMismatch));
}

/// A signature over a different message (not a challenge at all) is refused.
#[test]
fn signature_over_another_message() {
    for (name, wallet) in wallets() {
        let c = challenge_for(&wallet.address());
        let other = wallet.sign_message(b"something else entirely");
        assert_eq!(verify_signature(&c, &other, NOW), Err(VerifyError::SignatureMismatch), "{name}");
        // The text without its last line, and with an extra newline: close, not equal.
        let text = c.message();
        for variant in [text.trim_end_matches("req-1"), &format!("{text}\n")] {
            assert_eq!(
                verify_signature(&c, &wallet.sign_message(variant.as_bytes()), NOW),
                Err(VerifyError::SignatureMismatch),
                "{name}"
            );
        }
        // A signature over the raw text without Sui's intent prefix is not a personal-message signature either; the test wallet cannot
        // make one, so a signature of the digest-less bytes stands for it: a valid signature of the wrong thing.
        assert_eq!(
            verify_signature(&c, &wallet.sign_message(&sig::signing_digest(text.as_bytes())), NOW),
            Err(VerifyError::SignatureMismatch)
        );
    }
}

/// The high-S twin of a valid secp256k1 or secp256r1 signature is refused (Sui accepts only low-S), and ed25519 has no twin.
#[test]
fn high_s_signatures_are_refused() {
    for (name, wallet) in wallets() {
        let c = challenge_for(&wallet.address());
        match wallet.sign_message_high_s(c.message().as_bytes()) {
            None => assert_eq!(name, "ed25519"),
            Some(twin) => {
                assert_ne!(name, "ed25519");
                // It is the same signature with only `s` changed (r is bytes 1..33, s is bytes 33..65), so the refusal is for high-S and not for damage.
                let (good, twin_raw) =
                    (STANDARD.decode(wallet.sign_challenge(&c)).unwrap(), STANDARD.decode(&twin).unwrap());
                assert_eq!(good[..33], twin_raw[..33], "{name}");
                assert_ne!(good[33..65], twin_raw[33..65], "{name}");
                assert_eq!(good[65..], twin_raw[65..], "{name}");
                assert_eq!(verify_signature(&c, &twin, NOW), Err(VerifyError::SignatureMismatch), "{name}");
            }
        }
    }
}

/// A challenge is expired at its expiry instant and after it; the signature is not even looked at.
#[test]
fn expired() {
    let wallet = TestWallet::secp256k1(&[7u8; 32]).unwrap();
    let c = challenge_for(&wallet.address());
    let signature = wallet.sign_challenge(&c);
    assert_eq!(verify_signature(&c, &signature, NOW + VALID_FOR), Err(VerifyError::Expired));
    assert_eq!(verify_signature(&c, &signature, NOW + VALID_FOR + Duration::days(1)), Err(VerifyError::Expired));
    // An expired challenge with a garbage signature is "expired", showing the clock is checked before the signature.
    assert_eq!(verify_signature(&c, "!!!", NOW + VALID_FOR), Err(VerifyError::Expired));
}

/// A challenge issued in the future is refused beyond the skew, and accepted within it.
#[test]
fn not_yet_valid() {
    let wallet = TestWallet::secp256r1(&[5u8; 32]).unwrap();
    let c = challenge_for(&wallet.address());
    let signature = wallet.sign_challenge(&c);
    assert_eq!(verify_signature(&c, &signature, NOW - MAX_CLOCK_SKEW), Ok(()));
    assert_eq!(
        verify_signature(&c, &signature, NOW - MAX_CLOCK_SKEW - Duration::seconds(1)),
        Err(VerifyError::NotYetValid)
    );
    assert_eq!(verify_signature(&c, &signature, NOW - Duration::hours(1)), Err(VerifyError::NotYetValid));
}

/// A record that fails validation never reaches the signature check.
#[test]
fn invalid_records_are_refused_before_verification() {
    let wallet = TestWallet::ed25519(&[9u8; 32]).unwrap();
    let mut c = challenge_for(&wallet.address());
    c.statement = "Sign in.\n\nURI: https://evil.example.org/".into();
    assert_eq!(verify_signature(&c, &wallet.sign_challenge(&c), NOW), Err(VerifyError::InvalidChallenge));
    let mut c = challenge_for(&wallet.address());
    c.version = "2".into();
    assert_eq!(verify_signature(&c, &wallet.sign_challenge(&c), NOW), Err(VerifyError::InvalidChallenge));
    let mut c = challenge_for(&wallet.address());
    c.address = c.address.to_uppercase().replace("0X", "0x");
    assert_eq!(verify_signature(&c, &wallet.sign_challenge(&c), NOW), Err(VerifyError::InvalidAddress));
}

/// Truncated, padded, empty and garbage signatures are malformed.
#[test]
fn malformed_signatures() {
    for (name, wallet) in wallets() {
        let c = challenge_for(&wallet.address());
        let good = wallet.sign_challenge(&c);
        let raw = STANDARD.decode(&good).unwrap();
        let encode = |bytes: &[u8]| STANDARD.encode(bytes);
        let mut longer = raw.clone();
        longer.push(0);
        let malformed = [
            ("empty", String::new()),
            ("not base64", "not base64!".to_string()),
            // A fixed text, because a real signature may contain neither `+` nor `/` and then the two alphabets would coincide.
            ("url-safe alphabet", "-_-_".repeat(24)),
            ("surrounding whitespace", format!(" {good} ")),
            ("a newline inside", format!("{}\n{}", &good[..10], &good[10..])),
            ("truncated by one byte", encode(&raw[..raw.len() - 1])),
            ("truncated to the flag", encode(&raw[..1])),
            ("truncated to half", encode(&raw[..raw.len() / 2])),
            ("one byte too long", encode(&longer)),
            ("unknown scheme byte", encode(&[&[0x42u8][..], &raw[1..]].concat())),
            ("another unknown scheme byte", signature_with_flag(0x7f, 96)),
        ];
        for (what, signature) in malformed {
            assert_eq!(verify_signature(&c, &signature, NOW), Err(VerifyError::MalformedSignature), "{name}: {what}");
        }
    }
}

/// A well-formed signature of the right length with the wrong bytes inside is a mismatch, not a crash or an acceptance.
#[test]
fn garbage_bodies_are_mismatches() {
    for (name, wallet) in wallets() {
        let c = challenge_for(&wallet.address());
        let raw = STANDARD.decode(wallet.sign_challenge(&c)).unwrap();
        // Zero the signature part, keeping flag and public key.
        let mut zeroed = raw.clone();
        zeroed.iter_mut().skip(1).take(64).for_each(|b| *b = 0);
        assert_eq!(
            verify_signature(&c, &STANDARD.encode(&zeroed), NOW),
            Err(VerifyError::SignatureMismatch),
            "{name}: zeroed"
        );
        // Flip one bit of the signature.
        let mut flipped = raw.clone();
        flipped[10] ^= 1;
        assert_eq!(
            verify_signature(&c, &STANDARD.encode(&flipped), NOW),
            Err(VerifyError::SignatureMismatch),
            "{name}: flipped"
        );
        // Zero the public key (not a point on the curve for the ECDSA keys; an invalid key for ed25519 or a different address).
        let mut no_key = raw.clone();
        let len = no_key.len();
        no_key.iter_mut().skip(len - 32).for_each(|b| *b = 0);
        assert_eq!(
            verify_signature(&c, &STANDARD.encode(&no_key), NOW),
            Err(VerifyError::SignatureMismatch),
            "{name}: no key"
        );
    }
}

/// Multisig, zkLogin and passkey signatures are refused by name, whatever follows the flag.
#[test]
fn unsupported_schemes_are_refused() {
    let wallet = TestWallet::ed25519(&[9u8; 32]).unwrap();
    let c = challenge_for(&wallet.address());
    for (what, flag) in [("multisig", sig::FLAG_MULTISIG), ("zkLogin", sig::FLAG_ZKLOGIN), ("passkey", 0x06)] {
        for body_len in [0, 1, 96, 200] {
            assert_eq!(
                verify_signature(&c, &signature_with_flag(flag, body_len), NOW),
                Err(VerifyError::UnsupportedScheme),
                "{what} {body_len}"
            );
        }
    }
}

/// Sui address canonicalisation: padded and lower-cased, and everything else refused.
#[test]
fn address_canonicalisation() {
    let a = SuiAdapter;
    let full = format!("0x{}", "ab".repeat(32));
    assert_eq!(a.canonical_address(&full).as_deref(), Some(full.as_str()));
    assert_eq!(a.canonical_address("0x2").unwrap(), format!("0x{}2", "0".repeat(63)));
    assert_eq!(a.canonical_address("0xABcd").unwrap(), format!("0x{}abcd", "0".repeat(60)));
    assert_eq!(a.canonical_address(&full.to_uppercase().replace("0X", "0x")).as_deref(), Some(full.as_str()));
    assert_eq!(a.canonical_address(&format!("0x{}", "a".repeat(64))).unwrap().len(), 66);
    for refused in [
        "",
        "0x",
        "2",
        "00x2",
        "0X2",
        " 0x2",
        "0x2 ",
        "0x2\n",
        "0xg",
        "0x-1",
        "0x2_",
        &format!("0x{}", "a".repeat(65)),
        &format!("0x{}", "0".repeat(65)),
        "sui:testnet:0x2",
    ] {
        assert_eq!(a.canonical_address(refused), None, "{refused:?}");
    }
}

/// The adapter refuses a bad address before looking at the signature.
#[test]
fn adapter_refuses_a_bad_address() {
    assert_eq!(SuiAdapter.verify(b"m", "AAAA", "nope"), Err(VerifyError::InvalidAddress));
    let wallet = TestWallet::ed25519(&[9u8; 32]).unwrap();
    // Through the adapter directly a short or upper-case spelling of the right address verifies (it is canonicalised).
    let signature = wallet.sign_message(b"hello");
    assert_eq!(SuiAdapter.verify(b"hello", &signature, &wallet.address()), Ok(()));
    let short_spelling = wallet.address().to_uppercase().replace("0X", "0x");
    assert_eq!(SuiAdapter.verify(b"hello", &signature, &short_spelling), Ok(()));
    assert_eq!(SuiAdapter.verify(b"hello!", &signature, &wallet.address()), Err(VerifyError::SignatureMismatch));
}

/// An error never shows the signature, the address, the nonce or the text, in its message or its debug form.
#[test]
fn errors_do_not_leak_secrets() {
    let wallet = TestWallet::ed25519(&[9u8; 32]).unwrap();
    let c = challenge_for(&wallet.address());
    let other = TestWallet::ed25519(&[2u8; 32]).unwrap();
    let signature = other.sign_challenge(&c);
    let error = verify_signature(&c, &signature, NOW).unwrap_err();
    for shown in [error.to_string(), format!("{error:?}")] {
        for secret in
            [signature.as_str(), c.address.as_str(), c.nonce.as_str(), c.statement.as_str(), c.domain.as_str()]
        {
            assert!(!shown.contains(secret), "{shown}");
        }
    }
    // Every variant has a short user-facing message with no placeholder left in it.
    for e in [
        VerifyError::InvalidAddress,
        VerifyError::UnsupportedChain,
        VerifyError::InvalidChallenge,
        VerifyError::Expired,
        VerifyError::NotYetValid,
        VerifyError::MalformedSignature,
        VerifyError::UnsupportedScheme,
        VerifyError::SignatureMismatch,
        VerifyError::Entropy,
    ] {
        let message = e.to_string();
        assert!(!message.is_empty() && message.len() < 100 && !message.contains('{'), "{message}");
    }
}

/// The test wallet refuses seeds that are not valid keys, so a test cannot silently run with a broken signer.
#[test]
fn test_wallet_refuses_invalid_seeds() {
    assert!(TestWallet::secp256k1(&[0u8; 32]).is_none());
    assert!(TestWallet::secp256r1(&[0u8; 32]).is_none());
    assert!(TestWallet::secp256k1(&[0xffu8; 32]).is_none());
    assert!(TestWallet::ed25519(&[0u8; 32]).is_some());
}

/// The chain handed to the challenge is the one in the text and the one the signature is checked for.
#[test]
fn verification_follows_the_records_chain() {
    let wallet = TestWallet::ed25519(&[9u8; 32]).unwrap();
    for network in [SuiNetwork::Mainnet, SuiNetwork::Testnet, SuiNetwork::Devnet] {
        let c = challenge_on(Chain::Sui(network), &wallet.address());
        assert!(c.message().contains(&format!("\nChain ID: sui:{}\n", network.reference())));
        assert_eq!(verify_signature(&c, &wallet.sign_challenge(&c), NOW), Ok(()));
    }
    assert_eq!(CHAIN, Chain::Sui(SuiNetwork::Testnet));
}
