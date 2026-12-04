//! Tests of the challenge: the pinned message text, construction and validation, the JSON form, chain ids and the nonce.

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

/// The shared fixtures.
mod common;

use common::{CHAIN, NOW, challenge_for};
use serde_json::json;
use time::macros::datetime;
use time::{Duration, UtcOffset};
use wallet_siwx::{Chain, Challenge, MESSAGE_VERSION, SuiNetwork, VALID_FOR, VerifyError};

/// An address with a short form, so the tests also show padding.
const SHORT: &str = "0x2";

/// The padded form of [`SHORT`].
fn padded() -> String {
    format!("0x{}2", "0".repeat(63))
}

/// A challenge with every field fixed, as the golden text and the JSON tests need.
fn fixed() -> Challenge {
    Challenge {
        domain: "login.example.org".into(),
        uri: "https://login.example.org/authorize".into(),
        chain: CHAIN,
        address: padded(),
        nonce: "00112233445566778899aabbccddeeff".into(),
        statement: "Sign in to Example.".into(),
        version: MESSAGE_VERSION.into(),
        request_id: "req-1".into(),
        issued_at: datetime!(2026-12-04 12:00 UTC),
        expires_at: datetime!(2026-12-04 12:05 UTC),
    }
}

/// The version 1 text is pinned byte for byte: a change to the layout must change this test and bump the version.
#[test]
fn message_is_pinned() {
    let expected = [
        "login.example.org wants you to sign in with your Sui account:",
        &padded(),
        "",
        "Sign in to Example.",
        "",
        "URI: https://login.example.org/authorize",
        "Version: 1",
        "Chain ID: sui:testnet",
        "Nonce: 00112233445566778899aabbccddeeff",
        "Issued At: 2026-12-04T12:00:00Z",
        "Expiration Time: 2026-12-04T12:05:00Z",
        "Request ID: req-1",
    ]
    .join("\n");
    assert_eq!(fixed().message(), expected);
}

/// The text names whole seconds in UTC however the instants are held (a fraction is dropped, an offset is converted).
#[test]
fn message_timestamps_are_whole_seconds_in_utc() {
    // 13:00 at +01:00 is 12:00 UTC; the fraction must not round the text up to the next second.
    let mut c = fixed();
    c.issued_at = datetime!(2026-12-04 13:00:00.987654 +1);
    c.expires_at = datetime!(2026-12-04 13:04:59.5 +1);
    let text = c.message();
    assert!(text.contains("\nIssued At: 2026-12-04T12:00:00Z\nExpiration Time: 2026-12-04T12:04:59Z\n"), "{text}");
}

/// A new challenge canonicalises the address, takes the clock it is given, and lives exactly five minutes.
#[test]
fn new_challenge_fields() {
    let c = challenge_for(SHORT);
    assert_eq!(c.address, padded());
    assert_eq!(c.chain, CHAIN);
    assert_eq!(c.version, MESSAGE_VERSION);
    assert_eq!(c.issued_at, NOW);
    assert_eq!(c.expires_at - c.issued_at, VALID_FOR);
    assert_eq!(VALID_FOR, Duration::minutes(5));
    assert_eq!(c.account_id(), format!("sui:testnet:{}", padded()));
    assert!(c.message().starts_with("login.example.org wants you to sign in with your Sui account:\n0x"));
}

/// The nonce is 128 bits from the system random source: 32 lower-case hex digits, different every time.
#[test]
fn nonce_is_128_random_bits() {
    // Two challenges for the same address and the same instant still differ, so a signature cannot be reused for another.
    let a = challenge_for(SHORT);
    let b = challenge_for(SHORT);
    assert_eq!(a.nonce.len(), 32);
    assert!(a.nonce.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')));
    assert_ne!(a.nonce, b.nonce);
}

/// A presented nonce matches only the exact nonce; a prefix, another value and an empty value do not.
#[test]
fn nonce_comparison() {
    // One character off, a truncation and an empty value each fail.
    let c = fixed();
    assert!(c.nonce_matches("00112233445566778899aabbccddeeff"));
    assert!(!c.nonce_matches("00112233445566778899aabbccddeefe"));
    assert!(!c.nonce_matches("00112233445566778899aabbccddee"));
    assert!(!c.nonce_matches(""));
}

/// Construction refuses what could not be signed safely: a bad address and every malformed field.
#[test]
fn new_refuses_malformed_input() {
    let ok = |domain: &str, uri: &str, statement: &str, request_id: &str| {
        Challenge::new(domain, uri, CHAIN, SHORT, statement, request_id, NOW)
    };
    assert!(ok("login.example.org", "https://login.example.org/", "Sign in.", "r").is_ok());
    // A host with a port and a bracketed IPv6 host are authorities too.
    assert!(ok("localhost:8443", "https://localhost:8443/", "Sign in.", "r").is_ok());
    assert!(ok("[::1]:8443", "https://[::1]:8443/", "Sign in.", "r").is_ok());
    // A statement may hold any printable text, not only ASCII.
    assert!(ok("login.example.org", "https://login.example.org/", "Mewngofnodi i Enghraifft.", "r").is_ok());
    let bad = Err(VerifyError::InvalidChallenge);
    // Domains: empty, with a space, with a smuggled line, with a path, and too long are not authorities.
    assert_eq!(ok("", "https://x/", "s", "r"), bad);
    assert_eq!(ok("a b", "https://x/", "s", "r"), bad);
    assert_eq!(ok("a.example\nURI: x", "https://x/", "s", "r"), bad);
    assert_eq!(ok("a.example/path", "https://x/", "s", "r"), bad);
    assert_eq!(ok(&"a".repeat(261), "https://x/", "s", "r"), bad);
    // URIs: empty, with whitespace or a line break, and too long are refused.
    assert_eq!(ok("a.example", "", "s", "r"), bad);
    assert_eq!(ok("a.example", "https://x/ y", "s", "r"), bad);
    assert_eq!(ok("a.example", "https://x/\n", "s", "r"), bad);
    assert_eq!(ok("a.example", &format!("https://x/{}", "a".repeat(2048)), "s", "r"), bad);
    // A line break in the statement would forge the fields below it.
    assert_eq!(ok("a.example", "https://x/", "Sign in.\n\nURI: https://evil/", "r"), bad);
    assert_eq!(ok("a.example", "https://x/", "Sign in.\r", "r"), bad);
    assert_eq!(ok("a.example", "https://x/", "", "r"), bad);
    assert_eq!(ok("a.example", "https://x/", &"s".repeat(1025), "r"), bad);
    // The request id binds the signature to one authorization request, so it cannot be empty or hold whitespace.
    assert_eq!(ok("a.example", "https://x/", "s", ""), bad);
    assert_eq!(ok("a.example", "https://x/", "s", "r q"), bad);
    assert_eq!(ok("a.example", "https://x/", "s", &"r".repeat(257)), bad);
    // Addresses: the adapter's rules apply.
    for address in ["", "2", "0X2", "0x", "0xzz", " 0x2", &format!("0x{}", "a".repeat(65))] {
        let r = Challenge::new("a.example", "https://x/", CHAIN, address, "s", "r", NOW);
        assert_eq!(r, Err(VerifyError::InvalidAddress), "{address:?}");
    }
}

/// One alteration of a stored record: what it is called, how it changes the record, and the error `validate` must give.
type Case = (&'static str, Box<dyn Fn(&mut Challenge)>, VerifyError);

/// A record altered in storage is refused by `validate`, field by field.
#[test]
fn validate_refuses_altered_records() {
    assert_eq!(fixed().validate(), Ok(()));
    let cases: Vec<Case> = vec![
        ("another version", Box::new(|c| c.version = "2".into()), VerifyError::InvalidChallenge),
        ("short nonce", Box::new(|c| c.nonce = "0011".into()), VerifyError::InvalidChallenge),
        (
            "upper-case nonce",
            Box::new(|c| c.nonce = "00112233445566778899AABBCCDDEEFF".into()),
            VerifyError::InvalidChallenge,
        ),
        (
            "non-hex nonce",
            Box::new(|c| c.nonce = "zz112233445566778899aabbccddeeff".into()),
            VerifyError::InvalidChallenge,
        ),
        ("short address", Box::new(|c| c.address = "0x2".into()), VerifyError::InvalidAddress),
        ("upper-case address", Box::new(|c| c.address = c.address.replace('2', "A")), VerifyError::InvalidAddress),
        ("not an address", Box::new(|c| c.address = "alice".into()), VerifyError::InvalidAddress),
        ("newline in statement", Box::new(|c| c.statement = "a\nb".into()), VerifyError::InvalidChallenge),
        ("newline in request id", Box::new(|c| c.request_id = "a\nb".into()), VerifyError::InvalidChallenge),
        ("newline in domain", Box::new(|c| c.domain = "a\nb".into()), VerifyError::InvalidChallenge),
        ("zero lifetime", Box::new(|c| c.expires_at = c.issued_at), VerifyError::InvalidChallenge),
        (
            "negative lifetime",
            Box::new(|c| c.expires_at = c.issued_at - Duration::seconds(1)),
            VerifyError::InvalidChallenge,
        ),
        (
            "stretched lifetime",
            Box::new(|c| c.expires_at = c.issued_at + Duration::days(365)),
            VerifyError::InvalidChallenge,
        ),
        // A year before 0000 cannot be written in the text, though the lifetime itself is fine.
        (
            "year out of range",
            Box::new(|c| {
                c.issued_at = datetime!(-0001-12-31 23:58 UTC);
                c.expires_at = datetime!(-0001-12-31 23:59 UTC);
            }),
            VerifyError::InvalidChallenge,
        ),
    ];
    // Each alteration starts from the valid fixed record, so exactly one thing is wrong each time.
    for (name, alter, error) in cases {
        let mut c = fixed();
        alter(&mut c);
        assert_eq!(c.validate(), Err(error), "{name}");
    }
    // The longest allowed lifetime is accepted, one second more is not.
    let mut c = fixed();
    c.expires_at = c.issued_at + VALID_FOR;
    assert_eq!(c.validate(), Ok(()));
    c.expires_at += Duration::seconds(1);
    assert_eq!(c.validate(), Err(VerifyError::InvalidChallenge));
}

/// CAIP-2 ids read and write exactly; anything else is an unsupported chain.
#[test]
fn chain_ids() {
    for (text, network) in
        [("sui:mainnet", SuiNetwork::Mainnet), ("sui:testnet", SuiNetwork::Testnet), ("sui:devnet", SuiNetwork::Devnet)]
    {
        let chain: Chain = text.parse().unwrap();
        assert_eq!(chain, Chain::Sui(network));
        assert_eq!(chain.to_string(), text);
        assert_eq!(chain.namespace(), "sui");
        assert_eq!(chain.reference(), network.reference());
        assert_eq!(chain.family_name(), "Sui");
    }
    // Exact matching only: a different case, a missing part, an extra part or another namespace is not a Sui chain.
    for text in [
        "",
        "sui",
        "sui:",
        "sui:localnet",
        "SUI:testnet",
        "sui:Testnet",
        "sui: testnet",
        "eip155:1",
        "solana:5eykt4",
        "sui:testnet:x",
    ] {
        assert_eq!(text.parse::<Chain>(), Err(VerifyError::UnsupportedChain), "{text:?}");
    }
}

/// A CAIP-10 account id is the chain id and the address.
#[test]
fn account_ids() {
    // CAIP-10 is `namespace:reference:address`.
    let chain = Chain::Sui(SuiNetwork::Mainnet);
    assert_eq!(chain.account_id(&padded()), format!("sui:mainnet:{}", padded()));
}

/// The adapter reached through the chain is the Sui adapter.
#[test]
fn chain_adapter_is_reachable_as_a_trait_object() {
    // The adapter is used through the trait, as the provider will for any chain.
    let adapter = CHAIN.adapter();
    assert_eq!(adapter.canonical_address("0xAB").unwrap(), format!("0x{}ab", "0".repeat(62)));
    assert!(adapter.canonical_address("ab").is_none());
}

/// The JSON form is camelCase with the chain as its CAIP-2 id, and the record reads back unchanged.
#[test]
fn json_round_trip() {
    let c = Challenge {
        issued_at: datetime!(2026-12-04 12:00:00.123456 UTC),
        expires_at: datetime!(2026-12-04 12:05:00.123456 UTC),
        ..fixed()
    };
    let stored = json!({
        "domain": "login.example.org",
        "uri": "https://login.example.org/authorize",
        "chain": "sui:testnet",
        "address": padded(),
        "nonce": "00112233445566778899aabbccddeeff",
        "statement": "Sign in to Example.",
        "version": "1",
        "requestId": "req-1",
        "issuedAt": "2026-12-04T12:00:00.123456Z",
        "expiresAt": "2026-12-04T12:05:00.123456Z",
    });
    assert_eq!(serde_json::to_value(&c).unwrap(), stored);
    assert_eq!(serde_json::from_value::<Challenge>(stored).unwrap(), c);
}

/// Timestamps are written with the shortest exact fraction (none, 3, 6 or 9 digits), as the earlier code stored them, and read back identically.
#[test]
fn json_fractional_seconds() {
    // The base record is written once, and each case swaps only the issue time.
    let base = serde_json::to_value(fixed()).unwrap();
    for (text, nanos) in [
        ("2026-12-04T12:00:00Z", 0),
        ("2026-12-04T12:00:00.120Z", 120_000_000),
        ("2026-12-04T12:00:00.123456Z", 123_456_000),
        ("2026-12-04T12:00:00.123456789Z", 123_456_789),
    ] {
        let mut v = base.clone();
        v["issuedAt"] = text.into();
        let c: Challenge = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(c.issued_at.nanosecond(), nanos, "{text}");
        assert_eq!(serde_json::to_value(&c).unwrap(), v, "{text}");
    }
}

/// An offset is read and normalised to UTC; a non-date, a non-string and an unknown chain are refused.
#[test]
fn json_offsets_and_refusals() {
    // 13:00 at +01:00 is the fixed record's 12:00 UTC, so it must read back equal to the base.
    let base = serde_json::to_value(fixed()).unwrap();
    let mut v = base.clone();
    v["issuedAt"] = "2026-12-04T13:00:00+01:00".into();
    let c: Challenge = serde_json::from_value(v).unwrap();
    assert_eq!(c.issued_at.offset(), UtcOffset::UTC);
    assert_eq!(serde_json::to_value(&c).unwrap(), base);
    for (field, value) in [
        ("issuedAt", json!("yesterday")),
        ("expiresAt", json!(5)),
        ("chain", json!("sui:localnet")),
        ("chain", json!(null)),
    ] {
        let mut v = base.clone();
        v[field] = value;
        assert!(serde_json::from_value::<Challenge>(v).is_err(), "{field}");
    }
}
