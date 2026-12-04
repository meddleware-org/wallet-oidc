//! Shared fixtures for the integration tests: the fixed clock, the three test wallets and a challenge for a wallet.
//!
//! Seeds are fixed so every run signs the same bytes; nothing here is a real key.

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
// Each test file uses a different subset of these helpers.
#![allow(dead_code)]

use time::OffsetDateTime;
use time::macros::datetime;
use wallet_siwx::testing::TestWallet;
use wallet_siwx::{Chain, Challenge, SuiNetwork};

/// The instant every challenge in the tests is issued at.
pub const NOW: OffsetDateTime = datetime!(2026-12-04 12:00 UTC);

/// The chain of the test challenges.
pub const CHAIN: Chain = Chain::Sui(SuiNetwork::Testnet);

/// The three test wallets, one per Sui key type, with the name of the type for failure messages.
pub fn wallets() -> Vec<(&'static str, TestWallet)> {
    vec![
        ("ed25519", TestWallet::ed25519(&[9u8; 32]).unwrap()),
        ("secp256k1", TestWallet::secp256k1(&[7u8; 32]).unwrap()),
        ("secp256r1", TestWallet::secp256r1(&[5u8; 32]).unwrap()),
    ]
}

/// A challenge for `address` on `chain`, issued at [`NOW`].
pub fn challenge_on(chain: Chain, address: &str) -> Challenge {
    Challenge::new(
        "login.example.org",
        "https://login.example.org/authorize",
        chain,
        address,
        "Sign in to Example.",
        "req-1",
        NOW,
    )
    .unwrap()
}

/// A challenge for `address` on [`CHAIN`], issued at [`NOW`].
pub fn challenge_for(address: &str) -> Challenge {
    challenge_on(CHAIN, address)
}
