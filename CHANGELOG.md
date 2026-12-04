# Changelog

## Unreleased

## [0.0.1] - 2026-12-04

First version: phase 1 of the wallet provider (`docs/DESIGN.md`), the `wallet-siwx` library and the repository scaffold. No provider, login page or image yet.

- `wallet-siwx`: CAIP-2 chain ids and CAIP-10 account ids (`Chain`; Sui mainnet, testnet and devnet), the sign-in `Challenge` (128-bit nonce from the
  system random source, five-minute lifetime, the clock passed in), the versioned CAIP-122 message text (version 1, pinned by a golden test), the `ChainAdapter`
  trait and the Sui adapter (ed25519, secp256k1, secp256r1 personal-message signatures; multisig, zkLogin and passkey refused), and `verify_signature`, which
  rebuilds the text from the stored record. Extracted from Link in Bio's wallet sign-in and generalised: the challenge carries a CAIP-2 `chain` (not a bare
  `network`), a message `version` and a `requestId`, and the text gains a `Request ID` line, so records stored by Link in Bio need a migration when it switches over.
- A `testing` cargo feature with a software wallet for the three Sui key types (and the high-S twin of a signature) for other crates' tests.
- Repository scaffold: workspace lints (no `unsafe`, no `unwrap`, `expect`, `panic` or indexing outside tests; every item documented), `deny.toml`, Dependabot, and CI
  (fmt, clippy, tests, coverage floor of 90 %, cargo-deny, MSRV).
