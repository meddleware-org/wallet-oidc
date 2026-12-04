# wallet-oidc

An OpenID Connect provider for wallet sign-in: a person proves they hold a blockchain account by signing a short message, and any relying party (Keycloak
through identity-provider federation, or any other OpenID Connect client) gets a standard ID token with an opaque, random `sub`, never the address as the subject.
The whole design is in [`docs/DESIGN.md`](docs/DESIGN.md).

**Status: phase 1.** This repository currently holds the library `wallet-siwx` and the repository scaffold. The provider service, the login page and the
container image come in later phases; nothing here runs as a server yet.

## wallet-siwx

`crates/wallet-siwx` is the one implementation of wallet-signature verification on the platform. It has no HTTP, no database, no async runtime and no clock of its own.

- **The challenge.** `Challenge::new` makes a record with a domain, a URI, a CAIP-2 chain, the address in its canonical form, a 128-bit nonce from the operating
  system's random source, a statement, a request id and a five-minute lifetime. The caller passes the clock (`now`).
- **The text.** `Challenge::message` is the exact text the wallet signs, a Sign In With X (CAIP-122) profile of the EIP-4361 layout. The layout is versioned
  (`version`, now `1`) and pinned by a golden test: a change is a new version, never a silent change.
- **The check.** `verify_signature(&challenge, signature, now)` rebuilds the text from the stored record (the client supplies only the signature), checks the
  clock, and dispatches to the chain's adapter.
- **Chains.** `Chain` holds CAIP-2 ids (`sui:mainnet`, `sui:testnet`, `sui:devnet`). Each family is a `ChainAdapter`; adding Solana or an EVM chain is one new
  `Chain` variant, one adapter module and one match arm.
- **Sui.** Personal-message signatures with ed25519, secp256k1 and secp256r1, through the platform's shared verifier (`access-gate-gateway-core`). Multisig,
  zkLogin and passkey signatures are **refused**, not skipped (fail closed), with their own error.

### Use

Depend on it by git tag (the crate is not published to crates.io):

```toml
wallet-siwx = { git = "https://github.com/meddleware-org/wallet-oidc", tag = "v0.0.1" }
```

```rust
use time::OffsetDateTime;
use wallet_siwx::{Challenge, Chain, SuiNetwork, verify_signature};

// Start: make a challenge, store it by its request id, show `challenge.message()` to the wallet.
let now = OffsetDateTime::now_utc();
let challenge = Challenge::new(
    "login.example.org",
    "https://login.example.org/authorize",
    Chain::Sui(SuiNetwork::Mainnet),
    "0x2",
    "Sign in to Example.",
    "request-1",
    now,
)?;

// Finish: load the stored record, consume its nonce atomically, then check the wallet's signature.
verify_signature(&challenge, signature_from_the_wallet, OffsetDateTime::now_utc())?;
```

The caller owns three things the library deliberately does not: the clock, the store, and **single use**. Delete the stored challenge in the same step that
accepts it (an atomic delete-on-redeem), and compare a presented nonce with `Challenge::nonce_matches`, which takes constant time.

### API

| Item | What it is |
| --- | --- |
| `Chain`, `SuiNetwork` | CAIP-2 chain ids (`Display`, `FromStr`, serde as the id string); `account_id` gives the CAIP-10 account; `adapter` gives the chain's adapter |
| `Challenge` | The stored record (serde, camelCase JSON, RFC 3339 UTC timestamps) with `new`, `validate`, `message`, `account_id` and `nonce_matches` |
| `verify_signature(challenge, signature, now)` | Validates the record, checks expiry and not-before (30 seconds of skew), then verifies the signature |
| `ChainAdapter` | Object-safe trait: `canonical_address` and `verify` |
| `SuiAdapter` | The Sui implementation |
| `VerifyError` | `#[non_exhaustive]`; messages are safe to show and never contain the signature, address, nonce or text |
| `VALID_FOR`, `MAX_CLOCK_SKEW`, `MESSAGE_VERSION` | Five minutes, 30 seconds, `"1"` |
| `testing::TestWallet` (feature `testing`) | A software Sui wallet for ed25519, secp256k1 and secp256r1, for other crates' tests |

### Configuration

None: the library reads no environment variables and no files.

### Architecture

```text
Challenge::new ──> store ──> Challenge::message ──> wallet signs
                                                       │
store ──> verify_signature ──> validate ──> clock ──> ChainAdapter::verify ──> (Sui: access-gate-gateway-core::sig)
```

The message text and the error design are described in the module documentation of `crates/wallet-siwx/src/challenge.rs` and `error.rs`.

## Development

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo llvm-cov --workspace --locked --summary-only --fail-under-lines 90
cargo deny check
```

The tests are hermetic: no network, no database, no real wallet. [`CONTRIBUTING.md`](CONTRIBUTING.md) says how to propose a change.

## Operations and troubleshooting

Nothing is operated yet. When a sign-in fails, the error says only why (`expired`, `signature does not match`, `unsupported scheme`); by design it never carries the
address or the signature. A "signature does not match" for a wallet that does sign is almost always a difference in the text, so compare `Challenge::message()` with
what the wallet showed: the server rebuilds the text from its record and any difference in a single character fails.

## Open standards

| Standard | Status | Use |
| --- | --- | --- |
| CAIP-2 (chain ids) and CAIP-10 (account ids) | Final | `sui:testnet`, `sui:testnet:0x...` |
| CAIP-122 (Sign In With X) | **Review, not Final** | the signed text; relied on under a recorded decision: the layout is pinned, versioned and a profile of EIP-4361 (see [`docs/DESIGN.md`](docs/DESIGN.md)) |
| ERC-4361 (Sign-In With Ethereum) | Final | the layout the text follows |
| Sui personal-message intent signing | Sui's own specification | what the wallet signs for a Sui account |
| RFC 3339 | Standard | timestamps in the record and the text |

## Licence

[0BSD](LICENSE).
