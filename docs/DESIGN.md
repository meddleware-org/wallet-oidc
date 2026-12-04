# The wallet provider: a standalone OpenID Connect provider for wallet sign-in (design, 2026-11-20)

Status: **phases 1 to 4 built** (ADR-0016 accepted; FU-0192): the `wallet-siwx` library, the `wallet-oidc` provider crate (authorize, challenge, verify, token, discovery, JWKS, PostgreSQL storage; see the README and `docs/OPERATIONS.md`) and the login page (`ui/`, see `ui/README.md`: it shows the message before asking the wallet to sign, in two presses). The container image (phase 4: a static musl binary and the page on `distroless/static`, see the README) is built; the Link in Bio switch-over is a later phase. The maintainer's earlier `blockchain-oidc` prototype was read on 2026-11-20 and is **not**
used: this is a from-scratch design, as the maintainer allowed. Repository: `wallet-oidc` (new, 0BSD, Rust). Keycloak brokers to it through standard OpenID Connect identity-provider federation;
no Java code is written. Any other relying party can use it too.

## What `blockchain-oidc` is, and why it is not the base

A 370-line Go prototype (September to October 2025): a Solana-only login page, a nonce and code table in PostgreSQL, an RS256 ID token, a `/userinfo` endpoint. Findings from reading it:

| # | Finding | Consequence |
| --- | --- | --- |
| 1 | `/userinfo` parses the bearer JWT with `jwt.ParseString` and **never verifies the signature**: any forged token is accepted | authentication bypass; a blocker on its own |
| 2 | No client authentication (`// TODO validate client_secret`), no PKCE, no `nonce` in the ID token, redirect URI taken from the request and **not validated** | open redirect, code interception, replay |
| 3 | The "nonce" and the authorization code are `time.UnixNano()` strings: **predictable**; the nonce row is never deleted, so a signed message can be replayed until it expires; the code is not bound to the client or redirect URI | account takeover paths |
| 4 | The signed text is `nonce:<digits>`: no domain, no audience, no chain, no expiry, no statement | phishable: a signature made for one site works on another |
| 5 | The login page loads `@solana/web3.js` from **jsDelivr** (a third-party request) and uses inline script | breaks the no-third-party-request rule and any CSP |
| 6 | `sub` is the wallet address | address as subject (the contract forbids it: IDENTITY_CONTRACT.md section 2) |
| 7 | Solana only (Ed25519 through a Solana SDK); discovery omits response types, algorithms, `code_challenge_methods_supported`, `iss` support | not interoperable; Keycloak brokering would not work reliably |
| 8 | No tests; a development RSA public key in `keys.json`; the module path is `EnvironmentController/blockchain-oidc` | not releasable as it is |

What survives as an idea: a small standalone provider with a signed-message login step and a code exchange. Nothing else carries over.

## Design

**Shape.** A Rust service (`axum`, `sqlx` on the database tier, `verify-full`) plus a tiny static login page, both in the `wallet-oidc` repository:
- `crates/wallet-siwx`: the library. The challenge, the exact message text, and the **chain adapters**. It is the one implementation of wallet-signature verification on the platform.
- `crates/wallet-oidc`: the OpenID Connect provider (authorization, token, JWKS, discovery, back-channel logout is not needed: it holds no session).
- `ui/`: the login page (TypeScript, a frontend, on the design tokens, strict CSP, no CDN, no inline script), using the Wallet Standard directly (not the Vue adapter).

**Reuse.** Link in Bio already has Sui wallet sign-in in `crates/auth/src/wallet.rs` (a CAIP-122-style challenge, Sui personal-message verification of ed25519, secp256k1 and secp256r1 through `access-gate-gateway-core::sig`; multisig and
zkLogin refused, fail-closed). `wallet-siwx` is that code extracted and generalised; Link in Bio then depends on the crate instead of its own copy (FU-0192 step 5). One implementation.

**The message.** The text a wallet signs follows Sign In With X (**CAIP-122**) with the chain given as a CAIP-2 id and the account as CAIP-10: `domain` (the provider's host), `address`, a fixed `statement` that names the relying party and
what is being granted, `uri`, `version`, `chain-id`, a **random 128-bit nonce from the system's CSPRNG**, `issued-at`, `expiration-time` (5 minutes) and `request-id` (the authorization request). The server **rebuilds the text
from its own record** of the challenge; the client only supplies the signature. The domain binding stops a signature made for another site from working here.

**Chains** (each an adapter behind one trait; adding one never changes the identity model):

| Chain | Signature | Standard | When |
| --- | --- | --- | --- |
| Sui | personal-message signing, ed25519, secp256k1, secp256r1 | Sui personal message intent; CAIP-2 `sui:<network>` | first (the platform's chain; code exists) |
| Solana | ed25519 over the SIWS text | Sign-In With Solana (CAIP-122 profile) | second |
| EVM (externally owned accounts) | secp256k1 over the EIP-191 text | EIP-4361 (Sign-In With Ethereum, Final) | third |
| EVM contract accounts | EIP-1271 and EIP-6492 (both Final) | needs a chain read (an RPC call: a third-party or own-node request) | **on a trigger**: a contract-wallet user; the read goes to our own node or is refused (privacy and exit) |
| Bitcoin | BIP-322 generic signed message (Complete) | BIP-322 | on a trigger |

**Standards relied on, and one that is not final.** CAIP-2 and CAIP-10 (Final), ERC-4361, ERC-1271 and ERC-6492 (Final), BIP-322 (Complete). **CAIP-122 is in Review, not Final** (checked 2026-11-20): it is relied upon on a core path, so
under the RFC lens (B.RFC-2) this is a recorded decision: the message layout is pinned in `wallet-siwx` and versioned (`version` field and a crate version), it is a profile of the Final ERC-4361 layout that every
EVM wallet already signs, and a change to CAIP-122 is a new message version, never a silent change. Revisit when CAIP-122 is Final.

**The OpenID Connect surface** (what Keycloak's brokering needs, and what any relying party can use): Discovery (`/.well-known/openid-configuration`: `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri`,
`response_types_supported: [code]`, `code_challenge_methods_supported: [S256]`, `authorization_response_iss_parameter_supported: true`, `id_token_signing_alg_values_supported: [ES256]`, `token_endpoint_auth_methods_supported`);
authorization code with **PKCE S256 required**, **exact** registered redirect URIs, `state` and `nonce` carried into the ID token, **`iss` in the authorization response (RFC 9207)**, codes of 256 random bits, single use (atomic delete-on-redeem),
bound to the client, redirect URI and challenge, valid 60 seconds; the token endpoint authenticates the client with `private_key_jwt` (RFC 7523) or `client_secret_basic`; the ID token is ES256 with `iss`, `aud`, `sub`, `iat`, `exp`,
`nonce`, `auth_time`, `amr` (the key type) and `acr`; no refresh tokens, no access token for any API (there is no userinfo: one fewer endpoint, and nothing to forge).

**The subject.** `sub` is an **opaque, random identifier** minted the first time a wallet signs in and stored with the (chain, address) pair; the address is a claim (`wallets`: `[{chain, address}]`, CAIP-10) issued only to a client that
asks for the `wallets` scope. Keycloak maps the verified `sub` to its own user through first-broker-login; linking a second wallet to one person is Keycloak's account linking, not this service's job.

**Privacy and safety.** No third-party request (the login page is a static bundle served by the service); strict CSP (`default-src 'self'`), no cookie and no browser storage before the person presses "Sign in with your wallet" (the page keeps the
authorization request in the URL); nothing logged but a request id and a failure reason (no address, no signature); rate limits per IP at the ingress; nonces and codes purged on expiry; the signing key (ES256) is held as a mounted secret, with
its public half published at `jwks_uri` and a rotation procedure (two keys overlap). The database holds nonces, codes (hashed), the wallet-to-`sub` table; the record of processing (draft 07, Part 1) gets a row for the wallet table as personal data (a pseudonymous identifier).

**Accessibility and copy.** One page: a heading, a native list of detected wallets (Wallet Standard), a native button per wallet, status text in a live region, errors that say what happened and what to do next; the fleet's a11y, storage and CSP checks apply; wording
goes through the copy standard.

## Tests first (hermetic, in the repository)

Per chain: the signature vectors (valid, wrong address, wrong chain id, wrong domain, wrong nonce, expired, a tampered statement, a signature from another message); the multisig and zkLogin refusals for Sui; the EIP-4361 and SIWS parsing round trips.
Provider: PKCE (missing, wrong verifier, `plain` refused), redirect exactness (a prefix or a different port refused), code replay and double redemption (the second fails), code bound to the wrong client, `state` and `nonce` echo, `iss` on the response,
`private_key_jwt` accepted and a wrong key refused, ID token claims and `typ`, discovery fields. **Brokering test:** the contract suite (FU-0190) and a Keycloak run in the hermetic harness federate to the provider end to end, with a test wallet signing
a Sui message, and the resulting Keycloak user has the stable `sub` mapping and no wallet address as its subject.

## Decisions for the maintainer

None open. (Language: Rust, per the backend rule. Repository: `wallet-oidc`, created when stage 8 starts. The old prototype stays where it is; nothing is copied from it.)
