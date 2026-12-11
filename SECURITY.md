# Security Policy

## Scope

- The `wallet-siwx` library in this repository (the signed text and the signature checks), from `main` and its release tags.
- The `wallet-oidc` provider service (`crates/wallet-oidc`) and its login page (`ui/`): the challenge and verify endpoints, the authorization and token endpoints, the keys, the stores, the migrations and the sessions it makes.
- The container image at `quay.io/meddleware-org/wallet-oidc` and `docker.io/meddleware/wallet-oidc`: issues arising from the base image or the build.

Out of scope: wallets, full nodes, the identity provider that brokers to this one (Keycloak), and the relying parties that use the provider (their own policies).

## Security model

1. **The server rebuilds the signed text.** The client supplies only a signature; the text comes from the server's own challenge record, so a signature is valid
   only for exactly one domain, chain, address, nonce, statement, request and lifetime. A record is validated before it is signed against (no line breaks that
   could forge a field, a lifetime of at most five minutes, a known message version).
2. **Fail closed.** Any doubt is a refusal: a malformed signature, an unknown scheme, a non-canonical address or an expired challenge. Sui multisig, zkLogin and
   passkey signatures are refused by name, never accepted. High-S ECDSA signatures are refused, as on-chain.
3. **Nonces** are 128 random bits from the operating system's random source, single use. The library compares a presented nonce in constant time; the caller's store
   must consume the nonce atomically on success, so one signature cannot be used twice.
4. **No clock of its own.** The caller passes `now`; a challenge is expired at its expiry instant, and one issued more than 30 seconds in the future is refused.
5. **Errors say nothing sensitive.** No error contains the signature, the address, the nonce or the text; each has a short message safe to show a person.
6. **The code** is Rust with `unsafe` forbidden and `unwrap`, `expect`, `panic` and indexing denied outside tests. Dependencies are pinned exactly and checked by
   `cargo deny` (advisories, licences, bans, sources; yanked crates fail the build). No telemetry.

## Supported versions

The latest release tag. Older tags are not patched.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting on this repository. Please do not open a public issue. Expect an acknowledgement within a week.

## Disclosure

Coordinated: a fixed release is made first; the report and the fix are then described in `CHANGELOG.md`.
