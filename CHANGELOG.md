# Changelog

## [Unreleased]

## [0.0.4] - 2026-12-11

### Changed
- At an address's cap of open challenges the oldest is dropped and the new one issued, instead of answering `429`: a third party who knows an address can no longer lock its owner out (audit F1, FU-0267). The table-wide cap still refuses with `429 too_many_challenges`.
- The discovery document says `request_uri_parameter_supported: false` and `response_modes_supported: ["query"]`, which the OpenID Connect defaults would otherwise claim the opposite of (F2, FU-0268).
- The login page's CI audits its production dependencies with `mw-audit-gate` (F7, FU-0269).

## [0.0.3] - 2026-12-10

- `Cargo.lock`: `serde_json` 1.0.157 (RUSTSEC-2026-0649, 0650 and 0659: untrusted JSON could overflow the stack) and `serde` 1.0.230 (1.0.229 was yanked); `ecdsa` 0.17.1 (0.17.0 was yanked). No behaviour change.

## [0.0.2] - 2026-12-05

### Added
- The login page has a footer with the trading disclosure a company's website must show ("Meddleware is a trading name of Meddleware Ltd,
  registered in England and Wales, company no. 17599393. Registered office: 66 Paul Street, London EC2A 4NA.") and the contact address, as an
  `<address>`. The words come from `@meddleware/design-tokens` `notice.json` (now ^0.1.15) through `ui/src/footer.ts`, which only the build reads,
  so the page's script still names no external host.

## [0.0.1] - 2026-12-05
The container image and its release workflow:

- `Dockerfile`: a multi-stage build with every base image pinned by digest. Node (npm 11.20) builds `ui/dist`; a Rust stage with cargo-chef and `musl-gcc` builds `wallet-oidc` as a static `x86_64-` or `aarch64-unknown-linux-musl`
  binary (`--locked`, the release profile, and a check that it has no interpreter and no shared library); the runtime is `gcr.io/distroless/static-debian13:nonroot` with no shell, no libc and no OpenSSL, so the fixable openssl
  advisories that fail the `cc-debian13` images (FU-0227) do not apply. User 65532, `UI_DIR=/ui`, ports 8080 and 9090, `serve` by default, OCI labels. Runs with a read-only root file system and no capability.
- `about.toml`, `about.hbs`, `scripts/check-notices.sh`: third-party licence notices of the binary (cargo-about) and of the login page's production packages, shipped as `/THIRD_PARTY_LICENSES.txt`; CI fails when a crate or package is left out.
- `scripts/image-smoke.sh`: runs the image read-only with every capability dropped against a throwaway PostgreSQL with TLS (`migrate` twice, then `serve`) and checks `/healthz`, `/readyz`, discovery, the JWKS, `/authorize` with its
  security headers, the page's files under `/ui/assets/` and `/metrics`.
- CI: an `image` job in `rust-ci.yml` (Trivy configuration scan, licence notices, build, Trivy vulnerability scan, smoke test) and the SBOM gate; `.github/workflows/docker-publish.yml` publishes a multi-arch image to quay.io and
  Docker Hub on a `v*` tag after the CI workflows pass (Trivy scan, cosign keyless signature, SPDX and CycloneDX SBOMs, provenance); Dependabot watches the base images. `scripts/check-sbom.sh` and `check-index.sh` come from chain-payments-service.

Phase 3 of the wallet provider: the login page, `ui/` (`docs/DESIGN.md`, "Accessibility and copy"). The version stays 0.0.1 until the maintainer cuts a release.

- `ui/`: a Vite and TypeScript page, served by the provider at `/authorize` and `/ui/`. It finds Wallet Standard wallets that offer `standard:connect` and `sui:signPersonalMessage`, connects one on a first press,
  shows the exact message in a "What am I signing?" details element, and asks the wallet to sign on a second press; it posts `/challenge` and `/verify` and follows the provider's `redirect` only when it is on the
  `redirect_uri`'s origin. Every failure is said in plain words (declined, timed out, refused, unsupported wallet kind, network). No cookie, no browser storage, no third-party request, one script and one stylesheet.
- Tests: Vitest unit tests (parameters, redirect safety, the state machine, the session with every failure, the byte encoding, the copy, the view, wallets, API calls) and Playwright on Chromium, Firefox, WebKit and
  a Pixel 7 viewport against the built page, served with the provider's exact headers and a stub of the two endpoints: the happy path with the posted bodies, every failure, a hostile redirect refused, axe (WCAG 2.2 AA and
  AAA contrast, light and dark), the shared "stores nothing" check, no policy violation, keyboard-only use, 320 px and 200 % reflow.
- `crates/wallet-oidc/tests/ui_dist.rs`: the real router serving `ui/dist`; `scripts/check-csp-sync.sh`: the page's test policy equals the provider's.
- CI: `.github/workflows/ui-ci.yml` (lint, type-check, unit tests, build, `check:dist`, four browsers in Playwright's image), the Rust workflow builds the page first and requires it; Dependabot watches `/ui`.

Phase 2 of the wallet provider (`docs/DESIGN.md`): the OpenID Connect provider crate `wallet-oidc`. The version stays 0.0.1 until the maintainer cuts a release.

- `crates/wallet-oidc`: a library and the `wallet-oidc` binary (`serve`, `migrate`). Endpoints: discovery, `jwks.json`, `authorize`, `challenge`, `verify`, `token`, `healthz`, `readyz`, the static
  login page at `/ui/` (a 404 when its directory is absent) and `metrics` on a separate listener. Authorization code flow with PKCE `S256` only, exact redirect URIs, `iss` on every authorization response (RFC 9207),
  client authentication by `client_secret_basic` or `private_key_jwt` (ES256, replay-proof `jti`), ES256 ID tokens (`amr: ["swk"]`, `wallets` claim only with its scope), opaque random `sub` per (chain, address),
  an opaque access token that authorises nothing (brokers such as Keycloak require one). No cookie, no session, no refresh token, no userinfo.
- Configuration from the environment only, validated at start-up with messages that never repeat a value; the client registry is a JSON file of hashes and public keys.
- Storage behind a `Store` trait: an in-memory implementation and PostgreSQL (embedded migrations, schema `oidc`, an application role with DML rights only, `verify-full` TLS). Every spend of a challenge or a code is
  one atomic `DELETE ... RETURNING`; caps on outstanding challenges are exact under concurrency; expired rows are purged every minute and on use.
- Logs hold a request id, a route label, the status and a failure reason only. A test captures the logs of a full flow and asserts that no address, signature, code, token, assertion or secret appears.
- Tests: one behavioural suite run against both stores (PKCE, redirect exactness, replay and binding, expiry, both client authentication methods, the ID token, the subject, discovery, the JWKS, headers, uniform errors,
  concurrency), the store contract, configuration, the logs, the running server. `scripts/test-postgres.sh` starts a throwaway PostgreSQL with TLS. CI runs PostgreSQL and gates coverage at 90 % of lines.
- Documents: README, `docs/OPERATIONS.md` (database roles, key generation and rotation, client registration, purge, metrics), `.env.example`.


First version: phase 1 of the wallet provider (`docs/DESIGN.md`), the `wallet-siwx` library and the repository scaffold. No provider, login page or image yet.

- `wallet-siwx`: CAIP-2 chain ids and CAIP-10 account ids (`Chain`; Sui mainnet, testnet and devnet), the sign-in `Challenge` (128-bit nonce from the
  system random source, five-minute lifetime, the clock passed in), the versioned CAIP-122 message text (version 1, pinned by a golden test), the `ChainAdapter`
  trait and the Sui adapter (ed25519, secp256k1, secp256r1 personal-message signatures; multisig, zkLogin and passkey refused), and `verify_signature`, which
  rebuilds the text from the stored record. Extracted from Link in Bio's wallet sign-in and generalised: the challenge carries a CAIP-2 `chain` (not a bare
  `network`), a message `version` and a `requestId`, and the text gains a `Request ID` line, so records stored by Link in Bio need a migration when it switches over.
- A `testing` cargo feature with a software wallet for the three Sui key types (and the high-S twin of a signature) for other crates' tests.
- Repository scaffold: workspace lints (no `unsafe`, no `unwrap`, `expect`, `panic` or indexing outside tests; every item documented), `deny.toml`, Dependabot, and CI
  (fmt, clippy, tests, coverage floor of 90 %, cargo-deny, MSRV).
