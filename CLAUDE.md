# CLAUDE.md — wallet-oidc

An OpenID Connect provider for wallet sign-in (stage 8 of the platform's identity migration): a person signs a message with a wallet and a relying party, usually
Keycloak through identity-provider federation, gets a standard ID token with an opaque `sub`. The design is [docs/DESIGN.md](docs/DESIGN.md) (a copy of the workspace's
`docs/auth/WALLET_PROVIDER.md`). **Phases 1 to 4 are built: the library `wallet-siwx`, the provider crate `wallet-oidc`, the login page `ui/` and the container image** (library plus the `wallet-oidc` binary with `serve` and `migrate`; a Vite and TypeScript page).
The Link in Bio switch-over (FU-0192 step 5) is a later phase. Usage: [README.md](README.md); operating it: [docs/OPERATIONS.md](docs/OPERATIONS.md).

## Layout

- `Cargo.toml`: the workspace (members: `crates/wallet-siwx`, `crates/wallet-oidc`), exact `=` pins, the shared lint set.
- `crates/wallet-siwx/src/lib.rs`: the crate docs and `verify_signature`.
- `crates/wallet-siwx/src/challenge.rs`: `Challenge`, the pinned message layout (version 1), validation, the nonce.
- `crates/wallet-siwx/src/chain.rs`: `Chain` and `SuiNetwork` (CAIP-2 and CAIP-10); the one place that lists chains.
- `crates/wallet-siwx/src/adapter.rs`: the `ChainAdapter` trait. `sui.rs`: the Sui adapter. `error.rs`: `VerifyError`. `timestamp.rs`: the RFC 3339 serde form.
- `crates/wallet-siwx/src/testing.rs`: the software wallet, behind the `testing` feature.
- `crates/wallet-siwx/tests/`: `challenge.rs` (text, record, JSON, chain ids), `verify.rs` (signatures and the clock), `common/mod.rs` (fixtures).
- `crates/wallet-oidc/src/`: `config.rs` (environment, validated), `clients.rs` (the registry), `keys.rs` (ES256 key, JWKS, kid), `database.rs` (verify-full settings), `authz.rs` (the one validation of an
  authorization request), `routes/` (`authorize`, `signin` = challenge and verify, `meta` = discovery, JWKS, health, metrics router, `ui` = login page and static files), `token.rs` (token endpoint, both client
  authentication methods), `idtoken.rs` (claims), `middleware.rs` (request id, headers, uniform errors, the request log), `error.rs`, `store/` (`Store` trait, `memory.rs`, `postgres.rs`), `server.rs` (listeners,
  purge, shutdown, the two commands), `app.rs` (state, clock, metrics, discovery), `crypto.rs`, `main.rs`.
- `crates/wallet-oidc/migrations/`: the sqlx migrations (schema `oidc`). `crates/wallet-oidc/tests/`: `provider.rs` (the behavioural suite, both stores), `store_contract.rs`, `config.rs`, `logging.rs`, `server.rs`,
  `common/mod.rs` (the harness: real router, generated keys, a movable clock).
- `ui/`: the login page (own `package.json`, `"private": true`, no `meddleware` section so `mw-sync` leaves this repository's `.github` alone). `src/flow.ts` (pure state machine), `session.ts` (wallet, provider and
  redirect behind an injected `Env`), `params.ts` (request, `/challenge` body, `safeRedirect`), `wallets.ts` (Wallet Standard), `view.ts` + `style.css` (native elements, `textContent` only), `copy.ts` (every
  string), `main.ts`; `tests/` (Vitest), `e2e/` (Playwright: `server.ts` is the provider's headers and routes, `fixtures/stub.ts` the two endpoints, `fixtures/wallet.ts` a mock Wallet Standard wallet,
  `fixtures/csp.txt` the provider's policy), `scripts/check-dist.mjs`. See [ui/README.md](ui/README.md).
- `crates/wallet-oidc/tests/ui_dist.rs`: serves `ui/dist` through the real router (skips without a build; `REQUIRE_UI_DIST=1` makes that a failure). `scripts/check-csp-sync.sh`: the page's test policy equals `middleware.rs`.
- `scripts/test-postgres.sh`: a throwaway PostgreSQL 18 with TLS for the tests (CI and local). `.env.example`: every environment variable.
- `Dockerfile`, `.dockerignore`: the release image (Node builds `ui/dist`; cargo-chef and `musl-gcc` build a static `x86_64`/`aarch64-unknown-linux-musl` binary; the runtime is `gcr.io/distroless/static-debian13:nonroot`,
  user 65532, `UI_DIR=/ui`, `serve` by default). `about.toml` + `about.hbs`: the cargo-about licence notices. `scripts/image-smoke.sh`: runs the image read-only with no capability against a throwaway PostgreSQL and checks the endpoints
  and the page. `scripts/check-notices.sh`: the notices file lists every linked crate and every production package of the page. `scripts/check-sbom.sh`, `check-index.sh` (+ `scripts/tests/`): the release's SBOM and multi-arch index gates.
- `deny.toml`, `.github/` (CI, the release `docker-publish.yml` and Dependabot), `docs/DESIGN.md`, `docs/OPERATIONS.md`.

## Commands

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
bash scripts/test-postgres.sh start && . "${TMPDIR:-/tmp}/wallet-oidc-test-pg/env.sh"   # the PostgreSQL half (TEST_DATABASE_URL, REQUIRE_TEST_DATABASE=1); DOCKER=podman works
cargo test --workspace --locked
cargo llvm-cov --workspace --locked --summary-only --fail-under-lines 90
cargo deny check
bash scripts/test-postgres.sh stop
node scripts/check-docs.mjs --check wallet-oidc     # from the workspace repository: the documentation gate
# the login page (Node 22.18+; npm 11.20 wrote the lock file):
( cd ui && npm ci && npm run lint && npm run type-check && npm test && npm run build && npm run check:dist )
( cd ui && npx playwright install chromium firefox webkit && E2E_BROWSERS=all npm run test:e2e )   # chromium, firefox, webkit, mobile-chrome
bash scripts/check-csp-sync.sh                      # the page's test policy equals the provider's
# the image (podman or docker; the first build compiles every crate, several minutes):
podman build --tag wallet-oidc:dev . && bash scripts/image-smoke.sh wallet-oidc:dev
podman build --target notices --tag wallet-oidc:notices . && podman run --rm wallet-oidc:notices cat /out/THIRD_PARTY_LICENSES.txt > /tmp/notices.txt && bash scripts/check-notices.sh /tmp/notices.txt
```

## Conventions and hard rules

- **Image rules (phase 4).** The binary is static musl on `distroless/static`: no OpenSSL, libc or shell, so FU-0227 (the `cc-debian13` openssl advisories) does not apply. Keep it that way: a dependency that needs a system library
  (native TLS, `libpq`) must not be added. Every base image is pinned by digest (tag and digest move together); the build fails if the binary is dynamic. The container writes nothing (read-only root, no capability): a new feature must not need a writable path.
  The release publishes with `docker-publish.yml` on a `v*` tag (quay.io and Docker Hub, Trivy scan before the cosign signature); the repository variables `QUAY_NAMESPACE` and `DOCKERHUB_NAMESPACE` and the secrets `QUAY_USERNAME`/`QUAY_TOKEN`,
  `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` (and the optional `PRIVATE_REGISTRY_*`) are the fleet's. `EXPOSE` names the metrics port 9090 (the provider's default), not an exporter port of another service.

- **The server rebuilds the text.** `verify_signature` takes the stored `Challenge` and only a signature; never accept message text from a client.
- **The message layout is versioned.** The golden test `message_is_pinned` (`tests/challenge.rs`) fixes the bytes of version 1. A layout change is a new `version` (a new
  constant, a new branch in `message`, a new golden test), never an edit of version 1. CAIP-122 is still in Review (RFC lens, B.RFC-2), which is why it is pinned.
- **Fail closed.** Every check returns an error on doubt. Multisig, zkLogin and passkey Sui signatures are refused by name (`UnsupportedScheme`); high-S ECDSA is refused.
- **No clock, no store, no network in `wallet-siwx`.** The caller passes `now`, stores the record, and consumes the nonce atomically; the library compares nonces only in constant time (`nonce_matches`).
- **Errors never carry secrets.** No signature, address, nonce or text in any `VerifyError` or in anything logged about one.
- **No `unsafe`; no `unwrap`, `expect`, `panic` or indexing outside tests** (workspace lints). Test files carry an `allow` with the reason at the top.
- **Adding a chain** is additive: a `Chain` variant (and its `FromStr`, `Display` parts), an adapter module implementing `ChainAdapter`, an arm in `Chain::adapter`, the test vectors the design lists
  (valid, wrong address, wrong chain id, wrong domain, wrong nonce, expired, tampered statement, another message), and its family name for the text header.
- **Provider rules (phase 2).** No cookie and no server-side session ever (the request lives in the URL). `/authorize` and `/challenge` share `authz::validate`, so they cannot disagree. An untrusted client or redirect URI is an
  error page, never a redirect; every other authorization error redirects with `iss` (RFC 9207). PKCE `S256` is required and nothing else is accepted. A challenge and a code are spent by one atomic `DELETE ... RETURNING`
  (`Store::take_*`), before the checks, so a failed signature or verifier also spends them. Client authentication comes before the code is touched, and a client may use only its registered method. Nothing secret reaches a
  log, a metric or an error body: log only fixed words (`FailureReason`), never request values; the log-capture test (`tests/logging.rs`) must stay green. Every time comes from `App::clock`, every store method takes `now`.
  The access token is opaque, unstored and authorises nothing (Keycloak insists on one). Rate limits belong to the ingress.
- **Login page rules (phase 3).** The page must satisfy the provider's policy (`script-src 'self'; style-src 'self'`): one external script and one external stylesheet, never an inline script, style or style attribute, and
  no third-party request (`npm run check:dist`). It stores nothing (no cookie, `localStorage`, `sessionStorage`, IndexedDB; ESLint forbids them in `src/`), logs nothing (`no-console`), builds DOM with `textContent` only,
  and keeps every string in `src/copy.ts`. Connecting and signing are two presses, and the message is shown before the wallet is asked. The page posts exactly the members `/challenge` and `/verify` accept
  (`deny_unknown_fields`) and navigates only to a `redirect` on the origin of `redirect_uri`. If `CONTENT_SECURITY_POLICY` in `middleware.rs` changes, update `ui/e2e/fixtures/csp.txt` (three checks fail until you do).
- **Backend code is Rust (or Go), never JS/TS**; the login page is a TypeScript frontend (frontends are allowed). Everything is 0BSD; no telemetry.
- Versions: patch-only bumps until the platform's mainnet launch. Commit messages: one short line, no body, no trailer.

## Documentation rules (workspace documentation standard, D144)

Every file has a `//!` header and every item a `///` doc comment, private items included; line comments say why. `missing_docs` and `clippy::missing_docs_in_private_items` are `deny`
in the workspace lints, so clippy fails the build on a gap. `node scripts/check-docs.mjs --report wallet-oidc` (in the workspace repository) is the gate. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Gotchas

- The PostgreSQL half of the tests is skipped (and says `SKIPPED`) without `TEST_DATABASE_URL`; CI sets `REQUIRE_TEST_DATABASE=1`. Each test creates its own database in the throwaway server, so they run in parallel; a released
  migration is never edited (sqlx checksums it). The DML-only role test (`store_contract.rs`) is the proof that `serve` needs no DDL.
- Do not hold a `watch::Receiver::wait_for` guard across an await in a spawned future (it is not `Send`); `server.rs::stopped` exists for that.
- `kid` is the RFC 7638 thumbprint itself (`base64url(SHA-256(canonical JWK))`), the same value any tool computes from the public key (commands in `docs/OPERATIONS.md`).
- Redirect URIs are registered without a query or fragment, and compared as strings; the redirect the provider builds appends `?code=...` to the registered string.
- The in-memory store is for tests and trials only; `serve` always uses PostgreSQL.
- The login page's browser tests use `bypassCSP` in `ui/e2e/a11y.spec.ts` only, because the fleet's 200 % text check injects an inline style; every other spec runs under the real policy and fails on a violation.
- Playwright stays on the 1.64 family (1.65.x crashes Firefox after an axe scan, D147/FU-0152); the e2e port 4301 is not yet in `frontend-config/ports.json`.
- The message the page shows contains the full address (it is the text being signed); everywhere else the page shows the short form.

- `access-gate-gateway-core::sig` returns only `bool`; the adapter parses the signature first so malformed, unsupported and mismatched are different errors. Keep the two in step if the pin moves (`=0.0.33`, the version Link in Bio uses).
- The crate's own tests need the `testing` feature; the dev-dependency on itself turns it on for `cargo test`, so no flag is needed. Another crate must enable `wallet-siwx/testing` itself.
- ring's `constant_time` module is deprecated, so the nonce comparison uses `subtle`.
- A `Challenge` stored by Link in Bio's earlier code has `network` and no `chain`, `version` or `requestId`; it does not read as a `Challenge` here (migration is part of the switch-over phase).
- Timestamps in the text have whole seconds; the record keeps the fraction, and the expiry check uses the full instant.

## Related

- [docs/DESIGN.md](docs/DESIGN.md): the design, the chains table and the tests the provider phase adds.
- Workspace: ADR-0016 (auth layer), FU-0192 (this repository), `docs/auth/IDP_MIGRATION.md`, `docs/auth/WALLET_PROVIDER.md` (the source of the design copy).
- The code this was extracted from: `crates/auth/src/wallet.rs` in `link-in-bio-service`.
