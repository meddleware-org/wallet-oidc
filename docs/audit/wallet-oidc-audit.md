# Security Audit — `wallet-oidc`

**Classification:** Internal security review (first pass; the external review is informational under ADR-0009, gate G4 is not a launch gate)
**Project:** wallet-oidc  (an OpenID Connect provider for wallet sign-in: a person signs a server-built message with a Sui wallet and a relying party, usually
  Keycloak through identity-provider federation, gets an ES256 ID token with an opaque `sub`. The library `wallet-siwx`, the provider `wallet-oidc`, the login page
  in `ui/`, a static musl image, PostgreSQL schema `oidc`)
**Project type:** Rust service (two crates) + container image + TypeScript login page served by the provider
**Template:** AUDIT_TEMPLATE.md (2026-11-01) + AUDIT_TEMPLATE_RUST.md (2026-10-08) + AUDIT_TEMPLATE_AUTH.md (2026-10-08) + AUDIT_TEMPLATE_PRIV.md (2026-11-20) +
  AUDIT_TEMPLATE_IMG.md (2026-10-08) + AUDIT_TEMPLATE_DB.md (2026-10-25) + AUDIT_TEMPLATE_SUI_CLIENT.md (2026-10-08, the signature-verification rows only) +
  AUDIT_TEMPLATE_RFC.md (2026-11-19) + AUDIT_TEMPLATE_IOP.md (2026-11-19) + AUDIT_TEMPLATE_CONF.md (2026-11-26) + AUDIT_TEMPLATE_DOCS.md (2026-11-20) +
  AUDIT_TEMPLATE_TS.md (2026-11-01, ui/ only) + AUDIT_TEMPLATE_A11Y.md (2026-11-01, ui/ only).
  Not triggered: VUE (the page is vanilla TypeScript, no Vue); SITE (not a documentation site); PROXY (nothing is forwarded); SEAL, WAL, CF, SUI and OPS (no Seal,
  Walrus, Worker, Move or real-chain code; the provider reads no chain and builds no transaction, so the SUI_CLIENT rows are the signature rows only); GO; HOST and
  PLATFORM (the Deployment is cited from the workspace manifests and belongs to `docs/audit/workspace-platform-audit.md`).
**Deployment status:** `0.0.2` released 2026-12-05 (`v0.0.1` was the first image); `config/images.yaml` pins `quay.io/meddleware-org/wallet-oidc:0.0.2`
  `sha256:349f9203…`, the `auth` overlay names the same digest. Two replicas at `wallet.meddleware.co.uk`, `CHAINS=sui:testnet`, Keycloak federates to it as provider
  `wallet` (stage 8, live 2026-12-05). `main` is `26f0e5c`, one style commit after the tag. Live cluster state was not read for this pass.
**Review date:** 2026-12-10
**Reviewer:** Internal review
**Severity ceiling:** High — the provider vouches that someone controls a wallet; a flaw in the signed text, the code exchange or the key would let someone sign in as
  another wallet, and the token reaches Keycloak. Realised ceiling at this pass: **Medium** (F3, a privacy-record and erasure gap); no authentication flaw was found.
**Status:** first-pass baseline (2026-12-10); F1, F2 and F7 RESOLVED 2026-12-11 (0.0.4); F6 OPEN with a proposed follow-up, two DEFERRED to open follow-ups, two ADJUDICATED, five Positive

**Toolchain:** `rust-version = "1.94"`, edition 2024   **Crates published:** no (`publish = false`)
**Runtime:** tokio multi-thread, axum 0.8.9 (http1), sqlx 0.9.1 on rustls/ring, ring 0.17.14; `panic = "abort"`, `unsafe_code = "forbid"`
**Auth role(s):** OpenID Connect provider (authorization endpoint, token issuer, ES256 signer); verifier of wallet signatures and of client assertions (`private_key_jwt`)
**Identity provider:** it is one; the relying party is Keycloak (client `keycloak`, `client_secret_basic`, PKCE S256)
**Token formats:** ES256 ID token (`typ` JWT, `kid` = RFC 7638 thumbprint, 300 s); an opaque 256-bit access token that is not stored and authorises nothing (`token.rs:236-247`)
**Signing / client credentials:** ES256 key `SIGNING_KEY_FILE` (Secret `wallet-oidc-keys`, mode 0440), optional previous public key; the registry `CLIENTS_FILE` holds only a SHA-256 of
  each client secret or public JWKs; the database URL (Secret `wallet-oidc-app-db`)
**Authorization model:** none (it authenticates a key); clients are a static registry with exact redirect URIs and per-client scopes
**Database:** PostgreSQL on the shared tier, database `wallet_oidc`, schema `oidc`
**Roles:** `wallet_oidc_owner` (DDL, the `migrate` Job, 2 connections) and `wallet_oidc_app` (DML only, `serve`, 12 connections, 10 s statements, 30 s idle in transaction)
  (`k8s/clusters/meddleware-org/database/services.conf:97-100`)
**Migrations:** sqlx `migrate!` embedded, checksummed (`migrations/0001_init.sql`), run by the suspended `wallet-oidc-migrate` CronJob template
**Data classes:** public: none; internal: challenges, codes (hashed), assertion ids (minutes); personal (pseudonymous): `oidc.wallets` (chain, address, `sub`), permanent
**Backups:** `wallet_oidc` is in `services.conf`, so the platform dump and restore drill cover it (drill result not read; FU-0194, FU-0027)
**Images / base:** `quay.io/meddleware-org/wallet-oidc` (Docker Hub mirror), `0.0.1`, `0.0.2`; `node:26-slim@sha256:0266f6c9…` (page), `rust:1-slim@sha256:391b75c3…` (build),
  `gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87…` (runtime), all by digest
**Runtime user / FS:** 65532; read-only root, no writable mount (`k8s/base/auth/wallet-oidc/deployment.yaml`)   **Deployed by:** `k8s/base/auth/wallet-oidc/` + the `auth` overlay, digest from `config/images.yaml`
**Build args:** `VERSION`, `VENDOR`, `DESCRIPTION`, `SOURCE_URL`, `DOCUMENTATION_URL`, `IMAGE_URL` (labels only)
**Support promise / accessibility gates (ui/):** `browserslist` from `@meddleware/frontend-config`; axe AA with AAA contrast **gated** on seven states, plus reflow, 200 % text, forced colours, reduced motion and keyboard, in
  Chromium, Firefox, WebKit and a Pixel 7 profile (`ui/e2e/a11y.spec.ts`); known exceptions: `bypassCSP` in that one spec only (documented there)

**Front matter (DOCS, RFC, IOP, PRIV, CONF):**

| Field | Value |
| --- | --- |
| Documentation status | `check-docs.mjs --report wallet-oidc` (read-only, 2026-12-10): 118 files, 111 measured, 111 meet the thresholds, header and declaration docs 100 %, 0 TODOs, 0 broken links |
| Required documents | README, CHANGELOG, CONTRIBUTING, LICENSE (0BSD), CLAUDE.md, AGENTS.md present; SECURITY.md present but its scope is stale (F6) |
| Standards spoken | OpenID Connect Core and Discovery; RFC 6749, 7636, 7523, 7517, 7518, 7638, 8176, 9207, 3339; CAIP-2, CAIP-10, CAIP-122 (in Review, a recorded decision); Sui personal-message intent; Wallet Standard; CSP |
| Deviations | discovery omits two defaulted members (F2); `/challenge` and `/verify` errors are `{"error": code}`, not RFC 9457 (F5); `acr` is the private value `urn:meddleware:wallet`; `amr` is always `swk` |
| Drafts relied on | CAIP-122 (Review): the layout is pinned and versioned (`message_is_pinned`); a change is a new `version` |
| Data a person can take away | none self-served; `oidc.wallets` is the only mapping and has no export or deletion path (F3) |
| Personal data | `oidc.wallets` (chain, address, `sub`) permanent; challenges (address, 5 min), codes (hash, 60 s); no cookie, no log of an address |
| Browser storage / other hosts | none; the page keeps the request in the URL; no request to any host but the provider (`check:dist`, e2e storage spec) |
| Configuration surface | `ISSUER`, `LOGIN_DOMAIN`, `CHAINS`, `SIGNING_KEY_FILE`, `PREVIOUS_SIGNING_PUBLIC_KEY_FILE`, `CLIENTS_FILE`, `UI_DIR`, `MAX_CHALLENGES_PER_ADDRESS`, `MAX_CHALLENGES_GLOBAL`, `LISTEN`, `METRICS_LISTEN`, `DATABASE_URL`, `DB_POOL_SIZE`, `ALLOW_INSECURE_HTTP`, `ALLOW_INSECURE_DATABASE`, `RUST_LOG`; all in the README and `.env.example` |
| Echo check | `crates/wallet-oidc/tests/config.rs` and the error enums: messages name a variable or a rule, never a value (`config.rs`, `database.rs:11-21`, `clients.rs:20-29`); `tests/logging.rs` captures a full flow |

---

## Executive summary

`wallet-oidc` is a careful provider. The server builds the text the wallet signs from its own record and the client sends only a signature (`signin.rs:213`, `check_signature`);
the layout is versioned and pinned by a golden test. A challenge and a code are each spent by one atomic `DELETE … RETURNING` before any check, PKCE `S256` is the only method,
redirect URIs match exactly, an unknown client or redirect is an error page and never a redirect, `iss` is on every authorization response, client authentication comes before
the code is touched, an assertion id is recorded only after its signature verified, and nothing sets a cookie or logs an address. Sui multisig, zkLogin and passkey signatures
are refused by name and high-S signatures are refused. The image is a static musl binary on `distroless/static`, every base by digest, signed and attested; the application
database role has DML only.

What was found is at the edges:

- **F3 (Medium):** `oidc.wallets` is permanent with no deletion or export path, and the processing record has no row for it (its own design promised one).
- **F1:** the per-address challenge cap refuses instead of evicting, so anyone who knows an address can keep that wallet from signing in (and a few IPs can fill the global cap).
- **F2:** discovery omits `request_uri_parameter_supported` and `response_modes_supported`, whose defaults say the opposite of what the provider does.
- **F6, F7:** `SECURITY.md` still scopes only the library, and the login page's production dependencies have no advisory gate in CI.

**Read:** every Rust source and test file of the provider and library, the migration, the login page's source and specs, Dockerfile, the three workflows, the manifests, the design and operations
documents, the workspace brokering test (read). **Run (2026-12-10, a scratch target directory, offline):** `cargo test --workspace --locked` (171 passed; the PostgreSQL half skipped, see C.1),
`cargo clippy --workspace --all-targets --locked -- -D warnings` (clean), `cargo fmt --check` (clean), `cargo deny --offline check` (advisories, bans, licenses, sources ok, from the locally cached advisory
database), `vitest run` in `ui/` (182 passed), `tsc --noEmit` and `eslint .` (clean), `check-docs.mjs --report`. **Not run:** the PostgreSQL tests, Playwright, the image build and smoke, the
brokering test, `npm audit` (network), anything against the cluster.

**Dispositions (13 findings):** RESOLVED 3 (F1, F2, F7; 2026-12-11) · DEFERRED 2 (F3, F5) · OPEN 1 (F6) · ADJUDICATED 2 (F4, F8) · Positive 5 (F9 to F13). **Counts by severity:** Medium 1 · Low 5 · Info 2 · Positive 5.

## Threat model / trust boundaries

| Actor | Holds / proves | Can do | Bounded by |
| --- | --- | --- | --- |
| A person with a wallet | a Sui key | get an ID token for their own `sub` | the signature over the server-built text, single use, 5 minutes, domain-bound |
| Anyone on the internet | nothing | request challenges for any public address, call `/authorize`, `/token` | PKCE, exact redirects, client authentication; ingress 10 requests a second per IP (burst 30); caps (F1) |
| A phisher with a signed text | a victim's signature on a real text | replay it in their own session | the text is bound to this domain and client statement, not to the asking page (F4); a wallet user holds no authority |
| Relying party (Keycloak) | the client secret (or a key) | redeem codes, receive ID tokens | registered method and redirect; code bound to client, redirect and PKCE |
| Another pod in `auth` | network reach | call the public port | same-namespace allow until Ory retires (accounts F10) |
| Database operator | the DB | read `oidc.wallets`, challenges | `verify-full`, DML-only role; F3 |
| Upstream crates, base images | code | everything in the process | exact `=` pins, `cargo deny`, digest pins, Trivy |
| The signing key holder | the ES256 key | forge ID tokens | mounted Secret, two-key rotation, one replica set |

### Identity and credential matrix (AUTH lens)

| Credential | Holder | Confers | Compromise impact | Rotation / revocation |
| --- | --- | --- | --- | --- |
| ES256 signing key | Secret `wallet-oidc-keys` | forge any ID token Keycloak accepts | sign in as any wallet user (no roles) | overlap rotation (`OPERATIONS.md`); on compromise drop the old key, no overlap |
| Client secret (`keycloak`) | Keycloak's Secret; the provider holds SHA-256 | redeem a code as Keycloak | needs a code (60 s, PKCE) too | rotate both together; `private_key_jwt` for a gapless rotation |
| Authorization code | the browser, 60 s | one redemption | needs the client credentials and the PKCE verifier | single use, hashed at rest |
| Application DB role | Secret `wallet-oidc-app-db` | DML on `oidc` | read or edit wallets and subs | rotate via `new-service-db-secret.sh` |

## Severity scale

Critical / High / Medium / Low / Info / Positive (unchanged across the corpus).

## Scope

**In scope (`main` = `26f0e5c`):** `crates/wallet-siwx/**`, `crates/wallet-oidc/**` (source, migration, tests), `ui/**`, `Dockerfile`, `.dockerignore`, `Cargo.toml`, `Cargo.lock`, `deny.toml`, `about.*`, `scripts/**`,
`.github/**`, `README.md`, `CLAUDE.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/DESIGN.md`, `docs/OPERATIONS.md`, `.env.example`. **Read for context:** `k8s/base/auth/wallet-oidc/*`, `services.conf`, ADR-0016 stage 8,
`docs/auth/WALLET_PROVIDER.md`, `integrations/wallet-brokering/`, `repos/accounts/realm/identity-providers/wallet.json`, draft 07, the storage ledger. **Out of scope:** `access-gate-gateway-core::sig` (the verifier
this calls, audited with the gateway; read for the rules cited below), Keycloak, the cluster, the live service.

| Command (2026-12-10) | Result |
| --- | --- |
| `cargo test --workspace --locked --offline` | **171 passed**, 0 failed (wallet-oidc lib 34, main 1, config 4, logging 1, provider 68, server 3, store_contract 24, ui_dist 4; wallet-siwx challenge 13, verify 18; 1 doctest); the PostgreSQL variants returned at once with `SKIPPED: no TEST_DATABASE_URL` |
| `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`; `cargo fmt --check` | clean |
| `cargo deny --offline check` | advisories ok, bans ok, licenses ok, sources ok (cached advisory database; its date not read) |
| `npx vitest run` (ui/) | 9 files, **182 passed** |
| `npx tsc --noEmit`; `npx eslint .` (ui/) | clean |
| `node scripts/check-docs.mjs --report wallet-oidc` | 111 of 111 measured files meet the thresholds |
| PostgreSQL tests, Playwright, image build and smoke, `integrations/wallet-brokering`, `npm audit` | **not run** (no database, browser, container or network in this pass) |

## Findings

### F1 — The challenge caps refuse instead of evicting: a wallet can be locked out by anyone
**Severity:** Low   **Disposition:** RESOLVED 2026-12-11 (wallet-oidc 0.0.4, FU-0267)
**Where:** `crates/wallet-oidc/src/routes/signin.rs:94-150` (`issue_challenge`), `store/postgres.rs:120-186` (`add_challenge`), `config.rs:20-24`; tests `provider.rs:356,362`, `store_contract.rs:112`.
**Issue:** `/challenge` is unauthenticated and the address is the caller's choice (public chain data). `add_challenge` counts the address's unexpired challenges and, at 5, answers `429
too_many_challenges` (`AddressFull`); at 10,000 unexpired in total it refuses everyone (`GlobalFull`). Challenges live 5 minutes and are removed only by `/verify`, the purge or that address's next request,
so five requests every five minutes keep an address at its cap. The tests assert the refusal, not an eviction. One global advisory lock also serialises every insert.
**Impact:** anyone can deny the wallet sign-in of a chosen address (the victim's own request is the sixth), and about four IPs at the ingress limit (10 a second each) can fill the global cap. The path is a
secondary one (wallet users hold no role; the operator signs in with a passkey), so the harm is availability of a pseudonymous login.
**Remediation:** at the per-address cap delete that address's oldest challenge and admit the new one (storage stays bounded, the newest request always works); alert on `wallet_oidc_challenges_refused_total`.
Proposed as a new follow-up (per `WALLET_PROVIDER.md` the metric and an alert on it exist; the cap policy is the gap).

### F2 — Discovery omits two members whose defaults claim support the provider does not give
**Severity:** Low   **Disposition:** RESOLVED 2026-12-11 (wallet-oidc 0.0.4, FU-0268)
**Where:** `crates/wallet-oidc/src/app.rs:160-179` (`discovery`); `authz.rs:250-262` (the refusals).
**Issue:** OpenID Connect Discovery 1.0 section 3 defaults `request_uri_parameter_supported` to true and `response_modes_supported` to `["query","fragment"]` when omitted. The provider answers `request_uri`
with `request_uri_not_supported` and any `response_mode` but `query` with `invalid_request`, yet the document states neither member (`grep` finds neither string anywhere in the repository). The design says
the document "states exactly what the provider does"; the test `discovery_states_the_contract` does not check these.
**Impact:** a client that trusts the defaults could send a request object or ask for the fragment mode and get an error; Keycloak does neither. A conformance suite that reads the defaults would flag it.
**Remediation:** add `"request_uri_parameter_supported": false`, `"request_parameter_supported": false` and `"response_modes_supported": ["query"]`, extend the test, update the README row. Proposed as a new follow-up.

### F3 — `oidc.wallets` is permanent, has no deletion or export path, and the processing record has no row for it
**Severity:** Medium   **Disposition:** DEFERRED (FU-0194; the erasure question is Q-DP-4 in FU-0167)
**Where:** `migrations/0001_init.sql` (`oidc.wallets`), `store/postgres.rs:206-224` (`wallet_sub`), `docs/OPERATIONS.md` ("What is stored": `oidc.wallets` — permanent — "never" removed);
`docs/organisation/drafts/07-PRIVACY-NOTICE-AND-PROCESSING-RECORD.md` (no row mentions `wallet-oidc`, `oidc.wallets` or the wallet sign-in; P6 names Ory, Grafana and the registry); `docs/legal/STORAGE_LEDGER.md` (no entry).
**Issue:** the table maps (chain, address) to a random `sub`, one row per wallet, forever; no code, SQL or documented procedure deletes or exports a row. The design (`WALLET_PROVIDER.md`) says the
record of processing "gets a row for the wallet table as personal data (a pseudonymous identifier)": it has not. The DB lens requires an inventory and a deletion path (DB-M10); the PRIV lens requires the inventories to equal the record.
Deleting a row also makes the wallet a new person to Keycloak, whose user and link are separate rows (accounts F7, F11).
**Impact:** a pseudonymous but linkable record (a public address and a stable identifier) kept indefinitely for anyone who ever signed in, with no way to honour a request to erase it and no published statement of it. Testnet only
today; it becomes a launch matter with the first mainnet wallet and the published privacy notice.
**Remediation:** (1) add the row to draft 07 and the ledger (FU-0194, whose progress says the PRIV entries come with this audit); (2) decide whether erasure applies to an address a person can already read on-chain
(Q-DP-4, FU-0167); (3) if yes, a documented, tested `delete wallet` command that removes the row and states the effect on Keycloak. Not an OQ because the decision is already queued with the professionals.

### F4 — The signature is bound to this provider's domain, not to the page that asks for it
**Severity:** Low   **Disposition:** ADJUDICATED
**Where:** `crates/wallet-siwx/src/challenge.rs` (`message`), `signin.rs:120-132`, `README.md` ("How a sign-in goes").
**Issue:** the signed text names the provider's domain, URI, chain, account, a random nonce, a per-request id and the client's fixed statement. `/challenge` takes any address and any registered request and sets
no CORS header, but a phisher's server can call it directly, relay the text to a victim on another site, and submit the victim's signature in the phisher's own Keycloak login. Nothing in the text names the asking
origin; a wallet could warn about the mismatch, and whether any Sui wallet does so for this text was not checked.
**Impact:** the phisher obtains a session as the victim's `w-<sub>` Keycloak user. That user has `acr` 1 and no role or tuple, so it reaches no console, Grafana or registry (accounts F7, F15). The design claim "a signature
made for another site does not work here" holds; the reverse direction is a property of Sui personal-message signing.
**Evidence:** accepted as the design of every sign-in-with-wallet scheme; the compensating control is that wallet users carry no authority. Revisit if a product grants anything to a wallet user (FU-0110).

### F5 — `/challenge` and `/verify` errors are not RFC 9457 problem details
**Severity:** Info   **Disposition:** DEFERRED (FU-0185)
**Where:** `crates/wallet-oidc/src/error.rs` (`ApiError::into_response`: `{"error": code}`, `application/json`).
**Issue:** the identity contract (section 6) says API bodies use `application/problem+json`. These two endpoints serve only the provider's own page, whose `api.ts` reads `error`; `/token` correctly uses RFC 6749 section 5.2.
**Impact:** none for third parties today. FU-0185 tracks the services' error shapes.

### F6 — `SECURITY.md` still scopes only the library; two documents name stale pins
**Severity:** Low   **Disposition:** RESOLVED 2026-12-12 (FU-0266: SECURITY.md covers the provider and its image since 03c625f; CLAUDE.md names the pin that `Cargo.toml` carries; both manifests name 0.0.4)
**Where:** `SECURITY.md:3-5`; `CLAUDE.md:99`; `k8s/base/auth/wallet-oidc/deployment.yaml:52`, `migrate-cronjob.yaml:50`.
**Issue:** (1) the policy's scope reads "The `wallet-siwx` library … (phase 1). The provider service and its image join the scope when they are added": both exist and have run since 2026-12-05; its security model lists
only the library's properties (PKCE, code and challenge single use, no cookie, client authentication, the database role are not stated). (2) `CLAUDE.md:99` says the gateway-core pin is `=0.0.33`; `Cargo.toml:24` and the lock say `0.0.35`.
(3) both manifests name tag `0.0.1`; the pinned digest is 0.0.2 (the overlay wins, so the running image is right).
**Impact:** a reporter is told the service is out of scope; an agent or reader is misled on the pin and tag. The template's rule that `SECURITY.md` must not contradict the audit is not met.
**Remediation:** extend Scope and Security model to the provider, fix the two pins. Proposed as a new follow-up with the `accounts` documentation finding.

### F7 — The login page's production dependencies have no advisory gate
**Severity:** Low   **Disposition:** RESOLVED 2026-12-11 (wallet-oidc 0.0.4, FU-0269)
**Where:** `.github/workflows/ui-ci.yml` (no audit step; no workflow contains the word "audit"), `ui/package.json:30-33`.
**Issue:** the page bundles `@wallet-standard/app` (production) and the design tokens; the fleet's `mw-audit-gate` (used by `chain-payments-kit`'s node CI) is not run here. Rust has `cargo deny` with `yanked = "deny"`.
Dependabot watches `/ui` weekly. `npm audit` needs the network and was not run.
**Impact:** a known advisory in a bundled package would ship until a Dependabot pull request is merged; the page runs in the browser of a person holding a wallet.
**Remediation:** add `npx --no-install mw-audit-gate` to the `build` job (the dev dependency `@meddleware/frontend-config` carries it). Proposed as a new follow-up.

### F8 — Three surface notes
**Severity:** Info   **Disposition:** ADJUDICATED
**Where:** `token.rs:282-300`; `k8s/base/auth/wallet-oidc/ingress.yaml` (path `/token`); `store/postgres.rs:130`.
**Issue:** (a) the client secret is stored as an unsalted SHA-256 and compared in constant time; this is sound only for a long random secret, which `OPERATIONS.md` and `new-wallet-oidc-secrets.sh` generate (256 bits); a
human-chosen secret would be guessable from the file. (b) `/token` is routed publicly although Keycloak calls the in-cluster address; discovery advertises it for other clients, so it stays, behind the same
rate limit and client authentication. (c) the advisory lock that makes the caps exact serialises all challenge inserts; at the ingress limit this is not a throughput problem.
**Impact:** none found.

### F9 — Positive: the code exchange and the authorization request
**Severity:** Positive
**Where:** `authz.rs:222-300`, `token.rs:184-251`, `store/postgres.rs:186-250`, `routes/authorize.rs`.
**Evidence:** duplicate parameters are refused; the client and exact redirect URI are checked before anything may redirect (an untrusted pair is an HTML error page); `state` is required; `request` and `request_uri`
are refused by name; `prompt=none` is `login_required`; PKCE `S256` with a 43-character challenge is mandatory and `plain` is refused; scopes are limited to `openid` and `wallets` per client. The token endpoint
takes only form bodies, authenticates the client first (Basic, or an ES256 assertion with `aud` = token endpoint or issuer, `iss` = `sub`, at most 5 minutes, `jti` recorded only after the signature verifies),
refuses `client_secret_post`, spends the code by `DELETE … RETURNING` before comparing client, redirect and PKCE verifier (constant time), and signs only after every check. Tests (provider suite, 68; store contract,
24, memory half) cover each rule; the PostgreSQL half was skipped here (C.1).

### F10 — Positive: signature verification fails closed
**Severity:** Positive
**Where:** `crates/wallet-siwx/src/{lib,challenge,sui}.rs`; tests `verify.rs` (18) and `challenge.rs` (13).
**Evidence:** the record is validated (version, canonical address, single-line fields, lifetime at most 5 minutes) before it is signed against; the text is rebuilt from it; expiry is checked first and a future
`issued_at` beyond 30 s refused; the Sui adapter checks the flag and exact length, refuses multisig, zkLogin and passkey by name, then calls the shared verifier, which applies ZIP-215 ed25519 and rejects high-S
secp256k1 and secp256r1 (`access-gate-gateway-core 0.0.35`, `sig.rs`, read); the nonce is 128 random bits from `ring` and compared with `subtle`. Tests include wrong address, wrong chain, another message,
tampered text, high-S, expired, not yet valid, malformed and unsupported schemes, and `errors_do_not_leak_secrets`.

### F11 — Positive: nothing personal leaks from the running provider
**Severity:** Positive
**Where:** `middleware.rs:28-83`; `tests/logging.rs`; `config.rs`, `database.rs`, `clients.rs`.
**Evidence:** every response carries the CSP, `nosniff`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, and any `Set-Cookie` is removed; logs carry a request id, a fixed route label, the status and a
fixed reason word, and a test captures a full flow and asserts no address, signature, code, token or secret appears; configuration errors name a variable or rule, never a value, and `DatabaseSettings`' `Debug`
redacts the password; `UI_DIR` serving allows listed extensions and plain segments only (no traversal) and a 2 MiB cap; body 16 KiB, 64 concurrent requests, 15 s timeout.

### F12 — Positive: the image, the release and the database roles
**Severity:** Positive
**Where:** `Dockerfile`, `.github/workflows/*`, `deny.toml`, `.github/dependabot.yml`, the manifests.
**Evidence:** static musl binary (`readelf` checks in the build), no libc, shell or OpenSSL, so the distroless-Debian openssl advisories (FU-0227) do not apply; every base by digest; `--locked`, exact `=` pins; actions
by full SHA with `permissions: contents: read` and `id-token`/`attestations` on the merge job only; both architectures built on native runners, merged by one digest asserted equal on both registries; Trivy before
cosign signing, SPDX and CycloneDX SBOMs, provenance; the verify command pins the workflow identity; `cargo deny` (advisories, licences, bans, sources, yanked) with no ignore entry; Dependabot for cargo, docker, actions and npm.
The Deployment is read-only, non-root, no capabilities, no service-account token, seccomp `RuntimeDefault`, key mounted 0440; `store_contract.rs::the_application_role_needs_only_dml` proves a whole sign-in runs as a DML-only role
and `CREATE`, `DROP` and `ALTER` are refused (PostgreSQL half not run here). One noted point: the main CI job installs the unpinned `stable` toolchain (the MSRV job pins 1.94).

### F13 — Positive: the login page
**Severity:** Positive
**Where:** `ui/src/*.ts`, `ui/scripts/check-dist.mjs`, `ui/e2e/*`.
**Evidence:** state machine and wallet access behind an injected `Env`; DOM built with `textContent`; `fetch` with `credentials: 'omit'`, `redirect: 'error'`, `no-referrer`; the redirect is followed only if absolute and on the
origin of `redirect_uri` (`safeRedirect`); the message is shown before the wallet is asked (two presses); the response bodies are type-guarded (`readChallenge`); no storage API (ESLint forbids it, the storage spec asserts nothing is
stored); `check:dist` proves one script, one stylesheet, nothing inline, no external host; strict TypeScript (`noUncheckedIndexedAccess`, `noUnusedLocals`). Vitest 182 and ESLint and `tsc` were run; the Playwright suites were not.

---

## Section A — Invariant verification matrix

| # | Invariant | Enforced / asserted at | Proven by | Status |
| --- | --- | --- | --- | --- |
| I1 | The server rebuilds the signed text; the client supplies only a signature | `signin.rs:213`, `lib.rs::verify_signature` | `verify.rs::signed_text_must_equal_the_record` | HOLDS |
| I2 | A challenge and a code are single use, spent before the checks | `postgres.rs:186-250` (`DELETE … RETURNING`) | `concurrent_takes_*` (memory run; PostgreSQL skipped here) | HOLDS (PG half not run) |
| I3 | PKCE S256 only; redirect URI exact; untrusted client is a page | `authz.rs:222-300` | `authz.rs` unit tests, `provider.rs` | HOLDS |
| I4 | A code is bound to client, redirect URI and PKCE verifier | `token.rs:226-240` | `provider.rs` | HOLDS |
| I5 | Client authentication precedes the code; failures are uniform; an assertion id is recorded only after its signature | `token.rs:206-211,393-430` | `provider.rs` | HOLDS |
| I6 | `sub` is random and never the address; the address leaves only with scope `wallets` | `signin.rs:223`, `idtoken.rs:28-45` | `idtoken.rs` tests, brokering test (read) | HOLDS |
| I7 | The access token authorises nothing: there is no userinfo route and nothing is stored | `routes/mod.rs:39-52` | inspection, `discovery_states_the_contract` | HOLDS (code-only) |
| I8 | No cookie, no session, no address or signature in a log | `middleware.rs:80`, `tests/logging.rs` | `logging.rs` | HOLDS |
| I9 | Sui multisig, zkLogin, passkey and high-S signatures are refused | `sui.rs`, `sig.rs` | `verify.rs` | HOLDS |
| I10 | The service runs with a DML-only role; migrations run as the owner | `OPERATIONS.md`, `services.conf:97-100` | `store_contract.rs::the_application_role_needs_only_dml` | HOLDS (PG half not run) |
| I11 | Discovery states exactly what the provider does | `app.rs:160-179` | `discovery_states_the_contract` | GAP (F2) |
| I12 | A wallet's sign-in cannot be denied by a third party | `postgres.rs:120-186` | none | GAP (F1) |
| I13 | Every personal-data table has a record row and a deletion path | none | none | GAP (F3) |
| I14 | The page loads nothing but its own script and stylesheet and stores nothing | `check-dist.mjs`, ESLint, CSP | `storage.spec.ts`, `csp-fixture.test.ts` | HOLDS (Playwright not run here) |

## Section B — Supply-chain, publish-authority & capability matrix

### B.1 Dependency & CVE risk

| Dependency | Pinned | Liveness? | CVE / audit status | Notes |
| --- | --- | --- | --- | --- |
| `access-gate-gateway-core` | `=0.0.35` (crates.io) | signature path; fails closed | `cargo deny` ok | the shared verifier; CLAUDE.md says `=0.0.33` (F6) |
| `ring` 0.17.14, `subtle` 2.6.1 | exact | ES256, SHA-256, RNG, constant time | ok | no OpenSSL |
| `axum` 0.8.9, `tower-http` 0.7.1, `tokio` 1.54.1 | exact | serving | ok | |
| `sqlx` 0.9.1 (rustls ring) | exact | every store call; readiness fails, liveness does not | ok | `verify-full` required |
| `@wallet-standard/app`, `@meddleware/design-tokens` (page) | `^1.1.1`, `^0.1.15` | the page; fails closed | not scanned (F7) | bundled into the page |
| PostgreSQL | shared tier | sign-in and token; fails closed | the platform's | |
| `node:26-slim`, `rust:1-slim`, `distroless/static-debian13:nonroot` | by digest | build only | Trivy at release | `npx -y npm@11.20.0` fetched at build, version pinned |

### B.2 Publish authority, capabilities & secret custody

Image publish: `QUAY_*`, `DOCKERHUB_*` secrets on a `v*` tag after the Rust and UI CI (`verify`, `verify-ui`); keyless cosign; private mirror best-effort (FU-0009). No crates.io publish. CI and release integrity: actions pinned (holds);
least privilege (holds); tag-gated (holds, and a dry-run input exists); release gate equals CI (holds); Dependabot for cargo, docker, actions, npm (holds); secrets not echoed (holds); real funds N/A; test-only modes: the
`testing` feature of `wallet-siwx` is a dev-dependency of the provider only (`Cargo.toml`), so the release binary has no software wallet (not asserted by a check; the feature adds `k256` and `p256`, absent from the runtime tree per `cargo deny`'s graph, not separately verified).

### B.AUTH-1 Key and credential inventory

See the matrix. The signing key's last rotation is not recorded here (`KEY_CUSTODY.md` row, not read for this pass); the overlap procedure is documented and the provider refuses an identical previous key (`keys.rs`).

### B.AUTH-2 Client and authorization inventory

One client, `keycloak`: `client_secret_basic` (SHA-256 in the file), redirect `https://accounts.meddleware.co.uk/realms/meddleware/broker/wallet/endpoint` (from `OPERATIONS.md` and `wallet.json`; the live ConfigMap was not read), scopes `openid` and
possibly `wallets` (Keycloak never asks for it). The clients file is a ConfigMap or Secret; a change takes effect on restart.

### B.AUTH-3 Protocol conformance

OpenID Connect code flow with PKCE S256, `iss` on every authorization response (RFC 9207), ES256 ID tokens, `client_secret_basic` and `private_key_jwt` (RFC 7523). Pinned by `provider.rs` and the RFC 7636 appendix B vector in `crypto.rs`. Deviation: F2.

### B.RFC-1 Standards inventory

| Standard | Role | Where | Evidence |
| --- | --- | --- | --- |
| OpenID Connect Core 1.0, Discovery 1.0 | implements | `authz.rs`, `token.rs`, `app.rs` | `provider.rs`; F2 |
| RFC 6749 (5.1, 5.2 errors), 7636 | implements | `token.rs`, `crypto.rs` | `provider.rs`, the RFC vector |
| RFC 7523, 7517, 7518 (ES256, fixed r‖s), 7638 | implements | `token.rs`, `keys.rs` | `provider.rs`; `keys.rs` OpenSSL-derived `kid` test |
| RFC 9207, 8176 (`swk`), 3339 | implements | `authz.rs`, `idtoken.rs`, `timestamp.rs` | `provider.rs`, `challenge.rs` |
| CAIP-2, CAIP-10, CAIP-122 (Review) | implements the message profile | `challenge.rs`, `chain.rs` | golden `message_is_pinned`; decision recorded in DESIGN.md |
| Sui personal-message signing | consumes | `sui.rs` | `verify.rs` |
| Wallet Standard | consumes (page) | `ui/src/wallets.ts` | `wallets.test.ts` |
| W3C CSP, WCAG 2.2 | the page | `middleware.rs`, `ui/e2e` | `csp-fixture.test.ts`, `a11y.spec.ts` |

Drafts relied on: CAIP-122 only. Obsoleted: none cited. Deviations: F2, F5, the private `acr`.

### B.IOP, B.PRIV, B.CONF, B.DOCS, B.DB — inventories

**Export and exit (IOP).** Open interface (OpenID Connect plus a documented message layout); any client that passes the contract can use it. Exit register row `wallet-oidc` says any OIDC provider with the same claims can
replace it, but the stable `sub` lives only in `oidc.wallets` (backed up by the platform), and Keycloak's links are keyed by it: a replacement must import the table. No export format exists (F3). Exit drill not run.
**Personal data (PRIV).** `oidc.wallets` permanent (F3); challenges hold an address for at most 5 minutes (purged every minute); codes hold the address and a hash for 60 s; no log or metric carries an address (metrics have no labels).
No cookie, no storage, no third-party request. Not in draft 07 or the ledger (F3). **Database (DB).** Migrations embedded, checksummed and applied under sqlx's advisory lock; one forward-only file; roles split owner and DML;
every statement parameterised; CHECK constraints on shapes and lengths; readiness fails and liveness does not on a database outage; `verify-full` required unless `ALLOW_INSECURE_DATABASE=1`; backups via `services.conf`; deletion path: F3.
**Configuration (CONF).** All variables documented in two places (README, `.env.example`) and validated at start; defaults fail closed (`CHAINS` defaults to mainnet only; the ConfigMap sets `sui:testnet` for the testnet stage and must be changed
for mainnet, a Section D gate); a rejected value is never repeated. **Documentation (DOCS).** Ledger and lint figures in the front matter; commands run in Scope; F6 for drift.

## Section C — Test-coverage & hermetic/live split

### C.1 Coverage grade — B

| Dimension | Assessment |
| --- | --- |
| Happy path | covered end to end in both stores and in the workspace brokering test (read) |
| Error paths | wide: each authorization rule has its own code; token endpoint refusals, replay, wrong client, wrong redirect, wrong verifier; every `VerifyError` |
| Boundary | caps exact under concurrency (memory run); key, address, redirect URI and body bounds; lifetimes at the instant |
| Security-relevant | RFC PKCE vector, golden message, high-S, scheme refusals, log capture, DML-only role |

Counts (2026-12-10, from a fresh run): Rust **171 passed** with no `TEST_DATABASE_URL`: the PostgreSQL variants print `SKIPPED` and pass without running, so the figure covers the in-memory store and the pure logic; CI sets `REQUIRE_TEST_DATABASE=1`
and runs the PostgreSQL half with a coverage gate of 90 % of lines (`rust-ci.yml`; not run here). Page: Vitest **182**, Playwright specs `signin`, `storage`, `a11y` (not run here).

### C.2 Hermetic vs. live

| Path | Hermetic? | Where else |
| --- | --- | --- |
| Signature, protocol, store contract, page logic | yes | CI |
| PostgreSQL behaviour and role grants | yes, with a throwaway server | CI (`scripts/test-postgres.sh`) |
| Image start read-only, endpoints, page | yes | `scripts/image-smoke.sh` in CI |
| Keycloak brokering, `acr` rule, live user | needs Keycloak | `integrations/wallet-brokering` (workspace only, not in either repository's CI); live end-to-end passed 2026-12-05 per the plan |
| A real Sui wallet's prompt and the displayed text | no | manual; the e2e uses a mock Wallet Standard wallet |

## Section D — Deployment-readiness gates

### pre-localnet
- [x] builds, tests, lints green — clippy, fmt, deny, vitest, tsc, eslint run; Rust tests 171 pass (PostgreSQL half skipped here, run in CI)
- [x] no secrets in source — keys and secrets are mounted files; `.env.example` holds names
- [x] deps install clean — `--locked`, `npm ci`

### pre-testnet
- [x] SECURITY.md present — present, but its scope is stale (F6)
- [ ] `SECURITY.md` covers the provider — F6
- [ ] challenge caps do not lock a wallet out — F1
- [ ] discovery states the provider's actual behaviour — F2
- [ ] advisory gate for the page's production dependencies — F7
- [x] image signed, SBOM and provenance attested, scanned before signing, deployed by digest — F12

### pre-mainnet
- [ ] `CHAINS` set to `sui:mainnet` in the ConfigMap, the clients file and redirect reviewed, the signing key's custody row current (the maintainer's change at the mainnet launch; more chains are FU-0107)
- [ ] processing-record row, ledger entry and an erasure decision for `oidc.wallets` — F3, FU-0194, FU-0167
- [ ] restore drill that lists `wallet_oidc` — FU-0194, FU-0027
- [ ] key rotation rehearsed, compromise procedure read-through — `OPERATIONS.md`
- [ ] wallet-siwx adopted by Link in Bio (one implementation) — FU-0110
- [ ] problem-details error shape on `/challenge` and `/verify` — FU-0185
- [ ] external review of the identity layer (informational) — FU-0018

## Cross-project themes

- **Supply chain & release integrity:** exact pins, lockfiles, digests, signing, attestations, `cargo deny` clean; the page's advisory gate is missing (F7).
- **Wire-format coupling & conformance vectors:** the message layout is pinned by a golden test and versioned; the OIDC surface by the provider suite; Keycloak's side by the brokering test and `wallet.json`.
- **On-chain-truth boundary:** no chain read; the signature is verified locally against the address derived from the key; a wallet user is an identity, not an authorisation.
- **Chain-access layering:** the provider holds no package or object id; it depends only on the signature rules of Sui (the shared verifier); Link in Bio's own copy is to be replaced by this crate (FU-0110).
- **Deployment readiness:** Section D. **Versioning:** patch-only until mainnet; no deprecation findings raised.

## Normative requirements (MUST / MUST NOT)

- **RS-M1, M6, M8** no `unsafe`, no panics, atomic single-use spends, no secret in a log or `Debug` (hold: I2, I8; PostgreSQL half to be seen in CI). **RS-M4** body limit and concurrency bound (hold, `routes/mod.rs`). **RS-M7** rate limits belong to the ingress (hold; F1 for the caps).
- **AUTH-M1, M3, M4, M6, M10** pinned ES256, short tokens, uniform errors, exact redirects, PKCE (hold). **AUTH-M11** a versioned, domain-separated message rebuilt by the verifier from its own record (holds; F4 for what it cannot bind).
- **PRIV-M** the record of processing and the ledger MUST equal what is held, and a deletion path MUST exist or its absence be decided (not yet: F3). **DB-M10** same (F3). **DB-M3, M7, M8** roles split, `verify-full`, readiness-not-liveness (hold).
- **IMG-M1 to M8** (hold). **RFC** discovery MUST state what the provider does (not yet: F2). **CONF** no echo, every variable documented (hold). **DOCS** `SECURITY.md` MUST cover the provider (F6). **A11Y, TS** the page gates (hold, not run here).

## Implementation suggestions (SHOULD / MAY)

- **S1** Evict the oldest challenge at the per-address cap (F1). **S2** Add the missing discovery members and a test for them (F2).
- **S3** Add `mw-audit-gate` to `ui-ci.yml` (F7). **S4** Make the brokering test part of a scheduled workspace check.
- **S5** Pin the main CI toolchain to the MSRV or a dated stable. **S6** Move the access token to nothing if Keycloak ever stops requiring one; until then keep the note in the README.
- **S7** Record `amr` `hwk` only if a wallet can attest a hardware key; until then `swk` is honest.

## Open questions (`OQ#`)

- **OQ1** Should a person be able to ask for their wallet's `sub` mapping to be deleted, given the address is public on-chain (Q-DP-4), and what should happen to the Keycloak user and link? (F3)
- **OQ2** Keep `/token` on the public Ingress for other relying parties, or serve it only on the in-cluster address while Keycloak is the only client? (F8)

## Risks (residual)

- The shared signature verifier and the CAIP-122 profile are outside this repository: a flaw in either reaches every sign-in (CAIP-122 is still in Review; the layout is versioned).
- The signing key is one secret with two replicas reading it; its compromise forges tokens until the old key leaves every relying party's cache.
- `oidc.wallets` is the only copy of the subject mapping; losing it re-keys every wallet (backup and restore drill outstanding, FU-0194).
- A phished signature gives a session as a role-less user (F4); the harm grows only if a product grants authority to wallet users.
- A Keycloak release that changes brokering behaviour (the `acr` rule, the plain-http provider URL rule) is found by the workspace test, outside this repository's CI.

## Re-verification log

- 2026-12-10 — first pass written from the source, tests, manifests and documents named in Scope. Ran: cargo test (171), clippy, fmt, deny (offline), vitest (182), tsc, eslint, `check-docs.mjs --report`. Not run: PostgreSQL tests,
  Playwright, image build and smoke, the brokering test, `npm audit`, anything live. 13 findings: F3, F5 DEFERRED to open follow-ups; F1, F2, F6, F7 OPEN; F4, F8 ADJUDICATED; F9 to F13 Positive.

## Pre-save consistency checklist (this pass)

- [x] Section A statuses match the findings (I11, I12, I13 GAP beside OPEN or DEFERRED F2, F1, F3); no RESOLVED finding exists to contradict. [x] The `**Template:**` line cites the base and every triggered lens at the registry date.
- [x] The four-part closing is in order and the open questions stay open. [x] Section D boxes match the findings they cite. [x] The executive summary matches the dispositions. [x] Counts come from commands run; the rest is marked not run.

## Re-verification 2026-12-11 (0.0.4)

F1: at an address's cap the oldest challenge of that address is dropped and the new one issued (both stores, in the same transaction as the cap check in PostgreSQL, and against the table-wide cap counted after the eviction), so a third party who knows an address can no longer lock its owner out; the `AddressFull` outcome and its `429` no longer exist (the global cap still answers `429 too_many_challenges`). Tests: `caps_count_unexpired_challenges` and `the_cap_holds_under_concurrency` in `store_contract.rs` for both stores, `outstanding_challenges_are_capped` in `provider.rs`. F2: discovery now says `request_uri_parameter_supported: false` and `response_modes_supported: ["query"]` (asserted in the discovery test; the status probe's substring ends before them). F7: `ui-ci.yml` runs `mw-audit-gate` on the page's production dependencies (0 high or critical today). The full workspace tests pass against PostgreSQL.
