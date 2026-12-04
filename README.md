# wallet-oidc

An OpenID Connect provider for wallet sign-in: a person proves they hold a blockchain account by signing a short message, and any relying party (Keycloak
through identity-provider federation, or any other OpenID Connect client) gets a standard ID token with an opaque, random `sub`, never the address as the subject.
The whole design is in [`docs/DESIGN.md`](docs/DESIGN.md); running it is in [`docs/OPERATIONS.md`](docs/OPERATIONS.md).

**Status: phase 4.** The repository holds the library `wallet-siwx` (phase 1), the provider `wallet-oidc` (a library and the `wallet-oidc` binary with the subcommands `serve` and
`migrate`; phase 2) and the login page in [`ui/`](ui/README.md) (a TypeScript frontend; phase 3) and builds them into one container image ([Image](#image); phase 4). The Link in Bio switch-over is a later phase. The provider works without the
page: `/ui/` is a 404 and `/authorize` returns a small built-in page until the real one is installed (`UI_DIR`).

## The provider

### How a sign-in goes

```text
Keycloak ──GET /authorize?…PKCE S256, state, nonce──> provider ──> login page (the request stays in the URL; no cookie, no session)
page ──POST /challenge {request again, chain, address}──> provider stores a challenge (5 min) and returns the exact text to sign
wallet signs ──> page ──POST /verify {challenge_id, signature}──> provider checks the signature, mints a one-use code (60 s)
page ──> browser goes to  <redirect_uri>?code=…&state=…&iss=…        (RFC 9207)
Keycloak ──POST /token (client authentication, code, code_verifier)──> ES256 ID token (+ an opaque access token that authorises nothing)
```

### Endpoints

| Endpoint | What it does |
| --- | --- |
| `GET /.well-known/openid-configuration` | Discovery: `issuer`, `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `response_types_supported: [code]`, `grant_types_supported: [authorization_code]`, `subject_types_supported: [public]`, `id_token_signing_alg_values_supported: [ES256]`, `code_challenge_methods_supported: [S256]`, `authorization_response_iss_parameter_supported: true`, `token_endpoint_auth_methods_supported: [client_secret_basic, private_key_jwt]`, `token_endpoint_auth_signing_alg_values_supported: [ES256]`, `scopes_supported: [openid, wallets]`, `claims_supported`. There is **no** userinfo, end-session, registration or revocation endpoint and no refresh token. |
| `GET /jwks.json` | The public signing key and, during a rotation overlap, the previous one (`kty EC`, `crv P-256`, `use sig`, `alg ES256`, `kid`). |
| `GET /authorize` | Validates the request strictly and returns the login page. Needs a known `client_id`, an exactly registered `redirect_uri`, `response_type=code`, `code_challenge` with `code_challenge_method=S256` (`plain` or none is refused), a `scope` with `openid` and only allowed scopes, and a `state`; `nonce` is optional. An untrusted client or redirect URI gets an error **page** and is never redirected; every other error redirects with `error`, `error_description`, `state` and `iss`. |
| `POST /challenge` (JSON) | `{client_id, redirect_uri, state, nonce?, code_challenge, scope, chain, address}`: validates exactly as `/authorize`, checks the chain against `CHAINS`, canonicalises the address, stores the challenge (5 minutes; capped per address and in total) and returns `{message, challenge_id, expires_at}`: the exact text to sign. |
| `POST /verify` (JSON) | `{challenge_id, signature}`: spends the challenge (one atomic delete; a failed signature spends it too), verifies the signature against the stored record with the server's clock, and returns `{redirect}` with the code, `state` and `iss`. |
| `POST /token` (form) | The authorization code grant with required client authentication and PKCE; returns `{token_type, expires_in: 300, id_token, access_token, scope}` with `Cache-Control: no-store`, `Pragma: no-cache`. Errors are those of RFC 6749 section 5.2. |
| `GET /healthz`, `GET /readyz` | Liveness, and readiness (the database answers). |
| `GET /ui/…` | The static login page from `UI_DIR` (`Cache-Control: no-cache`); 404 when the directory is absent. |
| `GET /metrics` | Prometheus text, on the **separate** `METRICS_LISTEN` listener only. |

Every error body of `/challenge`, `/verify` and every router failure is the uniform `{ "error": "<short code>" }` (the token endpoint adds `error_description`, a fixed sentence). A body never contains a signature, an address or the
signed text. Every response carries `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`,
`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store` (except the static files, `no-cache`), and **no response ever sets a cookie**.

### The ID token, the subject and the access token

The ID token is an ES256 JWT with the header `{alg: ES256, typ: JWT, kid}` and the claims `iss`, `aud` (the client id), `sub`, `iat`, `exp` (`iat` + 300), `auth_time`, `nonce` (when the request had one), `amr: ["swk"]` (a software
key: the provider cannot attest hardware) and `acr: "urn:meddleware:wallet"`. The `wallets` claim, `[{chain, address}]`, appears **only** when the client asked for the `wallets` scope and is allowed it. `kid` is the RFC 7638 thumbprint of the key.

`sub` is `w_` and 128 random bits (base64url), minted the first time a (chain, address) wallet signs in and kept in `oidc.wallets`. It is the same for that wallet at every client, different for every other wallet and every other chain, and never the address.

The **access token** is a random 256-bit value that authorises **nothing**: the provider has no userinfo endpoint and stores nothing about it. It is returned only because OpenID Connect brokers such as Keycloak refuse a token response
without an `access_token`. Treat it as a placeholder; take the user from the ID token.

### Login page

The page a person signs in on is built from [`ui/`](ui/README.md) and served by the provider: `GET /authorize` returns its `index.html` and its script and stylesheet come from `/ui/`. It is one small
TypeScript page (Vite, no framework) that finds the wallets in the browser through the Wallet Standard, connects one, **shows the exact message in a "What am I signing?" details element**, and asks the wallet
to sign only after a second, deliberate press. It posts the request again to `/challenge`, then `{challenge_id, signature}` to `/verify`, and goes to the returned `redirect` only if that is an absolute address on
the same origin as the request's `redirect_uri`. It sets no cookie, uses no browser storage and asks no host but the provider for anything; its words are all in `ui/src/copy.ts` and every failure is said in
plain sentences. Build and serve it:

```bash
cd ui && npm ci && npm run build        # writes ui/dist
UI_DIR=ui/dist wallet-oidc serve        # /authorize now returns the real page
```

### Configuration

Environment variables only. A bad or missing value stops the start with a message that names the variable and never repeats the value. The same list, with comments, is [`.env.example`](.env.example).

| Variable | Default | Meaning |
| --- | --- | --- |
| `ISSUER` | required | The externally visible origin, `https://host[:port]` (no path, no trailing slash). `http` only with `ALLOW_INSECURE_HTTP=1`. |
| `LISTEN` | `0.0.0.0:8080` | The public listener. |
| `METRICS_LISTEN` | `0.0.0.0:9090` | The metrics listener, never exposed through the ingress. |
| `DATABASE_URL` | required (`serve`, `migrate`) | `postgres://user:password@host/db?sslmode=verify-full&sslrootcert=/path/ca.crt`. `serve` uses the DML-only application role; `migrate` the owner. |
| `SIGNING_KEY_FILE` | required | The ES256 key: a PKCS#8 PEM (`BEGIN PRIVATE KEY`). |
| `PREVIOUS_SIGNING_PUBLIC_KEY_FILE` | unset | The previous key's public half (SPKI PEM), published in the JWKS during a rotation overlap. |
| `CLIENTS_FILE` | required | The client registry, a JSON array (below). |
| `UI_DIR` | `ui` | The directory served at `/ui/`; may be absent. |
| `CHAINS` | `sui:mainnet` | Allowed chains, CAIP-2 ids separated by commas. A testnet is allowed only when listed. |
| `LOGIN_DOMAIN` | the host (and port) of `ISSUER` | The domain written into the signed text, so a signature made for another site is worthless here. |
| `MAX_CHALLENGES_PER_ADDRESS` | `5` | Unexpired challenges one address may hold. |
| `MAX_CHALLENGES_GLOBAL` | `10000` | Unexpired challenges in total. |
| `DB_POOL_SIZE` | `8` | Database connections (1 to 64). |
| `RUST_LOG` | `info` | Log level. Logs never hold an address, signature, code, token, assertion or secret. |
| `ALLOW_INSECURE_HTTP` | unset | `1` allows an `http` issuer and `http` loopback redirect URIs. **Tests and local trials only.** |
| `ALLOW_INSECURE_DATABASE` | unset | `1` allows a `DATABASE_URL` without TLS. **Local trials only.** |

**The client registry** (`CLIENTS_FILE`) lists each relying party: `client_id`, `name`, `redirect_uris` (matched **exactly**), `auth` (`{"method": "client_secret_basic", "secret_sha256": "<hex>"}` or
`{"method": "private_key_jwt", "jwks": {"keys": [...]}}` with ES256 keys), `statement` (the sentence the wallet shows) and `scopes`. The rules and a worked example are in [`docs/OPERATIONS.md`](docs/OPERATIONS.md#registering-a-client).

### Run it

```bash
cargo build --release -p wallet-oidc
wallet-oidc migrate        # applies the schema (DATABASE_URL = the owner role)
wallet-oidc serve          # runs until SIGTERM or Ctrl-C
```

A local trial with a throwaway PostgreSQL, a key and a clients file is walked through in [`docs/OPERATIONS.md`](docs/OPERATIONS.md#running-it-locally).

### Image

One image holds everything the provider needs: the static `wallet-oidc` binary (`/wallet-oidc`), the built login page (`/ui`, so `UI_DIR=/ui`), the licence notices (`/THIRD_PARTY_LICENSES.txt`) and the
`LICENSE`. It runs as user `65532:65532`, listens on 8080 (public) and 9090 (metrics), and starts `serve`; `migrate` is the same image with another command. It is built from the [`Dockerfile`](Dockerfile)
and published for `linux/amd64` and `linux/arm64` as `quay.io/meddleware-org/wallet-oidc` and `docker.io/meddleware/wallet-oidc` by [`docker-publish.yml`](.github/workflows/docker-publish.yml) on a `v*` tag
(a cosign keyless signature, an SPDX SBOM of the image, a CycloneDX SBOM of the crates and build provenance; deploy by the signed digest).

```bash
podman build --tag wallet-oidc:dev --build-arg VERSION=0.0.1 .         # docker build works the same; a first build compiles every crate (several minutes)
bash scripts/image-smoke.sh wallet-oidc:dev                            # runs migrate and serve as the cluster does, and checks the endpoints and the page
# by hand: the settings are environment variables; the key, the clients file and the database CA are mounted files (see "Configuration")
podman run --rm --read-only --cap-drop=ALL --user 65532:65532 \
  -v "$PWD/conf:/etc/wallet-oidc:ro" --env-file .env wallet-oidc:dev migrate        # the owner role in DATABASE_URL
podman run -d  --read-only --cap-drop=ALL --user 65532:65532 -p 8080:8080 \
  -v "$PWD/conf:/etc/wallet-oidc:ro" --env-file .env wallet-oidc:dev                # serve (the default command)
```

**Why a static musl binary on `distroless/static`.** The provider links no OpenSSL and no libc: TLS to PostgreSQL is rustls on `ring`, ES256 is `ring`, and the binary is built for
`x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl` (each architecture on its own native runner) with the C code of `ring` compiled by `musl-gcc`. The runtime base is
`gcr.io/distroless/static-debian13:nonroot`, which holds only CA certificates, time-zone data, the `nonroot` user and the base files: no shell, no package manager, no libc and **no OpenSSL**. That is
deliberate. The `cc-debian13` base the other Rust images use carries the fixable `libssl3t64` advisories of FU-0227, so those images fail their own Trivy scan until Google rebuilds the base; this image has
no such package and passes. The build proves the binary is static (no interpreter, no shared library) and the smoke test proves it runs. musl's allocator is slower than glibc's under heavy
threaded allocation; the provider's work (a signature check, a few queries) does not depend on it.

Every base image is pinned by digest (node, rust and distroless; Dependabot moves them together), the Rust stage compiles with `--locked`, and the dependency layer is cached with cargo-chef.
The licence notices are generated at build time by `cargo about` (it fails on a crate under a licence that [`about.toml`](about.toml) does not accept) and joined with the licences of the login page's
production packages (`mw-third-party-licenses`: `@meddleware/design-tokens`, `@wallet-standard/app` and `@wallet-standard/base`). [`scripts/check-notices.sh`](scripts/check-notices.sh) fails CI when the file leaves out
a crate or a package of the lock files.

**Nothing is writable.** The container writes no file: the key, the clients file and the database CA are mounted read-only, logs go to standard error, and the provider keeps no state outside PostgreSQL. Run it with
a read-only root file system and every capability dropped (`securityContext.readOnlyRootFilesystem: true`, `capabilities.drop: [ALL]`, `runAsNonRoot`, `allowPrivilegeEscalation: false`), and no `emptyDir` is needed.
There is no `HEALTHCHECK` and no shell to run one: probe `GET /healthz` and `GET /readyz` over HTTP (see [`docs/OPERATIONS.md`](docs/OPERATIONS.md#what-runs-where)).

### Rotate the signing key

Generate a new key, deploy it as `SIGNING_KEY_FILE` with the old key's public half as `PREVIOUS_SIGNING_PUBLIC_KEY_FILE`, wait out the relying parties' key-set caches, then unset the previous key.
The steps and the commands are in [`docs/OPERATIONS.md`](docs/OPERATIONS.md#rotating-the-signing-key-two-keys-overlap).

### Architecture

```text
crates/wallet-oidc/src
  config.rs, clients.rs, keys.rs, database.rs   what is read at start-up (all validated before the first request)
  authz.rs                                      one validation of an authorization request (/authorize and /challenge)
  routes/ (authorize, signin, meta, ui)         the HTTP surface;  token.rs: /token;  idtoken.rs: the claims
  middleware.rs, error.rs                       headers, uniform errors, the request log (request id and reason only)
  store/ (trait, memory, postgres)              storage: every spend is one atomic DELETE … RETURNING
  server.rs, app.rs, crypto.rs                  the listeners and the purge, shared state, small crypto helpers
migrations/0001_init.sql                        the schema `oidc`
```

The provider is stateless between requests: the challenge and the code are in the store and the authorization request travels in the URL, so replicas share nothing but the database. Time comes from one injectable
clock, so the tests move it instead of sleeping. Rate limits are the ingress's job; the app only caps outstanding challenges.

### Tests

`cargo test --workspace --locked` runs everything. The behavioural suite (`crates/wallet-oidc/tests/provider.rs`: PKCE, redirect exactness, error pages against redirects, code replay and binding, expiry, both client
authentication methods, the ID token and its claims, the subject, discovery, the JWKS, headers, uniform errors) runs against the **in-memory store always and against PostgreSQL when `TEST_DATABASE_URL` is set**;
`REQUIRE_TEST_DATABASE=1` turns a missing database into a failure (as in CI). `bash scripts/test-postgres.sh start` starts a throwaway PostgreSQL 18 with TLS (the tests use `sslmode=verify-full`, as production does).
`tests/logging.rs` captures the logs of a full flow and asserts that no secret appears. `tests/ui_dist.rs` serves the built login page (`ui/dist`) through the real router and checks
`/authorize`, every built file and the policy the page's browser tests apply; it skips when the page is not built, and `REQUIRE_UI_DIST=1` (set in CI) turns that into a failure. The page's own tests
(unit tests and Playwright on four browsers) are in [`ui/README.md`](ui/README.md).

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
accepts it (an atomic delete-on-redeem), and compare a presented nonce with `Challenge::nonce_matches`, which takes constant time. The provider above is the reference caller.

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

The library reads no environment variables and no files. The message text and the error design are described in the module documentation of `crates/wallet-siwx/src/challenge.rs` and `error.rs`.

## Development

```bash
cargo fmt --check
cargo clippy --workspace --all-targets --locked -- -D warnings
bash scripts/test-postgres.sh start && . "${TMPDIR:-/tmp}/wallet-oidc-test-pg/env.sh"   # optional: the PostgreSQL half of the suite
cargo test --workspace --locked
cargo llvm-cov --workspace --locked --summary-only --fail-under-lines 90
cargo deny check
bash scripts/test-postgres.sh stop
podman build --tag wallet-oidc:dev . && bash scripts/image-smoke.sh wallet-oidc:dev   # the image and its smoke test (CI: the `image` job)
```

The login page has its own commands (`cd ui && npm ci && npm run lint && npm run type-check && npm test && npm run build && npm run check:dist`, then the browser tests; see [`ui/README.md`](ui/README.md)).
Without `TEST_DATABASE_URL` the PostgreSQL tests report `SKIPPED` and pass; CI sets it and fails on any skip. Without `ui/dist` the `ui_dist` tests skip; CI builds the page and sets `REQUIRE_UI_DIST=1`. [`CONTRIBUTING.md`](CONTRIBUTING.md) says how to propose a change.

## Operations and troubleshooting

[`docs/OPERATIONS.md`](docs/OPERATIONS.md) covers the database roles, key generation and rotation, client registration, purge behaviour, metrics, logs and a troubleshooting table. In short: when a sign-in fails, the
error says only why (`expired_challenge`, `invalid_signature`, `unsupported_scheme`, `invalid_grant`); by design it never carries the address or the signature. A `invalid_signature` for a wallet that does sign is almost always a
difference in the text, so compare the `message` returned by `/challenge` with what the wallet showed: the server rebuilds the text from its record and a single different character fails.

## Open standards

| Standard | Status | Use |
| --- | --- | --- |
| OpenID Connect Core 1.0 and Discovery 1.0 | Final | the authorization code flow, the ID token, `/.well-known/openid-configuration` |
| RFC 6749 (OAuth 2.0) | Standard | the code grant, the token endpoint and its errors (section 5.2), `client_secret_basic` |
| RFC 7636 (PKCE) | Standard | `S256` only, required |
| RFC 7523 and OpenID Connect Core section 9 | Standard | `private_key_jwt` client authentication (ES256) |
| RFC 9207 (`iss` in authorization responses) | Standard | `iss` on every authorization response, and `authorization_response_iss_parameter_supported` |
| RFC 7515, 7517, 7518, 7519 (JWS, JWK, JWA, JWT) | Standard | the ES256 ID token and the key set |
| RFC 7638 (JWK thumbprint) | Standard | the `kid` |
| RFC 8176 (authentication method references) | Standard | `amr: ["swk"]` |
| RFC 4648 section 5 (base64url), RFC 3986 and the form encoding of RFC 6749 appendix B | Standard | tokens, the redirect and the token request |
| CAIP-2 (chain ids) and CAIP-10 (account ids) | Final | `sui:testnet`, `sui:testnet:0x...` |
| CAIP-122 (Sign In With X) | **Review, not Final** | the signed text; relied on under a recorded decision: the layout is pinned, versioned and a profile of EIP-4361 (see [`docs/DESIGN.md`](docs/DESIGN.md)) |
| ERC-4361 (Sign-In With Ethereum) | Final | the layout the text follows |
| Sui personal-message intent signing | Sui's own specification | what the wallet signs for a Sui account |
| RFC 3339 | Standard | timestamps in the record and the text |

## Licence

[0BSD](LICENSE).
