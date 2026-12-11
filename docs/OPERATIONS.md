# Operating wallet-oidc

How to set up, run, rotate and observe the wallet provider. The design is in [`DESIGN.md`](DESIGN.md); every setting is listed in the [README](../README.md#configuration) and
[`.env.example`](../.env.example). Every command below has been run against this repository's build (OpenSSL 3, coreutils 9, PostgreSQL 18, podman 5).

## What runs where

One container image runs `wallet-oidc serve` (a Deployment, any number of replicas: the provider holds no session and no state, so any replica can serve any step of a
sign-in) and, as a Job before each release, `wallet-oidc migrate`. The provider needs PostgreSQL (the database tier, `sslmode=verify-full`), one signing key (a mounted
Secret), a clients file (a mounted ConfigMap or Secret) and, optionally, the static login page directory.

- **Public listener** (`LISTEN`, default `0.0.0.0:8080`): everything relying parties and browsers use. Put it behind the ingress, which terminates TLS and **applies the rate
  limits** (the app has none beyond the caps on outstanding challenges). Forward these paths: `/.well-known/openid-configuration`, `/jwks.json`, `/authorize`, `/challenge`,
  `/verify`, `/token`, `/ui/`. Keep `/token` reachable by the relying party's server and limit `/challenge` and `/verify` hardest, per IP. `/healthz` and `/readyz` are for the
  kubelet and need not be public.
- **Metrics listener** (`METRICS_LISTEN`, default `0.0.0.0:9090`): `GET /metrics` only. Never route it through the ingress; scrape it from inside the cluster, and restrict it with a
  NetworkPolicy.
- **Probes:** liveness `GET /healthz` (the process is up; it does not touch the database, so a database outage does not restart pods), readiness `GET /readyz` (the database answers;
  503 otherwise).
- **Shutdown:** SIGTERM stops accepting, finishes the requests in flight and exits 0. Give the pod a grace period of at least 15 seconds (the request timeout).

## The image

The release image is described in the README ([Image](../README.md#image)): a static musl binary and the built login page on `gcr.io/distroless/static-debian13:nonroot`, user `65532:65532`, `UI_DIR=/ui`, ports 8080
(public) and 9090 (metrics), default command `serve`. It has no shell, so there is nothing to `exec` into: read the JSON logs (`kubectl logs`) and the metrics instead, and debug with an ephemeral container
(`kubectl debug`) if you must. Deploy by the signed digest, not by a tag, and verify the signature first:

```bash
cosign verify --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity-regexp '^https://github.com/meddleware-org/wallet-oidc/\.github/workflows/docker-publish\.yml@refs/tags/v' \
  quay.io/meddleware-org/wallet-oidc@sha256:<digest>
```

**Running it read-only.** The container writes no file anywhere, so the Deployment and the migration Job use a read-only root file system, drop every capability and mount no writable volume (no `emptyDir`,
not even for `/tmp`): the key, the clients file and the database CA are read-only mounts (a Secret and a ConfigMap), the login page is inside the image, and logs go to standard error.

```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  capabilities: { drop: [ALL] }
  seccompProfile: { type: RuntimeDefault }
```

The mounted files must be readable by user 65532 (mode 0444 or `defaultMode: 0440` with `fsGroup: 65532`). `migrate` is the same image with the container arguments `["migrate"]` and the owner role's `DATABASE_URL`.
`bash scripts/image-smoke.sh <image>` does all of this against a throwaway database, and CI runs it on every change.

**Updating the login page** means a new image: the page is built into it (`UI_DIR=/ui`). To serve a page from a volume instead, mount it read-only and set `UI_DIR` to the mount.

## The database

The provider keeps its tables in the schema `oidc`. Two roles, so the running service cannot change the schema:

```sql
-- As a superuser: the database, an owner role for `migrate` and an application role for `serve`.
CREATE DATABASE wallet_oidc;
CREATE ROLE wallet_oidc_owner LOGIN PASSWORD '<random>';
CREATE ROLE wallet_oidc_app LOGIN PASSWORD '<random>';
ALTER DATABASE wallet_oidc OWNER TO wallet_oidc_owner;
```

Run the migrations as the owner (they create the schema, the tables and the indexes, and record themselves in `_sqlx_migrations`):

```bash
DATABASE_URL='postgres://wallet_oidc_owner:<password>@db.example.org:5432/wallet_oidc?sslmode=verify-full&sslrootcert=/etc/wallet-oidc/db-ca.crt' wallet-oidc migrate
```

Then give the application role data rights only (it never needs DDL):

```sql
-- As the owner, after the first `migrate` (and after any later migration that adds a table):
GRANT CONNECT ON DATABASE wallet_oidc TO wallet_oidc_app;
GRANT USAGE ON SCHEMA oidc TO wallet_oidc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA oidc TO wallet_oidc_app;
```

`serve` then uses `DATABASE_URL` with the application role. The test suite proves this split: a whole sign-in runs as a role with exactly these grants, and `CREATE TABLE`, `DROP TABLE`
and `ALTER TABLE` are refused to it. `migrate` is safe to run again: applied migrations are skipped (PostgreSQL logs a harmless notice that `_sqlx_migrations` already exists).
A released migration file is never edited; a change is a new numbered file.

**Back up `oidc.wallets`.** It is the only permanent data: the table that maps a wallet (chain and address) to its opaque `sub`. Lose it and every wallet is minted a new `sub` at its next
sign-in, so relying parties see new users. The other tables (`challenges`, `auth_codes`, `client_assertion_jtis`) hold minutes of data and need no backup.

## The signing key

The ID token is signed with ES256 (ECDSA on P-256 with SHA-256). The key is a **PKCS#8 PEM** (`BEGIN PRIVATE KEY`) that `SIGNING_KEY_FILE` names. Generate it where nobody else can read it and
move it straight into the secret store:

```bash
umask 077
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out signing-key.pem
openssl pkey -in signing-key.pem -pubout -out signing-key.pub   # the public half, for the rotation overlap
```

A key from `openssl ecparam -genkey` is a SEC1 key (`BEGIN EC PRIVATE KEY`) and is refused; convert it with `openssl pkcs8 -topk8 -nocrypt -in sec1.pem -out signing-key.pem`.
Start-up fails with a message that says what is wrong with the file and never prints any part of it.

The **key id** (`kid`) in every token header and in the JWKS is the RFC 7638 thumbprint of the public key. To know it before deploying:

```bash
openssl pkey -in signing-key.pem -pubout -outform DER | tail -c 65 > point.bin   # the uncompressed point: 04, x, y
x=$(tail -c +2 point.bin | head -c 32 | basenc --base64url | tr -d '=')
y=$(tail -c 32 point.bin | basenc --base64url | tr -d '=')
printf '{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}' "$x" "$y" | openssl dgst -sha256 -binary | basenc --base64url | tr -d '='; echo
rm point.bin
```

After deployment the same value is `keys[0].kid` at `/jwks.json`.

### Rotating the signing key (two keys overlap)

Relying parties cache the key set and refresh it when they meet an unknown `kid` (the identity contract says at most once every 30 seconds). Tokens live 5 minutes. A rotation therefore
publishes the old key beside the new one for a while:

1. **Make the new key** (above). Keep the old `signing-key.pem` and make its public half: `openssl pkey -in old-signing-key.pem -pubout -out previous-signing-key.pub`.
2. **Deploy both:** `SIGNING_KEY_FILE` = the new private key, `PREVIOUS_SIGNING_PUBLIC_KEY_FILE` = the old public key. Roll the Deployment. The provider refuses to start if the previous key is the
   same as the current one. `/jwks.json` now lists two keys (the current first); new tokens carry the new `kid`; tokens signed by the old key in the last minutes still verify.
3. **Check:** `curl -s https://login.example.org/jwks.json` shows two keys, and a sign-in produces a token whose header `kid` is the new key's.
4. **Wait** at least the longest key-set cache of any relying party (Keycloak refreshes on an unknown `kid`, so minutes; allow 24 hours if a relying party caches longer), which is far more than the
   5-minute token lifetime.
5. **Retire the old key:** unset `PREVIOUS_SIGNING_PUBLIC_KEY_FILE`, roll the Deployment, destroy the old private key.

**If the old key is compromised**, skip the overlap: replace `SIGNING_KEY_FILE` and leave `PREVIOUS_SIGNING_PUBLIC_KEY_FILE` unset, so the old key is never trusted again. Tokens already issued (at most five
minutes old) stop verifying at the relying parties' next key refresh, and people sign in again.

## Registering a client

A relying party is one object in the `CLIENTS_FILE` JSON array. The file holds no secret: only the SHA-256 of a client secret, or public keys. A change takes effect when the provider restarts
(a bad file stops the start with a message naming the client and the rule).

```json
[
  {
    "client_id": "keycloak",
    "name": "Keycloak (Meddleware accounts)",
    "redirect_uris": ["https://accounts.example.org/realms/meddleware/broker/wallet/endpoint"],
    "auth": { "method": "client_secret_basic", "secret_sha256": "<hex of sha256(secret)>" },
    "statement": "Sign in to Meddleware through Keycloak. This shares a stable pseudonymous identifier.",
    "scopes": ["openid", "wallets"]
  }
]
```

| Member | Rule |
| --- | --- |
| `client_id` | 1 to 128 characters of letters, digits and `-._~` (no colon). Unique. |
| `name` | For operators and logs. |
| `redirect_uris` | 1 to 16 addresses, each `https` (`http` only for `localhost`, `127.0.0.1`, `[::1]` and only with `ALLOW_INSECURE_HTTP=1`), with no query, no fragment, no user information and no wildcard. A request's `redirect_uri` must equal one **exactly**: no prefix, no other port, no trailing slash, no case change. |
| `auth` | Exactly one method. A client may use only its registered method. |
| `statement` | The sentence the wallet shows when the person signs. Name the relying party and what is granted. One line, at most 1024 bytes. It is part of the signed text, so changing it changes what people sign. |
| `scopes` | A subset of `openid`, `wallets`, including `openid`. `wallets` lets the client receive the `wallets` claim (the chain and address): grant it only to a client that needs the address. |

**A client secret** (`client_secret_basic`): make a long random secret, give the secret to the relying party, put only its hash in the file:

```bash
secret=$(openssl rand -base64 33 | tr -d '\n=' | tr '+/' '-_')
printf '%s' "$secret" | sha256sum | cut -d' ' -f1    # the value for "secret_sha256"
```

There is one secret per client, so rotating it means changing the hash and the relying party's copy together (a short window of failed exchanges; sign-ins in flight fail at the token step
and start again). For a rotation with no gap, register the client with `private_key_jwt` instead.

**A private key** (`private_key_jwt`): the relying party signs an ES256 assertion; register its public keys as a JWK set. List two keys during a rotation and remove the old one afterwards:

```json
"auth": { "method": "private_key_jwt", "jwks": { "keys": [ { "kty": "EC", "crv": "P-256", "kid": "key-1", "x": "<base64url>", "y": "<base64url>" } ] } }
```

The assertion must be an ES256 JWT with `iss` and `sub` equal to the client id, `aud` equal to the token endpoint URL (`<ISSUER>/token`) or the issuer, `exp` at most 5 minutes ahead, and a unique
`jti` (kept until `exp`; a second use is refused as a replay). `x` and `y` are the base64url coordinates, as in the key-id commands above.

**What the relying party must be configured with** (Keycloak, as a generic OpenID Connect identity provider, or any other client): the issuer's discovery URL
(`<ISSUER>/.well-known/openid-configuration`), client authentication by secret (Basic) or by signed JWT with the key above, scopes `openid` (and `wallets` if allowed), and PKCE with `S256`
**on**. A request without a `state`, without PKCE or with `plain` is refused by design. The provider has no userinfo endpoint: the relying party must take the user from the ID token.

## The login page

`UI_DIR` holds the static page (`index.html` and its scripts, styles and images), served at `/ui/` with `Cache-Control: no-cache`. `GET /authorize` returns `index.html`'s content with the
request still in the URL; the page posts it to `/challenge` and `/verify`. Only files with the extensions html, js, mjs, css, svg, png, ico, json, txt and woff2 are served, and a name may contain only letters,
digits, `-`, `_` and `.` (never a leading dot). The content security policy allows only the provider's own scripts, styles, images and connections, so the page may load nothing from elsewhere. If the
directory is absent, `/ui/` answers 404 and `/authorize` returns a small built-in page that says the sign-in page is not installed.

### Building and installing the page

The page is the TypeScript project in [`ui/`](../ui/README.md). Build it with Node 22.18 or later (Node 26 in CI) and point `UI_DIR` at the result:

```bash
cd ui
npm ci                  # installs from the lock file (written by npm 11.20); the only network use is the npm registry
npm run build           # writes ui/dist: index.html and assets/index-<hash>.js and assets/style-<hash>.css
npm run check:dist      # one script, one stylesheet, nothing inline, no external host, only files the provider serves
UI_DIR=$PWD/dist wallet-oidc serve
```

The build uses `base: '/ui/'`, so the page asks for `/ui/assets/…`, which the provider serves from `UI_DIR/assets/…` with `Cache-Control: no-cache` (a new build is picked up at once; the names are hashed).
Copy the whole `dist/` folder into the image or volume `UI_DIR` names; the provider reads it on every request, so no restart is needed. Every file in it must have a name and an extension from the lists
above (`check:dist` checks this, and `cargo test` serves the build through the real router). The page needs no setting of its own: it reads the request from its address and calls `/challenge` and `/verify` on
the origin it was loaded from, so the provider and the page must be served from one origin (the issuer's).

## What is stored, and what is purged

| Table | Holds | Lifetime | Removed by |
| --- | --- | --- | --- |
| `oidc.challenges` | the stored challenge and its authorization request | 5 minutes | `verify` (spent in one step, success or failure); the purge; deleting an address's expired rows when it asks for a new one |
| `oidc.auth_codes` | the SHA-256 of an authorization code and what it is bound to | 60 seconds | `token` (spent in one step); the purge |
| `oidc.client_assertion_jtis` | the id of each `private_key_jwt` assertion used | until the assertion's expiry plus 30 seconds | the purge |
| `oidc.wallets` | (chain, address) and its `sub` | permanent | never |

A background task purges expired rows **every minute**; adding a challenge also deletes that address's expired ones. Codes and access tokens are never stored in clear (the access token is not stored at
all: it is an opaque value that authorises nothing; see the README). The caps `MAX_CHALLENGES_PER_ADDRESS` (default 5) and `MAX_CHALLENGES_GLOBAL` (default 10000) count only unexpired challenges and are
exact under concurrency; at an address's cap the oldest challenge of that address is dropped for the new one (so nobody can lock an address's owner out), and only a request over the table-wide cap gets `429` with `{"error":"too_many_challenges"}`.

## Metrics

`GET /metrics` on `METRICS_LISTEN` (Prometheus text, no labels, so nothing from a request can appear in it). All are counters.

| Metric | Counts |
| --- | --- |
| `wallet_oidc_authorize_page_total` | authorization requests answered with the login page |
| `wallet_oidc_authorize_error_page_total` | answered with an error page (unknown client or redirect URI) |
| `wallet_oidc_authorize_error_redirect_total` | answered with an error redirect |
| `wallet_oidc_challenges_issued_total` | challenges issued |
| `wallet_oidc_challenges_refused_total` | challenge requests refused or capped |
| `wallet_oidc_verifications_succeeded_total` | signatures verified and codes minted |
| `wallet_oidc_verifications_failed_total` | verifications that failed (signature, expiry, reuse) |
| `wallet_oidc_tokens_issued_total` | token responses issued |
| `wallet_oidc_tokens_refused_total` | token requests refused |
| `wallet_oidc_purged_rows_total` | expired rows removed |
| `wallet_oidc_purge_failures_total` | purge runs that failed |

Useful alerts: a rising `wallet_oidc_purge_failures_total` (the database is unwell), a sudden rise in `wallet_oidc_tokens_refused_total` (a client misconfigured, or someone guessing codes), `wallet_oidc_challenges_refused_total`
rising with 429s (a flood; tighten the ingress limit).

## Logs

JSON on standard error, one line per request: `request_id`, `method`, a fixed `route` label, `status` and, for a failure, a fixed `reason` word (`signature_rejected`, `unknown_or_used_code`,
`basic_authentication_failed`, `assertion_replayed`, `unknown_redirect_uri`, ...). **Never** an address, signature, signed text, code, token, assertion, secret, `state`, `nonce`, query string or
raw path; a test captures the logs of a full flow and asserts this. `RUST_LOG` sets the level (default `info`).

## Running it locally

```bash
bash scripts/test-postgres.sh start                       # a throwaway PostgreSQL with TLS (DOCKER=podman for podman); prints where env.sh is
. "${TMPDIR:-/tmp}/wallet-oidc-test-pg/env.sh"            # TEST_DATABASE_URL (superuser, verify-full)
export DATABASE_URL="$(printf '%s' "$TEST_DATABASE_URL" | sed 's#/postgres?#/wallet_oidc?#')"
# create the database, key and clients file as above, then:
export ISSUER=http://127.0.0.1:8080 ALLOW_INSECURE_HTTP=1 CHAINS=sui:testnet SIGNING_KEY_FILE=signing-key.pem CLIENTS_FILE=clients.json
cargo run -p wallet-oidc -- migrate
cargo run -p wallet-oidc -- serve                         # then: curl -s localhost:8080/.well-known/openid-configuration
bash scripts/test-postgres.sh stop
```

## Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| `serve` exits at once with `X is not set` or `X is not valid: ...` | the named variable; the message never repeats the value. Fix it and start again. |
| `SIGNING_KEY_FILE or PREVIOUS_SIGNING_PUBLIC_KEY_FILE: not a PKCS#8 P-256 (ES256) private key` or `... not a PEM block with the expected label` | the file is RSA, another curve, or SEC1 (`BEGIN EC PRIVATE KEY`), or the previous key is not an SPKI `BEGIN PUBLIC KEY` PEM: regenerate with the commands above, or convert it |
| `CLIENTS_FILE: client `x`: ...` | the registry rule named in the message (an `http` redirect URI, a short hash, a missing `openid` scope, ...) |
| `/readyz` is 503 | the database is unreachable or refuses the role; check `DATABASE_URL`, the CA file and the grants |
| the page says the sign-in link is not valid | the `client_id` or `redirect_uri` is not registered, **exactly**; compare character by character |
| `invalid_scope` at the redirect | the client asked for a scope it is not registered for (for example `wallets`) |
| every wallet gets a new `sub` after a restore | `oidc.wallets` was not restored from backup |
| a relying party rejects tokens after a rotation | it has the old key set cached; it refreshes on an unknown `kid`, or restart it; keep the overlap longer |
| `invalid_client` at `/token` | wrong secret, wrong method for this client, an expired or replayed assertion, or an `aud` that is neither the token endpoint nor the issuer |
| `invalid_grant` at `/token` | the code was already used, expired (60 seconds), belongs to another client, or the `redirect_uri` or `code_verifier` does not match |
