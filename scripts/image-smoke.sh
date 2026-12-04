#!/usr/bin/env bash
# Smoke test of the built wallet-oidc image: runs it the way the cluster does (a read-only root file system, every capability dropped,
# user 65532, no shell) against a throwaway PostgreSQL with TLS, and checks what a relying party and a browser would see.
#
#   bash scripts/image-smoke.sh <image-ref>            # e.g. wallet-oidc:ci or localhost/wallet-oidc:dev
#
# What it proves, in order:
#   1. the image is configured as released: user 65532:65532, entrypoint /wallet-oidc, default command serve, UI_DIR=/ui, licence label
#   2. `migrate` applies the schema as the owner role (twice: a second run is harmless) and prints "schema up to date"
#   3. `serve` starts with only the environment and three mounted files (key, clients, database CA) and no writable path
#   4. /healthz and /readyz answer 200 (readiness proves the application role reaches PostgreSQL over verify-full TLS)
#   5. discovery and /jwks.json describe the issuer and the ES256 key
#   6. /authorize for a registered client returns the built login page with the provider's security headers, an unknown client does not
#   7. the page's script and stylesheet are served from /ui/assets/, and /metrics answers on the separate metrics listener
#
# Environment (all optional):
#   DOCKER        the container tool, podman or docker (default: podman if installed, else docker)
#   SMOKE_PORT    host port of the public listener (default 18080); the metrics listener uses SMOKE_PORT + 1000
#   PG_PORT       host port of the throwaway PostgreSQL (default 55433, as scripts/test-postgres.sh)
#
# Needs: bash, curl, jq, openssl, and podman or docker. The containers use the host network so the database's certificate (it names
# localhost and 127.0.0.1) verifies exactly as in production; the provider listens on 127.0.0.1 only.
# Side effects: starts and removes two containers (wallet-oidc-smoke and the test database) and a temporary directory; nothing else.
# Exit codes: 0 every check passed, 1 a check failed (the reason is printed, with the provider's log), 2 bad usage.
set -euo pipefail

image="${1:-}"
[ -n "$image" ] || { echo "usage: image-smoke.sh <image-ref>" >&2; exit 2; }
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# Podman if it is installed (rootless, as the maintainer runs it), docker otherwise (as CI does).
if [ -n "${DOCKER:-}" ]; then
  docker="$DOCKER"
elif command -v podman > /dev/null; then
  docker=podman
else
  docker=docker
fi
export DOCKER="$docker"
port="${SMOKE_PORT:-18080}"
metrics_port="$((port + 1000))"
pg_port="${PG_PORT:-55433}"
export PG_PORT="$pg_port"
name="wallet-oidc-smoke"
work="$(mktemp -d)"
export PG_DIR="$work/pg"
# Nothing here is secret, but the provider runs as 65532 and must read the mounted files, so the directory is world-readable.
conf="$work/conf"
mkdir -p "$conf"
chmod 0755 "$work" "$conf"

# `failed` is the flag the last line reads; the clean-up below always runs, whatever happens.
failed=0
# fail <message>: prints the reason on standard error and stops the script with status 1 (the trap then prints the provider's log).
fail() {
  echo "FAIL: $*" >&2
  failed=1
  exit 1
}
# cleanup: on any failure prints the provider's log (it holds no secret), then removes both containers and the temporary directory.
cleanup() {
  status=$?
  if [ "$status" -ne 0 ]; then
    echo "--- provider log ---" >&2
    "$docker" logs "$name" >&2 2>&1 || true
  fi
  "$docker" rm -f "$name" > /dev/null 2>&1 || true
  bash "$root/scripts/test-postgres.sh" stop > /dev/null 2>&1 || true
  rm -rf "$work"
  exit "$status"
}
trap cleanup EXIT

# --- 1. the image as released ---------------------------------------------------------------------------------------------------
# inspect <go-template>: one field of the image's configuration.
inspect() { "$docker" image inspect --format "$1" "$image"; }
[ "$(inspect '{{.Config.User}}')" = "65532:65532" ] || fail "the image does not run as 65532:65532"
[ "$(inspect '{{json .Config.Entrypoint}}')" = '["/wallet-oidc"]' ] || fail "the entrypoint is not /wallet-oidc"
[ "$(inspect '{{json .Config.Cmd}}')" = '["serve"]' ] || fail "the default command is not serve"
inspect '{{range .Config.Env}}{{println .}}{{end}}' | grep -qx 'UI_DIR=/ui' || fail "UI_DIR is not /ui"
[ "$(inspect '{{index .Config.Labels "org.opencontainers.image.licenses"}}')" = "0BSD" ] || fail "the licence label is not 0BSD"
echo "ok: image configuration"

# --- the database, the key, the clients and the roles -----------------------------------------------------------------------------
bash "$root/scripts/test-postgres.sh" start > /dev/null
pg_name="${PG_NAME:-wallet-oidc-test-pg}"
# psql <args>: the database's own client, run inside the test database's container (a local socket, so no password is needed).
psql() { "$docker" exec -i "$pg_name" psql -v ON_ERROR_STOP=1 -q -U postgres "$@"; }
owner_password="$(openssl rand -hex 16)"
app_password="$(openssl rand -hex 16)"
# The database and its two roles as docs/OPERATIONS.md describes them: the owner migrates, the application role has data rights only.
psql -d postgres <<SQL
CREATE DATABASE wallet_oidc;
CREATE ROLE wallet_oidc_owner LOGIN PASSWORD '${owner_password}';
CREATE ROLE wallet_oidc_app LOGIN PASSWORD '${app_password}';
ALTER DATABASE wallet_oidc OWNER TO wallet_oidc_owner;
SQL

# The ES256 key, in the format the provider requires (PKCS#8 PEM), and the database's throwaway CA.
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$conf/signing-key.pem" 2> /dev/null
cp "$PG_DIR/certs/ca.crt" "$conf/db-ca.crt"
# One registered client: a secret client whose redirect URI is https, so the provider runs without ALLOW_INSECURE_HTTP, as in production.
client_secret="$(openssl rand -hex 24)"
secret_hash="$(printf '%s' "$client_secret" | openssl dgst -sha256 | sed 's/^.*= //')"
redirect_uri="https://app.example.org/callback"
cat > "$conf/clients.json" <<JSON
[
  {
    "client_id": "smoke",
    "name": "Image smoke test",
    "redirect_uris": ["${redirect_uri}"],
    "auth": { "method": "client_secret_basic", "secret_sha256": "${secret_hash}" },
    "statement": "Sign in to the smoke test. This shares a stable pseudonymous identifier.",
    "scopes": ["openid"]
  }
]
JSON
chmod 0644 "$conf/signing-key.pem" "$conf/db-ca.crt" "$conf/clients.json"

# The container's restrictions are the cluster's: a read-only root file system (podman would otherwise add writable /tmp and /run),
# no capability, no privilege gain, the nonroot user. The three files are mounted read-only; nothing else is writable.
run_args=(--read-only --cap-drop=ALL --security-opt no-new-privileges --user 65532:65532 --network host
  -v "$conf:/etc/wallet-oidc:ro"
  -e ISSUER=https://login.example.org
  -e "LISTEN=127.0.0.1:${port}" -e "METRICS_LISTEN=127.0.0.1:${metrics_port}"
  -e SIGNING_KEY_FILE=/etc/wallet-oidc/signing-key.pem -e CLIENTS_FILE=/etc/wallet-oidc/clients.json)
if "$docker" --version | grep -qi podman; then run_args+=(--read-only-tmpfs=false); fi
# database_url <role> <password>: the connection string a container uses; the host network makes 127.0.0.1 the database, and its CA is a mounted file.
database_url() {
  printf 'postgres://%s:%s@127.0.0.1:%s/wallet_oidc?sslmode=verify-full&sslrootcert=/etc/wallet-oidc/db-ca.crt' "$1" "$2" "$pg_port"
}

# --- 2. migrate ---------------------------------------------------------------------------------------------------------------------
for round in 1 2; do
  out="$("$docker" run --rm "${run_args[@]}" -e "DATABASE_URL=$(database_url wallet_oidc_owner "$owner_password")" "$image" migrate 2> /dev/null)" \
    || fail "migrate failed (run ${round})"
  [ "$out" = "schema up to date" ] || fail "migrate printed '${out}'"
done
psql -d wallet_oidc <<'SQL'
GRANT CONNECT ON DATABASE wallet_oidc TO wallet_oidc_app;
GRANT USAGE ON SCHEMA oidc TO wallet_oidc_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA oidc TO wallet_oidc_app;
SQL
echo "ok: migrate (twice)"

# --- 3. serve -----------------------------------------------------------------------------------------------------------------------
"$docker" rm -f "$name" > /dev/null 2>&1 || true
"$docker" run -d --name "$name" "${run_args[@]}" -e "DATABASE_URL=$(database_url wallet_oidc_app "$app_password")" "$image" > /dev/null \
  || fail "serve did not start"
[ "$("$docker" inspect --format '{{.HostConfig.ReadonlyRootfs}}' "$name")" = "true" ] || fail "the root file system is not read-only"

# --- 4. health ----------------------------------------------------------------------------------------------------------------------
base="http://127.0.0.1:${port}"
ready=0
for _ in $(seq 1 60); do
  if [ "$(curl -s -o /dev/null -w '%{http_code}' "$base/readyz" || true)" = "200" ]; then ready=1; break; fi
  [ "$("$docker" inspect --format '{{.State.Running}}' "$name")" = "true" ] || fail "serve exited"
  sleep 1
done
[ "$ready" = 1 ] || fail "/readyz did not answer 200 within 60 seconds"

# One request: the status in $status, the headers in $work/headers and the body in $work/body.
get() {
  status="$(curl -s -o "$work/body" -D "$work/headers" -w '%{http_code}' "$@" || true)"
}
# header <name>: the first value of a response header of the last request (names compare without case).
header() { grep -i "^$1:" "$work/headers" | head -n 1 | cut -d: -f2- | tr -d '\r' | sed 's/^ *//'; }

get "$base/healthz"
[ "$status" = 200 ] || fail "/healthz answered ${status}"
get "$base/readyz"
[ "$status" = 200 ] || fail "/readyz answered ${status}"
echo "ok: /healthz and /readyz"

# --- 5. discovery and keys ---------------------------------------------------------------------------------------------------------
get "$base/.well-known/openid-configuration"
[ "$status" = 200 ] || fail "discovery answered ${status}"
jq -e '.issuer == "https://login.example.org" and .jwks_uri == "https://login.example.org/jwks.json"
  and (.id_token_signing_alg_values_supported | index("ES256")) and (.code_challenge_methods_supported | index("S256"))' "$work/body" > /dev/null \
  || fail "the discovery document does not describe the issuer and ES256 with PKCE S256"
get "$base/jwks.json"
[ "$status" = 200 ] || fail "/jwks.json answered ${status}"
jq -e '(.keys | length) == 1 and .keys[0].kty == "EC" and .keys[0].crv == "P-256" and .keys[0].alg == "ES256" and (.keys[0].kid | length) > 0
  and (.keys[0] | has("d") | not)' "$work/body" > /dev/null || fail "the key set is not one public ES256 key"
echo "ok: discovery and /jwks.json"

# --- 6. /authorize -----------------------------------------------------------------------------------------------------------------
# The PKCE challenge of the RFC 7636 appendix B verifier; any 43-character base64url value would do.
challenge="E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
query="response_type=code&client_id=smoke&redirect_uri=$(jq -rn --arg u "$redirect_uri" '$u|@uri')&scope=openid&state=smoke-state&nonce=smoke-nonce&code_challenge=${challenge}&code_challenge_method=S256"
get "$base/authorize?${query}"
[ "$status" = 200 ] || fail "/authorize answered ${status} for a registered client"
header content-type | grep -qi '^text/html' || fail "/authorize is not text/html"
csp="$(header content-security-policy)"
case "$csp" in
  "default-src 'none'; script-src 'self'; style-src 'self'"*) ;;
  *) fail "/authorize carries no strict Content-Security-Policy (got '${csp}')" ;;
esac
case "$csp" in *unsafe*) fail "the policy allows unsafe sources" ;; esac
[ "$(header x-content-type-options)" = "nosniff" ] || fail "no X-Content-Type-Options: nosniff"
[ "$(header referrer-policy)" = "no-referrer" ] || fail "no Referrer-Policy: no-referrer"
grep -qi '^set-cookie:' "$work/headers" && fail "the page sets a cookie"
grep -q 'not installed' "$work/body" && fail "/authorize returned the built-in fallback page: the image's /ui is missing"
grep -q '<script type="module"' "$work/body" || fail "/authorize is not the built login page"
script="$(grep -o 'src="/ui/assets/[^"]*\.js"' "$work/body" | head -n 1 | sed 's/^src="//; s/"$//')"
style="$(grep -o 'href="/ui/assets/[^"]*\.css"' "$work/body" | head -n 1 | sed 's/^href="//; s/"$//')"
[ -n "$script" ] && [ -n "$style" ] || fail "the page names no script or stylesheet under /ui/assets/"
cp "$work/body" "$work/page.html"
get "$base/authorize?${query/client_id=smoke/client_id=unknown}"
[ "$status" != 200 ] || ! grep -q '<script type="module"' "$work/body" || fail "an unknown client got the login page"
echo "ok: /authorize returns the login page with its security headers (unknown client refused)"

# --- 7. the page's files and the metrics --------------------------------------------------------------------------------------------
get "$base${script}"
[ "$status" = 200 ] || fail "${script} answered ${status}"
header content-type | grep -qi 'javascript' || fail "${script} is not served as JavaScript"
[ -s "$work/body" ] || fail "${script} is empty"
get "$base${style}"
[ "$status" = 200 ] || fail "${style} answered ${status}"
header content-type | grep -qi '^text/css' || fail "${style} is not served as CSS"
get "$base/ui/"
[ "$status" = 200 ] || fail "/ui/ answered ${status}"
cmp -s "$work/body" "$work/page.html" || fail "/ui/ is not the page /authorize returns"
get "http://127.0.0.1:${metrics_port}/metrics"
[ "$status" = 200 ] || fail "/metrics answered ${status}"
grep -q '^wallet_oidc_authorize_page_total [1-9]' "$work/body" || fail "/metrics did not count the authorization request"
echo "ok: /ui/assets and /metrics"

[ "$failed" = 0 ] || exit 1
echo "image smoke test passed: ${image}"
