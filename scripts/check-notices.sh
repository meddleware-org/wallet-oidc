#!/usr/bin/env bash
# Fails unless the image's licence notices file lists every crate linked into the binary and every production package of the login page.
#
#   bash scripts/check-notices.sh <THIRD_PARTY_LICENSES.txt>
#
# The notices file is written by the Dockerfile's `notices` stage (cargo-about for the crates, `mw-third-party-licenses` for the page).
# `cargo about --fail` already refuses a licence that about.toml does not accept; this check proves the file is not out of date: a crate
# or package added to Cargo.lock or ui/package-lock.json without the notices being regenerated (a stale file, a wrong target list, a
# generator that skipped a crate) stops CI, so the Apache-2.0 and MIT notice clauses keep being met.
#
# The expected crates are those `cargo tree` lists for the `wallet-oidc` package on the two musl targets the image is built for, through normal
# (not dev, not build) dependency edges, which is what cargo-about lists too (`cargo metadata` over-approximates: it unifies the features of
# the whole workspace and so names crates, such as sqlx-mysql, that the binary never links). The expected packages are the lock file's
# entries that are neither `dev` nor `optional`, the set `mw-third-party-licenses` writes.
#
# Needs: bash, cargo, jq, grep. Exit codes: 0 up to date, 1 something is missing, 2 bad usage.
set -euo pipefail

notices="${1:-}"
[ -n "$notices" ] && [ -s "$notices" ] || { echo "usage: check-notices.sh <THIRD_PARTY_LICENSES.txt> (a non-empty file)" >&2; exit 2; }

# The repository root, so the script works from any directory.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

# The union of the crates linked on the two release targets, as "name version", one per line. `cargo tree` prints "name vX.Y.Z" with
# optional markers such as "(*)" (already listed) and "(proc-macro)", which the sed removes.
expected_crates() {
  local target
  for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
    (cd "$root" && cargo tree --locked -p wallet-oidc --target "$target" -e normal --prefix none --format '{p}')
  done | sed -E 's/ \((\*|proc-macro|[^)]*)\)//g; s/^([^ ]+) v([^ ]+).*/\1 \2/' | sort -u
}

# The production packages of the login page, as "name@version", one per line.
expected_packages() {
  jq -r '
    .packages | to_entries[]
    | select(.key | startswith("node_modules/"))
    | select((.value.dev // false) | not)
    | select((.value.optional // false) | not)
    | "\(.key | sub("^.*node_modules/"; ""))@\(.value.version)"
  ' "$root/ui/package-lock.json" | sort -u
}

missing=0
crates=0
while IFS= read -r line; do
  crates=$((crates + 1))
  # cargo-about writes each crate as "  - name version" or "  - name version (repository)" under its licence (about.hbs).
  if ! grep -qxF -- "  - ${line}" "$notices" && ! grep -qF -- "  - ${line} (" "$notices"; then
    echo "missing crate: ${line}" >&2
    missing=$((missing + 1))
  fi
done < <(expected_crates)

packages=0
while IFS= read -r line; do
  packages=$((packages + 1))
  # mw-third-party-licenses writes "name@version  (licence)" between two rules.
  if ! grep -qF -- "${line}  (" "$notices"; then
    echo "missing package: ${line}" >&2
    missing=$((missing + 1))
  fi
done < <(expected_packages)

if [ "$crates" -eq 0 ] || [ "$packages" -eq 0 ]; then
  echo "the dependency graph or the lock file lists nothing (crates: ${crates}, packages: ${packages})" >&2
  exit 1
fi
if [ "$missing" -ne 0 ]; then
  echo "${notices}: ${missing} missing; regenerate it (docker build --target notices) and commit the lock file changes together" >&2
  exit 1
fi
echo "${notices}: lists all ${crates} crates and ${packages} login page packages"
