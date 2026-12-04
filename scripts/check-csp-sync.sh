#!/usr/bin/env bash
# Fails when the Content-Security-Policy the end-to-end tests of the login page apply is not the one the provider sends.
#
# The browser tests (ui/e2e) serve the built page with a copy of the provider's policy, so a violation in the test is a violation in
# production. A copy can drift, so this script compares it with the constant in crates/wallet-oidc/src/middleware.rs. The Rust test
# `csp_fixture_matches_the_provider` in crates/wallet-oidc/tests/ui_dist.rs makes the same comparison inside `cargo test`.
#
# Usage:   scripts/check-csp-sync.sh        (from anywhere; paths are found from this script's own location)
# Exit:    0 the two are identical; 1 they differ or one could not be read.
# Effects: reads two files; writes nothing.

set -euo pipefail

# The repository root, found from this file so the script works from any directory.
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_file="$root/crates/wallet-oidc/src/middleware.rs"
fixture_file="$root/ui/e2e/fixtures/csp.txt"

# The string between the quotes of `pub const CONTENT_SECURITY_POLICY: &str = "...";` (the policy has no quote or backslash in it).
provider="$(grep -o 'CONTENT_SECURITY_POLICY: &str = "[^"]*"' "$source_file" | sed 's/^[^"]*"//; s/"$//')"
# The fixture is one line of text; command substitution drops its final newline.
fixture="$(cat "$fixture_file")"

if [ -z "$provider" ]; then
  echo "check-csp-sync: could not find CONTENT_SECURITY_POLICY in $source_file" >&2
  exit 1
fi
if [ "$provider" != "$fixture" ]; then
  echo "check-csp-sync: the test policy differs from the provider's" >&2
  echo "  provider: $provider" >&2
  echo "  fixture:  $fixture" >&2
  exit 1
fi
echo "check-csp-sync: the test policy equals the provider's"
