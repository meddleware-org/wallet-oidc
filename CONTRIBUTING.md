# Contributing to wallet-oidc

Thank you for looking. wallet-oidc is part of [Meddleware](https://meddleware.co.uk): open tools you can use, take everything when you leave,
and run yourself. This file says how to build it, test it and propose a change.

## Build and test

```bash
cargo fmt --check                                                       # formatting
cargo clippy --workspace --all-targets --locked -- -D warnings          # lints; missing docs on any item, private ones included, fail the build
cargo test --workspace --locked                                         # the hermetic tests: no network; the PostgreSQL half runs when TEST_DATABASE_URL is set
cargo llvm-cov --workspace --locked --summary-only --fail-under-lines 90   # line coverage, floor 90 % (needs cargo-llvm-cov)
cargo deny check                                                        # advisories, licences, bans, sources (needs cargo-deny)
```

CI runs the same commands on every push and pull request (`.github/workflows/`), with a throwaway PostgreSQL over TLS for the database half of the tests (`bash scripts/test-postgres.sh start`, then `. "${TMPDIR:-/tmp}/wallet-oidc-test-pg/env.sh"`; `DOCKER=podman` works; `stop` removes it). A change is ready when they all pass locally.

## Proposing a change

1. Open an issue first for anything larger than a fix, so the design can be agreed before the work.
2. Keep a change to one purpose. Write a short subject line in the imperative ("Fix the relay timeout"), and say why in the pull request.
3. Add or update tests with the behaviour they cover. A bug fix comes with a test that failed before it.
4. Add a line to `CHANGELOG.md` under `Unreleased`.
5. Security problems go to the address in [`SECURITY.md`](SECURITY.md), never to a public issue.

## House rules

- **Licence.** Everything here is [0BSD](LICENSE). By contributing you agree your contribution is released under it.
- **Versions.** Until the platform's mainnet launch, every release is a patch bump, breaking changes included; the changelog says what broke.
- **The signed text is versioned.** A change to the message layout in `crates/wallet-siwx/src/challenge.rs` is a new message version and a change to the golden test, never a silent edit.
- **No secrets, no personal data** in code, tests, fixtures, comments or commit messages.
- **Privacy.** Nothing is stored in a visitor's browser before they act, and nothing is sent to a host the project does not document. No telemetry, analytics or tracking.
- **Open standards.** Where a standard exists and fits, use it; [`docs/DESIGN.md`](docs/DESIGN.md) lists the ones this project speaks (CAIP-2, CAIP-10, CAIP-122, EIP-4361, OpenID Connect).

## Documentation

Every file explains itself, line by line where the code is not self-evident:

- a header on every file saying what it is for;
- a doc comment on every declaration (TSDoc, `///` in Rust and Move, Go doc comments), private ones included;
- comments that say **why**, cite the decision, issue or standard behind a choice, and are updated with the code;
- no `TODO` or `FIXME` without an issue or follow-up reference on the same line;
- every command a document shows has been run, and every link resolves.
