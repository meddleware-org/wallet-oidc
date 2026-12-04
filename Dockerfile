# =============================================================================
# wallet-oidc: one image, one static binary: /wallet-oidc <serve|migrate>, and the login page in /ui.
# =============================================================================
# Multi-stage build with cargo-chef for dependency-layer caching:
#   ui       Node builds the login page (ui/dist) and collects the licences of its production packages
#   chef     the Rust toolchain, the musl C toolchain and cargo-chef
#   planner  computes the dependency recipe from Cargo.toml and Cargo.lock
#   notices  cargo-about licence notices of the binary, joined with the page's (fails on an unaccepted licence)
#   builder  compiles the dependencies (cached), then the binary (--locked), for the musl target of the build's own architecture
#   runtime  distroless/static: CA certificates, tzdata and the nonroot user, nothing else
#
# Why a static musl binary on distroless/static: the provider needs no libc, no shell and no OpenSSL. TLS to PostgreSQL is rustls on
# ring (sqlx), and ES256 is ring too, so nothing links to libssl. The cc-debian13 base the other Rust images use carries the fixable
# libssl3t64 advisories of FU-0227; this base has no such package, so the image passes its own Trivy scan today.
#
# Every base image is pinned by digest (the multi-arch index); bump the tag and the digest together. Each architecture is built on its
# own native runner (docker-publish.yml), so the Rust stage compiles for the architecture it runs on and `uname -m` names the target.
# =============================================================================

# ── ui: the login page ───────────────────────────────────────────────────────
# The page is static files, so this stage runs on the builder's architecture and its output serves every target.
FROM --platform=$BUILDPLATFORM docker.io/library/node:26-slim@sha256:0266f6c9d930c7e62881a56f737231ea23fc02b0e96703da0784a09032f71389 AS ui
# No tool in the build may send telemetry or look for updates.
ENV DO_NOT_TRACK=1 NPM_CONFIG_UPDATE_NOTIFIER=false NPM_CONFIG_FUND=false NPM_CONFIG_AUDIT=false
WORKDIR /ui
# The lock file first, so the install layer is reused until a dependency changes.
COPY ui/package.json ui/package-lock.json ./
# npm 11.20 wrote the lock file, so `npm ci` reads it exactly; the node image ships an older npm.
RUN npx -y npm@11.20.0 ci
COPY ui/ ./
# Build, prove the build is what the provider can serve (one script, one stylesheet, nothing inline), and write the licence texts of the
# packages in the bundle. The licence file goes outside dist/: the provider serves only listed extensions from UI_DIR.
RUN mkdir -p /out \
 && npm run build \
 && npm run check:dist \
 && npx mw-third-party-licenses --check \
 && mv dist/THIRD_PARTY_LICENSES /out/THIRD_PARTY_LICENSES.ui.txt \
 && cp -r dist /out/ui

# ── chef: the Rust toolchain with the musl C toolchain ───────────────────────
# `ring` and sqlx's rustls compile C and assembly, so the musl target needs a musl C compiler: musl-tools provides `musl-gcc` for the
# architecture of the image (x86_64 or aarch64), so no cross toolchain is involved.
FROM docker.io/library/rust:1-slim@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS chef
RUN apt-get update \
 && apt-get install -y --no-install-recommends musl-tools \
 && rm -rf /var/lib/apt/lists/* \
 && target="$(uname -m)-unknown-linux-musl" \
 && rustup target add "${target}" \
 && echo "${target}" > /musl-target
# The cc crate reads the compiler for each target from CC_<target>; musl-gcc links against musl and nothing else.
ENV CC_x86_64_unknown_linux_musl=musl-gcc CC_aarch64_unknown_linux_musl=musl-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
    CARGO_TERM_COLOR=never DO_NOT_TRACK=1
RUN cargo install cargo-chef --version 0.1.78 --locked
WORKDIR /src

# ── planner: derive the dependency recipe ────────────────────────────────────
FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

# ── notices: licence notices (Apache-2.0 section 4(a) and the MIT and BSD notice clauses) ──
FROM chef AS notices
RUN cargo install --locked --version 0.9.2 --features cli cargo-about
COPY . .
COPY --from=ui /out/THIRD_PARTY_LICENSES.ui.txt /ui-licences.txt
# The Rust notices come first, then the page's. The grep proves the Apache text is there (the crates under it need it to travel).
RUN mkdir -p /out \
 && cargo about generate --locked --fail -c about.toml --manifest-path crates/wallet-oidc/Cargo.toml about.hbs > /out/THIRD_PARTY_LICENSES.txt \
 && { printf '\n\nThird-party software in the login page (ui/dist), from the production packages in ui/package-lock.json\n'; \
      printf '=====================================================================================================\n\n'; \
      cat /ui-licences.txt; } >> /out/THIRD_PARTY_LICENSES.txt \
 && grep -q 'Apache License' /out/THIRD_PARTY_LICENSES.txt

# ── builder: compile the dependencies (cached), then the binary ──────────────
FROM chef AS builder
COPY --from=planner /src/recipe.json recipe.json
RUN cargo chef cook --release --locked --target "$(cat /musl-target)" --recipe-path recipe.json -p wallet-oidc
COPY . .
# The release profile (LTO, one codegen unit, stripped, panic = abort) is the one in Cargo.toml. The two checks that follow prove the
# binary is static: a static executable has no interpreter (INTERP segment) and names no shared library (NEEDED entry).
RUN cargo build --release --locked --target "$(cat /musl-target)" -p wallet-oidc \
 && install -D -m 0755 "target/$(cat /musl-target)/release/wallet-oidc" /out/wallet-oidc \
 && if readelf -l /out/wallet-oidc | grep -q INTERP; then echo "wallet-oidc is dynamically linked"; exit 1; fi \
 && if readelf -d /out/wallet-oidc 2>/dev/null | grep -q NEEDED; then echo "wallet-oidc needs a shared library"; exit 1; fi

# ── runtime: distroless static ───────────────────────────────────────────────
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

ARG VERSION=dev
ARG VENDOR="Meddleware"
ARG DESCRIPTION="wallet-oidc: an OpenID Connect provider for wallet sign-in (authorization code with PKCE, ES256 ID tokens, opaque wallet subjects)."
ARG SOURCE_URL="https://github.com/meddleware-org/wallet-oidc"
ARG DOCUMENTATION_URL="https://github.com/meddleware-org/wallet-oidc#readme"
ARG IMAGE_URL="https://quay.io/meddleware-org/wallet-oidc"

LABEL org.opencontainers.image.title="wallet-oidc" \
      org.opencontainers.image.description="${DESCRIPTION}" \
      org.opencontainers.image.url="${IMAGE_URL}" \
      org.opencontainers.image.source="${SOURCE_URL}" \
      org.opencontainers.image.documentation="${DOCUMENTATION_URL}" \
      org.opencontainers.image.vendor="${VENDOR}" \
      org.opencontainers.image.licenses="0BSD" \
      org.opencontainers.image.version="${VERSION}"

COPY --from=builder /out/wallet-oidc /wallet-oidc
# The built login page, where UI_DIR points. The provider reads it on every request; the image never writes to it.
COPY --from=ui /out/ui /ui
COPY --from=notices /out/THIRD_PARTY_LICENSES.txt /THIRD_PARTY_LICENSES.txt
# The lockfile makes an image scan list the compiled crates (a stripped binary carries none); inert at runtime.
COPY Cargo.lock /Cargo.lock
COPY LICENSE /LICENSE

# 65532 is distroless's nonroot user.
USER 65532:65532
# 8080 is the public listener (LISTEN), 9090 the metrics listener (METRICS_LISTEN); the ingress forwards only the first.
EXPOSE 8080 9090
ENV UI_DIR=/ui

# Run the Deployment with `serve` and the pre-release Job with `migrate`. Every setting is an environment variable; the key, the clients
# file and the database CA are files mounted from Secrets, so the container runs with a read-only root file system and writes nothing.
ENTRYPOINT ["/wallet-oidc"]
CMD ["serve"]
