-- wallet-oidc schema 1. Forward-only: a released migration is never edited (sqlx records a checksum of each applied file, comments
-- included, and refuses to start when one changes).
--
-- Who runs this: `wallet-oidc migrate`, as the owner role. The application role (`wallet-oidc serve`) needs only
-- USAGE on the schema and SELECT, INSERT, UPDATE and DELETE on its tables: it never needs DDL. See docs/OPERATIONS.md for the grants.
--
-- The tables: challenges (sign-in challenges awaiting a signature), auth_codes (authorization codes awaiting redemption), wallets
-- (the stable subject of each wallet) and client_assertion_jtis (private_key_jwt assertion ids, so one cannot be replayed).
-- Every table that holds short-lived rows has an expires_at column and an index on it, so the purge (a background task every
-- minute and an opportunistic delete on use) is an index range scan.
CREATE SCHEMA IF NOT EXISTS oidc;

-- A challenge from POST /challenge until POST /verify. One row per challenge, keyed by its nonce (the challenge_id the page holds).
CREATE TABLE oidc.challenges (
  nonce          text PRIMARY KEY CHECK (nonce ~ '^[0-9a-f]{32}$'),
  -- The CAIP-2 chain and the canonical address, kept as columns (not only inside `challenge`) so the per-address cap is an index lookup.
  chain          text NOT NULL CHECK (length(chain) BETWEEN 3 AND 41),
  address        text NOT NULL CHECK (length(address) BETWEEN 1 AND 256),
  -- The wallet-siwx record as JSON: what verify_signature rebuilds the signed text from.
  challenge      jsonb NOT NULL,
  -- The authorization request the challenge serves, so POST /verify needs no session.
  client_id      text NOT NULL CHECK (length(client_id) BETWEEN 1 AND 128),
  redirect_uri   text NOT NULL CHECK (length(redirect_uri) BETWEEN 1 AND 2048),
  state          text NOT NULL CHECK (length(state) BETWEEN 1 AND 512),
  oidc_nonce     text CHECK (oidc_nonce IS NULL OR length(oidc_nonce) BETWEEN 1 AND 512),
  code_challenge text NOT NULL CHECK (length(code_challenge) = 43),
  scope          text NOT NULL CHECK (length(scope) BETWEEN 1 AND 64),
  expires_at     timestamptz NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now()
);
-- The per-address cap counts a wallet's unexpired challenges.
CREATE INDEX challenges_address ON oidc.challenges (chain, address, expires_at);
-- The purge and the global cap range-scan on expiry.
CREATE INDEX challenges_expiry ON oidc.challenges (expires_at);

-- An authorization code from POST /verify until POST /token. Only the SHA-256 of the code is stored.
CREATE TABLE oidc.auth_codes (
  code_hash      bytea PRIMARY KEY CHECK (octet_length(code_hash) = 32),
  client_id      text NOT NULL CHECK (length(client_id) BETWEEN 1 AND 128),
  redirect_uri   text NOT NULL CHECK (length(redirect_uri) BETWEEN 1 AND 2048),
  code_challenge text NOT NULL CHECK (length(code_challenge) = 43),
  sub            text NOT NULL CHECK (sub ~ '^w_[A-Za-z0-9_-]{22}$'),
  oidc_nonce     text CHECK (oidc_nonce IS NULL OR length(oidc_nonce) BETWEEN 1 AND 512),
  scope          text NOT NULL CHECK (length(scope) BETWEEN 1 AND 64),
  chain          text NOT NULL,
  address        text NOT NULL,
  auth_time      timestamptz NOT NULL,
  -- RFC 8176 authentication method references; always {swk} today.
  amr            text[] NOT NULL,
  expires_at     timestamptz NOT NULL,
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX auth_codes_expiry ON oidc.auth_codes (expires_at);

-- The stable subject of a wallet: one row per (chain, address), one sub per row. The sub is opaque and random, never the address.
CREATE TABLE oidc.wallets (
  chain      text NOT NULL,
  address    text NOT NULL,
  sub        text NOT NULL UNIQUE CHECK (sub ~ '^w_[A-Za-z0-9_-]{22}$'),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (chain, address)
);

-- A private_key_jwt assertion id, kept until the assertion's own expiry: a second use of the same id is a replay.
CREATE TABLE oidc.client_assertion_jtis (
  client_id  text NOT NULL CHECK (length(client_id) BETWEEN 1 AND 128),
  jti        text NOT NULL CHECK (length(jti) BETWEEN 1 AND 256),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (client_id, jti)
);
CREATE INDEX client_assertion_jtis_expiry ON oidc.client_assertion_jtis (expires_at);
