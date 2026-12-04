//! wallet-oidc: an OpenID Connect provider for wallet sign-in.
//!
//! A person proves they hold a blockchain account by signing a short message (the CAIP-122 text built by `wallet-siwx`), and a relying
//! party, usually Keycloak through identity-provider federation, receives a standard authorization code, then an ES256 ID token with
//! an opaque, random `sub` (never the address). The design is `docs/DESIGN.md`; the operator's guide is `docs/OPERATIONS.md`.
//!
//! The crate is the whole provider as a library, so the tests drive the real router:
//!
//! - [`config`], [`clients`], [`keys`], [`database`]: what is read at start-up, all validated before the first request;
//! - [`authz`]: the one validation of an authorization request, used by `/authorize` and `/challenge`;
//! - [`routes`], [`token`], [`idtoken`], [`middleware`], [`error`]: the HTTP surface;
//! - [`store`]: the storage trait with an in-memory and a PostgreSQL implementation (embedded migrations);
//! - [`app`], [`server`], [`crypto`]: shared state, running the listeners and the purge, and the small crypto helpers.
//!
//! Invariants that hold everywhere: no cookie and no server-side session; no secret, address, signature, code or token in a log, a
//! metric or an error body; every spent record is a single atomic delete-and-return; every refusal is the default and success needs
//! every check to pass (fail closed).

/// Shared state: the clock, the counters and the discovery document.
pub mod app;
/// Validation of an authorization request.
pub mod authz;
/// The client registry.
pub mod clients;
/// Configuration from the environment.
pub mod config;
/// Random values, hashes and PKCE.
pub mod crypto;
/// Database connection settings.
pub mod database;
/// The uniform JSON error.
pub mod error;
/// The ID token claims.
pub mod idtoken;
/// ES256 keys.
pub mod keys;
/// Request id, headers, uniform errors and the request log.
pub mod middleware;
/// The routers.
pub mod routes;
/// The listeners, the purge and the two commands.
pub mod server;
/// Storage.
pub mod store;
/// The token endpoint.
pub mod token;
