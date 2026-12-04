//! Database connection settings: `DATABASE_URL` with `sslmode=verify-full` and `sslrootcert` (the database tier's CA).
//!
//! Adapted from chain-payments-service so the fleet connects the same way. Plain text is accepted only behind
//! `ALLOW_INSECURE_DATABASE=1` (a local test server). The URL and the password are never printed: `Debug` and every error redact them.

use core::fmt;
use core::str::FromStr;
use std::time::Duration;

use sqlx::ConnectOptions;
use sqlx::postgres::{PgConnectOptions, PgPool, PgPoolOptions, PgSslMode};
use url::Url;

/// Why the database settings were refused. No message repeats the URL or the password.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DatabaseError {
    /// `DATABASE_URL` is not a `postgres://` URL.
    #[error("DATABASE_URL is not a valid postgres:// URL")]
    NotAUrl,
    /// The URL lacks a part it needs (user, password, host or database).
    #[error("DATABASE_URL has no {0}")]
    Incomplete(&'static str),
    /// The URL does not use `sslmode=verify-full` with a CA file.
    #[error(
        "DATABASE_URL must use sslmode=verify-full with sslrootcert=<the tier's CA> (set ALLOW_INSECURE_DATABASE=1 only for a local test server)"
    )]
    NotVerifyFull,
    /// The URL carries a query parameter that is not allowed.
    #[error("DATABASE_URL parameter {0} is not allowed (only sslmode, sslrootcert and application_name)")]
    UnknownParameter(String),
}

/// Parsed connection settings.
#[derive(Clone)]
pub struct DatabaseSettings {
    /// The parsed URL; it holds the password, so it is never printed.
    url: Url,
    /// Whether the connection uses TLS with verification.
    tls: bool,
}

impl fmt::Debug for DatabaseSettings {
    /// Shows host, port, user, database and TLS only; the password is shown as redacted and the URL never.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseSettings")
            .field("host", &self.url.host_str().unwrap_or_default())
            .field("port", &self.url.port_or_known_default())
            .field("user", &self.url.username())
            .field("database", &self.url.path().trim_start_matches('/'))
            .field("password", &"<redacted>")
            .field("tls", &self.tls)
            .finish()
    }
}

impl DatabaseSettings {
    /// Parses a URL. Without `allow_insecure` only `sslmode=verify-full` with `sslrootcert` is accepted.
    ///
    /// # Errors
    ///
    /// [`DatabaseError`]; none repeats any part of the URL.
    pub fn parse(raw: &str, allow_insecure: bool) -> Result<Self, DatabaseError> {
        // A parse failure says "not a URL", never why or where: the text holds the password.
        let url = Url::parse(raw).map_err(|_| DatabaseError::NotAUrl)?;
        if !matches!(url.scheme(), "postgres" | "postgresql") {
            return Err(DatabaseError::NotAUrl);
        }
        // Every part the connection needs must be present; the error names the part, not its value.
        if url.host_str().is_none_or(str::is_empty) {
            return Err(DatabaseError::Incomplete("host"));
        }
        if url.username().is_empty() {
            return Err(DatabaseError::Incomplete("user"));
        }
        if url.password().is_none_or(str::is_empty) {
            return Err(DatabaseError::Incomplete("password"));
        }
        if url.path().trim_start_matches('/').is_empty() {
            return Err(DatabaseError::Incomplete("database name"));
        }
        let mut sslmode = None;
        let mut root = None;
        // Only three parameters are understood, so a parameter cannot quietly weaken the connection.
        for (key, value) in url.query_pairs() {
            match &*key {
                "sslmode" => sslmode = Some(value.into_owned()),
                "sslrootcert" => root = Some(value.into_owned()),
                "application_name" => {}
                other => return Err(DatabaseError::UnknownParameter(other.to_owned())),
            }
        }
        // `verify-full` with a CA file is the only accepted TLS mode: the certificate chain and the host name are both checked.
        let verify_full = sslmode.as_deref() == Some("verify-full") && root.as_deref().is_some_and(|r| !r.is_empty());
        if !verify_full && !allow_insecure {
            return Err(DatabaseError::NotVerifyFull);
        }
        Ok(Self { url, tls: verify_full })
    }

    /// Whether the connection is encrypted and the server verified.
    pub fn tls_enabled(&self) -> bool {
        self.tls
    }

    /// The same server and TLS settings with other credentials and another database (the tests use it for a DML-only role).
    pub fn with_credentials(&self, user: &str, password: &str, database: &str) -> Self {
        let mut url = self.url.clone();
        // Setting these on a URL that already has a host cannot fail.
        let _ = url.set_username(user);
        let _ = url.set_password(Some(password));
        url.set_path(&format!("/{database}"));
        Self { url, tls: self.tls }
    }

    /// The connection options: statement logging off (a statement can carry an address), TLS fully verified when configured.
    fn connect_options(&self) -> Result<PgConnectOptions, DatabaseError> {
        let mut options = PgConnectOptions::from_str(self.url.as_str()).map_err(|_| DatabaseError::NotAUrl)?;
        if self.tls {
            options = options.ssl_mode(PgSslMode::VerifyFull);
        }
        Ok(options.application_name("wallet-oidc").disable_statement_logging())
    }

    /// A pool of at most `size` connections. Nothing connects until first use, so the process starts and answers `/healthz` while
    /// the database is unreachable (`/readyz` is the probe that says it is not ready).
    ///
    /// # Errors
    ///
    /// [`DatabaseError::NotAUrl`] if the URL cannot become connection options.
    pub fn lazy_pool(&self, size: u32) -> Result<PgPool, DatabaseError> {
        let options = PgPoolOptions::new()
            .max_connections(size.max(1))
            .acquire_timeout(Duration::from_secs(5))
            .idle_timeout(Duration::from_secs(300));
        Ok(options.connect_lazy_with(self.connect_options()?))
    }
}

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
/// Unit tests for the URL rules.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    /// A URL that meets every rule.
    const GOOD: &str = "postgres://app:s3cret@db.example.org:5432/oidc?sslmode=verify-full&sslrootcert=/ca.crt";

    /// The good URL parses, is encrypted and never shows its password.
    #[test]
    fn a_good_url_parses_and_hides_its_password() {
        let settings = DatabaseSettings::parse(GOOD, false).unwrap();
        assert!(settings.tls_enabled());
        let shown = format!("{settings:?}");
        assert!(shown.contains("db.example.org") && !shown.contains("s3cret"));
        let other = settings.with_credentials("u", "p", "d");
        assert!(other.tls_enabled());
    }

    /// Each rule refuses, and no message repeats the password.
    #[test]
    fn each_rule_refuses_without_repeating_the_url() {
        let cases = [
            ("mysql://a:b@h/d", DatabaseError::NotAUrl),
            ("not a url", DatabaseError::NotAUrl),
            ("postgres://:b@h/d", DatabaseError::Incomplete("user")),
            ("postgres://a@h/d", DatabaseError::Incomplete("password")),
            ("postgres://a:s3cret@h", DatabaseError::Incomplete("database name")),
            ("postgres://a:s3cret@h/d", DatabaseError::NotVerifyFull),
            ("postgres://a:s3cret@h/d?sslmode=require", DatabaseError::NotVerifyFull),
            ("postgres://a:s3cret@h/d?sslmode=verify-full", DatabaseError::NotVerifyFull),
            ("postgres://a:s3cret@h/d?options=x", DatabaseError::UnknownParameter("options".into())),
        ];
        for (url, expected) in cases {
            let error = DatabaseSettings::parse(url, false).unwrap_err();
            assert_eq!(error, expected, "{url}");
            assert!(!error.to_string().contains("s3cret"));
        }
    }

    /// Plain text is accepted only behind the explicit switch (a pool needs a runtime to be created in).
    #[tokio::test]
    async fn plain_text_needs_the_switch() {
        let settings = DatabaseSettings::parse("postgres://a:b@127.0.0.1/d", true).unwrap();
        assert!(!settings.tls_enabled());
        assert!(settings.lazy_pool(2).is_ok());
    }
}
