//! Configuration, read from the environment only (nothing on the command line, nothing in a file but the two key files and the
//! clients file the environment names).
//!
//! Every value is validated before the provider starts and a bad one stops the process with a message that names the variable and
//! the rule, never the value: a mistyped secret must not end up in a log. [`Config`] is what the provider needs; [`ServeSettings`] is
//! what only `serve` needs (the listeners and the database). The variables are documented in the README and `.env.example`.

use std::net::SocketAddr;
use std::path::PathBuf;

use time::OffsetDateTime;
use url::Url;
use wallet_siwx::{Chain, Challenge, SuiNetwork};

use crate::clients::{Clients, ClientsError};
use crate::database::{DatabaseError, DatabaseSettings};
use crate::keys::{KeyError, SigningKeys};

/// The default for `CHAINS`: only Sui mainnet, so a testnet wallet cannot sign in to a production provider by accident.
const DEFAULT_CHAINS: &str = "sui:mainnet";
/// The default for `MAX_CHALLENGES_PER_ADDRESS`.
const DEFAULT_MAX_PER_ADDRESS: u32 = 5;
/// The default for `MAX_CHALLENGES_GLOBAL`.
const DEFAULT_MAX_GLOBAL: u32 = 10_000;
/// The default for `DB_POOL_SIZE`.
const DEFAULT_POOL_SIZE: u32 = 8;

/// Why the configuration was refused. A message names the variable and the rule and never repeats a value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// A required variable is not set (or is empty).
    #[error("{0} is not set")]
    Missing(&'static str),
    /// A variable has a value that breaks its rule.
    #[error("{name} is not valid: {rule}")]
    Invalid {
        /// The variable.
        name: &'static str,
        /// The rule, in fixed words (never the value).
        rule: &'static str,
    },
    /// A file the environment names could not be read.
    #[error("{0}: the file could not be read")]
    Unreadable(&'static str),
    /// The signing key file or the previous public key file is not usable.
    #[error("{name}: {source}")]
    Key {
        /// The variable naming the file.
        name: &'static str,
        /// What is wrong with the key.
        source: KeyError,
    },
    /// The clients file is not valid.
    #[error("CLIENTS_FILE: {0}")]
    Clients(#[from] ClientsError),
    /// The database settings are not valid.
    #[error(transparent)]
    Database(#[from] DatabaseError),
}

/// The provider's settings, validated.
#[derive(Debug)]
pub struct Config {
    /// The issuer: the externally visible origin, exactly as it appears in `iss` and in discovery (no trailing slash).
    pub issuer: String,
    /// The host the wallet is told it signs in to: the `domain` line of the signed text.
    pub login_domain: String,
    /// The chains a wallet may sign in on.
    pub chains: Vec<Chain>,
    /// Where the static login page is served from; it may not exist.
    pub ui_dir: PathBuf,
    /// Whether `http` is allowed for the issuer and loopback redirect URIs (tests only).
    pub allow_insecure_http: bool,
    /// The most unexpired challenges one address may hold at once.
    pub max_challenges_per_address: u32,
    /// The most unexpired challenges in the whole table.
    pub max_challenges_global: u32,
    /// The signing key and the published public keys.
    pub keys: SigningKeys,
    /// The registered relying parties.
    pub clients: Clients,
}

/// What `serve` needs beyond [`Config`]: where to listen and which database to use.
#[derive(Debug)]
pub struct ServeSettings {
    /// The public listener (`LISTEN`).
    pub listen: SocketAddr,
    /// The metrics listener (`METRICS_LISTEN`), separate so the ingress never exposes it.
    pub metrics_listen: SocketAddr,
    /// The database connection.
    pub database: DatabaseSettings,
    /// Connections in the pool (`DB_POOL_SIZE`).
    pub pool_size: u32,
}

/// A variable's value; an empty value counts as unset, so `NAME=` in an env file does not silently mean "empty".
fn var(get: &impl Fn(&str) -> Option<String>, name: &str) -> Option<String> {
    get(name).filter(|v| !v.is_empty())
}

/// A required variable.
fn required(get: &impl Fn(&str) -> Option<String>, name: &'static str) -> Result<String, ConfigError> {
    var(get, name).ok_or(ConfigError::Missing(name))
}

/// A switch that is exactly `1` (on) or `0` or unset (off); anything else is refused so a typo cannot silently mean "off".
fn switch(get: &impl Fn(&str) -> Option<String>, name: &'static str) -> Result<bool, ConfigError> {
    match var(get, name).as_deref() {
        None | Some("0") => Ok(false),
        Some("1") => Ok(true),
        Some(_) => Err(ConfigError::Invalid { name, rule: "must be 1 or 0 (or unset)" }),
    }
}

/// A positive number within bounds, or `default` when unset.
fn number(
    get: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    default: u32,
    max: u32,
) -> Result<u32, ConfigError> {
    let Some(text) = var(get, name) else { return Ok(default) };
    match text.parse::<u32>() {
        Ok(n) if (1..=max).contains(&n) => Ok(n),
        _ => Err(ConfigError::Invalid { name, rule: "must be a whole number within the allowed range" }),
    }
}

/// A socket address, or `default` when unset.
fn address(
    get: &impl Fn(&str) -> Option<String>,
    name: &'static str,
    default: &str,
) -> Result<SocketAddr, ConfigError> {
    let text = var(get, name).unwrap_or_else(|| default.to_owned());
    text.parse().map_err(|_| ConfigError::Invalid { name, rule: "must be an address like 0.0.0.0:8080" })
}

/// Reads a whole file named by a variable.
fn read(name: &'static str, path: &str) -> Result<String, ConfigError> {
    std::fs::read_to_string(path).map_err(|_| ConfigError::Unreadable(name))
}

/// Validates the issuer: an origin (scheme, host and optional port; no path, query, fragment or user information).
fn issuer(raw: &str, allow_insecure_http: bool) -> Result<Url, ConfigError> {
    let rule = |rule| ConfigError::Invalid { name: "ISSUER", rule };
    let url = Url::parse(raw).map_err(|_| rule("must be an absolute URL"))?;
    match url.scheme() {
        "https" => {}
        "http" if allow_insecure_http => {}
        _ => return Err(rule("must be an https URL (http only with ALLOW_INSECURE_HTTP=1)")),
    }
    // The issuer is compared as a string by relying parties, so it is written exactly as an origin: no path, no trailing slash.
    let origin_only = url.host_str().is_some()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && !raw.ends_with('/');
    if !origin_only {
        return Err(rule("must be the origin only: scheme, host and optional port, no path or trailing slash"));
    }
    Ok(url)
}

impl Config {
    /// Reads and validates the provider settings. `get` is `std::env::var(..).ok()` in production and a map in tests.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] for the first missing or invalid value; none repeats a value.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let allow_insecure_http = switch(&get, "ALLOW_INSECURE_HTTP")?;
        let issuer_text = required(&get, "ISSUER")?;
        let issuer_url = issuer(&issuer_text, allow_insecure_http)?;
        // The text a wallet signs names this host, so a signature made for another login host is worthless here (DESIGN.md).
        let default_domain = match (issuer_url.host_str(), issuer_url.port()) {
            (Some(host), Some(port)) => format!("{host}:{port}"),
            (Some(host), None) => host.to_owned(),
            (None, _) => String::new(),
        };
        let login_domain = var(&get, "LOGIN_DOMAIN").unwrap_or(default_domain);

        let mut chains = Vec::new();
        for part in var(&get, "CHAINS").unwrap_or_else(|| DEFAULT_CHAINS.to_owned()).split(',') {
            let chain: Chain = part.trim().parse().map_err(|_| ConfigError::Invalid {
                name: "CHAINS",
                rule: "must be a comma-separated list of supported CAIP-2 ids",
            })?;
            if !chains.contains(&chain) {
                chains.push(chain);
            }
        }

        let key_text = read("SIGNING_KEY_FILE", &required(&get, "SIGNING_KEY_FILE")?)?;
        let previous_text = match var(&get, "PREVIOUS_SIGNING_PUBLIC_KEY_FILE") {
            Some(path) => Some(read("PREVIOUS_SIGNING_PUBLIC_KEY_FILE", &path)?),
            None => None,
        };
        let keys = SigningKeys::from_pem(&key_text, previous_text.as_deref()).map_err(|source| ConfigError::Key {
            name: "SIGNING_KEY_FILE or PREVIOUS_SIGNING_PUBLIC_KEY_FILE",
            source,
        })?;
        let clients = Clients::parse(&read("CLIENTS_FILE", &required(&get, "CLIENTS_FILE")?)?, allow_insecure_http)?;

        let config = Self {
            issuer: issuer_text,
            login_domain,
            chains,
            ui_dir: PathBuf::from(var(&get, "UI_DIR").unwrap_or_else(|| "ui".to_owned())),
            allow_insecure_http,
            max_challenges_per_address: number(&get, "MAX_CHALLENGES_PER_ADDRESS", DEFAULT_MAX_PER_ADDRESS, 1_000)?,
            max_challenges_global: number(&get, "MAX_CHALLENGES_GLOBAL", DEFAULT_MAX_GLOBAL, 10_000_000)?,
            keys,
            clients,
        };
        config.check_login_domain()?;
        Ok(config)
    }

    /// Checks that the login domain and the issuer can be written into a signed text, by building a real challenge with them.
    fn check_login_domain(&self) -> Result<(), ConfigError> {
        let address = format!("0x{}", "00".repeat(32));
        Challenge::new(
            &self.login_domain,
            &self.issuer,
            Chain::Sui(SuiNetwork::Mainnet),
            &address,
            "probe",
            "probe",
            OffsetDateTime::UNIX_EPOCH,
        )
        .map(|_| ())
        .map_err(|_| ConfigError::Invalid { name: "LOGIN_DOMAIN", rule: "must be a host name with an optional port" })
    }

    /// The token endpoint's URL, the audience a `private_key_jwt` may name.
    pub fn token_endpoint(&self) -> String {
        format!("{}/token", self.issuer)
    }
}

impl ServeSettings {
    /// Reads the listeners and the database settings.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] for the first missing or invalid value; the database URL is never repeated.
    pub fn from_env(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        Ok(Self {
            listen: address(&get, "LISTEN", "0.0.0.0:8080")?,
            metrics_listen: address(&get, "METRICS_LISTEN", "0.0.0.0:9090")?,
            database: database_from_env(&get)?,
            pool_size: number(&get, "DB_POOL_SIZE", DEFAULT_POOL_SIZE, 64)?,
        })
    }
}

/// The database settings alone, which `migrate` needs and `serve` also reads.
///
/// # Errors
///
/// [`ConfigError`] if `DATABASE_URL` is missing or breaks a rule (never repeating it).
pub fn database_from_env(get: &impl Fn(&str) -> Option<String>) -> Result<DatabaseSettings, ConfigError> {
    let url = required(get, "DATABASE_URL")?;
    // Plain text only for a local test server, and only when asked for by exactly `1`.
    let insecure = switch(get, "ALLOW_INSECURE_DATABASE")?;
    Ok(DatabaseSettings::parse(&url, insecure)?)
}

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
/// Unit tests for the rules that do not need files; the file-reading paths are covered by `tests/config.rs`.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
mod tests {
    use super::*;

    /// A getter over a fixed list of pairs.
    fn env<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |name| pairs.iter().find(|(k, _)| *k == name).map(|(_, v)| (*v).to_owned())
    }

    /// The issuer must be an origin over https (or http with the switch).
    #[test]
    fn the_issuer_must_be_an_origin() {
        assert!(issuer("https://login.example.org", false).is_ok());
        assert!(issuer("https://login.example.org:8443", false).is_ok());
        assert!(issuer("http://127.0.0.1:8080", true).is_ok());
        for bad in [
            "http://login.example.org",
            "https://login.example.org/",
            "https://login.example.org/path",
            "https://login.example.org?x=1",
            "https://login.example.org#x",
            "https://user@login.example.org",
            "login.example.org",
            "ftp://login.example.org",
        ] {
            assert!(issuer(bad, false).is_err(), "{bad}");
        }
    }

    /// Switches, numbers and addresses reject bad values and name the variable only.
    #[test]
    fn switches_numbers_and_addresses_are_checked() {
        assert!(switch(&env(&[("A", "1")]), "A").unwrap());
        assert!(!switch(&env(&[("A", "0")]), "A").unwrap());
        assert!(!switch(&env(&[]), "A").unwrap());
        assert!(switch(&env(&[("A", "yes")]), "A").is_err());
        assert_eq!(number(&env(&[]), "N", 5, 10).unwrap(), 5);
        assert_eq!(number(&env(&[("N", "7")]), "N", 5, 10).unwrap(), 7);
        assert!(number(&env(&[("N", "0")]), "N", 5, 10).is_err());
        assert!(number(&env(&[("N", "11")]), "N", 5, 10).is_err());
        assert!(number(&env(&[("N", "x")]), "N", 5, 10).is_err());
        assert_eq!(address(&env(&[]), "L", "0.0.0.0:8080").unwrap().port(), 8080);
        let error = address(&env(&[("L", "secret-value")]), "L", "0.0.0.0:1").unwrap_err();
        assert!(!error.to_string().contains("secret-value"));
        assert_eq!(required(&env(&[("A", "")]), "A").unwrap_err(), ConfigError::Missing("A"));
    }

    /// The serve settings default their listeners and need a database URL.
    #[test]
    fn serve_settings_default_the_listeners() {
        let url = "postgres://a:b@h/d?sslmode=verify-full&sslrootcert=/ca";
        let settings = ServeSettings::from_env(env(&[("DATABASE_URL", url)])).unwrap();
        assert_eq!(settings.listen.port(), 8080);
        assert_eq!(settings.metrics_listen.port(), 9090);
        assert_eq!(settings.pool_size, 8);
        assert!(format!("{settings:?}").contains("redacted"));
        assert_eq!(ServeSettings::from_env(env(&[])).unwrap_err(), ConfigError::Missing("DATABASE_URL"));
        let plain = env(&[("DATABASE_URL", "postgres://a:b@h/d")]);
        assert!(ServeSettings::from_env(plain).is_err());
        let allowed = env(&[("DATABASE_URL", "postgres://a:b@h/d"), ("ALLOW_INSECURE_DATABASE", "1")]);
        assert!(ServeSettings::from_env(allowed).is_ok());
    }
}
