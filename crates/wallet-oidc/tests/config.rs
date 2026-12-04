//! Configuration from the environment: the defaults, every refusal, and that no refusal ever repeats a value.
//!
//! The harness builds a valid environment (real key files, a registry); each test changes one thing. Refusals must name the variable,
//! and a value that is secret (a key file's text, a registry entry, an issuer) must never appear in the message.

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

/// The shared harness.
mod common;

use std::collections::HashMap;
use std::path::Path;

use common::*;
use serde_json::json;
use wallet_oidc::config::{Config, ConfigError};

/// A valid environment over the files in `dir` (the harness wrote them), as a map.
fn valid_env(dir: &Path) -> HashMap<String, String> {
    let path = |file: &str| dir.join(file).display().to_string();
    [
        ("ISSUER", "https://login.example.org".to_owned()),
        ("SIGNING_KEY_FILE", path("signing.pem")),
        ("CLIENTS_FILE", path("clients.json")),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect()
}

/// Loads a configuration from a map.
fn load(env: &HashMap<String, String>) -> Result<Config, ConfigError> {
    Config::from_env(|name| env.get(name).cloned())
}

/// The defaults: mainnet only, the issuer's host as the login domain, the `ui` directory, the documented caps.
#[tokio::test]
async fn defaults_are_safe() {
    let h = Harness::memory().await;
    let config = load(&valid_env(&h.dir)).unwrap();
    assert_eq!(config.chains.iter().map(ToString::to_string).collect::<Vec<_>>(), ["sui:mainnet"]);
    assert_eq!(config.login_domain, "login.example.org");
    assert_eq!(config.ui_dir, Path::new("ui"));
    assert_eq!((config.max_challenges_per_address, config.max_challenges_global), (5, 10_000));
    assert!(!config.allow_insecure_http);
    assert_eq!(config.token_endpoint(), "https://login.example.org/token");
    assert_eq!(config.keys.jwks()["keys"].as_array().unwrap().len(), 1, "no previous key unless configured");
    assert_eq!(config.clients.len(), 3);
}

/// Every setting can be overridden, and a testnet is allowed only when listed.
#[tokio::test]
async fn settings_can_be_overridden() {
    let h = Harness::memory().await;
    let mut env = valid_env(&h.dir);
    env.insert("CHAINS".into(), "sui:testnet, sui:mainnet,sui:testnet".into());
    env.insert("LOGIN_DOMAIN".into(), "wallet.example.org:8443".into());
    env.insert("UI_DIR".into(), "/srv/ui".into());
    env.insert("MAX_CHALLENGES_PER_ADDRESS".into(), "2".into());
    env.insert("MAX_CHALLENGES_GLOBAL".into(), "50".into());
    env.insert("PREVIOUS_SIGNING_PUBLIC_KEY_FILE".into(), h.dir.join("previous.pem").display().to_string());
    let config = load(&env).unwrap();
    assert_eq!(config.chains.iter().map(ToString::to_string).collect::<Vec<_>>(), ["sui:testnet", "sui:mainnet"]);
    assert_eq!(config.login_domain, "wallet.example.org:8443");
    assert_eq!((config.max_challenges_per_address, config.max_challenges_global), (2, 50));
    assert_eq!(config.keys.jwks()["keys"].as_array().unwrap().len(), 2);
    // A local test provider: http and a port, with the switch.
    env.insert("ISSUER".into(), "http://127.0.0.1:8080".into());
    env.insert("ALLOW_INSECURE_HTTP".into(), "1".into());
    env.remove("LOGIN_DOMAIN");
    assert_eq!(load(&env).unwrap().login_domain, "127.0.0.1:8080", "the port is part of the domain the wallet shows");
}

/// Each bad or missing value stops start-up, naming the variable.
#[tokio::test]
async fn every_bad_value_is_refused_by_name() {
    let h = Harness::memory().await;
    let base = valid_env(&h.dir);
    let cases: Vec<(&str, Option<&str>, &str)> = vec![
        ("ISSUER", None, "ISSUER is not set"),
        ("ISSUER", Some("http://login.example.org"), "ISSUER is not valid"),
        ("ISSUER", Some("https://login.example.org/"), "ISSUER is not valid"),
        ("ISSUER", Some("https://login.example.org/x"), "ISSUER is not valid"),
        ("ISSUER", Some("not a url"), "ISSUER is not valid"),
        ("ALLOW_INSECURE_HTTP", Some("true"), "ALLOW_INSECURE_HTTP is not valid"),
        ("SIGNING_KEY_FILE", None, "SIGNING_KEY_FILE is not set"),
        ("SIGNING_KEY_FILE", Some("/nonexistent/key.pem"), "SIGNING_KEY_FILE: the file could not be read"),
        (
            "PREVIOUS_SIGNING_PUBLIC_KEY_FILE",
            Some("/nonexistent/key.pem"),
            "PREVIOUS_SIGNING_PUBLIC_KEY_FILE: the file could not be read",
        ),
        ("CLIENTS_FILE", None, "CLIENTS_FILE is not set"),
        ("CLIENTS_FILE", Some("/nonexistent/clients.json"), "CLIENTS_FILE: the file could not be read"),
        ("CHAINS", Some("sui:mainnet,eip155:1"), "CHAINS is not valid"),
        ("CHAINS", Some("mainnet"), "CHAINS is not valid"),
        ("LOGIN_DOMAIN", Some("bad domain!"), "LOGIN_DOMAIN is not valid"),
        ("LOGIN_DOMAIN", Some("login.example.org/path"), "LOGIN_DOMAIN is not valid"),
        ("MAX_CHALLENGES_PER_ADDRESS", Some("0"), "MAX_CHALLENGES_PER_ADDRESS is not valid"),
        ("MAX_CHALLENGES_GLOBAL", Some("many"), "MAX_CHALLENGES_GLOBAL is not valid"),
    ];
    for (name, value, expected) in cases {
        let mut env = base.clone();
        match value {
            Some(value) => env.insert(name.to_owned(), value.to_owned()),
            None => env.remove(name),
        };
        let error = load(&env).unwrap_err().to_string();
        assert!(error.contains(expected), "{name}={value:?}: {error}");
    }
}

/// A key file, a registry or an issuer that is wrong is refused without repeating its content.
#[tokio::test]
async fn refusals_never_repeat_a_value() {
    let h = Harness::memory().await;
    let mut env = valid_env(&h.dir);
    let secret = "SUPER-SECRET-MARKER-0123456789";
    // A key file that holds text with a secret-looking marker, in several wrong shapes.
    let wrong_keys = [
        secret.to_owned(),
        format!("-----BEGIN PRIVATE KEY-----\n{secret}\n-----END PRIVATE KEY-----\n"),
        format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, secret)
        ),
    ];
    for (n, text) in wrong_keys.iter().enumerate() {
        let file = h.dir.join(format!("wrong-{n}.pem"));
        std::fs::write(&file, text).unwrap();
        env.insert("SIGNING_KEY_FILE".into(), file.display().to_string());
        let error = load(&env).unwrap_err().to_string();
        assert!(error.starts_with("SIGNING_KEY_FILE or PREVIOUS_SIGNING_PUBLIC_KEY_FILE:"), "{error}");
        assert!(!error.contains(secret) && !error.contains(&text[..20.min(text.len())]), "{error}");
    }
    // A previous key equal to the current one.
    let mut same = valid_env(&h.dir);
    let (pair, pkcs8) = generate_key();
    std::fs::write(h.dir.join("same.pem"), wallet_oidc::keys::pem_encode(&pkcs8, "PRIVATE KEY")).unwrap();
    std::fs::write(h.dir.join("same.pub"), wallet_oidc::keys::pem_encode(&spki_der(&pair), "PUBLIC KEY")).unwrap();
    same.insert("SIGNING_KEY_FILE".into(), h.dir.join("same.pem").display().to_string());
    same.insert("PREVIOUS_SIGNING_PUBLIC_KEY_FILE".into(), h.dir.join("same.pub").display().to_string());
    assert!(load(&same).unwrap_err().to_string().contains("same as the current key"));
    // A registry with a bad client: the message names the client and the rule and nothing else.
    let bad_registry = json!([{
        "client_id": "keycloak", "name": "K", "redirect_uris": ["http://insecure.example/cb"],
        "auth": { "method": "client_secret_basic", "secret_sha256": secret }, "statement": "S.", "scopes": ["openid"]
    }]);
    std::fs::write(h.dir.join("bad-clients.json"), bad_registry.to_string()).unwrap();
    let mut env = valid_env(&h.dir);
    env.insert("CLIENTS_FILE".into(), h.dir.join("bad-clients.json").display().to_string());
    let error = load(&env).unwrap_err().to_string();
    assert!(error.starts_with("CLIENTS_FILE: client `keycloak`:") && !error.contains(secret), "{error}");
    // An issuer that is not a URL is not echoed.
    env.insert("ISSUER".into(), secret.into());
    assert!(!load(&env).unwrap_err().to_string().contains(secret));
}
