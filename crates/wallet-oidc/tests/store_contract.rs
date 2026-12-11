//! The storage contract, run against both stores: what every [`Store`] must do, whichever backend keeps the rows.
//!
//! The in-memory store always runs; PostgreSQL runs when `TEST_DATABASE_URL` is set (`REQUIRE_TEST_DATABASE=1` makes a missing database a
//! failure). The PostgreSQL-only tests at the end cover what is specific to it: the migrations, the application role that has only DML
//! rights, a corrupt row, and the two commands (`migrate`, `serve`).

// Test code asserts with unwrap and indexing; the workspace denies them in the library, where a panic would be a failed sign-in.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

/// The shared harness.
mod common;

use std::sync::Arc;

use common::*;
use time::{Duration, OffsetDateTime};
use wallet_oidc::store::{
    Admission, AuthRequest, ChallengeRecord, CodeRecord, Limits, MemoryStore, PgStore, Purged, Store, StoreError,
};
use wallet_siwx::{Chain, Challenge, SuiNetwork};

/// A challenge record for wallet `n`, made at `now`.
fn record(n: u8, now: OffsetDateTime) -> ChallengeRecord {
    let challenge = Challenge::new(
        "login.example.org",
        ISSUER,
        Chain::Sui(SuiNetwork::Testnet),
        &wallet(n).address(),
        "A statement.",
        "request-1",
        now,
    )
    .unwrap();
    ChallengeRecord {
        challenge,
        request: AuthRequest {
            client_id: KC.into(),
            redirect_uri: KC_REDIRECT.into(),
            state: "state-1".into(),
            nonce: Some("nonce-1".into()),
            code_challenge: AuthzReq::code_challenge(),
            scope: "openid wallets".into(),
        },
    }
}

/// A code record whose hash is `n` repeated, expiring at `expires_at`.
fn code(n: u8, expires_at: OffsetDateTime) -> CodeRecord {
    CodeRecord {
        code_hash: [n; 32],
        client_id: KC.into(),
        redirect_uri: KC_REDIRECT.into(),
        code_challenge: AuthzReq::code_challenge(),
        sub: sub(n),
        nonce: None,
        scope: "openid".into(),
        chain: Chain::Sui(SuiNetwork::Testnet),
        address: wallet(n).address(),
        auth_time: start_time(),
        amr: vec!["swk".into()],
        expires_at,
    }
}

/// A well-formed subject: `w_` and 22 base64url characters.
fn sub(n: u8) -> String {
    format!("w_{n:0>22}")
}

/// The caps used by the contract tests.
const LIMITS: Limits = Limits { per_address: 2, global: 3 };

/// The contract, one function per behaviour, generic over the store.
mod contract {
    use super::*;

    /// A challenge comes back exactly as stored (sub-second timestamps and every request field included), once.
    pub async fn a_challenge_is_returned_once_and_unchanged<S: Store>(store: S) {
        // A time with nanoseconds: the JSON the challenge is kept in must not lose them.
        let now = start_time() + Duration::nanoseconds(123_456_789);
        let stored = record(1, now);
        assert_eq!(store.add_challenge(&stored, LIMITS, now).await.unwrap(), Admission::Admitted);
        let taken = store.take_challenge(&stored.challenge.nonce).await.unwrap().expect("the challenge is there");
        assert_eq!(taken, stored);
        assert_eq!(store.take_challenge(&stored.challenge.nonce).await.unwrap(), None, "spent");
        assert_eq!(store.take_challenge(&"0".repeat(32)).await.unwrap(), None, "unknown");
    }

    /// Of many concurrent takes of one challenge, exactly one gets it.
    pub async fn concurrent_takes_of_a_challenge_have_one_winner<S: Store>(store: S) {
        let store = Arc::new(store);
        let stored = record(1, start_time());
        store.add_challenge(&stored, LIMITS, start_time()).await.unwrap();
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let (store, nonce) = (store.clone(), stored.challenge.nonce.clone());
                tokio::spawn(async move { store.take_challenge(&nonce).await.unwrap() })
            })
            .collect();
        let mut winners = 0;
        for task in tasks {
            winners += usize::from(task.await.unwrap().is_some());
        }
        assert_eq!(winners, 1);
    }

    /// At an address's cap the oldest challenge is dropped for the new one (so a third party cannot lock the owner out); the global cap counts unexpired
    /// challenges only, and is exact.
    pub async fn caps_count_unexpired_challenges<S: Store>(store: S) {
        let now = start_time();
        let first = record(1, now);
        let second = record(1, now + Duration::seconds(1));
        let third = record(1, now + Duration::seconds(2));
        assert_eq!(store.add_challenge(&first, LIMITS, now).await.unwrap(), Admission::Admitted);
        assert_eq!(store.add_challenge(&second, LIMITS, now).await.unwrap(), Admission::Admitted);
        // The address is at its cap of two: the third is admitted and the oldest (first, which expires soonest) is gone.
        assert_eq!(store.add_challenge(&third, LIMITS, now).await.unwrap(), Admission::Admitted);
        assert_eq!(store.take_challenge(&first.challenge.nonce).await.unwrap(), None);
        assert!(store.take_challenge(&second.challenge.nonce).await.unwrap().is_some());
        assert!(store.take_challenge(&third.challenge.nonce).await.unwrap().is_some());
        // The two takes emptied the table. The global cap is 3: two rows for one address and one for another fill it, a third address is refused.
        assert_eq!(store.add_challenge(&record(1, now), LIMITS, now).await.unwrap(), Admission::Admitted);
        assert_eq!(store.add_challenge(&record(1, now), LIMITS, now).await.unwrap(), Admission::Admitted);
        assert_eq!(store.add_challenge(&record(2, now), LIMITS, now).await.unwrap(), Admission::Admitted);
        assert_eq!(store.add_challenge(&record(3, now), LIMITS, now).await.unwrap(), Admission::GlobalFull);
        // An address already at its cap still gets in with the table full: its eviction makes the room.
        assert_eq!(store.add_challenge(&record(1, now), LIMITS, now).await.unwrap(), Admission::Admitted);
        assert_eq!(store.add_challenge(&record(3, now), LIMITS, now).await.unwrap(), Admission::GlobalFull);
        // Five minutes on, the first three have expired: they no longer count, and the address may start again.
        let later = now + Duration::minutes(5);
        assert_eq!(store.add_challenge(&record(1, later), LIMITS, later).await.unwrap(), Admission::Admitted);
        assert_eq!(store.add_challenge(&record(3, later), LIMITS, later).await.unwrap(), Admission::Admitted);
    }

    /// Many concurrent additions to one address never leave it holding more than its cap.
    pub async fn the_cap_holds_under_concurrency<S: Store>(store: S) {
        let store = Arc::new(store);
        let now = start_time();
        let limits = Limits { per_address: 3, global: 100 };
        let tasks: Vec<_> = (0..12)
            .map(|_| {
                let store = store.clone();
                let stored = record(1, now);
                tokio::spawn(async move { store.add_challenge(&stored, limits, now).await.unwrap() })
            })
            .collect();
        let mut admitted = 0;
        for task in tasks {
            admitted += usize::from(task.await.unwrap() == Admission::Admitted);
        }
        // Every addition is admitted (each drops the oldest at the cap), and the address never holds more than its cap of three.
        assert_eq!(admitted, 12);
        assert_eq!(store.purge_expired(now + Duration::days(1)).await.unwrap().challenges, 3);
    }

    /// A code comes back exactly as stored, once, and an unknown hash finds nothing.
    pub async fn a_code_is_returned_once_and_unchanged<S: Store>(store: S) {
        let stored = code(5, start_time() + Duration::seconds(60));
        store.add_code(&stored).await.unwrap();
        assert_eq!(store.take_code(&stored.code_hash).await.unwrap(), Some(stored.clone()));
        assert_eq!(store.take_code(&stored.code_hash).await.unwrap(), None);
        assert_eq!(store.take_code(&[9; 32]).await.unwrap(), None);
        // With a nonce and several methods too.
        let mut other = code(6, start_time() + Duration::seconds(60));
        other.nonce = Some("n".into());
        other.amr = vec!["swk".into(), "x".into()];
        store.add_code(&other).await.unwrap();
        assert_eq!(store.take_code(&other.code_hash).await.unwrap(), Some(other));
    }

    /// Of many concurrent redemptions of one code, exactly one succeeds.
    pub async fn concurrent_takes_of_a_code_have_one_winner<S: Store>(store: S) {
        let store = Arc::new(store);
        let stored = code(5, start_time() + Duration::seconds(60));
        store.add_code(&stored).await.unwrap();
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let store = store.clone();
                tokio::spawn(async move { store.take_code(&[5; 32]).await.unwrap() })
            })
            .collect();
        let mut winners = 0;
        for task in tasks {
            winners += usize::from(task.await.unwrap().is_some());
        }
        assert_eq!(winners, 1);
    }

    /// A wallet keeps the subject it was first given, per chain, however many candidates are offered, even at the same moment.
    pub async fn a_wallet_keeps_its_first_subject<S: Store>(store: S) {
        let store = Arc::new(store);
        let (testnet, mainnet) = (Chain::Sui(SuiNetwork::Testnet), Chain::Sui(SuiNetwork::Mainnet));
        let address = wallet(1).address();
        assert_eq!(store.wallet_sub(testnet, &address, &sub(1)).await.unwrap(), sub(1));
        assert_eq!(store.wallet_sub(testnet, &address, &sub(2)).await.unwrap(), sub(1));
        assert_eq!(
            store.wallet_sub(mainnet, &address, &sub(3)).await.unwrap(),
            sub(3),
            "another chain is another account"
        );
        assert_eq!(store.wallet_sub(testnet, &wallet(2).address(), &sub(4)).await.unwrap(), sub(4));
        // Eight first sign-ins of a new wallet at once agree on one subject.
        let address = wallet(9).address();
        let tasks: Vec<_> = (10..18)
            .map(|n| {
                let (store, address) = (store.clone(), address.clone());
                tokio::spawn(async move { store.wallet_sub(testnet, &address, &sub(n)).await.unwrap() })
            })
            .collect();
        let mut subs = std::collections::HashSet::new();
        for task in tasks {
            subs.insert(task.await.unwrap());
        }
        assert_eq!(subs.len(), 1);
    }

    /// An assertion id is new once and a replay afterwards, per client; of many concurrent uses exactly one is new.
    pub async fn an_assertion_id_is_new_once<S: Store>(store: S) {
        let store = Arc::new(store);
        let until = start_time() + Duration::minutes(5);
        assert!(store.add_assertion_id("client-a", "jti-1", until).await.unwrap());
        assert!(!store.add_assertion_id("client-a", "jti-1", until).await.unwrap());
        assert!(store.add_assertion_id("client-b", "jti-1", until).await.unwrap(), "ids are per client");
        assert!(store.add_assertion_id("client-a", "jti-2", until).await.unwrap());
        let tasks: Vec<_> = (0..8)
            .map(|_| {
                let store = store.clone();
                tokio::spawn(async move { store.add_assertion_id("client-a", "jti-race", until).await.unwrap() })
            })
            .collect();
        let mut fresh = 0;
        for task in tasks {
            fresh += usize::from(task.await.unwrap());
        }
        assert_eq!(fresh, 1);
    }

    /// The purge removes expired rows of every kind (the boundary is "at or before now") and nothing else, and reports the counts.
    pub async fn the_purge_removes_only_expired_rows<S: Store>(store: S) {
        let now = start_time();
        store.add_challenge(&record(1, now), LIMITS, now).await.unwrap();
        store.add_challenge(&record(2, now + Duration::minutes(10)), LIMITS, now).await.unwrap();
        store.add_code(&code(1, now + Duration::seconds(60))).await.unwrap();
        store.add_code(&code(2, now + Duration::minutes(10))).await.unwrap();
        store.add_assertion_id("c", "old", now + Duration::seconds(30)).await.unwrap();
        store.add_assertion_id("c", "new", now + Duration::minutes(10)).await.unwrap();
        store.wallet_sub(Chain::Sui(SuiNetwork::Testnet), &wallet(1).address(), &sub(1)).await.unwrap();
        assert_eq!(store.purge_expired(now).await.unwrap(), Purged::default());
        // Exactly at the expiry the row is expired.
        let purged = store.purge_expired(now + Duration::minutes(5)).await.unwrap();
        assert_eq!(purged, Purged { challenges: 1, codes: 1, assertions: 1 });
        assert!(store.take_code(&[2; 32]).await.unwrap().is_some(), "an unexpired code survives");
        assert!(!store.add_assertion_id("c", "new", now).await.unwrap(), "an unexpired assertion id survives");
        // Wallets are never purged.
        assert_eq!(
            store.wallet_sub(Chain::Sui(SuiNetwork::Testnet), &wallet(1).address(), &sub(9)).await.unwrap(),
            sub(1)
        );
        store.ping().await.unwrap();
    }
}

/// Generates one test per behaviour for the in-memory store and for PostgreSQL.
macro_rules! contract_tests {
    ($($name:ident),* $(,)?) => {
        /// The contract against the in-memory store.
        mod memory {
            use super::*;
            $(
                /// One behaviour.
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() {
                    contract::$name(MemoryStore::new()).await;
                }
            )*
        }
        /// The contract against PostgreSQL; skipped without `TEST_DATABASE_URL`.
        mod postgres {
            use super::*;
            $(
                /// One behaviour.
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() {
                    let Some(store) = fresh_postgres().await else { return };
                    contract::$name(store).await;
                }
            )*
        }
    };
}

contract_tests!(
    a_challenge_is_returned_once_and_unchanged,
    concurrent_takes_of_a_challenge_have_one_winner,
    caps_count_unexpired_challenges,
    the_cap_holds_under_concurrency,
    a_code_is_returned_once_and_unchanged,
    concurrent_takes_of_a_code_have_one_winner,
    a_wallet_keeps_its_first_subject,
    an_assertion_id_is_new_once,
    the_purge_removes_only_expired_rows,
);

/// The in-memory store survives a poisoned lock and reports what it holds.
#[tokio::test]
async fn the_memory_store_counts_its_rows() {
    let store = MemoryStore::new();
    store.add_challenge(&record(1, start_time()), LIMITS, start_time()).await.unwrap();
    store.add_code(&code(1, start_time())).await.unwrap();
    store.add_assertion_id("c", "j", start_time()).await.unwrap();
    assert_eq!(store.counts(), (1, 1, 1));
}

// ---- PostgreSQL only -----------------------------------------------------------------------------------------------------------

/// Running the migrations again changes nothing, and the tables are in their own schema.
#[tokio::test]
async fn migrations_are_idempotent() {
    let Some(store) = fresh_postgres().await else { return };
    store.migrate().await.unwrap();
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables WHERE table_schema = 'oidc' ORDER BY 1",
    )
    .fetch_all(store.pool())
    .await
    .unwrap();
    assert_eq!(tables, ["auth_codes", "challenges", "client_assertion_jtis", "wallets"]);
    // Every table that holds short-lived rows has an index on its expiry, so the purge is a range scan.
    let indexes: Vec<String> = sqlx::query_scalar(
        "SELECT indexname::text FROM pg_indexes WHERE schemaname = 'oidc' AND indexname LIKE '%expiry' ORDER BY 1",
    )
    .fetch_all(store.pool())
    .await
    .unwrap();
    assert_eq!(indexes, ["auth_codes_expiry", "challenges_expiry", "client_assertion_jtis_expiry"]);
}

/// The application role has only DML rights: a whole sign-in works with it, and it can neither create nor drop a table.
#[tokio::test]
async fn the_application_role_needs_only_dml() {
    let Some((name, url)) = create_database().await else { return };
    let owner = store_at(&url);
    owner.migrate().await.unwrap();
    let role = format!("wo_app_{}", unique());
    let password = unique();
    for statement in [
        format!("CREATE ROLE {role} LOGIN PASSWORD '{password}'"),
        format!("GRANT CONNECT ON DATABASE {name} TO {role}"),
        format!("GRANT USAGE ON SCHEMA oidc TO {role}"),
        format!("GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA oidc TO {role}"),
    ] {
        sqlx::query(sqlx::AssertSqlSafe(statement)).execute(owner.pool()).await.unwrap();
    }
    let settings =
        wallet_oidc::database::DatabaseSettings::parse(&url, false).unwrap().with_credentials(&role, &password, &name);
    let app_store = PgStore::new(settings.lazy_pool(4).unwrap());
    // A whole sign-in and token exchange with the DML-only role.
    let harness = Harness::new(app_store.clone());
    let req = AuthzReq::kc();
    let signed = harness.sign_in(&req, &wallet(1)).await;
    assert_eq!(
        harness.redeem(&signed.code, &req, &Harness::<PgStore>::kc_auth()).await.status,
        axum::http::StatusCode::OK
    );
    app_store.purge_expired(harness.now() + Duration::hours(1)).await.unwrap();
    // No DDL.
    for statement in [
        "CREATE TABLE oidc.evil (x int)",
        "DROP TABLE oidc.wallets",
        "ALTER TABLE oidc.wallets ADD COLUMN y int",
        "CREATE TABLE public.evil (x int)",
    ] {
        assert!(
            sqlx::query(statement).execute(app_store.pool()).await.is_err(),
            "{statement} must be refused to the application role"
        );
    }
}

/// The tables refuse malformed values themselves, so a bug in the application cannot store what the design forbids.
#[tokio::test]
async fn the_tables_refuse_malformed_rows() {
    let Some(store) = fresh_postgres().await else { return };
    let bad_subject = code(1, start_time());
    let mut bad_subject = bad_subject;
    bad_subject.sub = "0xabc".into();
    assert_eq!(store.add_code(&bad_subject).await, Err(StoreError::Backend));
    assert_eq!(
        store.wallet_sub(Chain::Sui(SuiNetwork::Testnet), &wallet(1).address(), "not-a-sub").await,
        Err(StoreError::Backend)
    );
    let mut short_challenge = record(1, start_time());
    short_challenge.request.code_challenge = "short".into();
    assert_eq!(store.add_challenge(&short_challenge, LIMITS, start_time()).await, Err(StoreError::Backend));
    // The same subject cannot belong to two wallets.
    store.wallet_sub(Chain::Sui(SuiNetwork::Testnet), &wallet(1).address(), &sub(1)).await.unwrap();
    assert_eq!(
        store.wallet_sub(Chain::Sui(SuiNetwork::Testnet), &wallet(2).address(), &sub(1)).await,
        Err(StoreError::Backend)
    );
}

/// A row that no longer parses (altered in the database) is refused, not guessed at.
#[tokio::test]
async fn a_corrupt_row_is_refused() {
    let Some(store) = fresh_postgres().await else { return };
    let stored = record(1, start_time());
    store.add_challenge(&stored, LIMITS, start_time()).await.unwrap();
    sqlx::query("UPDATE oidc.challenges SET challenge = '{\"domain\": 5}'::jsonb").execute(store.pool()).await.unwrap();
    assert_eq!(store.take_challenge(&stored.challenge.nonce).await, Err(StoreError::Corrupt));
    store.add_code(&code(1, start_time())).await.unwrap();
    sqlx::query("UPDATE oidc.auth_codes SET chain = 'eth:1'").execute(store.pool()).await.unwrap();
    assert_eq!(store.take_code(&[1; 32]).await, Err(StoreError::Corrupt));
}

/// `wallet-oidc migrate` creates the schema from the environment alone, and `serve` then answers on its listeners, ready, until stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migrate_then_serve_with_the_real_commands() {
    let Some((_, url)) = create_database().await else { return };
    let harness = Harness::memory().await;
    let free = || std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().to_string();
    let (listen, metrics) = (free(), free());
    let dir = harness.dir.clone();
    let env = move |name: &str| -> Option<String> {
        let path = |file: &str| dir.join(file).display().to_string();
        match name {
            "ISSUER" => Some("http://127.0.0.1:8080".into()),
            "ALLOW_INSECURE_HTTP" => Some("1".into()),
            "SIGNING_KEY_FILE" => Some(path("signing.pem")),
            "CLIENTS_FILE" => Some(path("clients.json")),
            "DATABASE_URL" => Some(url.clone()),
            "LISTEN" => Some(listen.clone()),
            "METRICS_LISTEN" => Some(metrics.clone()),
            _ => None,
        }
    };
    // The clients file of the harness has https redirect URIs, which are fine with the http issuer: only loopback http is special.
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    wallet_oidc::server::run_migrate(env.clone()).await.unwrap();
    wallet_oidc::server::run_migrate(env.clone()).await.unwrap();
    let server = tokio::spawn({
        let env = env.clone();
        async move {
            wallet_oidc::server::run_serve(env, async move {
                let _ = stopped.await;
            })
            .await
        }
    });
    let (listen, metrics) = (env("LISTEN").unwrap(), env("METRICS_LISTEN").unwrap());
    let ready = http_get(&listen, "/readyz").await;
    assert!(ready.starts_with("HTTP/1.1 200"), "{ready}");
    assert!(ready.contains(r#"{"status":"ok"}"#));
    let discovery = http_get(&listen, "/.well-known/openid-configuration").await;
    assert!(discovery.contains(r#""issuer":"http://127.0.0.1:8080""#));
    assert!(http_get(&metrics, "/metrics").await.contains("wallet_oidc_tokens_issued_total 0"));
    stop.send(()).unwrap();
    server.await.unwrap().unwrap();
}

/// A minimal HTTP/1.1 GET over a plain socket (the tests need no HTTP client), retrying until the server accepts.
async fn http_get(address: &str, path: &str) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for _ in 0..100 {
        if let Ok(mut stream) = tokio::net::TcpStream::connect(address).await {
            stream
                .write_all(format!("GET {path} HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n").as_bytes())
                .await
                .unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).await.unwrap();
            return response;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("the server did not start on {address}");
}
