//! The PostgreSQL [`Store`]: every SQL statement of the provider.
//!
//! Queries are runtime-checked (`sqlx::query`) and bound with parameters, never formatted, so no request value reaches the SQL text.
//! Spending a record (a challenge, an authorization code) is one `DELETE ... RETURNING`, which PostgreSQL runs atomically: of two
//! concurrent requests for the same record exactly one gets a row. The tables are created by the embedded migrations (`wallet-oidc
//! migrate`, as the owner role); the application role needs only DML (see `docs/OPERATIONS.md`).
//!
//! Errors are reduced to [`StoreError`] without the database's text, because that text can quote a stored value.

use sqlx::postgres::{PgPool, PgRow};
use sqlx::types::Json;
use sqlx::{Postgres, Row, Transaction};
use time::OffsetDateTime;
use wallet_siwx::{Chain, Challenge};

use super::{Admission, AuthRequest, ChallengeRecord, CodeRecord, Limits, Purged, Store, StoreError};

/// The embedded migrations, run in order and recorded once applied.
pub static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

/// A fixed key for the advisory lock that serialises adding challenges, so the caps are exact rather than approximate under concurrency.
/// The value is arbitrary but must stay the same in every replica.
const CHALLENGE_LOCK: i64 = 0x7761_6c6c_6574_0001;

/// Reduces any `sqlx` error to the fixed wording (the database's message may quote a stored value).
fn backend(_: sqlx::Error) -> StoreError {
    StoreError::Backend
}

/// The PostgreSQL store.
#[derive(Debug, Clone)]
pub struct PgStore {
    /// The pool the statements run on.
    pool: PgPool,
}

impl PgStore {
    /// Wraps a pool.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The pool (the tests use it to read rows and set up roles).
    pub fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Applies any migration that has not run. Needs DDL rights: run it with the owner role only.
    ///
    /// # Errors
    ///
    /// The migrator's error if a migration fails or a released migration was edited.
    pub async fn migrate(&self) -> Result<(), sqlx::migrate::MigrateError> {
        MIGRATOR.run(&self.pool).await
    }

    /// Reads a challenge record back from a row, refusing a row whose JSON or chain no longer parses.
    fn challenge_from(row: &PgRow) -> Result<ChallengeRecord, StoreError> {
        // The record is read back through the same serde form it was written with, so a changed or damaged row fails here.
        let challenge: Json<Challenge> = row.try_get("challenge").map_err(|_| StoreError::Corrupt)?;
        let text = |name: &str| row.try_get::<String, _>(name).map_err(|_| StoreError::Corrupt);
        Ok(ChallengeRecord {
            challenge: challenge.0,
            request: AuthRequest {
                client_id: text("client_id")?,
                redirect_uri: text("redirect_uri")?,
                state: text("state")?,
                nonce: row.try_get("oidc_nonce").map_err(|_| StoreError::Corrupt)?,
                code_challenge: text("code_challenge")?,
                scope: text("scope")?,
            },
        })
    }

    /// Reads a code record back from a row.
    fn code_from(row: &PgRow) -> Result<CodeRecord, StoreError> {
        // Columns are read by name, so a reordered SELECT cannot swap two fields.
        let text = |name: &str| row.try_get::<String, _>(name).map_err(|_| StoreError::Corrupt);
        // The primary key is 32 bytes by a CHECK; the length is verified again here rather than trusted.
        let hash: Vec<u8> = row.try_get("code_hash").map_err(|_| StoreError::Corrupt)?;
        let mut code_hash = [0u8; 32];
        if hash.len() != 32 {
            return Err(StoreError::Corrupt);
        }
        for (slot, byte) in code_hash.iter_mut().zip(&hash) {
            *slot = *byte;
        }
        // A chain this build does not know cannot be put in a token.
        let chain: Chain = text("chain")?.parse().map_err(|_| StoreError::Corrupt)?;
        Ok(CodeRecord {
            code_hash,
            client_id: text("client_id")?,
            redirect_uri: text("redirect_uri")?,
            code_challenge: text("code_challenge")?,
            sub: text("sub")?,
            nonce: row.try_get("oidc_nonce").map_err(|_| StoreError::Corrupt)?,
            scope: text("scope")?,
            chain,
            address: text("address")?,
            auth_time: row.try_get("auth_time").map_err(|_| StoreError::Corrupt)?,
            amr: row.try_get("amr").map_err(|_| StoreError::Corrupt)?,
            expires_at: row.try_get("expires_at").map_err(|_| StoreError::Corrupt)?,
        })
    }

    /// Counts the rows of a query that returns one `count(*)`.
    async fn count(
        tx: &mut Transaction<'_, Postgres>,
        query: sqlx::query::Query<'_, Postgres, sqlx::postgres::PgArguments>,
    ) -> Result<i64, StoreError> {
        let row = query.fetch_one(&mut **tx).await.map_err(backend)?;
        row.try_get::<i64, _>(0).map_err(|_| StoreError::Corrupt)
    }
}

impl Store for PgStore {
    /// Adds a challenge unless a cap is reached, after removing this address's expired ones.
    async fn add_challenge(
        &self,
        record: &ChallengeRecord,
        limits: Limits,
        now: OffsetDateTime,
    ) -> Result<Admission, StoreError> {
        let challenge = &record.challenge;
        // The chain is stored as its CAIP-2 text so the per-address cap is a plain index lookup.
        let chain = challenge.chain.to_string();
        // One transaction: the lock, the deletes, the counts and the insert commit or roll back together.
        let mut tx = self.pool.begin().await.map_err(backend)?;
        // One challenge insert at a time: the caps below are counts, and two concurrent counts could both pass.
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(CHALLENGE_LOCK)
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        // This address's expired challenges go first, so they never count against it (the opportunistic purge).
        sqlx::query("DELETE FROM oidc.challenges WHERE chain = $1 AND address = $2 AND expires_at <= $3")
            .bind(&chain)
            .bind(&challenge.address)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        let for_address = Self::count(
            &mut tx,
            sqlx::query("SELECT count(*) FROM oidc.challenges WHERE chain = $1 AND address = $2")
                .bind(&chain)
                .bind(&challenge.address),
        )
        .await?;
        // The address's own cap: at the cap the oldest challenges of this address go, so its owner can always start a sign-in (a third party who knows
        // the address can fill its slots but cannot keep the owner out). The deletes are in this transaction, so a refusal below puts them back.
        // How many rows must go so that the new one fits under the cap (zero below it).
        let evict = (for_address + 1) - i64::from(limits.per_address);
        if evict > 0 {
            sqlx::query(
                "DELETE FROM oidc.challenges WHERE nonce IN (SELECT nonce FROM oidc.challenges WHERE chain = $1 AND address = $2 \
                 ORDER BY expires_at, nonce LIMIT $3)",
            )
            .bind(&chain)
            .bind(&challenge.address)
            // Oldest first: by expiry, then by nonce so a tie is settled the same way every time.
            .bind(evict)
            .execute(&mut *tx)
            .await
            .map_err(backend)?;
        }
        // The table-wide cap counts what remains after the eviction above (an evicted row makes room for the new one).
        let unexpired =
            Self::count(&mut tx, sqlx::query("SELECT count(*) FROM oidc.challenges WHERE expires_at > $1").bind(now))
                .await?;
        // Then the table-wide cap, counting only rows that could still be used.
        if unexpired >= i64::from(limits.global) {
            tx.rollback().await.map_err(backend)?;
            return Ok(Admission::GlobalFull);
        }
        // Everything the verify step needs is in this one row: the record to rebuild the text from and the request it serves.
        sqlx::query(
            "INSERT INTO oidc.challenges (nonce, chain, address, challenge, client_id, redirect_uri, state, oidc_nonce, \
             code_challenge, scope, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
        )
        .bind(&challenge.nonce)
        .bind(&chain)
        .bind(&challenge.address)
        .bind(Json(challenge))
        .bind(&record.request.client_id)
        .bind(&record.request.redirect_uri)
        .bind(&record.request.state)
        .bind(&record.request.nonce)
        .bind(&record.request.code_challenge)
        .bind(&record.request.scope)
        .bind(challenge.expires_at)
        .execute(&mut *tx)
        .await
        .map_err(backend)?;
        // Committing releases the advisory lock, so the next challenge sees this row in its counts.
        tx.commit().await.map_err(backend)?;
        Ok(Admission::Admitted)
    }

    /// Removes and returns a challenge: one call wins, every other gets `None`.
    async fn take_challenge(&self, nonce: &str) -> Result<Option<ChallengeRecord>, StoreError> {
        // Delete-and-return: of two concurrent verifications of one challenge, exactly one gets the row.
        let row = sqlx::query(
            "DELETE FROM oidc.challenges WHERE nonce = $1 \
             RETURNING challenge, client_id, redirect_uri, state, oidc_nonce, code_challenge, scope",
        )
        .bind(nonce)
        .fetch_optional(&self.pool)
        .await
        .map_err(backend)?;
        // A row that was returned but cannot be read is an error, never a silent miss: the challenge is already deleted either way.
        row.as_ref().map(Self::challenge_from).transpose()
    }

    /// Finds the wallet's subject, creating it from the candidate if the wallet is new.
    async fn wallet_sub(&self, chain: Chain, address: &str, candidate_sub: &str) -> Result<String, StoreError> {
        // CAIP-2 text, as everywhere in the schema.
        let chain = chain.to_string();
        // The first insert wins. A concurrent insert of the same wallet waits for the first to commit, then does nothing, so the
        // select below sees the winner's row in every case.
        sqlx::query("INSERT INTO oidc.wallets (chain, address, sub) VALUES ($1, $2, $3) ON CONFLICT (chain, address) DO NOTHING")
            .bind(&chain)
            .bind(address)
            .bind(candidate_sub)
            .execute(&self.pool)
            .await
            .map_err(backend)?;
        let row = sqlx::query("SELECT sub FROM oidc.wallets WHERE chain = $1 AND address = $2")
            .bind(&chain)
            .bind(address)
            .fetch_one(&self.pool)
            .await
            .map_err(backend)?;
        row.try_get("sub").map_err(|_| StoreError::Corrupt)
    }

    /// Stores an authorization code record under the hash of the code.
    async fn add_code(&self, record: &CodeRecord) -> Result<(), StoreError> {
        // Only the hash of the code goes in; the table has no column that could hold the code itself.
        sqlx::query(
            "INSERT INTO oidc.auth_codes (code_hash, client_id, redirect_uri, code_challenge, sub, oidc_nonce, scope, chain, \
             address, auth_time, amr, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)",
        )
        .bind(record.code_hash.as_slice())
        .bind(&record.client_id)
        .bind(&record.redirect_uri)
        .bind(&record.code_challenge)
        .bind(&record.sub)
        .bind(&record.nonce)
        .bind(&record.scope)
        .bind(record.chain.to_string())
        .bind(&record.address)
        .bind(record.auth_time)
        .bind(&record.amr)
        .bind(record.expires_at)
        .execute(&self.pool)
        .await
        .map_err(backend)?;
        Ok(())
    }

    /// Removes and returns a code record: one call wins, every other gets `None`.
    async fn take_code(&self, code_hash: &[u8; 32]) -> Result<Option<CodeRecord>, StoreError> {
        // Delete-and-return, so a second redemption of the same code finds nothing.
        let row = sqlx::query(
            "DELETE FROM oidc.auth_codes WHERE code_hash = $1 \
             RETURNING code_hash, client_id, redirect_uri, code_challenge, sub, oidc_nonce, scope, chain, address, auth_time, amr, expires_at",
        )
        .bind(code_hash.as_slice())
        .fetch_optional(&self.pool)
        .await
        .map_err(backend)?;
        // As for challenges: an unreadable row is refused, and it is already spent.
        row.as_ref().map(Self::code_from).transpose()
    }

    /// Records an assertion id; `false` if it was already recorded (a replay).
    async fn add_assertion_id(
        &self,
        client_id: &str,
        jti: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        // One row affected means the id was new; none means the primary key already held it.
        let result = sqlx::query(
            "INSERT INTO oidc.client_assertion_jtis (client_id, jti, expires_at) VALUES ($1, $2, $3) ON CONFLICT (client_id, jti) DO NOTHING",
        )
        .bind(client_id)
        .bind(jti)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(backend)?;
        Ok(result.rows_affected() == 1)
    }

    /// Removes every expired row and counts them.
    async fn purge_expired(&self, now: OffsetDateTime) -> Result<Purged, StoreError> {
        // Each table is purged by its own statement (an index range scan on the expiry), so one failure names one table in no log.
        let run = |sql: &'static str| async move {
            sqlx::query(sql).bind(now).execute(&self.pool).await.map(|r| r.rows_affected()).map_err(backend)
        };
        Ok(Purged {
            challenges: run("DELETE FROM oidc.challenges WHERE expires_at <= $1").await?,
            codes: run("DELETE FROM oidc.auth_codes WHERE expires_at <= $1").await?,
            assertions: run("DELETE FROM oidc.client_assertion_jtis WHERE expires_at <= $1").await?,
        })
    }

    /// Succeeds while the backend answers.
    async fn ping(&self) -> Result<(), StoreError> {
        // The cheapest statement that proves a connection can be had and the server answers.
        sqlx::query("SELECT 1").execute(&self.pool).await.map(|_| ()).map_err(backend)
    }
}
