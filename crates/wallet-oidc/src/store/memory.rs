//! The in-memory [`Store`]: for the hermetic tests and for trying the provider without a database.
//!
//! One mutex guards all the maps, so every method is atomic exactly as the SQL statements are, which is what lets the same behavioural
//! suite run against this store and the PostgreSQL one. Nothing is persisted: restarting loses every record (acceptable for a test, wrong
//! for production, which is why `serve` only uses PostgreSQL).

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use time::OffsetDateTime;
use wallet_siwx::Chain;

use super::{Admission, ChallengeRecord, CodeRecord, Limits, Purged, Store, StoreError};

/// The in-memory store.
#[derive(Debug, Default)]
pub struct MemoryStore {
    /// All records, behind one lock.
    inner: Mutex<Inner>,
}

/// The maps.
#[derive(Debug, Default)]
struct Inner {
    /// Challenges by nonce.
    challenges: HashMap<String, ChallengeRecord>,
    /// Code records by the SHA-256 of the code.
    codes: HashMap<[u8; 32], CodeRecord>,
    /// Wallet subjects by (chain, address).
    wallets: HashMap<(Chain, String), String>,
    /// Client assertion ids by (client, jti), with their expiry.
    assertions: HashMap<(String, String), OffsetDateTime>,
}

impl MemoryStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the lock. A poisoned lock means another thread panicked mid-update; the data is still a consistent map (every update is
    /// one call), so the guard is used rather than turning every later request into an error.
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many challenges, codes and assertion ids are held (tests check that spent and purged records are gone).
    pub fn counts(&self) -> (usize, usize, usize) {
        let inner = self.lock();
        (inner.challenges.len(), inner.codes.len(), inner.assertions.len())
    }
}

impl Store for MemoryStore {
    /// Adds a challenge unless a cap is reached, after removing this address's expired ones.
    async fn add_challenge(
        &self,
        record: &ChallengeRecord,
        limits: Limits,
        now: OffsetDateTime,
    ) -> Result<Admission, StoreError> {
        let mut inner = self.lock();
        let challenge = &record.challenge;
        // Expired challenges of this address go first, so they never count against it.
        inner.challenges.retain(|_, r| {
            !(r.challenge.chain == challenge.chain
                && r.challenge.address == challenge.address
                && r.challenge.expires_at <= now)
        });
        // This address's challenges, oldest first: at the cap the oldest go, so the address's owner can always start a sign-in (a third party who knows
        // the address can fill its slots but cannot keep the owner out).
        let mut held: Vec<(OffsetDateTime, String)> = inner
            .challenges
            .iter()
            .filter(|(_, r)| r.challenge.chain == challenge.chain && r.challenge.address == challenge.address)
            .map(|(nonce, r)| (r.challenge.expires_at, nonce.clone()))
            .collect();
        held.sort();
        // How many must go so that this one fits under the cap.
        let evict = (held.len() + 1).saturating_sub(limits.per_address as usize);
        let evicted: Vec<String> = held.into_iter().take(evict).map(|(_, nonce)| nonce).collect();
        // The table-wide cap counts what will remain: an eviction makes room for the new row, so it does not push the table over.
        let unexpired = inner.challenges.values().filter(|r| r.challenge.expires_at > now).count();
        let freed =
            evicted.iter().filter(|n| inner.challenges.get(*n).is_some_and(|r| r.challenge.expires_at > now)).count();
        if unexpired - freed >= limits.global as usize {
            return Ok(Admission::GlobalFull);
        }
        for nonce in &evicted {
            inner.challenges.remove(nonce);
        }
        inner.challenges.insert(challenge.nonce.clone(), record.clone());
        Ok(Admission::Admitted)
    }

    /// Removes and returns a challenge: one call wins, every other gets `None`.
    async fn take_challenge(&self, nonce: &str) -> Result<Option<ChallengeRecord>, StoreError> {
        Ok(self.lock().challenges.remove(nonce))
    }

    /// Finds the wallet's subject, creating it from the candidate if the wallet is new.
    async fn wallet_sub(&self, chain: Chain, address: &str, candidate_sub: &str) -> Result<String, StoreError> {
        let mut inner = self.lock();
        // The first insert wins; every later call reads that value back.
        Ok(inner.wallets.entry((chain, address.to_owned())).or_insert_with(|| candidate_sub.to_owned()).clone())
    }

    /// Stores an authorization code record under the hash of the code.
    async fn add_code(&self, record: &CodeRecord) -> Result<(), StoreError> {
        self.lock().codes.insert(record.code_hash, record.clone());
        Ok(())
    }

    /// Removes and returns a code record: one call wins, every other gets `None`.
    async fn take_code(&self, code_hash: &[u8; 32]) -> Result<Option<CodeRecord>, StoreError> {
        Ok(self.lock().codes.remove(code_hash))
    }

    /// Records an assertion id; `false` if it was already recorded (a replay).
    async fn add_assertion_id(
        &self,
        client_id: &str,
        jti: &str,
        expires_at: OffsetDateTime,
    ) -> Result<bool, StoreError> {
        let mut inner = self.lock();
        let key = (client_id.to_owned(), jti.to_owned());
        if inner.assertions.contains_key(&key) {
            return Ok(false);
        }
        inner.assertions.insert(key, expires_at);
        Ok(true)
    }

    /// Removes every expired row and counts them.
    async fn purge_expired(&self, now: OffsetDateTime) -> Result<Purged, StoreError> {
        let mut inner = self.lock();
        let (before_c, before_k, before_a) = (inner.challenges.len(), inner.codes.len(), inner.assertions.len());
        inner.challenges.retain(|_, r| r.challenge.expires_at > now);
        inner.codes.retain(|_, r| r.expires_at > now);
        inner.assertions.retain(|_, expires| *expires > now);
        Ok(Purged {
            challenges: (before_c - inner.challenges.len()) as u64,
            codes: (before_k - inner.codes.len()) as u64,
            assertions: (before_a - inner.assertions.len()) as u64,
        })
    }

    /// Succeeds while the backend answers.
    async fn ping(&self) -> Result<(), StoreError> {
        Ok(())
    }
}
