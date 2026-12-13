//! Persistent, one-use challenge authentication for registered relay devices.

use std::{
    net::IpAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use pulse_core::{
    account::{PublicDeviceBundle, PublicOneTimePreKey, validate_public_device_bundle},
    relay_auth::verify_auth_challenge,
};
use rand::{TryRngCore, rngs::OsRng};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};

use crate::key_directory::{
    DeviceBundle, KeyDirectory, KeyDirectoryError, OneTimePreKey, SignedKey,
};

const CHALLENGE_TTL_MS: u64 = 120_000;
const SESSION_TTL_MS: u64 = 900_000;
const MAX_PENDING_CHALLENGES: u32 = 4;
const MAX_RATE_LIMIT_KEYS: i64 = 16_384;

#[derive(Debug, thiserror::Error)]
pub enum RelayAuthError {
    #[error("relay authentication database failed")]
    Database(#[from] rusqlite::Error),
    #[error("relay key directory failed")]
    KeyDirectory(#[from] KeyDirectoryError),
    #[error("request is invalid")]
    InvalidRequest,
    #[error("device is not registered")]
    UnknownDevice,
    #[error("challenge is missing, expired, or already used")]
    InvalidChallenge,
    #[error("identity proof is invalid")]
    InvalidProof,
    #[error("too many active challenges for this device")]
    RateLimited,
    #[error("system clock is invalid")]
    Clock,
    #[error("system random number generator failed")]
    Random,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Challenge {
    pub nonce: [u8; 32],
    pub expires_at_unix_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionToken {
    pub token: [u8; 32],
    pub expires_at_unix_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayPrincipal {
    pub route_id: String,
    pub device_id: u32,
}

/// Auth/session state and public key directory share one SQLite database.
#[derive(Clone, Debug)]
pub struct RelayAuthStore {
    database_path: PathBuf,
    key_directory: KeyDirectory,
}

impl RelayAuthStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, RelayAuthError> {
        let database_path = path.as_ref().to_owned();
        if let Some(parent) = database_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let key_directory = KeyDirectory::open(&database_path)?;
        let store = Self {
            database_path,
            key_directory,
        };
        store.connection()?.execute_batch(
            "PRAGMA journal_mode=DELETE;
             PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS relay_challenges (
                 nonce_hash BLOB PRIMARY KEY NOT NULL,
                 route_id TEXT NOT NULL,
                 device_id INTEGER NOT NULL,
                 expires_at_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS relay_challenges_by_device
                 ON relay_challenges(route_id, device_id, expires_at_ms);
             CREATE TABLE IF NOT EXISTS relay_sessions (
                 route_id TEXT NOT NULL,
                 device_id INTEGER NOT NULL,
                 token_hash BLOB PRIMARY KEY NOT NULL,
                 expires_at_ms INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS relay_sessions_by_device
                 ON relay_sessions(route_id, device_id);
             CREATE TABLE IF NOT EXISTS relay_ip_rate_limits (
                 bucket TEXT NOT NULL,
                 client_hash BLOB NOT NULL,
                 window_started_ms INTEGER NOT NULL,
                 request_count INTEGER NOT NULL,
                 PRIMARY KEY(bucket, client_hash)
             );",
        )?;
        Ok(store)
    }

    pub fn issue_challenge(
        &self,
        route_id: &str,
        device_id: u32,
        now_ms: u64,
    ) -> Result<Challenge, RelayAuthError> {
        let expires_at_unix_ms = now_ms
            .checked_add(CHALLENGE_TTL_MS)
            .ok_or(RelayAuthError::Clock)?;
        let now_sql = sqlite_timestamp(now_ms)?;
        let expiry_sql = sqlite_timestamp(expires_at_unix_ms)?;
        if device_id != 1 {
            return Err(RelayAuthError::InvalidRequest);
        }
        pulse_core::relay_auth::auth_transcript(route_id, device_id, &[0; 32], expires_at_unix_ms)
            .map_err(|_| RelayAuthError::InvalidRequest)?;

        let mut nonce = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| RelayAuthError::Random)?;
        let nonce_hash = Sha256::digest(nonce);
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "DELETE FROM relay_challenges WHERE expires_at_ms <= ?1",
            [now_sql],
        )?;
        let pending: u32 = transaction.query_row(
            "SELECT COUNT(*) FROM relay_challenges WHERE route_id = ?1 AND device_id = ?2",
            params![route_id, device_id],
            |row| row.get(0),
        )?;
        if pending >= MAX_PENDING_CHALLENGES {
            return Err(RelayAuthError::RateLimited);
        }
        transaction.execute(
            "INSERT INTO relay_challenges(nonce_hash, route_id, device_id, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![nonce_hash.as_slice(), route_id, device_id, expiry_sql],
        )?;
        transaction.commit()?;
        Ok(Challenge {
            nonce,
            expires_at_unix_ms,
        })
    }

    /// Bootstrap registration accepts only device 1. Multi-device enrollment
    /// requires a separate, existing-device authorization protocol.
    pub fn register_device(
        &self,
        route_id: &str,
        bundle: &PublicDeviceBundle,
        nonce: &[u8; 32],
        signature: &[u8],
        now_ms: u64,
    ) -> Result<(), RelayAuthError> {
        if bundle.hashed_usid != route_id || bundle.device_id != 1 {
            self.consume_challenge(route_id, bundle.device_id, nonce, now_ms)?;
            return Err(RelayAuthError::InvalidRequest);
        }
        let expiry = self.consume_challenge(route_id, bundle.device_id, nonce, now_ms)?;
        validate_public_device_bundle(bundle).map_err(|_| RelayAuthError::InvalidRequest)?;
        if !verify_auth_challenge(
            &bundle.identity_key,
            route_id,
            bundle.device_id,
            nonce,
            expiry,
            signature,
        )
        .map_err(|_| RelayAuthError::InvalidProof)?
        {
            return Err(RelayAuthError::InvalidProof);
        }
        if let Some(existing_identity) = self.key_directory.identity_key(route_id, 1)? {
            return if existing_identity == bundle.identity_key {
                Ok(())
            } else {
                Err(KeyDirectoryError::IdentityChanged.into())
            };
        }
        let (bundle, opks) = directory_bundle(bundle);
        self.key_directory
            .publish_device(route_id, 1, &bundle, &opks)?;
        Ok(())
    }

    pub fn create_session(
        &self,
        route_id: &str,
        device_id: u32,
        nonce: &[u8; 32],
        signature: &[u8],
        now_ms: u64,
    ) -> Result<SessionToken, RelayAuthError> {
        let expiry = self.consume_challenge(route_id, device_id, nonce, now_ms)?;
        let identity_key = self
            .key_directory
            .identity_key(route_id, device_id)?
            .ok_or(RelayAuthError::UnknownDevice)?;
        if !verify_auth_challenge(&identity_key, route_id, device_id, nonce, expiry, signature)
            .map_err(|_| RelayAuthError::InvalidProof)?
        {
            return Err(RelayAuthError::InvalidProof);
        }
        let expires_at_unix_ms = now_ms
            .checked_add(SESSION_TTL_MS)
            .ok_or(RelayAuthError::Clock)?;
        let expiry_sql = sqlite_timestamp(expires_at_unix_ms)?;
        let mut token = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut token)
            .map_err(|_| RelayAuthError::Random)?;
        let token_hash = Sha256::digest(token);
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "DELETE FROM relay_sessions WHERE expires_at_ms <= ?1",
            [sqlite_timestamp(now_ms)?],
        )?;
        transaction.execute(
            "DELETE FROM relay_sessions WHERE route_id = ?1 AND device_id = ?2",
            params![route_id, device_id],
        )?;
        transaction.execute(
            "INSERT INTO relay_sessions(route_id, device_id, token_hash, expires_at_ms)
             VALUES (?1, ?2, ?3, ?4)",
            params![route_id, device_id, token_hash.as_slice(), expiry_sql],
        )?;
        transaction.commit()?;
        Ok(SessionToken {
            token,
            expires_at_unix_ms,
        })
    }

    pub fn authorize(
        &self,
        token: &[u8; 32],
        now_ms: u64,
    ) -> Result<RelayPrincipal, RelayAuthError> {
        let token_hash = Sha256::digest(token);
        let now_sql = sqlite_timestamp(now_ms)?;
        let connection = self.connection()?;
        connection
            .query_row(
                "SELECT route_id, device_id FROM relay_sessions
                 WHERE token_hash = ?1 AND expires_at_ms > ?2",
                params![token_hash.as_slice(), now_sql],
                |row| {
                    Ok(RelayPrincipal {
                        route_id: row.get(0)?,
                        device_id: row.get(1)?,
                    })
                },
            )
            .optional()?
            .ok_or(RelayAuthError::InvalidProof)
    }

    pub fn renew_session(&self, token: &[u8; 32], now_ms: u64) -> Result<u64, RelayAuthError> {
        let expires_at_unix_ms = now_ms
            .checked_add(SESSION_TTL_MS)
            .ok_or(RelayAuthError::Clock)?;
        let token_hash = Sha256::digest(token);
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "DELETE FROM relay_sessions WHERE expires_at_ms <= ?1",
            [sqlite_timestamp(now_ms)?],
        )?;
        let updated = transaction.execute(
            "UPDATE relay_sessions SET expires_at_ms = ?1
             WHERE token_hash = ?2 AND expires_at_ms > ?3",
            params![
                sqlite_timestamp(expires_at_unix_ms)?,
                token_hash.as_slice(),
                sqlite_timestamp(now_ms)?
            ],
        )?;
        if updated != 1 {
            return Err(RelayAuthError::InvalidProof);
        }
        transaction.commit()?;
        Ok(expires_at_unix_ms)
    }

    pub fn allow_ip_request(
        &self,
        ip: IpAddr,
        bucket: &str,
        limit: u32,
        now_ms: u64,
        window_ms: u64,
    ) -> Result<bool, RelayAuthError> {
        if bucket.is_empty() || bucket.len() > 64 || limit == 0 || window_ms == 0 {
            return Err(RelayAuthError::InvalidRequest);
        }
        let mut hasher = Sha256::new();
        hasher.update(b"pulse-relay-rate-v1");
        match ip {
            IpAddr::V4(ip) => {
                hasher.update([4]);
                hasher.update(ip.octets());
            }
            IpAddr::V6(ip) => {
                hasher.update([6]);
                hasher.update(ip.octets());
            }
        }
        let client_hash = hasher.finalize();
        let now_sql = sqlite_timestamp(now_ms)?;
        let window_sql = sqlite_timestamp(window_ms)?;
        let cutoff = sqlite_timestamp(now_ms.saturating_sub(window_ms))?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute(
            "DELETE FROM relay_ip_rate_limits WHERE window_started_ms < ?1",
            [cutoff],
        )?;
        let stored: Option<(i64, i64)> = transaction
            .query_row(
                "SELECT window_started_ms, request_count FROM relay_ip_rate_limits
                 WHERE bucket = ?1 AND client_hash = ?2",
                params![bucket, client_hash.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let allowed = match stored {
            Some((started_at, requests))
                if now_sql.saturating_sub(started_at) < window_sql
                    && requests >= i64::from(limit) =>
            {
                false
            }
            Some((started_at, requests)) if now_sql.saturating_sub(started_at) < window_sql => {
                transaction.execute(
                    "UPDATE relay_ip_rate_limits SET request_count = ?1
                     WHERE bucket = ?2 AND client_hash = ?3",
                    params![requests + 1, bucket, client_hash.as_slice()],
                )?;
                true
            }
            existing => {
                if existing.is_none() {
                    let count: i64 = transaction.query_row(
                        "SELECT COUNT(*) FROM relay_ip_rate_limits",
                        [],
                        |row| row.get(0),
                    )?;
                    if count >= MAX_RATE_LIMIT_KEYS {
                        transaction.commit()?;
                        return Ok(false);
                    }
                }
                transaction.execute(
                    "INSERT INTO relay_ip_rate_limits
                     (bucket, client_hash, window_started_ms, request_count)
                     VALUES (?1, ?2, ?3, 1)
                     ON CONFLICT(bucket, client_hash) DO UPDATE SET
                         window_started_ms = excluded.window_started_ms,
                         request_count = 1",
                    params![bucket, client_hash.as_slice(), now_sql],
                )?;
                true
            }
        };
        transaction.commit()?;
        Ok(allowed)
    }

    pub fn revoke(&self, token: &[u8; 32]) -> Result<(), RelayAuthError> {
        let token_hash = Sha256::digest(token);
        self.connection()?.execute(
            "DELETE FROM relay_sessions WHERE token_hash = ?1",
            [token_hash.as_slice()],
        )?;
        Ok(())
    }

    pub fn claim_public_bundle(
        &self,
        route_id: &str,
        device_id: u32,
    ) -> Result<Option<PublicDeviceBundle>, RelayAuthError> {
        let Some(claim) = self.key_directory.claim_bundle(route_id, device_id)? else {
            return Ok(None);
        };
        let mut bundle = PublicDeviceBundle {
            version: 1,
            hashed_usid: route_id.to_owned(),
            device_id,
            registration_id: claim.bundle.registration_id,
            identity_key: claim.bundle.identity_key,
            signed_pre_key: pulse_core::account::PublicSignedKey {
                id: claim.bundle.signed_pre_key.id,
                public_key: claim.bundle.signed_pre_key.public_key,
                signature: claim.bundle.signed_pre_key.signature,
            },
            kyber_pre_key: pulse_core::account::PublicSignedKey {
                id: claim.bundle.kyber_pre_key.id,
                public_key: claim.bundle.kyber_pre_key.public_key,
                signature: claim.bundle.kyber_pre_key.signature,
            },
            one_time_pre_keys: Vec::new(),
        };
        if let Some(opk) = claim.one_time_pre_key {
            bundle.one_time_pre_keys.push(PublicOneTimePreKey {
                id: opk.id,
                public_key: opk.public_key,
            });
        }
        Ok(Some(bundle))
    }

    pub fn public_bundle(
        &self,
        route_id: &str,
        device_id: u32,
    ) -> Result<Option<PublicDeviceBundle>, RelayAuthError> {
        let bundle = self.key_directory.get_bundle(route_id, device_id)?;
        Ok(bundle.map(|bundle| PublicDeviceBundle {
            version: 1,
            hashed_usid: route_id.to_owned(),
            device_id,
            registration_id: bundle.registration_id,
            identity_key: bundle.identity_key,
            signed_pre_key: pulse_core::account::PublicSignedKey {
                id: bundle.signed_pre_key.id,
                public_key: bundle.signed_pre_key.public_key,
                signature: bundle.signed_pre_key.signature,
            },
            kyber_pre_key: pulse_core::account::PublicSignedKey {
                id: bundle.kyber_pre_key.id,
                public_key: bundle.kyber_pre_key.public_key,
                signature: bundle.kyber_pre_key.signature,
            },
            one_time_pre_keys: Vec::new(),
        }))
    }

    pub fn publish_bundle(
        &self,
        route_id: &str,
        device_id: u32,
        bundle: &PublicDeviceBundle,
    ) -> Result<(), RelayAuthError> {
        if bundle.hashed_usid != route_id || bundle.device_id != device_id || device_id != 1 {
            return Err(RelayAuthError::InvalidRequest);
        }
        validate_public_device_bundle(bundle).map_err(|_| RelayAuthError::InvalidRequest)?;
        let (bundle, opks) = directory_bundle(bundle);
        self.key_directory
            .publish_device(route_id, device_id, &bundle, &opks)?;
        Ok(())
    }

    pub fn publish_one_time_prekeys(
        &self,
        route_id: &str,
        device_id: u32,
        prekeys: &[pulse_core::account::PublicOneTimePreKey],
    ) -> Result<(), RelayAuthError> {
        if device_id != 1 || prekeys.is_empty() || prekeys.len() > 1000 {
            return Err(RelayAuthError::InvalidRequest);
        }
        let current = self
            .key_directory
            .get_bundle(route_id, device_id)?
            .ok_or(RelayAuthError::UnknownDevice)?;
        let bundle = PublicDeviceBundle {
            version: 1,
            hashed_usid: route_id.to_owned(),
            device_id,
            registration_id: current.registration_id,
            identity_key: current.identity_key.clone(),
            signed_pre_key: pulse_core::account::PublicSignedKey {
                id: current.signed_pre_key.id,
                public_key: current.signed_pre_key.public_key.clone(),
                signature: current.signed_pre_key.signature.clone(),
            },
            kyber_pre_key: pulse_core::account::PublicSignedKey {
                id: current.kyber_pre_key.id,
                public_key: current.kyber_pre_key.public_key.clone(),
                signature: current.kyber_pre_key.signature.clone(),
            },
            one_time_pre_keys: prekeys.to_vec(),
        };
        validate_public_device_bundle(&bundle).map_err(|_| RelayAuthError::InvalidRequest)?;
        let one_time_prekeys = prekeys
            .iter()
            .map(|key| OneTimePreKey {
                id: key.id,
                public_key: key.public_key.clone(),
            })
            .collect::<Vec<_>>();
        self.key_directory
            .append_prekeys(route_id, device_id, &current, &one_time_prekeys)?;
        Ok(())
    }

    fn consume_challenge(
        &self,
        route_id: &str,
        device_id: u32,
        nonce: &[u8; 32],
        now_ms: u64,
    ) -> Result<u64, RelayAuthError> {
        let nonce_hash = Sha256::digest(nonce);
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let stored: Option<(String, u32, i64)> = transaction
            .query_row(
                "SELECT route_id, device_id, expires_at_ms FROM relay_challenges
                 WHERE nonce_hash = ?1",
                [nonce_hash.as_slice()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        transaction.execute(
            "DELETE FROM relay_challenges WHERE nonce_hash = ?1",
            [nonce_hash.as_slice()],
        )?;
        transaction.commit()?;
        let (stored_route, stored_device, expiry) =
            stored.ok_or(RelayAuthError::InvalidChallenge)?;
        let expiry = u64::try_from(expiry).map_err(|_| RelayAuthError::InvalidChallenge)?;
        if stored_route != route_id || stored_device != device_id || expiry <= now_ms {
            return Err(RelayAuthError::InvalidChallenge);
        }
        Ok(expiry)
    }

    fn connection(&self) -> Result<Connection, rusqlite::Error> {
        let connection = Connection::open(&self.database_path)?;
        connection.busy_timeout(Duration::from_secs(10))?;
        Ok(connection)
    }
}

fn sqlite_timestamp(timestamp: u64) -> Result<i64, RelayAuthError> {
    i64::try_from(timestamp).map_err(|_| RelayAuthError::Clock)
}

fn directory_bundle(bundle: &PublicDeviceBundle) -> (DeviceBundle, Vec<OneTimePreKey>) {
    (
        DeviceBundle {
            identity_key: bundle.identity_key.clone(),
            registration_id: bundle.registration_id,
            signed_pre_key: SignedKey {
                id: bundle.signed_pre_key.id,
                public_key: bundle.signed_pre_key.public_key.clone(),
                signature: bundle.signed_pre_key.signature.clone(),
            },
            kyber_pre_key: SignedKey {
                id: bundle.kyber_pre_key.id,
                public_key: bundle.kyber_pre_key.public_key.clone(),
                signature: bundle.kyber_pre_key.signature.clone(),
            },
        },
        bundle
            .one_time_pre_keys
            .iter()
            .map(|key| OneTimePreKey {
                id: key.id,
                public_key: key.public_key.clone(),
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use libsignal_protocol::{IdentityKeyPair, KeyPair, kem};
    use pulse_core::{account::PublicSignedKey, relay_auth::sign_auth_challenge};
    use rand::{SeedableRng, rngs::StdRng};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tempfile::tempdir;

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_millis() as u64
    }

    #[test]
    fn challenge_is_one_use_and_pending_challenges_are_bounded() {
        let directory = tempdir().expect("temporary relay database");
        let store = RelayAuthStore::open(directory.path().join("relay.sqlite3"))
            .expect("open relay auth store");
        let route = "ab".repeat(32);
        let now = now_ms();
        let challenge = store
            .issue_challenge(&route, 1, now)
            .expect("issue challenge");
        let expiry = store
            .consume_challenge(&route, 1, &challenge.nonce, now)
            .expect("consume challenge once");
        assert_eq!(expiry, challenge.expires_at_unix_ms);
        assert!(matches!(
            store.consume_challenge(&route, 1, &challenge.nonce, now),
            Err(RelayAuthError::InvalidChallenge)
        ));
    }

    #[test]
    fn challenge_expiry_and_route_binding_fail_closed() {
        let directory = tempdir().expect("temporary relay database");
        let store = RelayAuthStore::open(directory.path().join("relay.sqlite3"))
            .expect("open relay auth store");
        let route = "ab".repeat(32);
        let now = now_ms();
        let mismatched = store
            .issue_challenge(&route, 1, now)
            .expect("issue challenge");
        assert!(matches!(
            store.consume_challenge(&"cd".repeat(32), 1, &mismatched.nonce, now),
            Err(RelayAuthError::InvalidChallenge)
        ));
        let expired = store
            .issue_challenge(&route, 1, now)
            .expect("issue challenge");
        assert!(matches!(
            store.consume_challenge(&route, 1, &expired.nonce, now + CHALLENGE_TTL_MS),
            Err(RelayAuthError::InvalidChallenge)
        ));
    }

    #[test]
    fn pending_challenges_are_capped_per_device() {
        let directory = tempdir().expect("temporary relay database");
        let store = RelayAuthStore::open(directory.path().join("relay.sqlite3"))
            .expect("open relay auth store");
        let route = "ab".repeat(32);
        let now = now_ms();
        for _ in 0..MAX_PENDING_CHALLENGES {
            store
                .issue_challenge(&route, 1, now)
                .expect("issue challenge");
        }
        assert!(matches!(
            store.issue_challenge(&route, 1, now),
            Err(RelayAuthError::RateLimited)
        ));
    }

    fn signed_bundle(route: &str, rng: &mut StdRng) -> (IdentityKeyPair, PublicDeviceBundle) {
        let identity = IdentityKeyPair::generate(rng);
        let signed = KeyPair::generate(rng);
        let kyber = kem::KeyPair::generate(kem::KeyType::Kyber1024, rng);
        let signed_signature = identity
            .private_key()
            .calculate_signature(&signed.public_key.serialize(), rng)
            .expect("sign EC signed pre-key");
        let kyber_signature = identity
            .private_key()
            .calculate_signature(&kyber.public_key.serialize(), rng)
            .expect("sign Kyber signed pre-key");
        let one_time_pre_key = KeyPair::generate(rng);
        (
            identity,
            PublicDeviceBundle {
                version: 1,
                hashed_usid: route.to_owned(),
                device_id: 1,
                registration_id: 17,
                identity_key: identity.identity_key().serialize().to_vec(),
                signed_pre_key: PublicSignedKey {
                    id: 1,
                    public_key: signed.public_key.serialize().to_vec(),
                    signature: signed_signature.to_vec(),
                },
                kyber_pre_key: PublicSignedKey {
                    id: 1,
                    public_key: kyber.public_key.serialize().to_vec(),
                    signature: kyber_signature.to_vec(),
                },
                one_time_pre_keys: vec![pulse_core::account::PublicOneTimePreKey {
                    id: 7,
                    public_key: one_time_pre_key.public_key.serialize().to_vec(),
                }],
            },
        )
    }

    #[test]
    fn registration_authentication_token_rotation_and_prekey_claim_work() {
        let directory = tempdir().expect("temporary relay database");
        let store = RelayAuthStore::open(directory.path().join("relay.sqlite3"))
            .expect("open relay auth store");
        let route = "cd".repeat(32);
        let mut rng = StdRng::seed_from_u64(0x5055_4c53_45);
        let (identity, bundle) = signed_bundle(&route, &mut rng);
        let now = now_ms();

        let registration = store
            .issue_challenge(&route, 1, now)
            .expect("issue bootstrap challenge");
        let signature = sign_auth_challenge(
            &identity,
            &route,
            1,
            &registration.nonce,
            registration.expires_at_unix_ms,
            &mut rng,
        )
        .expect("sign registration proof");
        store
            .register_device(&route, &bundle, &registration.nonce, &signature, now)
            .expect("register device with signed proof");

        let published = store
            .public_bundle(&route, 1)
            .expect("read public bundle")
            .expect("device registered");
        assert!(published.one_time_pre_keys.is_empty());
        let claimed = store
            .claim_public_bundle(&route, 1)
            .expect("claim one-time pre-key")
            .expect("device registered");
        assert_eq!(claimed.one_time_pre_keys.len(), 1);
        assert_eq!(claimed.one_time_pre_keys[0].id, 7);
        let retry = store
            .issue_challenge(&route, 1, now)
            .expect("issue idempotent registration challenge");
        let signature = sign_auth_challenge(
            &identity,
            &route,
            1,
            &retry.nonce,
            retry.expires_at_unix_ms,
            &mut rng,
        )
        .expect("sign idempotent registration proof");
        store
            .register_device(&route, &bundle, &retry.nonce, &signature, now)
            .expect("same identity registration is idempotent");
        assert!(
            store
                .claim_public_bundle(&route, 1)
                .expect("claim after depletion")
                .expect("device remains registered")
                .one_time_pre_keys
                .is_empty()
        );

        let login = store
            .issue_challenge(&route, 1, now)
            .expect("issue login challenge");
        let signature = sign_auth_challenge(
            &identity,
            &route,
            1,
            &login.nonce,
            login.expires_at_unix_ms,
            &mut rng,
        )
        .expect("sign login proof");
        let first = store
            .create_session(&route, 1, &login.nonce, &signature, now)
            .expect("create session");
        assert_eq!(
            store
                .authorize(&first.token, now)
                .expect("authorize token")
                .route_id,
            route
        );
        let previous_expiry = first.expires_at_unix_ms;
        let renew_time = now + 60_000;
        let renewed_expiry = store
            .renew_session(&first.token, renew_time)
            .expect("renew existing bearer session");
        assert_eq!(renewed_expiry, renew_time + SESSION_TTL_MS);
        assert!(renewed_expiry > previous_expiry);
        assert_eq!(
            store
                .authorize(&first.token, renew_time)
                .expect("same token remains valid after renewal")
                .route_id,
            route
        );
        assert!(matches!(
            store.renew_session(&first.token, renewed_expiry),
            Err(RelayAuthError::InvalidProof)
        ));

        let renewed = store
            .issue_challenge(&route, 1, now)
            .expect("issue token renewal challenge");
        let signature = sign_auth_challenge(
            &identity,
            &route,
            1,
            &renewed.nonce,
            renewed.expires_at_unix_ms,
            &mut rng,
        )
        .expect("sign token renewal proof");
        let second = store
            .create_session(&route, 1, &renewed.nonce, &signature, now)
            .expect("rotate session token");
        assert!(matches!(
            store.authorize(&first.token, now),
            Err(RelayAuthError::InvalidProof)
        ));
        store.revoke(&second.token).expect("revoke session");
        assert!(matches!(
            store.authorize(&second.token, now),
            Err(RelayAuthError::InvalidProof)
        ));
    }

    #[test]
    fn registration_rejects_invalid_proof_and_consumes_challenge() {
        let directory = tempdir().expect("temporary relay database");
        let store = RelayAuthStore::open(directory.path().join("relay.sqlite3"))
            .expect("open relay auth store");
        let route = "ef".repeat(32);
        let mut rng = StdRng::seed_from_u64(0x5055_4c53_46);
        let (_identity, bundle) = signed_bundle(&route, &mut rng);
        let now = now_ms();
        let challenge = store
            .issue_challenge(&route, 1, now)
            .expect("issue challenge");
        assert!(matches!(
            store.register_device(&route, &bundle, &challenge.nonce, &[0; 64], now),
            Err(RelayAuthError::InvalidProof)
        ));
        assert!(
            store
                .public_bundle(&route, 1)
                .expect("query directory")
                .is_none()
        );
        assert!(matches!(
            store.register_device(&route, &bundle, &challenge.nonce, &[0; 64], now),
            Err(RelayAuthError::InvalidChallenge)
        ));
    }
}
