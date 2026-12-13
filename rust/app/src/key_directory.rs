//! Transactional storage for public device bundles and single-use pre-keys.
//!
//! The HTTP layer exposes these operations only after relay authentication.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

const MAX_KEY_BYTES: usize = 8192;
const MAX_ONE_TIME_PREKEYS: usize = 1000;

#[derive(Debug, thiserror::Error)]
pub enum KeyDirectoryError {
    #[error("key directory database failed")]
    Database(#[from] rusqlite::Error),
    #[error("relay route identifier must be 64 lowercase hexadecimal characters")]
    InvalidRouteId,
    #[error("device identifier must be between 1 and 127")]
    InvalidDeviceId,
    #[error("registration identifier is outside the libsignal range")]
    InvalidRegistrationId,
    #[error("public key bundle is malformed or exceeds size limits")]
    InvalidBundle,
    #[error("device identity changed; registration requires explicit verification")]
    IdentityChanged,
    #[error("signed pre-key identifiers or public keys cannot be rolled back or reused")]
    PreKeyRollback,
    #[error("a consumed one-time pre-key identifier cannot be reused")]
    ReusedPreKey,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedKey {
    pub id: u32,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OneTimePreKey {
    pub id: u32,
    pub public_key: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceBundle {
    pub identity_key: Vec<u8>,
    pub registration_id: u32,
    pub signed_pre_key: SignedKey,
    pub kyber_pre_key: SignedKey,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ClaimedBundle {
    pub bundle: DeviceBundle,
    pub one_time_pre_key: Option<OneTimePreKey>,
}

/// A cloneable handle that opens a fresh SQLite connection per operation.
/// SQLite `BEGIN IMMEDIATE` serializes claims across threads and processes.
#[derive(Clone, Debug)]
pub struct KeyDirectory {
    database_path: PathBuf,
}

impl KeyDirectory {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, KeyDirectoryError> {
        let database_path = path.as_ref().to_owned();
        if let Some(parent) = database_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let directory = Self { database_path };
        let connection = directory.connection()?;
        connection.execute_batch(
            "PRAGMA journal_mode=DELETE;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS devices (
                 route_id TEXT NOT NULL,
                 device_id INTEGER NOT NULL,
                 identity_key BLOB NOT NULL,
                 registration_id INTEGER NOT NULL,
                 signed_prekey_id INTEGER NOT NULL,
                 signed_prekey_public BLOB NOT NULL,
                 signed_prekey_signature BLOB NOT NULL,
                 kyber_prekey_id INTEGER NOT NULL,
                 kyber_prekey_public BLOB NOT NULL,
                 kyber_prekey_signature BLOB NOT NULL,
                 PRIMARY KEY (route_id, device_id)
             );
             CREATE TABLE IF NOT EXISTS one_time_prekeys (
                 route_id TEXT NOT NULL,
                 device_id INTEGER NOT NULL,
                 prekey_id INTEGER NOT NULL,
                 public_key BLOB NOT NULL,
                 PRIMARY KEY (route_id, device_id, prekey_id),
                 FOREIGN KEY (route_id, device_id)
                     REFERENCES devices(route_id, device_id) ON DELETE CASCADE
             );
             CREATE TABLE IF NOT EXISTS consumed_prekeys (
                 route_id TEXT NOT NULL,
                 device_id INTEGER NOT NULL,
                 prekey_id INTEGER NOT NULL,
                 public_key BLOB NOT NULL DEFAULT X'',
                 PRIMARY KEY (route_id, device_id, prekey_id)
             );",
        )?;
        let has_consumed_key = connection
            .prepare("PRAGMA table_info(consumed_prekeys)")?
            .query_map([], |row| row.get::<_, String>(1))?
            .collect::<Result<Vec<_>, _>>()?
            .iter()
            .any(|name| name == "public_key");
        if !has_consumed_key {
            connection.execute_batch(
                "ALTER TABLE consumed_prekeys
                 ADD COLUMN public_key BLOB NOT NULL DEFAULT X'';",
            )?;
        }
        Ok(directory)
    }

    /// Publishes or refreshes a device's public key material. Identity keys
    /// cannot be replaced here, and claimed OPK IDs remain permanently spent.
    pub fn publish_device(
        &self,
        route_id: &str,
        device_id: u32,
        bundle: &DeviceBundle,
        one_time_prekeys: &[OneTimePreKey],
    ) -> Result<(), KeyDirectoryError> {
        validate_route_id(route_id)?;
        validate_device_id(device_id)?;
        validate_bundle(bundle, one_time_prekeys)?;

        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing_device: Option<(Vec<u8>, u32, Vec<u8>, u32, Vec<u8>)> = transaction
            .query_row(
                "SELECT identity_key, signed_prekey_id, signed_prekey_public,
                        kyber_prekey_id, kyber_prekey_public
                 FROM devices WHERE route_id = ?1 AND device_id = ?2",
                params![route_id, device_id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        if let Some((identity, signed_id, signed_public, kyber_id, kyber_public)) = existing_device
        {
            if identity != bundle.identity_key {
                return Err(KeyDirectoryError::IdentityChanged);
            }
            if key_update_is_rollback(
                bundle.signed_pre_key.id,
                &bundle.signed_pre_key.public_key,
                signed_id,
                &signed_public,
            ) || key_update_is_rollback(
                bundle.kyber_pre_key.id,
                &bundle.kyber_pre_key.public_key,
                kyber_id,
                &kyber_public,
            ) {
                return Err(KeyDirectoryError::PreKeyRollback);
            }
        }

        transaction.execute(
            "INSERT INTO devices (
                 route_id, device_id, identity_key, registration_id,
                 signed_prekey_id, signed_prekey_public, signed_prekey_signature,
                 kyber_prekey_id, kyber_prekey_public, kyber_prekey_signature
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(route_id, device_id) DO UPDATE SET
                 registration_id = excluded.registration_id,
                 signed_prekey_id = excluded.signed_prekey_id,
                 signed_prekey_public = excluded.signed_prekey_public,
                 signed_prekey_signature = excluded.signed_prekey_signature,
                 kyber_prekey_id = excluded.kyber_prekey_id,
                 kyber_prekey_public = excluded.kyber_prekey_public,
                 kyber_prekey_signature = excluded.kyber_prekey_signature",
            params![
                route_id,
                device_id,
                bundle.identity_key,
                bundle.registration_id,
                bundle.signed_pre_key.id,
                bundle.signed_pre_key.public_key,
                bundle.signed_pre_key.signature,
                bundle.kyber_pre_key.id,
                bundle.kyber_pre_key.public_key,
                bundle.kyber_pre_key.signature,
            ],
        )?;

        for prekey in one_time_prekeys {
            let was_consumed: bool = transaction.query_row(
                "SELECT EXISTS(
                     SELECT 1 FROM consumed_prekeys
                     WHERE route_id = ?1 AND device_id = ?2 AND prekey_id = ?3
                 )",
                params![route_id, device_id, prekey.id],
                |row| row.get(0),
            )?;
            if was_consumed {
                return Err(KeyDirectoryError::ReusedPreKey);
            }

            let existing: Option<Vec<u8>> = transaction
                .query_row(
                    "SELECT public_key FROM one_time_prekeys
                     WHERE route_id = ?1 AND device_id = ?2 AND prekey_id = ?3",
                    params![route_id, device_id, prekey.id],
                    |row| row.get(0),
                )
                .optional()?;
            if existing
                .as_deref()
                .is_some_and(|value| value != prekey.public_key)
            {
                return Err(KeyDirectoryError::InvalidBundle);
            }
            transaction.execute(
                "INSERT OR IGNORE INTO one_time_prekeys(route_id, device_id, prekey_id, public_key)
                 VALUES (?1, ?2, ?3, ?4)",
                params![route_id, device_id, prekey.id, prekey.public_key],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Adds freshly generated one-time pre-keys without resubmitting keys that
    /// may already have been consumed from the directory.
    pub fn append_prekeys(
        &self,
        route_id: &str,
        device_id: u32,
        bundle: &DeviceBundle,
        one_time_prekeys: &[OneTimePreKey],
    ) -> Result<(), KeyDirectoryError> {
        validate_route_id(route_id)?;
        validate_device_id(device_id)?;
        if one_time_prekeys.is_empty() || one_time_prekeys.len() > MAX_ONE_TIME_PREKEYS {
            return Err(KeyDirectoryError::InvalidBundle);
        }
        validate_bundle(bundle, one_time_prekeys)?;

        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let identity: Option<Vec<u8>> = transaction
            .query_row(
                "SELECT identity_key FROM devices WHERE route_id = ?1 AND device_id = ?2",
                params![route_id, device_id],
                |row| row.get(0),
            )
            .optional()?;
        if identity.as_deref() != Some(bundle.identity_key.as_slice()) {
            return Err(KeyDirectoryError::IdentityChanged);
        }

        let mut ids = std::collections::HashSet::with_capacity(one_time_prekeys.len());
        for prekey in one_time_prekeys {
            if prekey.id > 0x00ff_ffff
                || prekey.public_key.len() > MAX_KEY_BYTES
                || !ids.insert(prekey.id)
            {
                return Err(KeyDirectoryError::InvalidBundle);
            }
            let consumed_key: Option<Vec<u8>> = transaction
                .query_row(
                    "SELECT public_key FROM consumed_prekeys
                     WHERE route_id = ?1 AND device_id = ?2 AND prekey_id = ?3",
                    params![route_id, device_id, prekey.id],
                    |row| row.get(0),
                )
                .optional()?;
            if consumed_key
                .as_deref()
                .is_some_and(|key| key.is_empty() || key != prekey.public_key)
            {
                return Err(KeyDirectoryError::ReusedPreKey);
            }
            if consumed_key.is_some() {
                continue;
            }
            let existing: Option<Vec<u8>> = transaction
                .query_row(
                    "SELECT public_key FROM one_time_prekeys
                     WHERE route_id = ?1 AND device_id = ?2 AND prekey_id = ?3",
                    params![route_id, device_id, prekey.id],
                    |row| row.get(0),
                )
                .optional()?;
            if existing
                .as_deref()
                .is_some_and(|value| value != prekey.public_key)
            {
                return Err(KeyDirectoryError::InvalidBundle);
            }
            transaction.execute(
                "INSERT OR IGNORE INTO one_time_prekeys(route_id, device_id, prekey_id, public_key)
                 VALUES (?1, ?2, ?3, ?4)",
                params![route_id, device_id, prekey.id, prekey.public_key],
            )?;
        }
        transaction.commit()?;
        Ok(())
    }

    /// Atomically returns the public device bundle and consumes at most one
    /// one-time pre-key. A missing OPK is valid and returns `None`.
    pub fn claim_bundle(
        &self,
        route_id: &str,
        device_id: u32,
    ) -> Result<Option<ClaimedBundle>, KeyDirectoryError> {
        validate_route_id(route_id)?;
        validate_device_id(device_id)?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let bundle = transaction
            .query_row(
                "SELECT identity_key, registration_id,
                        signed_prekey_id, signed_prekey_public, signed_prekey_signature,
                        kyber_prekey_id, kyber_prekey_public, kyber_prekey_signature
                 FROM devices WHERE route_id = ?1 AND device_id = ?2",
                params![route_id, device_id],
                |row| {
                    Ok(DeviceBundle {
                        identity_key: row.get(0)?,
                        registration_id: row.get(1)?,
                        signed_pre_key: SignedKey {
                            id: row.get(2)?,
                            public_key: row.get(3)?,
                            signature: row.get(4)?,
                        },
                        kyber_pre_key: SignedKey {
                            id: row.get(5)?,
                            public_key: row.get(6)?,
                            signature: row.get(7)?,
                        },
                    })
                },
            )
            .optional()?;
        let Some(bundle) = bundle else {
            transaction.commit()?;
            return Ok(None);
        };

        let next_prekey: Option<OneTimePreKey> = transaction
            .query_row(
                "SELECT prekey_id, public_key FROM one_time_prekeys
                 WHERE route_id = ?1 AND device_id = ?2 ORDER BY prekey_id LIMIT 1",
                params![route_id, device_id],
                |row| {
                    Ok(OneTimePreKey {
                        id: row.get(0)?,
                        public_key: row.get(1)?,
                    })
                },
            )
            .optional()?;
        if let Some(prekey) = &next_prekey {
            transaction.execute(
                "INSERT INTO consumed_prekeys(route_id, device_id, prekey_id, public_key)
                 VALUES (?1, ?2, ?3, ?4)",
                params![route_id, device_id, prekey.id, prekey.public_key],
            )?;
            transaction.execute(
                "DELETE FROM one_time_prekeys
                 WHERE route_id = ?1 AND device_id = ?2 AND prekey_id = ?3",
                params![route_id, device_id, prekey.id],
            )?;
        }
        transaction.commit()?;
        Ok(Some(ClaimedBundle {
            bundle,
            one_time_pre_key: next_prekey,
        }))
    }

    pub fn get_bundle(
        &self,
        route_id: &str,
        device_id: u32,
    ) -> Result<Option<DeviceBundle>, KeyDirectoryError> {
        validate_route_id(route_id)?;
        validate_device_id(device_id)?;
        let connection = self.connection()?;
        Ok(connection
            .query_row(
                "SELECT identity_key, registration_id,
                        signed_prekey_id, signed_prekey_public, signed_prekey_signature,
                        kyber_prekey_id, kyber_prekey_public, kyber_prekey_signature
                 FROM devices WHERE route_id = ?1 AND device_id = ?2",
                params![route_id, device_id],
                |row| {
                    Ok(DeviceBundle {
                        identity_key: row.get(0)?,
                        registration_id: row.get(1)?,
                        signed_pre_key: SignedKey {
                            id: row.get(2)?,
                            public_key: row.get(3)?,
                            signature: row.get(4)?,
                        },
                        kyber_pre_key: SignedKey {
                            id: row.get(5)?,
                            public_key: row.get(6)?,
                            signature: row.get(7)?,
                        },
                    })
                },
            )
            .optional()?)
    }

    pub fn identity_key(
        &self,
        route_id: &str,
        device_id: u32,
    ) -> Result<Option<Vec<u8>>, KeyDirectoryError> {
        validate_route_id(route_id)?;
        validate_device_id(device_id)?;
        let connection = self.connection()?;
        Ok(connection
            .query_row(
                "SELECT identity_key FROM devices WHERE route_id = ?1 AND device_id = ?2",
                params![route_id, device_id],
                |row| row.get(0),
            )
            .optional()?)
    }

    fn connection(&self) -> Result<Connection, rusqlite::Error> {
        let connection = Connection::open(&self.database_path)?;
        connection.busy_timeout(Duration::from_secs(10))?;
        Ok(connection)
    }
}

fn validate_route_id(route_id: &str) -> Result<(), KeyDirectoryError> {
    if route_id.len() != 64
        || !route_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(KeyDirectoryError::InvalidRouteId);
    }
    Ok(())
}

fn validate_device_id(device_id: u32) -> Result<(), KeyDirectoryError> {
    if !(1..=127).contains(&device_id) {
        return Err(KeyDirectoryError::InvalidDeviceId);
    }
    Ok(())
}

fn validate_bundle(
    bundle: &DeviceBundle,
    one_time_prekeys: &[OneTimePreKey],
) -> Result<(), KeyDirectoryError> {
    if one_time_prekeys.len() > MAX_ONE_TIME_PREKEYS
        || !(1..=0x3fff).contains(&bundle.registration_id)
        || !valid_bytes(&bundle.identity_key, 1, 256)
        || !valid_signed_key(&bundle.signed_pre_key)
        || !valid_signed_key(&bundle.kyber_pre_key)
    {
        return Err(KeyDirectoryError::InvalidBundle);
    }
    let mut ids = std::collections::HashSet::with_capacity(one_time_prekeys.len());
    for prekey in one_time_prekeys {
        if !valid_bytes(&prekey.public_key, 1, MAX_KEY_BYTES) || !ids.insert(prekey.id) {
            return Err(KeyDirectoryError::InvalidBundle);
        }
    }
    Ok(())
}

fn valid_signed_key(key: &SignedKey) -> bool {
    valid_bytes(&key.public_key, 1, MAX_KEY_BYTES) && valid_bytes(&key.signature, 1, MAX_KEY_BYTES)
}

fn valid_bytes(bytes: &[u8], min: usize, max: usize) -> bool {
    (min..=max).contains(&bytes.len())
}

fn key_update_is_rollback(new_id: u32, new_public: &[u8], old_id: u32, old_public: &[u8]) -> bool {
    new_id < old_id
        || (new_id == old_id && new_public != old_public)
        || new_public == old_public && new_id != old_id
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    fn sample_bundle() -> DeviceBundle {
        DeviceBundle {
            identity_key: vec![1; 33],
            registration_id: 17,
            signed_pre_key: SignedKey {
                id: 4,
                public_key: vec![2; 33],
                signature: vec![3; 64],
            },
            kyber_pre_key: SignedKey {
                id: 8,
                public_key: vec![4; 1568],
                signature: vec![5; 64],
            },
        }
    }

    fn route_id() -> String {
        "a".repeat(64)
    }

    #[test]
    fn concurrent_claimers_receive_an_opk_at_most_once() {
        let directory = tempfile::tempdir().expect("temporary key directory");
        let path = directory.path().join("keys.sqlite3");
        let key_directory = KeyDirectory::open(&path).expect("initialize key directory");
        let route = route_id();
        let key = OneTimePreKey {
            id: 9,
            public_key: vec![6; 33],
        };
        key_directory
            .publish_device(&route, 1, &sample_bundle(), std::slice::from_ref(&key))
            .expect("publish bundle and one-time key");

        let claims: Vec<_> = (0..12)
            .map(|_| {
                let key_directory = key_directory.clone();
                let route = route.clone();
                thread::spawn(move || key_directory.claim_bundle(&route, 1).expect("atomic claim"))
            })
            .map(|thread| thread.join().expect("claimer thread"))
            .collect();
        assert_eq!(
            claims
                .iter()
                .filter(|claim| claim
                    .as_ref()
                    .and_then(|bundle| bundle.one_time_pre_key.as_ref())
                    .is_some())
                .count(),
            1
        );
        assert!(claims.iter().all(Option::is_some));
        assert!(
            key_directory
                .claim_bundle(&route, 1)
                .expect("claim after exhaustion")
                .expect("device bundle remains available")
                .one_time_pre_key
                .is_none()
        );
    }

    #[test]
    fn consumed_prekey_ids_and_device_identity_cannot_be_reused() {
        let directory = tempfile::tempdir().expect("temporary key directory");
        let key_directory = KeyDirectory::open(directory.path().join("keys.sqlite3"))
            .expect("initialize key directory");
        let route = route_id();
        let bundle = sample_bundle();
        let key = OneTimePreKey {
            id: 9,
            public_key: vec![6; 33],
        };
        key_directory
            .publish_device(&route, 1, &bundle, std::slice::from_ref(&key))
            .expect("publish keys");
        key_directory
            .claim_bundle(&route, 1)
            .expect("claim bundle")
            .expect("device exists");
        assert!(matches!(
            key_directory.publish_device(&route, 1, &bundle, &[key]),
            Err(KeyDirectoryError::ReusedPreKey)
        ));

        let mut replacement = bundle;
        replacement.identity_key[0] ^= 1;
        assert!(matches!(
            key_directory.publish_device(&route, 1, &replacement, &[]),
            Err(KeyDirectoryError::IdentityChanged)
        ));
    }

    #[test]
    fn signed_prekeys_cannot_be_rolled_back_or_reused_under_new_ids() {
        let directory = tempfile::tempdir().expect("temporary key directory");
        let key_directory = KeyDirectory::open(directory.path().join("keys.sqlite3"))
            .expect("initialize key directory");
        let route = route_id();
        let original = sample_bundle();
        key_directory
            .publish_device(&route, 1, &original, &[])
            .expect("publish original bundle");

        let mut rollback = original.clone();
        rollback.signed_pre_key.id -= 1;
        rollback.signed_pre_key.public_key[0] ^= 1;
        assert!(matches!(
            key_directory.publish_device(&route, 1, &rollback, &[]),
            Err(KeyDirectoryError::PreKeyRollback)
        ));

        let mut same_id_replacement = original.clone();
        same_id_replacement.kyber_pre_key.public_key[0] ^= 1;
        assert!(matches!(
            key_directory.publish_device(&route, 1, &same_id_replacement, &[]),
            Err(KeyDirectoryError::PreKeyRollback)
        ));

        let mut reused = original.clone();
        reused.signed_pre_key.id += 1;
        assert!(matches!(
            key_directory.publish_device(&route, 1, &reused, &[]),
            Err(KeyDirectoryError::PreKeyRollback)
        ));

        let mut rotated = original.clone();
        rotated.signed_pre_key.id += 1;
        rotated.signed_pre_key.public_key[0] ^= 1;
        rotated.kyber_pre_key.id += 1;
        rotated.kyber_pre_key.public_key[0] ^= 1;
        key_directory
            .publish_device(&route, 1, &rotated, &[])
            .expect("publish fresh higher-id pre-keys");
        assert!(matches!(
            key_directory.publish_device(&route, 1, &original, &[]),
            Err(KeyDirectoryError::PreKeyRollback)
        ));
    }

    #[test]
    fn appended_prekeys_are_idempotent_even_after_claim() {
        let directory = tempfile::tempdir().expect("temporary key directory");
        let key_directory = KeyDirectory::open(directory.path().join("keys.sqlite3"))
            .expect("initialize key directory");
        let route = route_id();
        let bundle = sample_bundle();
        key_directory
            .publish_device(&route, 1, &bundle, &[])
            .expect("publish device");
        let key = OneTimePreKey {
            id: 101,
            public_key: vec![6; 33],
        };

        key_directory
            .append_prekeys(&route, 1, &bundle, std::slice::from_ref(&key))
            .expect("append fresh key");
        key_directory
            .append_prekeys(&route, 1, &bundle, std::slice::from_ref(&key))
            .expect("repeat append before claim");
        key_directory
            .claim_bundle(&route, 1)
            .expect("claim bundle")
            .expect("registered device");
        key_directory
            .append_prekeys(&route, 1, &bundle, std::slice::from_ref(&key))
            .expect("repeat append after claim");

        let reused_id = OneTimePreKey {
            id: key.id,
            public_key: vec![7; 33],
        };
        assert!(matches!(
            key_directory.append_prekeys(&route, 1, &bundle, &[reused_id]),
            Err(KeyDirectoryError::ReusedPreKey)
        ));
    }

    #[test]
    fn claim_fails_closed_for_invalid_route_and_device_ids() {
        let directory = tempfile::tempdir().expect("temporary key directory");
        let key_directory = KeyDirectory::open(directory.path().join("keys.sqlite3"))
            .expect("initialize key directory");
        assert!(matches!(
            key_directory.claim_bundle("not-a-route", 1),
            Err(KeyDirectoryError::InvalidRouteId)
        ));
        assert!(matches!(
            key_directory.claim_bundle(&route_id(), 0),
            Err(KeyDirectoryError::InvalidDeviceId)
        ));
    }
}
