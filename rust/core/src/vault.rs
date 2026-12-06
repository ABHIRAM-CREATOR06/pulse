//! Account-scoped, encrypted persistence for libsignal protocol state.
//!
//! Each account gets a local SQLite file whose values are authenticated and
//! encrypted with a random account key stored in the operating system's
//! credential store. Every libsignal operation uses one SQLite write
//! transaction across its store interfaces. Callers must commit only after the
//! protocol operation succeeds and before exposing a ciphertext to transport.

use std::{
    env, fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

use aes_gcm_siv::{
    Aes256GcmSiv,
    aead::{Aead, KeyInit, Payload},
};
use hmac::{Hmac, Mac};
use libsignal_protocol::{
    CiphertextMessageType, Direction, GenericSignedPreKey, IdentityChange, IdentityKey,
    IdentityKeyPair, IdentityKeyStore, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore,
    PreKeyId, PreKeyRecord, PreKeyStore, ProtocolAddress, SessionRecord, SessionStore,
    SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore,
};
use rand::{TryRngCore, rngs::OsRng};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const KEYRING_SERVICE: &str = "org.halonyx.pulse.signal-vault.v1";
const SCHEMA_VERSION: u32 = 1;
const MAX_RECORD_BYTES: usize = 16 * 1024 * 1024;
const NONCE_BYTES: usize = 12;

/// A failure opening, reading, or committing an account vault.
#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("local vault I/O failed")]
    Io(#[from] io::Error),
    #[error("local vault database failed")]
    Database(#[from] rusqlite::Error),
    #[error("libsignal record serialization failed: {0}")]
    Signal(#[from] SignalProtocolError),
    #[error("operating system credential storage failed: {0}")]
    Keyring(String),
    #[error("the account encryption key is missing from secure storage")]
    MissingAccountKey,
    #[error("the account encryption key has an invalid length")]
    InvalidAccountKey,
    #[error("libsignal could not generate an identity fingerprint: {0}")]
    Fingerprint(String),
    #[error("the confirmed identity fingerprint did not match")]
    IdentityVerificationFailed,
    #[error("encrypted account state failed authentication or is malformed")]
    InvalidEncryptedState,
    #[error("the account vault is not initialized")]
    Uninitialized,
    #[error("the account vault already exists")]
    AlreadyInitialized,
    #[error("the account vault schema is unsupported")]
    UnsupportedSchema,
    #[error("the account identifier is invalid")]
    InvalidAccountId,
    #[error("the operating system random number generator failed")]
    Random,
}

/// A handle for one local account. Opening a handle does not create an account
/// or a key. Account creation is explicit through [`Self::create_account`].
pub struct SignalVault {
    account_id: String,
    account_key_id: String,
    database_path: PathBuf,
    test_key: Option<Zeroizing<[u8; 32]>>,
}

impl SignalVault {
    /// Opens an account vault below the platform's local, non-roaming app-data
    /// directory. Private data is not stored beside the repository or in a
    /// synced profile directory.
    pub fn open(account_id: &str) -> Result<Self, VaultError> {
        Self::open_in(default_data_root()?.as_path(), account_id)
    }

    /// Opens an account vault below an explicit root. This is useful for
    /// applications that manage their own local-data directory.
    pub fn open_in(root: &Path, account_id: &str) -> Result<Self, VaultError> {
        Self::new(root, account_id, None)
    }

    fn new(
        root: &Path,
        account_id: &str,
        test_key: Option<Zeroizing<[u8; 32]>>,
    ) -> Result<Self, VaultError> {
        if account_id.is_empty()
            || account_id.len() > 256
            || account_id.chars().any(char::is_control)
        {
            return Err(VaultError::InvalidAccountId);
        }
        let account_key_id = hex::encode(Sha256::digest(account_id.as_bytes()));
        Ok(Self {
            account_id: account_id.to_owned(),
            account_key_id: account_key_id.clone(),
            database_path: root.join(format!("{account_key_id}.sqlite3")),
            test_key,
        })
    }

    /// Creates a new local account explicitly. Existing, partial, or malformed
    /// vault state is never replaced with a fresh identity.
    pub fn create_account(
        &self,
        identity: IdentityKeyPair,
        registration_id: u32,
    ) -> Result<(), VaultError> {
        self.create_account_with_prekeys(identity, registration_id, None, None, &[])
    }

    /// Creates an account and its initial signed/one-time pre-keys in one
    /// SQLite transaction, so crashes cannot expose a half-initialized vault.
    pub fn create_account_with_prekeys(
        &self,
        identity: IdentityKeyPair,
        registration_id: u32,
        signed_pre_key: Option<&SignedPreKeyRecord>,
        kyber_pre_key: Option<&KyberPreKeyRecord>,
        one_time_pre_keys: &[(PreKeyId, PreKeyRecord)],
    ) -> Result<(), VaultError> {
        if !(1..=0x3fff).contains(&registration_id) {
            return Err(VaultError::InvalidEncryptedState);
        }
        let mut prekey_ids = std::collections::HashSet::with_capacity(one_time_pre_keys.len());
        if one_time_pre_keys
            .iter()
            .any(|(id, _)| !prekey_ids.insert(*id))
        {
            return Err(VaultError::InvalidEncryptedState);
        }
        let (connection, codec) = self.open_write_connection()?;
        if codec.get(&connection, "meta", "schema")?.is_some() {
            return Err(VaultError::AlreadyInitialized);
        }
        let record_count: i64 =
            connection.query_row("SELECT COUNT(*) FROM encrypted_records", [], |row| {
                row.get(0)
            })?;
        if record_count != 0 {
            return Err(VaultError::InvalidEncryptedState);
        }

        codec.put(&connection, "meta", "schema", &SCHEMA_VERSION.to_be_bytes())?;
        codec.put(
            &connection,
            "identity",
            "local-key-pair",
            &identity.serialize(),
        )?;
        codec.put(
            &connection,
            "identity",
            "registration-id",
            &registration_id.to_be_bytes(),
        )?;
        if let Some(record) = signed_pre_key {
            codec.put(
                &connection,
                "signed-pre-keys",
                &record.id()?.to_string(),
                &record.serialize()?,
            )?;
        }
        if let Some(record) = kyber_pre_key {
            codec.put(
                &connection,
                "kyber-pre-keys",
                &record.id()?.to_string(),
                &record.serialize()?,
            )?;
        }
        for (id, record) in one_time_pre_keys {
            codec.put(
                &connection,
                "pre-keys",
                &id.to_string(),
                &record.serialize()?,
            )?;
        }
        connection.execute_batch("COMMIT")?;
        Ok(())
    }

    /// Begins one atomic libsignal store transaction. If the operation fails,
    /// drop the returned value. If it succeeds, commit it before sending or
    /// acknowledging ciphertext.
    pub fn begin_signal_transaction(&self) -> Result<SignalVaultTransaction, VaultError> {
        let (connection, codec) = self.open_write_connection()?;
        let schema = match codec.get(&connection, "meta", "schema")? {
            Some(schema) => schema,
            None => {
                let record_count: i64 =
                    connection.query_row("SELECT COUNT(*) FROM encrypted_records", [], |row| {
                        row.get(0)
                    })?;
                return Err(if record_count == 0 {
                    VaultError::Uninitialized
                } else {
                    VaultError::InvalidEncryptedState
                });
            }
        };
        if schema.as_slice() != SCHEMA_VERSION.to_be_bytes() {
            return Err(VaultError::UnsupportedSchema);
        }
        let identity = codec
            .get(&connection, "identity", "local-key-pair")?
            .ok_or(VaultError::InvalidEncryptedState)?;
        IdentityKeyPair::try_from(identity.as_slice())
            .map_err(|_| VaultError::InvalidEncryptedState)?;
        let registration_id = codec
            .get(&connection, "identity", "registration-id")?
            .ok_or(VaultError::InvalidEncryptedState)?;
        if registration_id.len() != 4 {
            return Err(VaultError::InvalidEncryptedState);
        }

        Ok(SignalVaultTransaction {
            connection,
            codec,
            committed: false,
        })
    }

    /// Returns the on-disk path, primarily for diagnostics and backup flows.
    /// The path is derived from the account ID and does not contain it.
    pub fn database_path(&self) -> &Path {
        &self.database_path
    }

    fn open_write_connection(&self) -> Result<(Connection, RecordCodec), VaultError> {
        let parent = self
            .database_path
            .parent()
            .ok_or(VaultError::InvalidAccountId)?;
        fs::create_dir_all(parent)?;
        let database_preexisted = self.database_path.exists();
        let connection = Connection::open(&self.database_path)?;
        connection.busy_timeout(Duration::from_secs(10))?;
        connection.execute_batch(
            "PRAGMA journal_mode=DELETE;
             PRAGMA synchronous=FULL;
             PRAGMA secure_delete=ON;
             PRAGMA foreign_keys=ON;
             BEGIN IMMEDIATE;
             CREATE TABLE IF NOT EXISTS encrypted_records (
                 record_id BLOB PRIMARY KEY NOT NULL,
                 encrypted_value BLOB NOT NULL
             ) WITHOUT ROWID;",
        )?;
        let key = self.load_account_key(database_preexisted)?;
        let codec = RecordCodec::new(self.account_id.clone(), key)?;
        Ok((connection, codec))
    }

    fn load_account_key(
        &self,
        database_preexisted: bool,
    ) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        if let Some(test_key) = &self.test_key {
            return Ok(Zeroizing::new(**test_key));
        }

        let entry = keyring::Entry::new(KEYRING_SERVICE, &self.account_key_id)
            .map_err(|error| VaultError::Keyring(error.to_string()))?;
        match entry.get_secret() {
            Ok(mut secret) => parse_account_key(&mut secret),
            Err(keyring::Error::NoEntry) if database_preexisted => {
                Err(VaultError::MissingAccountKey)
            }
            Err(keyring::Error::NoEntry) => {
                let mut key = Zeroizing::new([0u8; 32]);
                let mut rng = OsRng;
                rng.try_fill_bytes(key.as_mut())
                    .map_err(|_| VaultError::Random)?;
                entry
                    .set_secret(key.as_ref())
                    .map_err(|error| VaultError::Keyring(error.to_string()))?;
                let mut stored = entry
                    .get_secret()
                    .map_err(|error| VaultError::Keyring(error.to_string()))?;
                parse_account_key(&mut stored)
            }
            Err(error) => Err(VaultError::Keyring(error.to_string())),
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn open_with_test_key(root: &Path, account_id: &str, key: [u8; 32]) -> Self {
        Self::new(root, account_id, Some(Zeroizing::new(key))).expect("valid test account id")
    }
}

fn parse_account_key(secret: &mut Vec<u8>) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let result = secret
        .as_slice()
        .try_into()
        .map(Zeroizing::new)
        .map_err(|_| VaultError::InvalidAccountKey);
    secret.zeroize();
    result
}

fn default_data_root() -> Result<PathBuf, VaultError> {
    #[cfg(target_os = "windows")]
    {
        return env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .map(|path| path.join("Halonyx").join("Pulse").join("accounts"))
            .ok_or(VaultError::InvalidAccountId);
    }

    #[cfg(target_os = "macos")]
    {
        return env::var_os("HOME")
            .map(PathBuf::from)
            .map(|path| {
                path.join("Library")
                    .join("Application Support")
                    .join("Pulse")
                    .join("accounts")
            })
            .ok_or(VaultError::InvalidAccountId);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(path) = env::var_os("XDG_DATA_HOME") {
            return Ok(PathBuf::from(path).join("pulse").join("accounts"));
        }
        return env::var_os("HOME")
            .map(PathBuf::from)
            .map(|path| {
                path.join(".local")
                    .join("share")
                    .join("pulse")
                    .join("accounts")
            })
            .ok_or(VaultError::InvalidAccountId);
    }

    #[allow(unreachable_code)]
    Err(VaultError::InvalidAccountId)
}

/// One SQLite write transaction with authenticated encryption for each value.
pub struct SignalVaultTransaction {
    connection: Connection,
    codec: RecordCodec,
    committed: bool,
}

impl SignalVaultTransaction {
    /// Returns disjoint libsignal store interfaces backed by this single
    /// transaction. The returned views must be dropped before `commit`.
    pub fn stores(&self) -> SignalStoreParts<'_> {
        let context = StoreContext {
            connection: &self.connection,
            codec: &self.codec,
        };
        SignalStoreParts {
            sessions: VaultSessionStore(context),
            identities: VaultIdentityStore(context),
            pre_keys: VaultPreKeyStore(context),
            signed_pre_keys: VaultSignedPreKeyStore(context),
            kyber_pre_keys: VaultKyberPreKeyStore(context),
        }
    }

    pub(crate) fn load_app_record(&self, key: &str) -> Result<Option<Vec<u8>>, VaultError> {
        self.codec.get(&self.connection, "app", key)
    }

    pub(crate) fn save_app_record(&self, key: &str, value: &[u8]) -> Result<(), VaultError> {
        self.codec.put(&self.connection, "app", key, value)
    }

    pub(crate) fn delete_app_record(&self, key: &str) -> Result<(), VaultError> {
        self.codec.delete(&self.connection, "app", key)
    }

    pub(crate) fn load_record(
        &self,
        namespace: &str,
        key: &str,
    ) -> Result<Option<Vec<u8>>, VaultError> {
        self.codec.get(&self.connection, namespace, key)
    }

    pub(crate) fn save_record(
        &self,
        namespace: &str,
        key: &str,
        value: &[u8],
    ) -> Result<(), VaultError> {
        self.codec.put(&self.connection, namespace, key, value)
    }

    pub(crate) fn delete_record(&self, namespace: &str, key: &str) -> Result<(), VaultError> {
        self.codec.delete(&self.connection, namespace, key)
    }

    /// Explicitly accepts a changed remote identity. Call only after an
    /// out-of-band safety-number check; this write remains uncommitted until
    /// the enclosing transaction commits.
    pub fn remote_fingerprint(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<String, VaultError> {
        const FINGERPRINT_ITERATIONS: u32 = 5200;

        let local_identity = self
            .codec
            .get(&self.connection, "identity", "local-key-pair")?
            .ok_or(VaultError::InvalidEncryptedState)?;
        let local_identity = IdentityKeyPair::try_from(local_identity.as_slice())
            .map_err(|_| VaultError::InvalidEncryptedState)?;
        let local_route = crate::addressing::hashed_usid(&self.codec.account_id);
        let local_address = crate::addressing::protocol_address(&local_route, 1)
            .map_err(|_| VaultError::InvalidAccountId)?;
        libsignal_protocol::Fingerprint::new(
            2,
            FINGERPRINT_ITERATIONS,
            local_address.name().as_bytes(),
            local_identity.identity_key(),
            address.name().as_bytes(),
            identity,
        )
        .map_err(|error| VaultError::Fingerprint(error.to_string()))?
        .display_string()
        .map_err(|error| VaultError::Fingerprint(error.to_string()))
    }

    /// Trusts a new or changed identity only after the user has compared its
    /// libsignal safety number out of band and supplied the exact display value.
    pub fn verify_and_trust_remote_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        confirmed_fingerprint: &str,
    ) -> Result<IdentityChange, VaultError> {
        let fingerprint = self.remote_fingerprint(address, identity)?;
        if fingerprint != confirmed_fingerprint.trim() {
            return Err(VaultError::IdentityVerificationFailed);
        }
        let key = address_key(address);
        let old = self
            .codec
            .get(&self.connection, "trusted-identities", &key)?;
        let change = old
            .as_deref()
            .map(|bytes| bytes != identity.serialize().as_ref())
            .unwrap_or(false);
        self.codec.put(
            &self.connection,
            "trusted-identities",
            &key,
            &identity.serialize(),
        )?;
        Ok(IdentityChange::from_changed(change))
    }

    /// Makes all changes from the successful protocol operation durable.
    pub fn commit(mut self) -> Result<(), VaultError> {
        self.connection.execute_batch("COMMIT")?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for SignalVaultTransaction {
    fn drop(&mut self) {
        if !self.committed {
            let _ = self.connection.execute_batch("ROLLBACK");
        }
    }
}

/// Separate views are required because libsignal accepts distinct mutable
/// references for its session, identity, and pre-key stores.
pub struct SignalStoreParts<'a> {
    pub sessions: VaultSessionStore<'a>,
    pub identities: VaultIdentityStore<'a>,
    pub pre_keys: VaultPreKeyStore<'a>,
    pub signed_pre_keys: VaultSignedPreKeyStore<'a>,
    pub kyber_pre_keys: VaultKyberPreKeyStore<'a>,
}

#[derive(Clone, Copy)]
struct StoreContext<'a> {
    connection: &'a Connection,
    codec: &'a RecordCodec,
}

impl StoreContext<'_> {
    fn get(&self, namespace: &str, key: &str) -> Result<Option<Vec<u8>>, VaultError> {
        self.codec.get(self.connection, namespace, key)
    }

    fn put(&self, namespace: &str, key: &str, value: &[u8]) -> Result<(), VaultError> {
        self.codec.put(self.connection, namespace, key, value)
    }

    fn delete(&self, namespace: &str, key: &str) -> Result<(), VaultError> {
        self.codec.delete(self.connection, namespace, key)
    }
}

/// Durable libsignal session store view.
pub struct VaultSessionStore<'a>(StoreContext<'a>);
/// Durable libsignal identity and trust store view.
pub struct VaultIdentityStore<'a>(StoreContext<'a>);
/// Durable libsignal one-time EC pre-key store view.
pub struct VaultPreKeyStore<'a>(StoreContext<'a>);
/// Durable libsignal signed EC pre-key store view.
pub struct VaultSignedPreKeyStore<'a>(StoreContext<'a>);
/// Durable libsignal signed Kyber pre-key store view.
pub struct VaultKyberPreKeyStore<'a>(StoreContext<'a>);

fn map_store_error(method: &'static str, error: VaultError) -> SignalProtocolError {
    SignalProtocolError::InvalidState(method, error.to_string())
}

#[async_trait::async_trait(?Send)]
impl IdentityKeyStore for VaultIdentityStore<'_> {
    async fn get_identity_key_pair(&self) -> Result<IdentityKeyPair, SignalProtocolError> {
        let bytes = self
            .0
            .get("identity", "local-key-pair")
            .map_err(|error| map_store_error("get_identity_key_pair", error))?
            .ok_or_else(|| {
                SignalProtocolError::InvalidState(
                    "get_identity_key_pair",
                    "account identity is missing".into(),
                )
            })?;
        IdentityKeyPair::try_from(bytes.as_slice())
    }

    async fn get_local_registration_id(&self) -> Result<u32, SignalProtocolError> {
        let bytes = self
            .0
            .get("identity", "registration-id")
            .map_err(|error| map_store_error("get_local_registration_id", error))?
            .ok_or_else(|| {
                SignalProtocolError::InvalidState(
                    "get_local_registration_id",
                    "registration id is missing".into(),
                )
            })?;
        let bytes: [u8; 4] = bytes.try_into().map_err(|_| {
            SignalProtocolError::InvalidState(
                "get_local_registration_id",
                "registration id has an invalid encoding".into(),
            )
        })?;
        Ok(u32::from_be_bytes(bytes))
    }

    async fn save_identity(
        &mut self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
    ) -> Result<IdentityChange, SignalProtocolError> {
        let key = address_key(address);
        let old = self
            .0
            .get("trusted-identities", &key)
            .map_err(|error| map_store_error("save_identity", error))?;
        match old {
            Some(old) if old == identity.serialize().as_ref() => Ok(IdentityChange::NewOrUnchanged),
            Some(_) => Err(SignalProtocolError::InvalidState(
                "save_identity",
                "remote identity changed; explicit verification is required".into(),
            )),
            None => Err(SignalProtocolError::InvalidState(
                "save_identity",
                "remote identity is not verified".into(),
            )),
        }
    }

    async fn is_trusted_identity(
        &self,
        address: &ProtocolAddress,
        identity: &IdentityKey,
        _direction: Direction,
    ) -> Result<bool, SignalProtocolError> {
        let stored = self
            .0
            .get("trusted-identities", &address_key(address))
            .map_err(|error| map_store_error("is_trusted_identity", error))?;
        match stored {
            None => Ok(false),
            Some(bytes) => IdentityKey::try_from(bytes.as_slice()).map(|known| known == *identity),
        }
    }

    async fn get_identity(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<IdentityKey>, SignalProtocolError> {
        self.0
            .get("trusted-identities", &address_key(address))
            .map_err(|error| map_store_error("get_identity", error))?
            .map(|bytes| IdentityKey::try_from(bytes.as_slice()))
            .transpose()
    }
}

#[async_trait::async_trait(?Send)]
impl PreKeyStore for VaultPreKeyStore<'_> {
    async fn get_pre_key(&self, id: PreKeyId) -> Result<PreKeyRecord, SignalProtocolError> {
        let bytes = self
            .0
            .get("pre-keys", &id.to_string())
            .map_err(|error| map_store_error("get_pre_key", error))?
            .ok_or(SignalProtocolError::InvalidPreKeyId)?;
        PreKeyRecord::deserialize(&bytes)
    }

    async fn save_pre_key(
        &mut self,
        id: PreKeyId,
        record: &PreKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        self.0
            .put("pre-keys", &id.to_string(), &record.serialize()?)
            .map_err(|error| map_store_error("save_pre_key", error))
    }

    async fn remove_pre_key(&mut self, id: PreKeyId) -> Result<(), SignalProtocolError> {
        self.0
            .delete("pre-keys", &id.to_string())
            .map_err(|error| map_store_error("remove_pre_key", error))
    }
}

#[async_trait::async_trait(?Send)]
impl SignedPreKeyStore for VaultSignedPreKeyStore<'_> {
    async fn get_signed_pre_key(
        &self,
        id: SignedPreKeyId,
    ) -> Result<SignedPreKeyRecord, SignalProtocolError> {
        let bytes = self
            .0
            .get("signed-pre-keys", &id.to_string())
            .map_err(|error| map_store_error("get_signed_pre_key", error))?
            .ok_or(SignalProtocolError::InvalidSignedPreKeyId)?;
        SignedPreKeyRecord::deserialize(&bytes)
    }

    async fn save_signed_pre_key(
        &mut self,
        id: SignedPreKeyId,
        record: &SignedPreKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        self.0
            .put("signed-pre-keys", &id.to_string(), &record.serialize()?)
            .map_err(|error| map_store_error("save_signed_pre_key", error))
    }
}

#[async_trait::async_trait(?Send)]
impl KyberPreKeyStore for VaultKyberPreKeyStore<'_> {
    async fn get_kyber_pre_key(
        &self,
        id: KyberPreKeyId,
    ) -> Result<KyberPreKeyRecord, SignalProtocolError> {
        let bytes = self
            .0
            .get("kyber-pre-keys", &id.to_string())
            .map_err(|error| map_store_error("get_kyber_pre_key", error))?
            .ok_or(SignalProtocolError::InvalidKyberPreKeyId)?;
        KyberPreKeyRecord::deserialize(&bytes)
    }

    async fn save_kyber_pre_key(
        &mut self,
        id: KyberPreKeyId,
        record: &KyberPreKeyRecord,
    ) -> Result<(), SignalProtocolError> {
        self.0
            .put("kyber-pre-keys", &id.to_string(), &record.serialize()?)
            .map_err(|error| map_store_error("save_kyber_pre_key", error))
    }

    async fn mark_kyber_pre_key_used(
        &mut self,
        id: KyberPreKeyId,
        signed_id: SignedPreKeyId,
        base_key: &libsignal_protocol::PublicKey,
    ) -> Result<(), SignalProtocolError> {
        let key = format!("{}:{}", u32::from(id), u32::from(signed_id));
        let mut known = self
            .0
            .get("kyber-base-keys", &key)
            .map_err(|error| map_store_error("mark_kyber_pre_key_used", error))?
            .map(|bytes| decode_public_keys(&bytes))
            .transpose()
            .map_err(|error| map_store_error("mark_kyber_pre_key_used", error))?
            .unwrap_or_default();
        for serialized in &known {
            let previous = libsignal_protocol::PublicKey::deserialize(serialized)?;
            if previous == *base_key {
                return Err(SignalProtocolError::InvalidMessage(
                    CiphertextMessageType::PreKey,
                    "reused base key".into(),
                ));
            }
        }
        known.push(base_key.serialize().to_vec());
        self.0
            .put("kyber-base-keys", &key, &encode_public_keys(&known))
            .map_err(|error| map_store_error("mark_kyber_pre_key_used", error))
    }
}

#[async_trait::async_trait(?Send)]
impl SessionStore for VaultSessionStore<'_> {
    async fn load_session(
        &self,
        address: &ProtocolAddress,
    ) -> Result<Option<SessionRecord>, SignalProtocolError> {
        self.0
            .get("sessions", &address_key(address))
            .map_err(|error| map_store_error("load_session", error))?
            .map(|bytes| SessionRecord::deserialize(&bytes))
            .transpose()
    }

    async fn store_session(
        &mut self,
        address: &ProtocolAddress,
        record: &SessionRecord,
    ) -> Result<(), SignalProtocolError> {
        let serialized = record.serialize()?;
        self.0
            .put("sessions", &address_key(address), &serialized)
            .map_err(|error| map_store_error("store_session", error))
    }
}

fn address_key(address: &ProtocolAddress) -> String {
    format!(
        "{}:{}:{}",
        address.name().len(),
        address.name(),
        u8::from(address.device_id())
    )
}

fn encode_public_keys(keys: &[Vec<u8>]) -> Vec<u8> {
    let mut encoded = Vec::new();
    for key in keys {
        encoded.extend_from_slice(&(key.len() as u32).to_be_bytes());
        encoded.extend_from_slice(key);
    }
    encoded
}

fn decode_public_keys(bytes: &[u8]) -> Result<Vec<Vec<u8>>, VaultError> {
    let mut decoded = Vec::new();
    let mut offset = 0usize;
    while offset < bytes.len() {
        let length_end = offset
            .checked_add(4)
            .ok_or(VaultError::InvalidEncryptedState)?;
        let length_bytes: [u8; 4] = bytes
            .get(offset..length_end)
            .ok_or(VaultError::InvalidEncryptedState)?
            .try_into()
            .map_err(|_| VaultError::InvalidEncryptedState)?;
        let length = u32::from_be_bytes(length_bytes) as usize;
        let key_end = length_end
            .checked_add(length)
            .ok_or(VaultError::InvalidEncryptedState)?;
        if length == 0 || length > 4096 {
            return Err(VaultError::InvalidEncryptedState);
        }
        decoded.push(
            bytes
                .get(length_end..key_end)
                .ok_or(VaultError::InvalidEncryptedState)?
                .to_vec(),
        );
        offset = key_end;
    }
    Ok(decoded)
}

struct RecordCodec {
    account_id: String,
    key: Zeroizing<[u8; 32]>,
    cipher: Aes256GcmSiv,
}

impl RecordCodec {
    fn new(account_id: String, key: Zeroizing<[u8; 32]>) -> Result<Self, VaultError> {
        let cipher = Aes256GcmSiv::new_from_slice(key.as_ref())
            .map_err(|_| VaultError::InvalidAccountKey)?;
        Ok(Self {
            account_id,
            key,
            cipher,
        })
    }

    fn record_id(&self, namespace: &str, logical_key: &str) -> Result<Vec<u8>, VaultError> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.key.as_ref())
            .map_err(|_| VaultError::InvalidAccountKey)?;
        mac.update(b"pulse-record-index-v1\0");
        mac.update(namespace.as_bytes());
        mac.update(&[0]);
        mac.update(logical_key.as_bytes());
        Ok(mac.finalize().into_bytes().to_vec())
    }

    fn associated_data(&self, namespace: &str, logical_key: &str) -> Vec<u8> {
        format!(
            "pulse-account-state-v1\0{}\0{}\0{}",
            self.account_id, namespace, logical_key
        )
        .into_bytes()
    }

    fn get(
        &self,
        connection: &Connection,
        namespace: &str,
        logical_key: &str,
    ) -> Result<Option<Vec<u8>>, VaultError> {
        let record_id = self.record_id(namespace, logical_key)?;
        let encrypted: Option<Vec<u8>> = connection
            .query_row(
                "SELECT encrypted_value FROM encrypted_records WHERE record_id = ?1",
                params![record_id],
                |row| row.get(0),
            )
            .optional()?;
        encrypted
            .map(|value| self.decrypt(namespace, logical_key, &value))
            .transpose()
    }

    fn put(
        &self,
        connection: &Connection,
        namespace: &str,
        logical_key: &str,
        plaintext: &[u8],
    ) -> Result<(), VaultError> {
        if plaintext.len() > MAX_RECORD_BYTES {
            return Err(VaultError::InvalidEncryptedState);
        }
        let record_id = self.record_id(namespace, logical_key)?;
        let encrypted = self.encrypt(namespace, logical_key, plaintext)?;
        connection.execute(
            "INSERT INTO encrypted_records(record_id, encrypted_value) VALUES (?1, ?2)
             ON CONFLICT(record_id) DO UPDATE SET encrypted_value = excluded.encrypted_value",
            params![record_id, encrypted],
        )?;
        Ok(())
    }

    fn delete(
        &self,
        connection: &Connection,
        namespace: &str,
        logical_key: &str,
    ) -> Result<(), VaultError> {
        let record_id = self.record_id(namespace, logical_key)?;
        connection.execute(
            "DELETE FROM encrypted_records WHERE record_id = ?1",
            params![record_id],
        )?;
        Ok(())
    }

    fn encrypt(
        &self,
        namespace: &str,
        logical_key: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        let mut nonce_bytes = [0u8; NONCE_BYTES];
        let mut rng = OsRng;
        rng.try_fill_bytes(&mut nonce_bytes)
            .map_err(|_| VaultError::Random)?;
        let aad = self.associated_data(namespace, logical_key);
        let encrypted = self
            .cipher
            .encrypt(
                &nonce_bytes.into(),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::InvalidEncryptedState)?;
        let mut value = Vec::with_capacity(NONCE_BYTES + encrypted.len());
        value.extend_from_slice(&nonce_bytes);
        value.extend_from_slice(&encrypted);
        Ok(value)
    }

    fn decrypt(
        &self,
        namespace: &str,
        logical_key: &str,
        encrypted: &[u8],
    ) -> Result<Vec<u8>, VaultError> {
        if encrypted.len() < NONCE_BYTES + 16
            || encrypted.len() > MAX_RECORD_BYTES + NONCE_BYTES + 16
        {
            return Err(VaultError::InvalidEncryptedState);
        }
        let nonce: [u8; NONCE_BYTES] = encrypted[..NONCE_BYTES]
            .try_into()
            .map_err(|_| VaultError::InvalidEncryptedState)?;
        let aad = self.associated_data(namespace, logical_key);
        self.cipher
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: &encrypted[NONCE_BYTES..],
                    aad: &aad,
                },
            )
            .map_err(|_| VaultError::InvalidEncryptedState)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use libsignal_protocol::IdentityChange;
    use rand::{SeedableRng, rngs::StdRng};

    fn test_vault(root: &Path, account: &str, key: u8) -> SignalVault {
        SignalVault::open_with_test_key(root, account, [key; 32])
    }

    #[test]
    fn account_state_is_encrypted_and_survives_reopen() {
        let directory = tempfile::tempdir().expect("temporary vault directory");
        let vault = test_vault(directory.path(), "alice-test-account", 0xa1);
        let mut rng = StdRng::seed_from_u64(0x5055_4c53_45);
        let identity = IdentityKeyPair::generate(&mut rng);
        let expected_identity = identity.identity_key().serialize().to_vec();
        vault
            .create_account(identity, 0x1234)
            .expect("create encrypted account");
        assert!(vault.database_path().exists());

        let transaction = vault
            .begin_signal_transaction()
            .expect("open existing account");
        let stores = transaction.stores();
        let reopened_identity = futures_lite_identity(&stores.identities);
        assert_eq!(reopened_identity, expected_identity);
        drop(stores);
        transaction.commit().expect("commit read-only transaction");

        let database_bytes = fs::read(vault.database_path()).expect("read encrypted database");
        assert!(
            !database_bytes
                .windows(expected_identity.len())
                .any(|window| window == expected_identity)
        );
    }

    fn futures_lite_identity(store: &VaultIdentityStore<'_>) -> Vec<u8> {
        let mut identity = Vec::new();
        let executor = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("single-thread test runtime");
        executor.block_on(async {
            identity = store
                .get_identity_key_pair()
                .await
                .expect("load persisted identity")
                .identity_key()
                .serialize()
                .to_vec();
        });
        identity
    }

    #[test]
    fn uncommitted_store_changes_roll_back() {
        let directory = tempfile::tempdir().expect("temporary vault directory");
        let vault = test_vault(directory.path(), "bob-test-account", 0xb2);
        let mut rng = StdRng::seed_from_u64(42);
        let identity = IdentityKeyPair::generate(&mut rng);
        let local = IdentityKeyPair::generate(&mut rng);
        vault
            .create_account(local, 0x1234)
            .expect("create encrypted account");
        let peer_address = ProtocolAddress::new(
            "00000000-0000-0000-0000-000000000099".into(),
            libsignal_protocol::DeviceId::new(1).expect("device id"),
        );
        let peer_key = *identity.identity_key();
        {
            let transaction = vault
                .begin_signal_transaction()
                .expect("begin atomic store operation");
            let executor = tokio::runtime::Builder::new_current_thread()
                .build()
                .expect("single-thread test runtime");
            executor.block_on(async {
                transaction
                    .verify_and_trust_remote_identity(
                        &peer_address,
                        &peer_key,
                        &transaction
                            .remote_fingerprint(&peer_address, &peer_key)
                            .expect("generate safety number"),
                    )
                    .expect("stage verified trust record");
            });
            // Dropping the transaction must roll back every store mutation.
        }
        let transaction = vault
            .begin_signal_transaction()
            .expect("reopen account after rollback");
        let stores = transaction.stores();
        let executor = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("single-thread test runtime");
        let stored = executor.block_on(async {
            stores
                .identities
                .get_identity(&peer_address)
                .await
                .expect("read trust record after rollback")
        });
        assert!(stored.is_none());
        drop(stores);
        transaction.commit().expect("commit read-only transaction");
    }

    #[test]
    fn accounts_use_independent_database_keys() {
        let directory = tempfile::tempdir().expect("temporary vault directory");
        let alice = test_vault(directory.path(), "alice", 1);
        let bob = test_vault(directory.path(), "bob", 2);
        let mut rng = StdRng::seed_from_u64(99);
        alice
            .create_account(IdentityKeyPair::generate(&mut rng), 1)
            .expect("create Alice");
        bob.create_account(IdentityKeyPair::generate(&mut rng), 2)
            .expect("create Bob");
        assert_ne!(alice.database_path(), bob.database_path());

        let wrong_key = test_vault(directory.path(), "alice", 9);
        match wrong_key.begin_signal_transaction() {
            Err(VaultError::InvalidEncryptedState) => {}
            Err(error) => panic!("unexpected wrong-key failure: {error:?}"),
            Ok(transaction) => {
                drop(transaction);
                panic!("wrong key opened the encrypted account")
            }
        }
    }

    #[test]
    fn missing_database_key_fails_closed() {
        let directory = tempfile::tempdir().expect("temporary vault directory");
        let vault = test_vault(directory.path(), "account", 3);
        let mut rng = StdRng::seed_from_u64(7);
        vault
            .create_account(IdentityKeyPair::generate(&mut rng), 7)
            .expect("create account");
        let no_key = SignalVault::open_in(directory.path(), "account").expect("open handle");
        match no_key.begin_signal_transaction() {
            Err(VaultError::MissingAccountKey | VaultError::Keyring(_)) => {}
            Err(error) => panic!("missing key failed with an unexpected error: {error:?}"),
            Ok(transaction) => {
                drop(transaction);
                panic!("vault opened without its account key")
            }
        }
    }

    #[test]
    fn tampered_encrypted_record_fails_closed_without_reinitializing_account() {
        let directory = tempfile::tempdir().expect("temporary vault directory");
        let vault = test_vault(directory.path(), "corrupt-account", 0x73);
        let mut rng = StdRng::seed_from_u64(0xC0_77);
        vault
            .create_account(IdentityKeyPair::generate(&mut rng), 73)
            .expect("create account");

        let codec = RecordCodec::new(vault.account_id.clone(), Zeroizing::new([0x73; 32]))
            .expect("create test record codec");
        let identity_record_id = codec
            .record_id("identity", "local-key-pair")
            .expect("derive identity record ID");
        let connection = Connection::open(vault.database_path()).expect("open vault database");
        let mut encrypted: Vec<u8> = connection
            .query_row(
                "SELECT encrypted_value FROM encrypted_records WHERE record_id = ?1",
                [&identity_record_id],
                |row| row.get(0),
            )
            .expect("read encrypted identity record");
        let last_byte = encrypted.last_mut().expect("encrypted record is nonempty");
        *last_byte ^= 0x80;
        connection
            .execute(
                "UPDATE encrypted_records SET encrypted_value = ?1 WHERE record_id = ?2",
                rusqlite::params![encrypted, identity_record_id],
            )
            .expect("tamper encrypted record");
        drop(connection);

        assert!(matches!(
            vault.begin_signal_transaction(),
            Err(VaultError::InvalidEncryptedState)
        ));
        assert!(matches!(
            vault.create_account(IdentityKeyPair::generate(&mut rng), 74),
            Err(VaultError::AlreadyInitialized)
        ));
    }

    #[test]
    fn partial_database_state_fails_closed_without_reinitialization() {
        let directory = tempfile::tempdir().expect("temporary vault directory");
        let vault = test_vault(directory.path(), "partial-account", 0x74);
        let connection = Connection::open(vault.database_path()).expect("open partial database");
        connection
            .execute_batch(
                "CREATE TABLE encrypted_records (
                     record_id BLOB PRIMARY KEY NOT NULL,
                     encrypted_value BLOB NOT NULL
                 ) WITHOUT ROWID;
                 INSERT INTO encrypted_records(record_id, encrypted_value) VALUES (X'01', X'02');",
            )
            .expect("write an orphaned partial record");
        drop(connection);

        assert!(matches!(
            vault.begin_signal_transaction(),
            Err(VaultError::InvalidEncryptedState)
        ));
        let mut rng = StdRng::seed_from_u64(0xA11CE);
        assert!(matches!(
            vault.create_account(IdentityKeyPair::generate(&mut rng), 74),
            Err(VaultError::InvalidEncryptedState)
        ));
    }

    #[test]
    fn peer_identity_requires_matching_safety_number_and_explicit_replacement() {
        let directory = tempfile::tempdir().expect("temporary vault directory");
        let vault = test_vault(directory.path(), "account", 4);
        let mut rng = StdRng::seed_from_u64(17);
        vault
            .create_account(IdentityKeyPair::generate(&mut rng), 17)
            .expect("create local account");
        let peer = ProtocolAddress::new(
            "00000000-0000-0000-0000-000000000099".into(),
            libsignal_protocol::DeviceId::new(1).expect("device id"),
        );
        let first_identity = IdentityKeyPair::generate(&mut rng);
        let first_key = *first_identity.identity_key();
        let changed_identity = IdentityKeyPair::generate(&mut rng);
        let changed_key = *changed_identity.identity_key();

        let transaction = vault
            .begin_signal_transaction()
            .expect("begin identity verification");
        let first_fingerprint = transaction
            .remote_fingerprint(&peer, &first_key)
            .expect("compute initial safety number");
        assert!(matches!(
            transaction.verify_and_trust_remote_identity(&peer, &first_key, "000000"),
            Err(VaultError::IdentityVerificationFailed)
        ));
        assert_eq!(
            transaction
                .verify_and_trust_remote_identity(&peer, &first_key, &first_fingerprint)
                .expect("accept matching first-contact safety number"),
            IdentityChange::NewOrUnchanged
        );

        let changed_fingerprint = transaction
            .remote_fingerprint(&peer, &changed_key)
            .expect("compute replacement safety number");
        assert!(matches!(
            transaction.verify_and_trust_remote_identity(&peer, &changed_key, &first_fingerprint),
            Err(VaultError::IdentityVerificationFailed)
        ));
        assert_eq!(
            transaction
                .verify_and_trust_remote_identity(&peer, &changed_key, &changed_fingerprint)
                .expect("accept explicitly verified replacement"),
            IdentityChange::ReplacedExisting
        );
        transaction.commit().expect("persist verified replacement");

        let transaction = vault
            .begin_signal_transaction()
            .expect("reopen verified identity state");
        let mut stores = transaction.stores();
        let executor = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("single-thread test runtime");
        executor.block_on(async {
            assert!(
                stores
                    .identities
                    .is_trusted_identity(&peer, &changed_key, Direction::Sending)
                    .await
                    .expect("query accepted replacement")
            );
            assert!(
                !stores
                    .identities
                    .is_trusted_identity(&peer, &first_key, Direction::Receiving)
                    .await
                    .expect("query replaced identity")
            );
            assert!(
                stores
                    .identities
                    .save_identity(&peer, &first_key)
                    .await
                    .is_err(),
                "libsignal store writes cannot silently replace a verified key"
            );
        });
        drop(stores);
        transaction.commit().expect("commit trust-state read");
    }
}
