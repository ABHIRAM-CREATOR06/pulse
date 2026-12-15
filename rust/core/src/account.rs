//! Local account creation and restoration for the desktop client.

use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use libsignal_protocol::{
    GenericSignedPreKey, IdentityKeyPair, IdentityKeyStore, KeyPair, KyberPreKeyId,
    KyberPreKeyRecord, KyberPreKeyStore, PreKeyId, PreKeyRecord, PreKeyStore, SignedPreKeyId,
    SignedPreKeyRecord, SignedPreKeyStore, Timestamp, kem,
};
use libsignal_protocol::{IdentityKey, ProtocolAddress, PublicKey};
use rand::{
    RngCore, SeedableRng, TryRngCore,
    rngs::{OsRng, StdRng},
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    addressing::hashed_usid,
    vault::{SignalVault, VaultError},
};

const ACTIVE_ACCOUNT_SERVICE: &str = "org.halonyx.pulse.active-account.v1";
const ACTIVE_ACCOUNT_USERNAME: &str = "current";
const DEVICE_ID: u32 = 1;
const SIGNED_PREKEY_ID: u32 = 1;
const KYBER_PREKEY_ID: u32 = 1;
const PREKEY_BUNDLE_STATE_RECORD: &str = "signed-prekey-state-v1";
const MAX_SIGNED_PREKEY_ID: u32 = 0x00ff_ffff;
const SIGNED_PREKEY_ROTATION_INTERVAL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const INITIAL_ONE_TIME_PREKEYS: u32 = 100;
const MAX_ONE_TIME_PREKEY_ID: u32 = 0x00ff_ffff;
const ONE_TIME_PREKEY_INDEX_RECORD: &str = "one-time-prekey-index-v1";
const CONTACTS_RECORD: &str = "verified-contacts-v1";
const PUBLIC_BUNDLE_VERSION: u8 = 1;

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OneTimePreKeyIndex {
    next_id: u32,
    active_ids: Vec<u32>,
    unpublished_ids: Vec<u32>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedPreKeyState {
    signed_id: u32,
    next_signed_id: u32,
    kyber_id: u32,
    next_kyber_id: u32,
    #[serde(default)]
    last_rotated_at_ms: u64,
    pending_publication: bool,
}

impl Default for SignedPreKeyState {
    fn default() -> Self {
        Self {
            signed_id: SIGNED_PREKEY_ID,
            next_signed_id: SIGNED_PREKEY_ID + 1,
            kyber_id: KYBER_PREKEY_ID,
            next_kyber_id: KYBER_PREKEY_ID + 1,
            last_rotated_at_ms: 0,
            pending_publication: false,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AccountError {
    #[error("local vault failed: {0}")]
    Vault(#[from] VaultError),
    #[error("libsignal account initialization failed: {0}")]
    Protocol(#[from] libsignal_protocol::SignalProtocolError),
    #[error("OS credential storage failed: {0}")]
    Keyring(String),
    #[error("USID must be 64 lowercase hexadecimal characters")]
    InvalidUsid,
    #[error("contact details are invalid or the peer device is unsupported")]
    InvalidContact,
    #[error("encrypted contact data is malformed")]
    InvalidEncryptedState,
    #[error("message envelope is malformed or addressed to another account")]
    InvalidEnvelope,
    #[error("the peer has not been verified in this account")]
    UnverifiedContact,
    #[error("message has already been processed")]
    ReplayedMessage,
    #[error("message exceeds the local encrypted history limit")]
    MessageTooLarge,
    #[error("encrypted message history is full; clear older history to continue")]
    HistoryFull,
    #[error("the encrypted chat payload must be valid UTF-8 text")]
    InvalidMessageText,
    #[error("system clock is before the Unix epoch")]
    Clock,
    #[error("signed pre-key identifiers are exhausted")]
    PreKeyIdsExhausted,
    #[error("the operating system random number generator failed")]
    Random,
    #[error("relay challenge could not be signed: {0}")]
    RelayAuth(#[from] crate::relay_auth::RelayAuthError),
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicSignedKey {
    pub id: u32,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicOneTimePreKey {
    pub id: u32,
    pub public_key: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicDeviceBundle {
    pub version: u8,
    pub hashed_usid: String,
    pub device_id: u32,
    pub registration_id: u32,
    pub identity_key: Vec<u8>,
    pub signed_pre_key: PublicSignedKey,
    pub kyber_pre_key: PublicSignedKey,
    pub one_time_pre_keys: Vec<PublicOneTimePreKey>,
}

/// A peer identity accepted after an out-of-band safety-number comparison.
#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct VerifiedContact {
    pub alias: String,
    #[serde(default)]
    pub usid: String,
    pub hashed_usid: String,
    pub device_id: u32,
    pub identity_key: Vec<u8>,
    pub safety_number: String,
}

pub struct LocalAccount {
    pub(crate) usid: Zeroizing<String>,
    pub(crate) hashed_usid: String,
    pub(crate) vault: SignalVault,
    pub(crate) public_bundle: PublicDeviceBundle,
}

impl LocalAccount {
    /// Creates a vault-backed account with an injected key for integration
    /// tests. This API is compiled only with the `test-support` feature.
    #[cfg(feature = "test-support")]
    pub fn create_with_test_key(
        root: &Path,
        usid: &str,
        key: [u8; 32],
    ) -> Result<Self, AccountError> {
        validate_usid(usid)?;
        create_vault(usid, SignalVault::open_with_test_key(root, usid, key))
    }

    /// Reopens a test account with its injected vault key.
    #[cfg(feature = "test-support")]
    pub fn open_with_test_key(
        root: &Path,
        usid: &str,
        key: [u8; 32],
    ) -> Result<Self, AccountError> {
        validate_usid(usid)?;
        let vault = SignalVault::open_with_test_key(root, usid, key);
        let transaction = vault.begin_signal_transaction()?;
        let bundle = load_public_bundle(&transaction, hashed_usid(usid))?;
        transaction.commit()?;
        Ok(Self {
            usid: Zeroizing::new(usid.to_owned()),
            hashed_usid: hashed_usid(usid),
            vault,
            public_bundle: bundle,
        })
    }

    /// Creates a new account and selects it as the active local profile.
    pub fn create() -> Result<Self, AccountError> {
        let mut secret = Zeroizing::new([0u8; 32]);
        let mut os_rng = OsRng;
        os_rng
            .try_fill_bytes(secret.as_mut())
            .map_err(|_| AccountError::Random)?;
        let usid = Zeroizing::new(hex::encode(secret.as_ref()));
        Self::create_with_usid(&usid)
    }

    /// Opens the account identified by its private USID.
    pub fn open(usid: &str) -> Result<Self, AccountError> {
        validate_usid(usid)?;
        let vault = SignalVault::open(usid)?;
        let transaction = vault.begin_signal_transaction()?;
        let bundle = load_public_bundle(&transaction, hashed_usid(usid))?;
        transaction.commit()?;
        Ok(Self {
            usid: Zeroizing::new(usid.to_owned()),
            hashed_usid: bundle.hashed_usid.clone(),
            vault,
            public_bundle: bundle,
        })
    }

    /// Restores the selected profile from the OS credential store, if present.
    pub fn open_active() -> Result<Option<Self>, AccountError> {
        let entry = active_account_entry()?;
        match entry.get_secret() {
            Ok(mut secret) => {
                let usid = String::from_utf8(secret.clone()).map_err(|_| AccountError::InvalidUsid);
                secret.zeroize();
                Self::open(&usid?).map(Some)
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(AccountError::Keyring(error.to_string())),
        }
    }

    /// Selects this account as the active local profile.
    pub fn activate(&self) -> Result<(), AccountError> {
        active_account_entry()?
            .set_secret(self.usid.as_bytes())
            .map_err(|error| AccountError::Keyring(error.to_string()))
    }

    pub fn usid(&self) -> &str {
        &self.usid
    }

    pub fn hashed_usid(&self) -> &str {
        &self.hashed_usid
    }

    pub fn public_bundle(&self) -> &PublicDeviceBundle {
        &self.public_bundle
    }

    /// Rotates both signed pre-key types in the encrypted vault and marks the
    /// new public bundle pending until the authenticated relay confirms it.
    /// Retired private records remain available to finish sessions created
    /// from bundles fetched before the rotation.
    pub fn rotate_signed_prekeys(&mut self) -> Result<PublicDeviceBundle, AccountError> {
        let transaction = self.vault.begin_signal_transaction()?;
        let mut state = load_signed_prekey_state(&transaction)?;
        if state.next_signed_id > MAX_SIGNED_PREKEY_ID || state.next_kyber_id > MAX_SIGNED_PREKEY_ID
        {
            return Err(AccountError::PreKeyIdsExhausted);
        }

        let mut seed = Zeroizing::new([0u8; 32]);
        let mut os_rng = OsRng;
        os_rng
            .try_fill_bytes(seed.as_mut())
            .map_err(|_| AccountError::Random)?;
        let mut rng = StdRng::from_seed(*seed);
        seed.zeroize();

        let mut stores = transaction.stores();
        let identity = futures_executor::block_on(stores.identities.get_identity_key_pair())?;
        let signed_key = KeyPair::generate(&mut rng);
        let kyber_key = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
        let signed_signature = identity
            .private_key()
            .calculate_signature(&signed_key.public_key.serialize(), &mut rng)
            .map_err(libsignal_protocol::SignalProtocolError::from)?;
        let kyber_signature = identity
            .private_key()
            .calculate_signature(&kyber_key.public_key.serialize(), &mut rng)
            .map_err(libsignal_protocol::SignalProtocolError::from)?;
        let now = unix_time_ms()?;

        let signed_id = state.next_signed_id;
        let kyber_id = state.next_kyber_id;
        let signed_record = SignedPreKeyRecord::new(
            SignedPreKeyId::try_from(signed_id).map_err(|_| AccountError::InvalidEncryptedState)?,
            Timestamp::from_epoch_millis(now),
            &signed_key,
            &signed_signature,
        );
        let kyber_record = KyberPreKeyRecord::new(
            KyberPreKeyId::try_from(kyber_id).map_err(|_| AccountError::InvalidEncryptedState)?,
            Timestamp::from_epoch_millis(now),
            &kyber_key,
            &kyber_signature,
        );
        futures_executor::block_on(async {
            stores
                .signed_pre_keys
                .save_signed_pre_key(signed_id.into(), &signed_record)
                .await?;
            stores
                .kyber_pre_keys
                .save_kyber_pre_key(kyber_id.into(), &kyber_record)
                .await
        })?;
        drop(stores);

        state.signed_id = signed_id;
        state.next_signed_id = signed_id.saturating_add(1);
        state.kyber_id = kyber_id;
        state.next_kyber_id = kyber_id.saturating_add(1);
        state.last_rotated_at_ms = now;
        state.pending_publication = true;
        save_signed_prekey_state(&transaction, &state)?;
        let bundle = load_public_bundle(&transaction, self.hashed_usid.clone())?;
        transaction.commit()?;
        self.public_bundle = bundle.clone();
        Ok(bundle)
    }

    /// Returns whether the signed EC and Kyber keys have reached the local
    /// seven-day refresh interval. It never deletes retired private keys.
    pub fn signed_prekeys_rotation_due(&self) -> Result<bool, AccountError> {
        let now = unix_time_ms()?;
        let transaction = self.vault.begin_signal_transaction()?;
        let state = load_signed_prekey_state(&transaction)?;
        transaction.commit()?;
        Ok(state.last_rotated_at_ms == 0
            || now.saturating_sub(state.last_rotated_at_ms) >= SIGNED_PREKEY_ROTATION_INTERVAL_MS)
    }

    /// Returns whether a rotated bundle still needs relay acknowledgement.
    pub fn signed_prekeys_pending_publication(&self) -> Result<bool, AccountError> {
        let transaction = self.vault.begin_signal_transaction()?;
        let pending = load_signed_prekey_state(&transaction)?.pending_publication;
        transaction.commit()?;
        Ok(pending)
    }

    /// Clears the pending marker only after the relay confirms the bundle.
    pub fn mark_signed_prekeys_published(&self) -> Result<(), AccountError> {
        let transaction = self.vault.begin_signal_transaction()?;
        let mut state = load_signed_prekey_state(&transaction)?;
        state.pending_publication = false;
        save_signed_prekey_state(&transaction, &state)?;
        transaction.commit()?;
        Ok(())
    }

    /// Generates enough fresh one-time pre-keys to reach `target_count` and
    /// returns all locally stored keys that still need relay publication.
    /// Generated IDs are monotonic and never reused after consumption.
    pub fn prepare_one_time_prekey_refill(
        &self,
        target_count: usize,
    ) -> Result<Vec<PublicOneTimePreKey>, AccountError> {
        let target_count = target_count.min(1000);
        let transaction = self.vault.begin_signal_transaction()?;
        let mut stores = transaction.stores();
        let mut index = load_one_time_prekey_index(&transaction, &stores.pre_keys)?;
        let mut seed = Zeroizing::new([0u8; 32]);
        let mut os_rng = OsRng;
        os_rng
            .try_fill_bytes(seed.as_mut())
            .map_err(|_| AccountError::Random)?;
        let mut rng = StdRng::from_seed(*seed);
        seed.zeroize();

        let missing = target_count.saturating_sub(index.active_ids.len());
        for _ in 0..missing {
            if index.next_id == 0 || index.next_id > MAX_ONE_TIME_PREKEY_ID {
                return Err(AccountError::InvalidEncryptedState);
            }
            let id = index.next_id;
            index.next_id = id.saturating_add(1);
            let prekey_id =
                PreKeyId::try_from(id).map_err(|_| AccountError::InvalidEncryptedState)?;
            let key_pair = KeyPair::generate(&mut rng);
            let record = PreKeyRecord::new(prekey_id, &key_pair);
            futures_executor::block_on(stores.pre_keys.save_pre_key(prekey_id, &record))?;
            index.active_ids.push(id);
            index.unpublished_ids.push(id);
        }

        let mut public_keys = Vec::with_capacity(index.unpublished_ids.len());
        for id in &index.unpublished_ids {
            let prekey_id =
                PreKeyId::try_from(*id).map_err(|_| AccountError::InvalidEncryptedState)?;
            let record = futures_executor::block_on(stores.pre_keys.get_pre_key(prekey_id))?;
            public_keys.push(PublicOneTimePreKey {
                id: *id,
                public_key: record.public_key()?.serialize().to_vec(),
            });
        }
        drop(stores);
        save_one_time_prekey_index(&transaction, &index)?;
        transaction.commit()?;
        Ok(public_keys)
    }

    /// Marks pre-keys as published only after the relay confirms persistence.
    pub fn mark_one_time_prekeys_published(&self, ids: &[u32]) -> Result<(), AccountError> {
        let transaction = self.vault.begin_signal_transaction()?;
        let mut index = load_one_time_prekey_index_without_store(&transaction)?;
        index.unpublished_ids.retain(|id| !ids.contains(id));
        save_one_time_prekey_index(&transaction, &index)?;
        transaction.commit()?;
        Ok(())
    }

    /// Signs a relay-issued challenge with this account's libsignal identity.
    /// The relay must still enforce challenge expiry and single-use semantics.
    pub fn sign_relay_challenge(
        &self,
        challenge: &[u8; 32],
        expires_at_unix_ms: u64,
    ) -> Result<Vec<u8>, AccountError> {
        let transaction = self.vault.begin_signal_transaction()?;
        let stores = transaction.stores();
        let identity = futures_executor::block_on(stores.identities.get_identity_key_pair())?;
        drop(stores);
        transaction.commit()?;

        let mut seed = Zeroizing::new([0u8; 32]);
        let mut os_rng = OsRng;
        os_rng
            .try_fill_bytes(seed.as_mut())
            .map_err(|_| AccountError::Random)?;
        let mut rng = StdRng::from_seed(*seed);
        seed.zeroize();
        Ok(crate::relay_auth::sign_auth_challenge(
            &identity,
            &self.hashed_usid,
            DEVICE_ID,
            challenge,
            expires_at_unix_ms,
            &mut rng,
        )?)
    }

    pub fn database_path(&self) -> &Path {
        self.vault.database_path()
    }

    /// Computes the libsignal safety number for a peer bundle without trusting
    /// it. The caller must compare the returned value through a trusted channel.
    pub fn contact_safety_number(
        &self,
        peer_usid: &str,
        device_id: u32,
        identity_key: &[u8],
    ) -> Result<String, AccountError> {
        validate_usid(peer_usid)?;
        if crate::addressing::hashed_usid(peer_usid) == self.hashed_usid {
            return Err(AccountError::InvalidContact);
        }
        let identity = IdentityKey::decode(identity_key)?;
        let address = peer_address(peer_usid, device_id)?;
        let transaction = self.vault.begin_signal_transaction()?;
        transaction
            .remote_fingerprint(&address, &identity)
            .map_err(AccountError::Vault)
    }

    /// Persists and trusts a peer only when the user supplies the exact
    /// libsignal safety number they independently compared out of band.
    pub fn trust_contact(
        &self,
        alias: &str,
        peer_usid: &str,
        device_id: u32,
        identity_key: &[u8],
        confirmed_safety_number: &str,
    ) -> Result<VerifiedContact, AccountError> {
        let alias = alias.trim();
        if alias.is_empty() || alias.len() > 80 || alias.chars().any(char::is_control) {
            return Err(AccountError::InvalidContact);
        }
        validate_usid(peer_usid)?;
        if crate::addressing::hashed_usid(peer_usid) == self.hashed_usid {
            return Err(AccountError::InvalidContact);
        }
        let identity = IdentityKey::decode(identity_key)?;
        let address = peer_address(peer_usid, device_id)?;
        let transaction = self.vault.begin_signal_transaction()?;
        let fingerprint = transaction.remote_fingerprint(&address, &identity)?;
        if fingerprint != confirmed_safety_number.trim() {
            return Err(AccountError::Vault(VaultError::IdentityVerificationFailed));
        }
        transaction.verify_and_trust_remote_identity(
            &address,
            &identity,
            confirmed_safety_number,
        )?;

        let mut contacts = load_contacts(&transaction)?;
        let contact = VerifiedContact {
            alias: alias.to_owned(),
            usid: peer_usid.to_owned(),
            hashed_usid: crate::addressing::hashed_usid(peer_usid),
            device_id,
            identity_key: identity.serialize().to_vec(),
            safety_number: fingerprint,
        };
        if let Some(existing) = contacts.iter_mut().find(|existing| {
            existing.hashed_usid == contact.hashed_usid && existing.device_id == contact.device_id
        }) {
            *existing = contact.clone();
        } else {
            contacts.push(contact.clone());
        }
        let encoded =
            serde_json::to_vec(&contacts).map_err(|_| AccountError::InvalidEncryptedState)?;
        transaction.save_app_record(CONTACTS_RECORD, &encoded)?;
        transaction.commit()?;
        Ok(contact)
    }

    /// Lists contacts that were accepted with a matching safety number.
    pub fn verified_contacts(&self) -> Result<Vec<VerifiedContact>, AccountError> {
        let transaction = self.vault.begin_signal_transaction()?;
        let contacts = load_contacts(&transaction)?;
        transaction.commit()?;
        Ok(contacts)
    }

    fn create_with_usid(usid: &str) -> Result<Self, AccountError> {
        validate_usid(usid)?;
        let locator = active_account_entry()?;
        let previous = match locator.get_secret() {
            Ok(mut secret) => {
                let previous = Zeroizing::new(secret.clone());
                secret.zeroize();
                Some(previous)
            }
            Err(keyring::Error::NoEntry) => None,
            Err(error) => return Err(AccountError::Keyring(error.to_string())),
        };
        locator
            .set_secret(usid.as_bytes())
            .map_err(|error| AccountError::Keyring(error.to_string()))?;

        let result = match SignalVault::open(usid) {
            Ok(vault) => create_vault(usid, vault),
            Err(error) => Err(AccountError::Vault(error)),
        };
        match result {
            Ok(account) => Ok(account),
            Err(error) => {
                if let Some(previous) = previous {
                    let _ = locator.set_secret(&previous);
                } else {
                    let _ = locator.delete_credential();
                }
                Err(error)
            }
        }
    }
}

fn peer_address(peer_usid: &str, device_id: u32) -> Result<ProtocolAddress, AccountError> {
    crate::addressing::protocol_address(&crate::addressing::hashed_usid(peer_usid), device_id)
        .map_err(|_| AccountError::InvalidContact)
}

pub(crate) fn load_contacts(
    transaction: &crate::vault::SignalVaultTransaction,
) -> Result<Vec<VerifiedContact>, AccountError> {
    transaction
        .load_app_record(CONTACTS_RECORD)?
        .map(|bytes| {
            serde_json::from_slice(&bytes).map_err(|_| AccountError::InvalidEncryptedState)
        })
        .unwrap_or_else(|| Ok(Vec::new()))
}

pub(crate) fn create_vault(usid: &str, vault: SignalVault) -> Result<LocalAccount, AccountError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    let mut os_rng = OsRng;
    os_rng
        .try_fill_bytes(seed.as_mut())
        .map_err(|_| AccountError::Random)?;
    let mut rng = StdRng::from_seed(*seed);
    seed.zeroize();

    let identity = IdentityKeyPair::generate(&mut rng);
    let signed_key = KeyPair::generate(&mut rng);
    let kyber_key = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
    let signed_signature = identity
        .private_key()
        .calculate_signature(&signed_key.public_key.serialize(), &mut rng)
        .map_err(libsignal_protocol::SignalProtocolError::from)?;
    let kyber_signature = identity
        .private_key()
        .calculate_signature(&kyber_key.public_key.serialize(), &mut rng)
        .map_err(libsignal_protocol::SignalProtocolError::from)?;
    let registration_id = loop {
        let candidate = rng.next_u32() & 0x7fff;
        if (1..=0x3fff).contains(&candidate) {
            break candidate;
        }
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AccountError::Clock)?
        .as_millis()
        .try_into()
        .map_err(|_| AccountError::Clock)?;

    let signed_id: SignedPreKeyId = SIGNED_PREKEY_ID.into();
    let kyber_id: KyberPreKeyId = KYBER_PREKEY_ID.into();
    let signed_pre_key = SignedPreKeyRecord::new(
        signed_id,
        Timestamp::from_epoch_millis(now),
        &signed_key,
        &signed_signature,
    );
    let kyber_pre_key = KyberPreKeyRecord::new(
        kyber_id,
        Timestamp::from_epoch_millis(now),
        &kyber_key,
        &kyber_signature,
    );
    let one_time_pre_keys: Vec<_> = (1..=INITIAL_ONE_TIME_PREKEYS)
        .map(|id| {
            let key = KeyPair::generate(&mut rng);
            (PreKeyId::from(id), PreKeyRecord::new(id.into(), &key))
        })
        .collect();
    vault.create_account_with_prekeys(
        identity,
        registration_id,
        Some(&signed_pre_key),
        Some(&kyber_pre_key),
        &one_time_pre_keys,
    )?;
    let transaction = vault.begin_signal_transaction()?;
    let mut state = SignedPreKeyState::default();
    state.last_rotated_at_ms = now;
    save_signed_prekey_state(&transaction, &state)?;
    let public_bundle = load_public_bundle(&transaction, hashed_usid(usid))?;
    transaction.commit()?;

    Ok(LocalAccount {
        usid: Zeroizing::new(usid.to_owned()),
        hashed_usid: public_bundle.hashed_usid.clone(),
        vault,
        public_bundle,
    })
}

pub(crate) fn load_public_bundle(
    transaction: &crate::vault::SignalVaultTransaction,
    hashed_usid: String,
) -> Result<PublicDeviceBundle, AccountError> {
    let stores = transaction.stores();
    let index = load_one_time_prekey_index(transaction, &stores.pre_keys)?;
    let signed_prekey_state = load_signed_prekey_state(transaction)?;
    let bundle = futures_executor::block_on(async {
        let identity = stores.identities.get_identity_key_pair().await?;
        let registration_id = stores.identities.get_local_registration_id().await?;
        let signed_id: SignedPreKeyId = signed_prekey_state.signed_id.into();
        let kyber_id: KyberPreKeyId = signed_prekey_state.kyber_id.into();
        let signed = stores.signed_pre_keys.get_signed_pre_key(signed_id).await?;
        let kyber = stores.kyber_pre_keys.get_kyber_pre_key(kyber_id).await?;
        let mut one_time_pre_keys = Vec::with_capacity(index.active_ids.len());
        for id in &index.active_ids {
            let id = *id;
            let prekey_id: PreKeyId = id.into();
            match stores.pre_keys.get_pre_key(prekey_id).await {
                Ok(prekey) => one_time_pre_keys.push(PublicOneTimePreKey {
                    id,
                    public_key: prekey.public_key()?.serialize().to_vec(),
                }),
                Err(libsignal_protocol::SignalProtocolError::InvalidPreKeyId) => {}
                Err(error) => return Err(error),
            }
        }
        Ok::<_, libsignal_protocol::SignalProtocolError>(PublicDeviceBundle {
            version: PUBLIC_BUNDLE_VERSION,
            hashed_usid,
            device_id: DEVICE_ID,
            registration_id,
            identity_key: identity.identity_key().serialize().to_vec(),
            signed_pre_key: PublicSignedKey {
                id: signed_prekey_state.signed_id,
                public_key: signed.public_key()?.serialize().to_vec(),
                signature: signed.signature()?,
            },
            kyber_pre_key: PublicSignedKey {
                id: signed_prekey_state.kyber_id,
                public_key: kyber.public_key()?.serialize().to_vec(),
                signature: kyber.signature()?,
            },
            one_time_pre_keys,
        })
    })?;
    drop(stores);
    Ok(bundle)
}

fn load_signed_prekey_state(
    transaction: &crate::vault::SignalVaultTransaction,
) -> Result<SignedPreKeyState, AccountError> {
    let state = match transaction.load_app_record(PREKEY_BUNDLE_STATE_RECORD)? {
        Some(bytes) => serde_json::from_slice::<SignedPreKeyState>(&bytes)
            .map_err(|_| AccountError::InvalidEncryptedState)?,
        None => SignedPreKeyState::default(),
    };
    if state.signed_id == 0
        || state.kyber_id == 0
        || state.signed_id > MAX_SIGNED_PREKEY_ID
        || state.kyber_id > MAX_SIGNED_PREKEY_ID
        || state.next_signed_id <= state.signed_id
        || state.next_kyber_id <= state.kyber_id
        || state.next_signed_id > MAX_SIGNED_PREKEY_ID + 1
        || state.next_kyber_id > MAX_SIGNED_PREKEY_ID + 1
    {
        return Err(AccountError::InvalidEncryptedState);
    }
    Ok(state)
}

fn save_signed_prekey_state(
    transaction: &crate::vault::SignalVaultTransaction,
    state: &SignedPreKeyState,
) -> Result<(), AccountError> {
    let bytes = serde_json::to_vec(state).map_err(|_| AccountError::InvalidEncryptedState)?;
    transaction.save_app_record(PREKEY_BUNDLE_STATE_RECORD, &bytes)?;
    Ok(())
}

fn unix_time_ms() -> Result<u64, AccountError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| AccountError::Clock)?
        .as_millis()
        .try_into()
        .map_err(|_| AccountError::Clock)
}

fn load_one_time_prekey_index(
    transaction: &crate::vault::SignalVaultTransaction,
    store: &crate::vault::VaultPreKeyStore<'_>,
) -> Result<OneTimePreKeyIndex, AccountError> {
    let mut index = match transaction.load_app_record(ONE_TIME_PREKEY_INDEX_RECORD)? {
        Some(bytes) => serde_json::from_slice::<OneTimePreKeyIndex>(&bytes)
            .map_err(|_| AccountError::InvalidEncryptedState)?,
        None => OneTimePreKeyIndex {
            next_id: INITIAL_ONE_TIME_PREKEYS + 1,
            active_ids: (1..=INITIAL_ONE_TIME_PREKEYS).collect(),
            unpublished_ids: Vec::new(),
        },
    };
    validate_one_time_prekey_index(&index)?;
    let mut active_ids = Vec::with_capacity(index.active_ids.len());
    for id in index.active_ids {
        let prekey_id = PreKeyId::try_from(id).map_err(|_| AccountError::InvalidEncryptedState)?;
        match futures_executor::block_on(store.get_pre_key(prekey_id)) {
            Ok(_) => active_ids.push(id),
            Err(libsignal_protocol::SignalProtocolError::InvalidPreKeyId) => {}
            Err(error) => return Err(error.into()),
        }
    }
    index.active_ids = active_ids;
    let active_ids = &index.active_ids;
    index.unpublished_ids.retain(|id| active_ids.contains(id));
    save_one_time_prekey_index(transaction, &index)?;
    Ok(index)
}

fn load_one_time_prekey_index_without_store(
    transaction: &crate::vault::SignalVaultTransaction,
) -> Result<OneTimePreKeyIndex, AccountError> {
    match transaction.load_app_record(ONE_TIME_PREKEY_INDEX_RECORD)? {
        Some(bytes) => {
            let index: OneTimePreKeyIndex =
                serde_json::from_slice(&bytes).map_err(|_| AccountError::InvalidEncryptedState)?;
            validate_one_time_prekey_index(&index)?;
            Ok(index)
        }
        None => Ok(OneTimePreKeyIndex {
            next_id: INITIAL_ONE_TIME_PREKEYS + 1,
            active_ids: (1..=INITIAL_ONE_TIME_PREKEYS).collect(),
            unpublished_ids: Vec::new(),
        }),
    }
}

fn validate_one_time_prekey_index(index: &OneTimePreKeyIndex) -> Result<(), AccountError> {
    if index.next_id == 0
        || index.next_id > MAX_ONE_TIME_PREKEY_ID + 1
        || index.active_ids.len() > 1000
        || index.unpublished_ids.len() > 1000
    {
        return Err(AccountError::InvalidEncryptedState);
    }
    let mut active = std::collections::HashSet::with_capacity(index.active_ids.len());
    if index.active_ids.iter().any(|id| {
        *id == 0 || *id >= index.next_id || *id > MAX_ONE_TIME_PREKEY_ID || !active.insert(*id)
    }) {
        return Err(AccountError::InvalidEncryptedState);
    }
    let mut unpublished = std::collections::HashSet::with_capacity(index.unpublished_ids.len());
    if index
        .unpublished_ids
        .iter()
        .any(|id| !active.contains(id) || !unpublished.insert(*id))
    {
        return Err(AccountError::InvalidEncryptedState);
    }
    Ok(())
}

fn save_one_time_prekey_index(
    transaction: &crate::vault::SignalVaultTransaction,
    index: &OneTimePreKeyIndex,
) -> Result<(), AccountError> {
    let bytes = serde_json::to_vec(index).map_err(|_| AccountError::InvalidEncryptedState)?;
    transaction.save_app_record(ONE_TIME_PREKEY_INDEX_RECORD, &bytes)?;
    Ok(())
}

/// Validates public key encodings and identity signatures before a bundle is
/// accepted into the relay directory.
pub fn validate_public_device_bundle(bundle: &PublicDeviceBundle) -> Result<(), AccountError> {
    if bundle.version != PUBLIC_BUNDLE_VERSION
        || !(1..=127).contains(&bundle.device_id)
        || !(1..=0x3fff).contains(&bundle.registration_id)
        || bundle.signed_pre_key.id > 0x00ff_ffff
        || bundle.kyber_pre_key.id > 0x00ff_ffff
        || bundle.one_time_pre_keys.len() > 1000
    {
        return Err(AccountError::InvalidContact);
    }
    validate_usid(&bundle.hashed_usid).map_err(|_| AccountError::InvalidContact)?;

    let identity = IdentityKey::decode(&bundle.identity_key)?;
    PublicKey::deserialize(&bundle.signed_pre_key.public_key)
        .map_err(|_| AccountError::InvalidContact)?;
    kem::PublicKey::deserialize(&bundle.kyber_pre_key.public_key)?;
    if bundle.signed_pre_key.signature.len() != 64
        || bundle.kyber_pre_key.signature.len() != 64
        || !identity.public_key().verify_signature(
            &bundle.signed_pre_key.public_key,
            &bundle.signed_pre_key.signature,
        )
        || !identity.public_key().verify_signature(
            &bundle.kyber_pre_key.public_key,
            &bundle.kyber_pre_key.signature,
        )
    {
        return Err(AccountError::InvalidContact);
    }

    let mut ids = std::collections::HashSet::with_capacity(bundle.one_time_pre_keys.len());
    for prekey in &bundle.one_time_pre_keys {
        if prekey.id > 0x00ff_ffff || !ids.insert(prekey.id) {
            return Err(AccountError::InvalidContact);
        }
        PublicKey::deserialize(&prekey.public_key).map_err(|_| AccountError::InvalidContact)?;
    }
    Ok(())
}

pub(crate) fn validate_usid(usid: &str) -> Result<(), AccountError> {
    if usid.len() != 64
        || !usid
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(AccountError::InvalidUsid);
    }
    Ok(())
}

fn active_account_entry() -> Result<keyring::Entry, AccountError> {
    keyring::Entry::new(ACTIVE_ACCOUNT_SERVICE, ACTIVE_ACCOUNT_USERNAME)
        .map_err(|error| AccountError::Keyring(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_account_persists_a_signed_post_quantum_bundle_and_opks() {
        let directory = tempfile::tempdir().expect("temporary account data directory");
        let usid = "ab".repeat(32);
        let vault = SignalVault::open_with_test_key(directory.path(), &usid, [0x51; 32]);
        let account = create_vault(&usid, vault).expect("create local protocol account");
        let bundle = account.public_bundle();
        assert_eq!(bundle.version, PUBLIC_BUNDLE_VERSION);
        assert_eq!(bundle.hashed_usid, hashed_usid(&usid));
        assert_eq!(bundle.device_id, DEVICE_ID);
        assert!((1..=0x3fff).contains(&bundle.registration_id));
        assert_eq!(
            bundle.one_time_pre_keys.len(),
            INITIAL_ONE_TIME_PREKEYS as usize
        );
        assert!(!bundle.identity_key.is_empty());
        assert!(!bundle.signed_pre_key.signature.is_empty());
        assert!(!bundle.kyber_pre_key.signature.is_empty());

        let reopened = SignalVault::open_with_test_key(directory.path(), &usid, [0x51; 32]);
        let transaction = reopened
            .begin_signal_transaction()
            .expect("reopen created account");
        let persisted = load_public_bundle(&transaction, hashed_usid(&usid))
            .expect("load persisted public bundle");
        assert_eq!(persisted, *bundle);
        transaction
            .commit()
            .expect("commit read-only account check");
    }

    #[test]
    fn signed_prekey_rotation_is_signed_persisted_and_retryable() {
        let directory = tempfile::tempdir().expect("temporary account data directory");
        let usid = "ac".repeat(32);
        let vault = SignalVault::open_with_test_key(directory.path(), &usid, [0x53; 32]);
        let mut account = create_vault(&usid, vault).expect("create local protocol account");
        let previous = account.public_bundle().clone();

        assert!(
            !account
                .signed_prekeys_pending_publication()
                .expect("read initial publication status")
        );
        let rotated = account
            .rotate_signed_prekeys()
            .expect("rotate signed EC and Kyber keys");
        assert_eq!(rotated.signed_pre_key.id, previous.signed_pre_key.id + 1);
        assert_eq!(rotated.kyber_pre_key.id, previous.kyber_pre_key.id + 1);
        assert_ne!(
            rotated.signed_pre_key.public_key,
            previous.signed_pre_key.public_key
        );
        assert_ne!(
            rotated.kyber_pre_key.public_key,
            previous.kyber_pre_key.public_key
        );
        validate_public_device_bundle(&rotated).expect("rotated bundle signatures verify");
        assert!(
            account
                .signed_prekeys_pending_publication()
                .expect("read pending publication status")
        );

        let reopened = SignalVault::open_with_test_key(directory.path(), &usid, [0x53; 32]);
        let transaction = reopened
            .begin_signal_transaction()
            .expect("reopen account after rotation");
        let persisted = load_public_bundle(&transaction, hashed_usid(&usid))
            .expect("load rotated public bundle");
        assert_eq!(persisted, rotated);
        assert!(
            load_signed_prekey_state(&transaction)
                .expect("load publication state")
                .pending_publication
        );
        let stores = transaction.stores();
        futures_executor::block_on(async {
            stores
                .signed_pre_keys
                .get_signed_pre_key(previous.signed_pre_key.id.into())
                .await
                .expect("retain retired EC key for in-flight sessions");
            stores
                .kyber_pre_keys
                .get_kyber_pre_key(previous.kyber_pre_key.id.into())
                .await
                .expect("retain retired Kyber key for in-flight sessions");
        });
        drop(stores);
        transaction.commit().expect("finish reopened key check");

        account
            .mark_signed_prekeys_published()
            .expect("clear publication marker after relay acknowledgement");
        assert!(
            !account
                .signed_prekeys_pending_publication()
                .expect("read acknowledged publication status")
        );
    }

    #[test]
    fn one_time_prekey_refill_uses_fresh_ids_and_remembers_pending_publication() {
        let directory = tempfile::tempdir().expect("temporary account data directory");
        let usid = "ef".repeat(32);
        let vault = SignalVault::open_with_test_key(directory.path(), &usid, [0x52; 32]);
        let account = create_vault(&usid, vault).expect("create local protocol account");

        let transaction = account
            .vault
            .begin_signal_transaction()
            .expect("begin OPK consumption");
        let mut stores = transaction.stores();
        for id in 1..=10 {
            futures_executor::block_on(stores.pre_keys.remove_pre_key(id.into()))
                .expect("consume local one-time key");
        }
        drop(stores);
        transaction.commit().expect("persist consumed OPKs");

        let pending = account
            .prepare_one_time_prekey_refill(INITIAL_ONE_TIME_PREKEYS as usize)
            .expect("prepare OPK refill");
        assert_eq!(pending.len(), 10);
        assert_eq!(
            pending.iter().map(|key| key.id).collect::<Vec<_>>(),
            (101..=110).collect::<Vec<_>>()
        );
        assert_eq!(
            account
                .prepare_one_time_prekey_refill(INITIAL_ONE_TIME_PREKEYS as usize)
                .expect("retry pending publication"),
            pending
        );

        let ids = pending.iter().map(|key| key.id).collect::<Vec<_>>();
        account
            .mark_one_time_prekeys_published(&ids)
            .expect("acknowledge relay publication");
        assert!(
            account
                .prepare_one_time_prekey_refill(INITIAL_ONE_TIME_PREKEYS as usize)
                .expect("check topped-up key count")
                .is_empty()
        );

        let transaction = account
            .vault
            .begin_signal_transaction()
            .expect("read bundle");
        let bundle = load_public_bundle(&transaction, account.hashed_usid().to_owned())
            .expect("load replenished bundle");
        assert_eq!(bundle.one_time_pre_keys.len(), 100);
        assert!(bundle.one_time_pre_keys.iter().all(|key| key.id > 10));
        transaction.commit().expect("finish bundle read");
    }

    #[test]
    fn invalid_usids_are_rejected_before_vault_access() {
        assert!(matches!(
            validate_usid("short"),
            Err(AccountError::InvalidUsid)
        ));
        assert!(matches!(
            validate_usid(&"AB".repeat(32)),
            Err(AccountError::InvalidUsid)
        ));
    }

    #[test]
    fn contact_is_saved_only_after_safety_number_confirmation() {
        let directory = tempfile::tempdir().expect("temporary account data directory");
        let local_usid = "ab".repeat(32);
        let peer_usid = "cd".repeat(32);
        let local_vault =
            SignalVault::open_with_test_key(directory.path(), &local_usid, [0x61; 32]);
        let local = create_vault(&local_usid, local_vault).expect("create local account");
        let peer_vault = SignalVault::open_with_test_key(directory.path(), &peer_usid, [0x62; 32]);
        let peer = create_vault(&peer_usid, peer_vault).expect("create peer account");
        let peer_key = peer.public_bundle().identity_key.clone();
        assert!(matches!(
            local.contact_safety_number(&local_usid, 1, &local.public_bundle().identity_key),
            Err(AccountError::InvalidContact)
        ));
        let fingerprint = local
            .contact_safety_number(&peer_usid, 1, &peer_key)
            .expect("compute peer safety number");

        assert!(matches!(
            local.trust_contact("Peer", &peer_usid, 1, &peer_key, "000000"),
            Err(AccountError::Vault(VaultError::IdentityVerificationFailed))
        ));
        assert!(local.verified_contacts().expect("list contacts").is_empty());

        let trusted = local
            .trust_contact("Peer", &peer_usid, 1, &peer_key, &fingerprint)
            .expect("trust after matching safety number");
        assert_eq!(trusted.safety_number, fingerprint);
        let reopened_vault =
            SignalVault::open_with_test_key(directory.path(), &local_usid, [0x61; 32]);
        let transaction = reopened_vault
            .begin_signal_transaction()
            .expect("open local account vault");
        let public_bundle =
            load_public_bundle(&transaction, hashed_usid(&local_usid)).expect("load local bundle");
        transaction.commit().expect("commit account open");
        let reopened = LocalAccount {
            usid: Zeroizing::new(local_usid.clone()),
            hashed_usid: public_bundle.hashed_usid.clone(),
            vault: reopened_vault,
            public_bundle,
        };
        assert_eq!(
            reopened.verified_contacts().expect("persisted contact"),
            vec![trusted]
        );
    }
}
