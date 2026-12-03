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
const INITIAL_ONE_TIME_PREKEYS: u32 = 100;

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
    #[error("system clock is before the Unix epoch")]
    Clock,
    #[error("the operating system random number generator failed")]
    Random,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicSignedKey {
    pub id: u32,
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicOneTimePreKey {
    pub id: u32,
    pub public_key: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicDeviceBundle {
    pub hashed_usid: String,
    pub device_id: u32,
    pub registration_id: u32,
    pub identity_key: Vec<u8>,
    pub signed_pre_key: PublicSignedKey,
    pub kyber_pre_key: PublicSignedKey,
    pub one_time_pre_keys: Vec<PublicOneTimePreKey>,
}

pub struct LocalAccount {
    usid: Zeroizing<String>,
    hashed_usid: String,
    vault: SignalVault,
    public_bundle: PublicDeviceBundle,
}

impl LocalAccount {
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

    pub fn database_path(&self) -> &Path {
        self.vault.database_path()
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

fn create_vault(usid: &str, vault: SignalVault) -> Result<LocalAccount, AccountError> {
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
    let public_bundle = load_public_bundle(&transaction, hashed_usid(usid))?;
    transaction.commit()?;

    Ok(LocalAccount {
        usid: Zeroizing::new(usid.to_owned()),
        hashed_usid: public_bundle.hashed_usid.clone(),
        vault,
        public_bundle,
    })
}

fn load_public_bundle(
    transaction: &crate::vault::SignalVaultTransaction,
    hashed_usid: String,
) -> Result<PublicDeviceBundle, AccountError> {
    let stores = transaction.stores();
    let bundle = futures_executor::block_on(async {
        let identity = stores.identities.get_identity_key_pair().await?;
        let registration_id = stores.identities.get_local_registration_id().await?;
        let signed_id: SignedPreKeyId = SIGNED_PREKEY_ID.into();
        let kyber_id: KyberPreKeyId = KYBER_PREKEY_ID.into();
        let signed = stores.signed_pre_keys.get_signed_pre_key(signed_id).await?;
        let kyber = stores.kyber_pre_keys.get_kyber_pre_key(kyber_id).await?;
        let mut one_time_pre_keys = Vec::new();
        for id in 1..=INITIAL_ONE_TIME_PREKEYS {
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
            hashed_usid,
            device_id: DEVICE_ID,
            registration_id,
            identity_key: identity.identity_key().serialize().to_vec(),
            signed_pre_key: PublicSignedKey {
                id: SIGNED_PREKEY_ID,
                public_key: signed.public_key()?.serialize().to_vec(),
                signature: signed.signature()?,
            },
            kyber_pre_key: PublicSignedKey {
                id: KYBER_PREKEY_ID,
                public_key: kyber.public_key()?.serialize().to_vec(),
                signature: kyber.signature()?,
            },
            one_time_pre_keys,
        })
    })?;
    drop(stores);
    Ok(bundle)
}

fn validate_usid(usid: &str) -> Result<(), AccountError> {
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
}
