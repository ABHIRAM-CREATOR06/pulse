//! Local pairwise message operations using the pinned libsignal implementation.
//!
//! These operations commit ratchet state before returning ciphertext or
//! plaintext. They do not provide transport, relay authentication, or mailbox
//! replay tracking; callers must keep network routes disabled until those
//! layers pass the gates in `PROTOCOL.md`.

use std::time::SystemTime;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use libsignal_protocol::{
    CiphertextMessage, CiphertextMessageType, DeviceId, IdentityKey, PreKeyBundle,
    PreKeySignalMessage, PublicKey, SignalMessage, kem, message_decrypt, message_encrypt,
    process_prekey_bundle,
};
use rand::{
    SeedableRng, TryRngCore,
    rngs::{OsRng, StdRng},
};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    account::{AccountError, LocalAccount, PublicDeviceBundle, load_contacts, validate_usid},
    addressing::{hashed_usid, protocol_address},
    vault::SignalVaultTransaction,
};

const MAX_ENVELOPE_CIPHERTEXT_BYTES: usize = 4 * 1024 * 1024;
const MAX_ENVELOPE_BASE64_BYTES: usize = MAX_ENVELOPE_CIPHERTEXT_BYTES.div_ceil(3) * 4;
const MAX_MESSAGE_BYTES: usize = 64 * 1024;
const MAX_HISTORY_BYTES: usize = 32 * 1024 * 1024;
const MAX_HISTORY_MESSAGES: usize = 5_000;
const HISTORY_INDEX_RECORD: &str = "message-history-index-v1";
const HISTORY_NAMESPACE: &str = "message-history-v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MessageDirection {
    Outgoing,
    Incoming,
}

/// One plaintext message stored inside the account's encrypted vault.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChatMessage {
    pub id: String,
    pub peer_route: String,
    pub direction: MessageDirection,
    pub text: String,
    pub created_at_ms: u64,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryIndex {
    ids: Vec<String>,
    encoded_bytes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CiphertextKind {
    Signal,
    Prekey,
}

/// Versioned transport frame. The relay must derive sender identity from its
/// authenticated connection and must not trust a sender field from this frame.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptedEnvelope {
    pub v: u8,
    pub id: String,
    pub recipient: String,
    #[serde(rename = "recipientDevice")]
    pub recipient_device: u32,
    pub kind: CiphertextKind,
    pub ciphertext: String,
}

impl LocalAccount {
    /// Starts a post-quantum session with a contact already accepted through
    /// the safety-number flow. Remote one-time pre-keys are intentionally not
    /// consumed from a copied bundle; network session setup must claim them
    /// atomically through the authenticated key directory.
    pub fn initiate_session(
        &self,
        peer_usid: &str,
        bundle: &PublicDeviceBundle,
    ) -> Result<(), AccountError> {
        let route = hashed_usid(peer_usid);
        if route == self.hashed_usid
            || bundle.hashed_usid != route
            || !(1..=127).contains(&bundle.device_id)
        {
            return Err(AccountError::InvalidContact);
        }
        let contacts = {
            let transaction = self.vault.begin_signal_transaction()?;
            let contacts = load_contacts(&transaction)?;
            transaction.commit()?;
            contacts
        };
        let contact = contacts
            .iter()
            .find(|contact| contact.hashed_usid == route && contact.device_id == bundle.device_id)
            .ok_or(AccountError::UnverifiedContact)?;
        if contact.identity_key != bundle.identity_key {
            return Err(AccountError::UnverifiedContact);
        }

        let prekey_bundle = signal_bundle(bundle)?;
        let remote =
            protocol_address(&route, bundle.device_id).map_err(|_| AccountError::InvalidContact)?;
        let local =
            protocol_address(&self.hashed_usid, 1).map_err(|_| AccountError::InvalidContact)?;
        let mut rng = secure_rng()?;
        let transaction = self.vault.begin_signal_transaction()?;
        let mut stores = transaction.stores();
        futures_executor::block_on(process_prekey_bundle(
            &remote,
            &local,
            &mut stores.sessions,
            &mut stores.identities,
            &prekey_bundle,
            SystemTime::now(),
            &mut rng,
        ))?;
        drop(stores);
        transaction.commit()?;
        Ok(())
    }

    /// Encrypts a plaintext payload for a verified peer and commits the local
    /// ratchet before returning a serializable outer envelope.
    pub fn encrypt_for(
        &self,
        peer_usid: &str,
        device_id: u32,
        plaintext: &[u8],
    ) -> Result<EncryptedEnvelope, AccountError> {
        let route = hashed_usid(peer_usid);
        if route == self.hashed_usid {
            return Err(AccountError::InvalidEnvelope);
        }
        if plaintext.len() > MAX_MESSAGE_BYTES {
            return Err(AccountError::MessageTooLarge);
        }
        let text = std::str::from_utf8(plaintext)
            .map_err(|_| AccountError::InvalidMessageText)?
            .to_owned();
        require_contact(self, &route, device_id)?;
        let remote =
            protocol_address(&route, device_id).map_err(|_| AccountError::InvalidContact)?;
        let local =
            protocol_address(&self.hashed_usid, 1).map_err(|_| AccountError::InvalidContact)?;
        let mut rng = secure_rng()?;
        let transaction = self.vault.begin_signal_transaction()?;
        let mut stores = transaction.stores();
        let ciphertext = futures_executor::block_on(message_encrypt(
            plaintext,
            &remote,
            &local,
            &mut stores.sessions,
            &mut stores.identities,
            SystemTime::now(),
            &mut rng,
        ))?;
        let kind = match ciphertext.message_type() {
            CiphertextMessageType::Whisper => CiphertextKind::Signal,
            CiphertextMessageType::PreKey => CiphertextKind::Prekey,
            _ => return Err(AccountError::InvalidEnvelope),
        };
        let bytes = ciphertext.serialize();
        if bytes.len() > MAX_ENVELOPE_CIPHERTEXT_BYTES {
            return Err(AccountError::InvalidEnvelope);
        }
        let mut id = Zeroizing::new([0u8; 16]);
        OsRng
            .try_fill_bytes(id.as_mut())
            .map_err(|_| AccountError::Random)?;
        let envelope = EncryptedEnvelope {
            v: 1,
            id: hex::encode(id.as_ref()),
            recipient: route.clone(),
            recipient_device: device_id,
            kind,
            ciphertext: STANDARD.encode(bytes),
        };
        append_history(
            &transaction,
            ChatMessage {
                id: envelope.id.clone(),
                peer_route: route,
                direction: MessageDirection::Outgoing,
                text,
                created_at_ms: unix_time_ms()?,
            },
        )?;
        drop(stores);
        transaction.commit()?;
        Ok(envelope)
    }

    /// Decrypts a frame from a selected verified contact. Message and identity
    /// trust checks run inside one transaction, which commits before plaintext
    /// is returned to the caller.
    pub fn decrypt_from(
        &self,
        sender_usid: &str,
        envelope: &EncryptedEnvelope,
    ) -> Result<Vec<u8>, AccountError> {
        let sender_route = hashed_usid(sender_usid);
        if sender_route == self.hashed_usid
            || envelope.v != 1
            || envelope.recipient != self.hashed_usid
            || envelope.recipient_device != 1
            || envelope.ciphertext.len() > MAX_ENVELOPE_BASE64_BYTES
            || envelope.id.len() != 32
            || !envelope
                .id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(AccountError::InvalidEnvelope);
        }
        require_contact(self, &sender_route, 1)?;
        let ciphertext = STANDARD
            .decode(&envelope.ciphertext)
            .map_err(|_| AccountError::InvalidEnvelope)?;
        if ciphertext.is_empty() || ciphertext.len() > MAX_ENVELOPE_CIPHERTEXT_BYTES {
            return Err(AccountError::InvalidEnvelope);
        }
        let transaction = self.vault.begin_signal_transaction()?;
        if history_index(&transaction)?.ids.contains(&envelope.id) {
            return Err(AccountError::ReplayedMessage);
        }
        let message = match envelope.kind {
            CiphertextKind::Signal => {
                CiphertextMessage::SignalMessage(SignalMessage::try_from(ciphertext.as_slice())?)
            }
            CiphertextKind::Prekey => CiphertextMessage::PreKeySignalMessage(
                PreKeySignalMessage::try_from(ciphertext.as_slice())?,
            ),
        };
        let remote =
            protocol_address(&sender_route, 1).map_err(|_| AccountError::InvalidContact)?;
        let local =
            protocol_address(&self.hashed_usid, 1).map_err(|_| AccountError::InvalidContact)?;
        let mut rng = secure_rng()?;
        let mut stores = transaction.stores();
        let plaintext = futures_executor::block_on(message_decrypt(
            &message,
            &remote,
            &local,
            &mut stores.sessions,
            &mut stores.identities,
            &mut stores.pre_keys,
            &stores.signed_pre_keys,
            &mut stores.kyber_pre_keys,
            &mut rng,
        ))?;
        let text =
            String::from_utf8(plaintext.clone()).map_err(|_| AccountError::InvalidMessageText)?;
        append_history(
            &transaction,
            ChatMessage {
                id: envelope.id.clone(),
                peer_route: sender_route,
                direction: MessageDirection::Incoming,
                text,
                created_at_ms: unix_time_ms()?,
            },
        )?;
        drop(stores);
        transaction.commit()?;
        Ok(plaintext)
    }

    /// Reads one conversation from the encrypted account history.
    pub fn conversation(&self, peer_usid: &str) -> Result<Vec<ChatMessage>, AccountError> {
        validate_usid(peer_usid)?;
        let route = hashed_usid(peer_usid);
        let transaction = self.vault.begin_signal_transaction()?;
        let index = history_index(&transaction)?;
        let mut messages = Vec::new();
        let mut actual_bytes = 0usize;
        for id in index.ids {
            let bytes = transaction
                .load_record(HISTORY_NAMESPACE, &id)?
                .ok_or(AccountError::InvalidEncryptedState)?;
            actual_bytes = actual_bytes
                .checked_add(bytes.len())
                .ok_or(AccountError::InvalidEncryptedState)?;
            let message: ChatMessage =
                serde_json::from_slice(&bytes).map_err(|_| AccountError::InvalidEncryptedState)?;
            if message.peer_route == route {
                messages.push(message);
            }
        }
        if actual_bytes != index.encoded_bytes {
            return Err(AccountError::InvalidEncryptedState);
        }
        transaction.commit()?;
        Ok(messages)
    }

    /// Removes one conversation's local history without changing ratchet state.
    pub fn clear_conversation_history(&self, peer_usid: &str) -> Result<(), AccountError> {
        validate_usid(peer_usid)?;
        let route = hashed_usid(peer_usid);
        let transaction = self.vault.begin_signal_transaction()?;
        let mut index = history_index(&transaction)?;
        let mut retained = Vec::with_capacity(index.ids.len());
        let mut total_bytes = 0usize;
        let mut retained_bytes = 0usize;
        for id in index.ids {
            let bytes = transaction
                .load_record(HISTORY_NAMESPACE, &id)?
                .ok_or(AccountError::InvalidEncryptedState)?;
            let message: ChatMessage =
                serde_json::from_slice(&bytes).map_err(|_| AccountError::InvalidEncryptedState)?;
            total_bytes = total_bytes
                .checked_add(bytes.len())
                .ok_or(AccountError::InvalidEncryptedState)?;
            if message.peer_route == route {
                transaction.delete_record(HISTORY_NAMESPACE, &id)?;
            } else {
                retained_bytes = retained_bytes
                    .checked_add(bytes.len())
                    .ok_or(AccountError::InvalidEncryptedState)?;
                retained.push(id);
            }
        }
        if total_bytes != index.encoded_bytes {
            return Err(AccountError::InvalidEncryptedState);
        }
        index.ids = retained;
        index.encoded_bytes = retained_bytes;
        if index.ids.is_empty() {
            transaction.delete_app_record(HISTORY_INDEX_RECORD)?;
        } else {
            save_history_index(&transaction, &index)?;
        }
        transaction.commit()?;
        Ok(())
    }
}

fn history_index(transaction: &SignalVaultTransaction) -> Result<HistoryIndex, AccountError> {
    let index = transaction
        .load_app_record(HISTORY_INDEX_RECORD)?
        .map(|bytes| {
            serde_json::from_slice::<HistoryIndex>(&bytes)
                .map_err(|_| AccountError::InvalidEncryptedState)
        })
        .unwrap_or_else(|| Ok(HistoryIndex::default()))?;
    let mut unique_ids = std::collections::HashSet::with_capacity(index.ids.len());
    if index.ids.len() > MAX_HISTORY_MESSAGES
        || index.encoded_bytes > MAX_HISTORY_BYTES
        || index.ids.iter().any(|id| {
            id.len() != 32
                || !id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                || !unique_ids.insert(id)
        })
    {
        return Err(AccountError::InvalidEncryptedState);
    }
    Ok(index)
}

fn append_history(
    transaction: &SignalVaultTransaction,
    message: ChatMessage,
) -> Result<(), AccountError> {
    if message.text.len() > MAX_MESSAGE_BYTES {
        return Err(AccountError::MessageTooLarge);
    }
    let mut index = history_index(transaction)?;
    if index.ids.contains(&message.id) {
        return Err(AccountError::ReplayedMessage);
    }
    let encoded = serde_json::to_vec(&message).map_err(|_| AccountError::InvalidEncryptedState)?;
    let new_size = index
        .encoded_bytes
        .checked_add(encoded.len())
        .ok_or(AccountError::HistoryFull)?;
    if index.ids.len() >= MAX_HISTORY_MESSAGES || new_size > MAX_HISTORY_BYTES {
        return Err(AccountError::HistoryFull);
    }
    transaction.save_record(HISTORY_NAMESPACE, &message.id, &encoded)?;
    index.ids.push(message.id);
    index.encoded_bytes = new_size;
    save_history_index(transaction, &index)
}

fn save_history_index(
    transaction: &SignalVaultTransaction,
    index: &HistoryIndex,
) -> Result<(), AccountError> {
    let encoded = serde_json::to_vec(index).map_err(|_| AccountError::InvalidEncryptedState)?;
    transaction.save_app_record(HISTORY_INDEX_RECORD, &encoded)?;
    Ok(())
}

fn unix_time_ms() -> Result<u64, AccountError> {
    SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| AccountError::Clock)?
        .as_millis()
        .try_into()
        .map_err(|_| AccountError::Clock)
}

fn require_contact(
    account: &LocalAccount,
    route: &str,
    device_id: u32,
) -> Result<(), AccountError> {
    let transaction = account.vault.begin_signal_transaction()?;
    let contacts = load_contacts(&transaction)?;
    transaction.commit()?;
    if contacts
        .iter()
        .any(|contact| contact.hashed_usid == route && contact.device_id == device_id)
    {
        Ok(())
    } else {
        Err(AccountError::UnverifiedContact)
    }
}

fn signal_bundle(bundle: &PublicDeviceBundle) -> Result<PreKeyBundle, AccountError> {
    if bundle.version != 1
        || !(1..=0x3fff).contains(&bundle.registration_id)
        || bundle.identity_key.len() != 33
        || bundle.signed_pre_key.public_key.len() != 33
        || bundle.signed_pre_key.signature.len() != 64
        || bundle.kyber_pre_key.signature.len() != 64
        || bundle.one_time_pre_keys.len() > 1
    {
        return Err(AccountError::InvalidContact);
    }
    let identity = IdentityKey::decode(&bundle.identity_key)?;
    let signed_key = PublicKey::deserialize(&bundle.signed_pre_key.public_key)
        .map_err(libsignal_protocol::SignalProtocolError::from)?;
    let kyber_key = kem::PublicKey::deserialize(&bundle.kyber_pre_key.public_key)?;
    let one_time_pre_key = bundle
        .one_time_pre_keys
        .first()
        .map(|prekey| {
            PublicKey::deserialize(&prekey.public_key)
                .map(|key| (prekey.id.into(), key))
                .map_err(libsignal_protocol::SignalProtocolError::from)
        })
        .transpose()?;
    let device = DeviceId::new(bundle.device_id as u8).map_err(|_| AccountError::InvalidContact)?;
    Ok(PreKeyBundle::new(
        bundle.registration_id,
        device,
        one_time_pre_key,
        bundle.signed_pre_key.id.into(),
        signed_key,
        bundle.signed_pre_key.signature.clone(),
        bundle.kyber_pre_key.id.into(),
        kyber_key,
        bundle.kyber_pre_key.signature.clone(),
        identity,
    )?)
}

fn secure_rng() -> Result<StdRng, AccountError> {
    let mut seed = Zeroizing::new([0u8; 32]);
    OsRng
        .try_fill_bytes(seed.as_mut())
        .map_err(|_| AccountError::Random)?;
    let rng = StdRng::from_seed(*seed);
    seed.zeroize();
    Ok(rng)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        account::{create_vault, load_public_bundle},
        vault::SignalVault,
    };
    use libsignal_protocol::{PreKeyId, PreKeyStore};
    use std::path::Path;

    fn account(root: &Path, usid: &str, key: u8) -> LocalAccount {
        create_vault(usid, SignalVault::open_with_test_key(root, usid, [key; 32]))
            .expect("create test account")
    }

    fn reopen(root: &Path, usid: &str, key: u8) -> LocalAccount {
        let vault = SignalVault::open_with_test_key(root, usid, [key; 32]);
        let transaction = vault
            .begin_signal_transaction()
            .expect("open persisted account");
        let public_bundle = load_public_bundle(&transaction, hashed_usid(usid))
            .expect("load persisted public bundle");
        transaction.commit().expect("commit account open");
        LocalAccount {
            usid: Zeroizing::new(usid.to_owned()),
            hashed_usid: public_bundle.hashed_usid.clone(),
            vault,
            public_bundle,
        }
    }

    fn trust_each_other(alice: &LocalAccount, bob: &LocalAccount) {
        let alice_number = alice
            .contact_safety_number(&bob.usid, 1, &bob.public_bundle().identity_key)
            .expect("compute Alice's safety number");
        let bob_number = bob
            .contact_safety_number(&alice.usid, 1, &alice.public_bundle().identity_key)
            .expect("compute Bob's safety number");
        assert_eq!(alice_number, bob_number);
        alice
            .trust_contact(
                "Bob",
                &bob.usid,
                1,
                &bob.public_bundle().identity_key,
                &alice_number,
            )
            .expect("trust Bob");
        bob.trust_contact(
            "Alice",
            &alice.usid,
            1,
            &alice.public_bundle().identity_key,
            &bob_number,
        )
        .expect("trust Alice");
    }

    #[test]
    fn trusted_peers_exchange_encrypted_messages_across_reopen() {
        let root = tempfile::tempdir().expect("temporary vault root");
        let alice_usid = "31".repeat(32);
        let bob_usid = "42".repeat(32);
        let mut alice = account(root.path(), &alice_usid, 0x31);
        let mut bob = account(root.path(), &bob_usid, 0x42);
        trust_each_other(&alice, &bob);
        let mut bob_claimed_bundle = bob.public_bundle().clone();
        bob_claimed_bundle.one_time_pre_keys.truncate(1);

        alice
            .initiate_session(&bob_usid, &bob_claimed_bundle)
            .expect("start a trusted post-quantum session");
        let first = alice
            .encrypt_for(&bob_usid, 1, b"encrypted hello")
            .expect("encrypt first message");
        assert_eq!(first.kind, CiphertextKind::Prekey);
        let wire = serde_json::to_vec(&first).expect("serialize envelope");
        let first: EncryptedEnvelope = serde_json::from_slice(&wire).expect("parse envelope");

        let mut tampered = first.clone();
        let mut tampered_bytes = STANDARD.decode(&first.ciphertext).expect("valid base64");
        *tampered_bytes.last_mut().expect("ciphertext is non-empty") ^= 0x01;
        tampered.ciphertext = STANDARD.encode(tampered_bytes);
        assert!(bob.decrypt_from(&alice_usid, &tampered).is_err());
        assert_eq!(
            bob.decrypt_from(&alice_usid, &first)
                .expect("decrypt valid message after rejecting tampering"),
            b"encrypted hello"
        );
        let transaction = bob
            .vault
            .begin_signal_transaction()
            .expect("inspect consumed one-time pre-key");
        let stores = transaction.stores();
        let prekey_was_consumed =
            futures_executor::block_on(stores.pre_keys.get_pre_key(PreKeyId::from(1))).is_err();
        drop(stores);
        transaction.commit().expect("commit pre-key inspection");
        assert!(
            prekey_was_consumed,
            "the claimed one-time pre-key is consumed"
        );
        assert!(bob.decrypt_from(&alice_usid, &first).is_err());
        assert_eq!(
            bob.conversation(&alice_usid)
                .expect("read received history")
                .iter()
                .map(|message| message.text.as_str())
                .collect::<Vec<_>>(),
            vec!["encrypted hello"]
        );

        alice = reopen(root.path(), &alice_usid, 0x31);
        bob = reopen(root.path(), &bob_usid, 0x42);
        let reply = bob
            .encrypt_for(&alice_usid, 1, b"encrypted reply")
            .expect("encrypt reply after reopen");
        assert_eq!(reply.kind, CiphertextKind::Signal);
        assert_eq!(
            alice
                .decrypt_from(&bob_usid, &reply)
                .expect("decrypt reply after reopen"),
            b"encrypted reply"
        );
        assert_eq!(
            alice
                .conversation(&bob_usid)
                .expect("read sent and received history")
                .iter()
                .map(|message| message.text.as_str())
                .collect::<Vec<_>>(),
            vec!["encrypted hello", "encrypted reply"]
        );
        alice
            .clear_conversation_history(&bob_usid)
            .expect("clear only this local conversation");
        assert!(
            alice
                .conversation(&bob_usid)
                .expect("empty history")
                .is_empty()
        );
    }

    #[test]
    fn untrusted_and_tampered_bundles_cannot_start_a_session() {
        let root = tempfile::tempdir().expect("temporary vault root");
        let alice_usid = "53".repeat(32);
        let bob_usid = "64".repeat(32);
        let alice = account(root.path(), &alice_usid, 0x53);
        let bob = account(root.path(), &bob_usid, 0x64);
        assert!(matches!(
            alice.initiate_session(&bob_usid, bob.public_bundle()),
            Err(AccountError::UnverifiedContact)
        ));
        trust_each_other(&alice, &bob);
        let mut claimed_bundle = bob.public_bundle().clone();
        claimed_bundle.one_time_pre_keys.truncate(1);
        let mut bad_bundle = claimed_bundle.clone();
        bad_bundle.signed_pre_key.signature[0] ^= 1;
        assert!(alice.initiate_session(&bob_usid, &bad_bundle).is_err());
        let mut bad_kyber_bundle = claimed_bundle.clone();
        bad_kyber_bundle.kyber_pre_key.signature[0] ^= 1;
        assert!(
            alice
                .initiate_session(&bob_usid, &bad_kyber_bundle)
                .is_err()
        );
        let mut unsupported_bundle = claimed_bundle.clone();
        unsupported_bundle.version = 2;
        assert!(matches!(
            alice.initiate_session(&bob_usid, &unsupported_bundle),
            Err(AccountError::InvalidContact)
        ));
        alice
            .initiate_session(&bob_usid, &claimed_bundle)
            .expect("valid trusted signed bundle succeeds");
    }
}
