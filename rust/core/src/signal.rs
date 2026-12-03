//! Integration boundary for the pinned libsignal protocol implementation.
//!
//! The durable store and account-address mapping are implemented and exercised
//! here. Message routing remains disabled pending cross-platform, registration,
//! mailbox, and remaining trust/persistence gates in `PROTOCOL.md`.

#[cfg(test)]
mod integration_tests {
    use std::{
        path::{Path, PathBuf},
        time::UNIX_EPOCH,
    };

    use libsignal_protocol::{
        CiphertextMessage, CiphertextMessageType, DeviceId, GenericSignedPreKey, IdentityKey,
        IdentityKeyPair, KeyPair, KyberPreKeyRecord, KyberPreKeyStore, PreKeyBundle,
        PreKeySignalMessage, ProtocolAddress, SignalMessage, SignedPreKeyRecord, SignedPreKeyStore,
        Timestamp, initiate_session, kem, message_decrypt, message_encrypt,
    };
    use rand::{SeedableRng, rngs::StdRng};

    use crate::addressing::{hashed_usid, protocol_address};
    use crate::vault::SignalVault;

    struct Peer {
        account_id: String,
        account_key: [u8; 32],
        root: PathBuf,
        vault: SignalVault,
        address: ProtocolAddress,
        identity: IdentityKey,
        bundle: PreKeyBundle,
    }

    impl Peer {
        async fn new(root: &Path, name: &str, key: u8, rng: &mut StdRng) -> Self {
            let identity = IdentityKeyPair::generate(rng);
            let signed_key = KeyPair::generate(rng);
            let kyber_key = kem::KeyPair::generate(kem::KeyType::Kyber1024, rng);
            let signed_signature = identity
                .private_key()
                .calculate_signature(&signed_key.public_key.serialize(), rng)
                .expect("signing the signed pre-key");
            let kyber_signature = identity
                .private_key()
                .calculate_signature(&kyber_key.public_key.serialize(), rng)
                .expect("signing the Kyber pre-key");
            let device_id = DeviceId::new(1).expect("valid device id");
            let public_identity = *identity.identity_key();
            let signed_pre_key_id = 1.into();
            let kyber_pre_key_id = 1.into();
            let account_key = [key; 32];
            let vault = SignalVault::open_with_test_key(root, name, account_key);
            vault
                .create_account(identity, 1)
                .expect("creating encrypted test account");
            let transaction = vault
                .begin_signal_transaction()
                .expect("opening test account store transaction");
            let mut stores = transaction.stores();
            stores
                .signed_pre_keys
                .save_signed_pre_key(
                    signed_pre_key_id,
                    &SignedPreKeyRecord::new(
                        signed_pre_key_id,
                        Timestamp::from_epoch_millis(0),
                        &signed_key,
                        &signed_signature,
                    ),
                )
                .await
                .expect("storing the signed pre-key");
            stores
                .kyber_pre_keys
                .save_kyber_pre_key(
                    kyber_pre_key_id,
                    &KyberPreKeyRecord::new(
                        kyber_pre_key_id,
                        Timestamp::from_epoch_millis(0),
                        &kyber_key,
                        &kyber_signature,
                    ),
                )
                .await
                .expect("storing the Kyber pre-key");
            drop(stores);
            transaction.commit().expect("persisting test pre-keys");

            let bundle = PreKeyBundle::new(
                1,
                device_id,
                None,
                signed_pre_key_id,
                signed_key.public_key,
                signed_signature.to_vec(),
                kyber_pre_key_id,
                kyber_key.public_key,
                kyber_signature.to_vec(),
                *identity.identity_key(),
            )
            .expect("constructing the recipient bundle");

            Self {
                account_id: name.to_owned(),
                account_key,
                root: root.to_owned(),
                vault,
                address: protocol_address(&hashed_usid(name), 1)
                    .expect("map private USID to libsignal address"),
                identity: public_identity,
                bundle,
            }
        }

        fn reopen(&mut self) {
            self.vault =
                SignalVault::open_with_test_key(&self.root, &self.account_id, self.account_key);
        }

        fn safety_number(&self, peer: &Self) -> String {
            let transaction = self
                .vault
                .begin_signal_transaction()
                .expect("open safety-number read transaction");
            let fingerprint = transaction
                .remote_fingerprint(&peer.address, &peer.identity)
                .expect("compute libsignal safety number");
            transaction.commit().expect("commit safety-number read");
            fingerprint
        }

        fn verify_identity(&self, peer: &Self, fingerprint: &str) {
            let transaction = self
                .vault
                .begin_signal_transaction()
                .expect("open identity trust transaction");
            transaction
                .verify_and_trust_remote_identity(&peer.address, &peer.identity, fingerprint)
                .expect("persist explicitly verified peer identity");
            transaction.commit().expect("commit identity trust");
        }

        async fn send(
            &mut self,
            recipient: &Self,
            plaintext: &[u8],
            rng: &mut StdRng,
        ) -> (CiphertextMessageType, Vec<u8>) {
            let transaction = self
                .vault
                .begin_signal_transaction()
                .expect("open sender vault");
            let mut stores = transaction.stores();
            let message = message_encrypt(
                plaintext,
                &recipient.address,
                &self.address,
                &mut stores.sessions,
                &mut stores.identities,
                UNIX_EPOCH,
                rng,
            )
            .await
            .expect("encrypting with the session");
            drop(stores);
            transaction.commit().expect("commit send ratchet state");
            (message.message_type(), message.serialize().to_vec())
        }

        async fn receive(
            &mut self,
            sender: &Self,
            message_type: CiphertextMessageType,
            ciphertext: &[u8],
            rng: &mut StdRng,
        ) -> Result<Vec<u8>, libsignal_protocol::SignalProtocolError> {
            let message = match message_type {
                CiphertextMessageType::Whisper => {
                    CiphertextMessage::SignalMessage(SignalMessage::try_from(ciphertext)?)
                }
                CiphertextMessageType::PreKey => CiphertextMessage::PreKeySignalMessage(
                    PreKeySignalMessage::try_from(ciphertext)?,
                ),
                _ => {
                    return Err(libsignal_protocol::SignalProtocolError::InvalidArgument(
                        "unexpected ciphertext message type in pairwise session".into(),
                    ));
                }
            };
            let transaction = self.vault.begin_signal_transaction().map_err(|error| {
                libsignal_protocol::SignalProtocolError::InvalidState(
                    "open receive state",
                    error.to_string(),
                )
            })?;
            let mut stores = transaction.stores();
            let plaintext = message_decrypt(
                &message,
                &sender.address,
                &self.address,
                &mut stores.sessions,
                &mut stores.identities,
                &mut stores.pre_keys,
                &stores.signed_pre_keys,
                &mut stores.kyber_pre_keys,
                rng,
            )
            .await?;
            drop(stores);
            transaction.commit().map_err(|error| {
                libsignal_protocol::SignalProtocolError::InvalidState(
                    "commit receive state",
                    error.to_string(),
                )
            })?;
            Ok(plaintext)
        }

        async fn initiate(&mut self, recipient: &Self, rng: &mut StdRng) {
            let transaction = self
                .vault
                .begin_signal_transaction()
                .expect("open initiator vault");
            let mut stores = transaction.stores();
            initiate_session(
                &recipient.address,
                &self.address,
                &mut stores.sessions,
                &mut stores.identities,
                &recipient.bundle,
                UNIX_EPOCH,
                rng,
            )
            .await
            .expect("establishing the post-quantum session");
            drop(stores);
            transaction.commit().expect("commit initialized session");
        }
    }

    #[tokio::test]
    async fn two_peers_exchange_authenticated_messages_both_directions() {
        let mut rng = StdRng::seed_from_u64(0x5055_4c53_45);
        let root = tempfile::tempdir().expect("temporary durable account directory");
        let mut alice = Peer::new(root.path(), &"01".repeat(32), 1, &mut rng).await;
        let mut bob = Peer::new(root.path(), &"02".repeat(32), 2, &mut rng).await;
        let charlie = Peer::new(root.path(), &"03".repeat(32), 3, &mut rng).await;

        let alice_fingerprint = alice.safety_number(&bob);
        let bob_fingerprint = bob.safety_number(&alice);
        assert_eq!(alice_fingerprint, bob_fingerprint);
        alice.verify_identity(&bob, &alice_fingerprint);
        bob.verify_identity(&alice, &bob_fingerprint);
        alice.initiate(&bob, &mut rng).await;
        let (first_kind, first) = alice.send(&bob, b"first message", &mut rng).await;
        assert!(
            bob.receive(&charlie, first_kind, &first, &mut rng)
                .await
                .is_err()
        );
        assert!(
            bob.receive(&alice, CiphertextMessageType::Whisper, &first, &mut rng)
                .await
                .is_err()
        );
        let mut tampered = first.clone();
        *tampered.last_mut().expect("ciphertext is not empty") ^= 1;
        assert!(
            bob.receive(&alice, first_kind, &tampered, &mut rng)
                .await
                .is_err()
        );
        assert_eq!(
            bob.receive(&alice, first_kind, &first, &mut rng)
                .await
                .expect("valid first message decrypts after tamper rejection"),
            b"first message"
        );
        bob.reopen();
        assert!(
            bob.receive(&alice, first_kind, &first, &mut rng)
                .await
                .is_err()
        );

        alice.reopen();
        let (reply_kind, reply) = bob.send(&alice, b"authenticated reply", &mut rng).await;
        assert_eq!(
            alice
                .receive(&bob, reply_kind, &reply, &mut rng)
                .await
                .expect("valid reply decrypts"),
            b"authenticated reply"
        );

        bob.reopen();
        alice.reopen();
        let (next_kind, next) = alice.send(&bob, b"ratchet continued", &mut rng).await;
        assert_eq!(
            bob.receive(&alice, next_kind, &next, &mut rng)
                .await
                .expect("ratchet continues after both parties send"),
            b"ratchet continued"
        );
    }
}
