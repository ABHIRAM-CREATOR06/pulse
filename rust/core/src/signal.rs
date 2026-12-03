//! Integration boundary for the pinned libsignal protocol implementation.
//!
//! No desktop or relay message route uses this module yet. The adapter remains
//! gated on durable transactional stores, account-address mapping, and the
//! cross-platform persistence checks documented in `PROTOCOL.md`.

#[cfg(test)]
mod integration_tests {
    use std::time::UNIX_EPOCH;

    use libsignal_protocol::{
        CiphertextMessage, CiphertextMessageType, DeviceId, GenericSignedPreKey, IdentityKeyPair,
        InMemSignalProtocolStore, KeyPair, KyberPreKeyRecord, KyberPreKeyStore, PreKeyBundle,
        PreKeySignalMessage, ProtocolAddress, SignalMessage, SignedPreKeyRecord, SignedPreKeyStore,
        Timestamp, initiate_session, kem, message_decrypt, message_encrypt,
    };
    use rand::{SeedableRng, rngs::StdRng};

    struct Peer {
        address: ProtocolAddress,
        store: InMemSignalProtocolStore,
        bundle: PreKeyBundle,
    }

    impl Peer {
        async fn new(name: &str, rng: &mut StdRng) -> Self {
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
            let mut store = InMemSignalProtocolStore::new(identity, 1)
                .expect("constructing the in-memory test store");
            let signed_pre_key_id = 1.into();
            let kyber_pre_key_id = 1.into();

            store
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
            store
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
                address: ProtocolAddress::new(name.to_owned(), device_id),
                store,
                bundle,
            }
        }

        async fn send(
            &mut self,
            recipient: &Self,
            plaintext: &[u8],
            rng: &mut StdRng,
        ) -> (CiphertextMessageType, Vec<u8>) {
            let message = message_encrypt(
                plaintext,
                &recipient.address,
                &self.address,
                &mut self.store.session_store,
                &mut self.store.identity_store,
                UNIX_EPOCH,
                rng,
            )
            .await
            .expect("encrypting with the session");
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
            message_decrypt(
                &message,
                &sender.address,
                &self.address,
                &mut self.store.session_store,
                &mut self.store.identity_store,
                &mut self.store.pre_key_store,
                &self.store.signed_pre_key_store,
                &mut self.store.kyber_pre_key_store,
                rng,
            )
            .await
        }

        async fn initiate(&mut self, recipient: &Self, rng: &mut StdRng) {
            initiate_session(
                &recipient.address,
                &self.address,
                &mut self.store.session_store,
                &mut self.store.identity_store,
                &recipient.bundle,
                UNIX_EPOCH,
                rng,
            )
            .await
            .expect("establishing the post-quantum session");
        }
    }

    #[tokio::test]
    async fn two_peers_exchange_authenticated_messages_both_directions() {
        let mut rng = StdRng::seed_from_u64(0x5055_4c53_45);
        let mut alice = Peer::new("00000000-0000-0000-0000-000000000001", &mut rng).await;
        let mut bob = Peer::new("00000000-0000-0000-0000-000000000002", &mut rng).await;
        let charlie = Peer::new("00000000-0000-0000-0000-000000000003", &mut rng).await;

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
        assert!(
            bob.receive(&alice, first_kind, &first, &mut rng)
                .await
                .is_err()
        );

        let (reply_kind, reply) = bob.send(&alice, b"authenticated reply", &mut rng).await;
        assert_eq!(
            alice
                .receive(&bob, reply_kind, &reply, &mut rng)
                .await
                .expect("valid reply decrypts"),
            b"authenticated reply"
        );

        let (next_kind, next) = alice.send(&bob, b"ratchet continued", &mut rng).await;
        assert_eq!(
            bob.receive(&alice, next_kind, &next, &mut rng)
                .await
                .expect("ratchet continues after both parties send"),
            b"ratchet continued"
        );
    }
}
