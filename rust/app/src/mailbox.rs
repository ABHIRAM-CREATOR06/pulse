//! Durable, bounded ciphertext queues for authenticated relay devices.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use pulse_core::messaging::EncryptedEnvelope;
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_MESSAGE_CIPHERTEXT_BYTES: usize = 96 * 1024;
const MAX_MESSAGE_CIPHERTEXT_B64_BYTES: usize = MAX_MESSAGE_CIPHERTEXT_BYTES.div_ceil(3) * 4;
const MAX_PENDING_MESSAGES: i64 = 100;
const MAX_PENDING_BYTES: i64 = 16 * 1024 * 1024;
const MAX_SENDER_RECEIPTS: i64 = 10_000;
const MESSAGE_TTL_MS: u64 = 7 * 24 * 60 * 60 * 1000;
const RECEIVE_BATCH_SIZE: i64 = 50;

#[derive(Debug, thiserror::Error)]
pub enum MailboxError {
    #[error("mailbox database failed")]
    Database(#[from] rusqlite::Error),
    #[error("encrypted envelope is invalid or exceeds the relay limit")]
    InvalidEnvelope,
    #[error("recipient route or device is invalid")]
    InvalidRecipient,
    #[error("recipient mailbox is full")]
    Full,
    #[error("message ID was already used with different content")]
    IdempotencyConflict,
    #[error("stored mailbox data is malformed")]
    InvalidStoredMessage,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MailboxMessage {
    pub delivery_id: i64,
    pub accepted_at_unix_ms: u64,
    pub sender_route: String,
    pub sender_device: u32,
    pub envelope: EncryptedEnvelope,
}

/// A handle that opens a fresh SQLite connection per operation.
#[derive(Clone, Debug)]
pub struct MailboxStore {
    database_path: PathBuf,
}

impl MailboxStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, MailboxError> {
        let database_path = path.as_ref().to_owned();
        if let Some(parent) = database_path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)
                .map_err(|error| rusqlite::Error::ToSqlConversionFailure(Box::new(error)))?;
        }
        let store = Self { database_path };
        store.connection()?.execute_batch(
            "PRAGMA journal_mode=DELETE;
             PRAGMA synchronous=FULL;
             PRAGMA foreign_keys=ON;
             CREATE TABLE IF NOT EXISTS mailbox (
                 delivery_id INTEGER PRIMARY KEY AUTOINCREMENT,
                 recipient_route TEXT NOT NULL,
                 recipient_device INTEGER NOT NULL,
                 sender_route TEXT NOT NULL,
                 sender_device INTEGER NOT NULL,
                 message_id TEXT NOT NULL,
                 accepted_at_ms INTEGER NOT NULL,
                 envelope_json TEXT NOT NULL,
                 payload_bytes INTEGER NOT NULL,
                 UNIQUE (sender_route, sender_device, message_id)
             );
             CREATE TABLE IF NOT EXISTS mailbox_receipts (
                 sender_route TEXT NOT NULL,
                 sender_device INTEGER NOT NULL,
                 message_id TEXT NOT NULL,
                 recipient_route TEXT NOT NULL,
                 recipient_device INTEGER NOT NULL,
                 payload_hash BLOB NOT NULL,
                 accepted_at_ms INTEGER NOT NULL,
                 delivery_id INTEGER NOT NULL,
                 PRIMARY KEY (sender_route, sender_device, message_id)
             );
             CREATE INDEX IF NOT EXISTS mailbox_receipts_expiry
                 ON mailbox_receipts(accepted_at_ms);
             CREATE INDEX IF NOT EXISTS mailbox_pending
                 ON mailbox(recipient_route, recipient_device, delivery_id);",
        )?;
        Ok(store)
    }

    /// Queues one opaque envelope, idempotently keyed by sender device and message ID.
    pub fn enqueue(
        &self,
        sender_route: &str,
        sender_device: u32,
        envelope: &EncryptedEnvelope,
        now_ms: u64,
    ) -> Result<i64, MailboxError> {
        validate_route(sender_route)?;
        if !(1..=127).contains(&sender_device) {
            return Err(MailboxError::InvalidRecipient);
        }
        validate_envelope(envelope)?;
        let recipient_route = envelope.recipient.as_str();
        let payload = serde_json::to_string(envelope).map_err(|_| MailboxError::InvalidEnvelope)?;
        let payload_bytes =
            i64::try_from(payload.len()).map_err(|_| MailboxError::InvalidEnvelope)?;
        let payload_hash = Sha256::digest(payload.as_bytes());
        let now = i64::try_from(now_ms).map_err(|_| MailboxError::InvalidEnvelope)?;
        let oldest = i64::try_from(now_ms.saturating_sub(MESSAGE_TTL_MS))
            .map_err(|_| MailboxError::InvalidEnvelope)?;

        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute("DELETE FROM mailbox WHERE accepted_at_ms <= ?1", [oldest])?;
        transaction.execute(
            "DELETE FROM mailbox_receipts WHERE accepted_at_ms <= ?1",
            [oldest],
        )?;

        let previous: Option<(String, i64, Vec<u8>, i64)> = transaction
            .query_row(
                "SELECT recipient_route, recipient_device, payload_hash, delivery_id
                 FROM mailbox_receipts WHERE sender_route = ?1 AND sender_device = ?2 AND message_id = ?3",
                params![sender_route, sender_device, envelope.id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        if let Some((route, device, old_hash, delivery_id)) = previous {
            if route == recipient_route
                && device == i64::from(envelope.recipient_device)
                && old_hash.as_slice() == payload_hash.as_slice()
            {
                transaction.commit()?;
                return Ok(delivery_id);
            }
            transaction.commit()?;
            return Err(MailboxError::IdempotencyConflict);
        }

        let sender_receipts: i64 = transaction.query_row(
            "SELECT COUNT(*) FROM mailbox_receipts
             WHERE sender_route = ?1 AND sender_device = ?2",
            params![sender_route, sender_device],
            |row| row.get(0),
        )?;
        if sender_receipts >= MAX_SENDER_RECEIPTS {
            transaction.commit()?;
            return Err(MailboxError::Full);
        }

        let (pending_count, pending_bytes): (i64, i64) = transaction.query_row(
            "SELECT COUNT(*), COALESCE(SUM(payload_bytes), 0) FROM mailbox
             WHERE recipient_route = ?1 AND recipient_device = ?2",
            params![recipient_route, envelope.recipient_device],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        if pending_count >= MAX_PENDING_MESSAGES
            || pending_bytes.saturating_add(payload_bytes) > MAX_PENDING_BYTES
        {
            transaction.commit()?;
            return Err(MailboxError::Full);
        }

        transaction.execute(
            "INSERT INTO mailbox (
                 recipient_route, recipient_device, sender_route, sender_device,
                 message_id, accepted_at_ms, envelope_json, payload_bytes
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                recipient_route,
                envelope.recipient_device,
                sender_route,
                sender_device,
                envelope.id,
                now,
                payload,
                payload_bytes,
            ],
        )?;
        let delivery_id = transaction.last_insert_rowid();
        transaction.execute(
            "INSERT INTO mailbox_receipts (
                 sender_route, sender_device, message_id, recipient_route,
                 recipient_device, payload_hash, accepted_at_ms, delivery_id
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                sender_route,
                sender_device,
                envelope.id,
                recipient_route,
                envelope.recipient_device,
                payload_hash.as_slice(),
                now,
                delivery_id,
            ],
        )?;
        transaction.commit()?;
        Ok(delivery_id)
    }

    /// Reads the oldest pending messages for a recipient device without deleting them.
    pub fn receive(
        &self,
        recipient_route: &str,
        recipient_device: u32,
        now_ms: u64,
    ) -> Result<Vec<MailboxMessage>, MailboxError> {
        validate_route(recipient_route)?;
        if !(1..=127).contains(&recipient_device) {
            return Err(MailboxError::InvalidRecipient);
        }
        let oldest = i64::try_from(now_ms.saturating_sub(MESSAGE_TTL_MS))
            .map_err(|_| MailboxError::InvalidEnvelope)?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute("DELETE FROM mailbox WHERE accepted_at_ms <= ?1", [oldest])?;
        let mut statement = transaction.prepare(
            "SELECT delivery_id, accepted_at_ms, sender_route, sender_device, envelope_json
             FROM mailbox WHERE recipient_route = ?1 AND recipient_device = ?2
             ORDER BY delivery_id LIMIT ?3",
        )?;
        let rows = statement.query_map(
            params![recipient_route, recipient_device, RECEIVE_BATCH_SIZE],
            |row| {
                let accepted_at_ms: i64 = row.get(1)?;
                let sender_device: i64 = row.get(3)?;
                let envelope_json: String = row.get(4)?;
                Ok((
                    row.get::<_, i64>(0)?,
                    accepted_at_ms,
                    row.get::<_, String>(2)?,
                    sender_device,
                    envelope_json,
                ))
            },
        )?;
        let mut messages = Vec::new();
        for row in rows {
            let (delivery_id, accepted_at_ms, sender_route, sender_device, envelope_json) = row?;
            let accepted_at_unix_ms =
                u64::try_from(accepted_at_ms).map_err(|_| MailboxError::InvalidStoredMessage)?;
            let sender_device =
                u32::try_from(sender_device).map_err(|_| MailboxError::InvalidStoredMessage)?;
            let envelope: EncryptedEnvelope = serde_json::from_str(&envelope_json)
                .map_err(|_| MailboxError::InvalidStoredMessage)?;
            validate_envelope(&envelope)?;
            messages.push(MailboxMessage {
                delivery_id,
                accepted_at_unix_ms,
                sender_route,
                sender_device,
                envelope,
            });
        }
        drop(statement);
        transaction.commit()?;
        Ok(messages)
    }

    /// Acknowledgement is idempotent and scoped to the authenticated recipient device.
    pub fn acknowledge(
        &self,
        recipient_route: &str,
        recipient_device: u32,
        delivery_id: i64,
    ) -> Result<(), MailboxError> {
        validate_route(recipient_route)?;
        if !(1..=127).contains(&recipient_device) || delivery_id <= 0 {
            return Err(MailboxError::InvalidRecipient);
        }
        self.connection()?.execute(
            "DELETE FROM mailbox WHERE delivery_id = ?1 AND recipient_route = ?2 AND recipient_device = ?3",
            params![delivery_id, recipient_route, recipient_device],
        )?;
        Ok(())
    }

    /// Removes expired mailbox rows and their retry receipts.
    pub fn purge_expired(&self, now_ms: u64) -> Result<(), MailboxError> {
        let oldest = i64::try_from(now_ms.saturating_sub(MESSAGE_TTL_MS))
            .map_err(|_| MailboxError::InvalidEnvelope)?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction.execute("DELETE FROM mailbox WHERE accepted_at_ms <= ?1", [oldest])?;
        transaction.execute(
            "DELETE FROM mailbox_receipts WHERE accepted_at_ms <= ?1",
            [oldest],
        )?;
        transaction.commit()?;
        Ok(())
    }

    fn connection(&self) -> Result<Connection, rusqlite::Error> {
        let connection = Connection::open(&self.database_path)?;
        connection.busy_timeout(Duration::from_secs(10))?;
        Ok(connection)
    }
}

fn validate_envelope(envelope: &EncryptedEnvelope) -> Result<(), MailboxError> {
    if envelope.v != 1
        || envelope.id.len() != 32
        || !envelope
            .id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || !(1..=127).contains(&envelope.recipient_device)
        || envelope.ciphertext.is_empty()
        || envelope.ciphertext.len() > MAX_MESSAGE_CIPHERTEXT_B64_BYTES
    {
        return Err(MailboxError::InvalidEnvelope);
    }
    validate_route(&envelope.recipient).map_err(|_| MailboxError::InvalidRecipient)?;
    let bytes = STANDARD
        .decode(&envelope.ciphertext)
        .map_err(|_| MailboxError::InvalidEnvelope)?;
    if bytes.is_empty() || bytes.len() > MAX_MESSAGE_CIPHERTEXT_BYTES {
        return Err(MailboxError::InvalidEnvelope);
    }
    Ok(())
}

fn validate_route(route: &str) -> Result<(), MailboxError> {
    if route.len() != 64
        || !route
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(MailboxError::InvalidRecipient);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use pulse_core::messaging::CiphertextKind;

    fn envelope(id: &str, ciphertext: &str) -> EncryptedEnvelope {
        EncryptedEnvelope {
            v: 1,
            id: id.to_owned(),
            recipient: "aa".repeat(32),
            recipient_device: 1,
            kind: CiphertextKind::Signal,
            ciphertext: ciphertext.to_owned(),
        }
    }

    #[test]
    fn enqueue_is_idempotent_and_acknowledgement_is_recipient_scoped() {
        let directory = tempfile::tempdir().expect("temporary mailbox database");
        let mailbox =
            MailboxStore::open(directory.path().join("relay.sqlite3")).expect("open mailbox");
        let sender = "bb".repeat(32);
        let recipient = "aa".repeat(32);
        let message = envelope(&"01".repeat(16), "AQI=");

        let delivery_id = mailbox
            .enqueue(&sender, 1, &message, 1_000)
            .expect("enqueue message");
        assert_eq!(
            mailbox
                .enqueue(&sender, 1, &message, 1_001)
                .expect("repeat identical submission"),
            delivery_id
        );
        let mut conflicting = message.clone();
        conflicting.ciphertext = "AwQ=".into();
        assert!(matches!(
            mailbox.enqueue(&sender, 1, &conflicting, 1_002),
            Err(MailboxError::IdempotencyConflict)
        ));

        let inbox = mailbox
            .receive(&recipient, 1, 1_003)
            .expect("read recipient mailbox");
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].sender_route, sender);
        assert!(mailbox.receive(&recipient, 2, 1_003).unwrap().is_empty());
        mailbox
            .acknowledge(&"cc".repeat(32), 1, delivery_id)
            .expect("unrelated device acknowledgement is harmless");
        mailbox
            .acknowledge(&recipient, 2, delivery_id)
            .expect("another recipient device cannot acknowledge this row");
        assert_eq!(mailbox.receive(&recipient, 1, 1_004).unwrap().len(), 1);
        mailbox
            .acknowledge(&recipient, 1, delivery_id)
            .expect("acknowledge recipient message");
        mailbox
            .acknowledge(&recipient, 1, delivery_id)
            .expect("acknowledgement is idempotent");
        assert!(mailbox.receive(&recipient, 1, 1_005).unwrap().is_empty());
    }

    #[test]
    fn mailbox_restart_preserves_unacked_rows_and_partial_acknowledgement() {
        let directory = tempfile::tempdir().expect("temporary mailbox database");
        let database = directory.path().join("relay.sqlite3");
        let sender = "bb".repeat(32);
        let recipient = "aa".repeat(32);
        let first = envelope(&"03".repeat(16), "AQI=");
        let second = envelope(&"04".repeat(16), "AgM=");
        let mailbox = MailboxStore::open(&database).expect("open mailbox");
        let first_id = mailbox
            .enqueue(&sender, 1, &first, 2_000)
            .expect("enqueue first message");
        let second_id = mailbox
            .enqueue(&sender, 1, &second, 2_001)
            .expect("enqueue second message");
        drop(mailbox);

        let mailbox = MailboxStore::open(&database).expect("reopen mailbox after restart");
        let inbox = mailbox
            .receive(&recipient, 1, 2_002)
            .expect("recover both pending rows");
        assert_eq!(inbox.len(), 2);
        mailbox
            .acknowledge(&recipient, 1, first_id)
            .expect("commit first acknowledgement");
        drop(mailbox);

        let mailbox = MailboxStore::open(&database).expect("reopen after partial acknowledgement");
        let inbox = mailbox
            .receive(&recipient, 1, 2_003)
            .expect("recover remaining pending row");
        assert_eq!(inbox.len(), 1);
        assert_eq!(inbox[0].delivery_id, second_id);
        assert_eq!(inbox[0].envelope, second);
        assert_eq!(
            mailbox
                .enqueue(&sender, 1, &first, 2_004)
                .expect("retry first submission after restart"),
            first_id
        );
        assert_eq!(
            mailbox.receive(&recipient, 1, 2_005).unwrap().len(),
            1,
            "an acknowledged retry must not redeliver the first row"
        );
    }

    #[test]
    fn expired_messages_and_idempotency_receipts_are_purged() {
        let directory = tempfile::tempdir().expect("temporary mailbox database");
        let mailbox =
            MailboxStore::open(directory.path().join("relay.sqlite3")).expect("open mailbox");
        let sender = "bb".repeat(32);
        let recipient = "aa".repeat(32);
        let message = envelope(&"02".repeat(16), "AQI=");
        let first_id = mailbox
            .enqueue(&sender, 1, &message, 10_000)
            .expect("enqueue message");
        let after_expiry = 10_000 + MESSAGE_TTL_MS;
        assert!(
            mailbox
                .receive(&recipient, 1, after_expiry)
                .expect("read after expiry")
                .is_empty()
        );
        let replacement_id = mailbox
            .enqueue(&sender, 1, &message, after_expiry + 1)
            .expect("expired message ID can be used again");
        assert_ne!(replacement_id, first_id);
    }

    #[test]
    fn rejects_malformed_ciphertext_and_enforces_per_device_queue_count() {
        let directory = tempfile::tempdir().expect("temporary mailbox database");
        let mailbox =
            MailboxStore::open(directory.path().join("relay.sqlite3")).expect("open mailbox");
        let sender = "bb".repeat(32);

        let malformed = envelope(&"00".repeat(16), "not-base64!");
        assert!(matches!(
            mailbox.enqueue(&sender, 1, &malformed, 1_000),
            Err(MailboxError::InvalidEnvelope)
        ));

        let accepted = std::thread::scope(|scope| {
            let workers = (0..4)
                .map(|worker| {
                    let mailbox = mailbox.clone();
                    let sender = sender.clone();
                    scope.spawn(move || {
                        (0..40)
                            .filter(|sequence| {
                                let message =
                                    envelope(&format!("{:032x}", worker * 40 + sequence), "AQI=");
                                match mailbox.enqueue(&sender, 1, &message, 1_000) {
                                    Ok(_) => true,
                                    Err(MailboxError::Full) => false,
                                    Err(error) => panic!("unexpected mailbox error: {error}"),
                                }
                            })
                            .count()
                    })
                })
                .collect::<Vec<_>>();
            workers
                .into_iter()
                .map(|worker| worker.join().expect("queue worker completes"))
                .sum::<usize>()
        });
        assert_eq!(accepted, MAX_PENDING_MESSAGES as usize);
        let overflow = envelope(&"ff".repeat(16), "AQI=");
        assert!(matches!(
            mailbox.enqueue(&sender, 1, &overflow, 2_000),
            Err(MailboxError::Full)
        ));
        assert_eq!(
            mailbox.receive(&"aa".repeat(32), 1, 2_001).unwrap().len(),
            50
        );
    }
}
