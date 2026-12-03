//! Domain-separated device authentication proofs for the relay.

use libsignal_protocol::{IdentityKey, IdentityKeyPair};
use rand::{CryptoRng, Rng};

const AUTH_DOMAIN: &[u8] = b"pulse-relay-auth-v1\0";

#[derive(Debug, thiserror::Error)]
pub enum RelayAuthError {
    #[error("relay route identifier is invalid")]
    InvalidRoute,
    #[error("relay device identifier is invalid")]
    InvalidDevice,
    #[error("challenge expiry is invalid")]
    InvalidExpiry,
    #[error("identity key is invalid")]
    InvalidIdentity,
}

/// Builds the exact bytes a client must sign for one server-issued challenge.
/// The challenge is fixed at 32 bytes and expiry is Unix milliseconds.
pub fn auth_transcript(
    route_id: &str,
    device_id: u32,
    challenge: &[u8; 32],
    expires_at_unix_ms: u64,
) -> Result<Vec<u8>, RelayAuthError> {
    if route_id.len() != 64
        || !route_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(RelayAuthError::InvalidRoute);
    }
    if !(1..=127).contains(&device_id) {
        return Err(RelayAuthError::InvalidDevice);
    }
    if expires_at_unix_ms == 0 {
        return Err(RelayAuthError::InvalidExpiry);
    }

    let mut transcript = Vec::with_capacity(AUTH_DOMAIN.len() + 32 + 4 + 32 + 8);
    transcript.extend_from_slice(AUTH_DOMAIN);
    transcript.extend_from_slice(&hex::decode(route_id).expect("validated lowercase hex"));
    transcript.extend_from_slice(&device_id.to_be_bytes());
    transcript.extend_from_slice(challenge);
    transcript.extend_from_slice(&expires_at_unix_ms.to_be_bytes());
    Ok(transcript)
}

/// Signs a relay challenge using the account's existing libsignal identity.
pub fn sign_auth_challenge<R: CryptoRng + Rng>(
    identity: &IdentityKeyPair,
    route_id: &str,
    device_id: u32,
    challenge: &[u8; 32],
    expires_at_unix_ms: u64,
    rng: &mut R,
) -> Result<Vec<u8>, RelayAuthError> {
    let transcript = auth_transcript(route_id, device_id, challenge, expires_at_unix_ms)?;
    identity
        .private_key()
        .calculate_signature(&transcript, rng)
        .map(|signature| signature.into_vec())
        .map_err(|_| RelayAuthError::InvalidIdentity)
}

/// Verifies a signed challenge against the registered libsignal identity key.
pub fn verify_auth_challenge(
    identity_key: &[u8],
    route_id: &str,
    device_id: u32,
    challenge: &[u8; 32],
    expires_at_unix_ms: u64,
    signature: &[u8],
) -> Result<bool, RelayAuthError> {
    if signature.len() != 64 {
        return Ok(false);
    }
    let identity =
        IdentityKey::decode(identity_key).map_err(|_| RelayAuthError::InvalidIdentity)?;
    let transcript = auth_transcript(route_id, device_id, challenge, expires_at_unix_ms)?;
    Ok(identity
        .public_key()
        .verify_signature(&transcript, signature))
}

#[cfg(test)]
mod tests {
    use super::*;
    use libsignal_protocol::IdentityKeyPair;
    use rand::{SeedableRng, rngs::StdRng};

    #[test]
    fn challenge_proof_binds_route_device_nonce_and_expiry() {
        let mut rng = StdRng::seed_from_u64(0x5055_4c53_45);
        let identity = IdentityKeyPair::generate(&mut rng);
        let route = "ab".repeat(32);
        let nonce = [7; 32];
        let expires = 1_800_000_000_000;
        let signature = sign_auth_challenge(&identity, &route, 1, &nonce, expires, &mut rng)
            .expect("sign challenge");
        let public_key = identity.identity_key().serialize();

        assert!(
            verify_auth_challenge(&public_key, &route, 1, &nonce, expires, &signature)
                .expect("verify challenge")
        );
        assert!(
            !verify_auth_challenge(
                &public_key,
                &"cd".repeat(32),
                1,
                &nonce,
                expires,
                &signature
            )
            .expect("verify changed route")
        );
        assert!(
            !verify_auth_challenge(&public_key, &route, 2, &nonce, expires, &signature)
                .expect("verify changed device")
        );
        let changed_nonce = [8; 32];
        assert!(
            !verify_auth_challenge(&public_key, &route, 1, &changed_nonce, expires, &signature)
                .expect("verify changed nonce")
        );
        assert!(
            !verify_auth_challenge(&public_key, &route, 1, &nonce, expires + 1, &signature)
                .expect("verify changed expiry")
        );
    }

    #[test]
    fn malformed_challenge_fields_and_signatures_fail_closed() {
        let mut rng = StdRng::seed_from_u64(0x5055_4c53_45);
        let identity = IdentityKeyPair::generate(&mut rng);
        assert!(matches!(
            auth_transcript("not-a-route", 1, &[0; 32], 1),
            Err(RelayAuthError::InvalidRoute)
        ));
        assert!(matches!(
            auth_transcript(&"ab".repeat(32), 0, &[0; 32], 1),
            Err(RelayAuthError::InvalidDevice)
        ));
        assert!(matches!(
            auth_transcript(&"ab".repeat(32), 1, &[0; 32], 0),
            Err(RelayAuthError::InvalidExpiry)
        ));
        assert!(
            !verify_auth_challenge(
                &identity.identity_key().serialize(),
                &"ab".repeat(32),
                1,
                &[0; 32],
                1,
                &[0; 63]
            )
            .expect("short signatures are rejected")
        );
    }
}
