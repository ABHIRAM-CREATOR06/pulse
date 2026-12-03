//! Maps private relay route identifiers to libsignal's UUID service IDs.
//!
//! The derived UUID is local protocol state only. Relay routes continue to use
//! the 256-bit `hashedUsid` and never receive this identifier.

use libsignal_protocol::{DeviceId, ProtocolAddress, ServiceId};
use sha2::{Digest, Sha256};

/// Hashes the private USID string into the canonical relay route identifier.
pub fn hashed_usid(usid: &str) -> String {
    hex::encode(Sha256::digest(usid.as_bytes()))
}

#[derive(Debug, thiserror::Error)]
pub enum AddressError {
    #[error("relay route identifier must be 64 lowercase hexadecimal characters")]
    InvalidRouteId,
    #[error("libsignal device identifier must be between 1 and 127")]
    InvalidDeviceId,
}

/// Derives a stable RFC 9562 UUIDv8 ACI from a canonical 256-bit relay route.
/// The route and derived service ID must both remain bound to the same local
/// account; neither value authenticates a peer by itself.
pub fn protocol_address(
    hashed_usid: &str,
    device_id: u32,
) -> Result<ProtocolAddress, AddressError> {
    if hashed_usid.len() != 64
        || !hashed_usid
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(AddressError::InvalidRouteId);
    }
    if !(1..=127).contains(&device_id) {
        return Err(AddressError::InvalidDeviceId);
    }

    let mut digest = Sha256::new();
    digest.update(b"pulse-internal-aci-v1\0");
    digest.update(hex::decode(hashed_usid).map_err(|_| AddressError::InvalidRouteId)?);
    let digest = digest.finalize();
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&digest[..16]);
    uuid[6] = (uuid[6] & 0x0f) | 0x80;
    uuid[8] = (uuid[8] & 0x3f) | 0x80;
    let service_id = format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        uuid[0],
        uuid[1],
        uuid[2],
        uuid[3],
        uuid[4],
        uuid[5],
        uuid[6],
        uuid[7],
        uuid[8],
        uuid[9],
        uuid[10],
        uuid[11],
        uuid[12],
        uuid[13],
        uuid[14],
        uuid[15]
    );
    let service_id =
        ServiceId::parse_from_service_id_string(&service_id).ok_or(AddressError::InvalidRouteId)?;
    let device = DeviceId::new(u8::try_from(device_id).map_err(|_| AddressError::InvalidDeviceId)?)
        .map_err(|_| AddressError::InvalidDeviceId)?;
    Ok(service_id.to_protocol_address(device))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_is_stable_valid_and_route_private() {
        let route = "01".repeat(32);
        let first = protocol_address(&route, 1).expect("valid route mapping");
        let again = protocol_address(&route, 1).expect("same route mapping");
        assert_eq!(first, again);
        assert_ne!(first.name(), route);
        assert!(ServiceId::parse_from_service_id_string(first.name()).is_some());
        assert_eq!(u8::from(first.device_id()), 1);
    }

    #[test]
    fn route_and_device_changes_do_not_alias() {
        let route = "01".repeat(32);
        let other_route = "02".repeat(32);
        let first = protocol_address(&route, 1).expect("first address");
        let second = protocol_address(&other_route, 1).expect("second route");
        let second_device = protocol_address(&route, 2).expect("second device");
        assert_ne!(first.name(), second.name());
        assert_eq!(first.name(), second_device.name());
        assert_ne!(first.device_id(), second_device.device_id());
    }

    #[test]
    fn generated_routes_have_distinct_service_ids() {
        let mut names = std::collections::HashSet::with_capacity(1024);
        for index in 0u32..1024 {
            let route = format!("{index:064x}");
            let address = protocol_address(&route, 1).expect("generated route maps");
            assert!(names.insert(address.name().to_owned()));
        }
    }

    #[test]
    fn invalid_routes_and_devices_are_rejected() {
        assert!(matches!(
            protocol_address("not-a-hash", 1),
            Err(AddressError::InvalidRouteId)
        ));
        assert!(matches!(
            protocol_address(&"A1".repeat(32), 1),
            Err(AddressError::InvalidRouteId)
        ));
        assert!(matches!(
            protocol_address(&"01".repeat(32), 0),
            Err(AddressError::InvalidDeviceId)
        ));
    }

    #[test]
    fn private_usid_maps_to_stable_lowercase_route_hash() {
        let route = hashed_usid("private-user-id");
        assert_eq!(route.len(), 64);
        assert!(
            route
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        assert_eq!(route, hashed_usid("private-user-id"));
    }
}
