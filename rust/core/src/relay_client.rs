//! Blocking relay API client for use from desktop worker threads.

use std::{
    io::Read,
    net::IpAddr,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use reqwest::{
    StatusCode, Url,
    blocking::{Client, Response},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::account::{AccountError, LocalAccount, PublicDeviceBundle};

const MAX_RESPONSE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CHALLENGE_TTL_MS: u64 = 120_000;

#[derive(Debug, thiserror::Error)]
pub enum RelayClientError {
    #[error("relay URL must use HTTPS, or HTTP on a loopback address")]
    InsecureUrl,
    #[error("relay URL is invalid")]
    InvalidUrl,
    #[error("relay request failed")]
    Http(#[from] reqwest::Error),
    #[error("relay returned an unexpected status ({0})")]
    Status(u16),
    #[error("relay response is invalid or too large")]
    InvalidResponse,
    #[error("relay route or device identifier is invalid")]
    InvalidRoute,
    #[error("system clock is invalid")]
    Clock,
    #[error("local account could not sign relay proof: {0}")]
    Account(#[from] AccountError),
}

/// A short-lived token kept only in client memory and zeroized on drop.
#[derive(Clone)]
pub struct RelaySession {
    token: Arc<Zeroizing<[u8; 32]>>,
    route_id: String,
    pub expires_at_unix_ms: u64,
}

impl RelaySession {
    fn token_hex(&self) -> String {
        hex::encode(self.token.as_ref().as_ref())
    }

    pub fn route_id(&self) -> &str {
        &self.route_id
    }
}

pub struct RelayClient {
    base_url: Url,
    client: Client,
}

impl RelayClient {
    pub fn new(base_url: &str) -> Result<Self, RelayClientError> {
        let mut base_url = Url::parse(base_url.trim()).map_err(|_| RelayClientError::InvalidUrl)?;
        if !base_url.username().is_empty()
            || base_url.password().is_some()
            || base_url.query().is_some()
            || base_url.fragment().is_some()
            || base_url.path() != "/"
        {
            return Err(RelayClientError::InvalidUrl);
        }
        let loopback_http = base_url.scheme() == "http"
            && base_url.host_str().is_some_and(|host| {
                host.eq_ignore_ascii_case("localhost")
                    || host
                        .trim_start_matches('[')
                        .trim_end_matches(']')
                        .parse::<IpAddr>()
                        .is_ok_and(|ip| ip.is_loopback())
            });
        if base_url.scheme() != "https" && !loopback_http {
            return Err(RelayClientError::InsecureUrl);
        }
        base_url.set_path("");
        let client = Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()?;
        Ok(Self { base_url, client })
    }

    /// Registers a new local identity, then authenticates it. Use `login` for
    /// accounts that have already been registered with the relay.
    pub fn register_and_login(
        &self,
        account: &LocalAccount,
    ) -> Result<RelaySession, RelayClientError> {
        let challenge = self.issue_challenge(account.hashed_usid())?;
        let signature =
            account.sign_relay_challenge(&challenge.nonce, challenge.expires_at_unix_ms)?;
        let response = self
            .client
            .post(self.endpoint("/v1/auth/register"))
            .json(&RegisterRequest {
                bundle: account.public_bundle(),
                nonce: hex::encode(challenge.nonce),
                signature: hex::encode(signature),
            })
            .send()?;
        expect_status(response, StatusCode::CREATED)?;
        self.login(account)
    }

    pub fn login(&self, account: &LocalAccount) -> Result<RelaySession, RelayClientError> {
        let challenge = self.issue_challenge(account.hashed_usid())?;
        let signature =
            account.sign_relay_challenge(&challenge.nonce, challenge.expires_at_unix_ms)?;
        let response = self
            .client
            .post(self.endpoint("/v1/auth/session"))
            .json(&SessionRequest {
                route_id: account.hashed_usid().to_owned(),
                device_id: account.public_bundle().device_id,
                nonce: hex::encode(challenge.nonce),
                signature: hex::encode(signature),
            })
            .send()?;
        let response: SessionResponse = read_json(expect_status(response, StatusCode::OK)?)?;
        let token: [u8; 32] = hex::decode(response.token)
            .map_err(|_| RelayClientError::InvalidResponse)?
            .try_into()
            .map_err(|_| RelayClientError::InvalidResponse)?;
        let now = now_ms()?;
        if response.expires_at_unix_ms <= now
            || response.expires_at_unix_ms.saturating_sub(now) > 15 * 60 * 1000
        {
            return Err(RelayClientError::InvalidResponse);
        }
        Ok(RelaySession {
            token: Arc::new(Zeroizing::new(token)),
            route_id: account.hashed_usid().to_owned(),
            expires_at_unix_ms: response.expires_at_unix_ms,
        })
    }

    pub fn publish_bundle(
        &self,
        session: &RelaySession,
        bundle: &PublicDeviceBundle,
    ) -> Result<(), RelayClientError> {
        let response = self
            .client
            .put(self.endpoint("/v1/keys/self"))
            .bearer_auth(session.token_hex())
            .json(&PublishRequest { bundle })
            .send()?;
        expect_status(response, StatusCode::NO_CONTENT)?;
        Ok(())
    }

    pub fn publish_one_time_prekeys(
        &self,
        session: &RelaySession,
        prekeys: &[crate::account::PublicOneTimePreKey],
    ) -> Result<(), RelayClientError> {
        let response = self
            .client
            .post(self.endpoint("/v1/keys/self/prekeys"))
            .bearer_auth(session.token_hex())
            .json(&PublishOneTimePreKeysRequest { prekeys })
            .send()?;
        expect_status(response, StatusCode::NO_CONTENT)?;
        Ok(())
    }

    pub fn get_bundle(
        &self,
        session: &RelaySession,
        route_id: &str,
        device_id: u32,
    ) -> Result<PublicDeviceBundle, RelayClientError> {
        validate_route_id(route_id, device_id)?;
        let response = self
            .client
            .get(self.endpoint(&format!("/v1/keys/{route_id}/{device_id}")))
            .bearer_auth(session.token_hex())
            .send()?;
        read_json(expect_status(response, StatusCode::OK)?)
    }

    /// Consumes at most one OPK on the relay and returns it with the signed
    /// bundle. Caller must verify the identity fingerprint before use.
    pub fn claim_bundle(
        &self,
        session: &RelaySession,
        route_id: &str,
        device_id: u32,
    ) -> Result<PublicDeviceBundle, RelayClientError> {
        validate_route_id(route_id, device_id)?;
        let response = self
            .client
            .post(self.endpoint(&format!("/v1/keys/{route_id}/{device_id}/claim")))
            .bearer_auth(session.token_hex())
            .send()?;
        read_json(expect_status(response, StatusCode::OK)?)
    }

    pub fn send_message(
        &self,
        session: &RelaySession,
        envelope: &crate::messaging::EncryptedEnvelope,
    ) -> Result<i64, RelayClientError> {
        validate_route_id(&envelope.recipient, envelope.recipient_device)?;
        let response = self
            .client
            .post(self.endpoint("/v1/messages"))
            .bearer_auth(session.token_hex())
            .json(&SendMessageRequest { envelope })
            .send()?;
        let response: SendMessageResponse =
            read_json(expect_status(response, StatusCode::ACCEPTED)?)?;
        if response.delivery_id <= 0 {
            return Err(RelayClientError::InvalidResponse);
        }
        Ok(response.delivery_id)
    }

    pub fn receive_messages(
        &self,
        session: &RelaySession,
    ) -> Result<Vec<RelayInboxMessage>, RelayClientError> {
        let response = self
            .client
            .get(self.endpoint("/v1/messages"))
            .bearer_auth(session.token_hex())
            .send()?;
        read_json(expect_status(response, StatusCode::OK)?)
    }

    pub fn acknowledge_message(
        &self,
        session: &RelaySession,
        delivery_id: i64,
    ) -> Result<(), RelayClientError> {
        if delivery_id <= 0 {
            return Err(RelayClientError::InvalidResponse);
        }
        let response = self
            .client
            .delete(self.endpoint(&format!("/v1/messages/{delivery_id}")))
            .bearer_auth(session.token_hex())
            .send()?;
        expect_status(response, StatusCode::NO_CONTENT)?;
        Ok(())
    }

    pub fn logout(&self, session: &RelaySession) -> Result<(), RelayClientError> {
        let response = self
            .client
            .delete(self.endpoint("/v1/auth/session"))
            .bearer_auth(session.token_hex())
            .send()?;
        expect_status(response, StatusCode::NO_CONTENT)?;
        Ok(())
    }

    pub fn renew_session(&self, session: &mut RelaySession) -> Result<(), RelayClientError> {
        let response = self
            .client
            .post(self.endpoint("/v1/auth/session/renew"))
            .bearer_auth(session.token_hex())
            .send()?;
        let response: RenewSessionResponse = read_json(expect_status(response, StatusCode::OK)?)?;
        let now = now_ms()?;
        if response.expires_at_unix_ms <= now
            || response.expires_at_unix_ms.saturating_sub(now) > 15 * 60 * 1000
        {
            return Err(RelayClientError::InvalidResponse);
        }
        session.expires_at_unix_ms = response.expires_at_unix_ms;
        Ok(())
    }

    fn issue_challenge(&self, route_id: &str) -> Result<Challenge, RelayClientError> {
        let response = self
            .client
            .post(self.endpoint("/v1/auth/challenge"))
            .json(&ChallengeRequest {
                route_id: route_id.to_owned(),
                device_id: 1,
            })
            .send()?;
        let response: ChallengeResponse = read_json(expect_status(response, StatusCode::OK)?)?;
        let nonce: [u8; 32] = hex::decode(response.nonce)
            .map_err(|_| RelayClientError::InvalidResponse)?
            .try_into()
            .map_err(|_| RelayClientError::InvalidResponse)?;
        let now = now_ms()?;
        if response.expires_at_unix_ms <= now
            || response.expires_at_unix_ms.saturating_sub(now) > MAX_CHALLENGE_TTL_MS
        {
            return Err(RelayClientError::InvalidResponse);
        }
        Ok(Challenge {
            nonce,
            expires_at_unix_ms: response.expires_at_unix_ms,
        })
    }

    fn endpoint(&self, path: &str) -> Url {
        self.base_url
            .join(path.trim_start_matches('/'))
            .expect("fixed relay endpoint path")
    }
}

struct Challenge {
    nonce: [u8; 32],
    expires_at_unix_ms: u64,
}

#[derive(Serialize)]
struct ChallengeRequest {
    route_id: String,
    device_id: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeResponse {
    nonce: String,
    expires_at_unix_ms: u64,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct RegisterRequest<'a> {
    bundle: &'a PublicDeviceBundle,
    nonce: String,
    signature: String,
}

#[derive(Serialize)]
struct SessionRequest {
    route_id: String,
    device_id: u32,
    nonce: String,
    signature: String,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct PublishRequest<'a> {
    bundle: &'a PublicDeviceBundle,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct PublishOneTimePreKeysRequest<'a> {
    prekeys: &'a [crate::account::PublicOneTimePreKey],
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionResponse {
    token: String,
    expires_at_unix_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RenewSessionResponse {
    expires_at_unix_ms: u64,
}

#[derive(Serialize)]
#[serde(deny_unknown_fields)]
struct SendMessageRequest<'a> {
    envelope: &'a crate::messaging::EncryptedEnvelope,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendMessageResponse {
    delivery_id: i64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RelayInboxMessage {
    pub delivery_id: i64,
    pub accepted_at_unix_ms: u64,
    pub sender_route: String,
    pub sender_device: u32,
    pub envelope: crate::messaging::EncryptedEnvelope,
}

fn validate_route_id(route_id: &str, device_id: u32) -> Result<(), RelayClientError> {
    if route_id.len() != 64
        || !route_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        || !(1..=127).contains(&device_id)
    {
        return Err(RelayClientError::InvalidRoute);
    }
    Ok(())
}

fn expect_status(response: Response, expected: StatusCode) -> Result<Response, RelayClientError> {
    if response.status() == expected {
        Ok(response)
    } else {
        Err(RelayClientError::Status(response.status().as_u16()))
    }
}

fn read_json<T: for<'de> Deserialize<'de>>(response: Response) -> Result<T, RelayClientError> {
    let mut bytes = Vec::new();
    response
        .take(MAX_RESPONSE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| RelayClientError::InvalidResponse)?;
    if bytes.len() as u64 > MAX_RESPONSE_BYTES {
        return Err(RelayClientError::InvalidResponse);
    }
    serde_json::from_slice(&bytes).map_err(|_| RelayClientError::InvalidResponse)
}

fn now_ms() -> Result<u64, RelayClientError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .map_err(|_| RelayClientError::Clock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_url_requires_tls_except_for_loopback_development() {
        assert!(RelayClient::new("http://127.0.0.1:3000").is_ok());
        assert!(RelayClient::new("http://[::1]:3000").is_ok());
        assert!(RelayClient::new("https://relay.example").is_ok());
        assert!(matches!(
            RelayClient::new("http://relay.example"),
            Err(RelayClientError::InsecureUrl)
        ));
        assert!(matches!(
            RelayClient::new("https://user:pass@relay.example"),
            Err(RelayClientError::InvalidUrl)
        ));
    }
}
