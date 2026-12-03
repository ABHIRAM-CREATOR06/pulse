//! Blocking relay API client for use from desktop worker threads.

use std::{
    io::Read,
    net::IpAddr,
    time::{SystemTime, UNIX_EPOCH},
};

use reqwest::{
    StatusCode, Url,
    blocking::{Client, Response},
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::account::{AccountError, LocalAccount, PublicDeviceBundle};

const MAX_RESPONSE_BYTES: u64 = 512 * 1024;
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
    #[error("system clock is invalid")]
    Clock,
    #[error("local account could not sign relay proof: {0}")]
    Account(#[from] AccountError),
}

/// A short-lived token kept only in client memory and zeroized on drop.
pub struct RelaySession {
    token: Zeroizing<[u8; 32]>,
    pub expires_at_unix_ms: u64,
}

impl RelaySession {
    fn token_hex(&self) -> String {
        hex::encode(self.token.as_ref())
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
            token: Zeroizing::new(token),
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

    pub fn get_bundle(
        &self,
        session: &RelaySession,
        route_id: &str,
        device_id: u32,
    ) -> Result<PublicDeviceBundle, RelayClientError> {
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
        let response = self
            .client
            .post(self.endpoint(&format!("/v1/keys/{route_id}/{device_id}/claim")))
            .bearer_auth(session.token_hex())
            .send()?;
        read_json(expect_status(response, StatusCode::OK)?)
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionResponse {
    token: String,
    expires_at_unix_ms: u64,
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
