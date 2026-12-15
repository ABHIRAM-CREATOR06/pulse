use std::{
    collections::HashSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use pulse_core::{
    account::{PublicDeviceBundle, PublicOneTimePreKey},
    messaging::EncryptedEnvelope,
};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::{
    mailbox::{MailboxError, MailboxMessage, MailboxStore},
    relay_auth::{RelayAuthError, RelayAuthStore},
};

const MAX_DEVICE_ID: u32 = 127;
const MAX_CONCURRENT_REQUESTS: usize = 128;

#[derive(Clone)]
struct AppState {
    auth: RelayAuthStore,
    mailbox: MailboxStore,
    trusted_proxy_ips: HashSet<IpAddr>,
    request_slots: Arc<Semaphore>,
}

pub fn router(auth: RelayAuthStore, mailbox: MailboxStore) -> Router {
    router_with_trusted_proxies(auth, mailbox, HashSet::new())
}

pub fn router_with_trusted_proxies(
    auth: RelayAuthStore,
    mailbox: MailboxStore,
    trusted_proxy_ips: HashSet<IpAddr>,
) -> Router {
    let state = AppState {
        auth,
        mailbox,
        trusted_proxy_ips,
        request_slots: Arc::new(Semaphore::new(MAX_CONCURRENT_REQUESTS)),
    };
    Router::new()
        .route("/healthz", get(health))
        .route("/v1/auth/challenge", post(issue_challenge))
        .route("/v1/auth/register", post(register_device))
        .route(
            "/v1/auth/session",
            post(create_session).delete(delete_session),
        )
        .route("/v1/auth/session/renew", post(renew_session))
        .route("/v1/keys/{route_id}/{device_id}", get(get_bundle))
        .route("/v1/keys/{route_id}/{device_id}/claim", post(claim_bundle))
        .route("/v1/keys/self", put(publish_bundle))
        .route("/v1/keys/self/prekeys", post(publish_one_time_prekeys))
        .route("/v1/messages", get(receive_messages).post(send_message))
        .route(
            "/v1/messages/{delivery_id}",
            axum::routing::delete(acknowledge_message),
        )
        .layer(DefaultBodyLimit::max(512 * 1024))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_ip_rate_limit,
        ))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            enforce_concurrency_limit,
        ))
        .with_state(state)
}

const RATE_WINDOW_MS: u64 = 60_000;

async fn enforce_concurrency_limit(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let Ok(_permit) = state.request_slots.clone().try_acquire_owned() else {
        let mut response = StatusCode::SERVICE_UNAVAILABLE.into_response();
        response.headers_mut().insert(
            header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("1"),
        );
        return response;
    };
    next.run(request).await
}

fn rate_limit_policy(method: &axum::http::Method, path: &str) -> Option<(&'static str, u32)> {
    use axum::http::Method;
    if method == Method::POST {
        match path {
            "/v1/auth/challenge" => Some(("challenge", 30)),
            "/v1/auth/register" => Some(("register", 10)),
            "/v1/auth/session" => Some(("session", 30)),
            "/v1/auth/session/renew" => Some(("session-renew", 30)),
            "/v1/messages" => Some(("message-send", 120)),
            "/v1/keys/self" => Some(("signed-key-publish", 30)),
            "/v1/keys/self/prekeys" => Some(("prekey-publish", 30)),
            path if path.starts_with("/v1/keys/") && path.ends_with("/claim") => {
                Some(("prekey-claim", 120))
            }
            _ => None,
        }
    } else if method == Method::GET && path == "/v1/messages" {
        Some(("message-receive", 120))
    } else if method == Method::DELETE && path == "/v1/auth/session" {
        Some(("session-revoke", 30))
    } else if method == Method::DELETE && path.starts_with("/v1/messages/") {
        Some(("message-ack", 120))
    } else {
        None
    }
}

async fn enforce_ip_rate_limit(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    let Some((bucket, limit)) = rate_limit_policy(request.method(), request.uri().path()) else {
        return next.run(request).await;
    };
    let ip = rate_limit_ip(&request, &state.trusted_proxy_ips);
    let now = match now_ms() {
        Ok(now) => now,
        Err(error) => return error.into_response(),
    };
    let allowed = match state
        .auth
        .allow_ip_request(ip, bucket, limit, now, RATE_WINDOW_MS)
    {
        Ok(allowed) => allowed,
        Err(_) => {
            let mut response = StatusCode::SERVICE_UNAVAILABLE.into_response();
            response.headers_mut().insert(
                header::RETRY_AFTER,
                axum::http::HeaderValue::from_static("60"),
            );
            return response;
        }
    };
    if !allowed {
        let mut response = StatusCode::TOO_MANY_REQUESTS.into_response();
        response.headers_mut().insert(
            header::RETRY_AFTER,
            axum::http::HeaderValue::from_static("60"),
        );
        return response;
    }
    next.run(request).await
}

fn rate_limit_ip(request: &Request, trusted_proxy_ips: &HashSet<IpAddr>) -> IpAddr {
    let peer_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |peer| peer.0.ip());
    if !trusted_proxy_ips.contains(&peer_ip) {
        return peer_ip;
    }
    request
        .headers()
        .get("x-forwarded-for")
        .and_then(|value| value.to_str().ok())
        .filter(|value| !value.contains(','))
        .and_then(|value| value.trim().parse::<IpAddr>().ok())
        .unwrap_or(peer_ip)
}

#[derive(Serialize)]
struct HealthResponse {
    service: &'static str,
    status: &'static str,
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse {
        service: "pulse",
        status: "ok",
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChallengeRequest {
    route_id: String,
    device_id: u32,
}

#[derive(Deserialize, Serialize)]
struct ChallengeResponse {
    nonce: String,
    expires_at_unix_ms: u64,
}

async fn issue_challenge(
    State(state): State<AppState>,
    Json(request): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, ApiError> {
    let challenge = state
        .auth
        .issue_challenge(&request.route_id, request.device_id, now_ms()?)?;
    Ok(Json(ChallengeResponse {
        nonce: hex::encode(challenge.nonce),
        expires_at_unix_ms: challenge.expires_at_unix_ms,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RegisterRequest {
    bundle: PublicDeviceBundle,
    nonce: String,
    signature: String,
}

async fn register_device(
    State(state): State<AppState>,
    Json(request): Json<RegisterRequest>,
) -> Result<StatusCode, ApiError> {
    let nonce = decode_nonce(&request.nonce)?;
    let signature = decode_signature(&request.signature)?;
    let route_id = request.bundle.hashed_usid.clone();
    state
        .auth
        .register_device(&route_id, &request.bundle, &nonce, &signature, now_ms()?)?;
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionRequest {
    route_id: String,
    device_id: u32,
    nonce: String,
    signature: String,
}

#[derive(Deserialize, Serialize)]
struct SessionResponse {
    token: String,
    expires_at_unix_ms: u64,
}

#[derive(Deserialize, Serialize)]
struct RenewSessionResponse {
    expires_at_unix_ms: u64,
}

async fn create_session(
    State(state): State<AppState>,
    Json(request): Json<SessionRequest>,
) -> Result<Json<SessionResponse>, ApiError> {
    let nonce = decode_nonce(&request.nonce)?;
    let signature = decode_signature(&request.signature)?;
    let session = state.auth.create_session(
        &request.route_id,
        request.device_id,
        &nonce,
        &signature,
        now_ms()?,
    )?;
    Ok(Json(SessionResponse {
        token: hex::encode(session.token),
        expires_at_unix_ms: session.expires_at_unix_ms,
    }))
}

async fn delete_session(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<StatusCode, ApiError> {
    let (token, _) = authenticated(&state.auth, &headers)?;
    state.auth.revoke(&token)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn renew_session(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<RenewSessionResponse>, ApiError> {
    let (token, _) = authenticated(&state.auth, &headers)?;
    let expires_at_unix_ms = state.auth.renew_session(&token, now_ms()?)?;
    Ok(Json(RenewSessionResponse { expires_at_unix_ms }))
}

async fn get_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((route_id, device_id)): Path<(String, u32)>,
) -> Result<Json<PublicDeviceBundle>, ApiError> {
    authenticated(&state.auth, &headers)?;
    if device_id == 0 || device_id > MAX_DEVICE_ID {
        return Err(ApiError::Auth(RelayAuthError::InvalidRequest));
    }
    let bundle = state
        .auth
        .public_bundle(&route_id, device_id)?
        .ok_or(ApiError::Auth(RelayAuthError::UnknownDevice))?;
    Ok(Json(bundle))
}

async fn claim_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((route_id, device_id)): Path<(String, u32)>,
) -> Result<Json<PublicDeviceBundle>, ApiError> {
    authenticated(&state.auth, &headers)?;
    let bundle = state
        .auth
        .claim_public_bundle(&route_id, device_id)?
        .ok_or(ApiError::Auth(RelayAuthError::UnknownDevice))?;
    Ok(Json(bundle))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishRequest {
    bundle: PublicDeviceBundle,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishOneTimePreKeysRequest {
    prekeys: Vec<PublicOneTimePreKey>,
}

async fn publish_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<PublishRequest>,
) -> Result<StatusCode, ApiError> {
    let (_, principal) = authenticated(&state.auth, &headers)?;
    state
        .auth
        .publish_bundle(&principal.route_id, principal.device_id, &request.bundle)?;
    Ok(StatusCode::NO_CONTENT)
}

async fn publish_one_time_prekeys(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<PublishOneTimePreKeysRequest>,
) -> Result<StatusCode, ApiError> {
    let (_, principal) = authenticated(&state.auth, &headers)?;
    state.auth.publish_one_time_prekeys(
        &principal.route_id,
        principal.device_id,
        &request.prekeys,
    )?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SendMessageRequest {
    envelope: EncryptedEnvelope,
}

#[derive(Deserialize, Serialize)]
struct SendMessageResponse {
    delivery_id: i64,
}

async fn send_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<SendMessageRequest>,
) -> Result<(StatusCode, Json<SendMessageResponse>), ApiError> {
    let (_, principal) = authenticated(&state.auth, &headers)?;
    if state
        .auth
        .public_bundle(
            &request.envelope.recipient,
            request.envelope.recipient_device,
        )?
        .is_none()
    {
        return Err(ApiError::Auth(RelayAuthError::UnknownDevice));
    }
    let delivery_id = state.mailbox.enqueue(
        &principal.route_id,
        principal.device_id,
        &request.envelope,
        now_ms()?,
    )?;
    Ok((
        StatusCode::ACCEPTED,
        Json(SendMessageResponse { delivery_id }),
    ))
}

async fn receive_messages(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Result<Json<Vec<MailboxMessage>>, ApiError> {
    let (_, principal) = authenticated(&state.auth, &headers)?;
    Ok(Json(state.mailbox.receive(
        &principal.route_id,
        principal.device_id,
        now_ms()?,
    )?))
}

async fn acknowledge_message(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(delivery_id): Path<i64>,
) -> Result<StatusCode, ApiError> {
    let (_, principal) = authenticated(&state.auth, &headers)?;
    state
        .mailbox
        .acknowledge(&principal.route_id, principal.device_id, delivery_id)?;
    Ok(StatusCode::NO_CONTENT)
}

fn authenticated(
    auth: &RelayAuthStore,
    headers: &HeaderMap,
) -> Result<([u8; 32], crate::relay_auth::RelayPrincipal), ApiError> {
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(ApiError::Auth(RelayAuthError::InvalidProof))?;
    let bytes = hex::decode(value).map_err(|_| ApiError::Auth(RelayAuthError::InvalidProof))?;
    let token: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ApiError::Auth(RelayAuthError::InvalidProof))?;
    let principal = auth.authorize(&token, now_ms()?)?;
    Ok((token, principal))
}

fn decode_nonce(value: &str) -> Result<[u8; 32], ApiError> {
    let bytes = hex::decode(value).map_err(|_| ApiError::Auth(RelayAuthError::InvalidRequest))?;
    bytes
        .try_into()
        .map_err(|_| ApiError::Auth(RelayAuthError::InvalidRequest))
}

fn decode_signature(value: &str) -> Result<Vec<u8>, ApiError> {
    // Malformed and wrong-length proofs still reach the store so their nonce
    // is consumed atomically before proof verification fails.
    Ok(hex::decode(value).unwrap_or_default())
}

fn now_ms() -> Result<u64, ApiError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .map_err(|_| ApiError::Auth(RelayAuthError::Clock))
}

enum ApiError {
    Auth(RelayAuthError),
    Mailbox(MailboxError),
}

impl From<RelayAuthError> for ApiError {
    fn from(error: RelayAuthError) -> Self {
        Self::Auth(error)
    }
}

impl From<MailboxError> for ApiError {
    fn from(error: MailboxError) -> Self {
        Self::Mailbox(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::Auth(RelayAuthError::InvalidRequest) => {
                (StatusCode::BAD_REQUEST, "invalid request")
            }
            Self::Auth(RelayAuthError::RateLimited) => {
                (StatusCode::TOO_MANY_REQUESTS, "try again later")
            }
            Self::Auth(RelayAuthError::KeyDirectory(
                crate::key_directory::KeyDirectoryError::InvalidRouteId
                | crate::key_directory::KeyDirectoryError::InvalidDeviceId
                | crate::key_directory::KeyDirectoryError::InvalidRegistrationId
                | crate::key_directory::KeyDirectoryError::InvalidBundle,
            )) => (StatusCode::BAD_REQUEST, "invalid request"),
            Self::Auth(RelayAuthError::KeyDirectory(
                crate::key_directory::KeyDirectoryError::IdentityChanged
                | crate::key_directory::KeyDirectoryError::ReusedPreKey,
            )) => (StatusCode::CONFLICT, "device key state conflict"),
            Self::Auth(
                RelayAuthError::InvalidChallenge
                | RelayAuthError::UnknownDevice
                | RelayAuthError::InvalidProof,
            ) => (StatusCode::UNAUTHORIZED, "authentication failed"),
            Self::Mailbox(MailboxError::InvalidEnvelope | MailboxError::InvalidRecipient) => {
                (StatusCode::BAD_REQUEST, "invalid message")
            }
            Self::Mailbox(MailboxError::Full) => {
                (StatusCode::TOO_MANY_REQUESTS, "relay queue limit reached")
            }
            Self::Mailbox(MailboxError::IdempotencyConflict) => {
                (StatusCode::CONFLICT, "message ID conflict")
            }
            Self::Auth(
                RelayAuthError::Clock
                | RelayAuthError::Random
                | RelayAuthError::Database(_)
                | RelayAuthError::KeyDirectory(_),
            )
            | Self::Mailbox(MailboxError::Database(_) | MailboxError::InvalidStoredMessage) => {
                (StatusCode::INTERNAL_SERVER_ERROR, "relay operation failed")
            }
        };
        (status, Json(ErrorResponse { error: message })).into_response()
    }
}

#[derive(Serialize)]
struct ErrorResponse {
    error: &'static str,
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::Request};
    use libsignal_protocol::{IdentityKeyPair, KeyPair, kem};
    use pulse_core::{
        account::{LocalAccount, PublicOneTimePreKey, PublicSignedKey},
        relay_auth::sign_auth_challenge,
    };
    use rand::{SeedableRng, rngs::StdRng};
    use tower::ServiceExt;

    #[test]
    fn ip_rate_limiter_isolates_buckets_and_resets_after_one_minute() {
        let directory = tempfile::tempdir().expect("temporary rate-limit database");
        let database = directory.path().join("relay.sqlite3");
        let store = RelayAuthStore::open(&database).expect("open rate-limit store");
        let ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(
            store
                .allow_ip_request(ip, "challenge", 2, 1_000, RATE_WINDOW_MS)
                .unwrap()
        );
        let shared_store = RelayAuthStore::open(&database).expect("open shared rate-limit store");
        assert!(
            shared_store
                .allow_ip_request(ip, "challenge", 2, 1_001, RATE_WINDOW_MS)
                .unwrap()
        );
        assert!(
            !store
                .allow_ip_request(ip, "challenge", 2, 1_002, RATE_WINDOW_MS)
                .unwrap()
        );
        assert!(
            store
                .allow_ip_request(ip, "registration", 2, 1_002, RATE_WINDOW_MS)
                .unwrap()
        );
        assert!(
            store
                .allow_ip_request(
                    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
                    "challenge",
                    2,
                    1_002,
                    RATE_WINDOW_MS
                )
                .unwrap()
        );
        drop(shared_store);
        drop(store);

        let store = RelayAuthStore::open(&database).expect("reopen rate-limit store");
        assert!(
            !store
                .allow_ip_request(ip, "challenge", 2, 1_003, RATE_WINDOW_MS)
                .unwrap()
        );
        assert!(
            store
                .allow_ip_request(ip, "challenge", 2, 61_000, RATE_WINDOW_MS)
                .unwrap()
        );
    }

    #[test]
    fn forwarded_ip_is_used_only_for_configured_single_hop_proxies() {
        let proxy_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let spoofed_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let trusted = HashSet::from([proxy_ip]);

        let mut trusted_request = Request::builder()
            .header("x-forwarded-for", client_ip.to_string())
            .body(axum::body::Body::empty())
            .unwrap();
        trusted_request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(proxy_ip, 3000)));
        assert_eq!(rate_limit_ip(&trusted_request, &trusted), client_ip);

        let mut untrusted_request = Request::builder()
            .header("x-forwarded-for", spoofed_ip.to_string())
            .body(axum::body::Body::empty())
            .unwrap();
        untrusted_request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8)),
                3000,
            )));
        assert_eq!(
            rate_limit_ip(&untrusted_request, &trusted),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8))
        );

        let mut chained_request = Request::builder()
            .header("x-forwarded-for", format!("{client_ip}, {spoofed_ip}"))
            .body(axum::body::Body::empty())
            .unwrap();
        chained_request
            .extensions_mut()
            .insert(ConnectInfo(SocketAddr::new(proxy_ip, 3000)));
        assert_eq!(rate_limit_ip(&chained_request, &trusted), proxy_ip);
    }

    #[tokio::test]
    async fn rejects_unknown_ciphertext_message_types() {
        let directory = tempfile::tempdir().expect("temporary relay database");
        let auth =
            RelayAuthStore::open(directory.path().join("relay.sqlite3")).expect("open relay auth");
        let mailbox =
            MailboxStore::open(directory.path().join("relay.sqlite3")).expect("open mailbox");
        let app = router(auth, mailbox);
        let response = app
            .oneshot(json_request(
                "POST",
                "/v1/messages",
                serde_json::json!({
                    "envelope": {
                        "v": 1,
                        "id": "01010101010101010101010101010101",
                        "recipient": "aa".repeat(32),
                        "recipientDevice": 1,
                        "kind": "unknown",
                        "ciphertext": "AQI="
                    }
                }),
            ))
            .await
            .expect("reject malformed ciphertext type");
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }

    #[tokio::test]
    async fn http_rate_limit_returns_retry_after_when_challenge_quota_is_exceeded() {
        let directory = tempfile::tempdir().expect("temporary relay database");
        let auth =
            RelayAuthStore::open(directory.path().join("relay.sqlite3")).expect("open relay auth");
        let mailbox =
            MailboxStore::open(directory.path().join("relay.sqlite3")).expect("open mailbox");
        let app = router(auth, mailbox);
        for _ in 0..30 {
            let _ = app
                .clone()
                .oneshot(json_request(
                    "POST",
                    "/v1/auth/challenge",
                    serde_json::json!({}),
                ))
                .await
                .expect("process request before quota");
        }
        let response = app
            .oneshot(json_request(
                "POST",
                "/v1/auth/challenge",
                serde_json::json!({}),
            ))
            .await
            .expect("reject request above quota");
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()[header::RETRY_AFTER], "60");
    }

    #[tokio::test]
    async fn relay_http_registration_login_and_opk_claim_work() {
        let directory = tempfile::tempdir().expect("temporary relay database");
        let auth =
            RelayAuthStore::open(directory.path().join("relay.sqlite3")).expect("open relay state");
        let mailbox =
            MailboxStore::open(directory.path().join("relay.sqlite3")).expect("open relay mailbox");
        let app = router(auth, mailbox);
        let route_id = "91".repeat(32);
        let mut rng = StdRng::seed_from_u64(0x5055_4c53_45);
        let identity = IdentityKeyPair::generate(&mut rng);
        let ec_key = KeyPair::generate(&mut rng);
        let kyber_key = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
        let ec_signature = identity
            .private_key()
            .calculate_signature(&ec_key.public_key.serialize(), &mut rng)
            .expect("sign EC pre-key");
        let kyber_signature = identity
            .private_key()
            .calculate_signature(&kyber_key.public_key.serialize(), &mut rng)
            .expect("sign Kyber pre-key");
        let one_time_key = KeyPair::generate(&mut rng);
        let bundle = PublicDeviceBundle {
            version: 1,
            hashed_usid: route_id.clone(),
            device_id: 1,
            registration_id: 19,
            identity_key: identity.identity_key().serialize().to_vec(),
            signed_pre_key: PublicSignedKey {
                id: 1,
                public_key: ec_key.public_key.serialize().to_vec(),
                signature: ec_signature.to_vec(),
            },
            kyber_pre_key: PublicSignedKey {
                id: 1,
                public_key: kyber_key.public_key.serialize().to_vec(),
                signature: kyber_signature.to_vec(),
            },
            one_time_pre_keys: vec![PublicOneTimePreKey {
                id: 7,
                public_key: one_time_key.public_key.serialize().to_vec(),
            }],
        };

        let response = app
            .clone()
            .oneshot(json_request(
                "POST",
                "/v1/auth/challenge",
                serde_json::json!({ "route_id": route_id, "device_id": 1 }),
            ))
            .await
            .expect("issue registration challenge");
        assert_eq!(response.status(), StatusCode::OK);
        let challenge: ChallengeResponse = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("read registration challenge"),
        )
        .expect("parse registration challenge");
        let nonce: [u8; 32] = hex::decode(&challenge.nonce)
            .expect("hex nonce")
            .try_into()
            .expect("32-byte nonce");
        let signature = sign_auth_challenge(
            &identity,
            &route_id,
            1,
            &nonce,
            challenge.expires_at_unix_ms,
            &mut rng,
        )
        .expect("sign registration proof");
        let response = app
            .clone()
            .oneshot(json_request(
                "POST",
                "/v1/auth/register",
                serde_json::json!({
                    "bundle": bundle.clone(),
                    "nonce": challenge.nonce,
                    "signature": hex::encode(signature),
                }),
            ))
            .await
            .expect("register device");
        assert_eq!(response.status(), StatusCode::CREATED);

        let response = app
            .clone()
            .oneshot(json_request(
                "POST",
                "/v1/auth/challenge",
                serde_json::json!({ "route_id": route_id, "device_id": 1 }),
            ))
            .await
            .expect("issue login challenge");
        let challenge: ChallengeResponse = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("read login challenge"),
        )
        .expect("parse login challenge");
        let nonce: [u8; 32] = hex::decode(&challenge.nonce)
            .expect("hex nonce")
            .try_into()
            .expect("32-byte nonce");
        let signature = sign_auth_challenge(
            &identity,
            &route_id,
            1,
            &nonce,
            challenge.expires_at_unix_ms,
            &mut rng,
        )
        .expect("sign login proof");
        let response = app
            .clone()
            .oneshot(json_request(
                "POST",
                "/v1/auth/session",
                serde_json::json!({
                    "route_id": route_id,
                    "device_id": 1,
                    "nonce": challenge.nonce,
                    "signature": hex::encode(signature),
                }),
            ))
            .await
            .expect("create bearer session");
        assert_eq!(response.status(), StatusCode::OK);
        let session: SessionResponse = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("read bearer token"),
        )
        .expect("parse bearer token");
        let response = app
            .clone()
            .oneshot(bearer_request(
                "POST",
                "/v1/auth/session/renew",
                &session.token,
            ))
            .await
            .expect("renew bearer session");
        assert_eq!(response.status(), StatusCode::OK);
        let renewed: RenewSessionResponse = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("read renewed session"),
        )
        .expect("parse renewed session");
        assert!(renewed.expires_at_unix_ms > session.expires_at_unix_ms);

        let response = app
            .clone()
            .oneshot(bearer_request(
                "GET",
                &format!("/v1/keys/{route_id}/1"),
                &session.token,
            ))
            .await
            .expect("read authenticated bundle");
        assert_eq!(response.status(), StatusCode::OK);
        let published: PublicDeviceBundle = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("read public bundle"),
        )
        .expect("parse public bundle");
        assert!(published.one_time_pre_keys.is_empty());

        let response = app
            .clone()
            .oneshot(json_bearer_request(
                "PUT",
                "/v1/keys/self",
                &session.token,
                serde_json::json!({ "bundle": bundle }),
            ))
            .await
            .expect("refresh authenticated bundle");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let response = app
            .clone()
            .oneshot(bearer_request(
                "POST",
                &format!("/v1/keys/{route_id}/1/claim"),
                &session.token,
            ))
            .await
            .expect("claim pre-key");
        assert_eq!(response.status(), StatusCode::OK);
        let claimed: PublicDeviceBundle = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("read claimed bundle"),
        )
        .expect("parse claimed bundle");
        assert_eq!(claimed.one_time_pre_keys.len(), 1);
        assert_eq!(claimed.one_time_pre_keys[0].id, 7);

        let appended_pair = KeyPair::generate(&mut rng);
        let appended_prekey = PublicOneTimePreKey {
            id: 8,
            public_key: appended_pair.public_key.serialize().to_vec(),
        };
        let append_prekey_request = || {
            json_bearer_request(
                "POST",
                "/v1/keys/self/prekeys",
                &session.token,
                serde_json::json!({ "prekeys": [appended_prekey.clone()] }),
            )
        };
        let response = app
            .clone()
            .oneshot(append_prekey_request())
            .await
            .expect("publish fresh authenticated one-time pre-key");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let response = app
            .clone()
            .oneshot(append_prekey_request())
            .await
            .expect("retry one-time pre-key publication");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let response = app
            .clone()
            .oneshot(bearer_request(
                "POST",
                &format!("/v1/keys/{route_id}/1/claim"),
                &session.token,
            ))
            .await
            .expect("claim appended one-time pre-key");
        let replenished: PublicDeviceBundle = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("read appended pre-key claim"),
        )
        .expect("parse appended pre-key claim");
        assert_eq!(replenished.one_time_pre_keys.len(), 1);
        assert_eq!(replenished.one_time_pre_keys[0].id, 8);

        let send_request = || {
            json_bearer_request(
                "POST",
                "/v1/messages",
                &session.token,
                serde_json::json!({
                    "envelope": {
                        "v": 1,
                        "id": "ab".repeat(16),
                        "recipient": route_id,
                        "recipientDevice": 1,
                        "kind": "signal",
                        "ciphertext": "AQI="
                    }
                }),
            )
        };
        let response = app
            .clone()
            .oneshot(send_request())
            .await
            .expect("submit authenticated ciphertext");
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let delivery: SendMessageResponse = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("read delivery receipt"),
        )
        .expect("parse delivery receipt");

        let response = app
            .clone()
            .oneshot(send_request())
            .await
            .expect("retry identical ciphertext");
        let retry: SendMessageResponse = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("read retry receipt"),
        )
        .expect("parse retry receipt");
        assert_eq!(retry.delivery_id, delivery.delivery_id);

        let response = app
            .clone()
            .oneshot(bearer_request("GET", "/v1/messages", &session.token))
            .await
            .expect("read authenticated inbox");
        assert_eq!(response.status(), StatusCode::OK);
        let messages: Vec<MailboxMessage> = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("read inbox payload"),
        )
        .expect("parse inbox");
        assert_eq!(messages.len(), 1);
        assert_eq!(messages[0].delivery_id, delivery.delivery_id);
        assert_eq!(messages[0].sender_route, route_id);

        let response = app
            .clone()
            .oneshot(bearer_request(
                "DELETE",
                &format!("/v1/messages/{}", delivery.delivery_id),
                &session.token,
            ))
            .await
            .expect("acknowledge inbox row");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let response = app
            .clone()
            .oneshot(bearer_request("DELETE", "/v1/auth/session", &session.token))
            .await
            .expect("revoke bearer token");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let response = app
            .oneshot(bearer_request(
                "GET",
                &format!("/v1/keys/{route_id}/1"),
                &session.token,
            ))
            .await
            .expect("reject revoked bearer token");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn two_clients_exchange_encrypted_messages_through_authenticated_mailbox() {
        let directory = tempfile::tempdir().expect("temporary integration data");
        let alice_usid = "12".repeat(32);
        let bob_usid = "34".repeat(32);
        let alice = LocalAccount::create_with_test_key(
            &directory.path().join("alice"),
            &alice_usid,
            [0xA1; 32],
        )
        .expect("create Alice test account");
        let bob = LocalAccount::create_with_test_key(
            &directory.path().join("bob"),
            &bob_usid,
            [0xB2; 32],
        )
        .expect("create Bob test account");

        let auth =
            RelayAuthStore::open(directory.path().join("relay.sqlite3")).expect("open relay auth");
        let mailbox =
            MailboxStore::open(directory.path().join("relay.sqlite3")).expect("open relay mailbox");
        let app = router(auth, mailbox);
        let alice_token = register_and_login(&app, &alice).await;
        let bob_token = register_and_login(&app, &bob).await;

        let alice_fingerprint = alice
            .contact_safety_number(&bob_usid, 1, &bob.public_bundle().identity_key)
            .expect("calculate Alice's Bob fingerprint");
        alice
            .trust_contact(
                "Bob",
                &bob_usid,
                1,
                &bob.public_bundle().identity_key,
                &alice_fingerprint,
            )
            .expect("trust Bob in Alice's vault");
        let bob_fingerprint = bob
            .contact_safety_number(&alice_usid, 1, &alice.public_bundle().identity_key)
            .expect("calculate Bob's Alice fingerprint");
        bob.trust_contact(
            "Alice",
            &alice_usid,
            1,
            &alice.public_bundle().identity_key,
            &bob_fingerprint,
        )
        .expect("trust Alice in Bob's vault");

        let response = app
            .clone()
            .oneshot(bearer_request(
                "POST",
                &format!("/v1/keys/{}/1/claim", bob.hashed_usid()),
                &alice_token,
            ))
            .await
            .expect("claim Bob's pre-key bundle");
        assert_eq!(response.status(), StatusCode::OK);
        let bob_bundle: PublicDeviceBundle = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("read Bob's pre-key bundle"),
        )
        .expect("parse Bob's pre-key bundle");
        alice
            .initiate_session(&bob_usid, &bob_bundle)
            .expect("establish Alice-to-Bob post-quantum session");

        let first_envelope = alice
            .encrypt_for(&bob_usid, 1, b"hello Bob")
            .expect("encrypt first message");
        let response = app
            .clone()
            .oneshot(json_bearer_request(
                "POST",
                "/v1/messages",
                &alice_token,
                serde_json::json!({ "envelope": first_envelope }),
            ))
            .await
            .expect("send Alice's ciphertext");
        assert_eq!(response.status(), StatusCode::ACCEPTED);

        let response = app
            .clone()
            .oneshot(bearer_request("GET", "/v1/messages", &bob_token))
            .await
            .expect("read Bob's inbox");
        let mut bob_inbox: Vec<MailboxMessage> = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("read Bob's mailbox response"),
        )
        .expect("parse Bob's inbox");
        assert_eq!(bob_inbox.len(), 1);
        assert_eq!(bob_inbox[0].sender_route, alice.hashed_usid());
        let first = bob_inbox.remove(0);
        assert_eq!(
            bob.decrypt_from(&alice_usid, &first.envelope)
                .expect("decrypt Alice's first message"),
            b"hello Bob"
        );
        drop(bob);
        let bob =
            LocalAccount::open_with_test_key(&directory.path().join("bob"), &bob_usid, [0xB2; 32])
                .expect("recover Bob's account after a client restart");
        let response = app
            .clone()
            .oneshot(bearer_request("GET", "/v1/messages", &bob_token))
            .await
            .expect("retry Bob's inbox after the acknowledgement was lost");
        let repeated_inbox: Vec<MailboxMessage> = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("read retried Bob's mailbox response"),
        )
        .expect("parse retried Bob's inbox");
        assert_eq!(repeated_inbox.len(), 1);
        assert!(matches!(
            bob.decrypt_from(&alice_usid, &repeated_inbox[0].envelope),
            Err(pulse_core::account::AccountError::ReplayedMessage)
        ));
        let response = app
            .clone()
            .oneshot(bearer_request(
                "DELETE",
                &format!("/v1/messages/{}", repeated_inbox[0].delivery_id),
                &bob_token,
            ))
            .await
            .expect("acknowledge Alice's message");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);

        let reply = bob
            .encrypt_for(&alice_usid, 1, b"hello Alice")
            .expect("encrypt reply");
        let response = app
            .clone()
            .oneshot(json_bearer_request(
                "POST",
                "/v1/messages",
                &bob_token,
                serde_json::json!({ "envelope": reply }),
            ))
            .await
            .expect("send Bob's ciphertext");
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let response = app
            .clone()
            .oneshot(bearer_request("GET", "/v1/messages", &alice_token))
            .await
            .expect("read Alice's inbox");
        let mut alice_inbox: Vec<MailboxMessage> = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("read Alice's mailbox response"),
        )
        .expect("parse Alice's inbox");
        assert_eq!(alice_inbox.len(), 1);
        let reply = alice_inbox.remove(0);
        assert_eq!(
            alice
                .decrypt_from(&bob_usid, &reply.envelope)
                .expect("decrypt Bob's reply"),
            b"hello Alice"
        );
        let response = app
            .oneshot(bearer_request(
                "DELETE",
                &format!("/v1/messages/{}", reply.delivery_id),
                &alice_token,
            ))
            .await
            .expect("acknowledge Bob's reply");
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    async fn register_and_login(app: &Router, account: &LocalAccount) -> String {
        let route_id = account.hashed_usid();
        let registration_challenge = app
            .clone()
            .oneshot(json_request(
                "POST",
                "/v1/auth/challenge",
                serde_json::json!({ "route_id": route_id, "device_id": 1 }),
            ))
            .await
            .expect("request registration challenge");
        let registration_challenge: ChallengeResponse = serde_json::from_slice(
            &to_bytes(registration_challenge.into_body(), 32 * 1024)
                .await
                .expect("read registration challenge"),
        )
        .expect("parse registration challenge");
        let nonce: [u8; 32] = hex::decode(&registration_challenge.nonce)
            .expect("decode registration nonce")
            .try_into()
            .expect("registration nonce length");
        let signature = account
            .sign_relay_challenge(&nonce, registration_challenge.expires_at_unix_ms)
            .expect("sign registration challenge");
        let response = app
            .clone()
            .oneshot(json_request(
                "POST",
                "/v1/auth/register",
                serde_json::json!({
                    "bundle": account.public_bundle(),
                    "nonce": registration_challenge.nonce,
                    "signature": hex::encode(signature),
                }),
            ))
            .await
            .expect("register device");
        assert_eq!(response.status(), StatusCode::CREATED);

        let login_challenge = app
            .clone()
            .oneshot(json_request(
                "POST",
                "/v1/auth/challenge",
                serde_json::json!({ "route_id": route_id, "device_id": 1 }),
            ))
            .await
            .expect("request login challenge");
        let login_challenge: ChallengeResponse = serde_json::from_slice(
            &to_bytes(login_challenge.into_body(), 32 * 1024)
                .await
                .expect("read login challenge"),
        )
        .expect("parse login challenge");
        let nonce: [u8; 32] = hex::decode(&login_challenge.nonce)
            .expect("decode login nonce")
            .try_into()
            .expect("login nonce length");
        let signature = account
            .sign_relay_challenge(&nonce, login_challenge.expires_at_unix_ms)
            .expect("sign login challenge");
        let response = app
            .clone()
            .oneshot(json_request(
                "POST",
                "/v1/auth/session",
                serde_json::json!({
                    "route_id": route_id,
                    "device_id": 1,
                    "nonce": login_challenge.nonce,
                    "signature": hex::encode(signature),
                }),
            ))
            .await
            .expect("create bearer session");
        assert_eq!(response.status(), StatusCode::OK);
        let session: SessionResponse = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("read bearer session"),
        )
        .expect("parse bearer session");
        session.token
    }

    fn json_request(method: &str, uri: &str, body: serde_json::Value) -> Request<axum::body::Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .expect("build JSON request")
    }

    fn bearer_request(method: &str, uri: &str, token: &str) -> Request<axum::body::Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .expect("build authenticated request")
    }

    fn json_bearer_request(
        method: &str,
        uri: &str,
        token: &str,
        body: serde_json::Value,
    ) -> Request<axum::body::Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header(header::AUTHORIZATION, format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .expect("build authenticated JSON request")
    }
}
