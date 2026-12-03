use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, Path, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    response::{IntoResponse, Response},
    routing::{get, post, put},
};
use pulse_core::account::PublicDeviceBundle;
use serde::{Deserialize, Serialize};

use crate::relay_auth::{RelayAuthError, RelayAuthStore};

const MAX_DEVICE_ID: u32 = 127;

#[derive(Clone)]
struct AppState {
    auth: RelayAuthStore,
}

pub fn router(auth: RelayAuthStore) -> Router {
    Router::new()
        .route("/healthz", get(health))
        .route("/v1/auth/challenge", post(issue_challenge))
        .route("/v1/auth/register", post(register_device))
        .route(
            "/v1/auth/session",
            post(create_session).delete(delete_session),
        )
        .route("/v1/keys/{route_id}/{device_id}", get(get_bundle))
        .route("/v1/keys/{route_id}/{device_id}/claim", post(claim_bundle))
        .route("/v1/keys/self", put(publish_bundle))
        .layer(DefaultBodyLimit::max(512 * 1024))
        .with_state(AppState { auth })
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

async fn get_bundle(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path((route_id, device_id)): Path<(String, u32)>,
) -> Result<Json<PublicDeviceBundle>, ApiError> {
    authenticated(&state.auth, &headers)?;
    if device_id == 0 || device_id > MAX_DEVICE_ID {
        return Err(ApiError(RelayAuthError::InvalidRequest));
    }
    let bundle = state
        .auth
        .public_bundle(&route_id, device_id)?
        .ok_or(ApiError(RelayAuthError::UnknownDevice))?;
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
        .ok_or(ApiError(RelayAuthError::UnknownDevice))?;
    Ok(Json(bundle))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublishRequest {
    bundle: PublicDeviceBundle,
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

fn authenticated(
    auth: &RelayAuthStore,
    headers: &HeaderMap,
) -> Result<([u8; 32], crate::relay_auth::RelayPrincipal), ApiError> {
    let value = headers
        .get(AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("Bearer "))
        .ok_or(ApiError(RelayAuthError::InvalidProof))?;
    let bytes = hex::decode(value).map_err(|_| ApiError(RelayAuthError::InvalidProof))?;
    let token: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ApiError(RelayAuthError::InvalidProof))?;
    let principal = auth.authorize(&token, now_ms()?)?;
    Ok((token, principal))
}

fn decode_nonce(value: &str) -> Result<[u8; 32], ApiError> {
    let bytes = hex::decode(value).map_err(|_| ApiError(RelayAuthError::InvalidRequest))?;
    bytes
        .try_into()
        .map_err(|_| ApiError(RelayAuthError::InvalidRequest))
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
        .map_err(|_| ApiError(RelayAuthError::Clock))
}

struct ApiError(RelayAuthError);

impl From<RelayAuthError> for ApiError {
    fn from(error: RelayAuthError) -> Self {
        Self(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = match self.0 {
            RelayAuthError::InvalidRequest => (StatusCode::BAD_REQUEST, "invalid request"),
            RelayAuthError::RateLimited => (StatusCode::TOO_MANY_REQUESTS, "try again later"),
            RelayAuthError::KeyDirectory(
                crate::key_directory::KeyDirectoryError::InvalidRouteId
                | crate::key_directory::KeyDirectoryError::InvalidDeviceId
                | crate::key_directory::KeyDirectoryError::InvalidRegistrationId
                | crate::key_directory::KeyDirectoryError::InvalidBundle,
            ) => (StatusCode::BAD_REQUEST, "invalid request"),
            RelayAuthError::KeyDirectory(
                crate::key_directory::KeyDirectoryError::IdentityChanged
                | crate::key_directory::KeyDirectoryError::ReusedPreKey,
            ) => (StatusCode::CONFLICT, "device key state conflict"),
            RelayAuthError::InvalidChallenge
            | RelayAuthError::UnknownDevice
            | RelayAuthError::InvalidProof => (StatusCode::UNAUTHORIZED, "authentication failed"),
            RelayAuthError::Clock
            | RelayAuthError::Random
            | RelayAuthError::Database(_)
            | RelayAuthError::KeyDirectory(_) => {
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
        account::{PublicOneTimePreKey, PublicSignedKey},
        relay_auth::sign_auth_challenge,
    };
    use rand::{SeedableRng, rngs::StdRng};
    use tower::ServiceExt;

    #[tokio::test]
    async fn relay_http_registration_login_and_opk_claim_work() {
        let directory = tempfile::tempdir().expect("temporary relay database");
        let auth =
            RelayAuthStore::open(directory.path().join("relay.sqlite3")).expect("open relay state");
        let app = router(auth);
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
            .header(AUTHORIZATION, format!("Bearer {token}"))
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
            .header(AUTHORIZATION, format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .expect("build authenticated JSON request")
    }
}
