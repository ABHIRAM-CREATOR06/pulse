use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header::AUTHORIZATION},
    response::{IntoResponse, Response},
    routing::{delete, get, post, put},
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

#[derive(Serialize)]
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

#[derive(Serialize)]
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
) -> Result<Json<ClaimResponse>, ApiError> {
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
    let bytes = hex::decode(value).map_err(|_| ApiError(RelayAuthError::InvalidRequest))?;
    if bytes.len() != 64 {
        return Err(ApiError(RelayAuthError::InvalidRequest));
    }
    Ok(bytes)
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
