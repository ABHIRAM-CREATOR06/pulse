use std::{error::Error, fmt, io::Read, time::Duration};

const RESOLVE_HANDLE_ENDPOINT: &str = "https://bsky.social/xrpc/com.atproto.identity.resolveHandle";
const MAX_RESPONSE_BYTES: usize = 8 * 1024;

#[derive(Debug)]
pub enum ResolveError {
    InvalidHandle,
    Request(reqwest::Error),
    HttpStatus(reqwest::StatusCode),
    ResponseRead(std::io::Error),
    ResponseTooLarge,
    InvalidDid,
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHandle => f.write_str("Enter a valid AT Protocol handle."),
            Self::Request(error) => write!(f, "Handle lookup failed: {error}"),
            Self::HttpStatus(status) => write!(f, "Handle lookup returned HTTP {status}."),
            Self::ResponseRead(error) => {
                write!(f, "Could not read handle lookup response: {error}")
            }
            Self::ResponseTooLarge => f.write_str("Handle lookup response exceeded 8 KiB."),
            Self::InvalidDid => f.write_str("The identity service returned an invalid DID."),
        }
    }
}

impl Error for ResolveError {}

#[derive(serde::Deserialize)]
struct ResolveHandleResponse {
    did: String,
}

/// Resolves a public AT Protocol handle through a fixed, read-only XRPC endpoint.
///
/// This returns a discovery result only. It does not link the DID to a Pulse
/// identity, fetch keys, or publish or mutate any AT Protocol records.
pub fn resolve_handle(handle: &str) -> Result<String, ResolveError> {
    let handle = normalize_handle(handle)?;

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(ResolveError::Request)?;
    let response = client
        .get(RESOLVE_HANDLE_ENDPOINT)
        .query(&[("handle", handle.as_str())])
        .send()
        .map_err(ResolveError::Request)?;

    if !response.status().is_success() {
        return Err(ResolveError::HttpStatus(response.status()));
    }
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err(ResolveError::ResponseTooLarge);
    }

    let mut bytes = Vec::new();
    response
        .take(MAX_RESPONSE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(ResolveError::ResponseRead)?;
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(ResolveError::ResponseTooLarge);
    }
    let result: ResolveHandleResponse =
        serde_json::from_slice(&bytes).map_err(|_| ResolveError::InvalidDid)?;
    if !is_supported_did(&result.did) {
        return Err(ResolveError::InvalidDid);
    }
    Ok(result.did)
}

fn is_supported_did(did: &str) -> bool {
    let mut parts = did.splitn(3, ':');
    if parts.next() != Some("did") {
        return false;
    }
    let Some(method) = parts.next() else {
        return false;
    };
    let Some(identifier) = parts.next() else {
        return false;
    };

    let valid_character = |character: char| {
        character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | ':' | '%' | '-')
    };
    let valid_end =
        |character: char| character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-');
    matches!(method, "plc" | "web")
        && !identifier.is_empty()
        && identifier.chars().all(valid_character)
        && identifier.chars().last().is_some_and(valid_end)
}

fn normalize_handle(input: &str) -> Result<String, ResolveError> {
    let handle = input.strip_prefix('@').unwrap_or(input);
    if handle.is_empty() || handle.len() > 253 || !handle.is_ascii() {
        return Err(ResolveError::InvalidHandle);
    }
    let handle = handle.to_ascii_lowercase();
    let labels: Vec<&str> = handle.split('.').collect();
    if labels.len() < 2
        || labels.iter().any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label.as_bytes()[0].is_ascii_alphanumeric()
                || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                || !label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(ResolveError::InvalidHandle);
    }
    let top_level_domain = labels[labels.len() - 1];
    if !top_level_domain.as_bytes()[0].is_ascii_alphabetic()
        || matches!(
            top_level_domain,
            "alt"
                | "arpa"
                | "example"
                | "internal"
                | "invalid"
                | "local"
                | "localhost"
                | "onion"
                | "test"
        )
    {
        return Err(ResolveError::InvalidHandle);
    }
    Ok(handle)
}
