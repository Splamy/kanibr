//! Cryptographic primitives: authenticated-encrypted flow cookies and signed
//! session JWTs.  Both derive their keys from the operator-supplied secret via
//! SHA-256 with domain separation, keeping keys stable across restarts.

use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use anyhow::{Context, Result, bail};
use base64::Engine;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

// ── Key derivation ────────────────────────────────────────────────────────────

/// Derive a 32-byte key from `secret` with `domain` as the distinguisher.
fn derive_key(secret: &[u8], domain: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(domain.as_bytes());
    hasher.update(b"|");
    hasher.update(secret);
    hasher.finalize().into()
}

/// All keys needed for cookie and JWT operations, derived once at startup.
pub struct CryptoKeys {
    /// AES-256-GCM key for flow cookie encryption.
    flow_enc: [u8; 32],
    /// HS-256 key for session JWT signing.
    session_sign: [u8; 32],
}

impl CryptoKeys {
    pub fn new(secret: &[u8]) -> Self {
        CryptoKeys {
            flow_enc: derive_key(secret, "kanibr-flow-v1"),
            session_sign: derive_key(secret, "kanibr-session-v1"),
        }
    }
}

// ── Flow cookie ───────────────────────────────────────────────────────────────

/// Short-lived state stored in an encrypted flow cookie during the OAuth dance.
#[derive(Debug, Serialize, Deserialize)]
pub struct FlowState {
    /// CSRF token (matches `state` query parameter).
    pub state: String,
    /// OIDC nonce.
    pub nonce: String,
    /// PKCE verifier (S256 challenge was sent to provider).
    pub pkce_verifier: String,
    /// Sanitised relative URI to redirect to after login.
    pub return_uri: String,
    /// Unix timestamp after which this state must not be accepted.
    pub expires_at: i64,
    /// Service name — prevents cross-service replay.
    pub service_name: String,
}

/// Wire format: 12-byte GCM nonce prepended to ciphertext, then base64url-NoPad.
const FLOW_COOKIE_NAME: &str = "__Host-kanibr-flow";
const MAX_COOKIE_VALUE_LEN: usize = 3800;

pub fn seal_flow_cookie(state: &FlowState, keys: &CryptoKeys) -> Result<String> {
    let plaintext = serde_json::to_vec(state).context("serialising flow state")?;
    let key = Key::<Aes256Gcm>::from_slice(&keys.flow_enc);
    let cipher = Aes256Gcm::new(key);
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let ciphertext = cipher
        .encrypt(&nonce, plaintext.as_slice())
        .map_err(|e| anyhow::anyhow!("flow cookie encryption failed: {e}"))?;

    let mut combined = nonce.to_vec();
    combined.extend(ciphertext);
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&combined);
    if encoded.len() > MAX_COOKIE_VALUE_LEN {
        bail!("flow cookie exceeds browser-safe size");
    }
    Ok(encoded)
}

pub fn open_flow_cookie(encoded: &str, keys: &CryptoKeys, service_name: &str) -> Result<FlowState> {
    if encoded.len() > MAX_COOKIE_VALUE_LEN {
        bail!("flow cookie exceeds maximum size");
    }
    let combined = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(encoded)
        .context("base64 decoding flow cookie")?;
    if combined.len() < 12 {
        bail!("flow cookie too short");
    }
    let (nonce_bytes, ciphertext) = combined.split_at(12);
    let nonce = Nonce::from_slice(nonce_bytes);
    let key = Key::<Aes256Gcm>::from_slice(&keys.flow_enc);
    let cipher = Aes256Gcm::new(key);
    let plaintext = cipher
        .decrypt(nonce, ciphertext)
        .map_err(|e| anyhow::anyhow!("flow cookie decryption failed: {e}"))?;

    let state: FlowState =
        serde_json::from_slice(&plaintext).context("deserialising flow state")?;

    let now = unix_now();
    if state.expires_at <= now {
        bail!("flow cookie has expired");
    }
    if state.service_name != service_name {
        bail!("flow cookie service mismatch");
    }
    Ok(state)
}

pub fn flow_cookie_name() -> &'static str {
    FLOW_COOKIE_NAME
}

// ── Session JWT ───────────────────────────────────────────────────────────────

/// Claims stored in the session cookie (HS-256 JWT).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionClaims {
    /// Subject — corresponds to `Remote-User`.
    pub sub: String,
    /// Display name — corresponds to `Remote-Name`.
    pub name: Option<String>,
    /// Email — corresponds to `Remote-Email`.
    pub email: Option<String>,
    /// Group names — corresponds to `Remote-Groups` (comma-joined).
    pub groups: Vec<String>,
    /// Service name binding — prevents cross-service replay.
    pub service: String,
    /// Issued-at (Unix timestamp).
    pub iat: i64,
    /// Expiry (Unix timestamp) — set from the per-service `SESSION_TTL`.
    pub exp: i64,
}

const SESSION_COOKIE_NAME: &str = "__Host-kanibr-session";

pub fn sign_session_jwt(claims: &SessionClaims, keys: &CryptoKeys) -> Result<String> {
    validate_session_claims(claims)?;
    let header = Header::new(Algorithm::HS256);
    let encoding_key = EncodingKey::from_secret(&keys.session_sign);
    let token =
        jsonwebtoken::encode(&header, claims, &encoding_key).context("signing session JWT")?;
    if token.len() > MAX_COOKIE_VALUE_LEN {
        bail!("session token exceeds browser-safe cookie size");
    }
    Ok(token)
}

pub fn verify_session_jwt(
    token: &str,
    keys: &CryptoKeys,
    service_name: &str,
) -> Result<SessionClaims> {
    if token.len() > MAX_COOKIE_VALUE_LEN {
        bail!("session token exceeds maximum size");
    }
    let decoding_key = DecodingKey::from_secret(&keys.session_sign);
    let mut validation = Validation::new(Algorithm::HS256);
    // We validate `exp` ourselves; disable audience check (no `aud` claim).
    validation.set_audience(&[""]);
    validation.validate_aud = false;
    validation.leeway = 0;

    let data = jsonwebtoken::decode::<SessionClaims>(token, &decoding_key, &validation)
        .context("verifying session JWT")?;

    let claims = data.claims;
    validate_session_claims(&claims)?;
    let now = unix_now();
    if claims.exp <= now {
        bail!("session token has expired");
    }
    if claims.service != service_name {
        bail!("session token is bound to a different service");
    }
    Ok(claims)
}

fn validate_session_claims(claims: &SessionClaims) -> Result<()> {
    if claims.sub.is_empty() {
        bail!("session subject must not be empty");
    }
    if claims.exp <= claims.iat {
        bail!("session expiry must be after its issue time");
    }
    Ok(())
}

pub fn session_cookie_name() -> &'static str {
    SESSION_COOKIE_NAME
}

// ── Cookie attribute builder ──────────────────────────────────────────────────

/// Build the `Set-Cookie` header value.
pub fn build_set_cookie(name: &str, value: &str, max_age_secs: i64, path: &str) -> String {
    format!(
        "{name}={value}; Path={path}; Max-Age={max_age_secs}; \
         HttpOnly; Secure; SameSite=Lax"
    )
}

/// Build a `Set-Cookie` that clears the named cookie.
pub fn build_clear_cookie(name: &str) -> String {
    format!("{name}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax")
}

// ── Utilities ─────────────────────────────────────────────────────────────────

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before the Unix epoch")
        .as_secs() as i64
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    fn test_keys() -> CryptoKeys {
        CryptoKeys::new(&[0xAB; 32])
    }

    fn sample_flow(expires_offset: i64) -> FlowState {
        FlowState {
            state: "csrf-state".into(),
            nonce: "oidc-nonce".into(),
            pkce_verifier: "pkce-verifier-value".into(),
            return_uri: "/protected/resource".into(),
            expires_at: unix_now() + expires_offset,
            service_name: "my-service".into(),
        }
    }

    fn sample_session(exp_offset: i64) -> SessionClaims {
        SessionClaims {
            sub: "user@example.com".into(),
            name: Some("Test User".into()),
            email: Some("user@example.com".into()),
            groups: vec!["admins".into()],
            service: "my-service".into(),
            iat: unix_now(),
            exp: unix_now() + exp_offset,
        }
    }

    // ── Flow cookie ──────────────────────────────────────────────────────────

    #[test]
    fn test_flow_cookie_roundtrip() {
        let keys = test_keys();
        let state = sample_flow(300);
        let encoded = seal_flow_cookie(&state, &keys).unwrap();
        let decoded = open_flow_cookie(&encoded, &keys, "my-service").unwrap();
        assert_eq!(decoded.state, "csrf-state");
        assert_eq!(decoded.nonce, "oidc-nonce");
        assert_eq!(decoded.pkce_verifier, "pkce-verifier-value");
        assert_eq!(decoded.return_uri, "/protected/resource");
    }

    #[test]
    fn test_flow_cookie_tamper_detected() {
        let keys = test_keys();
        let state = sample_flow(300);
        let mut encoded = seal_flow_cookie(&state, &keys).unwrap();
        // Flip last character to corrupt the ciphertext.
        let last = encoded.pop().unwrap();
        let replacement = if last == 'A' { 'B' } else { 'A' };
        encoded.push(replacement);
        assert!(open_flow_cookie(&encoded, &keys, "my-service").is_err());
    }

    #[test]
    fn test_flow_cookie_expired() {
        let keys = test_keys();
        let state = sample_flow(-10); // already expired
        let encoded = seal_flow_cookie(&state, &keys).unwrap();
        assert!(open_flow_cookie(&encoded, &keys, "my-service").is_err());
    }

    #[test]
    fn test_flow_cookie_cross_service_rejected() {
        let keys = test_keys();
        let state = sample_flow(300);
        let encoded = seal_flow_cookie(&state, &keys).unwrap();
        // Accept for "other-service" must fail even though MAC is valid.
        assert!(open_flow_cookie(&encoded, &keys, "other-service").is_err());
    }

    #[test]
    fn test_flow_cookie_wrong_key_rejected() {
        let keys1 = test_keys();
        let keys2 = CryptoKeys::new(&[0xCD; 32]);
        let state = sample_flow(300);
        let encoded = seal_flow_cookie(&state, &keys1).unwrap();
        assert!(open_flow_cookie(&encoded, &keys2, "my-service").is_err());
    }

    #[test]
    fn test_oversized_flow_cookie_rejected() {
        let keys = test_keys();
        let mut state = sample_flow(300);
        state.return_uri = format!("/{}", "a".repeat(MAX_COOKIE_VALUE_LEN));
        assert!(seal_flow_cookie(&state, &keys).is_err());
        assert!(
            open_flow_cookie(&"a".repeat(MAX_COOKIE_VALUE_LEN + 1), &keys, "my-service").is_err()
        );
    }

    // ── Session JWT ──────────────────────────────────────────────────────────

    #[test]
    fn test_session_jwt_roundtrip() {
        let keys = test_keys();
        let claims = sample_session(3600);
        let token = sign_session_jwt(&claims, &keys).unwrap();
        let decoded = verify_session_jwt(&token, &keys, "my-service").unwrap();
        assert_eq!(decoded.sub, "user@example.com");
        assert_eq!(decoded.groups, vec!["admins"]);
    }

    #[test]
    fn test_session_jwt_tamper_detected() {
        let keys = test_keys();
        let claims = sample_session(3600);
        let token = sign_session_jwt(&claims, &keys).unwrap();
        // Corrupt the signature segment.
        let mut parts: Vec<&str> = token.splitn(3, '.').collect();
        let bad_sig = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let bad_token = format!("{}.{}.{bad_sig}", parts[0], parts[1]);
        assert!(verify_session_jwt(&bad_token, &keys, "my-service").is_err());
        // Silence unused-mut warning.
        let _ = parts.pop();
    }

    #[test]
    fn test_session_jwt_expired() {
        let keys = test_keys();
        let mut claims = sample_session(-10);
        claims.iat -= 20;
        let token = sign_session_jwt(&claims, &keys).unwrap();
        assert!(verify_session_jwt(&token, &keys, "my-service").is_err());
    }

    #[test]
    fn test_session_jwt_wrong_service() {
        let keys = test_keys();
        let claims = sample_session(3600);
        let token = sign_session_jwt(&claims, &keys).unwrap();
        assert!(verify_session_jwt(&token, &keys, "other-service").is_err());
    }

    #[test]
    fn test_session_jwt_wrong_key() {
        let keys1 = test_keys();
        let keys2 = CryptoKeys::new(&[0xEF; 32]);
        let claims = sample_session(3600);
        let token = sign_session_jwt(&claims, &keys1).unwrap();
        assert!(verify_session_jwt(&token, &keys2, "my-service").is_err());
    }

    #[test]
    fn test_invalid_session_claims_rejected() {
        let keys = test_keys();
        let mut claims = sample_session(3600);
        claims.sub.clear();
        assert!(sign_session_jwt(&claims, &keys).is_err());

        let mut claims = sample_session(3600);
        claims.exp = claims.iat;
        assert!(sign_session_jwt(&claims, &keys).is_err());
    }

    #[test]
    fn test_oversized_session_cookie_rejected() {
        let keys = test_keys();
        let mut claims = sample_session(3600);
        claims.groups = vec!["a".repeat(MAX_COOKIE_VALUE_LEN)];
        assert!(sign_session_jwt(&claims, &keys).is_err());
        assert!(
            verify_session_jwt(&"a".repeat(MAX_COOKIE_VALUE_LEN + 1), &keys, "my-service").is_err()
        );
    }
}
