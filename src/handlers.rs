//! HTTP route handlers for all four endpoints plus the forward-auth check.

use std::sync::Arc;

use base64::Engine;
use bytes::Bytes;
use http_body_util::Full;
use hyper::{Method, Request, Response, StatusCode};
use oauth2::{AuthorizationCode, PkceCodeChallenge};
use openidconnect::core::CoreResponseType;
use openidconnect::reqwest::async_http_client;
use openidconnect::{
    AccessTokenHash, AuthenticationFlow, CsrfToken, Nonce, OAuth2TokenResponse, Scope,
    TokenResponse,
};
use tracing::{debug, warn};

use crate::crypto::{
    self, FlowState, SessionClaims, build_clear_cookie, build_set_cookie, flow_cookie_name,
    session_cookie_name, sign_session_jwt, verify_session_jwt,
};
use crate::oidc::ServiceState;

// ── Types ─────────────────────────────────────────────────────────────────────

type Resp = Response<Full<Bytes>>;

// ── Public dispatch ───────────────────────────────────────────────────────────

pub async fn handle<B>(
    req: Request<B>,
    state: Arc<ServiceState>,
) -> Result<Resp, std::convert::Infallible> {
    let method = req.method().clone();
    let path = req.uri().path().to_owned();

    debug!(method = %method, path = %path, "request");

    let mut resp = match (&method, path.as_str()) {
        (&Method::GET, "/auth") => handle_auth(&req, &state).await,
        (&Method::GET, "/_kanidm-auth/login") => handle_login(&req, &state).await,
        (&Method::GET, "/_kanidm-auth/callback") => handle_callback(&req, &state).await,
        (&Method::GET, "/_kanidm-auth/logout") => handle_logout(&req, &state).await,
        // Known paths with a wrong method get 405 before the /_kanidm-auth/ wildcard.
        (_, "/auth")
        | (_, "/_kanidm-auth/login")
        | (_, "/_kanidm-auth/callback")
        | (_, "/_kanidm-auth/logout") => text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"),
        // Unknown sub-paths under the reserved prefix get 404.
        (_, p) if p.starts_with("/_kanidm-auth/") => text(StatusCode::NOT_FOUND, "not found"),
        _ => text(StatusCode::NOT_FOUND, "not found"),
    };
    if matches!(
        path.as_str(),
        "/_kanidm-auth/login" | "/_kanidm-auth/callback" | "/_kanidm-auth/logout"
    ) {
        add_sensitive_response_headers(&mut resp);
    }
    Ok(resp)
}

// ── /auth ─────────────────────────────────────────────────────────────────────

async fn handle_auth<B>(req: &Request<B>, state: &Arc<ServiceState>) -> Resp {
    if forwarded_uri(req).is_some_and(is_public_auth_uri) {
        return Response::builder()
            .status(StatusCode::OK)
            .body(Full::new(Bytes::new()))
            .unwrap();
    }

    let cookie_val = match get_cookie(req, session_cookie_name()) {
        Some(v) => v,
        None => {
            return redirect_to_login(req, state);
        }
    };

    match verify_session_jwt(&cookie_val, &state.crypto, &state.config.service_name) {
        Ok(claims) => {
            let mut builder = Response::builder().status(StatusCode::OK);
            if let Some(h) = sanitize_header_value(&claims.sub) {
                builder = builder.header("Remote-User", h);
            }
            if let Some(name) = claims.name.as_deref().and_then(sanitize_header_value) {
                builder = builder.header("Remote-Name", name);
            }
            if let Some(email) = claims.email.as_deref().and_then(sanitize_header_value) {
                builder = builder.header("Remote-Email", email);
            }
            let groups_str = claims
                .groups
                .iter()
                .filter_map(|g| sanitize_header_value(g))
                .collect::<Vec<_>>()
                .join(",");
            if !groups_str.is_empty() {
                builder = builder.header("Remote-Groups", groups_str);
            }
            builder.body(Full::new(Bytes::new())).unwrap()
        }
        Err(e) => {
            warn!(error = %e, "session validation failed");
            redirect_to_login(req, state)
        }
    }
}

fn redirect_to_login<B>(req: &Request<B>, _state: &Arc<ServiceState>) -> Resp {
    // Background requests (fetch, websocket) can't complete a cross-origin login
    // and would only spawn stray OAuth flows; let them fail so the app reloads.
    // Clients without Sec-Fetch-Mode are treated as navigations.
    if req
        .headers()
        .get("Sec-Fetch-Mode")
        .is_some_and(|mode| mode != "navigate")
    {
        return text(StatusCode::UNAUTHORIZED, "unauthorized");
    }

    let return_uri = forwarded_uri(req)
        .map(safe_redirect)
        .unwrap_or_else(|| "/".to_owned());

    let location = format!(
        "/_kanidm-auth/login?return={}",
        urlencoding_encode(&return_uri)
    );
    redirect(location)
}

fn forwarded_uri<B>(req: &Request<B>) -> Option<&str> {
    req.headers()
        .get("X-Forwarded-Uri")
        .and_then(|value| value.to_str().ok())
}

fn is_public_auth_uri(uri: &str) -> bool {
    matches!(
        uri.split_once('?').map_or(uri, |(path, _)| path),
        "/_kanidm-auth/login" | "/_kanidm-auth/callback" | "/_kanidm-auth/logout"
    )
}

// ── /_kanidm-auth/login ───────────────────────────────────────────────────────

async fn handle_login<B>(req: &Request<B>, state: &Arc<ServiceState>) -> Resp {
    let return_uri = get_query_param(req, "return")
        .map(|v| safe_redirect(&v))
        .unwrap_or_else(|| "/".to_owned());

    let (pkce_challenge, pkce_verifier) = PkceCodeChallenge::new_random_sha256();
    let scopes = state
        .config
        .scopes
        .iter()
        .map(|s| Scope::new(s.clone()))
        .collect::<Vec<_>>();

    let (auth_url, csrf_token, nonce) = {
        let mut req_builder = state
            .oidc_client
            .authorize_url(
                AuthenticationFlow::<CoreResponseType>::AuthorizationCode,
                CsrfToken::new_random,
                Nonce::new_random,
            )
            .set_pkce_challenge(pkce_challenge);
        for scope in scopes {
            req_builder = req_builder.add_scope(scope);
        }
        req_builder.url()
    };

    let flow = FlowState {
        state: csrf_token.secret().to_owned(),
        nonce: nonce.secret().to_owned(),
        pkce_verifier: pkce_verifier.secret().to_owned(),
        return_uri,
        expires_at: crypto::unix_now() + 600, // 10 minutes
        service_name: state.config.service_name.clone(),
    };

    let cookie_val = match crypto::seal_flow_cookie(&flow, &state.crypto) {
        Ok(v) => v,
        Err(e) => {
            warn!(error = %e, "failed to seal flow cookie");
            return text(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };

    let set_cookie = build_set_cookie(flow_cookie_name(), &cookie_val, 600, "/");

    Response::builder()
        .status(StatusCode::FOUND)
        .header("Location", auth_url.to_string())
        .header("Set-Cookie", set_cookie)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

// ── /_kanidm-auth/callback ────────────────────────────────────────────────────

async fn handle_callback<B>(req: &Request<B>, state: &Arc<ServiceState>) -> Resp {
    // Provider error?
    if let Some(err) = get_query_param(req, "error") {
        let desc = get_query_param(req, "error_description").unwrap_or_default();
        warn!(error = %err, description = %desc, "provider returned an error");
        return text(StatusCode::BAD_GATEWAY, "authentication provider error");
    }

    // Retrieve and validate flow cookie.
    let flow_cookie = match get_cookie(req, flow_cookie_name()) {
        Some(v) => v,
        None => {
            warn!("callback: flow cookie missing");
            return text(StatusCode::BAD_REQUEST, "flow cookie missing");
        }
    };

    let flow =
        match crypto::open_flow_cookie(&flow_cookie, &state.crypto, &state.config.service_name) {
            Ok(f) => f,
            Err(e) => {
                warn!(error = %e, "callback: invalid flow cookie");
                return text(StatusCode::BAD_REQUEST, "invalid or expired flow cookie");
            }
        };

    // Validate CSRF state.
    let state_param = match get_query_param(req, "state") {
        Some(s) => s,
        None => {
            warn!("callback: state parameter missing");
            return text(StatusCode::BAD_REQUEST, "state parameter missing");
        }
    };
    if state_param != flow.state {
        warn!("callback: CSRF state mismatch");
        return text(StatusCode::BAD_REQUEST, "CSRF state mismatch");
    }

    // Get authorisation code.
    let code = match get_query_param(req, "code") {
        Some(c) => c,
        None => {
            warn!("callback: code parameter missing");
            return text(StatusCode::BAD_REQUEST, "code parameter missing");
        }
    };

    // Exchange code for tokens.
    let pkce_verifier = oauth2::PkceCodeVerifier::new(flow.pkce_verifier.clone());
    let token_response: openidconnect::core::CoreTokenResponse = match state
        .oidc_client
        .exchange_code(AuthorizationCode::new(code))
        .set_pkce_verifier(pkce_verifier)
        .request_async(async_http_client)
        .await
    {
        Ok(t) => t,
        Err(e) => {
            warn!(error = %e, "token exchange failed");
            return text(StatusCode::BAD_GATEWAY, "token exchange failed");
        }
    };

    // Validate ID token (signature, issuer, audience, nonce, expiry).
    let id_token = match token_response.id_token() {
        Some(t) => t,
        None => {
            warn!("no ID token in token response");
            return text(
                StatusCode::BAD_GATEWAY,
                "provider did not return an ID token",
            );
        }
    };

    {
        let nonce = Nonce::new(flow.nonce.clone());
        let claims = match id_token.claims(&state.oidc_client.id_token_verifier(), &nonce) {
            Ok(c) => c,
            Err(e) => {
                warn!(error = %e, "ID token validation failed");
                return text(StatusCode::BAD_GATEWAY, "ID token validation failed");
            }
        };
        if let Some(expected_hash) = claims.access_token_hash() {
            let signing_algorithm = match id_token.signing_alg() {
                Ok(algorithm) => algorithm,
                Err(e) => {
                    warn!(error = %e, "could not determine ID token signing algorithm");
                    return text(StatusCode::BAD_GATEWAY, "ID token validation failed");
                }
            };
            let actual_hash = match AccessTokenHash::from_token(
                token_response.access_token(),
                &signing_algorithm,
            ) {
                Ok(hash) => hash,
                Err(e) => {
                    warn!(error = %e, "could not validate access token hash");
                    return text(StatusCode::BAD_GATEWAY, "ID token validation failed");
                }
            };
            if actual_hash != *expected_hash {
                warn!("access token hash did not match ID token");
                return text(StatusCode::BAD_GATEWAY, "ID token validation failed");
            }
        }
    }

    // Extract identity fields from the raw JWT payload (signature already validated above).
    let (preferred_username, sub, name, email, groups) = extract_id_claims(id_token);
    let remote_user = preferred_username.unwrap_or(sub);
    if remote_user.is_empty() {
        warn!("ID token missing both preferred_username and sub claims");
        return text(StatusCode::BAD_GATEWAY, "invalid identity token");
    }

    let session_claims = SessionClaims {
        sub: remote_user,
        name,
        email,
        groups,
        service: state.config.service_name.clone(),
        iat: 0,
        exp: 0,
    };
    let session_cookie = match session_set_cookie(session_claims, state, crypto::unix_now()) {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "failed to sign session JWT");
            return text(StatusCode::INTERNAL_SERVER_ERROR, "internal error");
        }
    };
    let clear_flow = build_clear_cookie(flow_cookie_name());
    let return_uri = flow.return_uri;

    Response::builder()
        .status(StatusCode::FOUND)
        .header("Location", return_uri)
        .header("Set-Cookie", session_cookie)
        .header("Set-Cookie", clear_flow)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

/// Sign `claims` as a session valid for the service's `SESSION_TTL` from `now`.
/// The ID token only establishes identity, so its short lifetime does not bound
/// the session.
fn session_set_cookie(
    mut claims: SessionClaims,
    state: &ServiceState,
    now: i64,
) -> anyhow::Result<String> {
    let max_age = state.config.session_ttl;
    claims.iat = now;
    claims.exp = now + max_age;
    let jwt = sign_session_jwt(&claims, &state.crypto)?;
    Ok(build_set_cookie(session_cookie_name(), &jwt, max_age, "/"))
}

// ── /_kanidm-auth/logout ──────────────────────────────────────────────────────

async fn handle_logout<B>(_req: &Request<B>, _state: &Arc<ServiceState>) -> Resp {
    Response::builder()
        .status(StatusCode::FOUND)
        .header("Location", "/")
        .header("Set-Cookie", build_clear_cookie(session_cookie_name()))
        .header("Set-Cookie", build_clear_cookie(flow_cookie_name()))
        .body(Full::new(Bytes::new()))
        .unwrap()
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Ensure a redirect target is a safe relative path.
/// Returns `"/"` for any input that could enable open-redirect.
pub fn safe_redirect(raw: &str) -> String {
    let raw = raw.trim();
    // Must start with "/" but not be protocol-relative ("//").
    // Since all valid relative paths begin with "/", scheme-bearing URIs like
    // `javascript:` or `https://` are rejected by the leading-slash check.
    if raw.len() > 2048
        || !raw.starts_with('/')
        || raw.starts_with("//")
        || raw.contains('\\')
        || raw.bytes().any(|byte| byte < 0x20 || byte == 0x7f)
    {
        return "/".to_owned();
    }
    raw.to_owned()
}

/// Validate that a string contains only printable ASCII (0x20–0x7E) and tab.
/// Returns `None` if any byte is outside that range.
pub fn sanitize_header_value(value: &str) -> Option<&str> {
    if value
        .bytes()
        .all(|b| b == b'\t' || (0x20..=0x7E).contains(&b))
    {
        Some(value)
    } else {
        None
    }
}

fn get_cookie<B>(req: &Request<B>, name: &str) -> Option<String> {
    req.headers()
        .get("cookie")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            let prefix = format!("{name}=");
            s.split(';').find_map(|part| {
                let part = part.trim();
                part.strip_prefix(&prefix).map(str::to_owned)
            })
        })
}

fn get_query_param<B>(req: &Request<B>, name: &str) -> Option<String> {
    let query = req.uri().query()?;
    url::form_urlencoded::parse(query.as_bytes()).find_map(|(k, v)| {
        if k == name {
            Some(v.into_owned())
        } else {
            None
        }
    })
}

fn urlencoding_encode(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

fn text(status: StatusCode, body: &str) -> Resp {
    Response::builder()
        .status(status)
        .header("Content-Type", "text/plain; charset=utf-8")
        .body(Full::new(Bytes::from(body.to_owned())))
        .unwrap()
}

fn redirect(location: String) -> Resp {
    Response::builder()
        .status(StatusCode::FOUND)
        .header("Location", location)
        .body(Full::new(Bytes::new()))
        .unwrap()
}

fn add_sensitive_response_headers(response: &mut Resp) {
    response.headers_mut().insert(
        "Cache-Control",
        hyper::header::HeaderValue::from_static("no-store"),
    );
    response.headers_mut().insert(
        "Pragma",
        hyper::header::HeaderValue::from_static("no-cache"),
    );
    response.headers_mut().insert(
        "Referrer-Policy",
        hyper::header::HeaderValue::from_static("no-referrer"),
    );
}

/// Extract `preferred_username`, `sub`, `name`, `email`, and `groups` from the
/// raw JWT payload.  The ID token signature has already been validated by
/// openidconnect; this only reads the (now-trusted) payload bytes.
fn extract_id_claims(
    id_token: &openidconnect::IdToken<
        openidconnect::EmptyAdditionalClaims,
        openidconnect::core::CoreGenderClaim,
        openidconnect::core::CoreJweContentEncryptionAlgorithm,
        openidconnect::core::CoreJwsSigningAlgorithm,
        openidconnect::core::CoreJsonWebKeyType,
    >,
) -> (
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    Vec<String>,
) {
    let fallback = (None, String::new(), None, None, vec![]);
    // Serialize the IdToken — openidconnect serialises it as the raw JWT string.
    let jwt_value = match serde_json::to_value(id_token) {
        Ok(v) => v,
        Err(_) => return fallback,
    };
    let jwt_str = match jwt_value.as_str() {
        Some(s) => s.to_owned(),
        None => return fallback,
    };
    let parts: Vec<&str> = jwt_str.split('.').collect();
    if parts.len() < 2 {
        return fallback;
    }
    let payload_bytes =
        match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(parts[1].as_bytes()) {
            Ok(b) => b,
            Err(_) => return fallback,
        };
    let payload: serde_json::Value = match serde_json::from_slice(&payload_bytes) {
        Ok(v) => v,
        Err(_) => return fallback,
    };

    let preferred_username = payload["preferred_username"].as_str().map(str::to_owned);
    let sub = payload["sub"].as_str().unwrap_or("").to_owned();
    let name = payload["name"].as_str().map(str::to_owned);
    let email = payload["email"].as_str().map(str::to_owned);
    let groups = payload["groups"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();

    (preferred_username, sub, name, email, groups)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::config::test_service_config;
    use crate::crypto::{CryptoKeys, SessionClaims, unix_now};
    use crate::oidc::ServiceState;

    // ── Shared test helpers ──────────────────────────────────────────────────

    fn test_state() -> Arc<ServiceState> {
        let crypto = Arc::new(CryptoKeys::new(&[0xAB; 32]));
        ServiceState::new_for_test(test_service_config(), crypto)
    }

    fn req(method: &str, uri: &str) -> hyper::Request<()> {
        hyper::Request::builder()
            .method(method)
            .uri(uri)
            .body(())
            .unwrap()
    }

    fn req_with_header(method: &str, uri: &str, name: &str, value: &str) -> hyper::Request<()> {
        hyper::Request::builder()
            .method(method)
            .uri(uri)
            .header(name, value)
            .body(())
            .unwrap()
    }

    fn header_str<'a>(resp: &'a hyper::Response<Full<Bytes>>, name: &str) -> &'a str {
        resp.headers()
            .get(name)
            .unwrap_or_else(|| panic!("header {name} missing"))
            .to_str()
            .unwrap()
    }

    // ── /auth — unauthenticated ──────────────────────────────────────────────

    #[tokio::test]
    async fn test_auth_no_session_redirects_to_login() {
        let state = test_state();
        let resp = handle(req("GET", "/auth"), state).await.unwrap();
        assert_eq!(resp.status(), 302);
        let loc = header_str(&resp, "location");
        assert!(
            loc.starts_with("/_kanidm-auth/login"),
            "unexpected location: {loc}"
        );
    }

    #[tokio::test]
    async fn test_auth_no_session_navigation_redirects_to_login() {
        let state = test_state();
        let resp = handle(
            req_with_header("GET", "/auth", "Sec-Fetch-Mode", "navigate"),
            state,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 302);
    }

    #[tokio::test]
    async fn test_auth_no_session_background_request_returns_401() {
        for mode in ["cors", "same-origin", "no-cors", "websocket"] {
            let state = test_state();
            let resp = handle(
                req_with_header("GET", "/auth", "Sec-Fetch-Mode", mode),
                state,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), 401, "mode {mode} was redirected");
            assert!(resp.headers().get("location").is_none());
            assert!(resp.headers().get("set-cookie").is_none());
        }
    }

    #[tokio::test]
    async fn test_auth_preserves_safe_forwarded_uri() {
        let state = test_state();
        let resp = handle(
            req_with_header("GET", "/auth", "X-Forwarded-Uri", "/dashboard?tab=1"),
            state,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 302);
        let loc = header_str(&resp, "location");
        // The encoded return path must appear in the redirect.
        assert!(loc.contains("%2Fdashboard"), "location missing path: {loc}");
    }

    #[tokio::test]
    async fn test_auth_allows_public_auth_routes_without_session() {
        for uri in [
            "/_kanidm-auth/login?return=%2F",
            "/_kanidm-auth/callback?code=abc&state=xyz",
            "/_kanidm-auth/logout",
        ] {
            let state = test_state();
            let resp = handle(
                req_with_header("GET", "/auth", "X-Forwarded-Uri", uri),
                state,
            )
            .await
            .unwrap();
            assert_eq!(resp.status(), 200, "public auth route was blocked: {uri}");
        }
    }

    #[tokio::test]
    async fn test_auth_does_not_allow_unknown_reserved_route() {
        let state = test_state();
        let resp = handle(
            req_with_header(
                "GET",
                "/auth",
                "X-Forwarded-Uri",
                "/_kanidm-auth/login/extra",
            ),
            state,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 302);
    }

    #[tokio::test]
    async fn test_auth_sanitizes_unsafe_forwarded_uri() {
        let state = test_state();
        // An absolute URL in X-Forwarded-Uri must be clamped to "/".
        let resp = handle(
            req_with_header("GET", "/auth", "X-Forwarded-Uri", "https://evil.com/steal"),
            state,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 302);
        let loc = header_str(&resp, "location");
        // After sanitization the return= value encodes only "/".
        assert!(
            loc.contains("return=%2F") || loc.ends_with("return=/"),
            "unsafe URI not sanitized in: {loc}"
        );
        assert!(
            !loc.contains("evil.com"),
            "evil.com leaked into location: {loc}"
        );
    }

    // ── /auth — authenticated ────────────────────────────────────────────────

    #[tokio::test]
    async fn test_auth_valid_session_returns_identity_headers() {
        let crypto = Arc::new(CryptoKeys::new(&[0xAB; 32]));
        let state = ServiceState::new_for_test(test_service_config(), Arc::clone(&crypto));

        let claims = SessionClaims {
            sub: "alice".to_string(),
            name: Some("Alice Smith".to_string()),
            email: Some("alice@example.com".to_string()),
            groups: vec!["admins".to_string(), "devs".to_string()],
            service: "test-service".to_string(),
            iat: unix_now(),
            exp: unix_now() + 3600,
        };
        let token = sign_session_jwt(&claims, &crypto).unwrap();
        let cookie = format!("{}={token}", session_cookie_name());

        let resp = handle(req_with_header("GET", "/auth", "cookie", &cookie), state)
            .await
            .unwrap();

        assert_eq!(resp.status(), 200);
        assert_eq!(header_str(&resp, "remote-user"), "alice");
        assert_eq!(header_str(&resp, "remote-name"), "Alice Smith");
        assert_eq!(header_str(&resp, "remote-email"), "alice@example.com");
        // Groups are comma-joined; order matches the vec.
        assert_eq!(header_str(&resp, "remote-groups"), "admins,devs");
    }

    #[tokio::test]
    async fn test_auth_expired_session_redirects() {
        let crypto = Arc::new(CryptoKeys::new(&[0xAB; 32]));
        let state = ServiceState::new_for_test(test_service_config(), Arc::clone(&crypto));

        let claims = SessionClaims {
            sub: "bob".to_string(),
            name: None,
            email: None,
            groups: vec![],
            service: "test-service".to_string(),
            iat: unix_now() - 7200,
            exp: unix_now() - 3600, // already expired
        };
        let token = sign_session_jwt(&claims, &crypto).unwrap();
        let cookie = format!("{}={token}", session_cookie_name());

        let resp = handle(req_with_header("GET", "/auth", "cookie", &cookie), state)
            .await
            .unwrap();

        assert_eq!(resp.status(), 302);
    }

    #[test]
    fn test_session_cookie_uses_configured_ttl() {
        let crypto = Arc::new(CryptoKeys::new(&[0xAB; 32]));
        let mut config = test_service_config();
        config.session_ttl = 7200;
        let state = ServiceState::new_for_test(config, Arc::clone(&crypto));
        let claims = SessionClaims {
            sub: "alice".to_string(),
            name: None,
            email: None,
            groups: vec![],
            service: "test-service".to_string(),
            iat: 0,
            exp: 0,
        };
        let now = unix_now();

        let cookie = session_set_cookie(claims, &state, now).unwrap();

        assert!(cookie.contains("Max-Age=7200;"), "cookie: {cookie}");
        let token = cookie
            .strip_prefix(&format!("{}=", session_cookie_name()))
            .and_then(|rest| rest.split(';').next())
            .unwrap();
        let verified = verify_session_jwt(token, &crypto, "test-service").unwrap();
        assert_eq!(verified.iat, now);
        assert_eq!(verified.exp, now + 7200);
    }

    // ── Wrong method / unknown path ──────────────────────────────────────────

    #[tokio::test]
    async fn test_post_auth_returns_405() {
        let state = test_state();
        let resp = handle(req("POST", "/auth"), state).await.unwrap();
        assert_eq!(resp.status(), 405);
    }

    #[tokio::test]
    async fn test_post_login_returns_405() {
        let state = test_state();
        let resp = handle(req("POST", "/_kanidm-auth/login"), state)
            .await
            .unwrap();
        assert_eq!(resp.status(), 405);
    }

    #[tokio::test]
    async fn test_unknown_path_returns_404() {
        let state = test_state();
        let resp = handle(req("GET", "/unknown-path"), state).await.unwrap();
        assert_eq!(resp.status(), 404);
    }

    #[tokio::test]
    async fn test_unknown_kanidm_subpath_returns_404() {
        let state = test_state();
        let resp = handle(req("GET", "/_kanidm-auth/nonexistent"), state)
            .await
            .unwrap();
        assert_eq!(resp.status(), 404);
    }

    // ── /_kanidm-auth/login ──────────────────────────────────────────────────

    #[tokio::test]
    async fn test_login_issues_pkce_redirect_with_encrypted_flow_cookie() {
        let state = test_state();
        let resp = handle(req("GET", "/_kanidm-auth/login?return=%2Fdashboard"), state)
            .await
            .unwrap();

        assert_eq!(resp.status(), 302);

        // Location must point at the mock OIDC authorization endpoint.
        let loc = header_str(&resp, "location");
        assert!(
            loc.starts_with("https://test.example.com/authorize"),
            "unexpected auth URL: {loc}"
        );
        // PKCE S256 parameters must be present.
        assert!(loc.contains("code_challenge="), "missing code_challenge");
        assert!(loc.contains("code_challenge_method=S256"), "missing S256");
        // CSRF state and nonce must be present.
        assert!(loc.contains("state="), "missing state param");
        assert!(loc.contains("nonce="), "missing nonce param");

        // Flow cookie must be set with the correct security attributes.
        let set_cookie = header_str(&resp, "set-cookie");
        assert!(
            set_cookie.starts_with("__Host-kanibr-flow="),
            "unexpected cookie name: {set_cookie}"
        );
        assert!(set_cookie.contains("HttpOnly"), "missing HttpOnly");
        assert!(set_cookie.contains("Secure"), "missing Secure");
        assert!(set_cookie.contains("SameSite=Lax"), "missing SameSite=Lax");

        // The flow cookie must be a valid sealed blob (decryptable with test key).
        let cookie_value = set_cookie
            .split(';')
            .next()
            .unwrap()
            .trim_start_matches("__Host-kanibr-flow=");
        let crypto = CryptoKeys::new(&[0xAB; 32]);
        let flow = crate::crypto::open_flow_cookie(cookie_value, &crypto, "test-service")
            .expect("flow cookie should decrypt");
        assert_eq!(flow.return_uri, "/dashboard");
        assert!(!flow.pkce_verifier.is_empty());
        assert!(!flow.state.is_empty());
        assert!(!flow.nonce.is_empty());
    }

    #[tokio::test]
    async fn test_login_without_return_defaults_to_root() {
        let state = test_state();
        let resp = handle(req("GET", "/_kanidm-auth/login"), state)
            .await
            .unwrap();
        assert_eq!(resp.status(), 302);
        // The sealed flow cookie must encode "/" as return_uri.
        let set_cookie = header_str(&resp, "set-cookie");
        let cookie_value = set_cookie
            .split(';')
            .next()
            .unwrap()
            .trim_start_matches("__Host-kanibr-flow=");
        let crypto = CryptoKeys::new(&[0xAB; 32]);
        let flow = crate::crypto::open_flow_cookie(cookie_value, &crypto, "test-service")
            .expect("flow cookie should decrypt");
        assert_eq!(flow.return_uri, "/");
    }

    // ── /_kanidm-auth/callback ───────────────────────────────────────────────

    #[tokio::test]
    async fn test_callback_provider_error_returns_502() {
        let state = test_state();
        let resp = handle(
            req(
                "GET",
                "/_kanidm-auth/callback?error=access_denied&error_description=User+denied",
            ),
            state,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 502);
        assert_eq!(header_str(&resp, "cache-control"), "no-store");
        assert_eq!(header_str(&resp, "pragma"), "no-cache");
        assert_eq!(header_str(&resp, "referrer-policy"), "no-referrer");
    }

    #[tokio::test]
    async fn test_callback_missing_flow_cookie_returns_400() {
        let state = test_state();
        let resp = handle(
            req("GET", "/_kanidm-auth/callback?code=abc&state=xyz"),
            state,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 400);
    }

    #[tokio::test]
    async fn test_callback_malformed_flow_cookie_returns_400() {
        let state = test_state();
        let resp = handle(
            hyper::Request::builder()
                .method("GET")
                .uri("/_kanidm-auth/callback?code=abc&state=xyz")
                .header("cookie", "__Host-kanibr-flow=notvalidbase64!!!")
                .body(())
                .unwrap(),
            state,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 400);
    }

    #[tokio::test]
    async fn test_callback_csrf_mismatch_returns_400() {
        // Seal a valid flow cookie, then send the wrong `state` query param.
        let crypto = Arc::new(CryptoKeys::new(&[0xAB; 32]));
        let state = ServiceState::new_for_test(test_service_config(), Arc::clone(&crypto));

        let flow = crate::crypto::FlowState {
            state: "correct-state".to_string(),
            nonce: "some-nonce".to_string(),
            pkce_verifier: "some-verifier".to_string(),
            return_uri: "/".to_string(),
            expires_at: unix_now() + 600,
            service_name: "test-service".to_string(),
        };
        let cookie_val = crate::crypto::seal_flow_cookie(&flow, &crypto).unwrap();
        let cookie_header = format!("__Host-kanibr-flow={cookie_val}");

        let resp = handle(
            hyper::Request::builder()
                .method("GET")
                // state=WRONG doesn't match flow.state
                .uri("/_kanidm-auth/callback?code=abc&state=WRONG")
                .header("cookie", &cookie_header)
                .body(())
                .unwrap(),
            state,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 400);
    }

    #[tokio::test]
    async fn test_callback_missing_code_returns_400() {
        let crypto = Arc::new(CryptoKeys::new(&[0xAB; 32]));
        let state = ServiceState::new_for_test(test_service_config(), Arc::clone(&crypto));

        let flow = crate::crypto::FlowState {
            state: "s".to_string(),
            nonce: "n".to_string(),
            pkce_verifier: "v".to_string(),
            return_uri: "/".to_string(),
            expires_at: unix_now() + 600,
            service_name: "test-service".to_string(),
        };
        let cookie_val = crate::crypto::seal_flow_cookie(&flow, &crypto).unwrap();

        // No `code` param — only `state` matching the flow.
        let resp = handle(
            hyper::Request::builder()
                .method("GET")
                .uri("/_kanidm-auth/callback?state=s")
                .header("cookie", format!("__Host-kanibr-flow={cookie_val}"))
                .body(())
                .unwrap(),
            state,
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), 400);
    }

    // ── Helper function unit tests ───────────────────────────────────────────

    #[test]
    fn test_safe_redirect_valid_paths() {
        assert_eq!(safe_redirect("/"), "/");
        assert_eq!(safe_redirect("/dashboard"), "/dashboard");
        assert_eq!(safe_redirect("/a/b/c?q=1"), "/a/b/c?q=1");
    }

    #[test]
    fn test_safe_redirect_absolute_url_rejected() {
        assert_eq!(safe_redirect("https://evil.com"), "/");
        assert_eq!(safe_redirect("http://evil.com/path"), "/");
    }

    #[test]
    fn test_safe_redirect_protocol_relative_rejected() {
        assert_eq!(safe_redirect("//evil.com"), "/");
    }

    #[test]
    fn test_safe_redirect_backslashes_rejected() {
        assert_eq!(safe_redirect("/\\evil.com"), "/");
        assert_eq!(safe_redirect("/path\\segment"), "/");
    }

    #[test]
    fn test_safe_redirect_no_leading_slash() {
        assert_eq!(safe_redirect("relative/path"), "/");
    }

    #[test]
    fn test_safe_redirect_empty() {
        assert_eq!(safe_redirect(""), "/");
    }

    #[test]
    fn test_safe_redirect_scheme_without_slash_rejected() {
        // These don't start with "/" so they're rejected.
        assert_eq!(safe_redirect("javascript:alert(1)"), "/");
        assert_eq!(
            safe_redirect("data:text/html,<script>alert(1)</script>"),
            "/"
        );
    }

    #[test]
    fn test_safe_redirect_colon_in_query_allowed() {
        // Colons in query parameters are valid.
        assert_eq!(safe_redirect("/search?time=10:30"), "/search?time=10:30");
    }

    #[test]
    fn test_safe_redirect_control_characters_rejected() {
        assert_eq!(safe_redirect("/safe\r\nlocation"), "/");
        assert_eq!(safe_redirect("/safe\u{7f}location"), "/");
    }

    #[test]
    fn test_safe_redirect_oversized_path_rejected() {
        assert_eq!(safe_redirect(&format!("/{}", "a".repeat(2048))), "/");
    }

    #[test]
    fn test_sanitize_header_valid() {
        assert_eq!(
            sanitize_header_value("user@example.com"),
            Some("user@example.com")
        );
        assert_eq!(sanitize_header_value("Test User"), Some("Test User"));
        assert_eq!(sanitize_header_value("admins,ops"), Some("admins,ops"));
    }

    #[test]
    fn test_sanitize_header_control_chars_rejected() {
        assert_eq!(sanitize_header_value("bad\x00value"), None);
        assert_eq!(sanitize_header_value("bad\nvalue"), None);
        assert_eq!(sanitize_header_value("bad\rvalue"), None);
    }

    #[test]
    fn test_sanitize_header_high_bytes_rejected() {
        assert_eq!(sanitize_header_value("caf\u{e9}"), None);
    }

    #[test]
    fn test_sanitize_header_tab_allowed() {
        assert_eq!(
            sanitize_header_value("value\twith\ttab"),
            Some("value\twith\ttab")
        );
    }
}
