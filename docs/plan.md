# Kanibr implementation plan

## Problem and approach

Build a Rust authentication gateway for Caddy `forward_auth` that delegates login to a separate Kanidm OAuth2/OIDC service integration for each protected virtual host. Each configured integration listens on its own Unix socket. The daemon remains stateless across requests and restarts: browser cookies carry both short-lived OAuth flow state and authenticated session state, protected by a stable operator-provided secret.

The implementation will use OAuth2 Authorization Code flow with PKCE S256, OIDC discovery, nonce/state validation, and Kanidm's ES256-signed identity token. Caddy will route `/_kanidm-auth/*` on each protected host to the same per-service socket used by `forward_auth`.

## Confirmed behavior

- Reserve `/_kanidm-auth/*` on every protected virtual host.
- Use one Unix socket per configured Kanidm service integration.
- Trust Kanidm's per-integration scope mapping as the authorization decision; do not add local group rules.
- Issue a local signed session cookie whose expiry never exceeds the validated OIDC token expiry.
- Do not store login/session state in memory or on disk.
- Return `Remote-User`, `Remote-Name`, `Remote-Email`, and `Remote-Groups` on successful auth checks.
- Configure all services through `KANIBR_`-prefixed environment variables.
- Group service settings by a user-selected key, inferred from variables shaped as `KANIBR_<CONFIG_KEY>_<SETTING>`.

## Configuration contract

Global:

- `KANIBR_COOKIE_SECRET`: base64-encoded 32-byte-or-longer signing/encryption secret; required and stable across restarts.
- `KANIBR_LOG`: optional tracing filter.

For each `<CONFIG_KEY>`, discovered from `KANIBR_<CONFIG_KEY>_SERVICE_NAME`:

- `KANIBR_<CONFIG_KEY>_SERVICE_NAME`: human-readable unique service name.
- `KANIBR_<CONFIG_KEY>_ISSUER_URL`: client-specific Kanidm issuer, such as `https://idm.example.com/oauth2/openid/myapp/`.
- `KANIBR_<CONFIG_KEY>_CLIENT_ID`: Kanidm integration name/client ID.
- `KANIBR_<CONFIG_KEY>_CLIENT_SECRET`: Kanidm basic secret.
- `KANIBR_<CONFIG_KEY>_EXTERNAL_URL`: protected origin, such as `https://app.example.com`; callback is derived as `/_kanidm-auth/callback`.
- `KANIBR_<CONFIG_KEY>_SOCKET_PATH`: absolute Unix socket path.
- `KANIBR_<CONFIG_KEY>_SCOPES`: optional space-delimited scopes, defaulting to `openid profile email groups_name`.

Configuration parsing will reject incomplete groups, duplicate service names/socket paths/external origins, malformed URLs, weak secrets, non-absolute socket paths, unknown service settings, and unsafe config keys. Secrets must never appear in logs or error output.

## HTTP contract

- `GET /auth`: validate the service-specific session cookie. Return `200` plus identity headers when valid. Otherwise return `302` to `/_kanidm-auth/login`, preserving only the original relative path/query from Caddy's `X-Forwarded-Uri`.
- `GET /_kanidm-auth/login`: generate CSRF state, OIDC nonce, and PKCE verifier; place these plus the safe relative return URI and a short expiry in an authenticated-encrypted, `Secure`, `HttpOnly`, `SameSite=Lax` flow cookie; redirect to Kanidm.
- `GET /_kanidm-auth/callback`: validate provider errors, the sealed flow cookie, expiry, CSRF state, and OIDC nonce; exchange the code using the `oauth2` crate and PKCE; validate ID-token signature, issuer, audience, and time claims against discovered metadata/JWKS; issue the local session JWT and redirect to the original relative URI.
- `GET /_kanidm-auth/logout`: clear local flow/session cookies and redirect to `/`. Provider-wide logout is intentionally excluded because it would affect other Kanidm sessions.
- Other paths/methods return explicit `404`/`405` responses. OAuth/provider failures return safe user-facing errors and structured logs without token or secret disclosure.

Cookie names will be host-only (`__Host-` prefix), so sessions cannot cross virtual hosts. Session claims will bind the cookie to the configured service/client and include only the normalized identity fields needed for Caddy headers. Header values will be rejected if they contain invalid HTTP header bytes.

## Implementation todos

1. Establish project structure and dependencies for async Unix-socket HTTP serving, OAuth2/OIDC, JWT/AEAD cookies, environment parsing, structured errors, tracing, and serialization.
2. Implement strict environment discovery and validation for global settings and arbitrarily many grouped service integrations.
3. Implement startup OIDC discovery and per-service runtime construction, including an HTTP client that does not follow redirects and validated issuer/JWKS metadata.
4. Implement stateless encrypted OAuth-flow cookies and signed session JWTs, including key separation, expiry checks, service binding, cookie attributes, and identity-claim normalization.
5. Implement OAuth login/callback/logout and forward-auth routes with PKCE S256, CSRF state, nonce, safe return-path handling, identity response headers, and explicit failures.
6. Implement concurrent per-service Unix listeners, stale-socket safety, restrictive socket permissions, graceful shutdown, and socket cleanup.
7. Add unit and integration coverage for config grouping, malformed/tampered/expired cookies, cross-service replay, redirect sanitization, claim/header conversion, OAuth success/failure paths with a mock provider, and Unix-socket HTTP behavior.
8. Document Kanidm integration setup, environment variables, secret generation, Caddy routing/`forward_auth` examples, socket ownership/permissions, logout behavior, and operational startup.
9. Run the repository's formatter, lints, and complete test suite; resolve all introduced failures.
10. Provide a Nix flake with reproducible package and development-shell outputs plus a secure multi-service NixOS module using systemd credentials.
11. Support loading global and per-service secrets from mutually exclusive `*_FILE` environment variables and pass NixOS systemd credential paths directly to the daemon.

## Notes and considerations

- Kanidm requires confidential clients to authenticate with HTTP Basic, supports/requires PKCE S256, and signs OIDC ID tokens with ES256 by default.
- Each Kanidm integration must map all requested scopes, including `openid`; `groups_name` is used for readable `Remote-Groups`.
- OIDC discovery is performed at startup. Startup fails if any configured integration cannot be discovered or validated rather than launching a partially working daemon.
- No refresh tokens will be requested or persisted. Expired local sessions restart the authorization flow; an existing Kanidm SSO session should make this effectively transparent.
- Socket paths are configuration, not persistent application state. An existing path is removed only when it is verifiably a Unix socket; regular files are never overwritten.
- Assumption from the supplied examples: `KANIBR_CONFIG_A_SERVICE_NAME=...` and `KANIBR_OTHER_CONFIG_SERVICE_NAME=...` define groups named `CONFIG_A` and `OTHER_CONFIG`. This can be adjusted before implementation if a different split was intended.
- The NixOS module accepts secret file names as strings and loads their contents with systemd credentials, preventing cookie and client secrets from being copied into the Nix store.
