# Kanibr Operator Guide

`kanibr` is a stateless authentication gateway for Caddy's `forward_auth`
directive.  It delegates login to Kanidm OAuth2/OIDC service integrations
and issues short-lived, service-bound session cookies, keeping no persistent
state across requests or restarts.

---

## 1. Kanidm integration setup

For each protected application you need one Kanidm OAuth2/OIDC service
integration.

1. Create a confidential OAuth2 client in Kanidm:
   ```
   kanidm system oauth2 create myapp "My Application" https://app.example.com
   ```
2. Retrieve the generated HTTP Basic client secret:
   ```
   kanidm system oauth2 show-basic-secret myapp
   ```
   Kanidm requires PKCE S256 by default; no compatibility options need to be
   enabled.
3. Add the callback redirect URI:
   ```
   kanidm system oauth2 add-redirect-url myapp \
       https://app.example.com/_kanidm-auth/callback
   ```
4. Map the required scopes to a group (or to all users):
   ```
   kanidm system oauth2 update-scope-map myapp \
       idm_all_persons openid profile email groups_name
   ```
5. Confirm the client configuration:
   ```
   kanidm system oauth2 get myapp
   ```
   The client-specific issuer is
   `https://idm.example.com/oauth2/openid/myapp/`.

---

## 2. Generating the cookie secret

The cookie secret is used to derive keys for AES-256-GCM flow-cookie
encryption and HS-256 session JWT signing.  It must be at least 32 bytes,
base64-encoded, and stable across restarts (regenerating it invalidates all
active sessions).

```bash
openssl rand -base64 32
# → e.g. 3dPyCByvGtLFHJz5nMPvlJjBOqJxTq4M9e/OQ4Ia+ek=
```

Store the result in `KANIBR_COOKIE_SECRET`.

---

## 3. Environment variables

### Global

| Variable                    | Required | Description                                          |
|-----------------------------|----------|------------------------------------------------------|
| `KANIBR_COOKIE_SECRET`      | one of   | Base64-encoded signing/encryption secret (≥ 32 B).   |
| `KANIBR_COOKIE_SECRET_FILE` | one of   | File containing the base64-encoded cookie secret.   |
| `KANIBR_LOG`                | no       | `tracing` filter string (e.g. `info`, `debug,hyper=warn`). |

`KANIBR_COOKIE_SECRET` and `KANIBR_COOKIE_SECRET_FILE` are mutually exclusive.

### Per-service (`<KEY>` = any `A-Z0-9_` label, e.g. `APP`)

| Variable                          | Required | Description                                                            |
|-----------------------------------|----------|------------------------------------------------------------------------|
| `KANIBR_APP_SERVICE_NAME`         | **yes**  | Human-readable unique service name.                                    |
| `KANIBR_APP_ISSUER_URL`           | **yes**  | Client-specific Kanidm OIDC issuer URL.                                |
| `KANIBR_APP_CLIENT_ID`            | **yes**  | Kanidm integration name / client ID.                                   |
| `KANIBR_APP_CLIENT_SECRET`        | one of   | Kanidm basic client secret.                                            |
| `KANIBR_APP_CLIENT_SECRET_FILE`   | one of   | File containing the Kanidm basic client secret.                        |
| `KANIBR_APP_EXTERNAL_URL`         | **yes**  | Protected origin, e.g. `https://app.example.com/`.                    |
| `KANIBR_APP_SOCKET_PATH`          | **yes**  | Absolute Unix socket path, e.g. `/run/kanibr/app.sock`.               |
| `KANIBR_APP_SCOPES`               | no       | Space-separated OIDC scopes (default: `openid profile email groups_name`). Must include `openid`. |
| `KANIBR_APP_SESSION_TTL`          | no       | Session lifetime in seconds (default: `43200`, 12 h).                  |

Multiple services are configured by using different `<KEY>` labels:
```
KANIBR_APP_SERVICE_NAME=my-app
KANIBR_API_SERVICE_NAME=my-api
```

For each service, `CLIENT_SECRET` and `CLIENT_SECRET_FILE` are mutually
exclusive. Secret files may end with a Unix or Windows newline; only those
trailing newline characters are removed.

---

## 4. Running kanibr

```bash
export KANIBR_COOKIE_SECRET_FILE="/run/secrets/kanibr-cookie"
export KANIBR_APP_SERVICE_NAME="my-app"
export KANIBR_APP_ISSUER_URL="https://idm.example.com/oauth2/openid/myapp/"
export KANIBR_APP_CLIENT_ID="myapp"
export KANIBR_APP_CLIENT_SECRET_FILE="/run/secrets/kanibr-myapp-client"
export KANIBR_APP_EXTERNAL_URL="https://app.example.com/"
export KANIBR_APP_SOCKET_PATH="/run/kanibr/app.sock"

kanibr
```

`kanibr` will:
1. Validate all configuration and reject incomplete or conflicting settings.
2. Perform OIDC discovery for every service (startup aborts if any fails).
3. Bind one Unix socket per service.
4. Serve requests until `SIGINT` or `SIGTERM`, then remove socket files.

### Socket ownership and permissions

`kanibr` creates sockets with mode `0660`.  The socket directory must be
writable by the user running `kanibr`.  Caddy (the forward_auth client) and
the `kanibr` process must share a Unix group (or the directory can be
world-readable — but prefer a shared group).

When running outside the supplied NixOS module, start kanibr with a restrictive
umask such as `0007` and keep the socket directory inaccessible to untrusted
local users. The NixOS module applies both settings automatically.

If `SOCKET_PATH` already exists as a **socket file** at startup it is removed
and reused.  If it exists as any other file type, startup fails to prevent
overwriting unexpected files.

---

## 5. Caddy configuration

For each protected site, place the public authentication endpoints before the
forward-auth check in a `route` block. This prevents the callback itself from
being intercepted by `forward_auth`:

```caddyfile
app.example.com {
    route {
        # Auth endpoints must bypass forward_auth.
        handle /_kanidm-auth/* {
            reverse_proxy unix//run/kanibr/app.sock
        }

        # Forward-auth check for every protected request.
        forward_auth unix//run/kanibr/app.sock {
            uri /auth
            copy_headers Remote-User Remote-Name Remote-Email Remote-Groups
        }

        reverse_proxy localhost:8080
    }
}
```

Caddy sets the `X-Forwarded-Uri` header with the original request path and
query; kanibr uses this to redirect back after login. As a defense against
directive-order mistakes, `/auth` also returns `200` for the three public
`/_kanidm-auth/` endpoints, allowing Caddy to continue to their reverse proxy
instead of recursively redirecting them to login.

---

## 6. HTTP contract

| Method | Path                       | Description                                         |
|--------|----------------------------|-----------------------------------------------------|
| GET    | `/auth`                    | Forward-auth check; 200 for public auth routes or a valid session, 302 to login for navigations, 401 for other requests (`Sec-Fetch-Mode` not `navigate`). |
| GET    | `/_kanidm-auth/login`      | Initiate OAuth2/OIDC login with PKCE S256.         |
| GET    | `/_kanidm-auth/callback`   | OAuth2 callback; validates state/nonce/code.       |
| GET    | `/_kanidm-auth/logout`     | Clears session and flow cookies, redirects to `/`. |
| Other  | —                          | 404 / 405 as appropriate.                           |

### Identity headers (on successful auth)

| Header         | Source                                             |
|----------------|----------------------------------------------------|
| `Remote-User`  | `preferred_username` claim, falling back to `sub`. |
| `Remote-Name`  | `name` claim.                                      |
| `Remote-Email` | `email` claim.                                     |
| `Remote-Groups`| `groups` claim, comma-joined.                      |

Header values containing non-printable or non-ASCII bytes are silently omitted.

---

## 7. Session and cookie behaviour

- **Flow cookie** (`__Host-kanibr-flow`): AES-256-GCM encrypted, 10-minute
  TTL, cleared after successful callback or logout.
- **Session cookie** (`__Host-kanibr-session`): HS-256 signed JWT, expiry
  set by `SESSION_TTL` (default 12 h), independent of the short-lived OIDC
  ID token. A user disabled in Kanidm keeps access until the session expires.
- Both cookies use `__Host-` prefix (requires HTTPS), `Secure`, `HttpOnly`,
  `SameSite=Lax`, `Path=/`.
- Cookie values are capped below common browser cookie limits. Excessive OIDC
  claim data is rejected rather than creating a session that browsers cannot
  return reliably.
- Login, callback, and logout responses disable caching and referrer
  propagation so OAuth codes and state values are not forwarded to the
  protected application through the `Referer` header.
- No refresh tokens are stored; an expired session restarts the login flow.
  An active Kanidm SSO session makes this transparent to the user.
  Only page navigations are redirected to login; background requests
  (fetch/XHR, websockets) get `401` so they don't start stray OAuth flows.
- **Provider logout** is intentionally excluded.  `/_kanidm-auth/logout`
  only clears the local cookies and does not invalidate the Kanidm SSO
  session; other Kanidm-protected applications remain logged in.

---

## 8. Security notes

- `KANIBR_COOKIE_SECRET` and `KANIBR_*_CLIENT_SECRET` values must never
  appear in logs.  `kanibr` does not log secrets.
- The cookie secret must be rotated by restarting the process with a new
  value; all existing sessions are immediately invalidated.
- Use a dedicated Unix socket directory readable only by the Caddy and
  kanibr users.
- Kanidm's scope mapping controls what claims are returned.  `kanibr` trusts
  the OIDC provider's scope decision and does not add local group rules.
- OIDC ID tokens are checked for signature, issuer, audience, expiry, nonce,
  and (when present) access-token hash. OAuth state and PKCE verifier values
  remain in an authenticated-encrypted, short-lived browser cookie.

---

## 9. Nix

The repository flake provides:

- `packages.<system>.kanibr` and the default package;
- `devShells.<system>.default` with the Rust toolchain, Clippy, rustfmt, and
  rust-analyzer;
- `nixosModules.kanibr` and `nixosModules.default`.

Build the package or enter the development shell with:

```bash
nix build
nix develop
```

### NixOS module

Import the module from the flake and configure one attribute for every Kanidm
integration. Attribute names are the exact uppercase configuration grouping
keys and may contain only `A-Z`, `0-9`, and `_`.

```nix
{
  inputs.kanibr.url = "github:OWNER/kanibr";

  outputs = { nixpkgs, kanibr, ... }: {
    nixosConfigurations.host = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        kanibr.nixosModules.default
        {
          services.kanibr = {
            enable = true;
            cookieSecretFile = "/run/secrets/kanibr-cookie";

            services.APP = {
              serviceName = "my-app";
              issuerUrl = "https://idm.example.com/oauth2/openid/myapp/";
              clientId = "myapp";
              clientSecretFile = "/run/secrets/kanibr-myapp-client";
              externalUrl = "https://app.example.com";
              # Defaults to /run/kanibr/app.sock.
            };
          };

          # The module creates this group and owns its sockets with mode 0660.
          users.users.caddy.extraGroups = [ "kanibr" ];
        }
      ];
    };
  };
}
```

Both secret options are strings naming runtime files rather than Nix paths.
The module loads them as systemd credentials and passes their credential paths
directly to kanibr through the `*_FILE` variables. No shell wrapper or
secret-valued environment variables are used, and secret values are not copied
into the Nix store. The cookie secret file contains the base64 value generated
in section 2, and each client secret file contains the corresponding Kanidm
HTTP Basic secret.
