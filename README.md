# wingman-api-gateway

Personal API keys for the [Wingman platform](https://github.com/adrianliechti/wingman).

- **Users** sign in via Keycloak and create, view and revoke their own keys, e.g. for opencode.
- **Admins** see all keys of all users, revoke them, block users and view an audit log.
- **Gateway:** requests to `/v1/*` with a valid key are forwarded to the platform, with the owner's email as `X-Forwarded-User`. This lets **Wingman Insights** attribute cost and usage to each individual user.

```mermaid
flowchart LR
    tools(["opencode, scripts, apps"])
    idp(["OIDC provider<br/>e.g. Keycloak"])
    gw["<b>wingman‑api‑gateway</b><br/>checks the key, sets the user"]
    platform["Wingman platform"]
    llm(["Any inference API"])
    insights["Wingman Insights<br/>cost and usage per user"]

    tools -- "Bearer wmk_…" --> gw
    idp -. "login to manage keys" .-> gw
    gw -- "X-Forwarded-User" --> platform
    platform --> llm
    platform -. "telemetry" .-> insights

    classDef main fill:#171717,stroke:#737373,stroke-width:2px,color:#ffffff
    class gw main
```

## Screenshots

Taken from a local demo instance with made-up users and keys.

![My API keys: list of own keys and usage instructions](docs/screenshots/keys.png)

| New key without expiry | Administration: keys |
|---|---|
| ![Dialog warning about a key that never expires](docs/screenshots/new-key.png) | ![All keys of all users](docs/screenshots/admin-keys.png) |
| **Administration: users** | **Audit log** |
| ![Users with one blocked account](docs/screenshots/admin-users.png) | ![Audit log of key and user changes](docs/screenshots/audit-log.png) |

## Security

- Keys: `wmk_` + 256 bits of randomness. Only the SHA-256 hash is stored. The plaintext is shown exactly once.
- All identity headers sent by the client (`X-Forwarded-*`, `X-Auth-Request-*`, `Authorization`, `Cookie` …) are removed before the request goes to the platform.
- Login via OIDC authorization code flow with PKCE (S256), state and nonce. Roles come from signed tokens (ID and access token) issued by the provider, optionally also from the userinfo endpoint.
- Sessions are stored server-side. The cookie is `HttpOnly`, `Secure`, `SameSite=Lax` and, over HTTPS, carries the `__Host-` prefix, so other subdomains cannot set or overwrite it. Blocking a user ends all of their sessions at once, and a blocked user never gets admin rights in the UI. Changes through the API are protected by a CSRF header and an origin check.
- Strict CSP without inline scripts, `frame-ancestors 'none'`, HSTS.
- **Keycloak sync** (every 10 minutes): if a user is deleted or disabled in Keycloak, or loses the role, their keys are blocked. If they regain access, this block is lifted. Blocks set by an admin stay in place. The sync also checks everyone with an open admin session: if they were deleted or disabled, or lost the admin role, their sessions end and the next login only gets the rights they still have.

> The platform trusts `X-Forwarded-User` (authorizer `header`). It must therefore be reachable **internally only**, i.e. only through this gateway and the chat (oauth2-proxy), never directly from outside.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `PUBLIC_URL` | – (required) | Public address, e.g. `https://wingman-api.example.com` |
| `OIDC_ISSUER` | – (required) | e.g. `https://auth.example.com/realms/example` |
| `OIDC_CLIENT_ID` / `OIDC_CLIENT_SECRET` | – (required) | Confidential OIDC client |
| `SESSION_SECRET` | – (required) | At least 32 characters, e.g. `openssl rand -hex 32` |
| `UPSTREAM_URL` | `http://platform:8080` | Internal address of the Wingman platform |
| `UPSTREAM_TOKEN` | empty | Optional bearer token sent to the platform |
| `CHAT_URL` | empty | Optional address of Wingman Chat, shown as a link in the account menu |
| `ACCESS_ROLE` | `access_wingman` | Role/group allowed to create and use keys. `*` = every signed-in user |
| `ADMIN_ROLE` | `wingman_api_admin` | Role/group for administration (`*` is not allowed) |
| `MAX_KEYS_PER_USER` | `10` | Active keys per user |
| `DEFAULT_KEY_DAYS` / `MAX_KEY_DAYS` | `90` / `365` | Key lifetime |
| `ALLOW_NO_EXPIRY` | `false` | Allow keys without an expiry date |
| `RATE_LIMIT_PER_MINUTE` | `300` | Requests per user and minute (also the burst size); `0` = unlimited |
| `MAX_CONCURRENT_REQUESTS` | `16` | Requests per user in flight, streams included; `0` = unlimited |
| `MAX_REQUEST_MB` | `50` | Maximum request body size in MiB; `0` = unlimited |
| `RUN_AS_UID` | `65532` in the image | If started as root, take over the database directory and switch to this user. Empty keeps root and logs a warning |
| `SYNC_INTERVAL` | `10m` with Keycloak, otherwise `0` | Keycloak sync; `0` turns it off |
| `SYNC_REQUIRE_ROLE` | `true` | The sync also checks the role (otherwise only "exists and enabled") |
| `KEYCLOAK_ADMIN_URL` | derived from the issuer | Admin API of the realm, if it lives at a different address, e.g. `https://kc-admin.internal/admin/realms/example` |
| `SESSION_TTL` | `8h` | Duration of a login session |
| `DB_PATH` | `/data/gateway.db` | SQLite database (volume) |
| `LISTEN_ADDR` | `:8080` | |
| `LOG_LEVEL` | `info` | `debug` for more output |

### OIDC providers

The gateway works with any OpenID Connect provider (Keycloak, Authentik, Zitadel, Entra ID, Authelia …). Everything is configurable through environment variables:

| Variable | Default | Description |
|---|---|---|
| `OIDC_SCOPES` | `openid profile email` | Requested scopes, separated by spaces or commas. `openid` is always added |
| `OIDC_ROLES_CLAIM` | `realm_access.roles` | Claim(s) containing roles or groups, several separated by commas. Dots descend into nested objects; a name that exists as a whole (e.g. `https://example.org/roles`) is used directly. Values may be lists or strings separated by spaces/commas |
| `OIDC_EMAIL_CLAIM` | `email` | Claim holding the email. It is the identity towards the platform and Insights |
| `OIDC_NAME_CLAIM` | `name` | Display name; falls back to `preferred_username` |
| `OIDC_REQUIRE_EMAIL_VERIFIED` | `false` | Only admit users with `email_verified: true`. **Turn this on for providers with self-registration**, otherwise someone could register with another person's email and act as that person |
| `OIDC_USERINFO` | `false` | Also read claims from the userinfo endpoint (for providers that don't put groups into the token) |
| `OIDC_LOGOUT_URL` | from discovery | The provider's logout address; `off` only signs out locally |

Claims are read from the ID token, from the access token (only if it is a validly signed JWT from the provider for this client: same `sub`, and `azp` or `aud` = client ID) and, if enabled, from the userinfo endpoint. The redirect URI is always `PUBLIC_URL` + `/callback`.

Examples:

| Provider | Settings |
|---|---|
| Keycloak, realm roles | defaults |
| Keycloak, client roles | `OIDC_ROLES_CLAIM=resource_access.wingman-api-gateway.roles` |
| Keycloak, groups | "Group Membership" mapper (without full path) on the client, `OIDC_ROLES_CLAIM=groups` |
| Authentik, Authelia | `OIDC_SCOPES=openid profile email groups`, `OIDC_ROLES_CLAIM=groups`, `SYNC_INTERVAL=0` |
| Entra ID | `OIDC_ISSUER=https://login.microsoftonline.com/<tenant>/v2.0`, app roles in the `roles` claim: `OIDC_ROLES_CLAIM=roles`; for the email possibly `OIDC_EMAIL_CLAIM=preferred_username` |
| Everyone may have keys | `ACCESS_ROLE=*`, admins still via `ADMIN_ROLE` |

The **sync** (blocking deleted or disabled users) uses the Keycloak admin API and is only available with Keycloak. It checks roles from `realm_access.roles` and `resource_access.<client>.roles`. For other claims (e.g. groups) it only checks whether the user exists and is enabled. With other providers: a user who loses access can no longer sign in, but their keys keep working until an admin blocks the user or the keys expire. Likewise an admin who loses the admin role keeps the admin UI until their session ends (`SESSION_TTL`).

## Keycloak setup

1. Create the realm role `wingman_api_admin` and assign it to the admins. `access_wingman` already exists.
2. Create a client `wingman-api-gateway`:
   - OpenID Connect, **client authentication on** (confidential), standard flow on, direct access grants off
   - PKCE method `S256`
   - Valid redirect URIs: `https://wingman-api.example.com/callback`
   - Valid post logout redirect URIs: `https://wingman-api.example.com/*`
   - Web origins: `https://wingman-api.example.com`
3. For the sync: turn on **Service accounts roles** on the client, then under *Service account roles* assign the client role `realm-management` → `view-users`. If client roles are used (`resource_access.<client>.roles`), also assign `view-clients`.

## Deployment

Every version tag publishes an image for amd64 and arm64:

```sh
docker pull ghcr.io/martj89/wingman-api-gateway:latest
```

Each image carries build provenance and an SBOM, e.g. `docker buildx imagetools inspect ghcr.io/martj89/wingman-api-gateway:latest --format '{{ json .Provenance }}'`. For reproducible deployments pin the digest (`…:1.2.0@sha256:…`).

You can also build it yourself from the `Dockerfile` in this repository (e.g. with Coolify's *Dockerfile* build pack). The container needs:

- a volume for `/data`
- access to the platform: on the same Docker network, with `UPSTREAM_URL` pointing to its internal name
- the required variables from the table above

## Development

```sh
(cd web && npm ci && npm run build)   # build the UI into internal/web/dist/app
go test -race ./...                    # includes an end-to-end test against a fake Keycloak
go run .                               # needs the required variables, DB_PATH=./dev.db
(cd web && npm run dev)                # Vite with live reload, proxies /api and /login to :8080
```

The UI (`web/`) uses the same stack as [wingman-chat](https://github.com/adrianliechti/wingman-chat): React, Tailwind CSS 4, Headless UI, lucide icons and sonner. The menu, select list, segmented control, avatar and confirmation dialog are taken from there (MIT license, © 2024 Adrian Liechti). The Go service embeds the built result and provides a JSON API under `/api/` for it. Changes through the API require the `X-CSRF-Token` header from `/api/me` and a matching `Origin`.

Layout:

| Package | Contents |
|---|---|
| `internal/gateway` | Key validation and reverse proxy (streaming) |
| `internal/web` | OIDC login, JSON API, serving the UI |
| `web/` | UI (React) |
| `internal/store` | SQLite: users, keys, sessions, audit log |
| `internal/keycloak` | Sync with the Keycloak admin API |
| `internal/keys` | Generating and hashing keys |
| `internal/app` | Wiring of all parts |
