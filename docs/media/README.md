# Immich 4.0.1 and Jellyfin 12.4 candidate profiles

## Modern mode

See [three admission modes](../private/README.md). The sections below describe the historical app-aware compatibility policy and original regression evidence. Modern browser/header-authorized requests pass through without app-specific parsers; only explicitly enabled native routes can be reached before application authentication. Deploy with the new browser secret and ticket Durable Object binding.

These policies extend the gateway to native media applications while retaining the actual application's authentication and authorization. Jellyfin passed local real-application workerd testing; Immich is a source-reviewed candidate with a pinned container integration workflow. They are independently version-pinned, do not add another login, and are **not** deployed production configurations. No blanket bypass for API or media paths is present.

Source versions inspected:

- [Immich v4.0.1](https://github.com/immich-app/immich/tree/v4.0.1), `276e3c4d6ad2090ae82fbd530a3cef6912ecae1a`.
- [Jellyfin server v12.4](https://github.com/jellyfin/jellyfin/tree/v12.4), `83d0d0e7f76e23e2e085c8ff67d28b772d35967d`, and official [Jellyfin Web v12.4](https://github.com/jellyfin/jellyfin-web/tree/v12.4).

## App profiles

|                            | Immich v4.0.1                                                                                | Jellyfin 12.4                                                                            |
| -------------------------- | -------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------- |
| [Profile](../../profiles/) | `immich-v4.0.1.yaml`                                                                         | `jellyfin-v12.4.yaml`                                                                    |
| Public UI assets           | Exact login shell, named assets, `/_app/immutable/`                                          | Exact web entry points and `/web/` static assets                                         |
| Public discovery           | `.well-known/immich`, exact server info/config/features                                      | Exact system ping/public info, branding and public user list                             |
| Public login               | `/api/auth/login`, flat bounded JSON                                                         | `/Users/AuthenticateByName`, flat bounded JSON with explicit case-insensitive properties |
| Native credentials         | `x-immich-user-token`, `x-immich-session-token`, `sessionKey`, Bearer, `immich_access_token` | Modern `Authorization: MediaBrowser ... Token=...`, modern `ApiKey` query                |
| Fixed first-use check      | `GET /api/users/me`, nonempty `id`                                                           | `GET /Users/Me`, nonempty `Id` for `Accept: application/json`                            |
| Recognition retention      | One day                                                                                      | One day                                                                                  |

The origin must be set up **before** enabling the gateway; first-time administrator initialization is deliberately protected. Follow the main deployment instructions, pin the chosen profile and exact hostname, retain TLS and secret enforcement on all origin ingress, and preserve the native app's session controls. Keep an administrative path that is private and independent of the public gateway for setup/recovery. Use the app's native password login (not trusted-header or no-auth mode).

### Immich scope

Password sessions are the initial scope. The fixed identity endpoint requires a valid user session allowed to read its own identity. API keys, shared links and anonymous share URLs are deliberately excluded; the strict policy denies known higher-priority sharing/API-key headers and query names even when a recognized credential is present. This prevents an admitted session from being paired with another credential that the origin might prioritize. Scoped casting sessions using `sessionKey` may not be authorized to call `/api/users/me`; those will fail closed. OAuth, passkey/mobile-code exchanges, backup-orchestrator UI, public sharing, native device-specific behavior, and real casting have not been verified; do not enable broad route exceptions to make them work.

Native app discovery uses `/.well-known/immich` and the exact public server information routes. Regular photo uploads and downloads remain protected and stream without Worker JSON inspection. The underlying application still parses authenticated uploads and must be patched, including vulnerabilities in metadata parsing or other post-auth handling. The gateway does **not** claim to prevent a particular Immich CVE. If a user-visible authenticated deep link is loaded without a session, the fail-closed gateway may return 401 rather than render the login UI; open `/auth/login` or `/` first.

### Jellyfin scope

Jellyfin 12.4 disables legacy authorization by default. This profile intentionally rejects `X-Emby-Authorization`, `X-Emby-Token`, `X-MediaBrowser-Token`, `Emby` scheme and legacy `api_key` query. Compatibility with legacy clients must not be obtained by silently opening media routes. The modern `MediaBrowser` header can contain only well-formed parameterized metadata; device fields are not credentials. Query `ApiKey` is accepted case-insensitively to match ASP.NET routing. Fixed first-use validation uses a synthesized minimal `MediaBrowser Token="…"` authorization header, not a token-bearing validator URL. `GET /Users/Me` returns an actual native user identity, not a service key; server API keys without an associated user are not supported.

The API's exact public paths and login JSON field names have explicit case-insensitive matching, but static path prefixes remain case-sensitive. Duplicate case variants are rejected before origin parsing. Browser login uses `/Users/Public` and branding, which are intentional remaining exposure; remove `/Users/Public` only after testing a manual-login-only client. Quick Connect status is allowed for UI compatibility, but anonymous Quick Connect creation/exchange, password reset, plugins that introduce public routes and legacy credentials are not supported. Disable Quick Connect if it is not being separately modeled/tested. Query credentials on media or socket URLs are a native client behavior: never log raw query strings, signed URLs, auth headers or cookies, and never share them. The Worker stores only scoped HMAC fingerprints.

## Security model changes

`credentialPolicy` is an opt-in schema-v2 setting. Existing LibreChat and Open WebUI profiles retain their established transport semantics. New strict profiles reject blocked credential sources, malformed credential syntax and conflicting token values before selecting a public or private route. Matching the same token in more than one declared channel is permitted; different values fail closed. `header` accepts bounded literal custom X-headers, `query` accepts a literal name and requires an explicit non-query validator transport, and `parameter` accepts a bounded, strictly parsed Authorization field, with one declared token parameter. Duplicate parameter keys (also case variants) and duplicate query credentials are rejected. Validation is scoped to a fixed path and transport, never the caller's destination or query. Profile configuration is trusted; origin credentials cannot be used to choose a validator URL.

`caseInsensitiveExact` affects only the specified route's literal exact paths, not prefixes or other routes. `caseInsensitiveProperties` is an explicit root-object option, used for Jellyfin's case-insensitive binding. The parser never reserializes submitted JSON; duplicate decoded field names, arrays, prototype-sensitive keys, unintended nested objects, invalid UTF-8, content types and excess body bytes are rejected. Public endpoints remain reachable with valid syntactic requests. This is a preventive exposure boundary, not a universal exploit filter, a second factor, or a substitute for application fixes. Workers KV still records historical recognition, not current authorization or revocation; recognized stale credentials can reach an origin which must reject them independently.

## Isolated acceptance

```sh
npm ci
npm test
npm run test:runtime
# Official standalone Jellyfin, FFmpeg, Linux loopback test:
JELLYFIN_BIN=/path/to/jellyfin/jellyfin bash test/media/jellyfin-local.sh
# Docker Compose, fresh ephemeral pinned Immich stack, no production data:
bash test/media/immich-local.sh
```

The real-app harness executes the gateway in workerd, records origin method/path **only**, and creates a synthetic administrator in an explicitly uninitialized loopback fixture. It asserts zero origin calls for protected and malformed anonymous requests, a separate fixed-validator request for unknown credentials, a positive native login and first-use/recognized flows, and origin-side revocation after logout. Immich tests a tiny generated fixture image upload/download; Jellyfin tests a silent synthetic video range request. Do not point the harness at an existing instance. The workflow uses pinned upstream releases, an isolated database and local ports, and removes its own Compose project/volumes. No live production data or actual exploit payloads are used.

Full browser and mobile/TV UI, actual app WebSocket transport, OAuth/passkeys/Quick Connect, restricted scope handling, real production rate-limits, origin bypass enforcement, and production deployments are outside the verified scope. Local real Jellyfin 12.4 (official portable binary) passed 17 zero-origin negative cases, public discovery and UI asset reads, native MediaBrowser header and modern query-token validation/recognition, actual 206 byte-range media streaming, and revocation after logout. The Immich container suite requires a Docker-enabled runner; source and unit checks alone are not evidence of real-app compatibility. See the PR and exact CI run for resulting status.
