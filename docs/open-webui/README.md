# Open WebUI v0.14.3: native-auth exposure filtering

## Modern mode

See [three admission modes](../private/README.md). The sections below describe the historical app-aware compatibility policy and original regression evidence. Modern browser/header-authorized requests pass through without app-specific parsers; only explicitly enabled native routes can be reached before application authentication. Deploy with the new browser secret and ticket Durable Object binding.

**Status:** version-pinned local integration candidate. Tested against the released Open WebUI 0.14.3 Python distribution and its actual authentication endpoints, not yet against a deployed Cloudflare zone or the owner's instance. Source tag [`v0.14.3`](https://github.com/open-webui/open-webui/tree/v0.14.3), commit `dd63cdd5ee1124ca10ac73bdea8fae7744dc5be5`.

## Scope and setup

Use [`profiles/open-webui-v0.14.3.yaml`](../../profiles/open-webui-v0.14.3.yaml) with an **already initialized** password-authenticated instance. Disable public registration and trusted-header authentication; retain the application's authentication, session validation, MFA, authorization and CSRF protections. Review and configure the correct public HTTPS `WEBUI_URL` (including scheme and port if nonstandard), exact CORS origin and secure cookies. Preserve `X-WebUI-Client`, `Origin` and `Sec-Fetch-Site` for the application; they describe client context, not authentication. Use a private origin with gateway-secret enforcement, as in the [deployment guide](../deployment/README.md). Do not enable API key access, SSO, LDAP, public sharing, native device-login or no-auth mode based on this profile; those flows are not supported or tested here. An existing human bearer session may be accepted by the fixed validator if the origin allows it; `/api/v1/auths/` deliberately rejects service/API keys. The browser's `token` cookie follows bearer precedence; refresh/MFA cookies are never ordinary credentials.

Build a staging Worker with the profile, set its public hostname and configure its separate private origin, KV, secrets and rate-limit bindings. For example, `GATEWAY_HOSTNAME=chat-staging.example.com node scripts/prepare-worker.js profiles/open-webui-v0.14.3.yaml`. The Wrangler build command must select this profile as well; otherwise it replaces the generated entry with its default profile. Never expose the app as an alternate origin or deploy this staging candidate without a compatibility pass.

## Pre-auth policy

| Surface                                                | Gateway policy                                                                    |
| ------------------------------------------------------ | --------------------------------------------------------------------------------- |
| `/`, `/auth`, specified build assets, `/manifest.json` | GET/HEAD only, zero body bytes, deny named framework-control headers              |
| `/api/config`                                          | GET only, zero body bytes, deny named headers                                     |
| Password signin                                        | Exact POST, JSON `email`/`password`, bounded lengths/body, rate limit             |
| Browser refresh                                        | Exact POST, bounded JSON, explicitly declared two-level browser proof, rate limit |
| Logout, MFA challenge                                  | Exact POST, empty body, rate limit                                                |
| MFA enrollment/confirmation, verification and recovery | Exact POST, strict per-route JSON fields and sizes, rate limit                    |
| Every other route (including WebSocket upgrades)       | Require recognized or origin-validated credential                                 |

The refresh proof is part of v0.14.3's browser key binding protocol. It is not verified by the Worker (the origin verifies its signature, challenge, session, timestamps and rotation). The gateway enforces the envelope only. It forwards valid bytes unchanged, rejects arrays, unknown keys, duplicate decoded keys and prototype-sensitive keys, and allows no deeper objects. A new nested object is allowed only where the profile declares it. `null` is allowed only where explicitly configured.

The profile caps email/password at 320/1024 UTF-16 code units, chosen deployment limits, not an upstream promise. The browser refresh contract bounds request IDs, socket IDs and public-key/signature lengths. Provision a fresh test account and exercise actual login, refresh and MFA before changing limits. Refresh and MFA share the auth-flow rate limiter with login; tune that location-local IP budget for the expected number of browser tabs/users without removing login protections. User settings and authenticated request bodies are not parsed by this boundary. Unauthenticated deep-link navigation outside the exact shell allowlist returns 401; navigate to `/auth` or `/` to resume/login. API-key clients cannot use this profile as supplied.

## Reproduce local integration tests

Use a disposable Linux/macOS test machine; Node >=22.13 and Python 3.12. Do not point the test at existing accounts or production data. No inference model, API key, database from production or external provider is needed.

```sh
npm ci
uv venv /tmp/owui-gateway-venv
uv pip install --python /tmp/owui-gateway-venv/bin/python 'open-webui==0.14.3' --torch-backend cpu
OWUI_BIN=/tmp/owui-gateway-venv/bin/open-webui bash test/openwebui/run-local.sh
OWUI_BIN=/tmp/owui-gateway-venv/bin/open-webui OWUI_TEST_MFA=true bash test/openwebui/run-local.sh
npm test
npm run test:runtime
```

The script makes a fresh fixture with synthetic credentials, starts the actual released app on loopback and shuts it down on exit. The test injects a loopback transport into `createGateway` and counts origin requests. KV/rate-limit bindings are test doubles. It does not expose a public service. Temporary fixture files remain for diagnostics. Set `OWUI_TEST_WORKERD=true` to execute the gateway in real workerd via Miniflare, with runtime KV and rate-limiter bindings and a loopback transport to the real app. The separate runtime suite also exercises streaming and WebSocket behavior with its generic fixture.

Local verified results:

- 24 anonymous/malformed cases blocked without an origin request, including protected API paths, registration, wrong method, unexpected types and extra fields, body size, duplicate nested keys, and explicitly denied framework headers. Safe synthetic inputs only; no real exploit payloads.
- Six real public UI/config/asset endpoints returned 200.
- Invalid cookie only reached the fixed validator; no protected request or KV entry.
- Native browser signin, actual P-256 browser session binding challenge/refresh, first-use admission, recognized fast path and logout/revocation.
- Separate MFA-enabled fixture: actual TOTP enrollment and confirmation, browser binding and subsequent recovery-code verification passed.
- Unit/negative/HTTP suite: 105 tests passed. Runtime suite: 11 passed, including the new nested refresh-proof case. Wrangler Open WebUI-profile dry run: 38.21 KiB (8.99 KiB gzip). The MFA-enabled real-app suite also passed through workerd with runtime KV and rate-limit bindings.

## Security boundaries and unfinished coverage

This is exposure reduction, **not a guarantee against pre-auth RCE or a replacement for patching**. Allowed login/refresh/MFA/config and static handlers remain reachable. A syntactically valid string can still exercise a vulnerable backend parser. This profile does not prove prevention of any named historical vulnerability. The Worker does not sanitize application semantics or assert that a recognized credential is currently valid; origin auth remains authoritative, and stolen previously recognized credentials can reach backend code. Recognized retention is one day, with eventual KV consistency. Deny rules cover only named control headers, not every possible framework header.

Full browser UI, actual Open WebUI Socket.IO WebSocket behavior, native clients, real model stream/upload, OAuth/LDAP, deep-link behavior, Cloudflare zone rate limits, origin bypass enforcement and user deployment are not verified by the local integration. Run the generic runtime suite plus a staging browser smoke test before any cutover. Never send test traffic to an unrelated deployed service.
