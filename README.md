# Cloudflare authentication gateway

A lightweight, declarative Cloudflare Worker that limits unauthenticated exposure of self-hosted applications. The backend keeps its own login, sessions and authorization. The Worker has **no runtime dependencies** or application identity database. One-time browser tickets use Durable Objects; native compatibility uses existing credential recognition.

**Status: draft production hardening, staging verified. No production cutover.** The [LibreChat compatibility report](docs/librechat/README.md) identifies tested versions, evidence and remaining limits. Review that scope before deploying.

## Request policy

Modern profiles use three independently configurable [admission modes](docs/private/README.md):

1. **Browser**: redeem a short-lived `/__gate#__gate=...` ticket once at the Worker, receive a signed host-only cookie, then use the app normally.
2. **Native custom header**: authenticate `X-CF-Gateway-Key` at the Worker; strip it, preserve native app credentials, and proxy.
3. **Native compatibility**: explicitly enable `native: true` to allow only exact native discovery/authentication routes with strict request contracts, then validate new native credentials on a fixed origin-owned validator and recognize their HMAC fingerprints.

The first two modes need no app-specific browser assets, login schemas or identity calls. With native compatibility disabled, every unauthenticated request stays at the Worker. When native compatibility is enabled, the listed login/discovery/validator endpoints remain exposed within the declared contracts. Invalid supplied gateway credentials never fall back.

**Recognized does not mean currently authenticated.** An expired/revoked recognized credential can still reach the backend, which must reject it independently. Fingerprints have fixed retention (default 30 days, maximum 90); reads never extend it. KV is eventually consistent, not a revocation store.

Profiles contain data only. Routes match exact methods and literal paths or known directory prefixes; no file-extension bypass exists. Ordered bearer/cookie schemes have explicit validators. LibreChat's refresh cookie and Agent API keys are not session-JWT credentials.

Protected HTTP bodies, uploads/downloads, SSE and WebSocket connections stream through the gateway. Legacy schema-v1 JSON and profiles without `edgeAuth` retain their previous application-aware behavior, for deliberate migration only. WebSocket upgrades always require protected-route authentication, including on otherwise public paths. Requests never choose the origin, and origin authentication must be enforced independently of Cloudflare source IPs.

## Checks

Node.js 22.13+:

```sh
npm ci
npm run format:check
npm run lint
npm run check
npm test
npm run test:runtime
npm run build
```

CI runs formatting/lint, strict profile validation, unit/security/real-HTTP tests, real workerd/Miniflare streaming/WebSocket tests and a Wrangler dry-run. The separate manual LibreChat workflow exercises an isolated real deployment with private test credentials.

## Source map

| Module                            | Responsibility                                            |
| --------------------------------- | --------------------------------------------------------- |
| `src/gateway.js`                  | Auditable request policy and explicit failure responses   |
| `src/profile.js`                  | Strict declarative configuration and route classification |
| `src/request-contract.js`         | Bounded public-body checks and unchanged-byte forwarding  |
| `src/request-contract-profile.js` | Strict request-contract configuration                     |
| `scripts/load-profile.js`         | Build-time safe YAML/legacy JSON loader                   |
| `src/credentials.js`              | Credential extraction and scoped HMAC fingerprints        |
| `src/first-use.js`                | Bounded in-flight validation coalescing within an isolate |
| `src/validation.js`               | Fixed, bounded, timed backend validator                   |
| `src/recognition.js`              | Fixed-retention KV registry and outage behavior           |
| `src/rate-limit.js`               | Selective Cloudflare location-local limits                |
| `src/origin.js`                   | Origin secret, headers, redirects and streaming proxy     |
| `scripts/prepare-worker.js`       | Build a selected profile into the Worker entry point      |

`profiles/example.yaml` is illustrative. `profiles/test-server.yaml` and its HTTP fixture remain independent generic tests. `profiles/librechat-v0.8.9.yaml` targets the source-inspected and staging-tested LibreChat version. `profiles/open-webui-v0.14.3.yaml` targets Open WebUI 0.14.3 native auth compatibility; see the [local integration evidence and limitations](docs/open-webui/README.md). `profiles/immich-v4.0.1.yaml` and `profiles/jellyfin-v12.4.yaml` add version-pinned native session candidates. See [media compatibility and security scope](docs/media/README.md). Original schema-v1 JSON profiles remain supported as compatibility snapshots; existing deployed Workers change only after a deliberate rebuild/deployment.

## YAML request contracts

Schema-v2 public/authentication-flow routes are strict even when `request` is omitted. Default: zero body bytes, no query parameters, closed JSON objects, and two denied framework headers (`Next-Action`, `X-Middleware-Subrequest`). A positive body limit requires an explicit media type and JSON object schema, or an explicit bounded opaque-body opt-in. Unknown JSON fields are rejected, not removed. Protected streaming and WebSocket authentication retain their existing behavior. YAML is parsed at build time and adds no Worker runtime dependency.

```yaml
# Bodyless and queryless by default; no request block required
- access: auth_flow
  methods: [POST]
  exact: [/api/auth/refresh]
# Explicitly allow only the verified login body
- access: auth_flow
  methods: [POST]
  exact: [/api/auth/login]
  rateLimit: true
  request:
    maxBodyBytes: 8192
    contentTypes: [application/json]
    json:
      type: object
      required: [email, password]
      properties:
        email: { type: string, maxLength: 320 }
        password: { type: string, maxLength: 1024 }
```

The [request-contract guide](docs/request-contracts/README.md) includes complete copyable YAML, every supported property, defaults, migration, staging tests, LibreChat contracts, limits and rollback.

## Deploy and operate

Use a separate staging hostname first. [Deployment instructions](docs/deployment/README.md) cover KV/secrets/rate limits, Wrangler staging and production templates, Custom Domains versus Routes, HTTPS, Nginx origin-secret enforcement, bypass tests, profile changes, rollback, secret rotation and troubleshooting. Real account identifiers and secrets belong in ignored local configuration or secret bindings.

The [threat model](docs/threat-model.md) describes the boundary. A Cloudflare IP allowlist or global Authenticated Origin Pulls certificate does **not** identify this Worker. Keep raw app ports private and reject origin requests without the gateway secret on every path and alternate virtual host. Never remove backend authentication.

See [all documentation](docs/README.md), [test-suite details](test/README.md), and [real LibreChat test setup](docs/librechat/testing.md).

## Build-time policy audit

The Worker still uses the existing request path. The build and CI reject overlapping schema-v2 rules for the same method (including exact/prefix and opted-in case-insensitive overlaps), avoiding unintended first-match precedence. Legacy schema-v1 reports overlap warnings without changing its behavior.

```sh
# JSON report for all profiles or a selected profile
npm run audit -- profiles/immich-v4.0.1.yaml
# Compare two reviewed candidate policies
npm run audit -- --compare old.yaml new.yaml
```

The report enumerates each non-authenticated route declaration, its method, effective contract and rate-limit flag, plus fixed credential validators and known gaps. Public prefixes count as method/prefix declarations, **not** as a measured number of upstream endpoints. A legacy route with no request contract, an explicitly open JSON object, an opaque body or a missing gateway auth rate limiter is a review finding, not necessarily a vulnerability. The comparison shows added/removed declarations and changed contracts or validator/credential-policy/retention settings; it does not infer upstream behavior or automatically approve exceptions. Keep actual app integration tests and human review as the compatibility gate. No audit code or extra dependencies are shipped in the Worker.

### Modern profiles and Nextcloud

Use [three admission modes](docs/private/README.md) to configure the outer browser and header secrets. The [Nextcloud 35.0.4 profile](docs/nextcloud/README.md) now includes only native status/discovery, Login Flow v2, QR token exchange and a fixed OCS validator. No browser asset list or instance cookie name is required. Open WebUI, Immich and LibreChat default to browser/header admission; Jellyfin and Nextcloud explicitly enable native compatibility. The generic profile supports any HTTP app without app-specific rules.

The policy audit reports `anonymousReachable` for effective route declarations. The old app-aware profiles are preserved as frozen test fixtures for previous contract/compatibility tests, not as deployed defaults.
