# Three admission modes

The Worker is not the identity provider. The application's own authentication and authorization remain enabled. Copy a modern YAML profile and choose the admission modes explicitly:

```yaml
edgeAuth:
  browser: true
  header: true
  native: false
  sessionSeconds: 86400 # optional, default one day
```

Missing mode flags mean false. At least one must be true. Browser and header admission are application-independent; their valid credentials permit transparent forwarding, so their clients do not require app-specific asset lists, login schemas or token validation. The fixed HTTPS origin, method/upgrade checks, independent origin secret and private cache policy still apply. Native compatibility is a deliberately weaker boundary: if enabled, the explicitly marked exact native discovery/auth routes and fixed first-use credential validator may receive untrusted traffic. Invalid provided outer credentials **never** fall back to native mode.

| Profile                | Browser | Header | Native compatibility         |
| ---------------------- | ------- | ------ | ---------------------------- |
| Open WebUI / Conduit   | yes     | yes    | off by default               |
| Immich                 | yes     | yes    | off by default               |
| Jellyfin               | yes     | yes    | on (native API clients)      |
| Nextcloud              | yes     | yes    | on (native DAV and login v2) |
| LibreChat              | yes     | yes    | off by default               |
| Generic private-header | yes     | yes    | off                          |

Disable native compatibility to keep all unauthenticated requests away from the origin. Enable it only where necessary, preferably on a separately protected service hostname if different policies are needed. Do not use client User-Agent or Fetch Metadata as proof of authorization.

## Browser: one-time `/__gate` link

1. Generate a dedicated signing secret (32–256 URL-safe characters, random, not the header or origin or recognition HMAC key). Set it as Wrangler secret `BROWSER_GATE_SECRET`. Retain the same secret securely for issuing tickets.
2. Include the `GATE_TICKETS` Durable Object binding and migration from the provided Wrangler configuration. It is used to atomically consume each ticket once, across Cloudflare locations; KV is not appropriate for this. The class is not a public endpoint.
3. Generate a five-minute access link using the same profile (hostname and epoch must match the deployed build). In an interactive shell, supply the secret from secure local storage; do not put it in the command line, Git or shell history.

```bash
read -rs BROWSER_GATE_SECRET
export BROWSER_GATE_SECRET
GATEWAY_HOSTNAME=chat.example.com node scripts/gate-ticket.js profiles/open-webui-v0.14.3.yaml
unset BROWSER_GATE_SECRET
```

Open the output link `https://chat.example.com/__gate#__gate=...`. The fragment is not sent over HTTP; the Worker-hosted page clears it and submits the ticket in a bounded same-origin POST, atomically redeems it, sets a signed host-only `__Host-cf-gateway` cookie (Secure, HttpOnly, SameSite=Lax, Path=/), and redirects to a clean same-origin URL. It does **not** forward the ticket, gate cookie or gate page to the app. URL query credentials are rejected. Protect the short-lived link as a credential and avoid sharing it with URL scanners; a holder can redeem it first. For a browser handoff from a native app, paste the ticket portion into the gate page in the same browser session; it returns to the original app path.

Sessions are signed and scoped to profile ID/hostname/epoch. By default they expire after one day; `sessionSeconds` accepts 60 seconds–30 days, or **0 for persistent access without a gateway expiry**. The Open WebUI profile opts into 0; other shipped profiles keep their existing lifetimes. Persistent sessions use a signed zero-expiry marker and a 400-day browser cookie, renewed on authenticated GET page navigation. A still-valid timed cookie migrates on such a visit; expired cookies require a new access link. Tickets remain short-lived and single-use in every mode.

Browsers may cap cookie lifetimes, delete them sooner, or clear them when private browsing ends. Persistent mode cannot guarantee physical cookie storage forever. If the cookie is gone, generate a new access link. See [Chrome's cookie lifetime limit](https://developer.chrome.com/blog/cookie-max-age-expires). Open WebUI's own sign-in remains separate and may expire normally.

Change the epoch or rotate the browser signing secret to invalidate all prior sessions/tickets; individual browser-session revocation is not implemented. Persistent sessions stay valid until such revocation and must be protected as long-lived credentials. Switching back to a timed policy rejects zero-expiry cookies. No gateway password is sent to or stored by the origin. Do not configure unrelated apps on the same browser origin.

## Native client with custom headers

Set a distinct random `EDGE_GATEWAY_KEY` as a Worker secret. Configure the client with the normal HTTPS URL and the custom request header:

- Name: `X-CF-Gateway-Key`
- Value: your gateway key

[Conduit](https://conduit.mobile/docs/open-webui/#advanced-settings) and [Immich](https://github.com/immich-app/immich/discussions/27047) support custom headers. [Streamyfin](https://github.com/streamyfin/streamyfin/releases) added them in v0.55. Use a non-Authorization header because native Bearer/Basic authentication must remain unchanged. The header is checked on every request and removed before forwarding; no gateway Basic Auth mode remains. Rotate the header key to revoke it. Actual iOS/Android backgrounds, third-party media players and SSO browser handoffs require client-specific staging. Immich still documents experimental networking limitations.

## Native client without custom headers

Set `native: true` explicitly. Only routes with `native: true` are eligible before app authentication. Exact method/path, strict request contract, and rate limits apply; public assets and browser login HTML are not part of the anonymous allowlist. The native header/Basic/Bearer/query transport is validated against the fixed application-owned identity endpoint on first use, and scoped HMAC fingerprints are recognized in KV. Origin authentication is still authoritative. This is not a pre-enrolled-only credential registry: invalid syntactically valid app credentials can reach that fixed validator, and previously recognized revoked credentials can reach the origin. No automatic fallback when the outer credential is wrong.

For Nextcloud, the stock clients use Login Flow v2. Status, initiation and poll are bounded compatibility endpoints; opening the generated browser login URL instead lands at the local gateway page before Nextcloud's HTML/session login is reachable. The default Nextcloud 35 QR exchanges a one-time token for another app password. The profile includes the exact native exchange route with a required syntactically valid Basic credential and rate limiter, so the one-time token is not prematurely consumed by identity validation. This is a native auth flow, not an edge-preauthorized enrollment broker. Stock phone QR UI still requires validation. See [Nextcloud](../nextcloud/README.md).

## Operations

- For all modes, keep the origin HTTP server private or enforce the independent `X-CF-Auth-Gateway-Secret` on every ingress. Do not disable native authentication.
- Use separate signing, header, origin and credential-fingerprint secrets. No plaintext client credentials go to KV. Do not log ticket-bearing POST bodies, headers, cookies or app token queries.
- Authenticated callers can still reach vulnerable app code. Native-mode exposure is limited, not zero. Keep applications patched.
- `npm run audit -- profiles/nextcloud-v35.0.4.yaml` reports the effective anonymous route declarations, native credential requirements and admission configuration. Legacy JSONs retain deliberate v1 compatibility; modern shipped service YAMLs no longer contain browser asset allowlists.
- Staging only: test actual clients and origin bypass rejection before deployment. Browser ticket redemption uses one Durable Object per ticket, not per request; signed session checks incur no DO lookup for subsequent requests.
