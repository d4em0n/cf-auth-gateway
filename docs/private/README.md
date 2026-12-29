# Independent private edge gate

The optional schema-v2 `edgeAuth` setting rejects requests at Cloudflare before any application parser, credential validator, public route or WebSocket upgrade reaches the origin. It is distinct from the existing origin-only secret, and the client credential is stripped before proxying. This does not replace application authentication or authorization.

## Recommended: Conduit and Open WebUI

Copy the existing Open WebUI profile; add one field:

```yaml
edgeAuth:
  type: header
```

The default mode is `layered`: the outer key is required for every request and existing app-aware policies (including strict login JSON contracts) remain enabled. Generate a unique random URL-safe key, at least 32 characters (e.g. `openssl rand -hex 32`). Store it as the Worker secret `EDGE_GATEWAY_KEY` using `wrangler secret put EDGE_GATEWAY_KEY` with the intended staging configuration. Do not put the value in Git, Wrangler vars, URLs, logs, or the origin secret field.

In [Conduit](https://conduit.mobile/docs/open-webui/#advanced-settings), enter the normal HTTPS URL, then add a Custom Header in Advanced Settings:

- Name: `X-CF-Gateway-Key`
- Value: your private gateway key

Sign in to Open WebUI as usual. Header mode preserves native `Authorization` and cookies. Conduit's [current server URL validation](https://github.com/cogwheel0/conduit/blob/af163e46c9054422acf1e62429041f3b89afd146/packages/conduit_services/lib/src/servers_service.dart#L1400-L1426) rejects user-info URLs. Its documented custom headers are securely stored and can be sent with configured API/WebSocket requests. Actual physical-device compatibility and browser-based SSO handoffs need staging; don't assume browser handoff transports custom headers.

## Private-only mode for other services

Use one of the generic profiles `profiles/private-header.yaml` or `profiles/private-basic.yaml`, copy/set hostname and build the appropriate Worker. These intentionally specify empty app routes and credentials. In this mode the outer gate is the admission policy, then authenticated traffic is proxied to the application's own auth/authorization; the app-aware parser and credential-recognition layer do not run. The other baseline gateway checks (HTTPS, fixed hostname/origin, method-override and upgrade sanity, origin-secret injection, no shared caching) remain. This is appropriate when the client can carry the outer credential on every request and app-aware rules are unavailable or unnecessary. It does not guarantee protection against vulnerabilities reachable by an authorized client.

```yaml
edgeAuth:
  type: header
  mode: private
routes: []
credentials: []
```

The build rejects nonempty application rules in private-only mode to avoid silently discarding an existing policy. The exposure audit reports private-only mode and all policy changes.

## Basic authentication option

```yaml
edgeAuth:
  type: basic
  mode: private
```

Set `EDGE_GATEWAY_USERNAME` (ASCII letters/digits/dot/underscore/hyphen) and `EDGE_GATEWAY_PASSWORD` (a distinct randomly generated 32–256 character URL-safe secret) as secret bindings. Invalid or missing credentials receive a Basic challenge; successful requests have the Authorization header stripped. **Do not use this mode for API clients that require their own Authorization header**, such as Open WebUI Bearer-auth or Nextcloud WebDAV Basic app-password clients. Avoid URL-embedded passwords even on clients that support them.

## Nextcloud clients

Nextcloud Desktop [sets its own Basic Authorization header](https://github.com/nextcloud/desktop/blob/master/src/libsync/creds/httpcredentials.cpp) and Android's [custom header request](https://github.com/nextcloud/android/issues/5821) is still open. Independent header/Basic edge authentication is not established across official clients. Prefer the application-aware Nextcloud profile, private network/Tailscale, or Cloudflare-managed client-certificate authentication (mTLS) if your clients support it. Cloudflare's [client certificate documentation](https://developers.cloudflare.com/ssl/client-certificates/) covers edge enforcement. No mTLS Worker implementation or deployment is included here.

## Operational safeguards

- Use separate keys for each application/deployment. Never reuse origin/HMAC secrets.
- Requires valid host/HTTPS and a valid configured secret. Missing/invalid configuration fails closed (503).
- Invalid client credentials are subject to the existing AUTH_FLOW_LIMITER; duplicates and malformed credentials are rejected. Successful requests are not subject to the outer rejection limiter.
- Header mode strips the reserved gate header; Basic mode strips only the validated Basic Authorization credential. Existing origin verification and no-cache behavior still apply. No key is stored in KV or logs by this feature.
- Layered mode retains existing request contracts, credential validators and their own rate limits. Private mode needs no recognition KV for admission.
- A stolen outer key grants access to the application's pre-auth surface; keep native authentication and patching. Never make an unauthenticated origin accessible independently of the Worker.
- Test on staging with your actual clients; this is not a production rollout. Rotate/revoke by changing the Worker secret (all requests are checked anew).

Run `npm run check`, `npm test`, `npm run test:runtime` and a Wrangler dry-run. The unit and workerd tests verify edge denial before origin, header stripping, preserved application credentials, original streaming bytes and WebSocket authorization.
