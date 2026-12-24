# Origin protection

Restrict the origin IP to Cloudflare's published ranges and private administration networks. Also require a gateway-specific secret independently on **every path**, including login, assets, validators, SSE and WebSocket handshakes. Other Cloudflare tenants share network egress and the global AOP certificate; neither identifies your Worker.

For Open WebUI, Immich, Jellyfin and other profiles, enforce the same gateway secret at the first origin reverse proxy. An exact match is sufficient over properly verified TLS; no extra authentication service, VPC, or per-request network call is required. Application authentication remains independent.

Minimal Nginx HTTPS server (render the placeholder with a unique 64-character random hexadecimal value, never commit the value; store the rendered config with restricted permissions):

```nginx
server {
    listen 443 ssl;
    server_name origin-staging.example.com;
    ssl_certificate /etc/tls/fullchain.pem;
    ssl_certificate_key /etc/tls/privkey.pem;
    if ($http_x_cf_auth_gateway_secret != "REPLACE_WITH_RANDOM_SECRET") { return 403; }
    client_max_body_size 64m;
    location / {
        proxy_pass http://private-app:3080;
        proxy_http_version 1.1;
        proxy_set_header Host chat-staging.example.com;
        proxy_set_header X-Forwarded-Host chat-staging.example.com;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-For $http_x_forwarded_for;
        proxy_set_header X-Real-IP $http_x_forwarded_for;
        proxy_set_header X-CF-Auth-Gateway-Secret "";
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $http_connection;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 3600s;
    }
}
```

Do not deploy the literal placeholder. Generate the secret with `openssl rand -hex 32` and set the identical value in the Worker secret binding `ORIGIN_GATEWAY_SECRET`. Use independent secrets per origin and environment. The server-level guard runs before proxying, including for public routes and WebSocket upgrades. The `proxy_set_header` directive removes the secret before the application receives it; do not log the header or reflect it in responses. Ensure every virtual host that routes to this application applies the same guard, or rejects the request. Keep unguarded backend ports bound to loopback or a private network inaccessible to Internet clients.

Trust forwarded IPs only after the secret check. Configure the app's proxy trust to the actual hop count; adding another Cloudflare/NPM hop can otherwise collapse backend rate limits onto proxy IPs. For Nginx Proxy Manager, check the generated location: its standard include appends its peer address and overrides headers. Set explicit headers in that location rather than adding duplicate server-level directives. Nginx only inherits `proxy_set_header` declarations when the child level declares none of its own. Include `proxy_set_header X-CF-Auth-Gateway-Secret "";` (or a shared snippet containing it) in each proxying location that sets headers, including dedicated media and WebSocket locations. Run `nginx -t` before reload; avoid dumping rendered secret-bearing configuration with `nginx -T`.

Keep origin TLS verification enabled. A DNS-only origin lets the Worker verify the server certificate directly. A proxied origin adds a second TLS hop: use **Full (strict)** on Cloudflare-to-origin too, scoped to staging if changing a live zone would affect production. Use a valid certificate matching origin SNI. The Worker sets Host/SNI from its fixed HTTPS destination and does not accept a client-selected origin. Do not place a gateway Worker route on the origin hostname or create redirect loops.

The isolated Nginx regression test (`python3 test/origin/nginx_guard.py`, with Nginx and OpenSSL installed) extracts and runs the example server block against an ephemeral HTTPS loopback listener and a synthetic backend. It verifies missing, wrong and duplicate credentials are denied before reaching the backend, accepted requests strip the secret, and the same check applies to login, static assets, API, validator and upgrade requests. This does not replace a real cross-account/alternate-host staging check.

Test with no secret, a wrong secret and spoofed forwarding headers: direct origin login, assets and protected API must return 403; public gateway login must work. Repeat through another Cloudflare route/proxied hostname and with a forged Host to the extent Cloudflare permits it. A request from a Cloudflare source must still fail without the secret. Verify raw app ports and alternate virtual hosts cannot expose the same backend.

With trusted administrator access, confirm correct-secret origin access works, but never put the secret in shell arguments/history, screenshots or CI artifacts. In origin access logs, use a unique harmless query marker to show an unauthenticated protected gateway request produced **no** origin entry, while an authenticated request did. Log method/path/status only; avoid Authorization, Cookie, bodies and sensitive callback query strings.
