# Nextcloud Server 35.0.4 (Hub 26 Summer)

Root-mounted Nextcloud, version [35.0.4](https://github.com/nextcloud/server/tree/v35.0.4). The modern profile admits browser traffic using the independent gateway cookie, configurable client headers when available, and native app passwords for official clients. No browser asset allowlist, no instance-specific cookie name and no app-aware browser login schema are needed in this mode.

## Configure

1. Copy `profiles/nextcloud-v35.0.4.yaml` and set the public hostname. Enable browser and header secrets and ticket Durable Object as explained in [three admission modes](../private/README.md). Native compatibility is explicitly enabled for stock clients; omit/disable it for full edge-only access.
2. Set the build and separate HTTPS origin as in [origin integration](../deployment/origin.md). Ensure the origin independently checks the gateway secret everywhere; preserve Nextcloud's authentication, trusted domains/proxies, CSRF and 2FA.
3. Allow enough rate-limited auth requests for polling; the sample 10/minute is often too low (5-second polling needs approximately 12/minute). Start with 30/minute for this service, retain native brute-force controls, and review before raising.
4. Test the actual Nextcloud version/client on staging, including DAV and any Collabora configuration. The gateway intentionally does not expose anonymous WOPI, federated or shared-link callbacks.

## Browser and native login

| Area                  | Behavior                                                                                                                                                                                                                                                            |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Browser               | Local one-time ticket, signed gate cookie, then ordinary Nextcloud login and MFA. No upstream application HTML before edge admission.                                                                                                                               |
| Native discovery      | Exact GET/HEAD `/status.php`, `/.well-known/caldav` and `/.well-known/carddav`; closed body/query by default.                                                                                                                                                       |
| Login Flow v2         | Exact POST init/poll at `/login/v2` and `/index.php/login/v2` forms. Poll token is bounded URL-encoded form. The browser handoff requires edge admission before Nextcloud's login.                                                                                  |
| QR one-time exchange  | Exact GET `/ocs/v2.php/core/getapppassword-onetime`, rate-limited, requires canonical Basic credential; bypass first-use validation only on this route so the token is not consumed prematurely. The app receives a separate permanent app password from Nextcloud. |
| Native protected      | Canonical Basic Authorization. The fixed OCS identity validator uses GET `/ocs/v2.php/cloud/user?format=json`, requires successful OCS status and nonempty identity. HMAC recognition, expiry and permissions stay as documented.                                   |
| Unsupported anonymous | Browser login and assets, public shares, arbitrary PHP/app URLs, optional external integrations and anonymous DAV.                                                                                                                                                  |

The native login initialization, poll, status, QR redemption, discovery and fixed validator still reach the origin before a recognized app password exists. That is the explicit compatibility tradeoff. A full preauthorized enrollment broker that stores the token fingerprint before the native client receives it is not implemented. The origin may revoke a recognized credential; it remains authoritative over permissions. This design does not promise zero anonymous origin traffic with native mode enabled.

Source references: [Login Flow](https://docs.nextcloud.com/server/stable/developer_manual/client_apis/LoginFlow/index.html), [iOS login](https://github.com/nextcloud/ios/blob/master/iOSClient/Login/NCLogin.swift), [Nextcloud 35 QR default](https://github.com/nextcloud/server/blob/v35.0.4/apps/settings/lib/ConfigLexicon.php), [NextcloudKit one-time exchange](https://github.com/nextcloud/NextcloudKit/blob/main/Sources/NextcloudKit/NextcloudKit%2BLogin.swift). The default QR contains a one-time token, not the password that will be used for ongoing sync. Do not disable the one-time setting just to work around gateway enrollment.

## Verification

The isolated real Nextcloud workflow uses the official `nextcloud:35.0.4-apache` container, fresh SQLite and synthetic users. It tests native status/login-v2/poll, local gate ticket redemption before browser login, real browser session/consent via HTTP, native credential DAV write/read/delete and revocation. The workflow also exercises the real one-time QR token exchange and subsequent native DAV; physical phone UI still needs staging. Check exact-head CI for verified results. The previous app-aware browser policies are frozen regression fixtures under tests, not production declarations.
