# Configuration

## Modern profiles

See [three admission modes](../private/README.md). The sections below describe the historical app-aware compatibility policy and original regression evidence. Modern browser/header-authorized requests pass through without app-specific parsers; only explicitly enabled native routes can be reached before application authentication. Deploy with the new browser secret and ticket Durable Object binding.

Contracts reduce the input formats exposed to unauthenticated callers. They run **only** after an explicit `public` or `auth_flow` route matches, before that route's existing rate limiter and origin forwarding. Backend authentication, MFA checks, sessions and authorization still apply. A credential supplied on a public route does not skip its contract.

Protected requests never enter the contract validator, including uploads, binary bodies and chat streams. WebSocket upgrades retain the existing protected authentication gate, even on a public path. Every schema-v2 public route receives a contract, even when no request block is declared. Bodyless asset requests with no stream take the zero-allocation body fast path.

## YAML profile

Schema 2 retains the existing top-level metadata, ordered routes, credential schemes, retention and validator configuration. It adds optional `request` overrides of a fail-closed baseline. `routes` is still an ordered array, directory matching uses `prefix`, and unspecified paths remain protected. There is no `application` wrapper, `rules` wrapper or route `id` field.

This complete example can be copied and adapted for another application's verified login and validator:

```yaml
schemaVersion: 2
id: sample-app
hostname: chat.example.com
epoch: 1
routes:
  - access: public
    methods: [GET, HEAD]
    exact: [/login]
  - access: public
    methods: [GET, HEAD]
    prefix: [/assets/]
  - access: auth_flow
    methods: [POST]
    exact: [/api/auth/login]
    rateLimit: true
    request:
      contentTypes: [application/json]
      maxBodyBytes: 8192
      json:
        type: object
        required: [email, password]
        properties:
          email:
            type: string
            maxLength: 320
          password:
            type: string
            maxLength: 128
  - access: auth_flow
    methods: [POST]
    exact: [/api/auth/refresh]
credentials:
  - id: access-token
    type: bearer
    validation:
      method: GET
      path: /api/user
      jsonPath: id
retentionDays: 30
validationTimeoutMs: 2500
```

Profiles load at build time using pinned `yaml`, YAML 1.2 core types and strict duplicate-key checks. JSON is also accepted by that loader. Multiple documents, tags, anchors, aliases, merge keys, complex mapping keys, unsupported fields, profiles larger than 256 KiB and nesting beyond the loader limit are rejected. YAML is never evaluated and its parser is not bundled into the Worker. Quote values intended as strings when YAML would otherwise interpret them as booleans, nulls or numbers; use `type: 'null'` for the null primitive.

## Every supported request property

| Property          | Meaning and default                                                                                                                                                                        |
| ----------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `request`         | Optional override on public/auth_flow routes. Omitted or `{}` means strict defaults, not passthrough. Unknown properties fail profile validation.                                          |
| `maxBodyBytes`    | Integer 0–65536. Default **0**, including no whitespace or `{}`. Checks actual received bytes, not just Content-Length.                                                                    |
| `contentTypes`    | Nonempty list of at most 16 literal lowercase media types. Required for positive body limits. Bodyless requests do not need a media type.                                                  |
| `json`            | Bounded JSON object contract. Requires positive `maxBodyBytes` and JSON-only `contentTypes` (`application/json` or explicit `application/<name>+json`).                                    |
| `allowOpaqueBody` | Defaults to false. Explicit true permits bounded unparsed bytes with positive size and explicit media types, without a JSON schema. Review this exception carefully.                       |
| `query`           | Defaults to an empty mapping (reject all parameters). Map up to 32 literal ASCII names to `{ maxLength: N }`; N is 0–4096 UTF-16 code units.                                               |
| `denyHeaders`     | Add up to 32 literal case-insensitive header names to the default deny list (`Next-Action`, `X-Middleware-Subrequest`). Empty values also rejected; an empty list cannot disable defaults. |

Example for a verified asset cache-busting parameter:

```yaml
request:
  query:
    v: { maxLength: 64 }
```

The encoded query is bounded to 4096 bytes (URL ASCII representation). Parameters must be literal, unique, case-sensitive names with an equals sign. Unknown, encoded or bracketed names, duplicate keys, malformed UTF-8/percent escapes, control characters, raw semicolon separators and empty segments are rejected. Values may be normally URL encoded; accepted URLs are not reserialized. A query declaration permits a field, not arbitrary routing semantics: confirm the upstream interpretation. The gateway still rejects method overrides globally.

A positive body opt-in must declare a schema or explicitly specify `allowOpaqueBody: true`; size alone is not validation. Opaque bytes are not parsed and are unsuitable for arbitrary unauthenticated uploads.

## JSON properties and rules

| Property                      | Meaning and default                                                                                                                                                                                                                                                                                                                           |
| ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `json.type`                   | Required literal `object`. Arrays are rejected. A child object is allowed only at an explicitly declared property, with no deeper nesting.                                                                                                                                                                                                    |
| `json.properties`             | Required mapping of up to 64 allowed/configured field names to primitive or explicitly declared child-object definitions. Names use letters/digits/underscore/hyphen, start with letter/underscore and have at most 64 characters.                                                                                                            |
| `json.required`               | Optional list of unique names declared in `properties`. Presence is checked using own properties. Default: all fields optional.                                                                                                                                                                                                               |
| `json.additionalProperties`   | Optional boolean, default **false**. Set true explicitly on the root only to allow undeclared flat primitive values. An undeclared object or array is still rejected.                                                                                                                                                                         |
| `properties.<name>.type`      | Required type: `string`, `number`, `integer`, `boolean`, quoted `'null'`, or `object` for one child level. Child objects require their own `properties` and optional `required`; additional fields are always rejected. No arrays, coercion, patterns, ranges or defaults. Numbers must be finite; integers must be JavaScript safe integers. |
| `properties.<name>.maxLength` | Optional integer 0–65536, only for strings. Counts JavaScript UTF-16 code units; an emoji typically counts as two. Raw body limits count UTF-8 bytes separately.                                                                                                                                                                              |

For a case-insensitive backend, `json.caseInsensitiveProperties: true` explicitly folds root property names when comparing schema, required fields, duplicate decoded keys and reserved names. It does not change forwarded bytes or child-schema matching. The default remains case-sensitive.

A field may opt into `nullable: true` to allow JSON null in addition to its declared type. Root objects cannot be nullable. A nested object is otherwise rejected, including in undeclared additional fields.

Content-Type matching ignores media-type case. The only accepted parameter is one optional `charset=utf-8` (case-insensitive, optionally quoted); other parameters, duplicate charsets and comma-separated media types are rejected. A configured Content-Type must be present even for an empty body. A size-only empty-body contract does not require a Content-Type.

Inspected bodies allow absent Content-Encoding or `identity` only; compressed encodings are rejected. JSON must be valid UTF-8 without a BOM, comments or trailing data. Duplicate **decoded** field names within any object (including escaped duplicates), arrays, nesting beyond one declared child level, and keys `__proto__`, `constructor`, `prototype` are rejected. The original validated bytes are forwarded; the Worker never reserializes JSON, normalizes whitespace, changes escapes, or injects fields.

Body reads have a fixed five-second deadline, independent of the backend credential-validation timeout. The Worker retains at most the configured byte buffer; it stops and cancels on excess input without reading the rest. Underlying platform/network chunks and parsed strings add bounded overhead; there is no full-response buffering or stream tee.

| Status | Cause                                                            |
| ------ | ---------------------------------------------------------------- |
| 400    | Forbidden header, query or invalid JSON/fields                   |
| 408    | Body read failure, cancellation or five-second deadline          |
| 413    | Actual body exceeds configured size                              |
| 415    | Unsupported/missing Content-Type or unsupported Content-Encoding |

Rejections have `Cache-Control: no-store` and contain no submitted values. They do not reach the backend or invoke the route's login limiter. Valid requests retain the existing rate-limiting and proxy behavior.

### URL-encoded forms (schema v2)

For password forms and polling APIs that do not use JSON, explicitly declare the media type, positive byte limit and closed field allowlist:

```yaml
request:
  contentTypes: [application/x-www-form-urlencoded]
  maxBodyBytes: 4096
  form:
    required: [user, password]
    fields:
      user: { maxLength: 255 }
      password: { maxLength: 1024 }
```

Only literal, unique keys are accepted. Unknown fields, encoded field names, array bracket names, malformed percent encoding, raw alternate separators and decoded control characters are rejected. The original validated bytes are forwarded unchanged. Query and form field names cannot overlap; form, JSON and opaque body schemas are mutually exclusive. A form field must be explicitly declared, including optional fields.

For native authentication flows, `requiredHeaders` can specify up to 16 unique header names and literal bounded values. Exact matches are required; oversized, duplicate/coalesced, absent or conflicting values are rejected. The Nextcloud one-time QR route requires `OCS-APIRequest: 'true'`.
