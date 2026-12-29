/**
 * Extract only authentication material explicitly described by the app profile.
 * Raw tokens and session cookies are never stored in KV.
 */
const MAX_CREDENTIAL_LENGTH = 8192;
const BEARER_PATTERN = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/i;

function extractBearer(request, scheme) {
  const authorization = request.headers.get('Authorization');

  if (authorization === null) {
    return null;
  }

  const match = BEARER_PATTERN.exec(authorization);

  if (!match || match[1].length > MAX_CREDENTIAL_LENGTH) {
    return { error: 'Malformed bearer token' };
  }

  return { scheme, value: match[1] };
}

function extractBasic(request, scheme) {
  const header = request.headers.get('Authorization');
  if (header === null) return null;
  const match = /^Basic ([A-Za-z0-9+/]+={0,2})$/i.exec(header);
  if (!match || match[1].length > MAX_CREDENTIAL_LENGTH)
    return { error: 'Malformed Basic credential' };
  try {
    const value = atob(match[1]);
    if (
      btoa(value) !== match[1] ||
      value.indexOf(':') <= 0 ||
      value.indexOf(':') === value.length - 1 ||
      [...value].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127)
    )
      return { error: 'Malformed Basic credential' };
    return { scheme, value: match[1] };
  } catch {
    return { error: 'Malformed Basic credential' };
  }
}

function extractCookiePair(request, scheme) {
  const primary = extractCookie(request, scheme);
  const companion = extractCookie(request, { ...scheme, name: scheme.companionName });
  if (primary?.error || companion?.error) return { error: 'Malformed cookie pair' };
  if (!primary || !companion) return null;
  // Canonical ordered pair; both values participate in the HMAC.
  return { scheme, value: JSON.stringify([primary.value, companion.value]) };
}

function extractCookie(request, scheme) {
  const cookieHeader = request.headers.get('Cookie');

  if (!cookieHeader) {
    return null;
  }

  const matches = cookieHeader
    .split(';')
    .map((entry) => entry.trim())
    .filter((entry) => entry.startsWith(`${scheme.name}=`));

  if (matches.length === 0) {
    return null;
  }

  if (matches.length > 1) {
    return { error: 'Duplicate authentication cookie' };
  }

  const value = matches[0].slice(scheme.name.length + 1);

  if (
    !value ||
    value.length > MAX_CREDENTIAL_LENGTH ||
    /[^\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]/.test(value)
  ) {
    return { error: 'Malformed authentication cookie' };
  }

  return { scheme, value };
}

const TOKEN_PATTERN = /^[A-Za-z0-9._~+/-]+=*$/;

function rawToken(value, scheme) {
  if (value === null) return null;
  if (!value || value.length > MAX_CREDENTIAL_LENGTH || !TOKEN_PATTERN.test(value))
    return { error: 'Malformed credential' };
  return { scheme, value };
}

function extractQuery(request, scheme) {
  const entries = [...new URL(request.url).searchParams].filter(([name]) =>
    scheme.caseInsensitive
      ? name.toLowerCase() === scheme.name.toLowerCase()
      : name === scheme.name,
  );
  if (entries.length > 1) return { error: 'Duplicate query credential' };
  return rawToken(entries.length ? entries[0][1] : null, scheme);
}

// Strict subset of parameterized Authorization syntax. A metadata-only header
// is valid for public login, but is not a credential. Never interpret metadata
// as identity or forward it to the validation endpoint.
function extractParameterized(request, scheme) {
  const header = request.headers.get('Authorization');
  if (header === null) return null;
  if (header.length > MAX_CREDENTIAL_LENGTH) return { error: 'Oversized authorization metadata' };
  const first = header.indexOf(' ');
  if (first < 0 || header.slice(0, first).toLowerCase() !== scheme.scheme.toLowerCase())
    return { error: 'Unsupported Authorization header' };
  const text = header.slice(first + 1);
  const pattern = / *([A-Za-z][A-Za-z0-9_-]{0,63})=(?:"([^"\r\n]*)"|([A-Za-z0-9._~+/%=-]+))(,|$)/y;
  const keys = new Set();
  let token = null;
  let index = 0;
  while (index < text.length) {
    pattern.lastIndex = index;
    const match = pattern.exec(text);
    if (!match || keys.has(match[1].toLowerCase()) || keys.size >= 16)
      return { error: 'Malformed authorization metadata' };
    const [whole, name, quoted, unquoted, comma] = match;
    keys.add(name.toLowerCase());
    let value;
    try {
      value = decodeURIComponent((quoted ?? unquoted).replace(/\+/g, ' '));
    } catch {
      return { error: 'Malformed authorization metadata' };
    }
    if (
      value.length > 1024 ||
      [...value].some(
        (character) => character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127,
      )
    )
      return { error: 'Malformed authorization metadata' };
    if (name.toLowerCase() === scheme.parameter.toLowerCase()) {
      if (name !== scheme.parameter || !/^[A-Za-z0-9._~-]+$/.test(value))
        return { error: 'Malformed authorization token' };
      token = value;
    }
    index += whole.length;
    if (comma && index === text.length) return { error: 'Malformed authorization metadata' };
  }
  if (!keys.size) return { error: 'Malformed authorization metadata' };
  return rawToken(token, scheme);
}

function strictCredential(request, profile) {
  const policy = profile.credentialPolicy;
  if ((policy.denyHeaders ?? []).some((name) => request.headers.has(name)))
    return { error: 'Unsupported credential header' };
  const queryKeys = [...new URL(request.url).searchParams.keys()].map((name) => name.toLowerCase());
  if ((policy.denyQuery ?? []).some((name) => queryKeys.includes(name.toLowerCase())))
    return { error: 'Unsupported credential query' };
  if (
    request.headers.has('Authorization') &&
    !profile.credentials.some((s) => ['bearer', 'parameter', 'basic'].includes(s.type))
  )
    return { error: 'Unsupported Authorization header' };
  const found = [];
  for (const scheme of profile.credentials) {
    let credential;
    switch (scheme.type) {
      case 'basic':
        credential = extractBasic(request, scheme);
        break;
      case 'cookie-pair':
        credential = extractCookiePair(request, scheme);
        break;
      case 'bearer':
        credential = extractBearer(request, scheme);
        break;
      case 'cookie':
        credential = extractCookie(request, scheme);
        break;
      case 'header':
        credential = rawToken(request.headers.get(scheme.name), scheme);
        break;
      case 'query':
        credential = extractQuery(request, scheme);
        break;
      case 'parameter':
        credential = extractParameterized(request, scheme);
        break;
    }
    if (credential?.error) return credential;
    if (credential) found.push(credential);
  }
  if (new Set(found.map((c) => c.value)).size > 1) return { error: 'Conflicting credentials' };
  return found[0] ?? null;
}

/**
 * Schemes are ordered by precedence. A bearer access token may coexist with
 * a refresh cookie without forcing the gateway to inspect the refresh token.
 */
export function extractCredential(request, profile) {
  if (profile.credentialPolicy !== undefined) return strictCredential(request, profile);
  const authorization = request.headers.get('Authorization');

  // Never silently fall back to cookies when Authorization is malformed.
  if (authorization !== null && !BEARER_PATTERN.test(authorization)) {
    return { error: 'Unsupported Authorization header' };
  }

  for (const scheme of profile.credentials) {
    const credential =
      scheme.type === 'bearer' ? extractBearer(request, scheme) : extractCookie(request, scheme);

    if (credential !== null) {
      return credential;
    }
  }

  return null;
}

/** Fingerprints are keyed and scoped to the application and profile epoch. */
export async function fingerprintCredential(credential, profile, secret) {
  if (typeof secret !== 'string' || secret.length < 32) {
    throw new Error('HMAC_SECRET must contain at least 32 characters');
  }

  const encoder = new TextEncoder();
  const signingKey = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );

  const message = [profile.id, profile.epoch, credential.scheme.id, credential.value].join('\0');

  const signature = await crypto.subtle.sign('HMAC', signingKey, encoder.encode(message));

  const hexDigest = Array.from(new Uint8Array(signature))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');

  return `recognized:v1:${profile.id}:${profile.epoch}:${credential.scheme.id}:${hexDigest}`;
}
