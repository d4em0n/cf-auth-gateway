// Separate outer admission from application credentials. Basic auth belongs to the app.
export const EDGE_KEY_HEADER = 'X-CF-Gateway-Key';
export const GATE_COOKIE = '__Host-cf-gateway';
export const GATE_PATH = '/__gate';
export const TICKET_SECONDS = 600;
export const PERSISTENT_COOKIE_SECONDS = 400 * 86400;
const KEY = /^[A-Za-z0-9._~-]{32,256}$/;
const TOKEN = /^(\d{1,12})\.([a-f0-9]{32})\.([a-f0-9]{64})$/;
const encoder = new TextEncoder();

function hex(bytes) {
  return Array.from(new Uint8Array(bytes), (n) => n.toString(16).padStart(2, '0')).join('');
}

function validSecret(value, others) {
  return typeof value === 'string' && KEY.test(value) && !others.includes(value);
}

function browserSecret(environment) {
  const value = environment.BROWSER_GATE_SECRET;
  return validSecret(value, [
    environment.EDGE_GATEWAY_KEY,
    environment.HMAC_SECRET,
    environment.ORIGIN_GATEWAY_SECRET,
  ])
    ? value
    : null;
}

async function equalSecret(candidate, expected) {
  const [left, right] = await Promise.all(
    [candidate, expected].map((value) => crypto.subtle.digest('SHA-256', encoder.encode(value))),
  );
  const a = new Uint8Array(left),
    b = new Uint8Array(right);
  let mismatch = 0;
  for (let i = 0; i < a.length; i += 1) mismatch |= a[i] ^ b[i];
  return mismatch === 0;
}

const now = () => Math.floor(Date.now() / 1000);
function scope(profile, kind, expires, nonce) {
  return JSON.stringify([
    'cf-auth-gateway/v1',
    kind,
    profile.id,
    profile.hostname,
    profile.epoch,
    expires,
    nonce,
  ]);
}

async function sign(profile, secret, kind, expires, nonce) {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  return hex(
    await crypto.subtle.sign('HMAC', key, encoder.encode(scope(profile, kind, expires, nonce))),
  );
}

export async function mintGateToken(profile, secret, kind, lifetime) {
  const persistent = kind === 'session' && lifetime === 0 && profile.edgeAuth?.sessionSeconds === 0;
  if (
    typeof secret !== 'string' ||
    !KEY.test(secret) ||
    !['ticket', 'session'].includes(kind) ||
    !Number.isInteger(lifetime) ||
    (lifetime < 1 && !persistent) ||
    lifetime > (kind === 'ticket' ? TICKET_SECONDS : 2592000)
  )
    throw new Error('Invalid gate signing parameters');
  const expires = persistent ? 0 : now() + lifetime;
  const nonce = hex(crypto.getRandomValues(new Uint8Array(16)));
  return expires + '.' + nonce + '.' + (await sign(profile, secret, kind, expires, nonce));
}

async function verify(profile, secret, kind, value, maxLifetime) {
  const m = typeof value === 'string' && TOKEN.exec(value);
  if (!m) return null;
  const expires = Number(m[1]);
  const persistent = kind === 'session' && maxLifetime === 0 && m[1] === '0';
  // Still-valid timed sessions can migrate when persistent mode is enabled.
  const timedLimit = maxLifetime === 0 ? 2592000 : maxLifetime;
  if (
    !Number.isSafeInteger(expires) ||
    (!persistent && (expires <= now() || expires > now() + timedLimit))
  )
    return null;
  const expected = await sign(profile, secret, kind, expires, m[2]);
  return (await equalSecret(m[3], expected)) ? { expires, nonce: m[2] } : null;
}

function cookieParts(request) {
  const cookies = (request.headers.get('Cookie') ?? '')
    .split(';')
    .map((part) => part.trim())
    .filter(Boolean);
  const gate = [],
    rest = [];
  for (const part of cookies) {
    const pos = part.indexOf('=');
    const name = (pos < 0 ? part : part.slice(0, pos)).trim();
    if (name.toLowerCase() === GATE_COOKIE.toLowerCase()) {
      gate.push(name === GATE_COOKIE && pos >= 0 ? part.slice(pos + 1) : '');
    } else if (new RegExp(',\\s*' + GATE_COOKIE + '\\s*=', 'i').test(part)) {
      // A coalesced/malformed Cookie field must never conceal a gate credential.
      gate.push('');
    } else rest.push(part);
  }
  return { gate, rest };
}

export function stripGateHeaders(request) {
  const headers = new Headers(request.headers);
  headers.delete(EDGE_KEY_HEADER);
  const { gate, rest } = cookieParts(request);
  if (gate.length) {
    if (rest.length) headers.set('Cookie', rest.join('; '));
    else headers.delete('Cookie');
  }
  return headers;
}

export async function authorizeEdge(request, profile, environment) {
  const policy = profile.edgeAuth;
  const candidate = request.headers.get(EDGE_KEY_HEADER);
  const { gate } = cookieParts(request);
  if (candidate !== null && gate.length) return 'invalid';
  if (candidate !== null) {
    if (!policy.header || !KEY.test(candidate)) return 'invalid';
    const key = environment.EDGE_GATEWAY_KEY;
    if (
      !validSecret(key, [
        environment.ORIGIN_GATEWAY_SECRET,
        environment.HMAC_SECRET,
        environment.BROWSER_GATE_SECRET,
      ])
    )
      return 'unavailable';
    return (await equalSecret(candidate, key)) ? 'valid' : 'invalid';
  }
  if (gate.length) {
    if (!policy.browser || gate.length !== 1) return 'invalid';
    const secret = browserSecret(environment);
    if (!secret) return 'unavailable';
    return (await verify(
      profile,
      secret,
      'session',
      gate[0],
      profile.edgeAuth.sessionSeconds ?? 86400,
    ))
      ? 'valid'
      : 'invalid';
  }
  return 'absent';
}

function sessionCookie(session, lifetime) {
  return `${GATE_COOKIE}=${session}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${lifetime || PERSISTENT_COOKIE_SECONDS}`;
}

export async function renewBrowserCookie(request, profile, environment) {
  if (
    !profile.edgeAuth?.browser ||
    profile.edgeAuth.sessionSeconds !== 0 ||
    request.method !== 'GET' ||
    request.headers.get('Upgrade')?.trim().toLowerCase() === 'websocket' ||
    request.headers.has(EDGE_KEY_HEADER) ||
    !(
      request.headers.get('Sec-Fetch-Mode') === 'navigate' ||
      request.headers
        .get('Accept')
        ?.split(',')
        .some((type) => type.trim() === 'text/html')
    )
  )
    return null;
  // Fetch metadata chooses renewal frequency, never permission to mint a session.
  const { gate } = cookieParts(request);
  const secret = browserSecret(environment);
  if (gate.length !== 1 || !secret) return null;
  const verified = await verify(profile, secret, 'session', gate[0], 0);
  if (!verified) return null;
  const session =
    verified.expires === 0 ? gate[0] : await mintGateToken(profile, secret, 'session', 0);
  return sessionCookie(session, 0);
}

function gateResponse(body, status, headers = {}) {
  return new Response(body, {
    status,
    headers: {
      'Cache-Control': 'no-store, private',
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Content-Type': 'text/plain; charset=utf-8',
      ...headers,
    },
  });
}

function safeNext(value, origin) {
  if (
    typeof value !== 'string' ||
    value.length > 4096 ||
    !value.startsWith('/') ||
    value.includes('\\') ||
    [...value].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127) ||
    value.startsWith('//')
  )
    return '/';
  const url = new URL(value, origin);
  if (url.origin !== origin || url.pathname.startsWith(GATE_PATH) || url.searchParams.has('__gate'))
    return '/';
  return url.pathname + url.search;
}

function escapeHtml(value) {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('"', '&quot;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;');
}

function gatePage(next) {
  const nonce = hex(crypto.getRandomValues(new Uint8Array(16)));
  return gateResponse(
    `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Private gateway</title>
<h1>Private gateway</h1><p>Enter a one-time access ticket.</p>
<form method="post" action="/__gate"><input type="hidden" name="next" value="${escapeHtml(next)}"><label>Access ticket <input name="ticket" type="password" autocomplete="off" required maxlength="128"></label><button>Continue</button></form>
<script nonce="${nonce}">const fragment=new URLSearchParams(location.hash.slice(1));const ticket=fragment.get('__gate');if(location.hash)history.replaceState(null,'',location.pathname+location.search);if(ticket){document.querySelector('[name=ticket]').value=ticket;document.querySelector('form').requestSubmit();}</script></html>`,
    200,
    {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': `default-src 'none'; script-src 'nonce-${nonce}'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'`,
    },
  );
}

async function smallForm(request) {
  if (
    request.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase() !==
      'application/x-www-form-urlencoded' ||
    request.headers.has('Content-Encoding') ||
    !request.body
  )
    return null;
  const declared = request.headers.get('Content-Length');
  if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > 8192)) return null;
  const reader = request.body.getReader(),
    decoder = new TextDecoder('utf-8', { fatal: true });
  let length = 0,
    text = '';
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error('Gate body timeout')), 5000);
  });
  try {
    for (;;) {
      const { done, value } = await Promise.race([reader.read(), timeout]);
      if (done) break;
      length += value.byteLength;
      if (length > 8192) {
        void reader.cancel().catch(() => {});
        return null;
      }
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
    const params = new URLSearchParams(text);
    if (
      [...params.keys()].some((name) => !['ticket', 'next'].includes(name)) ||
      params.getAll('ticket').length !== 1 ||
      params.getAll('next').length > 1
    )
      return null;
    return params;
  } catch {
    void reader.cancel().catch(() => {});
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export function gateRedirect(request) {
  const url = new URL(request.url);
  const target = new URL(GATE_PATH, url.origin);
  target.searchParams.set('next', safeNext(url.pathname + url.search, url.origin));
  return gateResponse(null, 303, { Location: target.pathname + target.search });
}

export async function handleBrowserGate(request, profile, environment) {
  const url = new URL(request.url);
  if (!profile.edgeAuth.browser) return gateResponse('Browser gateway disabled', 404);
  if (url.pathname !== GATE_PATH) return gateResponse('Not found', 404);
  if (request.method === 'GET') {
    // The fragment never travels over HTTP. The form also works without JavaScript.
    if (
      [...url.searchParams.keys()].some((name) => name !== 'next') ||
      url.searchParams.getAll('next').length > 1
    )
      return gateResponse('Invalid gate URL', 400);
    return gatePage(safeNext(url.searchParams.get('next'), url.origin));
  }
  if (request.method !== 'POST')
    return gateResponse('Method not allowed', 405, { Allow: 'GET, POST' });
  if (
    url.search ||
    (request.headers.get('Origin') !== url.origin &&
      !(
        request.headers.get('Origin') === 'null' &&
        request.headers.get('Sec-Fetch-Site') === 'same-origin'
      ))
  )
    return gateResponse('Invalid gateway request', 400);
  const secret = browserSecret(environment);
  if (!secret || !environment.GATE_TICKETS) return gateResponse('Browser gateway unavailable', 503);
  const params = await smallForm(request);
  if (!params) return gateResponse('Invalid gateway request', 400);
  const token = await verify(profile, secret, 'ticket', params.get('ticket'), TICKET_SECONDS);
  if (!token) return gateResponse('Invalid or expired ticket', 401);
  const id = environment.GATE_TICKETS.idFromName(
    JSON.stringify([profile.id, profile.hostname, profile.epoch, token.nonce]),
  );
  const redeemed = await environment.GATE_TICKETS.get(id).fetch('https://gate.internal/redeem', {
    method: 'POST',
    body: String(token.expires),
  });
  if (redeemed.status === 409) return gateResponse('Ticket already used', 401);
  if (redeemed.status !== 204) return gateResponse('Browser gateway unavailable', 503);
  const lifetime = profile.edgeAuth.sessionSeconds ?? 86400;
  const session = await mintGateToken(profile, secret, 'session', lifetime);
  return gateResponse(null, 303, {
    Location: safeNext(params.get('next'), url.origin),
    'Set-Cookie': sessionCookie(session, lifetime),
  });
}

// Each ticket has a distinct Durable Object. The binding is not exposed as an HTTP route.
// Transactional consumption prevents simultaneous redemption at different edges.
export class GateTickets {
  constructor(state) {
    this.state = state;
  }
  async fetch(request) {
    if (request.method !== 'POST' || new URL(request.url).pathname !== '/redeem')
      return new Response(null, { status: 404 });
    const expires = Number(await request.text());
    if (!Number.isSafeInteger(expires) || expires <= now() || expires > now() + TICKET_SECONDS)
      return new Response(null, { status: 400 });
    const fresh = await this.state.storage.transaction(async (txn) => {
      if (await txn.get('used')) return false;
      await txn.put('used', true);
      await txn.setAlarm((expires + 60) * 1000);
      return true;
    });
    return new Response(null, { status: fresh ? 204 : 409 });
  }
  async alarm() {
    await this.state.storage.deleteAll();
  }
}
