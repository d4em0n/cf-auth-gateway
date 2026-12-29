// Real application integration. The injected fetch adapter is only a local
// transport: the gateway still makes every admission/contract decision.
import assert from 'node:assert/strict';
import { createHmac, randomUUID, webcrypto } from 'node:crypto';
import { loadProfile } from '../../scripts/load-profile.js';
import { createGateway } from '../../src/gateway.js';
import { runtimeGateway, secret } from '../runtime/harness.js';

const origin = process.env.OWUI_TEST_ORIGIN ?? 'http://127.0.0.1:18081';
if (new URL(origin).hostname !== '127.0.0.1')
  throw new Error('Only a disposable loopback origin is supported');
const email = process.env.OWUI_TEST_EMAIL;
const password = process.env.OWUI_TEST_PASSWORD;
if (!email || !password) throw new Error('Set synthetic OWUI_TEST_EMAIL and OWUI_TEST_PASSWORD');
const unifiedProfile = await loadProfile(
  new URL('../../profiles/open-webui-v0.14.3.yaml', import.meta.url),
);
const profile = await loadProfile(
  new URL('../fixtures/legacy-profiles/open-webui-v0.14.3.yaml', import.meta.url),
);
const url = 'https://' + profile.hostname;
const version = await fetch(origin + '/api/version').then((r) => r.json());
assert.equal(version.version, '0.14.3');
const workerd = process.env.OWUI_TEST_WORKERD === 'true';
const recognized = new Map();
const calls = [];
const limiter = { limit: async () => ({ success: true }) };
const environment = {
  ORIGIN_URL: 'https://origin.fixture.test',
  ORIGIN_GATEWAY_SECRET: workerd ? secret : 'test-only-origin-secret-1234567890',
  HMAC_SECRET: 'test-only-fingerprint-secret-1234567890',
  RECOGNIZED: {
    get: async (key) => recognized.get(key) ?? null,
    put: async (key, value) => recognized.set(key, value),
  },
  AUTH_FLOW_LIMITER: limiter,
  UNKNOWN_LIMITER: limiter,
};
const fetchUpstream = async (input, init) => {
  const req = typeof input === 'object' && input.url ? input : new Request(input, init);
  const target = new URL(req.url);
  assert.equal(target.origin, environment.ORIGIN_URL);
  calls.push({ method: req.method, path: target.pathname });
  assert.equal(req.headers.get('X-CF-Auth-Gateway-Secret'), environment.ORIGIN_GATEWAY_SECRET);
  const headers = new Headers(req.headers);
  headers.set('Accept-Encoding', 'identity'); // local Node transport avoids decompression mismatch
  return fetch(new URL(target.pathname + target.search, origin), {
    method: req.method,
    headers,
    body: req.body,
    duplex: 'half',
    redirect: 'manual',
    signal: req.signal,
  });
};
const runtime = workerd
  ? await runtimeGateway(
      'export default { fetch() { return new Response("unused", {status:500}); } };',
      { profile, outboundService: fetchUpstream },
    )
  : null;
const gateway = createGateway(profile, { fetchUpstream });
const cookies = new Map();
async function request(path, { method = 'GET', json, body, headers = {}, jar = true } = {}) {
  const h = new Headers({ 'CF-Connecting-IP': '192.0.2.1', Origin: url, ...headers });
  if (jar && cookies.size) h.set('Cookie', [...cookies].map(([k, v]) => `${k}=${v}`).join('; '));
  if (json !== undefined) {
    h.set('Content-Type', 'application/json');
    body = JSON.stringify(json);
  }
  const res = runtime
    ? await runtime.dispatchFetch(url + path, { method, headers: h, body })
    : await gateway(new Request(url + path, { method, headers: h, body }), environment);
  if (jar)
    for (const cookie of res.headers.getSetCookie()) {
      const [kv] = cookie.split(';');
      const eq = kv.indexOf('=');
      if (eq < 0) continue;
      const key = kv.slice(0, eq),
        value = kv.slice(eq + 1);
      if (!value || /max-age=0(?:;|$)/i.test(cookie)) cookies.delete(key);
      else cookies.set(key, value);
    }
  return res;
}
async function blocked(path, options, expected) {
  const before = calls.length;
  const r = await request(path, { ...options, jar: false });
  assert.equal(r.status, expected, `${options?.method ?? 'GET'} ${path}`);
  assert.equal(calls.length, before, 'blocked request reached the actual origin');
  await r.text();
}
try {
  const outer = createGateway(unifiedProfile, { fetchUpstream });
  const outerEnv = {
    ...environment,
    EDGE_GATEWAY_KEY: 'real-fixture-outer-header-secret-1234567890',
  };
  const outerRequest = (path, headers = {}) =>
    outer(
      new Request(url + path, { headers: { 'CF-Connecting-IP': '192.0.2.1', ...headers } }),
      outerEnv,
    );
  const beforeOuter = calls.length;
  assert.equal((await outerRequest('/api/config')).status, 401);
  assert.equal((await outerRequest('/')).status, 401);
  assert.equal(calls.length, beforeOuter);
  const allowed = await outerRequest('/api/config', {
    'X-CF-Gateway-Key': outerEnv.EDGE_GATEWAY_KEY,
  });
  assert.equal(allowed.status, 200);
  await allowed.arrayBuffer();
  assert.equal(calls.length, beforeOuter + 1);
  console.log(
    'PASS: actual Open WebUI default profile denies anonymous discovery and admits header-authenticated discovery',
  );
  // Safe negative tests, no exploit payloads. Demonstrate zero backend requests.
  for (const path of [
    '/api/v1/chats/',
    '/api/models',
    '/api/v1/auths/',
    '/api/v1/auths/admin/config',
    '/api/v1/auths/mfa/status',
    '/api/v1/users/',
    '/docs',
    '/health',
    '/api/version',
    '/ws/socket.io/?EIO=4&transport=polling',
    '/api/v1/chats/fake.css',
    '/_app/unknown',
  ]) {
    await blocked(path, {}, 401);
  }
  await blocked('/api/v1/auths/signup', { method: 'POST', json: { email, password } }, 401);
  await blocked('/api/v1/auths/signin', { method: 'GET' }, 401);
  await blocked(
    '/api/v1/auths/signin',
    { method: 'POST', json: { email, password, unknown: true } },
    400,
  );
  await blocked(
    '/api/v1/auths/signin',
    { method: 'POST', json: { email: { value: email }, password } },
    400,
  );
  await blocked(
    '/api/v1/auths/signin',
    { method: 'POST', body: 'not json', headers: { 'Content-Type': 'text/plain' } },
    415,
  );
  await blocked(
    '/api/v1/auths/signin',
    { method: 'POST', body: ' '.repeat(8193), headers: { 'Content-Type': 'application/json' } },
    413,
  );
  await blocked(
    '/api/v1/auths/signin',
    { method: 'POST', json: { email, password }, headers: { 'Next-Action': 'fixture' } },
    400,
  );
  await blocked(
    '/api/v1/auths/sessions/refresh/browser',
    {
      method: 'POST',
      json: {
        request_id: randomUUID(),
        proof: { issued_at: 1, signature: 'test', unexpected: true },
      },
    },
    400,
  );
  await blocked(
    '/api/v1/auths/sessions/refresh/browser',
    {
      method: 'POST',
      body: '{"request_id":"x","proof":{"issued_at":1,"signature":"a","signature":"b"}}',
      headers: { 'Content-Type': 'application/json' },
    },
    400,
  );
  await blocked(
    '/api/v1/auths/mfa/verify',
    { method: 'POST', json: { challenge_token: 'test', code: [1] } },
    400,
  );
  await blocked('/api/v1/auths/signout', { method: 'POST', body: '{}' }, 413);
  await blocked('/api/config', { headers: { 'X-Middleware-Subrequest': 'fixture' } }, 400);
  await blocked('/api/config?unknown=1', {}, 400);
  await blocked('/static/favicon.png?v=1&v=2', {}, 400);
  await blocked('/auth', { headers: { 'Next-Action': 'fixture' } }, 400);
  console.log('PASS: 27 pre-auth negative cases, zero origin requests');
  for (const path of [
    '/',
    '/auth',
    '/api/config',
    '/manifest.json',
    '/static/favicon.png',
    '/_app/version.json',
  ]) {
    const r = await request(path, { jar: false });
    if (r.status !== 200)
      console.error(
        'Unexpected fixture response:',
        path,
        r.status,
        (await r.clone().text()).slice(0, 400),
      );
    assert.equal(r.status, 200, path);
    await r.arrayBuffer();
  }
  console.log('PASS: 6 real public UI/asset endpoints');
  const invalidBefore = calls.length;
  let response = await request('/api/v1/chats/', {
    jar: false,
    headers: { Cookie: 'token=not-a-session' },
  });
  assert.equal(response.status, 401);
  assert.deepEqual(calls.slice(invalidBefore), [{ method: 'GET', path: '/api/v1/auths/' }]);
  if (!runtime) assert.equal(recognized.size, 0);
  console.log('PASS: invalid cookie reaches only the fixed validator');
  response = await request('/api/v1/auths/signin', {
    method: 'POST',
    json: { email, password },
    headers: { 'X-WebUI-Client': 'browser' },
  });
  assert.equal(response.status, 200, `sign-in: ${response.status}`);
  let login = await response.json();
  let recoveryCode;
  if (process.env.OWUI_TEST_MFA === 'true') {
    assert.equal(login.next_step, 'enroll', 'fresh MFA-enabled fixture must require enrollment');
    const challengeToken = login.challenge_token;
    response = await request('/api/v1/auths/mfa/enroll/start', {
      method: 'POST',
      json: { challenge_token: challengeToken },
      headers: { 'X-WebUI-Client': 'browser' },
    });
    assert.equal(response.status, 200);
    const { manual_key } = await response.json();
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    let bits = 0,
      value = 0;
    const bytes = [];
    for (const c of manual_key.toUpperCase().replace(/[=\s]/g, '')) {
      const n = alphabet.indexOf(c);
      assert.ok(n >= 0);
      value = (value << 5) | n;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        bytes.push((value >> bits) & 255);
      }
    }
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30000)));
    const mac = createHmac('sha1', Buffer.from(bytes)).update(counter).digest();
    const offset = mac.at(-1) & 15;
    const code = String((mac.readUInt32BE(offset) & 0x7fffffff) % 1000000).padStart(6, '0');
    response = await request('/api/v1/auths/mfa/enroll/confirm', {
      method: 'POST',
      json: { challenge_token: challengeToken, code },
      headers: { 'X-WebUI-Client': 'browser' },
    });
    assert.equal(response.status, 200);
    login = await response.json();
    recoveryCode = login.recovery_codes?.[0];
    assert.ok(recoveryCode);
    console.log('PASS: native MFA enrollment and TOTP confirmation');
  }
  assert.ok(login.id, 'native browser login did not complete');
  const bindingRequired = response.headers.get('X-WebUI-Session-Binding') === 'required';
  if (bindingRequired) {
    const request_id = randomUUID();
    response = await request('/api/v1/auths/sessions/refresh/browser', {
      method: 'POST',
      json: { request_id },
    });
    assert.equal(response.status, 428);
    const challenge = (await response.json()).detail;
    assert.equal(challenge.register, true);
    const key = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, [
      'sign',
      'verify',
    ]);
    const signature = await webcrypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      key.privateKey,
      new TextEncoder().encode(challenge.challenge),
    );
    const publicKey = await webcrypto.subtle.exportKey('raw', key.publicKey);
    response = await request('/api/v1/auths/sessions/refresh/browser', {
      method: 'POST',
      json: {
        request_id,
        proof: {
          issued_at: challenge.issued_at,
          signature: Buffer.from(signature).toString('base64'),
          public_key: Buffer.from(publicKey).toString('base64'),
        },
      },
    });
    assert.equal(response.status, 200, 'browser proof registration');
    await response.json();
  }
  assert.ok(cookies.get('token'), 'browser session cookie missing');
  const firstBefore = calls.length;
  response = await request('/api/v1/chats/');
  assert.equal(response.status, 200);
  assert.deepEqual(calls.slice(firstBefore), [
    { method: 'GET', path: '/api/v1/auths/' },
    { method: 'GET', path: '/api/v1/chats/' },
  ]);
  await response.json();
  const secondBefore = calls.length;
  response = await request('/api/v1/chats/');
  assert.equal(response.status, 200);
  assert.deepEqual(calls.slice(secondBefore), [{ method: 'GET', path: '/api/v1/chats/' }]);
  await response.json();
  if (!runtime) {
    assert.equal(recognized.size, 1);
    assert.ok([...recognized.keys()].every((k) => !k.includes(cookies.get('token'))));
  }
  console.log(
    `PASS: native login${bindingRequired ? ', bound browser refresh' : ''}, first-use validator and recognized fast path`,
  );
  const stale = cookies.get('token');
  response = await request('/api/v1/auths/signout', { method: 'POST' });
  assert.equal(response.status, 200);
  await response.json();
  response = await request('/api/v1/chats/', { jar: false, headers: { Cookie: `token=${stale}` } });
  assert.ok([401, 403].includes(response.status), 'origin must reject recognized revoked session');
  console.log('PASS: logout and origin revocation remain effective');

  if (recoveryCode) {
    response = await request('/api/v1/auths/signin', {
      method: 'POST',
      json: { email, password },
      headers: { 'X-WebUI-Client': 'browser' },
    });
    assert.equal(response.status, 200);
    const challenge = await response.json();
    assert.equal(challenge.next_step, 'verify');
    response = await request('/api/v1/auths/mfa/verify', {
      method: 'POST',
      json: { challenge_token: challenge.challenge_token, code: recoveryCode, recovery: true },
      headers: { 'X-WebUI-Client': 'browser' },
    });
    assert.equal(response.status, 200);
    assert.ok((await response.json()).id);
    console.log('PASS: native MFA verify with fixture recovery code');
    response = await request('/api/v1/auths/signout', { method: 'POST' });
    assert.equal(response.status, 200);
    await response.json();
  }
} finally {
  await runtime?.dispose();
}
