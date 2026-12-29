import test from 'node:test';
import assert from 'node:assert/strict';
import { createGateway } from '../src/gateway.js';
import { loadProfile } from '../scripts/load-profile.js';
import { validateProfile } from '../src/profile.js';
import { auditPolicy, comparePolicies } from '../scripts/policy-audit.js';

const headerProfile = await loadProfile(
  new URL('../profiles/private-header.yaml', import.meta.url),
);
const basicProfile = await loadProfile(new URL('../profiles/private-basic.yaml', import.meta.url));
const app = await loadProfile(new URL('../profiles/test-server.yaml', import.meta.url));
const key = 'fixture-edge-key-not-a-real-secret-01234567';
const password = 'fixture-basic-password-not-a-real-secret-01234567';
const basic = 'Basic ' + btoa('fixture:' + password);
const env = () => ({
  ORIGIN_URL: 'https://origin.fixture.test',
  ORIGIN_GATEWAY_SECRET: 'fixture-origin-secret-at-least-32-characters',
  HMAC_SECRET: 'fixture-hmac-secret-at-least-32-characters',
  EDGE_GATEWAY_KEY: key,
  EDGE_GATEWAY_USERNAME: 'fixture',
  EDGE_GATEWAY_PASSWORD: password,
  RECOGNIZED: {
    get: async () => {
      throw new Error('private mode must never read KV');
    },
  },
  AUTH_FLOW_LIMITER: { limit: async () => ({ success: true }) },
});
const make = (profile, path = '/', init = {}) =>
  new Request('https://' + profile.hostname + path, {
    ...init,
    headers: { 'CF-Connecting-IP': '192.0.2.2', ...init.headers },
  });
function fixture(profile) {
  const calls = [];
  const gateway = createGateway(profile, {
    fetchUpstream: async (input, init) => {
      const request = new Request(input, init);
      calls.push(request);
      return new Response(request.body ?? 'origin');
    },
  });
  return { calls, gateway };
}

test('private header mode admits no request without valid edge key, even public paths and upgrade', async () => {
  const { calls, gateway } = fixture(headerProfile);
  for (const [path, init, status] of [
    ['/', {}, 401],
    ['/auth/login', { method: 'POST', body: 'unparsed body' }, 401],
    ['/assets/app.js', {}, 401],
    ['/api/user', { headers: { Authorization: 'Bearer valid-app-token' } }, 401],
    ['/ws', { headers: { Upgrade: 'websocket' } }, 401],
    ['/?key=' + key, {}, 401],
    ['/', { headers: { 'X-CF-Gateway-Key': 'wrong' } }, 401],
    ['/', { headers: { 'X-CF-Gateway-Key': key + ', ' + key } }, 401],
  ]) {
    assert.equal((await gateway(make(headerProfile, path, init), env())).status, status, path);
  }
  assert.equal(calls.length, 0);
  const unavailable = env();
  delete unavailable.EDGE_GATEWAY_KEY;
  assert.equal(
    (await gateway(make(headerProfile, '/', { headers: { 'X-CF-Gateway-Key': key } }), unavailable))
      .status,
    503,
  );
  assert.equal(calls.length, 0);
  const limited = env();
  limited.AUTH_FLOW_LIMITER = { limit: async () => ({ success: false }) };
  assert.equal((await gateway(make(headerProfile), limited)).status, 429);
  assert.equal(calls.length, 0);
});

test('valid header key is stripped, app bearer, cookies, DAV and body untouched', async () => {
  const { calls, gateway } = fixture(headerProfile);
  const headers = {
    'X-CF-Gateway-Key': key,
    Authorization: 'Bearer app-token',
    Cookie: 'token=app-session',
    'Content-Type': 'application/octet-stream',
  };
  const response = await gateway(
    make(headerProfile, '/remote.php/dav/foo', {
      method: 'PROPFIND',
      headers,
      body: 'fixture bytes',
    }),
    env(),
  );
  assert.equal(await response.text(), 'fixture bytes');
  assert.equal(calls.length, 1);
  const sent = calls[0];
  assert.equal(sent.headers.get('X-CF-Gateway-Key'), null);
  assert.equal(sent.headers.get('Authorization'), 'Bearer app-token');
  assert.equal(sent.headers.get('Cookie'), 'token=app-session');
  assert.equal(sent.headers.get('X-CF-Auth-Gateway-Secret'), env().ORIGIN_GATEWAY_SECRET);
});

test('Basic challenge is edge-only; strip Authorization only in Basic mode', async () => {
  const { calls, gateway } = fixture(basicProfile);
  const denied = await gateway(make(basicProfile), env());
  assert.equal(denied.status, 401);
  assert.match(denied.headers.get('WWW-Authenticate'), /^Basic /);
  for (const headers of [
    { Authorization: 'Basic ' + btoa('fixture:wrong') },
    { Authorization: basic + ', ' + basic },
    { Authorization: 'Bearer app-token' },
    { Authorization: basic, 'X-CF-Gateway-Key': key },
  ])
    assert.equal((await gateway(make(basicProfile, '/', { headers }), env())).status, 401);
  assert.equal(calls.length, 0);
  const approved = await gateway(
    make(basicProfile, '/login', {
      headers: { Authorization: basic, Cookie: 'app_session=fixture' },
    }),
    env(),
  );
  assert.equal(approved.status, 200);
  assert.equal(calls[0].headers.get('Authorization'), null);
  assert.equal(calls[0].headers.get('Cookie'), 'app_session=fixture');
});

test('layered outer gate preserves existing strict application policy', async () => {
  const profile = { ...app, edgeAuth: { type: 'header' } };
  const { calls, gateway } = fixture(profile);
  const valid = '{"username":"fixture","password":"fixture"}';
  const form = (body) => ({
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-CF-Gateway-Key': key },
    body,
  });
  assert.equal(
    (
      await gateway(
        make(
          profile,
          '/auth/login',
          form('{"username":"fixture","password":"fixture","unknown":1}'),
        ),
        env(),
      )
    ).status,
    400,
  );
  assert.equal(calls.length, 0);
  const approved = await gateway(make(profile, '/auth/login', form(valid)), env());
  assert.equal(await approved.text(), valid);
  assert.equal(calls[0].headers.get('X-CF-Gateway-Key'), null);
  assert.equal(
    (await gateway(make(profile, '/api/private', { headers: { 'X-CF-Gateway-Key': key } }), env()))
      .status,
    401,
  );
});

test('opt-in mode is schema-v2 and cannot silently ignore app rules or leak its secret', async () => {
  for (const invalid of [
    { ...app, edgeAuth: { type: 'invalid' } },
    { ...app, edgeAuth: { type: 'header', mode: 'private' } },
    { ...app, schemaVersion: 1, edgeAuth: { type: 'header' } },
    { ...headerProfile, edgeAuth: { type: 'header', secret: key } },
    { ...headerProfile, edgeAuth: { type: 'header', mode: 'unknown' } },
  ])
    assert.throws(() => validateProfile(invalid));
  const report = auditPolicy(headerProfile);
  assert.deepEqual(report.edgeAuth, { type: 'header', mode: 'private' });
  assert.ok(report.findings.some((f) => f.code === 'PRIVATE_EDGE_ONLY'));
  assert.ok(
    comparePolicies(auditPolicy(app), auditPolicy({ ...app, edgeAuth: { type: 'header' } }))
      .boundaryChanges.edgeAuth,
  );
  const { calls, gateway } = fixture(app);
  const response = await gateway(
    make(app, '/login', { headers: { 'X-CF-Gateway-Key': key } }),
    env(),
  );
  assert.equal(response.status, 200);
  assert.equal(calls[0].headers.get('X-CF-Gateway-Key'), null);
});
