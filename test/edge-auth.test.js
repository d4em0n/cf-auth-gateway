import test from 'node:test';
import assert from 'node:assert/strict';
import { createGateway } from '../src/gateway.js';
import { loadProfile } from '../scripts/load-profile.js';
import { validateProfile } from '../src/profile.js';
import { auditPolicy } from '../scripts/policy-audit.js';
import { mintGateToken, GATE_COOKIE } from '../src/edge-auth.js';

const load = (name) => loadProfile(new URL('../profiles/' + name + '.yaml', import.meta.url));
const headerProfile = await load('private-header');
const key = 'fixture-edge-key-not-a-real-secret-01234567';
const signing = 'fixture-browser-signing-secret-0123456789';
const env = () => ({
  ORIGIN_URL: 'https://origin.fixture.test',
  ORIGIN_GATEWAY_SECRET: 'fixture-origin-secret-at-least-32-characters',
  HMAC_SECRET: 'fixture-hmac-secret-at-least-32-characters',
  EDGE_GATEWAY_KEY: key,
  BROWSER_GATE_SECRET: signing,
  RECOGNIZED: { get: async () => null, put: async () => {} },
  AUTH_FLOW_LIMITER: { limit: async () => ({ success: true }) },
  UNKNOWN_LIMITER: { limit: async () => ({ success: true }) },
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
      const response = new Response(request.body ?? 'origin');
      response.headers.append('Set-Cookie', GATE_COOKIE + '=spoofed; Secure; Path=/');
      response.headers.append(
        'Set-Cookie',
        'app=ok; Path=/; Expires=Wed, 21 Oct 2030 07:28:00 GMT',
      );
      return response;
    },
  });
  return { calls, gateway };
}

test('strict header/browser mode blocks every unauthenticated origin path', async () => {
  const { calls, gateway } = fixture(headerProfile);
  for (const [path, init, status] of [
    ['/', {}, 401],
    ['/auth/login', { method: 'POST', body: 'unparsed body' }, 401],
    ['/assets/app.js', {}, 401],
    ['/api/user', { headers: { Authorization: 'Bearer valid-app-token' } }, 401],
    ['/api/user', { headers: { Authorization: 'Basic ' + btoa('user:pass') } }, 401],
    ['/ws', { headers: { Upgrade: 'websocket' } }, 401],
    ['/?__gate=' + key, {}, 400],
    ['/', { headers: { 'X-CF-Gateway-Key': 'wrong' } }, 401],
    ['/', { headers: { 'X-CF-Gateway-Key': key + ', ' + key } }, 401],
    ['/', { headers: { Cookie: GATE_COOKIE + '=wrong' } }, 401],
    ['/', { headers: { Accept: 'text/html' } }, 303],
    ['/__gate', {}, 200],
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
  const limited = env();
  limited.AUTH_FLOW_LIMITER = { limit: async () => ({ success: false }) };
  assert.equal(
    (await gateway(make(headerProfile, '/', { headers: { 'X-CF-Gateway-Key': 'wrong' } }), limited))
      .status,
    429,
  );
  assert.equal(calls.length, 0);
});

test('outer admission preserves native Basic, Bearer, application cookies and streaming; reserved response cookie filtered', async () => {
  const { calls, gateway } = fixture(headerProfile);
  const session = await mintGateToken(headerProfile, signing, 'session', 300);
  for (const outer of [
    { 'X-CF-Gateway-Key': key },
    { Cookie: GATE_COOKIE + '=' + session + '; token=app-session' },
  ]) {
    const response = await gateway(
      make(headerProfile, '/remote.php/dav/foo', {
        method: 'PROPFIND',
        headers: {
          Authorization: 'Basic ' + btoa('app:credential'),
          Cookie: 'token=app-session',
          ...outer,
        },
        body: 'fixture bytes',
      }),
      env(),
    );
    assert.equal(await response.text(), 'fixture bytes');
    const sent = calls.at(-1);
    assert.equal(sent.headers.get('X-CF-Gateway-Key'), null);
    assert.equal(sent.headers.get('Authorization'), 'Basic ' + btoa('app:credential'));
    assert.equal(sent.headers.get('Cookie'), 'token=app-session');
    assert.deepEqual(response.headers.getSetCookie(), [
      'app=ok; Path=/; Expires=Wed, 21 Oct 2030 07:28:00 GMT',
    ]);
  }
  assert.equal(
    (
      await gateway(
        make(headerProfile, '/', {
          headers: { Cookie: GATE_COOKIE + '=' + session + '; ' + GATE_COOKIE + '=' + session },
        }),
        env(),
      )
    ).status,
    401,
  );
  assert.equal(
    (
      await gateway(
        make(headerProfile, '/', {
          headers: { Cookie: GATE_COOKIE + '=' + session, 'X-CF-Gateway-Key': key },
        }),
        env(),
      )
    ).status,
    401,
  );
  for (const token of [
    await mintGateToken({ ...headerProfile, epoch: 2 }, signing, 'session', 300),
    await mintGateToken(headerProfile, signing, 'ticket', 300),
    session.slice(0, -1) + (session.endsWith('a') ? 'b' : 'a'),
  ])
    assert.equal(
      (
        await gateway(
          make(headerProfile, '/', { headers: { Cookie: GATE_COOKIE + '=' + token } }),
          env(),
        )
      ).status,
      401,
    );
});

test('all shipped service profiles gate HTML/assets; only explicit native routes are accessible without edge credentials', async () => {
  for (const name of [
    'open-webui-v0.14.3',
    'immich-v4.0.1',
    'jellyfin-v12.4',
    'librechat-v0.8.9',
    'nextcloud-v35.0.4',
  ]) {
    const profile = await load(name);
    const { calls, gateway } = fixture(profile);
    const get = (path, init) => gateway(make(profile, path, init), env());
    for (const path of ['/', '/login', '/web/index.html', '/dist/random.js', '/assets/random.js']) {
      assert.equal((await get(path)).status, 401, name + path);
      assert.equal((await get(path, { headers: { Accept: 'text/html' } })).status, 303);
    }
    assert.equal(calls.length, 0);
    const report = auditPolicy(profile);
    assert.ok(report.entries.filter((e) => e.anonymousReachable).every((e) => e.kind === 'exact'));
    if (!profile.edgeAuth.native) {
      assert.equal(report.entries.filter((e) => e.anonymousReachable).length, 0);
      assert.equal((await get('/api/auth/login', { method: 'POST', body: 'garbage' })).status, 401);
    }
    assert.equal((await get('/login', { headers: { 'X-CF-Gateway-Key': key } })).status, 200);
    assert.equal(calls.length, 1);
  }
});

test('Nextcloud native discovery and login v2 only; browser login never reaches origin without gate', async () => {
  const profile = await load('nextcloud-v35.0.4');
  const { calls, gateway } = fixture(profile);
  const get = (path, init) => gateway(make(profile, path, init), env());
  assert.equal((await get('/status.php')).status, 200);
  assert.equal((await get('/index.php/login/v2', { method: 'POST' })).status, 200);
  const form = {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'token=fixture',
  };
  assert.equal((await get('/index.php/login/v2/poll', form)).status, 200);
  assert.equal(
    (await get('/index.php/login/v2/poll', { ...form, body: 'token=x&unknown=y' })).status,
    400,
  );
  assert.equal((await get('/index.php/login', { method: 'POST', body: 'password=x' })).status, 401);
  assert.equal(
    (await get('/login/v2/flow/' + 'a'.repeat(128), { headers: { Accept: 'text/html' } })).status,
    303,
  );
  assert.equal(
    (await get('/status.php', { headers: { 'X-CF-Gateway-Key': 'wrong' } })).status,
    401,
  );
  assert.equal(
    (
      await get('/remote.php/dav', {
        headers: { Cookie: 'ocfixtureinstance=x; oc_sessionPassphrase=y' },
      })
    ).status,
    401,
  );
  assert.equal((await get('/ocs/v2.php/core/getapppassword-onetime')).status, 401);
  assert.equal(
    (
      await get('/ocs/v2.php/core/getapppassword-onetime', {
        headers: { Authorization: 'Basic ' + btoa('fixture:qr') },
      })
    ).status,
    400,
  );
  assert.equal(calls.length, 3);
  const qr = await get('/ocs/v2.php/core/getapppassword-onetime', {
    headers: { Authorization: 'Basic ' + btoa('fixture:qr'), 'OCS-APIRequest': 'true' },
  });
  assert.equal(qr.status, 200);
  assert.equal(calls.length, 4, 'one-time QR must not hit validator first');
});

test('old outer Basic and implicit modes rejected, legacy application Basic remains valid', () => {
  for (const edgeAuth of [
    { type: 'basic' },
    { type: 'header' },
    {},
    { browser: 'true' },
    { browser: true, sessionSeconds: 1 },
  ])
    assert.throws(() => validateProfile({ ...headerProfile, edgeAuth }));
  assert.throws(() => validateProfile({ ...headerProfile, edgeAuth: { native: true } }));
  assert.deepEqual(auditPolicy(headerProfile).edgeAuth, {
    browser: true,
    header: true,
    native: false,
  });
});
