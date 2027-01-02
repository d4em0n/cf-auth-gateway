import test from 'node:test';
import assert from 'node:assert/strict';
import { loadProfile } from '../scripts/load-profile.js';
import { createGateway } from '../src/gateway.js';
import { validateProfile } from '../src/profile.js';
import {
  GATE_COOKIE,
  mintGateToken,
  PERSISTENT_COOKIE_SECONDS,
  renewBrowserCookie,
} from '../src/edge-auth.js';

const timed = await loadProfile(new URL('../profiles/private-header.yaml', import.meta.url));
const persistent = { ...timed, edgeAuth: { ...timed.edgeAuth, sessionSeconds: 0 } };
const signing = 'fixture-persistent-session-secret-0123456789';
const environment = {
  ORIGIN_URL: 'https://origin.fixture.test',
  ORIGIN_GATEWAY_SECRET: 'fixture-origin-secret-at-least-32-characters',
  HMAC_SECRET: 'fixture-hmac-secret-at-least-32-characters',
  EDGE_GATEWAY_KEY: 'fixture-edge-key-at-least-32-characters',
  BROWSER_GATE_SECRET: signing,
  AUTH_FLOW_LIMITER: { limit: async () => ({ success: true }) },
};
const request = (token, extra = {}, path = '/') =>
  new Request('https://' + timed.hostname + path, {
    headers: { 'CF-Connecting-IP': '192.0.2.2', Cookie: GATE_COOKIE + '=' + token, ...extra },
  });
function fixture(profile = persistent) {
  const calls = [];
  const gateway = createGateway(profile, {
    fetchUpstream: async (input) => {
      calls.push(input);
      return new Response('app response', {
        headers: { 'Set-Cookie': 'native=kept; Path=/; HttpOnly' },
      });
    },
  });
  return { gateway, calls };
}

test('persistent browser sessions are explicit and cannot make tickets non-expiring', async () => {
  assert.doesNotThrow(() => validateProfile(persistent));
  for (const edgeAuth of [
    { browser: false, header: true, sessionSeconds: 0 },
    { browser: true, sessionSeconds: -1 },
    { browser: true, sessionSeconds: 0.5 },
    { browser: true, sessionSeconds: '0' },
    { browser: true, sessionSeconds: 2592001 },
  ])
    assert.throws(() => validateProfile({ ...timed, edgeAuth }));
  await assert.rejects(mintGateToken(timed, signing, 'session', 0));
  await assert.rejects(mintGateToken(persistent, signing, 'ticket', 0));
  await assert.rejects(mintGateToken(persistent, signing, 'session', -1));
});

test('persistent tokens remain valid with elapsed time and retain signature, scope and policy checks', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: new Date('2030-01-01T00:00:00Z') });
  const token = await mintGateToken(persistent, signing, 'session', 0);
  assert.match(token, /^0\./);
  t.mock.timers.setTime(new Date('2100-01-01T00:00:00Z').getTime());
  const { gateway, calls } = fixture();
  assert.equal((await gateway(request(token), environment)).status, 200);
  assert.equal(calls.length, 1);
  assert.equal(calls[0].headers.get('Cookie'), null);
  const changed = token.slice(0, -1) + (token.endsWith('a') ? 'b' : 'a');
  assert.equal((await gateway(request(changed), environment)).status, 401);
  assert.equal(
    (await gateway(request(token), { ...environment, BROWSER_GATE_SECRET: signing + '-rotated' }))
      .status,
    401,
  );
  for (const profile of [
    timed,
    { ...persistent, epoch: persistent.epoch + 1 },
    { ...persistent, id: 'another-app' },
  ]) {
    assert.equal((await fixture(profile).gateway(request(token), environment)).status, 401);
  }
  const otherHost = { ...persistent, hostname: 'other.example.com' };
  const elsewhere = new Request('https://' + otherHost.hostname, {
    headers: request(token).headers,
  });
  assert.equal((await fixture(otherHost).gateway(elsewhere, environment)).status, 401);
  assert.equal(calls.length, 1, 'invalid sessions must not reach the app');
});

test('navigation migrates unexpired cookies, renews browser storage and preserves app cookies', async () => {
  const old = await mintGateToken(timed, signing, 'session', 86400);
  const { gateway, calls } = fixture();
  const navigation = { Accept: 'text/html', Authorization: 'Bearer native-session' };
  const response = await gateway(request(old, navigation), environment);
  const cookies = response.headers.getSetCookie();
  assert.ok(cookies.includes('native=kept; Path=/; HttpOnly'));
  const gate = cookies.find((cookie) => cookie.startsWith(GATE_COOKIE + '='));
  assert.match(gate, /^__Host-cf-gateway=0\./);
  assert.ok(
    gate.endsWith('; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=' + PERSISTENT_COOKIE_SECONDS),
  );
  assert.equal(await response.text(), 'app response');
  assert.equal(calls[0].headers.get('Authorization'), 'Bearer native-session');
  assert.equal(calls[0].headers.get('Cookie'), null);
  const token = gate.split(';')[0].slice(GATE_COOKIE.length + 1);
  const renewed = await gateway(request(token, { 'Sec-Fetch-Mode': 'navigate' }), environment);
  assert.ok(renewed.headers.getSetCookie().includes(gate));
  const api = await gateway(request(token, {}, '/api/private'), environment);
  assert.deepEqual(api.headers.getSetCookie(), ['native=kept; Path=/; HttpOnly']);
  const header = await gateway(
    new Request('https://' + timed.hostname, {
      headers: { 'X-CF-Gateway-Key': environment.EDGE_GATEWAY_KEY, Accept: 'text/html' },
    }),
    environment,
  );
  assert.deepEqual(header.headers.getSetCookie(), ['native=kept; Path=/; HttpOnly']);
  assert.equal(
    await renewBrowserCookie(
      request(token, { Upgrade: 'websocket', Accept: 'text/html' }),
      persistent,
      environment,
    ),
    null,
  );
  assert.equal(
    await renewBrowserCookie(request('invalid', navigation), persistent, environment),
    null,
  );
});

test('persistent mode does not resurrect expired timed sessions or renew duplicate credentials', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: new Date('2030-01-01T00:00:00Z') });
  const expired = await mintGateToken(timed, signing, 'session', 60);
  t.mock.timers.tick(61000);
  const { gateway, calls } = fixture();
  const response = await gateway(request(expired, { Accept: 'text/html' }), environment);
  assert.equal(response.status, 303);
  assert.equal(response.headers.get('Set-Cookie'), null);
  assert.equal(calls.length, 0);
  const token = await mintGateToken(persistent, signing, 'session', 0);
  const duplicate = {
    Cookie: `${GATE_COOKIE}=${token}; ${GATE_COOKIE}=${token}`,
    Accept: 'text/html',
  };
  assert.equal((await gateway(request(token, duplicate), environment)).status, 303);
  assert.equal(await renewBrowserCookie(request(token, duplicate), persistent, environment), null);
  const mixed = { 'X-CF-Gateway-Key': environment.EDGE_GATEWAY_KEY, Accept: 'text/html' };
  assert.equal((await gateway(request(token, mixed), environment)).status, 401);
  assert.equal(calls.length, 0);
});
