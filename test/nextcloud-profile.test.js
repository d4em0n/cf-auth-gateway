import test from 'node:test';
import assert from 'node:assert/strict';
import { loadProfile } from '../scripts/load-profile.js';
import { createGateway } from '../src/gateway.js';
import { validateProfile, matchRoute } from '../src/profile.js';
import { effectiveRequestContract } from '../src/request-contract-profile.js';
import { enforceRequestContract } from '../src/request-contract.js';
import { extractCredential, fingerprintCredential } from '../src/credentials.js';
import { auditPolicy } from '../scripts/policy-audit.js';

const profile = await loadProfile(
  new URL('./fixtures/legacy-profiles/nextcloud-v35.0.4.yaml', import.meta.url),
);
const make = (path, init = {}) => new Request('https://cloud.example.com' + path, init);
const basic = 'Basic ' + btoa('fixture:app-password');
const cookie = 'ocfixtureinstance=session; oc_sessionPassphrase=passphrase';
const form = (body) => ({
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'CF-Connecting-IP': '192.0.2.1' },
  body,
});
const env = () => ({
  ORIGIN_URL: 'https://origin.fixture.test',
  ORIGIN_GATEWAY_SECRET: 'origin-secret-at-least-32-characters',
  HMAC_SECRET: 'hmac-secret-at-least-32-characters',
  RECOGNIZED: { get: async () => null, put: async () => {} },
  AUTH_FLOW_LIMITER: { limit: async () => ({ success: true }) },
  UNKNOWN_LIMITER: { limit: async () => ({ success: true }) },
});

test('Nextcloud browser cookie pair and Basic credentials are canonical and unambiguous', async () => {
  const c = extractCredential(
    make('/remote.php/dav', { headers: { Authorization: basic } }),
    profile,
  );
  assert.equal(c.scheme.type, 'basic');
  const pair = extractCredential(
    make('/index.php/apps/files', { headers: { Cookie: cookie } }),
    profile,
  );
  assert.equal(pair.scheme.type, 'cookie-pair');
  assert.equal(pair.value, JSON.stringify(['session', 'passphrase']));
  assert.equal(
    extractCredential(
      make('/index.php/apps/files', { headers: { Cookie: 'ocfixtureinstance=session' } }),
      profile,
    ),
    null,
  );
  for (const headers of [
    { Authorization: 'Basic malformed' },
    { Authorization: 'Basic ' + btoa('missing-colon') },
    { Authorization: 'Basic ' + btoa('fixture:') },
    { Authorization: 'Basic ' + btoa('fixture:\u0000password') },
    { Authorization: basic, Cookie: cookie },
    { Cookie: cookie + '; oc_sessionPassphrase=other' },
    { Cookie: cookie + '; ocfixtureinstance=other' },
    { Authorization: basic, 'X-Remote-User': 'fixture' },
  ])
    assert.ok(extractCredential(make('/remote.php/dav', { headers }), profile)?.error);
  const changed = extractCredential(
    make('/remote.php/dav', { headers: { Cookie: cookie.replace('passphrase', 'different') } }),
    profile,
  );
  assert.notEqual(
    await fingerprintCredential(pair, profile, env().HMAC_SECRET),
    await fingerprintCredential(changed, profile, env().HMAC_SECRET),
  );
});

test('Nextcloud strict PHP form contract preserves bytes and rejects aliases and ambiguity', async () => {
  const route = matchRoute(profile, make('/index.php/login', form('user=x')));
  const contract = effectiveRequestContract(route.request);
  const valid =
    'user=fixture&password=p%40ss%26word&requesttoken=A%2BB%3D&timezone=Asia%2FSingapore&timezone_offset=8&rememberme=1';
  const result = await enforceRequestContract(make('/index.php/login', form(valid)), contract);
  assert.equal(await result.request.text(), valid);
  for (const body of [
    'user=x&password=y&requesttoken=z&unexpected=1',
    'user=x&user=y&password=y&requesttoken=z',
    'user=x&user%5B%5D=y&password=y&requesttoken=z',
    'user=x&pass.word=y&requesttoken=z',
    'user=x&password=y&requesttoken=z;extra=1',
    'user=x&password=%ZZ&requesttoken=z',
    'user=x&password=%00&requesttoken=z',
    'user=x&password=y',
    'user=x&password=y&requesttoken=z&timezone%5Foffset=8',
    'user=x&password=y&requesttoken=z&direct=12',
  ])
    assert.equal(
      (await enforceRequestContract(make('/index.php/login', form(body)), contract)).status,
      400,
      body,
    );
  assert.equal(
    (await enforceRequestContract(make('/index.php/login?password=x', form(valid)), contract))
      .status,
    400,
  );
  assert.equal(
    (
      await enforceRequestContract(
        make('/index.php/login', {
          ...form(valid),
          headers: { 'Content-Type': 'application/json' },
        }),
        contract,
      )
    ).status,
    415,
  );
  assert.equal(
    (
      await enforceRequestContract(
        make('/index.php/login', {
          ...form(valid),
          headers: { ...form(valid).headers, 'OCS-APIRequest': 'true' },
        }),
        contract,
      )
    ).status,
    400,
  );
});

test('Nextcloud dynamic token route is exactly one 128-character alphanumeric segment', () => {
  const token = 'a'.repeat(128);
  for (const prefix of ['/login/v2/flow/', '/index.php/login/v2/flow/']) {
    assert.equal(matchRoute(profile, make(prefix + token)).access, 'auth_flow');
    for (const suffix of [
      'x',
      token + '/extra',
      token + '.js',
      '%61' + token.slice(1),
      token + 'a',
    ])
      assert.equal(matchRoute(profile, make(prefix + suffix)).access, 'protected');
  }
  assert.ok(auditPolicy(profile).entries.some((e) => e.tokenSuffixLength === 128));
  const invalid = structuredClone(profile);
  invalid.routes.find((r) => r.tokenSuffixLength).tokenSuffixLength = 0;
  assert.throws(() => validateProfile(invalid));
});

test('Nextcloud protected routes require real identity; only a fixed OCS validator sees credentials', async () => {
  const calls = [];
  let status = 'ok';
  const gateway = createGateway(profile, {
    fetchUpstream: async (input, init) => {
      const request = new Request(input, init);
      calls.push(request);
      if (new URL(request.url).pathname === '/ocs/v2.php/cloud/user')
        return Response.json({
          ocs: {
            meta: { status, statuscode: status === 'ok' ? 200 : 997 },
            data: { id: 'fixture' },
          },
        });
      return new Response('origin');
    },
  });
  for (const path of [
    '/remote.php/dav/files/fixture',
    '/remote.php/webdav',
    '/public.php/dav',
    '/index.php/s/share',
    '/ocs/v2.php/cloud/users',
    '/index.php/apps/files',
    '/core/unknown.php',
    '/dist/unknown.js',
  ]) {
    const r = await gateway(make(path), env());
    assert.equal(r.status, 401, path);
  }
  assert.equal(calls.length, 0);
  assert.equal(
    (await gateway(make('/index.php/login/v2/grant', { method: 'POST' }), env())).status,
    401,
  );
  for (const headers of [{ Authorization: basic }, { Cookie: cookie }]) {
    calls.length = 0;
    const response = await gateway(
      make('/remote.php/dav/files/fixture/test.txt', {
        method: 'PUT',
        headers: { ...headers, 'CF-Connecting-IP': '192.0.2.1' },
        body: 'fixture',
      }),
      env(),
    );
    assert.equal(response.status, 200);
    assert.equal(calls.length, 2);
    assert.equal(calls[0].url, 'https://origin.fixture.test/ocs/v2.php/cloud/user?format=json');
    assert.equal(calls[0].headers.get('OCS-APIRequest'), 'true');
    assert.equal(calls[0].headers.get('Authorization'), headers.Authorization ?? null);
    assert.equal(calls[0].headers.get('Cookie'), headers.Cookie ?? null);
    assert.equal(await calls[1].text(), 'fixture');
  }
  status = 'failure';
  calls.length = 0;
  const invalid = await gateway(
    make('/remote.php/dav/files/fixture', {
      headers: { Authorization: basic, 'CF-Connecting-IP': '192.0.2.1' },
    }),
    env(),
  );
  assert.equal(invalid.status, 401);
  assert.equal(calls.length, 1);
});
