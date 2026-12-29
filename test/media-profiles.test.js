import test from 'node:test';
import assert from 'node:assert/strict';
import { loadProfile } from '../scripts/load-profile.js';
import { validateProfile, matchRoute } from '../src/profile.js';
import { extractCredential } from '../src/credentials.js';
import { createGateway } from '../src/gateway.js';
import { enforceRequestContract } from '../src/request-contract.js';
const immich = await loadProfile(
  new URL('./fixtures/legacy-profiles/immich-v4.0.1.yaml', import.meta.url),
);
const jellyfin = await loadProfile(
  new URL('./fixtures/legacy-profiles/jellyfin-v12.4.yaml', import.meta.url),
);
const token = 'fixture-token123';
const header = `MediaBrowser Client="Fixture%20Client", DeviceId="fixture-device", Device="Fixture", Version="12.4", Token="${token}"`;
const make = (profile, path, init = {}) => new Request(`https://${profile.hostname}${path}`, init);

test('Immich native session credentials preserve origin priority and block other auth channels', () => {
  for (const [path, headers, scheme] of [
    ['/api/users/me', { 'x-immich-user-token': token }, 'user-token-header'],
    ['/api/users/me', { 'x-immich-session-token': token }, 'session-token-header'],
    [`/api/users/me?sessionKey=${token}`, {}, 'session-query'],
    ['/api/users/me', { Authorization: `Bearer ${token}` }, 'bearer-session'],
    ['/api/users/me', { Cookie: `immich_access_token=${token}` }, 'browser-session'],
    [
      '/api/users/me',
      { Authorization: `Bearer ${token}`, Cookie: `immich_access_token=${token}` },
      'bearer-session',
    ],
  ]) {
    const c = extractCredential(make(immich, path, { headers }), immich);
    assert.equal(c?.scheme?.id, scheme);
    assert.equal(c.value, token);
  }
  for (const [path, headers] of [
    ['/api/users/me', { 'x-api-key': token }],
    ['/api/users/me?key=fixture', { Authorization: `Bearer ${token}` }],
    ['/api/config?slug=fixture', {}],
    ['/api/users/me', { 'x-immich-share-key': token, Cookie: `immich_access_token=${token}` }],
    ['/api/users/me?sessionKey=one&sessionKey=two', {}],
    ['/api/users/me', { 'x-immich-session-token': 'other', Authorization: `Bearer ${token}` }],
    ['/api/users/me', { Authorization: 'invalid', Cookie: `immich_access_token=${token}` }],
    ['/api/users/me', { 'x-immich-user-token': 'one,two' }],
    ['/api/users/me', { Cookie: `immich_access_token=${token}; immich_access_token=other` }],
  ])
    assert.ok(extractCredential(make(immich, path, { headers }), immich)?.error, path);
});

test('Jellyfin modern parameterized auth and case-insensitive query matching reject ambiguity', () => {
  assert.equal(
    extractCredential(make(jellyfin, '/Users/Me', { headers: { Authorization: header } }), jellyfin)
      .value,
    token,
  );
  assert.equal(
    extractCredential(
      make(jellyfin, '/Users/Me', { headers: { Authorization: `MediaBrowser Token=${token}` } }),
      jellyfin,
    ).value,
    token,
  );
  assert.equal(
    extractCredential(make(jellyfin, `/Videos/example/stream?apiKEY=${token}`), jellyfin).value,
    token,
  );
  assert.equal(
    extractCredential(
      make(jellyfin, '/Users/AuthenticateByName', {
        headers: { Authorization: 'MediaBrowser Client="Fixture", DeviceId="fixture"' },
      }),
      jellyfin,
    ),
    null,
  );
  for (const [path, headers] of [
    ['/Users/Me', { Authorization: `MediaBrowser Token="${token}", Token="other"` }],
    ['/Users/Me', { Authorization: `MediaBrowser Token="${token}", token="other"` }],
    ['/Users/Me', { Authorization: 'MediaBrowser Token="fixture,other"' }],
    ['/Users/Me', { Authorization: 'MediaBrowser Token="fixture" garbage' }],
    ['/Users/Me', { Authorization: 'MediaBrowser Token="fixture",' }],
    ['/Users/Me', { Authorization: 'MediaBrowser Token="fixture%00"' }],
    ['/Users/Me', { Authorization: 'MediaBrowser Token="fixture", Device="unterminated' }],
    ['/Users/Me', { Authorization: 'Emby Token="fixture"' }],
    ['/Users/Me', { 'X-Emby-Token': token }],
    ['/Users/Me?api_key=fixture', { Authorization: header }],
    ['/Users/Me?ApiKey=one&apikey=two', {}],
    ['/Users/Me?ApiKey=other', { Authorization: header }],
  ])
    assert.ok(extractCredential(make(jellyfin, path, { headers }), jellyfin)?.error, path);
  assert.equal(matchRoute(jellyfin, make(jellyfin, '/system/info/public')).access, 'public');
  assert.equal(
    matchRoute(jellyfin, make(jellyfin, '/system/info/public', { method: 'POST' })).access,
    'protected',
  );
  assert.equal(matchRoute(jellyfin, make(jellyfin, '/WEB/index.html')).access, 'protected');
});

test('Jellyfin login JSON matches case-insensitive backend fields but rejects duplicate aliases', async () => {
  const route = jellyfin.routes.find((r) => r.exact?.includes('/Users/AuthenticateByName'));
  const inspect = (body) =>
    enforceRequestContract(
      make(jellyfin, '/Users/AuthenticateByName', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body,
      }),
      route.request,
    );
  for (const body of [
    '{"Username":"fixture","Pw":"password"}',
    '{"username":"fixture","pw":"password"}',
    '{"UserName":"fixture","PW":""}',
  ]) {
    const r = await inspect(body);
    assert.equal(await r.request.text(), body);
  }
  for (const body of [
    '{"Username":"fixture","username":"other","Pw":"x"}',
    '{"Username":"fixture","Pw":"x","p\\u0077":"y"}',
    '{"Username":"fixture","Pw":"x","Constructor":"unsafe"}',
    '{"Username":"fixture","Pw":{}}',
    '{"Username":"fixture","Pw":null}',
  ])
    assert.equal((await inspect(body)).status, 400);
});

test('strict credential transports and ambiguous schema are rejected without opting in', () => {
  const bad = structuredClone(immich);
  delete bad.credentialPolicy;
  assert.throws(() => validateProfile(bad));
  const noVia = structuredClone(immich);
  delete noVia.credentials.find((c) => c.type === 'query').validation.via;
  assert.throws(() => validateProfile(noVia));
  const badHeader = structuredClone(immich);
  badHeader.credentials[0].name = 'X-Forwarded-Host';
  assert.throws(() => validateProfile(badHeader));
  const duplicate = structuredClone(jellyfin);
  duplicate.credentials.push({ ...duplicate.credentials[0], id: 'duplicate' });
  assert.throws(() => validateProfile(duplicate));
  const badSchema = structuredClone(jellyfin);
  badSchema.routes.find((r) => r.request?.json).request.json.properties.username = {
    type: 'string',
  };
  assert.throws(() => validateProfile(badSchema));
});

test('query tokens are validated only in fixed credential headers, never in validator URL', async () => {
  for (const [profile, path, expectedHeader] of [
    [immich, `/api/auth/status?sessionKey=${token}`, `Bearer ${token}`],
    [jellyfin, `/System/Info?ApiKey=${token}`, `MediaBrowser Token="${token}"`],
  ]) {
    const calls = [];
    const gateway = createGateway(profile, {
      fetchUpstream: async (input, init) => {
        const r = new Request(input, init);
        calls.push(r);
        return new Response(
          JSON.stringify(profile === immich ? { id: 'synthetic-id' } : { Id: 'synthetic-id' }),
          {
            headers: { 'Content-Type': 'application/json' },
          },
        );
      },
    });
    const env = {
      ORIGIN_URL: 'https://origin.fixture.test',
      ORIGIN_GATEWAY_SECRET: 'fixture-origin-secret-at-least-32-chars',
      HMAC_SECRET: 'fixture-hmac-secret-at-least-32-chars',
      RECOGNIZED: { get: async () => null, put: async () => {} },
      UNKNOWN_LIMITER: { limit: async () => ({ success: true }) },
    };
    const bad = await gateway(
      make(profile, path, {
        headers: {
          'CF-Connecting-IP': '192.0.2.1',
          Authorization: profile === immich ? 'Bearer different' : 'MediaBrowser Token="different"',
        },
      }),
      env,
    );
    assert.equal(bad.status, 401);
    assert.equal(calls.length, 0);
    const res = await gateway(
      make(profile, path, { headers: { 'CF-Connecting-IP': '192.0.2.1' } }),
      env,
    );
    assert.equal(res.status, 200);
    assert.equal(calls.length, 2);
    assert.equal(new URL(calls[0].url).search, '');
    assert.equal(calls[0].headers.get('Authorization'), expectedHeader);
    assert.equal(new URL(calls[1].url).search, new URL('https://fixture.test' + path).search);
  }
});
