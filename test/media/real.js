// Actual app integration; only a newly initialized loopback fixture may be used.
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { loadProfile } from '../../scripts/load-profile.js';
import { createGateway } from '../../src/gateway.js';
import { runtimeGateway, secret } from '../runtime/harness.js';
import { randomUUID } from 'node:crypto';

const app = process.argv[2];
assert.ok(['immich', 'jellyfin'].includes(app));
const isImmich = app === 'immich';
const url = new URL(
  process.env.MEDIA_TEST_ORIGIN ?? `http://127.0.0.1:${isImmich ? 18083 : 18082}`,
);
assert.equal(url.hostname, '127.0.0.1');
assert.equal(url.protocol, 'http:');
assert.equal(url.pathname, '/');
const unifiedProfile = await loadProfile(
  new URL(`../../profiles/${isImmich ? 'immich-v4.0.1' : 'jellyfin-v12.4'}.yaml`, import.meta.url),
);
const profile = await loadProfile(
  new URL(
    `../fixtures/legacy-profiles/${isImmich ? 'immich-v4.0.1' : 'jellyfin-v12.4'}.yaml`,
    import.meta.url,
  ),
);
const user = isImmich ? 'fixture@example.test' : 'Fixture';
const password = 'Fixture-test-only-12345!';
const metadata =
  'MediaBrowser Client="Gateway%20Fixture", DeviceId="gateway-fixture", Device="Fixture", Version="12.4"';
const auth = (token) => ({
  Authorization: isImmich ? `Bearer ${token}` : `${metadata}, Token="${token}"`,
});
const direct = (path, init) => fetch(new URL(path, url), init);
const json = (value) => ({
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify(value),
});
async function expectStatus(r, status, label) {
  assert.ok([status].flat().includes(r.status), `${label}: expected ${status}, got ${r.status}`);
  return r;
}
if (isImmich) {
  const v = await direct('/api/server/version').then((r) => r.json());
  assert.deepEqual([v.major, v.minor, v.patch], [4, 0, 1]);
  const cfg = await direct('/api/server/config').then((r) => r.json());
  assert.equal(cfg.isInitialized, false, 'Refusing to initialize a non-disposable origin');
  await expectStatus(
    await direct('/api/auth/admin-sign-up', {
      method: 'POST',
      ...json({ email: user, password, name: 'Fixture' }),
    }),
    201,
    'setup synthetic account',
  );
} else {
  const infoResponse = await direct('/System/Info/Public', {
    headers: { Accept: 'application/json' },
  });
  assert.equal(infoResponse.status, 200);
  const info = await infoResponse.json();
  console.log(
    'Jellyfin fixture version:',
    info.version ?? info.Version,
    'fields:',
    Object.keys(info).join(','),
  );
  assert.match(info.version ?? info.Version, /^12\.4(?:\.0)*$/);
  assert.equal(
    info.startupWizardCompleted ?? info.StartupWizardCompleted,
    false,
    'Refusing to initialize a non-disposable origin',
  );
  await expectStatus(await direct('/Startup/User'), 200, 'setup ready');
  await expectStatus(
    await direct('/Startup/User', { method: 'POST', ...json({ Name: user, Password: password }) }),
    204,
    'setup synthetic account',
  );
  await expectStatus(
    await direct('/Startup/Complete', { method: 'POST' }),
    204,
    'complete fixture',
  );
}
// Completing the startup wizard may briefly restart library initialization.
if (!isImmich) {
  for (let i = 0; i < 30; i++) {
    const r = await direct('/System/Info/Public', {
      headers: {
        Accept: 'application/json',
        'X-Forwarded-Host': profile.hostname,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-For': '127.0.0.1',
      },
    });
    if (r.ok && (await r.json()).StartupWizardCompleted === true) break;
    await new Promise((resolve) => setTimeout(resolve, 1000));
  }
}
const calls = [];
const runtime = await runtimeGateway(
  'export default { fetch() { return new Response("unused", {status:500}) } };',
  {
    profile,
    outboundService: async (request) => {
      const target = new URL(request.url);
      assert.equal(target.origin, 'https://origin.fixture.test');
      assert.equal(request.headers.get('X-CF-Auth-Gateway-Secret'), secret);
      // No query strings, auth headers, or body values are recorded in telemetry.
      calls.push({ method: request.method, path: target.pathname });
      const headers = new Headers(request.headers);
      headers.set('Accept-Encoding', 'identity');
      return fetch(new URL(target.pathname + target.search, url), {
        method: request.method,
        headers,
        body: request.body,
        duplex: 'half',
        redirect: 'manual',
        signal: request.signal,
      });
    },
  },
);
async function request(path, init = {}) {
  const headers = new Headers({
    'CF-Connecting-IP': '127.0.0.1',
    'Sec-Fetch-Site': 'same-origin',
    ...init.headers,
  });
  return runtime.dispatchFetch(`https://${profile.hostname}${path}`, {
    ...init,
    headers,
    redirect: 'manual',
  });
}
let blockedCount = 0;
async function blocked(path, init = {}, status = 401) {
  const before = calls.length;
  const r = await request(path, init);
  await expectStatus(r, status, `${init.method ?? 'GET'} ${path.split('?')[0]}`);
  await r.arrayBuffer();
  assert.equal(calls.length, before, 'blocked request reached actual origin');
  blockedCount++;
}
try {
  const key = 'real-media-fixture-gateway-key-1234567890';
  const outer = createGateway(unifiedProfile, {
    fetchUpstream: async (input, init) => {
      const r = new Request(input, init);
      assert.ok(!r.headers.has('X-CF-Gateway-Key'));
      assert.equal(r.headers.get('X-CF-Auth-Gateway-Secret'), secret);
      const target = new URL(r.url);
      calls.push({ method: r.method, path: target.pathname });
      return fetch(new URL(target.pathname + target.search, url), {
        method: r.method,
        headers: r.headers,
        body: r.body,
        duplex: 'half',
        redirect: 'manual',
      });
    },
  });
  const outerEnv = {
    ORIGIN_URL: 'https://origin.fixture.test',
    ORIGIN_GATEWAY_SECRET: secret,
    HMAC_SECRET: 'real-media-hmac-secret-0123456789',
    EDGE_GATEWAY_KEY: key,
  };
  const outerRequest = (path, headers = {}) =>
    outer(new Request('https://' + profile.hostname + path, { headers }), outerEnv);
  const beforeOuter = calls.length;
  assert.equal((await outerRequest('/')).status, 401);
  assert.equal(calls.length, beforeOuter);
  const discovery = isImmich ? '/api/server/version' : '/System/Info/Public';
  const discovered = await outerRequest(discovery);
  assert.equal(discovered.status, isImmich ? 401 : 200);
  await discovered.arrayBuffer();
  const admitted = await outerRequest(discovery, { 'X-CF-Gateway-Key': key });
  assert.equal(admitted.status, 200);
  await admitted.arrayBuffer();
  console.log(
    'PASS: actual ' +
      app +
      ' default profile denies HTML, applies intended native discovery and admits header auth',
  );
  const target = isImmich ? '/api/auth/status' : '/System/Info';
  const validator = isImmich ? '/api/users/me' : '/Users/Me';
  const negativePaths = isImmich
    ? [
        '/api/users/me',
        '/api/assets',
        '/api/system-config',
        '/api/admin/users',
        '/api/auth/status',
        '/api/server/about',
        '/api/private.css',
        '/socket.io/',
      ]
    : [
        '/Users/Me',
        '/System/Info',
        '/Items',
        '/Library/VirtualFolders',
        '/Startup/User',
        '/Videos/fixture/stream',
        '/socket',
        '/Private.css',
      ];
  for (const path of negativePaths) await blocked(path);
  if (isImmich) {
    await blocked('/api/assets', {
      method: 'POST',
      headers: { 'Content-Type': 'multipart/form-data; boundary=fixture' },
      body: '--fixture--',
    });
    await blocked('/api/auth/admin-sign-up', {
      method: 'POST',
      ...json({ email: user, password, name: 'fixture' }),
    });
    await blocked(
      '/api/auth/login',
      { method: 'POST', ...json({ email: user, password: [] }) },
      400,
    );
    await blocked(
      '/api/auth/login',
      { method: 'POST', ...json({ email: user, password, extra: true }) },
      400,
    );
    await blocked(
      '/api/auth/login',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{"email":"fixture","email":"other","password":"x"}',
      },
      400,
    );
    await blocked('/api/auth/status?key=fixture', { headers: auth('fixture-token') });
    await blocked('/api/auth/status', {
      headers: { 'x-immich-session-token': 'one', Authorization: 'Bearer two' },
    });
  } else {
    await blocked('/Startup/User', {
      method: 'POST',
      ...json({ Name: 'Fixture', Password: password }),
    });
    await blocked(
      '/Users/AuthenticateByName',
      { method: 'POST', ...json({ Username: user, Pw: [] }) },
      400,
    );
    await blocked(
      '/Users/AuthenticateByName',
      { method: 'POST', ...json({ Username: user, Pw: password, extra: true }) },
      400,
    );
    await blocked(
      '/Users/AuthenticateByName',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{"Username":"fixture","username":"other","Pw":"x"}',
      },
      400,
    );
    await blocked('/Users/Me?ApiKey=one&apikey=two');
    await blocked('/Users/Me?ApiKey=one', {
      headers: { Authorization: 'MediaBrowser Token="two"' },
    });
    await blocked('/System/Info/Public', {
      headers: { Authorization: 'MediaBrowser Token="one", Token="two"' },
    });
  }
  const loginPath = isImmich ? '/api/auth/login' : '/Users/AuthenticateByName';
  const loginBody = isImmich ? { email: user, password } : { username: user, pw: password };
  await blocked(
    loginPath,
    {
      method: 'POST',
      headers: { ...json(loginBody).headers, 'Next-Action': 'fixture' },
      body: JSON.stringify(loginBody),
    },
    400,
  );
  await blocked(
    loginPath,
    { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: ' '.repeat(8193) },
    413,
  );
  const publicPath = isImmich ? '/api/server/version' : '/System/Info/Public';
  await blocked(publicPath + '?unknown=1', {}, 400);
  await blocked(publicPath, { headers: { 'Next-Action': 'fixture' } }, 400);
  await blocked(loginPath + '?unknown=1', { method: 'POST', ...json(loginBody) }, 400);
  console.log(`PASS: ${blockedCount} pre-auth negative cases, zero origin calls`);
  for (const path of isImmich
    ? [
        '/',
        '/auth/login',
        '/.well-known/immich',
        '/api/server/ping',
        '/api/server/version',
        '/api/server/features',
        '/api/server/config',
        '/api/public/config',
      ]
    : [
        '/web/index.html',
        '/System/Info/Public',
        '/system/ping',
        '/Branding/Configuration',
        '/Users/Public',
      ]) {
    const candidate = await request(path);
    if (candidate.status !== 200)
      console.log(
        'Public fixture error:',
        path,
        candidate.status,
        (await candidate.clone().text()).slice(0, 240),
      );
    const r = await expectStatus(candidate, 200, `public ${path}`);
    await r.arrayBuffer();
  }
  console.log('PASS: real public UI and discovery endpoints');
  const badBefore = calls.length;
  const invalid = await request(target, { headers: auth('not-a-session') });
  await expectStatus(invalid, [401, 403], 'invalid credential');
  assert.deepEqual(calls.slice(badBefore), [{ method: 'GET', path: validator }]);
  console.log('PASS: invalid credential reaches only fixed validator');
  const signIn = await expectStatus(
    await request(loginPath, {
      method: 'POST',
      ...json(loginBody),
      headers: { ...json(loginBody).headers, ...(isImmich ? {} : { Authorization: metadata }) },
    }),
    isImmich ? 201 : 200,
    'native login',
  );
  const login = await signIn.json();
  const token = login.accessToken ?? login.AccessToken;
  assert.ok(typeof token === 'string' && token.length > 10);
  const positive = isImmich
    ? [
        { path: target, headers: auth(token) },
        { path: target, headers: { Cookie: `immich_access_token=${token}` } },
        { path: target, headers: { 'x-immich-user-token': token } },
        { path: target, headers: { 'x-immich-session-token': token } },
        { path: `${target}?sessionKey=${encodeURIComponent(token)}`, headers: {} },
      ]
    : [
        { path: target, headers: auth(token) },
        { path: `${target}?ApiKey=${encodeURIComponent(token)}`, headers: {} },
      ];
  for (const item of positive) {
    const before = calls.length;
    const r = await expectStatus(
      await request(item.path, { headers: item.headers }),
      200,
      'first native credential',
    );
    await r.json();
    assert.deepEqual(calls.slice(before), [
      { method: 'GET', path: validator },
      { method: 'GET', path: target },
    ]);
    const repeat = calls.length;
    await expectStatus(
      await request(item.path, { headers: item.headers }),
      200,
      'recognized native credential',
    );
    assert.deepEqual(calls.slice(repeat), [{ method: 'GET', path: target }]);
  }
  console.log(
    `PASS: native login and ${positive.length} real credential transports, recognized fast paths`,
  );
  if (isImmich) {
    // A benign synthetic image demonstrates uploads stay protected and streamed.
    const png = Buffer.from(
      'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRhcAAAAASUVORK5CYII=',
      'base64',
    );
    const form = new FormData();
    form.append('assetData', new Blob([png], { type: 'image/png' }), `fixture-${randomUUID()}.png`);
    form.append('fileCreatedAt', '2026-01-01T00:00:00.000Z');
    form.append('fileModifiedAt', '2026-01-01T00:00:00.000Z');
    const bodyRequest = new Request('http://127.0.0.1/', { method: 'POST', body: form });
    const uploaded = await expectStatus(
      await request('/api/assets', {
        method: 'POST',
        headers: { ...auth(token), 'Content-Type': bodyRequest.headers.get('Content-Type') },
        body: await bodyRequest.arrayBuffer(),
      }),
      [200, 201],
      'authenticated upload',
    );
    const asset = await uploaded.json();
    assert.ok(asset.id);
    const downloaded = await expectStatus(
      await request(`/api/assets/${asset.id}/original`, { headers: auth(token) }),
      200,
      'authenticated original download',
    );
    assert.deepEqual(Buffer.from(await downloaded.arrayBuffer()), png);
    console.log('PASS: real protected photo upload and original download');
  } else if (process.env.JELLYFIN_MEDIA_DIR) {
    const root = process.env.JELLYFIN_MEDIA_DIR;
    const q = new URLSearchParams({
      name: 'Fixture',
      collectionType: 'homevideos',
      paths: root,
      refreshLibrary: 'true',
    });
    await expectStatus(
      await request(`/Library/VirtualFolders?${q}`, {
        method: 'POST',
        headers: { ...auth(token), 'Content-Type': 'application/json' },
        body: '{}',
      }),
      204,
      'add disposable media library',
    );
    let item;
    for (let i = 0; i < 30 && !item; i++) {
      const list = await request('/Items?Recursive=true&IncludeItemTypes=Video', {
        headers: auth(token),
      });
      if (list.ok) {
        const data = await list.json();
        item = (data.items ?? data.Items ?? []).find((x) =>
          (x.name ?? x.Name)?.includes('Fixture'),
        );
      }
      if (!item) await new Promise((resolve) => setTimeout(resolve, 1000));
    }
    assert.ok(item, 'fixture video not indexed');
    const id = item.id ?? item.Id;
    const path = `/Videos/${id}/stream?static=true&ApiKey=${encodeURIComponent(token)}`;
    const expected = await readFile(`${root}/Fixture.mp4`);
    const r = await expectStatus(
      await request(path, { headers: { Range: 'bytes=0-31' } }),
      206,
      'authenticated range media stream',
    );
    assert.deepEqual(Buffer.from(await r.arrayBuffer()), expected.subarray(0, 32));
    console.log('PASS: authenticated byte-range media stream through modern query token');
  }
  const logout = isImmich ? '/api/auth/logout' : '/Sessions/Logout';
  await expectStatus(
    await request(logout, { method: 'POST', headers: auth(token) }),
    isImmich ? 200 : 204,
    'logout',
  );
  await expectStatus(
    await request(target, { headers: auth(token) }),
    [401, 403],
    'origin revocation',
  );
  console.log('PASS: revoked recognized session rejected by actual origin');
} finally {
  await runtime.dispose();
}
