// Isolated real Nextcloud test. All URLs are fixed loopback or synthetic hostnames.
import assert from 'node:assert/strict';
import { loadProfile } from '../../scripts/load-profile.js';
import { runtimeGateway, secret } from '../runtime/harness.js';
import { mintGateToken, GATE_COOKIE } from '../../src/edge-auth.js';
const signing = 'nextcloud-test-only-gateway-signing-key-1234567890';

const origin = 'http://127.0.0.1:18085';
const publicOrigin = 'https://cloud.example.com';
const user = 'fixture';
const password = 'Fixture-test-only-12345!';
const status = await fetch(origin + '/status.php').then((r) => r.json());
assert.equal(status.versionstring, '35.0.4');
assert.equal(status.installed, true);
const profile = await loadProfile(
  new URL('../../profiles/nextcloud-v35.0.4.yaml', import.meta.url),
);
const instance = process.env.NEXTCLOUD_TEST_INSTANCE;
assert.match(instance, /^oc[A-Za-z0-9]+$/);
const calls = [];
const runtime = await runtimeGateway(
  'export default {fetch(){return new Response("unused",{status:500})}}',
  {
    profile,
    bindings: { BROWSER_GATE_SECRET: signing },
    outboundService: async (request) => {
      const target = new URL(request.url);
      assert.equal(target.origin, 'https://origin.fixture.test');
      assert.equal(request.headers.get('X-CF-Auth-Gateway-Secret'), secret);
      assert.ok(!(request.headers.get('Cookie') ?? '').includes(GATE_COOKIE));
      assert.ok(!request.headers.has('X-CF-Gateway-Key'));
      calls.push([request.method, target.pathname]);
      const headers = new Headers(request.headers);
      headers.set('Host', 'cloud.example.com');
      headers.set('Accept-Encoding', 'identity');
      return fetch(origin + target.pathname + target.search, {
        method: request.method,
        headers,
        body: request.body,
        duplex: 'half',
        redirect: 'manual',
      });
    },
  },
);
const jar = new Map();
const url = (value) => {
  const u = new URL(value, publicOrigin);
  assert.equal(u.origin, publicOrigin, 'No external redirects in fixture');
  return u.pathname + u.search;
};
const req = async (path, init = {}, browser = false) => {
  const headers = new Headers(init.headers);
  headers.set('CF-Connecting-IP', '192.0.2.1');
  headers.set('User-Agent', 'Nextcloud gateway test fixture');
  if (browser) {
    // Nextcloud returns JSON 401 to non-HTML callers instead of a browser redirect.
    if (!headers.has('OCS-APIRequest')) headers.set('Accept', 'text/html,application/xhtml+xml');
    headers.set('Origin', publicOrigin);
    if (jar.size) headers.set('Cookie', [...jar].map(([k, v]) => k + '=' + v).join('; '));
  }
  const response = await runtime.dispatchFetch(publicOrigin + url(path), {
    ...init,
    headers,
    redirect: 'manual',
  });
  if (browser)
    for (const line of response.headers.getSetCookie()) {
      const first = line.split(';')[0],
        pos = first.indexOf('=');
      if (pos > 0) {
        const name = first.slice(0, pos),
          value = first.slice(pos + 1);
        if (!value || /max-age=0/i.test(line)) jar.delete(name);
        else jar.set(name, value);
      }
    }
  return response;
};
const form = (fields) => ({
  method: 'POST',
  headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
  body: new URLSearchParams(fields).toString(),
});
const check = async (response, expected, label) => {
  assert.ok(
    [expected].flat().includes(response.status),
    label + ': expected ' + expected + ', got ' + response.status,
  );
  return response;
};
const consume = async (r) => {
  await r.arrayBuffer();
  return r;
};
const csrf = (html) => {
  const match = html.match(/data-requesttoken="([^"]+)"/);
  assert.ok(match, 'CSRF token in HTML');
  return match[1].replaceAll('&amp;', '&').replaceAll('&quot;', '"').replaceAll('&#039;', "'");
};
const state = (html, key) => {
  // Nextcloud initial state script embeds a base64 JSON value in a hidden input.
  const inputs = html.match(/<input[^>]+>/g) ?? [];
  const input = inputs.find((t) => t.includes('id="initial-state-core-' + key + '"'));
  assert.ok(input, 'Expected initial state ' + key);
  const m = input.match(/value="([^"]+)"/);
  assert.ok(m, 'Initial state value');
  return JSON.parse(Buffer.from(m[1], 'base64').toString('utf8'));
};
try {
  for (const path of [
    '/remote.php/dav/files/fixture/',
    '/public.php/dav/',
    '/index.php/s/fixture',
    '/ocs/v2.php/cloud/user',
    '/index.php/apps/files',
    '/dist/unknown.js',
  ]) {
    const before = calls.length;
    await consume(await check(await req(path), 401, 'anonymous protected'));
    assert.equal(calls.length, before);
  }
  const before = calls.length;
  await consume(
    await check(
      await req(
        '/index.php/login',
        form({ user, password, requesttoken: 'fixture', extra: 'invalid' }),
      ),
      401,
      'browser login without outer admission',
    ),
  );
  assert.equal(calls.length, before);
  await consume(await check(await req('/status.php'), 200, 'status discovery'));
  const flow = await (
    await check(await req('/index.php/login/v2', { method: 'POST' }), 200, 'flow init')
  ).json();
  await consume(
    await check(
      await req(flow.poll.endpoint, form({ token: flow.poll.token })),
      404,
      'pending flow',
    ),
  );
  const beforeGate = calls.length;
  const outerRedirect = await check(
    await req(flow.login, {}, true),
    303,
    'flow redirected to gate',
  );
  const gateLocation = new URL(outerRedirect.headers.get('Location'), publicOrigin);
  assert.equal(gateLocation.pathname, '/__gate');
  await consume(outerRedirect);
  const gatePage = await check(await req(gateLocation.href, {}, true), 200, 'local gate page');
  assert.match(await gatePage.text(), /one-time access ticket/);
  const ticket = await mintGateToken(profile, signing, 'ticket', 300);
  const redeemed = await check(
    await req('/__gate', form({ ticket, next: gateLocation.searchParams.get('next') }), true),
    303,
    'redeem browser gate',
  );
  assert.equal(redeemed.headers.get('Location'), url(flow.login));
  assert.ok(jar.has(GATE_COOKIE));
  await consume(redeemed);
  assert.equal(calls.length, beforeGate, 'gate redemption must not call origin');
  const landed = await check(await req(flow.login, {}, true), [302, 303], 'flow landing');
  const landing = landed.headers.get('Location');
  await consume(landed);
  const picker = await (await check(await req(landing, {}, true), 200, 'auth picker')).text();
  const authState = state(picker, 'loginFlowAuth');
  const grant = await check(
    await req(authState.loginRedirectUrl, {}, true),
    [302, 303],
    'origin redirects to login',
  );
  const loginUrl = grant.headers.get('Location');
  await consume(grant);
  const loginHtml = await (
    await check(await req(loginUrl, {}, true), 200, 'browser login form')
  ).text();
  const loginPath = new URL(loginUrl, publicOrigin).pathname;
  const redirect =
    new URL(loginUrl, publicOrigin).searchParams.get('redirect_url') ?? authState.loginRedirectUrl;
  const logged = await check(
    await req(
      loginPath,
      form({
        user,
        password,
        requesttoken: csrf(loginHtml),
        redirect_url: redirect,
        timezone: 'UTC',
        timezone_offset: '0',
      }),
      true,
    ),
    [302, 303],
    'native login',
  );
  const after = logged.headers.get('Location');
  await consume(logged);
  assert.ok(jar.has(instance) && jar.has('oc_sessionPassphrase'), 'browser session pair issued');
  const identity = await (
    await check(
      await req(
        '/ocs/v2.php/cloud/user?format=json',
        { headers: { 'OCS-APIRequest': 'true' } },
        true,
      ),
      200,
      'browser cookie OCS',
    )
  ).json();
  assert.equal(identity.ocs.data.id, user);
  const grantHtml = await (
    await check(await req(after, {}, true), 200, 'authenticated grant page')
  ).text();
  const grantState = state(grantHtml, 'loginFlowGrant');
  await consume(
    await check(
      await req(
        grantState.actionUrl,
        form({ stateToken: grantState.stateToken, requesttoken: csrf(grantHtml) }),
        true,
      ),
      200,
      'grant app access',
    ),
  );
  const credentials = await (
    await check(
      await req(flow.poll.endpoint, form({ token: flow.poll.token })),
      200,
      'poll confirmed app password',
    )
  ).json();
  assert.equal(credentials.loginName, user);
  assert.ok(credentials.appPassword);
  const authorization =
    'Basic ' + Buffer.from(user + ':' + credentials.appPassword).toString('base64');
  const headers = { Authorization: authorization };
  const dav = '/remote.php/dav/files/fixture/gateway-fixture.txt';
  await consume(
    await check(
      await req(dav, { method: 'PUT', headers, body: 'gateway fixture data' }),
      [201, 204],
      'authenticated DAV write',
    ),
  );
  const downloaded = await check(await req(dav, { headers }), 200, 'authenticated DAV read');
  assert.equal(await downloaded.text(), 'gateway fixture data');
  await consume(
    await check(await req(dav, { method: 'DELETE', headers }), 204, 'authenticated DAV cleanup'),
  );
  await consume(
    await check(
      await req('/ocs/v2.php/core/apppassword?format=json', {
        method: 'DELETE',
        headers: { ...headers, 'OCS-APIRequest': 'true' },
      }),
      200,
      'revoke app password',
    ),
  );
  const revoked = await req(dav, { headers });
  assert.ok(
    [401, 403].includes(revoked.status),
    'origin revoked app password even on recognized fast path',
  );
  await consume(revoked);
  // Stock 35.0.4 default QR contains a one-time token; do not validate that
  // credential against /cloud/user because the origin consumes it.
  const securityHtml = await (
    await check(await req('/index.php/settings/user/security', {}, true), 200, 'security settings')
  ).text();
  await consume(
    await check(
      await req(
        '/index.php/login/confirm',
        form({ password, requesttoken: csrf(securityHtml) }),
        true,
      ),
      200,
      'confirm password',
    ),
  );
  // v35.0.4 strict password confirmation reads PHP_AUTH_PW from Basic
  // Authorization on the actual request, even after /login/confirm.
  const qrForm = form({ name: '', qrcodeLogin: 'true', requesttoken: csrf(securityHtml) });
  qrForm.headers.Authorization = 'Basic ' + Buffer.from(user + ':' + password).toString('base64');
  const qrCreated = await (
    await check(
      await req('/index.php/settings/personal/authtokens', qrForm, true),
      200,
      'issue one-time QR token',
    )
  ).json();
  assert.ok(typeof qrCreated.token === 'string' && qrCreated.token.length > 0);
  assert.equal(qrCreated.loginName, user);
  const qrHeaders = {
    Authorization: 'Basic ' + Buffer.from(user + ':' + qrCreated.token).toString('base64'),
    'OCS-APIRequest': 'true',
  };
  const qrPath = '/ocs/v2.php/core/getapppassword-onetime';
  const beforeQR = calls.length;
  const qrResult = await check(await req(qrPath, { headers: qrHeaders }), 200, 'exchange QR token');
  const xml = await qrResult.text();
  const appPassword = xml.match(/<apppassword>([^<]+)<\/apppassword>/)?.[1];
  assert.ok(
    appPassword && appPassword !== qrCreated.token,
    'QR exchange must return a different credential',
  );
  assert.deepEqual(
    calls.slice(beforeQR),
    [['GET', qrPath]],
    'do not prematurely consume one-time token through validator',
  );
  const permanentHeaders = {
    Authorization: 'Basic ' + Buffer.from(user + ':' + appPassword).toString('base64'),
  };
  await consume(
    await check(
      await req('/remote.php/dav/files/fixture/', {
        method: 'PROPFIND',
        headers: permanentHeaders,
      }),
      207,
      'QR credential first DAV sync',
    ),
  );
  const replay = await req(qrPath, { headers: qrHeaders });
  assert.ok(
    !(await replay.text()).includes('<apppassword>'),
    'one-time QR replay must not issue another password',
  );
  await consume(
    await check(
      await req('/ocs/v2.php/core/apppassword?format=json', {
        method: 'DELETE',
        headers: { ...permanentHeaders, 'OCS-APIRequest': 'true' },
      }),
      200,
      'revoke QR credential',
    ),
  );
  console.log(
    'Actual Nextcloud status, single-use browser gate, browser session, login v2, one-time QR exchange, app passwords, authenticated DAV, revocation and pre-auth denies passed',
  );
} finally {
  await runtime.dispose();
}
