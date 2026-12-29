import test from 'node:test';
import assert from 'node:assert/strict';
import { loadProfile } from '../../scripts/load-profile.js';
import { runtimeGateway } from './harness.js';

const profile = await loadProfile(
  new URL('../fixtures/legacy-profiles/nextcloud-v35.0.4.yaml', import.meta.url),
);
test('workerd enforces Nextcloud form and validates only the fixed OCS endpoint', async (t) => {
  const calls = [];
  const runtime = await runtimeGateway('export default {fetch(){return new Response("unused")}}', {
    profile,
    outboundService: async (request) => {
      const url = new URL(request.url);
      calls.push([
        url.pathname,
        url.search,
        request.headers.get('Cookie'),
        request.headers.get('Authorization'),
      ]);
      if (url.pathname === '/ocs/v2.php/cloud/user') {
        assert.equal(request.headers.get('OCS-APIRequest'), 'true');
        return Response.json({
          ocs: { meta: { status: 'ok', statuscode: 200 }, data: { id: 'fixture' } },
        });
      }
      return new Response(request.body);
    },
  });
  t.after(() => runtime.dispose());
  const send = (path, init) => runtime.dispatchFetch('https://cloud.example.com' + path, init);
  const headers = {
    'CF-Connecting-IP': '192.0.2.20',
    'Content-Type': 'application/x-www-form-urlencoded',
  };
  const body = 'user=fixture&password=x%26y&requesttoken=a%2Bb';
  for (const suffix of ['&unknown=1', '&user%5B%5D=x', '&user=y']) {
    const denied = await send('/index.php/login', { method: 'POST', headers, body: body + suffix });
    assert.equal(denied.status, 400);
    await denied.arrayBuffer();
  }
  assert.equal(calls.length, 0);
  const approved = await send('/index.php/login', { method: 'POST', headers, body });
  assert.equal(await approved.text(), body);
  assert.equal(calls.length, 1);
  const cookie = 'ocfixtureinstance=session; oc_sessionPassphrase=phrase';
  const r = await send('/remote.php/dav/files/fixture/test.txt', {
    method: 'PUT',
    headers: { 'CF-Connecting-IP': '192.0.2.20', Cookie: cookie },
    body: 'fixture',
  });
  assert.equal(await r.text(), 'fixture');
  assert.deepEqual(calls[1], ['/ocs/v2.php/cloud/user', '?format=json', cookie, null]);
  assert.equal(calls[2][0], '/remote.php/dav/files/fixture/test.txt');
});
