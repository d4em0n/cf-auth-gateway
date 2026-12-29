import test from 'node:test';
import assert from 'node:assert/strict';
import { loadProfile } from '../../scripts/load-profile.js';
import { runtimeGateway } from './harness.js';

const profile = await loadProfile(new URL('../../profiles/test-server.yaml', import.meta.url));
const origin = 'export default { fetch(request) { return new Response(request.body); } };';

test('workerd validates JSON and forwards its original bytes to the origin service', async (t) => {
  const runtime = await runtimeGateway(origin);
  t.after(() => runtime.dispose());
  const body = ' {\n"username":"例😀", "password":"escaped\\npassword" }\r\n';
  const response = await runtime.dispatchFetch('https://app.fixture.test/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '192.0.2.11' },
    body,
  });
  assert.equal(response.status, 200);
  assert.deepEqual(new Uint8Array(await response.arrayBuffer()), new TextEncoder().encode(body));
});

test('workerd rejects malformed public requests before issuing any origin subrequest', async (t) => {
  let originCalls = 0;
  const runtime = await runtimeGateway(origin, {
    outboundService: () => {
      originCalls += 1;
      return new Response('unexpected');
    },
  });
  t.after(() => runtime.dispose());
  for (const [body, headers, expected] of [
    ['{}', { 'Content-Type': 'application/json' }, 400],
    ['{}', { 'Content-Type': 'text/plain' }, 415],
    ['{', { 'Content-Type': 'application/json' }, 400],
    ['{"username":"a","username":"b","password":"x"}', { 'Content-Type': 'application/json' }, 400],
    ['{}', { 'Content-Type': 'application/json', 'Content-Encoding': 'gzip' }, 415],
    ['{}', { 'Content-Type': 'application/json', 'X-Middleware-Subrequest': '' }, 400],
    [' '.repeat(8193), { 'Content-Type': 'application/json' }, 413],
  ]) {
    const response = await runtime.dispatchFetch('https://app.fixture.test/auth/login', {
      method: 'POST',
      headers,
      body,
    });
    assert.equal(response.status, expected);
    await response.arrayBuffer();
  }
  const emptyBody = await runtime.dispatchFetch('https://app.fixture.test/auth/refresh', {
    method: 'POST',
    body: '{}',
  });
  assert.equal(emptyBody.status, 413);
  assert.equal(originCalls, 0);
});

test('workerd bounds chunked bodies and counts bytes even without Content-Length', async (t) => {
  const runtime = await runtimeGateway(origin, { profile });
  t.after(() => runtime.dispose());
  const body = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(4096));
      controller.enqueue(new Uint8Array(4096));
      controller.enqueue(new Uint8Array(1));
      controller.close();
    },
  });
  const response = await runtime.dispatchFetch('https://app.fixture.test/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body,
    duplex: 'half',
  });
  assert.equal(response.status, 413);
});

test('workerd preserves a declared Open WebUI browser proof and rejects nested ambiguity', async (t) => {
  const openWebUI = await loadProfile(
    new URL('../fixtures/legacy-profiles/open-webui-v0.14.3.yaml', import.meta.url),
  );
  const runtime = await runtimeGateway(origin, { profile: openWebUI });
  t.after(() => runtime.dispose());
  const url = 'https://chat.example.com/api/v1/auths/sessions/refresh/browser';
  const headers = { 'Content-Type': 'application/json', 'CF-Connecting-IP': '192.0.2.11' };
  const body =
    ' {"request_id":"fixture", "proof":{"issued_at":123,"signature":"test","public_key":null}}\n';
  const valid = await runtime.dispatchFetch(url, { method: 'POST', headers, body });
  assert.equal(valid.status, 200);
  assert.equal(await valid.text(), body);
  const invalid = await runtime.dispatchFetch(url, {
    method: 'POST',
    headers,
    body: '{"request_id":"fixture","proof":{"issued_at":123,"signature":"a","signature":"b"}}',
  });
  assert.equal(invalid.status, 400);
});

test('actual workerd applies defaults to omitted public contracts and preserves explicitly allowed query', async (t) => {
  const changed = structuredClone(profile);
  changed.routes.push({ access: 'public', methods: ['POST'], exact: ['/empty'] });
  const runtime = await runtimeGateway(origin, { profile: changed });
  t.after(() => runtime.dispose());
  for (const [url, init, status] of [
    ['/empty', { method: 'POST', body: 'x' }, 413],
    ['/empty', { method: 'POST' }, 200],
    ['/login?unknown=1', {}, 400],
    ['/login', { headers: { 'Next-Action': 'fixture' } }, 400],
    ['/assets/app.js?v=1', {}, 200],
    ['/assets/app.js?v=1&v=2', {}, 400],
    [
      '/auth/login',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: '{"username":"u","password":"p","unknown":1}',
      },
      400,
    ],
  ]) {
    const response = await runtime.dispatchFetch('https://app.fixture.test' + url, init);
    assert.equal(response.status, status, url);
    await response.arrayBuffer();
  }
});
