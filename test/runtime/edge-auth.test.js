import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import WebSocket from 'ws';
import { loadProfile } from '../../scripts/load-profile.js';
import { runtimeGateway } from './harness.js';

const key = 'fixture-edge-key-not-a-real-secret-01234567';
const profile = await loadProfile(new URL('../../profiles/private-header.yaml', import.meta.url));
import { mintGateToken, GATE_COOKIE, PERSISTENT_COOKIE_SECONDS } from '../../src/edge-auth.js';
const signing = 'fixture-browser-signing-secret-0123456789';
const origin = `
export default {async fetch(request){
  if(request.headers.has('X-CF-Gateway-Key')) return new Response('leaked gate secret',{status:500});
  if(request.headers.get('X-CF-Auth-Gateway-Secret')!=='runtime-origin-secret-at-least-32-characters') return new Response('origin guard',{status:403});
  if(new URL(request.url).pathname==='/socket'){
    if(request.headers.get('Authorization')!=='Bearer app-token')return new Response('missing app token',{status:401});
    const pair=new WebSocketPair();pair[1].accept();
    pair[1].addEventListener('message',e=>pair[1].send(e.data));
    pair[1].addEventListener('close',e=>pair[1].close(e.code,e.reason));
    return new Response(null,{status:101,webSocket:pair[0]});
  }
  if(new URL(request.url).pathname==='/echo') return new Response(request.body);
  return Response.json(Object.fromEntries(request.headers));
}};
`;

test('actual workerd outer header protects all paths and preserves app authorization and streaming', async (t) => {
  const runtime = await runtimeGateway(origin, { profile, bindings: { EDGE_GATEWAY_KEY: key } });
  t.after(() => runtime.dispose());
  const headers = { 'CF-Connecting-IP': '192.0.2.2' };
  const send = (path, init = {}) =>
    runtime.dispatchFetch('https://private.example.com' + path, {
      ...init,
      headers: { ...headers, ...init.headers },
    });
  for (const path of ['/', '/auth/login', '/api/private', '/socket']) {
    const denied = await send(path);
    assert.equal(denied.status, 401);
    await denied.arrayBuffer();
  }
  const valid = { 'X-CF-Gateway-Key': key, Authorization: 'Bearer app-token' };
  const response = await send('/api/private', { headers: valid });
  const seen = await response.json();
  assert.equal(seen.authorization, 'Bearer app-token');
  assert.equal(seen['x-cf-gateway-key'], undefined);
  const bytes = crypto.getRandomValues(new Uint8Array(65536));
  const echo = await send('/echo', { method: 'POST', headers: valid, body: bytes });
  assert.deepEqual(new Uint8Array(await echo.arrayBuffer()), bytes);
  const local = new URL(await runtime.ready);
  local.protocol = 'wss:';
  local.pathname = '/socket';
  const rejected = new WebSocket(local, {
    headers: { ...headers, Host: 'private.example.com', Authorization: 'Bearer app-token' },
    rejectUnauthorized: false,
  });
  // The ws client emits an error when a rejected handshake is terminated.
  rejected.on('error', () => {});
  t.after(() => rejected.terminate());
  const [, http] = await once(rejected, 'unexpected-response');
  assert.equal(http.statusCode, 401);
  http.resume();
  rejected.terminate();
  const socket = new WebSocket(local, {
    headers: { ...headers, ...valid, Host: 'private.example.com' },
    rejectUnauthorized: false,
  });
  t.after(() => socket.terminate());
  await once(socket, 'open');
  socket.send('fixture message');
  const [message] = await once(socket, 'message');
  assert.equal(message.toString(), 'fixture message');
  socket.close(1000);
  await once(socket, 'close');
});

test('actual workerd browser gate: local page, one-time ticket, replay race, safe redirect and cookie stripping', async (t) => {
  const runtime = await runtimeGateway(origin, {
    profile,
    bindings: { BROWSER_GATE_SECRET: signing, EDGE_GATEWAY_KEY: key },
  });
  t.after(() => runtime.dispose());
  const base = 'https://private.example.com';
  const send = (path, init = {}) =>
    runtime.dispatchFetch(base + path, {
      ...init,
      headers: { 'CF-Connecting-IP': '192.0.2.2', ...init.headers },
      redirect: 'manual',
    });
  const landing = await send('/login?test=fixture', { headers: { Accept: 'text/html' } });
  assert.equal(landing.status, 303);
  assert.equal(landing.headers.get('Location'), '/__gate?next=%2Flogin%3Ftest%3Dfixture');
  const page = await send(landing.headers.get('Location'));
  assert.equal(page.status, 200);
  assert.match(await page.text(), /one-time access ticket/);
  assert.match(page.headers.get('Content-Security-Policy'), /default-src 'none'/);
  const ticket = await mintGateToken(profile, signing, 'ticket', 300);
  const post = (ticket, next = '//evil.example/') =>
    send('/__gate', {
      method: 'POST',
      headers: { Origin: base, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ ticket, next }),
    });
  const race = await Promise.all([post(ticket), post(ticket)]);
  assert.deepEqual(race.map((r) => r.status).sort(), [303, 401]);
  const valid = race.find((r) => r.status === 303);
  assert.equal(valid.headers.get('Location'), '/');
  const cookie = valid.headers.get('Set-Cookie');
  assert.match(cookie, /; Path=\/; Secure; HttpOnly; SameSite=Lax; Max-Age=86400$/);
  const session = cookie.split(';')[0];
  assert.ok(session.startsWith(GATE_COOKIE + '='));
  const app = await send('/api/private', {
    headers: { Cookie: session + '; application=hello', Authorization: 'Bearer app-token' },
  });
  const seen = await app.json();
  assert.equal(seen.cookie, 'application=hello');
  assert.equal(seen.authorization, 'Bearer app-token');
  const cross = await send('/__gate', {
    method: 'POST',
    headers: {
      Origin: 'https://evil.example',
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams({ ticket: await mintGateToken(profile, signing, 'ticket', 300) }),
  });
  assert.equal(cross.status, 400);
  assert.equal((await post(session.split('=')[1])).status, 401);
});

test('actual workerd persistent sessions redeem once, migrate, renew, stream and upgrade WebSockets', async (t) => {
  const persistent = { ...profile, edgeAuth: { ...profile.edgeAuth, sessionSeconds: 0 } };
  const runtime = await runtimeGateway(origin, {
    profile: persistent,
    bindings: { BROWSER_GATE_SECRET: signing, EDGE_GATEWAY_KEY: key },
  });
  t.after(() => runtime.dispose());
  const base = 'https://private.example.com';
  const send = (path, init = {}) =>
    runtime.dispatchFetch(base + path, {
      ...init,
      redirect: 'manual',
      headers: { 'CF-Connecting-IP': '192.0.2.2', ...init.headers },
    });
  const ticket = await mintGateToken(persistent, signing, 'ticket', 300);
  const redeem = (token) =>
    send('/__gate', {
      method: 'POST',
      headers: { Origin: base, 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ ticket: token }),
    });
  const accepted = await redeem(ticket);
  assert.equal(accepted.status, 303);
  const issued = accepted.headers.get('Set-Cookie');
  assert.ok(issued.endsWith('Max-Age=' + PERSISTENT_COOKIE_SECONDS));
  const cookie = issued.split(';')[0];
  assert.ok(cookie.startsWith(GATE_COOKIE + '=0.'));
  assert.equal((await redeem(ticket)).status, 401);
  assert.equal((await redeem(cookie.slice(GATE_COOKIE.length + 1))).status, 401);
  const html = await send('/api/private', { headers: { Cookie: cookie, Accept: 'text/html' } });
  assert.equal(html.headers.get('Set-Cookie'), issued);
  assert.equal((await html.json()).cookie, undefined);
  const old = await mintGateToken(profile, signing, 'session', 86400);
  const migrated = await send('/', {
    headers: { Cookie: GATE_COOKIE + '=' + old, Accept: 'text/html' },
  });
  assert.ok(migrated.headers.get('Set-Cookie').startsWith(GATE_COOKIE + '=0.'));
  await migrated.arrayBuffer();
  const bytes = crypto.getRandomValues(new Uint8Array(65536));
  const echo = await send('/echo', { method: 'POST', headers: { Cookie: cookie }, body: bytes });
  assert.deepEqual(new Uint8Array(await echo.arrayBuffer()), bytes);
  const local = new URL(await runtime.ready);
  local.protocol = 'wss:';
  local.pathname = '/socket';
  const socket = new WebSocket(local, {
    headers: { Host: 'private.example.com', Cookie: cookie, Authorization: 'Bearer app-token' },
    rejectUnauthorized: false,
  });
  t.after(() => socket.terminate());
  await once(socket, 'open');
  socket.send('persistent session socket');
  const [message] = await once(socket, 'message');
  assert.equal(message.toString(), 'persistent session socket');
  socket.close(1000);
  await once(socket, 'close');
});
