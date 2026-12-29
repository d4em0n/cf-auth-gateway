import test from 'node:test';
import assert from 'node:assert/strict';
import { once } from 'node:events';
import WebSocket from 'ws';
import { loadProfile } from '../../scripts/load-profile.js';
import { runtimeGateway } from './harness.js';

const key = 'fixture-edge-key-not-a-real-secret-01234567';
const password = 'fixture-basic-password-not-a-real-secret-01234567';
const profile = await loadProfile(new URL('../../profiles/private-header.yaml', import.meta.url));
const basicProfile = await loadProfile(
  new URL('../../profiles/private-basic.yaml', import.meta.url),
);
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

test('actual workerd Basic challenge strips Authorization and preserves cookie', async (t) => {
  const runtime = await runtimeGateway(origin, {
    profile: basicProfile,
    bindings: { EDGE_GATEWAY_USERNAME: 'fixture', EDGE_GATEWAY_PASSWORD: password },
  });
  t.after(() => runtime.dispose());
  const url = 'https://private.example.com/';
  const headers = { 'CF-Connecting-IP': '192.0.2.2' };
  const denied = await runtime.dispatchFetch(url, { headers });
  assert.equal(denied.status, 401);
  assert.match(denied.headers.get('WWW-Authenticate'), /^Basic /);
  await denied.arrayBuffer();
  const approved = await runtime.dispatchFetch(url, {
    headers: {
      ...headers,
      Authorization: 'Basic ' + btoa('fixture:' + password),
      Cookie: 'token=app-session',
    },
  });
  const seen = await approved.json();
  assert.equal(seen.authorization, undefined);
  assert.equal(seen.cookie, 'token=app-session');
});
