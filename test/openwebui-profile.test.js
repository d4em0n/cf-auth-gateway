import test from 'node:test';
import assert from 'node:assert/strict';
import { loadProfile } from '../scripts/load-profile.js';
import { validateProfile, matchRoute } from '../src/profile.js';
import { enforceRequestContract } from '../src/request-contract.js';
import { createGateway } from '../src/gateway.js';

const profile = await loadProfile(
  new URL('./fixtures/legacy-profiles/open-webui-v0.14.3.yaml', import.meta.url),
);
const refresh = '/api/v1/auths/sessions/refresh/browser';
const contract = profile.routes.find((r) => r.exact?.includes(refresh)).request;
const path = 'https://' + profile.hostname + refresh;
const proof = { issued_at: 123, signature: 'fixture-signature', public_key: 'fixture-key' };
const body = { request_id: 'fixture-request', proof };
const request = (text) =>
  new Request(path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: text,
  });

test('browser refresh permits only the declared nested proof; valid bytes unchanged', async () => {
  const input =
    ' { "request_id":"fixture", "proof": {"issued_at":123,"signature":"abc","public_key":null} } ';
  const result = await enforceRequestContract(request(input), contract);
  assert.equal(await result.request.text(), input);
  for (const value of [
    { request_id: 'fixture' },
    { request_id: 'fixture', proof: null, socket_id: null },
    body,
  ]) {
    assert.ok((await enforceRequestContract(request(JSON.stringify(value)), contract)).request);
  }
  for (const value of [
    { ...body, proof: [] },
    { ...body, proof: { ...proof, extra: 'unknown' } },
    { ...body, proof: { ...proof, signature: 'x'.repeat(89) } },
    { ...body, proof: { ...proof, signature: null } },
    { ...body, proof: { ...proof, issued_at: 1.5 } },
    { ...body, proof: { ...proof, issued_at: { value: 1 } } },
    { ...body, proof: { issued_at: 1 } },
    { ...body, request_id: 1 },
    { ...body, random: 'x' },
  ])
    assert.equal(
      (await enforceRequestContract(request(JSON.stringify(value)), contract)).status,
      400,
    );
  for (const invalid of [
    '{"request_id":"x","proof":{"issued_at":1,"signature":"a","signat\\u0075re":"b"}}',
    '{"request_id":"x","proof":{"issued_at":1,"signature":"a","__proto__":"test"}}',
    '{"request_id":"x","proof":{"issued_at":1,"signature":"a","constructor":"test"}}',
    '{"request_id":"x","proof":{"issued_at":1,"signature":"a","public_key":{"value":"x"}}}',
  ])
    assert.equal((await enforceRequestContract(request(invalid), contract)).status, 400);
});

test('nested schemas are explicit, closed, and limited to one child object', () => {
  for (const modify of [
    (p) => {
      p.additionalProperties = true;
    },
    (p) => {
      p.properties.extra = { type: 'object', additionalProperties: false, properties: {} };
    },
    (p) => {
      p.properties.signature.nullable = 'true';
    },
  ]) {
    const candidate = structuredClone(profile);
    const schema = candidate.routes.find((r) => r.exact?.includes(refresh)).request.json.properties
      .proof;
    modify(schema);
    assert.throws(() => validateProfile(candidate));
  }
  const candidate = structuredClone(profile);
  candidate.credentials[0].validation.path = '/api/v1/auths/%2f';
  assert.throws(() => validateProfile(candidate));
});

test('Open WebUI profile default-denies private endpoints, native enrollment and API-like assets', () => {
  for (const endpoint of [
    '/api/v1/chats/',
    '/api/v1/auths/',
    '/api/v1/auths/signup',
    '/api/v1/auths/sessions/refresh',
    '/api/v1/auths/admin/config',
    '/api/v1/auths/mfa/status',
    '/api/models',
    '/docs',
    '/health',
    '/ws/socket.io/',
    '/api/private.css',
    '/staticx/app.js',
    '/static/%2fprivate',
  ]) {
    for (const method of ['GET', 'POST'])
      assert.equal(
        matchRoute(profile, new Request('https://' + profile.hostname + endpoint, { method }))
          .access,
        'protected',
      );
  }
  assert.equal(matchRoute(profile, request(JSON.stringify(body))).access, 'auth_flow');
  assert.equal(profile.credentials[0].type, 'bearer');
  assert.equal(profile.credentials[1].name, 'token');
});

test('malformed refresh, framework header, and anonymous protected routes never call origin', async () => {
  let calls = 0;
  const gateway = createGateway(profile, {
    fetchUpstream: async () => {
      calls++;
      return new Response('unexpected');
    },
  });
  const env = {
    ORIGIN_URL: 'https://origin.fixture.test',
    ORIGIN_GATEWAY_SECRET: 'test-origin-secret-with-32-characters',
    HMAC_SECRET: 'test-hmac-secret-with-32-characters',
  };
  assert.equal(
    (await gateway(request('{"request_id":"x","proof":{"unexpected":true}}'), env)).status,
    400,
  );
  assert.equal(
    (
      await gateway(
        new Request('https://' + profile.hostname + '/api/config', {
          headers: { 'Next-Action': 'fixture' },
        }),
        env,
      )
    ).status,
    400,
  );
  assert.equal(
    (await gateway(new Request('https://' + profile.hostname + '/api/v1/chats/'), env)).status,
    401,
  );
  assert.equal(calls, 0);
});
