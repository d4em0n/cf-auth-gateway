import assert from 'node:assert/strict';
import test from 'node:test';
import { loadProfile } from '../scripts/load-profile.js';
import { auditPolicy, assertUnambiguousPolicy, comparePolicies } from '../scripts/policy-audit.js';

const base = await loadProfile(new URL('../profiles/test-server.yaml', import.meta.url));
const create = (routes) => ({ ...structuredClone(base), routes });
const rule = (path, options = {}) => ({
  access: 'public',
  methods: ['GET'],
  exact: [path],
  ...options,
});

test('build audit rejects cross-rule exact, prefix and case-insensitive overlap', () => {
  for (const routes of [
    [rule('/login'), rule('/login')],
    [rule('/web', { exact: [], prefix: ['/web/'] }), rule('/web/index.html')],
    [
      rule('/web', { exact: [], prefix: ['/web/'] }),
      rule('/WEB/index.html', { caseInsensitiveExact: true }),
    ],
    [
      rule('/web', { exact: [], prefix: ['/web/'] }),
      rule('/web/assets', { exact: [], prefix: ['/web/assets/'] }),
    ],
    [rule('/Login'), rule('/login', { caseInsensitiveExact: true })],
  ]) {
    assert.throws(() => assertUnambiguousPolicy(create(routes)), /Ambiguous public routes/);
  }
});

test('disjoint method or case-sensitive paths and same-rule redundancy are unambiguous', () => {
  const routes = [
    rule('/login'),
    rule('/login', { methods: ['POST'] }),
    rule('/Login'),
    rule('/web/index.html', { prefix: ['/web/'] }),
    rule('/website/index.html'),
  ];
  assert.deepEqual(assertUnambiguousPolicy(create(routes)).overlaps, []);
  const legacy = { ...create([rule('/login'), rule('/login')]), schemaVersion: 1 };
  assert.equal(assertUnambiguousPolicy(legacy).overlaps.length, 1);
});

test('audit reports declared entries and contract gaps without treating prefixes as endpoints', () => {
  const report = auditPolicy(
    create([
      rule('/login', {
        methods: ['GET', 'HEAD'],
        prefix: ['/assets/'],
        request: { maxBodyBytes: 0 },
      }),
      rule('/api/login', { methods: ['POST'], access: 'auth_flow' }),
    ]),
  );
  assert.deepEqual(report.counts, {
    exactMethodEntries: 3,
    prefixMethodEntries: 2,
    uncontractedEntries: 0,
  });
  assert.ok(report.findings.some((f) => f.code === 'PUBLIC_PREFIX'));
  assert.ok(report.entries.every((e) => e.requestContract.maxBodyBytes === 0));
  assert.ok(report.entries.every((e) => Object.keys(e.requestContract.query).length === 0));
  assert.ok(report.entries.every((e) => e.requestContract.denyHeaders.includes('next-action')));
  assert.ok(!report.findings.some((f) => f.code === 'NO_REQUEST_CONTRACT'));
  assert.ok(report.findings.some((f) => f.code === 'NO_GATEWAY_AUTH_RATE_LIMIT'));
  assert.equal(report.validators[0].path, '/auth/whoami');
});

test('policy comparison identifies added declarations, removed paths and changed contracts', () => {
  const before = auditPolicy(
    create([rule('/old'), rule('/login', { request: { maxBodyBytes: 0 } })]),
  );
  const after = auditPolicy({
    ...create([rule('/login', { request: { maxBodyBytes: 10 } }), rule('/new')]),
    retentionDays: 1,
  });
  const diff = comparePolicies(before, after);
  assert.deepEqual(
    diff.added.map((e) => e.path),
    ['/new'],
  );
  assert.deepEqual(
    diff.removed.map((e) => e.path),
    ['/old'],
  );
  assert.equal(diff.changed[0].before.requestContract.maxBodyBytes, 0);
  assert.equal(diff.changed[0].after.requestContract.maxBodyBytes, 10);
  assert.equal(diff.boundaryChanges.retentionDays.after, 1);
});

test('comparison reports credential transport changes even when validator path stays fixed', () => {
  const next = structuredClone(base);
  next.credentials[1].name = 'new-session';
  const diff = comparePolicies(auditPolicy(base), auditPolicy(next));
  assert.equal(diff.boundaryChanges.credentialSources.after[1].name, 'new-session');
  assert.equal(diff.added.length, 0);
});

test('audit normalizes implicit defaults and flags explicit safety exceptions', () => {
  const implicit = auditPolicy(create([rule('/login')]));
  const explicit = auditPolicy(
    create([rule('/login', { request: { maxBodyBytes: 0, query: {}, denyHeaders: [] } })]),
  );
  assert.deepEqual(comparePolicies(implicit, explicit).changed, []);
  const exceptions = auditPolicy(
    create([
      rule('/opaque', {
        request: { maxBodyBytes: 10, contentTypes: ['text/plain'], allowOpaqueBody: true },
      }),
      rule('/json', {
        request: {
          maxBodyBytes: 10,
          contentTypes: ['application/json'],
          json: { type: 'object', properties: {}, additionalProperties: true },
        },
      }),
    ]),
  );
  assert.ok(exceptions.findings.some((f) => f.code === 'OPAQUE_PUBLIC_BODY'));
  assert.ok(exceptions.findings.some((f) => f.code === 'OPEN_JSON_OBJECT'));
});
