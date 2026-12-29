// Build-time tooling only. The Worker does not import this module.
import { isDeepStrictEqual } from 'node:util';
import { effectiveRequestContract } from '../src/request-contract-profile.js';

function matchers(route) {
  return [
    ...(route.exact ?? []).map((path) => ({
      kind: 'exact',
      path,
      caseInsensitive: route.caseInsensitiveExact === true,
    })),
    ...(route.prefix ?? []).map((path) => ({
      kind: 'prefix',
      path,
      caseInsensitive: false,
      ...(route.tokenSuffixLength !== undefined
        ? { tokenSuffixLength: route.tokenSuffixLength }
        : {}),
    })),
  ];
}

// ASCII matching deliberately mirrors matchRoute: prefixes are case-sensitive;
// only explicitly opted-in exact paths are case-insensitive.
function intersects(a, b) {
  if (a.kind === 'prefix' && b.kind === 'prefix')
    return a.path.startsWith(b.path) || b.path.startsWith(a.path);
  if (a.kind === 'exact' && b.kind === 'exact')
    return a.caseInsensitive || b.caseInsensitive
      ? a.path.toLowerCase() === b.path.toLowerCase()
      : a.path === b.path;
  const [exact, prefix] = a.kind === 'exact' ? [a, b] : [b, a];
  return exact.caseInsensitive
    ? exact.path.toLowerCase().startsWith(prefix.path.toLowerCase())
    : exact.path.startsWith(prefix.path);
}

export function auditPolicy(profile) {
  const entries = [];
  const findings = [];
  if (profile.edgeAuth && !profile.edgeAuth.native)
    findings.push({
      code: 'PRIVATE_EDGE_ONLY',
      message: 'No app-aware route/contracts after edge authentication',
    });
  for (const [index, route] of profile.routes.entries()) {
    for (const method of route.methods) {
      for (const matcher of matchers(route)) {
        entries.push({
          rule: index,
          method,
          ...matcher,
          access: route.access,
          rateLimited: route.rateLimit === true,
          nativeCredential: route.nativeCredential ?? null,
          anonymousReachable:
            !profile.edgeAuth || (profile.edgeAuth.native === true && route.native === true),
          requestContract:
            profile.schemaVersion === 2 ? effectiveRequestContract(route.request) : null,
        });
      }
    }
    if (profile.schemaVersion === 1) findings.push({ rule: index, code: 'NO_REQUEST_CONTRACT' });
    if (route.request?.allowOpaqueBody) findings.push({ rule: index, code: 'OPAQUE_PUBLIC_BODY' });
    if (route.request?.json?.additionalProperties === true)
      findings.push({ rule: index, code: 'OPEN_JSON_OBJECT' });
    if (route.access === 'auth_flow' && !route.rateLimit)
      findings.push({ rule: index, code: 'NO_GATEWAY_AUTH_RATE_LIMIT' });
    for (const path of route.prefix ?? [])
      findings.push({ rule: index, code: 'PUBLIC_PREFIX', path });
  }
  // Group by rule so an exact path alongside its own static prefix is harmless.
  // Stop at the first witness for each pair; the entire pair needs review.
  const routes = profile.routes.map((route) => ({ route, matchers: matchers(route) }));
  const overlaps = [];
  for (let i = 0; i < routes.length; i++) {
    for (let j = i + 1; j < routes.length; j++) {
      const a = routes[i],
        b = routes[j];
      const methods = a.route.methods.filter((method) => b.route.methods.includes(method));
      if (!methods.length) continue;
      const left = a.matchers.find((m) => b.matchers.some((n) => intersects(m, n)));
      if (!left) continue;
      const right = b.matchers.find((m) => intersects(left, m));
      overlaps.push({ rules: [i, j], methods, left, right });
    }
  }
  return {
    profile: profile.id,
    hostname: profile.hostname,
    schemaVersion: profile.schemaVersion,
    edgeAuth: profile.edgeAuth ? structuredClone(profile.edgeAuth) : null,
    epoch: profile.epoch,
    counts: {
      exactMethodEntries: entries.filter((e) => e.kind === 'exact').length,
      prefixMethodEntries: entries.filter((e) => e.kind === 'prefix').length,
      uncontractedEntries: entries.filter((e) => e.requestContract === null).length,
    },
    entries,
    validators: profile.credentials.map((credential) => ({
      credential: credential.id,
      type: credential.type,
      method: credential.validation.method,
      path: credential.validation.path,
      identityField: credential.validation.jsonPath,
    })),
    credentialSources: structuredClone(profile.credentials),
    credentialPolicy: profile.credentialPolicy ?? null,
    retentionDays: profile.retentionDays,
    validationTimeoutMs: profile.validationTimeoutMs,
    overlaps,
    findings,
  };
}

export function assertUnambiguousPolicy(profile) {
  const report = auditPolicy(profile);
  if (profile.schemaVersion === 2 && report.overlaps.length) {
    const { rules, methods, left, right } = report.overlaps[0];
    throw new Error(
      `Ambiguous public routes ${rules.join(' and ')}: ${methods.join(', ')} ${left.path} overlaps ${right.path}`,
    );
  }
  return report;
}

// Compare declared contracts, not inferred upstream routes. A prefix change
// is reported as a prefix change, never as a count of reachable endpoints.
function declarationKey(entry) {
  return JSON.stringify([entry.method, entry.kind, entry.path, entry.caseInsensitive]);
}

export function comparePolicies(before, after) {
  const withoutRule = ({ rule: _rule, ...entry }) => entry;
  const index = (report) =>
    new Map(report.entries.map((entry) => [declarationKey(entry), withoutRule(entry)]));
  const previous = index(before),
    next = index(after);
  const added = [],
    removed = [],
    changed = [];
  for (const [key, entry] of next) {
    if (!previous.has(key)) added.push(entry);
    else if (!isDeepStrictEqual(previous.get(key), entry))
      changed.push({ before: previous.get(key), after: entry });
  }
  for (const [key, entry] of previous) {
    if (!next.has(key)) removed.push(entry);
  }
  const boundaryChanges = {};
  for (const field of [
    'profile',
    'hostname',
    'schemaVersion',
    'credentialSources',
    'credentialPolicy',
    'edgeAuth',
    'retentionDays',
    'validationTimeoutMs',
    'epoch',
    'overlaps',
  ]) {
    if (!isDeepStrictEqual(before[field], after[field]))
      boundaryChanges[field] = { before: before[field], after: after[field] };
  }
  return { added, removed, changed, boundaryChanges };
}
