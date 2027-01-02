/**
 * Validate declarative application profiles before the Worker starts.
 *
 * Unknown fields are rejected deliberately: a typo must never silently widen
 * a public route or disable authentication checks.
 */
import { validateRequestContract } from './request-contract-profile.js';

const PROFILE_FIELDS = [
  'schemaVersion',
  'id',
  'hostname',
  'epoch',
  'routes',
  'credentials',
  'credentialPolicy',
  'edgeAuth',
  'retentionDays',
  'validationTimeoutMs',
];

const ROUTE_FIELDS = [
  'access',
  'methods',
  'exact',
  'prefix',
  'rateLimit',
  'request',
  'caseInsensitiveExact',
  'tokenSuffixLength',
  'native',
  'nativeCredential',
];
const CREDENTIAL_FIELDS = [
  'id',
  'type',
  'name',
  'scheme',
  'parameter',
  'caseInsensitive',
  'companionName',
  'validation',
];
const VALIDATION_FIELDS = ['method', 'path', 'jsonPath', 'via', 'ocs'];

const HTTP_METHODS = new Set(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']);

function assertObject(value, label, allowedFields) {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }

  for (const field of Object.keys(value)) {
    if (!allowedFields.includes(field)) {
      throw new Error(`${label} contains unsupported field: ${field}`);
    }
  }
}

function assertIdentifier(value, label) {
  if (typeof value !== 'string' || !/^[a-z][a-z0-9-]{0,63}$/.test(value)) {
    throw new Error(`${label} must be a lowercase identifier`);
  }
}

function assertLiteralPath(path, label, isPrefix = false, allowTrailingSlash = false) {
  if (typeof path !== 'string' || !/^\/[a-zA-Z0-9/_.-]*$/.test(path)) {
    throw new Error(`${label} must be a literal ASCII URL path`);
  }

  const hasDotSegments = path.split('/').some((segment) => segment === '.' || segment === '..');
  if (path.includes('//') || hasDotSegments) {
    throw new Error(`${label} contains ambiguous path segments`);
  }

  if (isPrefix && (path === '/' || !path.endsWith('/'))) {
    throw new Error(`${label} prefix must name a specific directory`);
  }

  if (!isPrefix && !allowTrailingSlash && path.length > 1 && path.endsWith('/')) {
    throw new Error(`${label} exact path must not end in a slash`);
  }
}

function validateRoute(route, index, schemaVersion) {
  const label = `routes[${index}]`;
  assertObject(route, label, ROUTE_FIELDS);
  if (
    route.caseInsensitiveExact !== undefined &&
    (schemaVersion !== 2 ||
      typeof route.caseInsensitiveExact !== 'boolean' ||
      !Array.isArray(route.exact))
  )
    throw new Error(
      `${label}.caseInsensitiveExact requires an exact path array and schemaVersion 2 boolean`,
    );
  if (
    route.tokenSuffixLength !== undefined &&
    (schemaVersion !== 2 ||
      !Array.isArray(route.prefix) ||
      route.exact !== undefined ||
      !Number.isInteger(route.tokenSuffixLength) ||
      route.tokenSuffixLength < 1 ||
      route.tokenSuffixLength > 256)
  )
    throw new Error(`${label}.tokenSuffixLength requires a prefix-only bounded token route`);
  if (route.native !== undefined && (schemaVersion !== 2 || typeof route.native !== 'boolean'))
    throw new Error(`${label}.native requires schemaVersion 2 boolean`);
  if (
    route.nativeCredential !== undefined &&
    (route.native !== true ||
      route.access !== 'auth_flow' ||
      route.rateLimit !== true ||
      typeof route.nativeCredential !== 'string')
  )
    throw new Error(`${label}.nativeCredential requires a rate-limited native auth flow`);
  if (route.request !== undefined) {
    if (schemaVersion !== 2) throw new Error(`${label}.request requires schemaVersion 2`);
    validateRequestContract(route.request, `${label}.request`);
  }

  if (route.access !== 'public' && route.access !== 'auth_flow') {
    throw new Error(`${label} has an unsupported access policy`);
  }

  if (!Array.isArray(route.methods) || route.methods.length === 0) {
    throw new Error(`${label} requires HTTP methods`);
  }

  const methods = new Set(route.methods);
  if (
    methods.size !== route.methods.length ||
    route.methods.some((method) => !HTTP_METHODS.has(method))
  ) {
    throw new Error(`${label} has invalid or duplicate HTTP methods`);
  }

  if (
    (route.exact !== undefined && !Array.isArray(route.exact)) ||
    (route.prefix !== undefined && !Array.isArray(route.prefix))
  ) {
    throw new Error(`${label} paths must be arrays`);
  }

  if ((route.exact?.length ?? 0) + (route.prefix?.length ?? 0) === 0) {
    throw new Error(`${label} must specify at least one path`);
  }

  for (const path of route.exact ?? []) {
    assertLiteralPath(path, `${label}.exact`);
  }

  for (const path of route.prefix ?? []) {
    assertLiteralPath(path, `${label}.prefix`, true);
  }

  if (
    route.rateLimit !== undefined &&
    (route.access !== 'auth_flow' || typeof route.rateLimit !== 'boolean')
  ) {
    throw new Error(`${label}.rateLimit is only available for authentication routes`);
  }
}

function literalName(value, label) {
  if (typeof value !== 'string' || !/^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/.test(value)) {
    throw new Error(`${label} must be a literal name`);
  }
}

function validateTransport(scheme, label, strict, via = false) {
  const types = strict
    ? ['bearer', 'cookie', 'header', 'query', 'parameter', 'basic', 'cookie-pair']
    : ['bearer', 'cookie'];
  if (!types.includes(scheme.type) || (via && scheme.type === 'query')) {
    throw new Error(`${label} has an unsupported credential transport`);
  }
  if (['cookie', 'header', 'query', 'cookie-pair'].includes(scheme.type)) {
    if (scheme.type === 'cookie' && !strict) {
      if (typeof scheme.name !== 'string' || !/^[a-zA-Z0-9_-]+$/.test(scheme.name))
        throw new Error(`${label} has an invalid cookie name`);
    } else literalName(scheme.name, `${label}.name`);
    if (scheme.type === 'header' && !/^x-[a-z0-9-]+$/i.test(scheme.name))
      throw new Error(`${label} requires a literal custom X- header`);
    if (
      scheme.type === 'header' &&
      /^(x-forwarded-|x-cf-|x-real-ip$|x-original-|x-rewrite-|x-http-method|x-method-override$)/i.test(
        scheme.name,
      )
    )
      throw new Error(`${label} cannot use routing or trust headers`);
  } else if (scheme.name !== undefined) throw new Error(`${label} must not specify name`);
  if (scheme.type === 'cookie-pair') {
    literalName(scheme.companionName, `${label}.companionName`);
    if (scheme.companionName.toLowerCase() === scheme.name.toLowerCase())
      throw new Error(`${label} pair requires two distinct cookies`);
  } else if (scheme.companionName !== undefined)
    throw new Error(`${label}.companionName requires cookie-pair`);
  if (scheme.type === 'parameter') {
    literalName(scheme.scheme, `${label}.scheme`);
    literalName(scheme.parameter, `${label}.parameter`);
  } else if (scheme.scheme !== undefined || scheme.parameter !== undefined)
    throw new Error(`${label} parameter fields require parameter transport`);
  if (
    scheme.caseInsensitive !== undefined &&
    (scheme.type !== 'query' || typeof scheme.caseInsensitive !== 'boolean')
  )
    throw new Error(`${label}.caseInsensitive requires query transport and boolean`);
}

function validateCredential(credential, index, strict) {
  const label = `credentials[${index}]`;
  assertObject(credential, label, CREDENTIAL_FIELDS);
  assertIdentifier(credential.id, `${label}.id`);
  validateTransport(credential, label, strict);
  const validation = credential.validation;
  assertObject(validation, `${label}.validation`, VALIDATION_FIELDS);
  if (validation.via !== undefined) {
    if (!strict) throw new Error(`${label}.validation.via requires strict credential policy`);
    assertObject(validation.via, `${label}.validation.via`, [
      'type',
      'name',
      'scheme',
      'parameter',
      'companionName',
    ]);
    validateTransport(validation.via, `${label}.validation.via`, true, true);
    if (
      ['basic', 'cookie-pair'].includes(credential.type) ||
      ['basic', 'cookie-pair'].includes(validation.via.type)
    )
      throw new Error(`${label} structured credentials cannot use alternate validator transports`);
  }
  if (credential.type === 'query' && !validation.via)
    throw new Error(`${label} query credentials require a non-query validator transport`);

  if (validation.method !== 'GET' && validation.method !== 'POST') {
    throw new Error(`${label}.validation supports only GET or POST`);
  }

  if (
    validation.ocs !== undefined &&
    (!strict ||
      validation.ocs !== true ||
      validation.method !== 'GET' ||
      validation.path !== '/ocs/v2.php/cloud/user' ||
      validation.jsonPath !== 'ocs.data.id')
  )
    throw new Error(`${label}.validation.ocs requires the fixed Nextcloud identity endpoint`);
  assertLiteralPath(validation.path, `${label}.validation.path`, false, true);

  if (
    typeof validation.jsonPath !== 'string' ||
    !/^[a-zA-Z_][a-zA-Z0-9_]*(?:\.[a-zA-Z_][a-zA-Z0-9_]*){0,5}$/.test(validation.jsonPath)
  ) {
    throw new Error(`${label}.validation.jsonPath must be a dotted field path`);
  }
}

export function validateProfile(profile) {
  assertObject(profile, 'profile', PROFILE_FIELDS);

  if (
    ![1, 2].includes(profile.schemaVersion) ||
    !Number.isSafeInteger(profile.epoch) ||
    profile.epoch < 1
  ) {
    throw new Error('Unsupported profile schema version or epoch');
  }

  assertIdentifier(profile.id, 'profile.id');
  if (profile.edgeAuth !== undefined) {
    if (profile.schemaVersion !== 2) throw new Error('edgeAuth requires schemaVersion 2');
    assertObject(profile.edgeAuth, 'edgeAuth', ['browser', 'header', 'native', 'sessionSeconds']);
    for (const field of ['browser', 'header', 'native'])
      if (profile.edgeAuth[field] !== undefined && typeof profile.edgeAuth[field] !== 'boolean')
        throw new Error(`edgeAuth.${field} must be boolean`);
    if (!['browser', 'header', 'native'].some((field) => profile.edgeAuth[field] === true))
      throw new Error('At least one admission mode must be explicitly enabled');
    if (
      profile.edgeAuth.sessionSeconds !== undefined &&
      (!profile.edgeAuth.browser ||
        !Number.isInteger(profile.edgeAuth.sessionSeconds) ||
        (profile.edgeAuth.sessionSeconds !== 0 && profile.edgeAuth.sessionSeconds < 60) ||
        profile.edgeAuth.sessionSeconds > 2592000)
    )
      throw new Error('edgeAuth.sessionSeconds requires browser mode and 0 or 60..2592000 seconds');
  }
  const privateMode = profile.edgeAuth && !profile.edgeAuth.native;

  if (
    typeof profile.hostname !== 'string' ||
    !/^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(
      profile.hostname,
    )
  ) {
    throw new Error('profile.hostname must be a lowercase DNS hostname');
  }

  if (
    !Number.isInteger(profile.retentionDays) ||
    profile.retentionDays < 1 ||
    profile.retentionDays > 90
  ) {
    throw new Error('profile.retentionDays must be between 1 and 90');
  }

  if (
    !Number.isInteger(profile.validationTimeoutMs) ||
    profile.validationTimeoutMs < 100 ||
    profile.validationTimeoutMs > 10_000
  ) {
    throw new Error('profile.validationTimeoutMs must be between 100 and 10000');
  }

  if (!Array.isArray(profile.routes) || profile.routes.length > 100) {
    throw new Error('profile.routes must contain at most 100 rules');
  }

  profile.routes.forEach((route, index) => validateRoute(route, index, profile.schemaVersion));

  const strict = profile.credentialPolicy !== undefined;
  if (strict) {
    if (profile.schemaVersion !== 2) throw new Error('credentialPolicy requires schemaVersion 2');
    assertObject(profile.credentialPolicy, 'credentialPolicy', ['denyHeaders', 'denyQuery']);
    for (const field of ['denyHeaders', 'denyQuery']) {
      const entries = profile.credentialPolicy[field];
      if (entries === undefined) continue;
      if (!Array.isArray(entries) || entries.length > 32)
        throw new Error(`credentialPolicy.${field} must be a bounded list`);
      entries.forEach((entry) => literalName(entry, `credentialPolicy.${field}`));
      if (new Set(entries.map((entry) => entry.toLowerCase())).size !== entries.length)
        throw new Error(`credentialPolicy.${field} has duplicate names`);
    }
  }
  const maximum = strict ? 8 : 4;
  if (
    !Array.isArray(profile.credentials) ||
    (!privateMode && profile.credentials.length === 0) ||
    profile.credentials.length > maximum
  ) {
    throw new Error(`profile.credentials must contain between 1 and ${maximum} schemes`);
  }
  profile.credentials.forEach((credential, index) => validateCredential(credential, index, strict));
  if (strict) {
    const sourceKeys = profile.credentials.map((c) =>
      ['bearer', 'parameter', 'basic'].includes(c.type)
        ? 'authorization'
        : `${c.type}:${c.name.toLowerCase()}`,
    );
    for (const c of profile.credentials.filter((c) => c.type === 'cookie-pair')) {
      sourceKeys.push(`cookie:${c.name.toLowerCase()}`, `cookie:${c.companionName.toLowerCase()}`);
    }
    if (new Set(sourceKeys).size !== sourceKeys.length)
      throw new Error('strict credential sources must be unique');
  }

  if (
    profile.edgeAuth?.native &&
    !profile.credentials.some((c) => !['cookie', 'cookie-pair'].includes(c.type))
  )
    throw new Error('Native admission requires a non-cookie application credential');
  if (
    profile.edgeAuth &&
    profile.routes.some((r) => r.native === true && (r.prefix?.length ?? 0) > 0)
  )
    throw new Error('Anonymous native routes must have exact paths');

  if (
    profile.routes.some(
      (r) =>
        r.nativeCredential &&
        !profile.credentials.some(
          (c) => c.id === r.nativeCredential && !['cookie', 'cookie-pair'].includes(c.type),
        ),
    )
  )
    throw new Error('nativeCredential must reference a native credential scheme');
  const identifiers = profile.credentials.map((credential) => credential.id);
  if (new Set(identifiers).size !== identifiers.length) {
    throw new Error('Credential scheme identifiers must be unique');
  }

  return profile;
}

/**
 * Treat noncanonical paths as protected. They may still reach an authenticated
 * upstream, but are never granted access by the public-route allowlist.
 */
export function matchRoute(profile, request) {
  const pathname = new URL(request.url).pathname;

  if (/%|\\|\/\//.test(pathname)) {
    return { access: 'protected' };
  }

  for (const route of profile.routes) {
    if (!route.methods.includes(request.method)) {
      continue;
    }

    const matchesExact = route.caseInsensitiveExact
      ? route.exact?.some((path) => path.toLowerCase() === pathname.toLowerCase())
      : (route.exact?.includes(pathname) ?? false);
    const matchesPrefix =
      route.prefix?.some((prefix) => {
        if (!pathname.startsWith(prefix)) return false;
        if (route.tokenSuffixLength === undefined) return true;
        const suffix = pathname.slice(prefix.length);
        return suffix.length === route.tokenSuffixLength && /^[A-Za-z0-9]+$/.test(suffix);
      }) ?? false;

    if (matchesExact || matchesPrefix) {
      return route;
    }
  }

  return { access: 'protected' };
}
