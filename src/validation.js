/** Validate previously unseen credentials against an application-owned endpoint. */

const MAX_VALIDATION_BODY_BYTES = 16_384;

function createValidationHeaders(credential, profile, environment) {
  const headers = new Headers({
    Accept: 'application/json',
    'X-Forwarded-Host': profile.hostname,
    'X-Forwarded-Proto': 'https',
  });

  const via = credential.scheme.validation.via ?? credential.scheme;
  if (credential.scheme.validation.ocs) headers.set('OCS-APIRequest', 'true');
  switch (via.type) {
    case 'basic':
      headers.set('Authorization', `Basic ${credential.value}`);
      break;
    case 'cookie-pair': {
      const [primary, companion] = JSON.parse(credential.value);
      headers.set('Cookie', `${via.name}=${primary}; ${via.companionName}=${companion}`);
      break;
    }
    case 'bearer':
      headers.set('Authorization', `Bearer ${credential.value}`);
      break;
    case 'cookie':
      headers.set('Cookie', `${via.name}=${credential.value}`);
      break;
    case 'header':
      headers.set(via.name, credential.value);
      break;
    case 'parameter':
      if (!/^[A-Za-z0-9._~-]+$/.test(credential.value))
        throw new Error('Invalid parameterized validator token');
      headers.set('Authorization', `${via.scheme} ${via.parameter}="${credential.value}"`);
      break;
    default:
      throw new Error('Invalid validation transport');
  }

  headers.set('X-CF-Auth-Gateway-Secret', environment.ORIGIN_GATEWAY_SECRET);
  return headers;
}

function readIdentity(payload, dottedPath) {
  let current = payload;

  for (const segment of dottedPath.split('.')) {
    if (!current || typeof current !== 'object' || !Object.hasOwn(current, segment)) {
      return null;
    }

    current = current[segment];
  }

  return typeof current === 'string' && current.trim().length > 0 ? current : null;
}

async function readBoundedJson(response) {
  const declaredLength = response.headers.get('Content-Length');

  if (declaredLength !== null && Number(declaredLength) > MAX_VALIDATION_BODY_BYTES) {
    return null;
  }

  if (!response.body) {
    return null;
  }

  const reader = response.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  while (true) {
    const { done, value } = await reader.read();

    if (done) {
      break;
    }

    totalBytes += value.byteLength;
    if (totalBytes > MAX_VALIDATION_BODY_BYTES) {
      await reader.cancel();
      return null;
    }

    chunks.push(value);
  }

  const bytes = new Uint8Array(totalBytes);
  let offset = 0;

  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    return JSON.parse(new TextDecoder().decode(bytes));
  } catch {
    return null;
  }
}

/**
 * Return 'valid', 'invalid', or 'unavailable'.
 * - Redirects never count as authentication.
 * - Validation responses must contain the configured nonempty identity field.
 * - Callers never supply the URL or redirect target.
 */
export async function validateCredential(credential, profile, environment, origin, fetchUpstream) {
  const contract = credential.scheme.validation;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), profile.validationTimeoutMs);

  let response;
  try {
    const url = new URL(contract.path, origin);
    if (contract.ocs) url.searchParams.set('format', 'json');
    response = await fetchUpstream(url.toString(), {
      method: contract.method,
      headers: createValidationHeaders(credential, profile, environment),
      redirect: 'manual',
      signal: controller.signal,
      cache: 'no-store',
    });

    if (
      response.status === 401 ||
      response.status === 403 ||
      (response.status >= 300 && response.status < 400)
    ) {
      return 'invalid';
    }

    if (response.status !== 200) {
      return 'unavailable';
    }

    const contentType = response.headers.get('Content-Type') ?? '';
    if (!/^application\/json(?:\s*;|$)/i.test(contentType)) {
      return 'invalid';
    }

    const payload = await readBoundedJson(response);
    if (
      contract.ocs &&
      (payload?.ocs?.meta?.status !== 'ok' || payload?.ocs?.meta?.statuscode !== 200)
    )
      return 'invalid';
    return readIdentity(payload, contract.jsonPath) === null ? 'invalid' : 'valid';
  } catch {
    return 'unavailable';
  } finally {
    clearTimeout(timeout);
    if (response?.body && !response.body.locked) {
      await response.body.cancel().catch(() => {});
    }
  }
}
