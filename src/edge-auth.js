// Independent outer credential gate. Never cache credentials or inspect bodies.
export const EDGE_KEY_HEADER = 'X-CF-Gateway-Key';
const KEY = /^[A-Za-z0-9._~-]{32,256}$/;
const USER = /^[A-Za-z0-9._-]{1,64}$/;
const BASIC = /^Basic ([A-Za-z0-9+/]+={0,2})$/i;
const encoder = new TextEncoder();

async function equalSecret(candidate, expected) {
  // Compare fixed-size digests without a candidate-dependent early exit.
  const [left, right] = await Promise.all(
    [candidate, expected].map((value) => crypto.subtle.digest('SHA-256', encoder.encode(value))),
  );
  const a = new Uint8Array(left);
  const b = new Uint8Array(right);
  let mismatch = 0;
  for (let i = 0; i < a.length; i += 1) mismatch |= a[i] ^ b[i];
  return mismatch === 0;
}

export async function authorizeEdge(request, policy, environment) {
  const key = environment.EDGE_GATEWAY_KEY;
  const username = environment.EDGE_GATEWAY_USERNAME;
  const password = environment.EDGE_GATEWAY_PASSWORD;
  const otherSecrets = [environment.ORIGIN_GATEWAY_SECRET, environment.HMAC_SECRET];
  let candidate, expected;
  if (policy.type === 'header') {
    if (typeof key !== 'string' || !KEY.test(key) || otherSecrets.includes(key))
      return { status: 'unavailable' };
    candidate = request.headers.get(EDGE_KEY_HEADER);
    if (candidate === null || !KEY.test(candidate)) return { status: 'invalid' };
    expected = key;
  } else {
    if (
      typeof username !== 'string' ||
      !USER.test(username) ||
      typeof password !== 'string' ||
      !KEY.test(password) ||
      otherSecrets.includes(password)
    )
      return { status: 'unavailable' };
    // Reject simultaneous gate credential sources, including coalesced duplicates.
    if (request.headers.has(EDGE_KEY_HEADER)) return { status: 'invalid' };
    const authorization = request.headers.get('Authorization') ?? '';
    if (authorization.length > 438) return { status: 'invalid' };
    const match = BASIC.exec(authorization);
    if (!match || match[1].length > 432) return { status: 'invalid' };
    candidate = match[1];
    expected = btoa(username + ':' + password);
  }
  if (!(await equalSecret(candidate, expected))) return { status: 'invalid' };
  const headers = new Headers(request.headers);
  headers.delete(EDGE_KEY_HEADER);
  if (policy.type === 'basic') headers.delete('Authorization');
  // Preserve all unrelated application credentials and the original body stream.
  return { status: 'valid', request: new Request(request, { headers }) };
}
