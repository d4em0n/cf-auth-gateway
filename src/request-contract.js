import { MAX_QUERY_BYTES } from './request-contract-profile.js';

const BODY_TIMEOUT_MS = 5000;

// Inspect structure before JSON.parse. Arrays, deep nesting and duplicate decoded
// keys (at any object level) cannot acquire parser-dependent meanings.
function parseBoundedJson(text, insensitive) {
  const scopes = [];
  for (let index = 0; index < text.length; index += 1) {
    const character = text[index];
    if (character === '"') {
      const start = index;
      index += 1;
      while (index < text.length && text[index] !== '"') {
        if (text[index] === '\\') index += 1;
        index += 1;
      }
      let next = index + 1;
      while (/[\t\r\n ]/.test(text[next] ?? '') && next < text.length) next += 1;
      if (text[next] === ':') {
        const decoded = JSON.parse(text.slice(start, index + 1));
        const key = insensitive && scopes.length === 1 ? decoded.toLowerCase() : decoded;
        const keys = scopes.at(-1);
        if (!keys || keys.has(key) || ['__proto__', 'constructor', 'prototype'].includes(key))
          throw new Error('Ambiguous JSON key');
        keys.add(key);
      }
    } else if (character === '{') {
      scopes.push(new Set());
      if (scopes.length > 2) throw new Error('JSON nesting exceeds two objects');
    } else if (character === '}') {
      if (!scopes.pop()) throw new Error('Unbalanced JSON object');
    } else if (character === '[') {
      throw new Error('JSON arrays are unsupported');
    }
  }
  const value = JSON.parse(text);
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new Error('Expected JSON object');
  return value;
}

function validJson(value, schema) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
  const fold = (name) => (schema.caseInsensitiveProperties ? name.toLowerCase() : name);
  const actual = new Set(Object.keys(value).map(fold));
  if ((schema.required ?? []).some((name) => !actual.has(fold(name)))) return false;
  const properties = new Map(
    Object.entries(schema.properties).map(([name, property]) => [fold(name), property]),
  );
  for (const [name, field] of Object.entries(value)) {
    if (typeof field === 'number' && !Number.isFinite(field)) return false;
    const property = properties.get(fold(name));
    if (!property) {
      if (schema.additionalProperties !== true || (field !== null && typeof field === 'object'))
        return false;
      continue;
    }
    if (field === null && property.nullable === true) continue;
    if (property.type === 'object') {
      if (!validJson(field, property)) return false;
      continue;
    }
    let matchesType;
    if (property.type === 'null') {
      matchesType = field === null;
    } else if (property.type === 'integer') {
      matchesType = Number.isSafeInteger(field);
    } else {
      matchesType = field !== null && typeof field === property.type;
    }
    if (!matchesType) return false;
    if (property.maxLength !== undefined && field.length > property.maxLength) return false;
  }
  return true;
}

function failure(status, message) {
  return { status, message };
}

// Never use a forgiving decoder for the pre-auth allowlist. Names are literal,
// unique and case-sensitive; values may use normal form URL encoding.
function validQuery(url, fields) {
  const raw = new URL(url).search.slice(1);
  if (!raw) return true;
  if (raw.length > MAX_QUERY_BYTES || raw.includes(';')) return false;
  const seen = new Set();
  const entries = raw.split('&');
  for (const entry of entries) {
    const separator = entry.indexOf('=');
    if (separator < 1) return false;
    const name = entry.slice(0, separator);
    if (!Object.hasOwn(fields, name) || seen.has(name)) return false;
    seen.add(name);
    try {
      const value = decodeURIComponent(entry.slice(separator + 1).replaceAll('+', ' '));
      if (value.length > fields[name].maxLength) return false;
      for (let i = 0; i < value.length; i++) {
        const code = value.charCodeAt(i);
        if (code < 32 || code === 127) return false;
      }
    } catch {
      return false;
    }
  }
  return true;
}

// PHP form parsers normalize keys (e.g. whitespace, dots and array brackets).
// Accept literal field names only, no duplicate/encoded aliases or alternate separators.
function validForm(body, schema) {
  const raw = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body);
  if (/[^\x21-\x7e]/.test(raw) || raw.includes(';')) return false;
  const seen = new Set();
  for (const entry of raw ? raw.split('&') : []) {
    const index = entry.indexOf('=');
    if (index < 1) return false;
    const name = entry.slice(0, index);
    if (!Object.hasOwn(schema.fields, name) || seen.has(name)) return false;
    seen.add(name);
    const value = decodeURIComponent(entry.slice(index + 1).replaceAll('+', ' '));
    if (
      value.length > schema.fields[name].maxLength ||
      [...value].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127)
    )
      return false;
  }
  return (schema.required ?? []).every((name) => seen.has(name));
}

/** Read only contracted public bodies, with bounded memory and read time. */
export async function enforceRequestContract(request, contract) {
  if (!validQuery(request.url, contract.query ?? {})) {
    return failure(400, 'Invalid query parameters');
  }
  if ((contract.denyHeaders ?? []).some((name) => request.headers.has(name))) {
    return failure(400, 'Forbidden request header');
  }
  for (const [name, value] of Object.entries(contract.requiredHeaders ?? {}))
    if (request.headers.get(name) !== value)
      return failure(400, 'Missing or invalid required request header');
  if (contract.contentTypes) {
    const type = request.headers.get('Content-Type') ?? '';
    const match = /^([^;\s]+)(?:\s*;\s*charset\s*=\s*(?:utf-8|"utf-8"))?\s*$/i.exec(type);
    if (!match || !contract.contentTypes.includes(match[1].toLowerCase())) {
      return failure(415, 'Unsupported Content-Type');
    }
  }
  const limit = contract.maxBodyBytes ?? 0;
  const encoding = request.headers.get('Content-Encoding');
  if (encoding && encoding.trim().toLowerCase() !== 'identity') {
    return failure(415, 'Unsupported Content-Encoding');
  }
  const declared = request.headers.get('Content-Length');
  if (declared !== null && (!/^\d+$/.test(declared) || Number(declared) > limit))
    return failure(413, 'Request body too large or invalid length');
  // Asset requests with no stream need not allocate or start a timeout.
  if (!request.body && !contract.json && !contract.form) return { request };
  const reader = request.body?.getReader();
  const bytes = new Uint8Array(limit);
  let length = 0;
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error('Body timeout')), BODY_TIMEOUT_MS);
  });
  try {
    if (reader) {
      while (true) {
        const { done, value } = await Promise.race([reader.read(), timeout]);
        if (done) break;
        if (length + value.byteLength > limit) {
          void reader.cancel().catch(() => {});
          return failure(413, 'Request body too large');
        }
        bytes.set(value, length);
        length += value.byteLength;
      }
    }
  } catch {
    if (reader) void reader.cancel().catch(() => {});
    return failure(408, 'Request body unavailable or timed out');
  } finally {
    clearTimeout(timer);
  }
  const body = bytes.subarray(0, length);
  if (contract.json) {
    try {
      // Fatal decoding rejects invalid UTF-8; a BOM is not JSON whitespace.
      const text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(body);
      if (
        !validJson(parseBoundedJson(text, contract.json.caseInsensitiveProperties), contract.json)
      )
        return failure(400, 'Invalid JSON fields');
    } catch {
      return failure(400, 'Invalid JSON body');
    }
  }
  if (contract.form) {
    try {
      if (!validForm(body, contract.form)) return failure(400, 'Invalid form fields');
    } catch {
      return failure(400, 'Invalid form body');
    }
  }
  // Reconstruct from the validated bytes, without a tee or JSON serialization.
  const init = { body: request.method === 'GET' || request.method === 'HEAD' ? null : body };
  return { request: new Request(request, init) };
}
