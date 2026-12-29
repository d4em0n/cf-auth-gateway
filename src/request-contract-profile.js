const MAX_BODY_BYTES = 65_536;
const TYPES = ['string', 'number', 'integer', 'boolean', 'null'];
export const MAX_QUERY_BYTES = 4096;
const DEFAULT_DENY_HEADERS = ['Next-Action', 'X-Middleware-Subrequest'];
const MEDIA_TYPE = /^[a-z0-9!#$&^_.+-]+\/[a-z0-9!#$&^_.+-]+$/;

function object(value, fields, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${label} must be an object`);
  }
  for (const field of Object.keys(value)) {
    if (!fields.includes(field)) throw new Error(`${label} contains unsupported field: ${field}`);
  }
}

// Shared effective policy for the Worker and the build-time exposure report.
export function effectiveRequestContract(contract = {}) {
  const closeObject = (schema) => ({
    ...schema,
    additionalProperties: schema.additionalProperties ?? false,
    properties: Object.fromEntries(
      Object.entries(schema.properties).map(([name, property]) => [
        name,
        property.type === 'object' ? closeObject(property) : property,
      ]),
    ),
  });
  return {
    ...contract,
    maxBodyBytes: contract.maxBodyBytes ?? 0,
    query: contract.query ?? {},
    denyHeaders: [
      ...new Set(
        [...DEFAULT_DENY_HEADERS, ...(contract.denyHeaders ?? [])].map((name) =>
          name.toLowerCase(),
        ),
      ),
    ].sort(),
    ...(contract.json ? { json: closeObject(contract.json) } : {}),
  };
}

export function validateRequestContract(contract, label) {
  object(
    contract,
    [
      'contentTypes',
      'maxBodyBytes',
      'json',
      'denyHeaders',
      'query',
      'allowOpaqueBody',
      'form',
      'requiredHeaders',
    ],
    label,
  );
  if (contract.query !== undefined) {
    object(contract.query, Object.keys(contract.query ?? {}), `${label}.query`);
    const fields = Object.entries(contract.query);
    if (fields.length > 32) throw new Error(`${label}.query has too many fields`);
    for (const [name, field] of fields) {
      if (
        !/^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$/.test(name) ||
        ['__proto__', 'constructor', 'prototype', '_method'].includes(name.toLowerCase())
      )
        throw new Error(`${label}.query has an invalid field name`);
      object(field, ['maxLength'], `${label}.query.${name}`);
      if (
        !Number.isInteger(field.maxLength) ||
        field.maxLength < 0 ||
        field.maxLength > MAX_QUERY_BYTES
      )
        throw new Error(
          `${label}.query.${name}.maxLength must be between 0 and ${MAX_QUERY_BYTES}`,
        );
    }
  }
  if (contract.denyHeaders !== undefined) {
    if (
      !Array.isArray(contract.denyHeaders) ||
      contract.denyHeaders.length > 32 ||
      contract.denyHeaders.some((name) => typeof name !== 'string' || !/^[a-zA-Z0-9-]+$/.test(name))
    ) {
      throw new Error(`${label}.denyHeaders must contain at most 32 literal header names`);
    }
  }
  if (contract.requiredHeaders !== undefined) {
    object(
      contract.requiredHeaders,
      Object.keys(contract.requiredHeaders ?? {}),
      `${label}.requiredHeaders`,
    );
    const names = Object.keys(contract.requiredHeaders);
    if (
      names.length > 16 ||
      new Set(names.map((n) => n.toLowerCase())).size !== names.length ||
      Object.entries(contract.requiredHeaders).some(
        ([name, value]) =>
          !/^[A-Za-z0-9-]{1,64}$/.test(name) ||
          typeof value !== 'string' ||
          !/^[A-Za-z0-9._~-]{1,128}$/.test(value) ||
          [...DEFAULT_DENY_HEADERS, ...(contract.denyHeaders ?? [])].some(
            (n) => n.toLowerCase() === name.toLowerCase(),
          ),
      )
    )
      throw new Error(
        `${label}.requiredHeaders must contain unique bounded literal names and values not denied by policy`,
      );
  }
  if (contract.maxBodyBytes !== undefined) {
    if (
      !Number.isInteger(contract.maxBodyBytes) ||
      contract.maxBodyBytes < 0 ||
      contract.maxBodyBytes > MAX_BODY_BYTES
    ) {
      throw new Error(`${label}.maxBodyBytes must be between 0 and ${MAX_BODY_BYTES}`);
    }
  }
  if (contract.contentTypes !== undefined) {
    if (
      !Array.isArray(contract.contentTypes) ||
      contract.contentTypes.length === 0 ||
      contract.contentTypes.length > 16 ||
      contract.contentTypes.some((type) => typeof type !== 'string' || !MEDIA_TYPE.test(type))
    ) {
      throw new Error(`${label}.contentTypes must contain literal lowercase media types`);
    }
  }
  if (
    (contract.contentTypes !== undefined || contract.json !== undefined) &&
    contract.maxBodyBytes === undefined
  ) {
    throw new Error(`${label} body validation requires maxBodyBytes`);
  }
  if (contract.form !== undefined) {
    object(contract.form, ['fields', 'required'], `${label}.form`);
    const fields = contract.form.fields;
    object(fields, Object.keys(fields ?? {}), `${label}.form.fields`);
    const names = Object.keys(fields);
    if (
      names.length > 32 ||
      names.some(
        (name) =>
          !/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(name) ||
          ['constructor', 'prototype'].includes(name.toLowerCase()),
      )
    )
      throw new Error(`${label}.form contains invalid field names`);
    for (const [name, field] of Object.entries(fields)) {
      object(field, ['maxLength'], `${label}.form.fields.${name}`);
      if (
        !Number.isInteger(field.maxLength) ||
        field.maxLength < 0 ||
        field.maxLength > MAX_BODY_BYTES
      )
        throw new Error(`${label}.form invalid maxLength`);
    }
    const required = contract.form.required ?? [];
    if (
      !Array.isArray(required) ||
      new Set(required).size !== required.length ||
      required.some((name) => !names.includes(name))
    )
      throw new Error(`${label}.form.required must name unique declared fields`);
    if (
      contract.json ||
      contract.allowOpaqueBody ||
      !(contract.maxBodyBytes > 0) ||
      contract.contentTypes?.length !== 1 ||
      contract.contentTypes[0] !== 'application/x-www-form-urlencoded'
    )
      throw new Error(`${label}.form requires only form content type and positive maxBodyBytes`);
    if (names.some((name) => Object.hasOwn(contract.query ?? {}, name)))
      throw new Error(`${label}.form and query fields must be disjoint`);
  }
  if (contract.allowOpaqueBody !== undefined && typeof contract.allowOpaqueBody !== 'boolean')
    throw new Error(`${label}.allowOpaqueBody must be boolean`);
  if (
    contract.allowOpaqueBody === true &&
    (!(contract.maxBodyBytes > 0) || !contract.contentTypes || contract.json)
  )
    throw new Error(
      `${label}.allowOpaqueBody requires a positive body limit, explicit contentTypes and no JSON schema`,
    );
  if (
    contract.maxBodyBytes > 0 &&
    (!contract.contentTypes ||
      (!contract.json && !contract.form && contract.allowOpaqueBody !== true))
  )
    throw new Error(
      `${label} positive body limit requires contentTypes and a JSON schema or explicit allowOpaqueBody`,
    );
  if (contract.json === undefined) return;
  if (
    !contract.contentTypes ||
    !contract.contentTypes.every(
      (type) => type === 'application/json' || /^application\/[a-z0-9!#$&^_.+-]+\+json$/.test(type),
    ) ||
    contract.maxBodyBytes === 0
  ) {
    throw new Error(`${label}.json requires JSON contentTypes and a positive maxBodyBytes`);
  }
  validateObjectSchema(contract.json, `${label}.json`, 1);
}

// Explicitly declared child objects only; the root plus one child is sufficient
// for browser session proofs, and keeps the pre-auth parser bounded.
function validateObjectSchema(schema, label, depth) {
  object(
    schema,
    [
      'type',
      'required',
      'additionalProperties',
      'properties',
      'nullable',
      'caseInsensitiveProperties',
    ],
    label,
  );
  if (schema.type !== 'object') throw new Error(`${label}.type must be object`);
  if (schema.nullable !== undefined && (depth === 1 || typeof schema.nullable !== 'boolean')) {
    throw new Error(`${label}.nullable is supported only on child properties`);
  }
  if (
    schema.additionalProperties !== undefined &&
    typeof schema.additionalProperties !== 'boolean'
  ) {
    throw new Error(`${label}.additionalProperties must be boolean`);
  }
  if (depth === 2 && schema.additionalProperties === true) {
    throw new Error(`${label} child objects must reject additional properties`);
  }
  object(schema.properties, Object.keys(schema.properties ?? {}), `${label}.properties`);
  const names = Object.keys(schema.properties);
  if (
    schema.caseInsensitiveProperties !== undefined &&
    (depth !== 1 || typeof schema.caseInsensitiveProperties !== 'boolean')
  )
    throw new Error(`${label}.caseInsensitiveProperties is a root-only boolean`);
  if (
    schema.caseInsensitiveProperties &&
    new Set(names.map((name) => name.toLowerCase())).size !== names.length
  )
    throw new Error(`${label} has ambiguous case-insensitive properties`);
  if (
    names.length > 64 ||
    names.some(
      (name) =>
        !/^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$/.test(name) ||
        ['__proto__', 'constructor', 'prototype'].includes(
          schema.caseInsensitiveProperties ? name.toLowerCase() : name,
        ),
    )
  ) {
    throw new Error(`${label}.properties has invalid names or more than 64 fields`);
  }
  if (
    schema.required !== undefined &&
    (!Array.isArray(schema.required) ||
      new Set(schema.required).size !== schema.required.length ||
      schema.required.some((name) => !names.includes(name)))
  ) {
    throw new Error(`${label}.required must name unique declared properties`);
  }
  for (const [name, property] of Object.entries(schema.properties)) {
    const fieldLabel = `${label}.properties.${name}`;
    if (property?.type === 'object') {
      if (depth >= 2) throw new Error(`${fieldLabel}: nested object depth exceeds two`);
      validateObjectSchema(property, fieldLabel, depth + 1);
      continue;
    }
    object(property, ['type', 'maxLength', 'nullable'], fieldLabel);
    if (!TYPES.includes(property.type))
      throw new Error(`${fieldLabel}: unsupported primitive type`);
    if (property.nullable !== undefined && typeof property.nullable !== 'boolean')
      throw new Error(`${fieldLabel}: nullable must be boolean`);
    if (
      property.maxLength !== undefined &&
      (property.type !== 'string' ||
        !Number.isInteger(property.maxLength) ||
        property.maxLength < 0 ||
        property.maxLength > MAX_BODY_BYTES)
    ) {
      throw new Error(
        `${fieldLabel}: maxLength requires a string and an integer between 0 and ${MAX_BODY_BYTES}`,
      );
    }
  }
}
