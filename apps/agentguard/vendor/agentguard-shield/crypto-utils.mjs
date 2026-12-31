/**
 * Lightweight Web Crypto and canonical JSON fallbacks for standalone browser drop-in use.
 * Zero Node.js imports, zero eval/Function.
 */

const textEncoder = new TextEncoder();

/**
 * Recursively sorts object keys for deterministic serialization.
 * Handles circular references gracefully by substituting "[Circular]".
 *
 * @param {unknown} value
 * @param {WeakSet<object>} [seen]
 * @returns {unknown}
 */
export function canonicalizeJson(value, seen = new WeakSet()) {
  if (value === null || value === undefined) return value;
  const type = typeof value;
  if (type === 'string' || type === 'boolean') return value;
  if (type === 'number') return Number.isFinite(value) ? (Object.is(value, -0) ? 0 : value) : null;
  if (type !== 'object') return String(value);

  if (seen.has(value)) return '[Circular]';
  seen.add(value);
  try {
    if (Array.isArray(value)) {
      return value.map((item) => {
        const normalized = canonicalizeJson(item, seen);
        return normalized === undefined ? null : normalized;
      });
    }
    /** @type {Record<string, unknown>} */
    const out = {};
    for (const key of Object.keys(value).sort()) {
      const entry = canonicalizeJson(/** @type {Record<string, unknown>} */ (value)[key], seen);
      if (entry !== undefined) out[key] = entry;
    }
    return out;
  } finally {
    seen.delete(value);
  }
}

/**
 * Produces compact deterministic JSON string.
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalStringify(value) {
  const c = canonicalizeJson(value);
  return JSON.stringify(c === undefined ? null : c);
}

/**
 * Computes lowercase SHA-256 hex digest using Web Crypto (`globalThis.crypto.subtle`).
 * @param {string | Uint8Array | ArrayBuffer} input
 * @returns {Promise<string>}
 */
export async function sha256Hex(input) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto API (globalThis.crypto.subtle) is unavailable.');
  }
  /** @type {Uint8Array} */
  let bytes;
  if (typeof input === 'string') {
    bytes = textEncoder.encode(input);
  } else if (input instanceof Uint8Array) {
    bytes = input;
  } else if (input instanceof ArrayBuffer) {
    bytes = new Uint8Array(input);
  } else {
    throw new TypeError('sha256Hex expects a string, Uint8Array, or ArrayBuffer.');
  }
  const digest = await subtle.digest('SHA-256', bytes);
  const view = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < view.length; i += 1) {
    hex += view[i].toString(16).padStart(2, '0');
  }
  return hex;
}

/**
 * Generates a short random identifier using `globalThis.crypto.getRandomValues`.
 * @param {string} [prefix='ag']
 * @returns {string}
 */
export function randomId(prefix = 'ag') {
  const bytes = new Uint8Array(8);
  globalThis.crypto.getRandomValues(bytes);
  let hex = '';
  for (let i = 0; i < bytes.length; i += 1) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return `${prefix}_${hex}`;
}
