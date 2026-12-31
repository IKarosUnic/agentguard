/**
 * Deterministic canonical JSON serialization, Web Crypto SHA-256 hashing,
 * and bounded pure-JS unified line diffing.
 *
 * Browser-safe: uses zero Node.js built-in imports.
 */

const textEncoder = new TextEncoder();

/**
 * Recursively produces a canonical copy of a JSON-compatible value with sorted object keys.
 * Preserves array order, omits undefined object properties, and rejects non-finite numbers
 * and unsupported types (BigInt, functions, symbols).
 *
 * @param {unknown} value
 * @param {WeakSet<object>} [seen]
 * @returns {unknown}
 */
export function canonicalizeJson(value, seen = new WeakSet()) {
  if (value === null) {
    return null;
  }

  const type = typeof value;
  if (type === 'string' || type === 'boolean') {
    return value;
  }
  if (type === 'number') {
    if (!Number.isFinite(value)) {
      throw new TypeError(`Cannot canonicalize non-finite number: ${String(value)}`);
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (type === 'undefined') {
    return undefined;
  }
  if (type === 'bigint' || type === 'symbol' || type === 'function') {
    throw new TypeError(`Cannot canonicalize value of type: ${type}`);
  }

  if (typeof value === 'object') {
    if (seen.has(value)) {
      throw new TypeError('Cannot canonicalize circular structure');
    }
    seen.add(value);
    try {
      if (Array.isArray(value)) {
        return value.map((item) => {
          const normalized = canonicalizeJson(item, seen);
          return normalized === undefined ? null : normalized;
        });
      }
      if (typeof /** @type {{ toJSON?: unknown }} */ (value).toJSON === 'function') {
        return canonicalizeJson(/** @type {{ toJSON: () => unknown }} */ (value).toJSON(), seen);
      }
      /** @type {Record<string, unknown>} */
      const sorted = {};
      const keys = Object.keys(value).sort();
      for (const key of keys) {
        const entry = canonicalizeJson(/** @type {Record<string, unknown>} */ (value)[key], seen);
        if (entry !== undefined) {
          sorted[key] = entry;
        }
      }
      return sorted;
    } finally {
      seen.delete(value);
    }
  }

  throw new TypeError(`Unsupported value type: ${type}`);
}

/**
 * Serializes a value into compact, deterministic UTF-8 JSON.
 *
 * @param {unknown} value
 * @returns {string}
 */
export function canonicalStringify(value) {
  const canonical = canonicalizeJson(value);
  return JSON.stringify(canonical === undefined ? null : canonical);
}

/**
 * Computes a lowercase SHA-256 hex digest using Web Crypto (`globalThis.crypto.subtle`).
 * Accepts a string (UTF-8 encoded), Uint8Array, or ArrayBuffer.
 *
 * @param {string | Uint8Array | ArrayBuffer} input
 * @returns {Promise<string>}
 */
export async function sha256Hex(input) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto API (globalThis.crypto.subtle) is unavailable in this environment.');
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
    throw new TypeError('sha256Hex expects a string, Uint8Array, or ArrayBuffer');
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
 * Normalizes CRLF/CR line endings to LF and splits into lines.
 * @param {string} text
 * @returns {string[]}
 */
function splitLines(text) {
  if (!text) return [];
  return String(text).replace(/\r\n?/g, '\n').split('\n');
}

/**
 * Produces a compact unified-style line diff between two strings.
 * Returns "" when texts are identical.
 * Uses a matrix-size guard so very large inputs produce a bounded summary hunk instead of hanging.
 *
 * @param {string} oldText
 * @param {string} newText
 * @param {number} [contextLines=2]
 * @returns {string}
 */
export function unifiedLineDiff(oldText, newText, contextLines = 2) {
  const a = splitLines(oldText);
  const b = splitLines(newText);

  if (a.length === b.length && a.every((line, idx) => line === b[idx])) {
    return '';
  }

  // Bound DP work for very large files
  const maxMatrixCells = 400_000;
  if (a.length * b.length > maxMatrixCells) {
    const sampleOld = a.slice(0, 8).map((l) => `-${l}`);
    const sampleNew = b.slice(0, 8).map((l) => `+${l}`);
    return [
      `@@ -1,${a.length} +1,${b.length} @@ (bounded summary: input too large for full LCS)`,
      ...sampleOld,
      a.length > 8 ? `-... (${a.length - 8} more line(s))` : '',
      ...sampleNew,
      b.length > 8 ? `+... (${b.length - 8} more line(s))` : '',
    ]
      .filter((l) => l !== '')
      .join('\n');
  }

  // Compute LCS table bottom-up
  const m = a.length;
  const n = b.length;
  const width = n + 1;
  const dp = new Uint32Array((m + 1) * width);

  for (let i = m - 1; i >= 0; i -= 1) {
    const rowOffset = i * width;
    const nextRowOffset = (i + 1) * width;
    for (let j = n - 1; j >= 0; j -= 1) {
      if (a[i] === b[j]) {
        dp[rowOffset + j] = dp[nextRowOffset + j + 1] + 1;
      } else {
        const down = dp[nextRowOffset + j];
        const right = dp[rowOffset + j + 1];
        dp[rowOffset + j] = down >= right ? down : right;
      }
    }
  }

  /** @type {Array<{ type: ' ' | '-' | '+', text: string, oldLine: number, newLine: number }>} */
  const ops = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      ops.push({ type: ' ', text: a[i], oldLine: i + 1, newLine: j + 1 });
      i += 1;
      j += 1;
    } else if (dp[(i + 1) * width + j] >= dp[i * width + (j + 1)]) {
      ops.push({ type: '-', text: a[i], oldLine: i + 1, newLine: j + 1 });
      i += 1;
    } else {
      ops.push({ type: '+', text: b[j], oldLine: i + 1, newLine: j + 1 });
      j += 1;
    }
  }
  while (i < m) {
    ops.push({ type: '-', text: a[i], oldLine: i + 1, newLine: j + 1 });
    i += 1;
  }
  while (j < n) {
    ops.push({ type: '+', text: b[j], oldLine: i + 1, newLine: j + 1 });
    j += 1;
  }

  // Group changed indices into hunks with contextLines padding
  const ctx = Math.max(0, Number.isFinite(contextLines) ? Math.floor(contextLines) : 2);
  /** @type {Array<[number, number]>} */
  const ranges = [];
  for (let idx = 0; idx < ops.length; idx += 1) {
    if (ops[idx].type === ' ') continue;
    const start = Math.max(0, idx - ctx);
    const end = Math.min(ops.length - 1, idx + ctx);
    if (ranges.length > 0 && start <= ranges[ranges.length - 1][1] + 1) {
      ranges[ranges.length - 1][1] = Math.max(ranges[ranges.length - 1][1], end);
    } else {
      ranges.push([start, end]);
    }
  }

  /** @type {string[]} */
  const lines = [];
  for (const [start, end] of ranges) {
    const slice = ops.slice(start, end + 1);
    const oldStart = slice[0].oldLine;
    const newStart = slice[0].newLine;
    const oldCount = slice.filter((o) => o.type !== '+').length;
    const newCount = slice.filter((o) => o.type !== '-').length;
    lines.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    for (const op of slice) {
      lines.push(`${op.type}${op.text}`);
    }
  }

  return lines.join('\n');
}
