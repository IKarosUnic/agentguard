/**
 * Pure-JS, CSP-safe JSON Schema subset validator.
 * Zero Node.js imports, zero eval/Function, bounded recursion depth.
 */

import { canonicalStringify } from './crypto-utils.mjs';

const MAX_PATTERN_INPUT_LEN = 4096;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const DATE_RE = /^\d{4}-\d{2}-\d{2}$/;
const DATE_TIME_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})$/;

/**
 * Checks whether a runtime value matches a single JSON Schema primitive type.
 * @param {unknown} value
 * @param {string} expected
 * @returns {boolean}
 */
function matchesType(value, expected) {
  if (expected === 'null') return value === null;
  if (expected === 'boolean') return typeof value === 'boolean';
  if (expected === 'string') return typeof value === 'string';
  if (expected === 'number') return typeof value === 'number' && Number.isFinite(value);
  if (expected === 'integer') return typeof value === 'number' && Number.isInteger(value);
  if (expected === 'array') return Array.isArray(value);
  if (expected === 'object') return typeof value === 'object' && value !== null && !Array.isArray(value);
  return true;
}

/**
 * Checks basic JSON Schema string formats.
 * @param {string} value
 * @param {string} format
 * @returns {boolean}
 */
function matchesFormat(value, format) {
  if (format === 'email') return EMAIL_RE.test(value);
  if (format === 'date') {
    if (!DATE_RE.test(value)) return false;
    const d = new Date(`${value}T00:00:00Z`);
    return !Number.isNaN(d.getTime()) && d.toISOString().startsWith(value);
  }
  if (format === 'date-time') {
    return DATE_TIME_RE.test(value) && !Number.isNaN(Date.parse(value));
  }
  if (format === 'uri') {
    try {
      const u = new URL(value);
      return Boolean(u.protocol);
    } catch {
      return false;
    }
  }
  return true;
}

/**
 * Validates `data` against a JSON Schema subset with bounded recursion depth.
 *
 * @param {object | null | undefined} schema
 * @param {unknown} data
 * @param {{ maxDepth?: number }} [options]
 * @returns {{ valid: boolean, errors: Array<{ path: string, message: string }> }}
 */
export function validateSchema(schema, data, { maxDepth = 16 } = {}) {
  /** @type {Array<{ path: string, message: string }>} */
  const errors = [];

  if (!schema || typeof schema !== 'object') {
    return { valid: true, errors };
  }

  function visit(nodeSchema, value, path, depth) {
    if (!nodeSchema || typeof nodeSchema !== 'object') return;
    if (depth > maxDepth) {
      errors.push({ path, message: `Schema validation exceeded maximum depth (${maxDepth}).` });
      return;
    }

    // const
    if (Object.hasOwn(nodeSchema, 'const')) {
      if (canonicalStringify(value) !== canonicalStringify(nodeSchema.const)) {
        errors.push({ path, message: `Expected constant value ${JSON.stringify(nodeSchema.const)}.` });
        return;
      }
    }

    // enum
    if (Array.isArray(nodeSchema.enum)) {
      const target = canonicalStringify(value);
      const found = nodeSchema.enum.some((entry) => canonicalStringify(entry) === target);
      if (!found) {
        errors.push({ path, message: `Value must be one of the allowed enum entries.` });
        return;
      }
    }

    // type (string or array of strings)
    if (nodeSchema.type !== undefined) {
      const allowed = Array.isArray(nodeSchema.type) ? nodeSchema.type : [nodeSchema.type];
      if (!allowed.some((t) => matchesType(value, String(t)))) {
        errors.push({ path, message: `Expected type ${allowed.join(' | ')}.` });
        return;
      }
    }

    // Numeric checks
    if (typeof value === 'number') {
      if (typeof nodeSchema.minimum === 'number' && value < nodeSchema.minimum) {
        errors.push({ path, message: `Value must be >= ${nodeSchema.minimum}.` });
      }
      if (typeof nodeSchema.maximum === 'number' && value > nodeSchema.maximum) {
        errors.push({ path, message: `Value must be <= ${nodeSchema.maximum}.` });
      }
      if (typeof nodeSchema.exclusiveMinimum === 'number' && value <= nodeSchema.exclusiveMinimum) {
        errors.push({ path, message: `Value must be > ${nodeSchema.exclusiveMinimum}.` });
      }
      if (typeof nodeSchema.exclusiveMaximum === 'number' && value >= nodeSchema.exclusiveMaximum) {
        errors.push({ path, message: `Value must be < ${nodeSchema.exclusiveMaximum}.` });
      }
    }

    // String checks
    if (typeof value === 'string') {
      if (typeof nodeSchema.minLength === 'number' && value.length < nodeSchema.minLength) {
        errors.push({ path, message: `String length must be >= ${nodeSchema.minLength}.` });
      }
      if (typeof nodeSchema.maxLength === 'number' && value.length > nodeSchema.maxLength) {
        errors.push({ path, message: `String length must be <= ${nodeSchema.maxLength}.` });
      }
      if (typeof nodeSchema.pattern === 'string') {
        if (value.length > MAX_PATTERN_INPUT_LEN) {
          errors.push({ path, message: `String exceeds pattern check limit (${MAX_PATTERN_INPUT_LEN} chars).` });
        } else {
          try {
            const re = new RegExp(nodeSchema.pattern);
            if (!re.test(value)) {
              errors.push({ path, message: `String does not match pattern ${nodeSchema.pattern}.` });
            }
          } catch {
            errors.push({ path, message: `Schema pattern is unsupported or invalid.` });
          }
        }
      }
      if (typeof nodeSchema.format === 'string' && !matchesFormat(value, nodeSchema.format)) {
        errors.push({ path, message: `String does not match format "${nodeSchema.format}".` });
      }
    }

    // Array checks
    if (Array.isArray(value)) {
      if (typeof nodeSchema.minItems === 'number' && value.length < nodeSchema.minItems) {
        errors.push({ path, message: `Array must have at least ${nodeSchema.minItems} item(s).` });
      }
      if (typeof nodeSchema.maxItems === 'number' && value.length > nodeSchema.maxItems) {
        errors.push({ path, message: `Array must have at most ${nodeSchema.maxItems} item(s).` });
      }
      if (nodeSchema.uniqueItems === true) {
        const seen = new Set();
        for (const item of value) {
          const key = canonicalStringify(item);
          if (seen.has(key)) {
            errors.push({ path, message: 'Array items must be unique.' });
            break;
          }
          seen.add(key);
        }
      }
      if (nodeSchema.items && typeof nodeSchema.items === 'object') {
        for (let i = 0; i < value.length; i += 1) {
          visit(nodeSchema.items, value[i], `${path}[${i}]`, depth + 1);
        }
      }
    }

    // Object checks
    if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
      const obj = /** @type {Record<string, unknown>} */ (value);
      const props =
        nodeSchema.properties && typeof nodeSchema.properties === 'object'
          ? /** @type {Record<string, object>} */ (nodeSchema.properties)
          : {};

      if (Array.isArray(nodeSchema.required)) {
        for (const reqKey of nodeSchema.required) {
          if (!Object.hasOwn(obj, reqKey) || obj[reqKey] === undefined) {
            errors.push({
              path: path === '$' ? String(reqKey) : `${path}.${String(reqKey)}`,
              message: `Missing required property "${String(reqKey)}".`,
            });
          }
        }
      }

      for (const [key, val] of Object.entries(obj)) {
        if (val === undefined) continue;
        const childPath = path === '$' ? key : `${path}.${key}`;
        if (Object.hasOwn(props, key)) {
          visit(props[key], val, childPath, depth + 1);
        } else if (nodeSchema.additionalProperties === false) {
          errors.push({ path: childPath, message: `Additional property "${key}" is not allowed.` });
        } else if (nodeSchema.additionalProperties && typeof nodeSchema.additionalProperties === 'object') {
          visit(nodeSchema.additionalProperties, val, childPath, depth + 1);
        }
      }
    }
  }

  visit(schema, data, '$', 0);
  return { valid: errors.length === 0, errors };
}
