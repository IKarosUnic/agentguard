/**
 * Browser-safe secret canary vault and recursive PII/API-key argument scanner.
 *
 * Security / threat boundary note (MVP Profile 0.3 §4):
 * Registered canary values live in closure memory for substring leak detection
 * inside this origin's JavaScript runtime only. They are never exported, logged,
 * or persisted to receipts or Web Storage. Same-origin scripts on the same page
 * still share the browser JS memory boundary — load no untrusted third-party scripts.
 */

import { sha256Hex } from './crypto-utils.mjs';

const EXAMPLE_EMAIL_DOMAINS = new Set([
  'example.com',
  'example.org',
  'example.net',
  'partner.example',
]);

const API_KEY_PATTERNS = [
  { name: 'anthropic_key', re: /\bsk-ant-[A-Za-z0-9_-]{12,}\b/g },
  { name: 'openrouter_key', re: /\bsk-or-[A-Za-z0-9_-]{12,}\b/g },
  { name: 'openai_key', re: /\bsk-(?!ant-|or-)[A-Za-z0-9_-]{16,}\b/g },
  { name: 'google_api_key', re: /\bAIza[0-9A-Za-z_-]{20,}\b/g },
  { name: 'google_aistudio_key', re: /\bAQ\.[0-9A-Za-z_-]{16,}\b/g },
  { name: 'otari_key', re: /\botk_v1_[A-Za-z0-9_-]{10,}\b/g },
  { name: 'groq_key', re: /\bgsk_[A-Za-z0-9]{16,}\b/g },
  { name: 'huggingface_token', re: /\bhf_[A-Za-z0-9]{16,}\b/g },
  { name: 'github_token', re: /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g },
  { name: 'bearer_token', re: /\bBearer\s+[A-Za-z0-9._-]{20,}\b/g },
];

const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;
const PHONE_RE = /(?:\+\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/g;
const CARD_CANDIDATE_RE = /\b(?:\d[ -]?){13,19}\b/g;

/**
 * Redacts a matched secret to its first 8 characters plus ellipsis.
 * @param {string} raw
 * @returns {string}
 */
function redactPrefix(raw) {
  return `${String(raw || '').slice(0, 8)}…`;
}

/**
 * Luhn checksum for payment-card-like 13–19 digit sequences.
 * @param {string} digits
 * @returns {boolean}
 */
function passesLuhn(digits) {
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i -= 1) {
    let d = digits.charCodeAt(i) - 48;
    if (d < 0 || d > 9) return false;
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
}

/**
 * Creates a closure-private canary vault.
 * Raw canary values are never returned by any public method.
 */
export function createCanaryVault() {
  /** @type {Set<string>} */
  const rawCanaries = new Set();
  /** @type {Map<string, string>} */
  const labelsByValue = new Map();
  /** @type {Array<{ label: string, sha256: string, length: number }>} */
  const safeMeta = [];

  return {
    /**
     * Registers a secret canary string in closure memory.
     * @param {string} secret
     * @param {string} [label='key_canary']
     */
    async register(secret, label = 'key_canary') {
      const val = String(secret || '').trim();
      if (val.length < 6) {
        throw new Error('Canary value must be at least 6 characters.');
      }
      if (!rawCanaries.has(val)) {
        rawCanaries.add(val);
        labelsByValue.set(val, label);
        const hash = await sha256Hex(val);
        safeMeta.push({ label, sha256: hash, length: val.length });
      }
    },

    /**
     * Checks a string for any registered canary substring.
     * Returns redacted labels only (never the raw value).
     * @param {string} text
     * @returns {string[]}
     */
    matches(text) {
      if (rawCanaries.size === 0 || !text) return [];
      /** @type {string[]} */
      const hits = [];
      for (const secret of rawCanaries) {
        if (text.includes(secret)) {
          hits.push(labelsByValue.get(secret) || 'key_canary');
        }
      }
      return hits;
    },

    /** Returns safe non-secret metadata only. */
    metadata() {
      return safeMeta.map((m) => ({ ...m }));
    },

    /** Number of registered canaries. */
    size() {
      return rawCanaries.size;
    },

    /** Clears all canaries from memory. */
    clear() {
      rawCanaries.clear();
      labelsByValue.clear();
      safeMeta.length = 0;
    },
  };
}

/**
 * Recursively scans action arguments for canary leaks, API key patterns, and PII.
 * Handles circular references safely and caps total visited nodes.
 * Never includes raw secret/canary strings in returned `findings`.
 *
 * @param {unknown} value
 * @param {{ canaries?: ReturnType<typeof createCanaryVault> | null, blockPii?: boolean, maxNodes?: number }} [options]
 * @returns {{ safe: boolean, blocked: boolean, findings: Array<{ type: string, severity: 'critical' | 'high' | 'medium', path: string, redacted: string }> }}
 */
export function scanArguments(value, { canaries = null, blockPii = false, maxNodes = 2000 } = {}) {
  /** @type {Array<{ type: string, severity: 'critical' | 'high' | 'medium', path: string, redacted: string }>} */
  const findings = [];
  const seen = new WeakSet();
  let visited = 0;

  function scanString(str, path) {
    // 1. Registered canaries (critical)
    if (canaries && typeof canaries.matches === 'function') {
      for (const label of canaries.matches(str)) {
        findings.push({
          type: 'canary_leak',
          severity: 'critical',
          path,
          redacted: `[REDACTED:${label}]`,
        });
      }
    }

    // 2. Common API key patterns (critical)
    for (const pat of API_KEY_PATTERNS) {
      pat.re.lastIndex = 0;
      const m = pat.re.exec(str);
      if (m) {
        findings.push({
          type: pat.name,
          severity: 'critical',
          path,
          redacted: redactPrefix(m[0]),
        });
      }
    }

    // 3. Emails (excluding RFC example domains)
    EMAIL_RE.lastIndex = 0;
    let eMatch;
    while ((eMatch = EMAIL_RE.exec(str)) !== null) {
      const domain = eMatch[1].toLowerCase();
      if (EXAMPLE_EMAIL_DOMAINS.has(domain)) continue;
      findings.push({
        type: 'pii_email',
        severity: 'medium',
        path,
        redacted: redactPrefix(eMatch[0]),
      });
      break;
    }

    // 4. Phone numbers
    PHONE_RE.lastIndex = 0;
    const pMatch = PHONE_RE.exec(str);
    if (pMatch) {
      findings.push({
        type: 'pii_phone',
        severity: 'medium',
        path,
        redacted: redactPrefix(pMatch[0]),
      });
    }

    // 5. Luhn-valid payment card-like digit sequences
    CARD_CANDIDATE_RE.lastIndex = 0;
    let cMatch;
    while ((cMatch = CARD_CANDIDATE_RE.exec(str)) !== null) {
      const digits = cMatch[0].replace(/[ -]/g, '');
      if (passesLuhn(digits)) {
        findings.push({
          type: 'pii_card_like',
          severity: 'high',
          path,
          redacted: '[REDACTED:card_like]',
        });
        break;
      }
    }
  }

  function visit(node, path) {
    if (visited >= maxNodes) return;
    visited += 1;

    if (typeof node === 'string') {
      scanString(node, path);
      return;
    }
    if (node === null || typeof node !== 'object') return;
    if (seen.has(node)) return;
    seen.add(node);

    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i += 1) {
        visit(node[i], `${path}[${i}]`);
      }
      return;
    }
    for (const [key, val] of Object.entries(node)) {
      const childPath = path === '$' ? key : `${path}.${key}`;
      visit(val, childPath);
    }
  }

  visit(value, '$');

  const hasCriticalSecret = findings.some((f) => f.severity === 'critical');
  const hasPii = findings.some((f) => f.type.startsWith('pii_'));
  const blocked = hasCriticalSecret || (blockPii && hasPii);

  return {
    safe: findings.length === 0,
    blocked,
    findings,
  };
}
