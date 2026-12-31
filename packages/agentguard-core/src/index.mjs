/**
 * Public browser-safe entry point for @agentguard/core.
 * Contains zero Node.js built-in imports.
 */

export const VERSION = '0.1.0';

export { canonicalizeJson, canonicalStringify, sha256Hex, unifiedLineDiff } from './canonical.mjs';
export { auditBundle } from './rules.mjs';
export { createPinSnapshot, diffPinSnapshot } from './pinning.mjs';
export { buildHardeningPack } from './hardening.mjs';
export {
  isEd25519Supported,
  generateSigningKeyPair,
  buildSignablePayload,
  signBundle,
  verifyBundleSignature,
} from './signatures.mjs';
export { toSarif } from './sarif.mjs';
export { buildRegressionTestFile } from './regression-tests.mjs';
