/**
 * Public standalone browser-safe entry point for agentguard-shield.
 * Zero Node.js imports, zero hard runtime dependency on agentguard-core.
 */

export const VERSION = '0.1.0';

export { createAgentGuardShield, wrapSiteActions, createShieldedRegistrar, checkBridgeCaller } from './shield.mjs';
export { validateSchema } from './schema-validator.mjs';
export { createCanaryVault, scanArguments } from './pii-canary.mjs';
export { createReceiptStore } from './receipts.mjs';
export { preflightPeerCheck } from './preflight.mjs';
export { sha256Hex, canonicalStringify } from './crypto-utils.mjs';
export { runDefensiveChaosReplay } from './chaos-replay.mjs';
