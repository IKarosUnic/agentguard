/**
 * Web Crypto Ed25519 publisher manifest signing & fail-closed verification.
 *
 * Browser-safe: zero Node.js built-in imports, zero eval/Function.
 */

import { canonicalStringify, sha256Hex } from './canonical.mjs';
import { normalizeRelativePath } from './bundle.mjs';

const textEncoder = new TextEncoder();

const CORE_SIGNED_ARTIFACTS = [
  'agent-manifest.json',
  'links.json',
  'bridge/bridge-actions.js',
];

const HEX_64_RE = /^[a-f0-9]{64}$/i;
const HEX_16_RE = /^[a-f0-9]{16}$/i;

/**
 * Encodes a Uint8Array as unpadded base64url (pure JS, no Buffer).
 * @param {Uint8Array} bytes
 * @returns {string}
 */
function bytesToBase64Url(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}

/**
 * Decodes an unpadded base64url string into a Uint8Array (pure JS, no Buffer).
 * @param {string} b64url
 * @returns {Uint8Array}
 */
function base64UrlToBytes(b64url) {
  const normalized = String(b64url || '').replaceAll('-', '+').replaceAll('_', '/');
  const padLen = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + '='.repeat(padLen);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/**
 * Normalizes a Map or Record of artifacts to POSIX relative paths.
 * @param {Map<string, string> | Record<string, string>} artifacts
 * @returns {Map<string, string>}
 */
function toArtifactMap(artifacts) {
  /** @type {Map<string, string>} */
  const map = new Map();
  if (artifacts instanceof Map) {
    for (const [k, v] of artifacts.entries()) {
      map.set(normalizeRelativePath(k), String(v ?? ''));
    }
  } else if (artifacts && typeof artifacts === 'object') {
    for (const [k, v] of Object.entries(artifacts)) {
      map.set(normalizeRelativePath(k), String(v ?? ''));
    }
  }
  return map;
}

/**
 * Probes whether the current JS runtime supports Web Crypto Ed25519 sign/verify.
 * Catches unsupported environments cleanly without throwing.
 *
 * @returns {Promise<boolean>}
 */
export async function isEd25519Supported() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle || typeof subtle.generateKey !== 'function') {
    return false;
  }
  try {
    const keyPair = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
    return Boolean(keyPair?.publicKey && keyPair?.privateKey);
  } catch {
    return false;
  }
}

/**
 * Computes the deterministic 16-hex-char keyId from a public Ed25519 JWK.
 * @param {{ kty: string, crv: string, x: string }} publicKeyJwk
 * @returns {Promise<string>}
 */
async function computeKeyId(publicKeyJwk) {
  const clean = {
    crv: publicKeyJwk.crv,
    kty: publicKeyJwk.kty,
    x: publicKeyJwk.x,
  };
  const digest = await sha256Hex(canonicalStringify(clean));
  return digest.slice(0, 16);
}

/**
 * Generates an extractable Ed25519 signing key pair via Web Crypto.
 * Never persists the private key; callers must protect `privateKeyJwk`.
 *
 * @returns {Promise<{ publicKeyJwk: { kty: string, crv: string, x: string }, privateKeyJwk: JsonWebKey, keyId: string }>}
 */
export async function generateSigningKeyPair() {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto API (globalThis.crypto.subtle) is unavailable in this environment.');
  }
  if (!(await isEd25519Supported())) {
    throw new Error('Web Crypto Ed25519 is not supported in this runtime.');
  }

  const pair = await subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const rawPub = await subtle.exportKey('jwk', pair.publicKey);
  const privateKeyJwk = await subtle.exportKey('jwk', pair.privateKey);
  const publicKeyJwk = {
    kty: String(rawPub.kty),
    crv: String(rawPub.crv),
    x: String(rawPub.x),
  };
  const keyId = await computeKeyId(publicKeyJwk);
  return { publicKeyJwk, privateKeyJwk, keyId };
}

/**
 * Builds the canonical signable payload over core public artifacts:
 *   - agent-manifest.json
 *   - <networkName>.network.json (or networks referenced in agent-manifest.json)
 *   - links.json (if present)
 *   - bridge/bridge-actions.js (if present)
 *
 * @param {{
 *   networkUrl?: string,
 *   origin?: string,
 *   networkName?: string,
 *   artifacts: Map<string, string> | Record<string, string>,
 *   version?: string,
 *   issuedAt?: string
 * }} input
 * @returns {Promise<{ schemaVersion: 1, algorithm: 'Ed25519', version: string, issuedAt: string, origin: string, networkName: string, networkUrl?: string, bundleDigest: string, artifacts: Record<string, string> }>}
 */
export async function buildSignablePayload({
  networkUrl = '',
  origin = '',
  networkName = '',
  artifacts,
  version = '1.0.0',
  issuedAt = new Date().toISOString(),
}) {
  const map = toArtifactMap(artifacts);
  /** @type {Set<string>} */
  const candidates = new Set(CORE_SIGNED_ARTIFACTS);

  let resolvedNetworkName = String(networkName || '').trim();
  if (map.has('agent-manifest.json')) {
    try {
      const manifest = JSON.parse(map.get('agent-manifest.json') ?? '');
      const nets = Array.isArray(manifest?.networks) ? manifest.networks : [];
      if (!resolvedNetworkName && typeof nets[0]?.name === 'string') {
        resolvedNetworkName = nets[0].name;
      }
      for (const net of nets) {
        if (typeof net?.hocon === 'string') {
          const rel = normalizeRelativePath(net.hocon);
          if (rel.endsWith('.json')) candidates.add(rel);
        }
      }
    } catch {
      // Keep base candidates if manifest JSON is malformed
    }
  }

  if (resolvedNetworkName) {
    candidates.add(`${resolvedNetworkName}.network.json`);
  }

  const selectedPaths = [...candidates].filter((p) => map.has(p)).sort();
  /** @type {Record<string, string>} */
  const artifactHashes = {};
  for (const rel of selectedPaths) {
    artifactHashes[rel] = await sha256Hex(map.get(rel) ?? '');
  }

  const bundleDigest = await sha256Hex(canonicalStringify(artifactHashes));
  /** @type {any} */
  const payload = {
    schemaVersion: 1,
    algorithm: 'Ed25519',
    version: String(version || '1.0.0'),
    issuedAt: String(issuedAt),
    origin: String(origin || ''),
    networkName: resolvedNetworkName,
    bundleDigest,
    artifacts: artifactHashes,
  };
  if (networkUrl) {
    payload.networkUrl = String(networkUrl);
  }
  return payload;
}

/**
 * Signs a canonical bundle payload using an Ed25519 private JWK and emits `agentguard-signature.json`.
 *
 * @param {{
 *   privateKeyJwk: JsonWebKey,
 *   publicKeyJwk?: { kty: string, crv: string, x: string },
 *   networkUrl?: string,
 *   origin?: string,
 *   networkName?: string,
 *   artifacts: Map<string, string> | Record<string, string>,
 *   version?: string,
 *   issuedAt?: string
 * }} input
 * @returns {Promise<object>}
 */
export async function signBundle({
  privateKeyJwk,
  publicKeyJwk,
  networkUrl = '',
  origin = '',
  networkName = '',
  artifacts,
  version = '1.0.0',
  issuedAt = new Date().toISOString(),
}) {
  if (!(await isEd25519Supported())) {
    throw new Error('Web Crypto Ed25519 is not supported in this runtime.');
  }
  if (!privateKeyJwk || typeof privateKeyJwk !== 'object') {
    throw new TypeError('signBundle requires a valid privateKeyJwk object.');
  }

  const rawPub = publicKeyJwk || privateKeyJwk;
  if (rawPub.kty !== 'OKP' || rawPub.crv !== 'Ed25519' || typeof rawPub.x !== 'string') {
    throw new TypeError('Ed25519 publicKeyJwk must have kty="OKP", crv="Ed25519", and string x.');
  }
  const cleanPub = { kty: 'OKP', crv: 'Ed25519', x: rawPub.x };
  const keyId = await computeKeyId(cleanPub);

  const payload = await buildSignablePayload({
    networkUrl,
    origin,
    networkName,
    artifacts,
    version,
    issuedAt,
  });

  /** @type {Record<string, unknown>} */
  const signable = {
    ...payload,
    keyId,
    publicKeyJwk: cleanPub,
  };

  const subtle = globalThis.crypto.subtle;
  const privKey = await subtle.importKey('jwk', privateKeyJwk, { name: 'Ed25519' }, false, ['sign']);
  const bytes = textEncoder.encode(canonicalStringify(signable));
  const sigBuffer = await subtle.sign({ name: 'Ed25519' }, privKey, bytes);
  const signature = bytesToBase64Url(new Uint8Array(sigBuffer));

  return {
    schemaVersion: signable.schemaVersion,
    algorithm: signable.algorithm,
    keyId,
    publicKeyJwk: cleanPub,
    issuedAt: signable.issuedAt,
    version: signable.version,
    origin: signable.origin,
    networkName: signable.networkName,
    ...(networkUrl ? { networkUrl: signable.networkUrl } : {}),
    bundleDigest: signable.bundleDigest,
    artifacts: signable.artifacts,
    signature,
  };
}

/**
 * Fail-closed verification of `agentguard-signature.json` against a site bundle.
 * Never throws; always returns a structured verdict object.
 *
 * @param {{
 *   signatureDoc: object | string | null | undefined,
 *   artifacts: Map<string, string> | Record<string, string>,
 *   expectedOrigin?: string | null,
 *   expectedNetworkName?: string | null,
 *   trustedKeyIds?: string[] | Set<string> | null,
 *   _forceUnsupported?: boolean
 * }} input
 * @returns {Promise<{
 *   status: 'valid' | 'unsigned' | 'invalid_signature' | 'tampered_artifact' | 'origin_mismatch' | 'network_mismatch' | 'key_rotated' | 'malformed' | 'unsupported_runtime',
 *   valid: boolean,
 *   signatureValid: boolean,
 *   tamperedFiles: string[],
 *   missingFiles: string[],
 *   extraSignedFiles: string[],
 *   keyId: string | null,
 *   trustedKeyMatch: boolean | null,
 *   origin: string | null,
 *   networkName: string | null,
 *   version: string | null,
 *   issuedAt: string | null,
 *   bundleDigest: string | null,
 *   reason: string
 * }>}
 */
export async function verifyBundleSignature({
  signatureDoc,
  artifacts,
  expectedOrigin = null,
  expectedNetworkName = null,
  trustedKeyIds = null,
  _forceUnsupported = false,
}) {
  const base = {
    status: /** @type {const} */ ('unsigned'),
    valid: false,
    signatureValid: false,
    tamperedFiles: [],
    missingFiles: [],
    extraSignedFiles: [],
    keyId: null,
    trustedKeyMatch: null,
    origin: null,
    networkName: null,
    version: null,
    issuedAt: null,
    bundleDigest: null,
    reason: 'No agentguard-signature.json present.',
  };

  if (signatureDoc === null || signatureDoc === undefined || signatureDoc === '') {
    return base;
  }

  let doc = signatureDoc;
  if (typeof doc === 'string') {
    try {
      doc = JSON.parse(doc);
    } catch {
      return { ...base, status: 'malformed', reason: 'Signature file is not valid JSON.' };
    }
  }

  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) {
    return { ...base, status: 'malformed', reason: 'Signature document must be a JSON object.' };
  }

  const d = /** @type {Record<string, any>} */ (doc);
  const meta = {
    keyId: typeof d.keyId === 'string' ? d.keyId : null,
    origin: typeof d.origin === 'string' ? d.origin : null,
    networkName: typeof d.networkName === 'string' ? d.networkName : null,
    version: typeof d.version === 'string' ? d.version : null,
    issuedAt: typeof d.issuedAt === 'string' ? d.issuedAt : null,
    bundleDigest: typeof d.bundleDigest === 'string' ? d.bundleDigest : null,
  };

  // Schema & required fields check
  if (
    d.schemaVersion !== 1 ||
    d.algorithm !== 'Ed25519' ||
    typeof d.keyId !== 'string' ||
    !HEX_16_RE.test(d.keyId) ||
    !d.publicKeyJwk ||
    typeof d.publicKeyJwk !== 'object' ||
    d.publicKeyJwk.kty !== 'OKP' ||
    d.publicKeyJwk.crv !== 'Ed25519' ||
    typeof d.publicKeyJwk.x !== 'string' ||
    typeof d.signature !== 'string' ||
    !d.signature ||
    !d.artifacts ||
    typeof d.artifacts !== 'object' ||
    Array.isArray(d.artifacts) ||
    typeof d.bundleDigest !== 'string' ||
    !HEX_64_RE.test(d.bundleDigest)
  ) {
    return { ...base, ...meta, status: 'malformed', reason: 'Signature document is missing required Ed25519 fields or has invalid format.' };
  }

  // Verify keyId matches publicKeyJwk
  let expectedKeyId;
  try {
    expectedKeyId = await computeKeyId(d.publicKeyJwk);
  } catch {
    return { ...base, ...meta, status: 'malformed', reason: 'Unable to compute keyId from publicKeyJwk.' };
  }
  if (expectedKeyId !== d.keyId) {
    return { ...base, ...meta, status: 'malformed', reason: `keyId mismatch (declared ${d.keyId}, derived ${expectedKeyId}).` };
  }

  if (_forceUnsupported || !(await isEd25519Supported())) {
    return {
      ...base,
      ...meta,
      status: 'unsupported_runtime',
      reason: 'Web Crypto Ed25519 is not supported by this browser/runtime; signature could not be cryptographically verified.',
    };
  }

  // Build unsigned payload matching signBundle()
  const { signature, ...unsignedFields } = d;
  const cleanPub = { kty: 'OKP', crv: 'Ed25519', x: d.publicKeyJwk.x };
  const signable = { ...unsignedFields, publicKeyJwk: cleanPub };

  let sigValid = false;
  try {
    const subtle = globalThis.crypto.subtle;
    const pubKey = await subtle.importKey('jwk', cleanPub, { name: 'Ed25519' }, false, ['verify']);
    const sigBytes = base64UrlToBytes(signature);
    const payloadBytes = textEncoder.encode(canonicalStringify(signable));
    sigValid = await subtle.verify({ name: 'Ed25519' }, pubKey, sigBytes, payloadBytes);
  } catch {
    return { ...base, ...meta, status: 'invalid_signature', signatureValid: false, reason: 'Failed to decode or verify Ed25519 signature bytes.' };
  }

  if (!sigValid) {
    return {
      ...base,
      ...meta,
      status: 'invalid_signature',
      signatureValid: false,
      reason: 'Ed25519 cryptographic signature verification failed.',
    };
  }

  // Verify signed bundleDigest and per-artifact SHA-256 hashes
  const map = toArtifactMap(artifacts);
  /** @type {string[]} */
  const tamperedFiles = [];
  /** @type {string[]} */
  const missingFiles = [];
  /** @type {string[]} */
  const extraSignedFiles = [];

  const signedEntries = Object.entries(d.artifacts).sort(([a], [b]) => a.localeCompare(b));
  /** @type {Record<string, string>} */
  const sortedSignedMap = {};
  for (const [rawPath, expectedHash] of signedEntries) {
    const rel = normalizeRelativePath(rawPath);
    sortedSignedMap[rel] = String(expectedHash);
    if (!CORE_SIGNED_ARTIFACTS.includes(rel) && !rel.endsWith('.network.json')) {
      extraSignedFiles.push(rel);
    }
    if (!map.has(rel)) {
      missingFiles.push(rel);
      continue;
    }
    const actualHash = await sha256Hex(map.get(rel) ?? '');
    if (actualHash !== String(expectedHash).toLowerCase()) {
      tamperedFiles.push(rel);
    }
  }

  const computedDigest = await sha256Hex(canonicalStringify(sortedSignedMap));
  const digestMismatch = computedDigest !== d.bundleDigest.toLowerCase();

  if (tamperedFiles.length > 0 || missingFiles.length > 0 || digestMismatch) {
    const parts = [];
    if (tamperedFiles.length > 0) parts.push(`modified: ${tamperedFiles.join(', ')}`);
    if (missingFiles.length > 0) parts.push(`missing: ${missingFiles.join(', ')}`);
    if (digestMismatch) parts.push('bundleDigest mismatch');
    return {
      ...base,
      ...meta,
      status: 'tampered_artifact',
      signatureValid: true,
      tamperedFiles,
      missingFiles,
      extraSignedFiles,
      reason: `Signed artifact integrity check failed (${parts.join('; ')}).`,
    };
  }

  if (expectedOrigin && d.origin && d.origin !== expectedOrigin) {
    return {
      ...base,
      ...meta,
      status: 'origin_mismatch',
      signatureValid: true,
      extraSignedFiles,
      reason: `Signed origin "${d.origin}" does not match expected origin "${expectedOrigin}".`,
    };
  }

  if (expectedNetworkName && d.networkName && d.networkName !== expectedNetworkName) {
    return {
      ...base,
      ...meta,
      status: 'network_mismatch',
      signatureValid: true,
      extraSignedFiles,
      reason: `Signed networkName "${d.networkName}" does not match expected "${expectedNetworkName}".`,
    };
  }

  const trustedSet =
    trustedKeyIds instanceof Set
      ? trustedKeyIds
      : Array.isArray(trustedKeyIds)
        ? new Set(trustedKeyIds.filter(Boolean))
        : null;

  if (trustedSet && trustedSet.size > 0 && !trustedSet.has(d.keyId)) {
    return {
      ...base,
      ...meta,
      status: 'key_rotated',
      signatureValid: true,
      trustedKeyMatch: false,
      extraSignedFiles,
      reason: `Valid Ed25519 signature, but keyId "${d.keyId}" is not in trusted keys (possible key rotation — re-consent required).`,
    };
  }

  return {
    ...base,
    ...meta,
    status: 'valid',
    valid: true,
    signatureValid: true,
    trustedKeyMatch: trustedSet && trustedSet.size > 0 ? true : null,
    extraSignedFiles,
    reason: `Valid Ed25519 signature verified for keyId ${d.keyId}.`,
  };
}
