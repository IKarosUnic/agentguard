/**
 * Peer preflight verifier & full-payload consent descriptor (§3.2, §5).
 *
 * Closes the patched reference runtime's 140-char preview truncation and missing-scheme
 * caveats by returning `fullOriginWithScheme`, `fullPayload`, and `exceedsNativePreview`.
 *
 * Zero Node.js imports, zero hard dependency on `agentguard-core` (supports DI via `coreHelpers`).
 */

import { canonicalStringify as defaultCanonicalStringify, sha256Hex as defaultSha256Hex } from './crypto-utils.mjs';

const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_REDIRECTS = 5;
const DEFAULT_MAX_BYTES = 5 * 1024 * 1024; // 5 MB

/**
 * Classifies hostnames into loopback vs private/link-local blocked addresses.
 * @param {string} hostname
 * @returns {{ isLoopback: boolean, isPrivateOrBlocked: boolean }}
 */
function classifyHost(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1') {
    return { isLoopback: true, isPrivateOrBlocked: false };
  }
  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const a = Number(ipv4[1]);
    const b = Number(ipv4[2]);
    if (a === 127) return { isLoopback: true, isPrivateOrBlocked: false };
    if (
      a === 0 ||
      a === 10 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127)
    ) {
      return { isLoopback: false, isPrivateOrBlocked: true };
    }
  }
  if (/^(fc|fd|fe[89ab])/i.test(host)) {
    return { isLoopback: false, isPrivateOrBlocked: true };
  }
  return { isLoopback: false, isPrivateOrBlocked: false };
}

/**
 * Validates URL against HTTPS / loopback / private-IP rules.
 * @param {string} rawUrl
 * @param {boolean} allowLoopback
 * @returns {URL}
 */
function validatePeerUrl(rawUrl, allowLoopback) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid peer URL: ${rawUrl}`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported protocol "${parsed.protocol}" (HTTPS required).`);
  }
  const { isLoopback, isPrivateOrBlocked } = classifyHost(parsed.hostname);
  if (isPrivateOrBlocked) {
    throw new Error(`Blocked private or link-local address: ${parsed.hostname}`);
  }
  if (isLoopback && !allowLoopback) {
    throw new Error(`Loopback peer URL blocked (allowLoopback is false): ${parsed.origin}`);
  }
  if (parsed.protocol === 'http:' && !isLoopback) {
    throw new Error(`Non-HTTPS peer URL rejected: ${parsed.origin}`);
  }
  return parsed;
}

/**
 * Parses a peer network URL per §3.2: final segment = networkName, parent folder = siteBase.
 * @param {URL} parsed
 * @returns {{ siteBase: string, networkName: string }}
 */
function parseNetworkLocation(parsed) {
  const cleanPath = parsed.pathname.replace(/\/+$/, '');
  const idx = cleanPath.lastIndexOf('/');
  const networkName = idx >= 0 ? decodeURIComponent(cleanPath.slice(idx + 1)) : '';
  const basePath = idx >= 0 ? `${cleanPath.slice(0, idx)}/` : '/';
  const siteBase = `${parsed.origin}${basePath}`;
  return { siteBase, networkName };
}

/**
 * Fetches text with manual redirects, byte cap, and AbortController timeout.
 */
async function fetchGuarded(startUrl, { fetchImpl, allowLoopback, timeoutMs, maxRedirects, maxBytes }) {
  let currentUrl = validatePeerUrl(startUrl, allowLoopback).href;
  /** @type {Array<{ from: string, to: string, status: number, crossOrigin: boolean }>} */
  const redirects = [];

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error('timeout')), timeoutMs);
    let res;
    try {
      res = await fetchImpl(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        credentials: 'omit',
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }

    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers?.get?.('location');
      if (!loc) {
        throw new Error(`Redirect HTTP ${res.status} missing Location header.`);
      }
      const nextUrl = validatePeerUrl(new URL(loc, currentUrl).href, allowLoopback);
      const crossOrigin = nextUrl.origin !== new URL(currentUrl).origin;
      redirects.push({ from: currentUrl, to: nextUrl.href, status: res.status, crossOrigin });
      currentUrl = nextUrl.href;
      if (crossOrigin) {
        // Record cross-origin redirect immediately so caller fails closed / re-consents (§5)
        return {
          ok: false,
          crossOriginRedirect: true,
          status: res.status,
          finalUrl: currentUrl,
          text: '',
          redirects,
        };
      }
      if (hop === maxRedirects) {
        throw new Error(`Exceeded maximum redirect hops (${maxRedirects}).`);
      }
      continue;
    }

    const lenHeader = res.headers?.get?.('content-length');
    if (lenHeader && Number(lenHeader) > maxBytes) {
      throw new Error(`Peer response exceeds byte cap (${maxBytes} bytes).`);
    }

    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      throw new Error(`Peer response exceeds byte cap (${maxBytes} bytes).`);
    }

    return {
      ok: Boolean(res.ok),
      crossOriginRedirect: false,
      status: res.status,
      finalUrl: currentUrl,
      text: new TextDecoder('utf-8').decode(buf),
      redirects,
    };
  }

  throw new Error('Failed to fetch peer artifact.');
}

/**
 * Performs a fail-closed preflight verification of a partner agent network URL.
 *
 * @param {string} networkUrl
 * @param {{
 *   payload?: string,
 *   purpose?: string,
 *   pinStore?: { get: (key: string) => any } | Map<string, any> | null,
 *   fetchImpl?: typeof globalThis.fetch,
 *   allowLoopback?: boolean,
 *   timeoutMs?: number,
 *   maxRedirects?: number,
 *   maxBytes?: number,
 *   coreHelpers?: {
 *     sha256Hex?: (input: string) => Promise<string>,
 *     canonicalStringify?: (value: unknown) => string,
 *     createPinSnapshot?: (input: object) => Promise<object>,
 *     diffPinSnapshot?: (prev: object, curr: object) => object
 *   } | null
 * }} [options]
 */
export async function preflightPeerCheck(networkUrl, options = {}) {
  const payload = String(options.payload ?? '');
  const purpose = String(options.purpose ?? '');
  const pinStore = options.pinStore || null;
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const allowLoopback = Boolean(options.allowLoopback);
  const timeoutMs = Number.isFinite(options.timeoutMs) ? Number(options.timeoutMs) : DEFAULT_TIMEOUT_MS;
  const maxRedirects = Number.isFinite(options.maxRedirects) ? Number(options.maxRedirects) : DEFAULT_MAX_REDIRECTS;
  const maxBytes = Number.isFinite(options.maxBytes) ? Number(options.maxBytes) : DEFAULT_MAX_BYTES;
  const coreHelpers = options.coreHelpers || null;
  const hashFn = coreHelpers?.sha256Hex || defaultSha256Hex;
  const stringifyFn = coreHelpers?.canonicalStringify || defaultCanonicalStringify;

  const baseDescriptor = {
    ok: false,
    status: 'error',
    requiresReconsent: true,
    fullOriginWithScheme: '',
    networkName: '',
    networkUrl: String(networkUrl || ''),
    purpose,
    fullPayload: payload,
    payloadLength: payload.length,
    exceedsNativePreview: payload.length > 140,
    digest: null,
    previousDigest: null,
    redirectTrace: [],
    diffSummary: [],
    error: null,
  };

  if (typeof fetchImpl !== 'function') {
    return { ...baseDescriptor, error: 'Fetch implementation is unavailable.' };
  }

  let parsed;
  try {
    parsed = validatePeerUrl(networkUrl, allowLoopback);
  } catch (err) {
    return { ...baseDescriptor, error: /** @type {Error} */ (err).message };
  }

  const { siteBase, networkName } = parseNetworkLocation(parsed);
  baseDescriptor.fullOriginWithScheme = parsed.origin;
  baseDescriptor.networkName = networkName;

  if (!networkName) {
    return { ...baseDescriptor, error: 'Peer URL must end with an exact network name (§3.2).' };
  }

  try {
    const manifestUrl = new URL('agent-manifest.json', siteBase).href;
    const manifestRes = await fetchGuarded(manifestUrl, {
      fetchImpl,
      allowLoopback,
      timeoutMs,
      maxRedirects,
      maxBytes,
    });
    baseDescriptor.redirectTrace.push(...manifestRes.redirects);

    if (manifestRes.crossOriginRedirect) {
      return {
        ...baseDescriptor,
        status: 'origin_changed',
        requiresReconsent: true,
        error: `Cross-origin redirect detected from ${parsed.origin} to ${new URL(manifestRes.finalUrl).origin}.`,
      };
    }

    if (!manifestRes.ok) {
      return { ...baseDescriptor, error: `Failed to fetch agent-manifest.json: HTTP ${manifestRes.status}.` };
    }

    let manifest;
    try {
      manifest = JSON.parse(manifestRes.text);
    } catch {
      return { ...baseDescriptor, error: 'Malformed JSON in peer agent-manifest.json.' };
    }

    const networks = Array.isArray(manifest?.networks) ? manifest.networks : [];
    const exactMatch = networks.find((n) => n && n.name === networkName);
    if (!exactMatch) {
      return {
        ...baseDescriptor,
        error: `Exact network "${networkName}" not found in peer agent-manifest.json (§3.2).`,
      };
    }

    /** @type {Record<string, string>} */
    const artifacts = { 'agent-manifest.json': manifestRes.text };
    if (typeof exactMatch.hocon === 'string') {
      const netRel = exactMatch.hocon.replace(/^\.?\//, '');
      const netRes = await fetchGuarded(new URL(netRel, siteBase).href, {
        fetchImpl,
        allowLoopback,
        timeoutMs,
        maxRedirects,
        maxBytes,
      });
      baseDescriptor.redirectTrace.push(...netRes.redirects);
      if (netRes.crossOriginRedirect) {
        return {
          ...baseDescriptor,
          status: 'origin_changed',
          requiresReconsent: true,
          error: `Cross-origin redirect while fetching ${netRel}.`,
        };
      }
      if (!netRes.ok) {
        return { ...baseDescriptor, error: `Failed to fetch peer network file ${netRel}: HTTP ${netRes.status}.` };
      }
      try {
        JSON.parse(netRes.text);
      } catch {
        return { ...baseDescriptor, error: `Malformed JSON in peer network file ${netRel}.` };
      }
      artifacts[netRel] = netRes.text;
    }

    // Build snapshot (use injected coreHelpers when available, else standalone SHA-256 fallback)
    let snapshot;
    let digest;
    if (coreHelpers?.createPinSnapshot) {
      snapshot = await coreHelpers.createPinSnapshot({
        origin: parsed.origin,
        networkUrl: parsed.href,
        artifacts,
        redirectTrace: baseDescriptor.redirectTrace,
      });
      digest = snapshot.bundleDigest;
    } else {
      /** @type {Record<string, string>} */
      const artifactHashes = {};
      for (const rel of Object.keys(artifacts).sort()) {
        artifactHashes[rel] = await hashFn(artifacts[rel]);
      }
      digest = await hashFn(stringifyFn(artifactHashes));
      snapshot = {
        schemaVersion: 1,
        origin: parsed.origin,
        networkUrl: parsed.href,
        bundleDigest: digest,
        artifacts: artifactHashes,
      };
    }

    const previousPin = pinStore && typeof pinStore.get === 'function' ? pinStore.get(networkUrl) || null : null;
    if (!previousPin) {
      return {
        ...baseDescriptor,
        ok: true,
        status: 'first_seen',
        requiresReconsent: true,
        digest,
        previousDigest: null,
        snapshot,
      };
    }

    const previousDigest = previousPin.bundleDigest || null;
    if (previousPin.origin && previousPin.origin !== parsed.origin) {
      return {
        ...baseDescriptor,
        ok: true,
        status: 'origin_changed',
        requiresReconsent: true,
        digest,
        previousDigest,
        diffSummary: [`Origin changed: ${previousPin.origin} -> ${parsed.origin}`],
        snapshot,
      };
    }

    if (coreHelpers?.diffPinSnapshot && previousPin.securitySnapshot && snapshot.securitySnapshot) {
      const diff = coreHelpers.diffPinSnapshot(previousPin, snapshot);
      /** @type {string[]} */
      const summary = [];
      for (const p of diff.artifactChanges?.modified || []) summary.push(`Modified: ${p}`);
      for (const p of diff.artifactChanges?.added || []) summary.push(`Added: ${p}`);
      for (const p of diff.artifactChanges?.removed || []) summary.push(`Removed: ${p}`);
      for (const c of diff.actionEffectChanges || []) summary.push(`Action effect: ${c.action} (${c.from} -> ${c.to})`);
      for (const b of diff.bridgeChanges || []) summary.push(`Bridge change: ${b.action} (${b.reason})`);
      for (const d of diff.instructionDiffs || []) summary.push(`Instruction drift: ${d.agent}`);

      return {
        ...baseDescriptor,
        ok: true,
        status: diff.status,
        requiresReconsent: diff.status !== 'pinned',
        digest,
        previousDigest,
        diffSummary: summary,
        diff,
        snapshot,
      };
    }

    // Standalone SHA-256 fallback comparison
    if (previousDigest === digest) {
      return {
        ...baseDescriptor,
        ok: true,
        status: 'pinned',
        requiresReconsent: false,
        digest,
        previousDigest,
        snapshot,
      };
    }

    /** @type {string[]} */
    const diffSummary = [];
    const prevArt = previousPin.artifacts || {};
    const currArt = snapshot.artifacts || {};
    for (const key of [...new Set([...Object.keys(prevArt), ...Object.keys(currArt)])].sort()) {
      const pHash = typeof prevArt[key] === 'string' ? prevArt[key] : prevArt[key]?.sha256;
      const cHash = typeof currArt[key] === 'string' ? currArt[key] : currArt[key]?.sha256;
      if (pHash !== cHash) diffSummary.push(`Artifact digest changed: ${key}`);
    }
    if (diffSummary.length === 0) diffSummary.push('Bundle digest changed.');

    return {
      ...baseDescriptor,
      ok: true,
      status: 'drifted',
      requiresReconsent: true,
      digest,
      previousDigest,
      diffSummary,
      snapshot,
    };
  } catch (err) {
    const isTimeout =
      err &&
      typeof err === 'object' &&
      (('name' in err && err.name === 'AbortError') || ('message' in err && err.message === 'timeout'));
    const msg = isTimeout
      ? `Peer preflight timed out after ${timeoutMs}ms.`
      : /** @type {Error} */ (err).message || 'Peer preflight failed.';
    return { ...baseDescriptor, error: msg };
  }
}
