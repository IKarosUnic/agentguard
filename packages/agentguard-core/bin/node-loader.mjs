/**
 * Node.js-only bundle loader for folders and HTTPS URLs.
 *
 * Lives strictly under `bin/` so `src/` stays 100% browser-safe.
 */

import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { extname, join, relative, resolve } from 'node:path';

const MAX_FILE_BYTES = 5 * 1024 * 1024; // 5 MB cap per file
const MAX_REDIRECTS = 5;
const SKIP_DIRS = new Set(['runtime', 'node_modules', '.git', 'tests']);
const TEXT_EXTENSIONS = new Set([
  '.json',
  '.js',
  '.mjs',
  '.html',
  '.hocon',
  '.css',
  '.toml',
  '.txt',
  '.md',
  '.yml',
  '.yaml',
]);
const TEXT_BASENAMES = new Set(['_headers']);

/**
 * Checks whether an IP address string or hostname is private, link-local, or loopback.
 * @param {string} hostname
 * @returns {{ isLoopback: boolean, isPrivateOrBlocked: boolean }}
 */
export function classifyHostname(hostname) {
  const host = String(hostname || '').toLowerCase().replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1') {
    return { isLoopback: true, isPrivateOrBlocked: false };
  }

  // IPv4 literal checks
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

  // IPv6 ULA (fc00::/7) and link-local (fe80::/10)
  if (/^(fc|fd|fe[89ab])/i.test(host)) {
    return { isLoopback: false, isPrivateOrBlocked: true };
  }

  return { isLoopback: false, isPrivateOrBlocked: false };
}

/**
 * Validates that a URL satisfies strict HTTPS / loopback / private-IP rules.
 * @param {string} rawUrl
 * @param {boolean} allowLoopback
 * @returns {URL}
 */
function assertAllowedUrl(rawUrl, allowLoopback) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid URL: ${rawUrl}`);
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error(`Unsupported URL scheme "${parsed.protocol}" (only https:// is allowed).`);
  }

  const { isLoopback, isPrivateOrBlocked } = classifyHostname(parsed.hostname);
  if (isPrivateOrBlocked) {
    throw new Error(`Blocked private or link-local address: ${parsed.hostname}`);
  }
  if (isLoopback && !allowLoopback) {
    throw new Error(`Loopback URL "${rawUrl}" blocked without --allow-loopback.`);
  }
  if (parsed.protocol === 'http:' && !isLoopback) {
    throw new Error(`Insecure HTTP URL "${rawUrl}" rejected (only https:// is allowed for non-loopback hosts).`);
  }
  return parsed;
}

/**
 * Fetches a URL with manual redirects (max 5 hops), 5 MB cap, and timeout.
 * Records every redirect hop and captures CORS/CSP response headers.
 *
 * @param {string} startUrl
 * @param {{ allowLoopback: boolean, timeoutMs: number }} options
 * @returns {Promise<{ ok: boolean, status: number, finalUrl: string, text: string, headers: Record<string, string>, redirects: Array<{ from: string, to: string, status: number, crossOrigin: boolean }> }>}
 */
async function fetchWithGuards(startUrl, { allowLoopback, timeoutMs }) {
  let currentUrl = assertAllowedUrl(startUrl, allowLoopback).href;
  /** @type {Array<{ from: string, to: string, status: number, crossOrigin: boolean }>} */
  const redirects = [];

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    let response;
    try {
      response = await fetch(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        credentials: 'omit',
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      if (!location) {
        throw new Error(`Redirect HTTP ${response.status} without Location header from ${currentUrl}`);
      }
      const nextParsed = assertAllowedUrl(new URL(location, currentUrl).href, allowLoopback);
      const prevOrigin = new URL(currentUrl).origin;
      const crossOrigin = nextParsed.origin !== prevOrigin;
      redirects.push({ from: currentUrl, to: nextParsed.href, status: response.status, crossOrigin });
      currentUrl = nextParsed.href;
      if (hop === MAX_REDIRECTS) {
        throw new Error(`Exceeded maximum redirect hops (${MAX_REDIRECTS}) from ${startUrl}`);
      }
      continue;
    }

    const headers = {};
    for (const key of ['access-control-allow-origin', 'content-security-policy', 'content-type']) {
      const val = response.headers.get(key);
      if (val !== null) headers[key] = val;
    }

    const lenHeader = response.headers.get('content-length');
    if (lenHeader && Number(lenHeader) > MAX_FILE_BYTES) {
      throw new Error(`Response from ${currentUrl} exceeds 5 MB cap.`);
    }

    const buf = new Uint8Array(await response.arrayBuffer());
    if (buf.byteLength > MAX_FILE_BYTES) {
      throw new Error(`Response from ${currentUrl} exceeds 5 MB cap.`);
    }

    return {
      ok: response.ok,
      status: response.status,
      finalUrl: currentUrl,
      text: new TextDecoder('utf-8').decode(buf),
      headers,
      redirects,
    };
  }

  throw new Error(`Failed to fetch ${startUrl}`);
}

/**
 * Loads a local site folder into a `{ files, origin, networkUrl, httpHeaders, redirectTrace }` bundle.
 * Skips `runtime/`, `node_modules/`, `.git/`, `tests/`, and files larger than 5 MB.
 *
 * @param {string} folderPath
 * @returns {{ files: Record<string, string>, origin: string, networkUrl: string, httpHeaders: Record<string, Record<string, string>>, redirectTrace: Array<object> }}
 */
export function loadFolderBundle(folderPath) {
  const absRoot = resolve(folderPath);
  if (!existsSync(absRoot) || !statSync(absRoot).isDirectory()) {
    throw new Error(`Directory not found: ${folderPath}`);
  }

  /** @type {Record<string, string>} */
  const files = {};

  function walk(dir) {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const fullPath = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(fullPath);
        continue;
      }
      if (!entry.isFile()) continue;
      const ext = extname(entry.name).toLowerCase();
      if (!TEXT_EXTENSIONS.has(ext) && !TEXT_BASENAMES.has(entry.name)) continue;
      const stat = statSync(fullPath);
      if (stat.size > MAX_FILE_BYTES) continue;
      const rel = relative(absRoot, fullPath).replaceAll('\\', '/');
      files[rel] = readFileSync(fullPath, 'utf8');
    }
  }

  walk(absRoot);
  return {
    files,
    origin: '',
    networkUrl: '',
    httpHeaders: {},
    redirectTrace: [],
  };
}

/**
 * Loads a remote agent site or network URL with fail-closed HTTPS/IP/redirect guards.
 *
 * @param {string} targetUrl
 * @param {{ allowLoopback?: boolean, timeoutMs?: number }} [options]
 * @returns {Promise<{ files: Record<string, string>, origin: string, networkUrl: string, httpHeaders: Record<string, Record<string, string>>, redirectTrace: Array<object> }>}
 */
export async function loadUrlBundle(targetUrl, options = {}) {
  const allowLoopback = Boolean(options.allowLoopback);
  const timeoutMs = Number.isFinite(options.timeoutMs) ? Number(options.timeoutMs) : 20_000;
  const parsed = assertAllowedUrl(targetUrl, allowLoopback);
  const folderUrl = parsed.href.endsWith('/') ? parsed.href : `${parsed.href}/`;
  const opts = { allowLoopback, timeoutMs };

  /** @type {Record<string, string>} */
  const files = {};
  /** @type {Record<string, Record<string, string>>} */
  const httpHeaders = {};
  /** @type {Array<object>} */
  const redirectTrace = [];

  // Fetch agent-manifest.json
  const manifestUrl = new URL('agent-manifest.json', folderUrl).href;
  const manifestRes = await fetchWithGuards(manifestUrl, opts);
  redirectTrace.push(...manifestRes.redirects);
  if (!manifestRes.ok) {
    throw new Error(`Failed to fetch ${manifestUrl}: HTTP ${manifestRes.status}`);
  }
  files['agent-manifest.json'] = manifestRes.text;
  httpHeaders['agent-manifest.json'] = manifestRes.headers;

  let manifest = null;
  try {
    manifest = JSON.parse(manifestRes.text);
  } catch {
    // Let auditBundle report malformed JSON cleanly
  }

  // Fetch linked network JSON files
  const networks = Array.isArray(manifest?.networks) ? manifest.networks : [];
  for (const net of networks) {
    if (typeof net?.hocon !== 'string') continue;
    const rel = net.hocon.replace(/^\.?\//, '');
    const netRes = await fetchWithGuards(new URL(rel, folderUrl).href, opts);
    redirectTrace.push(...netRes.redirects);
    if (netRes.ok) {
      files[rel] = netRes.text;
      httpHeaders[rel] = netRes.headers;
    }
  }

  // Optional public artifacts
  for (const optionalRel of ['links.json', 'index.html', 'site-actions.js', 'site.js', 'bridge/bridge-actions.js', 'agentguard-signature.json']) {
    try {
      const res = await fetchWithGuards(new URL(optionalRel, folderUrl).href, opts);
      redirectTrace.push(...res.redirects);
      if (res.ok) {
        files[optionalRel] = res.text;
        httpHeaders[optionalRel] = res.headers;
      }
    } catch {
      // Optional artifact unreachable; skip without failing the audit
    }
  }

  const finalOrigin = new URL(manifestRes.finalUrl).origin;
  return {
    files,
    origin: finalOrigin,
    networkUrl: parsed.href,
    httpHeaders,
    redirectTrace,
  };
}
