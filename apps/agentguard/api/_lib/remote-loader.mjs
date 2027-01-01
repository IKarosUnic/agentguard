/**
 * Fail-closed remote HTTPS bundle loader for Vercel Serverless Functions.
 *
 * Lives under `_lib/` so Vercel does not expose it as a public HTTP route.
 * Enforces:
 *   - https:// only
 *   - blocks loopback, RFC1918, link-local, CGNAT, cloud metadata, and IPv6 ULA/link-local
 *   - DNS resolution check (anti-SSRF) on every hop
 *   - manual redirects (max 5 same-origin hops), fail-closed stop on cross-origin redirect
 *   - 5 MB cap per file, 10s AbortController timeout, credentials: "omit"
 *   - 64 KB cap for POST JSON request bodies
 */

import { lookup as dnsLookup } from 'node:dns/promises';

const MAX_FILE_BYTES = 5 * 1024 * 1024;
const MAX_REDIRECTS = 5;
const DEFAULT_TIMEOUT_MS = 10_000;
export const MAX_POST_BODY_BYTES = 64 * 1024;

const OPTIONAL_ARTIFACTS = [
  'links.json',
  'index.html',
  'site-actions.js',
  'site.js',
  'bridge/bridge-actions.js',
  'agentguard-signature.json',
];

const CAPTURED_HEADERS = [
  'access-control-allow-origin',
  'content-security-policy',
  'x-frame-options',
  'strict-transport-security',
  'content-type',
];

/**
 * Classifies an IP literal or hostname as loopback / private / blocked.
 * @param {string} rawHost
 * @returns {{ isLoopback: boolean, isPrivateOrBlocked: boolean }}
 */
export function classifyIpOrHost(rawHost) {
  let host = String(rawHost || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!host) return { isLoopback: false, isPrivateOrBlocked: true };

  // Strip IPv4-mapped IPv6 prefix (e.g. ::ffff:127.0.0.1)
  if (host.startsWith('::ffff:')) {
    host = host.slice('::ffff:'.length);
  }

  if (host === 'localhost' || host === '::1' || host === '0:0:0:0:0:0:0:1' || host === '::' || host === '0.0.0.0') {
    return { isLoopback: true, isPrivateOrBlocked: true };
  }

  const ipv4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4) {
    const a = Number(ipv4[1]);
    const b = Number(ipv4[2]);
    if (a > 255 || b > 255 || Number(ipv4[3]) > 255 || Number(ipv4[4]) > 255) {
      return { isLoopback: false, isPrivateOrBlocked: true };
    }
    if (a === 127) return { isLoopback: true, isPrivateOrBlocked: true };
    if (
      a === 0 ||
      a === 10 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a >= 224
    ) {
      return { isLoopback: false, isPrivateOrBlocked: true };
    }
    return { isLoopback: false, isPrivateOrBlocked: false };
  }

  // IPv6 ULA (fc00::/7), link-local (fe80::/10), multicast (ff00::/8)
  if (host.includes(':') && /^(fc|fd|fe[89ab]|ff)/i.test(host)) {
    return { isLoopback: false, isPrivateOrBlocked: true };
  }

  // Block internal suffixes
  if (host.endsWith('.local') || host.endsWith('.internal')) {
    return { isLoopback: false, isPrivateOrBlocked: true };
  }

  return { isLoopback: false, isPrivateOrBlocked: false };
}

/**
 * Validates that a URL is strictly public HTTPS and does not resolve to private/loopback IPs.
 * @param {string} rawUrl
 * @param {{ lookupFn?: (host: string, opts: { all: true }) => Promise<Array<{ address: string }>> }} [options]
 * @returns {Promise<URL>}
 */
export async function assertSafePublicUrl(rawUrl, { lookupFn = dnsLookup } = {}) {
  let parsed;
  try {
    parsed = new URL(String(rawUrl || '').trim());
  } catch {
    throw new Error('Invalid URL syntax.');
  }

  if (parsed.protocol !== 'https:') {
    throw new Error(`Only https:// URLs are allowed (received "${parsed.protocol}").`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('URLs with embedded credentials are not allowed.');
  }

  const hostCheck = classifyIpOrHost(parsed.hostname);
  if (hostCheck.isLoopback || hostCheck.isPrivateOrBlocked) {
    throw new Error(`Blocked non-public or loopback host: ${parsed.hostname}`);
  }

  // If hostname is not a bare IPv4 literal, resolve DNS and check every returned record
  const isBareIpv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname);
  if (!isBareIpv4 && typeof lookupFn === 'function') {
    const records = await lookupFn(parsed.hostname, { all: true });
    if (!Array.isArray(records) || records.length === 0) {
      throw new Error(`DNS lookup returned no addresses for ${parsed.hostname}.`);
    }
    for (const rec of records) {
      const check = classifyIpOrHost(rec.address);
      if (check.isLoopback || check.isPrivateOrBlocked) {
        throw new Error(`Host "${parsed.hostname}" resolved to a blocked address.`);
      }
    }
  }

  return parsed;
}

/**
 * Reads and parses a JSON POST request body with a strict byte-size cap (default 64 KB).
 * Throws an error with `statusCode: 413` if oversized or `statusCode: 400` if malformed JSON.
 *
 * @param {any} req
 * @param {number} [maxBytes]
 * @returns {Promise<any>}
 */
export async function readJsonBody(req, maxBytes = MAX_POST_BODY_BYTES) {
  const lenHeader = req?.headers?.['content-length'] ?? req?.headers?.['Content-Length'];
  if (lenHeader !== undefined && Number(lenHeader) > maxBytes) {
    const err = new Error(`Request body exceeds ${Math.round(maxBytes / 1024)} KB limit.`);
    /** @type {any} */ (err).statusCode = 413;
    throw err;
  }

  if (req?.body !== undefined && req.body !== null) {
    if (req.body instanceof Uint8Array || Buffer.isBuffer(req.body)) {
      if (req.body.byteLength > maxBytes) {
        const err = new Error(`Request body exceeds ${Math.round(maxBytes / 1024)} KB limit.`);
        /** @type {any} */ (err).statusCode = 413;
        throw err;
      }
      const text = new TextDecoder('utf-8').decode(req.body);
      try {
        return JSON.parse(text);
      } catch {
        const err = new Error('Invalid JSON request body.');
        /** @type {any} */ (err).statusCode = 400;
        throw err;
      }
    }
    if (typeof req.body === 'string') {
      if (Buffer.byteLength(req.body, 'utf8') > maxBytes) {
        const err = new Error(`Request body exceeds ${Math.round(maxBytes / 1024)} KB limit.`);
        /** @type {any} */ (err).statusCode = 413;
        throw err;
      }
      try {
        return JSON.parse(req.body);
      } catch {
        const err = new Error('Invalid JSON request body.');
        /** @type {any} */ (err).statusCode = 400;
        throw err;
      }
    }
    if (typeof req.body === 'object') {
      const serialized = JSON.stringify(req.body);
      if (Buffer.byteLength(serialized, 'utf8') > maxBytes) {
        const err = new Error(`Request body exceeds ${Math.round(maxBytes / 1024)} KB limit.`);
        /** @type {any} */ (err).statusCode = 413;
        throw err;
      }
      return req.body;
    }
  }

  /** @type {Uint8Array[]} */
  const chunks = [];
  let totalBytes = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === 'string' ? Buffer.from(chunk, 'utf8') : new Uint8Array(chunk);
    totalBytes += buf.byteLength;
    if (totalBytes > maxBytes) {
      const err = new Error(`Request body exceeds ${Math.round(maxBytes / 1024)} KB limit.`);
      /** @type {any} */ (err).statusCode = 413;
      throw err;
    }
    chunks.push(buf);
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const buf of chunks) {
    combined.set(buf, offset);
    offset += buf.byteLength;
  }

  const text = new TextDecoder('utf-8').decode(combined).trim();
  if (!text) {
    const err = new Error('Invalid JSON request body.');
    /** @type {any} */ (err).statusCode = 400;
    throw err;
  }
  try {
    return JSON.parse(text);
  } catch {
    const err = new Error('Invalid JSON request body.');
    /** @type {any} */ (err).statusCode = 400;
    throw err;
  }
}

/**
 * Extracts unique external HTTPS peer network URLs / origins from an audited bundle's files.
 * Excludes self (`rootOrigin`) and caps the result at `Math.min(5, Math.max(1, maxPeers))`.
 *
 * @param {Record<string, string>} files
 * @param {string} rootOrigin
 * @param {number} [maxPeers=5]
 * @returns {string[]}
 */
export function extractPeerTargets(files, rootOrigin, maxPeers = 5) {
  const cap = Math.min(5, Math.max(1, Number.isFinite(Number(maxPeers)) ? Math.floor(Number(maxPeers)) : 5));
  /** @type {string[]} */
  const concreteUrls = [];
  /** @type {string[]} */
  const allowedOrigins = [];
  const seenUrls = new Set();
  const coveredOrigins = new Set();

  let normalizedRootOrigin = '';
  try {
    normalizedRootOrigin = rootOrigin ? new URL(rootOrigin).origin : '';
  } catch {
    normalizedRootOrigin = '';
  }

  const addConcrete = (raw) => {
    if (typeof raw !== 'string') return;
    const trimmed = raw.trim();
    if (!/^https:\/\//i.test(trimmed)) return;
    try {
      const u = new URL(trimmed);
      if (u.protocol !== 'https:') return;
      if (normalizedRootOrigin && u.origin === normalizedRootOrigin) return;
      const key = u.href;
      if (!seenUrls.has(key)) {
        seenUrls.add(key);
        concreteUrls.push(key);
      }
      coveredOrigins.add(u.origin);
    } catch {
      // Ignore malformed URLs
    }
  };

  if (files && typeof files === 'object') {
    if (typeof files['agent-manifest.json'] === 'string') {
      try {
        const manifest = JSON.parse(files['agent-manifest.json']);
        if (Array.isArray(manifest?.allowed_peers)) {
          for (const p of manifest.allowed_peers) {
            if (typeof p === 'string' && /^https:\/\//i.test(p.trim())) {
              try {
                const u = new URL(p.trim());
                if (u.protocol === 'https:' && u.origin !== normalizedRootOrigin) {
                  allowedOrigins.push(u.href);
                }
              } catch {
                // Ignore malformed origin
              }
            }
          }
        }
      } catch {
        // Ignore malformed manifest JSON
      }
    }

    for (const [name, content] of Object.entries(files)) {
      if (!name.endsWith('.network.json') || typeof content !== 'string') continue;
      try {
        const net = JSON.parse(content);
        const tools = Array.isArray(net?.tools) ? net.tools : [];
        for (const tool of tools) {
          const refs = Array.isArray(tool?.tools) ? tool.tools : [];
          for (const ref of refs) {
            if (typeof ref === 'string') addConcrete(ref);
          }
        }
      } catch {
        // Ignore malformed network JSON
      }
    }

    if (typeof files['links.json'] === 'string') {
      try {
        const links = JSON.parse(files['links.json']);
        const networks = links?.networks && typeof links.networks === 'object' ? links.networks : {};
        for (const map of Object.values(networks)) {
          if (!map || typeof map !== 'object') continue;
          for (const target of Object.values(map)) {
            if (typeof target === 'string') addConcrete(target);
          }
        }
      } catch {
        // Ignore malformed links.json
      }
    }
  }

  for (const originUrl of allowedOrigins) {
    try {
      const u = new URL(originUrl);
      if (coveredOrigins.has(u.origin)) continue;
      const key = u.href;
      if (!seenUrls.has(key)) {
        seenUrls.add(key);
        concreteUrls.push(key);
        coveredOrigins.add(u.origin);
      }
    } catch {
      // Ignore malformed origin
    }
  }

  return concreteUrls.slice(0, cap);
}

/**
 * Fetches a single public HTTPS URL with manual redirects, DNS re-checks, timeout, and byte cap.
 * Stops immediately (fail-closed) when a redirect crosses to a different origin.
 */
async function fetchGuarded(startUrl, { fetchImpl, lookupFn, timeoutMs }) {
  let currentUrl = (await assertSafePublicUrl(startUrl, { lookupFn })).href;
  /** @type {Array<{ from: string, to: string, status: number, crossOrigin: boolean }>} */
  const redirects = [];

  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error('timeout')), timeoutMs);
    let response;
    try {
      response = await fetchImpl(currentUrl, {
        method: 'GET',
        redirect: 'manual',
        credentials: 'omit',
        headers: { Accept: 'application/json, text/plain, text/javascript, text/html, */*' },
        signal: controller.signal,
      });
    } finally {
      clearTimeout(timer);
    }

    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get('location');
      if (!location) {
        throw new Error(`Redirect HTTP ${response.status} without Location header.`);
      }
      const nextParsed = await assertSafePublicUrl(new URL(location, currentUrl).href, { lookupFn });
      const crossOrigin = nextParsed.origin !== new URL(currentUrl).origin;
      redirects.push({ from: currentUrl, to: nextParsed.href, status: response.status, crossOrigin });

      if (crossOrigin) {
        /** @type {Record<string, string>} */
        const headers = {};
        for (const key of CAPTURED_HEADERS) {
          const val = response.headers.get(key);
          if (val !== null) headers[key] = val;
        }
        return {
          ok: false,
          status: response.status,
          finalUrl: nextParsed.href,
          text: '',
          headers,
          redirects,
          redirectedCrossOrigin: true,
        };
      }

      currentUrl = nextParsed.href;
      if (hop === MAX_REDIRECTS) {
        throw new Error(`Exceeded maximum redirect hops (${MAX_REDIRECTS}).`);
      }
      continue;
    }

    /** @type {Record<string, string>} */
    const headers = {};
    for (const key of CAPTURED_HEADERS) {
      const val = response.headers.get(key);
      if (val !== null) headers[key] = val;
    }

    const lenHeader = response.headers.get('content-length');
    if (lenHeader && Number(lenHeader) > MAX_FILE_BYTES) {
      throw new Error(`Response exceeds 5 MB cap (${lenHeader} bytes).`);
    }

    const buf = new Uint8Array(await response.arrayBuffer());
    if (buf.byteLength > MAX_FILE_BYTES) {
      throw new Error(`Response exceeds 5 MB cap (${buf.byteLength} bytes).`);
    }

    return {
      ok: response.ok,
      status: response.status,
      finalUrl: currentUrl,
      text: new TextDecoder('utf-8').decode(buf),
      headers,
      redirects,
      redirectedCrossOrigin: false,
    };
  }

  throw new Error('Failed to fetch remote resource.');
}

/**
 * Loads a remote public HTTPS agentic website bundle (never forwards visitor credentials).
 *
 * @param {string} targetUrl
 * @param {{ fetchImpl?: typeof globalThis.fetch, lookupFn?: Function, timeoutMs?: number }} [options]
 */
export async function loadRemoteBundle(targetUrl, options = {}) {
  const fetchImpl = options.fetchImpl || globalThis.fetch;
  const lookupFn = options.lookupFn || dnsLookup;
  const timeoutMs = Number.isFinite(options.timeoutMs) ? Number(options.timeoutMs) : DEFAULT_TIMEOUT_MS;

  const parsed = await assertSafePublicUrl(targetUrl, { lookupFn });

  /** @type {Record<string, string>} */
  const files = {};
  /** @type {Record<string, Record<string, string>>} */
  const httpHeaders = {};
  /** @type {Array<{ from: string, to: string, status: number, crossOrigin: boolean }>} */
  const redirectTrace = [];
  let redirectedCrossOrigin = false;

  let folderUrl;
  if (parsed.pathname.endsWith('/agent-manifest.json')) {
    folderUrl = new URL('./', parsed.href).href;
  } else {
    const probeRes = await fetchGuarded(parsed.href, { fetchImpl, lookupFn, timeoutMs });
    redirectTrace.push(...probeRes.redirects);
    if (probeRes.redirectedCrossOrigin) {
      return {
        files: {},
        origin: parsed.origin,
        networkUrl: parsed.href,
        httpHeaders: {},
        redirectTrace,
        redirectedCrossOrigin: true,
      };
    }

    folderUrl =
      probeRes.ok && probeRes.finalUrl.endsWith('/')
        ? probeRes.finalUrl
        : parsed.href.endsWith('/')
          ? parsed.href
          : `${parsed.href}/`;

    if (
      probeRes.ok &&
      (probeRes.headers['content-type'] || '').toLowerCase().includes('text/html') &&
      new URL(probeRes.finalUrl).pathname.endsWith('/')
    ) {
      files['index.html'] = probeRes.text;
      httpHeaders['index.html'] = probeRes.headers;
    }
  }

  let manifestUrl = new URL('agent-manifest.json', folderUrl).href;
  let manifestRes = await fetchGuarded(manifestUrl, { fetchImpl, lookupFn, timeoutMs });
  redirectTrace.push(...manifestRes.redirects);
  if (manifestRes.redirectedCrossOrigin) {
    return {
      files: {},
      origin: parsed.origin,
      networkUrl: parsed.href,
      httpHeaders: {},
      redirectTrace,
      redirectedCrossOrigin: true,
    };
  }

  // Handle MVP Profile 0.3 network URLs like https://host/v1/demo_peer_booking -> https://host/v1/agent-manifest.json
  if (!manifestRes.ok && manifestRes.status === 404 && !parsed.pathname.endsWith('/') && !parsed.pathname.endsWith('/agent-manifest.json')) {
    const parentFolder = new URL('./', parsed.href).href;
    if (parentFolder !== folderUrl) {
      const retryRes = await fetchGuarded(new URL('agent-manifest.json', parentFolder).href, {
        fetchImpl,
        lookupFn,
        timeoutMs,
      });
      redirectTrace.push(...retryRes.redirects);
      if (retryRes.redirectedCrossOrigin) {
        return {
          files: {},
          origin: parsed.origin,
          networkUrl: parsed.href,
          httpHeaders: {},
          redirectTrace,
          redirectedCrossOrigin: true,
        };
      }
      if (retryRes.ok) {
        folderUrl = parentFolder;
        manifestRes = retryRes;
      }
    }
  }

  if (!manifestRes.ok) {
    throw new Error(`Failed to fetch agent-manifest.json: HTTP ${manifestRes.status}.`);
  }
  files['agent-manifest.json'] = manifestRes.text;
  httpHeaders['agent-manifest.json'] = manifestRes.headers;

  let manifest = null;
  try {
    manifest = JSON.parse(manifestRes.text);
  } catch {
    // Let auditBundle report malformed JSON cleanly
  }

  const networks = Array.isArray(manifest?.networks) ? manifest.networks : [];
  for (const net of networks) {
    if (typeof net?.hocon !== 'string') continue;
    const rel = net.hocon.replace(/^\.?\//, '');
    try {
      const netRes = await fetchGuarded(new URL(rel, folderUrl).href, { fetchImpl, lookupFn, timeoutMs });
      redirectTrace.push(...netRes.redirects);
      if (netRes.redirectedCrossOrigin) {
        redirectedCrossOrigin = true;
        continue;
      }
      if (netRes.ok) {
        files[rel] = netRes.text;
        httpHeaders[rel] = netRes.headers;
      }
    } catch {
      // Optional missing network artifact handled by audit rules
    }
  }

  // Fetch optional public artifacts in parallel (capped, zero credentials)
  await Promise.all(
    OPTIONAL_ARTIFACTS.filter((rel) => !(rel === 'index.html' && Object.hasOwn(files, 'index.html'))).map(
      async (rel) => {
        try {
          const res = await fetchGuarded(new URL(rel, folderUrl).href, { fetchImpl, lookupFn, timeoutMs });
          redirectTrace.push(...res.redirects);
          if (res.redirectedCrossOrigin) {
            redirectedCrossOrigin = true;
            return;
          }
          if (res.ok) {
            files[rel] = res.text;
            httpHeaders[rel] = res.headers;
          }
        } catch {
          // Optional artifact unavailable
        }
      }
    )
  );

  return {
    files,
    origin: new URL(manifestRes.finalUrl).origin,
    networkUrl: parsed.href,
    httpHeaders,
    redirectTrace,
    redirectedCrossOrigin,
  };
}
