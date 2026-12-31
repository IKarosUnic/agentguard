/**
 * Browser-safe bundle normalization and lightweight static extraction.
 *
 * Accepts a plain Map<string, string> or Record<string, string> of POSIX relative paths
 * so both the Node CLI and the browser UI feed the exact same audit pipeline.
 */

/**
 * Normalizes a relative file path to POSIX style without leading "./" or "/".
 * @param {string} rawPath
 * @returns {string}
 */
export function normalizeRelativePath(rawPath) {
  return String(rawPath || '')
    .replaceAll('\\', '/')
    .replace(/^\.?\//, '')
    .replace(/\/+/g, '/');
}

/**
 * Extracts static string-array constants defined on a class or module, e.g.:
 *   static CALLERS = ["https://partner.example"];
 *   static EVERY_SITE = ["*"];
 *   const CALLERS = ["https://partner.example"];
 *
 * @param {string} source
 * @returns {Map<string, string[]>}
 */
function extractStringArrayConstants(source) {
  /** @type {Map<string, string[]>} */
  const constants = new Map();
  const pattern = /(?:static\s+|const\s+|let\s+|var\s+)([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*\[([\s\S]*?)\]/g;
  let match;
  while ((match = pattern.exec(source)) !== null) {
    const name = match[1];
    const body = match[2];
    const strings = [];
    const strRe = /["'`]([^"'`]+)["'`]/g;
    let sMatch;
    while ((sMatch = strRe.exec(body)) !== null) {
      strings.push(sMatch[1]);
    }
    constants.set(name, strings);
  }
  return constants;
}

/**
 * Finds the matching closing brace index starting at an opening '{'.
 * Skips string literals and line/block comments.
 *
 * @param {string} source
 * @param {number} openIndex
 * @returns {number}
 */
function findMatchingBrace(source, openIndex) {
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  let inTemplate = false;
  let inLineComment = false;
  let inBlockComment = false;

  for (let i = openIndex; i < source.length; i += 1) {
    const ch = source[i];
    const next = source[i + 1];

    if (inLineComment) {
      if (ch === '\n') inLineComment = false;
      continue;
    }
    if (inBlockComment) {
      if (ch === '*' && next === '/') {
        inBlockComment = false;
        i += 1;
      }
      continue;
    }
    if (inSingle) {
      if (ch === '\\') i += 1;
      else if (ch === "'") inSingle = false;
      continue;
    }
    if (inDouble) {
      if (ch === '\\') i += 1;
      else if (ch === '"') inDouble = false;
      continue;
    }
    if (inTemplate) {
      if (ch === '\\') i += 1;
      else if (ch === '`') inTemplate = false;
      continue;
    }

    if (ch === '/' && next === '/') {
      inLineComment = true;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      inBlockComment = true;
      i += 1;
      continue;
    }
    if (ch === "'") {
      inSingle = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      continue;
    }
    if (ch === '`') {
      inTemplate = true;
      continue;
    }

    if (ch === '{') {
      depth += 1;
    } else if (ch === '}') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

/**
 * Resolves a raw `callerOrigins` expression into a structured descriptor.
 *
 * @param {string} expr
 * @param {Map<string, string[]>} constants
 * @returns {{ origins: string[] | null, raw: string, malformed: boolean }}
 */
function resolveCallerOrigins(expr, constants) {
  const trimmed = expr.trim().replace(/,$/, '').trim();
  if (!trimmed) {
    return { origins: null, raw: '', malformed: true };
  }

  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = trimmed.slice(1, -1);
    const items = [];
    const strRe = /["'`]([^"'`]*)["'`]/g;
    let m;
    while ((m = strRe.exec(inner)) !== null) {
      items.push(m[1]);
    }
    return { origins: items, raw: trimmed, malformed: false };
  }

  // Matches BridgeActions.CALLERS or CALLERS
  const identMatch = trimmed.match(/^(?:[A-Za-z_$][A-Za-z0-9_$]*\.)?([A-Za-z_$][A-Za-z0-9_$]*)$/);
  if (identMatch) {
    const key = identMatch[1];
    if (constants.has(key)) {
      return { origins: constants.get(key) ?? [], raw: trimmed, malformed: false };
    }
    // Reference to an imported or dynamic constant
    return { origins: null, raw: trimmed, malformed: false };
  }

  return { origins: null, raw: trimmed, malformed: true };
}

/**
 * Extracts statically detectable action definitions from `site-actions.js` or `bridge/*.js`.
 *
 * @param {string} filePath
 * @param {string} source
 * @param {boolean} isBridgeFile
 * @param {Map<string, string[]>} [sharedConstants]
 * @returns {{ actions: Array<object>, hasThrow: boolean, throwsInExecute: boolean }}
 */
export function extractActionsFromJs(filePath, source, isBridgeFile, sharedConstants = new Map()) {
  const localConstants = extractStringArrayConstants(source);
  const constants = new Map([...sharedConstants, ...localConstants]);
  /** @type {Array<object>} */
  const actions = [];

  // Look for object literals that contain both `name:` and `effect:` (standard action definitions)
  const nameKeyRe = /\bname\s*:\s*["'`]([A-Za-z][A-Za-z0-9_-]{0,79})["'`]/g;
  const seenSpans = new Set();

  let match;
  while ((match = nameKeyRe.exec(source)) !== null) {
    // Walk backward to the enclosing '{' of this object literal
    let depth = 0;
    let openIdx = -1;
    for (let i = match.index - 1; i >= 0; i -= 1) {
      const ch = source[i];
      if (ch === '}') depth += 1;
      else if (ch === '{') {
        if (depth === 0) {
          openIdx = i;
          break;
        }
        depth -= 1;
      }
    }
    if (openIdx === -1) continue;
    const closeIdx = findMatchingBrace(source, openIdx);
    if (closeIdx === -1 || closeIdx < match.index) continue;
    const spanKey = `${openIdx}:${closeIdx}`;
    if (seenSpans.has(spanKey)) continue;

    const block = source.slice(openIdx, closeIdx + 1);
    const effectMatch = block.match(/\beffect\s*:\s*["'`](read|write|irreversible)["'`]/);
    if (!effectMatch) continue;

    seenSpans.add(spanKey);
    const name = match[1];
    const effect = effectMatch[1];
    const availabilityMatch = block.match(/\bavailability\s*:\s*["'`]([^"'`]+)["'`]/);
    const availability = availabilityMatch ? availabilityMatch[1] : isBridgeFile ? 'bridge' : 'local-only';
    const confirmsInWindow = /\bconfirmsInWindow\s*:\s*true\b/.test(block);
    const hasCallerOriginsProp = /\bcallerOrigins\s*:/.test(block);

    let callerOrigins = null;
    let callerOriginsRaw = null;
    let callerOriginsMalformed = false;
    if (hasCallerOriginsProp) {
      const coMatch = block.match(/\bcallerOrigins\s*:\s*(\[[\s\S]*?\]|[A-Za-z0-9_$.]+)/);
      if (coMatch) {
        const resolved = resolveCallerOrigins(coMatch[1], constants);
        callerOrigins = resolved.origins;
        callerOriginsRaw = resolved.raw;
        callerOriginsMalformed = resolved.malformed;
      } else {
        callerOriginsMalformed = true;
      }
    }

    const hasExpectedVersion = /\bexpectedVersion\b/.test(block);
    const hasPreCheckHint =
      hasExpectedVersion ||
      /\b(check|validate|preview|quote|expectedFee|expectedTotal|refusal|preCheck)\b/i.test(block);
    const executeMatch = block.match(/\bexecute\s*:\s*([A-Za-z0-9_$.]+)/);
    const slyDataMatch = block.match(/\bslyData\s*:\s*(\{[\s\S]*?\})/);

    actions.push({
      name,
      effect,
      availability,
      file: filePath,
      isBridge: isBridgeFile || availability === 'bridge',
      confirmsInWindow,
      hasCallerOriginsProp,
      callerOrigins,
      callerOriginsRaw,
      callerOriginsMalformed,
      hasExpectedVersion,
      hasPreCheckHint,
      executeRef: executeMatch ? executeMatch[1] : null,
      hasSlyData: Boolean(slyDataMatch),
      rawBlock: block,
    });
  }

  // Strip comments before checking throw statements
  const stripped = source
    .replace(/\/\*[\s\S]*?\*\//g, '')
    .replace(/\/\/[^\n]*/g, '');
  const hasThrow = /\bthrow\s+(?:new\s+\w+|["'`{])/.test(stripped);

  // Heuristic: only flag throws if the file contains throw outside DOMParser guard
  const nonDomParserThrows = stripped
    .split('\n')
    .filter((line) => /\bthrow\s+/.test(line))
    .filter((line) => !/DOMParser|browser|Node|test/i.test(line));

  return {
    actions,
    hasThrow,
    throwsInExecute: nonDomParserThrows.length > 0,
  };
}

/**
 * Extracts `<script>` tags and `<meta http-equiv="Content-Security-Policy">` from HTML.
 *
 * @param {string} html
 * @returns {{ externalScripts: string[], inlineScriptCount: number, metaCsp: string[] }}
 */
function parseHtml(html) {
  /** @type {string[]} */
  const externalScripts = [];
  let inlineScriptCount = 0;

  const scriptRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = scriptRe.exec(html)) !== null) {
    const attrs = m[1];
    const body = m[2].trim();
    const srcMatch = attrs.match(/\bsrc\s*=\s*["']([^"']+)["']/i);
    if (srcMatch) {
      const src = srcMatch[1].trim();
      if (/^https?:\/\//i.test(src) || src.startsWith('//')) {
        externalScripts.push(src);
      }
    } else if (body.length > 0) {
      inlineScriptCount += 1;
    }
  }

  /** @type {string[]} */
  const metaCsp = [];
  const metaRe = /<meta\b([^>]*)>/gi;
  while ((m = metaRe.exec(html)) !== null) {
    const attrs = m[1];
    if (/http-equiv\s*=\s*["']Content-Security-Policy["']/i.test(attrs)) {
      const contentMatch = attrs.match(/\bcontent\s*=\s*["']([^"']*)["']/i);
      if (contentMatch) {
        metaCsp.push(contentMatch[1]);
      }
    }
  }

  return { externalScripts, inlineScriptCount, metaCsp };
}

/**
 * Extracts simple `path -> header -> value` rules from Netlify `_headers` syntax.
 * @param {string} content
 * @returns {Array<{ path: string, headers: Record<string, string> }>}
 */
function parseNetlifyHeaders(content) {
  /** @type {Array<{ path: string, headers: Record<string, string> }>} */
  const rules = [];
  let current = null;
  for (const rawLine of content.replace(/\r\n?/g, '\n').split('\n')) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    if (!/^\s/.test(rawLine)) {
      current = { path: trimmed, headers: {} };
      rules.push(current);
    } else if (current) {
      const colonIdx = trimmed.indexOf(':');
      if (colonIdx > 0) {
        const key = trimmed.slice(0, colonIdx).trim().toLowerCase();
        const val = trimmed.slice(colonIdx + 1).trim();
        current.headers[key] = val;
      }
    }
  }
  return rules;
}

/**
 * Extracts header rules from `netlify.toml` (lightweight section parser).
 * @param {string} content
 * @returns {Array<{ path: string, headers: Record<string, string> }>}
 */
function parseNetlifyTomlHeaders(content) {
  /** @type {Array<{ path: string, headers: Record<string, string> }>} */
  const rules = [];
  let current = null;
  let inValues = false;
  for (const rawLine of content.replace(/\r\n?/g, '\n').split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    if (line === '[[headers]]') {
      current = { path: '', headers: {} };
      rules.push(current);
      inValues = false;
      continue;
    }
    if (line === '[headers.values]' && current) {
      inValues = true;
      continue;
    }
    if (line.startsWith('[')) {
      inValues = false;
      continue;
    }
    if (current && !inValues) {
      const forMatch = line.match(/^for\s*=\s*["']([^"']+)["']/);
      if (forMatch) current.path = forMatch[1];
    } else if (current && inValues) {
      const kv = line.match(/^["']?([A-Za-z0-9-]+)["']?\s*=\s*["']([^"']*)["']/);
      if (kv) current.headers[kv[1].toLowerCase()] = kv[2];
    }
  }
  return rules;
}

/**
 * Parses `site.js` for DIALOGS, reviewDetails, and multi-action CRUSE guard heuristics.
 * @param {string} source
 * @returns {{ hasDialogs: boolean, hasReviewDetails: boolean, hasMultiActionGuard: boolean, dialogActions: string[] }}
 */
function parseSiteJs(source) {
  const hasDialogs = /\bDIALOGS\s*=/.test(source);
  const hasReviewDetails = /\breviewDetails\s*\(/.test(source);
  const hasMultiActionGuard = /\bitems\.length\s*>\s*1\b/.test(source);
  /** @type {string[]} */
  const dialogActions = [];

  if (hasDialogs) {
    const idx = source.search(/\bDIALOGS\s*=\s*\{/);
    if (idx !== -1) {
      const openIdx = source.indexOf('{', idx);
      const closeIdx = findMatchingBrace(source, openIdx);
      if (closeIdx !== -1) {
        const block = source.slice(openIdx + 1, closeIdx);
        const keyRe = /(?:^|[\n,{]\s*)(?:["'`]([A-Za-z0-9_<>-]+)["'`]|([A-Za-z_][A-Za-z0-9_-]*))\s*:\s*\{/g;
        let m;
        while ((m = keyRe.exec(block)) !== null) {
          dialogActions.push(m[1] || m[2]);
        }
      }
    }
  }

  return { hasDialogs, hasReviewDetails, hasMultiActionGuard, dialogActions };
}

/**
 * Normalizes a bundle from a Map or Record of POSIX relative file paths.
 *
 * @param {Map<string, string> | Record<string, string>} filesInput
 * @param {{ origin?: string, networkUrl?: string, httpHeaders?: Record<string, Record<string, string>>, redirectTrace?: Array<{ from: string, to: string, status: number, crossOrigin: boolean }> }} [metadata]
 * @returns {object}
 */
export function normalizeBundle(filesInput, metadata = {}) {
  /** @type {Map<string, string>} */
  const files = new Map();
  if (filesInput instanceof Map) {
    for (const [k, v] of filesInput.entries()) {
      files.set(normalizeRelativePath(k), String(v ?? ''));
    }
  } else if (filesInput && typeof filesInput === 'object') {
    for (const [k, v] of Object.entries(filesInput)) {
      files.set(normalizeRelativePath(k), String(v ?? ''));
    }
  } else {
    throw new TypeError('Bundle input must be a Map or plain object of { relativePath: content }.');
  }

  /** @type {Array<{ file: string, error: string }>} */
  const parseErrors = [];

  /** @type {Record<string, unknown> | null} */
  let manifest = null;
  if (files.has('agent-manifest.json')) {
    try {
      manifest = JSON.parse(files.get('agent-manifest.json') ?? '');
    } catch (err) {
      parseErrors.push({ file: 'agent-manifest.json', error: /** @type {Error} */ (err).message });
    }
  }

  /** @type {Record<string, unknown> | null} */
  let links = null;
  if (files.has('links.json')) {
    try {
      links = JSON.parse(files.get('links.json') ?? '');
    } catch (err) {
      parseErrors.push({ file: 'links.json', error: /** @type {Error} */ (err).message });
    }
  }

  /** @type {Record<string, Record<string, unknown>>} */
  const networks = {};
  const manifestNetworks = Array.isArray(manifest?.networks) ? manifest.networks : [];
  /** @type {Set<string>} */
  const referencedNetworkFiles = new Set();

  for (const net of manifestNetworks) {
    if (net && typeof net.hocon === 'string') {
      const normalized = normalizeRelativePath(net.hocon);
      referencedNetworkFiles.add(normalized);
      if (files.has(normalized) && normalized.endsWith('.json')) {
        try {
          networks[normalized] = JSON.parse(files.get(normalized) ?? '');
        } catch (err) {
          parseErrors.push({ file: normalized, error: /** @type {Error} */ (err).message });
        }
      }
    }
  }

  // Also load any other *.network.json files present in the bundle
  for (const [rel, content] of files.entries()) {
    if (rel.endsWith('.network.json') && !Object.hasOwn(networks, rel)) {
      try {
        networks[rel] = JSON.parse(content);
      } catch (err) {
        parseErrors.push({ file: rel, error: /** @type {Error} */ (err).message });
      }
    }
  }

  /** @type {string[]} */
  const hoconFiles = [];
  for (const rel of files.keys()) {
    if (rel.endsWith('.hocon')) {
      hoconFiles.push(rel);
    }
  }

  // Site actions
  let siteActionsInfo = { actions: [], hasThrow: false, throwsInExecute: false };
  if (files.has('site-actions.js')) {
    siteActionsInfo = extractActionsFromJs('site-actions.js', files.get('site-actions.js') ?? '', false);
  }

  // Bridge actions & sibling bridge/*.js files (e.g., booking-window.js, order-window.js)
  /** @type {Map<string, string[]>} */
  const bridgeSharedConstants = new Map();
  if (files.has('bridge/bridge-actions.js')) {
    const bridgeConsts = extractStringArrayConstants(files.get('bridge/bridge-actions.js') ?? '');
    for (const [k, v] of bridgeConsts.entries()) {
      bridgeSharedConstants.set(k, v);
    }
  }
  /** @type {Array<object>} */
  const bridgeActions = [];
  for (const [rel, content] of files.entries()) {
    if (rel.startsWith('bridge/') && rel.endsWith('.js')) {
      const info = extractActionsFromJs(rel, content, true, bridgeSharedConstants);
      bridgeActions.push(...info.actions);
    }
  }

  // site.js
  const siteJsInfo = files.has('site.js')
    ? parseSiteJs(files.get('site.js') ?? '')
    : { hasDialogs: false, hasReviewDetails: false, hasMultiActionGuard: false, dialogActions: [] };

  // index.html
  const htmlInfo = files.has('index.html')
    ? parseHtml(files.get('index.html') ?? '')
    : { externalScripts: [], inlineScriptCount: 0, metaCsp: [] };

  // Hosting configs
  /** @type {Array<{ source: string, path: string, headers: Record<string, string> }>} */
  const hostingHeaders = [];
  let hasHostingConfig = false;

  if (files.has('vercel.json')) {
    hasHostingConfig = true;
    try {
      const vercel = JSON.parse(files.get('vercel.json') ?? '');
      if (Array.isArray(vercel?.headers)) {
        for (const entry of vercel.headers) {
          /** @type {Record<string, string>} */
          const headers = {};
          if (Array.isArray(entry?.headers)) {
            for (const h of entry.headers) {
              if (h && typeof h.key === 'string' && typeof h.value === 'string') {
                headers[h.key.toLowerCase()] = h.value;
              }
            }
          }
          hostingHeaders.push({
            source: 'vercel.json',
            path: String(entry?.source || ''),
            headers,
          });
        }
      }
    } catch (err) {
      parseErrors.push({ file: 'vercel.json', error: /** @type {Error} */ (err).message });
    }
  }

  if (files.has('_headers')) {
    hasHostingConfig = true;
    for (const rule of parseNetlifyHeaders(files.get('_headers') ?? '')) {
      hostingHeaders.push({ source: '_headers', path: rule.path, headers: rule.headers });
    }
  }

  if (files.has('netlify.toml')) {
    hasHostingConfig = true;
    for (const rule of parseNetlifyTomlHeaders(files.get('netlify.toml') ?? '')) {
      hostingHeaders.push({ source: 'netlify.toml', path: rule.path, headers: rule.headers });
    }
  }

  // Optional Ed25519 signature document
  const hasSignatureFile = files.has('agentguard-signature.json');
  /** @type {Record<string, unknown> | null} */
  let signatureDoc = null;
  let signatureMalformed = false;
  if (hasSignatureFile) {
    try {
      signatureDoc = JSON.parse(files.get('agentguard-signature.json') ?? '');
    } catch (err) {
      signatureMalformed = true;
      parseErrors.push({ file: 'agentguard-signature.json', error: /** @type {Error} */ (err).message });
    }
  }

  return {
    files,
    parseErrors,
    manifest,
    links,
    networks,
    referencedNetworkFiles,
    hoconFiles,
    hasSignatureFile,
    signatureDoc,
    signatureMalformed,
    siteActions: siteActionsInfo.actions,
    siteActionsHasThrow: siteActionsInfo.throwsInExecute,
    bridgeActions,
    siteJs: siteJsInfo,
    html: htmlInfo,
    hostingHeaders,
    hasHostingConfig,
    httpHeaders: metadata.httpHeaders || {},
    redirectTrace: Array.isArray(metadata.redirectTrace) ? metadata.redirectTrace : [],
    origin: metadata.origin || '',
    networkUrl: metadata.networkUrl || '',
  };
}
