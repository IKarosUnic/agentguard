/**
 * Vercel Serverless Function: GET /api/audit
 *
 * Audits any public HTTPS agentic website server-side (zero browser CORS limits),
 * capturing real HTTP response headers (CORS, CSP, XFO, HSTS) and cross-origin redirects.
 *
 * Query params:
 *   url    (required) public https:// URL
 *   format (optional) json (default) | sarif | bundle
 *
 * Never accepts, forwards, or logs visitor BYOK API keys.
 */

import { VERSION, auditBundle, toSarif } from '../vendor/agentguard-core/index.mjs';
import { loadRemoteBundle } from './_lib/remote-loader.mjs';

const COMMON_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, OPTIONS',
  'X-Content-Type-Options': 'nosniff',
};

function sendJson(res, status, payload, extraHeaders = {}) {
  res.statusCode = status;
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    ...COMMON_HEADERS,
    ...extraHeaders,
  };
  for (const [k, v] of Object.entries(headers)) {
    res.setHeader(k, v);
  }
  res.end(`${JSON.stringify(payload, null, 2)}\n`);
}

function getQueryParam(req, name) {
  if (req.query && req.query[name] !== undefined) {
    return Array.isArray(req.query[name]) ? String(req.query[name][0] || '') : String(req.query[name] || '');
  }
  try {
    const u = new URL(req.url || '/', 'https://agentguard.local');
    return u.searchParams.get(name) || '';
  } catch {
    return '';
  }
}

export function createAuditHandler({ loadBundleFn = loadRemoteBundle } = {}) {
  return async function handler(req, res) {
    const method = String(req.method || 'GET').toUpperCase();
    if (method === 'OPTIONS') {
      res.statusCode = 204;
      for (const [k, v] of Object.entries(COMMON_HEADERS)) {
        res.setHeader(k, v);
      }
      res.end();
      return;
    }
    if (method !== 'GET') {
      sendJson(res, 405, { ok: false, error: 'Method not allowed. Use GET.' });
      return;
    }

    const targetUrl = getQueryParam(req, 'url').trim();
    const format = (getQueryParam(req, 'format') || 'json').toLowerCase();
    if (!targetUrl) {
      sendJson(res, 400, { ok: false, error: 'Missing required query parameter: url' });
      return;
    }
    if (!['json', 'sarif', 'bundle'].includes(format)) {
      sendJson(res, 400, { ok: false, error: `Invalid format "${format}". Expected json, sarif, or bundle.` });
      return;
    }

    try {
      const bundle = await loadBundleFn(targetUrl);
      const audit = await auditBundle(bundle.files, {
        origin: bundle.origin,
        networkUrl: bundle.networkUrl,
        httpHeaders: bundle.httpHeaders,
        redirectTrace: bundle.redirectTrace,
      });

      const cacheHeader = { 'Cache-Control': 'public, s-maxage=120, stale-while-revalidate=300' };

      if (format === 'sarif') {
        const sarif = toSarif(audit, { toolVersion: VERSION });
        sendJson(res, 200, sarif, {
          ...cacheHeader,
          'Content-Type': 'application/sarif+json; charset=utf-8',
        });
        return;
      }

      if (format === 'bundle') {
        sendJson(
          res,
          200,
          {
            ok: true,
            origin: bundle.origin,
            networkUrl: bundle.networkUrl,
            files: bundle.files,
            httpHeaders: bundle.httpHeaders,
            redirectTrace: bundle.redirectTrace,
            audit,
          },
          cacheHeader
        );
        return;
      }

      sendJson(
        res,
        200,
        {
          ok: true,
          origin: bundle.origin,
          networkUrl: bundle.networkUrl,
          httpHeaders: bundle.httpHeaders,
          redirectTrace: bundle.redirectTrace,
          audit,
        },
        cacheHeader
      );
    } catch (err) {
      const msg = /** @type {Error} */ (err)?.message || 'Failed to audit remote URL.';
      const isClientError = /invalid url|only https|blocked|dns lookup|credentials/i.test(msg);
      sendJson(res, isClientError ? 400 : 502, { ok: false, error: msg });
    }
  };
}

export default createAuditHandler();
