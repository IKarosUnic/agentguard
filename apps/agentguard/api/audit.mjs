/**
 * Vercel Serverless Function: GET /api/audit
 *
 * Audits any public HTTPS agentic website server-side (zero browser CORS limits),
 * capturing real HTTP response headers (CORS, CSP, XFO, HSTS), cross-origin redirects,
 * and optional multi-hop linked peer audits (`depth=2`, capped at `maxPeers=5`).
 *
 * Query params:
 *   url      (required) public https:// URL
 *   format   (optional) json (default) | sarif | bundle
 *   depth    (optional) 1 (default) | 2
 *   maxPeers (optional) 1..5 (default 5, hard cap 5)
 *
 * Never accepts, forwards, or logs visitor BYOK API keys.
 */

import { VERSION, toSarif } from '../vendor/agentguard-core/index.mjs';
import { auditSiteWithPeers } from './_lib/audit-service.mjs';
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
    const depthRaw = getQueryParam(req, 'depth').trim();
    const maxPeersRaw = getQueryParam(req, 'maxPeers').trim();

    if (!targetUrl) {
      sendJson(res, 400, { ok: false, error: 'Missing required query parameter: url' });
      return;
    }
    if (!['json', 'sarif', 'bundle'].includes(format)) {
      sendJson(res, 400, { ok: false, error: `Invalid format "${format}". Expected json, sarif, or bundle.` });
      return;
    }

    let depth = 1;
    if (depthRaw) {
      if (depthRaw !== '1' && depthRaw !== '2') {
        sendJson(res, 400, { ok: false, error: `Invalid depth "${depthRaw}". Expected 1 or 2.` });
        return;
      }
      depth = Number(depthRaw);
    }

    let maxPeers = 5;
    if (maxPeersRaw) {
      const parsed = Number(maxPeersRaw);
      if (!Number.isInteger(parsed) || parsed < 1) {
        sendJson(res, 400, { ok: false, error: `Invalid maxPeers "${maxPeersRaw}". Expected an integer between 1 and 5.` });
        return;
      }
      maxPeers = Math.min(5, parsed);
    }

    try {
      const result = await auditSiteWithPeers(targetUrl, {
        depth,
        maxPeers,
        loadBundleFn,
      });

      const cacheHeader = { 'Cache-Control': 'public, s-maxage=120, stale-while-revalidate=300' };

      if (format === 'sarif') {
        const sarif = toSarif(result.audit, { toolVersion: VERSION });
        sendJson(res, 200, sarif, {
          ...cacheHeader,
          'Content-Type': 'application/sarif+json; charset=utf-8',
        });
        return;
      }

      const payload = {
        ok: true,
        origin: result.bundle.origin,
        networkUrl: result.bundle.networkUrl,
        depth: result.depth,
        ...(format === 'bundle' ? { files: result.bundle.files } : {}),
        httpHeaders: result.bundle.httpHeaders,
        redirectTrace: result.redirectTrace,
        redirectedCrossOrigin: result.redirectedCrossOrigin,
        effectiveVerdict: result.effectiveVerdict,
        transitiveRisk: result.transitiveRisk,
        transitiveRiskReason: result.transitiveRiskReason,
        peerChain: result.peerChain,
        audit: result.audit,
      };

      sendJson(res, 200, payload, cacheHeader);
    } catch (err) {
      const msg = /** @type {Error} */ (err)?.message || 'Failed to audit remote URL.';
      const isClientError = /invalid url|only https|blocked|dns lookup|credentials/i.test(msg);
      sendJson(res, isClientError ? 400 : 502, { ok: false, error: msg });
    }
  };
}

export default createAuditHandler();
