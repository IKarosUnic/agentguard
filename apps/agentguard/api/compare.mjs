/**
 * Vercel Serverless Function: GET & POST /api/compare
 *
 * Compares two public HTTPS Open Agentic Websites (GET ?baseline=<url>&candidate=<url>)
 * or verifies a caller-supplied `agentguard-pins.json` snapshot against a live HTTPS candidate (POST).
 *
 * Never accepts, forwards, or logs visitor BYOK API keys.
 */

import { compareRemoteSites } from './_lib/audit-service.mjs';
import { MAX_POST_BODY_BYTES, loadRemoteBundle, readJsonBody } from './_lib/remote-loader.mjs';

const COMMON_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept',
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

export function createCompareHandler({ loadBundleFn = loadRemoteBundle } = {}) {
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

    if (method === 'GET') {
      const baselineUrl = getQueryParam(req, 'baseline').trim();
      const candidateUrl = getQueryParam(req, 'candidate').trim();
      if (!baselineUrl || !candidateUrl) {
        sendJson(
          res,
          400,
          { ok: false, error: 'Missing required query parameters: baseline and candidate.' },
          { 'Cache-Control': 'no-store' }
        );
        return;
      }

      try {
        const result = await compareRemoteSites({ baselineUrl, candidateUrl, loadBundleFn });
        sendJson(res, 200, result, { 'Cache-Control': 'public, s-maxage=60, stale-while-revalidate=180' });
      } catch (err) {
        const msg = /** @type {Error} */ (err)?.message || 'Failed to compare remote URLs.';
        const isClientError = /invalid url|only https|blocked|dns lookup|credentials|invalid pinsnapshot/i.test(msg);
        sendJson(res, isClientError ? 400 : 502, { ok: false, error: msg }, { 'Cache-Control': 'no-store' });
      }
      return;
    }

    if (method === 'POST') {
      let body;
      try {
        body = await readJsonBody(req, MAX_POST_BODY_BYTES);
      } catch (err) {
        const code = Number(/** @type {any} */ (err)?.statusCode) || 400;
        sendJson(res, code, { ok: false, error: /** @type {Error} */ (err)?.message || 'Invalid request body.' }, { 'Cache-Control': 'no-store' });
        return;
      }

      const pinSnapshot = body?.pinSnapshot;
      const candidateUrl = typeof body?.candidateUrl === 'string' ? body.candidateUrl.trim() : '';
      if (!pinSnapshot || typeof pinSnapshot !== 'object') {
        sendJson(res, 400, { ok: false, error: 'Missing required field: pinSnapshot (object).' }, { 'Cache-Control': 'no-store' });
        return;
      }
      if (!candidateUrl) {
        sendJson(res, 400, { ok: false, error: 'Missing required field: candidateUrl (https:// URL).' }, { 'Cache-Control': 'no-store' });
        return;
      }

      try {
        const result = await compareRemoteSites({ pinSnapshot, candidateUrl, loadBundleFn });
        sendJson(res, 200, result, { 'Cache-Control': 'no-store' });
      } catch (err) {
        const msg = /** @type {Error} */ (err)?.message || 'Failed to compare pinSnapshot against candidateUrl.';
        const isClientError = /invalid url|only https|blocked|dns lookup|credentials|invalid pinsnapshot/i.test(msg);
        sendJson(res, isClientError ? 400 : 502, { ok: false, error: msg }, { 'Cache-Control': 'no-store' });
      }
      return;
    }

    sendJson(res, 405, { ok: false, error: 'Method not allowed. Use GET or POST.' }, { 'Cache-Control': 'no-store' });
  };
}

export default createCompareHandler();
