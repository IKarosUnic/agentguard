/**
 * Vercel Serverless Function: GET /api/badge
 *
 * Emits a dynamic, Edge-cached SVG badge showing the live AgentGuard score, grade,
 * Ed25519 signature status, and optional 2-hop peer supply-chain risk for any public HTTPS site.
 *
 * Usage in README.md:
 *   [![AgentGuard Security Score](https://agentguard-pink.vercel.app/api/badge?url=https%3A%2F%2Fyour-site.example%2F)](https://agentguard-pink.vercel.app/?url=https%3A%2F%2Fyour-site.example%2F)
 */

import { auditSiteWithPeers } from './_lib/audit-service.mjs';
import { loadRemoteBundle } from './_lib/remote-loader.mjs';

const GRADE_COLORS = {
  A: '#166534',
  B: '#0f766e',
  C: '#0369a1',
  D: '#b45309',
  F: '#991b1b',
};

function escapeXml(raw) {
  return String(raw || '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

export function renderBadgeSvg({ label = 'AgentGuard', value = 'unchecked', color = '#64748b' }) {
  const safeLabel = escapeXml(label);
  const safeValue = escapeXml(value);
  const labelWidth = Math.max(76, label.length * 6.8 + 16);
  const valueWidth = Math.max(76, value.length * 6.5 + 16);
  const totalWidth = Math.round(labelWidth + valueWidth);
  const labelX = Math.round(labelWidth / 2);
  const valueX = Math.round(labelWidth + valueWidth / 2);

  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${totalWidth}" height="20" role="img" aria-label="${safeLabel}: ${safeValue}">`,
    `<title>${safeLabel}: ${safeValue}</title>`,
    `<clipPath id="r"><rect width="${totalWidth}" height="20" rx="3" fill="#fff"/></clipPath>`,
    `<g clip-path="url(#r)">`,
    `<rect width="${Math.round(labelWidth)}" height="20" fill="#0f172a"/>`,
    `<rect x="${Math.round(labelWidth)}" width="${Math.round(valueWidth)}" height="20" fill="${escapeXml(color)}"/>`,
    `</g>`,
    `<g fill="#fff" text-anchor="middle" font-family="ui-sans-serif,system-ui,-apple-system,Segoe UI,sans-serif" font-size="11" font-weight="600">`,
    `<text x="${labelX}" y="14">${safeLabel}</text>`,
    `<text x="${valueX}" y="14">${safeValue}</text>`,
    `</g>`,
    `</svg>`,
  ].join('');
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

function sendSvg(res, status, svg, cacheControl = 'public, s-maxage=300, stale-while-revalidate=600') {
  res.statusCode = status;
  res.setHeader('Content-Type', 'image/svg+xml; charset=utf-8');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Cache-Control', cacheControl);
  res.end(svg);
}

export function createBadgeHandler({ loadBundleFn = loadRemoteBundle } = {}) {
  return async function handler(req, res) {
    const method = String(req.method || 'GET').toUpperCase();
    if (method === 'OPTIONS') {
      res.statusCode = 204;
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
      res.end();
      return;
    }
    if (method !== 'GET') {
      sendSvg(res, 405, renderBadgeSvg({ value: 'method not allowed', color: '#64748b' }), 'no-store');
      return;
    }

    const targetUrl = getQueryParam(req, 'url').trim();
    if (!targetUrl) {
      sendSvg(res, 400, renderBadgeSvg({ value: 'missing url', color: '#64748b' }), 'no-store');
      return;
    }

    const depth = getQueryParam(req, 'depth').trim() === '2' ? 2 : 1;

    try {
      const result = await auditSiteWithPeers(targetUrl, { depth, loadBundleFn });
      const score = result.audit.summary.score;
      const grade = result.audit.summary.grade;
      const sigStatus = result.audit.metadata?.signatureVerification?.status || 'unsigned';

      let value = `${score}/100 ${grade}`;
      let color = GRADE_COLORS[grade] || '#64748b';
      if (result.redirectedCrossOrigin) {
        value = 'Redirect Trap';
        color = '#991b1b';
      } else if (sigStatus !== 'valid' && sigStatus !== 'unsigned' && sigStatus !== 'unsupported_runtime') {
        value = `${score}/100 ${grade} · Tampered`;
        color = '#991b1b';
      } else if (result.transitiveRisk) {
        value = `${score}/100 ${grade} · Peer Risk`;
        color = '#b45309';
      } else if (sigStatus === 'valid') {
        value = `${score}/100 ${grade} · Ed25519`;
      }

      sendSvg(res, 200, renderBadgeSvg({ label: 'AgentGuard', value, color }));
    } catch {
      sendSvg(res, 200, renderBadgeSvg({ label: 'AgentGuard', value: 'audit error', color: '#64748b' }), 'public, s-maxage=60');
    }
  };
}

export default createBadgeHandler();
