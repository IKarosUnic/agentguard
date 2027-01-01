/**
 * Vercel Serverless Function: Stateless Read-Only MCP Server over HTTP (`/api/mcp`)
 *
 * Implements JSON-RPC 2.0 MCP (protocolVersion "2025-03-26") with zero external SDK.
 * Strictly read-only, stateless, zero database, zero BYOK key storage/proxying.
 * All target URL fetches run through the shared fail-closed anti-SSRF loader.
 */

import {
  auditSiteWithPeers,
  compareRemoteSites,
  verifySiteSignatureRemote,
} from './_lib/audit-service.mjs';
import { MAX_POST_BODY_BYTES, loadRemoteBundle, readJsonBody } from './_lib/remote-loader.mjs';

const PROTOCOL_VERSION = '2025-03-26';
const SERVER_INFO = { name: 'agentguard-suite-mcp', version: '1.0.0' };

const COMMON_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Accept, Mcp-Session-Id',
  'X-Content-Type-Options': 'nosniff',
};

export const MCP_TOOLS = [
  {
    name: 'audit_agentic_site',
    description:
      'Audit a public HTTPS Open Agentic Website for MVP Profile 0.3 security risks, Ed25519 signature status, cross-origin redirects, and optional 2-hop linked peer supply-chain risk.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['url'],
      properties: {
        url: {
          type: 'string',
          format: 'uri',
          description: 'Public https:// URL of the Open Agentic Website to audit.',
        },
        depth: {
          type: 'integer',
          enum: [1, 2],
          description: '1 for root site only (default), 2 to also audit up to 5 linked HTTPS peers.',
        },
      },
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: 'verify_site_signature',
    description:
      'Verify a public HTTPS Open Agentic Website Ed25519 publisher signature (agentguard-signature.json) fail-closed against its live artifacts.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['url'],
      properties: {
        url: {
          type: 'string',
          format: 'uri',
          description: 'Public https:// URL of the site to verify.',
        },
        trustedKeyId: {
          type: 'string',
          description: 'Optional 16-hex-char Ed25519 keyId to enforce against key rotation.',
        },
      },
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
  {
    name: 'compare_agentic_sites',
    description:
      'Compare two public HTTPS Open Agentic Websites for semantic drift, instruction diffs, action-effect downgrades, bridge origin changes, and Ed25519 signature regressions.',
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['baselineUrl', 'candidateUrl'],
      properties: {
        baselineUrl: {
          type: 'string',
          format: 'uri',
          description: 'Public https:// URL of the baseline site.',
        },
        candidateUrl: {
          type: 'string',
          format: 'uri',
          description: 'Public https:// URL of the candidate site to compare against baselineUrl.',
        },
      },
    },
    annotations: { readOnlyHint: true, openWorldHint: true },
  },
];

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

function jsonRpcError(res, status, id, code, message) {
  sendJson(
    res,
    status,
    {
      jsonrpc: '2.0',
      id: id ?? null,
      error: { code, message },
    },
    { 'Cache-Control': 'no-store' }
  );
}

function toolResult(res, id, payload, isError = false) {
  sendJson(
    res,
    200,
    {
      jsonrpc: '2.0',
      id: id ?? null,
      result: {
        content: [{ type: 'text', text: JSON.stringify(payload) }],
        structuredContent: payload,
        isError,
      },
    },
    { 'Cache-Control': 'no-store' }
  );
}

export function createMcpHandler({ loadBundleFn = loadRemoteBundle } = {}) {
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
      sendJson(
        res,
        200,
        {
          ok: true,
          name: SERVER_INFO.name,
          version: SERVER_INFO.version,
          protocolVersion: PROTOCOL_VERSION,
          transport: 'streamable-http',
          readOnly: true,
          stateless: true,
          endpoint: 'https://agentguard-pink.vercel.app/api/mcp',
          tools: MCP_TOOLS,
        },
        { 'Cache-Control': 'public, s-maxage=300' }
      );
      return;
    }

    if (method !== 'POST') {
      sendJson(
        res,
        405,
        { ok: false, error: 'Method not allowed. Use GET, POST, or OPTIONS.' },
        { 'Cache-Control': 'no-store' }
      );
      return;
    }

    let rpc;
    try {
      rpc = await readJsonBody(req, MAX_POST_BODY_BYTES);
    } catch (err) {
      const code = Number(/** @type {any} */ (err)?.statusCode) || 400;
      if (code === 413) {
        jsonRpcError(res, 413, null, -32600, /** @type {Error} */ (err)?.message || 'Request body too large.');
      } else {
        jsonRpcError(res, 400, null, -32700, 'Parse error: invalid JSON.');
      }
      return;
    }

    if (!rpc || typeof rpc !== 'object' || Array.isArray(rpc) || rpc.jsonrpc !== '2.0' || typeof rpc.method !== 'string') {
      jsonRpcError(res, 400, rpc?.id ?? null, -32600, 'Invalid Request: expected JSON-RPC 2.0 object with string method.');
      return;
    }

    const id = rpc.id;
    const rpcMethod = rpc.method;
    const params = rpc.params && typeof rpc.params === 'object' ? rpc.params : {};

    if (rpcMethod === 'notifications/initialized') {
      res.statusCode = 202;
      for (const [k, v] of Object.entries(COMMON_HEADERS)) {
        res.setHeader(k, v);
      }
      res.setHeader('Cache-Control', 'no-store');
      res.end();
      return;
    }

    if (rpcMethod === 'initialize') {
      sendJson(
        res,
        200,
        {
          jsonrpc: '2.0',
          id: id ?? null,
          result: {
            protocolVersion: PROTOCOL_VERSION,
            capabilities: { tools: {} },
            serverInfo: SERVER_INFO,
          },
        },
        { 'Cache-Control': 'no-store' }
      );
      return;
    }

    if (rpcMethod === 'ping') {
      sendJson(res, 200, { jsonrpc: '2.0', id: id ?? null, result: {} }, { 'Cache-Control': 'no-store' });
      return;
    }

    if (rpcMethod === 'tools/list') {
      sendJson(
        res,
        200,
        {
          jsonrpc: '2.0',
          id: id ?? null,
          result: { tools: MCP_TOOLS },
        },
        { 'Cache-Control': 'no-store' }
      );
      return;
    }

    if (rpcMethod === 'tools/call') {
      const toolName = typeof params.name === 'string' ? params.name : '';
      const args = params.arguments && typeof params.arguments === 'object' ? params.arguments : {};

      if (!MCP_TOOLS.some((t) => t.name === toolName)) {
        jsonRpcError(res, 200, id, -32602, `Unknown tool "${toolName}".`);
        return;
      }

      try {
        if (toolName === 'audit_agentic_site') {
          const url = typeof args.url === 'string' ? args.url.trim() : '';
          if (!url) throw new Error('Missing required argument: url');
          const depth = args.depth === undefined ? 1 : Number(args.depth);
          if (depth !== 1 && depth !== 2) throw new Error('Invalid depth: expected 1 or 2.');
          const resAudit = await auditSiteWithPeers(url, { depth, loadBundleFn });
          toolResult(res, id, {
            ok: true,
            origin: resAudit.bundle.origin,
            networkUrl: resAudit.bundle.networkUrl,
            depth: resAudit.depth,
            effectiveVerdict: resAudit.effectiveVerdict,
            transitiveRisk: resAudit.transitiveRisk,
            transitiveRiskReason: resAudit.transitiveRiskReason,
            redirectedCrossOrigin: resAudit.redirectedCrossOrigin,
            redirectTrace: resAudit.redirectTrace,
            peerChain: resAudit.peerChain,
            audit: resAudit.audit,
          });
          return;
        }

        if (toolName === 'verify_site_signature') {
          const url = typeof args.url === 'string' ? args.url.trim() : '';
          if (!url) throw new Error('Missing required argument: url');
          const trustedKeyId = typeof args.trustedKeyId === 'string' ? args.trustedKeyId.trim() : null;
          const resSig = await verifySiteSignatureRemote(url, { trustedKeyId, loadBundleFn });
          toolResult(res, id, resSig);
          return;
        }

        if (toolName === 'compare_agentic_sites') {
          const baselineUrl = typeof args.baselineUrl === 'string' ? args.baselineUrl.trim() : '';
          const candidateUrl = typeof args.candidateUrl === 'string' ? args.candidateUrl.trim() : '';
          if (!baselineUrl || !candidateUrl) {
            throw new Error('Missing required arguments: baselineUrl and candidateUrl.');
          }
          const resCmp = await compareRemoteSites({ baselineUrl, candidateUrl, loadBundleFn });
          toolResult(res, id, resCmp);
          return;
        }
      } catch (err) {
        const safeMsg = /** @type {Error} */ (err)?.message || 'Tool execution failed.';
        toolResult(res, id, { ok: false, error: safeMsg }, true);
        return;
      }
    }

    jsonRpcError(res, 200, id, -32601, `Method not found: "${rpcMethod}".`);
  };
}

export default createMcpHandler();
