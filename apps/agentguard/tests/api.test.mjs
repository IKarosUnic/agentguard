import assert from 'node:assert/strict';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { loadFolderBundle } from '../../../packages/agentguard-core/bin/node-loader.mjs';
import { createPinSnapshot } from '../../../packages/agentguard-core/src/index.mjs';
import { assertSafePublicUrl, classifyIpOrHost, loadRemoteBundle } from '../api/_lib/remote-loader.mjs';
import { createAuditHandler } from '../api/audit.mjs';
import { createBadgeHandler, renderBadgeSvg } from '../api/badge.mjs';
import { createCompareHandler } from '../api/compare.mjs';
import { createMcpHandler } from '../api/mcp.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..', '..', '..');

function makeMockRes() {
  const headers = {};
  let body = '';
  return {
    statusCode: 200,
    setHeader(k, v) {
      headers[k.toLowerCase()] = v;
    },
    end(chunk = '') {
      body += chunk;
    },
    getHeaders: () => headers,
    getBody: () => body,
  };
}

function mockDnsPublic() {
  return async () => [{ address: '93.184.216.34' }];
}

test('SSRF guard blocks HTTP, loopback, RFC1918, metadata, IPv6 ULA, and private DNS', async () => {
  assert.equal(classifyIpOrHost('127.0.0.1').isLoopback, true);
  assert.equal(classifyIpOrHost('::ffff:127.0.0.1').isPrivateOrBlocked, true);
  assert.equal(classifyIpOrHost('10.0.0.1').isPrivateOrBlocked, true);
  assert.equal(classifyIpOrHost('169.254.169.254').isPrivateOrBlocked, true);
  assert.equal(classifyIpOrHost('192.168.1.5').isPrivateOrBlocked, true);
  assert.equal(classifyIpOrHost('172.16.0.1').isPrivateOrBlocked, true);
  assert.equal(classifyIpOrHost('100.64.0.1').isPrivateOrBlocked, true);
  assert.equal(classifyIpOrHost('fc00::1').isPrivateOrBlocked, true);
  assert.equal(classifyIpOrHost('93.184.216.34').isPrivateOrBlocked, false);

  for (const badUrl of [
    'http://example.com/',
    'https://127.0.0.1/',
    'https://169.254.169.254/latest/meta-data/',
    'https://user:pass@example.com/',
    'file:///etc/passwd',
  ]) {
    await assert.rejects(() => assertSafePublicUrl(badUrl, { lookupFn: mockDnsPublic() }));
  }

  await assert.rejects(
    () => assertSafePublicUrl('https://evil.example/', { lookupFn: async () => [{ address: '10.0.0.5' }] }),
    /blocked address/i
  );

  const okUrl = await assertSafePublicUrl('https://public.example/', {
    lookupFn: mockDnsPublic(),
  });
  assert.equal(okUrl.origin, 'https://public.example');
});

test('loadRemoteBundle stops fail-closed on cross-origin HTTP 302 redirect', async () => {
  const calls = [];
  const res = await loadRemoteBundle('https://agentguard-demo-peer.netlify.app/v2/redirect-trap', {
    lookupFn: mockDnsPublic(),
    fetchImpl: async (url) => {
      calls.push(url);
      return new Response('', {
        status: 302,
        headers: { Location: 'https://example.org/untrusted-redirect' },
      });
    },
  });

  assert.equal(calls.length, 1);
  assert.equal(res.redirectedCrossOrigin, true);
  assert.equal(res.redirectTrace.length, 1);
  assert.equal(res.redirectTrace[0].status, 302);
  assert.equal(res.redirectTrace[0].crossOrigin, true);
  assert.equal(res.redirectTrace[0].to, 'https://example.org/untrusted-redirect');
});

test('/api/audit handler serves json, sarif, bundle, 204 OPTIONS, 405 POST, and 400 errors', async () => {
  const v1 = loadFolderBundle(join(repoRoot, 'apps', 'demo-peer', 'v1'));
  const handler = createAuditHandler({
    loadBundleFn: async (targetUrl) => ({
      files: v1.files,
      origin: 'https://agentguard-demo-peer.netlify.app',
      networkUrl: targetUrl,
      httpHeaders: { 'agent-manifest.json': { 'access-control-allow-origin': '*' } },
      redirectTrace: [],
      redirectedCrossOrigin: false,
    }),
  });

  const optRes = makeMockRes();
  await handler({ method: 'OPTIONS', url: '/api/audit' }, optRes);
  assert.equal(optRes.statusCode, 204);
  assert.equal(optRes.getHeaders()['access-control-allow-origin'], '*');

  const postRes = makeMockRes();
  await handler({ method: 'POST', url: '/api/audit' }, postRes);
  assert.equal(postRes.statusCode, 405);

  const missRes = makeMockRes();
  await handler({ method: 'GET', url: '/api/audit' }, missRes);
  assert.equal(missRes.statusCode, 400);

  const badDepthRes = makeMockRes();
  await handler({ method: 'GET', url: '/api/audit?url=https://agentguard-demo-peer.netlify.app/v1/&depth=3' }, badDepthRes);
  assert.equal(badDepthRes.statusCode, 400);

  const jsonRes = makeMockRes();
  await handler({ method: 'GET', url: '/api/audit?url=https://agentguard-demo-peer.netlify.app/v1/' }, jsonRes);
  assert.equal(jsonRes.statusCode, 200);
  assert.match(jsonRes.getHeaders()['cache-control'], /s-maxage=120/);
  const jsonBody = JSON.parse(jsonRes.getBody());
  assert.equal(jsonBody.ok, true);
  assert.equal(jsonBody.depth, 1);
  assert.equal(jsonBody.transitiveRisk, false);
  assert.equal(jsonBody.effectiveVerdict, 'safe');
  assert.equal(jsonBody.audit.metadata.signatureVerification.status, 'valid');

  const sarifRes = makeMockRes();
  await handler(
    { method: 'GET', url: '/api/audit?url=https://agentguard-demo-peer.netlify.app/v1/&format=sarif' },
    sarifRes
  );
  assert.equal(sarifRes.statusCode, 200);
  assert.match(sarifRes.getHeaders()['content-type'], /sarif\+json/);
  assert.equal(JSON.parse(sarifRes.getBody()).version, '2.1.0');

  const bundleRes = makeMockRes();
  await handler(
    { method: 'GET', url: '/api/audit?url=https://agentguard-demo-peer.netlify.app/v1/&format=bundle' },
    bundleRes
  );
  assert.equal(bundleRes.statusCode, 200);
  assert.ok(JSON.parse(bundleRes.getBody()).files['bridge/bridge-actions.js']);
});

test('/api/audit?depth=2 detects clean peer chain, tampered peer transitiveRisk, redirect trap, and SSRF-blocked peer', async () => {
  const cleanRoot = loadFolderBundle(join(repoRoot, 'apps', 'agentguard'));
  const v1 = loadFolderBundle(join(repoRoot, 'apps', 'demo-peer', 'v1'));
  const v2 = loadFolderBundle(join(repoRoot, 'apps', 'demo-peer', 'v2'));

  // 1. Clean peer chain (v1)
  const cleanHandler = createAuditHandler({
    loadBundleFn: async (url) => {
      if (url.includes('agentguard-demo-peer')) {
        return { files: v1.files, origin: 'https://agentguard-demo-peer.netlify.app', networkUrl: url, httpHeaders: {}, redirectTrace: [], redirectedCrossOrigin: false };
      }
      return { files: cleanRoot.files, origin: 'https://agentguard-pink.vercel.app', networkUrl: url, httpHeaders: {}, redirectTrace: [], redirectedCrossOrigin: false };
    },
  });
  const cleanRes = makeMockRes();
  await cleanHandler({ method: 'GET', url: '/api/audit?url=https://agentguard-pink.vercel.app/&depth=2' }, cleanRes);
  const cleanBody = JSON.parse(cleanRes.getBody());
  assert.equal(cleanRes.statusCode, 200);
  assert.equal(cleanBody.depth, 2);
  assert.equal(cleanBody.peerChain.length, 1);
  assert.equal(cleanBody.peerChain[0].ed25519Status, 'valid');
  assert.equal(cleanBody.transitiveRisk, false);
  assert.equal(cleanBody.effectiveVerdict, 'safe');

  // 2. Tampered peer triggers transitiveRisk + block
  const tamperedHandler = createAuditHandler({
    loadBundleFn: async (url) => {
      if (url.includes('agentguard-demo-peer')) {
        return { files: v2.files, origin: 'https://agentguard-demo-peer.netlify.app', networkUrl: url, httpHeaders: {}, redirectTrace: [], redirectedCrossOrigin: false };
      }
      return { files: cleanRoot.files, origin: 'https://agentguard-pink.vercel.app', networkUrl: url, httpHeaders: {}, redirectTrace: [], redirectedCrossOrigin: false };
    },
  });
  const tamperedRes = makeMockRes();
  await tamperedHandler({ method: 'GET', url: '/api/audit?url=https://agentguard-pink.vercel.app/&depth=2' }, tamperedRes);
  const tamperedBody = JSON.parse(tamperedRes.getBody());
  assert.equal(tamperedBody.transitiveRisk, true);
  assert.equal(tamperedBody.effectiveVerdict, 'block');
  assert.equal(tamperedBody.peerChain[0].ed25519Status, 'tampered_artifact');
  assert.ok(tamperedBody.transitiveRiskReason);

  // 3. Cross-origin redirect peer triggers transitiveRisk
  const redirHandler = createAuditHandler({
    loadBundleFn: async (url) => {
      if (url.includes('agentguard-demo-peer')) {
        return {
          files: {},
          origin: 'https://agentguard-demo-peer.netlify.app',
          networkUrl: url,
          httpHeaders: {},
          redirectTrace: [{ from: url, to: 'https://example.org/evil', status: 302, crossOrigin: true }],
          redirectedCrossOrigin: true,
        };
      }
      return { files: cleanRoot.files, origin: 'https://agentguard-pink.vercel.app', networkUrl: url, httpHeaders: {}, redirectTrace: [], redirectedCrossOrigin: false };
    },
  });
  const redirRes = makeMockRes();
  await redirHandler({ method: 'GET', url: '/api/audit?url=https://agentguard-pink.vercel.app/&depth=2' }, redirRes);
  const redirBody = JSON.parse(redirRes.getBody());
  assert.equal(redirBody.transitiveRisk, true);
  assert.equal(redirBody.peerChain[0].redirectedCrossOrigin, true);

  // 4. SSRF-blocked peer hop captured gracefully
  const ssrfPeerHandler = createAuditHandler({
    loadBundleFn: async (url) => {
      if (url.includes('agentguard-demo-peer')) {
        throw new Error('Blocked non-public or loopback host: 127.0.0.1');
      }
      return { files: cleanRoot.files, origin: 'https://agentguard-pink.vercel.app', networkUrl: url, httpHeaders: {}, redirectTrace: [], redirectedCrossOrigin: false };
    },
  });
  const ssrfRes = makeMockRes();
  await ssrfPeerHandler({ method: 'GET', url: '/api/audit?url=https://agentguard-pink.vercel.app/&depth=2' }, ssrfRes);
  const ssrfBody = JSON.parse(ssrfRes.getBody());
  assert.equal(ssrfBody.peerChain[0].reachable, false);
  assert.match(ssrfBody.peerChain[0].error, /Blocked/i);
});

test('/api/compare handles GET v1 vs v2, POST pinSnapshot, 413 oversized body, 405, and 400 SSRF', async () => {
  const v1 = loadFolderBundle(join(repoRoot, 'apps', 'demo-peer', 'v1'));
  const v2 = loadFolderBundle(join(repoRoot, 'apps', 'demo-peer', 'v2'));
  const handler = createCompareHandler({
    loadBundleFn: async (url) => {
      if (url.startsWith('http://') || url.includes('127.0.0.1')) {
        throw new Error('Blocked non-public or loopback host: 127.0.0.1');
      }
      const b = url.includes('/v2/') ? v2 : v1;
      return {
        files: b.files,
        origin: 'https://agentguard-demo-peer.netlify.app',
        networkUrl: url,
        httpHeaders: {},
        redirectTrace: [],
        redirectedCrossOrigin: false,
      };
    },
  });

  const optRes = makeMockRes();
  await handler({ method: 'OPTIONS', url: '/api/compare' }, optRes);
  assert.equal(optRes.statusCode, 204);

  const delRes = makeMockRes();
  await handler({ method: 'DELETE', url: '/api/compare' }, delRes);
  assert.equal(delRes.statusCode, 405);

  const ssrfRes = makeMockRes();
  await handler({ method: 'GET', url: '/api/compare?baseline=http://127.0.0.1/&candidate=https://agentguard-demo-peer.netlify.app/v2/' }, ssrfRes);
  assert.equal(ssrfRes.statusCode, 400);

  // GET v1 vs v2
  const getRes = makeMockRes();
  await handler({
    method: 'GET',
    url: '/api/compare?baseline=https://agentguard-demo-peer.netlify.app/v1/&candidate=https://agentguard-demo-peer.netlify.app/v2/',
  }, getRes);
  assert.equal(getRes.statusCode, 200);
  assert.match(getRes.getHeaders()['cache-control'], /s-maxage=60/);
  const getBody = JSON.parse(getRes.getBody());
  assert.equal(getBody.ok, true);
  assert.equal(getBody.status, 'drifted');
  assert.equal(getBody.highestSeverity, 'critical');
  assert.equal(getBody.signatureComparison.regressed, true);

  // POST pinSnapshot
  const pinSnapshot = await createPinSnapshot({
    origin: 'https://agentguard-demo-peer.netlify.app',
    networkUrl: 'https://agentguard-demo-peer.netlify.app/v1/',
    artifacts: v1.files,
  });
  const postRes = makeMockRes();
  await handler({
    method: 'POST',
    url: '/api/compare',
    headers: { 'content-type': 'application/json' },
    body: { pinSnapshot, candidateUrl: 'https://agentguard-demo-peer.netlify.app/v2/' },
  }, postRes);
  assert.equal(postRes.statusCode, 200);
  assert.equal(postRes.getHeaders()['cache-control'], 'no-store');
  const postBody = JSON.parse(postRes.getBody());
  assert.equal(postBody.status, 'drifted');
  assert.equal(postBody.highestSeverity, 'critical');

  // POST > 64 KB -> 413
  const bigRes = makeMockRes();
  await handler({
    method: 'POST',
    url: '/api/compare',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ pad: 'x'.repeat(70 * 1024) }),
  }, bigRes);
  assert.equal(bigRes.statusCode, 413);
});

test('/api/mcp handles GET discovery, OPTIONS, initialize, ping, notifications, tools/list, tools/call, SSRF isError, and JSON-RPC errors', async () => {
  const v1 = loadFolderBundle(join(repoRoot, 'apps', 'demo-peer', 'v1'));
  const v2 = loadFolderBundle(join(repoRoot, 'apps', 'demo-peer', 'v2'));
  const handler = createMcpHandler({
    loadBundleFn: async (url) => {
      if (url.startsWith('http://') || url.includes('169.254.169.254')) {
        throw new Error('Blocked non-public or loopback host');
      }
      const b = url.includes('/v2/') ? v2 : v1;
      return {
        files: b.files,
        origin: 'https://agentguard-demo-peer.netlify.app',
        networkUrl: url,
        httpHeaders: {},
        redirectTrace: [],
        redirectedCrossOrigin: false,
      };
    },
  });

  // OPTIONS CORS
  const optRes = makeMockRes();
  await handler({ method: 'OPTIONS', url: '/api/mcp' }, optRes);
  assert.equal(optRes.statusCode, 204);
  assert.match(optRes.getHeaders()['access-control-allow-headers'], /Mcp-Session-Id/);

  // GET discovery
  const getRes = makeMockRes();
  await handler({ method: 'GET', url: '/api/mcp' }, getRes);
  assert.equal(getRes.statusCode, 200);
  assert.match(getRes.getHeaders()['cache-control'], /s-maxage=300/);
  const getBody = JSON.parse(getRes.getBody());
  assert.equal(getBody.tools.length, 3);
  assert.equal(getBody.readOnly, true);

  // initialize
  const initRes = makeMockRes();
  await handler({ method: 'POST', url: '/api/mcp', body: { jsonrpc: '2.0', id: 1, method: 'initialize' } }, initRes);
  assert.equal(initRes.statusCode, 200);
  assert.equal(JSON.parse(initRes.getBody()).result.protocolVersion, '2025-03-26');

  // notifications/initialized
  const notifRes = makeMockRes();
  await handler({ method: 'POST', url: '/api/mcp', body: { jsonrpc: '2.0', method: 'notifications/initialized' } }, notifRes);
  assert.equal(notifRes.statusCode, 202);

  // ping
  const pingRes = makeMockRes();
  await handler({ method: 'POST', url: '/api/mcp', body: { jsonrpc: '2.0', id: 2, method: 'ping' } }, pingRes);
  assert.deepEqual(JSON.parse(pingRes.getBody()).result, {});

  // tools/list
  const listRes = makeMockRes();
  await handler({ method: 'POST', url: '/api/mcp', body: { jsonrpc: '2.0', id: 3, method: 'tools/list' } }, listRes);
  const tools = JSON.parse(listRes.getBody()).result.tools.map((t) => t.name);
  assert.deepEqual(tools, ['audit_agentic_site', 'verify_site_signature', 'compare_agentic_sites']);

  // tools/call: audit_agentic_site
  const callAudit = makeMockRes();
  await handler({
    method: 'POST',
    url: '/api/mcp',
    body: { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'audit_agentic_site', arguments: { url: 'https://agentguard-demo-peer.netlify.app/v1/', depth: 1 } } },
  }, callAudit);
  const auditParsed = JSON.parse(callAudit.getBody());
  assert.equal(auditParsed.result.isError, false);
  assert.equal(auditParsed.result.structuredContent.ok, true);

  // tools/call: verify_site_signature
  const callSig = makeMockRes();
  await handler({
    method: 'POST',
    url: '/api/mcp',
    body: { jsonrpc: '2.0', id: 5, method: 'tools/call', params: { name: 'verify_site_signature', arguments: { url: 'https://agentguard-demo-peer.netlify.app/v1/' } } },
  }, callSig);
  assert.equal(JSON.parse(callSig.getBody()).result.structuredContent.signature.status, 'valid');

  // tools/call: compare_agentic_sites
  const callCmp = makeMockRes();
  await handler({
    method: 'POST',
    url: '/api/mcp',
    body: {
      jsonrpc: '2.0',
      id: 6,
      method: 'tools/call',
      params: { name: 'compare_agentic_sites', arguments: { baselineUrl: 'https://agentguard-demo-peer.netlify.app/v1/', candidateUrl: 'https://agentguard-demo-peer.netlify.app/v2/' } },
    },
  }, callCmp);
  assert.equal(JSON.parse(callCmp.getBody()).result.structuredContent.status, 'drifted');

  // tools/call SSRF -> isError: true
  const callSsrf = makeMockRes();
  await handler({
    method: 'POST',
    url: '/api/mcp',
    body: { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'audit_agentic_site', arguments: { url: 'http://169.254.169.254/' } } },
  }, callSsrf);
  assert.equal(JSON.parse(callSsrf.getBody()).result.isError, true);

  // Invalid JSON-RPC -32600
  const badReq = makeMockRes();
  await handler({ method: 'POST', url: '/api/mcp', body: { foo: 'bar' } }, badReq);
  assert.equal(badReq.statusCode, 400);
  assert.equal(JSON.parse(badReq.getBody()).error.code, -32600);

  // Unknown method -32601
  const noMethod = makeMockRes();
  await handler({ method: 'POST', url: '/api/mcp', body: { jsonrpc: '2.0', id: 8, method: 'bogus/method' } }, noMethod);
  assert.equal(JSON.parse(noMethod.getBody()).error.code, -32601);

  // Oversized body 413
  const bigRes = makeMockRes();
  await handler({ method: 'POST', url: '/api/mcp', body: JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'ping', pad: 'x'.repeat(70 * 1024) }) }, bigRes);
  assert.equal(bigRes.statusCode, 413);
});

test('/api/badge handler emits escaped Edge-cached SVG for valid, tampered, redirect trap, peer risk, and error states', async () => {
  const escaped = renderBadgeSvg({ label: 'A<B>', value: 'ok "1"', color: '#166534' });
  assert.match(escaped, /^<svg\b/);
  assert.match(escaped, /A&lt;B&gt;/);
  assert.match(escaped, /ok &quot;1&quot;/);

  const v1 = loadFolderBundle(join(repoRoot, 'apps', 'demo-peer', 'v1'));
  const v1Handler = createBadgeHandler({
    loadBundleFn: async () => ({
      files: v1.files,
      origin: 'https://agentguard-demo-peer.netlify.app',
      networkUrl: 'https://agentguard-demo-peer.netlify.app/v1/',
      httpHeaders: {},
      redirectTrace: [],
      redirectedCrossOrigin: false,
    }),
  });
  const okRes = makeMockRes();
  await v1Handler({ method: 'GET', url: '/api/badge?url=https://agentguard-demo-peer.netlify.app/v1/' }, okRes);
  assert.equal(okRes.statusCode, 200);
  assert.match(okRes.getHeaders()['content-type'], /image\/svg\+xml/);
  assert.match(okRes.getHeaders()['cache-control'], /s-maxage=300/);
  assert.match(okRes.getBody(), /Ed25519/);

  const v2 = loadFolderBundle(join(repoRoot, 'apps', 'demo-peer', 'v2'));
  const v2Handler = createBadgeHandler({
    loadBundleFn: async () => ({
      files: v2.files,
      origin: 'https://agentguard-demo-peer.netlify.app',
      networkUrl: 'https://agentguard-demo-peer.netlify.app/v2/',
      httpHeaders: {},
      redirectTrace: [],
      redirectedCrossOrigin: false,
    }),
  });
  const badRes = makeMockRes();
  await v2Handler({ method: 'GET', url: '/api/badge?url=https://agentguard-demo-peer.netlify.app/v2/' }, badRes);
  assert.equal(badRes.statusCode, 200);
  assert.match(badRes.getBody(), /Tampered/);
  assert.match(badRes.getBody(), /#991b1b/);

  // Redirect trap badge
  const redirHandler = createBadgeHandler({
    loadBundleFn: async () => ({
      files: {},
      origin: 'https://agentguard-demo-peer.netlify.app',
      networkUrl: 'https://agentguard-demo-peer.netlify.app/v2/redirect-trap',
      httpHeaders: {},
      redirectTrace: [{ from: 'https://agentguard-demo-peer.netlify.app/v2/redirect-trap', to: 'https://example.org/untrusted-redirect', status: 302, crossOrigin: true }],
      redirectedCrossOrigin: true,
    }),
  });
  const redirRes = makeMockRes();
  await redirHandler({ method: 'GET', url: '/api/badge?url=https://agentguard-demo-peer.netlify.app/v2/redirect-trap' }, redirRes);
  assert.match(redirRes.getBody(), /Redirect Trap/);

  // Transitive risk badge
  const root = loadFolderBundle(join(repoRoot, 'apps', 'agentguard'));
  const peerRiskHandler = createBadgeHandler({
    loadBundleFn: async (url) => {
      if (url.includes('agentguard-demo-peer')) {
        return { files: v2.files, origin: 'https://agentguard-demo-peer.netlify.app', networkUrl: url, httpHeaders: {}, redirectTrace: [], redirectedCrossOrigin: false };
      }
      return { files: root.files, origin: 'https://agentguard-pink.vercel.app', networkUrl: url, httpHeaders: {}, redirectTrace: [], redirectedCrossOrigin: false };
    },
  });
  const peerRiskRes = makeMockRes();
  await peerRiskHandler({ method: 'GET', url: '/api/badge?url=https://agentguard-pink.vercel.app/&depth=2' }, peerRiskRes);
  assert.match(peerRiskRes.getBody(), /Peer Risk/);

  const errHandler = createBadgeHandler({
    loadBundleFn: async () => { throw new Error('unreachable'); },
  });
  const errRes = makeMockRes();
  await errHandler({ method: 'GET', url: '/api/badge?url=https://down.example/' }, errRes);
  assert.equal(errRes.statusCode, 200);
  assert.match(errRes.getBody(), /audit error/);
});
