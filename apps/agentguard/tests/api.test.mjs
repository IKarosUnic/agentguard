import assert from 'node:assert/strict';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { loadFolderBundle } from '../../../packages/agentguard-core/bin/node-loader.mjs';
import { assertSafePublicUrl, classifyIpOrHost } from '../api/_lib/remote-loader.mjs';
import { createAuditHandler } from '../api/audit.mjs';
import { createBadgeHandler, renderBadgeSvg } from '../api/badge.mjs';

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
    await assert.rejects(() => assertSafePublicUrl(badUrl, { lookupFn: async () => [{ address: '93.184.216.34' }] }));
  }

  // DNS resolving to private IP must be rejected
  await assert.rejects(
    () => assertSafePublicUrl('https://evil.example/', { lookupFn: async () => [{ address: '10.0.0.5' }] }),
    /blocked address/i
  );

  // Public IP passes cleanly
  const okUrl = await assertSafePublicUrl('https://public.example/', {
    lookupFn: async () => [{ address: '93.184.216.34' }],
  });
  assert.equal(okUrl.origin, 'https://public.example');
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
    }),
  });

  // OPTIONS
  const optRes = makeMockRes();
  await handler({ method: 'OPTIONS', url: '/api/audit' }, optRes);
  assert.equal(optRes.statusCode, 204);
  assert.equal(optRes.getHeaders()['access-control-allow-origin'], '*');

  // POST rejected
  const postRes = makeMockRes();
  await handler({ method: 'POST', url: '/api/audit' }, postRes);
  assert.equal(postRes.statusCode, 405);

  // Missing URL
  const missRes = makeMockRes();
  await handler({ method: 'GET', url: '/api/audit' }, missRes);
  assert.equal(missRes.statusCode, 400);

  // JSON format
  const jsonRes = makeMockRes();
  await handler({ method: 'GET', url: '/api/audit?url=https://agentguard-demo-peer.netlify.app/v1/' }, jsonRes);
  assert.equal(jsonRes.statusCode, 200);
  assert.match(jsonRes.getHeaders()['cache-control'], /s-maxage=120/);
  assert.equal(jsonRes.getHeaders()['access-control-allow-origin'], '*');
  const jsonBody = JSON.parse(jsonRes.getBody());
  assert.equal(jsonBody.ok, true);
  assert.equal(jsonBody.audit.metadata.signatureVerification.status, 'valid');

  // SARIF format
  const sarifRes = makeMockRes();
  await handler(
    { method: 'GET', url: '/api/audit?url=https://agentguard-demo-peer.netlify.app/v1/&format=sarif' },
    sarifRes
  );
  assert.equal(sarifRes.statusCode, 200);
  assert.match(sarifRes.getHeaders()['content-type'], /sarif\+json/);
  assert.equal(JSON.parse(sarifRes.getBody()).version, '2.1.0');

  // Bundle format
  const bundleRes = makeMockRes();
  await handler(
    { method: 'GET', url: '/api/audit?url=https://agentguard-demo-peer.netlify.app/v1/&format=bundle' },
    bundleRes
  );
  assert.equal(bundleRes.statusCode, 200);
  assert.ok(JSON.parse(bundleRes.getBody()).files['bridge/bridge-actions.js']);
});

test('/api/badge handler emits escaped Edge-cached SVG for valid, tampered, and error states', async () => {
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
    }),
  });
  const badRes = makeMockRes();
  await v2Handler({ method: 'GET', url: '/api/badge?url=https://agentguard-demo-peer.netlify.app/v2/' }, badRes);
  assert.equal(badRes.statusCode, 200);
  assert.match(badRes.getBody(), /Tampered/);
  assert.match(badRes.getBody(), /#991b1b/);

  const errHandler = createBadgeHandler({
    loadBundleFn: async () => { throw new Error('unreachable'); },
  });
  const errRes = makeMockRes();
  await errHandler({ method: 'GET', url: '/api/badge?url=https://down.example/' }, errRes);
  assert.equal(errRes.statusCode, 200);
  assert.match(errRes.getBody(), /audit error/);
});
