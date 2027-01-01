import assert from 'node:assert/strict';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { auditBundle, buildHardeningPack, createPinSnapshot } from '../src/index.mjs';
import { loadFolderBundle } from '../bin/node-loader.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..', '..', '..');

test('buildHardeningPack generates vercel.json, _headers, pins, workflow, and patches', async () => {
  const bundle = loadFolderBundle(join(repoRoot, 'fixtures', 'clean-site'));
  const audit = await auditBundle(bundle.files);
  const pin = await createPinSnapshot({ origin: 'https://clean.example', artifacts: bundle.files });
  const pack = buildHardeningPack(audit, {
    platform: 'both',
    pinSnapshot: pin,
    siteOrigin: 'https://clean.example',
  });

  const paths = pack.files.map((f) => f.path);
  assert.equal(paths.length, 7);
  assert.ok(paths.includes('vercel.json'));
  assert.ok(paths.includes('_headers'));
  assert.ok(paths.includes('agentguard-pins.json'));
  assert.ok(paths.includes('.github/workflows/agentguard-conformance.yml'));
  assert.ok(paths.includes('.github/workflows/agentguard-drift-watch.yml'));
  assert.ok(paths.includes('agentguard-security.test.mjs'));
  assert.ok(paths.includes('HARDENING_PATCHES.md'));

  const vercel = JSON.parse(pack.files.find((f) => f.path === 'vercel.json').content);
  assert.ok(Array.isArray(vercel.headers));
  for (const expectedCorsPath of [
    '/agent-manifest.json',
    '/links.json',
    '/agent-mcp.json',
    '/agentguard-signature.json',
    '/bridge/bridge-actions.js',
    '/.well-known/nsdeploy.json',
    '/.well-known/nsdeploy-agent.json',
    '/clean_demo.network.json',
  ]) {
    assert.ok(
      vercel.headers.some(
        (h) =>
          h.source === expectedCorsPath &&
          h.headers.some((hdr) => hdr.key === 'Access-Control-Allow-Origin' && hdr.value === '*')
      ),
      `Missing scoped CORS rule for ${expectedCorsPath}`
    );
  }
  const sandboxRule = vercel.headers.find((h) => h.source === '/runtime/sandbox-worker.js');
  assert.ok(sandboxRule);
  assert.equal(
    sandboxRule.headers.find((hdr) => hdr.key === 'Content-Security-Policy')?.value,
    "default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'"
  );
  // Ensure CORS "*" is not applied globally to /* and bridge/ has no X-Frame-Options/frame-ancestors
  assert.equal(vercel.headers.some((h) => h.source === '/*'), false);
  assert.equal(
    vercel.headers.some(
      (h) =>
        h.source.includes('bridge') &&
        h.headers.some((hdr) => /x-frame-options/i.test(hdr.key) || /frame-ancestors/i.test(hdr.value))
    ),
    false
  );

  const netlify = pack.files.find((f) => f.path === '_headers').content;
  assert.match(netlify, /\/\.well-known\/nsdeploy\.json/);
  assert.match(netlify, /\/\.well-known\/nsdeploy-agent\.json/);
  assert.doesNotMatch(netlify, /\/bridge\/[\s\S]*X-Frame-Options/i);

  const patches = pack.files.find((f) => f.path === 'HARDENING_PATCHES.md').content;
  assert.match(patches, /agentify-website/);
  assert.match(patches, /X-Frame-Options/);

  const workflow = pack.files.find((f) => f.path === '.github/workflows/agentguard-conformance.yml').content;
  assert.match(workflow, /google-chrome-stable_current_amd64\.deb/);
  assert.match(workflow, /CONFORMANCE_OPENROUTER_API_KEY/);

  const driftWatch = pack.files.find((f) => f.path === '.github/workflows/agentguard-drift-watch.yml').content;
  assert.match(driftWatch, /cron:\s*'0 6 \* \* \*'/);
  assert.match(driftWatch, /agentguard-drift/);
  assert.match(driftWatch, /issues:\s*write/);
});
