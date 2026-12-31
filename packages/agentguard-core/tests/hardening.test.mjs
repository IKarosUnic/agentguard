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
  assert.ok(paths.includes('vercel.json'));
  assert.ok(paths.includes('_headers'));
  assert.ok(paths.includes('agentguard-pins.json'));
  assert.ok(paths.includes('.github/workflows/agentguard-conformance.yml'));
  assert.ok(paths.includes('HARDENING_PATCHES.md'));

  const vercel = JSON.parse(pack.files.find((f) => f.path === 'vercel.json').content);
  assert.ok(Array.isArray(vercel.headers));
  assert.ok(vercel.headers.some((h) => h.source === '/agent-manifest.json'));
  assert.ok(vercel.headers.some((h) => h.source === '/runtime/sandbox-worker.js'));
  // Ensure CORS "*" is not applied globally to /*
  assert.equal(vercel.headers.some((h) => h.source === '/*'), false);

  const workflow = pack.files.find((f) => f.path === '.github/workflows/agentguard-conformance.yml').content;
  assert.match(workflow, /google-chrome-stable_current_amd64\.deb/);
});
