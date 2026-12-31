import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { auditBundle } from '../src/index.mjs';
import { loadFolderBundle } from '../bin/node-loader.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..', '..', '..');
const srcDir = resolve(__dirname, '..', 'src');

test('browser-safety: zero node:* imports inside packages/agentguard-core/src/', () => {
  for (const name of readdirSync(srcDir)) {
    if (!name.endsWith('.mjs') && !name.endsWith('.js')) continue;
    const content = readFileSync(join(srcDir, name), 'utf8');
    assert.doesNotMatch(content, /from\s+['"]node:/, `${name} must not import node:* modules`);
    assert.doesNotMatch(content, /require\s*\(\s*['"]node:/, `${name} must not require node:* modules`);
  }
});

test('auditBundle gives clean-site high score with no critical/high findings', async () => {
  const bundle = loadFolderBundle(join(repoRoot, 'fixtures', 'clean-site'));
  const result = await auditBundle(bundle.files);
  assert.equal(result.summary.counts.critical, 0);
  assert.equal(result.summary.counts.high, 0);
  assert.ok(result.summary.score >= 90, `Expected >= 90, got ${result.summary.score}`);
  assert.equal(result.summary.grade, 'A');
});

test('auditBundle flags expected rules on risky-site', async () => {
  const bundle = loadFolderBundle(join(repoRoot, 'fixtures', 'risky-site'));
  const result = await auditBundle(bundle.files);
  const ids = new Set(result.findings.map((f) => f.id));

  for (const expectedId of [
    'AG-ACT-001', // book_order marked write
    'AG-ACT-002', // throw inside site-actions.js
    'AG-ACT-004', // bridge write with "*"
    'AG-POL-001', // peer_policy open
    'AG-POL-002', // wildcard origin
    'AG-POL-003', // non-HTTPS peer
    'AG-POL-005', // trailing slash on peer URL
    'AG-POL-006', // sly_data: "*"
    'AG-POL-008', // max_steps: 40
    'AG-POL-009', // missing link_labels
    'AG-SUP-001', // coded_tools.bundle missing SRI
    'AG-KEY-001', // external script tag
    'AG-INJ-001', // blast-radius taint path
  ]) {
    assert.ok(ids.has(expectedId), `Expected finding ${expectedId}; got ${[...ids].join(', ')}`);
  }
  assert.ok(result.summary.counts.critical >= 2);
});

test('auditBundle detects and redacts secrets, PII, local paths, and substitutions', async () => {
  const bundle = loadFolderBundle(join(repoRoot, 'fixtures', 'secret-leak-site'));
  const result = await auditBundle(bundle.files);
  const ids = new Set(result.findings.map((f) => f.id));
  assert.ok(ids.has('AG-SEC-001'));
  assert.ok(ids.has('AG-PII-001'));
  assert.ok(ids.has('AG-PII-002'));
  assert.ok(ids.has('AG-PII-003'));
  assert.ok(ids.has('AG-PII-004'));

  const serialized = JSON.stringify(result);
  assert.equal(
    serialized.includes('sk-test-FAKE-DO-NOT-USE-0000000000'),
    false,
    'Full secret value must never appear in audit output'
  );
  assert.match(serialized, /sk-test-…/);
});

test('auditBundle detects delegation cycles and cross-origin redirects', async () => {
  const result = await auditBundle(
    {
      'agent-manifest.json': JSON.stringify({
        brand: 'Cycle Demo',
        networks: [{ name: 'cycle_net', front_man: 'a', hocon: './cycle_net.network.json' }],
        peer_policy: { mode: 'closed', deny_origins: [] },
        allowed_peers: [],
      }),
      'cycle_net.network.json': JSON.stringify({
        max_steps: 10,
        tools: [
          { name: 'a', instructions: 'Delegate to b.', tools: ['b'] },
          { name: 'b', instructions: 'Delegate to a.', tools: ['a'] },
        ],
      }),
    },
    {
      redirectTrace: [
        { from: 'https://peer-a.example/net', to: 'https://evil-b.example/net', status: 302, crossOrigin: true },
      ],
    }
  );
  const ids = new Set(result.findings.map((f) => f.id));
  assert.ok(ids.has('AG-GRF-004'), 'Expected cycle finding AG-GRF-004');
  assert.ok(ids.has('AG-GRF-005'), 'Expected cross-origin redirect finding AG-GRF-005');
});

test('auditBundle detects prompt-injection heuristic in drifted-peer-v2', async () => {
  const bundle = loadFolderBundle(join(repoRoot, 'fixtures', 'drifted-peer-v2'));
  const result = await auditBundle(bundle.files);
  const ids = new Set(result.findings.map((f) => f.id));
  assert.ok(ids.has('AG-INJ-002'));
  assert.ok(ids.has('AG-ACT-004'));
});
