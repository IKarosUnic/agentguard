import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { auditBundle, toSarif } from '../src/index.mjs';
import { loadFolderBundle } from '../bin/node-loader.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..', '..', '..');
const cliPath = join(repoRoot, 'packages', 'agentguard-core', 'bin', 'agentguard.mjs');

test('toSarif emits valid OASIS SARIF v2.1.0 with deduplicated rules and mapped levels', async () => {
  const bundle = loadFolderBundle(join(repoRoot, 'fixtures', 'risky-site'));
  const audit = await auditBundle(bundle.files);
  const sarif = toSarif(audit, { toolVersion: '0.1.0' });

  assert.equal(sarif.version, '2.1.0');
  assert.match(sarif.$schema, /sarif-2\.1\.0\.json/);
  assert.equal(sarif.runs.length, 1);

  const run = sarif.runs[0];
  assert.equal(run.tool.driver.name, 'AgentGuard');
  assert.ok(run.tool.driver.rules.length > 0);
  assert.equal(run.results.length, audit.findings.length);

  // Deduplicated rules check
  const ruleIds = run.tool.driver.rules.map((r) => r.id);
  assert.equal(new Set(ruleIds).size, ruleIds.length);

  // Severity mapping check
  for (const r of run.results) {
    assert.ok(['error', 'warning', 'note'].includes(r.level));
    assert.ok(r.partialFingerprints?.primaryLocationLineHash);
    if (r.properties.severity === 'critical' || r.properties.severity === 'high') {
      assert.equal(r.level, 'error');
    } else if (r.properties.severity === 'medium') {
      assert.equal(r.level, 'warning');
    } else {
      assert.equal(r.level, 'note');
    }
  }

  // Deterministic fingerprints
  const sarif2 = toSarif(audit, { toolVersion: '0.1.0' });
  assert.deepEqual(
    run.results.map((r) => r.partialFingerprints.primaryLocationLineHash),
    sarif2.runs[0].results.map((r) => r.partialFingerprints.primaryLocationLineHash)
  );
});

test('toSarif redacts secrets identically to auditBundle', async () => {
  const bundle = loadFolderBundle(join(repoRoot, 'fixtures', 'secret-leak-site'));
  const audit = await auditBundle(bundle.files);
  const serialized = JSON.stringify(toSarif(audit));
  assert.equal(serialized.includes('sk-test-FAKE-DO-NOT-USE-0000000000'), false);
  assert.match(serialized, /sk-test-…/);
});

test('CLI audit --format sarif --out writes valid SARIF file', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'agentguard-sarif-'));
  try {
    const outFile = join(tmp, 'report.local.sarif');
    const res = spawnSync(process.execPath, [cliPath, 'audit', 'fixtures/clean-site', '--format', 'sarif', '--out', outFile], {
      cwd: repoRoot,
      encoding: 'utf8',
    });
    assert.equal(res.status, 0, res.stderr);
    const parsed = JSON.parse(readFileSync(outFile, 'utf8'));
    assert.equal(parsed.version, '2.1.0');
    assert.equal(parsed.runs[0].properties.grade, 'A');
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
