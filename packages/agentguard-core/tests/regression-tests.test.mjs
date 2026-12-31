import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { cpSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { auditBundle, buildRegressionTestFile, createPinSnapshot } from '../src/index.mjs';
import { loadFolderBundle } from '../bin/node-loader.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..', '..', '..');

test('buildRegressionTestFile escapes adversarial site labels safely and passes node --check', async () => {
  const fixtures = ['clean-site', 'risky-site'];
  const tmp = mkdtempSync(join(tmpdir(), 'agentguard-regtest-'));
  try {
    for (const fx of fixtures) {
      const bundle = loadFolderBundle(join(repoRoot, 'fixtures', fx));
      const audit = await auditBundle(bundle.files);
      const pin = await createPinSnapshot({ artifacts: bundle.files });
      const code = buildRegressionTestFile(audit, {
        siteLabel: 'evil"); process.exit(99); //',
        pinSnapshot: pin,
      });
      const testPath = join(tmp, `${fx}.test.mjs`);
      writeFileSync(testPath, code, 'utf8');
      const chk = spawnSync(process.execPath, ['--check', testPath], { encoding: 'utf8' });
      assert.equal(chk.status, 0, `${fx} syntax check failed: ${chk.stderr}`);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('generated regression test suite executes and PASSES on clean-site and demo-peer/v1', async () => {
  for (const relDir of ['fixtures/clean-site', 'apps/demo-peer/v1']) {
    const tmp = mkdtempSync(join(tmpdir(), 'agentguard-exec-reg-'));
    try {
      const srcDir = join(repoRoot, relDir);
      cpSync(srcDir, tmp, { recursive: true });
      const bundle = loadFolderBundle(tmp);
      const audit = await auditBundle(bundle.files);
      const pin = await createPinSnapshot({ artifacts: bundle.files });
      const sigDoc = bundle.files['agentguard-signature.json']
        ? JSON.parse(bundle.files['agentguard-signature.json'])
        : null;
      const code = buildRegressionTestFile(audit, {
        siteLabel: relDir,
        pinSnapshot: pin,
        signatureDoc: sigDoc,
      });
      const testPath = join(tmp, 'agentguard-security.test.mjs');
      writeFileSync(testPath, code, 'utf8');

      const run = spawnSync(process.execPath, ['--test', testPath], {
        cwd: tmp,
        encoding: 'utf8',
      });
      assert.equal(run.status, 0, `${relDir} generated tests failed:\n${run.stdout}\n${run.stderr}`);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  }
});
