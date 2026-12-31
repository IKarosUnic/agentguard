import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { classifyHostname } from '../bin/node-loader.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..', '..', '..');
const cliPath = join(repoRoot, 'packages', 'agentguard-core', 'bin', 'agentguard.mjs');

function runCli(args) {
  return spawnSync(process.execPath, [cliPath, ...args], {
    cwd: repoRoot,
    encoding: 'utf8',
  });
}

test('CLI exits 0 on clean-site and 1 on risky-site', () => {
  const clean = runCli(['audit', 'fixtures/clean-site', '--json']);
  assert.equal(clean.status, 0, clean.stderr);
  const cleanJson = JSON.parse(clean.stdout);
  assert.equal(cleanJson.summary.grade, 'A');

  const risky = runCli(['audit', 'fixtures/risky-site', '--json']);
  assert.equal(risky.status, 1, risky.stderr);
  const riskyJson = JSON.parse(risky.stdout);
  assert.ok(riskyJson.summary.counts.critical >= 2);
});

test('CLI pin, diff, and harden workflows succeed with expected exit codes', () => {
  const tempDir = mkdtempSync(join(tmpdir(), 'agentguard-cli-test-'));
  try {
    const pinFile = join(tempDir, 'peer.pin.json');
    const pinRes = runCli(['pin', 'fixtures/drifted-peer-v1', '--out', pinFile]);
    assert.equal(pinRes.status, 0, pinRes.stderr);
    assert.ok(existsSync(pinFile));

    const sameDiff = runCli(['diff', 'fixtures/drifted-peer-v1', '--pins', pinFile]);
    assert.equal(sameDiff.status, 0, sameDiff.stderr);

    const driftedDiff = runCli(['diff', 'fixtures/drifted-peer-v2', '--pins', pinFile, '--json']);
    assert.equal(driftedDiff.status, 1, driftedDiff.stderr);
    const diffJson = JSON.parse(driftedDiff.stdout);
    assert.equal(diffJson.status, 'drifted');
    assert.equal(diffJson.highestSeverity, 'critical');

    const hardenDir = join(tempDir, 'harden-out');
    const hardenRes = runCli(['harden', 'fixtures/clean-site', '--out', hardenDir, '--platform', 'both']);
    assert.equal(hardenRes.status, 0, hardenRes.stderr);
    assert.ok(existsSync(join(hardenDir, 'vercel.json')));
    assert.ok(existsSync(join(hardenDir, '_headers')));
    assert.ok(existsSync(join(hardenDir, 'agentguard-security.test.mjs')));
    assert.ok(existsSync(join(hardenDir, 'HARDENING_PATCHES.md')));
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test('CLI keygen, sign, and verify workflows succeed end-to-end', () => {
  const tempDir = mkdtempSync(join(tmpdir(), 'agentguard-sig-cli-'));
  try {
    const pubPath = join(tempDir, 'pub.jwk.json');
    const privPath = join(tempDir, 'priv.jwk.json');
    const sigPath = join(tempDir, 'agentguard-signature.json');

    const kg = runCli(['keygen', '--out-public', pubPath, '--out-private', privPath]);
    assert.equal(kg.status, 0, kg.stderr);
    assert.ok(existsSync(pubPath));
    assert.ok(existsSync(privPath));

    // Refuse overwrite without --force
    const kgRefuse = runCli(['keygen', '--out-public', pubPath, '--out-private', privPath]);
    assert.equal(kgRefuse.status, 2);

    const signRes = runCli([
      'sign',
      'fixtures/clean-site',
      '--private',
      privPath,
      '--public',
      pubPath,
      '--origin',
      'https://clean.example',
      '--out',
      sigPath,
    ]);
    assert.equal(signRes.status, 0, signRes.stderr);

    const verifyOk = runCli([
      'verify',
      'fixtures/clean-site',
      '--signature',
      sigPath,
      '--origin',
      'https://clean.example',
      '--json',
    ]);
    assert.equal(verifyOk.status, 0, verifyOk.stderr);
    assert.equal(JSON.parse(verifyOk.stdout).status, 'valid');

    const verifyV2 = runCli(['verify', 'apps/demo-peer/v2', '--json']);
    assert.equal(verifyV2.status, 1);
    assert.equal(JSON.parse(verifyV2.stdout).status, 'tampered_artifact');
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test('CLI blocks private/loopback URLs without opt-in and exits 2', () => {
  assert.equal(classifyHostname('10.0.0.1').isPrivateOrBlocked, true);
  assert.equal(classifyHostname('169.254.169.254').isPrivateOrBlocked, true);
  assert.equal(classifyHostname('192.168.1.5').isPrivateOrBlocked, true);
  assert.equal(classifyHostname('127.0.0.1').isLoopback, true);

  const res = runCli(['audit', 'http://127.0.0.1:8080']);
  assert.equal(res.status, 2);
  assert.match(res.stderr, /allow-loopback/);
});
