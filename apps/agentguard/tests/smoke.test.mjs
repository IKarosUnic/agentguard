import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const appRoot = resolve(__dirname, '..');
const repoRoot = resolve(appRoot, '..', '..');
const runtimeDir = join(appRoot, 'runtime');
const manifestPath = join(repoRoot, 'scripts', 'runtime-manifest.json');

function listFiles(baseDir, currentDir = baseDir) {
  const files = [];
  for (const entry of readdirSync(currentDir, { withFileTypes: true })) {
    const full = join(currentDir, entry.name);
    if (entry.isDirectory()) {
      files.push(...listFiles(baseDir, full));
    } else if (entry.isFile()) {
      files.push(relative(baseDir, full).replaceAll('\\', '/'));
    }
  }
  return files.sort();
}

test('apps/agentguard/runtime matches scripts/runtime-manifest.json verbatim', () => {
  assert.ok(existsSync(runtimeDir) && statSync(runtimeDir).isDirectory(), 'Missing runtime/');
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  const expectedKeys = Object.keys(manifest.files).sort();
  const actualKeys = listFiles(runtimeDir);

  assert.deepEqual(actualKeys, expectedKeys, 'Runtime file set does not match manifest');

  for (const key of expectedKeys) {
    const digest = createHash('sha256').update(readFileSync(join(runtimeDir, key))).digest('hex');
    assert.equal(digest, manifest.files[key], `SHA-256 mismatch for ${key}`);
  }
});
