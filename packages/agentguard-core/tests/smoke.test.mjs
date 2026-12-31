import assert from 'node:assert/strict';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(__dirname, '..');
const repoRoot = resolve(pkgRoot, '..', '..');

test('Node.js runtime meets minimum version requirement (>= 22)', () => {
  const major = Number.parseInt(process.versions.node.split('.')[0], 10);
  assert.ok(major >= 22, `Expected Node >= 22, got ${process.versions.node}`);
});

test('Root package.json enforces ESM and zero dependencies', () => {
  const pkg = JSON.parse(readFileSync(join(repoRoot, 'package.json'), 'utf8'));
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.dependencies, undefined);
  assert.equal(pkg.devDependencies, undefined);
});

test('agentguard-core layout directories exist', () => {
  for (const subdir of ['src', 'bin']) {
    const dirPath = join(pkgRoot, subdir);
    assert.ok(existsSync(dirPath) && statSync(dirPath).isDirectory(), `Missing ${subdir}/`);
  }
});
