import assert from 'node:assert/strict';
import { existsSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const pkgRoot = resolve(__dirname, '..');

test('Node.js runtime meets minimum version requirement (>= 22)', () => {
  const major = Number.parseInt(process.versions.node.split('.')[0], 10);
  assert.ok(major >= 22, `Expected Node >= 22, got ${process.versions.node}`);
});

test('agentguard-shield src directory exists', () => {
  const srcDir = join(pkgRoot, 'src');
  assert.ok(existsSync(srcDir) && statSync(srcDir).isDirectory(), 'Missing src/');
});
