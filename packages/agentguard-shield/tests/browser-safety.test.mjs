import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const srcDir = resolve(__dirname, '..', 'src');

test('browser-safety & portability: zero node: imports, eval, new Function, or core coupling in src/', () => {
  const files = readdirSync(srcDir).filter((f) => f.endsWith('.mjs') || f.endsWith('.js'));
  assert.ok(files.length >= 6);

  for (const name of files) {
    const content = readFileSync(join(srcDir, name), 'utf8');
    assert.doesNotMatch(content, /from\s+['"]node:/, `${name} must not import node:* modules`);
    assert.doesNotMatch(content, /require\s*\(\s*['"]node:/, `${name} must not require node:* modules`);
    assert.doesNotMatch(content, /\beval\s*\(/, `${name} must not use eval()`);
    assert.doesNotMatch(content, /\bnew\s+Function\s*\(/, `${name} must not use new Function()`);
    assert.doesNotMatch(content, /from\s+['"][^'"]*agentguard-core/, `${name} must not import agentguard-core`);
    assert.doesNotMatch(content, /import\s*\(\s*['"][^'"]*agentguard-core/, `${name} must not dynamically import agentguard-core`);
  }
});
