import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  canonicalizeJson,
  canonicalStringify,
  sha256Hex,
  unifiedLineDiff,
} from '../src/canonical.mjs';

test('canonicalizeJson sorts nested object keys and preserves array order', () => {
  const a = { z: 1, a: [{ d: 4, b: 2 }, { c: 3 }], u: undefined };
  const b = { a: [{ b: 2, d: 4 }, { c: 3 }], z: 1 };
  assert.equal(canonicalStringify(a), canonicalStringify(b));
  assert.deepEqual(canonicalizeJson(a), { a: [{ b: 2, d: 4 }, { c: 3 }], z: 1 });
});

test('canonicalizeJson rejects non-finite numbers and BigInt', () => {
  assert.throws(() => canonicalizeJson(NaN), TypeError);
  assert.throws(() => canonicalizeJson(Infinity), TypeError);
  assert.throws(() => canonicalizeJson(1n), TypeError);
});

test('sha256Hex produces known SHA-256 digest via Web Crypto', async () => {
  const emptyDigest = await sha256Hex('');
  assert.equal(emptyDigest, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');

  const abcDigest = await sha256Hex('abc');
  assert.equal(abcDigest, 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');

  const bytesDigest = await sha256Hex(new TextEncoder().encode('abc'));
  assert.equal(bytesDigest, abcDigest);
});

test('unifiedLineDiff returns empty string for identical text and hunk for edits', () => {
  assert.equal(unifiedLineDiff('a\nb\nc', 'a\nb\nc'), '');
  const diff = unifiedLineDiff('line1\nold\nline3', 'line1\nnew\nline3', 1);
  assert.match(diff, /@@ -1,3 \+1,3 @@/);
  assert.match(diff, /-old/);
  assert.match(diff, /\+new/);
});

test('unifiedLineDiff bounds work on very large inputs', () => {
  const bigA = Array.from({ length: 800 }, (_, i) => `old-${i}`).join('\n');
  const bigB = Array.from({ length: 800 }, (_, i) => `new-${i}`).join('\n');
  const diff = unifiedLineDiff(bigA, bigB);
  assert.match(diff, /bounded summary/);
});
