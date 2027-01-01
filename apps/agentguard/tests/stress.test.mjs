import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runDefensiveStressSuite } from '../stress-engine.js';

test('runDefensiveStressSuite runs all 5 stress categories with 0 escapes', async () => {
  const progressEvents = [];
  const report = await runDefensiveStressSuite({
    iterations: 250,
    onProgress: (ev) => progressEvents.push(ev),
  });

  assert.equal(report.ok, true);
  assert.equal(report.escapedCount, 0);
  assert.ok(report.totalAttacks >= 150, `Expected >=150 total attacks, got ${report.totalAttacks}`);
  assert.equal(report.blockedCount, report.totalAttacks);
  assert.equal(report.categories.length, 5);
  assert.deepEqual(
    report.categories.map((c) => c.id),
    ['schema_fuzz', 'concurrency_burst', 'canary_pii_evasion', 'ed25519_bitflip', 'timeout_storm']
  );
  assert.ok(report.opsPerSec > 0);
  assert.ok(progressEvents.length >= 4);
  for (const cat of report.categories) {
    assert.equal(cat.status, 'pass', `Category ${cat.id} failed`);
    assert.equal(cat.escaped, 0, `Category ${cat.id} had escapes`);
  }
});
