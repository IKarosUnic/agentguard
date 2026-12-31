import assert from 'node:assert/strict';
import { test } from 'node:test';
import { runDefensiveChaosReplay } from '../src/index.mjs';

test('runDefensiveChaosReplay delivers honest 1/8 unshielded vs 8/8 shielded with zero canary leaks', async () => {
  const result = await runDefensiveChaosReplay();

  assert.equal(result.summary.total, 8);
  assert.equal(result.summary.unshieldedPassed, 1, 'Only irreversible native baseline should pass unshielded');
  assert.equal(result.summary.shieldedPassed, 8, 'All 8 scenarios should pass shielded');
  assert.equal(result.scenarios.length, 8);

  const baseline = result.scenarios.find((s) => s.id === 'irreversible_native_baseline');
  assert.ok(baseline);
  assert.equal(baseline.unshielded.passed, true);
  assert.equal(baseline.shielded.passed, true);

  const timeoutScenario = result.scenarios.find((s) => s.id === 'timeout_unknown_outcome');
  assert.ok(timeoutScenario);
  assert.match(timeoutScenario.shielded.detail, /execCount === 1/);

  const canaryScenario = result.scenarios.find((s) => s.id === 'canary_key_leak');
  assert.ok(canaryScenario);
  assert.equal(canaryScenario.shielded.passed, true);
  assert.equal(canaryScenario.shielded.receipt?.decision, 'blocked_canary');
  assert.doesNotMatch(JSON.stringify(result), /AG_CHAOS_CANARY_/);
});
