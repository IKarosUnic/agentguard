import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createCanaryVault, scanArguments } from '../src/index.mjs';

test('canary vault blocks registered secret leaks and never exposes raw canary', async () => {
  const vault = createCanaryVault();
  const fakeSecret = 'canary-FAKE-KEY-DO-NOT-USE-999999';
  await vault.register(fakeSecret, 'byok_key');

  assert.equal(vault.size(), 1);
  assert.equal(JSON.stringify(vault.metadata()).includes(fakeSecret), false);

  const scan = scanArguments({ note: `oops ${fakeSecret}` }, { canaries: vault });
  assert.equal(scan.safe, false);
  assert.equal(scan.blocked, true);
  assert.equal(JSON.stringify(scan).includes(fakeSecret), false);
  assert.ok(scan.findings.some((f) => f.type === 'canary_leak' && f.redacted === '[REDACTED:byok_key]'));

  vault.clear();
  assert.equal(vault.size(), 0);
});

test('scanArguments detects API keys, excludes RFC example emails, and catches Luhn-valid cards', () => {
  const keyRes = scanArguments({ token: 'sk-or-FAKE-TEST-0000000000000' });
  assert.equal(keyRes.blocked, true);
  assert.equal(JSON.stringify(keyRes).includes('0000000000000'), false);
  assert.ok(keyRes.findings.some((f) => f.type === 'openrouter_key'));

  const exampleEmail = scanArguments({ email: 'alice@example.com' }, { blockPii: true });
  assert.equal(exampleEmail.safe, true);
  assert.equal(exampleEmail.blocked, false);

  const realEmail = scanArguments({ email: 'alice@company.invalid' }, { blockPii: true });
  assert.equal(realEmail.blocked, true);
  assert.ok(realEmail.findings.some((f) => f.type === 'pii_email'));

  // Standard synthetic test number (passes Luhn)
  const card = scanArguments({ msg: '4111 1111 1111 1111' }, { blockPii: true });
  assert.equal(card.blocked, true);
  assert.ok(card.findings.some((f) => f.type === 'pii_card_like' && f.redacted === '[REDACTED:card_like]'));
});

test('scanArguments handles circular objects safely', () => {
  /** @type {any} */
  const cyclic = { name: 'ok' };
  cyclic.self = cyclic;
  const res = scanArguments(cyclic);
  assert.equal(res.safe, true);
});
