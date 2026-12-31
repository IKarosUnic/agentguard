import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  checkBridgeCaller,
  createAgentGuardShield,
  createReceiptStore,
  createShieldedRegistrar,
} from '../src/index.mjs';

test('read action auto-allows and records sanitized receipt', async () => {
  const shield = createAgentGuardShield({ origin: 'https://site.example' });
  const wrapped = shield.wrapAction({
    name: 'get_menu',
    effect: 'read',
    inputSchema: { type: 'object', properties: { filter: { type: 'string' } }, additionalProperties: false },
    execute: (args) => ({ ok: true, items: [args.filter] }),
  });

  const res = await wrapped.execute({ filter: 'vegan' });
  assert.deepEqual(res, { ok: true, items: ['vegan'] });

  const list = shield.receipts.list();
  assert.equal(list.length, 1);
  assert.equal(list[0].decision, 'auto_allowed');
  assert.equal(list[0].status, 'ok');
  assert.equal(JSON.stringify(list[0]).includes('vegan'), false, 'Raw args must not be stored in receipts');
  assert.deepEqual(list[0].argKeys, ['filter']);
});

test('write fails closed without confirmAction, blocks decline, and runs when approved or allowSilentWrites', async () => {
  let calls = 0;
  const baseWrite = {
    name: 'add_item',
    effect: 'write',
    inputSchema: { type: 'object', properties: { id: { type: 'string' } }, required: ['id'] },
    execute: () => {
      calls += 1;
      return { ok: true };
    },
  };

  // No confirmAction -> fail closed
  const noHandler = createAgentGuardShield();
  const r1 = await noHandler.wrapAction(baseWrite).execute({ id: 'a' });
  assert.equal(r1.ok, false);
  assert.equal(calls, 0);
  assert.equal(noHandler.receipts.list()[0].decision, 'blocked_policy');

  // Declined
  const decliner = createAgentGuardShield({ confirmAction: () => false });
  const r2 = await decliner.wrapAction(baseWrite).execute({ id: 'a' });
  assert.equal(r2.ok, false);
  assert.equal(calls, 0);
  assert.equal(decliner.receipts.list()[0].decision, 'declined');

  // Approved
  const approver = createAgentGuardShield({ confirmAction: () => true });
  const r3 = await approver.wrapAction(baseWrite).execute({ id: 'a' });
  assert.equal(r3.ok, true);
  assert.equal(calls, 1);
  assert.equal(approver.receipts.list()[0].decision, 'confirmed');

  // Explicitly allowSilentWrites
  const silent = createAgentGuardShield({ allowSilentWrites: ['add_item'] });
  const r4 = await silent.wrapAction(baseWrite).execute({ id: 'a' });
  assert.equal(r4.ok, true);
  assert.equal(calls, 2);
  assert.equal(silent.receipts.list()[0].decision, 'auto_allowed');
});

test('irreversible runs preCheck before confirming and respects confirmIrreversible toggle', async () => {
  let confirmCalls = 0;
  let execCalls = 0;
  const action = {
    name: 'place_order',
    effect: 'irreversible',
    preCheck: (args) => (args.version === 1 ? { ok: true } : { ok: false, reason: 'Stale version' }),
    inputSchema: { type: 'object', properties: { version: { type: 'integer' } }, required: ['version'] },
    execute: () => {
      execCalls += 1;
      return { ok: true };
    },
  };

  // Default confirmIrreversible: false (avoids double dialog with native runtime)
  const nativeMode = createAgentGuardShield({
    confirmAction: () => {
      confirmCalls += 1;
      return true;
    },
  });
  const w1 = nativeMode.wrapAction(action);
  const bad = await w1.execute({ version: 0 });
  assert.equal(bad.ok, false);
  assert.match(bad.reason, /Stale version/);
  assert.equal(confirmCalls, 0);
  assert.equal(execCalls, 0);

  const ok = await w1.execute({ version: 1 });
  assert.equal(ok.ok, true);
  assert.equal(confirmCalls, 0);
  assert.equal(execCalls, 1);

  // Standalone mode confirmIrreversible: true
  const standalone = createAgentGuardShield({
    confirmIrreversible: true,
    confirmAction: () => {
      confirmCalls += 1;
      return true;
    },
  });
  const ok2 = await standalone.wrapAction(action).execute({ version: 1 });
  assert.equal(ok2.ok, true);
  assert.equal(confirmCalls, 1);
  assert.equal(execCalls, 2);
});

test('schema validation and canary leak block before confirmAction or execute', async () => {
  let confirmCalled = false;
  let execCalled = false;
  const shield = createAgentGuardShield({
    confirmAction: () => {
      confirmCalled = true;
      return true;
    },
  });
  const secret = 'canary-secret-XYZ-98765';
  await shield.canaryVault.register(secret, 'byok_key');

  const wrapped = shield.wrapAction({
    name: 'submit_note',
    effect: 'write',
    inputSchema: { type: 'object', properties: { note: { type: 'string' } }, required: ['note'] },
    execute: () => {
      execCalled = true;
      return { ok: true };
    },
  });

  const badSchema = await wrapped.execute({ note: 123 });
  assert.equal(badSchema.ok, false);
  assert.equal(confirmCalled, false);
  assert.equal(execCalled, false);

  const leak = await wrapped.execute({ note: `leak ${secret}` });
  assert.equal(leak.ok, false);
  assert.equal(confirmCalled, false);
  assert.equal(execCalled, false);
  assert.equal(shield.receipts.exportJson().includes(secret), false);
});

test('checkBridgeCaller rejects "*" on write/irreversible and mismatched origins', () => {
  assert.equal(
    checkBridgeCaller({ name: 'w', effect: 'write', callerOrigins: ['*'] }, 'https://a.example').allowed,
    false
  );
  assert.equal(
    checkBridgeCaller({ name: 'r', effect: 'read', callerOrigins: ['*'] }, 'https://a.example').allowed,
    true
  );
  assert.equal(
    checkBridgeCaller({ name: 'w', effect: 'write', callerOrigins: ['https://a.example:8443'] }, 'https://a.example').allowed,
    false
  );
  assert.equal(
    checkBridgeCaller({ name: 'w', effect: 'write', callerOrigins: ['https://a.example:8443'] }, 'https://a.example:8443').allowed,
    true
  );
});

test('concurrent identical write is blocked as duplicate', async () => {
  let release;
  const gate = new Promise((r) => { release = r; });
  const shield = createAgentGuardShield({ allowSilentWrites: ['save'] });
  const wrapped = shield.wrapAction({
    name: 'save',
    effect: 'write',
    inputSchema: { type: 'object', properties: { id: { type: 'string' } } },
    execute: async () => {
      await gate;
      return { ok: true };
    },
  });

  const p1 = wrapped.execute({ id: 'same' });
  await new Promise((r) => setTimeout(r, 10));
  const p2 = await wrapped.execute({ id: 'same' });
  assert.equal(p2.ok, false);
  assert.match(p2.reason, /Duplicate/);

  release();
  const r1 = await p1;
  assert.equal(r1.ok, true);
});

test('throw and timeout on write return unknownOutcome without retry; read sets outcomeUnknown false', async () => {
  let writeCalls = 0;
  const shield = createAgentGuardShield({ allowSilentWrites: ['boom', 'slow'], defaultTimeoutMs: 50 });

  const boomRes = await shield.wrapAction({
    name: 'boom',
    effect: 'write',
    execute: () => {
      writeCalls += 1;
      throw new Error('network died');
    },
  }).execute({});
  assert.equal(boomRes.ok, false);
  assert.equal(boomRes.unknownOutcome, true);
  assert.equal(writeCalls, 1);

  const slowRes = await shield.wrapAction({
    name: 'slow',
    effect: 'write',
    timeoutMs: 50,
    execute: () => new Promise((r) => setTimeout(() => r({ ok: true }), 300)),
  }).execute({});
  assert.equal(slowRes.ok, false);
  assert.equal(slowRes.unknownOutcome, true);
  assert.equal(shield.receipts.list().some((r) => r.status === 'timeout'), true);

  const readFail = await shield.wrapAction({
    name: 'bad_read',
    effect: 'read',
    execute: () => {
      throw new Error('nope');
    },
  }).execute({});
  assert.equal(readFail.ok, false);
  assert.equal(readFail.unknownOutcome, false);
});

test('external AbortSignal cancels slow action cleanly', async () => {
  const shield = createAgentGuardShield({ defaultTimeoutMs: 2000 });
  const controller = new AbortController();
  const wrapped = shield.wrapAction({
    name: 'slow_read',
    effect: 'read',
    execute: (_args, ctx) =>
      new Promise((_resolve, reject) => {
        ctx.signal.addEventListener('abort', () => reject(new Error('cancelled')));
      }),
  });
  const p = wrapped.execute({}, { signal: controller.signal });
  setTimeout(() => controller.abort(new Error('user aborted')), 20);
  const res = await p;
  assert.equal(res.ok, false);
});

test('createShieldedRegistrar wraps upstream registerActions(registry) and receipt ring buffer tolerates broken storage', async () => {
  const registered = [];
  const registerActions = (registry) => {
    registry.register({
      name: 'ping',
      effect: 'read',
      execute: () => ({ ok: true, pong: true }),
    });
  };

  const brokenStorage = {
    getItem: () => { throw new Error('denied'); },
    setItem: () => { throw new Error('quota'); },
    removeItem: () => { throw new Error('denied'); },
  };
  const store = createReceiptStore({ maxEntries: 2, storage: brokenStorage });
  store.record({ actionName: 'a', effect: 'read', argsHash: '1', decision: 'auto_allowed', status: 'ok' });
  store.record({ actionName: 'b', effect: 'read', argsHash: '2', decision: 'auto_allowed', status: 'ok' });
  store.record({ actionName: 'c', effect: 'read', argsHash: '3', decision: 'auto_allowed', status: 'ok' });
  assert.deepEqual(store.list().map((r) => r.actionName), ['b', 'c']);

  const shielded = createShieldedRegistrar(registerActions, { receipts: store });
  shielded({ register: (def) => registered.push(def) });
  assert.equal(registered.length, 1);
  const out = await registered[0].execute({});
  assert.deepEqual(out, { ok: true, pong: true });
});
