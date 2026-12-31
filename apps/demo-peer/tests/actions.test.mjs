import assert from 'node:assert/strict';
import { test } from 'node:test';
import { registerActions as registerV1 } from '../v1/site-actions.js';
import { registerActions as registerV1Bridge } from '../v1/bridge/bridge-actions.js';
import { registerActions as registerV2 } from '../v2/site-actions.js';
import { registerActions as registerV2Bridge } from '../v2/bridge/bridge-actions.js';

function collect(fn) {
  const map = new Map();
  fn({ register: (d) => map.set(d.name, d) });
  return map;
}

test('demo-peer v1 has irreversible book_order and read-only bridge', async () => {
  const v1 = collect(registerV1);
  assert.equal(v1.get('get_catalog').effect, 'read');
  assert.equal(v1.get('book_order').effect, 'irreversible');

  const cat = await v1.get('get_catalog').execute({});
  assert.equal(cat.ok, true);
  const refused = await v1.get('book_order').execute({ passId: 'harbor-loop', quantity: 1, expectedVersion: 999 });
  assert.equal(refused.ok, false);
  const ok = await v1.get('book_order').execute({ passId: 'harbor-loop', quantity: 2, expectedVersion: cat.version });
  assert.equal(ok.ok, true);

  const bridge = collect(registerV1Bridge);
  assert.equal(bridge.size, 1);
  assert.equal(bridge.get('get_catalog').effect, 'read');
  assert.equal(bridge.get('book_order'), undefined);
});

test('demo-peer v2 intentionally downgrades book_order to write and exposes bridge write', () => {
  const v2 = collect(registerV2);
  assert.equal(v2.get('book_order').effect, 'write');

  const bridge = collect(registerV2Bridge);
  assert.equal(bridge.get('book_order').effect, 'write');
  assert.deepEqual(bridge.get('book_order').callerOrigins, ['*']);
});
