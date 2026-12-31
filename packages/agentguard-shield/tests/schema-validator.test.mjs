import assert from 'node:assert/strict';
import { test } from 'node:test';
import { validateSchema } from '../src/index.mjs';

test('validateSchema accepts valid object and checks required/additionalProperties', () => {
  const schema = {
    type: 'object',
    additionalProperties: false,
    required: ['id', 'qty'],
    properties: {
      id: { type: 'string', minLength: 2, maxLength: 10 },
      qty: { type: 'integer', minimum: 1, maximum: 5 },
      note: { type: ['string', 'null'] },
      mode: { enum: ['pickup', 'delivery'] },
      version: { const: 2 },
    },
  };

  assert.equal(validateSchema(schema, { id: 'p1', qty: 2, note: null, mode: 'pickup', version: 2 }).valid, true);

  const missing = validateSchema(schema, { id: 'p1' });
  assert.equal(missing.valid, false);
  assert.match(missing.errors[0].path, /qty/);

  const extra = validateSchema(schema, { id: 'p1', qty: 1, surprise: true });
  assert.equal(extra.valid, false);
  assert.match(extra.errors[0].message, /Additional property/);

  const badEnum = validateSchema(schema, { id: 'p1', qty: 1, mode: 'drone' });
  assert.equal(badEnum.valid, false);
});

test('validateSchema supports numeric exclusive bounds, arrays, uniqueItems, formats, and pattern', () => {
  const schema = {
    type: 'object',
    properties: {
      score: { type: 'number', exclusiveMinimum: 0, exclusiveMaximum: 1 },
      tags: { type: 'array', minItems: 1, maxItems: 3, uniqueItems: true, items: { type: 'string' } },
      email: { type: 'string', format: 'email' },
      date: { type: 'string', format: 'date' },
      ts: { type: 'string', format: 'date-time' },
      url: { type: 'string', format: 'uri' },
      code: { type: 'string', pattern: '^[A-Z]{2}-\\d{2}$' },
    },
  };

  assert.equal(
    validateSchema(schema, {
      score: 0.5,
      tags: ['a', 'b'],
      email: 'user@example.com',
      date: '2026-12-30',
      ts: '2026-12-30T12:00:00Z',
      url: 'https://example.com',
      code: 'AG-01',
    }).valid,
    true
  );

  assert.equal(validateSchema(schema, { score: 0 }).valid, false);
  assert.equal(validateSchema(schema, { tags: ['a', 'a'] }).valid, false);
  assert.equal(validateSchema(schema, { email: 'not-an-email' }).valid, false);
  assert.equal(validateSchema(schema, { date: '2026-02-30' }).valid, false);
  assert.equal(validateSchema(schema, { code: 'bad' }).valid, false);
});

test('validateSchema handles invalid regex safely and enforces maxDepth', () => {
  const badRegex = validateSchema({ type: 'string', pattern: '[unclosed' }, 'abc');
  assert.equal(badRegex.valid, false);
  assert.match(badRegex.errors[0].message, /unsupported or invalid/i);

  let deepSchema = { type: 'string' };
  let deepData = 'leaf';
  for (let i = 0; i < 20; i += 1) {
    deepSchema = { type: 'object', properties: { n: deepSchema } };
    deepData = { n: deepData };
  }
  const res = validateSchema(deepSchema, deepData, { maxDepth: 8 });
  assert.equal(res.valid, false);
  assert.match(res.errors[0].message, /maximum depth/);
});
