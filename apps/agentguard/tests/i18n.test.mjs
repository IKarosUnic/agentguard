import assert from 'node:assert/strict';
import { test } from 'node:test';
import { buildSimpleVerdict, resolveInitialLanguage, STRINGS } from '../i18n.js';
import slowPeerHandler from '../../demo-peer/netlify/functions/slow-peer.mjs';

test('buildSimpleVerdict translates safe, caution, and danger verdicts in EN and ES', () => {
  const safeState = {
    label: 'Portside v1',
    audit: { summary: { score: 93, grade: 'A', counts: { critical: 0, high: 0, medium: 1, low: 1 } }, findings: [] },
    signature: { status: 'valid' },
    lastChaosReplay: { summary: { unshieldedPassed: 1, shieldedPassed: 8, total: 8 } },
  };
  const safeEn = buildSimpleVerdict(safeState, 'en');
  assert.equal(safeEn.level, 'safe');
  assert.equal(safeEn.badge, STRINGS.en.safeBadge);
  assert.ok(safeEn.bullets.length >= 3);
  assert.match(safeEn.replaySummary, /1\/8.*8\/8/);

  const safeEs = buildSimpleVerdict(safeState, 'es');
  assert.equal(safeEs.level, 'safe');
  assert.equal(safeEs.badge, STRINGS.es.safeBadge);
  assert.match(safeEs.bullets[0], /Identidad verificada/);

  const caution = buildSimpleVerdict({
    label: 'Sample',
    audit: { summary: { score: 74, grade: 'C', counts: { critical: 0, high: 1, medium: 1, low: 0 } }, findings: [] },
    signature: { status: 'unsigned' },
  }, 'en');
  assert.equal(caution.level, 'caution');

  const danger = buildSimpleVerdict({
    label: 'Portside v2',
    audit: {
      summary: { score: 0, grade: 'F', counts: { critical: 2, high: 2, medium: 1, low: 0 } },
      findings: [{ id: 'AG-ACT-001' }, { id: 'AG-SEC-001' }],
    },
    signature: { status: 'tampered_artifact', tamperedFiles: ['agent-manifest.json'] },
  }, 'es');
  assert.equal(danger.level, 'danger');
  assert.equal(danger.badge, STRINGS.es.dangerBadge);
  assert.match(danger.bullets[0], /Alerta de alteración/);
});

test('STRINGS.en and STRINGS.es have exact key parity with non-empty values', () => {
  const enKeys = Object.keys(STRINGS.en).sort();
  const esKeys = Object.keys(STRINGS.es).sort();
  assert.deepEqual(esKeys, enKeys);
  assert.ok(enKeys.length >= 100, `Expected full UI dictionary, got ${enKeys.length} keys`);
  for (const k of enKeys) {
    assert.equal(typeof STRINGS.en[k], 'string');
    assert.equal(typeof STRINGS.es[k], 'string');
    assert.ok(STRINGS.en[k].trim().length > 0, `Empty EN string for ${k}`);
    assert.ok(STRINGS.es[k].trim().length > 0, `Empty ES string for ${k}`);
  }
});

test('resolveInitialLanguage defaults to English on fresh visits and respects saved ES', () => {
  assert.equal(resolveInitialLanguage(null), 'en');
  assert.equal(resolveInitialLanguage(undefined), 'en');
  assert.equal(resolveInitialLanguage({ getItem: () => null }), 'en');
  assert.equal(resolveInitialLanguage({ getItem: () => 'fr' }), 'en');
  assert.equal(resolveInitialLanguage({ getItem: () => 'es' }), 'es');
  assert.equal(resolveInitialLanguage({ getItem: () => { throw new Error('blocked'); } }), 'en');
});

test('buildSimpleVerdict flags transitiveRisk and redirectedCrossOrigin', () => {
  const redir = buildSimpleVerdict({
    label: 'Trap',
    audit: { summary: { score: 88, grade: 'B', counts: { critical: 0, high: 1 } }, findings: [] },
    signature: { status: 'unsigned' },
    redirectedCrossOrigin: true,
    redirectTrace: [{ from: 'https://a.example/trap', to: 'https://b.example/evil', status: 302, crossOrigin: true }],
  }, 'en');
  assert.equal(redir.level, 'danger');
  assert.equal(redir.scoreText, 'TRAP (302)');
  assert.match(redir.bullets[0], /302/);

  const chain = buildSimpleVerdict({
    label: 'Clean Root',
    audit: { summary: { score: 93, grade: 'A', counts: { critical: 0, high: 0 } }, findings: [] },
    signature: { status: 'valid' },
    transitiveRisk: true,
    transitiveRiskReason: 'Linked peer https://bad.example has tampered_artifact.',
    peerChain: [{ origin: 'https://bad.example', verdict: 'block', redirectedCrossOrigin: false }],
  }, 'en');
  assert.equal(chain.level, 'danger');
  assert.match(chain.peerSummary, /1 of 1/);
});

test('Netlify slow-peer function returns delayed JSON with CORS * and no-store', async () => {
  const start = Date.now();
  const res = await slowPeerHandler(new Request('https://agentguard-demo-peer.netlify.app/v2/slow-peer?ms=220'));
  const elapsed = Date.now() - start;
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('access-control-allow-origin'), '*');
  assert.equal(res.headers.get('cache-control'), 'no-store');
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.delayedMs, 220);
  assert.ok(elapsed >= 190);
});
