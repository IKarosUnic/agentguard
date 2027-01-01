import assert from 'node:assert/strict';
import { test } from 'node:test';
import { App, registerActions } from '../site-actions.js';
import { registerActions as registerBridge } from '../bridge/bridge-actions.js';

function collectActions(regFn) {
  const map = new Map();
  regFn({ register: (def) => map.set(def.name, def) });
  return map;
}

test('apps/agentguard registers all 7 shielded actions and executes core flows', async () => {
  const actions = collectActions(registerActions);
  assert.equal(actions.size, 7);

  // Self / demo-v1 audit
  const v1 = await actions.get('inspect_site_bundle').execute({ source: 'demo-v1' });
  assert.equal(v1.ok, true);
  assert.equal(typeof v1.score, 'number');

  // Pin & revoke precondition checks
  const pinRes = await actions.get('pin_peer_snapshot').execute({});
  assert.equal(pinRes.ok, true);
  assert.equal(pinRes.status, 'pinned');

  // Verify v2 drift against pinned v1
  const v2 = await actions.get('inspect_site_bundle').execute({ source: 'demo-v2' });
  assert.equal(v2.ok, true);
  assert.equal(v2.pinStatus, 'drifted');

  const verify = await actions.get('verify_peer_pin').execute({});
  assert.equal(verify.ok, true);
  assert.equal(verify.status, 'drifted');
  assert.equal(verify.highestSeverity, 'critical');

  // Hardening pack (now 7 files including agentguard-drift-watch.yml)
  const pack = await actions.get('build_hardening_pack').execute({ platform: 'both' });
  assert.equal(pack.ok, true);
  assert.equal(pack.fileCount, 7);
  assert.ok(pack.files.some((f) => f.path === 'agentguard-security.test.mjs'));
  assert.ok(pack.files.some((f) => f.path === '.github/workflows/agentguard-drift-watch.yml'));

  // Chaos replay (1/8 -> 8/8) and SARIF v2.1.0 export
  const replay = await App.page.runChaosReplay();
  assert.equal(replay.summary.unshieldedPassed, 1);
  assert.equal(replay.summary.shieldedPassed, 8);
  assert.equal(replay.summary.total, 8);

  const sarif = JSON.parse(App.page.exportSarifJson());
  assert.equal(sarif.version, '2.1.0');

  // Shield sandbox scenarios
  for (const scenario of ['prompt_injection_write', 'long_payload_140', 'slow_peer_timeout', 'canary_key_leak']) {
    const res = await actions.get('run_shield_sandbox').execute({ scenario });
    assert.equal(res.ok, true, `Scenario ${scenario} failed`);
  }

  // Invalid scenario refuses cleanly without throwing
  const bad = await actions.get('run_shield_sandbox').execute({ scenario: 'nonexistent' });
  assert.equal(bad.ok, false);

  // Revoke pin
  const revoke = await actions.get('revoke_peer_pin').execute({});
  assert.equal(revoke.ok, true);
  const revokeAgain = await actions.get('revoke_peer_pin').execute({});
  assert.equal(revokeAgain.ok, false);

  // Reset state
  App.page.clearReceipts();
});

test('apps/agentguard bridge exposes ONLY strictly public read actions (capabilities + verify_agentic_site)', async () => {
  const bridge = collectActions(registerBridge);
  assert.equal(bridge.size, 2);

  const cap = bridge.get('get_agentguard_capabilities');
  assert.ok(cap);
  assert.equal(cap.effect, 'read');
  assert.equal(cap.availability, 'bridge');
  assert.deepEqual(cap.callerOrigins, ['*']);
  const out = await cap.execute({});
  assert.equal(out.ok, true);
  assert.equal(out.name, 'AgentGuard');

  const verify = bridge.get('verify_agentic_site');
  assert.ok(verify);
  assert.equal(verify.effect, 'read');
  assert.equal(verify.availability, 'bridge');
  assert.deepEqual(verify.callerOrigins, ['*']);

  // Non-HTTPS rejected cleanly without throwing
  const bad = await verify.execute({ url: 'http://example.com/' });
  assert.equal(bad.ok, false);

  // Mocked fetch returns compact oracle verdict
  const origFetch = globalThis.fetch;
  globalThis.fetch = async () =>
    new Response(
      JSON.stringify({
        ok: true,
        effectiveVerdict: 'safe',
        transitiveRisk: false,
        redirectedCrossOrigin: false,
        peerChain: [{ origin: 'https://peer.example', verdict: 'safe', score: 93, ed25519Status: 'valid', redirectedCrossOrigin: false }],
        audit: {
          summary: { score: 93, grade: 'A', counts: { critical: 0, high: 0 } },
          metadata: { signatureVerification: { status: 'valid' } },
        },
      }),
      { status: 200, headers: { 'Content-Type': 'application/json' } }
    );
  try {
    const ok = await verify.execute({ url: 'https://agentguard-pink.vercel.app/', depth: 2 });
    assert.equal(ok.ok, true);
    assert.equal(ok.verdict, 'safe');
    assert.equal(ok.score, 93);
    assert.equal(ok.ed25519Status, 'valid');
    assert.equal(ok.peerChainSummary.length, 1);
  } finally {
    globalThis.fetch = origFetch;
  }
});
