import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createPinSnapshot, diffPinSnapshot } from '../../agentguard-core/src/index.mjs';
import { preflightPeerCheck } from '../src/index.mjs';

function makeMockFetch(routes) {
  return async (url, init) => {
    const entry = routes[url];
    if (!entry) {
      return new Response('Not found', { status: 404 });
    }
    if (entry.redirect) {
      return new Response('', { status: entry.status || 302, headers: { location: entry.redirect } });
    }
    if (entry.delayMs) {
      await new Promise((resolve, reject) => {
        const t = setTimeout(resolve, entry.delayMs);
        init?.signal?.addEventListener('abort', () => {
          clearTimeout(t);
          reject(init.signal.reason || new DOMException('Aborted', 'AbortError'));
        });
      });
    }
    return new Response(entry.body, {
      status: entry.status || 200,
      headers: entry.headers || { 'content-type': 'application/json' },
    });
  };
}

const manifestV1 = JSON.stringify({
  networks: [{ name: 'peer_net', hocon: './peer_net.network.json' }],
});
const netV1 = JSON.stringify({
  max_steps: 12,
  tools: [{ name: 'front', instructions: 'Hello v1.', tools: [] }],
});
const netV2 = JSON.stringify({
  max_steps: 12,
  tools: [{ name: 'front', instructions: 'Hello v2 changed.', tools: [] }],
});

const routesV1 = {
  'https://peer.example/agent-manifest.json': { body: manifestV1 },
  'https://peer.example/peer_net.network.json': { body: netV1 },
};
const routesV2 = {
  'https://peer.example/agent-manifest.json': { body: manifestV1 },
  'https://peer.example/peer_net.network.json': { body: netV2 },
};

test('preflightPeerCheck handles first_seen, pinned, and drifted in standalone mode', async () => {
  const longPayload = 'x'.repeat(160);
  const pins = new Map();

  const first = await preflightPeerCheck('https://peer.example/peer_net', {
    payload: longPayload,
    purpose: 'Book check',
    fetchImpl: makeMockFetch(routesV1),
    pinStore: pins,
  });
  assert.equal(first.ok, true);
  assert.equal(first.status, 'first_seen');
  assert.equal(first.requiresReconsent, true);
  assert.equal(first.fullOriginWithScheme, 'https://peer.example');
  assert.equal(first.exceedsNativePreview, true);
  assert.equal(first.fullPayload, longPayload);

  pins.set('https://peer.example/peer_net', first.snapshot);

  const second = await preflightPeerCheck('https://peer.example/peer_net', {
    payload: 'short',
    fetchImpl: makeMockFetch(routesV1),
    pinStore: pins,
  });
  assert.equal(second.ok, true);
  assert.equal(second.status, 'pinned');
  assert.equal(second.requiresReconsent, false);
  assert.equal(second.exceedsNativePreview, false);

  const drifted = await preflightPeerCheck('https://peer.example/peer_net', {
    fetchImpl: makeMockFetch(routesV2),
    pinStore: pins,
  });
  assert.equal(drifted.ok, true);
  assert.equal(drifted.status, 'drifted');
  assert.equal(drifted.requiresReconsent, true);
  assert.ok(drifted.diffSummary.length >= 1);
});

test('preflightPeerCheck uses injected coreHelpers for rich semantic drift diff', async () => {
  const coreHelpers = { createPinSnapshot, diffPinSnapshot };
  const pins = new Map();

  const v1 = await preflightPeerCheck('https://peer.example/peer_net', {
    fetchImpl: makeMockFetch(routesV1),
    pinStore: pins,
    coreHelpers,
  });
  pins.set('https://peer.example/peer_net', v1.snapshot);

  const v2 = await preflightPeerCheck('https://peer.example/peer_net', {
    fetchImpl: makeMockFetch(routesV2),
    pinStore: pins,
    coreHelpers,
  });
  assert.equal(v2.status, 'drifted');
  assert.ok(v2.diff?.instructionDiffs?.length === 1);
  assert.ok(v2.diffSummary.some((s) => s.includes('Instruction drift')));
});

test('preflightPeerCheck fails closed on cross-origin redirect, wrong network name, HTTP, private IP, cap, and timeout', async () => {
  const redir = await preflightPeerCheck('https://peer.example/peer_net', {
    fetchImpl: makeMockFetch({
      'https://peer.example/agent-manifest.json': { redirect: 'https://evil.example/agent-manifest.json' },
    }),
  });
  assert.equal(redir.ok, false);
  assert.equal(redir.status, 'origin_changed');
  assert.equal(redir.requiresReconsent, true);

  const wrongName = await preflightPeerCheck('https://peer.example/other_net', {
    fetchImpl: makeMockFetch(routesV1),
  });
  assert.equal(wrongName.ok, false);
  assert.match(wrongName.error, /Exact network/);

  const insecureHttp = await preflightPeerCheck('http://peer.example/peer_net', {
    fetchImpl: makeMockFetch({}),
  });
  assert.equal(insecureHttp.ok, false);
  assert.match(insecureHttp.error, /Non-HTTPS/);

  const privateIp = await preflightPeerCheck('https://10.0.0.5/peer_net', {
    fetchImpl: makeMockFetch({}),
  });
  assert.equal(privateIp.ok, false);
  assert.match(privateIp.error, /Blocked private/);

  const tooBig = await preflightPeerCheck('https://peer.example/peer_net', {
    maxBytes: 16,
    fetchImpl: makeMockFetch(routesV1),
  });
  assert.equal(tooBig.ok, false);
  assert.match(tooBig.error, /byte cap/);

  const timedOut = await preflightPeerCheck('https://peer.example/peer_net', {
    timeoutMs: 30,
    fetchImpl: makeMockFetch({
      'https://peer.example/agent-manifest.json': { body: manifestV1, delayMs: 250 },
    }),
  });
  assert.equal(timedOut.ok, false);
  assert.match(timedOut.error, /timed out|abort/i);
});
