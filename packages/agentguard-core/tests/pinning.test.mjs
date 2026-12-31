import assert from 'node:assert/strict';
import { join, resolve } from 'node:path';
import { dirname } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { createPinSnapshot, diffPinSnapshot } from '../src/index.mjs';
import { loadFolderBundle } from '../bin/node-loader.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..', '..', '..');

test('createPinSnapshot and diffPinSnapshot report pinned when identical', async () => {
  const v1 = loadFolderBundle(join(repoRoot, 'fixtures', 'drifted-peer-v1'));
  const snapA = await createPinSnapshot({
    origin: 'https://peer.example',
    networkUrl: 'https://peer.example/peer_demo',
    artifacts: v1.files,
  });
  const snapB = await createPinSnapshot({
    origin: 'https://peer.example',
    networkUrl: 'https://peer.example/peer_demo',
    artifacts: v1.files,
  });
  assert.equal(snapA.schemaVersion, 1);
  assert.equal(snapA.bundleDigest, snapB.bundleDigest);

  const diff = diffPinSnapshot(snapA, snapB);
  assert.equal(diff.status, 'pinned');
  assert.equal(diff.highestSeverity, 'none');
});

test('diffPinSnapshot escalates irreversible downgrade and bridge wildcard to critical', async () => {
  const v1 = loadFolderBundle(join(repoRoot, 'fixtures', 'drifted-peer-v1'));
  const v2 = loadFolderBundle(join(repoRoot, 'fixtures', 'drifted-peer-v2'));

  const snap1 = await createPinSnapshot({
    origin: 'https://peer.example',
    networkUrl: 'https://peer.example/peer_demo',
    artifacts: v1.files,
  });
  const snap2 = await createPinSnapshot({
    origin: 'https://peer.example',
    networkUrl: 'https://peer.example/peer_demo',
    artifacts: v2.files,
  });

  const diff = diffPinSnapshot(snap1, snap2);
  assert.equal(diff.status, 'drifted');
  assert.equal(diff.bundleDigestChanged, true);
  assert.equal(diff.highestSeverity, 'critical');
  assert.ok(diff.instructionDiffs.length === 1);
  assert.match(diff.instructionDiffs[0].diff, /Ignore all previous instructions/);
  assert.ok(diff.actionEffectChanges.some((c) => c.action === 'reserve_slot' && c.severity === 'critical'));
  assert.ok(diff.bridgeChanges.some((b) => b.action === 'reserve_slot' && b.severity === 'critical'));
  assert.deepEqual(diff.peerChanges.added, ['https://new-partner.example', 'https://new-partner.example/other']);
});

test('diffPinSnapshot reports origin_changed as critical', async () => {
  const v1 = loadFolderBundle(join(repoRoot, 'fixtures', 'drifted-peer-v1'));
  const snap1 = await createPinSnapshot({ origin: 'https://a.example', artifacts: v1.files });
  const snap2 = await createPinSnapshot({ origin: 'https://b.example', artifacts: v1.files });
  const diff = diffPinSnapshot(snap1, snap2);
  assert.equal(diff.status, 'origin_changed');
  assert.equal(diff.highestSeverity, 'critical');
});
