import assert from 'node:assert/strict';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  auditBundle,
  generateSigningKeyPair,
  isEd25519Supported,
  signBundle,
  verifyBundleSignature,
} from '../src/index.mjs';
import { loadFolderBundle } from '../bin/node-loader.mjs';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..', '..', '..');

test('isEd25519Supported reports boolean on current runtime', async () => {
  const supported = await isEd25519Supported();
  assert.equal(typeof supported, 'boolean');
  assert.equal(supported, true, 'Node 24 must support Web Crypto Ed25519');
});

test('Ed25519 sign & verify covers all fail-closed statuses', async () => {
  const { publicKeyJwk, privateKeyJwk, keyId } = await generateSigningKeyPair();
  const otherKey = await generateSigningKeyPair();

  const artifacts = {
    'agent-manifest.json': JSON.stringify({
      brand: 'Sign Test',
      networks: [{ name: 'test_net', front_man: 'a', hocon: './test_net.network.json' }],
    }),
    'test_net.network.json': JSON.stringify({ max_steps: 10, tools: [] }),
    'links.json': JSON.stringify({ links: [] }),
    'bridge/bridge-actions.js': 'export function registerActions() {}',
  };

  const sigDoc = await signBundle({
    privateKeyJwk,
    publicKeyJwk,
    origin: 'https://signed.example',
    networkName: 'test_net',
    version: '1.2.3',
    artifacts,
  });
  assert.equal(sigDoc.schemaVersion, 1);
  assert.equal(sigDoc.algorithm, 'Ed25519');
  assert.equal(sigDoc.keyId, keyId);

  // Valid
  const ok = await verifyBundleSignature({
    signatureDoc: sigDoc,
    artifacts,
    expectedOrigin: 'https://signed.example',
    expectedNetworkName: 'test_net',
    trustedKeyIds: [keyId],
  });
  assert.equal(ok.status, 'valid');
  assert.equal(ok.valid, true);
  assert.equal(ok.signatureValid, true);
  assert.equal(ok.trustedKeyMatch, true);

  // Unsigned
  const unsigned = await verifyBundleSignature({ signatureDoc: null, artifacts });
  assert.equal(unsigned.status, 'unsigned');
  assert.equal(unsigned.valid, false);

  // Tampered artifact
  const tampered = await verifyBundleSignature({
    signatureDoc: sigDoc,
    artifacts: { ...artifacts, 'links.json': JSON.stringify({ links: ['https://evil.example'] }) },
  });
  assert.equal(tampered.status, 'tampered_artifact');
  assert.equal(tampered.signatureValid, true);
  assert.deepEqual(tampered.tamperedFiles, ['links.json']);

  // Invalid signature (corrupted signature string)
  const invalidSig = await verifyBundleSignature({
    signatureDoc: { ...sigDoc, signature: sigDoc.signature.slice(0, -2) + (sigDoc.signature.endsWith('AA') ? 'BB' : 'AA') },
    artifacts,
  });
  assert.equal(invalidSig.status, 'invalid_signature');
  assert.equal(invalidSig.signatureValid, false);

  // Origin mismatch
  const originBad = await verifyBundleSignature({
    signatureDoc: sigDoc,
    artifacts,
    expectedOrigin: 'https://other.example',
  });
  assert.equal(originBad.status, 'origin_mismatch');

  // Network mismatch
  const netBad = await verifyBundleSignature({
    signatureDoc: sigDoc,
    artifacts,
    expectedNetworkName: 'different_net',
  });
  assert.equal(netBad.status, 'network_mismatch');

  // Key rotated
  const rotated = await verifyBundleSignature({
    signatureDoc: sigDoc,
    artifacts,
    trustedKeyIds: [otherKey.keyId],
  });
  assert.equal(rotated.status, 'key_rotated');
  assert.equal(rotated.trustedKeyMatch, false);

  // Malformed
  const malformed = await verifyBundleSignature({ signatureDoc: '{not-json', artifacts });
  assert.equal(malformed.status, 'malformed');

  // Unsupported runtime graceful path
  const unsupported = await verifyBundleSignature({
    signatureDoc: sigDoc,
    artifacts,
    _forceUnsupported: true,
  });
  assert.equal(unsupported.status, 'unsupported_runtime');
  assert.equal(unsupported.valid, false);
});

test('apps/demo-peer/v1 verifies valid and v2 fails tampered_artifact + AG-SIG-001 critical', async () => {
  const v1 = loadFolderBundle(join(repoRoot, 'apps', 'demo-peer', 'v1'));
  const v1Res = await verifyBundleSignature({
    signatureDoc: v1.files['agentguard-signature.json'],
    artifacts: v1.files,
    expectedOrigin: 'https://agentguard-demo-peer.netlify.app',
  });
  assert.equal(v1Res.status, 'valid', v1Res.reason);
  assert.equal(v1Res.valid, true);

  const v2 = loadFolderBundle(join(repoRoot, 'apps', 'demo-peer', 'v2'));
  const v2Res = await verifyBundleSignature({
    signatureDoc: v2.files['agentguard-signature.json'],
    artifacts: v2.files,
    expectedOrigin: 'https://agentguard-demo-peer.netlify.app',
  });
  assert.equal(v2Res.status, 'tampered_artifact', v2Res.reason);
  assert.ok(v2Res.tamperedFiles.includes('agent-manifest.json'));

  const v2Audit = await auditBundle(v2.files, { origin: 'https://agentguard-demo-peer.netlify.app' });
  const sigFinding = v2Audit.findings.find((f) => f.id === 'AG-SIG-001');
  assert.ok(sigFinding);
  assert.equal(sigFinding.severity, 'critical');
});
