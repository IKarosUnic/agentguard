/**
 * Shared stateless audit, multi-hop peer chain, signature verification, and compare service
 * used by `/api/audit`, `/api/compare`, `/api/badge`, and `/api/mcp`.
 *
 * Lives under `_lib/` so Vercel does not expose it as a public HTTP route.
 * Zero runtime dependencies, zero BYOK proxying, zero stateful storage.
 */

import {
  auditBundle,
  createPinSnapshot,
  diffPinSnapshot,
  verifyBundleSignature,
} from '../../vendor/agentguard-core/index.mjs';
import { extractPeerTargets, loadRemoteBundle } from './remote-loader.mjs';

const SEVERITY_RANK = {
  none: 0,
  info: 1,
  low: 2,
  medium: 3,
  high: 4,
  critical: 5,
};

function maxSeverity(a, b) {
  return (SEVERITY_RANK[a] ?? 0) >= (SEVERITY_RANK[b] ?? 0) ? a : b;
}

function isTamperedSignature(status) {
  return Boolean(status && !['valid', 'unsigned', 'unsupported_runtime'].includes(status));
}

/**
 * Computes a concise verdict ("safe" | "caution" | "block") from audit/signature metrics.
 */
export function computeVerdict({
  score,
  criticalCount = 0,
  highCount = 0,
  ed25519Status = 'unsigned',
  redirectedCrossOrigin = false,
  reachable = true,
}) {
  if (redirectedCrossOrigin || isTamperedSignature(ed25519Status) || criticalCount > 0 || (typeof score === 'number' && score < 60)) {
    return 'block';
  }
  if (!reachable || highCount > 0 || (typeof score === 'number' && score < 80)) {
    return 'caution';
  }
  return 'safe';
}

/**
 * Audits a target site and optionally traverses linked HTTPS peers (depth=2, max 5 peers)
 * with bounded concurrency and an overall timeout budget suitable for Vercel Hobby functions.
 *
 * @param {string} targetUrl
 * @param {{
 *   depth?: number,
 *   maxPeers?: number,
 *   loadBundleFn?: typeof loadRemoteBundle,
 *   overallBudgetMs?: number,
 * }} [options]
 */
export async function auditSiteWithPeers(targetUrl, options = {}) {
  const depth = options.depth === 2 ? 2 : 1;
  const maxPeers = Math.min(5, Math.max(1, Number.isFinite(Number(options.maxPeers)) ? Math.floor(Number(options.maxPeers)) : 5));
  const loadBundleFn = options.loadBundleFn || loadRemoteBundle;
  const overallBudgetMs = Number.isFinite(options.overallBudgetMs) ? Number(options.overallBudgetMs) : 7500;
  const deadline = Date.now() + overallBudgetMs;

  const rootTimeoutMs = depth === 2 ? Math.min(4500, overallBudgetMs) : undefined;
  const bundle = await loadBundleFn(targetUrl, rootTimeoutMs ? { timeoutMs: rootTimeoutMs } : undefined);

  const redirectTrace = Array.isArray(bundle.redirectTrace) ? bundle.redirectTrace : [];
  const redirectedCrossOrigin = Boolean(bundle.redirectedCrossOrigin || redirectTrace.some((h) => h.crossOrigin));

  const audit = await auditBundle(bundle.files || {}, {
    origin: bundle.origin,
    networkUrl: bundle.networkUrl,
    httpHeaders: bundle.httpHeaders || {},
    redirectTrace,
  });

  const rootSigStatus = audit.metadata?.signatureVerification?.status || 'unsigned';
  const rootVerdict = computeVerdict({
    score: audit.summary.score,
    criticalCount: audit.summary.counts.critical,
    highCount: audit.summary.counts.high,
    ed25519Status: rootSigStatus,
    redirectedCrossOrigin,
  });

  /** @type {Array<object>} */
  const peerChain = [];

  if (depth === 2 && !redirectedCrossOrigin) {
    const peerTargets = extractPeerTargets(bundle.files || {}, bundle.origin, maxPeers);
    const concurrency = 3;

    const auditOnePeer = async (peerUrl) => {
      let peerOrigin = '';
      try {
        peerOrigin = new URL(peerUrl).origin;
      } catch {
        peerOrigin = peerUrl;
      }

      const remaining = deadline - Date.now();
      if (remaining < 400) {
        return {
          origin: peerOrigin,
          networkUrl: peerUrl,
          reachable: false,
          score: null,
          grade: null,
          ed25519Status: 'unsigned',
          criticalCount: 0,
          highCount: 0,
          redirectedCrossOrigin: false,
          redirectTrace: [],
          verdict: 'caution',
          error: 'Skipped due to timeout budget.',
        };
      }

      try {
        const peerBundle = await loadBundleFn(peerUrl, { timeoutMs: Math.min(3500, remaining) });
        const peerTrace = Array.isArray(peerBundle.redirectTrace) ? peerBundle.redirectTrace : [];
        const peerRedirected = Boolean(peerBundle.redirectedCrossOrigin || peerTrace.some((h) => h.crossOrigin));

        const peerAudit = await auditBundle(peerBundle.files || {}, {
          origin: peerBundle.origin || peerOrigin,
          networkUrl: peerBundle.networkUrl || peerUrl,
          httpHeaders: peerBundle.httpHeaders || {},
          redirectTrace: peerTrace,
        });

        const peerSig = await verifyBundleSignature({
          signatureDoc: peerBundle.files?.['agentguard-signature.json'] || null,
          artifacts: peerBundle.files || {},
          expectedOrigin: peerBundle.origin || peerOrigin,
        });

        const peerVerdict = computeVerdict({
          score: peerAudit.summary.score,
          criticalCount: peerAudit.summary.counts.critical,
          highCount: peerAudit.summary.counts.high,
          ed25519Status: peerSig.status,
          redirectedCrossOrigin: peerRedirected,
          reachable: !peerRedirected,
        });

        return {
          origin: peerBundle.origin || peerOrigin,
          networkUrl: peerBundle.networkUrl || peerUrl,
          reachable: !peerRedirected,
          score: peerAudit.summary.score,
          grade: peerAudit.summary.grade,
          ed25519Status: peerSig.status,
          criticalCount: peerAudit.summary.counts.critical,
          highCount: peerAudit.summary.counts.high,
          redirectedCrossOrigin: peerRedirected,
          redirectTrace: peerTrace,
          verdict: peerVerdict,
          error: peerRedirected ? 'Cross-origin redirect blocked.' : null,
        };
      } catch (err) {
        return {
          origin: peerOrigin,
          networkUrl: peerUrl,
          reachable: false,
          score: null,
          grade: null,
          ed25519Status: 'unsigned',
          criticalCount: 0,
          highCount: 0,
          redirectedCrossOrigin: false,
          redirectTrace: [],
          verdict: 'caution',
          error: /** @type {Error} */ (err)?.message || 'Peer audit failed.',
        };
      }
    };

    for (let i = 0; i < peerTargets.length; i += concurrency) {
      const batch = peerTargets.slice(i, i + concurrency);
      const results = await Promise.all(batch.map(auditOnePeer));
      peerChain.push(...results);
    }
  }

  const riskyPeers = peerChain.filter(
    (p) =>
      p.criticalCount > 0 ||
      p.ed25519Status === 'tampered_artifact' ||
      isTamperedSignature(p.ed25519Status) ||
      p.redirectedCrossOrigin === true ||
      p.verdict === 'block'
  );

  let transitiveRisk = false;
  /** @type {string | null} */
  let transitiveRiskReason = null;
  let effectiveVerdict = rootVerdict;

  if (riskyPeers.length > 0) {
    transitiveRisk = true;
    const sample = riskyPeers[0];
    const reasons = [];
    if (sample.redirectedCrossOrigin) reasons.push('cross-origin redirect');
    if (isTamperedSignature(sample.ed25519Status)) reasons.push(`signature status "${sample.ed25519Status}"`);
    if (sample.criticalCount > 0) reasons.push(`${sample.criticalCount} critical finding(s)`);
    if (reasons.length === 0) reasons.push(`verdict "${sample.verdict}"`);
    transitiveRiskReason =
      `Linked peer ${sample.origin} presents supply-chain risk (${reasons.join(', ')})` +
      (riskyPeers.length > 1 ? ` (+${riskyPeers.length - 1} more risky peer(s)).` : '.');
    if (effectiveVerdict !== 'block') {
      effectiveVerdict = 'block';
    }
  } else if (rootVerdict === 'safe' && peerChain.some((p) => p.verdict === 'caution')) {
    effectiveVerdict = 'caution';
  }

  return {
    bundle,
    audit,
    depth,
    redirectedCrossOrigin,
    redirectTrace,
    peerChain,
    transitiveRisk,
    transitiveRiskReason,
    effectiveVerdict,
  };
}

/**
 * Verifies a remote site's Ed25519 signature (`agentguard-signature.json`) fail-closed.
 *
 * @param {string} targetUrl
 * @param {{ trustedKeyId?: string | null, loadBundleFn?: typeof loadRemoteBundle }} [options]
 */
export async function verifySiteSignatureRemote(targetUrl, options = {}) {
  const loadBundleFn = options.loadBundleFn || loadRemoteBundle;
  const trustedKeyId = typeof options.trustedKeyId === 'string' && options.trustedKeyId.trim()
    ? options.trustedKeyId.trim()
    : null;

  const bundle = await loadBundleFn(targetUrl);
  const redirectTrace = Array.isArray(bundle.redirectTrace) ? bundle.redirectTrace : [];
  const redirectedCrossOrigin = Boolean(bundle.redirectedCrossOrigin || redirectTrace.some((h) => h.crossOrigin));

  const signature = await verifyBundleSignature({
    signatureDoc: bundle.files?.['agentguard-signature.json'] || null,
    artifacts: bundle.files || {},
    expectedOrigin: bundle.origin || null,
    trustedKeyIds: trustedKeyId ? [trustedKeyId] : null,
  });

  return {
    ok: true,
    origin: bundle.origin,
    networkUrl: bundle.networkUrl,
    redirectedCrossOrigin,
    redirectTrace,
    signature,
  };
}

/**
 * Compares two live HTTPS sites (`baselineUrl` vs `candidateUrl`) or a caller-supplied
 * `pinSnapshot` against a live `candidateUrl`, including semantic drift diff and Ed25519 comparison.
 *
 * @param {{
 *   baselineUrl?: string | null,
 *   pinSnapshot?: object | null,
 *   candidateUrl: string,
 *   loadBundleFn?: typeof loadRemoteBundle,
 * }} input
 */
export async function compareRemoteSites({
  baselineUrl = null,
  pinSnapshot = null,
  candidateUrl,
  loadBundleFn = loadRemoteBundle,
}) {
  let baselineSnapshot = null;
  let baselineMeta = null;
  let candidateBundle = null;

  if (baselineUrl) {
    const [bBundle, cBundle] = await Promise.all([
      loadBundleFn(baselineUrl),
      loadBundleFn(candidateUrl),
    ]);
    candidateBundle = cBundle;

    const bTrace = Array.isArray(bBundle.redirectTrace) ? bBundle.redirectTrace : [];
    const bAudit = await auditBundle(bBundle.files || {}, {
      origin: bBundle.origin,
      networkUrl: bBundle.networkUrl,
      httpHeaders: bBundle.httpHeaders || {},
      redirectTrace: bTrace,
    });
    const bSig = await verifyBundleSignature({
      signatureDoc: bBundle.files?.['agentguard-signature.json'] || null,
      artifacts: bBundle.files || {},
      expectedOrigin: bBundle.origin || null,
    });
    baselineSnapshot = await createPinSnapshot({
      origin: bBundle.origin,
      networkUrl: bBundle.networkUrl,
      artifacts: bBundle.files || {},
      redirectTrace: bTrace,
    });
    baselineMeta = {
      source: 'url',
      origin: bBundle.origin,
      networkUrl: bBundle.networkUrl,
      bundleDigest: baselineSnapshot.bundleDigest,
      score: bAudit.summary.score,
      grade: bAudit.summary.grade,
      counts: bAudit.summary.counts,
      ed25519Status: bSig.status,
      keyId: bSig.keyId,
      redirectedCrossOrigin: Boolean(bBundle.redirectedCrossOrigin || bTrace.some((h) => h.crossOrigin)),
      redirectTrace: bTrace,
    };
  } else {
    const rawSnap = pinSnapshot && typeof pinSnapshot === 'object'
      ? /** @type {any} */ (pinSnapshot).self || pinSnapshot
      : null;
    if (!rawSnap || typeof rawSnap !== 'object' || !rawSnap.artifacts || typeof rawSnap.artifacts !== 'object' || typeof rawSnap.bundleDigest !== 'string') {
      throw new Error('Invalid pinSnapshot: expected an object containing bundleDigest and artifacts.');
    }
    baselineSnapshot = rawSnap;
    baselineMeta = {
      source: 'pinSnapshot',
      origin: String(rawSnap.origin || ''),
      networkUrl: String(rawSnap.networkUrl || ''),
      bundleDigest: rawSnap.bundleDigest,
      score: null,
      grade: null,
      counts: null,
      ed25519Status: null,
      keyId: null,
      redirectedCrossOrigin: false,
      redirectTrace: [],
    };
    candidateBundle = await loadBundleFn(candidateUrl);
  }

  const cTrace = Array.isArray(candidateBundle.redirectTrace) ? candidateBundle.redirectTrace : [];
  const cAudit = await auditBundle(candidateBundle.files || {}, {
    origin: candidateBundle.origin,
    networkUrl: candidateBundle.networkUrl,
    httpHeaders: candidateBundle.httpHeaders || {},
    redirectTrace: cTrace,
  });
  const cSig = await verifyBundleSignature({
    signatureDoc: candidateBundle.files?.['agentguard-signature.json'] || null,
    artifacts: candidateBundle.files || {},
    expectedOrigin: candidateBundle.origin || null,
  });
  const candidateSnapshot = await createPinSnapshot({
    origin: candidateBundle.origin,
    networkUrl: candidateBundle.networkUrl,
    artifacts: candidateBundle.files || {},
    redirectTrace: cTrace,
  });

  const candidateMeta = {
    source: 'url',
    origin: candidateBundle.origin,
    networkUrl: candidateBundle.networkUrl,
    bundleDigest: candidateSnapshot.bundleDigest,
    score: cAudit.summary.score,
    grade: cAudit.summary.grade,
    counts: cAudit.summary.counts,
    ed25519Status: cSig.status,
    keyId: cSig.keyId,
    redirectedCrossOrigin: Boolean(candidateBundle.redirectedCrossOrigin || cTrace.some((h) => h.crossOrigin)),
    redirectTrace: cTrace,
  };

  const diff = diffPinSnapshot(baselineSnapshot, candidateSnapshot);

  const baselineSigStatus = baselineMeta.ed25519Status;
  const candidateSigStatus = candidateMeta.ed25519Status;
  const keyChanged = Boolean(
    baselineMeta.keyId && candidateMeta.keyId && baselineMeta.keyId !== candidateMeta.keyId
  );
  const regressed = Boolean(
    (baselineSigStatus === 'valid' && candidateSigStatus !== 'valid') ||
    isTamperedSignature(candidateSigStatus)
  );

  let sigSummary = `Candidate signature status: ${candidateSigStatus}.`;
  if (baselineSigStatus) {
    if (regressed) {
      sigSummary = `Signature regression: baseline was "${baselineSigStatus}", candidate is "${candidateSigStatus}".`;
    } else if (keyChanged) {
      sigSummary = `Signing key changed from ${baselineMeta.keyId} to ${candidateMeta.keyId}.`;
    } else {
      sigSummary = `Baseline "${baselineSigStatus}" vs candidate "${candidateSigStatus}".`;
    }
  }

  const signatureComparison = {
    baselineStatus: baselineSigStatus,
    candidateStatus: candidateSigStatus,
    baselineKeyId: baselineMeta.keyId,
    candidateKeyId: candidateMeta.keyId,
    keyChanged,
    regressed,
    summary: sigSummary,
  };

  let highestSeverity = diff.highestSeverity;
  if (regressed || isTamperedSignature(candidateSigStatus) || candidateMeta.redirectedCrossOrigin) {
    highestSeverity = maxSeverity(highestSeverity, 'critical');
  }

  return {
    ok: true,
    status: diff.status,
    highestSeverity,
    baseline: baselineMeta,
    candidate: candidateMeta,
    diff,
    signatureComparison,
  };
}
