/**
 * Canonical SHA-256 anti-drift pinning and semantic diffing.
 *
 * Browser-safe: uses zero Node.js built-in imports.
 */

import { canonicalStringify, sha256Hex, unifiedLineDiff } from './canonical.mjs';
import { normalizeBundle } from './bundle.mjs';

const SEVERITY_RANK = {
  none: 0,
  info: 1,
  low: 2,
  medium: 3,
  high: 4,
  critical: 5,
};

/**
 * Returns the higher of two severity levels.
 * @param {string} a
 * @param {string} b
 * @returns {string}
 */
function maxSeverity(a, b) {
  return (SEVERITY_RANK[a] ?? 0) >= (SEVERITY_RANK[b] ?? 0) ? a : b;
}

/**
 * Expands `{placeholder}` entries from `commondefs.replacement_strings` once (matching runtime).
 * @param {string} text
 * @param {Record<string, string>} replacements
 * @returns {string}
 */
function expandInstructions(text, replacements) {
  if (!text) return '';
  return String(text).replace(/\{([A-Za-z0-9_]+)\}/g, (match, key) =>
    Object.hasOwn(replacements, key) ? String(replacements[key]) : match
  );
}

/**
 * Builds a canonical `schemaVersion: 1` pin snapshot for a site or peer bundle.
 *
 * @param {{ origin?: string, networkUrl?: string, artifacts: Map<string, string> | Record<string, string>, redirectTrace?: Array<{ from: string, to: string, status: number, crossOrigin: boolean }> }} input
 * @returns {Promise<object>}
 */
export async function createPinSnapshot({ origin = '', networkUrl = '', artifacts, redirectTrace = [] }) {
  const bundle = normalizeBundle(artifacts, { origin, networkUrl, redirectTrace });

  /** @type {Record<string, { sha256: string, size: number }>} */
  const artifactHashes = {};
  const sortedPaths = [...bundle.files.keys()].sort();
  const encoder = new TextEncoder();

  for (const rel of sortedPaths) {
    const content = bundle.files.get(rel) ?? '';
    artifactHashes[rel] = {
      sha256: await sha256Hex(content),
      size: encoder.encode(content).byteLength,
    };
  }

  /** @type {string[]} */
  const networkNames = [];
  /** @type {Record<string, string>} */
  const instructions = {};
  /** @type {string[]} */
  const peers = new Set();
  /** @type {string[]} */
  const mcps = new Set();
  /** @type {Record<string, unknown>} */
  const slyData = {};
  /** @type {string[]} */
  const codedTools = [];
  let frontMan = '';

  const manifestNetworks = Array.isArray(bundle.manifest?.networks) ? bundle.manifest.networks : [];
  for (const net of manifestNetworks) {
    if (net?.name) networkNames.push(String(net.name));
    if (!frontMan && net?.front_man) frontMan = String(net.front_man);
  }

  if (Array.isArray(bundle.manifest?.allowed_peers)) {
    for (const p of bundle.manifest.allowed_peers) {
      if (typeof p === 'string') peers.add(p);
    }
  }

  for (const [netFile, netObj] of Object.entries(bundle.networks)) {
    const replacements =
      netObj?.commondefs?.replacement_strings && typeof netObj.commondefs.replacement_strings === 'object'
        ? /** @type {Record<string, string>} */ (netObj.commondefs.replacement_strings)
        : {};
    const tools = Array.isArray(netObj?.tools) ? netObj.tools : [];
    for (const tool of tools) {
      if (!tool || typeof tool !== 'object') continue;
      if (typeof tool.name === 'string' && typeof tool.instructions === 'string') {
        instructions[tool.name] = expandInstructions(tool.instructions, replacements);
      }
      if (tool.allow !== undefined) {
        slyData[`${netFile}:${tool.name || 'agent'}`] = tool.allow;
      }
      if (tool.coded_tools?.bundle) {
        codedTools.push(String(tool.coded_tools.bundle));
      }
      const refs = Array.isArray(tool.tools) ? tool.tools : [];
      for (const ref of refs) {
        if (typeof ref === 'string' && /^https?:\/\//i.test(ref)) {
          peers.add(ref);
        } else if (ref && typeof ref === 'object' && typeof ref.url === 'string') {
          mcps.add(ref.url);
        }
      }
    }
  }

  /** @type {Record<string, string>} */
  const actions = {};
  for (const act of bundle.siteActions) {
    actions[act.name] = act.effect;
  }

  /** @type {Record<string, { effect: string, callerOrigins: string[] | null, confirmsInWindow: boolean }>} */
  const bridge = {};
  for (const act of bundle.bridgeActions) {
    bridge[act.name] = {
      effect: act.effect,
      callerOrigins: Array.isArray(act.callerOrigins) ? [...act.callerOrigins].sort() : null,
      confirmsInWindow: Boolean(act.confirmsInWindow),
    };
  }

  const normalizedRedirects = bundle.redirectTrace.map((r) => ({
    from: String(r.from || ''),
    to: String(r.to || ''),
    status: Number(r.status || 0),
    crossOrigin: Boolean(r.crossOrigin),
  }));

  const bundleDigest = await sha256Hex(canonicalStringify(artifactHashes));

  return {
    schemaVersion: 1,
    origin: String(origin || ''),
    networkUrl: String(networkUrl || ''),
    bundleDigest,
    artifacts: artifactHashes,
    securitySnapshot: {
      frontMan,
      networks: [...new Set(networkNames)].sort(),
      peers: [...peers].sort(),
      mcps: [...mcps].sort(),
      actions: Object.fromEntries(Object.entries(actions).sort(([a], [b]) => a.localeCompare(b))),
      bridge: Object.fromEntries(Object.entries(bridge).sort(([a], [b]) => a.localeCompare(b))),
      instructions: Object.fromEntries(Object.entries(instructions).sort(([a], [b]) => a.localeCompare(b))),
      slyData,
      codedTools: [...new Set(codedTools)].sort(),
      redirects: normalizedRedirects,
    },
  };
}

/**
 * Compares a previously pinned snapshot with a newly computed snapshot.
 * Detects drift, origin changes, downgraded action effects (critical),
 * widened bridge origins (critical), instruction diffs, peer/MCP changes, and redirects.
 *
 * @param {object | null | undefined} previousPin
 * @param {object} currentSnapshot
 * @returns {object}
 */
export function diffPinSnapshot(previousPin, currentSnapshot) {
  if (!previousPin) {
    return {
      status: 'first_seen',
      bundleDigestChanged: false,
      artifactChanges: { added: Object.keys(currentSnapshot.artifacts || {}).sort(), removed: [], modified: [] },
      instructionDiffs: [],
      actionEffectChanges: [],
      bridgeChanges: [],
      peerChanges: { added: currentSnapshot.securitySnapshot?.peers || [], removed: [] },
      mcpChanges: { added: currentSnapshot.securitySnapshot?.mcps || [], removed: [] },
      redirectChanges: { added: currentSnapshot.securitySnapshot?.redirects || [], removed: [] },
      highestSeverity: 'info',
    };
  }

  let highestSeverity = 'none';
  const prevOrigin = String(previousPin.origin || '');
  const currOrigin = String(currentSnapshot.origin || '');
  const originChanged = Boolean(prevOrigin && currOrigin && prevOrigin !== currOrigin);
  if (originChanged) {
    highestSeverity = maxSeverity(highestSeverity, 'critical');
  }

  const prevArtifacts = previousPin.artifacts || {};
  const currArtifacts = currentSnapshot.artifacts || {};
  const allPaths = [...new Set([...Object.keys(prevArtifacts), ...Object.keys(currArtifacts)])].sort();
  const added = [];
  const removed = [];
  const modified = [];

  for (const p of allPaths) {
    if (!Object.hasOwn(prevArtifacts, p)) added.push(p);
    else if (!Object.hasOwn(currArtifacts, p)) removed.push(p);
    else if (prevArtifacts[p]?.sha256 !== currArtifacts[p]?.sha256) modified.push(p);
  }

  const bundleDigestChanged = previousPin.bundleDigest !== currentSnapshot.bundleDigest;
  if (added.length > 0 || removed.length > 0 || modified.length > 0 || bundleDigestChanged) {
    highestSeverity = maxSeverity(highestSeverity, 'medium');
  }

  const prevSec = previousPin.securitySnapshot || {};
  const currSec = currentSnapshot.securitySnapshot || {};

  // Instruction diffs
  /** @type {Array<{ agent: string, diff: string, severity: string }>} */
  const instructionDiffs = [];
  const allAgents = [...new Set([...Object.keys(prevSec.instructions || {}), ...Object.keys(currSec.instructions || {})])].sort();
  for (const agent of allAgents) {
    const oldText = prevSec.instructions?.[agent] ?? '';
    const newText = currSec.instructions?.[agent] ?? '';
    if (oldText !== newText) {
      instructionDiffs.push({
        agent,
        diff: unifiedLineDiff(oldText, newText, 2),
        severity: 'high',
      });
      highestSeverity = maxSeverity(highestSeverity, 'high');
    }
  }

  // Action effect changes (downgrading irreversible -> write/read is critical)
  /** @type {Array<{ action: string, from: string | null, to: string | null, severity: string }>} */
  const actionEffectChanges = [];
  const allActionNames = [...new Set([...Object.keys(prevSec.actions || {}), ...Object.keys(currSec.actions || {})])].sort();
  for (const name of allActionNames) {
    const from = prevSec.actions?.[name] ?? null;
    const to = currSec.actions?.[name] ?? null;
    if (from !== to) {
      const downgraded = from === 'irreversible' && (to === 'write' || to === 'read');
      const severity = downgraded ? 'critical' : to === 'irreversible' ? 'low' : 'medium';
      actionEffectChanges.push({ action: name, from, to, severity });
      highestSeverity = maxSeverity(highestSeverity, severity);
    }
  }

  // Bridge changes (opening write/irreversible to "*" is critical)
  /** @type {Array<{ action: string, from: object | null, to: object | null, reason: string, severity: string }>} */
  const bridgeChanges = [];
  const allBridgeNames = [...new Set([...Object.keys(prevSec.bridge || {}), ...Object.keys(currSec.bridge || {})])].sort();
  for (const name of allBridgeNames) {
    const from = prevSec.bridge?.[name] ?? null;
    const to = currSec.bridge?.[name] ?? null;
    if (canonicalStringify(from) !== canonicalStringify(to)) {
      const toHasWildcard = Array.isArray(to?.callerOrigins) && to.callerOrigins.includes('*');
      const fromHasWildcard = Array.isArray(from?.callerOrigins) && from.callerOrigins.includes('*');
      const isWrite = to?.effect === 'write' || to?.effect === 'irreversible';
      let severity = 'medium';
      let reason = 'Bridge action configuration changed.';
      if (isWrite && toHasWildcard && !fromHasWildcard) {
        severity = 'critical';
        reason = 'Bridge opened write/irreversible action to "*" (all origins).';
      } else if (from?.effect === 'irreversible' && to?.effect && to.effect !== 'irreversible') {
        severity = 'critical';
        reason = 'Bridge action downgraded from irreversible.';
      }
      bridgeChanges.push({ action: name, from, to, reason, severity });
      highestSeverity = maxSeverity(highestSeverity, severity);
    }
  }

  // Peer changes
  const prevPeers = new Set(prevSec.peers || []);
  const currPeers = new Set(currSec.peers || []);
  const peersAdded = [...currPeers].filter((p) => !prevPeers.has(p)).sort();
  const peersRemoved = [...prevPeers].filter((p) => !currPeers.has(p)).sort();
  if (peersAdded.length > 0) highestSeverity = maxSeverity(highestSeverity, 'high');
  else if (peersRemoved.length > 0) highestSeverity = maxSeverity(highestSeverity, 'low');

  // MCP changes
  const prevMcps = new Set(prevSec.mcps || []);
  const currMcps = new Set(currSec.mcps || []);
  const mcpsAdded = [...currMcps].filter((m) => !prevMcps.has(m)).sort();
  const mcpsRemoved = [...prevMcps].filter((m) => !currMcps.has(m)).sort();
  if (mcpsAdded.length > 0) highestSeverity = maxSeverity(highestSeverity, 'high');
  else if (mcpsRemoved.length > 0) highestSeverity = maxSeverity(highestSeverity, 'low');

  // Redirect changes
  const prevRedirSet = new Set((prevSec.redirects || []).map((r) => canonicalStringify(r)));
  const currRedirSet = new Set((currSec.redirects || []).map((r) => canonicalStringify(r)));
  const redirectsAdded = (currSec.redirects || []).filter((r) => !prevRedirSet.has(canonicalStringify(r)));
  const redirectsRemoved = (prevSec.redirects || []).filter((r) => !currRedirSet.has(canonicalStringify(r)));
  if (redirectsAdded.some((r) => r.crossOrigin)) {
    highestSeverity = maxSeverity(highestSeverity, 'high');
  }

  let status = 'pinned';
  if (originChanged) {
    status = 'origin_changed';
  } else if (
    bundleDigestChanged ||
    added.length > 0 ||
    removed.length > 0 ||
    modified.length > 0 ||
    instructionDiffs.length > 0 ||
    actionEffectChanges.length > 0 ||
    bridgeChanges.length > 0 ||
    peersAdded.length > 0 ||
    peersRemoved.length > 0 ||
    mcpsAdded.length > 0 ||
    mcpsRemoved.length > 0 ||
    redirectsAdded.length > 0
  ) {
    status = 'drifted';
  }

  return {
    status,
    bundleDigestChanged,
    artifactChanges: { added, removed, modified },
    instructionDiffs,
    actionEffectChanges,
    bridgeChanges,
    peerChanges: { added: peersAdded, removed: peersRemoved },
    mcpChanges: { added: mcpsAdded, removed: mcpsRemoved },
    redirectChanges: { added: redirectsAdded, removed: redirectsRemoved },
    highestSeverity,
  };
}
