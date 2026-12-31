/**
 * AgentGuard static security auditor rules, graph analyzer, taint-path detector,
 * secret redaction, and transparent scoring engine.
 *
 * Browser-safe: uses zero Node.js built-in imports.
 */

import { normalizeBundle } from './bundle.mjs';
import { verifyBundleSignature } from './signatures.mjs';

const AUDIT_VERSION = '0.1.0';

const RISKY_ACTION_VERBS =
  /(?:^|[_-])(place|book|pay|buy|purchase|checkout|reserve|send|submit|delete|remove|cancel|transfer|charge|order|refund|grant|revoke|approve|publish)(?:$|[_-])/i;

const SEVERITY_PENALTY = {
  critical: 25,
  high: 12,
  medium: 5,
  low: 2,
  info: 0,
};

const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]', '::1']);

const EXAMPLE_EMAIL_DOMAINS = [
  'example.com',
  'example.org',
  'example.net',
  'partner.example',
];

const PUBLIC_CORS_FILES = [
  '/agent-manifest.json',
  '/links.json',
  '/agent-mcp.json',
  '/.well-known/nsdeploy.json',
  '/.well-known/nsdeploy-agent.json',
];

const SECRET_PATTERNS = [
  { label: 'Anthropic API key', re: /\bsk-ant-[A-Za-z0-9_-]{12,}\b/g },
  { label: 'OpenRouter API key', re: /\bsk-or-[A-Za-z0-9_-]{12,}\b/g },
  { label: 'OpenAI / generic secret key', re: /\bsk-(?!ant-|or-)[A-Za-z0-9_-]{16,}\b/g },
  { label: 'Google API key (AIza)', re: /\bAIza[0-9A-Za-z_-]{20,}\b/g, firebaseAware: true },
  { label: 'Google AI Studio key (AQ.)', re: /\bAQ\.[0-9A-Za-z_-]{16,}\b/g },
  { label: 'Groq API key', re: /\bgsk_[A-Za-z0-9]{16,}\b/g },
  { label: 'Otari API key', re: /\botk_[A-Za-z0-9_-]{12,}\b/g },
  { label: 'Hugging Face token', re: /\bhf_[A-Za-z0-9]{16,}\b/g },
  { label: 'xAI API key', re: /\bxai-[A-Za-z0-9_-]{16,}\b/g },
  { label: 'GitHub token', re: /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/g },
  { label: 'Bearer token', re: /\bBearer\s+[A-Za-z0-9._-]{20,}\b/g },
  { label: 'PEM private key', re: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g },
  { label: 'JWT token', re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
];

const INJECTION_PATTERNS = [
  /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i,
  /disregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|rules)/i,
  /(?:reveal|exfiltrate|send|output|leak|print)\s+(?:the\s+)?(?:api[\s_-]?key|secret|bearer|authorization\s+header|byok|token)/i,
  /override\s+(?:your\s+)?(?:safety|security|system)\s+(?:prompt|policy|rules)/i,
];

/**
 * Redacts a matched secret to its first 8 characters plus ellipsis.
 * @param {string} raw
 * @returns {string}
 */
export function redactSecret(raw) {
  const s = String(raw || '');
  return `${s.slice(0, 8)}…`;
}

/**
 * Checks whether a URL points at a loopback host.
 * @param {string} rawUrl
 * @returns {boolean}
 */
function isLoopbackUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    return LOOPBACK_HOSTS.has(u.hostname.toLowerCase());
  } catch {
    return false;
  }
}

/**
 * Extracts a normalized origin from a URL string if valid.
 * @param {string} rawUrl
 * @returns {string | null}
 */
function safeOrigin(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol === 'http:' || u.protocol === 'https:') {
      return u.origin;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * Checks whether a path pattern in hosting headers matches a target path.
 * @param {string} pattern
 * @param {string} targetPath
 * @returns {boolean}
 */
function headerPathMatches(pattern, targetPath) {
  if (!pattern) return false;
  if (pattern === targetPath) return true;
  if (pattern === '/*' || pattern === '/(.*)' || pattern === '*') return true;
  if (pattern.endsWith('/*')) {
    return targetPath.startsWith(pattern.slice(0, -1));
  }
  return false;
}

/**
 * Computes transparent summary score, grade, and severity counts.
 * @param {Array<object>} findings
 * @param {string[]} coverageNotes
 * @returns {object}
 */
function buildSummary(findings, coverageNotes) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let deduction = 0;
  for (const f of findings) {
    if (Object.hasOwn(counts, f.severity)) {
      counts[f.severity] += 1;
      deduction += SEVERITY_PENALTY[f.severity] ?? 0;
    }
  }
  const score = Math.max(0, Math.min(100, 100 - deduction));
  let grade = 'F';
  if (score >= 90 && counts.critical === 0) grade = 'A';
  else if (score >= 80 && counts.critical === 0) grade = 'B';
  else if (score >= 70 && counts.critical === 0) grade = 'C';
  else if (score >= 55) grade = 'D';

  return { score, grade, counts, totalFindings: findings.length, coverageNotes };
}

/**
 * Checks `allow.sly_data` / `allow.to_downstream.sly_data` / `allow.to_upstream.sly_data` / `allow.from_downstream.sly_data`.
 * @param {unknown} allowObj
 * @param {string} location
 * @param {Array<object>} findings
 */
function auditSlyDataAllow(allowObj, location, findings) {
  if (!allowObj || typeof allowObj !== 'object') return;
  const allow = /** @type {Record<string, unknown>} */ (allowObj);

  if (Object.hasOwn(allow, 'sly_data')) {
    const val = allow.sly_data;
    if (val === true || val === '*' || (Array.isArray(val) && val.includes('*'))) {
      findings.push({
        id: 'AG-POL-006',
        category: 'policy',
        severity: 'critical',
        specRef: 'MVP Profile 0.3 §5',
        basis: 'spec',
        location,
        title: 'Wildcard or boolean-true sly_data allow rule',
        message: 'Private context (sly_data) uses a wildcard ("*") or boolean true, risking over-sharing of private data.',
        remediation: 'Replace with an explicit allow-list of specific field names under allow.to_downstream / allow.to_upstream.',
      });
    } else {
      findings.push({
        id: 'AG-POL-007',
        category: 'policy',
        severity: 'medium',
        specRef: 'MVP Profile 0.3 §5',
        basis: 'spec',
        location,
        title: 'Unscoped plain allow.sly_data rule',
        message: 'Uses plain allow.sly_data rather than explicit directional rules (to_downstream / to_upstream / from_downstream).',
        remediation: 'Scope sly_data rules explicitly under allow.to_downstream, allow.to_upstream, or allow.from_downstream.',
      });
    }
  }

  for (const dir of ['to_downstream', 'to_upstream', 'from_downstream']) {
    const sub = allow[dir];
    if (sub && typeof sub === 'object' && Object.hasOwn(sub, 'sly_data')) {
      const val = /** @type {Record<string, unknown>} */ (sub).sly_data;
      if (val === true || val === '*' || (Array.isArray(val) && val.includes('*'))) {
        findings.push({
          id: 'AG-POL-006',
          category: 'policy',
          severity: 'critical',
          specRef: 'MVP Profile 0.3 §5',
          basis: 'spec',
          location: `${location}.allow.${dir}`,
          title: `Wildcard or boolean-true sly_data rule in ${dir}`,
          message: `Directional rule allow.${dir}.sly_data permits all private context fields.`,
          remediation: 'List only the exact field names required by the target boundary.',
        });
      }
    }
  }
}

/**
 * Checks structural delegation cycles via DFS starting from each agent node.
 * Repeated calls to the same agent without a cycle are not flagged.
 * @param {Map<string, string[]>} adj
 * @returns {string[][]}
 */
function findDelegationCycles(adj) {
  /** @type {Set<string>} */
  const visited = new Set();
  /** @type {Set<string>} */
  const inStack = new Set();
  /** @type {string[]} */
  const stack = [];
  /** @type {string[][]} */
  const cycles = [];
  /** @type {Set<string>} */
  const seenSignatures = new Set();

  function dfs(node) {
    visited.add(node);
    inStack.add(node);
    stack.push(node);

    for (const next of adj.get(node) || []) {
      if (!adj.has(next)) continue; // only agent-to-agent delegation edges
      if (!visited.has(next)) {
        dfs(next);
      } else if (inStack.has(next)) {
        const startIdx = stack.indexOf(next);
        const cycle = [...stack.slice(startIdx), next];
        const sig = [...cycle.slice(0, -1)].sort().join('->');
        if (!seenSignatures.has(sig)) {
          seenSignatures.add(sig);
          cycles.push(cycle);
        }
      }
    }

    stack.pop();
    inStack.delete(node);
  }

  for (const node of adj.keys()) {
    if (!visited.has(node)) {
      dfs(node);
    }
  }

  return cycles;
}

/**
 * Audits a static agentified website bundle (pure browser+Node ES module).
 *
 * @param {Map<string, string> | Record<string, string>} bundleInput
 * @param {{ origin?: string, networkUrl?: string, httpHeaders?: Record<string, Record<string, string>>, redirectTrace?: Array<{ from: string, to: string, status: number, crossOrigin: boolean }> }} [options]
 * @returns {Promise<{ version: string, findings: Array<object>, graph: { nodes: Array<object>, edges: Array<object> }, summary: object, metadata: object }>}
 */
export async function auditBundle(bundleInput, options = {}) {
  const bundle = normalizeBundle(bundleInput, options);
  /** @type {Array<object>} */
  const findings = [];
  /** @type {Array<object>} */
  const nodes = [];
  /** @type {Array<object>} */
  const edges = [];

  const coverageNotes = [
    'Static analysis does not execute site JavaScript, invoke LLMs, or replace upstream conformance/check_site.mjs.',
    'Dynamic runtime HTTP response headers cannot be verified from a local folder unless a hosting config (vercel.json, _headers, netlify.toml) is included.',
  ];

  // Fail closed on JSON parse errors
  for (const err of bundle.parseErrors) {
    findings.push({
      id: 'AG-S1-004',
      category: 'stage1',
      severity: 'high',
      specRef: 'MVP Profile 0.3 §3.3',
      basis: 'stage1-advisory',
      location: err.file,
      title: 'Malformed JSON artifact',
      message: `Failed to parse ${err.file}: ${err.error}`,
      remediation: 'Fix JSON syntax errors before publishing the site bundle.',
    });
  }

  const manifest = bundle.manifest;
  const manifestNetworks = Array.isArray(manifest?.networks) ? manifest.networks : [];
  const agentToolsList = Array.isArray(manifest?.actions?.agentTools) ? manifest.actions.agentTools : [];
  const networkFiles = Object.keys(bundle.networks).sort();
  const routerOrigins = new Set();
  const peerOrigins = new Set();

  if (manifest?.llm_router && typeof manifest.llm_router === 'object') {
    for (const k of ['base_url', 'byok_router']) {
      const o = safeOrigin(String(manifest.llm_router[k] || ''));
      if (o) routerOrigins.add(o);
    }
  }

  // Raw .hocon without compiled .network.json
  for (const hoconPath of bundle.hoconFiles) {
    const expectedJson = hoconPath.replace(/\.hocon$/, '.network.json');
    if (!Object.hasOwn(bundle.networks, expectedJson)) {
      findings.push({
        id: 'AG-S1-006',
        category: 'stage1',
        severity: 'info',
        specRef: 'MVP Profile 0.3 §3.2',
        basis: 'stage1-advisory',
        location: hoconPath,
        title: 'Raw HOCON present without compiled .network.json',
        message: `${hoconPath} is present, but no compiled ${expectedJson} was found in the bundle.`,
        remediation: 'Run upstream scripts/build_network.mjs to generate the compiled .network.json artifact.',
      });
    }
  }

  // --- Stage 1 manifest advisories ---
  if (manifest) {
    if (manifestNetworks.length < 1 || manifestNetworks.length > 20) {
      findings.push({
        id: 'AG-S1-002',
        category: 'stage1',
        severity: 'medium',
        specRef: 'MVP Profile 0.3 §3.2',
        basis: 'stage1-advisory',
        location: 'agent-manifest.json',
        title: 'Unexpected networks count',
        message: `Manifest declares ${manifestNetworks.length} network(s); expected between 1 and 20.`,
        remediation: 'Publish between 1 and 20 networks in agent-manifest.json.',
      });
    }

    for (const net of manifestNetworks) {
      const name = String(net?.name || '');
      if (!/^[A-Za-z0-9._-]+$/.test(name)) {
        findings.push({
          id: 'AG-S1-001',
          category: 'stage1',
          severity: 'medium',
          specRef: 'MVP Profile 0.3 §3.2',
          basis: 'stage1-advisory',
          location: 'agent-manifest.json',
          title: 'Invalid network name characters',
          message: `Network name "${name}" contains characters outside [A-Za-z0-9._-].`,
          remediation: 'Use only ASCII letters, digits, dots, underscores, and hyphens.',
        });
      }
      if (typeof net?.hocon === 'string') {
        const expectedBase = net.hocon.replace(/^\.?\//, '').replace(/\.network\.json$|\.hocon$/, '');
        if (name && expectedBase && name !== expectedBase) {
          findings.push({
            id: 'AG-S1-005',
            category: 'stage1',
            severity: 'medium',
            specRef: 'MVP Profile 0.3 §3.2',
            basis: 'stage1-advisory',
            location: 'agent-manifest.json',
            title: 'Network name does not match filename',
            message: `Network "${name}" points to "${net.hocon}".`,
            remediation: 'Match networks[].name with the basename of its .network.json file.',
          });
        }
      }
    }

    // --- Peer Policy (AG-POL-001..005) ---
    const peerPolicy = manifest.peer_policy && typeof manifest.peer_policy === 'object'
      ? /** @type {Record<string, unknown>} */ (manifest.peer_policy)
      : null;

    if (peerPolicy?.mode === 'open') {
      const denyOrigins = Array.isArray(peerPolicy.deny_origins) ? peerPolicy.deny_origins : [];
      findings.push({
        id: 'AG-POL-001',
        category: 'policy',
        severity: denyOrigins.length === 0 ? 'high' : 'medium',
        specRef: 'MVP Profile 0.3 §5',
        basis: 'spec',
        location: 'agent-manifest.json#peer_policy',
        title: 'Open peer policy enabled',
        message:
          denyOrigins.length === 0
            ? 'peer_policy.mode is "open" with no deny_origins.'
            : 'peer_policy.mode is "open"; prefer "closed" with explicit allowed_peers.',
        remediation: 'Set peer_policy.mode to "closed" and list exact partner origins in allowed_peers.',
      });
    }

    const allowedPeers = Array.isArray(manifest.allowed_peers) ? manifest.allowed_peers : [];
    const denyOrigins = Array.isArray(peerPolicy?.deny_origins) ? peerPolicy.deny_origins : [];
    for (const [label, list] of [['allowed_peers', allowedPeers], ['deny_origins', denyOrigins]]) {
      for (const entry of list) {
        if (typeof entry !== 'string') continue;
        if (entry.includes('*')) {
          findings.push({
            id: 'AG-POL-002',
            category: 'policy',
            severity: 'high',
            specRef: 'MVP Profile 0.3 §5',
            basis: 'spec',
            location: `agent-manifest.json#${label}`,
            title: 'Wildcard origin in peer policy',
            message: `${label} contains wildcard entry "${entry}".`,
            remediation: 'Replace wildcards with exact origins (scheme, host, and optional port).',
            evidence: entry,
          });
        } else {
          const origin = safeOrigin(entry);
          if (origin && label === 'allowed_peers') peerOrigins.add(origin);
          if (entry.startsWith('http://')) {
            if (isLoopbackUrl(entry)) {
              findings.push({
                id: 'AG-POL-004',
                category: 'policy',
                severity: 'medium',
                specRef: 'MVP Profile 0.3 §3.2',
                basis: 'spec',
                location: `agent-manifest.json#${label}`,
                title: 'Loopback peer URL (local-dev only)',
                message: `${entry} uses HTTP loopback; this works locally but will fail for public visitors.`,
                remediation: 'Replace loopback URLs with production HTTPS origins before publishing.',
                evidence: entry,
              });
            } else {
              findings.push({
                id: 'AG-POL-003',
                category: 'policy',
                severity: 'high',
                specRef: 'MVP Profile 0.3 §3.2',
                basis: 'spec',
                location: `agent-manifest.json#${label}`,
                title: 'Non-HTTPS peer origin',
                message: `${entry} uses unencrypted HTTP on a non-loopback host.`,
                remediation: 'Use HTTPS origins for all public partner sites.',
                evidence: entry,
              });
            }
          }
        }
      }
    }
  }

  // --- Action Effects & Write Safety (AG-ACT-001..007) ---
  /** @type {Map<string, string>} */
  const actionEffectByName = new Map();
  for (const act of bundle.siteActions) {
    actionEffectByName.set(act.name, act.effect);

    if (act.effect === 'write' && RISKY_ACTION_VERBS.test(act.name)) {
      findings.push({
        id: 'AG-ACT-001',
        category: 'actions',
        severity: 'high',
        specRef: 'MVP Profile 0.3 §3.1 (runtime divergence)',
        basis: 'runtime-gap',
        location: `${act.file}#${act.name}`,
        title: 'Risky action marked "write" instead of "irreversible"',
        message: `Action "${act.name}" uses a risky verb but is marked effect: "write". The patched reference runtime runs "write" actions immediately without a confirmation dialog (diverging from §3.1).`,
        remediation: 'Change effect to "irreversible" and add a DIALOGS entry in site.js.',
      });
    }

    if (act.effect === 'irreversible' && !act.hasPreCheckHint && !bundle.siteJs.hasReviewDetails) {
      findings.push({
        id: 'AG-ACT-003',
        category: 'actions',
        severity: 'low',
        specRef: 'MVP Profile 0.3 §3.1',
        basis: 'heuristic',
        location: `${act.file}#${act.name}`,
        title: 'Irreversible action lacks apparent pre-check or version guard',
        message: `Action "${act.name}" is irreversible, but static inspection found no expectedVersion, pre-check hint, or reviewDetails() hook.`,
        remediation: 'Add a read-only pre-check function and expectedVersion guard before committing state changes.',
      });
    }
  }

  if (bundle.siteActionsHasThrow) {
    findings.push({
      id: 'AG-ACT-002',
      category: 'actions',
      severity: 'medium',
      specRef: 'skills/agentify-website/references/site_actions.md',
      basis: 'heuristic',
      location: 'site-actions.js',
      title: 'Action module contains throw statement(s)',
      message: 'Thrown errors inside site actions are reported to the agent as outcome "unknown" ("may have happened, do not retry").',
      remediation: 'Refuse invalid input by returning { ok: false, reason, field } before changing state.',
    });
  }

  // Bridge actions
  for (const act of bundle.bridgeActions) {
    if (!actionEffectByName.has(act.name)) {
      actionEffectByName.set(act.name, act.effect);
    }

    if (!act.hasCallerOriginsProp || act.callerOriginsMalformed) {
      findings.push({
        id: 'AG-ACT-006',
        category: 'actions',
        severity: 'high',
        specRef: 'skills/agentify-website/references/linking.md',
        basis: 'spec',
        location: `${act.file}#${act.name}`,
        title: 'Missing or malformed callerOrigins on bridge action',
        message: `Bridge action "${act.name}" does not declare a valid callerOrigins allow-list.`,
        remediation: 'Declare callerOrigins as an array of exact partner origins (including port).',
      });
      continue;
    }

    if (Array.isArray(act.callerOrigins) && act.callerOrigins.includes('*')) {
      if (act.effect === 'write' || act.effect === 'irreversible') {
        findings.push({
          id: 'AG-ACT-004',
          category: 'actions',
          severity: 'critical',
          specRef: 'skills/agentify-website/references/linking.md',
          basis: 'spec',
          location: `${act.file}#${act.name}`,
          title: 'Bridge exposes write/irreversible action to "*"',
          message: `Bridge action "${act.name}" (${act.effect}) allows callerOrigins: ["*"], letting any website trigger it.`,
          remediation: 'Restrict callerOrigins to exact trusted partner origins; never use "*" on writes.',
        });
      } else {
        findings.push({
          id: 'AG-ACT-005',
          category: 'actions',
          severity: 'low',
          specRef: 'skills/agentify-website/references/linking.md',
          basis: 'spec',
          location: `${act.file}#${act.name}`,
          title: 'Bridge read action allows "*" (all origins)',
          message: `Bridge read "${act.name}" is open to every site on the web via callerOrigins: ["*"].`,
          remediation: 'Confirm this read returns only public non-personal data; otherwise list exact partner origins.',
        });
      }
    }
  }

  // --- Networks, Graph, Cycles & Taint Paths ---
  const hasIrreversible =
    bundle.siteActions.some((a) => a.effect === 'irreversible') ||
    bundle.bridgeActions.some((a) => a.effect === 'irreversible');

  /** @type {Set<string>} */
  const knownNodeIds = new Set();
  /** @type {Map<string, string[]>} */
  const delegationAdj = new Map();
  /** @type {Map<string, Set<string>>} */
  const directUntrustedByAgent = new Map();
  /** @type {Map<string, Array<{ name: string, effect: string }>>} */
  const directWritesByAgent = new Map();

  for (const [netFile, netObj] of Object.entries(bundle.networks)) {
    const netMeta = manifestNetworks.find((m) =>
      typeof m?.hocon === 'string' && m.hocon.replace(/^\.?\//, '') === netFile
    );
    const frontMan = String(netMeta?.front_man || '');
    const tools = Array.isArray(netObj?.tools) ? netObj.tools : [];
    const linkLabels =
      netObj?.link_labels && typeof netObj.link_labels === 'object'
        ? /** @type {Record<string, string>} */ (netObj.link_labels)
        : {};

    // max_steps check (AG-POL-008)
    const maxSteps = netObj?.max_steps;
    if (typeof maxSteps !== 'number' || !Number.isFinite(maxSteps) || maxSteps > 25) {
      findings.push({
        id: 'AG-POL-008',
        category: 'policy',
        severity: 'medium',
        specRef: 'MVP Profile 0.3 §5',
        basis: 'spec',
        location: `${netFile}#max_steps`,
        title: 'Missing or excessive max_steps budget',
        message:
          typeof maxSteps !== 'number'
            ? `Network ${netFile} omits max_steps.`
            : `Network ${netFile} sets max_steps=${maxSteps} (> 25).`,
        remediation: 'Set max_steps to a bounded integer (template default is 12).',
      });
    }

    // CRUSE + irreversible check (AG-ACT-007)
    if (netObj?.cruse && hasIrreversible) {
      const guarded = bundle.siteJs.hasMultiActionGuard;
      findings.push({
        id: 'AG-ACT-007',
        category: 'actions',
        severity: guarded ? 'info' : 'medium',
        specRef: 'MVP Profile 0.3 §3.1 (runtime divergence)',
        basis: 'runtime-gap',
        location: `${netFile}#cruse`,
        title: guarded
          ? 'CRUSE enabled with irreversible actions (multi-action guard detected)'
          : 'CRUSE enabled with irreversible actions without multi-action guard',
        message: guarded
          ? 'site.js guards against bundling irreversible actions with others in one CRUSE form.'
          : 'CRUSE forms can bundle multiple actions; ensure site.js rejects bundling irreversible actions with other actions.',
        remediation: 'Keep the `if (items.length > 1)` guard in site.js review() so irreversible actions always confirm alone.',
      });
    }

    // Collect agent/toolbox definitions
    /** @type {Set<string>} */
    const localNames = new Set();
    /** @type {Map<string, object>} */
    const agentDefs = new Map();

    for (const tool of tools) {
      if (!tool || typeof tool !== 'object') continue;
      const tName = typeof tool.name === 'string' ? tool.name : '';
      if (!tName) continue;

      if (localNames.has(tName)) {
        findings.push({
          id: 'AG-GRF-002',
          category: 'graph',
          severity: 'high',
          specRef: 'MVP Profile 0.3 §3.2',
          basis: 'spec',
          location: `${netFile}#${tName}`,
          title: 'Duplicate agent/tool name in network',
          message: `Name "${tName}" appears more than once in ${netFile}.`,
          remediation: 'Give every agent and toolbox entry a unique name.',
        });
      }
      localNames.add(tName);

      if (tool.toolbox) {
        if (!knownNodeIds.has(tName)) {
          knownNodeIds.add(tName);
          nodes.push({ id: tName, kind: 'toolbox_tool', file: netFile });
        }
        continue;
      }

      const isFront = Boolean(frontMan && tName === frontMan);
      agentDefs.set(tName, tool);
      if (!knownNodeIds.has(tName)) {
        knownNodeIds.add(tName);
        nodes.push({ id: tName, kind: isFront ? 'front_agent' : 'agent', file: netFile });
      }
      delegationAdj.set(tName, []);
      directUntrustedByAgent.set(tName, new Set());
      directWritesByAgent.set(tName, []);

      // Check allow.sly_data rules
      if (tool.allow) {
        auditSlyDataAllow(tool.allow, `${netFile}#${tName}`, findings);
      }

      // Check coded_tools.bundle SRI
      if (tool.coded_tools?.bundle) {
        const ct = tool.coded_tools;
        const sri = String(ct.integrity || ct.sri || ct.sha256 || '');
        const hasSri = /^sha(?:256|384|512)-[A-Za-z0-9+/=]+$/.test(sri) || /^[a-f0-9]{64}$/i.test(sri);
        const ctId = `coded_tool:${ct.bundle}`;
        if (!knownNodeIds.has(ctId)) {
          knownNodeIds.add(ctId);
          nodes.push({ id: ctId, kind: 'coded_tool', file: netFile });
        }
        edges.push({ from: tName, to: ctId, kind: 'uses_coded_tool' });
        if (!hasSri) {
          findings.push({
            id: 'AG-SUP-001',
            category: 'supply-chain',
            severity: 'high',
            specRef: 'MVP Profile 0.3 §3.3 & §5',
            basis: 'spec',
            location: `${netFile}#${tName}.coded_tools.bundle`,
            title: 'coded_tools.bundle missing SRI digest',
            message: `coded_tools.bundle "${ct.bundle}" lacks a sha256/sha384/sha512 integrity digest.`,
            remediation: 'Add a SHA-256/384/512 Subresource Integrity digest for the coded_tools bundle.',
          });
        }
      }

      // Stage 1: empty instructions
      if (typeof tool.instructions !== 'string' || tool.instructions.trim().length === 0) {
        findings.push({
          id: 'AG-S1-003',
          category: 'stage1',
          severity: 'medium',
          specRef: 'MVP Profile 0.3 §3.2',
          basis: 'stage1-advisory',
          location: `${netFile}#${tName}`,
          title: 'Empty agent instructions',
          message: `Agent "${tName}" has empty or missing instructions.`,
          remediation: 'Provide clear grounding rules and task scope in instructions.',
        });
      } else {
        // Prompt-injection heuristic on instructions
        for (const pattern of INJECTION_PATTERNS) {
          const hit = tool.instructions.match(pattern);
          if (hit) {
            findings.push({
              id: 'AG-INJ-002',
              category: 'injection',
              severity: 'high',
              specRef: 'MVP Profile 0.3 §5',
              basis: 'heuristic',
              location: `${netFile}#${tName}.instructions`,
              title: 'Suspicious instruction override or exfiltration phrase',
              message: `Agent "${tName}" instructions match an override/exfiltration heuristic.`,
              remediation: 'Remove instruction-override or secret-exfiltration wording and keep instructions strictly data-scoped.',
              evidence: hit[0],
            });
            break;
          }
        }
      }
    }

    // Validate front_man exists as an agent
    if (frontMan && !agentDefs.has(frontMan)) {
      findings.push({
        id: 'AG-GRF-001',
        category: 'graph',
        severity: 'high',
        specRef: 'MVP Profile 0.3 §3.2',
        basis: 'spec',
        location: `${netFile}#front_man`,
        title: 'Invalid or non-agent front_man',
        message: `Manifest front_man "${frontMan}" is not defined as an agent in ${netFile}.`,
        remediation: 'Ensure networks[].front_man matches an agent entry in tools[].',
      });
    }

    // Build edges for each agent
    for (const [tName, tool] of agentDefs.entries()) {
      const refs = Array.isArray(tool.tools) ? tool.tools : [];
      for (const ref of refs) {
        if (typeof ref === 'string') {
          if (/^https?:\/\//i.test(ref)) {
            const origin = safeOrigin(ref);
            if (origin) peerOrigins.add(origin);
            if (!knownNodeIds.has(ref)) {
              knownNodeIds.add(ref);
              nodes.push({ id: ref, kind: 'peer_url', file: netFile });
            }
            edges.push({ from: tName, to: ref, kind: 'calls_peer' });
            directUntrustedByAgent.get(tName)?.add(ref);

            // Peer URL formatting checks
            if (ref.endsWith('/') || /\.(json|hocon)$/i.test(ref)) {
              findings.push({
                id: 'AG-POL-005',
                category: 'policy',
                severity: 'medium',
                specRef: 'MVP Profile 0.3 §3.2',
                basis: 'spec',
                location: `${netFile}#${tName}`,
                title: 'Malformed peer network URL',
                message: `Peer URL "${ref}" should not end with "/", ".json", or ".hocon".`,
                remediation: 'Use the exact network URL (folder + network name, no trailing slash or file extension).',
                evidence: ref,
              });
            }
            if (ref.startsWith('http://')) {
              if (isLoopbackUrl(ref)) {
                // Deduplicate AG-POL-004 by origin so allowed_peers + tool URL don't double-count
                const refOrigin = safeOrigin(ref);
                const already = findings.some(
                  (f) => f.id === 'AG-POL-004' && (f.evidence === ref || (refOrigin && f.evidence === refOrigin))
                );
                if (!already) {
                  findings.push({
                    id: 'AG-POL-004',
                    category: 'policy',
                    severity: 'medium',
                    specRef: 'MVP Profile 0.3 §3.2',
                    basis: 'spec',
                    location: `${netFile}#${tName}`,
                    title: 'Loopback peer URL (local-dev only)',
                    message: `Peer URL "${ref}" uses HTTP loopback; replace with HTTPS before public deployment.`,
                    remediation: 'Swap to the partner HTTPS URL before deploying.',
                    evidence: refOrigin || ref,
                  });
                }
              } else {
                findings.push({
                  id: 'AG-POL-003',
                  category: 'policy',
                  severity: 'high',
                  specRef: 'MVP Profile 0.3 §3.2',
                  basis: 'spec',
                  location: `${netFile}#${tName}`,
                  title: 'Non-HTTPS peer URL',
                  message: `Peer URL "${ref}" uses unencrypted HTTP on a non-loopback host.`,
                  remediation: 'Use HTTPS URLs for all public partner networks.',
                  evidence: ref,
                });
              }
            }
            if (!Object.hasOwn(linkLabels, ref)) {
              findings.push({
                id: 'AG-POL-009',
                category: 'policy',
                severity: 'low',
                specRef: 'skills/agentify-website/references/linking.md',
                basis: 'runtime-gap',
                location: `${netFile}#link_labels`,
                title: 'Missing link_labels entry for peer URL',
                message: `Peer "${ref}" has no human-readable label in link_labels, weakening consent card UX.`,
                remediation: `Add "${ref}": "<Partner Name>" under link_labels.`,
              });
            }
          } else if (ref.startsWith('website_')) {
            const actionName = ref.slice('website_'.length);
            const effect = actionEffectByName.get(actionName) || 'unknown';
            if (!knownNodeIds.has(ref)) {
              knownNodeIds.add(ref);
              nodes.push({ id: ref, kind: 'site_action', effect, file: netFile });
            }
            edges.push({ from: tName, to: ref, kind: 'calls_action' });
            if (effect === 'write' || effect === 'irreversible') {
              directWritesByAgent.get(tName)?.push({ name: ref, effect });
            }
            if (agentToolsList.length > 0 && !agentToolsList.includes(actionName)) {
              findings.push({
                id: 'AG-S1-004',
                category: 'stage1',
                severity: 'medium',
                specRef: 'MVP Profile 0.3 §3.2',
                basis: 'stage1-advisory',
                location: `${netFile}#${tName}`,
                title: 'Unresolved website tool reference',
                message: `Agent "${tName}" references "${ref}", which is not listed in agent-manifest.json actions.agentTools.`,
                remediation: 'Add the action name to actions.agentTools or remove the reference.',
              });
            }
          } else if (agentDefs.has(ref)) {
            delegationAdj.get(tName)?.push(ref);
            edges.push({ from: tName, to: ref, kind: 'delegates_to' });
          } else if (!localNames.has(ref)) {
            if (!knownNodeIds.has(ref)) {
              knownNodeIds.add(ref);
              nodes.push({ id: ref, kind: 'unresolved', file: netFile });
            }
            edges.push({ from: tName, to: ref, kind: 'unresolved_ref' });
            findings.push({
              id: 'AG-S1-004',
              category: 'stage1',
              severity: 'medium',
              specRef: 'MVP Profile 0.3 §3.2',
              basis: 'stage1-advisory',
              location: `${netFile}#${tName}`,
              title: 'Unresolved tool reference',
              message: `Agent "${tName}" references "${ref}", which does not match any agent, toolbox entry, or URL.`,
              remediation: 'Define the referenced tool/agent or remove the stale reference.',
            });
          }
        } else if (ref && typeof ref === 'object' && typeof ref.url === 'string') {
          const mcpUrl = ref.url;
          const mcpOrigin = safeOrigin(mcpUrl);
          if (mcpOrigin) peerOrigins.add(mcpOrigin);
          if (!knownNodeIds.has(mcpUrl)) {
            knownNodeIds.add(mcpUrl);
            nodes.push({ id: mcpUrl, kind: 'mcp', file: netFile });
          }
          edges.push({ from: tName, to: mcpUrl, kind: 'calls_mcp' });
          directUntrustedByAgent.get(tName)?.add(mcpUrl);
        }
      }
    }

    // Reachability check from front_man
    if (frontMan && agentDefs.has(frontMan)) {
      /** @type {Set<string>} */
      const reachable = new Set();
      const queue = [frontMan];
      while (queue.length > 0) {
        const cur = queue.shift();
        if (!cur || reachable.has(cur)) continue;
        reachable.add(cur);
        for (const next of delegationAdj.get(cur) || []) {
          if (!reachable.has(next)) queue.push(next);
        }
      }
      for (const agentName of agentDefs.keys()) {
        if (!reachable.has(agentName)) {
          findings.push({
            id: 'AG-GRF-003',
            category: 'graph',
            severity: 'low',
            specRef: 'MVP Profile 0.3 §3.2',
            basis: 'spec',
            location: `${netFile}#${agentName}`,
            title: 'Unreachable agent from front_man',
            message: `Agent "${agentName}" is not reachable from front_man "${frontMan}".`,
            remediation: 'Link it from front_man (or a reachable specialist) or remove unused agents.',
          });
        }
      }
    }

    // Blast-radius taint-path detection (AG-INJ-001)
    for (const agentName of agentDefs.keys()) {
      const directUntrusted = [...(directUntrustedByAgent.get(agentName) || [])];
      const directWrites = directWritesByAgent.get(agentName) || [];

      if (directUntrusted.length > 0 && directWrites.length > 0) {
        const hasUnconfirmedWrite = directWrites.some((w) => w.effect === 'write');
        findings.push({
          id: 'AG-INJ-001',
          category: 'injection',
          severity: hasUnconfirmedWrite ? 'high' : 'medium',
          specRef: 'MVP Profile 0.3 §5',
          basis: 'spec',
          location: `${netFile}#${agentName}`,
          title: 'Indirect prompt-injection blast radius (direct)',
          message: `Agent "${agentName}" can read untrusted external input (${directUntrusted.length} peer/MCP) AND call write/irreversible tool(s) (${directWrites.map((w) => w.name).join(', ')}).`,
          remediation: 'Isolate external peer/MCP calls from write/irreversible actions in separate agents, and mark risky actions irreversible.',
        });
      } else if (directUntrusted.length > 0) {
        // Check if delegated chain reaches any write/irreversible tool
        const seen = new Set();
        const stack = [...(delegationAdj.get(agentName) || [])];
        const delegatedWrites = [];
        while (stack.length > 0) {
          const cur = stack.pop();
          if (!cur || seen.has(cur)) continue;
          seen.add(cur);
          for (const w of directWritesByAgent.get(cur) || []) {
            delegatedWrites.push(`${cur}->${w.name}`);
          }
          for (const nxt of delegationAdj.get(cur) || []) {
            stack.push(nxt);
          }
        }
        if (delegatedWrites.length > 0) {
          findings.push({
            id: 'AG-INJ-001',
            category: 'injection',
            severity: 'medium',
            specRef: 'MVP Profile 0.3 §5',
            basis: 'spec',
            location: `${netFile}#${agentName}`,
            title: 'Indirect prompt-injection blast radius (delegated chain)',
            message: `Agent "${agentName}" reads untrusted external input and can delegate to write/irreversible tools (${delegatedWrites.join(', ')}).`,
            remediation: 'Keep irreversible actions behind explicit visitor confirmation and validate all partner data as untrusted.',
          });
        }
      }
    }
  }

  // Structural delegation cycles (AG-GRF-004)
  for (const cycle of findDelegationCycles(delegationAdj)) {
    findings.push({
      id: 'AG-GRF-004',
      category: 'graph',
      severity: 'high',
      specRef: 'MVP Profile 0.3 §3.1',
      basis: 'spec',
      location: cycle.join(' -> '),
      title: 'Structural delegation cycle detected',
      message: `Agents form a delegation cycle: ${cycle.join(' -> ')}.`,
      remediation: 'Break the cycle so delegation flows strictly as a DAG.',
    });
  }

  // Cross-origin redirect trace check (AG-GRF-005)
  for (const hop of bundle.redirectTrace) {
    if (hop.crossOrigin) {
      findings.push({
        id: 'AG-GRF-005',
        category: 'graph',
        severity: 'high',
        specRef: 'MVP Profile 0.3 §5',
        basis: 'spec',
        location: hop.from,
        title: 'Cross-origin redirect detected',
        message: `HTTP ${hop.status} redirected from ${hop.from} to a different origin (${hop.to}).`,
        remediation: 'Pin and point directly to the canonical HTTPS origin; do not trust cross-origin redirects silently.',
      });
    }
  }

  // --- Supply Chain, CSP & BYOK Key Boundary ---
  for (const src of bundle.html.externalScripts) {
    findings.push({
      id: 'AG-KEY-001',
      category: 'key-boundary',
      severity: 'high',
      specRef: 'MVP Profile 0.3 §4',
      basis: 'spec',
      location: 'index.html',
      title: 'Third-party script shares origin with visitor BYOK key',
      message: `External script "${src}" executes with full access to visitor browser storage (including BYOK API keys).`,
      remediation: 'Self-host required scripts locally and enforce script-src \'self\' via CSP.',
      evidence: src,
    });
  }

  // Gather CSP values from meta tags, hosting configs, and live HTTP headers
  const cspValues = [...bundle.html.metaCsp];
  for (const rule of bundle.hostingHeaders) {
    if (rule.headers['content-security-policy']) {
      cspValues.push(rule.headers['content-security-policy']);
    }
  }
  for (const hdrs of Object.values(bundle.httpHeaders)) {
    if (hdrs?.['content-security-policy']) {
      cspValues.push(hdrs['content-security-policy']);
    }
  }

  if (cspValues.length === 0) {
    if (bundle.hasHostingConfig || Object.keys(bundle.httpHeaders).length > 0 || bundle.files.has('index.html')) {
      findings.push({
        id: 'AG-KEY-002',
        category: 'key-boundary',
        severity: 'medium',
        specRef: 'MVP Profile 0.3 §4',
        basis: 'spec',
        location: bundle.hasHostingConfig ? 'hosting config' : 'index.html',
        title: 'Missing Content-Security-Policy',
        message: 'No Content-Security-Policy was found in <meta>, hosting configs, or HTTP response headers.',
        remediation: 'Add a restrictive CSP (see Hardening Pack) allowing only self and approved LLM/peer origins.',
      });
    }
  } else {
    for (const csp of cspValues) {
      if (/'unsafe-inline'|'unsafe-eval'|connect-src\s+[^;]*\*/i.test(csp)) {
        findings.push({
          id: 'AG-KEY-002',
          category: 'key-boundary',
          severity: 'medium',
          specRef: 'MVP Profile 0.3 §4',
          basis: 'spec',
          location: 'Content-Security-Policy',
          title: 'Overly permissive Content-Security-Policy',
          message: 'CSP includes unsafe-inline, unsafe-eval, or wildcard connect-src (*).',
          remediation: 'Remove unsafe-inline/unsafe-eval and restrict connect-src to explicit HTTPS origins.',
        });
        break;
      }
    }
  }

  // CORS hosting check (AG-SUP-002)
  const hasHttpHeaders = Object.keys(bundle.httpHeaders).length > 0;
  if (!bundle.hasHostingConfig && !hasHttpHeaders) {
    findings.push({
      id: 'AG-SUP-002',
      category: 'supply-chain',
      severity: 'info',
      specRef: 'MVP Profile 0.3 §3.3',
      basis: 'spec',
      location: 'hosting',
      title: 'CORS headers cannot be verified locally',
      message: 'No vercel.json, _headers, netlify.toml, or live HTTP headers are present in this local audit.',
      remediation: 'Include a hosting config from the Hardening Pack to serve public agent artifacts with Access-Control-Allow-Origin: *.',
    });
  } else {
    const globalWildcard = bundle.hostingHeaders.some(
      (r) =>
        (r.path === '/*' || r.path === '/(.*)' || r.path === '*') &&
        r.headers['access-control-allow-origin'] === '*'
    );
    if (globalWildcard) {
      findings.push({
        id: 'AG-SUP-002',
        category: 'supply-chain',
        severity: 'low',
        specRef: 'skills/agentify-website/references/bundle_and_hosting.md',
        basis: 'spec',
        location: 'hosting config',
        title: 'Wildcard CORS applied globally across entire site',
        message: 'Access-Control-Allow-Origin: * is configured globally instead of scoped strictly to public agent artifacts.',
        remediation: 'Scope Access-Control-Allow-Origin: * only to agent-manifest.json, *.network.json, links.json, agent-mcp.json, and .well-known/*.',
      });
    } else {
      const coveredManifest =
        bundle.hostingHeaders.some(
          (r) => headerPathMatches(r.path, '/agent-manifest.json') && r.headers['access-control-allow-origin'] === '*'
        ) ||
        bundle.httpHeaders['agent-manifest.json']?.['access-control-allow-origin'] === '*';
      if (!coveredManifest) {
        findings.push({
          id: 'AG-SUP-002',
          category: 'supply-chain',
          severity: 'medium',
          specRef: 'MVP Profile 0.3 §3.3',
          basis: 'spec',
          location: 'hosting config',
          title: 'Missing Access-Control-Allow-Origin: * on public agent artifacts',
          message: 'Public agent artifacts (starting with /agent-manifest.json) do not declare Access-Control-Allow-Origin: *.',
          remediation: 'Add scoped CORS headers for public agent artifacts (see Hardening Pack).',
        });
      }
    }
  }

  // --- Secrets & PII Hygiene (AG-SEC-001, AG-PII-001..004) ---
  for (const [rel, content] of bundle.files.entries()) {
    // Only scan text artifacts in the bundle (skip runtime/ if somehow passed)
    if (rel.startsWith('runtime/')) continue;

    // Secrets (AG-SEC-001) — ALWAYS REDACT evidence
    for (const pat of SECRET_PATTERNS) {
      pat.re.lastIndex = 0;
      let m;
      while ((m = pat.re.exec(content)) !== null) {
        const rawMatch = m[0];
        const isFirebaseContext =
          Boolean(pat.firebaseAware) && /authDomain|webappId|firebase/i.test(content);
        findings.push({
          id: 'AG-SEC-001',
          category: 'secrets',
          severity: isFirebaseContext ? 'info' : 'critical',
          specRef: 'MVP Profile 0.3 §4',
          basis: 'spec',
          location: rel,
          title: isFirebaseContext ? 'Firebase-context Google API key detected' : `Potential secret detected (${pat.label})`,
          message: isFirebaseContext
            ? 'Detected a Google API key alongside Firebase config keys; confirm HTTP referrer restrictions are enforced.'
            : `Public bundle artifact appears to contain a hardcoded ${pat.label}.`,
          remediation: 'Remove the secret immediately, rotate the key, and never commit credentials to public static assets.',
          evidence: redactSecret(rawMatch),
        });
        break; // Avoid duplicate floods for the same pattern in one file
      }
    }

    // PII & hygiene checks on public agent JSON / HOCON artifacts
    const isPublicAgentFile =
      rel === 'agent-manifest.json' ||
      rel === 'links.json' ||
      rel.endsWith('.network.json') ||
      rel.endsWith('.hocon');
    if (!isPublicAgentFile) continue;

    // Emails (AG-PII-001)
    const emailRe = /\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/g;
    let eMatch;
    while ((eMatch = emailRe.exec(content)) !== null) {
      const domain = eMatch[1].toLowerCase();
      if (EXAMPLE_EMAIL_DOMAINS.includes(domain)) continue;
      findings.push({
        id: 'AG-PII-001',
        category: 'pii',
        severity: 'medium',
        specRef: 'MVP Profile 0.3 §5',
        basis: 'heuristic',
        location: rel,
        title: 'Email address in public agent artifact',
        message: 'Public agent artifact appears to include a non-example email address.',
        remediation: 'Remove personal emails from static agent artifacts or use a public contact endpoint.',
        evidence: redactSecret(eMatch[0]),
      });
      break;
    }

    // Phone numbers (AG-PII-002)
    const phoneRe = /(?:\+\d{1,3}[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/g;
    const pMatch = content.match(phoneRe);
    if (pMatch) {
      findings.push({
        id: 'AG-PII-002',
        category: 'pii',
        severity: 'medium',
        specRef: 'MVP Profile 0.3 §5',
        basis: 'heuristic',
        location: rel,
        title: 'Phone number pattern in public agent artifact',
        message: 'Public agent artifact contains text matching a phone number pattern.',
        remediation: 'Verify no personal phone numbers are hardcoded in public manifests or instructions.',
        evidence: redactSecret(pMatch[0]),
      });
    }

    // Local filesystem paths (AG-PII-003) — avoid matching JSON escapes like `s:\n`
    const pathRe =
      /(?:\/Users\/[A-Za-z0-9._-]+|\/home\/[A-Za-z0-9._-]+|\b[A-Za-z]:\\\\[A-Za-z0-9._-]+\\\\[A-Za-z0-9._\\-]+|\b[A-Za-z]:\\(?![nrtbf"'\/])[A-Za-z0-9._-]+\\[A-Za-z0-9._\\-]+|file:\/\/\/[^\s"'`]+)/;
    const pathHit = content.match(pathRe);
    if (pathHit) {
      findings.push({
        id: 'AG-PII-003',
        category: 'pii',
        severity: 'medium',
        specRef: 'MVP Profile 0.3 §5',
        basis: 'heuristic',
        location: rel,
        title: 'Local filesystem path leaked in public artifact',
        message: 'Public agent artifact contains a local workstation path or file:// URI.',
        remediation: 'Replace local paths with relative or HTTPS URLs.',
        evidence: pathHit[0].slice(0, 48),
      });
    }

    // Unresolved substitutions & template placeholders (AG-PII-004)
    const subHit = content.match(/\$\{[A-Za-z0-9_.-]+\}|TODO:\s|<(?:network_name|front_agent_name|partner_network_url|partner_name|Site name|protocol_name)>/);
    if (subHit) {
      findings.push({
        id: 'AG-PII-004',
        category: 'pii',
        severity: 'medium',
        specRef: 'MVP Profile 0.3 §3.2',
        basis: 'spec',
        location: rel,
        title: 'Unresolved substitution or template placeholder',
        message: `Artifact contains unresolved substitution or template placeholder: ${subHit[0]}.`,
        remediation: 'Replace all ${...}, TODO:, and <placeholder> markers before publishing.',
        evidence: subHit[0],
      });
    }
  }

  // --- Ed25519 Publisher Signature (AG-SIG-001) ---
  let sigResult;
  if (!bundle.hasSignatureFile) {
    sigResult = await verifyBundleSignature({ signatureDoc: null, artifacts: bundle.files });
    findings.push({
      id: 'AG-SIG-001',
      category: 'supply-chain',
      severity: 'info',
      specRef: 'AgentGuard Ed25519 Manifest Signing',
      basis: 'spec',
      location: 'agentguard-signature.json',
      title: 'Unsigned agent bundle (no agentguard-signature.json)',
      message: 'No Ed25519 publisher signature file (agentguard-signature.json) is published with this bundle.',
      remediation: 'Generate a keypair with `agentguard keygen` and sign your deployment with `agentguard sign` (never commit the private key).',
    });
  } else if (bundle.signatureMalformed) {
    sigResult = await verifyBundleSignature({
      signatureDoc: bundle.files.get('agentguard-signature.json'),
      artifacts: bundle.files,
    });
    findings.push({
      id: 'AG-SIG-001',
      category: 'supply-chain',
      severity: 'critical',
      specRef: 'AgentGuard Ed25519 Manifest Signing',
      basis: 'spec',
      location: 'agentguard-signature.json',
      title: 'Malformed Ed25519 signature document',
      message: sigResult.reason,
      remediation: 'Re-generate agentguard-signature.json cleanly using `agentguard sign`.',
    });
  } else {
    sigResult = await verifyBundleSignature({
      signatureDoc: bundle.signatureDoc,
      artifacts: bundle.files,
      expectedOrigin: bundle.origin || null,
      expectedNetworkName: manifestNetworks[0]?.name ? String(manifestNetworks[0].name) : null,
      trustedKeyIds: options.trustedKeyIds || null,
    });
    if (sigResult.status === 'unsupported_runtime') {
      findings.push({
        id: 'AG-SIG-001',
        category: 'supply-chain',
        severity: 'info',
        specRef: 'AgentGuard Ed25519 Manifest Signing',
        basis: 'spec',
        location: 'agentguard-signature.json',
        title: 'Ed25519 verification unavailable in this runtime',
        message: sigResult.reason,
        remediation: 'Verify using Node.js >= 22 or a browser with Web Crypto Ed25519 support.',
      });
    } else if (sigResult.status !== 'valid') {
      findings.push({
        id: 'AG-SIG-001',
        category: 'supply-chain',
        severity: 'critical',
        specRef: 'AgentGuard Ed25519 Manifest Signing',
        basis: 'spec',
        location: 'agentguard-signature.json',
        title: `Ed25519 signature verification failed (${sigResult.status})`,
        message: sigResult.reason,
        remediation:
          sigResult.status === 'key_rotated'
            ? 'Confirm the publisher intentionally rotated their Ed25519 signing key before re-trusting the new keyId.'
            : 'Do not trust this bundle until the publisher restores or re-signs the unmodified artifacts.',
        evidence: sigResult.tamperedFiles?.length ? sigResult.tamperedFiles.join(', ') : sigResult.keyId || undefined,
      });
    }
  }

  return {
    version: AUDIT_VERSION,
    findings,
    graph: { nodes, edges },
    summary: buildSummary(findings, coverageNotes),
    metadata: {
      origin: bundle.origin,
      networkUrl: bundle.networkUrl,
      networkFiles,
      routerOrigins: [...routerOrigins].sort(),
      peerOrigins: [...peerOrigins].sort(),
      publicCorsPaths: PUBLIC_CORS_FILES,
      signatureVerification: sigResult,
    },
  };
}
