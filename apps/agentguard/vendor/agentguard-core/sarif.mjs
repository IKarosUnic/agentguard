/**
 * OASIS SARIF v2.1.0 exporter for AgentGuard audit results.
 *
 * Browser-safe: zero Node.js built-in imports, zero eval/Function.
 * Inspired by clean SARIF v2.1.0 reporting patterns.
 */

const SARIF_SCHEMA = 'https://json.schemastore.org/sarif-2.1.0.json';
const TOOL_INFO_URI = 'https://github.com/IKarosUnic/agentguard';

/**
 * Maps AgentGuard finding severities to SARIF v2.1.0 levels.
 * @param {string} severity
 * @returns {'error' | 'warning' | 'note'}
 */
function mapSeverityToSarifLevel(severity) {
  switch (String(severity || '').toLowerCase()) {
    case 'critical':
    case 'high':
      return 'error';
    case 'medium':
      return 'warning';
    case 'low':
    case 'info':
    default:
      return 'note';
  }
}

/**
 * Extracts a safe POSIX relative artifact URI from a finding location string.
 * @param {string} rawLocation
 * @returns {string}
 */
function toArtifactUri(rawLocation) {
  const s = String(rawLocation || '').trim();
  if (!s) return 'agent-manifest.json';
  const beforeHash = s.split('#')[0].trim();
  if (!beforeHash || /^https?:\/\//i.test(beforeHash) || beforeHash.includes(' -> ')) {
    return 'agent-manifest.json';
  }
  const normalized = beforeHash.replaceAll('\\', '/').replace(/^\.?\//, '');
  if (!normalized || normalized === 'hosting' || normalized === 'hosting config' || normalized === 'Content-Security-Policy') {
    return 'agent-manifest.json';
  }
  return normalized;
}

/**
 * Computes a deterministic 64-bit hex fingerprint (pure JS, synchronous).
 * Uses two FNV-1a passes with distinct seeds for collision resistance.
 * @param {string} input
 * @returns {string}
 */
function deterministicFingerprint(input) {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  for (let i = 0; i < input.length; i += 1) {
    const c = input.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= c + i;
    h2 = Math.imul(h2, 0x85ebca6b);
  }
  return `${(h1 >>> 0).toString(16).padStart(8, '0')}${(h2 >>> 0).toString(16).padStart(8, '0')}`;
}

/**
 * Converts an AgentGuard `auditBundle()` result into a valid OASIS SARIF v2.1.0 document.
 *
 * @param {object} auditResult
 * @param {{ toolName?: string, toolVersion?: string, repoBaseUri?: string }} [options]
 * @returns {object}
 */
export function toSarif(auditResult, { toolName = 'AgentGuard', toolVersion = '0.1.0', repoBaseUri = '' } = {}) {
  const findings = Array.isArray(auditResult?.findings) ? auditResult.findings : [];
  /** @type {Map<string, object>} */
  const rulesById = new Map();
  /** @type {Map<string, number>} */
  const ruleIndexById = new Map();
  /** @type {Array<object>} */
  const results = [];

  for (const f of findings) {
    const id = String(f.id || 'AG-UNKNOWN');
    const level = mapSeverityToSarifLevel(f.severity);
    const category = String(f.category || 'security');
    const basis = String(f.basis || 'spec');
    const specRef = String(f.specRef || 'MVP Profile 0.3');

    if (!rulesById.has(id)) {
      ruleIndexById.set(id, rulesById.size);
      rulesById.set(id, {
        id,
        name: String(f.title || id).slice(0, 120),
        shortDescription: { text: String(f.title || id) },
        fullDescription: { text: String(f.message || f.title || id) },
        help: {
          text: String(f.remediation || 'Review the finding and apply the recommended hardening patch.'),
        },
        defaultConfiguration: { level },
        properties: {
          tags: ['security', 'agentic-web', category, basis],
          specRef,
          basis,
          severity: String(f.severity || 'info'),
        },
      });
    }

    const uri = toArtifactUri(f.location);
    const evidenceSuffix = f.evidence ? ` (evidence: ${String(f.evidence)})` : '';
    const messageText = `${String(f.message || f.title || id)}${evidenceSuffix}`;
    const fingerprintKey = `${id}|${String(f.location || '')}|${String(f.title || '')}|${String(f.evidence || '')}`;

    /** @type {Record<string, unknown>} */
    const artifactLocation = { uri };
    if (repoBaseUri) {
      artifactLocation.uriBaseId = 'SRCROOT';
    }

    results.push({
      ruleId: id,
      ruleIndex: ruleIndexById.get(id),
      level,
      message: { text: messageText },
      locations: [
        {
          physicalLocation: {
            artifactLocation,
            region: { startLine: 1 },
          },
        },
      ],
      partialFingerprints: {
        primaryLocationLineHash: deterministicFingerprint(fingerprintKey),
      },
      properties: {
        location: String(f.location || ''),
        severity: String(f.severity || 'info'),
        basis,
        specRef,
      },
    });
  }

  /** @type {Record<string, unknown>} */
  const run = {
    tool: {
      driver: {
        name: toolName,
        version: String(auditResult?.version || toolVersion),
        informationUri: TOOL_INFO_URI,
        rules: [...rulesById.values()],
      },
    },
    results,
    properties: {
      score: auditResult?.summary?.score ?? null,
      grade: auditResult?.summary?.grade ?? null,
      counts: auditResult?.summary?.counts ?? {},
    },
  };

  if (repoBaseUri) {
    run.originalUriBaseIds = {
      SRCROOT: { uri: repoBaseUri.endsWith('/') ? repoBaseUri : `${repoBaseUri}/` },
    };
  }

  return {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [run],
  };
}
