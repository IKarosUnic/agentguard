/**
 * Hardening Pack generator for static agentified websites.
 *
 * Produces ready-to-drop hosting configs (vercel.json, _headers), pin snapshots,
 * a conformance GitHub Actions workflow, and actionable patch guidance.
 *
 * Browser-safe: uses zero Node.js built-in imports.
 */

import { buildRegressionTestFile } from './regression-tests.mjs';

const PUBLIC_AGENT_PATHS = [
  '/agent-manifest.json',
  '/links.json',
  '/agent-mcp.json',
  '/agentguard-signature.json',
  '/bridge/bridge-actions.js',
  '/.well-known/nsdeploy.json',
  '/.well-known/nsdeploy-agent.json',
];

const SANDBOX_CSP = "default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'";

/**
 * Extracts unique origins (scheme + host + optional port) from an array of URLs.
 * @param {string[]} urls
 * @returns {string[]}
 */
function uniqueOrigins(urls) {
  const out = new Set();
  for (const raw of urls) {
    try {
      const u = new URL(raw);
      if (u.protocol === 'https:' || u.protocol === 'http:') {
        out.add(u.origin);
      }
    } catch {
      // Ignore malformed URLs
    }
  }
  return [...out].sort();
}

/**
 * Builds starter Content-Security-Policy tailored to the audited site's router and peers.
 * @param {object} auditResult
 * @returns {string}
 */
function buildStarterCsp(auditResult) {
  const meta = auditResult?.metadata || {};
  const connectOrigins = new Set([
    'https://api.otari.ai',
    'https://eu.api.otari.ai',
    'https://openrouter.ai',
  ]);
  const frameOrigins = new Set();

  if (Array.isArray(meta.routerOrigins)) {
    for (const o of uniqueOrigins(meta.routerOrigins)) connectOrigins.add(o);
  }
  if (Array.isArray(meta.peerOrigins)) {
    for (const o of uniqueOrigins(meta.peerOrigins)) {
      connectOrigins.add(o);
      frameOrigins.add(o);
    }
  }

  const connectSrc = ["'self'", ...[...connectOrigins].sort()].join(' ');
  const frameSrc = ["'self'", ...[...frameOrigins].sort()].join(' ');

  return [
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    `connect-src ${connectSrc}`,
    `frame-src ${frameSrc}`,
    "worker-src 'self' blob:",
    "object-src 'none'",
    "base-uri 'self'",
  ].join('; ');
}

/**
 * Builds `vercel.json` with CORS scoped strictly to public agent artifacts.
 * @param {string[]} networkFiles
 * @param {string} starterCsp
 * @returns {string}
 */
function buildVercelJson(networkFiles, starterCsp) {
  const paths = [...PUBLIC_AGENT_PATHS, ...networkFiles.map((f) => `/${f.replace(/^\.?\//, '')}`)];
  const uniquePaths = [...new Set(paths)];

  const headers = [
    ...uniquePaths.map((source) => ({
      source,
      headers: [{ key: 'Access-Control-Allow-Origin', value: '*' }],
    })),
    {
      source: '/runtime/sandbox-worker.js',
      headers: [{ key: 'Content-Security-Policy', value: SANDBOX_CSP }],
    },
    {
      source: '/index.html',
      headers: [{ key: 'Content-Security-Policy', value: starterCsp }],
    },
  ];

  return `${JSON.stringify({ headers }, null, 2)}\n`;
}

/**
 * Builds Netlify / Cloudflare Pages `_headers` file.
 * @param {string[]} networkFiles
 * @param {string} starterCsp
 * @returns {string}
 */
function buildNetlifyHeaders(networkFiles, starterCsp) {
  const paths = [...PUBLIC_AGENT_PATHS, ...networkFiles.map((f) => `/${f.replace(/^\.?\//, '')}`)];
  const uniquePaths = [...new Set(paths)];
  const blocks = uniquePaths.map((p) => `${p}\n  Access-Control-Allow-Origin: *`);
  blocks.push(`/runtime/sandbox-worker.js\n  Content-Security-Policy: ${SANDBOX_CSP}`);
  blocks.push(`/index.html\n  Content-Security-Policy: ${starterCsp}`);
  return `${blocks.join('\n\n')}\n`;
}

/**
 * Builds a ready-to-copy GitHub Actions conformance workflow.
 * @param {string} siteOrigin
 * @returns {string}
 */
function buildConformanceWorkflow(siteOrigin) {
  const defaultUrl = siteOrigin || 'https://your-site.example/';
  return `name: AgentGuard Conformance

on:
  workflow_dispatch:
    inputs:
      target_url:
        description: "Public HTTPS URL to verify"
        required: true
        default: "${defaultUrl}"
        type: string

permissions:
  contents: read

jobs:
  conformance:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: '22'
      - name: Install Google Chrome (.deb)
        run: |
          curl -fsSL -o /tmp/chrome.deb https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb
          sudo apt-get update -y
          sudo apt-get install -y /tmp/chrome.deb
          rm -f /tmp/chrome.deb
          google-chrome --version
      - name: Clone upstream agentic-web
        run: git clone --depth 1 https://github.com/cognizant-ai-labs/agentic-web.git "$RUNNER_TEMP/agentic-web"
      - name: Run conformance check
        env:
          TARGET_URL: \${{ inputs.target_url }}
          SECRET_OTARI: \${{ secrets.CONFORMANCE_OTARI_API_KEY }}
          SECRET_OPENROUTER: \${{ secrets.CONFORMANCE_OPENROUTER_API_KEY }}
        run: |
          if [ -n "$SECRET_OTARI" ]; then
            export CONFORMANCE_OTARI_API_KEY="$SECRET_OTARI"
          else
            unset CONFORMANCE_OTARI_API_KEY
          fi
          if [ -n "$SECRET_OPENROUTER" ]; then
            export CONFORMANCE_OPENROUTER_API_KEY="$SECRET_OPENROUTER"
          else
            unset CONFORMANCE_OPENROUTER_API_KEY
          fi
          node "$RUNNER_TEMP/agentic-web/conformance/check_site.mjs" "$TARGET_URL" --json > conformance-report.json
      - name: Upload report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: conformance-report
          path: conformance-report.json
`;
}

/**
 * Builds a concise Markdown patch guide tailored to the audit findings.
 * @param {object} auditResult
 * @returns {string}
 */
function buildPatchesMarkdown(auditResult) {
  const findings = Array.isArray(auditResult?.findings) ? auditResult.findings : [];
  const lines = [
    '# AgentGuard Hardening Patches',
    '',
    'Actionable remediations generated from your static audit report.',
    '',
    `Score: **${auditResult?.summary?.score ?? 'N/A'}/100** (Grade **${auditResult?.summary?.grade ?? 'N/A'}**)`,
    '',
  ];

  const grouped = new Map();
  for (const f of findings) {
    if (!grouped.has(f.id)) grouped.set(f.id, []);
    grouped.get(f.id).push(f);
  }

  if (grouped.size === 0) {
    lines.push('No findings reported. Maintain your pinned SHA-256 snapshot and re-run after changes.');
  } else {
    for (const [id, items] of grouped.entries()) {
      const sample = items[0];
      lines.push(`## ${id} — ${sample.title} (${sample.severity.toUpperCase()})`);
      lines.push('');
      lines.push(`- **Basis:** \`${sample.basis}\` · **Spec:** ${sample.specRef}`);
      lines.push(`- **Affected locations:** ${items.map((i) => `\`${i.location}\``).join(', ')}`);
      lines.push(`- **Remediation:** ${sample.remediation}`);
      lines.push('');
    }
  }

  lines.push('## Hosting & Trusted Types Notes');
  lines.push('');
  lines.push('- **Bridge iframe access:** Do **not** send `X-Frame-Options` or a restrictive `frame-ancestors` policy on `bridge/` paths, so partner sites can load `bridge/action-bridge.html` in a hidden iframe for read actions.');
  lines.push('- **Trusted Types (advisory):** The reference runtime supports Trusted Types using the `agentify-website` policy (`Content-Security-Policy: require-trusted-types-for \'script\'; trusted-types agentify-website`). Test thoroughly before enforcing on sites with custom DOM writes.');
  lines.push('- **Provider-neutral BYOK `connect-src`:** Allow only the CORS-enabled LLM endpoints your visitors use (for example OpenRouter, Google Gemini `https://generativelanguage.googleapis.com`, Otari, or your own OpenAI-compatible gateway).');
  lines.push('');
  lines.push('## Copy-Paste Safety Patterns');
  lines.push('');
  lines.push('### Return structured refusals instead of throwing (`site-actions.js`)');
  lines.push('```js');
  lines.push('function placeOrder(args) {');
  lines.push('  const check = validateOrder(args); // read-only pre-check');
  lines.push('  if (!check.ok) {');
  lines.push('    return { ok: false, reason: check.reason, field: check.field };');
  lines.push('  }');
  lines.push('  return commitOrder(args);');
  lines.push('}');
  lines.push('```');
  lines.push('');
  lines.push('### Restrict `bridge/bridge-actions.js` write origins');
  lines.push('```js');
  lines.push('static CALLERS = ["https://trusted-partner.example"];');
  lines.push('// Never use ["*"] on write or irreversible actions.');
  lines.push('```');
  lines.push('');

  lines.push('## Ed25519 Signing, SARIF & CI Gate');
  lines.push('');
  lines.push('```bash');
  lines.push('# 1. Generate a signing keypair (NEVER commit the private key)');
  lines.push('agentguard keygen --out-public agentguard-public.jwk.json --out-private agentguard-private.jwk.json');
  lines.push('');
  lines.push('# 2. Sign your public bundle');
  lines.push('agentguard sign ./public --private agentguard-private.jwk.json --origin https://your-site.example --out ./public/agentguard-signature.json');
  lines.push('');
  lines.push('# 3. Verify locally or over HTTPS');
  lines.push('agentguard verify https://your-site.example/');
  lines.push('');
  lines.push('# 4. Export OASIS SARIF v2.1.0 for GitHub Code Scanning');
  lines.push('agentguard audit ./public --format sarif --out agentguard.local.sarif');
  lines.push('```');
  lines.push('');
  lines.push('### Reusable GitHub Action');
  lines.push('```yaml');
  lines.push('- uses: IKarosUnic/agentguard@main');
  lines.push('  with:');
  lines.push('    target: .');
  lines.push('    fail-on: high');
  lines.push('    format: sarif');
  lines.push('    sarif-output: agentguard.sarif');
  lines.push('```');
  lines.push('');
  return lines.join('\n');
}

/**
 * Generates a Hardening Pack of deployment configs, pin files, and patch notes.
 *
 * @param {object} auditResult
 * @param {{ platform?: 'vercel' | 'netlify' | 'both', pinSnapshot?: object | null, siteOrigin?: string }} [options]
 * @returns {{ files: Array<{ path: string, content: string, description: string }> }}
 */
export function buildHardeningPack(auditResult, options = {}) {
  const platform = options.platform || 'both';
  const pinSnapshot = options.pinSnapshot || null;
  const siteOrigin = options.siteOrigin || '';
  const networkFiles = Array.isArray(auditResult?.metadata?.networkFiles)
    ? auditResult.metadata.networkFiles
    : [];
  const starterCsp = buildStarterCsp(auditResult);

  /** @type {Array<{ path: string, content: string, description: string }>} */
  const files = [];

  if (platform === 'vercel' || platform === 'both') {
    files.push({
      path: 'vercel.json',
      content: buildVercelJson(networkFiles, starterCsp),
      description: 'Scoped CORS headers for public agent artifacts and starter CSP for Vercel.',
    });
  }

  if (platform === 'netlify' || platform === 'both') {
    files.push({
      path: '_headers',
      content: buildNetlifyHeaders(networkFiles, starterCsp),
      description: 'Scoped CORS headers and sandbox worker CSP for Netlify / Cloudflare Pages.',
    });
  }

  const hasPeers = Array.isArray(auditResult?.metadata?.peerOrigins) && auditResult.metadata.peerOrigins.length > 0;
  if (pinSnapshot || hasPeers) {
    const pinsDoc = pinSnapshot
      ? { schemaVersion: 1, generatedBy: 'agentguard', self: pinSnapshot }
      : {
          schemaVersion: 1,
          generatedBy: 'agentguard',
          peers: auditResult.metadata.peerOrigins,
          note: 'Run `agentguard pin <peer-url> --out agentguard-pins.json` to record SHA-256 digests.',
        };
    files.push({
      path: 'agentguard-pins.json',
      content: `${JSON.stringify(pinsDoc, null, 2)}\n`,
      description: 'Canonical SHA-256 anti-drift pin baseline.',
    });
  }

  files.push({
    path: '.github/workflows/agentguard-conformance.yml',
    content: buildConformanceWorkflow(siteOrigin),
    description: 'Manual GitHub Actions workflow using official Google Chrome (.deb) and upstream check_site.mjs.',
  });

  files.push({
    path: 'agentguard-security.test.mjs',
    content: buildRegressionTestFile(auditResult, {
      siteLabel: siteOrigin || auditResult?.metadata?.origin || 'agentic-site',
      pinSnapshot,
      signatureDoc: options.signatureDoc || null,
    }),
    description: 'Auto-generated standalone node:test security regression suite.',
  });

  files.push({
    path: 'HARDENING_PATCHES.md',
    content: buildPatchesMarkdown(auditResult),
    description: 'Tailored remediation guide and copy-paste action safety patterns.',
  });

  return { files };
}
