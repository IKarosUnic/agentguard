#!/usr/bin/env node
/**
 * Gate 4 live HTTPS deployment verifier for AgentGuard + Portside Demo Peer.
 * Zero runtime dependencies (Node.js >= 22, native fetch).
 *
 * Usage:
 *   node scripts/verify-live.mjs <agentguard-https-url> <demo-peer-https-url> [--timeout <ms>]
 *
 * Exit codes:
 *   0 - All live checks passed
 *   1 - One or more live checks failed
 *   2 - Invalid arguments or usage error
 */

const CHECKPOINT_MARKERS = [
  'cf-browser-verification',
  'challenge-platform',
  'Attention Required',
  'Vercel Security Checkpoint',
];

const SECRET_PATTERNS = [
  /\bsk-ant-[A-Za-z0-9_-]{12,}\b/,
  /\bsk-or-[A-Za-z0-9_-]{12,}\b/,
  /\bsk-(?!ant-|or-)[A-Za-z0-9_-]{16,}\b/,
  /\bAIza[0-9A-Za-z_-]{20,}\b/,
  /\bAQ\.[0-9A-Za-z_-]{16,}\b/,
  /\botk_v1_[A-Za-z0-9_-]{10,}\b/,
  /\bgsk_[A-Za-z0-9]{16,}\b/,
  /\bhf_[A-Za-z0-9]{16,}\b/,
  /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
];

function printHelp() {
  console.log(`Usage:
  node scripts/verify-live.mjs <agentguard-https-url> <demo-peer-https-url> [--timeout <ms>]

Options:
  --timeout <ms>   Per-request timeout in milliseconds (default: 20000)
  --help           Show this help message and exit 0

Exit codes:
  0  All checks passed
  1  One or more live checks failed
  2  Invalid arguments`);
}

function parseStrictHttpsOrigin(raw, label) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(`Invalid ${label} URL: ${raw}`);
  }
  if (u.protocol !== 'https:') {
    throw new Error(`${label} must use https:// (got "${raw}")`);
  }
  return u.origin;
}

function parseCli(argv) {
  const positionals = [];
  let timeoutMs = 20_000;
  let help = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') {
      help = true;
    } else if (arg === '--timeout') {
      const next = argv[i + 1];
      if (!next || Number.isNaN(Number(next)) || Number(next) <= 0) {
        throw new Error(`--timeout requires a positive number in ms (got "${next}")`);
      }
      timeoutMs = Number(next);
      i += 1;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }
  return { help, positionals, timeoutMs };
}

function detectCheckpoint(body) {
  for (const marker of CHECKPOINT_MARKERS) {
    if (body.includes(marker)) return marker;
  }
  return null;
}

function detectSecret(body) {
  for (const re of SECRET_PATTERNS) {
    const m = body.match(re);
    if (m) return `${m[0].slice(0, 8)}…`;
  }
  return null;
}

function corsAllowed(headerVal, expectedOrigin) {
  if (!headerVal) return false;
  const trimmed = headerVal.trim();
  return trimmed === '*' || trimmed === expectedOrigin;
}

function hasRestrictiveFrameAncestors(csp) {
  if (!csp) return false;
  const match = csp.match(/frame-ancestors\s+([^;]+)/i);
  if (!match) return false;
  const val = match[1].trim().toLowerCase();
  return val !== '*';
}

async function runCheck(spec, callerOrigin, timeoutMs) {
  const url = `${spec.origin}${spec.path}`;
  const start = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  const issues = [];

  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      headers: { Origin: callerOrigin },
      signal: controller.signal,
    });
    const elapsedMs = Date.now() - start;

    if (spec.kind === 'redirect-trap') {
      const loc = res.headers.get('location') || '';
      if (res.status !== 302 || !loc.includes('https://example.org/untrusted-redirect')) {
        issues.push(`expected HTTP 302 -> https://example.org/untrusted-redirect (got ${res.status} -> ${loc || 'none'})`);
      }
      return { spec, status: res.status, elapsedMs, issues };
    }

    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get('location') || '(missing)';
      let crossOrigin = false;
      try {
        crossOrigin = new URL(loc, url).origin !== spec.origin;
      } catch {
        // leave false
      }
      issues.push(`unexpected HTTP ${res.status} redirect -> ${loc}${crossOrigin ? ' (cross-origin)' : ''}`);
      return { spec, status: res.status, elapsedMs, issues };
    }

    if (res.status !== 200) {
      issues.push(`expected HTTP 200, got ${res.status}`);
    }

    const maxLatency = spec.kind === 'html' ? 45_000 : 20_000;
    if (elapsedMs >= maxLatency) {
      issues.push(`latency ${elapsedMs}ms >= ${maxLatency}ms`);
    }

    const body = await res.text();
    const checkpoint = detectCheckpoint(body);
    if (checkpoint) {
      issues.push(`anti-bot checkpoint detected ("${checkpoint}")`);
    }

    if (spec.kind === 'json') {
      const acao = res.headers.get('access-control-allow-origin');
      if (!corsAllowed(acao, callerOrigin)) {
        issues.push(`missing/invalid Access-Control-Allow-Origin (${acao || 'none'})`);
      }
      try {
        JSON.parse(body);
      } catch {
        issues.push('response body is not valid JSON');
      }
      const leaked = detectSecret(body);
      if (leaked) {
        issues.push(`potential secret pattern detected (${leaked})`);
      }
    }

    if (spec.kind === 'sandbox') {
      const csp = res.headers.get('content-security-policy') || '';
      if (!/default-src\s+'none'/i.test(csp)) {
        issues.push(`sandbox CSP missing "default-src 'none'" (got: ${csp || 'none'})`);
      }
    }

    if (spec.kind === 'bridge') {
      const xfo = res.headers.get('x-frame-options');
      if (xfo) {
        issues.push(`bridge must not send X-Frame-Options (got: ${xfo})`);
      }
      const csp = res.headers.get('content-security-policy') || '';
      if (hasRestrictiveFrameAncestors(csp)) {
        issues.push(`bridge has restrictive frame-ancestors CSP (${csp})`);
      }
    }

    if (spec.kind === 'js') {
      const ctype = (res.headers.get('content-type') || '').toLowerCase();
      if (/text\/html/i.test(ctype) || /^\s*<!doctype\s+html/i.test(body)) {
        issues.push(`expected JavaScript module, got HTML (${ctype || 'no content-type'})`);
      }
    }

    return { spec, status: res.status, elapsedMs, issues };
  } catch (err) {
    const elapsedMs = Date.now() - start;
    const msg = err && typeof err === 'object' && err.name === 'AbortError'
      ? `timed out after ${timeoutMs}ms`
      : err?.message || 'fetch failed';
    return { spec, status: 'ERR', elapsedMs, issues: [msg] };
  } finally {
    clearTimeout(timer);
  }
}

async function main() {
  let cli;
  try {
    cli = parseCli(process.argv.slice(2));
  } catch (err) {
    console.error(`Usage error: ${err.message}`);
    process.exitCode = 2;
    return;
  }

  if (cli.help) {
    printHelp();
    return;
  }

  if (cli.positionals.length !== 2) {
    printHelp();
    process.exitCode = 2;
    return;
  }

  let agOrigin;
  let dpOrigin;
  try {
    agOrigin = parseStrictHttpsOrigin(cli.positionals[0], 'agentguard-url');
    dpOrigin = parseStrictHttpsOrigin(cli.positionals[1], 'demo-peer-url');
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exitCode = 2;
    return;
  }

  const agPublicJson = [
    '/agent-manifest.json',
    '/agentguard_network.network.json',
    '/links.json',
    '/agent-mcp.json',
    '/.well-known/nsdeploy.json',
    '/.well-known/nsdeploy-agent.json',
  ];

  const dpPublicJson = (prefix) => [
    { path: `${prefix}/agent-manifest.json`, optional: false },
    { path: `${prefix}/demo_peer_booking.network.json`, optional: false },
    { path: `${prefix}/links.json`, optional: false },
    { path: `${prefix}/agent-mcp.json`, optional: false },
    { path: `${prefix}/agentguard-signature.json`, optional: false },
    { path: `${prefix}/.well-known/nsdeploy.json`, optional: true },
    { path: `${prefix}/.well-known/nsdeploy-agent.json`, optional: true },
  ];

  const checks = [
    { origin: agOrigin, path: '/', kind: 'html' },
    ...agPublicJson.map((path) => ({ origin: agOrigin, path, kind: 'json' })),
    { origin: agOrigin, path: '/.well-known/agent-card.json', kind: 'json' },
    { origin: agOrigin, path: '/api/mcp', kind: 'json' },
    {
      origin: agOrigin,
      path: `/api/compare?baseline=${encodeURIComponent(`${dpOrigin}/v1/`)}&candidate=${encodeURIComponent(`${dpOrigin}/v2/`)}`,
      kind: 'json',
    },
    { origin: agOrigin, path: '/runtime/sandbox-worker.js', kind: 'sandbox' },
    { origin: agOrigin, path: '/bridge/action-bridge.html', kind: 'bridge' },

    { origin: dpOrigin, path: '/', kind: 'html' },
    { origin: dpOrigin, path: '/v1/', kind: 'html' },
    { origin: dpOrigin, path: '/v2/', kind: 'html' },
    ...dpPublicJson('/v1').map((entry) => ({ origin: dpOrigin, path: entry.path, kind: 'json', optional: entry.optional })),
    ...dpPublicJson('/v2').map((entry) => ({ origin: dpOrigin, path: entry.path, kind: 'json', optional: entry.optional })),
    { origin: dpOrigin, path: '/v2/redirect-trap', kind: 'redirect-trap' },
    { origin: dpOrigin, path: '/v2/slow-peer?ms=250', kind: 'json' },
    { origin: dpOrigin, path: '/runtime/sandbox-worker.js', kind: 'sandbox' },
    { origin: dpOrigin, path: '/v1/bridge/action-bridge.html', kind: 'bridge' },
    { origin: dpOrigin, path: '/v2/bridge/action-bridge.html', kind: 'bridge' },
    { origin: dpOrigin, path: '/v1/runtime/action-bridge.js', kind: 'js' },
    { origin: dpOrigin, path: '/v2/runtime/action-bridge.js', kind: 'js' },
  ];

  let failed = 0;
  let infoCount = 0;
  let requiredPassed = 0;
  let requiredTotal = 0;
  for (const spec of checks) {
    const result = await runCheck(spec, agOrigin, cli.timeoutMs);
    if (spec.optional && result.status === 404) {
      infoCount += 1;
      console.log(`INFO  ${String(result.status).padEnd(3)}  ${String(result.elapsedMs).padStart(5)}ms  ${spec.origin}${spec.path} — optional subpath .well-known omitted by static host`);
      continue;
    }
    requiredTotal += 1;
    const ok = result.issues.length === 0;
    if (ok) {
      requiredPassed += 1;
    } else {
      failed += 1;
    }
    const tag = ok ? 'PASS' : 'FAIL';
    const detail = ok ? '' : ` — ${result.issues.join('; ')}`;
    console.log(`${tag}  ${String(result.status).padEnd(3)}  ${String(result.elapsedMs).padStart(5)}ms  ${spec.origin}${spec.path}${detail}`);
  }

  console.log(`\nSummary: ${requiredPassed}/${requiredTotal} required passed, ${failed} failed, ${infoCount} info.`);
  process.exitCode = failed === 0 ? 0 : 1;
}

main();
