#!/usr/bin/env node
/**
 * AgentGuard CLI (Node.js >= 22, zero runtime dependencies).
 *
 * Exit codes:
 *   0 - Pass (no findings at/above --fail-on, no drift)
 *   1 - Findings at/above --fail-on OR drift detected
 *   2 - Usage, IO, network, or fail-closed error
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import {
  VERSION,
  auditBundle,
  buildHardeningPack,
  createPinSnapshot,
  diffPinSnapshot,
  generateSigningKeyPair,
  isEd25519Supported,
  signBundle,
  toSarif,
  verifyBundleSignature,
} from '../src/index.mjs';
import { loadFolderBundle, loadUrlBundle } from './node-loader.mjs';

const SEVERITY_RANK = {
  none: 99,
  info: 1,
  low: 2,
  medium: 3,
  high: 4,
  critical: 5,
};

function printHelp() {
  console.log(`AgentGuard CLI v${VERSION}

Usage:
  agentguard audit <folder-or-url> [--pins <file>] [--format text|json|sarif] [--json] [--out <file>] [--fail-on critical|high|medium|low|none] [--allow-loopback] [--timeout <ms>]
  agentguard pin <folder-or-url> --out <file> [--allow-loopback] [--timeout <ms>]
  agentguard diff <folder-or-url> --pins <file> [--json] [--allow-loopback] [--timeout <ms>]
  agentguard harden <folder-or-url> --out <dir> [--platform vercel|netlify|both] [--allow-loopback] [--timeout <ms>]
  agentguard keygen --out-public <pub.jwk.json> --out-private <priv.jwk.json> [--force]
  agentguard sign <folder> --private <priv.jwk.json> [--public <pub.jwk.json>] --origin <https-origin> [--network <name>] [--version-tag <ver>] --out <file>
  agentguard verify <folder-or-url> [--signature <file>] [--trusted-key <keyId>] [--origin <origin>] [--json] [--allow-loopback] [--timeout <ms>]
  agentguard --help
  agentguard --version

Exit codes:
  0  Pass (valid signature for "verify")
  1  Findings at/above --fail-on (default: high), drift detected, or signature invalid/unsigned/tampered/key_rotated
  2  Usage, IO, network, unsupported runtime, or fail-closed error`);
}

const VALUE_FLAGS = new Set([
  '--pins',
  '--out',
  '--fail-on',
  '--platform',
  '--timeout',
  '--format',
  '--out-public',
  '--out-private',
  '--private',
  '--public',
  '--origin',
  '--network',
  '--version-tag',
  '--signature',
  '--trusted-key',
]);

/**
 * Parses CLI flags into a structured object.
 * @param {string[]} argv
 */
function parseArgs(argv) {
  const positionals = [];
  /** @type {Record<string, string | boolean>} */
  const flags = {};

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--help' || arg === '-h') flags.help = true;
    else if (arg === '--version' || arg === '-v') flags.version = true;
    else if (arg === '--json') flags.json = true;
    else if (arg === '--force') flags.force = true;
    else if (arg === '--allow-loopback') flags.allowLoopback = true;
    else if (VALUE_FLAGS.has(arg)) {
      const next = argv[i + 1];
      if (!next || next.startsWith('--')) {
        throw new Error(`Flag ${arg} requires a value.`);
      }
      flags[arg.slice(2)] = next;
      i += 1;
    } else if (arg.startsWith('-')) {
      throw new Error(`Unknown option: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }
  return { positionals, flags };
}

/**
 * Loads a bundle from either an HTTP(S) URL or a local directory path.
 * @param {string} target
 * @param {Record<string, string | boolean>} flags
 */
async function loadTarget(target, flags) {
  if (/^https?:\/\//i.test(target)) {
    const timeoutMs = flags.timeout ? Number(flags.timeout) : 20_000;
    if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
      throw new Error(`Invalid --timeout value: ${flags.timeout}`);
    }
    return loadUrlBundle(target, {
      allowLoopback: Boolean(flags.allowLoopback),
      timeoutMs,
    });
  }
  return loadFolderBundle(target);
}

/**
 * Formats a concise human-readable audit report.
 * @param {object} result
 * @param {object | null} diff
 */
function printAuditText(result, diff) {
  const { summary, findings } = result;
  console.log(`AgentGuard Audit v${result.version}`);
  console.log(
    `Score: ${summary.score}/100  Grade: ${summary.grade}  ` +
      `(critical: ${summary.counts.critical}, high: ${summary.counts.high}, medium: ${summary.counts.medium}, low: ${summary.counts.low}, info: ${summary.counts.info})`
  );

  if (findings.length === 0) {
    console.log('No findings.');
  } else {
    console.log('');
    for (const f of findings) {
      const ev = f.evidence ? ` [evidence: ${f.evidence}]` : '';
      console.log(`- [${f.severity.toUpperCase()}] ${f.id} (${f.basis}) ${f.location}: ${f.title}${ev}`);
      console.log(`    ${f.message}`);
    }
  }

  if (diff) {
    console.log('');
    console.log(`Pin Status: ${diff.status} (highest severity: ${diff.highestSeverity})`);
    if (diff.instructionDiffs?.length > 0) {
      for (const d of diff.instructionDiffs) {
        console.log(`  Instruction drift on agent "${d.agent}":\n${d.diff}`);
      }
    }
    if (diff.actionEffectChanges?.length > 0) {
      for (const c of diff.actionEffectChanges) {
        console.log(`  Action effect change: ${c.action} (${c.from} -> ${c.to}) [${c.severity}]`);
      }
    }
    if (diff.bridgeChanges?.length > 0) {
      for (const b of diff.bridgeChanges) {
        console.log(`  Bridge change: ${b.action} — ${b.reason} [${b.severity}]`);
      }
    }
  }
}

async function main() {
  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (err) {
    console.error(`Usage error: ${/** @type {Error} */ (err).message}`);
    process.exitCode = 2;
    return;
  }

  const { positionals, flags } = parsed;
  if (flags.help || positionals.length === 0) {
    if (flags.version) {
      console.log(VERSION);
      return;
    }
    printHelp();
    if (positionals.length === 0 && !flags.help) process.exitCode = 2;
    return;
  }
  if (flags.version) {
    console.log(VERSION);
    return;
  }

  const [command, target] = positionals;
  if (command === 'keygen') {
    try {
      if (!flags['out-public'] || !flags['out-private']) {
        console.error('Usage error: "keygen" requires --out-public <file> and --out-private <file>.');
        process.exitCode = 2;
        return;
      }
      if (!(await isEd25519Supported())) {
        console.error('Error: Web Crypto Ed25519 is not supported in this Node.js runtime.');
        process.exitCode = 2;
        return;
      }
      const pubPath = resolve(String(flags['out-public']));
      const privPath = resolve(String(flags['out-private']));
      if (!flags.force && (existsSync(pubPath) || existsSync(privPath))) {
        console.error('Error: Refusing to overwrite existing key file(s). Pass --force to overwrite.');
        process.exitCode = 2;
        return;
      }
      const { publicKeyJwk, privateKeyJwk, keyId } = await generateSigningKeyPair();
      mkdirSync(dirname(pubPath), { recursive: true });
      mkdirSync(dirname(privPath), { recursive: true });
      writeFileSync(pubPath, `${JSON.stringify({ keyId, publicKeyJwk }, null, 2)}\n`, 'utf8');
      writeFileSync(privPath, `${JSON.stringify({ keyId, privateKeyJwk }, null, 2)}\n`, 'utf8');
      console.log(`Generated Ed25519 keypair (keyId: ${keyId})`);
      console.log(`  Public key : ${pubPath}`);
      console.log(`  Private key: ${privPath}`);
      console.error('WARNING: NEVER commit the private key file to git or publish it with your site.');
      return;
    } catch (err) {
      console.error(`Error: ${/** @type {Error} */ (err).message}`);
      process.exitCode = 2;
      return;
    }
  }

  if (!target) {
    console.error(`Usage error: "${command}" requires a <folder-or-url> argument.`);
    process.exitCode = 2;
    return;
  }

  try {
    if (command === 'audit') {
      const failOn = String(flags['fail-on'] || 'high').toLowerCase();
      if (!Object.hasOwn(SEVERITY_RANK, failOn)) {
        console.error(`Invalid --fail-on value "${failOn}". Expected critical|high|medium|low|none.`);
        process.exitCode = 2;
        return;
      }
      const format = String(flags.format || (flags.json ? 'json' : 'text')).toLowerCase();
      if (!['text', 'json', 'sarif'].includes(format)) {
        console.error(`Invalid --format value "${format}". Expected text|json|sarif.`);
        process.exitCode = 2;
        return;
      }

      const bundle = await loadTarget(target, flags);
      const result = await auditBundle(bundle.files, {
        origin: bundle.origin,
        networkUrl: bundle.networkUrl,
        httpHeaders: bundle.httpHeaders,
        redirectTrace: bundle.redirectTrace,
      });

      let diff = null;
      if (flags.pins) {
        const pinPath = resolve(String(flags.pins));
        if (!existsSync(pinPath)) {
          throw new Error(`Pins file not found: ${pinPath}`);
        }
        const prev = JSON.parse(readFileSync(pinPath, 'utf8'));
        const curr = await createPinSnapshot({
          origin: bundle.origin,
          networkUrl: bundle.networkUrl,
          artifacts: bundle.files,
          redirectTrace: bundle.redirectTrace,
        });
        diff = diffPinSnapshot(prev, curr);
      }

      if (format === 'sarif') {
        const sarif = toSarif(result, { toolVersion: VERSION });
        const serialized = `${JSON.stringify(sarif, null, 2)}\n`;
        if (flags.out) {
          const outPath = resolve(String(flags.out));
          mkdirSync(dirname(outPath), { recursive: true });
          writeFileSync(outPath, serialized, 'utf8');
          console.log(`Wrote SARIF v2.1.0 report (${sarif.runs[0].results.length} result(s)) to ${outPath}`);
        } else {
          process.stdout.write(serialized);
        }
      } else if (format === 'json') {
        const serialized = `${JSON.stringify(diff ? { ...result, diff } : result, null, 2)}\n`;
        if (flags.out) {
          const outPath = resolve(String(flags.out));
          mkdirSync(dirname(outPath), { recursive: true });
          writeFileSync(outPath, serialized, 'utf8');
          console.log(`Wrote JSON audit report to ${outPath}`);
        } else {
          process.stdout.write(serialized);
        }
      } else {
        if (flags.out) {
          const lines = [
            `AgentGuard Audit v${result.version}`,
            `Score: ${result.summary.score}/100  Grade: ${result.summary.grade}`,
            ...result.findings.map((f) => `- [${f.severity.toUpperCase()}] ${f.id} (${f.basis}) ${f.location}: ${f.title}`),
          ];
          const outPath = resolve(String(flags.out));
          mkdirSync(dirname(outPath), { recursive: true });
          writeFileSync(outPath, `${lines.join('\n')}\n`, 'utf8');
          console.log(`Wrote text audit report to ${outPath}`);
        } else {
          printAuditText(result, diff);
        }
      }

      const threshold = SEVERITY_RANK[failOn];
      const hasFailFinding = result.findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= threshold);
      const hasDrift = Boolean(diff && (diff.status === 'drifted' || diff.status === 'origin_changed'));
      process.exitCode = hasFailFinding || hasDrift ? 1 : 0;
      return;
    }

    if (command === 'sign') {
      if (!flags.private || !flags.origin || !flags.out) {
        console.error('Usage error: "sign" requires --private <priv.jwk.json>, --origin <https-origin>, and --out <file>.');
        process.exitCode = 2;
        return;
      }
      if (!(await isEd25519Supported())) {
        console.error('Error: Web Crypto Ed25519 is not supported in this Node.js runtime.');
        process.exitCode = 2;
        return;
      }
      const privRaw = JSON.parse(readFileSync(resolve(String(flags.private)), 'utf8'));
      const privateKeyJwk = privRaw?.privateKeyJwk || privRaw;
      let publicKeyJwk = privRaw?.publicKeyJwk || undefined;
      if (flags.public) {
        const pubRaw = JSON.parse(readFileSync(resolve(String(flags.public)), 'utf8'));
        publicKeyJwk = pubRaw?.publicKeyJwk || pubRaw;
      }
      const bundle = loadFolderBundle(target);
      const sigDoc = await signBundle({
        privateKeyJwk,
        publicKeyJwk,
        origin: String(flags.origin),
        networkName: flags.network ? String(flags.network) : '',
        version: flags['version-tag'] ? String(flags['version-tag']) : '1.0.0',
        artifacts: bundle.files,
      });
      const outPath = resolve(String(flags.out));
      mkdirSync(dirname(outPath), { recursive: true });
      writeFileSync(outPath, `${JSON.stringify(sigDoc, null, 2)}\n`, 'utf8');
      console.log(`Signed bundle (keyId: ${sigDoc.keyId}, digest: ${sigDoc.bundleDigest.slice(0, 12)}…) -> ${outPath}`);
      return;
    }

    if (command === 'verify') {
      const bundle = await loadTarget(target, flags);
      let signatureDoc = bundle.files['agentguard-signature.json'] || null;
      if (flags.signature) {
        const sigPath = resolve(String(flags.signature));
        if (!existsSync(sigPath)) {
          throw new Error(`Signature file not found: ${sigPath}`);
        }
        signatureDoc = readFileSync(sigPath, 'utf8');
      }
      const trustedKeyIds = flags['trusted-key'] ? [String(flags['trusted-key'])] : null;
      const expectedOrigin = flags.origin ? String(flags.origin) : bundle.origin || null;
      const res = await verifyBundleSignature({
        signatureDoc,
        artifacts: bundle.files,
        expectedOrigin,
        trustedKeyIds,
      });

      if (flags.json) {
        console.log(JSON.stringify(res, null, 2));
      } else {
        console.log(`Signature Status: ${res.status}  (valid: ${res.valid})`);
        if (res.keyId) console.log(`Key ID: ${res.keyId}`);
        if (res.origin) console.log(`Signed Origin: ${res.origin}`);
        if (res.tamperedFiles.length > 0) console.log(`Tampered Files: ${res.tamperedFiles.join(', ')}`);
        if (res.missingFiles.length > 0) console.log(`Missing Files: ${res.missingFiles.join(', ')}`);
        console.log(`Detail: ${res.reason}`);
      }

      if (res.status === 'valid') process.exitCode = 0;
      else if (res.status === 'unsupported_runtime') process.exitCode = 2;
      else process.exitCode = 1;
      return;
    }

    if (command === 'pin') {
      if (!flags.out) {
        console.error('Usage error: "pin" requires --out <file>.');
        process.exitCode = 2;
        return;
      }
      const bundle = await loadTarget(target, flags);
      const snapshot = await createPinSnapshot({
        origin: bundle.origin,
        networkUrl: bundle.networkUrl,
        artifacts: bundle.files,
        redirectTrace: bundle.redirectTrace,
      });
      const outPath = resolve(String(flags.out));
      mkdirSync(dirname(outPath), { recursive: true });
      writeFileSync(outPath, `${JSON.stringify(snapshot, null, 2)}\n`, 'utf8');
      console.log(`Wrote pin snapshot (${snapshot.bundleDigest.slice(0, 12)}…) to ${outPath}`);
      return;
    }

    if (command === 'diff') {
      if (!flags.pins) {
        console.error('Usage error: "diff" requires --pins <file>.');
        process.exitCode = 2;
        return;
      }
      const pinPath = resolve(String(flags.pins));
      if (!existsSync(pinPath)) {
        throw new Error(`Pins file not found: ${pinPath}`);
      }
      const prev = JSON.parse(readFileSync(pinPath, 'utf8'));
      const bundle = await loadTarget(target, flags);
      const curr = await createPinSnapshot({
        origin: bundle.origin,
        networkUrl: bundle.networkUrl,
        artifacts: bundle.files,
        redirectTrace: bundle.redirectTrace,
      });
      const diff = diffPinSnapshot(prev, curr);

      if (flags.json) {
        console.log(JSON.stringify(diff, null, 2));
      } else {
        console.log(`Pin Diff Status: ${diff.status} (highest severity: ${diff.highestSeverity})`);
        if (diff.artifactChanges.modified.length > 0) {
          console.log(`Modified files: ${diff.artifactChanges.modified.join(', ')}`);
        }
        if (diff.actionEffectChanges.length > 0) {
          for (const c of diff.actionEffectChanges) {
            console.log(`Action effect change: ${c.action} (${c.from} -> ${c.to}) [${c.severity}]`);
          }
        }
        if (diff.bridgeChanges.length > 0) {
          for (const b of diff.bridgeChanges) {
            console.log(`Bridge change: ${b.action} — ${b.reason} [${b.severity}]`);
          }
        }
        if (diff.instructionDiffs.length > 0) {
          for (const d of diff.instructionDiffs) {
            console.log(`Instruction diff (${d.agent}):\n${d.diff}`);
          }
        }
      }

      process.exitCode = diff.status === 'pinned' || diff.status === 'first_seen' ? 0 : 1;
      return;
    }

    if (command === 'harden') {
      if (!flags.out) {
        console.error('Usage error: "harden" requires --out <dir>.');
        process.exitCode = 2;
        return;
      }
      const platform = String(flags.platform || 'both').toLowerCase();
      if (!['vercel', 'netlify', 'both'].includes(platform)) {
        console.error(`Invalid --platform "${platform}". Expected vercel|netlify|both.`);
        process.exitCode = 2;
        return;
      }
      const bundle = await loadTarget(target, flags);
      const result = await auditBundle(bundle.files, {
        origin: bundle.origin,
        networkUrl: bundle.networkUrl,
        httpHeaders: bundle.httpHeaders,
        redirectTrace: bundle.redirectTrace,
      });
      const pinSnapshot = await createPinSnapshot({
        origin: bundle.origin,
        networkUrl: bundle.networkUrl,
        artifacts: bundle.files,
        redirectTrace: bundle.redirectTrace,
      });
      const pack = buildHardeningPack(result, {
        platform: /** @type {'vercel' | 'netlify' | 'both'} */ (platform),
        pinSnapshot,
        siteOrigin: bundle.origin,
      });

      const outDir = resolve(String(flags.out));
      for (const file of pack.files) {
        const dest = join(outDir, file.path);
        mkdirSync(dirname(dest), { recursive: true });
        writeFileSync(dest, file.content, 'utf8');
      }
      console.log(`Generated Hardening Pack (${pack.files.length} files) in ${outDir}`);
      for (const file of pack.files) {
        console.log(`  - ${file.path}: ${file.description}`);
      }
      return;
    }

    console.error(`Unknown command: "${command}". Run "agentguard --help" for usage.`);
    process.exitCode = 2;
  } catch (err) {
    console.error(`Error: ${/** @type {Error} */ (err).message}`);
    process.exitCode = 2;
  }
}

main();
