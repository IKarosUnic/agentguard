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
  agentguard audit <folder-or-url> [--pins <file>] [--json] [--fail-on critical|high|medium|low|none] [--allow-loopback] [--timeout <ms>]
  agentguard pin <folder-or-url> --out <file> [--allow-loopback] [--timeout <ms>]
  agentguard diff <folder-or-url> --pins <file> [--json] [--allow-loopback] [--timeout <ms>]
  agentguard harden <folder-or-url> --out <dir> [--platform vercel|netlify|both] [--allow-loopback] [--timeout <ms>]
  agentguard --help
  agentguard --version

Exit codes:
  0  Pass
  1  Findings at/above --fail-on (default: high) or drift detected
  2  Usage, IO, network, or fail-closed error`);
}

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
    else if (arg === '--allow-loopback') flags.allowLoopback = true;
    else if (arg === '--pins' || arg === '--out' || arg === '--fail-on' || arg === '--platform' || arg === '--timeout') {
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

      if (flags.json) {
        console.log(JSON.stringify(diff ? { ...result, diff } : result, null, 2));
      } else {
        printAuditText(result, diff);
      }

      const threshold = SEVERITY_RANK[failOn];
      const hasFailFinding = result.findings.some((f) => (SEVERITY_RANK[f.severity] ?? 0) >= threshold);
      const hasDrift = Boolean(diff && (diff.status === 'drifted' || diff.status === 'origin_changed'));
      process.exitCode = hasFailFinding || hasDrift ? 1 : 0;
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
