#!/usr/bin/env node
/**
 * Syncs browser-safe core & shield source modules into `apps/agentguard/vendor/`
 * so `apps/agentguard/` deploys standalone as a Vercel/Netlify Root Directory.
 *
 * Usage:
 *   node scripts/sync-vendor.mjs          # copy files and prune stale extras
 *   node scripts/sync-vendor.mjs --check  # verify exact SHA-256 parity (no writes)
 */

import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const checkOnly = process.argv.includes('--check');

const PAIRS = [
  {
    label: 'agentguard-core',
    src: join(repoRoot, 'packages', 'agentguard-core', 'src'),
    dest: join(repoRoot, 'apps', 'agentguard', 'vendor', 'agentguard-core'),
  },
  {
    label: 'agentguard-shield',
    src: join(repoRoot, 'packages', 'agentguard-shield', 'src'),
    dest: join(repoRoot, 'apps', 'agentguard', 'vendor', 'agentguard-shield'),
  },
];

function listFiles(baseDir, cur = baseDir) {
  if (!existsSync(baseDir)) return [];
  const out = [];
  for (const entry of readdirSync(cur, { withFileTypes: true })) {
    const full = join(cur, entry.name);
    if (entry.isDirectory()) {
      out.push(...listFiles(baseDir, full));
    } else if (entry.isFile() && !entry.name.startsWith('.')) {
      out.push(relative(baseDir, full).replaceAll('\\', '/'));
    }
  }
  return out.sort();
}

function sha256(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

function main() {
  let ok = true;

  for (const pair of PAIRS) {
    const srcFiles = listFiles(pair.src);
    const destFiles = listFiles(pair.dest);
    const srcSet = new Set(srcFiles);
    const destSet = new Set(destFiles);

    if (checkOnly) {
      const issues = [];
      for (const rel of srcFiles) {
        if (!destSet.has(rel)) {
          issues.push(`  missing: ${rel}`);
        } else if (sha256(join(pair.src, rel)) !== sha256(join(pair.dest, rel))) {
          issues.push(`  mismatch: ${rel}`);
        }
      }
      for (const rel of destFiles) {
        if (!srcSet.has(rel)) {
          issues.push(`  extra: ${rel}`);
        }
      }
      if (issues.length > 0) {
        ok = false;
        console.error(`FAIL [vendor/${pair.label}]: ${issues.length} issue(s)`);
        for (const line of issues) console.error(line);
      } else {
        console.log(`PASS [vendor/${pair.label}]: ${srcFiles.length} file(s) match source`);
      }
      continue;
    }

    mkdirSync(pair.dest, { recursive: true });
    for (const rel of destFiles) {
      if (!srcSet.has(rel)) {
        rmSync(join(pair.dest, rel), { force: true });
      }
    }
    for (const rel of srcFiles) {
      const target = join(pair.dest, rel);
      mkdirSync(dirname(target), { recursive: true });
      copyFileSync(join(pair.src, rel), target);
    }
    console.log(`SYNC [vendor/${pair.label}]: copied ${srcFiles.length} file(s)`);
  }

  if (!ok) {
    process.exitCode = 1;
  }
}

main();
