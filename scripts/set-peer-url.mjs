#!/usr/bin/env node
/**
 * Rewrites the Portside Demo Peer origin across `apps/agentguard/` so switching
 * from local dev (http://localhost:8081) to a deployed HTTPS origin takes one command.
 *
 * Usage:
 *   node scripts/set-peer-url.mjs <https-origin> [--build]
 */

import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..');
const appDir = join(repoRoot, 'apps', 'agentguard');
const buildScript = resolve(repoRoot, '..', 'agentic-web', 'skills', 'agentify-website', 'scripts', 'build_network.mjs');

function parseOrigin(raw) {
  let u;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(`Invalid URL: ${raw}`);
  }
  const host = u.hostname.toLowerCase();
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '[::1]' || host === '::1';
  if (u.protocol !== 'https:' && !(u.protocol === 'http:' && isLoopback)) {
    throw new Error(`Peer origin must use https:// (or loopback http:// for local dev). Got: ${raw}`);
  }
  return u.origin;
}

function main() {
  const args = process.argv.slice(2);
  const shouldBuild = args.includes('--build');
  const rawOrigin = args.find((a) => !a.startsWith('--'));
  if (!rawOrigin) {
    console.error('Usage: node scripts/set-peer-url.mjs <https-origin> [--build]');
    process.exitCode = 2;
    return;
  }

  let newOrigin;
  try {
    newOrigin = parseOrigin(rawOrigin);
  } catch (err) {
    console.error(`Error: ${err.message}`);
    process.exitCode = 2;
    return;
  }

  // Read current origin from config.js
  const configPath = join(appDir, 'config.js');
  const configText = readFileSync(configPath, 'utf8');
  const match = configText.match(/DEMO_PEER_ORIGIN\s*=\s*["']([^"']+)["']/);
  if (!match) {
    console.error('Could not find DEMO_PEER_ORIGIN in apps/agentguard/config.js');
    process.exitCode = 2;
    return;
  }
  const oldOrigin = match[1];

  const targets = [
    join(appDir, 'config.js'),
    join(appDir, 'agent-manifest.json'),
    join(appDir, 'agentguard_network.hocon'),
    join(appDir, 'links.json'),
  ];

  for (const filePath of targets) {
    if (!existsSync(filePath)) continue;
    const before = readFileSync(filePath, 'utf8');
    const after = before.replaceAll(oldOrigin, newOrigin);
    if (after !== before) {
      writeFileSync(filePath, after, 'utf8');
      console.log(`Updated ${filePath.replace(`${repoRoot}\\`, '').replace(`${repoRoot}/`, '')}`);
    }
  }

  console.log(`Peer origin set to ${newOrigin} (previous: ${oldOrigin})`);
  const cmd = `node ../agentic-web/skills/agentify-website/scripts/build_network.mjs apps/agentguard/agentguard_network.hocon --manifest apps/agentguard/agent-manifest.json --runtime apps/agentguard/runtime`;

  if (shouldBuild) {
    const res = spawnSync(
      process.execPath,
      [
        buildScript,
        join(appDir, 'agentguard_network.hocon'),
        '--manifest',
        join(appDir, 'agent-manifest.json'),
        '--runtime',
        join(appDir, 'runtime'),
      ],
      { stdio: 'inherit', cwd: repoRoot }
    );
    process.exitCode = res.status ?? 1;
  } else {
    console.log(`Next step — rebuild network artifacts:\n  ${cmd}`);
  }
}

main();
