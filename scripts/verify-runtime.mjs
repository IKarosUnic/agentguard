import { createHash } from 'node:crypto';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const repoRoot = resolve(__dirname, '..');
const manifestPath = join(__dirname, 'runtime-manifest.json');

/**
 * Recursively collects all files in a directory as sorted POSIX relative paths.
 * @param {string} baseDir
 * @param {string} [currentDir]
 * @returns {string[]}
 */
function listFilesRecursive(baseDir, currentDir = baseDir) {
  /** @type {string[]} */
  const results = [];
  for (const entry of readdirSync(currentDir, { withFileTypes: true })) {
    const fullPath = join(currentDir, entry.name);
    if (entry.isDirectory()) {
      results.push(...listFilesRecursive(baseDir, fullPath));
    } else if (entry.isFile()) {
      results.push(relative(baseDir, fullPath).replaceAll('\\', '/'));
    }
  }
  return results.sort();
}

/**
 * Computes lowercase SHA-256 hex digest of a file's raw bytes.
 * @param {string} filePath
 * @returns {string}
 */
function sha256File(filePath) {
  return createHash('sha256').update(readFileSync(filePath)).digest('hex');
}

/**
 * Verifies a target runtime directory against the expected manifest map.
 * @param {string} label
 * @param {string} targetDir
 * @param {Record<string, string>} expectedFiles
 * @returns {boolean}
 */
function verifyTarget(label, targetDir, expectedFiles) {
  if (!existsSync(targetDir) || !statSync(targetDir).isDirectory()) {
    console.error(`FAIL [${label}]: directory missing (${targetDir})`);
    return false;
  }

  const expectedKeys = Object.keys(expectedFiles).sort();
  const actualKeys = listFilesRecursive(targetDir);
  const expectedSet = new Set(expectedKeys);
  const actualSet = new Set(actualKeys);

  /** @type {string[]} */
  const errors = [];

  for (const key of expectedKeys) {
    if (!actualSet.has(key)) {
      errors.push(`  missing file: ${key}`);
      continue;
    }
    const actualHash = sha256File(join(targetDir, key));
    if (actualHash !== expectedFiles[key]) {
      errors.push(
        `  hash mismatch: ${key}\n    expected: ${expectedFiles[key]}\n    actual:   ${actualHash}`
      );
    }
  }

  for (const key of actualKeys) {
    if (!expectedSet.has(key)) {
      errors.push(`  unexpected extra file: ${key}`);
    }
  }

  if (errors.length > 0) {
    console.error(`FAIL [${label}]: ${errors.length} issue(s) found`);
    for (const line of errors) {
      console.error(line);
    }
    return false;
  }

  console.log(`PASS [${label}]: ${expectedKeys.length} file(s) match manifest`);
  return true;
}

function main() {
  const manifest = JSON.parse(readFileSync(manifestPath, 'utf8'));
  const expectedFiles = manifest.files;

  const targets = [
    { label: 'apps/agentguard/runtime', path: join(repoRoot, 'apps', 'agentguard', 'runtime') },
    { label: 'apps/demo-peer/runtime', path: join(repoRoot, 'apps', 'demo-peer', 'runtime') },
  ];

  let allPassed = true;
  for (const target of targets) {
    if (!verifyTarget(target.label, target.path, expectedFiles)) {
      allPassed = false;
    }
  }

  const upstreamDir = resolve(repoRoot, '..', 'agentic-web', 'skills', 'agentify-website', 'runtime');
  if (existsSync(upstreamDir)) {
    if (!verifyTarget('../agentic-web/skills/agentify-website/runtime', upstreamDir, expectedFiles)) {
      allPassed = false;
    }
  } else {
    console.log(
      'INFO [../agentic-web/skills/agentify-website/runtime]: sibling repo not present, skipping upstream check'
    );
  }

  if (!allPassed) {
    process.exitCode = 1;
  }
}

main();
