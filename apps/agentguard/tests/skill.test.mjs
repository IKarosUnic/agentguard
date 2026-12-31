import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, '..', '..', '..');
const skillDir = join(repoRoot, 'skills', 'build-secure-agentic-site');

const EXPECTED_FILES = [
  'SKILL.md',
  'references/security-checklist.md',
  'references/design-and-ux.md',
  'templates/site-actions.shielded.js',
  'templates/bridge-actions.public-read.js',
  'templates/vercel.json.template',
  'templates/netlify.toml.template',
  'templates/index.html.template',
  'templates/styles.css.template',
  'templates/assistant.css.template',
];

const SECRET_PREFIX_RES = [
  /\bsk-ant-[A-Za-z0-9_-]{8,}\b/,
  /\bsk-or-[A-Za-z0-9_-]{8,}\b/,
  /\bsk-(?!ant-|or-)[A-Za-z0-9_-]{16,}\b/,
  /\bAIza[0-9A-Za-z_-]{20,}\b/,
  /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
];

function parseFrontmatter(markdown) {
  const match = markdown.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n([\s\S]*)$/);
  assert.ok(match, 'SKILL.md must begin with valid YAML frontmatter');
  const fields = {};
  for (const line of match[1].split(/\r?\n/)) {
    const colonIdx = line.indexOf(':');
    if (colonIdx <= 0) continue;
    const key = line.slice(0, colonIdx).trim();
    const val = line.slice(colonIdx + 1).trim();
    fields[key] = val;
  }
  return { fields, body: match[2] };
}

test('build-secure-agentic-site skill contains all 10 required files', () => {
  for (const rel of EXPECTED_FILES) {
    assert.ok(existsSync(join(skillDir, rel)), `Missing skill file: ${rel}`);
  }
});

test('SKILL.md frontmatter, length, dash style, and hygiene checks pass', () => {
  const skillMd = readFileSync(join(skillDir, 'SKILL.md'), 'utf8');
  const checklistMd = readFileSync(join(skillDir, 'references', 'security-checklist.md'), 'utf8');
  const { fields, body } = parseFrontmatter(skillMd);

  assert.equal(fields.name, 'build-secure-agentic-site');
  assert.match(fields.name, /^[a-z0-9-]+$/);
  assert.ok(fields.name.length <= 64);

  assert.ok(typeof fields.description === 'string' && fields.description.trim().length > 0);
  assert.ok(fields.description.length <= 1024);

  const bodyLines = body.split(/\r?\n/).length;
  assert.ok(bodyLines < 500, `SKILL.md body must be < 500 lines (got ${bodyLines})`);

  assert.doesNotMatch(skillMd, /[\u2013\u2014]/, 'SKILL.md must not contain en-dashes or em-dashes');

  for (const [label, text] of [
    ['SKILL.md', skillMd],
    ['references/security-checklist.md', checklistMd],
    ['references/design-and-ux.md', readFileSync(join(skillDir, 'references', 'design-and-ux.md'), 'utf8')],
  ]) {
    assert.doesNotMatch(text, /\bTODO\b/, `${label} must not contain unresolved TODO markers`);
    assert.doesNotMatch(text, /-----BEGIN [A-Z ]*PRIVATE KEY-----/, `${label} must not contain private key headers`);
  }
});

test('SKILL.md local markdown links and repo paths resolve cleanly', () => {
  const skillMd = readFileSync(join(skillDir, 'SKILL.md'), 'utf8');

  // Relative markdown links inside SKILL.md
  const linkRe = /\[[^\]]+\]\(([^)]+)\)/g;
  let match;
  while ((match = linkRe.exec(skillMd)) !== null) {
    const target = match[1].trim();
    if (/^https?:\/\//i.test(target) || target.startsWith('#')) continue;
    const resolved = join(skillDir, target.split('#')[0]);
    assert.ok(existsSync(resolved), `Broken relative link in SKILL.md: ${target}`);
  }

  // Explicit repository-local paths referenced in SKILL.md
  for (const repoRel of [
    'packages/agentguard-core',
    'packages/agentguard-core/bin/agentguard.mjs',
    'packages/agentguard-shield',
    'packages/agentguard-shield/src',
    'skills/build-secure-agentic-site',
  ]) {
    assert.ok(existsSync(join(repoRoot, repoRel)), `Referenced repo path does not exist: ${repoRel}`);
  }
});

test('hosting templates configure scoped CORS, sandbox CSP, and leave bridge embeddable', () => {
  const vercelRaw = readFileSync(join(skillDir, 'templates', 'vercel.json.template'), 'utf8');
  const vercel = JSON.parse(vercelRaw);
  assert.ok(Array.isArray(vercel.headers));

  assert.ok(
    vercel.headers.some(
      (h) =>
        h.source === '/agentguard-signature.json' &&
        h.headers.some((hdr) => hdr.key === 'Access-Control-Allow-Origin' && hdr.value === '*')
    ),
    'vercel.json.template must allow CORS * for /agentguard-signature.json'
  );
  assert.ok(
    vercel.headers.some(
      (h) =>
        h.source === '/bridge/bridge-actions.js' &&
        h.headers.some((hdr) => hdr.key === 'Access-Control-Allow-Origin' && hdr.value === '*')
    ),
    'vercel.json.template must allow CORS * for /bridge/bridge-actions.js'
  );
  assert.ok(
    vercel.headers.some(
      (h) =>
        h.source === '/runtime/sandbox-worker.js' &&
        h.headers.some(
          (hdr) => hdr.key === 'Content-Security-Policy' && hdr.value.includes("default-src 'none'")
        )
    ),
    'vercel.json.template must include sandbox-worker.js CSP'
  );
  assert.equal(
    vercel.headers.some((h) => h.source === '/*'),
    false,
    'vercel.json.template must not apply wildcard CORS globally to /*'
  );
  assert.equal(
    vercel.headers.some(
      (h) =>
        h.source.includes('bridge') &&
        h.headers.some((hdr) => /x-frame-options/i.test(hdr.key) || /frame-ancestors/i.test(hdr.value))
    ),
    false,
    'vercel.json.template must not restrict framing on bridge paths'
  );

  const netlify = readFileSync(join(skillDir, 'templates', 'netlify.toml.template'), 'utf8');
  assert.match(netlify, /for\s*=\s*"\/agentguard-signature\.json"/);
  assert.match(netlify, /for\s*=\s*"\/bridge\/bridge-actions\.js"/);
  assert.match(netlify, /for\s*=\s*"\/runtime\/sandbox-worker\.js"/);
  assert.match(netlify, /default-src 'none'/);
  assert.doesNotMatch(netlify, /for\s*=\s*"\/bridge[^"]*"[\s\S]*X-Frame-Options/i);
});

test('JS templates pass node --check, are safe, and keep bridge strictly public read-only', () => {
  const sitePath = join(skillDir, 'templates', 'site-actions.shielded.js');
  const bridgePath = join(skillDir, 'templates', 'bridge-actions.public-read.js');

  for (const filePath of [sitePath, bridgePath]) {
    execFileSync(process.execPath, ['--check', filePath], { stdio: 'pipe' });
    const src = readFileSync(filePath, 'utf8');
    assert.doesNotMatch(src, /\beval\s*\(/, `${filePath} must not use eval()`);
    assert.doesNotMatch(src, /\bnew\s+Function\s*\(/, `${filePath} must not use new Function()`);
    for (const re of SECRET_PREFIX_RES) {
      assert.doesNotMatch(src, re, `${filePath} must not contain secret prefixes`);
    }
  }

  const bridgeSrc = readFileSync(bridgePath, 'utf8');
  assert.doesNotMatch(
    bridgeSrc,
    /effect\s*:\s*["'`](?:write|irreversible)["'`][\s\S]{0,220}callerOrigins\s*:\s*(?:\[\s*["'`]\*["'`]\s*\]|PUBLIC_READ_CALLERS)/,
    'bridge-actions.public-read.js must never expose write/irreversible actions to "*"'
  );
  assert.match(bridgeSrc, /effect\s*:\s*["']read["']/);
});

test('visual templates satisfy semantic HTML, zero-CDN, token, and accessibility rules', () => {
  const html = readFileSync(join(skillDir, 'templates', 'index.html.template'), 'utf8');
  assert.match(html, /^<!doctype html>/i);
  assert.match(html, /<meta\s+name="viewport"/i);
  assert.match(html, /<main\b/i);
  const h1Matches = html.match(/<h1\b/gi) || [];
  assert.equal(h1Matches.length, 1, 'index.html.template must contain exactly one <h1>');
  assert.doesNotMatch(html, /<script\b[^>]*\bsrc=["']https?:\/\//i, 'index.html.template must not load external scripts');
  assert.doesNotMatch(html, /<link\b[^>]*\brel=["']stylesheet["'][^>]*\bhref=["']https?:\/\//i, 'index.html.template must not load external stylesheets');
  assert.doesNotMatch(html, /\bon[a-z]+\s*=/i, 'index.html.template must not contain inline event handlers');

  const styles = readFileSync(join(skillDir, 'templates', 'styles.css.template'), 'utf8');
  assert.match(styles, /:root\s*\{/);
  assert.match(styles, /--primary:/);
  assert.match(styles, /:focus-visible/);
  assert.match(styles, /prefers-reduced-motion/);

  const assistant = readFileSync(join(skillDir, 'templates', 'assistant.css.template'), 'utf8');
  assert.match(assistant, /--ns-primary:/);
  assert.match(assistant, /var\(--primary/);
  assert.match(assistant, /:focus-visible/);
  assert.match(assistant, /prefers-reduced-motion/);
});
