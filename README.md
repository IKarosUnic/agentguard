# AgentGuard

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Live App](https://img.shields.io/badge/Live%20App-Vercel-000000.svg)](https://agentguard-pink.vercel.app)
[![Demo Peer](https://img.shields.io/badge/Demo%20Peer-Netlify-00C7B7.svg)](https://agentguard-demo-peer.netlify.app)
[![Ubuntu Conformance #4](https://img.shields.io/badge/Conformance%20%234-PASS%20(scripted--only)-15803d.svg)](https://github.com/IKarosUnic/agentguard/actions/runs/53171994335)

Open-source (Apache-2.0) **security auditor, SHA-256 anti-drift pinner, and drop-in browser shield** for the **Open Agentic Web Challenge (MVP Profile 0.3)**.

- **Repository:** [github.com/IKarosUnic/agentguard](https://github.com/IKarosUnic/agentguard)
- **Live Workbench (Vercel):** [agentguard-pink.vercel.app](https://agentguard-pink.vercel.app)
- **Live Demo Peer v1 / v2 (Netlify):** [agentguard-demo-peer.netlify.app](https://agentguard-demo-peer.netlify.app)
- **Ubuntu Conformance Run #4 (`b58dc6e`):** [Actions Run #53171994335](https://github.com/IKarosUnic/agentguard/actions/runs/53171994335) *(`--scripted-only`; `P2` skipped as `INFO`)*

## Why AgentGuard?

Upstream `conformance/check_site.mjs` checks that an agentic site meets Stage 1 public file and page criteria. AgentGuard complements it by auditing and defending against the **security gaps Stage 1 and the patched reference runtime do not catch**:

- **`write` actions running without a confirmation dialog** (patched runtime divergence from MVP Profile 0.3 §3.1).
- **Consent card truncation at 140 characters** and stripped URL schemes (AgentGuard surfaces full `https://` origin + full untruncated payload).
- **Over-permissive bridge writes** (`callerOrigins: ["*"]` on `write` / `irreversible` actions).
- **Private context over-sharing** (`sly_data: "*"` or boolean `true`).
- **Missing SRI digests** on `coded_tools.bundle` and third-party scripts sharing origin with visitor BYOK API keys (§4).
- **Indirect prompt-injection blast radius** (agents reaching both untrusted peer/MCP input and mutating tools).
- **Silent peer drift** (SHA-256 pinning + semantic diffing that escalates `irreversible → write` downgrades and widened bridge origins to `critical`).
- **Signed manifest integrity (Web Crypto Ed25519):** Detects unsigned, tampered, origin-mismatched, and key-rotated deployments (`AG-SIG-001`) even on a visitor's **first visit** — complementing SHA-256 anti-drift pinning.
- **Unshielded vs Shielded Defensive Chaos Replay (`1/8 → 8/8`):** 8 real in-memory scenarios proving exactly what AgentGuard Shield closes versus the patched reference runtime.
- **Unknown outcomes on timeout/throw** (mutating actions never auto-retry).
- **CI-native reporting & regression tests:** Exports **OASIS SARIF v2.1.0**, ships a reusable composite GitHub Action (`uses: IKarosUnic/agentguard@main`), and auto-generates a standalone `agentguard-security.test.mjs` suite per site.

## Architecture

Zero runtime npm dependencies, pure ES modules (`"type": "module"`), Node.js `>= 22`, and a **zero-build static HTML/CSS/ESM frontend**:

1. **`packages/agentguard-core`** — Browser-safe static auditor (`AG-ACT-*`, `AG-POL-*`, `AG-SUP-*`, `AG-KEY-*`, `AG-SEC-*`, `AG-PII-*`, `AG-GRF-*`, `AG-INJ-*`, `AG-S1-*`), canonical Web Crypto SHA-256 pinning/diffing, Hardening Pack generator, and Node.js 22+ CLI.
2. **`packages/agentguard-shield`** — Standalone, drop-in browser-safe wrapper for `registerActions(actions)` with JSON Schema validation, secret canary & PII scanning, bridge caller origin checks, `write` confirmation gate, timeout/`unknownOutcome` semantics, observable execution receipts, and peer preflight verification.
3. **`apps/agentguard` & `apps/demo-peer`** — Two independent static HTTPS origins:
   - **`apps/agentguard/`**: 5-tab zero-key security workbench (Findings, inline-SVG Agent Graph, Pin & Drift Diff, Shield Sandbox + Receipts, Hardening Pack) + 2-agent network (`guardian_front` + `policy_auditor`) + optional BYOK assistant (OpenRouter, Gemini API, Otari, or any OpenAI-compatible CORS endpoint).
   - **`apps/demo-peer/`**: Fictional **Portside Booking Peer** serving `/v1/` (clean baseline) and `/v2/` (intentionally drifted & risky demo fixture) under the same network name `demo_peer_booking`.

## 2-Minute Quickstart

### 1. Zero-Key Web App
Open [https://agentguard-pink.vercel.app](https://agentguard-pink.vercel.app) — **no API key required**:
- Click **Audit Self** to dogfood AgentGuard's live Vercel artifacts.
- Click **Load Local Folder** (`webkitdirectory` or drag-and-drop) to audit any static site 100% locally with zero upload.
- Click **Demo Peer: v1 Clean** → **Pin Snapshot** → **Demo Peer: v2 Drifted** to inspect live cross-origin drift detection (`irreversible → write`, bridge `write: "*"`, unified instruction diff, and the `>140`-character payload preview).

### 2. CLI (`audit`, `pin`, `diff`, `harden`, `keygen`, `sign`, `verify`)
```bash
node packages/agentguard-core/bin/agentguard.mjs audit apps/demo-peer/v1
node packages/agentguard-core/bin/agentguard.mjs audit apps/demo-peer/v2 --format sarif --out report.local.sarif
node packages/agentguard-core/bin/agentguard.mjs pin https://agentguard-demo-peer.netlify.app/v1/ --out v1.pin.json
node packages/agentguard-core/bin/agentguard.mjs diff https://agentguard-demo-peer.netlify.app/v2/ --pins v1.pin.json
node packages/agentguard-core/bin/agentguard.mjs harden apps/agentguard --out ./hardening-out --platform both

# Ed25519 manifest signing (NEVER commit the private key)
node packages/agentguard-core/bin/agentguard.mjs keygen --out-public pub.jwk.json --out-private agentguard-private.jwk.json
node packages/agentguard-core/bin/agentguard.mjs sign ./my-site --private agentguard-private.jwk.json --origin https://my-site.example --out ./my-site/agentguard-signature.json
node packages/agentguard-core/bin/agentguard.mjs verify https://agentguard-demo-peer.netlify.app/v1/
```

### 2b. Reusable GitHub Action + SARIF Upload
```yaml
- uses: IKarosUnic/agentguard@main
  with:
    target: .
    fail-on: high
    format: sarif
    sarif-output: agentguard.sarif
- if: always()
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: agentguard.sarif
```

### 2c. Live Vercel Serverless API, Stateless MCP Server & Clickable Badges
Zero-dependency Node 22 functions deployed with `apps/agentguard/` (strict `https://` + anti-SSRF DNS check on every hop + 5 MB cap + 64 KB POST cap + zero BYOK key forwarding):
- **`GET /api/audit?url=<https-url>&format=json|sarif|bundle&depth=1|2&maxPeers=5`** — Audits any public HTTPS site server-side (zero browser CORS limits), capturing real HTTP headers, fail-closed cross-origin `redirectTrace`, optional 2-hop `peerChain`, `transitiveRisk`, and `effectiveVerdict`.
- **`GET /api/compare?baseline=<url1>&candidate=<url2>`** & **`POST /api/compare`** — Compares two live HTTPS sites (or a caller-supplied `agentguard-pins.json` snapshot against a live candidate) for semantic drift, instruction diffs, action-effect downgrades, and Ed25519 signature regressions.
- **`GET|POST /api/mcp`** — Stateless, read-only JSON-RPC 2.0 MCP server (`protocolVersion: "2025-03-26"`) exposing 3 tools: `audit_agentic_site`, `verify_site_signature`, and `compare_agentic_sites`.
- **`GET /.well-known/agent-card.json`** — A2A Agent Card describing AgentGuard Suite's MCP endpoint, bridge oracle, and skills.
- **`GET /api/badge?url=<https-url>&depth=1|2`** — Emits an Edge-cached SVG badge showing live score, grade, Ed25519 status, redirect traps, or peer risk (clickable to a shareable `?url=` report):
  ```markdown
  [![AgentGuard Security Score](https://agentguard-pink.vercel.app/api/badge?url=https%3A%2F%2Fagentguard-demo-peer.netlify.app%2Fv1%2F)](https://agentguard-pink.vercel.app/?url=https%3A%2F%2Fagentguard-demo-peer.netlify.app%2Fv1%2F)
  ```

### 3. Drop-In Shield Wrapper (`site-actions.js`)
Wrap upstream `registerActions(actions)` without editing `runtime/`:
```js
import { createAgentGuardShield } from "./vendor/agentguard-shield/index.mjs";

const shield = createAgentGuardShield({
  confirmAction: ({ action, fullPayload }) => window.confirm(`Allow ${action.name}?\n${fullPayload}`),
  blockPii: true,
  dedupeInFlight: true,
});

export function registerActions(actions) {
  actions.register(shield.wrapAction(myActionDefinition));
}
```

### 5. Reusable Agent Skill (`skills/build-secure-agentic-site/`)
Point a coding agent at [`skills/build-secure-agentic-site/SKILL.md`](skills/build-secure-agentic-site/SKILL.md) to scaffold a new secure-by-default Open Agentic Website or harden an existing one. The skill references upstream `skills/agentify-website/runtime/` without duplicating it, includes both a full MVP Profile 0.3 + patched-runtime security checklist and a calm design/UX guide (`references/design-and-ux.md`), and provides 7 ready-to-drop templates (HTML, CSS, assistant theming, shielded actions, public read-only bridges, Vercel, and Netlify).

### 6. Ubuntu Conformance Workflow (Google Chrome `.deb`)
Copy [`.github/workflows/conformance.yml`](.github/workflows/conformance.yml) into your repo to run upstream `conformance/check_site.mjs` on `ubuntu-latest` with official Google Chrome `.deb` (not Snap) and upload `conformance-report.json`.

## Verification Results

| Check | Target | Result |
| --- | --- | --- |
| **Local / CI Test Suite** (Node 22/24) | `npm run check` (`verify:runtime` + `verify:vendor` + tests) | **PASS** — 77/77 tests passed (incl. `stress.test.mjs`, `api.test.mjs`, `actions.test.mjs`, `i18n.test.mjs`, `skill.test.mjs`) |
| **Conformance #4** (`ubuntu-latest`, Chrome `.deb`, `b58dc6e`) | `https://agentguard-pink.vercel.app/` (`--scripted-only`) | **PASS** (`P2` skipped as `INFO`) |
| **`verify:live`** (cross-origin HTTPS) | Vercel + Netlify (incl. `/api/mcp`, `/api/compare`, `agent-card.json`, traps) | **32/32 required PASS**, 0 failed, 4 info |
| **`check_partner.mjs`** (bidirectional HTTPS) | `agentguard ↔ demo-peer v1` & `→ v2` | **PASS** (`EXIT 0` all directions) |
| **Local `audit`** | `apps/agentguard` | **91/100 (Grade A)** — `critical: 0, high: 0` |
| **Live HTTPS `audit`** | `demo-peer v1` vs `v2` | **93/100 (A)** vs **2/100 (F)** |
| **Live HTTPS `diff v1 → v2`** | Netlify `v1` pin vs `v2` | **Drifted (`critical`)** — caught downgrade, bridge `*`, instruction diff |
| **Marrow Point calibration** (read-only) | `guesthouse` / `harbor_tours` / `pizza` | **73/100 (C)** / **68/100 (D)** / **73/100 (C)** |

## Known Limitations & Security Boundaries

- **Does not replace `conformance/check_site.mjs` or a professional security audit.** AgentGuard performs deterministic static analysis, SHA-256 pinning, and action-wrapper enforcement.
- **Does not patch the reference runtime's 140-character consent card.** AgentGuard's `preflightPeerCheck()` and UI expose `fullOriginWithScheme` and the full untruncated payload alongside the native preview.
- **Same-origin JS threat boundary (§4).** Registered key canaries live in closure memory and are never persisted, logged, or returned; however, untrusted third-party scripts loaded on the same origin share the browser JS memory boundary.
- **Open auditor CSP (`connect-src 'self' https:`).** `apps/agentguard` allows `connect-src 'self' https:` solely because it audits arbitrary public HTTPS URLs and supports open BYOK providers. Fixed-partner sites should use the tighter per-origin allowlist generated by the Hardening Pack.
- **Ed25519 browser feature detection.** Web Crypto Ed25519 is supported in Node.js 24 and modern Chromium/Firefox/Safari; older runtimes gracefully report `unsupported_runtime` (fail-closed) without crashing.
- **`P2` real-model check skipped in scripted CI run.** Conformance #4 ran with `--scripted-only` (`P2` = `INFO`); add `CONFORMANCE_OPENROUTER_API_KEY` or `CONFORMANCE_OTARI_API_KEY` as a repo secret to run a live model check.
- **No backend, user accounts, or browser extension.** All pins and receipts stay in browser-local storage.

## Local Development (Two Distinct Hostnames)

```bash
# Terminal 1 — AgentGuard
node ../agentic-web/skills/agentify-website/scripts/serve_site.mjs apps/agentguard --port 8080 --open-as 127.0.0.1

# Terminal 2 — Portside Demo Peer (v1 & v2)
node ../agentic-web/skills/agentify-website/scripts/serve_site.mjs apps/demo-peer --port 8081 --open-as localhost
```

## 2-Step Static Deployment

1. Deploy `apps/demo-peer` first as a static project (Base/Publish directory: `apps/demo-peer`, no build command).
2. Wire the live peer URL into `apps/agentguard`, rebuild, deploy `apps/agentguard` (Root Directory: `apps/agentguard`, no build command), and verify:
   ```bash
   node scripts/set-peer-url.mjs https://<demo-peer-domain> --build
   npm run verify:live -- https://<agentguard-domain> https://<demo-peer-domain>
   ```

## License & Attribution

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for upstream reference runtime details and attribution for architectural patterns inspired by `IKarosUnic/FaultGraph-BX` (MIT License: defensive chaos replay pattern, OASIS SARIF v2.1.0 export structure, and auto-generated regression-test concept; zero BoxLang code copied).
