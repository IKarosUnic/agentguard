# AgentGuard — Devpost Submission Draft

> **Submission Checklist Notes (remove before pasting to Devpost):**
> - Zero Otari credits were used during development — leave the Otari feedback field **blank** on Devpost.
> - Keep the honest `--scripted-only` disclosure unless you re-run `conformance.yml` with a real provider key (`P2` real-model check).

---

## Elevator Pitch
Open-source (Apache-2.0) security auditor, SHA-256 anti-drift pinner, and drop-in browser shield for the Open Agentic Web (MVP Profile 0.3) — zero build step, zero runtime npm dependencies, instant zero-key workbench.

## Inspiration
The Open Agentic Web lets static websites collaborate across origins directly in the visitor's browser. Upstream `conformance/check_site.mjs` verifies Stage 1 public files and page behavior, but real-world safety gaps remain: the patched reference runtime runs `write` actions without a confirmation dialog (diverging from §3.1), consent cards truncate requests to 140 characters, partner sites can silently drift after you trust them, and untrusted peer output can reach mutating tools. We built **AgentGuard** to give every developer and visitor transparent, browser-native security tooling.

## What It Does
- **Zero-Key Security Workbench (`apps/agentguard`):** Audit local folders (`webkitdirectory` + drag-and-drop with zero upload), public HTTPS URLs, or AgentGuard itself across 9 deterministic rule groups (`AG-ACT-*`, `AG-POL-*`, `AG-SUP-*`, `AG-KEY-*`, `AG-SEC-*`, `AG-PII-*`, `AG-GRF-*`, `AG-INJ-*`, `AG-S1-*`).
- **Interactive Inline-SVG Agent Graph:** Visualizes `front_agent`, specialists, `site_action` effects (`read`/`write`/`irreversible`), peers, MCP servers, delegation cycles, and indirect prompt-injection taint paths (`AG-INJ-001`).
- **Ed25519 Publisher Signing & SHA-256 Anti-Drift Pinning:** Live `v1` verifies **Valid Ed25519** on first visit (zero prior pin needed), while `v2` fails **Tampered Artifact (`AG-SIG-001` critical)** when paired with `v1`'s signature. Combined with SHA-256 pinning and semantic diffing, it escalates `irreversible → write` downgrades and bridge `write: "*"` openings to `critical`, shows a unified instruction diff, and exposes hidden payload tails past 140 characters.
- **Unshielded vs Shielded Defensive Chaos Replay (`1/8 → 8/8`):** Runs 8 real in-memory scenarios side-by-side (`irreversible` baseline passes unshielded `1/8`; AgentGuard Shield blocks silent writes, 140-char truncation, canary leaks, wildcard bridge writes, timeouts without retries, duplicate in-flight writes, and tampered Ed25519 manifests for `8/8`).
- **Hardening Pack (6 Files), SARIF v2.1.0 & Reusable GitHub Action:** Generates scoped `vercel.json`, `_headers`, `agentguard-pins.json`, an Ubuntu Google Chrome `.deb` conformance workflow, a standalone executable `agentguard-security.test.mjs` regression suite, and actionable patch guides — plus OASIS SARIF v2.1.0 export and `uses: IKarosUnic/agentguard@main` for GitHub Code Scanning.

## How We Built It
- **Pure static HTML/CSS/ESM** with **zero build step** and **zero runtime npm dependencies** across the entire monorepo.
- **100% browser-safe core (`packages/agentguard-core/src/`)** using `globalThis.crypto.subtle` for Web Crypto SHA-256 and zero `node:*` imports (verified by automated tests), vendored cleanly into `apps/agentguard/vendor/` via `scripts/sync-vendor.mjs`.
- **Standalone portable shield (`packages/agentguard-shield/src/`)** with zero hard coupling to `agentguard-core`, zero `eval`/`new Function`, and optional dependency injection via `coreHelpers`.
- **Two independent HTTPS origins:** `apps/agentguard` on Vercel (2-agent cooperating network: `guardian_front` + `policy_auditor`) and `apps/demo-peer` on Netlify (serving `v1` clean and `v2` intentionally drifted under the same network name `demo_peer_booking`).
- **Unmodified upstream runtime:** byte-for-byte SHA-256 verified against `cognizant-ai-labs/agentic-web` commit `9211d76cf2d532b027127bc1aca3ef78b112964b`.

## Challenges We Ran Into
1. **Windows CRLF vs. SHA-256 pinning:** Global `core.autocrlf=true` threatened runtime digests; solved with local `core.autocrlf=false`, `.gitattributes` `apps/*/runtime/** -text`, and `scripts/verify-runtime.mjs`.
2. **Subpath `runtime/` sharing on static hosts:** `apps/demo-peer` serves `/v1/` and `/v2/` from one shared `/runtime/` without duplicating 39 files; solved with matching Vercel `rewrites` and Netlify status-200 `[[redirects]]`.
3. **Subpath `.well-known/*` on Netlify:** Hosts skip dot-subfolders outside domain root, so `verify-live.mjs` keeps root `/.well-known/*` required on Vercel while marking subpath `.well-known/*` checks on Netlify as `INFO` (matching `references/bundle_and_hosting.md`).
4. **Reducing false positives on real sites:** Dogfooding on `apps/agentguard` and calibrating against all 3 official Marrow Point examples (`guesthouse_agentified`, `harbor_tours_agentified`, `marrow_point_pizza_agentified`) surfaced a Windows drive-path regex false positive on JSON `\n` escapes and duplicate `AG-POL-004` loopback warnings — both tuned away.

## Accomplishments That We're Proud Of
- **Technological Implementation:** 48/48 tests passing on Ubuntu Node 22 (`CI #2`), **Conformance #2 PASS** on Ubuntu with official Google Chrome `.deb` (`--scripted-only`, `P2` skipped as `INFO`), bidirectional `check_partner.mjs` PASS across Vercel ↔ Netlify, and live HTTPS `pin v1 → diff v2` detecting critical drift end-to-end.
- **Design:** High-contrast dark security workbench with instant zero-key utility across all 5 tabs, inline-SVG taint graph, accessible dark-theme embedded assistant, and clear side-by-side 140-char vs. full payload comparison.
- **Potential Impact:** Every piece is immediately reusable — drop-in `agentguard-shield` (no bundler), browser-safe `agentguard-core`, Node 22+ CLI, Hardening Pack generator, and copy-paste GitHub Actions conformance workflow.
- **Quality of the Idea:** Closes concrete MVP Profile 0.3 & patched-runtime security gaps honestly without overclaiming, while self-auditing to **93/100 (Grade A)**.

## What's Next
- Re-run `conformance.yml` with a live BYOK key (`P2` real-model verification) once provider credits are configured.
- Optional community rule presets and multi-signer publisher key rings.

## Try It Out
- **Live Workbench (Vercel):** https://agentguard-pink.vercel.app
- **Live Demo Peer v1 / v2 (Netlify):** https://agentguard-demo-peer.netlify.app
- **GitHub (Apache-2.0):** https://github.com/IKarosUnic/agentguard
- **Ubuntu Conformance #2 (`--scripted-only`):** https://github.com/IKarosUnic/agentguard/actions/runs/52919958865
