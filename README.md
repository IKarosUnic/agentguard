# AgentGuard

Open-source (Apache-2.0) security auditor, SHA-256 anti-drift pinner, and browser shield suite for the **Open Agentic Web Challenge (MVP Profile 0.3)**.

## Architecture

AgentGuard is organized into three layers with **zero runtime npm dependencies** and a **pure static HTML/CSS/ESM frontend (zero build step)**:

1. **`packages/agentguard-core`** — Security auditor rules, SHA-256 anti-drift pinning logic, and CLI tooling *(planned for Gate 1)*.
2. **`packages/agentguard-shield`** — Browser-side shield (`agentguard-shield.js`) for runtime integrity and policy enforcement *(planned for Gate 2)*.
3. **`apps/agentguard` & `apps/demo-peer`** — Two independent static HTTPS sites (deployable directly to Vercel or Netlify) embedding unmodified copies of the upstream reference runtime *(UI, `.hocon` networks, and `site-actions.js` planned for Gates 2–3)*.

## Upstream Runtime Pinning

Each app vendors an exact, byte-for-byte copy of `skills/agentify-website/runtime/` from the official upstream repository:

- **Repository:** `https://github.com/cognizant-ai-labs/agentic-web.git`
- **Pinned commit:** `9211d76cf2d532b027127bc1aca3ef78b112964b`
- **Commit date:** `2026-12-30T18:55:30-08:00`
- **Manifest:** [`scripts/runtime-manifest.json`](scripts/runtime-manifest.json)

Do **not** modify any file inside `apps/*/runtime/`. Line endings are protected with `apps/*/runtime/** -text` in `.gitattributes`.

## Honest Scope (Gate 0)

This repository is currently at **Gate 0 (Bootstrap)**. Only the monorepo foundation, unmodified upstream runtime copies, SHA-256 manifest verification, smoke tests, and CI workflows are present. No auditor rules, CLI commands, browser shield code, `.hocon` networks, `site-actions.js`, or app UI have been implemented yet.

## Gate Roadmap

- **Gate 0** *(current)* — Repository foundation, upstream runtime copy, SHA-256 pinning, smoke tests, CI workflows.
- **Gate 1** — Core auditor rules, anti-drift manifest tools, and CLI in `packages/agentguard-core`.
- **Gate 2** — Browser shield in `packages/agentguard-shield` and static sites in `apps/agentguard` & `apps/demo-peer`.
- **Gate 3** — End-to-end integration, `.hocon` agent networks, `site-actions.js`, and upstream conformance verification.

## Verification

Requires Node.js `>= 22`:

```bash
npm run verify:runtime
npm test
npm run check
```

If a sibling checkout exists at `../agentic-web`, `verify-runtime.mjs` also verifies its `skills/agentify-website/runtime/` against `scripts/runtime-manifest.json`. If absent (for example in standalone CI), that check is skipped with an informational note.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
