# AgentGuard — Demo Video Script (~1:48, OBS Studio)

- **Target length:** **1:48** (under the 2:00 hard cap).
- **Recording setup:** Clean Chrome profile (no personal bookmarks, extensions, or open keys), 1920x1080 or 1280x720, human voice narration (no AI voice or avatar).
- **Subtitles:** Upload `docs/demo_captions.srt` directly to YouTube.

---

## Shot-by-Shot Script

### 0:00–0:15 — Hook
- **Visual:** Start on `https://agentguard-pink.vercel.app/` showing the AgentGuard header, KPI strip, and Entry Bar.
- **Narration:**
  > "Websites on the Open Agentic Web can call each other right inside your browser.
  > That creates real risks: silent writes, truncated consent cards, and partner drift.
  > Meet AgentGuard: an open-source auditor, signer, pinner, and browser shield."

### 0:15–0:32 — Zero-Key Self-Audit, 2-Hop Peer Chain & Agent Graph
- **Visual:** Click **Audit Self** → show Simple View verdict (`en` default), toggle **Technical** (`91 (A)`), then show **Linked Peers (2-Hop)** and **Agent Graph** with `guardian_front` selected.
- **Narration:**
  > "It runs with zero build step, zero runtime dependencies, and zero API key needed.
  > Right now, AgentGuard scores 91 out of 100, Grade A, with zero critical findings.
  > It checks linked partners two hops deep, and the inline SVG Agent Graph highlights prompt-injection blast radius."

### 0:32–0:58 — Live Ed25519 Signature & `v1 → v2` Drift Diff
- **Visual:**
  1. Click **Demo Peer: v1 Clean** → open **Pin & Drift Diff** → point at green **`Valid Ed25519`** badge.
  2. Click **Pin Snapshot** → confirm dialog.
  3. Click **Demo Peer: v2 Drifted** → show red **`Tampered / tampered_artifact`** badge, **`drifted` (`critical`)**, `book_order (irreversible -> write)`, unified instruction diff, and the red hidden tail past 140 chars.
- **Narration:**
  > "Now let's verify our live partner site on Netlify.
  > Version one passes Ed25519 signature verification on first visit, and I save its SHA-256 pin.
  > When I switch to version two, AgentGuard catches real cryptographic tampering immediately.
  > It also flags critical drift: book order dropped from irreversible to write, bridge writes opened to everyone, and hidden text sits past 140 characters."

### 0:58–1:24 — Unshielded `1/8` vs Shielded `8/8` Attack Replay
- **Visual:** Open **Shield Sandbox** → click **Run Attack Replay (8 Scenarios)** → show **`1 / 8`** vs **`8 / 8`** scoreboard, scroll briefly through scenarios and **Observable Execution Receipts**.
- **Narration:**
  > "In the Shield Sandbox, one click runs eight live attack scenarios.
  > The unshielded runtime passes only one out of eight, where irreversible actions already confirm.
  > AgentGuard Shield passes eight out of eight: blocking silent writes, canary leaks, wildcard bridge calls, duplicate writes, timeouts without retries, and tampered manifests.
  > Every call writes a sanitized receipt with only its SHA-256 argument hash."

### 1:24–1:48 — Hardening Pack (7 Files), MCP Server, Action & Close
- **Visual:** Open **Hardening Pack** → click `agentguard-drift-watch.yml`, point at **Copy Badge**, **Developer Endpoints** (`/api/mcp`, `/api/compare`, `agent-card.json`), and `uses: IKarosUnic/agentguard@main`.
- **Narration:**
  > "The Hardening Pack generates seven ready-to-drop files, including a daily drift-watch workflow that opens GitHub issues automatically.
  > You also get a stateless read-only MCP server, a live compare API, clickable badges, and shareable report links.
  > AgentGuard passes live cross-origin checks and upstream Stage 1 conformance in scripted mode.
  > Try it live under Apache-2.0 and help secure the Open Agentic Web."

---

## Screenshot Checklist (5 Clean Captures)
1. **01-overview-self-audit.png** — `agentguard-pink.vercel.app` top header, KPI strip (`93 (A)`), and **Findings & Fixes** tab.
2. **02-agent-graph.png** — **Agent Graph** tab with `guardian_front` selected and taint path visible.
3. **03-ed25519-and-drift.png** — **Pin & Drift Diff** tab after loading `v1` → pinning → loading `v2`, showing `Tampered / tampered_artifact`, `drifted (critical)`, instruction diff, and red hidden tail past 140 chars.
4. **04-chaos-replay-1-to-8.png** — **Shield Sandbox** tab showing **Unshielded `1 / 8` vs Shielded `8 / 8`** scoreboard and scenario list.
5. **05-hardening-sarif-action.png** — **Hardening Pack** tab showing `agentguard-security.test.mjs`, **Export SARIF v2.1.0**, and `uses: IKarosUnic/agentguard@main`.
