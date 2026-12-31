# AgentGuard — Demo Video Script (~1:40, OBS Studio)

- **Target length:** **1:42** (well under the 2:00 hard cap).
- **Recording setup:** Clean Chrome profile (no personal bookmarks, extensions, or open keys), 1920x1080 or 1280x720, human voice narration (no AI voice or avatar).
- **Subtitles:** Upload `docs/demo_captions.srt` directly to YouTube.

---

## Shot-by-Shot Script

### 0:00–0:15 — Hook
- **Visual:** Start on `https://agentguard-pink.vercel.app/` showing the AgentGuard header, KPI strip, and Entry Bar.
- **Narration:**
  > "Websites on the Open Agentic Web can call each other right inside your browser.
  > That also creates real risks, like silent write actions, truncated consent cards, and partner drift.
  > Meet AgentGuard: an open-source security auditor, SHA-256 pinner, and browser shield."

### 0:15–0:32 — Zero-Key Live Self-Audit
- **Visual:** Click **Audit Self** → show Score **`93 (A)`**, `0 critical`, `0 high`, and filter chips on **Findings & Fixes**.
- **Narration:**
  > "AgentGuard runs with zero build step and zero runtime dependencies.
  > You do not even need an API key to use the workbench.
  > I can audit AgentGuard itself live on Vercel, load any local folder, or inspect a public HTTPS URL.
  > Right now, AgentGuard scores 93 out of 100, Grade A, with zero critical findings."

### 0:32–0:48 — Agent Graph & Taint Paths
- **Visual:** Switch to the **Agent Graph** tab. Hover/click `guardian_front` to show the node detail drawer. Point out the dashed amber line.
- **Narration:**
  > "In the Agent Graph tab, AgentGuard renders the delegation map with pure inline SVG.
  > Dashed amber edges highlight indirect prompt-injection blast radius.
  > Here you can see which agents talk to external partners and reach mutating tools."

### 0:48–1:10 — Live Cross-Origin `v1 → v2` Drift Diff & 140-Char Preview
- **Visual:**
  1. Click **Demo Peer: v1 Clean** (loads live from `agentguard-demo-peer.netlify.app`).
  2. Open **Pin & Drift Diff** tab → click **Pin Snapshot** → confirm dialog (`Save new pin`).
  3. Click **Demo Peer: v2 Drifted** → show status **`drifted` (`critical`)**, `book_order (irreversible -> write)`, bridge `write` opened to `"*"`, unified instruction diff, and the highlighted red hidden tail past 140 characters.
- **Narration:**
  > "Now let's test live cross-origin drift against our second site on Netlify.
  > First, I load version one of Portside Booking Peer and save its SHA-256 pin.
  > Next, I switch to version two, which shares the exact same network name.
  > AgentGuard catches critical drift immediately: book order was downgraded from irreversible to write, the bridge opened writes to everyone, and new instructions appeared.
  > It also exposes the full hidden payload past the native 140-character preview."

### 1:10–1:25 — Shield Sandbox & Observable Receipts
- **Visual:** Switch to **Shield Sandbox**. Click **1. Prompt-Injected Write**, then **3. Slow Peer Timeout**, then **4. BYOK Key Canary Leak**. Pan briefly to the **Observable Execution Receipts** table.
- **Narration:**
  > "In the Shield Sandbox, every scenario runs through the real drop-in agentguard-shield wrapper.
  > Unconfirmed writes are blocked, slow timeouts return unknown outcome with zero auto-retries, and key canary leaks are blocked and redacted.
  > Every action logs a sanitized receipt with only its SHA-256 argument hash."

### 1:25–1:42 — Hardening Pack + Conformance PASS + Close
- **Visual:** Click **Hardening Pack** tab (flick quickly through `vercel.json`, `_headers`, `HARDENING_PATCHES.md`), then briefly show the green **Conformance #2** run on GitHub Actions (`Result: PASS`).
- **Narration:**
  > "Finally, the Hardening Pack generates scoped CORS headers, sandbox worker CSP, and a ready-to-copy Ubuntu Chrome conformance workflow.
  > AgentGuard passes both live cross-origin checks and upstream Stage 1 conformance on Ubuntu in scripted mode.
  > Try it live, fork it under Apache-2.0, and help make the Open Agentic Web safer."

---

## Screenshot Checklist (5 Clean Captures)
1. **01-overview-self-audit.png** — `agentguard-pink.vercel.app` top header, Entry Bar, KPI strip (`93 (A)`), and **Findings & Fixes** tab.
2. **02-agent-graph.png** — **Agent Graph** tab with `guardian_front` selected and taint path visible.
3. **03-drift-diff-140char.png** — **Pin & Drift Diff** tab after loading `v1` → pinning → loading `v2`, showing `drifted (critical)`, unified instruction diff, and highlighted red hidden tail past 140 chars.
4. **04-shield-sandbox-receipts.png** — **Shield Sandbox** tab after running all 4 scenarios with populated **Observable Execution Receipts** table.
5. **05-hardening-and-conformance.png** — **Hardening Pack** tab (`vercel.json` / `_headers`) or GitHub Actions **Conformance #2** `Result: PASS` summary.
