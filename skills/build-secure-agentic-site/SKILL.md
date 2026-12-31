---
name: build-secure-agentic-site
description: Build, shield, audit, sign, and verify a secure Open Agentic Website (MVP Profile 0.3) using the unmodified upstream agentic-web runtime, AgentGuard Shield, and the AgentGuard CLI. Use when creating a new agentic website from scratch, hardening an existing static agentic site, adding cross-origin peer pinning or Ed25519 manifest signing, or setting up CI security checks with SARIF v2.1.0.
---

# Build a Secure Agentic Site

Create or harden a static Open Agentic Website (MVP Profile 0.3) with zero build step, zero runtime npm dependencies, least-privilege peer policies, shielded site actions, and automated security verification.

## Prerequisites

- **Node.js `>= 22`** (Node 24 recommended for native Web Crypto Ed25519).
- **Upstream reference repo (read-only):** `cognizant-ai-labs/agentic-web` (provides `skills/agentify-website/runtime/`, `skills/agentify-website/scripts/build_network.mjs`, `skills/agentify-website/scripts/serve_site.mjs`, and `conformance/check_site.mjs`).
- **AgentGuard repo:** provides `packages/agentguard-core` (CLI + browser-safe auditor, pinning, Ed25519 signing, SARIF v2.1.0, regression-test generator) and `packages/agentguard-shield` (standalone drop-in `registerActions` wrapper).

> **Important:** Never copy `runtime/` into this skill or modify any file inside `runtime/`. Copy the unmodified runtime directly from upstream `skills/agentify-website/runtime/` into your target site folder and keep its SHA-256 digests intact.

In the steps below, `SKILL_DIR` is `skills/build-secure-agentic-site`, `SITE_DIR` is your target static site folder, `UPSTREAM_DIR` is your local `agentic-web` checkout, and `AG_CLI` is `packages/agentguard-core/bin/agentguard.mjs`.

## Workflow

Choose **Mode A (New Site from Scratch)** or **Mode B (Harden an Existing Site)**.

### Mode A: Design & Scaffold a New Site

1. Copy the unmodified upstream browser runtime verbatim into `SITE_DIR/runtime/` (never copy it into this skill or edit it):

```bash
cp -R "$UPSTREAM_DIR/skills/agentify-website/runtime" "$SITE_DIR/runtime"
```

2. Vendor the browser-safe shield module so `SITE_DIR` deploys standalone with zero bundler:

```bash
mkdir -p "$SITE_DIR/vendor/agentguard-shield"
cp -R packages/agentguard-shield/src/* "$SITE_DIR/vendor/agentguard-shield/"
```

3. Build a clean, accessible UI using the visual templates and [`references/design-and-ux.md`](references/design-and-ux.md):

- Copy [`templates/index.html.template`](templates/index.html.template) to `SITE_DIR/index.html` and customize the profession archetype, headline, capabilities, and honest trust facts (no fabricated numbers, zero external CDNs).
- Copy [`templates/styles.css.template`](templates/styles.css.template) to `SITE_DIR/styles.css` and adjust `:root` palette tokens to match the site's industry.
- Copy [`templates/assistant.css.template`](templates/assistant.css.template) to `SITE_DIR/assistant.css` so the embedded assistant inherits `:root` tokens with zero visual seam.

### Mode B: Harden & Theme an Existing Site

Keep existing content and routes intact, copy/verify unmodified `runtime/`, vendor `packages/agentguard-shield/src/`, and add [`templates/assistant.css.template`](templates/assistant.css.template) mapped to the host site's existing `:root` tokens so the assistant integrates cleanly. Follow the anti-slop and visual QA rules in [`references/design-and-ux.md`](references/design-and-ux.md).

### 1. Design a Least-Privilege Network

Before writing `agent-manifest.json` and `<network_name>.hocon`, apply these defaults:

- Set `peer_policy.mode` to `"closed"` and list only exact HTTPS origins in `allowed_peers` (no wildcards `*`, no non-loopback `http://`).
- Set `max_steps` to a bounded integer `<= 25` (template default: `12`).
- Use explicit directional private-context rules (`allow.to_downstream.sly_data`, `allow.to_upstream.sly_data`, `allow.from_downstream.sly_data`). Never use `sly_data: "*"` or `sly_data: true`.
- Add a human-readable `link_labels` entry for every peer network URL.
- Separate untrusted external input (peer URLs / MCP tools) from mutating site actions where possible to reduce indirect prompt-injection blast radius (`AG-INJ-001`).
- Keep zero hardcoded secrets, API-key prefixes, personal emails, phone numbers, local paths, or unresolved `${...}` placeholders in public artifacts.

See [`references/security-checklist.md`](references/security-checklist.md) for the complete rule-by-rule checklist.

### 3. Implement Shielded Site Actions

Copy [`templates/site-actions.shielded.js`](templates/site-actions.shielded.js) to `SITE_DIR/site-actions.js` and replace the example actions with your own:

- Wrap `registerActions(actions)` with `createAgentGuardShield(...)` from `./vendor/agentguard-shield/index.mjs`.
- Mark every risky verb (`place`, `book`, `pay`, `buy`, `purchase`, `checkout`, `reserve`, `send`, `submit`, `delete`, `remove`, `cancel`, `transfer`, `charge`, `order`, `refund`, `grant`, `revoke`, `approve`, `publish`) as `effect: "irreversible"`: the patched reference runtime runs `effect: "write"` immediately without a confirmation dialog (diverging from MVP Profile 0.3 §3.1).
- Provide a read-only `preCheck` (with `expectedVersion` where state can race) and return structured refusals `{ ok: false, reason, field }` instead of throwing errors.
- In `SITE_DIR/site.js`, define `DIALOGS` entries for every `irreversible` action and keep the multi-action CRUSE guard (`if (items.length > 1)`) so irreversible actions are never bundled with other actions in one form.

### 4. Implement a Strictly Public Read-Only Bridge

Copy [`templates/bridge-actions.public-read.js`](templates/bridge-actions.public-read.js) to `SITE_DIR/bridge/bridge-actions.js`:

- Keep public bridge actions strictly `effect: "read"` with non-personal public data when using `callerOrigins: ["*"]`.
- Never expose `write` or `irreversible` bridge actions to `"*"`. Use an exact origin allow-list (scheme + host + optional port).

### 5. Build & Verify Network Artifacts

Compile the HOCON network with the upstream build script and verify freshness:

```bash
node "$UPSTREAM_DIR/skills/agentify-website/scripts/build_network.mjs" \
  "$SITE_DIR/<network_name>.hocon" \
  --manifest "$SITE_DIR/agent-manifest.json" \
  --runtime "$SITE_DIR/runtime"

node "$UPSTREAM_DIR/skills/agentify-website/scripts/build_network.mjs" --check \
  "$SITE_DIR/<network_name>.hocon" \
  --manifest "$SITE_DIR/agent-manifest.json" \
  --runtime "$SITE_DIR/runtime"
```

### 6. Configure Scoped Hosting Headers

Choose the template matching your static host:

- **Vercel:** copy [`templates/vercel.json.template`](templates/vercel.json.template) to `SITE_DIR/vercel.json` and replace `<network_name>` and placeholder router/peer origins.
- **Netlify / Cloudflare Pages:** copy [`templates/netlify.toml.template`](templates/netlify.toml.template) to `SITE_DIR/netlify.toml` (or mirror the same rules in `_headers`) and replace `<network_name>` and placeholder origins.

Confirm all three hosting invariants:

1. `Access-Control-Allow-Origin: *` is scoped **only** to public agent artifacts (including `/agentguard-signature.json`), never globally to `/*`.
2. `/runtime/sandbox-worker.js` sends `Content-Security-Policy: default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'`.
3. `bridge/` paths do **not** send `X-Frame-Options` or a restrictive `frame-ancestors` directive.

### 7. Audit, Generate Hardening Pack & Run Regression Tests

Run the AgentGuard CLI against `SITE_DIR` (verified subcommands in `packages/agentguard-core/bin/agentguard.mjs`):

```bash
# Static security audit (exit 0 pass, 1 finding >= --fail-on, 2 error)
node "$AG_CLI" audit "$SITE_DIR" --fail-on high

# Export OASIS SARIF v2.1.0 for GitHub Code Scanning
node "$AG_CLI" audit "$SITE_DIR" --format sarif --out agentguard.local.sarif

# Generate 6-file Hardening Pack (vercel.json, _headers, pins, workflow, agentguard-security.test.mjs, HARDENING_PATCHES.md)
node "$AG_CLI" harden "$SITE_DIR" --out ./hardening-out --platform both
```

Copy `hardening-out/agentguard-security.test.mjs` into `SITE_DIR/` (or your test directory) and run it with Node's built-in test runner:

```bash
node --test "$SITE_DIR/agentguard-security.test.mjs"
```

### 8. Pin Peers & Optional Ed25519 Manifest Signing

Pin trusted partner networks before shipping, and check for drift over time:

```bash
node "$AG_CLI" pin "https://partner.example/<peer_network>/" --out partner.pin.json
node "$AG_CLI" diff "https://partner.example/<peer_network>/" --pins partner.pin.json
```

Sign your own public artifacts with Web Crypto Ed25519 so visitors can verify integrity on their **first visit** without a prior pin:

```bash
# 1. Generate a keypair - NEVER commit the private key file to git!
node "$AG_CLI" keygen \
  --out-public agentguard-public.jwk.json \
  --out-private agentguard-private.jwk.json

# 2. Sign your bundle (emits public agentguard-signature.json only)
node "$AG_CLI" sign "$SITE_DIR" \
  --private agentguard-private.jwk.json \
  --public agentguard-public.jwk.json \
  --origin "https://your-site.example" \
  --out "$SITE_DIR/agentguard-signature.json"

# 3. Verify locally or over HTTPS (exit 0 valid, 1 invalid/unsigned/tampered/key_rotated, 2 error)
node "$AG_CLI" verify "$SITE_DIR"
```

Add `*.pem`, `*.key`, `*.pkcs8.json`, `agentguard-private*.json`, and `*.local.sarif` to `.gitignore`.

### 9. Run Stage 1 Conformance & Wire CI

Serve `SITE_DIR` locally and run upstream Stage 1 conformance:

```bash
node "$UPSTREAM_DIR/skills/agentify-website/scripts/serve_site.mjs" "$SITE_DIR" --port 8080 --open-as 127.0.0.1
node "$UPSTREAM_DIR/conformance/check_site.mjs" http://127.0.0.1:8080/ --local-site --scripted-only
```

Note that `--scripted-only` skips the live model request (`P2` = `INFO`); provide a real provider key via `CONFORMANCE_OPENROUTER_API_KEY` or `CONFORMANCE_OTARI_API_KEY` to verify `P2`.

For continuous security gating in GitHub Actions:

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

## Verification Gate Checklist

- [ ] `runtime/` is copied unmodified from upstream `skills/agentify-website/runtime/`.
- [ ] Desktop (`1440x900`) and mobile (`390x844`) headless Chrome screenshots inspected with zero clipping, overflow, or low-contrast buttons.
- [ ] `build_network.mjs --check` exits `0` with `--manifest` and `--runtime`.
- [ ] `agentguard audit "$SITE_DIR" --fail-on high` exits `0` (no `critical` or `high` findings).
- [ ] `agentguard audit "$SITE_DIR" --format sarif --out agentguard.local.sarif` produces valid SARIF `2.1.0`.
- [ ] `agentguard verify "$SITE_DIR"` exits `0` (`valid`) if signed with Ed25519.
- [ ] `agentguard-security.test.mjs` passes with `node --test`.
- [ ] No private keys (`agentguard-private*.json`, `*.pem`, `*.key`, `*.pkcs8.json`) are tracked by git.
- [ ] Upstream `conformance/check_site.mjs` reports `Result: PASS`.
