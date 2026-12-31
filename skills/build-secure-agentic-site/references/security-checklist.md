# Security Checklist & Hosting Header Matrix

Reference checklist for **MVP Profile 0.3**, **patched-runtime security gaps**, and **AgentGuard** static audit rules (`AG-*`).

## 1. Action Effects & Write Safety (`AG-ACT-*`)

- [ ] **`AG-ACT-001` (runtime gap):** Mark risky verbs (`place`, `book`, `pay`, `buy`, `checkout`, `send`, `submit`, `delete`, `cancel`, `transfer`, `charge`, `order`, `refund`, `grant`, `revoke`, `approve`, `publish`) as `effect: "irreversible"`, never `effect: "write"`. The patched reference runtime runs `write` actions immediately without a confirmation dialog (diverging from §3.1).
- [ ] **`AG-ACT-002`:** Return structured refusals (`{ ok: false, reason, field }`) before mutating state instead of throwing errors (thrown errors report outcome `"unknown"` to the agent).
- [ ] **`AG-ACT-003`:** Provide a read-only `preCheck` and `expectedVersion` guard (plus `reviewDetails()` in `site.js`) on every `irreversible` action.
- [ ] **`AG-ACT-004`:** Never set `callerOrigins: ["*"]` on `write` or `irreversible` bridge actions.
- [ ] **`AG-ACT-005`:** Only use `callerOrigins: ["*"]` on `bridge` actions with `effect: "read"` that return strictly public, non-personal data.
- [ ] **`AG-ACT-006`:** Always declare a valid `callerOrigins` array on every bridge action (exact origins including port).
- [ ] **`AG-ACT-007` (runtime gap):** When `cruse` is enabled alongside `irreversible` actions, keep the `if (items.length > 1)` guard in `site.js review()` so irreversible actions always confirm alone.

## 2. Peer Policy, Private Context & Budgets (`AG-POL-*`)

- [ ] **`AG-POL-001`:** Set `peer_policy.mode: "closed"` with an explicit `allowed_peers` list.
- [ ] **`AG-POL-002`:** Never use wildcard `*` origins in `allowed_peers` or `deny_origins`.
- [ ] **`AG-POL-003` / `AG-POL-004`:** Use `https://` for all public peer origins; remove `http://127.0.0.1` / `localhost` URLs before public deploy.
- [ ] **`AG-POL-005`:** Peer network URLs must not end with `/`, `.json`, or `.hocon` (§3.2).
- [ ] **`AG-POL-006` / `AG-POL-007`:** Never use `sly_data: "*"` or `sly_data: true`. Use explicit directional allow-lists under `allow.to_downstream`, `allow.to_upstream`, or `allow.from_downstream`.
- [ ] **`AG-POL-008`:** Set `max_steps` to a bounded integer `<= 25` (default `12`).
- [ ] **`AG-POL-009` (runtime gap):** Define a human-readable `link_labels` entry for every peer network URL to strengthen consent card clarity.

## 3. Supply Chain, Signing & Key Boundary (`AG-SUP-*`, `AG-SIG-*`, `AG-KEY-*`)

- [ ] **`AG-SUP-001`:** Add a SHA-256/384/512 SRI digest for any `coded_tools.bundle`.
- [ ] **`AG-SUP-002`:** Scope `Access-Control-Allow-Origin: *` strictly to public agent artifacts (never `/*`).
- [ ] **`AG-SIG-001`:** Optionally sign public artifacts with Web Crypto Ed25519 (`agentguard keygen`, `agentguard sign`, `agentguard verify`). Unsigned bundles report `info` (0 penalty); malformed, tampered, origin-mismatched, or rotated signatures report `critical`.
- [ ] **`AG-KEY-001`:** Do not load untrusted third-party scripts (`<script src="https://...">`) on the same origin as visitor BYOK API keys (§4).
- [ ] **`AG-KEY-002`:** Ship a restrictive `Content-Security-Policy` without `'unsafe-inline'`, `'unsafe-eval'`, or wildcard `connect-src *`.

## 4. Secrets, PII & Hygiene (`AG-SEC-*`, `AG-PII-*`)

- [ ] **`AG-SEC-001`:** Zero hardcoded API keys, tokens, or private keys in public files (audit output redacts evidence to first 8 chars + `…`).
- [ ] **`AG-PII-001` / `AG-PII-002`:** Remove personal emails (RFC example domains are excluded) and phone numbers from public artifacts.
- [ ] **`AG-PII-003`:** Remove local filesystem paths (`/Users/...`, `/home/...`, `C:\...`, `file:///...`).
- [ ] **`AG-PII-004`:** Resolve all `${...}`, unresolved task markers, and `<placeholder>` tokens before publishing.

## 5. Graph Integrity & Indirect Injection (`AG-GRF-*`, `AG-INJ-*`, `AG-S1-*`)

- [ ] **`AG-GRF-001`–`AG-GRF-004`:** Ensure `front_man` exists as an agent, names are unique, every agent is reachable from `front_man`, and delegation has zero cycles.
- [ ] **`AG-GRF-005`:** Do not silently follow cross-origin redirects; pin the canonical HTTPS origin.
- [ ] **`AG-INJ-001`:** Isolate agents that read untrusted peer/MCP data from mutating `website_*` actions whenever possible; require confirmation for any reachable mutating action.
- [ ] **`AG-INJ-002`:** Keep agent instructions free of override/exfiltration wording.
- [ ] **`AG-S1-001`–`AG-S1-006`:** Valid network names, `1..20` networks, non-empty instructions, valid JSON, matching `hocon` basenames, and compiled `.network.json` present.

## 6. Hosting Header Matrix

| Path | `Access-Control-Allow-Origin` | `Content-Security-Policy` | `X-Frame-Options` / `frame-ancestors` |
| --- | --- | --- | --- |
| `/agent-manifest.json` | `*` | — | — |
| `/<network_name>.network.json` | `*` | — | — |
| `/links.json` | `*` | — | — |
| `/agent-mcp.json` | `*` | — | — |
| `/agentguard-signature.json` | `*` | — | — |
| `/bridge/bridge-actions.js` | `*` | — | **Must be omitted** (signed artifact, keep embeddable) |
| `/.well-known/nsdeploy.json` | `*` | — | — |
| `/.well-known/nsdeploy-agent.json` | `*` | — | — |
| `/runtime/sandbox-worker.js` | — | `default-src 'none'; script-src blob:; connect-src 'none'; worker-src 'none'` | — |
| `/index.html` | — | Strict starter CSP (`default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'` + explicit `connect-src` / `frame-src` origins) | Optional on main page only |
| `/bridge/*` | — | Do **not** block embedding by partner sites | **Must be omitted** (never `DENY` or `SAMEORIGIN`) |

> **Subpath `.well-known/*` note:** Static hosts such as Netlify may omit dot-subfolders under subpaths (e.g. `/v1/.well-known/*`). Serve `.well-known/*` at the domain root.

## 7. Honest Limits & Runtime Disclosures

- **140-character consent card truncation:** The patched reference runtime's native peer-delegation card truncates requests at 140 characters and strips the URL scheme. Use `preflightPeerCheck()` from `agentguard-shield` when you need `fullOriginWithScheme`, `fullPayload`, and `exceedsNativePreview`.
- **Ed25519 browser feature detection:** Web Crypto Ed25519 is supported in Node.js 24 and modern Chromium/Firefox/Safari. Older runtimes return `status: "unsupported_runtime"` (fail-closed) without crashing.
- **Same-origin BYOK boundary (§4):** Shield key canaries live in closure memory and are never persisted or logged, but any untrusted script running on the same origin shares JS memory.
- **Scripted conformance disclosure:** `check_site.mjs --scripted-only` skips the live model request (`P2` = `INFO`). Supply a real provider key to confirm `P2`.
