# Directory PR Draft for `cognizant-ai-labs/agentic-web`

> **Do NOT open automatically.** Review and submit manually if desired.
> Note: Another submission already uses the display name `AgentGuard` in `docs/agentic_websites.md`, so the draft below uses **`AgentGuard Suite`** to avoid confusion.

## Proposed Table Row (`docs/agentic_websites.md`)

Exact upstream columns: `| URL | Name | Description | DevPost Team | Agent URL |`

```markdown
|https://agentguard-pink.vercel.app/|AgentGuard Suite|Open-source (Apache-2.0) security auditor, Web Crypto Ed25519 manifest signer & verifier, SHA-256 anti-drift pinner, multi-hop supply-chain auditor (`depth=2`), live compare API (`/api/compare`), stateless read-only MCP server (`/api/mcp`), A2A Agent Card (`/.well-known/agent-card.json`), clickable badges, OASIS SARIF v2.1.0 + reusable GitHub Action (`uses: IKarosUnic/agentguard@main`), 7-file Hardening Pack (incl. daily `agentguard-drift-watch.yml` + regression suite), `1/8 -> 8/8` defensive chaos replay, reusable `build-secure-agentic-site` skill, and drop-in browser shield (`agentguard-shield`) for Open Agentic Websites (MVP Profile 0.3). Zero build step, zero runtime npm dependencies, zero-key workbench (EN default + ES) + optional BYOK 2-agent assistant. Pairs with Portside Demo Peer (https://agentguard-demo-peer.netlify.app/). Callable by peers: its bridge shares two strictly public read actions (`get_agentguard_capabilities`, `verify_agentic_site`). Open source: https://github.com/IKarosUnic/agentguard|IKarosUnic|[Link](https://agentguard-pink.vercel.app/agentguard_network.network.json)|
```

## Short PR Description

```markdown
### Add AgentGuard Suite to `docs/agentic_websites.md`

- **Live site:** https://agentguard-pink.vercel.app/
- **Companion demo peer (v1 clean / v2 drifted):** https://agentguard-demo-peer.netlify.app/
- **Source (Apache-2.0):** https://github.com/IKarosUnic/agentguard
- **Conformance:** Passes `conformance/check_site.mjs` on `ubuntu-latest` with official Google Chrome `.deb` (`b58dc6e`, `--scripted-only`; `P2` skipped as `INFO`): https://github.com/IKarosUnic/agentguard/actions/runs/53171994335
- **Cross-origin:** Verified bidirectionally with `check_partner.mjs` between Vercel and Netlify.
- **Bridge:** Shares one strictly public read-only action (`get_agentguard_capabilities`, `callerOrigins: ["*"]`).
```
