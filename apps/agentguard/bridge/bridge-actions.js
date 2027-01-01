// AgentGuard bridge: shares ONLY strictly public read-only actions.
// Exposes zero visitor pins, zero receipts, and zero browser storage access.

class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "get_agentguard_capabilities",
      description: "Read AgentGuard's public version, supported audit rule categories, and workbench link. Returns static public metadata only; no visitor data.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => ({
        ok: true,
        name: "AgentGuard",
        version: "0.1.0",
        license: "Apache-2.0",
        ruleCategories: [
          "actions (AG-ACT-*)",
          "policy & budgets (AG-POL-*)",
          "supply-chain & CORS (AG-SUP-*)",
          "key boundary & CSP (AG-KEY-*)",
          "secrets (AG-SEC-*)",
          "PII & hygiene (AG-PII-*)",
          "graph & cycles (AG-GRF-*)",
          "prompt-injection taint (AG-INJ-*)",
          "stage-1 advisory (AG-S1-*)",
        ],
        sandboxScenarios: [
          "prompt_injection_write",
          "long_payload_140",
          "slow_peer_timeout",
          "canary_key_leak",
        ],
        endpoints: {
          audit: "/api/audit",
          compare: "/api/compare",
          badge: "/api/badge",
          mcp: "/api/mcp",
          agentCard: "/.well-known/agent-card.json",
        },
        note: "Static browser-side security auditor, SHA-256 anti-drift pinner, stateless MCP server, and shield wrapper for MVP Profile 0.3.",
      }),
    });

    actions.register({
      name: "verify_agentic_site",
      description: "Verify a public HTTPS Open Agentic Website via AgentGuard's stateless /api/audit oracle and return a compact security verdict (score, grade, Ed25519 status, and optional 2-hop peer risk). Read-only; accesses zero visitor storage.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.EVERY_SITE,
      inputSchema: {
        type: "object",
        required: ["url"],
        additionalProperties: false,
        properties: {
          url: {
            type: "string",
            format: "uri",
            maxLength: 500,
            description: "Public https:// URL of the Open Agentic Website to verify.",
          },
          depth: {
            type: "integer",
            minimum: 1,
            maximum: 2,
            description: "1 for root site only (default), 2 to also check linked HTTPS peers.",
          },
        },
      },
      execute: async (args) => {
        const rawUrl = typeof args?.url === "string" ? args.url.trim() : "";
        if (!rawUrl) {
          return { ok: false, reason: "Missing required argument: url." };
        }
        let parsed;
        try {
          parsed = new URL(rawUrl);
        } catch {
          return { ok: false, reason: "Invalid URL syntax." };
        }
        if (parsed.protocol !== "https:") {
          return { ok: false, reason: `Only https:// URLs are allowed (received "${parsed.protocol}").` };
        }
        if (parsed.username || parsed.password) {
          return { ok: false, reason: "URLs with embedded credentials are not allowed." };
        }

        const depth = args?.depth === 2 ? 2 : 1;
        const base =
          typeof globalThis.location !== "undefined" && /^https?:$/.test(globalThis.location.protocol)
            ? globalThis.location.origin
            : "";
        const apiUrl = `${base}/api/audit?url=${encodeURIComponent(parsed.href)}&depth=${depth}`;

        try {
          const res = await fetch(apiUrl, {
            method: "GET",
            credentials: "omit",
            headers: { Accept: "application/json" },
          });
          let data = null;
          try {
            data = await res.json();
          } catch {
            return { ok: false, reason: `Oracle returned non-JSON response (HTTP ${res.status}).` };
          }
          if (!res.ok || !data?.ok) {
            return { ok: false, reason: data?.error || `Oracle request failed (HTTP ${res.status}).` };
          }

          const counts = data.audit?.summary?.counts || {};
          const ed25519Status = data.audit?.metadata?.signatureVerification?.status || "unsigned";
          const peerChain = Array.isArray(data.peerChain) ? data.peerChain : [];
          return {
            ok: true,
            url: parsed.href,
            verdict: data.effectiveVerdict || "caution",
            score: data.audit?.summary?.score ?? null,
            grade: data.audit?.summary?.grade ?? null,
            ed25519Status,
            criticalCount: Number(counts.critical || 0),
            highCount: Number(counts.high || 0),
            transitiveRisk: Boolean(data.transitiveRisk),
            redirectedCrossOrigin: Boolean(data.redirectedCrossOrigin),
            peerChainSummary: peerChain.map((p) => ({
              origin: p.origin,
              verdict: p.verdict,
              score: p.score,
              ed25519Status: p.ed25519Status,
              redirectedCrossOrigin: Boolean(p.redirectedCrossOrigin),
            })),
          };
        } catch (err) {
          return { ok: false, reason: err?.message || "Failed to reach /api/audit oracle." };
        }
      },
    });
  }
}

export const registerActions = BridgeActions.registerActions;
