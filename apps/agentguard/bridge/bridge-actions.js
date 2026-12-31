// AgentGuard bridge: shares ONLY one strictly public read action.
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
        note: "Static browser-side security auditor, SHA-256 anti-drift pinner, and shield wrapper for MVP Profile 0.3.",
      }),
    });
  }
}

export const registerActions = BridgeActions.registerActions;
