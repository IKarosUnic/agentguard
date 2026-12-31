// Strictly public read-only bridge starter for <site>/bridge/bridge-actions.js.
//
// Security invariant:
//   - Only expose non-personal, strictly public `effect: "read"` actions with callerOrigins: ["*"].
//   - NEVER expose `write` or `irreversible` bridge actions to "*".
//   - If a partner-scoped write is ever required, list exact origins (scheme + host + optional port).

export const PUBLIC_READ_CALLERS = ["*"];

// Example for partner-scoped actions (uncomment and customize if needed):
// export const TRUSTED_PARTNER_CALLERS = ["https://trusted-partner.example"];

export function registerActions(actions) {
  actions.register({
    name: "get_public_capabilities",
    description: "Read this site's public version and supported read-only capabilities.",
    effect: "read",
    availability: "bridge",
    callerOrigins: PUBLIC_READ_CALLERS,
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    execute: () => ({
      ok: true,
      name: "Your Agentic Site",
      version: "1.0.0",
      sharedActions: ["get_public_capabilities"],
    }),
  });
}
