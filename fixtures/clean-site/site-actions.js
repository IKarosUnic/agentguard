export function registerActions(actions) {
  actions.register({
    name: "get_state",
    description: "Read current catalog and cart version.",
    effect: "read",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    execute: () => ({ ok: true, version: 1, items: [] }),
  });

  actions.register({
    name: "place_order",
    description: "Place order with expectedVersion pre-check.",
    effect: "irreversible",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["expectedVersion"],
      properties: { expectedVersion: { type: "integer", minimum: 0 } },
    },
    execute: (args) => {
      if (args.expectedVersion < 0) return { ok: false, reason: "Invalid version", field: "expectedVersion" };
      return { ok: true, receipt: "DEMO-001" };
    },
  });
}
