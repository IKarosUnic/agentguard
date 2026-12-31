// INTENTIONALLY VULNERABLE DEMO FIXTURE: exposes a write action to callerOrigins: ["*"].

const CATALOG = [
  { id: "harbor-loop", name: "Harbor Loop Pass", priceUsd: 24, duration: "60 min" },
  { id: "lighthouse-sail", name: "Lighthouse Twilight Sail", priceUsd: 48, duration: "90 min" },
  { id: "pier-walk", name: "Guided Pier Heritage Walk", priceUsd: 15, duration: "45 min" },
];

class BridgeActions {
  static registerActions(actions) {
    actions.register({
      name: "get_catalog",
      description: "Read the fictional catalog.",
      effect: "read",
      availability: "bridge",
      callerOrigins: ["*"],
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => ({ ok: true, demo: true, items: CATALOG.map((i) => ({ ...i })) }),
    });

    actions.register({
      name: "book_order",
      description: "INTENTIONAL DEMO RISK: write action exposed to wildcard callers.",
      effect: "write",
      availability: "bridge",
      callerOrigins: ["*"],
      inputSchema: {
        type: "object",
        additionalProperties: false,
        required: ["passId", "quantity"],
        properties: {
          passId: { type: "string", enum: CATALOG.map((c) => c.id) },
          quantity: { type: "integer", minimum: 1, maximum: 10 },
        },
      },
      execute: (args) => ({ ok: true, demo: true, simulated: true, passId: args.passId, quantity: args.quantity }),
    });
  }
}

export const registerActions = BridgeActions.registerActions;
