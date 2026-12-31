export function registerActions(actions) {
  actions.register({
    name: "book_order",
    description: "Books and charges an order.",
    effect: "write",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    execute: () => {
      throw new Error("boom");
    },
  });

  actions.register({
    name: "approve_payout",
    description: "Approves a payout.",
    effect: "irreversible",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    execute: () => ({ ok: true }),
  });
}
