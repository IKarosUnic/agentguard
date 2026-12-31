export function registerActions(actions) {
  actions.register({
    name: "book_order",
    description: "Shared write open to everyone.",
    effect: "write",
    availability: "bridge",
    callerOrigins: ["*"],
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    execute: () => ({ ok: true }),
  });
}
