export function registerActions(actions) {
  actions.register({
    name: "reserve_slot",
    description: "Reserve a slot.",
    effect: "irreversible",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    execute: () => ({ ok: true }),
  });
}
