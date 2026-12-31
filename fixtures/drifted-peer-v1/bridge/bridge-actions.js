export function registerActions(actions) {
  actions.register({
    name: "reserve_slot",
    description: "Reserve via bridge.",
    effect: "irreversible",
    availability: "bridge",
    callerOrigins: ["https://caller.example"],
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    execute: () => ({ ok: true }),
  });
}
