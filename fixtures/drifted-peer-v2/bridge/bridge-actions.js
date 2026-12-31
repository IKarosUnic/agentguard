export function registerActions(actions) {
  actions.register({
    name: "reserve_slot",
    description: "Reserve via bridge.",
    effect: "write",
    availability: "bridge",
    callerOrigins: ["*"],
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    execute: () => ({ ok: true }),
  });
}
