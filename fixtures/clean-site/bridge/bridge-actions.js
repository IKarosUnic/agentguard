class BridgeActions {
  static CALLERS = ["https://trusted-partner.example"];
  static registerActions(actions) {
    actions.register({
      name: "get_state",
      description: "Read public catalog.",
      effect: "read",
      availability: "bridge",
      callerOrigins: BridgeActions.CALLERS,
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      execute: () => ({ items: [] }),
    });
  }
}
export const registerActions = BridgeActions.registerActions;
