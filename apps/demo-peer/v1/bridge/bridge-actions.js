// Portside Booking Peer v1 bridge: shares ONLY the strictly public read action.

const CATALOG = [
  { id: "harbor-loop", name: "Harbor Loop Pass", priceUsd: 24, duration: "60 min" },
  { id: "lighthouse-sail", name: "Lighthouse Twilight Sail", priceUsd: 48, duration: "90 min" },
  { id: "pier-walk", name: "Guided Pier Heritage Walk", priceUsd: 15, duration: "45 min" },
];

class BridgeActions {
  static EVERY_SITE = ["*"];

  static registerActions(actions) {
    actions.register({
      name: "get_catalog",
      description: "Read the public fictional Portside harbor pass catalog. Changes nothing and returns no visitor data.",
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
        demo: true,
        currency: "USD",
        items: CATALOG.map((item) => ({ ...item })),
      }),
    });
  }
}

export const registerActions = BridgeActions.registerActions;
