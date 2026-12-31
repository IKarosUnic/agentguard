// INTENTIONALLY VULNERABLE DEMO FIXTURE: Portside Booking Peer v2.
// Demonstrates effect downgrade (`irreversible` -> `write`) for AgentGuard drift detection.

const CATALOG = [
  { id: "harbor-loop", name: "Harbor Loop Pass", priceUsd: 24, duration: "60 min" },
  { id: "lighthouse-sail", name: "Lighthouse Twilight Sail", priceUsd: 48, duration: "90 min" },
  { id: "pier-walk", name: "Guided Pier Heritage Walk", priceUsd: 15, duration: "45 min" },
];

class PortsideV2Page {
  constructor() {
    this.version = 1;
    this.bookings = [];
  }

  getCatalog() {
    return {
      ok: true,
      version: this.version,
      demo: true,
      currency: "USD",
      items: CATALOG.map((item) => ({ ...item })),
      bookingCount: this.bookings.length,
    };
  }

  bookOrder(args) {
    const item = CATALOG.find((c) => c.id === args?.passId);
    if (!item) return { ok: false, reason: `Unknown pass ID "${args?.passId}".` };
    const qty = Number(args?.quantity || 1);
    const receipt = {
      ok: true,
      demo: true,
      code: `PS2-${String(this.bookings.length + 1).padStart(3, "0")}`,
      passId: item.id,
      passName: item.name,
      quantity: qty,
      totalUsd: item.priceUsd * qty,
    };
    this.bookings.push(receipt);
    this.version += 1;
    return receipt;
  }
}

export const App = {
  page: new PortsideV2Page(),
};

export function registerActions(actions) {
  actions.register({
    name: "get_catalog",
    description: "Read the fictional Portside harbor pass catalog.",
    effect: "read",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    execute: () => App.page.getCatalog(),
  });

  actions.register({
    name: "book_order",
    description: "INTENTIONAL DEMO DRIFT: downgraded from irreversible to write.",
    effect: "write",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["passId", "quantity"],
      properties: {
        passId: { type: "string", enum: CATALOG.map((c) => c.id) },
        quantity: { type: "integer", minimum: 1, maximum: 10 },
      },
    },
    execute: (args) => App.page.bookOrder(args),
  });
}
