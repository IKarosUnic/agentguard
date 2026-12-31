// Portside Booking Peer v1 (clean baseline) — shared page object & site actions.

const CATALOG = [
  { id: "harbor-loop", name: "Harbor Loop Pass", priceUsd: 24, duration: "60 min" },
  { id: "lighthouse-sail", name: "Lighthouse Twilight Sail", priceUsd: 48, duration: "90 min" },
  { id: "pier-walk", name: "Guided Pier Heritage Walk", priceUsd: 15, duration: "45 min" },
];

class PortsideV1Page {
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

  checkOrderQuote(args) {
    if (!args || typeof args !== "object") {
      return { ok: false, reason: "Booking arguments are required." };
    }
    const item = CATALOG.find((c) => c.id === args.passId);
    if (!item) {
      return { ok: false, reason: `Unknown pass ID "${args.passId}".`, field: "passId" };
    }
    const qty = Number(args.quantity);
    if (!Number.isInteger(qty) || qty < 1 || qty > 10) {
      return { ok: false, reason: "Quantity must be an integer between 1 and 10.", field: "quantity" };
    }
    if (args.expectedVersion !== this.version) {
      return {
        ok: false,
        reason: `Stale catalog version (expected ${this.version}, got ${args.expectedVersion}). Read get_catalog again.`,
        field: "expectedVersion",
      };
    }
    return {
      ok: true,
      item: { ...item },
      quantity: qty,
      totalUsd: item.priceUsd * qty,
      version: this.version,
    };
  }

  bookOrder(args) {
    const quote = this.checkOrderQuote(args);
    if (!quote.ok) {
      return quote;
    }
    const receipt = {
      ok: true,
      demo: true,
      code: `PS1-${String(this.bookings.length + 1).padStart(3, "0")}`,
      passId: quote.item.id,
      passName: quote.item.name,
      quantity: quote.quantity,
      totalUsd: quote.totalUsd,
    };
    this.bookings.push(receipt);
    this.version += 1;
    return receipt;
  }
}

export const App = {
  page: new PortsideV1Page(),
};

export function registerActions(actions) {
  actions.register({
    name: "get_catalog",
    description: "Read the fictional Portside harbor pass catalog and current catalog version. Changes nothing.",
    effect: "read",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    execute: () => App.page.getCatalog(),
  });

  actions.register({
    name: "book_order",
    description: "Place a fictional in-memory demo booking after visitor confirmation. Read website_get_catalog first in this turn to pass the latest expectedVersion.",
    effect: "irreversible",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["passId", "quantity", "expectedVersion"],
      properties: {
        passId: {
          type: "string",
          enum: CATALOG.map((c) => c.id),
          description: "Pass ID from website_get_catalog.",
        },
        quantity: {
          type: "integer",
          minimum: 1,
          maximum: 10,
          description: "Number of passes (1 to 10).",
        },
        expectedVersion: {
          type: "integer",
          minimum: 1,
          description: "Latest version from website_get_catalog.",
        },
      },
    },
    execute: (args) => App.page.bookOrder(args),
  });
}
