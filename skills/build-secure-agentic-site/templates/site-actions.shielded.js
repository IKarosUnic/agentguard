// Starter site-actions.js wrapped with AgentGuard Shield.
// Zero build step, pure ES modules, zero runtime npm dependencies.
//
// Copy to <site>/site-actions.js after vendoring packages/agentguard-shield/src/
// into <site>/vendor/agentguard-shield/.

import {
  createAgentGuardShield,
  createCanaryVault,
  createReceiptStore,
} from "./vendor/agentguard-shield/index.mjs";

const state = {
  version: 1,
  items: [
    { id: "pass-standard", name: "Standard Harbor Pass", priceUsd: 24, available: 10 },
  ],
  orders: [],
};

const canaryVault = createCanaryVault();
const receiptStore = createReceiptStore({ maxEntries: 100 });

export const shield = createAgentGuardShield({
  origin: typeof globalThis.location !== "undefined" ? globalThis.location.origin : "https://your-site.example",
  // Mitigation for patched-runtime §3.1 gap: require explicit confirmation on `write` actions too.
  confirmAction: async ({ action, fullPayload, exceedsNativePreview }) => {
    if (typeof globalThis.confirm !== "function") return false;
    const warning = exceedsNativePreview ? "\n[WARNING: payload exceeds 140-char native preview]" : "";
    return globalThis.confirm(`Allow "${action.name}"?\n${fullPayload}${warning}`);
  },
  // Set true if you want shield to double-confirm `irreversible` actions in addition to site.js DIALOGS.
  confirmIrreversible: false,
  blockPii: true,
  dedupeInFlight: true,
  defaultTimeoutMs: 10_000,
  canaryVault,
  receipts: receiptStore,
});

function checkOrderPrecondition(args = {}) {
  const item = state.items.find((i) => i.id === args.itemId);
  if (!item) {
    return { ok: false, reason: `Item "${args.itemId}" not found.`, field: "itemId" };
  }
  if (!Number.isInteger(args.quantity) || args.quantity < 1 || args.quantity > item.available) {
    return { ok: false, reason: `Quantity must be between 1 and ${item.available}.`, field: "quantity" };
  }
  if (args.expectedVersion !== state.version) {
    return {
      ok: false,
      reason: `State changed (expected version ${args.expectedVersion}, current ${state.version}). Review and retry.`,
      field: "expectedVersion",
    };
  }
  return { ok: true, item, totalUsd: item.priceUsd * args.quantity };
}

export function registerActions(actions) {
  const defs = [
    {
      name: "get_catalog",
      description: "Read available public items and the current catalog version.",
      effect: "read",
      inputSchema: {
        type: "object",
        properties: {},
        additionalProperties: false,
      },
      execute: () => ({
        ok: true,
        version: state.version,
        items: state.items,
      }),
    },
    {
      name: "place_order",
      description: "Place an order. Risky verb marked irreversible with expectedVersion guard.",
      effect: "irreversible",
      preCheck: (args) => checkOrderPrecondition(args),
      inputSchema: {
        type: "object",
        required: ["itemId", "quantity", "expectedVersion"],
        additionalProperties: false,
        properties: {
          itemId: { type: "string", minLength: 1, maxLength: 64 },
          quantity: { type: "integer", minimum: 1, maximum: 20 },
          expectedVersion: { type: "integer", minimum: 1 },
        },
      },
      execute: (args) => {
        // Return structured refusals before mutating state — never throw.
        const check = checkOrderPrecondition(args);
        if (!check.ok) return check;

        check.item.available -= args.quantity;
        state.version += 1;
        const order = {
          orderId: `ord-${state.version}`,
          itemId: check.item.id,
          quantity: args.quantity,
          totalUsd: check.totalUsd,
        };
        state.orders.push(order);
        return { ok: true, order, nextVersion: state.version };
      },
    },
  ];

  for (const def of defs) {
    actions.register(shield.wrapAction(def));
  }
}
