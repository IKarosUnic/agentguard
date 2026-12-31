import { App } from "./site-actions.js";

export class AssistantMount {
  static GREETING = "I can list Portside's fictional harbor passes and place a confirmed in-memory demo booking.";

  static DIALOGS = {
    book_order: {
      title: "Confirm demo booking?",
      sentence: "This creates a fictional in-memory booking on Portside Booking Peer v1. No payment is taken.",
      confirm: "Confirm demo booking",
      decline: "Keep browsing",
    },
  };

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("../runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("../runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      if (status) {
        status.textContent = "Assistant ready. Add your own AI provider key in settings to chat.";
      }
      return booted.engine;
    } catch (error) {
      if (status) {
        status.textContent = "The assistant could not load. You can still use the demo form directly.";
      }
      console.error("Portside v1 assistant startup failed", error);
      return null;
    }
  }

  static reviewDetails(action, args) {
    if (action === "book_order") {
      const quote = App.page.checkOrderQuote(args);
      if (!quote.ok) {
        return { refusal: quote.reason };
      }
      return {
        Pass: quote.item.name,
        Quantity: String(quote.quantity),
        "Total (demo USD)": `$${quote.totalUsd.toFixed(2)}`,
        Version: String(quote.version),
      };
    }
    return {};
  }

  static async review(items) {
    const pageOrigin = new URL(document.URL).origin;
    if (items.length > 1) {
      for (const item of items) {
        if (item.origin === pageOrigin && Object.hasOwn(AssistantMount.DIALOGS, item.action)) {
          throw new Error(`Nothing ran. "${AssistantMount.DIALOGS[item.action].confirm}" requires its own confirmation.`);
        }
      }
    }
    const own = items.length === 1 && items[0].origin === pageOrigin;
    if (own && Object.hasOwn(AssistantMount.DIALOGS, items[0].action)) {
      const details = AssistantMount.reviewDetails(items[0].action, items[0].arguments);
      if (details.refusal) {
        throw new Error(details.refusal);
      }
      const cfg = AssistantMount.DIALOGS[items[0].action];
      return new Promise((resolve) => {
        const dialog = document.createElement("dialog");
        dialog.className = "assistant-review";
        const heading = document.createElement("h2");
        heading.textContent = cfg.title;
        heading.tabIndex = -1;
        const p = document.createElement("p");
        p.textContent = cfg.sentence;
        const dl = document.createElement("dl");
        for (const [k, v] of Object.entries(details)) {
          const dt = document.createElement("dt");
          dt.textContent = k;
          const dd = document.createElement("dd");
          dd.textContent = v;
          dl.append(dt, dd);
        }
        const okBtn = document.createElement("button");
        okBtn.type = "button";
        okBtn.textContent = cfg.confirm;
        const noBtn = document.createElement("button");
        noBtn.type = "button";
        noBtn.className = "assistant-decline";
        noBtn.textContent = cfg.decline;
        okBtn.addEventListener("click", () => { dialog.close(); dialog.remove(); resolve(true); });
        noBtn.addEventListener("click", () => { dialog.close(); dialog.remove(); resolve(false); });
        dialog.append(heading, p, dl, okBtn, noBtn);
        document.body.append(dialog);
        dialog.showModal();
        heading.focus();
      });
    }
    return AssistantMount.defaultReview(items);
  }
}

if (typeof document !== "undefined") {
  AssistantMount.start();
}
