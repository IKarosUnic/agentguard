// Mounts the AgentGuard browser runtime assistant and provides explicit confirmation dialogs
// for `pin_peer_snapshot` and `revoke_peer_pin` (plus CRUSE multi-action bundling guard).

import { App } from "./site-actions.js";

export class AssistantMount {
  static GREETING =
    "I can audit loaded site bundles for MVP Profile 0.3 security risks, check SHA-256 peer pins, run live shield sandbox demos, and generate hardening packs.";

  static DIALOGS = {
    pin_peer_snapshot: {
      title: "Save this SHA-256 peer pin?",
      sentence: "Saving this pin sets the trusted baseline in this browser's localStorage. Future drift will trigger re-consent warnings.",
      confirm: "Save new pin",
      decline: "Keep previous pin",
    },
    revoke_peer_pin: {
      title: "Remove saved SHA-256 pin?",
      sentence: "Removing this pin resets the peer to first_seen on your next verification check.",
      confirm: "Remove pin",
      decline: "Keep pinned",
    },
  };

  static async start() {
    const status = document.querySelector("#assistant-status");
    const siteBase = new URL("./", import.meta.url).href;
    try {
      const { boot } = await import("./runtime/index.js");
      const booted = await boot("#agent-app", {
        originUrl: siteBase,
        sandboxWorkerUrl: new URL("runtime/sandbox-worker.js", siteBase).href,
      });
      AssistantMount.engine = booted.engine;
      AssistantMount.defaultReview = booted.engine.onActionConfirm;
      booted.engine.onActionConfirm = AssistantMount.review;
      const needsKey =
        !booted.engine.mockLLM &&
        !booted.engine.publisherFundedLLM &&
        (!booted.engine.byokKey || booted.engine.byokKey === "demo");
      if (status) {
        status.textContent = needsKey
          ? "Optional assistant ready — add your own BYOK key (OpenRouter, Gemini, Otari, or any OpenAI-compatible CORS endpoint) in AI model settings below. All workbench tabs work without a key."
          : "Assistant connected to AgentGuard.";
      }
      if (!needsKey) {
        const first = document.querySelector("#ns-msgs .ns-msg.bot");
        if (first) first.textContent = AssistantMount.GREETING;
      }
      return booted.engine;
    } catch (error) {
      if (status) {
        status.textContent = "The assistant could not load. All workbench tabs still work directly.";
      }
      console.error("AgentGuard assistant startup failed", error);
      return null;
    }
  }

  static reviewDetails(action, args) {
    if (action === "pin_peer_snapshot") {
      const check = App.page.checkPinPrecondition(args || {});
      if (!check.ok) return { refusal: check.reason };
      return {
        Origin: check.origin,
        "Network URL": check.networkUrl,
        "Pin status": check.status,
        "SHA-256 (prefix)": `${check.digest.slice(0, 16)}…`,
        "SHA-256 (full)": check.digest,
        Changes: check.changedFields.length > 0 ? check.changedFields.join("; ") : "None / initial pin",
      };
    }
    if (action === "revoke_peer_pin") {
      const check = App.page.checkRevokePrecondition(args || {});
      if (!check.ok) return { refusal: check.reason };
      return {
        Origin: check.origin,
        "Network URL": check.networkUrl,
        "SHA-256 (prefix)": `${check.digest.slice(0, 16)}…`,
      };
    }
    return {};
  }

  static async openConfirmDialog(actionName, args = {}) {
    const cfg = AssistantMount.DIALOGS[actionName];
    if (!cfg) return false;
    const details = AssistantMount.reviewDetails(actionName, args);
    if (details.refusal) {
      return { ok: false, reason: details.refusal };
    }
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
      const actionsRow = document.createElement("div");
      actionsRow.style.marginTop = "16px";
      const okBtn = document.createElement("button");
      okBtn.type = "button";
      okBtn.textContent = cfg.confirm;
      okBtn.className = "dialog-confirm-btn";
      const noBtn = document.createElement("button");
      noBtn.type = "button";
      noBtn.textContent = cfg.decline;
      noBtn.className = "assistant-decline";
      okBtn.addEventListener("click", () => { dialog.close(); dialog.remove(); resolve(true); });
      noBtn.addEventListener("click", () => { dialog.close(); dialog.remove(); resolve(false); });
      dialog.addEventListener("cancel", () => { dialog.remove(); resolve(false); });
      actionsRow.append(okBtn, noBtn);
      dialog.append(heading, p, dl, actionsRow);
      document.body.append(dialog);
      dialog.showModal();
      heading.focus();
    });
  }

  static async review(items) {
    const pageOrigin = new URL(document.URL).origin;
    if (items.length > 1) {
      for (const item of items) {
        if (item.origin === pageOrigin && Object.hasOwn(AssistantMount.DIALOGS, item.action)) {
          throw new Error(`Nothing ran. "${AssistantMount.DIALOGS[item.action].confirm}" requires its own confirmation, never bundled in a form.`);
        }
      }
    }
    const own = items.length === 1 && items[0].origin === pageOrigin;
    if (own && Object.hasOwn(AssistantMount.DIALOGS, items[0].action)) {
      const details = AssistantMount.reviewDetails(items[0].action, items[0].arguments);
      if (details.refusal) throw new Error(details.refusal);
      return AssistantMount.openConfirmDialog(items[0].action, items[0].arguments);
    }
    return AssistantMount.defaultReview(items);
  }
}

if (typeof document !== "undefined") {
  AssistantMount.start();
}
