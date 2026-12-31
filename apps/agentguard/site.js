// Mounts the AgentGuard browser runtime assistant and provides explicit confirmation dialogs
// for `pin_peer_snapshot` and `revoke_peer_pin` (plus CRUSE multi-action bundling guard).

import { App } from "./site-actions.js";

const SVG_NS = "http://www.w3.org/2000/svg";
const EMOJI_ICON_PATHS = {
  "⚙": [
    ["circle", { cx: "8", cy: "8", r: "2.3" }],
    ["path", { d: "M8 1.8v1.6M8 12.6v1.6M1.8 8h1.6M12.6 8h1.6M3.6 3.6l1.1 1.1M11.3 11.3l1.1 1.1M12.4 3.6l-1.1 1.1M4.7 11.3l-1.1 1.1" }],
  ],
  "🧭": [
    ["circle", { cx: "8", cy: "8", r: "6" }],
    ["path", { d: "M10.8 5.2l-1.6 4-4 1.6 1.6-4 4-1.6z" }],
  ],
  "🏢": [
    ["rect", { x: "3", y: "2", width: "10", height: "12", rx: "1" }],
    ["path", { d: "M6 5h1M9 5h1M6 8h1M9 8h1M7 14v-3h2v3" }],
  ],
  "🌐": [
    ["circle", { cx: "8", cy: "8", r: "6" }],
    ["path", { d: "M2 8h12M8 2a9 9 0 0 1 0 12M8 2a9 9 0 0 0 0 12" }],
  ],
  "🔗": [
    ["path", { d: "M6.5 9.5l3-3M5.4 7.4L4 8.8a2.2 2.2 0 0 0 3.1 3.1l1.4-1.4M10.6 8.6L12 7.2a2.2 2.2 0 0 0-3.1-3.1L7.5 5.5" }],
  ],
  "⚠️": [
    ["path", { d: "M8 2L1.8 13.2h12.4L8 2zM8 6.4v3.4M8 11.6h.01" }],
  ],
  "⚠": [
    ["path", { d: "M8 2L1.8 13.2h12.4L8 2zM8 6.4v3.4M8 11.6h.01" }],
  ],
};
const EMOJI_RE = /(⚠️|⚠|⚙|🧭|🏢|🌐|🔗)/g;
const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "TEXTAREA", "INPUT", "SVG", "CODE", "PRE"]);

function makeInlineIcon(emoji) {
  const shapes = EMOJI_ICON_PATHS[emoji];
  if (!shapes) return null;
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 16 16");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "1.5");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("class", "ag-inline-icon");
  for (const [tag, attrs] of shapes) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [k, v] of Object.entries(attrs)) {
      el.setAttribute(k, v);
    }
    svg.append(el);
  }
  return svg;
}

function replaceEmojisWithSvg(root) {
  if (!root || typeof document === "undefined") return;
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
    acceptNode(node) {
      const parent = node.parentElement;
      if (!parent || SKIP_TAGS.has(parent.tagName.toUpperCase())) {
        return NodeFilter.FILTER_REJECT;
      }
      if (!node.nodeValue || !EMOJI_RE.test(node.nodeValue)) {
        EMOJI_RE.lastIndex = 0;
        return NodeFilter.FILTER_SKIP;
      }
      EMOJI_RE.lastIndex = 0;
      return NodeFilter.FILTER_ACCEPT;
    },
  });
  const nodes = [];
  let current;
  while ((current = walker.nextNode())) {
    nodes.push(current);
  }
  for (const textNode of nodes) {
    const text = textNode.nodeValue || "";
    const parts = text.split(EMOJI_RE);
    if (parts.length <= 1) continue;
    const frag = document.createDocumentFragment();
    for (const part of parts) {
      if (!part) continue;
      const icon = makeInlineIcon(part);
      frag.append(icon || document.createTextNode(part));
    }
    textNode.replaceWith(frag);
  }
}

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
      const appRoot = document.querySelector("#agent-app");
      if (appRoot && typeof MutationObserver !== "undefined") {
        replaceEmojisWithSvg(appRoot);
        const obs = new MutationObserver(() => {
          obs.disconnect();
          replaceEmojisWithSvg(appRoot);
          obs.observe(appRoot, { childList: true, subtree: true, characterData: true });
        });
        obs.observe(appRoot, { childList: true, subtree: true, characterData: true });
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
