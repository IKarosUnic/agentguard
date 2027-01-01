// AgentGuard Workbench UI controller (pure static ESM, zero build step).

import { renderAgentGraph } from "./graph-view.js";
import { LANG_STORAGE_KEY, STRINGS, buildSimpleVerdict, resolveInitialLanguage } from "./i18n.js";
import { App, OVERSIZED_DEMO_PAYLOAD } from "./site-actions.js";
import { AssistantMount } from "./site.js";
import { DEMO_PEER_ORIGIN } from "./config.js";

const TEXT_EXTS = [".json", ".js", ".mjs", ".html", ".hocon", ".css", ".toml", ".txt", ".md"];
const VIEW_MODE_KEY = "agentguard.viewMode.v1";
const SHARE_ORIGIN = "https://agentguard-pink.vercel.app";
const REDIRECT_TRAP_URL = `${DEMO_PEER_ORIGIN}/v2/redirect-trap`;
const MCP_SNIPPET = `curl -sS -X POST ${SHARE_ORIGIN}/api/mcp -H "Content-Type: application/json" -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'`;
let activePackIndex = 0;
let viewMode = "simple";
let currentLang = "en";

try {
  const savedMode = globalThis.localStorage?.getItem(VIEW_MODE_KEY);
  if (savedMode === "simple" || savedMode === "tech") viewMode = savedMode;
  currentLang = resolveInitialLanguage(globalThis.localStorage);
} catch {
  currentLang = "en";
}

function el(tag, props = {}, children = []) {
  const node = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (k === "className") node.className = v;
    else if (k === "textContent") node.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") node.addEventListener(k.slice(2).toLowerCase(), v);
    else node.setAttribute(k, String(v));
  }
  for (const child of Array.isArray(children) ? children : [children]) {
    if (child !== null && child !== undefined) node.append(child);
  }
  return node;
}

function downloadText(filename, content) {
  const blob = new Blob([content], { type: "text/plain;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.append(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

function renderOversizedPreview() {
  const nativeEl = document.querySelector("#preview-native");
  const fullEl = document.querySelector("#preview-full");
  if (!nativeEl || !fullEl) return;
  const head = OVERSIZED_DEMO_PAYLOAD.slice(0, 140);
  const tail = OVERSIZED_DEMO_PAYLOAD.slice(140);
  nativeEl.textContent = `${head}…`;
  fullEl.replaceChildren(
    document.createTextNode(head),
    el("span", { className: "hidden-tail", textContent: tail })
  );
}

function renderFindings(state) {
  const t = STRINGS[currentLang];
  const listEl = document.querySelector("#findings-list");
  const notesEl = document.querySelector("#coverage-notes");
  const targetEl = document.querySelector("#findings-target");
  if (!state.audit) return;

  targetEl.textContent = `${t.targetPrefix} ${state.label}`;
  const sevFilter = document.querySelector("#filter-sev").value;
  const basisFilter = document.querySelector("#filter-basis").value;
  const filtered = state.audit.findings.filter(
    (f) => (sevFilter === "all" || f.severity === sevFilter) && (basisFilter === "all" || f.basis === basisFilter)
  );

  if (filtered.length === 0) {
    listEl.replaceChildren(el("p", { className: "muted", textContent: t.noFindingsMatch }));
  } else {
    listEl.replaceChildren(
      ...filtered.map((f) => {
        const header = el("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:6px;" }, [
          el("span", { className: `pill pill-${f.severity}`, textContent: f.severity }),
          el("strong", { textContent: `${f.id} — ${f.title}` }),
          el("span", { className: "pill", textContent: f.basis }),
          el("span", { className: "muted", textContent: f.specRef }),
        ]);
        const loc = el("div", { className: "muted", textContent: `${t.locationPrefix} ${f.location}${f.evidence ? ` · ${t.evidencePrefix} ${f.evidence}` : ""}` });
        const msg = el("p", { style: "margin:6px 0;", textContent: f.message });
        const rem = el("p", { className: "finding-fix", textContent: `${t.fixPrefix} ${f.remediation}` });
        const copyBtn = el("button", {
          type: "button",
          className: "btn btn-sm",
          textContent: t.copyFixBtn,
          onClick: () => navigator.clipboard?.writeText(`${f.id} (${f.location}): ${f.remediation}`),
        });
        return el("article", { className: `finding-card sev-${f.severity}` }, [header, loc, msg, rem, copyBtn]);
      })
    );
  }

  notesEl.replaceChildren(
    el("strong", { textContent: t.coverageLimitsLabel }),
    document.createTextNode((state.audit.summary.coverageNotes || []).join(" "))
  );

  renderPeerChainPanel(state);
}

function renderPeerChainPanel(state) {
  const t = STRINGS[currentLang];
  const panel = document.querySelector("#peer-chain-panel");
  const badge = document.querySelector("#peer-chain-badge");
  const reason = document.querySelector("#peer-chain-reason");
  const body = document.querySelector("#peer-chain-body");
  if (!panel || !badge || !reason || !body) return;

  const peers = Array.isArray(state.peerChain) ? state.peerChain : [];
  if (peers.length === 0) {
    panel.classList.add("hidden");
    return;
  }

  panel.classList.remove("hidden");
  if (state.transitiveRisk) {
    badge.className = "pill pill-critical";
    badge.textContent = t.peerBadgeTransitive;
    reason.textContent = state.transitiveRiskReason || t.peerRiskDefaultMsg;
  } else if (peers.some((p) => p.verdict === "caution")) {
    badge.className = "pill pill-medium";
    badge.textContent = t.peerBadgeCaution;
    reason.textContent = t.peerCautionMsg;
  } else {
    badge.className = "pill pill-pass";
    badge.textContent = t.peerBadgeClean;
    reason.textContent = t.peerAllCleanMsg.replace("{n}", String(peers.length));
  }

  body.replaceChildren(
    ...peers.map((p) =>
      el("tr", {}, [
        el("td", { textContent: p.origin || p.networkUrl || "(unknown)" }),
        el("td", { textContent: p.score !== null && p.score !== undefined ? `${p.score} (${p.grade})` : "--" }),
        el("td", { textContent: p.ed25519Status || "unsigned" }),
        el("td", { textContent: p.redirectedCrossOrigin ? t.redirectBlocked : t.redirectNo }),
        el("td", {}, [
          el("span", {
            className: `pill ${p.verdict === "block" ? "pill-critical" : p.verdict === "caution" ? "pill-medium" : "pill-pass"}`,
            textContent: p.verdict || "caution",
          }),
        ]),
      ])
    )
  );
}

function renderSignatureCard(state) {
  const t = STRINGS[currentLang];
  const pill = document.querySelector("#sig-pill");
  const details = document.querySelector("#sig-details");
  const trustLabel = document.querySelector("#trusted-keys-label");
  if (!pill || !details) return;

  const sig = state.signature;
  if (trustLabel) {
    trustLabel.textContent = state.trustedKeys?.length
      ? `${t.trustedKeysPrefix} ${state.trustedKeys.join(", ")}`
      : t.noPinnedKeys;
  }
  if (!sig) {
    pill.className = "pill pill-unsigned";
    pill.textContent = t.sigUnsigned;
    details.textContent = t.noSnapshot;
    return;
  }

  let label = t.sigUnsigned;
  let pillCls = "pill pill-unsigned";
  if (sig.status === "valid") {
    label = t.sigValid;
    pillCls = "pill pill-pass";
  } else if (sig.status === "key_rotated") {
    label = t.sigRotated;
    pillCls = "pill pill-rotated";
  } else if (sig.status === "unsupported_runtime") {
    label = t.sigUnsupported;
    pillCls = "pill pill-unsigned";
  } else if (sig.status !== "unsigned") {
    label = `${t.sigTamperedPrefix}${sig.status}`;
    pillCls = "pill pill-critical";
  }
  pill.className = pillCls;
  pill.textContent = label;

  const lines = [sig.reason || "No signature metadata."];
  if (sig.keyId) lines.push(`Key ID: ${sig.keyId}${sig.version ? ` · Version: ${sig.version}` : ""}${sig.issuedAt ? ` · Issued: ${sig.issuedAt}` : ""}`);
  if (sig.origin) lines.push(`Signed Origin: ${sig.origin}`);
  if (sig.tamperedFiles?.length) lines.push(`Tampered Files: ${sig.tamperedFiles.join(", ")}`);
  if (sig.missingFiles?.length) lines.push(`Missing Files: ${sig.missingFiles.join(", ")}`);
  details.replaceChildren(...lines.map((line) => el("div", { textContent: line })));
}

function renderChaosReplay(state) {
  const t = STRINGS[currentLang];
  const board = document.querySelector("#chaos-scoreboard");
  const listEl = document.querySelector("#chaos-list");
  if (!board || !listEl) return;
  const replay = state.lastChaosReplay;
  if (!replay) {
    board.classList.add("hidden");
    listEl.replaceChildren();
    return;
  }
  board.classList.remove("hidden");
  document.querySelector("#score-unshielded").textContent = `${replay.summary.unshieldedPassed} / ${replay.summary.total}`;
  document.querySelector("#score-shielded").textContent = `${replay.summary.shieldedPassed} / ${replay.summary.total}`;

  listEl.replaceChildren(
    ...replay.scenarios.map((s) =>
      el("div", { className: "chaos-row" }, [
        el("div", { style: "display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;" }, [
          el("strong", { textContent: s.title }),
          el("span", { className: "muted", textContent: s.specRef }),
        ]),
        el("div", { className: "chaos-cols" }, [
          el("div", {}, [
            el("span", { className: `pill ${s.unshielded.passed ? "pill-pass" : "pill-critical"}`, textContent: s.unshielded.passed ? t.unshieldedPass : t.unshieldedFail }),
            el("div", { className: "muted", style: "margin-top:4px;", textContent: s.unshielded.detail }),
          ]),
          el("div", {}, [
            el("span", { className: `pill ${s.shielded.passed ? "pill-pass" : "pill-critical"}`, textContent: s.shielded.passed ? t.shieldedPass : t.shieldedFail }),
            el("div", { className: "muted", style: "margin-top:4px;", textContent: s.shielded.detail }),
          ]),
        ]),
      ])
    )
  );
}

function renderPinTab(state) {
  renderSignatureCard(state);
  const sumEl = document.querySelector("#pin-summary");
  const driftEl = document.querySelector("#drift-details");
  const diffPre = document.querySelector("#instruction-diff");
  renderOversizedPreview();

  if (!state.snapshot) {
    sumEl.textContent = "No snapshot loaded yet.";
    return;
  }

  sumEl.replaceChildren(
    el("div", { textContent: `Origin (full scheme): ${state.snapshot.origin || "(local folder)"}` }),
    el("div", { textContent: `Network key: ${state.networkUrl}` }),
    el("div", { textContent: `Status: ${state.diff?.status || "first_seen"} · Highest severity: ${state.diff?.highestSeverity || "info"}` }),
    el("div", { textContent: `SHA-256 Digest: ${state.snapshot.bundleDigest}` })
  );

  const lines = [];
  if (state.diff) {
    for (const c of state.diff.actionEffectChanges || []) {
      lines.push(`[${c.severity.toUpperCase()}] Action "${c.action}" effect changed: ${c.from} -> ${c.to}`);
    }
    for (const b of state.diff.bridgeChanges || []) {
      lines.push(`[${b.severity.toUpperCase()}] Bridge "${b.action}": ${b.reason}`);
    }
    for (const p of state.diff.peerChanges?.added || []) {
      lines.push(`[HIGH] Added peer URL: ${p}`);
    }
    for (const m of state.diff.artifactChanges?.modified || []) {
      lines.push(`[MEDIUM] Modified file: ${m}`);
    }
  }
  if (lines.length === 0) {
    driftEl.textContent =
      state.diff?.status === "pinned"
        ? "Exact SHA-256 match with saved pin. No drift detected."
        : "No drift against a previous pin yet. Save this baseline with Pin Snapshot, then load Demo Peer: v2 Drifted.";
  } else {
    driftEl.replaceChildren(...lines.map((l) => el("div", { textContent: l })));
  }

  const instDiff = App.page.getInstructionDiffPreview();
  if (instDiff) {
    diffPre.classList.remove("hidden");
    diffPre.textContent = instDiff;
  } else {
    diffPre.classList.add("hidden");
    diffPre.textContent = "";
  }
}

function renderSandboxTab(state) {
  renderChaosReplay(state);
  const outEl = document.querySelector("#sandbox-output");
  if (state.lastSandboxResult) {
    outEl.textContent = JSON.stringify(state.lastSandboxResult, null, 2);
  }
  const tbody = document.querySelector("#receipts-body");
  tbody.replaceChildren(
    ...state.receipts
      .slice()
      .reverse()
      .map((r) =>
        el("tr", {}, [
          el("td", { textContent: r.receiptId }),
          el("td", { textContent: r.actionName }),
          el("td", { textContent: r.effect }),
          el("td", { textContent: `${r.argsHash.slice(0, 10)}…` }),
          el("td", { textContent: r.decision }),
          el("td", { textContent: r.status }),
          el("td", { textContent: String(r.durationMs) }),
        ])
      )
  );
}

function renderHardeningTab(state) {
  const tabsEl = document.querySelector("#pack-tabs");
  const preEl = document.querySelector("#pack-content");
  const files = state.pack?.files || [];
  if (files.length === 0) return;
  if (activePackIndex >= files.length) activePackIndex = 0;

  tabsEl.replaceChildren(
    ...files.map((f, idx) =>
      el("button", {
        type: "button",
        className: `btn btn-sm ${idx === activePackIndex ? "btn-primary" : ""}`,
        textContent: f.path,
        onClick: () => {
          activePackIndex = idx;
          renderHardeningTab(App.page.getViewState());
        },
      })
    )
  );
  preEl.textContent = files[activePackIndex].content;

  const badgeEl = document.querySelector("#badge-snippet");
  if (badgeEl) {
    const targetUrl = getShareTargetUrl(state);
    const enc = encodeURIComponent(targetUrl);
    badgeEl.textContent = `[![AgentGuard Security Score](${SHARE_ORIGIN}/api/badge?url=${enc})](${SHARE_ORIGIN}/?url=${enc})`;
  }
}

function getShareTargetUrl(state) {
  if (state?.networkUrl && /^https:\/\//i.test(state.networkUrl)) return state.networkUrl;
  if (state?.origin && /^https:\/\//i.test(state.origin)) return `${state.origin}/`;
  return `${SHARE_ORIGIN}/`;
}

function getDepthChecked() {
  return Boolean(document.querySelector("#simple-depth-2")?.checked ?? document.querySelector("#tech-depth-2")?.checked ?? true);
}

function copyShareLink(btn) {
  const targetUrl = getShareTargetUrl(App.page.getViewState());
  const shareUrl = `${SHARE_ORIGIN}/?url=${encodeURIComponent(targetUrl)}`;
  navigator.clipboard?.writeText(shareUrl);
  if (btn) {
    const prev = btn.textContent;
    btn.textContent = STRINGS[currentLang].copied;
    setTimeout(() => { btn.textContent = prev; }, 1400);
  }
}

function applyViewMode() {
  const simpleEl = document.querySelector("#simple-view");
  const techEl = document.querySelector("#technical-workbench");
  const btnSimple = document.querySelector("#btn-mode-simple");
  const btnTech = document.querySelector("#btn-mode-tech");
  if (simpleEl) simpleEl.classList.toggle("hidden", viewMode !== "simple");
  if (techEl) techEl.classList.toggle("hidden", viewMode !== "tech");
  if (btnSimple) btnSimple.setAttribute("aria-pressed", String(viewMode === "simple"));
  if (btnTech) btnTech.setAttribute("aria-pressed", String(viewMode === "tech"));
}

function applyLanguage() {
  const t = STRINGS[currentLang];
  document.documentElement.setAttribute("lang", currentLang);
  const setText = (sel, val) => { const n = document.querySelector(sel); if (n) n.textContent = val; };
  const setAttr = (sel, attr, val) => { const n = document.querySelector(sel); if (n) n.setAttribute(attr, val); };

  // Header & toggles
  setText("#brand-subtitle", t.brandSubtitle);
  setText("#btn-mode-simple", t.modeSimple);
  setText("#btn-mode-tech", t.modeTech);
  setText("#btn-audit-self", t.auditSelf);
  setText("#link-jump-assistant", t.jumpAssistant);

  // Simple View
  setText("#simple-heading", t.heroTitle);
  setText("#simple-subtitle", t.heroSubtitle);
  setAttr("#simple-url-input", "placeholder", t.urlPlaceholder);
  setText("#btn-simple-check", t.checkBtn);
  setText("#chip-self", t.chipSelf);
  setText("#chip-safe", t.chipSafe);
  setText("#chip-tampered", t.chipTampered);
  setText("#chip-replay", t.chipReplay);
  setText("#chip-redirect-trap", t.chipRedirectTrap);
  setText("#chip-slow-peer", t.chipSlowPeer);
  setText("#chip-folder", t.chipFolder);
  setText("#simple-depth-label", t.checkPeersToggle);
  setText("#btn-copy-share-simple", t.copyShare);
  setText("#btn-copy-share-tech", t.copyShare);
  setText("#btn-open-tech", t.openTechBtn);

  // Technical Entry Bar
  setText("#entry-folder-label", t.entryFolderLabel);
  setText("#drop-zone", t.dropZoneText);
  setText("#entry-url-label", t.entryUrlLabel);
  setText("#btn-audit-url", t.auditBtn);
  setText("#tech-depth-label", t.checkPeersToggle);
  setText("#btn-toggle-paste", t.togglePasteBtn);
  setText("#btn-audit-paste", t.auditPasteBtn);
  setAttr("#paste-manifest", "placeholder", t.pasteManifestPlaceholder);
  setAttr("#paste-network", "placeholder", t.pasteNetworkPlaceholder);
  setText("#entry-demo-label", t.entryDemoLabel);
  setText("#btn-demo-v1", t.demoV1Btn);
  setText("#btn-demo-v2", t.demoV2Btn);

  // KPI Strip
  setText("#kpi-score-label", t.kpiScoreLabel);
  setText("#kpi-critical-label", t.kpiCriticalLabel);
  setText("#kpi-high-label", t.kpiHighLabel);
  setText("#kpi-medium-label", t.kpiMediumLabel);
  setText("#kpi-low-label", t.kpiLowLabel);
  setText("#kpi-pin-label", t.kpiPinLabel);
  setText("#kpi-receipts-label", t.kpiReceiptsLabel);

  // Tabs
  setText('.tab-btn[data-tab="findings"]', t.tabFindings);
  setText('.tab-btn[data-tab="graph"]', t.tabGraph);
  setText('.tab-btn[data-tab="pin"]', t.tabPin);
  setText('.tab-btn[data-tab="sandbox"]', t.tabSandbox);
  setText('.tab-btn[data-tab="hardening"]', t.tabHardening);

  // Findings filters & peer chain headers
  setText("#filter-sev-label", t.filterSeverityLabel);
  setText("#filter-basis-label", t.filterBasisLabel);
  setText('#filter-sev option[value="all"]', t.filterAll);
  setText('#filter-sev option[value="critical"]', t.sevCritical);
  setText('#filter-sev option[value="high"]', t.sevHigh);
  setText('#filter-sev option[value="medium"]', t.sevMedium);
  setText('#filter-sev option[value="low"]', t.sevLow);
  setText('#filter-sev option[value="info"]', t.sevInfo);
  setText('#filter-basis option[value="all"]', t.filterAll);
  setText("#peer-chain-title", t.peerPanelTitle);
  setText("#th-peer-origin", t.thPeerOrigin);
  setText("#th-peer-score", t.thScore);
  setText("#th-peer-ed25519", t.thEd25519);
  setText("#th-peer-redirect", t.thRedirect);
  setText("#th-peer-verdict", t.thVerdict);

  // Graph
  setText("#graph-desc", t.graphDesc);

  // Pin & Drift Diff
  setText("#sig-card-title", t.sigCardTitle);
  setText("#btn-trust-key", t.trustKeyBtn);
  setText("#btn-clear-keys", t.clearKeysBtn);
  setText("#sig-explain", t.sigExplain);
  setText("#btn-pin-save", t.pinSaveBtn);
  setText("#btn-pin-revoke", t.pinRevokeBtn);
  setText("#btn-pin-export", t.pinExportBtn);
  setText("#lbl-pin-import-text", t.pinImportBtn);
  setText("#preview-heading", t.previewHeading);
  setText("#preview-native-label", t.previewNativeLabel);
  setText("#preview-full-label", t.previewFullLabel);
  setText("#drift-heading", t.driftHeading);

  // Sandbox
  setText("#chaos-title", t.chaosTitle);
  setText("#chaos-desc", t.chaosDesc);
  setText("#btn-chaos-replay", t.chaosRunBtn);
  setText("#score-unshielded-label", t.scoreUnshieldedLabel);
  setText("#score-shielded-label", t.scoreShieldedLabel);
  setText("#sandbox-individual-title", t.sandboxIndividualTitle);
  setText("#sandbox-individual-desc", t.sandboxIndividualDesc);
  setText("#btn-scen-1", t.scenario1);
  setText("#btn-scen-2", t.scenario2);
  setText("#btn-scen-3", t.scenario3);
  setText("#btn-scen-4", t.scenario4);
  setText("#btn-live-redirect-trap", t.chipRedirectTrap);
  setText("#btn-live-slow-peer", t.chipSlowPeer);
  setText("#receipts-title", t.receiptsTitle);
  setText("#btn-receipts-export", t.receiptsExportBtn);
  setText("#btn-receipts-clear", t.receiptsClearBtn);
  setText("#th-rcpt-id", t.thReceiptId);
  setText("#th-rcpt-action", t.thAction);
  setText("#th-rcpt-effect", t.thEffect);
  setText("#th-rcpt-hash", t.thArgsHash);
  setText("#th-rcpt-decision", t.thDecision);
  setText("#th-rcpt-status", t.thStatus);

  // Hardening Pack
  setText("#btn-pack-copy", t.packCopyBtn);
  setText("#btn-pack-download", t.packDownloadBtn);
  setText("#btn-pack-download-all", t.packDownloadAllBtn);
  setText("#btn-export-sarif", t.packSarifBtn);
  setText("#btn-copy-action", t.copyActionBtn);
  setText("#btn-copy-badge", t.copyBadgeBtn);
  setText("#dev-endpoints-title", t.devEndpointsTitle);
  setText("#btn-copy-mcp", t.copyMcpBtn);

  // Assistant & Footer
  setText("#assistant-heading", t.assistantTitle);
  setText("#assistant-desc", t.assistantDesc);
  setText("#footer-summary", t.footerSummary);
  setText("#footer-repo", t.footerRepo);

  document.querySelector("#btn-lang-en")?.setAttribute("aria-pressed", String(currentLang === "en"));
  document.querySelector("#btn-lang-es")?.setAttribute("aria-pressed", String(currentLang === "es"));

  // Re-render all dynamic panels in the newly selected language
  const st = App.page.getViewState();
  renderAll(st);
}

function renderSimpleView(state) {
  const card = document.querySelector("#simple-verdict");
  const badge = document.querySelector("#verdict-badge");
  const scoreEl = document.querySelector("#verdict-score");
  const headEl = document.querySelector("#verdict-headline");
  const listEl = document.querySelector("#verdict-bullets");
  const peersEl = document.querySelector("#verdict-peers");
  const replayEl = document.querySelector("#verdict-replay");
  if (!card || !badge || !scoreEl || !headEl || !listEl || !replayEl) return;

  const v = buildSimpleVerdict(state, currentLang);
  card.className = `verdict-card verdict-${v.level}`;
  badge.className =
    v.level === "safe"
      ? "pill pill-pass"
      : v.level === "caution"
        ? "pill pill-medium"
        : v.level === "danger"
          ? "pill pill-critical"
          : "pill pill-unsigned";
  badge.textContent = v.badge;
  scoreEl.textContent = v.scoreText;
  headEl.textContent = v.headline;
  listEl.replaceChildren(...v.bullets.map((b) => el("li", { textContent: b })));
  if (peersEl) {
    if (v.peerSummary) {
      peersEl.textContent = v.peerSummary;
      peersEl.classList.toggle("risk", Boolean(state.transitiveRisk));
      peersEl.classList.remove("hidden");
    } else {
      peersEl.classList.add("hidden");
    }
  }
  if (state.lastSandboxResult?.scenario === "live_slow_peer_timeout") {
    const s = state.lastSandboxResult;
    const t = STRINGS[currentLang];
    replayEl.textContent = `${t.liveTimeoutPrefix}: ${t.liveTimeoutCancelled} ${s.elapsedMs}ms (timeout ${s.timeoutMs}ms), unknownOutcome=${s.unknownOutcome}, retries=${s.retries}.`;
    replayEl.classList.remove("hidden");
  } else if (v.replaySummary) {
    replayEl.textContent = v.replaySummary;
    replayEl.classList.remove("hidden");
  } else {
    replayEl.classList.add("hidden");
  }
}

function renderAll(state) {
  renderSimpleView(state);
  const banner = document.querySelector("#fetch-banner");
  if (state.fetchNotice) {
    banner.textContent = state.fetchNotice;
    banner.classList.remove("hidden");
    banner.classList.toggle("warn", Boolean(state.offlineFallback));
  } else {
    banner.classList.add("hidden");
  }

  document.querySelector("#kpi-score").textContent = state.audit
    ? `${state.audit.summary.score} (${state.audit.summary.grade})`
    : "--";
  document.querySelector("#kpi-critical").textContent = String(state.audit?.summary.counts.critical || 0);
  document.querySelector("#kpi-high").textContent = String(state.audit?.summary.counts.high || 0);
  document.querySelector("#kpi-medium").textContent = String(state.audit?.summary.counts.medium || 0);
  document.querySelector("#kpi-low").textContent = String(state.audit?.summary.counts.low || 0);
  document.querySelector("#kpi-pin").textContent = state.diff?.status || STRINGS[currentLang].unchecked;
  document.querySelector("#kpi-receipts").textContent = String(state.receipts.length);

  renderFindings(state);
  if (state.audit) {
    renderAgentGraph(
      document.querySelector("#graph-container"),
      state.audit.graph,
      state.audit.findings,
      (node) => {
        const detail = document.querySelector("#node-detail");
        detail.classList.remove("hidden");
        const t = STRINGS[currentLang];
        detail.textContent = `${node.id} · ${node.kind}${node.effect ? ` (${node.effect})` : ""}${node.file ? ` · ${t.locationPrefix} ${node.file}` : ""}`;
      },
      currentLang
    );
  }
  renderPinTab(state);
  renderSandboxTab(state);
  renderHardeningTab(state);
}

async function handleFileList(fileList) {
  const files = {};
  for (const file of fileList) {
    const rel = (file.webkitRelativePath || file.name).replace(/^[^/]+\//, "");
    if (rel.startsWith("runtime/") || rel.startsWith("node_modules/")) continue;
    const lower = rel.toLowerCase();
    if (!TEXT_EXTS.some((ext) => lower.endsWith(ext)) && !lower.endsWith("_headers")) continue;
    if (file.size > 5 * 1024 * 1024) continue;
    files[rel] = await file.text();
  }
  await App.page.loadAndAuditFiles(files, {
    label: "Local Folder Upload",
    source: "local",
    fetchNotice: `Loaded ${Object.keys(files).length} file(s) locally in browser memory (zero upload).`,
  });
}

async function auditPublicUrl(raw) {
  if (!raw) return;
  try {
    const u = new URL(raw);
    const depth = getDepthChecked() ? 2 : 1;
    // Try serverless /api/audit first (full files + real HTTP headers + redirects + 2-hop peer chain)
    if (u.protocol === "https:" && /^https?:$/.test(globalThis.location?.protocol || "")) {
      try {
        const apiRes = await fetch(`/api/audit?url=${encodeURIComponent(u.href)}&format=bundle&depth=${depth}`, {
          method: "GET",
          credentials: "omit",
        });
        if (apiRes.ok) {
          const data = await apiRes.json();
          if (data?.ok && (data.files || data.redirectedCrossOrigin)) {
            await App.page.loadAndAuditFiles(data.files || {}, {
              label: `${raw} (via /api/audit)`,
              source: "url",
              origin: data.origin || u.origin,
              networkUrl: data.networkUrl || u.href,
              httpHeaders: data.httpHeaders || {},
              redirectTrace: data.redirectTrace || [],
              redirectedCrossOrigin: Boolean(data.redirectedCrossOrigin),
              peerChain: data.peerChain || [],
              transitiveRisk: Boolean(data.transitiveRisk),
              transitiveRiskReason: data.transitiveRiskReason || null,
              effectiveVerdict: data.effectiveVerdict || null,
              fetchNotice: data.redirectedCrossOrigin
                ? `Cross-origin redirect trap caught fail-closed by /api/audit.`
                : `Audited server-side via /api/audit (depth=${depth}, ${Object.keys(data.files || {}).length} file(s), ${Array.isArray(data.peerChain) ? data.peerChain.length : 0} peer(s)).`,
            });
            return data;
          }
        }
      } catch {
        // Local static server without /api/audit — fall back to direct browser fetch
      }
    }

    const base = u.href.endsWith("/") ? u.href : `${u.origin}${u.pathname.replace(/[^/]*$/, "")}`;
    const fetched = await App.page._fetchBundleFromBase(base);
    if (!fetched.ok) {
      renderAll({
        ...App.page.getViewState(),
        offlineFallback: true,
        fetchNotice: `Could not fetch ${raw} directly (${fetched.error || "CORS/network error"}). Use Paste JSON fallback or Load Local Folder.`,
      });
      return null;
    }
    await App.page.loadAndAuditFiles(fetched.files, {
      label: raw,
      source: "url",
      origin: u.origin,
      networkUrl: u.href,
      httpHeaders: fetched.headers,
      fetchNotice: `Loaded live from ${base}`,
    });
    return null;
  } catch (err) {
    renderAll({
      ...App.page.getViewState(),
      offlineFallback: true,
      fetchNotice: `Could not fetch ${raw} directly (${err?.message || "CORS/network error"}). Use Paste JSON fallback or Load Local Folder.`,
    });
    return null;
  }
}

async function runLiveRedirectTrap() {
  document.querySelector("#url-input").value = REDIRECT_TRAP_URL;
  document.querySelector("#simple-url-input").value = REDIRECT_TRAP_URL;
  const outEl = document.querySelector("#sandbox-output");
  try {
    const apiRes = await fetch(`/api/audit?url=${encodeURIComponent(REDIRECT_TRAP_URL)}&format=bundle`, {
      method: "GET",
      credentials: "omit",
    });
    const data = await apiRes.json();
    if (outEl) outEl.textContent = JSON.stringify(data, null, 2);
    if (data?.ok) {
      await App.page.loadAndAuditFiles(data.files || {}, {
        label: "Netlify 302 Redirect Trap",
        source: "url",
        origin: data.origin || DEMO_PEER_ORIGIN,
        networkUrl: REDIRECT_TRAP_URL,
        httpHeaders: data.httpHeaders || {},
        redirectTrace: data.redirectTrace || [],
        redirectedCrossOrigin: Boolean(data.redirectedCrossOrigin),
        effectiveVerdict: data.effectiveVerdict || "block",
        fetchNotice: "Live HTTP 302 cross-origin redirect trap captured without following.",
      });
    }
  } catch (err) {
    if (outEl) {
      outEl.textContent = JSON.stringify({
        ok: false,
        scenario: "live_redirect_trap",
        note: "Requires live Vercel /api/audit endpoint (unavailable on local static server).",
        error: err?.message || "fetch failed",
      }, null, 2);
    }
  }
}

function wireUi() {
  // Mode & language toggles
  const setMode = (mode) => {
    viewMode = mode;
    try { globalThis.localStorage?.setItem(VIEW_MODE_KEY, mode); } catch { /* ignore */ }
    applyViewMode();
  };
  const setLang = (lang) => {
    currentLang = lang;
    try { globalThis.localStorage?.setItem(LANG_STORAGE_KEY, lang); } catch { /* ignore */ }
    applyLanguage();
  };
  document.querySelector("#btn-mode-simple")?.addEventListener("click", () => setMode("simple"));
  document.querySelector("#btn-mode-tech")?.addEventListener("click", () => setMode("tech"));
  document.querySelector("#btn-open-tech")?.addEventListener("click", () => setMode("tech"));
  document.querySelector("#btn-lang-en")?.addEventListener("click", () => setLang("en"));
  document.querySelector("#btn-lang-es")?.addEventListener("click", () => setLang("es"));

  // Sync 2-hop checkboxes
  const sDepth = document.querySelector("#simple-depth-2");
  const tDepth = document.querySelector("#tech-depth-2");
  sDepth?.addEventListener("change", () => { if (tDepth) tDepth.checked = sDepth.checked; });
  tDepth?.addEventListener("change", () => { if (sDepth) sDepth.checked = tDepth.checked; });

  // Share link buttons
  document.querySelector("#btn-copy-share-simple")?.addEventListener("click", (e) => copyShareLink(e.currentTarget));
  document.querySelector("#btn-copy-share-tech")?.addEventListener("click", (e) => copyShareLink(e.currentTarget));

  // Simple View prompt bar & chips
  const runSimpleUrl = () => {
    const val = document.querySelector("#simple-url-input")?.value.trim();
    if (!val) return;
    document.querySelector("#url-input").value = val;
    auditPublicUrl(val);
  };
  document.querySelector("#btn-simple-check")?.addEventListener("click", runSimpleUrl);
  document.querySelector("#simple-url-input")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); runSimpleUrl(); }
  });
  document.querySelector("#chip-self")?.addEventListener("click", () => App.page.inspectSiteBundle({ source: "self" }));
  document.querySelector("#chip-safe")?.addEventListener("click", () => App.page.inspectSiteBundle({ source: "demo-v1" }));
  document.querySelector("#chip-tampered")?.addEventListener("click", () => App.page.inspectSiteBundle({ source: "demo-v2" }));
  document.querySelector("#chip-replay")?.addEventListener("click", () => App.page.runChaosReplay());
  document.querySelector("#chip-redirect-trap")?.addEventListener("click", () => runLiveRedirectTrap());
  document.querySelector("#chip-slow-peer")?.addEventListener("click", () => App.page.runLiveSlowPeerTimeout());
  document.querySelector("#chip-folder")?.addEventListener("click", () => document.querySelector("#folder-input")?.click());

  // Tabs
  for (const btn of document.querySelectorAll(".tab-btn")) {
    btn.addEventListener("click", () => {
      const target = btn.getAttribute("data-tab");
      for (const b of document.querySelectorAll(".tab-btn")) {
        b.setAttribute("aria-selected", String(b === btn));
      }
      for (const p of document.querySelectorAll("[role='tabpanel']")) {
        p.classList.toggle("hidden", p.id !== `tab-${target}`);
      }
    });
  }

  document.querySelector("#btn-audit-self").addEventListener("click", () => App.page.inspectSiteBundle({ source: "self" }));
  document.querySelector("#btn-demo-v1").addEventListener("click", () => App.page.inspectSiteBundle({ source: "demo-v1" }));
  document.querySelector("#btn-demo-v2").addEventListener("click", () => App.page.inspectSiteBundle({ source: "demo-v2" }));

  document.querySelector("#folder-input").addEventListener("change", (e) => {
    if (e.target.files?.length) handleFileList(e.target.files);
  });

  const dropZone = document.querySelector("#drop-zone");
  dropZone.addEventListener("dragover", (e) => { e.preventDefault(); dropZone.classList.add("dragover"); });
  dropZone.addEventListener("dragleave", () => dropZone.classList.remove("dragover"));
  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropZone.classList.remove("dragover");
    if (e.dataTransfer?.files?.length) handleFileList(e.dataTransfer.files);
  });

  document.querySelector("#btn-toggle-paste").addEventListener("click", () => {
    document.querySelector("#paste-drawer").classList.toggle("hidden");
  });

  document.querySelector("#btn-audit-paste").addEventListener("click", () => {
    const manifest = document.querySelector("#paste-manifest").value.trim();
    const net = document.querySelector("#paste-network").value.trim();
    const files = {};
    if (manifest) files["agent-manifest.json"] = manifest;
    if (net) files["pasted.network.json"] = net;
    App.page.loadAndAuditFiles(files, { label: "Pasted JSON", source: "paste" });
  });

  document.querySelector("#btn-audit-url").addEventListener("click", () => {
    const raw = document.querySelector("#url-input").value.trim();
    if (raw) {
      document.querySelector("#simple-url-input").value = raw;
      auditPublicUrl(raw);
    }
  });

  document.querySelector("#filter-sev").addEventListener("change", () => renderFindings(App.page.getViewState()));
  document.querySelector("#filter-basis").addEventListener("change", () => renderFindings(App.page.getViewState()));

  // Pin actions use the same AssistantMount confirmation dialog as the agent runtime
  document.querySelector("#btn-pin-save").addEventListener("click", async () => {
    const approved = await AssistantMount.openConfirmDialog("pin_peer_snapshot", {});
    if (approved === true) App.page.pinPeerSnapshot({});
  });
  document.querySelector("#btn-pin-revoke").addEventListener("click", async () => {
    const approved = await AssistantMount.openConfirmDialog("revoke_peer_pin", {});
    if (approved === true) App.page.revokePeerPin({});
  });
  document.querySelector("#btn-pin-export").addEventListener("click", () => {
    downloadText("agentguard-pins.json", App.page.exportPinsJson());
  });
  document.querySelector("#pin-import").addEventListener("change", async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    App.page.importPinsJson(await file.text());
  });

  // Trust key actions
  document.querySelector("#btn-trust-key").addEventListener("click", () => App.page.trustCurrentKey());
  document.querySelector("#btn-clear-keys").addEventListener("click", () => App.page.clearTrustedKeys());

  // Chaos replay button
  document.querySelector("#btn-chaos-replay").addEventListener("click", () => App.page.runChaosReplay());

  // Sandbox buttons
  for (const btn of document.querySelectorAll("[data-scenario]")) {
    btn.addEventListener("click", () => App.page.runShieldSandbox({ scenario: btn.getAttribute("data-scenario") }));
  }
  document.querySelector("#btn-live-redirect-trap")?.addEventListener("click", () => runLiveRedirectTrap());
  document.querySelector("#btn-live-slow-peer")?.addEventListener("click", () => App.page.runLiveSlowPeerTimeout());
  document.querySelector("#btn-receipts-export").addEventListener("click", () => {
    downloadText("agentguard-receipts.json", App.page.receiptStore.exportJson());
  });
  document.querySelector("#btn-receipts-clear").addEventListener("click", () => App.page.clearReceipts());

  // Hardening Pack buttons
  document.querySelector("#btn-pack-copy").addEventListener("click", () => {
    const f = App.page.getViewState().pack?.files?.[activePackIndex];
    if (f) navigator.clipboard?.writeText(f.content);
  });
  document.querySelector("#btn-pack-download").addEventListener("click", () => {
    const f = App.page.getViewState().pack?.files?.[activePackIndex];
    if (f) downloadText(f.path.replaceAll("/", "_"), f.content);
  });
  document.querySelector("#btn-pack-download-all").addEventListener("click", () => {
    const files = App.page.getViewState().pack?.files || [];
    const combined = files.map((f) => `# === ${f.path} ===\n\n${f.content}`).join("\n\n");
    downloadText("agentguard-hardening-pack.md", combined);
  });
  document.querySelector("#btn-export-sarif").addEventListener("click", () => {
    downloadText("agentguard.sarif", App.page.exportSarifJson());
  });
  document.querySelector("#btn-copy-action").addEventListener("click", () => {
    navigator.clipboard?.writeText(document.querySelector("#action-snippet").textContent);
  });
  document.querySelector("#btn-copy-badge").addEventListener("click", () => {
    navigator.clipboard?.writeText(document.querySelector("#badge-snippet").textContent);
  });
  document.querySelector("#btn-copy-mcp")?.addEventListener("click", (e) => {
    navigator.clipboard?.writeText(MCP_SNIPPET);
    const btn = e.currentTarget;
    const prev = btn.textContent;
    btn.textContent = STRINGS[currentLang].copied;
    setTimeout(() => { btn.textContent = prev; }, 1400);
  });
}

App.page.onChange(renderAll);
wireUi();
const initParams = new URLSearchParams(globalThis.location?.search || "");
const initMode = initParams.get("mode");
if (initMode === "technical" || initMode === "tech") {
  viewMode = "tech";
} else if (initMode === "simple") {
  viewMode = "simple";
}
applyViewMode();
applyLanguage();
renderOversizedPreview();
const initUrl = initParams.get("url")?.trim();
if (initUrl) {
  document.querySelector("#simple-url-input").value = initUrl;
  document.querySelector("#url-input").value = initUrl;
  auditPublicUrl(initUrl);
} else {
  App.page.inspectSiteBundle({ source: "self" });
}
