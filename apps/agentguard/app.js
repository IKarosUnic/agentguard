// AgentGuard Workbench UI controller (pure static ESM, zero build step).

import { renderAgentGraph } from "./graph-view.js";
import { STRINGS, buildSimpleVerdict } from "./i18n.js";
import { App, OVERSIZED_DEMO_PAYLOAD } from "./site-actions.js";
import { AssistantMount } from "./site.js";

const TEXT_EXTS = [".json", ".js", ".mjs", ".html", ".hocon", ".css", ".toml", ".txt", ".md"];
const VIEW_MODE_KEY = "agentguard.viewMode.v1";
const LANG_KEY = "agentguard.lang.v1";
let activePackIndex = 0;
let viewMode = "simple";
let currentLang = "en";

try {
  const savedMode = globalThis.localStorage?.getItem(VIEW_MODE_KEY);
  if (savedMode === "simple" || savedMode === "tech") viewMode = savedMode;
  const savedLang = globalThis.localStorage?.getItem(LANG_KEY);
  if (savedLang === "en" || savedLang === "es") currentLang = savedLang;
} catch {
  // Ignore storage restrictions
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
  const listEl = document.querySelector("#findings-list");
  const notesEl = document.querySelector("#coverage-notes");
  const targetEl = document.querySelector("#findings-target");
  if (!state.audit) return;

  targetEl.textContent = `Target: ${state.label}`;
  const sevFilter = document.querySelector("#filter-sev").value;
  const basisFilter = document.querySelector("#filter-basis").value;
  const filtered = state.audit.findings.filter(
    (f) => (sevFilter === "all" || f.severity === sevFilter) && (basisFilter === "all" || f.basis === basisFilter)
  );

  if (filtered.length === 0) {
    listEl.replaceChildren(el("p", { className: "muted", textContent: "No findings match the active filters." }));
  } else {
    listEl.replaceChildren(
      ...filtered.map((f) => {
        const header = el("div", { style: "display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:6px;" }, [
          el("span", { className: `pill pill-${f.severity}`, textContent: f.severity }),
          el("strong", { textContent: `${f.id} — ${f.title}` }),
          el("span", { className: "pill", textContent: f.basis }),
          el("span", { className: "muted", textContent: f.specRef }),
        ]);
        const loc = el("div", { className: "muted", textContent: `Location: ${f.location}${f.evidence ? ` · Evidence: ${f.evidence}` : ""}` });
        const msg = el("p", { style: "margin:6px 0;", textContent: f.message });
        const rem = el("p", { className: "finding-fix", textContent: `Fix: ${f.remediation}` });
        const copyBtn = el("button", {
          type: "button",
          className: "btn btn-sm",
          textContent: "Copy fix",
          onClick: () => navigator.clipboard?.writeText(`${f.id} (${f.location}): ${f.remediation}`),
        });
        return el("article", { className: `finding-card sev-${f.severity}` }, [header, loc, msg, rem, copyBtn]);
      })
    );
  }

  notesEl.replaceChildren(
    el("strong", { textContent: "Static Coverage Limits: " }),
    document.createTextNode((state.audit.summary.coverageNotes || []).join(" "))
  );
}

function renderSignatureCard(state) {
  const pill = document.querySelector("#sig-pill");
  const details = document.querySelector("#sig-details");
  const trustLabel = document.querySelector("#trusted-keys-label");
  if (!pill || !details) return;

  const sig = state.signature;
  if (trustLabel) {
    trustLabel.textContent = state.trustedKeys?.length
      ? `Trusted keys: ${state.trustedKeys.join(", ")}`
      : "No pinned signing keys yet.";
  }
  if (!sig) {
    pill.className = "pill pill-unsigned";
    pill.textContent = "Unsigned";
    details.textContent = "No bundle loaded yet.";
    return;
  }

  let label = "Unsigned";
  let pillCls = "pill pill-unsigned";
  if (sig.status === "valid") {
    label = "Valid Ed25519";
    pillCls = "pill pill-pass";
  } else if (sig.status === "key_rotated") {
    label = "Key Rotated";
    pillCls = "pill pill-rotated";
  } else if (sig.status === "unsupported_runtime") {
    label = "Unsupported Runtime";
    pillCls = "pill pill-unsigned";
  } else if (sig.status !== "unsigned") {
    label = `Tampered / ${sig.status}`;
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
            el("span", { className: `pill ${s.unshielded.passed ? "pill-pass" : "pill-critical"}`, textContent: s.unshielded.passed ? "Unshielded PASS" : "Unshielded FAIL" }),
            el("div", { className: "muted", style: "margin-top:4px;", textContent: s.unshielded.detail }),
          ]),
          el("div", {}, [
            el("span", { className: `pill ${s.shielded.passed ? "pill-pass" : "pill-critical"}`, textContent: s.shielded.passed ? "Shielded PASS" : "Shielded FAIL" }),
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
    const targetUrl =
      state.origin && /^https:\/\//i.test(state.origin)
        ? state.networkUrl && /^https:\/\//i.test(state.networkUrl)
          ? state.networkUrl
          : `${state.origin}/`
        : "https://agentguard-pink.vercel.app/";
    badgeEl.textContent = `![AgentGuard](https://agentguard-pink.vercel.app/api/badge?url=${encodeURIComponent(targetUrl)})`;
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
  const setText = (sel, val) => { const n = document.querySelector(sel); if (n) n.textContent = val; };
  setText("#brand-subtitle", t.brandSubtitle);
  setText("#btn-mode-simple", t.modeSimple);
  setText("#btn-mode-tech", t.modeTech);
  setText("#link-jump-assistant", t.jumpAssistant);
  setText("#simple-heading", t.heroTitle);
  setText("#simple-subtitle", t.heroSubtitle);
  const urlIn = document.querySelector("#simple-url-input");
  if (urlIn) urlIn.setAttribute("placeholder", t.urlPlaceholder);
  setText("#btn-simple-check", t.checkBtn);
  setText("#chip-self", t.chipSelf);
  setText("#chip-safe", t.chipSafe);
  setText("#chip-tampered", t.chipTampered);
  setText("#chip-replay", t.chipReplay);
  setText("#chip-folder", t.chipFolder);
  setText("#btn-open-tech", t.openTechBtn);
  setText("#assistant-heading", t.assistantTitle);
  setText("#assistant-desc", t.assistantDesc);
  document.querySelector("#btn-lang-en")?.setAttribute("aria-pressed", String(currentLang === "en"));
  document.querySelector("#btn-lang-es")?.setAttribute("aria-pressed", String(currentLang === "es"));
  renderSimpleView(App.page.getViewState());
}

function renderSimpleView(state) {
  const card = document.querySelector("#simple-verdict");
  const badge = document.querySelector("#verdict-badge");
  const scoreEl = document.querySelector("#verdict-score");
  const headEl = document.querySelector("#verdict-headline");
  const listEl = document.querySelector("#verdict-bullets");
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
  if (v.replaySummary) {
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
  document.querySelector("#kpi-pin").textContent = state.diff?.status || "Unchecked";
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
        detail.textContent = `Node: ${node.id} · Kind: ${node.kind}${node.effect ? ` · Effect: ${node.effect}` : ""}${node.file ? ` · File: ${node.file}` : ""}`;
      }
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

function wireUi() {
  // Mode & language toggles
  const setMode = (mode) => {
    viewMode = mode;
    try { globalThis.localStorage?.setItem(VIEW_MODE_KEY, mode); } catch { /* ignore */ }
    applyViewMode();
  };
  const setLang = (lang) => {
    currentLang = lang;
    try { globalThis.localStorage?.setItem(LANG_KEY, lang); } catch { /* ignore */ }
    applyLanguage();
  };
  document.querySelector("#btn-mode-simple")?.addEventListener("click", () => setMode("simple"));
  document.querySelector("#btn-mode-tech")?.addEventListener("click", () => setMode("tech"));
  document.querySelector("#btn-open-tech")?.addEventListener("click", () => setMode("tech"));
  document.querySelector("#btn-lang-en")?.addEventListener("click", () => setLang("en"));
  document.querySelector("#btn-lang-es")?.addEventListener("click", () => setLang("es"));

  // Simple View prompt bar & chips
  const runSimpleUrl = () => {
    const val = document.querySelector("#simple-url-input")?.value.trim();
    if (!val) return;
    document.querySelector("#url-input").value = val;
    document.querySelector("#btn-audit-url").click();
  };
  document.querySelector("#btn-simple-check")?.addEventListener("click", runSimpleUrl);
  document.querySelector("#simple-url-input")?.addEventListener("keydown", (e) => {
    if (e.key === "Enter") { e.preventDefault(); runSimpleUrl(); }
  });
  document.querySelector("#chip-self")?.addEventListener("click", () => App.page.inspectSiteBundle({ source: "self" }));
  document.querySelector("#chip-safe")?.addEventListener("click", () => App.page.inspectSiteBundle({ source: "demo-v1" }));
  document.querySelector("#chip-tampered")?.addEventListener("click", () => App.page.inspectSiteBundle({ source: "demo-v2" }));
  document.querySelector("#chip-replay")?.addEventListener("click", () => App.page.runChaosReplay());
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

  document.querySelector("#btn-audit-url").addEventListener("click", async () => {
    const raw = document.querySelector("#url-input").value.trim();
    if (!raw) return;
    try {
      const u = new URL(raw);
      // Try serverless /api/audit first (full files + real HTTP headers + redirects, zero browser CORS limits)
      if (u.protocol === "https:" && /^https?:$/.test(globalThis.location?.protocol || "")) {
        try {
          const apiRes = await fetch(`/api/audit?url=${encodeURIComponent(u.href)}&format=bundle`, {
            method: "GET",
            credentials: "omit",
          });
          if (apiRes.ok) {
            const data = await apiRes.json();
            if (data?.ok && data.files) {
              await App.page.loadAndAuditFiles(data.files, {
                label: `${raw} (via /api/audit)`,
                source: "url",
                origin: data.origin || u.origin,
                networkUrl: data.networkUrl || u.href,
                httpHeaders: data.httpHeaders || {},
                fetchNotice: `Audited server-side via /api/audit (${Object.keys(data.files).length} file(s), real HTTP headers captured).`,
              });
              return;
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
        return;
      }
      await App.page.loadAndAuditFiles(fetched.files, {
        label: raw,
        source: "url",
        origin: u.origin,
        networkUrl: u.href,
        httpHeaders: fetched.headers,
        fetchNotice: `Loaded live from ${base}`,
      });
    } catch (err) {
      renderAll({
        ...App.page.getViewState(),
        offlineFallback: true,
        fetchNotice: `Could not fetch ${raw} directly (${err?.message || "CORS/network error"}). Use Paste JSON fallback or Load Local Folder.`,
      });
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
}

App.page.onChange(renderAll);
wireUi();
applyViewMode();
applyLanguage();
renderOversizedPreview();
App.page.inspectSiteBundle({ source: "self" });
