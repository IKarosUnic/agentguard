// Pure inline-SVG DAG / Agent Graph renderer with taint-path highlighting,
// vertically centered columns, smooth Bézier edges, legend, and EN/ES labels.
// Zero external dependencies, zero innerHTML string concatenation of untrusted text.

const SVG_NS = "http://www.w3.org/2000/svg";

const GRAPH_LABELS = {
  en: {
    ariaLabel: "Agent delegation, tool, and prompt-injection taint graph",
    empty: "No agent graph nodes found in the loaded bundle.",
    cols: ["Front Agent", "Specialists", "External (Untrusted)", "Actions / Tools"],
    peerCol: "Linked Peers (2-Hop)",
    legend: [
      { color: "#0f4c5c", label: "Front Agent" },
      { color: "#334155", label: "Specialist" },
      { color: "#1e3a5f", label: "Peer / MCP" },
      { color: "#166534", label: "read" },
      { color: "#b45309", label: "write" },
      { color: "#991b1b", label: "irreversible" },
      { color: "#d97706", label: "AG-INJ-001 taint", dashed: true },
    ],
  },
  es: {
    ariaLabel: "Grafo de delegación de agentes, herramientas y propagación de prompt-injection",
    empty: "No se encontraron nodos de agentes en el paquete cargado.",
    cols: ["Agente Principal", "Especialistas", "Externo (No confiable)", "Acciones / Herramientas"],
    peerCol: "Socios Enlazados (2 Saltos)",
    legend: [
      { color: "#0f4c5c", label: "Agente Principal" },
      { color: "#334155", label: "Especialista" },
      { color: "#1e3a5f", label: "Socio / MCP" },
      { color: "#166534", label: "read" },
      { color: "#b45309", label: "write" },
      { color: "#991b1b", label: "irreversible" },
      { color: "#d97706", label: "Riesgo AG-INJ-001", dashed: true },
    ],
  },
};

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  return el;
}

function nodeColor(node) {
  switch (node.kind) {
    case "front_agent": return "#0f4c5c";
    case "agent": return "#334155";
    case "site_action":
      if (node.effect === "irreversible") return "#991b1b";
      if (node.effect === "write") return "#b45309";
      return "#166534";
    case "peer_url":
    case "mcp": return "#1e3a5f";
    case "coded_tool": return "#475569";
    case "unresolved": return "#991b1b";
    default: return "#334155";
  }
}

function columnFor(node) {
  if (node.kind === "front_agent") return 0;
  if (node.kind === "agent") return 1;
  if (node.kind === "peer_url" || node.kind === "mcp") return 2;
  return 3;
}

function shortNodeName(raw) {
  const s = String(raw || "");
  if (s.length <= 22) return s;
  return `${s.slice(0, 21)}…`;
}

export function renderAgentGraph(container, graph, findings = [], onSelectNode = null, lang = "en", peerChain = []) {
  container.replaceChildren();
  const L = lang === "es" ? "es" : "en";
  const copy = GRAPH_LABELS[L];

  const nodes = Array.isArray(graph?.nodes) ? graph.nodes.filter((n) => n.kind !== "toolbox_tool") : [];
  const edges = Array.isArray(graph?.edges) ? graph.edges : [];

  if (nodes.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = copy.empty;
    container.append(empty);
    return;
  }

  const taintedAgents = new Set(
    findings
      .filter((f) => f.id === "AG-INJ-001")
      .map((f) => String(f.location || "").split("#")[1])
      .filter(Boolean)
  );

  /** @type {Array<Array<object>>} */
  const cols = [[], [], [], []];
  for (const n of nodes) {
    cols[columnFor(n)].push(n);
  }

  const safePeers = Array.isArray(peerChain) ? peerChain : [];
  const hasPeerCol = safePeers.length > 0;
  if (hasPeerCol) {
    cols.push(
      safePeers.map((p) => ({
        id: p.origin || p.networkUrl || "peer",
        kind: "peer_chain",
        effect: p.verdict || "caution",
        score: p.score,
        grade: p.grade,
        ed25519Status: p.ed25519Status,
        redirectedCrossOrigin: Boolean(p.redirectedCrossOrigin),
        networkUrl: p.networkUrl,
      }))
    );
  }

  // Sort actions by effect severity (irreversible -> write -> read), then alphabetically
  const effectOrder = { irreversible: 0, write: 1, read: 2 };
  cols[3].sort((a, b) => {
    const ea = effectOrder[a.effect] ?? 3;
    const eb = effectOrder[b.effect] ?? 3;
    if (ea !== eb) return ea - eb;
    return String(a.id).localeCompare(String(b.id));
  });

  const width = hasPeerCol ? 1180 : 980;
  const nodeW = 166;
  const nodeH = 44;
  const halfW = nodeW / 2;
  const halfH = nodeH / 2;
  const colX = hasPeerCol ? [110, 330, 560, 810, 1065] : [110, 345, 595, 860];
  const headerY = 44;
  const rowStep = 64;
  const bottomPad = 28;

  const maxRows = Math.max(1, ...cols.map((c) => c.length));
  const bodyHeight = maxRows * rowStep;
  const height = Math.max(240, headerY + bodyHeight + bottomPad);

  // Vertically center each column cleanly around the same horizontal midline
  const midY = headerY + bodyHeight / 2;
  const nodePos = new Map();
  const nodeCol = new Map();
  for (let c = 0; c < cols.length; c += 1) {
    const list = cols[c];
    const colSpan = list.length * rowStep;
    const startY = midY - colSpan / 2 + rowStep / 2;
    for (let r = 0; r < list.length; r += 1) {
      nodePos.set(list[r].id, { x: colX[c], y: startY + r * rowStep });
      nodeCol.set(list[r].id, c);
    }
  }

  const svg = svgEl("svg", {
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
    "aria-label": copy.ariaLabel,
    class: "ag-graph-svg",
  });

  const defs = svgEl("defs");
  for (const [id, color] of [["arrow-std", "#64748b"], ["arrow-taint", "#b45309"]]) {
    const marker = svgEl("marker", {
      id,
      viewBox: "0 0 10 10",
      refX: 8,
      refY: 5,
      markerWidth: 6,
      markerHeight: 6,
      orient: "auto-start-reverse",
    });
    marker.append(svgEl("path", { d: "M 0 0 L 10 5 L 0 10 z", fill: color }));
    defs.append(marker);
  }
  svg.append(defs);

  // Subtle column guide bands + aligned headers
  cols.forEach((list, idx) => {
    const cx = colX[idx];
    svg.append(
      svgEl("rect", {
        x: cx - halfW - 12,
        y: 8,
        width: nodeW + 24,
        height: height - 16,
        rx: 10,
        fill: idx % 2 === 0 ? "#f1f5f9" : "#f8fafc",
        "fill-opacity": 0.65,
      })
    );
    const header = svgEl("text", {
      x: cx,
      y: 26,
      "text-anchor": "middle",
      fill: "#475569",
      "font-size": 11.5,
      "font-weight": 700,
    });
    header.textContent = `${idx === 4 ? copy.peerCol : copy.cols[idx]} (${list.length})`;
    svg.append(header);
  });

  // Add edges from external peer_url nodes to 2-hop audited peerChain nodes
  const allRenderEdges = [...edges];
  if (hasPeerCol) {
    for (const p of safePeers) {
      const peerId = p.origin || p.networkUrl;
      if (!peerId || !nodePos.has(peerId)) continue;
      for (const extNode of cols[2]) {
        if (String(extNode.id).startsWith(p.origin || "__none__")) {
          allRenderEdges.push({
            from: extNode.id,
            to: peerId,
            kind: p.verdict === "block" || p.redirectedCrossOrigin ? "calls_peer" : "peer_chain_hop",
          });
        }
      }
    }
  }

  // Edges (smooth cubic Bézier paths; edges skipping columns arch gently to stay readable)
  const edgesGroup = svgEl("g", { fill: "none" });
  for (const edge of allRenderEdges) {
    const a = nodePos.get(edge.from);
    const b = nodePos.get(edge.to);
    if (!a || !b) continue;
    const ca = nodeCol.get(edge.from) ?? 0;
    const cb = nodeCol.get(edge.to) ?? 0;
    const colGap = Math.abs(cb - ca);

    const x1 = a.x + halfW;
    const y1 = a.y;
    const x2 = b.x - halfW;
    const y2 = b.y;
    const dx = Math.max(40, (x2 - x1) * 0.45);
    // Gentle arc offset when skipping intermediate columns so lines don't cut across node centers
    const arch = colGap >= 2 ? (y2 >= y1 ? 22 : -22) : 0;

    const d = `M ${x1} ${y1} C ${x1 + dx} ${y1 + arch}, ${x2 - dx} ${y2 + arch}, ${x2} ${y2}`;
    const isTaintEdge =
      taintedAgents.has(edge.from) &&
      (edge.kind === "calls_peer" || edge.kind === "calls_mcp" || edge.kind === "calls_action");

    edgesGroup.append(
      svgEl("path", {
        d,
        stroke: isTaintEdge ? "#d97706" : "#94a3b8",
        "stroke-width": isTaintEdge ? 2.2 : 1.4,
        "stroke-opacity": isTaintEdge ? 0.92 : 0.72,
        "stroke-dasharray": isTaintEdge ? "6 4" : "",
        "marker-end": isTaintEdge ? "url(#arrow-taint)" : "url(#arrow-std)",
      })
    );
  }
  svg.append(edgesGroup);

  // Nodes
  let selectedRect = null;
  const renderNodes = hasPeerCol ? [...nodes, ...cols[4]] : nodes;
  for (const node of renderNodes) {
    const pos = nodePos.get(node.id);
    if (!pos) continue;
    const isTainted = taintedAgents.has(node.id);
    const fill = node.kind === "peer_chain"
      ? (node.effect === "block" ? "#991b1b" : node.effect === "caution" ? "#b45309" : "#166534")
      : nodeColor(node);
    const g = svgEl("g", {
      transform: `translate(${pos.x - halfW}, ${pos.y - halfH})`,
      class: "ag-graph-node",
      tabindex: "0",
      role: "button",
      "aria-label": node.effect ? `${node.id} (${node.kind}, ${node.effect})` : `${node.id} (${node.kind})`,
    });

    const title = svgEl("title");
    title.textContent = node.effect ? `${node.id}\n${node.kind} (${node.effect})` : `${node.id}\n${node.kind}`;
    g.append(title);

    const rect = svgEl("rect", {
      width: nodeW,
      height: nodeH,
      rx: 8,
      fill,
      stroke: isTainted ? "#f59e0b" : "#cbd5e1",
      "stroke-width": isTainted ? 2.5 : 1,
    });
    g.append(rect);

    const txt = svgEl("text", {
      x: halfW,
      y: 19,
      "text-anchor": "middle",
      fill: "#f8fafc",
      "font-size": 11,
      "font-weight": 600,
    });
    txt.textContent = shortNodeName(node.id);

    const sub = svgEl("text", {
      x: halfW,
      y: 33,
      "text-anchor": "middle",
      fill: "#e2e8f0",
      "font-size": 9.5,
    });
    sub.textContent =
      node.kind === "peer_chain"
        ? (node.redirectedCrossOrigin
            ? "302 BLOCKED"
            : `${node.score ?? "--"}${node.grade ? ` (${node.grade})` : ""} · ${node.ed25519Status || "unsigned"}`)
        : node.effect
          ? `${node.kind} · ${node.effect}`
          : node.kind;
    g.append(txt, sub);

    const activate = () => {
      if (selectedRect) {
        selectedRect.rect.setAttribute("stroke", selectedRect.isTainted ? "#f59e0b" : "#cbd5e1");
        selectedRect.rect.setAttribute("stroke-width", selectedRect.isTainted ? "2.5" : "1");
      }
      rect.setAttribute("stroke", "#0284c7");
      rect.setAttribute("stroke-width", "3");
      selectedRect = { rect, isTainted };
      if (typeof onSelectNode === "function") onSelectNode(node);
    };

    g.addEventListener("click", activate);
    g.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        activate();
      }
    });
    svg.append(g);
  }

  container.append(svg);

  // Compact legend strip
  const legend = document.createElement("div");
  legend.className = "ag-graph-legend";
  for (const item of copy.legend) {
    const chip = document.createElement("span");
    chip.className = "ag-legend-item";
    const swatch = document.createElement("span");
    swatch.className = item.dashed ? "ag-legend-line" : "ag-legend-dot";
    swatch.style.setProperty(item.dashed ? "border-top-color" : "background-color", item.color);
    chip.append(swatch, document.createTextNode(item.label));
    legend.append(chip);
  }
  container.append(legend);
}
