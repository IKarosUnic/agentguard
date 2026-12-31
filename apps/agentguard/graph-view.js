// Pure inline-SVG DAG / Agent Graph renderer with taint-path highlighting.
// Zero external dependencies, zero innerHTML string concatenation of untrusted text.

const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(tag, attrs = {}) {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [k, v] of Object.entries(attrs)) {
    el.setAttribute(k, String(v));
  }
  return el;
}

function nodeColor(node) {
  switch (node.kind) {
    case "front_agent": return "#1d4ed8";
    case "agent": return "#0f766e";
    case "site_action":
      if (node.effect === "irreversible") return "#b91c1c";
      if (node.effect === "write") return "#b45309";
      return "#15803d";
    case "peer_url":
    case "mcp": return "#6d28d9";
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

export function renderAgentGraph(container, graph, findings = [], onSelectNode = null) {
  container.replaceChildren();
  const nodes = Array.isArray(graph?.nodes) ? graph.nodes.filter((n) => n.kind !== "toolbox_tool") : [];
  const edges = Array.isArray(graph?.edges) ? graph.edges : [];

  if (nodes.length === 0) {
    const empty = document.createElement("p");
    empty.className = "muted";
    empty.textContent = "No agent graph nodes found in the loaded bundle.";
    container.append(empty);
    return;
  }

  const taintedAgents = new Set(
    findings
      .filter((f) => f.id === "AG-INJ-001")
      .map((f) => String(f.location || "").split("#")[1])
      .filter(Boolean)
  );

  const cols = [[], [], [], []];
  for (const n of nodes) {
    cols[columnFor(n)].push(n);
  }

  const colX = [110, 320, 540, 770];
  const nodePos = new Map();
  let maxRows = 1;
  for (const c of cols) {
    if (c.length > maxRows) maxRows = c.length;
  }
  const height = Math.max(260, maxRows * 74 + 60);
  const width = 900;

  for (let c = 0; c < cols.length; c += 1) {
    const list = cols[c];
    for (let r = 0; r < list.length; r += 1) {
      const y = 50 + r * 70 + (maxRows - list.length) * 14;
      nodePos.set(list[r].id, { x: colX[c], y });
    }
  }

  const svg = svgEl("svg", {
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
    "aria-label": "Agent delegation, tool, and prompt-injection taint graph",
    class: "ag-graph-svg",
  });

  const defs = svgEl("defs");
  for (const [id, color] of [["arrow-std", "#64748b"], ["arrow-taint", "#f59e0b"]]) {
    const marker = svgEl("marker", {
      id,
      viewBox: "0 0 10 10",
      refX: 9,
      refY: 5,
      markerWidth: 6,
      markerHeight: 6,
      orient: "auto-start-reverse",
    });
    marker.append(svgEl("path", { d: "M 0 0 L 10 5 L 0 10 z", fill: color }));
    defs.append(marker);
  }
  svg.append(defs);

  // Column labels
  const labels = ["Front Agent", "Specialists", "External (Untrusted)", "Actions / Tools"];
  labels.forEach((lbl, idx) => {
    const t = svgEl("text", { x: colX[idx], y: 20, "text-anchor": "middle", fill: "#94a3b8", "font-size": 11, "font-weight": 600 });
    t.textContent = lbl;
    svg.append(t);
  });

  // Edges
  for (const edge of edges) {
    const a = nodePos.get(edge.from);
    const b = nodePos.get(edge.to);
    if (!a || !b) continue;
    const isTaintEdge =
      taintedAgents.has(edge.from) &&
      (edge.kind === "calls_peer" || edge.kind === "calls_mcp" || edge.kind === "calls_action");
    const line = svgEl("line", {
      x1: a.x + 76,
      y1: a.y,
      x2: b.x - 76,
      y2: b.y,
      stroke: isTaintEdge ? "#f59e0b" : "#475569",
      "stroke-width": isTaintEdge ? 2.5 : 1.5,
      "stroke-dasharray": isTaintEdge ? "6 4" : "",
      "marker-end": isTaintEdge ? "url(#arrow-taint)" : "url(#arrow-std)",
    });
    svg.append(line);
  }

  // Nodes
  for (const node of nodes) {
    const pos = nodePos.get(node.id);
    if (!pos) continue;
    const g = svgEl("g", { transform: `translate(${pos.x - 76}, ${pos.y - 20})`, style: "cursor:pointer" });
    g.append(
      svgEl("rect", {
        width: 152,
        height: 40,
        rx: 8,
        fill: nodeColor(node),
        stroke: taintedAgents.has(node.id) ? "#fbbf24" : "#cbd5e1",
        "stroke-width": taintedAgents.has(node.id) ? 2.5 : 1,
      })
    );
    const shortLabel = node.id.length > 20 ? `${node.id.slice(0, 19)}…` : node.id;
    const txt = svgEl("text", { x: 76, y: 17, "text-anchor": "middle", fill: "#f8fafc", "font-size": 11, "font-weight": 600 });
    txt.textContent = shortLabel;
    const sub = svgEl("text", { x: 76, y: 31, "text-anchor": "middle", fill: "#e2e8f0", "font-size": 9.5 });
    sub.textContent = node.effect ? `${node.kind} (${node.effect})` : node.kind;
    g.append(txt, sub);
    if (typeof onSelectNode === "function") {
      g.addEventListener("click", () => onSelectNode(node));
    }
    svg.append(g);
  }

  container.append(svg);
}
