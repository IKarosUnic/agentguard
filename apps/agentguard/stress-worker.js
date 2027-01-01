// Dedicated module Web Worker for AgentGuard's local Defensive Stress & Fuzz Suite.
// Keeps UI responsive while exercising agentguard-shield & agentguard-core locally (0 external traffic).

import { runDefensiveStressSuite } from "./stress-engine.js";

self.addEventListener("message", async (event) => {
  const iterations = Number(event?.data?.iterations || 250);
  try {
    const report = await runDefensiveStressSuite({
      iterations,
      onProgress: (info) => {
        self.postMessage({ type: "progress", ...info });
      },
    });
    self.postMessage({ type: "done", report });
  } catch (err) {
    self.postMessage({
      type: "error",
      error: err?.message || "Stress suite failed inside Web Worker.",
    });
  }
});
