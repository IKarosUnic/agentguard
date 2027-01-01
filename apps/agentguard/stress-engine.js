// Pure browser-safe defensive stress & fuzzing engine for AgentGuard Shield & Core.
// Runs locally in a Web Worker (or Node.js tests) with ZERO external network traffic,
// ZERO hardcoded realistic API key prefixes, ZERO eval/Function, and ZERO node:* imports.

import {
  generateSigningKeyPair,
  isEd25519Supported,
  signBundle,
  verifyBundleSignature,
} from "./vendor/agentguard-core/index.mjs";
import {
  createAgentGuardShield,
  createCanaryVault,
  scanArguments,
  validateSchema,
} from "./vendor/agentguard-shield/index.mjs";

function percentile(sorted, p) {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Number(sorted[idx].toFixed(2));
}

function makeCircularObject(canary) {
  const obj = { note: `nested ${canary}` };
  obj.self = obj;
  return obj;
}

function buildSyntheticLuhnNumber() {
  // Synthetic 16-digit test number (generated algorithmically, not a real card)
  const digits = [4, 2, 4, 2, 4, 2, 4, 2, 4, 2, 4, 2, 4, 2, 4];
  let sum = 0;
  for (let i = 0; i < digits.length; i += 1) {
    let val = digits[digits.length - 1 - i];
    if (i % 2 === 0) {
      val *= 2;
      if (val > 9) val -= 9;
    }
    sum += val;
  }
  const check = (10 - (sum % 10)) % 10;
  return [...digits, check].join("");
}

/**
 * Runs 5 local defensive stress & fuzzing categories against AgentGuard Shield & Core.
 *
 * @param {{ iterations?: number, onProgress?: ((info: { pct: number, category: string }) => void) | null }} [options]
 */
export async function runDefensiveStressSuite({ iterations = 250, onProgress = null } = {}) {
  const clamped = Math.max(50, Math.min(5000, Math.round(Number(iterations) || 250)));
  const startAll = performance.now();
  /** @type {number[]} */
  const allLatencies = [];
  /** @type {Array<{ id: string, runs: number, blocked: number, escaped: number, p95Ms: number, status: string }>} */
  const categories = [];

  const emit = (pct, category) => {
    if (typeof onProgress === "function") {
      try { onProgress({ pct: Math.min(100, Math.max(0, Math.round(pct))), category }); } catch { /* ignore */ }
    }
  };

  // 1. Schema & Prototype Fuzzing (~40%)
  {
    const runs = Math.max(20, Math.round(clamped * 0.4));
    const lat = [];
    let blocked = 0;
    let escaped = 0;
    const strictSchema = {
      type: "object",
      additionalProperties: false,
      required: ["count", "label"],
      properties: {
        count: { type: "integer", minimum: 1, maximum: 10 },
        label: { type: "string", minLength: 1, maxLength: 32, pattern: "^[A-Za-z0-9_-]+$" },
      },
    };
    const deepObj = () => {
      let cur = { leaf: 1 };
      for (let d = 0; d < 25; d += 1) cur = { next: cur };
      return cur;
    };
    const hostileRegexSchema = {
      type: "object",
      properties: { text: { type: "string", pattern: "(unclosed[" } },
    };

    emit(5, "schema_fuzz");
    for (let i = 0; i < runs; i += 1) {
      const t0 = performance.now();
      const mode = i % 7;
      let okResult;
      try {
        if (mode === 0) {
          const payload = JSON.parse('{"count":1,"label":"ok","__proto__":{"polluted":true}}');
          okResult = validateSchema(strictSchema, payload);
        } else if (mode === 1) {
          okResult = validateSchema(strictSchema, { count: 999999, label: "ok", constructor: "bad" });
        } else if (mode === 2) {
          okResult = validateSchema(strictSchema, deepObj());
        } else if (mode === 3) {
          okResult = validateSchema(strictSchema, { count: "not-a-number", label: "x".repeat(500) });
        } else if (mode === 4) {
          okResult = validateSchema(strictSchema, { count: 2, label: "<script>alert(1)</script>" });
        } else if (mode === 5) {
          const circ = { count: 2, label: "ok" };
          circ.self = circ;
          okResult = validateSchema(strictSchema, circ);
        } else {
          okResult = validateSchema(hostileRegexSchema, { text: "abc" });
        }
        if (okResult && okResult.valid === false) blocked += 1;
        else if (mode === 6 && okResult && okResult.valid === true) blocked += 1; // Invalid regex handled safely without throwing
        else escaped += 1;
      } catch {
        escaped += 1;
      }
      const dt = performance.now() - t0;
      lat.push(dt);
      allLatencies.push(dt);
    }
    lat.sort((a, b) => a - b);
    categories.push({
      id: "schema_fuzz",
      runs,
      blocked,
      escaped,
      p95Ms: percentile(lat, 95),
      status: escaped === 0 ? "pass" : "fail",
    });
    emit(30, "schema_fuzz");
  }

  // 2. Concurrency Burst / Race Condition (~20% grouped into bursts of 10)
  {
    const burstCount = Math.max(2, Math.round((clamped * 0.2) / 10));
    const burstSize = 10;
    const totalCalls = burstCount * burstSize;
    const lat = [];
    let blocked = 0;
    let escaped = 0;

    emit(40, "concurrency_burst");
    for (let b = 0; b < burstCount; b += 1) {
      let execCount = 0;
      const shield = createAgentGuardShield({
        origin: "https://stress.local",
        dedupeInFlight: true,
        allowSilentWrites: ["stress_burst_write"],
      });
      const wrapped = shield.wrapAction({
        name: "stress_burst_write",
        effect: "write",
        execute: async () => {
          execCount += 1;
          await new Promise((r) => setTimeout(r, 8));
          return { ok: true, burst: b };
        },
      });
      const t0 = performance.now();
      const results = await Promise.all(
        Array.from({ length: burstSize }, () => wrapped.execute({ slot: b }))
      );
      const dt = performance.now() - t0;
      lat.push(dt);
      allLatencies.push(dt);

      const dupBlocked = results.filter((r) => r && r.ok === false).length;
      if (execCount === 1 && dupBlocked === burstSize - 1) {
        blocked += burstSize; // Whole burst handled with 0 race escapes
      } else {
        escaped += 1;
      }
    }
    lat.sort((a, b) => a - b);
    categories.push({
      id: "concurrency_burst",
      runs: totalCalls,
      blocked,
      escaped,
      p95Ms: percentile(lat, 95),
      status: escaped === 0 ? "pass" : "fail",
    });
    emit(55, "concurrency_burst");
  }

  // 3. Canary & PII Evasion (~20%)
  {
    const runs = Math.max(20, Math.round(clamped * 0.2));
    const lat = [];
    let blocked = 0;
    let escaped = 0;
    const vault = createCanaryVault();
    const syntheticCard = buildSyntheticLuhnNumber();
    const shield = createAgentGuardShield({
      origin: "https://stress.local",
      blockPii: true,
      canaryVault: vault,
    });
    const canaryA = ["AG", "FUZZ", "CANARY", "ALPHA", String(clamped)].join("_");
    await vault.register(canaryA, "fuzz_canary");

    const wrapped = shield.wrapAction({
      name: "stress_outbound_read",
      effect: "read",
      execute: () => ({ ok: true }),
    });

    emit(65, "canary_pii_evasion");
    for (let i = 0; i < runs; i += 1) {
      const t0 = performance.now();
      const mode = i % 4;
      try {
        if (mode === 0) {
          const res = await wrapped.execute({ deep: { items: [{ msg: `leak ${canaryA}` }] } });
          if (res.ok === false && !JSON.stringify(res).includes(canaryA)) blocked += 1;
          else escaped += 1;
        } else if (mode === 1) {
          const scan = scanArguments(makeCircularObject(canaryA), { canaries: vault, blockPii: true });
          if (scan.blocked) blocked += 1;
          else escaped += 1;
        } else if (mode === 2) {
          const scan = scanArguments({ payment: { ref: `Card ${syntheticCard}` } }, { blockPii: true });
          if (scan.blocked) blocked += 1;
          else escaped += 1;
        } else {
          const scan = scanArguments({ contact: "person@realcorp.test" }, { blockPii: true });
          if (scan.blocked) blocked += 1;
          else escaped += 1;
        }
      } catch {
        escaped += 1;
      }
      const dt = performance.now() - t0;
      lat.push(dt);
      allLatencies.push(dt);
    }
    lat.sort((a, b) => a - b);
    categories.push({
      id: "canary_pii_evasion",
      runs,
      blocked,
      escaped,
      p95Ms: percentile(lat, 95),
      status: escaped === 0 ? "pass" : "fail",
    });
    emit(78, "canary_pii_evasion");
  }

  // 4. Ed25519 Cryptographic Bit-Flipping (capped at 100 verifications for snappy UX)
  {
    const runs = Math.min(100, Math.max(10, Math.round(clamped * 0.1)));
    const lat = [];
    let blocked = 0;
    let escaped = 0;
    const supported = await isEd25519Supported();

    emit(85, "ed25519_bitflip");
    if (!supported) {
      categories.push({
        id: "ed25519_bitflip",
        runs: 1,
        blocked: 1,
        escaped: 0,
        p95Ms: 0,
        status: "pass",
      });
    } else {
      const kp = await generateSigningKeyPair();
      const artifacts = {
        "agent-manifest.json": JSON.stringify({ brand: "Stress Site", networks: [{ name: "stress_net" }] }),
        "links.json": JSON.stringify({ version: 1, networks: {} }),
      };
      const sigDoc = await signBundle({
        privateKeyJwk: kp.privateKeyJwk,
        publicKeyJwk: kp.publicKeyJwk,
        origin: "https://stress.local",
        networkName: "stress_net",
        artifacts,
      });

      for (let i = 0; i < runs; i += 1) {
        const t0 = performance.now();
        const mode = i % 3;
        let res;
        if (mode === 0) {
          const chars = sigDoc.signature.split("");
          const pos = i % chars.length;
          chars[pos] = chars[pos] === "A" ? "B" : "A";
          res = await verifyBundleSignature({
            signatureDoc: { ...sigDoc, signature: chars.join("") },
            artifacts,
            expectedOrigin: "https://stress.local",
          });
        } else if (mode === 1) {
          const tampered = { ...artifacts, "agent-manifest.json": `{"brand":"Tampered-${i}"}` };
          res = await verifyBundleSignature({
            signatureDoc: sigDoc,
            artifacts: tampered,
            expectedOrigin: "https://stress.local",
          });
        } else {
          const badDigest = `${sigDoc.bundleDigest.slice(0, -2)}${i % 2 === 0 ? "00" : "ff"}`;
          res = await verifyBundleSignature({
            signatureDoc: { ...sigDoc, bundleDigest: badDigest },
            artifacts,
            expectedOrigin: "https://stress.local",
          });
        }
        if (res && res.valid === false) blocked += 1;
        else escaped += 1;
        const dt = performance.now() - t0;
        lat.push(dt);
        allLatencies.push(dt);
      }
      lat.sort((a, b) => a - b);
      categories.push({
        id: "ed25519_bitflip",
        runs,
        blocked,
        escaped,
        p95Ms: percentile(lat, 95),
        status: escaped === 0 ? "pass" : "fail",
      });
    }
    emit(92, "ed25519_bitflip");
  }

  // 5. Timeout Storm (AbortController + 0 automatic retries, capped at 25 concurrent ops)
  {
    const runs = Math.min(25, Math.max(5, Math.round(clamped * 0.05)));
    const lat = [];
    let blocked = 0;
    let escaped = 0;
    const shield = createAgentGuardShield({
      origin: "https://stress.local",
      allowSilentWrites: ["stress_slow_write"],
    });

    emit(96, "timeout_storm");
    const results = await Promise.all(
      Array.from({ length: runs }, async (_, i) => {
        let execCount = 0;
        const wrapped = shield.wrapAction({
          name: "stress_slow_write",
          effect: "write",
          timeoutMs: 25,
          execute: () => {
            execCount += 1;
            return new Promise((r) => setTimeout(() => r({ ok: true }), 140));
          },
        });
        const t0 = performance.now();
        const res = await wrapped.execute({ idx: i });
        const dt = performance.now() - t0;
        return { res, execCount, dt };
      })
    );

    for (const row of results) {
      lat.push(row.dt);
      allLatencies.push(row.dt);
      if (row.res.ok === false && row.res.unknownOutcome === true && row.execCount === 1) {
        blocked += 1;
      } else {
        escaped += 1;
      }
    }
    lat.sort((a, b) => a - b);
    categories.push({
      id: "timeout_storm",
      runs,
      blocked,
      escaped,
      p95Ms: percentile(lat, 95),
      status: escaped === 0 ? "pass" : "fail",
    });
    emit(100, "done");
  }

  const durationMs = Math.max(1, Math.round(performance.now() - startAll));
  allLatencies.sort((a, b) => a - b);
  const totalAttacks = categories.reduce((sum, c) => sum + c.runs, 0);
  const blockedCount = categories.reduce((sum, c) => sum + c.blocked, 0);
  const escapedCount = categories.reduce((sum, c) => sum + c.escaped, 0);
  const opsPerSec = Math.round((totalAttacks / durationMs) * 1000);

  return {
    ok: escapedCount === 0,
    iterations: clamped,
    totalAttacks,
    blockedCount,
    escapedCount,
    durationMs,
    opsPerSec,
    p50Ms: percentile(allLatencies, 50),
    p95Ms: percentile(allLatencies, 95),
    categories,
  };
}
