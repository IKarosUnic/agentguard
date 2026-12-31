/**
 * Drop-in AgentGuard Shield wrapper for upstream `registerActions(actions)` contracts.
 *
 * Zero Node.js imports, zero hard dependency on `agentguard-core`, zero eval/Function.
 * Never monkey-patches `window.fetch` or runtime internals.
 */

import { canonicalStringify as defaultCanonicalStringify, randomId, sha256Hex as defaultSha256Hex } from './crypto-utils.mjs';
import { createCanaryVault, scanArguments } from './pii-canary.mjs';
import { preflightPeerCheck } from './preflight.mjs';
import { createReceiptStore } from './receipts.mjs';
import { validateSchema } from './schema-validator.mjs';

const DEFAULT_TIMEOUT_MS = 15_000;
const MIN_TIMEOUT_MS = 50;
const MAX_TIMEOUT_MS = 180_000;

/**
 * Normalizes an origin string to `scheme://host[:port]`.
 * @param {string} raw
 * @returns {string | null}
 */
function normalizeOrigin(raw) {
  try {
    const u = new URL(String(raw || ''));
    if (u.protocol === 'https:' || u.protocol === 'http:') return u.origin;
    return null;
  } catch {
    return null;
  }
}

/**
 * Checks whether a bridge action permits `callerOrigin`.
 * Rejects `"*"` for `write` and `irreversible` actions (fail-closed).
 *
 * @param {object} action
 * @param {string} callerOrigin
 * @returns {{ allowed: boolean, reason?: string }}
 */
export function checkBridgeCaller(action, callerOrigin) {
  const effect = String(action?.effect || 'write');
  const origins = action?.callerOrigins;

  if (!Array.isArray(origins) || origins.length === 0) {
    return { allowed: false, reason: 'Bridge action lacks a callerOrigins allow-list.' };
  }

  const normalizedCaller = normalizeOrigin(callerOrigin);
  if (!normalizedCaller) {
    return { allowed: false, reason: 'Invalid or missing bridge caller origin.' };
  }

  const hasWildcard = origins.includes('*');
  if (hasWildcard && (effect === 'write' || effect === 'irreversible')) {
    return { allowed: false, reason: 'Bridge write/irreversible actions may never allow "*" callers.' };
  }

  if (hasWildcard && effect === 'read') {
    return { allowed: true };
  }

  const allowedSet = new Set(origins.map((o) => normalizeOrigin(o)).filter(Boolean));
  if (!allowedSet.has(normalizedCaller)) {
    return { allowed: false, reason: `Caller origin "${normalizedCaller}" is not allowed for "${action.name}".` };
  }

  return { allowed: true };
}

/**
 * Creates a timeout + optional external AbortSignal controller.
 * @param {number} timeoutMs
 * @param {AbortSignal | undefined} externalSignal
 */
function createExecutionSignal(timeoutMs, externalSignal) {
  const controller = new AbortController();
  let timedOut = false;

  const timer = setTimeout(() => {
    timedOut = true;
    controller.abort(new Error(`Action timed out after ${timeoutMs}ms.`));
  }, timeoutMs);

  const onExternalAbort = () => {
    controller.abort(externalSignal?.reason || new Error('Action aborted by caller.'));
  };

  if (externalSignal) {
    if (externalSignal.aborted) {
      onExternalAbort();
    } else {
      externalSignal.addEventListener('abort', onExternalAbort, { once: true });
    }
  }

  return {
    signal: controller.signal,
    didTimeout: () => timedOut,
    cleanup() {
      clearTimeout(timer);
      if (externalSignal) {
        externalSignal.removeEventListener('abort', onExternalAbort);
      }
    },
  };
}

/**
 * Runs a promise while racing against an AbortSignal.
 * @param {Promise<unknown>} promise
 * @param {AbortSignal} signal
 */
function raceWithAbort(promise, signal) {
  if (signal.aborted) {
    return Promise.reject(signal.reason || new Error('Aborted'));
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(signal.reason || new Error('Aborted'));
    signal.addEventListener('abort', onAbort, { once: true });
    Promise.resolve(promise).then(
      (val) => {
        signal.removeEventListener('abort', onAbort);
        resolve(val);
      },
      (err) => {
        signal.removeEventListener('abort', onAbort);
        reject(err);
      }
    );
  });
}

/**
 * Creates an AgentGuard Shield instance.
 *
 * @param {{
 *   origin?: string,
 *   confirmAction?: ((req: { action: object, args: unknown, argsHash: string, origin: string, fullPayload: string, exceedsNativePreview: boolean }) => boolean | { approved: boolean } | Promise<boolean | { approved: boolean }>),
 *   preCheck?: ((action: object, args: unknown) => { ok: boolean, reason?: string, field?: string } | Promise<{ ok: boolean, reason?: string, field?: string }>),
 *   allowSilentWrites?: string[],
 *   confirmIrreversible?: boolean,
 *   blockPii?: boolean,
 *   dedupeInFlight?: boolean,
 *   defaultTimeoutMs?: number,
 *   canaryVault?: ReturnType<typeof createCanaryVault>,
 *   receipts?: ReturnType<typeof createReceiptStore>,
 *   pinStore?: { get: (key: string) => any } | Map<string, any> | null,
 *   coreHelpers?: {
 *     sha256Hex?: (input: string) => Promise<string>,
 *     canonicalStringify?: (value: unknown) => string,
 *     createPinSnapshot?: (input: object) => Promise<object>,
 *     diffPinSnapshot?: (prev: object, curr: object) => object
 *   } | null
 * }} [options]
 */
export function createAgentGuardShield(options = {}) {
  const defaultOrigin = String(options.origin || globalThis.location?.origin || '');
  const confirmAction = typeof options.confirmAction === 'function' ? options.confirmAction : null;
  const globalPreCheck = typeof options.preCheck === 'function' ? options.preCheck : null;
  const allowSilentWrites = new Set(Array.isArray(options.allowSilentWrites) ? options.allowSilentWrites : []);
  const confirmIrreversible = Boolean(options.confirmIrreversible);
  const blockPiiDefault = options.blockPii;
  const dedupeInFlight = options.dedupeInFlight !== false;
  const defaultTimeoutMs = Math.max(
    MIN_TIMEOUT_MS,
    Math.min(MAX_TIMEOUT_MS, Number.isFinite(options.defaultTimeoutMs) ? Number(options.defaultTimeoutMs) : DEFAULT_TIMEOUT_MS)
  );
  const canaryVault = options.canaryVault || createCanaryVault();
  const receipts = options.receipts || createReceiptStore();
  const pinStore = options.pinStore || null;
  const coreHelpers = options.coreHelpers || null;
  const hashFn = coreHelpers?.sha256Hex || defaultSha256Hex;
  const stringifyFn = coreHelpers?.canonicalStringify || defaultCanonicalStringify;

  /** @type {Set<string>} */
  const inFlightKeys = new Set();

  /**
   * Wraps a single action definition while preserving upstream contract fields.
   * @param {object} action
   */
  function wrapAction(action) {
    if (!action || typeof action !== 'object' || typeof action.execute !== 'function') {
      throw new TypeError('Action definition must be an object with an execute function.');
    }

    const actionName = String(action.name || 'unnamed_action');
    const effect = String(action.effect || 'write');
    const isMutating = effect === 'write' || effect === 'irreversible';
    const isBridge = action.availability === 'bridge';
    const actionTimeoutMs = Math.max(
      MIN_TIMEOUT_MS,
      Math.min(MAX_TIMEOUT_MS, Number.isFinite(action.timeoutMs) ? Number(action.timeoutMs) : defaultTimeoutMs)
    );

    const wrappedExecute = async (args, ctx = {}) => {
      const startTime = Date.now();
      const receiptId = randomId('rcpt');
      const origin = String(ctx?.callerOrigin || defaultOrigin || '');
      const argKeys =
        args && typeof args === 'object' && !Array.isArray(args) ? Object.keys(args).sort() : [];
      const canonicalArgs = stringifyFn(args ?? null);
      const argsHash = await hashFn(canonicalArgs);

      const record = (decision, status, extra = {}) =>
        receipts.record({
          receiptId,
          actionName,
          effect,
          origin,
          argsHash,
          argKeys,
          decision,
          status,
          durationMs: Date.now() - startTime,
          ...extra,
        });

      // 1. Schema validation
      const schemaResult = validateSchema(action.inputSchema, args);
      if (!schemaResult.valid) {
        const firstErr = schemaResult.errors[0];
        const reason = `Schema validation failed: ${firstErr?.message || 'invalid arguments'}`;
        record('blocked_schema', 'refused', { reason });
        return {
          ok: false,
          reason,
          field: firstErr?.path && firstErr.path !== '$' ? firstErr.path : undefined,
          receiptId,
        };
      }

      // 2. PII & secret canary scan (canaries ALWAYS blocked; PII defaults to blocked on bridge actions)
      const blockPii = blockPiiDefault !== undefined ? Boolean(blockPiiDefault) : isBridge;
      const scan = scanArguments(args, { canaries: canaryVault, blockPii });
      if (scan.blocked) {
        const hasCanaryOrSecret = scan.findings.some((f) => f.severity === 'critical');
        const decision = hasCanaryOrSecret ? 'blocked_canary' : 'blocked_pii';
        const reason = hasCanaryOrSecret
          ? 'Blocked: potential secret/key canary detected in action arguments.'
          : 'Blocked: potential personal data (PII) detected in action arguments.';
        record(decision, 'refused', { reason });
        return { ok: false, reason, receiptId };
      }

      // 3. Bridge origin check
      if (isBridge || ctx?.callerOrigin) {
        const bridgeCheck = checkBridgeCaller(action, String(ctx?.callerOrigin || ''));
        if (!bridgeCheck.allowed) {
          record('blocked_bridge', 'refused', { reason: bridgeCheck.reason });
          return { ok: false, reason: bridgeCheck.reason, receiptId };
        }
      }

      // 4. In-flight duplicate guard for write / irreversible
      const inflightKey = `${actionName}:${argsHash}`;
      if (dedupeInFlight && isMutating) {
        if (inFlightKeys.has(inflightKey)) {
          const reason = `Duplicate in-flight invocation blocked for "${actionName}".`;
          record('blocked_duplicate', 'refused', { reason });
          return { ok: false, reason, receiptId };
        }
      }

      // 5. Optional read-only preCheck (for irreversible actions)
      if (effect === 'irreversible') {
        const checkFn = typeof action.preCheck === 'function' ? action.preCheck : globalPreCheck;
        if (checkFn) {
          try {
            const checkRes = await checkFn(effect === 'irreversible' && typeof action.preCheck === 'function' ? args : action, args);
            if (checkRes && checkRes.ok === false) {
              const reason = String(checkRes.reason || `Pre-check refused "${actionName}".`);
              record('blocked_policy', 'refused', { reason });
              return { ok: false, reason, field: checkRes.field, receiptId };
            }
          } catch {
            const reason = `Pre-check failed for "${actionName}".`;
            record('blocked_policy', 'refused', { reason });
            return { ok: false, reason, receiptId };
          }
        }
      }

      // 6. Confirmation gate (§3.1 divergence mitigation for `write`; optional for `irreversible`)
      let decision = 'auto_allowed';
      const needsWriteConfirm = effect === 'write' && !allowSilentWrites.has(actionName);
      const needsIrreversibleConfirm = effect === 'irreversible' && confirmIrreversible;

      if (needsWriteConfirm || needsIrreversibleConfirm) {
        if (!confirmAction) {
          const reason = `${effect === 'write' ? 'Write' : 'Irreversible'} action blocked: no confirmation handler configured.`;
          record('blocked_policy', 'refused', { reason });
          return { ok: false, reason, receiptId };
        }
        let approved = false;
        try {
          const confirmRes = await confirmAction({
            action,
            args,
            argsHash,
            origin,
            fullPayload: canonicalArgs,
            exceedsNativePreview: canonicalArgs.length > 140,
          });
          approved = confirmRes === true || (typeof confirmRes === 'object' && confirmRes !== null && confirmRes.approved === true);
        } catch {
          approved = false;
        }
        if (!approved) {
          const reason = 'Action declined by visitor.';
          record('declined', 'refused', { reason });
          return { ok: false, reason, receiptId };
        }
        decision = 'confirmed';
      }

      // 7. Execute with timeout, AbortController, and NO automatic retry
      if (dedupeInFlight && isMutating) {
        inFlightKeys.add(inflightKey);
      }
      const execCtrl = createExecutionSignal(actionTimeoutMs, ctx?.signal);
      try {
        const execCtx = { ...ctx, signal: execCtrl.signal, receiptId };
        const result = await raceWithAbort(Promise.resolve().then(() => action.execute(args, execCtx)), execCtrl.signal);

        if (result && typeof result === 'object' && result.ok === false) {
          const reason = String(result.reason || 'Action refused.');
          record(decision, 'refused', { reason });
          return { ...result, receiptId };
        }
        record(decision, 'ok');
        return result;
      } catch (err) {
        const timedOut = execCtrl.didTimeout();
        const isUnknown = isMutating;
        const safeReason = isUnknown
          ? `Outcome unknown: "${actionName}" did not complete safely (${timedOut ? 'timeout' : 'error'}). Do not retry automatically.`
          : `Action "${actionName}" failed (${timedOut ? 'timeout' : 'error'}).`;
        record(decision, timedOut ? 'timeout' : isUnknown ? 'unknown_outcome' : 'error', {
          reason: safeReason,
          outcomeUnknown: isUnknown,
        });
        return {
          ok: false,
          unknownOutcome: isUnknown,
          receiptId,
          reason: safeReason,
        };
      } finally {
        execCtrl.cleanup();
        if (dedupeInFlight && isMutating) {
          inFlightKeys.delete(inflightKey);
        }
      }
    };

    return {
      ...action,
      execute: wrappedExecute,
    };
  }

  /**
   * Wraps an array of action definitions.
   * @param {Array<object>} actions
   */
  function wrapActions(actions) {
    return (Array.isArray(actions) ? actions : []).map((a) => wrapAction(a));
  }

  /**
   * Wraps an upstream `registerActions(actions)` function so every registered action is shielded.
   * @param {(registry: { register: (def: object) => unknown }) => unknown} registerActionsFn
   */
  function createShieldedRegistrar(registerActionsFn) {
    return (registry) =>
      registerActionsFn({
        ...registry,
        register(def) {
          return registry.register(wrapAction(def));
        },
      });
  }

  /**
   * Preflight helper bound to this shield's pinStore and coreHelpers.
   */
  function preflightPeer(networkUrl, extra = {}) {
    return preflightPeerCheck(networkUrl, {
      pinStore,
      coreHelpers,
      ...extra,
    });
  }

  function getStats() {
    const all = receipts.list();
    return {
      totalReceipts: all.length,
      inFlightCount: inFlightKeys.size,
      canaryCount: canaryVault.size(),
      byStatus: all.reduce((acc, r) => {
        acc[r.status] = (acc[r.status] || 0) + 1;
        return acc;
      }, /** @type {Record<string, number>} */ ({})),
    };
  }

  return {
    wrapAction,
    wrapActions,
    createShieldedRegistrar,
    checkBridgeCaller,
    preflightPeer,
    canaryVault,
    receipts,
    getStats,
  };
}

/**
 * Convenience helper to wrap an array of site action definitions.
 */
export function wrapSiteActions(actions, options = {}) {
  return createAgentGuardShield(options).wrapActions(actions);
}

/**
 * Convenience helper to wrap an upstream `registerActions(registry)` function.
 */
export function createShieldedRegistrar(registerActionsFn, options = {}) {
  return createAgentGuardShield(options).createShieldedRegistrar(registerActionsFn);
}
