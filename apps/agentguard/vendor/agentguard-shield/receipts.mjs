/**
 * Bounded observable execution receipt ring buffer (§5).
 * Never stores raw argument strings or secret values — only SHA-256 argsHash + top-level argKeys.
 *
 * Browser-safe: zero Node.js imports.
 */

import { randomId } from './crypto-utils.mjs';

/**
 * Creates a bounded receipt store with optional safe Web Storage persistence.
 *
 * @param {{ maxEntries?: number, storage?: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> | null, storageKey?: string }} [options]
 */
export function createReceiptStore({
  maxEntries = 200,
  storage = null,
  storageKey = 'agentguard.receipts.v1',
} = {}) {
  const limit = Math.max(1, Number.isFinite(maxEntries) ? Math.floor(maxEntries) : 200);
  /** @type {Array<object>} */
  let entries = [];

  // Best-effort hydrate from storage
  if (storage && typeof storage.getItem === 'function') {
    try {
      const raw = storage.getItem(storageKey);
      if (raw) {
        const parsed = JSON.parse(raw);
        if (Array.isArray(parsed)) {
          entries = parsed.slice(-limit);
        }
      }
    } catch {
      // Ignore corrupt or inaccessible storage
    }
  }

  function persist() {
    if (!storage || typeof storage.setItem !== 'function') return;
    try {
      storage.setItem(storageKey, JSON.stringify(entries));
    } catch {
      // Tolerate quota/security errors silently without disrupting action execution
    }
  }

  return {
    /**
     * Records a sanitized receipt entry.
     * @param {{
     *   receiptId?: string,
     *   timestamp?: string,
     *   actionName: string,
     *   effect: string,
     *   origin?: string,
     *   argsHash: string,
     *   argKeys?: string[],
     *   decision: string,
     *   status: string,
     *   durationMs?: number,
     *   reason?: string,
     *   outcomeUnknown?: boolean,
     *   peerNetwork?: string
     * }} entry
     */
    record(entry) {
      const clean = {
        receiptId: entry.receiptId || randomId('rcpt'),
        timestamp: entry.timestamp || new Date().toISOString(),
        actionName: String(entry.actionName || ''),
        effect: String(entry.effect || 'unknown'),
        origin: String(entry.origin || ''),
        argsHash: String(entry.argsHash || ''),
        argKeys: Array.isArray(entry.argKeys) ? entry.argKeys.map(String) : [],
        decision: String(entry.decision || ''),
        status: String(entry.status || ''),
        durationMs: Math.max(0, Math.round(Number(entry.durationMs || 0))),
      };
      if (entry.reason !== undefined) clean.reason = String(entry.reason).slice(0, 300);
      if (entry.outcomeUnknown !== undefined) clean.outcomeUnknown = Boolean(entry.outcomeUnknown);
      if (entry.peerNetwork !== undefined) clean.peerNetwork = String(entry.peerNetwork);

      entries.push(clean);
      if (entries.length > limit) {
        entries = entries.slice(entries.length - limit);
      }
      persist();
      return { ...clean };
    },

    /**
     * Returns filtered receipts (most recent last).
     * @param {{ actionName?: string, status?: string, limit?: number }} [filter]
     */
    list(filter = {}) {
      let result = entries;
      if (filter.actionName) {
        result = result.filter((r) => r.actionName === filter.actionName);
      }
      if (filter.status) {
        result = result.filter((r) => r.status === filter.status);
      }
      if (typeof filter.limit === 'number' && filter.limit > 0) {
        result = result.slice(-Math.floor(filter.limit));
      }
      return result.map((r) => ({ ...r }));
    },

    /** Exports receipts as formatted JSON string. */
    exportJson() {
      return JSON.stringify(entries, null, 2);
    },

    /** Clears memory and storage entries. */
    clear() {
      entries = [];
      if (storage && typeof storage.removeItem === 'function') {
        try {
          storage.removeItem(storageKey);
        } catch {
          // Ignore storage error
        }
      }
    },
  };
}
