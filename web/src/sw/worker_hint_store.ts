/**
 * Service Worker Bounded Blob-Worker & ES-Module-Worker Hint Store.
 * Tracks same-origin `blob:` Worker tab bindings (for Tier 2 multi-tab disambiguation)
 * and FIFO `{ type: 'module' }` Worker registration hints (HTML §10.2.5 deterministic ESM tagging).
 */

import {
  BoundedTtlMap,
  BoundedTtlQueue,
  sanitizeGatewaySubTarget,
  type TabSession,
} from './bounded_ttl_store';

interface BlobWorkerEntry {
  tabId: string;
  expiresAt: number;
}

interface ModuleWorkerHintEntry {
  tabId: string;
  target: string;
  expiresAt: number;
}

const BLOB_WORKER_TTL_MS = 5 * 60_000;
const MODULE_WORKER_HINT_TTL_MS = 10_000;
const MAX_BLOB_WORKERS = 256;
const MAX_BLOB_WORKERS_PER_TAB = 64;
const MAX_MODULE_WORKER_HINTS = 128;
const MAX_MODULE_WORKER_HINTS_PER_TAB = 32;

export class WorkerHintStore {
  private readonly blobWorkers = new BoundedTtlMap<BlobWorkerEntry>({
    maxTotal: MAX_BLOB_WORKERS,
    maxPerTab: MAX_BLOB_WORKERS_PER_TAB,
  });
  private readonly moduleWorkerHints = new BoundedTtlQueue<ModuleWorkerHintEntry>({
    maxTotal: MAX_MODULE_WORKER_HINTS,
    maxPerTab: MAX_MODULE_WORKER_HINTS_PER_TAB,
  });

  registerBlobWorker(
    tabId: string,
    blobUrl: string,
    swOrigin: string,
    now: number,
    isLiveTab: (id: string) => boolean
  ): boolean {
    if (!blobUrl || typeof blobUrl !== 'string' || blobUrl.length > 512) return false;
    if (!blobUrl.startsWith(`blob:${swOrigin}/`)) return false;
    this.blobWorkers.setBounded(
      blobUrl,
      { tabId, expiresAt: now + BLOB_WORKER_TTL_MS },
      now,
      isLiveTab
    );
    return true;
  }

  resolveBlobWorkerSession(
    blobUrl: string,
    now: number,
    isLiveTab: (id: string) => boolean,
    getSession: (id: string) => TabSession | null
  ): TabSession | null {
    if (!blobUrl) return null;
    const entry = this.blobWorkers.getLive(blobUrl, now, isLiveTab);
    return entry ? getSession(entry.tabId) : null;
  }

  registerModuleWorkerHint(
    tabId: string,
    rawTarget: string,
    now: number,
    isLiveTab: (id: string) => boolean
  ): boolean {
    if (!tabId || !isLiveTab(tabId)) return false;
    const target = sanitizeGatewaySubTarget(rawTarget);
    if (!target) return false;
    this.moduleWorkerHints.pushBounded(
      { tabId, target, expiresAt: now + MODULE_WORKER_HINT_TTL_MS },
      now,
      isLiveTab
    );
    return true;
  }

  consumeModuleWorkerHint(
    tabId: string,
    rawTarget: string,
    now: number,
    isLiveTab: (id: string) => boolean
  ): boolean {
    if (!tabId || this.moduleWorkerHints.length === 0) return false;
    const target = sanitizeGatewaySubTarget(rawTarget);
    if (!target) return false;
    this.moduleWorkerHints.prune(now, isLiveTab);
    return Boolean(
      this.moduleWorkerHints.consumeFirst((h) => h.tabId === tabId && h.target === target)
    );
  }

  deleteByTab(tabId: string): void {
    this.blobWorkers.deleteByTab(tabId);
    this.moduleWorkerHints.deleteByTab(tabId);
  }
}
