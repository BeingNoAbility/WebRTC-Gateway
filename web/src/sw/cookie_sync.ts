/**
 * In-Memory Non-HttpOnly Cookie Mirror (Service Worker Side)
 * - NEVER reads or writes real browser `document.cookie` on the sandbox origin.
 * - Shares core storage/expiry/path-matching with `ClientCookieMirror` via `CookieMirrorStore`.
 * - Tracks JS `document.cookie = ...` mutations with monotonic per-client sequence numbers
 *   and non-destructive peek/commit watermarks so failed tunnel sends never lose mutations.
 */

import { MAX_REQUEST_COOKIE_MUTATIONS } from '../protocol/tlv';
import {
  CookieMirrorStore,
  cookiePathMatches,
  type MirrorCookieEntry,
} from '../shared/cookie_mirror';
import { base64UrlDecode } from '../shared/crypto';
import {
  isClientCookieMutation,
  type ClientCookieMutation,
  type CookieDelta,
} from '../shared/ipc';

export { cookiePathMatches, type MirrorCookieEntry };

export interface OutboundCookieBatch {
  /** Bounded list of mutations (`<= maxCount`) ready for one upstream HTTP/WS request. */
  readonly mutations: ClientCookieMutation[];
  /**
   * Idempotently commits peeked pending mutations and applies inline mutations to the local mirror,
   * re-queuing any overflow beyond `maxCount` for subsequent requests. Returns normalized
   * CookieDeltas for sibling-tab & Portal snapshot broadcast.
   */
  commit: (opts?: { clientId?: string; seq?: number }) => CookieDelta[];
}

const COOKIE_SYNC_ACK_TIMEOUT_MS = 50;
export const MAX_PENDING_COOKIE_MUTATIONS = 256;
const textDecoder = new TextDecoder();

export class CookieMirror extends CookieMirrorStore {
  private readonly pendingMutations = new Map<string, { mut: ClientCookieMutation; ver: number }>();
  private mutVerSeq = 0;
  private readonly clientLastSeq = new Map<string, number>();

  private enqueuePendingMutation(key: string, mut: ClientCookieMutation): void {
    if (this.pendingMutations.has(key)) {
      this.pendingMutations.delete(key);
    } else if (this.pendingMutations.size >= MAX_PENDING_COOKIE_MUTATIONS) {
      const oldestKey = this.pendingMutations.keys().next().value;
      if (oldestKey !== undefined) {
        this.pendingMutations.delete(oldestKey);
      }
    }
    this.pendingMutations.set(key, { mut, ver: ++this.mutVerSeq });
  }

  isStaleClientSeq(clientId: string, seq: number): boolean {
    if (!clientId || !Number.isFinite(seq) || seq <= 0) return false;
    const prev = this.clientLastSeq.get(clientId) ?? 0;
    return seq <= prev;
  }

  override setOrDeleteHttpOnlyGuard(
    op: 'set' | 'del',
    name: string,
    rawPath: string | undefined,
    expires: number | undefined,
    now = Date.now()
  ): void {
    super.setOrDeleteHttpOnlyGuard(op, name, rawPath, expires, now);
    const exp = expires && expires > 0 ? expires : 0;
    const deleted = op === 'del' || (exp > 0 && exp <= now);
    if (!deleted && name) {
      // Purge any queued pre-login/client mutations sharing this name so they can neither
      // waste outbound mutation slots nor resurrect later if the HttpOnly cookie is deleted.
      for (const [k, entry] of this.pendingMutations) {
        if (entry.mut.name === name) {
          this.pendingMutations.delete(k);
        }
      }
    }
  }

  /**
   * Applies client JS mutations (`document.cookie = ...`) to the in-memory mirror,
   * queues them for upstream delivery, and returns normalized CookieDeltas for sibling tabs.
   */
  applyClientMutations(
    mutations: ClientCookieMutation[],
    opts: { clientId?: string; seq?: number; queueForUpstream?: boolean; now?: number } = {}
  ): CookieDelta[] {
    const now = opts.now ?? Date.now();
    if (opts.clientId && typeof opts.seq === 'number' && opts.seq > 0) {
      const prev = this.clientLastSeq.get(opts.clientId) ?? 0;
      if (opts.seq <= prev) {
        return [];
      }
      this.clientLastSeq.set(opts.clientId, opts.seq);
    }

    const deltas: CookieDelta[] = [];
    for (const m of mutations) {
      if (!isClientCookieMutation(m)) continue;
      if (this.isHttpOnlyBlocked(m.name, now)) continue;
      const res = this.setOrDelete(m.op, m.name, m.value, m.path, m.expires, now, m.secure);
      if (res.deleted) {
        const delDelta: CookieDelta = { op: 'del', name: m.name, path: res.path };
        if (res.secure) delDelta.secure = true;
        deltas.push(delDelta);
        if (opts.queueForUpstream !== false) {
          const mut: ClientCookieMutation = { op: 'del', name: m.name, path: res.path };
          if (res.secure) mut.secure = true;
          this.enqueuePendingMutation(res.key, mut);
        }
      } else {
        const setDelta: CookieDelta = {
          op: 'set',
          name: m.name,
          value: res.val,
          path: res.path,
          expires: res.exp || undefined,
        };
        if (res.secure) setDelta.secure = true;
        deltas.push(setDelta);
        if (opts.queueForUpstream !== false) {
          const mut: ClientCookieMutation = {
            op: 'set',
            name: m.name,
            value: res.val,
            path: res.path,
            expires: res.exp || undefined,
          };
          if (res.secure) mut.secure = true;
          this.enqueuePendingMutation(res.key, mut);
        }
      }
    }
    return deltas;
  }

  /**
   * Non-destructively peeks up to `maxCount` queued client mutations along with their exact keys
   * and watermark version so failed tunnel sends never lose pending mutations and >32 queues drain
   * across consecutive requests without silent truncation (P1-9 / G22).
   */
  peekPendingMutations(maxCount = MAX_REQUEST_COOKIE_MUTATIONS): {
    mutations: ClientCookieMutation[];
    keys: string[];
    watermark: number;
  } {
    if (this.pendingMutations.size === 0 || maxCount <= 0) {
      return { mutations: [], keys: [], watermark: this.mutVerSeq };
    }
    const mutations: ClientCookieMutation[] = [];
    const keys: string[] = [];
    let maxVer = 0;
    for (const [k, entry] of this.pendingMutations) {
      mutations.push(entry.mut);
      keys.push(k);
      if (entry.ver > maxVer) maxVer = entry.ver;
      if (mutations.length >= maxCount) break;
    }
    return { mutations, keys, watermark: maxVer };
  }

  /**
   * Builds a bounded outbound mutation batch (`<= MAX_REQUEST_COOKIE_MUTATIONS`) combining
   * non-destructively peeked pending mutations with inline request/WS mutations, returning an
   * idempotent `commit()` handle to invoke once upstream delivery is acknowledged.
   */
  prepareOutboundBatch(
    inlineMutations: ClientCookieMutation[],
    maxCount = MAX_REQUEST_COOKIE_MUTATIONS
  ): OutboundCookieBatch {
    const cap = Math.max(0, maxCount);
    const sentInline = inlineMutations.slice(0, cap);
    const overflowInline = inlineMutations.length > cap ? inlineMutations.slice(cap) : [];
    const pendingBudget = Math.max(0, cap - sentInline.length);
    const peeked =
      pendingBudget > 0
        ? this.peekPendingMutations(pendingBudget)
        : { mutations: [] as ClientCookieMutation[], keys: [] as string[], watermark: 0 };
    const mutations = peeked.mutations.concat(sentInline);

    let committed = false;
    return {
      mutations,
      commit: (opts) => {
        if (committed) return [];
        committed = true;
        if (peeked.keys.length > 0) {
          this.commitPendingMutations(peeked.watermark, peeked.keys);
        }
        if (sentInline.length === 0 && overflowInline.length === 0) {
          return [];
        }
        if (opts?.clientId && typeof opts.seq === 'number' && opts.seq > 0) {
          const prev = this.clientLastSeq.get(opts.clientId) ?? 0;
          if (opts.seq <= prev) {
            return [];
          }
        }
        const deltas: CookieDelta[] = [];
        if (sentInline.length > 0) {
          deltas.push(
            ...this.applyClientMutations(sentInline, {
              clientId: opts?.clientId,
              seq: opts?.seq,
              queueForUpstream: false,
            })
          );
        }
        if (overflowInline.length > 0) {
          deltas.push(
            ...this.applyClientMutations(overflowInline, {
              clientId: sentInline.length === 0 ? opts?.clientId : undefined,
              seq: sentInline.length === 0 ? opts?.seq : undefined,
              queueForUpstream: true,
            })
          );
        }
        return deltas;
      },
    };
  }

  commitPendingMutations(watermark: number, committedKeys?: Iterable<string>): void {
    if (committedKeys) {
      for (const k of committedKeys) {
        const entry = this.pendingMutations.get(k);
        if (entry && entry.ver <= watermark) {
          this.pendingMutations.delete(k);
        }
      }
      return;
    }
    for (const [k, entry] of this.pendingMutations) {
      if (entry.ver <= watermark) {
        this.pendingMutations.delete(k);
      }
    }
  }

  drainPendingMutations(): ClientCookieMutation[] {
    const { mutations, keys, watermark } = this.peekPendingMutations(this.pendingMutations.size);
    this.commitPendingMutations(watermark, keys);
    return mutations;
  }

  /**
   * Replaces the mirrored cookie table from an authoritative Agent snapshot while re-applying
   * any still-unsent local JS `document.cookie` mutations so offline writes survive reconnect.
   */
  replaceFromAuthoritative(initialCookies: CookieDelta[], now = Date.now()): CookieDelta[] {
    const base = new CookieMirrorStore();
    base.applyDeltas(initialCookies, now);
    for (const [k, { mut }] of this.pendingMutations) {
      if (base.isHttpOnlyBlocked(mut.name, now)) {
        this.pendingMutations.delete(k);
        continue;
      }
      base.setOrDelete(mut.op, mut.name, mut.value, mut.path, mut.expires, now, mut.secure);
    }
    return this.replaceSnapshot(base.snapshot(now), now);
  }
}

export function decodeClientMutationsHeader(rawB64: string): ClientCookieMutation[] {
  if (!rawB64) return [];
  try {
    const raw = base64UrlDecode(rawB64.trim());
    if (raw.byteLength > 32768) return [];
    const parsed = JSON.parse(textDecoder.decode(raw)) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(isClientCookieMutation);
  } catch {
    return [];
  }
}

/**
 * Delivers non-HttpOnly CookieDelta updates to the requesting Window client (with 50ms ACK wait)
 * and broadcasts to execution-ready sibling app Window clients belonging to the same tab session.
 *
 * CRITICAL (W3C Service Workers §4.2.2): Sibling enumeration uses `clients.matchAll()` instead of
 * per-ID `clients.get(cid)` so an uncommitted/reserved navigation `resultingClientId` sitting in
 * `session.clientIds` can NEVER circularly deadlock `FetchEvent.respondWith()`.
 */
export async function syncCookieDeltasToClients(
  swScope: ServiceWorkerGlobalScope,
  primaryClientId: string,
  siblingClientIds: Iterable<string>,
  deltas: CookieDelta[],
  excludeClientId = ''
): Promise<void> {
  if (deltas.length === 0) return;

  const targetClient =
    primaryClientId && primaryClientId !== excludeClientId
      ? await swScope.clients.get(primaryClientId).catch(() => undefined)
      : undefined;
  if (targetClient && targetClient.type === 'window') {
    await postDeltasWithAck(targetClient, deltas);
  }

  const siblingSet = new Set<string>();
  for (const cid of siblingClientIds) {
    if (!cid || cid === excludeClientId || (targetClient && cid === targetClient.id)) continue;
    siblingSet.add(cid);
  }
  if (siblingSet.size === 0) return;

  if (typeof swScope.clients?.matchAll === 'function') {
    const liveClients = await swScope.clients
      .matchAll({ type: 'window', includeUncontrolled: false })
      .catch(() => [] as readonly Client[]);
    for (const c of liveClients) {
      if (!siblingSet.has(c.id)) continue;
      if (c.url.includes('/__p2p_gw__/bridge.html')) continue;
      try {
        c.postMessage({ type: 'P2P_COOKIE_MIRROR_UPDATE', deltas });
      } catch {
        // ignore
      }
    }
    return;
  }

  // Fallback strictly for minimal unit-test mocks lacking `clients.matchAll`.
  for (const cid of siblingSet) {
    const c = await swScope.clients.get(cid).catch(() => undefined);
    if (!c || c.url.includes('/__p2p_gw__/bridge.html')) continue;
    try {
      c.postMessage({ type: 'P2P_COOKIE_MIRROR_UPDATE', deltas });
    } catch {
      // ignore
    }
  }
}

/**
 * Unified single-path broadcast for JS-originated cookie mutations: propagates validated
 * CookieDeltas to sibling clients in the same tab AND to Portal's `liveCookieSnapshot`
 * (used by both `SW_COOKIE_MUTATE` and inline `X-P2P-Cookie-Mutations` fetch ACKs so the
 * two tracks can never diverge or drop Portal snapshot updates).
 */
export async function broadcastClientCookieDeltas(
  swScope: ServiceWorkerGlobalScope,
  session: { clientIds: Set<string>; port: MessagePort | null },
  originClientId: string,
  deltas: CookieDelta[]
): Promise<void> {
  if (deltas.length === 0) return;
  const others = Array.from(session.clientIds).filter((id) => id !== originClientId);
  await syncCookieDeltasToClients(swScope, '', others, deltas);
  try {
    session.port?.postMessage({ type: 'BRIDGE_CLIENT_COOKIE_DELTAS', deltas });
  } catch {
    // ignore
  }
}

function postDeltasWithAck(client: Client, deltas: CookieDelta[]): Promise<void> {
  return new Promise<void>((resolve) => {
    const ch = new MessageChannel();
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      ch.port1.onmessage = null;
      try {
        ch.port1.close();
      } catch {
        // ignore
      }
      resolve();
    };
    const timer = setTimeout(finish, COOKIE_SYNC_ACK_TIMEOUT_MS);
    ch.port1.onmessage = () => finish();
    try {
      client.postMessage({ type: 'P2P_COOKIE_MIRROR_UPDATE', deltas }, [ch.port2]);
    } catch {
      try {
        ch.port2.close();
      } catch {
        // ignore
      }
      finish();
    }
  });
}
