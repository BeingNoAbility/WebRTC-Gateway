/**
 * Service Worker Client Inspection, Inherited Subcontext Resolution, Uncontrolled-Nav Detection,
 * and Background Closed-Client / Dead-Session Pruning.
 */

import { extractRawSearch } from '../shared/url_rewrite';
import { sanitizeGatewaySubTarget, type TabSession } from './bounded_ttl_store';

export interface UncontrolledNavCheckResult {
  uncontrolled: boolean;
  recoveryPath?: string;
}

export interface ClientPrunerContext {
  readonly sessions: Map<string, TabSession>;
  readonly clientToTab: Map<string, string>;
  readonly clientBoundAt: Map<string, number>;
  isInFlightNavClient(clientId: string): boolean;
  clearClientRootRefs(sess: TabSession, clientId: string): void;
  bindClient(clientId: string, tabId: string, isRoot?: boolean): void;
  removeSession(tabId: string): void;
  pingBridgePort(session: TabSession, timeoutMs?: number): Promise<boolean>;
  resolveBlobWorkerSession(blobUrl: string, now?: number): TabSession | null;
  getSingleActiveSession(): TabSession | null;
  isReplacesClientIdSupported(): boolean;
}

export const BRIDGE_PING_TIMEOUT_MS = 3_000;
const CLIENT_PRUNE_INTERVAL_MS = 30_000;
const CLIENT_PRUNE_GRACE_MS = 15_000;
const ORPHAN_SESSION_GRACE_MS = 10_000;

async function listExecutionReadyBoundWindows(
  swScope: ServiceWorkerGlobalScope,
  clientIds: Iterable<string>
): Promise<Client[]> {
  const allowed = new Set<string>();
  for (const cid of clientIds) {
    if (cid) allowed.add(cid);
  }
  if (allowed.size === 0 || !swScope?.clients) return [];
  // Prefer `clients.matchAll()` so reserved uncommitted navigation `resultingClientId`s
  // never block waiting for execution readiness inside an active FetchEvent.
  if (typeof swScope.clients.matchAll === 'function') {
    const live = await swScope.clients
      .matchAll({ type: 'window', includeUncontrolled: false })
      .catch(() => [] as readonly Client[]);
    return live.filter((c) => allowed.has(c.id));
  }
  if (typeof swScope.clients.get !== 'function') return [];
  const out: Client[] = [];
  for (const cid of allowed) {
    const c = await swScope.clients.get(cid).catch(() => undefined);
    if (c && c.type === 'window') out.push(c);
  }
  return out;
}

async function sessionHasLiveBoundWindow(
  swScope: ServiceWorkerGlobalScope,
  session: TabSession
): Promise<boolean> {
  const windows = await listExecutionReadyBoundWindows(swScope, session.clientIds);
  for (const c of windows) {
    if (c.type !== 'window' || typeof c.url !== 'string') continue;
    try {
      const cu = new URL(c.url);
      if (cu.origin === swScope.location.origin && !cu.pathname.startsWith('/__p2p_gw__/')) {
        return true;
      }
    } catch {
      // ignore
    }
  }
  return false;
}

async function listLiveClientIds(swScope: ServiceWorkerGlobalScope): Promise<Set<string> | null> {
  if (typeof swScope.clients?.matchAll !== 'function') {
    return null;
  }
  try {
    const all = await swScope.clients.matchAll({ type: 'all', includeUncontrolled: true });
    const ids = new Set<string>();
    for (const c of all) {
      if (c && c.id) ids.add(c.id);
    }
    return ids;
  } catch {
    return null;
  }
}

async function isClientAlive(
  swScope: ServiceWorkerGlobalScope,
  liveIds: Set<string> | null,
  cid: string
): Promise<boolean> {
  if (liveIds !== null) return liveIds.has(cid);
  return Boolean(await swScope.clients.get(cid).catch(() => undefined));
}

function isSameOriginNonGatewayHttpUrl(rawUrl: string, swOrigin: string): boolean {
  try {
    const u = new URL(rawUrl);
    return (
      (u.protocol === 'http:' || u.protocol === 'https:') &&
      u.origin === swOrigin &&
      !u.pathname.startsWith('/__p2p_gw__/')
    );
  } catch {
    return false;
  }
}

export class ClientPruner {
  private lastClientPruneAt = 0;
  private pruneInFlight: Promise<void> | null = null;
  private readonly ctx: ClientPrunerContext;

  constructor(ctx: ClientPrunerContext) {
    this.ctx = ctx;
  }

  /**
   * Resolves the unique bound `TabSession` owning a same-origin referrer URL by matching ONLY
   * against currently live, already-bound non-gateway `WindowClient`s. Never accepts cross-site,
   * empty, or `/__p2p_gw__/` referrers, and fails closed on multi-tab Tier 2 ambiguity.
   */
  async resolveBoundReferrerSession(
    swScope: ServiceWorkerGlobalScope,
    referrer: string
  ): Promise<TabSession | null> {
    if (!referrer || referrer === 'about:client' || !swScope?.clients) return null;
    let refUrl: URL;
    try {
      refUrl = new URL(referrer);
    } catch {
      return null;
    }
    if (refUrl.origin !== swScope.location.origin || refUrl.pathname.startsWith('/__p2p_gw__/')) {
      return null;
    }
    const refNoHash = `${refUrl.origin}${refUrl.pathname}${refUrl.search}`;

    const boundIds = new Set<string>();
    for (const sess of this.ctx.sessions.values()) {
      for (const cid of sess.clientIds) boundIds.add(cid);
    }
    const liveWindows = await listExecutionReadyBoundWindows(swScope, boundIds);
    const exactMatchTabs = new Set<string>();
    const allLiveWindowTabs = new Set<string>();

    for (const c of liveWindows) {
      if (c.type !== 'window' || typeof c.url !== 'string') continue;
      const tabId = this.ctx.clientToTab.get(c.id);
      if (!tabId || !this.ctx.sessions.has(tabId)) continue;
      let cu: URL;
      try {
        cu = new URL(c.url);
      } catch {
        continue;
      }
      if (cu.origin !== swScope.location.origin || cu.pathname.startsWith('/__p2p_gw__/')) {
        continue;
      }
      allLiveWindowTabs.add(tabId);
      if (`${cu.origin}${cu.pathname}${cu.search}` === refNoHash) {
        exactMatchTabs.add(tabId);
      }
    }

    if (exactMatchTabs.size === 1) {
      const onlyTab = exactMatchTabs.values().next().value;
      return onlyTab ? (this.ctx.sessions.get(onlyTab) ?? null) : null;
    }
    if (exactMatchTabs.size > 1) {
      // Multi-tab Tier 2 exact URL collision -> Fail-Closed unless disambiguated by explicit token.
      return null;
    }
    // `Referrer-Policy: origin` / `strict-origin` strips path & query down to `${origin}/`.
    if (refUrl.pathname === '/' && !refUrl.search && allLiveWindowTabs.size === 1) {
      const onlyTab = allLiveWindowTabs.values().next().value;
      return onlyTab ? (this.ctx.sessions.get(onlyTab) ?? null) : null;
    }
    return null;
  }

  /**
   * Resolves & binds inherited same-origin subcontexts that never trigger an initial SW fetch
   * (`blob:<swOrigin>/...` Classic/Module Workers, `about:srcdoc`, `about:blank`, and `blob:` iframes)
   * without weakening cross-site CSRF defense or Tier 2 multi-tab isolation.
   */
  async resolveInheritedSubcontextSession(
    swScope: ServiceWorkerGlobalScope,
    clientId: string,
    referrer: string,
    now = Date.now()
  ): Promise<TabSession | null> {
    if (!clientId || !swScope?.clients || typeof swScope.clients.get !== 'function') {
      return null;
    }
    const caller = await swScope.clients.get(clientId).catch(() => undefined);
    if (!caller || typeof caller.url !== 'string') return null;

    const swOrigin = swScope.location.origin;
    const isWorker = caller.type === 'worker' || caller.type === 'sharedworker';
    const isBlobWorker = isWorker && caller.url.startsWith(`blob:${swOrigin}/`);
    const isSameOriginHttpWorker =
      isWorker && !isBlobWorker && isSameOriginNonGatewayHttpUrl(caller.url, swOrigin);
    const isInheritedNestedWindow =
      caller.type === 'window' &&
      (caller as WindowClient).frameType === 'nested' &&
      (caller.url === 'about:srcdoc' ||
        caller.url === 'about:blank' ||
        caller.url.startsWith(`blob:${swOrigin}/`));

    if (!isBlobWorker && !isSameOriginHttpWorker && !isInheritedNestedWindow) {
      return null;
    }

    let matched: TabSession | null = isBlobWorker
      ? this.ctx.resolveBlobWorkerSession(caller.url, now)
      : null;
    if (!matched && referrer) {
      matched = await this.resolveBoundReferrerSession(swScope, referrer);
    }
    if (!matched && this.ctx.sessions.size === 1) {
      const single = this.ctx.getSingleActiveSession();
      if (single && (await sessionHasLiveBoundWindow(swScope, single))) {
        matched = single;
      }
    }
    if (!matched) return null;

    this.ctx.bindClient(clientId, matched.tabId, false);
    return matched;
  }

  async pruneDeadClientWebSockets(swScope: ServiceWorkerGlobalScope): Promise<void> {
    const liveIds = await listLiveClientIds(swScope);
    for (const sess of this.ctx.sessions.values()) {
      for (const [cid, wsIds] of Array.from(sess.wsByClient.entries())) {
        if (this.ctx.isInFlightNavClient(cid)) continue;
        if (await isClientAlive(swScope, liveIds, cid)) continue;
        sess.wsByClient.delete(cid);
        sess.clientIds.delete(cid);
        this.ctx.clearClientRootRefs(sess, cid);
        this.ctx.clientToTab.delete(cid);
        this.ctx.clientBoundAt.delete(cid);
        for (const wsId of wsIds) {
          try {
            sess.port?.postMessage({ type: 'TUNNEL_WS_ABORT', wsId });
          } catch {
            // ignore
          }
        }
      }
    }
  }

  pruneDeadSessions(
    swScope: ServiceWorkerGlobalScope,
    excludeTabId = '',
    pingTimeoutMs = BRIDGE_PING_TIMEOUT_MS
  ): Promise<void> {
    if (this.pruneInFlight) {
      return this.pruneInFlight;
    }
    const run = this.executePruneDeadSessions(swScope, excludeTabId, pingTimeoutMs);
    const tracked = run.finally(() => {
      if (this.pruneInFlight === tracked) {
        this.pruneInFlight = null;
      }
    });
    this.pruneInFlight = tracked;
    return tracked;
  }

  private async executePruneDeadSessions(
    swScope: ServiceWorkerGlobalScope,
    excludeTabId: string,
    pingTimeoutMs: number
  ): Promise<void> {
    await this.pruneDeadClientWebSockets(swScope);
    const liveIds = await listLiveClientIds(swScope);
    for (const [tabId, sess] of Array.from(this.ctx.sessions.entries())) {
      if (tabId === excludeTabId) continue;
      await this.pruneDeadClientsInSession(swScope, tabId, sess, liveIds);
      if (!sess.port) {
        this.ctx.removeSession(tabId);
        continue;
      }
      const alive = await this.ctx.pingBridgePort(sess, pingTimeoutMs);
      if (!alive && this.ctx.sessions.get(tabId) === sess) {
        this.ctx.removeSession(tabId);
      }
    }
  }

  private async pruneDeadClientsInSession(
    swScope: ServiceWorkerGlobalScope,
    tabId: string,
    sess: TabSession,
    liveIds: Set<string> | null
  ): Promise<void> {
    const now = Date.now();
    for (const cid of Array.from(sess.clientIds)) {
      if (this.ctx.isInFlightNavClient(cid)) continue;
      if (now - (this.ctx.clientBoundAt.get(cid) ?? 0) < CLIENT_PRUNE_GRACE_MS) continue;
      if (await isClientAlive(swScope, liveIds, cid)) continue;
      sess.clientIds.delete(cid);
      this.ctx.clearClientRootRefs(sess, cid);
      if (this.ctx.clientToTab.get(cid) === tabId) {
        this.ctx.clientToTab.delete(cid);
        this.ctx.clientBoundAt.delete(cid);
      }
    }
  }

  async maybePruneClosedClients(swScope: ServiceWorkerGlobalScope): Promise<void> {
    const now = Date.now();
    if (now - this.lastClientPruneAt < CLIENT_PRUNE_INTERVAL_MS) return;
    this.lastClientPruneAt = now;
    await this.pruneDeadClientWebSockets(swScope);
    const liveIds = await listLiveClientIds(swScope);
    for (const [cid, tabId] of Array.from(this.ctx.clientToTab.entries())) {
      // Reserved navigation clients (`resultingClientId` from `/__p2p_gw__/enter` or in-flight
      // navigations) block `clients.get(id)` in Chromium and are omitted from `clients.matchAll()`
      // until commit (notably in Firefox/Gecko). Skip active in-flight navigations and freshly
      // bound clients within the commit grace window.
      if (this.ctx.isInFlightNavClient(cid)) continue;
      if (now - (this.ctx.clientBoundAt.get(cid) ?? 0) < CLIENT_PRUNE_GRACE_MS) continue;
      if (await isClientAlive(swScope, liveIds, cid)) continue;
      this.ctx.clientToTab.delete(cid);
      this.ctx.clientBoundAt.delete(cid);
      const s = this.ctx.sessions.get(tabId);
      if (s) {
        s.clientIds.delete(cid);
        this.ctx.clearClientRootRefs(s, cid);
      }
    }
    for (const [tabId, sess] of Array.from(this.ctx.sessions.entries())) {
      if (sess.clientIds.size > 0) continue;
      if (!sess.port) {
        this.ctx.removeSession(tabId);
        continue;
      }
      if (now - sess.attachedAt >= ORPHAN_SESSION_GRACE_MS) {
        const alive = await this.ctx.pingBridgePort(sess, BRIDGE_PING_TIMEOUT_MS);
        if (!alive && this.ctx.sessions.get(tabId) === sess) {
          this.ctx.removeSession(tabId);
        }
      }
    }
  }

  async isLiveNestedAppClient(
    swScope: ServiceWorkerGlobalScope,
    clientId: string
  ): Promise<Client | null> {
    if (!clientId || !swScope?.clients || typeof swScope.clients.get !== 'function') {
      return null;
    }
    let caller: Client | undefined;
    try {
      caller = await swScope.clients.get(clientId);
    } catch {
      return null;
    }
    if (!caller || typeof caller.url !== 'string') return null;
    if (
      caller.type === 'window' &&
      (caller as WindowClient).frameType === 'nested' &&
      (caller.url === 'about:srcdoc' || caller.url === 'about:blank')
    ) {
      return caller;
    }
    try {
      const cu = new URL(caller.url);
      if (cu.origin !== swScope.location.origin || cu.pathname.startsWith('/__p2p_gw__/')) {
        return null;
      }
    } catch {
      return null;
    }
    if (caller.type === 'window') {
      return (caller as WindowClient).frameType === 'nested' ? caller : null;
    }
    if (caller.type === 'worker' || caller.type === 'sharedworker') {
      return caller;
    }
    return null;
  }

  isInheritedSubcontextClient(caller: Client | null, swOrigin: string): boolean {
    if (!caller || typeof caller.url !== 'string') return false;
    if (caller.url === 'about:srcdoc' || caller.url === 'about:blank') return true;
    if (caller.url.startsWith(`blob:${swOrigin}/`)) return true;
    if (caller.type === 'worker' || caller.type === 'sharedworker') {
      return isSameOriginNonGatewayHttpUrl(caller.url, swOrigin);
    }
    return false;
  }

  async findAnyLiveNestedAppClient(swScope: ServiceWorkerGlobalScope): Promise<Client | null> {
    if (!swScope?.clients || typeof swScope.clients.matchAll !== 'function') {
      return null;
    }
    let list: readonly Client[];
    try {
      list = await swScope.clients.matchAll({ type: 'window', includeUncontrolled: true });
    } catch {
      return null;
    }
    for (const c of list) {
      if (typeof c.url !== 'string') continue;
      try {
        const cu = new URL(c.url);
        if (cu.origin !== swScope.location.origin || cu.pathname.startsWith('/__p2p_gw__/')) {
          continue;
        }
      } catch {
        continue;
      }
      if ((c as WindowClient).frameType === 'nested') {
        return c;
      }
    }
    return null;
  }

  /**
   * Detects when a root `appFrame` navigation bypassed the Service Worker controller
   * (specifically Firefox `location.reload(true)` / Shift+Reload on engines lacking W3C
   * `replacesClientId`), leaving an uncontrolled nested same-origin client while a pending
   * `P2P_EXPECT_NAV` (`beforeunload`) window was never consumed by `FetchEvent` (B2-F03).
   * Single-use: clears the pending root-nav expectation once an uncontrolled client is found.
   */
  async checkUncontrolledRootNav(
    swScope: ServiceWorkerGlobalScope,
    tabId: string,
    now = Date.now()
  ): Promise<UncontrolledNavCheckResult> {
    if (!tabId || this.ctx.isReplacesClientIdSupported()) {
      return { uncontrolled: false };
    }
    const sess = this.ctx.sessions.get(tabId);
    if (!sess || sess.expectRootNavUntil <= now) {
      return { uncontrolled: false };
    }
    if (!swScope?.clients || typeof swScope.clients.matchAll !== 'function') {
      return { uncontrolled: false };
    }
    let allClients: readonly Client[];
    let controlledClients: readonly Client[];
    try {
      [allClients, controlledClients] = await Promise.all([
        swScope.clients.matchAll({ type: 'window', includeUncontrolled: true }),
        swScope.clients.matchAll({ type: 'window', includeUncontrolled: false }),
      ]);
    } catch {
      return { uncontrolled: false };
    }
    const controlledIds = new Set<string>();
    for (const c of controlledClients) {
      if (c && c.id) controlledIds.add(c.id);
    }
    const uncontrolledPaths = collectUncontrolledNestedPaths(
      allClients,
      controlledIds,
      swScope.location.origin
    );
    if (uncontrolledPaths.length === 0) {
      return { uncontrolled: false };
    }
    sess.expectRootNavUntil = 0;
    sess.expectRedirectTarget = '';
    sess.expectRedirectUntil = 0;
    const recoveryPath =
      uncontrolledPaths.length === 1 && uncontrolledPaths[0] ? uncontrolledPaths[0] : undefined;
    return recoveryPath ? { uncontrolled: true, recoveryPath } : { uncontrolled: true };
  }
}

function collectUncontrolledNestedPaths(
  allClients: readonly Client[],
  controlledIds: Set<string>,
  swOrigin: string
): string[] {
  const paths: string[] = [];
  for (const c of allClients) {
    if (!c || (c.id && controlledIds.has(c.id))) continue;
    if ((c as WindowClient).frameType !== 'nested' || typeof c.url !== 'string') continue;
    try {
      const cu = new URL(c.url);
      if (cu.protocol !== 'http:' && cu.protocol !== 'https:') continue;
      if (cu.origin !== swOrigin || cu.pathname.startsWith('/__p2p_gw__/')) continue;
      const safePath = sanitizeGatewaySubTarget(`${cu.pathname}${extractRawSearch(cu)}`);
      paths.push(safePath ?? '');
    } catch {
      // ignore malformed client URL
    }
  }
  return paths;
}
