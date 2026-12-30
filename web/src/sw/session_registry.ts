/**
 * Tab-Scoped Service Worker Session Registry
 * - Pins `portalOrigin` strictly Fail-Closed to server-injected `self.__P2P_GW_PORTAL_ORIGINS__`.
 * - Per-tab `clientToTab` quotas (64/tab, 512 global) that NEVER evict any session's root `appFrame`.
 * - Delegates bridge control messages (`bridge_port_channel.ts`), one-time enter nonces
 *   (`enter_nonce_store.ts`), streaming download tokens (`download_token_store.ts`), child/root nav
 *   expectations (`child_nav_queue.ts`), worker hints (`worker_hint_store.ts`), and client/session
 *   pruning & subcontext inspection (`client_pruner.ts`) over shared bounded TTL stores.
 * - Supports W3C `replacesClientId` so Back/Forward/Reload inherits bound session cleanly without
 *   referrer heuristics, with background-tab-safe 3000ms `BRIDGE_PING` liveness probes.
 */

import type { BackendMeta, CookieDelta } from '../shared/ipc';
import { sanitizeGatewaySubTarget, type TabSession } from './bounded_ttl_store';
import { BridgePortController, closePortQuietly } from './bridge_port_channel';
import {
  CHILD_NAV_WAIT_TIMEOUT_MS,
  ChildNavQueue,
  ROOT_NAV_WAIT_TIMEOUT_MS,
  hasValidChildNavOriginProof,
} from './child_nav_queue';
import {
  BRIDGE_PING_TIMEOUT_MS,
  ClientPruner,
  type UncontrolledNavCheckResult,
} from './client_pruner';
import { CookieMirror } from './cookie_sync';
import { DownloadTokenStore, MAX_DOWNLOAD_REDIRECTS } from './download_token_store';
import {
  EnterNonceStore,
  sanitizeEnterNextPath,
  type EnterNavCheck,
} from './enter_nonce_store';
import { WorkerHintStore } from './worker_hint_store';

export {
  BRIDGE_PING_TIMEOUT_MS,
  MAX_DOWNLOAD_REDIRECTS,
  hasValidChildNavOriginProof,
  sanitizeEnterNextPath,
  sanitizeGatewaySubTarget,
  type EnterNavCheck,
  type TabSession,
  type UncontrolledNavCheckResult,
};

const EXPECT_ROOT_NAV_TTL_MS = 3_000;
export const MAX_CLIENTS_PER_TAB = 64;
export const MAX_TOTAL_CLIENTS = 512;

export function readServerInjectedPortalOrigins(): Set<string> {
  const out = new Set<string>();
  const raw: unknown = globalThis.__P2P_GW_PORTAL_ORIGINS__;
  if (!Array.isArray(raw)) return out;
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    try {
      const u = new URL(item);
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        out.add(u.origin);
      }
    } catch {
      // ignore invalid origin
    }
  }
  return out;
}

export class SessionRegistry {
  private sessions = new Map<string, TabSession>();
  private clientToTab = new Map<string, string>();
  private clientBoundAt = new Map<string, number>();
  private inFlightNavClients = new Map<string, number>();
  private readonly bridgePorts = new BridgePortController();
  private readonly enterNonceStore = new EnterNonceStore();
  private readonly downloadTokenStore = new DownloadTokenStore();
  private readonly childNavQueue = new ChildNavQueue();
  private readonly workerHints = new WorkerHintStore();
  private readonly pruner: ClientPruner;
  private engineSupportsReplacesClientId = false;
  private readonly allowedPortalOrigins: Set<string>;
  private readonly onBridgeCookieDeltas?: (session: TabSession, deltas: CookieDelta[]) => void;
  private readonly onCheckUncontrolledNav?: (tabId: string) => Promise<UncontrolledNavCheckResult>;

  constructor(
    allowedPortalOrigins?: Set<string>,
    opts?: {
      onBridgeCookieDeltas?: (session: TabSession, deltas: CookieDelta[]) => void;
      onCheckUncontrolledNav?: (tabId: string) => Promise<UncontrolledNavCheckResult>;
    }
  ) {
    this.allowedPortalOrigins = allowedPortalOrigins ?? readServerInjectedPortalOrigins();
    this.onBridgeCookieDeltas = opts?.onBridgeCookieDeltas;
    this.onCheckUncontrolledNav = opts?.onCheckUncontrolledNav;
    this.pruner = new ClientPruner({
      sessions: this.sessions,
      clientToTab: this.clientToTab,
      clientBoundAt: this.clientBoundAt,
      isInFlightNavClient: (cid) => this.isInFlightNavClient(cid),
      clearClientRootRefs: (sess, cid) => this.clearClientRootRefs(sess, cid),
      bindClient: (cid, tabId, isRoot) => this.bindClient(cid, tabId, isRoot),
      removeSession: (tabId) => this.removeSession(tabId),
      pingBridgePort: (sess, timeoutMs) => this.pingBridgePort(sess, timeoutMs),
      resolveBlobWorkerSession: (url, now) => this.resolveBlobWorkerSession(url, now),
      getSingleActiveSession: () => this.getSingleActiveSession(),
      isReplacesClientIdSupported: () => this.engineSupportsReplacesClientId,
    });
  }

  private readonly hasLiveSession = (tabId: string): boolean => this.sessions.has(tabId);
  private readonly lookupSessionByTab = (tabId: string): TabSession | null =>
    this.sessions.get(tabId) ?? null;

  /**
   * Strictly Fail-Closed portalOrigin check: empty allowlist ALWAYS rejects, and `origin`
   * must match `new URL(origin).origin` exactly (blocks CSP `frame-ancestors` injection).
   */
  isAllowedPortalOrigin(origin: string): boolean {
    if (!origin || this.allowedPortalOrigins.size === 0) return false;
    try {
      const u = new URL(origin);
      if (u.origin !== origin) return false;
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    } catch {
      return false;
    }
    return this.allowedPortalOrigins.has(origin);
  }

  attachPort(tabId: string, portalOrigin: string, meta: BackendMeta, port: MessagePort): boolean {
    if (!this.isAllowedPortalOrigin(portalOrigin)) {
      closePortQuietly(port);
      return false;
    }

    const existing = this.sessions.get(tabId);
    if (existing && existing.portalOrigin !== portalOrigin) {
      closePortQuietly(port);
      return false;
    }

    const cookieMirror = existing?.cookieMirror ?? new CookieMirror();
    if (meta.initialCookies && meta.initialCookies.length > 0) {
      cookieMirror.applyDeltas(meta.initialCookies);
    }
    if (existing && existing.port && existing.port !== port) {
      try {
        existing.port.onmessage = null;
        existing.port.close();
      } catch {
        // ignore
      }
    }

    const session: TabSession = {
      tabId,
      portalOrigin,
      meta,
      port,
      cookieMirror,
      rootClientId: existing?.rootClientId ?? '',
      prevRootClientId: existing?.prevRootClientId ?? '',
      rootClientNoScriptNoFrame: existing?.rootClientNoScriptNoFrame ?? false,
      prevRootClientNoScriptNoFrame: existing?.prevRootClientNoScriptNoFrame ?? false,
      interstitialClientId: existing?.interstitialClientId ?? '',
      expectRootNavUntil: existing?.expectRootNavUntil ?? 0,
      expectRedirectTarget: existing?.expectRedirectTarget ?? '',
      expectRedirectUntil: existing?.expectRedirectUntil ?? 0,
      clientIds: existing?.clientIds ?? new Set<string>(),
      wsByClient: existing?.wsByClient ?? new Map<string, Set<string>>(),
      attachedAt: Date.now(),
    };

    this.bridgePorts.bindPort(session, port, {
      onBridgeCookieDeltas: this.onBridgeCookieDeltas,
      onCheckUncontrolledNav: this.onCheckUncontrolledNav,
      unregisterClientWebSocket: (s, wsId) => this.unregisterClientWebSocket(s, wsId),
      removeSession: (id) => this.removeSession(id),
      registerEnterNonce: (nonce, id, nextPath) => this.registerEnterNonce(nonce, id, nextPath),
    });

    this.sessions.set(tabId, session);
    return true;
  }

  registerEnterNonce(nonce: string, tabId: string, nextPath = '/', now = Date.now()): void {
    this.enterNonceStore.register(nonce, tabId, nextPath, now);
  }

  handleEnterNavigation(
    reqUrl: URL,
    resultingClientId: string,
    clientId: string,
    check: EnterNavCheck = {}
  ): Response {
    return this.enterNonceStore.handleEnterNavigation(reqUrl, resultingClientId, clientId, check, {
      getSession: this.lookupSessionByTab,
      bindClient: (cid, tabId, isRoot) => this.bindClient(cid, tabId, isRoot),
      armPostRedirectRootNav: (tabId, target, now) =>
        this.armPostRedirectRootNav(tabId, target, now),
    });
  }

  /**
   * Binds `clientId -> tabId` with per-tab quotas (`MAX_CLIENTS_PER_TAB = 64`) and global
   * caps (`MAX_TOTAL_CLIENTS = 512`), NEVER evicting any active session's `rootClientId` or
   * allowing one tab to evict another tab's clients under shared sandbox origins.
   */
  bindClient(clientId: string, tabId: string, isRoot = false): void {
    if (!clientId || !tabId) return;
    const sess = this.sessions.get(tabId);
    if (!sess) return;

    const prevTab = this.clientToTab.get(clientId);
    if (prevTab && prevTab !== tabId) {
      const prevSess = this.sessions.get(prevTab);
      if (prevSess) {
        prevSess.clientIds.delete(clientId);
        this.clearClientRootRefs(prevSess, clientId);
      }
    }

    if (isRoot && sess.rootClientId !== clientId) {
      if (sess.rootClientId) {
        sess.prevRootClientId = sess.rootClientId;
        sess.prevRootClientNoScriptNoFrame = sess.rootClientNoScriptNoFrame;
      }
      sess.rootClientId = clientId;
      // Reset until the newly navigating root response commits its actual CSP.
      sess.rootClientNoScriptNoFrame = false;
    }

    // Enforce per-tab quota strictly within THIS tab (never touches sibling tabs!).
    if (!sess.clientIds.has(clientId)) {
      while (sess.clientIds.size >= MAX_CLIENTS_PER_TAB) {
        if (!this.evictOldestNonRootInSession(sess)) break;
      }
    }

    // Refresh insertion order & reserved-client commit grace timestamp.
    this.clientToTab.delete(clientId);
    this.clientToTab.set(clientId, tabId);
    this.clientBoundAt.set(clientId, Date.now());
    sess.clientIds.delete(clientId);
    sess.clientIds.add(clientId);

    this.enforceGlobalClientCeiling();
  }

  private enforceGlobalClientCeiling(): void {
    while (this.clientToTab.size > MAX_TOTAL_CLIENTS) {
      let largest: TabSession | null = null;
      let largestNonRoot = 0;
      for (const candidate of this.sessions.values()) {
        const hasRoot = Boolean(
          candidate.rootClientId && candidate.clientIds.has(candidate.rootClientId)
        );
        const hasPrevRoot = Boolean(
          candidate.prevRootClientId &&
            candidate.prevRootClientId !== candidate.rootClientId &&
            candidate.clientIds.has(candidate.prevRootClientId)
        );
        const nonRoot = candidate.clientIds.size - (hasRoot ? 1 : 0) - (hasPrevRoot ? 1 : 0);
        if (nonRoot > largestNonRoot) {
          largestNonRoot = nonRoot;
          largest = candidate;
        }
      }
      if (!largest || !this.evictOldestNonRootInSession(largest)) {
        break;
      }
    }
  }

  private clearClientRootRefs(sess: TabSession, cid: string): void {
    if (sess.rootClientId === cid) {
      sess.rootClientId = '';
      sess.rootClientNoScriptNoFrame = false;
    }
    if (sess.prevRootClientId === cid) {
      sess.prevRootClientId = '';
      sess.prevRootClientNoScriptNoFrame = false;
    }
  }

  private evictOldestNonRootInSession(sess: TabSession): boolean {
    for (const cid of sess.clientIds) {
      if (
        cid === sess.rootClientId ||
        (sess.prevRootClientId !== '' && cid === sess.prevRootClientId)
      ) {
        continue;
      }
      sess.clientIds.delete(cid);
      if (this.clientToTab.get(cid) === sess.tabId) {
        this.clientToTab.delete(cid);
        this.clientBoundAt.delete(cid);
      }
      return true;
    }
    return false;
  }

  isBoundClient(clientId: string): boolean {
    if (!clientId) return false;
    const mapped = this.clientToTab.get(clientId);
    return Boolean(mapped && this.sessions.has(mapped));
  }

  private resetRootNavExpectations(sess: TabSession): void {
    sess.expectRootNavUntil = 0;
    sess.expectRedirectTarget = '';
    sess.expectRedirectUntil = 0;
  }

  markExpectedRootNav(clientId: string, now = Date.now()): boolean {
    if (this.engineSupportsReplacesClientId || !clientId) return false;
    const mapped = this.clientToTab.get(clientId);
    if (!mapped) return false;
    const s = this.sessions.get(mapped);
    if (!s || (s.rootClientId && s.rootClientId !== clientId)) return false;
    // If an in-flight same-frame root FetchEvent raced ahead of `beforeunload`'s P2P_EXPECT_NAV
    // over a separate IPC channel, consume the single-use expectation directly and wake it now.
    if (this.childNavQueue.wakeRootNavWaiter(mapped, clientId)) {
      s.expectRootNavUntil = 0;
      return true;
    }
    s.expectRootNavUntil = now + EXPECT_ROOT_NAV_TTL_MS;
    return true;
  }

  waitForExpectedRootNav(
    tabId: string,
    clientId: string,
    timeoutMs = ROOT_NAV_WAIT_TIMEOUT_MS
  ): Promise<boolean> {
    if (this.engineSupportsReplacesClientId || !tabId || !clientId || timeoutMs <= 0) {
      return Promise.resolve(false);
    }
    const s = this.sessions.get(tabId);
    if (!s || s.rootClientId !== clientId) {
      return Promise.resolve(false);
    }
    if (s.expectRootNavUntil > Date.now()) {
      s.expectRootNavUntil = 0;
      return Promise.resolve(true);
    }
    return this.childNavQueue.waitForRootNav(tabId, clientId, timeoutMs);
  }

  getAllowedPortalOrigins(): string[] {
    return Array.from(this.allowedPortalOrigins);
  }

  clearExpectedRootNav(clientId: string): void {
    if (!clientId) return;
    const mapped = this.clientToTab.get(clientId);
    if (!mapped) return;
    const s = this.sessions.get(mapped);
    if (!s || (s.rootClientId && s.rootClientId !== clientId)) return;
    this.resetRootNavExpectations(s);
    s.rootClientId = clientId;
    s.rootClientNoScriptNoFrame = false;
    this.childNavQueue.cancelRootNavWaiters(mapped);
  }

  consumeExpectedRootNav(target = '', now = Date.now()): TabSession | null {
    if (this.engineSupportsReplacesClientId) return null;
    const normTarget = target ? sanitizeGatewaySubTarget(target) : null;
    if (normTarget) {
      let redirMatch: TabSession | null = null;
      for (const s of this.sessions.values()) {
        if (s.expectRedirectUntil > now && s.expectRedirectTarget === normTarget) {
          if (redirMatch) return null; // Ambiguous across multiple tabs -> Fail-Closed.
          redirMatch = s;
        }
      }
      if (redirMatch) {
        this.resetRootNavExpectations(redirMatch);
        return redirMatch;
      }
    }
    let matched: TabSession | null = null;
    for (const s of this.sessions.values()) {
      if (s.expectRootNavUntil > now) {
        if (matched) return null; // Ambiguous across multiple tabs -> Fail-Closed.
        matched = s;
      }
    }
    if (!matched) return null;
    this.resetRootNavExpectations(matched);
    return matched;
  }

  markInterstitialClient(tabId: string, clientId: string): void {
    const s = this.sessions.get(tabId);
    if (!s || !clientId) return;
    s.interstitialClientId = clientId;
  }

  armPostRedirectRootNav(tabId: string, rawTarget: string, now = Date.now()): void {
    if (this.engineSupportsReplacesClientId || !tabId) return;
    const s = this.sessions.get(tabId);
    if (!s) return;
    const hashIdx = rawTarget.indexOf('#');
    const target = sanitizeGatewaySubTarget(hashIdx >= 0 ? rawTarget.slice(0, hashIdx) : rawTarget);
    if (!target) return;
    s.expectRedirectTarget = target;
    s.expectRedirectUntil = now + EXPECT_ROOT_NAV_TTL_MS;
  }

  setRootClientSandboxState(tabId: string, clientId: string, noScriptNoFrame: boolean): void {
    if (!tabId || !clientId) return;
    const s = this.sessions.get(tabId);
    if (!s || s.rootClientId !== clientId) return;
    s.rootClientNoScriptNoFrame = noScriptNoFrame;
  }

  restoreRootClientIfUncommitted(tabId: string, attemptedResultingClientId: string): void {
    if (!tabId || !attemptedResultingClientId) return;
    const s = this.sessions.get(tabId);
    if (!s) return;
    if (
      s.rootClientId === attemptedResultingClientId &&
      s.prevRootClientId &&
      s.prevRootClientId !== attemptedResultingClientId &&
      s.clientIds.has(s.prevRootClientId)
    ) {
      s.rootClientId = s.prevRootClientId;
      s.prevRootClientId = '';
      s.rootClientNoScriptNoFrame = s.prevRootClientNoScriptNoFrame;
      s.prevRootClientNoScriptNoFrame = false;
    }
  }

  private lookupSessionForClient(clientId: string): TabSession | null {
    const mapped = this.clientToTab.get(clientId);
    return mapped ? (this.sessions.get(mapped) ?? null) : null;
  }

  private shouldInheritRootClient(
    s: TabSession,
    clientId: string,
    replacesClientId: string,
    flags: {
      isIframeNavigate: boolean;
      isExplicitChildNav: boolean;
      returningFromInterstitial: boolean;
      hadPendingRootNav: boolean;
      hadPendingRedirectNav: boolean;
    }
  ): boolean {
    if (replacesClientId !== '') {
      return replacesClientId === s.rootClientId;
    }
    if (
      !flags.isIframeNavigate ||
      flags.isExplicitChildNav ||
      this.engineSupportsReplacesClientId
    ) {
      return false;
    }
    if (flags.returningFromInterstitial) return true;
    if (clientId === s.rootClientId && s.rootClientNoScriptNoFrame) return true;
    if (
      s.prevRootClientId !== '' &&
      clientId === s.prevRootClientId &&
      s.prevRootClientNoScriptNoFrame
    ) {
      return true;
    }
    if (!flags.hadPendingRootNav && !flags.hadPendingRedirectNav) return false;
    return (
      clientId === s.rootClientId ||
      (s.prevRootClientId !== '' && clientId === s.prevRootClientId) ||
      !s.rootClientId
    );
  }

  private resolveBoundByClientId(
    clientId: string,
    resultingClientId: string,
    replacesClientId: string,
    isIframeNavigate: boolean,
    now: number,
    navTarget: string,
    navMethod: string
  ): TabSession | null {
    const s = this.lookupSessionForClient(clientId);
    if (!s) return null;

    const normNavTarget = navTarget ? sanitizeGatewaySubTarget(navTarget) : null;
    const isExplicitChildNav =
      isIframeNavigate &&
      Boolean(normNavTarget) &&
      this.childNavQueue.hasNonRootExpectation(s.tabId, normNavTarget!, navMethod, now);
    const hadPendingRootNav = !isExplicitChildNav && s.expectRootNavUntil > now;
    const hadPendingRedirectNav =
      !isExplicitChildNav &&
      isIframeNavigate &&
      s.expectRedirectUntil > now &&
      Boolean(normNavTarget) &&
      s.expectRedirectTarget === normNavTarget;
    const returningFromInterstitial =
      isIframeNavigate && s.interstitialClientId !== '' && s.interstitialClientId === clientId;

    if ((isIframeNavigate && !isExplicitChildNav) || replacesClientId !== '') {
      this.resetRootNavExpectations(s);
      if (returningFromInterstitial) s.interstitialClientId = '';
    }

    if (resultingClientId) {
      const inheritsRoot = this.shouldInheritRootClient(s, clientId, replacesClientId, {
        isIframeNavigate,
        isExplicitChildNav,
        returningFromInterstitial,
        hadPendingRootNav,
        hadPendingRedirectNav,
      });
      this.bindClient(resultingClientId, s.tabId, inheritsRoot);
    }
    return s;
  }

  /**
   * Resolves a session ONLY via explicit `clientId`, pre-bound `resultingClientId`
   * (from `/__p2p_gw__/enter`), or W3C `replacesClientId` (iframe Back/Forward/Reload).
   */
  getBoundSession(
    clientId: string,
    resultingClientId: string,
    replacesClientId = '',
    isIframeNavigate = false,
    now = Date.now(),
    navTarget = '',
    navMethod = 'GET'
  ): TabSession | null {
    if (replacesClientId !== '') this.engineSupportsReplacesClientId = true;
    if (clientId) {
      const bound = this.resolveBoundByClientId(
        clientId,
        resultingClientId,
        replacesClientId,
        isIframeNavigate,
        now,
        navTarget,
        navMethod
      );
      if (bound) return bound;
    }
    if (resultingClientId) {
      const s = this.lookupSessionForClient(resultingClientId);
      if (s) {
        if (isIframeNavigate) this.resetRootNavExpectations(s);
        return s;
      }
    }
    if (replacesClientId) {
      const s = this.lookupSessionForClient(replacesClientId);
      if (s) {
        this.resetRootNavExpectations(s);
        if (resultingClientId) {
          this.bindClient(resultingClientId, s.tabId, replacesClientId === s.rootClientId);
        }
        return s;
      }
    }
    return null;
  }

  getSessionByTabId(tabId: string): TabSession | null {
    return this.sessions.get(tabId) ?? null;
  }

  getActiveSessionCount(): number {
    return this.sessions.size;
  }

  getSingleActiveSession(): TabSession | null {
    return this.sessions.size === 1 ? (this.sessions.values().next().value ?? null) : null;
  }

  removeSession(tabId: string): void {
    const sess = this.sessions.get(tabId);
    if (!sess) return;
    this.sessions.delete(tabId);
    if (sess.port) {
      const old = sess.port;
      sess.port = null;
      try {
        old.onmessage = null;
        old.close();
      } catch {
        // ignore
      }
    }
    for (const cid of sess.clientIds) {
      if (this.clientToTab.get(cid) === tabId) {
        this.clientToTab.delete(cid);
        this.clientBoundAt.delete(cid);
      }
    }
    sess.clientIds.clear();
    sess.rootClientId = '';
    sess.prevRootClientId = '';
    sess.rootClientNoScriptNoFrame = false;
    sess.prevRootClientNoScriptNoFrame = false;
    this.resetRootNavExpectations(sess);
    sess.wsByClient.clear();
    this.enterNonceStore.deleteByTab(tabId);
    this.downloadTokenStore.deleteByTab(tabId);
    this.childNavQueue.onSessionRemoved(tabId, this.sessions.size);
    this.workerHints.deleteByTab(tabId);
  }

  registerDownloadToken(
    tabId: string,
    rawTarget: string,
    rawFilename = '',
    redirectsLeft = MAX_DOWNLOAD_REDIRECTS,
    now = Date.now()
  ): string | null {
    return this.downloadTokenStore.register(tabId, rawTarget, rawFilename, redirectsLeft, now, this.hasLiveSession);
  }

  consumeDownloadToken(
    token: string,
    now = Date.now()
  ): { session: TabSession; target: string; filename: string; redirectsLeft: number } | null {
    return this.downloadTokenStore.consume(token, now, this.lookupSessionByTab);
  }

  registerChildNavExpectation(
    clientId: string,
    rawTarget: string,
    rawMethod = 'GET',
    sameFrameOrNow: boolean | number = false,
    maybeNow?: number
  ): boolean {
    if (!clientId) return false;
    const session = this.getBoundSession(clientId, '');
    if (!session) return false;
    const sameFrame = typeof sameFrameOrNow === 'boolean' ? sameFrameOrNow : false;
    const now = typeof sameFrameOrNow === 'number' ? sameFrameOrNow : (maybeNow ?? Date.now());
    return this.childNavQueue.registerExpectation(
      session,
      clientId,
      rawTarget,
      rawMethod,
      sameFrame,
      now,
      this.hasLiveSession
    );
  }

  clearChildNavExpectation(tabId: string, rawTarget: string, rawMethod: string): { isRoot: boolean } | null {
    return this.childNavQueue.clearExpectation(tabId, rawTarget, rawMethod);
  }

  consumeChildNavExpectationWithMeta(
    rawTarget: string,
    rawMethod: string,
    referrer: string,
    swOrigin: string,
    secFetchSite = '',
    origin = '',
    now = Date.now()
  ): { session: TabSession; isRoot: boolean } | null {
    return this.childNavQueue.consumeExpectationWithMeta(
      rawTarget,
      rawMethod,
      referrer,
      swOrigin,
      secFetchSite,
      origin,
      now,
      this.lookupSessionByTab,
      this.hasLiveSession
    );
  }

  consumeChildNavExpectation(
    rawTarget: string,
    rawMethod: string,
    referrer: string,
    swOrigin: string,
    secFetchSite = '',
    origin = '',
    now = Date.now()
  ): TabSession | null {
    return (
      this.consumeChildNavExpectationWithMeta(rawTarget, rawMethod, referrer, swOrigin, secFetchSite, origin, now)
        ?.session ?? null
    );
  }

  waitForChildNavExpectation(
    rawTarget: string,
    rawMethod: string,
    referrer: string,
    swOrigin: string,
    secFetchSite = '',
    origin = '',
    timeoutMs = CHILD_NAV_WAIT_TIMEOUT_MS
  ): Promise<{ session: TabSession; isRoot: boolean } | null> {
    return this.childNavQueue.waitForExpectation(
      rawTarget,
      rawMethod,
      referrer,
      swOrigin,
      secFetchSite,
      origin,
      timeoutMs,
      this.sessions.size > 0,
      this.lookupSessionByTab,
      this.hasLiveSession
    );
  }

  registerBlobWorker(clientId: string, blobUrl: string, swOrigin: string, now = Date.now()): boolean {
    if (!clientId) return false;
    const session = this.getBoundSession(clientId, '');
    if (!session) return false;
    return this.workerHints.registerBlobWorker(session.tabId, blobUrl, swOrigin, now, this.hasLiveSession);
  }

  resolveBlobWorkerSession(blobUrl: string, now = Date.now()): TabSession | null {
    return this.workerHints.resolveBlobWorkerSession(blobUrl, now, this.hasLiveSession, this.lookupSessionByTab);
  }

  registerModuleWorkerHint(clientId: string, rawTarget: string, now = Date.now()): boolean {
    if (!clientId) return false;
    const session = this.getBoundSession(clientId, '');
    return session ? this.registerModuleWorkerHintForTab(session.tabId, rawTarget, now) : false;
  }

  registerModuleWorkerHintForTab(tabId: string, rawTarget: string, now = Date.now()): boolean {
    return this.workerHints.registerModuleWorkerHint(tabId, rawTarget, now, this.hasLiveSession);
  }

  consumeModuleWorkerHint(tabId: string, rawTarget: string, now = Date.now()): boolean {
    return this.workerHints.consumeModuleWorkerHint(tabId, rawTarget, now, this.hasLiveSession);
  }

  resolveBoundReferrerSession(swScope: ServiceWorkerGlobalScope, referrer: string): Promise<TabSession | null> {
    return this.pruner.resolveBoundReferrerSession(swScope, referrer);
  }

  resolveInheritedSubcontextSession(
    swScope: ServiceWorkerGlobalScope,
    clientId: string,
    referrer: string,
    now = Date.now()
  ): Promise<TabSession | null> {
    return this.pruner.resolveInheritedSubcontextSession(swScope, clientId, referrer, now);
  }

  registerClientWebSocket(session: TabSession, clientId: string, wsId: string): void {
    if (!clientId || !wsId) return;
    let set = session.wsByClient.get(clientId);
    if (!set) {
      set = new Set<string>();
      session.wsByClient.set(clientId, set);
    }
    set.add(wsId);
  }

  unregisterClientWebSocket(session: TabSession, wsId: string): void {
    if (!wsId) return;
    for (const [cid, wsIds] of session.wsByClient) {
      if (wsIds.delete(wsId) && wsIds.size === 0) session.wsByClient.delete(cid);
    }
  }

  beginInFlightNavClient(clientId: string): void {
    if (!clientId) return;
    this.inFlightNavClients.set(clientId, (this.inFlightNavClients.get(clientId) ?? 0) + 1);
  }

  endInFlightNavClient(clientId: string): void {
    if (!clientId) return;
    const prev = this.inFlightNavClients.get(clientId) ?? 0;
    if (prev <= 1) {
      this.inFlightNavClients.delete(clientId);
      if (this.clientToTab.has(clientId)) this.clientBoundAt.set(clientId, Date.now());
    } else {
      this.inFlightNavClients.set(clientId, prev - 1);
    }
  }

  isInFlightNavClient(clientId: string): boolean {
    return Boolean(clientId && (this.inFlightNavClients.get(clientId) ?? 0) > 0);
  }

  pruneDeadClientWebSockets(swScope: ServiceWorkerGlobalScope): Promise<void> {
    return this.pruner.pruneDeadClientWebSockets(swScope);
  }

  pruneDeadSessions(
    swScope: ServiceWorkerGlobalScope,
    excludeTabId = '',
    pingTimeoutMs = BRIDGE_PING_TIMEOUT_MS
  ): Promise<void> {
    return this.pruner.pruneDeadSessions(swScope, excludeTabId, pingTimeoutMs);
  }

  maybePruneClosedClients(swScope: ServiceWorkerGlobalScope): Promise<void> {
    return this.pruner.maybePruneClosedClients(swScope);
  }

  pingBridgePort(session: TabSession, timeoutMs = BRIDGE_PING_TIMEOUT_MS): Promise<boolean> {
    return this.bridgePorts.ping(session, timeoutMs);
  }

  evictDeadPort(tabId: string, deadPort: MessagePort | null): void {
    const cur = this.sessions.get(tabId);
    if (!cur) return;
    if (deadPort === null || cur.port === deadPort) this.removeSession(tabId);
  }

  isLiveNestedAppClient(swScope: ServiceWorkerGlobalScope, clientId: string): Promise<Client | null> {
    return this.pruner.isLiveNestedAppClient(swScope, clientId);
  }

  isInheritedSubcontextClient(caller: Client | null, swOrigin: string): boolean {
    return this.pruner.isInheritedSubcontextClient(caller, swOrigin);
  }

  findAnyLiveNestedAppClient(swScope: ServiceWorkerGlobalScope): Promise<Client | null> {
    return this.pruner.findAnyLiveNestedAppClient(swScope);
  }

  checkUncontrolledRootNav(
    swScope: ServiceWorkerGlobalScope,
    tabId: string,
    now = Date.now()
  ): Promise<UncontrolledNavCheckResult> {
    return this.pruner.checkUncontrolledRootNav(swScope, tabId, now);
  }
}
