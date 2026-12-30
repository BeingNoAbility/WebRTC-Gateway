/**
 * Service Worker Child-Iframe & Root-Navigation Expectation Queues and Origin-Proof Gate.
 * Handles bounded single-use `SW_EXPECT_CHILD_NAV` registrations, cross-IPC event-driven waiters,
 * and `P2P_EXPECT_NAV` bounded root-navigation waiters on engines without W3C `replacesClientId`.
 */

import {
  BoundedTtlQueue,
  sanitizeGatewaySubTarget,
  type TabSession,
} from './bounded_ttl_store';

interface ChildNavExpectation {
  tabId: string;
  target: string;
  method: string;
  isRoot: boolean;
  expiresAt: number;
}

interface ChildNavWaiter {
  target: string;
  method: string;
  wake: () => void;
}

interface RootNavWaiter {
  tabId: string;
  clientId: string;
  resolve: (matched: boolean) => void;
}

const CHILD_NAV_EXPECT_TTL_MS = 3_000;
export const CHILD_NAV_WAIT_TIMEOUT_MS = 200;
export const ROOT_NAV_WAIT_TIMEOUT_MS = 80;
const MAX_ROOT_NAV_WAITERS = 8;
const MAX_CHILD_NAV_EXPECTS = 128;
const MAX_CHILD_NAV_EXPECTS_PER_TAB = 16;
const MAX_CHILD_NAV_POST_WAITERS = 32;
const MAX_CHILD_NAV_READ_WAITERS = 16;

/**
 * Validates browser-enforced same-origin metadata on an unbound iframe navigation before
 * checking or waiting on a single-use `SW_EXPECT_CHILD_NAV` expectation (anti-CSRF!).
 * - Unconditionally rejects `Sec-Fetch-Site: cross-site | same-site`, cross-origin or opaque
 *   `Origin: null`, and cross-origin / malformed / gateway-internal `referrer`.
 * - For non-GET/HEAD navigations (e.g. `<form method="POST">`), requires at least ONE
 *   unforgeable browser-enforced same-origin proof: `Origin === swOrigin`,
 *   `Sec-Fetch-Site === 'same-origin'`, or validated same-origin non-gateway `referrer`
 *   (covers Firefox & WebKit, which omit `Origin` and `Sec-Fetch-*` from `FetchEvent.request.headers`,
 *   while remaining strictly Fail-Closed whenever all three signals are absent).
 */
export function hasValidChildNavOriginProof(
  rawMethod: string,
  referrer: string,
  swOrigin: string,
  secFetchSite = '',
  origin = ''
): boolean {
  const fetchSite = (secFetchSite || '').trim().toLowerCase();
  if (fetchSite === 'cross-site' || fetchSite === 'same-site') {
    return false;
  }

  const normOrigin = (origin || '').trim();
  if (normOrigin && normOrigin !== swOrigin) {
    return false;
  }

  let hasSameOriginReferrer = false;
  if (referrer && referrer !== 'about:client') {
    try {
      const refUrl = new URL(referrer);
      if (refUrl.origin !== swOrigin || refUrl.pathname.startsWith('/__p2p_gw__/')) {
        return false;
      }
      hasSameOriginReferrer = true;
    } catch {
      return false;
    }
  }

  const method = (rawMethod || 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') {
    if (normOrigin !== swOrigin && fetchSite !== 'same-origin' && !hasSameOriginReferrer) {
      return false;
    }
  }
  return true;
}

export class ChildNavQueue {
  private readonly expectations = new BoundedTtlQueue<ChildNavExpectation>({
    maxTotal: MAX_CHILD_NAV_EXPECTS,
    maxPerTab: MAX_CHILD_NAV_EXPECTS_PER_TAB,
  });
  private childNavWaiters: ChildNavWaiter[] = [];
  private rootNavWaiters: RootNavWaiter[] = [];

  wakeRootNavWaiter(tabId: string, clientId: string): boolean {
    const waiterIdx = this.rootNavWaiters.findIndex(
      (w) => w.tabId === tabId && w.clientId === clientId
    );
    if (waiterIdx < 0) return false;
    const [waiter] = this.rootNavWaiters.splice(waiterIdx, 1);
    waiter.resolve(true);
    return true;
  }

  waitForRootNav(
    tabId: string,
    clientId: string,
    timeoutMs = ROOT_NAV_WAIT_TIMEOUT_MS
  ): Promise<boolean> {
    if (this.rootNavWaiters.length >= MAX_ROOT_NAV_WAITERS) {
      return Promise.resolve(false);
    }
    return new Promise<boolean>((resolve) => {
      let settled = false;
      const finish = (matched: boolean) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        const idx = this.rootNavWaiters.indexOf(waiter);
        if (idx >= 0) {
          this.rootNavWaiters.splice(idx, 1);
        }
        resolve(matched);
      };
      const waiter: RootNavWaiter = { tabId, clientId, resolve: finish };
      const timer = setTimeout(() => finish(false), timeoutMs);
      this.rootNavWaiters.push(waiter);
    });
  }

  cancelRootNavWaiters(tabId: string): void {
    if (this.rootNavWaiters.length === 0) return;
    const remaining: RootNavWaiter[] = [];
    const toCancel: RootNavWaiter[] = [];
    for (const w of this.rootNavWaiters) {
      if (w.tabId === tabId) toCancel.push(w);
      else remaining.push(w);
    }
    this.rootNavWaiters = remaining;
    for (const w of toCancel) {
      w.resolve(false);
    }
  }

  hasNonRootExpectation(
    tabId: string,
    rawTarget: string,
    rawMethod: string,
    now = Date.now()
  ): boolean {
    if (!tabId || !rawTarget || this.expectations.length === 0) return false;
    const target = sanitizeGatewaySubTarget(rawTarget);
    if (!target) return false;
    const method = (rawMethod || 'GET').toUpperCase();
    return this.expectations.some(
      (e) =>
        e.tabId === tabId &&
        e.expiresAt > now &&
        !e.isRoot &&
        e.target === target &&
        e.method === method
    );
  }

  registerExpectation(
    session: TabSession,
    clientId: string,
    rawTarget: string,
    rawMethod: string,
    sameFrame: boolean,
    now: number,
    isLiveTab: (tabId: string) => boolean
  ): boolean {
    const target = sanitizeGatewaySubTarget(rawTarget);
    if (!target) return false;
    const method = (rawMethod || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD' && method !== 'POST') return false;

    const isRoot = sameFrame && (session.rootClientId === clientId || !session.rootClientId);
    this.expectations.pushBounded(
      {
        tabId: session.tabId,
        target,
        method,
        isRoot,
        expiresAt: now + CHILD_NAV_EXPECT_TTL_MS,
      },
      now,
      isLiveTab
    );

    // Wake the earliest waiting FetchEvent matching `(target, method)` immediately.
    const waiterIdx = this.childNavWaiters.findIndex(
      (w) => w.target === target && w.method === method
    );
    if (waiterIdx >= 0) {
      const [waiter] = this.childNavWaiters.splice(waiterIdx, 1);
      waiter.wake();
    }
    return true;
  }

  clearExpectation(
    tabId: string,
    rawTarget: string,
    rawMethod: string
  ): { isRoot: boolean } | null {
    if (!tabId || this.expectations.length === 0) return null;
    const target = sanitizeGatewaySubTarget(rawTarget);
    if (!target) return null;
    const method = (rawMethod || 'GET').toUpperCase();
    const removed = this.expectations.consumeFirst(
      (e) => e.tabId === tabId && e.target === target && e.method === method
    );
    return removed ? { isRoot: removed.isRoot } : null;
  }

  consumeExpectationWithMeta(
    rawTarget: string,
    rawMethod: string,
    referrer: string,
    swOrigin: string,
    secFetchSite: string,
    origin: string,
    now: number,
    getSession: (tabId: string) => TabSession | null,
    isLiveTab: (tabId: string) => boolean
  ): { session: TabSession; isRoot: boolean } | null {
    if (!hasValidChildNavOriginProof(rawMethod, referrer, swOrigin, secFetchSite, origin)) {
      return null;
    }
    const method = (rawMethod || 'GET').toUpperCase();
    const target = sanitizeGatewaySubTarget(rawTarget);
    if (!target) return null;

    this.expectations.prune(now, isLiveTab);
    const items = this.expectations.all();
    const matchingIndices: number[] = [];
    const matchingTabs = new Set<string>();
    for (let i = 0; i < items.length; i++) {
      const e = items[i];
      if (e.target === target && e.method === method) {
        matchingIndices.push(i);
        matchingTabs.add(e.tabId);
      }
    }
    if (matchingIndices.length === 0 || matchingTabs.size !== 1) {
      // Zero matches or ambiguous across multiple Tier 2 tabs -> Fail-Closed.
      return null;
    }
    const consumed = this.expectations.removeAt(matchingIndices[0]);
    const session = getSession(consumed.tabId);
    if (!session) return null;
    return { session, isRoot: consumed.isRoot };
  }

  waitForExpectation(
    rawTarget: string,
    rawMethod: string,
    referrer: string,
    swOrigin: string,
    secFetchSite: string,
    origin: string,
    timeoutMs: number,
    hasActiveSessions: boolean,
    getSession: (tabId: string) => TabSession | null,
    isLiveTab: (tabId: string) => boolean
  ): Promise<{ session: TabSession; isRoot: boolean } | null> {
    if (!hasActiveSessions) {
      return Promise.resolve(null);
    }
    if (!hasValidChildNavOriginProof(rawMethod, referrer, swOrigin, secFetchSite, origin)) {
      return Promise.resolve(null);
    }
    const target = sanitizeGatewaySubTarget(rawTarget);
    if (!target) {
      return Promise.resolve(null);
    }
    const method = (rawMethod || 'GET').toUpperCase();
    const immediate = this.consumeExpectationWithMeta(
      target,
      method,
      referrer,
      swOrigin,
      secFetchSite,
      origin,
      Date.now(),
      getSession,
      isLiveTab
    );
    if (immediate) {
      return Promise.resolve(immediate);
    }
    const isReadWaiter = method === 'GET' || method === 'HEAD';
    const bucketCap = isReadWaiter ? MAX_CHILD_NAV_READ_WAITERS : MAX_CHILD_NAV_POST_WAITERS;
    let bucketCount = 0;
    for (const w of this.childNavWaiters) {
      const wRead = w.method === 'GET' || w.method === 'HEAD';
      if (wRead === isReadWaiter) bucketCount++;
    }
    if (bucketCount >= bucketCap || timeoutMs <= 0) {
      return Promise.resolve(null);
    }
    return new Promise<{ session: TabSession; isRoot: boolean } | null>((resolve) => {
      let settled = false;
      const waiter: ChildNavWaiter = {
        target,
        method,
        wake: () => finish(),
      };
      const finish = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        const idx = this.childNavWaiters.indexOf(waiter);
        if (idx >= 0) {
          this.childNavWaiters.splice(idx, 1);
        }
        resolve(
          this.consumeExpectationWithMeta(
            target,
            method,
            referrer,
            swOrigin,
            secFetchSite,
            origin,
            Date.now(),
            getSession,
            isLiveTab
          )
        );
      };
      const timer = setTimeout(finish, timeoutMs);
      this.childNavWaiters.push(waiter);
    });
  }

  onSessionRemoved(tabId: string, remainingSessions: number): void {
    this.cancelRootNavWaiters(tabId);
    this.expectations.deleteByTab(tabId);
    if (remainingSessions === 0 && this.childNavWaiters.length > 0) {
      const waiters = this.childNavWaiters.splice(0);
      for (const w of waiters) {
        w.wake();
      }
    }
  }
}
