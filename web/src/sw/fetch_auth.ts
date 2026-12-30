/**
 * Service Worker W3C Fetch Anti-CSRF Gate, Sandbox Containment & Session Resolution.
 */

import { extractRawSearch } from '../shared/url_rewrite';
import {
  GATEWAY_ASSET_PREFIX,
  buildGatewayNavErrorResponse,
  buildSwEvictedResponse,
} from './gateway_pages';
import {
  hasValidChildNavOriginProof,
  type SessionRegistry,
  type TabSession,
} from './session_registry';

export function shouldBypassGatewayRequest(url: URL, swOrigin: string): boolean {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') return true;
  if (url.origin !== swOrigin) return true;
  if (url.pathname.startsWith(GATEWAY_ASSET_PREFIX)) return true;
  return false;
}

export interface FetchAuthInput {
  clientId: string;
  resultingClientId: string;
  replacesClientId?: string;
  mode: string;
  destination: string;
  method: string;
  referrer: string;
  secFetchSite?: string;
  origin?: string;
  target?: string;
  swOrigin: string;
}

export type FetchAuthResult =
  | { allowed: true; session: TabSession; sameOriginClient: boolean }
  | { allowed: false; reason: string };

export type ResolvedFetchSession =
  | {
      ok: true;
      session: TabSession;
      sameOriginClient: boolean;
      replacesClientId: string;
      reqRawSearch: string;
    }
  | {
      ok: false;
      response: Response;
    };

/**
 * Strict W3C Fetch Anti-CSRF & Sandbox Containment Gate:
 *  0. Unconditionally rejects `destination === 'document'` BEFORE `getBoundSession`
 *     (eliminates top-level sandbox escape via `window.open` / `allow-popups-to-escape-sandbox`).
 *  1. Bound `clientId`, pre-bound `resultingClientId` (from `/__p2p_gw__/enter`), or W3C
 *     `replacesClientId` (Back/Forward/Reload) -> authorized.
 *  2. Non-navigate or non-GET/HEAD or non-iframe -> rejected (`403`).
 *  3. Unbound iframe GET/HEAD -> rejected Fail-Closed across BOTH `-target` and static `-dir`/`-file`
 *     modes (only single-use `P2P_EXPECT_NAV` root navigation fallback for engines lacking `replacesClientId`).
 */
export function authorizeFetchRequest(
  registry: SessionRegistry,
  input: FetchAuthInput
): FetchAuthResult {
  // 0. Unconditional top-level document block (MUST precede getBoundSession!).
  if (input.destination === 'document') {
    return { allowed: false, reason: 'Direct top-level sandbox navigation blocked (use Portal)' };
  }

  // 1. Bound clientId, pre-bound resultingClientId (from `/__p2p_gw__/enter`), or replacesClientId.
  const isIframeNav = input.mode === 'navigate' && input.destination === 'iframe';
  const bound = registry.getBoundSession(
    input.clientId,
    input.resultingClientId,
    input.replacesClientId || '',
    isIframeNav,
    Date.now(),
    input.target || '',
    input.method
  );
  if (bound) {
    return { allowed: true, session: bound, sameOriginClient: true };
  }

  // 2. Non-navigate requests (fetch, XHR, img, script, beacon, etc.) MUST have a bound clientId!
  if (input.mode !== 'navigate') {
    return { allowed: false, reason: 'Cross-site or unbound subresource request blocked' };
  }

  // 3. Unbound navigate requests:
  const method = input.method.toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') {
    return { allowed: false, reason: 'Unbound non-GET/HEAD navigation blocked (CSRF protection)' };
  }
  if (input.destination !== 'iframe') {
    return { allowed: false, reason: `Unbound navigation destination "${input.destination}" blocked` };
  }

  // 3a. Cross-browser Reload / Back / Forward / Redirect fallback for engines lacking W3C
  //     `replacesClientId` (Firefox & Safari): reuses `hasValidChildNavOriginProof('GET', ...)`
  //     to reject cross-site/same-site `Sec-Fetch-Site`, cross-origin `Origin`, and non-empty
  //     cross-origin/malformed/gateway `referrer` while preserving empty `referrer === ''` reloads
  //     (Portal serves `Referrer-Policy: no-referrer`) (A3-01).
  if (
    !input.clientId &&
    !input.replacesClientId &&
    hasValidChildNavOriginProof(
      'GET',
      input.referrer,
      input.swOrigin,
      input.secFetchSite || '',
      input.origin || ''
    )
  ) {
    const expected = registry.consumeExpectedRootNav(input.target || '');
    if (expected) {
      if (input.resultingClientId) {
        registry.bindClient(input.resultingClientId, expected.tabId, true);
      }
      return { allowed: true, session: expected, sameOriginClient: true };
    }
  }

  // All remaining unbound iframe navigations fail closed uniformly (both `-target` and static `-dir`/`-file`
  // preserve sandbox origin via `sandbox allow-same-origin` without `allow-scripts`, eliminating any SW bypass!).
  return {
    allowed: false,
    reason: 'Unbound iframe navigation blocked (missing enter token or bound client)',
  };
}

function buildForbiddenFetchResponse(
  req: Request,
  registry: SessionRegistry,
  reason: string
): Response {
  if (req.mode !== 'navigate') {
    return new Response(`Forbidden: ${reason}`, {
      status: 403,
      headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
    });
  }
  const isIframeNav =
    req.destination !== 'document' &&
    (req.destination === 'iframe' ||
      (req.headers.get('sec-fetch-dest') || '').toLowerCase() === 'iframe');
  const allowedPortalOrigins = isIframeNav ? registry.getAllowedPortalOrigins() : [];
  const singleSess = isIframeNav ? registry.getSingleActiveSession() : null;
  const coiIframe =
    isIframeNav && (singleSess ? Boolean(singleSess.meta.portalCrossOriginIsolated) : true);
  return buildGatewayNavErrorResponse(
    403,
    `Forbidden: ${reason}`,
    coiIframe,
    allowedPortalOrigins
  );
}

async function reconcileBoundIframeNavigation(
  registry: SessionRegistry,
  session: TabSession,
  event: FetchEvent,
  reqRawTarget: string,
  reqMethod: string,
  replacesClientId: string
): Promise<void> {
  // P1-1: Immediately clear any matching child-nav expectation when an already-bound child
  // iframe succeeds via clientId / replacesClientId so no 3s dangling token remains open.
  // P2-1: On engines lacking replacesClientId (Firefox/WebKit), if a same-frame root
  // `<form method="POST">` authorized via clientId before `beforeunload` arrived, promote
  // `resultingClientId` to `rootClientId` using the cleared expectation's trusted `isRoot` flag.
  const cleared = registry.clearChildNavExpectation(session.tabId, reqRawTarget, reqMethod);
  if (!replacesClientId && cleared?.isRoot && event.resultingClientId) {
    registry.bindClient(event.resultingClientId, session.tabId, true);
    return;
  }
  if (
    replacesClientId ||
    cleared ||
    !event.clientId ||
    !event.resultingClientId ||
    session.rootClientId !== event.clientId ||
    event.resultingClientId === session.rootClientId
  ) {
    return;
  }
  // On engines lacking W3C `FetchEvent.replacesClientId` (Chromium 118+, Firefox, Safari),
  // `beforeunload`'s `P2P_EXPECT_NAV` postMessage can arrive ~1–5 ms after the same-frame
  // navigation `FetchEvent` on a separate IPC channel. Wait boundedly (~80 ms, waking
  // immediately when `P2P_EXPECT_NAV` arrives) so root navigations retain `rootClientId` and
  // `Sec-Fetch-Dest: document` without letting child iframes hijack `rootClientId`.
  const expectedRoot = await registry.waitForExpectedRootNav(session.tabId, event.clientId);
  if (expectedRoot && registry.getSessionByTabId(session.tabId) === session) {
    registry.bindClient(event.resultingClientId, session.tabId, true);
  }
}

async function resolveChildIframeNavigation(
  swScope: ServiceWorkerGlobalScope,
  registry: SessionRegistry,
  event: FetchEvent,
  req: Request,
  childTarget: string
): Promise<FetchAuthResult | null> {
  const secFetchSite = req.headers.get('sec-fetch-site') || '';
  const originHdr = req.headers.get('origin') || '';
  const upperMethod = req.method.toUpperCase();

  let childMatch = registry.consumeChildNavExpectationWithMeta(
    childTarget,
    req.method,
    req.referrer,
    swScope.location.origin,
    secFetchSite,
    originHdr
  );
  if (!childMatch && (upperMethod === 'GET' || upperMethod === 'HEAD')) {
    const refSess = await registry.resolveBoundReferrerSession(swScope, req.referrer);
    if (refSess) {
      childMatch = { session: refSess, isRoot: false };
    }
  }
  if (
    !childMatch &&
    (upperMethod === 'POST' || upperMethod === 'GET' || upperMethod === 'HEAD')
  ) {
    // Handle cross-IPC ordering races where a child/same-frame navigation FetchEvent arrives
    // slightly ahead of `controller.postMessage(SW_EXPECT_CHILD_NAV)` (e.g. `no-referrer`
    // dynamic `iframe.src` or Firefox/WebKit `<form method="POST">`). Cross-site / same-site /
    // foreign-origin / proof-less POST probes still reject in 0 ms via hasValidChildNavOriginProof.
    childMatch = await registry.waitForChildNavExpectation(
      childTarget,
      req.method,
      req.referrer,
      swScope.location.origin,
      secFetchSite,
      originHdr
    );
  }
  if (!childMatch) return null;
  if (event.resultingClientId) {
    registry.bindClient(event.resultingClientId, childMatch.session.tabId, childMatch.isRoot);
  }
  return { allowed: true, session: childMatch.session, sameOriginClient: true };
}

async function resolveUnboundNonDocumentAuth(
  swScope: ServiceWorkerGlobalScope,
  registry: SessionRegistry,
  event: FetchEvent,
  req: Request,
  reqRawTarget: string
): Promise<FetchAuthResult | null> {
  // Same-origin child iframe navigation (initial HTML, <a/form target>, dynamic iframe.src):
  // Chromium omits both clientId and replacesClientId on initial child iframe navigations.
  if (req.mode === 'navigate' && req.destination === 'iframe') {
    return resolveChildIframeNavigation(swScope, registry, event, req, reqRawTarget);
  }
  if (req.mode !== 'navigate' && event.clientId) {
    // Inherited same-origin subcontexts (blob: Classic/Module Worker, about:srcdoc / about:blank / blob: iframe)
    // never trigger an initial SW fetch; bind strictly via SW clients inspection + tabId disambiguation.
    const inheritedSess = await registry.resolveInheritedSubcontextSession(
      swScope,
      event.clientId,
      req.referrer
    );
    if (inheritedSess) {
      return { allowed: true, session: inheritedSess, sameOriginClient: true };
    }
  }
  return null;
}

function postEvictedHintQuietly(client: Client): void {
  try {
    client.postMessage({ type: 'P2P_SW_EVICTED' });
  } catch {
    // ignore
  }
}

async function tryEmitSwEvictedResponse(
  swScope: ServiceWorkerGlobalScope,
  registry: SessionRegistry,
  event: FetchEvent,
  req: Request,
  replacesClientId: string
): Promise<Response | null> {
  if (req.destination === 'document') return null;

  // Emit per-tab P2P_SW_EVICTED recovery hint whenever an existing live nested appFrame/worker
  // lost its session binding — including iframe reload/back/forward where event.clientId is ""
  // (checking replacesClientId or live nested clients on empty-registry same-origin reloads).
  const callerId = event.clientId || replacesClientId;
  let liveCaller = callerId ? await registry.isLiveNestedAppClient(swScope, callerId) : null;
  // Never misclassify an unresolvable inherited subcontext (e.g. ambiguous multi-tab Tier 2
  // blob Worker / srcdoc) as an evicted SW while active sessions still exist!
  if (
    liveCaller &&
    registry.getActiveSessionCount() > 0 &&
    registry.isInheritedSubcontextClient(liveCaller, swScope.location.origin)
  ) {
    liveCaller = null;
  }
  const fetchSite = (req.headers.get('sec-fetch-site') || '').toLowerCase();
  if (
    !liveCaller &&
    req.mode === 'navigate' &&
    req.destination === 'iframe' &&
    registry.getActiveSessionCount() === 0 &&
    hasValidChildNavOriginProof(
      req.method,
      req.referrer,
      swScope.location.origin,
      fetchSite,
      req.headers.get('origin') || ''
    )
  ) {
    liveCaller = await registry.findAnyLiveNestedAppClient(swScope);
  }
  if (!liveCaller) return null;

  postEvictedHintQuietly(liveCaller);
  // Workers & srcdoc frames don't run the Portal eviction bridge; also notify a live appFrame window!
  if (
    liveCaller.type !== 'window' ||
    liveCaller.url === 'about:srcdoc' ||
    liveCaller.url === 'about:blank'
  ) {
    const liveWin = await registry.findAnyLiveNestedAppClient(swScope);
    if (liveWin && liveWin.id !== liveCaller.id) {
      postEvictedHintQuietly(liveWin);
    }
  }
  return buildSwEvictedResponse(req.mode === 'navigate', registry.getAllowedPortalOrigins());
}

/**
 * Full async fetch-event session resolution encapsulating:
 *  - dead-session pruning retry when multiple sessions are active,
 *  - root-navigation promotion & bounded `waitForExpectedRootNav`,
 *  - child-iframe navigation & inherited-subcontext resolution,
 *  - `P2P_SW_EVICTED` recovery signaling and Fail-Closed 403 responses.
 */
export async function resolveAuthorizedFetchSession(
  swScope: ServiceWorkerGlobalScope,
  registry: SessionRegistry,
  event: FetchEvent,
  reqUrl: URL
): Promise<ResolvedFetchSession> {
  const req = event.request;
  const replacesClientId =
    (event as FetchEvent & { replacesClientId?: string }).replacesClientId || '';
  const reqRawSearch = extractRawSearch(reqUrl);
  const reqRawTarget = `${reqUrl.pathname}${reqRawSearch}`;
  const isIframeNav = req.mode === 'navigate' && req.destination === 'iframe';
  const authInput: FetchAuthInput = {
    clientId: event.clientId,
    resultingClientId: event.resultingClientId,
    replacesClientId,
    mode: req.mode,
    destination: req.destination,
    method: req.method,
    referrer: req.referrer,
    secFetchSite: req.headers.get('sec-fetch-site') || '',
    origin: req.headers.get('origin') || '',
    target: reqRawTarget,
    swOrigin: swScope.location.origin,
  };

  let auth = authorizeFetchRequest(registry, authInput);
  if (!auth.allowed && isIframeNav && registry.getActiveSessionCount() > 1) {
    await registry.pruneDeadSessions(swScope);
    auth = authorizeFetchRequest(registry, authInput);
  }
  if (auth.allowed && isIframeNav) {
    await reconcileBoundIframeNavigation(
      registry,
      auth.session,
      event,
      reqRawTarget,
      req.method,
      replacesClientId
    );
  } else if (!auth.allowed && req.destination !== 'document') {
    const recovered = await resolveUnboundNonDocumentAuth(
      swScope,
      registry,
      event,
      req,
      reqRawTarget
    );
    if (recovered) {
      auth = recovered;
    }
  }

  if (!auth.allowed) {
    const evictedResp = await tryEmitSwEvictedResponse(
      swScope,
      registry,
      event,
      req,
      replacesClientId
    );
    return {
      ok: false,
      response: evictedResp ?? buildForbiddenFetchResponse(req, registry, auth.reason),
    };
  }

  return {
    ok: true,
    session: auth.session,
    sameOriginClient: auth.sameOriginClient,
    replacesClientId,
    reqRawSearch,
  };
}
