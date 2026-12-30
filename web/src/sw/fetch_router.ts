/**
 * Service Worker Fetch Router Orchestration Layer & Backwards-Compatible Barrel Exports.
 * Coordinates W3C Anti-CSRF session resolution (`fetch_auth.ts`), request/response header
 * pipelines (`request_headers.ts`, `response_headers.ts`, `csp_rewriter.ts`), shared tunnel
 * execution (`tunnel_exec.ts`), synthesized gateway pages (`gateway_pages.ts`), streaming
 * downloads (`download_handler.ts`), HTML5/Worker bootstrap injection, and `/__p2p_gw__/boot.js`.
 */

import { RespFlag } from '../protocol/tlv';
import {
  GATEWAY_INTERNAL_HEADERS,
  resolveEffectiveContentType,
  trimAscii,
} from '../shared/http_headers';
import { extractRawSearch } from '../shared/url_rewrite';
import { syncCookieDeltasToClients } from './cookie_sync';
import { analyzeSandboxCsp } from './csp_rewriter';
import { pipeThroughBoundedDecompression } from './decompress_pipeline';
import { GATEWAY_DOWNLOAD_PATH } from './download_handler';
import { resolveAuthorizedFetchSession } from './fetch_auth';
import {
  GATEWAY_ASSET_PREFIX,
  buildCrossOriginRedirectInterstitial,
  buildGatewayErrorResponse,
  buildGatewayNavErrorResponse,
  buildSwEvictedResponse,
  extractFilenameFromContentDisposition,
} from './gateway_pages';
import {
  GATEWAY_BOOT_SCRIPT_PATH,
  buildBootScriptPayload,
  createHtmlInjectorTransform,
  injectWorkerBootstrap,
} from './html_injector';
import {
  collectRequestHeaders,
  stripGatewayNestedEsmParam,
  stripGatewayWorkerDedupeParam,
} from './request_headers';
import {
  applyCoiIframeHeaders,
  buildSafeResponseHeaders,
  deriveDownloadBasename,
  hasExplicitHttpCharset,
  hasUndecodedContentEncoding,
  isCoopSameOrigin,
  isInjectableHtmlContentType,
  isJavaScriptContentType,
  parseCoepPolicy,
  resolveEffectiveContentDisposition,
  sanitizeResponseHeaderValue,
  standardStatusText,
  stripHeaderControlChars,
} from './response_headers';
import type { CookieDelta } from '../shared/ipc';
import type { SessionRegistry, TabSession } from './session_registry';
import type { TunnelResponseHead } from './stream_bridge';
import { executeAuthorizedTunnelFetch } from './tunnel_exec';
import { createUploadProgressSink } from './upload_progress';

export const GATEWAY_ENTER_PATH = '/__p2p_gw__/enter';
export {
  GATEWAY_ASSET_PREFIX,
  GATEWAY_BOOT_SCRIPT_PATH,
  GATEWAY_DOWNLOAD_PATH,
  resolveEffectiveContentType,
};

// Backwards-compatible barrel re-exports from decomposed Service Worker submodules.
export {
  analyzeSandboxCsp,
  hasSandboxCspDirective,
  normalizeGeckoSwScriptUrl,
  rewriteBackendCspToken,
  rewriteUpstreamCsp,
  type SandboxCspAnalysis,
} from './csp_rewriter';
export {
  handleDownloadRequest,
  resolveSameOriginDownloadRedirect,
} from './download_handler';
export {
  authorizeFetchRequest,
  resolveAuthorizedFetchSession,
  shouldBypassGatewayRequest,
  type FetchAuthInput,
  type FetchAuthResult,
  type ResolvedFetchSession,
} from './fetch_auth';
export {
  buildCrossOriginRedirectInterstitial,
  buildGatewayErrorResponse,
  buildGatewayNavErrorResponse,
  buildSwEvictedResponse,
} from './gateway_pages';
export {
  collectRequestHeaders,
  stripGatewayNestedEsmParam,
  stripGatewayWorkerDedupeParam,
} from './request_headers';
export {
  applyCoiIframeHeaders,
  buildDownloadContentDisposition,
  buildSafeResponseHeaders,
  hasExplicitHttpCharset,
  hasUndecodedContentEncoding,
  isAttachmentContentDisposition,
  isCoopSameOrigin,
  isInjectableHtmlContentType,
  parseCoepPolicy,
  resolveEffectiveContentDisposition,
  sanitizeContentDisposition,
  sanitizeResponseHeaderValue,
  standardStatusText,
} from './response_headers';
export {
  executeAuthorizedTunnelFetch,
  recoverFromDeadBridgePort,
  type ExecuteAuthorizedTunnelFetchParams,
  type ExecuteAuthorizedTunnelFetchResult,
} from './tunnel_exec';

const MAX_WORKER_INJECT_BYTES = 4 * 1024 * 1024;

async function readBoundedWorkerBody(
  stream: ReadableStream<Uint8Array>
): Promise<{ kind: 'text'; text: string } | { kind: 'stream'; stream: ReadableStream<Uint8Array> }> {
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  while (true) {
    const { done, value } = await reader.read();
    if (done) {
      reader.releaseLock();
      const merged = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        merged.set(c, off);
        off += c.byteLength;
      }
      return { kind: 'text', text: new TextDecoder().decode(merged) };
    }
    if (!value || value.byteLength === 0) continue;
    chunks.push(value);
    total += value.byteLength;
    if (total > MAX_WORKER_INJECT_BYTES) {
      let idx = 0;
      const passthrough = new ReadableStream<Uint8Array>({
        async pull(controller) {
          if (idx < chunks.length) {
            controller.enqueue(chunks[idx++]);
            return;
          }
          const next = await reader.read();
          if (next.done) {
            reader.releaseLock();
            controller.close();
          } else if (next.value) {
            controller.enqueue(next.value);
          }
        },
        cancel(reason) {
          return reader.cancel(reason);
        },
      });
      return { kind: 'stream', stream: passthrough };
    }
  }
}

/**
 * Serves SW-synthesized `/__p2p_gw__/boot.js` exclusively to bound sandbox appFrame clients.
 */
export async function handleBootScriptRequest(
  swScope: ServiceWorkerGlobalScope,
  registry: SessionRegistry,
  event: FetchEvent
): Promise<Response> {
  const req = event.request;
  const dest = (req.destination || '').toLowerCase();
  if (req.method.toUpperCase() !== 'GET' || dest !== 'script') {
    return new Response('Forbidden', {
      status: 403,
      headers: {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'no-store',
        'cross-origin-resource-policy': 'same-origin',
      },
    });
  }

  const session = registry.getBoundSession(event.clientId, '');
  if (!session) {
    if (event.clientId) {
      const liveCaller = await registry.isLiveNestedAppClient(swScope, event.clientId);
      if (liveCaller) {
        try {
          liveCaller.postMessage({ type: 'P2P_SW_EVICTED' });
        } catch {
          // ignore
        }
        return buildSwEvictedResponse(false);
      }
    }
    return new Response('Forbidden: unbound boot script request', {
      status: 403,
      headers: {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'no-store',
        'cross-origin-resource-policy': 'same-origin',
      },
    });
  }

  const body = buildBootScriptPayload({
    nodeId: session.meta.nodeId,
    portalOrigin: session.portalOrigin,
    backendOrigin: session.meta.backendOrigin,
    cookieSecureContext: session.meta.cookieSecureContext,
    pinnedPk: session.meta.pinnedPk,
    initCookies: session.cookieMirror.snapshot(),
  });
  return new Response(body, {
    status: 200,
    headers: {
      'content-type': 'application/javascript; charset=utf-8',
      'cache-control': 'no-store',
      'cross-origin-resource-policy': 'same-origin',
      vary: 'Sec-Fetch-Dest',
    },
  });
}

export function isGeckoSwScope(
  swScope: Pick<ServiceWorkerGlobalScope, 'navigator'> | null | undefined
): boolean {
  const ua = typeof swScope?.navigator?.userAgent === 'string' ? swScope.navigator.userAgent : '';
  return /\bGecko\/\d/i.test(ua) && !/\b(?:Chrome|Chromium|Edg|Safari|AppleWebKit)\b/i.test(ua);
}

function isHttpRedirectStatus(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

function resolveEffectiveWorkerSearch(
  req: Request,
  rawSearch: string
): { search: string; hasNestedEsmMarker: boolean } {
  if (req.destination !== 'worker') {
    return { search: rawSearch, hasNestedEsmMarker: false };
  }
  const deduped = stripGatewayWorkerDedupeParam(rawSearch);
  return stripGatewayNestedEsmParam(deduped);
}

function isRootIframeNavigation(
  req: Request,
  session: TabSession,
  event: FetchEvent,
  replacesClientId: string
): boolean {
  if (req.mode !== 'navigate' || req.destination !== 'iframe' || session.rootClientId === '') {
    return false;
  }
  return event.resultingClientId
    ? event.resultingClientId === session.rootClientId
    : replacesClientId !== '' && replacesClientId === session.rootClientId;
}

function buildTunnelErrorResponse(
  req: Request,
  err: unknown,
  sess: TabSession,
  target: string
): Response {
  const msg = err instanceof Error ? err.message : 'Tunnel fetch failed';
  const isNav = req.mode === 'navigate';
  const coiNav =
    Boolean(sess.meta.portalCrossOriginIsolated) && isNav && req.destination === 'iframe';
  if (isNav) {
    const navStatus = /not connected|unavailable|evicted/i.test(msg)
      ? 503
      : /timeout|timed out/i.test(msg)
        ? 504
        : 502;
    return buildGatewayNavErrorResponse(navStatus, msg, coiNav, sess.portalOrigin, target);
  }
  const isAbort = err instanceof DOMException && err.name === 'AbortError';
  const errStatus = isAbort ? 502 : /timeout|timed out/i.test(msg) ? 504 : 503;
  return buildGatewayErrorResponse(msg, errStatus, coiNav, !isAbort);
}

interface UpstreamResponseMeta {
  isNullBody: boolean;
  decompressGzip: boolean;
  contentType: string;
  contentDisposition: string;
  contentEncodingCount: number;
  respSandbox: ReturnType<typeof analyzeSandboxCsp>;
  isAttachment: boolean;
  isNavigateHtml: boolean;
  isWorkerScript: boolean;
  willMutateBody: boolean;
}

function inspectUpstreamResponseMeta(
  tunnelResp: TunnelResponseHead,
  req: Request,
  method: string,
  isWorkerDestination: boolean
): UpstreamResponseMeta {
  const status = tunnelResp.status;
  const isNullBody = method === 'HEAD' || status === 204 || status === 205 || status === 304;
  const contentTypeValues: string[] = [];
  const contentDispositionValues: string[] = [];
  const contentEncodingValues: string[] = [];
  const cspValues: string[] = [];
  const decompressGzip = (tunnelResp.respFlags & RespFlag.DECOMPRESS_GZIP) !== 0;

  for (const f of tunnelResp.headers) {
    const k = f.name.toLowerCase();
    if (k === 'content-type') contentTypeValues.push(sanitizeResponseHeaderValue(k, f.value));
    else if (k === 'content-disposition') contentDispositionValues.push(f.value);
    else if (k === 'content-encoding') contentEncodingValues.push(f.value);
    else if (k === 'content-security-policy') cspValues.push(stripHeaderControlChars(f.value));
  }

  const contentType = resolveEffectiveContentType(contentTypeValues) ?? '';
  const contentDisposition = resolveEffectiveContentDisposition(contentDispositionValues) ?? '';
  const respSandbox = analyzeSandboxCsp(cspValues);
  const preserveSandbox = respSandbox.blocksSameOriginScripts;
  const hasUndecodedEncoding = hasUndecodedContentEncoding(contentEncodingValues, decompressGzip);
  const trimmedCd = trimAscii(contentDisposition);
  const isAttachment = Boolean(trimmedCd && !/^inline(?:[\t\n\f\r ]*;|$)/i.test(trimmedCd));
  const isHtmlDoc =
    !isNullBody &&
    !preserveSandbox &&
    !isAttachment &&
    !hasUndecodedEncoding &&
    (status === 200 || (status >= 400 && status <= 599)) &&
    isInjectableHtmlContentType(contentType);
  const isNavigateHtml =
    isHtmlDoc &&
    (req.mode === 'navigate' || req.destination === 'document' || req.destination === 'iframe');
  const isWorkerScript =
    status === 200 &&
    !isNullBody &&
    !preserveSandbox &&
    !hasUndecodedEncoding &&
    isWorkerDestination &&
    isJavaScriptContentType(contentType);

  return {
    isNullBody,
    decompressGzip,
    contentType,
    contentDisposition,
    contentEncodingCount: contentEncodingValues.length,
    respSandbox,
    isAttachment,
    isNavigateHtml,
    isWorkerScript,
    willMutateBody: isNavigateHtml || isWorkerScript,
  };
}

function applyResponseCoiAndNotifyPortal(
  activeSession: TabSession,
  headers: Headers,
  req: Request,
  status: number,
  isRootNavigation: boolean,
  isWorkerDestination: boolean
): void {
  const coiMode = Boolean(activeSession.meta.portalCrossOriginIsolated);
  if (
    !coiMode &&
    isRootNavigation &&
    !(status >= 300 && status < 400) &&
    isCoopSameOrigin(headers) &&
    parseCoepPolicy(headers) !== null
  ) {
    try {
      activeSession.port?.postMessage({ type: 'PORTAL_COI_REQUIRED' });
    } catch {
      // ignore
    }
  }
  if (!coiMode) return;
  if (req.mode === 'navigate' && req.destination === 'iframe') {
    applyCoiIframeHeaders(headers);
  } else if (isWorkerDestination && parseCoepPolicy(headers) !== 'require-corp') {
    headers.set('cross-origin-embedder-policy', 'require-corp');
  }
}

async function syncResponseCookieDeltas(
  swScope: ServiceWorkerGlobalScope,
  activeSession: TabSession,
  event: FetchEvent,
  deltas: CookieDelta[],
  reqMode: string,
  status: number,
  isNavigateHtml: boolean
): Promise<void> {
  if (deltas.length === 0) return;
  activeSession.cookieMirror.applyDeltas(deltas);
  const isNavigateRedirect = reqMode === 'navigate' && isHttpRedirectStatus(status);
  const siblings = Array.from(activeSession.clientIds).filter(
    (id) => id !== event.resultingClientId
  );
  if (isNavigateHtml || isNavigateRedirect) {
    // Sync execution-ready sibling clients non-blockingly so navigation & 3xx redirects
    // NEVER deadlock waiting on the uncommitted `event.resultingClientId` or departing client.
    if (siblings.length > 0) {
      event.waitUntil(
        syncCookieDeltasToClients(
          swScope,
          '',
          siblings,
          deltas,
          event.resultingClientId
        ).catch(() => {})
      );
    }
    return;
  }
  await syncCookieDeltasToClients(
    swScope,
    event.clientId,
    siblings,
    deltas,
    event.resultingClientId
  );
}

function handleRootNavRedirect(
  registry: SessionRegistry,
  activeSession: TabSession,
  event: FetchEvent,
  req: Request,
  headers: Headers,
  swOrigin: string,
  coiMode: boolean,
  tunnelResp: TunnelResponseHead
): Response | null {
  const loc = headers.get('location') || '';
  if (!loc) return null;

  // GW-02: Intercept cross-origin 3xx redirects on root `appFrame` navigation AFTER syncing
  // Set-Cookie deltas so Portal's strict `frame-src <sandboxOrigin>` never wedges `appFrame`
  // on `chrome-error://chromewebdata/`. Subresource `fetch()` and nested iframes stay untouched.
  const interstitial = buildCrossOriginRedirectInterstitial(
    loc,
    req.url,
    req.referrer,
    swOrigin,
    activeSession.portalOrigin,
    Boolean(activeSession.meta.sameSiteMode),
    coiMode
  );
  if (interstitial) {
    tunnelResp.cancel();
    const interstitialCid = event.resultingClientId || event.clientId || '';
    if (interstitialCid) {
      registry.markInterstitialClient(activeSession.tabId, interstitialCid);
    }
    return interstitial;
  }
  // Same-origin root redirect: arm exact-path-bound fallback root expectation for engines
  // lacking `replacesClientId` in case the redirect hop rotates `resultingClientId` (A3-01).
  try {
    const resolvedLoc = new URL(loc, req.url);
    if (resolvedLoc.origin === swOrigin) {
      registry.armPostRedirectRootNav(
        activeSession.tabId,
        `${resolvedLoc.pathname}${extractRawSearch(resolvedLoc)}`
      );
    }
  } catch {
    // ignore unparseable Location
  }
  return null;
}

function propagateModuleWorkerRedirectHint(
  registry: SessionRegistry,
  activeSession: TabSession,
  req: Request,
  headers: Headers,
  swOrigin: string
): void {
  // Propagate `{ type: 'module' }` worker tagging across same-origin 3xx redirects so
  // redirected single-file ESM Workers stay tagged deterministically without syntax guessing.
  const loc = headers.get('location') || '';
  if (!loc) return;
  try {
    const resolvedLoc = new URL(loc, req.url);
    if (
      (resolvedLoc.protocol !== 'http:' && resolvedLoc.protocol !== 'https:') ||
      resolvedLoc.origin !== swOrigin ||
      resolvedLoc.username ||
      resolvedLoc.password
    ) {
      return;
    }
    const { search, hasNestedEsmMarker } = resolveEffectiveWorkerSearch(
      req,
      extractRawSearch(resolvedLoc)
    );
    if (!hasNestedEsmMarker) {
      registry.registerModuleWorkerHintForTab(
        activeSession.tabId,
        `${resolvedLoc.pathname}${search}`
      );
    }
  } catch {
    // ignore unparseable Location
  }
}

function reconcileRootNavCommitState(
  registry: SessionRegistry,
  activeSession: TabSession,
  event: FetchEvent,
  replacesClientId: string,
  status: number,
  target: string,
  meta: UpstreamResponseMeta
): void {
  // GW-14: Notify Portal when a root `appFrame` navigation triggers a browser download
  // (e.g. `-file` sharing an unrenderable `application/octet-stream` binary), so Portal can
  // display a non-blocking download-started status banner instead of a silent blank stage.
  // Also restore `rootClientId` when a root navigation yields a non-committing response
  // (`204`, `205`, or attachment/`application/octet-stream` download) so the still-mounted
  // root document preserves `isRootNavigation` on subsequent navigations.
  const primaryMime = trimAscii(meta.contentType.split(';', 1)[0]).toLowerCase();
  const isRootDownload =
    status === 200 &&
    !meta.isNullBody &&
    (meta.isAttachment || primaryMime === 'application/octet-stream');

  if (event.resultingClientId && (isRootDownload || status === 204 || status === 205)) {
    registry.restoreRootClientIfUncommitted(activeSession.tabId, event.resultingClientId);
  } else if (!(status >= 300 && status < 400) && !isRootDownload && status !== 204 && status !== 205) {
    const committedRootClientId =
      event.resultingClientId ||
      (replacesClientId && replacesClientId === activeSession.rootClientId ? replacesClientId : '');
    if (committedRootClientId) {
      registry.setRootClientSandboxState(
        activeSession.tabId,
        committedRootClientId,
        meta.respSandbox.blocksSameOriginScripts && meta.respSandbox.blocksSubframes
      );
    }
  }

  if (isRootDownload) {
    const dlName =
      extractFilenameFromContentDisposition(meta.contentDisposition) ||
      deriveDownloadBasename(target);
    try {
      activeSession.port?.postMessage({
        type: 'PORTAL_DOWNLOAD_STARTED',
        filename: dlName,
      });
    } catch {
      // ignore
    }
  }
}

async function buildFinalTunnelBodyResponse(
  swOrigin: string,
  activeSession: TabSession,
  tunnelResp: TunnelResponseHead,
  headers: Headers,
  scriptNonce: string | undefined,
  meta: UpstreamResponseMeta,
  isModuleWorker: boolean
): Promise<Response> {
  const status = tunnelResp.status;
  const statusText = standardStatusText(status);
  if (meta.isNullBody || !tunnelResp.bodyStream) {
    if (meta.isNullBody && tunnelResp.bodyStream) {
      tunnelResp.cancel();
    }
    return new Response(null, { status, statusText, headers });
  }

  let body: ReadableStream<Uint8Array> | string = tunnelResp.bodyStream;
  if (meta.decompressGzip) {
    body = pipeThroughBoundedDecompression(body, 'gzip');
  }

  if (meta.isNavigateHtml) {
    body = body.pipeThrough(
      createHtmlInjectorTransform(swOrigin, {
        hasHttpCharset: hasExplicitHttpCharset(meta.contentType),
        scriptNonce,
      })
    );
  } else if (meta.isWorkerScript) {
    const bounded = await readBoundedWorkerBody(body);
    if (bounded.kind === 'text') {
      // HTML Living Standard §10.2.5: top-level module workers fetch with `mode: 'same-origin'`
      // (indistinguishable from classic workers), while descendant module imports use `mode: 'cors'`.
      // Determine module mode strictly from deterministic signals (zero JS syntax guessing):
      //   1. `req.mode === 'cors'` (descendant ES module imports),
      //   2. `SW_REGISTER_MODULE_WORKER` hint (Window / child iframe / 3xx-redirected module workers),
      //   3. `hasNestedEsmMarker` (`__p2p_gw_esm=1` stripped strictly on `destination === 'worker'`).
      body = injectWorkerBootstrap(
        bounded.text,
        swOrigin,
        { backendOrigin: activeSession.meta.backendOrigin },
        { isModule: isModuleWorker }
      );
    } else {
      body = bounded.stream;
    }
  }

  return new Response(body, { status, statusText, headers });
}

interface BuildTunnelResponseContext {
  req: Request;
  event: FetchEvent;
  method: string;
  target: string;
  replacesClientId: string;
  credentialsOmit: boolean;
  isRootNavigation: boolean;
  isWorkerDestination: boolean;
  isModuleWorker: boolean;
  isGecko: boolean;
}

async function buildUpstreamTunnelResponse(
  swScope: ServiceWorkerGlobalScope,
  registry: SessionRegistry,
  activeSession: TabSession,
  tunnelResp: TunnelResponseHead,
  ctx: BuildTunnelResponseContext
): Promise<Response> {
  const { req, event, target, isRootNavigation, isWorkerDestination } = ctx;
  const coiMode = Boolean(activeSession.meta.portalCrossOriginIsolated);
  const coiIframeNav = coiMode && req.mode === 'navigate' && req.destination === 'iframe';
  const swOrigin = swScope.location.origin;

  try {
    const status = tunnelResp.status;
    if (status < 200 || status > 599) {
      tunnelResp.cancel();
      const errMsg = `Invalid upstream HTTP status: ${status}`;
      return req.mode === 'navigate'
        ? buildGatewayNavErrorResponse(502, errMsg, coiIframeNav, activeSession.portalOrigin, target)
        : buildGatewayErrorResponse(errMsg, 502, coiIframeNav);
    }

    const meta = inspectUpstreamResponseMeta(tunnelResp, req, ctx.method, isWorkerDestination);
    const geckoSwScriptUrl = ctx.isGecko && swOrigin ? `${swOrigin}/__p2p_gw__/sw.js` : undefined;
    const { headers, scriptNonce } = buildSafeResponseHeaders(tunnelResp.headers, {
      // Agent strips Content-Length whenever upstream sent Content-Encoding, and preserves it
      // ONLY when transparently gzipping an originally uncompressed body — keep exact plaintext
      // Content-Length unless SW itself mutates the body or legacy upstream CE was not stripped.
      stripContentLength: meta.willMutateBody || (meta.decompressGzip && meta.contentEncodingCount > 0),
      stripContentEncoding: meta.decompressGzip,
      // Preserve ETag on transparent hop-by-hop gzip decompression (matches Go http_proxy.go);
      // strip ETag ONLY when HTML or Worker JS response bodies are actually rewritten!
      stripEtag: meta.willMutateBody,
      stripXFrameOptions: req.mode === 'navigate',
      rewriteCsp: req.mode === 'navigate' || meta.isWorkerScript,
      forWorker: meta.isWorkerScript,
      frameAncestorsOrigin: req.mode === 'navigate' ? activeSession.portalOrigin : undefined,
      originAgentCluster: Boolean(activeSession.meta.sameSiteMode),
      swOrigin,
      backendOrigin: activeSession.meta.backendOrigin,
      geckoSwScriptUrl,
    });

    // Attach gateway-only transient outage marker AFTER buildSafeResponseHeaders (which strips
    // any upstream-supplied copy) so VirtualEventSource auto-reconnects on data-plane drops.
    if (tunnelResp.transientGatewayError) {
      headers.set(GATEWAY_INTERNAL_HEADERS.TUNNEL_UNAVAILABLE, '1');
    }

    applyResponseCoiAndNotifyPortal(
      activeSession,
      headers,
      req,
      status,
      isRootNavigation,
      isWorkerDestination
    );

    const deltas = ctx.credentialsOmit ? [] : tunnelResp.cookieDeltas;
    await syncResponseCookieDeltas(
      swScope,
      activeSession,
      event,
      deltas,
      req.mode,
      status,
      meta.isNavigateHtml
    );

    if (isRootNavigation && isHttpRedirectStatus(status)) {
      const interstitial = handleRootNavRedirect(
        registry,
        activeSession,
        event,
        req,
        headers,
        swOrigin,
        coiMode,
        tunnelResp
      );
      if (interstitial) return interstitial;
    }

    if (isWorkerDestination && ctx.isModuleWorker && req.mode !== 'cors' && isHttpRedirectStatus(status)) {
      propagateModuleWorkerRedirectHint(registry, activeSession, req, headers, swOrigin);
    }

    if (isRootNavigation) {
      reconcileRootNavCommitState(
        registry,
        activeSession,
        event,
        ctx.replacesClientId,
        status,
        target,
        meta
      );
    }

    return await buildFinalTunnelBodyResponse(
      swOrigin,
      activeSession,
      tunnelResp,
      headers,
      scriptNonce,
      meta,
      ctx.isModuleWorker
    );
  } catch (err) {
    tunnelResp.cancel();
    const msg = err instanceof Error ? err.message : 'Failed to build gateway response';
    return req.mode === 'navigate'
      ? buildGatewayNavErrorResponse(
          502,
          `Gateway response error: ${msg}`,
          coiIframeNav,
          activeSession.portalOrigin,
          target
        )
      : buildGatewayErrorResponse(`Gateway response error: ${msg}`, 502, coiIframeNav);
  }
}

export async function handleFetchEvent(
  swScope: ServiceWorkerGlobalScope,
  registry: SessionRegistry,
  event: FetchEvent,
  opts?: { isGecko?: boolean }
): Promise<Response> {
  const req = event.request;
  const reqUrl = new URL(req.url);

  event.waitUntil(registry.maybePruneClosedClients(swScope).catch(() => {}));

  const resolved = await resolveAuthorizedFetchSession(swScope, registry, event, reqUrl);
  if (!resolved.ok) {
    return resolved.response;
  }

  const { session, sameOriginClient, replacesClientId, reqRawSearch } = resolved;
  const { search: effectiveSearch, hasNestedEsmMarker } = resolveEffectiveWorkerSearch(
    req,
    reqRawSearch
  );
  const target = `${reqUrl.pathname}${effectiveSearch}`;
  const isRootNavigation = isRootIframeNavigation(req, session, event, replacesClientId);
  const {
    headers: reqHeaders,
    inlineMutations,
    inlineMutationSeq,
    fetchCtx,
    credentialsOmit,
    uploadProgressId,
    declaredUploadTotal,
  } = collectRequestHeaders(
    req,
    swScope.location.origin,
    [],
    sameOriginClient,
    undefined,
    isRootNavigation,
    session.meta.backendOrigin
  );

  const method = req.method.toUpperCase();
  const uploadProgressSink = uploadProgressId
    ? createUploadProgressSink(uploadProgressId, declaredUploadTotal)
    : undefined;
  const isWorkerDestination = req.destination === 'worker' || req.destination === 'sharedworker';
  const inFlightNavClientId =
    req.mode === 'navigate' && event.resultingClientId ? event.resultingClientId : '';
  if (inFlightNavClientId) {
    registry.beginInFlightNavClient(inFlightNavClientId);
  }

  try {
    const exec = await executeAuthorizedTunnelFetch({
      swScope,
      registry,
      session,
      event,
      target,
      reqHeaders,
      fetchCtx,
      sameOriginClient,
      credentialsOmit,
      inlineMutations,
      inlineMutationSeq,
      deadPortIsNavigate: req.mode === 'navigate',
      uploadProgressSink,
      onBeforeError: (sess) => {
        if (isWorkerDestination && !hasNestedEsmMarker) {
          registry.consumeModuleWorkerHint(sess.tabId, target);
        }
      },
      onTunnelError: (err, sess) => buildTunnelErrorResponse(req, err, sess, target),
    });
    if (!exec.ok) {
      return exec.response;
    }

    // Consume any pending SW_REGISTER_MODULE_WORKER hint unconditionally AFTER the tunnel RTT
    // settles (never before executeTunnelRequest, which would race with nav_patch's fire-and-forget
    // postMessage) so non-200, non-JS, null-body, oversized, sandboxed, or `mode === 'cors'` worker
    // fetches NEVER leave stale hints that poison subsequent Classic Workers at the same URL.
    const moduleWorkerHintConsumed =
      isWorkerDestination && !hasNestedEsmMarker
        ? registry.consumeModuleWorkerHint(exec.session.tabId, target)
        : false;
    const isModuleWorker = req.mode === 'cors' || moduleWorkerHintConsumed || hasNestedEsmMarker;

    return await buildUpstreamTunnelResponse(swScope, registry, exec.session, exec.response, {
      req,
      event,
      method,
      target,
      replacesClientId,
      credentialsOmit,
      isRootNavigation,
      isWorkerDestination,
      isModuleWorker,
      isGecko: opts?.isGecko ?? isGeckoSwScope(swScope),
    });
  } finally {
    if (inFlightNavClientId) {
      registry.endInFlightNavClient(inFlightNavClientId);
    }
  }
}
