import { GATEWAY_INTERNAL_HEADERS } from '../shared/http_headers';
import { rewriteBackendUrl } from '../shared/url_rewrite';
import { BODY_LENGTH_HEADER } from '../shared/upload_progress';
import {
  MAX_BEACON_BYTES,
  computeBeaconBodyByteLength,
  createBeaconQuotaTracker,
  installBeaconPatch,
  type BeaconPatchOptions,
  type BeaconQuotaTracker,
} from './beacon_patch';
import type { CookieBridgeState } from './cookie_patch';
import { makeRewriteCtx, type RuntimePatchConfig } from './types';
import {
  buildPatchedRequestInit,
  computeExactFetchBodyLength,
  headersInitHasBodyLength,
  installWorkerFetchPatch,
  isGeckoEngine,
  isGeckoFetchKeepaliveSwBypass,
  isRequestLike,
  isSameCanonicalRequestUrl,
  rebuildPatchedRequest,
} from './worker_fetch_patch';
import {
  installXhrPatch,
  isMainThreadSyncXhrSwBypass,
  type XhrCookieBridgeState,
  type XhrPatchConfig,
  type XhrPatchOptions,
} from './xhr_patch';

export {
  MAX_BEACON_BYTES,
  buildPatchedRequestInit,
  computeBeaconBodyByteLength,
  computeExactFetchBodyLength,
  createBeaconQuotaTracker,
  headersInitHasBodyLength,
  installBeaconPatch,
  installWorkerFetchPatch,
  installXhrPatch,
  isGeckoEngine,
  isGeckoFetchKeepaliveSwBypass,
  isMainThreadSyncXhrSwBypass,
  isRequestLike,
  isSameCanonicalRequestUrl,
  rebuildPatchedRequest,
  type BeaconPatchOptions,
  type BeaconQuotaTracker,
  type XhrCookieBridgeState,
  type XhrPatchConfig,
  type XhrPatchOptions,
};

export function installWorkerFetchAndXhrPatch(cfg: RuntimePatchConfig): void {
  installWorkerFetchPatch(cfg);
  installXhrPatch(cfg, { blockSameOriginSyncXhr: false });
}

function isSameOriginWindowUrl(rewrittenUrl: string, baseHref: string): boolean {
  try {
    const parsed = new URL(rewrittenUrl, baseHref);
    return (
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      parsed.origin === location.origin
    );
  } catch {
    return false;
  }
}

function mergeWindowFetchInit(
  init: RequestInit | undefined,
  baseHeaders: HeadersInit | undefined,
  extra: Record<string, string>,
  hasExtra: boolean,
  exactBodyLen: number | null,
  stripCallerBodyLen: boolean,
  dropKeepalive: boolean
): RequestInit {
  const nextInit: RequestInit = { ...init };
  if (dropKeepalive) nextInit.keepalive = false;
  if (hasExtra || stripCallerBodyLen) {
    const headers = new Headers(baseHeaders);
    if (exactBodyLen === null) {
      headers.delete(BODY_LENGTH_HEADER);
    }
    for (const [k, v] of Object.entries(extra)) {
      headers.set(k, v);
    }
    nextInit.headers = headers;
  }
  return nextInit;
}

interface WindowFetchDispatchParams {
  origFetch: typeof window.fetch;
  input: RequestInfo | URL;
  init: RequestInit | undefined;
  isReq: boolean;
  rewrittenUrl: string;
  extra: Record<string, string>;
  hasExtra: boolean;
  exactBodyLen: number | null;
  stripCallerBodyLen: boolean;
  dropKeepalive: boolean;
  forceGeckoBodyMaterialize: boolean | undefined;
}

function dispatchPatchedWindowFetch(p: WindowFetchDispatchParams): Promise<Response> {
  const needsInitOverride = p.hasExtra || p.stripCallerBodyLen || p.dropKeepalive;
  if (!p.isReq) {
    if (!needsInitOverride) return p.origFetch(p.rewrittenUrl, p.init);
    return p.origFetch(
      p.rewrittenUrl,
      mergeWindowFetchInit(
        p.init,
        p.init?.headers,
        p.extra,
        p.hasExtra,
        p.exactBodyLen,
        p.stripCallerBodyLen,
        p.dropKeepalive
      )
    );
  }
  const reqInput = p.input as Request;
  if (isSameCanonicalRequestUrl(p.rewrittenUrl, reqInput.url, document.baseURI)) {
    if (!needsInitOverride) return p.origFetch(reqInput, p.init);
    // Pass existing Request directly with merged headers (no body/ReadableStream rebuild)
    // so Firefox (no ReadableStream request bodies) and Chrome `keepalive: true` work seamlessly.
    return p.origFetch(
      reqInput,
      mergeWindowFetchInit(
        p.init,
        p.init?.headers ?? reqInput.headers,
        p.extra,
        p.hasExtra,
        p.exactBodyLen,
        p.stripCallerBodyLen,
        p.dropKeepalive
      )
    );
  }
  const rebuilt = rebuildPatchedRequest(
    p.rewrittenUrl,
    reqInput,
    p.init,
    p.hasExtra ? p.extra : undefined,
    p.dropKeepalive,
    Request,
    p.forceGeckoBodyMaterialize
  );
  return rebuilt instanceof Promise ? rebuilt.then((req) => p.origFetch(req)) : p.origFetch(rebuilt);
}

function attachWindowFetchPostProcessing(
  promise: Promise<Response>,
  attachMuts: boolean,
  maxSeq: number,
  cookieState: CookieBridgeState,
  notifyPortalSwEvicted: () => void
): Promise<Response> {
  return promise.then((resp) => {
    if (resp.headers.get(GATEWAY_INTERNAL_HEADERS.SW_EVICTED) === '1') {
      notifyPortalSwEvicted();
    } else if (
      attachMuts &&
      resp.status !== 502 &&
      resp.status !== 503 &&
      resp.status !== 504 &&
      resp.headers.get(GATEWAY_INTERNAL_HEADERS.TUNNEL_UNAVAILABLE) !== '1'
    ) {
      cookieState.pruneUnsyncedUpTo(maxSeq);
    }
    return resp;
  });
}

export function installFetchAndXhrPatch(
  cfg: RuntimePatchConfig,
  cookieState: CookieBridgeState,
  notifyPortalSwEvicted: () => void,
  opts: {
    stripSameOriginKeepalive?: boolean;
    blockSameOriginSyncXhr?: boolean;
    forceGeckoBodyMaterialize?: boolean;
  } = {}
): void {
  const stripKeepaliveOnSameOrigin = opts.stripSameOriginKeepalive ?? isGeckoFetchKeepaliveSwBypass();
  const origFetch = window.fetch.bind(window);
  window.fetch = function (input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    try {
      const ctx = makeRewriteCtx(cfg);
      const isReq = isRequestLike(input);
      const rawUrl = isReq ? input.url : String(input);
      const rewrittenUrl = rewriteBackendUrl(rawUrl, ctx);
      const isSameOrigin = isSameOriginWindowUrl(rewrittenUrl, document.baseURI);

      const credentials = init?.credentials ?? (isReq ? input.credentials : 'same-origin');
      const pending =
        isSameOrigin && credentials !== 'omit'
          ? cookieState.getUnsyncedMutationsPayload()
          : { b64: '', maxSeq: 0, list: [] };
      const attachMuts = Boolean(pending.b64);

      const method = init?.method ?? (isReq ? input.method : 'GET');
      const exactBodyLen = isSameOrigin ? computeExactFetchBodyLength(method, init) : null;
      const extra: Record<string, string> = {};
      if (attachMuts) {
        extra[GATEWAY_INTERNAL_HEADERS.COOKIE_MUTATIONS] = pending.b64;
        extra[GATEWAY_INTERNAL_HEADERS.COOKIE_SEQ] = String(pending.maxSeq);
      }
      if (exactBodyLen !== null) {
        extra[BODY_LENGTH_HEADER] = String(exactBodyLen);
      }
      const hasExtra = attachMuts || exactBodyLen !== null;
      const stripCallerBodyLen =
        exactBodyLen === null &&
        (headersInitHasBodyLength(init?.headers) ||
          (isReq && init?.headers === undefined && input.headers.has(BODY_LENGTH_HEADER)));
      const wantsKeepalive = Boolean(init?.keepalive ?? (isReq ? input.keepalive : false));
      const dropKeepalive = isSameOrigin && stripKeepaliveOnSameOrigin && wantsKeepalive;

      const promise = dispatchPatchedWindowFetch({
        origFetch,
        input,
        init,
        isReq,
        rewrittenUrl,
        extra,
        hasExtra,
        exactBodyLen,
        stripCallerBodyLen,
        dropKeepalive,
        forceGeckoBodyMaterialize: opts.forceGeckoBodyMaterialize,
      });

      if (!isSameOrigin) return promise;
      return attachWindowFetchPostProcessing(
        promise,
        attachMuts,
        pending.maxSeq,
        cookieState,
        notifyPortalSwEvicted
      );
    } catch (err) {
      return Promise.reject(err);
    }
  };

  // Patch XMLHttpRequest (URL rewrite + sync XHR fail-closed + inline cookie mutations + upload progress + SW eviction detection).
  installXhrPatch(cfg, {
    cookieState,
    notifyPortalSwEvicted,
    blockSameOriginSyncXhr: opts.blockSameOriginSyncXhr,
  });
}
