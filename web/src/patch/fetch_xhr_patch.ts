import { GATEWAY_INTERNAL_HEADERS } from '../shared/http_headers';
import { rewriteBackendUrl } from '../shared/url_rewrite';
import { BODY_LENGTH_HEADER, UPLOAD_PROGRESS_HEADER } from '../shared/upload_progress';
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
import { XhrUploadProgressTracker, computeXhrBodyByteLength } from './xhr_upload_progress';

export {
  MAX_BEACON_BYTES,
  buildPatchedRequestInit,
  computeBeaconBodyByteLength,
  computeExactFetchBodyLength,
  createBeaconQuotaTracker,
  headersInitHasBodyLength,
  installBeaconPatch,
  installWorkerFetchPatch,
  isGeckoEngine,
  isGeckoFetchKeepaliveSwBypass,
  isRequestLike,
  isSameCanonicalRequestUrl,
  rebuildPatchedRequest,
  type BeaconPatchOptions,
  type BeaconQuotaTracker,
};

/**
 * Detects main-thread Window environments where same-origin synchronous XMLHttpRequest
 * (`open(..., false)`) MUST fail closed across all browser engines:
 * - Chromium (Blink) and Safari (WebKit) bypass Service Worker interception for sync XHR,
 *   leaking request paths, bodies, and `X-P2P-Cookie-Mutations` to the public signaling server.
 * - Firefox (Gecko) routes sync XHR through the SW, but synchronously freezes the shared
 *   top-level Portal main thread while waiting, deadlocking Portal's MessagePort handler
 *   (3s–15s freeze, timeout errors, and post-unfreeze ghost replay of mutating requests).
 * - Web Workers (`!isWindow`) run off the main thread and tunnel sync XHR cleanly -> `false`.
 */
export function isMainThreadSyncXhrSwBypass(
  _userAgent?: string,
  isWindow = typeof window !== 'undefined' && typeof document !== 'undefined'
): boolean {
  return Boolean(isWindow);
}

export interface XhrPatchOptions {
  cookieState?: CookieBridgeState;
  notifyPortalSwEvicted?: () => void;
  uploadTracker?: XhrUploadProgressTracker;
  blockSameOriginSyncXhr?: boolean;
}

/**
 * Installs generic XMLHttpRequest URL rewriting, optional cookie mutation sync / SW eviction
 * detection (Window), Fail-Closed main-thread sync XHR blocking on engines that bypass SW,
 * and W3C `xhr.upload` progress restoration (both Window & Classic Workers).
 */
export function installXhrPatch(cfg: RuntimePatchConfig, opts: XhrPatchOptions = {}): void {
  if (typeof XMLHttpRequest === 'undefined' || !XMLHttpRequest.prototype) return;

  const xhrProto = XMLHttpRequest.prototype;
  const origOpen = xhrProto.open;
  const origSend = xhrProto.send;
  const origSetRequestHeader = xhrProto.setRequestHeader;
  const uploadTracker = opts.uploadTracker ?? new XhrUploadProgressTracker();
  const blockSameOriginSyncXhr = opts.blockSameOriginSyncXhr ?? isMainThreadSyncXhrSwBypass();
  let warnedSyncXhr = false;
  const xhrMeta = new WeakMap<
    XMLHttpRequest,
    { sameOrigin: boolean; async: boolean; method: string; observed: boolean }
  >();

  if (typeof origSetRequestHeader === 'function') {
    xhrProto.setRequestHeader = function (this: XMLHttpRequest, name: string, value: string): void {
      if (typeof name === 'string' && name.toLowerCase() === BODY_LENGTH_HEADER) {
        return;
      }
      return origSetRequestHeader.call(this, name, value);
    };
  }

  xhrProto.open = function (
    this: XMLHttpRequest,
    method: string,
    url: string | URL,
    async?: boolean,
    username?: string | null,
    password?: string | null
  ): void {
    const ctx = makeRewriteCtx(cfg);
    const rewritten = rewriteBackendUrl(String(url), ctx);
    const baseHref = typeof document !== 'undefined' ? document.baseURI : location.href;
    let sameOrigin = false;
    try {
      const parsed = new URL(rewritten, baseHref);
      sameOrigin =
        (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
        parsed.origin === location.origin;
    } catch {
      sameOrigin = false;
    }
    const isAsync = async === undefined ? true : Boolean(async);
    const prevMeta = xhrMeta.get(this);
    const nextMeta = {
      sameOrigin,
      async: isAsync,
      method: String(method || 'GET').toUpperCase(),
      observed: false,
    };
    // Publish nextMeta BEFORE origOpen so synchronous readystatechange listeners (WHATWG XHR §4.5.1)
    // calling send() observe accurate metadata; roll back ONLY if origOpen throws before any send()
    // or re-entrant open() ran (preserving the Fail-Closed guard against throwing second open()).
    xhrMeta.set(this, nextMeta);
    try {
      const res = origOpen.call(this, method, rewritten, isAsync, username ?? null, password ?? null);
      if (xhrMeta.get(this) === nextMeta && !nextMeta.observed) {
        uploadTracker.reset(this);
      }
      return res;
    } catch (err) {
      if (xhrMeta.get(this) === nextMeta && !nextMeta.observed) {
        if (prevMeta !== undefined) {
          xhrMeta.set(this, prevMeta);
        } else {
          xhrMeta.delete(this);
        }
      }
      throw err;
    }
  };

  xhrProto.send = function (
    this: XMLHttpRequest,
    body?: Document | XMLHttpRequestBodyInit | null
  ): void {
    const meta = xhrMeta.get(this);
    if (meta) {
      meta.observed = true;
    }
    if (meta?.sameOrigin && !meta.async && blockSameOriginSyncXhr) {
      // Fail-Closed across all engines: main-thread sync XHR either bypasses Service Worker
      // isolation (Chromium/WebKit) or deadlocks the shared Portal main thread (Firefox/Gecko).
      if (!warnedSyncXhr) {
        warnedSyncXhr = true;
        console.error(
          '[WebRTC Gateway] Blocked same-origin synchronous XMLHttpRequest on the main thread ' +
            '(synchronous XHR either bypasses Service Worker isolation or deadlocks the Portal tunnel on the main thread). ' +
            'Use asynchronous XHR/fetch or run synchronous XHR inside a Web Worker instead.'
        );
      }
      const errMsg =
        'Synchronous XMLHttpRequest is not supported on the main thread through WebRTC Gateway.';
      if (typeof DOMException === 'function') {
        throw new DOMException(errMsg, 'NetworkError');
      }
      const err = new Error(errMsg);
      err.name = 'NetworkError';
      throw err;
    }
    if (!meta?.sameOrigin || !meta.async) {
      uploadTracker.reset(this);
    }
    if (meta?.sameOrigin) {
      let pendingMaxSeq = 0;
      let hasMuts = false;
      if (opts.cookieState) {
        const pending = opts.cookieState.getUnsyncedMutationsPayload();
        hasMuts = Boolean(pending.b64);
        pendingMaxSeq = pending.maxSeq;
        if (hasMuts) {
          try {
            this.setRequestHeader('X-P2P-Cookie-Mutations', pending.b64);
            this.setRequestHeader('X-P2P-Cookie-Seq', String(pending.maxSeq));
          } catch {
            // ignore
          }
        }
      }

      if (meta.method !== 'GET' && meta.method !== 'HEAD') {
        const { exactTotal } = computeXhrBodyByteLength(body);
        if (exactTotal !== null) {
          try {
            if (typeof origSetRequestHeader === 'function') {
              origSetRequestHeader.call(this, BODY_LENGTH_HEADER, String(exactTotal));
            } else {
              this.setRequestHeader(BODY_LENGTH_HEADER, String(exactTotal));
            }
          } catch {
            // ignore
          }
        }
      }

      let trackedUpload = false;
      if (meta.async) {
        const uploadId = uploadTracker.track(this, body);
        if (uploadId) {
          trackedUpload = true;
          try {
            this.setRequestHeader(UPLOAD_PROGRESS_HEADER, uploadId);
          } catch {
            trackedUpload = false;
            uploadTracker.reset(this);
          }
        }
      }

      let loadListener: (() => void) | null = null;
      if (opts.notifyPortalSwEvicted || (opts.cookieState && hasMuts)) {
        // Attach eviction recovery listener unconditionally for ALL same-origin Window XHRs!
        loadListener = () => {
          if (this.getResponseHeader(GATEWAY_INTERNAL_HEADERS.SW_EVICTED) === '1') {
            opts.notifyPortalSwEvicted?.();
          } else if (
            hasMuts &&
            this.status !== 502 &&
            this.status !== 503 &&
            this.status !== 504 &&
            this.getResponseHeader(GATEWAY_INTERNAL_HEADERS.TUNNEL_UNAVAILABLE) !== '1'
          ) {
            opts.cookieState?.pruneUnsyncedUpTo(pendingMaxSeq);
          }
        };
        this.addEventListener('load', loadListener, { once: true });
      }
      try {
        return origSend.call(this, body);
      } catch (err) {
        if (trackedUpload) {
          uploadTracker.reset(this);
        }
        if (loadListener) {
          try {
            this.removeEventListener('load', loadListener);
          } catch {
            // ignore
          }
        }
        throw err;
      }
    }
    return origSend.call(this, body);
  };
}

export function installWorkerFetchAndXhrPatch(cfg: RuntimePatchConfig): void {
  installWorkerFetchPatch(cfg);
  installXhrPatch(cfg, { blockSameOriginSyncXhr: false });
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
      const isSameOrigin = (() => {
        try {
          const parsed = new URL(rewrittenUrl, document.baseURI);
          return (
            (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
            parsed.origin === location.origin
          );
        } catch {
          return false;
        }
      })();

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

      let promise: Promise<Response>;
      if (!isReq) {
        if (!hasExtra && !stripCallerBodyLen && !dropKeepalive) {
          promise = origFetch(rewrittenUrl, init);
        } else {
          const nextInit: RequestInit = { ...init };
          if (dropKeepalive) nextInit.keepalive = false;
          if (hasExtra || stripCallerBodyLen) {
            const headers = new Headers(init?.headers);
            if (exactBodyLen === null) {
              headers.delete(BODY_LENGTH_HEADER);
            }
            for (const [k, v] of Object.entries(extra)) {
              headers.set(k, v);
            }
            nextInit.headers = headers;
          }
          promise = origFetch(rewrittenUrl, nextInit);
        }
      } else if (isSameCanonicalRequestUrl(rewrittenUrl, input.url, document.baseURI)) {
        if (!hasExtra && !stripCallerBodyLen && !dropKeepalive) {
          promise = origFetch(input, init);
        } else {
          // Pass existing Request directly with merged headers (no body/ReadableStream rebuild)
          // so Firefox (no ReadableStream request bodies) and Chrome `keepalive: true` work seamlessly.
          const nextInit: RequestInit = { ...init };
          if (dropKeepalive) nextInit.keepalive = false;
          if (hasExtra || stripCallerBodyLen) {
            const headers = new Headers(init?.headers ?? input.headers);
            if (exactBodyLen === null) {
              headers.delete(BODY_LENGTH_HEADER);
            }
            for (const [k, v] of Object.entries(extra)) {
              headers.set(k, v);
            }
            nextInit.headers = headers;
          }
          promise = origFetch(input, nextInit);
        }
      } else {
        const rebuilt = rebuildPatchedRequest(
          rewrittenUrl,
          input,
          init,
          hasExtra ? extra : undefined,
          dropKeepalive,
          Request,
          opts.forceGeckoBodyMaterialize
        );
        promise = rebuilt instanceof Promise ? rebuilt.then((req) => origFetch(req)) : origFetch(rebuilt);
      }

      if (!isSameOrigin) return promise;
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
          cookieState.pruneUnsyncedUpTo(pending.maxSeq);
        }
        return resp;
      });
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
