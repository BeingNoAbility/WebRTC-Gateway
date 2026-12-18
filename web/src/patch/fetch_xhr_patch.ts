import { rewriteBackendUrl } from '../shared/url_rewrite';
import { BODY_LENGTH_HEADER, UPLOAD_PROGRESS_HEADER } from '../shared/upload_progress';
import type { CookieBridgeState } from './cookie_patch';
import { makeRewriteCtx, type RuntimePatchConfig } from './types';
import { XhrUploadProgressTracker, computeXhrBodyByteLength } from './xhr_upload_progress';

export function isRequestLike(val: unknown): val is Request {
  if (!val || typeof val !== 'object') return false;
  if (typeof Request !== 'undefined' && val instanceof Request) return true;
  if (Object.prototype.toString.call(val) === '[object Request]') return true;
  const rec = val as Record<string, unknown>;
  return (
    typeof rec.url === 'string' &&
    typeof rec.method === 'string' &&
    rec.headers !== undefined &&
    typeof rec.arrayBuffer === 'function'
  );
}

/**
 * Compares a potentially relative rewritten URL against an existing Request's canonical absolute URL
 * so `fetch(new Request('/api', { method: 'POST', body }))` passes straight through without
 * needlessly cloning/reconstructing the Request body (fixes C-3b!).
 */
export function isSameCanonicalRequestUrl(
  rewrittenUrl: string,
  originalAbsUrl: string,
  baseHref: string
): boolean {
  if (rewrittenUrl === originalAbsUrl) return true;
  try {
    return new URL(rewrittenUrl, baseHref).href === originalAbsUrl;
  } catch {
    return false;
  }
}

function isReadableStreamLike(val: unknown): boolean {
  if (!val || typeof val !== 'object') return false;
  if (typeof ReadableStream !== 'undefined' && val instanceof ReadableStream) return true;
  // Cross-realm ReadableStream (e.g. from same-origin about:blank/srcdoc child iframe):
  // `instanceof ReadableStream` returns false across realms, so check WebIDL brand/methods.
  if (Object.prototype.toString.call(val) === '[object ReadableStream]') return true;
  const rec = val as Record<string, unknown>;
  return typeof rec.getReader === 'function' && typeof rec.pipeThrough === 'function';
}

/**
 * Detects the Gecko/Firefox browser engine from a User-Agent string (used to downgrade
 * same-origin `fetch(..., { keepalive: true })` which bypasses Service Worker on Gecko).
 */
export function isGeckoEngine(userAgent?: string): boolean {
  const ua =
    userAgent !== undefined
      ? userAgent
      : typeof navigator !== 'undefined' && navigator !== null && typeof navigator.userAgent === 'string'
        ? navigator.userAgent
        : '';
  return /\bGecko\/\d/i.test(ua) && !/\b(?:Chrome|Chromium|Edg|Safari|AppleWebKit)\b/i.test(ua);
}

/**
 * Detects Gecko/Firefox browsers where `fetch(..., { keepalive: true })` bypasses Service Worker
 * interception and leaks same-origin requests straight to the signaling sandbox host (405/404).
 */
export function isGeckoFetchKeepaliveSwBypass(userAgent?: string): boolean {
  return isGeckoEngine(userAgent);
}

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

export function buildPatchedRequestInit(
  input: Request,
  init: RequestInit | undefined,
  extraHeaders?: Record<string, string>,
  stripKeepalive = false
): RequestInit & { duplex?: 'half' } {
  const method = (init?.method ?? input.method).toUpperCase();
  const headers = init?.headers !== undefined ? new Headers(init.headers) : new Headers(input.headers);
  // Never forward caller-supplied internal body-length hint on unknown-size bodies.
  headers.delete(BODY_LENGTH_HEADER);
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      headers.set(k, v);
    }
  }
  const isBodylessMethod = method === 'GET' || method === 'HEAD';
  const body = isBodylessMethod
    ? undefined
    : init?.body !== undefined
      ? init.body
      : input.body;
  const reqInit: RequestInit & { duplex?: 'half' } = {
    method,
    headers,
    body,
    mode: init?.mode ?? (input.mode === 'navigate' ? 'same-origin' : input.mode),
    credentials: init?.credentials ?? input.credentials,
    cache: init?.cache ?? input.cache,
    redirect: init?.redirect ?? input.redirect,
    referrer: init?.referrer ?? input.referrer,
    referrerPolicy: init?.referrerPolicy ?? input.referrerPolicy,
    integrity: init?.integrity ?? input.integrity,
    keepalive: stripKeepalive ? false : (init?.keepalive ?? input.keepalive),
    signal: init?.signal ?? input.signal,
  };
  if (isReadableStreamLike(reqInit.body)) {
    reqInit.duplex = 'half';
    // P1-12 (G28): Fetch spec forbids combining a ReadableStream body with keepalive: true.
    reqInit.keepalive = false;
  }
  return reqInit;
}

/**
 * Rebuilds a `Request` with a rewritten URL while preserving POST/PUT/PATCH bodies on Gecko/Firefox
 * (A4-03): Gecko does not expose a `ReadableStream` on `Request.prototype.body` (`input.body` is
 * `undefined` even when a POST body is present) and does not support `ReadableStream` request bodies
 * in `new Request(url, { body })`, silently truncating bodies to 0 bytes. On Gecko, asynchronously
 * materialize any non-GET/HEAD `Request` body via `input.arrayBuffer()` before constructing the new
 * `Request` whenever `init?.body` is not explicitly provided.
 */
export function rebuildPatchedRequest(
  url: string,
  input: Request,
  init: RequestInit | undefined,
  extraHeaders?: Record<string, string>,
  stripKeepalive = false,
  RequestCtor: typeof Request = Request,
  forceGeckoBodyMaterialize?: boolean
): Request | Promise<Request> {
  const method = (init?.method ?? input.method).toUpperCase();
  const isBodylessMethod = method === 'GET' || method === 'HEAD';
  const useGeckoMaterialize = forceGeckoBodyMaterialize ?? isGeckoEngine();
  if (
    !isBodylessMethod &&
    init?.body === undefined &&
    useGeckoMaterialize &&
    typeof input.arrayBuffer === 'function'
  ) {
    return Promise.resolve(input.arrayBuffer()).then((buf) => {
      const nextInit: RequestInit = {
        ...init,
        body: buf.byteLength > 0 ? buf : null,
      };
      return new RequestCtor(
        url,
        buildPatchedRequestInit(input, nextInit, extraHeaders, stripKeepalive)
      );
    });
  }
  return new RequestCtor(url, buildPatchedRequestInit(input, init, extraHeaders, stripKeepalive));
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
          if (this.getResponseHeader('x-p2p-sw-evicted') === '1') {
            opts.notifyPortalSwEvicted?.();
          } else if (
            hasMuts &&
            this.status !== 502 &&
            this.status !== 503 &&
            this.status !== 504 &&
            this.getResponseHeader('x-p2p-tunnel-unavailable') !== '1'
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

function computeExactFetchBodyLength(
  method: string,
  init: RequestInit | undefined
): number | null {
  const upper = method.toUpperCase();
  if (upper === 'GET' || upper === 'HEAD') return null;
  if (!init || init.body === undefined || init.body === null) return null;
  if (isReadableStreamLike(init.body)) return null;
  return computeXhrBodyByteLength(init.body).exactTotal;
}

function headersInitHasBodyLength(headersInit: HeadersInit | undefined): boolean {
  if (!headersInit) return false;
  if (
    headersInit instanceof Headers ||
    (typeof headersInit === 'object' &&
      !Array.isArray(headersInit) &&
      typeof (headersInit as unknown as Headers).has === 'function' &&
      typeof (headersInit as unknown as Headers).get === 'function')
  ) {
    return (headersInit as unknown as Headers).has(BODY_LENGTH_HEADER);
  }
  if (Array.isArray(headersInit)) {
    return headersInit.some(
      (pair) => Array.isArray(pair) && String(pair[0]).toLowerCase() === BODY_LENGTH_HEADER
    );
  }
  for (const k of Object.keys(headersInit)) {
    if (k.toLowerCase() === BODY_LENGTH_HEADER) return true;
  }
  return false;
}

export function installWorkerFetchPatch(
  cfg: RuntimePatchConfig,
  opts: { stripSameOriginKeepalive?: boolean; forceGeckoBodyMaterialize?: boolean } = {}
): void {
  const stripKeepaliveOnSameOrigin = opts.stripSameOriginKeepalive ?? isGeckoFetchKeepaliveSwBypass();
  const origFetch = globalThis.fetch.bind(globalThis);
  globalThis.fetch = function (input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    try {
      const ctx = makeRewriteCtx(cfg);
      const isReq = isRequestLike(input);
      const rawUrl = isReq ? input.url : String(input);
      const nextUrl = rewriteBackendUrl(rawUrl, ctx);
      let isSameOrigin = false;
      try {
        const parsed = new URL(nextUrl, ctx.baseHref || location.href);
        isSameOrigin =
          (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
          parsed.origin === location.origin;
      } catch {
        isSameOrigin = false;
      }
      const method = init?.method ?? (isReq ? input.method : 'GET');
      const exactBodyLen = isSameOrigin ? computeExactFetchBodyLength(method, init) : null;
      const extraHeaders =
        exactBodyLen !== null ? { [BODY_LENGTH_HEADER]: String(exactBodyLen) } : undefined;
      const stripCallerBodyLen =
        exactBodyLen === null &&
        (headersInitHasBodyLength(init?.headers) ||
          (isReq && init?.headers === undefined && input.headers.has(BODY_LENGTH_HEADER)));
      const wantsKeepalive = Boolean(init?.keepalive ?? (isReq ? input.keepalive : false));
      const dropKeepalive = isSameOrigin && stripKeepaliveOnSameOrigin && wantsKeepalive;

      if (!isReq) {
        if (!extraHeaders && !stripCallerBodyLen && !dropKeepalive) {
          return origFetch(nextUrl, init);
        }
        const nextInit: RequestInit = { ...init };
        if (dropKeepalive) nextInit.keepalive = false;
        if (extraHeaders || stripCallerBodyLen) {
          const headers = new Headers(init?.headers);
          if (extraHeaders) {
            headers.set(BODY_LENGTH_HEADER, extraHeaders[BODY_LENGTH_HEADER]);
          } else {
            headers.delete(BODY_LENGTH_HEADER);
          }
          nextInit.headers = headers;
        }
        return origFetch(nextUrl, nextInit);
      }
      if (isSameCanonicalRequestUrl(nextUrl, input.url, ctx.baseHref || location.href)) {
        if (!extraHeaders && !stripCallerBodyLen && !dropKeepalive) {
          return origFetch(input, init);
        }
        const nextInit: RequestInit = { ...init };
        if (dropKeepalive) nextInit.keepalive = false;
        if (extraHeaders || stripCallerBodyLen) {
          const headers = new Headers(init?.headers ?? input.headers);
          if (extraHeaders) {
            headers.set(BODY_LENGTH_HEADER, extraHeaders[BODY_LENGTH_HEADER]);
          } else {
            headers.delete(BODY_LENGTH_HEADER);
          }
          nextInit.headers = headers;
        }
        return origFetch(input, nextInit);
      }
      const rebuilt = rebuildPatchedRequest(
        nextUrl,
        input,
        init,
        extraHeaders,
        dropKeepalive,
        Request,
        opts.forceGeckoBodyMaterialize
      );
      return rebuilt instanceof Promise ? rebuilt.then((req) => origFetch(req)) : origFetch(rebuilt);
    } catch (err) {
      return Promise.reject(err);
    }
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
        extra['x-p2p-cookie-mutations'] = pending.b64;
        extra['x-p2p-cookie-seq'] = String(pending.maxSeq);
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
        if (resp.headers.get('x-p2p-sw-evicted') === '1') {
          notifyPortalSwEvicted();
        } else if (
          attachMuts &&
          resp.status !== 502 &&
          resp.status !== 503 &&
          resp.status !== 504 &&
          resp.headers.get('x-p2p-tunnel-unavailable') !== '1'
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
