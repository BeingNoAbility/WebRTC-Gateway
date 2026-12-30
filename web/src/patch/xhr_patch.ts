/**
 * Pure WebWorker-safe `XMLHttpRequest` compatibility patch (ZERO Window/DOM-only dependencies).
 * Shared single-source runtime logic for:
 * - Main-thread Window (`fetch_xhr_patch.ts` -> `patch.<hash>.js`)
 * - Classic Web Worker (`fetch_xhr_patch.ts` -> `patch.<hash>.js`)
 * - ES Module Web Worker (`worker_esm_patch.ts` -> `worker_esm_patch.<hash>.js`)
 */

import { GATEWAY_INTERNAL_HEADERS } from '../shared/http_headers';
import { rewriteBackendUrl, type UrlRewriteContext } from '../shared/url_rewrite';
import { BODY_LENGTH_HEADER, UPLOAD_PROGRESS_HEADER } from '../shared/upload_progress';
import { XhrUploadProgressTracker, computeXhrBodyByteLength } from './xhr_upload_progress';

export interface XhrPatchConfig {
  backendOrigin: string;
  currentOrigin?: string;
  portalOrigin?: string;
  nodeId?: string;
  pinnedPk?: string;
}

export interface XhrCookieBridgeState {
  getUnsyncedMutationsPayload: () => { b64: string; maxSeq: number };
  pruneUnsyncedUpTo: (maxSeq: number) => void;
}

export interface XhrPatchOptions {
  cookieState?: XhrCookieBridgeState;
  notifyPortalSwEvicted?: () => void;
  uploadTracker?: XhrUploadProgressTracker;
  blockSameOriginSyncXhr?: boolean;
}

interface XhrRequestMeta {
  sameOrigin: boolean;
  async: boolean;
  method: string;
  observed: boolean;
}

type XhrSendBody = Parameters<XMLHttpRequest['send']>[0];

function readGlobalDocumentBaseUri(): string {
  const doc = (globalThis as { document?: { baseURI?: unknown } }).document;
  return doc && typeof doc.baseURI === 'string' ? doc.baseURI : '';
}

function isWindowRuntime(): boolean {
  const g = globalThis as { window?: unknown; document?: unknown };
  return typeof g.window !== 'undefined' && typeof g.document !== 'undefined';
}

function makeXhrRewriteCtx(cfg: XhrPatchConfig): UrlRewriteContext {
  const locOrigin =
    typeof location !== 'undefined' &&
    location &&
    typeof location.origin === 'string' &&
    location.origin !== 'null'
      ? location.origin
      : '';
  const docBase = readGlobalDocumentBaseUri();
  const locHref =
    typeof location !== 'undefined' && location && typeof location.href === 'string'
      ? location.href
      : '';
  const currentOrigin = locOrigin || cfg.currentOrigin || '';
  const baseHref = docBase || locHref || (currentOrigin ? `${currentOrigin}/` : '');
  return {
    currentOrigin,
    portalOrigin: cfg.portalOrigin ?? '',
    nodeId: cfg.nodeId ?? '',
    targetOrigin: cfg.backendOrigin,
    pinnedPk: cfg.pinnedPk,
    baseHref,
  };
}

function isSameOriginHttpUrl(url: string, baseHref: string, curOrigin: string): boolean {
  if (!curOrigin) return false;
  try {
    const parsed = new URL(url, baseHref || `${curOrigin}/`);
    return (
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      parsed.origin === curOrigin
    );
  } catch {
    return false;
  }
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
  isWindow = isWindowRuntime()
): boolean {
  return Boolean(isWindow);
}

function throwMainThreadSyncXhrError(): never {
  const errMsg =
    'Synchronous XMLHttpRequest is not supported on the main thread through WebRTC Gateway.';
  if (typeof DOMException === 'function') {
    throw new DOMException(errMsg, 'NetworkError');
  }
  const err = new Error(errMsg);
  err.name = 'NetworkError';
  throw err;
}

function attachXhrCookieHeaders(
  xhr: XMLHttpRequest,
  cookieState: XhrCookieBridgeState | undefined
): { hasMuts: boolean; pendingMaxSeq: number } {
  if (!cookieState) {
    return { hasMuts: false, pendingMaxSeq: 0 };
  }
  const pending = cookieState.getUnsyncedMutationsPayload();
  const hasMuts = Boolean(pending.b64);
  if (hasMuts) {
    try {
      xhr.setRequestHeader('X-P2P-Cookie-Mutations', pending.b64);
      xhr.setRequestHeader('X-P2P-Cookie-Seq', String(pending.maxSeq));
    } catch {
      // ignore
    }
  }
  return { hasMuts, pendingMaxSeq: pending.maxSeq };
}

function attachXhrBodyLengthHeader(
  xhr: XMLHttpRequest,
  method: string,
  body: XhrSendBody,
  origSetRequestHeader: XMLHttpRequest['setRequestHeader'] | undefined
): void {
  if (method === 'GET' || method === 'HEAD') return;
  const { exactTotal } = computeXhrBodyByteLength(body);
  if (exactTotal === null) return;
  try {
    if (typeof origSetRequestHeader === 'function') {
      origSetRequestHeader.call(xhr, BODY_LENGTH_HEADER, String(exactTotal));
    } else {
      xhr.setRequestHeader(BODY_LENGTH_HEADER, String(exactTotal));
    }
  } catch {
    // ignore
  }
}

function attachXhrUploadTracking(
  xhr: XMLHttpRequest,
  body: XhrSendBody,
  isAsync: boolean,
  uploadTracker: XhrUploadProgressTracker
): boolean {
  if (!isAsync) return false;
  const uploadId = uploadTracker.track(xhr, body);
  if (!uploadId) return false;
  try {
    xhr.setRequestHeader(UPLOAD_PROGRESS_HEADER, uploadId);
    return true;
  } catch {
    uploadTracker.reset(xhr);
    return false;
  }
}

function attachXhrLoadListener(
  xhr: XMLHttpRequest,
  opts: XhrPatchOptions,
  hasMuts: boolean,
  pendingMaxSeq: number
): (() => void) | null {
  if (!opts.notifyPortalSwEvicted && !(opts.cookieState && hasMuts)) {
    return null;
  }
  // Attach eviction recovery listener unconditionally for ALL same-origin Window XHRs.
  const loadListener = () => {
    if (xhr.getResponseHeader(GATEWAY_INTERNAL_HEADERS.SW_EVICTED) === '1') {
      opts.notifyPortalSwEvicted?.();
      return;
    }
    if (
      hasMuts &&
      xhr.status !== 502 &&
      xhr.status !== 503 &&
      xhr.status !== 504 &&
      xhr.getResponseHeader(GATEWAY_INTERNAL_HEADERS.TUNNEL_UNAVAILABLE) !== '1'
    ) {
      opts.cookieState?.pruneUnsyncedUpTo(pendingMaxSeq);
    }
  };
  xhr.addEventListener('load', loadListener, { once: true });
  return loadListener;
}

/**
 * Installs generic XMLHttpRequest URL rewriting, optional cookie mutation sync / SW eviction
 * detection (Window), Fail-Closed main-thread sync XHR blocking on engines that bypass SW,
 * and W3C `xhr.upload` progress restoration (Window, Classic Workers, and ES Module Workers).
 */
export function installXhrPatch(cfg: XhrPatchConfig, opts: XhrPatchOptions = {}): void {
  if (typeof XMLHttpRequest === 'undefined' || !XMLHttpRequest.prototype) return;

  const xhrProto = XMLHttpRequest.prototype;
  const origOpen = xhrProto.open;
  const origSend = xhrProto.send;
  const origSetRequestHeader = xhrProto.setRequestHeader;
  const uploadTracker = opts.uploadTracker ?? new XhrUploadProgressTracker();
  const blockSameOriginSyncXhr = opts.blockSameOriginSyncXhr ?? isMainThreadSyncXhrSwBypass();
  let warnedSyncXhr = false;
  const xhrMeta = new WeakMap<XMLHttpRequest, XhrRequestMeta>();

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
    const ctx = makeXhrRewriteCtx(cfg);
    const rewritten = rewriteBackendUrl(String(url), ctx);
    const sameOrigin = isSameOriginHttpUrl(rewritten, ctx.baseHref || '', ctx.currentOrigin);
    const isAsync = async === undefined ? true : Boolean(async);
    const prevMeta = xhrMeta.get(this);
    const nextMeta: XhrRequestMeta = {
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

  xhrProto.send = function (this: XMLHttpRequest, body?: XhrSendBody): void {
    const meta = xhrMeta.get(this);
    if (meta) {
      meta.observed = true;
    }
    if (meta?.sameOrigin && !meta.async && blockSameOriginSyncXhr) {
      if (!warnedSyncXhr) {
        warnedSyncXhr = true;
        console.error(
          '[WebRTC Gateway] Blocked same-origin synchronous XMLHttpRequest on the main thread ' +
            '(synchronous XHR either bypasses Service Worker isolation or deadlocks the Portal tunnel on the main thread). ' +
            'Use asynchronous XHR/fetch or run synchronous XHR inside a Web Worker instead.'
        );
      }
      throwMainThreadSyncXhrError();
    }
    if (!meta?.sameOrigin || !meta.async) {
      uploadTracker.reset(this);
    }
    if (!meta?.sameOrigin) {
      return origSend.call(this, body);
    }

    const { hasMuts, pendingMaxSeq } = attachXhrCookieHeaders(this, opts.cookieState);
    attachXhrBodyLengthHeader(this, meta.method, body, origSetRequestHeader);
    const trackedUpload = attachXhrUploadTracking(this, body, meta.async, uploadTracker);
    const loadListener = attachXhrLoadListener(this, opts, hasMuts, pendingMaxSeq);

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
  };
}
