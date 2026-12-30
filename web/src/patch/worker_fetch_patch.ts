/**
 * Pure WebWorker-safe `fetch()` compatibility patch (ZERO `window`/`document` DOM types).
 * Shared single-source runtime logic for:
 * - Main-thread `installFetchAndXhrPatch` (`fetch_xhr_patch.ts`)
 * - Classic Worker `installWorkerFetchAndXhrPatch` (`patch.<hash>.js`)
 * - ES Module Worker static-import bundle (`worker_esm_patch.<hash>.js`)
 */

import {
  extractRawSearch,
  hasUrlCredentials,
  rewriteBackendUrl,
  type UrlRewriteContext,
} from '../shared/url_rewrite';
import { BODY_LENGTH_HEADER } from '../shared/upload_progress';

export interface WorkerFetchPatchConfig {
  backendOrigin: string;
  currentOrigin?: string;
}

const textEncoder = new TextEncoder();

function utf8ByteLen(s: string): number {
  if (s.length === 0) return 0;
  return typeof Blob === 'function' ? new Blob([s]).size : textEncoder.encode(s).byteLength;
}

function makeWorkerRewriteCtx(cfg: WorkerFetchPatchConfig): UrlRewriteContext {
  const locOrigin =
    typeof location !== 'undefined' &&
    location &&
    typeof location.origin === 'string' &&
    location.origin !== 'null'
      ? location.origin
      : '';
  const locHref =
    typeof location !== 'undefined' && location && typeof location.href === 'string'
      ? location.href
      : '';
  const currentOrigin = locOrigin || cfg.currentOrigin || '';
  const baseHref = locHref || (currentOrigin ? `${currentOrigin}/` : '');
  return {
    currentOrigin,
    portalOrigin: '',
    nodeId: '',
    targetOrigin: cfg.backendOrigin,
    baseHref,
  };
}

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

export function computeExactFetchBodyLength(
  method: string,
  init: RequestInit | undefined
): number | null {
  const upper = method.toUpperCase();
  if (upper === 'GET' || upper === 'HEAD') return null;
  if (!init || init.body === undefined || init.body === null) return null;
  const body = init.body;
  if (isReadableStreamLike(body)) return null;
  if (typeof body === 'string') {
    return body.length === 0 ? 0 : utf8ByteLen(body);
  }
  if (ArrayBuffer.isView(body)) {
    return body.byteLength;
  }
  const tag = typeof body === 'object' ? Object.prototype.toString.call(body) : '';
  if (
    (typeof Blob !== 'undefined' && body instanceof Blob) ||
    ((tag === '[object Blob]' || tag === '[object File]') &&
      typeof (body as { size?: unknown }).size === 'number')
  ) {
    return (body as { size: number }).size;
  }
  if (
    body instanceof ArrayBuffer ||
    (tag === '[object ArrayBuffer]' &&
      typeof (body as { byteLength?: unknown }).byteLength === 'number')
  ) {
    return (body as { byteLength: number }).byteLength;
  }
  if (
    (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) ||
    (tag === '[object URLSearchParams]' &&
      typeof (body as { toString?: unknown }).toString === 'function')
  ) {
    const s = (body as URLSearchParams).toString();
    return s.length === 0 ? 0 : utf8ByteLen(s);
  }
  return null;
}

export function headersInitHasBodyLength(headersInit: HeadersInit | undefined): boolean {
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

/**
 * Appends `__p2p_gw_esm=1` strictly before `#hash` on same-origin HTTP(S) URLs for nested
 * `{ type: 'module' }` Workers spawned inside another Worker (where `navigator.serviceWorker`
 * does not exist). Preserves raw query encoding (including base queries on `""` / `"#hash"`
 * self-spawns) and never mutates cross-origin, credentialed, `blob:`, `data:`, or `/__p2p_gw__/` URLs.
 */
export function appendNestedModuleWorkerMarker(
  rawUrl: string,
  baseHref: string,
  currentOrigin: string
): string {
  if (!currentOrigin) return rawUrl;
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed, baseHref || `${currentOrigin}/`);
  } catch {
    return rawUrl;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return rawUrl;
  if (parsed.origin !== currentOrigin || parsed.username || parsed.password) return rawUrl;
  if (parsed.pathname.startsWith('/__p2p_gw__/')) return rawUrl;
  // Empty (`""`) and hash-only (`"#sub"`) references inherit the base URL's path & query string;
  // materialize from `parsed` so appending `__p2p_gw_esm=1` never drops base query params or skips `""`.
  let baseTarget = trimmed;
  if (!baseTarget || baseTarget.startsWith('#')) {
    const rel = `${parsed.pathname}${extractRawSearch(parsed)}${parsed.hash}`;
    baseTarget = rel.startsWith('//') ? `${parsed.origin}${rel}` : rel;
  }
  const hashIdx = baseTarget.indexOf('#');
  const beforeHash = hashIdx >= 0 ? baseTarget.slice(0, hashIdx) : baseTarget;
  const hashPart = hashIdx >= 0 ? baseTarget.slice(hashIdx) : '';
  const qIdx = beforeHash.indexOf('?');
  if (qIdx >= 0 && beforeHash.slice(qIdx + 1).split('&').includes('__p2p_gw_esm=1')) {
    return baseTarget;
  }
  const sep = qIdx === -1 ? '?' : beforeHash.endsWith('?') || beforeHash.endsWith('&') ? '' : '&';
  return `${beforeHash}${sep}__p2p_gw_esm=1${hashPart}`;
}

/**
 * Strips any `__p2p_gw_esm=1` marker inherited from a nested ESM Worker's own `location.href`
 * when spawning a nested Classic Worker (`type !== 'module'`) via `""`, `"#hash"`, or `location.href`,
 * preventing the SW from injecting ESM `import` into a Classic Worker (`SyntaxError`).
 */
function stripInheritedNestedEsmMarker(
  rawUrl: string,
  baseHref: string,
  currentOrigin: string
): string {
  if (!currentOrigin) return rawUrl;
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed, baseHref || `${currentOrigin}/`);
  } catch {
    return rawUrl;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return rawUrl;
  if (parsed.origin !== currentOrigin || parsed.username || parsed.password) return rawUrl;
  const rawSearch = extractRawSearch(parsed);
  if (!rawSearch || !rawSearch.includes('__p2p_gw_esm=')) return rawUrl;
  const parts = rawSearch.slice(1).split('&');
  const kept = parts.filter((p) => p !== '__p2p_gw_esm=1');
  if (kept.length === parts.length) return rawUrl;
  const cleanSearch = kept.length > 0 ? `?${kept.join('&')}` : '';
  const rel = `${parsed.pathname}${cleanSearch}${parsed.hash}`;
  const isNonHttpBase = !baseHref.startsWith('http://') && !baseHref.startsWith('https://');
  return isNonHttpBase || rel.startsWith('//') ? `${parsed.origin}${rel}` : rel;
}

function isSameOriginWorkerUrl(nextUrl: string, baseHref: string, curOrigin: string): boolean {
  if (!curOrigin) return false;
  try {
    const parsed = new URL(nextUrl, baseHref);
    return (
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      parsed.origin === curOrigin
    );
  } catch {
    return false;
  }
}

function mergeWorkerFetchInit(
  init: RequestInit | undefined,
  baseHeaders: HeadersInit | undefined,
  extraHeaders: Record<string, string> | undefined,
  stripCallerBodyLen: boolean,
  dropKeepalive: boolean
): RequestInit {
  const nextInit: RequestInit = { ...init };
  if (dropKeepalive) nextInit.keepalive = false;
  if (extraHeaders || stripCallerBodyLen) {
    const headers = new Headers(baseHeaders);
    if (extraHeaders) {
      headers.set(BODY_LENGTH_HEADER, extraHeaders[BODY_LENGTH_HEADER]);
    } else {
      headers.delete(BODY_LENGTH_HEADER);
    }
    nextInit.headers = headers;
  }
  return nextInit;
}

function dispatchPatchedWorkerFetch(
  origFetch: typeof globalThis.fetch,
  input: RequestInfo | URL,
  init: RequestInit | undefined,
  isReq: boolean,
  nextUrl: string,
  baseHref: string,
  extraHeaders: Record<string, string> | undefined,
  stripCallerBodyLen: boolean,
  dropKeepalive: boolean,
  forceGeckoBodyMaterialize: boolean | undefined
): Promise<Response> {
  const needsInitOverride = Boolean(extraHeaders || stripCallerBodyLen || dropKeepalive);
  if (!isReq) {
    if (!needsInitOverride) return origFetch(nextUrl, init);
    return origFetch(
      nextUrl,
      mergeWorkerFetchInit(init, init?.headers, extraHeaders, stripCallerBodyLen, dropKeepalive)
    );
  }
  const reqInput = input as Request;
  if (isSameCanonicalRequestUrl(nextUrl, reqInput.url, baseHref)) {
    if (!needsInitOverride) return origFetch(reqInput, init);
    return origFetch(
      reqInput,
      mergeWorkerFetchInit(
        init,
        init?.headers ?? reqInput.headers,
        extraHeaders,
        stripCallerBodyLen,
        dropKeepalive
      )
    );
  }
  const rebuilt = rebuildPatchedRequest(
    nextUrl,
    reqInput,
    init,
    extraHeaders,
    dropKeepalive,
    Request,
    forceGeckoBodyMaterialize
  );
  return rebuilt instanceof Promise ? rebuilt.then((req) => origFetch(req)) : origFetch(rebuilt);
}

function installNestedWorkerCtorPatch(cfg: WorkerFetchPatchConfig): void {
  // Wrap nested `new Worker(url, opts)` inside Worker scopes (where `navigator.serviceWorker`
  // does not exist): rewrite `backendOrigin`, tag same-origin `{ type: 'module' }` spawns with
  // `__p2p_gw_esm=1` strictly before `#hash` (stripped by SW strictly on `destination === 'worker'`),
  // and strip any inherited `__p2p_gw_esm=1` when spawning a nested Classic Worker.
  if (typeof globalThis.Worker !== 'function') return;
  const OrigWorker = globalThis.Worker;
  const PatchedWorker = function (
    this: unknown,
    scriptURL: string | URL,
    workerOpts?: WorkerOptions
  ): Worker {
    if (!new.target) {
      throw new TypeError(
        "Failed to construct 'Worker': Please use the 'new' operator, this DOM object constructor cannot be called as a function."
      );
    }
    if (arguments.length === 0) {
      return Reflect.construct(OrigWorker, [], new.target) as Worker;
    }
    const raw = String(scriptURL);
    const ctx = makeWorkerRewriteCtx(cfg);
    const effectiveBase = ctx.baseHref || (ctx.currentOrigin ? `${ctx.currentOrigin}/` : '');
    const hasCredentials = hasUrlCredentials(raw, effectiveBase);
    let finalUrl = raw;
    if (!hasCredentials) {
      finalUrl = rewriteBackendUrl(raw, ctx);
      if (workerOpts && typeof workerOpts === 'object' && workerOpts.type === 'module') {
        finalUrl = appendNestedModuleWorkerMarker(finalUrl, effectiveBase, ctx.currentOrigin);
      } else {
        finalUrl = stripInheritedNestedEsmMarker(finalUrl, effectiveBase, ctx.currentOrigin);
      }
    }
    const nextArg = finalUrl !== raw ? finalUrl : scriptURL;
    return Reflect.construct(
      OrigWorker,
      arguments.length < 2 ? [nextArg] : [nextArg, workerOpts],
      new.target
    ) as Worker;
  } as unknown as typeof Worker;
  PatchedWorker.prototype = OrigWorker.prototype;
  try {
    Object.setPrototypeOf(PatchedWorker, OrigWorker);
  } catch {
    // ignore
  }
  try {
    Object.defineProperty(globalThis, 'Worker', {
      configurable: true,
      writable: true,
      value: PatchedWorker,
    });
  } catch {
    try {
      globalThis.Worker = PatchedWorker;
    } catch {
      // ignore
    }
  }
}

export function installWorkerFetchPatch(
  cfg: WorkerFetchPatchConfig,
  opts: { stripSameOriginKeepalive?: boolean; forceGeckoBodyMaterialize?: boolean } = {}
): void {
  const stripKeepaliveOnSameOrigin = opts.stripSameOriginKeepalive ?? isGeckoFetchKeepaliveSwBypass();
  const origFetch = globalThis.fetch.bind(globalThis);
  globalThis.fetch = function (input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
    try {
      const ctx = makeWorkerRewriteCtx(cfg);
      const isReq = isRequestLike(input);
      const rawUrl = isReq ? input.url : String(input);
      const nextUrl = rewriteBackendUrl(rawUrl, ctx);
      const curOrigin = ctx.currentOrigin;
      const baseHref = ctx.baseHref || (curOrigin ? `${curOrigin}/` : '');
      const isSameOrigin = isSameOriginWorkerUrl(nextUrl, baseHref, curOrigin);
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

      return dispatchPatchedWorkerFetch(
        origFetch,
        input,
        init,
        isReq,
        nextUrl,
        baseHref,
        extraHeaders,
        stripCallerBodyLen,
        dropKeepalive,
        opts.forceGeckoBodyMaterialize
      );
    } catch (err) {
      return Promise.reject(err);
    }
  };

  installNestedWorkerCtorPatch(cfg);
}
