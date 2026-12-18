/**
 * Generic `<object data>` & `<embed src>` Compatibility Patch (3-Engine Universal)
 * - Pure compatibility layer paired with SW's browser-native Zero-Leak `CSP: object-src blob: data:`
 *   intersection policy (never a security boundary; never rewrites static HTML bodies).
 * - Across Chromium (Blink), Safari (WebKit), and Firefox (Gecko), `<object>`/`<embed>` network
 *   fetches bypass Service Workers per W3C SW spec. CSP blocks those raw HTTP(S) fetches at 0 bytes,
 *   while this patch transparently fetches same-origin and `backendOrigin` resources via the
 *   SW-controlled `fetch()` pipeline into bounded `blob:` URLs (<= 32 MiB per object, <= 128 MiB
 *   total live blobs) and revokes them on replacement, DOM removal, CSP denial, or non-persisted `pagehide`.
 */

import {
  ASCII_WS_SPLIT_RE,
  parseEffectiveMime,
  splitHeaderOutsideQuotes,
  toAsciiLower,
  trimAscii,
} from '../shared/http_headers';
import { extractRawSearch, isNonHttpScheme, rewriteBackendUrl } from '../shared/url_rewrite';
import { makeRewriteCtx, type RuntimePatchConfig } from './types';

export const MAX_OBJECT_EMBED_BYTES = 32 * 1024 * 1024; // 32 MiB hard cap per <object>/<embed>
export const MAX_TOTAL_OBJECT_EMBED_BYTES = 128 * 1024 * 1024; // 128 MiB total live blob cap

export interface ObjectEmbedPatchOptions {
  fetchImpl?: typeof fetch;
  createObjectURL?: (blob: Blob) => string;
  revokeObjectURL?: (url: string) => void;
  maxBytes?: number;
  maxTotalBytes?: number;
  /** Override Blink parser-inserted `<object>` fallback-latching clone workaround (auto-detected by UA). */
  needsParserFallbackClone?: boolean;
}

export interface ObjectEmbedPatchHandle {
  scan: (root?: ParentNode | null) => void;
  cleanupAll: () => void;
  getActiveBlobCount: () => number;
  getLiveBlobBytes: () => number;
}

/**
 * Detects whether the current engine requires the one-time `cloneNode`/`replaceChild` workaround
 * for parser-inserted `<object>` elements blocked by CSP (Blink latches `use_fallback_content_`
 * permanently on the original C++ element, whereas Gecko and WebKit render in-place cleanly).
 */
export function needsBlinkObjectFallbackClone(userAgent?: string): boolean {
  const ua =
    userAgent !== undefined
      ? userAgent
      : typeof navigator !== 'undefined' && navigator !== null && typeof navigator.userAgent === 'string'
        ? navigator.userAgent
        : '';
  if (!ua) return true;
  // Gecko (Firefox) and non-Blink WebKit (Safari / WebKitGTK / iOS) update parser-inserted
  // `<object data="blob:...">` in-place without losing DOM identity or `load` listeners.
  const isBlink = /\b(?:HeadlessChrome|Chrome|Chromium|Edg|OPR)\//i.test(ua);
  if (isBlink) return true;
  const isGecko = /\bGecko\/\d/i.test(ua);
  const isWebKit = /\bAppleWebKit\//i.test(ua);
  return !(isGecko || isWebKit);
}

/**
 * Reports whether an `object-src` `SecurityPolicyViolationEvent` proves an upstream CSP forbids
 * `blob:` object loads (e.g. `object-src 'none'` or `default-src 'none'`), as opposed to the
 * gateway's own `object-src blob: data:` Zero-Leak intersection policy.
 */
export function cspPolicyBlocksObjectBlob(originalPolicy: string, blockedURI: string): boolean {
  const uri = trimAscii(blockedURI || '').toLowerCase();
  if (uri === 'blob' || uri.startsWith('blob:')) {
    return true;
  }
  const policy = trimAscii(originalPolicy || '');
  if (!policy) return false;
  let objectTokens: string[] | null = null;
  let defaultTokens: string[] | null = null;
  const seen = new Set<string>();
  for (const rawDir of policy.split(';')) {
    const trimmed = trimAscii(rawDir);
    if (!trimmed) continue;
    const parts = trimmed.split(ASCII_WS_SPLIT_RE);
    const name = toAsciiLower(parts[0]);
    if (seen.has(name)) continue;
    seen.add(name);
    if (name === 'object-src') {
      objectTokens = parts.slice(1).map(toAsciiLower);
    } else if (name === 'default-src') {
      defaultTokens = parts.slice(1).map(toAsciiLower);
    }
  }
  const effective = objectTokens ?? defaultTokens;
  if (!effective) return false;
  return !effective.includes('blob:');
}

/**
 * Resolves a raw `<object data>` or `<embed src>` attribute value to a canonical same-origin
 * HTTP(S) URL eligible for SW-backed Blob loading. Returns `null` for empty strings, fragments,
 * `blob:`, `data:`, non-HTTP(S) schemes, gateway internal paths, or cross-origin URLs.
 */
export function resolveObjectEmbedUrl(
  rawUrl: string | null | undefined,
  cfg: RuntimePatchConfig,
  baseHref?: string
): string | null {
  if (!rawUrl) return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.startsWith('#') || isNonHttpScheme(trimmed)) return null;
  const ctx = makeRewriteCtx(cfg);
  if (baseHref) {
    ctx.baseHref = baseHref;
  }
  const rewritten = rewriteBackendUrl(trimmed, ctx);
  const effectiveBase = baseHref ?? ctx.baseHref ?? (typeof location !== 'undefined' ? location.href : '');
  const curOrigin = ctx.currentOrigin;
  if (!curOrigin || curOrigin === 'null') return null;
  try {
    const parsed = new URL(rewritten, effectiveBase);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (parsed.origin !== curOrigin) return null;
    if (parsed.pathname === '/__p2p_gw__' || parsed.pathname.startsWith('/__p2p_gw__/')) return null;
    return `${parsed.origin}${parsed.pathname}${extractRawSearch(parsed)}${parsed.hash}`;
  } catch {
    return null;
  }
}

// Explicit Fail-Closed allowlist of non-scriptable MIME types safe to materialize without
// carrying over response-level CSP restrictions. Never use an `image/*` wildcard (blocks
// `image/svg`, `image/svg-xml`, etc.); all other types (including `text/xsl`, `multipart/*`,
// `message/rfc822`, `unknown/unknown`, `*/*`, `*+xml`, `text/html`, and empty/malformed types)
// are treated as active documents.
const SAFE_NON_ACTIVE_EXACT_MIMES = new Set([
  'application/pdf',
  'text/plain',
  'application/octet-stream',
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/webp',
  'image/avif',
  'image/bmp',
  'image/x-icon',
  'image/vnd.microsoft.icon',
  'image/apng',
  'image/tiff',
]);

/**
 * Reports whether a MIME type is treated as an active/sniffable document (Fail-Closed):
 * returns `false` ONLY for explicitly safe non-scriptable MIME types (`application/pdf`,
 * `text/plain`, `application/octet-stream`, explicit raster images, and non-`+xml`
 * `audio`, `video`, and `font` subtypes). Everything else (including empty/malformed types,
 * `text/xsl`, `multipart`, `message/rfc822`, `unknown/unknown`, wildcard MIME types,
 * `+xml` subtypes, and `text/html`) returns `true`.
 */
export function isActiveDocumentMime(mime: string | null | undefined): boolean {
  const parsed = parseEffectiveMime(mime);
  if (!parsed.valid) return true;
  const essence = parsed.essence;
  if (SAFE_NON_ACTIVE_EXACT_MIMES.has(essence)) {
    return false;
  }
  if (
    !essence.endsWith('+xml') &&
    !essence.endsWith('/*') &&
    (essence.startsWith('audio/') ||
      essence.startsWith('video/') ||
      essence.startsWith('font/'))
  ) {
    return false;
  }
  return true;
}

/**
 * Checks whether `Content-Disposition` disallows inline rendering under RFC 6266 §4.2:
 * empty header is allowed; otherwise every comma-separated header value (outside quotes)
 * must explicitly have disposition-type `inline`, and unbalanced quotes fail closed.
 */
function isDisallowedContentDisposition(rawValue: string | null | undefined): boolean {
  if (!rawValue) return false;
  const trimmed = trimAscii(rawValue);
  if (!trimmed) return false;
  const split = splitHeaderOutsideQuotes(trimmed);
  if (!split.balanced) return true;
  for (const part of split.parts) {
    const seg = trimAscii(part);
    if (!/^inline(?:[\t\n\f\r ]*;|$)/i.test(seg)) {
      return true;
    }
  }
  return false;
}

/**
 * Checks whether `X-Content-Type-Options` includes the `nosniff` token (comma/case-insensitive).
 */
export function hasNosniffHeader(rawValue: string | null | undefined): boolean {
  if (!rawValue) return false;
  return rawValue.split(',').some((tok) => trimAscii(tok.split(';', 1)[0]).toLowerCase() === 'nosniff');
}

const NON_RESTRICTIVE_OBJECT_CSP_DIRECTIVES = new Set([
  'upgrade-insecure-requests',
  'block-all-mixed-content',
  'report-uri',
  'report-to',
]);

function frameAncestorsPermitsSameOrigin(
  tokens: string[],
  pageScheme?: string,
  pageOrigin?: string
): boolean {
  if (tokens.length === 0) return false;
  if (tokens.includes("'none'")) return false;
  const normOrigin = toAsciiLower((pageOrigin || '').replace(/\/+$/, ''));
  const normScheme = toAsciiLower(pageScheme || '');
  for (const tok of tokens) {
    if (tok === "'self'" || tok === '*') return true;
    if (normScheme && (tok === normScheme || (normScheme === 'https:' && tok === 'http:'))) {
      return true;
    }
    if (normOrigin && tok.replace(/\/+$/, '') === normOrigin) {
      return true;
    }
  }
  return false;
}

/**
 * Evaluates ONLY `frame-ancestors` directives across all comma-separated CSP policies
 * (W3C CSP3 §2.2.1 first-directive-wins) so non-active `<object>`/`<embed>` payloads
 * (e.g. `application/pdf`) carrying `frame-ancestors 'none'` fail closed just like
 * `X-Frame-Options: DENY`, while still permitting `default-src 'none'` / `sandbox` (A3-03).
 */
export function cspRestrictsFrameAncestors(
  rawCsp: string | null | undefined,
  pageScheme?: string,
  pageOrigin?: string
): boolean {
  const value = trimAscii(rawCsp || '');
  if (!value) return false;
  for (const rawPolicy of value.split(',')) {
    const seen = new Set<string>();
    for (const rawDir of rawPolicy.split(';')) {
      const trimmed = trimAscii(rawDir);
      if (!trimmed) continue;
      const parts = trimmed.split(ASCII_WS_SPLIT_RE);
      const name = toAsciiLower(parts[0]);
      if (seen.has(name)) continue;
      seen.add(name);
      if (name === 'frame-ancestors') {
        const tokens = parts.slice(1).map(toAsciiLower);
        if (!frameAncestorsPermitsSameOrigin(tokens, pageScheme, pageOrigin)) {
          return true;
        }
      }
    }
  }
  return false;
}

/**
 * Pure Fail-Closed CSP gate for active-document `<object>`/`<embed>` responses materialized as
 * same-origin `blob:` URLs (which drop HTTP response-header CSPs). Evaluates all comma-separated
 * policies under W3C CSP3 §2.2.1 first-directive-wins semantics (ASCII whitespace tokenization)
 * and rejects (`true`) whenever ANY directive lies outside the explicit non-restrictive /
 * gateway-only allowlist (same-origin-permitting `frame-ancestors`, `upgrade-insecure-requests`,
 * `block-all-mixed-content`, `report-uri`, `report-to`, and exact gateway-injected
 * `object-src blob: data:`).
 */
export function cspRestrictsActiveObjectBlob(
  rawCsp: string | null | undefined,
  pageScheme?: string,
  pageOrigin?: string
): boolean {
  const value = trimAscii(rawCsp || '');
  if (!value) return false;
  for (const rawPolicy of value.split(',')) {
    const seen = new Set<string>();
    for (const rawDir of rawPolicy.split(';')) {
      const trimmed = trimAscii(rawDir);
      if (!trimmed) continue;
      const parts = trimmed.split(ASCII_WS_SPLIT_RE);
      const name = toAsciiLower(parts[0]);
      // W3C CSP3 §2.2.1: duplicate directive names within a single policy are ignored (first wins).
      if (seen.has(name)) continue;
      seen.add(name);
      if (NON_RESTRICTIVE_OBJECT_CSP_DIRECTIVES.has(name)) {
        continue;
      }
      if (name === 'frame-ancestors') {
        const tokens = parts.slice(1).map(toAsciiLower);
        if (frameAncestorsPermitsSameOrigin(tokens, pageScheme, pageOrigin)) {
          continue;
        }
        return true;
      }
      if (name === 'object-src') {
        const tokens = parts.slice(1).map(toAsciiLower);
        if (tokens.length === 2 && tokens[0] === 'blob:' && tokens[1] === 'data:') {
          continue;
        }
      }
      return true;
    }
  }
  return false;
}

export type ObjectEmbedResponseValidation =
  | { ok: true; effectiveMime: string }
  | { ok: false };

function isDisallowedXFrameOptions(rawValue: string | null | undefined): boolean {
  if (!rawValue) return false;
  const trimmed = trimAscii(rawValue);
  if (!trimmed) return false;
  const parts = trimmed.split(',');
  for (let i = 0; i < parts.length; i++) {
    const tok = toAsciiLower(trimAscii(parts[i]));
    if (!tok || tok !== 'sameorigin') {
      return true;
    }
  }
  return false;
}

/**
 * Fail-Closed validation before materializing a fetched response into a same-origin `blob:` URL
 * for `<object>`/`<embed>`, preventing SOP, `attachment`, `X-Frame-Options`, `nosniff`, empty
 * MIME sniffing, active-document (`text/html`, XML, etc.) execution, and response-CSP laundering.
 *
 * Strict allowlist (A3-03): allows ONLY explicitly non-active MIME types (`!isActiveDocumentMime`)
 * OR exact response `image/svg+xml` (subject to CSP & X-Frame-Options checks; note that an
 * upstream-supplied SVG with embedded scripts renders under the same-origin `blob:` document as
 * an explicit, known boundary since SVG `<object>` is used for interactive vector diagrams).
 */
export function validateObjectEmbedResponse(
  resp: Response,
  curOrigin: string,
  fallbackType: string
): ObjectEmbedResponseValidation {
  // Defense-in-depth final response type & URL check (pairs with `mode: 'same-origin'`).
  const respType = resp.type === undefined ? '' : resp.type;
  if (respType !== '' && respType !== 'basic' && respType !== 'default') {
    return { ok: false };
  }
  if (resp.url) {
    if (!curOrigin || curOrigin === 'null') {
      return { ok: false };
    }
    let parsed: URL;
    try {
      parsed = new URL(resp.url);
    } catch {
      return { ok: false };
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false };
    }
    if (parsed.origin !== curOrigin) {
      return { ok: false };
    }
    if (parsed.pathname === '/__p2p_gw__' || parsed.pathname.startsWith('/__p2p_gw__/')) {
      return { ok: false };
    }
  }

  const headers = resp.headers;
  if (isDisallowedContentDisposition(headers?.get('content-disposition'))) {
    return { ok: false };
  }
  if (isDisallowedXFrameOptions(headers?.get('x-frame-options'))) {
    return { ok: false };
  }

  const respMime = parseEffectiveMime(headers?.get('content-type'));
  if (!respMime.balanced) {
    return { ok: false };
  }
  const hasNosniff = hasNosniffHeader(headers?.get('x-content-type-options'));
  if (!respMime.valid && hasNosniff) {
    return { ok: false };
  }

  const fallbackMime = parseEffectiveMime(fallbackType);
  const effectiveMime = respMime.valid
    ? respMime.normalized
    : fallbackMime.valid && !isActiveDocumentMime(fallbackMime.normalized)
      ? fallbackMime.normalized
      : '';

  // Reject empty/missing MIME sniffing Fail-Closed.
  if (!effectiveMime) {
    return { ok: false };
  }

  const pageScheme = curOrigin.startsWith('https://')
    ? 'https:'
    : curOrigin.startsWith('http://')
      ? 'http:'
      : '';
  // Enforce upstream `CSP: frame-ancestors` on ALL responses (including PDF/image/media)
  // so `frame-ancestors 'none'` is never laundered via `blob:` (A3-03).
  if (cspRestrictsFrameAncestors(headers?.get('content-security-policy'), pageScheme, curOrigin)) {
    return { ok: false };
  }

  const isActive = isActiveDocumentMime(effectiveMime);
  if (isActive) {
    // Strict allowlist: among active document MIMEs, permit ONLY exact response `image/svg+xml`.
    if (!respMime.valid || respMime.essence !== 'image/svg+xml') {
      return { ok: false };
    }
    if (cspRestrictsActiveObjectBlob(headers?.get('content-security-policy'), pageScheme, curOrigin)) {
      return { ok: false };
    }
  }

  return { ok: true, effectiveMime };
}

function isRawHttpObjectAttr(rawVal: string | null | undefined, cfg: RuntimePatchConfig): boolean {
  if (!rawVal) return false;
  const trimmed = rawVal.trim();
  if (!trimmed || trimmed.startsWith('#') || isNonHttpScheme(trimmed)) return false;
  const ctx = makeRewriteCtx(cfg);
  const effectiveBase = ctx.baseHref ?? (typeof location !== 'undefined' ? location.href : '');
  if (!effectiveBase) return false;
  try {
    const parsed = new URL(trimmed, effectiveBase);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

type BoundedBlobResult =
  | { status: 'ok'; blob: Blob }
  | { status: 'oversize' }
  | { status: 'aborted' };

async function readBoundedBlob(
  resp: Response,
  effectiveMime: string,
  maxBytes: number,
  signal?: AbortSignal
): Promise<BoundedBlobResult> {
  if (signal?.aborted) {
    try {
      void resp.body?.cancel().catch(() => {});
    } catch {
      // ignore
    }
    return { status: 'aborted' };
  }
  const clRaw = resp.headers.get('content-length');
  if (clRaw !== null) {
    const cl = Number(clRaw.trim());
    if (Number.isFinite(cl) && cl > maxBytes) {
      try {
        void resp.body?.cancel().catch(() => {});
      } catch {
        // ignore
      }
      return { status: 'oversize' };
    }
  }

  const mimeType = effectiveMime || '';
  if (resp.body && typeof resp.body.getReader === 'function') {
    const reader = resp.body.getReader();
    const parts: ArrayBuffer[] = [];
    let total = 0;
    const onAbort = () => {
      try {
        void reader.cancel().catch(() => {});
      } catch {
        // ignore
      }
    };
    signal?.addEventListener('abort', onAbort, { once: true });
    try {
      while (true) {
        if (signal?.aborted) {
          void reader.cancel().catch(() => {});
          return { status: 'aborted' };
        }
        const { done, value } = await reader.read();
        if (signal?.aborted) {
          void reader.cancel().catch(() => {});
          return { status: 'aborted' };
        }
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        total += value.byteLength;
        if (total > maxBytes) {
          void reader.cancel().catch(() => {});
          return { status: 'oversize' };
        }
        parts.push(
          value.byteOffset === 0 &&
            value.byteLength === value.buffer.byteLength &&
            value.buffer instanceof ArrayBuffer
            ? value.buffer
            : value.slice().buffer
        );
      }
    } catch (err) {
      if (signal?.aborted) {
        return { status: 'aborted' };
      }
      throw err;
    } finally {
      signal?.removeEventListener('abort', onAbort);
      try {
        reader.releaseLock();
      } catch {
        // ignore
      }
    }
    return { status: 'ok', blob: new Blob(parts, mimeType ? { type: mimeType } : undefined) };
  }

  const ab = await resp.arrayBuffer();
  if (signal?.aborted) return { status: 'aborted' };
  if (ab.byteLength > maxBytes) return { status: 'oversize' };
  return { status: 'ok', blob: new Blob([ab], mimeType ? { type: mimeType } : undefined) };
}

interface ElementEntry {
  attrName: 'data' | 'src';
  gen: number;
  sourceUrl: string | null;
  pendingUrl: string | null;
  /** Exact DOM attribute snapshot when `pendingUrl` was armed; detects external `setAttributeNS`/`removeAttributeNS` mutations. */
  pendingRawAttr: string | null;
  /** Exact null-ns DOM attribute snapshot when the current in-flight fetch started; detects same-turn detach + unhooked mutation + re-attach drift. */
  inFlightRawAttr: string | null;
  failedSourceUrl: string | null;
  lastObservedRawAttr: string | null;
  abort: AbortController | null;
  blobUrl: string | null;
  /** Source URL that produced the currently live `blobUrl` (tracks real owner across aborted fetches). */
  blobSourceUrl: string | null;
  appliedAttrVal: string | null;
  blobBytes: number;
  /** True ONLY after encountering a connected parser/`innerHTML` `<object>` with raw HTTP(S) `data`; cleared ONLY after clone/replace succeeds. */
  blinkFallbackLatched: boolean;
  /** True ONLY while `placeholderBlobUrl` is currently installed on the element's attribute. */
  hasPlaceholderAttr: boolean;
}

const HTML_NAMESPACE = 'http://www.w3.org/1999/xhtml';

function getObjectEmbedAttrName(el: Element): 'data' | 'src' | null {
  const ns = (el as { namespaceURI?: string | null }).namespaceURI;
  if (ns !== undefined && ns !== null && ns !== HTML_NAMESPACE) {
    return null;
  }
  const tag = typeof el.tagName === 'string' ? el.tagName.toLowerCase() : '';
  if (tag === 'object') return 'data';
  if (tag === 'embed') return 'src';
  return null;
}

const MO_OPTIONS: MutationObserverInit = {
  childList: true,
  subtree: true,
  attributes: true,
  attributeFilter: ['data', 'src'],
};

export function installObjectEmbedPatch(
  cfg: RuntimePatchConfig,
  opts: ObjectEmbedPatchOptions = {}
): ObjectEmbedPatchHandle {
  const noopHandle: ObjectEmbedPatchHandle = {
    scan: () => {},
    cleanupAll: () => {},
    getActiveBlobCount: () => 0,
    getLiveBlobBytes: () => 0,
  };
  if (typeof document === 'undefined' || typeof URL === 'undefined') {
    return noopHandle;
  }

  const fetchImpl =
    opts.fetchImpl ??
    (typeof window !== 'undefined' && typeof window.fetch === 'function'
      ? window.fetch.bind(window)
      : typeof globalThis.fetch === 'function'
        ? globalThis.fetch.bind(globalThis)
        : null);
  const createObjectURL =
    opts.createObjectURL ??
    (typeof URL.createObjectURL === 'function' ? URL.createObjectURL.bind(URL) : null);
  const revokeObjectURL =
    opts.revokeObjectURL ??
    (typeof URL.revokeObjectURL === 'function' ? URL.revokeObjectURL.bind(URL) : null);

  if (!fetchImpl || !createObjectURL || !revokeObjectURL) {
    return noopHandle;
  }

  const maxBytes = Math.max(1, opts.maxBytes ?? MAX_OBJECT_EMBED_BYTES);
  const maxTotalBytes = Math.max(maxBytes, opts.maxTotalBytes ?? MAX_TOTAL_OBJECT_EMBED_BYTES);
  const useParserFallbackClone = opts.needsParserFallbackClone ?? needsBlinkObjectFallbackClone();

  const states = new WeakMap<Element, ElementEntry>();
  const activeElements = new Set<Element>();
  type TrackedShadowRoot = WeakRef<ShadowRoot> | ShadowRoot;
  const hasWeakRef = typeof WeakRef === 'function';
  const disconnectedShadowRoots = new Set<TrackedShadowRoot>();
  const trackedShadowRootSet = typeof WeakSet === 'function' ? new WeakSet<ShadowRoot>() : null;
  let nextPruneAt = 64;
  let disconnectSweepPending = false;
  let totalLiveBlobBytes = 0;
  let placeholderBlobUrl: string | null = null;
  let objectBlobBlockedByCsp = false;
  let cleanedUp = false;

  const derefShadowRoot = (ref: TrackedShadowRoot): ShadowRoot | undefined => {
    if (hasWeakRef && ref instanceof WeakRef) {
      return ref.deref();
    }
    return ref as ShadowRoot;
  };

  const trackDisconnectedShadowRoot = (sr: ShadowRoot): void => {
    if (trackedShadowRootSet?.has(sr)) return;
    if (hasWeakRef && disconnectedShadowRoots.size >= nextPruneAt) {
      pruneDisconnectedShadowRoots();
    }
    trackedShadowRootSet?.add(sr);
    disconnectedShadowRoots.add(hasWeakRef ? new WeakRef(sr) : sr);
  };

  const trackContainingDisconnectedShadowRoot = (node: Node | null): void => {
    if (!node || typeof node.getRootNode !== 'function') return;
    try {
      const root = node.getRootNode() as ShadowRoot | Node | null;
      if (
        root &&
        root !== node &&
        'host' in root &&
        (root as ShadowRoot).host &&
        !(root as ShadowRoot).host.isConnected &&
        typeof (root as ShadowRoot).querySelectorAll === 'function'
      ) {
        trackDisconnectedShadowRoot(root as ShadowRoot);
      }
    } catch {
      // ignore
    }
  };

  const untrackDisconnectedShadowRoot = (ref: TrackedShadowRoot, sr?: ShadowRoot): void => {
    disconnectedShadowRoots.delete(ref);
    if (sr) trackedShadowRootSet?.delete(sr);
  };

  const removeShadowRootFromDisconnected = (target: ShadowRoot): void => {
    if (trackedShadowRootSet && !trackedShadowRootSet.has(target)) return;
    for (const ref of Array.from(disconnectedShadowRoots)) {
      const sr = derefShadowRoot(ref);
      if (!sr) {
        disconnectedShadowRoots.delete(ref);
      } else if (sr === target) {
        untrackDisconnectedShadowRoot(ref, sr);
        break;
      }
    }
  };

  const pruneDisconnectedShadowRoots = (): void => {
    if (!hasWeakRef) return;
    if (disconnectedShadowRoots.size > 0) {
      for (const ref of Array.from(disconnectedShadowRoots)) {
        if (!derefShadowRoot(ref)) {
          disconnectedShadowRoots.delete(ref);
        }
      }
    }
    nextPruneAt = Math.max(64, disconnectedShadowRoots.size * 2);
  };

  const cancelResponseBody = (resp: Response): void => {
    try {
      void resp.body?.cancel().catch(() => {});
    } catch {
      // ignore
    }
  };

  const getPlaceholderBlobUrl = (): string => {
    if (!placeholderBlobUrl) {
      placeholderBlobUrl = createObjectURL(
        new Blob(['<svg xmlns="http://www.w3.org/2000/svg"/>'], { type: 'image/svg+xml' })
      );
    }
    return placeholderBlobUrl;
  };

  const origObjProto =
    typeof HTMLObjectElement !== 'undefined' ? HTMLObjectElement.prototype : undefined;
  const origEmbProto =
    typeof HTMLEmbedElement !== 'undefined' ? HTMLEmbedElement.prototype : undefined;
  const origElemProto = typeof Element !== 'undefined' ? Element.prototype : undefined;
  const origElemSetAttr = origElemProto?.setAttribute;
  const origObjSetAttr = origObjProto?.setAttribute ?? origElemSetAttr;
  const origEmbSetAttr = origEmbProto?.setAttribute ?? origElemSetAttr;
  const origObjRemoveAttr = origObjProto?.removeAttribute ?? origElemProto?.removeAttribute;
  const origEmbRemoveAttr = origEmbProto?.removeAttribute ?? origElemProto?.removeAttribute;
  const origObjSetAttrNS = origObjProto?.setAttributeNS ?? origElemProto?.setAttributeNS;
  const origEmbSetAttrNS = origEmbProto?.setAttributeNS ?? origElemProto?.setAttributeNS;
  const origObjRemoveAttrNS = origObjProto?.removeAttributeNS ?? origElemProto?.removeAttributeNS;
  const origEmbRemoveAttrNS = origEmbProto?.removeAttributeNS ?? origElemProto?.removeAttributeNS;

  const getOrCreateEntry = (el: Element, attrName: 'data' | 'src'): ElementEntry => {
    let entry = states.get(el);
    if (!entry) {
      entry = {
        attrName,
        gen: 0,
        sourceUrl: null,
        pendingUrl: null,
        pendingRawAttr: null,
        inFlightRawAttr: null,
        failedSourceUrl: null,
        lastObservedRawAttr: null,
        abort: null,
        blobUrl: null,
        blobSourceUrl: null,
        appliedAttrVal: null,
        blobBytes: 0,
        blinkFallbackLatched: false,
        hasPlaceholderAttr: false,
      };
      states.set(el, entry);
    }
    return entry;
  };

  const getNullNsAttr = (el: Element, attrName: string): string | null => {
    if (typeof el.getAttributeNS === 'function') {
      return el.getAttributeNS(null, attrName);
    }
    return typeof el.getAttribute === 'function' ? el.getAttribute(attrName) : null;
  };

  const firstMatchingAttrIsNonNullNs = (el: Element, attrName: 'data' | 'src'): boolean => {
    const attrs = (el as { attributes?: ArrayLike<{ name?: string; namespaceURI?: string | null }> })
      .attributes;
    if (!attrs || typeof attrs.length !== 'number') return false;
    for (let i = 0; i < attrs.length; i++) {
      const a = attrs[i];
      if (typeof a?.name === 'string' && a.name === attrName) {
        return a.namespaceURI !== null && a.namespaceURI !== undefined;
      }
    }
    return false;
  };

  const applyNativeAttr = (el: Element, attrName: 'data' | 'src', value: string): void => {
    const fnNs = attrName === 'data' ? origObjSetAttrNS : origEmbSetAttrNS;
    if (typeof fnNs === 'function' && typeof el.setAttributeNS === 'function') {
      fnNs.call(el, null, attrName, value);
      return;
    }
    const fn = attrName === 'data' ? origObjSetAttr : origEmbSetAttr;
    if (typeof fn === 'function') {
      fn.call(el, attrName, value);
    } else if (typeof el.setAttribute === 'function') {
      el.setAttribute(attrName, value);
    }
  };

  const removeNativeAttr = (el: Element, attrName: 'data' | 'src'): void => {
    const fnNs = attrName === 'data' ? origObjRemoveAttrNS : origEmbRemoveAttrNS;
    if (typeof fnNs === 'function' && typeof el.removeAttributeNS === 'function') {
      fnNs.call(el, null, attrName);
      return;
    }
    const fn = attrName === 'data' ? origObjRemoveAttr : origEmbRemoveAttr;
    if (typeof fn === 'function') {
      fn.call(el, attrName);
    } else if (typeof el.removeAttribute === 'function') {
      el.removeAttribute(attrName);
    }
  };

  const applyResolvedBlob = (
    el: Element,
    entry: ElementEntry,
    attrName: 'data' | 'src',
    nextBlobAttrVal: string
  ): Element => {
    // On Blink, parser-inserted `<object data="/...">` whose initial HTTP(S) load was blocked by CSP
    // permanently latches Blink's internal `use_fallback_content_` flag on that element instance,
    // ignoring subsequent in-place `data` mutations. Replacing it once with a cloned node already
    // carrying `data="blob:..."` resets fallback state while preserving all attributes and children.
    // Gecko, WebKit, and JS-created `<object>` nodes (using the 41-byte `blob:` placeholder) update
    // in-place without changing element identity or dropping attached listeners.
    if (
      useParserFallbackClone &&
      attrName === 'data' &&
      entry.blinkFallbackLatched &&
      el.parentNode &&
      typeof el.cloneNode === 'function' &&
      typeof el.parentNode.replaceChild === 'function'
    ) {
      const clone = el.cloneNode(true) as Element;
      applyNativeAttr(clone, attrName, nextBlobAttrVal);
      // Migrate tracking maps & entry state BEFORE replaceChild so any synchronous DOM listener
      // or re-entrant scan during node swap sees `clone` as the active owner with `appliedAttrVal`
      // already set (A3-05), rolling back completely if replaceChild throws.
      const prevLatched = entry.blinkFallbackLatched;
      const prevPlaceholder = entry.hasPlaceholderAttr;
      const prevLastObserved = entry.lastObservedRawAttr;
      const prevApplied = entry.appliedAttrVal;
      states.delete(el);
      activeElements.delete(el);
      states.set(clone, entry);
      activeElements.add(clone);
      entry.blinkFallbackLatched = false;
      entry.hasPlaceholderAttr = false;
      entry.lastObservedRawAttr = null;
      entry.appliedAttrVal = nextBlobAttrVal;
      try {
        el.parentNode.replaceChild(clone, el);
      } catch (err) {
        states.delete(clone);
        activeElements.delete(clone);
        states.set(el, entry);
        activeElements.add(el);
        entry.blinkFallbackLatched = prevLatched;
        entry.hasPlaceholderAttr = prevPlaceholder;
        entry.lastObservedRawAttr = prevLastObserved;
        entry.appliedAttrVal = prevApplied;
        throw err;
      }
      return clone;
    }
    applyNativeAttr(el, attrName, nextBlobAttrVal);
    entry.hasPlaceholderAttr = false;
    entry.lastObservedRawAttr = null;
    entry.appliedAttrVal = nextBlobAttrVal;
    return el;
  };

  const abortEntry = (el: Element, entry: ElementEntry): void => {
    if (entry.abort) {
      const ac = entry.abort;
      entry.abort = null;
      entry.inFlightRawAttr = null;
      try {
        ac.abort();
      } catch {
        // ignore
      }
    }
    if (!entry.blobUrl) {
      activeElements.delete(el);
    }
  };

  const revokeEntryBlob = (el: Element, entry: ElementEntry): void => {
    entry.blobSourceUrl = null;
    if (entry.blobUrl) {
      const urlToRevoke = entry.blobUrl;
      const bytesToFree = entry.blobBytes;
      entry.blobUrl = null;
      entry.blobBytes = 0;
      totalLiveBlobBytes = Math.max(0, totalLiveBlobBytes - bytesToFree);
      try {
        revokeObjectURL(urlToRevoke);
      } catch {
        // ignore
      }
    }
    if (!entry.abort) {
      activeElements.delete(el);
    }
  };

  const clearFailedElement = (
    el: Element,
    entry: ElementEntry,
    attrName: 'data' | 'src',
    failedUrl?: string | null
  ): void => {
    // Clear stale revoked blob URLs or placeholders so fallback content renders cleanly
    // instead of keeping an old resource frozen after a 404, oversize, budget, CSP, or network failure.
    // Never reset `blinkFallbackLatched` here: Blink's C++ fallback latch persists on the element!
    if (entry.hasPlaceholderAttr || entry.blobUrl) {
      removeNativeAttr(el, attrName);
      entry.hasPlaceholderAttr = false;
    }
    entry.appliedAttrVal = null;
    entry.inFlightRawAttr = null;
    entry.failedSourceUrl = failedUrl ?? entry.sourceUrl ?? null;
    entry.sourceUrl = null;
    revokeEntryBlob(el, entry);
  };

  const clearEntry = (el: Element, entry: ElementEntry): void => {
    entry.gen++;
    entry.sourceUrl = null;
    entry.pendingUrl = null;
    entry.pendingRawAttr = null;
    entry.inFlightRawAttr = null;
    entry.failedSourceUrl = null;
    entry.lastObservedRawAttr = null;
    entry.appliedAttrVal = null;
    abortEntry(el, entry);
    revokeEntryBlob(el, entry);
  };

  const detachEntry = (el: Element, entry: ElementEntry): void => {
    const resumeUrl = entry.sourceUrl || entry.pendingUrl;
    entry.gen++;
    entry.sourceUrl = null;
    entry.pendingUrl = resumeUrl;
    entry.inFlightRawAttr = null;
    entry.failedSourceUrl = null;
    entry.lastObservedRawAttr = null;
    // Never reset `blinkFallbackLatched` here: JS-created `<object>` stays non-latched across
    // `<KeepAlive>` detach/re-attach, while parser-latched `<object>` stays latched until replaced.
    if (entry.blobUrl) {
      removeNativeAttr(el, entry.attrName);
      entry.hasPlaceholderAttr = false;
      entry.appliedAttrVal = null;
    }
    entry.pendingRawAttr = resumeUrl ? getNullNsAttr(el, entry.attrName) : null;
    abortEntry(el, entry);
    revokeEntryBlob(el, entry);
    trackContainingDisconnectedShadowRoot(el);
  };

  const hasValidPendingUrl = (
    el: Element,
    entry: ElementEntry,
    attrName: 'data' | 'src'
  ): boolean => {
    if (!entry.pendingUrl) return false;
    const rawVal = getNullNsAttr(el, attrName);
    return rawVal === entry.pendingRawAttr;
  };

  const startFetch = (el: Element, attrName: 'data' | 'src', targetUrl: string): void => {
    if (objectBlobBlockedByCsp || cleanedUp) return;
    const entry = getOrCreateEntry(el, attrName);
    if (entry.sourceUrl === targetUrl && (entry.abort || entry.blobUrl)) {
      if (entry.abort) {
        entry.inFlightRawAttr = getNullNsAttr(el, attrName);
      } else if (
        entry.blobUrl &&
        entry.appliedAttrVal &&
        (typeof el.getAttributeNS === 'function' || typeof el.getAttribute === 'function') &&
        getNullNsAttr(el, attrName) !== entry.appliedAttrVal
      ) {
        // Recover if an unhooked external mutation (e.g. `Element.prototype.setAttributeNS.call(...)`)
        // overwrote the DOM attribute back to the raw URL while the same Blob is already loaded.
        try {
          applyResolvedBlob(el, entry, attrName, entry.appliedAttrVal);
        } catch {
          // ignore
        }
      }
      return;
    }
    const myGen = ++entry.gen;
    abortEntry(el, entry);
    entry.sourceUrl = targetUrl;
    entry.pendingUrl = null;
    entry.pendingRawAttr = null;
    entry.inFlightRawAttr = getNullNsAttr(el, attrName);
    entry.failedSourceUrl = null;
    const ac = typeof AbortController === 'function' ? new AbortController() : null;
    entry.abort = ac;
    activeElements.add(el);

    const hashIdx = targetUrl.indexOf('#');
    const targetHash = hashIdx >= 0 ? targetUrl.slice(hashIdx) : '';
    const fetchUrl = hashIdx >= 0 ? targetUrl.slice(0, hashIdx) : targetUrl;
    const curOrigin = makeRewriteCtx(cfg).currentOrigin;

    void (async () => {
      let liveEl = el;
      try {
        const resp = await fetchImpl(fetchUrl, {
          mode: 'same-origin',
          credentials: 'same-origin',
          signal: ac?.signal,
        });
        if (entry.gen !== myGen || objectBlobBlockedByCsp || cleanedUp) {
          cancelResponseBody(resp);
          return;
        }
        if (!liveEl.isConnected) {
          cancelResponseBody(resp);
          detachEntry(liveEl, entry);
          return;
        }
        if (!resp.ok) {
          cancelResponseBody(resp);
          clearFailedElement(liveEl, entry, attrName, targetUrl);
          return;
        }

        const fallbackType = getNullNsAttr(liveEl, 'type') || '';
        const validation = validateObjectEmbedResponse(resp, curOrigin, fallbackType);
        if (!validation.ok) {
          cancelResponseBody(resp);
          clearFailedElement(liveEl, entry, attrName, targetUrl);
          return;
        }

        let respHash = '';
        if (resp.url) {
          try {
            respHash = new URL(resp.url).hash || '';
          } catch {
            // ignore (resp.url already validated above)
          }
        }
        const effectiveHash = respHash || targetHash;

        const readRes = await readBoundedBlob(resp, validation.effectiveMime, maxBytes, ac?.signal);
        if (entry.gen !== myGen || objectBlobBlockedByCsp || cleanedUp) {
          return;
        }
        if (!liveEl.isConnected) {
          detachEntry(liveEl, entry);
          return;
        }
        if (readRes.status === 'aborted') {
          return;
        }
        if (readRes.status === 'oversize') {
          console.error(
            `[WebRTC Gateway] Skipped <${attrName === 'data' ? 'object' : 'embed'}> load exceeding ${Math.round(maxBytes / (1024 * 1024))} MiB limit.`
          );
          clearFailedElement(liveEl, entry, attrName, targetUrl);
          return;
        }
        const blob = readRes.blob;

        if (totalLiveBlobBytes - entry.blobBytes + blob.size > maxTotalBytes) {
          console.error('[WebRTC Gateway] Skipped <object>/<embed> load: total live blob memory budget exceeded.');
          clearFailedElement(liveEl, entry, attrName, targetUrl);
          return;
        }

        const nextBlobUrl = createObjectURL(blob);
        const nextBlobAttrVal = effectiveHash ? `${nextBlobUrl}${effectiveHash}` : nextBlobUrl;
        const oldBlobUrl = entry.blobUrl;
        const oldBlobBytes = entry.blobBytes;
        const oldBlobSourceUrl = entry.blobSourceUrl;
        entry.blobUrl = nextBlobUrl;
        entry.blobBytes = blob.size;
        entry.blobSourceUrl = targetUrl;
        totalLiveBlobBytes += blob.size;
        activeElements.add(liveEl);

        try {
          liveEl = applyResolvedBlob(liveEl, entry, attrName, nextBlobAttrVal);
        } catch {
          if (entry.blobUrl === nextBlobUrl) {
            entry.blobUrl = oldBlobUrl;
            entry.blobBytes = oldBlobBytes;
            entry.blobSourceUrl = oldBlobSourceUrl;
            entry.sourceUrl = oldBlobUrl ? oldBlobSourceUrl : null;
            totalLiveBlobBytes = Math.max(0, totalLiveBlobBytes - blob.size);
            try {
              revokeObjectURL(nextBlobUrl);
            } catch {
              // ignore
            }
          }
          return;
        }

        if (oldBlobUrl) {
          totalLiveBlobBytes = Math.max(0, totalLiveBlobBytes - oldBlobBytes);
          try {
            revokeObjectURL(oldBlobUrl);
          } catch {
            // ignore
          }
        }
      } catch {
        if (entry.gen === myGen && !ac?.signal.aborted && !objectBlobBlockedByCsp && !cleanedUp) {
          clearFailedElement(liveEl, entry, attrName, targetUrl);
        }
      } finally {
        if (entry.abort === ac) {
          entry.abort = null;
          entry.inFlightRawAttr = null;
        }
        if (!entry.blobUrl && !entry.abort) {
          activeElements.delete(liveEl);
        }
      }
    })();
  };

  const handleElement = (el: Element, fromAttrMutation = false): void => {
    if (objectBlobBlockedByCsp || cleanedUp) return;
    const attrName = getObjectEmbedAttrName(el);
    if (!attrName) return;
    if (!el.isConnected) {
      trackContainingDisconnectedShadowRoot(el);
      return;
    }
    const existing = states.get(el);
    if (existing?.pendingUrl) {
      if (!fromAttrMutation && hasValidPendingUrl(el, existing, attrName)) {
        startFetch(el, attrName, existing.pendingUrl);
        return;
      }
      existing.pendingUrl = null;
      existing.pendingRawAttr = null;
      if (existing.hasPlaceholderAttr) {
        const curAttr = getNullNsAttr(el, attrName);
        if (!placeholderBlobUrl || curAttr !== placeholderBlobUrl) {
          existing.hasPlaceholderAttr = false;
        }
      }
    }
    const rawVal = getNullNsAttr(el, attrName);
    if (!fromAttrMutation && existing?.abort && rawVal === existing.inFlightRawAttr) {
      return;
    }
    if (
      (existing?.appliedAttrVal && rawVal === existing.appliedAttrVal) ||
      (placeholderBlobUrl && rawVal === placeholderBlobUrl)
    ) {
      return;
    }
    const targetUrl = resolveObjectEmbedUrl(rawVal, cfg);
    if (targetUrl) {
      if (
        !fromAttrMutation &&
        existing &&
        (existing.failedSourceUrl === targetUrl || existing.lastObservedRawAttr === rawVal)
      ) {
        return;
      }
      const entry = getOrCreateEntry(el, attrName);
      entry.lastObservedRawAttr = rawVal;
      if (attrName === 'data') {
        entry.blinkFallbackLatched = true;
      }
      entry.hasPlaceholderAttr = false;
      startFetch(el, attrName, targetUrl);
    } else {
      if (attrName === 'data' && isRawHttpObjectAttr(rawVal, cfg)) {
        const entry = getOrCreateEntry(el, attrName);
        entry.blinkFallbackLatched = true;
      }
      if (
        existing &&
        (rawVal !== existing.appliedAttrVal ||
          existing.abort ||
          existing.hasPlaceholderAttr ||
          existing.sourceUrl ||
          existing.pendingUrl)
      ) {
        existing.hasPlaceholderAttr = false;
        clearEntry(el, existing);
      }
    }
  };

  const scheduleDisconnectSweep = (): void => {
    if (disconnectSweepPending || cleanedUp) return;
    disconnectSweepPending = true;
    queueMicrotask(() => {
      disconnectSweepPending = false;
      if (cleanedUp) return;
      for (const el of Array.from(activeElements)) {
        if (!el.isConnected) {
          const entry = states.get(el);
          if (entry) {
            detachEntry(el, entry);
          } else {
            activeElements.delete(el);
          }
        }
      }
      pruneDisconnectedShadowRoots();
    });
  };

  const observedShadowRoots = typeof WeakSet === 'function' ? new WeakSet<ShadowRoot>() : null;

  const ensureObserveShadowRoot = (sr: ShadowRoot): void => {
    if (!observer || cleanedUp || observedShadowRoots?.has(sr)) return;
    observedShadowRoots?.add(sr);
    try {
      observer.observe(sr, MO_OPTIONS);
    } catch {
      // ignore
    }
  };

  const visitSubtree = (
    node: Node,
    fn: (el: Element) => void,
    visited = new Set<Node>(),
    depth = 0
  ): void => {
    if (!node || typeof node !== 'object' || depth > 32 || visited.has(node)) return;
    visited.add(node);
    const maybeEl = node as Element;
    if (getObjectEmbedAttrName(maybeEl)) {
      fn(maybeEl);
    }
    const sr = (maybeEl as { shadowRoot?: ShadowRoot | null }).shadowRoot;
    if (sr && typeof sr === 'object') {
      ensureObserveShadowRoot(sr);
      visitSubtree(sr, fn, visited, depth + 1);
    }
    if (typeof (node as ParentNode).querySelectorAll === 'function') {
      const list = (node as ParentNode).querySelectorAll('object, embed');
      for (let i = 0; i < list.length; i++) {
        fn(list[i]);
      }
      // Recursively discover nested open ShadowRoots (A3-10).
      const all = (node as ParentNode).querySelectorAll('*');
      for (let i = 0; i < all.length; i++) {
        const childSr = (all[i] as { shadowRoot?: ShadowRoot | null }).shadowRoot;
        if (childSr && typeof childSr === 'object') {
          ensureObserveShadowRoot(childSr);
          visitSubtree(childSr, fn, visited, depth + 1);
        }
      }
    }
  };

  let observer: MutationObserver | null = null;
  let deferredMoRecords: MutationRecord[] = [];
  let deferredMoScheduled = false;

  const isMatchingNullNsAttrRecord = (
    rec: MutationRecord,
    el: Element,
    attrName: 'data' | 'src'
  ): boolean =>
    rec.type === 'attributes' &&
    rec.target === el &&
    rec.attributeName === attrName &&
    (rec.attributeNamespace === null || rec.attributeNamespace === undefined);

  const processMutationRecords = (records: MutationRecord[]): void => {
    if (objectBlobBlockedByCsp || cleanedUp) return;
    let hasAddedNodes = false;
    let hasRemovedNodes = false;
    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      if (rec.type === 'childList') {
        if (rec.addedNodes.length > 0) {
          hasAddedNodes = true;
          for (let j = 0; j < rec.addedNodes.length; j++) {
            visitSubtree(rec.addedNodes[j], handleElement);
          }
        }
        if (rec.removedNodes.length > 0) {
          hasRemovedNodes = true;
        }
      } else if (rec.type === 'attributes' && rec.target) {
        const el = rec.target as Element;
        const attrName = getObjectEmbedAttrName(el);
        if (
          attrName &&
          rec.attributeName === attrName &&
          (rec.attributeNamespace === null || rec.attributeNamespace === undefined)
        ) {
          handleElement(el, true);
        }
      }
    }
    if (hasAddedNodes) {
      scanConnectedShadowRoots();
    }
    if (hasRemovedNodes) {
      scheduleDisconnectSweep();
    }
  };

  const flushDeferredMoRecords = (): void => {
    deferredMoScheduled = false;
    if (deferredMoRecords.length === 0) return;
    const batch = deferredMoRecords;
    deferredMoRecords = [];
    processMutationRecords(batch);
  };

  const discardPendingAttrRecords = (el: Element, attrName: 'data' | 'src'): void => {
    if (deferredMoRecords.length > 0) {
      deferredMoRecords = deferredMoRecords.filter(
        (rec) => !isMatchingNullNsAttrRecord(rec, el, attrName)
      );
    }
    if (!observer || typeof observer.takeRecords !== 'function') return;
    let pending: MutationRecord[];
    try {
      pending = observer.takeRecords();
    } catch {
      return;
    }
    if (!pending || pending.length === 0) return;
    for (let i = 0; i < pending.length; i++) {
      const rec = pending[i];
      if (!isMatchingNullNsAttrRecord(rec, el, attrName)) {
        deferredMoRecords.push(rec);
      }
    }
    if (deferredMoRecords.length > 0 && !deferredMoScheduled) {
      deferredMoScheduled = true;
      queueMicrotask(flushDeferredMoRecords);
    }
  };

  const handleInterceptedSet = (
    el: Element,
    attrName: 'data' | 'src',
    rawVal: string,
    nativeSet: () => void
  ): void => {
    const targetUrl = !objectBlobBlockedByCsp && !cleanedUp ? resolveObjectEmbedUrl(rawVal, cfg) : null;
    if (targetUrl) {
      const entry = getOrCreateEntry(el, attrName);
      entry.failedSourceUrl = null;
      const currentRaw = getNullNsAttr(el, attrName);
      if (
        attrName === 'data' &&
        el.isConnected &&
        !entry.blinkFallbackLatched &&
        isRawHttpObjectAttr(currentRaw, cfg)
      ) {
        // Connected `<object>` already carried a raw HTTP(S) `data` attribute (e.g. parser/`innerHTML`
        // node mutated synchronously by an inline `<script>`, or an unhooked `setAttributeNS` write
        // on an already-loaded `<object>` before a same-turn hooked write).
        entry.blinkFallbackLatched = true;
        entry.hasPlaceholderAttr = false;
      }
      if (
        attrName === 'data' &&
        !entry.blinkFallbackLatched &&
        (!entry.blobUrl || currentRaw !== entry.appliedAttrVal) &&
        !(el.isConnected && entry.sourceUrl === targetUrl && entry.blobUrl) &&
        (!entry.hasPlaceholderAttr || !placeholderBlobUrl || currentRaw !== placeholderBlobUrl)
      ) {
        // Prevent Blink from latching `use_fallback_content_` when a JS-created `<object>`
        // is appended to the DOM before `fetch()` resolves, keeping element identity intact.
        // Never install placeholder when `blinkFallbackLatched` is true (parser/`innerHTML` node
        // already latched Blink fallback and MUST still undergo one-time clone/replace on load).
        entry.hasPlaceholderAttr = true;
        entry.lastObservedRawAttr = null;
        try {
          applyNativeAttr(el, 'data', getPlaceholderBlobUrl());
        } catch {
          entry.hasPlaceholderAttr = false;
        }
      } else if (
        currentRaw !== null &&
        currentRaw !== entry.appliedAttrVal &&
        (!placeholderBlobUrl || currentRaw !== placeholderBlobUrl)
      ) {
        entry.lastObservedRawAttr = currentRaw;
      } else {
        entry.lastObservedRawAttr = null;
      }
      // Discard any earlier same-turn queued MO `attributes` records for `(el, attrName)` so they
      // cannot fire in the microtask, read the untouched pre-existing DOM attribute, and abort or
      // overwrite this synchronous hooked write.
      discardPendingAttrRecords(el, attrName);
      if (el.isConnected) {
        startFetch(el, attrName, targetUrl);
      } else {
        entry.gen++;
        abortEntry(el, entry);
        entry.pendingUrl = targetUrl;
        entry.pendingRawAttr = getNullNsAttr(el, attrName);
        entry.sourceUrl = null;
        trackContainingDisconnectedShadowRoot(el);
        // Support immediate Shadow DOM attachment even if attachShadow was called before patch.
        queueMicrotask(() => {
          if (!el.isConnected || objectBlobBlockedByCsp || cleanedUp) return;
          if (entry.pendingUrl !== targetUrl) return;
          if (hasValidPendingUrl(el, entry, attrName)) {
            startFetch(el, attrName, targetUrl);
          } else {
            entry.pendingUrl = null;
            entry.pendingRawAttr = null;
            entry.hasPlaceholderAttr = false;
            handleElement(el, true);
          }
        });
      }
      return;
    }

    let existing = states.get(el);
    if (existing?.hasPlaceholderAttr && placeholderBlobUrl && rawVal === placeholderBlobUrl) {
      return;
    }
    const oldApplied = existing?.appliedAttrVal ?? null;
    const oldBlob = existing?.blobUrl ?? null;
    const isSameOwnBlob =
      rawVal !== '' &&
      (rawVal === oldApplied ||
        rawVal === oldBlob ||
        (oldBlob !== null && rawVal.startsWith(`${oldBlob}#`)));
    if (attrName === 'data' && el.isConnected) {
      if (isRawHttpObjectAttr(rawVal, cfg)) {
        // Non-rewritten external HTTP(S) URL written to a connected `<object>` latches Blink's
        // C++ fallback state immediately; record it synchronously so same-turn
        // external -> empty -> same-origin transitions still clone/replace on Blink.
        existing = getOrCreateEntry(el, 'data');
        existing.blinkFallbackLatched = true;
      } else if (!existing?.blinkFallbackLatched) {
        const currentRaw = getNullNsAttr(el, 'data');
        if (isRawHttpObjectAttr(currentRaw, cfg)) {
          existing = getOrCreateEntry(el, 'data');
          existing.blinkFallbackLatched = true;
        }
      }
    }
    if (existing && isSameOwnBlob) {
      if (existing.abort) {
        existing.gen++;
        existing.sourceUrl = null;
        abortEntry(el, existing);
      }
      existing.pendingUrl = null;
      existing.pendingRawAttr = null;
      existing.lastObservedRawAttr = null;
      existing.appliedAttrVal = rawVal;
    } else if (existing) {
      existing.gen++;
      existing.sourceUrl = null;
      existing.pendingUrl = null;
      existing.pendingRawAttr = null;
      existing.failedSourceUrl = null;
      existing.lastObservedRawAttr = null;
      existing.hasPlaceholderAttr = false;
      existing.appliedAttrVal = null;
      abortEntry(el, existing);
    }
    nativeSet();
    if (existing && oldBlob && !isSameOwnBlob) {
      revokeEntryBlob(el, existing);
    }
  };

  const handleInterceptedRemove = (
    el: Element,
    attrName: 'data' | 'src',
    nativeRemove: () => void
  ): void => {
    let existing = states.get(el);
    if (
      attrName === 'data' &&
      el.isConnected &&
      !existing?.blinkFallbackLatched
    ) {
      const currentRaw = getNullNsAttr(el, 'data');
      if (isRawHttpObjectAttr(currentRaw, cfg)) {
        existing = getOrCreateEntry(el, 'data');
        existing.blinkFallbackLatched = true;
      }
    }
    nativeRemove();
    if (existing) {
      existing.hasPlaceholderAttr = false;
      clearEntry(el, existing);
    }
  };

  const hookProto = (
    proto: object | undefined,
    attrName: 'data' | 'src',
    origSetAttr: ((name: string, value: string) => void) | undefined,
    origRemoveAttr: ((name: string) => void) | undefined,
    origSetAttrNS: ((namespace: string | null, qualifiedName: string, value: string) => void) | undefined,
    origRemoveAttrNS: ((namespace: string | null, localName: string) => void) | undefined
  ): void => {
    if (!proto) return;
    const propDesc = Object.getOwnPropertyDescriptor(proto, attrName);
    if (propDesc && typeof propDesc.set === 'function' && typeof propDesc.get === 'function' && propDesc.configurable !== false) {
      const origGet = propDesc.get;
      const origSet = propDesc.set;
      try {
        Object.defineProperty(proto, attrName, {
          configurable: true,
          enumerable: propDesc.enumerable ?? true,
          get(this: Element) {
            return origGet.call(this);
          },
          set(this: Element, val: string) {
            const raw = String(val);
            handleInterceptedSet(this, attrName, raw, () => origSet.call(this, raw));
          },
        });
      } catch {
        // ignore non-configurable environments
      }
    }

    if (typeof origSetAttr === 'function') {
      try {
        Object.defineProperty(proto, 'setAttribute', {
          configurable: true,
          writable: true,
          value: function (this: Element, name: string, value: string): void {
            if (
              typeof name === 'string' &&
              name.toLowerCase() === attrName &&
              !firstMatchingAttrIsNonNullNs(this, attrName)
            ) {
              const raw = String(value);
              handleInterceptedSet(this, attrName, raw, () => origSetAttr.call(this, name, raw));
              return;
            }
            origSetAttr.call(this, name, value);
          },
        });
      } catch {
        // ignore
      }
    }

    if (typeof origRemoveAttr === 'function') {
      try {
        Object.defineProperty(proto, 'removeAttribute', {
          configurable: true,
          writable: true,
          value: function (this: Element, name: string): void {
            if (
              typeof name === 'string' &&
              name.toLowerCase() === attrName &&
              !firstMatchingAttrIsNonNullNs(this, attrName)
            ) {
              handleInterceptedRemove(this, attrName, () => origRemoveAttr.call(this, name));
              return;
            }
            origRemoveAttr.call(this, name);
          },
        });
      } catch {
        // ignore
      }
    }

    if (typeof origSetAttrNS === 'function') {
      try {
        Object.defineProperty(proto, 'setAttributeNS', {
          configurable: true,
          writable: true,
          value: function (
            this: Element,
            namespace: string | null,
            qualifiedName: string,
            value: string
          ): void {
            if (
              (namespace === null || namespace === undefined || namespace === '') &&
              typeof qualifiedName === 'string' &&
              qualifiedName === attrName
            ) {
              const raw = String(value);
              handleInterceptedSet(this, attrName, raw, () =>
                origSetAttrNS.call(this, namespace, qualifiedName, raw)
              );
              return;
            }
            origSetAttrNS.call(this, namespace, qualifiedName, value);
          },
        });
      } catch {
        // ignore
      }
    }

    if (typeof origRemoveAttrNS === 'function') {
      try {
        Object.defineProperty(proto, 'removeAttributeNS', {
          configurable: true,
          writable: true,
          value: function (this: Element, namespace: string | null, localName: string): void {
            if (
              (namespace === null || namespace === undefined || namespace === '') &&
              typeof localName === 'string' &&
              localName === attrName
            ) {
              handleInterceptedRemove(this, attrName, () =>
                origRemoveAttrNS.call(this, namespace, localName)
              );
              return;
            }
            origRemoveAttrNS.call(this, namespace, localName);
          },
        });
      } catch {
        // ignore
      }
    }
  };

  hookProto(origObjProto, 'data', origObjSetAttr, origObjRemoveAttr, origObjSetAttrNS, origObjRemoveAttrNS);
  hookProto(origEmbProto, 'src', origEmbSetAttr, origEmbRemoveAttr, origEmbSetAttrNS, origEmbRemoveAttrNS);

  const scan = (root: ParentNode | null = document): void => {
    if (!root || typeof root.querySelectorAll !== 'function' || objectBlobBlockedByCsp || cleanedUp) return;
    visitSubtree(root as unknown as Node, handleElement);
  };

  const scanConnectedShadowRoots = (): void => {
    if (disconnectedShadowRoots.size === 0 || objectBlobBlockedByCsp || cleanedUp) return;
    for (const ref of Array.from(disconnectedShadowRoots)) {
      const sr = derefShadowRoot(ref);
      if (!sr) {
        disconnectedShadowRoots.delete(ref);
        continue;
      }
      if (sr.host?.isConnected) {
        untrackDisconnectedShadowRoot(ref, sr);
        scan(sr);
      }
    }
  };

  if (typeof MutationObserver === 'function') {
    const observeRoot = document.documentElement || document;
    if (observeRoot) {
      observer = new MutationObserver((records) => {
        if (deferredMoRecords.length > 0) {
          const combined = deferredMoRecords.concat(records);
          deferredMoRecords = [];
          processMutationRecords(combined);
        } else {
          processMutationRecords(records);
        }
      });
      try {
        observer.observe(observeRoot, MO_OPTIONS);
      } catch {
        observer = null;
      }
    }
  }

  // Observe newly attached ShadowRoots (open & closed) so Shadow DOM `<object>`/`<embed>`
  // insertions and removals participate in the same bounded Blob lifecycle.
  const origAttachShadow =
    origElemProto && typeof origElemProto.attachShadow === 'function'
      ? origElemProto.attachShadow
      : undefined;
  let attachShadowHooked = false;
  if (origElemProto && origAttachShadow) {
    try {
      Object.defineProperty(origElemProto, 'attachShadow', {
        configurable: true,
        writable: true,
        value: function (this: Element, init: ShadowRootInit): ShadowRoot {
          const sr = origAttachShadow.call(this, init);
          if (sr && observer && !cleanedUp) {
            ensureObserveShadowRoot(sr);
            if (!this.isConnected) {
              trackDisconnectedShadowRoot(sr);
            }
            queueMicrotask(() => {
              if (cleanedUp || objectBlobBlockedByCsp) return;
              if (this.isConnected) {
                removeShadowRootFromDisconnected(sr);
                scan(sr);
              } else {
                trackDisconnectedShadowRoot(sr);
              }
            });
          }
          return sr;
        },
      });
      attachShadowHooked = true;
    } catch {
      // ignore non-configurable environments
    }
  }

  // Respect upstream `CSP: object-src 'none'` / `default-src 'none'`: abort any in-flight fetch,
  // avoid unnecessary DOM node replacement, and never retain blocked Blob URLs in memory.
  const onCspViolation = (ev: Event): void => {
    if (objectBlobBlockedByCsp || cleanedUp) return;
    const spv = ev as SecurityPolicyViolationEvent;
    if (spv.disposition === 'report') return;
    const dir = (spv.effectiveDirective || spv.violatedDirective || '').toLowerCase();
    if (!dir.startsWith('object-src')) return;
    if (!cspPolicyBlocksObjectBlob(spv.originalPolicy || '', spv.blockedURI || '')) return;
    objectBlobBlockedByCsp = true;
    for (const el of Array.from(activeElements)) {
      const entry = states.get(el);
      if (!entry) {
        activeElements.delete(el);
        continue;
      }
      if (entry.hasPlaceholderAttr || entry.blobUrl) {
        removeNativeAttr(el, entry.attrName);
        entry.hasPlaceholderAttr = false;
      }
      clearEntry(el, entry);
    }
  };
  if (typeof document.addEventListener === 'function') {
    document.addEventListener('securitypolicyviolation', onCspViolation);
  }

  scan(document);
  if (document.readyState === 'loading' && typeof document.addEventListener === 'function') {
    document.addEventListener('DOMContentLoaded', () => scan(document), { once: true });
  }

  const onPageHide = (ev: Event): void => {
    if ((ev as PageTransitionEvent).persisted) return;
    cleanupAll();
  };

  const cleanupAll = (): void => {
    cleanedUp = true;
    deferredMoRecords = [];
    observer?.disconnect();
    if (typeof document.removeEventListener === 'function') {
      document.removeEventListener('securitypolicyviolation', onCspViolation);
    }
    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      window.removeEventListener('pagehide', onPageHide);
    }
    if (attachShadowHooked && origElemProto && origAttachShadow) {
      try {
        Object.defineProperty(origElemProto, 'attachShadow', {
          configurable: true,
          writable: true,
          value: origAttachShadow,
        });
      } catch {
        // ignore
      }
      attachShadowHooked = false;
    }
    for (const el of Array.from(activeElements)) {
      const entry = states.get(el);
      if (entry) {
        clearEntry(el, entry);
      } else {
        activeElements.delete(el);
      }
    }
    if (placeholderBlobUrl) {
      const u = placeholderBlobUrl;
      placeholderBlobUrl = null;
      try {
        revokeObjectURL(u);
      } catch {
        // ignore
      }
    }
    disconnectedShadowRoots.clear();
    nextPruneAt = 64;
    totalLiveBlobBytes = 0;
  };

  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('pagehide', onPageHide);
  }

  return {
    scan,
    cleanupAll,
    getActiveBlobCount: () => {
      let count = 0;
      for (const el of activeElements) {
        if (states.get(el)?.blobUrl) count++;
      }
      return count;
    },
    getLiveBlobBytes: () => totalLiveBlobBytes,
  };
}
