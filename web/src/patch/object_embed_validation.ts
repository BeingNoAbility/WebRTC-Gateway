/**
 * Pure Fail-Closed MIME / CSP / URL / Response validation and bounded Blob streaming
 * for `<object data>` & `<embed src>` (`object_embed_patch.ts`).
 */

import { forEachCspPolicy, parseCspPolicy } from '../shared/csp';
import {
  parseEffectiveMime,
  splitHeaderOutsideQuotes,
  toAsciiLower,
  trimAscii,
} from '../shared/http_headers';
import { extractRawSearch, isNonHttpScheme, rewriteBackendUrl } from '../shared/url_rewrite';
import { makeRewriteCtx, type RuntimePatchConfig } from './types';

export const MAX_OBJECT_EMBED_BYTES = 32 * 1024 * 1024; // 32 MiB hard cap per <object>/<embed>
export const MAX_TOTAL_OBJECT_EMBED_BYTES = 128 * 1024 * 1024; // 128 MiB total live blob cap

const HTML_NAMESPACE = 'http://www.w3.org/1999/xhtml';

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
  for (const dir of parseCspPolicy(policy)) {
    if (dir.name === 'object-src') {
      objectTokens = dir.tokens.map(toAsciiLower);
    } else if (dir.name === 'default-src') {
      defaultTokens = dir.tokens.map(toAsciiLower);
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
// carrying over response-level CSP restrictions. Never use an `image/*` wildcard.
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
 * Reports whether a MIME type is treated as an active/sniffable document (Fail-Closed).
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
  return rawValue
    .split(',')
    .some((tok) => trimAscii(tok.split(';', 1)[0]).toLowerCase() === 'nosniff');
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
 * carrying `frame-ancestors 'none'` fail closed just like `X-Frame-Options: DENY` (A3-03).
 */
export function cspRestrictsFrameAncestors(
  rawCsp: string | null | undefined,
  pageScheme?: string,
  pageOrigin?: string
): boolean {
  const value = trimAscii(rawCsp || '');
  if (!value) return false;
  let restricted = false;
  forEachCspPolicy([value], (dirs) => {
    for (const dir of dirs) {
      if (dir.name === 'frame-ancestors') {
        const tokens = dir.tokens.map(toAsciiLower);
        if (!frameAncestorsPermitsSameOrigin(tokens, pageScheme, pageOrigin)) {
          restricted = true;
          return false;
        }
      }
    }
    return;
  });
  return restricted;
}

/**
 * Pure Fail-Closed CSP gate for active-document `<object>`/`<embed>` responses materialized as
 * same-origin `blob:` URLs (which drop HTTP response-header CSPs).
 */
export function cspRestrictsActiveObjectBlob(
  rawCsp: string | null | undefined,
  pageScheme?: string,
  pageOrigin?: string
): boolean {
  const value = trimAscii(rawCsp || '');
  if (!value) return false;
  let restricted = false;
  forEachCspPolicy([value], (dirs) => {
    for (const dir of dirs) {
      if (NON_RESTRICTIVE_OBJECT_CSP_DIRECTIVES.has(dir.name)) {
        continue;
      }
      if (dir.name === 'frame-ancestors') {
        const tokens = dir.tokens.map(toAsciiLower);
        if (frameAncestorsPermitsSameOrigin(tokens, pageScheme, pageOrigin)) {
          continue;
        }
        restricted = true;
        return false;
      }
      if (dir.name === 'object-src') {
        const tokens = dir.tokens.map(toAsciiLower);
        if (tokens.length === 2 && tokens[0] === 'blob:' && tokens[1] === 'data:') {
          continue;
        }
      }
      restricted = true;
      return false;
    }
    return;
  });
  return restricted;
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

function isAllowedSameOriginResponseUrl(respUrl: string, curOrigin: string): boolean {
  if (!respUrl) return true;
  if (!curOrigin || curOrigin === 'null') return false;
  let parsed: URL;
  try {
    parsed = new URL(respUrl);
  } catch {
    return false;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
  if (parsed.origin !== curOrigin) return false;
  return parsed.pathname !== '/__p2p_gw__' && !parsed.pathname.startsWith('/__p2p_gw__/');
}

/**
 * Fail-Closed validation before materializing a fetched response into a same-origin `blob:` URL
 * for `<object>`/`<embed>`, preventing SOP, `attachment`, `X-Frame-Options`, `nosniff`, empty
 * MIME sniffing, active-document execution, and response-CSP laundering (A3-03).
 */
export function validateObjectEmbedResponse(
  resp: Response,
  curOrigin: string,
  fallbackType: string
): ObjectEmbedResponseValidation {
  const respType = resp.type === undefined ? '' : resp.type;
  if (respType !== '' && respType !== 'basic' && respType !== 'default') {
    return { ok: false };
  }
  if (!isAllowedSameOriginResponseUrl(resp.url, curOrigin)) {
    return { ok: false };
  }

  const headers = resp.headers;
  if (isDisallowedContentDisposition(headers?.get('content-disposition'))) {
    return { ok: false };
  }
  if (isDisallowedXFrameOptions(headers?.get('x-frame-options'))) {
    return { ok: false };
  }

  const respMime = parseEffectiveMime(headers?.get('content-type'));
  if (!respMime.balanced) return { ok: false };
  if (!respMime.valid && hasNosniffHeader(headers?.get('x-content-type-options'))) {
    return { ok: false };
  }

  const fallbackMime = parseEffectiveMime(fallbackType);
  const effectiveMime = respMime.valid
    ? respMime.normalized
    : fallbackMime.valid && !isActiveDocumentMime(fallbackMime.normalized)
      ? fallbackMime.normalized
      : '';
  if (!effectiveMime) return { ok: false };

  const pageScheme = curOrigin.startsWith('https://')
    ? 'https:'
    : curOrigin.startsWith('http://')
      ? 'http:'
      : '';
  if (cspRestrictsFrameAncestors(headers?.get('content-security-policy'), pageScheme, curOrigin)) {
    return { ok: false };
  }

  if (isActiveDocumentMime(effectiveMime)) {
    if (!respMime.valid || respMime.essence !== 'image/svg+xml') {
      return { ok: false };
    }
    if (cspRestrictsActiveObjectBlob(headers?.get('content-security-policy'), pageScheme, curOrigin)) {
      return { ok: false };
    }
  }

  return { ok: true, effectiveMime };
}

export function isRawHttpObjectAttr(
  rawVal: string | null | undefined,
  cfg: RuntimePatchConfig
): boolean {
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

export function getObjectEmbedAttrName(el: Element): 'data' | 'src' | null {
  const ns = (el as { namespaceURI?: string | null }).namespaceURI;
  if (ns !== undefined && ns !== null && ns !== HTML_NAMESPACE) {
    return null;
  }
  const tag = typeof el.tagName === 'string' ? el.tagName.toLowerCase() : '';
  if (tag === 'object') return 'data';
  if (tag === 'embed') return 'src';
  return null;
}

export function cancelResponseBody(resp: Response): void {
  try {
    void resp.body?.cancel().catch(() => {});
  } catch {
    // ignore
  }
}

export type BoundedBlobResult =
  | { status: 'ok'; blob: Blob }
  | { status: 'oversize' }
  | { status: 'aborted' };

function exceedsDeclaredContentLength(resp: Response, maxBytes: number): boolean {
  const clRaw = resp.headers.get('content-length');
  if (clRaw === null) return false;
  const cl = Number(clRaw.trim());
  return Number.isFinite(cl) && cl > maxBytes;
}

function toOwnedArrayBuffer(value: Uint8Array): ArrayBuffer {
  if (
    value.byteOffset === 0 &&
    value.byteLength === value.buffer.byteLength &&
    value.buffer instanceof ArrayBuffer
  ) {
    return value.buffer;
  }
  return value.slice().buffer;
}

async function readStreamChunksBounded(
  body: ReadableStream<Uint8Array>,
  maxBytes: number,
  signal?: AbortSignal
): Promise<{ status: 'ok'; parts: ArrayBuffer[] } | { status: 'oversize' } | { status: 'aborted' }> {
  const reader = body.getReader();
  const parts: ArrayBuffer[] = [];
  let total = 0;
  const cancelReader = () => {
    try {
      void reader.cancel().catch(() => {});
    } catch {
      // ignore
    }
  };
  signal?.addEventListener('abort', cancelReader, { once: true });
  try {
    while (true) {
      if (signal?.aborted) {
        cancelReader();
        return { status: 'aborted' };
      }
      const { done, value } = await reader.read();
      if (signal?.aborted) {
        cancelReader();
        return { status: 'aborted' };
      }
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        cancelReader();
        return { status: 'oversize' };
      }
      parts.push(toOwnedArrayBuffer(value));
    }
  } catch (err) {
    if (signal?.aborted) return { status: 'aborted' };
    throw err;
  } finally {
    signal?.removeEventListener('abort', cancelReader);
    try {
      reader.releaseLock();
    } catch {
      // ignore
    }
  }
  return { status: 'ok', parts };
}

export async function readBoundedBlob(
  resp: Response,
  effectiveMime: string,
  maxBytes: number,
  signal?: AbortSignal
): Promise<BoundedBlobResult> {
  if (signal?.aborted) {
    cancelResponseBody(resp);
    return { status: 'aborted' };
  }
  if (exceedsDeclaredContentLength(resp, maxBytes)) {
    cancelResponseBody(resp);
    return { status: 'oversize' };
  }

  const blobOpts = effectiveMime ? { type: effectiveMime } : undefined;
  if (resp.body && typeof resp.body.getReader === 'function') {
    const streamRes = await readStreamChunksBounded(resp.body, maxBytes, signal);
    if (streamRes.status !== 'ok') return streamRes;
    return { status: 'ok', blob: new Blob(streamRes.parts, blobOpts) };
  }

  const ab = await resp.arrayBuffer();
  if (signal?.aborted) return { status: 'aborted' };
  if (ab.byteLength > maxBytes) return { status: 'oversize' };
  return { status: 'ok', blob: new Blob([ab], blobOpts) };
}
