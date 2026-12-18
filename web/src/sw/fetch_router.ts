/**
 * Service Worker Fetch Router, W3C Anti-CSRF Gate & CSP Directive Rewriter
 * - Unconditionally rejects `destination === 'document'` BEFORE `getBoundSession` (closes top-level popup escape).
 * - Authorizes proxy mode exclusively via bound `clientId`, pre-bound `resultingClientId` (`/enter`),
 *   or W3C `replacesClientId` (Back/Forward/Reload) — zero `referrer` or `sessions.size === 1` heuristics.
 * - Preserves upstream CSP directives while rewriting `frame-ancestors`, `backendOrigin` -> `'self'`,
 *   and propagating script nonces for SW-synthesized `/__p2p_gw__/boot.js` + `patch.<hash>.js`.
 * - Inspects ALL `Content-Encoding` headers, strips `ETag` on transformed bodies, and commits
 *   pending cookie mutations immediately on `REQ_ACK`.
 */

import { FetchCtxFlag, RespFlag, type HeaderField } from '../protocol/tlv';
import { buildAcceptLanguageHeader, buildUserAgentHeader } from '../shared/accept_language';
import { forEachCspPolicy } from '../shared/csp';
import {
  GATEWAY_INTERNAL_HEADERS,
  extractCharsetParam,
  resolveEffectiveContentType,
  splitHeaderOutsideQuotes,
  toAsciiLower,
  trimAscii,
} from '../shared/http_headers';
import type { ClientCookieMutation } from '../shared/ipc';
import {
  BODY_LENGTH_HEADER,
  UPLOAD_PROGRESS_HEADER,
  isValidUploadId,
  parseBodyLengthHeader,
} from '../shared/upload_progress';
import { extractRawSearch, rewriteSameOriginDestinationHeader } from '../shared/url_rewrite';
import {
  broadcastClientCookieDeltas,
  decodeClientMutationsHeader,
  syncCookieDeltasToClients,
} from './cookie_sync';
import { pipeThroughBoundedDecompression } from './decompress_pipeline';
import {
  GATEWAY_BOOT_SCRIPT_PATH,
  buildBootScriptPayload,
  createHtmlInjectorTransform,
  injectWorkerBootstrap,
  resolvePatchAssetUrl,
  resolveWorkerEsmPatchAssetUrl,
} from './html_injector';
import {
  hasValidChildNavOriginProof,
  sanitizeGatewaySubTarget,
  type SessionRegistry,
  type TabSession,
} from './session_registry';
import { DeadBridgePortError, executeTunnelRequest } from './stream_bridge';
import { createUploadProgressSink } from './upload_progress';

export const GATEWAY_ASSET_PREFIX = '/__p2p_gw__/';
export const GATEWAY_ENTER_PATH = '/__p2p_gw__/enter';
export const GATEWAY_DOWNLOAD_PATH = '/__p2p_gw__/download';
export { GATEWAY_BOOT_SCRIPT_PATH, resolveEffectiveContentType };

const MAX_WORKER_INJECT_BYTES = 4 * 1024 * 1024;
const CSP_NONCE_TOKEN_RE = /^'nonce-([A-Za-z0-9+/=_-]{1,128})'$/i;

// RFC 9110 singleton response headers where comma-joining duplicate values is invalid or unsafe.
// Note: `content-type` and `content-disposition` are resolved explicitly across all upstream fields
// via `resolveEffectiveContentType` (last-valid RFC 9110 MIME) and `resolveEffectiveContentDisposition`
// (Fail-Closed on conflicting/non-inline duplicates) instead of blind last-header-wins overwrites.
// All other standard and custom response headers are combined with Headers.append() per RFC 9110 §5.3.
const SINGLE_VALUE_RESPONSE_HEADERS = new Set([
  'location',
  'content-location',
  'content-length',
  'content-range',
  'etag',
  'last-modified',
  'date',
  'expires',
  'retry-after',
  'age',
  'refresh',
  'cross-origin-opener-policy',
  'cross-origin-embedder-policy',
  'cross-origin-resource-policy',
]);

const strictUtf8Decoder = new TextDecoder('utf-8', { fatal: true });
const utf8Encoder = new TextEncoder();

function decodeUtf8ByteString(value: string): string {
  let hasNonAscii = false;
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code > 0xff) return value;
    if (code > 0x7f) hasNonAscii = true;
  }
  if (!hasNonAscii) return value;
  const bytes = new Uint8Array(value.length);
  for (let i = 0; i < value.length; i++) {
    bytes[i] = value.charCodeAt(i);
  }
  try {
    return strictUtf8Decoder.decode(bytes);
  } catch {
    return value;
  }
}

const STANDARD_STATUS_TEXT: Readonly<Record<number, string>> = {
  200: 'OK',
  201: 'Created',
  202: 'Accepted',
  203: 'Non-Authoritative Information',
  204: 'No Content',
  205: 'Reset Content',
  206: 'Partial Content',
  207: 'Multi-Status',
  208: 'Already Reported',
  226: 'IM Used',
  300: 'Multiple Choices',
  301: 'Moved Permanently',
  302: 'Found',
  303: 'See Other',
  304: 'Not Modified',
  305: 'Use Proxy',
  307: 'Temporary Redirect',
  308: 'Permanent Redirect',
  400: 'Bad Request',
  401: 'Unauthorized',
  402: 'Payment Required',
  403: 'Forbidden',
  404: 'Not Found',
  405: 'Method Not Allowed',
  406: 'Not Acceptable',
  407: 'Proxy Authentication Required',
  408: 'Request Timeout',
  409: 'Conflict',
  410: 'Gone',
  411: 'Length Required',
  412: 'Precondition Failed',
  413: 'Content Too Large',
  414: 'URI Too Long',
  415: 'Unsupported Media Type',
  416: 'Range Not Satisfiable',
  417: 'Expectation Failed',
  418: "I'm a Teapot",
  421: 'Misdirected Request',
  422: 'Unprocessable Content',
  423: 'Locked',
  424: 'Failed Dependency',
  425: 'Too Early',
  426: 'Upgrade Required',
  428: 'Precondition Required',
  429: 'Too Many Requests',
  431: 'Request Header Fields Too Large',
  451: 'Unavailable For Legal Reasons',
  500: 'Internal Server Error',
  501: 'Not Implemented',
  502: 'Bad Gateway',
  503: 'Service Unavailable',
  504: 'Gateway Timeout',
  505: 'HTTP Version Not Supported',
  506: 'Variant Also Negotiates',
  507: 'Insufficient Storage',
  508: 'Loop Detected',
  510: 'Not Extended',
  511: 'Network Authentication Required',
};

export function standardStatusText(status: number): string {
  return Object.prototype.hasOwnProperty.call(STANDARD_STATUS_TEXT, status)
    ? STANDARD_STATUS_TEXT[status]
    : '';
}

const STRIPPED_FOR_APP_HEADERS = new Set([
  'content-security-policy-report-only',
  'origin-agent-cluster',
  'set-cookie',
  GATEWAY_INTERNAL_HEADERS.CONTENT_ENCODING,
  GATEWAY_INTERNAL_HEADERS.COOKIE_DELTA,
  GATEWAY_INTERNAL_HEADERS.SW_EVICTED,
  GATEWAY_INTERNAL_HEADERS.TUNNEL_UNAVAILABLE,
  'service-worker-allowed',
  'transfer-encoding',
  'connection',
  'keep-alive',
]);

/**
 * Strips the WebKit-only concurrent identical-URL Worker dedupe query segment (`__p2p_gw_wk=<n>`)
 * directly on raw query segments without re-encoding or mangling sibling parameters (`+`, `%2F`, UTF-8).
 */
export function stripGatewayWorkerDedupeParam(rawSearch: string): string {
  if (!rawSearch || rawSearch.charCodeAt(0) !== 0x3f /* '?' */) return rawSearch;
  const body = rawSearch.slice(1);
  if (!body || !body.includes('__p2p_gw_wk=')) return rawSearch;
  const parts = body.split('&');
  let changed = false;
  const kept: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    if (/^__p2p_gw_wk=\d+$/.test(parts[i])) {
      changed = true;
      continue;
    }
    kept.push(parts[i]);
  }
  if (!changed) return rawSearch;
  return kept.length > 0 ? `?${kept.join('&')}` : '';
}

/**
 * Strips the nested-Worker ES module marker query segment (`__p2p_gw_esm=1`) directly on raw
 * query segments without re-encoding or mangling sibling parameters (`+`, `%2F`, UTF-8).
 * Called strictly when `req.destination === 'worker'`.
 */
export function stripGatewayNestedEsmParam(rawSearch: string): {
  search: string;
  hasNestedEsmMarker: boolean;
} {
  if (!rawSearch || rawSearch.charCodeAt(0) !== 0x3f /* '?' */) {
    return { search: rawSearch, hasNestedEsmMarker: false };
  }
  const body = rawSearch.slice(1);
  if (!body || !body.includes('__p2p_gw_esm=')) {
    return { search: rawSearch, hasNestedEsmMarker: false };
  }
  const parts = body.split('&');
  let found = false;
  const kept: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    if (parts[i] === '__p2p_gw_esm=1') {
      found = true;
      continue;
    }
    kept.push(parts[i]);
  }
  if (!found) {
    return { search: rawSearch, hasNestedEsmMarker: false };
  }
  return {
    search: kept.length > 0 ? `?${kept.join('&')}` : '',
    hasNestedEsmMarker: true,
  };
}

const CSP_SOURCE_DIRECTIVES = new Set([
  'default-src',
  'script-src',
  'script-src-elem',
  'style-src',
  'style-src-elem',
  'img-src',
  'font-src',
  'connect-src',
  'media-src',
  'object-src',
  'frame-src',
  'child-src',
  'worker-src',
  'form-action',
  'manifest-src',
]);

// Charsets whose ASCII byte range (0x00..0x7F) is identical to UTF-8 so injecting ASCII `<script>` is safe.
const UTF8_COMPATIBLE_CHARSETS = new Set([
  '',
  'utf-8',
  'utf8',
  'us-ascii',
  'ascii',
  'iso-8859-1',
  'latin1',
  'latin-1',
  'windows-1252',
  'cp1252',
]);

function encodeRFC5987(str: string): string {
  try {
    return encodeURIComponent(str).replace(
      /['()*]/g,
      (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`
    );
  } catch {
    return encodeURIComponent(str.replace(/[\uD800-\uDFFF]/g, '_'));
  }
}

function makeAsciiFallbackFilename(orig: string): string {
  const dotIdx = orig.lastIndexOf('.');
  const candidateExt =
    dotIdx > 0 ? orig.slice(dotIdx).replace(/[^A-Za-z0-9._-]/g, '').slice(0, 16) : '';
  const rawExt = candidateExt.length > 1 ? candidateExt : '';
  let asciiStem = (dotIdx > 0 ? orig.slice(0, dotIdx) : orig)
    .replace(/[^\x20-\x7e]/g, '_')
    .replace(/["\\;/]/g, '_')
    .replace(/_+/g, '_')
    .replace(/^[\s_]+|[\s_]+$/g, '')
    .slice(0, 200)
    .trim();
  if (!asciiStem || /^\.+$/.test(asciiStem)) {
    asciiStem = 'download';
  }
  return `${asciiStem}${rawExt}`;
}

function decodeRFC5987FilenameValue(rawExtValue: string): string {
  const trimmed = rawExtValue.trim().replace(/^"(.*)"$/, '$1');
  const firstQuote = trimmed.indexOf("'");
  if (firstQuote < 0) return '';
  const secondQuote = trimmed.indexOf("'", firstQuote + 1);
  if (secondQuote < 0) return '';
  const encoded = trimmed.slice(secondQuote + 1).trim();
  if (!encoded) return '';
  try {
    return decodeURIComponent(encoded);
  } catch {
    return encoded;
  }
}

interface ContentDispositionParam {
  nameStart: number;
  name: string;
  valStart: number;
  end: number;
  value: string;
  rawValue: string;
}

function isAsciiOws(ch: string): boolean {
  return ch === ' ' || ch === '\t' || ch === '\r' || ch === '\n' || ch === '\f';
}

/**
 * Quote-aware RFC 6266 / RFC 9110 `;`-delimited Content-Disposition parameter parser.
 * Ignores `; filename=` / `; filename*=` substrings embedded inside another parameter's
 * quoted value (honoring `\"` and `\\` escapes) so parameter rewriting never unbalances quotes.
 */
function parseContentDispositionParams(cd: string): ContentDispositionParam[] {
  const params: ContentDispositionParam[] = [];
  const n = cd.length;
  let i = 0;

  while (i < n) {
    if (cd[i] === ';') {
      i++;
    }
    while (i < n && isAsciiOws(cd[i])) {
      i++;
    }
    const nameStart = i;
    while (i < n && cd[i] !== ';' && cd[i] !== '=' && cd[i] !== '"' && !isAsciiOws(cd[i])) {
      i++;
    }
    const rawName = cd.slice(nameStart, i);
    while (i < n && isAsciiOws(cd[i])) {
      i++;
    }
    if (i >= n || cd[i] !== '=') {
      let inQuote = false;
      let escaped = false;
      while (i < n) {
        const ch = cd[i];
        if (inQuote) {
          if (escaped) escaped = false;
          else if (ch === '\\') escaped = true;
          else if (ch === '"') inQuote = false;
        } else if (ch === '"') {
          inQuote = true;
        } else if (ch === ';') {
          break;
        }
        i++;
      }
      continue;
    }
    i++; // consume '='
    while (i < n && isAsciiOws(cd[i])) {
      i++;
    }
    const valStart = i;
    let value = '';
    if (i < n && cd[i] === '"') {
      i++; // consume opening '"'
      while (i < n) {
        const ch = cd[i++];
        if (ch === '\\') {
          if (i < n) value += cd[i++];
          else value += '\\';
        } else if (ch === '"') {
          break;
        } else {
          value += ch;
        }
      }
      let inQuote = false;
      let escaped = false;
      while (i < n) {
        const ch = cd[i];
        if (inQuote) {
          if (escaped) escaped = false;
          else if (ch === '\\') escaped = true;
          else if (ch === '"') inQuote = false;
        } else if (ch === '"') {
          inQuote = true;
        } else if (ch === ';') {
          break;
        }
        i++;
      }
    } else {
      let inQuote = false;
      let escaped = false;
      while (i < n) {
        const ch = cd[i];
        if (inQuote) {
          if (escaped) escaped = false;
          else if (ch === '\\') escaped = true;
          else if (ch === '"') inQuote = false;
        } else if (ch === '"') {
          inQuote = true;
        } else if (ch === ';') {
          break;
        }
        i++;
      }
      value = trimAscii(cd.slice(valStart, i));
    }
    const end = i;
    if (rawName) {
      params.push({
        nameStart,
        name: toAsciiLower(rawName),
        valStart,
        end,
        value,
        rawValue: cd.slice(valStart, end),
      });
    }
  }

  return params;
}

function ensureRfc6266AsciiFilenameFallback(cd: string): string {
  // RFC 6266 §4.3: pair RFC 5987 `filename*=` with an ASCII `filename="..."` fallback so
  // WebKit/Safari SW-synthesized `application/octet-stream` downloads never rewrite the extension to `.html`.
  const params = parseContentDispositionParams(cd);
  if (params.some((p) => p.name === 'filename')) return cd;
  const star = params.find((p) => p.name === 'filename*');
  if (!star) return cd;
  const decoded = decodeRFC5987FilenameValue(star.rawValue);
  if (!decoded) return cd;
  const fallback = makeAsciiFallbackFilename(decoded);
  return `${cd.slice(0, star.nameStart)}filename="${fallback}"; ${cd.slice(star.nameStart)}`;
}

export function sanitizeContentDisposition(raw: string): string {
  const cleaned = raw.replace(/[\x00-\x08\x0a-\x1f\x7f]/g, '');
  let hasNonAscii = false;
  for (let i = 0; i < cleaned.length; i++) {
    if (cleaned.charCodeAt(i) > 0x7e) {
      hasNonAscii = true;
      break;
    }
  }
  if (!hasNonAscii) {
    return ensureRfc6266AsciiFilenameFallback(cleaned);
  }

  const params = parseContentDispositionParams(cleaned);
  const hasFilenameStar = params.some((p) => p.name === 'filename*');
  let extractedName = '';
  let filenameReplaced = false;
  let filenameStarReplaced = false;
  let asciiHeader = '';
  let cursor = 0;

  for (const p of params) {
    if (p.name === 'filename' && !filenameReplaced) {
      filenameReplaced = true;
      extractedName = p.value;
      asciiHeader += cleaned.slice(cursor, p.valStart);
      asciiHeader += `"${makeAsciiFallbackFilename(p.value)}"`;
      cursor = p.end;
    } else if (p.name === 'filename*' && !filenameStarReplaced) {
      const m = /^([^';]*'[^';]*')([\s\S]*)$/.exec(p.rawValue);
      if (m) {
        filenameStarReplaced = true;
        let encoded = '';
        for (const ch of m[2]) {
          const cp = ch.codePointAt(0)!;
          encoded += cp >= 0x20 && cp <= 0x7e ? ch : encodeRFC5987(ch);
        }
        asciiHeader += cleaned.slice(cursor, p.valStart);
        asciiHeader += `${m[1]}${encoded}`;
        cursor = p.end;
      }
    }
  }
  asciiHeader += cleaned.slice(cursor);

  asciiHeader = asciiHeader.replace(/\t/g, ' ').replace(/[^\x20-\x7e]/g, '_');

  if (!hasFilenameStar && extractedName) {
    asciiHeader = `${asciiHeader}; filename*=UTF-8''${encodeRFC5987(extractedName)}`;
  }
  return ensureRfc6266AsciiFilenameFallback(asciiHeader);
}

const INLINE_DISPOSITION_RE = /^inline(?:[\t\n\f\r ]*;|$)/i;
const ATTACHMENT_DISPOSITION_RE = /^attachment(?:[\t\n\f\r ]*;|$)/i;

/**
 * Resolves all upstream `Content-Disposition` header values Fail-Closed under RFC 6266 §4.2:
 * - Never lets a trailing `inline` or empty header overwrite an earlier `attachment`/non-`inline` value.
 * - Single non-empty values MUST explicitly be `inline` or `attachment`; unknown, parameter-only
 *   (`filename="x.html"`), or leading-semicolon (`; filename="x.html"`) dispositions normalize
 *   Fail-Closed to `attachment` so Chromium can never render them inline while SW skips HTML patching.
 * - When multiple disposition values exist (separate headers or comma-joined outside quotes),
 *   permits `inline` ONLY if every value is balanced, identical, and explicitly `inline`; otherwise
 *   fails closed by preserving the first valid `attachment` value or synthesizing `attachment`.
 */
export function resolveEffectiveContentDisposition(values: string[]): string | null {
  if (values.length === 0) return null;
  const parts: string[] = [];
  let hasMalformed = false;
  let firstValidAttachment: string | null = null;
  for (const raw of values) {
    const cleaned = raw.replace(/[\x00-\x08\x0a-\x1f\x7f]/g, '');
    const split = splitHeaderOutsideQuotes(cleaned);
    if (!split.balanced) {
      hasMalformed = true;
      continue;
    }
    for (const part of split.parts) {
      const trimmed = trimAscii(part);
      parts.push(trimmed);
      if (firstValidAttachment === null && ATTACHMENT_DISPOSITION_RE.test(trimmed)) {
        firstValidAttachment = trimmed;
      }
    }
  }
  if (hasMalformed) {
    return firstValidAttachment ? sanitizeContentDisposition(firstValidAttachment) : 'attachment';
  }
  if (parts.length === 1) {
    const only = parts[0];
    if (!only) {
      return '';
    }
    if (INLINE_DISPOSITION_RE.test(only) || ATTACHMENT_DISPOSITION_RE.test(only)) {
      return sanitizeContentDisposition(only);
    }
    return 'attachment';
  }
  const first = parts[0];
  const allIdenticalInline =
    INLINE_DISPOSITION_RE.test(first) && parts.every((p) => p === first);
  if (allIdenticalInline) {
    return sanitizeContentDisposition(first);
  }
  return firstValidAttachment ? sanitizeContentDisposition(firstValidAttachment) : 'attachment';
}

function stripHeaderControlChars(value: string): string {
  return value.replace(/[\x00-\x08\x0a-\x1f\x7f]/g, '');
}

export function sanitizeResponseHeaderValue(name: string, value: string): string {
  const lower = name.toLowerCase();
  if (lower === 'content-disposition') {
    return sanitizeContentDisposition(value);
  }
  const percentEncodeUri = lower === 'location';
  let out = '';
  for (const ch of value) {
    const cp = ch.codePointAt(0)!;
    if (cp === 0x09 || (cp >= 0x20 && cp <= 0x7e)) {
      out += ch;
    } else if (cp >= 0x80) {
      if (percentEncodeUri) {
        // RFC 9110 §10.2.2: Location is an ASCII URI-reference (RFC 3986). Keep all non-ASCII
        // code points (>= 0x80, including U+0080..U+00FF) percent-encoded so 3xx redirects never
        // suffer Chromium SW Mojo UTF-8 doubling.
        try {
          out += encodeURIComponent(ch);
        } catch {
          out += '_';
        }
      } else {
        // Restore UTF-8 bytes as Fetch ByteString (0x80..0xF4, never CR/LF/NUL) matching standard
        // W3C Fetch / passthrough Service Worker `Response.headers` semantics across all U+0080+.
        const bytes = utf8Encoder.encode(ch);
        for (let i = 0; i < bytes.length; i++) {
          out += String.fromCharCode(bytes[i]);
        }
      }
    }
  }
  return out;
}

export interface SandboxCspAnalysis {
  hasSandbox: boolean;
  blocksSameOriginScripts: boolean;
  blocksSubframes: boolean;
}

export function hasSandboxCspDirective(cspValue: string): boolean {
  let found = false;
  forEachCspPolicy([cspValue], (dirs) => {
    if (dirs.some((d) => d.name === 'sandbox')) {
      found = true;
      return false;
    }
  });
  return found;
}

/**
 * Analyzes one or more Content-Security-Policy header values under W3C CSP3 multi-policy
 * intersection and first-directive-wins semantics:
 * - `blocksSameOriginScripts`: true if ANY policy's `sandbox` omits `allow-scripts` or `allow-same-origin`.
 * - `blocksSubframes`: true if ANY policy's effective frame directive (`frame-src` > `child-src` > `default-src`)
 *   is empty or strictly `'none'`.
 */
export function analyzeSandboxCsp(cspValues: string[]): SandboxCspAnalysis {
  let hasSandbox = false;
  let blocksSameOriginScripts = false;
  let blocksSubframes = false;

  forEachCspPolicy(cspValues, (parsedDirs) => {
    const dirs = new Map<string, string[]>();
    for (const dir of parsedDirs) {
      dirs.set(dir.name, dir.tokens.map(toAsciiLower));
    }

    const sandboxTokens = dirs.get('sandbox');
    if (sandboxTokens !== undefined) {
      hasSandbox = true;
      if (!sandboxTokens.includes('allow-scripts') || !sandboxTokens.includes('allow-same-origin')) {
        blocksSameOriginScripts = true;
      }
    }

    const frameTokens = dirs.get('frame-src') ?? dirs.get('child-src') ?? dirs.get('default-src');
    if (frameTokens !== undefined) {
      const blocksInPolicy =
        frameTokens.length === 0 || frameTokens.every((t) => t === "'none'");
      if (blocksInPolicy) {
        blocksSubframes = true;
      }
    }
  });

  return { hasSandbox, blocksSameOriginScripts, blocksSubframes };
}

/**
 * Strips only conflicting `frame-ancestors` (and HTTP-mode `upgrade-insecure-requests`) from a
 * no-script sandbox CSP while preserving all other directives and tokens (returns `rawValue`
 * verbatim when neither conflicting directive is present).
 */
function stripFrameAncestorsFromSandboxCsp(rawValue: string, isHttpSw: boolean): string {
  let needsStrip = false;
  forEachCspPolicy([rawValue], (dirs) => {
    if (
      dirs.some(
        (d) => d.name === 'frame-ancestors' || (isHttpSw && d.name === 'upgrade-insecure-requests')
      )
    ) {
      needsStrip = true;
      return false;
    }
  });
  if (!needsStrip) {
    return rawValue;
  }

  const outPolicies: string[] = [];
  forEachCspPolicy([rawValue], (dirs) => {
    const keptDirs: string[] = [];
    for (const dir of dirs) {
      if (dir.name === 'frame-ancestors') continue;
      if (isHttpSw && dir.name === 'upgrade-insecure-requests') continue;
      keptDirs.push(dir.raw);
    }
    if (keptDirs.length > 0) {
      outPolicies.push(keptDirs.join('; '));
    }
  });
  return outPolicies.join(', ');
}

function generateGatewayCspNonce(): string {
  if (typeof crypto === 'undefined' || typeof crypto.getRandomValues !== 'function') {
    throw new Error('WebCrypto getRandomValues unavailable for CSP nonce generation');
  }
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  let bin = '';
  for (let i = 0; i < buf.length; i++) {
    bin += String.fromCharCode(buf[i]);
  }
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function gatewayScriptSources(swOrigin?: string, forWorker = false): string[] {
  const safeOrigin = (swOrigin || '').replace(/\/+$/, '');
  if (!safeOrigin) return [];
  if (forWorker) {
    return [
      `${safeOrigin}${resolveWorkerEsmPatchAssetUrl()}`,
      `${safeOrigin}${resolvePatchAssetUrl()}`,
    ];
  }
  return [`${safeOrigin}${GATEWAY_BOOT_SCRIPT_PATH}`, `${safeOrigin}${resolvePatchAssetUrl()}`];
}

function extractPreferredCspNonce(cspValues: string[], forWorker = false): string | undefined {
  let found: string | undefined;
  for (const rawValue of cspValues) {
    if (analyzeSandboxCsp([rawValue]).blocksSameOriginScripts) continue;
    forEachCspPolicy([rawValue], (dirs) => {
      const hasScriptSrc = dirs.some((d) => d.name === 'script-src');
      const hasScriptSrcElem = dirs.some((d) => d.name === 'script-src-elem');
      const effectiveDirName = forWorker
        ? hasScriptSrc
          ? 'script-src'
          : 'default-src'
        : hasScriptSrcElem
          ? 'script-src-elem'
          : hasScriptSrc
            ? 'script-src'
            : 'default-src';
      for (const dir of dirs) {
        if (dir.name === effectiveDirName) {
          for (const tok of dir.tokens) {
            const m = CSP_NONCE_TOKEN_RE.exec(tok);
            if (m) {
              found = m[1];
              return false;
            }
          }
        }
      }
    });
    if (found !== undefined) return found;
  }
  return undefined;
}

function rewriteScriptDirectiveTokens(
  tokens: string[],
  state: {
    detectedNonce: string | undefined;
    gwSources: string[];
    forWorker: boolean;
  }
): { tokens: string[]; modified: boolean } {
  let dirNonce: string | undefined;
  let hasSelf = false;
  let hasWildcard = false;
  let hasStrictDynamic = false;
  let hasUnsafeInline = false;

  for (const tok of tokens) {
    const m = CSP_NONCE_TOKEN_RE.exec(tok);
    if (m && !dirNonce) {
      dirNonce = m[1];
    }
    const low = tok.toLowerCase();
    if (low === "'self'") hasSelf = true;
    else if (low === '*') hasWildcard = true;
    else if (low === "'strict-dynamic'") hasStrictDynamic = true;
    else if (low === "'unsafe-inline'") hasUnsafeInline = true;
  }

  if (dirNonce) {
    const needsWorkerUrlAllowance =
      state.forWorker &&
      state.gwSources.length > 0 &&
      (hasStrictDynamic || (!hasSelf && !hasWildcard));
    if (!state.detectedNonce || state.detectedNonce === dirNonce) {
      state.detectedNonce = dirNonce;
      if (!needsWorkerUrlAllowance) {
        return { tokens, modified: false };
      }
      const base = hasStrictDynamic
        ? tokens.filter((tok) => tok.toLowerCase() !== "'strict-dynamic'")
        : [...tokens];
      base.push(...state.gwSources);
      return { tokens: base, modified: true };
    }
    // Multi-header/comma-separated CSP with distinct nonces: permit the already-chosen
    // gateway script nonce alongside this policy's nonce so injected scripts pass ALL policies.
    const sharedTok = `'nonce-${state.detectedNonce}'`;
    const next = hasStrictDynamic && state.forWorker
      ? tokens.filter((tok) => tok.toLowerCase() !== "'strict-dynamic'")
      : [...tokens];
    if (!next.includes(sharedTok)) {
      next.push(sharedTok);
    }
    if (needsWorkerUrlAllowance) {
      next.push(...state.gwSources);
    }
    return { tokens: next, modified: true };
  }

  // Without `'strict-dynamic'`, existing `'self'` or `*` already permits same-origin gateway scripts.
  if (!hasStrictDynamic && (hasSelf || hasWildcard)) {
    return { tokens, modified: false };
  }

  // Under HTML `'strict-dynamic'`, CSP3 ignores URL host sources — generate/reuse a per-response nonce
  // while keeping `'strict-dynamic'` intact (`'strict-dynamic'` already disables `'unsafe-inline'`).
  if (hasStrictDynamic && !state.forWorker) {
    if (!state.detectedNonce) {
      state.detectedNonce = generateGatewayCspNonce();
    }
    const next = tokens.filter((tok) => tok.toLowerCase() !== "'none'");
    const nonceTok = `'nonce-${state.detectedNonce}'`;
    if (!next.includes(nonceTok)) {
      next.push(nonceTok);
    }
    return { tokens: next, modified: true };
  }

  // Restricted directive (e.g. `'none'`, `https://cdn.example`, `'unsafe-inline' https://cdn.example`):
  // strip `'none'` and permit ONLY the two exact gateway script URLs — never widening to `'self'`
  // (which would allow arbitrary same-origin `/probe.js`) and never injecting a nonce that would
  // disable upstream `'unsafe-inline'`.
  const next = tokens.filter((tok) => {
    const low = tok.toLowerCase();
    if (low === "'none'") return false;
    if (state.forWorker && low === "'strict-dynamic'") return false;
    return true;
  });
  if (state.gwSources.length > 0) {
    next.push(...state.gwSources);
    return { tokens: next, modified: true };
  }
  if (!hasUnsafeInline) {
    if (!state.detectedNonce) {
      state.detectedNonce = generateGatewayCspNonce();
    }
    next.push(`'nonce-${state.detectedNonce}'`);
  } else {
    next.unshift("'self'");
  }
  return { tokens: next, modified: true };
}

function objectTokensPermitSameOrigin(
  tokens: string[],
  swOrigin?: string,
  backendOrigin?: string
): boolean {
  if (tokens.length === 0) return false;
  const swScheme = swOrigin?.startsWith('https://')
    ? 'https:'
    : swOrigin?.startsWith('http://')
      ? 'http:'
      : '';
  const backendScheme = backendOrigin?.startsWith('https://')
    ? 'https:'
    : backendOrigin?.startsWith('http://')
      ? 'http:'
      : '';
  for (const tok of tokens) {
    const low = tok.toLowerCase();
    if (low === "'self'" || low === '*') return true;
    if (swScheme && low === swScheme) return true;
    if (backendScheme && low === backendScheme) return true;
  }
  return false;
}

const NON_FETCH_SOURCE_KEYWORDS = new Set([
  "'unsafe-inline'",
  "'unsafe-eval'",
  "'wasm-unsafe-eval'",
  "'strict-dynamic'",
  "'unsafe-hashes'",
  "'report-sample'",
]);

function stripNonFetchSourceKeywords(tokens: string[]): string[] {
  return tokens.filter((tok) => {
    const low = tok.toLowerCase();
    if (NON_FETCH_SOURCE_KEYWORDS.has(low)) return false;
    if (
      low.startsWith("'nonce-") ||
      low.startsWith("'sha256-") ||
      low.startsWith("'sha384-") ||
      low.startsWith("'sha512-")
    ) {
      return false;
    }
    return true;
  });
}

function anyPolicyBlocksSameOriginObjects(
  cspValues: string[],
  opts: { swOrigin?: string; backendOrigin?: string }
): boolean {
  const backendOrigin = toAsciiLower((opts.backendOrigin || '').replace(/\/+$/, ''));
  let blocked = false;
  forEachCspPolicy(cspValues, (dirs) => {
    let objectTokens: string[] | null = null;
    let defaultTokens: string[] | null = null;
    for (const dir of dirs) {
      if (dir.name === 'object-src' || dir.name === 'default-src') {
        const mapped = backendOrigin
          ? dir.tokens.map((tok) =>
              toAsciiLower(tok.replace(/\/+$/, '')) === backendOrigin ? "'self'" : tok
            )
          : dir.tokens;
        if (dir.name === 'object-src') objectTokens = mapped;
        else defaultTokens = mapped;
      }
    }
    const effective = objectTokens ?? defaultTokens;
    if (effective && !objectTokensPermitSameOrigin(effective, opts.swOrigin, backendOrigin)) {
      blocked = true;
      return false;
    }
  });
  return blocked;
}

/**
 * Rewrites an upstream non-sandbox Content-Security-Policy value so upstream XSS protections
 * remain intact while removing conflicting `frame-ancestors`, mapping `backendOrigin` -> `'self'`,
 * permitting `blob:` on `object-src` ONLY when upstream already allows same-origin/backend objects
 * (never relaxing `object-src 'none'` or `default-src 'none'`), and permitting ONLY the two exact
 * gateway script URLs (`/boot.js` + `/assets/patch.*.js`) or a per-response CSP nonce.
 */
export function rewriteUpstreamCsp(
  rawValue: string,
  opts: {
    swOrigin?: string;
    backendOrigin?: string;
    preferredNonce?: string;
    forWorker?: boolean;
    allowObjectBlobSynthesis?: boolean;
  } = {}
): { policy: string; scriptNonce?: string } {
  const backendOrigin = toAsciiLower((opts.backendOrigin || '').replace(/\/+$/, ''));
  let backendWsOrigin = '';
  if (backendOrigin) {
    try {
      const bu = new URL(backendOrigin);
      backendWsOrigin = `${bu.protocol === 'https:' ? 'wss:' : 'ws:'}//${toAsciiLower(bu.host)}`;
    } catch {
      // ignore invalid backendOrigin
    }
  }
  const isHttpSw = Boolean(opts.swOrigin && opts.swOrigin.startsWith('http://'));
  const forWorker = Boolean(opts.forWorker);
  const canSynthesizeObjectBlob =
    !forWorker &&
    opts.allowObjectBlobSynthesis !== false &&
    !anyPolicyBlocksSameOriginObjects([rawValue], {
      swOrigin: opts.swOrigin,
      backendOrigin: opts.backendOrigin,
    });
  const state = {
    detectedNonce: opts.preferredNonce ?? extractPreferredCspNonce([rawValue], forWorker),
    gwSources: gatewayScriptSources(opts.swOrigin, forWorker),
    forWorker,
  };

  const rewrittenPolicies: string[] = [];
  forEachCspPolicy([rawValue], (parsedDirs) => {
    const directives: Array<{ name: string; tokens: string[] }> = [];
    for (const dir of parsedDirs) {
      if (dir.name === 'frame-ancestors') continue;
      if (isHttpSw && dir.name === 'upgrade-insecure-requests') continue;
      directives.push({ name: dir.name, tokens: dir.tokens.slice() });
    }
    if (directives.length === 0) return;

    const hasScriptSrc = directives.some((d) => d.name === 'script-src');
    const hasScriptSrcElem = directives.some((d) => d.name === 'script-src-elem');

    // First map backendOrigin -> 'self' on source directives so effective object-src / frame-src
    // checks see the post-rewrite origins consistently regardless of directive ordering.
    for (const dir of directives) {
      if (CSP_SOURCE_DIRECTIVES.has(dir.name) && backendOrigin) {
        dir.tokens = dir.tokens.map((tok) => {
          const low = toAsciiLower(tok.replace(/\/+$/, ''));
          if (low === backendOrigin || (dir.name === 'connect-src' && backendWsOrigin && low === backendWsOrigin)) {
            return "'self'";
          }
          return tok;
        });
      }
    }

    const objectDir = directives.find((d) => d.name === 'object-src');
    const frameDir = directives.find((d) => d.name === 'frame-src');
    const childDir = directives.find((d) => d.name === 'child-src');
    const defaultDir = directives.find((d) => d.name === 'default-src');
    const effectiveObjectDir = objectDir ?? defaultDir;
    const effectiveFrameDir = frameDir ?? childDir ?? defaultDir;

    const renderedDirs: string[] = [];
    let synthesizedScriptDir: { name: string; tokens: string[] } | null = null;
    let synthesizedObjectDir: { name: string; tokens: string[] } | null = null;
    let synthesizedFrameDir: { name: string; tokens: string[] } | null = null;

    // F-06: Preserve upstream `object-src` / `frame-src` security while allowing `object_embed_patch.ts`
    // `blob:` rendering ONLY when upstream already permits same-origin/backend object loads across
    // ALL policies in the response (Chromium checks both `object-src` and `frame-src` for document
    // `<object>` such as SVG; never relax upstream `object-src 'none'`, `frame-src 'none'`, or `default-src 'none'`).
    if (
      canSynthesizeObjectBlob &&
      effectiveObjectDir &&
      objectTokensPermitSameOrigin(effectiveObjectDir.tokens, opts.swOrigin, backendOrigin)
    ) {
      if (!effectiveObjectDir.tokens.some((tok) => tok.toLowerCase() === 'blob:')) {
        if (objectDir) {
          objectDir.tokens = [...objectDir.tokens, 'blob:'];
        } else {
          synthesizedObjectDir = {
            name: 'object-src',
            tokens: [...stripNonFetchSourceKeywords(effectiveObjectDir.tokens), 'blob:'],
          };
        }
      }
      if (
        effectiveFrameDir &&
        objectTokensPermitSameOrigin(effectiveFrameDir.tokens, opts.swOrigin, backendOrigin) &&
        !effectiveFrameDir.tokens.some((tok) => tok.toLowerCase() === 'blob:')
      ) {
        if (frameDir) {
          frameDir.tokens = [...frameDir.tokens, 'blob:'];
        } else {
          synthesizedFrameDir = {
            name: 'frame-src',
            tokens: [...stripNonFetchSourceKeywords(effectiveFrameDir.tokens), 'blob:'],
          };
        }
      }
    }

    for (const dir of directives) {
      let tokens = dir.tokens;

      if (
        dir.name === 'default-src' &&
        (state.forWorker ? !hasScriptSrc : !hasScriptSrc && !hasScriptSrcElem)
      ) {
        // Keep `default-src` untouched (never relax `default-src 'none'` into `default-src 'self'`
        // which would open img-src/object-src/frame-src/connect-src). Synthesize a minimal
        // `script-src-elem` (HTML) or `script-src` (Workers, where importScripts ignores script-src-elem).
        const res = rewriteScriptDirectiveTokens(tokens, state);
        if (res.modified) {
          synthesizedScriptDir = {
            name: state.forWorker ? 'script-src' : 'script-src-elem',
            tokens: res.tokens,
          };
        }
      } else if (state.forWorker ? dir.name === 'script-src' : dir.name === 'script-src-elem' || (dir.name === 'script-src' && !hasScriptSrcElem)) {
        const res = rewriteScriptDirectiveTokens(tokens, state);
        tokens = res.tokens;
      }

      const deduped: string[] = [];
      for (const tok of tokens) {
        if (!deduped.includes(tok)) deduped.push(tok);
      }
      renderedDirs.push(deduped.length > 0 ? `${dir.name} ${deduped.join(' ')}` : dir.name);
    }

    for (const synth of [synthesizedScriptDir, synthesizedObjectDir, synthesizedFrameDir]) {
      if (!synth) continue;
      const deduped: string[] = [];
      for (const tok of synth.tokens) {
        if (!deduped.includes(tok)) deduped.push(tok);
      }
      renderedDirs.push(`${synth.name} ${deduped.join(' ')}`);
    }

    if (renderedDirs.length > 0) {
      rewrittenPolicies.push(renderedDirs.join('; '));
    }
  });

  return {
    policy: rewrittenPolicies.join(', '),
    scriptNonce: state.detectedNonce,
  };
}

export function buildSafeResponseHeaders(
  fields: HeaderField[],
  opts: {
    stripContentLength: boolean;
    stripContentEncoding?: boolean;
    stripEtag?: boolean;
    stripXFrameOptions?: boolean;
    rewriteCsp?: boolean;
    forWorker?: boolean;
    frameAncestorsOrigin?: string;
    originAgentCluster?: boolean;
    swOrigin?: string;
    backendOrigin?: string;
  }
): {
  headers: Headers;
  preserveFileSandboxCSP: boolean;
  blocksSubframes: boolean;
  scriptNonce?: string;
} {
  const headers = new Headers();
  const cspValues: string[] = [];
  const contentTypeValues: string[] = [];
  const contentDispositionValues: string[] = [];

  for (const f of fields) {
    const k = f.name.toLowerCase();
    if (k === 'content-security-policy') {
      cspValues.push(stripHeaderControlChars(f.value));
    } else if (k === 'content-type') {
      contentTypeValues.push(sanitizeResponseHeaderValue(k, f.value));
    } else if (k === 'content-disposition') {
      contentDispositionValues.push(f.value);
    }
  }
  const sandboxInfo = analyzeSandboxCsp(cspValues);
  const preserveFileSandboxCSP = sandboxInfo.blocksSameOriginScripts;
  const isHttpSw = Boolean(opts.swOrigin && opts.swOrigin.startsWith('http://'));

  const stripCE = opts.stripContentEncoding ?? opts.stripContentLength;
  const stripEtag = opts.stripEtag ?? opts.stripContentLength;
  const stripXfo = opts.stripXFrameOptions ?? Boolean(opts.frameAncestorsOrigin);
  const shouldRewriteCsp = opts.rewriteCsp !== false;
  // Pre-scan all upstream CSP headers for an existing reusable script nonce so multi-header
  // policies are completely order-independent, and suppress object-src/frame-src blob:
  // synthesis across all policies whenever any sibling policy blocks same-origin objects.
  let scriptNonce: string | undefined =
    shouldRewriteCsp && !preserveFileSandboxCSP
      ? extractPreferredCspNonce(cspValues, Boolean(opts.forWorker))
      : undefined;
  const allowObjectBlobSynthesis =
    !opts.forWorker &&
    !anyPolicyBlocksSameOriginObjects(cspValues, {
      swOrigin: opts.swOrigin,
      backendOrigin: opts.backendOrigin,
    });

  for (const f of fields) {
    const k = f.name.toLowerCase();
    if (STRIPPED_FOR_APP_HEADERS.has(k)) continue;
    if (stripXfo && k === 'x-frame-options') continue;
    if (opts.stripContentLength && k === 'content-length') continue;
    if (stripCE && k === 'content-encoding') continue;
    if (stripEtag && k === 'etag') continue;

    if (k === 'content-security-policy') {
      const cleanCsp = stripHeaderControlChars(f.value);
      if (!shouldRewriteCsp) {
        headers.append(k, sanitizeResponseHeaderValue(k, cleanCsp));
      } else if (preserveFileSandboxCSP) {
        const stripped = stripFrameAncestorsFromSandboxCsp(cleanCsp, isHttpSw);
        if (stripped) {
          headers.append(k, sanitizeResponseHeaderValue(k, stripped));
        }
      } else {
        const rewritten = rewriteUpstreamCsp(cleanCsp, {
          swOrigin: opts.swOrigin,
          backendOrigin: opts.backendOrigin,
          preferredNonce: scriptNonce,
          forWorker: opts.forWorker,
          allowObjectBlobSynthesis,
        });
        if (rewritten.scriptNonce && !scriptNonce) {
          scriptNonce = rewritten.scriptNonce;
        }
        if (rewritten.policy) {
          headers.append(k, sanitizeResponseHeaderValue(k, rewritten.policy));
        }
      }
      continue;
    }

    if (k === 'content-type' || k === 'content-disposition') {
      continue;
    }

    const safeVal = sanitizeResponseHeaderValue(k, f.value);
    if (SINGLE_VALUE_RESPONSE_HEADERS.has(k)) {
      headers.set(k, safeVal);
    } else {
      headers.append(k, safeVal);
    }
  }

  const resolvedContentType = resolveEffectiveContentType(contentTypeValues);
  if (resolvedContentType !== null) {
    headers.set('content-type', resolvedContentType);
  }
  const resolvedContentDisposition = resolveEffectiveContentDisposition(contentDispositionValues);
  if (resolvedContentDisposition !== null) {
    headers.set('content-disposition', resolvedContentDisposition);
  }

  // Enforce `frame-ancestors 'self' <portalOrigin>` and browser-native Zero-Leak
  // `object-src blob: data:` on all navigation & HTML responses (W3C CSP3 multi-policy
  // intersection: blocks `<object>`/`<embed>` SW-bypass network leaks across Blink, WebKit,
  // and Gecko while never relaxing an upstream `object-src 'none'`).
  if (opts.frameAncestorsOrigin) {
    headers.append(
      'content-security-policy',
      `frame-ancestors 'self' ${opts.frameAncestorsOrigin}; object-src blob: data:`
    );
  }

  // Tier 2 same-site isolation: request dedicated origin-keyed agent cluster on every response.
  if (opts.originAgentCluster) {
    headers.set('origin-agent-cluster', '?1');
  }

  if (!headers.has('referrer-policy')) {
    headers.set('referrer-policy', 'same-origin');
  }

  return {
    headers,
    preserveFileSandboxCSP,
    blocksSubframes: sandboxInfo.blocksSubframes,
    scriptNonce,
  };
}

export function parseCoepPolicy(headers: Headers): 'require-corp' | 'credentialless' | null {
  const raw = headers.get('cross-origin-embedder-policy');
  if (!raw) return null;
  // RFC 8941 Structured Field token is strictly lowercase (A3-11).
  const token = trimAscii(raw.split(';', 1)[0]);
  if (token === 'require-corp' || token === 'credentialless') {
    return token;
  }
  return null;
}

export function isCoopSameOrigin(headers: Headers): boolean {
  const raw = headers.get('cross-origin-opener-policy');
  if (!raw) return false;
  // RFC 8941 Structured Field token is strictly lowercase (A3-11).
  const token = trimAscii(raw.split(';', 1)[0]);
  return token === 'same-origin';
}

export function applyCoiIframeHeaders(headers: Headers): void {
  headers.set('cross-origin-resource-policy', 'cross-origin');
  // Portal `/?coi=1` enforces `COEP: require-corp` for Safari compatibility (WebKit does not
  // support `COEP: credentialless`), so normalize missing or `credentialless` COEP to `require-corp`
  // while preserving existing `require-corp; ...` parameters intact.
  if (parseCoepPolicy(headers) !== 'require-corp') {
    headers.set('cross-origin-embedder-policy', 'require-corp');
  }
}

function buildGatewayErrorResponse(
  body: string,
  status: number,
  coiIframe: boolean,
  transientUnavailable = false
): Response {
  const headers = new Headers({
    'content-type': 'text/plain; charset=utf-8',
    'cache-control': 'no-store',
  });
  if (transientUnavailable) {
    headers.set(GATEWAY_INTERNAL_HEADERS.TUNNEL_UNAVAILABLE, '1');
  }
  if (coiIframe) {
    applyCoiIframeHeaders(headers);
  }
  return new Response(body, { status, headers });
}

/**
 * Renders a zero-script, sandbox-CSP bilingual HTML card for navigation-mode (`request.mode === 'navigate'`)
 * gateway errors (`403`, `502`, `503`, `504`), avoiding raw `text/plain` developer messages in `appFrame`
 * while keeping non-navigate API/subresource responses as `text/plain`.
 */
export function buildGatewayNavErrorResponse(
  status: number,
  techDetail: string,
  coiIframe: boolean,
  portalOrigin?: string,
  retryPath?: string
): Response {
  const safeDetail = escapeHtmlText(techDetail.slice(0, 512));
  let titleZh = '连接暂时不可用';
  let titleEn = 'Connection Unavailable';
  let descZh = '无法从内网服务获取响应。请稍后重试，或检查目标服务是否正常运行。';
  let descEn = 'Could not get a response from the intranet service. Please retry or check whether the target service is running.';
  if (status === 403) {
    titleZh = '访问已拦截（安全沙箱限制）';
    titleEn = 'Access Blocked (Sandbox Policy)';
    descZh = '为保护隔离边界，请勿直接打开沙箱域名或跨站访问；请始终通过门户链接接入。';
    descEn = 'Direct sandbox access or cross-site navigation is blocked to preserve isolation. Please open the Portal link instead.';
  } else if (status === 503) {
    titleZh = '加密隧道正在恢复';
    titleEn = 'Encrypted Tunnel Reconnecting';
    descZh = 'P2P 连接暂时中断或正在恢复，等待几秒后点击重试即可继续。';
    descEn = 'The P2P tunnel is temporarily disconnected or recovering. Wait a moment and click Retry.';
  } else if (status === 504) {
    titleZh = '内网服务响应超时';
    titleEn = 'Upstream Service Timed Out';
    descZh = '内网目标服务长时间未响应，请检查服务负载后重试。';
    descEn = 'The intranet service did not respond in time. Please check the service and retry.';
  }

  let safeRetryHref = '';
  if (
    status !== 403 &&
    retryPath &&
    retryPath.startsWith('/') &&
    !/^\/[\\/]/.test(retryPath) &&
    !retryPath.startsWith(GATEWAY_ASSET_PREFIX)
  ) {
    try {
      if (new URL(retryPath, 'https://sandbox.invalid').origin === 'https://sandbox.invalid') {
        safeRetryHref = escapeHtmlText(retryPath.slice(0, 2048));
      }
    } catch {
      // ignore invalid retryPath
    }
  }
  const retryBtn = safeRetryHref
    ? `<div class="actions"><a class="btn primary" href="${safeRetryHref}">重试 / Retry</a></div>`
    : '';

  const html =
    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1">' +
    `<title>${status} ${titleEn} — WebRTC Gateway</title>` +
    '<style>' +
    'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;' +
    'background:#0b1020;color:#e6ecff;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:24px;box-sizing:border-box}' +
    '.card{max-width:520px;width:100%;background:#131b31;border:1px solid #2a375c;border-radius:14px;padding:24px;box-shadow:0 16px 40px rgba(0,0,0,.45)}' +
    '.code{display:inline-block;font-size:12px;font-weight:700;padding:2px 8px;border-radius:999px;background:rgba(239,68,68,.16);border:1px solid #ef4444;color:#fecaca;margin-bottom:10px}' +
    'h1{margin:0 0 10px;font-size:18px;color:#f8fafc}' +
    'p{margin:0 0 10px;font-size:14px;line-height:1.55;color:#cbd5e1}' +
    '.sub{color:#93a3c7;font-size:13px}' +
    'details{margin:14px 0 0;font-size:12px;color:#93a3c7}' +
    'summary{cursor:pointer;user-select:none}' +
    'code{display:block;margin-top:8px;padding:8px 10px;background:#0b1020;border:1px solid #2a375c;border-radius:8px;font-family:ui-monospace,monospace;word-break:break-word;color:#93c5fd}' +
    '.actions{margin-top:16px;display:flex;gap:10px;flex-wrap:wrap}' +
    '.btn{display:inline-block;padding:8px 16px;border-radius:8px;text-decoration:none;font-size:13px;font-weight:600;background:#3b82f6;color:#fff}' +
    '</style></head><body><main class="card">' +
    `<span class="code">HTTP ${status}</span>` +
    `<h1>${titleZh} · ${titleEn}</h1>` +
    `<p>${descZh}</p>` +
    `<p class="sub">${descEn}</p>` +
    retryBtn +
    `<details><summary>技术详情 / Technical details</summary><code>${safeDetail}</code></details>` +
    '</main></body></html>';

  const frameAncestors = portalOrigin ? `'self' ${portalOrigin}` : "'none'";
  const headers = new Headers({
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
    'content-security-policy': `default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors ${frameAncestors}`,
  });
  if (coiIframe) {
    applyCoiIframeHeaders(headers);
  }
  return new Response(html, { status, statusText: standardStatusText(status), headers });
}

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

const VALID_SEC_FETCH_MODES = new Set([
  'cors',
  'navigate',
  'no-cors',
  'same-origin',
  'websocket',
]);

const VALID_SEC_FETCH_DESTS = new Set([
  'audio',
  'audioworklet',
  'document',
  'embed',
  'empty',
  'font',
  'frame',
  'iframe',
  'image',
  'manifest',
  'object',
  'paintworklet',
  'report',
  'script',
  'serviceworker',
  'sharedworker',
  'style',
  'track',
  'video',
  'worker',
  'xslt',
]);

export function collectRequestHeaders(
  request: Request,
  swOrigin: string,
  extraMutations: ClientCookieMutation[],
  sameOriginClient: boolean,
  defaultAcceptLanguage?: string,
  isRootNavigation = false,
  backendOrigin = '',
  defaultUserAgent?: string
): {
  headers: HeaderField[];
  inlineMutations: ClientCookieMutation[];
  inlineMutationSeq: number;
  combinedMutations: ClientCookieMutation[];
  fetchCtx: number;
  credentialsOmit: boolean;
  uploadProgressId: string;
  declaredUploadTotal: number;
} {
  const credentialsOmit = request.credentials === 'omit';
  const method = (request.method || 'GET').toUpperCase();
  const isBodylessMethod = method === 'GET' || method === 'HEAD';
  const out: HeaderField[] = [];
  let inlineMutations: ClientCookieMutation[] = [];
  let inlineMutationSeq = 0;
  let hasReferer = false;
  let hasOrigin = false;
  let hasAcceptLanguage = false;
  let hasUserAgent = false;
  let hasContentLength = false;
  let hasSecFetchSite = false;
  let hasSecFetchMode = false;
  let hasSecFetchDest = false;
  let uploadProgressId = '';
  let declaredUploadTotal = 0;
  let hintedBodyLength: number | null = null;

  request.headers.forEach((value, name) => {
    const lower = name.toLowerCase();
    if (lower === GATEWAY_INTERNAL_HEADERS.TAB_ID) return;
    if (lower === UPLOAD_PROGRESS_HEADER) {
      if (sameOriginClient && isValidUploadId(value.trim())) {
        uploadProgressId = value.trim();
      }
      return;
    }
    if (lower === BODY_LENGTH_HEADER) {
      if (sameOriginClient && !isBodylessMethod) {
        hintedBodyLength = parseBodyLengthHeader(value);
      }
      return;
    }
    if (lower === GATEWAY_INTERNAL_HEADERS.COOKIE_SEQ) {
      const n = Number.parseInt(value, 10);
      if (Number.isFinite(n) && n > 0) inlineMutationSeq = n;
      return;
    }
    if (lower === GATEWAY_INTERNAL_HEADERS.COOKIE_MUTATIONS) {
      if (sameOriginClient && !credentialsOmit) {
        inlineMutations = inlineMutations.concat(decodeClientMutationsHeader(value));
      }
      return;
    }
    if (lower === 'content-length') {
      hasContentLength = true;
      const parsed = parseBodyLengthHeader(value);
      if (parsed !== null && parsed > 0) {
        declaredUploadTotal = parsed;
      }
    }
    if (lower === 'referer') hasReferer = true;
    if (lower === 'origin') hasOrigin = true;
    if (lower === 'accept-language') hasAcceptLanguage = true;
    if (lower === 'user-agent') hasUserAgent = true;
    if (lower === 'sec-fetch-site') hasSecFetchSite = true;
    if (lower === 'sec-fetch-mode') hasSecFetchMode = true;
    if (lower === 'sec-fetch-dest') hasSecFetchDest = true;
    // Fetch Headers stores UTF-8 Last-Event-ID bytes as Latin-1 ByteString code units;
    // restore UTF-8 string once before TLV UTF-8 encoding so non-ASCII event IDs never double-encode.
    let normalizedValue = lower === 'last-event-id' ? decodeUtf8ByteString(value) : value;
    if (lower === 'destination' && sameOriginClient && backendOrigin) {
      normalizedValue = rewriteSameOriginDestinationHeader(normalizedValue, swOrigin, backendOrigin);
    }
    out.push({ name: lower, value: normalizedValue });
  });

  if (
    !hasContentLength &&
    !isBodylessMethod &&
    hintedBodyLength !== null &&
    (hintedBodyLength === 0 || request.body !== null)
  ) {
    out.push({ name: 'content-length', value: String(hintedBodyLength) });
    if (hintedBodyLength > 0 && declaredUploadTotal === 0) {
      declaredUploadTotal = hintedBodyLength;
    }
  }

  // Synthesize W3C Fetch Metadata headers & same-origin Origin header (omitted from
  // FetchEvent.request.headers per Fetch §4.5 because browsers attach them at the post-SW HTTP
  // network layer). Never spoof `same-origin` or `Origin` when `sameOriginClient` is false,
  // and never overwrite an explicit `Origin` (including opaque `Origin: null`).
  if (!hasOrigin && sameOriginClient && !isBodylessMethod && swOrigin) {
    out.push({ name: 'origin', value: swOrigin });
  }
  if (!hasSecFetchSite) {
    out.push({ name: 'sec-fetch-site', value: sameOriginClient ? 'same-origin' : 'cross-site' });
  }
  const reqMode = (request.mode || '').toLowerCase();
  if (!hasSecFetchMode && VALID_SEC_FETCH_MODES.has(reqMode)) {
    out.push({ name: 'sec-fetch-mode', value: reqMode });
  }
  if (!hasSecFetchDest) {
    const rawDest = (request.destination || '').toLowerCase();
    const mappedDest =
      rawDest === '' ? 'empty' : isRootNavigation && rawDest === 'iframe' ? 'document' : rawDest;
    if (VALID_SEC_FETCH_DESTS.has(mappedDest)) {
      out.push({ name: 'sec-fetch-dest', value: mappedDest });
    }
  }

  if (!hasAcceptLanguage) {
    const acceptLang =
      defaultAcceptLanguage !== undefined ? defaultAcceptLanguage : buildAcceptLanguageHeader();
    if (acceptLang) {
      out.push({ name: 'accept-language', value: acceptLang });
    }
  }
  if (!hasUserAgent) {
    const ua =
      defaultUserAgent !== undefined ? buildUserAgentHeader(defaultUserAgent) : buildUserAgentHeader();
    if (ua) {
      out.push({ name: 'user-agent', value: ua });
    }
  }

  if (sameOriginClient && !hasReferer && request.referrer && request.referrer !== 'about:client') {
    try {
      const refUrl = new URL(request.referrer);
      if (refUrl.origin === swOrigin) {
        out.push({ name: 'referer', value: request.referrer });
      }
    } catch {
      // ignore invalid referrer
    }
  }

  const combinedMutations =
    sameOriginClient && !credentialsOmit ? extraMutations.concat(inlineMutations) : [];
  let fetchCtx = 0;
  if (sameOriginClient) {
    fetchCtx |= FetchCtxFlag.SAME_ORIGIN_CLIENT;
  }
  if (typeof DecompressionStream === 'function') {
    fetchCtx |= FetchCtxFlag.CLIENT_DECOMPRESS_GZIP;
  }
  if (credentialsOmit) {
    fetchCtx |= FetchCtxFlag.CREDENTIALS_OMIT;
  }
  return {
    headers: out,
    inlineMutations,
    inlineMutationSeq,
    combinedMutations,
    fetchCtx,
    credentialsOmit,
    uploadProgressId,
    declaredUploadTotal,
  };
}

export function isInjectableHtmlContentType(ct: string): boolean {
  const semi = ct.indexOf(';');
  const mime = trimAscii(semi >= 0 ? ct.slice(0, semi) : ct).toLowerCase();
  if (mime !== 'text/html') return false;
  if (semi < 0) return true;
  const cs = extractCharsetParam(ct.slice(semi)).toLowerCase();
  return UTF8_COMPATIBLE_CHARSETS.has(cs);
}

export function hasExplicitHttpCharset(ct: string): boolean {
  const semi = ct.indexOf(';');
  if (semi < 0) return false;
  return extractCharsetParam(ct.slice(semi)) !== '';
}

export function isAttachmentContentDisposition(cd: string): boolean {
  return /^[\t\n\f\r ]*attachment(?:[\t\n\f\r ]*;|$)/i.test(cd);
}

function deriveDownloadBasename(targetPath: string): string {
  const pathOnly = targetPath.split('?', 1)[0];
  const seg = pathOnly.slice(pathOnly.lastIndexOf('/') + 1);
  if (!seg) return 'download';
  try {
    const decoded = decodeURIComponent(seg).replace(/[\x00-\x1f\x7f/\\";]/g, '_').trim();
    return decoded || 'download';
  } catch {
    return seg.replace(/[\x00-\x1f\x7f/\\";]/g, '_').trim() || 'download';
  }
}

/**
 * Computes a safe `Content-Disposition: attachment` header for `/__p2p_gw__/download` 2xx responses:
 * - Preserves upstream `attachment` headers that already specify `filename` / `filename*` (RFC 6266).
 * - Uses explicit `<a download="name">` hint or upstream inline `filename*` / URL basename otherwise.
 */
export function buildDownloadContentDisposition(
  upstreamCD: string,
  explicitFilename: string,
  targetPath: string
): string {
  const safeHint = explicitFilename.replace(/[\x00-\x1f\x7f/\\";]/g, '_').trim();
  const hasFilenameParam = parseContentDispositionParams(upstreamCD).some(
    (p) => p.name === 'filename' || p.name === 'filename*'
  );
  if (upstreamCD && isAttachmentContentDisposition(upstreamCD) && hasFilenameParam) {
    return sanitizeContentDisposition(upstreamCD);
  }
  if (!safeHint && upstreamCD && hasFilenameParam) {
    const asAttachment = upstreamCD.replace(/^[\t\n\f\r ]*inline(?=[\t\n\f\r ]*;|$)/i, 'attachment');
    if (isAttachmentContentDisposition(asAttachment)) {
      return sanitizeContentDisposition(asAttachment);
    }
  }
  const chosen = safeHint || deriveDownloadBasename(targetPath);
  return sanitizeContentDisposition(`attachment; filename="${chosen}"`);
}

function isJavaScriptContentType(ct: string): boolean {
  const lower = ct.toLowerCase();
  return (
    lower.includes('javascript') ||
    lower.includes('ecmascript') ||
    lower.includes('application/x-javascript')
  );
}

/**
 * Evaluates ALL `Content-Encoding` header values (comma-separated or repeated headers)
 * to determine whether any undecoded encoding remains after optional gzip tunnel decompression.
 */
export function hasUndecodedContentEncoding(values: string[], decompressGzip: boolean): boolean {
  const tokens: string[] = [];
  for (const raw of values) {
    for (const part of raw.split(',')) {
      const tok = trimAscii(part).toLowerCase();
      if (tok && tok !== 'identity') {
        tokens.push(tok);
      }
    }
  }
  if (tokens.length === 0) return false;
  if (!decompressGzip) return true;
  // When tunnel decompresses a single gzip layer, any additional/different encoding (e.g. `br, gzip`) remains undecoded.
  if (tokens.length > 1) return true;
  return tokens[0] !== 'gzip' && tokens[0] !== 'x-gzip';
}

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

function escapeHtmlText(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function extractFilenameFromContentDisposition(cd: string): string {
  if (!cd) return '';
  const params = parseContentDispositionParams(cd);
  const star = params.find((p) => p.name === 'filename*');
  if (star) {
    const dec = decodeRFC5987FilenameValue(star.rawValue).replace(/[\x00-\x1f\x7f/\\]/g, '').trim();
    if (dec) return dec.slice(0, 180);
  }
  const plain = params.find((p) => p.name === 'filename');
  if (!plain) return '';
  return plain.value.replace(/[\x00-\x1f\x7f/\\"]/g, '').trim().slice(0, 180);
}

/**
 * Prevents root `appFrame` cross-origin 3xx redirects from hitting Portal's Fail-Closed
 * `CSP: frame-src <sandboxOrigin>` and wedging the iframe on `chrome-error://chromewebdata/`.
 * Returns `null` for same-origin redirects (which the browser follows normally inside `appFrame`),
 * or a zero-script sandbox-origin interstitial Response with safe `_blank noopener,noreferrer`
 * external link (HTTP(S) only) and a same-origin Return link.
 */
export function buildCrossOriginRedirectInterstitial(
  rawLocation: string,
  reqUrl: string,
  referrer: string,
  swOrigin: string,
  portalOrigin: string,
  originAgentCluster = false,
  coiMode = false
): Response | null {
  const cleaned = decodeUtf8ByteString(rawLocation).replace(/[\t\r\n]/g, '').trim();
  if (!cleaned) return null;

  let parsed: URL | null = null;
  let isSafeExternalHttp = false;
  try {
    parsed = new URL(cleaned, reqUrl);
    isSafeExternalHttp = parsed.protocol === 'http:' || parsed.protocol === 'https:';
    if (isSafeExternalHttp && parsed.origin === swOrigin) {
      return null;
    }
  } catch {
    // Malformed / unparseable Location — block cleanly instead of handing it to frame navigation.
    parsed = null;
  }

  let safeBackPath = '/';
  if (referrer && referrer !== 'about:client') {
    try {
      const refUrl = new URL(referrer);
      if (
        refUrl.origin === swOrigin &&
        refUrl.pathname.startsWith('/') &&
        !refUrl.pathname.startsWith('//') &&
        !refUrl.pathname.startsWith(GATEWAY_ASSET_PREFIX)
      ) {
        safeBackPath = `${refUrl.pathname}${extractRawSearch(refUrl)}` || '/';
      }
    } catch {
      safeBackPath = '/';
    }
  }

  const displayTarget = parsed ? parsed.href : cleaned;
  const escapedTarget = escapeHtmlText(displayTarget.slice(0, 2048));
  const escapedBack = escapeHtmlText(safeBackPath);
  const openBtn = isSafeExternalHttp && parsed
    ? `<a class="btn primary" href="${escapeHtmlText(parsed.href)}" target="_blank" rel="noopener noreferrer">Open External URL / 在新标签页打开</a>`
    : '';

  const html =
    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>External Redirect Blocked — WebRTC Gateway</title>' +
    '<style>' +
    'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;' +
    'background:#0b1020;color:#e6ecff;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:24px;box-sizing:border-box}' +
    '.card{max-width:560px;width:100%;background:#131b31;border:1px solid #2a375c;border-radius:14px;padding:24px;box-shadow:0 16px 40px rgba(0,0,0,.45)}' +
    'h1{margin:0 0 10px;font-size:18px;color:#f8fafc}' +
    'p{margin:0 0 10px;font-size:14px;line-height:1.55;color:#cbd5e1}' +
    '.sub{margin:0 0 14px;font-size:13px;color:#93a3c7}' +
    '.url{background:#0b1020;border:1px solid #2a375c;border-radius:8px;padding:10px 12px;font-family:ui-monospace,monospace;font-size:12px;word-break:break-all;color:#93c5fd;margin:0 0 18px}' +
    '.actions{display:flex;gap:10px;flex-wrap:wrap}' +
    '.btn{display:inline-block;padding:8px 14px;border-radius:8px;text-decoration:none;font-size:13px;font-weight:600;border:1px solid #2a375c;color:#e6ecff;background:#1a2442}' +
    '.btn.primary{background:#3b82f6;border-color:#3b82f6;color:#fff}' +
    '</style></head><body><main class="card">' +
    '<h1>外部跨域跳转已拦截 · External Redirect Blocked</h1>' +
    '<p>目标应用试图跳转到外部站点。为保障浏览器沙箱隔离，网关已阻止当前窗口直接跳转，你可以选择在新标签页中打开。</p>' +
    '<p class="sub">The proxied app redirected to an external origin outside this sandbox. To preserve isolation, WebRTC Gateway did not navigate this frame directly.</p>' +
    `<div class="url">${escapedTarget}</div>` +
    `<div class="actions">${openBtn}<a class="btn" href="${escapedBack}">返回应用 / Return to App</a></div>` +
    '</main></body></html>';

  const headers = new Headers({
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
    'content-security-policy': `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self' ${portalOrigin}`,
  });
  if (originAgentCluster) {
    headers.set('origin-agent-cluster', '?1');
  }
  if (coiMode) {
    applyCoiIframeHeaders(headers);
  }
  return new Response(html, { status: 200, statusText: 'OK', headers });
}

export function buildSwEvictedResponse(
  isNavigate: boolean,
  allowedPortalOrigins: readonly string[] = []
): Response {
  if (isNavigate) {
    const origins: string[] = [];
    for (const rawOrigin of allowedPortalOrigins) {
      if (typeof rawOrigin !== 'string') continue;
      try {
        const u = new URL(rawOrigin);
        if ((u.protocol === 'http:' || u.protocol === 'https:') && u.origin === rawOrigin) {
          origins.push(u.origin);
        }
      } catch {
        // ignore invalid origin
      }
    }
    const frameAncestors = origins.length > 0 ? `'self' ${origins.join(' ')}` : "'none'";
    const originsJson = JSON.stringify(origins).replace(/</g, '\\u003c');
    const html =
      '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">' +
      '<meta name="viewport" content="width=device-width,initial-scale=1">' +
      '<title>正在恢复连接… · Reconnecting…</title>' +
      '<style>' +
      'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;' +
      'background:#0b1020;color:#e6ecff;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:24px;box-sizing:border-box}' +
      '.card{max-width:420px;width:100%;background:#131b31;border:1px solid #2a375c;border-radius:14px;padding:24px;text-align:center}' +
      'h1{margin:0 0 8px;font-size:16px;color:#f8fafc}' +
      'p{margin:0 0 8px;font-size:13px;color:#cbd5e1;line-height:1.5}' +
      '.sub{margin:0;font-size:12px;color:#93a3c7}' +
      '</style></head><body><main class="card">' +
      '<h1>正在恢复加密连接… · Reconnecting…</h1>' +
      '<p>浏览器刚刚唤醒了后台沙箱，正在自动重新挂载应用页面。</p>' +
      '<p class="sub">The browser woke the background sandbox and is automatically re-mounting the app.</p>' +
      `<script>try{var t=window.top&&window.top!==window?window.top:window.parent,o=${originsJson};if(t&&t!==window){var p={type:"P2P_SW_EVICTED",path:location.pathname+location.search+location.hash};for(var i=0;i<o.length;i++){try{t.postMessage(p,o[i])}catch{}}}}catch{}</script>` +
      '</main></body></html>';
    return new Response(html, {
      status: 503,
      headers: {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'content-security-policy': `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors ${frameAncestors}`,
        'cross-origin-resource-policy': 'cross-origin',
        'cross-origin-embedder-policy': 'require-corp',
        [GATEWAY_INTERNAL_HEADERS.SW_EVICTED]: '1',
      },
    });
  }
  return new Response('Service Worker session evicted — reconnecting', {
    status: 503,
    headers: {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store',
      [GATEWAY_INTERNAL_HEADERS.SW_EVICTED]: '1',
    },
  });
}

/**
 * Shared DeadBridgePortError recovery helper for both `/__p2p_gw__/download` and normal
 * `handleFetchEvent` requests. Notifies only live clients snapshotted from THIS tab before
 * eviction (never touching healthy sibling Tier 2 tabs), ensures Workers/srcdoc callers also
 * wake their owning window client, and unconditionally returns auto-recovering eviction HTML
 * for navigations even when `event.clientId === ''` (reload / `/enter`).
 */
async function recoverFromDeadBridgePort(
  swScope: ServiceWorkerGlobalScope,
  registry: SessionRegistry,
  sessionClientIds: string[],
  callerClientId: string,
  isNavigate: boolean
): Promise<Response> {
  const candidateIds = new Set<string>(sessionClientIds);
  if (callerClientId) candidateIds.add(callerClientId);

  let notifiedWindow = false;
  for (const cid of candidateIds) {
    const c = await registry.isLiveNestedAppClient(swScope, cid);
    if (!c) continue;
    const isTopAppWindow =
      c.type === 'window' && c.url !== 'about:srcdoc' && c.url !== 'about:blank';
    if (isTopAppWindow || cid === callerClientId) {
      try {
        c.postMessage({ type: 'P2P_SW_EVICTED' });
        if (isTopAppWindow) notifiedWindow = true;
      } catch {
        // ignore
      }
    }
  }
  if (!notifiedWindow && registry.getActiveSessionCount() === 0) {
    const liveWin = await registry.findAnyLiveNestedAppClient(swScope);
    if (liveWin) {
      try {
        liveWin.postMessage({ type: 'P2P_SW_EVICTED' });
      } catch {
        // ignore
      }
    }
  }
  return buildSwEvictedResponse(isNavigate, registry.getAllowedPortalOrigins());
}

/**
 * Resolves a 3xx `Location` header from `/__p2p_gw__/download` against `(currentTarget, swOrigin)`
 * so same-origin absolute URLs and directory-relative redirects (`../final.zip`) work cleanly
 * while rejecting cross-origin, credentialed, gateway-internal, non-HTTP(S), backslash, and
 * control-character targets Fail-Closed.
 */
export function resolveSameOriginDownloadRedirect(
  rawLocation: string,
  currentTarget: string,
  swOrigin: string
): string | null {
  if (!rawLocation || typeof rawLocation !== 'string') return null;
  const cleaned = decodeUtf8ByteString(rawLocation).trim();
  if (!cleaned) return null;
  for (let i = 0; i < cleaned.length; i++) {
    const c = cleaned.charCodeAt(i);
    if (c < 0x20 || c === 0x7f || c === 0x5c) {
      return null;
    }
  }
  try {
    const base = new URL(currentTarget || '/', swOrigin);
    const parsed = new URL(cleaned, base);
    if (
      (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
      parsed.origin !== swOrigin ||
      parsed.username ||
      parsed.password
    ) {
      return null;
    }
    return sanitizeGatewaySubTarget(`${parsed.pathname}${extractRawSearch(parsed)}`);
  } catch {
    return null;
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

/**
 * Serves streaming `<a download>` downloads via `/__p2p_gw__/download?token=<128-bit-nonce>`.
 * Prevents Chromium's `<a download>` SW-bypass from leaking download paths to the signaling
 * server, enforces strictly single-use tokens bound to `(tabId, target)`, streams O(1) memory
 * straight into the browser download manager, and follows bounded same-origin 3xx redirects.
 */
export async function handleDownloadRequest(
  swScope: ServiceWorkerGlobalScope,
  registry: SessionRegistry,
  event: FetchEvent
): Promise<Response> {
  const req = event.request;
  const reqUrl = new URL(req.url);
  if (
    req.method.toUpperCase() !== 'GET' ||
    req.mode !== 'navigate' ||
    req.destination !== 'iframe'
  ) {
    return new Response('Forbidden: download requires iframe GET navigation', {
      status: 403,
      headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
    });
  }

  const token = reqUrl.searchParams.get('token') || '';
  const consumed = registry.consumeDownloadToken(token);
  if (!consumed) {
    return new Response('Forbidden: invalid or expired download token', {
      status: 403,
      headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
    });
  }

  const { session, target, filename, redirectsLeft } = consumed;
  // Snapshot this tab's bound clients before executeTunnelRequest may evict a dead bridgePort,
  // preventing Tier 2 cross-tab eviction signals from ever hitting healthy sibling tabs (P2-3).
  const sessionClientIds = Array.from(
    new Set([session.rootClientId, ...session.clientIds].filter(Boolean))
  );
  const {
    headers: reqHeaders,
    inlineMutations,
    inlineMutationSeq,
    fetchCtx,
    credentialsOmit,
  } = collectRequestHeaders(
    req,
    swScope.location.origin,
    [],
    true,
    undefined,
    true,
    session.meta.backendOrigin
  );

  const cookieBatch = !credentialsOmit
    ? session.cookieMirror.prepareOutboundBatch(inlineMutations)
    : null;
  const combinedMutations = cookieBatch ? cookieBatch.mutations : [];
  const commitMutationsOnAck = () => {
    if (!cookieBatch) return;
    const inlineDeltas = cookieBatch.commit({
      clientId: event.clientId,
      seq: inlineMutationSeq,
    });
    if (inlineDeltas.length > 0) {
      event.waitUntil(
        broadcastClientCookieDeltas(swScope, session, event.clientId, inlineDeltas).catch(() => {})
      );
    }
  };

  let activeSession = session;
  let tunnelResp;
  try {
    const res = await executeTunnelRequest(
      swScope,
      registry,
      session,
      req,
      target,
      reqHeaders,
      fetchCtx,
      combinedMutations,
      commitMutationsOnAck
    );
    activeSession = res.session;
    tunnelResp = res.response;
  } catch (err) {
    if (err instanceof DeadBridgePortError) {
      return recoverFromDeadBridgePort(swScope, registry, sessionClientIds, event.clientId, false);
    }
    const msg = err instanceof Error ? err.message : 'Tunnel download failed';
    return new Response(msg, {
      status: 502,
      headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
    });
  }

  event.waitUntil(tunnelResp.done);

  try {
    const status = tunnelResp.status;
    if (status < 200 || status > 599) {
      tunnelResp.cancel();
      return new Response(`Invalid upstream HTTP status: ${status}`, {
        status: 502,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
      });
    }

    const deltas = credentialsOmit ? [] : tunnelResp.cookieDeltas;
    if (deltas.length > 0) {
      activeSession.cookieMirror.applyDeltas(deltas);
      await syncCookieDeltasToClients(
        swScope,
        '',
        activeSession.clientIds,
        deltas,
        event.resultingClientId
      );
    }

    // Follow bounded same-origin 3xx redirects while keeping the download route & filename hint.
    if (status === 301 || status === 302 || status === 303 || status === 307 || status === 308) {
      let locField: HeaderField | undefined;
      for (const h of tunnelResp.headers) {
        if (h.name.toLowerCase() === 'location') {
          locField = h;
        }
      }
      tunnelResp.cancel();
      if (!locField) {
        return new Response('Upstream redirect missing Location header', {
          status: 502,
          headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
        });
      }
      const nextTarget = resolveSameOriginDownloadRedirect(
        locField.value,
        target,
        swScope.location.origin
      );
      if (!nextTarget) {
        return new Response('Forbidden: cross-origin download redirect blocked', {
          status: 403,
          headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
        });
      }
      if (redirectsLeft <= 0) {
        return new Response('Too many download redirects', {
          status: 502,
          headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
        });
      }
      const nextToken = registry.registerDownloadToken(
        activeSession.tabId,
        nextTarget,
        filename,
        redirectsLeft - 1
      );
      if (!nextToken) {
        return new Response('Forbidden: download session unavailable', {
          status: 403,
          headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
        });
      }
      const redirHeaders: Record<string, string> = {
        location: `${GATEWAY_DOWNLOAD_PATH}?token=${encodeURIComponent(nextToken)}`,
        'cache-control': 'no-store',
      };
      if (activeSession.meta.portalCrossOriginIsolated) {
        redirHeaders['cross-origin-resource-policy'] = 'cross-origin';
        redirHeaders['cross-origin-embedder-policy'] = 'require-corp';
      }
      return new Response(null, {
        status: 302,
        headers: redirHeaders,
      });
    }

    // P1-2: Never render unpatched upstream active HTML inside `/__p2p_gw__/download` on non-2xx!
    // Doing so would expose raw `navigator.serviceWorker` & real browser cookies in the hidden iframe,
    // or strand `appFrame` under `frame-src 'none'` fallback (`location.assign`).
    if (status < 200 || status >= 300) {
      tunnelResp.cancel();
      if (event.clientId && registry.isBoundClient(event.clientId)) {
        // Same-frame fallback under upstream `frame-src 'none'`: 204 preserves current appFrame document intact.
        const noContentHeaders: Record<string, string> = { 'cache-control': 'no-store' };
        if (activeSession.meta.portalCrossOriginIsolated) {
          noContentHeaders['cross-origin-resource-policy'] = 'cross-origin';
          noContentHeaders['cross-origin-embedder-policy'] = 'require-corp';
        }
        return new Response(null, {
          status: 204,
          headers: noContentHeaders,
        });
      }
      const errHeaders: Record<string, string> = {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'no-store',
        'content-security-policy': `sandbox; frame-ancestors 'self' ${activeSession.portalOrigin}`,
      };
      if (activeSession.meta.portalCrossOriginIsolated) {
        errHeaders['cross-origin-resource-policy'] = 'cross-origin';
        errHeaders['cross-origin-embedder-policy'] = 'require-corp';
      }
      return new Response(`Download failed (HTTP ${status})`, {
        status,
        headers: errHeaders,
      });
    }

    const isNullBody = status === 204 || status === 205 || status === 304;
    const decompressGzip = (tunnelResp.respFlags & RespFlag.DECOMPRESS_GZIP) !== 0;
    const cdValues: string[] = [];
    let hasUpstreamCE = false;
    for (const f of tunnelResp.headers) {
      const lk = f.name.toLowerCase();
      if (lk === 'content-disposition') {
        cdValues.push(f.value);
      } else if (lk === 'content-encoding') {
        hasUpstreamCE = true;
      }
    }
    const upstreamCD = resolveEffectiveContentDisposition(cdValues) ?? '';

    const { headers } = buildSafeResponseHeaders(tunnelResp.headers, {
      stripContentLength: decompressGzip && hasUpstreamCE,
      stripContentEncoding: decompressGzip,
      stripEtag: false,
      frameAncestorsOrigin: activeSession.portalOrigin,
      originAgentCluster: Boolean(activeSession.meta.sameSiteMode),
      swOrigin: swScope.location.origin,
      backendOrigin: activeSession.meta.backendOrigin,
    });

    headers.set('content-disposition', buildDownloadContentDisposition(upstreamCD, filename, target));
    if (activeSession.meta.portalCrossOriginIsolated) {
      applyCoiIframeHeaders(headers);
    }

    const statusText = standardStatusText(status);
    if (isNullBody || !tunnelResp.bodyStream) {
      if (isNullBody && tunnelResp.bodyStream) {
        tunnelResp.cancel();
      }
      return new Response(null, { status, statusText, headers });
    }

    let body: ReadableStream<Uint8Array> = tunnelResp.bodyStream;
    if (decompressGzip) {
      body = pipeThroughBoundedDecompression(body, 'gzip');
    }
    return new Response(body, { status, statusText, headers });
  } catch (err) {
    tunnelResp.cancel();
    const msg = err instanceof Error ? err.message : 'Failed to build gateway download response';
    return new Response(`Gateway download error: ${msg}`, {
      status: 502,
      headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
    });
  }
}

export async function handleFetchEvent(
  swScope: ServiceWorkerGlobalScope,
  registry: SessionRegistry,
  event: FetchEvent
): Promise<Response> {
  const req = event.request;
  const reqUrl = new URL(req.url);

  event.waitUntil(registry.maybePruneClosedClients(swScope).catch(() => {}));

  const replacesClientId = (event as FetchEvent & { replacesClientId?: string }).replacesClientId || '';
  const reqRawSearch = extractRawSearch(reqUrl);
  const reqRawTarget = `${reqUrl.pathname}${reqRawSearch}`;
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
  if (
    !auth.allowed &&
    req.mode === 'navigate' &&
    req.destination === 'iframe' &&
    registry.getActiveSessionCount() > 1
  ) {
    await registry.pruneDeadSessions(swScope);
    auth = authorizeFetchRequest(registry, authInput);
  }
  if (auth.allowed && req.mode === 'navigate' && req.destination === 'iframe') {
    // P1-1: Immediately clear any matching child-nav expectation when an already-bound child
    // iframe succeeds via clientId / replacesClientId so no 3s dangling token remains open.
    // P2-1: On engines lacking replacesClientId (Firefox/WebKit), if a same-frame root
    // `<form method="POST">` authorized via clientId before `beforeunload` arrived, promote
    // `resultingClientId` to `rootClientId` using the cleared expectation's trusted `isRoot` flag.
    const cleared = registry.clearChildNavExpectation(
      auth.session.tabId,
      `${reqUrl.pathname}${extractRawSearch(reqUrl)}`,
      req.method
    );
    if (!replacesClientId && cleared?.isRoot && event.resultingClientId) {
      registry.bindClient(event.resultingClientId, auth.session.tabId, true);
    } else if (
      !replacesClientId &&
      !cleared &&
      event.clientId &&
      event.resultingClientId &&
      auth.session.rootClientId === event.clientId &&
      event.resultingClientId !== auth.session.rootClientId
    ) {
      // On engines lacking W3C `FetchEvent.replacesClientId` (Chromium 118+, Firefox, Safari),
      // `beforeunload`'s `P2P_EXPECT_NAV` postMessage can arrive ~1–5 ms after the same-frame
      // navigation `FetchEvent` on a separate IPC channel. Wait boundedly (~80 ms, waking
      // immediately when `P2P_EXPECT_NAV` arrives) so root navigations retain `rootClientId` and
      // `Sec-Fetch-Dest: document` without letting child iframes hijack `rootClientId`.
      const expectedRoot = await registry.waitForExpectedRootNav(
        auth.session.tabId,
        event.clientId
      );
      if (expectedRoot && registry.getSessionByTabId(auth.session.tabId) === auth.session) {
        registry.bindClient(event.resultingClientId, auth.session.tabId, true);
      }
    }
  }
  if (!auth.allowed && req.destination !== 'document') {
    // Same-origin child iframe navigation (initial HTML, <a/form target>, dynamic iframe.src):
    // Chromium omits both clientId and replacesClientId on initial child iframe navigations.
    if (req.mode === 'navigate' && req.destination === 'iframe') {
      const childTarget = `${reqUrl.pathname}${extractRawSearch(reqUrl)}`;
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
      if (childMatch) {
        if (event.resultingClientId) {
          registry.bindClient(event.resultingClientId, childMatch.session.tabId, childMatch.isRoot);
        }
        auth = { allowed: true, session: childMatch.session, sameOriginClient: true };
      }
    } else if (req.mode !== 'navigate' && event.clientId) {
      // Inherited same-origin subcontexts (blob: Classic/Module Worker, about:srcdoc / about:blank / blob: iframe)
      // never trigger an initial SW fetch; bind strictly via SW clients inspection + tabId disambiguation.
      const inheritedSess = await registry.resolveInheritedSubcontextSession(
        swScope,
        event.clientId,
        req.referrer
      );
      if (inheritedSess) {
        auth = { allowed: true, session: inheritedSess, sameOriginClient: true };
      }
    }
  }
  if (!auth.allowed) {
    // Emit per-tab P2P_SW_EVICTED recovery hint whenever an existing live nested appFrame/worker
    // lost its session binding — including iframe reload/back/forward where event.clientId is ""
    // (checking replacesClientId or live nested clients on empty-registry same-origin reloads).
    if (req.destination !== 'document') {
      const callerId = event.clientId || replacesClientId;
      let liveCaller = callerId
        ? await registry.isLiveNestedAppClient(swScope, callerId)
        : null;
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
      if (liveCaller) {
        try {
          liveCaller.postMessage({ type: 'P2P_SW_EVICTED' });
        } catch {
          // ignore
        }
        // Workers & srcdoc frames don't run the Portal eviction bridge; also notify a live appFrame window!
        if (
          liveCaller.type !== 'window' ||
          liveCaller.url === 'about:srcdoc' ||
          liveCaller.url === 'about:blank'
        ) {
          const liveWin = await registry.findAnyLiveNestedAppClient(swScope);
          if (liveWin && liveWin.id !== liveCaller.id) {
            try {
              liveWin.postMessage({ type: 'P2P_SW_EVICTED' });
            } catch {
              // ignore
            }
          }
        }
        return buildSwEvictedResponse(req.mode === 'navigate', registry.getAllowedPortalOrigins());
      }
    }
    if (req.mode === 'navigate') {
      return buildGatewayNavErrorResponse(403, `Forbidden: ${auth.reason}`, false);
    }
    return new Response(`Forbidden: ${auth.reason}`, {
      status: 403,
      headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
    });
  }

  const session = auth.session;
  let effectiveSearch = reqRawSearch;
  let hasNestedEsmMarker = false;
  if (req.destination === 'worker') {
    effectiveSearch = stripGatewayWorkerDedupeParam(effectiveSearch);
    const strippedEsm = stripGatewayNestedEsmParam(effectiveSearch);
    effectiveSearch = strippedEsm.search;
    hasNestedEsmMarker = strippedEsm.hasNestedEsmMarker;
  }
  const target = `${reqUrl.pathname}${effectiveSearch}`;
  const isRootNavigation =
    req.mode === 'navigate' &&
    req.destination === 'iframe' &&
    session.rootClientId !== '' &&
    (event.resultingClientId
      ? event.resultingClientId === session.rootClientId
      : replacesClientId !== '' && replacesClientId === session.rootClientId);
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
    auth.sameOriginClient,
    undefined,
    isRootNavigation,
    session.meta.backendOrigin
  );

  const cookieBatch =
    auth.sameOriginClient && !credentialsOmit
      ? session.cookieMirror.prepareOutboundBatch(inlineMutations)
      : null;
  const combinedMutations = cookieBatch ? cookieBatch.mutations : [];
  const method = req.method.toUpperCase();

  const commitMutationsOnAck = () => {
    if (!cookieBatch) return;
    const inlineDeltas = cookieBatch.commit({
      clientId: event.clientId,
      seq: inlineMutationSeq,
    });
    if (inlineDeltas.length > 0) {
      event.waitUntil(
        broadcastClientCookieDeltas(swScope, session, event.clientId, inlineDeltas).catch(() => {})
      );
    }
  };

  const uploadProgressSink = uploadProgressId
    ? createUploadProgressSink(uploadProgressId, declaredUploadTotal)
    : undefined;

  const isWorkerDestination = req.destination === 'worker' || req.destination === 'sharedworker';
  let moduleWorkerHintConsumed = false;
  let activeSession = session;
  let tunnelResp;
  // Snapshot this tab's bound clients BEFORE executeTunnelRequest may evict a dead bridgePort,
  // so DeadBridgePortError recovery notifies only this tab's window clients (never sibling Tier 2 tabs).
  const sessionClientIds = Array.from(
    new Set([session.rootClientId, ...session.clientIds].filter(Boolean))
  );
  const inFlightNavClientId =
    req.mode === 'navigate' && event.resultingClientId ? event.resultingClientId : '';
  if (inFlightNavClientId) {
    registry.beginInFlightNavClient(inFlightNavClientId);
  }
  try {
    try {
      const res = await executeTunnelRequest(
        swScope,
        registry,
        session,
        req,
        target,
        reqHeaders,
        fetchCtx,
        combinedMutations,
        commitMutationsOnAck,
        uploadProgressSink
      );
      activeSession = res.session;
      tunnelResp = res.response;
    } catch (err) {
      if (isWorkerDestination && !hasNestedEsmMarker) {
        registry.consumeModuleWorkerHint(activeSession.tabId, target);
      }
      if (err instanceof DeadBridgePortError) {
        return recoverFromDeadBridgePort(
          swScope,
          registry,
          sessionClientIds,
          event.clientId,
          req.mode === 'navigate'
        );
      }
      const msg = err instanceof Error ? err.message : 'Tunnel fetch failed';
      const isNav = req.mode === 'navigate';
      const coiNav = Boolean(activeSession.meta.portalCrossOriginIsolated) && isNav && req.destination === 'iframe';
      if (isNav) {
        const navStatus = /not connected|unavailable|evicted/i.test(msg)
          ? 503
          : /timeout|timed out/i.test(msg)
            ? 504
            : 502;
        return buildGatewayNavErrorResponse(navStatus, msg, coiNav, activeSession.portalOrigin, target);
      }
      const isAbort = err instanceof DOMException && err.name === 'AbortError';
      const errStatus = isAbort ? 502 : /timeout|timed out/i.test(msg) ? 504 : 503;
      return buildGatewayErrorResponse(msg, errStatus, coiNav, !isAbort);
    }

    // Consume any pending SW_REGISTER_MODULE_WORKER hint unconditionally AFTER the tunnel RTT
    // settles (never before executeTunnelRequest, which would race with nav_patch's fire-and-forget
    // postMessage) so non-200, non-JS, null-body, oversized, sandboxed, or `mode === 'cors'` worker
    // fetches NEVER leave stale hints that poison subsequent Classic Workers at the same URL.
    if (isWorkerDestination && !hasNestedEsmMarker) {
      moduleWorkerHintConsumed = registry.consumeModuleWorkerHint(activeSession.tabId, target);
    }
    const isModuleWorker = req.mode === 'cors' || moduleWorkerHintConsumed || hasNestedEsmMarker;

    // P1-9 (G22): Do NOT unconditionally commit mutations here — stream_bridge invokes
    // commitMutationsOnAck() strictly on REQ_ACK or RESP_START, never on synthetic 503 RESP_ERROR.
    event.waitUntil(tunnelResp.done);

    const coiIframeNav =
      Boolean(activeSession.meta.portalCrossOriginIsolated) &&
      req.mode === 'navigate' &&
      req.destination === 'iframe';

    try {
      const status = tunnelResp.status;
      if (status < 200 || status > 599) {
        tunnelResp.cancel();
        if (req.mode === 'navigate') {
          return buildGatewayNavErrorResponse(
            502,
            `Invalid upstream HTTP status: ${status}`,
            coiIframeNav,
            activeSession.portalOrigin,
            target
          );
        }
        return buildGatewayErrorResponse(`Invalid upstream HTTP status: ${status}`, 502, coiIframeNav);
      }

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
      const isAttachment = Boolean(
        trimmedCd && !/^inline(?:[\t\n\f\r ]*;|$)/i.test(trimmedCd)
      );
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
        (req.destination === 'worker' || req.destination === 'sharedworker') &&
        isJavaScriptContentType(contentType);

      const willMutateBody = isNavigateHtml || isWorkerScript;
      const { headers, scriptNonce } = buildSafeResponseHeaders(tunnelResp.headers, {
        // Agent strips Content-Length whenever upstream sent Content-Encoding, and preserves it
        // ONLY when transparently gzipping an originally uncompressed body — keep exact plaintext
        // Content-Length unless SW itself mutates the body or legacy upstream CE was not stripped.
        stripContentLength: willMutateBody || (decompressGzip && contentEncodingValues.length > 0),
        stripContentEncoding: decompressGzip,
        // Preserve ETag on transparent hop-by-hop gzip decompression (matches Go http_proxy.go);
        // strip ETag ONLY when HTML or Worker JS response bodies are actually rewritten!
        stripEtag: willMutateBody,
        stripXFrameOptions: req.mode === 'navigate',
        rewriteCsp: req.mode === 'navigate' || isWorkerScript,
        forWorker: isWorkerScript,
        frameAncestorsOrigin: req.mode === 'navigate' ? activeSession.portalOrigin : undefined,
        originAgentCluster: Boolean(activeSession.meta.sameSiteMode),
        swOrigin: swScope.location.origin,
        backendOrigin: activeSession.meta.backendOrigin,
      });

      // Attach gateway-only transient outage marker AFTER buildSafeResponseHeaders (which strips
      // any upstream-supplied copy) so VirtualEventSource auto-reconnects on data-plane drops.
      if (tunnelResp.transientGatewayError) {
        headers.set(GATEWAY_INTERNAL_HEADERS.TUNNEL_UNAVAILABLE, '1');
      }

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
      if (coiMode) {
        if (req.mode === 'navigate' && req.destination === 'iframe') {
          applyCoiIframeHeaders(headers);
        } else if (
          (req.destination === 'worker' || req.destination === 'sharedworker') &&
          parseCoepPolicy(headers) !== 'require-corp'
        ) {
          headers.set('cross-origin-embedder-policy', 'require-corp');
        }
      }

      const deltas = credentialsOmit ? [] : tunnelResp.cookieDeltas;
      if (deltas.length > 0) {
        activeSession.cookieMirror.applyDeltas(deltas);
        const isNavigateRedirect =
          req.mode === 'navigate' &&
          (status === 301 || status === 302 || status === 303 || status === 307 || status === 308);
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
        } else {
          await syncCookieDeltasToClients(
            swScope,
            event.clientId,
            siblings,
            deltas,
            event.resultingClientId
          );
        }
      }

      // GW-02: Intercept cross-origin 3xx redirects on root `appFrame` navigation AFTER syncing
      // Set-Cookie deltas so Portal's strict `frame-src <sandboxOrigin>` never wedges `appFrame`
      // on `chrome-error://chromewebdata/`. Subresource `fetch()` and nested iframes stay untouched.
      if (
        isRootNavigation &&
        (status === 301 || status === 302 || status === 303 || status === 307 || status === 308)
      ) {
        const loc = headers.get('location') || '';
        if (loc) {
          const interstitial = buildCrossOriginRedirectInterstitial(
            loc,
            req.url,
            req.referrer,
            swScope.location.origin,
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
            if (resolvedLoc.origin === swScope.location.origin) {
              registry.armPostRedirectRootNav(
                activeSession.tabId,
                `${resolvedLoc.pathname}${extractRawSearch(resolvedLoc)}`
              );
            }
          } catch {
            // ignore unparseable Location
          }
        }
      }

      // Propagate `{ type: 'module' }` worker tagging across same-origin 3xx redirects so
      // redirected single-file ESM Workers stay tagged deterministically without syntax guessing.
      if (
        isWorkerDestination &&
        isModuleWorker &&
        req.mode !== 'cors' &&
        (status === 301 || status === 302 || status === 303 || status === 307 || status === 308)
      ) {
        const loc = headers.get('location') || '';
        if (loc) {
          try {
            const resolvedLoc = new URL(loc, req.url);
            if (
              (resolvedLoc.protocol === 'http:' || resolvedLoc.protocol === 'https:') &&
              resolvedLoc.origin === swScope.location.origin &&
              !resolvedLoc.username &&
              !resolvedLoc.password
            ) {
              let redirectSearch = extractRawSearch(resolvedLoc);
              let redirectHasNestedEsm = false;
              if (req.destination === 'worker') {
                redirectSearch = stripGatewayWorkerDedupeParam(redirectSearch);
                const stripped = stripGatewayNestedEsmParam(redirectSearch);
                redirectSearch = stripped.search;
                redirectHasNestedEsm = stripped.hasNestedEsmMarker;
              }
              if (!redirectHasNestedEsm) {
                const redirectTarget = `${resolvedLoc.pathname}${redirectSearch}`;
                registry.registerModuleWorkerHintForTab(activeSession.tabId, redirectTarget);
              }
            }
          } catch {
            // ignore unparseable Location
          }
        }
      }

      // GW-14: Notify Portal when a root `appFrame` navigation triggers a browser download
      // (e.g. `-file` sharing an unrenderable `application/octet-stream` binary), so Portal can
      // display a non-blocking download-started status banner instead of a silent blank stage.
      // Also restore `rootClientId` when a root navigation yields a non-committing response
      // (`204`, `205`, or attachment/`application/octet-stream` download) so the still-mounted
      // root document preserves `isRootNavigation` on subsequent navigations.
      const primaryMime = trimAscii(contentType.split(';', 1)[0]).toLowerCase();
      const isRootDownload =
        isRootNavigation &&
        status === 200 &&
        !isNullBody &&
        (isAttachment || primaryMime === 'application/octet-stream');
      if (isRootNavigation && event.resultingClientId && (isRootDownload || status === 204 || status === 205)) {
        registry.restoreRootClientIfUncommitted(activeSession.tabId, event.resultingClientId);
      } else if (
        isRootNavigation &&
        !(status >= 300 && status < 400) &&
        !isRootDownload &&
        status !== 204 &&
        status !== 205
      ) {
        const committedRootClientId =
          event.resultingClientId ||
          (replacesClientId && replacesClientId === activeSession.rootClientId ? replacesClientId : '');
        if (committedRootClientId) {
          registry.setRootClientSandboxState(
            activeSession.tabId,
            committedRootClientId,
            respSandbox.blocksSameOriginScripts && respSandbox.blocksSubframes
          );
        }
      }
      if (isRootDownload) {
        const dlName =
          extractFilenameFromContentDisposition(contentDisposition) ||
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

      const statusText = standardStatusText(status);
      if (isNullBody || !tunnelResp.bodyStream) {
        if (isNullBody && tunnelResp.bodyStream) {
          tunnelResp.cancel();
        }
        return new Response(null, { status, statusText, headers });
      }

      let body: ReadableStream<Uint8Array> | string = tunnelResp.bodyStream;
      if (decompressGzip) {
        body = pipeThroughBoundedDecompression(body, 'gzip');
      }

      if (isNavigateHtml) {
        body = body.pipeThrough(
          createHtmlInjectorTransform(swScope.location.origin, {
            hasHttpCharset: hasExplicitHttpCharset(contentType),
            scriptNonce,
          })
        );
      } else if (isWorkerScript) {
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
            swScope.location.origin,
            { backendOrigin: activeSession.meta.backendOrigin },
            { isModule: isModuleWorker }
          );
        } else {
          body = bounded.stream;
        }
      }

      return new Response(body, { status, statusText, headers });
    } catch (err) {
      tunnelResp.cancel();
      const msg = err instanceof Error ? err.message : 'Failed to build gateway response';
      if (req.mode === 'navigate') {
        return buildGatewayNavErrorResponse(
          502,
          `Gateway response error: ${msg}`,
          coiIframeNav,
          activeSession.portalOrigin,
          target
        );
      }
      return buildGatewayErrorResponse(`Gateway response error: ${msg}`, 502, coiIframeNav);
    }
  } finally {
    if (inFlightNavClientId) {
      registry.endInFlightNavClient(inFlightNavClientId);
    }
  }
}
