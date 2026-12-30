/**
 * Service Worker Response Header Sanitization, RFC 5987/6266 Content-Disposition,
 * Standard HTTP Status Text, COOP/COEP/COI & MIME/Charset Helpers.
 */

import type { HeaderField } from '../protocol/tlv';
import {
  GATEWAY_INTERNAL_HEADERS,
  extractCharsetParam,
  resolveEffectiveContentType,
  splitHeaderOutsideQuotes,
  toAsciiLower,
  trimAscii,
} from '../shared/http_headers';
import {
  analyzeSandboxCsp,
  anyPolicyBlocksSameOriginObjects,
  extractPreferredCspNonce,
  rewriteUpstreamCsp,
  stripFrameAncestorsFromSandboxCsp,
} from './csp_rewriter';

export { resolveEffectiveContentType };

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

export function decodeUtf8ByteString(value: string): string {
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

export function decodeRFC5987FilenameValue(rawExtValue: string): string {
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

export interface ContentDispositionParam {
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

function skipAsciiOws(s: string, start: number): number {
  let i = start;
  while (i < s.length && isAsciiOws(s[i])) {
    i++;
  }
  return i;
}

function skipToNextDispositionParam(cd: string, start: number): number {
  const n = cd.length;
  let i = start;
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
  return i;
}

function readQuotedDispositionValue(cd: string, start: number): { value: string; nextIndex: number } {
  const n = cd.length;
  let i = start + 1; // consume opening '"'
  let value = '';
  while (i < n) {
    const ch = cd[i++];
    if (ch === '\\') {
      value += i < n ? cd[i++] : '\\';
    } else if (ch === '"') {
      break;
    } else {
      value += ch;
    }
  }
  return { value, nextIndex: skipToNextDispositionParam(cd, i) };
}

/**
 * Quote-aware RFC 6266 / RFC 9110 `;`-delimited Content-Disposition parameter parser.
 * Ignores `; filename=` / `; filename*=` substrings embedded inside another parameter's
 * quoted value (honoring `\"` and `\\` escapes) so parameter rewriting never unbalances quotes.
 */
export function parseContentDispositionParams(cd: string): ContentDispositionParam[] {
  const params: ContentDispositionParam[] = [];
  const n = cd.length;
  let i = 0;

  while (i < n) {
    if (cd[i] === ';') i++;
    i = skipAsciiOws(cd, i);
    const nameStart = i;
    while (i < n && cd[i] !== ';' && cd[i] !== '=' && cd[i] !== '"' && !isAsciiOws(cd[i])) {
      i++;
    }
    const rawName = cd.slice(nameStart, i);
    i = skipAsciiOws(cd, i);
    if (i >= n || cd[i] !== '=') {
      i = skipToNextDispositionParam(cd, i);
      continue;
    }
    i = skipAsciiOws(cd, i + 1); // consume '='
    const valStart = i;
    let value: string;
    if (i < n && cd[i] === '"') {
      const parsed = readQuotedDispositionValue(cd, i);
      value = parsed.value;
      i = parsed.nextIndex;
    } else {
      i = skipToNextDispositionParam(cd, i);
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

const VALID_HTTP_REFERRER_POLICIES = new Set([
  'no-referrer',
  'no-referrer-when-downgrade',
  'same-origin',
  'origin',
  'strict-origin',
  'origin-when-cross-origin',
  'strict-origin-when-cross-origin',
  'unsafe-url',
]);

/**
 * Resolves the effective HTTP `Referrer-Policy` across all upstream header fields per
 * W3C Referrer Policy §8.1 (comma-separated list, ASCII case-insensitive, last recognized
 * non-empty token wins; unknown and empty tokens are ignored).
 */
export function parseEffectiveHttpReferrerPolicy(values: readonly string[]): string {
  let effective = '';
  for (const raw of values) {
    const clean = stripHeaderControlChars(raw);
    for (const part of clean.split(',')) {
      const token = toAsciiLower(trimAscii(part));
      if (token && VALID_HTTP_REFERRER_POLICIES.has(token)) {
        effective = token;
      }
    }
  }
  return effective;
}

function normalizeSandboxReferrerPolicy(headers: Headers): void {
  const raw = headers.get('referrer-policy');
  if (raw === null) {
    headers.set('referrer-policy', 'same-origin');
    return;
  }
  // W3C Referrer Policy §8.1 + WHATWG Fetch: normalizing effective `no-referrer` -> `same-origin`
  // on sandbox responses keeps `Origin: "null"` and omits `Referer` on all cross-origin POSTs
  // across Blink/Gecko/WebKit while supplying browser-enforced same-origin proof to the local SW.
  if (parseEffectiveHttpReferrerPolicy([raw]) === 'no-referrer') {
    headers.set('referrer-policy', 'same-origin');
  }
}

export function stripHeaderControlChars(value: string): string {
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

interface SafeResponseHeadersOpts {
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
  geckoSwScriptUrl?: string;
}

function collectSpecialResponseHeaders(fields: HeaderField[]): {
  cspValues: string[];
  contentTypeValues: string[];
  contentDispositionValues: string[];
} {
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
  return { cspValues, contentTypeValues, contentDispositionValues };
}

function shouldSkipAppResponseHeader(
  lowerName: string,
  stripContentLength: boolean,
  stripXfo: boolean,
  stripCE: boolean,
  stripEtag: boolean
): boolean {
  if (STRIPPED_FOR_APP_HEADERS.has(lowerName)) return true;
  if (stripXfo && lowerName === 'x-frame-options') return true;
  if (stripContentLength && lowerName === 'content-length') return true;
  if (stripCE && lowerName === 'content-encoding') return true;
  if (stripEtag && lowerName === 'etag') return true;
  return false;
}

function appendProcessedCspHeader(
  headers: Headers,
  rawValue: string,
  opts: SafeResponseHeadersOpts,
  ctx: {
    shouldRewriteCsp: boolean;
    preserveFileSandboxCSP: boolean;
    isHttpSw: boolean;
    allowObjectBlobSynthesis: boolean;
    scriptNonce: string | undefined;
  }
): void {
  const cleanCsp = stripHeaderControlChars(rawValue);
  if (!ctx.shouldRewriteCsp) {
    headers.append('content-security-policy', sanitizeResponseHeaderValue('content-security-policy', cleanCsp));
    return;
  }
  if (ctx.preserveFileSandboxCSP) {
    const stripped = stripFrameAncestorsFromSandboxCsp(cleanCsp, ctx.isHttpSw);
    if (stripped) {
      headers.append('content-security-policy', sanitizeResponseHeaderValue('content-security-policy', stripped));
    }
    return;
  }
  const rewritten = rewriteUpstreamCsp(cleanCsp, {
    swOrigin: opts.swOrigin,
    backendOrigin: opts.backendOrigin,
    preferredNonce: ctx.scriptNonce,
    forWorker: opts.forWorker,
    allowObjectBlobSynthesis: ctx.allowObjectBlobSynthesis,
    geckoSwScriptUrl: opts.geckoSwScriptUrl,
  });
  if (rewritten.scriptNonce && !ctx.scriptNonce) {
    ctx.scriptNonce = rewritten.scriptNonce;
  }
  if (rewritten.policy) {
    headers.append(
      'content-security-policy',
      sanitizeResponseHeaderValue('content-security-policy', rewritten.policy)
    );
  }
}

export function buildSafeResponseHeaders(
  fields: HeaderField[],
  opts: SafeResponseHeadersOpts
): {
  headers: Headers;
  preserveFileSandboxCSP: boolean;
  blocksSubframes: boolean;
  scriptNonce?: string;
} {
  const headers = new Headers();
  const { cspValues, contentTypeValues, contentDispositionValues } =
    collectSpecialResponseHeaders(fields);
  const sandboxInfo = analyzeSandboxCsp(cspValues);
  const preserveFileSandboxCSP = sandboxInfo.blocksSameOriginScripts;
  const shouldRewriteCsp = opts.rewriteCsp !== false;
  const stripCE = opts.stripContentEncoding ?? opts.stripContentLength;
  const stripEtag = opts.stripEtag ?? opts.stripContentLength;
  const stripXfo = opts.stripXFrameOptions ?? Boolean(opts.frameAncestorsOrigin);

  // Pre-scan all upstream CSP headers for an existing reusable script nonce so multi-header
  // policies are completely order-independent, and suppress object-src/frame-src blob:
  // synthesis across all policies whenever any sibling policy blocks same-origin objects.
  const cspCtx = {
    shouldRewriteCsp,
    preserveFileSandboxCSP,
    isHttpSw: Boolean(opts.swOrigin && opts.swOrigin.startsWith('http://')),
    allowObjectBlobSynthesis:
      !opts.forWorker &&
      !anyPolicyBlocksSameOriginObjects(cspValues, {
        swOrigin: opts.swOrigin,
        backendOrigin: opts.backendOrigin,
      }),
    scriptNonce:
      shouldRewriteCsp && !preserveFileSandboxCSP
        ? extractPreferredCspNonce(cspValues, Boolean(opts.forWorker))
        : undefined,
  };

  for (const f of fields) {
    const k = f.name.toLowerCase();
    if (shouldSkipAppResponseHeader(k, opts.stripContentLength, stripXfo, stripCE, stripEtag)) {
      continue;
    }
    if (k === 'content-security-policy') {
      appendProcessedCspHeader(headers, f.value, opts, cspCtx);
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

  normalizeSandboxReferrerPolicy(headers);

  return {
    headers,
    preserveFileSandboxCSP,
    blocksSubframes: sandboxInfo.blocksSubframes,
    scriptNonce: cspCtx.scriptNonce,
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

export function deriveDownloadBasename(targetPath: string): string {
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

export function isJavaScriptContentType(ct: string): boolean {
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
