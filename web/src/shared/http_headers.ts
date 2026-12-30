/**
 * Shared RFC 9110 / RFC 6266 / WHATWG Fetch header parsing primitives used by both
 * the Service Worker (`fetch_router.ts`) and page runtime patches (`object_embed_patch.ts`).
 */

export const ASCII_WS_EDGE_RE = /^[\t\n\f\r ]+|[\t\n\f\r ]+$/g;
export const ASCII_WS_SPLIT_RE = /[\t\n\f\r ]+/;
const ASCII_WS_CHAR_RE = /^[\t\n\f\r ]$/;
const MIME_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const BLOB_SAFE_ASCII_RE = /^[\x20-\x7e]*$/;

/**
 * Single source of truth for internal gateway HTTP headers exchanged between runtime patches,
 * the Service Worker, and the Portal TunnelBridge (stripped before forwarding to upstream/app).
 */
export const GATEWAY_INTERNAL_HEADERS = {
  BODY_LENGTH: 'x-p2p-body-length',
  UPLOAD_ID: 'x-p2p-upload-id',
  DEST_HOST: 'x-p2p-dest-host',
  DEST_SCHEME: 'x-p2p-dest-scheme',
  COOKIE_MUTATIONS: 'x-p2p-cookie-mutations',
  COOKIE_SEQ: 'x-p2p-cookie-seq',
  COOKIE_DELTA: 'x-p2p-cookie-delta',
  CONTENT_ENCODING: 'x-p2p-content-encoding',
  SW_EVICTED: 'x-p2p-sw-evicted',
  TUNNEL_UNAVAILABLE: 'x-p2p-tunnel-unavailable',
  TAB_ID: 'x-p2p-tab-id',
} as const;

export type GatewayInternalHeader =
  (typeof GATEWAY_INTERNAL_HEADERS)[keyof typeof GATEWAY_INTERNAL_HEADERS];

export function trimAscii(s: string): string {
  return s.replace(ASCII_WS_EDGE_RE, '');
}

/**
 * ASCII-only lowercasing per RFC 9110 / W3C CSP3 §2.2.1 so non-ASCII Unicode code points
 * (specifically U+212A Kelvin sign -> ASCII 'k') never fold onto ASCII directive/header tokens.
 */
export function toAsciiLower(s: string): string {
  return s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
}

/**
 * Parses the first latching `charset` parameter from a MIME parameter suffix (e.g.
 * `"; foo=bar; charset=\"utf-8\""`) per WHATWG MIME Sniffing §4.4:
 * - Parses `;`-delimited parameters outside double-quoted strings (honoring `\"` escapes) and
 *   skips ASCII whitespace after `=` before inspecting quoted values so `; charset=...` inside
 *   another parameter's quoted value is never misinterpreted.
 * - First latching `charset` parameter wins: a quoted value (including `charset=""`) or any
 *   non-empty unquoted value (including invalid tokens like `charset=a/b`) latches immediately
 *   and prevents fallback to later `charset` params or earlier `Content-Type` headers, whereas
 *   bare unquoted empty `charset=;` does not latch.
 */
function skipParamDelims(raw: string, start: number): number {
  let i = start;
  while (i < raw.length && (raw[i] === ';' || ASCII_WS_CHAR_RE.test(raw[i]))) {
    i++;
  }
  return i;
}

function skipAsciiWs(raw: string, start: number): number {
  let i = start;
  while (i < raw.length && ASCII_WS_CHAR_RE.test(raw[i])) {
    i++;
  }
  return i;
}

function readQuotedParamValue(raw: string, start: number): { value: string; nextIndex: number } {
  const n = raw.length;
  let i = start + 1; // consume opening '"'
  let value = '';
  while (i < n) {
    const ch = raw[i++];
    if (ch === '\\') {
      value += i < n ? raw[i++] : '\\';
    } else if (ch === '"') {
      break;
    } else {
      value += ch;
    }
  }
  while (i < n && raw[i] !== ';') {
    i++;
  }
  return { value, nextIndex: i };
}

function readUnquotedParamValue(raw: string, start: number): { value: string; nextIndex: number } {
  const n = raw.length;
  let i = start;
  while (i < n && raw[i] !== ';') {
    i++;
  }
  return { value: trimAscii(raw.slice(start, i)), nextIndex: i };
}

function parseCharsetParam(rawParams: string): { latched: boolean; value: string } {
  let i = 0;
  const n = rawParams.length;
  while (i < n) {
    i = skipParamDelims(rawParams, i);
    if (i >= n) break;
    const nameStart = i;
    while (i < n && rawParams[i] !== '=' && rawParams[i] !== ';') {
      i++;
    }
    const name = toAsciiLower(rawParams.slice(nameStart, i));
    if (i >= n || rawParams[i] === ';') {
      continue;
    }
    i = skipAsciiWs(rawParams, i + 1); // consume '=' and optional whitespace
    const wasQuoted = i < n && rawParams[i] === '"';
    const parsed = wasQuoted
      ? readQuotedParamValue(rawParams, i)
      : readUnquotedParamValue(rawParams, i);
    i = parsed.nextIndex;
    if (name !== 'charset') {
      continue;
    }
    const trimmedVal = trimAscii(parsed.value);
    if (wasQuoted || trimmedVal !== '') {
      return {
        latched: true,
        value: trimmedVal && MIME_TOKEN_RE.test(trimmedVal) ? trimmedVal : '',
      };
    }
  }
  return { latched: false, value: '' };
}

/**
 * Extracts the first valid `charset` parameter value from a MIME parameter suffix (e.g.
 * `"; foo=bar; charset=\"utf-8\""`) per WHATWG MIME Sniffing §4.4.
 */
export function extractCharsetParam(rawParams: string): string {
  return parseCharsetParam(rawParams).value;
}

/**
 * Splits a header value on commas outside double-quoted strings (honoring `\"` escapes)
 * and reports whether quotes were balanced.
 */
export function splitHeaderOutsideQuotes(raw: string): { parts: string[]; balanced: boolean } {
  const parts: string[] = [];
  let inQuote = false;
  let escaped = false;
  let start = 0;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (inQuote) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inQuote = false;
      }
    } else if (ch === '"') {
      inQuote = true;
    } else if (ch === ',') {
      parts.push(raw.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(raw.slice(start));
  return { parts, balanced: !inQuote };
}

interface ParsedMimeSegment {
  essence: string;
  rawParams: string;
  parsedCs: { latched: boolean; value: string };
}

function parseConcreteMimeSegment(rawPart: string, partBalanced: boolean): ParsedMimeSegment | null {
  const seg = trimAscii(rawPart);
  if (!seg) return null;
  const semi = seg.indexOf(';');
  const essenceRaw = trimAscii(semi >= 0 ? seg.slice(0, semi) : seg);
  const slash = essenceRaw.indexOf('/');
  if (slash <= 0 || slash !== essenceRaw.lastIndexOf('/')) return null;
  const type = essenceRaw.slice(0, slash);
  const subtype = essenceRaw.slice(slash + 1);
  if (!MIME_TOKEN_RE.test(type) || !MIME_TOKEN_RE.test(subtype)) return null;
  const essence = `${type.toLowerCase()}/${subtype.toLowerCase()}`;
  // WHATWG Fetch §4.6: skip `*/*` when extracting effective MIME type.
  if (essence === '*/*') return null;
  const charsetParams = semi >= 0 ? seg.slice(semi) : '';
  return {
    essence,
    rawParams: semi >= 0 && partBalanced ? seg.slice(semi) : '',
    parsedCs: charsetParams ? parseCharsetParam(charsetParams) : { latched: false, value: '' },
  };
}

function resolveInheritedCharset(
  parsedCs: { latched: boolean; value: string },
  essence: string,
  prev: { essence: string; charset: string } | null
): { charset: string; inherited: boolean } {
  if (!parsedCs.latched && !parsedCs.value && prev && prev.essence === essence && prev.charset) {
    return { charset: prev.charset, inherited: true };
  }
  return { charset: parsedCs.value, inherited: false };
}

function formatMimeWithParams(
  essence: string,
  rawParams: string,
  charset: string,
  inherited: boolean,
  blobSafe: boolean
): string {
  if (essence === 'text/html') {
    return charset ? `text/html; charset=${charset}` : 'text/html';
  }
  let preservedRawParams = false;
  let formatted = essence;
  if (rawParams) {
    const candidate = blobSafe ? rawParams.replace(/\t+/g, ' ') : rawParams;
    if (!blobSafe || BLOB_SAFE_ASCII_RE.test(candidate)) {
      formatted = `${essence}${candidate}`;
      preservedRawParams = true;
    }
  }
  if (inherited) {
    return formatted.endsWith(';')
      ? `${formatted} charset=${charset}`
      : `${formatted}; charset=${charset}`;
  }
  if (!preservedRawParams && charset) {
    return `${essence}; charset=${charset}`;
  }
  return formatted;
}

function parseLastValidMimePart(
  parts: string[],
  balanced: boolean,
  blobSafe: boolean
): { essence: string; formatted: string; charset: string } | null {
  let lastValid: { essence: string; formatted: string; charset: string } | null = null;
  for (let i = 0; i < parts.length; i++) {
    const partBalanced = balanced || i < parts.length - 1;
    const seg = parseConcreteMimeSegment(parts[i], partBalanced);
    if (!seg) continue;
    const { charset, inherited } = resolveInheritedCharset(seg.parsedCs, seg.essence, lastValid);
    const formatted = formatMimeWithParams(
      seg.essence,
      seg.rawParams,
      charset,
      inherited,
      blobSafe
    );
    lastValid = { essence: seg.essence, formatted, charset };
  }
  return lastValid;
}

/**
 * Extracts the effective single MIME type from a (possibly comma-joined) `Content-Type` string
 * under WHATWG Fetch §4.6 / MIME Sniffing §4.4 rules:
 * - Splits on commas outside double-quoted strings (never promotes tokens inside an unclosed quote).
 * - Keeps the last valid concrete (non-wildcard) RFC 9110 `type/subtype`, preserving earlier
 *   `charset` across repeated identical essences.
 * - Normalizes parameters to Blob-safe `0x20..0x7E` ASCII so `new Blob(..., { type })` can never
 *   silently collapse a non-empty type to `""`.
 */
export function parseEffectiveMime(raw: string | null | undefined): {
  valid: boolean;
  essence: string;
  normalized: string;
  balanced: boolean;
} {
  if (!raw) return { valid: false, essence: '', normalized: '', balanced: true };
  const split = splitHeaderOutsideQuotes(raw);
  const lastValid = parseLastValidMimePart(split.parts, split.balanced, true);
  if (lastValid) {
    return {
      valid: true,
      essence: lastValid.essence,
      normalized: lastValid.formatted,
      balanced: split.balanced,
    };
  }
  return { valid: false, essence: '', normalized: '', balanced: split.balanced };
}

/**
 * Resolves the effective single `Content-Type` header value across all upstream `content-type`
 * header fields under WHATWG Fetch §4.6 / MIME Sniffing §4.4 rules:
 * - Combines upstream fields with `, ` and splits on commas outside double-quoted strings
 *   (matching WHATWG Fetch "get, decode, and split" / Chromium header folding so an unclosed quote
 *   never promotes a subsequent `text/html` header above an earlier `image/png`).
 * - Drops malformed parameter tails on an unbalanced final part without disturbing earlier parts
 *   (while still extracting a valid `charset` on `text/html` before any unclosed tail).
 * - Keeps the last valid concrete (non-wildcard) RFC 9110 `type/subtype`, ignoring trailing
 *   malformed values (`bogus`) and wildcard types.
 * - Preserves an earlier `charset` parameter (parsed outside quotes) ONLY when a subsequent valid
 *   header repeats the same essence without its own latching `charset` parameter (an explicit
 *   `charset=""` or invalid `charset=a/b` latches empty and clears any earlier inherited charset).
 * - Canonicalizes `text/html` to `text/html` or `text/html; charset=<token>` so Blink, Gecko, and
 *   WebKit never diverge on ambiguous raw parameter syntax vs. SW HTML injection decisions.
 */
export function resolveEffectiveContentType(values: string[]): string | null {
  if (values.length === 0) return null;
  const combined = values.join(', ');
  const split = splitHeaderOutsideQuotes(combined);
  const lastValid = parseLastValidMimePart(split.parts, split.balanced, false);
  if (lastValid) {
    return lastValid.formatted;
  }
  return split.balanced && !combined.includes(',') ? combined : '';
}
