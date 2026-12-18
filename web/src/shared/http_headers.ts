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
function parseCharsetParam(rawParams: string): { latched: boolean; value: string } {
  let i = 0;
  const n = rawParams.length;
  while (i < n) {
    while (i < n && (rawParams[i] === ';' || ASCII_WS_CHAR_RE.test(rawParams[i]))) {
      i++;
    }
    if (i >= n) break;
    const nameStart = i;
    while (i < n && rawParams[i] !== '=' && rawParams[i] !== ';') {
      i++;
    }
    const name = toAsciiLower(rawParams.slice(nameStart, i));
    if (i >= n || rawParams[i] === ';') {
      continue;
    }
    i++; // consume '='
    while (i < n && ASCII_WS_CHAR_RE.test(rawParams[i])) {
      i++;
    }
    let value = '';
    let wasQuoted = false;
    if (i < n && rawParams[i] === '"') {
      wasQuoted = true;
      i++; // consume opening '"'
      while (i < n) {
        const ch = rawParams[i++];
        if (ch === '\\') {
          if (i < n) {
            value += rawParams[i++];
          } else {
            value += '\\';
          }
        } else if (ch === '"') {
          break;
        } else {
          value += ch;
        }
      }
      while (i < n && rawParams[i] !== ';') {
        i++;
      }
    } else {
      const valStart = i;
      while (i < n && rawParams[i] !== ';') {
        i++;
      }
      value = trimAscii(rawParams.slice(valStart, i));
    }
    if (name === 'charset') {
      const trimmedVal = trimAscii(value);
      if (wasQuoted || trimmedVal !== '') {
        return {
          latched: true,
          value: trimmedVal && MIME_TOKEN_RE.test(trimmedVal) ? trimmedVal : '',
        };
      }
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
  let lastValid: {
    valid: true;
    essence: string;
    normalized: string;
    charset: string;
    balanced: boolean;
  } | null = null;
  for (let i = 0; i < split.parts.length; i++) {
    const partBalanced = split.balanced || i < split.parts.length - 1;
    const seg = trimAscii(split.parts[i]);
    if (!seg) continue;
    const semi = seg.indexOf(';');
    const essenceRaw = trimAscii(semi >= 0 ? seg.slice(0, semi) : seg);
    const slash = essenceRaw.indexOf('/');
    if (slash <= 0 || slash !== essenceRaw.lastIndexOf('/')) continue;
    const type = essenceRaw.slice(0, slash);
    const subtype = essenceRaw.slice(slash + 1);
    if (!MIME_TOKEN_RE.test(type) || !MIME_TOKEN_RE.test(subtype)) continue;
    const essence = `${type.toLowerCase()}/${subtype.toLowerCase()}`;
    // WHATWG Fetch §4.6: skip `*/*` when extracting effective MIME type.
    if (essence === '*/*') continue;
    const rawParams = semi >= 0 && partBalanced ? seg.slice(semi) : '';
    const charsetParams = semi >= 0 ? seg.slice(semi) : '';
    const parsedCs = charsetParams
      ? parseCharsetParam(charsetParams)
      : { latched: false, value: '' };
    let charset = parsedCs.value;
    let normalized = essence;
    if (essence === 'text/html') {
      if (
        !parsedCs.latched &&
        !charset &&
        lastValid &&
        lastValid.essence === essence &&
        lastValid.charset
      ) {
        charset = lastValid.charset;
      }
      normalized = charset ? `text/html; charset=${charset}` : 'text/html';
    } else {
      let preservedRawParams = false;
      if (rawParams) {
        const blobParams = rawParams.replace(/\t+/g, ' ');
        if (BLOB_SAFE_ASCII_RE.test(blobParams)) {
          normalized = `${essence}${blobParams}`;
          preservedRawParams = true;
        }
      }
      if (
        !parsedCs.latched &&
        !charset &&
        lastValid &&
        lastValid.essence === essence &&
        lastValid.charset
      ) {
        charset = lastValid.charset;
        normalized = normalized.endsWith(';')
          ? `${normalized} charset=${charset}`
          : `${normalized}; charset=${charset}`;
      } else if (!preservedRawParams && charset) {
        normalized = `${essence}; charset=${charset}`;
      }
    }
    lastValid = { valid: true, essence, normalized, charset, balanced: split.balanced };
  }
  if (lastValid) {
    return {
      valid: true,
      essence: lastValid.essence,
      normalized: lastValid.normalized,
      balanced: lastValid.balanced,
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
  let lastValid: { essence: string; value: string; charset: string } | null = null;

  for (let i = 0; i < split.parts.length; i++) {
    const partBalanced = split.balanced || i < split.parts.length - 1;
    const seg = trimAscii(split.parts[i]);
    if (!seg) continue;
    const semi = seg.indexOf(';');
    const essenceRaw = trimAscii(semi >= 0 ? seg.slice(0, semi) : seg);
    const slash = essenceRaw.indexOf('/');
    if (slash <= 0 || slash !== essenceRaw.lastIndexOf('/')) continue;
    const type = essenceRaw.slice(0, slash);
    const subtype = essenceRaw.slice(slash + 1);
    if (!MIME_TOKEN_RE.test(type) || !MIME_TOKEN_RE.test(subtype)) continue;
    const essence = `${type.toLowerCase()}/${subtype.toLowerCase()}`;
    // WHATWG Fetch §4.6: skip `*/*` when extracting effective MIME type.
    if (essence === '*/*') continue;
    const rawParams = semi >= 0 && partBalanced ? seg.slice(semi) : '';
    const charsetParams = semi >= 0 ? seg.slice(semi) : '';
    const parsedCs = charsetParams
      ? parseCharsetParam(charsetParams)
      : { latched: false, value: '' };
    let charset = parsedCs.value;
    let value: string;
    if (essence === 'text/html') {
      if (
        !parsedCs.latched &&
        !charset &&
        lastValid &&
        lastValid.essence === essence &&
        lastValid.charset
      ) {
        charset = lastValid.charset;
      }
      value = charset ? `text/html; charset=${charset}` : 'text/html';
    } else {
      value = rawParams ? `${essence}${rawParams}` : essence;
      if (
        !parsedCs.latched &&
        !charset &&
        lastValid &&
        lastValid.essence === essence &&
        lastValid.charset
      ) {
        charset = lastValid.charset;
        value = value.endsWith(';') ? `${value} charset=${charset}` : `${value}; charset=${charset}`;
      } else if (!rawParams && charset) {
        value = `${essence}; charset=${charset}`;
      }
    }
    lastValid = { essence, value, charset };
  }

  if (lastValid) {
    return lastValid.value;
  }
  return split.balanced && !combined.includes(',') ? combined : '';
}
