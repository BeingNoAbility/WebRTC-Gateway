/**
 * RFC 9110 §12.5.4 Accept-Language Synthesis for Service Worker & Virtual WebSocket
 * Per WHATWG Fetch §4.5, browsers append `Accept-Language` during HTTP-network-or-cache fetch
 * AFTER Service Worker `fetch` interception, so SW-synthesized tunnel requests omit it unless
 * reconstructed from standard W3C `navigator.languages` / `navigator.language`.
 */

const BCP47_TAG_RE = /^[A-Za-z]{1,8}(?:-[A-Za-z0-9]{1,8})*$/;
const MAX_ACCEPT_LANGUAGES = 10;

export function buildAcceptLanguageHeader(
  languages?: readonly string[] | null,
  fallbackLang?: string | null
): string {
  const rawList: string[] = [];
  if (languages !== undefined) {
    if (Array.isArray(languages)) {
      for (const item of languages) {
        if (typeof item === 'string') rawList.push(item);
      }
    }
  } else if (typeof navigator !== 'undefined' && Array.isArray(navigator.languages)) {
    for (const item of navigator.languages) {
      if (typeof item === 'string') rawList.push(item);
    }
  }

  if (rawList.length === 0) {
    const fb =
      fallbackLang !== undefined
        ? fallbackLang
        : typeof navigator !== 'undefined'
          ? navigator.language
          : '';
    if (typeof fb === 'string' && fb) {
      rawList.push(fb);
    }
  }

  const seen = new Set<string>();
  const tags: string[] = [];
  for (const raw of rawList) {
    const tag = raw.trim();
    if (!tag || tag.length > 64 || !BCP47_TAG_RE.test(tag)) continue;
    const key = tag.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    tags.push(tag);
    if (tags.length >= MAX_ACCEPT_LANGUAGES) break;
  }

  if (tags.length === 0) return '';
  return tags
    .map((tag, idx) => (idx === 0 ? tag : `${tag};q=${(1 - idx * 0.1).toFixed(1)}`))
    .join(',');
}

const MAX_USER_AGENT_LEN = 1024;

/**
 * Synthesizes a sanitized `User-Agent` header value from `navigator.userAgent` (or explicit input)
 * for engines/request kinds that omit `user-agent` from `FetchEvent.request.headers` per WHATWG
 * Fetch §4.5 (Firefox/WebKit all requests, Chromium Worker scripts, and VirtualWebSocket handshakes).
 */
export function buildUserAgentHeader(rawUserAgent?: string | null): string {
  const src =
    rawUserAgent !== undefined
      ? rawUserAgent
      : typeof navigator !== 'undefined' && typeof navigator.userAgent === 'string'
        ? navigator.userAgent
        : '';
  if (typeof src !== 'string' || !src) return '';
  let cleaned = '';
  for (let i = 0; i < src.length && cleaned.length < MAX_USER_AGENT_LEN; i++) {
    const c = src.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) continue;
    cleaned += src[i];
  }
  return cleaned.trim();
}
