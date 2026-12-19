/**
 * V7 Strict Single-Target URL Rewriting
 * - Exact parsed origin equality only (zero `.startsWith()` prefix confusion, zero cross-origin proxying).
 * - Handles cross-origin `<base href>` by emitting absolute sandbox URLs when `baseHref` origin differs
 *   from `currentOrigin`.
 * - Avoids double-wrapping Portal URLs in `resolvePortalPopupUrl`.
 */

export interface UrlRewriteContext {
  currentOrigin: string; // e.g. https://sbx-abc.sandbox.example.net
  portalOrigin: string;  // e.g. https://portal.example.com
  nodeId: string;
  targetOrigin: string;  // e.g. https://app.local:8443
  pinnedPk?: string;
  baseHref?: string;
}

const NON_HTTP_SCHEMES_RE = /^\s*(?:javascript|data|blob|about|mailto|tel|vbscript|file):/i;

export function isNonHttpScheme(rawUrl: string): boolean {
  return NON_HTTP_SCHEMES_RE.test(rawUrl);
}

/**
 * Detects whether a URL (resolved against optional `baseHref`) carries authority credentials
 * (`username` or `password`), so Worker/SharedWorker wrappers can preserve browser credential
 * rejection verbatim before `rewriteBackendUrl()` would strip userinfo.
 */
export function hasUrlCredentials(rawUrl: string, baseHref = ''): boolean {
  try {
    const trimmed = rawUrl.trim();
    const parsed = baseHref ? new URL(trimmed, baseHref) : new URL(trimmed);
    return Boolean(parsed.username || parsed.password);
  } catch {
    return false;
  }
}

function parseCurrentOriginUrl(currentOrigin: string): URL | null {
  if (!currentOrigin || currentOrigin === 'null') return null;
  try {
    const u = new URL(currentOrigin);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u;
  } catch {
    return null;
  }
}

/**
 * Resolves the effective document base URL safely:
 * - Guards opaque `"null"` `currentOrigin` (e.g. `CSP: sandbox` static files).
 * - Resolves relative `<base href="/app/">` against `currentOrigin` first so `new URL(raw, base)`
 *   never throws `TypeError: Invalid URL` on relative `<base href>`.
 */
function resolveEffectiveBase(ctx: UrlRewriteContext): { curUrl: URL; baseHref: string; crossOriginBase: boolean } | null {
  const curUrl = parseCurrentOriginUrl(ctx.currentOrigin);
  if (!curUrl) return null;
  const curBase = `${curUrl.origin}/`;
  if (!ctx.baseHref) {
    return { curUrl, baseHref: curBase, crossOriginBase: false };
  }
  try {
    const resolvedBase = new URL(ctx.baseHref, curBase);
    return {
      curUrl,
      baseHref: resolvedBase.href,
      crossOriginBase:
        resolvedBase.origin !== curUrl.origin ||
        (resolvedBase.protocol !== 'http:' && resolvedBase.protocol !== 'https:'),
    };
  } catch {
    return { curUrl, baseHref: curBase, crossOriginBase: false };
  }
}

/**
 * Matches a parsed URL against `targetOrigin` strictly by exact origin equality, while also
 * supporting RFC 3986 protocol-relative references (`//host[:port]/path`) when an HTTPS sandbox
 * wraps an HTTP backend target (aligned with Go `DestinationPolicy.RewriteLocationHeader`).
 * Explicit wrong-scheme URLs (e.g. `https://backend` for an `http://backend` target) NEVER match.
 */
function matchTargetOrigin(trimmed: string, parsed: URL, targetOrigin?: string): URL | null {
  if (!targetOrigin) return null;
  let targetUrl: URL;
  try {
    targetUrl = new URL(targetOrigin);
  } catch {
    return null;
  }
  if (parsed.origin === targetUrl.origin) {
    return parsed;
  }
  if (trimmed.startsWith('//') && !trimmed.startsWith('///') && !trimmed.startsWith('//\\')) {
    try {
      const relTarget = new URL(trimmed, targetUrl.origin);
      if (relTarget.origin === targetUrl.origin) {
        return relTarget;
      }
    } catch {
      // ignore invalid protocol-relative URL
    }
  }
  return null;
}

/**
 * Returns the raw query component including a lone trailing `?` (which WHATWG `URL.search` omits).
 */
export function extractRawSearch(url: URL): string {
  if (url.search) return url.search;
  const hashIdx = url.href.indexOf('#');
  const beforeHash = hashIdx === -1 ? url.href : url.href.slice(0, hashIdx);
  return beforeHash.endsWith('?') ? '?' : '';
}

/**
 * Rewrites an HTTP/HTTPS URL targeting the exact sandbox origin or exact backend target origin.
 * Returns a root-relative path when `<base href>` is same-origin, or an absolute sandbox origin URL
 * when `<base href>` is cross-origin (so browser resolution never drifts to the foreign base!).
 */
export function rewriteBackendUrl(rawUrl: string, ctx: UrlRewriteContext): string {
  if (!rawUrl || isNonHttpScheme(rawUrl)) return rawUrl;
  const trimmed = rawUrl.trim();
  if (trimmed.startsWith('#')) return rawUrl;

  const eff = resolveEffectiveBase(ctx);
  if (!eff) return rawUrl;

  let parsed: URL;
  try {
    parsed = new URL(trimmed, eff.baseHref);
  } catch {
    return rawUrl;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return rawUrl;
  }

  const rel = `${parsed.pathname}${extractRawSearch(parsed)}${parsed.hash}`;
  // P1-2 (G4): Preserve current origin when pathname starts with `//` so browsers never
  // re-parse a same-origin URL (`https://sbx//evil/x`) as a cross-origin scheme-relative URL.
  const prefix = eff.crossOriginBase || rel.startsWith('//') ? eff.curUrl.origin : '';

  if (parsed.origin === eff.curUrl.origin) {
    return `${prefix}${rel}`;
  }

  const targetMatch = matchTargetOrigin(trimmed, parsed, ctx.targetOrigin);
  if (targetMatch) {
    const targetRel = `${targetMatch.pathname}${extractRawSearch(targetMatch)}${targetMatch.hash}`;
    const targetPrefix = eff.crossOriginBase || targetRel.startsWith('//') ? eff.curUrl.origin : '';
    return `${targetPrefix}${targetRel}`;
  }

  return rawUrl;
}

/**
 * Rewrites a WebSocket URL (`ws:` / `wss:`) targeting the sandbox origin or exact backend target origin
 * into a canonical root-relative path. Returns `null` for all other origins.
 */
export function rewriteWebSocketTarget(rawUrl: string, ctx: UrlRewriteContext): string | null {
  if (!rawUrl || isNonHttpScheme(rawUrl)) return null;
  const eff = resolveEffectiveBase(ctx);
  if (!eff) return null;

  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed, eff.baseHref);
  } catch {
    return null;
  }
  const proto = parsed.protocol.toLowerCase();
  if (proto !== 'ws:' && proto !== 'wss:' && proto !== 'http:' && proto !== 'https:') {
    return null;
  }
  const httpScheme = proto === 'wss:' || proto === 'https:' ? 'https' : 'http';
  const curHost = eff.curUrl.host.toLowerCase();
  const hostPort = parsed.host.toLowerCase();

  if (hostPort === curHost) {
    return `${parsed.pathname}${extractRawSearch(parsed)}`;
  }
  if (ctx.targetOrigin) {
    try {
      const t = new URL(ctx.targetOrigin);
      if (hostPort === t.host.toLowerCase() && httpScheme === t.protocol.slice(0, -1)) {
        return `${parsed.pathname}${extractRawSearch(parsed)}`;
      }
      if (trimmed.startsWith('//') && !trimmed.startsWith('///') && !trimmed.startsWith('//\\')) {
        const relTarget = new URL(trimmed, t.origin);
        if (relTarget.origin === t.origin) {
          return `${relTarget.pathname}${extractRawSearch(relTarget)}`;
        }
      }
    } catch {
      // ignore
    }
  }
  return null;
}

/**
 * Resolves a link/window.open target into a proper top-level Portal URL so relative links
 * like `<a target="_blank" href="detail.html">` inside a cross-origin sandbox open Portal
 * instead of an orphaned bare sandbox tab.
 * Links already targeting `portalOrigin` are NEVER double-wrapped (returns `null` to open as-is).
 */
export function resolvePortalPopupUrl(rawUrl: string, ctx: UrlRewriteContext): string | null {
  if (!rawUrl || isNonHttpScheme(rawUrl)) return null;
  if (!ctx.nodeId || !ctx.nodeId.trim()) return null;
  if (!ctx.portalOrigin || ctx.portalOrigin.includes('?') || ctx.portalOrigin.includes('#')) {
    return null;
  }
  const portalUrl = parseCurrentOriginUrl(ctx.portalOrigin);
  if (
    !portalUrl ||
    portalUrl.username ||
    portalUrl.password ||
    portalUrl.pathname !== '/' ||
    portalUrl.search ||
    portalUrl.hash
  ) {
    return null;
  }
  const eff = resolveEffectiveBase(ctx);
  if (!eff) return null;

  const trimmed = rawUrl.trim();
  let resolved: URL;
  try {
    resolved = new URL(trimmed, eff.baseHref);
  } catch {
    return null;
  }
  if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
    return null;
  }
  // Never wrap links that already target Portal itself!
  if (resolved.origin === portalUrl.origin && portalUrl.origin !== eff.curUrl.origin) {
    return null;
  }

  let subPath: string | null = null;
  if (resolved.origin === eff.curUrl.origin) {
    if (resolved.pathname.startsWith('/__p2p_gw__/')) {
      return null;
    }
    subPath = `${resolved.pathname}${extractRawSearch(resolved)}${resolved.hash}`;
  } else {
    const targetMatch = matchTargetOrigin(trimmed, resolved, ctx.targetOrigin);
    if (targetMatch) {
      subPath = `${targetMatch.pathname}${extractRawSearch(targetMatch)}${targetMatch.hash}`;
    }
  }
  if (!subPath) return null;

  const params = [`path=${encodeURIComponent(subPath)}`];
  if (ctx.pinnedPk) {
    params.unshift(`pk=${encodeURIComponent(ctx.pinnedPk)}`);
  }
  return `${portalUrl.origin}/#${encodeURIComponent(ctx.nodeId)}?${params.join('&')}`;
}

/**
 * Rewrites an RFC 4918 WebDAV `Destination` request header targeting the exact sandbox origin
 * (either `http(s)://<swOrigin>/...` or protocol-relative `//<swHost>/...`) to `backendOrigin`
 * while preserving the raw path/query suffix verbatim (no `%2F`/`..`/`//` normalization) so the
 * Agent's single-pass `AllowsDestinationHeader` check validates the exact wire path and compliant
 * WebDAV upstreams see matching `Host` and `Destination` authorities. Cross-origin, relative-path,
 * wrong-scheme, userinfo-bearing, or malformed values are returned unchanged.
 */
export function rewriteSameOriginDestinationHeader(
  raw: string,
  swOrigin: string,
  backendOrigin: string
): string {
  if (!raw || !swOrigin || !backendOrigin) return raw;
  const trimmed = raw.replace(/^[ \t]+|[ \t]+$/g, '');
  if (!trimmed) return raw;
  for (let i = 0; i < trimmed.length; i++) {
    const c = trimmed.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return raw;
  }
  const isProtoRel = trimmed.startsWith('//');
  if (trimmed.startsWith('/') && !isProtoRel) return raw;
  if (isProtoRel && (trimmed.startsWith('///') || trimmed.startsWith('//\\'))) return raw;

  let swUrl: URL;
  let backendUrl: URL;
  try {
    swUrl = new URL(swOrigin);
    backendUrl = new URL(backendOrigin);
  } catch {
    return raw;
  }
  if (
    (swUrl.protocol !== 'http:' && swUrl.protocol !== 'https:') ||
    (backendUrl.protocol !== 'http:' && backendUrl.protocol !== 'https:')
  ) {
    return raw;
  }

  let schemeEnd: number;
  if (isProtoRel) {
    schemeEnd = 2;
  } else {
    const sep = trimmed.indexOf('://');
    if (sep <= 0) return raw;
    const scheme = trimmed.slice(0, sep).toLowerCase();
    if (scheme !== 'http' && scheme !== 'https') return raw;
    schemeEnd = sep + 3;
  }

  let parsed: URL;
  try {
    parsed = isProtoRel ? new URL(trimmed, swUrl.origin) : new URL(trimmed);
  } catch {
    return raw;
  }
  if (parsed.origin !== swUrl.origin || parsed.username !== '' || parsed.password !== '') {
    return raw;
  }

  let restIdx = -1;
  for (let i = schemeEnd; i < trimmed.length; i++) {
    const ch = trimmed[i];
    if (ch === '/' || ch === '?' || ch === '#') {
      restIdx = i;
      break;
    }
  }
  const authority = restIdx === -1 ? trimmed.slice(schemeEnd) : trimmed.slice(schemeEnd, restIdx);
  if (!authority || /[@\\\s]/.test(authority)) return raw;

  const rawSuffix =
    restIdx === -1
      ? '/'
      : trimmed[restIdx] === '/'
        ? trimmed.slice(restIdx)
        : `/${trimmed.slice(restIdx)}`;
  return `${backendUrl.origin}${rawSuffix}`;
}
