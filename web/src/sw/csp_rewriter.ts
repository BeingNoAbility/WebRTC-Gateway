/**
 * Service Worker CSP3 Directive Analyzer & Least-Privilege Rewriter
 * - Preserves upstream CSP directives while stripping conflicting `frame-ancestors` (and
 *   HTTP-mode `upgrade-insecure-requests`).
 * - Rewrites exact `backendOrigin` (and `connect-src` `backendWsOrigin`) tokens to `'self'` and
 *   path-scoped `backendOrigin/path` tokens to `${swOrigin}/path` (or `${swWsOrigin}/path` on
 *   `connect-src`), preserving case-sensitive path restrictions with strict Fail-Closed URL guards.
 * - Propagates or generates per-response script nonces and permits ONLY exact gateway script URLs
 *   when upstream policies restrict scripts without `'self'`.
 * - Keeps `object-src` / `frame-src` `blob:` synthesis strictly whole-origin-only (Fail-Closed).
 */

import { forEachCspPolicy } from '../shared/csp';
import { toAsciiLower } from '../shared/http_headers';
import {
  GATEWAY_BOOT_SCRIPT_PATH,
  resolvePatchAssetUrl,
  resolveWorkerEsmPatchAssetUrl,
} from './html_injector';

const CSP_NONCE_TOKEN_RE = /^'nonce-([A-Za-z0-9+/=_-]{1,128})'$/i;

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

// Fetch directives subject to Gecko's secondary CSP check against the Service Worker script URL
// on SW-synthesized `new Response(...)` bodies. Explicitly excludes `object-src`, `form-action`,
// and `base-uri`.
const GECKO_SYNTHETIC_FETCH_CSP_DIRECTIVES = new Set([
  'default-src',
  'script-src',
  'script-src-elem',
  'style-src',
  'style-src-elem',
  'img-src',
  'font-src',
  'connect-src',
  'media-src',
  'worker-src',
  'manifest-src',
  'frame-src',
  'child-src',
]);

const GECKO_SW_SCRIPT_PATH = '/__p2p_gw__/sw.js';

const NON_FETCH_SOURCE_KEYWORDS = new Set([
  "'unsafe-inline'",
  "'unsafe-eval'",
  "'wasm-unsafe-eval'",
  "'strict-dynamic'",
  "'unsafe-hashes'",
  "'report-sample'",
]);

export interface SandboxCspAnalysis {
  hasSandbox: boolean;
  blocksSameOriginScripts: boolean;
  blocksSubframes: boolean;
}

function normalizeOrigin(raw: string | undefined, allowWs = false): string {
  if (!raw) return '';
  const cleaned = raw.endsWith('/') ? raw.slice(0, -1) : raw;
  if (!cleaned || cleaned.includes('?') || cleaned.includes('#') || cleaned.includes('\\')) {
    return '';
  }
  const schemeSep = cleaned.indexOf('://');
  if (schemeSep <= 0) return '';
  const afterScheme = cleaned.slice(schemeSep + 3);
  if (!afterScheme || afterScheme.includes('/') || afterScheme.includes('@')) {
    return '';
  }
  for (let i = 0; i < cleaned.length; i++) {
    const c = cleaned.charCodeAt(i);
    if (c <= 0x20 || c > 0x7e) return '';
  }
  try {
    const u = new URL(cleaned);
    const validProto = allowWs
      ? u.protocol === 'ws:' || u.protocol === 'wss:'
      : u.protocol === 'http:' || u.protocol === 'https:';
    if (!validProto || u.username || u.password || u.pathname !== '/' || u.search || u.hash) {
      return '';
    }
    const canonicalHost = toAsciiLower(u.host);
    const rawAuthorityLower = toAsciiLower(afterScheme);
    const defaultPort = u.protocol === 'https:' || u.protocol === 'wss:' ? '443' : '80';
    if (
      rawAuthorityLower !== canonicalHost &&
      !(u.port === '' && rawAuthorityLower === `${canonicalHost}:${defaultPort}`)
    ) {
      return '';
    }
    return `${u.protocol}//${canonicalHost}`;
  } catch {
    return '';
  }
}

function normalizeHttpOrigin(raw?: string): { httpOrigin: string; wsOrigin: string } {
  const httpOrigin = normalizeOrigin(raw, false);
  if (!httpOrigin) return { httpOrigin: '', wsOrigin: '' };
  const wsOrigin = httpOrigin.startsWith('https://')
    ? `wss://${httpOrigin.slice('https://'.length)}`
    : `ws://${httpOrigin.slice('http://'.length)}`;
  return { httpOrigin, wsOrigin };
}

function parseStrictCspUrlToken(
  tok: string
): { url: URL; parsedOrigin: string; rawPath: string } | null {
  if (!tok) return null;
  const schemeSep = tok.indexOf('://');
  if (schemeSep <= 0 || tok.includes('?') || tok.includes('#') || tok.includes('\\')) {
    return null;
  }
  // Fail-Closed: CSP3 URL source-expressions are strictly ASCII VCHAR without `;` or `,`.
  // Rejecting non-ASCII characters across the entire token prevents UTS #46 IDNA folding
  // (e.g. U+212A Kelvin sign) and WHATWG URL whitespace/control stripping or path encoding drift.
  for (let i = 0; i < tok.length; i++) {
    const c = tok.charCodeAt(i);
    if (c <= 0x20 || c > 0x7e || c === 0x3b /* ; */ || c === 0x2c /* , */) {
      return null;
    }
  }
  const afterScheme = tok.slice(schemeSep + 3);
  const firstSlash = afterScheme.indexOf('/');
  const rawAuthority = firstSlash >= 0 ? afterScheme.slice(0, firstSlash) : afterScheme;
  // Fail-Closed: block both populated (`user@host`) and empty (`@host`) userinfo prefixes.
  if (!rawAuthority || rawAuthority.includes('@')) {
    return null;
  }
  let url: URL;
  try {
    url = new URL(tok);
  } catch {
    return null;
  }
  if (
    (url.protocol !== 'http:' &&
      url.protocol !== 'https:' &&
      url.protocol !== 'ws:' &&
      url.protocol !== 'wss:') ||
    url.username ||
    url.password ||
    url.search ||
    url.hash
  ) {
    return null;
  }
  // Fail-Closed: require raw authority to canonically match `url.host` (or explicit default port),
  // blocking invalid/non-canonical WHATWG URL folding (`host:`, `:0443`, `:08080`, `127.1`, `0x7f000001`).
  const canonicalHost = toAsciiLower(url.host);
  const rawAuthorityLower = toAsciiLower(rawAuthority);
  const defaultPort = url.protocol === 'https:' || url.protocol === 'wss:' ? '443' : '80';
  if (
    rawAuthorityLower !== canonicalHost &&
    !(url.port === '' && rawAuthorityLower === `${canonicalHost}:${defaultPort}`)
  ) {
    return null;
  }
  const parsedOrigin = `${url.protocol}//${canonicalHost}`;
  const rawPath = firstSlash >= 0 ? afterScheme.slice(firstSlash) : '';
  return { url, parsedOrigin, rawPath };
}

function isWhatwgDotSegment(seg: string): boolean {
  const low = toAsciiLower(seg);
  return (
    low === '.' ||
    low === '..' ||
    low === '%2e' ||
    low === '.%2e' ||
    low === '%2e.' ||
    low === '%2e%2e'
  );
}

function isExactBackendOriginToken(tok: string, canonicalBackendOrigin: string): boolean {
  if (!canonicalBackendOrigin) return false;
  const parsed = parseStrictCspUrlToken(tok);
  if (!parsed) return false;
  if (parsed.url.protocol !== 'http:' && parsed.url.protocol !== 'https:') return false;
  if (parsed.parsedOrigin !== canonicalBackendOrigin) return false;
  return parsed.rawPath === '' || parsed.rawPath === '/';
}

/**
 * Rewrites a single CSP source token referencing `backendOrigin` (or `backendWsOrigin` on
 * `connect-src`) into `'self'` for exact origin matches or `${swOrigin}${pathname}` /
 * `${swWsOrigin}${pathname}` for path-scoped matches while preserving exact case-sensitive paths.
 * Rejects userinfo spoofing, suffix/port spoofing, non-canonical hosts/ports, query/fragment
 * tokens, backslashes, and literal or percent-encoded dot-segment traversals Fail-Closed.
 */
export function rewriteBackendCspToken(
  tok: string,
  directiveName: string,
  backendOrigin: string,
  backendWsOrigin: string,
  swOrigin: string,
  swWsOrigin: string
): string {
  if (!backendOrigin || !tok) return tok;
  const normBackend = normalizeHttpOrigin(backendOrigin);
  if (!normBackend.httpOrigin) return tok;
  const normBackendWs = normalizeOrigin(backendWsOrigin, true) || normBackend.wsOrigin;
  const normSw = normalizeHttpOrigin(swOrigin);
  const normSwWs = normalizeOrigin(swWsOrigin, true) || normSw.wsOrigin;
  const normDirective = toAsciiLower(directiveName);

  const parsed = parseStrictCspUrlToken(tok);
  if (!parsed) return tok;

  const { url, parsedOrigin, rawPath } = parsed;
  const isHttpMatch =
    (url.protocol === 'http:' || url.protocol === 'https:') &&
    parsedOrigin === normBackend.httpOrigin;
  const isWsMatch =
    normDirective === 'connect-src' &&
    Boolean(normBackendWs) &&
    (url.protocol === 'ws:' || url.protocol === 'wss:') &&
    parsedOrigin === normBackendWs;

  if (!isHttpMatch && !isWsMatch) {
    return tok;
  }

  // Exact origin match (with or without a single trailing slash, including normalized default ports).
  if (rawPath === '' || rawPath === '/') {
    return "'self'";
  }

  // Fail-Closed: do not normalize literal or percent-encoded dot-segment paths (`/.`, `/..`, `/%2e%2e/`)
  // or any path mutated by WHATWG URL parsing, because CSP3 path-part matching is literal segment-based
  // and collapsing dot segments could widen a restriction.
  const rawSegs = rawPath.split('/');
  if (rawSegs.some(isWhatwgDotSegment) || url.pathname !== rawPath || url.pathname.length <= 1) {
    return tok;
  }

  const targetOrigin = isWsMatch ? normSwWs : normSw.httpOrigin;
  if (!targetOrigin) {
    return "'self'";
  }
  return `${targetOrigin}${rawPath}`;
}

export function hasSandboxCspDirective(cspValue: string): boolean {
  let found = false;
  forEachCspPolicy([cspValue], (dirs) => {
    if (dirs.some((d) => d.name === 'sandbox')) {
      found = true;
      return false;
    }
    return;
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
export function stripFrameAncestorsFromSandboxCsp(rawValue: string, isHttpSw: boolean): string {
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
    return;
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

/**
 * Strictly validates and canonicalizes a Gecko Service Worker script URL token so only exact
 * `${canonicalSwOrigin}/__p2p_gw__/sw.js` (HTTP/HTTPS, zero query/fragment/userinfo/traversal)
 * can ever be emitted into a CSP directive (Fail-Closed).
 */
export function normalizeGeckoSwScriptUrl(
  raw: string | undefined,
  canonicalSwOrigin: string
): string {
  if (!raw || !canonicalSwOrigin) return '';
  const parsed = parseStrictCspUrlToken(raw);
  if (!parsed) return '';
  if (parsed.url.protocol !== 'http:' && parsed.url.protocol !== 'https:') return '';
  if (parsed.parsedOrigin !== canonicalSwOrigin) return '';
  if (parsed.rawPath !== GECKO_SW_SCRIPT_PATH) return '';
  return `${parsed.parsedOrigin}${parsed.rawPath}`;
}

function shouldAppendGeckoSwScript(
  directiveName: string,
  tokens: string[],
  canonicalSwOrigin: string,
  swIsHttps: boolean,
  forWorker: boolean
): boolean {
  // W3C CSP3 §6.7.2.1: `'strict-dynamic'` applies ONLY to non-Worker script directives
  // (`script-src` / `script-src-elem`); it has NO effect on non-script Fetch directives or on
  // `default-src` when serving as fallback for `style-src` / `connect-src` / `img-src`.
  const suppressForStrictDynamic =
    !forWorker && (directiveName === 'script-src' || directiveName === 'script-src-elem');
  let hasSameOriginHttpPath = false;
  for (const tok of tokens) {
    const low = toAsciiLower(tok);
    if (
      low === "'self'" ||
      low === '*' ||
      low === 'http:' ||
      (swIsHttps && low === 'https:') ||
      (suppressForStrictDynamic && low === "'strict-dynamic'")
    ) {
      return false;
    }
    const parsed = parseStrictCspUrlToken(tok);
    if (!parsed) continue;
    if (parsed.url.protocol !== 'http:' && parsed.url.protocol !== 'https:') continue;
    if (parsed.parsedOrigin !== canonicalSwOrigin) continue;
    if (parsed.rawPath === '' || parsed.rawPath === '/') {
      return false;
    }
    if (parsed.rawPath.length > 1) {
      hasSameOriginHttpPath = true;
    }
  }
  return hasSameOriginHttpPath;
}

function gatewayScriptSources(
  swOrigin?: string,
  forWorker = false,
  validatedGeckoSwScriptUrl = ''
): string[] {
  const safeOrigin = (swOrigin || '').replace(/\/+$/, '');
  if (!safeOrigin) return [];
  if (forWorker) {
    return [
      `${safeOrigin}${resolveWorkerEsmPatchAssetUrl()}`,
      `${safeOrigin}${resolvePatchAssetUrl()}`,
    ];
  }
  const sources = [
    `${safeOrigin}${GATEWAY_BOOT_SCRIPT_PATH}`,
    `${safeOrigin}${resolvePatchAssetUrl()}`,
  ];
  if (validatedGeckoSwScriptUrl) {
    sources.push(validatedGeckoSwScriptUrl);
  }
  return sources;
}

export function extractPreferredCspNonce(cspValues: string[], forWorker = false): string | undefined {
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
      return;
    });
    if (found !== undefined) return found;
  }
  return undefined;
}

interface ScriptDirectiveFlags {
  dirNonce: string | undefined;
  hasSelf: boolean;
  hasWildcard: boolean;
  hasStrictDynamic: boolean;
  hasUnsafeInline: boolean;
}

interface ScriptRewriteState {
  detectedNonce: string | undefined;
  gwSources: string[];
  forWorker: boolean;
}

function scanScriptDirectiveFlags(tokens: string[]): ScriptDirectiveFlags {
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
  return { dirNonce, hasSelf, hasWildcard, hasStrictDynamic, hasUnsafeInline };
}

function rewriteNonceScriptDirective(
  tokens: string[],
  flags: ScriptDirectiveFlags,
  state: ScriptRewriteState
): { tokens: string[]; modified: boolean } {
  const { dirNonce, hasSelf, hasWildcard, hasStrictDynamic } = flags;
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
  const next =
    hasStrictDynamic && state.forWorker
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

function rewriteRestrictedScriptDirective(
  tokens: string[],
  flags: ScriptDirectiveFlags,
  state: ScriptRewriteState
): { tokens: string[]; modified: boolean } {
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
  if (!flags.hasUnsafeInline) {
    if (!state.detectedNonce) {
      state.detectedNonce = generateGatewayCspNonce();
    }
    next.push(`'nonce-${state.detectedNonce}'`);
  } else {
    next.unshift("'self'");
  }
  return { tokens: next, modified: true };
}

function rewriteScriptDirectiveTokens(
  tokens: string[],
  state: ScriptRewriteState
): { tokens: string[]; modified: boolean } {
  const flags = scanScriptDirectiveFlags(tokens);
  if (flags.dirNonce) {
    return rewriteNonceScriptDirective(tokens, flags, state);
  }

  // Without `'strict-dynamic'`, existing `'self'` or `*` already permits same-origin gateway scripts.
  if (!flags.hasStrictDynamic && (flags.hasSelf || flags.hasWildcard)) {
    return { tokens, modified: false };
  }

  // Under HTML `'strict-dynamic'`, CSP3 ignores URL host sources — generate/reuse a per-response nonce
  // while keeping `'strict-dynamic'` intact (`'strict-dynamic'` already disables `'unsafe-inline'`).
  if (flags.hasStrictDynamic && !state.forWorker) {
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

  return rewriteRestrictedScriptDirective(tokens, flags, state);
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

export function anyPolicyBlocksSameOriginObjects(
  cspValues: string[],
  opts: { swOrigin?: string; backendOrigin?: string }
): boolean {
  const { httpOrigin: backendOrigin } = normalizeHttpOrigin(opts.backendOrigin);
  const { httpOrigin: swOrigin } = normalizeHttpOrigin(opts.swOrigin);
  let blocked = false;
  forEachCspPolicy(cspValues, (dirs) => {
    let objectTokens: string[] | null = null;
    let defaultTokens: string[] | null = null;
    for (const dir of dirs) {
      if (dir.name === 'object-src' || dir.name === 'default-src') {
        const mapped = backendOrigin
          ? dir.tokens.map((tok) => (isExactBackendOriginToken(tok, backendOrigin) ? "'self'" : tok))
          : dir.tokens;
        if (dir.name === 'object-src') objectTokens = mapped;
        else defaultTokens = mapped;
      }
    }
    const effective = objectTokens ?? defaultTokens;
    if (effective && !objectTokensPermitSameOrigin(effective, swOrigin || opts.swOrigin, backendOrigin)) {
      blocked = true;
      return false;
    }
    return;
  });
  return blocked;
}

interface MutableCspDirective {
  name: string;
  tokens: string[];
}

interface CspPolicyRewriteContext {
  backendOrigin: string;
  backendWsOrigin: string;
  swOrigin: string;
  swWsOrigin: string;
  effectiveSwOrigin: string | undefined;
  isHttpSw: boolean;
  swIsHttps: boolean;
  forWorker: boolean;
  validatedGeckoSwScriptUrl: string;
  canSynthesizeObjectBlob: boolean;
}

function dedupeTokens(tokens: string[]): string[] {
  const deduped: string[] = [];
  for (const tok of tokens) {
    if (!deduped.includes(tok)) deduped.push(tok);
  }
  return deduped;
}

function applyBackendAndGeckoRewrites(
  directives: MutableCspDirective[],
  ctx: CspPolicyRewriteContext
): void {
  // First rewrite backendOrigin / backendOrigin/path tokens on source directives so effective
  // object-src / frame-src checks see the post-rewrite origins consistently regardless of ordering.
  if (ctx.backendOrigin) {
    for (const dir of directives) {
      if (CSP_SOURCE_DIRECTIVES.has(dir.name)) {
        dir.tokens = dir.tokens.map((tok) =>
          rewriteBackendCspToken(
            tok,
            dir.name,
            ctx.backendOrigin,
            ctx.backendWsOrigin,
            ctx.swOrigin,
            ctx.swWsOrigin
          )
        );
      }
    }
  }

  // Gecko-only least-privilege allowance: Gecko checks SW-synthesized `new Response(...)`
  // subresources against the SW script URL (`/__p2p_gw__/sw.js`). Append the exact canonical
  // SW script URL BEFORE `rewriteScriptDirectiveTokens()` ONLY on Fetch directives that already
  // carry a same-origin path-scoped HTTP(S) token and are not already covered by a broader source.
  if (!ctx.validatedGeckoSwScriptUrl) return;
  for (const dir of directives) {
    if (
      GECKO_SYNTHETIC_FETCH_CSP_DIRECTIVES.has(dir.name) &&
      shouldAppendGeckoSwScript(dir.name, dir.tokens, ctx.swOrigin, ctx.swIsHttps, ctx.forWorker) &&
      !dir.tokens.includes(ctx.validatedGeckoSwScriptUrl)
    ) {
      dir.tokens = [...dir.tokens, ctx.validatedGeckoSwScriptUrl];
    }
  }
}

function synthesizeBlobForDirective(
  explicitDir: MutableCspDirective | undefined,
  effectiveDir: MutableCspDirective,
  synthName: string
): MutableCspDirective | null {
  if (effectiveDir.tokens.some((tok) => tok.toLowerCase() === 'blob:')) {
    return null;
  }
  if (explicitDir) {
    explicitDir.tokens = [...explicitDir.tokens, 'blob:'];
    return null;
  }
  return {
    name: synthName,
    tokens: [...stripNonFetchSourceKeywords(effectiveDir.tokens), 'blob:'],
  };
}

function applyObjectAndFrameBlobSynthesis(
  directives: MutableCspDirective[],
  ctx: CspPolicyRewriteContext
): {
  synthesizedObjectDir: MutableCspDirective | null;
  synthesizedFrameDir: MutableCspDirective | null;
} {
  if (!ctx.canSynthesizeObjectBlob) {
    return { synthesizedObjectDir: null, synthesizedFrameDir: null };
  }
  const objectDir = directives.find((d) => d.name === 'object-src');
  const frameDir = directives.find((d) => d.name === 'frame-src');
  const childDir = directives.find((d) => d.name === 'child-src');
  const defaultDir = directives.find((d) => d.name === 'default-src');
  const effectiveObjectDir = objectDir ?? defaultDir;
  if (
    !effectiveObjectDir ||
    !objectTokensPermitSameOrigin(effectiveObjectDir.tokens, ctx.effectiveSwOrigin, ctx.backendOrigin)
  ) {
    return { synthesizedObjectDir: null, synthesizedFrameDir: null };
  }

  // F-06: Preserve upstream `object-src` / `frame-src` security while allowing `object_embed_patch.ts`
  // `blob:` rendering ONLY when upstream already permits whole-origin same-origin/backend object loads
  // across ALL policies in the response (Chromium checks both `object-src` and `frame-src` for document
  // `<object>` such as SVG; never relax upstream `object-src 'none'`, `frame-src 'none'`, or `default-src 'none'`).
  const synthesizedObjectDir = synthesizeBlobForDirective(objectDir, effectiveObjectDir, 'object-src');
  const effectiveFrameDir = frameDir ?? childDir ?? defaultDir;
  const canSynthesizeFrame =
    Boolean(effectiveFrameDir) &&
    objectTokensPermitSameOrigin(effectiveFrameDir!.tokens, ctx.effectiveSwOrigin, ctx.backendOrigin);
  const synthesizedFrameDir = canSynthesizeFrame
    ? synthesizeBlobForDirective(frameDir, effectiveFrameDir!, 'frame-src')
    : null;
  return { synthesizedObjectDir, synthesizedFrameDir };
}

function shouldRewriteExplicitScriptDirective(
  dirName: string,
  forWorker: boolean,
  hasScriptSrcElem: boolean
): boolean {
  // WC-04 (W3C CSP3 §6.8.1 + Blink/Gecko/WebKit): on Workers, explicit `script-src-elem`
  // constrains Classic Worker `importScripts()` while `script-src` constrains ESM static `import`
  // (and Classic fallback when `script-src-elem` is absent), so BOTH explicit directives must
  // permit the exact Worker patch URLs when present.
  if (forWorker) {
    return dirName === 'script-src' || dirName === 'script-src-elem';
  }
  return dirName === 'script-src-elem' || (dirName === 'script-src' && !hasScriptSrcElem);
}

function rewriteSingleCspPolicy(
  parsedDirs: ReadonlyArray<{ name: string; tokens: readonly string[] }>,
  ctx: CspPolicyRewriteContext,
  state: ScriptRewriteState
): string | null {
  const directives: MutableCspDirective[] = [];
  for (const dir of parsedDirs) {
    if (dir.name === 'frame-ancestors') continue;
    if (ctx.isHttpSw && dir.name === 'upgrade-insecure-requests') continue;
    directives.push({ name: dir.name, tokens: dir.tokens.slice() });
  }
  if (directives.length === 0) return null;

  const hasScriptSrc = directives.some((d) => d.name === 'script-src');
  const hasScriptSrcElem = directives.some((d) => d.name === 'script-src-elem');

  applyBackendAndGeckoRewrites(directives, ctx);
  const { synthesizedObjectDir, synthesizedFrameDir } = applyObjectAndFrameBlobSynthesis(
    directives,
    ctx
  );

  const renderedDirs: string[] = [];
  let synthesizedScriptDir: MutableCspDirective | null = null;

  for (const dir of directives) {
    let tokens = dir.tokens;
    const synthesizeFromDefault =
      dir.name === 'default-src' &&
      (state.forWorker ? !hasScriptSrc : !hasScriptSrc && !hasScriptSrcElem);

    if (synthesizeFromDefault) {
      // Keep `default-src` untouched (never relax `default-src 'none'` into `default-src 'self'`
      // which would open img-src/object-src/frame-src/connect-src). Synthesize minimal
      // `script-src-elem` for HTML documents, or `script-src` for Workers (so Firefox/WebKit ESM
      // static `import` and Classic `importScripts()` without explicit `script-src-elem` do not hit
      // `default-src`; any explicit Worker `script-src-elem` is rewritten separately below).
      const res = rewriteScriptDirectiveTokens(tokens, state);
      if (res.modified) {
        synthesizedScriptDir = {
          name: state.forWorker ? 'script-src' : 'script-src-elem',
          tokens: res.tokens,
        };
      }
    } else if (shouldRewriteExplicitScriptDirective(dir.name, state.forWorker, hasScriptSrcElem)) {
      tokens = rewriteScriptDirectiveTokens(tokens, state).tokens;
    }

    const deduped = dedupeTokens(tokens);
    renderedDirs.push(deduped.length > 0 ? `${dir.name} ${deduped.join(' ')}` : dir.name);
  }

  for (const synth of [synthesizedScriptDir, synthesizedObjectDir, synthesizedFrameDir]) {
    if (!synth) continue;
    renderedDirs.push(`${synth.name} ${dedupeTokens(synth.tokens).join(' ')}`);
  }

  return renderedDirs.length > 0 ? renderedDirs.join('; ') : null;
}

/**
 * Rewrites an upstream non-sandbox Content-Security-Policy value so upstream XSS protections
 * remain intact while removing conflicting `frame-ancestors`, mapping exact `backendOrigin` -> `'self'`
 * and path-scoped `backendOrigin/path` -> `${swOrigin}/path` (or `${swWsOrigin}/path` on `connect-src`),
 * permitting `blob:` on `object-src` ONLY when upstream already allows whole-origin same-origin/backend
 * objects (never relaxing `object-src 'none'`, path-scoped `object-src`, or `default-src 'none'`),
 * and permitting ONLY the two exact gateway script URLs (`/boot.js` + `/assets/patch.*.js`) or a
 * per-response CSP nonce.
 */
export function rewriteUpstreamCsp(
  rawValue: string,
  opts: {
    swOrigin?: string;
    backendOrigin?: string;
    preferredNonce?: string;
    forWorker?: boolean;
    allowObjectBlobSynthesis?: boolean;
    geckoSwScriptUrl?: string;
  } = {}
): { policy: string; scriptNonce?: string } {
  const { httpOrigin: backendOrigin, wsOrigin: backendWsOrigin } = normalizeHttpOrigin(
    opts.backendOrigin
  );
  const { httpOrigin: swOrigin, wsOrigin: swWsOrigin } = normalizeHttpOrigin(opts.swOrigin);
  const effectiveSwOrigin = swOrigin || opts.swOrigin;
  const forWorker = Boolean(opts.forWorker);
  const validatedGeckoSwScriptUrl = normalizeGeckoSwScriptUrl(opts.geckoSwScriptUrl, swOrigin);

  const ctx: CspPolicyRewriteContext = {
    backendOrigin,
    backendWsOrigin,
    swOrigin,
    swWsOrigin,
    effectiveSwOrigin,
    isHttpSw: Boolean(effectiveSwOrigin && toAsciiLower(effectiveSwOrigin).startsWith('http://')),
    swIsHttps: swOrigin.startsWith('https://'),
    forWorker,
    validatedGeckoSwScriptUrl,
    canSynthesizeObjectBlob:
      !forWorker &&
      opts.allowObjectBlobSynthesis !== false &&
      !anyPolicyBlocksSameOriginObjects([rawValue], {
        swOrigin: effectiveSwOrigin,
        backendOrigin: opts.backendOrigin,
      }),
  };
  const state: ScriptRewriteState = {
    detectedNonce: opts.preferredNonce ?? extractPreferredCspNonce([rawValue], forWorker),
    gwSources: gatewayScriptSources(effectiveSwOrigin, forWorker, validatedGeckoSwScriptUrl),
    forWorker,
  };

  const rewrittenPolicies: string[] = [];
  forEachCspPolicy([rawValue], (parsedDirs) => {
    const rewritten = rewriteSingleCspPolicy(parsedDirs, ctx, state);
    if (rewritten) {
      rewrittenPolicies.push(rewritten);
    }
  });

  return {
    policy: rewrittenPolicies.join(', '),
    scriptNonce: state.detectedNonce,
  };
}
