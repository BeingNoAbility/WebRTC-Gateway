/**
 * RFC 6265bis `document.cookie` assignment parser, `ClientCookieMirror`, and shared
 * W3C CookieStore validation primitives aligned with Go `ProxyCookieJar.ApplyClientMutations`.
 */

import { CookieMirrorStore } from '../shared/cookie_mirror';
import {
  MAX_CLIENT_COOKIE_PATH_BYTES,
  hasCookieControlOrSemicolon,
  isValidClientCookiePath,
  type ClientCookieMutation,
} from '../shared/ipc';

const textEncoder = new TextEncoder();

export const MAX_COOKIE_LIFETIME_MS = 400 * 24 * 3600 * 1000;
export const COOKIE_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
export const VALID_SAME_SITE = new Set(['strict', 'lax', 'none']);

export interface CookieParseContext {
  pathname?: string;
  now?: number;
  isSecureContext?: boolean;
  allowedHosts?: string[];
}

interface ParsedCookieAttrs {
  path: string;
  hasExplicitRootPath: boolean;
  hasSecureAttr: boolean;
  hasDomainAttr: boolean;
  expires: number;
  hasMaxAge: boolean;
  isDelete: boolean;
}

export function defaultCookiePath(pathname: string): string {
  if (!pathname || !pathname.startsWith('/')) return '/';
  if (pathname === '/') return '/';
  const lastSlash = pathname.lastIndexOf('/');
  if (lastSlash <= 0) return '/';
  const derived = pathname.slice(0, lastSlash);
  if (!isValidClientCookiePath(derived)) return '/';
  return derived;
}

function isIpLiteralHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, '');
  if (h.includes(':')) return true; // IPv6 literal
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h);
}

export function matchesAllowedCookieDomain(dom: string, allowedHosts: string[]): boolean {
  return allowedHosts.some((h) => {
    if (h === dom) return true;
    // Suffix matching requires non-IP host, multi-label domain (blocks TLD `'net'`, `'localhost'`, `'1'`),
    // and refuses `.localhost` parent suffix per RFC 6761 (aligned across document.cookie & cookieStore).
    if (isIpLiteralHost(h) || isIpLiteralHost(dom)) return false;
    if (!dom.includes('.') || dom.endsWith('.localhost')) return false;
    return h.endsWith(`.${dom}`);
  });
}

function parseCookieNameValue(firstSegment: string): { name: string; value: string } | null {
  const first = firstSegment.trim();
  const eq = first.indexOf('=');
  if (eq <= 0) return null;

  const name = first.slice(0, eq).trim();
  const value = first.slice(eq + 1).trim();
  // Match Go ProxyCookieJar.isValidCookieName (RFC 9110 tchar, <= 255 bytes) and RFC 6265bis §5.6 4096B name+value cap.
  if (!name || name.length > 255 || !COOKIE_NAME_RE.test(name)) return null;
  if (textEncoder.encode(name).byteLength + textEncoder.encode(value).byteLength > 4096) return null;
  if (hasCookieControlOrSemicolon(value)) return null;
  return { name, value };
}

function parseCookieMaxAgeAttr(aVal: string, now: number, state: ParsedCookieAttrs): void {
  if (!/^-?\d+$/.test(aVal)) return;
  const sec = Number.parseInt(aVal, 10);
  if (!Number.isFinite(sec)) return;
  state.hasMaxAge = true;
  if (sec <= 0) {
    state.isDelete = true;
    state.expires = 1;
    return;
  }
  const capped = Math.min(sec, 400 * 24 * 3600);
  state.expires = now + capped * 1000;
  state.isDelete = false;
}

function parseCookieExpiresAttr(aVal: string, now: number, state: ParsedCookieAttrs): void {
  if (state.hasMaxAge) return;
  const parsedMs = Date.parse(aVal);
  if (!Number.isFinite(parsedMs)) return;
  if (parsedMs <= now) {
    state.isDelete = true;
    state.expires = 1;
    return;
  }
  state.expires = Math.min(parsedMs, now + MAX_COOKIE_LIFETIME_MS);
  state.isDelete = false;
}

function applyCookieAttribute(
  attr: string,
  now: number,
  allowedHosts: string[],
  state: ParsedCookieAttrs
): boolean {
  const aEq = attr.indexOf('=');
  const aName = (aEq === -1 ? attr : attr.slice(0, aEq)).trim().toLowerCase();
  const aVal = aEq === -1 ? '' : attr.slice(aEq + 1).trim();

  if (aName === 'httponly') return false;
  if (aName === 'secure') {
    state.hasSecureAttr = true;
    return true;
  }
  if (aName === 'domain') {
    state.hasDomainAttr = true;
    const dom = aVal.replace(/^\.+/, '').toLowerCase();
    if (!dom || /[\s;\x00-\x1f\x7f]/.test(dom)) return false;
    return allowedHosts.length === 0 || matchesAllowedCookieDomain(dom, allowedHosts);
  }
  if (aName === 'path') {
    if (hasCookieControlOrSemicolon(aVal)) return false;
    if (aVal.startsWith('/')) {
      if (!isValidClientCookiePath(aVal)) return false;
      state.path = aVal;
      state.hasExplicitRootPath = aVal === '/';
    }
    return true;
  }
  if (aName === 'max-age') {
    parseCookieMaxAgeAttr(aVal, now, state);
  } else if (aName === 'expires') {
    parseCookieExpiresAttr(aVal, now, state);
  }
  return true;
}

function isCookiePrefixValid(
  lowerName: string,
  state: ParsedCookieAttrs,
  isSecure: boolean
): boolean {
  if (state.hasSecureAttr && !isSecure) return false;
  // RFC 6265bis §4.1.3: allow compliant __Secure- and __Host- cookies in Secure Contexts (P1-9 / A3-09).
  if (lowerName.startsWith('__secure-') && (!isSecure || !state.hasSecureAttr)) {
    return false;
  }
  if (
    lowerName.startsWith('__host-') &&
    (!isSecure || !state.hasSecureAttr || state.hasDomainAttr || !state.hasExplicitRootPath)
  ) {
    return false;
  }
  return true;
}

/**
 * Parses a JS `document.cookie = "..."` assignment into a structured `ClientCookieMutation`,
 * strictly aligned with Go `ProxyCookieJar.ApplyClientMutations` (rejects `HttpOnly`, `__Host-`,
 * `__Secure-`, foreign `Domain`, `Secure` on non-secure target origin, and CTL/semicolon hygiene)
 * so the browser mirror and Agent jar never split-brain.
 */
export function parseDocumentCookieAssignment(
  raw: string,
  pathnameOrCtx: string | CookieParseContext = '/'
): ClientCookieMutation | null {
  const ctx: CookieParseContext =
    typeof pathnameOrCtx === 'string' ? { pathname: pathnameOrCtx } : pathnameOrCtx;
  const currentPathname = ctx.pathname ?? '/';
  const now = ctx.now ?? Date.now();
  const isSecure = ctx.isSecureContext ?? true;
  const allowedHosts = (ctx.allowedHosts || []).map((h) => h.toLowerCase()).filter(Boolean);

  const parts = String(raw).split(';');
  if (parts.length === 0) return null;
  const nv = parseCookieNameValue(parts[0]);
  if (!nv) return null;

  const state: ParsedCookieAttrs = {
    path: defaultCookiePath(currentPathname),
    hasExplicitRootPath: false,
    hasSecureAttr: false,
    hasDomainAttr: false,
    expires: 0,
    hasMaxAge: false,
    isDelete: false,
  };

  for (let i = 1; i < parts.length; i++) {
    const attr = parts[i].trim();
    if (!attr) continue;
    if (!applyCookieAttribute(attr, now, allowedHosts, state)) return null;
  }

  if (!isCookiePrefixValid(nv.name.toLowerCase(), state, isSecure)) return null;

  if (state.isDelete) {
    const mut: ClientCookieMutation = { op: 'del', name: nv.name, path: state.path };
    if (state.hasSecureAttr) mut.secure = true;
    return mut;
  }
  const mut: ClientCookieMutation = {
    op: 'set',
    name: nv.name,
    value: nv.value,
    path: state.path,
    expires: state.expires > 0 ? state.expires : undefined,
  };
  if (state.hasSecureAttr) mut.secure = true;
  return mut;
}

export class ClientCookieMirror extends CookieMirrorStore {
  applyMutation(mut: ClientCookieMutation, now = Date.now()): void {
    this.setOrDelete(mut.op, mut.name, mut.value, mut.path, mut.expires, now, mut.secure);
  }

  serialize(pathname: string, now = Date.now()): string {
    return this.serializeForPath(pathname, now);
  }
}

export function validateCookieNameOrThrow(name: unknown): string {
  if (typeof name !== 'string') {
    throw new TypeError("Failed to execute on 'CookieStore': cookie name must be a string");
  }
  const trimmed = name.trim();
  if (!trimmed || trimmed.length > 255 || !COOKIE_NAME_RE.test(trimmed)) {
    throw new TypeError("Failed to execute on 'CookieStore': Cookie name is malformed");
  }
  return trimmed;
}

export function validateCookieValueOrThrow(value: unknown): string {
  if (typeof value !== 'string') {
    throw new TypeError("Failed to execute on 'CookieStore': cookie value must be a string");
  }
  if (textEncoder.encode(value).byteLength > 4096) {
    throw new TypeError("Failed to execute on 'CookieStore': Cookie value exceeds 4096 bytes");
  }
  if (hasCookieControlOrSemicolon(value)) {
    throw new TypeError("Failed to execute on 'CookieStore': Cookie value contains illegal characters");
  }
  return value;
}

export function validateCookiePathOrThrow(rawPath: unknown): string {
  if (rawPath === undefined || rawPath === null || rawPath === '') return '/';
  if (
    typeof rawPath !== 'string' ||
    !rawPath.startsWith('/') ||
    textEncoder.encode(rawPath).byteLength > MAX_CLIENT_COOKIE_PATH_BYTES
  ) {
    throw new TypeError("Failed to execute on 'CookieStore': Cookie path must start with '/'");
  }
  if (!isValidClientCookiePath(rawPath)) {
    throw new TypeError("Failed to execute on 'CookieStore': Cookie path contains illegal characters");
  }
  return rawPath;
}

export function validateCookieDomainOrThrow(rawDomain: unknown, allowedHosts: string[]): boolean {
  if (rawDomain === undefined || rawDomain === null || rawDomain === '') {
    return false;
  }
  if (typeof rawDomain !== 'string') {
    throw new TypeError("Failed to execute on 'CookieStore': Cookie domain must be a string");
  }
  const trimmed = rawDomain.trim();
  // W3C Cookie Store API forbids leading dots in `domain` (unlike legacy Set-Cookie).
  if (trimmed.startsWith('.')) {
    throw new TypeError("Failed to execute on 'CookieStore': Cookie domain must not start with '.'");
  }
  const dom = trimmed.toLowerCase();
  if (!dom || /[\s;\x00-\x1f\x7f]/.test(dom)) {
    throw new TypeError("Failed to execute on 'CookieStore': Cookie domain is malformed");
  }
  if (allowedHosts.length > 0 && !matchesAllowedCookieDomain(dom, allowedHosts)) {
    throw new TypeError("Failed to execute on 'CookieStore': Cookie domain must domain-match current host");
  }
  return true;
}

export function utf8CookieByteLength(str: string): number {
  return textEncoder.encode(str).byteLength;
}
