import { CookieMirrorStore, cookieEntryKey, type MirrorCookieEntry } from '../shared/cookie_mirror';
import { base64UrlEncode } from '../shared/crypto';
import {
  isCookieDelta,
  isRecord,
  type ClientCookieMutation,
  type CookieDelta,
} from '../shared/ipc';
import type { PrivateSWHandle, RuntimePatchConfig } from './types';

const textEncoder = new TextEncoder();
const MAX_COOKIE_LIFETIME_MS = 400 * 24 * 3600 * 1000;
const COOKIE_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const VALID_SAME_SITE = new Set(['strict', 'lax', 'none']);

export type VirtualCookieSameSite = 'strict' | 'lax' | 'none';

export interface VirtualCookieListItem {
  name: string;
  value: string;
  domain: string | null;
  path: string;
  expires: number | null;
  secure: boolean;
  sameSite: VirtualCookieSameSite;
  partitioned: boolean;
}

export interface VirtualCookieStore extends EventTarget {
  onchange: ((ev: Event) => unknown) | null;
  get(nameOrOptions?: string | { name?: string; url?: string }): Promise<VirtualCookieListItem | null>;
  getAll(nameOrOptions?: string | { name?: string; url?: string }): Promise<VirtualCookieListItem[]>;
  set(
    nameOrOptions:
      | string
      | {
          name: string;
          value: string;
          expires?: number | Date | null;
          domain?: string | null;
          path?: string;
          sameSite?: string;
          secure?: boolean;
          partitioned?: boolean;
        },
    value?: string
  ): Promise<void>;
  delete(
    nameOrOptions:
      | string
      | {
          name: string;
          domain?: string | null;
          path?: string;
          partitioned?: boolean;
        }
  ): Promise<void>;
}

export interface VirtualCookieStoreDeps {
  mirror: ClientCookieMirror;
  getOrigin: () => string;
  getPathname: () => string;
  getHref: () => string;
  isSecureContext: boolean;
  allowedHosts: string[];
  commitMutation: (mut: ClientCookieMutation) => void;
  now?: () => number;
}

function defaultCookiePath(pathname: string): string {
  if (!pathname || !pathname.startsWith('/')) return '/';
  if (pathname === '/') return '/';
  const lastSlash = pathname.lastIndexOf('/');
  if (lastSlash <= 0) return '/';
  const derived = pathname.slice(0, lastSlash);
  if (textEncoder.encode(derived).byteLength > 1024) return '/';
  for (let i = 0; i < derived.length; i++) {
    const c = derived.charCodeAt(i);
    if (c <= 0x1f || c === 0x7f || c === 0x3b) return '/';
  }
  return derived;
}

export interface CookieParseContext {
  pathname?: string;
  now?: number;
  isSecureContext?: boolean;
  allowedHosts?: string[];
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
    typeof pathnameOrCtx === 'string'
      ? { pathname: pathnameOrCtx }
      : pathnameOrCtx;
  const currentPathname = ctx.pathname ?? '/';
  const now = ctx.now ?? Date.now();
  const isSecure = ctx.isSecureContext ?? true;
  const allowedHosts = (ctx.allowedHosts || []).map((h) => h.toLowerCase()).filter(Boolean);

  const parts = String(raw).split(';');
  if (parts.length === 0) return null;
  const first = parts[0].trim();
  const eq = first.indexOf('=');
  if (eq <= 0) return null;

  const name = first.slice(0, eq).trim();
  const value = first.slice(eq + 1).trim();
  // Match Go ProxyCookieJar.isValidCookieName (RFC 9110 tchar, <= 255 bytes) and RFC 6265bis §5.6 4096B name+value cap.
  if (!name || name.length > 255 || !/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) return null;
  const lowerName = name.toLowerCase();
  if (textEncoder.encode(name).byteLength + textEncoder.encode(value).byteLength > 4096) return null;
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c < 0x20 || c === 0x7f || c === 0x3b) return null;
  }

  let path = defaultCookiePath(currentPathname);
  let hasExplicitRootPath = false;
  let hasSecureAttr = false;
  let hasDomainAttr = false;
  let expires = 0;
  let hasMaxAge = false;
  let isDelete = false;

  for (let i = 1; i < parts.length; i++) {
    const attr = parts[i].trim();
    if (!attr) continue;
    const aEq = attr.indexOf('=');
    const aName = (aEq === -1 ? attr : attr.slice(0, aEq)).trim().toLowerCase();
    const aVal = aEq === -1 ? '' : attr.slice(aEq + 1).trim();

    if (aName === 'httponly') {
      return null;
    } else if (aName === 'secure') {
      hasSecureAttr = true;
    } else if (aName === 'domain') {
      hasDomainAttr = true;
      const dom = aVal.replace(/^\.+/, '').toLowerCase();
      if (!dom || /[\s;\x00-\x1f\x7f]/.test(dom)) return null;
      if (allowedHosts.length > 0 && !matchesAllowedCookieDomain(dom, allowedHosts)) {
        return null;
      }
    } else if (aName === 'path') {
      for (let j = 0; j < aVal.length; j++) {
        const c = aVal.charCodeAt(j);
        if (c < 0x20 || c === 0x7f || c === 0x3b) return null;
      }
      if (aVal.startsWith('/')) {
        if (textEncoder.encode(aVal).byteLength > 1024) return null;
        path = aVal;
        hasExplicitRootPath = aVal === '/';
      }
    } else if (aName === 'max-age') {
      if (/^-?\d+$/.test(aVal)) {
        const sec = Number.parseInt(aVal, 10);
        if (Number.isFinite(sec)) {
          hasMaxAge = true;
          if (sec <= 0) {
            isDelete = true;
            expires = 1;
          } else {
            const capped = Math.min(sec, 400 * 24 * 3600);
            expires = now + capped * 1000;
            isDelete = false;
          }
        }
      }
    } else if (aName === 'expires' && !hasMaxAge) {
      const parsedMs = Date.parse(aVal);
      if (Number.isFinite(parsedMs)) {
        if (parsedMs <= now) {
          isDelete = true;
          expires = 1;
        } else {
          expires = Math.min(parsedMs, now + MAX_COOKIE_LIFETIME_MS);
          isDelete = false;
        }
      }
    }
  }

  if (hasSecureAttr && !isSecure) {
    return null;
  }
  // RFC 6265bis §4.1.3: allow compliant __Secure- and __Host- cookies in Secure Contexts (P1-9 / A3-09).
  if (lowerName.startsWith('__secure-') && (!isSecure || !hasSecureAttr)) {
    return null;
  }
  if (lowerName.startsWith('__host-') && (!isSecure || !hasSecureAttr || hasDomainAttr || !hasExplicitRootPath)) {
    return null;
  }

  if (isDelete) {
    const mut: ClientCookieMutation = { op: 'del', name, path };
    if (hasSecureAttr) mut.secure = true;
    return mut;
  }
  const mut: ClientCookieMutation = {
    op: 'set',
    name,
    value,
    path,
    expires: expires > 0 ? expires : undefined,
  };
  if (hasSecureAttr) mut.secure = true;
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

function validateCookieNameOrThrow(name: unknown): string {
  if (typeof name !== 'string') {
    throw new TypeError("Failed to execute on 'CookieStore': cookie name must be a string");
  }
  const trimmed = name.trim();
  if (!trimmed || trimmed.length > 255 || !COOKIE_NAME_RE.test(trimmed)) {
    throw new TypeError("Failed to execute on 'CookieStore': Cookie name is malformed");
  }
  return trimmed;
}

function validateCookieValueOrThrow(value: unknown): string {
  if (typeof value !== 'string') {
    throw new TypeError("Failed to execute on 'CookieStore': cookie value must be a string");
  }
  if (textEncoder.encode(value).byteLength > 4096) {
    throw new TypeError("Failed to execute on 'CookieStore': Cookie value exceeds 4096 bytes");
  }
  for (let i = 0; i < value.length; i++) {
    const c = value.charCodeAt(i);
    if (c < 0x20 || c === 0x7f || c === 0x3b) {
      throw new TypeError("Failed to execute on 'CookieStore': Cookie value contains illegal characters");
    }
  }
  return value;
}

function validateCookiePathOrThrow(rawPath: unknown): string {
  if (rawPath === undefined || rawPath === null || rawPath === '') return '/';
  if (typeof rawPath !== 'string' || !rawPath.startsWith('/') || textEncoder.encode(rawPath).byteLength > 1024) {
    throw new TypeError("Failed to execute on 'CookieStore': Cookie path must start with '/'");
  }
  for (let i = 0; i < rawPath.length; i++) {
    const c = rawPath.charCodeAt(i);
    if (c < 0x20 || c === 0x7f || c === 0x3b) {
      throw new TypeError("Failed to execute on 'CookieStore': Cookie path contains illegal characters");
    }
  }
  return rawPath;
}

function isIpLiteralHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, '');
  if (h.includes(':')) return true; // IPv6 literal
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h);
}

function matchesAllowedCookieDomain(dom: string, allowedHosts: string[]): boolean {
  return allowedHosts.some((h) => {
    if (h === dom) return true;
    // Suffix matching requires non-IP host, multi-label domain (blocks TLD `'net'`, `'localhost'`, `'1'`),
    // and refuses `.localhost` parent suffix per RFC 6761 (aligned across document.cookie & cookieStore).
    if (isIpLiteralHost(h) || isIpLiteralHost(dom)) return false;
    if (!dom.includes('.') || dom.endsWith('.localhost')) return false;
    return h.endsWith(`.${dom}`);
  });
}

function validateCookieDomainOrThrow(rawDomain: unknown, allowedHosts: string[]): boolean {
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

function buildCookieChangeEvent(
  changed: VirtualCookieListItem[],
  deleted: VirtualCookieListItem[]
): Event {
  const Ctor = (globalThis as {
    CookieChangeEvent?: new (
      type: string,
      init: { changed: VirtualCookieListItem[]; deleted: VirtualCookieListItem[] }
    ) => Event;
  }).CookieChangeEvent;
  if (typeof Ctor === 'function') {
    try {
      return new Ctor('change', { changed, deleted });
    } catch {
      // fall back to generic Event with read-only properties
    }
  }
  const ev = new Event('change');
  Object.defineProperty(ev, 'changed', { value: Object.freeze(changed.slice()), enumerable: true });
  Object.defineProperty(ev, 'deleted', { value: Object.freeze(deleted.slice()), enumerable: true });
  return ev;
}

/**
 * Pure in-memory W3C Cookie Store API (`window.cookieStore`) backed by `ClientCookieMirror` and
 * synchronized with Agent `ProxyCookieJar` — eliminates cross-site iframe `TypeError: Cookie was malformed`
 * failures AND prevents native `cookieStore.set` from leaking cookies into the real browser cookie jar.
 */
export function createVirtualCookieStore(deps: VirtualCookieStoreDeps): {
  store: VirtualCookieStore;
  notifyDeltas: (deltas: CookieDelta[]) => void;
  clearSameSite: (path: string, name: string) => void;
} {
  const allowedHosts = deps.allowedHosts.map((h) => h.toLowerCase()).filter(Boolean);
  const nowFn = deps.now ?? (() => Date.now());
  const sameSiteByKey = new Map<string, VirtualCookieSameSite>();
  let onchangeHandler: ((ev: Event) => unknown) | null = null;

  const pruneSameSiteMetadata = () => {
    for (const k of sameSiteByKey.keys()) {
      if (!deps.mirror.hasKey(k)) {
        sameSiteByKey.delete(k);
      }
    }
  };

  const toListItem = (e: MirrorCookieEntry): VirtualCookieListItem => {
    const key = cookieEntryKey(e.path, e.name);
    return {
      name: e.name,
      value: e.value,
      domain: null,
      path: e.path,
      expires: e.expires > 0 ? e.expires : null,
      secure: Boolean(e.secure),
      sameSite: sameSiteByKey.get(key) ?? 'lax',
      partitioned: false,
    };
  };

  const resolveQueryTarget = (
    nameOrOptions?: string | { name?: string; url?: string }
  ): { reqPath: string; nameFilter?: string } => {
    if (nameOrOptions === undefined || nameOrOptions === null) {
      return { reqPath: deps.getPathname() };
    }
    if (typeof nameOrOptions === 'string') {
      return { reqPath: deps.getPathname(), nameFilter: nameOrOptions };
    }
    if (!isRecord(nameOrOptions)) {
      throw new TypeError("Failed to execute on 'CookieStore': options must be a string or object");
    }
    let reqPath = deps.getPathname();
    if (nameOrOptions.url !== undefined && nameOrOptions.url !== null) {
      let parsed: URL;
      try {
        parsed = new URL(String(nameOrOptions.url), deps.getHref());
      } catch {
        throw new TypeError("Failed to execute on 'CookieStore': Invalid URL");
      }
      if (parsed.origin !== deps.getOrigin()) {
        throw new TypeError("Failed to execute on 'CookieStore': URL must match the document origin");
      }
      reqPath = parsed.pathname || '/';
    }
    const nameFilter =
      nameOrOptions.name !== undefined && nameOrOptions.name !== null
        ? String(nameOrOptions.name)
        : undefined;
    return { reqPath, nameFilter };
  };

  // Subclass EventTarget directly so `ev.target === window.cookieStore` per W3C spec (P2-4).
  class VirtualCookieStoreImpl extends EventTarget implements VirtualCookieStore {
    get onchange(): ((ev: Event) => unknown) | null {
      return onchangeHandler;
    }
    set onchange(fn: ((ev: Event) => unknown) | null) {
      onchangeHandler = typeof fn === 'function' ? fn : null;
    }

    async getAll(nameOrOptions?: string | { name?: string; url?: string }): Promise<VirtualCookieListItem[]> {
      const { reqPath, nameFilter } = resolveQueryTarget(nameOrOptions);
      const list = deps.mirror.queryForPath(reqPath, nameFilter, nowFn()).map(toListItem);
      pruneSameSiteMetadata();
      return list;
    }

    async get(nameOrOptions?: string | { name?: string; url?: string }): Promise<VirtualCookieListItem | null> {
      const { reqPath, nameFilter } = resolveQueryTarget(nameOrOptions);
      const list = deps.mirror.queryForPath(reqPath, nameFilter, nowFn());
      pruneSameSiteMetadata();
      return list.length > 0 ? toListItem(list[0]) : null;
    }

    async set(
      nameOrOptions:
        | string
        | {
            name: string;
            value: string;
            expires?: number | Date | null;
            domain?: string | null;
            path?: string;
            sameSite?: string;
            secure?: boolean;
            partitioned?: boolean;
          },
      valueArg?: string
    ): Promise<void> {
      let opts: {
        name: unknown;
        value: unknown;
        expires?: number | Date | null;
        domain?: string | null;
        path?: string;
        sameSite?: string;
        secure?: boolean;
      };
      if (typeof nameOrOptions === 'string') {
        if (arguments.length < 2) {
          throw new TypeError("Failed to execute 'set' on 'CookieStore': 2 arguments required");
        }
        opts = { name: nameOrOptions, value: String(valueArg) };
      } else if (isRecord(nameOrOptions)) {
        opts = nameOrOptions as typeof opts;
      } else {
        throw new TypeError("Failed to execute 'set' on 'CookieStore': invalid arguments");
      }

      const name = validateCookieNameOrThrow(opts.name);
      const value = validateCookieValueOrThrow(opts.value);
      const path = validateCookiePathOrThrow(opts.path);
      const hasDomain = validateCookieDomainOrThrow(opts.domain, allowedHosts);

      // Align single-cookie name+value ceiling with RFC 6265bis §5.6 & Go ProxyCookieJar (<= 4096 bytes).
      const nameValueBytes =
        textEncoder.encode(name).byteLength + textEncoder.encode(value).byteLength;
      if (nameValueBytes > 4096) {
        throw new TypeError("Failed to execute 'set' on 'CookieStore': Cookie name+value exceeds 4096 bytes");
      }

      let sameSite: VirtualCookieSameSite = 'lax';
      if (opts.sameSite !== undefined && opts.sameSite !== null) {
        const s = String(opts.sameSite);
        if (!VALID_SAME_SITE.has(s)) {
          throw new TypeError(`Failed to execute 'set' on 'CookieStore': Invalid sameSite value '${s}'`);
        }
        sameSite = s as VirtualCookieSameSite;
      }

      const now = nowFn();
      let expires: number | undefined;
      let isDelete = false;
      if (opts.expires !== undefined && opts.expires !== null) {
        const rawMs = opts.expires instanceof Date ? opts.expires.getTime() : Number(opts.expires);
        if (!Number.isFinite(rawMs)) {
          throw new TypeError("Failed to execute 'set' on 'CookieStore': Invalid expires timestamp");
        }
        if (rawMs <= now) {
          isDelete = true;
          expires = 1;
        } else {
          expires = Math.trunc(Math.min(rawMs, now + MAX_COOKIE_LIFETIME_MS));
        }
      }

      const lowerName = name.toLowerCase();
      const hasPrefixSecure = lowerName.startsWith('__secure-') || lowerName.startsWith('__host-');
      if (hasPrefixSecure && opts.secure === false) {
        throw new TypeError("Failed to execute 'set' on 'CookieStore': __Secure-/__Host- cookie requires secure=true");
      }
      if (sameSite === 'none' && opts.secure === false) {
        throw new TypeError("Failed to execute 'set' on 'CookieStore': SameSite=None requires secure=true");
      }

      const existing = deps.mirror.getEntry(path, name, now);
      const inheritSecure =
        opts.secure === undefined && Boolean(existing?.secure) && deps.isSecureContext;
      const needsSecure =
        opts.secure === true || hasPrefixSecure || sameSite === 'none' || inheritSecure;
      if (needsSecure && !deps.isSecureContext) {
        throw new TypeError("Failed to execute 'set' on 'CookieStore': Secure cookie requires secure target context");
      }
      if (lowerName.startsWith('__host-') && (hasDomain || path !== '/')) {
        throw new TypeError("Failed to execute 'set' on 'CookieStore': __Host- cookie requires path='/' and no domain");
      }

      if (deps.mirror.isHttpOnlyBlocked(name, now)) {
        return;
      }

      const key = cookieEntryKey(path, name);
      if (isDelete) {
        const mut: ClientCookieMutation = { op: 'del', name, path };
        if (needsSecure) mut.secure = true;
        deps.commitMutation(mut);
        sameSiteByKey.delete(key);
        pruneSameSiteMetadata();
        if (existing) {
          emitChange([], [{
            name,
            value: '',
            domain: null,
            path,
            expires: null,
            secure: Boolean(existing.secure || needsSecure),
            sameSite,
            partitioned: false,
          }]);
        }
        return;
      }

      const mut: ClientCookieMutation = { op: 'set', name, value, path, expires };
      if (needsSecure) mut.secure = true;
      deps.commitMutation(mut);
      sameSiteByKey.set(key, sameSite);
      pruneSameSiteMetadata();
      emitChange([{
        name,
        value,
        domain: null,
        path,
        expires: expires ?? null,
        secure: needsSecure,
        sameSite,
        partitioned: false,
      }], []);
    }

    async delete(
      nameOrOptions:
        | string
        | {
            name: string;
            domain?: string | null;
            path?: string;
            partitioned?: boolean;
          }
    ): Promise<void> {
      let opts: { name: unknown; domain?: string | null; path?: string };
      if (typeof nameOrOptions === 'string') {
        opts = { name: nameOrOptions };
      } else if (isRecord(nameOrOptions)) {
        opts = nameOrOptions as typeof opts;
      } else {
        throw new TypeError("Failed to execute 'delete' on 'CookieStore': invalid arguments");
      }

      const name = validateCookieNameOrThrow(opts.name);
      const path = validateCookiePathOrThrow(opts.path);
      const hasDomain = validateCookieDomainOrThrow(opts.domain, allowedHosts);
      const lowerName = name.toLowerCase();
      const needsSecure = lowerName.startsWith('__secure-') || lowerName.startsWith('__host-');
      if (needsSecure && !deps.isSecureContext) {
        throw new TypeError("Failed to execute 'delete' on 'CookieStore': Secure cookie requires secure target context");
      }
      if (lowerName.startsWith('__host-') && (hasDomain || path !== '/')) {
        throw new TypeError("Failed to execute 'delete' on 'CookieStore': __Host- cookie requires path='/' and no domain");
      }

      const now = nowFn();
      if (deps.mirror.isHttpOnlyBlocked(name, now)) {
        return;
      }
      const existing = deps.mirror.getEntry(path, name, now);
      const key = cookieEntryKey(path, name);
      const prevSameSite = sameSiteByKey.get(key) ?? 'lax';
      sameSiteByKey.delete(key);
      const mut: ClientCookieMutation = { op: 'del', name, path };
      if (needsSecure || existing?.secure) mut.secure = true;
      deps.commitMutation(mut);
      pruneSameSiteMetadata();
      if (existing) {
        emitChange([], [{
          name,
          value: '',
          domain: null,
          path,
          expires: null,
          secure: Boolean(existing.secure || needsSecure),
          sameSite: prevSameSite,
          partitioned: false,
        }]);
      }
    }
  }

  const store = new VirtualCookieStoreImpl();

  const emitChange = (changed: VirtualCookieListItem[], deleted: VirtualCookieListItem[]) => {
    if (changed.length === 0 && deleted.length === 0) return;
    const ev = buildCookieChangeEvent(changed, deleted);
    store.dispatchEvent(ev);
    if (typeof onchangeHandler === 'function') {
      onchangeHandler.call(store, ev);
    }
  };

  const notifyDeltas = (deltas: CookieDelta[]) => {
    const now = nowFn();
    const changed: VirtualCookieListItem[] = [];
    const deleted: VirtualCookieListItem[] = [];
    for (const d of deltas) {
      if (d.httpOnly) continue;
      const path = d.path || '/';
      const key = cookieEntryKey(path, d.name);
      const isExpired = d.expires !== undefined && d.expires > 0 && d.expires <= now;
      if (d.op === 'del' || isExpired) {
        const prevSameSite = sameSiteByKey.get(key) ?? 'lax';
        sameSiteByKey.delete(key);
        deleted.push({
          name: d.name,
          value: '',
          domain: null,
          path,
          expires: null,
          secure: Boolean(d.secure),
          sameSite: prevSameSite,
          partitioned: false,
        });
      } else {
        sameSiteByKey.delete(key);
        changed.push({
          name: d.name,
          value: d.value ?? '',
          domain: null,
          path,
          expires: d.expires && d.expires > 0 ? d.expires : null,
          secure: Boolean(d.secure),
          sameSite: 'lax',
          partitioned: false,
        });
      }
    }
    pruneSameSiteMetadata();
    emitChange(changed, deleted);
  };

  const clearSameSite = (rawPath: string, name: string) => {
    sameSiteByKey.delete(cookieEntryKey(rawPath || '/', name));
  };

  return { store, notifyDeltas, clearSameSite };
}

export function resolveEffectiveCookiePathname(
  targetWin: Window | undefined,
  fallbackPathname: string,
  expectedOrigin?: string
): string {
  const allowedOrigin = expectedOrigin ?? (typeof location !== 'undefined' ? location.origin : '');
  try {
    const href = targetWin?.location?.href || '';
    if (href.startsWith('http://') || href.startsWith('https://')) {
      const parsed = new URL(href);
      if (!allowedOrigin || parsed.origin === allowedOrigin) {
        return parsed.pathname || '/';
      }
      return fallbackPathname || '/';
    }
    const base = targetWin?.document?.baseURI || '';
    if (base.startsWith('http://') || base.startsWith('https://')) {
      const parsed = new URL(base);
      // RFC 6265 / WHATWG HTML: a cross-origin `<base href>` must NEVER change a document's cookie path.
      if (!allowedOrigin || parsed.origin === allowedOrigin) {
        return parsed.pathname || '/';
      }
    }
  } catch {
    // ignore detached / opaque / cross-origin errors
  }
  return fallbackPathname || '/';
}

export interface AttachedCookieWindowHandle {
  detach: () => void;
  restore: () => void;
}

export interface AttachCookieWindowOptions {
  skipPagehideListener?: boolean;
}

export interface CookieBridgeState {
  getUnsyncedMutationsPayload: () => { b64: string; maxSeq: number; list: ClientCookieMutation[] };
  pruneUnsyncedUpTo: (maxSeq: number) => void;
  applyDeltas: (deltas: CookieDelta[]) => void;
  attachToWindow: (
    targetWin: Window,
    opts?: AttachCookieWindowOptions
  ) => AttachedCookieWindowHandle | void;
}

export function installCookiePatch(
  cfg: RuntimePatchConfig,
  swHandle: PrivateSWHandle | null,
  notifyPortalSwEvicted: () => void
): CookieBridgeState {
  const mirror = new ClientCookieMirror();
  mirror.applyDeltas(cfg.initCookies);

  const allowedCookieHosts: string[] = [location.hostname];
  if (cfg.backendOrigin) {
    try {
      allowedCookieHosts.push(new URL(cfg.backendOrigin).hostname);
    } catch {
      // ignore
    }
  }
  // Authoritative secure-origin flag delivered by Go Agent (ProxyCookieJar.IsSecureCookieOrigin),
  // falling back to browser protocol only if omitted in standalone unit tests.
  const isTargetSecureContext =
    typeof cfg.cookieSecureContext === 'boolean'
      ? cfg.cookieSecureContext
      : location.protocol === 'https:';

  let mutSeq = 0;
  const unsyncedMuts: Array<{ seq: number; ts: number; mut: ClientCookieMutation }> = [];

  const pruneUnsyncedUpTo = (maxSeq: number) => {
    if (maxSeq <= 0 || unsyncedMuts.length === 0) return;
    while (unsyncedMuts.length > 0 && unsyncedMuts[0].seq <= maxSeq) {
      unsyncedMuts.shift();
    }
  };

  let swPostQueue: Promise<void> | null = null;
  const postCookieMutationToSW = (seq: number, mut: ClientCookieMutation) => {
    if (!swHandle) return;
    const send = (target: ServiceWorker) => {
      const ch = new MessageChannel();
      let settled = false;
      let cleanupTimer: ReturnType<typeof setTimeout> | undefined;
      const cleanup = () => {
        if (cleanupTimer !== undefined) {
          clearTimeout(cleanupTimer);
          cleanupTimer = undefined;
        }
        ch.port1.onmessage = null;
        try {
          ch.port1.close();
        } catch {
          // ignore
        }
      };
      ch.port1.onmessage = (ev: MessageEvent) => {
        if (settled) return;
        settled = true;
        const msg = ev.data;
        if (!isRecord(msg) || msg.applied !== false) {
          const idx = unsyncedMuts.findIndex((x) => x.seq === seq);
          if (idx >= 0) unsyncedMuts.splice(idx, 1);
        }
        cleanup();
      };
      cleanupTimer = setTimeout(cleanup, 5_000);
      try {
        target.postMessage({ type: 'SW_COOKIE_MUTATE', seq, mutations: [mut] }, [ch.port2]);
      } catch {
        cleanup();
      }
    };
    const ctrl = swHandle.getController();
    if (ctrl && !swPostQueue) {
      send(ctrl);
      return;
    }
    const prev = swPostQueue ?? Promise.resolve();
    const next = prev
      .then(async () => {
        const liveCtrl = swHandle.getController();
        if (liveCtrl) {
          send(liveCtrl);
          return;
        }
        const reg = await swHandle.getReady();
        if (reg.active) send(reg.active);
      })
      .catch(() => {})
      .finally(() => {
        if (swPostQueue === next) {
          swPostQueue = null;
        }
      });
    swPostQueue = next;
  };

  const commitClientMutation = (mut: ClientCookieMutation) => {
    mirror.applyMutation(mut);
    const seq = ++mutSeq;
    unsyncedMuts.push({ seq, ts: Date.now(), mut });
    if (unsyncedMuts.length > 128) unsyncedMuts.shift();
    postCookieMutationToSW(seq, mut);
  };

  type NotifierEntry = {
    isMain: boolean;
    getWin: () => Window | undefined;
    notify: (deltas: CookieDelta[]) => void;
    clearSameSite: (path: string, name: string) => void;
  };
  const childNotifiers = new Set<NotifierEntry>();

  const pruneClosedNotifiers = () => {
    for (const entry of Array.from(childNotifiers)) {
      if (entry.isMain) continue;
      let closed = false;
      try {
        const w = entry.getWin();
        closed = !w || Boolean(w.closed);
      } catch {
        closed = true;
      }
      if (closed) {
        childNotifiers.delete(entry);
      }
    }
  };

  const attachToWindow = (
    targetWin: Window,
    opts: AttachCookieWindowOptions = {}
  ): AttachedCookieWindowHandle => {
    pruneClosedNotifiers();
    const isMain = targetWin === window;
    const winRef = !isMain && typeof WeakRef === 'function' ? new WeakRef(targetWin) : null;
    const getWin = (): Window | undefined => (isMain ? window : winRef ? winRef.deref() : targetWin);

    const getEffectivePath = () => {
      if (isMain) return location.pathname;
      const w = getWin();
      return w ? resolveEffectiveCookiePathname(w, location.pathname, location.origin) : location.pathname;
    };
    const getEffectiveHref = () => {
      if (isMain) return location.href;
      const w = getWin();
      if (!w) return location.href;
      try {
        const href = w.location?.href || '';
        if (href.startsWith('http://') || href.startsWith('https://')) {
          const parsed = new URL(href);
          if (parsed.origin === location.origin) return parsed.href;
        }
        const base = w.document?.baseURI || '';
        if (base.startsWith('http://') || base.startsWith('https://')) {
          const parsed = new URL(base);
          if (parsed.origin === location.origin) return parsed.href;
        }
      } catch {
        // ignore
      }
      return location.href;
    };

    const virtualCookieStore = createVirtualCookieStore({
      mirror,
      getOrigin: () => location.origin,
      getPathname: getEffectivePath,
      getHref: getEffectiveHref,
      isSecureContext: isTargetSecureContext,
      allowedHosts: allowedCookieHosts,
      commitMutation: commitClientMutation,
    });

    const cookieDescriptor: PropertyDescriptor = {
      configurable: true,
      enumerable: true,
      get() {
        return mirror.serialize(getEffectivePath());
      },
      set(val: string) {
        const mut = parseDocumentCookieAssignment(String(val), {
          pathname: getEffectivePath(),
          isSecureContext: isTargetSecureContext,
          allowedHosts: allowedCookieHosts,
        });
        if (!mut) return;
        if (mirror.isHttpOnlyBlocked(mut.name)) return;
        const mutPath = mut.path || '/';
        const existing = mirror.getEntry(mutPath, mut.name);
        if (existing?.secure) {
          if (!isTargetSecureContext) return;
          if (!mut.secure) mut.secure = true;
        }
        for (const entry of childNotifiers) {
          entry.clearSameSite(mutPath, mut.name);
        }
        commitClientMutation(mut);
      },
    };

    const TargetDocument = (targetWin as unknown as { Document?: typeof Document }).Document;
    let cookieTarget: object | null = null;
    let origCookieDesc: PropertyDescriptor | undefined;
    let hadOrigCookieOwn = false;
    let patchedProto = false;
    if (typeof TargetDocument !== 'undefined' && TargetDocument?.prototype) {
      try {
        origCookieDesc = Object.getOwnPropertyDescriptor(TargetDocument.prototype, 'cookie');
        hadOrigCookieOwn = Object.prototype.hasOwnProperty.call(TargetDocument.prototype, 'cookie');
        Object.defineProperty(TargetDocument.prototype, 'cookie', cookieDescriptor);
        cookieTarget = TargetDocument.prototype;
        patchedProto = true;
      } catch {
        patchedProto = false;
      }
    }
    if (!patchedProto && targetWin.document) {
      try {
        origCookieDesc = Object.getOwnPropertyDescriptor(targetWin.document, 'cookie');
        hadOrigCookieOwn = Object.prototype.hasOwnProperty.call(targetWin.document, 'cookie');
        Object.defineProperty(targetWin.document, 'cookie', cookieDescriptor);
        cookieTarget = targetWin.document;
      } catch {
        // ignore
      }
    }

    let installedCookieStore = false;
    let origCookieStoreDesc: PropertyDescriptor | undefined;
    let hadOrigCookieStoreOwn = false;
    let fallbackCookieStoreTarget: Record<string, unknown> | null = null;
    const fallbackCookieStoreOrigDescs: Array<[string, PropertyDescriptor | undefined, boolean]> = [];

    if ('cookieStore' in targetWin) {
      try {
        origCookieStoreDesc = Object.getOwnPropertyDescriptor(targetWin, 'cookieStore');
        hadOrigCookieStoreOwn = Object.prototype.hasOwnProperty.call(targetWin, 'cookieStore');
        Object.defineProperty(targetWin, 'cookieStore', {
          configurable: true,
          enumerable: true,
          get: () => virtualCookieStore.store,
        });
        installedCookieStore = true;
      } catch {
        installedCookieStore = false;
      }
      if (!installedCookieStore) {
        const cs = (targetWin as unknown as { cookieStore?: Record<string, unknown> }).cookieStore;
        if (cs) {
          fallbackCookieStoreTarget = cs;
          const methods = ['get', 'getAll', 'set', 'delete', 'addEventListener', 'removeEventListener', 'dispatchEvent'] as const;
          for (const name of methods) {
            try {
              fallbackCookieStoreOrigDescs.push([
                name,
                Object.getOwnPropertyDescriptor(cs, name),
                Object.prototype.hasOwnProperty.call(cs, name),
              ]);
              Object.defineProperty(cs, name, {
                configurable: true,
                value: (...args: unknown[]) =>
                  (virtualCookieStore.store as unknown as Record<string, (...a: unknown[]) => unknown>)[name](...args),
              });
            } catch {
              // ignore
            }
          }
          try {
            fallbackCookieStoreOrigDescs.push([
              'onchange',
              Object.getOwnPropertyDescriptor(cs, 'onchange'),
              Object.prototype.hasOwnProperty.call(cs, 'onchange'),
            ]);
            Object.defineProperty(cs, 'onchange', {
              configurable: true,
              get: () => virtualCookieStore.store.onchange,
              set: (fn: ((ev: Event) => unknown) | null) => {
                virtualCookieStore.store.onchange = fn;
              },
            });
          } catch {
            // ignore
          }
        }
      }
    }

    const entry: NotifierEntry = {
      isMain,
      getWin,
      notify: virtualCookieStore.notifyDeltas,
      clearSameSite: virtualCookieStore.clearSameSite,
    };
    childNotifiers.add(entry);
    const detach = () => {
      childNotifiers.delete(entry);
    };
    if (!isMain && !opts.skipPagehideListener) {
      try {
        targetWin.addEventListener('pagehide', detach, { once: true });
      } catch {
        // ignore
      }
    }

    const restore = () => {
      detach();
      if (cookieTarget) {
        try {
          if (hadOrigCookieOwn && origCookieDesc) {
            Object.defineProperty(cookieTarget, 'cookie', origCookieDesc);
          } else {
            delete (cookieTarget as Record<string, unknown>).cookie;
          }
        } catch {
          // ignore
        }
      }
      const w = getWin();
      if (installedCookieStore && w) {
        try {
          if (hadOrigCookieStoreOwn && origCookieStoreDesc) {
            Object.defineProperty(w, 'cookieStore', origCookieStoreDesc);
          } else {
            delete (w as unknown as Record<string, unknown>).cookieStore;
          }
        } catch {
          // ignore
        }
      } else if (fallbackCookieStoreTarget) {
        for (const [key, desc, hadOwn] of fallbackCookieStoreOrigDescs) {
          try {
            if (hadOwn && desc) {
              Object.defineProperty(fallbackCookieStoreTarget, key, desc);
            } else {
              delete fallbackCookieStoreTarget[key];
            }
          } catch {
            // ignore
          }
        }
      }
    };

    return { detach, restore };
  };

  attachToWindow(window);

  const applyIncomingDeltas = (deltas: CookieDelta[]) => {
    const valid = deltas.filter(isCookieDelta);
    if (valid.length === 0) return;
    mirror.applyDeltas(valid);
    for (const entry of Array.from(childNotifiers)) {
      let closed = false;
      if (!entry.isMain) {
        try {
          const w = entry.getWin();
          closed = !w || Boolean(w.closed);
        } catch {
          closed = true;
        }
      }
      if (closed) {
        childNotifiers.delete(entry);
        continue;
      }
      try {
        entry.notify(valid);
      } catch {
        childNotifiers.delete(entry);
      }
    }
  };

  if (swHandle) {
    swHandle.addMessageListener((ev: MessageEvent) => {
      const data = ev.data;
      if (!isRecord(data) || typeof data.type !== 'string') return;
      if (data.type === 'P2P_SW_EVICTED') {
        notifyPortalSwEvicted();
        return;
      }
      if (data.type !== 'P2P_COOKIE_MIRROR_UPDATE' || !Array.isArray(data.deltas)) {
        return;
      }
      applyIncomingDeltas(data.deltas);
      const ackPort = ev.ports?.[0];
      if (ackPort) {
        try {
          ackPort.postMessage({ type: 'COOKIE_SYNC_ACK' });
          ackPort.close();
        } catch {
          // ignore
        }
      }
    });
  }

  const getUnsyncedMutationsPayload = (): { b64: string; maxSeq: number; list: ClientCookieMutation[] } => {
    const cutoff = Date.now() - 30_000;
    while (unsyncedMuts.length > 0 && unsyncedMuts[0].ts < cutoff) {
      unsyncedMuts.shift();
    }
    if (unsyncedMuts.length === 0) return { b64: '', maxSeq: 0, list: [] };
    const list = unsyncedMuts.map((x) => x.mut);
    const maxSeq = unsyncedMuts[unsyncedMuts.length - 1].seq;
    const b64 = base64UrlEncode(textEncoder.encode(JSON.stringify(list)));
    return { b64, maxSeq, list };
  };

  return {
    getUnsyncedMutationsPayload,
    pruneUnsyncedUpTo,
    applyDeltas: applyIncomingDeltas,
    attachToWindow,
  };
}
