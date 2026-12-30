/**
 * Pure in-memory W3C Cookie Store API (`window.cookieStore`) backed by `ClientCookieMirror` and
 * synchronized with Agent `ProxyCookieJar` — eliminates cross-site iframe `TypeError: Cookie was malformed`
 * failures AND prevents native `cookieStore.set` from leaking cookies into the real browser cookie jar.
 */

import { cookieEntryKey, type MirrorCookieEntry } from '../shared/cookie_mirror';
import { isRecord, type ClientCookieMutation, type CookieDelta } from '../shared/ipc';
import {
  MAX_COOKIE_LIFETIME_MS,
  VALID_SAME_SITE,
  type ClientCookieMirror,
  utf8CookieByteLength,
  validateCookieDomainOrThrow,
  validateCookieNameOrThrow,
  validateCookiePathOrThrow,
  validateCookieValueOrThrow,
} from './cookie_parser';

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
  isDispatchingChange?: () => boolean;
  runWithChangeGuard?: (fn: () => void) => void;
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

interface RawCookieSetOpts {
  name: unknown;
  value: unknown;
  expires?: number | Date | null;
  domain?: string | null;
  path?: string;
  sameSite?: string;
  secure?: boolean;
}

function parseCookieSetExpires(
  rawExpires: number | Date | null | undefined,
  now: number
): { expires: number | undefined; isDelete: boolean } {
  if (rawExpires === undefined || rawExpires === null) {
    return { expires: undefined, isDelete: false };
  }
  const rawMs = rawExpires instanceof Date ? rawExpires.getTime() : Number(rawExpires);
  if (!Number.isFinite(rawMs)) {
    throw new TypeError("Failed to execute on 'CookieStore': Invalid expires timestamp");
  }
  if (rawMs <= now) {
    return { expires: 1, isDelete: true };
  }
  return { expires: Math.trunc(Math.min(rawMs, now + MAX_COOKIE_LIFETIME_MS)), isDelete: false };
}

function parseCookieSameSiteOrThrow(rawSameSite: string | null | undefined): VirtualCookieSameSite {
  if (rawSameSite === undefined || rawSameSite === null) return 'lax';
  const s = String(rawSameSite);
  if (!VALID_SAME_SITE.has(s)) {
    throw new TypeError(`Failed to execute 'set' on 'CookieStore': Invalid sameSite value '${s}'`);
  }
  return s as VirtualCookieSameSite;
}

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

    async getAll(
      nameOrOptions?: string | { name?: string; url?: string }
    ): Promise<VirtualCookieListItem[]> {
      const { reqPath, nameFilter } = resolveQueryTarget(nameOrOptions);
      const list = deps.mirror.queryForPath(reqPath, nameFilter, nowFn()).map(toListItem);
      pruneSameSiteMetadata();
      return list;
    }

    async get(
      nameOrOptions?: string | { name?: string; url?: string }
    ): Promise<VirtualCookieListItem | null> {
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
      let opts: RawCookieSetOpts;
      if (typeof nameOrOptions === 'string') {
        if (arguments.length < 2) {
          throw new TypeError("Failed to execute 'set' on 'CookieStore': 2 arguments required");
        }
        opts = { name: nameOrOptions, value: String(valueArg) };
      } else if (isRecord(nameOrOptions)) {
        opts = nameOrOptions as unknown as RawCookieSetOpts;
      } else {
        throw new TypeError("Failed to execute 'set' on 'CookieStore': invalid arguments");
      }

      const name = validateCookieNameOrThrow(opts.name);
      const value = validateCookieValueOrThrow(opts.value);
      const path = validateCookiePathOrThrow(opts.path);
      const hasDomain = validateCookieDomainOrThrow(opts.domain, allowedHosts);

      // Align single-cookie name+value ceiling with RFC 6265bis §5.6 & Go ProxyCookieJar (<= 4096 bytes).
      if (utf8CookieByteLength(name) + utf8CookieByteLength(value) > 4096) {
        throw new TypeError("Failed to execute 'set' on 'CookieStore': Cookie name+value exceeds 4096 bytes");
      }

      const sameSite = parseCookieSameSiteOrThrow(opts.sameSite);
      const now = nowFn();
      const { expires, isDelete } = parseCookieSetExpires(opts.expires, now);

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
      if (deps.mirror.isHttpOnlyBlocked(name, now)) return;

      const key = cookieEntryKey(path, name);
      if (isDelete) {
        const mut: ClientCookieMutation = { op: 'del', name, path };
        if (needsSecure) mut.secure = true;
        deps.commitMutation(mut);
        sameSiteByKey.delete(key);
        pruneSameSiteMetadata();
        if (existing) {
          emitStoreChange([], [{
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
      emitStoreChange([{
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
        opts = nameOrOptions as { name: unknown; domain?: string | null; path?: string };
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
      if (deps.mirror.isHttpOnlyBlocked(name, now)) return;
      const existing = deps.mirror.getEntry(path, name, now);
      const key = cookieEntryKey(path, name);
      const prevSameSite = sameSiteByKey.get(key) ?? 'lax';
      sameSiteByKey.delete(key);
      const mut: ClientCookieMutation = { op: 'del', name, path };
      if (needsSecure || existing?.secure) mut.secure = true;
      deps.commitMutation(mut);
      pruneSameSiteMetadata();
      if (existing) {
        emitStoreChange([], [{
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

  const dispatchChangeEvent = (
    changed: VirtualCookieListItem[],
    deleted: VirtualCookieListItem[]
  ) => {
    if (changed.length === 0 && deleted.length === 0) return;
    const ev = buildCookieChangeEvent(changed, deleted);
    store.dispatchEvent(ev);
    if (typeof onchangeHandler === 'function') {
      onchangeHandler.call(store, ev);
    }
  };

  // Used by direct `cookieStore.set()` / `cookieStore.delete()` calls: honors shared anti-loop guard.
  const emitStoreChange = (
    changed: VirtualCookieListItem[],
    deleted: VirtualCookieListItem[]
  ) => {
    if (changed.length === 0 && deleted.length === 0) return;
    if (deps.isDispatchingChange?.()) return;
    if (deps.runWithChangeGuard) {
      deps.runWithChangeGuard(() => dispatchChangeEvent(changed, deleted));
    } else {
      dispatchChangeEvent(changed, deleted);
    }
  };

  // Used by realm broadcast notifications (`Set-Cookie` deltas and `document.cookie = ...` setter),
  // which run inside the caller's outer anti-loop guard (or standalone in unit tests).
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
    if (deps.runWithChangeGuard) {
      deps.runWithChangeGuard(() => dispatchChangeEvent(changed, deleted));
    } else {
      dispatchChangeEvent(changed, deleted);
    }
  };

  const clearSameSite = (rawPath: string, name: string) => {
    sameSiteByKey.delete(cookieEntryKey(rawPath || '/', name));
  };

  return { store, notifyDeltas, clearSameSite };
}
