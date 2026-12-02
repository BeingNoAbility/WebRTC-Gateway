/**
 * Shared Bounded In-Memory Non-HttpOnly Cookie Store
 * Reused by BOTH Service Worker (`CookieMirror`) and page runtime (`ClientCookieMirror`)
 * so path matching, expiration pruning, eviction caps, and serialization share one single source of truth.
 */

import { isCookieDelta, type CookieDelta } from './ipc';

export const MAX_MIRROR_COOKIES = 256;

export interface MirrorCookieEntry {
  name: string;
  value: string;
  path: string;
  expires: number; // unix ms, 0 = session cookie
  secure?: boolean;
}

export function normalizeCookiePath(rawPath?: string): string {
  if (!rawPath || !rawPath.startsWith('/')) return '/';
  return rawPath;
}

export function cookieEntryKey(path: string, name: string): string {
  return `${path}\0${name}`;
}

export function cookiePathMatches(reqPath: string, cookiePath: string): boolean {
  const p = reqPath || '/';
  if (p === cookiePath) return true;
  if (!p.startsWith(cookiePath)) return false;
  if (cookiePath.endsWith('/')) return true;
  return p.charCodeAt(cookiePath.length) === 0x2f; // '/'
}

export class CookieMirrorStore {
  protected readonly entries = new Map<string, MirrorCookieEntry>();

  clear(): void {
    this.entries.clear();
  }

  getEntry(rawPath: string, name: string, now = Date.now()): MirrorCookieEntry | null {
    const path = normalizeCookiePath(rawPath);
    const key = cookieEntryKey(path, name);
    const e = this.entries.get(key);
    if (!e) return null;
    if (e.expires > 0 && e.expires <= now) {
      this.entries.delete(key);
      return null;
    }
    return { ...e };
  }

  hasKey(key: string): boolean {
    return this.entries.has(key);
  }

  setOrDelete(
    op: 'set' | 'del',
    name: string,
    value: string | undefined,
    rawPath: string | undefined,
    expires: number | undefined,
    now = Date.now(),
    secure?: boolean
  ): { key: string; path: string; deleted: boolean; exp: number; val: string; secure: boolean } {
    const path = normalizeCookiePath(rawPath);
    const key = cookieEntryKey(path, name);
    const exp = expires && expires > 0 ? expires : 0;
    const isSecure = Boolean(secure);
    const deleted = op === 'del' || (exp > 0 && exp <= now);
    if (deleted) {
      this.entries.delete(key);
      return { key, path, deleted: true, exp: 0, val: '', secure: isSecure };
    }
    if (!this.entries.has(key) && this.entries.size >= MAX_MIRROR_COOKIES) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey) this.entries.delete(oldestKey);
    }
    const val = value ?? '';
    const entry: MirrorCookieEntry = { name, value: val, path, expires: exp };
    if (isSecure) entry.secure = true;
    this.entries.set(key, entry);
    return { key, path, deleted: false, exp, val, secure: isSecure };
  }

  applyDeltas(deltas: CookieDelta[], now = Date.now()): void {
    for (const d of deltas) {
      if (!isCookieDelta(d)) continue;
      this.setOrDelete(d.op, d.name, d.value, d.path, d.expires, now, d.secure);
    }
  }

  /**
   * Atomically replaces the in-memory store with an authoritative snapshot (such as Agent
   * `AUTH_RESULT.meta.initialCookies`) and returns the minimal CookieDelta diff (`del` for
   * removed entries and `set` for added or changed entries).
   */
  replaceSnapshot(nextCookies: CookieDelta[], now = Date.now()): CookieDelta[] {
    const prev = new Map<string, MirrorCookieEntry>(this.entries);
    this.entries.clear();
    this.applyDeltas(nextCookies, now);

    const deltas: CookieDelta[] = [];
    for (const [k, oldEntry] of prev) {
      if (!this.entries.has(k)) {
        const delDelta: CookieDelta = { op: 'del', name: oldEntry.name, path: oldEntry.path };
        if (oldEntry.secure) delDelta.secure = true;
        deltas.push(delDelta);
      }
    }
    for (const [k, cur] of this.entries) {
      if (cur.expires > 0 && cur.expires <= now) {
        this.entries.delete(k);
        continue;
      }
      const oldEntry = prev.get(k);
      if (
        oldEntry &&
        oldEntry.value === cur.value &&
        oldEntry.expires === cur.expires &&
        Boolean(oldEntry.secure) === Boolean(cur.secure)
      ) {
        continue;
      }
      const setDelta: CookieDelta = {
        op: 'set',
        name: cur.name,
        value: cur.value,
        path: cur.path,
        expires: cur.expires || undefined,
      };
      if (cur.secure) setDelta.secure = true;
      deltas.push(setDelta);
    }
    return deltas;
  }

  snapshot(now = Date.now()): CookieDelta[] {
    const out: CookieDelta[] = [];
    for (const [k, e] of this.entries) {
      if (e.expires > 0 && e.expires <= now) {
        this.entries.delete(k);
        continue;
      }
      const d: CookieDelta = {
        op: 'set',
        name: e.name,
        value: e.value,
        path: e.path,
        expires: e.expires || undefined,
      };
      if (e.secure) d.secure = true;
      out.push(d);
    }
    return out;
  }

  queryForPath(reqPath: string, nameFilter?: string, now = Date.now()): MirrorCookieEntry[] {
    const matched: MirrorCookieEntry[] = [];
    for (const [k, e] of this.entries) {
      if (e.expires > 0 && e.expires <= now) {
        this.entries.delete(k);
        continue;
      }
      if (nameFilter !== undefined && e.name !== nameFilter) {
        continue;
      }
      if (cookiePathMatches(reqPath, e.path)) {
        matched.push({ ...e });
      }
    }
    matched.sort((a, b) => b.path.length - a.path.length);
    return matched;
  }

  serializeForPath(reqPath: string, now = Date.now()): string {
    return this.queryForPath(reqPath, undefined, now)
      .map((c) => `${c.name}=${c.value}`)
      .join('; ');
  }
}
