/**
 * Shared Bounded In-Memory Non-HttpOnly Cookie Store
 * Reused by BOTH Service Worker (`CookieMirror`) and page runtime (`ClientCookieMirror`)
 * so path matching, expiration pruning, eviction caps, and serialization share one single source of truth.
 */

import { isCookieDelta, type CookieDelta } from './ipc';

export const MAX_MIRROR_COOKIES = 256;
export const MAX_HTTPONLY_GUARDS = 256;

export interface MirrorCookieEntry {
  name: string;
  value: string;
  path: string;
  expires: number; // unix ms, 0 = session cookie
  secure?: boolean;
}

interface HttpOnlyGuardEntry {
  name: string;
  path: string;
  expires: number; // unix ms, 0 = session cookie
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
  protected readonly httpOnlyGuards = new Map<string, HttpOnlyGuardEntry>();

  clear(): void {
    this.entries.clear();
    this.httpOnlyGuards.clear();
  }

  isHttpOnlyBlocked(name: string, now = Date.now()): boolean {
    if (!name || this.httpOnlyGuards.size === 0) return false;
    for (const [k, g] of this.httpOnlyGuards) {
      if (g.expires > 0 && g.expires <= now) {
        this.httpOnlyGuards.delete(k);
        continue;
      }
      if (g.name === name) {
        return true;
      }
    }
    return false;
  }

  setOrDeleteHttpOnlyGuard(
    op: 'set' | 'del',
    name: string,
    rawPath: string | undefined,
    expires: number | undefined,
    now = Date.now()
  ): void {
    const path = normalizeCookiePath(rawPath);
    const key = cookieEntryKey(path, name);
    const exp = expires && expires > 0 ? expires : 0;
    const deleted = op === 'del' || (exp > 0 && exp <= now);
    if (deleted) {
      this.httpOnlyGuards.delete(key);
      return;
    }
    if (!this.httpOnlyGuards.has(key) && this.httpOnlyGuards.size >= MAX_HTTPONLY_GUARDS) {
      for (const [gk, gv] of this.httpOnlyGuards) {
        if (gv.expires > 0 && gv.expires <= now) {
          this.httpOnlyGuards.delete(gk);
        }
      }
      if (this.httpOnlyGuards.size >= MAX_HTTPONLY_GUARDS) {
        const oldestKey = this.httpOnlyGuards.keys().next().value;
        if (oldestKey) this.httpOnlyGuards.delete(oldestKey);
      }
    }
    this.httpOnlyGuards.set(key, { name, path, expires: exp });
    // Defense-in-depth: an active HttpOnly cookie sweeps any visible mirror entries sharing its name.
    for (const [ek, ev] of this.entries) {
      if (ev.name === name) {
        this.entries.delete(ek);
      }
    }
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
      for (const [ek, ev] of this.entries) {
        if (ev.expires > 0 && ev.expires <= now) {
          this.entries.delete(ek);
        }
      }
      if (this.entries.size >= MAX_MIRROR_COOKIES) {
        const oldestKey = this.entries.keys().next().value;
        if (oldestKey) this.entries.delete(oldestKey);
      }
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
      if (d.httpOnly) {
        this.setOrDeleteHttpOnlyGuard(d.op, d.name, d.path, d.expires, now);
      } else {
        this.setOrDelete(d.op, d.name, d.value, d.path, d.expires, now, d.secure);
      }
    }
  }

  /**
   * Atomically replaces the in-memory store with an authoritative snapshot (such as Agent
   * `AUTH_RESULT.meta.initialCookies`) and returns the minimal CookieDelta diff (`del` for
   * removed entries and `set` for added or changed entries, covering both HttpOnly guards
   * and visible cookies).
   */
  replaceSnapshot(nextCookies: CookieDelta[], now = Date.now()): CookieDelta[] {
    const prev = new Map<string, MirrorCookieEntry>(this.entries);
    const prevGuards = new Map<string, HttpOnlyGuardEntry>(this.httpOnlyGuards);
    this.entries.clear();
    this.httpOnlyGuards.clear();
    this.applyDeltas(nextCookies, now);

    const deltas: CookieDelta[] = [];
    for (const [k, oldG] of prevGuards) {
      if (!this.httpOnlyGuards.has(k)) {
        deltas.push({ op: 'del', name: oldG.name, path: oldG.path, httpOnly: true });
      }
    }
    for (const [k, curG] of this.httpOnlyGuards) {
      if (curG.expires > 0 && curG.expires <= now) {
        this.httpOnlyGuards.delete(k);
        continue;
      }
      const oldG = prevGuards.get(k);
      if (oldG && oldG.expires === curG.expires) {
        continue;
      }
      deltas.push({
        op: 'set',
        name: curG.name,
        path: curG.path,
        expires: curG.expires || undefined,
        httpOnly: true,
      });
    }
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
    for (const [k, g] of this.httpOnlyGuards) {
      if (g.expires > 0 && g.expires <= now) {
        this.httpOnlyGuards.delete(k);
        continue;
      }
      out.push({
        op: 'set',
        name: g.name,
        path: g.path,
        expires: g.expires || undefined,
        httpOnly: true,
      });
    }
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
