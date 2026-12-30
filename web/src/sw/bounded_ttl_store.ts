/**
 * Shared Generic Bounded TTL Stores & Target Sanitization Primitives for Service Worker Session State.
 * Unifies expiration pruning, per-tab quotas, and global FIFO eviction across enter nonces,
 * download tokens, child-navigation expectations, blob-worker bindings, and module-worker hints.
 */

import type { BackendMeta } from '../shared/ipc';
import { extractRawSearch } from '../shared/url_rewrite';
import type { CookieMirror } from './cookie_sync';

export interface TabSession {
  tabId: string;
  portalOrigin: string;
  meta: BackendMeta;
  port: MessagePort | null;
  cookieMirror: CookieMirror;
  rootClientId: string;
  prevRootClientId: string;
  rootClientNoScriptNoFrame: boolean;
  prevRootClientNoScriptNoFrame: boolean;
  interstitialClientId: string;
  expectRootNavUntil: number;
  expectRedirectTarget: string;
  expectRedirectUntil: number;
  clientIds: Set<string>;
  wsByClient: Map<string, Set<string>>;
  attachedAt: number;
}

export interface TabScopedTtlEntry {
  tabId: string;
  expiresAt: number;
}

export interface BoundedTtlOptions {
  maxTotal: number;
  maxPerTab?: number;
}

/**
 * Validates and normalizes an internal same-origin sub-target (`pathname + search`) for
 * `/__p2p_gw__/download` tokens and `SW_EXPECT_CHILD_NAV` registrations. Rejects control chars,
 * backslashes, scheme-relative `//`, and gateway internal paths `/__p2p_gw__/`.
 */
export function sanitizeGatewaySubTarget(rawTarget: string): string | null {
  if (!rawTarget || typeof rawTarget !== 'string') return null;
  for (let i = 0; i < rawTarget.length; i++) {
    const c = rawTarget.charCodeAt(i);
    if (c < 0x20 || c === 0x7f || c === 0x5c) {
      return null;
    }
  }
  if (!rawTarget.startsWith('/') || rawTarget.startsWith('//')) {
    return null;
  }
  try {
    const parsed = new URL(rawTarget, 'https://sandbox.invalid');
    if (parsed.origin !== 'https://sandbox.invalid') return null;
    if (parsed.pathname.startsWith('/__p2p_gw__/')) return null;
    return `${parsed.pathname}${extractRawSearch(parsed)}`;
  } catch {
    return null;
  }
}

/**
 * Insertion-ordered bounded TTL key-value map with optional per-tab isolation cap.
 */
export class BoundedTtlMap<V extends TabScopedTtlEntry> {
  private readonly entries = new Map<string, V>();
  private readonly maxTotal: number;
  private readonly maxPerTab: number;

  constructor(opts: BoundedTtlOptions) {
    this.maxTotal = opts.maxTotal;
    this.maxPerTab = opts.maxPerTab ?? Number.POSITIVE_INFINITY;
  }

  prune(now: number, isLiveTab?: (tabId: string) => boolean): void {
    for (const [k, v] of this.entries) {
      if (v.expiresAt <= now || (isLiveTab && !isLiveTab(v.tabId))) {
        this.entries.delete(k);
      }
    }
  }

  setBounded(
    key: string,
    entry: V,
    now: number,
    isLiveTab?: (tabId: string) => boolean
  ): void {
    this.prune(now, isLiveTab);
    if (Number.isFinite(this.maxPerTab)) {
      let tabCount = 0;
      let oldestTabKey: string | null = null;
      for (const [k, v] of this.entries) {
        if (v.tabId === entry.tabId) {
          if (!oldestTabKey) oldestTabKey = k;
          tabCount++;
        }
      }
      if (tabCount >= this.maxPerTab && oldestTabKey) {
        this.entries.delete(oldestTabKey);
      }
    }
    while (this.entries.size >= this.maxTotal) {
      const oldest = this.entries.keys().next().value;
      if (!oldest) break;
      this.entries.delete(oldest);
    }
    this.entries.set(key, entry);
  }

  take(key: string): V | undefined {
    const entry = this.entries.get(key);
    this.entries.delete(key);
    return entry;
  }

  getLive(key: string, now: number, isLiveTab?: (tabId: string) => boolean): V | undefined {
    const entry = this.entries.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= now || (isLiveTab && !isLiveTab(entry.tabId))) {
      this.entries.delete(key);
      return undefined;
    }
    return entry;
  }

  deleteByTab(tabId: string): void {
    for (const [k, v] of this.entries) {
      if (v.tabId === tabId) {
        this.entries.delete(k);
      }
    }
  }
}

/**
 * FIFO bounded TTL queue with optional per-tab isolation cap.
 */
export class BoundedTtlQueue<T extends TabScopedTtlEntry> {
  private items: T[] = [];
  private readonly maxTotal: number;
  private readonly maxPerTab: number;

  constructor(opts: BoundedTtlOptions) {
    this.maxTotal = opts.maxTotal;
    this.maxPerTab = opts.maxPerTab ?? Number.POSITIVE_INFINITY;
  }

  get length(): number {
    return this.items.length;
  }

  all(): readonly T[] {
    return this.items;
  }

  prune(now: number, isLiveTab?: (tabId: string) => boolean): void {
    if (this.items.length === 0) return;
    this.items = this.items.filter(
      (e) => e.expiresAt > now && (!isLiveTab || isLiveTab(e.tabId))
    );
  }

  pushBounded(entry: T, now: number, isLiveTab?: (tabId: string) => boolean): void {
    this.prune(now, isLiveTab);
    if (Number.isFinite(this.maxPerTab)) {
      let tabCount = 0;
      let oldestTabIdx = -1;
      for (let i = 0; i < this.items.length; i++) {
        if (this.items[i].tabId === entry.tabId) {
          if (oldestTabIdx === -1) oldestTabIdx = i;
          tabCount++;
        }
      }
      if (tabCount >= this.maxPerTab && oldestTabIdx >= 0) {
        this.items.splice(oldestTabIdx, 1);
      }
    }
    while (this.items.length >= this.maxTotal) {
      this.items.shift();
    }
    this.items.push(entry);
  }

  some(predicate: (entry: T) => boolean): boolean {
    return this.items.some(predicate);
  }

  consumeFirst(predicate: (entry: T) => boolean): T | undefined {
    const idx = this.items.findIndex(predicate);
    if (idx < 0) return undefined;
    return this.items.splice(idx, 1)[0];
  }

  removeAt(idx: number): T {
    return this.items.splice(idx, 1)[0];
  }

  deleteByTab(tabId: string): void {
    if (this.items.length === 0) return;
    this.items = this.items.filter((e) => e.tabId !== tabId);
  }
}
