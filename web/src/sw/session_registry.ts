/**
 * Tab-Scoped Service Worker Session Registry
 * - Pins `portalOrigin` strictly Fail-Closed to server-injected `self.__P2P_GW_PORTAL_ORIGINS__`.
 * - Per-tab `clientToTab` quotas (64/tab, 512 global) that NEVER evict any session's root `appFrame`.
 * - One-time 128-bit `enterNonce` bound to exact `(tabId, nextPath)` + `GET` + `navigate` + `iframe`.
 * - Supports W3C `replacesClientId` so Back/Forward/Reload inherits bound session cleanly without
 *   referrer heuristics.
 * - Background-tab-safe 3000ms `BRIDGE_PING` timeout.
 */

import { randomHex } from '../shared/crypto';
import type { BackendMeta, CookieDelta } from '../shared/ipc';
import { isBackendMeta, isCookieDelta, isRecord } from '../shared/ipc';
import { extractRawSearch } from '../shared/url_rewrite';
import { CookieMirror } from './cookie_sync';

export interface TabSession {
  tabId: string;
  portalOrigin: string;
  meta: BackendMeta;
  port: MessagePort | null;
  cookieMirror: CookieMirror;
  rootClientId: string;
  interstitialClientId: string;
  expectRootNavUntil: number;
  clientIds: Set<string>;
  wsByClient: Map<string, Set<string>>;
  attachedAt: number;
}

interface EnterNonceEntry {
  tabId: string;
  nextPath: string;
  expiresAt: number;
}

interface DownloadTokenEntry {
  tabId: string;
  target: string;
  filename: string;
  redirectsLeft: number;
  expiresAt: number;
}

interface ChildNavExpectation {
  tabId: string;
  target: string;
  method: string;
  expiresAt: number;
}

interface BlobWorkerEntry {
  tabId: string;
  expiresAt: number;
}

export interface EnterNavCheck {
  method?: string;
  mode?: string;
  destination?: string;
  now?: number;
}

const ENTER_NONCE_TTL_MS = 30_000;
const EXPECT_ROOT_NAV_TTL_MS = 3_000;
const DOWNLOAD_TOKEN_TTL_MS = 30_000;
const CHILD_NAV_EXPECT_TTL_MS = 3_000;
const BLOB_WORKER_TTL_MS = 5 * 60_000;
const MAX_ENTER_NONCES = 64;
const MAX_DOWNLOAD_TOKENS = 128;
const MAX_DOWNLOAD_TOKENS_PER_TAB = 32;
export const MAX_DOWNLOAD_REDIRECTS = 5;
const MAX_CHILD_NAV_EXPECTS = 128;
const MAX_CHILD_NAV_EXPECTS_PER_TAB = 16;
const MAX_BLOB_WORKERS = 256;
const MAX_BLOB_WORKERS_PER_TAB = 64;
const CLIENT_PRUNE_INTERVAL_MS = 30_000;
const CLIENT_PRUNE_GRACE_MS = 15_000;
const ORPHAN_SESSION_GRACE_MS = 10_000;
export const BRIDGE_PING_TIMEOUT_MS = 3_000;
export const MAX_CLIENTS_PER_TAB = 64;
export const MAX_TOTAL_CLIENTS = 512;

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

function sanitizeDownloadFilenameHint(raw: string): string {
  if (!raw || typeof raw !== 'string') return '';
  return raw.replace(/[\x00-\x1f\x7f/\\";]/g, '').trim().slice(0, 255);
}

export function readServerInjectedPortalOrigins(): Set<string> {
  const out = new Set<string>();
  const raw = (globalThis as { __P2P_GW_PORTAL_ORIGINS__?: unknown }).__P2P_GW_PORTAL_ORIGINS__;
  if (!Array.isArray(raw)) return out;
  for (const item of raw) {
    if (typeof item !== 'string') continue;
    try {
      const u = new URL(item);
      if (u.protocol === 'http:' || u.protocol === 'https:') {
        out.add(u.origin);
      }
    } catch {
      // ignore invalid origin
    }
  }
  return out;
}

/**
 * Validates and canonicalizes `/__p2p_gw__/enter` redirect `next` target to a strictly
 * same-origin, non-gateway, percent-encoded ASCII relative URL (`pathname + search + hash`).
 * Eliminates `\t` open-redirect smuggling and non-ASCII `Headers` TypeError crashes.
 */
export function sanitizeEnterNextPath(rawNext: string, reqOrigin: string): string {
  if (!rawNext || typeof rawNext !== 'string') return '/';
  for (let i = 0; i < rawNext.length; i++) {
    const c = rawNext.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) {
      return '/';
    }
  }
  if (!rawNext.startsWith('/') || rawNext.startsWith('//') || rawNext.startsWith('/\\')) {
    return '/';
  }
  try {
    const parsed = new URL(rawNext, reqOrigin);
    if (parsed.origin !== reqOrigin) {
      return '/';
    }
    if (parsed.pathname.startsWith('/__p2p_gw__/')) {
      return '/';
    }
    let safeHash = parsed.hash;
    if (safeHash) {
      let asciiHash = '#';
      for (const ch of safeHash.slice(1)) {
        const cp = ch.codePointAt(0)!;
        if (cp >= 0x21 && cp <= 0x7e) {
          asciiHash += ch;
        } else {
          asciiHash += encodeURIComponent(ch);
        }
      }
      safeHash = asciiHash;
    }
    return `${parsed.pathname}${extractRawSearch(parsed)}${safeHash}`;
  } catch {
    return '/';
  }
}

export class SessionRegistry {
  private sessions = new Map<string, TabSession>();
  private clientToTab = new Map<string, string>();
  private clientBoundAt = new Map<string, number>();
  private inFlightNavClients = new Map<string, number>();
  private enterNonces = new Map<string, EnterNonceEntry>();
  private downloadTokens = new Map<string, DownloadTokenEntry>();
  private childNavExpectations: ChildNavExpectation[] = [];
  private blobWorkers = new Map<string, BlobWorkerEntry>();
  private pingWaiters = new Map<
    string,
    { resolve: (alive: boolean) => void; timer: ReturnType<typeof setTimeout> }
  >();
  private pingSeq = 0;
  private lastClientPruneAt = 0;
  private pruneInFlight: Promise<void> | null = null;
  private engineSupportsReplacesClientId = false;
  private readonly allowedPortalOrigins: Set<string>;
  private readonly onBridgeCookieDeltas?: (session: TabSession, deltas: CookieDelta[]) => void;

  constructor(
    allowedPortalOrigins?: Set<string>,
    opts?: { onBridgeCookieDeltas?: (session: TabSession, deltas: CookieDelta[]) => void }
  ) {
    this.allowedPortalOrigins = allowedPortalOrigins ?? readServerInjectedPortalOrigins();
    this.onBridgeCookieDeltas = opts?.onBridgeCookieDeltas;
  }

  /**
   * Strictly Fail-Closed portalOrigin check: empty allowlist ALWAYS rejects, and `origin`
   * must match `new URL(origin).origin` exactly (blocks CSP `frame-ancestors` injection).
   */
  isAllowedPortalOrigin(origin: string): boolean {
    if (!origin || this.allowedPortalOrigins.size === 0) return false;
    try {
      const u = new URL(origin);
      if (u.origin !== origin) return false;
      if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    } catch {
      return false;
    }
    return this.allowedPortalOrigins.has(origin);
  }

  attachPort(tabId: string, portalOrigin: string, meta: BackendMeta, port: MessagePort): boolean {
    if (!this.isAllowedPortalOrigin(portalOrigin)) {
      try {
        port.close();
      } catch {
        // ignore
      }
      return false;
    }

    const existing = this.sessions.get(tabId);
    if (existing && existing.portalOrigin !== portalOrigin) {
      try {
        port.close();
      } catch {
        // ignore
      }
      return false;
    }

    const cookieMirror = existing?.cookieMirror ?? new CookieMirror();
    if (meta.initialCookies && meta.initialCookies.length > 0) {
      cookieMirror.applyDeltas(meta.initialCookies);
    }
    const clientIds = existing?.clientIds ?? new Set<string>();
    const wsByClient = existing?.wsByClient ?? new Map<string, Set<string>>();
    const rootClientId = existing?.rootClientId ?? '';

    if (existing && existing.port && existing.port !== port) {
      try {
        existing.port.onmessage = null;
        existing.port.close();
      } catch {
        // ignore
      }
    }

    const session: TabSession = {
      tabId,
      portalOrigin,
      meta,
      port,
      cookieMirror,
      rootClientId,
      interstitialClientId: existing?.interstitialClientId ?? '',
      expectRootNavUntil: existing?.expectRootNavUntil ?? 0,
      clientIds,
      wsByClient,
      attachedAt: Date.now(),
    };

    port.onmessage = (ev: MessageEvent) => {
      const data = ev.data;
      if (!isRecord(data) || typeof data.type !== 'string') return;
      if (data.type === 'BRIDGE_META_UPDATE' && isBackendMeta(data.meta)) {
        session.meta = data.meta;
        if (data.replaceCookies === true) {
          const deltas = session.cookieMirror.replaceFromAuthoritative(data.meta.initialCookies ?? []);
          if (deltas.length > 0) {
            this.onBridgeCookieDeltas?.(session, deltas);
          }
        } else if (data.meta.initialCookies && data.meta.initialCookies.length > 0) {
          session.cookieMirror.applyDeltas(data.meta.initialCookies);
        }
      } else if (data.type === 'BRIDGE_WS_CLOSED' && typeof data.wsId === 'string') {
        this.unregisterClientWebSocket(session, data.wsId);
      } else if (data.type === 'BRIDGE_COOKIE_DELTAS' && Array.isArray(data.deltas)) {
        const valid = data.deltas.filter(isCookieDelta);
        if (valid.length > 0) {
          session.cookieMirror.applyDeltas(valid);
          this.onBridgeCookieDeltas?.(session, valid);
        }
      } else if (data.type === 'BRIDGE_PONG' && typeof data.pingId === 'string') {
        const pw = this.pingWaiters.get(data.pingId);
        if (pw) {
          this.pingWaiters.delete(data.pingId);
          clearTimeout(pw.timer);
          pw.resolve(true);
        }
      } else if (data.type === 'PORTAL_PING' && typeof data.pingId === 'string') {
        try {
          port.postMessage({ type: 'PORTAL_PONG', pingId: data.pingId });
        } catch {
          // ignore
        }
      } else if (data.type === 'BRIDGE_TAB_CLOSE') {
        this.removeSession(tabId);
      } else if (data.type === 'BRIDGE_REGISTER_ENTER_NONCE' && typeof data.nonce === 'string') {
        const nonce = data.nonce.trim();
        const nextPath = typeof data.nextPath === 'string' ? data.nextPath : '/';
        if (nonce.length >= 16 && nonce.length <= 128) {
          this.registerEnterNonce(nonce, tabId, nextPath);
          try {
            port.postMessage({ type: 'BRIDGE_ENTER_NONCE_ACK', nonce });
          } catch {
            // ignore
          }
        }
      }
    };
    port.start?.();

    this.sessions.set(tabId, session);
    return true;
  }

  registerEnterNonce(nonce: string, tabId: string, nextPath = '/', now = Date.now()): void {
    for (const [k, v] of this.enterNonces) {
      if (v.expiresAt <= now) {
        this.enterNonces.delete(k);
      }
    }
    if (this.enterNonces.size >= MAX_ENTER_NONCES) {
      const oldest = this.enterNonces.keys().next().value;
      if (oldest) this.enterNonces.delete(oldest);
    }
    const canonNext = sanitizeEnterNextPath(nextPath, 'https://sandbox.invalid');
    this.enterNonces.set(nonce, { tabId, nextPath: canonNext, expiresAt: now + ENTER_NONCE_TTL_MS });
  }

  /**
   * Handles `/__p2p_gw__/enter?tab=<tabId>&nonce=<nonce>&next=<path>`:
   * Enforces GET + mode==='navigate' + destination==='iframe', validates & consumes the
   * one-time `enterNonce` bound to exact `(tabId, nextPath)`, marks `resultingClientId` as the
   * protected root client of `tabId`, and returns a strictly sanitized ASCII relative 302.
   */
  handleEnterNavigation(
    reqUrl: URL,
    resultingClientId: string,
    clientId: string,
    check: EnterNavCheck = {}
  ): Response {
    const now = check.now ?? Date.now();
    if (check.method && check.method.toUpperCase() !== 'GET') {
      return new Response('Forbidden: enter requires GET', {
        status: 403,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
      });
    }
    if (check.mode && check.mode !== 'navigate') {
      return new Response('Forbidden: enter requires navigation request', {
        status: 403,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
      });
    }
    if (check.destination && check.destination !== 'iframe') {
      return new Response('Forbidden: enter requires iframe navigation', {
        status: 403,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
      });
    }

    const tabId = (reqUrl.searchParams.get('tab') || '').trim();
    const nonce = (reqUrl.searchParams.get('nonce') || '').trim();
    if (!tabId || !nonce) {
      return new Response('Forbidden: missing enter token', {
        status: 403,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
      });
    }

    const entry = this.enterNonces.get(nonce);
    // Always consume nonce on lookup (single-use!).
    this.enterNonces.delete(nonce);
    const sess = this.sessions.get(tabId);
    if (!entry || entry.tabId !== tabId || entry.expiresAt <= now || !sess) {
      return new Response('Forbidden: invalid or expired enter token', {
        status: 403,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
      });
    }

    const rawNext = reqUrl.searchParams.get('next') || '/';
    const safeNext = sanitizeEnterNextPath(rawNext, reqUrl.origin);
    if (entry.nextPath && safeNext !== entry.nextPath) {
      return new Response('Forbidden: enter target mismatch', {
        status: 403,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
      });
    }

    if (resultingClientId) this.bindClient(resultingClientId, tabId, true);
    if (clientId && clientId !== resultingClientId) this.bindClient(clientId, tabId, false);

    const respHeaders: Record<string, string> = {
      location: safeNext,
      'cache-control': 'no-store',
    };
    if (sess.meta.portalCrossOriginIsolated) {
      respHeaders['cross-origin-resource-policy'] = 'cross-origin';
      respHeaders['cross-origin-embedder-policy'] = 'require-corp';
    }
    return new Response(null, {
      status: 302,
      headers: respHeaders,
    });
  }

  /**
   * Binds `clientId -> tabId` with per-tab quotas (`MAX_CLIENTS_PER_TAB = 64`) and global
   * caps (`MAX_TOTAL_CLIENTS = 512`), NEVER evicting any active session's `rootClientId` or
   * allowing one tab to evict another tab's clients under shared sandbox origins.
   */
  bindClient(clientId: string, tabId: string, isRoot = false): void {
    if (!clientId || !tabId) return;
    const sess = this.sessions.get(tabId);
    if (!sess) return;

    const prevTab = this.clientToTab.get(clientId);
    if (prevTab && prevTab !== tabId) {
      const prevSess = this.sessions.get(prevTab);
      if (prevSess) {
        prevSess.clientIds.delete(clientId);
        if (prevSess.rootClientId === clientId) {
          prevSess.rootClientId = '';
        }
      }
    }

    if (isRoot) {
      sess.rootClientId = clientId;
    }

    // Enforce per-tab quota strictly within THIS tab (never touches sibling tabs!).
    if (!sess.clientIds.has(clientId)) {
      while (sess.clientIds.size >= MAX_CLIENTS_PER_TAB) {
        if (!this.evictOldestNonRootInSession(sess)) break;
      }
    }

    // Refresh insertion order & reserved-client commit grace timestamp.
    this.clientToTab.delete(clientId);
    this.clientToTab.set(clientId, tabId);
    this.clientBoundAt.set(clientId, Date.now());
    sess.clientIds.delete(clientId);
    sess.clientIds.add(clientId);

    // Enforce global ceiling by evicting non-root clients from the largest tab only.
    while (this.clientToTab.size > MAX_TOTAL_CLIENTS) {
      let largest: TabSession | null = null;
      let largestNonRoot = 0;
      for (const candidate of this.sessions.values()) {
        const nonRoot = candidate.clientIds.size - (candidate.rootClientId && candidate.clientIds.has(candidate.rootClientId) ? 1 : 0);
        if (nonRoot > largestNonRoot) {
          largestNonRoot = nonRoot;
          largest = candidate;
        }
      }
      if (!largest || !this.evictOldestNonRootInSession(largest)) {
        break;
      }
    }
  }

  private evictOldestNonRootInSession(sess: TabSession): boolean {
    for (const cid of sess.clientIds) {
      if (cid === sess.rootClientId) continue;
      sess.clientIds.delete(cid);
      if (this.clientToTab.get(cid) === sess.tabId) {
        this.clientToTab.delete(cid);
        this.clientBoundAt.delete(cid);
      }
      return true;
    }
    return false;
  }

  isBoundClient(clientId: string): boolean {
    if (!clientId) return false;
    const mapped = this.clientToTab.get(clientId);
    return Boolean(mapped && this.sessions.has(mapped));
  }

  /**
   * Records a short-lived (3s), single-use root-frame navigation expectation from an already-bound
   * `appFrame` client (`beforeunload`). Ignored once the browser engine is confirmed to support
   * W3C `FetchEvent.replacesClientId` (Chromium).
   */
  markExpectedRootNav(clientId: string, now = Date.now()): boolean {
    if (this.engineSupportsReplacesClientId || !clientId) return false;
    const mapped = this.clientToTab.get(clientId);
    if (!mapped) return false;
    const s = this.sessions.get(mapped);
    if (!s) return false;
    if (s.rootClientId && s.rootClientId !== clientId) return false;
    s.expectRootNavUntil = now + EXPECT_ROOT_NAV_TTL_MS;
    return true;
  }

  /**
   * Immediately disarms any pending root-nav expectation when `appFrame` settles (`pageshow`,
   * including BFCache restore) and restores `rootClientId` ONLY if `rootClientId` is empty or
   * already belongs to `clientId` (never lets a sub-iframe hijack `rootClientId`!).
   */
  clearExpectedRootNav(clientId: string): void {
    if (!clientId) return;
    const mapped = this.clientToTab.get(clientId);
    if (!mapped) return;
    const s = this.sessions.get(mapped);
    if (!s) return;
    if (s.rootClientId && s.rootClientId !== clientId) return;
    s.expectRootNavUntil = 0;
    s.rootClientId = clientId;
  }

  /**
   * Consumes a pending single-use root navigation expectation ONLY on engines lacking W3C
   * `replacesClientId` and ONLY when unambiguously matched by exactly one active session.
   */
  consumeExpectedRootNav(now = Date.now()): TabSession | null {
    if (this.engineSupportsReplacesClientId) return null;
    let matched: TabSession | null = null;
    for (const s of this.sessions.values()) {
      if (s.expectRootNavUntil > now) {
        if (matched) return null; // Ambiguous across multiple tabs -> Fail-Closed.
        matched = s;
      }
    }
    if (!matched) return null;
    matched.expectRootNavUntil = 0;
    return matched;
  }

  markInterstitialClient(tabId: string, clientId: string): void {
    const s = this.sessions.get(tabId);
    if (!s || !clientId) return;
    s.interstitialClientId = clientId;
  }

  /**
   * Resolves a session ONLY via explicit `clientId`, pre-bound `resultingClientId`
   * (from `/__p2p_gw__/enter`), or W3C `replacesClientId` (iframe Back/Forward/Reload).
   */
  getBoundSession(
    clientId: string,
    resultingClientId: string,
    replacesClientId = '',
    isIframeNavigate = false,
    now = Date.now()
  ): TabSession | null {
    if (replacesClientId !== '') {
      this.engineSupportsReplacesClientId = true;
    }
    if (clientId) {
      const mapped = this.clientToTab.get(clientId);
      if (mapped) {
        const s = this.sessions.get(mapped);
        if (s) {
          const hadPendingRootNav = s.expectRootNavUntil > now;
          const returningFromInterstitial =
            isIframeNavigate && s.interstitialClientId !== '' && s.interstitialClientId === clientId;
          if (isIframeNavigate || replacesClientId !== '') {
            s.expectRootNavUntil = 0;
            if (returningFromInterstitial) {
              s.interstitialClientId = '';
            }
          }
          if (resultingClientId) {
            let inheritsRoot = false;
            if (replacesClientId !== '') {
              inheritsRoot = replacesClientId === s.rootClientId;
            } else if (
              isIframeNavigate &&
              !this.engineSupportsReplacesClientId &&
              (returningFromInterstitial ||
                (hadPendingRootNav && (clientId === s.rootClientId || !s.rootClientId)))
            ) {
              inheritsRoot = true;
            }
            this.bindClient(resultingClientId, mapped, inheritsRoot);
          }
          return s;
        }
      }
    }
    if (resultingClientId) {
      const mapped = this.clientToTab.get(resultingClientId);
      if (mapped) {
        const s = this.sessions.get(mapped);
        if (s) {
          if (isIframeNavigate) s.expectRootNavUntil = 0;
          return s;
        }
      }
    }
    if (replacesClientId) {
      const mapped = this.clientToTab.get(replacesClientId);
      if (mapped) {
        const s = this.sessions.get(mapped);
        if (s) {
          s.expectRootNavUntil = 0;
          if (resultingClientId) {
            this.bindClient(resultingClientId, mapped, replacesClientId === s.rootClientId);
          }
          return s;
        }
      }
    }
    return null;
  }

  getSessionByTabId(tabId: string): TabSession | null {
    return this.sessions.get(tabId) ?? null;
  }

  getActiveSessionCount(): number {
    return this.sessions.size;
  }

  getSingleActiveSession(): TabSession | null {
    if (this.sessions.size !== 1) return null;
    return this.sessions.values().next().value ?? null;
  }

  removeSession(tabId: string): void {
    const sess = this.sessions.get(tabId);
    if (!sess) return;
    this.sessions.delete(tabId);
    if (sess.port) {
      const old = sess.port;
      sess.port = null;
      try {
        old.onmessage = null;
        old.close();
      } catch {
        // ignore
      }
    }
    for (const cid of sess.clientIds) {
      if (this.clientToTab.get(cid) === tabId) {
        this.clientToTab.delete(cid);
        this.clientBoundAt.delete(cid);
      }
    }
    sess.clientIds.clear();
    sess.rootClientId = '';
    sess.wsByClient.clear();
    for (const [nonce, entry] of this.enterNonces) {
      if (entry.tabId === tabId) {
        this.enterNonces.delete(nonce);
      }
    }
    for (const [token, entry] of this.downloadTokens) {
      if (entry.tabId === tabId) {
        this.downloadTokens.delete(token);
      }
    }
    if (this.childNavExpectations.length > 0) {
      this.childNavExpectations = this.childNavExpectations.filter((e) => e.tabId !== tabId);
    }
    for (const [blobUrl, entry] of this.blobWorkers) {
      if (entry.tabId === tabId) {
        this.blobWorkers.delete(blobUrl);
      }
    }
  }

  /**
   * Issues a strictly single-use 128-bit download token bound to an already-active `tabId`
   * and sanitized same-origin `target` so `<a download>` routes cleanly through the SW without
   * bypassing SW to the signaling server or buffering files in RAM.
   */
  registerDownloadToken(
    tabId: string,
    rawTarget: string,
    rawFilename = '',
    redirectsLeft = MAX_DOWNLOAD_REDIRECTS,
    now = Date.now()
  ): string | null {
    if (!tabId || !this.sessions.has(tabId)) return null;
    const target = sanitizeGatewaySubTarget(rawTarget);
    if (!target) return null;
    const filename = sanitizeDownloadFilenameHint(rawFilename);

    for (const [k, v] of this.downloadTokens) {
      if (v.expiresAt <= now || !this.sessions.has(v.tabId)) {
        this.downloadTokens.delete(k);
      }
    }

    let tabCount = 0;
    let oldestTabKey: string | null = null;
    for (const [k, v] of this.downloadTokens) {
      if (v.tabId === tabId) {
        if (!oldestTabKey) oldestTabKey = k;
        tabCount++;
      }
    }
    if (tabCount >= MAX_DOWNLOAD_TOKENS_PER_TAB && oldestTabKey) {
      this.downloadTokens.delete(oldestTabKey);
    }
    while (this.downloadTokens.size >= MAX_DOWNLOAD_TOKENS) {
      const oldest = this.downloadTokens.keys().next().value;
      if (!oldest) break;
      this.downloadTokens.delete(oldest);
    }

    const token = randomHex(16);
    this.downloadTokens.set(token, {
      tabId,
      target,
      filename,
      redirectsLeft: Math.max(0, Math.min(MAX_DOWNLOAD_REDIRECTS, redirectsLeft)),
      expiresAt: now + DOWNLOAD_TOKEN_TTL_MS,
    });
    return token;
  }

  consumeDownloadToken(
    token: string,
    now = Date.now()
  ): { session: TabSession; target: string; filename: string; redirectsLeft: number } | null {
    const trimmed = (token || '').trim();
    if (!trimmed) return null;
    const entry = this.downloadTokens.get(trimmed);
    // Single-use: always delete on lookup.
    this.downloadTokens.delete(trimmed);
    if (!entry || entry.expiresAt <= now) return null;
    const session = this.sessions.get(entry.tabId);
    if (!session) return null;
    return {
      session,
      target: entry.target,
      filename: entry.filename,
      redirectsLeft: entry.redirectsLeft,
    };
  }

  /**
   * Records a short-lived (3s), single-use, target+method-bound child iframe navigation
   * expectation from an already-bound parent client (covers dynamic `iframe.src`,
   * `<a target>`, `<form method="POST" target>`, `referrerpolicy="no-referrer"`, and Tier 2 multi-tab).
   */
  registerChildNavExpectation(
    clientId: string,
    rawTarget: string,
    rawMethod = 'GET',
    now = Date.now()
  ): boolean {
    if (!clientId) return false;
    const session = this.getBoundSession(clientId, '');
    if (!session) return false;
    const target = sanitizeGatewaySubTarget(rawTarget);
    if (!target) return false;
    const method = (rawMethod || 'GET').toUpperCase();
    if (method !== 'GET' && method !== 'HEAD' && method !== 'POST') return false;

    this.childNavExpectations = this.childNavExpectations.filter(
      (e) => e.expiresAt > now && this.sessions.has(e.tabId)
    );

    let tabCount = 0;
    let oldestTabIdx = -1;
    for (let i = 0; i < this.childNavExpectations.length; i++) {
      if (this.childNavExpectations[i].tabId === session.tabId) {
        if (oldestTabIdx === -1) oldestTabIdx = i;
        tabCount++;
      }
    }
    if (tabCount >= MAX_CHILD_NAV_EXPECTS_PER_TAB && oldestTabIdx >= 0) {
      this.childNavExpectations.splice(oldestTabIdx, 1);
    }
    while (this.childNavExpectations.length >= MAX_CHILD_NAV_EXPECTS) {
      this.childNavExpectations.shift();
    }

    this.childNavExpectations.push({
      tabId: session.tabId,
      target,
      method,
      expiresAt: now + CHILD_NAV_EXPECT_TTL_MS,
    });
    return true;
  }

  clearChildNavExpectation(tabId: string, rawTarget: string, rawMethod: string): void {
    if (!tabId || this.childNavExpectations.length === 0) return;
    const target = sanitizeGatewaySubTarget(rawTarget);
    if (!target) return;
    const method = (rawMethod || 'GET').toUpperCase();
    const idx = this.childNavExpectations.findIndex(
      (e) => e.tabId === tabId && e.target === target && e.method === method
    );
    if (idx >= 0) {
      this.childNavExpectations.splice(idx, 1);
    }
  }

  consumeChildNavExpectation(
    rawTarget: string,
    rawMethod: string,
    referrer: string,
    swOrigin: string,
    secFetchSite = '',
    origin = '',
    now = Date.now()
  ): TabSession | null {
    // Reject cross-site / same-site Fetch Metadata unconditionally (anti-CSRF!).
    const fetchSite = (secFetchSite || '').trim().toLowerCase();
    if (fetchSite === 'cross-site' || fetchSite === 'same-site') {
      return null;
    }

    const method = (rawMethod || 'GET').toUpperCase();
    const normOrigin = (origin || '').trim();
    // Reject any cross-origin or opaque `Origin: null` header unconditionally.
    if (normOrigin && normOrigin !== swOrigin) {
      return null;
    }
    // Non-GET/HEAD child navigations (e.g. POST form to target iframe) MUST prove same-origin
    // via browser-enforced `Origin: <swOrigin>` (preserved even under `Referrer-Policy: no-referrer`).
    if (method !== 'GET' && method !== 'HEAD' && normOrigin !== swOrigin) {
      return null;
    }

    // Reject any cross-origin or gateway-internal referrer unconditionally (anti-CSRF!).
    if (referrer && referrer !== 'about:client') {
      try {
        const refUrl = new URL(referrer);
        if (refUrl.origin !== swOrigin || refUrl.pathname.startsWith('/__p2p_gw__/')) {
          return null;
        }
      } catch {
        return null;
      }
    }

    const target = sanitizeGatewaySubTarget(rawTarget);
    if (!target) return null;

    this.childNavExpectations = this.childNavExpectations.filter(
      (e) => e.expiresAt > now && this.sessions.has(e.tabId)
    );

    const matchingIndices: number[] = [];
    const matchingTabs = new Set<string>();
    for (let i = 0; i < this.childNavExpectations.length; i++) {
      const e = this.childNavExpectations[i];
      if (e.target === target && e.method === method) {
        matchingIndices.push(i);
        matchingTabs.add(e.tabId);
      }
    }
    if (matchingIndices.length === 0 || matchingTabs.size !== 1) {
      // Zero matches or ambiguous across multiple Tier 2 tabs -> Fail-Closed.
      return null;
    }
    const idx = matchingIndices[0];
    const [consumed] = this.childNavExpectations.splice(idx, 1);
    return this.sessions.get(consumed.tabId) ?? null;
  }

  /**
   * Registers a same-origin `blob:` Worker URL created by an already-bound parent client so
   * Tier 2 multi-tab deployments can route the blob Worker's first fetch to the exact `tabId`.
   */
  registerBlobWorker(
    clientId: string,
    blobUrl: string,
    swOrigin: string,
    now = Date.now()
  ): boolean {
    if (!clientId || !blobUrl || typeof blobUrl !== 'string' || blobUrl.length > 512) return false;
    if (!blobUrl.startsWith(`blob:${swOrigin}/`)) return false;
    const session = this.getBoundSession(clientId, '');
    if (!session) return false;

    for (const [k, v] of this.blobWorkers) {
      if (v.expiresAt <= now || !this.sessions.has(v.tabId)) {
        this.blobWorkers.delete(k);
      }
    }

    let tabCount = 0;
    let oldestTabKey: string | null = null;
    for (const [k, v] of this.blobWorkers) {
      if (v.tabId === session.tabId) {
        if (!oldestTabKey) oldestTabKey = k;
        tabCount++;
      }
    }
    if (tabCount >= MAX_BLOB_WORKERS_PER_TAB && oldestTabKey) {
      this.blobWorkers.delete(oldestTabKey);
    }
    while (this.blobWorkers.size >= MAX_BLOB_WORKERS) {
      const oldest = this.blobWorkers.keys().next().value;
      if (!oldest) break;
      this.blobWorkers.delete(oldest);
    }

    this.blobWorkers.set(blobUrl, {
      tabId: session.tabId,
      expiresAt: now + BLOB_WORKER_TTL_MS,
    });
    return true;
  }

  resolveBlobWorkerSession(blobUrl: string, now = Date.now()): TabSession | null {
    if (!blobUrl) return null;
    const entry = this.blobWorkers.get(blobUrl);
    if (!entry) return null;
    if (entry.expiresAt <= now) {
      this.blobWorkers.delete(blobUrl);
      return null;
    }
    const session = this.sessions.get(entry.tabId) ?? null;
    if (!session) {
      this.blobWorkers.delete(blobUrl);
    }
    return session;
  }

  private async listExecutionReadyBoundWindows(
    swScope: ServiceWorkerGlobalScope,
    clientIds: Iterable<string>
  ): Promise<Client[]> {
    const allowed = new Set<string>();
    for (const cid of clientIds) {
      if (cid) allowed.add(cid);
    }
    if (allowed.size === 0 || !swScope?.clients) return [];
    // Prefer `clients.matchAll()` so reserved uncommitted navigation `resultingClientId`s
    // never block waiting for execution readiness inside an active FetchEvent.
    if (typeof swScope.clients.matchAll === 'function') {
      const live = await swScope.clients
        .matchAll({ type: 'window', includeUncontrolled: false })
        .catch(() => [] as readonly Client[]);
      return live.filter((c) => allowed.has(c.id));
    }
    if (typeof swScope.clients.get !== 'function') return [];
    const out: Client[] = [];
    for (const cid of allowed) {
      const c = await swScope.clients.get(cid).catch(() => undefined);
      if (c && c.type === 'window') out.push(c);
    }
    return out;
  }

  private async sessionHasLiveBoundWindow(
    swScope: ServiceWorkerGlobalScope,
    session: TabSession
  ): Promise<boolean> {
    const windows = await this.listExecutionReadyBoundWindows(swScope, session.clientIds);
    for (const c of windows) {
      if (c.type !== 'window' || typeof c.url !== 'string') continue;
      try {
        const cu = new URL(c.url);
        if (cu.origin === swScope.location.origin && !cu.pathname.startsWith('/__p2p_gw__/')) {
          return true;
        }
      } catch {
        // ignore
      }
    }
    return false;
  }

  /**
   * Resolves the unique bound `TabSession` owning a same-origin referrer URL by matching ONLY
   * against currently live, already-bound non-gateway `WindowClient`s. Never accepts cross-site,
   * empty, or `/__p2p_gw__/` referrers, and fails closed on multi-tab Tier 2 ambiguity.
   */
  async resolveBoundReferrerSession(
    swScope: ServiceWorkerGlobalScope,
    referrer: string
  ): Promise<TabSession | null> {
    if (!referrer || referrer === 'about:client') return null;
    if (!swScope?.clients) return null;
    let refUrl: URL;
    try {
      refUrl = new URL(referrer);
    } catch {
      return null;
    }
    if (refUrl.origin !== swScope.location.origin || refUrl.pathname.startsWith('/__p2p_gw__/')) {
      return null;
    }
    const refNoHash = `${refUrl.origin}${refUrl.pathname}${refUrl.search}`;

    const exactMatchTabs = new Set<string>();
    const allLiveWindowTabs = new Set<string>();
    const boundIds = new Set<string>();
    for (const sess of this.sessions.values()) {
      for (const cid of sess.clientIds) boundIds.add(cid);
    }
    const liveWindows = await this.listExecutionReadyBoundWindows(swScope, boundIds);
    for (const c of liveWindows) {
      if (c.type !== 'window' || typeof c.url !== 'string') continue;
      const tabId = this.clientToTab.get(c.id);
      if (!tabId || !this.sessions.has(tabId)) continue;
      let cu: URL;
      try {
        cu = new URL(c.url);
      } catch {
        continue;
      }
      if (cu.origin !== swScope.location.origin || cu.pathname.startsWith('/__p2p_gw__/')) {
        continue;
      }
      allLiveWindowTabs.add(tabId);
      const clientNoHash = `${cu.origin}${cu.pathname}${cu.search}`;
      if (clientNoHash === refNoHash) {
        exactMatchTabs.add(tabId);
      }
    }

    if (exactMatchTabs.size === 1) {
      const onlyTab = exactMatchTabs.values().next().value;
      return onlyTab ? (this.sessions.get(onlyTab) ?? null) : null;
    }
    if (exactMatchTabs.size > 1) {
      // Multi-tab Tier 2 exact URL collision -> Fail-Closed unless disambiguated by explicit token.
      return null;
    }
    // `Referrer-Policy: origin` / `strict-origin` strips path & query down to `${origin}/`.
    if (refUrl.pathname === '/' && !refUrl.search && allLiveWindowTabs.size === 1) {
      const onlyTab = allLiveWindowTabs.values().next().value;
      return onlyTab ? (this.sessions.get(onlyTab) ?? null) : null;
    }
    return null;
  }

  /**
   * Resolves & binds inherited same-origin subcontexts that never trigger an initial SW fetch
   * (`blob:<swOrigin>/...` Classic/Module Workers, `about:srcdoc`, `about:blank`, and `blob:` iframes)
   * without weakening cross-site CSRF defense or Tier 2 multi-tab isolation.
   */
  async resolveInheritedSubcontextSession(
    swScope: ServiceWorkerGlobalScope,
    clientId: string,
    referrer: string,
    now = Date.now()
  ): Promise<TabSession | null> {
    if (!clientId || !swScope?.clients || typeof swScope.clients.get !== 'function') {
      return null;
    }
    const caller = await swScope.clients.get(clientId).catch(() => undefined);
    if (!caller || typeof caller.url !== 'string') return null;

    const swOrigin = swScope.location.origin;
    const isBlobWorker =
      (caller.type === 'worker' || caller.type === 'sharedworker') &&
      caller.url.startsWith(`blob:${swOrigin}/`);
    const isInheritedNestedWindow =
      caller.type === 'window' &&
      (caller as WindowClient).frameType === 'nested' &&
      (caller.url === 'about:srcdoc' ||
        caller.url === 'about:blank' ||
        caller.url.startsWith(`blob:${swOrigin}/`));

    if (!isBlobWorker && !isInheritedNestedWindow) {
      return null;
    }

    let matched: TabSession | null = null;
    if (isBlobWorker) {
      matched = this.resolveBlobWorkerSession(caller.url, now);
    }
    if (!matched && referrer) {
      matched = await this.resolveBoundReferrerSession(swScope, referrer);
    }
    if (!matched && this.sessions.size === 1) {
      const single = this.getSingleActiveSession();
      if (single && (await this.sessionHasLiveBoundWindow(swScope, single))) {
        matched = single;
      }
    }
    if (!matched) return null;

    this.bindClient(clientId, matched.tabId, false);
    return matched;
  }

  registerClientWebSocket(session: TabSession, clientId: string, wsId: string): void {
    if (!clientId || !wsId) return;
    let set = session.wsByClient.get(clientId);
    if (!set) {
      set = new Set<string>();
      session.wsByClient.set(clientId, set);
    }
    set.add(wsId);
  }

  unregisterClientWebSocket(session: TabSession, wsId: string): void {
    if (!wsId) return;
    for (const [cid, wsIds] of session.wsByClient) {
      if (wsIds.delete(wsId) && wsIds.size === 0) {
        session.wsByClient.delete(cid);
      }
    }
  }

  beginInFlightNavClient(clientId: string): void {
    if (!clientId) return;
    this.inFlightNavClients.set(clientId, (this.inFlightNavClients.get(clientId) ?? 0) + 1);
  }

  endInFlightNavClient(clientId: string): void {
    if (!clientId) return;
    const prev = this.inFlightNavClients.get(clientId) ?? 0;
    if (prev <= 1) {
      this.inFlightNavClients.delete(clientId);
      // Refresh commit grace window so a slow navigation (>15s) still gets a full commit window
      // on Firefox/Gecko before becoming eligible for background client pruning.
      if (this.clientToTab.has(clientId)) {
        this.clientBoundAt.set(clientId, Date.now());
      }
    } else {
      this.inFlightNavClients.set(clientId, prev - 1);
    }
  }

  isInFlightNavClient(clientId: string): boolean {
    return Boolean(clientId && (this.inFlightNavClients.get(clientId) ?? 0) > 0);
  }

  private async listLiveClientIds(swScope: ServiceWorkerGlobalScope): Promise<Set<string> | null> {
    if (typeof swScope.clients?.matchAll !== 'function') {
      return null;
    }
    try {
      const all = await swScope.clients.matchAll({ type: 'all', includeUncontrolled: true });
      const ids = new Set<string>();
      for (const c of all) {
        if (c && c.id) ids.add(c.id);
      }
      return ids;
    } catch {
      return null;
    }
  }

  async pruneDeadClientWebSockets(swScope: ServiceWorkerGlobalScope): Promise<void> {
    const liveIds = await this.listLiveClientIds(swScope);
    for (const sess of this.sessions.values()) {
      for (const [cid, wsIds] of Array.from(sess.wsByClient.entries())) {
        if (this.isInFlightNavClient(cid)) continue;
        const alive =
          liveIds !== null
            ? liveIds.has(cid)
            : Boolean(await swScope.clients.get(cid).catch(() => undefined));
        if (!alive) {
          sess.wsByClient.delete(cid);
          sess.clientIds.delete(cid);
          if (sess.rootClientId === cid) sess.rootClientId = '';
          this.clientToTab.delete(cid);
          this.clientBoundAt.delete(cid);
          for (const wsId of wsIds) {
            try {
              sess.port?.postMessage({ type: 'TUNNEL_WS_ABORT', wsId });
            } catch {
              // ignore
            }
          }
        }
      }
    }
  }

  pruneDeadSessions(
    swScope: ServiceWorkerGlobalScope,
    excludeTabId = '',
    pingTimeoutMs = BRIDGE_PING_TIMEOUT_MS
  ): Promise<void> {
    if (this.pruneInFlight) {
      return this.pruneInFlight;
    }
    const run = (async () => {
      await this.pruneDeadClientWebSockets(swScope);
      const liveIds = await this.listLiveClientIds(swScope);
      for (const [tabId, sess] of Array.from(this.sessions.entries())) {
        if (tabId === excludeTabId) continue;
        const now = Date.now();
        for (const cid of Array.from(sess.clientIds)) {
          if (this.isInFlightNavClient(cid)) continue;
          if (now - (this.clientBoundAt.get(cid) ?? 0) < CLIENT_PRUNE_GRACE_MS) {
            continue;
          }
          const alive =
            liveIds !== null
              ? liveIds.has(cid)
              : Boolean(await swScope.clients.get(cid).catch(() => undefined));
          if (!alive) {
            sess.clientIds.delete(cid);
            if (sess.rootClientId === cid) sess.rootClientId = '';
            if (this.clientToTab.get(cid) === tabId) {
              this.clientToTab.delete(cid);
              this.clientBoundAt.delete(cid);
            }
          }
        }
        if (!sess.port) {
          this.removeSession(tabId);
          continue;
        }
        const alive = await this.pingBridgePort(sess, pingTimeoutMs);
        if (!alive && this.sessions.get(tabId) === sess) {
          this.removeSession(tabId);
        }
      }
    })();
    const tracked = run.finally(() => {
      if (this.pruneInFlight === tracked) {
        this.pruneInFlight = null;
      }
    });
    this.pruneInFlight = tracked;
    return tracked;
  }

  async maybePruneClosedClients(swScope: ServiceWorkerGlobalScope): Promise<void> {
    const now = Date.now();
    if (now - this.lastClientPruneAt < CLIENT_PRUNE_INTERVAL_MS) return;
    this.lastClientPruneAt = now;
    await this.pruneDeadClientWebSockets(swScope);
    const liveIds = await this.listLiveClientIds(swScope);
    for (const [cid, tabId] of Array.from(this.clientToTab.entries())) {
      // Reserved navigation clients (`resultingClientId` from `/__p2p_gw__/enter` or in-flight
      // navigations) block `clients.get(id)` in Chromium and are omitted from `clients.matchAll()`
      // until commit (notably in Firefox/Gecko). Skip active in-flight navigations and freshly
      // bound clients within the commit grace window.
      if (this.isInFlightNavClient(cid)) {
        continue;
      }
      if (now - (this.clientBoundAt.get(cid) ?? 0) < CLIENT_PRUNE_GRACE_MS) {
        continue;
      }
      const alive =
        liveIds !== null
          ? liveIds.has(cid)
          : Boolean(await swScope.clients.get(cid).catch(() => undefined));
      if (!alive) {
        this.clientToTab.delete(cid);
        this.clientBoundAt.delete(cid);
        const s = this.sessions.get(tabId);
        if (s) {
          s.clientIds.delete(cid);
          if (s.rootClientId === cid) s.rootClientId = '';
        }
      }
    }
    for (const [tabId, sess] of Array.from(this.sessions.entries())) {
      if (sess.clientIds.size > 0) continue;
      if (!sess.port) {
        this.removeSession(tabId);
        continue;
      }
      if (now - sess.attachedAt >= ORPHAN_SESSION_GRACE_MS) {
        const alive = await this.pingBridgePort(sess, BRIDGE_PING_TIMEOUT_MS);
        if (!alive && this.sessions.get(tabId) === sess) {
          this.removeSession(tabId);
        }
      }
    }
  }

  pingBridgePort(session: TabSession, timeoutMs = BRIDGE_PING_TIMEOUT_MS): Promise<boolean> {
    if (!session.port) return Promise.resolve(false);
    const pingId = `p_${++this.pingSeq}`;
    return new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => {
        this.pingWaiters.delete(pingId);
        resolve(false);
      }, timeoutMs);
      this.pingWaiters.set(pingId, { resolve, timer });
      try {
        session.port!.postMessage({ type: 'BRIDGE_PING', pingId });
      } catch {
        clearTimeout(timer);
        this.pingWaiters.delete(pingId);
        resolve(false);
      }
    });
  }

  evictDeadPort(tabId: string, deadPort: MessagePort | null): void {
    const cur = this.sessions.get(tabId);
    if (!cur) return;
    if (deadPort === null || cur.port === deadPort) {
      this.removeSession(tabId);
    }
  }

  async isLiveNestedAppClient(
    swScope: ServiceWorkerGlobalScope,
    clientId: string
  ): Promise<Client | null> {
    if (!clientId || !swScope?.clients || typeof swScope.clients.get !== 'function') {
      return null;
    }
    let caller: Client | undefined;
    try {
      caller = await swScope.clients.get(clientId);
    } catch {
      return null;
    }
    if (!caller || typeof caller.url !== 'string') return null;
    if (
      caller.type === 'window' &&
      (caller as WindowClient).frameType === 'nested' &&
      (caller.url === 'about:srcdoc' || caller.url === 'about:blank')
    ) {
      return caller;
    }
    try {
      const cu = new URL(caller.url);
      if (cu.origin !== swScope.location.origin) return null;
      if (cu.pathname.startsWith('/__p2p_gw__/')) return null;
    } catch {
      return null;
    }
    if (caller.type === 'window') {
      return (caller as WindowClient).frameType === 'nested' ? caller : null;
    }
    if (caller.type === 'worker' || caller.type === 'sharedworker') {
      return caller;
    }
    return null;
  }

  isInheritedSubcontextClient(caller: Client | null, swOrigin: string): boolean {
    if (!caller || typeof caller.url !== 'string') return false;
    if (caller.url === 'about:srcdoc' || caller.url === 'about:blank') return true;
    return caller.url.startsWith(`blob:${swOrigin}/`);
  }

  async findAnyLiveNestedAppClient(swScope: ServiceWorkerGlobalScope): Promise<Client | null> {
    if (!swScope?.clients || typeof swScope.clients.matchAll !== 'function') {
      return null;
    }
    let list: readonly Client[];
    try {
      list = await swScope.clients.matchAll({ type: 'window', includeUncontrolled: true });
    } catch {
      return null;
    }
    for (const c of list) {
      if (typeof c.url !== 'string') continue;
      try {
        const cu = new URL(c.url);
        if (cu.origin !== swScope.location.origin) continue;
        if (cu.pathname.startsWith('/__p2p_gw__/')) continue;
      } catch {
        continue;
      }
      if ((c as WindowClient).frameType === 'nested') {
        return c;
      }
    }
    return null;
  }
}
