/**
 * Service Worker `/__p2p_gw__/enter` One-Time Nonce Store & Target Sanitizer.
 * Enforces GET + navigate + iframe + exact `(tabId, nextPath)` single-use nonce validation,
 * ASCII-safe redirect canonicalization, and Gecko scriptless `<meta http-equiv="refresh">` mode.
 */

import { extractRawSearch } from '../shared/url_rewrite';
import { BoundedTtlMap, type TabSession } from './bounded_ttl_store';

export interface EnterNavCheck {
  method?: string;
  mode?: string;
  destination?: string;
  now?: number;
  useHtmlMetaRefresh?: boolean;
}

interface EnterNonceEntry {
  tabId: string;
  nextPath: string;
  expiresAt: number;
}

const ENTER_NONCE_TTL_MS = 30_000;
const MAX_ENTER_NONCES = 64;

function escapeHtmlAttr(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function forbiddenEnterResponse(body: string): Response {
  return new Response(body, {
    status: 403,
    headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
  });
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
    if (parsed.origin !== reqOrigin || parsed.pathname.startsWith('/__p2p_gw__/')) {
      return '/';
    }
    let safeHash = parsed.hash;
    if (safeHash) {
      let asciiHash = '#';
      for (const ch of safeHash.slice(1)) {
        const cp = ch.codePointAt(0)!;
        asciiHash += cp >= 0x21 && cp <= 0x7e ? ch : encodeURIComponent(ch);
      }
      safeHash = asciiHash;
    }
    return `${parsed.pathname}${extractRawSearch(parsed)}${safeHash}`;
  } catch {
    return '/';
  }
}

export interface EnterNavHooks {
  getSession(tabId: string): TabSession | null;
  bindClient(clientId: string, tabId: string, isRoot: boolean): void;
  armPostRedirectRootNav(tabId: string, rawTarget: string, now: number): void;
}

export class EnterNonceStore {
  private readonly store = new BoundedTtlMap<EnterNonceEntry>({ maxTotal: MAX_ENTER_NONCES });

  register(nonce: string, tabId: string, nextPath = '/', now = Date.now()): void {
    const canonNext = sanitizeEnterNextPath(nextPath, 'https://sandbox.invalid');
    this.store.setBounded(
      nonce,
      { tabId, nextPath: canonNext, expiresAt: now + ENTER_NONCE_TTL_MS },
      now
    );
  }

  deleteByTab(tabId: string): void {
    this.store.deleteByTab(tabId);
  }

  /**
   * Handles `/__p2p_gw__/enter?tab=<tabId>&nonce=<nonce>&next=<path>`:
   * Enforces GET + mode==='navigate' + destination==='iframe', validates & consumes the
   * one-time `enterNonce` bound to exact `(tabId, nextPath)`, marks `resultingClientId` as the
   * protected root client of `tabId`, and returns a strictly sanitized ASCII relative 302
   * (or scriptless 200 `<meta http-equiv="refresh">` on Gecko).
   */
  handleEnterNavigation(
    reqUrl: URL,
    resultingClientId: string,
    clientId: string,
    check: EnterNavCheck,
    hooks: EnterNavHooks
  ): Response {
    const now = check.now ?? Date.now();
    if (check.method && check.method.toUpperCase() !== 'GET') {
      return forbiddenEnterResponse('Forbidden: enter requires GET');
    }
    if (check.mode && check.mode !== 'navigate') {
      return forbiddenEnterResponse('Forbidden: enter requires navigation request');
    }
    if (check.destination && check.destination !== 'iframe') {
      return forbiddenEnterResponse('Forbidden: enter requires iframe navigation');
    }

    const tabId = (reqUrl.searchParams.get('tab') || '').trim();
    const nonce = (reqUrl.searchParams.get('nonce') || '').trim();
    if (!tabId || !nonce) {
      return forbiddenEnterResponse('Forbidden: missing enter token');
    }

    // Always consume nonce on lookup (single-use!).
    const entry = this.store.take(nonce);
    const sess = hooks.getSession(tabId);
    if (!entry || entry.tabId !== tabId || entry.expiresAt <= now || !sess) {
      return forbiddenEnterResponse('Forbidden: invalid or expired enter token');
    }

    const rawNext = reqUrl.searchParams.get('next') || '/';
    const safeNext = sanitizeEnterNextPath(rawNext, reqUrl.origin);
    if (entry.nextPath && safeNext !== entry.nextPath) {
      return forbiddenEnterResponse('Forbidden: enter target mismatch');
    }

    if (resultingClientId) hooks.bindClient(resultingClientId, tabId, true);
    if (clientId && clientId !== resultingClientId) hooks.bindClient(clientId, tabId, false);

    if (check.useHtmlMetaRefresh) {
      return this.buildMetaRefreshResponse(sess, tabId, safeNext, now, hooks);
    }

    const respHeaders: Record<string, string> = {
      location: safeNext,
      'cache-control': 'no-store',
    };
    if (sess.meta.portalCrossOriginIsolated) {
      respHeaders['cross-origin-resource-policy'] = 'cross-origin';
      respHeaders['cross-origin-embedder-policy'] = 'require-corp';
    }
    return new Response(null, { status: 302, headers: respHeaders });
  }

  private buildMetaRefreshResponse(
    sess: TabSession,
    tabId: string,
    safeNext: string,
    now: number,
    hooks: EnterNavHooks
  ): Response {
    // Gecko/Firefox emits a spurious `Failed to load ‘’` ServiceWorker error console line
    // whenever FetchEvent.respondWith() returns a 3xx redirect to an iframe navigation.
    // Serve a scriptless 200 HTML <meta http-equiv="refresh"> document armed with an exact
    // path-bound post-redirect root expectation so the follow-up navigation inherits
    // rootClientId cleanly without adding a history entry or breaking COI (B2-F04).
    hooks.armPostRedirectRootNav(tabId, safeNext, now);
    const htmlHeaders: Record<string, string> = {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer',
      'x-content-type-options': 'nosniff',
      'content-security-policy': `default-src 'none'; frame-ancestors 'self' ${sess.portalOrigin}`,
    };
    if (sess.meta.portalCrossOriginIsolated) {
      htmlHeaders['cross-origin-resource-policy'] = 'cross-origin';
      htmlHeaders['cross-origin-embedder-policy'] = 'require-corp';
    }
    const body =
      `<!doctype html><meta charset="utf-8">` +
      `<meta http-equiv="refresh" content="0;url=${escapeHtmlAttr(safeNext)}">`;
    return new Response(body, { status: 200, headers: htmlHeaders });
  }
}
