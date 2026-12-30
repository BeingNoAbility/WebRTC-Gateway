/**
 * Service Worker Single-Use `/__p2p_gw__/download` Token Store.
 * Issues bounded, per-tab-isolated 128-bit download tokens bound to `(tabId, target, filename)`
 * with explicit redirect-hop budgets.
 */

import { randomHex } from '../shared/crypto';
import {
  BoundedTtlMap,
  sanitizeGatewaySubTarget,
  type TabSession,
} from './bounded_ttl_store';

export const MAX_DOWNLOAD_REDIRECTS = 5;

const DOWNLOAD_TOKEN_TTL_MS = 30_000;
const MAX_DOWNLOAD_TOKENS = 128;
const MAX_DOWNLOAD_TOKENS_PER_TAB = 32;

interface DownloadTokenEntry {
  tabId: string;
  target: string;
  filename: string;
  redirectsLeft: number;
  expiresAt: number;
}

function sanitizeDownloadFilenameHint(raw: string): string {
  if (!raw || typeof raw !== 'string') return '';
  return raw.replace(/[\x00-\x1f\x7f/\\";]/g, '').trim().slice(0, 255);
}

export class DownloadTokenStore {
  private readonly store = new BoundedTtlMap<DownloadTokenEntry>({
    maxTotal: MAX_DOWNLOAD_TOKENS,
    maxPerTab: MAX_DOWNLOAD_TOKENS_PER_TAB,
  });

  /**
   * Issues a strictly single-use 128-bit download token bound to an already-active `tabId`
   * and sanitized same-origin `target` so `<a download>` routes cleanly through the SW without
   * bypassing SW to the signaling server or buffering files in RAM.
   */
  register(
    tabId: string,
    rawTarget: string,
    rawFilename = '',
    redirectsLeft = MAX_DOWNLOAD_REDIRECTS,
    now = Date.now(),
    isLiveTab: (id: string) => boolean
  ): string | null {
    if (!tabId || !isLiveTab(tabId)) return null;
    const target = sanitizeGatewaySubTarget(rawTarget);
    if (!target) return null;
    const filename = sanitizeDownloadFilenameHint(rawFilename);
    const token = randomHex(16);
    this.store.setBounded(
      token,
      {
        tabId,
        target,
        filename,
        redirectsLeft: Math.max(0, Math.min(MAX_DOWNLOAD_REDIRECTS, redirectsLeft)),
        expiresAt: now + DOWNLOAD_TOKEN_TTL_MS,
      },
      now,
      isLiveTab
    );
    return token;
  }

  consume(
    token: string,
    now: number,
    getSession: (tabId: string) => TabSession | null
  ): { session: TabSession; target: string; filename: string; redirectsLeft: number } | null {
    const trimmed = (token || '').trim();
    if (!trimmed) return null;
    // Single-use: always delete on lookup.
    const entry = this.store.take(trimmed);
    if (!entry || entry.expiresAt <= now) return null;
    const session = getSession(entry.tabId);
    if (!session) return null;
    return {
      session,
      target: entry.target,
      filename: entry.filename,
      redirectsLeft: entry.redirectsLeft,
    };
  }

  deleteByTab(tabId: string): void {
    this.store.deleteByTab(tabId);
  }
}
