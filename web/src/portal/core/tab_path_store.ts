/**
 * Single-Tab `sessionStorage` Deep-Link Recovery Store (BB-003 ⑤)
 * - NEVER writes intranet paths to outer `location.hash` (zero browser history leak) and NEVER
 *   writes to `localStorage` (cleared automatically when the tab closes).
 * - Strictly keyed by `(nodeId, verifiedPkHash)` so different nodes or re-keyed Agents are isolated.
 * - Used ONLY as a same-tab F5 refresh fallback when the URL omits `&path=`, and always re-validated
 *   through `resolveInitialAppPath` + `targetSubpath` + capability `path_prefix` bounds.
 */

import { base64UrlDecode } from '../../shared/crypto';
import { isRecord } from '../../shared/ipc';
import { normalizeTargetSubpath, resolveInitialAppPath } from './config';

export const TAB_APP_PATH_STORAGE_PREFIX = 'p2p_gw_tab_app_path_v1:';
const MAX_TAB_APP_PATH_LEN = 2048;
const textDecoder = new TextDecoder();

export type TabPathStorageLike = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> & {
  readonly length?: number;
  key?: (index: number) => string | null;
};

function tabAppPathNodePrefix(nodeId: string): string {
  return `${TAB_APP_PATH_STORAGE_PREFIX}${encodeURIComponent(nodeId)}:`;
}

export function tabAppPathKey(nodeId: string, verifiedPkHash: string): string {
  return `${tabAppPathNodePrefix(nodeId)}${encodeURIComponent(verifiedPkHash)}`;
}

export function sanitizeStoredAppPath(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  if (raw.length === 0 || raw.length > MAX_TAB_APP_PATH_LEN) return '';
  if (!raw.startsWith('/') || raw.startsWith('//') || raw.startsWith('/\\')) return '';
  if (raw.includes('\\')) return '';
  for (let i = 0; i < raw.length; i++) {
    const c = raw.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return '';
  }
  try {
    const u = new URL(raw, 'https://sandbox.invalid');
    if (u.origin !== 'https://sandbox.invalid') return '';
    if (u.pathname === '/__p2p_gw__' || u.pathname.startsWith('/__p2p_gw__/')) {
      return '';
    }
    return raw;
  } catch {
    return '';
  }
}

/**
 * Extracts the normalized capability `path_prefix` from a signed capability token's payload.
 * Used as defense-in-depth on Portal initial-path resolution (Agent remains the authority).
 */
export function extractCapPathPrefix(capToken: string): string {
  if (!capToken) return '';
  const dotIdx = capToken.indexOf('.');
  if (dotIdx <= 0) return '';
  try {
    const rawJson = textDecoder.decode(base64UrlDecode(capToken.slice(0, dotIdx)));
    const parsed = JSON.parse(rawJson) as unknown;
    if (!isRecord(parsed) || typeof parsed.path_prefix !== 'string') return '';
    const trimmed = parsed.path_prefix.trim();
    if (!trimmed || trimmed === '/') return '';
    return normalizeTargetSubpath(trimmed);
  } catch {
    return '';
  }
}

export function isPathAllowedByCapPrefix(candidatePath: string, capPathPrefix: string): boolean {
  const normPrefix = normalizeTargetSubpath(capPathPrefix);
  if (!normPrefix) return true;
  const safeCandidate = sanitizeStoredAppPath(candidatePath);
  if (!safeCandidate) return false;
  let splitIdx = safeCandidate.length;
  const qIdx = safeCandidate.indexOf('?');
  const hIdx = safeCandidate.indexOf('#');
  if (qIdx >= 0 && qIdx < splitIdx) splitIdx = qIdx;
  if (hIdx >= 0 && hIdx < splitIdx) splitIdx = hIdx;
  const pathPart = safeCandidate.slice(0, splitIdx) || '/';
  // Reject dot-segments or encoded slash/dot/backslash tricks inside candidate path.
  if (/(?:^|\/)(?:\.\.?|%2e|%2f|%5c)/i.test(pathPart)) {
    return false;
  }
  try {
    const u = new URL(pathPart, 'https://sandbox.invalid');
    if (u.origin !== 'https://sandbox.invalid') return false;
    return u.pathname === normPrefix || u.pathname.startsWith(`${normPrefix}/`);
  } catch {
    return false;
  }
}

export function loadTabAppPath(
  storage: TabPathStorageLike | null | undefined,
  nodeId: string,
  verifiedPkHash: string
): string {
  if (!storage || !nodeId || !verifiedPkHash) return '';
  try {
    return sanitizeStoredAppPath(storage.getItem(tabAppPathKey(nodeId, verifiedPkHash)));
  } catch {
    return '';
  }
}

export function saveTabAppPath(
  storage: TabPathStorageLike | null | undefined,
  nodeId: string,
  verifiedPkHash: string,
  path: string
): void {
  if (!storage || !nodeId || !verifiedPkHash) return;
  const safePath = sanitizeStoredAppPath(path);
  if (!safePath) return;
  try {
    storage.setItem(tabAppPathKey(nodeId, verifiedPkHash), safePath);
  } catch {
    // ignore quota / privacy errors
  }
}

export function clearTabAppPaths(
  storage: TabPathStorageLike | null | undefined,
  nodeId: string,
  verifiedPkHash?: string
): void {
  if (!storage || !nodeId) return;
  try {
    if (verifiedPkHash) {
      storage.removeItem(tabAppPathKey(nodeId, verifiedPkHash));
    }
    if (typeof storage.length === 'number' && typeof storage.key === 'function') {
      const prefix = tabAppPathNodePrefix(nodeId);
      const toRemove: string[] = [];
      for (let i = 0; i < storage.length; i++) {
        const k = storage.key(i);
        if (k && k.startsWith(prefix)) {
          toRemove.push(k);
        }
      }
      for (const k of toRemove) {
        storage.removeItem(k);
      }
    }
  } catch {
    // ignore storage errors
  }
}

export interface ResolveMountAppPathOptions {
  requestedPath: string;
  hasExplicitPath: boolean;
  storedPath: string;
  targetSubpath?: string;
  capPathPrefix?: string;
}

/**
 * Resolves the initial appFrame entry path for a route mount:
 * - Explicit URL `&path=` always takes precedence over any stored same-tab path.
 * - Without explicit `&path=`, a valid same-tab `sessionStorage` path is used ONLY after
 *   running through `resolveInitialAppPath` (`targetSubpath`) AND `capPathPrefix` validation.
 */
export function resolveMountAppPath(opts: ResolveMountAppPathOptions): string {
  const normCapPrefix = normalizeTargetSubpath(opts.capPathPrefix);
  if (opts.hasExplicitPath) {
    return resolveInitialAppPath(opts.requestedPath, opts.targetSubpath);
  }
  const safeStored = sanitizeStoredAppPath(opts.storedPath);
  if (safeStored) {
    const candidate = resolveInitialAppPath(safeStored, opts.targetSubpath);
    if (!normCapPrefix || isPathAllowedByCapPrefix(candidate, normCapPrefix)) {
      return candidate;
    }
  }
  if (normCapPrefix) {
    const fallbackBase = resolveInitialAppPath(opts.requestedPath, opts.targetSubpath);
    if (isPathAllowedByCapPrefix(fallbackBase, normCapPrefix)) {
      return fallbackBase;
    }
    return resolveInitialAppPath(normCapPrefix, opts.targetSubpath);
  }
  return resolveInitialAppPath(opts.requestedPath, opts.targetSubpath);
}
