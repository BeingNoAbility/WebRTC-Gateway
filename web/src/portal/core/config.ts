/**
 * Portal Configuration, Hash Parsing, Secret Scrubbing, and RFC 7064/7065 ICE Validation
 * - Connects strictly to same-origin signaling (`location.origin`).
 * - Scrubs `cap=` from `location.hash` via `history.replaceState` immediately after parsing.
 * - Decodes percent-encoded parameter names before redacting sensitive values in logs.
 * - Respects `relayOnly` by omitting default STUN servers when relay-only mode is enabled.
 */

import { isRecord } from '../../shared/ipc';
import { normalizeNodeId, type PortalDomainConfig } from '../../shared/sandbox_origin';

const DEFAULT_STUN_SERVERS: readonly string[] = [
  'stun:stun.cloudflare.com:3478',
  'stun:stun.l.google.com:19302',
];

export interface PortalMetaConfig extends PortalDomainConfig {
  version: string;
}

export interface ParsedRouteHash {
  nodeId: string;
  pinnedPk: string;
  capToken: string;
  initialPath: string;
  hasExplicitPath: boolean;
}

export interface IcePreferences {
  customStun: string;
  turnUrl: string;
  turnUser: string;
  turnPass: string;
  relayOnly: boolean;
}

const ICE_PREFS_STORAGE_KEY = 'p2p_gw_ice_prefs';
const LANG_STORAGE_KEY = 'p2p_gw_lang';

const ASCII_CTL_RE = /[\x00-\x1f\x7f]/;
const RFC7064_STUN_URI_RE = /^(stuns?):(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?$/i;
const RFC7065_TURN_URI_RE = /^(turns?):(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?(?:\?transport=(udp|tcp))?$/i;

function isValidIPv6Literal(raw: string): boolean {
  const s = raw.toLowerCase();
  if (!s || !s.includes(':') || !/^[0-9a-f:]+$/.test(s) || s.includes(':::')) {
    return false;
  }
  const halves = s.split('::');
  if (halves.length > 2) return false;
  const parseGroups = (side: string): number => {
    if (!side) return 0;
    const parts = side.split(':');
    for (const part of parts) {
      if (!/^[0-9a-f]{1,4}$/.test(part)) return -1;
    }
    return parts.length;
  };
  if (halves.length === 1) {
    return parseGroups(halves[0]) === 8;
  }
  const left = parseGroups(halves[0]);
  const right = parseGroups(halves[1]);
  return left >= 0 && right >= 0 && left + right < 8;
}

function isValidIceHost(host: string): boolean {
  if (!host || host.startsWith('.') || host.endsWith('.') || host.includes('..')) {
    return false;
  }
  if (host.startsWith('[') && host.endsWith(']')) {
    return isValidIPv6Literal(host.slice(1, -1));
  }
  if (host.includes('[') || host.includes(']')) {
    return false;
  }
  for (const label of host.split('.')) {
    if (!label || !/^[A-Za-z0-9-]+$/.test(label)) {
      return false;
    }
  }
  return true;
}

function isValidIcePort(portStr: string): boolean {
  if (!/^[1-9]\d{0,4}$/.test(portStr)) return false;
  const port = Number(portStr);
  return Number.isInteger(port) && port >= 1 && port <= 65535;
}

export function validateIceServerUrl(
  raw: string,
  expectedKind?: 'stun' | 'turn'
): { ok: boolean; normalized: string; error?: string } {
  if (ASCII_CTL_RE.test(raw)) {
    return { ok: false, normalized: '', error: 'ICE URI contains forbidden control characters' };
  }
  const s = raw.trim();
  if (!s) return { ok: false, normalized: '', error: 'empty ICE URI' };
  if (s.includes('//')) {
    const rfc = /^stuns?:/i.test(s) ? 'RFC 7064 STUN' : 'RFC 7065 TURN';
    return { ok: false, normalized: '', error: `${rfc} URI must not contain "//"` };
  }
  const isStunScheme = /^stuns?:/i.test(s);
  const isTurnScheme = /^turns?:/i.test(s);
  if (expectedKind === 'stun' && !isStunScheme) {
    return { ok: false, normalized: '', error: `invalid STUN URI: ${s}` };
  }
  if (expectedKind === 'turn' && !isTurnScheme) {
    return { ok: false, normalized: '', error: `invalid TURN URI: ${s}` };
  }
  const m = isStunScheme
    ? RFC7064_STUN_URI_RE.exec(s)
    : isTurnScheme
      ? RFC7065_TURN_URI_RE.exec(s)
      : null;
  if (!m) {
    if (isStunScheme && s.includes('?')) {
      return { ok: false, normalized: '', error: `RFC 7064 STUN URI must not contain query parameters: ${s}` };
    }
    return { ok: false, normalized: '', error: `invalid STUN/TURN URI: ${s}` };
  }
  if (!isValidIceHost(m[2])) {
    return { ok: false, normalized: '', error: `invalid ICE host: ${m[2]}` };
  }
  if (m[3] && !isValidIcePort(m[3])) {
    return { ok: false, normalized: '', error: `invalid ICE port: ${m[3]}` };
  }
  return { ok: true, normalized: s.toLowerCase() };
}

export type IcePrefsValidationErrorKey =
  | 'settings.turnIncompleteCreds'
  | 'settings.turnCredsNeedUrl'
  | 'settings.relayNeedsTurn';

export interface IcePrefsValidationResult {
  ok: boolean;
  error?: string;
  errorKey?: IcePrefsValidationErrorKey;
}

/**
 * Strictly validates user-submitted ICE / TURN preferences Fail-Closed:
 * - Every STUN entry must be a valid RFC 7064 `stun:` / `stuns:` URI (no query params or empty trailing commas).
 * - A TURN URI must be a valid RFC 7065 `turn:` / `turns:` URI and MUST include both non-empty username
 *   and non-whitespace password; orphan credentials without a TURN URI are likewise rejected.
 * - `relayOnly` requires a valid TURN URI together with both username and password.
 */
export function validateIcePreferences(prefs: IcePreferences): IcePrefsValidationResult {
  const rawStun = prefs.customStun.trim();
  if (rawStun) {
    for (const item of rawStun.split(',')) {
      const check = validateIceServerUrl(item, 'stun');
      if (!check.ok) {
        return { ok: false, error: check.error || `Invalid STUN URI: ${item}` };
      }
    }
  }

  const rawTurn = prefs.turnUrl.trim();
  const rawUser = prefs.turnUser.trim();
  const hasPass = prefs.turnPass.trim().length > 0;

  if (rawTurn) {
    const check = validateIceServerUrl(rawTurn, 'turn');
    if (!check.ok) {
      return { ok: false, error: check.error || `Invalid TURN URI: ${rawTurn}` };
    }
    if (!rawUser || !hasPass) {
      return {
        ok: false,
        errorKey: 'settings.turnIncompleteCreds',
        error: 'TURN URI requires both username and password',
      };
    }
  } else if (rawUser || hasPass) {
    return {
      ok: false,
      errorKey: 'settings.turnCredsNeedUrl',
      error: 'TURN username/password requires a valid TURN URI',
    };
  }

  if (prefs.relayOnly && (!rawTurn || !rawUser || !hasPass)) {
    return {
      ok: false,
      errorKey: 'settings.relayNeedsTurn',
      error: 'A valid TURN URI, username, and password are required when TURN Relay Only mode is enabled',
    };
  }

  return { ok: true };
}

export function buildIceServers(prefs: IcePreferences): RTCIceServer[] {
  const servers: RTCIceServer[] = [];

  if (!prefs.relayOnly) {
    const stunList: string[] = [];
    if (prefs.customStun.trim()) {
      for (const part of prefs.customStun.split(',')) {
        const check = validateIceServerUrl(part, 'stun');
        if (check.ok) {
          stunList.push(check.normalized);
        }
      }
    }
    if (stunList.length === 0) {
      stunList.push(...DEFAULT_STUN_SERVERS);
    }
    servers.push({ urls: stunList });
  }

  if (prefs.turnUrl.trim() && prefs.turnUser.trim() && prefs.turnPass.trim()) {
    const check = validateIceServerUrl(prefs.turnUrl, 'turn');
    if (check.ok) {
      // P1-6 (G29): Only emit a TURN entry when BOTH username and credential are present;
      // browsers throw InvalidAccessError in new RTCPeerConnection() if TURN credentials are missing
      // (e.g. after reload when in-memory turnPass is intentionally cleared).
      servers.push({
        urls: check.normalized,
        username: prefs.turnUser.trim(),
        credential: prefs.turnPass,
      });
    }
  }
  return servers;
}

export function icePrefsEqual(a: IcePreferences, b: IcePreferences): boolean {
  return (
    a.customStun.trim() === b.customStun.trim() &&
    a.turnUrl.trim() === b.turnUrl.trim() &&
    a.turnUser.trim() === b.turnUser.trim() &&
    a.turnPass === b.turnPass &&
    a.relayOnly === b.relayOnly
  );
}

export function readPortalMetaConfig(doc: Document = document): PortalMetaConfig {
  const host = typeof location !== 'undefined' ? location.hostname : '';
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]';
  const fallback: PortalMetaConfig = {
    portalOrigin: '',
    portalDomain: '',
    sandboxOrigin: '',
    sandboxMode: isLoopback ? 'local' : 'wildcard',
    sandboxDomain: '',
    sandboxHost: '',
    restrictedSandbox: false,
    sameSiteMode: false,
    localDevMode: isLoopback,
    localPort: typeof location !== 'undefined' ? location.port : '',
    version: typeof __APP_VERSION__ !== 'undefined' ? __APP_VERSION__ : 'v8-dev',
  };

  const metaEl = doc.querySelector('meta[name="p2p-config"]');
  const raw = metaEl?.getAttribute('content');
  if (!raw) return fallback;
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (!isRecord(parsed)) return fallback;
    const rawMode = parsed.sandboxMode;
    const sandboxMode: 'local' | 'fixed' | 'wildcard' =
      rawMode === 'local' || rawMode === 'fixed' || rawMode === 'wildcard'
        ? rawMode
        : Boolean(parsed.localDevMode)
          ? 'local'
          : 'wildcard';
    const sameSiteMode = Boolean(parsed.sameSiteMode);
    const restrictedSandbox = Boolean(parsed.restrictedSandbox) || sameSiteMode || sandboxMode === 'fixed';
    return {
      portalOrigin: typeof parsed.portalOrigin === 'string' ? parsed.portalOrigin : fallback.portalOrigin,
      portalDomain: typeof parsed.portalDomain === 'string' ? parsed.portalDomain : fallback.portalDomain,
      sandboxOrigin: typeof parsed.sandboxOrigin === 'string' ? parsed.sandboxOrigin : fallback.sandboxOrigin,
      sandboxMode,
      sandboxDomain: typeof parsed.sandboxDomain === 'string' ? parsed.sandboxDomain : fallback.sandboxDomain,
      sandboxHost: typeof parsed.sandboxHost === 'string' ? parsed.sandboxHost : '',
      restrictedSandbox,
      sameSiteMode,
      localDevMode: Boolean(parsed.localDevMode),
      localPort: typeof parsed.localPort === 'string' ? parsed.localPort : fallback.localPort,
      version: typeof parsed.version === 'string' && parsed.version ? parsed.version : fallback.version,
    };
  } catch {
    return fallback;
  }
}

export function normalizeTargetSubpath(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed || !trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/\\')) {
    return '';
  }
  for (let i = 0; i < trimmed.length; i++) {
    const c = trimmed.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return '';
  }
  if (trimmed.includes('\\') || trimmed.includes('?') || trimmed.includes('#')) {
    return '';
  }
  try {
    const u = new URL(trimmed, 'https://sandbox.invalid');
    if (u.origin !== 'https://sandbox.invalid') return '';
    const clean = u.pathname.replace(/\/+$/, '');
    if (!clean || clean === '/' || clean === '/__p2p_gw__' || clean.startsWith('/__p2p_gw__/')) {
      return '';
    }
    return clean;
  } catch {
    return '';
  }
}

/**
 * Aligns the sandbox iframe's initial entry path with an Agent's configured `-target` subpath
 * (e.g. `-target https://host/openlist` -> `/openlist/`) so subpath-mounted SPAs, RFC 3986
 * relative links, and RFC 6265 subpath cookies match the upstream path space from first load.
 */
export function resolveInitialAppPath(requestedPath: string, targetSubpath?: string): string {
  let rawReq =
    typeof requestedPath === 'string' &&
    requestedPath.startsWith('/') &&
    !requestedPath.startsWith('//') &&
    !requestedPath.startsWith('/\\')
      ? requestedPath
      : '/';
  for (let i = 0; i < rawReq.length; i++) {
    const c = rawReq.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) {
      rawReq = '/';
      break;
    }
  }
  const sub = normalizeTargetSubpath(targetSubpath);
  if (!sub) return rawReq;

  let splitIdx = rawReq.length;
  const qIdx = rawReq.indexOf('?');
  const hIdx = rawReq.indexOf('#');
  if (qIdx >= 0 && qIdx < splitIdx) splitIdx = qIdx;
  if (hIdx >= 0 && hIdx < splitIdx) splitIdx = hIdx;
  const reqPath = rawReq.slice(0, splitIdx) || '/';
  const suffix = rawReq.slice(splitIdx);

  let canonPath: string;
  try {
    const u = new URL(reqPath, 'https://sandbox.invalid');
    if (u.origin !== 'https://sandbox.invalid') return `${sub}/`;
    canonPath = u.pathname;
  } catch {
    return `${sub}/`;
  }
  if (canonPath === sub || canonPath.startsWith(`${sub}/`)) {
    return `${canonPath}${suffix}`;
  }
  if (canonPath === '/') {
    return `${sub}/${suffix}`;
  }
  const rel = canonPath.startsWith('/') ? canonPath : `/${canonPath}`;
  return `${sub}${rel}${suffix}`;
}

export function parseRouteHash(rawHash: string): ParsedRouteHash {
  const stripped = rawHash.replace(/^#\/?/, '');
  if (!stripped) {
    return { nodeId: '', pinnedPk: '', capToken: '', initialPath: '/', hasExplicitPath: false };
  }

  const qIdx = stripped.indexOf('?');
  const nodePart = qIdx >= 0 ? stripped.slice(0, qIdx) : stripped;
  const queryPart = qIdx >= 0 ? stripped.slice(qIdx + 1) : '';

  let decodedNode = nodePart;
  try {
    decodedNode = decodeURIComponent(nodePart);
  } catch {
    // keep raw
  }
  const nodeId = normalizeNodeId(decodedNode) ?? '';

  let pinnedPk = '';
  let capToken = '';
  let initialPath = '/';
  let hasExplicitPath = false;

  if (queryPart) {
    for (const segment of queryPart.split('&')) {
      if (!segment) continue;
      const eq = segment.indexOf('=');
      const rawKey = eq >= 0 ? segment.slice(0, eq) : segment;
      const rawVal = eq >= 0 ? segment.slice(eq + 1) : '';
      let key = rawKey;
      let val = rawVal;
      try {
        key = decodeURIComponent(rawKey);
        val = decodeURIComponent(rawVal);
      } catch {
        // ignore malformed percent encoding
      }
      switch (key) {
        case 'pk':
          pinnedPk = val.trim();
          break;
        case 'cap':
          capToken = val.trim();
          break;
        case 'path':
          if (val.startsWith('/')) {
            initialPath = val;
            hasExplicitPath = true;
          }
          break;
      }
    }
  }

  return { nodeId, pinnedPk, capToken, initialPath, hasExplicitPath };
}

export function scrubSensitiveHashParams(rawHash: string): string {
  const qIdx = rawHash.indexOf('?');
  if (qIdx < 0) return rawHash;
  const prefix = rawHash.slice(0, qIdx);
  const query = rawHash.slice(qIdx + 1);
  const kept: string[] = [];
  for (const seg of query.split('&')) {
    if (!seg) continue;
    const eq = seg.indexOf('=');
    const rawKey = eq >= 0 ? seg.slice(0, eq) : seg;
    let key = rawKey;
    try {
      key = decodeURIComponent(rawKey);
    } catch {
      // keep raw
    }
    if (/^(?:cap|token|secret|password)$/i.test(key)) continue;
    kept.push(seg);
  }
  return kept.length > 0 ? `${prefix}?${kept.join('&')}` : prefix;
}

export function sanitizeHashForLog(rawHash: string): string {
  const qIdx = rawHash.indexOf('?');
  if (qIdx < 0) return rawHash;
  const prefix = rawHash.slice(0, qIdx);
  const query = rawHash.slice(qIdx + 1);
  const out = query.split('&').map((seg) => {
    const eq = seg.indexOf('=');
    if (eq < 0) return seg;
    const rawKey = seg.slice(0, eq);
    let key = rawKey;
    try {
      key = decodeURIComponent(rawKey);
    } catch {
      // keep raw
    }
    if (/^(?:cap|token|secret|password)$/i.test(key)) {
      return `${rawKey}=[REDACTED]`;
    }
    return seg;
  });
  return `${prefix}?${out.join('&')}`;
}

export function loadIcePreferences(): IcePreferences {
  const def: IcePreferences = {
    customStun: '',
    turnUrl: '',
    turnUser: '',
    turnPass: '',
    relayOnly: false,
  };
  try {
    const raw = localStorage.getItem(ICE_PREFS_STORAGE_KEY);
    if (!raw) return def;
    const parsed = JSON.parse(raw) as unknown;
    if (!isRecord(parsed)) return def;
    return {
      customStun: typeof parsed.customStun === 'string' ? parsed.customStun : '',
      turnUrl: typeof parsed.turnUrl === 'string' ? parsed.turnUrl : '',
      turnUser: typeof parsed.turnUser === 'string' ? parsed.turnUser : '',
      turnPass: '',
      relayOnly: Boolean(parsed.relayOnly),
    };
  } catch {
    return def;
  }
}

export function saveIcePreferences(prefs: IcePreferences): void {
  try {
    localStorage.setItem(
      ICE_PREFS_STORAGE_KEY,
      JSON.stringify({
        customStun: prefs.customStun.trim(),
        turnUrl: prefs.turnUrl.trim(),
        turnUser: prefs.turnUser.trim(),
        relayOnly: Boolean(prefs.relayOnly),
      })
    );
  } catch {
    // ignore storage quota errors
  }
}

export function loadSavedLang(): 'zh' | 'en' {
  try {
    const saved = localStorage.getItem(LANG_STORAGE_KEY);
    if (saved === 'zh' || saved === 'en') return saved;
  } catch {
    // ignore
  }
  const nav = typeof navigator !== 'undefined' ? navigator.language.toLowerCase() : 'en';
  return nav.startsWith('zh') ? 'zh' : 'en';
}

export function saveLang(lang: 'zh' | 'en'): void {
  try {
    localStorage.setItem(LANG_STORAGE_KEY, lang);
  } catch {
    // ignore
  }
}

/**
 * Capability share-link guests do not hold the Owner password and their `cap=` token is wiped from
 * RAM after authentication; offering a reload button would trap them behind the Owner auth modal.
 */
export function canSwitchToCoiFromBanner(role: string | undefined, isCap: boolean): boolean {
  return !isCap && role !== 'capability';
}
