/**
 * Strictly Typed IPC Schemas (zero `any`)
 * Shared across Portal, Hidden Bridge iframe, Service Worker, and compatibility patch.
 * Uses native Transferable ReadableStreams over MessagePort for HTTP bodies (zero manual IPC credit loops).
 */

import type { HeaderField } from '../protocol/tlv';

export interface CookieDelta {
  op: 'set' | 'del';
  name: string;
  value?: string;
  path: string;
  expires?: number; // unix ms (0 or omitted = session cookie)
  secure?: boolean;
  /** Value-less HttpOnly guard (value MUST be empty/omitted; never exposed in document.cookie). */
  httpOnly?: boolean;
}

export interface ClientCookieMutation {
  op: 'set' | 'del';
  name: string;
  value?: string;
  path?: string;
  expires?: number; // unix ms (0 or omitted = session cookie)
  secure?: boolean;
}

export interface BackendMeta {
  nodeId: string;
  backendOrigin: string;
  targetSubpath?: string;
  sameSiteMode: boolean;
  cookieSecureContext?: boolean;
  portalCrossOriginIsolated?: boolean;
  pinnedPk?: string;
  initialCookies?: CookieDelta[];
}

// SW -> Portal over bridgePort (with per-request MessagePort in ports[0], plus optional transferred bodyStream)
export interface TunnelFetchRequestMsg {
  type: 'TUNNEL_FETCH_REQUEST';
  reqId: string;
  tabId: string;
  method: string;
  target: string;
  headers: HeaderField[];
  hasBody: boolean;
  bodyStream?: ReadableStream<Uint8Array>;
  /** True when the browser cannot transfer ReadableStreams (e.g. Safari 17–26.x) and uploads via reqPort chunks. */
  chunkedBody?: boolean;
  fetchCtx?: number;
  cookieMutations?: ClientCookieMutation[];
}

// SW -> Portal over bridgePort (with per-WS MessagePort in ports[0])
export interface TunnelWsOpenMsg {
  type: 'TUNNEL_WS_OPEN';
  wsId: string;
  tabId: string;
  target: string;
  protocols: string[];
  fetchCtx?: number;
  cookieMutations?: ClientCookieMutation[];
}

// Portal -> SW over per-request MessagePort
export type RequestPortDownMsg =
  | { type: 'REQ_ACK'; reqId: string }
  | { type: 'REQ_PULL' }
  | {
      type: 'RESP_START';
      status: number;
      respFlags?: number;
      headers: HeaderField[];
      cookieDeltas?: CookieDelta[];
      hasBody: boolean;
      bodyStream?: ReadableStream<Uint8Array>;
      /** True when response body streams as transferred ArrayBuffer chunks over reqPort (Safari 17–26.x fallback). */
      chunkedBody?: boolean;
    }
  | { type: 'RESP_CHUNK'; data: ArrayBuffer }
  | { type: 'RESP_DONE' }
  | { type: 'RESP_ERROR'; status: number; message: string; transient?: boolean };

// SW -> Portal over per-request MessagePort
export type RequestPortUpMsg =
  | { type: 'RESP_CANCEL' }
  | { type: 'RESP_PULL'; bytes: number; chunks?: number }
  | { type: 'REQ_CHUNK'; data: ArrayBuffer }
  | { type: 'REQ_END' }
  | { type: 'REQ_ERROR'; message: string };

let cachedTransferableStreamSupport: boolean | null = null;

/**
 * Probes whether this browser supports transferring ReadableStream over MessagePort
 * (Chromium, Firefox, and Safari 27+ return true; Safari 17–26.x throws DataCloneError -> false).
 */
export function supportsTransferableReadableStream(): boolean {
  if (cachedTransferableStreamSupport !== null) {
    return cachedTransferableStreamSupport;
  }
  if (typeof ReadableStream !== 'function' || typeof MessageChannel !== 'function') {
    cachedTransferableStreamSupport = false;
    return false;
  }
  let ch: MessageChannel | null = null;
  try {
    ch = new MessageChannel();
    const rs = new ReadableStream<Uint8Array>();
    ch.port1.postMessage(rs, [rs as unknown as Transferable]);
    cachedTransferableStreamSupport = true;
  } catch {
    cachedTransferableStreamSupport = false;
  } finally {
    try {
      ch?.port1.close();
    } catch {
      // ignore
    }
    try {
      ch?.port2.close();
    } catch {
      // ignore
    }
  }
  return cachedTransferableStreamSupport;
}

/**
 * Overrides cached ReadableStream transfer support detection (for deterministic fallback unit tests
 * or runtime downgrade if cross-context transfer throws DataCloneError).
 */
export function setTransferableReadableStreamSupport(val: boolean | null): void {
  cachedTransferableStreamSupport = val;
}

// WebSocket MessagePort messages (App/Worker <-> Portal)
export type WsPortToPortalMsg =
  | { type: 'WS_SEND'; opcode: 1 | 2; data: ArrayBuffer | string }
  | { type: 'WS_CLOSE'; code: number; reason: string };

export type WsPortFromPortalMsg =
  | { type: 'WS_OPEN'; protocol: string; cookieDeltas?: CookieDelta[] }
  | { type: 'WS_MSG'; opcode: 1 | 2; data: ArrayBuffer | string }
  | { type: 'WS_ACK'; bytes: number }
  | { type: 'WS_CLOSE'; code: number; reason: string; wasClean?: boolean }
  | { type: 'WS_ERROR'; message: string };

// Ephemeral Bridge iframe -> Service Worker
export type BridgeToSwMessage = {
  type: 'SW_ATTACH_PORT';
  tabId: string;
  portalOrigin: string;
  meta: BackendMeta;
};

// Service Worker -> Ephemeral Bridge iframe (over ackPort)
export type SwToBridgeMessage = {
  type: 'SW_ATTACH_ACK';
  ok: boolean;
};

// Runtime Patch (App/Worker) -> Service Worker
export type PatchToSwMessage =
  | {
      type: 'SW_WS_OPEN';
      target: string;
      protocols?: string[];
      mutations?: ClientCookieMutation[];
      seq?: number;
    }
  | { type: 'P2P_SW_KEEPALIVE' }
  | { type: 'P2P_EXPECT_NAV' }
  | { type: 'P2P_NAV_SETTLED' }
  | { type: 'SW_PREPARE_DOWNLOAD'; target: string; filename?: string }
  | { type: 'SW_EXPECT_CHILD_NAV'; target: string; method?: string; sameFrame?: boolean }
  | { type: 'SW_REGISTER_BLOB_WORKER'; blobUrl: string }
  | { type: 'SW_REGISTER_MODULE_WORKER'; target: string }
  | { type: 'SW_COOKIE_MUTATE'; seq?: number; mutations: ClientCookieMutation[] };

// Runtime Patch (App iframe) -> Portal window (window.parent / window.top)
export type PatchToPortalMessage =
  | { type: 'P2P_SW_EVICTED'; path?: string }
  | { type: 'P2P_ROUTE_SYNC'; path: string }
  | { type: 'P2P_TITLE_SYNC'; title: string };

// Service Worker -> Portal (over bridgePort)
export type SwToPortalMessage =
  | { type: 'BRIDGE_PING'; pingId: string }
  | { type: 'PORTAL_PONG'; pingId: string }
  | { type: 'BRIDGE_ENTER_NONCE_ACK'; nonce: string }
  | {
      type: 'BRIDGE_UNCONTROLLED_NAV_RESULT';
      probeId: string;
      uncontrolled: boolean;
      recoveryPath?: string;
    }
  | { type: 'BRIDGE_CLIENT_COOKIE_DELTAS'; deltas: CookieDelta[] }
  | { type: 'PORTAL_DOWNLOAD_STARTED'; filename?: string }
  | { type: 'PORTAL_COI_REQUIRED' }
  | TunnelFetchRequestMsg
  | TunnelWsOpenMsg
  | { type: 'TUNNEL_WS_ABORT'; wsId: string };

// Portal -> Service Worker (over bridgePort)
export type PortalToSwMessage =
  | { type: 'BRIDGE_META_UPDATE'; meta: BackendMeta; replaceCookies?: boolean }
  | { type: 'PORTAL_PING'; pingId: string }
  | { type: 'BRIDGE_PONG'; pingId: string }
  | { type: 'BRIDGE_CHECK_UNCONTROLLED_NAV'; probeId: string }
  | { type: 'BRIDGE_REGISTER_ENTER_NONCE'; nonce: string; nextPath: string }
  | { type: 'BRIDGE_WS_CLOSED'; wsId: string }
  | { type: 'BRIDGE_COOKIE_DELTAS'; deltas: CookieDelta[] }
  | { type: 'BRIDGE_TAB_CLOSE' };

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function isReadableStreamLike(v: unknown): v is ReadableStream<Uint8Array> {
  if (typeof ReadableStream === 'function' && v instanceof ReadableStream) {
    return true;
  }
  return isRecord(v) && typeof v.getReader === 'function' && typeof v.cancel === 'function';
}

export function parseTunnelFetchRequestMsg(v: unknown): TunnelFetchRequestMsg | null {
  if (!isRecord(v) || v.type !== 'TUNNEL_FETCH_REQUEST' || typeof v.target !== 'string') return null;
  const headers: HeaderField[] = [];
  if (Array.isArray(v.headers)) {
    for (const item of v.headers) {
      if (isRecord(item) && typeof item.name === 'string' && typeof item.value === 'string') {
        headers.push({ name: item.name, value: item.value });
      }
    }
  }
  const msg: TunnelFetchRequestMsg = {
    type: 'TUNNEL_FETCH_REQUEST',
    reqId: typeof v.reqId === 'string' ? v.reqId : '',
    tabId: typeof v.tabId === 'string' ? v.tabId : '',
    method: typeof v.method === 'string' ? v.method : '',
    target: v.target,
    headers,
    hasBody: v.hasBody === true,
  };
  if (isReadableStreamLike(v.bodyStream)) {
    msg.bodyStream = v.bodyStream;
  }
  if (v.chunkedBody === true) {
    msg.chunkedBody = true;
  }
  if (typeof v.fetchCtx === 'number') {
    msg.fetchCtx = v.fetchCtx;
  }
  if (Array.isArray(v.cookieMutations)) {
    msg.cookieMutations = v.cookieMutations.filter(isClientCookieMutation);
  }
  return msg;
}

export function parseTunnelWsOpenMsg(v: unknown): TunnelWsOpenMsg | null {
  if (!isRecord(v) || v.type !== 'TUNNEL_WS_OPEN' || typeof v.target !== 'string') return null;
  const protocols = Array.isArray(v.protocols)
    ? v.protocols.filter((p): p is string => typeof p === 'string')
    : [];
  const msg: TunnelWsOpenMsg = {
    type: 'TUNNEL_WS_OPEN',
    wsId: typeof v.wsId === 'string' ? v.wsId : '',
    tabId: typeof v.tabId === 'string' ? v.tabId : '',
    target: v.target,
    protocols,
  };
  if (typeof v.fetchCtx === 'number') {
    msg.fetchCtx = v.fetchCtx;
  }
  if (Array.isArray(v.cookieMutations)) {
    msg.cookieMutations = v.cookieMutations.filter(isClientCookieMutation);
  }
  return msg;
}

export function isCookieDelta(v: unknown): v is CookieDelta {
  return (
    isRecord(v) &&
    (v.op === 'set' || v.op === 'del') &&
    typeof v.name === 'string' &&
    v.name.length > 0 &&
    typeof v.path === 'string' &&
    (v.value === undefined || typeof v.value === 'string') &&
    (v.expires === undefined || typeof v.expires === 'number') &&
    (v.secure === undefined || typeof v.secure === 'boolean') &&
    (v.httpOnly === undefined || typeof v.httpOnly === 'boolean') &&
    (v.httpOnly !== true || v.value === undefined || v.value === '')
  );
}

const ipcTextEncoder = new TextEncoder();
const IPC_COOKIE_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
export const MAX_CLIENT_COOKIE_PATH_BYTES = 1024;

export function hasAsciiControlChar(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c === 0x7f) return true;
  }
  return false;
}

export function hasCookieControlOrSemicolon(s: string): boolean {
  return hasAsciiControlChar(s) || s.includes(';');
}

export function isValidClientCookiePath(path: string): boolean {
  return (
    path.startsWith('/') &&
    !hasCookieControlOrSemicolon(path) &&
    ipcTextEncoder.encode(path).byteLength <= MAX_CLIENT_COOKIE_PATH_BYTES
  );
}

export function isClientCookieMutation(v: unknown): v is ClientCookieMutation {
  if (!isRecord(v)) return false;
  if (v.op !== 'set' && v.op !== 'del') return false;
  if (
    typeof v.name !== 'string' ||
    v.name.length === 0 ||
    v.name.length > 255 ||
    !IPC_COOKIE_NAME_RE.test(v.name)
  ) {
    return false;
  }
  if (v.value !== undefined) {
    if (typeof v.value !== 'string' || hasCookieControlOrSemicolon(v.value)) return false;
    if (ipcTextEncoder.encode(v.value).byteLength > 4096) return false;
  }
  if (v.path !== undefined) {
    if (typeof v.path !== 'string' || !isValidClientCookiePath(v.path)) {
      return false;
    }
  }
  if (v.expires !== undefined) {
    if (
      typeof v.expires !== 'number' ||
      !Number.isFinite(v.expires) ||
      v.expires < 0 ||
      v.expires > Number.MAX_SAFE_INTEGER
    ) {
      return false;
    }
  }
  if (v.secure !== undefined && typeof v.secure !== 'boolean') return false;
  return true;
}

export function isBackendMeta(v: unknown): v is BackendMeta {
  return (
    isRecord(v) &&
    typeof v.nodeId === 'string' &&
    typeof v.backendOrigin === 'string' &&
    typeof v.sameSiteMode === 'boolean'
  );
}
