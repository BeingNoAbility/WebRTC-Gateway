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

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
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

function hasCookieControlOrSemicolon(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c === 0x7f || c === 0x3b) return true;
  }
  return false;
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
    if (
      typeof v.path !== 'string' ||
      !v.path.startsWith('/') ||
      hasCookieControlOrSemicolon(v.path) ||
      ipcTextEncoder.encode(v.path).byteLength > 1024
    ) {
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
