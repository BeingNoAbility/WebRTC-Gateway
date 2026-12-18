/**
 * Portal TunnelBridge (Untrusted Sandbox Boundary — P2PMux V8 + Transferable Streams)
 * - Bridges Service Worker `bridgePort` <-> P2PMux V8 (`PoolMux` 12 ordered lanes carrying both HTTP & WS).
 * - Uses native Transferable ReadableStreams over MessagePort for HTTP request & response bodies
 *   (zero manual IPC chunk/credit loops).
 * - Strips forbidden/spoofed headers, enforces concurrency caps (256 HTTP / 64 WS), sends `REQ_ACK`
 *   immediately after `openHTTPStream` puts `HEADERS` on the wire, and pushes WS `cookieDeltas`
 *   back to SW over the trusted `bridgePort`.
 */

import { ErrorCode, MAX_WS_MESSAGE_BYTES } from '../../protocol/frame';
import type { PoolMux, PoolStream, WSStream } from '../../protocol/mux';
import {
  CookieOp,
  FETCH_CTX_VALID_MASK,
  MAX_HEADER_COUNT,
  MAX_REQUEST_COOKIE_MUTATIONS,
  StreamKind,
  decodeResponseHeaders,
  encodeRequestHeaders,
  type CookieTLVEntry,
  type HeaderField,
} from '../../protocol/tlv';
import { buildAcceptLanguageHeader, buildUserAgentHeader } from '../../shared/accept_language';
import { GATEWAY_INTERNAL_HEADERS } from '../../shared/http_headers';
import {
  isClientCookieMutation,
  isCookieDelta,
  isRecord,
  parseTunnelFetchRequestMsg,
  parseTunnelWsOpenMsg,
  type BackendMeta,
  type CookieDelta,
  type RequestPortUpMsg,
  type TunnelFetchRequestMsg,
  type TunnelWsOpenMsg,
  type WsPortToPortalMsg,
} from '../../shared/ipc';
import {
  ChunkedPortUploadWriter,
  pipePoolStreamToPort,
  startTransferredUploadPump,
  type UploadPumpHandle,
} from '../../shared/port_stream';

const MAX_CONCURRENT_REQ_PORTS = 256;
const MAX_CONCURRENT_WS_STREAMS = 64;
const MAX_PENDING_WS_WRITE_BYTES = MAX_WS_MESSAGE_BYTES; // 16 MiB strict per-WS outbound buffer cap
const WS_CLOSE_ACK_TIMEOUT_MS = 2_000;
const MAX_ROUTE_SYNC_LEN = 4096;
// RFC 6455 §4.1 / RFC 9110 §5.6.2 token characters for Sec-WebSocket-Protocol entries.
const WS_SUBPROTOCOL_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const FORBIDDEN_SANDBOX_REQ_HEADERS = new Set([
  'host',
  'cookie',
  'x-client-cookie',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'upgrade',
  'te',
  'trailer',
  'proxy-authorization',
  'proxy-authenticate',
  'x-forwarded-for',
  'x-forwarded-host',
  'x-forwarded-proto',
  'x-forwarded-port',
  'x-forwarded-prefix',
  'x-original-host',
  'x-host',
  'x-forwarded-ssl',
  'front-end-https',
  'x-client-ip',
  'x-real-ip',
  'cf-connecting-ip',
  'true-client-ip',
  'x-original-url',
  'x-rewrite-url',
  'forwarded',
  GATEWAY_INTERNAL_HEADERS.DEST_HOST,
  GATEWAY_INTERNAL_HEADERS.DEST_SCHEME,
  GATEWAY_INTERNAL_HEADERS.UPLOAD_ID,
  GATEWAY_INTERNAL_HEADERS.BODY_LENGTH,
]);

const textEncoder = new TextEncoder();

export interface TunnelBridgeCallbacks {
  onRouteSync?: (path: string) => void;
  onTitleSync?: (title: string) => void;
  onCookieDeltas?: (deltas: CookieDelta[]) => void;
  onSwEvicted?: (path?: string) => void;
  onRootDownloadStarted?: (filename: string) => void;
  onCoiRequired?: () => void;
  onLog?: (line: string) => void;
}

export function sanitizeSandboxHeaders(raw: unknown): HeaderField[] {
  if (!Array.isArray(raw)) return [];
  const out: HeaderField[] = [];
  for (const item of raw) {
    if (!isRecord(item) || typeof item.name !== 'string' || typeof item.value !== 'string') continue;
    const name = item.name.trim().toLowerCase();
    if (!name || FORBIDDEN_SANDBOX_REQ_HEADERS.has(name)) continue;
    out.push({ name, value: item.value });
    // Cap at MAX_HEADER_COUNT + 1 so memory stays bounded while encodeRequestHeaders()
    // still detects the overflow and fails closed with HTTP 400 instead of silently truncating.
    if (out.length > MAX_HEADER_COUNT) break;
  }
  return out;
}

function toCookieTLVEntries(raw: unknown): CookieTLVEntry[] {
  if (!Array.isArray(raw)) return [];
  const out: CookieTLVEntry[] = [];
  for (const item of raw) {
    if (!isClientCookieMutation(item)) continue;
    const rawExp =
      typeof item.expires === 'number' && Number.isFinite(item.expires) && item.expires >= 0
        ? Math.min(Math.trunc(item.expires), Number.MAX_SAFE_INTEGER)
        : 0;
    const entry: CookieTLVEntry = {
      op: item.op === 'del' ? CookieOp.DEL : CookieOp.SET,
      name: item.name,
      value: item.value ?? '',
      path: item.path ?? '/',
      expiresMs: rawExp,
    };
    if (item.secure) entry.secure = true;
    out.push(entry);
    if (out.length >= MAX_REQUEST_COOKIE_MUTATIONS) break;
  }
  return out;
}

function fromCookieTLVEntries(entries: CookieTLVEntry[] | undefined): CookieDelta[] {
  if (!entries || entries.length === 0) return [];
  return entries.map((e) => {
    const out: CookieDelta = {
      op: e.op === CookieOp.DEL ? 'del' : 'set',
      name: e.name,
      path: e.path || '/',
    };
    if (e.httpOnly) {
      out.httpOnly = true;
    } else if (out.op === 'set') {
      out.value = e.value;
    }
    if (e.expiresMs > 0) {
      out.expires = e.expiresMs;
    }
    if (e.secure) {
      out.secure = true;
    }
    return out;
  });
}

function sanitizeClientWSCloseCode(code: unknown): number {
  if (typeof code === 'number' && Number.isInteger(code)) {
    if (code === 1000 || code === 1001 || code === 1005 || (code >= 3000 && code <= 4999)) {
      return code;
    }
  }
  return 1000;
}

export class TunnelBridge {
  private mux: PoolMux | null = null;
  private sandboxOrigin = '';
  private meta: BackendMeta | null = null;
  private appFrame: HTMLIFrameElement | null = null;
  private bridgePort: MessagePort | null = null;
  private activePorts = new Set<MessagePort>();
  private wsKeySeq = 0;
  private activeWSStreams = new Map<number, () => void>();
  private wsAliasToKey = new Map<string, number>();
  private enterNonceWaiters = new Map<string, { resolve: () => void; reject: (err: Error) => void; timer: ReturnType<typeof setTimeout> }>();
  private swPingSeq = 0;
  private swPingWaiters = new Map<string, { resolve: (alive: boolean) => void; timer: ReturnType<typeof setTimeout> }>();
  private uncontrolledNavSeq = 0;
  private uncontrolledNavWaiters = new Map<
    string,
    { resolve: (res: { uncontrolled: boolean; recoveryPath?: string }) => void; timer: ReturnType<typeof setTimeout> }
  >();
  private readonly boundWindowMsg: (ev: MessageEvent) => void;

  constructor(private readonly callbacks: TunnelBridgeCallbacks = {}) {
    this.boundWindowMsg = (ev: MessageEvent) => this.handleWindowMessage(ev);
  }

  attachWindowListener(): void {
    window.addEventListener('message', this.boundWindowMsg);
  }

  detachWindowListener(): void {
    window.removeEventListener('message', this.boundWindowMsg);
  }

  setContext(
    mux: PoolMux,
    sandboxOrigin: string,
    meta: BackendMeta,
    appFrame: HTMLIFrameElement | null,
    replaceCookies = false
  ): void {
    this.mux = mux;
    this.sandboxOrigin = sandboxOrigin;
    this.meta = meta;
    this.appFrame = appFrame;
    if (this.bridgePort) {
      try {
        this.bridgePort.postMessage({ type: 'BRIDGE_META_UPDATE', meta, replaceCookies });
      } catch {
        // ignore
      }
    }
  }

  setAppFrame(appFrame: HTMLIFrameElement | null): void {
    this.appFrame = appFrame;
  }

  pingSw(timeoutMs = 3_000): Promise<boolean> {
    if (!this.bridgePort) return Promise.resolve(false);
    const pingId = `sp_${++this.swPingSeq}`;
    return new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => {
        this.swPingWaiters.delete(pingId);
        resolve(false);
      }, timeoutMs);
      this.swPingWaiters.set(pingId, { resolve, timer });
      try {
        this.bridgePort!.postMessage({ type: 'PORTAL_PING', pingId });
      } catch {
        clearTimeout(timer);
        this.swPingWaiters.delete(pingId);
        resolve(false);
      }
    });
  }

  checkUncontrolledRootNav(
    timeoutMs = 1_500
  ): Promise<{ uncontrolled: boolean; recoveryPath?: string }> {
    if (!this.bridgePort) return Promise.resolve({ uncontrolled: false });
    const probeId = `un_${++this.uncontrolledNavSeq}`;
    return new Promise<{ uncontrolled: boolean; recoveryPath?: string }>((resolve) => {
      const timer = setTimeout(() => {
        this.uncontrolledNavWaiters.delete(probeId);
        resolve({ uncontrolled: false });
      }, timeoutMs);
      this.uncontrolledNavWaiters.set(probeId, { resolve, timer });
      try {
        this.bridgePort!.postMessage({ type: 'BRIDGE_CHECK_UNCONTROLLED_NAV', probeId });
      } catch {
        clearTimeout(timer);
        this.uncontrolledNavWaiters.delete(probeId);
        resolve({ uncontrolled: false });
      }
    });
  }

  registerEnterNonce(nonce: string, nextPath: string, timeoutMs = 4_000): Promise<void> {
    if (!this.bridgePort) {
      return Promise.reject(new Error('bridgePort not attached'));
    }
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.enterNonceWaiters.delete(nonce);
        reject(new Error('Timed out waiting for SW enterNonce registration ACK'));
      }, timeoutMs);
      this.enterNonceWaiters.set(nonce, { resolve, reject, timer });
      try {
        this.bridgePort!.postMessage({
          type: 'BRIDGE_REGISTER_ENTER_NONCE',
          nonce,
          nextPath,
        });
      } catch (err) {
        clearTimeout(timer);
        this.enterNonceWaiters.delete(nonce);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  attachBridgePort(port: MessagePort): void {
    if (this.bridgePort && this.bridgePort !== port) {
      this.bridgePort.onmessage = null;
      try {
        this.bridgePort.close();
      } catch {
        // ignore
      }
      for (const w of this.uncontrolledNavWaiters.values()) {
        clearTimeout(w.timer);
        w.resolve({ uncontrolled: false });
      }
      this.uncontrolledNavWaiters.clear();
    }
    this.bridgePort = port;
    port.onmessage = (ev: MessageEvent) => {
      const data = ev.data;
      if (!isRecord(data) || typeof data.type !== 'string') return;

      switch (data.type) {
        case 'BRIDGE_PING':
          if (typeof data.pingId === 'string') {
            try {
              port.postMessage({ type: 'BRIDGE_PONG', pingId: data.pingId });
            } catch {
              // ignore
            }
          }
          break;

        case 'PORTAL_PONG':
          if (typeof data.pingId === 'string') {
            const w = this.swPingWaiters.get(data.pingId);
            if (w) {
              this.swPingWaiters.delete(data.pingId);
              clearTimeout(w.timer);
              w.resolve(true);
            }
          }
          break;

        case 'BRIDGE_ENTER_NONCE_ACK':
          if (typeof data.nonce === 'string') {
            const w = this.enterNonceWaiters.get(data.nonce);
            if (w) {
              this.enterNonceWaiters.delete(data.nonce);
              clearTimeout(w.timer);
              w.resolve();
            }
          }
          break;

        case 'BRIDGE_UNCONTROLLED_NAV_RESULT':
          if (typeof data.probeId === 'string') {
            const w = this.uncontrolledNavWaiters.get(data.probeId);
            if (w) {
              this.uncontrolledNavWaiters.delete(data.probeId);
              clearTimeout(w.timer);
              let recoveryPath: string | undefined;
              if (
                typeof data.recoveryPath === 'string' &&
                data.recoveryPath.startsWith('/') &&
                !data.recoveryPath.startsWith('//') &&
                data.recoveryPath.length <= MAX_ROUTE_SYNC_LEN &&
                !/[\x00-\x1f\x7f\\]/.test(data.recoveryPath)
              ) {
                recoveryPath = data.recoveryPath;
              }
              w.resolve(
                data.uncontrolled === true
                  ? recoveryPath
                    ? { uncontrolled: true, recoveryPath }
                    : { uncontrolled: true }
                  : { uncontrolled: false }
              );
            }
          }
          break;

        case 'BRIDGE_CLIENT_COOKIE_DELTAS':
          if (Array.isArray(data.deltas)) {
            const valid = data.deltas.filter(isCookieDelta);
            if (valid.length > 0) {
              this.callbacks.onCookieDeltas?.(valid);
            }
          }
          break;

        case 'PORTAL_DOWNLOAD_STARTED': {
          const fname =
            typeof data.filename === 'string'
              ? data.filename.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 180)
              : '';
          this.callbacks.onRootDownloadStarted?.(fname);
          break;
        }

        case 'PORTAL_COI_REQUIRED':
          this.callbacks.onCoiRequired?.();
          break;

        case 'TUNNEL_FETCH_REQUEST': {
          const reqPort = ev.ports?.[0];
          const fetchMsg = reqPort ? parseTunnelFetchRequestMsg(data) : null;
          if (!reqPort || !fetchMsg) {
            const rawBody = data.bodyStream;
            if (
              rawBody &&
              typeof rawBody === 'object' &&
              typeof (rawBody as { cancel?: unknown }).cancel === 'function'
            ) {
              try {
                void Promise.resolve((rawBody as ReadableStream).cancel()).catch(() => {});
              } catch {
                // ignore
              }
            }
            if (reqPort) {
              this.failReqPort(reqPort, 400, 'Malformed tunnel fetch request');
            }
            return;
          }
          void this.handleFetchRequest(fetchMsg, reqPort);
          break;
        }

        case 'TUNNEL_WS_OPEN': {
          const wsPort = ev.ports?.[0];
          if (!wsPort) return;
          const wsMsg = parseTunnelWsOpenMsg(data);
          if (!wsMsg) {
            this.rejectWsPort(wsPort, 'Malformed tunnel WebSocket request');
            return;
          }
          void this.handleWsOpen(wsMsg, wsPort);
          break;
        }

        case 'TUNNEL_WS_ABORT': {
          const wsId = typeof data.wsId === 'string' ? data.wsId : '';
          if (!wsId) break;
          const key = this.wsAliasToKey.get(wsId);
          if (key !== undefined) {
            this.wsAliasToKey.delete(wsId);
            const abortFn = this.activeWSStreams.get(key);
            if (abortFn) {
              this.activeWSStreams.delete(key);
              abortFn();
            }
          }
          break;
        }
      }
    };
    port.start?.();
  }

  handleWindowMessage(ev: MessageEvent): void {
    if (ev.isTrusted === false) return;
    if (!this.sandboxOrigin || ev.origin !== this.sandboxOrigin) return;
    const data = ev.data;
    if (!isRecord(data) || typeof data.type !== 'string') return;

    // P2P_SW_EVICTED may originate from a nested child iframe on the same sandboxOrigin;
    // it only triggers a safe Portal-side SW liveness check / recovery.
    // Only accept a recovery path override when posted directly by the root appFrame.
    if (data.type === 'P2P_SW_EVICTED') {
      let recoveryPath: string | undefined;
      if (
        this.appFrame &&
        ev.source === this.appFrame.contentWindow &&
        typeof data.path === 'string' &&
        data.path.startsWith('/') &&
        !data.path.startsWith('//') &&
        data.path.length <= MAX_ROUTE_SYNC_LEN &&
        !/[\r\n\0]/.test(data.path)
      ) {
        recoveryPath = data.path;
      }
      this.callbacks.onSwEvicted?.(recoveryPath);
      return;
    }

    if (!this.appFrame || ev.source !== this.appFrame.contentWindow) return;
    if (
      data.type === 'P2P_ROUTE_SYNC' &&
      typeof data.path === 'string' &&
      data.path.startsWith('/') &&
      data.path.length <= MAX_ROUTE_SYNC_LEN &&
      !/[\x00-\x1f\x7f]/.test(data.path)
    ) {
      this.callbacks.onRouteSync?.(data.path);
    } else if (data.type === 'P2P_TITLE_SYNC' && typeof data.title === 'string') {
      this.callbacks.onTitleSync?.(data.title.slice(0, 200));
    }
  }

  async handleFetchRequest(msg: TunnelFetchRequestMsg, reqPort: MessagePort): Promise<void> {
    if (!msg.hasBody && msg.bodyStream && typeof msg.bodyStream.cancel === 'function') {
      try {
        void Promise.resolve(msg.bodyStream.cancel()).catch(() => {});
      } catch {
        // ignore
      }
    }
    const reqBodyStream = msg.hasBody && msg.bodyStream ? msg.bodyStream : null;

    if (!this.mux || !this.meta) {
      void reqBodyStream?.cancel().catch(() => {});
      this.failReqPort(reqPort, 503, 'P2P tunnel is not connected', true);
      return;
    }
    if (this.activePorts.size >= MAX_CONCURRENT_REQ_PORTS) {
      void reqBodyStream?.cancel().catch(() => {});
      this.failReqPort(reqPort, 503, 'Too many concurrent tunnel requests', true);
      return;
    }
    if (typeof msg.target !== 'string' || !msg.target.startsWith('/')) {
      void reqBodyStream?.cancel().catch(() => {});
      this.failReqPort(reqPort, 400, 'Invalid request target');
      return;
    }

    const reqMethod = (msg.method || 'GET').toUpperCase();
    const fetchCtx =
      typeof msg.fetchCtx === 'number' && Number.isInteger(msg.fetchCtx)
        ? msg.fetchCtx & FETCH_CTX_VALID_MASK
        : 0;
    const cookieMutations = toCookieTLVEntries(msg.cookieMutations);
    let reqTLV: Uint8Array;
    try {
      reqTLV = encodeRequestHeaders({
        kind: StreamKind.HTTP,
        fetchCtx,
        method: reqMethod,
        target: msg.target,
        headers: sanitizeSandboxHeaders(msg.headers),
        cookieMutations,
      });
    } catch (err) {
      void reqBodyStream?.cancel().catch(() => {});
      const reason = err instanceof Error ? err.message : 'Invalid request headers';
      this.failReqPort(reqPort, 400, reason);
      return;
    }

    this.activePorts.add(reqPort);
    let portClosed = false;
    let activeStream: PoolStream | null = null;
    let transferredUpload: UploadPumpHandle | null = null;
    let chunkedUpload: ChunkedPortUploadWriter | null = null;
    let onRespPull: ((bytes: number, chunks: number) => void) | null = null;

    const closeBoth = (resetCode?: number, sendDone = false) => {
      if (portClosed) return;
      portClosed = true;
      onRespPull = null;
      if (transferredUpload) {
        transferredUpload.cancel();
        transferredUpload = null;
      } else if (reqBodyStream) {
        void reqBodyStream.cancel().catch(() => {});
      }
      if (chunkedUpload) {
        chunkedUpload.cancel();
        chunkedUpload = null;
      }
      if (sendDone) {
        try {
          reqPort.postMessage({ type: 'RESP_DONE' });
        } catch {
          // ignore
        }
      }
      this.closePort(reqPort);
      if (activeStream && !activeStream.isClosed) {
        activeStream.reset(resetCode ?? ErrorCode.CANCEL);
      }
    };

    const failUpload = (status: number, reason: string, resetCode: number) => {
      if (portClosed) return;
      this.callbacks.onLog?.(`[Bridge] HTTP upload failed (${status}): ${reason}`);
      const publicMsg = status === 400 ? reason : 'Gateway upload error';
      this.failReqPort(reqPort, status, publicMsg);
      closeBoth(resetCode);
    };

    const hasChunkedUpload = Boolean(msg.hasBody && !reqBodyStream && msg.chunkedBody);
    const hasBody = Boolean(msg.hasBody && (reqBodyStream || hasChunkedUpload));

    reqPort.onmessage = (ev: MessageEvent) => {
      if (portClosed) return;
      const up = ev.data as RequestPortUpMsg;
      if (!isRecord(up) || typeof up.type !== 'string') return;
      switch (up.type) {
        case 'RESP_CANCEL':
          closeBoth(ErrorCode.CANCEL);
          break;
        case 'RESP_PULL':
          if (typeof up.bytes === 'number' && up.bytes > 0 && onRespPull) {
            const chunks = typeof up.chunks === 'number' && up.chunks > 0 ? Math.trunc(up.chunks) : 1;
            onRespPull(Math.trunc(up.bytes), chunks);
          }
          break;
        case 'REQ_CHUNK':
          chunkedUpload?.pushChunk(up.data);
          break;
        case 'REQ_END':
          chunkedUpload?.finish();
          break;
        case 'REQ_ERROR':
          if (hasChunkedUpload) {
            const reason =
              typeof up.message === 'string' && up.message ? up.message : 'Upload stream error';
            failUpload(502, reason, ErrorCode.INTERNAL_ERROR);
          }
          break;
      }
    };
    reqPort.start?.();

    let stream: PoolStream;
    try {
      stream = await this.mux.openHTTPStream(reqTLV, hasBody);
    } catch (err) {
      if (!portClosed) {
        const raw = err instanceof Error ? err.message : 'Unable to open P2P HTTP stream';
        this.callbacks.onLog?.(`[Bridge] HTTP stream open failed: ${raw}`);
        this.failReqPort(reqPort, 503, 'Gateway tunnel unavailable', true);
        closeBoth();
      }
      return;
    }

    if (portClosed) {
      stream.reset(ErrorCode.CANCEL);
      return;
    }
    activeStream = stream;

    // Emit REQ_ACK strictly AFTER openHTTPStream put HEADERS (with cookieMutations) on the wire!
    try {
      reqPort.postMessage({ type: 'REQ_ACK', reqId: msg.reqId });
    } catch {
      closeBoth(ErrorCode.CANCEL);
      return;
    }

    if (hasChunkedUpload) {
      chunkedUpload = new ChunkedPortUploadWriter(stream, reqPort, () => portClosed, failUpload);
      if (!chunkedUpload.requestInitialChunk()) {
        closeBoth(ErrorCode.CANCEL);
        return;
      }
    } else if (hasBody && reqBodyStream) {
      transferredUpload = startTransferredUploadPump(reqBodyStream, stream, () => portClosed, failUpload);
    }

    // Await response headers on P2PMux V8 stream.
    let rawRespHeaders: Uint8Array;
    try {
      rawRespHeaders = await stream.waitResponseHeaders();
    } catch (err) {
      if (!portClosed) {
        const raw = err instanceof Error ? err.message : 'P2P stream reset before response headers';
        this.callbacks.onLog?.(`[Bridge] HTTP response headers failed: ${raw}`);
        this.failReqPort(reqPort, 502, 'Gateway stream error', true);
        closeBoth();
      }
      return;
    }

    if (portClosed) return;

    let resp;
    try {
      resp = decodeResponseHeaders(rawRespHeaders);
    } catch (err) {
      const raw = err instanceof Error ? err.message : 'Malformed response headers';
      this.callbacks.onLog?.(`[Bridge] Invalid upstream response headers: ${raw}`);
      this.failReqPort(reqPort, 502, 'Invalid upstream response headers');
      closeBoth(ErrorCode.PROTOCOL_ERROR);
      return;
    }

    const isNullBody =
      reqMethod === 'HEAD' ||
      resp.status === 204 ||
      resp.status === 205 ||
      resp.status === 304 ||
      (resp.status >= 100 && resp.status < 200);
    const hasRespBody = !isNullBody && stream.hasResponseBody;
    const cookieDeltas = fromCookieTLVEntries(resp.cookieDeltas);
    if (cookieDeltas.length > 0) {
      this.callbacks.onCookieDeltas?.(cookieDeltas);
    }

    if (!hasRespBody) {
      try {
        reqPort.postMessage({
          type: 'RESP_START',
          status: resp.status,
          respFlags: resp.respFlags ?? 0,
          headers: resp.headers,
          cookieDeltas,
          hasBody: false,
        });
      } catch {
        // ignore
      }
      // Unconditionally reset half-open upload stream on early 204/3xx/4xx responses!
      closeBoth(ErrorCode.CANCEL, false);
      return;
    }

    pipePoolStreamToPort(
      stream,
      reqPort,
      {
        status: resp.status,
        respFlags: resp.respFlags ?? 0,
        headers: resp.headers,
        cookieDeltas,
      },
      {
        isClosed: () => portClosed,
        closeBoth,
        failReqPort: (status, message) => this.failReqPort(reqPort, status, message),
        setOnRespPull: (fn) => {
          onRespPull = fn;
        },
        onLog: this.callbacks.onLog,
      }
    );
  }

  async handleWsOpen(msg: TunnelWsOpenMsg, wsPort: MessagePort): Promise<void> {
    if (!this.mux) {
      this.rejectWsPort(wsPort, 'P2P tunnel is not connected');
      return;
    }
    if (
      this.activeWSStreams.size >= MAX_CONCURRENT_WS_STREAMS ||
      this.activePorts.size >= MAX_CONCURRENT_REQ_PORTS
    ) {
      this.rejectWsPort(wsPort, 'Too many concurrent WebSocket connections');
      return;
    }
    if (typeof msg.target !== 'string' || !msg.target.startsWith('/')) {
      this.rejectWsPort(wsPort, 'Invalid WebSocket target');
      return;
    }

    const headers: HeaderField[] = [];
    const protocols: string[] = [];
    if (Array.isArray(msg.protocols)) {
      const seenProtos = new Set<string>();
      for (const rawProto of msg.protocols.slice(0, 16)) {
        if (typeof rawProto !== 'string' || !WS_SUBPROTOCOL_TOKEN_RE.test(rawProto) || seenProtos.has(rawProto)) {
          this.rejectWsPort(wsPort, 'Invalid or duplicate WebSocket subprotocol');
          return;
        }
        seenProtos.add(rawProto);
        protocols.push(rawProto);
      }
    }
    if (protocols.length > 0) {
      headers.push({ name: 'sec-websocket-protocol', value: protocols.join(', ') });
    }
    const acceptLang = buildAcceptLanguageHeader();
    if (acceptLang) {
      headers.push({ name: 'accept-language', value: acceptLang });
    }
    const userAgent = buildUserAgentHeader();
    if (userAgent) {
      headers.push({ name: 'user-agent', value: userAgent });
    }
    const cookieMutations = toCookieTLVEntries(msg.cookieMutations);
    const fetchCtx =
      typeof msg.fetchCtx === 'number' && Number.isInteger(msg.fetchCtx)
        ? msg.fetchCtx & FETCH_CTX_VALID_MASK
        : 0;

    let reqTLV: Uint8Array;
    try {
      reqTLV = encodeRequestHeaders({
        kind: StreamKind.WS,
        fetchCtx,
        method: 'GET',
        target: msg.target,
        headers,
        cookieMutations,
      });
    } catch (err) {
      this.rejectWsPort(wsPort, err instanceof Error ? err.message : 'Invalid WS headers');
      return;
    }

    this.activePorts.add(wsPort);
    const internalKey = ++this.wsKeySeq;
    let closed = false;
    let opened = false;
    let wsStream: WSStream | null = null;
    let pendingWsWriteBytes = 0;
    let queuedWsBytes = 0;
    let writeChain: Promise<void> = Promise.resolve();
    let closeAckTimer: ReturnType<typeof setTimeout> | null = null;
    const queuedWsMsgs: WsPortToPortalMsg[] = [];
    const wsId = typeof msg.wsId === 'string' && msg.wsId.length > 0 ? msg.wsId : '';

    const finishWs = (
      code: number,
      reason: string,
      notifyPort: boolean,
      resetStream: boolean,
      wasClean: boolean = code !== 1006
    ) => {
      if (closed) return;
      closed = true;
      if (closeAckTimer) {
        clearTimeout(closeAckTimer);
        closeAckTimer = null;
      }
      this.activeWSStreams.delete(internalKey);
      if (wsId) {
        if (this.wsAliasToKey.get(wsId) === internalKey) {
          this.wsAliasToKey.delete(wsId);
        }
        try {
          this.bridgePort?.postMessage({ type: 'BRIDGE_WS_CLOSED', wsId });
        } catch {
          // ignore
        }
      }
      if (notifyPort) {
        try {
          wsPort.postMessage({ type: 'WS_CLOSE', code, reason, wasClean });
        } catch {
          // ignore
        }
      }
      this.closePort(wsPort);
      if (resetStream && wsStream && !wsStream.isClosed) {
        wsStream.reset(ErrorCode.CANCEL);
      }
    };

    const estimateWsMsgBytes = (m: WsPortToPortalMsg): number => {
      if (m.type !== 'WS_SEND') return 0;
      if (m.opcode === 2) {
        return m.data instanceof ArrayBuffer ? m.data.byteLength : 0;
      }
      return typeof m.data === 'string' ? m.data.length * 3 : 0;
    };

    const dispatchWsPortMsg = (m: WsPortToPortalMsg, activeWS: WSStream) => {
      switch (m.type) {
        case 'WS_SEND': {
          const isBinary = m.opcode === 2;
          const rawBytes = isBinary
            ? m.data instanceof ArrayBuffer
              ? new Uint8Array(m.data)
              : new Uint8Array(0)
            : textEncoder.encode(typeof m.data === 'string' ? m.data : '');
          const ackLen = rawBytes.byteLength;
          if (ackLen > MAX_WS_MESSAGE_BYTES) {
            finishWs(1009, 'Outbound WebSocket frame exceeds 16 MiB limit', true, true, false);
            return;
          }
          if (pendingWsWriteBytes + ackLen > MAX_PENDING_WS_WRITE_BYTES) {
            finishWs(1008, 'Outbound WebSocket send queue limit exceeded', true, true, false);
            return;
          }
          pendingWsWriteBytes += ackLen;
          writeChain = writeChain.then(async () => {
            try {
              if (closed || activeWS.isClosed) return;
              if (isBinary) {
                await activeWS.sendMessage(rawBytes);
              } else {
                await activeWS.sendTextBytes(rawBytes);
              }
              if (!closed) {
                wsPort.postMessage({ type: 'WS_ACK', bytes: ackLen });
              }
            } catch (err) {
              const raw = err instanceof Error ? err.message : 'WS write failed';
              this.callbacks.onLog?.(`[Bridge] WS send failed: ${raw}`);
              finishWs(1006, '', true, true, false);
            } finally {
              pendingWsWriteBytes = Math.max(0, pendingWsWriteBytes - ackLen);
            }
          });
          break;
        }
        case 'WS_CLOSE': {
          const safeCode = sanitizeClientWSCloseCode(m.code);
          const safeReason =
            safeCode === 1005 ? '' : typeof m.reason === 'string' ? m.reason.slice(0, 256) : '';
          writeChain = writeChain.then(() => {
            if (closed) return;
            if (!activeWS.isClosed) {
              activeWS.close(safeCode, safeReason);
            }
            if (!closeAckTimer) {
              closeAckTimer = setTimeout(() => {
                // RFC 6455 §7.1.5: peer did not echo Close within timeout -> abnormal closure (1006, wasClean: false).
                finishWs(1006, '', true, true, false);
              }, WS_CLOSE_ACK_TIMEOUT_MS);
            }
          });
          break;
        }
      }
    };

    wsPort.onmessage = (ev: MessageEvent) => {
      if (closed) return;
      const m = ev.data as WsPortToPortalMsg;
      if (!isRecord(m) || typeof m.type !== 'string') return;
      if (!wsStream || !opened) {
        if (m.type === 'WS_CLOSE') {
          const safeCode = sanitizeClientWSCloseCode(m.code);
          const safeReason =
            safeCode === 1005 ? '' : typeof m.reason === 'string' ? m.reason.slice(0, 256) : '';
          finishWs(safeCode, safeReason, false, Boolean(wsStream));
        } else {
          const est = estimateWsMsgBytes(m);
          if (queuedWsMsgs.length >= 64 || queuedWsBytes + est > MAX_PENDING_WS_WRITE_BYTES) {
            finishWs(1008, 'WebSocket pre-open queue limit exceeded', true, Boolean(wsStream), false);
            return;
          }
          queuedWsBytes += est;
          queuedWsMsgs.push(m);
        }
        return;
      }
      dispatchWsPortMsg(m, wsStream);
    };
    wsPort.start?.();

    this.activeWSStreams.set(internalKey, () => finishWs(1001, 'client navigated away', false, true));
    if (wsId) {
      this.wsAliasToKey.set(wsId, internalKey);
    }

    try {
      wsStream = await this.mux.openWSStream(reqTLV);
    } catch (err) {
      if (!closed) {
        const raw = err instanceof Error ? err.message : 'Unable to open WS stream';
        this.callbacks.onLog?.(`[Bridge] WS stream open failed: ${raw}`);
        this.rejectWsPort(wsPort, 'Gateway WebSocket unavailable');
        finishWs(1006, '', false, false);
      }
      return;
    }

    if (closed) {
      wsStream.reset(ErrorCode.CANCEL);
      return;
    }

    const activeWS = wsStream;
    let rawRespHeaders: Uint8Array;
    try {
      rawRespHeaders = await activeWS.waitResponseHeaders();
    } catch (err) {
      if (!closed) {
        const raw = err instanceof Error ? err.message : 'WebSocket handshake failed';
        this.callbacks.onLog?.(`[Bridge] WS handshake failed: ${raw}`);
        this.rejectWsPort(wsPort, 'WebSocket handshake failed');
        finishWs(1006, '', false, false);
      }
      return;
    }

    if (closed) return;

    let resp;
    try {
      resp = decodeResponseHeaders(rawRespHeaders);
    } catch {
      this.rejectWsPort(wsPort, 'Malformed WS handshake response');
      finishWs(1006, 'malformed ws headers', false, true);
      return;
    }
    const cookieDeltas = fromCookieTLVEntries(resp.cookieDeltas);
    if (cookieDeltas.length > 0) {
      this.callbacks.onCookieDeltas?.(cookieDeltas);
      // H-18c / A2-03: Push authoritative WS cookie deltas (including rollbackDeltas on failed
      // upgrades) directly to SW over trusted bridgePort BEFORE any early failure return.
      try {
        this.bridgePort?.postMessage({ type: 'BRIDGE_COOKIE_DELTAS', deltas: cookieDeltas });
      } catch {
        // ignore
      }
    }
    if (resp.status !== 101) {
      this.rejectWsPort(wsPort, `WebSocket handshake failed (HTTP ${resp.status})`);
      finishWs(1006, `HTTP ${resp.status}`, false, true);
      return;
    }

    const protoVals: string[] = [];
    for (const h of resp.headers) {
      if (h.name.toLowerCase() === 'sec-websocket-protocol') {
        protoVals.push(h.value);
      }
    }
    // WHATWG WebSockets / Fetch §4.5 & RFC 6455 §4.1: offered subprotocols require a single
    // exact selected match; duplicate or unrequested Sec-WebSocket-Protocol headers must fail.
    let negotiatedProto = '';
    if (protocols.length > 0) {
      if (protoVals.length !== 1 || !protoVals[0] || !protocols.includes(protoVals[0])) {
        const reason = 'WebSocket handshake failed: server did not select a requested subprotocol';
        this.rejectWsPort(wsPort, reason);
        finishWs(1006, reason, false, true);
        return;
      }
      negotiatedProto = protoVals[0];
    } else if (protoVals.length > 0) {
      const reason = 'WebSocket handshake failed: unexpected Sec-WebSocket-Protocol header';
      this.rejectWsPort(wsPort, reason);
      finishWs(1006, reason, false, true);
      return;
    }

    opened = true;
    try {
      wsPort.postMessage({
        type: 'WS_OPEN',
        protocol: negotiatedProto,
        cookieDeltas,
      });
    } catch {
      finishWs(1006, 'ws port closed', false, true);
      return;
    }

    activeWS.onMessage((delivered) => {
      if (closed) return;
      try {
        if (delivered.isBinary) {
          const bytes = delivered.data as Uint8Array;
          const copy = new Uint8Array(bytes.byteLength);
          copy.set(bytes);
          wsPort.postMessage({ type: 'WS_MSG', opcode: 2, data: copy.buffer }, [copy.buffer]);
        } else {
          wsPort.postMessage({ type: 'WS_MSG', opcode: 1, data: delivered.data as string });
        }
      } catch {
        finishWs(1006, 'ws port closed', false, true);
      }
    });

    activeWS.onClose((code, reason, wasClean) => {
      if (!wasClean && code === 1006) {
        if (reason) {
          this.callbacks.onLog?.(`[Bridge] WS stream closed abnormally: ${reason}`);
        }
        finishWs(1006, '', true, false, false);
        return;
      }
      finishWs(code || 1000, reason || '', true, false, wasClean);
    });

    for (const queued of queuedWsMsgs.splice(0)) {
      if (closed) break;
      dispatchWsPortMsg(queued, activeWS);
    }
  }

  destroy(): void {
    for (const w of this.enterNonceWaiters.values()) {
      clearTimeout(w.timer);
      w.reject(new Error('bridge destroyed'));
    }
    this.enterNonceWaiters.clear();
    for (const w of this.swPingWaiters.values()) {
      clearTimeout(w.timer);
      w.resolve(false);
    }
    this.swPingWaiters.clear();
    for (const w of this.uncontrolledNavWaiters.values()) {
      clearTimeout(w.timer);
      w.resolve({ uncontrolled: false });
    }
    this.uncontrolledNavWaiters.clear();
    for (const abortFn of Array.from(this.activeWSStreams.values())) {
      abortFn();
    }
    this.activeWSStreams.clear();
    this.wsAliasToKey.clear();
    if (this.bridgePort) {
      this.bridgePort.onmessage = null;
      try {
        this.bridgePort.postMessage({ type: 'BRIDGE_TAB_CLOSE' });
      } catch {
        // ignore
      }
      try {
        this.bridgePort.close();
      } catch {
        // ignore
      }
      this.bridgePort = null;
    }
    for (const port of this.activePorts) {
      port.onmessage = null;
      try {
        port.close();
      } catch {
        // ignore
      }
    }
    this.activePorts.clear();
    this.mux = null;
  }

  private failReqPort(port: MessagePort, status: number, message: string, transient = false): void {
    try {
      port.postMessage(
        transient
          ? { type: 'RESP_ERROR', status, message, transient: true }
          : { type: 'RESP_ERROR', status, message }
      );
    } catch {
      // ignore
    }
    this.closePort(port);
  }

  private rejectWsPort(port: MessagePort, message: string): void {
    try {
      port.postMessage({ type: 'WS_ERROR', message });
    } catch {
      // ignore
    }
    this.closePort(port);
  }

  private closePort(port: MessagePort): void {
    this.activePorts.delete(port);
    port.onmessage = null;
    try {
      port.close();
    } catch {
      // ignore
    }
  }
}
