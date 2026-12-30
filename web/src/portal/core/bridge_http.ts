/**
 * Portal TunnelBridge HTTP Fetch Stream Handler
 * - Sanitizes untrusted sandbox headers and encodes/decodes P2PMux V8 Cookie TLV entries.
 * - Bridges a Service Worker request MessagePort <-> PoolStream with Transferable ReadableStreams,
 *   chunked fallback uploads, immediate REQ_ACK after wire HEADERS, and early null-body cleanup.
 */

import { ErrorCode } from '../../protocol/frame';
import type { PoolMux, PoolStream } from '../../protocol/mux';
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
import { GATEWAY_INTERNAL_HEADERS } from '../../shared/http_headers';
import {
  isClientCookieMutation,
  isRecord,
  type BackendMeta,
  type CookieDelta,
  type RequestPortUpMsg,
  type TunnelFetchRequestMsg,
} from '../../shared/ipc';
import {
  ChunkedPortUploadWriter,
  pipePoolStreamToPort,
  startTransferredUploadPump,
  type UploadPumpHandle,
} from '../../shared/port_stream';

export const MAX_CONCURRENT_REQ_PORTS = 256;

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

export interface BridgeFetchHost {
  getMux(): PoolMux | null;
  getMeta(): BackendMeta | null;
  readonly activePorts: Set<MessagePort>;
  readonly callbacks: {
    onCookieDeltas?: (deltas: CookieDelta[]) => void;
    onLog?: (line: string) => void;
  };
  failReqPort(port: MessagePort, status: number, message: string, transient?: boolean): void;
  closePort(port: MessagePort): void;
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

export function toCookieTLVEntries(raw: unknown): CookieTLVEntry[] {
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

export function fromCookieTLVEntries(entries: CookieTLVEntry[] | undefined): CookieDelta[] {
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

interface PreparedFetchRequest {
  mux: PoolMux;
  reqMethod: string;
  reqBodyStream: ReadableStream<Uint8Array> | null;
  reqTLV: Uint8Array;
}

function cancelStreamQuietly(stream: ReadableStream<Uint8Array> | null | undefined): void {
  if (!stream || typeof stream.cancel !== 'function') return;
  try {
    void Promise.resolve(stream.cancel()).catch(() => {});
  } catch {
    // ignore
  }
}

function prepareFetchRequest(
  host: BridgeFetchHost,
  msg: TunnelFetchRequestMsg,
  reqPort: MessagePort
): PreparedFetchRequest | null {
  if (!msg.hasBody) {
    cancelStreamQuietly(msg.bodyStream);
  }
  const reqBodyStream = msg.hasBody && msg.bodyStream ? msg.bodyStream : null;
  const mux = host.getMux();

  if (!mux || !host.getMeta()) {
    void reqBodyStream?.cancel().catch(() => {});
    host.failReqPort(reqPort, 503, 'P2P tunnel is not connected', true);
    return null;
  }
  if (host.activePorts.size >= MAX_CONCURRENT_REQ_PORTS) {
    void reqBodyStream?.cancel().catch(() => {});
    host.failReqPort(reqPort, 503, 'Too many concurrent tunnel requests', true);
    return null;
  }
  if (typeof msg.target !== 'string' || !msg.target.startsWith('/')) {
    void reqBodyStream?.cancel().catch(() => {});
    host.failReqPort(reqPort, 400, 'Invalid request target');
    return null;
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
    host.failReqPort(reqPort, 400, reason);
    return null;
  }

  return { mux, reqMethod, reqBodyStream, reqTLV };
}

interface FetchPortState {
  portClosed: boolean;
  activeStream: PoolStream | null;
  transferredUpload: UploadPumpHandle | null;
  chunkedUpload: ChunkedPortUploadWriter | null;
  onRespPull: ((bytes: number, chunks: number) => void) | null;
}

function bindFetchReqPortMessages(
  reqPort: MessagePort,
  state: FetchPortState,
  hasChunkedUpload: boolean,
  closeBoth: (resetCode?: number, sendDone?: boolean) => void,
  failUpload: (status: number, reason: string, resetCode: number) => void
): void {
  reqPort.onmessage = (ev: MessageEvent) => {
    if (state.portClosed) return;
    const up = ev.data as RequestPortUpMsg;
    if (!isRecord(up) || typeof up.type !== 'string') return;
    switch (up.type) {
      case 'RESP_CANCEL':
        closeBoth(ErrorCode.CANCEL);
        break;
      case 'RESP_PULL':
        if (typeof up.bytes === 'number' && up.bytes > 0 && state.onRespPull) {
          const chunks = typeof up.chunks === 'number' && up.chunks > 0 ? Math.trunc(up.chunks) : 1;
          state.onRespPull(Math.trunc(up.bytes), chunks);
        }
        break;
      case 'REQ_CHUNK':
        state.chunkedUpload?.pushChunk(up.data);
        break;
      case 'REQ_END':
        state.chunkedUpload?.finish();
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
}

function deliverFetchResponse(
  host: BridgeFetchHost,
  stream: PoolStream,
  reqPort: MessagePort,
  reqMethod: string,
  rawRespHeaders: Uint8Array,
  state: FetchPortState,
  closeBoth: (resetCode?: number, sendDone?: boolean) => void
): void {
  let resp;
  try {
    resp = decodeResponseHeaders(rawRespHeaders);
  } catch (err) {
    const raw = err instanceof Error ? err.message : 'Malformed response headers';
    host.callbacks.onLog?.(`[Bridge] Invalid upstream response headers: ${raw}`);
    host.failReqPort(reqPort, 502, 'Invalid upstream response headers');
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
    host.callbacks.onCookieDeltas?.(cookieDeltas);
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
      isClosed: () => state.portClosed,
      closeBoth,
      failReqPort: (status, message) => host.failReqPort(reqPort, status, message),
      setOnRespPull: (fn) => {
        state.onRespPull = fn;
      },
      onLog: host.callbacks.onLog,
    }
  );
}

export async function runBridgeFetchRequest(
  host: BridgeFetchHost,
  msg: TunnelFetchRequestMsg,
  reqPort: MessagePort
): Promise<void> {
  const prepared = prepareFetchRequest(host, msg, reqPort);
  if (!prepared) return;
  const { mux, reqMethod, reqBodyStream, reqTLV } = prepared;

  host.activePorts.add(reqPort);
  const state: FetchPortState = {
    portClosed: false,
    activeStream: null,
    transferredUpload: null,
    chunkedUpload: null,
    onRespPull: null,
  };

  const closeBoth = (resetCode?: number, sendDone = false) => {
    if (state.portClosed) return;
    state.portClosed = true;
    state.onRespPull = null;
    if (state.transferredUpload) {
      state.transferredUpload.cancel();
      state.transferredUpload = null;
    } else if (reqBodyStream) {
      void reqBodyStream.cancel().catch(() => {});
    }
    if (state.chunkedUpload) {
      state.chunkedUpload.cancel();
      state.chunkedUpload = null;
    }
    if (sendDone) {
      try {
        reqPort.postMessage({ type: 'RESP_DONE' });
      } catch {
        // ignore
      }
    }
    host.closePort(reqPort);
    if (state.activeStream && !state.activeStream.isClosed) {
      state.activeStream.reset(resetCode ?? ErrorCode.CANCEL);
    }
  };

  const failUpload = (status: number, reason: string, resetCode: number) => {
    if (state.portClosed) return;
    host.callbacks.onLog?.(`[Bridge] HTTP upload failed (${status}): ${reason}`);
    const publicMsg = status === 400 ? reason : 'Gateway upload error';
    host.failReqPort(reqPort, status, publicMsg);
    closeBoth(resetCode);
  };

  const hasChunkedUpload = Boolean(msg.hasBody && !reqBodyStream && msg.chunkedBody);
  const hasBody = Boolean(msg.hasBody && (reqBodyStream || hasChunkedUpload));
  bindFetchReqPortMessages(reqPort, state, hasChunkedUpload, closeBoth, failUpload);

  let stream: PoolStream;
  try {
    stream = await mux.openHTTPStream(reqTLV, hasBody);
  } catch (err) {
    if (!state.portClosed) {
      const raw = err instanceof Error ? err.message : 'Unable to open P2P HTTP stream';
      host.callbacks.onLog?.(`[Bridge] HTTP stream open failed: ${raw}`);
      host.failReqPort(reqPort, 503, 'Gateway tunnel unavailable', true);
      closeBoth();
    }
    return;
  }

  if (state.portClosed) {
    stream.reset(ErrorCode.CANCEL);
    return;
  }
  state.activeStream = stream;

  // Emit REQ_ACK strictly AFTER openHTTPStream put HEADERS (with cookieMutations) on the wire!
  try {
    reqPort.postMessage({ type: 'REQ_ACK', reqId: msg.reqId });
  } catch {
    closeBoth(ErrorCode.CANCEL);
    return;
  }

  if (hasChunkedUpload) {
    state.chunkedUpload = new ChunkedPortUploadWriter(stream, reqPort, () => state.portClosed, failUpload);
    if (!state.chunkedUpload.requestInitialChunk()) {
      closeBoth(ErrorCode.CANCEL);
      return;
    }
  } else if (hasBody && reqBodyStream) {
    state.transferredUpload = startTransferredUploadPump(reqBodyStream, stream, () => state.portClosed, failUpload);
  }

  // Await response headers on P2PMux V8 stream.
  let rawRespHeaders: Uint8Array;
  try {
    rawRespHeaders = await stream.waitResponseHeaders();
  } catch (err) {
    if (!state.portClosed) {
      const raw = err instanceof Error ? err.message : 'P2P stream reset before response headers';
      host.callbacks.onLog?.(`[Bridge] HTTP response headers failed: ${raw}`);
      host.failReqPort(reqPort, 502, 'Gateway stream error', true);
      closeBoth();
    }
    return;
  }

  if (state.portClosed) return;
  deliverFetchResponse(host, stream, reqPort, reqMethod, rawRespHeaders, state, closeBoth);
}
