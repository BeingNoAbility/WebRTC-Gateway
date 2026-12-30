/**
 * Portal TunnelBridge WebSocket Stream Handler
 * - Enforces concurrency caps (64 WS / 256 ports), RFC 6455 subprotocol validation,
 *   pre-open & outbound 16 MiB queue bounds, authoritative cookieDelta forwarding on
 *   both 101 and non-101 upgrades, and RFC 6455 §7.1.5 close-ACK timeout semantics.
 */

import { ErrorCode, MAX_WS_MESSAGE_BYTES } from '../../protocol/frame';
import type { PoolMux, WSStream } from '../../protocol/mux';
import {
  FETCH_CTX_VALID_MASK,
  StreamKind,
  decodeResponseHeaders,
  encodeRequestHeaders,
  type HeaderField,
} from '../../protocol/tlv';
import { buildAcceptLanguageHeader, buildUserAgentHeader } from '../../shared/accept_language';
import {
  isRecord,
  type CookieDelta,
  type TunnelWsOpenMsg,
  type WsPortToPortalMsg,
} from '../../shared/ipc';
import { MAX_CONCURRENT_REQ_PORTS, fromCookieTLVEntries, toCookieTLVEntries } from './bridge_http';

const MAX_CONCURRENT_WS_STREAMS = 64;
const MAX_PENDING_WS_WRITE_BYTES = MAX_WS_MESSAGE_BYTES; // 16 MiB strict per-WS outbound buffer cap
const WS_CLOSE_ACK_TIMEOUT_MS = 2_000;
// RFC 6455 §4.1 / RFC 9110 §5.6.2 token characters for Sec-WebSocket-Protocol entries.
const WS_SUBPROTOCOL_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

const textEncoder = new TextEncoder();

export interface BridgeWsHost {
  getMux(): PoolMux | null;
  getBridgePort(): MessagePort | null;
  readonly activePorts: Set<MessagePort>;
  readonly activeWSStreams: Map<number, () => void>;
  readonly wsAliasToKey: Map<string, number>;
  nextWsKey(): number;
  readonly callbacks: {
    onCookieDeltas?: (deltas: CookieDelta[]) => void;
    onLog?: (line: string) => void;
  };
  rejectWsPort(port: MessagePort, message: string): void;
  closePort(port: MessagePort): void;
}

function sanitizeClientWSCloseCode(code: unknown): number {
  if (typeof code === 'number' && Number.isInteger(code)) {
    if (code === 1000 || code === 1001 || code === 1005 || (code >= 3000 && code <= 4999)) {
      return code;
    }
  }
  return 1000;
}

function estimateWsMsgBytes(m: WsPortToPortalMsg): number {
  if (m.type !== 'WS_SEND') return 0;
  if (m.opcode === 2) {
    return m.data instanceof ArrayBuffer ? m.data.byteLength : 0;
  }
  return typeof m.data === 'string' ? m.data.length * 3 : 0;
}

interface PreparedWsOpen {
  mux: PoolMux;
  protocols: string[];
  reqTLV: Uint8Array;
}

function prepareWsOpen(
  host: BridgeWsHost,
  msg: TunnelWsOpenMsg,
  wsPort: MessagePort
): PreparedWsOpen | null {
  const mux = host.getMux();
  if (!mux) {
    host.rejectWsPort(wsPort, 'P2P tunnel is not connected');
    return null;
  }
  if (
    host.activeWSStreams.size >= MAX_CONCURRENT_WS_STREAMS ||
    host.activePorts.size >= MAX_CONCURRENT_REQ_PORTS
  ) {
    host.rejectWsPort(wsPort, 'Too many concurrent WebSocket connections');
    return null;
  }
  if (typeof msg.target !== 'string' || !msg.target.startsWith('/')) {
    host.rejectWsPort(wsPort, 'Invalid WebSocket target');
    return null;
  }

  const headers: HeaderField[] = [];
  const protocols: string[] = [];
  if (Array.isArray(msg.protocols)) {
    const seenProtos = new Set<string>();
    for (const rawProto of msg.protocols.slice(0, 16)) {
      if (typeof rawProto !== 'string' || !WS_SUBPROTOCOL_TOKEN_RE.test(rawProto) || seenProtos.has(rawProto)) {
        host.rejectWsPort(wsPort, 'Invalid or duplicate WebSocket subprotocol');
        return null;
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

  try {
    const reqTLV = encodeRequestHeaders({
      kind: StreamKind.WS,
      fetchCtx,
      method: 'GET',
      target: msg.target,
      headers,
      cookieMutations,
    });
    return { mux, protocols, reqTLV };
  } catch (err) {
    host.rejectWsPort(wsPort, err instanceof Error ? err.message : 'Invalid WS headers');
    return null;
  }
}

function negotiateWsSubprotocol(
  protocols: string[],
  headers: HeaderField[]
): { ok: true; protocol: string } | { ok: false; reason: string } {
  const protoVals: string[] = [];
  for (const h of headers) {
    if (h.name.toLowerCase() === 'sec-websocket-protocol') {
      protoVals.push(h.value);
    }
  }
  // WHATWG WebSockets / Fetch §4.5 & RFC 6455 §4.1: offered subprotocols require a single
  // exact selected match; duplicate or unrequested Sec-WebSocket-Protocol headers must fail.
  if (protocols.length > 0) {
    if (protoVals.length !== 1 || !protoVals[0] || !protocols.includes(protoVals[0])) {
      return {
        ok: false,
        reason: 'WebSocket handshake failed: server did not select a requested subprotocol',
      };
    }
    return { ok: true, protocol: protoVals[0] };
  }
  if (protoVals.length > 0) {
    return {
      ok: false,
      reason: 'WebSocket handshake failed: unexpected Sec-WebSocket-Protocol header',
    };
  }
  return { ok: true, protocol: '' };
}

class WsPortSession {
  closed = false;
  opened = false;
  wsStream: WSStream | null = null;
  private pendingWsWriteBytes = 0;
  private queuedWsBytes = 0;
  private writeChain: Promise<void> = Promise.resolve();
  private closeAckTimer: ReturnType<typeof setTimeout> | null = null;
  private readonly queuedWsMsgs: WsPortToPortalMsg[] = [];

  constructor(
    private readonly host: BridgeWsHost,
    private readonly wsPort: MessagePort,
    private readonly internalKey: number,
    private readonly wsId: string
  ) {}

  finish(
    code: number,
    reason: string,
    notifyPort: boolean,
    resetStream: boolean,
    wasClean: boolean = code !== 1006
  ): void {
    if (this.closed) return;
    this.closed = true;
    if (this.closeAckTimer) {
      clearTimeout(this.closeAckTimer);
      this.closeAckTimer = null;
    }
    this.host.activeWSStreams.delete(this.internalKey);
    if (this.wsId) {
      if (this.host.wsAliasToKey.get(this.wsId) === this.internalKey) {
        this.host.wsAliasToKey.delete(this.wsId);
      }
      try {
        this.host.getBridgePort()?.postMessage({ type: 'BRIDGE_WS_CLOSED', wsId: this.wsId });
      } catch {
        // ignore
      }
    }
    if (notifyPort) {
      try {
        this.wsPort.postMessage({ type: 'WS_CLOSE', code, reason, wasClean });
      } catch {
        // ignore
      }
    }
    this.host.closePort(this.wsPort);
    if (resetStream && this.wsStream && !this.wsStream.isClosed) {
      this.wsStream.reset(ErrorCode.CANCEL);
    }
  }

  bindPort(): void {
    this.wsPort.onmessage = (ev: MessageEvent) => {
      if (this.closed) return;
      const m = ev.data as WsPortToPortalMsg;
      if (!isRecord(m) || typeof m.type !== 'string') return;
      if (!this.wsStream || !this.opened) {
        this.handlePreOpenMessage(m);
        return;
      }
      this.dispatchPortMsg(m, this.wsStream);
    };
    this.wsPort.start?.();
    this.host.activeWSStreams.set(this.internalKey, () =>
      this.finish(1001, 'client navigated away', false, true)
    );
    if (this.wsId) {
      this.host.wsAliasToKey.set(this.wsId, this.internalKey);
    }
  }

  private handlePreOpenMessage(m: WsPortToPortalMsg): void {
    if (m.type === 'WS_CLOSE') {
      const safeCode = sanitizeClientWSCloseCode(m.code);
      const safeReason =
        safeCode === 1005 ? '' : typeof m.reason === 'string' ? m.reason.slice(0, 256) : '';
      this.finish(safeCode, safeReason, false, Boolean(this.wsStream));
      return;
    }
    const est = estimateWsMsgBytes(m);
    if (this.queuedWsMsgs.length >= 64 || this.queuedWsBytes + est > MAX_PENDING_WS_WRITE_BYTES) {
      this.finish(1008, 'WebSocket pre-open queue limit exceeded', true, Boolean(this.wsStream), false);
      return;
    }
    this.queuedWsBytes += est;
    this.queuedWsMsgs.push(m);
  }

  private dispatchWsSend(m: Extract<WsPortToPortalMsg, { type: 'WS_SEND' }>, activeWS: WSStream): void {
    const isBinary = m.opcode === 2;
    const rawBytes = isBinary
      ? m.data instanceof ArrayBuffer
        ? new Uint8Array(m.data)
        : new Uint8Array(0)
      : textEncoder.encode(typeof m.data === 'string' ? m.data : '');
    const ackLen = rawBytes.byteLength;
    if (ackLen > MAX_WS_MESSAGE_BYTES) {
      this.finish(1009, 'Outbound WebSocket frame exceeds 16 MiB limit', true, true, false);
      return;
    }
    if (this.pendingWsWriteBytes + ackLen > MAX_PENDING_WS_WRITE_BYTES) {
      this.finish(1008, 'Outbound WebSocket send queue limit exceeded', true, true, false);
      return;
    }
    this.pendingWsWriteBytes += ackLen;
    this.writeChain = this.writeChain.then(async () => {
      try {
        if (this.closed || activeWS.isClosed) return;
        if (isBinary) {
          await activeWS.sendMessage(rawBytes);
        } else {
          await activeWS.sendTextBytes(rawBytes);
        }
        if (!this.closed) {
          this.wsPort.postMessage({ type: 'WS_ACK', bytes: ackLen });
        }
      } catch (err) {
        const raw = err instanceof Error ? err.message : 'WS write failed';
        this.host.callbacks.onLog?.(`[Bridge] WS send failed: ${raw}`);
        this.finish(1006, '', true, true, false);
      } finally {
        this.pendingWsWriteBytes = Math.max(0, this.pendingWsWriteBytes - ackLen);
      }
    });
  }

  private dispatchWsClose(m: Extract<WsPortToPortalMsg, { type: 'WS_CLOSE' }>, activeWS: WSStream): void {
    const safeCode = sanitizeClientWSCloseCode(m.code);
    const safeReason =
      safeCode === 1005 ? '' : typeof m.reason === 'string' ? m.reason.slice(0, 256) : '';
    this.writeChain = this.writeChain.then(() => {
      if (this.closed) return;
      if (!activeWS.isClosed) {
        activeWS.close(safeCode, safeReason);
      }
      if (!this.closeAckTimer) {
        this.closeAckTimer = setTimeout(() => {
          // RFC 6455 §7.1.5: peer did not echo Close within timeout -> abnormal closure (1006, wasClean: false).
          this.finish(1006, '', true, true, false);
        }, WS_CLOSE_ACK_TIMEOUT_MS);
      }
    });
  }

  dispatchPortMsg(m: WsPortToPortalMsg, activeWS: WSStream): void {
    if (m.type === 'WS_SEND') {
      this.dispatchWsSend(m, activeWS);
    } else if (m.type === 'WS_CLOSE') {
      this.dispatchWsClose(m, activeWS);
    }
  }

  attachOpenedStream(activeWS: WSStream): void {
    activeWS.onMessage((delivered) => {
      if (this.closed) return;
      try {
        if (delivered.isBinary) {
          const bytes = delivered.data as Uint8Array;
          const copy = new Uint8Array(bytes.byteLength);
          copy.set(bytes);
          this.wsPort.postMessage({ type: 'WS_MSG', opcode: 2, data: copy.buffer }, [copy.buffer]);
        } else {
          this.wsPort.postMessage({ type: 'WS_MSG', opcode: 1, data: delivered.data as string });
        }
      } catch {
        this.finish(1006, 'ws port closed', false, true);
      }
    });

    activeWS.onClose((code, reason, wasClean) => {
      if (!wasClean && code === 1006) {
        if (reason) {
          this.host.callbacks.onLog?.(`[Bridge] WS stream closed abnormally: ${reason}`);
        }
        this.finish(1006, '', true, false, false);
        return;
      }
      this.finish(code || 1000, reason || '', true, false, wasClean);
    });

    for (const queued of this.queuedWsMsgs.splice(0)) {
      if (this.closed) break;
      this.dispatchPortMsg(queued, activeWS);
    }
  }
}

export async function runBridgeWsOpen(
  host: BridgeWsHost,
  msg: TunnelWsOpenMsg,
  wsPort: MessagePort
): Promise<void> {
  const prepared = prepareWsOpen(host, msg, wsPort);
  if (!prepared) return;
  const { mux, protocols, reqTLV } = prepared;

  host.activePorts.add(wsPort);
  const wsId = typeof msg.wsId === 'string' && msg.wsId.length > 0 ? msg.wsId : '';
  const session = new WsPortSession(host, wsPort, host.nextWsKey(), wsId);
  session.bindPort();

  try {
    session.wsStream = await mux.openWSStream(reqTLV);
  } catch (err) {
    if (!session.closed) {
      const raw = err instanceof Error ? err.message : 'Unable to open WS stream';
      host.callbacks.onLog?.(`[Bridge] WS stream open failed: ${raw}`);
      host.rejectWsPort(wsPort, 'Gateway WebSocket unavailable');
      session.finish(1006, '', false, false);
    }
    return;
  }

  if (session.closed) {
    session.wsStream.reset(ErrorCode.CANCEL);
    return;
  }

  const activeWS = session.wsStream;
  let rawRespHeaders: Uint8Array;
  try {
    rawRespHeaders = await activeWS.waitResponseHeaders();
  } catch (err) {
    if (!session.closed) {
      const raw = err instanceof Error ? err.message : 'WebSocket handshake failed';
      host.callbacks.onLog?.(`[Bridge] WS handshake failed: ${raw}`);
      host.rejectWsPort(wsPort, 'WebSocket handshake failed');
      session.finish(1006, '', false, false);
    }
    return;
  }

  if (session.closed) return;

  let resp;
  try {
    resp = decodeResponseHeaders(rawRespHeaders);
  } catch {
    host.rejectWsPort(wsPort, 'Malformed WS handshake response');
    session.finish(1006, 'malformed ws headers', false, true);
    return;
  }

  const cookieDeltas = fromCookieTLVEntries(resp.cookieDeltas);
  if (cookieDeltas.length > 0) {
    host.callbacks.onCookieDeltas?.(cookieDeltas);
    // H-18c / A2-03: Push authoritative WS cookie deltas (including rollbackDeltas on failed
    // upgrades) directly to SW over trusted bridgePort BEFORE any early failure return.
    try {
      host.getBridgePort()?.postMessage({ type: 'BRIDGE_COOKIE_DELTAS', deltas: cookieDeltas });
    } catch {
      // ignore
    }
  }
  if (resp.status !== 101) {
    host.rejectWsPort(wsPort, `WebSocket handshake failed (HTTP ${resp.status})`);
    session.finish(1006, `HTTP ${resp.status}`, false, true);
    return;
  }

  const negotiated = negotiateWsSubprotocol(protocols, resp.headers);
  if (!negotiated.ok) {
    host.rejectWsPort(wsPort, negotiated.reason);
    session.finish(1006, negotiated.reason, false, true);
    return;
  }

  session.opened = true;
  try {
    wsPort.postMessage({
      type: 'WS_OPEN',
      protocol: negotiated.protocol,
      cookieDeltas,
    });
  } catch {
    session.finish(1006, 'ws port closed', false, true);
    return;
  }

  session.attachOpenedStream(activeWS);
}
