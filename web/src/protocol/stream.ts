/**
 * P2PMux V8 Flow-Controlled Streams (BaseStream + HTTP PoolStream)
 * Mirror of Go pkg/mux/stream.go.
 *
 * Implements pure payload-byte CREDIT + chunk cadence flow control, bounded inbound
 * memory reservation against PoolMux's 32 MiB session budget, and strictly monotonic
 * stream lifecycles (no onEnd after onReset).
 */

import {
  ErrorCode,
  FrameFlag,
  FrameType,
  MAX_HEADER_CHUNKS,
  MAX_TOTAL_HEADERS_SIZE,
  encodeCreditPayload,
  encodeResetPayload,
} from './frame';

export const DEFAULT_STREAM_WINDOW = 512 * 1024;
export const MAX_STREAM_INBOUND_BYTES = 2 * 1024 * 1024;
export const MAX_STREAM_INBOUND_CHUNKS = 16384;
export const CREDIT_THRESHOLD_BYTES = 128 * 1024;
export const CREDIT_THRESHOLD_CHUNKS = 256;
export const DEFAULT_SESSION_MEMORY_BUDGET = 32 * 1024 * 1024;
export const SCTP_HIGH_WATER = 512 * 1024;
export const SCTP_LOW_WATER = 128 * 1024;
export const WINDOW_WAIT_TIMEOUT_MS = 30_000;
export const MAX_CONCURRENT_STREAMS = 256;
export const INBOUND_CHUNK_OVERHEAD = 64;

export interface DataChannelLike {
  readyState: string;
  bufferedAmount: number;
  bufferedAmountLowThreshold: number;
  binaryType?: string;
  send(data: ArrayBuffer | ArrayBufferView | Uint8Array): void;
  close(): void;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onopen: ((ev?: unknown) => void) | null;
  onclose: ((ev?: unknown) => void) | null;
  onerror: ((ev?: unknown) => void) | null;
  onbufferedamountlow: ((ev?: unknown) => void) | null;
}

export interface DataLane {
  id: number;
  dc: DataChannelLike | null;
  streams: Map<number, ManagedStream>;
  lowWaiters: Array<() => void>;
}

export interface ManagedStream {
  readonly streamId: number;
  onInboundHeaders(flags: number, payload: Uint8Array): void;
  onInboundData(flags: number, payload: Uint8Array): void;
  onInboundWSChunk(op: number, fin: boolean, payload: Uint8Array): void;
  onInboundWSClose(payload: Uint8Array): void;
  onInboundCredit(delta: number): void;
  onPeerReset(code: number): void;
  abortLocal(reason: Error): void;
}

export interface StreamMuxHost {
  readonly chunkSize: number;
  waitLaneWritable(lane: DataLane): Promise<void>;
  sendLaneFrame(lane: DataLane, streamId: number, type: number, flags: number, payload: Uint8Array): void;
  detachStream(lane: DataLane, streamId: number, st: ManagedStream): void;
  reserveSessionBytes(n: number): boolean;
  releaseSessionBytes(n: number): void;
}

export function concatChunks(chunks: Uint8Array[], totalLen: number): Uint8Array {
  if (chunks.length === 1) return chunks[0];
  const out = new Uint8Array(totalLen);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

/**
 * Common flow-controlled stream base shared by HTTP (PoolStream) and WebSocket (WSStream).
 */
export abstract class BaseStream implements ManagedStream {
  readonly streamId: number;
  protected readonly mux: StreamMuxHost;
  protected readonly lane: DataLane;

  protected hdrChunks: Uint8Array[] = [];
  protected hdrBytes = 0;
  protected hdrComplete = false;
  protected hdrResolve: ((raw: Uint8Array) => void) | null = null;
  protected hdrReject: ((err: Error) => void) | null = null;
  protected hdrResult: Uint8Array | null = null;
  protected hdrError: Error | null = null;

  protected sendWindow = DEFAULT_STREAM_WINDOW;
  protected winWaiters: Array<{ resolve: () => void; reject: (err: Error) => void }> = [];

  protected localFin = false;
  protected remoteFin = false;
  protected headerHadFin = false;
  protected headersSentAny = false;
  protected terminated = false;
  protected abortReason: Error | null = null;
  protected detached = false;

  constructor(mux: StreamMuxHost, lane: DataLane, streamId: number) {
    this.mux = mux;
    this.lane = lane;
    this.streamId = streamId;
  }

  get isClosed(): boolean {
    return this.terminated || this.detached;
  }

  get hasResponseBody(): boolean {
    return !this.headerHadFin;
  }

  hasSentAnyHeaderFrame(): boolean {
    return this.headersSentAny;
  }

  waitResponseHeaders(): Promise<Uint8Array> {
    if (this.hdrResult) return Promise.resolve(this.hdrResult);
    if (this.hdrError) return Promise.reject(this.hdrError);
    return new Promise<Uint8Array>((resolve, reject) => {
      this.hdrResolve = resolve;
      this.hdrReject = reject;
    });
  }

  onInboundHeaders(flags: number, payload: Uint8Array): void {
    if (this.terminated || this.hdrComplete) {
      this.reset(ErrorCode.PROTOCOL_ERROR);
      return;
    }
    this.hdrBytes += payload.byteLength;
    if (this.hdrChunks.length + 1 > MAX_HEADER_CHUNKS || this.hdrBytes > MAX_TOTAL_HEADERS_SIZE) {
      this.reset(ErrorCode.FRAME_SIZE_ERROR);
      return;
    }
    this.hdrChunks.push(new Uint8Array(payload));
    if ((flags & FrameFlag.MORE) !== 0) {
      return;
    }
    this.hdrComplete = true;
    const assembled = concatChunks(this.hdrChunks, this.hdrBytes);
    this.hdrChunks = [];
    this.hdrResult = assembled;
    if ((flags & FrameFlag.FIN) !== 0) {
      this.headerHadFin = true;
      this.onHeaderFin();
    }
    const res = this.hdrResolve;
    this.hdrResolve = null;
    this.hdrReject = null;
    if (res) res(assembled);
  }

  protected abstract onHeaderFin(): void;
  abstract onInboundData(flags: number, payload: Uint8Array): void;
  abstract onInboundWSChunk(op: number, fin: boolean, payload: Uint8Array): void;
  abstract onInboundWSClose(payload: Uint8Array): void;

  onInboundCredit(delta: number): void {
    if (this.terminated) return;
    if (this.sendWindow + delta > 0x7fffffff) {
      this.reset(ErrorCode.FLOW_CONTROL_ERROR);
      return;
    }
    this.sendWindow += delta;
    this.wakeWindowWaiters();
  }

  protected wakeWindowWaiters(): void {
    const list = this.winWaiters;
    this.winWaiters = [];
    for (const w of list) w.resolve();
  }

  protected failWindowWaiters(err: Error): void {
    const list = this.winWaiters;
    this.winWaiters = [];
    for (const w of list) w.reject(err);
  }

  protected async acquireSendWindow(want: number): Promise<number> {
    if (want <= 0) return 0;
    const deadline = Date.now() + WINDOW_WAIT_TIMEOUT_MS;
    while (!this.terminated && !this.localFin) {
      if (this.sendWindow > 0) {
        const grant = Math.min(want, this.sendWindow);
        this.sendWindow -= grant;
        return grant;
      }
      const rem = deadline - Date.now();
      if (rem <= 0) {
        this.reset(ErrorCode.FLOW_CONTROL_ERROR);
        throw new Error('P2P stream send window timeout');
      }
      await new Promise<void>((resolve, reject) => {
        const entry = {
          resolve: () => {
            clearTimeout(timer);
            resolve();
          },
          reject: (e: Error) => {
            clearTimeout(timer);
            reject(e);
          },
        };
        const timer = setTimeout(() => {
          const idx = this.winWaiters.indexOf(entry);
          if (idx >= 0) this.winWaiters.splice(idx, 1);
          this.reset(ErrorCode.FLOW_CONTROL_ERROR);
          reject(new Error('P2P stream send window timeout'));
        }, rem);
        this.winWaiters.push(entry);
      });
    }
    throw new Error('P2P stream closed');
  }

  protected async sendRawHeaders(raw: Uint8Array, fin: boolean): Promise<void> {
    const cs = this.mux.chunkSize;
    for (let off = 0; off < raw.byteLength; off += cs) {
      // Wait for SCTP writability only on subsequent chunks (caller already ensured writability before
      // allocating streamId so the opening HEADERS frame always hits dc.send() in strict streamId order!).
      if (off > 0) {
        await this.mux.waitLaneWritable(this.lane);
        if (this.terminated) throw new Error('P2P stream aborted');
      }
      const end = Math.min(off + cs, raw.byteLength);
      const isLast = end >= raw.byteLength;
      let flags: number = isLast ? FrameFlag.NONE : FrameFlag.MORE;
      if (isLast && fin) flags |= FrameFlag.FIN;
      this.mux.sendLaneFrame(this.lane, this.streamId, FrameType.HEADERS, flags, raw.subarray(off, end));
      this.headersSentAny = true;
    }
    if (fin) {
      this.localFin = true;
      this.maybeDetach();
    }
  }

  protected sendCredit(delta: number): void {
    if (delta <= 0 || this.terminated || this.remoteFin) return;
    try {
      this.mux.sendLaneFrame(this.lane, this.streamId, FrameType.CREDIT, FrameFlag.NONE, encodeCreditPayload(delta));
    } catch {
      // ignore if lane already closed
    }
  }

  protected maybeDetach(): void {
    if (this.localFin && this.remoteFin) {
      this.detach();
    }
  }

  protected detach(): void {
    if (this.detached) return;
    this.detached = true;
    this.mux.detachStream(this.lane, this.streamId, this);
  }

  reset(code: number = ErrorCode.CANCEL): void {
    if (this.terminated) return;
    const err = new Error(`P2P stream reset (${code})`);
    try {
      this.mux.sendLaneFrame(this.lane, this.streamId, FrameType.RESET, FrameFlag.NONE, encodeResetPayload(code));
    } catch {
      // ignore
    }
    this.abortLocal(err);
  }

  onPeerReset(code: number): void {
    this.abortLocal(new Error(`P2P stream reset (${code})`));
  }

  abortLocal(reason: Error): void {
    if (this.terminated) return;
    this.terminated = true;
    this.abortReason = reason;
    this.localFin = true;
    this.remoteFin = true;
    if (!this.hdrComplete) {
      this.hdrError = reason;
      const rej = this.hdrReject;
      this.hdrResolve = null;
      this.hdrReject = null;
      if (rej) rej(reason);
    }
    this.failWindowWaiters(reason);
    this.cleanupInbound();
    this.detach();
    this.notifyAbort(reason);
  }

  protected abstract cleanupInbound(): void;
  protected abstract notifyAbort(reason: Error): void;
}

/**
 * HTTP full-duplex stream over a V8 multiplexed lane with pure payload-byte flow control.
 */
export class PoolStream extends BaseStream {
  private dataCb: ((chunk: Uint8Array) => void) | null = null;
  private endCb: (() => void) | null = null;
  private resetCb: ((err: Error) => void) | null = null;

  private pendingChunks: Array<{ data: Uint8Array; memCost: number }> = [];
  private pendingEnd = false;
  private recvInFlightPayload = 0;
  private recvInFlightMem = 0;
  private deliveredUnackedBytes = 0;
  private deliveredUnackedChunks = 0;
  private deliveredUnackedMem = 0;
  private pendingCreditBytes = 0;
  private pendingCreditChunks = 0;

  async openWithHeaders(headersRaw: Uint8Array, hasBody: boolean): Promise<void> {
    await this.sendRawHeaders(headersRaw, !hasBody);
  }

  onData(cb: (chunk: Uint8Array) => void): void {
    this.dataCb = cb;
    this.drainPending();
  }

  onEnd(cb: () => void): void {
    this.endCb = cb;
    if (this.pendingEnd && this.pendingChunks.length === 0 && !this.terminated) {
      this.fireEnd();
    }
  }

  onReset(cb: (err: Error) => void): void {
    this.resetCb = cb;
    if (this.terminated) {
      cb(this.abortReason ?? new Error('P2P stream reset'));
    }
  }

  /**
   * Consumer acknowledges payload bytes read (pure payload bytes ONLY — fixes C-5!).
   * Releases matching session memory budget AND replenishes wire CREDIT every 128 KiB OR 256 chunks
   * so tiny 13B SSE tokens never stall or reset while paused consumers stay strictly bounded.
   */
  ackConsumed(payloadBytes: number, chunkCount = 1): void {
    if (this.terminated || payloadBytes <= 0) return;
    const ackBytes = Math.min(payloadBytes, this.deliveredUnackedBytes);
    if (ackBytes <= 0) return;
    const ackChunks = Math.min(Math.max(1, chunkCount), this.deliveredUnackedChunks);
    this.deliveredUnackedBytes -= ackBytes;
    this.deliveredUnackedChunks -= ackChunks;

    const memRelease =
      this.deliveredUnackedBytes === 0
        ? this.deliveredUnackedMem
        : Math.min(this.deliveredUnackedMem, ackBytes + ackChunks * INBOUND_CHUNK_OVERHEAD);
    if (memRelease > 0) {
      this.deliveredUnackedMem -= memRelease;
      this.mux.releaseSessionBytes(memRelease);
    }

    if (this.remoteFin) return;
    this.pendingCreditBytes += ackBytes;
    this.pendingCreditChunks += ackChunks;
    if (
      this.pendingCreditBytes >= CREDIT_THRESHOLD_BYTES ||
      this.pendingCreditChunks >= CREDIT_THRESHOLD_CHUNKS
    ) {
      const delta = this.pendingCreditBytes;
      this.pendingCreditBytes = 0;
      this.pendingCreditChunks = 0;
      this.sendCredit(delta);
    }
  }

  async writeBody(data: Uint8Array): Promise<void> {
    if (data.byteLength === 0) return;
    let off = 0;
    while (off < data.byteLength) {
      if (this.terminated || this.localFin) throw new Error('P2P stream closed');
      await this.mux.waitLaneWritable(this.lane);
      const want = Math.min(this.mux.chunkSize, data.byteLength - off);
      const grant = await this.acquireSendWindow(want);
      if (this.terminated || this.localFin) throw new Error('P2P stream closed');
      this.mux.sendLaneFrame(
        this.lane,
        this.streamId,
        FrameType.DATA,
        FrameFlag.NONE,
        data.subarray(off, off + grant)
      );
      off += grant;
    }
  }

  async finishWrite(): Promise<void> {
    if (this.terminated || this.localFin) return;
    await this.mux.waitLaneWritable(this.lane);
    if (this.terminated || this.localFin) return;
    this.localFin = true;
    this.mux.sendLaneFrame(this.lane, this.streamId, FrameType.DATA, FrameFlag.FIN, new Uint8Array(0));
    this.maybeDetach();
  }

  protected onHeaderFin(): void {
    this.remoteFin = true;
    this.maybeDetach();
    if (this.endCb && !this.terminated) {
      this.fireEnd();
    } else {
      this.pendingEnd = true;
    }
  }

  onInboundData(flags: number, payload: Uint8Array): void {
    if (this.terminated || this.remoteFin || !this.hdrComplete) {
      if (!this.hdrComplete && !this.terminated) this.reset(ErrorCode.PROTOCOL_ERROR);
      return;
    }
    const fin = (flags & FrameFlag.FIN) !== 0;
    const plen = payload.byteLength;
    if (plen > 0) {
      const memCost = plen + INBOUND_CHUNK_OVERHEAD;
      if (
        this.recvInFlightMem + this.deliveredUnackedMem + memCost > MAX_STREAM_INBOUND_BYTES ||
        this.pendingChunks.length + this.deliveredUnackedChunks >= MAX_STREAM_INBOUND_CHUNKS
      ) {
        this.reset(ErrorCode.FLOW_CONTROL_ERROR);
        return;
      }
      if (!this.mux.reserveSessionBytes(memCost)) {
        this.reset(ErrorCode.FLOW_CONTROL_ERROR);
        return;
      }
      const copy = new Uint8Array(plen);
      copy.set(payload);
      if (this.dataCb) {
        this.deliveredUnackedBytes += plen;
        this.deliveredUnackedChunks++;
        this.deliveredUnackedMem += memCost;
        this.dataCb(copy);
      } else {
        this.recvInFlightPayload += plen;
        this.recvInFlightMem += memCost;
        this.pendingChunks.push({ data: copy, memCost });
      }
    }
    if (fin) {
      this.remoteFin = true;
      this.maybeDetach();
      if (this.dataCb && this.pendingChunks.length === 0) {
        if (this.endCb && !this.terminated) {
          this.fireEnd();
        } else {
          this.pendingEnd = true;
        }
      } else {
        this.pendingEnd = true;
      }
    }
  }

  onInboundWSChunk(): void {
    this.reset(ErrorCode.PROTOCOL_ERROR);
  }

  onInboundWSClose(): void {
    this.reset(ErrorCode.PROTOCOL_ERROR);
  }

  private fireEnd(): void {
    if (this.terminated || !this.endCb) return;
    this.pendingEnd = false;
    const cb = this.endCb;
    this.endCb = null;
    try {
      cb();
    } finally {
      // P0-2 (G15): Once FIN has been delivered and endCb has finished, no more wire bytes can
      // arrive and closed ReadableStreams never invoke pull(). Always release any unacked tail
      // memory budget so slow downloads never leak PoolMux's 32 MiB session budget.
      if (this.deliveredUnackedMem > 0) {
        const freed = this.deliveredUnackedMem;
        this.deliveredUnackedBytes = 0;
        this.deliveredUnackedChunks = 0;
        this.deliveredUnackedMem = 0;
        this.mux.releaseSessionBytes(freed);
      }
    }
  }

  private drainPending(): void {
    if (!this.dataCb || this.terminated) return;
    while (this.pendingChunks.length > 0 && !this.terminated) {
      const item = this.pendingChunks.shift()!;
      this.recvInFlightPayload = Math.max(0, this.recvInFlightPayload - item.data.byteLength);
      this.recvInFlightMem = Math.max(0, this.recvInFlightMem - item.memCost);
      this.deliveredUnackedBytes += item.data.byteLength;
      this.deliveredUnackedChunks++;
      this.deliveredUnackedMem += item.memCost;
      this.dataCb(item.data);
    }
    if (this.pendingEnd && this.pendingChunks.length === 0 && !this.terminated && this.endCb) {
      this.fireEnd();
    }
  }

  protected cleanupInbound(): void {
    let freed = this.deliveredUnackedMem;
    for (const item of this.pendingChunks) {
      freed += item.memCost;
    }
    this.pendingChunks = [];
    this.recvInFlightPayload = 0;
    this.recvInFlightMem = 0;
    this.deliveredUnackedBytes = 0;
    this.deliveredUnackedChunks = 0;
    this.deliveredUnackedMem = 0;
    this.pendingCreditBytes = 0;
    this.pendingCreditChunks = 0;
    if (freed > 0) this.mux.releaseSessionBytes(freed);
  }

  protected notifyAbort(reason: Error): void {
    // M-10: Never fire onEnd after onReset.
    this.pendingEnd = false;
    this.resetCb?.(reason);
  }
}
