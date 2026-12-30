/**
 * P2PMux V8 TypeScript Multiplexer
 *
 * Unified single-framing multiplexer over:
 *   - 1 chunked control DataChannel (`p2pctrl`, id=0, streamId === 0)
 *   - N pre-negotiated ordered reliable data lanes (`p2p_01`..`p2p_12`) multiplexing both
 *     HTTP (PoolStream) and WebSocket (WSStream) streams by strictly monotonic streamId >= 1.
 *
 * Eliminates:
 *   - C-4: slot reuse Gen collisions (monotonic streamId is never reused)
 *   - C-5: 64B overhead / 8192-chunk wire credit deadlock (pure payload-byte CREDIT + chunk cadence)
 *   - H-5: WSStream preservePendingMessages drop & sessionInboundBytes leak
 *   - M-10: spurious onEnd after onReset & waiter timeout resets
 */

import {
  DEFAULT_CHUNK_SIZE,
  DEFAULT_POOL_SIZE,
  ErrorCode,
  FrameFlag,
  FrameType,
  HEADER_SIZE,
  MAX_CONTROL_CHUNKS,
  MAX_CONTROL_JSON_SIZE,
  MAX_POOL_SIZE,
  MIN_CHUNK_SIZE,
  MIN_NEGOTIATED_MAX_MSG_SIZE,
  decodeFrame,
  decodeGoAwayPayload,
  decodeResetPayload,
  encodeFrame,
  encodeGoAwayPayload,
  isControlFrameType,
  isControlJsonFrameType,
  isStreamFrameType,
  type Frame,
} from './frame';
import {
  DEFAULT_SESSION_MEMORY_BUDGET,
  MAX_CONCURRENT_STREAMS,
  PoolStream,
  SCTP_HIGH_WATER,
  SCTP_LOW_WATER,
  WINDOW_WAIT_TIMEOUT_MS,
  concatChunks,
  type BaseStream,
  type DataChannelLike,
  type DataLane,
  type ManagedStream,
  type StreamMuxHost,
} from './stream';
import { WSStream } from './ws_stream';

export {
  CREDIT_THRESHOLD_BYTES,
  CREDIT_THRESHOLD_CHUNKS,
  DEFAULT_SESSION_MEMORY_BUDGET,
  DEFAULT_STREAM_WINDOW,
  MAX_CONCURRENT_STREAMS,
  MAX_STREAM_INBOUND_BYTES,
  MAX_STREAM_INBOUND_CHUNKS,
  PoolStream,
  SCTP_HIGH_WATER,
  SCTP_LOW_WATER,
  WINDOW_WAIT_TIMEOUT_MS,
  type DataChannelLike,
} from './stream';
export { WSStream, type WSDeliveredMessage } from './ws_stream';

export interface PoolMuxCallbacks {
  onControlFrame?: (frame: Frame) => void;
  onGoAway?: (code: number) => void;
  onProtocolError?: (err: Error) => void;
}

function toUint8Array(data: unknown): Uint8Array | null {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  return null;
}

export class PoolMux implements StreamMuxHost {
  readonly poolSize: number;
  private ctrlDC: DataChannelLike | null = null;
  private ctrlAsmType = 0;
  private ctrlAsmChunks: Uint8Array[] = [];
  private ctrlAsmBytes = 0;

  private lanes: DataLane[] = [];
  private nextStreamId = 1;
  private activeStreams = 0;
  private sessionInboundBytes = 0;
  private _chunkSize = DEFAULT_CHUNK_SIZE;
  private closed = false;
  private callbacks: PoolMuxCallbacks;
  private pingSeq = 1;
  private pingWaiters = new Map<string, { resolve: (ok: boolean) => void; timer: ReturnType<typeof setTimeout> }>();

  constructor(poolSize: number = DEFAULT_POOL_SIZE, callbacks: PoolMuxCallbacks = {}) {
    this.poolSize = Math.max(1, Math.min(poolSize, MAX_POOL_SIZE));
    this.callbacks = callbacks;
    for (let i = 0; i < this.poolSize; i++) {
      this.lanes.push({ id: i, dc: null, streams: new Map(), lowWaiters: [] });
    }
  }

  get chunkSize(): number {
    return this._chunkSize;
  }

  get sessionMemUsed(): number {
    return this.sessionInboundBytes;
  }

  get activeStreamCount(): number {
    return this.activeStreams;
  }

  setMaxMessageSize(mms: number): void {
    if (!Number.isFinite(mms) || mms < MIN_NEGOTIATED_MAX_MSG_SIZE) return;
    const nextChunk = Math.max(MIN_CHUNK_SIZE, Math.min(DEFAULT_CHUNK_SIZE, Math.floor(mms) - HEADER_SIZE));
    if (nextChunk < this._chunkSize) {
      this._chunkSize = nextChunk;
    }
  }

  reserveSessionBytes(n: number): boolean {
    if (n <= 0) return true;
    if (this.sessionInboundBytes + n > DEFAULT_SESSION_MEMORY_BUDGET) {
      return false;
    }
    this.sessionInboundBytes += n;
    return true;
  }

  releaseSessionBytes(n: number): void {
    if (n <= 0) return;
    this.sessionInboundBytes = Math.max(0, this.sessionInboundBytes - n);
  }

  attachControlDC(dc: DataChannelLike): void {
    this.ctrlDC = dc;
    dc.binaryType = 'arraybuffer';
    dc.onmessage = (ev) => {
      const bytes = toUint8Array(ev.data);
      if (bytes) this.handleControlMessage(bytes);
    };
  }

  attachLaneDC(laneIdx: number, dc: DataChannelLike): void {
    const lane = this.lanes[laneIdx];
    if (!lane) return;
    lane.dc = dc;
    dc.binaryType = 'arraybuffer';
    dc.bufferedAmountLowThreshold = SCTP_LOW_WATER;
    dc.onbufferedamountlow = () => {
      const waiters = lane.lowWaiters;
      lane.lowWaiters = [];
      for (const fn of waiters) fn();
    };
    dc.onmessage = (ev) => {
      const bytes = toUint8Array(ev.data);
      if (bytes) this.handleLaneMessage(laneIdx, bytes);
    };
    dc.onclose = () => {
      this.handleLaneClose(laneIdx);
    };
  }

  sendControlFrame(type: number, payload: Uint8Array): void {
    if (this.closed || !this.ctrlDC || this.ctrlDC.readyState !== 'open') {
      throw new Error('control channel not open');
    }
    if (!isControlFrameType(type)) {
      throw new Error(`invalid control frame type: 0x${type.toString(16)}`);
    }
    if (isControlJsonFrameType(type) && payload.byteLength > MAX_CONTROL_JSON_SIZE) {
      throw new RangeError('control JSON payload exceeds 128 KiB');
    }
    if (!isControlJsonFrameType(type) || payload.byteLength <= this._chunkSize) {
      this.ctrlDC.send(encodeFrame(0, type, FrameFlag.NONE, payload));
      return;
    }
    for (let off = 0; off < payload.byteLength; off += this._chunkSize) {
      const end = Math.min(off + this._chunkSize, payload.byteLength);
      const flags = end < payload.byteLength ? FrameFlag.MORE : FrameFlag.NONE;
      this.ctrlDC.send(encodeFrame(0, type, flags, payload.subarray(off, end)));
    }
  }

  sendGoAway(code: number): void {
    try {
      this.sendControlFrame(FrameType.GOAWAY, encodeGoAwayPayload(code));
    } catch {
      // ignore
    }
  }

  /**
   * Sends an 8-byte PING frame and verifies an exact 8-byte PONG echo within timeoutMs.
   * Immediately resolves false if mux closes while in flight.
   */
  ping(timeoutMs = 5_000): Promise<boolean> {
    if (this.closed || !this.ctrlDC || this.ctrlDC.readyState !== 'open') {
      return Promise.resolve(false);
    }
    const seq = this.pingSeq++;
    const payload = new Uint8Array(8);
    const dv = new DataView(payload.buffer);
    dv.setUint32(0, Math.floor(seq / 0x100000000) >>> 0, false);
    dv.setUint32(4, seq >>> 0, false);
    const key = Array.from(payload).join(',');

    return new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => {
        this.pingWaiters.delete(key);
        resolve(false);
      }, timeoutMs);
      this.pingWaiters.set(key, { resolve, timer });
      try {
        this.sendControlFrame(FrameType.PING, payload);
      } catch {
        clearTimeout(timer);
        this.pingWaiters.delete(key);
        resolve(false);
      }
    });
  }

  handleControlMessage(raw: Uint8Array): void {
    if (this.closed) return;
    let f: Frame;
    try {
      f = decodeFrame(raw);
    } catch (err) {
      this.callbacks.onProtocolError?.(err instanceof Error ? err : new Error(String(err)));
      return;
    }
    if (f.streamId !== 0 || !isControlFrameType(f.type)) {
      this.callbacks.onProtocolError?.(new Error('non-control frame on p2pctrl'));
      return;
    }

    if (f.type === FrameType.PING) {
      try {
        this.sendControlFrame(FrameType.PONG, f.payload);
      } catch {
        // ignore
      }
      return;
    }
    if (f.type === FrameType.PONG) {
      const key = Array.from(f.payload).join(',');
      const waiter = this.pingWaiters.get(key);
      if (waiter) {
        clearTimeout(waiter.timer);
        this.pingWaiters.delete(key);
        waiter.resolve(true);
      }
      return;
    }
    if (f.type === FrameType.GOAWAY) {
      try {
        this.callbacks.onGoAway?.(decodeGoAwayPayload(f.payload));
      } catch (err) {
        this.callbacks.onProtocolError?.(err instanceof Error ? err : new Error(String(err)));
      }
      return;
    }

    this.handleControlJsonFrame(f);
  }

  private handleControlJsonFrame(f: Frame): void {
    const hasMore = (f.flags & FrameFlag.MORE) !== 0;
    if (this.ctrlAsmType === 0) {
      if (!hasMore) {
        if (f.payload.byteLength > MAX_CONTROL_JSON_SIZE) {
          this.callbacks.onProtocolError?.(new Error('control frame exceeds 128 KiB'));
          return;
        }
        this.callbacks.onControlFrame?.(f);
        return;
      }
      this.ctrlAsmType = f.type;
      this.ctrlAsmChunks = [new Uint8Array(f.payload)];
      this.ctrlAsmBytes = f.payload.byteLength;
      return;
    }

    if (f.type !== this.ctrlAsmType) {
      this.resetCtrlAsm();
      this.callbacks.onProtocolError?.(new Error('interleaved control JSON frame'));
      return;
    }
    this.ctrlAsmChunks.push(new Uint8Array(f.payload));
    this.ctrlAsmBytes += f.payload.byteLength;
    if (this.ctrlAsmChunks.length > MAX_CONTROL_CHUNKS || this.ctrlAsmBytes > MAX_CONTROL_JSON_SIZE) {
      this.resetCtrlAsm();
      this.callbacks.onProtocolError?.(new Error('assembled control JSON exceeds limit'));
      return;
    }
    if (hasMore) return;

    const assembled = concatChunks(this.ctrlAsmChunks, this.ctrlAsmBytes);
    const type = this.ctrlAsmType;
    this.resetCtrlAsm();
    this.callbacks.onControlFrame?.({ streamId: 0, type, flags: FrameFlag.NONE, payload: assembled });
  }

  private resetCtrlAsm(): void {
    this.ctrlAsmType = 0;
    this.ctrlAsmChunks = [];
    this.ctrlAsmBytes = 0;
  }

  handleLaneMessage(laneIdx: number, raw: Uint8Array): void {
    if (this.closed) return;
    const lane = this.lanes[laneIdx];
    if (!lane) return;
    let f: Frame;
    try {
      f = decodeFrame(raw);
    } catch (err) {
      this.callbacks.onProtocolError?.(err instanceof Error ? err : new Error(String(err)));
      return;
    }
    if (f.streamId === 0 || !isStreamFrameType(f.type)) {
      this.callbacks.onProtocolError?.(new Error('invalid stream frame on data lane'));
      return;
    }

    const st = lane.streams.get(f.streamId);
    if (!st) return; // Silently ignore late frames for already-closed streams (HTTP/2 semantics).

    switch (f.type) {
      case FrameType.HEADERS:
        st.onInboundHeaders(f.flags, f.payload);
        break;
      case FrameType.DATA:
        st.onInboundData(f.flags, f.payload);
        break;
      case FrameType.WS_TEXT:
      case FrameType.WS_BINARY:
        st.onInboundWSChunk(f.type, (f.flags & FrameFlag.MSG_FIN) !== 0, f.payload);
        break;
      case FrameType.WS_CLOSE:
        st.onInboundWSClose(f.payload);
        break;
      case FrameType.CREDIT:
        st.onInboundCredit(new DataView(f.payload.buffer, f.payload.byteOffset, 4).getUint32(0, false));
        break;
      case FrameType.RESET:
        st.onPeerReset(decodeResetPayload(f.payload));
        break;
    }
  }

  handleLaneClose(laneIdx: number): void {
    const lane = this.lanes[laneIdx];
    if (!lane) return;
    lane.dc = null;
    const waiters = lane.lowWaiters;
    lane.lowWaiters = [];
    for (const fn of waiters) fn();

    const victims = Array.from(lane.streams.values());
    lane.streams.clear();
    for (const st of victims) {
      st.abortLocal(new Error('data lane closed'));
    }
  }

  private pickLane(): DataLane {
    let best: DataLane | null = null;
    let bestLoad = Infinity;
    let bestBuf = Infinity;
    for (const lane of this.lanes) {
      if (!lane.dc || lane.dc.readyState !== 'open') continue;
      const load = lane.streams.size;
      const buf = lane.dc.bufferedAmount;
      if (load < bestLoad || (load === bestLoad && buf < bestBuf)) {
        bestLoad = load;
        bestBuf = buf;
        best = lane;
        if (load === 0 && buf === 0) break;
      }
    }
    if (!best) throw new Error('No open P2P data lane available');
    return best;
  }

  async waitLaneWritable(lane: DataLane): Promise<void> {
    if (this.closed || !lane.dc || lane.dc.readyState !== 'open') {
      throw new Error('data lane not open');
    }
    if (lane.dc.bufferedAmount < SCTP_HIGH_WATER) return;
    const deadline = Date.now() + WINDOW_WAIT_TIMEOUT_MS;
    while (!this.closed && lane.dc && lane.dc.readyState === 'open' && lane.dc.bufferedAmount > SCTP_LOW_WATER) {
      const rem = deadline - Date.now();
      if (rem <= 0) throw new Error('SCTP backpressure write timeout');
      await new Promise<void>((resolve) => {
        const done = () => {
          clearTimeout(timer);
          resolve();
        };
        const timer = setTimeout(() => {
          const idx = lane.lowWaiters.indexOf(done);
          if (idx >= 0) lane.lowWaiters.splice(idx, 1);
          resolve();
        }, Math.min(25, rem));
        lane.lowWaiters.push(done);
      });
    }
  }

  sendLaneFrame(lane: DataLane, streamId: number, type: number, flags: number, payload: Uint8Array): void {
    if (this.closed || !lane.dc || lane.dc.readyState !== 'open') {
      throw new Error('data lane not open');
    }
    lane.dc.send(encodeFrame(streamId, type, flags, payload));
  }

  detachStream(lane: DataLane, streamId: number, st: ManagedStream): void {
    if (lane.streams.get(streamId) === st) {
      lane.streams.delete(streamId);
    }
    this.activeStreams = Math.max(0, this.activeStreams - 1);
  }

  private allocateStreamId(): number {
    if (this.nextStreamId >= 0xfffffff0) {
      throw new Error('stream ID space exhausted; reconnect required');
    }
    return this.nextStreamId++;
  }

  private async openManagedStream<T extends BaseStream>(
    create: (lane: DataLane, streamId: number) => T,
    sendHeaders: (stream: T) => Promise<void>
  ): Promise<T> {
    if (this.closed) throw new Error('PoolMux is closed');
    if (this.activeStreams >= MAX_CONCURRENT_STREAMS) {
      throw new Error('max concurrent P2P streams reached');
    }
    const lane = this.pickLane();
    await this.waitLaneWritable(lane);
    if (this.closed) throw new Error('PoolMux is closed');
    if (this.activeStreams >= MAX_CONCURRENT_STREAMS) {
      throw new Error('max concurrent P2P streams reached');
    }
    const streamId = this.allocateStreamId();
    const st = create(lane, streamId);
    lane.streams.set(streamId, st);
    this.activeStreams++;
    try {
      await sendHeaders(st);
      return st;
    } catch (err) {
      if (st.hasSentAnyHeaderFrame()) {
        st.reset(ErrorCode.CANCEL);
      } else {
        st.abortLocal(err instanceof Error ? err : new Error(String(err)));
      }
      throw err;
    }
  }

  openHTTPStream(headersRaw: Uint8Array, hasBody: boolean): Promise<PoolStream> {
    return this.openManagedStream(
      (lane, streamId) => new PoolStream(this, lane, streamId),
      (st) => st.openWithHeaders(headersRaw, hasBody)
    );
  }

  openWSStream(headersRaw: Uint8Array): Promise<WSStream> {
    return this.openManagedStream(
      (lane, streamId) => new WSStream(this, lane, streamId),
      (st) => st.openWithHeaders(headersRaw)
    );
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    this.resetCtrlAsm();
    for (const [, w] of this.pingWaiters) {
      clearTimeout(w.timer);
      w.resolve(false);
    }
    this.pingWaiters.clear();
    if (this.ctrlDC) {
      try {
        this.ctrlDC.close();
      } catch {
        // ignore
      }
      this.ctrlDC = null;
    }
    for (let i = 0; i < this.lanes.length; i++) {
      const dc = this.lanes[i].dc;
      this.handleLaneClose(i);
      if (dc) {
        try {
          dc.close();
        } catch {
          // ignore
        }
      }
    }
  }
}
