/**
 * P2PMux V8 Streaming WebSocket Stream (WSStream)
 *
 * Carries framed WebSocket text/binary/close over a V8 multiplexed data lane with:
 *   - Strict callback-order invariant (`onMessage` drains all pending messages before `onClose`)
 *   - >16 MiB message self-check emitting clean 1009 close & releasing session memory
 *   - Bounded outbound serialization queue and `MAX_WS_MESSAGE_CHUNKS` enforcement
 *   - Deferred payload-byte CREDIT accounting while consumer callbacks are detached
 */

import {
  ErrorCode,
  FrameFlag,
  FrameType,
  MAX_WS_MESSAGE_BYTES,
  MAX_WS_MESSAGE_CHUNKS,
  decodeWSClosePayload,
  encodeWSClosePayload,
} from './frame';
import {
  BaseStream,
  CREDIT_THRESHOLD_BYTES,
  CREDIT_THRESHOLD_CHUNKS,
  INBOUND_CHUNK_OVERHEAD,
  concatChunks,
} from './stream';

const utf8Enc = new TextEncoder();
const utf8Dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

export type WSDeliveredMessage = { isBinary: boolean; data: string | Uint8Array };

/**
 * Streaming WebSocket over a V8 multiplexed lane (zero dynamic DCEP channel, fixes H-5!).
 */
export class WSStream extends BaseStream {
  private msgCb: ((msg: WSDeliveredMessage) => void) | null = null;
  private closeCb: ((code: number, reason: string, wasClean: boolean) => void) | null = null;

  private asmOp = 0;
  private asmChunks: Uint8Array[] = [];
  private asmBytes = 0;
  private asmMemCost = 0;
  private asmChunkCount = 0;
  private asmDeferredCreditBytes = 0;
  private asmDeferredCreditChunks = 0;

  private pendingMsgs: Array<{
    msg: WSDeliveredMessage;
    memCost: number;
    deferredCreditBytes: number;
    deferredCreditChunks: number;
  }> = [];
  private terminalClose: { code: number; reason: string; wasClean: boolean; delivered: boolean } | null = null;
  private remoteCloseReceived = false;
  private consumedBytes = 0;
  private consumedChunks = 0;
  private writeChain: Promise<void> = Promise.resolve();
  private pendingSends = 0;
  private pendingSendBytes = 0;
  private closeRequested = false;

  private recordConsumed(bytes: number, chunks: number): void {
    if (bytes <= 0 && chunks <= 0) return;
    this.consumedBytes += bytes;
    this.consumedChunks += chunks;
    if (
      this.consumedBytes >= CREDIT_THRESHOLD_BYTES ||
      this.consumedChunks >= CREDIT_THRESHOLD_CHUNKS
    ) {
      const delta = this.consumedBytes;
      this.consumedBytes = 0;
      this.consumedChunks = 0;
      if (delta > 0) this.sendCredit(delta);
    }
  }

  private resetWsAssembly(): void {
    this.asmOp = 0;
    this.asmChunks = [];
    this.asmBytes = 0;
    this.asmMemCost = 0;
    this.asmChunkCount = 0;
    this.asmDeferredCreditBytes = 0;
    this.asmDeferredCreditChunks = 0;
  }

  private releasePartialAssembly(): void {
    if (this.asmMemCost > 0) {
      this.mux.releaseSessionBytes(this.asmMemCost);
      this.resetWsAssembly();
    }
  }

  async openWithHeaders(headersRaw: Uint8Array): Promise<void> {
    await this.sendRawHeaders(headersRaw, false);
  }

  onMessage(cb: (msg: WSDeliveredMessage) => void): void {
    this.msgCb = cb;
    // H-5a: Drain ALL queued messages even if remoteCloseReceived === true (only stop if hard-destroyed!).
    while (this.pendingMsgs.length > 0 && !this.terminated) {
      const item = this.pendingMsgs.shift()!;
      this.mux.releaseSessionBytes(item.memCost);
      if (!this.remoteCloseReceived) {
        this.recordConsumed(item.deferredCreditBytes, item.deferredCreditChunks);
      }
      cb(item.msg);
    }
    // P0-4: Flush any deferred credit accumulated by an in-progress partial message sitting in
    // asmChunks while pendingMsgs was non-empty; otherwise the sender's window stays at 0 until 30s timeout!
    if (
      !this.remoteCloseReceived &&
      !this.terminated &&
      (this.asmDeferredCreditBytes > 0 || this.asmDeferredCreditChunks > 0)
    ) {
      const dBytes = this.asmDeferredCreditBytes;
      const dChunks = this.asmDeferredCreditChunks;
      this.asmDeferredCreditBytes = 0;
      this.asmDeferredCreditChunks = 0;
      this.recordConsumed(dBytes, dChunks);
    }
    this.tryDeliverClose();
  }

  onClose(cb: (code: number, reason: string, wasClean: boolean) => void): void {
    this.closeCb = cb;
    if (this.terminalClose) {
      this.tryDeliverClose();
      return;
    }
    if (this.terminated) {
      cb(1006, this.abortReason?.message || 'P2P stream reset', false);
    }
  }

  sendMessage(data: string | Uint8Array): Promise<void> {
    if (this.terminated || this.localFin || this.closeRequested) {
      return Promise.reject(new Error('WebSocket stream closed'));
    }
    const isBinary = data instanceof Uint8Array;
    const raw = isBinary ? data : utf8Enc.encode(data);
    return this.enqueueSend(isBinary, raw);
  }

  sendTextBytes(utf8Bytes: Uint8Array): Promise<void> {
    return this.enqueueSend(false, utf8Bytes);
  }

  private enqueueSend(isBinary: boolean, raw: Uint8Array): Promise<void> {
    if (this.terminated || this.localFin || this.closeRequested) {
      return Promise.reject(new Error('WebSocket stream closed'));
    }
    if (raw.byteLength > MAX_WS_MESSAGE_BYTES) {
      return Promise.reject(new RangeError('WebSocket message exceeds 16 MiB'));
    }
    if (this.pendingSendBytes + raw.byteLength > MAX_WS_MESSAGE_BYTES) {
      return Promise.reject(new RangeError('WebSocket outbound queue exceeds 16 MiB'));
    }
    // Serialize multi-chunk message sends internally so concurrent callers can never interleave frames.
    this.pendingSends++;
    this.pendingSendBytes += raw.byteLength;
    const run = this.writeChain
      .then(() => this.sendMessageSerialized(isBinary, raw))
      .finally(() => {
        this.pendingSends--;
        this.pendingSendBytes = Math.max(0, this.pendingSendBytes - raw.byteLength);
      });
    this.writeChain = run.catch(() => {});
    return run;
  }

  private async sendMessageSerialized(isBinary: boolean, raw: Uint8Array): Promise<void> {
    if (this.terminated || this.localFin) throw new Error('WebSocket stream closed');
    const op = isBinary ? FrameType.WS_BINARY : FrameType.WS_TEXT;
    if (raw.byteLength === 0) {
      await this.mux.waitLaneWritable(this.lane);
      if (this.terminated || this.localFin) throw new Error('WebSocket stream closed');
      this.mux.sendLaneFrame(this.lane, this.streamId, op, FrameFlag.MSG_FIN, raw);
      return;
    }

    let off = 0;
    while (off < raw.byteLength) {
      if (this.terminated || this.localFin) throw new Error('WebSocket stream closed');
      await this.mux.waitLaneWritable(this.lane);
      const want = Math.min(this.mux.chunkSize, raw.byteLength - off);
      const grant = await this.acquireSendWindow(want);
      if (this.terminated || this.localFin) throw new Error('WebSocket stream closed');
      const isLast = off + grant >= raw.byteLength;
      this.mux.sendLaneFrame(
        this.lane,
        this.streamId,
        op,
        isLast ? FrameFlag.MSG_FIN : FrameFlag.NONE,
        raw.subarray(off, off + grant)
      );
      off += grant;
    }
  }

  private emitCloseNow(code: number, reason: string): void {
    if (this.terminated || this.localFin) return;
    this.localFin = true;
    this.failWindowWaiters(new Error('WebSocket stream closed'));
    try {
      this.mux.sendLaneFrame(
        this.lane,
        this.streamId,
        FrameType.WS_CLOSE,
        FrameFlag.NONE,
        encodeWSClosePayload(code, reason)
      );
    } catch {
      // ignore
    }
    this.maybeDetach();
  }

  close(code = 1000, reason = ''): void {
    if (this.terminated || this.localFin || this.closeRequested) return;
    this.closeRequested = true;
    if (this.pendingSends === 0) {
      this.emitCloseNow(code, reason);
      return;
    }
    // P2-2: Wait for in-flight multi-chunk sendMessage() frames to flush before emitting WS_CLOSE.
    const flushClose = () => this.emitCloseNow(code, reason);
    this.writeChain = this.writeChain.then(flushClose, flushClose);
  }

  protected onHeaderFin(): void {
    // Non-101 WS error response with FlagFin.
    this.remoteFin = true;
    this.remoteCloseReceived = true;
    this.maybeDetach();
  }

  onInboundData(): void {
    this.reset(ErrorCode.PROTOCOL_ERROR);
  }

  private handleOversizeWsMessage(): void {
    // H-5c / BUG-07: Unconditionally send 1009 immediately, release partial assembly, and
    // report CloseEvent(1009, ..., true) (preserving queued messages / deferred onClose) rather than 1006.
    if (!this.localFin) {
      this.closeRequested = true;
      this.emitCloseNow(1009, 'message exceeds 16 MiB');
    }
    this.remoteCloseReceived = true;
    this.remoteFin = true;
    this.releasePartialAssembly();
    this.maybeDetach();
    if (!this.terminalClose) {
      this.terminalClose = { code: 1009, reason: 'message exceeds 16 MiB', wasClean: true, delivered: false };
    }
    this.tryDeliverClose();
  }

  private deliverAssembledWsMessage(): void {
    const assembled = concatChunks(this.asmChunks, this.asmBytes);
    const totalMemCost = this.asmMemCost;
    const deferredBytes = this.asmDeferredCreditBytes;
    const deferredChunks = this.asmDeferredCreditChunks;
    const isBinary = this.asmOp === FrameType.WS_BINARY;
    this.resetWsAssembly();

    let msg: WSDeliveredMessage;
    if (isBinary) {
      msg = { isBinary: true, data: assembled };
    } else {
      try {
        msg = { isBinary: false, data: utf8Dec.decode(assembled) };
      } catch {
        this.mux.releaseSessionBytes(totalMemCost);
        this.reset(ErrorCode.PROTOCOL_ERROR);
        return;
      }
    }

    if (this.msgCb) {
      this.mux.releaseSessionBytes(totalMemCost);
      if (deferredBytes > 0 || deferredChunks > 0) {
        this.recordConsumed(deferredBytes, deferredChunks);
      }
      this.msgCb(msg);
    } else {
      this.pendingMsgs.push({
        msg,
        memCost: totalMemCost,
        deferredCreditBytes: deferredBytes,
        deferredCreditChunks: deferredChunks,
      });
    }
  }

  onInboundWSChunk(op: number, fin: boolean, payload: Uint8Array): void {
    if (this.terminated || this.remoteCloseReceived || !this.hdrComplete) {
      if (!this.hdrComplete && !this.terminated) this.reset(ErrorCode.PROTOCOL_ERROR);
      return;
    }
    if (this.asmOp !== 0 && this.asmOp !== op) {
      this.reset(ErrorCode.PROTOCOL_ERROR);
      return;
    }
    if (this.asmChunkCount + 1 > MAX_WS_MESSAGE_CHUNKS) {
      this.reset(ErrorCode.FRAME_SIZE_ERROR);
      return;
    }
    const plen = payload.byteLength;
    if (this.asmBytes + plen > MAX_WS_MESSAGE_BYTES) {
      this.handleOversizeWsMessage();
      return;
    }
    const memCost = plen + INBOUND_CHUNK_OVERHEAD;
    if (!this.mux.reserveSessionBytes(memCost)) {
      this.reset(ErrorCode.FLOW_CONTROL_ERROR);
      return;
    }
    this.asmOp = op;
    this.asmChunkCount++;
    if (plen > 0) {
      const copy = new Uint8Array(plen);
      copy.set(payload);
      this.asmChunks.push(copy);
      this.asmBytes += plen;
    }
    this.asmMemCost += memCost;

    // Replenish pure payload-byte CREDIT immediately only when an active consumer is attached
    // (or during the first streaming message before any message queues in pendingMsgs).
    // Otherwise track exact deferred credit on the in-progress assembly so onMessage() flushes it!
    const immediateCredit = this.msgCb !== null || this.pendingMsgs.length === 0;
    if (plen > 0) {
      if (immediateCredit) {
        this.recordConsumed(plen, 1);
      } else {
        this.asmDeferredCreditBytes += plen;
        this.asmDeferredCreditChunks += 1;
      }
    }

    if (fin) {
      this.deliverAssembledWsMessage();
    }
  }

  onInboundWSClose(payload: Uint8Array): void {
    if (this.terminated || this.remoteCloseReceived) return;
    if (!this.hdrComplete) {
      this.reset(ErrorCode.PROTOCOL_ERROR);
      return;
    }
    let code = 1000;
    let reason = '';
    try {
      const dec = decodeWSClosePayload(payload);
      code = dec.code;
      reason = dec.reason;
    } catch {
      this.reset(ErrorCode.PROTOCOL_ERROR);
      return;
    }
    this.remoteCloseReceived = true;
    this.remoteFin = true;
    // Free any half-assembled incomplete message immediately.
    this.releasePartialAssembly();
    this.maybeDetach();
    if (!this.terminalClose) {
      this.terminalClose = { code, reason, wasClean: true, delivered: false };
    }
    this.tryDeliverClose();
  }

  private tryDeliverClose(): void {
    const cl = this.terminalClose;
    if (!cl || cl.delivered || !this.closeCb || this.pendingMsgs.length > 0) {
      return;
    }
    cl.delivered = true;
    const wasTerminated = this.terminated;
    this.terminated = true;
    if (!wasTerminated) {
      this.failWindowWaiters(new Error('WebSocket stream closed'));
      this.cleanupInbound();
      this.detach();
    }
    this.closeCb(cl.code, cl.reason, cl.wasClean);
  }

  protected cleanupInbound(): void {
    let freed = this.asmMemCost;
    this.resetWsAssembly();
    for (const item of this.pendingMsgs) {
      freed += item.memCost;
    }
    this.pendingMsgs = [];
    if (freed > 0) this.mux.releaseSessionBytes(freed);
  }

  protected notifyAbort(reason: Error): void {
    // Hard abort/reset supersedes any undelivered remote close because unread messages may have been dropped.
    this.terminalClose = {
      code: 1006,
      reason: reason.message || 'P2P stream reset',
      wasClean: false,
      delivered: false,
    };
    this.tryDeliverClose();
  }
}
