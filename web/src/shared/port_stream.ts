/**
 * Shared Per-Request MessagePort Body Stream Adapters
 * - Single source of truth for Transferable ReadableStream fast path AND pull-throttled
 *   ArrayBuffer chunked fallback (Safari 17–26.x) shared across Portal and Service Worker.
 * - Eliminates duplicated buffer conversion helpers and keeps TunnelBridge / stream_bridge
 *   focused on request orchestration rather than low-level chunk state machines.
 */

import { ErrorCode } from '../protocol/frame';
import type { PoolStream } from '../protocol/mux';
import type { HeaderField } from '../protocol/tlv';
import {
  setTransferableReadableStreamSupport,
  supportsTransferableReadableStream,
  type CookieDelta,
} from './ipc';

export const DOWNLOAD_STREAM_HWM_BYTES = 512 * 1024;

export function toUint8Chunk(chunk: unknown): Uint8Array | null {
  if (chunk instanceof Uint8Array) return chunk;
  if (ArrayBuffer.isView(chunk)) {
    return new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
  }
  if (chunk instanceof ArrayBuffer) return new Uint8Array(chunk);
  return null;
}

export function toTransferableArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return bytes.buffer;
  }
  return bytes.slice().buffer;
}

// ---- Service Worker Side Adapters ----

/**
 * Pull-driven upload sender (SW -> Portal) for browsers without Transferable ReadableStream.
 * Reads one chunk from `bodyStream` per inbound `REQ_PULL` and transfers its ArrayBuffer.
 */
export class ChunkedPortUploadSender {
  private reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  private closed = false;

  constructor(
    private readonly bodyStream: ReadableStream<Uint8Array>,
    private readonly port: MessagePort,
    private readonly onActivity: () => void
  ) {}

  pumpNext(): void {
    if (this.closed) return;
    if (!this.reader) {
      try {
        this.reader = this.bodyStream.getReader();
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Unable to lock upload body';
        this.safePost({ type: 'REQ_ERROR', message });
        return;
      }
    }
    const reader = this.reader;
    void reader
      .read()
      .then(({ done, value }) => {
        if (this.closed) return;
        this.onActivity();
        if (done) {
          this.reader = null;
          try {
            reader.releaseLock();
          } catch {
            // ignore
          }
          this.safePost({ type: 'REQ_END' });
          return;
        }
        if (!value || value.byteLength === 0) {
          this.pumpNext();
          return;
        }
        const ab = toTransferableArrayBuffer(value);
        try {
          this.port.postMessage({ type: 'REQ_CHUNK', data: ab }, [ab]);
        } catch {
          // ignore if port closed
        }
      })
      .catch((err) => {
        if (this.closed) return;
        this.reader = null;
        const message = err instanceof Error ? err.message : 'Upload body read failed';
        this.safePost({ type: 'REQ_ERROR', message });
      });
  }

  cancel(): void {
    if (this.closed) return;
    this.closed = true;
    const r = this.reader;
    this.reader = null;
    if (r) {
      void r.cancel().catch(() => {});
    } else {
      void this.bodyStream.cancel().catch(() => {});
    }
  }

  private safePost(msg: unknown): void {
    try {
      this.port.postMessage(msg);
    } catch {
      // ignore
    }
  }
}

/**
 * Pull-throttled download receiver (Portal -> SW) for browsers without Transferable ReadableStream.
 * Exposes a standard `ReadableStream<Uint8Array>` and emits `RESP_PULL` credit back over `port`.
 */
export class ChunkedPortDownloadReceiver {
  readonly stream: ReadableStream<Uint8Array>;
  private ctrl: ReadableStreamDefaultController<Uint8Array> | null = null;
  private unackedBytes = 0;
  private unackedChunks = 0;
  private finished = false;

  constructor(
    private readonly port: MessagePort,
    private readonly onCancel: () => void
  ) {
    const qs =
      typeof ByteLengthQueuingStrategy === 'function'
        ? new ByteLengthQueuingStrategy({ highWaterMark: DOWNLOAD_STREAM_HWM_BYTES })
        : undefined;
    this.stream = new ReadableStream<Uint8Array>(
      {
        start: (controller) => {
          this.ctrl = controller;
        },
        pull: () => {
          this.flushPull();
        },
        cancel: () => {
          this.finished = true;
          this.ctrl = null;
          this.onCancel();
        },
      },
      qs
    );
  }

  enqueue(rawData: unknown): boolean {
    if (this.finished || !this.ctrl) return false;
    const bytes = toUint8Chunk(rawData);
    if (!bytes) return true;
    try {
      this.ctrl.enqueue(bytes);
      this.unackedBytes += bytes.byteLength;
      this.unackedChunks++;
      if ((this.ctrl.desiredSize ?? 1) > 0) {
        this.flushPull();
      }
      return true;
    } catch {
      this.finished = true;
      this.ctrl = null;
      return false;
    }
  }

  close(): void {
    if (this.finished) return;
    this.finished = true;
    const c = this.ctrl;
    this.ctrl = null;
    if (c) {
      try {
        c.close();
      } catch {
        // ignore
      }
    }
  }

  error(err: Error): void {
    if (this.finished) return;
    this.finished = true;
    const c = this.ctrl;
    this.ctrl = null;
    if (c) {
      try {
        c.error(err);
      } catch {
        // ignore
      }
    }
  }

  private flushPull(): void {
    if (this.finished || this.unackedBytes <= 0) return;
    const bytes = this.unackedBytes;
    const chunks = this.unackedChunks;
    this.unackedBytes = 0;
    this.unackedChunks = 0;
    try {
      this.port.postMessage({ type: 'RESP_PULL', bytes, chunks });
    } catch {
      // ignore
    }
  }
}

// ---- Portal Side Adapters ----

export interface UploadPumpHandle {
  cancel: () => void;
}

/**
 * Pumps a transferred ReadableStream (SW -> Portal) directly into a P2PMux PoolStream.
 */
export function startTransferredUploadPump(
  bodyStream: ReadableStream<Uint8Array>,
  stream: PoolStream,
  isClosed: () => boolean,
  onError: (status: number, reason: string, resetCode: number) => void
): UploadPumpHandle {
  let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  let cancelled = false;

  void (async () => {
    try {
      reader = bodyStream.getReader();
      while (!cancelled && !isClosed() && !stream.isClosed) {
        const { done, value } = await reader.read();
        if (done) {
          if (!cancelled && !isClosed() && !stream.isClosed) {
            await stream.finishWrite();
          }
          return;
        }
        const bytes = toUint8Chunk(value);
        if (!bytes) {
          onError(400, 'Invalid request body chunk type', ErrorCode.PROTOCOL_ERROR);
          return;
        }
        if (bytes.byteLength === 0) continue;
        await stream.writeBody(bytes);
      }
    } catch (err) {
      if (!cancelled && !isClosed() && !stream.isClosed) {
        const isAbort =
          typeof err === 'object' &&
          err !== null &&
          (err as { name?: unknown }).name === 'AbortError';
        const reason =
          err instanceof Error
            ? err.message
            : typeof err === 'object' &&
                err !== null &&
                typeof (err as { message?: unknown }).message === 'string'
              ? String((err as { message: string }).message)
              : 'Upload stream write failed';
        onError(502, reason, isAbort ? ErrorCode.CANCEL : ErrorCode.INTERNAL_ERROR);
      }
    } finally {
      const r = reader;
      reader = null;
      if (r) {
        try {
          r.releaseLock();
        } catch {
          // ignore
        }
      }
    }
  })();

  return {
    cancel() {
      if (cancelled) return;
      cancelled = true;
      if (reader) {
        const r = reader;
        reader = null;
        void r.cancel().catch(() => {});
      } else {
        void bodyStream.cancel().catch(() => {});
      }
    },
  };
}

/**
 * Serializes pull-driven `REQ_CHUNK` / `REQ_END` messages (SW -> Portal) into a PoolStream,
 * emitting `REQ_PULL` only after each `writeBody()` completes under SCTP + CREDIT backpressure.
 */
export class ChunkedPortUploadWriter {
  private chain: Promise<void> = Promise.resolve();
  private closed = false;

  constructor(
    private readonly stream: PoolStream,
    private readonly reqPort: MessagePort,
    private readonly isClosed: () => boolean,
    private readonly onError: (status: number, reason: string, resetCode: number) => void
  ) {}

  requestInitialChunk(): boolean {
    try {
      this.reqPort.postMessage({ type: 'REQ_PULL' });
      return true;
    } catch {
      return false;
    }
  }

  pushChunk(rawData: unknown): void {
    if (this.closed || this.isClosed() || this.stream.isClosed) return;
    const bytes = toUint8Chunk(rawData);
    if (!bytes) {
      this.onError(400, 'Invalid request body chunk type', ErrorCode.PROTOCOL_ERROR);
      return;
    }
    this.chain = this.chain.then(async () => {
      if (this.closed || this.isClosed() || this.stream.isClosed) return;
      try {
        if (bytes.byteLength > 0) {
          await this.stream.writeBody(bytes);
        }
        if (!this.closed && !this.isClosed() && !this.stream.isClosed) {
          try {
            this.reqPort.postMessage({ type: 'REQ_PULL' });
          } catch {
            // ignore
          }
        }
      } catch (err) {
        if (!this.closed && !this.isClosed() && !this.stream.isClosed) {
          const reason = err instanceof Error ? err.message : 'Upload stream write failed';
          this.onError(502, reason, ErrorCode.INTERNAL_ERROR);
        }
      }
    });
  }

  finish(): void {
    if (this.closed || this.isClosed() || this.stream.isClosed) return;
    this.chain = this.chain.then(async () => {
      if (this.closed || this.isClosed() || this.stream.isClosed) return;
      try {
        await this.stream.finishWrite();
      } catch (err) {
        if (!this.closed && !this.isClosed() && !this.stream.isClosed) {
          const reason = err instanceof Error ? err.message : 'Upload stream finish failed';
          this.onError(502, reason, ErrorCode.INTERNAL_ERROR);
        }
      }
    });
  }

  cancel(): void {
    this.closed = true;
  }
}

export interface DownloadPipeMeta {
  status: number;
  respFlags: number;
  headers: HeaderField[];
  cookieDeltas: CookieDelta[];
}

export interface DownloadPipeCallbacks {
  isClosed: () => boolean;
  closeBoth: (resetCode?: number, sendDone?: boolean) => void;
  failReqPort: (status: number, message: string) => void;
  setOnRespPull: (fn: ((bytes: number, chunks: number) => void) | null) => void;
  onLog?: (line: string) => void;
}

/**
 * Pipes a P2PMux PoolStream response body to the Service Worker over `reqPort`, preferring
 * zero-copy Transferable ReadableStream and transparently downgrading to pull-throttled
 * ArrayBuffer chunks when unsupported (e.g. Safari 17–26.x).
 */
export function pipePoolStreamToPort(
  stream: PoolStream,
  reqPort: MessagePort,
  meta: DownloadPipeMeta,
  cb: DownloadPipeCallbacks
): void {
  const startChunkedDownload = () => {
    try {
      reqPort.postMessage({
        type: 'RESP_START',
        status: meta.status,
        respFlags: meta.respFlags,
        headers: meta.headers,
        cookieDeltas: meta.cookieDeltas,
        hasBody: true,
        chunkedBody: true,
      });
    } catch {
      cb.closeBoth(ErrorCode.CANCEL, false);
      return;
    }

    cb.setOnRespPull((bytes, chunks) => {
      if (!cb.isClosed()) {
        stream.ackConsumed(bytes, chunks);
      }
    });

    stream.onData((chunk) => {
      if (cb.isClosed()) return;
      const ab = toTransferableArrayBuffer(chunk);
      try {
        reqPort.postMessage({ type: 'RESP_CHUNK', data: ab }, [ab]);
      } catch {
        cb.closeBoth(ErrorCode.CANCEL, false);
      }
    });

    stream.onEnd(() => {
      cb.closeBoth(undefined, true);
    });

    stream.onReset((err) => {
      if (!cb.isClosed()) {
        cb.onLog?.(`[Bridge] HTTP chunked response reset: ${err.message}`);
        cb.failReqPort(502, 'Gateway stream error');
        cb.closeBoth();
      }
    });
  };

  if (!supportsTransferableReadableStream()) {
    startChunkedDownload();
    return;
  }

  let streamController: ReadableStreamDefaultController<Uint8Array> | null = null;
  let unackedBytes = 0;
  let unackedChunks = 0;

  const flushCredit = () => {
    if (unackedBytes > 0) {
      const b = unackedBytes;
      const c = unackedChunks;
      unackedBytes = 0;
      unackedChunks = 0;
      stream.ackConsumed(b, c);
    }
  };

  const queuingStrategy =
    typeof ByteLengthQueuingStrategy === 'function'
      ? new ByteLengthQueuingStrategy({ highWaterMark: DOWNLOAD_STREAM_HWM_BYTES })
      : undefined;

  const respBodyStream = new ReadableStream<Uint8Array>(
    {
      start(controller) {
        streamController = controller;
      },
      pull() {
        flushCredit();
      },
      cancel() {
        streamController = null;
        // Emit RESP_DONE so SW's event.waitUntil(tunnelResp.done) & localPort never hang.
        cb.closeBoth(ErrorCode.CANCEL, true);
      },
    },
    queuingStrategy
  );

  // Post RESP_START BEFORE attaching stream.onData/onEnd so buffered single-chunk responses
  // never fire onEnd -> RESP_DONE ahead of RESP_START.
  try {
    reqPort.postMessage(
      {
        type: 'RESP_START',
        status: meta.status,
        respFlags: meta.respFlags,
        headers: meta.headers,
        cookieDeltas: meta.cookieDeltas,
        hasBody: true,
        bodyStream: respBodyStream,
      },
      [respBodyStream as unknown as Transferable]
    );
  } catch {
    streamController = null;
    setTransferableReadableStreamSupport(false);
    if (!cb.isClosed()) {
      startChunkedDownload();
    }
    return;
  }

  stream.onData((chunk) => {
    if (cb.isClosed() || !streamController) return;
    try {
      streamController.enqueue(chunk);
      unackedBytes += chunk.byteLength;
      unackedChunks++;
      if ((streamController.desiredSize ?? 1) > 0) {
        flushCredit();
      }
    } catch {
      streamController = null;
      cb.closeBoth(ErrorCode.CANCEL, true);
    }
  });

  stream.onEnd(() => {
    // Flush any unacked tail bytes before closing so PoolMux's 32 MiB budget is released promptly.
    flushCredit();
    const ctrl = streamController;
    streamController = null;
    if (ctrl) {
      try {
        ctrl.close();
      } catch {
        // ignore
      }
    }
    cb.closeBoth(undefined, true);
  });

  stream.onReset((err) => {
    cb.onLog?.(`[Bridge] HTTP response stream reset: ${err.message}`);
    const ctrl = streamController;
    streamController = null;
    if (ctrl) {
      try {
        ctrl.error(new Error('Gateway stream error'));
      } catch {
        // ignore
      }
    }
    cb.closeBoth(undefined, true);
  });
}
