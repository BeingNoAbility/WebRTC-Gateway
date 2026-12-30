/**
 * Service Worker Request Body Stream Extractor & Bounded Content-Length Prebuffer Bridge.
 * - Extracts a transferable `ReadableStream<Uint8Array>` from a `Request` with unified upload
 *   activity/progress hooks across Chromium, Safari, and Firefox (`request.body === undefined`
 *   chunked `arrayBuffer()` fallback).
 * - Opportunistically prebuffers small bodies within a strict per-request (2 MiB) and SW-wide
 *   (8 MiB) cap and 50 ms deadline to synthesize exact `Content-Length` without stalling streams.
 */

const UPLOAD_STREAM_HWM_CHUNKS = 2;
const MAX_UPLOAD_STREAM_CHUNK_BYTES = 256 * 1024;
const FALLBACK_UPLOAD_CHUNK_BYTES = 64 * 1024;
const MAX_PREBUFFER_CL_BYTES = 2 * 1024 * 1024; // 2 MiB per-request Content-Length pre-buffer cap
const MAX_GLOBAL_PREBUFFER_CL_BYTES = 8 * 1024 * 1024; // 8 MiB SW-wide concurrent pre-buffer cap
const PREBUFFER_CL_DEADLINE_MS = 50; // Never stall interactive ReadableStream request bodies

let activePrebufferBytes = 0;

export function getActivePrebufferBytes(): number {
  return activePrebufferBytes;
}

export interface CreateRequestBodyOptions {
  prebufferForContentLength?: boolean;
  maxPrebufferBytes?: number;
  prebufferTimeoutMs?: number;
}

export interface UploadStreamHooks {
  /** Invoked on every read/EOF to extend the 120 s response-header timeout during long uploads. */
  onActivity?: () => void;
  /** Invoked with genuinely downstream-pulled byte deltas (no pre-fill phantom bytes). */
  onBytes?: (deltaBytes: number) => void;
  /** Invoked once when the upload body reaches clean EOF (never on cancel/abort). */
  onComplete?: () => void;
}

type PrebufferRaceOutcome =
  | { kind: 'read'; res: ReadableStreamReadResult<Uint8Array> }
  | { kind: 'timeout' }
  | { kind: 'abort' };

function flushQueuedUploadBytes(
  queuedSizes: number[],
  controller: ReadableStreamDefaultController<Uint8Array>,
  drainAll: boolean,
  onBytes?: (deltaBytes: number) => void
): void {
  if (!onBytes || queuedSizes.length === 0) return;
  const stillQueued = drainAll
    ? 0
    : Math.max(0, UPLOAD_STREAM_HWM_CHUNKS - (controller.desiredSize ?? 0));
  let consumed = 0;
  while (queuedSizes.length > stillQueued) {
    consumed += queuedSizes.shift()!;
  }
  if (consumed > 0) {
    onBytes(consumed);
  }
}

async function raceReaderWithDeadline(
  readPromise: Promise<ReadableStreamReadResult<Uint8Array>>,
  remainingMs: number,
  signal: AbortSignal | undefined
): Promise<PrebufferRaceOutcome> {
  if (signal?.aborted) {
    return { kind: 'abort' };
  }
  let timerId: ReturnType<typeof setTimeout> | undefined;
  let onAbort: (() => void) | undefined;
  try {
    const racers: Array<Promise<PrebufferRaceOutcome>> = [
      readPromise.then((res) => ({ kind: 'read' as const, res })),
      new Promise<{ kind: 'timeout' }>((resolve) => {
        timerId = setTimeout(() => resolve({ kind: 'timeout' }), remainingMs);
      }),
    ];
    if (signal) {
      racers.push(
        new Promise<{ kind: 'abort' }>((resolve) => {
          onAbort = () => resolve({ kind: 'abort' });
          signal.addEventListener('abort', onAbort, { once: true });
        })
      );
    }
    return await Promise.race(racers);
  } finally {
    if (timerId !== undefined) clearTimeout(timerId);
    if (signal && onAbort) signal.removeEventListener('abort', onAbort);
  }
}

function errorControllerQuietly(
  ctrl: ReadableStreamDefaultController<Uint8Array> | null,
  reason: unknown
): void {
  if (!ctrl) return;
  try {
    ctrl.error(reason);
  } catch {
    // ignore if stream was already closed, errored, or cancelled
  }
}

class TransferableBodyBridge {
  private readonly rawBody: ReadableStream<Uint8Array>;
  private readonly hooks: UploadStreamHooks | undefined;
  private readonly queuedSizes: number[] = [];
  private reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  private readonly preChunks: Uint8Array[] = [];
  private preChunkIdx = 0;
  private preOff = 0;
  private preReservedBytes = 0;
  private preReachedEof = false;
  private preReleased = false;
  private releaseReason: unknown;
  private releasePromise: Promise<void> | null = null;
  private streamController: ReadableStreamDefaultController<Uint8Array> | null = null;
  private inflightRead: Promise<ReadableStreamReadResult<Uint8Array>> | null = null;
  private pendingBuf: Uint8Array | null = null;
  private pendingOff = 0;
  knownContentLength: number | undefined;

  constructor(rawBody: ReadableStream<Uint8Array>, hooks?: UploadStreamHooks) {
    this.rawBody = rawBody;
    this.hooks = hooks;
  }

  private releaseReserved(bytes: number): void {
    if (bytes <= 0 || this.preReservedBytes <= 0) return;
    const n = Math.min(bytes, this.preReservedBytes);
    this.preReservedBytes -= n;
    activePrebufferBytes = Math.max(0, activePrebufferBytes - n);
  }

  private releaseAllReserved(): void {
    if (this.preReservedBytes > 0) {
      activePrebufferBytes = Math.max(0, activePrebufferBytes - this.preReservedBytes);
      this.preReservedBytes = 0;
    }
  }

  private closeControllerQuietly(controller: ReadableStreamDefaultController<Uint8Array>): void {
    if (this.streamController === controller) {
      this.streamController = null;
    }
    try {
      controller.close();
    } catch {
      // ignore if stream was already closed, errored, or cancelled
    }
  }

  private abortControllerQuietly(controller: ReadableStreamDefaultController<Uint8Array>): void {
    if (this.streamController === controller) {
      this.streamController = null;
    }
    errorControllerQuietly(
      controller,
      this.releaseReason !== undefined
        ? this.releaseReason
        : new DOMException('Request body cancelled', 'AbortError')
    );
  }

  readonly releasePrebuffer = (reason?: unknown): Promise<void> => {
    if (this.preReleased) return this.releasePromise ?? Promise.resolve();
    this.preReleased = true;
    this.releaseReason =
      reason !== undefined ? reason : new DOMException('Request body cancelled', 'AbortError');
    this.preChunks.length = 0;
    this.preChunkIdx = 0;
    this.preOff = 0;
    this.queuedSizes.length = 0;
    this.pendingBuf = null;
    this.pendingOff = 0;
    this.inflightRead = null;
    this.releaseAllReserved();
    const ctrl = this.streamController;
    this.streamController = null;
    errorControllerQuietly(ctrl, this.releaseReason);
    const r = this.reader;
    this.reader = null;
    if (r) {
      this.releasePromise = r.cancel(reason).catch(() => {});
      return this.releasePromise;
    }
    if (!this.preReachedEof && !this.rawBody.locked) {
      this.releasePromise = this.rawBody.cancel(reason).catch(() => {});
      return this.releasePromise;
    }
    this.releasePromise = Promise.resolve();
    return this.releasePromise;
  };

  async prebuffer(
    signal: AbortSignal | undefined,
    opts?: CreateRequestBodyOptions
  ): Promise<boolean> {
    const perReqCap = Math.max(0, opts?.maxPrebufferBytes ?? MAX_PREBUFFER_CL_BYTES);
    if (
      !opts?.prebufferForContentLength ||
      perReqCap <= 0 ||
      activePrebufferBytes >= MAX_GLOBAL_PREBUFFER_CL_BYTES
    ) {
      return false;
    }

    const deadlineAt = Date.now() + Math.max(1, opts.prebufferTimeoutMs ?? PREBUFFER_CL_DEADLINE_MS);
    this.reader = this.rawBody.getReader();
    try {
      while (true) {
        if (signal?.aborted) {
          throw new DOMException('Request aborted', 'AbortError');
        }
        const remainingMs = deadlineAt - Date.now();
        if (remainingMs <= 0) break;

        const readPromise = this.reader.read();
        const raceRes = await raceReaderWithDeadline(readPromise, remainingMs, signal);
        if (raceRes.kind === 'abort') {
          void readPromise.catch(() => {});
          throw new DOMException('Request aborted', 'AbortError');
        }
        if (raceRes.kind === 'timeout') {
          // Preserve the still-pending readPromise so transferable.pull() awaits it first
          // without losing the next chunk or triggering unhandled rejections on cancel.
          this.inflightRead = readPromise;
          void readPromise.catch(() => {});
          break;
        }
        const { done, value } = raceRes.res;
        this.hooks?.onActivity?.();
        if (done) {
          this.preReachedEof = true;
          this.knownContentLength = this.preReservedBytes;
          try {
            this.reader.releaseLock();
          } catch {
            // ignore
          }
          this.reader = null;
          break;
        }
        if (!value || value.byteLength === 0) continue;
        const copy = value.slice();
        this.preChunks.push(copy);
        this.preReservedBytes += copy.byteLength;
        activePrebufferBytes += copy.byteLength;
        if (
          this.preReservedBytes > perReqCap ||
          activePrebufferBytes >= MAX_GLOBAL_PREBUFFER_CL_BYTES
        ) {
          // Exceeded bounded pre-buffer cap: seamlessly fall back to streaming chunked upload.
          break;
        }
      }
    } catch (err) {
      void this.releasePrebuffer(err);
      throw err;
    }

    if (this.preReachedEof && this.knownContentLength === 0) {
      void this.releasePrebuffer();
      return true;
    }
    return false;
  }

  private dequeuePendingSlice(controller: ReadableStreamDefaultController<Uint8Array>): boolean {
    if (!this.pendingBuf) return false;
    const end = Math.min(this.pendingOff + MAX_UPLOAD_STREAM_CHUNK_BYTES, this.pendingBuf.byteLength);
    // Copy a tight slice so cross-realm structured clone never duplicates the full oversized backing buffer.
    const slice = this.pendingBuf.slice(this.pendingOff, end);
    this.pendingOff = end;
    if (this.pendingOff >= this.pendingBuf.byteLength) {
      this.pendingBuf = null;
      this.pendingOff = 0;
    }
    this.hooks?.onActivity?.();
    if (this.preReleased) {
      this.abortControllerQuietly(controller);
      return true;
    }
    this.queuedSizes.push(slice.byteLength);
    controller.enqueue(slice);
    return true;
  }

  private dequeuePrebufferedSlice(controller: ReadableStreamDefaultController<Uint8Array>): boolean {
    while (this.preChunkIdx < this.preChunks.length) {
      const cur = this.preChunks[this.preChunkIdx];
      const remaining = cur.byteLength - this.preOff;
      if (remaining <= 0) {
        this.preChunks[this.preChunkIdx] = new Uint8Array(0);
        this.preChunkIdx++;
        this.preOff = 0;
        continue;
      }
      const take = Math.min(MAX_UPLOAD_STREAM_CHUNK_BYTES, remaining);
      const slice =
        this.preOff === 0 && take === cur.byteLength
          ? cur
          : cur.slice(this.preOff, this.preOff + take);
      this.preOff += take;
      this.releaseReserved(take);
      if (this.preOff >= cur.byteLength) {
        this.preChunks[this.preChunkIdx] = new Uint8Array(0);
        this.preChunkIdx++;
        this.preOff = 0;
      }
      this.hooks?.onActivity?.();
      if (this.preReleased) {
        this.abortControllerQuietly(controller);
        return true;
      }
      this.queuedSizes.push(slice.byteLength);
      controller.enqueue(slice);
      return true;
    }
    return false;
  }

  private finishStream(controller: ReadableStreamDefaultController<Uint8Array>): void {
    flushQueuedUploadBytes(this.queuedSizes, controller, true, this.hooks?.onBytes);
    if (this.preReleased) {
      this.abortControllerQuietly(controller);
      return;
    }
    this.hooks?.onComplete?.();
    this.closeControllerQuietly(controller);
  }

  private async readAndEnqueueUpstream(
    activeReader: ReadableStreamDefaultReader<Uint8Array>,
    controller: ReadableStreamDefaultController<Uint8Array>
  ): Promise<void> {
    while (true) {
      if (this.preReleased) {
        this.abortControllerQuietly(controller);
        return;
      }
      let next: ReadableStreamReadResult<Uint8Array>;
      try {
        if (this.inflightRead) {
          const p = this.inflightRead;
          this.inflightRead = null;
          next = await p;
        } else {
          next = await activeReader.read();
        }
      } catch (err) {
        if (this.preReleased) {
          this.abortControllerQuietly(controller);
          return;
        }
        throw err;
      }
      if (this.preReleased) {
        this.abortControllerQuietly(controller);
        return;
      }
      this.hooks?.onActivity?.();
      if (this.preReleased) {
        this.abortControllerQuietly(controller);
        return;
      }
      if (next.done) {
        this.preReachedEof = true;
        try {
          activeReader.releaseLock();
        } catch {
          // ignore
        }
        if (this.reader === activeReader) {
          this.reader = null;
        }
        this.finishStream(controller);
        return;
      }
      const value = next.value;
      if (value && value.byteLength > 0) {
        if (value.byteLength > MAX_UPLOAD_STREAM_CHUNK_BYTES) {
          const slice = value.slice(0, MAX_UPLOAD_STREAM_CHUNK_BYTES);
          this.pendingBuf = value;
          this.pendingOff = MAX_UPLOAD_STREAM_CHUNK_BYTES;
          this.queuedSizes.push(slice.byteLength);
          controller.enqueue(slice);
          return;
        }
        this.queuedSizes.push(value.byteLength);
        controller.enqueue(value);
        return;
      }
    }
  }

  private async pull(controller: ReadableStreamDefaultController<Uint8Array>): Promise<void> {
    if (this.preReleased) {
      this.abortControllerQuietly(controller);
      return;
    }
    flushQueuedUploadBytes(this.queuedSizes, controller, false, this.hooks?.onBytes);
    if (this.preReleased) {
      this.abortControllerQuietly(controller);
      return;
    }
    if (this.dequeuePendingSlice(controller) || this.dequeuePrebufferedSlice(controller)) {
      return;
    }
    if (this.preReachedEof) {
      this.releaseAllReserved();
      this.finishStream(controller);
      return;
    }
    if (!this.reader) {
      if (this.preReleased || this.rawBody.locked) {
        this.abortControllerQuietly(controller);
        return;
      }
      this.reader = this.rawBody.getReader();
    }
    const activeReader = this.reader;
    if (!activeReader || this.preReleased) {
      this.abortControllerQuietly(controller);
      return;
    }
    await this.readAndEnqueueUpstream(activeReader, controller);
  }

  createStream(): ReadableStream<Uint8Array> {
    return new ReadableStream<Uint8Array>(
      {
        start: (controller) => {
          this.streamController = controller;
        },
        pull: (controller) => this.pull(controller),
        cancel: (reason) => this.releasePrebuffer(reason),
      },
      new CountQueuingStrategy({ highWaterMark: UPLOAD_STREAM_HWM_CHUNKS })
    );
  }
}

async function createArrayBufferFallbackBody(
  request: Request,
  hooks?: UploadStreamHooks
): Promise<{
  hasBody: boolean;
  bodyStream?: ReadableStream<Uint8Array>;
  knownContentLength?: number;
}> {
  const ab = await request.arrayBuffer();
  if (ab.byteLength === 0) {
    return { hasBody: false, knownContentLength: 0 };
  }
  const bytes = new Uint8Array(ab);
  const queuedSizes: number[] = [];
  let offset = 0;
  const bodyStream = new ReadableStream<Uint8Array>(
    {
      pull(controller) {
        flushQueuedUploadBytes(queuedSizes, controller, false, hooks?.onBytes);
        hooks?.onActivity?.();
        if (offset >= bytes.byteLength) {
          flushQueuedUploadBytes(queuedSizes, controller, true, hooks?.onBytes);
          hooks?.onComplete?.();
          controller.close();
          return;
        }
        const end = Math.min(offset + FALLBACK_UPLOAD_CHUNK_BYTES, bytes.byteLength);
        const slice = bytes.subarray(offset, end);
        offset = end;
        queuedSizes.push(slice.byteLength);
        controller.enqueue(slice);
      },
      cancel() {
        queuedSizes.length = 0;
      },
    },
    new CountQueuingStrategy({ highWaterMark: UPLOAD_STREAM_HWM_CHUNKS })
  );
  return { hasBody: true, bodyStream, knownContentLength: ab.byteLength };
}

/**
 * Extracts a ReadableStream<Uint8Array> from a Fetch Request with unified upload stream hooks.
 * Works across Chromium, Safari, and Firefox (chunking `request.arrayBuffer()` in 64 KiB slices
 * when Firefox exposes `FetchEvent.request.body === undefined`).
 */
export async function createTransferableRequestBody(
  request: Request,
  hooks?: UploadStreamHooks,
  opts?: CreateRequestBodyOptions
): Promise<{
  hasBody: boolean;
  bodyStream?: ReadableStream<Uint8Array>;
  knownContentLength?: number;
  releasePrebuffer?: (reason?: unknown) => Promise<void>;
}> {
  const method = request.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD') {
    return { hasBody: false };
  }

  const rawBody = request.body;
  if (rawBody !== null && rawBody !== undefined) {
    const bridge = new TransferableBodyBridge(rawBody, hooks);
    if (await bridge.prebuffer(request.signal, opts)) {
      return { hasBody: false, knownContentLength: 0 };
    }
    return {
      hasBody: true,
      bodyStream: bridge.createStream(),
      knownContentLength: bridge.knownContentLength,
      releasePrebuffer: bridge.releasePrebuffer,
    };
  }

  if (rawBody === undefined) {
    return createArrayBufferFallbackBody(request, hooks);
  }

  return { hasBody: false };
}
