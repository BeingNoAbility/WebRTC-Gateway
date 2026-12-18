/**
 * Service Worker Per-Request Stream Bridge
 * - Orchestrates per-request MessagePort lifecycle, ACK/header timeouts, abort propagation,
 *   and Transferable ReadableStream <-> Safari ArrayBuffer chunked fallback via `shared/port_stream`.
 * - Handles Firefox's `request.body === undefined` via 64 KiB chunked `request.arrayBuffer()` streaming.
 * - Invokes `onAck` strictly on `REQ_ACK` / `RESP_START` so cookie mutations never commit on pre-stream 503s.
 */

import type { HeaderField } from '../protocol/tlv';
import {
  isRecord,
  setTransferableReadableStreamSupport,
  supportsTransferableReadableStream,
  type ClientCookieMutation,
  type CookieDelta,
  type RequestPortDownMsg,
} from '../shared/ipc';
import {
  ChunkedPortDownloadReceiver,
  ChunkedPortUploadSender,
} from '../shared/port_stream';
import { BRIDGE_PING_TIMEOUT_MS, type SessionRegistry, type TabSession } from './session_registry';
import type { UploadProgressSink } from './upload_progress';

const IDEMPOTENT_ACK_TIMEOUT_MS = 3_000;
const MUTATING_ACK_TIMEOUT_MS = 15_000;
const RESP_HEAD_TIMEOUT_MS = 120_000;
const UPLOAD_STREAM_HWM_CHUNKS = 2;
const MAX_UPLOAD_STREAM_CHUNK_BYTES = 256 * 1024;
const FALLBACK_UPLOAD_CHUNK_BYTES = 64 * 1024;
const MAX_PREBUFFER_CL_BYTES = 2 * 1024 * 1024; // 2 MiB per-request Content-Length pre-buffer cap
const MAX_GLOBAL_PREBUFFER_CL_BYTES = 8 * 1024 * 1024; // 8 MiB SW-wide concurrent pre-buffer cap
const PREBUFFER_CL_DEADLINE_MS = 50; // Never stall interactive ReadableStream request bodies
const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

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

export interface TunnelResponseHead {
  status: number;
  respFlags: number;
  headers: HeaderField[];
  cookieDeltas: CookieDelta[];
  hasBody: boolean;
  bodyStream: ReadableStream<Uint8Array> | null;
  transientGatewayError?: boolean;
  done: Promise<void>;
  cancel: () => void;
}

export class DeadBridgePortError extends Error {
  constructor() {
    super('bridge port did not acknowledge request within timeout');
  }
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

  const queuedSizes: number[] = [];
  const flushConsumed = (
    controller: ReadableStreamDefaultController<Uint8Array>,
    drainAll: boolean
  ) => {
    if (!hooks?.onBytes || queuedSizes.length === 0) return;
    const stillQueued = drainAll
      ? 0
      : Math.max(0, UPLOAD_STREAM_HWM_CHUNKS - (controller.desiredSize ?? 0));
    let consumed = 0;
    while (queuedSizes.length > stillQueued) {
      consumed += queuedSizes.shift()!;
    }
    if (consumed > 0) {
      hooks.onBytes(consumed);
    }
  };

  const rawBody = request.body;
  if (rawBody !== null && rawBody !== undefined) {
    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    const preChunks: Uint8Array[] = [];
    let preChunkIdx = 0;
    let preOff = 0;
    let preReservedBytes = 0;
    let preReachedEof = false;
    let preReleased = false;
    let releaseReason: unknown;
    let streamController: ReadableStreamDefaultController<Uint8Array> | null = null;
    let knownContentLength: number | undefined;
    let inflightRead: Promise<ReadableStreamReadResult<Uint8Array>> | null = null;
    let pendingBuf: Uint8Array | null = null;
    let pendingOff = 0;

    const releaseReserved = (bytes: number) => {
      if (bytes <= 0 || preReservedBytes <= 0) return;
      const n = Math.min(bytes, preReservedBytes);
      preReservedBytes -= n;
      activePrebufferBytes = Math.max(0, activePrebufferBytes - n);
    };
    const releaseAllReserved = () => {
      if (preReservedBytes > 0) {
        activePrebufferBytes = Math.max(0, activePrebufferBytes - preReservedBytes);
        preReservedBytes = 0;
      }
    };
    const errorControllerQuietly = (
      ctrl: ReadableStreamDefaultController<Uint8Array> | null,
      reason: unknown
    ): void => {
      if (!ctrl) return;
      try {
        ctrl.error(reason);
      } catch {
        // ignore if stream was already closed, errored, or cancelled
      }
    };
    let releasePromise: Promise<void> | null = null;
    const releasePrebuffer = (reason?: unknown): Promise<void> => {
      if (preReleased) return releasePromise ?? Promise.resolve();
      preReleased = true;
      releaseReason =
        reason !== undefined ? reason : new DOMException('Request body cancelled', 'AbortError');
      preChunks.length = 0;
      preChunkIdx = 0;
      preOff = 0;
      queuedSizes.length = 0;
      pendingBuf = null;
      pendingOff = 0;
      inflightRead = null;
      releaseAllReserved();
      const ctrl = streamController;
      streamController = null;
      errorControllerQuietly(ctrl, releaseReason);
      const r = reader;
      reader = null;
      if (r) {
        releasePromise = r.cancel(reason).catch(() => {});
        return releasePromise;
      }
      if (!preReachedEof && !rawBody.locked) {
        releasePromise = rawBody.cancel(reason).catch(() => {});
        return releasePromise;
      }
      releasePromise = Promise.resolve();
      return releasePromise;
    };

    const perReqCap = Math.max(0, opts?.maxPrebufferBytes ?? MAX_PREBUFFER_CL_BYTES);
    if (
      opts?.prebufferForContentLength &&
      perReqCap > 0 &&
      activePrebufferBytes < MAX_GLOBAL_PREBUFFER_CL_BYTES
    ) {
      const timeoutMs = Math.max(1, opts.prebufferTimeoutMs ?? PREBUFFER_CL_DEADLINE_MS);
      const deadlineAt = Date.now() + timeoutMs;
      reader = rawBody.getReader();
      try {
        while (true) {
          if (request.signal?.aborted) {
            throw new DOMException('Request aborted', 'AbortError');
          }
          const remainingMs = deadlineAt - Date.now();
          if (remainingMs <= 0) {
            break;
          }
          const readPromise = reader.read();
          let timerId: ReturnType<typeof setTimeout> | undefined;
          const sig = request.signal;
          let onAbort: (() => void) | undefined;
          type RaceOutcome =
            | { kind: 'read'; res: ReadableStreamReadResult<Uint8Array> }
            | { kind: 'timeout' }
            | { kind: 'abort' };
          let raceRes: RaceOutcome;
          try {
            if (sig?.aborted) {
              raceRes = { kind: 'abort' };
            } else {
              const racers: Array<Promise<RaceOutcome>> = [
                readPromise.then((res) => ({ kind: 'read' as const, res })),
                new Promise<{ kind: 'timeout' }>((resolve) => {
                  timerId = setTimeout(() => resolve({ kind: 'timeout' }), remainingMs);
                }),
              ];
              if (sig) {
                racers.push(
                  new Promise<{ kind: 'abort' }>((resolve) => {
                    onAbort = () => resolve({ kind: 'abort' });
                    sig.addEventListener('abort', onAbort, { once: true });
                  })
                );
              }
              raceRes = await Promise.race(racers);
            }
          } finally {
            if (timerId !== undefined) {
              clearTimeout(timerId);
            }
            if (sig && onAbort) {
              sig.removeEventListener('abort', onAbort);
            }
          }
          if (raceRes.kind === 'abort') {
            void readPromise.catch(() => {});
            throw new DOMException('Request aborted', 'AbortError');
          }
          if (raceRes.kind === 'timeout') {
            // Preserve the still-pending readPromise so transferable.pull() awaits it first
            // without losing the next chunk or triggering unhandled rejections on cancel.
            inflightRead = readPromise;
            void readPromise.catch(() => {});
            break;
          }
          const { done, value } = raceRes.res;
          hooks?.onActivity?.();
          if (done) {
            preReachedEof = true;
            knownContentLength = preReservedBytes;
            try {
              reader.releaseLock();
            } catch {
              // ignore
            }
            reader = null;
            break;
          }
          if (!value || value.byteLength === 0) {
            continue;
          }
          const copy = value.slice();
          const nextReqBytes = preReservedBytes + copy.byteLength;
          const nextGlobalBytes = activePrebufferBytes + copy.byteLength;
          preChunks.push(copy);
          preReservedBytes = nextReqBytes;
          activePrebufferBytes = nextGlobalBytes;
          if (nextReqBytes > perReqCap || nextGlobalBytes >= MAX_GLOBAL_PREBUFFER_CL_BYTES) {
            // Exceeded bounded pre-buffer cap: seamlessly fall back to streaming chunked upload.
            break;
          }
        }
      } catch (err) {
        void releasePrebuffer(err);
        throw err;
      }

      if (preReachedEof && knownContentLength === 0) {
        void releasePrebuffer();
        return { hasBody: false, knownContentLength: 0 };
      }
    }

    const closeControllerQuietly = (controller: ReadableStreamDefaultController<Uint8Array>) => {
      if (streamController === controller) {
        streamController = null;
      }
      try {
        controller.close();
      } catch {
        // ignore if stream was already closed, errored, or cancelled
      }
    };
    const abortControllerQuietly = (controller: ReadableStreamDefaultController<Uint8Array>) => {
      if (streamController === controller) {
        streamController = null;
      }
      errorControllerQuietly(
        controller,
        releaseReason !== undefined
          ? releaseReason
          : new DOMException('Request body cancelled', 'AbortError')
      );
    };
    const transferable = new ReadableStream<Uint8Array>(
      {
        start(controller) {
          streamController = controller;
        },
        async pull(controller) {
          if (preReleased) {
            abortControllerQuietly(controller);
            return;
          }
          flushConsumed(controller, false);
          if (preReleased) {
            abortControllerQuietly(controller);
            return;
          }
          if (pendingBuf) {
            const end = Math.min(pendingOff + MAX_UPLOAD_STREAM_CHUNK_BYTES, pendingBuf.byteLength);
            // Copy a tight slice so cross-realm structured clone never duplicates the full oversized backing buffer.
            const slice = pendingBuf.slice(pendingOff, end);
            pendingOff = end;
            if (pendingOff >= pendingBuf.byteLength) {
              pendingBuf = null;
              pendingOff = 0;
            }
            hooks?.onActivity?.();
            if (preReleased) {
              abortControllerQuietly(controller);
              return;
            }
            queuedSizes.push(slice.byteLength);
            controller.enqueue(slice);
            return;
          }
          while (preChunkIdx < preChunks.length) {
            const cur = preChunks[preChunkIdx];
            const remaining = cur.byteLength - preOff;
            if (remaining <= 0) {
              preChunks[preChunkIdx] = new Uint8Array(0);
              preChunkIdx++;
              preOff = 0;
              continue;
            }
            const take = Math.min(MAX_UPLOAD_STREAM_CHUNK_BYTES, remaining);
            const slice =
              preOff === 0 && take === cur.byteLength
                ? cur
                : cur.slice(preOff, preOff + take);
            preOff += take;
            releaseReserved(take);
            if (preOff >= cur.byteLength) {
              preChunks[preChunkIdx] = new Uint8Array(0);
              preChunkIdx++;
              preOff = 0;
            }
            hooks?.onActivity?.();
            if (preReleased) {
              abortControllerQuietly(controller);
              return;
            }
            queuedSizes.push(slice.byteLength);
            controller.enqueue(slice);
            return;
          }
          if (preReachedEof) {
            releaseAllReserved();
            flushConsumed(controller, true);
            if (preReleased) {
              abortControllerQuietly(controller);
              return;
            }
            hooks?.onComplete?.();
            closeControllerQuietly(controller);
            return;
          }
          if (!reader) {
            if (preReleased || rawBody.locked) {
              abortControllerQuietly(controller);
              return;
            }
            reader = rawBody.getReader();
          }
          const activeReader = reader;
          if (!activeReader || preReleased) {
            abortControllerQuietly(controller);
            return;
          }
          while (true) {
            if (preReleased) {
              abortControllerQuietly(controller);
              return;
            }
            let next: ReadableStreamReadResult<Uint8Array>;
            try {
              if (inflightRead) {
                const p = inflightRead;
                inflightRead = null;
                next = await p;
              } else {
                next = await activeReader.read();
              }
            } catch (err) {
              if (preReleased) {
                abortControllerQuietly(controller);
                return;
              }
              throw err;
            }
            if (preReleased) {
              abortControllerQuietly(controller);
              return;
            }
            const { done, value } = next;
            hooks?.onActivity?.();
            if (preReleased) {
              abortControllerQuietly(controller);
              return;
            }
            if (done) {
              preReachedEof = true;
              try {
                activeReader.releaseLock();
              } catch {
                // ignore
              }
              if (reader === activeReader) {
                reader = null;
              }
              flushConsumed(controller, true);
              if (preReleased) {
                abortControllerQuietly(controller);
                return;
              }
              hooks?.onComplete?.();
              closeControllerQuietly(controller);
              return;
            }
            if (value && value.byteLength > 0) {
              if (value.byteLength > MAX_UPLOAD_STREAM_CHUNK_BYTES) {
                const slice = value.slice(0, MAX_UPLOAD_STREAM_CHUNK_BYTES);
                pendingBuf = value;
                pendingOff = MAX_UPLOAD_STREAM_CHUNK_BYTES;
                queuedSizes.push(slice.byteLength);
                controller.enqueue(slice);
                return;
              }
              queuedSizes.push(value.byteLength);
              controller.enqueue(value);
              return;
            }
          }
        },
        cancel(reason) {
          return releasePrebuffer(reason);
        },
      },
      new CountQueuingStrategy({ highWaterMark: UPLOAD_STREAM_HWM_CHUNKS })
    );
    return { hasBody: true, bodyStream: transferable, knownContentLength, releasePrebuffer };
  }

  if (rawBody === undefined) {
    const ab = await request.arrayBuffer();
    if (ab.byteLength === 0) {
      return { hasBody: false, knownContentLength: 0 };
    }
    const bytes = new Uint8Array(ab);
    let offset = 0;
    const bodyStream = new ReadableStream<Uint8Array>(
      {
        pull(controller) {
          flushConsumed(controller, false);
          hooks?.onActivity?.();
          if (offset >= bytes.byteLength) {
            flushConsumed(controller, true);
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

  return { hasBody: false };
}

let reqSeq = 0;
function nextReqId(): string {
  reqSeq = (reqSeq + 1) >>> 0;
  return `r_${Date.now().toString(36)}_${reqSeq.toString(36)}`;
}

export async function executeTunnelRequest(
  _swScope: ServiceWorkerGlobalScope,
  registry: SessionRegistry,
  session: TabSession,
  request: Request,
  target: string,
  headers: HeaderField[],
  fetchCtx = 0,
  cookieMutations: ClientCookieMutation[] = [],
  onAck?: () => void,
  uploadProgress?: UploadProgressSink
): Promise<{ session: TabSession; response: TunnelResponseHead }> {
  if (request.signal?.aborted) {
    throw new DOMException('Request aborted', 'AbortError');
  }
  if (!session.port) {
    registry.evictDeadPort(session.tabId, null);
    throw new DeadBridgePortError();
  }

  try {
    const resp = await sendSingleAttempt(
      session,
      request,
      target,
      headers,
      fetchCtx,
      cookieMutations,
      onAck,
      uploadProgress
    );
    return { session, response: resp };
  } catch (err) {
    if (err instanceof DeadBridgePortError) {
      const alive = await registry.pingBridgePort(session, BRIDGE_PING_TIMEOUT_MS);
      if (!alive) {
        registry.evictDeadPort(session.tabId, session.port);
        throw err;
      }
      // Bridge port answered BRIDGE_PONG: Portal was temporarily stalled rather than evicted.
      // Surface a gateway timeout instead of false-positive SW eviction (`x-p2p-sw-evicted: 1`).
      throw new Error('Gateway timeout waiting for Portal request acknowledgement');
    }
    throw err;
  }
}

async function sendSingleAttempt(
  session: TabSession,
  request: Request,
  target: string,
  headers: HeaderField[],
  fetchCtx: number,
  cookieMutations: ClientCookieMutation[],
  onAck?: () => void,
  uploadProgress?: UploadProgressSink
): Promise<TunnelResponseHead> {
  const bridgePort = session.port;
  if (!bridgePort) {
    throw new DeadBridgePortError();
  }

  let headResolved = false;
  let closed = false;
  let headTimer: ReturnType<typeof setTimeout> | undefined;
  let onHeadTimeout: () => void = () => {};

  const resetHeadTimer = () => {
    if (headResolved || closed) return;
    if (headTimer !== undefined) {
      clearTimeout(headTimer);
    }
    headTimer = setTimeout(() => {
      if (!headResolved && !closed) {
        onHeadTimeout();
      }
    }, RESP_HEAD_TIMEOUT_MS);
  };

  let declaredContentLength: number | null = null;
  for (const h of headers) {
    if (h.name.toLowerCase() === 'content-length') {
      const n = Number(h.value.trim());
      if (Number.isSafeInteger(n) && n >= 0) {
        declaredContentLength = n;
      }
    }
  }
  const hasDeclaredContentLength = declaredContentLength !== null;
  let hasBody = false;
  let bodyStream: ReadableStream<Uint8Array> | undefined;
  let knownContentLength: number | undefined;
  let releasePrebuffer: ((reason?: unknown) => Promise<void>) | undefined;
  if (declaredContentLength === 0) {
    if (request.body) {
      void request.body.cancel().catch(() => {});
    }
  } else {
    const created = await createTransferableRequestBody(
      request,
      {
        onActivity: resetHeadTimer,
        onBytes: uploadProgress?.onBytes,
        onComplete: uploadProgress?.onComplete,
      },
      { prebufferForContentLength: !hasDeclaredContentLength }
    );
    hasBody = created.hasBody;
    bodyStream = created.bodyStream;
    knownContentLength = created.knownContentLength;
    releasePrebuffer = created.releasePrebuffer;
  }
  if (knownContentLength !== undefined && knownContentLength > 0) {
    uploadProgress?.setTotal?.(knownContentLength);
  }
  const outboundHeaders =
    knownContentLength !== undefined && !hasDeclaredContentLength
      ? [...headers, { name: 'content-length', value: String(knownContentLength) }]
      : headers;
  const method = request.method.toUpperCase();
  const allowAckRetry = !hasBody && IDEMPOTENT_METHODS.has(method);

  return new Promise<TunnelResponseHead>((resolveHead, rejectHead) => {
    const reqId = nextReqId();
    const channel = new MessageChannel();
    const localPort = channel.port1;
    const remotePort = channel.port2;

    let acked = false;
    let ackTimer: ReturnType<typeof setTimeout> | undefined;
    let bodyTransferred = false;
    let chunkedUploader: ChunkedPortUploadSender | null = null;
    let chunkedDownloader: ChunkedPortDownloadReceiver | null = null;

    let resolveDone!: () => void;
    const donePromise = new Promise<void>((r) => {
      resolveDone = r;
    });

    const fireAck = () => {
      if (acked) return;
      acked = true;
      if (ackTimer !== undefined) {
        clearTimeout(ackTimer);
        ackTimer = undefined;
      }
      onAck?.();
    };

    const cancelLocalUpload = (reason?: unknown) => {
      void releasePrebuffer?.(reason);
      if (chunkedUploader) {
        const up = chunkedUploader;
        chunkedUploader = null;
        up.cancel();
      } else if (!bodyTransferred && bodyStream) {
        void bodyStream.cancel(reason).catch(() => {});
      }
    };

    const cleanupPort = (reason?: unknown) => {
      if (closed) return;
      closed = true;
      if (ackTimer !== undefined) {
        clearTimeout(ackTimer);
        ackTimer = undefined;
      }
      if (headTimer !== undefined) {
        clearTimeout(headTimer);
        headTimer = undefined;
      }
      if (request.signal) {
        request.signal.removeEventListener('abort', onRequestAbort);
      }
      cancelLocalUpload(reason);
      localPort.onmessage = null;
      try {
        localPort.close();
      } catch {
        // ignore
      }
      resolveDone();
    };

    const sendCancelAndCleanup = (reason?: unknown) => {
      if (!closed) {
        try {
          localPort.postMessage({ type: 'RESP_CANCEL' });
        } catch {
          // ignore
        }
      }
      cleanupPort(reason);
    };

    const failRequest = (err: Error) => {
      if (chunkedDownloader) {
        const dl = chunkedDownloader;
        chunkedDownloader = null;
        dl.error(err);
      }
      sendCancelAndCleanup(err);
      if (!headResolved) {
        headResolved = true;
        rejectHead(err);
      }
    };

    onHeadTimeout = () => {
      failRequest(new Error('Gateway timeout waiting for response headers'));
    };

    const onRequestAbort = () => {
      failRequest(new DOMException('Request aborted', 'AbortError'));
    };

    if (request.signal?.aborted) {
      const abortErr = new DOMException('Request aborted', 'AbortError');
      cancelLocalUpload(abortErr);
      try {
        remotePort.close();
      } catch {
        // ignore
      }
      cleanupPort(abortErr);
      rejectHead(abortErr);
      return;
    }
    if (request.signal) {
      request.signal.addEventListener('abort', onRequestAbort, { once: true });
    }

    const ackTimeoutMs = allowAckRetry ? IDEMPOTENT_ACK_TIMEOUT_MS : MUTATING_ACK_TIMEOUT_MS;
    ackTimer = setTimeout(() => {
      if (!acked && !closed) {
        // Trigger dead-port probe & eviction for BOTH idempotent and mutating requests (A3-08);
        // executeTunnelRequest never replays any request on DeadBridgePortError.
        failRequest(new DeadBridgePortError());
      }
    }, ackTimeoutMs);

    resetHeadTimer();

    localPort.onmessage = (ev: MessageEvent) => {
      if (closed) return;
      const msg = ev.data as RequestPortDownMsg;
      if (!isRecord(msg) || typeof msg.type !== 'string') return;

      switch (msg.type) {
        case 'REQ_ACK':
          fireAck();
          break;

        case 'REQ_PULL':
          chunkedUploader?.pumpNext();
          break;

        case 'RESP_START': {
          if (headResolved) return;
          fireAck();
          headResolved = true;
          // Once response headers are delivered, downstream Response.body.cancel() owns stream
          // cancellation; unbind pre-head request.signal abort listener so Firefox/Gecko navigation
          // signal transitions never fire a spurious ctrl.error() (B2-F04 / A3-08).
          if (request.signal) {
            request.signal.removeEventListener('abort', onRequestAbort);
          }
          if (headTimer !== undefined) {
            clearTimeout(headTimer);
            headTimer = undefined;
          }
          let respStream: ReadableStream<Uint8Array> | null = null;
          if (msg.hasBody && msg.bodyStream) {
            respStream = msg.bodyStream;
          } else if (msg.hasBody && msg.chunkedBody) {
            chunkedDownloader = new ChunkedPortDownloadReceiver(localPort, sendCancelAndCleanup);
            respStream = chunkedDownloader.stream;
          }
          if (!respStream) {
            cleanupPort();
          }
          resolveHead({
            status: msg.status,
            respFlags: typeof msg.respFlags === 'number' ? msg.respFlags : 0,
            headers: msg.headers,
            cookieDeltas: Array.isArray(msg.cookieDeltas) ? msg.cookieDeltas : [],
            hasBody: Boolean(respStream),
            bodyStream: respStream,
            done: donePromise,
            cancel: sendCancelAndCleanup,
          });
          break;
        }

        case 'RESP_CHUNK':
          if (chunkedDownloader && !chunkedDownloader.enqueue(msg.data)) {
            chunkedDownloader = null;
            sendCancelAndCleanup();
          }
          break;

        case 'RESP_DONE':
          chunkedDownloader?.close();
          chunkedDownloader = null;
          cleanupPort();
          break;

        case 'RESP_ERROR': {
          const status = msg.status || 502;
          const message = msg.message || `Gateway error (${status})`;
          const transientGatewayError = msg.transient === true || status === 503;
          if (!headResolved) {
            headResolved = true;
            cleanupPort();
            resolveHead({
              status,
              respFlags: 0,
              headers: [{ name: 'content-type', value: 'text/plain; charset=utf-8' }],
              cookieDeltas: [],
              hasBody: true,
              transientGatewayError,
              bodyStream: new ReadableStream<Uint8Array>({
                start(c) {
                  c.enqueue(new TextEncoder().encode(message));
                  c.close();
                },
              }),
              done: donePromise,
              cancel: () => {},
            });
          } else {
            chunkedDownloader?.error(new Error(message));
            chunkedDownloader = null;
            cleanupPort();
          }
          break;
        }
      }
    };
    localPort.start?.();

    const baseReqPayload = {
      type: 'TUNNEL_FETCH_REQUEST' as const,
      reqId,
      tabId: session.tabId,
      method,
      target,
      headers: outboundHeaders,
      hasBody,
      fetchCtx,
      cookieMutations,
    };

    const postChunked = () => {
      if (hasBody && bodyStream) {
        chunkedUploader = new ChunkedPortUploadSender(bodyStream, localPort, resetHeadTimer);
      }
      bridgePort.postMessage(
        {
          ...baseReqPayload,
          chunkedBody: Boolean(hasBody && bodyStream),
        },
        [remotePort]
      );
    };

    try {
      if (hasBody && bodyStream && supportsTransferableReadableStream()) {
        try {
          bridgePort.postMessage(
            {
              ...baseReqPayload,
              bodyStream,
            },
            [remotePort, bodyStream as unknown as Transferable]
          );
          bodyTransferred = true;
        } catch (err) {
          if (err instanceof DOMException && err.name === 'DataCloneError') {
            setTransferableReadableStreamSupport(false);
            postChunked();
          } else {
            throw err;
          }
        }
      } else {
        postChunked();
      }
    } catch (err) {
      cancelLocalUpload(err);
      try {
        remotePort.close();
      } catch {
        // ignore
      }
      cleanupPort(err);
      if (!headResolved) {
        headResolved = true;
        rejectHead(new DeadBridgePortError());
      }
    }
  });
}
