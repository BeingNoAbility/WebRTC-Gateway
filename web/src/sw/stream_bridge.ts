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
const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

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
  hooks?: UploadStreamHooks
): Promise<{ hasBody: boolean; bodyStream?: ReadableStream<Uint8Array> }> {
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
    let pendingBuf: Uint8Array | null = null;
    let pendingOff = 0;
    const transferable = new ReadableStream<Uint8Array>(
      {
        async pull(controller) {
          flushConsumed(controller, false);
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
            queuedSizes.push(slice.byteLength);
            controller.enqueue(slice);
            return;
          }
          if (!reader) {
            reader = rawBody.getReader();
          }
          while (true) {
            const { done, value } = await reader.read();
            hooks?.onActivity?.();
            if (done) {
              try {
                reader.releaseLock();
              } catch {
                // ignore
              }
              reader = null;
              flushConsumed(controller, true);
              hooks?.onComplete?.();
              controller.close();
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
          queuedSizes.length = 0;
          pendingBuf = null;
          pendingOff = 0;
          const r = reader;
          reader = null;
          if (r) {
            return r.cancel(reason).catch(() => {});
          }
          return rawBody.cancel(reason).catch(() => {});
        },
      },
      new CountQueuingStrategy({ highWaterMark: UPLOAD_STREAM_HWM_CHUNKS })
    );
    return { hasBody: true, bodyStream: transferable };
  }

  if (rawBody === undefined) {
    const ab = await request.arrayBuffer();
    if (ab.byteLength === 0) {
      return { hasBody: false };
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
    return { hasBody: true, bodyStream };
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
      }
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

  const { hasBody, bodyStream } = await createTransferableRequestBody(request, {
    onActivity: resetHeadTimer,
    onBytes: uploadProgress?.onBytes,
    onComplete: uploadProgress?.onComplete,
  });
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

    const cancelLocalUpload = () => {
      if (chunkedUploader) {
        const up = chunkedUploader;
        chunkedUploader = null;
        up.cancel();
      } else if (!bodyTransferred && bodyStream) {
        void bodyStream.cancel().catch(() => {});
      }
    };

    const cleanupPort = () => {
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
      cancelLocalUpload();
      localPort.onmessage = null;
      try {
        localPort.close();
      } catch {
        // ignore
      }
      resolveDone();
    };

    const sendCancelAndCleanup = () => {
      if (!closed) {
        try {
          localPort.postMessage({ type: 'RESP_CANCEL' });
        } catch {
          // ignore
        }
      }
      cleanupPort();
    };

    const failRequest = (err: Error) => {
      sendCancelAndCleanup();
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
      cancelLocalUpload();
      try {
        remotePort.close();
      } catch {
        // ignore
      }
      cleanupPort();
      rejectHead(new DOMException('Request aborted', 'AbortError'));
      return;
    }
    if (request.signal) {
      request.signal.addEventListener('abort', onRequestAbort, { once: true });
    }

    const ackTimeoutMs = allowAckRetry ? IDEMPOTENT_ACK_TIMEOUT_MS : MUTATING_ACK_TIMEOUT_MS;
    ackTimer = setTimeout(() => {
      if (!acked && !closed) {
        if (allowAckRetry) {
          sendCancelAndCleanup();
          if (!headResolved) {
            headResolved = true;
            rejectHead(new DeadBridgePortError());
          }
        } else {
          failRequest(new Error('Portal failed to acknowledge tunnel request'));
        }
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
          const message = msg.message || `Gateway error (${msg.status || 502})`;
          if (!headResolved) {
            headResolved = true;
            cleanupPort();
            resolveHead({
              status: msg.status || 502,
              respFlags: 0,
              headers: [{ name: 'content-type', value: 'text/plain; charset=utf-8' }],
              cookieDeltas: [],
              hasBody: true,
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
      headers,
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
    } catch {
      cancelLocalUpload();
      try {
        remotePort.close();
      } catch {
        // ignore
      }
      cleanupPort();
      if (!headResolved) {
        headResolved = true;
        rejectHead(allowAckRetry ? new DeadBridgePortError() : new Error('Failed to post to bridge port'));
      }
    }
  });
}
