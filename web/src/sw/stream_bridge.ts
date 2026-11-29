/**
 * Service Worker Per-Request Stream Bridge (Native Transferable ReadableStream)
 * - Transfers JS-backed ReadableStream<Uint8Array> directly over MessagePort for BOTH
 *   uploads and downloads — eliminating manual IPC chunk/credit loops while preserving
 *   native pull-based backpressure end-to-end.
 * - Handles Firefox's `request.body === undefined` via `request.arrayBuffer()` fallback.
 * - Invokes `onAck` immediately on `REQ_ACK` so cookie mutations commit as soon as the
 *   tunnel transmits the request headers instead of waiting for slow HTTP responses.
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
import { BRIDGE_PING_TIMEOUT_MS, type SessionRegistry, type TabSession } from './session_registry';

const IDEMPOTENT_ACK_TIMEOUT_MS = 3_000;
const MUTATING_ACK_TIMEOUT_MS = 15_000;
const RESP_HEAD_TIMEOUT_MS = 120_000;
const DOWNLOAD_STREAM_HWM_BYTES = 512 * 1024;
const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

function toTransferableArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  if (
    bytes.buffer instanceof ArrayBuffer &&
    bytes.byteOffset === 0 &&
    bytes.byteLength === bytes.buffer.byteLength
  ) {
    return bytes.buffer;
  }
  return bytes.slice().buffer;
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
 * Extracts a ReadableStream<Uint8Array> from a Fetch Request.
 * Works across Chromium, Safari, and Firefox (including Firefox where FetchEvent.request.body
 * can be `undefined` on body-bearing POST/PUT/PATCH requests).
 * Optional `progressRef.touch` is invoked on upload progress/EOF so long active uploads do not
 * trip the 120s response-header timeout prematurely (P1-10 / G16).
 */
export async function createTransferableRequestBody(
  request: Request,
  progressRef?: { touch: () => void }
): Promise<{ hasBody: boolean; bodyStream?: ReadableStream<Uint8Array> }> {
  const method = request.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD') {
    return { hasBody: false };
  }

  const rawBody = request.body;
  if (rawBody !== null && rawBody !== undefined) {
    let reader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    const transferable = new ReadableStream<Uint8Array>(
      {
        async pull(controller) {
          if (!reader) {
            reader = rawBody.getReader();
          }
          const { done, value } = await reader.read();
          progressRef?.touch();
          if (done) {
            try {
              reader.releaseLock();
            } catch {
              // ignore
            }
            reader = null;
            controller.close();
            return;
          }
          if (value && value.byteLength > 0) {
            controller.enqueue(value);
          }
        },
        cancel(reason) {
          const r = reader;
          reader = null;
          if (r) {
            return r.cancel(reason).catch(() => {});
          }
          return rawBody.cancel(reason).catch(() => {});
        },
      },
      new CountQueuingStrategy({ highWaterMark: 4 })
    );
    return { hasBody: true, bodyStream: transferable };
  }

  // Firefox FetchEvent.request.body === undefined fallback: read via arrayBuffer().
  if (rawBody === undefined) {
    const ab = await request.arrayBuffer();
    if (ab.byteLength === 0) {
      return { hasBody: false };
    }
    const bytes = new Uint8Array(ab);
    const bodyStream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(bytes);
        controller.close();
        progressRef?.touch();
      },
    });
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
  onAck?: () => void
): Promise<{ session: TabSession; response: TunnelResponseHead }> {
  if (request.signal?.aborted) {
    throw new DOMException('Request aborted', 'AbortError');
  }

  if (!session.port) {
    registry.evictDeadPort(session.tabId, null);
    throw new DeadBridgePortError();
  }

  const progressRef = { touch: () => {} };
  const { hasBody, bodyStream } = await createTransferableRequestBody(request, progressRef);
  const method = request.method.toUpperCase();
  const isIdempotent = !hasBody && IDEMPOTENT_METHODS.has(method);

  try {
    const resp = await sendSingleAttempt(
      session,
      request,
      target,
      headers,
      hasBody,
      bodyStream,
      progressRef,
      isIdempotent,
      fetchCtx,
      cookieMutations,
      onAck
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

function sendSingleAttempt(
  session: TabSession,
  request: Request,
  target: string,
  headers: HeaderField[],
  hasBody: boolean,
  bodyStream: ReadableStream<Uint8Array> | undefined,
  progressRef: { touch: () => void },
  allowAckRetry: boolean,
  fetchCtx: number,
  cookieMutations: ClientCookieMutation[],
  onAck?: () => void
): Promise<TunnelResponseHead> {
  return new Promise<TunnelResponseHead>((resolveHead, rejectHead) => {
    const bridgePort = session.port;
    if (!bridgePort) {
      void bodyStream?.cancel().catch(() => {});
      rejectHead(new DeadBridgePortError());
      return;
    }

    const reqId = nextReqId();
    const channel = new MessageChannel();
    const localPort = channel.port1;
    const remotePort = channel.port2;

    let acked = false;
    let headResolved = false;
    let closed = false;
    let ackTimer: ReturnType<typeof setTimeout> | undefined;
    let headTimer: ReturnType<typeof setTimeout> | undefined;
    let bodyTransferred = false;
    let localUploadReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
    let fallbackRespCtrl: ReadableStreamDefaultController<Uint8Array> | null = null;
    let unackedRespBytes = 0;
    let unackedRespChunks = 0;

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

    const resetHeadTimer = () => {
      if (headResolved || closed) return;
      if (headTimer !== undefined) {
        clearTimeout(headTimer);
      }
      headTimer = setTimeout(() => {
        if (!headResolved && !closed) {
          failRequest(new Error('Gateway timeout waiting for response headers'));
        }
      }, RESP_HEAD_TIMEOUT_MS);
    };
    progressRef.touch = resetHeadTimer;

    const cancelLocalUpload = () => {
      if (localUploadReader) {
        const r = localUploadReader;
        localUploadReader = null;
        void r.cancel().catch(() => {});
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

    const onRequestAbort = () => {
      failRequest(new DOMException('Request aborted', 'AbortError'));
    };

    if (request.signal?.aborted) {
      void bodyStream?.cancel().catch(() => {});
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

    const flushRespPull = () => {
      if (closed || unackedRespBytes <= 0) return;
      const bytes = unackedRespBytes;
      const chunks = unackedRespChunks;
      unackedRespBytes = 0;
      unackedRespChunks = 0;
      try {
        localPort.postMessage({ type: 'RESP_PULL', bytes, chunks });
      } catch {
        // ignore
      }
    };

    const pumpOneUploadChunk = () => {
      if (closed || !bodyStream || bodyTransferred) return;
      if (!localUploadReader) {
        try {
          localUploadReader = bodyStream.getReader();
        } catch (err) {
          const message = err instanceof Error ? err.message : 'Unable to lock upload body';
          try {
            localPort.postMessage({ type: 'REQ_ERROR', message });
          } catch {
            // ignore
          }
          return;
        }
      }
      const reader = localUploadReader;
      void reader
        .read()
        .then(({ done, value }) => {
          if (closed) return;
          resetHeadTimer();
          if (done) {
            localUploadReader = null;
            try {
              reader.releaseLock();
            } catch {
              // ignore
            }
            try {
              localPort.postMessage({ type: 'REQ_END' });
            } catch {
              // ignore
            }
            return;
          }
          if (!value || value.byteLength === 0) {
            pumpOneUploadChunk();
            return;
          }
          const ab = toTransferableArrayBuffer(value);
          try {
            localPort.postMessage({ type: 'REQ_CHUNK', data: ab }, [ab]);
          } catch {
            // ignore
          }
        })
        .catch((err) => {
          if (closed) return;
          localUploadReader = null;
          const message = err instanceof Error ? err.message : 'Upload body read failed';
          try {
            localPort.postMessage({ type: 'REQ_ERROR', message });
          } catch {
            // ignore
          }
        });
    };

    localPort.onmessage = (ev: MessageEvent) => {
      if (closed) return;
      const msg = ev.data as RequestPortDownMsg;
      if (!isRecord(msg) || typeof msg.type !== 'string') return;

      switch (msg.type) {
        case 'REQ_ACK':
          fireAck();
          break;

        case 'REQ_PULL':
          pumpOneUploadChunk();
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
            const qs =
              typeof ByteLengthQueuingStrategy === 'function'
                ? new ByteLengthQueuingStrategy({ highWaterMark: DOWNLOAD_STREAM_HWM_BYTES })
                : undefined;
            respStream = new ReadableStream<Uint8Array>(
              {
                start(controller) {
                  fallbackRespCtrl = controller;
                },
                pull() {
                  flushRespPull();
                },
                cancel() {
                  fallbackRespCtrl = null;
                  sendCancelAndCleanup();
                },
              },
              qs
            );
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

        case 'RESP_CHUNK': {
          if (!fallbackRespCtrl) return;
          const raw: unknown = msg.data;
          const bytes =
            raw instanceof ArrayBuffer
              ? new Uint8Array(raw)
              : ArrayBuffer.isView(raw)
                ? new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength)
                : null;
          if (!bytes) return;
          try {
            fallbackRespCtrl.enqueue(bytes);
            unackedRespBytes += bytes.byteLength;
            unackedRespChunks++;
            if ((fallbackRespCtrl.desiredSize ?? 1) > 0) {
              flushRespPull();
            }
          } catch {
            fallbackRespCtrl = null;
            sendCancelAndCleanup();
          }
          break;
        }

        case 'RESP_DONE': {
          if (fallbackRespCtrl) {
            const ctrl = fallbackRespCtrl;
            fallbackRespCtrl = null;
            try {
              ctrl.close();
            } catch {
              // ignore
            }
          }
          cleanupPort();
          break;
        }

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
            if (fallbackRespCtrl) {
              const ctrl = fallbackRespCtrl;
              fallbackRespCtrl = null;
              try {
                ctrl.error(new Error(message));
              } catch {
                // ignore
              }
            }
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
      method: request.method.toUpperCase(),
      target,
      headers,
      hasBody,
      fetchCtx,
      cookieMutations,
    };

    const tryPostChunked = () => {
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
          // Runtime downgrade if cross-context ReadableStream transfer fails (e.g. Safari 17–26.x).
          if (err instanceof DOMException && err.name === 'DataCloneError') {
            setTransferableReadableStreamSupport(false);
            tryPostChunked();
          } else {
            throw err;
          }
        }
      } else {
        tryPostChunked();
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
