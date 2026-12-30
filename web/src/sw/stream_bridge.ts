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
import {
  createTransferableRequestBody,
  getActivePrebufferBytes,
  type CreateRequestBodyOptions,
  type UploadStreamHooks,
} from './request_body_bridge';
import { BRIDGE_PING_TIMEOUT_MS, type SessionRegistry, type TabSession } from './session_registry';
import type { UploadProgressSink } from './upload_progress';

export {
  createTransferableRequestBody,
  getActivePrebufferBytes,
  type CreateRequestBodyOptions,
  type UploadStreamHooks,
};

const IDEMPOTENT_ACK_TIMEOUT_MS = 3_000;
const MUTATING_ACK_TIMEOUT_MS = 15_000;
const RESP_HEAD_TIMEOUT_MS = 120_000;
const IDEMPOTENT_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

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
