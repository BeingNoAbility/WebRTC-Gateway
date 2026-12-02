/**
 * Generic Client-Side XHR Upload Progress Tracker (Window & Dedicated Worker)
 * - Restores standard W3C `XMLHttpRequest.upload` `progress` / `load` / `loadend` events
 *   suppressed by browser engines (notably Chromium) when a Service Worker intercepts XHR
 *   via `FetchEvent.respondWith()`.
 * - Uses W3C `Event.isTrusted` detection: if a browser natively dispatches trusted upload
 *   progress events for an XHR, synthetic events step aside automatically (zero double-counting).
 * - Ref-counts the same-origin BroadcastChannel so zero idle listeners remain when no tracked
 *   upload is in flight, and cleans up unconditionally on abort/error/timeout/loadend/re-open.
 */

import { randomHex } from '../shared/crypto';
import {
  UPLOAD_PROGRESS_CHANNEL,
  isUploadProgressMsg,
  type UploadProgressMsg,
} from '../shared/upload_progress';

const textEncoder = new TextEncoder();

export interface BroadcastChannelLike {
  onmessage: ((ev: MessageEvent) => void) | null;
  close(): void;
}

export interface BodySizeResult {
  hasBody: boolean;
  total: number;
}

export function computeXhrBodyByteLength(
  body: Document | XMLHttpRequestBodyInit | null | undefined
): BodySizeResult {
  if (body === null || body === undefined) {
    return { hasBody: false, total: 0 };
  }
  if (typeof body === 'string') {
    if (body.length === 0) return { hasBody: false, total: 0 };
    const total =
      typeof Blob === 'function' ? new Blob([body]).size : textEncoder.encode(body).byteLength;
    return { hasBody: total > 0, total };
  }
  if (ArrayBuffer.isView(body)) {
    return { hasBody: body.byteLength > 0, total: body.byteLength };
  }
  // Use Object.prototype.toString alongside instanceof so cross-realm objects from same-origin
  // about:blank / about:srcdoc child iframes still report accurate upload byte lengths.
  const tag = typeof body === 'object' ? Object.prototype.toString.call(body) : '';
  if (
    (typeof Blob !== 'undefined' && body instanceof Blob) ||
    ((tag === '[object Blob]' || tag === '[object File]') &&
      typeof (body as { size?: unknown }).size === 'number')
  ) {
    const size = (body as { size: number }).size;
    return { hasBody: size > 0, total: size };
  }
  if (
    body instanceof ArrayBuffer ||
    (tag === '[object ArrayBuffer]' &&
      typeof (body as { byteLength?: unknown }).byteLength === 'number')
  ) {
    const byteLength = (body as { byteLength: number }).byteLength;
    return { hasBody: byteLength > 0, total: byteLength };
  }
  if (
    (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) ||
    (tag === '[object URLSearchParams]' &&
      typeof (body as { toString?: unknown }).toString === 'function')
  ) {
    const s = (body as URLSearchParams).toString();
    if (s.length === 0) return { hasBody: false, total: 0 };
    const total = typeof Blob === 'function' ? new Blob([s]).size : textEncoder.encode(s).byteLength;
    return { hasBody: total > 0, total };
  }
  if (
    (typeof FormData !== 'undefined' && body instanceof FormData) ||
    tag === '[object FormData]'
  ) {
    // Exact multipart serialized byte length is provided by SW via request Content-Length.
    return { hasBody: true, total: 0 };
  }
  // Document or other host body object.
  return { hasBody: true, total: 0 };
}

function createProgressEvent(
  type: 'progress' | 'load' | 'loadend',
  init: { lengthComputable: boolean; loaded: number; total: number }
): Event {
  if (typeof ProgressEvent === 'function') {
    return new ProgressEvent(type, init);
  }
  const ev = new Event(type) as Event & {
    lengthComputable: boolean;
    loaded: number;
    total: number;
  };
  Object.defineProperties(ev, {
    lengthComputable: { value: init.lengthComputable, enumerable: true },
    loaded: { value: init.loaded, enumerable: true },
    total: { value: init.total, enumerable: true },
  });
  return ev;
}

interface TrackedUpload {
  id: string;
  xhr: XMLHttpRequest;
  upload: XMLHttpRequestUpload;
  total: number;
  lastLoaded: number;
  sawNativeProgress: boolean;
  sawNativeLoad: boolean;
  ended: boolean;
  cleanup: () => void;
}

function defaultChannelFactory(): BroadcastChannelLike | null {
  if (typeof BroadcastChannel !== 'function') return null;
  try {
    return new BroadcastChannel(UPLOAD_PROGRESS_CHANNEL);
  } catch {
    return null;
  }
}

export class XhrUploadProgressTracker {
  private readonly active = new Map<string, TrackedUpload>();
  private readonly xhrCleanup = new WeakMap<XMLHttpRequest, () => void>();
  private channel: BroadcastChannelLike | null = null;

  constructor(
    private readonly channelFactory: () => BroadcastChannelLike | null = defaultChannelFactory
  ) {}

  get activeCount(): number {
    return this.active.size;
  }

  /**
   * Detaches any prior tracking attached to `xhr` (safe when apps reuse an XHR instance via `.open()`).
   */
  reset(xhr: XMLHttpRequest): void {
    const prev = this.xhrCleanup.get(xhr);
    if (prev) {
      prev();
    }
  }

  track(
    xhr: XMLHttpRequest,
    body: Document | XMLHttpRequestBodyInit | null | undefined
  ): string | null {
    this.reset(xhr);
    const upload = xhr.upload;
    if (!upload || typeof upload.dispatchEvent !== 'function') return null;

    const { hasBody, total } = computeXhrBodyByteLength(body);
    if (!hasBody) return null;

    const ch = this.ensureChannel();
    if (!ch) return null;

    const id = `u_${randomHex(12)}`;
    const onNativeProgress = (ev: Event) => {
      if (ev.isTrusted) {
        entry.sawNativeProgress = true;
      }
    };
    const onNativeLoad = (ev: Event) => {
      if (ev.isTrusted) {
        entry.sawNativeLoad = true;
      }
    };
    const onReadyStateChange = () => {
      if (entry.ended || entry.sawNativeProgress || entry.sawNativeLoad) return;
      // BroadcastChannel progress messages from the SW travel on a separate IPC queue from
      // FetchEvent.respondWith(). On fast uploads, response headers (readyState >= 2) can
      // overtake the final `{ phase: 'end' }` message; finalize synchronously on 2xx/3xx
      // responses so `xhr.upload` progress/load/loadend precede `xhr.onload` per W3C XHR.
      if (xhr.readyState >= 2 && xhr.status >= 200 && xhr.status < 400 && entry.total > 0) {
        this.finalizeEntry(entry, entry.total, entry.total);
      }
    };
    const onTerminal = () => {
      entry.cleanup();
    };

    const entry: TrackedUpload = {
      id,
      xhr,
      upload,
      total,
      lastLoaded: 0,
      sawNativeProgress: false,
      sawNativeLoad: false,
      ended: false,
      cleanup: () => {
        if (!this.active.delete(id)) return;
        if (this.xhrCleanup.get(xhr) === entry.cleanup) {
          this.xhrCleanup.delete(xhr);
        }
        try {
          upload.removeEventListener('progress', onNativeProgress);
          upload.removeEventListener('load', onNativeLoad);
        } catch {
          // ignore
        }
        try {
          xhr.removeEventListener('readystatechange', onReadyStateChange);
          xhr.removeEventListener('loadend', onTerminal);
          xhr.removeEventListener('abort', onTerminal);
          xhr.removeEventListener('error', onTerminal);
          xhr.removeEventListener('timeout', onTerminal);
        } catch {
          // ignore
        }
        this.maybeCloseIdleChannel();
      },
    };

    try {
      upload.addEventListener('progress', onNativeProgress);
      upload.addEventListener('load', onNativeLoad);
      xhr.addEventListener('readystatechange', onReadyStateChange);
      xhr.addEventListener('loadend', onTerminal, { once: true });
      xhr.addEventListener('abort', onTerminal, { once: true });
      xhr.addEventListener('error', onTerminal, { once: true });
      xhr.addEventListener('timeout', onTerminal, { once: true });
    } catch {
      this.maybeCloseIdleChannel();
      return null;
    }

    this.active.set(id, entry);
    this.xhrCleanup.set(xhr, entry.cleanup);
    return id;
  }

  handleMessage(raw: unknown): void {
    if (!isUploadProgressMsg(raw)) return;
    this.applyProgress(raw);
  }

  private applyProgress(msg: UploadProgressMsg): void {
    const entry = this.active.get(msg.id);
    if (!entry || entry.ended || entry.sawNativeProgress) return;

    if (entry.total === 0 && msg.total > 0) {
      entry.total = msg.total;
    }
    const effectiveTotal = entry.total > 0 ? entry.total : msg.total > 0 ? msg.total : 0;
    const lengthComputable = effectiveTotal > 0;

    if (msg.phase === 'progress') {
      const nextLoaded =
        effectiveTotal > 0 ? Math.min(effectiveTotal, msg.loaded) : msg.loaded;
      if (nextLoaded <= entry.lastLoaded) return;
      entry.lastLoaded = nextLoaded;
      try {
        entry.upload.dispatchEvent(
          createProgressEvent('progress', {
            lengthComputable,
            loaded: nextLoaded,
            total: effectiveTotal,
          })
        );
      } catch {
        // ignore listener exceptions
      }
      return;
    }

    this.finalizeEntry(entry, msg.loaded, msg.total);
  }

  private finalizeEntry(
    entry: TrackedUpload,
    rawFinalLoaded: number,
    reportedTotal: number
  ): void {
    if (entry.ended || entry.sawNativeProgress) return;
    entry.ended = true;
    if (entry.total === 0 && reportedTotal > 0) {
      entry.total = reportedTotal;
    }
    const effectiveTotal = entry.total > 0 ? entry.total : reportedTotal > 0 ? reportedTotal : 0;
    const lengthComputable = effectiveTotal > 0;
    const rawFinal = Math.max(entry.lastLoaded, rawFinalLoaded);
    const finalLoaded = effectiveTotal > 0 ? Math.min(effectiveTotal, rawFinal) : rawFinal;
    if (finalLoaded > entry.lastLoaded) {
      entry.lastLoaded = finalLoaded;
      try {
        entry.upload.dispatchEvent(
          createProgressEvent('progress', {
            lengthComputable,
            loaded: finalLoaded,
            total: effectiveTotal,
          })
        );
      } catch {
        // ignore listener exceptions
      }
    }
    if (!entry.sawNativeLoad) {
      try {
        entry.upload.dispatchEvent(
          createProgressEvent('load', {
            lengthComputable,
            loaded: finalLoaded,
            total: effectiveTotal,
          })
        );
        entry.upload.dispatchEvent(
          createProgressEvent('loadend', {
            lengthComputable,
            loaded: finalLoaded,
            total: effectiveTotal,
          })
        );
      } catch {
        // ignore listener exceptions
      }
    }
    entry.cleanup();
  }

  private ensureChannel(): BroadcastChannelLike | null {
    if (this.channel) return this.channel;
    const ch = this.channelFactory();
    if (!ch) return null;
    ch.onmessage = (ev) => this.handleMessage(ev.data);
    this.channel = ch;
    return ch;
  }

  private maybeCloseIdleChannel(): void {
    if (this.active.size === 0 && this.channel) {
      const ch = this.channel;
      this.channel = null;
      ch.onmessage = null;
      try {
        ch.close();
      } catch {
        // ignore
      }
    }
  }
}
