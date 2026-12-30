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

import {
  UPLOAD_PROGRESS_CHANNEL,
  isUploadProgressMsg,
  type UploadProgressMsg,
} from '../shared/upload_progress';

function randomUploadIdHex(numBytes = 12): string {
  const bytes = new Uint8Array(numBytes);
  crypto.getRandomValues(bytes);
  let hex = '';
  for (let i = 0; i < bytes.byteLength; i++) {
    hex += bytes[i].toString(16).padStart(2, '0');
  }
  return hex;
}

const textEncoder = new TextEncoder();

export interface BroadcastChannelLike {
  onmessage: ((ev: MessageEvent) => void) | null;
  close(): void;
}

export interface BodySizeResult {
  hasBody: boolean;
  /** Exact wire byte length when synchronously known (string, ArrayBuffer/View, Blob/File, URLSearchParams); null for FormData/Document/streams. */
  exactTotal: number | null;
  /** Exact or display-only estimated byte total for ProgressEvent.total (`lengthComputable`). */
  total: number;
}

const MAX_FORMDATA_ESTIMATE_ENTRIES = 10_000;

function utf8ByteLen(s: string): number {
  if (s.length === 0) return 0;
  return typeof Blob === 'function' ? new Blob([s]).size : textEncoder.encode(s).byteLength;
}

function estimateFormDataByteLength(fd: unknown): number {
  if (!fd || typeof fd !== 'object') return 0;
  const forEach = (fd as { forEach?: unknown }).forEach;
  if (typeof forEach !== 'function') return 0;
  let total = 44; // closing boundary `--<boundary>--\r\n`
  let entries = 0;
  try {
    (forEach as (cb: (val: unknown, key: string) => void) => void).call(fd, (val, key) => {
      entries++;
      if (entries > MAX_FORMDATA_ESTIMATE_ENTRIES) return;
      const keyBytes = utf8ByteLen(String(key));
      if (typeof val === 'string') {
        total += 96 + keyBytes + utf8ByteLen(val);
      } else if (val && typeof val === 'object' && typeof (val as { size?: unknown }).size === 'number') {
        const size = (val as { size: number }).size;
        const name = typeof (val as { name?: unknown }).name === 'string' ? (val as { name: string }).name : '';
        total += 140 + keyBytes + utf8ByteLen(name) + Math.max(0, Math.trunc(size));
      } else {
        total += 96 + keyBytes;
      }
    });
  } catch {
    return 0;
  }
  return total;
}

export type XhrUploadBody = Parameters<XMLHttpRequest['send']>[0] | BodyInit;

export function computeXhrBodyByteLength(
  body: XhrUploadBody | null | undefined
): BodySizeResult {
  if (body === null || body === undefined) {
    return { hasBody: false, exactTotal: null, total: 0 };
  }
  if (typeof body === 'string') {
    if (body.length === 0) return { hasBody: false, exactTotal: 0, total: 0 };
    const total = utf8ByteLen(body);
    return { hasBody: total > 0, exactTotal: total, total };
  }
  if (ArrayBuffer.isView(body)) {
    return { hasBody: body.byteLength > 0, exactTotal: body.byteLength, total: body.byteLength };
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
    return { hasBody: size > 0, exactTotal: size, total: size };
  }
  if (
    body instanceof ArrayBuffer ||
    (tag === '[object ArrayBuffer]' &&
      typeof (body as { byteLength?: unknown }).byteLength === 'number')
  ) {
    const byteLength = (body as { byteLength: number }).byteLength;
    return { hasBody: byteLength > 0, exactTotal: byteLength, total: byteLength };
  }
  if (
    (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) ||
    (tag === '[object URLSearchParams]' &&
      typeof (body as { toString?: unknown }).toString === 'function')
  ) {
    const s = (body as URLSearchParams).toString();
    if (s.length === 0) return { hasBody: false, exactTotal: 0, total: 0 };
    const total = utf8ByteLen(s);
    return { hasBody: total > 0, exactTotal: total, total };
  }
  if (
    (typeof FormData !== 'undefined' && body instanceof FormData) ||
    tag === '[object FormData]'
  ) {
    // Exact multipart serialized byte length is backfilled by SW when pre-buffered (<= 2 MiB);
    // for larger streamed FormData bodies, estimate from part sizes for UI progress display only
    // (NEVER sent as HTTP Content-Length).
    const estimated = estimateFormDataByteLength(body);
    return { hasBody: true, exactTotal: null, total: estimated };
  }
  // ReadableStream, Document, or other host body object.
  return { hasBody: true, exactTotal: null, total: 0 };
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
  hasExactTotal: boolean;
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
    body: Parameters<XMLHttpRequest['send']>[0]
  ): string | null {
    this.reset(xhr);
    const upload = xhr.upload;
    if (!upload || typeof upload.dispatchEvent !== 'function') return null;

    const { hasBody, exactTotal, total } = computeXhrBodyByteLength(body);
    if (!hasBody) return null;

    const ch = this.ensureChannel();
    if (!ch) return null;

    const id = `u_${randomUploadIdHex(12)}`;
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
      // FetchEvent.respondWith(). On fast uploads (including FormData), response headers
      // (readyState >= 2) can overtake `{ phase: 'end' }`; finalize synchronously on 2xx/3xx
      // responses so `xhr.upload` progress/load/loadend precede `xhr.onload` per W3C XHR.
      if (xhr.readyState >= 2 && xhr.status >= 200 && xhr.status < 400) {
        const finalBytes = Math.max(entry.total, entry.lastLoaded);
        if (finalBytes > 0) {
          this.finalizeEntry(entry, finalBytes, finalBytes);
        }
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
      hasExactTotal: exactTotal !== null,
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

    if (msg.total > 0 && (!entry.hasExactTotal || entry.total === 0)) {
      entry.total = msg.total;
      entry.hasExactTotal = true;
    } else if (!entry.hasExactTotal && entry.total > 0 && msg.loaded > entry.total) {
      entry.total = msg.loaded;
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
    if (reportedTotal > 0 && (!entry.hasExactTotal || entry.total === 0)) {
      entry.total = reportedTotal;
      entry.hasExactTotal = true;
    } else if (!entry.hasExactTotal && rawFinalLoaded > 0) {
      // Exact streamed byte count is now known upon EOF: snap estimated FormData total to actual bytes.
      entry.total = rawFinalLoaded;
      entry.hasExactTotal = true;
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
