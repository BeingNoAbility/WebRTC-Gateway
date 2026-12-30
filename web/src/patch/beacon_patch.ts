/**
 * W3C Beacon API (`Navigator.prototype.sendBeacon`) Compatibility & Zero-Leak Patch (WC-01)
 * - Strictly enforces W3C Beacon §3.1: synchronous boolean return, HTTP(S) URL validation
 *   (`TypeError` on invalid / non-HTTP(S) URL), `TypeError` on `ReadableStream` (or
 *   `SharedArrayBuffer`) bodies, and the 64 KiB queued keepalive payload quota (`false` when exceeded).
 * - Rewrites `backendOrigin -> sandboxOrigin`; routes same-origin and rewritten targets through the
 *   gateway-patched `fetch(url, { method: 'POST', body, credentials: 'include', keepalive: true })`
 *   (inheriting Gecko's `keepalive: false` downgrade, inline `X-P2P-Cookie-Mutations` sync,
 *   exact `X-P2P-Body-Length`, and `SW_EVICTED` recovery, with `.catch(() => {})` to prevent
 *   unhandled rejections).
 * - Supports same-origin `about:blank` / `about:srcdoc` child iframes by delegating same-origin
 *   beacons to the SW-controlled parent window's patched `fetch`, eliminating signaling leaks.
 * - Passes true cross-origin targets straight through to native `origSendBeacon` with ZERO
 *   gateway internal headers (`X-P2P-Cookie-Mutations`, `X-P2P-Body-Length`, etc.).
 */

import { rewriteBackendUrl } from '../shared/url_rewrite';
import { resolveEffectiveBaseHref, type RuntimePatchConfig } from './types';

export const MAX_BEACON_BYTES = 65_536;
const MAX_FORMDATA_ENTRIES = 10_000;
const FORM_BOUNDARY_OVERHEAD_BYTES = 34; // `--<30-char-boundary>\r\n`
const FORM_CLOSING_BOUNDARY_BYTES = 36; // `--<30-char-boundary>--\r\n`

const textEncoder = new TextEncoder();

export interface BeaconQuotaTracker {
  tryReserve: (bytes: number) => boolean;
  release: (bytes: number) => void;
  getInFlightBytes: () => number;
}

export function createBeaconQuotaTracker(maxBytes = MAX_BEACON_BYTES): BeaconQuotaTracker {
  let inFlightBytes = 0;
  return {
    tryReserve(bytes: number): boolean {
      const n = Math.max(0, Math.trunc(bytes));
      if (n > maxBytes || inFlightBytes + n > maxBytes) {
        return false;
      }
      inFlightBytes += n;
      return true;
    },
    release(bytes: number): void {
      const n = Math.max(0, Math.trunc(bytes));
      inFlightBytes = Math.max(0, inFlightBytes - n);
    },
    getInFlightBytes(): number {
      return inFlightBytes;
    },
  };
}

function utf8ByteLen(s: string): number {
  if (s.length === 0) return 0;
  return typeof Blob === 'function' ? new Blob([s]).size : textEncoder.encode(s).byteLength;
}

function isReadableStreamLike(val: unknown): boolean {
  if (!val || typeof val !== 'object') return false;
  if (typeof ReadableStream !== 'undefined' && val instanceof ReadableStream) return true;
  if (Object.prototype.toString.call(val) === '[object ReadableStream]') return true;
  const rec = val as Record<string, unknown>;
  return typeof rec.getReader === 'function' && typeof rec.pipeThrough === 'function';
}

function isSharedArrayBufferLike(val: unknown): boolean {
  if (!val || typeof val !== 'object') return false;
  if (typeof SharedArrayBuffer !== 'undefined' && val instanceof SharedArrayBuffer) return true;
  return Object.prototype.toString.call(val) === '[object SharedArrayBuffer]';
}

function estimateFormDataWireBytes(fd: unknown): number {
  const forEach = (fd as { forEach?: unknown }).forEach;
  if (typeof forEach !== 'function') return FORM_CLOSING_BOUNDARY_BYTES;
  let total = FORM_CLOSING_BOUNDARY_BYTES;
  let entries = 0;
  let overflowed = false;
  (forEach as (cb: (val: unknown, key: string) => void) => void).call(fd, (val, key) => {
    entries++;
    if (entries > MAX_FORMDATA_ENTRIES) {
      overflowed = true;
      return;
    }
    const keyBytes = utf8ByteLen(String(key));
    if (typeof val === 'string') {
      // `Content-Disposition: form-data; name="<key>"\r\n\r\n<val>\r\n`
      total += FORM_BOUNDARY_OVERHEAD_BYTES + 44 + keyBytes + utf8ByteLen(val);
    } else if (
      val &&
      typeof val === 'object' &&
      typeof (val as { size?: unknown }).size === 'number'
    ) {
      const size = Math.max(0, Math.trunc((val as { size: number }).size));
      const name =
        typeof (val as { name?: unknown }).name === 'string'
          ? (val as { name: string }).name
          : 'blob';
      const type =
        typeof (val as { type?: unknown }).type === 'string' && (val as { type: string }).type
          ? (val as { type: string }).type
          : 'application/octet-stream';
      // `Content-Disposition: form-data; name="<key>"; filename="<name>"\r\nContent-Type: <type>\r\n\r\n<bytes>\r\n`
      total +=
        FORM_BOUNDARY_OVERHEAD_BYTES +
        73 +
        keyBytes +
        utf8ByteLen(name) +
        utf8ByteLen(type) +
        size;
    } else {
      total += FORM_BOUNDARY_OVERHEAD_BYTES + 44 + keyBytes + utf8ByteLen(String(val));
    }
  });
  return overflowed ? MAX_BEACON_BYTES + 1 : total;
}

/**
 * Validates `data` per W3C Beacon §3.1 and returns the normalized `BodyInit | null` alongside
 * its wire byte length for 64 KiB keepalive quota enforcement.
 * Throws `TypeError` for `ReadableStream` or `SharedArrayBuffer` / shared-buffer views.
 */
export function computeBeaconBodyByteLength(data: unknown): {
  normalizedBody: BodyInit | null;
  byteLength: number;
} {
  if (data === null || data === undefined) {
    return { normalizedBody: null, byteLength: 0 };
  }
  if (isReadableStreamLike(data)) {
    throw new TypeError(
      "Failed to execute 'sendBeacon' on 'Navigator': sendBeacon() with a Stream is not supported."
    );
  }
  if (typeof data === 'string') {
    return { normalizedBody: data, byteLength: utf8ByteLen(data) };
  }
  if (isSharedArrayBufferLike(data)) {
    throw new TypeError(
      "Failed to execute 'sendBeacon' on 'Navigator': SharedArrayBuffer is not supported."
    );
  }
  if (ArrayBuffer.isView(data)) {
    if (isSharedArrayBufferLike(data.buffer)) {
      throw new TypeError(
        "Failed to execute 'sendBeacon' on 'Navigator': ArrayBufferView backed by SharedArrayBuffer is not supported."
      );
    }
    return { normalizedBody: data as BodyInit, byteLength: data.byteLength };
  }
  const tag = typeof data === 'object' ? Object.prototype.toString.call(data) : '';
  if (
    data instanceof ArrayBuffer ||
    (tag === '[object ArrayBuffer]' &&
      typeof (data as { byteLength?: unknown }).byteLength === 'number')
  ) {
    return {
      normalizedBody: data as ArrayBuffer,
      byteLength: (data as { byteLength: number }).byteLength,
    };
  }
  if (
    (typeof Blob !== 'undefined' && data instanceof Blob) ||
    ((tag === '[object Blob]' || tag === '[object File]') &&
      typeof (data as { size?: unknown }).size === 'number')
  ) {
    return {
      normalizedBody: data as Blob,
      byteLength: Math.max(0, Math.trunc((data as { size: number }).size)),
    };
  }
  if (
    (typeof URLSearchParams !== 'undefined' && data instanceof URLSearchParams) ||
    (tag === '[object URLSearchParams]' &&
      typeof (data as { toString?: unknown }).toString === 'function')
  ) {
    return {
      normalizedBody: data as URLSearchParams,
      byteLength: utf8ByteLen((data as URLSearchParams).toString()),
    };
  }
  if (
    (typeof FormData !== 'undefined' && data instanceof FormData) ||
    tag === '[object FormData]'
  ) {
    return {
      normalizedBody: data as FormData,
      byteLength: estimateFormDataWireBytes(data),
    };
  }
  // WebIDL `BodyInit` union includes `USVString`: stringify arbitrary non-body values.
  const asText = String(data);
  return { normalizedBody: asText, byteLength: utf8ByteLen(asText) };
}

export interface BeaconPatchOptions {
  targetWin?: Window;
  parentWin?: Window;
  fetchImpl?: typeof fetch;
  quotaTracker?: BeaconQuotaTracker;
}

function resolveOrigin(win: Window): string {
  try {
    if (typeof win.origin === 'string' && win.origin && win.origin !== 'null') {
      return win.origin;
    }
    const locOrigin = win.location?.origin;
    return typeof locOrigin === 'string' && locOrigin !== 'null' ? locOrigin : '';
  } catch {
    return '';
  }
}

/**
 * Patches `Navigator.prototype.sendBeacon` (falling back to `navigator.sendBeacon` in mock
 * environments without a `Navigator` prototype) and returns a clean `restore()` callback.
 */
export function installBeaconPatch(
  cfg: RuntimePatchConfig,
  opts: BeaconPatchOptions = {}
): () => void {
  const targetWin = opts.targetWin ?? (typeof window !== 'undefined' ? window : undefined);
  if (!targetWin) return () => {};
  const parentWin = opts.parentWin ?? targetWin;
  const targetNav = targetWin.navigator;
  if (!targetNav) return () => {};

  const NavCtor = (targetWin as unknown as { Navigator?: { prototype?: Navigator } }).Navigator;
  const navProto = NavCtor?.prototype;
  const patchTarget: object =
    navProto && typeof navProto.sendBeacon === 'function'
      ? navProto
      : typeof targetNav.sendBeacon === 'function'
        ? targetNav
        : null!;
  if (!patchTarget) return () => {};

  const origDesc = Object.getOwnPropertyDescriptor(patchTarget, 'sendBeacon');
  const hadOwn = Object.prototype.hasOwnProperty.call(patchTarget, 'sendBeacon');
  const origSendBeacon = (patchTarget as { sendBeacon: Navigator['sendBeacon'] }).sendBeacon;
  if (typeof origSendBeacon !== 'function') return () => {};

  const fetchImpl =
    opts.fetchImpl ??
    (typeof parentWin.fetch === 'function' ? parentWin.fetch.bind(parentWin) : null);
  if (!fetchImpl) return () => {};

  const quota = opts.quotaTracker ?? createBeaconQuotaTracker();

  const patchedSendBeacon = function (
    this: Navigator,
    url: string | URL,
    data?: BodyInit | null
  ): boolean {
    if (
      this !== targetNav &&
      (!NavCtor || !(this instanceof (NavCtor as unknown as new () => Navigator)))
    ) {
      throw new TypeError('Illegal invocation');
    }
    if (arguments.length < 1) {
      throw new TypeError(
        "Failed to execute 'sendBeacon' on 'Navigator': 1 argument required, but only 0 present."
      );
    }

    const rawUrl = String(url);
    const parentOrigin = resolveOrigin(parentWin);
    const fallbackHref =
      parentWin.document?.baseURI ||
      parentWin.location?.href ||
      (parentOrigin ? `${parentOrigin}/` : '');
    const baseHref = resolveEffectiveBaseHref(targetWin, fallbackHref);

    let parsedOriginal: URL;
    try {
      parsedOriginal = new URL(rawUrl, baseHref);
    } catch {
      throw new TypeError(
        `Failed to execute 'sendBeacon' on 'Navigator': Invalid URL '${rawUrl}'.`
      );
    }
    if (parsedOriginal.protocol !== 'http:' && parsedOriginal.protocol !== 'https:') {
      throw new TypeError(
        "Failed to execute 'sendBeacon' on 'Navigator': Beacons are only supported over HTTP(S)."
      );
    }

    // W3C Beacon §3.1 Step 5: ReadableStream is rejected unconditionally before origin routing.
    if (data !== null && data !== undefined && isReadableStreamLike(data)) {
      throw new TypeError(
        "Failed to execute 'sendBeacon' on 'Navigator': sendBeacon() with a Stream is not supported."
      );
    }

    const rewritten = rewriteBackendUrl(rawUrl, {
      currentOrigin: parentOrigin,
      portalOrigin: cfg.portalOrigin,
      nodeId: cfg.nodeId,
      targetOrigin: cfg.backendOrigin,
      pinnedPk: cfg.pinnedPk,
      baseHref,
    });

    let parsedTarget: URL | null = null;
    try {
      parsedTarget = new URL(rewritten, baseHref);
    } catch {
      parsedTarget = null;
    }
    const isSameOrigin = Boolean(
      parsedTarget &&
        (parsedTarget.protocol === 'http:' || parsedTarget.protocol === 'https:') &&
        parentOrigin &&
        parsedTarget.origin === parentOrigin
    );

    if (!isSameOrigin || !parsedTarget) {
      // Pass already-coerced `parsedOriginal.href` (single WebIDL USVString coercion) so a
      // stateful `url.toString()` object can never switch from cross-origin to same-origin TOCTOU.
      return arguments.length < 2
        ? origSendBeacon.call(this, parsedOriginal.href)
        : origSendBeacon.call(this, parsedOriginal.href, data);
    }

    const { normalizedBody, byteLength } = computeBeaconBodyByteLength(data);
    if (!quota.tryReserve(byteLength)) {
      return false;
    }

    let released = false;
    const release = (): void => {
      if (released) return;
      released = true;
      quota.release(byteLength);
    };

    try {
      const init: RequestInit = {
        method: 'POST',
        credentials: 'include',
        keepalive: true,
      };
      if (normalizedBody !== null) {
        init.body = normalizedBody;
      }
      const result: unknown = fetchImpl(parsedTarget.href, init);
      if (result && typeof (result as PromiseLike<unknown>).then === 'function') {
        void Promise.resolve(result).then(release, release).catch(() => {});
      } else {
        release();
      }
      return true;
    } catch {
      release();
      return false;
    }
  };

  try {
    Object.defineProperty(patchTarget, 'sendBeacon', {
      configurable: true,
      writable: true,
      enumerable: origDesc?.enumerable ?? true,
      value: patchedSendBeacon,
    });
  } catch {
    try {
      (patchTarget as { sendBeacon: Navigator['sendBeacon'] }).sendBeacon = patchedSendBeacon;
    } catch {
      return () => {};
    }
  }

  return () => {
    try {
      if (hadOwn && origDesc) {
        Object.defineProperty(patchTarget, 'sendBeacon', origDesc);
      } else {
        delete (patchTarget as Record<string, unknown>).sendBeacon;
      }
    } catch {
      // ignore non-configurable environments
    }
  };
}
