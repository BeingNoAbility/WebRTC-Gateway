import {
  isCookieDelta,
  isRecord,
  type ClientCookieMutation,
  type CookieDelta,
  type WsPortFromPortalMsg,
} from '../shared/ipc';
import { rewriteWebSocketTarget } from '../shared/url_rewrite';
import {
  makeRewriteCtxForWindow,
  type PrivateSWHandle,
  type RuntimePatchConfig,
} from './types';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

function truncateUtf8Bytes(str: string, maxBytes: number): string {
  const bytes = textEncoder.encode(str);
  if (bytes.byteLength <= maxBytes) return str;
  let end = maxBytes;
  while (end > 0 && (bytes[end] & 0xc0) === 0x80) {
    end--;
  }
  return textDecoder.decode(bytes.subarray(0, end));
}

function canonicalizeWebSocketUrl(rawUrl: string, baseHref: string): string {
  try {
    const u = new URL(rawUrl, baseHref);
    if (u.protocol === 'http:') u.protocol = 'ws:';
    else if (u.protocol === 'https:') u.protocol = 'wss:';
    return u.href;
  } catch {
    return rawUrl;
  }
}

function throwWebSocketSyntaxError(
  DOMExceptionCtor: typeof DOMException | undefined,
  message: string
): never {
  if (typeof DOMExceptionCtor === 'function') {
    throw new DOMExceptionCtor(message, 'SyntaxError');
  }
  throw new SyntaxError(message);
}

function createWebSocketDomError(
  DOMExceptionCtor: typeof DOMException | undefined,
  message: string,
  name: string
): Error {
  if (typeof DOMExceptionCtor === 'function') {
    return new DOMExceptionCtor(message, name);
  }
  const err = new Error(message);
  err.name = name;
  return err;
}

/**
 * Checks whether a WebSocket input/resolved URL contains a `#fragment` identifier
 * (including a bare trailing `#`), which WHATWG WebSockets §4 requires rejecting with SyntaxError.
 */
export function hasWebSocketUrlFragment(rawUrl: string, baseHref: string): boolean {
  if (rawUrl.includes('#')) return true;
  try {
    const parsed = new URL(rawUrl, baseHref);
    return parsed.hash.length > 0 || parsed.href.includes('#');
  } catch {
    return false;
  }
}

const WS_SUBPROTO_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;

/**
 * Validates WHATWG / RFC 6455 WebSocket subprotocol list: every entry must be a non-empty
 * RFC 9110 HTTP token and duplicate subprotocols are forbidden (throws SyntaxError).
 */
export function validateWebSocketSubprotocols(protocols: string[]): void {
  const seen = new Set<string>();
  for (const p of protocols) {
    if (!p || !WS_SUBPROTO_TOKEN_RE.test(p) || seen.has(p)) {
      if (typeof DOMException === 'function') {
        throw new DOMException(`Invalid or duplicate WebSocket subprotocol '${p}'`, 'SyntaxError');
      }
      throw new SyntaxError(`Invalid or duplicate WebSocket subprotocol '${p}'`);
    }
    seen.add(p);
  }
}

export interface VirtualWebSocketHandle {
  getOpenSocketCount: () => number;
  closeAll: () => void;
}

export interface InstallVirtualWebSocketOptions {
  targetWin?: Window;
  ownerWin?: Window;
  onOpenCountChange?: (delta: number) => void;
  registerUnloadCleanup?: (fn: () => void) => void;
  onConstruct?: () => void;
}

export function installVirtualWebSocket(
  cfg: RuntimePatchConfig,
  swHandle: PrivateSWHandle | null,
  getPendingMutations: () => { list: ClientCookieMutation[]; maxSeq: number },
  onMutationsSent: (maxSeq: number) => void,
  onCookieDeltas: (deltas: CookieDelta[]) => void,
  opts: InstallVirtualWebSocketOptions = {}
): VirtualWebSocketHandle {
  const win = opts.targetWin ?? window;
  const ownerWin = opts.ownerWin ?? window;
  const rawNativeWS = (win as unknown as { WebSocket?: typeof WebSocket }).WebSocket;
  if (!swHandle || !rawNativeWS) return { getOpenSocketCount: () => 0, closeAll: () => {} };
  const NativeWS: typeof WebSocket = rawNativeWS;

  type RealmConstructors = {
    EventTarget?: typeof EventTarget;
    Event?: typeof Event;
    MessageEvent?: typeof MessageEvent;
    CloseEvent?: typeof CloseEvent;
    DOMException?: typeof DOMException;
    Blob?: typeof Blob;
    ArrayBuffer?: typeof ArrayBuffer;
  };
  const realm = win as unknown as RealmConstructors;
  const BaseEventTarget = realm.EventTarget || EventTarget;
  const EventCtor = realm.Event || Event;
  const MessageEventCtor = realm.MessageEvent || MessageEvent;
  const CloseEventCtor = realm.CloseEvent || CloseEvent;
  const DOMExceptionCtor =
    realm.DOMException || (typeof DOMException === 'function' ? DOMException : undefined);
  const BlobCtor = realm.Blob || Blob;
  const ArrayBufferCtor = realm.ArrayBuffer || ArrayBuffer;

  const openSockets = new Set<VirtualWebSocket>();
  const closeAllOnUnload = () => {
    for (const sock of Array.from(openSockets)) {
      sock.closeOnUnload();
    }
  };
  if (opts.registerUnloadCleanup) {
    opts.registerUnloadCleanup(closeAllOnUnload);
  } else {
    try {
      ownerWin.addEventListener('pagehide', closeAllOnUnload);
    } catch {
      // ignore
    }
  }
  const ensureTargetUnloadHook = () => {
    if (opts.onConstruct) {
      opts.onConstruct();
      return;
    }
    if (win === ownerWin) return;
    try {
      // Idempotent re-attach survives `document.open()` wiping prior child-window listeners.
      win.removeEventListener('pagehide', closeAllOnUnload);
      win.addEventListener('pagehide', closeAllOnUnload);
    } catch {
      // ignore
    }
  };

  type HandlerMap = {
    open: ((this: WebSocket, ev: Event) => unknown) | null;
    message: ((this: WebSocket, ev: MessageEvent) => unknown) | null;
    error: ((this: WebSocket, ev: Event) => unknown) | null;
    close: ((this: WebSocket, ev: CloseEvent) => unknown) | null;
  };

  class VirtualWebSocket extends BaseEventTarget {
    static readonly CONNECTING = 0;
    static readonly OPEN = 1;
    static readonly CLOSING = 2;
    static readonly CLOSED = 3;
    readonly CONNECTING = 0;
    readonly OPEN = 1;
    readonly CLOSING = 2;
    readonly CLOSED = 3;

    // Support `ws instanceof window.WebSocket` for BOTH virtual and pass-through native WebSockets.
    static override [Symbol.hasInstance](instance: unknown): boolean {
      if (instance === null || typeof instance !== 'object') return false;
      return (
        Object.prototype.isPrototypeOf.call(VirtualWebSocket.prototype, instance) ||
        instance instanceof NativeWS
      );
    }

    readonly url: string = '';
    readyState: number = VirtualWebSocket.CONNECTING;
    bufferedAmount = 0;
    extensions = '';
    protocol = '';
    binaryType: BinaryType = 'blob';

    private port: MessagePort | null = null;
    private sendQueue: Promise<void> = Promise.resolve();
    private closeQueued = false;
    private closeFallbackTimer: ReturnType<typeof setTimeout> | null = null;
    private pendingMutationMaxSeq = 0;

    private readonly idlHandlers: HandlerMap = { open: null, message: null, error: null, close: null };
    private readonly idlWrappers: Record<keyof HandlerMap, EventListener | null> = {
      open: null,
      message: null,
      error: null,
      close: null,
    };

    private setIdlHandler<K extends keyof HandlerMap>(type: K, fn: HandlerMap[K]): void {
      const prev = this.idlWrappers[type];
      if (prev) {
        this.removeEventListener(type, prev);
        this.idlWrappers[type] = null;
      }
      this.idlHandlers[type] = typeof fn === 'function' ? fn : null;
      if (this.idlHandlers[type]) {
        const bound: EventListener = (ev: Event) => {
          (this.idlHandlers[type] as ((this: WebSocket, e: Event) => unknown)).call(
            this as unknown as WebSocket,
            ev
          );
        };
        this.idlWrappers[type] = bound;
        this.addEventListener(type, bound);
      }
    }

    get onopen(): HandlerMap['open'] {
      return this.idlHandlers.open;
    }
    set onopen(fn: HandlerMap['open']) {
      this.setIdlHandler('open', fn);
    }
    get onmessage(): HandlerMap['message'] {
      return this.idlHandlers.message;
    }
    set onmessage(fn: HandlerMap['message']) {
      this.setIdlHandler('message', fn);
    }
    get onerror(): HandlerMap['error'] {
      return this.idlHandlers.error;
    }
    set onerror(fn: HandlerMap['error']) {
      this.setIdlHandler('error', fn);
    }
    get onclose(): HandlerMap['close'] {
      return this.idlHandlers.close;
    }
    set onclose(fn: HandlerMap['close']) {
      this.setIdlHandler('close', fn);
    }

    constructor(rawUrl: string | URL, protocols?: string | string[]) {
      super();
      const urlStr = String(rawUrl);
      const ctx = makeRewriteCtxForWindow(cfg, win);
      const baseHref = ctx.baseHref || location.href;
      // WHATWG WebSockets §4: URLs with a `#fragment` MUST fail with SyntaxError BEFORE
      // opening a virtual tunnel or delegating to NativeWS.
      if (hasWebSocketUrlFragment(urlStr, baseHref)) {
        throwWebSocketSyntaxError(
          DOMExceptionCtor,
          `Failed to construct 'WebSocket': The URL contains a fragment identifier ('${urlStr}').`
        );
      }
      const target = rewriteWebSocketTarget(urlStr, ctx);
      if (!target) {
        return new NativeWS(urlStr, protocols) as unknown as VirtualWebSocket;
      }

      this.url = canonicalizeWebSocketUrl(urlStr, baseHref);
      const protoList = Array.isArray(protocols)
        ? protocols.map(String)
        : protocols !== undefined
          ? [String(protocols)]
          : [];
      validateWebSocketSubprotocols(protoList);

      const ch = new MessageChannel();
      this.port = ch.port1;
      this.port.onmessage = (ev: MessageEvent) => this.handlePortMessage(ev.data);
      this.port.start?.();
      openSockets.add(this);
      opts.onOpenCountChange?.(1);
      ensureTargetUnloadHook();

      const pendingMuts = getPendingMutations();
      this.pendingMutationMaxSeq = pendingMuts.maxSeq;
      const openPayload = {
        type: 'SW_WS_OPEN',
        target,
        protocols: protoList,
        mutations: pendingMuts.list,
        seq: pendingMuts.maxSeq,
      };

      const dispatchToSW = (sw: ServiceWorker | null) => {
        if (this.closeQueued || this.readyState !== VirtualWebSocket.CONNECTING) {
          try {
            ch.port2.close();
          } catch {
            // ignore
          }
          return;
        }
        if (!sw) {
          ch.port2.close();
          queueMicrotask(() => this.dispatchErrorAndClose('Service Worker controller unavailable'));
          return;
        }
        try {
          sw.postMessage(openPayload, [ch.port2]);
          // Defer onMutationsSent() until WS_OPEN confirms the SW/Portal handshake accepted them (CA-07).
        } catch {
          ch.port2.close();
          queueMicrotask(() => this.dispatchErrorAndClose('Failed to post SW_WS_OPEN'));
        }
      };

      const ctrl = swHandle!.getController();
      if (ctrl) {
        dispatchToSW(ctrl);
      } else {
        swHandle!
          .getReady()
          .then((reg) => dispatchToSW(reg.active))
          .catch(() => dispatchToSW(null));
      }
    }

    send(data: string | ArrayBufferLike | Blob | ArrayBufferView): void {
      if (this.readyState === VirtualWebSocket.CONNECTING) {
        throw createWebSocketDomError(
          DOMExceptionCtor,
          "Failed to execute 'send' on 'WebSocket': Still in CONNECTING state.",
          'InvalidStateError'
        );
      }
      if (this.closeQueued || this.readyState !== VirtualWebSocket.OPEN || !this.port) return;

      let snapshotKind: 'text' | 'blob' | 'ab';
      let textVal = '';
      let blobVal: Blob | null = null;
      let abVal: ArrayBuffer | null = null;
      let byteLen = 0;

      if (typeof data === 'string') {
        snapshotKind = 'text';
        textVal = data;
        byteLen = textEncoder.encode(data).byteLength;
      } else if (data instanceof Blob || data instanceof BlobCtor) {
        snapshotKind = 'blob';
        blobVal = data;
        byteLen = data.size;
      } else if (ArrayBuffer.isView(data)) {
        snapshotKind = 'ab';
        const copy = new Uint8Array(data.byteLength);
        copy.set(new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
        abVal = copy.buffer;
        byteLen = copy.byteLength;
      } else if (
        data instanceof ArrayBuffer ||
        data instanceof ArrayBufferCtor ||
        Object.prototype.toString.call(data) === '[object ArrayBuffer]'
      ) {
        snapshotKind = 'ab';
        const copy = new Uint8Array(data.byteLength);
        copy.set(new Uint8Array(data as ArrayBuffer));
        abVal = copy.buffer;
        byteLen = copy.byteLength;
      } else if (typeof SharedArrayBuffer !== 'undefined' && data instanceof SharedArrayBuffer) {
        snapshotKind = 'ab';
        const copy = new Uint8Array(data.byteLength);
        copy.set(new Uint8Array(data));
        abVal = copy.buffer;
        byteLen = copy.byteLength;
      } else {
        snapshotKind = 'text';
        textVal = String(data);
        byteLen = textEncoder.encode(textVal).byteLength;
      }

      this.bufferedAmount += byteLen;

      this.sendQueue = this.sendQueue
        .then(async () => {
          if (this.readyState === VirtualWebSocket.CLOSED || !this.port) {
            this.bufferedAmount = Math.max(0, this.bufferedAmount - byteLen);
            return;
          }
          if (snapshotKind === 'text') {
            this.port.postMessage({ type: 'WS_SEND', opcode: 1, data: textVal });
          } else if (snapshotKind === 'blob' && blobVal) {
            const buf = await blobVal.arrayBuffer();
            if (this.readyState === VirtualWebSocket.CLOSED || !this.port) {
              this.bufferedAmount = Math.max(0, this.bufferedAmount - byteLen);
              return;
            }
            this.port.postMessage({ type: 'WS_SEND', opcode: 2, data: buf }, [buf]);
          } else if (abVal) {
            this.port.postMessage({ type: 'WS_SEND', opcode: 2, data: abVal }, [abVal]);
          }
        })
        .catch(() => {
          this.bufferedAmount = Math.max(0, this.bufferedAmount - byteLen);
        });
    }

    close(code?: number, reason = ''): void {
      if (code !== undefined) {
        if (!Number.isInteger(code) || (code !== 1000 && (code < 3000 || code > 4999))) {
          throw createWebSocketDomError(
            DOMExceptionCtor,
            `Failed to execute 'close' on 'WebSocket': The code must be either 1000, or between 3000 and 4999. ${code} is neither.`,
            'InvalidAccessError'
          );
        }
      }
      // Per WHATWG WebSocket / RFC 6455, omitting both `code` and `reason` (or passing empty reason
      // with omitted `code`) sends an empty 0-byte Close frame (represented internally as 1005
      // StatusNoStatusRcvd with empty reason); `ws.close(undefined, 'non-empty')` sends `(1000, reason)`.
      const reasonStr = String(reason);
      const safeCode = code !== undefined ? code : reasonStr.length > 0 ? 1000 : 1005;
      if (textEncoder.encode(reasonStr).byteLength > 123) {
        throwWebSocketSyntaxError(
          DOMExceptionCtor,
          "Failed to execute 'close' on 'WebSocket': The message must not be greater than 123 bytes."
        );
      }

      if (this.closeQueued || this.readyState === VirtualWebSocket.CLOSING || this.readyState === VirtualWebSocket.CLOSED) {
        return;
      }
      const wasConnecting = this.readyState === VirtualWebSocket.CONNECTING;
      this.closeQueued = true;
      this.readyState = VirtualWebSocket.CLOSING;
      const safeReason = safeCode === 1005 ? '' : truncateUtf8Bytes(reasonStr, 123);

      // Per WHATWG WebSocket spec, closing while CONNECTING immediately aborts the handshake
      // without waiting 2s for a peer close echo!
      if (wasConnecting) {
        try {
          this.port?.postMessage({ type: 'WS_CLOSE', code: safeCode, reason: safeReason });
        } catch {
          // ignore
        }
        queueMicrotask(() => this.finalizeClose(1006, 'WebSocket is closed before the connection is established.', false));
        return;
      }

      this.sendQueue = this.sendQueue
        .then(() => {
          if (this.readyState === VirtualWebSocket.CLOSED) return;
          try {
            this.port?.postMessage({ type: 'WS_CLOSE', code: safeCode, reason: safeReason });
          } catch {
            this.finalizeClose(1006, '', false);
            return;
          }
          if (!this.closeFallbackTimer) {
            // Must exceed Portal TunnelBridge WS_CLOSE_ACK_TIMEOUT_MS (2s) so bridge.ts delivers
            // RFC 6455 §7.1.5 abnormal closure (1006, wasClean: false) first in normal operation.
            this.closeFallbackTimer = setTimeout(() => {
              this.finalizeClose(1006, '', false);
            }, 4_000);
          }
        })
        .catch(() => {
          this.finalizeClose(1006, '', false);
        });
    }

    closeOnUnload(): void {
      if (this.readyState === VirtualWebSocket.CLOSED) return;
      this.closeQueued = true;
      try {
        this.port?.postMessage({ type: 'WS_CLOSE', code: 1001, reason: 'page unloading' });
      } catch {
        // ignore
      }
      // WHATWG HTML §7.1.6: page unload tears down network transports silently without
      // dispatching a synchronous CloseEvent to page scripts during `pagehide`.
      this.finalizeClose(1001, 'page unloading', false, false, true);
    }

    private dispatchErrorAndClose(msg: string): void {
      this.finalizeClose(1006, msg, false, true);
    }

    private handlePortMessage(raw: unknown): void {
      if (!isRecord(raw) || typeof raw.type !== 'string') return;
      const msg = raw as WsPortFromPortalMsg;

      switch (msg.type) {
        case 'WS_OPEN': {
          if (this.readyState !== VirtualWebSocket.CONNECTING) return;
          this.readyState = VirtualWebSocket.OPEN;
          this.protocol = msg.protocol || '';
          if (this.pendingMutationMaxSeq > 0) {
            const ackSeq = this.pendingMutationMaxSeq;
            this.pendingMutationMaxSeq = 0;
            onMutationsSent(ackSeq);
          }
          if (Array.isArray(msg.cookieDeltas) && msg.cookieDeltas.length > 0) {
            onCookieDeltas(msg.cookieDeltas.filter(isCookieDelta));
          }
          this.dispatchEvent(new EventCtor('open'));
          break;
        }
        case 'WS_ACK': {
          this.bufferedAmount = Math.max(0, this.bufferedAmount - msg.bytes);
          break;
        }
        case 'WS_MSG': {
          if (this.readyState !== VirtualWebSocket.OPEN && this.readyState !== VirtualWebSocket.CLOSING) return;
          let payload: string | ArrayBuffer | Blob;
          if (msg.opcode === 1) {
            payload = typeof msg.data === 'string' ? msg.data : textDecoder.decode(msg.data);
          } else {
            const ab = msg.data instanceof ArrayBuffer ? msg.data : new ArrayBuffer(0);
            payload = this.binaryType === 'arraybuffer' ? ab : new BlobCtor([ab]);
          }
          this.dispatchEvent(new MessageEventCtor('message', { data: payload, origin: location.origin }));
          break;
        }
        case 'WS_ERROR': {
          this.dispatchErrorAndClose(msg.message || 'WebSocket error');
          break;
        }
        case 'WS_CLOSE': {
          const code = typeof msg.code === 'number' ? msg.code : 1000;
          const reason = typeof msg.reason === 'string' ? msg.reason : '';
          const wasClean = typeof msg.wasClean === 'boolean' ? msg.wasClean : code !== 1006;
          this.finalizeClose(code, reason, wasClean);
          break;
        }
      }
    }

    private finalizeClose(
      code: number,
      reason: string,
      wasClean: boolean,
      emitError = false,
      suppressEvents = false
    ): void {
      if (this.readyState === VirtualWebSocket.CLOSED) return;
      this.readyState = VirtualWebSocket.CLOSED;
      if (this.closeFallbackTimer) {
        clearTimeout(this.closeFallbackTimer);
        this.closeFallbackTimer = null;
      }
      if (openSockets.delete(this)) {
        opts.onOpenCountChange?.(-1);
      }
      if (this.port) {
        this.port.onmessage = null;
        try {
          this.port.close();
        } catch {
          // ignore
        }
        this.port = null;
      }
      if (suppressEvents) return;
      // WHATWG WebSockets: readyState MUST already be CLOSED before dispatching `error`,
      // and abnormal closure (1006, !wasClean) dispatches `error` followed by `close` (A4-09).
      if (emitError || (code === 1006 && !wasClean)) {
        this.dispatchEvent(new EventCtor('error'));
      }
      this.dispatchEvent(new CloseEventCtor('close', { code, reason, wasClean }));
    }
  }

  (win as unknown as { WebSocket: typeof WebSocket }).WebSocket =
    VirtualWebSocket as unknown as typeof WebSocket;

  return {
    getOpenSocketCount: () => openSockets.size,
    closeAll: closeAllOnUnload,
  };
}
