/**
 * WHATWG HTML §9.2 EventSource Compatibility Wrapper (Fetch-backed, WebWorker-safe)
 * - Works around Chromium's Service Worker platform bug where `EventSource` automatic
 *   reconnections drop the `Last-Event-ID` header before `FetchEvent` dispatch.
 * - Rewrites explicit `backendOrigin` SSE URLs to the sandbox origin and delegates
 *   truly cross-origin SSE URLs directly to the native `EventSource`.
 * - Runs through patched `fetch()`, preserving inline CookieMirror sync and SW eviction recovery.
 */

import { GATEWAY_INTERNAL_HEADERS } from '../shared/http_headers';
import { rewriteBackendUrl } from '../shared/url_rewrite';

const DEFAULT_RECONNECT_MS = 3_000;
const MAX_RECONNECT_MS = 86_400_000;
const SW_EVICTED_MIN_RECONNECT_MS = 250;
const TUNNEL_UNAVAILABLE_MIN_RECONNECT_MS = 1_000;
const MAX_SSE_EVENT_CHARS = 16 * 1024 * 1024;

const textEncoder = new TextEncoder();

export interface EventSourcePatchConfig {
  backendOrigin: string;
  currentOrigin?: string;
  portalOrigin?: string;
  nodeId?: string;
  pinnedPk?: string;
}

function readGlobalDocumentBaseUri(): string {
  const doc = (globalThis as { document?: { baseURI?: unknown } }).document;
  return doc && typeof doc.baseURI === 'string' ? doc.baseURI : '';
}

function encodeUtf8ByteString(str: string): string {
  for (let i = 0; i < str.length; i++) {
    if (str.charCodeAt(i) > 0x7f) {
      const bytes = textEncoder.encode(str);
      let out = '';
      for (let j = 0; j < bytes.length; j++) {
        out += String.fromCharCode(bytes[j]);
      }
      return out;
    }
  }
  return str;
}

interface SseParserCallbacks {
  getLastEventIdBuffer: () => string;
  setLastEventIdBuffer: (val: string) => void;
  commitLastEventId: () => string;
  onRetryMs: (ms: number) => void;
  onEvent: (type: string, data: string, lastEventId: string) => void;
  isStopped: () => boolean;
}

class SseStreamParser {
  private pendingLine = '';
  private lastWasCR = false;
  private dataBuf = '';
  private eventType = '';
  eventTooLarge = false;

  constructor(private readonly cb: SseParserCallbacks) {}

  private exceedsBufferCap(): boolean {
    return (
      this.pendingLine.length +
        this.dataBuf.length +
        this.eventType.length +
        this.cb.getLastEventIdBuffer().length >
      MAX_SSE_EVENT_CHARS
    );
  }

  private dispatchBufferedEvent(): void {
    // Step 1: Always commit lastEventIdBuffer to lastEventId before empty-data check (WHATWG §9.2.6).
    const committedId = this.cb.commitLastEventId();
    if (this.dataBuf === '') {
      this.eventType = '';
      return;
    }
    const data = this.dataBuf.endsWith('\n') ? this.dataBuf.slice(0, -1) : this.dataBuf;
    const type = this.eventType || 'message';
    this.dataBuf = '';
    this.eventType = '';
    if (this.cb.isStopped()) return;
    this.cb.onEvent(type, data, committedId);
  }

  private applyField(field: string, value: string): void {
    if (field === 'event') {
      this.eventType = value;
      if (this.exceedsBufferCap()) this.eventTooLarge = true;
    } else if (field === 'data') {
      this.dataBuf += `${value}\n`;
      if (this.exceedsBufferCap()) this.eventTooLarge = true;
    } else if (field === 'id') {
      if (!value.includes('\0')) {
        this.cb.setLastEventIdBuffer(value);
        if (this.exceedsBufferCap()) this.eventTooLarge = true;
      }
    } else if (field === 'retry' && /^\d+$/.test(value)) {
      const parsedRetry = Number.parseInt(value, 10);
      if (Number.isFinite(parsedRetry) && parsedRetry >= 0) {
        this.cb.onRetryMs(Math.min(parsedRetry, MAX_RECONNECT_MS));
      }
    }
  }

  private processLine(line: string): void {
    if (line === '') {
      this.dispatchBufferedEvent();
      return;
    }
    if (line.startsWith(':')) return;
    const colonIdx = line.indexOf(':');
    if (colonIdx === -1) {
      this.applyField(line, '');
      return;
    }
    const field = line.slice(0, colonIdx);
    const rawVal = line.slice(colonIdx + 1);
    this.applyField(field, rawVal.startsWith(' ') ? rawVal.slice(1) : rawVal);
  }

  consumeText(chunk: string): boolean {
    let start = 0;
    if (this.lastWasCR) {
      this.lastWasCR = false;
      if (chunk.startsWith('\n')) start = 1;
    }
    for (let i = start; i < chunk.length; i++) {
      const code = chunk.charCodeAt(i);
      if (code !== 0x0d && code !== 0x0a) continue;
      const line = this.pendingLine + chunk.slice(start, i);
      this.pendingLine = '';
      this.processLine(line);
      if (this.eventTooLarge || this.cb.isStopped()) return false;
      if (code === 0x0d) {
        if (i + 1 < chunk.length && chunk.charCodeAt(i + 1) === 0x0a) {
          i++;
        } else if (i + 1 === chunk.length) {
          this.lastWasCR = true;
        }
      }
      start = i + 1;
    }
    if (start < chunk.length) {
      this.pendingLine += chunk.slice(start);
    }
    if (this.exceedsBufferCap()) {
      this.eventTooLarge = true;
      return false;
    }
    return true;
  }
}

export interface EventSourcePatchDeps {
  fetchImpl?: typeof fetch;
  NativeEventSource?: typeof EventSource;
  currentOrigin?: string;
  baseHref?: string;
  getBaseHref?: () => string;
  targetGlobal?: typeof globalThis;
  notifyPortalSwEvicted?: () => void;
  registerUnloadCleanup?: (fn: () => void) => void;
  onConstruct?: () => void;
}

type EventSourceHandlerMap = {
  open: ((this: EventSource, ev: Event) => unknown) | null;
  message: ((this: EventSource, ev: MessageEvent) => unknown) | null;
  error: ((this: EventSource, ev: Event) => unknown) | null;
};

function resolveResponseStreamOrigin(resp: Response, fallbackOrigin: string): string {
  if (!resp.url) return fallbackOrigin;
  try {
    return new URL(resp.url).origin;
  } catch {
    return fallbackOrigin;
  }
}

export function createVirtualEventSourceClass(
  cfg: EventSourcePatchConfig,
  deps: EventSourcePatchDeps = {}
): typeof EventSource {
  type RealmEventCtors = {
    EventTarget?: typeof EventTarget;
    Event?: typeof Event;
    MessageEvent?: typeof MessageEvent;
    DOMException?: typeof DOMException;
    EventSource?: typeof EventSource;
  };
  const targetG = (deps.targetGlobal ?? globalThis) as typeof globalThis & RealmEventCtors;
  const BaseEventTarget = targetG.EventTarget || EventTarget;
  const EventCtor = targetG.Event || Event;
  const MessageEventCtor = targetG.MessageEvent || MessageEvent;
  const DOMExceptionCtor =
    targetG.DOMException || (typeof DOMException === 'function' ? DOMException : undefined);
  const NativeES = deps.NativeEventSource ?? targetG.EventSource;
  const openSources = new Set<VirtualEventSource>();

  const closeAllOnUnload = () => {
    for (const src of Array.from(openSources)) {
      src.close();
    }
  };
  if (deps.registerUnloadCleanup) {
    deps.registerUnloadCleanup(closeAllOnUnload);
  } else if (typeof targetG.addEventListener === 'function') {
    targetG.addEventListener('pagehide', closeAllOnUnload);
  }

  class VirtualEventSource extends BaseEventTarget {
    static readonly CONNECTING = 0;
    static readonly OPEN = 1;
    static readonly CLOSED = 2;
    declare readonly CONNECTING: 0;
    declare readonly OPEN: 1;
    declare readonly CLOSED: 2;

    static override [Symbol.hasInstance](instance: unknown): boolean {
      if (instance === null || typeof instance !== 'object') return false;
      if (Object.prototype.isPrototypeOf.call(VirtualEventSource.prototype, instance)) return true;
      return Boolean(NativeES && instance instanceof NativeES);
    }

    readonly url: string = '';
    readonly withCredentials: boolean = false;
    readyState: number = VirtualEventSource.CONNECTING;

    private readonly eventOrigin: string = '';
    private readonly hasUrlCredentials: boolean = false;
    private lastEventId = '';
    private lastEventIdBuffer = '';
    private reconnectionTimeMs = DEFAULT_RECONNECT_MS;
    private abortCtrl: AbortController | null = null;
    private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
    private connGen = 0;

    private readonly idlHandlers: EventSourceHandlerMap = {
      open: null,
      message: null,
      error: null,
    };
    private readonly idlWrappers: Record<keyof EventSourceHandlerMap, EventListener | null> = {
      open: null,
      message: null,
      error: null,
    };

    private setIdlHandler<K extends keyof EventSourceHandlerMap>(
      type: K,
      fn: EventSourceHandlerMap[K]
    ): void {
      const prev = this.idlWrappers[type];
      if (prev) {
        this.removeEventListener(type, prev);
        this.idlWrappers[type] = null;
      }
      this.idlHandlers[type] = typeof fn === 'function' ? fn : null;
      if (this.idlHandlers[type]) {
        const bound: EventListener = (ev: Event) => {
          (this.idlHandlers[type] as (this: EventSource, e: Event) => unknown).call(
            this as unknown as EventSource,
            ev
          );
        };
        this.idlWrappers[type] = bound;
        this.addEventListener(type, bound);
      }
    }

    get onopen(): EventSourceHandlerMap['open'] {
      return this.idlHandlers.open;
    }
    set onopen(fn: EventSourceHandlerMap['open']) {
      this.setIdlHandler('open', fn);
    }
    get onmessage(): EventSourceHandlerMap['message'] {
      return this.idlHandlers.message;
    }
    set onmessage(fn: EventSourceHandlerMap['message']) {
      this.setIdlHandler('message', fn);
    }
    get onerror(): EventSourceHandlerMap['error'] {
      return this.idlHandlers.error;
    }
    set onerror(fn: EventSourceHandlerMap['error']) {
      this.setIdlHandler('error', fn);
    }

    constructor(rawUrl: string | URL, eventSourceInitDict?: EventSourceInit) {
      super();
      const urlStr = String(rawUrl);
      const locOrigin =
        typeof location !== 'undefined' &&
        location &&
        typeof location.origin === 'string' &&
        location.origin !== 'null'
          ? location.origin
          : '';
      const curOrigin = deps.currentOrigin ?? (locOrigin || cfg.currentOrigin || '');
      const docBase = readGlobalDocumentBaseUri();
      const locHref =
        typeof location !== 'undefined' && location && typeof location.href === 'string'
          ? location.href
          : '';
      const baseHref =
        deps.getBaseHref?.() ??
        deps.baseHref ??
        (docBase || locHref || (curOrigin ? `${curOrigin}/` : ''));

      const ctx = {
        currentOrigin: curOrigin,
        portalOrigin: cfg.portalOrigin ?? '',
        nodeId: cfg.nodeId ?? '',
        targetOrigin: cfg.backendOrigin,
        pinnedPk: cfg.pinnedPk,
        baseHref,
      };
      let rawHasCreds = false;
      try {
        const rawParsed = new URL(urlStr, baseHref);
        rawHasCreds = Boolean(rawParsed.username || rawParsed.password);
      } catch {
        // Handled by syntax validation below.
      }

      const rewritten = rewriteBackendUrl(urlStr, ctx);

      let parsed: URL;
      try {
        parsed = new URL(rewritten, baseHref);
      } catch {
        if (DOMExceptionCtor) {
          throw new DOMExceptionCtor(
            `Failed to construct 'EventSource': Cannot parse URL '${urlStr}'.`,
            'SyntaxError'
          );
        }
        throw new SyntaxError(`Invalid EventSource URL '${urlStr}'`);
      }

      const isHttp = parsed.protocol === 'http:' || parsed.protocol === 'https:';
      const isGatewayAsset = parsed.pathname.startsWith('/__p2p_gw__/');
      const hasCreds = rawHasCreds || Boolean(parsed.username || parsed.password);
      if (!isHttp || parsed.origin !== curOrigin || isGatewayAsset || hasCreds) {
        if (NativeES) {
          return new NativeES(urlStr, eventSourceInitDict) as unknown as VirtualEventSource;
        }
      }

      this.url = parsed.href;
      this.eventOrigin = parsed.origin;
      this.hasUrlCredentials = hasCreds;
      this.withCredentials = Boolean(eventSourceInitDict?.withCredentials);
      openSources.add(this);
      deps.onConstruct?.();

      queueMicrotask(() => {
        if (this.readyState !== VirtualEventSource.CLOSED) {
          void this.connect();
        }
      });
    }

    close(): void {
      if (this.readyState === VirtualEventSource.CLOSED) return;
      this.readyState = VirtualEventSource.CLOSED;
      this.connGen++;
      openSources.delete(this);
      if (this.reconnectTimer !== null) {
        clearTimeout(this.reconnectTimer);
        this.reconnectTimer = null;
      }
      if (this.abortCtrl) {
        try {
          this.abortCtrl.abort();
        } catch {
          // ignore
        }
        this.abortCtrl = null;
      }
    }

    private isInactive(gen: number): boolean {
      return this.readyState === VirtualEventSource.CLOSED || gen !== this.connGen;
    }

    private failConnection(): void {
      if (this.readyState === VirtualEventSource.CLOSED) return;
      this.close();
      this.dispatchEvent(new EventCtor('error'));
    }

    private scheduleReconnect(gen: number, minDelayMs = 0): void {
      if (this.isInactive(gen)) return;
      this.readyState = VirtualEventSource.CONNECTING;
      this.dispatchEvent(new EventCtor('error'));
      if (this.isInactive(gen)) return;
      const delay = Math.max(minDelayMs, Math.min(this.reconnectionTimeMs, MAX_RECONNECT_MS));
      this.reconnectTimer = setTimeout(() => {
        this.reconnectTimer = null;
        if (!this.isInactive(gen)) {
          void this.connect();
        }
      }, delay);
    }

    private handleConnectResponse(
      resp: Response,
      gen: number,
      ctrl: AbortController
    ): { streamOrigin: string } | null {
      // Transient SW eviction 503: notify Portal and reconnect with a bounded floor even if retry:0 was sent.
      if (resp.status === 503 && resp.headers.get(GATEWAY_INTERNAL_HEADERS.SW_EVICTED) === '1') {
        void resp.body?.cancel().catch(() => {});
        deps.notifyPortalSwEvicted?.();
        if (this.abortCtrl === ctrl) this.abortCtrl = null;
        this.scheduleReconnect(gen, SW_EVICTED_MIN_RECONNECT_MS);
        return null;
      }

      // Transient P2P data-plane interruption synthesized by the SW/Bridge (never spoofable by upstream):
      // keep EventSource in CONNECTING state and retry until the tunnel recovers, while genuine
      // upstream HTTP 503/502/504 responses (without this gateway header) still close per WHATWG HTML §9.2.
      if (
        (resp.status === 502 || resp.status === 503 || resp.status === 504) &&
        resp.headers.get(GATEWAY_INTERNAL_HEADERS.TUNNEL_UNAVAILABLE) === '1'
      ) {
        void resp.body?.cancel().catch(() => {});
        if (this.abortCtrl === ctrl) this.abortCtrl = null;
        this.scheduleReconnect(gen, TUNNEL_UNAVAILABLE_MIN_RECONNECT_MS);
        return null;
      }

      const ctEssence = (resp.headers.get('content-type') || '')
        .split(';', 1)[0]
        .trim()
        .toLowerCase();
      if (resp.status === 204 || resp.status !== 200 || ctEssence !== 'text/event-stream') {
        void resp.body?.cancel().catch(() => {});
        this.failConnection();
        return null;
      }

      // WHATWG HTML §9.2.6: MessageEvent.origin reflects the final response URL origin (after redirects).
      return { streamOrigin: resolveResponseStreamOrigin(resp, this.eventOrigin) };
    }

    private async pumpEventStream(
      body: ReadableStream<Uint8Array>,
      gen: number,
      streamOrigin: string
    ): Promise<'closed' | 'too_large' | 'eof'> {
      const reader = body.getReader();
      // WHATWG HTML §9.2.6: ignoreBOM=false strips a single leading UTF-8 BOM (EF BB BF).
      const decoder = new TextDecoder('utf-8', { ignoreBOM: false });
      const parser = new SseStreamParser({
        getLastEventIdBuffer: () => this.lastEventIdBuffer,
        setLastEventIdBuffer: (val) => {
          this.lastEventIdBuffer = val;
        },
        commitLastEventId: () => {
          this.lastEventId = this.lastEventIdBuffer;
          return this.lastEventId;
        },
        onRetryMs: (ms) => {
          this.reconnectionTimeMs = ms;
        },
        onEvent: (type, data, lastEventId) => {
          this.dispatchEvent(
            new MessageEventCtor(type, { data, origin: streamOrigin, lastEventId })
          );
        },
        isStopped: () => this.isInactive(gen),
      });

      try {
        while (true) {
          const { done, value } = await reader.read();
          if (this.isInactive(gen)) {
            void reader.cancel().catch(() => {});
            return 'closed';
          }
          if (done) {
            const tail = decoder.decode();
            if (tail) parser.consumeText(tail);
            break;
          }
          if (value && value.byteLength > 0) {
            const text = decoder.decode(value, { stream: true });
            if (text && !parser.consumeText(text)) {
              void reader.cancel().catch(() => {});
              if (parser.eventTooLarge) return 'too_large';
              return this.isInactive(gen) ? 'closed' : 'eof';
            }
          }
        }
      } catch {
        // Stream read error / abort -> fall through to reconnect if still open
      } finally {
        try {
          reader.releaseLock();
        } catch {
          // ignore
        }
      }
      return parser.eventTooLarge ? 'too_large' : 'eof';
    }

    private async connect(): Promise<void> {
      if (this.readyState === VirtualEventSource.CLOSED) return;
      if (this.hasUrlCredentials) {
        // Fetch forbids credentials in Request URLs; fail cleanly instead of spinning in a retry loop.
        this.failConnection();
        return;
      }
      const gen = ++this.connGen;
      const ctrl = new AbortController();
      this.abortCtrl = ctrl;

      const fetchFn = deps.fetchImpl ?? globalThis.fetch.bind(globalThis);
      const headers = new Headers();
      headers.set('Accept', 'text/event-stream');
      if (this.lastEventId !== '') {
        headers.set('Last-Event-ID', encodeUtf8ByteString(this.lastEventId));
      }

      let resp: Response;
      try {
        resp = await fetchFn(this.url, {
          method: 'GET',
          headers,
          cache: 'no-store',
          credentials: this.withCredentials ? 'include' : 'same-origin',
          signal: ctrl.signal,
        });
      } catch {
        if (this.abortCtrl === ctrl) this.abortCtrl = null;
        this.scheduleReconnect(gen);
        return;
      }

      if (this.isInactive(gen)) {
        void resp.body?.cancel().catch(() => {});
        return;
      }

      const accepted = this.handleConnectResponse(resp, gen, ctrl);
      if (!accepted) return;

      this.readyState = VirtualEventSource.OPEN;
      this.lastEventIdBuffer = this.lastEventId;
      this.dispatchEvent(new EventCtor('open'));
      if (this.isInactive(gen)) {
        void resp.body?.cancel().catch(() => {});
        return;
      }

      if (!resp.body) {
        if (this.abortCtrl === ctrl) this.abortCtrl = null;
        this.scheduleReconnect(gen);
        return;
      }

      const outcome = await this.pumpEventStream(resp.body, gen, accepted.streamOrigin);
      if (outcome === 'closed') return;
      if (outcome === 'too_large') {
        this.failConnection();
        return;
      }
      if (this.abortCtrl === ctrl) this.abortCtrl = null;
      this.scheduleReconnect(gen);
    }
  }

  // WebIDL parity: expose CONNECTING / OPEN / CLOSED constants on EventSource.prototype as well.
  Object.defineProperties(VirtualEventSource.prototype, {
    CONNECTING: { value: 0, enumerable: true },
    OPEN: { value: 1, enumerable: true },
    CLOSED: { value: 2, enumerable: true },
  });

  return VirtualEventSource as unknown as typeof EventSource;
}

export function installEventSourcePatch(
  cfg: EventSourcePatchConfig,
  deps: EventSourcePatchDeps = {}
): void {
  const targetG = (deps.targetGlobal ?? globalThis) as typeof globalThis & {
    EventSource?: typeof EventSource;
  };
  const fetchCandidate = deps.fetchImpl ?? targetG.fetch;
  if (typeof fetchCandidate !== 'function') return;
  const VirtualES = createVirtualEventSourceClass(cfg, deps);
  try {
    Object.defineProperty(targetG, 'EventSource', {
      configurable: true,
      writable: true,
      value: VirtualES,
    });
  } catch {
    try {
      targetG.EventSource = VirtualES;
    } catch {
      // ignore read-only global EventSource
    }
  }
}
