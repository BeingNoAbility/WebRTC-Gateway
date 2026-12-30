/**
 * Portal TunnelBridge (Untrusted Sandbox Boundary — P2PMux V8 + Transferable Streams)
 * - Bridges Service Worker `bridgePort` <-> P2PMux V8 (`PoolMux` 12 ordered lanes carrying both HTTP & WS).
 * - Uses native Transferable ReadableStreams over MessagePort for HTTP request & response bodies
 *   (zero manual IPC chunk/credit loops).
 * - Strips forbidden/spoofed headers, enforces concurrency caps (256 HTTP / 64 WS), sends `REQ_ACK`
 *   immediately after `openHTTPStream` puts `HEADERS` on the wire, and pushes WS `cookieDeltas`
 *   back to SW over the trusted `bridgePort`.
 */

import type { PoolMux } from '../../protocol/mux';
import {
  isCookieDelta,
  isRecord,
  parseTunnelFetchRequestMsg,
  parseTunnelWsOpenMsg,
  type BackendMeta,
  type CookieDelta,
  type TunnelFetchRequestMsg,
  type TunnelWsOpenMsg,
} from '../../shared/ipc';
import { runBridgeFetchRequest, type BridgeFetchHost } from './bridge_http';
import { runBridgeWsOpen, type BridgeWsHost } from './bridge_ws';

export { sanitizeSandboxHeaders } from './bridge_http';

const MAX_ROUTE_SYNC_LEN = 4096;

export interface TunnelBridgeCallbacks {
  onRouteSync?: (path: string) => void;
  onTitleSync?: (title: string) => void;
  onCookieDeltas?: (deltas: CookieDelta[]) => void;
  onSwEvicted?: (path?: string) => void;
  onRootDownloadStarted?: (filename: string) => void;
  onCoiRequired?: () => void;
  onLog?: (line: string) => void;
}

function parseSafeRecoveryPath(raw: unknown): string | undefined {
  if (
    typeof raw === 'string' &&
    raw.startsWith('/') &&
    !raw.startsWith('//') &&
    raw.length <= MAX_ROUTE_SYNC_LEN &&
    !/[\x00-\x1f\x7f\\]/.test(raw)
  ) {
    return raw;
  }
  return undefined;
}

function cancelUnknownStream(rawBody: unknown): void {
  if (
    rawBody &&
    typeof rawBody === 'object' &&
    typeof (rawBody as { cancel?: unknown }).cancel === 'function'
  ) {
    try {
      void Promise.resolve((rawBody as ReadableStream).cancel()).catch(() => {});
    } catch {
      // ignore
    }
  }
}

export class TunnelBridge {
  private mux: PoolMux | null = null;
  private sandboxOrigin = '';
  private meta: BackendMeta | null = null;
  private appFrame: HTMLIFrameElement | null = null;
  private bridgePort: MessagePort | null = null;
  private activePorts = new Set<MessagePort>();
  private wsKeySeq = 0;
  private activeWSStreams = new Map<number, () => void>();
  private wsAliasToKey = new Map<string, number>();
  private enterNonceWaiters = new Map<string, { resolve: () => void; reject: (err: Error) => void; timer: ReturnType<typeof setTimeout> }>();
  private swPingSeq = 0;
  private swPingWaiters = new Map<string, { resolve: (alive: boolean) => void; timer: ReturnType<typeof setTimeout> }>();
  private uncontrolledNavSeq = 0;
  private uncontrolledNavWaiters = new Map<
    string,
    { resolve: (res: { uncontrolled: boolean; recoveryPath?: string }) => void; timer: ReturnType<typeof setTimeout> }
  >();
  private readonly boundWindowMsg: (ev: MessageEvent) => void;
  private readonly fetchHost: BridgeFetchHost;
  private readonly wsHost: BridgeWsHost;

  constructor(private readonly callbacks: TunnelBridgeCallbacks = {}) {
    this.boundWindowMsg = (ev: MessageEvent) => this.handleWindowMessage(ev);
    this.fetchHost = {
      getMux: () => this.mux,
      getMeta: () => this.meta,
      activePorts: this.activePorts,
      callbacks: this.callbacks,
      failReqPort: (port, status, message, transient) =>
        this.failReqPort(port, status, message, transient),
      closePort: (port) => this.closePort(port),
    };
    this.wsHost = {
      getMux: () => this.mux,
      getBridgePort: () => this.bridgePort,
      activePorts: this.activePorts,
      activeWSStreams: this.activeWSStreams,
      wsAliasToKey: this.wsAliasToKey,
      nextWsKey: () => ++this.wsKeySeq,
      callbacks: this.callbacks,
      rejectWsPort: (port, message) => this.rejectWsPort(port, message),
      closePort: (port) => this.closePort(port),
    };
  }

  attachWindowListener(): void {
    window.addEventListener('message', this.boundWindowMsg);
  }

  detachWindowListener(): void {
    window.removeEventListener('message', this.boundWindowMsg);
  }

  setContext(
    mux: PoolMux,
    sandboxOrigin: string,
    meta: BackendMeta,
    appFrame: HTMLIFrameElement | null,
    replaceCookies = false
  ): void {
    this.mux = mux;
    this.sandboxOrigin = sandboxOrigin;
    this.meta = meta;
    this.appFrame = appFrame;
    if (this.bridgePort) {
      try {
        this.bridgePort.postMessage({ type: 'BRIDGE_META_UPDATE', meta, replaceCookies });
      } catch {
        // ignore
      }
    }
  }

  setAppFrame(appFrame: HTMLIFrameElement | null): void {
    this.appFrame = appFrame;
  }

  pingSw(timeoutMs = 3_000): Promise<boolean> {
    if (!this.bridgePort) return Promise.resolve(false);
    const pingId = `sp_${++this.swPingSeq}`;
    return new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => {
        this.swPingWaiters.delete(pingId);
        resolve(false);
      }, timeoutMs);
      this.swPingWaiters.set(pingId, { resolve, timer });
      try {
        this.bridgePort!.postMessage({ type: 'PORTAL_PING', pingId });
      } catch {
        clearTimeout(timer);
        this.swPingWaiters.delete(pingId);
        resolve(false);
      }
    });
  }

  checkUncontrolledRootNav(
    timeoutMs = 1_500
  ): Promise<{ uncontrolled: boolean; recoveryPath?: string }> {
    if (!this.bridgePort) return Promise.resolve({ uncontrolled: false });
    const probeId = `un_${++this.uncontrolledNavSeq}`;
    return new Promise<{ uncontrolled: boolean; recoveryPath?: string }>((resolve) => {
      const timer = setTimeout(() => {
        this.uncontrolledNavWaiters.delete(probeId);
        resolve({ uncontrolled: false });
      }, timeoutMs);
      this.uncontrolledNavWaiters.set(probeId, { resolve, timer });
      try {
        this.bridgePort!.postMessage({ type: 'BRIDGE_CHECK_UNCONTROLLED_NAV', probeId });
      } catch {
        clearTimeout(timer);
        this.uncontrolledNavWaiters.delete(probeId);
        resolve({ uncontrolled: false });
      }
    });
  }

  registerEnterNonce(nonce: string, nextPath: string, timeoutMs = 4_000): Promise<void> {
    if (!this.bridgePort) {
      return Promise.reject(new Error('bridgePort not attached'));
    }
    return new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.enterNonceWaiters.delete(nonce);
        reject(new Error('Timed out waiting for SW enterNonce registration ACK'));
      }, timeoutMs);
      this.enterNonceWaiters.set(nonce, { resolve, reject, timer });
      try {
        this.bridgePort!.postMessage({
          type: 'BRIDGE_REGISTER_ENTER_NONCE',
          nonce,
          nextPath,
        });
      } catch (err) {
        clearTimeout(timer);
        this.enterNonceWaiters.delete(nonce);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  attachBridgePort(port: MessagePort): void {
    if (this.bridgePort && this.bridgePort !== port) {
      this.bridgePort.onmessage = null;
      try {
        this.bridgePort.close();
      } catch {
        // ignore
      }
      for (const w of this.uncontrolledNavWaiters.values()) {
        clearTimeout(w.timer);
        w.resolve({ uncontrolled: false });
      }
      this.uncontrolledNavWaiters.clear();
    }
    this.bridgePort = port;
    port.onmessage = (ev: MessageEvent) => {
      this.handleBridgePortMessage(port, ev);
    };
    port.start?.();
  }

  private handleBridgePortMessage(port: MessagePort, ev: MessageEvent): void {
    const data = ev.data;
    if (!isRecord(data) || typeof data.type !== 'string') return;

    switch (data.type) {
      case 'BRIDGE_PING':
        if (typeof data.pingId === 'string') {
          try {
            port.postMessage({ type: 'BRIDGE_PONG', pingId: data.pingId });
          } catch {
            // ignore
          }
        }
        break;
      case 'PORTAL_PONG':
        this.resolveSwPing(data.pingId);
        break;
      case 'BRIDGE_ENTER_NONCE_ACK':
        this.resolveEnterNonce(data.nonce);
        break;
      case 'BRIDGE_UNCONTROLLED_NAV_RESULT':
        this.resolveUncontrolledNav(data);
        break;
      case 'BRIDGE_CLIENT_COOKIE_DELTAS':
        this.forwardClientCookieDeltas(data.deltas);
        break;
      case 'PORTAL_DOWNLOAD_STARTED':
        this.notifyRootDownloadStarted(data.filename);
        break;
      case 'PORTAL_COI_REQUIRED':
        this.callbacks.onCoiRequired?.();
        break;
      case 'TUNNEL_FETCH_REQUEST':
        this.dispatchBridgeFetch(data, ev.ports?.[0]);
        break;
      case 'TUNNEL_WS_OPEN':
        this.dispatchBridgeWsOpen(data, ev.ports?.[0]);
        break;
      case 'TUNNEL_WS_ABORT':
        this.abortWsById(data.wsId);
        break;
    }
  }

  private resolveSwPing(pingId: unknown): void {
    if (typeof pingId !== 'string') return;
    const w = this.swPingWaiters.get(pingId);
    if (!w) return;
    this.swPingWaiters.delete(pingId);
    clearTimeout(w.timer);
    w.resolve(true);
  }

  private resolveEnterNonce(nonce: unknown): void {
    if (typeof nonce !== 'string') return;
    const w = this.enterNonceWaiters.get(nonce);
    if (!w) return;
    this.enterNonceWaiters.delete(nonce);
    clearTimeout(w.timer);
    w.resolve();
  }

  private resolveUncontrolledNav(data: Record<string, unknown>): void {
    if (typeof data.probeId !== 'string') return;
    const w = this.uncontrolledNavWaiters.get(data.probeId);
    if (!w) return;
    this.uncontrolledNavWaiters.delete(data.probeId);
    clearTimeout(w.timer);
    const recoveryPath = parseSafeRecoveryPath(data.recoveryPath);
    w.resolve(
      data.uncontrolled === true
        ? recoveryPath
          ? { uncontrolled: true, recoveryPath }
          : { uncontrolled: true }
        : { uncontrolled: false }
    );
  }

  private forwardClientCookieDeltas(deltas: unknown): void {
    if (!Array.isArray(deltas)) return;
    const valid = deltas.filter(isCookieDelta);
    if (valid.length > 0) {
      this.callbacks.onCookieDeltas?.(valid);
    }
  }

  private notifyRootDownloadStarted(filename: unknown): void {
    const fname =
      typeof filename === 'string'
        ? filename.replace(/[\x00-\x1f\x7f]/g, '').trim().slice(0, 180)
        : '';
    this.callbacks.onRootDownloadStarted?.(fname);
  }

  private dispatchBridgeFetch(data: Record<string, unknown>, reqPort: MessagePort | undefined): void {
    const fetchMsg = reqPort ? parseTunnelFetchRequestMsg(data) : null;
    if (!reqPort || !fetchMsg) {
      cancelUnknownStream(data.bodyStream);
      if (reqPort) {
        this.failReqPort(reqPort, 400, 'Malformed tunnel fetch request');
      }
      return;
    }
    void this.handleFetchRequest(fetchMsg, reqPort);
  }

  private dispatchBridgeWsOpen(data: Record<string, unknown>, wsPort: MessagePort | undefined): void {
    if (!wsPort) return;
    const wsMsg = parseTunnelWsOpenMsg(data);
    if (!wsMsg) {
      this.rejectWsPort(wsPort, 'Malformed tunnel WebSocket request');
      return;
    }
    void this.handleWsOpen(wsMsg, wsPort);
  }

  private abortWsById(rawWsId: unknown): void {
    const wsId = typeof rawWsId === 'string' ? rawWsId : '';
    if (!wsId) return;
    const key = this.wsAliasToKey.get(wsId);
    if (key === undefined) return;
    this.wsAliasToKey.delete(wsId);
    const abortFn = this.activeWSStreams.get(key);
    if (abortFn) {
      this.activeWSStreams.delete(key);
      abortFn();
    }
  }

  handleWindowMessage(ev: MessageEvent): void {
    if (ev.isTrusted === false) return;
    if (!this.sandboxOrigin || ev.origin !== this.sandboxOrigin) return;
    const data = ev.data;
    if (!isRecord(data) || typeof data.type !== 'string') return;

    // P2P_SW_EVICTED may originate from a nested child iframe on the same sandboxOrigin;
    // it only triggers a safe Portal-side SW liveness check / recovery.
    // Only accept a recovery path override when posted directly by the root appFrame.
    if (data.type === 'P2P_SW_EVICTED') {
      let recoveryPath: string | undefined;
      if (
        this.appFrame &&
        ev.source === this.appFrame.contentWindow &&
        typeof data.path === 'string' &&
        data.path.startsWith('/') &&
        !data.path.startsWith('//') &&
        data.path.length <= MAX_ROUTE_SYNC_LEN &&
        !/[\r\n\0]/.test(data.path)
      ) {
        recoveryPath = data.path;
      }
      this.callbacks.onSwEvicted?.(recoveryPath);
      return;
    }

    if (!this.appFrame || ev.source !== this.appFrame.contentWindow) return;
    if (
      data.type === 'P2P_ROUTE_SYNC' &&
      typeof data.path === 'string' &&
      data.path.startsWith('/') &&
      data.path.length <= MAX_ROUTE_SYNC_LEN &&
      !/[\x00-\x1f\x7f]/.test(data.path)
    ) {
      this.callbacks.onRouteSync?.(data.path);
    } else if (data.type === 'P2P_TITLE_SYNC' && typeof data.title === 'string') {
      this.callbacks.onTitleSync?.(data.title.slice(0, 200));
    }
  }

  handleFetchRequest(msg: TunnelFetchRequestMsg, reqPort: MessagePort): Promise<void> {
    return runBridgeFetchRequest(this.fetchHost, msg, reqPort);
  }

  handleWsOpen(msg: TunnelWsOpenMsg, wsPort: MessagePort): Promise<void> {
    return runBridgeWsOpen(this.wsHost, msg, wsPort);
  }

  destroy(): void {
    for (const w of this.enterNonceWaiters.values()) {
      clearTimeout(w.timer);
      w.reject(new Error('bridge destroyed'));
    }
    this.enterNonceWaiters.clear();
    for (const w of this.swPingWaiters.values()) {
      clearTimeout(w.timer);
      w.resolve(false);
    }
    this.swPingWaiters.clear();
    for (const w of this.uncontrolledNavWaiters.values()) {
      clearTimeout(w.timer);
      w.resolve({ uncontrolled: false });
    }
    this.uncontrolledNavWaiters.clear();
    for (const abortFn of Array.from(this.activeWSStreams.values())) {
      abortFn();
    }
    this.activeWSStreams.clear();
    this.wsAliasToKey.clear();
    if (this.bridgePort) {
      this.bridgePort.onmessage = null;
      try {
        this.bridgePort.postMessage({ type: 'BRIDGE_TAB_CLOSE' });
      } catch {
        // ignore
      }
      try {
        this.bridgePort.close();
      } catch {
        // ignore
      }
      this.bridgePort = null;
    }
    for (const port of this.activePorts) {
      port.onmessage = null;
      try {
        port.close();
      } catch {
        // ignore
      }
    }
    this.activePorts.clear();
    this.mux = null;
  }

  private failReqPort(port: MessagePort, status: number, message: string, transient = false): void {
    try {
      port.postMessage(
        transient
          ? { type: 'RESP_ERROR', status, message, transient: true }
          : { type: 'RESP_ERROR', status, message }
      );
    } catch {
      // ignore
    }
    this.closePort(port);
  }

  private rejectWsPort(port: MessagePort, message: string): void {
    try {
      port.postMessage({ type: 'WS_ERROR', message });
    } catch {
      // ignore
    }
    this.closePort(port);
  }

  private closePort(port: MessagePort): void {
    this.activePorts.delete(port);
    port.onmessage = null;
    try {
      port.close();
    } catch {
      // ignore
    }
  }
}
