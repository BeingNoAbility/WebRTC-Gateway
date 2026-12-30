/**
 * Portal Sandbox Mount Manager
 * - Encapsulates ephemeral `bridge.html` SW bootstrap, zero-overlap `appFrame` mounting,
 *   silent WebRTC reconnect fast path, SW-eviction recovery, Firefox SW-bypassing reload
 *   recovery (`MAX_UNCONTROLLED_NAV_RECOVERIES`), and live cookie snapshot synchronization.
 * - Zero module-level mutable state; deterministic `abortPendingMount()` & `teardown()`.
 */

import type { PoolMux } from '../protocol/mux';
import { CookieMirrorStore } from '../shared/cookie_mirror';
import { randomHex } from '../shared/crypto';
import { isRecord, type BackendMeta, type CookieDelta } from '../shared/ipc';
import { computeSandboxOrigin } from '../shared/sandbox_origin';
import { TunnelBridge, type TunnelBridgeCallbacks } from './core/bridge';
import { resolveInitialAppPath, type PortalMetaConfig } from './core/config';
import type { AuthSuccessInfo } from './core/peer_session';
import {
  maybeDelegateInitialAppFrameFocus,
  mergeUncontrolledRecoveryPath,
  runEvictedSwRecovery,
  syncAppFrameInert,
} from './core/stage_recovery';
import {
  clearTabAppPaths,
  loadTabAppPath,
  resolveMountAppPath,
  saveTabAppPath,
  type TabPathStorageLike,
} from './core/tab_path_store';

export class BridgeInitError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'BridgeInitError';
    this.code = code;
  }
}

export const APP_IFRAME_SANDBOX =
  'allow-scripts allow-same-origin allow-forms allow-modals allow-downloads allow-popups allow-popups-to-escape-sandbox allow-pointer-lock';
export const APP_IFRAME_ALLOW = 'clipboard-write; fullscreen; cross-origin-isolated';
export const BRIDGE_IFRAME_SANDBOX = 'allow-scripts allow-same-origin';

export const UNCONTROLLED_NAV_RECOVERY_WINDOW_MS = 10_000;
export const MAX_UNCONTROLLED_NAV_RECOVERIES = 2;
const DEFAULT_BRIDGE_READY_TIMEOUT_MS = 15_000;

export interface SandboxBridgeLike {
  attachWindowListener(): void;
  detachWindowListener(): void;
  destroy(): void;
  setAppFrame(frame: HTMLIFrameElement | null): void;
  attachBridgePort(port: MessagePort): void;
  pingSw(timeoutMs?: number): Promise<boolean>;
  checkUncontrolledRootNav(
    timeoutMs?: number
  ): Promise<{ uncontrolled: boolean; recoveryPath?: string }>;
  registerEnterNonce(nonce: string, nextPath: string): Promise<void>;
  setContext(
    mux: PoolMux,
    sandboxOrigin: string,
    meta: BackendMeta,
    appFrame: HTMLIFrameElement | null,
    preserveBridge?: boolean
  ): void;
}

export interface SandboxMountCallbacks {
  getMux: () => PoolMux | null;
  isSessionActive: () => boolean;
  getSessionAbortSignal: () => AbortSignal | null;
  getNodeId: () => string;
  isModalOpen: () => boolean;
  isPortalCrossOriginIsolated: () => boolean;
  hasCoiQueryParam: () => boolean;
  onRouteSync: (path: string) => void;
  onTitleSync: (title: string) => void;
  onRootDownloadStarted: (displayName: string) => void;
  onClearDownloadBanner: () => void;
  onResetDownloadState: () => void;
  onCoiRequired: (role: AuthSuccessInfo['role'] | undefined, isCap: boolean) => void;
  onBridgeError: (code: string, message: string, includeCodeInLog: boolean) => void;
  onSilentReconnectComplete: () => void;
  onAppMounted: (appFrame: HTMLIFrameElement) => void;
  onRevealStageOverlayForDetachedFrame: () => void;
  onLog: (line: string) => void;
}

export interface SandboxMountManagerOptions {
  win: Window;
  doc: Document;
  stageEl: HTMLElement;
  tabId: string;
  metaCfg: PortalMetaConfig;
  callbacks: SandboxMountCallbacks;
  storage?: TabPathStorageLike | null;
  createBridge?: (callbacks: TunnelBridgeCallbacks) => SandboxBridgeLike;
  computeOrigin?: typeof computeSandboxOrigin;
  isGecko?: () => boolean;
  now?: () => number;
  bridgeReadyTimeoutMs?: number;
}

function defaultIsGecko(win: Window): boolean {
  const nav = win.navigator ?? (typeof navigator !== 'undefined' ? navigator : undefined);
  const ua = typeof nav?.userAgent === 'string' ? nav.userAgent : '';
  return /\bGecko\/\d/i.test(ua) && !/\b(?:Chrome|Chromium|Edg|Safari|AppleWebKit)\b/i.test(ua);
}

export class SandboxMountManager {
  private readonly win: Window;
  private readonly doc: Document;
  private readonly stageEl: HTMLElement;
  private readonly tabId: string;
  private readonly metaCfg: PortalMetaConfig;
  private readonly callbacks: SandboxMountCallbacks;
  private readonly createBridge: (callbacks: TunnelBridgeCallbacks) => SandboxBridgeLike;
  private readonly computeOrigin: typeof computeSandboxOrigin;
  private readonly isGeckoFn: () => boolean;
  private readonly nowFn: () => number;
  private readonly bridgeReadyTimeoutMs: number;
  private readonly storage: TabPathStorageLike | null;

  private readonly liveCookieSnapshot = new CookieMirrorStore();
  private mountAbort: AbortController | null = null;
  private activeBridge: SandboxBridgeLike | null = null;
  private bridgeFrame: HTMLIFrameElement | null = null;
  private appFrame: HTMLIFrameElement | null = null;
  private activeSandboxOrigin = '';
  private tabCapSandboxOrigin = '';
  private activeMeta: BackendMeta | null = null;
  private activeAuthInfo: AuthSuccessInfo | null = null;
  private activeIsCap = false;
  private currentAppPath = '/';
  private routeHasExplicitPath = false;
  private routeCapPathPrefix = '';
  private routePathResolved = false;
  private mountGeneration = 0;
  private recoveringSw = false;
  private recoveringUncontrolledNav = false;
  private uncontrolledNavRecoveryTimestamps: number[] = [];
  private skipInitialEnterMetaLoad = false;
  private appFrameLoadSeen = false;
  private appFrameCommitted = false;
  private rootDownloadSeen = false;

  constructor(opts: SandboxMountManagerOptions) {
    this.win = opts.win;
    this.doc = opts.doc;
    this.stageEl = opts.stageEl;
    this.tabId = opts.tabId;
    this.metaCfg = opts.metaCfg;
    this.callbacks = opts.callbacks;
    this.createBridge = opts.createBridge ?? ((cbs) => new TunnelBridge(cbs));
    this.computeOrigin = opts.computeOrigin ?? computeSandboxOrigin;
    this.isGeckoFn = opts.isGecko ?? (() => defaultIsGecko(this.win));
    this.nowFn = opts.now ?? (() => Date.now());
    this.bridgeReadyTimeoutMs = opts.bridgeReadyTimeoutMs ?? DEFAULT_BRIDGE_READY_TIMEOUT_MS;
    this.storage = this.resolveTabStorage(opts.storage);
  }

  private resolveTabStorage(
    explicit: SandboxMountManagerOptions['storage']
  ): TabPathStorageLike | null {
    if (explicit !== undefined) return explicit;
    try {
      return this.win.sessionStorage ?? null;
    } catch {
      return null;
    }
  }

  getAppFrame(): HTMLIFrameElement | null {
    return this.appFrame;
  }

  getBridgeFrame(): HTMLIFrameElement | null {
    return this.bridgeFrame;
  }

  getActiveSandboxOrigin(): string {
    return this.activeSandboxOrigin;
  }

  getActiveAuthInfo(): AuthSuccessInfo | null {
    return this.activeAuthInfo;
  }

  isActiveCap(): boolean {
    return this.activeIsCap;
  }

  getCurrentAppPath(): string {
    return this.currentAppPath;
  }

  setCurrentAppPath(path: string): void {
    this.currentAppPath = path;
  }

  setRoutePathContext(initialPath: string, hasExplicitPath: boolean, capPathPrefix: string): void {
    this.currentAppPath = initialPath;
    this.routeHasExplicitPath = hasExplicitPath;
    this.routeCapPathPrefix = capPathPrefix;
    this.routePathResolved = false;
  }

  private resolveEntryPath(info: AuthSuccessInfo, isCap: boolean): string {
    if (this.routePathResolved) {
      return resolveInitialAppPath(this.currentAppPath, this.activeMeta?.targetSubpath);
    }
    this.routePathResolved = true;
    const storedPath =
      !this.routeHasExplicitPath && info.pkHash
        ? loadTabAppPath(this.storage, info.meta.nodeId, info.pkHash)
        : '';
    return resolveMountAppPath({
      requestedPath: this.currentAppPath,
      hasExplicitPath: this.routeHasExplicitPath,
      storedPath,
      targetSubpath: this.activeMeta?.targetSubpath,
      capPathPrefix: isCap ? this.routeCapPathPrefix : '',
    });
  }

  private persistTabAppPath(path: string): void {
    const auth = this.activeAuthInfo;
    if (this.activeIsCap || !auth || auth.role === 'capability' || !auth.pkHash || !auth.meta.nodeId) {
      return;
    }
    saveTabAppPath(this.storage, auth.meta.nodeId, auth.pkHash, path);
  }

  getMountGeneration(): number {
    return this.mountGeneration;
  }

  mergeCookieDeltas(deltas: CookieDelta[] | undefined): void {
    if (!deltas || deltas.length === 0) return;
    this.liveCookieSnapshot.applyDeltas(deltas);
    if (this.activeMeta) {
      this.activeMeta = {
        ...this.activeMeta,
        initialCookies: this.liveCookieSnapshot.snapshot(),
      };
    }
  }

  replaceCookieSnapshot(initialCookies: CookieDelta[] | undefined): void {
    this.liveCookieSnapshot.replaceSnapshot(initialCookies ?? []);
    if (this.activeMeta) {
      this.activeMeta = {
        ...this.activeMeta,
        initialCookies: this.liveCookieSnapshot.snapshot(),
      };
    }
  }

  exportLiveCookieSnapshot(): CookieDelta[] {
    return this.liveCookieSnapshot.snapshot();
  }

  abortPendingMount(): void {
    this.mountGeneration++;
    if (this.mountAbort) {
      this.mountAbort.abort();
      this.mountAbort = null;
    }
  }

  resetForSandboxRotation(): void {
    this.abortPendingMount();
    const nodeId = this.activeAuthInfo?.meta.nodeId || this.callbacks.getNodeId();
    if (nodeId) {
      clearTabAppPaths(this.storage, nodeId, this.activeAuthInfo?.pkHash);
    }
    this.currentAppPath = '/';
    this.routeHasExplicitPath = false;
    this.routePathResolved = false;
    this.activeSandboxOrigin = '';
    this.liveCookieSnapshot.clear();
    if (this.appFrame) {
      this.appFrame.remove();
      this.appFrame = null;
    }
    if (this.bridgeFrame) {
      this.bridgeFrame.remove();
      this.bridgeFrame = null;
    }
    if (this.activeBridge) {
      this.activeBridge.detachWindowListener();
      this.activeBridge.destroy();
      this.activeBridge = null;
    }
  }

  teardown(): void {
    this.abortPendingMount();
    if (this.activeBridge) {
      this.activeBridge.detachWindowListener();
      this.activeBridge.destroy();
      this.activeBridge = null;
    }
    if (this.appFrame) {
      this.appFrame.remove();
      this.appFrame = null;
    }
    if (this.bridgeFrame) {
      this.bridgeFrame.remove();
      this.bridgeFrame = null;
    }
    this.activeSandboxOrigin = '';
    this.tabCapSandboxOrigin = '';
    this.activeMeta = null;
    this.activeAuthInfo = null;
    this.activeIsCap = false;
    this.routeHasExplicitPath = false;
    this.routeCapPathPrefix = '';
    this.routePathResolved = false;
    this.liveCookieSnapshot.clear();
    this.recoveringSw = false;
    this.recoveringUncontrolledNav = false;
    this.uncontrolledNavRecoveryTimestamps = [];
    this.skipInitialEnterMetaLoad = false;
    this.appFrameLoadSeen = false;
    this.appFrameCommitted = false;
    this.rootDownloadSeen = false;
  }

  private async attachEphemeralBridge(
    sandboxOrigin: string,
    meta: BackendMeta,
    myMountGen: number,
    signal: AbortSignal
  ): Promise<void> {
    if (!this.activeBridge) throw new Error('TunnelBridge not initialized');
    if (this.appFrame) {
      this.appFrame.remove();
      this.appFrame = null;
      this.activeBridge.setAppFrame(null);
    }
    if (this.bridgeFrame) {
      this.bridgeFrame.remove();
      this.bridgeFrame = null;
    }

    const bFrame = this.doc.createElement('iframe');
    bFrame.className = 'p2p-hidden-bridge';
    bFrame.setAttribute('aria-hidden', 'true');
    bFrame.setAttribute('sandbox', BRIDGE_IFRAME_SANDBOX);
    bFrame.setAttribute('allow', '');
    const coiParam = this.callbacks.isPortalCrossOriginIsolated() ? '&coi=1' : '';
    bFrame.src = `${sandboxOrigin}/__p2p_gw__/bridge.html?tab=${encodeURIComponent(this.tabId)}${coiParam}`;
    this.bridgeFrame = bFrame;

    const readyPromise = new Promise<void>((resolve, reject) => {
      if (signal.aborted) {
        reject(new Error('Session aborted'));
        return;
      }
      const onAbort = () => {
        cleanup();
        reject(new Error('Session aborted'));
      };
      const onMessage = (ev: MessageEvent) => {
        if (ev.isTrusted === false) return;
        if (
          !bFrame.contentWindow ||
          ev.origin !== sandboxOrigin ||
          ev.source !== bFrame.contentWindow
        ) {
          return;
        }
        const data = ev.data;
        if (!isRecord(data) || data.tabId !== this.tabId) return;
        if (data.type === 'P2P_BRIDGE_READY') {
          cleanup();
          resolve();
        } else if (data.type === 'P2P_BRIDGE_ERROR') {
          cleanup();
          const code = typeof data.code === 'string' ? data.code : 'SW_ATTACH_FAILED';
          const message =
            typeof data.message === 'string' && data.message
              ? data.message
              : 'Sandbox Service Worker bridge failed to initialize';
          reject(new BridgeInitError(code, message));
        }
      };
      const timer = setTimeout(() => {
        cleanup();
        reject(
          new BridgeInitError(
            'SW_TIMEOUT',
            'Timed out waiting for sandbox Service Worker bridge to initialize'
          )
        );
      }, this.bridgeReadyTimeoutMs);
      const cleanup = () => {
        clearTimeout(timer);
        this.win.removeEventListener('message', onMessage);
        signal.removeEventListener('abort', onAbort);
      };
      this.win.addEventListener('message', onMessage);
      signal.addEventListener('abort', onAbort, { once: true });

      bFrame.addEventListener(
        'load',
        () => {
          if (
            signal.aborted ||
            myMountGen !== this.mountGeneration ||
            this.bridgeFrame !== bFrame ||
            !bFrame.contentWindow ||
            !this.activeBridge
          ) {
            return;
          }
          const ch = new MessageChannel();
          this.activeBridge.attachBridgePort(ch.port1);
          const freshMeta: BackendMeta = {
            ...meta,
            initialCookies: this.exportLiveCookieSnapshot(),
          };
          bFrame.contentWindow.postMessage(
            {
              type: 'P2P_PORTAL_INIT',
              tabId: this.tabId,
              meta: freshMeta,
            },
            sandboxOrigin,
            [ch.port2]
          );
        },
        { once: true }
      );
    });

    this.stageEl.appendChild(bFrame);
    try {
      await readyPromise;
    } finally {
      bFrame.remove();
      if (this.bridgeFrame === bFrame) {
        this.bridgeFrame = null;
      }
    }
  }

  async recoverEvictedSw(recoveryPath?: string): Promise<void> {
    if (
      this.recoveringSw ||
      !this.activeBridge ||
      !this.activeAuthInfo ||
      !this.activeSandboxOrigin ||
      !this.activeMeta
    ) {
      return;
    }
    this.recoveringSw = true;
    try {
      const bridge = this.activeBridge;
      await runEvictedSwRecovery(
        {
          pingSw: (timeoutMs) => bridge.pingSw(timeoutMs),
          isActive: () =>
            Boolean(
              this.activeAuthInfo &&
                this.activeBridge === bridge &&
                this.callbacks.isSessionActive()
            ),
          setRecoveryPath: (p) => {
            this.currentAppPath = p;
          },
          log: (line) => this.callbacks.onLog(line),
          detachAppFrame: () => {
            if (this.appFrame) {
              this.appFrame.remove();
              this.appFrame = null;
              bridge.setAppFrame(null);
            }
          },
          hasMux: () => Boolean(this.callbacks.getMux()),
          hasAppFrame: () => Boolean(this.appFrame),
          restoreStageOverlay: () => {
            this.callbacks.onRevealStageOverlayForDetachedFrame();
          },
          mountSandboxAndApp: async () => {
            if (!this.activeAuthInfo) return;
            await this.mount(this.activeAuthInfo, this.activeIsCap);
          },
        },
        recoveryPath
      );
    } finally {
      this.recoveringSw = false;
    }
  }

  async maybeRecoverUncontrolledRootNav(targetFrame: HTMLIFrameElement): Promise<void> {
    if (
      this.recoveringUncontrolledNav ||
      this.recoveringSw ||
      !this.activeBridge ||
      !this.activeSandboxOrigin ||
      this.appFrame !== targetFrame
    ) {
      return;
    }
    const bridge = this.activeBridge;
    const sandboxOrigin = this.activeSandboxOrigin;
    const res = await bridge.checkUncontrolledRootNav(1_500);
    if (!res.uncontrolled) return;
    if (
      this.recoveringUncontrolledNav ||
      this.recoveringSw ||
      this.appFrame !== targetFrame ||
      this.activeBridge !== bridge ||
      this.activeSandboxOrigin !== sandboxOrigin ||
      !this.callbacks.isSessionActive()
    ) {
      return;
    }
    const now = this.nowFn();
    this.uncontrolledNavRecoveryTimestamps = this.uncontrolledNavRecoveryTimestamps.filter(
      (ts) => now - ts < UNCONTROLLED_NAV_RECOVERY_WINDOW_MS
    );
    if (this.uncontrolledNavRecoveryTimestamps.length >= MAX_UNCONTROLLED_NAV_RECOVERIES) {
      this.callbacks.onLog(
        '[Bridge] Uncontrolled reload recovery loop guard tripped — skipping re-entry'
      );
      return;
    }
    this.uncontrolledNavRecoveryTimestamps.push(now);
    this.recoveringUncontrolledNav = true;
    try {
      const mergedPath = mergeUncontrolledRecoveryPath(res.recoveryPath, this.currentAppPath);
      const safePath = resolveInitialAppPath(mergedPath, this.activeMeta?.targetSubpath);
      this.currentAppPath = safePath;
      const enterNonce = randomHex(16);
      await bridge.registerEnterNonce(enterNonce, safePath);
      if (
        this.appFrame !== targetFrame ||
        this.activeBridge !== bridge ||
        this.activeSandboxOrigin !== sandboxOrigin ||
        !this.callbacks.isSessionActive()
      ) {
        return;
      }
      this.callbacks.onLog(
        `[Bridge] Detected SW-bypassing hard reload — re-entering controller at ${safePath}`
      );
      this.skipInitialEnterMetaLoad = this.isGeckoFn();
      this.appFrameLoadSeen = false;
      this.appFrameCommitted = false;
      this.rootDownloadSeen = false;
      this.callbacks.onResetDownloadState();
      targetFrame.src =
        `${sandboxOrigin}/__p2p_gw__/enter` +
        `?tab=${encodeURIComponent(this.tabId)}` +
        `&nonce=${encodeURIComponent(enterNonce)}` +
        `&next=${encodeURIComponent(safePath)}`;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      this.callbacks.onLog(`[Bridge] Uncontrolled reload recovery failed: ${msg}`);
    } finally {
      this.recoveringUncontrolledNav = false;
    }
  }

  async mount(info: AuthSuccessInfo, isCap: boolean): Promise<void> {
    this.abortPendingMount();
    const myMountGen = this.mountGeneration;
    const sessSignal = this.callbacks.getSessionAbortSignal();
    if (!this.callbacks.isSessionActive() || !sessSignal || sessSignal.aborted) return;
    const mux = this.callbacks.getMux();
    if (!mux) {
      this.callbacks.onRevealStageOverlayForDetachedFrame();
      return;
    }

    const myMountAbort = new AbortController();
    this.mountAbort = myMountAbort;
    const onSessAbort = () => myMountAbort.abort();
    sessSignal.addEventListener('abort', onSessAbort, { once: true });
    const signal = myMountAbort.signal;

    const isStale = () =>
      signal.aborted || myMountGen !== this.mountGeneration || !this.callbacks.isSessionActive();

    try {
      this.activeAuthInfo = info;
      this.activeIsCap = isCap;

      const targetOrigin = info.meta.backendOrigin || `http://${info.meta.nodeId}.internal`;
      let nextSandboxOrigin: string;
      if (isCap && this.tabCapSandboxOrigin) {
        nextSandboxOrigin = this.tabCapSandboxOrigin;
      } else {
        nextSandboxOrigin = await this.computeOrigin(
          this.metaCfg,
          this.win.location.protocol,
          info.meta.nodeId,
          targetOrigin,
          isCap
        );
        if (isStale()) return;
        if (isCap) {
          this.tabCapSandboxOrigin = nextSandboxOrigin;
        }
      }
      if (isStale()) return;

      this.activeMeta = {
        ...info.meta,
        portalCrossOriginIsolated: this.callbacks.isPortalCrossOriginIsolated(),
        initialCookies: this.exportLiveCookieSnapshot(),
      };

      if (!this.activeBridge) {
        this.activeBridge = this.createBridge({
          onRouteSync: (path) => {
            this.currentAppPath = path;
            this.appFrameCommitted = true;
            this.persistTabAppPath(path);
            this.callbacks.onRouteSync(path);
            this.callbacks.onClearDownloadBanner();
          },
          onTitleSync: (title) => {
            this.appFrameCommitted = true;
            this.callbacks.onTitleSync(title);
          },
          onCookieDeltas: (deltas) => {
            this.mergeCookieDeltas(deltas);
          },
          onSwEvicted: (recoveryPath) => {
            void this.recoverEvictedSw(recoveryPath);
          },
          onRootDownloadStarted: (filename) => {
            const display = filename || this.callbacks.getNodeId() || 'download';
            this.callbacks.onLog(`[Bridge] Root download started: ${display}`);
            if (!this.appFrameCommitted) {
              this.rootDownloadSeen = true;
              this.callbacks.onRootDownloadStarted(display);
            }
          },
          onCoiRequired: () => {
            if (
              this.callbacks.isPortalCrossOriginIsolated() ||
              this.callbacks.hasCoiQueryParam()
            ) {
              return;
            }
            this.callbacks.onLog('[Portal] Upstream requested Cross-Origin Isolation (COOP + COEP)');
            this.callbacks.onCoiRequired(this.activeAuthInfo?.role, this.activeIsCap);
          },
          onLog: (line) => this.callbacks.onLog(line),
        });
        this.activeBridge.attachWindowListener();
      }

      // Silent WebRTC reconnect fast path: preserve appFrame when SW still holds our live bridgePort.
      if (this.activeSandboxOrigin === nextSandboxOrigin && this.appFrame) {
        const swAlive = await this.activeBridge.pingSw(3_000);
        if (isStale()) return;
        if (swAlive && this.appFrame) {
          this.activeBridge.setContext(mux, nextSandboxOrigin, this.activeMeta, this.appFrame, true);
          this.callbacks.onSilentReconnectComplete();
          return;
        }
        this.callbacks.onLog(
          '[Bridge] SW inactive during silent reconnect — detaching appFrame for clean re-bootstrap'
        );
      }

      this.activeSandboxOrigin = nextSandboxOrigin;
      if (this.appFrame) {
        this.appFrame.remove();
        this.appFrame = null;
        this.callbacks.onRevealStageOverlayForDetachedFrame();
      }
      if (this.bridgeFrame) {
        this.bridgeFrame.remove();
        this.bridgeFrame = null;
      }

      this.activeBridge.setContext(mux, nextSandboxOrigin, this.activeMeta, null);

      try {
        await this.attachEphemeralBridge(nextSandboxOrigin, this.activeMeta, myMountGen, signal);
      } catch (err) {
        if (isStale()) return;
        const msg = err instanceof Error ? err.message : 'Bridge initialization failed';
        const code = err instanceof BridgeInitError ? err.code : 'SW_ATTACH_FAILED';
        this.callbacks.onBridgeError(code, msg, true);
        return;
      }
      if (isStale()) return;
      if (this.callbacks.getMux() !== mux) {
        this.callbacks.onRevealStageOverlayForDetachedFrame();
        return;
      }

      const safePath = this.resolveEntryPath(info, isCap);
      this.currentAppPath = safePath;
      const enterNonce = randomHex(16);
      try {
        await this.activeBridge.registerEnterNonce(enterNonce, safePath);
      } catch (err) {
        if (isStale()) return;
        const msg = err instanceof Error ? err.message : 'Failed to register enter nonce';
        this.callbacks.onBridgeError('SW_ATTACH_FAILED', msg, false);
        return;
      }
      if (isStale()) return;
      if (this.callbacks.getMux() !== mux) {
        this.callbacks.onRevealStageOverlayForDetachedFrame();
        return;
      }

      this.skipInitialEnterMetaLoad = this.isGeckoFn();
      this.appFrameLoadSeen = false;
      this.appFrameCommitted = false;
      this.rootDownloadSeen = false;
      this.callbacks.onResetDownloadState();

      const aFrame = this.doc.createElement('iframe');
      aFrame.className = 'p2p-app-frame';
      aFrame.setAttribute('sandbox', APP_IFRAME_SANDBOX);
      aFrame.setAttribute('allow', APP_IFRAME_ALLOW);
      syncAppFrameInert(aFrame, this.callbacks.isModalOpen(), this.doc);
      let initialFocusDelegated = false;
      aFrame.addEventListener('load', () => {
        if (this.appFrame !== aFrame) return;
        if (this.skipInitialEnterMetaLoad && !this.appFrameLoadSeen && !this.appFrameCommitted) {
          this.skipInitialEnterMetaLoad = false;
          return;
        }
        this.skipInitialEnterMetaLoad = false;
        const hadLoadedOrCommitted = this.appFrameLoadSeen || this.appFrameCommitted;
        this.appFrameLoadSeen = true;
        if (!this.rootDownloadSeen) {
          this.appFrameCommitted = true;
          this.callbacks.onClearDownloadBanner();
          if (!initialFocusDelegated) {
            initialFocusDelegated = true;
            maybeDelegateInitialAppFrameFocus(aFrame, {
              modalOpen: this.callbacks.isModalOpen(),
              doc: this.doc,
            });
          }
        }
        if (hadLoadedOrCommitted) {
          void this.maybeRecoverUncontrolledRootNav(aFrame);
        }
      });
      aFrame.src =
        `${nextSandboxOrigin}/__p2p_gw__/enter` +
        `?tab=${encodeURIComponent(this.tabId)}` +
        `&nonce=${encodeURIComponent(enterNonce)}` +
        `&next=${encodeURIComponent(safePath)}`;
      this.appFrame = aFrame;
      this.activeBridge.setAppFrame(aFrame);
      this.callbacks.onAppMounted(aFrame);
    } finally {
      sessSignal.removeEventListener('abort', onSessAbort);
      if (this.mountAbort === myMountAbort) {
        this.mountAbort = null;
      }
    }
  }
}
