/**
 * Portal Application Controller
 * - Encapsulates route hash lifecycle, `cap=` scrubbing & benign `p2p_gw_was_cap:<nodeId>`
 *   `sessionStorage` marker, browser capability checks, `PeerSession` wiring, `PortalModals` /
 *   `SmartPill` / `StatsCollector` coordination, Tier 2 / COI / download banners, stage overlay
 *   notices, and explicit `start()` / `destroy()` lifecycle with constructor DI for unit testing.
 * - Zero module-level mutable state and zero import-time DOM/network side effects.
 */

import type { PoolMux } from '../protocol/mux';
import { randomHex } from '../shared/crypto';
import { resetTofuKey, type KeyVerifyResult } from '../shared/identity';
import {
  computeSandboxOrigin,
  isRestrictedSandbox,
  normalizeNodeId,
  resetNodeSandboxSalt,
} from '../shared/sandbox_origin';
import type { CapMintResult } from './core/auth_client';
import type { TunnelBridgeCallbacks } from './core/bridge';
import {
  canSwitchToCoiFromBanner,
  icePrefsEqual,
  loadIcePreferences,
  parseRouteHash,
  readPortalMetaConfig,
  sanitizeHashForLog,
  scrubSensitiveHashParams,
  type IcePreferences,
  type PortalMetaConfig,
} from './core/config';
import {
  PeerSession,
  type PeerSessionCallbacks,
} from './core/peer_session';
import { syncPortalModalInert } from './core/stage_recovery';
import { StatsCollector, type TunnelStatsSnapshot } from './core/stats_collector';
import { extractCapPathPrefix } from './core/tab_path_store';
import {
  getLang,
  localizeAuthError,
  localizeBridgeError,
  localizeDisconnectReason,
  localizeStatusNotice,
  setLang,
  subscribeLang,
  t,
  type LocalizedNotice,
} from './i18n';
import { PortalView } from './portal_view';
import {
  SandboxMountManager,
  type SandboxBridgeLike,
  type SandboxMountCallbacks,
} from './sandbox_mount';
import {
  PortalModals,
  type AuthModalOptions,
  type PortalModalsOptions,
} from './ui/modals';
import {
  SmartPill,
  type SmartPillHandlers,
  type SmartPillViewMode,
} from './ui/smart_pill';

export const CAP_SESSION_MARKER_PREFIX = 'p2p_gw_was_cap:';

export interface PeerSessionLike {
  connect(isSilentReconnect?: boolean): Promise<void>;
  destroy(): void;
  getPeerConnection(): RTCPeerConnection | null;
  getMux(): PoolMux | null;
  updateIcePreferences(prefs: IcePreferences): void;
  submitOwnerPassword(secret: string): Promise<void>;
  requestCapabilityOp(payload: {
    action: 'mint' | 'list' | 'revoke';
    ttlSec?: number;
    pathPrefix?: string;
    readonly?: boolean;
    maxConns?: number;
    jti?: string;
    offset?: number;
    limit?: number;
  }): Promise<CapMintResult>;
  resetCookieSessionAndReconnect(): Promise<void>;
}

export interface PortalModalsLike {
  isOpen(): boolean;
  close(): void;
  closeAuthModal(): void;
  showAuthModal(
    nodeId: string,
    errorText: string | null,
    onSubmit: (secret: string) => Promise<void>,
    onCancel: () => void,
    opts?: AuthModalOptions
  ): void;
  showKeyMismatchModal(
    result: KeyVerifyResult,
    isPinned: boolean,
    onResetTofu: () => Promise<void>,
    onCancel: () => void
  ): void;
  showShareModal(
    nodeId: string,
    portalOrigin: string,
    ops: {
      mint: (opts: {
        ttlSec: number;
        pathPrefix: string;
        readonly: boolean;
        maxConns: number;
      }) => Promise<CapMintResult>;
      list: () => Promise<CapMintResult>;
      revoke: (jti: string) => Promise<CapMintResult>;
    }
  ): void;
  showSettingsModal(
    current: IcePreferences,
    onSave: (next: IcePreferences) => void
  ): void;
}

export interface SmartPillLike {
  getViewMode(): SmartPillViewMode;
  setViewMode(mode: SmartPillViewMode): void;
  setExpanded?(open: boolean): void;
  focusTrigger?(): void;
  setStatus(status: string, nodeId: string): void;
  setSessionInfo(info: {
    nodeId: string;
    role: string;
    pkHash: string;
    version: string;
    sameSiteMode: boolean;
    restrictedSandbox?: boolean;
    canResetSandbox: boolean;
  }): void;
  updateStats(snap: TunnelStatsSnapshot): void;
  appendLog(line: string): void;
  refreshLabels(): void;
}

export interface StatsCollectorLike {
  start(
    getPC: () => RTCPeerConnection | null,
    getMux: () => PoolMux | null,
    onUpdate: (snap: TunnelStatsSnapshot) => void,
    intervalMs?: number
  ): void;
  stop(): void;
}

export interface PeerSessionCreateArgs {
  nodeId: string;
  portalOrigin: string;
  sameSiteMode: boolean;
  pinnedPk: string;
  capToken: string;
  icePrefs: IcePreferences;
  callbacks: PeerSessionCallbacks;
}

export interface PortalControllerOptions {
  win?: Window;
  doc?: Document;
  metaCfg?: PortalMetaConfig;
  tabId?: string;
  createPeerSession?: (args: PeerSessionCreateArgs) => PeerSessionLike;
  createBridge?: (callbacks: TunnelBridgeCallbacks) => SandboxBridgeLike;
  computeOrigin?: typeof computeSandboxOrigin;
  createModals?: (host: HTMLElement, opts: PortalModalsOptions) => PortalModalsLike;
  createPill?: (host: HTMLElement, handlers: SmartPillHandlers) => SmartPillLike;
  createStatsCollector?: () => StatsCollectorLike;
  checkCapabilities?: () => string | null;
  isCrossOriginIsolated?: () => boolean;
  isGecko?: () => boolean;
  now?: () => number;
  resetTofuKeyFn?: (key: string) => Promise<void>;
  resetNodeSaltFn?: (nodeId: string) => void;
  loadIcePrefsFn?: () => IcePreferences;
  storage?: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> | null;
  bridgeReadyTimeoutMs?: number;
}

function capMarkerKey(nodeId: string): string {
  return `${CAP_SESSION_MARKER_PREFIX}${nodeId}`;
}

export class PortalController {
  private readonly win: Window;
  private readonly doc: Document;
  private readonly metaCfg: PortalMetaConfig;
  private readonly restrictedSandbox: boolean;
  private readonly tabId: string;
  private readonly createPeerSession: (args: PeerSessionCreateArgs) => PeerSessionLike;
  private readonly checkCapabilitiesFn: () => string | null;
  private readonly isCoiFn: () => boolean;
  private readonly resetTofuKeyFn: (key: string) => Promise<void>;
  private readonly resetNodeSaltFn: (nodeId: string) => void;
  private readonly storage: Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> | null;

  private readonly view: PortalView;
  private readonly modals: PortalModalsLike;
  private readonly pill: SmartPillLike;
  private readonly statsCollector: StatsCollectorLike;
  private readonly mountManager: SandboxMountManager;

  private icePrefs: IcePreferences;
  private sessionAbort: AbortController | null = null;
  private transport: PeerSessionLike | null = null;
  private activeNodeId = '';
  private activePinnedPk = '';
  private pendingRawRouteHash = '';

  private started = false;
  private unsubscribeLang: (() => void) | null = null;
  private bannerResizeObserver: ResizeObserver | null = null;
  private readonly cleanups: Array<() => void> = [];

  constructor(opts: PortalControllerOptions = {}) {
    this.win = opts.win ?? window;
    this.doc = opts.doc ?? document;
    this.metaCfg = opts.metaCfg ?? readPortalMetaConfig(this.doc);
    this.restrictedSandbox = isRestrictedSandbox(this.metaCfg);
    this.tabId = opts.tabId ?? `tab_${randomHex(16)}`;
    this.icePrefs = (opts.loadIcePrefsFn ?? loadIcePreferences)();
    this.resetTofuKeyFn = opts.resetTofuKeyFn ?? resetTofuKey;
    this.resetNodeSaltFn = opts.resetNodeSaltFn ?? resetNodeSandboxSalt;
    this.storage = this.resolveStorage(opts.storage);

    this.createPeerSession =
      opts.createPeerSession ??
      ((args) =>
        new PeerSession(
          args.nodeId,
          args.portalOrigin,
          args.sameSiteMode,
          args.pinnedPk,
          args.capToken,
          args.icePrefs,
          args.callbacks
        ));

    this.checkCapabilitiesFn =
      opts.checkCapabilities ?? (() => this.defaultCheckBrowserCapabilities());
    this.isCoiFn =
      opts.isCrossOriginIsolated ??
      (() =>
        Boolean(
          (this.win as Window & { crossOriginIsolated?: boolean }).crossOriginIsolated
        ));

    this.view = new PortalView(this.doc, this.metaCfg, this.restrictedSandbox, {
      hasAppFrame: () => Boolean(this.mountManager?.getAppFrame()),
      isModalOpen: () => Boolean(this.modals?.isOpen()),
      getActiveNodeId: () => this.activeNodeId,
      canSwitchToCoi: () =>
        canSwitchToCoiFromBanner(
          this.mountManager.getActiveAuthInfo()?.role,
          this.mountManager.isActiveCap()
        ),
      onSwitchToCoi: () => {
        this.switchPortalToCoi(this.buildCurrentRouteHash());
      },
    });

    const createModals =
      opts.createModals ?? ((host, modalOpts) => new PortalModals(host, modalOpts));
    const createPill = opts.createPill ?? ((host, handlers) => new SmartPill(host, handlers));
    const createStats = opts.createStatsCollector ?? (() => new StatsCollector());

    this.modals = createModals(this.view.modalHostEl, {
      onOpenChange: (isOpen) => {
        if (isOpen) {
          this.view.hideFloatingBannerIfCovered();
          this.pill?.setExpanded?.(false);
        }
        syncPortalModalInert(
          this.view.modalHostEl,
          this.mountManager?.getAppFrame() ?? null,
          isOpen,
          this.doc
        );
      },
    });
    this.statsCollector = createStats();
    this.pill = createPill(this.view.hudHostEl, this.buildPillHandlers());

    this.mountManager = new SandboxMountManager({
      win: this.win,
      doc: this.doc,
      stageEl: this.view.stageEl,
      tabId: this.tabId,
      metaCfg: this.metaCfg,
      storage: this.storage,
      createBridge: opts.createBridge,
      computeOrigin: opts.computeOrigin,
      isGecko: opts.isGecko,
      now: opts.now,
      bridgeReadyTimeoutMs: opts.bridgeReadyTimeoutMs,
      callbacks: this.buildMountCallbacks(),
    });
  }

  private resolveStorage(
    explicit: PortalControllerOptions['storage']
  ): Pick<Storage, 'getItem' | 'setItem' | 'removeItem'> | null {
    if (explicit !== undefined) return explicit;
    try {
      return this.win.sessionStorage ?? null;
    } catch {
      return null;
    }
  }

  private collapsePillForModal(): void {
    this.pill.setExpanded?.(false);
    this.pill.focusTrigger?.();
  }

  private buildPillHandlers(): SmartPillHandlers {
    return {
      onShare: () => {
        if (!this.transport || !this.activeNodeId) return;
        this.collapsePillForModal();
        const activeTransport = this.transport;
        this.modals.showShareModal(this.activeNodeId, this.win.location.origin, {
          mint: (mintOpts) => activeTransport.requestCapabilityOp({ action: 'mint', ...mintOpts }),
          list: () => activeTransport.requestCapabilityOp({ action: 'list' }),
          revoke: (jti) => activeTransport.requestCapabilityOp({ action: 'revoke', jti }),
        });
      },
      onSettings: () => {
        this.collapsePillForModal();
        this.openSettingsDialog();
      },
      onReconnect: () => {
        if (this.transport) {
          void this.transport.connect();
        }
      },
      onResetSandbox: () => {
        const activeAuthInfo = this.mountManager.getActiveAuthInfo();
        if (
          !this.activeNodeId ||
          !activeAuthInfo ||
          this.mountManager.isActiveCap() ||
          this.metaCfg.sandboxMode === 'fixed'
        ) {
          return;
        }
        this.resetNodeSaltFn(this.activeNodeId);
        this.mountManager.resetForSandboxRotation();
        this.pill.appendLog(
          `[Portal] Rotated 128-bit sandbox salt for node=${this.activeNodeId}; reconnecting with fresh CookieJar`
        );
        if (this.transport) {
          void this.transport.resetCookieSessionAndReconnect();
        } else {
          void this.mountManager.mount(activeAuthInfo, false);
        }
      },
    };
  }

  private buildMountCallbacks(): SandboxMountCallbacks {
    return {
      getMux: () => this.transport?.getMux() ?? null,
      isSessionActive: () =>
        Boolean(this.transport && this.sessionAbort && !this.sessionAbort.signal.aborted),
      getSessionAbortSignal: () => this.sessionAbort?.signal ?? null,
      getNodeId: () => this.activeNodeId,
      isModalOpen: () => this.modals.isOpen(),
      isPortalCrossOriginIsolated: () => this.isPortalCrossOriginIsolated(),
      hasCoiQueryParam: () => this.hasCoiQueryParam(),
      onRouteSync: () => {
        // currentAppPath is owned by mountManager
      },
      onTitleSync: (title) => {
        this.doc.title = `${title} · ${t('app.title')}`;
      },
      onRootDownloadStarted: (display) => {
        this.view.showDownloadBanner(display);
      },
      onClearDownloadBanner: () => {
        this.view.clearDownloadBannerIfActive();
      },
      onResetDownloadState: () => {
        this.view.resetDownloadState();
      },
      onCoiRequired: (role) => {
        if (role === 'public') {
          this.switchPortalToCoi(this.buildCurrentRouteHash());
          return;
        }
        this.view.showCoiBanner();
      },
      onBridgeError: (code, msg, includeCodeInLog) => {
        const notice = localizeBridgeError(code, msg);
        this.view.setBanner(true, notice.title, true);
        this.view.renderStageNotice(() => localizeBridgeError(code, msg));
        this.pill.setStatus('error', this.activeNodeId);
        this.pill.appendLog(
          includeCodeInLog ? `[Bridge] Error (${code}): ${msg}` : `[Bridge] Error: ${msg}`
        );
      },
      onSilentReconnectComplete: () => {
        this.view.setBanner(false);
      },
      onAppMounted: (aFrame) => {
        this.view.hideStageOverlay();
        this.view.stageEl.appendChild(aFrame);
        this.view.stageEl.style.display = 'block';
        this.view.landingEl.style.display = 'none';
        this.view.setBanner(false);
      },
      onRevealStageOverlayForDetachedFrame: () => {
        this.view.revealStageOverlayForDetachedFrame();
      },
      onLog: (line) => this.pill.appendLog(line),
    };
  }

  getMountManager(): SandboxMountManager {
    return this.mountManager;
  }

  getActiveNodeId(): string {
    return this.activeNodeId;
  }

  isCoiNoticeActive(): boolean {
    return this.view.isCoiNoticeActive();
  }

  readCapSessionMarker(nodeId: string): boolean {
    if (!nodeId || !this.storage) return false;
    try {
      return this.storage.getItem(capMarkerKey(nodeId)) === '1';
    } catch {
      return false;
    }
  }

  writeCapSessionMarker(nodeId: string, active: boolean): void {
    if (!nodeId || !this.storage) return;
    try {
      if (active) {
        this.storage.setItem(capMarkerKey(nodeId), '1');
      } else {
        this.storage.removeItem(capMarkerKey(nodeId));
      }
    } catch {
      // ignore restricted storage contexts
    }
  }

  private defaultCheckBrowserCapabilities(): string | null {
    if (this.win.isSecureContext === false) {
      return 'window.isSecureContext === false (HTTPS or localhost required)';
    }
    const winCrypto =
      (this.win as Window & { crypto?: Crypto }).crypto ??
      (typeof crypto !== 'undefined' ? crypto : undefined);
    if (!winCrypto || !winCrypto.subtle) {
      return 'WebCrypto crypto.subtle unavailable (HTTPS required)';
    }
    const rtc =
      (this.win as Window & { RTCPeerConnection?: unknown }).RTCPeerConnection ??
      (globalThis as { RTCPeerConnection?: unknown }).RTCPeerConnection;
    if (typeof rtc !== 'function') {
      return 'WebRTC RTCPeerConnection unavailable in this browser';
    }
    return null;
  }

  private isPortalCrossOriginIsolated(): boolean {
    return this.isCoiFn();
  }

  private hasCoiQueryParam(): boolean {
    try {
      return new URLSearchParams(this.win.location.search).get('coi') === '1';
    } catch {
      return false;
    }
  }

  private buildCurrentRouteHash(): string {
    if (!this.activeNodeId) return this.win.location.hash;
    const params = new URLSearchParams();
    if (this.activePinnedPk) params.set('pk', this.activePinnedPk);
    const currentPath = this.mountManager.getCurrentAppPath();
    if (currentPath && currentPath !== '/') params.set('path', currentPath);
    const qs = params.toString();
    return `#${encodeURIComponent(this.activeNodeId)}${qs ? `?${qs}` : ''}`;
  }

  private switchPortalToCoi(targetHash: string): boolean {
    if (this.isPortalCrossOriginIsolated() || this.hasCoiQueryParam()) {
      return false;
    }
    const safeHash = targetHash.startsWith('#') ? targetHash : this.win.location.hash;
    const url = new URL(this.win.location.href);
    url.searchParams.set('coi', '1');
    url.hash = safeHash;
    this.pill.appendLog('[Portal] Switching to Cross-Origin Isolated mode (?coi=1)');
    this.teardownSession();
    this.win.location.replace(url.toString());
    return true;
  }

  private openSettingsDialog(): void {
    this.modals.showSettingsModal(this.icePrefs, (next) => {
      const changed = !icePrefsEqual(this.icePrefs, next);
      this.icePrefs = next;
      // Do NOT tear down and reconnect the active tunnel when only the UI language changed!
      if (changed && this.transport) {
        this.transport.updateIcePreferences(next);
        void this.transport.connect();
      }
    });
  }

  refreshStaticText(): void {
    this.view.refreshStaticText();
    this.pill.refreshLabels();
    this.view.syncTier2BannerOffset();
  }

  private showLanding(): void {
    this.teardownSession();
    this.view.hideStageOverlay();
    this.view.landingEl.style.display = 'flex';
    this.view.stageEl.style.display = 'none';
    this.view.setBanner(false);
    if (this.pill.getViewMode() === 'hidden') {
      this.pill.setViewMode('pill');
    }
    this.pill.setStatus('idle', '');
  }

  teardownSession(): void {
    this.mountManager.teardown();
    if (this.sessionAbort) {
      this.sessionAbort.abort();
      this.sessionAbort = null;
    }
    this.statsCollector.stop();
    this.modals.close();
    this.doc.title = t('app.title');
    if (this.transport) {
      this.transport.destroy();
      this.transport = null;
    }
    this.activeNodeId = '';
    this.activePinnedPk = '';
    this.pendingRawRouteHash = '';
    this.view.resetSessionBanners();
  }

  private buildPeerSessionCallbacks(
    isCurrentSession: () => boolean,
    isCap: boolean
  ): PeerSessionCallbacks {
    return {
      onStatus: (status, detail) => {
        if (!isCurrentSession()) return;
        this.pill.setStatus(status, this.activeNodeId);
        if (status === 'error') {
          this.modals.closeAuthModal();
          const notice = localizeStatusNotice('error', this.activeNodeId, detail);
          this.view.setBanner(true, notice.desc || notice.title, true);
          this.view.renderStageNotice(() => localizeStatusNotice('error', this.activeNodeId, detail));
        } else if (status !== 'connected') {
          if (status === 'disconnected' || status === 'waiting') {
            this.modals.closeAuthModal();
          }
          this.view.setBanner(true, t(`status.${status}`));
          this.view.renderStageNotice(() => localizeStatusNotice(status, this.activeNodeId, detail));
        }
      },
      onLog: (line) => {
        if (!isCurrentSession()) return;
        this.pill.appendLog(line);
      },
      onCrossOriginIsolationRequired: () => {
        if (!isCurrentSession()) return false;
        return this.switchPortalToCoi(this.pendingRawRouteHash || this.buildCurrentRouteHash());
      },
      onAuthRequired: (nodeId) => {
        if (!isCurrentSession()) return;
        this.view.setBanner(false);
        this.view.renderStageNotice(() => localizeStatusNotice('auth_required', nodeId));
        this.modals.showAuthModal(
          nodeId,
          null,
          async (secret) => {
            if (!isCurrentSession()) return;
            await this.transport?.submitOwnerPassword(secret);
          },
          () => {
            if (!isCurrentSession()) return;
            this.win.location.hash = '';
          },
          {
            showCapReloadHint: true,
            emphasizedCapHint: this.readCapSessionMarker(nodeId),
          }
        );
      },
      onAuthFailed: (code, message, retryAfterSec) => {
        if (!isCurrentSession()) return;
        const localized = localizeAuthError(code, message, retryAfterSec, isCap);
        if (isCap) {
          this.view.setBanner(true, localized.summary, true);
          this.view.renderStageNotice(() => {
            const loc = localizeAuthError(code, message, retryAfterSec, true);
            return {
              title: t('stage.capErrorTitle'),
              desc: loc.summary,
              techDetail: loc.detail,
              showRetry: false,
              isError: true,
            };
          });
          this.pill.setStatus('error', this.activeNodeId);
        } else {
          this.modals.showAuthModal(
            this.activeNodeId,
            localized.summary,
            async (secret) => {
              if (!isCurrentSession() || !this.transport) return;
              await this.transport.submitOwnerPassword(secret);
            },
            () => {
              if (!isCurrentSession()) return;
              this.win.location.hash = '';
            },
            {
              showCapReloadHint: true,
              emphasizedCapHint: this.readCapSessionMarker(this.activeNodeId),
            }
          );
        }
      },
      onKeyMismatch: (result, isPinned) => {
        if (!isCurrentSession()) return;
        this.pill.setStatus('error', this.activeNodeId);
        this.view.setBanner(true, t('tofu.title'), true);
        this.view.renderStageNotice(() => ({
          title: t('tofu.title'),
          desc: isPinned ? t('tofu.pinnedDesc') : t('tofu.tofuDesc'),
          isError: true,
        }));
        this.modals.showKeyMismatchModal(
          result,
          isPinned,
          async () => {
            if (!isCurrentSession()) return;
            await this.resetTofuKeyFn(`${this.win.location.origin}::${this.activeNodeId}`);
            if (!isCurrentSession()) return;
            void this.transport?.connect();
          },
          () => {
            if (!isCurrentSession()) return;
            this.win.location.hash = '';
          }
        );
      },
      onAuthenticated: (info, _mux) => {
        if (!isCurrentSession()) return;
        this.pendingRawRouteHash = '';
        if (isCap || info.role === 'capability') {
          this.writeCapSessionMarker(this.activeNodeId, true);
        } else if (info.role === 'owner') {
          this.writeCapSessionMarker(this.activeNodeId, false);
        }
        this.modals.closeAuthModal();
        this.pill.setStatus('connected', this.activeNodeId);
        this.pill.setSessionInfo({
          nodeId: this.activeNodeId,
          role: info.role,
          pkHash: info.pkHash,
          version: this.metaCfg.version,
          sameSiteMode: this.metaCfg.sameSiteMode,
          restrictedSandbox: this.restrictedSandbox,
          canResetSandbox: !isCap && this.metaCfg.sandboxMode !== 'fixed',
        });
        this.statsCollector.start(
          () => this.transport?.getPeerConnection() ?? null,
          () => this.transport?.getMux() ?? null,
          (snap) => this.pill.updateStats(snap)
        );
        this.mountManager.replaceCookieSnapshot(info.meta.initialCookies);
        void this.mountManager.mount(info, isCap);
      },
      onDisconnected: (reason, willReconnect) => {
        if (!isCurrentSession()) return;
        this.pill.setStatus(willReconnect ? 'connecting' : 'disconnected', this.activeNodeId);
        if (!willReconnect) {
          this.modals.closeAuthModal();
          const notice = localizeDisconnectReason(reason);
          this.view.setBanner(true, `${notice.title}: ${notice.desc}`, true);
          this.view.renderStageNotice(() => localizeDisconnectReason(reason));
        }
      },
    };
  }

  startRouteConnection(): void {
    const rawHash = this.win.location.hash;
    const parsed = parseRouteHash(rawHash);
    if (!parsed.nodeId) {
      this.showLanding();
      return;
    }

    const cleanedHash = scrubSensitiveHashParams(rawHash);
    if (cleanedHash !== rawHash) {
      try {
        this.win.history.replaceState(null, '', cleanedHash);
      } catch {
        // ignore if restricted
      }
    }

    this.pill.appendLog(
      `[Portal] Connecting to node=${parsed.nodeId} hash=${sanitizeHashForLog(rawHash)}`
    );

    this.teardownSession();
    const sessAbort = new AbortController();
    this.sessionAbort = sessAbort;
    const isCurrentSession = () =>
      this.sessionAbort === sessAbort && !sessAbort.signal.aborted;
    this.activeNodeId = parsed.nodeId;
    this.activePinnedPk = parsed.pinnedPk;
    this.pendingRawRouteHash =
      this.isPortalCrossOriginIsolated() || this.hasCoiQueryParam() ? '' : rawHash;
    this.mountManager.setRoutePathContext(
      parsed.initialPath || '/',
      parsed.hasExplicitPath,
      extractCapPathPrefix(parsed.capToken)
    );
    this.view.landingEl.style.display = 'none';
    this.view.stageEl.style.display = 'block';

    const capErr = this.checkCapabilitiesFn();
    if (capErr) {
      const notice: LocalizedNotice = {
        title: t('stage.capabilityUnsupportedTitle'),
        desc: t('stage.capabilityUnsupportedDesc'),
        techDetail: capErr,
        showRetry: false,
        isError: true,
      };
      this.view.setBanner(true, notice.title, true);
      this.view.renderStageNotice(() => ({
        title: t('stage.capabilityUnsupportedTitle'),
        desc: t('stage.capabilityUnsupportedDesc'),
        techDetail: capErr,
        showRetry: false,
        isError: true,
      }));
      this.pill.setStatus('error', this.activeNodeId);
      this.pill.appendLog(`[Portal] Browser capability check failed: ${capErr}`);
      return;
    }

    this.view.setBanner(true, t('status.connecting'));
    this.view.renderStageNotice(() => localizeStatusNotice('connecting', this.activeNodeId));
    this.pill.setStatus('connecting', this.activeNodeId);

    const isCap = Boolean(parsed.capToken);

    this.transport = this.createPeerSession({
      nodeId: parsed.nodeId,
      portalOrigin: this.win.location.origin,
      sameSiteMode: this.metaCfg.sameSiteMode,
      pinnedPk: parsed.pinnedPk,
      capToken: parsed.capToken,
      icePrefs: this.icePrefs,
      callbacks: this.buildPeerSessionCallbacks(isCurrentSession, isCap),
    });

    void this.transport.connect();
  }

  private addListener(
    target: EventTarget | null | undefined,
    type: string,
    listener: EventListenerOrEventListenerObject
  ): void {
    if (!target) return;
    target.addEventListener(type, listener);
    this.cleanups.push(() => target.removeEventListener(type, listener));
  }

  start(): void {
    if (this.started) return;
    this.started = true;

    this.addListener(this.view.langToggleBtnEl, 'click', () => {
      setLang(getLang() === 'zh' ? 'en' : 'zh');
    });
    this.addListener(this.view.stageRetryBtnEl, 'click', () => {
      if (this.transport) {
        void this.transport.connect();
      } else {
        this.startRouteConnection();
      }
    });
    this.addListener(this.view.stageSettingsBtnEl, 'click', () => {
      this.pill.setExpanded?.(false);
      this.openSettingsDialog();
    });
    this.addListener(this.view.stageHomeBtnEl, 'click', () => {
      this.win.location.hash = '';
    });
    this.addListener(this.view.sameSiteBannerCloseEl, 'click', () => {
      this.view.dismissTier2Banner();
    });

    this.addListener(this.view.landingFormEl, 'submit', (ev) => {
      ev.preventDefault();
      this.view.landingErrEl.style.display = 'none';
      const norm = normalizeNodeId(this.view.nodeInputEl.value);
      if (!norm) {
        this.view.landingErrEl.textContent = t('landing.invalidNode');
        this.view.landingErrEl.style.display = 'block';
        return;
      }
      this.win.location.hash = `#${encodeURIComponent(norm)}`;
    });

    this.addListener(this.win, 'resize', () => this.view.syncTier2BannerOffset());
    this.addListener(this.win, 'hashchange', () => {
      this.startRouteConnection();
    });
    // Explicitly wipe RAM-only SPAKE2+ (w0, w1) and session state on tab unload / bfcache transition,
    // and cleanly re-bootstrap if restored from bfcache!
    this.addListener(this.win, 'pagehide', () => {
      this.teardownSession();
    });
    this.addListener(this.win, 'pageshow', (ev) => {
      if ((ev as PageTransitionEvent).persisted) {
        this.startRouteConnection();
      }
    });

    this.unsubscribeLang = subscribeLang(() => this.refreshStaticText());
    this.refreshStaticText();
    this.view.syncTier2BannerVisibility();

    const ResizeObs =
      (this.win as Window & { ResizeObserver?: typeof ResizeObserver }).ResizeObserver ??
      (typeof ResizeObserver === 'function' ? ResizeObserver : undefined);
    if (typeof ResizeObs === 'function') {
      try {
        this.bannerResizeObserver = new ResizeObs(() => this.view.syncTier2BannerOffset());
        this.bannerResizeObserver.observe(this.view.sameSiteBannerEl);
      } catch {
        this.bannerResizeObserver = null;
      }
    }

    // Boot initial route cleanly.
    this.startRouteConnection();
  }

  destroy(): void {
    this.teardownSession();
    if (this.unsubscribeLang) {
      this.unsubscribeLang();
      this.unsubscribeLang = null;
    }
    if (this.bannerResizeObserver) {
      try {
        this.bannerResizeObserver.disconnect();
      } catch {
        // ignore
      }
      this.bannerResizeObserver = null;
    }
    while (this.cleanups.length > 0) {
      const fn = this.cleanups.pop();
      try {
        fn?.();
      } catch {
        // ignore
      }
    }
    this.started = false;
  }
}
