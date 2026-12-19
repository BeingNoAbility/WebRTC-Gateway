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
  type AuthSuccessInfo,
  type PeerSessionCallbacks,
} from './core/peer_session';
import { syncPortalModalInert } from './core/stage_recovery';
import { StatsCollector, type TunnelStatsSnapshot } from './core/stats_collector';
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
import {
  SandboxMountManager,
  type SandboxBridgeLike,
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

  private readonly landingEl: HTMLElement;
  private readonly landingSubEl: HTMLElement;
  private readonly nodeInputEl: HTMLInputElement;
  private readonly connectBtnEl: HTMLButtonElement;
  private readonly landingErrEl: HTMLElement;
  private readonly landingFormEl: HTMLFormElement;
  private readonly langToggleBtnEl: HTMLButtonElement | null;
  private readonly versionBadgeEl: HTMLElement;
  private readonly statusBannerEl: HTMLElement;
  private readonly sameSiteBannerEl: HTMLElement;
  private readonly sameSiteBannerTextEl: HTMLElement;
  private readonly sameSiteBannerCloseEl: HTMLButtonElement;
  private readonly stageEl: HTMLElement;
  private readonly stageOverlayEl: HTMLElement | null;
  private readonly stageCardEl: HTMLElement | null;
  private readonly stageIndicatorEl: HTMLElement | null;
  private readonly stageTitleEl: HTMLElement | null;
  private readonly stageDescEl: HTMLElement | null;
  private readonly stageDetailsWrapEl: HTMLDetailsElement | null;
  private readonly stageDetailsSummaryEl: HTMLElement | null;
  private readonly stageDetailsTextEl: HTMLElement | null;
  private readonly stageRetryBtnEl: HTMLButtonElement | null;
  private readonly stageSettingsBtnEl: HTMLButtonElement | null;
  private readonly stageHomeBtnEl: HTMLButtonElement | null;
  private readonly modalHostEl: HTMLElement;
  private readonly hudHostEl: HTMLElement;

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
  private downloadBannerFilename = '';
  private coiNoticeActive = false;
  private tier2BannerDismissed = false;
  private lastStageRender: (() => void) | null = null;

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

    if (opts.storage !== undefined) {
      this.storage = opts.storage;
    } else {
      let s: Storage | null = null;
      try {
        s = this.win.sessionStorage ?? null;
      } catch {
        s = null;
      }
      this.storage = s;
    }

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

    this.landingEl = this.doc.getElementById('landingView') as HTMLElement;
    this.landingSubEl = this.doc.getElementById('landingSubtitle') as HTMLElement;
    this.nodeInputEl = this.doc.getElementById('nodeIdInput') as HTMLInputElement;
    this.connectBtnEl = this.doc.getElementById('connectBtn') as HTMLButtonElement;
    this.landingErrEl = this.doc.getElementById('landingError') as HTMLElement;
    this.landingFormEl = this.doc.getElementById('landingForm') as HTMLFormElement;
    this.langToggleBtnEl = this.doc.getElementById('langToggleBtn') as HTMLButtonElement | null;
    this.versionBadgeEl = this.doc.getElementById('versionBadge') as HTMLElement;
    this.statusBannerEl = this.doc.getElementById('statusBanner') as HTMLElement;
    this.sameSiteBannerEl = this.doc.getElementById('sameSiteBanner') as HTMLElement;
    this.sameSiteBannerTextEl = this.doc.getElementById('sameSiteBannerText') as HTMLElement;
    this.sameSiteBannerCloseEl = this.doc.getElementById('sameSiteBannerClose') as HTMLButtonElement;
    this.stageEl = this.doc.getElementById('appStage') as HTMLElement;
    this.stageOverlayEl = this.doc.getElementById('stageOverlay') as HTMLElement | null;
    this.stageCardEl =
      (this.stageOverlayEl?.querySelector?.('.p2p-stage-card') as HTMLElement | null) ?? null;
    this.stageIndicatorEl = this.doc.getElementById('stageIndicator') as HTMLElement | null;
    this.stageTitleEl = this.doc.getElementById('stageTitle') as HTMLElement | null;
    this.stageDescEl = this.doc.getElementById('stageDesc') as HTMLElement | null;
    this.stageDetailsWrapEl = this.doc.getElementById(
      'stageDetailsWrap'
    ) as HTMLDetailsElement | null;
    this.stageDetailsSummaryEl = this.doc.getElementById(
      'stageDetailsSummary'
    ) as HTMLElement | null;
    this.stageDetailsTextEl = this.doc.getElementById('stageDetailsText') as HTMLElement | null;
    this.stageRetryBtnEl = this.doc.getElementById('stageRetryBtn') as HTMLButtonElement | null;
    this.stageSettingsBtnEl = this.doc.getElementById(
      'stageSettingsBtn'
    ) as HTMLButtonElement | null;
    this.stageHomeBtnEl = this.doc.getElementById('stageHomeBtn') as HTMLButtonElement | null;
    this.modalHostEl = this.doc.getElementById('modalHost') as HTMLElement;
    this.hudHostEl = this.doc.getElementById('hudHost') as HTMLElement;

    const createModals =
      opts.createModals ?? ((host, modalOpts) => new PortalModals(host, modalOpts));
    const createPill = opts.createPill ?? ((host, handlers) => new SmartPill(host, handlers));
    const createStats = opts.createStatsCollector ?? (() => new StatsCollector());

    this.modals = createModals(this.modalHostEl, {
      onOpenChange: (isOpen) => {
        syncPortalModalInert(
          this.modalHostEl,
          this.mountManager?.getAppFrame() ?? null,
          isOpen,
          this.doc
        );
      },
    });
    this.statsCollector = createStats();

    this.pill = createPill(this.hudHostEl, {
      onShare: () => {
        if (!this.transport || !this.activeNodeId) return;
        const activeTransport = this.transport;
        this.modals.showShareModal(this.activeNodeId, this.win.location.origin, {
          mint: (mintOpts) => activeTransport.requestCapabilityOp({ action: 'mint', ...mintOpts }),
          list: () => activeTransport.requestCapabilityOp({ action: 'list' }),
          revoke: (jti) => activeTransport.requestCapabilityOp({ action: 'revoke', jti }),
        });
      },
      onSettings: () => {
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
    });

    this.mountManager = new SandboxMountManager({
      win: this.win,
      doc: this.doc,
      stageEl: this.stageEl,
      tabId: this.tabId,
      metaCfg: this.metaCfg,
      createBridge: opts.createBridge,
      computeOrigin: opts.computeOrigin,
      isGecko: opts.isGecko,
      now: opts.now,
      bridgeReadyTimeoutMs: opts.bridgeReadyTimeoutMs,
      callbacks: {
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
          this.downloadBannerFilename = display;
          this.setBanner(true, t('banner.downloadStarted', { name: display }), false, true);
        },
        onClearDownloadBanner: () => {
          if (this.downloadBannerFilename) {
            this.setBanner(false);
          }
        },
        onResetDownloadState: () => {
          this.downloadBannerFilename = '';
        },
        onCoiRequired: (role) => {
          if (role === 'public') {
            this.switchPortalToCoi(this.buildCurrentRouteHash());
            return;
          }
          this.coiNoticeActive = true;
          this.renderCoiBanner();
        },
        onBridgeError: (code, msg, includeCodeInLog) => {
          const notice = localizeBridgeError(code, msg);
          this.setBanner(true, notice.title, true);
          this.renderStageNotice(() => localizeBridgeError(code, msg));
          this.pill.setStatus('error', this.activeNodeId);
          this.pill.appendLog(
            includeCodeInLog ? `[Bridge] Error (${code}): ${msg}` : `[Bridge] Error: ${msg}`
          );
        },
        onSilentReconnectComplete: () => {
          this.setBanner(false);
        },
        onAppMounted: (aFrame) => {
          this.hideStageOverlay();
          this.stageEl.appendChild(aFrame);
          this.stageEl.style.display = 'block';
          this.landingEl.style.display = 'none';
          this.setBanner(false);
        },
        onRevealStageOverlayForDetachedFrame: () => {
          this.revealStageOverlayForDetachedFrame();
        },
        onLog: (line) => this.pill.appendLog(line),
      },
    });
  }

  getMountManager(): SandboxMountManager {
    return this.mountManager;
  }

  getActiveNodeId(): string {
    return this.activeNodeId;
  }

  isCoiNoticeActive(): boolean {
    return this.coiNoticeActive;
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

  private showStageOverlay(notice: LocalizedNotice): void {
    if (!this.stageOverlayEl) return;
    if (this.stageCardEl) {
      this.stageCardEl.classList.toggle('p2p-stage-card-error', Boolean(notice.isError));
    }
    if (this.stageIndicatorEl) {
      this.stageIndicatorEl.className = notice.isError ? 'p2p-stage-icon-error' : 'p2p-spinner';
      this.stageIndicatorEl.textContent = notice.isError ? '!' : '';
    }
    if (this.stageTitleEl) this.stageTitleEl.textContent = notice.title;
    if (this.stageDescEl) this.stageDescEl.textContent = notice.desc;
    if (this.stageDetailsWrapEl && this.stageDetailsSummaryEl && this.stageDetailsTextEl) {
      this.stageDetailsSummaryEl.textContent = t('stage.techDetails');
      if (notice.techDetail) {
        this.stageDetailsTextEl.textContent = notice.techDetail;
        this.stageDetailsWrapEl.style.display = 'block';
      } else {
        this.stageDetailsTextEl.textContent = '';
        this.stageDetailsWrapEl.style.display = 'none';
        this.stageDetailsWrapEl.open = false;
      }
    }
    if (this.stageRetryBtnEl) {
      this.stageRetryBtnEl.textContent = t('stage.retry');
      this.stageRetryBtnEl.style.display = notice.showRetry ? 'inline-flex' : 'none';
    }
    if (this.stageSettingsBtnEl) {
      this.stageSettingsBtnEl.textContent = t('stage.settings');
      this.stageSettingsBtnEl.style.display = notice.showSettings ? 'inline-flex' : 'none';
    }
    if (this.stageHomeBtnEl) {
      this.stageHomeBtnEl.textContent = t('stage.backHome');
      this.stageHomeBtnEl.style.display = 'inline-flex';
    }
    this.stageOverlayEl.style.display = 'flex';
  }

  private hideStageOverlay(): void {
    this.lastStageRender = null;
    if (this.stageOverlayEl) {
      this.stageOverlayEl.style.display = 'none';
    }
  }

  private renderStageNotice(builder: () => LocalizedNotice): void {
    this.lastStageRender = () => {
      if (!this.mountManager.getAppFrame()) {
        this.showStageOverlay(builder());
      }
    };
    if (!this.mountManager.getAppFrame()) {
      this.showStageOverlay(builder());
    }
  }

  private revealStageOverlayForDetachedFrame(): void {
    if (this.mountManager.getAppFrame()) return;
    if (this.lastStageRender) {
      this.lastStageRender();
    } else {
      this.renderStageNotice(() => localizeStatusNotice('connecting', this.activeNodeId));
    }
  }

  private syncTier2BannerOffset(): void {
    const visible = this.restrictedSandbox && !this.tier2BannerDismissed;
    if (!visible) {
      this.doc.documentElement?.style?.removeProperty?.('--tier2-banner-height');
      return;
    }
    const h = Math.ceil(this.sameSiteBannerEl.getBoundingClientRect?.().height || 0);
    if (h > 0) {
      this.doc.documentElement?.style?.setProperty?.('--tier2-banner-height', `${h}px`);
    }
  }

  private syncTier2BannerVisibility(): void {
    const visible = this.restrictedSandbox && !this.tier2BannerDismissed;
    this.sameSiteBannerEl.style.display = visible ? 'flex' : 'none';
    if (this.restrictedSandbox) {
      this.sameSiteBannerEl.setAttribute('data-sandbox-tier', 'tier2');
    }
    this.doc.body?.classList?.toggle?.('p2p-has-tier2-banner', visible);
    this.syncTier2BannerOffset();
  }

  private renderCoiBanner(): void {
    this.downloadBannerFilename = '';
    const allowSwitch = canSwitchToCoiFromBanner(
      this.mountManager.getActiveAuthInfo()?.role,
      this.mountManager.isActiveCap()
    );
    this.statusBannerEl.className = 'p2p-status-banner p2p-status-coi';
    this.statusBannerEl.replaceChildren();
    const msgSpan = this.doc.createElement('span');
    msgSpan.className = 'p2p-banner-msg';
    msgSpan.textContent = t(allowSwitch ? 'banner.coiRequired' : 'banner.coiRequiredCap');
    const closeBtn = this.doc.createElement('button');
    closeBtn.type = 'button';
    closeBtn.className = 'p2p-coi-dismiss';
    closeBtn.textContent = '×';
    closeBtn.title = t('banner.dismiss');
    closeBtn.setAttribute('aria-label', t('banner.dismiss'));
    closeBtn.addEventListener('click', () => {
      this.coiNoticeActive = false;
      this.setBanner(false);
    });
    if (allowSwitch) {
      const switchBtn = this.doc.createElement('button');
      switchBtn.id = 'coiSwitchBtn';
      switchBtn.type = 'button';
      switchBtn.className = 'p2p-btn p2p-btn-sm p2p-btn-primary';
      switchBtn.textContent = t('banner.coiSwitchBtn');
      switchBtn.addEventListener('click', () => {
        this.switchPortalToCoi(this.buildCurrentRouteHash());
      });
      this.statusBannerEl.append(msgSpan, switchBtn, closeBtn);
    } else {
      this.statusBannerEl.append(msgSpan, closeBtn);
    }
    this.statusBannerEl.style.display = 'inline-flex';
  }

  private setBanner(
    visible: boolean,
    text = '',
    isError = false,
    isDownloadNotice = false
  ): void {
    this.coiNoticeActive = false;
    if (!visible || isError || !isDownloadNotice) {
      this.downloadBannerFilename = '';
    }
    this.statusBannerEl.style.display = visible ? 'block' : 'none';
    this.statusBannerEl.textContent = text;
    this.statusBannerEl.className = isError
      ? 'p2p-status-banner p2p-status-error'
      : 'p2p-status-banner';
  }

  refreshStaticText(): void {
    this.landingSubEl.textContent = t('landing.subtitle');
    this.nodeInputEl.placeholder = t('landing.nodePlaceholder');
    this.nodeInputEl.setAttribute('aria-label', t('landing.nodeAria'));
    this.connectBtnEl.textContent = t('landing.connect');
    if (this.langToggleBtnEl) {
      this.langToggleBtnEl.textContent = t('landing.langToggle');
    }
    this.sameSiteBannerTextEl.textContent = this.metaCfg.sameSiteMode
      ? t('banner.sameSite')
      : t('banner.fixedSandbox');
    this.sameSiteBannerCloseEl.title = t('banner.dismiss');
    this.sameSiteBannerCloseEl.setAttribute('aria-label', t('banner.dismiss'));
    this.versionBadgeEl.textContent = this.metaCfg.version;
    if (this.coiNoticeActive) {
      this.renderCoiBanner();
    } else if (this.downloadBannerFilename) {
      this.setBanner(
        true,
        t('banner.downloadStarted', { name: this.downloadBannerFilename }),
        false,
        true
      );
    }
    if (this.lastStageRender && !this.mountManager.getAppFrame()) {
      this.lastStageRender();
    }
    this.pill.refreshLabels();
    this.syncTier2BannerOffset();
  }

  private showLanding(): void {
    this.teardownSession();
    this.hideStageOverlay();
    this.landingEl.style.display = 'flex';
    this.stageEl.style.display = 'none';
    this.setBanner(false);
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
    this.downloadBannerFilename = '';
    this.coiNoticeActive = false;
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
    this.mountManager.setCurrentAppPath(parsed.initialPath || '/');
    this.landingEl.style.display = 'none';
    this.stageEl.style.display = 'block';

    const capErr = this.checkCapabilitiesFn();
    if (capErr) {
      const notice: LocalizedNotice = {
        title: t('stage.capabilityUnsupportedTitle'),
        desc: t('stage.capabilityUnsupportedDesc'),
        techDetail: capErr,
        showRetry: false,
        isError: true,
      };
      this.setBanner(true, notice.title, true);
      this.renderStageNotice(() => ({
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

    this.setBanner(true, t('status.connecting'));
    this.renderStageNotice(() => localizeStatusNotice('connecting', this.activeNodeId));
    this.pill.setStatus('connecting', this.activeNodeId);

    const isCap = Boolean(parsed.capToken);

    this.transport = this.createPeerSession({
      nodeId: parsed.nodeId,
      portalOrigin: this.win.location.origin,
      sameSiteMode: this.metaCfg.sameSiteMode,
      pinnedPk: parsed.pinnedPk,
      capToken: parsed.capToken,
      icePrefs: this.icePrefs,
      callbacks: {
        onStatus: (status, detail) => {
          if (!isCurrentSession()) return;
          this.pill.setStatus(status, this.activeNodeId);
          if (status === 'error') {
            this.modals.closeAuthModal();
            const notice = localizeStatusNotice('error', this.activeNodeId, detail);
            this.setBanner(true, notice.desc || notice.title, true);
            this.renderStageNotice(() => localizeStatusNotice('error', this.activeNodeId, detail));
          } else if (status !== 'connected') {
            if (status === 'disconnected' || status === 'waiting') {
              this.modals.closeAuthModal();
            }
            this.setBanner(true, t(`status.${status}`));
            this.renderStageNotice(() => localizeStatusNotice(status, this.activeNodeId, detail));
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
          this.renderStageNotice(() => localizeStatusNotice('auth_required', nodeId));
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
            this.setBanner(true, localized.summary, true);
            this.renderStageNotice(() => {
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
          this.setBanner(true, t('tofu.title'), true);
          this.renderStageNotice(() => ({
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
            this.setBanner(true, `${notice.title}: ${notice.desc}`, true);
            this.renderStageNotice(() => localizeDisconnectReason(reason));
          }
        },
      },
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

    this.addListener(this.langToggleBtnEl, 'click', () => {
      setLang(getLang() === 'zh' ? 'en' : 'zh');
    });
    this.addListener(this.stageRetryBtnEl, 'click', () => {
      if (this.transport) {
        void this.transport.connect();
      } else {
        this.startRouteConnection();
      }
    });
    this.addListener(this.stageSettingsBtnEl, 'click', () => {
      this.openSettingsDialog();
    });
    this.addListener(this.stageHomeBtnEl, 'click', () => {
      this.win.location.hash = '';
    });
    this.addListener(this.sameSiteBannerCloseEl, 'click', () => {
      this.tier2BannerDismissed = true;
      this.syncTier2BannerVisibility();
    });

    this.addListener(this.landingFormEl, 'submit', (ev) => {
      ev.preventDefault();
      this.landingErrEl.style.display = 'none';
      const norm = normalizeNodeId(this.nodeInputEl.value);
      if (!norm) {
        this.landingErrEl.textContent = t('landing.invalidNode');
        this.landingErrEl.style.display = 'block';
        return;
      }
      this.win.location.hash = `#${encodeURIComponent(norm)}`;
    });

    this.addListener(this.win, 'resize', () => this.syncTier2BannerOffset());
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
    this.syncTier2BannerVisibility();

    const ResizeObs =
      (this.win as Window & { ResizeObserver?: typeof ResizeObserver }).ResizeObserver ??
      (typeof ResizeObserver === 'function' ? ResizeObserver : undefined);
    if (typeof ResizeObs === 'function') {
      try {
        this.bannerResizeObserver = new ResizeObs(() => this.syncTier2BannerOffset());
        this.bannerResizeObserver.observe(this.sameSiteBannerEl);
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
