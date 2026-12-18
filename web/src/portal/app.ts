/**
 * Portal Application Entrypoint (/__p2p_gw__/portal.js)
 * - Explicit AbortController-scoped session lifecycle + bfcache pageshow recovery.
 * - 128-bit CSPRNG `tabId` and one-time 128-bit `enterNonce` bound to exact `(tabId, nextPath)`.
 * - Prominent Tier 2 restricted-isolation warning banner for both same-site wildcard AND
 *   fixed single-host sandbox deployments (Tier 1 strictly reserved for cross-site wildcard).
 * - Continuously merges server & client `CookieDelta` updates so SW sleep/wake never rolls
 *   back cookies, while Reset Sandbox starts cleanly without re-injecting stale cookies.
 */

import { CookieMirrorStore } from '../shared/cookie_mirror';
import { randomHex } from '../shared/crypto';
import { resetTofuKey } from '../shared/identity';
import { isRecord, type BackendMeta, type CookieDelta } from '../shared/ipc';
import {
  computeSandboxOrigin,
  isRestrictedSandbox,
  normalizeNodeId,
  resetNodeSandboxSalt,
} from '../shared/sandbox_origin';
import { TunnelBridge } from './core/bridge';
import {
  canSwitchToCoiFromBanner,
  icePrefsEqual,
  loadIcePreferences,
  parseRouteHash,
  readPortalMetaConfig,
  resolveInitialAppPath,
  sanitizeHashForLog,
  scrubSensitiveHashParams,
  type IcePreferences,
} from './core/config';
import { PeerSession, type AuthSuccessInfo } from './core/peer_session';
import {
  maybeDelegateInitialAppFrameFocus,
  mergeUncontrolledRecoveryPath,
  runEvictedSwRecovery,
  syncAppFrameInert,
  syncPortalModalInert,
} from './core/stage_recovery';
import { StatsCollector } from './core/stats_collector';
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
import { PortalModals } from './ui/modals';
import { SmartPill } from './ui/smart_pill';

class BridgeInitError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'BridgeInitError';
    this.code = code;
  }
}

const APP_IFRAME_SANDBOX =
  'allow-scripts allow-same-origin allow-forms allow-modals allow-downloads allow-popups allow-popups-to-escape-sandbox allow-pointer-lock';
const APP_IFRAME_ALLOW = 'clipboard-write; fullscreen; cross-origin-isolated';
const BRIDGE_IFRAME_SANDBOX = 'allow-scripts allow-same-origin';

const metaCfg = readPortalMetaConfig();
const restrictedSandbox = isRestrictedSandbox(metaCfg);
let icePrefs: IcePreferences = loadIcePreferences();

const landingEl = document.getElementById('landingView') as HTMLElement;
const landingSubEl = document.getElementById('landingSubtitle') as HTMLElement;
const nodeInputEl = document.getElementById('nodeIdInput') as HTMLInputElement;
const connectBtnEl = document.getElementById('connectBtn') as HTMLButtonElement;
const landingErrEl = document.getElementById('landingError') as HTMLElement;
const landingFormEl = document.getElementById('landingForm') as HTMLFormElement;
const langToggleBtnEl = document.getElementById('langToggleBtn') as HTMLButtonElement | null;
const versionBadgeEl = document.getElementById('versionBadge') as HTMLElement;
const statusBannerEl = document.getElementById('statusBanner') as HTMLElement;
const sameSiteBannerEl = document.getElementById('sameSiteBanner') as HTMLElement;
const sameSiteBannerTextEl = document.getElementById('sameSiteBannerText') as HTMLElement;
const sameSiteBannerCloseEl = document.getElementById('sameSiteBannerClose') as HTMLButtonElement;
const stageEl = document.getElementById('appStage') as HTMLElement;
const stageOverlayEl = document.getElementById('stageOverlay') as HTMLElement | null;
const stageCardEl = stageOverlayEl?.querySelector('.p2p-stage-card') as HTMLElement | null;
const stageIndicatorEl = document.getElementById('stageIndicator') as HTMLElement | null;
const stageTitleEl = document.getElementById('stageTitle') as HTMLElement | null;
const stageDescEl = document.getElementById('stageDesc') as HTMLElement | null;
const stageDetailsWrapEl = document.getElementById('stageDetailsWrap') as HTMLDetailsElement | null;
const stageDetailsSummaryEl = document.getElementById('stageDetailsSummary') as HTMLElement | null;
const stageDetailsTextEl = document.getElementById('stageDetailsText') as HTMLElement | null;
const stageRetryBtnEl = document.getElementById('stageRetryBtn') as HTMLButtonElement | null;
const stageSettingsBtnEl = document.getElementById('stageSettingsBtn') as HTMLButtonElement | null;
const stageHomeBtnEl = document.getElementById('stageHomeBtn') as HTMLButtonElement | null;
const modalHostEl = document.getElementById('modalHost') as HTMLElement;
const hudHostEl = document.getElementById('hudHost') as HTMLElement;

// 128-bit CSPRNG tabId (unguessable across tabs/origins).
const tabId = `tab_${randomHex(16)}`;

const modals = new PortalModals(modalHostEl, {
  onOpenChange: (isOpen) => {
    syncPortalModalInert(modalHostEl, appFrame, isOpen, document);
  },
});
const statsCollector = new StatsCollector();
let sessionAbort: AbortController | null = null;
let mountAbort: AbortController | null = null;
let transport: PeerSession | null = null;
let activeBridge: TunnelBridge | null = null;
let bridgeFrame: HTMLIFrameElement | null = null;
let appFrame: HTMLIFrameElement | null = null;
let activeSandboxOrigin = '';
let tabCapSandboxOrigin = '';
let activeMeta: BackendMeta | null = null;
let activeAuthInfo: AuthSuccessInfo | null = null;
let activeIsCap = false;
let activeNodeId = '';
let activePinnedPk = '';
let pendingRawRouteHash = '';
let currentAppPath = '/';
let mountGeneration = 0;
let recoveringSw = false;
let recoveringUncontrolledNav = false;
let uncontrolledNavRecoveryTimestamps: number[] = [];
let skipInitialEnterMetaLoad = false;
let appFrameLoadSeen = false;
let appFrameCommitted = false;
let rootDownloadSeen = false;
let downloadBannerFilename = '';
let coiNoticeActive = false;
let lastStageRender: (() => void) | null = null;

const UNCONTROLLED_NAV_RECOVERY_WINDOW_MS = 10_000;
const MAX_UNCONTROLLED_NAV_RECOVERIES = 2;
const CAP_SESSION_MARKER_PREFIX = 'p2p_gw_was_cap:';

function capMarkerKey(nodeId: string): string {
  return `${CAP_SESSION_MARKER_PREFIX}${nodeId}`;
}

function readCapSessionMarker(nodeId: string): boolean {
  if (!nodeId) return false;
  try {
    return typeof sessionStorage !== 'undefined' && sessionStorage.getItem(capMarkerKey(nodeId)) === '1';
  } catch {
    return false;
  }
}

function writeCapSessionMarker(nodeId: string, active: boolean): void {
  if (!nodeId) return;
  try {
    if (typeof sessionStorage === 'undefined') return;
    if (active) {
      sessionStorage.setItem(capMarkerKey(nodeId), '1');
    } else {
      sessionStorage.removeItem(capMarkerKey(nodeId));
    }
  } catch {
    // ignore restricted storage contexts
  }
}

function isGeckoPortal(): boolean {
  const ua = typeof navigator !== 'undefined' && typeof navigator.userAgent === 'string' ? navigator.userAgent : '';
  return /\bGecko\/\d/i.test(ua) && !/\b(?:Chrome|Chromium|Edg|Safari|AppleWebKit)\b/i.test(ua);
}

function openSettingsDialog(): void {
  modals.showSettingsModal(icePrefs, (next) => {
    const changed = !icePrefsEqual(icePrefs, next);
    icePrefs = next;
    // Do NOT tear down and reconnect the active tunnel when only the UI language changed!
    if (changed && transport) {
      transport.updateIcePreferences(next);
      void transport.connect();
    }
  });
}

function showStageOverlay(notice: LocalizedNotice): void {
  if (!stageOverlayEl) return;
  if (stageCardEl) {
    stageCardEl.classList.toggle('p2p-stage-card-error', Boolean(notice.isError));
  }
  if (stageIndicatorEl) {
    stageIndicatorEl.className = notice.isError ? 'p2p-stage-icon-error' : 'p2p-spinner';
    stageIndicatorEl.textContent = notice.isError ? '!' : '';
  }
  if (stageTitleEl) stageTitleEl.textContent = notice.title;
  if (stageDescEl) stageDescEl.textContent = notice.desc;
  if (stageDetailsWrapEl && stageDetailsSummaryEl && stageDetailsTextEl) {
    stageDetailsSummaryEl.textContent = t('stage.techDetails');
    if (notice.techDetail) {
      stageDetailsTextEl.textContent = notice.techDetail;
      stageDetailsWrapEl.style.display = 'block';
    } else {
      stageDetailsTextEl.textContent = '';
      stageDetailsWrapEl.style.display = 'none';
      stageDetailsWrapEl.open = false;
    }
  }
  if (stageRetryBtnEl) {
    stageRetryBtnEl.textContent = t('stage.retry');
    stageRetryBtnEl.style.display = notice.showRetry ? 'inline-flex' : 'none';
  }
  if (stageSettingsBtnEl) {
    stageSettingsBtnEl.textContent = t('stage.settings');
    stageSettingsBtnEl.style.display = notice.showSettings ? 'inline-flex' : 'none';
  }
  if (stageHomeBtnEl) {
    stageHomeBtnEl.textContent = t('stage.backHome');
    stageHomeBtnEl.style.display = 'inline-flex';
  }
  stageOverlayEl.style.display = 'flex';
}

function hideStageOverlay(): void {
  lastStageRender = null;
  if (stageOverlayEl) {
    stageOverlayEl.style.display = 'none';
  }
}

function renderStageNotice(builder: () => LocalizedNotice): void {
  lastStageRender = () => {
    if (!appFrame) {
      showStageOverlay(builder());
    }
  };
  if (!appFrame) {
    showStageOverlay(builder());
  }
}

function checkBrowserCapabilities(): string | null {
  if (typeof window !== 'undefined' && window.isSecureContext === false) {
    return 'window.isSecureContext === false (HTTPS or localhost required)';
  }
  if (typeof crypto === 'undefined' || !crypto.subtle) {
    return 'WebCrypto crypto.subtle unavailable (HTTPS required)';
  }
  if (typeof RTCPeerConnection !== 'function') {
    return 'WebRTC RTCPeerConnection unavailable in this browser';
  }
  return null;
}

function isPortalCrossOriginIsolated(): boolean {
  return Boolean((globalThis as { crossOriginIsolated?: boolean }).crossOriginIsolated);
}

function hasCoiQueryParam(): boolean {
  try {
    return new URLSearchParams(location.search).get('coi') === '1';
  } catch {
    return false;
  }
}

function buildCurrentRouteHash(): string {
  if (!activeNodeId) return location.hash;
  const params = new URLSearchParams();
  if (activePinnedPk) params.set('pk', activePinnedPk);
  if (currentAppPath && currentAppPath !== '/') params.set('path', currentAppPath);
  const qs = params.toString();
  return `#${encodeURIComponent(activeNodeId)}${qs ? `?${qs}` : ''}`;
}

function switchPortalToCoi(targetHash: string): boolean {
  if (isPortalCrossOriginIsolated() || hasCoiQueryParam()) {
    return false;
  }
  const safeHash = targetHash.startsWith('#') ? targetHash : location.hash;
  const url = new URL(location.href);
  url.searchParams.set('coi', '1');
  url.hash = safeHash;
  pill.appendLog('[Portal] Switching to Cross-Origin Isolated mode (?coi=1)');
  teardownSession();
  location.replace(url.toString());
  return true;
}

// Portal-side live cookie mirror snapshot so SW sleep/wake never rolls back cookies.
const liveCookieSnapshot = new CookieMirrorStore();

function mergeCookieDeltas(deltas: CookieDelta[] | undefined): void {
  if (!deltas || deltas.length === 0) return;
  liveCookieSnapshot.applyDeltas(deltas);
  if (activeMeta) {
    activeMeta = {
      ...activeMeta,
      initialCookies: liveCookieSnapshot.snapshot(),
    };
  }
}

function replaceCookieSnapshot(initialCookies: CookieDelta[] | undefined): void {
  liveCookieSnapshot.replaceSnapshot(initialCookies ?? []);
  if (activeMeta) {
    activeMeta = {
      ...activeMeta,
      initialCookies: liveCookieSnapshot.snapshot(),
    };
  }
}

function exportLiveCookieSnapshot(): CookieDelta[] {
  return liveCookieSnapshot.snapshot();
}

const pill = new SmartPill(hudHostEl, {
  onShare: () => {
    if (!transport || !activeNodeId) return;
    modals.showShareModal(activeNodeId, location.origin, {
      mint: (opts) => transport!.requestCapabilityOp({ action: 'mint', ...opts }),
      list: () => transport!.requestCapabilityOp({ action: 'list' }),
      revoke: (jti) => transport!.requestCapabilityOp({ action: 'revoke', jti }),
    });
  },
  onSettings: () => {
    openSettingsDialog();
  },
  onReconnect: () => {
    if (transport) {
      void transport.connect();
    }
  },
  onResetSandbox: () => {
    if (!activeNodeId || !activeAuthInfo || activeIsCap || metaCfg.sandboxMode === 'fixed') return;
    abortPendingMount();
    resetNodeSandboxSalt(activeNodeId);
    activeSandboxOrigin = '';
    liveCookieSnapshot.clear();
    if (appFrame) {
      appFrame.remove();
      appFrame = null;
    }
    if (bridgeFrame) {
      bridgeFrame.remove();
      bridgeFrame = null;
    }
    if (activeBridge) {
      activeBridge.detachWindowListener();
      activeBridge.destroy();
      activeBridge = null;
    }
    pill.appendLog(`[Portal] Rotated 128-bit sandbox salt for node=${activeNodeId}; reconnecting with fresh CookieJar`);
    if (transport) {
      void transport.resetCookieSessionAndReconnect();
    } else {
      void mountSandboxAndApp(activeAuthInfo, false);
    }
  },
});

let tier2BannerDismissed = false;

function syncTier2BannerOffset(): void {
  const visible = restrictedSandbox && !tier2BannerDismissed;
  if (!visible) {
    document.documentElement.style.removeProperty('--tier2-banner-height');
    return;
  }
  const h = Math.ceil(sameSiteBannerEl.getBoundingClientRect?.().height || 0);
  if (h > 0) {
    document.documentElement.style.setProperty('--tier2-banner-height', `${h}px`);
  }
}

function syncTier2BannerVisibility(): void {
  const visible = restrictedSandbox && !tier2BannerDismissed;
  sameSiteBannerEl.style.display = visible ? 'flex' : 'none';
  if (restrictedSandbox) {
    sameSiteBannerEl.setAttribute('data-sandbox-tier', 'tier2');
  }
  document.body.classList.toggle('p2p-has-tier2-banner', visible);
  syncTier2BannerOffset();
}

function refreshStaticText(): void {
  landingSubEl.textContent = t('landing.subtitle');
  nodeInputEl.placeholder = t('landing.nodePlaceholder');
  nodeInputEl.setAttribute('aria-label', t('landing.nodeAria'));
  connectBtnEl.textContent = t('landing.connect');
  if (langToggleBtnEl) {
    langToggleBtnEl.textContent = t('landing.langToggle');
  }
  sameSiteBannerTextEl.textContent = metaCfg.sameSiteMode
    ? t('banner.sameSite')
    : t('banner.fixedSandbox');
  sameSiteBannerCloseEl.title = t('banner.dismiss');
  sameSiteBannerCloseEl.setAttribute('aria-label', t('banner.dismiss'));
  versionBadgeEl.textContent = metaCfg.version;
  if (coiNoticeActive) {
    renderCoiBanner();
  } else if (downloadBannerFilename) {
    setBanner(true, t('banner.downloadStarted', { name: downloadBannerFilename }), false, true);
  }
  if (lastStageRender && !appFrame) {
    lastStageRender();
  }
  pill.refreshLabels();
  syncTier2BannerOffset();
}

langToggleBtnEl?.addEventListener('click', () => {
  setLang(getLang() === 'zh' ? 'en' : 'zh');
});
stageRetryBtnEl?.addEventListener('click', () => {
  if (transport) {
    void transport.connect();
  } else {
    startRouteConnection();
  }
});
stageSettingsBtnEl?.addEventListener('click', () => {
  openSettingsDialog();
});
stageHomeBtnEl?.addEventListener('click', () => {
  location.hash = '';
});

sameSiteBannerCloseEl.addEventListener('click', () => {
  tier2BannerDismissed = true;
  syncTier2BannerVisibility();
});

subscribeLang(() => refreshStaticText());
refreshStaticText();
syncTier2BannerVisibility();
window.addEventListener('resize', () => syncTier2BannerOffset());
if (typeof ResizeObserver === 'function') {
  try {
    const bannerRo = new ResizeObserver(() => syncTier2BannerOffset());
    bannerRo.observe(sameSiteBannerEl);
  } catch {
    // ignore
  }
}

function renderCoiBanner(): void {
  downloadBannerFilename = '';
  const allowSwitch = canSwitchToCoiFromBanner(activeAuthInfo?.role, activeIsCap);
  statusBannerEl.className = 'p2p-status-banner p2p-status-coi';
  statusBannerEl.replaceChildren();
  const msgSpan = document.createElement('span');
  msgSpan.className = 'p2p-banner-msg';
  msgSpan.textContent = t(allowSwitch ? 'banner.coiRequired' : 'banner.coiRequiredCap');
  const closeBtn = document.createElement('button');
  closeBtn.type = 'button';
  closeBtn.className = 'p2p-coi-dismiss';
  closeBtn.textContent = '×';
  closeBtn.title = t('banner.dismiss');
  closeBtn.setAttribute('aria-label', t('banner.dismiss'));
  closeBtn.addEventListener('click', () => {
    coiNoticeActive = false;
    setBanner(false);
  });
  if (allowSwitch) {
    const switchBtn = document.createElement('button');
    switchBtn.id = 'coiSwitchBtn';
    switchBtn.type = 'button';
    switchBtn.className = 'p2p-btn p2p-btn-sm p2p-btn-primary';
    switchBtn.textContent = t('banner.coiSwitchBtn');
    switchBtn.addEventListener('click', () => {
      switchPortalToCoi(buildCurrentRouteHash());
    });
    statusBannerEl.append(msgSpan, switchBtn, closeBtn);
  } else {
    statusBannerEl.append(msgSpan, closeBtn);
  }
  statusBannerEl.style.display = 'inline-flex';
}

function setBanner(visible: boolean, text = '', isError = false, isDownloadNotice = false): void {
  coiNoticeActive = false;
  if (!visible || isError || !isDownloadNotice) {
    downloadBannerFilename = '';
  }
  statusBannerEl.style.display = visible ? 'block' : 'none';
  statusBannerEl.textContent = text;
  statusBannerEl.className = isError ? 'p2p-status-banner p2p-status-error' : 'p2p-status-banner';
}

function showLanding(): void {
  teardownSession();
  hideStageOverlay();
  landingEl.style.display = 'flex';
  stageEl.style.display = 'none';
  setBanner(false);
  if (pill.getViewMode() === 'hidden') {
    pill.setViewMode('pill');
  }
  pill.setStatus('idle', '');
}

function abortPendingMount(): void {
  mountGeneration++;
  if (mountAbort) {
    mountAbort.abort();
    mountAbort = null;
  }
}

function teardownSession(): void {
  abortPendingMount();
  if (sessionAbort) {
    sessionAbort.abort();
    sessionAbort = null;
  }
  statsCollector.stop();
  modals.close();
  document.title = t('app.title');
  if (transport) {
    transport.destroy();
    transport = null;
  }
  if (activeBridge) {
    activeBridge.detachWindowListener();
    activeBridge.destroy();
    activeBridge = null;
  }
  if (appFrame) {
    appFrame.remove();
    appFrame = null;
  }
  if (bridgeFrame) {
    bridgeFrame.remove();
    bridgeFrame = null;
  }
  activeSandboxOrigin = '';
  tabCapSandboxOrigin = '';
  activeMeta = null;
  activeAuthInfo = null;
  activeIsCap = false;
  activeNodeId = '';
  activePinnedPk = '';
  pendingRawRouteHash = '';
  liveCookieSnapshot.clear();
  recoveringSw = false;
  recoveringUncontrolledNav = false;
  uncontrolledNavRecoveryTimestamps = [];
  skipInitialEnterMetaLoad = false;
  appFrameLoadSeen = false;
  appFrameCommitted = false;
  rootDownloadSeen = false;
  downloadBannerFilename = '';
  coiNoticeActive = false;
}

async function attachEphemeralBridge(
  sandboxOrigin: string,
  meta: BackendMeta,
  myMountGen: number,
  signal: AbortSignal
): Promise<void> {
  if (!activeBridge) throw new Error('TunnelBridge not initialized');
  if (appFrame) {
    appFrame.remove();
    appFrame = null;
    activeBridge.setAppFrame(null);
  }
  if (bridgeFrame) {
    bridgeFrame.remove();
    bridgeFrame = null;
  }

  const bFrame = document.createElement('iframe');
  bFrame.className = 'p2p-hidden-bridge';
  bFrame.setAttribute('aria-hidden', 'true');
  bFrame.setAttribute('sandbox', BRIDGE_IFRAME_SANDBOX);
  bFrame.setAttribute('allow', '');
  const coiParam = isPortalCrossOriginIsolated() ? '&coi=1' : '';
  bFrame.src = `${sandboxOrigin}/__p2p_gw__/bridge.html?tab=${encodeURIComponent(tabId)}${coiParam}`;
  bridgeFrame = bFrame;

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
      if (!bFrame.contentWindow || ev.origin !== sandboxOrigin || ev.source !== bFrame.contentWindow) return;
      const data = ev.data;
      if (!isRecord(data) || data.tabId !== tabId) return;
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
      reject(new BridgeInitError('SW_TIMEOUT', 'Timed out waiting for sandbox Service Worker bridge to initialize'));
    }, 15_000);
    const cleanup = () => {
      clearTimeout(timer);
      window.removeEventListener('message', onMessage);
      signal.removeEventListener('abort', onAbort);
    };
    window.addEventListener('message', onMessage);
    signal.addEventListener('abort', onAbort, { once: true });

    bFrame.addEventListener(
      'load',
      () => {
        if (signal.aborted || myMountGen !== mountGeneration || bridgeFrame !== bFrame || !bFrame.contentWindow || !activeBridge) {
          return;
        }
        const ch = new MessageChannel();
        activeBridge.attachBridgePort(ch.port1);
        const freshMeta: BackendMeta = {
          ...meta,
          initialCookies: exportLiveCookieSnapshot(),
        };
        bFrame.contentWindow.postMessage(
          {
            type: 'P2P_PORTAL_INIT',
            tabId,
            meta: freshMeta,
          },
          sandboxOrigin,
          [ch.port2]
        );
      },
      { once: true }
    );
  });

  stageEl.appendChild(bFrame);
  try {
    await readyPromise;
  } finally {
    bFrame.remove();
    if (bridgeFrame === bFrame) {
      bridgeFrame = null;
    }
  }
}

function revealStageOverlayForDetachedFrame(): void {
  if (appFrame) return;
  if (lastStageRender) {
    lastStageRender();
  } else {
    renderStageNotice(() => localizeStatusNotice('connecting', activeNodeId));
  }
}

async function recoverEvictedSw(recoveryPath?: string): Promise<void> {
  if (recoveringSw || !activeBridge || !activeAuthInfo || !activeSandboxOrigin || !activeMeta) return;
  recoveringSw = true;
  try {
    const bridge = activeBridge;
    await runEvictedSwRecovery(
      {
        pingSw: (timeoutMs) => bridge.pingSw(timeoutMs),
        isActive: () =>
          Boolean(activeAuthInfo && activeBridge === bridge && sessionAbort && !sessionAbort.signal.aborted),
        setRecoveryPath: (p) => {
          currentAppPath = p;
        },
        log: (line) => pill.appendLog(line),
        detachAppFrame: () => {
          if (appFrame) {
            appFrame.remove();
            appFrame = null;
            bridge.setAppFrame(null);
          }
        },
        hasMux: () => Boolean(transport?.getMux()),
        hasAppFrame: () => Boolean(appFrame),
        restoreStageOverlay: () => {
          revealStageOverlayForDetachedFrame();
        },
        mountSandboxAndApp: async () => {
          if (!activeAuthInfo) return;
          await mountSandboxAndApp(activeAuthInfo, activeIsCap);
        },
      },
      recoveryPath
    );
  } finally {
    recoveringSw = false;
  }
}

async function maybeRecoverUncontrolledRootNav(targetFrame: HTMLIFrameElement): Promise<void> {
  if (
    recoveringUncontrolledNav ||
    recoveringSw ||
    !activeBridge ||
    !activeSandboxOrigin ||
    appFrame !== targetFrame
  ) {
    return;
  }
  const bridge = activeBridge;
  const sandboxOrigin = activeSandboxOrigin;
  const res = await bridge.checkUncontrolledRootNav(1_500);
  if (!res.uncontrolled) return;
  if (
    recoveringUncontrolledNav ||
    recoveringSw ||
    appFrame !== targetFrame ||
    activeBridge !== bridge ||
    activeSandboxOrigin !== sandboxOrigin ||
    !sessionAbort ||
    sessionAbort.signal.aborted
  ) {
    return;
  }
  const now = Date.now();
  uncontrolledNavRecoveryTimestamps = uncontrolledNavRecoveryTimestamps.filter(
    (ts) => now - ts < UNCONTROLLED_NAV_RECOVERY_WINDOW_MS
  );
  if (uncontrolledNavRecoveryTimestamps.length >= MAX_UNCONTROLLED_NAV_RECOVERIES) {
    pill.appendLog('[Bridge] Uncontrolled reload recovery loop guard tripped — skipping re-entry');
    return;
  }
  uncontrolledNavRecoveryTimestamps.push(now);
  recoveringUncontrolledNav = true;
  try {
    const mergedPath = mergeUncontrolledRecoveryPath(res.recoveryPath, currentAppPath);
    const safePath = resolveInitialAppPath(mergedPath, activeMeta?.targetSubpath);
    currentAppPath = safePath;
    const enterNonce = randomHex(16);
    await bridge.registerEnterNonce(enterNonce, safePath);
    if (
      appFrame !== targetFrame ||
      activeBridge !== bridge ||
      activeSandboxOrigin !== sandboxOrigin ||
      !sessionAbort ||
      sessionAbort.signal.aborted
    ) {
      return;
    }
    pill.appendLog(`[Bridge] Detected SW-bypassing hard reload — re-entering controller at ${safePath}`);
    skipInitialEnterMetaLoad = isGeckoPortal();
    appFrameLoadSeen = false;
    appFrameCommitted = false;
    rootDownloadSeen = false;
    downloadBannerFilename = '';
    targetFrame.src =
      `${sandboxOrigin}/__p2p_gw__/enter` +
      `?tab=${encodeURIComponent(tabId)}` +
      `&nonce=${encodeURIComponent(enterNonce)}` +
      `&next=${encodeURIComponent(safePath)}`;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    pill.appendLog(`[Bridge] Uncontrolled reload recovery failed: ${msg}`);
  } finally {
    recoveringUncontrolledNav = false;
  }
}

async function mountSandboxAndApp(
  info: AuthSuccessInfo,
  isCap: boolean
): Promise<void> {
  abortPendingMount();
  const myMountGen = mountGeneration;
  const activeTransport = transport;
  const sessSignal = sessionAbort?.signal;
  if (!activeTransport || !sessSignal || sessSignal.aborted) return;
  const mux = activeTransport.getMux();
  if (!mux) {
    revealStageOverlayForDetachedFrame();
    return;
  }

  const myMountAbort = new AbortController();
  mountAbort = myMountAbort;
  const onSessAbort = () => myMountAbort.abort();
  sessSignal.addEventListener('abort', onSessAbort, { once: true });
  const signal = myMountAbort.signal;

  try {
    activeAuthInfo = info;
    activeIsCap = isCap;

    const targetOrigin = info.meta.backendOrigin || `http://${info.meta.nodeId}.internal`;
    let nextSandboxOrigin: string;
    if (isCap && tabCapSandboxOrigin) {
      nextSandboxOrigin = tabCapSandboxOrigin;
    } else {
      nextSandboxOrigin = await computeSandboxOrigin(
        metaCfg,
        location.protocol,
        info.meta.nodeId,
        targetOrigin,
        isCap
      );
      if (isCap) {
        tabCapSandboxOrigin = nextSandboxOrigin;
      }
    }
    if (signal.aborted || myMountGen !== mountGeneration || transport !== activeTransport) return;

    activeMeta = {
      ...info.meta,
      portalCrossOriginIsolated: isPortalCrossOriginIsolated(),
      initialCookies: exportLiveCookieSnapshot(),
    };

    if (!activeBridge) {
      activeBridge = new TunnelBridge({
        onRouteSync: (path) => {
          currentAppPath = path;
          appFrameCommitted = true;
          if (downloadBannerFilename) {
            setBanner(false);
          }
        },
        onTitleSync: (title) => {
          appFrameCommitted = true;
          document.title = `${title} · ${t('app.title')}`;
        },
        onCookieDeltas: (deltas) => {
          mergeCookieDeltas(deltas);
        },
        onSwEvicted: (recoveryPath) => {
          void recoverEvictedSw(recoveryPath);
        },
        onRootDownloadStarted: (filename) => {
          const display = filename || activeNodeId || 'download';
          pill.appendLog(`[Bridge] Root download started: ${display}`);
          if (!appFrameCommitted) {
            rootDownloadSeen = true;
            downloadBannerFilename = display;
            setBanner(true, t('banner.downloadStarted', { name: display }), false, true);
          }
        },
        onCoiRequired: () => {
          if (isPortalCrossOriginIsolated() || hasCoiQueryParam()) return;
          pill.appendLog('[Portal] Upstream requested Cross-Origin Isolation (COOP + COEP)');
          if (activeAuthInfo?.role === 'public') {
            switchPortalToCoi(buildCurrentRouteHash());
            return;
          }
          coiNoticeActive = true;
          renderCoiBanner();
        },
        onLog: (line) => pill.appendLog(line),
      });
      activeBridge.attachWindowListener();
    }

    // Silent WebRTC reconnect fast path: preserve appFrame when SW still holds our live bridgePort.
    if (activeSandboxOrigin === nextSandboxOrigin && appFrame) {
      const swAlive = await activeBridge.pingSw(3_000);
      if (signal.aborted || myMountGen !== mountGeneration || transport !== activeTransport) return;
      if (swAlive && appFrame) {
        activeBridge.setContext(mux, nextSandboxOrigin, activeMeta, appFrame, true);
        setBanner(false);
        return;
      }
      pill.appendLog('[Bridge] SW inactive during silent reconnect — detaching appFrame for clean re-bootstrap');
    }

    activeSandboxOrigin = nextSandboxOrigin;
    if (appFrame) {
      appFrame.remove();
      appFrame = null;
      revealStageOverlayForDetachedFrame();
    }
    if (bridgeFrame) {
      bridgeFrame.remove();
      bridgeFrame = null;
    }

    activeBridge.setContext(mux, nextSandboxOrigin, activeMeta, null);

    try {
      await attachEphemeralBridge(nextSandboxOrigin, activeMeta, myMountGen, signal);
    } catch (err) {
      if (signal.aborted || myMountGen !== mountGeneration) return;
      const msg = err instanceof Error ? err.message : 'Bridge initialization failed';
      const code = err instanceof BridgeInitError ? err.code : 'SW_ATTACH_FAILED';
      const notice = localizeBridgeError(code, msg);
      setBanner(true, notice.title, true);
      renderStageNotice(() => localizeBridgeError(code, msg));
      pill.setStatus('error', activeNodeId);
      pill.appendLog(`[Bridge] Error (${code}): ${msg}`);
      return;
    }
    if (signal.aborted || myMountGen !== mountGeneration || transport !== activeTransport) return;
    if (activeTransport.getMux() !== mux) {
      revealStageOverlayForDetachedFrame();
      return;
    }

    const safePath = resolveInitialAppPath(currentAppPath, activeMeta.targetSubpath);
    currentAppPath = safePath;
    const enterNonce = randomHex(16);
    try {
      await activeBridge.registerEnterNonce(enterNonce, safePath);
    } catch (err) {
      if (signal.aborted || myMountGen !== mountGeneration) return;
      const msg = err instanceof Error ? err.message : 'Failed to register enter nonce';
      const notice = localizeBridgeError('SW_ATTACH_FAILED', msg);
      setBanner(true, notice.title, true);
      renderStageNotice(() => localizeBridgeError('SW_ATTACH_FAILED', msg));
      pill.setStatus('error', activeNodeId);
      pill.appendLog(`[Bridge] Error: ${msg}`);
      return;
    }
    if (signal.aborted || myMountGen !== mountGeneration || transport !== activeTransport) return;
    if (activeTransport.getMux() !== mux) {
      revealStageOverlayForDetachedFrame();
      return;
    }

    skipInitialEnterMetaLoad = isGeckoPortal();
    appFrameLoadSeen = false;
    appFrameCommitted = false;
    rootDownloadSeen = false;
    downloadBannerFilename = '';
    const aFrame = document.createElement('iframe');
    aFrame.className = 'p2p-app-frame';
    aFrame.setAttribute('sandbox', APP_IFRAME_SANDBOX);
    aFrame.setAttribute('allow', APP_IFRAME_ALLOW);
    syncAppFrameInert(aFrame, modals.isOpen(), document);
    let initialFocusDelegated = false;
    aFrame.addEventListener('load', () => {
      if (appFrame !== aFrame) return;
      if (skipInitialEnterMetaLoad && !appFrameLoadSeen && !appFrameCommitted) {
        skipInitialEnterMetaLoad = false;
        return;
      }
      skipInitialEnterMetaLoad = false;
      const hadLoadedOrCommitted = appFrameLoadSeen || appFrameCommitted;
      appFrameLoadSeen = true;
      if (!rootDownloadSeen) {
        appFrameCommitted = true;
        if (downloadBannerFilename) {
          setBanner(false);
        }
        if (!initialFocusDelegated) {
          initialFocusDelegated = true;
          maybeDelegateInitialAppFrameFocus(aFrame, {
            modalOpen: modals.isOpen(),
            doc: document,
          });
        }
      }
      if (hadLoadedOrCommitted) {
        void maybeRecoverUncontrolledRootNav(aFrame);
      }
    });
    aFrame.src =
      `${nextSandboxOrigin}/__p2p_gw__/enter` +
      `?tab=${encodeURIComponent(tabId)}` +
      `&nonce=${encodeURIComponent(enterNonce)}` +
      `&next=${encodeURIComponent(safePath)}`;
    appFrame = aFrame;
    activeBridge.setAppFrame(aFrame);
    hideStageOverlay();
    stageEl.appendChild(aFrame);
    stageEl.style.display = 'block';
    landingEl.style.display = 'none';
    setBanner(false);
  } finally {
    sessSignal.removeEventListener('abort', onSessAbort);
    if (mountAbort === myMountAbort) {
      mountAbort = null;
    }
  }
}

function startRouteConnection(): void {
  const rawHash = location.hash;
  const parsed = parseRouteHash(rawHash);
  if (!parsed.nodeId) {
    showLanding();
    return;
  }

  const cleanedHash = scrubSensitiveHashParams(rawHash);
  if (cleanedHash !== rawHash) {
    try {
      history.replaceState(null, '', cleanedHash);
    } catch {
      // ignore if restricted
    }
  }

  pill.appendLog(`[Portal] Connecting to node=${parsed.nodeId} hash=${sanitizeHashForLog(rawHash)}`);

  teardownSession();
  sessionAbort = new AbortController();
  activeNodeId = parsed.nodeId;
  activePinnedPk = parsed.pinnedPk;
  pendingRawRouteHash = isPortalCrossOriginIsolated() || hasCoiQueryParam() ? '' : rawHash;
  currentAppPath = parsed.initialPath || '/';
  landingEl.style.display = 'none';
  stageEl.style.display = 'block';

  const capErr = checkBrowserCapabilities();
  if (capErr) {
    const notice: LocalizedNotice = {
      title: t('stage.capabilityUnsupportedTitle'),
      desc: t('stage.capabilityUnsupportedDesc'),
      techDetail: capErr,
      showRetry: false,
      isError: true,
    };
    setBanner(true, notice.title, true);
    renderStageNotice(() => ({
      title: t('stage.capabilityUnsupportedTitle'),
      desc: t('stage.capabilityUnsupportedDesc'),
      techDetail: capErr,
      showRetry: false,
      isError: true,
    }));
    pill.setStatus('error', activeNodeId);
    pill.appendLog(`[Portal] Browser capability check failed: ${capErr}`);
    return;
  }

  setBanner(true, t('status.connecting'));
  renderStageNotice(() => localizeStatusNotice('connecting', activeNodeId));
  pill.setStatus('connecting', activeNodeId);

  const isCap = Boolean(parsed.capToken);

  transport = new PeerSession(
    parsed.nodeId,
    location.origin,
    metaCfg.sameSiteMode,
    parsed.pinnedPk,
    parsed.capToken,
    icePrefs,
    {
      onStatus: (status, detail) => {
        pill.setStatus(status, activeNodeId);
        if (status === 'error') {
          modals.closeAuthModal();
          const notice = localizeStatusNotice('error', activeNodeId, detail);
          setBanner(true, notice.desc || notice.title, true);
          renderStageNotice(() => localizeStatusNotice('error', activeNodeId, detail));
        } else if (status !== 'connected') {
          if (status === 'disconnected' || status === 'waiting') {
            modals.closeAuthModal();
          }
          setBanner(true, t(`status.${status}`));
          renderStageNotice(() => localizeStatusNotice(status, activeNodeId, detail));
        }
      },
      onLog: (line) => pill.appendLog(line),
      onCrossOriginIsolationRequired: () => switchPortalToCoi(pendingRawRouteHash || buildCurrentRouteHash()),
      onAuthRequired: (nodeId) => {
        renderStageNotice(() => localizeStatusNotice('auth_required', nodeId));
        modals.showAuthModal(
          nodeId,
          null,
          async (secret) => {
            await transport?.submitOwnerPassword(secret);
          },
          () => {
            location.hash = '';
          },
          {
            showCapReloadHint: true,
            emphasizedCapHint: readCapSessionMarker(nodeId),
          }
        );
      },
      onAuthFailed: (code, message, retryAfterSec) => {
        const localized = localizeAuthError(code, message, retryAfterSec, isCap);
        if (isCap) {
          setBanner(true, localized.summary, true);
          renderStageNotice(() => {
            const loc = localizeAuthError(code, message, retryAfterSec, true);
            return {
              title: t('stage.capErrorTitle'),
              desc: loc.summary,
              techDetail: loc.detail,
              showRetry: false,
              isError: true,
            };
          });
          pill.setStatus('error', activeNodeId);
        } else {
          modals.showAuthModal(
            activeNodeId,
            localized.summary,
            async (secret) => {
              if (!transport) return;
              await transport.submitOwnerPassword(secret);
            },
            () => {
              location.hash = '';
            },
            {
              showCapReloadHint: true,
              emphasizedCapHint: readCapSessionMarker(activeNodeId),
            }
          );
        }
      },
      onKeyMismatch: (result, isPinned) => {
        pill.setStatus('error', activeNodeId);
        setBanner(true, t('tofu.title'), true);
        renderStageNotice(() => ({
          title: t('tofu.title'),
          desc: isPinned ? t('tofu.pinnedDesc') : t('tofu.tofuDesc'),
          isError: true,
        }));
        modals.showKeyMismatchModal(
          result,
          isPinned,
          async () => {
            await resetTofuKey(`${location.origin}::${activeNodeId}`);
            void transport?.connect();
          },
          () => {
            location.hash = '';
          }
        );
      },
      onAuthenticated: (info, _mux) => {
        pendingRawRouteHash = '';
        if (isCap || info.role === 'capability') {
          writeCapSessionMarker(activeNodeId, true);
        } else if (info.role === 'owner') {
          writeCapSessionMarker(activeNodeId, false);
        }
        modals.closeAuthModal();
        pill.setStatus('connected', activeNodeId);
        pill.setSessionInfo({
          nodeId: activeNodeId,
          role: info.role,
          pkHash: info.pkHash,
          version: metaCfg.version,
          sameSiteMode: metaCfg.sameSiteMode,
          restrictedSandbox,
          canResetSandbox: !isCap && metaCfg.sandboxMode !== 'fixed',
        });
        statsCollector.start(
          () => transport?.getPeerConnection() ?? null,
          () => transport?.getMux() ?? null,
          (snap) => pill.updateStats(snap)
        );
        replaceCookieSnapshot(info.meta.initialCookies);
        void mountSandboxAndApp(info, isCap);
      },
      onDisconnected: (reason, willReconnect) => {
        pill.setStatus(willReconnect ? 'connecting' : 'disconnected', activeNodeId);
        if (!willReconnect) {
          modals.closeAuthModal();
          const notice = localizeDisconnectReason(reason);
          setBanner(true, `${notice.title}: ${notice.desc}`, true);
          renderStageNotice(() => localizeDisconnectReason(reason));
        }
      },
    }
  );

  void transport.connect();
}

landingFormEl.addEventListener('submit', (ev) => {
  ev.preventDefault();
  landingErrEl.style.display = 'none';
  const norm = normalizeNodeId(nodeInputEl.value);
  if (!norm) {
    landingErrEl.textContent = t('landing.invalidNode');
    landingErrEl.style.display = 'block';
    return;
  }
  location.hash = `#${encodeURIComponent(norm)}`;
});

window.addEventListener('hashchange', () => {
  startRouteConnection();
});

// Explicitly wipe RAM-only SPAKE2+ (w0, w1) and session state on tab unload / bfcache transition,
// and cleanly re-bootstrap if restored from bfcache!
window.addEventListener('pagehide', () => {
  teardownSession();
});
window.addEventListener('pageshow', (ev: PageTransitionEvent) => {
  if (ev.persisted) {
    startRouteConnection();
  }
});

// Boot initial route cleanly.
startRouteConnection();
