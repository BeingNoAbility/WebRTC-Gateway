/**
 * Portal DOM View Helper
 * - Owns Portal DOM element references, stage overlay notices, Tier 2 sandbox banner
 *   visibility/height synchronization, COI / status / download banners, and static i18n refresh.
 */

import type { PortalMetaConfig } from './core/config';
import { localizeStatusNotice, t, type LocalizedNotice } from './i18n';

export interface PortalViewCallbacks {
  hasAppFrame: () => boolean;
  isModalOpen: () => boolean;
  getActiveNodeId: () => string;
  canSwitchToCoi: () => boolean;
  onSwitchToCoi: () => void;
}

export class PortalView {
  readonly landingEl: HTMLElement;
  readonly landingSubEl: HTMLElement;
  readonly nodeInputEl: HTMLInputElement;
  readonly connectBtnEl: HTMLButtonElement;
  readonly landingErrEl: HTMLElement;
  readonly landingFormEl: HTMLFormElement;
  readonly langToggleBtnEl: HTMLButtonElement | null;
  readonly versionBadgeEl: HTMLElement;
  readonly statusBannerEl: HTMLElement;
  readonly sameSiteBannerEl: HTMLElement;
  readonly sameSiteBannerTextEl: HTMLElement;
  readonly sameSiteBannerCloseEl: HTMLButtonElement;
  readonly stageEl: HTMLElement;
  readonly stageOverlayEl: HTMLElement | null;
  readonly stageCardEl: HTMLElement | null;
  readonly stageIndicatorEl: HTMLElement | null;
  readonly stageTitleEl: HTMLElement | null;
  readonly stageDescEl: HTMLElement | null;
  readonly stageDetailsWrapEl: HTMLDetailsElement | null;
  readonly stageDetailsSummaryEl: HTMLElement | null;
  readonly stageDetailsTextEl: HTMLElement | null;
  readonly stageRetryBtnEl: HTMLButtonElement | null;
  readonly stageSettingsBtnEl: HTMLButtonElement | null;
  readonly stageHomeBtnEl: HTMLButtonElement | null;
  readonly modalHostEl: HTMLElement;
  readonly hudHostEl: HTMLElement;

  private downloadBannerFilename = '';
  private coiNoticeActive = false;
  private tier2BannerDismissed = false;
  private stageOverlayVisible = false;
  private lastStageRender: (() => void) | null = null;

  constructor(
    private readonly doc: Document,
    private readonly metaCfg: PortalMetaConfig,
    private readonly restrictedSandbox: boolean,
    private readonly callbacks: PortalViewCallbacks
  ) {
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
  }

  isCoiNoticeActive(): boolean {
    return this.coiNoticeActive;
  }

  showDownloadBanner(display: string): void {
    this.downloadBannerFilename = display;
    this.setBanner(true, t('banner.downloadStarted', { name: display }), false, true);
  }

  clearDownloadBannerIfActive(): void {
    if (this.downloadBannerFilename) {
      this.setBanner(false);
    }
  }

  resetDownloadState(): void {
    this.downloadBannerFilename = '';
  }

  resetSessionBanners(): void {
    this.downloadBannerFilename = '';
    this.coiNoticeActive = false;
  }

  dismissTier2Banner(): void {
    this.tier2BannerDismissed = true;
    this.syncTier2BannerVisibility();
  }

  showStageOverlay(notice: LocalizedNotice): void {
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
    this.stageOverlayVisible = true;
    this.stageOverlayEl.style.display = 'flex';
    this.hideFloatingBannerIfCovered();
  }

  hideStageOverlay(): void {
    this.lastStageRender = null;
    this.stageOverlayVisible = false;
    if (this.stageOverlayEl) {
      this.stageOverlayEl.style.display = 'none';
    }
  }

  /**
   * Unified single-banner presentation (BB-003 / BB-006): when `appFrame` is not mounted and
   * `#stageOverlay` or a modal is already displaying the status/error, keep the floating
   * `#statusBanner` hidden so copy is never duplicated (COI and download banners stay visible).
   */
  hideFloatingBannerIfCovered(): void {
    if (
      this.coiNoticeActive ||
      this.downloadBannerFilename ||
      this.callbacks.hasAppFrame()
    ) {
      return;
    }
    if (this.stageOverlayVisible || this.callbacks.isModalOpen()) {
      this.statusBannerEl.style.display = 'none';
      this.statusBannerEl.textContent = '';
    }
  }

  renderStageNotice(builder: () => LocalizedNotice): void {
    this.lastStageRender = () => {
      if (!this.callbacks.hasAppFrame()) {
        this.showStageOverlay(builder());
      }
    };
    if (!this.callbacks.hasAppFrame()) {
      this.showStageOverlay(builder());
    }
  }

  revealStageOverlayForDetachedFrame(): void {
    if (this.callbacks.hasAppFrame()) return;
    if (this.lastStageRender) {
      this.lastStageRender();
    } else {
      this.renderStageNotice(() =>
        localizeStatusNotice('connecting', this.callbacks.getActiveNodeId())
      );
    }
  }

  syncTier2BannerOffset(): void {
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

  syncTier2BannerVisibility(): void {
    const visible = this.restrictedSandbox && !this.tier2BannerDismissed;
    this.sameSiteBannerEl.style.display = visible ? 'flex' : 'none';
    if (this.restrictedSandbox) {
      this.sameSiteBannerEl.setAttribute('data-sandbox-tier', 'tier2');
    }
    this.doc.body?.classList?.toggle?.('p2p-has-tier2-banner', visible);
    this.syncTier2BannerOffset();
  }

  showCoiBanner(): void {
    this.coiNoticeActive = true;
    this.renderCoiBanner();
  }

  private renderCoiBanner(): void {
    this.downloadBannerFilename = '';
    const allowSwitch = this.callbacks.canSwitchToCoi();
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
        this.callbacks.onSwitchToCoi();
      });
      this.statusBannerEl.append(msgSpan, switchBtn, closeBtn);
    } else {
      this.statusBannerEl.append(msgSpan, closeBtn);
    }
    this.statusBannerEl.style.display = 'flex';
  }

  setBanner(
    visible: boolean,
    text = '',
    isError = false,
    isDownloadNotice = false
  ): void {
    this.coiNoticeActive = false;
    if (!visible || isError || !isDownloadNotice) {
      this.downloadBannerFilename = '';
    }
    const suppress =
      visible &&
      !isDownloadNotice &&
      !this.callbacks.hasAppFrame() &&
      (this.stageOverlayVisible || this.callbacks.isModalOpen());
    this.statusBannerEl.style.display = visible && !suppress ? 'block' : 'none';
    this.statusBannerEl.textContent = suppress ? '' : text;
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
    if (this.lastStageRender && !this.callbacks.hasAppFrame()) {
      this.lastStageRender();
    }
  }
}
