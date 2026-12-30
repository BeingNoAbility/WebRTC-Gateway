/**
 * SmartPill Floating Status HUD & Ring-Buffered Log Drawer
 * - Viewport-clamped free dragging via W3C Pointer Events (`setPointerCapture` + iframe pointer guard).
 * - Three clean presentation modes: `'pill'` (default), `'minimized'` (compact draggable status dot),
 *   and `'hidden'` (session-only hide, restored on page reload or returning to landing view).
 * - Quadrant-aware floating drawer anchored to the pill so expansion never shifts HUD coordinates
 *   or clips outside viewport edges.
 * - Bounded 200-line ring buffer for #logBox (prevents unbounded DOM/memory growth).
 */

import { isRecord } from '../../shared/ipc';
import type { TunnelStatsSnapshot } from '../core/stats_collector';
import { t } from '../i18n';

const MAX_LOG_LINES = 200;
const DRAG_THRESHOLD_PX = 4;
const VIEWPORT_MARGIN_PX = 8;
export const SMART_PILL_PREFS_STORAGE_KEY = 'p2p_gw_hud_prefs_v1';

export type SmartPillViewMode = 'pill' | 'minimized' | 'hidden';
export type PersistableSmartPillMode = 'pill' | 'minimized';

export interface SmartPillPersistedPrefs {
  mode: PersistableSmartPillMode;
  pos: HudCoords | null;
}

export function loadSmartPillPrefs(): SmartPillPersistedPrefs {
  const def: SmartPillPersistedPrefs = { mode: 'pill', pos: null };
  try {
    if (typeof localStorage === 'undefined') return def;
    const raw = localStorage.getItem(SMART_PILL_PREFS_STORAGE_KEY);
    if (!raw) return def;
    const parsed = JSON.parse(raw) as unknown;
    if (!isRecord(parsed)) return def;
    // NEVER restore 'hidden' even if tampered in storage so users can never lock themselves out.
    const mode: PersistableSmartPillMode = parsed.mode === 'minimized' ? 'minimized' : 'pill';
    const hasCoords =
      typeof parsed.left === 'number' &&
      Number.isFinite(parsed.left) &&
      typeof parsed.top === 'number' &&
      Number.isFinite(parsed.top);
    return {
      mode,
      pos: hasCoords ? { left: parsed.left as number, top: parsed.top as number } : null,
    };
  } catch {
    return def;
  }
}

export function saveSmartPillPrefs(
  mode: SmartPillViewMode,
  pos: HudCoords | null
): void {
  // NEVER persist 'hidden' so page reload always restores a visible HUD.
  if (mode === 'hidden') return;
  try {
    if (typeof localStorage === 'undefined') return;
    const payload: Record<string, unknown> = { mode };
    if (pos && Number.isFinite(pos.left) && Number.isFinite(pos.top)) {
      payload.left = Math.round(pos.left);
      payload.top = Math.round(pos.top);
    }
    localStorage.setItem(SMART_PILL_PREFS_STORAGE_KEY, JSON.stringify(payload));
  } catch {
    // ignore storage quota/privacy restrictions
  }
}

export interface ViewportSize {
  width: number;
  height: number;
}

export interface HudCoords {
  left: number;
  top: number;
}

export interface DrawerPlacement {
  vertical: 'above' | 'below';
  horizontal: 'left' | 'right';
}

export interface SmartPillHandlers {
  onShare: () => void;
  onSettings: () => void;
  onReconnect: () => void;
  onResetSandbox?: () => void;
}

export function clampHudCoords(
  left: number,
  top: number,
  elWidth: number,
  elHeight: number,
  viewport: ViewportSize,
  margin = VIEWPORT_MARGIN_PX
): HudCoords {
  const safeMargin = Math.max(0, margin);
  const maxLeft = Math.max(safeMargin, viewport.width - Math.max(0, elWidth) - safeMargin);
  const maxTop = Math.max(safeMargin, viewport.height - Math.max(0, elHeight) - safeMargin);
  return {
    left: Math.round(Math.min(maxLeft, Math.max(safeMargin, left))),
    top: Math.round(Math.min(maxTop, Math.max(safeMargin, top))),
  };
}

export function computeDrawerPlacement(
  anchorRect: { left: number; top: number; width: number; height: number },
  viewport: ViewportSize
): DrawerPlacement {
  const centerX = anchorRect.left + anchorRect.width / 2;
  const centerY = anchorRect.top + anchorRect.height / 2;
  return {
    vertical: centerY < viewport.height / 2 ? 'below' : 'above',
    horizontal: centerX < viewport.width / 2 ? 'left' : 'right',
  };
}

function formatRate(bps: number): string {
  if (bps < 1024) return `${Math.round(bps)} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
}

export class SmartPill {
  private readonly host: HTMLElement;
  private readonly root: HTMLElement;
  private readonly pillBar: HTMLElement;
  private readonly pillBtn: HTMLButtonElement;
  private readonly quickMinBtn: HTMLButtonElement;
  private readonly dotBtn: HTMLButtonElement;
  private readonly dotEl: HTMLElement;
  private readonly minDotEl: HTMLElement;
  private readonly labelEl: HTMLElement;
  private readonly drawerEl: HTMLElement;
  private readonly drawerHeadEl: HTMLElement;
  private readonly drawerMinBtn: HTMLButtonElement;
  private readonly drawerHideBtn: HTMLButtonElement;
  private readonly metaEl: HTMLElement;
  private readonly statsEl: HTMLElement;
  private readonly diagnosticsToggleBtn: HTMLButtonElement;
  private readonly diagnosticsPanel: HTMLElement;
  private readonly shareBtn: HTMLButtonElement;
  private readonly settingsBtn: HTMLButtonElement;
  private readonly reconnectBtn: HTMLButtonElement;
  private readonly resetSandboxBtn: HTMLButtonElement;
  private readonly clearLogBtn: HTMLButtonElement;
  private readonly logBox: HTMLElement;

  private expanded = false;
  private diagnosticsExpanded = true;
  private userToggledDiagnostics = false;
  private viewMode: SmartPillViewMode = 'pill';
  private lastPersistableMode: PersistableSmartPillMode = 'pill';
  private logCount = 0;
  private customPos: HudCoords | null = null;
  private suppressClickUntil = 0;
  private destroyed = false;
  private initClampRaf: number | null = null;
  private lastStatus = 'idle';
  private lastNodeId = '';
  private lastSessionInfo: {
    nodeId: string;
    role: string;
    pkHash: string;
    version: string;
    sameSiteMode: boolean;
    restrictedSandbox?: boolean;
    canResetSandbox?: boolean;
  } | null = null;
  private lastStats: TunnelStatsSnapshot | null = null;
  private activeDrag: {
    handleEl: HTMLElement;
    pointerId: number;
    startX: number;
    startY: number;
    startLeft: number;
    startTop: number;
    elWidth: number;
    elHeight: number;
    dragged: boolean;
  } | null = null;
  private readonly boundOnDragMove = (ev: PointerEvent): void => {
    this.onDragPointerMove(ev);
  };
  private readonly boundOnDragEnd = (ev: PointerEvent): void => {
    if (!this.activeDrag || ev.pointerId !== this.activeDrag.pointerId) return;
    this.finishActiveDrag(true);
  };
  private readonly boundOnDragBlur = (): void => {
    this.finishActiveDrag(true);
  };
  private readonly boundOnResize: () => void;
  private readonly boundOnKeyDown: (ev: KeyboardEvent) => void;

  constructor(container: HTMLElement, handlers: SmartPillHandlers) {
    this.host = container;
    this.root = document.createElement('div');
    this.root.className = 'p2p-pill-wrap';

    // Default pill bar: draggable status pill + quick 1-click minimize button.
    this.pillBar = document.createElement('div');
    this.pillBar.className = 'p2p-pill-bar';

    this.pillBtn = document.createElement('button');
    this.pillBtn.type = 'button';
    this.pillBtn.className = 'p2p-pill-btn';
    this.dotEl = document.createElement('span');
    this.dotEl.className = 'p2p-dot p2p-dot-idle';
    this.labelEl = document.createElement('span');
    this.labelEl.className = 'p2p-pill-label';
    this.labelEl.textContent = t('status.idle');
    this.pillBtn.append(this.dotEl, this.labelEl);

    this.quickMinBtn = document.createElement('button');
    this.quickMinBtn.type = 'button';
    this.quickMinBtn.className = 'p2p-pill-min-btn';
    this.quickMinBtn.textContent = '−';

    this.pillBar.append(this.pillBtn, this.quickMinBtn);

    // Minimized compact draggable status dot.
    this.dotBtn = document.createElement('button');
    this.dotBtn.type = 'button';
    this.dotBtn.className = 'p2p-pill-dot-btn';
    this.minDotEl = document.createElement('span');
    this.minDotEl.className = 'p2p-dot p2p-dot-idle';
    this.dotBtn.append(this.minDotEl);

    // Floating quadrant-aware drawer anchored to the pill.
    this.drawerEl = document.createElement('div');
    this.drawerEl.className = 'p2p-pill-drawer p2p-drawer-above p2p-drawer-right';
    this.drawerEl.style.display = 'none';

    this.drawerHeadEl = document.createElement('div');
    this.drawerHeadEl.className = 'p2p-pill-drawer-head';

    this.metaEl = document.createElement('div');
    this.metaEl.className = 'p2p-pill-meta';

    const drawerControls = document.createElement('div');
    drawerControls.className = 'p2p-pill-drawer-controls';

    this.drawerMinBtn = document.createElement('button');
    this.drawerMinBtn.type = 'button';
    this.drawerMinBtn.className = 'p2p-pill-ctrl-btn';

    this.drawerHideBtn = document.createElement('button');
    this.drawerHideBtn.type = 'button';
    this.drawerHideBtn.className = 'p2p-pill-ctrl-btn p2p-pill-hide-btn';

    drawerControls.append(this.drawerMinBtn, this.drawerHideBtn);
    this.drawerHeadEl.append(this.metaEl, drawerControls);

    this.statsEl = document.createElement('div');
    this.statsEl.className = 'p2p-pill-stats';

    const btnRow = document.createElement('div');
    btnRow.className = 'p2p-pill-actions';

    this.shareBtn = document.createElement('button');
    this.shareBtn.type = 'button';
    this.shareBtn.className = 'p2p-btn p2p-btn-primary p2p-btn-sm';
    this.shareBtn.style.display = 'none';

    this.settingsBtn = document.createElement('button');
    this.settingsBtn.type = 'button';
    this.settingsBtn.className = 'p2p-btn p2p-btn-secondary p2p-btn-sm';
    this.settingsBtn.dataset.action = 'settings';

    this.reconnectBtn = document.createElement('button');
    this.reconnectBtn.type = 'button';
    this.reconnectBtn.className = 'p2p-btn p2p-btn-secondary p2p-btn-sm';

    this.resetSandboxBtn = document.createElement('button');
    this.resetSandboxBtn.type = 'button';
    this.resetSandboxBtn.className = 'p2p-btn p2p-btn-secondary p2p-btn-sm';
    this.resetSandboxBtn.style.display = 'none';

    this.diagnosticsToggleBtn = document.createElement('button');
    this.diagnosticsToggleBtn.type = 'button';
    this.diagnosticsToggleBtn.className = 'p2p-btn p2p-btn-secondary p2p-btn-sm p2p-pill-diag-toggle';
    this.diagnosticsToggleBtn.dataset.action = 'diagnostics';
    this.diagnosticsToggleBtn.setAttribute('aria-controls', 'p2pPillDiag');
    this.diagnosticsToggleBtn.setAttribute('aria-expanded', 'true');

    this.clearLogBtn = document.createElement('button');
    this.clearLogBtn.type = 'button';
    this.clearLogBtn.className = 'p2p-btn p2p-btn-secondary p2p-btn-sm';

    btnRow.append(
      this.shareBtn,
      this.settingsBtn,
      this.reconnectBtn,
      this.resetSandboxBtn,
      this.diagnosticsToggleBtn
    );

    this.diagnosticsPanel = document.createElement('div');
    this.diagnosticsPanel.className = 'p2p-pill-diag';
    this.diagnosticsPanel.id = 'p2pPillDiag';

    const diagBar = document.createElement('div');
    diagBar.className = 'p2p-pill-diag-bar';
    diagBar.append(this.statsEl, this.clearLogBtn);

    this.logBox = document.createElement('div');
    this.logBox.className = 'p2p-log-box';
    this.logBox.id = 'logBox';

    this.diagnosticsPanel.append(diagBar, this.logBox);

    this.drawerEl.append(this.drawerHeadEl, btnRow, this.diagnosticsPanel);
    this.root.append(this.pillBar, this.dotBtn, this.drawerEl);
    container.appendChild(this.root);

    this.attachDragHandle(this.pillBtn);
    this.attachDragHandle(this.dotBtn);
    this.attachDragHandle(this.drawerHeadEl, true);

    this.pillBtn.addEventListener('click', (ev) => {
      if (this.consumeSuppressedClick()) {
        ev.preventDefault();
        ev.stopPropagation();
        return;
      }
      ev.stopPropagation();
      this.setExpanded(!this.expanded);
    });
    this.quickMinBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      this.setViewMode('minimized');
    });
    this.dotBtn.addEventListener('click', (ev) => {
      if (this.consumeSuppressedClick()) {
        ev.preventDefault();
        ev.stopPropagation();
        return;
      }
      ev.stopPropagation();
      this.setViewMode('pill');
    });
    this.drawerMinBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      this.setViewMode('minimized');
    });
    this.drawerHideBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      this.setViewMode('hidden');
    });

    this.shareBtn.addEventListener('click', () => handlers.onShare());
    this.settingsBtn.addEventListener('click', () => handlers.onSettings());
    this.reconnectBtn.addEventListener('click', () => handlers.onReconnect());
    this.resetSandboxBtn.addEventListener('click', () => handlers.onResetSandbox?.());
    this.diagnosticsToggleBtn.addEventListener('click', (ev) => {
      ev.stopPropagation();
      this.userToggledDiagnostics = true;
      this.setDiagnosticsExpanded(!this.diagnosticsExpanded);
    });
    this.clearLogBtn.addEventListener('click', () => this.clearLogs());

    this.boundOnResize = () => {
      this.reclampPosition();
      if (this.expanded) {
        this.updateDrawerPlacement();
      }
    };
    this.boundOnKeyDown = (ev: KeyboardEvent) => {
      if (ev.key === 'Escape' && this.expanded) {
        this.setExpanded(false);
        if (this.viewMode === 'pill') {
          this.pillBtn.focus?.();
        } else if (this.viewMode === 'minimized') {
          this.dotBtn.focus?.();
        }
      }
    };
    window.addEventListener('resize', this.boundOnResize);
    window.addEventListener('keydown', this.boundOnKeyDown);
    this.pillBtn.setAttribute('aria-expanded', 'false');

    this.refreshLabels();
    this.setDiagnosticsExpanded(true);

    const savedPrefs = loadSmartPillPrefs();
    this.viewMode = savedPrefs.mode;
    this.lastPersistableMode = savedPrefs.mode;
    this.syncViewMode();
    if (savedPrefs.pos) {
      this.applyPosition(savedPrefs.pos.left, savedPrefs.pos.top);
      this.reclampPosition();
      if (typeof requestAnimationFrame === 'function') {
        this.initClampRaf = requestAnimationFrame(() => {
          this.initClampRaf = null;
          if (!this.destroyed) {
            this.reclampPosition();
          }
        });
      }
    }
  }

  getViewMode(): SmartPillViewMode {
    return this.viewMode;
  }

  focusTrigger(): void {
    if (this.viewMode === 'pill') {
      this.pillBtn.focus?.();
    } else if (this.viewMode === 'minimized') {
      this.dotBtn.focus?.();
    }
  }

  setViewMode(mode: SmartPillViewMode): void {
    if (mode !== 'pill') {
      this.expanded = false;
      this.drawerEl.style.display = 'none';
      this.pillBtn.setAttribute('aria-expanded', 'false');
    }
    if (mode === 'hidden') {
      this.finishActiveDrag(false);
    }
    this.viewMode = mode;
    this.syncViewMode();
    if (mode !== 'hidden') {
      this.reclampPosition();
    }
    if (mode === 'pill' || mode === 'minimized') {
      this.lastPersistableMode = mode;
      saveSmartPillPrefs(mode, this.customPos);
    }
  }

  refreshLabels(): void {
    this.shareBtn.textContent = t('pill.share');
    this.settingsBtn.textContent = t('pill.settings');
    this.reconnectBtn.textContent = t('pill.reconnect');
    this.resetSandboxBtn.textContent = t('pill.resetSandbox');
    this.updateDiagnosticsToggleLabel();
    this.clearLogBtn.textContent = t('pill.clearLogs');
    this.pillBtn.title = t('pill.dragHint');
    this.quickMinBtn.title = t('pill.minimize');
    this.quickMinBtn.setAttribute('aria-label', t('pill.minimize'));
    this.drawerMinBtn.textContent = t('pill.minimize');
    this.drawerMinBtn.title = t('pill.minimize');
    this.drawerHideBtn.textContent = t('pill.hide');
    this.drawerHideBtn.title = t('pill.hideTitle');
    this.updateStatusText();
    if (this.lastSessionInfo) {
      this.renderSessionMeta(this.lastSessionInfo);
    }
    if (this.lastStats) {
      this.updateStats(this.lastStats);
    }
  }

  setExpanded(open: boolean): void {
    if (open && this.viewMode !== 'pill') {
      this.viewMode = 'pill';
      this.lastPersistableMode = 'pill';
      saveSmartPillPrefs('pill', this.customPos);
      this.syncViewMode();
    }
    this.expanded = open;
    this.drawerEl.style.display = open ? 'flex' : 'none';
    this.pillBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    if (open) {
      this.updateDrawerPlacement();
    }
  }

  setStatus(status: string, nodeId: string): void {
    this.lastStatus = status;
    this.lastNodeId = nodeId;
    if (status !== 'connected') {
      this.lastStats = null;
    }
    const dotCls = `p2p-dot p2p-dot-${status}`;
    this.dotEl.className = dotCls;
    this.minDotEl.className = dotCls;
    this.updateStatusText();
  }

  private renderSessionMeta(info: {
    nodeId: string;
    role: string;
    pkHash: string;
    version: string;
    sameSiteMode: boolean;
    restrictedSandbox?: boolean;
  }): void {
    const roleKey = `pill.role.${info.role}`;
    const roleLabel = t(roleKey) !== roleKey ? t(roleKey) : info.role;
    const prefixSpan = document.createElement('span');
    prefixSpan.textContent = `${t('pill.node')}: ${info.nodeId} | ${t('pill.role')}: ${roleLabel} | `;
    const fpGroupSpan = document.createElement('span');
    fpGroupSpan.className = 'p2p-pill-fp-group';
    const fpLabelSpan = document.createElement('span');
    fpLabelSpan.textContent = `${t('pill.keyVerified')}: `;
    const fpSpan = document.createElement('span');
    fpSpan.className = 'p2p-pill-fp';
    fpSpan.textContent = `${info.pkHash.slice(0, 12)}…`;
    fpGroupSpan.append(fpLabelSpan, fpSpan);
    const tailParts = [info.version];
    if (info.sameSiteMode) {
      tailParts.push(`⚠ ${t('pill.tier2SameSite')}`);
    } else if (info.restrictedSandbox) {
      tailParts.push(`⚠ ${t('pill.tier2Fixed')}`);
    }
    const suffixSpan = document.createElement('span');
    suffixSpan.textContent = ` | ${tailParts.join(' | ')}`;
    this.metaEl.replaceChildren(prefixSpan, fpGroupSpan, suffixSpan);
  }

  isDiagnosticsExpanded(): boolean {
    return this.diagnosticsExpanded;
  }

  setDiagnosticsExpanded(open: boolean): void {
    this.diagnosticsExpanded = open;
    this.diagnosticsPanel.style.display = open ? 'flex' : 'none';
    this.diagnosticsPanel.hidden = !open;
    this.diagnosticsToggleBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    this.updateDiagnosticsToggleLabel();
  }

  private updateDiagnosticsToggleLabel(): void {
    const arrow = this.diagnosticsExpanded ? '▾' : '▸';
    this.diagnosticsToggleBtn.textContent = `${t('pill.diagnostics')} ${arrow}`;
  }

  setSessionInfo(info: {
    nodeId: string;
    role: string;
    pkHash: string;
    version: string;
    sameSiteMode: boolean;
    restrictedSandbox?: boolean;
    canResetSandbox?: boolean;
  }): void {
    const sessionChanged =
      !this.lastSessionInfo ||
      this.lastSessionInfo.nodeId !== info.nodeId ||
      this.lastSessionInfo.role !== info.role;
    if (sessionChanged) {
      this.userToggledDiagnostics = false;
    }
    this.lastSessionInfo = info;
    this.renderSessionMeta(info);
    this.shareBtn.style.display = info.role === 'owner' ? 'inline-flex' : 'none';
    this.resetSandboxBtn.style.display = info.canResetSandbox ? 'inline-flex' : 'none';
    if (!this.userToggledDiagnostics) {
      this.setDiagnosticsExpanded(info.role !== 'capability');
    }
  }

  updateStats(snap: TunnelStatsSnapshot): void {
    const prevRelay = this.lastStats?.candidateType === 'relay';
    this.lastStats = snap;
    const nextRelay = snap.candidateType === 'relay';
    const rtt = snap.rttMs !== null ? `${snap.rttMs} ms` : '—';
    this.statsEl.textContent = `RTT: ${rtt} · ↑ ${formatRate(snap.txBps)} · ↓ ${formatRate(snap.rxBps)} · ${t('pill.streams')}: ${snap.activeStreams} · ${snap.poolSize} ${t('pill.lanes')} (${snap.candidateType})`;
    if (prevRelay !== nextRelay) {
      this.updateStatusText();
    }
  }

  appendLog(line: string): void {
    const ts = new Date().toLocaleTimeString();
    const row = document.createElement('div');
    row.className = 'p2p-log-line';
    row.textContent = `[${ts}] ${line}`;
    this.logBox.appendChild(row);
    this.logCount++;
    while (this.logCount > MAX_LOG_LINES && this.logBox.firstChild) {
      this.logBox.removeChild(this.logBox.firstChild);
      this.logCount--;
    }
    this.logBox.scrollTop = this.logBox.scrollHeight;
  }

  clearLogs(): void {
    this.logBox.replaceChildren();
    this.logCount = 0;
  }

  destroy(): void {
    this.destroyed = true;
    this.finishActiveDrag(false);
    if (this.initClampRaf !== null && typeof cancelAnimationFrame === 'function') {
      cancelAnimationFrame(this.initClampRaf);
      this.initClampRaf = null;
    }
    window.removeEventListener('resize', this.boundOnResize);
    window.removeEventListener('keydown', this.boundOnKeyDown);
    document.body.classList.remove('p2p-hud-dragging');
    this.host.classList.remove('p2p-hud-dragging-host');
    this.root.remove();
  }

  private updateStatusText(): void {
    const isRelay = this.lastStatus === 'connected' && this.lastStats?.candidateType === 'relay';
    const txt = t(isRelay ? 'status.connectedRelay' : `status.${this.lastStatus}`);
    const full = this.lastNodeId ? `${this.lastNodeId} · ${txt}` : txt;
    this.labelEl.textContent = full;
    const dotLabel = `${full} — ${t('pill.restore')}`;
    this.dotBtn.title = dotLabel;
    this.dotBtn.setAttribute('aria-label', dotLabel);
    if (this.customPos) {
      this.reclampPosition();
    }
  }

  private syncViewMode(): void {
    this.root.setAttribute('data-view-mode', this.viewMode);
    if (this.viewMode === 'hidden') {
      this.host.style.display = 'none';
      return;
    }
    this.host.style.display = '';
    this.pillBar.style.display = this.viewMode === 'pill' ? 'inline-flex' : 'none';
    this.dotBtn.style.display = this.viewMode === 'minimized' ? 'inline-flex' : 'none';
  }

  private consumeSuppressedClick(): boolean {
    if (Date.now() < this.suppressClickUntil) {
      this.suppressClickUntil = 0;
      return true;
    }
    return false;
  }

  private applyPosition(left: number, top: number): void {
    this.customPos = { left, top };
    this.host.style.left = `${left}px`;
    this.host.style.top = `${top}px`;
    this.host.style.right = 'auto';
    this.host.style.bottom = 'auto';
  }

  private reclampPosition(): void {
    if (!this.customPos || this.viewMode === 'hidden') return;
    const vw = typeof window !== 'undefined' && typeof window.innerWidth === 'number' ? window.innerWidth : 0;
    const vh = typeof window !== 'undefined' && typeof window.innerHeight === 'number' ? window.innerHeight : 0;
    if (vw <= 0 || vh <= 0) return;
    const rect = this.host.getBoundingClientRect?.() ?? { width: 0, height: 0 };
    const clamped = clampHudCoords(
      this.customPos.left,
      this.customPos.top,
      rect.width,
      rect.height,
      { width: vw, height: vh }
    );
    this.applyPosition(clamped.left, clamped.top);
  }

  private updateDrawerPlacement(): void {
    const rect = this.host.getBoundingClientRect();
    const placement = computeDrawerPlacement(rect, {
      width: window.innerWidth,
      height: window.innerHeight,
    });
    this.drawerEl.classList.toggle('p2p-drawer-above', placement.vertical === 'above');
    this.drawerEl.classList.toggle('p2p-drawer-below', placement.vertical === 'below');
    this.drawerEl.classList.toggle('p2p-drawer-left', placement.horizontal === 'left');
    this.drawerEl.classList.toggle('p2p-drawer-right', placement.horizontal === 'right');
  }

  private attachDragHandle(handleEl: HTMLElement, ignoreInteractiveChildren = false): void {
    handleEl.addEventListener('pointerdown', (ev: PointerEvent) => {
      this.onDragPointerDown(handleEl, ignoreInteractiveChildren, ev);
    });
  }

  private attachWindowDragListeners(): void {
    window.addEventListener('pointermove', this.boundOnDragMove);
    window.addEventListener('pointerup', this.boundOnDragEnd);
    window.addEventListener('pointercancel', this.boundOnDragEnd);
    window.addEventListener('blur', this.boundOnDragBlur);
  }

  private detachWindowDragListeners(): void {
    window.removeEventListener('pointermove', this.boundOnDragMove);
    window.removeEventListener('pointerup', this.boundOnDragEnd);
    window.removeEventListener('pointercancel', this.boundOnDragEnd);
    window.removeEventListener('blur', this.boundOnDragBlur);
  }

  private onDragPointerDown(
    handleEl: HTMLElement,
    ignoreInteractiveChildren: boolean,
    ev: PointerEvent
  ): void {
    if (this.destroyed || ev.isPrimary === false) return;
    if (ev.pointerType === 'mouse' && ev.button !== 0) return;
    if (
      ignoreInteractiveChildren &&
      typeof Element !== 'undefined' &&
      ev.target instanceof Element &&
      ev.target.closest('button, a, input, select, textarea')
    ) {
      return;
    }
    if (this.activeDrag) {
      this.finishActiveDrag(false);
    }
    const rect = this.host.getBoundingClientRect();
    this.activeDrag = {
      handleEl,
      pointerId: ev.pointerId,
      startX: ev.clientX,
      startY: ev.clientY,
      startLeft: rect.left,
      startTop: rect.top,
      elWidth: rect.width,
      elHeight: rect.height,
      dragged: false,
    };
    document.body.classList.add('p2p-hud-dragging');
    this.attachWindowDragListeners();
    try {
      handleEl.setPointerCapture?.(ev.pointerId);
    } catch {
      // ignore
    }
  }

  private onDragPointerMove(ev: PointerEvent): void {
    const drag = this.activeDrag;
    if (!drag || ev.pointerId !== drag.pointerId) return;
    const dx = ev.clientX - drag.startX;
    const dy = ev.clientY - drag.startY;
    if (!drag.dragged) {
      if (Math.hypot(dx, dy) < DRAG_THRESHOLD_PX) return;
      drag.dragged = true;
      this.host.classList.add('p2p-hud-dragging-host');
    }
    const clamped = clampHudCoords(drag.startLeft + dx, drag.startTop + dy, drag.elWidth, drag.elHeight, {
      width: window.innerWidth,
      height: window.innerHeight,
    });
    this.applyPosition(clamped.left, clamped.top);
    if (this.expanded) {
      this.updateDrawerPlacement();
    }
  }

  private finishActiveDrag(persistIfDragged: boolean): void {
    const drag = this.activeDrag;
    if (!drag) return;
    this.activeDrag = null;
    this.detachWindowDragListeners();
    try {
      drag.handleEl.releasePointerCapture?.(drag.pointerId);
    } catch {
      // ignore
    }
    document.body.classList.remove('p2p-hud-dragging');
    this.host.classList.remove('p2p-hud-dragging-host');
    if (persistIfDragged && drag.dragged) {
      this.suppressClickUntil = Date.now() + 250;
      saveSmartPillPrefs(this.lastPersistableMode, this.customPos);
    }
  }
}
