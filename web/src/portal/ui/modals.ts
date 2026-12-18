/**
 * Portal Modals:
 *  1. Owner Access Secret Modal (clears password input immediately — zero DOM secret residue)
 *  2. Ed25519 Key-Mismatch / TOFU Hard Red-Screen Blocker
 *  3. DTLS Capability Share-Link & Revocation Modal (in-session minting without re-entering password)
 *  4. ICE / TURN Settings Modal (strict RFC 7065 URI validation)
 *
 * Uses safe DOM creation (`textContent` everywhere, zero `innerHTML` with dynamic data).
 */

import type { KeyVerifyResult } from '../../shared/identity';
import {
  saveIcePreferences,
  validateIcePreferences,
  type IcePreferences,
} from '../core/config';
import type { CapMintResult, CapabilityRecordDTO } from '../core/auth_client';
import { getLang, setLang, t, type Lang } from '../i18n';
import { renderQrSvgElement } from './qr_svg';

function createEl<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}

export function formatPortalShareLink(
  portalOrigin: string,
  nodeId: string,
  pkHash: string,
  token: string,
  pathPrefix = '/'
): string {
  const cleanOrigin = portalOrigin.replace(/\/+$/, '');
  const trimmedPath = pathPrefix.trim();
  const normPath = trimmedPath ? (trimmedPath.startsWith('/') ? trimmedPath : `/${trimmedPath}`) : '/';
  let link = `${cleanOrigin}/#${encodeURIComponent(nodeId)}?pk=${encodeURIComponent(pkHash)}&cap=${encodeURIComponent(token)}`;
  if (normPath !== '/') {
    link += `&path=${encodeURIComponent(normPath)}`;
  }
  return link;
}

export interface PortalModalsOptions {
  onOpenChange?: (isOpen: boolean) => void;
}

export interface AuthModalOptions {
  showCapReloadHint?: boolean;
  emphasizedCapHint?: boolean;
}

const FOCUSABLE_SELECTOR =
  'a[href], area[href], input:not([disabled]):not([type="hidden"]), select:not([disabled]), textarea:not([disabled]), button:not([disabled]), [tabindex]:not([tabindex="-1"])';

function isElementVisibleForFocus(el: HTMLElement, stopAt: HTMLElement): boolean {
  let cur: HTMLElement | null = el;
  while (cur) {
    if (cur.hidden) return false;
    if ((cur as { inert?: boolean }).inert) return false;
    if (cur.hasAttribute?.('hidden') || cur.hasAttribute?.('inert')) return false;
    const inlineDisplay = cur.style?.display;
    if (inlineDisplay === 'none') return false;
    const inlineVis = cur.style?.visibility;
    if (inlineVis === 'hidden' || inlineVis === 'collapse') return false;
    if (typeof window !== 'undefined' && typeof window.getComputedStyle === 'function') {
      try {
        const cs = window.getComputedStyle(cur);
        if (cs.display === 'none' || cs.visibility === 'hidden' || cs.visibility === 'collapse') {
          return false;
        }
      } catch {
        // ignore mock DOM elements incompatible with getComputedStyle
      }
    }
    if (cur === stopAt) break;
    cur = cur.parentElement;
  }
  return true;
}

export function getVisibleFocusableElements(card: HTMLElement): HTMLElement[] {
  const nodes = Array.from(card.querySelectorAll(FOCUSABLE_SELECTOR)) as HTMLElement[];
  return nodes.filter((el) => {
    if (el.hasAttribute?.('disabled')) return false;
    if (typeof el.tabIndex === 'number' && el.tabIndex < 0) return false;
    return isElementVisibleForFocus(el, card);
  });
}

export class PortalModals {
  private readonly host: HTMLElement;
  private readonly onOpenChange?: (isOpen: boolean) => void;
  private activeOverlay: HTMLElement | null = null;
  private activeCard: HTMLElement | null = null;
  private activeKind: 'auth' | 'key-mismatch' | 'share' | 'settings' | null = null;
  private activeDismissible = false;
  private previousFocus: HTMLElement | null = null;
  private authErrBox: HTMLElement | null = null;
  private authHintBox: HTMLElement | null = null;
  private authSubmitBtn: HTMLButtonElement | null = null;
  private authInput: HTMLInputElement | null = null;
  private readonly boundOnKeyDown: (ev: KeyboardEvent) => void;

  constructor(host: HTMLElement, opts: PortalModalsOptions = {}) {
    this.host = host;
    this.onOpenChange = opts.onOpenChange;
    this.boundOnKeyDown = (ev: KeyboardEvent) => {
      if (!this.activeOverlay) return;
      if (ev.key === 'Escape') {
        ev.preventDefault();
        ev.stopPropagation();
        ev.stopImmediatePropagation?.();
        if (this.activeDismissible) {
          this.close();
        }
        return;
      }
      if (ev.key === 'Tab' && !ev.ctrlKey && !ev.metaKey && !ev.altKey) {
        const card = this.activeCard;
        if (!card) return;
        const focusables = getVisibleFocusableElements(card);
        if (focusables.length === 0) {
          ev.preventDefault();
          card.focus?.();
          return;
        }
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        const active = document.activeElement as HTMLElement | null;
        const inside = Boolean(active && card.contains?.(active));
        if (ev.shiftKey) {
          if (!inside || active === first || active === card) {
            ev.preventDefault();
            last.focus?.();
          }
        } else {
          if (!inside || active === last) {
            ev.preventDefault();
            first.focus?.();
          }
        }
      }
    };
  }

  isOpen(): boolean {
    return this.activeOverlay !== null;
  }

  private detachActiveOverlay(finalizeClose: boolean): void {
    if (!this.activeOverlay) return;
    window.removeEventListener('keydown', this.boundOnKeyDown, true);
    // Clear any password inputs before detaching from DOM.
    const pwInputs = this.activeOverlay.querySelectorAll('input[type="password"]');
    pwInputs.forEach((inp) => {
      (inp as HTMLInputElement).value = '';
    });
    this.activeOverlay.remove();
    this.activeOverlay = null;
    this.activeCard = null;
    this.activeKind = null;
    this.activeDismissible = false;
    this.authErrBox = null;
    this.authHintBox = null;
    this.authSubmitBtn = null;
    this.authInput = null;
    if (finalizeClose) {
      // Notify callers (e.g. clear `inert` on siblings + `appFrame`) BEFORE restoring previous focus so
      // focusing a previously-focused element outside `#modalHost` is never suppressed by `inert`.
      this.onOpenChange?.(false);
      if (this.previousFocus && typeof this.previousFocus.focus === 'function' && this.previousFocus.isConnected) {
        try {
          this.previousFocus.focus();
        } catch {
          // ignore
        }
      }
      this.previousFocus = null;
    }
  }

  close(): void {
    this.detachActiveOverlay(true);
  }

  closeAuthModal(): void {
    if (this.activeKind === 'auth') {
      this.close();
    }
  }

  private openOverlay(
    card: HTMLElement,
    dismissible: boolean,
    kind: 'auth' | 'key-mismatch' | 'share' | 'settings',
    danger = false
  ): void {
    const wasOpen = this.activeOverlay !== null;
    if (wasOpen) {
      // Transitioning directly between modals: keep the original previousFocus and keep
      // `onOpenChange` active without a momentary `false` gap that would drop `appFrame.inert`.
      this.detachActiveOverlay(false);
    } else {
      this.previousFocus = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    }
    card.setAttribute('role', 'dialog');
    card.setAttribute('aria-modal', 'true');
    card.setAttribute('tabindex', '-1');
    const titleEl = card.querySelector('.p2p-modal-title');
    if (titleEl) {
      const titleId = `p2p-modal-title-${kind}`;
      titleEl.id = titleId;
      card.setAttribute('aria-labelledby', titleId);
    }
    const overlay = createEl('div', danger ? 'p2p-modal-overlay p2p-modal-danger' : 'p2p-modal-overlay');
    if (dismissible) {
      overlay.addEventListener('click', (ev) => {
        if (ev.target === overlay) this.close();
      });
    }
    overlay.appendChild(card);
    this.host.appendChild(overlay);
    this.activeOverlay = overlay;
    this.activeCard = card;
    this.activeKind = kind;
    this.activeDismissible = dismissible;
    // Bind capture-phase keydown handler for ALL modals (dismissible and non-dismissible)
    // so Tab focus stays trapped inside the active dialog and Escape never leaks to SmartPill (A4-02).
    window.addEventListener('keydown', this.boundOnKeyDown, true);
    if (!wasOpen) {
      this.onOpenChange?.(true);
    }
    // Move keyboard focus into the newly opened dialog (after onOpenChange blurs/inerts siblings)
    // so Tab traversal and Escape dismissal work immediately across all modal kinds.
    const firstFocusable = getVisibleFocusableElements(card)[0] ?? null;
    const focusTarget = firstFocusable ?? card;
    if (typeof focusTarget.focus === 'function') {
      try {
        focusTarget.focus();
      } catch {
        // ignore
      }
    }
  }

  showAuthModal(
    nodeId: string,
    errorMsg: string | null,
    onSubmit: (secret: string) => Promise<void>,
    onCancel: () => void,
    opts?: AuthModalOptions
  ): void {
    const showCapHint = Boolean(opts?.showCapReloadHint);
    const emphasizedCapHint = Boolean(opts?.emphasizedCapHint);
    const applyHintState = (hintEl: HTMLElement) => {
      if (!showCapHint) {
        hintEl.style.display = 'none';
        hintEl.textContent = '';
        hintEl.className = 'p2p-modal-hint';
        return;
      }
      hintEl.textContent = emphasizedCapHint ? t('auth.capReloadHintEmphasized') : t('auth.capReloadHint');
      hintEl.className = emphasizedCapHint ? 'p2p-modal-hint p2p-modal-hint-emphasized' : 'p2p-modal-hint';
      hintEl.style.display = 'block';
    };

    // Update error in-place when auth modal is already open to prevent jarring DOM flash.
    if (this.activeKind === 'auth' && this.authErrBox && this.authSubmitBtn && this.authInput) {
      this.authErrBox.textContent = errorMsg || '';
      this.authErrBox.style.display = errorMsg ? 'block' : 'none';
      if (this.authHintBox) {
        applyHintState(this.authHintBox);
      }
      this.authSubmitBtn.disabled = false;
      this.authSubmitBtn.textContent = t('auth.submit');
      this.authInput.value = '';
      setTimeout(() => this.authInput?.focus(), 10);
      return;
    }

    const card = createEl('div', 'p2p-modal-card');
    card.appendChild(createEl('h3', 'p2p-modal-title', t('auth.title')));
    card.appendChild(createEl('p', 'p2p-modal-desc', t('auth.desc', { node: nodeId })));

    const errBox = createEl('div', 'p2p-modal-error', errorMsg || '');
    errBox.setAttribute('role', 'alert');
    errBox.style.display = errorMsg ? 'block' : 'none';
    card.appendChild(errBox);

    const form = createEl('form', 'p2p-modal-form');
    const input = createEl('input', 'p2p-input');
    input.type = 'password';
    input.autocomplete = 'current-password';
    input.placeholder = t('auth.placeholder');
    input.setAttribute('aria-label', t('auth.placeholder'));
    input.required = true;
    form.appendChild(input);

    const actions = createEl('div', 'p2p-modal-actions');
    const cancelBtn = createEl('button', 'p2p-btn p2p-btn-secondary', t('auth.cancel'));
    cancelBtn.type = 'button';
    cancelBtn.onclick = () => {
      input.value = '';
      this.close();
      onCancel();
    };

    const submitBtn = createEl('button', 'p2p-btn p2p-btn-primary', t('auth.submit'));
    submitBtn.type = 'submit';
    actions.append(cancelBtn, submitBtn);
    form.appendChild(actions);

    form.onsubmit = async (ev) => {
      ev.preventDefault();
      const secret = input.value;
      // Scrub plaintext secret from DOM input immediately!
      input.value = '';
      if (!secret) return;
      errBox.style.display = 'none';
      submitBtn.disabled = true;
      submitBtn.textContent = t('auth.verifying');
      try {
        await onSubmit(secret);
      } catch (err) {
        errBox.textContent = err instanceof Error ? err.message : String(err);
        errBox.style.display = 'block';
        submitBtn.disabled = false;
        submitBtn.textContent = t('auth.submit');
      }
    };

    card.appendChild(form);
    const hintBox = createEl('p', 'p2p-modal-hint');
    applyHintState(hintBox);
    card.appendChild(hintBox);

    this.openOverlay(card, false, 'auth');
    this.authErrBox = errBox;
    this.authHintBox = hintBox;
    this.authSubmitBtn = submitBtn;
    this.authInput = input;
    setTimeout(() => input.focus(), 10);
  }

  /**
   * Hard Red-Screen Blocker on Ed25519 pinned or TOFU public key mismatch.
   */
  showKeyMismatchModal(
    result: KeyVerifyResult,
    isPinned: boolean,
    onResetTofu: () => Promise<void>,
    onAbort: () => void
  ): void {
    const card = createEl('div', 'p2p-modal-card p2p-modal-card-danger');
    card.appendChild(createEl('h3', 'p2p-modal-title p2p-danger-text', t('tofu.title')));
    card.appendChild(
      createEl('p', 'p2p-modal-desc', isPinned ? t('tofu.pinnedDesc') : t('tofu.tofuDesc'))
    );

    const box = createEl('div', 'p2p-key-diff');
    box.appendChild(createEl('div', 'p2p-key-row', `${t('tofu.expected')}: ${result.expectedHash}`));
    box.appendChild(createEl('div', 'p2p-key-row', `${t('tofu.actual')}: ${result.actualHash}`));
    card.appendChild(box);

    const actions = createEl('div', 'p2p-modal-actions');
    const abortBtn = createEl('button', 'p2p-btn p2p-btn-primary', t('tofu.closeBtn'));
    abortBtn.type = 'button';
    abortBtn.onclick = () => {
      this.close();
      onAbort();
    };
    actions.appendChild(abortBtn);

    // Explicit pinned `?pk=` links can NEVER be bypassed; TOFU allows explicit owner reset.
    if (!isPinned) {
      const resetBtn = createEl('button', 'p2p-btn p2p-btn-danger', t('tofu.resetBtn'));
      resetBtn.type = 'button';
      resetBtn.onclick = async () => {
        resetBtn.disabled = true;
        this.close();
        await onResetTofu();
      };
      actions.appendChild(resetBtn);
    }

    card.appendChild(actions);
    this.openOverlay(card, false, 'key-mismatch', true);
  }

  /**
   * DTLS-Authenticated Capability Mint & Revocation Modal (Owner role only, zero password re-entry).
   */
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
  ): void {
    const card = createEl('div', 'p2p-modal-card p2p-modal-wide');
    card.appendChild(createEl('h3', 'p2p-modal-title', t('share.title')));
    card.appendChild(createEl('p', 'p2p-modal-desc', t('share.desc')));

    const errBox = createEl('div', 'p2p-modal-error');
    errBox.setAttribute('role', 'alert');
    errBox.style.display = 'none';
    card.appendChild(errBox);

    const form = createEl('form', 'p2p-modal-form');

    const ttlLabel = createEl('label', 'p2p-label', t('share.ttl'));
    const ttlSelect = createEl('select', 'p2p-input');
    for (const [sec, key] of [
      ['900', 'share.ttl15m'],
      ['3600', 'share.ttl1h'],
      ['86400', 'share.ttl24h'],
      ['604800', 'share.ttl7d'],
    ]) {
      const opt = createEl('option', undefined, t(key));
      opt.value = sec;
      if (sec === '3600') opt.selected = true;
      ttlSelect.appendChild(opt);
    }
    ttlLabel.appendChild(ttlSelect);
    form.appendChild(ttlLabel);

    const pathLabel = createEl('label', 'p2p-label', t('share.pathPrefix'));
    const pathInput = createEl('input', 'p2p-input');
    pathInput.type = 'text';
    pathInput.value = '/';
    pathInput.placeholder = '/';
    pathLabel.appendChild(pathInput);
    form.appendChild(pathLabel);

    const maxLabel = createEl('label', 'p2p-label', t('share.maxConns'));
    const maxInput = createEl('input', 'p2p-input');
    maxInput.type = 'number';
    maxInput.min = '1';
    maxInput.max = '64';
    maxInput.value = '4';
    maxLabel.appendChild(maxInput);
    form.appendChild(maxLabel);

    const roWrap = createEl('label', 'p2p-checkbox-row');
    const roCheck = createEl('input');
    roCheck.type = 'checkbox';
    roCheck.checked = true;
    roWrap.append(roCheck, createEl('span', undefined, t('share.readonly')));
    form.appendChild(roWrap);

    const outWrap = createEl('div', 'p2p-share-result');
    outWrap.style.display = 'none';
    const linkRow = createEl('div', 'p2p-share-link-row');
    const outInput = createEl('input', 'p2p-input');
    outInput.readOnly = true;
    const copyBtn = createEl('button', 'p2p-btn p2p-btn-secondary', t('share.copyBtn'));
    copyBtn.type = 'button';
    copyBtn.onclick = async () => {
      try {
        await navigator.clipboard.writeText(outInput.value);
        copyBtn.textContent = t('share.copied');
        setTimeout(() => {
          copyBtn.textContent = t('share.copyBtn');
        }, 1500);
      } catch {
        outInput.select();
      }
    };
    linkRow.append(outInput, copyBtn);
    const qrWrap = createEl('div', 'p2p-share-qr-wrap');
    outWrap.append(linkRow, qrWrap);

    const mintBtn = createEl('button', 'p2p-btn p2p-btn-primary', t('share.mintBtn'));
    mintBtn.type = 'submit';
    form.appendChild(mintBtn);
    card.appendChild(form);
    card.appendChild(outWrap);

    // Active / Revoked tokens list
    card.appendChild(createEl('h4', 'p2p-section-title', t('share.activeList')));
    const listWrap = createEl('div', 'p2p-cap-list');
    card.appendChild(listWrap);

    const renderList = (records: CapabilityRecordDTO[]) => {
      listWrap.replaceChildren();
      if (records.length === 0) {
        listWrap.appendChild(createEl('div', 'p2p-muted', t('share.empty')));
        return;
      }
      for (const r of records) {
        const row = createEl('div', 'p2p-cap-row');
        const info = createEl('div', 'p2p-cap-info');
        const expStr = new Date(r.payload.exp * 1000).toLocaleString();
        const flags = [
          r.payload.path_prefix || '/',
          r.payload.readonly ? t('share.permReadonly') : t('share.permReadWrite'),
          t('share.activeConns', { cur: r.active_conns, max: r.payload.max_conns || '∞' }),
          t('share.expiresAt', { time: expStr }),
        ].join(' · ');
        info.appendChild(createEl('div', 'p2p-cap-id', r.payload.jti.slice(0, 12)));
        info.appendChild(createEl('div', 'p2p-muted', flags));
        row.appendChild(info);

        if (r.revoked) {
          row.appendChild(createEl('span', 'p2p-badge p2p-badge-muted', t('share.revoked')));
        } else {
          const revBtn = createEl('button', 'p2p-btn p2p-btn-danger p2p-btn-sm', t('share.revoke'));
          revBtn.type = 'button';
          revBtn.onclick = async () => {
            errBox.style.display = 'none';
            revBtn.disabled = true;
            try {
              const res = await ops.revoke(r.payload.jti);
              if (!res.ok) {
                errBox.textContent = res.error || t('common.error');
                errBox.style.display = 'block';
                revBtn.disabled = false;
              }
            } catch (err) {
              errBox.textContent = err instanceof Error ? err.message : t('common.error');
              errBox.style.display = 'block';
              revBtn.disabled = false;
            }
            await refreshList();
          };
          row.appendChild(revBtn);
        }
        listWrap.appendChild(row);
      }
    };

    const refreshList = async () => {
      try {
        const res = await ops.list();
        if (res.ok && res.records) renderList(res.records);
      } catch {
        // ignore
      }
    };

    form.onsubmit = async (ev) => {
      ev.preventDefault();
      errBox.style.display = 'none';
      mintBtn.disabled = true;
      try {
        const rawPrefix = pathInput.value.trim();
        const pathPrefix = rawPrefix ? (rawPrefix.startsWith('/') ? rawPrefix : `/${rawPrefix}`) : '/';
        const res = await ops.mint({
          ttlSec: Number(ttlSelect.value) || 3600,
          pathPrefix,
          readonly: roCheck.checked,
          maxConns: Math.max(1, Number(maxInput.value) || 4),
        });
        if (!res.ok || !res.token || !res.pkHash) {
          throw new Error(res.error || 'Failed to mint share capability');
        }
        const shareLink = formatPortalShareLink(portalOrigin, nodeId, res.pkHash, res.token, pathPrefix);
        outInput.value = shareLink;
        const qrSvg = renderQrSvgElement(document, shareLink, t('share.qrAria'));
        if (qrSvg) {
          const qrBox = createEl('div', 'p2p-share-qr-box');
          qrBox.appendChild(qrSvg);
          qrWrap.replaceChildren(qrBox, createEl('div', 'p2p-share-qr-caption', t('share.qrCaption')));
        } else {
          qrWrap.replaceChildren(createEl('div', 'p2p-share-qr-fallback', t('share.qrTooLong')));
        }
        outWrap.style.display = 'flex';
        await refreshList();
      } catch (err) {
        errBox.textContent = err instanceof Error ? err.message : String(err);
        errBox.style.display = 'block';
      } finally {
        mintBtn.disabled = false;
      }
    };

    const footer = createEl('div', 'p2p-modal-actions');
    const closeBtn = createEl('button', 'p2p-btn p2p-btn-secondary', t('settings.close'));
    closeBtn.type = 'button';
    closeBtn.onclick = () => this.close();
    footer.appendChild(closeBtn);
    card.appendChild(footer);

    this.openOverlay(card, true, 'share');
    void refreshList();
  }

  /**
   * ICE / TURN & Language Settings Modal (strict RFC 7065 URI validation).
   */
  showSettingsModal(
    currentPrefs: IcePreferences,
    onSave: (nextPrefs: IcePreferences) => void
  ): void {
    const card = createEl('div', 'p2p-modal-card p2p-modal-wide');
    card.appendChild(createEl('h3', 'p2p-modal-title', t('settings.title')));

    const errBox = createEl('div', 'p2p-modal-error');
    errBox.setAttribute('role', 'alert');
    errBox.style.display = 'none';
    card.appendChild(errBox);

    const form = createEl('form', 'p2p-modal-form');

    const stunLabel = createEl('label', 'p2p-label', t('settings.stun'));
    const stunInput = createEl('input', 'p2p-input');
    stunInput.type = 'text';
    stunInput.value = currentPrefs.customStun;
    stunInput.placeholder = 'stun:stun.cloudflare.com:3478';
    stunLabel.appendChild(stunInput);
    form.appendChild(stunLabel);

    const turnLabel = createEl('label', 'p2p-label', t('settings.turnUrl'));
    const turnInput = createEl('input', 'p2p-input');
    turnInput.type = 'text';
    turnInput.value = currentPrefs.turnUrl;
    turnInput.placeholder = 'turn:turn.example.com:3478?transport=udp';
    turnLabel.appendChild(turnInput);
    form.appendChild(turnLabel);

    const userLabel = createEl('label', 'p2p-label', t('settings.turnUser'));
    const userInput = createEl('input', 'p2p-input');
    userInput.type = 'text';
    userInput.value = currentPrefs.turnUser;
    userLabel.appendChild(userInput);
    form.appendChild(userLabel);

    const passLabel = createEl('label', 'p2p-label', t('settings.turnPass'));
    const passInput = createEl('input', 'p2p-input');
    passInput.type = 'password';
    passInput.value = currentPrefs.turnPass;
    passLabel.appendChild(passInput);
    form.appendChild(passLabel);

    const relayRow = createEl('label', 'p2p-checkbox-row');
    const relayCheck = createEl('input');
    relayCheck.type = 'checkbox';
    relayCheck.checked = currentPrefs.relayOnly;
    relayRow.append(relayCheck, createEl('span', undefined, t('settings.relayOnly')));
    form.appendChild(relayRow);

    const langLabel = createEl('label', 'p2p-label', t('settings.lang'));
    const langSelect = createEl('select', 'p2p-input');
    for (const [val, label] of [
      ['zh', '中文'],
      ['en', 'English'],
    ]) {
      const opt = createEl('option', undefined, label);
      opt.value = val;
      if (getLang() === val) opt.selected = true;
      langSelect.appendChild(opt);
    }
    langLabel.appendChild(langSelect);
    form.appendChild(langLabel);

    const actions = createEl('div', 'p2p-modal-actions');
    const closeBtn = createEl('button', 'p2p-btn p2p-btn-secondary', t('settings.close'));
    closeBtn.type = 'button';
    closeBtn.onclick = () => this.close();
    const saveBtn = createEl('button', 'p2p-btn p2p-btn-primary', t('settings.save'));
    saveBtn.type = 'submit';
    actions.append(closeBtn, saveBtn);
    form.appendChild(actions);

    form.onsubmit = (ev) => {
      ev.preventDefault();
      errBox.style.display = 'none';

      const nextPrefs: IcePreferences = {
        customStun: stunInput.value.trim(),
        turnUrl: turnInput.value.trim(),
        turnUser: userInput.value.trim(),
        turnPass: passInput.value,
        relayOnly: relayCheck.checked,
      };
      const check = validateIcePreferences(nextPrefs);
      if (!check.ok) {
        errBox.textContent = check.errorKey ? t(check.errorKey) : check.error || t('common.error');
        errBox.style.display = 'block';
        return;
      }

      passInput.value = '';
      saveIcePreferences(nextPrefs);
      setLang(langSelect.value as Lang);
      this.close();
      onSave(nextPrefs);
    };

    card.appendChild(form);
    this.openOverlay(card, true, 'settings');
  }
}
