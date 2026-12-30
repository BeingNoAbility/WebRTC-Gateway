/**
 * HTML `<form>` navigation controller for `nav_patch.ts`: handles GET/POST action rewriting,
 * `target`/`formtarget` classification, Portal popup serialization, modifier-key submits,
 * `rel="noreferrer"` & `<meta name="referrer">` POST guards, and programmatic `submit()` / `requestSubmit()`.
 */

import { toAsciiLower } from '../shared/http_headers';
import { resolvePortalPopupUrl, rewriteBackendUrl } from '../shared/url_rewrite';
import {
  applySameOriginPostGuards,
  createTempAttrManager,
} from './form_referrer_guard';
import {
  hasExistingNamedAppFrame,
  hasRelToken,
  isShadowRootNode,
  resolveNavigableTargetKind,
  serializeGetFormActionUrl,
  toSameOriginGatewaySubTarget,
  type NavigableTargetKind,
  type SafeAttrOps,
} from './nav_dom_helpers';
import type { SwNavBridge } from './nav_download_worker';
import {
  makeRewriteCtx,
  type PrivateSWHandle,
  type RuntimePatchConfig,
} from './types';

export interface FormNavControllerDeps {
  cfg: RuntimePatchConfig;
  swHandle: PrivateSWHandle | null;
  attrOps: SafeAttrOps;
  resolveBaseTarget: () => string;
  isNamedSelf: (kind: NavigableTargetKind, rawTarget: string) => boolean;
  origWindowOpen: typeof window.open;
  openNamedFrameFailClosed: (
    absUrl: string,
    rawTarget: string,
    ctx: ReturnType<typeof makeRewriteCtx>
  ) => void;
  sendChildNavExpectation: SwNavBridge['sendChildNavExpectation'];
}

export interface FormNavController {
  onSubmitEvent: (ev: Event) => void;
  handleModifierFormSubmission: (
    form: HTMLFormElement,
    submitter: HTMLElement | null,
    ev: Event
  ) => boolean;
  clearModifierEnterPending: () => void;
  handleDocumentKeydown: (ev: KeyboardEvent) => void;
  markClosedShadowKeydown: (ev: Event) => void;
  installFormPrototypePatches: (attachShadowRootListeners: (sr: ShadowRoot) => void) => void;
}

export function createFormNavController(deps: FormNavControllerDeps): FormNavController {
  const {
    cfg,
    swHandle,
    attrOps,
    resolveBaseTarget,
    isNamedSelf,
    origWindowOpen,
    openNamedFrameFailClosed,
    sendChildNavExpectation,
  } = deps;
  const tempAttrs = createTempAttrManager(attrOps);
  const { getLogicalAttr } = tempAttrs;

  const handledSubmitEvents = new WeakSet<Event>();
  const closedShadowTextareaEnters = new WeakSet<Event>();
  let modifierEnterPending = false;
  let modifierEnterGen = 0;

  let patchedFormSubmit: ((this: HTMLFormElement) => void) | null = null;
  let patchedFormRequestSubmit:
    | ((this: HTMLFormElement, submitter?: HTMLElement | null) => void)
    | null = null;
  const origFormReportValidity =
    typeof HTMLFormElement !== 'undefined' &&
    typeof HTMLFormElement.prototype?.reportValidity === 'function'
      ? HTMLFormElement.prototype.reportValidity
      : null;

  const isTextareaEventTarget = (ev: Event): boolean => {
    const deepTarget =
      (typeof ev.composedPath === 'function' ? ev.composedPath()[0] : null) ?? ev.target;
    return Boolean(
      deepTarget &&
        typeof deepTarget === 'object' &&
        attrOps.getTagNameLower(deepTarget as Element) === 'textarea'
    );
  };

  const resolveEffectiveFormAction = (
    form: HTMLFormElement,
    submitter: HTMLElement | null,
    ctx: ReturnType<typeof makeRewriteCtx>,
    rewriteAttrs: boolean
  ): string => {
    const subActionAttr = submitter ? attrOps.getAttr(submitter, 'formaction') : null;
    if (rewriteAttrs && subActionAttr && subActionAttr.trim() !== '') {
      const rewrittenSub = rewriteBackendUrl(subActionAttr, ctx);
      if (rewrittenSub !== subActionAttr && submitter) {
        attrOps.setAttr(submitter, 'formaction', rewrittenSub);
      }
    }
    const rawFormAction = attrOps.getAttr(form, 'action');
    if (rewriteAttrs && rawFormAction && rawFormAction.trim() !== '') {
      const rewrittenForm = rewriteBackendUrl(rawFormAction, ctx);
      if (rewrittenForm !== rawFormAction) {
        attrOps.setAttr(form, 'action', rewrittenForm);
      }
    }
    // HTML §4.10.21.2 Step 11: empty `""` or missing action resolves to `location.href`, whereas
    // whitespace-only action (e.g. `"   "`) resolves relative to `document.baseURI`.
    const rawChosenAction = subActionAttr !== null ? subActionAttr : rawFormAction;
    if (rawChosenAction === null || rawChosenAction === '') {
      return location.href;
    }
    if (rawChosenAction.trim() === '') {
      return document.baseURI || location.href;
    }
    return rewriteBackendUrl(rawChosenAction, ctx);
  };

  const getEffectiveFormMethod = (
    form: HTMLFormElement,
    submitter: HTMLElement | null
  ): 'GET' | 'POST' | 'dialog' => {
    // HTML §4.10.18.6: `formmethod` (even empty `""`) overrides `form.method`; `dialog` does not navigate.
    const subMethod = submitter ? attrOps.getAttr(submitter, 'formmethod') : null;
    const raw = subMethod !== null ? subMethod : attrOps.getAttr(form, 'method');
    const norm = raw !== null ? toAsciiLower(raw) : '';
    if (norm === 'dialog') return 'dialog';
    return norm === 'post' ? 'POST' : 'GET';
  };

  const prepareGetFormNavigation = (
    form: HTMLFormElement,
    submitter: HTMLElement | null,
    submitEv: SubmitEvent | null,
    kind: NavigableTargetKind,
    rawTarget: string,
    effectiveAction: string,
    ctx: ReturnType<typeof makeRewriteCtx>,
    targetEl: Element,
    targetAttrName: 'target' | 'formtarget'
  ): boolean => {
    if (kind === 'new_context') {
      // Pre-check Portal popup availability BEFORE `new FormData(form)` so a Fail-Closed
      // `_self` fallback never fires the `formdata` event twice.
      if (resolvePortalPopupUrl(effectiveAction, ctx) !== null) {
        const baseHref = ctx.baseHref || location.href;
        const serializedUrl = serializeGetFormActionUrl(form, submitter, effectiveAction, baseHref);
        const popup = serializedUrl ? resolvePortalPopupUrl(serializedUrl, ctx) : null;
        if (popup) {
          submitEv?.preventDefault();
          origWindowOpen(popup, '_blank', 'noopener');
          return false;
        }
      }
      const targetGen = tempAttrs.setTemporaryAttr(targetEl, targetAttrName, '_self');
      setTimeout(
        () => setTimeout(() => tempAttrs.restoreTemporaryAttr(targetEl, targetAttrName, targetGen), 0),
        0
      );
      return true;
    }

    // Same-origin GET targeting an existing named frame with `rel="noreferrer"`:
    // serialize the full query URL so the awaited SW expectation matches the exact final request.
    if (
      kind === 'existing_named_frame' &&
      swHandle &&
      hasRelToken(getLogicalAttr(form, 'rel'), 'noreferrer')
    ) {
      const baseHref = ctx.baseHref || location.href;
      const serializedUrl = serializeGetFormActionUrl(form, submitter, effectiveAction, baseHref);
      const finalSubTarget = serializedUrl
        ? toSameOriginGatewaySubTarget(serializedUrl, cfg, true)
        : null;
      if (serializedUrl && finalSubTarget) {
        submitEv?.preventDefault();
        void sendChildNavExpectation(
          finalSubTarget,
          'GET',
          true,
          isNamedSelf(kind, rawTarget)
        ).then(() => {
          openNamedFrameFailClosed(serializedUrl, rawTarget, ctx);
        });
        return false;
      }
    }
    return true;
  };

  const prepareFormSubmission = (
    form: HTMLFormElement,
    submitter: HTMLElement | null,
    submitEv: SubmitEvent | null
  ): boolean => {
    const method = getEffectiveFormMethod(form, submitter);
    if (method === 'dialog') return true;

    const ctx = makeRewriteCtx(cfg);
    const subTargetAttr = submitter ? getLogicalAttr(submitter, 'formtarget') : null;
    const hasSubTarget = subTargetAttr !== null && submitter !== null;
    const targetEl: Element = hasSubTarget && submitter ? submitter : form;
    const targetAttrName: 'target' | 'formtarget' =
      hasSubTarget && submitter ? 'formtarget' : 'target';
    const ownTarget = hasSubTarget ? subTargetAttr : getLogicalAttr(form, 'target') || '';
    const rawTarget = ownTarget || resolveBaseTarget();
    const kind = resolveNavigableTargetKind(
      rawTarget,
      hasExistingNamedAppFrame(rawTarget, undefined, attrOps)
    );

    if (kind === 'escape_parent') {
      tempAttrs.clearTemporaryAttr(targetEl, targetAttrName);
      attrOps.setAttr(targetEl, targetAttrName, '_self');
    }

    const effectiveAction = resolveEffectiveFormAction(form, submitter, ctx, true);
    const subTarget = toSameOriginGatewaySubTarget(effectiveAction, cfg, true);
    if (subTarget === null) {
      return true; // External cross-origin or non-HTTP(S): pass through natively
    }

    if (method === 'GET') {
      return prepareGetFormNavigation(
        form,
        submitter,
        submitEv,
        kind,
        rawTarget,
        effectiveAction,
        ctx,
        targetEl,
        targetAttrName
      );
    }

    // Same-origin POST across ALL targets (`new_context`, `same_frame`, `escape_parent`,
    // `existing_named_frame`): redirect `new_context` to `_self`, strip `rel="noreferrer"`,
    // and lift `<meta name="referrer" content="no-referrer|never">` during submission before
    // restoring attributes on a generation-guarded two-turn macrotask.
    applySameOriginPostGuards({
      form,
      attrOps,
      tempAttrs,
      overrideTarget: kind === 'new_context' ? { el: targetEl, attrName: targetAttrName } : undefined,
      namedFrameTarget: kind === 'existing_named_frame' ? rawTarget : undefined,
    });
    if (swHandle) {
      const isSameFrame =
        kind === 'new_context' ||
        kind === 'same_frame' ||
        kind === 'escape_parent' ||
        isNamedSelf(kind, rawTarget);
      void sendChildNavExpectation(subTarget, 'POST', false, isSameFrame);
    }
    return true;
  };

  const scheduleCleanFormSubmit = (form: HTMLFormElement, submitter: HTMLElement | null): void => {
    setTimeout(() => {
      if ('isConnected' in form && form.isConnected === false) return;
      const reqSubmit =
        patchedFormRequestSubmit ??
        (typeof form.requestSubmit === 'function' ? form.requestSubmit : null);
      if (reqSubmit) {
        try {
          if (submitter) reqSubmit.call(form, submitter);
          else reqSubmit.call(form);
          return;
        } catch {
          // Fall back to wrapped `form.submit()` if requestSubmit rejects submitter/form state
        }
      }
      try {
        (patchedFormSubmit ?? form.submit).call(form);
      } catch {
        // ignore
      }
    }, 0);
  };

  const handleModifierFormSubmission = (
    form: HTMLFormElement,
    submitter: HTMLElement | null,
    ev: Event
  ): boolean => {
    const method = getEffectiveFormMethod(form, submitter);
    if (method === 'dialog') return false;

    const ctx = makeRewriteCtx(cfg);
    const effectiveAction = resolveEffectiveFormAction(form, submitter, ctx, false);
    if (toSameOriginGatewaySubTarget(effectiveAction, cfg, true) === null) return false;

    ev.preventDefault();
    if (method === 'GET' && resolvePortalPopupUrl(effectiveAction, ctx) !== null) {
      const novalidate =
        attrOps.hasAttr(form, 'novalidate') ||
        Boolean(submitter && attrOps.hasAttr(submitter, 'formnovalidate'));
      const reportValidity =
        origFormReportValidity ??
        (typeof form.reportValidity === 'function' ? form.reportValidity : null);
      if (!novalidate && reportValidity) {
        let valid = true;
        try {
          valid = reportValidity.call(form);
        } catch {
          valid = true;
        }
        if (!valid) return true;
      }
      const baseHref = ctx.baseHref || location.href;
      const serializedUrl = serializeGetFormActionUrl(form, submitter, effectiveAction, baseHref);
      const popup = serializedUrl ? resolvePortalPopupUrl(serializedUrl, ctx) : null;
      if (popup) {
        origWindowOpen(popup, '_blank', 'noopener');
        return true;
      }
    }

    // POST or Fail-Closed (Portal popup unavailable): defer submission to next macrotask so
    // Blink clears its modifier state and keeps navigation in-frame via `prepareFormSubmission`.
    scheduleCleanFormSubmit(form, submitter);
    return true;
  };

  const onSubmitEvent = (ev: Event): void => {
    const submitEv = ev as SubmitEvent;
    if (handledSubmitEvents.has(ev) || submitEv.defaultPrevented) return;
    const form = submitEv.target;
    if (!attrOps.isForm(form)) return;
    handledSubmitEvents.add(ev);
    const submitter = (submitEv.submitter as HTMLElement | null) ?? null;
    if (modifierEnterPending && submitter === null) {
      modifierEnterPending = false;
      if (handleModifierFormSubmission(form, null, submitEv)) {
        return;
      }
    }
    prepareFormSubmission(form, submitter, submitEv);
  };

  const handleDocumentKeydown = (ev: KeyboardEvent): void => {
    // Blink's implicit submit on submitless `<form><input></form>` opens a bare popup on Shift+Enter
    // without firing a synthetic `click`; ignore Ctrl/Meta+Enter (common `<textarea>` submit shortcuts)
    // and `<textarea>` targets (including inside open or closed Shadow DOM).
    if (
      !ev.defaultPrevented &&
      ev.key === 'Enter' &&
      ev.shiftKey &&
      !ev.ctrlKey &&
      !ev.metaKey &&
      !closedShadowTextareaEnters.has(ev) &&
      !isTextareaEventTarget(ev)
    ) {
      const gen = ++modifierEnterGen;
      modifierEnterPending = true;
      setTimeout(() => {
        if (modifierEnterGen === gen) {
          modifierEnterPending = false;
        }
      }, 0);
    }
  };

  const markClosedShadowKeydown = (ev: Event): void => {
    if (isTextareaEventTarget(ev)) {
      closedShadowTextareaEnters.add(ev);
    }
  };

  const installFormPrototypePatches = (attachShadowRootListeners: (sr: ShadowRoot) => void): void => {
    // Programmatic `form.submit()` bypasses DOM `submit` events; `form.requestSubmit()` on parser-
    // created open Declarative Shadow DOM lazily binds the ShadowRoot before native `submit` fires.
    if (typeof HTMLFormElement === 'undefined' || !HTMLFormElement.prototype) return;
    const origFormSubmit = HTMLFormElement.prototype.submit;
    if (typeof origFormSubmit === 'function') {
      patchedFormSubmit = function (this: HTMLFormElement): void {
        let shouldProceedNative = true;
        try {
          shouldProceedNative = prepareFormSubmission(this, null, null);
        } catch {
          // ignore malformed form access
        }
        if (!shouldProceedNative) return;
        return origFormSubmit.call(this);
      };
      HTMLFormElement.prototype.submit = patchedFormSubmit;
    }
    const origReqSubmit = HTMLFormElement.prototype.requestSubmit;
    if (typeof origReqSubmit === 'function') {
      patchedFormRequestSubmit = function (
        this: HTMLFormElement,
        submitter?: HTMLElement | null
      ): void {
        try {
          const root = typeof this.getRootNode === 'function' ? this.getRootNode() : null;
          if (isShadowRootNode(root)) {
            attachShadowRootListeners(root);
          }
        } catch {
          // ignore
        }
        return arguments.length === 0
          ? origReqSubmit.call(this)
          : origReqSubmit.call(this, submitter);
      };
      HTMLFormElement.prototype.requestSubmit = patchedFormRequestSubmit;
    }
  };

  return {
    onSubmitEvent,
    handleModifierFormSubmission,
    clearModifierEnterPending: () => {
      modifierEnterPending = false;
    },
    handleDocumentKeydown,
    markClosedShadowKeydown,
    installFormPrototypePatches,
  };
}
