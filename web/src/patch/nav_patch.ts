import { toAsciiLower } from '../shared/http_headers';
import { resolvePortalPopupUrl, rewriteBackendUrl } from '../shared/url_rewrite';
import {
  createSafeAttrOps,
  createWebKitWorkerDedupeState,
  dedupeWebKitWorkerUrl,
  findClickedFormSubmitter,
  findClickedLink,
  getLinkRawHref,
  hasExistingNamedAppFrame,
  hasRelToken,
  hasWindowOpenNoopenerFeature,
  isShadowRootNode,
  isWebKitEngine,
  resolveNavigableTargetKind,
  serializeGetFormActionUrl,
  setLinkHrefAttr,
  stripRelToken,
  toAbsoluteUrl,
  toExternalHttpUrl,
  toSameOriginGatewaySubTarget,
  type NavigableTargetKind,
  type SafeAttrOps,
  type WebKitWorkerDedupeState,
} from './nav_dom_helpers';
import {
  createSwNavBridge,
  installAppFrameRouteSync,
  installIframeSrcPatch,
  installWorkerConstructorPatches,
  type SwNavBridge,
} from './nav_download_worker';
import { createFormNavController, type FormNavController } from './nav_forms';
import {
  makeRewriteCtx,
  type PrivateSWHandle,
  type RuntimePatchConfig,
} from './types';

export {
  createWebKitWorkerDedupeState,
  dedupeWebKitWorkerUrl,
  hasExistingNamedAppFrame,
  hasWindowOpenNoopenerFeature,
  isWebKitEngine,
  resolveNavigableTargetKind,
  serializeGetFormActionUrl,
  stripRelToken,
  type NavigableTargetKind,
  type WebKitWorkerDedupeState,
};

interface AnchorNavContext {
  cfg: RuntimePatchConfig;
  swHandle: PrivateSWHandle | null;
  attrOps: SafeAttrOps;
  isDirectAppFrame: boolean;
  resolveBaseTarget: () => string;
  isNamedSelf: (kind: NavigableTargetKind, rawTarget: string) => boolean;
  origWindowOpen: typeof window.open;
  openNamedFrameFailClosed: (
    absUrl: string,
    rawTarget: string,
    ctx: ReturnType<typeof makeRewriteCtx>
  ) => void;
  swBridge: SwNavBridge;
}

function handleNewContextAnchor(
  anchor: Element,
  effectiveHref: string,
  rawHrefAttr: string,
  isBlankHref: boolean,
  ev: MouseEvent | null,
  ctx: ReturnType<typeof makeRewriteCtx>,
  nav: AnchorNavContext
): boolean {
  const popup = resolvePortalPopupUrl(effectiveHref, ctx);
  if (popup) {
    ev?.preventDefault();
    nav.origWindowOpen(popup, '_blank', 'noopener');
    return true;
  }
  const rewrittenSame = rewriteBackendUrl(effectiveHref, ctx);
  if (toSameOriginGatewaySubTarget(rewrittenSame, nav.cfg, true) !== null) {
    // Fail-Closed: never open a bare sandbox origin tab when Portal popup URL is unavailable.
    if (ev) {
      ev.preventDefault();
      nav.origWindowOpen(rewrittenSame, '_self');
      return true;
    }
    if (!isBlankHref && rewrittenSame !== rawHrefAttr) {
      setLinkHrefAttr(anchor, rewrittenSame, nav.attrOps);
    }
    nav.attrOps.setAttr(anchor, 'target', '_self');
    return false;
  }
  return false;
}

function handleNamedFrameAnchor(
  anchor: Element,
  rewritten: string,
  rawTarget: string,
  kind: NavigableTargetKind,
  ev: MouseEvent | null,
  ctx: ReturnType<typeof makeRewriteCtx>,
  nav: AnchorNavContext
): boolean {
  const subTarget = toSameOriginGatewaySubTarget(rewritten, nav.cfg);
  if (!subTarget) return false;
  const sameFrame = nav.isNamedSelf(kind, rawTarget);
  const suppressesReferrer =
    hasRelToken(nav.attrOps.getAttr(anchor, 'rel'), 'noreferrer') ||
    toAsciiLower(nav.attrOps.getAttr(anchor, 'referrerpolicy') || '') === 'no-referrer';
  if (suppressesReferrer) {
    ev?.preventDefault();
    const absUrl = toAbsoluteUrl(rewritten, document.baseURI || location.href);
    void nav.swBridge.sendChildNavExpectation(subTarget, 'GET', true, sameFrame).then(() => {
      nav.openNamedFrameFailClosed(absUrl, rawTarget, ctx);
    });
    return true;
  }
  void nav.swBridge.sendChildNavExpectation(subTarget, 'GET', false, sameFrame);
  return false;
}

/**
 * Unified anchor navigation handler shared by bubble-phase `click`/`auxclick` (light & Shadow DOM),
 * detached `HTMLAnchorElement.prototype.click()`, and detached `HTMLAnchorElement.prototype.dispatchEvent()`.
 * Returns `true` when navigation was handled/suppressed so callers skip native activation.
 */
function handleAnchorNavigationImpl(
  anchor: Element,
  ev: MouseEvent | null,
  isAuxClick: boolean,
  nav: AnchorNavContext
): boolean {
  const rawHrefAttr = getLinkRawHref(anchor, nav.attrOps);
  if (rawHrefAttr === null) return false;
  const isBlankHref = rawHrefAttr.trim() === '';
  const effectiveHref = isBlankHref ? document.baseURI || location.href : rawHrefAttr;

  const ctx = makeRewriteCtx(nav.cfg);
  const hasDownload = nav.attrOps.hasAttr(anchor, 'download');
  const isHashOnly = !isBlankHref && rawHrefAttr.trim().startsWith('#');
  const isModifierNewContext =
    isAuxClick || Boolean(ev && (ev.ctrlKey || ev.metaKey || ev.shiftKey));

  if (!isModifierNewContext && hasDownload && !isHashOnly) {
    const subTarget = toSameOriginGatewaySubTarget(effectiveHref, nav.cfg);
    if (subTarget && nav.swHandle) {
      ev?.preventDefault();
      nav.swBridge.triggerSwStreamingDownload(subTarget, nav.attrOps.getAttr(anchor, 'download') || '');
      return true;
    }
  }

  const rawTarget = nav.attrOps.getAttr(anchor, 'target') || nav.resolveBaseTarget();
  const kind = resolveNavigableTargetKind(
    rawTarget,
    hasExistingNamedAppFrame(rawTarget, undefined, nav.attrOps)
  );
  if (kind === 'escape_parent') {
    nav.attrOps.setAttr(anchor, 'target', '_self');
  }

  if (isModifierNewContext || (!hasDownload && kind === 'new_context')) {
    return handleNewContextAnchor(anchor, effectiveHref, rawHrefAttr, isBlankHref, ev, ctx, nav);
  }
  if (isHashOnly) return false;

  const rewritten = rewriteBackendUrl(effectiveHref, ctx);
  if (!isBlankHref && rewritten !== rawHrefAttr) {
    setLinkHrefAttr(anchor, rewritten, nav.attrOps);
  }

  // Portal's strict Fail-Closed CSP (`frame-src <sandboxOrigin>`) blocks navigating the root
  // `appFrame` to any external origin. Redirect same-frame external HTTP(S) links to `_blank`.
  const targetsSelf =
    kind === 'same_frame' || kind === 'escape_parent' || nav.isNamedSelf(kind, rawTarget);
  if (nav.isDirectAppFrame && !ev?.altKey && targetsSelf) {
    const extHref = toExternalHttpUrl(rewritten);
    if (extHref) {
      ev?.preventDefault();
      nav.origWindowOpen(extHref, '_blank', 'noopener,noreferrer');
      return true;
    }
  }

  if (kind === 'existing_named_frame' && nav.swHandle) {
    return handleNamedFrameAnchor(anchor, rewritten, rawTarget, kind, ev, ctx, nav);
  }
  return false;
}

function resolveDispatchableLinkClick(
  el: Element,
  ev: Event,
  isWebKit: boolean
): { mouseEv: MouseEvent; isAuxClick: boolean } | null {
  if (!ev || typeof ev !== 'object') return null;
  if (el.isConnected && ev.bubbles && ev.cancelable) return null;
  const isMouseEv =
    (typeof MouseEvent === 'function' && ev instanceof MouseEvent) || 'button' in ev;
  const isClick = ev.type === 'click';
  const isAuxClick = ev.type === 'auxclick';
  if (!((isMouseEv && (isClick || isAuxClick)) || (isWebKit && isClick))) return null;
  const mouseEv = ev as MouseEvent;
  const btnOk =
    mouseEv.button === (isAuxClick ? 1 : 0) ||
    (!isAuxClick && isWebKit && mouseEv.button === undefined);
  if (mouseEv.defaultPrevented || !btnOk) return null;
  return { mouseEv, isAuxClick };
}

function resolveCancelableListenTarget(el: Element, ev: Event): EventTarget | null {
  const rawRoot = ev.bubbles && typeof el.getRootNode === 'function' ? el.getRootNode() : el;
  if (
    rawRoot &&
    typeof (rawRoot as EventTarget).addEventListener === 'function' &&
    typeof (rawRoot as EventTarget).removeEventListener === 'function'
  ) {
    return rawRoot as EventTarget;
  }
  if (typeof el.addEventListener === 'function' && typeof el.removeEventListener === 'function') {
    return el;
  }
  return null;
}

function installLinkPrototypePatches(
  isWebKit: boolean,
  handledPointerEvents: WeakSet<Event>,
  handleAnchorNavigation: (anchor: Element, ev: MouseEvent | null, isAuxClick: boolean) => boolean
): void {
  // Support detached programmatic `a.click()` and synthetic `dispatchEvent(click|auxclick)` across
  // all link element prototypes (`<a>`, `<area>`, `<svg><a>`) with zero overhead on other EventTargets.
  if (typeof HTMLAnchorElement !== 'undefined' && HTMLAnchorElement.prototype) {
    const origAnchorClick = HTMLAnchorElement.prototype.click;
    if (typeof origAnchorClick === 'function') {
      HTMLAnchorElement.prototype.click = function (this: HTMLAnchorElement): void {
        if (!this.isConnected && handleAnchorNavigation(this, null, false)) {
          return;
        }
        return origAnchorClick.call(this);
      };
    }
  }

  const patchCtorDispatch = (ctor: { prototype?: EventTarget } | undefined): void => {
    const proto = ctor?.prototype;
    if (!proto || typeof proto.dispatchEvent !== 'function') return;
    const origDispatch = proto.dispatchEvent;
    const wrappedDispatch = function (this: Element, ev: Event): boolean {
      const match = resolveDispatchableLinkClick(this, ev, isWebKit);
      if (!match) {
        return origDispatch.call(this, ev);
      }
      // For cancelable detached/non-bubbling events, attach a temporary end-of-target listener
      // so the link's own `e.preventDefault()` handlers run first. For non-cancelable events,
      // intercept before `origDispatch` to guarantee Fail-Closed zero leaks.
      if (ev.cancelable) {
        const listenTarget = resolveCancelableListenTarget(this, ev);
        if (listenTarget) {
          const onTarget = (e: Event) => {
            if (e !== ev || handledPointerEvents.has(e) || e.defaultPrevented) return;
            handledPointerEvents.add(e);
            handleAnchorNavigation(this, e as MouseEvent, match.isAuxClick);
          };
          listenTarget.addEventListener(ev.type, onTarget, false);
          try {
            return origDispatch.call(this, ev);
          } finally {
            listenTarget.removeEventListener(ev.type, onTarget, false);
          }
        }
      }
      handledPointerEvents.add(ev);
      if (handleAnchorNavigation(this, match.mouseEv, match.isAuxClick)) {
        return false;
      }
      return origDispatch.call(this, ev);
    };
    try {
      Object.defineProperty(proto, 'dispatchEvent', {
        configurable: true,
        writable: true,
        value: wrappedDispatch,
      });
    } catch {
      proto.dispatchEvent = wrappedDispatch;
    }
  };

  patchCtorDispatch(typeof HTMLAnchorElement !== 'undefined' ? HTMLAnchorElement : undefined);
  patchCtorDispatch(typeof HTMLAreaElement !== 'undefined' ? HTMLAreaElement : undefined);
  patchCtorDispatch(typeof SVGAElement !== 'undefined' ? SVGAElement : undefined);
}

function installWindowOpenPatch(nav: AnchorNavContext): void {
  window.open = function (url?: string | URL, target?: string, features?: string): Window | null {
    const rawUrl = url === undefined ? '' : String(url);
    const rawTarget = target === undefined ? '' : String(target);
    const rawFeatures = features === undefined ? undefined : String(features);
    if (!rawUrl) {
      return nav.origWindowOpen(rawUrl, rawTarget, rawFeatures);
    }

    const ctx = makeRewriteCtx(nav.cfg);
    const baseKind: NavigableTargetKind =
      rawTarget === ''
        ? 'new_context'
        : resolveNavigableTargetKind(
            rawTarget,
            hasExistingNamedAppFrame(rawTarget, undefined, nav.attrOps)
          );
    const featuresForcesNewCtx = hasWindowOpenNoopenerFeature(rawFeatures);
    // HTML §7.1.2.1: `_self`, `_parent`, `_top` take precedence over `noopener`/`noreferrer`;
    // `noopener`/`noreferrer` only forces a new browsing context for named targets (notably Gecko).
    const kind: NavigableTargetKind =
      baseKind === 'existing_named_frame' && featuresForcesNewCtx ? 'new_context' : baseKind;

    if (kind === 'new_context') {
      const popup = resolvePortalPopupUrl(rawUrl, ctx);
      if (popup) {
        const popupTarget =
          rawTarget && !featuresForcesNewCtx && toAsciiLower(rawTarget) !== '_blank'
            ? rawTarget
            : '_blank';
        return nav.origWindowOpen(popup, popupTarget, rawFeatures);
      }
      const rewritten = rewriteBackendUrl(rawUrl, ctx);
      if (toSameOriginGatewaySubTarget(rewritten, nav.cfg, true) !== null) {
        // Fail-Closed: never open a bare sandbox origin tab when Portal popup URL is unavailable.
        return nav.origWindowOpen(rewritten, '_self');
      }
      return nav.origWindowOpen(rawUrl, rawTarget, rawFeatures);
    }

    const rewritten = rewriteBackendUrl(rawUrl, ctx);
    if (kind === 'same_frame' || kind === 'escape_parent' || nav.isNamedSelf(kind, rawTarget)) {
      if (nav.isDirectAppFrame) {
        const extHref = toExternalHttpUrl(rewritten);
        if (extHref) {
          return nav.origWindowOpen(extHref, '_blank', 'noopener,noreferrer');
        }
      }
      return nav.origWindowOpen(rewritten, '_self', rawFeatures);
    }

    // kind === 'existing_named_frame'
    const subTarget = toSameOriginGatewaySubTarget(rewritten, nav.cfg);
    if (subTarget && nav.swHandle) {
      void nav.swBridge.sendChildNavExpectation(subTarget, 'GET', false);
    }
    return nav.origWindowOpen(rewritten, rawTarget, rawFeatures);
  };
}

function installShadowAndDocumentNavListeners(
  attrOps: SafeAttrOps,
  isWebKit: boolean,
  handledPointerEvents: WeakSet<Event>,
  handleAnchorNavigation: (anchor: Element, ev: MouseEvent | null, isAuxClick: boolean) => boolean,
  formCtrl: FormNavController
): (sr: ShadowRoot) => void {
  const attachedShadowRoots = new WeakSet<ShadowRoot>();

  const attachShadowRootsFromEvent = (ev: Event): void => {
    if (typeof ev.composedPath !== 'function') return;
    for (const node of ev.composedPath()) {
      if (isShadowRootNode(node)) {
        attachShadowRootListeners(node);
      }
    }
  };

  const handlePointerEvent = (
    ev: MouseEvent,
    isAuxClick: boolean,
    boundaryRoot?: ShadowRoot
  ): void => {
    // Always scan `composedPath()` (including at closed ShadowRoots) so nested open Declarative
    // Shadow DOM inside a closed ShadowRoot is discovered before native `submit` fires.
    attachShadowRootsFromEvent(ev);
    const btnOk =
      ev.button === (isAuxClick ? 1 : 0) || (!isAuxClick && isWebKit && ev.button === undefined);
    if (handledPointerEvents.has(ev) || ev.defaultPrevented || !btnOk) {
      return;
    }
    const anchor = findClickedLink(ev, attrOps, boundaryRoot);
    if (anchor) {
      handledPointerEvents.add(ev);
      handleAnchorNavigation(anchor, ev, isAuxClick);
      return;
    }
    if (!isAuxClick && (ev.ctrlKey || ev.metaKey || ev.shiftKey)) {
      const match = findClickedFormSubmitter(ev, attrOps, boundaryRoot);
      if (match) {
        handledPointerEvents.add(ev);
        formCtrl.clearModifierEnterPending();
        formCtrl.handleModifierFormSubmission(match.form, match.submitter, ev);
      }
    }
  };

  const attachShadowRootListeners = (sr: ShadowRoot): void => {
    if (attachedShadowRoots.has(sr) || typeof sr.addEventListener !== 'function') return;
    attachedShadowRoots.add(sr);
    const isOpen = (sr as { mode?: string }).mode === 'open';
    const onShadowClick = (ev: Event) => handlePointerEvent(ev as MouseEvent, false, sr);
    const onShadowAuxClick = (ev: Event) => handlePointerEvent(ev as MouseEvent, true, sr);
    const onShadowKeydown = (ev: Event) => {
      attachShadowRootsFromEvent(ev);
      formCtrl.markClosedShadowKeydown(ev);
    };
    sr.addEventListener('submit', formCtrl.onSubmitEvent, false);
    if (!isOpen) {
      sr.addEventListener('click', onShadowClick, false);
      sr.addEventListener('auxclick', onShadowAuxClick, false);
      sr.addEventListener('keydown', onShadowKeydown, false);
    }
    // Re-append our bubble listeners on the next microtask so component-delegated listeners
    // registered synchronously right after `attachShadow()` always run first.
    if (typeof sr.removeEventListener === 'function' && typeof queueMicrotask === 'function') {
      queueMicrotask(() => {
        try {
          sr.removeEventListener('submit', formCtrl.onSubmitEvent, false);
          sr.addEventListener('submit', formCtrl.onSubmitEvent, false);
          if (!isOpen) {
            sr.removeEventListener('click', onShadowClick, false);
            sr.addEventListener('click', onShadowClick, false);
            sr.removeEventListener('auxclick', onShadowAuxClick, false);
            sr.addEventListener('auxclick', onShadowAuxClick, false);
          }
        } catch {
          // ignore
        }
      });
    }
  };

  // Wrap `Element.prototype.attachShadow` (chaining cleanly with `object_embed_patch.ts`).
  if (
    typeof Element !== 'undefined' &&
    Element.prototype &&
    typeof Element.prototype.attachShadow === 'function'
  ) {
    const origAttachShadow = Element.prototype.attachShadow;
    try {
      Object.defineProperty(Element.prototype, 'attachShadow', {
        configurable: true,
        writable: true,
        value: function (this: Element, ...args: [ShadowRootInit]): ShadowRoot {
          const sr = origAttachShadow.apply(this, args);
          if (sr) attachShadowRootListeners(sr);
          return sr;
        },
      });
    } catch {
      // ignore non-configurable environments
    }
  }

  // Bubble phase so SPA routers calling `ev.preventDefault()` run first.
  document.addEventListener('click', (ev: MouseEvent) => handlePointerEvent(ev, false), false);
  document.addEventListener('auxclick', (ev: MouseEvent) => handlePointerEvent(ev, true), false);
  document.addEventListener(
    'keydown',
    (ev: KeyboardEvent) => {
      attachShadowRootsFromEvent(ev);
      formCtrl.handleDocumentKeydown(ev);
    },
    false
  );

  const submitTarget = typeof window.addEventListener === 'function' ? window : document;
  submitTarget.addEventListener('submit', formCtrl.onSubmitEvent, false);

  return attachShadowRootListeners;
}

export function installNavigationPatch(
  cfg: RuntimePatchConfig,
  swHandle: PrivateSWHandle | null = null,
  notifyPortalSwEvicted?: () => void
): void {
  const attrOps = createSafeAttrOps(true);
  const isWebKit = isWebKitEngine();
  const handledPointerEvents = new WeakSet<Event>();
  const resolveBaseTarget = (): string =>
    typeof document.querySelector === 'function'
      ? attrOps.getAttr(document.querySelector('base[target]'), 'target') || ''
      : '';
  const isDirectAppFrame = Boolean(
    window.parent && window.parent !== window && window.parent === window.top
  );
  const origWindowOpen = window.open.bind(window);
  const isNamedSelf = (kind: NavigableTargetKind, rawTarget: string): boolean =>
    kind === 'existing_named_frame' &&
    typeof window.name === 'string' &&
    window.name !== '' &&
    window.name === rawTarget;

  const openNamedFrameFailClosed = (
    absUrl: string,
    rawTarget: string,
    ctx: ReturnType<typeof makeRewriteCtx>
  ): void => {
    if (hasExistingNamedAppFrame(rawTarget, undefined, attrOps)) {
      origWindowOpen(absUrl, rawTarget);
      return;
    }
    // Fail-Closed: target frame disappeared or was renamed during the SW ACK wait.
    const popup = resolvePortalPopupUrl(absUrl, ctx);
    if (popup) {
      origWindowOpen(popup, '_blank', 'noopener');
      return;
    }
    origWindowOpen(absUrl, '_self');
  };

  const swBridge = createSwNavBridge(swHandle, notifyPortalSwEvicted);
  const navCtx: AnchorNavContext = {
    cfg,
    swHandle,
    attrOps,
    isDirectAppFrame,
    resolveBaseTarget,
    isNamedSelf,
    origWindowOpen,
    openNamedFrameFailClosed,
    swBridge,
  };
  const handleAnchorNavigation = (
    anchor: Element,
    ev: MouseEvent | null,
    isAuxClick: boolean
  ): boolean => handleAnchorNavigationImpl(anchor, ev, isAuxClick, navCtx);

  installWindowOpenPatch(navCtx);
  installLinkPrototypePatches(isWebKit, handledPointerEvents, handleAnchorNavigation);
  installIframeSrcPatch(cfg, swHandle, swBridge.sendChildNavExpectation);
  installWorkerConstructorPatches(cfg, swHandle, isWebKit);

  const formCtrl = createFormNavController({
    cfg,
    swHandle,
    attrOps,
    resolveBaseTarget,
    isNamedSelf,
    origWindowOpen,
    openNamedFrameFailClosed,
    sendChildNavExpectation: swBridge.sendChildNavExpectation,
  });
  const attachShadowRootListeners = installShadowAndDocumentNavListeners(
    attrOps,
    isWebKit,
    handledPointerEvents,
    handleAnchorNavigation,
    formCtrl
  );
  formCtrl.installFormPrototypePatches(attachShadowRootListeners);
  installAppFrameRouteSync(cfg, swHandle, isDirectAppFrame);
}
