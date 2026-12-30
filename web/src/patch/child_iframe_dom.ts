/**
 * DOM prototype hooks and `about:srcdoc` `MutationObserver` helper for `child_iframe_patch.ts`.
 * - Watches `{ childList: true, subtree: true, attributes: true, attributeFilter: ['srcdoc'] }`
 *   on `rootWin.document` and recursively patched same-origin child windows so inline `<script>`
 *   tags inside `<iframe srcdoc="...">` are bridged in the microtask BEFORE async `srcdoc` parsing
 *   (fixing Gecko/Firefox Bug 1426979/1293277 where `about:srcdoc` does not inherit the SW controller).
 * - Strictly Fail-Closed: skips non-HTML iframes, disconnected elements, opaque `sandbox` iframes
 *   lacking `allow-same-origin`, and any frame rejected by `isPatchableSameOriginChildWindow`.
 */

export interface SavedDescriptor {
  hadOwn: boolean;
  desc: PropertyDescriptor | undefined;
}

export function captureOwnDescriptor(obj: object, prop: string): SavedDescriptor {
  return {
    hadOwn: Object.prototype.hasOwnProperty.call(obj, prop),
    desc: Object.getOwnPropertyDescriptor(obj, prop),
  };
}

export function restoreOwnDescriptor(obj: object, prop: string, saved: SavedDescriptor): void {
  try {
    if (saved.hadOwn && saved.desc) {
      Object.defineProperty(obj, prop, saved.desc);
    } else {
      delete (obj as Record<string, unknown>)[prop];
    }
  } catch {
    // ignore non-configurable environments
  }
}

export const SRCDOC_MO_OPTIONS: MutationObserverInit = {
  childList: true,
  subtree: true,
  attributes: true,
  attributeFilter: ['srcdoc'],
};

export interface IframePrototypeHookResult {
  origGetCW?: () => Window | null;
  IframeCtor?: typeof HTMLIFrameElement;
  restoreProto: () => void;
}

export function hookIframePrototype(
  win: Window,
  hookedPrototypes: WeakSet<object>,
  patchChildWindow: (cw: Window | null | undefined) => void
): IframePrototypeHookResult {
  const IframeCtor = (win as unknown as { HTMLIFrameElement?: typeof HTMLIFrameElement })
    .HTMLIFrameElement;
  const iframeProto = IframeCtor?.prototype;
  if (!iframeProto) {
    return { IframeCtor, restoreProto: () => {} };
  }
  const cwDesc = Object.getOwnPropertyDescriptor(iframeProto, 'contentWindow');
  const origGetCW = cwDesc?.get as (() => Window | null) | undefined;
  if (hookedPrototypes.has(iframeProto)) {
    return { origGetCW, IframeCtor, restoreProto: () => {} };
  }
  hookedPrototypes.add(iframeProto);

  let patchedCW = false;
  if (origGetCW && cwDesc?.configurable) {
    try {
      Object.defineProperty(iframeProto, 'contentWindow', {
        configurable: true,
        enumerable: cwDesc.enumerable ?? true,
        get(this: HTMLIFrameElement) {
          const cw = origGetCW.call(this);
          patchChildWindow(cw);
          return cw;
        },
      });
      patchedCW = true;
    } catch {
      // ignore non-configurable environments
    }
  }

  const cdDesc = Object.getOwnPropertyDescriptor(iframeProto, 'contentDocument');
  const origGetCD = cdDesc?.get as (() => Document | null) | undefined;
  let patchedCD = false;
  if (origGetCD && cdDesc?.configurable) {
    try {
      Object.defineProperty(iframeProto, 'contentDocument', {
        configurable: true,
        enumerable: cdDesc.enumerable ?? true,
        get(this: HTMLIFrameElement) {
          const cd = origGetCD.call(this);
          if (cd) {
            try {
              patchChildWindow(cd.defaultView);
            } catch {
              // ignore
            }
          }
          return cd;
        },
      });
      patchedCD = true;
    } catch {
      // ignore non-configurable environments
    }
  }

  const restoreProto = () => {
    hookedPrototypes.delete(iframeProto);
    if (patchedCW && cwDesc) {
      try {
        Object.defineProperty(iframeProto, 'contentWindow', cwDesc);
      } catch {
        // ignore
      }
    }
    if (patchedCD && cdDesc) {
      try {
        Object.defineProperty(iframeProto, 'contentDocument', cdDesc);
      } catch {
        // ignore
      }
    }
  };

  return { origGetCW, IframeCtor, restoreProto };
}

export function makeCaptureLoadHandler(
  IframeCtor: typeof HTMLIFrameElement | undefined,
  origGetCW: (() => Window | null) | undefined,
  patchChildWindow: (cw: Window | null | undefined) => void
): (ev: Event) => void {
  return (ev: Event) => {
    const tgt = ev.target;
    if (!tgt || !IframeCtor || !(tgt instanceof IframeCtor)) return;
    try {
      const cw = origGetCW ? origGetCW.call(tgt) : (tgt as HTMLIFrameElement).contentWindow;
      patchChildWindow(cw);
    } catch {
      // ignore cross-origin frames
    }
  };
}

/**
 * Hooks `Document.prototype.{open,write,writeln}` on a child realm so explicit `d.open(); d.write(...)`
 * (WHATWG §8.4.5.2) and implicit-open `d.write(...)` (WHATWG §8.4.5.3) immediately re-arm capture
 * `load`, `pagehide`, and the child's `srcdoc` `MutationObserver`.
 */
export function hookChildDocumentWriteReattach(
  childWin: Window,
  reattachListeners: (forceScan?: boolean) => void
): (() => void) | null {
  const ChildDocCtor = (childWin as unknown as { Document?: typeof Document }).Document;
  const docProto = ChildDocCtor?.prototype;
  if (!docProto) return null;

  const docMethodRestorers: Array<() => void> = [];
  for (const methodName of ['open', 'write', 'writeln'] as const) {
    const origMethod = docProto[methodName] as ((...a: unknown[]) => unknown) | undefined;
    if (typeof origMethod !== 'function') continue;
    const origDesc = captureOwnDescriptor(docProto, methodName);
    try {
      Object.defineProperty(docProto, methodName, {
        configurable: true,
        writable: true,
        value: function (this: Document, ...args: unknown[]) {
          const ret = Reflect.apply(origMethod, this, args);
          if (methodName !== 'open' || args.length <= 2) {
            reattachListeners(methodName !== 'open');
          }
          return ret;
        },
      });
      docMethodRestorers.push(() => {
        restoreOwnDescriptor(docProto, methodName, origDesc);
      });
    } catch {
      // ignore non-configurable Document.prototype methods
    }
  }
  if (docMethodRestorers.length === 0) return null;
  return () => {
    for (const restoreFn of docMethodRestorers) {
      restoreFn();
    }
  };
}

/**
 * Returns true if the iframe carries a `sandbox` attribute without the `allow-same-origin` token
 * (WHATWG HTML §4.8.5: forces a unique opaque origin that MUST NOT be touched).
 */
export function hasOpaqueSandboxAttr(el: Element): boolean {
  try {
    if (typeof el.hasAttribute !== 'function' || !el.hasAttribute('sandbox')) {
      return false;
    }
    const raw = typeof el.getAttribute === 'function' ? el.getAttribute('sandbox') : '';
    const tokens = String(raw || '')
      .trim()
      .split(/[\t\n\f\r ]+/);
    for (let i = 0; i < tokens.length; i++) {
      if (tokens[i].toLowerCase() === 'allow-same-origin') {
        return false;
      }
    }
    return true;
  } catch {
    return true;
  }
}

function isHtmlIframeElement(
  node: unknown,
  IframeCtor: typeof HTMLIFrameElement | undefined,
  rootIframeCtor: typeof HTMLIFrameElement | undefined
): node is HTMLIFrameElement {
  if (!node || typeof node !== 'object') return false;
  if (typeof IframeCtor === 'function' || typeof rootIframeCtor === 'function') {
    return (
      (typeof IframeCtor === 'function' && node instanceof IframeCtor) ||
      (typeof rootIframeCtor === 'function' && node instanceof rootIframeCtor)
    );
  }
  const el = node as { nodeType?: number; tagName?: string; namespaceURI?: string | null };
  return (
    el.nodeType === 1 &&
    String(el.tagName || '').toUpperCase() === 'IFRAME' &&
    (!el.namespaceURI || el.namespaceURI === 'http://www.w3.org/1999/xhtml')
  );
}

export interface SrcdocObserverHandle {
  reattach: (forceScan?: boolean) => void;
  disconnect: () => void;
}

export interface SrcdocObserverOptions {
  targetWin: Window;
  rootWin: Window;
  IframeCtor: typeof HTMLIFrameElement | undefined;
  rootIframeCtor: typeof HTMLIFrameElement | undefined;
  origGetCW: (() => Window | null) | undefined;
  isPatchable: (cw: Window | null | undefined, parentWin: Window) => cw is Window;
  patchChildWindow: (cw: Window | null | undefined) => void;
  deferAttach?: boolean;
}

function resolveMutationObserverCtor(
  targetWin: Window,
  rootWin: Window
): typeof MutationObserver | undefined {
  const targetCtor = (targetWin as unknown as { MutationObserver?: typeof MutationObserver })
    .MutationObserver;
  if (typeof targetCtor === 'function') return targetCtor;
  const rootCtor = (rootWin as unknown as { MutationObserver?: typeof MutationObserver })
    .MutationObserver;
  if (typeof rootCtor === 'function') return rootCtor;
  return typeof MutationObserver === 'function' ? MutationObserver : undefined;
}

export function installSrcdocMutationObserver(opts: SrcdocObserverOptions): SrcdocObserverHandle {
  const {
    targetWin,
    rootWin,
    IframeCtor,
    rootIframeCtor,
    origGetCW,
    isPatchable,
    patchChildWindow,
  } = opts;
  const targetWinRef = typeof WeakRef === 'function' ? new WeakRef(targetWin) : null;
  const getTargetWin = (): Window | undefined => (targetWinRef ? targetWinRef.deref() : targetWin);

  let observer: MutationObserver | null = null;
  let observedDoc: Document | null = null;
  let observedNode: Node | null = null;
  let disconnected = false;

  const tryPatchSrcdocIframe = (node: unknown): void => {
    if (disconnected || !isHtmlIframeElement(node, IframeCtor, rootIframeCtor)) return;
    try {
      if (node.isConnected === false) return;
      if (typeof node.hasAttribute !== 'function' || !node.hasAttribute('srcdoc')) return;
      if (hasOpaqueSandboxAttr(node)) return;
      const cw =
        origGetCW && typeof IframeCtor === 'function' && node instanceof IframeCtor
          ? origGetCW.call(node)
          : node.contentWindow;
      if (!isPatchable(cw, rootWin)) return;
      patchChildWindow(cw);
    } catch {
      // Fail-Closed: ignore cross-origin or sandboxed-opaque iframes
    }
  };

  const inspectSubtreeNode = (node: unknown): void => {
    if (disconnected || !node || typeof node !== 'object') return;
    if (isHtmlIframeElement(node, IframeCtor, rootIframeCtor)) {
      tryPatchSrcdocIframe(node);
      return;
    }
    const container = node as { querySelectorAll?: (sel: string) => ArrayLike<Element> };
    if (typeof container.querySelectorAll !== 'function') return;
    try {
      const iframes = container.querySelectorAll('iframe[srcdoc]');
      for (let i = 0; i < iframes.length; i++) {
        tryPatchSrcdocIframe(iframes[i]);
      }
    } catch {
      // ignore
    }
  };

  const processRecords = (records: MutationRecord[]): void => {
    if (disconnected) return;
    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      if (rec.type === 'attributes') {
        if (
          rec.attributeName === 'srcdoc' &&
          (rec.attributeNamespace === null || rec.attributeNamespace === undefined)
        ) {
          tryPatchSrcdocIframe(rec.target);
        }
        continue;
      }
      if (rec.type === 'childList' && rec.addedNodes) {
        for (let j = 0; j < rec.addedNodes.length; j++) {
          inspectSubtreeNode(rec.addedNodes[j]);
        }
      }
    }
  };

  const detachCurrentObserver = (flushPending: boolean): void => {
    const obs = observer;
    observer = null;
    observedDoc = null;
    observedNode = null;
    if (!obs) return;
    let pending: MutationRecord[] = [];
    if (flushPending && typeof obs.takeRecords === 'function') {
      try {
        pending = obs.takeRecords();
      } catch {
        pending = [];
      }
    }
    try {
      obs.disconnect();
    } catch {
      // ignore
    }
    if (pending.length > 0) {
      try {
        processRecords(pending);
      } catch {
        // ignore
      }
    }
  };

  const disconnect = (): void => {
    if (disconnected) return;
    disconnected = true;
    detachCurrentObserver(false);
  };

  const reattach = (forceScan = false): void => {
    if (disconnected) return;
    const win = getTargetWin();
    if (!win) {
      disconnect();
      return;
    }
    let doc: Document | null | undefined;
    try {
      if (win.closed) {
        disconnect();
        return;
      }
      doc = win.document;
    } catch {
      return;
    }
    if (!doc) return;

    const nextTarget: Node = doc.documentElement || doc;
    const targetStillValid =
      observer !== null &&
      observedDoc === doc &&
      (observedNode === doc || (observedNode === nextTarget && observedNode.isConnected !== false));

    if (!targetStillValid) {
      detachCurrentObserver(true);
      const TargetMO = resolveMutationObserverCtor(win, rootWin);
      if (TargetMO) {
        try {
          const obs = new TargetMO(processRecords);
          obs.observe(nextTarget, SRCDOC_MO_OPTIONS);
          observer = obs;
          observedDoc = doc;
          observedNode = nextTarget;
        } catch {
          detachCurrentObserver(false);
        }
      }
      inspectSubtreeNode(doc);
      return;
    }

    if (forceScan) {
      inspectSubtreeNode(doc);
    }
  };

  if (!opts.deferAttach) {
    reattach(true);
  }

  return { reattach, disconnect };
}
