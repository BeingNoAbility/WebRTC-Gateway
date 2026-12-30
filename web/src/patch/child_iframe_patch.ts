/**
 * Same-Origin Inherited Child Iframe Realm Compatibility Bridge (`about:blank` & `about:srcdoc`)
 * - Pure compatibility layer (zero security relaxation; strictly same-origin, non-opaque, blank/srcdoc realms).
 * - Works around Chromium's Service Worker platform limitation where dynamically created `about:blank`
 *   iframes (and `contentDocument.open()/write()/close()`) receive `navigator.serviceWorker.controller === null`,
 *   causing same-origin `fetch`/`XHR` to bypass the SW and hit the signaling server (404), while neither
 *   `about:blank` nor `srcdoc` passes through the SW HTML injector (leaving `document.cookie` empty and
 *   `new WebSocket()` hitting the signaling server directly for 403).
 * - Synchronously bridges `fetch`, `XMLHttpRequest`, `WebSocket`, `EventSource`, `document.cookie`,
 *   `cookieStore`, and `navigator.serviceWorker` stubbing onto same-origin `about:blank`/`about:srcdoc`
 *   child realms upon `HTMLIFrameElement.prototype.contentWindow` / `contentDocument` access and
 *   capture-phase `load`.
 * - Tracks bridge state per concrete Window realm (NOT per WindowProxy) so repeated `srcdoc` / `about:blank`
 *   reloads into the same `<iframe>` always bridge the fresh realm, supports clean `teardown()` when an
 *   initial `about:blank` navigates to a real same-origin HTTP document reusing the Window (WHATWG §7.5.2.2),
 *   and uses a single root `pagehide` dispatcher + `WeakRef` pruning for zero listener or realm leaks.
 */

import {
  extractRawSearch,
  hasUrlCredentials,
  isNonHttpScheme,
  rewriteBackendUrl,
} from '../shared/url_rewrite';
import { installBeaconPatch, type BeaconQuotaTracker } from './beacon_patch';
import type { AttachedCookieWindowHandle, CookieBridgeState } from './cookie_patch';
import { installEventSourcePatch } from './eventsource_patch';
import {
  isSameCanonicalRequestUrl,
  rebuildPatchedRequest,
} from './fetch_xhr_patch';
import {
  PATCHED_WORKER_SYM,
  makeRewriteCtxForWindow,
  resolveEffectiveBaseHref,
  type PrivateSWHandle,
  type RuntimePatchConfig,
} from './types';
import { installVirtualWebSocket, type VirtualWebSocketHandle } from './ws_client_patch';

export const CHILD_BRIDGE_KEY = '__P2P_GW_CHILD_BRIDGE__';

export interface ChildBridgeControl {
  teardown: () => void;
  reattachListeners: () => void;
  isCleanedUp?: () => boolean;
}

export interface ChildIframePatchDeps {
  parentWin?: Window;
  swHandle: PrivateSWHandle | null;
  cookieState: CookieBridgeState;
  notifyPortalSwEvicted: () => void;
  stubServiceWorker: (targetWin: Window) => (() => void) | void;
  onSocketCountChange?: (delta: number) => void;
  gatewayFetch?: typeof fetch;
  beaconQuota?: BeaconQuotaTracker;
}

interface SavedDescriptor {
  hadOwn: boolean;
  desc: PropertyDescriptor | undefined;
}

function runQuiet(fn?: (() => void) | null): void {
  try {
    fn?.();
  } catch {
    // ignore
  }
}

function captureOwnDescriptor(obj: object, prop: string): SavedDescriptor {
  return {
    hadOwn: Object.prototype.hasOwnProperty.call(obj, prop),
    desc: Object.getOwnPropertyDescriptor(obj, prop),
  };
}

function restoreOwnDescriptor(obj: object, prop: string, saved: SavedDescriptor): void {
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

function isBlankOrSrcdocHref(href: string): boolean {
  return (
    href === '' ||
    href === 'about:blank' ||
    href.startsWith('about:blank?') ||
    href.startsWith('about:blank#') ||
    href === 'about:srcdoc' ||
    href.startsWith('about:srcdoc?') ||
    href.startsWith('about:srcdoc#')
  );
}

function isPatchableChildHref(href: string, parentOrigin: string): boolean {
  if (isBlankOrSrcdocHref(href)) return true;
  // Defense-in-depth (A4-04): same-origin `blob:${parentOrigin}/...` iframes bypass the SW HTML
  // injector, so bridging them on capture-phase `load` / `contentWindow` access enables post-load
  // fetches/WS/cookies (note: synchronous inline scripts inside the blob HTML run before `load`
  // fires and cannot be intercepted from the parent window).
  return Boolean(parentOrigin) && parentOrigin !== 'null' && href.startsWith(`blob:${parentOrigin}/`);
}

/**
 * Checks whether `childWin` is a live, non-opaque, strictly same-origin `about:blank`,
 * `about:srcdoc`, or `blob:${parentOrigin}/` child realm that has neither run
 * `/__p2p_gw__/assets/patch.<hash>.js` nor already installed a child bridge on this concrete Window realm.
 * Never touches cross-origin, sandboxed-opaque (`origin === 'null'`), or real HTTP(S) child iframes.
 */
export function isPatchableSameOriginChildWindow(
  childWin: Window | null | undefined,
  parentWin: Window
): childWin is Window {
  if (!childWin || childWin === parentWin) return false;
  try {
    if (childWin.closed) return false;
    const parentOrigin =
      typeof parentWin.origin === 'string' && parentWin.origin
        ? parentWin.origin
        : parentWin.location?.origin || '';
    const childOrigin =
      typeof childWin.origin === 'string' && childWin.origin
        ? childWin.origin
        : childWin.location?.origin || '';
    if (!parentOrigin || parentOrigin === 'null' || childOrigin !== parentOrigin) {
      return false;
    }
    // Confirm real same-origin script access (throws SecurityError on cross-origin / opaque frames).
    void childWin.document;
    const href = String(childWin.location?.href || '');
    if (!isPatchableChildHref(href, parentOrigin)) {
      return false;
    }
    const rec = childWin as unknown as Record<string, unknown>;
    if (rec.__P2P_GW_PATCH_INSTALLED__ || rec[CHILD_BRIDGE_KEY]) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function isRequestObject(input: unknown, childWin: Window, parentWin: Window): input is Request {
  if (!input || typeof input !== 'object') return false;
  const ChildReq = (childWin as unknown as { Request?: typeof Request }).Request;
  const ParentReq = (parentWin as unknown as { Request?: typeof Request }).Request;
  if (ParentReq && input instanceof ParentReq) return true;
  if (ChildReq && input instanceof ChildReq) return true;
  return Object.prototype.toString.call(input) === '[object Request]';
}

function installChildFetchBridge(
  cfg: RuntimePatchConfig,
  childWin: Window,
  parentWin: Window
): () => void {
  if (typeof childWin.fetch !== 'function' || typeof parentWin.fetch !== 'function') {
    return () => {};
  }
  const origDesc = captureOwnDescriptor(childWin, 'fetch');
  const childOrigFetch = childWin.fetch.bind(childWin);
  const parentFetch = parentWin.fetch.bind(parentWin);
  const ParentRequest = (parentWin as unknown as { Request?: typeof Request }).Request ?? Request;
  const parentOrigin =
    typeof parentWin.origin === 'string' && parentWin.origin
      ? parentWin.origin
      : parentWin.location?.origin || '';

  const patchedChildFetch = function (
    input: RequestInfo | URL,
    init?: RequestInit
  ): Promise<Response> {
    try {
      const isReq = isRequestObject(input, childWin, parentWin);
      const rawUrl = isReq ? input.url : String(input);
      const ctx = makeRewriteCtxForWindow(cfg, childWin);
      const rewritten = rewriteBackendUrl(rawUrl, ctx);
      const baseHref = ctx.baseHref || parentWin.location.href;
      let absUrl: URL | null = null;
      try {
        absUrl = new URL(rewritten, baseHref);
      } catch {
        absUrl = null;
      }
      // Only bridge same-origin HTTP(S) requests through parentFetch; keep cross-origin,
      // `blob:`, `data:`, and non-HTTP URLs on the child's native fetch so SW cookie-sync
      // state is never pruned by local non-SW responses.
      if (
        !absUrl ||
        (absUrl.protocol !== 'http:' && absUrl.protocol !== 'https:') ||
        absUrl.origin !== parentOrigin
      ) {
        return childOrigFetch(input, init);
      }
      if (!isReq) {
        return parentFetch(absUrl.href, init);
      }
      if (isSameCanonicalRequestUrl(absUrl.href, input.url, baseHref)) {
        // Zero-buffering pass-through when URL did not change (A4-03): preserves streaming and
        // avoids Gecko's 0-byte ReadableStream body truncation in `new Request(url, { body })`.
        return parentFetch(input, init);
      }
      const rebuilt = rebuildPatchedRequest(
        absUrl.href,
        input,
        init,
        undefined,
        false,
        ParentRequest
      );
      return rebuilt instanceof Promise ? rebuilt.then((req) => parentFetch(req)) : parentFetch(rebuilt);
    } catch (err) {
      // Honor WHATWG Fetch contract: never throw synchronously.
      return Promise.reject(err);
    }
  };

  try {
    Object.defineProperty(childWin, 'fetch', {
      configurable: true,
      writable: true,
      value: patchedChildFetch,
    });
  } catch {
    try {
      (childWin as unknown as { fetch: typeof fetch }).fetch = patchedChildFetch;
    } catch {
      // ignore
    }
  }

  return () => {
    restoreOwnDescriptor(childWin, 'fetch', origDesc);
  };
}

function installChildXhrBridge(childWin: Window, parentWin: Window): () => void {
  const ParentXHR = (parentWin as unknown as { XMLHttpRequest?: typeof XMLHttpRequest })
    .XMLHttpRequest;
  if (typeof ParentXHR !== 'function' || !ParentXHR.prototype) {
    return () => {};
  }
  const origDesc = captureOwnDescriptor(childWin, 'XMLHttpRequest');
  const childWinRef = typeof WeakRef === 'function' ? new WeakRef(childWin) : null;

  // Subclassing ParentXHR gives `childWin.XMLHttpRequest` its own isolated `.prototype` so
  // child scripts/libraries monkey-patching `XMLHttpRequest.prototype.{open,send}` never
  // pollute `parentWin.XMLHttpRequest.prototype` and prototype interceptors are never shadowed.
  class ChildXMLHttpRequest extends ParentXHR {
    override open(
      method: string,
      url: string | URL,
      async?: boolean,
      username?: string | null,
      password?: string | null
    ): void {
      let resolvedUrl = String(url);
      if (resolvedUrl && !isNonHttpScheme(resolvedUrl)) {
        const fallbackHref = parentWin.document?.baseURI || parentWin.location.href;
        const win = childWinRef ? childWinRef.deref() : childWin;
        const baseHref = win ? resolveEffectiveBaseHref(win, fallbackHref) : fallbackHref;
        try {
          const parsed = new URL(resolvedUrl, baseHref);
          if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
            resolvedUrl = parsed.href;
          }
        } catch {
          // let super.open handle invalid URL syntax
        }
      }
      // W3C XHR WebIDL: `boolean async = true` — explicit `undefined` MUST default to `true`.
      const isAsync = async === undefined ? true : Boolean(async);
      if (arguments.length <= 2) {
        super.open(method, resolvedUrl, true);
      } else if (arguments.length === 3) {
        super.open(method, resolvedUrl, isAsync);
      } else if (arguments.length === 4) {
        super.open(method, resolvedUrl, isAsync, username ?? null);
      } else {
        super.open(method, resolvedUrl, isAsync, username ?? null, password ?? null);
      }
    }
  }

  try {
    Object.defineProperty(childWin, 'XMLHttpRequest', {
      configurable: true,
      writable: true,
      value: ChildXMLHttpRequest,
    });
  } catch {
    try {
      (childWin as unknown as { XMLHttpRequest: typeof XMLHttpRequest }).XMLHttpRequest =
        ChildXMLHttpRequest as unknown as typeof XMLHttpRequest;
    } catch {
      // ignore
    }
  }

  return () => {
    restoreOwnDescriptor(childWin, 'XMLHttpRequest', origDesc);
  };
}

interface ChildWorkerBridgeHandle {
  cleanup: () => void;
  restore: () => void;
}

function installChildWorkerBridge(
  cfg: RuntimePatchConfig,
  childWin: Window,
  parentWin: Window,
  swHandle: PrivateSWHandle | null
): ChildWorkerBridgeHandle {
  const parentOrigin =
    typeof parentWin.origin === 'string' && parentWin.origin
      ? parentWin.origin
      : parentWin.location?.origin || '';
  const childWinRef = typeof WeakRef === 'function' ? new WeakRef(childWin) : null;
  const restorers: Array<() => void> = [];
  const delegatedWorkers = new Set<WeakRef<Worker> | Worker>();

  const pruneDeadDelegatedWorkers = (): void => {
    if (typeof WeakRef !== 'function' || delegatedWorkers.size === 0) return;
    for (const ref of delegatedWorkers) {
      if (ref instanceof WeakRef && !ref.deref()) {
        delegatedWorkers.delete(ref);
      }
    }
  };

  const terminateDelegatedWorkers = (): void => {
    for (const ref of delegatedWorkers) {
      const w = typeof WeakRef === 'function' && ref instanceof WeakRef ? ref.deref() : (ref as Worker);
      if (w && typeof w.terminate === 'function') {
        try {
          w.terminate();
        } catch {
          // ignore
        }
      }
    }
    delegatedWorkers.clear();
  };

  const wrapWorkerCtor = (prop: 'Worker' | 'SharedWorker') => {
    const childRec = childWin as unknown as Record<string, unknown>;
    const OrigCtor = childRec[prop] as
      | (new (scriptURL: string | URL, options?: unknown) => unknown)
      | undefined;
    if (typeof OrigCtor !== 'function') return;

    // Delegate through parentWin's SW-controlled constructor when available (just like fetch/XHR):
    // on Chromium, `about:blank` iframes have `navigator.serviceWorker.controller === null`, so
    // calling childWin's own Worker/SharedWorker hits the SW with an unbound clientId -> 403
    // AND leaves any parent-posted `SW_REGISTER_MODULE_WORKER` hint unconsumed (poisoning
    // subsequent Classic Workers at the same URL). Delegated Workers are terminated on cleanup().
    const parentRec = parentWin as unknown as Record<string, unknown>;
    const ParentCtor = parentRec[prop] as
      | (new (scriptURL: string | URL, options?: unknown) => unknown)
      | undefined;
    const usingParentCtor = typeof ParentCtor === 'function';
    const DelegateCtor = usingParentCtor ? ParentCtor : OrigCtor;
    const origDesc = captureOwnDescriptor(childWin, prop);

    const PatchedCtor = function (
      this: unknown,
      scriptURL: string | URL,
      options?: unknown
    ): unknown {
      if (!new.target) {
        throw new TypeError(
          `Failed to construct '${prop}': Please use the 'new' operator, this DOM object constructor cannot be called as a function.`
        );
      }
      if (arguments.length === 0) {
        return Reflect.construct(DelegateCtor, [], new.target);
      }
      const raw = String(scriptURL);
      const trimmedRaw = raw.trim();
      const parentHandlesHints =
        usingParentCtor &&
        Boolean((DelegateCtor as unknown as Record<symbol, unknown>)[PATCHED_WORKER_SYM]);

      const constructTarget = (arg: string | URL): unknown => {
        const args = arguments.length < 2 ? [arg] : [arg, options];
        const instance = Reflect.construct(DelegateCtor, args, new.target!);
        if (prop === 'Worker' && usingParentCtor && instance && typeof instance === 'object') {
          pruneDeadDelegatedWorkers();
          delegatedWorkers.add(
            typeof WeakRef === 'function' ? new WeakRef(instance as Worker) : (instance as Worker)
          );
        }
        return instance;
      };

      if (parentOrigin && trimmedRaw.startsWith(`blob:${parentOrigin}/`)) {
        const instance = constructTarget(scriptURL);
        if (swHandle && !parentHandlesHints) {
          try {
            swHandle.getController()?.postMessage({
              type: 'SW_REGISTER_BLOB_WORKER',
              blobUrl: trimmedRaw,
            });
          } catch {
            // ignore
          }
        }
        return instance;
      }
      const fallbackHref = parentWin.document?.baseURI || parentWin.location?.href || '';
      const win = childWinRef ? childWinRef.deref() : childWin;
      const baseHref = win ? resolveEffectiveBaseHref(win, fallbackHref) : fallbackHref;
      const effectiveBase = baseHref || (parentOrigin ? `${parentOrigin}/` : '');
      const hasCredentials = hasUrlCredentials(raw, effectiveBase);
      const ctx = {
        currentOrigin: parentOrigin,
        portalOrigin: cfg.portalOrigin,
        nodeId: cfg.nodeId,
        targetOrigin: cfg.backendOrigin,
        pinnedPk: cfg.pinnedPk,
        baseHref,
      };
      let rewritten = hasCredentials ? raw : rewriteBackendUrl(raw, ctx);
      const trimmedRewritten = rewritten.trim();
      if (usingParentCtor && effectiveBase && !isNonHttpScheme(trimmedRewritten)) {
        try {
          const parsed = new URL(trimmedRewritten, effectiveBase);
          if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
            rewritten = parsed.href;
          }
        } catch {
          // ignore malformed URL; let DelegateCtor throw standard SyntaxError/SecurityError
        }
      }
      const nextArg = rewritten !== raw ? rewritten : scriptURL;
      const instance = constructTarget(nextArg);
      if (swHandle && !parentHandlesHints && !hasCredentials) {
        try {
          if (
            options &&
            typeof options === 'object' &&
            (options as WorkerOptions).type === 'module'
          ) {
            const parsed = effectiveBase ? new URL(rewritten, effectiveBase) : new URL(rewritten);
            if (
              (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
              Boolean(parentOrigin) &&
              parsed.origin === parentOrigin &&
              !parsed.username &&
              !parsed.password &&
              !parsed.pathname.startsWith('/__p2p_gw__/')
            ) {
              swHandle.getController()?.postMessage({
                type: 'SW_REGISTER_MODULE_WORKER',
                target: `${parsed.pathname}${extractRawSearch(parsed)}`,
              });
            }
          }
        } catch {
          // ignore malformed URL
        }
      }
      return instance;
    };

    PatchedCtor.prototype = DelegateCtor.prototype;
    try {
      Object.setPrototypeOf(PatchedCtor, DelegateCtor);
    } catch {
      // ignore
    }
    try {
      Object.defineProperty(childWin, prop, {
        configurable: true,
        writable: true,
        value: PatchedCtor,
      });
    } catch {
      try {
        childRec[prop] = PatchedCtor;
      } catch {
        // ignore
      }
    }
    restorers.push(() => {
      const w = childWinRef ? childWinRef.deref() : childWin;
      if (w) {
        restoreOwnDescriptor(w, prop, origDesc);
      }
    });
  };

  wrapWorkerCtor('Worker');
  wrapWorkerCtor('SharedWorker');

  return {
    cleanup: terminateDelegatedWorkers,
    restore: () => {
      for (const restoreFn of restorers) {
        restoreFn();
      }
    },
  };
}

function installChildCoreNetworkBridges(
  cfg: RuntimePatchConfig,
  childWin: Window,
  rootWin: Window,
  deps: ChildIframePatchDeps
): ChildWorkerBridgeHandle {
  const restoreFetch = installChildFetchBridge(cfg, childWin, rootWin);
  const restoreXhr = installChildXhrBridge(childWin, rootWin);
  const restoreBeacon = installBeaconPatch(cfg, {
    targetWin: childWin,
    parentWin: rootWin,
    fetchImpl: deps.gatewayFetch,
    quotaTracker: deps.beaconQuota,
  });
  const workerHandle = installChildWorkerBridge(cfg, childWin, rootWin, deps.swHandle);
  return {
    cleanup: () => workerHandle.cleanup(),
    restore: () => {
      runQuiet(restoreFetch);
      runQuiet(restoreXhr);
      runQuiet(restoreBeacon);
      runQuiet(workerHandle.restore);
    },
  };
}

export function installChildIframePatch(
  cfg: RuntimePatchConfig,
  deps: ChildIframePatchDeps
): void {
  const rootWin = deps.parentWin ?? window;
  // Keyed on `HTMLIFrameElement.prototype` (NOT WindowProxy) so every fresh Window realm
  // loaded into the same `<iframe>` gets its own prototype hooked without double-wrapping.
  const hookedPrototypes = new WeakSet<object>();

  interface ActiveChildEntry {
    isAlive: () => boolean;
    cleanup: () => void;
  }
  const activeChildBridges = new Set<ActiveChildEntry>();

  const pruneClosedChildBridges = (): void => {
    for (const entry of Array.from(activeChildBridges)) {
      let alive = false;
      try {
        alive = entry.isAlive();
      } catch {
        alive = false;
      }
      if (!alive) {
        entry.cleanup();
      }
    }
  };

  // Single root `pagehide` listener for the entire parent window lifetime (zero per-child leak).
  try {
    rootWin.addEventListener('pagehide', () => {
      for (const entry of Array.from(activeChildBridges)) {
        entry.cleanup();
      }
    });
  } catch {
    // ignore
  }

  const hookIframePrototype = (
    win: Window
  ): {
    origGetCW?: () => Window | null;
    IframeCtor?: typeof HTMLIFrameElement;
    restoreProto: () => void;
  } => {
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
  };

  const makeCaptureLoadHandler = (
    IframeCtor: typeof HTMLIFrameElement | undefined,
    origGetCW: (() => Window | null) | undefined
  ) => {
    return (ev: Event) => {
      const tgt = ev.target;
      if (!tgt || !IframeCtor || !(tgt instanceof IframeCtor)) return;
      try {
        const cw = origGetCW
          ? origGetCW.call(tgt)
          : (tgt as HTMLIFrameElement).contentWindow;
        patchChildWindow(cw);
      } catch {
        // ignore cross-origin frames
      }
    };
  };

  const patchChildWindow = (childWin: Window | null | undefined): void => {
    pruneClosedChildBridges();
    if (!childWin || childWin === rootWin) return;

    // If this concrete Window realm already has our bridge installed, ensure its listeners are
    // intact (surviving `document.open()`) without double-patching; if a prior `pagehide`
    // cleaned it up while the same Window was reused, tear it down cleanly and re-install (A4-04).
    const rootOrigin =
      typeof rootWin.origin === 'string' && rootWin.origin
        ? rootWin.origin
        : rootWin.location?.origin || '';
    try {
      const existing = (childWin as unknown as Record<string, unknown>)[CHILD_BRIDGE_KEY] as
        | ChildBridgeControl
        | undefined;
      if (existing && typeof existing.reattachListeners === 'function') {
        const href = String(childWin.location?.href || '');
        if (existing.isCleanedUp?.()) {
          try {
            existing.teardown();
          } catch {
            // ignore
          }
        } else {
          if (isPatchableChildHref(href, rootOrigin)) {
            existing.reattachListeners();
          }
          return;
        }
      }
    } catch {
      return;
    }

    if (!isPatchableSameOriginChildWindow(childWin, rootWin)) return;

    const childWinRef = typeof WeakRef === 'function' ? new WeakRef(childWin) : null;
    const getChildWin = (): Window | undefined => (childWinRef ? childWinRef.deref() : childWin);

    let esCleanupFn: (() => void) | null = null;
    let wsHandle: VirtualWebSocketHandle | null = null;
    let cookieHandle: AttachedCookieWindowHandle | null = null;
    let restoreSw: (() => void) | null = null;
    let coreNetHandle: ChildWorkerBridgeHandle | null = null;
    let restoreDocOpen: (() => void) | null = null;
    let restoreProto: (() => void) | null = null;
    let origEsDesc: SavedDescriptor | null = null;
    let origWsDesc: SavedDescriptor | null = null;
    let cleanedUp = false;
    const initialHref = String(childWin.location?.href || '');
    let transitionedFromInitialBlank = false;
    let transitionVerifyTimer: ReturnType<typeof setTimeout> | null = null;

    const { origGetCW, IframeCtor, restoreProto: protoRestorer } = hookIframePrototype(childWin);
    restoreProto = protoRestorer;
    const childLoadHandler = makeCaptureLoadHandler(IframeCtor, origGetCW);

    let entry!: ActiveChildEntry;
    let bridgeControl: ChildBridgeControl | null = null;

    const cleanup = (): void => {
      if (cleanedUp) return;
      cleanedUp = true;
      if (transitionVerifyTimer !== null) {
        clearTimeout(transitionVerifyTimer);
        transitionVerifyTimer = null;
      }
      activeChildBridges.delete(entry);
      runQuiet(esCleanupFn);
      runQuiet(() => wsHandle?.closeAll());
      runQuiet(() => coreNetHandle?.cleanup());
      runQuiet(() => cookieHandle?.detach());
      const w = getChildWin();
      if (w) {
        try {
          if (w.document && typeof w.document.removeEventListener === 'function') {
            w.document.removeEventListener('load', childLoadHandler, true);
          } else {
            w.removeEventListener('load', childLoadHandler, true);
          }
        } catch {
          // ignore
        }
        try {
          w.removeEventListener('pagehide', childPagehideHandler);
        } catch {
          // ignore
        }
      }
    };

    const childPagehideHandler = (ev?: Event): void => {
      const w = getChildWin();
      const persisted = Boolean((ev as PageTransitionEvent | undefined)?.persisted);
      let curHref = '';
      let hasSrcdocAttr = false;
      try {
        curHref = w ? String(w.location?.href || '') : '';
        const fe = w?.frameElement;
        hasSrcdocAttr = Boolean(
          fe && fe.isConnected && typeof fe.hasAttribute === 'function' && fe.hasAttribute('srcdoc')
        );
      } catch {
        curHref = '';
        hasSrcdocAttr = false;
      }
      // WHATWG HTML §7.5.2.2: When an `<iframe srcdoc="...">` transitions from its initial
      // `about:blank` document to its first `about:srcdoc` commit, Blink reuses the exact same
      // `LocalDOMWindow` (keeping WS/SSE alive) while dispatching `pagehide` BEFORE updating
      // `location.href` to `about:srcdoc` (still `about:blank` during `pagehide` and its microtask,
      // then `about:srcdoc` on the next turn). On synchronous `iframe.remove()`, `frameElement.isConnected`
      // flips to `false` and `w.closed` flips to `true` immediately by the microtask.
      const isInitialBlankSrcdocHide =
        !transitionedFromInitialBlank &&
        !persisted &&
        (initialHref === '' || initialHref === 'about:blank') &&
        (curHref === '' || curHref === 'about:blank') &&
        hasSrcdocAttr;
      if (isInitialBlankSrcdocHide && w) {
        transitionedFromInitialBlank = true;
        const verifyStillLive = (requireSrcdocHref: boolean): boolean => {
          if (cleanedUp) return false;
          const live = getChildWin();
          if (!live) {
            cleanup();
            return false;
          }
          try {
            const fe = live.frameElement;
            const liveHref = String(live.location?.href || '');
            const sameRealm =
              bridgeControl !== null &&
              (live as unknown as Record<string, unknown>)[CHILD_BRIDGE_KEY] === bridgeControl;
            const validHref = requireSrcdocHref
              ? liveHref === 'about:srcdoc' ||
                liveHref.startsWith('about:srcdoc?') ||
                liveHref.startsWith('about:srcdoc#')
              : isBlankOrSrcdocHref(liveHref);
            if (live.closed || !fe || !fe.isConnected || !sameRealm || !validHref) {
              cleanup();
              return false;
            }
          } catch {
            cleanup();
            return false;
          }
          return true;
        };
        queueMicrotask(() => {
          if (!verifyStillLive(false)) return;
          transitionVerifyTimer = setTimeout(() => {
            transitionVerifyTimer = null;
            if (!verifyStillLive(true)) return;
            reattachListeners();
          }, 0);
        });
        return;
      }
      teardown();
    };

    const reattachListeners = (): void => {
      if (cleanedUp) return;
      const w = getChildWin();
      if (!w) return;
      try {
        if (w.closed) return;
        // Per WHATWG HTML §8.1.6, element `load` events (including `<iframe>`) dispatch through
        // `document -> ... -> iframe` and do NOT propagate to `window`; attach on `document`!
        if (w.document && typeof w.document.addEventListener === 'function') {
          w.document.removeEventListener('load', childLoadHandler, true);
          w.document.addEventListener('load', childLoadHandler, true);
        } else {
          w.removeEventListener('load', childLoadHandler, true);
          w.addEventListener('load', childLoadHandler, true);
        }
      } catch {
        // ignore
      }
      try {
        w.removeEventListener('pagehide', childPagehideHandler);
        w.addEventListener('pagehide', childPagehideHandler);
      } catch {
        // ignore
      }
    };

    entry = {
      isAlive: () => {
        const w = getChildWin();
        return Boolean(w && !w.closed);
      },
      cleanup,
    };
    activeChildBridges.add(entry);

    const teardown = (): void => {
      cleanup();
      const w = getChildWin();
      runQuiet(restoreDocOpen);
      runQuiet(restoreProto);
      runQuiet(() => coreNetHandle?.restore());
      if (w && origEsDesc) restoreOwnDescriptor(w, 'EventSource', origEsDesc);
      if (w && origWsDesc) restoreOwnDescriptor(w, 'WebSocket', origWsDesc);
      runQuiet(() => cookieHandle?.restore());
      runQuiet(restoreSw);
      if (w) runQuiet(() => { delete (w as unknown as Record<string, unknown>)[CHILD_BRIDGE_KEY]; });
    };

    bridgeControl = { teardown, reattachListeners, isCleanedUp: () => cleanedUp };
    try {
      Object.defineProperty(childWin, CHILD_BRIDGE_KEY, {
        configurable: true,
        writable: true,
        enumerable: false,
        value: bridgeControl,
      });
    } catch {
      try {
        (childWin as unknown as Record<string, unknown>)[CHILD_BRIDGE_KEY] = bridgeControl;
      } catch {
        // ignore
      }
    }

    const swRestorer = deps.stubServiceWorker(childWin);
    if (typeof swRestorer === 'function') {
      restoreSw = swRestorer;
    }

    const attachedCookie = deps.cookieState.attachToWindow(childWin, { skipPagehideListener: true });
    if (attachedCookie) {
      cookieHandle = attachedCookie;
    }

    coreNetHandle = installChildCoreNetworkBridges(cfg, childWin, rootWin, deps);

    origEsDesc = captureOwnDescriptor(childWin, 'EventSource');
    installEventSourcePatch(cfg, {
      targetGlobal: childWin as unknown as typeof globalThis,
      fetchImpl: childWin.fetch,
      NativeEventSource: (childWin as unknown as { EventSource?: typeof EventSource }).EventSource,
      currentOrigin:
        typeof rootWin.origin === 'string' && rootWin.origin
          ? rootWin.origin
          : rootWin.location.origin,
      getBaseHref: () => {
        const w = getChildWin();
        const fallback = rootWin.document?.baseURI || rootWin.location.href;
        return w ? resolveEffectiveBaseHref(w, fallback) : fallback;
      },
      notifyPortalSwEvicted: deps.notifyPortalSwEvicted,
      registerUnloadCleanup: (fn) => {
        esCleanupFn = fn;
      },
      onConstruct: () => {
        reattachListeners();
      },
    });

    if (deps.swHandle) {
      origWsDesc = captureOwnDescriptor(childWin, 'WebSocket');
      wsHandle = installVirtualWebSocket(
        cfg,
        deps.swHandle,
        () => deps.cookieState.getUnsyncedMutationsPayload(),
        (maxSeq) => deps.cookieState.pruneUnsyncedUpTo(maxSeq),
        (deltas) => deps.cookieState.applyDeltas(deltas),
        {
          targetWin: childWin,
          ownerWin: rootWin,
          onOpenCountChange: deps.onSocketCountChange,
          registerUnloadCleanup: () => {
            // Managed centrally via `activeChildBridges` + `wsHandle.closeAll()` (zero rootWin listener leak).
          },
          onConstruct: () => {
            reattachListeners();
          },
        }
      );
    }

    // Hook `Document.prototype.{open,write,writeln}` on this child realm so both explicit
    // `d.open(); d.write(...);` (WHATWG §8.4.5.2) and direct `d.write(...);` (implicit open per
    // WHATWG §8.4.5.3) immediately re-arm `document` capture-phase `load` and `window` `pagehide`.
    const ChildDocCtor = (childWin as unknown as { Document?: typeof Document }).Document;
    const docProto = ChildDocCtor?.prototype;
    if (docProto) {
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
                reattachListeners();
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
      if (docMethodRestorers.length > 0) {
        restoreDocOpen = () => {
          for (const restoreFn of docMethodRestorers) {
            restoreFn();
          }
        };
      }
    }

    reattachListeners();
  };

  // Hook rootWin's `HTMLIFrameElement.prototype` + capture-phase `load` fallback on `document`
  // (WHATWG HTML §8.1.6: element `load` events capture through `document`, NOT `window`).
  const { origGetCW: rootOrigGetCW, IframeCtor: rootIframeCtor } = hookIframePrototype(rootWin);
  const rootLoadHandler = makeCaptureLoadHandler(rootIframeCtor, rootOrigGetCW);
  try {
    if (rootWin.document && typeof rootWin.document.addEventListener === 'function') {
      rootWin.document.addEventListener('load', rootLoadHandler, true);
    } else {
      rootWin.addEventListener('load', rootLoadHandler, true);
    }
  } catch {
    // ignore
  }
}
