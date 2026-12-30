/**
 * Service Worker streaming download, child-nav expectation IPC, `HTMLIFrameElement.src`,
 * `Worker`/`SharedWorker` constructor wrappers, and top-level appFrame route/title sync helpers.
 */

import { isRecord } from '../shared/ipc';
import { hasUrlCredentials, rewriteBackendUrl } from '../shared/url_rewrite';
import {
  createWebKitWorkerDedupeState,
  dedupeWebKitWorkerUrl,
  toModuleWorkerHintTarget,
  toSameOriginGatewaySubTarget,
  type WebKitWorkerDedupeState,
} from './nav_dom_helpers';
import {
  PATCHED_WORKER_SYM,
  makeRewriteCtx,
  type PrivateSWHandle,
  type RuntimePatchConfig,
} from './types';

const MAX_CONCURRENT_DOWNLOAD_IFRAMES = 16;
const DOWNLOAD_IFRAME_CLEANUP_MS = 60_000;
const SW_IPC_TIMEOUT_MS = 5_000;
const CHILD_NAV_ACK_TIMEOUT_MS = 200;

interface ActiveDownloadFrameEntry {
  frame: HTMLIFrameElement;
  cleanup: () => void;
  disarmCspFallback: () => void;
}

export interface SwNavBridge {
  triggerSwStreamingDownload: (targetPath: string, filename: string) => void;
  sendChildNavExpectation: (
    targetPath: string,
    method: string,
    awaitAck?: boolean,
    sameFrame?: boolean
  ) => Promise<void>;
}

function requestDownloadTokenFromSw(
  sw: ServiceWorker,
  targetPath: string,
  filename: string,
  notifyPortalSwEvicted?: () => void
): Promise<string | null> {
  return new Promise<string | null>((resolve) => {
    const ch = new MessageChannel();
    let settled = false;
    const finish = (tok: string | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      ch.port1.onmessage = null;
      try {
        ch.port1.close();
      } catch {
        // ignore
      }
      resolve(tok);
    };
    const timer = setTimeout(() => finish(null), SW_IPC_TIMEOUT_MS);
    ch.port1.onmessage = (ev: MessageEvent) => {
      const data = ev.data;
      if (isRecord(data) && data.ok === true && typeof data.token === 'string' && data.token) {
        finish(data.token);
        return;
      }
      if (isRecord(data) && data.evicted === true) {
        notifyPortalSwEvicted?.();
      }
      finish(null);
    };
    try {
      sw.postMessage({ type: 'SW_PREPARE_DOWNLOAD', target: targetPath, filename }, [ch.port2]);
    } catch {
      finish(null);
    }
  });
}

function mountStreamingDownloadIframe(
  activeDownloadFrames: ActiveDownloadFrameEntry[],
  encodedTok: string,
  dlUrl: string,
  host: Element
): void {
  // P2-2: Disarm any older CSP fallback listeners before mounting a new download iframe so an
  // expired token's listener can NEVER hijack the page on a subsequent CSP violation!
  for (const existing of activeDownloadFrames) {
    existing.disarmCspFallback();
  }
  while (activeDownloadFrames.length >= MAX_CONCURRENT_DOWNLOAD_IFRAMES) {
    const oldest = activeDownloadFrames.shift();
    oldest?.cleanup();
  }

  const dlFrame = document.createElement('iframe');
  dlFrame.setAttribute('aria-hidden', 'true');
  dlFrame.setAttribute('tabindex', '-1');
  dlFrame.style.cssText = 'display:none;width:0;height:0;border:0;position:absolute;';

  let cleaned = false;
  let cspArmed = true;
  let fallbackTriggered = false;
  let entryRef: ActiveDownloadFrameEntry;

  const disarmCspFallback = () => {
    if (!cspArmed) return;
    cspArmed = false;
    clearTimeout(cspDisarmTimer);
    document.removeEventListener('securitypolicyviolation', onCspViolation);
  };
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    clearTimeout(cleanupTimer);
    disarmCspFallback();
    const idx = activeDownloadFrames.indexOf(entryRef);
    if (idx >= 0) activeDownloadFrames.splice(idx, 1);
    try {
      dlFrame.remove();
    } catch {
      // ignore
    }
  };
  const onCspViolation = (ev: SecurityPolicyViolationEvent) => {
    if (!cspArmed || fallbackTriggered) return;
    const dir = (ev.effectiveDirective || ev.violatedDirective || '').toLowerCase();
    if (
      (dir === 'frame-src' || dir === 'child-src' || dir === 'default-src') &&
      typeof ev.blockedURI === 'string' &&
      ev.blockedURI.includes('/__p2p_gw__/download')
    ) {
      if (ev.blockedURI.includes('token=') && !ev.blockedURI.includes(`token=${encodedTok}`)) {
        return;
      }
      fallbackTriggered = true;
      cleanup();
      // Upstream CSP explicitly blocks child iframes (`frame-src 'none'`): fall back to
      // same-frame navigation without relaxing upstream CSP (keeps O(1) SW streaming intact).
      location.assign(dlUrl);
    }
  };
  const cspDisarmTimer = setTimeout(disarmCspFallback, SW_IPC_TIMEOUT_MS);
  const cleanupTimer = setTimeout(cleanup, DOWNLOAD_IFRAME_CLEANUP_MS);
  document.addEventListener('securitypolicyviolation', onCspViolation);
  dlFrame.addEventListener('load', () => {
    disarmCspFallback();
    setTimeout(cleanup, 1_000);
  });

  entryRef = { frame: dlFrame, cleanup, disarmCspFallback };
  activeDownloadFrames.push(entryRef);
  dlFrame.src = dlUrl;
  host.appendChild(dlFrame);
}

export function createSwNavBridge(
  swHandle: PrivateSWHandle | null,
  notifyPortalSwEvicted?: () => void
): SwNavBridge {
  const activeDownloadFrames: ActiveDownloadFrameEntry[] = [];

  const getSwTarget = async (): Promise<ServiceWorker | null> => {
    if (!swHandle) return null;
    const ctrl = swHandle.getController();
    if (ctrl) return ctrl;
    try {
      const reg = await swHandle.getReady();
      return reg.active ?? null;
    } catch {
      return null;
    }
  };

  const triggerSwStreamingDownload = (targetPath: string, filename: string): void => {
    if (!swHandle) return;
    void (async () => {
      const sw = await getSwTarget();
      if (!sw) return;
      const token = await requestDownloadTokenFromSw(sw, targetPath, filename, notifyPortalSwEvicted);
      if (!token) return;
      const encodedTok = encodeURIComponent(token);
      const dlUrl = `/__p2p_gw__/download?token=${encodedTok}`;
      const host = document.body || document.documentElement;
      if (!host) {
        location.assign(dlUrl);
        return;
      }
      mountStreamingDownloadIframe(activeDownloadFrames, encodedTok, dlUrl, host);
    })();
  };

  const sendChildNavExpectation = (
    targetPath: string,
    method: string,
    awaitAck = false,
    sameFrame = false
  ): Promise<void> => {
    const ctrl = swHandle?.getController();
    if (!ctrl) return Promise.resolve();
    const payload = sameFrame
      ? { type: 'SW_EXPECT_CHILD_NAV', target: targetPath, method, sameFrame: true }
      : { type: 'SW_EXPECT_CHILD_NAV', target: targetPath, method };
    if (!awaitAck) {
      try {
        ctrl.postMessage(payload);
      } catch {
        // ignore
      }
      return Promise.resolve();
    }
    return new Promise<void>((resolve) => {
      const ch = new MessageChannel();
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        ch.port1.onmessage = null;
        try {
          ch.port1.close();
        } catch {
          // ignore
        }
        resolve();
      };
      const timer = setTimeout(finish, CHILD_NAV_ACK_TIMEOUT_MS);
      ch.port1.onmessage = () => finish();
      try {
        ctrl.postMessage(payload, [ch.port2]);
      } catch {
        finish();
      }
    });
  };

  return { triggerSwStreamingDownload, sendChildNavExpectation };
}

/**
 * Registers same-origin dynamic child iframe navigations (`iframe.src = ...` / `setAttribute('src', ...)`)
 * and rewrites explicit backend-origin iframe URLs before Chromium starts the navigation fetch.
 */
export function installIframeSrcPatch(
  cfg: RuntimePatchConfig,
  swHandle: PrivateSWHandle | null,
  sendChildNavExpectation: SwNavBridge['sendChildNavExpectation']
): void {
  if (typeof HTMLIFrameElement === 'undefined' || !HTMLIFrameElement.prototype) return;

  const srcDesc = Object.getOwnPropertyDescriptor(HTMLIFrameElement.prototype, 'src');
  if (srcDesc && typeof srcDesc.set === 'function' && typeof srcDesc.get === 'function') {
    const origSrcGet = srcDesc.get;
    const origSrcSet = srcDesc.set;
    try {
      Object.defineProperty(HTMLIFrameElement.prototype, 'src', {
        configurable: true,
        enumerable: true,
        get() {
          return origSrcGet.call(this);
        },
        set(val: string) {
          const rewritten = rewriteBackendUrl(String(val), makeRewriteCtx(cfg));
          const subTarget = toSameOriginGatewaySubTarget(rewritten, cfg);
          if (subTarget && swHandle) {
            void sendChildNavExpectation(subTarget, 'GET', false);
          }
          origSrcSet.call(this, rewritten);
        },
      });
    } catch {
      // ignore if non-configurable
    }
  }

  const origSetAttr = HTMLIFrameElement.prototype.setAttribute;
  HTMLIFrameElement.prototype.setAttribute = function (
    this: HTMLIFrameElement,
    name: string,
    value: string
  ): void {
    if (name.toLowerCase() === 'src') {
      const rewritten = rewriteBackendUrl(String(value), makeRewriteCtx(cfg));
      const subTarget = toSameOriginGatewaySubTarget(rewritten, cfg);
      if (subTarget && swHandle) {
        void sendChildNavExpectation(subTarget, 'GET', false);
      }
      return origSetAttr.call(this, name, rewritten);
    }
    return origSetAttr.call(this, name, value);
  };
}

function wrapWindowWorkerConstructor<T extends new (...args: never[]) => unknown>(
  ctorName: 'Worker' | 'SharedWorker',
  OrigCtor: T,
  cfg: RuntimePatchConfig,
  swHandle: PrivateSWHandle,
  webkitDedupeState: WebKitWorkerDedupeState | null
): T {
  const PatchedCtor = function (
    this: unknown,
    scriptURL: string | URL,
    options?: string | WorkerOptions
  ): unknown {
    if (!new.target) {
      throw new TypeError(
        `Failed to construct '${ctorName}': Please use the 'new' operator, this DOM object constructor cannot be called as a function.`
      );
    }
    if (arguments.length === 0) {
      return Reflect.construct(OrigCtor, [], new.target);
    }
    const raw = String(scriptURL);
    const trimmedRaw = raw.trim();
    if (
      location.origin &&
      location.origin !== 'null' &&
      trimmedRaw.startsWith(`blob:${location.origin}/`)
    ) {
      const worker = Reflect.construct(
        OrigCtor,
        arguments.length < 2 ? [scriptURL] : [scriptURL, options],
        new.target
      );
      try {
        swHandle.getController()?.postMessage({
          type: 'SW_REGISTER_BLOB_WORKER',
          blobUrl: trimmedRaw,
        });
      } catch {
        // ignore
      }
      return worker;
    }

    const ctx = makeRewriteCtx(cfg);
    const baseHref = ctx.baseHref || location.href;
    const hasCredentials = hasUrlCredentials(raw, baseHref);
    const rewritten = hasCredentials ? raw : rewriteBackendUrl(raw, ctx);
    const finalUrl =
      !hasCredentials && webkitDedupeState
        ? dedupeWebKitWorkerUrl(rewritten, baseHref, location.origin, webkitDedupeState)
        : rewritten;
    const nextArg = finalUrl !== raw ? finalUrl : scriptURL;
    const worker = Reflect.construct(
      OrigCtor,
      arguments.length < 2 ? [nextArg] : [nextArg, options],
      new.target
    );
    if (!hasCredentials) {
      try {
        if (options && typeof options === 'object' && options.type === 'module') {
          const subTarget = toModuleWorkerHintTarget(rewritten, baseHref);
          if (subTarget) {
            swHandle.getController()?.postMessage({
              type: 'SW_REGISTER_MODULE_WORKER',
              target: subTarget,
            });
          }
        }
      } catch {
        // ignore
      }
    }
    return worker;
  } as unknown as T;

  PatchedCtor.prototype = OrigCtor.prototype;
  Object.defineProperty(PatchedCtor, PATCHED_WORKER_SYM, { value: true });
  try {
    Object.setPrototypeOf(PatchedCtor, OrigCtor);
  } catch {
    // ignore
  }
  return PatchedCtor;
}

/**
 * Wraps `window.Worker` and `window.SharedWorker` symmetrically for `blob:` tab binding,
 * `{ type: 'module' }` SW registration hints, backend-origin URL rewriting, and WebKit-only
 * concurrent identical-URL Worker dedupe (B2-F02).
 */
export function installWorkerConstructorPatches(
  cfg: RuntimePatchConfig,
  swHandle: PrivateSWHandle | null,
  isWebKit: boolean
): void {
  if (!swHandle) return;

  if (typeof window.Worker === 'function') {
    const dedupeState = isWebKit ? createWebKitWorkerDedupeState() : null;
    const PatchedWorker = wrapWindowWorkerConstructor(
      'Worker',
      window.Worker,
      cfg,
      swHandle,
      dedupeState
    );
    try {
      Object.defineProperty(window, 'Worker', {
        configurable: true,
        writable: true,
        value: PatchedWorker,
      });
    } catch {
      // ignore
    }
  }

  const sharedWorkerGlobal = window as unknown as { SharedWorker?: typeof SharedWorker };
  if (typeof sharedWorkerGlobal.SharedWorker === 'function') {
    const PatchedSharedWorker = wrapWindowWorkerConstructor(
      'SharedWorker',
      sharedWorkerGlobal.SharedWorker,
      cfg,
      swHandle,
      null
    );
    try {
      Object.defineProperty(window, 'SharedWorker', {
        configurable: true,
        writable: true,
        value: PatchedSharedWorker,
      });
    } catch {
      // ignore
    }
  }
}

/**
 * Syncs top-level appFrame route & document title to Portal ONLY from the direct child of
 * Portal (`window.parent === window.top`), never from nested sub-iframes inside the app.
 */
export function installAppFrameRouteSync(
  cfg: RuntimePatchConfig,
  swHandle: PrivateSWHandle | null,
  isDirectAppFrame: boolean
): void {
  if (!isDirectAppFrame || !cfg.portalOrigin) return;

  const postToPortal = (msg: Record<string, unknown>) => {
    try {
      window.parent.postMessage(msg, cfg.portalOrigin);
    } catch {
      // ignore
    }
  };
  const syncRoute = () => {
    postToPortal({
      type: 'P2P_ROUTE_SYNC',
      path: `${location.pathname}${location.search}${location.hash}`,
    });
  };
  const syncTitle = () => {
    if (document.title) postToPortal({ type: 'P2P_TITLE_SYNC', title: document.title });
  };

  const origPush = history.pushState.bind(history);
  const origReplace = history.replaceState.bind(history);
  history.pushState = function (...args: Parameters<History['pushState']>) {
    const res = origPush(...args);
    syncRoute();
    return res;
  };
  history.replaceState = function (...args: Parameters<History['replaceState']>) {
    const res = origReplace(...args);
    syncRoute();
    return res;
  };
  window.addEventListener('popstate', syncRoute);
  window.addEventListener('hashchange', syncRoute);

  // Notify the Service Worker around top-level appFrame navigations so engines without W3C
  // `FetchEvent.replacesClientId` (Firefox & Safari) preserve `rootClientId` ownership and
  // authorize legitimate iframe reload / history traversal.
  if (swHandle) {
    const notifySwNav = (type: 'P2P_EXPECT_NAV' | 'P2P_NAV_SETTLED') => {
      try {
        swHandle.getController()?.postMessage({ type });
      } catch {
        // ignore
      }
    };
    window.addEventListener('beforeunload', () => notifySwNav('P2P_EXPECT_NAV'));
    window.addEventListener('pageshow', () => notifySwNav('P2P_NAV_SETTLED'));
  }

  syncRoute();
  syncTitle();
  window.addEventListener('load', syncTitle, { once: true });
}
