import { isRecord } from '../shared/ipc';
import {
  extractRawSearch,
  hasUrlCredentials,
  resolvePortalPopupUrl,
  rewriteBackendUrl,
} from '../shared/url_rewrite';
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
const WEBKIT_WORKER_COALESCE_WINDOW_MS = 1_500;
const MAX_WEBKIT_WORKER_TRACKED = 64;

export interface WebKitWorkerDedupeState {
  entries: Map<string, { count: number; expiresAt: number }>;
}

export function createWebKitWorkerDedupeState(): WebKitWorkerDedupeState {
  return { entries: new Map() };
}

/**
 * Detects non-Blink AppleWebKit engines (Safari / WebKitGTK / iOS) without matching Blink or Gecko.
 */
export function isWebKitEngine(userAgent?: string): boolean {
  const ua =
    userAgent !== undefined
      ? userAgent
      : typeof navigator !== 'undefined' && navigator !== null && typeof navigator.userAgent === 'string'
        ? navigator.userAgent
        : '';
  if (!ua) return false;
  if (/\b(?:HeadlessChrome|Chrome|Chromium|Edg|OPR)\//i.test(ua)) return false;
  if (/\bGecko\/\d/i.test(ua)) return false;
  return /\bAppleWebKit\//i.test(ua);
}

/**
 * WebKit-only concurrent identical-URL HTTP(S) `Worker` dedupe (B2-F02):
 * leaves single and sequential spawns (#1) untouched; appends `__p2p_gw_wk=<n>` strictly before
 * `#hash` ONLY for colliding concurrent spawns (#2..N) of the same canonical same-origin URL
 * so WebKit's in-flight request coalescing never drops the SW controller.
 */
export function dedupeWebKitWorkerUrl(
  rawUrl: string,
  baseHref: string,
  pageOrigin: string,
  state: WebKitWorkerDedupeState,
  now = Date.now(),
  windowMs = WEBKIT_WORKER_COALESCE_WINDOW_MS
): string {
  if (!baseHref || !pageOrigin) return rawUrl;
  const trimmed = rawUrl.trim();
  let parsed: URL;
  try {
    parsed = new URL(trimmed, baseHref);
  } catch {
    return rawUrl;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return rawUrl;
  if (parsed.origin !== pageOrigin || parsed.username || parsed.password) return rawUrl;
  if (parsed.pathname.startsWith('/__p2p_gw__/')) return rawUrl;

  const canonical = `${parsed.origin}${parsed.pathname}${extractRawSearch(parsed)}`;
  for (const [k, v] of state.entries) {
    if (v.expiresAt <= now) {
      state.entries.delete(k);
    }
  }
  const existing = state.entries.get(canonical);
  if (!existing) {
    if (state.entries.size >= MAX_WEBKIT_WORKER_TRACKED) {
      const oldestKey = state.entries.keys().next().value;
      if (oldestKey !== undefined) state.entries.delete(oldestKey);
    }
    state.entries.set(canonical, { count: 1, expiresAt: now + windowMs });
    return rawUrl;
  }
  const n = ++existing.count;
  existing.expiresAt = now + windowMs;
  // Empty (`""`) and hash-only (`"#sub"`) references inherit `baseHref`'s path & query string;
  // materialize from `parsed` so splicing `__p2p_gw_wk=<n>` never drops base query params.
  let baseTarget = trimmed;
  if (!baseTarget || baseTarget.startsWith('#')) {
    const rel = `${parsed.pathname}${extractRawSearch(parsed)}${parsed.hash}`;
    baseTarget = rel.startsWith('//') ? `${parsed.origin}${rel}` : rel;
  }
  const hashIdx = baseTarget.indexOf('#');
  const beforeHash = hashIdx >= 0 ? baseTarget.slice(0, hashIdx) : baseTarget;
  const hashPart = hashIdx >= 0 ? baseTarget.slice(hashIdx) : '';
  const qIdx = beforeHash.indexOf('?');
  const sep = qIdx === -1 ? '?' : beforeHash.endsWith('?') || beforeHash.endsWith('&') ? '' : '&';
  return `${beforeHash}${sep}__p2p_gw_wk=${n}${hashPart}`;
}

function toSameOriginGatewaySubTarget(
  rawUrl: string,
  cfg: RuntimePatchConfig,
  allowHash = false
): string | null {
  if (!rawUrl) return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || (!allowHash && trimmed.startsWith('#'))) return null;
  const rewritten = rewriteBackendUrl(trimmed, makeRewriteCtx(cfg));
  try {
    const parsed = new URL(rewritten, document.baseURI);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (parsed.origin !== location.origin) return null;
    if (parsed.pathname.startsWith('/__p2p_gw__/')) return null;
    return `${parsed.pathname}${extractRawSearch(parsed)}`;
  } catch {
    return null;
  }
}

function toModuleWorkerHintTarget(rewrittenUrl: string, baseHref: string): string | null {
  if (!location.origin || location.origin === 'null') return null;
  const trimmed = rewrittenUrl.trim();
  try {
    const parsed = baseHref ? new URL(trimmed, baseHref) : new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (parsed.origin !== location.origin) return null;
    if (parsed.username || parsed.password) return null;
    if (parsed.pathname.startsWith('/__p2p_gw__/')) return null;
    return `${parsed.pathname}${extractRawSearch(parsed)}`;
  } catch {
    return null;
  }
}

const XLINK_NS = 'http://www.w3.org/1999/xlink';

function getLinkRawHref(el: Element): string {
  return (
    el.getAttribute('href') ||
    (typeof el.getAttributeNS === 'function' ? el.getAttributeNS(XLINK_NS, 'href') : null) ||
    el.getAttribute('xlink:href') ||
    ''
  );
}

function findClickedLink(ev: MouseEvent): Element | null {
  if (typeof ev.composedPath === 'function') {
    for (const node of ev.composedPath()) {
      if (!node || typeof node !== 'object') continue;
      const el = node as Element;
      const tag = typeof el.tagName === 'string' ? el.tagName.toLowerCase() : '';
      if ((tag === 'a' || tag === 'area') && typeof el.getAttribute === 'function' && getLinkRawHref(el)) {
        return el;
      }
    }
  }
  const target = ev.target as Element | null;
  if (!target || typeof target.closest !== 'function') return null;
  try {
    return target.closest('a[href], a[xlink\\:href], area[href]');
  } catch {
    return target.closest('a[href]');
  }
}

function toExternalHttpUrl(rawUrl: string): string | null {
  if (!rawUrl) return null;
  if (!location.origin || location.origin === 'null') return null;
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.startsWith('#')) return null;
  try {
    const parsed = new URL(trimmed, document.baseURI);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (parsed.origin === location.origin) return null;
    return parsed.href;
  } catch {
    return null;
  }
}

function isNamedFrameTarget(tgt: string): boolean {
  const lower = tgt.trim().toLowerCase();
  return Boolean(
    lower && lower !== '_self' && lower !== '_blank' && lower !== '_top' && lower !== '_parent'
  );
}

export function installNavigationPatch(
  cfg: RuntimePatchConfig,
  swHandle: PrivateSWHandle | null = null,
  notifyPortalSwEvicted?: () => void
): void {
  const isDirectAppFrame = Boolean(
    window.parent && window.parent !== window && window.parent === window.top
  );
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

  const activeDownloadFrames: Array<{
    frame: HTMLIFrameElement;
    cleanup: () => void;
    disarmCspFallback: () => void;
  }> = [];

  const triggerSwStreamingDownload = (targetPath: string, filename: string): void => {
    if (!swHandle) return;
    void (async () => {
      const sw = await getSwTarget();
      if (!sw) return;
      const token = await new Promise<string | null>((resolve) => {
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
      if (!token) return;

      const encodedTok = encodeURIComponent(token);
      const dlUrl = `/__p2p_gw__/download?token=${encodedTok}`;
      const host = document.body || document.documentElement;
      if (!host) {
        location.assign(dlUrl);
        return;
      }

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
      let entryRef: {
        frame: HTMLIFrameElement;
        cleanup: () => void;
        disarmCspFallback: () => void;
      };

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

  const origWindowOpen = window.open.bind(window);
  window.open = function (url?: string | URL, target?: string, features?: string): Window | null {
    if (url) {
      const ctx = makeRewriteCtx(cfg);
      const trimmedTarget = typeof target === 'string' ? target.trim() : '';
      const lowerTarget = trimmedTarget.toLowerCase();
      const normTarget =
        lowerTarget === '_top' || lowerTarget === '_parent'
          ? '_self'
          : lowerTarget === '_blank' || lowerTarget === '_self'
            ? lowerTarget
            : trimmedTarget;
      if (!normTarget || normTarget === '_blank') {
        const popup = resolvePortalPopupUrl(String(url), ctx);
        if (popup) return origWindowOpen(popup, normTarget || '_blank', features);
      } else {
        const rewritten = rewriteBackendUrl(String(url), ctx);
        if (isDirectAppFrame && normTarget === '_self') {
          const extHref = toExternalHttpUrl(rewritten);
          if (extHref) {
            return origWindowOpen(extHref, '_blank', 'noopener,noreferrer');
          }
        }
        if (isNamedFrameTarget(normTarget)) {
          const subTarget = toSameOriginGatewaySubTarget(rewritten, cfg);
          if (subTarget) {
            void sendChildNavExpectation(subTarget, 'GET', false);
          }
        }
        return origWindowOpen(rewritten, normTarget, features);
      }
    }
    return origWindowOpen(url, target, features);
  };

  // Support detached programmatic `a.click()` (`document.createElement('a'); a.click()`) for both
  // `<a download>` streaming downloads and non-download navigation / backendOrigin URL rewriting.
  if (typeof HTMLAnchorElement !== 'undefined' && HTMLAnchorElement.prototype) {
    const origAnchorClick = HTMLAnchorElement.prototype.click;
    HTMLAnchorElement.prototype.click = function (this: HTMLAnchorElement): void {
      if (!this.isConnected) {
        const rawHref = this.getAttribute('href') || '';
        if (rawHref && !rawHref.startsWith('#')) {
          const ctx = makeRewriteCtx(cfg);
          if (this.hasAttribute('download')) {
            const subTarget = swHandle ? toSameOriginGatewaySubTarget(rawHref, cfg) : null;
            if (subTarget) {
              triggerSwStreamingDownload(subTarget, this.getAttribute('download') || '');
              return;
            }
            if (isDirectAppFrame) {
              const extHref = toExternalHttpUrl(rewriteBackendUrl(rawHref, ctx));
              if (extHref) {
                origWindowOpen(extHref, '_blank', 'noopener,noreferrer');
                return;
              }
            }
          } else {
            const ownTarget = this.getAttribute('target') || '';
            const baseTarget = ownTarget
              ? ''
              : (typeof document.querySelector === 'function'
                  ? document.querySelector('base[target]')?.getAttribute('target') || ''
                  : '');
            const rawTarget = ownTarget || baseTarget;
            const tgt = rawTarget.trim().toLowerCase();
            if (tgt === '_top' || tgt === '_parent') {
              this.setAttribute('target', '_self');
            }
            if (tgt === '_blank') {
              const popup = resolvePortalPopupUrl(rawHref, ctx);
              if (popup) {
                origWindowOpen(popup, '_blank', 'noopener');
                return;
              }
            }
            const rewritten = rewriteBackendUrl(rawHref, ctx);
            if (rewritten !== rawHref) {
              this.setAttribute('href', rewritten);
            }
            if (
              isDirectAppFrame &&
              (!tgt || tgt === '_self' || tgt === '_top' || tgt === '_parent')
            ) {
              const extHref = toExternalHttpUrl(rewritten);
              if (extHref) {
                origWindowOpen(extHref, '_blank', 'noopener,noreferrer');
                return;
              }
            }
            if (isNamedFrameTarget(rawTarget) && swHandle) {
              const subTarget = toSameOriginGatewaySubTarget(rewritten, cfg);
              if (subTarget) {
                const relTokens = (this.getAttribute('rel') || '').toLowerCase().split(/\s+/);
                const suppressesReferrer =
                  relTokens.includes('noreferrer') ||
                  (this.getAttribute('referrerpolicy') || '').toLowerCase() === 'no-referrer';
                if (suppressesReferrer) {
                  void sendChildNavExpectation(subTarget, 'GET', true).then(() => {
                    origWindowOpen(subTarget, rawTarget);
                  });
                  return;
                }
                void sendChildNavExpectation(subTarget, 'GET', false);
              }
            }
          }
        }
      }
      return origAnchorClick.call(this);
    };
  }

  // Register same-origin dynamic child iframe navigations (`iframe.src = ...` / `setAttribute('src', ...)`)
  // and rewrite explicit backend-origin iframe URLs before Chromium starts the navigation fetch.
  if (typeof HTMLIFrameElement !== 'undefined' && HTMLIFrameElement.prototype) {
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
            const raw = String(val);
            const rewritten = rewriteBackendUrl(raw, makeRewriteCtx(cfg));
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

  // Register same-origin `blob:` Worker URLs with SW for exact per-tab binding (also supports Tier 2 multi-tab),
  // notify SW when spawning `{ type: 'module' }` HTTP(S) Workers (since top-level module workers use
  // `mode: 'same-origin'` per HTML §10.2.5), rewrite explicit backend-origin Worker script URLs without
  // mutating Blob payloads, and on WebKit ONLY dedupe concurrent colliding spawns (#2..N) of identical
  // same-origin HTTP(S) Worker URLs so WebKit's in-flight request coalescing never drops the SW controller (B2-F02).
  if (typeof window.Worker === 'function' && swHandle) {
    const OrigWorker = window.Worker;
    const isWebKit = isWebKitEngine();
    const webkitDedupeState = createWebKitWorkerDedupeState();
    const PatchedWorker = function (
      this: unknown,
      scriptURL: string | URL,
      options?: WorkerOptions
    ): Worker {
      if (!new.target) {
        throw new TypeError(
          "Failed to construct 'Worker': Please use the 'new' operator, this DOM object constructor cannot be called as a function."
        );
      }
      if (arguments.length === 0) {
        return Reflect.construct(OrigWorker, [], new.target) as Worker;
      }
      const raw = String(scriptURL);
      const trimmedRaw = raw.trim();
      if (
        location.origin &&
        location.origin !== 'null' &&
        trimmedRaw.startsWith(`blob:${location.origin}/`)
      ) {
        const worker = Reflect.construct(
          OrigWorker,
          arguments.length < 2 ? [scriptURL] : [scriptURL, options],
          new.target
        ) as Worker;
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
        !hasCredentials && isWebKit
          ? dedupeWebKitWorkerUrl(rewritten, baseHref, location.origin, webkitDedupeState)
          : rewritten;
      const nextArg = finalUrl !== raw ? finalUrl : scriptURL;
      const worker = Reflect.construct(
        OrigWorker,
        arguments.length < 2 ? [nextArg] : [nextArg, options],
        new.target
      ) as Worker;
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
    } as unknown as typeof Worker;
    PatchedWorker.prototype = OrigWorker.prototype;
    Object.defineProperty(PatchedWorker, PATCHED_WORKER_SYM, { value: true });
    try {
      Object.setPrototypeOf(PatchedWorker, OrigWorker);
    } catch {
      // ignore
    }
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

  // Wrap `window.SharedWorker` symmetrically (URL rewrite, `blob:` tab binding, and `{ type: 'module' }` hint).
  const sharedWorkerGlobal = window as unknown as { SharedWorker?: typeof SharedWorker };
  if (typeof sharedWorkerGlobal.SharedWorker === 'function' && swHandle) {
    const OrigSharedWorker = sharedWorkerGlobal.SharedWorker;
    const PatchedSharedWorker = function (
      this: unknown,
      scriptURL: string | URL,
      options?: string | WorkerOptions
    ): SharedWorker {
      if (!new.target) {
        throw new TypeError(
          "Failed to construct 'SharedWorker': Please use the 'new' operator, this DOM object constructor cannot be called as a function."
        );
      }
      if (arguments.length === 0) {
        return Reflect.construct(OrigSharedWorker, [], new.target) as SharedWorker;
      }
      const raw = String(scriptURL);
      const trimmedRaw = raw.trim();
      if (
        location.origin &&
        location.origin !== 'null' &&
        trimmedRaw.startsWith(`blob:${location.origin}/`)
      ) {
        const worker = Reflect.construct(
          OrigSharedWorker,
          arguments.length < 2 ? [scriptURL] : [scriptURL, options],
          new.target
        ) as SharedWorker;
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
      const nextArg = rewritten !== raw ? rewritten : scriptURL;
      const worker = Reflect.construct(
        OrigSharedWorker,
        arguments.length < 2 ? [nextArg] : [nextArg, options],
        new.target
      ) as SharedWorker;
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
    } as unknown as typeof SharedWorker;
    PatchedSharedWorker.prototype = OrigSharedWorker.prototype;
    Object.defineProperty(PatchedSharedWorker, PATCHED_WORKER_SYM, { value: true });
    try {
      Object.setPrototypeOf(PatchedSharedWorker, OrigSharedWorker);
    } catch {
      // ignore
    }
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

  // Bubble phase so SPA routers calling `ev.preventDefault()` run first.
  document.addEventListener(
    'click',
    (ev: MouseEvent) => {
      if (ev.defaultPrevented || ev.button !== 0) return;
      const anchor = findClickedLink(ev);
      if (!anchor) return;
      const rawHref = getLinkRawHref(anchor);
      if (!rawHref || rawHref.startsWith('#')) return;

      const ctx = makeRewriteCtx(cfg);
      if (anchor.hasAttribute('download')) {
        const subTarget = toSameOriginGatewaySubTarget(rawHref, cfg);
        if (subTarget && swHandle) {
          ev.preventDefault();
          triggerSwStreamingDownload(subTarget, anchor.getAttribute('download') || '');
          return;
        }
      }

      const ownTarget = anchor.getAttribute('target') || '';
      const baseTarget = ownTarget
        ? ''
        : (typeof document.querySelector === 'function'
            ? document.querySelector('base[target]')?.getAttribute('target') || ''
            : '');
      const rawTarget = ownTarget || baseTarget;
      const tgt = rawTarget.toLowerCase();
      if (tgt === '_top' || tgt === '_parent') {
        anchor.setAttribute('target', '_self');
      }
      if (!anchor.hasAttribute('download') && (tgt === '_blank' || ev.ctrlKey || ev.metaKey)) {
        const popup = resolvePortalPopupUrl(rawHref, ctx);
        if (popup) {
          ev.preventDefault();
          origWindowOpen(popup, '_blank', 'noopener');
        }
        return;
      }
      const rewritten = rewriteBackendUrl(rawHref, ctx);
      if (rewritten !== rawHref) {
        if (anchor.hasAttribute('href')) {
          anchor.setAttribute('href', rewritten);
        } else if (typeof anchor.setAttributeNS === 'function' && anchor.getAttributeNS?.(XLINK_NS, 'href')) {
          anchor.setAttributeNS(XLINK_NS, 'xlink:href', rewritten);
        } else if (anchor.hasAttribute('xlink:href')) {
          anchor.setAttribute('xlink:href', rewritten);
        }
      }
      // Ticket 12-A + BUG-C-1: Portal's strict Fail-Closed CSP (`frame-src <sandboxOrigin>`) blocks
      // navigating the root `appFrame` to any external origin. Redirect same-frame external HTTP(S)
      // link clicks (including cross-origin `<a download>`, where browsers ignore `download` and
      // navigate instead) to a new tab with `noopener,noreferrer` so Portal CSP stays strict and
      // `appFrame` never wedges on `chrome-error://chromewebdata/`.
      if (
        isDirectAppFrame &&
        !ev.shiftKey &&
        !ev.altKey &&
        (!tgt || tgt === '_self' || tgt === '_top' || tgt === '_parent')
      ) {
        const extHref = toExternalHttpUrl(rewritten);
        if (extHref) {
          ev.preventDefault();
          origWindowOpen(extHref, '_blank', 'noopener,noreferrer');
          return;
        }
      }
      if (isNamedFrameTarget(rawTarget) && swHandle) {
        const subTarget = toSameOriginGatewaySubTarget(rewritten, cfg);
        if (subTarget) {
          const relTokens = (anchor.getAttribute('rel') || '').toLowerCase().split(/\s+/);
          const suppressesReferrer =
            relTokens.includes('noreferrer') ||
            (anchor.getAttribute('referrerpolicy') || '').toLowerCase() === 'no-referrer';
          if (suppressesReferrer) {
            ev.preventDefault();
            void sendChildNavExpectation(subTarget, 'GET', true).then(() => {
              origWindowOpen(subTarget, rawTarget);
            });
          } else {
            void sendChildNavExpectation(subTarget, 'GET', false);
          }
        }
      }
    },
    false
  );

  const resolveBaseTarget = (): string =>
    typeof document.querySelector === 'function'
      ? document.querySelector('base[target]')?.getAttribute('target') || ''
      : '';

  const prepareFormSubmission = (form: HTMLFormElement, submitter: HTMLElement | null): void => {
    const subTargetAttr = submitter?.getAttribute?.('formtarget');
    const ownTarget =
      subTargetAttr !== null && subTargetAttr !== undefined
        ? subTargetAttr
        : form.getAttribute('target') || '';
    const rawTarget = ownTarget || resolveBaseTarget();
    const tgt = rawTarget.trim().toLowerCase();
    if (tgt === '_top' || tgt === '_parent') {
      if (subTargetAttr !== null && subTargetAttr !== undefined && submitter) {
        submitter.setAttribute('formtarget', '_self');
      } else {
        form.setAttribute('target', '_self');
      }
    }
    const subActionAttr = submitter?.getAttribute?.('formaction');
    if (subActionAttr) {
      const rewrittenSub = rewriteBackendUrl(subActionAttr, makeRewriteCtx(cfg));
      if (rewrittenSub !== subActionAttr && submitter) {
        submitter.setAttribute('formaction', rewrittenSub);
      }
    }
    const rawAction = form.getAttribute('action');
    if (rawAction) {
      const rewritten = rewriteBackendUrl(rawAction, makeRewriteCtx(cfg));
      if (rewritten !== rawAction) {
        form.setAttribute('action', rewritten);
      }
    }
    if (!swHandle || tgt === '_blank') return;
    const isSameFrame = !tgt || tgt === '_self' || tgt === '_top' || tgt === '_parent';
    const isNamedTarget = isNamedFrameTarget(rawTarget);
    if (!isSameFrame && !isNamedTarget) return;

    const methodAttr =
      submitter?.getAttribute?.('formmethod') || form.getAttribute('method') || 'GET';
    const method = methodAttr.trim().toUpperCase();
    if (method !== 'POST') return;

    const effectiveAction =
      subActionAttr !== null && subActionAttr !== undefined
        ? subActionAttr || location.href
        : form.getAttribute('action') || location.href;
    const subTarget = toSameOriginGatewaySubTarget(effectiveAction, cfg, true);
    if (subTarget) {
      // Synchronously notify SW without calling `ev.preventDefault()` / `requestSubmit()`,
      // preserving submitter fields, `multipart/form-data`, and submit-button disable handlers.
      // SW's bounded event-driven waiter handles any IPC ordering race with the navigation fetch.
      void sendChildNavExpectation(subTarget, 'POST', false, isSameFrame);
    }
  };

  // Bubble phase on `window` so all `<form>` and `document` validation / SPA `ev.preventDefault()`
  // handlers run first and are never bypassed or double-fired (P2-5 / BUG-03).
  const submitTarget = typeof window.addEventListener === 'function' ? window : document;
  submitTarget.addEventListener(
    'submit',
    (ev: Event) => {
      const submitEv = ev as SubmitEvent;
      if (submitEv.defaultPrevented) return;
      const form = submitEv.target as HTMLFormElement | null;
      if (!form || form.tagName !== 'FORM') return;
      prepareFormSubmission(form, (submitEv.submitter as HTMLElement | null) ?? null);
    },
    false
  );

  // Programmatic `form.submit()` bypasses DOM `submit` events; mirror target/action normalization
  // and SW POST expectation registration before invoking native submit.
  if (typeof HTMLFormElement !== 'undefined' && HTMLFormElement.prototype) {
    const origFormSubmit = HTMLFormElement.prototype.submit;
    if (typeof origFormSubmit === 'function') {
      HTMLFormElement.prototype.submit = function (this: HTMLFormElement): void {
        try {
          prepareFormSubmission(this, null);
        } catch {
          // ignore malformed form access
        }
        return origFormSubmit.call(this);
      };
    }
  }

  // Sync top-level appFrame route & document title to Portal ONLY from direct child of Portal (`window.parent === window.top`),
  // never from nested sub-iframes inside the app!
  if (isDirectAppFrame && cfg.portalOrigin) {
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
    // authorize legitimate iframe reload / history traversal. `pageshow` immediately disarms any
    // pending expectation (e.g. on BFCache restore) and restores `rootClientId` to the active page.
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
}
