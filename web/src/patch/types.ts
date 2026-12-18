import type { CookieDelta } from '../shared/ipc';
import type { UrlRewriteContext } from '../shared/url_rewrite';

/** Non-enumerable marker placed on `nav_patch.ts` Worker/SharedWorker wrappers to prevent double-hinting. */
export const PATCHED_WORKER_SYM = Symbol.for('p2p.gw.patchedWorker');

export interface RuntimePatchConfig {
  nodeId: string;
  portalOrigin: string;
  backendOrigin: string;
  cookieSecureContext?: boolean;
  pinnedPk?: string;
  initCookies: CookieDelta[];
}

export interface PrivateSWHandle {
  getController: () => ServiceWorker | null;
  getReady: () => Promise<ServiceWorkerRegistration>;
  addMessageListener: (fn: (ev: MessageEvent) => void) => void;
}

export function resolveEffectiveBaseHref(
  targetWin: Window | undefined,
  fallbackHref: string
): string {
  try {
    const rawBase = targetWin?.document?.baseURI || targetWin?.location?.href || '';
    if (rawBase && (rawBase.startsWith('http://') || rawBase.startsWith('https://'))) {
      return rawBase;
    }
  } catch {
    // ignore cross-origin or detached window errors
  }
  return fallbackHref;
}

export function makeRewriteCtxForWindow(
  cfg: RuntimePatchConfig,
  targetWin?: Window
): UrlRewriteContext {
  const fallbackHref = typeof document !== 'undefined' ? document.baseURI : location.href;
  const baseHref = targetWin ? resolveEffectiveBaseHref(targetWin, fallbackHref) : fallbackHref;
  return {
    currentOrigin: location.origin,
    portalOrigin: cfg.portalOrigin,
    nodeId: cfg.nodeId,
    targetOrigin: cfg.backendOrigin,
    pinnedPk: cfg.pinnedPk,
    baseHref,
  };
}

export function makeRewriteCtx(cfg: RuntimePatchConfig): UrlRewriteContext {
  return makeRewriteCtxForWindow(cfg);
}
