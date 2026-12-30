/**
 * Compatibility Patch Entrypoint (/__p2p_gw__/assets/patch.<hash>.js) — Pure Compat Layer, ZERO Security Duties!
 * Reads per-session boot config from SW-served `/__p2p_gw__/boot.js` (`globalThis.__P2P_GW_BOOT__`),
 * captures & stubs `navigator.serviceWorker`, and wires modular cookie/fetch/XHR/WebSocket/navigation patches.
 */

import { isCookieDelta, isRecord } from '../shared/ipc';
import {
  CHILD_BRIDGE_KEY,
  installChildIframePatch,
  isPatchableSameOriginChildWindow,
  type ChildBridgeControl,
} from './child_iframe_patch';
import {
  createVirtualCookieStore,
  installCookiePatch,
  parseDocumentCookieAssignment,
  resolveEffectiveCookiePathname,
  type CookieParseContext,
} from './cookie_patch';
import {
  createVirtualEventSourceClass,
  installEventSourcePatch,
} from './eventsource_patch';
import {
  MAX_BEACON_BYTES,
  buildPatchedRequestInit,
  computeBeaconBodyByteLength,
  createBeaconQuotaTracker,
  installBeaconPatch,
  installFetchAndXhrPatch,
  installWorkerFetchAndXhrPatch,
  installXhrPatch,
  isGeckoFetchKeepaliveSwBypass,
  isSameCanonicalRequestUrl,
} from './fetch_xhr_patch';
import { parseMetaReferrerPolicyValue } from './form_referrer_guard';
import { installNavigationPatch } from './nav_patch';
import {
  installObjectEmbedPatch,
  MAX_OBJECT_EMBED_BYTES,
  MAX_TOTAL_OBJECT_EMBED_BYTES,
  resolveObjectEmbedUrl,
} from './object_embed_patch';
import { installSwKeepalive } from './sw_keepalive';
import type { PrivateSWHandle, RuntimePatchConfig } from './types';
import { installVirtualWebSocket } from './ws_client_patch';
import { XhrUploadProgressTracker, computeXhrBodyByteLength } from './xhr_upload_progress';

export {
  MAX_BEACON_BYTES,
  buildPatchedRequestInit,
  computeBeaconBodyByteLength,
  computeXhrBodyByteLength,
  createBeaconQuotaTracker,
  createVirtualCookieStore,
  createVirtualEventSourceClass,
  installBeaconPatch,
  installChildIframePatch,
  installEventSourcePatch,
  installNavigationPatch,
  installObjectEmbedPatch,
  installSwKeepalive,
  installXhrPatch,
  isGeckoFetchKeepaliveSwBypass,
  isPatchableSameOriginChildWindow,
  isSameCanonicalRequestUrl,
  MAX_OBJECT_EMBED_BYTES,
  MAX_TOTAL_OBJECT_EMBED_BYTES,
  parseDocumentCookieAssignment,
  parseMetaReferrerPolicyValue,
  resolveEffectiveCookiePathname,
  resolveObjectEmbedUrl,
  XhrUploadProgressTracker,
  type CookieParseContext,
};

interface ServiceWorkerStubResult {
  handle: PrivateSWHandle;
  restore: () => void;
}

function stubServiceWorkerOnWindow(targetWin: Window): ServiceWorkerStubResult | null {
  const nav = targetWin?.navigator;
  if (!nav || !('serviceWorker' in nav)) {
    return null;
  }
  const realSw = nav.serviceWorker;
  if (!realSw) return null;

  const proto = Object.getPrototypeOf(realSw) as ServiceWorkerContainer | null;
  const ctrlGetter = proto ? Object.getOwnPropertyDescriptor(proto, 'controller')?.get : undefined;
  const readyGetter = proto ? Object.getOwnPropertyDescriptor(proto, 'ready')?.get : undefined;
  const realAddListener = realSw.addEventListener.bind(realSw);

  const handle: PrivateSWHandle = {
    getController: () => (ctrlGetter ? (ctrlGetter.call(realSw) as ServiceWorker | null) : realSw.controller),
    getReady: () => (readyGetter ? (readyGetter.call(realSw) as Promise<ServiceWorkerRegistration>) : realSw.ready),
    addMessageListener: (fn) => realAddListener('message', fn as EventListener),
  };

  const neverReady = new Promise<ServiceWorkerRegistration>(() => {});
  const TargetEventTarget = (targetWin as unknown as { EventTarget?: typeof EventTarget }).EventTarget || EventTarget;
  const TargetDOMException = (targetWin as unknown as { DOMException?: typeof DOMException }).DOMException || DOMException;
  const dummyTarget = new TargetEventTarget();
  const swStub = {
    controller: null,
    ready: neverReady,
    oncontrollerchange: null,
    onmessage: null,
    onmessageerror: null,
    register: () =>
      Promise.reject(
        new TargetDOMException('ServiceWorker registration is managed by WebRTC Gateway', 'SecurityError')
      ),
    getRegistration: () => Promise.resolve(undefined),
    getRegistrations: () => Promise.resolve([]),
    startMessages: () => {},
    addEventListener: dummyTarget.addEventListener.bind(dummyTarget),
    removeEventListener: dummyTarget.removeEventListener.bind(dummyTarget),
    dispatchEvent: dummyTarget.dispatchEvent.bind(dummyTarget),
  };

  let restore = () => {};
  const hadNavOwn = Object.prototype.hasOwnProperty.call(nav, 'serviceWorker');
  const origNavDesc = Object.getOwnPropertyDescriptor(nav, 'serviceWorker');
  try {
    Object.defineProperty(nav, 'serviceWorker', {
      configurable: true,
      enumerable: true,
      get: () => swStub,
    });
    restore = () => {
      try {
        if (hadNavOwn && origNavDesc) {
          Object.defineProperty(nav, 'serviceWorker', origNavDesc);
        } else {
          delete (nav as unknown as Record<string, unknown>).serviceWorker;
        }
      } catch {
        // ignore
      }
    };
  } catch {
    const keys = ['register', 'getRegistrations', 'getRegistration', 'ready'] as const;
    const saved = keys.map((k) => ({
      key: k,
      hadOwn: Object.prototype.hasOwnProperty.call(realSw, k),
      desc: Object.getOwnPropertyDescriptor(realSw, k),
    }));
    try {
      Object.defineProperty(realSw, 'register', { value: swStub.register, configurable: true });
      Object.defineProperty(realSw, 'getRegistrations', { value: swStub.getRegistrations, configurable: true });
      Object.defineProperty(realSw, 'getRegistration', { value: swStub.getRegistration, configurable: true });
      Object.defineProperty(realSw, 'ready', { get: () => neverReady, configurable: true });
      restore = () => {
        for (const item of saved) {
          try {
            if (item.hadOwn && item.desc) {
              Object.defineProperty(realSw, item.key, item.desc);
            } else {
              delete (realSw as unknown as Record<string, unknown>)[item.key];
            }
          } catch {
            // ignore
          }
        }
      };
    } catch {
      // ignore
    }
  }

  return { handle, restore };
}

function captureAndStubServiceWorker(): PrivateSWHandle | null {
  if (typeof window === 'undefined') return null;
  return stubServiceWorkerOnWindow(window)?.handle ?? null;
}

const g = globalThis as unknown as Record<string, unknown>;

function parseRawBootObject(raw: unknown): RuntimePatchConfig | null {
  if (!isRecord(raw)) return null;
  const rawInit = Array.isArray(raw.initCookies) ? raw.initCookies.filter(isCookieDelta) : [];
  return {
    nodeId: typeof raw.nodeId === 'string' ? raw.nodeId : '',
    portalOrigin: typeof raw.portalOrigin === 'string' ? raw.portalOrigin : '',
    backendOrigin: typeof raw.backendOrigin === 'string' ? raw.backendOrigin : '',
    cookieSecureContext:
      typeof raw.cookieSecureContext === 'boolean' ? raw.cookieSecureContext : undefined,
    pinnedPk: typeof raw.pinnedPk === 'string' ? raw.pinnedPk : undefined,
    initCookies: rawInit,
  };
}

function loadRuntimeConfig(isWorker: boolean): RuntimePatchConfig | null {
  if (isWorker) {
    const wCfg = g.__P2P_GW_WORKER_CFG__;
    if (!isRecord(wCfg)) return null;
    return {
      nodeId: '',
      portalOrigin: '',
      backendOrigin: typeof wCfg.backendOrigin === 'string' ? wCfg.backendOrigin : '',
      initCookies: [],
    };
  }

  // Primary path: SW-served `/__p2p_gw__/boot.js` sets `globalThis.__P2P_GW_BOOT__` (immediately deleted!).
  if (g.__P2P_GW_BOOT__ !== undefined) {
    const raw = g.__P2P_GW_BOOT__;
    try {
      delete g.__P2P_GW_BOOT__;
    } catch {
      g.__P2P_GW_BOOT__ = undefined;
    }
    return parseRawBootObject(raw);
  }
  return null;
}

if (typeof window !== 'undefined' || typeof self !== 'undefined') {
  // Per WHATWG HTML §7.5.2.2, navigating an initial `about:blank` iframe to a same-origin HTTP
  // document reuses the same Window object. Cleanly tear down any temporary parent-installed child
  // bridge before bootstrapping this document's own full patch.js from `__P2P_GW_BOOT__`.
  const existingChildBridge = g[CHILD_BRIDGE_KEY] as ChildBridgeControl | undefined;
  if (
    existingChildBridge &&
    typeof existingChildBridge.teardown === 'function' &&
    g.__P2P_GW_BOOT__ !== undefined
  ) {
    try {
      existingChildBridge.teardown();
    } catch {
      // ignore
    }
  }
  if (!g.__P2P_GW_PATCH_INSTALLED__) {
    const isWorker = typeof document === 'undefined';
    const cfg = loadRuntimeConfig(isWorker);
    if (cfg) {
      g.__P2P_GW_PATCH_INSTALLED__ = true;
      if (isWorker) {
        installWorkerFetchAndXhrPatch(cfg);
        installEventSourcePatch(cfg);
      } else {
        const swHandle = captureAndStubServiceWorker();
        const notifyPortalSwEvicted = () => {
          // Always reach Portal (window.top) even when triggered inside a nested child iframe.
          // Never fall back to wildcard `'*'` targetOrigin (A3-04).
          if (!cfg.portalOrigin) return;
          const targetWin = window.top && window.top !== window ? window.top : window.parent;
          if (targetWin && targetWin !== window) {
            try {
              targetWin.postMessage({ type: 'P2P_SW_EVICTED' }, cfg.portalOrigin);
            } catch {
              // ignore
            }
          }
        };
        let totalOpenSockets = 0;
        const onSocketCountChange = (delta: number) => {
          totalOpenSockets = Math.max(0, totalOpenSockets + delta);
        };
        const cookieState = installCookiePatch(cfg, swHandle, notifyPortalSwEvicted);
        installFetchAndXhrPatch(cfg, cookieState, notifyPortalSwEvicted);
        const gatewayFetch = window.fetch.bind(window);
        const beaconQuota = createBeaconQuotaTracker();
        installBeaconPatch(cfg, { fetchImpl: gatewayFetch, quotaTracker: beaconQuota });
        installEventSourcePatch(cfg, { notifyPortalSwEvicted });
        installVirtualWebSocket(
          cfg,
          swHandle,
          () => cookieState.getUnsyncedMutationsPayload(),
          (maxSeq) => cookieState.pruneUnsyncedUpTo(maxSeq),
          (deltas) => cookieState.applyDeltas(deltas),
          { onOpenCountChange: onSocketCountChange }
        );
        installChildIframePatch(cfg, {
          swHandle,
          cookieState,
          notifyPortalSwEvicted,
          stubServiceWorker: (childWin) => stubServiceWorkerOnWindow(childWin)?.restore,
          onSocketCountChange,
          gatewayFetch,
          beaconQuota,
        });
        installNavigationPatch(cfg, swHandle, notifyPortalSwEvicted);
        installObjectEmbedPatch(cfg);
        installSwKeepalive(swHandle, {
          hasActiveActivity: () => totalOpenSockets > 0,
        });
      }
    }
  }
}
