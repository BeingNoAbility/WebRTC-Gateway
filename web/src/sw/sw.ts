/**
 * Thin Service Worker Entrypoint (/__p2p_gw__/sw.js, scope: '/')
 * - Strictly validates `event.source` on `SW_ATTACH_PORT` is `/__p2p_gw__/bridge.html` AND
 *   pins `portalOrigin` to server-injected `self.__P2P_GW_PORTAL_ORIGINS__`.
 * - Intercepts `/__p2p_gw__/enter` (GET + navigate + iframe + one-time nonce bound to nextPath)
 *   and `/__p2p_gw__/boot.js` (bound appFrame clients only).
 * - Routes `SW_WS_OPEN` ONLY for bound clients with background-tab-safe 3000ms liveness check.
 * - Eliminates untrusted `SW_COOKIE_SYNC`; Portal pushes WS cookie deltas over trusted `bridgePort`.
 * - Auto-attaches ONLY when running inside a real `ServiceWorkerGlobalScope` so Node unit tests
 *   can import `createServiceWorkerRuntime` cleanly with zero import-time crashes.
 */

/// <reference lib="webworker" />

import { FetchCtxFlag } from '../protocol/tlv';
import { isBackendMeta, isClientCookieMutation, isRecord } from '../shared/ipc';
import { broadcastClientCookieDeltas, syncCookieDeltasToClients } from './cookie_sync';
import {
  GATEWAY_BOOT_SCRIPT_PATH,
  GATEWAY_DOWNLOAD_PATH,
  GATEWAY_ENTER_PATH,
  handleBootScriptRequest,
  handleDownloadRequest,
  handleFetchEvent,
  shouldBypassGatewayRequest,
} from './fetch_router';
import { BRIDGE_PING_TIMEOUT_MS, SessionRegistry } from './session_registry';

export interface ServiceWorkerRuntimeDeps {
  registry?: SessionRegistry;
  handleBootScriptRequest?: typeof handleBootScriptRequest;
  handleDownloadRequest?: typeof handleDownloadRequest;
  handleFetchEvent?: typeof handleFetchEvent;
  shouldBypassGatewayRequest?: typeof shouldBypassGatewayRequest;
  broadcastClientCookieDeltas?: typeof broadcastClientCookieDeltas;
  syncCookieDeltasToClients?: typeof syncCookieDeltasToClients;
}

export interface ServiceWorkerRuntime {
  readonly registry: SessionRegistry;
  handleInstall(event: ExtendableEvent): void;
  handleActivate(event: ExtendableEvent): void;
  handleMessage(event: ExtendableMessageEvent): void;
  handleFetch(event: FetchEvent): void;
  attach(): void;
}

export function createServiceWorkerRuntime(
  swScope: ServiceWorkerGlobalScope,
  deps: ServiceWorkerRuntimeDeps = {}
): ServiceWorkerRuntime {
  const syncCookieDeltas = deps.syncCookieDeltasToClients ?? syncCookieDeltasToClients;
  const broadcastCookieDeltas = deps.broadcastClientCookieDeltas ?? broadcastClientCookieDeltas;
  const bootScriptHandler = deps.handleBootScriptRequest ?? handleBootScriptRequest;
  const downloadHandler = deps.handleDownloadRequest ?? handleDownloadRequest;
  const fetchHandler = deps.handleFetchEvent ?? handleFetchEvent;
  const bypassCheck = deps.shouldBypassGatewayRequest ?? shouldBypassGatewayRequest;

  const registry: SessionRegistry =
    deps.registry ??
    new SessionRegistry(undefined, {
      onBridgeCookieDeltas: (session, deltas) => {
        void syncCookieDeltas(swScope, '', session.clientIds, deltas).catch(() => {});
      },
      onCheckUncontrolledNav: (tabId) => registry.checkUncontrolledRootNav(swScope, tabId),
    });

  let wsSeq = 0;

  function isGeckoSw(): boolean {
    const ua = typeof swScope.navigator?.userAgent === 'string' ? swScope.navigator.userAgent : '';
    return /\bGecko\/\d/i.test(ua) && !/\b(?:Chrome|Chromium|Edg|Safari|AppleWebKit)\b/i.test(ua);
  }

  function isBridgeWindowSource(source: ExtendableMessageEvent['source']): boolean {
    if (!source || !('url' in source) || typeof source.url !== 'string') return false;
    if (source.type !== 'window') return false;
    try {
      const u = new URL(source.url);
      return u.origin === swScope.location.origin && u.pathname === '/__p2p_gw__/bridge.html';
    } catch {
      return false;
    }
  }

  function handleInstall(event: ExtendableEvent): void {
    event.waitUntil(swScope.skipWaiting());
  }

  function handleActivate(event: ExtendableEvent): void {
    event.waitUntil(swScope.clients.claim());
  }

  function handleMessage(event: ExtendableMessageEvent): void {
    const data = event.data;
    if (!isRecord(data) || typeof data.type !== 'string') return;

    if (data.type === 'SW_ATTACH_PORT') {
      const port = event.ports?.[0];
      const ackPort = event.ports?.[1];
      const sendAck = (ok: boolean) => {
        if (!ackPort) return;
        try {
          ackPort.postMessage({ type: 'SW_ATTACH_ACK', ok });
        } catch {
          // ignore
        }
        try {
          ackPort.close();
        } catch {
          // ignore
        }
      };
      if (
        !isBridgeWindowSource(event.source) ||
        !port ||
        typeof data.tabId !== 'string' ||
        !data.tabId ||
        typeof data.portalOrigin !== 'string' ||
        !data.portalOrigin ||
        !isBackendMeta(data.meta)
      ) {
        port?.close();
        sendAck(false);
        return;
      }
      const attached = registry.attachPort(data.tabId, data.portalOrigin, data.meta, port);
      sendAck(attached);
      if (attached) {
        event.waitUntil(registry.pruneDeadSessions(swScope, data.tabId).catch(() => {}));
      }
      return;
    }

    const clientId =
      event.source && typeof (event.source as Client).id === 'string'
        ? (event.source as Client).id
        : '';

    if (data.type === 'SW_WS_OPEN') {
      const wsPort = event.ports?.[0];
      if (!wsPort) return;
      const target = typeof data.target === 'string' ? data.target : '';
      const protocols = Array.isArray(data.protocols)
        ? data.protocols.filter((p): p is string => typeof p === 'string').slice(0, 16)
        : [];
      const inlineMutations = Array.isArray(data.mutations)
        ? data.mutations.filter(isClientCookieMutation)
        : [];
      const inlineSeq =
        typeof data.seq === 'number' && Number.isFinite(data.seq) ? data.seq : undefined;

      if (!target || !target.startsWith('/')) {
        try {
          wsPort.postMessage({ type: 'WS_ERROR', message: 'Invalid WebSocket target' });
        } catch {
          // ignore
        }
        wsPort.close();
        return;
      }

      event.waitUntil(
        (async () => {
          await registry.pruneDeadClientWebSockets(swScope);
          const bound = registry.getBoundSession(clientId, '');
          if (!bound) {
            if (clientId) {
              const liveCaller = await registry.isLiveNestedAppClient(swScope, clientId);
              if (liveCaller) {
                try {
                  liveCaller.postMessage({ type: 'P2P_SW_EVICTED' });
                } catch {
                  // ignore
                }
              }
            }
            try {
              wsPort.postMessage({
                type: 'WS_ERROR',
                message: 'Forbidden: unbound WebSocket client',
              });
            } catch {
              // ignore
            }
            wsPort.close();
            return;
          }

          if (!bound.port || !(await registry.pingBridgePort(bound, BRIDGE_PING_TIMEOUT_MS))) {
            registry.evictDeadPort(bound.tabId, bound.port);
            const liveCaller = await registry.isLiveNestedAppClient(swScope, clientId);
            if (liveCaller) {
              try {
                liveCaller.postMessage({ type: 'P2P_SW_EVICTED' });
              } catch {
                // ignore
              }
            }
            try {
              wsPort.postMessage({
                type: 'WS_ERROR',
                message: 'P2P Gateway session unavailable',
              });
            } catch {
              // ignore
            }
            wsPort.close();
            return;
          }

          const cookieBatch = bound.cookieMirror.prepareOutboundBatch(inlineMutations);
          const wsId = `ws_${Date.now().toString(36)}_${(++wsSeq).toString(36)}`;
          registry.registerClientWebSocket(bound, clientId, wsId);

          try {
            bound.port.postMessage(
              {
                type: 'TUNNEL_WS_OPEN',
                wsId,
                tabId: bound.tabId,
                target,
                protocols,
                fetchCtx: FetchCtxFlag.SAME_ORIGIN_CLIENT,
                cookieMutations: cookieBatch.mutations,
              },
              [wsPort]
            );
          } catch {
            registry.unregisterClientWebSocket(bound, wsId);
            registry.evictDeadPort(bound.tabId, bound.port);
            try {
              wsPort.postMessage({ type: 'WS_ERROR', message: 'Bridge port closed' });
            } catch {
              // ignore
            }
            wsPort.close();
            return;
          }
          const inlineDeltas = cookieBatch.commit({ clientId, seq: inlineSeq });
          if (inlineDeltas.length > 0) {
            await broadcastCookieDeltas(swScope, bound, clientId, inlineDeltas).catch(() => {});
          }
        })()
      );
      return;
    }

    if (data.type === 'P2P_SW_KEEPALIVE') {
      // Standard ExtendableMessageEvent resets the browser's ~30s idle SW termination timer
      // while WebSocket-driven SPAs run without HTTP fetches. Never emit P2P_SW_EVICTED here
      // so an active page reading cached state / direct WS isn't prematurely torn down.
      if (clientId && registry.isBoundClient(clientId)) {
        event.waitUntil(Promise.resolve());
      }
      return;
    }

    if (data.type === 'P2P_EXPECT_NAV') {
      registry.markExpectedRootNav(clientId);
      return;
    }

    if (data.type === 'P2P_NAV_SETTLED') {
      registry.clearExpectedRootNav(clientId);
      return;
    }

    if (data.type === 'SW_PREPARE_DOWNLOAD') {
      const replyPort = event.ports?.[0];
      const target = typeof data.target === 'string' ? data.target : '';
      const filename = typeof data.filename === 'string' ? data.filename : '';
      const session = clientId ? registry.getBoundSession(clientId, '') : null;
      if (session) {
        const token = registry.registerDownloadToken(session.tabId, target, filename);
        if (replyPort) {
          try {
            replyPort.postMessage(token ? { ok: true, token } : { ok: false });
            replyPort.close();
          } catch {
            // ignore
          }
        }
        return;
      }
      event.waitUntil(
        (async () => {
          let evicted = false;
          if (clientId && registry.getActiveSessionCount() === 0) {
            const liveCaller = await registry.isLiveNestedAppClient(swScope, clientId);
            if (liveCaller) {
              evicted = true;
              try {
                liveCaller.postMessage({ type: 'P2P_SW_EVICTED' });
              } catch {
                // ignore
              }
            }
          }
          if (replyPort) {
            try {
              replyPort.postMessage({ ok: false, evicted });
              replyPort.close();
            } catch {
              // ignore
            }
          }
        })()
      );
      return;
    }

    if (data.type === 'SW_EXPECT_CHILD_NAV') {
      const replyPort = event.ports?.[0];
      const target = typeof data.target === 'string' ? data.target : '';
      const method = typeof data.method === 'string' ? data.method : 'GET';
      const sameFrame = data.sameFrame === true;
      const ok = registry.registerChildNavExpectation(clientId, target, method, sameFrame);
      if (replyPort) {
        try {
          replyPort.postMessage({ ok });
          replyPort.close();
        } catch {
          // ignore
        }
      }
      return;
    }

    if (data.type === 'SW_REGISTER_BLOB_WORKER') {
      const blobUrl = typeof data.blobUrl === 'string' ? data.blobUrl : '';
      registry.registerBlobWorker(clientId, blobUrl, swScope.location.origin);
      return;
    }

    if (data.type === 'SW_REGISTER_MODULE_WORKER') {
      const target = typeof data.target === 'string' ? data.target : '';
      registry.registerModuleWorkerHint(clientId, target);
      return;
    }

    if (data.type === 'SW_COOKIE_MUTATE') {
      const rawMuts = Array.isArray(data.mutations)
        ? data.mutations.filter(isClientCookieMutation)
        : [];
      const seq = typeof data.seq === 'number' ? data.seq : undefined;
      const ackPort = event.ports?.[0];

      event.waitUntil(
        (async () => {
          const session = registry.getBoundSession(clientId, '');
          if (!session) {
            try {
              ackPort?.close();
            } catch {
              // ignore
            }
            return;
          }
          let applied = true;
          if (rawMuts.length > 0) {
            if (
              clientId &&
              typeof seq === 'number' &&
              seq > 0 &&
              session.cookieMirror.isStaleClientSeq(clientId, seq)
            ) {
              applied = false;
            } else {
              const deltas = session.cookieMirror.applyClientMutations(rawMuts, {
                clientId,
                seq,
                queueForUpstream: true,
              });
              if (deltas.length > 0) {
                await broadcastCookieDeltas(swScope, session, clientId, deltas);
              }
            }
          }
          if (ackPort) {
            try {
              ackPort.postMessage({ type: 'COOKIE_MUTATE_ACK', seq, applied });
              ackPort.close();
            } catch {
              // ignore
            }
          }
        })()
      );
    }
  }

  function handleFetch(event: FetchEvent): void {
    let reqUrl: URL;
    try {
      reqUrl = new URL(event.request.url);
    } catch {
      return;
    }
    if (reqUrl.origin === swScope.location.origin && reqUrl.pathname === GATEWAY_ENTER_PATH) {
      event.respondWith(
        Promise.resolve(
          registry.handleEnterNavigation(reqUrl, event.resultingClientId, event.clientId, {
            method: event.request.method,
            mode: event.request.mode,
            destination: event.request.destination,
            useHtmlMetaRefresh: isGeckoSw(),
          })
        )
      );
      return;
    }
    if (
      reqUrl.origin === swScope.location.origin &&
      reqUrl.pathname === GATEWAY_BOOT_SCRIPT_PATH
    ) {
      event.respondWith(bootScriptHandler(swScope, registry, event));
      return;
    }
    if (reqUrl.origin === swScope.location.origin && reqUrl.pathname === GATEWAY_DOWNLOAD_PATH) {
      event.respondWith(downloadHandler(swScope, registry, event));
      return;
    }
    if (bypassCheck(reqUrl, swScope.location.origin)) {
      return;
    }
    event.respondWith(fetchHandler(swScope, registry, event));
  }

  function attach(): void {
    swScope.addEventListener('install', handleInstall);
    swScope.addEventListener('activate', handleActivate);
    swScope.addEventListener('message', handleMessage);
    swScope.addEventListener('fetch', handleFetch);
  }

  return {
    registry,
    handleInstall,
    handleActivate,
    handleMessage,
    handleFetch,
    attach,
  };
}

if (
  typeof self !== 'undefined' &&
  'clients' in self &&
  typeof self.addEventListener === 'function'
) {
  createServiceWorkerRuntime(self as unknown as ServiceWorkerGlobalScope).attach();
}
