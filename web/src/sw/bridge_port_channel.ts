/**
 * Service Worker Bridge MessagePort Control Plane.
 * Dispatches Portal -> SW control messages (`BRIDGE_META_UPDATE`, `BRIDGE_WS_CLOSED`,
 * `BRIDGE_COOKIE_DELTAS`, `BRIDGE_PONG`, `PORTAL_PING`, `BRIDGE_TAB_CLOSE`,
 * `BRIDGE_REGISTER_ENTER_NONCE`, `BRIDGE_CHECK_UNCONTROLLED_NAV`) and manages
 * background-tab-safe `BRIDGE_PING` liveness probes.
 */

import type { CookieDelta } from '../shared/ipc';
import { isBackendMeta, isCookieDelta, isRecord } from '../shared/ipc';
import type { TabSession } from './bounded_ttl_store';
import { BRIDGE_PING_TIMEOUT_MS, type UncontrolledNavCheckResult } from './client_pruner';

export interface BridgePortHooks {
  onBridgeCookieDeltas?: (session: TabSession, deltas: CookieDelta[]) => void;
  onCheckUncontrolledNav?: (tabId: string) => Promise<UncontrolledNavCheckResult>;
  unregisterClientWebSocket(session: TabSession, wsId: string): void;
  removeSession(tabId: string): void;
  registerEnterNonce(nonce: string, tabId: string, nextPath: string): void;
}

export function closePortQuietly(port: MessagePort): void {
  try {
    port.close();
  } catch {
    // ignore
  }
}

export function postPortQuietly(port: MessagePort, msg: unknown): void {
  try {
    port.postMessage(msg);
  } catch {
    // ignore
  }
}

export class BridgePortController {
  private readonly pingWaiters = new Map<
    string,
    { resolve: (alive: boolean) => void; timer: ReturnType<typeof setTimeout> }
  >();
  private pingSeq = 0;

  bindPort(session: TabSession, port: MessagePort, hooks: BridgePortHooks): void {
    port.onmessage = (ev: MessageEvent) => {
      this.handleMessage(session, port, ev.data, hooks);
    };
    port.start?.();
  }

  ping(session: TabSession, timeoutMs = BRIDGE_PING_TIMEOUT_MS): Promise<boolean> {
    if (!session.port) return Promise.resolve(false);
    const pingId = `p_${++this.pingSeq}`;
    return new Promise<boolean>((resolve) => {
      const timer = setTimeout(() => {
        this.pingWaiters.delete(pingId);
        resolve(false);
      }, timeoutMs);
      this.pingWaiters.set(pingId, { resolve, timer });
      try {
        session.port!.postMessage({ type: 'BRIDGE_PING', pingId });
      } catch {
        clearTimeout(timer);
        this.pingWaiters.delete(pingId);
        resolve(false);
      }
    });
  }

  private handleMessage(
    session: TabSession,
    port: MessagePort,
    data: unknown,
    hooks: BridgePortHooks
  ): void {
    if (!isRecord(data) || typeof data.type !== 'string') return;
    switch (data.type) {
      case 'BRIDGE_META_UPDATE':
        if (!isBackendMeta(data.meta)) return;
        session.meta = data.meta;
        if (data.replaceCookies === true) {
          const deltas = session.cookieMirror.replaceFromAuthoritative(
            data.meta.initialCookies ?? []
          );
          if (deltas.length > 0) hooks.onBridgeCookieDeltas?.(session, deltas);
        } else if (data.meta.initialCookies && data.meta.initialCookies.length > 0) {
          session.cookieMirror.applyDeltas(data.meta.initialCookies);
        }
        return;

      case 'BRIDGE_WS_CLOSED':
        if (typeof data.wsId === 'string') {
          hooks.unregisterClientWebSocket(session, data.wsId);
        }
        return;

      case 'BRIDGE_COOKIE_DELTAS':
        if (Array.isArray(data.deltas)) {
          const valid = data.deltas.filter(isCookieDelta);
          if (valid.length > 0) {
            session.cookieMirror.applyDeltas(valid);
            hooks.onBridgeCookieDeltas?.(session, valid);
          }
        }
        return;

      case 'BRIDGE_PONG':
        if (typeof data.pingId === 'string') {
          const pw = this.pingWaiters.get(data.pingId);
          if (pw) {
            this.pingWaiters.delete(data.pingId);
            clearTimeout(pw.timer);
            pw.resolve(true);
          }
        }
        return;

      case 'PORTAL_PING':
        if (typeof data.pingId === 'string') {
          postPortQuietly(port, { type: 'PORTAL_PONG', pingId: data.pingId });
        }
        return;

      case 'BRIDGE_TAB_CLOSE':
        hooks.removeSession(session.tabId);
        return;

      case 'BRIDGE_REGISTER_ENTER_NONCE':
        if (typeof data.nonce === 'string') {
          const nonce = data.nonce.trim();
          const nextPath = typeof data.nextPath === 'string' ? data.nextPath : '/';
          if (nonce.length >= 16 && nonce.length <= 128) {
            hooks.registerEnterNonce(nonce, session.tabId, nextPath);
            postPortQuietly(port, { type: 'BRIDGE_ENTER_NONCE_ACK', nonce });
          }
        }
        return;

      case 'BRIDGE_CHECK_UNCONTROLLED_NAV':
        if (typeof data.probeId === 'string') {
          this.handleUncontrolledNavProbe(session.tabId, port, data.probeId, hooks);
        }
        return;
    }
  }

  private handleUncontrolledNavProbe(
    tabId: string,
    port: MessagePort,
    probeId: string,
    hooks: BridgePortHooks
  ): void {
    const checkFn = hooks.onCheckUncontrolledNav;
    if (!checkFn) {
      postPortQuietly(port, {
        type: 'BRIDGE_UNCONTROLLED_NAV_RESULT',
        probeId,
        uncontrolled: false,
      });
      return;
    }
    void checkFn(tabId)
      .catch((): UncontrolledNavCheckResult => ({ uncontrolled: false }))
      .then((res) => {
        postPortQuietly(port, {
          type: 'BRIDGE_UNCONTROLLED_NAV_RESULT',
          probeId,
          uncontrolled: res.uncontrolled === true,
          ...(res.recoveryPath ? { recoveryPath: res.recoveryPath } : {}),
        });
      });
  }
}
