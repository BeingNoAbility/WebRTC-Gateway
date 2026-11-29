/**
 * Service Worker Active-Session Keepalive
 * - Prevents browser 30s idle Service Worker termination when a proxied SPA communicates
 *   primarily over direct MessagePort WebSockets (e.g., TrueNAS, Home Assistant, Code-Server)
 *   without triggering HTTP fetches.
 * - Sends standard W3C `ExtendableMessageEvent` (`P2P_SW_KEEPALIVE`) from the direct root
 *   `appFrame` while the page is visible or owns at least one active/connecting VirtualWebSocket.
 * - Preserves zero temporal overlap security invariants (never keeps `bridge.html` mounted).
 */

import type { PrivateSWHandle } from './types';

export const SW_KEEPALIVE_INTERVAL_MS = 20_000;

export interface SwKeepaliveOptions {
  intervalMs?: number;
  hasActiveActivity?: () => boolean;
  isDocumentVisible?: () => boolean;
  isDirectAppFrame?: boolean;
}

export interface SwKeepaliveController {
  pingNow: () => void;
  stop: () => void;
}

function defaultIsDirectAppFrame(): boolean {
  return (
    typeof window !== 'undefined' &&
    Boolean(window.parent) &&
    window.parent !== window &&
    window.parent === window.top
  );
}

function defaultIsDocumentVisible(): boolean {
  return typeof document === 'undefined' || document.visibilityState !== 'hidden';
}

export function installSwKeepalive(
  swHandle: PrivateSWHandle | null,
  opts: SwKeepaliveOptions = {}
): SwKeepaliveController {
  const noop: SwKeepaliveController = { pingNow: () => {}, stop: () => {} };
  if (!swHandle) return noop;
  const isRootFrame = opts.isDirectAppFrame ?? defaultIsDirectAppFrame();
  if (!isRootFrame) return noop;

  const intervalMs = opts.intervalMs ?? SW_KEEPALIVE_INTERVAL_MS;
  const isVisible = opts.isDocumentVisible ?? defaultIsDocumentVisible;
  const hasActivity = opts.hasActiveActivity ?? (() => false);

  let stopped = false;
  let timer: ReturnType<typeof setInterval> | null = null;

  const postKeepalive = () => {
    if (stopped) return;
    if (!isVisible() && !hasActivity()) return;
    const ctrl = swHandle.getController();
    if (ctrl) {
      try {
        ctrl.postMessage({ type: 'P2P_SW_KEEPALIVE' });
      } catch {
        // ignore transient worker restart
      }
      return;
    }
    swHandle
      .getReady()
      .then((reg) => {
        if (stopped || (!isVisible() && !hasActivity())) return;
        try {
          reg.active?.postMessage({ type: 'P2P_SW_KEEPALIVE' });
        } catch {
          // ignore
        }
      })
      .catch(() => {});
  };

  const startTimer = () => {
    if (stopped || timer !== null) return;
    timer = setInterval(postKeepalive, intervalMs);
  };

  const stopTimer = () => {
    if (timer !== null) {
      clearInterval(timer);
      timer = null;
    }
  };

  const onVisibilityChange = () => {
    if (!stopped && isVisible()) {
      postKeepalive();
      startTimer();
    }
  };

  const onPageHide = () => {
    stopTimer();
  };

  const onPageShow = () => {
    if (!stopped) {
      postKeepalive();
      startTimer();
    }
  };

  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', onVisibilityChange);
  }
  if (typeof window !== 'undefined') {
    window.addEventListener('pagehide', onPageHide);
    window.addEventListener('pageshow', onPageShow);
  }

  startTimer();

  return {
    pingNow: postKeepalive,
    stop: () => {
      if (stopped) return;
      stopped = true;
      stopTimer();
      if (typeof document !== 'undefined') {
        document.removeEventListener('visibilitychange', onVisibilityChange);
      }
      if (typeof window !== 'undefined') {
        window.removeEventListener('pagehide', onPageHide);
        window.removeEventListener('pageshow', onPageShow);
      }
    },
  };
}
