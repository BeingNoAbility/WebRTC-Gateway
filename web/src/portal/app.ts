/**
 * Portal Application Entrypoint (/__p2p_gw__/portal.js)
 * - Thin side-effect-guarded entrypoint re-exporting `PortalController` and `SandboxMountManager`.
 * - Auto-boots ONLY in a live Portal browser DOM containing `#landingView` so importing this
 *   module in Node unit tests executes zero DOM or network side effects.
 */

import { PortalController } from './portal_controller';

export {
  CAP_SESSION_MARKER_PREFIX,
  PortalController,
  type PeerSessionCreateArgs,
  type PeerSessionLike,
  type PortalControllerOptions,
  type PortalModalsLike,
  type SmartPillLike,
  type StatsCollectorLike,
} from './portal_controller';

export {
  APP_IFRAME_ALLOW,
  APP_IFRAME_SANDBOX,
  BRIDGE_IFRAME_SANDBOX,
  BridgeInitError,
  MAX_UNCONTROLLED_NAV_RECOVERIES,
  SandboxMountManager,
  UNCONTROLLED_NAV_RECOVERY_WINDOW_MS,
  type SandboxBridgeLike,
  type SandboxMountCallbacks,
  type SandboxMountManagerOptions,
} from './sandbox_mount';

export function bootPortalApp(): PortalController | null {
  if (
    typeof window === 'undefined' ||
    typeof document === 'undefined' ||
    !document.getElementById('landingView')
  ) {
    return null;
  }
  const controller = new PortalController({ win: window, doc: document });
  controller.start();
  return controller;
}

bootPortalApp();
