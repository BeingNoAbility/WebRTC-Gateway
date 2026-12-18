/**
 * Portal Stage Focus, Modal Inert Guard & Evicted-SW Recovery Helpers
 * - Extracted as pure, DOM-injectable functions so `app.ts` and unit tests drive the exact
 *   same production logic with zero duplicated stubs.
 */

export interface InertFrameLike {
  inert?: boolean;
  setAttribute?: (name: string, value: string) => void;
  removeAttribute?: (name: string) => void;
  focus?: () => void;
  blur?: () => void;
}

export interface InertElementLike extends InertFrameLike {
  tagName?: string;
}

export interface DocumentFocusLike {
  activeElement?: unknown;
  body?: { children?: ArrayLike<InertElementLike> } | unknown;
  documentElement?: unknown;
}

/**
 * Keeps the untrusted sandbox `appFrame` strictly `inert` whenever any Portal modal (Owner Auth,
 * Key Mismatch / TOFU, Capability Share, or ICE/TURN Settings) is open so sandboxed apps can
 * never hijack keyboard focus or intercept keystrokes intended for Portal dialogs.
 */
export function syncAppFrameInert(
  frame: InertFrameLike | null,
  modalOpen: boolean,
  doc?: DocumentFocusLike
): void {
  if (!frame) return;
  frame.inert = modalOpen;
  if (modalOpen) {
    try {
      frame.setAttribute?.('inert', '');
    } catch {
      // ignore
    }
    if (doc && doc.activeElement === frame && typeof frame.blur === 'function') {
      try {
        frame.blur();
      } catch {
        // ignore
      }
    }
  } else {
    try {
      frame.removeAttribute?.('inert');
    } catch {
      // ignore
    }
  }
}

/**
 * Synchronizes `inert` across ALL non-modal `<body>` sibling containers (including `#hudHost`,
 * `#appStage`, `#landingView`, and banners) plus the sandbox `appFrame` so neither keyboard `Tab`
 * traversal nor pointer interaction can escape a non-dismissible security blocker (A4-02).
 */
export function syncPortalModalInert(
  modalHost: InertElementLike | null,
  frame: InertFrameLike | null,
  modalOpen: boolean,
  doc?: DocumentFocusLike
): void {
  syncAppFrameInert(frame, modalOpen, doc);
  const body = doc?.body as { children?: ArrayLike<InertElementLike> } | null | undefined;
  const children = body?.children;
  if (!children) return;
  for (let i = 0; i < children.length; i++) {
    const child = children[i];
    if (!child || child === modalHost) continue;
    const tag = typeof child.tagName === 'string' ? child.tagName.toUpperCase() : '';
    if (tag === 'SCRIPT' || tag === 'STYLE' || tag === 'LINK' || tag === 'TEMPLATE') continue;
    child.inert = modalOpen;
    if (modalOpen) {
      try {
        child.setAttribute?.('inert', '');
      } catch {
        // ignore
      }
    } else {
      try {
        child.removeAttribute?.('inert');
      } catch {
        // ignore
      }
    }
  }
}

/**
 * Performs one-time initial focus delegation onto `appFrame` after its first committed load,
 * strictly skipped if any Portal modal is open, `appFrame` is `inert`, or the user has already
 * focused another Portal UI control (e.g. SmartPill or COI banner button).
 */
export function maybeDelegateInitialAppFrameFocus(
  frame: InertFrameLike | null,
  opts: { modalOpen: boolean; doc?: DocumentFocusLike }
): boolean {
  if (!frame || opts.modalOpen || frame.inert) {
    return false;
  }
  const activeEl = opts.doc?.activeElement ?? null;
  const portalControlFocused =
    activeEl !== null &&
    activeEl !== opts.doc?.body &&
    activeEl !== opts.doc?.documentElement &&
    activeEl !== frame;
  if (portalControlFocused) {
    return false;
  }
  if (typeof frame.focus !== 'function') {
    return false;
  }
  try {
    frame.focus();
    return true;
  } catch {
    return false;
  }
}

export interface EvictedSwRecoveryDeps {
  pingSw: (timeoutMs: number) => Promise<boolean>;
  isActive: () => boolean;
  setRecoveryPath: (path: string) => void;
  log: (line: string) => void;
  detachAppFrame: () => void;
  hasMux: () => boolean;
  hasAppFrame: () => boolean;
  restoreStageOverlay: () => void;
  mountSandboxAndApp: () => Promise<void>;
}

export type EvictedSwRecoveryOutcome =
  | 'already_alive'
  | 'aborted'
  | 'overlay_restored'
  | 'remounted';

/**
 * Coordinates Portal recovery when the sandbox Service Worker is evicted by the browser.
 * Guarantees the user is NEVER stranded on a blank white screen when SW eviction coincides
 * with a WebRTC disconnect (`!hasMux()`) or mid-recovery transport drop (`!hasAppFrame()`):
 * `#stageOverlay` is restored immediately after detaching `appFrame` and remains visible
 * until a fresh `appFrame` is actually mounted.
 */
export async function runEvictedSwRecovery(
  deps: EvictedSwRecoveryDeps,
  recoveryPath?: string
): Promise<EvictedSwRecoveryOutcome> {
  if (await deps.pingSw(1_500)) {
    return 'already_alive';
  }
  if (!deps.isActive()) {
    return 'aborted';
  }
  if (recoveryPath && recoveryPath.startsWith('/') && !recoveryPath.startsWith('//')) {
    deps.setRecoveryPath(recoveryPath);
  }
  deps.log('[Bridge] Service Worker was evicted by browser — re-bootstrapping sandbox cleanly');
  deps.detachAppFrame();
  if (!deps.hasMux()) {
    deps.restoreStageOverlay();
    return 'overlay_restored';
  }
  deps.restoreStageOverlay();
  await deps.mountSandboxAndApp();
  if (deps.isActive() && !deps.hasAppFrame()) {
    deps.restoreStageOverlay();
    return 'overlay_restored';
  }
  return 'remounted';
}

/**
 * Merges a Service Worker `WindowClient` recovery path (which omits `#fragment`) with Portal's
 * last synced `currentAppPath`, preserving `#hash` routes (e.g. `/#/torrents` or `/sub?k=42#sec`)
 * whenever `currentAppPath`'s `pathname + search` matches `recoveryPath` (B2-F03).
 */
export function mergeUncontrolledRecoveryPath(
  recoveryPath: string | undefined,
  currentAppPath: string
): string {
  if (!recoveryPath) return currentAppPath;
  const hashIdx = currentAppPath.indexOf('#');
  if (hashIdx >= 0 && !recoveryPath.includes('#')) {
    const curBase = currentAppPath.slice(0, hashIdx);
    if (curBase === recoveryPath) {
      return `${recoveryPath}${currentAppPath.slice(hashIdx)}`;
    }
  }
  return recoveryPath;
}
