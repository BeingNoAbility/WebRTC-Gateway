/**
 * Same-Origin POST Form Referrer Guard (`rel="noreferrer"` & `<meta name="referrer">`) — WC-02
 * - Keeps the Service Worker's Fail-Closed Anti-CSRF origin proof intact without relaxing a single
 *   check, by temporarily neutralizing self-inflicted referrer stripping ONLY on same-origin POST
 *   form submissions across all targets (`same_frame`, `escape_parent`, `existing_named_frame`,
 *   and `new_context`).
 * - Handles `<form rel="noreferrer">` AND `<meta name="referrer" content="no-referrer|never">`
 *   (case-insensitive, last recognized HTML §4.2.5.1 token wins), including WebKit's child-frame
 *   document policy inheritance on `existing_named_frame` targets (`about:blank` / same-origin).
 * - Restores every temporary DOM attribute via generation-guarded two-turn macrotasks
 *   (`setTimeout(() => setTimeout(restore, 0), 0)`), leaving external cross-origin forms untouched.
 */

import { toAsciiLower, trimAscii } from '../shared/http_headers';

export interface GuardAttrOps {
  getAttr: (el: Element | null | undefined, name: string) => string | null;
  setAttr: (el: Element, name: string, value: string) => void;
  removeAttr: (el: Element, name: string) => void;
  getNamespaceUri: (el: Element) => string | null | undefined;
}

const HTML_NS = 'http://www.w3.org/1999/xhtml';
const MAX_FRAME_DEPTH = 16;

/**
 * Parses a `<meta name="referrer" content="...">` value per WHATWG HTML §4.2.5.1,
 * including legacy aliases (`never` / Blink `none` -> `no-referrer`,
 * `default` -> `no-referrer-when-downgrade`,
 * `origin-when-crossorigin` -> `origin-when-cross-origin`, `always` -> `unsafe-url`).
 * Returns `null` for empty or unrecognized values (which do not override an earlier policy).
 */
export function parseMetaReferrerPolicyValue(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') return null;
  const token = toAsciiLower(trimAscii(raw));
  if (!token) return null;
  switch (token) {
    case 'no-referrer':
    case 'never':
    case 'none':
      return 'no-referrer';
    case 'no-referrer-when-downgrade':
    case 'default':
      return 'no-referrer-when-downgrade';
    case 'same-origin':
    case 'origin':
    case 'strict-origin':
    case 'origin-when-cross-origin':
    case 'strict-origin-when-cross-origin':
    case 'unsafe-url':
      return token;
    case 'origin-when-crossorigin':
      return 'origin-when-cross-origin';
    case 'always':
      return 'unsafe-url';
    default:
      return null;
  }
}

export interface TempAttrManager {
  getLogicalAttr: (el: Element, attrName: string) => string | null;
  setTemporaryAttr: (el: Element, attrName: string, nextVal: string | null) => number;
  restoreTemporaryAttr: (el: Element, attrName: string, expectedGen: number) => void;
  clearTemporaryAttr: (el: Element, attrName: string) => void;
  setTemporaryMetaSentinel: (doc: Document, restorePolicy: string) => () => void;
}

export function createTempAttrManager(attrOps: GuardAttrOps): TempAttrManager {
  const pendingTempAttrs = new WeakMap<
    Element,
    Map<string, { prev: string | null; temp: string | null; gen: number }>
  >();
  const pendingSentinels = new WeakMap<Document, { el: Element; gen: number }>();

  const getLogicalAttr = (el: Element, attrName: string): string | null => {
    const curVal = attrOps.getAttr(el, attrName);
    const pending = pendingTempAttrs.get(el)?.get(attrName);
    if (pending && curVal === pending.temp) {
      return pending.prev;
    }
    return curVal;
  };

  const setTemporaryAttr = (el: Element, attrName: string, nextVal: string | null): number => {
    let map = pendingTempAttrs.get(el);
    if (!map) {
      map = new Map();
      pendingTempAttrs.set(el, map);
    }
    const existing = map.get(attrName);
    const curVal = attrOps.getAttr(el, attrName);
    const prev = existing && curVal === existing.temp ? existing.prev : curVal;
    const gen = (existing?.gen ?? 0) + 1;
    if (nextVal === null) {
      attrOps.removeAttr(el, attrName);
    } else {
      attrOps.setAttr(el, attrName, nextVal);
    }
    map.set(attrName, { prev, temp: nextVal, gen });
    return gen;
  };

  const restoreTemporaryAttr = (el: Element, attrName: string, expectedGen: number): void => {
    try {
      const map = pendingTempAttrs.get(el);
      const entry = map?.get(attrName);
      if (!entry || entry.gen !== expectedGen) return;
      map!.delete(attrName);
      if (attrOps.getAttr(el, attrName) === entry.temp) {
        if (entry.prev === null) {
          attrOps.removeAttr(el, attrName);
        } else {
          attrOps.setAttr(el, attrName, entry.prev);
        }
      }
    } catch {
      // ignore
    }
  };

  const clearTemporaryAttr = (el: Element, attrName: string): void => {
    pendingTempAttrs.get(el)?.delete(attrName);
  };

  const setTemporaryMetaSentinel = (doc: Document, restorePolicy: string): (() => void) => {
    try {
      const host = doc.head || doc.documentElement;
      if (!host || typeof doc.createElement !== 'function') return () => {};
      const existing = pendingSentinels.get(doc);
      const gen = (existing?.gen ?? 0) + 1;
      let el = existing?.el;
      if (!el || !el.isConnected) {
        el = doc.createElement('meta');
        attrOps.setAttr(el, 'name', 'referrer');
        attrOps.setAttr(el, 'content', 'same-origin');
        host.appendChild(el);
      } else {
        attrOps.setAttr(el, 'content', 'same-origin');
      }
      pendingSentinels.set(doc, { el, gen });
      return () => {
        try {
          const cur = pendingSentinels.get(doc);
          if (!cur || cur.gen !== gen) return;
          pendingSentinels.delete(doc);
          if (cur.el.isConnected) {
            // Re-apply the inherited policy before removing the sentinel so non-navigated
            // `about:blank` / download targets revert their live policy container cleanly.
            attrOps.setAttr(cur.el, 'content', restorePolicy);
            cur.el.remove();
          }
        } catch {
          // ignore
        }
      };
    } catch {
      return () => {};
    }
  };

  return {
    getLogicalAttr,
    setTemporaryAttr,
    restoreTemporaryAttr,
    clearTemporaryAttr,
    setTemporaryMetaSentinel,
  };
}

/**
 * Finds the `<meta name="referrer">` element whose policy currently governs `doc` ONLY when
 * its effective HTML §4.2.5.1 policy is `'no-referrer'` (including legacy `'never'`).
 */
export function findEffectiveNoReferrerMeta(
  doc: Document | null | undefined,
  attrOps: GuardAttrOps,
  getLogicalAttr: (el: Element, attrName: string) => string | null
): Element | null {
  if (!doc || typeof doc.querySelectorAll !== 'function') return null;
  let metas: ArrayLike<Element>;
  try {
    metas = doc.querySelectorAll('meta[name]');
  } catch {
    return null;
  }
  let effectivePolicy: string | null = null;
  let effectiveEl: Element | null = null;
  for (let i = 0; i < metas.length; i++) {
    const el = metas[i];
    const ns = attrOps.getNamespaceUri(el);
    if (ns !== undefined && ns !== HTML_NS) continue;
    const rawName = attrOps.getAttr(el, 'name');
    if (!rawName || toAsciiLower(trimAscii(rawName)) !== 'referrer') continue;
    const policy = parseMetaReferrerPolicyValue(getLogicalAttr(el, 'content'));
    if (policy !== null) {
      effectivePolicy = policy;
      effectiveEl = el;
    }
  }
  return effectivePolicy === 'no-referrer' ? effectiveEl : null;
}

/**
 * Locates an existing same-origin named frame within the current sandbox frame hierarchy
 * (never crossing into top-level Portal) so WebKit child-frame inherited `no-referrer` policies
 * can be temporarily lifted during same-origin POST submission.
 */
function readSafeWinOrigin(win: Window): string {
  try {
    if (typeof win.origin === 'string' && win.origin && win.origin !== 'null') {
      return win.origin;
    }
    const locOrigin = win.location?.origin;
    return typeof locOrigin === 'string' && locOrigin !== 'null' ? locOrigin : '';
  } catch {
    return '';
  }
}

export function findSameOriginNamedFrameWindow(
  targetName: string,
  rootWin?: Window
): Window | null {
  if (!targetName || targetName.startsWith('_')) return null;
  const startWin = rootWin ?? (typeof window !== 'undefined' ? window : undefined);
  if (!startWin) return null;

  let curOrigin = '';
  let topWin: Window | null = null;
  try {
    curOrigin = readSafeWinOrigin(startWin);
    topWin = startWin.top ?? null;
  } catch {
    return null;
  }
  if (!curOrigin) return null;

  let topSameOrigin = startWin;
  for (let steps = 0; steps < MAX_FRAME_DEPTH; steps++) {
    let parentWin: Window | null = null;
    try {
      parentWin = topSameOrigin.parent;
    } catch {
      break;
    }
    if (!parentWin || parentWin === topSameOrigin || (topWin && parentWin === topWin)) break;
    if (readSafeWinOrigin(parentWin) !== curOrigin) break;
    topSameOrigin = parentWin;
  }

  const visited = new Set<Window>();
  const search = (win: Window, depth: number): Window | null => {
    if (depth > MAX_FRAME_DEPTH || visited.has(win)) return null;
    visited.add(win);
    try {
      if (readSafeWinOrigin(win) === curOrigin && win.name === targetName) {
        return win;
      }
    } catch {
      return null;
    }
    try {
      const frames = win.frames;
      const len = frames && typeof frames.length === 'number' ? frames.length : 0;
      for (let i = 0; i < len; i++) {
        let child: Window | null = null;
        try {
          child = frames[i];
        } catch {
          continue;
        }
        if (child && typeof child === 'object') {
          const hit = search(child, depth + 1);
          if (hit) return hit;
        }
      }
    } catch {
      // ignore
    }
    return null;
  };

  return search(topSameOrigin, 0);
}

function stripNoReferrerToken(rel: string | null): { changed: boolean; next: string | null } {
  if (!rel) return { changed: false, next: null };
  let found = false;
  const kept: string[] = [];
  for (const tok of rel.split(/[\t\n\f\r ]+/)) {
    if (!tok) continue;
    if (toAsciiLower(tok) === 'noreferrer') {
      found = true;
      continue;
    }
    kept.push(tok);
  }
  return { changed: found, next: kept.length > 0 ? kept.join(' ') : null };
}

export interface PostReferrerGuardOptions {
  form: HTMLFormElement;
  attrOps: GuardAttrOps;
  tempAttrs: TempAttrManager;
  overrideTarget?: { el: Element; attrName: 'target' | 'formtarget' };
  namedFrameTarget?: string;
}

/**
 * Applies temporary same-origin POST referrer protection (`target="_self"` when redirecting a
 * new-context POST, stripping `noreferrer` from `form[rel]`, and lifting `<meta name="referrer"
 * content="no-referrer|never">` on the submitting document and any same-origin target frame),
 * then restores all mutated attributes on a generation-guarded two-turn macrotask.
 */
export function applySameOriginPostGuards(opts: PostReferrerGuardOptions): void {
  const { form, attrOps, tempAttrs, overrideTarget, namedFrameTarget } = opts;
  const restorers: Array<() => void> = [];

  if (overrideTarget) {
    const gen = tempAttrs.setTemporaryAttr(overrideTarget.el, overrideTarget.attrName, '_self');
    restorers.push(() => tempAttrs.restoreTemporaryAttr(overrideTarget.el, overrideTarget.attrName, gen));
  }

  const logicalRel = tempAttrs.getLogicalAttr(form, 'rel');
  const relStripped = stripNoReferrerToken(logicalRel);
  if (relStripped.changed) {
    const relGen = tempAttrs.setTemporaryAttr(form, 'rel', relStripped.next);
    restorers.push(() => tempAttrs.restoreTemporaryAttr(form, 'rel', relGen));
  }

  const submitDoc = form.ownerDocument || (typeof document !== 'undefined' ? document : null);
  const submitMeta = findEffectiveNoReferrerMeta(submitDoc, attrOps, tempAttrs.getLogicalAttr);
  if (submitMeta) {
    const metaGen = tempAttrs.setTemporaryAttr(submitMeta, 'content', 'same-origin');
    restorers.push(() => tempAttrs.restoreTemporaryAttr(submitMeta, 'content', metaGen));
  }

  if (namedFrameTarget) {
    const targetWin = findSameOriginNamedFrameWindow(namedFrameTarget);
    let targetDoc: Document | null = null;
    try {
      targetDoc = targetWin?.document ?? null;
    } catch {
      targetDoc = null;
    }
    if (targetDoc && targetDoc !== submitDoc) {
      const targetMeta = findEffectiveNoReferrerMeta(targetDoc, attrOps, tempAttrs.getLogicalAttr);
      if (targetMeta) {
        const targetMetaGen = tempAttrs.setTemporaryAttr(targetMeta, 'content', 'same-origin');
        restorers.push(() =>
          tempAttrs.restoreTemporaryAttr(targetMeta, 'content', targetMetaGen)
        );
      } else if (submitMeta) {
        // WebKit snapshots the creator's `no-referrer` onto an initial `about:blank` / `srcdoc`
        // child frame and reads the target frame's policy on `<form target="child">` POSTs.
        restorers.push(tempAttrs.setTemporaryMetaSentinel(targetDoc, 'no-referrer'));
      }
    }
  }

  if (restorers.length === 0) return;

  // Generation-guarded two-turn macrotask restore (`setTimeout(() => setTimeout(restore, 0), 0)`):
  // - Never `queueMicrotask`, which fires before native submit reads `target`/`rel`/`meta`.
  // - A single `setTimeout(..., 0)` runs BEFORE Gecko's async form-submission runnable reads DOM
  //   attributes; two turns guarantee all 3 engines commit the POST before attributes restore.
  const restoreAll = (): void => {
    for (const restore of restorers) {
      restore();
    }
  };
  setTimeout(() => setTimeout(restoreAll, 0), 0);
}
