import { toAsciiLower } from '../shared/http_headers';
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
const MAX_NAMED_FRAME_TRAVERSAL_DEPTH = 16;

function isAsciiWs(ch: string): boolean {
  return ch === ' ' || ch === '\t' || ch === '\n' || ch === '\f' || ch === '\r';
}

function isWindowFeatureSep(ch: string): boolean {
  return isAsciiWs(ch) || ch === ',' || ch === '=';
}

/**
 * Parses `window.open(..., features)` per WHATWG HTML §7.2.2.1 / §7.2.2.2 to determine whether
 * `noopener` or `noreferrer` is enabled (treating `=0`, `=no`, `=false` as disabled and bare
 * keywords / `=yes` / `=true` / non-zero integers as enabled, with last-token-wins semantics).
 */
export function hasWindowOpenNoopenerFeature(features?: string): boolean {
  if (typeof features !== 'string' || !features) return false;
  const parsed = new Map<string, string>();
  const n = features.length;
  let i = 0;
  while (i < n) {
    while (i < n && isWindowFeatureSep(features[i])) i++;
    const nameStart = i;
    while (i < n && !isWindowFeatureSep(features[i])) i++;
    const rawName = features.slice(nameStart, i);
    if (!rawName) break;
    let hasEq = false;
    while (i < n && (isAsciiWs(features[i]) || features[i] === '=')) {
      if (features[i] === '=') {
        hasEq = true;
      }
      i++;
    }
    let rawVal = '';
    if (hasEq) {
      const valStart = i;
      while (i < n && !isWindowFeatureSep(features[i])) i++;
      rawVal = features.slice(valStart, i);
    }
    parsed.set(toAsciiLower(rawName), toAsciiLower(rawVal));
  }
  for (const key of ['noopener', 'noreferrer']) {
    if (!parsed.has(key)) continue;
    const val = parsed.get(key) || '';
    if (val === '' || val === 'yes' || val === 'true') return true;
    const numMatch = /^[+-]?\d+/.exec(val);
    if (numMatch && Number.parseInt(numMatch[0], 10) !== 0) return true;
  }
  return false;
}

export type NavigableTargetKind =
  | 'same_frame'
  | 'escape_parent'
  | 'existing_named_frame'
  | 'new_context';

const HTML_NS = 'http://www.w3.org/1999/xhtml';

interface SafeAttrOps {
  getAttr: (el: Element | null | undefined, name: string) => string | null;
  setAttr: (el: Element, name: string, value: string) => void;
  removeAttr: (el: Element, name: string) => void;
  hasAttr: (el: Element | null | undefined, name: string) => boolean;
  getTagNameLower: (el: Element) => string;
  getNamespaceUri: (el: Element) => string | null | undefined;
  isForm: (node: unknown) => node is HTMLFormElement;
}

function callElemProto<R>(
  protoFn: ((...args: unknown[]) => R) | null | undefined,
  el: unknown,
  methodName: string,
  args: unknown[],
  fallback: R
): R {
  if (!el || typeof el !== 'object') return fallback;
  if (typeof protoFn === 'function') {
    try {
      return protoFn.apply(el, args);
    } catch {
      // Plain test mock or incompatible receiver: fall back to own/prototype method
    }
  }
  const fn = (el as Record<string, unknown>)[methodName];
  return typeof fn === 'function' ? (fn as (...a: unknown[]) => R).apply(el, args) : fallback;
}

function createSafeAttrOps(captureStatic: boolean): SafeAttrOps {
  const protoMethod = (key: 'getAttribute' | 'setAttribute' | 'removeAttribute' | 'hasAttribute') => {
    const fn = typeof Element !== 'undefined' ? Element.prototype?.[key] : undefined;
    return typeof fn === 'function' ? (fn as unknown as (...args: unknown[]) => unknown) : null;
  };
  const propGetter = (proto: object | undefined, prop: string) =>
    proto ? (Object.getOwnPropertyDescriptor(proto, prop)?.get ?? null) : null;
  const nodeNameGet = () => propGetter(typeof Node !== 'undefined' ? Node.prototype : undefined, 'nodeName');
  const nsUriGet = () => propGetter(typeof Element !== 'undefined' ? Element.prototype : undefined, 'namespaceURI');

  const snap = captureStatic
    ? {
        getAttribute: protoMethod('getAttribute'),
        setAttribute: protoMethod('setAttribute'),
        removeAttribute: protoMethod('removeAttribute'),
        hasAttribute: protoMethod('hasAttribute'),
        nodeName: nodeNameGet(),
        namespaceURI: nsUriGet(),
        FormCtor: typeof HTMLFormElement !== 'undefined' ? HTMLFormElement : undefined,
      }
    : null;

  const getTagNameLower = (el: Element): string => {
    const getter = snap ? snap.nodeName : nodeNameGet();
    if (getter) {
      try {
        const nn = getter.call(el);
        if (typeof nn === 'string' && nn) return toAsciiLower(nn);
      } catch {
        // ignore
      }
    }
    return typeof el.tagName === 'string' ? toAsciiLower(el.tagName) : '';
  };

  const getNamespaceUri = (el: Element): string | null | undefined => {
    const getter = snap ? snap.namespaceURI : nsUriGet();
    if (getter) {
      try {
        const ns = getter.call(el);
        if (ns === null || typeof ns === 'string') return ns;
      } catch {
        // ignore
      }
    }
    return 'namespaceURI' in el ? (el as { namespaceURI?: string | null }).namespaceURI : undefined;
  };

  return {
    getAttr: (el, name) =>
      callElemProto(snap ? snap.getAttribute : protoMethod('getAttribute'), el, 'getAttribute', [name], null) as
        | string
        | null,
    setAttr: (el, name, value) => {
      callElemProto(snap ? snap.setAttribute : protoMethod('setAttribute'), el, 'setAttribute', [name, value], undefined);
    },
    removeAttr: (el, name) => {
      callElemProto(snap ? snap.removeAttribute : protoMethod('removeAttribute'), el, 'removeAttribute', [name], undefined);
    },
    hasAttr: (el, name) =>
      Boolean(callElemProto(snap ? snap.hasAttribute : protoMethod('hasAttribute'), el, 'hasAttribute', [name], false)),
    getTagNameLower,
    getNamespaceUri,
    isForm(node): node is HTMLFormElement {
      if (!node || typeof node !== 'object') return false;
      const ctor = snap ? snap.FormCtor : typeof HTMLFormElement !== 'undefined' ? HTMLFormElement : undefined;
      if (typeof ctor === 'function' && node instanceof ctor) return true;
      if (getTagNameLower(node as Element) !== 'form') return false;
      const ns = getNamespaceUri(node as Element);
      return ns === undefined || ns === HTML_NS;
    },
  };
}

const dynamicAttrOps = createSafeAttrOps(false);

/**
 * Classifies a raw HTML navigable target per WHATWG HTML §7.1.2 without trimming whitespace:
 * - `""` or exact ASCII case-insensitive `_self` -> `'same_frame'`
 * - exact ASCII case-insensitive `_parent` / `_top` -> `'escape_parent'`
 * - exact `_blank` or any unknown `_`-prefixed target (e.g. `_new`) -> `'new_context'`
 * - any other string (including whitespace-padded values like `" _self "`) -> `'existing_named_frame'`
 *   ONLY if an existing same-sandbox named frame matches literally, otherwise `'new_context'`.
 */
export function resolveNavigableTargetKind(
  rawTarget: string,
  hasNamedFrame: boolean
): NavigableTargetKind {
  if (rawTarget === '') return 'same_frame';
  const lower = toAsciiLower(rawTarget);
  if (lower === '_self') return 'same_frame';
  if (lower === '_parent' || lower === '_top') return 'escape_parent';
  if (lower === '_blank' || rawTarget.startsWith('_')) return 'new_context';
  return hasNamedFrame ? 'existing_named_frame' : 'new_context';
}

/**
 * Checks whether an existing named frame matching `targetName` (case-sensitive per HTML §7.1.2)
 * exists anywhere within the current sandbox frame hierarchy (never crossing into top-level Portal).
 * Combines `window.frames` traversal (covering open/closed Shadow DOM iframes and JS-assigned
 * `window.name`) with light-DOM `iframe[name], frame[name]` queries (covering cross-origin child
 * iframes whose `contentWindow.name` throws `SecurityError`).
 */
export function hasExistingNamedAppFrame(
  targetName: string,
  rootWin?: Window,
  attrOps: SafeAttrOps = dynamicAttrOps
): boolean {
  if (!targetName || targetName.startsWith('_')) return false;
  const startWin = rootWin ?? (typeof window !== 'undefined' ? window : undefined);
  if (!startWin) return false;

  let topSameOrigin: Window = startWin;
  let topWin: Window | null = null;
  try {
    topWin = startWin.top ?? null;
  } catch {
    topWin = null;
  }
  let curOrigin = '';
  try {
    curOrigin =
      startWin.location?.origin || (typeof location !== 'undefined' ? location.origin : '');
  } catch {
    curOrigin = '';
  }
  if (curOrigin && curOrigin !== 'null') {
    let steps = 0;
    while (steps < MAX_NAMED_FRAME_TRAVERSAL_DEPTH) {
      steps++;
      let parentWin: Window | null = null;
      try {
        parentWin = topSameOrigin.parent;
      } catch {
        break;
      }
      if (!parentWin || parentWin === topSameOrigin || (topWin && parentWin === topWin)) {
        break;
      }
      try {
        const parentOrigin = parentWin.location?.origin;
        if (!parentOrigin || parentOrigin !== curOrigin) break;
        topSameOrigin = parentWin;
      } catch {
        break;
      }
    }
  }

  const visited = new Set<Window>();
  const search = (win: Window, depth: number): boolean => {
    if (depth > MAX_NAMED_FRAME_TRAVERSAL_DEPTH || visited.has(win)) return false;
    visited.add(win);

    try {
      if (typeof win.name === 'string' && win.name === targetName) {
        return true;
      }
    } catch {
      // Cross-origin frame access denied
    }

    try {
      const doc =
        win.document ?? (win === startWin && typeof document !== 'undefined' ? document : null);
      if (doc && typeof doc.querySelectorAll === 'function') {
        const els = doc.querySelectorAll('iframe[name], frame[name]');
        if (els && typeof els.length === 'number') {
          for (let i = 0; i < els.length; i++) {
            const frameEl = els[i] as HTMLIFrameElement;
            const ns = attrOps.getNamespaceUri(frameEl);
            if (ns !== undefined && ns !== HTML_NS) {
              continue;
            }
            if (attrOps.getAttr(frameEl, 'name') !== targetName) {
              continue;
            }
            // HTML §7.1.2: a navigable's live target name is `contentWindow.name`, NOT the stale
            // `name` attribute after script mutates `window.name`. Fail-Closed when `contentWindow`
            // is null/undefined (e.g. `<svg><iframe name="x">` or detached frame); fall back to the
            // attribute ONLY when reading `contentWindow.name` throws cross-origin `SecurityError`.
            let cw: Window | null | undefined;
            try {
              cw = frameEl.contentWindow;
            } catch {
              continue;
            }
            if (!cw || typeof cw !== 'object') {
              continue;
            }
            try {
              const liveName = cw.name;
              if (typeof liveName === 'string' && liveName === targetName) {
                return true;
              }
              continue;
            } catch {
              // Cross-origin child frame: fall back to light-DOM `name` attribute.
              return true;
            }
          }
        }
      }
    } catch {
      // ignore SecurityError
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
          if (search(child, depth + 1)) return true;
        }
      }
    } catch {
      // ignore
    }

    return false;
  };

  return search(topSameOrigin, 0);
}

function hasRelToken(rel: string | null | undefined, token: string): boolean {
  if (!rel) return false;
  const targetLower = toAsciiLower(token);
  return rel.split(/[\t\n\f\r ]+/).some((tok) => tok !== '' && toAsciiLower(tok) === targetLower);
}

/**
 * Removes an ASCII case-insensitive whitespace-delimited token from an HTML `rel` attribute value,
 * preserving all other tokens verbatim.
 */
export function stripRelToken(rel: string | null | undefined, token: string): string {
  if (!rel) return '';
  const targetLower = toAsciiLower(token);
  const kept: string[] = [];
  for (const tok of rel.split(/[\t\n\f\r ]+/)) {
    if (!tok || toAsciiLower(tok) === targetLower) continue;
    kept.push(tok);
  }
  return kept.join(' ');
}

/**
 * Serializes a GET `<form>` into its target HTTP(S) URL per WHATWG HTML §4.10.21.3 / §4.10.21.5:
 * constructs `FormData` (supporting 2-arg submitter with 1-arg fallback), maps cross-realm `File`
 * entries via duck-typed `.name`, replaces `parsed.search`, and preserves `parsed.hash`.
 */
export function serializeGetFormActionUrl(
  form: HTMLFormElement,
  submitter: HTMLElement | null,
  rewrittenAction: string,
  baseHref: string
): string | null {
  let parsed: URL;
  try {
    parsed = new URL(rewrittenAction, baseHref);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;

  let fd: FormData;
  let submitterIncluded = false;
  try {
    if (submitter) {
      try {
        fd = new FormData(form, submitter);
        submitterIncluded = true;
      } catch {
        fd = new FormData(form);
      }
    } else {
      fd = new FormData(form);
    }
  } catch {
    return null;
  }

  if (!submitterIncluded && submitter && !dynamicAttrOps.hasAttr(submitter, 'disabled')) {
    const subName = dynamicAttrOps.getAttr(submitter, 'name');
    if (subName) {
      const subVal =
        'value' in submitter && typeof (submitter as HTMLButtonElement).value === 'string'
          ? (submitter as HTMLButtonElement).value
          : (dynamicAttrOps.getAttr(submitter, 'value') ?? '');
      fd.append(subName, subVal);
    }
  }

  const params = new URLSearchParams();
  for (const [key, val] of fd.entries()) {
    if (typeof val === 'string') {
      params.append(key, val);
    } else if (
      typeof val === 'object' &&
      val !== null &&
      'name' in val &&
      typeof (val as { name?: unknown }).name === 'string'
    ) {
      params.append(key, (val as { name: string }).name);
    } else {
      params.append(key, String(val));
    }
  }

  const qs = params.toString();
  parsed.search = qs ? `?${qs}` : '';
  return parsed.href;
}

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

function getLinkRawHref(el: Element, ops: SafeAttrOps): string | null {
  const href = ops.getAttr(el, 'href');
  if (href !== null) return href;
  if (typeof el.getAttributeNS === 'function') {
    const hasNs =
      typeof el.hasAttributeNS === 'function' ? el.hasAttributeNS(XLINK_NS, 'href') : null;
    const nsHref = el.getAttributeNS(XLINK_NS, 'href');
    if (hasNs === true || (hasNs === null && nsHref !== null && nsHref !== '')) {
      return nsHref ?? '';
    }
  }
  return ops.getAttr(el, 'xlink:href');
}

function setLinkHrefAttr(el: Element, rewritten: string, ops: SafeAttrOps): void {
  if (ops.hasAttr(el, 'href')) {
    ops.setAttr(el, 'href', rewritten);
  } else if (typeof el.setAttributeNS === 'function' && el.getAttributeNS?.(XLINK_NS, 'href')) {
    el.setAttributeNS(XLINK_NS, 'xlink:href', rewritten);
  } else if (ops.hasAttr(el, 'xlink:href')) {
    ops.setAttr(el, 'xlink:href', rewritten);
  }
}

function isShadowRootNode(node: unknown): node is ShadowRoot {
  if (!node || typeof node !== 'object') return false;
  if (typeof ShadowRoot === 'function' && node instanceof ShadowRoot) return true;
  const rec = node as { nodeType?: unknown; host?: unknown; addEventListener?: unknown };
  return rec.nodeType === 11 && Boolean(rec.host) && typeof rec.addEventListener === 'function';
}

function walkEventPath(ev: Event, boundaryRoot?: EventTarget): unknown[] {
  if (typeof ev.composedPath === 'function') {
    const full = ev.composedPath();
    if (!boundaryRoot) return full;
    const bounded: unknown[] = [];
    for (const node of full) {
      if (node === boundaryRoot) break;
      bounded.push(node);
    }
    return bounded;
  }
  const nodes: unknown[] = [];
  let cur = ev.target as (Node & { parentNode?: Node | null }) | null;
  while (cur && cur !== boundaryRoot) {
    nodes.push(cur);
    cur = cur.parentNode ?? null;
  }
  return nodes;
}

function findClickedLink(
  ev: MouseEvent,
  ops: SafeAttrOps,
  boundaryRoot?: EventTarget
): Element | null {
  for (const node of walkEventPath(ev, boundaryRoot)) {
    if (!node || typeof node !== 'object') continue;
    const el = node as Element;
    const tag = ops.getTagNameLower(el);
    if ((tag === 'a' || tag === 'area') && getLinkRawHref(el, ops) !== null) {
      return el;
    }
  }
  if (boundaryRoot) return null;
  const target = ev.target as Element | null;
  if (!target || typeof target.closest !== 'function') return null;
  try {
    return target.closest('a[href], a[xlink\\:href], area[href]');
  } catch {
    return target.closest('a[href]');
  }
}

function findClickedFormSubmitter(
  ev: MouseEvent,
  ops: SafeAttrOps,
  boundaryRoot?: EventTarget
): { form: HTMLFormElement; submitter: HTMLElement } | null {
  for (const node of walkEventPath(ev, boundaryRoot)) {
    if (!node || typeof node !== 'object') continue;
    const el = node as HTMLElement;
    const ns = ops.getNamespaceUri(el);
    if (ns !== undefined && ns !== HTML_NS) continue;
    const tag = ops.getTagNameLower(el);
    if (tag !== 'button' && tag !== 'input') continue;
    const rawType = toAsciiLower(ops.getAttr(el, 'type') || '');
    const isSubmitter =
      tag === 'button'
        ? rawType !== 'button' && rawType !== 'reset'
        : rawType === 'submit' || rawType === 'image';
    if (!isSubmitter) return null;
    if (ops.hasAttr(el, 'disabled') || (el as HTMLButtonElement).disabled === true) return null;
    if (typeof el.matches === 'function') {
      try {
        if (el.matches(':disabled')) return null;
      } catch {
        // ignore
      }
    }
    const form = (el as HTMLButtonElement | HTMLInputElement).form;
    return ops.isForm(form) ? { form, submitter: el } : null;
  }
  return null;
}

function toAbsoluteUrl(url: string, baseHref: string): string {
  try {
    return new URL(url, baseHref).href;
  } catch {
    return url;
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

export function installNavigationPatch(
  cfg: RuntimePatchConfig,
  swHandle: PrivateSWHandle | null = null,
  notifyPortalSwEvicted?: () => void
): void {
  const attrOps = createSafeAttrOps(true);
  const isWebKit = isWebKitEngine();
  const handledPointerEvents = new WeakSet<Event>();
  const resolveBaseTarget = (): string =>
    typeof document.querySelector === 'function'
      ? attrOps.getAttr(document.querySelector('base[target]'), 'target') || ''
      : '';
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
  const isNamedSelf = (kind: NavigableTargetKind, rawTarget: string): boolean =>
    kind === 'existing_named_frame' &&
    typeof window.name === 'string' &&
    window.name !== '' &&
    window.name === rawTarget;

  const openNamedFrameFailClosed = (
    absUrl: string,
    rawTarget: string,
    ctx: ReturnType<typeof makeRewriteCtx>
  ): void => {
    if (hasExistingNamedAppFrame(rawTarget, undefined, attrOps)) {
      origWindowOpen(absUrl, rawTarget);
      return;
    }
    // Fail-Closed: target frame disappeared or was renamed during the SW ACK wait.
    const popup = resolvePortalPopupUrl(absUrl, ctx);
    if (popup) {
      origWindowOpen(popup, '_blank', 'noopener');
      return;
    }
    origWindowOpen(absUrl, '_self');
  };

  window.open = function (url?: string | URL, target?: string, features?: string): Window | null {
    const rawUrl = url === undefined ? '' : String(url);
    const rawTarget = target === undefined ? '' : String(target);
    const rawFeatures = features === undefined ? undefined : String(features);
    if (rawUrl) {
      const ctx = makeRewriteCtx(cfg);
      const baseKind: NavigableTargetKind =
        rawTarget === ''
          ? 'new_context'
          : resolveNavigableTargetKind(rawTarget, hasExistingNamedAppFrame(rawTarget, undefined, attrOps));
      const featuresForcesNewCtx = hasWindowOpenNoopenerFeature(rawFeatures);
      // HTML §7.1.2.1: `_self`, `_parent`, `_top` take precedence over `noopener`/`noreferrer`;
      // `noopener`/`noreferrer` only forces a new browsing context for named targets (notably Gecko).
      const kind: NavigableTargetKind =
        baseKind === 'existing_named_frame' && featuresForcesNewCtx ? 'new_context' : baseKind;

      if (kind === 'new_context') {
        const popup = resolvePortalPopupUrl(rawUrl, ctx);
        if (popup) {
          const popupTarget =
            rawTarget && !featuresForcesNewCtx && toAsciiLower(rawTarget) !== '_blank'
              ? rawTarget
              : '_blank';
          return origWindowOpen(popup, popupTarget, rawFeatures);
        }
        const rewritten = rewriteBackendUrl(rawUrl, ctx);
        if (toSameOriginGatewaySubTarget(rewritten, cfg, true) !== null) {
          // Fail-Closed: never open a bare sandbox origin tab when Portal popup URL is unavailable.
          return origWindowOpen(rewritten, '_self');
        }
        return origWindowOpen(rawUrl, rawTarget, rawFeatures);
      }

      const rewritten = rewriteBackendUrl(rawUrl, ctx);
      if (kind === 'same_frame' || kind === 'escape_parent' || isNamedSelf(kind, rawTarget)) {
        if (isDirectAppFrame) {
          const extHref = toExternalHttpUrl(rewritten);
          if (extHref) {
            return origWindowOpen(extHref, '_blank', 'noopener,noreferrer');
          }
        }
        return origWindowOpen(rewritten, '_self', rawFeatures);
      }

      // kind === 'existing_named_frame'
      const subTarget = toSameOriginGatewaySubTarget(rewritten, cfg);
      if (subTarget && swHandle) {
        void sendChildNavExpectation(subTarget, 'GET', false);
      }
      return origWindowOpen(rewritten, rawTarget, rawFeatures);
    }
    return origWindowOpen(rawUrl, rawTarget, rawFeatures);
  };

  /**
   * Unified anchor navigation handler shared by bubble-phase `click`/`auxclick` (light & Shadow DOM),
   * detached `HTMLAnchorElement.prototype.click()`, and detached `HTMLAnchorElement.prototype.dispatchEvent()`.
   * Returns `true` when navigation was handled/suppressed so callers skip native activation.
   */
  const handleAnchorNavigation = (
    anchor: Element,
    ev: MouseEvent | null,
    isAuxClick: boolean
  ): boolean => {
    const rawHrefAttr = getLinkRawHref(anchor, attrOps);
    if (rawHrefAttr === null) return false;
    const isBlankHref = rawHrefAttr.trim() === '';
    const effectiveHref = isBlankHref ? document.baseURI || location.href : rawHrefAttr;

    const ctx = makeRewriteCtx(cfg);
    const hasDownload = attrOps.hasAttr(anchor, 'download');
    const isHashOnly = !isBlankHref && rawHrefAttr.trim().startsWith('#');
    const isModifierNewContext =
      isAuxClick || Boolean(ev && (ev.ctrlKey || ev.metaKey || ev.shiftKey));

    if (!isModifierNewContext && hasDownload && !isHashOnly) {
      const subTarget = toSameOriginGatewaySubTarget(effectiveHref, cfg);
      if (subTarget && swHandle) {
        ev?.preventDefault();
        triggerSwStreamingDownload(subTarget, attrOps.getAttr(anchor, 'download') || '');
        return true;
      }
    }

    const ownTarget = attrOps.getAttr(anchor, 'target') || '';
    const rawTarget = ownTarget || resolveBaseTarget();
    const kind = resolveNavigableTargetKind(
      rawTarget,
      hasExistingNamedAppFrame(rawTarget, undefined, attrOps)
    );
    if (kind === 'escape_parent') {
      attrOps.setAttr(anchor, 'target', '_self');
    }

    const opensNewContext = isModifierNewContext || (!hasDownload && kind === 'new_context');
    if (opensNewContext) {
      const popup = resolvePortalPopupUrl(effectiveHref, ctx);
      if (popup) {
        ev?.preventDefault();
        origWindowOpen(popup, '_blank', 'noopener');
        return true;
      }
      const rewrittenSame = rewriteBackendUrl(effectiveHref, ctx);
      if (toSameOriginGatewaySubTarget(rewrittenSame, cfg, true) !== null) {
        // Fail-Closed: never open a bare sandbox origin tab when Portal popup URL is unavailable.
        if (ev) {
          ev.preventDefault();
          origWindowOpen(rewrittenSame, '_self');
          return true;
        }
        if (!isBlankHref && rewrittenSame !== rawHrefAttr) {
          setLinkHrefAttr(anchor, rewrittenSame, attrOps);
        }
        attrOps.setAttr(anchor, 'target', '_self');
        return false;
      }
      return false;
    }

    if (isHashOnly) return false;

    const rewritten = rewriteBackendUrl(effectiveHref, ctx);
    if (!isBlankHref && rewritten !== rawHrefAttr) {
      setLinkHrefAttr(anchor, rewritten, attrOps);
    }

    // Portal's strict Fail-Closed CSP (`frame-src <sandboxOrigin>`) blocks navigating the root
    // `appFrame` to any external origin. Redirect same-frame external HTTP(S) links (including
    // cross-origin `<a download>`, where browsers ignore `download` and navigate instead, and
    // self-named targets matching `window.name`) to `_blank` with `noopener,noreferrer`.
    const targetsSelf =
      kind === 'same_frame' || kind === 'escape_parent' || isNamedSelf(kind, rawTarget);
    if (isDirectAppFrame && !ev?.altKey && targetsSelf) {
      const extHref = toExternalHttpUrl(rewritten);
      if (extHref) {
        ev?.preventDefault();
        origWindowOpen(extHref, '_blank', 'noopener,noreferrer');
        return true;
      }
    }

    if (kind === 'existing_named_frame' && swHandle) {
      const subTarget = toSameOriginGatewaySubTarget(rewritten, cfg);
      if (subTarget) {
        const sameFrame = isNamedSelf(kind, rawTarget);
        const suppressesReferrer =
          hasRelToken(attrOps.getAttr(anchor, 'rel'), 'noreferrer') ||
          toAsciiLower(attrOps.getAttr(anchor, 'referrerpolicy') || '') === 'no-referrer';
        if (suppressesReferrer) {
          ev?.preventDefault();
          const absUrl = toAbsoluteUrl(rewritten, document.baseURI || location.href);
          void sendChildNavExpectation(subTarget, 'GET', true, sameFrame).then(() => {
            openNamedFrameFailClosed(absUrl, rawTarget, ctx);
          });
          return true;
        }
        void sendChildNavExpectation(subTarget, 'GET', false, sameFrame);
      }
    }
    return false;
  };

  // Support detached programmatic `a.click()` and synthetic `dispatchEvent(click|auxclick)` across
  // all link element prototypes (`<a>`, `<area>`, `<svg><a>`) with zero overhead on other EventTargets.
  if (typeof HTMLAnchorElement !== 'undefined' && HTMLAnchorElement.prototype) {
    const origAnchorClick = HTMLAnchorElement.prototype.click;
    if (typeof origAnchorClick === 'function') {
      HTMLAnchorElement.prototype.click = function (this: HTMLAnchorElement): void {
        if (!this.isConnected && handleAnchorNavigation(this, null, false)) {
          return;
        }
        return origAnchorClick.call(this);
      };
    }
  }
  const installLinkDispatchEventPatch = (
    ctor: { prototype?: EventTarget } | undefined
  ): void => {
    const proto = ctor?.prototype;
    if (!proto || typeof proto.dispatchEvent !== 'function') return;
    const origDispatch = proto.dispatchEvent;
    const wrappedDispatch = function (this: Element, ev: Event): boolean {
      if (ev && typeof ev === 'object' && (!this.isConnected || !ev.bubbles || !ev.cancelable)) {
        const isMouseEv =
          (typeof MouseEvent === 'function' && ev instanceof MouseEvent) || 'button' in ev;
        const isClick = ev.type === 'click';
        const isAuxClick = ev.type === 'auxclick';
        if ((isMouseEv && (isClick || isAuxClick)) || (isWebKit && isClick)) {
          const mouseEv = ev as MouseEvent;
          const btnOk =
            mouseEv.button === (isAuxClick ? 1 : 0) ||
            (!isAuxClick && isWebKit && mouseEv.button === undefined);
          if (!mouseEv.defaultPrevented && btnOk) {
            // For cancelable detached/non-bubbling events, attach a temporary end-of-target
            // listener around `origDispatch` so the link's own `e.preventDefault()` handlers run first.
            // For non-cancelable events (`!ev.cancelable`), `preventDefault()` cannot stop native
            // navigation, so intercept before `origDispatch` to guarantee Fail-Closed zero leaks.
            if (ev.cancelable) {
              const rawRoot =
                ev.bubbles && typeof this.getRootNode === 'function' ? this.getRootNode() : this;
              const listenTarget =
                rawRoot &&
                typeof (rawRoot as EventTarget).addEventListener === 'function' &&
                typeof (rawRoot as EventTarget).removeEventListener === 'function'
                  ? (rawRoot as EventTarget)
                  : typeof this.addEventListener === 'function' &&
                      typeof this.removeEventListener === 'function'
                    ? this
                    : null;
              if (listenTarget) {
                const onTarget = (e: Event) => {
                  if (e !== ev || handledPointerEvents.has(e) || e.defaultPrevented) return;
                  handledPointerEvents.add(e);
                  handleAnchorNavigation(this, e as MouseEvent, isAuxClick);
                };
                listenTarget.addEventListener(ev.type, onTarget, false);
                try {
                  return origDispatch.call(this, ev);
                } finally {
                  listenTarget.removeEventListener(ev.type, onTarget, false);
                }
              }
            }
            handledPointerEvents.add(ev);
            if (handleAnchorNavigation(this, mouseEv, isAuxClick)) {
              return false;
            }
          }
        }
      }
      return origDispatch.call(this, ev);
    };
    try {
      Object.defineProperty(proto, 'dispatchEvent', {
        configurable: true,
        writable: true,
        value: wrappedDispatch,
      });
    } catch {
      proto.dispatchEvent = wrappedDispatch;
    }
  };
  installLinkDispatchEventPatch(
    typeof HTMLAnchorElement !== 'undefined' ? HTMLAnchorElement : undefined
  );
  installLinkDispatchEventPatch(
    typeof HTMLAreaElement !== 'undefined' ? HTMLAreaElement : undefined
  );
  installLinkDispatchEventPatch(typeof SVGAElement !== 'undefined' ? SVGAElement : undefined);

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

  const pendingTempAttrs = new WeakMap<
    Element,
    Map<string, { prev: string | null; temp: string | null; gen: number }>
  >();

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

  const resolveEffectiveFormAction = (
    form: HTMLFormElement,
    submitter: HTMLElement | null,
    ctx: ReturnType<typeof makeRewriteCtx>,
    rewriteAttrs: boolean
  ): string => {
    const subActionAttr = submitter ? attrOps.getAttr(submitter, 'formaction') : null;
    if (rewriteAttrs && subActionAttr && subActionAttr.trim() !== '') {
      const rewrittenSub = rewriteBackendUrl(subActionAttr, ctx);
      if (rewrittenSub !== subActionAttr && submitter) {
        attrOps.setAttr(submitter, 'formaction', rewrittenSub);
      }
    }
    const rawFormAction = attrOps.getAttr(form, 'action');
    if (rewriteAttrs && rawFormAction && rawFormAction.trim() !== '') {
      const rewrittenForm = rewriteBackendUrl(rawFormAction, ctx);
      if (rewrittenForm !== rawFormAction) {
        attrOps.setAttr(form, 'action', rewrittenForm);
      }
    }
    // HTML §4.10.21.2 Step 11: empty `""` or missing action resolves to `location.href`, whereas
    // whitespace-only action (e.g. `"   "`) resolves relative to `document.baseURI`.
    const rawChosenAction = subActionAttr !== null ? subActionAttr : rawFormAction;
    if (rawChosenAction === null || rawChosenAction === '') {
      return location.href;
    }
    if (rawChosenAction.trim() === '') {
      return document.baseURI || location.href;
    }
    return rewriteBackendUrl(rawChosenAction, ctx);
  };

  const getEffectiveFormMethod = (
    form: HTMLFormElement,
    submitter: HTMLElement | null
  ): 'GET' | 'POST' | 'dialog' => {
    // HTML §4.10.18.6: `formmethod` (even empty `""`) overrides `form.method`; `dialog` does not navigate.
    const subMethod = submitter ? attrOps.getAttr(submitter, 'formmethod') : null;
    const raw = subMethod !== null ? subMethod : attrOps.getAttr(form, 'method');
    const norm = raw !== null ? toAsciiLower(raw) : '';
    if (norm === 'dialog') return 'dialog';
    return norm === 'post' ? 'POST' : 'GET';
  };

  const prepareFormSubmission = (
    form: HTMLFormElement,
    submitter: HTMLElement | null,
    submitEv: SubmitEvent | null
  ): boolean => {
    const method = getEffectiveFormMethod(form, submitter);
    if (method === 'dialog') return true;

    const ctx = makeRewriteCtx(cfg);
    const subTargetAttr = submitter ? getLogicalAttr(submitter, 'formtarget') : null;
    const hasSubTarget = subTargetAttr !== null && submitter !== null;
    const ownTarget = hasSubTarget ? subTargetAttr : getLogicalAttr(form, 'target') || '';
    const rawTarget = ownTarget || resolveBaseTarget();
    const kind = resolveNavigableTargetKind(
      rawTarget,
      hasExistingNamedAppFrame(rawTarget, undefined, attrOps)
    );

    if (kind === 'escape_parent') {
      if (hasSubTarget && submitter) {
        pendingTempAttrs.get(submitter)?.delete('formtarget');
        attrOps.setAttr(submitter, 'formtarget', '_self');
      } else {
        pendingTempAttrs.get(form)?.delete('target');
        attrOps.setAttr(form, 'target', '_self');
      }
    }

    const effectiveAction = resolveEffectiveFormAction(form, submitter, ctx, true);

    const subTarget = toSameOriginGatewaySubTarget(effectiveAction, cfg, true);
    if (subTarget === null) {
      return true; // External cross-origin or non-HTTP(S): pass through natively
    }

    const applyTemporarySelfTarget = (stripNoReferrer: boolean): void => {
      const targetEl: Element = hasSubTarget && submitter ? submitter : form;
      const targetAttrName = hasSubTarget && submitter ? 'formtarget' : 'target';
      const targetGen = setTemporaryAttr(targetEl, targetAttrName, '_self');

      let relGen: number | null = null;
      if (stripNoReferrer) {
        const logicalRel = getLogicalAttr(form, 'rel');
        if (hasRelToken(logicalRel, 'noreferrer')) {
          const stripped = stripRelToken(logicalRel, 'noreferrer');
          relGen = setTemporaryAttr(form, 'rel', stripped || null);
        }
      }

      // Generation-guarded two-turn macrotask restore (`setTimeout(() => setTimeout(restore, 0), 0)`):
      // - Never `queueMicrotask`, which fires before native submit reads `target`/`rel`.
      // - A single `setTimeout(..., 0)` scheduled inside a `submit` handler still runs BEFORE
      //   Gecko's asynchronously enqueued form-submission runnable reads `form[rel]`, which would
      //   restore `noreferrer` too early and strip same-origin `Referer` on Firefox.
      // - Per-(element, attr) generation guards ensure back-to-back submissions coalesce cleanly
      //   without premature restore, and immediate app mutations are never clobbered.
      const restore = () => {
        restoreTemporaryAttr(targetEl, targetAttrName, targetGen);
        if (relGen !== null) {
          restoreTemporaryAttr(form, 'rel', relGen);
        }
      };
      setTimeout(() => setTimeout(restore, 0), 0);
    };

    if (kind === 'new_context') {
      if (method === 'GET') {
        // Pre-check Portal popup availability BEFORE `new FormData(form)` so a Fail-Closed
        // `_self` fallback never fires the `formdata` event twice.
        if (resolvePortalPopupUrl(effectiveAction, ctx) !== null) {
          const baseHref = ctx.baseHref || location.href;
          const serializedUrl = serializeGetFormActionUrl(form, submitter, effectiveAction, baseHref);
          const popup = serializedUrl ? resolvePortalPopupUrl(serializedUrl, ctx) : null;
          if (popup) {
            submitEv?.preventDefault();
            origWindowOpen(popup, '_blank', 'noopener');
            return false;
          }
        }
        applyTemporarySelfTarget(false);
        return true;
      }

      // Same-origin POST targeting a new context (`_blank`, `_`-prefixed, or unmatched name):
      // redirect to `_self` during submission and strip `rel="noreferrer"` ONLY on this path so
      // engines without `Origin` attach browser-enforced same-origin `Referer` without relaxing
      // SW anti-CSRF gates. Zero bytes hit the signaling server.
      applyTemporarySelfTarget(true);
      if (swHandle) {
        void sendChildNavExpectation(subTarget, 'POST', false, true);
      }
      return true;
    }

    if (method === 'POST') {
      if (swHandle) {
        const isSameFrame =
          kind === 'same_frame' || kind === 'escape_parent' || isNamedSelf(kind, rawTarget);
        // Synchronously notify SW without calling `ev.preventDefault()` / `requestSubmit()`,
        // preserving submitter fields, `multipart/form-data`, and submit-button disable handlers.
        // SW's bounded event-driven waiter handles any IPC ordering race with the navigation fetch.
        void sendChildNavExpectation(subTarget, 'POST', false, isSameFrame);
      }
      return true;
    }

    // Same-origin GET targeting an existing named frame with `rel="noreferrer"`:
    // serialize the full query URL so the awaited SW expectation matches the exact final request.
    if (
      kind === 'existing_named_frame' &&
      swHandle &&
      hasRelToken(getLogicalAttr(form, 'rel'), 'noreferrer')
    ) {
      const baseHref = ctx.baseHref || location.href;
      const serializedUrl = serializeGetFormActionUrl(form, submitter, effectiveAction, baseHref);
      const finalSubTarget = serializedUrl
        ? toSameOriginGatewaySubTarget(serializedUrl, cfg, true)
        : null;
      if (serializedUrl && finalSubTarget) {
        submitEv?.preventDefault();
        void sendChildNavExpectation(
          finalSubTarget,
          'GET',
          true,
          isNamedSelf(kind, rawTarget)
        ).then(() => {
          openNamedFrameFailClosed(serializedUrl, rawTarget, ctx);
        });
        return false;
      }
    }
    return true;
  };

  let patchedFormSubmit: ((this: HTMLFormElement) => void) | null = null;
  let patchedFormRequestSubmit: ((this: HTMLFormElement, submitter?: HTMLElement | null) => void) | null = null;
  const origFormReportValidity =
    typeof HTMLFormElement !== 'undefined' &&
    typeof HTMLFormElement.prototype?.reportValidity === 'function'
      ? HTMLFormElement.prototype.reportValidity
      : null;

  const scheduleCleanFormSubmit = (form: HTMLFormElement, submitter: HTMLElement | null): void => {
    setTimeout(() => {
      if ('isConnected' in form && form.isConnected === false) return;
      const reqSubmit =
        patchedFormRequestSubmit ??
        (typeof form.requestSubmit === 'function' ? form.requestSubmit : null);
      if (reqSubmit) {
        try {
          if (submitter) reqSubmit.call(form, submitter);
          else reqSubmit.call(form);
          return;
        } catch {
          // Fall back to wrapped `form.submit()` if requestSubmit rejects submitter/form state
        }
      }
      try {
        (patchedFormSubmit ?? form.submit).call(form);
      } catch {
        // ignore
      }
    }, 0);
  };

  const handleModifierFormSubmission = (
    form: HTMLFormElement,
    submitter: HTMLElement | null,
    ev: Event
  ): boolean => {
    const method = getEffectiveFormMethod(form, submitter);
    if (method === 'dialog') return false;

    const ctx = makeRewriteCtx(cfg);
    const effectiveAction = resolveEffectiveFormAction(form, submitter, ctx, false);
    if (toSameOriginGatewaySubTarget(effectiveAction, cfg, true) === null) return false;

    ev.preventDefault();
    if (method === 'GET' && resolvePortalPopupUrl(effectiveAction, ctx) !== null) {
      const novalidate =
        attrOps.hasAttr(form, 'novalidate') ||
        Boolean(submitter && attrOps.hasAttr(submitter, 'formnovalidate'));
      const reportValidity =
        origFormReportValidity ??
        (typeof form.reportValidity === 'function' ? form.reportValidity : null);
      if (!novalidate && reportValidity) {
        let valid = true;
        try {
          valid = reportValidity.call(form);
        } catch {
          valid = true;
        }
        if (!valid) return true;
      }
      const baseHref = ctx.baseHref || location.href;
      const serializedUrl = serializeGetFormActionUrl(form, submitter, effectiveAction, baseHref);
      const popup = serializedUrl ? resolvePortalPopupUrl(serializedUrl, ctx) : null;
      if (popup) {
        origWindowOpen(popup, '_blank', 'noopener');
        return true;
      }
    }

    // POST or Fail-Closed (Portal popup unavailable): defer submission to next macrotask so
    // Blink clears its modifier state and keeps navigation in-frame via `prepareFormSubmission`.
    scheduleCleanFormSubmit(form, submitter);
    return true;
  };

  const handledSubmitEvents = new WeakSet<Event>();
  const attachedShadowRoots = new WeakSet<ShadowRoot>();
  const closedShadowTextareaEnters = new WeakSet<Event>();
  let modifierEnterPending = false;
  let modifierEnterGen = 0;

  const isTextareaEventTarget = (ev: Event): boolean => {
    const deepTarget =
      (typeof ev.composedPath === 'function' ? ev.composedPath()[0] : null) ?? ev.target;
    return Boolean(
      deepTarget &&
        typeof deepTarget === 'object' &&
        attrOps.getTagNameLower(deepTarget as Element) === 'textarea'
    );
  };

  const onSubmitEvent = (ev: Event): void => {
    const submitEv = ev as SubmitEvent;
    if (handledSubmitEvents.has(ev) || submitEv.defaultPrevented) return;
    const form = submitEv.target;
    if (!attrOps.isForm(form)) return;
    handledSubmitEvents.add(ev);
    const submitter = (submitEv.submitter as HTMLElement | null) ?? null;
    if (modifierEnterPending && submitter === null) {
      modifierEnterPending = false;
      if (handleModifierFormSubmission(form, null, submitEv)) {
        return;
      }
    }
    prepareFormSubmission(form, submitter, submitEv);
  };

  const attachShadowRootListeners = (sr: ShadowRoot): void => {
    if (attachedShadowRoots.has(sr) || typeof sr.addEventListener !== 'function') return;
    attachedShadowRoots.add(sr);
    const isOpen = (sr as { mode?: string }).mode === 'open';
    const onShadowClick = (ev: Event) => handlePointerEvent(ev as MouseEvent, false, sr);
    const onShadowAuxClick = (ev: Event) => handlePointerEvent(ev as MouseEvent, true, sr);
    const onShadowKeydown = (ev: Event) => {
      attachShadowRootsFromEvent(ev);
      if (isTextareaEventTarget(ev)) {
        closedShadowTextareaEnters.add(ev);
      }
    };
    sr.addEventListener('submit', onSubmitEvent, false);
    if (!isOpen) {
      // `click`/`auxclick` are `composed: true`: open ShadowRoot nodes are already exposed in
      // `ev.composedPath()` at `document` (or an enclosing closed ShadowRoot), so omitting
      // `click`/`auxclick` on open ShadowRoots keeps host & light-DOM SPA `preventDefault()`
      // handlers running first. Closed ShadowRoots hide their internals from outer paths and
      // therefore bind `click`, `auxclick`, and `keydown` (which also lazily discovers nested
      // open Declarative Shadow DOM and detects `<textarea>` inside closed trees).
      sr.addEventListener('click', onShadowClick, false);
      sr.addEventListener('auxclick', onShadowAuxClick, false);
      sr.addEventListener('keydown', onShadowKeydown, false);
    }
    // Re-append our bubble listeners on the next microtask so component-delegated listeners
    // registered synchronously right after `attachShadow()` (e.g. `sr.addEventListener('submit', ...)`)
    // always run first and can cancel via `ev.preventDefault()`.
    if (typeof sr.removeEventListener === 'function' && typeof queueMicrotask === 'function') {
      queueMicrotask(() => {
        try {
          sr.removeEventListener('submit', onSubmitEvent, false);
          sr.addEventListener('submit', onSubmitEvent, false);
          if (!isOpen) {
            sr.removeEventListener('click', onShadowClick, false);
            sr.addEventListener('click', onShadowClick, false);
            sr.removeEventListener('auxclick', onShadowAuxClick, false);
            sr.addEventListener('auxclick', onShadowAuxClick, false);
          }
        } catch {
          // ignore
        }
      });
    }
  };

  const attachShadowRootsFromEvent = (ev: Event): void => {
    if (typeof ev.composedPath !== 'function') return;
    for (const node of ev.composedPath()) {
      if (isShadowRootNode(node)) {
        attachShadowRootListeners(node);
      }
    }
  };

  const handlePointerEvent = (
    ev: MouseEvent,
    isAuxClick: boolean,
    boundaryRoot?: ShadowRoot
  ): void => {
    // Always scan `composedPath()` (including at closed ShadowRoots) so nested open Declarative
    // Shadow DOM inside a closed ShadowRoot is discovered before native `submit` fires.
    attachShadowRootsFromEvent(ev);
    const btnOk =
      ev.button === (isAuxClick ? 1 : 0) || (!isAuxClick && isWebKit && ev.button === undefined);
    if (handledPointerEvents.has(ev) || ev.defaultPrevented || !btnOk) {
      return;
    }
    const anchor = findClickedLink(ev, attrOps, boundaryRoot);
    if (anchor) {
      handledPointerEvents.add(ev);
      handleAnchorNavigation(anchor, ev, isAuxClick);
      return;
    }
    if (!isAuxClick && (ev.ctrlKey || ev.metaKey || ev.shiftKey)) {
      const match = findClickedFormSubmitter(ev, attrOps, boundaryRoot);
      if (match) {
        handledPointerEvents.add(ev);
        modifierEnterPending = false;
        handleModifierFormSubmission(match.form, match.submitter, ev);
      }
    }
  };

  // Wrap `Element.prototype.attachShadow` (chaining cleanly with `object_embed_patch.ts`) so open
  // and closed Shadow DOM `<form>` (`submit` has `composed: false`) and closed Shadow DOM links
  // never bypass navigation protection.
  if (
    typeof Element !== 'undefined' &&
    Element.prototype &&
    typeof Element.prototype.attachShadow === 'function'
  ) {
    const origAttachShadow = Element.prototype.attachShadow;
    try {
      Object.defineProperty(Element.prototype, 'attachShadow', {
        configurable: true,
        writable: true,
        value: function (this: Element, ...args: [ShadowRootInit]): ShadowRoot {
          const sr = origAttachShadow.apply(this, args);
          if (sr) attachShadowRootListeners(sr);
          return sr;
        },
      });
    } catch {
      // ignore non-configurable environments
    }
  }

  // Bubble phase so SPA routers calling `ev.preventDefault()` run first.
  document.addEventListener('click', (ev: MouseEvent) => handlePointerEvent(ev, false), false);
  document.addEventListener('auxclick', (ev: MouseEvent) => handlePointerEvent(ev, true), false);
  document.addEventListener(
    'keydown',
    (ev: KeyboardEvent) => {
      attachShadowRootsFromEvent(ev);
      // Blink's implicit submit on submitless `<form><input></form>` opens a bare popup on Shift+Enter
      // without firing a synthetic `click`; ignore Ctrl/Meta+Enter (common `<textarea>` submit shortcuts)
      // and `<textarea>` targets (including inside open or closed Shadow DOM).
      if (
        !ev.defaultPrevented &&
        ev.key === 'Enter' &&
        ev.shiftKey &&
        !ev.ctrlKey &&
        !ev.metaKey &&
        !closedShadowTextareaEnters.has(ev) &&
        !isTextareaEventTarget(ev)
      ) {
        const gen = ++modifierEnterGen;
        modifierEnterPending = true;
        setTimeout(() => {
          if (modifierEnterGen === gen) {
            modifierEnterPending = false;
          }
        }, 0);
      }
    },
    false
  );

  // Bubble phase on `window` so all `<form>` and `document` validation / SPA `ev.preventDefault()`
  // handlers run first and are never bypassed or double-fired.
  const submitTarget = typeof window.addEventListener === 'function' ? window : document;
  submitTarget.addEventListener('submit', onSubmitEvent, false);

  // Programmatic `form.submit()` bypasses DOM `submit` events; `form.requestSubmit()` on parser-
  // created open Declarative Shadow DOM lazily binds the ShadowRoot before native `submit` fires.
  if (typeof HTMLFormElement !== 'undefined' && HTMLFormElement.prototype) {
    const origFormSubmit = HTMLFormElement.prototype.submit;
    if (typeof origFormSubmit === 'function') {
      patchedFormSubmit = function (this: HTMLFormElement): void {
        let shouldProceedNative = true;
        try {
          shouldProceedNative = prepareFormSubmission(this, null, null);
        } catch {
          // ignore malformed form access
        }
        if (!shouldProceedNative) return;
        return origFormSubmit.call(this);
      };
      HTMLFormElement.prototype.submit = patchedFormSubmit;
    }
    const origReqSubmit = HTMLFormElement.prototype.requestSubmit;
    if (typeof origReqSubmit === 'function') {
      patchedFormRequestSubmit = function (
        this: HTMLFormElement,
        submitter?: HTMLElement | null
      ): void {
        try {
          const root = typeof this.getRootNode === 'function' ? this.getRootNode() : null;
          if (isShadowRootNode(root)) {
            attachShadowRootListeners(root);
          }
        } catch {
          // ignore
        }
        return arguments.length === 0
          ? origReqSubmit.call(this)
          : origReqSubmit.call(this, submitter);
      };
      HTMLFormElement.prototype.requestSubmit = patchedFormRequestSubmit;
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
