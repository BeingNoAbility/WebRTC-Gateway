/**
 * DOM, target-classification, link/form hit-testing, and WebKit Worker dedupe helpers
 * shared across navigation patch modules (`nav_patch.ts`, `nav_forms.ts`, `nav_download_worker.ts`).
 */

import { toAsciiLower } from '../shared/http_headers';
import { extractRawSearch, rewriteBackendUrl } from '../shared/url_rewrite';
import { makeRewriteCtx, type RuntimePatchConfig } from './types';

export const HTML_NS = 'http://www.w3.org/1999/xhtml';
export const XLINK_NS = 'http://www.w3.org/1999/xlink';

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

export interface SafeAttrOps {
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

export function createSafeAttrOps(captureStatic: boolean): SafeAttrOps {
  const protoMethod = (key: 'getAttribute' | 'setAttribute' | 'removeAttribute' | 'hasAttribute') => {
    const fn = typeof Element !== 'undefined' ? Element.prototype?.[key] : undefined;
    return typeof fn === 'function' ? (fn as unknown as (...args: unknown[]) => unknown) : null;
  };
  const propGetter = (proto: object | undefined, prop: string) =>
    proto ? (Object.getOwnPropertyDescriptor(proto, prop)?.get ?? null) : null;
  const nodeNameGet = () =>
    propGetter(typeof Node !== 'undefined' ? Node.prototype : undefined, 'nodeName');
  const nsUriGet = () =>
    propGetter(typeof Element !== 'undefined' ? Element.prototype : undefined, 'namespaceURI');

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
      callElemProto(
        snap ? snap.getAttribute : protoMethod('getAttribute'),
        el,
        'getAttribute',
        [name],
        null
      ) as string | null,
    setAttr: (el, name, value) => {
      callElemProto(
        snap ? snap.setAttribute : protoMethod('setAttribute'),
        el,
        'setAttribute',
        [name, value],
        undefined
      );
    },
    removeAttr: (el, name) => {
      callElemProto(
        snap ? snap.removeAttribute : protoMethod('removeAttribute'),
        el,
        'removeAttribute',
        [name],
        undefined
      );
    },
    hasAttr: (el, name) =>
      Boolean(
        callElemProto(
          snap ? snap.hasAttribute : protoMethod('hasAttribute'),
          el,
          'hasAttribute',
          [name],
          false
        )
      ),
    getTagNameLower,
    getNamespaceUri,
    isForm(node): node is HTMLFormElement {
      if (!node || typeof node !== 'object') return false;
      const ctor = snap
        ? snap.FormCtor
        : typeof HTMLFormElement !== 'undefined'
          ? HTMLFormElement
          : undefined;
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

function findTopSameOriginAppWindow(startWin: Window): Window {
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
  if (!curOrigin || curOrigin === 'null') return topSameOrigin;

  for (let steps = 0; steps < MAX_NAMED_FRAME_TRAVERSAL_DEPTH; steps++) {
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
  return topSameOrigin;
}

function frameElementMatchesTarget(
  frameEl: HTMLIFrameElement,
  targetName: string,
  attrOps: SafeAttrOps
): boolean {
  const ns = attrOps.getNamespaceUri(frameEl);
  if (ns !== undefined && ns !== HTML_NS) return false;
  if (attrOps.getAttr(frameEl, 'name') !== targetName) return false;

  // HTML §7.1.2: a navigable's live target name is `contentWindow.name`, NOT the stale
  // `name` attribute after script mutates `window.name`. Fail-Closed when `contentWindow`
  // is null/undefined (e.g. `<svg><iframe name="x">` or detached frame); fall back to the
  // attribute ONLY when reading `contentWindow.name` throws cross-origin `SecurityError`.
  let cw: Window | null | undefined;
  try {
    cw = frameEl.contentWindow;
  } catch {
    return false;
  }
  if (!cw || typeof cw !== 'object') return false;
  try {
    const liveName = cw.name;
    return typeof liveName === 'string' && liveName === targetName;
  } catch {
    // Cross-origin child frame: fall back to light-DOM `name` attribute.
    return true;
  }
}

function documentHasNamedFrame(
  win: Window,
  startWin: Window,
  targetName: string,
  attrOps: SafeAttrOps
): boolean {
  try {
    const doc =
      win.document ?? (win === startWin && typeof document !== 'undefined' ? document : null);
    if (!doc || typeof doc.querySelectorAll !== 'function') return false;
    const els = doc.querySelectorAll('iframe[name], frame[name]');
    if (!els || typeof els.length !== 'number') return false;
    for (let i = 0; i < els.length; i++) {
      if (frameElementMatchesTarget(els[i] as HTMLIFrameElement, targetName, attrOps)) {
        return true;
      }
    }
  } catch {
    // ignore SecurityError
  }
  return false;
}

function getChildFramesSnapshot(win: Window): Window[] {
  const children: Window[] = [];
  try {
    const frames = win.frames;
    const len = frames && typeof frames.length === 'number' ? frames.length : 0;
    for (let i = 0; i < len; i++) {
      try {
        const child = frames[i];
        if (child && typeof child === 'object') {
          children.push(child);
        }
      } catch {
        // ignore cross-origin child error
      }
    }
  } catch {
    // ignore
  }
  return children;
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

  const topSameOrigin = findTopSameOriginAppWindow(startWin);
  const visited = new Set<Window>();

  const search = (win: Window, depth: number): boolean => {
    if (depth > MAX_NAMED_FRAME_TRAVERSAL_DEPTH || visited.has(win)) return false;
    visited.add(win);

    try {
      if (typeof win.name === 'string' && win.name === targetName) return true;
    } catch {
      // Cross-origin frame access denied
    }

    if (documentHasNamedFrame(win, startWin, targetName, attrOps)) return true;

    for (const child of getChildFramesSnapshot(win)) {
      if (search(child, depth + 1)) return true;
    }
    return false;
  };

  return search(topSameOrigin, 0);
}

export function hasRelToken(rel: string | null | undefined, token: string): boolean {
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

export function toSameOriginGatewaySubTarget(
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

export function toModuleWorkerHintTarget(rewrittenUrl: string, baseHref: string): string | null {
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

export function getLinkRawHref(el: Element, ops: SafeAttrOps): string | null {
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

export function setLinkHrefAttr(el: Element, rewritten: string, ops: SafeAttrOps): void {
  if (ops.hasAttr(el, 'href')) {
    ops.setAttr(el, 'href', rewritten);
  } else if (typeof el.setAttributeNS === 'function' && el.getAttributeNS?.(XLINK_NS, 'href')) {
    el.setAttributeNS(XLINK_NS, 'xlink:href', rewritten);
  } else if (ops.hasAttr(el, 'xlink:href')) {
    ops.setAttr(el, 'xlink:href', rewritten);
  }
}

export function isShadowRootNode(node: unknown): node is ShadowRoot {
  if (!node || typeof node !== 'object') return false;
  if (typeof ShadowRoot === 'function' && node instanceof ShadowRoot) return true;
  const rec = node as { nodeType?: unknown; host?: unknown; addEventListener?: unknown };
  return rec.nodeType === 11 && Boolean(rec.host) && typeof rec.addEventListener === 'function';
}

export function walkEventPath(ev: Event, boundaryRoot?: EventTarget): unknown[] {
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

export function findClickedLink(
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

export function findClickedFormSubmitter(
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

export function toAbsoluteUrl(url: string, baseHref: string): string {
  try {
    return new URL(url, baseHref).href;
  } catch {
    return url;
  }
}

export function toExternalHttpUrl(rawUrl: string): string | null {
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
