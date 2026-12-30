/**
 * DOM prototype hooks, native attribute accessors, and ShadowRoot lifecycle tracking
 * for `<object data>` & `<embed src>` (`object_embed_patch.ts`).
 */

import { getObjectEmbedAttrName } from './object_embed_validation';

export const MO_OPTIONS: MutationObserverInit = {
  childList: true,
  subtree: true,
  attributes: true,
  attributeFilter: ['data', 'src'],
};

export interface ElementEntry {
  attrName: 'data' | 'src';
  gen: number;
  sourceUrl: string | null;
  pendingUrl: string | null;
  /** Exact DOM attribute snapshot when `pendingUrl` was armed; detects external `setAttributeNS`/`removeAttributeNS` mutations. */
  pendingRawAttr: string | null;
  /** Exact null-ns DOM attribute snapshot when the current in-flight fetch started; detects same-turn detach + unhooked mutation + re-attach drift. */
  inFlightRawAttr: string | null;
  failedSourceUrl: string | null;
  lastObservedRawAttr: string | null;
  abort: AbortController | null;
  blobUrl: string | null;
  /** Source URL that produced the currently live `blobUrl` (tracks real owner across aborted fetches). */
  blobSourceUrl: string | null;
  appliedAttrVal: string | null;
  blobBytes: number;
  /** True ONLY after encountering a connected parser/`innerHTML` `<object>` with raw HTTP(S) `data`; cleared ONLY after clone/replace succeeds. */
  blinkFallbackLatched: boolean;
  /** True ONLY while `placeholderBlobUrl` is currently installed on the element's attribute. */
  hasPlaceholderAttr: boolean;
}

export function createElementEntry(attrName: 'data' | 'src'): ElementEntry {
  return {
    attrName,
    gen: 0,
    sourceUrl: null,
    pendingUrl: null,
    pendingRawAttr: null,
    inFlightRawAttr: null,
    failedSourceUrl: null,
    lastObservedRawAttr: null,
    abort: null,
    blobUrl: null,
    blobSourceUrl: null,
    appliedAttrVal: null,
    blobBytes: 0,
    blinkFallbackLatched: false,
    hasPlaceholderAttr: false,
  };
}

export function getNullNsAttr(el: Element, attrName: string): string | null {
  if (typeof el.getAttributeNS === 'function') {
    return el.getAttributeNS(null, attrName);
  }
  return typeof el.getAttribute === 'function' ? el.getAttribute(attrName) : null;
}

export function firstMatchingAttrIsNonNullNs(el: Element, attrName: 'data' | 'src'): boolean {
  const attrs = (el as { attributes?: ArrayLike<{ name?: string; namespaceURI?: string | null }> })
    .attributes;
  if (!attrs || typeof attrs.length !== 'number') return false;
  for (let i = 0; i < attrs.length; i++) {
    const a = attrs[i];
    if (typeof a?.name === 'string' && a.name === attrName) {
      return a.namespaceURI !== null && a.namespaceURI !== undefined;
    }
  }
  return false;
}

type SetAttrFn = (name: string, value: string) => void;
type RemoveAttrFn = (name: string) => void;
type SetAttrNsFn = (namespace: string | null, qualifiedName: string, value: string) => void;
type RemoveAttrNsFn = (namespace: string | null, localName: string) => void;

type InterceptedSetFn = (
  el: Element,
  attrName: 'data' | 'src',
  rawVal: string,
  nativeSet: () => void
) => void;
type InterceptedRemoveFn = (
  el: Element,
  attrName: 'data' | 'src',
  nativeRemove: () => void
) => void;

interface ProtoAttrOriginals {
  setAttr: SetAttrFn | undefined;
  removeAttr: RemoveAttrFn | undefined;
  setAttrNS: SetAttrNsFn | undefined;
  removeAttrNS: RemoveAttrNsFn | undefined;
}

function hookAttrAccessor(
  proto: object,
  attrName: 'data' | 'src',
  handleSet: InterceptedSetFn
): void {
  const propDesc = Object.getOwnPropertyDescriptor(proto, attrName);
  if (
    !propDesc ||
    typeof propDesc.set !== 'function' ||
    typeof propDesc.get !== 'function' ||
    propDesc.configurable === false
  ) {
    return;
  }
  const origGet = propDesc.get;
  const origSet = propDesc.set;
  try {
    Object.defineProperty(proto, attrName, {
      configurable: true,
      enumerable: propDesc.enumerable ?? true,
      get(this: Element) {
        return origGet.call(this);
      },
      set(this: Element, val: string) {
        const raw = String(val);
        handleSet(this, attrName, raw, () => origSet.call(this, raw));
      },
    });
  } catch {
    // ignore non-configurable environments
  }
}

function hookNonNsAttrMethods(
  proto: object,
  attrName: 'data' | 'src',
  orig: ProtoAttrOriginals,
  handleSet: InterceptedSetFn,
  handleRemove: InterceptedRemoveFn
): void {
  if (typeof orig.setAttr === 'function') {
    const origSetAttr = orig.setAttr;
    try {
      Object.defineProperty(proto, 'setAttribute', {
        configurable: true,
        writable: true,
        value: function (this: Element, name: string, value: string): void {
          if (
            typeof name === 'string' &&
            name.toLowerCase() === attrName &&
            !firstMatchingAttrIsNonNullNs(this, attrName)
          ) {
            const raw = String(value);
            handleSet(this, attrName, raw, () => origSetAttr.call(this, name, raw));
            return;
          }
          origSetAttr.call(this, name, value);
        },
      });
    } catch {
      // ignore
    }
  }

  if (typeof orig.removeAttr === 'function') {
    const origRemoveAttr = orig.removeAttr;
    try {
      Object.defineProperty(proto, 'removeAttribute', {
        configurable: true,
        writable: true,
        value: function (this: Element, name: string): void {
          if (
            typeof name === 'string' &&
            name.toLowerCase() === attrName &&
            !firstMatchingAttrIsNonNullNs(this, attrName)
          ) {
            handleRemove(this, attrName, () => origRemoveAttr.call(this, name));
            return;
          }
          origRemoveAttr.call(this, name);
        },
      });
    } catch {
      // ignore
    }
  }
}

function hookNsAttrMethods(
  proto: object,
  attrName: 'data' | 'src',
  orig: ProtoAttrOriginals,
  handleSet: InterceptedSetFn,
  handleRemove: InterceptedRemoveFn
): void {
  if (typeof orig.setAttrNS === 'function') {
    const origSetAttrNS = orig.setAttrNS;
    try {
      Object.defineProperty(proto, 'setAttributeNS', {
        configurable: true,
        writable: true,
        value: function (
          this: Element,
          namespace: string | null,
          qualifiedName: string,
          value: string
        ): void {
          if (
            (namespace === null || namespace === undefined || namespace === '') &&
            typeof qualifiedName === 'string' &&
            qualifiedName === attrName
          ) {
            const raw = String(value);
            handleSet(this, attrName, raw, () =>
              origSetAttrNS.call(this, namespace, qualifiedName, raw)
            );
            return;
          }
          origSetAttrNS.call(this, namespace, qualifiedName, value);
        },
      });
    } catch {
      // ignore
    }
  }

  if (typeof orig.removeAttrNS === 'function') {
    const origRemoveAttrNS = orig.removeAttrNS;
    try {
      Object.defineProperty(proto, 'removeAttributeNS', {
        configurable: true,
        writable: true,
        value: function (this: Element, namespace: string | null, localName: string): void {
          if (
            (namespace === null || namespace === undefined || namespace === '') &&
            typeof localName === 'string' &&
            localName === attrName
          ) {
            handleRemove(this, attrName, () => origRemoveAttrNS.call(this, namespace, localName));
            return;
          }
          origRemoveAttrNS.call(this, namespace, localName);
        },
      });
    } catch {
      // ignore
    }
  }
}

export interface NativeAttrBridge {
  origElemProto: Element | undefined;
  applyNativeAttr: (el: Element, attrName: 'data' | 'src', value: string) => void;
  removeNativeAttr: (el: Element, attrName: 'data' | 'src') => void;
  hookPrototypes: (handleSet: InterceptedSetFn, handleRemove: InterceptedRemoveFn) => void;
}

export function createNativeAttrBridge(): NativeAttrBridge {
  const origObjProto =
    typeof HTMLObjectElement !== 'undefined' ? HTMLObjectElement.prototype : undefined;
  const origEmbProto =
    typeof HTMLEmbedElement !== 'undefined' ? HTMLEmbedElement.prototype : undefined;
  const origElemProto = typeof Element !== 'undefined' ? Element.prototype : undefined;

  const objOrig: ProtoAttrOriginals = {
    setAttr: origObjProto?.setAttribute ?? origElemProto?.setAttribute,
    removeAttr: origObjProto?.removeAttribute ?? origElemProto?.removeAttribute,
    setAttrNS: origObjProto?.setAttributeNS ?? origElemProto?.setAttributeNS,
    removeAttrNS: origObjProto?.removeAttributeNS ?? origElemProto?.removeAttributeNS,
  };
  const embOrig: ProtoAttrOriginals = {
    setAttr: origEmbProto?.setAttribute ?? origElemProto?.setAttribute,
    removeAttr: origEmbProto?.removeAttribute ?? origElemProto?.removeAttribute,
    setAttrNS: origEmbProto?.setAttributeNS ?? origElemProto?.setAttributeNS,
    removeAttrNS: origEmbProto?.removeAttributeNS ?? origElemProto?.removeAttributeNS,
  };

  const applyNativeAttr = (el: Element, attrName: 'data' | 'src', value: string): void => {
    const orig = attrName === 'data' ? objOrig : embOrig;
    if (typeof orig.setAttrNS === 'function' && typeof el.setAttributeNS === 'function') {
      orig.setAttrNS.call(el, null, attrName, value);
      return;
    }
    if (typeof orig.setAttr === 'function') {
      orig.setAttr.call(el, attrName, value);
    } else if (typeof el.setAttribute === 'function') {
      el.setAttribute(attrName, value);
    }
  };

  const removeNativeAttr = (el: Element, attrName: 'data' | 'src'): void => {
    const orig = attrName === 'data' ? objOrig : embOrig;
    if (typeof orig.removeAttrNS === 'function' && typeof el.removeAttributeNS === 'function') {
      orig.removeAttrNS.call(el, null, attrName);
      return;
    }
    if (typeof orig.removeAttr === 'function') {
      orig.removeAttr.call(el, attrName);
    } else if (typeof el.removeAttribute === 'function') {
      el.removeAttribute(attrName);
    }
  };

  const hookPrototypes = (handleSet: InterceptedSetFn, handleRemove: InterceptedRemoveFn): void => {
    if (origObjProto) {
      hookAttrAccessor(origObjProto, 'data', handleSet);
      hookNonNsAttrMethods(origObjProto, 'data', objOrig, handleSet, handleRemove);
      hookNsAttrMethods(origObjProto, 'data', objOrig, handleSet, handleRemove);
    }
    if (origEmbProto) {
      hookAttrAccessor(origEmbProto, 'src', handleSet);
      hookNonNsAttrMethods(origEmbProto, 'src', embOrig, handleSet, handleRemove);
      hookNsAttrMethods(origEmbProto, 'src', embOrig, handleSet, handleRemove);
    }
  };

  return { origElemProto, applyNativeAttr, removeNativeAttr, hookPrototypes };
}

export interface ShadowRootTracker {
  trackDisconnectedShadowRoot: (sr: ShadowRoot) => void;
  trackContainingDisconnectedShadowRoot: (node: Node | null) => void;
  removeShadowRootFromDisconnected: (target: ShadowRoot) => void;
  pruneDisconnectedShadowRoots: () => void;
  ensureObserveShadowRoot: (sr: ShadowRoot) => void;
  visitSubtree: (node: Node, fn: (el: Element) => void) => void;
  scanConnectedShadowRoots: (scanFn: (root: ParentNode) => void) => void;
  clear: () => void;
}

export function createShadowRootTracker(
  getObserver: () => MutationObserver | null,
  isDisabled: () => boolean
): ShadowRootTracker {
  type TrackedShadowRoot = WeakRef<ShadowRoot> | ShadowRoot;
  const hasWeakRef = typeof WeakRef === 'function';
  const disconnectedShadowRoots = new Set<TrackedShadowRoot>();
  const trackedShadowRootSet = typeof WeakSet === 'function' ? new WeakSet<ShadowRoot>() : null;
  const observedShadowRoots = typeof WeakSet === 'function' ? new WeakSet<ShadowRoot>() : null;
  let nextPruneAt = 64;

  const derefShadowRoot = (ref: TrackedShadowRoot): ShadowRoot | undefined =>
    hasWeakRef && ref instanceof WeakRef ? ref.deref() : (ref as ShadowRoot);

  const pruneDisconnectedShadowRoots = (): void => {
    if (!hasWeakRef) return;
    for (const ref of Array.from(disconnectedShadowRoots)) {
      if (!derefShadowRoot(ref)) {
        disconnectedShadowRoots.delete(ref);
      }
    }
    nextPruneAt = Math.max(64, disconnectedShadowRoots.size * 2);
  };

  const trackDisconnectedShadowRoot = (sr: ShadowRoot): void => {
    if (trackedShadowRootSet?.has(sr)) return;
    if (hasWeakRef && disconnectedShadowRoots.size >= nextPruneAt) {
      pruneDisconnectedShadowRoots();
    }
    trackedShadowRootSet?.add(sr);
    disconnectedShadowRoots.add(hasWeakRef ? new WeakRef(sr) : sr);
  };

  const trackContainingDisconnectedShadowRoot = (node: Node | null): void => {
    if (!node || typeof node.getRootNode !== 'function') return;
    try {
      const root = node.getRootNode() as ShadowRoot | Node | null;
      if (
        root &&
        root !== node &&
        'host' in root &&
        (root as ShadowRoot).host &&
        !(root as ShadowRoot).host.isConnected &&
        typeof (root as ShadowRoot).querySelectorAll === 'function'
      ) {
        trackDisconnectedShadowRoot(root as ShadowRoot);
      }
    } catch {
      // ignore
    }
  };

  const untrack = (ref: TrackedShadowRoot, sr?: ShadowRoot): void => {
    disconnectedShadowRoots.delete(ref);
    if (sr) trackedShadowRootSet?.delete(sr);
  };

  const removeShadowRootFromDisconnected = (target: ShadowRoot): void => {
    if (trackedShadowRootSet && !trackedShadowRootSet.has(target)) return;
    for (const ref of Array.from(disconnectedShadowRoots)) {
      const sr = derefShadowRoot(ref);
      if (!sr) {
        disconnectedShadowRoots.delete(ref);
      } else if (sr === target) {
        untrack(ref, sr);
        break;
      }
    }
  };

  const ensureObserveShadowRoot = (sr: ShadowRoot): void => {
    const observer = getObserver();
    if (!observer || isDisabled() || observedShadowRoots?.has(sr)) return;
    observedShadowRoots?.add(sr);
    try {
      observer.observe(sr, MO_OPTIONS);
    } catch {
      // ignore
    }
  };

  const visitSubtreeInner = (
    node: Node,
    fn: (el: Element) => void,
    visited: Set<Node>,
    depth: number
  ): void => {
    if (!node || typeof node !== 'object' || depth > 32 || visited.has(node)) return;
    visited.add(node);
    const maybeEl = node as Element;
    if (getObjectEmbedAttrName(maybeEl)) {
      fn(maybeEl);
    }
    const sr = (maybeEl as { shadowRoot?: ShadowRoot | null }).shadowRoot;
    if (sr && typeof sr === 'object') {
      ensureObserveShadowRoot(sr);
      visitSubtreeInner(sr, fn, visited, depth + 1);
    }
    if (typeof (node as ParentNode).querySelectorAll === 'function') {
      const list = (node as ParentNode).querySelectorAll('object, embed');
      for (let i = 0; i < list.length; i++) {
        fn(list[i]);
      }
      // Recursively discover nested open ShadowRoots (A3-10).
      const all = (node as ParentNode).querySelectorAll('*');
      for (let i = 0; i < all.length; i++) {
        const childSr = (all[i] as { shadowRoot?: ShadowRoot | null }).shadowRoot;
        if (childSr && typeof childSr === 'object') {
          ensureObserveShadowRoot(childSr);
          visitSubtreeInner(childSr, fn, visited, depth + 1);
        }
      }
    }
  };

  const scanConnectedShadowRoots = (scanFn: (root: ParentNode) => void): void => {
    if (disconnectedShadowRoots.size === 0 || isDisabled()) return;
    for (const ref of Array.from(disconnectedShadowRoots)) {
      const sr = derefShadowRoot(ref);
      if (!sr) {
        disconnectedShadowRoots.delete(ref);
        continue;
      }
      if (sr.host?.isConnected) {
        untrack(ref, sr);
        scanFn(sr);
      }
    }
  };

  return {
    trackDisconnectedShadowRoot,
    trackContainingDisconnectedShadowRoot,
    removeShadowRootFromDisconnected,
    pruneDisconnectedShadowRoots,
    ensureObserveShadowRoot,
    visitSubtree: (node, fn) => visitSubtreeInner(node, fn, new Set<Node>(), 0),
    scanConnectedShadowRoots,
    clear: () => {
      disconnectedShadowRoots.clear();
      nextPruneAt = 64;
    },
  };
}

export function isMatchingNullNsAttrRecord(
  rec: MutationRecord,
  el: Element,
  attrName: 'data' | 'src'
): boolean {
  return (
    rec.type === 'attributes' &&
    rec.target === el &&
    rec.attributeName === attrName &&
    (rec.attributeNamespace === null || rec.attributeNamespace === undefined)
  );
}

export interface ObjectEmbedMutationBridge {
  getObserver: () => MutationObserver | null;
  discardPendingAttrRecords: (el: Element, attrName: 'data' | 'src') => void;
  disconnect: () => void;
}

export function createObjectEmbedMutationBridge(deps: {
  shadowTracker: () => ShadowRootTracker;
  isDisabled: () => boolean;
  handleElement: (el: Element, fromAttrMutation?: boolean) => void;
  scan: (root?: ParentNode | null) => void;
  scheduleDisconnectSweep: () => void;
}): ObjectEmbedMutationBridge {
  let observer: MutationObserver | null = null;
  let deferredMoRecords: MutationRecord[] = [];
  let deferredMoScheduled = false;

  const processMutationRecords = (records: MutationRecord[]): void => {
    if (deps.isDisabled()) return;
    let hasAddedNodes = false;
    let hasRemovedNodes = false;
    const tracker = deps.shadowTracker();
    for (let i = 0; i < records.length; i++) {
      const rec = records[i];
      if (rec.type === 'childList') {
        if (rec.addedNodes.length > 0) {
          hasAddedNodes = true;
          for (let j = 0; j < rec.addedNodes.length; j++) {
            tracker.visitSubtree(rec.addedNodes[j], deps.handleElement);
          }
        }
        if (rec.removedNodes.length > 0) hasRemovedNodes = true;
      } else if (rec.type === 'attributes' && rec.target) {
        const el = rec.target as Element;
        const attrName = getObjectEmbedAttrName(el);
        if (
          attrName &&
          rec.attributeName === attrName &&
          (rec.attributeNamespace === null || rec.attributeNamespace === undefined)
        ) {
          deps.handleElement(el, true);
        }
      }
    }
    if (hasAddedNodes) tracker.scanConnectedShadowRoots(deps.scan);
    if (hasRemovedNodes) deps.scheduleDisconnectSweep();
  };

  const flushDeferredMoRecords = (): void => {
    deferredMoScheduled = false;
    if (deferredMoRecords.length === 0) return;
    const batch = deferredMoRecords;
    deferredMoRecords = [];
    processMutationRecords(batch);
  };

  const discardPendingAttrRecords = (el: Element, attrName: 'data' | 'src'): void => {
    if (deferredMoRecords.length > 0) {
      deferredMoRecords = deferredMoRecords.filter(
        (rec) => !isMatchingNullNsAttrRecord(rec, el, attrName)
      );
    }
    if (!observer || typeof observer.takeRecords !== 'function') return;
    let pending: MutationRecord[];
    try {
      pending = observer.takeRecords();
    } catch {
      return;
    }
    if (!pending || pending.length === 0) return;
    for (let i = 0; i < pending.length; i++) {
      const rec = pending[i];
      if (!isMatchingNullNsAttrRecord(rec, el, attrName)) {
        deferredMoRecords.push(rec);
      }
    }
    if (deferredMoRecords.length > 0 && !deferredMoScheduled) {
      deferredMoScheduled = true;
      queueMicrotask(flushDeferredMoRecords);
    }
  };

  if (typeof MutationObserver === 'function') {
    const observeRoot = document.documentElement || document;
    if (observeRoot) {
      observer = new MutationObserver((records) => {
        if (deferredMoRecords.length > 0) {
          const combined = deferredMoRecords.concat(records);
          deferredMoRecords = [];
          processMutationRecords(combined);
        } else {
          processMutationRecords(records);
        }
      });
      try {
        observer.observe(observeRoot, MO_OPTIONS);
      } catch {
        observer = null;
      }
    }
  }

  return {
    getObserver: () => observer,
    discardPendingAttrRecords,
    disconnect: () => {
      deferredMoRecords = [];
      observer?.disconnect();
    },
  };
}

export function hookAttachShadowForObjects(
  origElemProto: Element | undefined,
  shadowTracker: ShadowRootTracker,
  getObserver: () => MutationObserver | null,
  isDisabled: () => boolean,
  scan: (root?: ParentNode | null) => void
): () => void {
  const origAttachShadow =
    origElemProto && typeof origElemProto.attachShadow === 'function'
      ? origElemProto.attachShadow
      : undefined;
  if (!origElemProto || !origAttachShadow) return () => {};
  let hooked = false;
  try {
    Object.defineProperty(origElemProto, 'attachShadow', {
      configurable: true,
      writable: true,
      value: function (this: Element, init: ShadowRootInit): ShadowRoot {
        const sr = origAttachShadow.call(this, init);
        if (sr && getObserver() && !isDisabled()) {
          shadowTracker.ensureObserveShadowRoot(sr);
          if (!this.isConnected) {
            shadowTracker.trackDisconnectedShadowRoot(sr);
          }
          queueMicrotask(() => {
            if (isDisabled()) return;
            if (this.isConnected) {
              shadowTracker.removeShadowRootFromDisconnected(sr);
              scan(sr);
            } else {
              shadowTracker.trackDisconnectedShadowRoot(sr);
            }
          });
        }
        return sr;
      },
    });
    hooked = true;
  } catch {
    // ignore non-configurable environments
  }
  return () => {
    if (!hooked) return;
    hooked = false;
    try {
      Object.defineProperty(origElemProto, 'attachShadow', {
        configurable: true,
        writable: true,
        value: origAttachShadow,
      });
    } catch {
      // ignore
    }
  };
}
