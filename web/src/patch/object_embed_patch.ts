/**
 * Generic `<object data>` & `<embed src>` Compatibility Patch (3-Engine Universal)
 * - Pure compatibility layer paired with SW's browser-native Zero-Leak `CSP: object-src blob: data:`
 *   intersection policy (never a security boundary; never rewrites static HTML bodies).
 * - Transparently fetches same-origin and `backendOrigin` resources via the SW-controlled `fetch()`
 *   pipeline into bounded `blob:` URLs (<= 32 MiB per object, <= 128 MiB total live blobs) and
 *   revokes them on replacement, DOM removal, CSP denial, or non-persisted `pagehide`.
 */

import {
  createElementEntry,
  createNativeAttrBridge,
  createObjectEmbedMutationBridge,
  createShadowRootTracker,
  getNullNsAttr,
  hookAttachShadowForObjects,
  type ElementEntry,
  type ObjectEmbedMutationBridge,
} from './object_embed_dom';
import {
  MAX_OBJECT_EMBED_BYTES,
  MAX_TOTAL_OBJECT_EMBED_BYTES,
  cancelResponseBody,
  cspPolicyBlocksObjectBlob,
  cspRestrictsActiveObjectBlob,
  cspRestrictsFrameAncestors,
  getObjectEmbedAttrName,
  hasNosniffHeader,
  isActiveDocumentMime,
  isRawHttpObjectAttr,
  needsBlinkObjectFallbackClone,
  readBoundedBlob,
  resolveObjectEmbedUrl,
  validateObjectEmbedResponse,
  type ObjectEmbedResponseValidation,
} from './object_embed_validation';
import { makeRewriteCtx, type RuntimePatchConfig } from './types';

export {
  MAX_OBJECT_EMBED_BYTES,
  MAX_TOTAL_OBJECT_EMBED_BYTES,
  cspPolicyBlocksObjectBlob,
  cspRestrictsActiveObjectBlob,
  cspRestrictsFrameAncestors,
  hasNosniffHeader,
  isActiveDocumentMime,
  needsBlinkObjectFallbackClone,
  resolveObjectEmbedUrl,
  validateObjectEmbedResponse,
  type ObjectEmbedResponseValidation,
};

export interface ObjectEmbedPatchOptions {
  fetchImpl?: typeof fetch;
  createObjectURL?: (blob: Blob) => string;
  revokeObjectURL?: (url: string) => void;
  maxBytes?: number;
  maxTotalBytes?: number;
  /** Override Blink parser-inserted `<object>` fallback-latching clone workaround (auto-detected by UA). */
  needsParserFallbackClone?: boolean;
}

export interface ObjectEmbedPatchHandle {
  scan: (root?: ParentNode | null) => void;
  cleanupAll: () => void;
  getActiveBlobCount: () => number;
  getLiveBlobBytes: () => number;
}

function resolveRuntimeObjectEmbedApis(opts: ObjectEmbedPatchOptions): {
  fetchImpl: typeof fetch;
  createObjectURL: (blob: Blob) => string;
  revokeObjectURL: (url: string) => void;
} | null {
  if (typeof document === 'undefined' || typeof URL === 'undefined') return null;
  const fetchImpl =
    opts.fetchImpl ??
    (typeof window !== 'undefined' && typeof window.fetch === 'function'
      ? window.fetch.bind(window)
      : typeof globalThis.fetch === 'function'
        ? globalThis.fetch.bind(globalThis)
        : null);
  const createObjectURL =
    opts.createObjectURL ??
    (typeof URL.createObjectURL === 'function' ? URL.createObjectURL.bind(URL) : null);
  const revokeObjectURL =
    opts.revokeObjectURL ??
    (typeof URL.revokeObjectURL === 'function' ? URL.revokeObjectURL.bind(URL) : null);
  if (!fetchImpl || !createObjectURL || !revokeObjectURL) return null;
  return { fetchImpl, createObjectURL, revokeObjectURL };
}

export function installObjectEmbedPatch(
  cfg: RuntimePatchConfig,
  opts: ObjectEmbedPatchOptions = {}
): ObjectEmbedPatchHandle {
  const apis = resolveRuntimeObjectEmbedApis(opts);
  if (!apis) {
    return {
      scan: () => {},
      cleanupAll: () => {},
      getActiveBlobCount: () => 0,
      getLiveBlobBytes: () => 0,
    };
  }

  const { fetchImpl, createObjectURL, revokeObjectURL } = apis;
  const maxBytes = Math.max(1, opts.maxBytes ?? MAX_OBJECT_EMBED_BYTES);
  const maxTotalBytes = Math.max(maxBytes, opts.maxTotalBytes ?? MAX_TOTAL_OBJECT_EMBED_BYTES);
  const useParserFallbackClone = opts.needsParserFallbackClone ?? needsBlinkObjectFallbackClone();

  const states = new WeakMap<Element, ElementEntry>();
  const activeElements = new Set<Element>();
  const nativeAttrs = createNativeAttrBridge();

  let moBridge: ObjectEmbedMutationBridge | null = null;
  let disconnectSweepPending = false;
  let totalLiveBlobBytes = 0;
  let placeholderBlobUrl: string | null = null;
  let objectBlobBlockedByCsp = false;
  let cleanedUp = false;

  const isDisabled = () => objectBlobBlockedByCsp || cleanedUp;
  const shadowTracker = createShadowRootTracker(() => moBridge?.getObserver() ?? null, isDisabled);

  const getPlaceholderBlobUrl = (): string => {
    if (!placeholderBlobUrl) {
      placeholderBlobUrl = createObjectURL(
        new Blob(['<svg xmlns="http://www.w3.org/2000/svg"/>'], { type: 'image/svg+xml' })
      );
    }
    return placeholderBlobUrl;
  };

  const getOrCreateEntry = (el: Element, attrName: 'data' | 'src'): ElementEntry => {
    let entry = states.get(el);
    if (!entry) {
      entry = createElementEntry(attrName);
      states.set(el, entry);
    }
    return entry;
  };

  const applyResolvedBlob = (
    el: Element,
    entry: ElementEntry,
    attrName: 'data' | 'src',
    nextBlobAttrVal: string
  ): Element => {
    // On Blink, parser-inserted `<object data="/...">` whose initial HTTP(S) load was blocked by CSP
    // permanently latches Blink's internal `use_fallback_content_` flag; replace once with a clone.
    if (
      useParserFallbackClone &&
      attrName === 'data' &&
      entry.blinkFallbackLatched &&
      el.parentNode &&
      typeof el.cloneNode === 'function' &&
      typeof el.parentNode.replaceChild === 'function'
    ) {
      const clone = el.cloneNode(true) as Element;
      nativeAttrs.applyNativeAttr(clone, attrName, nextBlobAttrVal);
      // Migrate tracking maps & entry state BEFORE replaceChild so synchronous DOM listeners see
      // `clone` as active owner (A3-05), rolling back completely if replaceChild throws.
      const prevLatched = entry.blinkFallbackLatched;
      const prevPlaceholder = entry.hasPlaceholderAttr;
      const prevLastObserved = entry.lastObservedRawAttr;
      const prevApplied = entry.appliedAttrVal;
      states.delete(el);
      activeElements.delete(el);
      states.set(clone, entry);
      activeElements.add(clone);
      entry.blinkFallbackLatched = false;
      entry.hasPlaceholderAttr = false;
      entry.lastObservedRawAttr = null;
      entry.appliedAttrVal = nextBlobAttrVal;
      try {
        el.parentNode.replaceChild(clone, el);
      } catch (err) {
        states.delete(clone);
        activeElements.delete(clone);
        states.set(el, entry);
        activeElements.add(el);
        entry.blinkFallbackLatched = prevLatched;
        entry.hasPlaceholderAttr = prevPlaceholder;
        entry.lastObservedRawAttr = prevLastObserved;
        entry.appliedAttrVal = prevApplied;
        throw err;
      }
      return clone;
    }
    nativeAttrs.applyNativeAttr(el, attrName, nextBlobAttrVal);
    entry.hasPlaceholderAttr = false;
    entry.lastObservedRawAttr = null;
    entry.appliedAttrVal = nextBlobAttrVal;
    return el;
  };

  const abortEntry = (el: Element, entry: ElementEntry): void => {
    if (entry.abort) {
      const ac = entry.abort;
      entry.abort = null;
      entry.inFlightRawAttr = null;
      try {
        ac.abort();
      } catch {
        // ignore
      }
    }
    if (!entry.blobUrl) {
      activeElements.delete(el);
    }
  };

  const revokeEntryBlob = (el: Element, entry: ElementEntry): void => {
    entry.blobSourceUrl = null;
    if (entry.blobUrl) {
      const urlToRevoke = entry.blobUrl;
      const bytesToFree = entry.blobBytes;
      entry.blobUrl = null;
      entry.blobBytes = 0;
      totalLiveBlobBytes = Math.max(0, totalLiveBlobBytes - bytesToFree);
      try {
        revokeObjectURL(urlToRevoke);
      } catch {
        // ignore
      }
    }
    if (!entry.abort) {
      activeElements.delete(el);
    }
  };

  const clearFailedElement = (
    el: Element,
    entry: ElementEntry,
    attrName: 'data' | 'src',
    failedUrl?: string | null
  ): void => {
    if (entry.hasPlaceholderAttr || entry.blobUrl) {
      nativeAttrs.removeNativeAttr(el, attrName);
      entry.hasPlaceholderAttr = false;
    }
    entry.appliedAttrVal = null;
    entry.inFlightRawAttr = null;
    entry.failedSourceUrl = failedUrl ?? entry.sourceUrl ?? null;
    entry.sourceUrl = null;
    revokeEntryBlob(el, entry);
  };

  const clearEntry = (el: Element, entry: ElementEntry): void => {
    entry.gen++;
    entry.sourceUrl = null;
    entry.pendingUrl = null;
    entry.pendingRawAttr = null;
    entry.inFlightRawAttr = null;
    entry.failedSourceUrl = null;
    entry.lastObservedRawAttr = null;
    entry.appliedAttrVal = null;
    abortEntry(el, entry);
    revokeEntryBlob(el, entry);
  };

  const detachEntry = (el: Element, entry: ElementEntry): void => {
    const resumeUrl = entry.sourceUrl || entry.pendingUrl;
    entry.gen++;
    entry.sourceUrl = null;
    entry.pendingUrl = resumeUrl;
    entry.inFlightRawAttr = null;
    entry.failedSourceUrl = null;
    entry.lastObservedRawAttr = null;
    if (entry.blobUrl) {
      nativeAttrs.removeNativeAttr(el, entry.attrName);
      entry.hasPlaceholderAttr = false;
      entry.appliedAttrVal = null;
    }
    entry.pendingRawAttr = resumeUrl ? getNullNsAttr(el, entry.attrName) : null;
    abortEntry(el, entry);
    revokeEntryBlob(el, entry);
    shadowTracker.trackContainingDisconnectedShadowRoot(el);
  };

  const hasValidPendingUrl = (
    el: Element,
    entry: ElementEntry,
    attrName: 'data' | 'src'
  ): boolean => Boolean(entry.pendingUrl) && getNullNsAttr(el, attrName) === entry.pendingRawAttr;

  const commitFetchedBlob = (
    liveEl: Element,
    entry: ElementEntry,
    attrName: 'data' | 'src',
    targetUrl: string,
    blob: Blob,
    effectiveHash: string
  ): Element => {
    const nextBlobUrl = createObjectURL(blob);
    const nextBlobAttrVal = effectiveHash ? `${nextBlobUrl}${effectiveHash}` : nextBlobUrl;
    const oldBlobUrl = entry.blobUrl;
    const oldBlobBytes = entry.blobBytes;
    const oldBlobSourceUrl = entry.blobSourceUrl;
    entry.blobUrl = nextBlobUrl;
    entry.blobBytes = blob.size;
    entry.blobSourceUrl = targetUrl;
    totalLiveBlobBytes += blob.size;
    activeElements.add(liveEl);

    let nextEl: Element;
    try {
      nextEl = applyResolvedBlob(liveEl, entry, attrName, nextBlobAttrVal);
    } catch {
      if (entry.blobUrl === nextBlobUrl) {
        entry.blobUrl = oldBlobUrl;
        entry.blobBytes = oldBlobBytes;
        entry.blobSourceUrl = oldBlobSourceUrl;
        entry.sourceUrl = oldBlobUrl ? oldBlobSourceUrl : null;
        totalLiveBlobBytes = Math.max(0, totalLiveBlobBytes - blob.size);
        try {
          revokeObjectURL(nextBlobUrl);
        } catch {
          // ignore
        }
      }
      return liveEl;
    }

    if (oldBlobUrl) {
      totalLiveBlobBytes = Math.max(0, totalLiveBlobBytes - oldBlobBytes);
      try {
        revokeObjectURL(oldBlobUrl);
      } catch {
        // ignore
      }
    }
    return nextEl;
  };

  const startFetch = (el: Element, attrName: 'data' | 'src', targetUrl: string): void => {
    if (isDisabled()) return;
    const entry = getOrCreateEntry(el, attrName);
    if (entry.sourceUrl === targetUrl && (entry.abort || entry.blobUrl)) {
      if (entry.abort) {
        entry.inFlightRawAttr = getNullNsAttr(el, attrName);
      } else if (
        entry.blobUrl &&
        entry.appliedAttrVal &&
        (typeof el.getAttributeNS === 'function' || typeof el.getAttribute === 'function') &&
        getNullNsAttr(el, attrName) !== entry.appliedAttrVal
      ) {
        try {
          applyResolvedBlob(el, entry, attrName, entry.appliedAttrVal);
        } catch {
          // ignore
        }
      }
      return;
    }
    const myGen = ++entry.gen;
    abortEntry(el, entry);
    entry.sourceUrl = targetUrl;
    entry.pendingUrl = null;
    entry.pendingRawAttr = null;
    entry.inFlightRawAttr = getNullNsAttr(el, attrName);
    entry.failedSourceUrl = null;
    const ac = typeof AbortController === 'function' ? new AbortController() : null;
    entry.abort = ac;
    activeElements.add(el);

    const hashIdx = targetUrl.indexOf('#');
    const targetHash = hashIdx >= 0 ? targetUrl.slice(hashIdx) : '';
    const fetchUrl = hashIdx >= 0 ? targetUrl.slice(0, hashIdx) : targetUrl;
    const curOrigin = makeRewriteCtx(cfg).currentOrigin;

    void (async () => {
      let liveEl = el;
      try {
        const resp = await fetchImpl(fetchUrl, {
          mode: 'same-origin',
          credentials: 'same-origin',
          signal: ac?.signal,
        });
        if (entry.gen !== myGen || isDisabled()) {
          cancelResponseBody(resp);
          return;
        }
        if (!liveEl.isConnected) {
          cancelResponseBody(resp);
          detachEntry(liveEl, entry);
          return;
        }
        if (!resp.ok) {
          cancelResponseBody(resp);
          clearFailedElement(liveEl, entry, attrName, targetUrl);
          return;
        }

        const validation = validateObjectEmbedResponse(
          resp,
          curOrigin,
          getNullNsAttr(liveEl, 'type') || ''
        );
        if (!validation.ok) {
          cancelResponseBody(resp);
          clearFailedElement(liveEl, entry, attrName, targetUrl);
          return;
        }

        let respHash = '';
        if (resp.url) {
          try {
            respHash = new URL(resp.url).hash || '';
          } catch {
            // ignore
          }
        }
        const readRes = await readBoundedBlob(resp, validation.effectiveMime, maxBytes, ac?.signal);
        if (entry.gen !== myGen || isDisabled()) return;
        if (!liveEl.isConnected) {
          detachEntry(liveEl, entry);
          return;
        }
        if (readRes.status === 'aborted') return;
        if (readRes.status === 'oversize') {
          console.error(
            `[WebRTC Gateway] Skipped <${attrName === 'data' ? 'object' : 'embed'}> load exceeding ${Math.round(maxBytes / (1024 * 1024))} MiB limit.`
          );
          clearFailedElement(liveEl, entry, attrName, targetUrl);
          return;
        }
        if (totalLiveBlobBytes - entry.blobBytes + readRes.blob.size > maxTotalBytes) {
          console.error(
            '[WebRTC Gateway] Skipped <object>/<embed> load: total live blob memory budget exceeded.'
          );
          clearFailedElement(liveEl, entry, attrName, targetUrl);
          return;
        }
        liveEl = commitFetchedBlob(
          liveEl,
          entry,
          attrName,
          targetUrl,
          readRes.blob,
          respHash || targetHash
        );
      } catch {
        if (entry.gen === myGen && !ac?.signal.aborted && !isDisabled()) {
          clearFailedElement(liveEl, entry, attrName, targetUrl);
        }
      } finally {
        if (entry.abort === ac) {
          entry.abort = null;
          entry.inFlightRawAttr = null;
        }
        if (!entry.blobUrl && !entry.abort) {
          activeElements.delete(liveEl);
        }
      }
    })();
  };

  const handleElement = (el: Element, fromAttrMutation = false): void => {
    if (isDisabled()) return;
    const attrName = getObjectEmbedAttrName(el);
    if (!attrName) return;
    if (!el.isConnected) {
      shadowTracker.trackContainingDisconnectedShadowRoot(el);
      return;
    }
    const existing = states.get(el);
    if (existing?.pendingUrl) {
      if (!fromAttrMutation && hasValidPendingUrl(el, existing, attrName)) {
        startFetch(el, attrName, existing.pendingUrl);
        return;
      }
      existing.pendingUrl = null;
      existing.pendingRawAttr = null;
      if (existing.hasPlaceholderAttr) {
        const curAttr = getNullNsAttr(el, attrName);
        if (!placeholderBlobUrl || curAttr !== placeholderBlobUrl) {
          existing.hasPlaceholderAttr = false;
        }
      }
    }
    const rawVal = getNullNsAttr(el, attrName);
    if (!fromAttrMutation && existing?.abort && rawVal === existing.inFlightRawAttr) return;
    if (
      (existing?.appliedAttrVal && rawVal === existing.appliedAttrVal) ||
      (placeholderBlobUrl && rawVal === placeholderBlobUrl)
    ) {
      return;
    }
    const targetUrl = resolveObjectEmbedUrl(rawVal, cfg);
    if (targetUrl) {
      if (
        !fromAttrMutation &&
        existing &&
        (existing.failedSourceUrl === targetUrl || existing.lastObservedRawAttr === rawVal)
      ) {
        return;
      }
      const entry = getOrCreateEntry(el, attrName);
      entry.lastObservedRawAttr = rawVal;
      if (attrName === 'data') entry.blinkFallbackLatched = true;
      entry.hasPlaceholderAttr = false;
      startFetch(el, attrName, targetUrl);
      return;
    }
    if (attrName === 'data' && isRawHttpObjectAttr(rawVal, cfg)) {
      getOrCreateEntry(el, attrName).blinkFallbackLatched = true;
    }
    if (
      existing &&
      (rawVal !== existing.appliedAttrVal ||
        existing.abort ||
        existing.hasPlaceholderAttr ||
        existing.sourceUrl ||
        existing.pendingUrl)
    ) {
      existing.hasPlaceholderAttr = false;
      clearEntry(el, existing);
    }
  };

  const scan = (root: ParentNode | null = document): void => {
    if (!root || typeof root.querySelectorAll !== 'function' || isDisabled()) return;
    shadowTracker.visitSubtree(root as unknown as Node, handleElement);
  };

  const scheduleDisconnectSweep = (): void => {
    if (disconnectSweepPending || cleanedUp) return;
    disconnectSweepPending = true;
    queueMicrotask(() => {
      disconnectSweepPending = false;
      if (cleanedUp) return;
      for (const el of Array.from(activeElements)) {
        if (!el.isConnected) {
          const entry = states.get(el);
          if (entry) detachEntry(el, entry);
          else activeElements.delete(el);
        }
      }
      shadowTracker.pruneDisconnectedShadowRoots();
    });
  };

  const maybeInstallPlaceholderBlob = (
    el: Element,
    entry: ElementEntry,
    attrName: 'data' | 'src',
    targetUrl: string,
    currentRaw: string | null
  ): void => {
    const needsPlaceholder =
      attrName === 'data' &&
      !entry.blinkFallbackLatched &&
      (!entry.blobUrl || currentRaw !== entry.appliedAttrVal) &&
      !(el.isConnected && entry.sourceUrl === targetUrl && entry.blobUrl) &&
      (!entry.hasPlaceholderAttr || !placeholderBlobUrl || currentRaw !== placeholderBlobUrl);
    if (needsPlaceholder) {
      entry.hasPlaceholderAttr = true;
      entry.lastObservedRawAttr = null;
      try {
        nativeAttrs.applyNativeAttr(el, 'data', getPlaceholderBlobUrl());
      } catch {
        entry.hasPlaceholderAttr = false;
      }
      return;
    }
    if (
      currentRaw !== null &&
      currentRaw !== entry.appliedAttrVal &&
      (!placeholderBlobUrl || currentRaw !== placeholderBlobUrl)
    ) {
      entry.lastObservedRawAttr = currentRaw;
    } else {
      entry.lastObservedRawAttr = null;
    }
  };

  const handleRewritableInterceptedSet = (
    el: Element,
    attrName: 'data' | 'src',
    targetUrl: string
  ): void => {
    const entry = getOrCreateEntry(el, attrName);
    entry.failedSourceUrl = null;
    const currentRaw = getNullNsAttr(el, attrName);
    if (
      attrName === 'data' &&
      el.isConnected &&
      !entry.blinkFallbackLatched &&
      isRawHttpObjectAttr(currentRaw, cfg)
    ) {
      entry.blinkFallbackLatched = true;
      entry.hasPlaceholderAttr = false;
    }
    maybeInstallPlaceholderBlob(el, entry, attrName, targetUrl, currentRaw);
    moBridge?.discardPendingAttrRecords(el, attrName);

    if (el.isConnected) {
      startFetch(el, attrName, targetUrl);
      return;
    }
    entry.gen++;
    abortEntry(el, entry);
    entry.pendingUrl = targetUrl;
    entry.pendingRawAttr = getNullNsAttr(el, attrName);
    entry.sourceUrl = null;
    shadowTracker.trackContainingDisconnectedShadowRoot(el);
    queueMicrotask(() => {
      if (!el.isConnected || isDisabled() || entry.pendingUrl !== targetUrl) return;
      if (hasValidPendingUrl(el, entry, attrName)) {
        startFetch(el, attrName, targetUrl);
      } else {
        entry.pendingUrl = null;
        entry.pendingRawAttr = null;
        entry.hasPlaceholderAttr = false;
        handleElement(el, true);
      }
    });
  };

  const recordBlinkLatchForNonRewritableSet = (
    el: Element,
    attrName: 'data' | 'src',
    rawVal: string,
    existing: ElementEntry | undefined
  ): ElementEntry | undefined => {
    if (attrName !== 'data' || !el.isConnected) return existing;
    if (isRawHttpObjectAttr(rawVal, cfg)) {
      const next = getOrCreateEntry(el, 'data');
      next.blinkFallbackLatched = true;
      return next;
    }
    if (!existing?.blinkFallbackLatched && isRawHttpObjectAttr(getNullNsAttr(el, 'data'), cfg)) {
      const next = getOrCreateEntry(el, 'data');
      next.blinkFallbackLatched = true;
      return next;
    }
    return existing;
  };

  const handleInterceptedSet = (
    el: Element,
    attrName: 'data' | 'src',
    rawVal: string,
    nativeSet: () => void
  ): void => {
    const targetUrl = !isDisabled() ? resolveObjectEmbedUrl(rawVal, cfg) : null;
    if (targetUrl) {
      handleRewritableInterceptedSet(el, attrName, targetUrl);
      return;
    }

    let existing = states.get(el);
    if (existing?.hasPlaceholderAttr && placeholderBlobUrl && rawVal === placeholderBlobUrl) return;

    const oldApplied = existing?.appliedAttrVal ?? null;
    const oldBlob = existing?.blobUrl ?? null;
    const isSameOwnBlob =
      rawVal !== '' &&
      (rawVal === oldApplied ||
        rawVal === oldBlob ||
        (oldBlob !== null && rawVal.startsWith(`${oldBlob}#`)));

    existing = recordBlinkLatchForNonRewritableSet(el, attrName, rawVal, existing);
    if (existing && isSameOwnBlob) {
      if (existing.abort) {
        existing.gen++;
        existing.sourceUrl = null;
        abortEntry(el, existing);
      }
      existing.pendingUrl = null;
      existing.pendingRawAttr = null;
      existing.lastObservedRawAttr = null;
      existing.appliedAttrVal = rawVal;
    } else if (existing) {
      existing.gen++;
      existing.sourceUrl = null;
      existing.pendingUrl = null;
      existing.pendingRawAttr = null;
      existing.failedSourceUrl = null;
      existing.lastObservedRawAttr = null;
      existing.hasPlaceholderAttr = false;
      existing.appliedAttrVal = null;
      abortEntry(el, existing);
    }
    nativeSet();
    if (existing && oldBlob && !isSameOwnBlob) {
      revokeEntryBlob(el, existing);
    }
  };

  const handleInterceptedRemove = (
    el: Element,
    attrName: 'data' | 'src',
    nativeRemove: () => void
  ): void => {
    let existing = states.get(el);
    if (attrName === 'data' && el.isConnected && !existing?.blinkFallbackLatched) {
      if (isRawHttpObjectAttr(getNullNsAttr(el, 'data'), cfg)) {
        existing = getOrCreateEntry(el, 'data');
        existing.blinkFallbackLatched = true;
      }
    }
    nativeRemove();
    if (existing) {
      existing.hasPlaceholderAttr = false;
      clearEntry(el, existing);
    }
  };

  nativeAttrs.hookPrototypes(handleInterceptedSet, handleInterceptedRemove);

  moBridge = createObjectEmbedMutationBridge({
    shadowTracker: () => shadowTracker,
    isDisabled,
    handleElement,
    scan,
    scheduleDisconnectSweep,
  });

  const restoreAttachShadow = hookAttachShadowForObjects(
    nativeAttrs.origElemProto,
    shadowTracker,
    () => moBridge?.getObserver() ?? null,
    isDisabled,
    scan
  );

  // Respect upstream `CSP: object-src 'none'` / `default-src 'none'`.
  const onCspViolation = (ev: Event): void => {
    if (isDisabled()) return;
    const spv = ev as SecurityPolicyViolationEvent;
    if (spv.disposition === 'report') return;
    const dir = (spv.effectiveDirective || spv.violatedDirective || '').toLowerCase();
    if (!dir.startsWith('object-src')) return;
    if (!cspPolicyBlocksObjectBlob(spv.originalPolicy || '', spv.blockedURI || '')) return;
    objectBlobBlockedByCsp = true;
    for (const el of Array.from(activeElements)) {
      const entry = states.get(el);
      if (!entry) {
        activeElements.delete(el);
        continue;
      }
      if (entry.hasPlaceholderAttr || entry.blobUrl) {
        nativeAttrs.removeNativeAttr(el, entry.attrName);
        entry.hasPlaceholderAttr = false;
      }
      clearEntry(el, entry);
    }
  };
  if (typeof document.addEventListener === 'function') {
    document.addEventListener('securitypolicyviolation', onCspViolation);
  }

  scan(document);
  if (document.readyState === 'loading' && typeof document.addEventListener === 'function') {
    document.addEventListener('DOMContentLoaded', () => scan(document), { once: true });
  }

  const onPageHide = (ev: Event): void => {
    if ((ev as PageTransitionEvent).persisted) return;
    cleanupAll();
  };

  const cleanupAll = (): void => {
    cleanedUp = true;
    moBridge?.disconnect();
    if (typeof document.removeEventListener === 'function') {
      document.removeEventListener('securitypolicyviolation', onCspViolation);
    }
    if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      window.removeEventListener('pagehide', onPageHide);
    }
    restoreAttachShadow();
    for (const el of Array.from(activeElements)) {
      const entry = states.get(el);
      if (entry) clearEntry(el, entry);
      else activeElements.delete(el);
    }
    if (placeholderBlobUrl) {
      const u = placeholderBlobUrl;
      placeholderBlobUrl = null;
      try {
        revokeObjectURL(u);
      } catch {
        // ignore
      }
    }
    shadowTracker.clear();
    totalLiveBlobBytes = 0;
  };

  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('pagehide', onPageHide);
  }

  return {
    scan,
    cleanupAll,
    getActiveBlobCount: () => {
      let count = 0;
      for (const el of activeElements) {
        if (states.get(el)?.blobUrl) count++;
      }
      return count;
    },
    getLiveBlobBytes: () => totalLiveBlobBytes,
  };
}
