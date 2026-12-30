/**
 * Deterministic Unit Regression Suite for BB-007 (`about:srcdoc` MutationObserver pre-parse bridge).
 * Covers direct `<iframe srcdoc>` insertion, nested `innerHTML` subtree insertion, same-tick
 * `appendChild(f); f.srcdoc = ...`, existing `iframe[srcdoc]` init scan, recursive child window
 * observation + `Document.open/write` + `about:blank -> about:srcdoc` transition, cross-origin /
 * sandbox-opaque / SVG-fake Fail-Closed skips, `pagehide` / `teardown` `disconnect()`, and clean
 * fallback when `MutationObserver` is absent.
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop, flushMicrotasks } from './_helpers.mjs';

const SW_ORIGIN = 'https://sbx-bb007.sandbox.example';
const PATCH_CFG = {
  nodeId: 'bb007',
  portalOrigin: 'https://portal.example',
  backendOrigin: 'http://192.0.2.10:8080',
  initCookies: [],
};

function makeEventHub() {
  const map = new Map();
  return {
    addEventListener(type, fn) {
      if (!map.has(type)) map.set(type, new Set());
      map.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      map.get(type)?.delete(fn);
    },
    emit(type, ev = { type }) {
      for (const fn of Array.from(map.get(type) || [])) {
        fn(ev);
      }
    },
  };
}

function createFakeMutationObserverClass() {
  const instances = [];
  class FakeMutationObserver {
    constructor(cb) {
      this.cb = cb;
      this.target = null;
      this.options = null;
      this.disconnected = false;
      this.disconnectCalls = 0;
      this.pending = [];
      instances.push(this);
    }
    observe(target, options) {
      this.target = target;
      this.options = options;
      this.disconnected = false;
    }
    disconnect() {
      this.disconnected = true;
      this.disconnectCalls++;
      this.pending = [];
    }
    takeRecords() {
      const out = this.pending;
      this.pending = [];
      return out;
    }
    deliver(records) {
      if (this.disconnected) return;
      this.cb(records, this);
    }
    queue(records) {
      if (this.disconnected) return;
      this.pending.push(...records);
    }
  }
  return { FakeMutationObserver, instances };
}

function makeFakeIframeClass() {
  return class FakeIframe {
    constructor({ childWin, attrs = {}, isConnected = true, onContentWindowRead = null } = {}) {
      this._childWin = childWin;
      this._attrs = new Map(Object.entries(attrs));
      this._onContentWindowRead = onContentWindowRead;
      this.isConnected = isConnected;
      this.nodeType = 1;
      this.tagName = 'IFRAME';
    }
    hasAttribute(name) {
      return this._attrs.has(String(name).toLowerCase());
    }
    getAttribute(name) {
      const k = String(name).toLowerCase();
      return this._attrs.has(k) ? this._attrs.get(k) : null;
    }
    setAttribute(name, value) {
      this._attrs.set(String(name).toLowerCase(), String(value));
    }
    get contentWindow() {
      this._onContentWindowRead?.();
      return this._childWin;
    }
    get contentDocument() {
      return this._childWin ? { defaultView: this._childWin } : null;
    }
  };
}

function makeFakeChildWindow({
  origin = SW_ORIGIN,
  href = 'about:blank',
  IframeCtor,
  MutationObserverCtor,
  frameElement = null,
  throwOnDoc = false,
  initialDocIframes = [],
} = {}) {
  const winHub = makeEventHub();
  const docHub = makeEventHub();
  class FakeChildDocument {
    open() {
      return this;
    }
    write() {}
    writeln() {}
  }
  const docEl = { nodeType: 1, tagName: 'HTML', isConnected: true };
  const doc = Object.assign(new FakeChildDocument(), {
    baseURI: href,
    documentElement: docEl,
    addEventListener: docHub.addEventListener,
    removeEventListener: docHub.removeEventListener,
    querySelectorAll: (sel) => (sel === 'iframe[srcdoc]' ? initialDocIframes : []),
  });

  const childFetchCalls = [];
  const origChildFetch = async (input) => {
    childFetchCalls.push(String(input));
    return new Response('child-native');
  };

  const win = {
    closed: false,
    origin,
    location: { origin, href },
    fetch: origChildFetch,
    Document: FakeChildDocument,
    HTMLIFrameElement: IframeCtor,
    MutationObserver: MutationObserverCtor,
    frameElement,
    addEventListener: winHub.addEventListener,
    removeEventListener: winHub.removeEventListener,
  };
  if (throwOnDoc) {
    Object.defineProperty(win, 'document', {
      configurable: true,
      get() {
        throw new DOMException('Blocked a frame with origin from accessing a cross-origin frame.', 'SecurityError');
      },
    });
  } else {
    win.document = doc;
  }

  return { win, winHub, docHub, doc, docEl, origChildFetch, childFetchCalls, FakeChildDocument };
}

function makeHarness({ existingRootIframes = [], withMutationObserver = true, documentElement = true } = {}) {
  const { FakeMutationObserver, instances: moInstances } = createFakeMutationObserverClass();
  const RootIframe = makeFakeIframeClass();
  const rootHub = makeEventHub();
  const rootDocHub = makeEventHub();
  const parentFetchCalls = [];

  class FakeParentXHR {
    open() {}
  }

  const rootDocEl = documentElement ? { nodeType: 1, tagName: 'HTML', isConnected: true } : null;
  const rootDoc = {
    baseURI: `${SW_ORIGIN}/app`,
    documentElement: rootDocEl,
    addEventListener: rootDocHub.addEventListener,
    removeEventListener: rootDocHub.removeEventListener,
    querySelectorAll: (sel) => (sel === 'iframe[srcdoc]' ? existingRootIframes : []),
  };

  const rootWin = {
    origin: SW_ORIGIN,
    location: { origin: SW_ORIGIN, href: `${SW_ORIGIN}/app` },
    document: rootDoc,
    fetch: async (input) => {
      parentFetchCalls.push(String(input));
      return new Response('parent-sw-ok', { status: 200 });
    },
    XMLHttpRequest: FakeParentXHR,
    HTMLIFrameElement: RootIframe,
    MutationObserver: withMutationObserver ? FakeMutationObserver : undefined,
    addEventListener: rootHub.addEventListener,
    removeEventListener: rootHub.removeEventListener,
  };

  const counters = {
    attachCookie: 0,
    detachCookie: 0,
    restoreCookie: 0,
    stubSw: 0,
    restoreSw: 0,
  };

  const deps = {
    parentWin: rootWin,
    swHandle: null,
    cookieState: {
      getUnsyncedMutationsPayload: () => ({ b64: '', maxSeq: 0, list: [] }),
      pruneUnsyncedUpTo: () => {},
      applyDeltas: () => {},
      attachToWindow: () => {
        counters.attachCookie++;
        return {
          detach: () => {
            counters.detachCookie++;
          },
          restore: () => {
            counters.restoreCookie++;
          },
        };
      },
    },
    notifyPortalSwEvicted: () => {},
    stubServiceWorker: () => {
      counters.stubSw++;
      return () => {
        counters.restoreSw++;
      };
    },
  };

  return {
    rootWin,
    rootDoc,
    rootDocEl,
    rootHub,
    RootIframe,
    FakeMutationObserver,
    moInstances,
    parentFetchCalls,
    counters,
    deps,
  };
}

test('BB-007 unit: init scan + direct insert + nested innerHTML + same-tick srcdoc attr bridge child windows without reading .contentWindow', async () => {
  const childMod = await loadTsModule('web/src/patch/child_iframe_patch.ts');
  const domMod = await loadTsModule('web/src/patch/child_iframe_dom.ts');

  const existingChild = makeFakeChildWindow();
  const RootIframePre = makeFakeIframeClass();
  const existingIframe = new RootIframePre({
    childWin: existingChild.win,
    attrs: { srcdoc: '<script>fetch("/api/pre")</script>' },
  });

  const h = makeHarness({ existingRootIframes: [existingIframe] });
  // Ensure existingIframe is an instance of h.RootIframe
  Object.setPrototypeOf(existingIframe, h.RootIframe.prototype);

  childMod.installChildIframePatch(PATCH_CFG, h.deps);

  // 1. Root MutationObserver installed on documentElement with exact filter options & existing iframe[srcdoc] scanned!
  assert.equal(h.moInstances.length >= 1, true);
  const rootMo = h.moInstances[0];
  assert.equal(rootMo.target, h.rootDocEl);
  assert.deepEqual(rootMo.options, domMod.SRCDOC_MO_OPTIONS);
  assert.ok(existingChild.win[childMod.CHILD_BRIDGE_KEY], 'pre-existing <iframe srcdoc> must be bridged on init');
  assert.notEqual(existingChild.win.fetch, existingChild.origChildFetch);

  // 2. Newly inserted <iframe srcdoc> via childList (WITHOUT reading iframe.contentWindow beforehand!)
  const directChild = makeFakeChildWindow({ IframeCtor: makeFakeIframeClass() });
  const directIframe = new h.RootIframe({
    childWin: directChild.win,
    attrs: { srcdoc: '<script>fetch("/api/srcdoc-bb007")</script>' },
  });
  directChild.win.frameElement = directIframe;

  const beforeDirectAttach = h.counters.attachCookie;
  rootMo.deliver([{ type: 'childList', addedNodes: [directIframe] }]);
  assert.ok(
    directChild.win[childMod.CHILD_BRIDGE_KEY],
    'direct inserted <iframe srcdoc> must be patched by MutationObserver'
  );
  assert.equal(h.counters.attachCookie, beforeDirectAttach + 1);
  // Verify bridged fetch delegates to rootWin.fetch (NOT child native fetch)
  const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
  const origDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
  try {
    Object.defineProperty(globalThis, 'location', { configurable: true, value: h.rootWin.location });
    Object.defineProperty(globalThis, 'document', { configurable: true, value: h.rootWin.document });
    const resp = await directChild.win.fetch('/api/srcdoc-bb007');
    assert.equal(resp.status, 200);
    assert.equal(directChild.childFetchCalls.length, 0);
    assert.deepEqual(h.parentFetchCalls, [`${SW_ORIGIN}/api/srcdoc-bb007`]);
  } finally {
    if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
    else delete globalThis.location;
    if (origDoc) Object.defineProperty(globalThis, 'document', origDoc);
    else delete globalThis.document;
  }

  // 3. Non-srcdoc <iframe> and disconnected <iframe srcdoc> are skipped without touching contentWindow!
  let nonSrcdocCwReads = 0;
  const normalIframe = new h.RootIframe({
    childWin: makeFakeChildWindow().win,
    attrs: { src: '/normal-http' },
    onContentWindowRead: () => {
      nonSrcdocCwReads++;
    },
  });
  let disconnectedCwReads = 0;
  const disconnectedIframe = new h.RootIframe({
    childWin: makeFakeChildWindow().win,
    attrs: { srcdoc: '<p>gone</p>' },
    isConnected: false,
    onContentWindowRead: () => {
      disconnectedCwReads++;
    },
  });
  rootMo.deliver([{ type: 'childList', addedNodes: [normalIframe, disconnectedIframe] }]);
  assert.equal(nonSrcdocCwReads, 0, 'non-srcdoc iframe must not be touched by srcdoc observer');
  assert.equal(disconnectedCwReads, 0, 'disconnected srcdoc iframe must be skipped');

  // 4. Nested subtree `innerHTML` (`<div><iframe srcdoc="..."></iframe></div>`) via querySelectorAll
  const nestedChild = makeFakeChildWindow();
  const nestedIframe = new h.RootIframe({
    childWin: nestedChild.win,
    attrs: { srcdoc: '<script>fetch("/api/nested")</script>' },
  });
  const wrapperDiv = {
    nodeType: 1,
    tagName: 'DIV',
    querySelectorAll: (sel) => (sel === 'iframe[srcdoc]' ? [nestedIframe] : []),
  };
  rootMo.deliver([{ type: 'childList', addedNodes: [wrapperDiv] }]);
  assert.ok(
    nestedChild.win[childMod.CHILD_BRIDGE_KEY],
    'nested innerHTML <iframe srcdoc> must be bridged via subtree scan'
  );

  // 5. Same-tick `appendChild(f); f.srcdoc = ...` (childList before attr set, then attributes mutation)
  const sameTickChild = makeFakeChildWindow();
  const sameTickIframe = new h.RootIframe({
    childWin: sameTickChild.win,
    attrs: {},
  });
  rootMo.deliver([{ type: 'childList', addedNodes: [sameTickIframe] }]);
  assert.equal(
    sameTickChild.win[childMod.CHILD_BRIDGE_KEY],
    undefined,
    'iframe without srcdoc attr yet must not be patched on childList'
  );

  // Namespaced XML `srcdoc` attribute must be ignored
  sameTickIframe.setAttribute('srcdoc', '<script>fetch("/api/sametick")</script>');
  rootMo.deliver([
    {
      type: 'attributes',
      target: sameTickIframe,
      attributeName: 'srcdoc',
      attributeNamespace: 'http://example.com/ns',
    },
  ]);
  assert.equal(sameTickChild.win[childMod.CHILD_BRIDGE_KEY], undefined, 'non-null-ns srcdoc attr must be ignored');

  // Real HTML null-ns `srcdoc` attribute triggers bridge ONCE (even if delivered again in same batch!)
  const beforeAttrAttach = h.counters.attachCookie;
  rootMo.deliver([
    { type: 'attributes', target: sameTickIframe, attributeName: 'srcdoc', attributeNamespace: null },
    { type: 'attributes', target: sameTickIframe, attributeName: 'srcdoc', attributeNamespace: null },
  ]);
  assert.ok(
    sameTickChild.win[childMod.CHILD_BRIDGE_KEY],
    'same-tick f.srcdoc assignment must bridge child window'
  );
  assert.equal(h.counters.attachCookie, beforeAttrAttach + 1, 'duplicate srcdoc mutation must not double-patch');

  h.rootHub.emit('pagehide', { persisted: false });
});

test('BB-007 unit: cross-origin, sandbox-opaque, HTTP-href, and SVG-fake srcdoc iframes are Fail-Closed skipped', async () => {
  const childMod = await loadTsModule('web/src/patch/child_iframe_patch.ts');
  const h = makeHarness();
  childMod.installChildIframePatch(PATCH_CFG, h.deps);
  const rootMo = h.moInstances[0];

  let sandboxReadCount = 0;
  const sandboxNoSameOrigin = new h.RootIframe({
    childWin: makeFakeChildWindow({ origin: 'null', href: 'about:srcdoc' }).win,
    attrs: { sandbox: 'allow-scripts', srcdoc: '<script>1</script>' },
    onContentWindowRead: () => {
      sandboxReadCount++;
    },
  });
  const sandboxEmpty = new h.RootIframe({
    childWin: makeFakeChildWindow({ origin: 'null', href: 'about:srcdoc' }).win,
    attrs: { sandbox: '', srcdoc: '<script>1</script>' },
    onContentWindowRead: () => {
      sandboxReadCount++;
    },
  });

  // Positive control: sandbox WITH `allow-same-origin` (mixed case + tab whitespace) MUST be patched!
  const sandboxAllowedChild = makeFakeChildWindow({ origin: SW_ORIGIN, href: 'about:blank' });
  const sandboxAllowed = new h.RootIframe({
    childWin: sandboxAllowedChild.win,
    attrs: { sandbox: 'allow-scripts\tALLOW-SAME-ORIGIN', srcdoc: '<script>1</script>' },
  });

  // Opaque childWin without sandbox attr on mock element -> rejected by isPatchableSameOriginChildWindow!
  const opaqueChild = makeFakeChildWindow({ origin: 'null', href: 'about:srcdoc' });
  const opaqueIframe = new h.RootIframe({
    childWin: opaqueChild.win,
    attrs: { srcdoc: '<script>1</script>' },
  });

  // Cross-origin childWin whose `.document` throws SecurityError -> rejected cleanly with zero throw!
  const crossOriginChild = makeFakeChildWindow({
    origin: 'https://evil.example',
    href: 'about:srcdoc',
    throwOnDoc: true,
  });
  const crossOriginIframe = new h.RootIframe({
    childWin: crossOriginChild.win,
    attrs: { srcdoc: '<script>1</script>' },
  });

  // Same-origin window whose `void childWin.document` throws SecurityError -> Fail-Closed skip!
  const throwingDocChild = makeFakeChildWindow({
    origin: SW_ORIGIN,
    href: 'about:srcdoc',
    throwOnDoc: true,
  });
  const throwingDocIframe = new h.RootIframe({
    childWin: throwingDocChild.win,
    attrs: { srcdoc: '<script>1</script>' },
  });

  // Real same-origin HTTP document -> rejected by isPatchableChildHref!
  const httpChild = makeFakeChildWindow({
    origin: SW_ORIGIN,
    href: `${SW_ORIGIN}/real-page`,
  });
  const httpIframe = new h.RootIframe({
    childWin: httpChild.win,
    attrs: { srcdoc: '<script>1</script>' },
  });

  // Fake SVG `<iframe srcdoc>` (NOT instanceof HTMLIFrameElement) -> skipped without touching contentWindow!
  let svgCwReads = 0;
  const svgFakeIframe = {
    nodeType: 1,
    tagName: 'iframe',
    namespaceURI: 'http://www.w3.org/2000/svg',
    isConnected: true,
    hasAttribute: (k) => k === 'srcdoc',
    get contentWindow() {
      svgCwReads++;
      return makeFakeChildWindow().win;
    },
  };

  assert.doesNotThrow(() => {
    rootMo.deliver([
      {
        type: 'childList',
        addedNodes: [
          sandboxNoSameOrigin,
          sandboxEmpty,
          sandboxAllowed,
          opaqueIframe,
          crossOriginIframe,
          throwingDocIframe,
          httpIframe,
          svgFakeIframe,
        ],
      },
    ]);
  });

  assert.equal(sandboxReadCount, 0, 'opaque sandbox attr must skip BEFORE reading contentWindow');
  assert.equal(svgCwReads, 0, 'SVG fake iframe must skip BEFORE reading contentWindow');
  assert.ok(
    sandboxAllowedChild.win[childMod.CHILD_BRIDGE_KEY],
    'sandbox="allow-scripts ALLOW-SAME-ORIGIN" MUST be bridged'
  );
  assert.equal(opaqueChild.win[childMod.CHILD_BRIDGE_KEY], undefined, 'opaque origin child must NOT be patched');
  assert.equal(
    crossOriginChild.win[childMod.CHILD_BRIDGE_KEY],
    undefined,
    'cross-origin child must NOT be patched'
  );
  assert.equal(
    throwingDocChild.win[childMod.CHILD_BRIDGE_KEY],
    undefined,
    'child throwing SecurityError on document access must NOT be patched'
  );
  assert.equal(httpChild.win[childMod.CHILD_BRIDGE_KEY], undefined, 'HTTP document child must NOT be patched');

  h.rootHub.emit('pagehide', { persisted: false });
});

test('BB-007 unit: recursive child MutationObserver, doc.open/write reattach, about:blank->srcdoc survival, and pagehide disconnect', async () => {
  const childMod = await loadTsModule('web/src/patch/child_iframe_patch.ts');
  const h = makeHarness();
  childMod.installChildIframePatch(PATCH_CFG, h.deps);
  const rootMo = h.moInstances[0];

  const ChildIframeCtor = makeFakeIframeClass();
  const child = makeFakeChildWindow({
    IframeCtor: ChildIframeCtor,
    MutationObserverCtor: h.FakeMutationObserver,
  });
  const childIframe = new h.RootIframe({
    childWin: child.win,
    attrs: { srcdoc: '<iframe srcdoc="..."></iframe>' },
  });
  child.win.frameElement = childIframe;

  // Insert child -> installs child's own recursive MutationObserver!
  rootMo.deliver([{ type: 'childList', addedNodes: [childIframe] }]);
  assert.ok(child.win[childMod.CHILD_BRIDGE_KEY]);
  assert.equal(h.moInstances.length, 2, 'patched child window must install its own MutationObserver');
  const childMo1 = h.moInstances[1];
  assert.equal(childMo1.target, child.docEl);
  assert.equal(childMo1.disconnected, false);

  // Grandchild <iframe srcdoc> inserted into child is bridged via child's MutationObserver!
  const grandChild = makeFakeChildWindow();
  const grandChildIframe = new ChildIframeCtor({
    childWin: grandChild.win,
    attrs: { srcdoc: '<script>fetch("/api/grandchild")</script>' },
  });
  childMo1.deliver([{ type: 'childList', addedNodes: [grandChildIframe] }]);
  assert.ok(
    grandChild.win[childMod.CHILD_BRIDGE_KEY],
    'grandchild <iframe srcdoc> inside patched child must be bridged'
  );

  // Document.open() detaches old documentElement -> old observer flushed & disconnected, new observer attached to doc!
  const queuedChild = makeFakeChildWindow();
  const queuedIframe = new ChildIframeCtor({
    childWin: queuedChild.win,
    attrs: { srcdoc: '<p>queued</p>' },
  });
  childMo1.queue([{ type: 'childList', addedNodes: [queuedIframe] }]);
  child.docEl.isConnected = false;
  child.doc.documentElement = null;
  child.doc.open();
  assert.equal(childMo1.disconnected, true, 'detached documentElement observer must disconnect on doc.open()');
  assert.ok(queuedChild.win[childMod.CHILD_BRIDGE_KEY], 'pending MutationRecords must flush before disconnect');
  const childMoAfterOpen = h.moInstances[h.moInstances.length - 1];
  assert.equal(childMoAfterOpen.target, child.doc, 'after doc.open(), observer must fall back to doc');
  assert.equal(childMoAfterOpen.disconnected, false);

  // Simulate initial `about:blank -> about:srcdoc` transition on `child`:
  // childPagehideHandler preserves bridge AND reattach moves observer to the fresh `about:srcdoc` Document!
  child.winHub.emit('pagehide', { persisted: false });
  assert.equal(child.win[childMod.CHILD_BRIDGE_KEY].isCleanedUp(), false);
  const srcdocDocEl = { nodeType: 1, tagName: 'HTML', isConnected: true };
  const srcdocDoc = Object.assign(new child.FakeChildDocument(), {
    baseURI: 'about:srcdoc',
    documentElement: srcdocDocEl,
    addEventListener: child.docHub.addEventListener,
    removeEventListener: child.docHub.removeEventListener,
    querySelectorAll: () => [],
  });
  child.win.location.href = 'about:srcdoc';
  child.win.document = srcdocDoc;

  await flushMicrotasks();
  await flushEventLoop();

  assert.equal(child.win[childMod.CHILD_BRIDGE_KEY].isCleanedUp(), false, 'bridge must survive initial blank->srcdoc');
  assert.equal(childMoAfterOpen.disconnected, true, 'old document observer must disconnect when srcdoc doc replaces it');
  const childMoOnSrcdoc = h.moInstances[h.moInstances.length - 1];
  assert.equal(childMoOnSrcdoc.target, srcdocDocEl, 'observer must reattach to new about:srcdoc documentElement');
  assert.equal(childMoOnSrcdoc.disconnected, false);

  // Subsequent real `pagehide` on `child` tears down bridge & disconnects child observer!
  child.winHub.emit('pagehide', { persisted: false });
  assert.equal(child.win[childMod.CHILD_BRIDGE_KEY], undefined);
  assert.equal(childMoOnSrcdoc.disconnected, true, 'child pagehide MUST disconnect child MutationObserver');
  assert.equal(rootMo.disconnected, false, 'child pagehide must NOT disconnect root MutationObserver');

  // Install one more live child, then fire rootWin `pagehide` -> disconnects BOTH root and remaining child observers!
  const child2 = makeFakeChildWindow({
    IframeCtor: makeFakeIframeClass(),
    MutationObserverCtor: h.FakeMutationObserver,
  });
  const child2Iframe = new h.RootIframe({
    childWin: child2.win,
    attrs: { srcdoc: '<p>2</p>' },
  });
  rootMo.deliver([{ type: 'childList', addedNodes: [child2Iframe] }]);
  const child2Mo = h.moInstances[h.moInstances.length - 1];
  assert.equal(child2Mo.disconnected, false);

  h.rootHub.emit('pagehide', { persisted: false });
  assert.equal(rootMo.disconnected, true, 'rootWin pagehide MUST disconnect root MutationObserver');
  assert.equal(child2Mo.disconnected, true, 'rootWin pagehide MUST disconnect all active child MutationObservers');
});

test('BB-007 unit: graceful fallback when MutationObserver is absent or documentElement is null', async () => {
  const childMod = await loadTsModule('web/src/patch/child_iframe_patch.ts');

  // 1. Minimal mock with NO MutationObserver: must not throw, still scans existing iframe[srcdoc]!
  const preChild = makeFakeChildWindow();
  const hNoMo = makeHarness({ withMutationObserver: false });
  const preIframe = new hNoMo.RootIframe({
    childWin: preChild.win,
    attrs: { srcdoc: '<p>no-mo</p>' },
  });
  hNoMo.rootDoc.querySelectorAll = (sel) => (sel === 'iframe[srcdoc]' ? [preIframe] : []);
  assert.doesNotThrow(() => {
    childMod.installChildIframePatch(PATCH_CFG, hNoMo.deps);
  });
  assert.ok(
    preChild.win[childMod.CHILD_BRIDGE_KEY],
    'init scan must still patch existing iframe[srcdoc] when MutationObserver is absent'
  );
  hNoMo.rootHub.emit('pagehide', { persisted: false });

  // 2. documentElement === null -> observes `document` directly!
  const hNullDocEl = makeHarness({ withMutationObserver: true, documentElement: false });
  childMod.installChildIframePatch(PATCH_CFG, hNullDocEl.deps);
  assert.equal(hNullDocEl.moInstances.length, 1);
  assert.equal(hNullDocEl.moInstances[0].target, hNullDocEl.rootDoc);
  hNullDocEl.rootHub.emit('pagehide', { persisted: false });
  assert.equal(hNullDocEl.moInstances[0].disconnected, true);
});
