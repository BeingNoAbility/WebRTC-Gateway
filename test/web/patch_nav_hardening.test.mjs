import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop, flushMicrotasks, waitForCondition } from './_helpers.mjs';

test('v5.1 Cold-Review Remediation Regressions: [P1-1] Shadow/DSD DOM, [P1-2] Modifier Form Submit, [P1-3] Cross-Realm & Fail-Closed Frame Check, [P2-1] window.open Coercion, [P2-2] Detached dispatchEvent, [P2-3] Named-Frame Hash/Base/TOCTOU, [P2-4] escape_parent pendingTempAttrs Clear & [P2-6] Unified Anchor Branches', async () => {
  const navMod = await loadTsModule('web/src/patch/nav_patch.ts');
  const objMod = await loadTsModule('web/src/patch/object_embed_patch.ts');

  const swOrigin = 'https://sbx-cr51.sandbox.example.net';
  const portalOrigin = 'https://portal.example.com';
  const backendOrigin = 'http://192.0.2.77:8080';

  const savedLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
  const savedDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
  const savedWin = Object.getOwnPropertyDescriptor(globalThis, 'window');
  const savedElem = globalThis.Element;
  const savedNode = globalThis.Node;
  const savedShadow = globalThis.ShadowRoot;
  const savedMouseEvent = globalThis.MouseEvent;
  const savedAnchor = globalThis.HTMLAnchorElement;
  const savedArea = globalThis.HTMLAreaElement;
  const savedSvgA = globalThis.SVGAElement;
  const savedForm = globalThis.HTMLFormElement;
  const savedIfr = globalThis.HTMLIFrameElement;
  const savedHist = globalThis.history;
  const savedFD = globalThis.FormData;
  const savedMO = globalThis.MutationObserver;
  const savedObjEl = globalThis.HTMLObjectElement;
  const savedEmbEl = globalThis.HTMLEmbedElement;

  const createHarness = ({ portalOriginVal = portalOrigin, withSw = true, baseURI = `${swOrigin}/dir/page` } = {}) => {
    const openedCalls = [];
    const swMsgs = [];
    const pendingSwAcks = [];
    let deferSwAck = false;
    const winListeners = new Map();
    const docListeners = new Map();
    const nativeFormSubmits = [];
    const nativeFormRequestSubmits = [];
    const nativeAnchorClicks = [];
    const nativeAnchorDispatches = [];
    const existingIframes = new Map([['existingPane', { name: 'existingPane' }]]);
    let currentBaseURI = baseURI;

    class FakeMouseEvent {
      constructor(type, init = {}) {
        this.type = type;
        this.button = init.button ?? 0;
        this.ctrlKey = Boolean(init.ctrlKey);
        this.metaKey = Boolean(init.metaKey);
        this.shiftKey = Boolean(init.shiftKey);
        this.altKey = Boolean(init.altKey);
        this.bubbles = Boolean(init.bubbles);
        this.cancelable = Boolean(init.cancelable);
        this.defaultPrevented = Boolean(init.defaultPrevented);
        this.target = init.target ?? null;
        this._path = init.composedPath ?? null;
      }
      preventDefault() {
        if (this.cancelable) this.defaultPrevented = true;
      }
      composedPath() {
        return this._path ? [...this._path] : this.target ? [this.target] : [];
      }
    }

    class FakeNode {
      constructor(nodeName) {
        this._nodeName = nodeName;
        this.parentNode = null;
        this.isConnected = true;
      }
      get nodeName() {
        return this._nodeName;
      }
      getRootNode() {
        let cur = this;
        while (cur.parentNode) cur = cur.parentNode;
        return cur;
      }
    }

    class FakeShadowRoot extends FakeNode {
      constructor(host, mode = 'open') {
        super('#document-fragment');
        this.nodeType = 11;
        this.host = host;
        this.mode = mode;
        this.listeners = new Map();
      }
      addEventListener(type, fn, capture) {
        const key = `${type}:${Boolean(capture)}`;
        const arr = this.listeners.get(key) || [];
        arr.push(fn);
        this.listeners.set(key, arr);
      }
      removeEventListener(type, fn, capture) {
        const key = `${type}:${Boolean(capture)}`;
        const arr = this.listeners.get(key);
        if (!arr) return;
        const idx = arr.indexOf(fn);
        if (idx >= 0) arr.splice(idx, 1);
      }
      dispatchToListeners(type, ev) {
        for (const fn of [...(this.listeners.get(`${type}:false`) || [])]) fn(ev);
      }
      querySelectorAll() {
        return [];
      }
    }

    class FakeElement extends FakeNode {
      constructor(tag, ns = 'http://www.w3.org/1999/xhtml') {
        super(tag.toUpperCase());
        this.tagName = tag.toUpperCase();
        this._ns = ns;
        this._attrs = new Map();
      }
      get namespaceURI() {
        return this._ns;
      }
      getAttribute(k) {
        const low = k.toLowerCase();
        return this._attrs.has(low) ? this._attrs.get(low) : null;
      }
      setAttribute(k, v) {
        this._attrs.set(k.toLowerCase(), String(v));
      }
      removeAttribute(k) {
        this._attrs.delete(k.toLowerCase());
      }
      hasAttribute(k) {
        return this._attrs.has(k.toLowerCase());
      }
      attachShadow(init) {
        const sr = new FakeShadowRoot(this, init?.mode || 'open');
        if (sr.mode === 'open') this.shadowRoot = sr;
        return sr;
      }
    }

    class FakeAnchor extends FakeElement {
      constructor(attrs, connected = false, tag = 'a', ns = 'http://www.w3.org/1999/xhtml') {
        super(tag, ns);
        this.isConnected = connected;
        this._listeners = new Map();
        for (const [k, v] of Object.entries(attrs)) this._attrs.set(k.toLowerCase(), String(v));
      }
      addEventListener(type, fn, capture) {
        const key = `${type}:${Boolean(capture)}`;
        const arr = this._listeners.get(key) || [];
        arr.push(fn);
        this._listeners.set(key, arr);
      }
      removeEventListener(type, fn, capture) {
        const key = `${type}:${Boolean(capture)}`;
        const arr = this._listeners.get(key);
        if (!arr) return;
        const idx = arr.indexOf(fn);
        if (idx >= 0) arr.splice(idx, 1);
      }
      click() {
        nativeAnchorClicks.push({
          href: FakeElement.prototype.getAttribute.call(this, 'href'),
          target: FakeElement.prototype.getAttribute.call(this, 'target'),
        });
      }
      dispatchEvent(ev) {
        for (const fn of [...(this._listeners.get(`${ev.type}:false`) || [])]) fn(ev);
        nativeAnchorDispatches.push({
          type: ev.type,
          href: FakeElement.prototype.getAttribute.call(this, 'href'),
          target: FakeElement.prototype.getAttribute.call(this, 'target'),
          defaultPrevented: ev.defaultPrevented,
        });
        return !ev.defaultPrevented;
      }
    }
    class FakeArea extends FakeAnchor {
      constructor(attrs, connected = true) {
        super(attrs, connected, 'area');
      }
    }
    class FakeSvgA extends FakeAnchor {
      constructor(attrs, connected = false) {
        super(attrs, connected, 'a', 'http://www.w3.org/2000/svg');
      }
    }

    class FakeForm extends FakeElement {
      constructor(attrs, entries = [], opts = {}) {
        super('form');
        for (const [k, v] of Object.entries(attrs)) this._attrs.set(k.toLowerCase(), String(v));
        this._entries = entries;
        this._valid = opts.valid ?? true;
        this._throwRequestSubmit = Boolean(opts.throwRequestSubmit);
      }
      reportValidity() {
        return this._valid;
      }
      submit() {
        nativeFormSubmits.push({
          action: FakeElement.prototype.getAttribute.call(this, 'action'),
          target: FakeElement.prototype.getAttribute.call(this, 'target'),
          rel: FakeElement.prototype.getAttribute.call(this, 'rel'),
        });
      }
      requestSubmit(submitter) {
        if (this._throwRequestSubmit) throw new TypeError('invalid submitter');
        nativeFormRequestSubmits.push({
          submitter: submitter ?? null,
          action: FakeElement.prototype.getAttribute.call(this, 'action'),
          target: FakeElement.prototype.getAttribute.call(this, 'target'),
        });
        const root = this.getRootNode();
        const ev = { defaultPrevented: false, target: this, submitter: submitter ?? null, preventDefault() { this.defaultPrevented = true; } };
        if (root instanceof FakeShadowRoot) {
          root.dispatchToListeners('submit', ev);
        } else {
          winListeners.get('submit:false')?.(ev);
        }
      }
    }

    class FakeControl extends FakeElement {
      constructor(tag, attrs = {}, form = null, value = '') {
        super(tag);
        this.form = form;
        this.value = value;
        for (const [k, v] of Object.entries(attrs)) this._attrs.set(k.toLowerCase(), String(v));
      }
    }

    class HarnessFormData {
      constructor(form, submitter) {
        this._entries = [...(form._entries || [])];
        if (submitter) {
          const n = FakeElement.prototype.getAttribute.call(submitter, 'name');
          if (n) this._entries.push([n, submitter.value || FakeElement.prototype.getAttribute.call(submitter, 'value') || '']);
        }
      }
      append(k, v) {
        this._entries.push([k, v]);
      }
      entries() {
        return this._entries[Symbol.iterator]();
      }
    }

    globalThis.Node = FakeNode;
    globalThis.Element = FakeElement;
    globalThis.ShadowRoot = FakeShadowRoot;
    globalThis.MouseEvent = FakeMouseEvent;
    globalThis.HTMLAnchorElement = FakeAnchor;
    globalThis.HTMLAreaElement = FakeArea;
    globalThis.SVGAElement = FakeSvgA;
    globalThis.HTMLFormElement = FakeForm;
    delete globalThis.HTMLIFrameElement;
    globalThis.FormData = HarnessFormData;

    const fakeTop = { postMessage() {} };
    const locObj = {
      origin: swOrigin,
      href: `${swOrigin}/dir/page`,
      pathname: '/dir/page',
      search: '',
      hash: '',
      assign() {},
    };
    const fakeDoc = {
      get baseURI() {
        return currentBaseURI;
      },
      title: '',
      readyState: 'complete',
      documentElement: { nodeType: 1 },
      addEventListener(type, fn, capture) {
        docListeners.set(`${type}:${Boolean(capture)}`, fn);
      },
      removeEventListener() {},
      querySelector: () => null,
      querySelectorAll(sel) {
        if (sel.includes('iframe')) {
          return Array.from(existingIframes.entries()).map(([attrName, cw]) => {
            const el = new FakeElement('iframe');
            el.setAttribute('name', attrName);
            el.contentWindow = cw;
            return el;
          });
        }
        return [];
      },
    };
    const fakeWin = {
      name: '',
      parent: fakeTop,
      top: fakeTop,
      location: locObj,
      document: fakeDoc,
      frames: [],
      open(url, tgt, feat) {
        openedCalls.push({ url, tgt, feat });
        return null;
      },
      addEventListener(type, fn, capture) {
        winListeners.set(`${type}:${Boolean(capture)}`, fn);
      },
      removeEventListener() {},
    };

    Object.defineProperty(globalThis, 'location', { configurable: true, value: locObj });
    Object.defineProperty(globalThis, 'document', { configurable: true, value: fakeDoc });
    Object.defineProperty(globalThis, 'window', { configurable: true, value: fakeWin });
    globalThis.history = { pushState() {}, replaceState() {} };

    const swHandle = withSw
      ? {
          getController: () => ({
            postMessage(msg, ports) {
              swMsgs.push(msg);
              if (ports?.[0]) {
                if (deferSwAck) {
                  pendingSwAcks.push(() => ports[0].postMessage({ ok: true }));
                } else {
                  ports[0].postMessage({ ok: true });
                }
              }
            },
          }),
          getReady: async () => ({ active: null }),
          addMessageListener() {},
        }
      : null;

    navMod.installNavigationPatch(
      { nodeId: 'cr51', portalOrigin: portalOriginVal, backendOrigin, initCookies: [] },
      swHandle
    );

    return {
      FakeMouseEvent,
      FakeShadowRoot,
      FakeElement,
      FakeAnchor,
      FakeArea,
      FakeSvgA,
      FakeForm,
      FakeControl,
      fakeWin,
      fakeDoc,
      openedCalls,
      swMsgs,
      nativeFormSubmits,
      nativeFormRequestSubmits,
      nativeAnchorClicks,
      nativeAnchorDispatches,
      existingIframes,
      setBaseURI: (u) => { currentBaseURI = u; },
      setDeferSwAck: (v) => { deferSwAck = v; },
      flushSwAcks: () => {
        while (pendingSwAcks.length > 0) pendingSwAcks.shift()();
      },
      submitHandler: winListeners.get('submit:false'),
      clickHandler: docListeners.get('click:false'),
      auxclickHandler: docListeners.get('auxclick:false'),
      keydownHandler: docListeners.get('keydown:false'),
    };
  };

  try {
    const h = createHarness();

    // --- [P1-1] Shadow DOM (attachShadow open/closed, Declarative Shadow DOM click/keydown/requestSubmit, no double-handle, chaining with object_embed_patch) ---
    {
      const closedHost = new h.FakeElement('div');
      const closedSr = closedHost.attachShadow({ mode: 'closed' });

      // Closed Shadow DOM <form method="POST" target="_blank" rel="noopener noreferrer">
      const closedForm = new h.FakeForm({ method: 'POST', action: '/shadow-dl', target: '_blank', rel: 'noopener noreferrer' });
      closedForm.parentNode = closedSr;
      closedSr.dispatchToListeners('submit', { defaultPrevented: false, target: closedForm, submitter: null, preventDefault() {} });
      assert.equal(closedForm.getAttribute('target'), '_self', '[P1-1] closed Shadow DOM POST form must neutralize target=_blank');
      assert.equal(closedForm.getAttribute('rel'), 'noopener');
      assert.deepEqual(h.swMsgs.pop(), { type: 'SW_EXPECT_CHILD_NAV', target: '/shadow-dl', method: 'POST', sameFrame: true });
      await waitForCondition(() => closedForm.getAttribute('target') === '_blank' && closedForm.getAttribute('rel') === 'noopener noreferrer', 1000, 'closed shadow form restored');

      // Closed Shadow DOM <a> click & auxclick
      const closedLink = new h.FakeAnchor({ href: '/closed-link', target: '_blank' }, true);
      const closedClickEv = new h.FakeMouseEvent('click', {
        bubbles: true,
        cancelable: true,
        target: closedLink,
        composedPath: [closedLink, closedSr, closedHost, h.fakeDoc],
      });
      closedSr.dispatchToListeners('click', closedClickEv);
      assert.equal(closedClickEv.defaultPrevented, true, '[P1-1] closed Shadow DOM <a> click must preventDefault');
      assert.equal(h.openedCalls.pop().url, `${portalOrigin}/#cr51?path=%2Fclosed-link`);

      const closedAuxEv = new h.FakeMouseEvent('auxclick', {
        button: 1,
        bubbles: true,
        cancelable: true,
        target: closedLink,
        composedPath: [closedLink, closedSr, closedHost, h.fakeDoc],
      });
      closedSr.dispatchToListeners('auxclick', closedAuxEv);
      assert.equal(closedAuxEv.defaultPrevented, true, '[P1-1] closed Shadow DOM <a> auxclick must preventDefault');
      assert.equal(h.openedCalls.pop().url, `${portalOrigin}/#cr51?path=%2Fclosed-link`);

      // Open Shadow DOM <a> click bubbling to BOTH openSr AND document -> handled EXACTLY ONCE,
      // AND openSr does NOT preempt host/light-DOM SPA `preventDefault()` listeners!
      const openHost = new h.FakeElement('div');
      const openSr = openHost.attachShadow({ mode: 'open' });
      const openLink = new h.FakeAnchor({ href: '/open-once', target: '_blank' }, true);
      const openEv = new h.FakeMouseEvent('click', {
        bubbles: true,
        cancelable: true,
        target: openLink,
        composedPath: [openLink, openSr, openHost, h.fakeDoc],
      });
      openSr.dispatchToListeners('click', openEv);
      assert.equal(h.openedCalls.length, 0, '[P1-1] open ShadowRoot must NOT preempt host/light-DOM SPA click listeners');
      h.clickHandler(openEv);
      assert.equal(h.openedCalls.length, 1, '[P1-1] open Shadow DOM click bubbling to document must handle once');
      assert.equal(h.openedCalls.pop().url, `${portalOrigin}/#cr51?path=%2Fopen-once`);

      // Host SPA listener calling preventDefault() between openSr and document blocks popup cleanly:
      const spaEv = new h.FakeMouseEvent('click', {
        bubbles: true,
        cancelable: true,
        target: openLink,
        composedPath: [openLink, openSr, openHost, h.fakeDoc],
      });
      openSr.dispatchToListeners('click', spaEv);
      spaEv.preventDefault(); // host / #root SPA router prevents default!
      h.clickHandler(spaEv);
      assert.equal(h.openedCalls.length, 0, '[P1-1] SPA preventDefault on open Shadow DOM host must prevent Portal popup');

      // Component-delegated `sr.addEventListener('submit'|'click', e => e.preventDefault())` runs
      // BEFORE nav_patch after microtask tail-reordering!
      {
        const compHost = new h.FakeElement('my-form');
        const compSr = compHost.attachShadow({ mode: 'closed' });
        const compForm = new h.FakeForm({ method: 'GET', action: '/comp-spa', target: '_blank' });
        compForm.parentNode = compSr;
        const compLink = new h.FakeAnchor({ href: '/comp-link', target: '_blank' }, true);
        compSr.addEventListener('submit', (e) => e.preventDefault(), false);
        compSr.addEventListener('click', (e) => e.preventDefault(), false);
        await Promise.resolve();
        const compSubEv = { defaultPrevented: false, target: compForm, submitter: null, preventDefault() { this.defaultPrevented = true; } };
        compSr.dispatchToListeners('submit', compSubEv);
        assert.equal(compSubEv.defaultPrevented, true);
        assert.equal(h.openedCalls.length, 0, '[P1-1] component sr.addEventListener(submit) preventDefault must block popup');
        const compClickEv = new h.FakeMouseEvent('click', { bubbles: true, cancelable: true, target: compLink, composedPath: [compLink, compSr, compHost, h.fakeDoc] });
        compSr.dispatchToListeners('click', compClickEv);
        assert.equal(compClickEv.defaultPrevented, true);
        assert.equal(h.openedCalls.length, 0, '[P1-1] component closedSr.addEventListener(click) preventDefault must block popup');
      }

      // Open Declarative Shadow DOM nested INSIDE a closed ShadowRoot:
      // both click & keydown on outer closedSr must lazily bind submit on inner DSD before native submit!
      {
        const outerClosedHost = new h.FakeElement('div');
        const outerClosedSr = outerClosedHost.attachShadow({ mode: 'closed' });
        const innerDsdHost = new h.FakeElement('div');
        const innerDsdSr = new h.FakeShadowRoot(innerDsdHost, 'open');
        const innerForm = new h.FakeForm({ method: 'POST', action: '/nested-dsd-click', target: '_blank' });
        innerForm.parentNode = innerDsdSr;
        const innerBtn = new h.FakeControl('button', { type: 'submit' }, innerForm);
        // At closedSr, composedPath includes innerDsdSr (whereas at document it is truncated at outerClosedHost!)
        outerClosedSr.dispatchToListeners(
          'click',
          new h.FakeMouseEvent('click', {
            bubbles: true,
            cancelable: true,
            target: innerBtn,
            composedPath: [innerBtn, innerForm, innerDsdSr, innerDsdHost, outerClosedSr, outerClosedHost, h.fakeDoc],
          })
        );
        innerDsdSr.dispatchToListeners('submit', { defaultPrevented: false, target: innerForm, submitter: innerBtn, preventDefault() {} });
        assert.equal(innerForm.getAttribute('target'), '_self', '[P1-1] nested open DSD inside closed SR must be bound via closedSr click');
        assert.deepEqual(h.swMsgs.pop(), { type: 'SW_EXPECT_CHILD_NAV', target: '/nested-dsd-click', method: 'POST', sameFrame: true });

        // Also via closedSr keydown (Enter in <input>):
        const innerDsdHost2 = new h.FakeElement('div');
        const innerDsdSr2 = new h.FakeShadowRoot(innerDsdHost2, 'open');
        const innerForm2 = new h.FakeForm({ method: 'POST', action: '/nested-dsd-key', target: '_blank' });
        innerForm2.parentNode = innerDsdSr2;
        const innerInput2 = new h.FakeControl('input', { type: 'text' }, innerForm2);
        outerClosedSr.dispatchToListeners('keydown', {
          defaultPrevented: false,
          key: 'Enter',
          shiftKey: false,
          ctrlKey: false,
          metaKey: false,
          target: innerInput2,
          composedPath: () => [innerInput2, innerForm2, innerDsdSr2, innerDsdHost2, outerClosedSr, outerClosedHost, h.fakeDoc],
        });
        innerDsdSr2.dispatchToListeners('submit', { defaultPrevented: false, target: innerForm2, submitter: null, preventDefault() {} });
        assert.equal(innerForm2.getAttribute('target'), '_self', '[P1-1] nested open DSD inside closed SR must be bound via closedSr keydown');
        assert.deepEqual(h.swMsgs.pop(), { type: 'SW_EXPECT_CHILD_NAV', target: '/nested-dsd-key', method: 'POST', sameFrame: true });
      }

      // Shadow icon (no inner <a>) wrapped inside outer <a href="/outer" target="_blank">:
      // inner ShadowRoot listener MUST NOT mark event handled or preempt outer SPA listener!
      const iconHost = new h.FakeElement('my-icon');
      const iconSr = iconHost.attachShadow({ mode: 'closed' });
      const innerSvg = new h.FakeElement('svg', 'http://www.w3.org/2000/svg');
      const outerLink = new h.FakeAnchor({ href: '/outer-wrapped', target: '_blank' }, true);
      const wrapEv = new h.FakeMouseEvent('click', {
        bubbles: true,
        cancelable: true,
        target: innerSvg,
        composedPath: [innerSvg, iconSr, iconHost, outerLink, h.fakeDoc],
      });
      iconSr.dispatchToListeners('click', wrapEv);
      assert.equal(h.openedCalls.length, 0, '[P1-1] inner ShadowRoot must NOT preempt outer light-DOM <a>');
      h.clickHandler(wrapEv);
      assert.equal(h.openedCalls.length, 1, '[P1-1] outer <a> must still be handled when bubbling to document');
      assert.equal(h.openedCalls.pop().url, `${portalOrigin}/#cr51?path=%2Fouter-wrapped`);

      // Parser-created open Declarative Shadow DOM (NOT created via attachShadow):
      // (a) Lazy bind on root `click`
      const dsdHost1 = new h.FakeElement('div');
      const dsdSr1 = new h.FakeShadowRoot(dsdHost1, 'open');
      const dsdForm1 = new h.FakeForm({ method: 'POST', action: '/dsd-click', target: '_blank' });
      dsdForm1.parentNode = dsdSr1;
      const dsdBtn1 = new h.FakeControl('button', { type: 'submit' }, dsdForm1);
      h.clickHandler(new h.FakeMouseEvent('click', { bubbles: true, cancelable: true, target: dsdBtn1, composedPath: [dsdBtn1, dsdForm1, dsdSr1, dsdHost1, h.fakeDoc] }));
      dsdSr1.dispatchToListeners('submit', { defaultPrevented: false, target: dsdForm1, submitter: dsdBtn1, preventDefault() {} });
      assert.equal(dsdForm1.getAttribute('target'), '_self', '[P1-1] DSD form lazily bound on click must be intercepted');
      assert.deepEqual(h.swMsgs.pop(), { type: 'SW_EXPECT_CHILD_NAV', target: '/dsd-click', method: 'POST', sameFrame: true });

      // (b) Lazy bind on root `keydown` (Enter inside <input>)
      const dsdHost2 = new h.FakeElement('div');
      const dsdSr2 = new h.FakeShadowRoot(dsdHost2, 'open');
      const dsdForm2 = new h.FakeForm({ method: 'POST', action: '/dsd-key', target: '_blank' });
      dsdForm2.parentNode = dsdSr2;
      const dsdInput2 = new h.FakeControl('input', { type: 'text' }, dsdForm2);
      h.keydownHandler({ defaultPrevented: false, key: 'Enter', shiftKey: false, ctrlKey: false, metaKey: false, composedPath: () => [dsdInput2, dsdForm2, dsdSr2, dsdHost2, h.fakeDoc] });
      dsdSr2.dispatchToListeners('submit', { defaultPrevented: false, target: dsdForm2, submitter: null, preventDefault() {} });
      assert.equal(dsdForm2.getAttribute('target'), '_self', '[P1-1] DSD form lazily bound on keydown must be intercepted');
      assert.deepEqual(h.swMsgs.pop(), { type: 'SW_EXPECT_CHILD_NAV', target: '/dsd-key', method: 'POST', sameFrame: true });

      // (c) Lazy bind on programmatic `form.requestSubmit()`
      const dsdHost3 = new h.FakeElement('div');
      const dsdSr3 = new h.FakeShadowRoot(dsdHost3, 'open');
      const dsdForm3 = new h.FakeForm({ method: 'POST', action: '/dsd-reqsub', target: '_blank' });
      dsdForm3.parentNode = dsdSr3;
      dsdForm3.requestSubmit();
      assert.equal(dsdForm3.getAttribute('target'), '_self', '[P1-1] DSD form lazily bound on requestSubmit must be intercepted');
      assert.deepEqual(h.swMsgs.pop(), { type: 'SW_EXPECT_CHILD_NAV', target: '/dsd-reqsub', method: 'POST', sameFrame: true });

      // (d) Chaining cleanly with object_embed_patch.ts (+ surviving cleanupAll())
      const observedShadowRoots = [];
      globalThis.MutationObserver = class MockMO {
        observe(r) { observedShadowRoots.push(r); }
        disconnect() {}
      };
      globalThis.HTMLObjectElement = class MockObj extends h.FakeElement { constructor() { super('object'); } };
      globalThis.HTMLEmbedElement = class MockEmb extends h.FakeElement { constructor() { super('embed'); } };
      const objHandle = objMod.installObjectEmbedPatch(
        { nodeId: 'cr51', portalOrigin, backendOrigin, initCookies: [] },
        { fetchImpl: async () => new Response(''), createObjectURL: () => 'blob:x', revokeObjectURL: () => {} }
      );
      const chainHost = new h.FakeElement('div');
      const chainSr = chainHost.attachShadow({ mode: 'closed' });
      assert.ok(observedShadowRoots.includes(chainSr), '[P1-1] object_embed_patch must still observe ShadowRoot');
      assert.ok((chainSr.listeners.get('submit:false') || []).length === 1, '[P1-1] nav_patch must still attach submit listener when chained with object_embed_patch');
      objHandle.cleanupAll();
      const postCleanupHost = new h.FakeElement('div');
      const postCleanupSr = postCleanupHost.attachShadow({ mode: 'closed' });
      assert.ok((postCleanupSr.listeners.get('submit:false') || []).length === 1, '[P1-1] nav_patch attachShadow hook must survive object_embed_patch.cleanupAll()');
    }

    // --- [P1-2] Chromium modifier-triggered form submissions (Ctrl/Meta/Shift+Click on button/input[submit|image], external form=, Shift+Enter) ---
    {
      // GET form with <button> (missing/empty/invalid/submit type) & external <button form="id"> -> Portal #hash popup
      const getForm = new h.FakeForm({ method: 'GET', action: `${backendOrigin}/search#res` }, [['q', 'test']]);
      for (const [label, ctrl] of [
        ['missing type', new h.FakeControl('button', { name: 'sub' }, getForm, 'missing')],
        ['empty type', new h.FakeControl('button', { type: '', name: 'sub' }, getForm, 'empty')],
        ['invalid type', new h.FakeControl('button', { type: 'bogus', name: 'sub' }, getForm, 'bogus')],
        ['input submit', new h.FakeControl('input', { type: 'SUBMIT', name: 'sub', value: 'inpsub' }, getForm, 'inpsub')],
        ['input image', new h.FakeControl('input', { type: 'image', name: 'img' }, getForm, '1')],
      ]) {
        const span = new h.FakeElement('span');
        const ev = new h.FakeMouseEvent('click', {
          button: 0,
          ctrlKey: true,
          bubbles: true,
          cancelable: true,
          target: span,
          composedPath: [span, ctrl, h.fakeDoc], // note: external button works without getForm in composedPath!
        });
        h.clickHandler(ev);
        assert.equal(ev.defaultPrevented, true, `[P1-2] Ctrl+Click on GET ${label} must preventDefault`);
        const opened = h.openedCalls.pop();
        assert.ok(opened && opened.url.startsWith(`${portalOrigin}/#cr51?path=`), `[P1-2] GET ${label} must route via Portal popup, got ${JSON.stringify(opened)}`);
        assert.ok(decodeURIComponent(opened.url).includes('/search?q=test&'), `[P1-2] GET ${label} missing serialized query`);
        assert.ok(decodeURIComponent(opened.url).endsWith('#res'), `[P1-2] GET ${label} missing #hash`);
      }

      // Invalid GET form respects reportValidity() === false (does not open popup), unless formnovalidate!
      const invalidGetForm = new h.FakeForm({ method: 'GET', action: '/req' }, [], { valid: false });
      const reqBtn = new h.FakeControl('button', { type: 'submit' }, invalidGetForm);
      const invEv = new h.FakeMouseEvent('click', { shiftKey: true, bubbles: true, cancelable: true, target: reqBtn, composedPath: [reqBtn, invalidGetForm, h.fakeDoc] });
      h.clickHandler(invEv);
      assert.equal(invEv.defaultPrevented, true);
      assert.equal(h.openedCalls.length, 0, '[P1-2] invalid GET form must not open popup when reportValidity() fails');
      const noValBtn = new h.FakeControl('button', { type: 'submit', formnovalidate: '' }, invalidGetForm);
      const noValEv = new h.FakeMouseEvent('click', { shiftKey: true, bubbles: true, cancelable: true, target: noValBtn, composedPath: [noValBtn, invalidGetForm, h.fakeDoc] });
      h.clickHandler(noValEv);
      assert.equal(h.openedCalls.pop().url, `${portalOrigin}/#cr51?path=%2Freq`);

      // POST form Shift+Click -> preventDefault() + deferred requestSubmit(submitter) on next macrotask
      const postForm = new h.FakeForm({ method: 'POST', action: '/mod-post', target: '_blank' });
      const postBtn = new h.FakeControl('button', { type: 'submit' }, postForm);
      const reqBefore = h.nativeFormRequestSubmits.length;
      const postEv = new h.FakeMouseEvent('click', { shiftKey: true, bubbles: true, cancelable: true, target: postBtn, composedPath: [postBtn, postForm, h.fakeDoc] });
      h.clickHandler(postEv);
      assert.equal(postEv.defaultPrevented, true, '[P1-2] POST Shift+Click must preventDefault');
      assert.equal(h.nativeFormRequestSubmits.length, reqBefore, '[P1-2] POST requestSubmit must be deferred to next macrotask');
      await waitForCondition(() => h.nativeFormRequestSubmits.length === reqBefore + 1, 1000, 'deferred POST requestSubmit');
      assert.equal(h.nativeFormRequestSubmits[reqBefore].submitter, postBtn);
      assert.equal(postForm.getAttribute('target'), '_self');
      assert.deepEqual(h.swMsgs.pop(), { type: 'SW_EXPECT_CHILD_NAV', target: '/mod-post', method: 'POST', sameFrame: true });

      // POST form where requestSubmit throws -> clean fallback to wrapped form.submit()
      const throwForm = new h.FakeForm({ method: 'POST', action: '/mod-fallback' }, [], { throwRequestSubmit: true });
      const throwBtn = new h.FakeControl('input', { type: 'image' }, throwForm);
      const subBefore = h.nativeFormSubmits.length;
      const throwEv = new h.FakeMouseEvent('click', { metaKey: true, bubbles: true, cancelable: true, target: throwBtn, composedPath: [throwBtn, throwForm, h.fakeDoc] });
      h.clickHandler(throwEv);
      assert.equal(throwEv.defaultPrevented, true);
      await waitForCondition(() => h.nativeFormSubmits.length === subBefore + 1, 1000, 'fallback form.submit()');
      assert.deepEqual(h.swMsgs.pop(), { type: 'SW_EXPECT_CHILD_NAV', target: '/mod-fallback', method: 'POST', sameFrame: true });

      // Shift+Enter on submitless POST form via keydown + synchronous submit -> preventDefault + deferred requestSubmit!
      const submitlessPost = new h.FakeForm({ method: 'POST', action: '/nosub-post' });
      const reqBeforeNosub = h.nativeFormRequestSubmits.length;
      h.keydownHandler({ defaultPrevented: false, key: 'Enter', shiftKey: true, ctrlKey: false, metaKey: false, composedPath: () => [submitlessPost, h.fakeDoc] });
      const nosubEv = { defaultPrevented: false, target: submitlessPost, submitter: null, preventDefault() { this.defaultPrevented = true; } };
      h.submitHandler(nosubEv);
      assert.equal(nosubEv.defaultPrevented, true, '[P1-2] Shift+Enter on submitless POST form must defer clean submit');
      await waitForCondition(() => h.nativeFormRequestSubmits.length === reqBeforeNosub + 1, 1000, 'submitless deferred requestSubmit');
      assert.deepEqual(h.swMsgs.pop(), { type: 'SW_EXPECT_CHILD_NAV', target: '/nosub-post', method: 'POST', sameFrame: true });

      // Negative controls: button[type=button|reset], disabled submitter, external action, method=dialog -> untouched!
      const extForm = new h.FakeForm({ method: 'POST', action: 'https://external.example/post' });
      const dialogForm = new h.FakeForm({ method: 'dialog', action: '/ignored' });
      for (const badCtrl of [
        new h.FakeControl('button', { type: 'button' }, getForm),
        new h.FakeControl('button', { type: 'reset' }, getForm),
        new h.FakeControl('button', { type: 'submit', disabled: '' }, getForm),
        new h.FakeControl('input', { type: 'text' }, getForm),
        new h.FakeControl('button', { type: 'submit' }, extForm),
        new h.FakeControl('button', { type: 'submit' }, dialogForm),
      ]) {
        const negEv = new h.FakeMouseEvent('click', { ctrlKey: true, bubbles: true, cancelable: true, target: badCtrl, composedPath: [badCtrl, h.fakeDoc] });
        h.clickHandler(negEv);
        assert.equal(negEv.defaultPrevented, false, '[P1-2] non-submitter/disabled/external/dialog must NOT be intercepted');
      }
      assert.equal(h.openedCalls.length, 0);

      // Shadow DOM <textarea> Shift+Enter (both open and closed Shadow DOM) must NOT arm modifierEnterPending!
      {
        const taHostOpen = new h.FakeElement('my-editor');
        const taOpenSr = taHostOpen.attachShadow({ mode: 'open' });
        const taOpen = new h.FakeElement('textarea');
        const taForm = new h.FakeForm({ method: 'GET', action: '/ta-submit' });
        h.keydownHandler({
          defaultPrevented: false,
          key: 'Enter',
          shiftKey: true,
          ctrlKey: false,
          metaKey: false,
          target: taHostOpen, // retargeted to host at document!
          composedPath: () => [taOpen, taOpenSr, taHostOpen, h.fakeDoc],
        });
        const taSubEv1 = { defaultPrevented: false, target: taForm, submitter: null, preventDefault() { this.defaultPrevented = true; } };
        h.submitHandler(taSubEv1);
        assert.equal(taSubEv1.defaultPrevented, false, '[P1-2] open Shadow DOM <textarea> Shift+Enter must not hijack submit');

        const taHostClosed = new h.FakeElement('my-closed-editor');
        const taClosedSr = taHostClosed.attachShadow({ mode: 'closed' });
        const taClosed = new h.FakeElement('textarea');
        const sharedKeyEv = {
          defaultPrevented: false,
          key: 'Enter',
          shiftKey: true,
          ctrlKey: false,
          metaKey: false,
          target: taClosed,
          composedPath: () => [taClosed, taClosedSr, taHostClosed, h.fakeDoc],
        };
        taClosedSr.dispatchToListeners('keydown', sharedKeyEv);
        sharedKeyEv.target = taHostClosed;
        sharedKeyEv.composedPath = () => [taHostClosed, h.fakeDoc];
        h.keydownHandler(sharedKeyEv);
        const taSubEv2 = { defaultPrevented: false, target: taForm, submitter: null, preventDefault() { this.defaultPrevented = true; } };
        h.submitHandler(taSubEv2);
        assert.equal(taSubEv2.defaultPrevented, false, '[P1-2] closed Shadow DOM <textarea> Shift+Enter must not hijack submit');
      }
    }

    // --- [P1-3] + [P2-6] Cross-realm HTML <iframe> (not instanceof window.Element) in hasExistingNamedAppFrame ---
    {
      class ForeignRealmIframe {
        constructor(name) {
          this.namespaceURI = 'http://www.w3.org/1999/xhtml';
          this._n = name;
          this.contentWindow = { name };
        }
        getAttribute(k) {
          return k === 'name' ? this._n : null;
        }
      }
      const foreignIframe = new ForeignRealmIframe('crossRealmPane');
      assert.equal(foreignIframe instanceof globalThis.Element, false);
      const crossRealmWin = {
        name: '',
        location: { origin: swOrigin },
        parent: null,
        top: null,
        document: { querySelectorAll: () => [foreignIframe] },
        frames: [],
      };
      assert.equal(navMod.hasExistingNamedAppFrame('crossRealmPane', crossRealmWin), true, '[P2-6] cross-realm iframe element must be inspected without instanceof Element failure');
    }

    // --- [P2-1] window.open WebIDL DOMString single-coercion (closes { toString: () => 'noopener' } & double-coercion TOCTOU) ---
    {
      // Firefox noopener object feature coercion on existing named frame -> Portal popup with string features!
      const featObj = { calls: 0, toString() { this.calls++; return 'noopener'; } };
      h.fakeWin.open('/pane-obj', 'existingPane', featObj);
      assert.equal(featObj.calls, 1, '[P2-1] features must be coerced exactly once');
      assert.deepEqual(h.openedCalls.pop(), {
        url: `${portalOrigin}/#cr51?path=%2Fpane-obj`,
        tgt: '_blank',
        feat: 'noopener',
      });

      // Double-coercion TOCTOU on url/target/features
      const urlToctou = { calls: 0, toString() { return this.calls++ === 0 ? 'https://external.example/ok' : '/secret-leak'; } };
      const tgtToctou = { calls: 0, toString() { return this.calls++ === 0 ? '_blank' : '_self'; } };
      const featToctou = { calls: 0, toString() { return this.calls++ === 0 ? 'width=400' : 'noopener'; } };
      h.fakeWin.open(urlToctou, tgtToctou, featToctou);
      assert.equal(urlToctou.calls, 1, '[P2-1] url must be coerced exactly once');
      assert.equal(tgtToctou.calls, 1, '[P2-1] target must be coerced exactly once');
      assert.equal(featToctou.calls, 1, '[P2-1] features must be coerced exactly once');
      assert.deepEqual(h.openedCalls.pop(), {
        url: 'https://external.example/ok',
        tgt: '_blank',
        feat: 'width=400',
      });

      // Falsy non-empty primitives (0, null) coerced per WebIDL -> Portal popup (never bare sbx-*/0)
      h.fakeWin.open(0, '_blank');
      assert.equal(h.openedCalls.pop().url, `${portalOrigin}/#cr51?path=%2Fdir%2F0`);
      h.fakeWin.open(null, '_blank');
      assert.equal(h.openedCalls.pop().url, `${portalOrigin}/#cr51?path=%2Fdir%2Fnull`);
    }

    // --- [P2-2] Detached (and connected non-bubbling/non-cancelable) HTMLAnchorElement.prototype.dispatchEvent ---
    {
      const detBlank = new h.FakeAnchor({ href: '/det-dispatch', target: '_blank' }, false);
      const dispBefore = h.nativeAnchorDispatches.length;
      const ret1 = detBlank.dispatchEvent(new h.FakeMouseEvent('click', { cancelable: false }));
      assert.equal(ret1, false, '[P2-2] intercepted detached non-cancelable click must return false and skip native dispatch');
      assert.equal(h.nativeAnchorDispatches.length, dispBefore);
      assert.equal(h.openedCalls.pop().url, `${portalOrigin}/#cr51?path=%2Fdet-dispatch`);

      const retAux = detBlank.dispatchEvent(new h.FakeMouseEvent('auxclick', { button: 1 }));
      assert.equal(retAux, false);
      assert.equal(h.openedCalls.pop().url, `${portalOrigin}/#cr51?path=%2Fdet-dispatch`);

      // Right-click (button: 2) and already defaultPrevented pass through to native dispatchEvent
      detBlank.dispatchEvent(new h.FakeMouseEvent('auxclick', { button: 2 }));
      detBlank.dispatchEvent(new h.FakeMouseEvent('click', { defaultPrevented: true }));
      assert.equal(h.nativeAnchorDispatches.length, dispBefore + 2);
      assert.equal(h.openedCalls.length, 0);

      // Connected non-bubbling/non-cancelable dispatchEvent is intercepted; connected bubbling+cancelable delegates to native!
      const connBlank = new h.FakeAnchor({ href: '/conn-nonbubble', target: '_blank' }, true);
      const retNonBubble = connBlank.dispatchEvent(new h.FakeMouseEvent('click', { bubbles: false, cancelable: false }));
      assert.equal(retNonBubble, false);
      assert.equal(h.openedCalls.pop().url, `${portalOrigin}/#cr51?path=%2Fconn-nonbubble`);
      const beforeBubbleDisp = h.nativeAnchorDispatches.length;
      connBlank.dispatchEvent(new h.FakeMouseEvent('click', { bubbles: true, cancelable: true }));
      assert.equal(h.nativeAnchorDispatches.length, beforeBubbleDisp + 1, '[P2-2] connected bubbling+cancelable click must delegate to native dispatchEvent for SPA listeners');

      // Connected/detached cancelable non-bubbling dispatchEvent MUST run link's own `preventDefault()` listeners first!
      {
        const spaAnchor = new h.FakeAnchor({ href: '/spa-nb', target: '_blank' }, true);
        let listenerCalls = 0;
        spaAnchor.addEventListener('click', (e) => {
          listenerCalls++;
          e.preventDefault();
        });
        const resPrev = spaAnchor.dispatchEvent(new h.FakeMouseEvent('click', { bubbles: false, cancelable: true }));
        assert.equal(resPrev, false);
        assert.equal(listenerCalls, 1, '[P2-2] link own click listener must run on cancelable non-bubbling dispatchEvent');
        assert.equal(h.openedCalls.length, 0, '[P2-2] link own preventDefault() must suppress Portal popup');

        // When link listener does NOT call preventDefault(), nav_patch intercepts after it!
        const nonPrevAnchor = new h.FakeAnchor({ href: '/nonprev-nb', target: '_blank' }, true);
        let sawNotPrevented = false;
        nonPrevAnchor.addEventListener('click', (e) => {
          sawNotPrevented = !e.defaultPrevented;
        });
        const resInt = nonPrevAnchor.dispatchEvent(new h.FakeMouseEvent('click', { bubbles: false, cancelable: true }));
        assert.equal(sawNotPrevented, true);
        assert.equal(resInt, false);
        assert.equal(h.openedCalls.pop().url, `${portalOrigin}/#cr51?path=%2Fnonprev-nb`);
      }

      // Detached <svg><a> (href & xlink:href) and connected <area> non-bubbling/non-cancelable dispatchEvent!
      {
        const svgA = new h.FakeSvgA({ href: '/det-svga#s1', target: '_blank' }, false);
        const dispBeforeSvg = h.nativeAnchorDispatches.length;
        assert.equal(svgA.dispatchEvent(new h.FakeMouseEvent('click', { cancelable: false })), false);
        assert.equal(h.nativeAnchorDispatches.length, dispBeforeSvg);
        assert.equal(h.openedCalls.pop().url, `${portalOrigin}/#cr51?path=%2Fdet-svga%23s1`);

        const svgXlink = new h.FakeSvgA({ 'xlink:href': '/det-xlink', target: '_blank' }, false);
        assert.equal(svgXlink.dispatchEvent(new h.FakeMouseEvent('click', { cancelable: false })), false);
        assert.equal(h.openedCalls.pop().url, `${portalOrigin}/#cr51?path=%2Fdet-xlink`);

        const areaEl = new h.FakeArea({ href: '/conn-area#a1', target: '_blank' }, true);
        assert.equal(areaEl.dispatchEvent(new h.FakeMouseEvent('click', { bubbles: false, cancelable: false })), false);
        assert.equal(h.openedCalls.pop().url, `${portalOrigin}/#cr51?path=%2Fconn-area%23a1`);
      }
    }

    // --- [P2-3] existing_named_frame + rel="noreferrer" / referrerpolicy="no-referrer": #hash, cross-origin <base href>, & async TOCTOU ---
    {
      // Preserves #hash AND immune to cross-origin <base href>
      h.setBaseURI('https://cdn.example/assets/');
      const aNoRef = new h.FakeAnchor({ href: `${backendOrigin}/pane?a=1#frag`, target: 'existingPane', rel: 'noreferrer' }, false);
      aNoRef.click();
      await waitForCondition(() => h.openedCalls.length === 1, 2000, '[P2-3] noreferrer named-frame open');
      assert.deepEqual(h.swMsgs.pop(), { type: 'SW_EXPECT_CHILD_NAV', target: '/pane?a=1', method: 'GET' });
      assert.deepEqual(h.openedCalls.pop(), { url: `${swOrigin}/pane?a=1#frag`, tgt: 'existingPane', feat: undefined });
      h.setBaseURI(`${swOrigin}/dir/page`);

      // Async TOCTOU: remove existingPane during pending SW ACK -> Fail-Closed to Portal popup (for BOTH <a> and GET <form>)!
      h.setDeferSwAck(true);
      const aToctou = new h.FakeAnchor({ href: '/pane-toctou#h1', target: 'existingPane', referrerpolicy: 'no-referrer' }, false);
      aToctou.click();
      h.existingIframes.delete('existingPane');
      h.flushSwAcks();
      await waitForCondition(() => h.openedCalls.length === 1, 2000, '[P2-3] anchor TOCTOU Fail-Closed');
      assert.deepEqual(h.openedCalls.pop(), {
        url: `${portalOrigin}/#cr51?path=${encodeURIComponent('/pane-toctou#h1')}`,
        tgt: '_blank',
        feat: 'noopener',
      });
      h.swMsgs.pop();

      h.existingIframes.set('existingPane', { name: 'existingPane' });
      const fToctou = new h.FakeForm({ method: 'GET', action: '/form-toctou#h2', target: 'existingPane', rel: 'noreferrer' }, [['k', 'v']]);
      h.submitHandler({ defaultPrevented: false, target: fToctou, submitter: null, preventDefault() {} });
      h.existingIframes.set('existingPane', { name: 'renamedMidFlight' });
      h.flushSwAcks();
      await waitForCondition(() => h.openedCalls.length === 1, 2000, '[P2-3] form TOCTOU Fail-Closed');
      assert.deepEqual(h.openedCalls.pop(), {
        url: `${portalOrigin}/#cr51?path=${encodeURIComponent('/form-toctou?k=v#h2')}`,
        tgt: '_blank',
        feat: 'noopener',
      });
      h.swMsgs.pop();
      h.setDeferSwAck(false);
      h.existingIframes.set('existingPane', { name: 'existingPane' });

      // Self-named root frame (`window.name === rawTarget`):
      // (a) external URL redirects to `_blank` (`noopener,noreferrer`) so Portal CSP `frame-src` never bricks it,
      // (b) same-origin `rel="noreferrer"` GET anchor/form sends `SW_EXPECT_CHILD_NAV` with `sameFrame: true`!
      h.fakeWin.name = 'selfRootWin';
      try {
        h.fakeWin.open('https://external.example/docs', 'selfRootWin');
        assert.deepEqual(h.openedCalls.pop(), {
          url: 'https://external.example/docs',
          tgt: '_blank',
          feat: 'noopener,noreferrer',
        });

        const extSelfLink = new h.FakeAnchor({ href: 'https://external.example/help', target: 'selfRootWin' }, false);
        extSelfLink.click();
        assert.deepEqual(h.openedCalls.pop(), {
          url: 'https://external.example/help',
          tgt: '_blank',
          feat: 'noopener,noreferrer',
        });

        const selfNoRefLink = new h.FakeAnchor({ href: '/self-next#top', target: 'selfRootWin', rel: 'noreferrer' }, false);
        selfNoRefLink.click();
        await waitForCondition(() => h.openedCalls.length === 1, 2000, 'self-named noreferrer anchor open');
        assert.deepEqual(h.swMsgs.pop(), {
          type: 'SW_EXPECT_CHILD_NAV',
          target: '/self-next',
          method: 'GET',
          sameFrame: true,
        });
        assert.deepEqual(h.openedCalls.pop(), {
          url: `${swOrigin}/self-next#top`,
          tgt: 'selfRootWin',
          feat: undefined,
        });

        const selfNoRefForm = new h.FakeForm({ method: 'GET', action: '/self-form#f1', target: 'selfRootWin', rel: 'noreferrer' }, [['a', '1']]);
        h.submitHandler({ defaultPrevented: false, target: selfNoRefForm, submitter: null, preventDefault() {} });
        await waitForCondition(() => h.openedCalls.length === 1, 2000, 'self-named noreferrer GET form open');
        assert.deepEqual(h.swMsgs.pop(), {
          type: 'SW_EXPECT_CHILD_NAV',
          target: '/self-form?a=1',
          method: 'GET',
          sameFrame: true,
        });
        assert.deepEqual(h.openedCalls.pop(), {
          url: `${swOrigin}/self-form?a=1#f1`,
          tgt: 'selfRootWin',
          feat: undefined,
        });
      } finally {
        h.fakeWin.name = '';
      }
    }

    // --- [P2-4] Permanent escape_parent rewrite clears pendingTempAttrs so queued two-turn restore cannot revert _self -> _blank ---
    {
      const escForm = new h.FakeForm({ method: 'POST', action: '/esc1', target: '_blank' });
      h.submitHandler({ defaultPrevented: false, target: escForm, submitter: null, preventDefault() {} });
      assert.equal(escForm.getAttribute('target'), '_self');
      h.swMsgs.pop();
      // App switches target to _top before two-turn restore runs, then submits again -> permanent _self!
      escForm.setAttribute('target', '_top');
      h.submitHandler({ defaultPrevented: false, target: escForm, submitter: null, preventDefault() {} });
      assert.equal(escForm.getAttribute('target'), '_self');
      h.swMsgs.pop();
      await new Promise((r) => setTimeout(r, 25));
      assert.equal(escForm.getAttribute('target'), '_self', '[P2-4] permanent escape_parent target=_self must NOT be reverted back to _blank');

      // Same for submitter formtarget
      const escSubForm = new h.FakeForm({ method: 'POST', action: '/esc2' });
      const escBtn = new h.FakeControl('button', { type: 'submit', formtarget: '_blank' }, escSubForm);
      h.submitHandler({ defaultPrevented: false, target: escSubForm, submitter: escBtn, preventDefault() {} });
      assert.equal(escBtn.getAttribute('formtarget'), '_self');
      h.swMsgs.pop();
      escBtn.setAttribute('formtarget', '_parent');
      h.submitHandler({ defaultPrevented: false, target: escSubForm, submitter: escBtn, preventDefault() {} });
      assert.equal(escBtn.getAttribute('formtarget'), '_self');
      h.swMsgs.pop();
      await new Promise((r) => setTimeout(r, 25));
      assert.equal(escBtn.getAttribute('formtarget'), '_self', '[P2-4] permanent escape_parent formtarget=_self must NOT be reverted back to _blank');
    }

    // --- [P2-6] Drifted anchor branches fixed by unified handler & empty portalOrigin Fail-Closed for modifier GET + detached dispatchEvent ---
    {
      const hNoSw = createHarness({ portalOriginVal: '', withSw: false });
      // Detached <a download target="_top"> when swHandle === null must still neutralize _top -> _self & rewrite backendOrigin!
      const detDlTop = new hNoSw.FakeAnchor({ href: `${backendOrigin}/dl/pkg.tgz`, download: 'pkg.tgz', target: '_top' }, false);
      detDlTop.click();
      assert.deepEqual(hNoSw.nativeAnchorClicks.pop(), { href: '/dl/pkg.tgz', target: '_self' });

      // Detached external <a download target="existingPane"> must NOT hijack named child frame to _blank!
      const detExtNamed = new hNoSw.FakeAnchor({ href: 'https://external.example/f.bin', download: 'f.bin', target: 'existingPane' }, false);
      detExtNamed.click();
      assert.equal(hNoSw.openedCalls.length, 0, '[P2-6] external <a download target=existingPane> must not hijack named frame');
      assert.deepEqual(hNoSw.nativeAnchorClicks.pop(), { href: 'https://external.example/f.bin', target: 'existingPane' });

      // Empty portalOrigin Fail-Closed: modifier GET submit falls back to deferred in-frame requestSubmit, detached Shift+click dispatchEvent navigates _self!
      const fcGetForm = new hNoSw.FakeForm({ method: 'GET', action: '/fc-mod-get' });
      const fcBtn = new hNoSw.FakeControl('button', { type: 'submit' }, fcGetForm);
      const fcEv = new hNoSw.FakeMouseEvent('click', { shiftKey: true, bubbles: true, cancelable: true, target: fcBtn, composedPath: [fcBtn, fcGetForm, hNoSw.fakeDoc] });
      hNoSw.clickHandler(fcEv);
      assert.equal(fcEv.defaultPrevented, true);
      await waitForCondition(() => hNoSw.nativeFormRequestSubmits.length === 1, 1000, 'Fail-Closed modifier GET requestSubmit');
      assert.equal(hNoSw.openedCalls.length, 0);

      const fcDetShift = new hNoSw.FakeAnchor({ href: `${backendOrigin}/fc-disp` }, false);
      const retFcDisp = fcDetShift.dispatchEvent(new hNoSw.FakeMouseEvent('click', { shiftKey: true }));
      assert.equal(retFcDisp, false);
      assert.deepEqual(hNoSw.openedCalls.pop(), { url: '/fc-disp', tgt: '_self', feat: undefined });
    }
  } finally {
    if (savedLoc) Object.defineProperty(globalThis, 'location', savedLoc);
    else delete globalThis.location;
    if (savedDoc) Object.defineProperty(globalThis, 'document', savedDoc);
    else delete globalThis.document;
    if (savedWin) Object.defineProperty(globalThis, 'window', savedWin);
    else delete globalThis.window;
    if (savedElem === undefined) delete globalThis.Element;
    else globalThis.Element = savedElem;
    if (savedNode === undefined) delete globalThis.Node;
    else globalThis.Node = savedNode;
    if (savedShadow === undefined) delete globalThis.ShadowRoot;
    else globalThis.ShadowRoot = savedShadow;
    if (savedMouseEvent === undefined) delete globalThis.MouseEvent;
    else globalThis.MouseEvent = savedMouseEvent;
    if (savedAnchor === undefined) delete globalThis.HTMLAnchorElement;
    else globalThis.HTMLAnchorElement = savedAnchor;
    if (savedArea === undefined) delete globalThis.HTMLAreaElement;
    else globalThis.HTMLAreaElement = savedArea;
    if (savedSvgA === undefined) delete globalThis.SVGAElement;
    else globalThis.SVGAElement = savedSvgA;
    if (savedForm === undefined) delete globalThis.HTMLFormElement;
    else globalThis.HTMLFormElement = savedForm;
    if (savedIfr === undefined) delete globalThis.HTMLIFrameElement;
    else globalThis.HTMLIFrameElement = savedIfr;
    if (savedHist === undefined) delete globalThis.history;
    else globalThis.history = savedHist;
    globalThis.FormData = savedFD;
    if (savedMO === undefined) delete globalThis.MutationObserver;
    else globalThis.MutationObserver = savedMO;
    if (savedObjEl === undefined) delete globalThis.HTMLObjectElement;
    else globalThis.HTMLObjectElement = savedObjEl;
    if (savedEmbEl === undefined) delete globalThis.HTMLEmbedElement;
    else globalThis.HTMLEmbedElement = savedEmbEl;
  }
});
