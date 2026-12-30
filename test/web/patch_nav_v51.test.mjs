import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop, flushMicrotasks, waitForCondition } from './_helpers.mjs';

test('v5.1 Sweep F-V51-03: Fail-Closed resolvePortalPopupUrl, HTML §7.1.2 targets, DOM Clobbering, GET/POST forms, auxclick/Shift & guarded restore', async () => {
  const urlMod = await loadTsModule('web/src/shared/url_rewrite.ts');
  const navMod = await loadTsModule('web/src/patch/nav_patch.ts');

  const swOrigin = 'https://sbx-f51.sandbox.example.net';
  const portalOrigin = 'https://portal.example.com';
  const backendOrigin = 'http://192.0.2.51:8080';

  // --- 1. resolvePortalPopupUrl Fail-Closed validation ---
  const baseCtx = {
    currentOrigin: swOrigin,
    portalOrigin,
    nodeId: 'n51',
    targetOrigin: backendOrigin,
    baseHref: `${swOrigin}/dir/page`,
  };
  assert.equal(
    urlMod.resolvePortalPopupUrl('/report?a=1#h', baseCtx),
    `${portalOrigin}/#n51?path=%2Freport%3Fa%3D1%23h`
  );
  assert.equal(
    urlMod.resolvePortalPopupUrl('/report', { ...baseCtx, portalOrigin: 'HTTPS://PORTAL.EXAMPLE.COM:443/' }),
    `${portalOrigin}/#n51?path=%2Freport`
  );
  for (const badCtx of [
    { ...baseCtx, portalOrigin: '' },
    { ...baseCtx, portalOrigin: '   ' },
    { ...baseCtx, portalOrigin: 'null' },
    { ...baseCtx, portalOrigin: '/relative' },
    { ...baseCtx, portalOrigin: 'javascript:alert(1)' },
    { ...baseCtx, portalOrigin: 'https://portal.example.com/subpath' },
    { ...baseCtx, portalOrigin: 'https://portal.example.com?q=1' },
    { ...baseCtx, portalOrigin: 'https://portal.example.com?' },
    { ...baseCtx, portalOrigin: 'https://portal.example.com#' },
    { ...baseCtx, portalOrigin: 'https://user@portal.example.com' },
    { ...baseCtx, nodeId: '' },
    { ...baseCtx, nodeId: '   ' },
  ]) {
    assert.equal(
      urlMod.resolvePortalPopupUrl('/secret', badCtx),
      null,
      `resolvePortalPopupUrl must fail closed for ${JSON.stringify(badCtx)}`
    );
  }
  assert.equal(
    urlMod.resolvePortalPopupUrl('/__p2p_gw__/bridge.html', baseCtx),
    null,
    'resolvePortalPopupUrl must not wrap internal gateway paths'
  );

  // --- 2. resolveNavigableTargetKind (HTML §7.1.2 exact non-trimmed matching) & stripRelToken ---
  assert.equal(navMod.resolveNavigableTargetKind('', false), 'same_frame');
  assert.equal(navMod.resolveNavigableTargetKind('_self', false), 'same_frame');
  assert.equal(navMod.resolveNavigableTargetKind('_SELF', false), 'same_frame');
  assert.equal(navMod.resolveNavigableTargetKind('_parent', false), 'escape_parent');
  assert.equal(navMod.resolveNavigableTargetKind('_TOP', false), 'escape_parent');
  assert.equal(navMod.resolveNavigableTargetKind('_blank', true), 'new_context');
  assert.equal(navMod.resolveNavigableTargetKind('_BLANK', true), 'new_context');
  assert.equal(navMod.resolveNavigableTargetKind('_new', true), 'new_context');
  assert.equal(navMod.resolveNavigableTargetKind('_self ', true), 'new_context');
  assert.equal(navMod.resolveNavigableTargetKind(' _self ', false), 'new_context');
  assert.equal(navMod.resolveNavigableTargetKind(' _self ', true), 'existing_named_frame');
  assert.equal(navMod.resolveNavigableTargetKind('   ', false), 'new_context');
  assert.equal(navMod.resolveNavigableTargetKind('exportWin', false), 'new_context');
  assert.equal(navMod.resolveNavigableTargetKind('exportWin', true), 'existing_named_frame');

  assert.equal(navMod.stripRelToken('noopener noreferrer', 'noreferrer'), 'noopener');
  assert.equal(navMod.stripRelToken('NoReferrer', 'noreferrer'), '');
  assert.equal(navMod.stripRelToken('  noopener\tNOREFERRER\nexternal ', 'noreferrer'), 'noopener external');
  assert.equal(navMod.stripRelToken('noreferrer-custom', 'noreferrer'), 'noreferrer-custom');
  assert.equal(navMod.stripRelToken(null, 'noreferrer'), '');

  // hasWindowOpenNoopenerFeature (WHATWG HTML §7.2.2.1 / §7.2.2.2)
  assert.equal(navMod.hasWindowOpenNoopenerFeature(undefined), false);
  assert.equal(navMod.hasWindowOpenNoopenerFeature(''), false);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('width=800,height=600'), false);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('noopener'), true);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('width=800, NoReferrer'), true);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('noopener = yes'), true);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('noopener=1'), true);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('noopener=0'), false);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('noopener=no'), false);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('noopener=false'), false);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('noopener=1, noopener=0'), false);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('noopener=0, noreferrer=1'), true);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('my_noopener=1'), false);
  // [P2-1] Consecutive `=` parsing per HTML §7.2.2.1
  assert.equal(navMod.hasWindowOpenNoopenerFeature('noopener==0'), false);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('noopener = = 0'), false);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('noopener==no'), false);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('noopener===false'), false);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('noopener==1'), true);
  assert.equal(navMod.hasWindowOpenNoopenerFeature('noreferrer==0, noopener==yes'), true);

  // --- 3. hasExistingNamedAppFrame (case-sensitive, Shadow DOM win.frames, cross-origin light DOM, never crosses into top Portal) ---
  {
    const portalTop = {
      name: 'portalTopFrame',
      location: { origin: portalOrigin },
      document: {
        querySelectorAll: () => [{ getAttribute: (k) => (k === 'name' ? 'portalSibling' : null), contentWindow: { name: 'portalSibling' } }],
      },
      frames: [],
    };
    portalTop.parent = portalTop;
    portalTop.top = portalTop;

    const shadowChildWin = {
      name: 'shadowPane',
      location: { origin: swOrigin },
      document: { querySelectorAll: () => [] },
      frames: [],
      top: portalTop,
    };
    const crossOriginChildWin = {
      get name() {
        throw new Error('SecurityError');
      },
      get document() {
        throw new Error('SecurityError');
      },
      frames: [],
    };
    const siblingSubWin = {
      name: 'siblingFrame',
      location: { origin: swOrigin },
      document: { querySelectorAll: () => [] },
      frames: [shadowChildWin],
      top: portalTop,
    };
    const appRootWin = {
      name: '',
      location: { origin: swOrigin },
      parent: portalTop,
      top: portalTop,
      document: {
        querySelectorAll: (sel) =>
          sel.includes('iframe')
            ? [
                { getAttribute: (k) => (k === 'name' ? 'lightDomCrossOrigin' : null), contentWindow: crossOriginChildWin },
                // Same-origin iframe whose script mutated `window.name = 'mutatedLiveName'` (HTML §7.1.2):
                // stale `name="renamedPane"` attribute MUST NOT produce a false positive!
                { getAttribute: (k) => (k === 'name' ? 'renamedPane' : null), contentWindow: { name: 'mutatedLiveName' } },
                // [P1-3] Fail-Closed negative fixtures: SVG <iframe name>, null contentWindow, undefined contentWindow
                { namespaceURI: 'http://www.w3.org/2000/svg', getAttribute: (k) => (k === 'name' ? 'svgFakeFrame' : null) },
                { namespaceURI: 'http://www.w3.org/1999/xhtml', getAttribute: (k) => (k === 'name' ? 'nullCwFrame' : null), contentWindow: null },
                { namespaceURI: 'http://www.w3.org/1999/xhtml', getAttribute: (k) => (k === 'name' ? 'undefCwFrame' : null), contentWindow: undefined },
              ]
            : [],
      },
      frames: [siblingSubWin, crossOriginChildWin, { name: 'mutatedLiveName', frames: [] }],
    };
    siblingSubWin.parent = appRootWin;
    shadowChildWin.parent = siblingSubWin;
    // Also add a self-cycle to verify visited guard prevents infinite recursion.
    shadowChildWin.frames = [shadowChildWin];

    assert.equal(navMod.hasExistingNamedAppFrame('shadowPane', shadowChildWin), true);
    assert.equal(navMod.hasExistingNamedAppFrame('shadowPane', appRootWin), true);
    assert.equal(navMod.hasExistingNamedAppFrame('shadowpane', appRootWin), false, 'target matching must be case-sensitive');
    assert.equal(navMod.hasExistingNamedAppFrame('lightDomCrossOrigin', siblingSubWin), true, 'must ascend to sandbox root and find light-DOM cross-origin iframe[name]');
    assert.equal(navMod.hasExistingNamedAppFrame('renamedPane', appRootWin), false, 'stale name attr after child window.name mutation must NOT match');
    assert.equal(navMod.hasExistingNamedAppFrame('mutatedLiveName', appRootWin), true, 'live mutated child window.name must match');
    assert.equal(navMod.hasExistingNamedAppFrame('siblingFrame', shadowChildWin), true);
    assert.equal(navMod.hasExistingNamedAppFrame('nonExistent', appRootWin), false);
    assert.equal(navMod.hasExistingNamedAppFrame('_new', appRootWin), false);
    assert.equal(navMod.hasExistingNamedAppFrame('portalTopFrame', appRootWin), false, 'must NEVER cross into window.top Portal');
    assert.equal(navMod.hasExistingNamedAppFrame('portalSibling', appRootWin), false, 'must NEVER read frames from window.top Portal');
    assert.equal(navMod.hasExistingNamedAppFrame('svgFakeFrame', appRootWin), false, '[P1-3] <svg><iframe name> must fail closed (return false)');
    assert.equal(navMod.hasExistingNamedAppFrame('nullCwFrame', appRootWin), false, '[P1-3] contentWindow: null must fail closed (return false)');
    assert.equal(navMod.hasExistingNamedAppFrame('undefCwFrame', appRootWin), false, '[P1-3] contentWindow: undefined must fail closed (return false)');
  }

  // --- 4. serializeGetFormActionUrl (UTF-8 Chinese, duplicate keys, cross-realm File duck-type, #hash preservation, 1-arg fallback) ---
  {
    const savedFD = globalThis.FormData;
    let fdConstructCalls = 0;
    try {
      class MockFormData {
        constructor(form, submitter) {
          fdConstructCalls++;
          if (form._throwTwoArg && submitter) {
            throw new TypeError('2-arg unsupported');
          }
          this._entries = [...form._entries];
          if (submitter && !form._throwTwoArg) {
            const name = submitter.getAttribute('name');
            if (name) this._entries.push([name, submitter.value ?? submitter.getAttribute('value') ?? '']);
          }
        }
        append(k, v) {
          this._entries.push([k, v]);
        }
        entries() {
          return this._entries[Symbol.iterator]();
        }
      }
      globalThis.FormData = MockFormData;

      const formNormal = {
        _entries: [
          ['q', '中文 查询'],
          ['tag', 'a'],
          ['tag', 'b'],
          ['upload', { name: 'cross-realm.csv', size: 12 }],
        ],
      };
      const subBtn = {
        value: 'go',
        getAttribute: (k) => (k === 'name' ? 'action' : null),
        hasAttribute: () => false,
      };
      const out1 = navMod.serializeGetFormActionUrl(
        formNormal,
        subBtn,
        '/search?stale=1#results',
        `${swOrigin}/dir/page`
      );
      assert.equal(
        out1,
        `${swOrigin}/search?q=%E4%B8%AD%E6%96%87+%E6%9F%A5%E8%AF%A2&tag=a&tag=b&upload=cross-realm.csv&action=go#results`
      );
      assert.equal(fdConstructCalls, 1);

      // 1-arg FormData fallback manually appends submitter field
      const formFallback = { _throwTwoArg: true, _entries: [['k', 'v']] };
      const out2 = navMod.serializeGetFormActionUrl(
        formFallback,
        subBtn,
        '/export?old=9#end',
        `${swOrigin}/dir/page`
      );
      assert.equal(out2, `${swOrigin}/export?k=v&action=go#end`);
    } finally {
      globalThis.FormData = savedFD;
    }
  }

  // --- 5. Full installNavigationPatch runtime matrix (POST/GET forms, DOM Clobbering, guarded restore, auxclick/Shift, Fail-Closed empty portalOrigin) ---
  {
    const savedLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    const savedDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
    const savedWin = Object.getOwnPropertyDescriptor(globalThis, 'window');
    const savedElem = globalThis.Element;
    const savedNode = globalThis.Node;
    const savedAnchor = globalThis.HTMLAnchorElement;
    const savedForm = globalThis.HTMLFormElement;
    const savedIfr = globalThis.HTMLIFrameElement;
    const savedHist = globalThis.history;
    const savedFD = globalThis.FormData;

    const runHarness = (portalOriginVal) => {
      const openedCalls = [];
      const swMsgs = [];
      const winListeners = new Map();
      const docListeners = new Map();
      const nativeFormSubmits = [];
      const nativeAnchorClicks = [];
      let mockBaseTarget = '';
      const existingIframes = new Set(['existingPane']);
      let formDataCalls = 0;

      class FakeNode {
        constructor(nodeName) {
          this._nodeName = nodeName;
        }
        get nodeName() {
          return this._nodeName;
        }
      }
      class FakeElement extends FakeNode {
        constructor(tag) {
          super(tag.toUpperCase());
          this.tagName = tag.toUpperCase();
          this.isConnected = true;
          this._attrs = new Map();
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
      }
      class FakeAnchor extends FakeElement {
        constructor(attrs, connected = false) {
          super('a');
          this.isConnected = connected;
          for (const [k, v] of Object.entries(attrs)) this._attrs.set(k.toLowerCase(), String(v));
        }
        click() {
          nativeAnchorClicks.push({
            href: FakeElement.prototype.getAttribute.call(this, 'href'),
            target: FakeElement.prototype.getAttribute.call(this, 'target'),
          });
        }
      }
      class FakeForm extends FakeElement {
        constructor(attrs, entries = []) {
          super('form');
          for (const [k, v] of Object.entries(attrs)) this._attrs.set(k.toLowerCase(), String(v));
          this._entries = entries;
        }
        submit() {
          nativeFormSubmits.push({
            action: FakeElement.prototype.getAttribute.call(this, 'action'),
            target: FakeElement.prototype.getAttribute.call(this, 'target'),
            rel: FakeElement.prototype.getAttribute.call(this, 'rel'),
          });
        }
      }
      class FakeButton extends FakeElement {
        constructor(attrs, value = '') {
          super('button');
          this.value = value;
          for (const [k, v] of Object.entries(attrs)) this._attrs.set(k.toLowerCase(), String(v));
        }
      }
      class HarnessFormData {
        constructor(form, submitter) {
          formDataCalls++;
          this._entries = [...(form._entries || [])];
          if (submitter) {
            const n = FakeElement.prototype.getAttribute.call(submitter, 'name');
            if (n) this._entries.push([n, submitter.value || '']);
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
      globalThis.HTMLAnchorElement = FakeAnchor;
      globalThis.HTMLFormElement = FakeForm;
      delete globalThis.HTMLIFrameElement;
      globalThis.FormData = HarnessFormData;

      const fakeTop = { postMessage() {} };
      const locObj = {
        origin: swOrigin,
        href: `${swOrigin}/app/view`,
        pathname: '/app/view',
        search: '',
        hash: '',
        assign() {},
      };
      const fakeDoc = {
        baseURI: `${swOrigin}/base/`,
        title: '',
        addEventListener(type, fn, capture) {
          docListeners.set(`${type}:${Boolean(capture)}`, fn);
        },
        removeEventListener() {},
        querySelector(sel) {
          if (sel === 'base[target]' && mockBaseTarget) {
            const b = new FakeElement('base');
            b.setAttribute('target', mockBaseTarget);
            return b;
          }
          return null;
        },
        querySelectorAll(sel) {
          if (sel.includes('iframe')) {
            return Array.from(existingIframes).map((name) => {
              const el = new FakeElement('iframe');
              el.setAttribute('name', name);
              el.contentWindow = { name };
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

      const fakeSwHandle = {
        getController: () => ({
          postMessage(msg, ports) {
            swMsgs.push(msg);
            if (ports?.[0]) {
              ports[0].postMessage({ ok: true });
            }
          },
        }),
        getReady: async () => ({ active: null }),
        addMessageListener() {},
      };

      navMod.installNavigationPatch(
        { nodeId: 'n51', portalOrigin: portalOriginVal, backendOrigin, initCookies: [] },
        fakeSwHandle
      );

      return {
        FakeElement,
        FakeAnchor,
        FakeForm,
        FakeButton,
        fakeWin,
        openedCalls,
        swMsgs,
        nativeFormSubmits,
        nativeAnchorClicks,
        submitHandler: winListeners.get('submit:false'),
        clickHandler: docListeners.get('click:false'),
        auxclickHandler: docListeners.get('auxclick:false'),
        setBaseTarget: (v) => {
          mockBaseTarget = v;
        },
        getFormDataCalls: () => formDataCalls,
      };
    };

    try {
      // 5A. Valid portalOrigin scenarios
      const h = runHarness(portalOrigin);
      const { FakeElement, FakeForm, FakeButton, FakeAnchor } = h;

      // (i) POST target="_blank" rel="noopener noreferrer" via submit event -> temp _self + strip noreferrer + guarded setTimeout restore (NOT microtask!)
      const postBlank = new FakeForm({
        method: 'POST',
        action: '/dl-zip',
        target: '_blank',
        rel: 'noopener noreferrer',
      });
      let prevented = false;
      h.submitHandler({
        defaultPrevented: false,
        target: postBlank,
        submitter: null,
        preventDefault: () => {
          prevented = true;
        },
      });
      assert.equal(prevented, false);
      assert.equal(postBlank.getAttribute('target'), '_self');
      assert.equal(postBlank.getAttribute('rel'), 'noopener');
      assert.deepEqual(h.swMsgs.pop(), {
        type: 'SW_EXPECT_CHILD_NAV',
        target: '/dl-zip',
        method: 'POST',
        sameFrame: true,
      });
      // Microtasks and the first 0ms macrotask MUST NOT restore yet (native submit / Gecko's
      // queued form-submission runnable reads target & rel before the 2nd macrotask turn!)
      await flushMicrotasks();
      assert.equal(postBlank.getAttribute('target'), '_self', 'queueMicrotask must NOT prematurely restore target');
      assert.equal(postBlank.getAttribute('rel'), 'noopener', 'queueMicrotask must NOT prematurely restore rel');
      await new Promise((r) => setTimeout(r, 0));
      assert.equal(postBlank.getAttribute('target'), '_self', 'first 0ms timer must NOT prematurely restore target before Gecko queued submission');
      assert.equal(postBlank.getAttribute('rel'), 'noopener', 'first 0ms timer must NOT prematurely restore rel before Gecko queued submission');
      // Second macrotask turn DOES restore both!
      await waitForCondition(
        () => postBlank.getAttribute('target') === '_blank' && postBlank.getAttribute('rel') === 'noopener noreferrer',
        1000,
        'postBlank target/rel restored on 2nd macrotask'
      );
      assert.equal(postBlank.getAttribute('target'), '_blank');
      assert.equal(postBlank.getAttribute('rel'), 'noopener noreferrer');

      // (ii) Guarded restore: app mutates target & rel synchronously after form.submit() -> restore MUST NOT clobber!
      const progPost = new FakeForm({
        method: 'POST',
        action: `${backendOrigin}/export`,
        target: 'unmatchedWin',
        rel: 'noreferrer',
      });
      progPost.submit();
      assert.equal(h.nativeFormSubmits.length, 1);
      assert.deepEqual(h.nativeFormSubmits[0], { action: '/export', target: '_self', rel: null });
      assert.deepEqual(h.swMsgs.pop(), {
        type: 'SW_EXPECT_CHILD_NAV',
        target: '/export',
        method: 'POST',
        sameFrame: true,
      });
      progPost.setAttribute('target', 'appChangedTarget');
      progPost.setAttribute('rel', 'external');
      await new Promise((r) => setTimeout(r, 25));
      assert.equal(progPost.getAttribute('target'), 'appChangedTarget', 'guarded restore must not overwrite app target mutation');
      assert.equal(progPost.getAttribute('rel'), 'external', 'guarded restore must not overwrite app rel mutation');

      // (iii) DOM Clobbering (<input name="target|action|method|rel|getAttribute|tagName">), whitespace-only action="   ", target=" _self ", target="_new", formtarget="_blank", <base target="_blank">
      const clobForm = new FakeForm({
        method: 'POST',
        action: '   ',
        target: ' _self ',
        rel: 'noreferrer',
      });
      // Clobber own properties like HTMLFormElement named-property getters do!
      clobForm.target = { name: 'target' };
      clobForm.action = { name: 'action' };
      clobForm.method = { name: 'method' };
      clobForm.rel = { name: 'rel' };
      clobForm.getAttribute = { name: 'getAttribute' };
      clobForm.setAttribute = { name: 'setAttribute' };
      clobForm.removeAttribute = { name: 'removeAttribute' };
      clobForm.tagName = { name: 'tagName' };
      h.submitHandler({
        defaultPrevented: false,
        target: clobForm,
        submitter: null,
        preventDefault() {},
      });
      assert.equal(FakeElement.prototype.getAttribute.call(clobForm, 'target'), '_self');
      assert.equal(FakeElement.prototype.getAttribute.call(clobForm, 'rel'), null);
      assert.deepEqual(h.swMsgs.pop(), {
        type: 'SW_EXPECT_CHILD_NAV',
        target: '/base/',
        method: 'POST',
        sameFrame: true,
      });
      await waitForCondition(
        () =>
          FakeElement.prototype.getAttribute.call(clobForm, 'target') === ' _self ' &&
          FakeElement.prototype.getAttribute.call(clobForm, 'rel') === 'noreferrer',
        1000,
        'clobForm restored'
      );
      assert.equal(FakeElement.prototype.getAttribute.call(clobForm, 'target'), ' _self ');
      assert.equal(FakeElement.prototype.getAttribute.call(clobForm, 'rel'), 'noreferrer');

      // formtarget="_blank" + <base target="_blank"> + target="_new"
      const btnForm = new FakeForm({ method: 'POST', action: '/via-btn' });
      const btnBlank = new FakeButton({ formtarget: '_blank' });
      h.submitHandler({ defaultPrevented: false, target: btnForm, submitter: btnBlank, preventDefault() {} });
      assert.equal(btnBlank.getAttribute('formtarget'), '_self');
      assert.deepEqual(h.swMsgs.pop(), {
        type: 'SW_EXPECT_CHILD_NAV',
        target: '/via-btn',
        method: 'POST',
        sameFrame: true,
      });
      await waitForCondition(() => btnBlank.getAttribute('formtarget') === '_blank', 1000, 'btnBlank restored');
      assert.equal(btnBlank.getAttribute('formtarget'), '_blank');

      h.setBaseTarget('_blank');
      const baseBlankForm = new FakeForm({ method: 'POST', action: '/via-base' });
      h.submitHandler({ defaultPrevented: false, target: baseBlankForm, submitter: null, preventDefault() {} });
      assert.equal(baseBlankForm.getAttribute('target'), '_self');
      assert.deepEqual(h.swMsgs.pop(), {
        type: 'SW_EXPECT_CHILD_NAV',
        target: '/via-base',
        method: 'POST',
        sameFrame: true,
      });
      await waitForCondition(() => baseBlankForm.getAttribute('target') === null, 1000, 'baseBlankForm restored');
      assert.equal(baseBlankForm.getAttribute('target'), null, 'temporary target added over <base target="_blank"> must be removed on restore');
      h.setBaseTarget('');

      const underForm = new FakeForm({ method: 'POST', action: '/via-underscore', target: '_new' });
      h.submitHandler({ defaultPrevented: false, target: underForm, submitter: null, preventDefault() {} });
      assert.equal(underForm.getAttribute('target'), '_self');
      assert.deepEqual(h.swMsgs.pop(), {
        type: 'SW_EXPECT_CHILD_NAV',
        target: '/via-underscore',
        method: 'POST',
        sameFrame: true,
      });
      await waitForCondition(() => underForm.getAttribute('target') === '_new', 1000, 'underForm restored');
      assert.equal(underForm.getAttribute('target'), '_new');

      // (iv) <button formmethod=""> overrides <form method="POST" target="_blank"> -> treated as GET -> opens Portal popup!
      const overrideForm = new FakeForm(
        { method: 'POST', action: '/search#sec', target: '_blank' },
        [['q', '测试']]
      );
      const emptyMethodBtn = new FakeButton({ formmethod: '', name: 'btn' }, '1');
      let overridePrevented = false;
      const fdBeforeOverride = h.getFormDataCalls();
      h.submitHandler({
        defaultPrevented: false,
        target: overrideForm,
        submitter: emptyMethodBtn,
        preventDefault: () => {
          overridePrevented = true;
        },
      });
      assert.equal(overridePrevented, true, 'formmethod="" must override method="POST" to GET popup');
      assert.equal(h.getFormDataCalls() - fdBeforeOverride, 1, 'formdata must fire exactly once');
      assert.equal(
        h.openedCalls.pop().url,
        `${portalOrigin}/#n51?path=${encodeURIComponent('/search?q=%E6%B5%8B%E8%AF%95&btn=1#sec')}`
      );
      assert.equal(h.swMsgs.length, 0);

      // (v) Programmatic GET form.submit() targeting unmatched named window -> opens Portal popup & skips native submit!
      const prevNativeSubmits = h.nativeFormSubmits.length;
      const progGet = new FakeForm(
        { method: 'GET', action: '/items?old=1#top', target: 'exportWin' },
        [
          ['a', '1'],
          ['a', '2'],
          ['doc', { name: 'note.txt' }],
        ]
      );
      progGet.submit();
      assert.equal(h.nativeFormSubmits.length, prevNativeSubmits, 'GET popup form.submit() must skip native submit');
      assert.equal(
        h.openedCalls.pop().url,
        `${portalOrigin}/#n51?path=${encodeURIComponent('/items?a=1&a=2&doc=note.txt#top')}`
      );

      // (vi) Same-origin GET targeting existing named frame:
      //      - WITHOUT rel="noreferrer": no SW_EXPECT_CHILD_NAV (avoids query-less mismatch), native proceed!
      //      - WITH rel="noreferrer": awaits SW_EXPECT_CHILD_NAV with serialized query then opens into existingPane!
      const namedGetNoRef = new FakeForm(
        { method: 'GET', action: '/pane', target: 'existingPane' },
        [['k', '1']]
      );
      let noRefPrev = false;
      h.submitHandler({ defaultPrevented: false, target: namedGetNoRef, submitter: null, preventDefault: () => { noRefPrev = true; } });
      assert.equal(noRefPrev, false);
      assert.equal(h.swMsgs.length, 0);

      const namedGetNoReferrer = new FakeForm(
        { method: 'GET', action: '/pane', target: 'existingPane', rel: 'noreferrer' },
        [['k', '2']]
      );
      let refPrev = false;
      h.submitHandler({ defaultPrevented: false, target: namedGetNoReferrer, submitter: null, preventDefault: () => { refPrev = true; } });
      assert.equal(refPrev, true);
      await waitForCondition(() => h.openedCalls.length > 0, 2000, 'named-frame noreferrer GET window.open');
      assert.deepEqual(h.swMsgs.pop(), {
        type: 'SW_EXPECT_CHILD_NAV',
        target: '/pane?k=2',
        method: 'GET',
      });
      assert.deepEqual(h.openedCalls.pop(), {
        url: `${swOrigin}/pane?k=2`,
        tgt: 'existingPane',
        feat: undefined,
      });

      // (vii) External cross-origin form & <form method="dialog"> pass through untouched!
      const extForm = new FakeForm({
        method: 'POST',
        action: 'https://external.example/post',
        target: '_blank',
        rel: 'noopener noreferrer',
      });
      let extPrev = false;
      h.submitHandler({ defaultPrevented: false, target: extForm, submitter: null, preventDefault: () => { extPrev = true; } });
      assert.equal(extPrev, false);
      assert.equal(extForm.getAttribute('target'), '_blank');
      assert.equal(extForm.getAttribute('rel'), 'noopener noreferrer');
      assert.equal(h.swMsgs.length, 0);

      const dialogForm = new FakeForm({ method: 'dialog', action: '/ignored', target: '_blank' });
      h.submitHandler({ defaultPrevented: false, target: dialogForm, submitter: null, preventDefault() { throw new Error('dialog must not preventDefault'); } });
      assert.equal(dialogForm.getAttribute('target'), '_blank');
      assert.equal(h.swMsgs.length, 0);

      // (viii) <a> Shift+Click and middle-click auxclick: same-origin opens Portal popup, external passes through!
      const sameAnchor = new FakeAnchor({ href: '/secret/doc?x=1' }, true);
      let shiftPrev = false;
      h.clickHandler({
        defaultPrevented: false,
        button: 0,
        ctrlKey: false,
        metaKey: false,
        shiftKey: true,
        altKey: false,
        target: sameAnchor,
        composedPath: () => [sameAnchor],
        preventDefault: () => {
          shiftPrev = true;
        },
      });
      assert.equal(shiftPrev, true);
      assert.equal(
        h.openedCalls.pop().url,
        `${portalOrigin}/#n51?path=${encodeURIComponent('/secret/doc?x=1')}`
      );

      let auxPrev = false;
      h.auxclickHandler({
        defaultPrevented: false,
        button: 1,
        ctrlKey: false,
        metaKey: false,
        shiftKey: false,
        altKey: false,
        target: sameAnchor,
        composedPath: () => [sameAnchor],
        preventDefault: () => {
          auxPrev = true;
        },
      });
      assert.equal(auxPrev, true);
      assert.equal(
        h.openedCalls.pop().url,
        `${portalOrigin}/#n51?path=${encodeURIComponent('/secret/doc?x=1')}`
      );

      const extAnchor = new FakeAnchor({ href: 'https://external.example/page' }, true);
      let extAuxPrev = false;
      h.auxclickHandler({
        defaultPrevented: false,
        button: 1,
        ctrlKey: false,
        metaKey: false,
        shiftKey: false,
        altKey: false,
        target: extAnchor,
        composedPath: () => [extAnchor],
        preventDefault: () => {
          extAuxPrev = true;
        },
      });
      assert.equal(extAuxPrev, false);
      assert.equal(h.openedCalls.length, 0);

      // (ix) Empty `href=""` hyperlinks (<a href="" target="_blank|target=_top">, Shift/middle-click, detached a.click()):
      //      HTML §4.5.1 resolves `href=""` to `document.baseURI` — MUST NOT bypass nav_patch!
      const emptyHrefBlank = new FakeAnchor({ href: '', target: '_blank' }, true);
      let emptyBlankPrev = false;
      h.clickHandler({
        defaultPrevented: false,
        button: 0,
        ctrlKey: false,
        metaKey: false,
        shiftKey: false,
        altKey: false,
        target: emptyHrefBlank,
        composedPath: () => [emptyHrefBlank],
        preventDefault: () => {
          emptyBlankPrev = true;
        },
      });
      assert.equal(emptyBlankPrev, true, '<a href="" target="_blank"> must be intercepted');
      assert.equal(
        h.openedCalls.pop().url,
        `${portalOrigin}/#n51?path=${encodeURIComponent('/base/')}`
      );

      const emptyHrefTop = new FakeAnchor({ href: '', target: '_top' }, true);
      h.clickHandler({
        defaultPrevented: false,
        button: 0,
        ctrlKey: false,
        metaKey: false,
        shiftKey: false,
        altKey: false,
        target: emptyHrefTop,
        composedPath: () => [emptyHrefTop],
        preventDefault() {},
      });
      assert.equal(emptyHrefTop.getAttribute('target'), '_self', '<a href="" target="_top"> must neutralize _top');
      assert.equal(emptyHrefTop.getAttribute('href'), '', 'same-frame <a href=""> must not mutate href attr');

      const emptyHrefDetached = new FakeAnchor({ href: '', target: '_blank' }, false);
      emptyHrefDetached.click();
      assert.equal(
        h.openedCalls.pop().url,
        `${portalOrigin}/#n51?path=${encodeURIComponent('/base/')}`,
        'detached <a href="" target="_blank">.click() must open Portal popup'
      );

      // (x) window.open HTML §7.1.2.1 target precedence & §7.2.2.2 feature value parsing:
      h.fakeWin.open('/stay-self', '_self', 'noopener');
      assert.deepEqual(h.openedCalls.pop(), { url: '/stay-self', tgt: '_self', feat: 'noopener' });
      h.fakeWin.open('/stay-top', '_top', 'noopener');
      assert.deepEqual(h.openedCalls.pop(), { url: '/stay-top', tgt: '_self', feat: 'noopener' });
      h.fakeWin.open('/pane-no0', 'existingPane', 'noopener=0');
      assert.deepEqual(h.openedCalls.pop(), { url: '/pane-no0', tgt: 'existingPane', feat: 'noopener=0' });
      assert.deepEqual(h.swMsgs.pop(), { type: 'SW_EXPECT_CHILD_NAV', target: '/pane-no0', method: 'GET' });
      h.fakeWin.open('/pane-no', 'existingPane', 'noopener');
      assert.deepEqual(h.openedCalls.pop(), {
        url: `${portalOrigin}/#n51?path=${encodeURIComponent('/pane-no')}`,
        tgt: '_blank',
        feat: 'noopener',
      });

      // (xi) Back-to-back overlapping <form> submissions:
      //      (a) Tick-0 POST + Tick-1 POST: earlier timer MUST NOT restore rel/target prematurely!
      const rapidForm = new FakeForm({
        method: 'POST',
        action: '/rapid-1',
        target: '_blank',
        rel: 'noopener noreferrer',
      });
      h.submitHandler({ defaultPrevented: false, target: rapidForm, submitter: null, preventDefault() {} });
      assert.equal(rapidForm.getAttribute('target'), '_self');
      assert.equal(rapidForm.getAttribute('rel'), 'noopener');
      h.swMsgs.pop();
      await new Promise((r) => setTimeout(r, 0)); // Tick 1 (Tick-0's 2nd timer is now queued!)
      rapidForm.setAttribute('action', '/rapid-2');
      h.submitHandler({ defaultPrevented: false, target: rapidForm, submitter: null, preventDefault() {} });
      h.swMsgs.pop();
      await new Promise((r) => setTimeout(r, 0)); // Tick 2: Tick-0's restore runs here and MUST be a no-op!
      assert.equal(
        rapidForm.getAttribute('target'),
        '_self',
        'superseded Tick-0 timer must NOT restore target while Tick-1 submission is in flight'
      );
      assert.equal(
        rapidForm.getAttribute('rel'),
        'noopener',
        'superseded Tick-0 timer must NOT restore rel=noreferrer while Tick-1 submission is in flight'
      );
      await waitForCondition(
        () => rapidForm.getAttribute('target') === '_blank' && rapidForm.getAttribute('rel') === 'noopener noreferrer',
        1000,
        'Tick-1 timer restores rapidForm cleanly'
      );

      //      (b) Synchronous POST followed immediately by GET on same <form target="_blank">:
      //          GET MUST see true logical target="_blank" and open Portal popup (NOT leak into _self)!
      const morphForm = new FakeForm(
        { method: 'POST', action: '/morph-post', target: '_blank', rel: 'noopener noreferrer' },
        [['q', 'ok']]
      );
      morphForm.submit();
      h.swMsgs.pop();
      morphForm.setAttribute('method', 'GET');
      morphForm.setAttribute('action', '/morph-get');
      morphForm.submit();
      assert.equal(
        h.openedCalls.pop().url,
        `${portalOrigin}/#n51?path=${encodeURIComponent('/morph-get?q=ok')}`,
        'follow-up GET form.submit() before macrotask restore must read true logical target=_blank'
      );
      await waitForCondition(
        () => morphForm.getAttribute('target') === '_blank' && morphForm.getAttribute('rel') === 'noopener noreferrer',
        1000,
        'morphForm restored'
      );

      // 5B. Empty portalOrigin Fail-Closed fallback across ALL 4 entry points (NEVER opens bare sbx-* tab!)
      const fc = runHarness('');
      // (a) window.open
      fc.fakeWin.open('/fc-win', '_blank', 'noopener');
      fc.fakeWin.open(`${backendOrigin}/fc-named`, 'unmatchedWin', 'width=800');
      fc.fakeWin.open('/fc-existing-no', 'existingPane', 'noopener');
      fc.fakeWin.open('/fc-self-no', '_self', 'noopener');
      assert.deepEqual(fc.openedCalls, [
        { url: '/fc-win', tgt: '_self', feat: undefined },
        { url: '/fc-named', tgt: '_self', feat: undefined },
        { url: '/fc-existing-no', tgt: '_self', feat: undefined },
        { url: '/fc-self-no', tgt: '_self', feat: 'noopener' },
      ]);
      fc.openedCalls.length = 0;

      // (b) attached <a> click target="_blank" & auxclick
      const fcLink = new fc.FakeAnchor({ href: `${backendOrigin}/fc-a`, target: '_blank' }, true);
      let fcLinkPrev = false;
      fc.clickHandler({
        defaultPrevented: false,
        button: 0,
        ctrlKey: false,
        metaKey: false,
        shiftKey: false,
        altKey: false,
        target: fcLink,
        composedPath: () => [fcLink],
        preventDefault: () => {
          fcLinkPrev = true;
        },
      });
      assert.equal(fcLinkPrev, true);
      assert.deepEqual(fc.openedCalls.pop(), { url: '/fc-a', tgt: '_self', feat: undefined });

      let fcAuxPrev = false;
      fc.auxclickHandler({
        defaultPrevented: false,
        button: 1,
        ctrlKey: false,
        metaKey: false,
        shiftKey: false,
        altKey: false,
        target: fcLink,
        composedPath: () => [fcLink],
        preventDefault: () => {
          fcAuxPrev = true;
        },
      });
      assert.equal(fcAuxPrev, true);
      assert.deepEqual(fc.openedCalls.pop(), { url: '/fc-a', tgt: '_self', feat: undefined });

      // (c) detached a.click() (including empty href="")
      const fcDetached = new fc.FakeAnchor({ href: `${backendOrigin}/fc-det`, target: '_blank' }, false);
      fcDetached.click();
      assert.deepEqual(fc.nativeAnchorClicks.pop(), { href: '/fc-det', target: '_self' });
      const fcDetachedEmpty = new fc.FakeAnchor({ href: '', target: '_blank' }, false);
      fcDetachedEmpty.click();
      assert.deepEqual(fc.nativeAnchorClicks.pop(), { href: '', target: '_self' });
      assert.equal(fc.openedCalls.length, 0);

      // (d) <form method="GET" target="_blank">: pre-check avoids calling FormData, falls back to temp _self!
      const fdBeforeFc = fc.getFormDataCalls();
      const fcGetForm = new fc.FakeForm({ method: 'GET', action: '/fc-get', target: '_blank' }, [['a', '1']]);
      let fcGetPrev = false;
      fc.submitHandler({
        defaultPrevented: false,
        target: fcGetForm,
        submitter: null,
        preventDefault: () => {
          fcGetPrev = true;
        },
      });
      assert.equal(fcGetPrev, false, 'Fail-Closed GET fallback must let native _self submit proceed');
      assert.equal(fc.getFormDataCalls(), fdBeforeFc, 'pre-check must avoid constructing FormData before native _self fallback');
      assert.equal(fcGetForm.getAttribute('target'), '_self');
      await waitForCondition(() => fcGetForm.getAttribute('target') === '_blank', 1000, 'fcGetForm restored');
      assert.equal(fcGetForm.getAttribute('target'), '_blank');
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
      if (savedAnchor === undefined) delete globalThis.HTMLAnchorElement;
      else globalThis.HTMLAnchorElement = savedAnchor;
      if (savedForm === undefined) delete globalThis.HTMLFormElement;
      else globalThis.HTMLFormElement = savedForm;
      if (savedIfr === undefined) delete globalThis.HTMLIFrameElement;
      else globalThis.HTMLIFrameElement = savedIfr;
      if (savedHist === undefined) delete globalThis.history;
      else globalThis.history = savedHist;
      globalThis.FormData = savedFD;
    }
  }
});

test('v5.1 Sweep F-V51-04: VirtualWebSocket silent pagehide unload (HTML §7.1.6) & pending getReady() orphan guard', async () => {
  const wsPatchMod = await loadTsModule('web/src/patch/ws_client_patch.ts');
  const swOrigin = 'https://sbx-ws51.sandbox.example.net';
  const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
  const origWS = globalThis.WebSocket;
  const openPorts = [];

  try {
    const locObj = { origin: swOrigin, href: `${swOrigin}/app`, pathname: '/app', search: '', hash: '' };
    Object.defineProperty(globalThis, 'location', { configurable: true, value: locObj });

    const pagehideListeners = [];
    let openDeltaNet = 0;
    const postedToSw = [];
    let controller = {
      postMessage(msg, ports) {
        postedToSw.push({ msg, port: ports?.[0] });
        if (ports?.[0]) openPorts.push(ports[0]);
      },
    };
    let resolveReady = null;
    const readyPromise = new Promise((r) => {
      resolveReady = r;
    });

    const mockWin = {
      location: locObj,
      document: { baseURI: locObj.href },
      WebSocket: class DummyNativeWS {},
      EventTarget,
      Event,
      MessageEvent,
      CloseEvent:
        typeof CloseEvent === 'function'
          ? CloseEvent
          : class PolyCloseEvent extends Event {
              constructor(type, init = {}) {
                super(type);
                this.code = init.code ?? 1000;
                this.reason = init.reason ?? '';
                this.wasClean = Boolean(init.wasClean);
              }
            },
      DOMException,
      Blob,
      ArrayBuffer,
      addEventListener(type, fn) {
        if (type === 'pagehide') pagehideListeners.push(fn);
      },
      removeEventListener() {},
    };

    const handle = wsPatchMod.installVirtualWebSocket(
      { nodeId: 'ws51', portalOrigin: 'https://portal.example', backendOrigin: 'http://192.0.2.52:8080', initCookies: [] },
      {
        getController: () => controller,
        getReady: () => readyPromise,
        addMessageListener() {},
      },
      () => ({ list: [], maxSeq: 0 }),
      () => {},
      () => {},
      {
        targetWin: mockWin,
        ownerWin: mockWin,
        onOpenCountChange: (d) => {
          openDeltaNet += d;
        },
      }
    );

    // 1. Open WebSocket -> pagehide sends WS_CLOSE(1001), closes port, drops active count to 0,
    //    and dispatches ZERO synchronous or microtask close/error events!
    const ws1 = new mockWin.WebSocket('/ws-live');
    assert.equal(handle.getOpenSocketCount(), 1);
    assert.equal(openDeltaNet, 1);
    const p1 = postedToSw[0].port;
    const peerMsgs = [];
    p1.onmessage = (ev) => peerMsgs.push(ev.data);
    p1.start?.();
    p1.postMessage({ type: 'WS_OPEN', protocol: '' });
    await waitForCondition(() => ws1.readyState === 1, 2000, 'ws1 OPEN');

    const unloadEvents = [];
    ws1.onclose = () => unloadEvents.push('onclose');
    ws1.onerror = () => unloadEvents.push('onerror');
    ws1.addEventListener('close', () => unloadEvents.push('listener:close'));
    ws1.addEventListener('error', () => unloadEvents.push('listener:error'));

    for (const fn of pagehideListeners) fn();
    assert.equal(ws1.readyState, 3, 'pagehide must transition VirtualWebSocket to CLOSED');
    assert.equal(handle.getOpenSocketCount(), 0, 'pagehide must clear openSockets');
    assert.equal(openDeltaNet, 0, 'pagehide must decrement onOpenCountChange');
    assert.deepEqual(unloadEvents, [], 'F-V51-04: pagehide MUST NOT dispatch synchronous close/error events');
    await waitForCondition(() => peerMsgs.some((m) => m.type === 'WS_CLOSE'), 2000, 'WS_CLOSE(1001) sent to SW');
    assert.deepEqual(
      peerMsgs.find((m) => m.type === 'WS_CLOSE'),
      { type: 'WS_CLOSE', code: 1001, reason: 'page unloading' }
    );
    await flushMicrotasks();
    await flushEventLoop();
    assert.deepEqual(unloadEvents, [], 'F-V51-04: pagehide MUST NOT dispatch delayed close/error events either');

    // 2. Pending getReady() guard: unloading BEFORE getReady() resolves MUST NOT send an orphan SW_WS_OPEN!
    controller = null;
    const orphanPosts = [];
    const wsRace = new mockWin.WebSocket('/ws-orphan');
    assert.equal(handle.getOpenSocketCount(), 1);
    const raceEvents = [];
    wsRace.onclose = () => raceEvents.push('close');
    for (const fn of pagehideListeners) fn();
    assert.equal(wsRace.readyState, 3);
    assert.equal(handle.getOpenSocketCount(), 0);
    assert.deepEqual(raceEvents, []);
    resolveReady({
      active: {
        postMessage(msg, ports) {
          orphanPosts.push(msg);
          ports?.[0]?.close?.();
        },
      },
    });
    await flushMicrotasks();
    await flushEventLoop();
    assert.deepEqual(orphanPosts, [], 'unloading while getReady() is pending MUST NOT send orphan SW_WS_OPEN');

    // 2b. Synchronous ws.close() while getController() === null and getReady() is ALREADY resolved:
    //     readyState is CLOSING (2) when getReady().then(dispatchToSW) runs BEFORE finalizeClose microtask!
    //     dispatchToSW MUST guard `closeQueued || readyState !== CONNECTING` and send ZERO orphan SW_WS_OPEN!
    const syncAbortPosts = [];
    const handleResolvedReady = wsPatchMod.installVirtualWebSocket(
      { nodeId: 'ws51', portalOrigin: 'https://portal.example', backendOrigin: 'http://192.0.2.52:8080', initCookies: [] },
      {
        getController: () => null,
        getReady: () =>
          Promise.resolve({
            active: {
              postMessage(msg, ports) {
                syncAbortPosts.push(msg);
                ports?.[0]?.close?.();
              },
            },
          }),
        addMessageListener() {},
      },
      () => ({ list: [], maxSeq: 0 }),
      () => {},
      () => {},
      { targetWin: mockWin, ownerWin: mockWin }
    );
    const wsSyncAbort = new mockWin.WebSocket('/ws-sync-abort');
    wsSyncAbort.close();
    assert.equal(wsSyncAbort.readyState, 2, 'ws.close() synchronously enters CLOSING before microtask finalizeClose');
    await flushMicrotasks();
    await flushEventLoop();
    assert.equal(wsSyncAbort.readyState, 3);
    assert.equal(handleResolvedReady.getOpenSocketCount(), 0);
    assert.deepEqual(
      syncAbortPosts,
      [],
      'synchronous ws.close() while getReady() is already resolved MUST NOT send orphan SW_WS_OPEN'
    );
    // Restore original mockWin.WebSocket bound to `handle` for control test #3 below:
    wsPatchMod.installVirtualWebSocket(
      { nodeId: 'ws51', portalOrigin: 'https://portal.example', backendOrigin: 'http://192.0.2.52:8080', initCookies: [] },
      {
        getController: () => controller,
        getReady: () => readyPromise,
        addMessageListener() {},
      },
      () => ({ list: [], maxSeq: 0 }),
      () => {},
      () => {},
      { targetWin: mockWin, ownerWin: mockWin }
    );

    // 3. Control: normal ws.close() and remote WS_CLOSE still dispatch CloseEvent normally!
    const ctrlPosts = [];
    controller = {
      postMessage(msg, ports) {
        ctrlPosts.push({ msg, port: ports?.[0] });
        if (ports?.[0]) openPorts.push(ports[0]);
      },
    };
    const wsNormal = new mockWin.WebSocket('/ws-normal');
    const normalClose = new Promise((r) => {
      wsNormal.onclose = (ev) => r({ code: ev.code, reason: ev.reason, wasClean: ev.wasClean });
    });
    const pNorm = ctrlPosts[0].port;
    pNorm.postMessage({ type: 'WS_OPEN', protocol: '' });
    await waitForCondition(() => wsNormal.readyState === 1, 2000, 'wsNormal OPEN');
    pNorm.postMessage({ type: 'WS_CLOSE', code: 1000, reason: 'bye', wasClean: true });
    assert.deepEqual(await normalClose, { code: 1000, reason: 'bye', wasClean: true });

    const wsAbort = new mockWin.WebSocket('/ws-abort');
    const abortClose = new Promise((r) => {
      wsAbort.onclose = (ev) => r({ code: ev.code, wasClean: ev.wasClean });
    });
    wsAbort.close();
    assert.deepEqual(await abortClose, { code: 1006, wasClean: false });
  } finally {
    for (const p of openPorts) {
      try {
        p.close();
      } catch {
        // ignore
      }
    }
    globalThis.WebSocket = origWS;
    if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
    else delete globalThis.location;
  }
});
