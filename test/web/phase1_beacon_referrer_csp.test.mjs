import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop } from './_helpers.mjs';

const [
  beaconMod,
  fetchXhrMod,
  cookieMod,
  childMod,
  navMod,
  guardMod,
  respHeadersMod,
  gatewayPagesMod,
  fetchAuthMod,
  sessionRegMod,
  htmlMod,
] = await Promise.all([
  loadTsModule('web/src/patch/beacon_patch.ts'),
  loadTsModule('web/src/patch/fetch_xhr_patch.ts'),
  loadTsModule('web/src/patch/cookie_patch.ts'),
  loadTsModule('web/src/patch/child_iframe_patch.ts'),
  loadTsModule('web/src/patch/nav_patch.ts'),
  loadTsModule('web/src/patch/form_referrer_guard.ts'),
  loadTsModule('web/src/sw/response_headers.ts'),
  loadTsModule('web/src/sw/gateway_pages.ts'),
  loadTsModule('web/src/sw/fetch_auth.ts'),
  loadTsModule('web/src/sw/session_registry.ts'),
  loadTsModule('web/src/sw/html_injector.ts'),
]);

const SANDBOX_ORIGIN = 'https://sbx-a1b2c3.sandbox.example';
const PORTAL_ORIGIN = 'https://portal.example';
const BACKEND_ORIGIN = 'http://192.0.2.10:8080';

function makePatchCfg(overrides = {}) {
  return {
    nodeId: 'demo-node',
    portalOrigin: PORTAL_ORIGIN,
    backendOrigin: BACKEND_ORIGIN,
    initCookies: [],
    ...overrides,
  };
}

function createFakeNavigatorWindow(origin = SANDBOX_ORIGIN, href = `${SANDBOX_ORIGIN}/app/index.html`) {
  const nativeBeaconCalls = [];
  class FakeNavigator {
    sendBeacon(url, data) {
      nativeBeaconCalls.push({ self: this, url, data, argCount: arguments.length });
      return true;
    }
  }
  const nav = new FakeNavigator();
  const win = {
    origin,
    location: { origin, href },
    document: { baseURI: href },
    Navigator: FakeNavigator,
    navigator: nav,
    fetch: () => Promise.resolve(new Response('ok', { status: 200 })),
    closed: false,
  };
  return { win, nav, FakeNavigator, nativeBeaconCalls };
}

function createMockElement(tagName, initialAttrs = {}, ownerDoc = null) {
  const attrs = new Map();
  for (const [k, v] of Object.entries(initialAttrs)) {
    attrs.set(k.toLowerCase(), String(v));
  }
  const el = {
    tagName: tagName.toUpperCase(),
    nodeName: tagName.toUpperCase(),
    namespaceURI: 'http://www.w3.org/1999/xhtml',
    ownerDocument: ownerDoc,
    isConnected: true,
    children: [],
    getAttribute(name) {
      const k = String(name).toLowerCase();
      return attrs.has(k) ? attrs.get(k) : null;
    },
    setAttribute(name, value) {
      attrs.set(String(name).toLowerCase(), String(value));
    },
    removeAttribute(name) {
      attrs.delete(String(name).toLowerCase());
    },
    hasAttribute(name) {
      return attrs.has(String(name).toLowerCase());
    },
    appendChild(child) {
      child.isConnected = true;
      child.parentNode = el;
      el.children.push(child);
      return child;
    },
    remove() {
      el.isConnected = false;
      if (el.parentNode) {
        const idx = el.parentNode.children.indexOf(el);
        if (idx >= 0) el.parentNode.children.splice(idx, 1);
      }
    },
  };
  return el;
}

function createMockDocument(metas = []) {
  const doc = {
    baseURI: `${SANDBOX_ORIGIN}/page`,
    head: null,
    documentElement: null,
    createElement(tag) {
      return createMockElement(tag, {}, doc);
    },
    querySelectorAll(selector) {
      if (selector !== 'meta[name]') return [];
      const out = [];
      const visit = (node) => {
        if (!node) return;
        if (node.tagName === 'META' && node.hasAttribute('name')) {
          out.push(node);
        }
        for (const c of node.children || []) visit(c);
      };
      visit(doc.head);
      visit(doc.documentElement);
      return out;
    },
  };
  doc.head = createMockElement('head', {}, doc);
  doc.documentElement = createMockElement('html', {}, doc);
  for (const m of metas) {
    const el = createMockElement('meta', m, doc);
    doc.head.appendChild(el);
  }
  return doc;
}

// ============================================================================
// WC-01: W3C Beacon §3.1, URL rewrite, CookieMirror inline sync, Gecko keepalive,
//        zero-leak about:blank/srcdoc child iframe delegation & cross-origin passthrough
// ============================================================================

test('WC-01: W3C Beacon §3.1 validation (URL, ReadableStream, SharedArrayBuffer, 64 KiB quota, in-flight accounting)', async () => {
  const { win, nav, FakeNavigator, nativeBeaconCalls } = createFakeNavigatorWindow();
  const fetchCalls = [];
  const pendingResolvers = [];
  const fakeFetch = (url, init) => {
    fetchCalls.push({ url, init });
    return new Promise((resolve) => {
      pendingResolvers.push(resolve);
    });
  };

  const restore = beaconMod.installBeaconPatch(makePatchCfg(), {
    targetWin: win,
    parentWin: win,
    fetchImpl: fakeFetch,
  });

  try {
    // Illegal receiver and missing arguments throw TypeError per WebIDL.
    assert.throws(() => FakeNavigator.prototype.sendBeacon.call({}, '/api/x'), TypeError);
    assert.throws(() => nav.sendBeacon(), TypeError);

    // Invalid URL and non-HTTP(S) schemes throw TypeError synchronously.
    assert.throws(() => nav.sendBeacon('http://[invalid'), TypeError);
    assert.throws(() => nav.sendBeacon('javascript:alert(1)', 'x'), TypeError);
    assert.throws(() => nav.sendBeacon('data:text/plain,hello', 'x'), TypeError);
    assert.throws(() => nav.sendBeacon('blob:https://sbx-a1b2c3.sandbox.example/123', 'x'), TypeError);
    assert.throws(() => nav.sendBeacon('ftp://192.0.2.1/file', 'x'), TypeError);

    // ReadableStream rejected synchronously on BOTH same-origin and cross-origin targets.
    const stream = new ReadableStream({ start(c) { c.close(); } });
    assert.throws(() => nav.sendBeacon('/api/beacon', stream), TypeError);
    assert.throws(() => nav.sendBeacon('https://external.example/collect', stream), TypeError);
    const crossRealmStream = {
      getReader() {},
      pipeThrough() {},
    };
    assert.throws(() => nav.sendBeacon('/api/beacon', crossRealmStream), TypeError);

    // SharedArrayBuffer / view backed by SharedArrayBuffer rejected synchronously.
    if (typeof SharedArrayBuffer === 'function') {
      const sab = new SharedArrayBuffer(16);
      assert.throws(() => nav.sendBeacon('/api/beacon', sab), TypeError);
      assert.throws(() => nav.sendBeacon('/api/beacon', new Uint8Array(sab)), TypeError);
    }

    // Exact 64 KiB boundary: 65537B string / multi-byte UTF-8 / Uint8Array / Blob / URLSearchParams / FormData -> false.
    assert.equal(nav.sendBeacon('/api/over-str', 'a'.repeat(65_537)), false);
    assert.equal(nav.sendBeacon('/api/over-utf8', '中'.repeat(22_000)), false); // 66,000 UTF-8 bytes
    assert.equal(nav.sendBeacon('/api/over-u8', new Uint8Array(65_537)), false);
    assert.equal(nav.sendBeacon('/api/over-ab', new ArrayBuffer(65_537)), false);
    assert.equal(nav.sendBeacon('/api/over-blob', new Blob([new Uint8Array(65_537)])), false);
    assert.equal(
      nav.sendBeacon('/api/over-usp', new URLSearchParams({ p: 'x'.repeat(65_536) })),
      false
    );
    const bigFd = new FormData();
    bigFd.append('field', 'x'.repeat(65_536));
    assert.equal(nav.sendBeacon('/api/over-fd', bigFd), false);
    assert.equal(fetchCalls.length, 0, 'rejected >64 KiB beacons must dispatch zero fetches');

    // Exact 65536B succeeds and consumes in-flight quota; concurrent 1B beacon fails until first settles.
    assert.equal(nav.sendBeacon('/api/exact-64k', 'a'.repeat(65_536)), true);
    assert.equal(fetchCalls.length, 1);
    assert.equal(fetchCalls[0].url, `${SANDBOX_ORIGIN}/api/exact-64k`);
    assert.equal(fetchCalls[0].init.method, 'POST');
    assert.equal(fetchCalls[0].init.credentials, 'include');
    assert.equal(fetchCalls[0].init.keepalive, true);
    assert.equal(nav.sendBeacon('/api/while-full', 'z'), false, 'in-flight quota must block overflow');

    // Once the first fetch settles, quota is released and subsequent beacons succeed.
    pendingResolvers.shift()(new Response(null, { status: 204 }));
    await flushEventLoop();
    assert.equal(nav.sendBeacon('/api/after-settle', 'ok'), true);
    assert.equal(fetchCalls.length, 2);

    // backendOrigin is rewritten to sandboxOrigin and routed via fetchImpl (NOT native sendBeacon).
    assert.equal(nav.sendBeacon(`${BACKEND_ORIGIN}/api/telemetry?v=1`, 'evt=1'), true);
    assert.equal(fetchCalls.length, 3);
    assert.equal(fetchCalls[2].url, `${SANDBOX_ORIGIN}/api/telemetry?v=1`);
    assert.equal(nativeBeaconCalls.length, 0);

    // True cross-origin passes straight through to native origSendBeacon with ZERO fetch calls.
    assert.equal(nav.sendBeacon('https://analytics.external.example/collect', 'ping'), true);
    assert.equal(fetchCalls.length, 3, 'cross-origin beacon must not call gateway fetch');
    assert.equal(nativeBeaconCalls.length, 1);
    assert.equal(nativeBeaconCalls[0].url, 'https://analytics.external.example/collect');
    assert.equal(nativeBeaconCalls[0].data, 'ping');
    assert.equal(nativeBeaconCalls[0].self, nav);

    // Security negative (WebIDL single coercion / TOCTOU): stateful url.toString() MUST be
    // coerced exactly once so cross-origin passthrough can never switch to a same-origin URL.
    let mainToStringCalls = 0;
    const statefulMainUrl = {
      toString() {
        mainToStringCalls += 1;
        return mainToStringCalls === 1
          ? 'https://external.example/bait'
          : '/api/beacon?from=toctou-leak';
      },
    };
    assert.equal(nav.sendBeacon(statefulMainUrl, 'toctou'), true);
    assert.equal(mainToStringCalls, 1, 'main window sendBeacon must coerce url exactly once');
    assert.equal(nativeBeaconCalls.length, 2);
    assert.equal(nativeBeaconCalls[1].url, 'https://external.example/bait');
    assert.equal(fetchCalls.length, 3);

    // Settle remaining fetches.
    while (pendingResolvers.length > 0) {
      pendingResolvers.shift()(new Response('ok', { status: 200 }));
    }
    await flushEventLoop();
  } finally {
    restore();
  }

  // Restore cleanly returns Navigator.prototype.sendBeacon to native implementation.
  nav.sendBeacon('/api/after-restore', 'raw');
  assert.equal(nativeBeaconCalls.length, 3);
});

test('WC-01: Integration with installFetchAndXhrPatch (inline X-P2P-Cookie-Mutations, Gecko keepalive:false, zero unhandledRejection)', async () => {
  const prevWindow = globalThis.window;
  const prevDocument = globalThis.document;
  const prevLocation = globalThis.location;
  const prevNavigatorCtor = globalThis.Navigator;

  const rawFetchCalls = [];
  let rejectNextFetch = false;
  class MockNavigator {
    sendBeacon() {
      throw new Error('native sendBeacon must NOT be called for same-origin / backendOrigin');
    }
  }
  const mockNav = new MockNavigator();
  const mockLoc = {
    origin: SANDBOX_ORIGIN,
    protocol: 'https:',
    hostname: 'sbx-a1b2c3.sandbox.example',
    pathname: '/dash',
    href: `${SANDBOX_ORIGIN}/dash`,
  };
  const mockDoc = {
    baseURI: `${SANDBOX_ORIGIN}/dash`,
    addEventListener() {},
    removeEventListener() {},
  };
  const mockWin = {
    origin: SANDBOX_ORIGIN,
    location: mockLoc,
    document: mockDoc,
    Navigator: MockNavigator,
    navigator: mockNav,
    addEventListener() {},
    removeEventListener() {},
    fetch(url, init) {
      rawFetchCalls.push({ url: String(url), init });
      if (rejectNextFetch) {
        rejectNextFetch = false;
        return Promise.reject(new TypeError('network down'));
      }
      return Promise.resolve(new Response('ok', { status: 200 }));
    },
  };

  let unhandled = null;
  const onUnhandled = (err) => {
    unhandled = err;
  };
  process.on('unhandledRejection', onUnhandled);

  globalThis.window = mockWin;
  globalThis.document = mockDoc;
  globalThis.location = mockLoc;
  globalThis.Navigator = MockNavigator;

  try {
    const cfg = makePatchCfg();
    const cookieState = cookieMod.installCookiePatch(cfg, null, () => {});
    fetchXhrMod.installFetchAndXhrPatch(cfg, cookieState, () => {}, {
      stripSameOriginKeepalive: true, // Simulate Firefox/Gecko!
    });
    const gatewayFetch = mockWin.fetch.bind(mockWin);
    const restoreBeacon = beaconMod.installBeaconPatch(cfg, {
      targetWin: mockWin,
      parentWin: mockWin,
      fetchImpl: gatewayFetch,
    });

    try {
      // Mutate document.cookie immediately before sendBeacon (reproduces Chrome CookieMirror race!).
      mockDoc.cookie = 'bc=77; path=/';
      assert.equal(mockNav.sendBeacon(`${BACKEND_ORIGIN}/api/beacon`, 'hello-gecko'), true);
      await flushEventLoop();

      assert.equal(rawFetchCalls.length, 1);
      assert.equal(rawFetchCalls[0].url, '/api/beacon');
      assert.equal(rawFetchCalls[0].init.keepalive, false, 'Gecko must downgrade keepalive to false');
      const hdrs = new Headers(rawFetchCalls[0].init.headers);
      assert.ok(hdrs.get('x-p2p-cookie-mutations'), 'must inline X-P2P-Cookie-Mutations synchronously');
      assert.equal(hdrs.get('x-p2p-body-length'), '11', 'must attach exact X-P2P-Body-Length');

      // Rejected fetch must never emit an unhandledRejection and must release quota cleanly.
      rejectNextFetch = true;
      assert.equal(mockNav.sendBeacon('/api/fail', 'a'.repeat(65_536)), true);
      await flushEventLoop();
      assert.equal(unhandled, null, 'rejected beacon fetch must not emit unhandledRejection');
      assert.equal(mockNav.sendBeacon('/api/recover', 'a'.repeat(65_536)), true, 'quota must be released after rejection');
      await flushEventLoop();
    } finally {
      restoreBeacon();
    }
  } finally {
    process.off('unhandledRejection', onUnhandled);
    globalThis.window = prevWindow;
    globalThis.document = prevDocument;
    globalThis.location = prevLocation;
    globalThis.Navigator = prevNavigatorCtor;
  }
});

test('WC-01: about:blank child iframe Navigator.prototype.sendBeacon delegates to parent fetch (zero signaling leak) & preserves cross-origin passthrough', async () => {
  const { win: rootWin, nativeBeaconCalls: rootNativeBeacons } = createFakeNavigatorWindow(
    SANDBOX_ORIGIN,
    `${SANDBOX_ORIGIN}/app/`
  );
  const parentFetchCalls = [];
  const gatewayFetch = (url, init) => {
    parentFetchCalls.push({ url, init });
    return Promise.resolve(new Response(null, { status: 204 }));
  };
  rootWin.fetch = gatewayFetch;
  rootWin.addEventListener = () => {};
  rootWin.removeEventListener = () => {};
  rootWin.document.addEventListener = () => {};
  rootWin.document.removeEventListener = () => {};

  const { win: childWin, nav: childNav, nativeBeaconCalls: childNativeBeacons } =
    createFakeNavigatorWindow(SANDBOX_ORIGIN, 'about:blank');
  childWin.document = {
    baseURI: `${SANDBOX_ORIGIN}/app/`,
    addEventListener() {},
    removeEventListener() {},
  };
  childWin.addEventListener = () => {};
  childWin.removeEventListener = () => {};

  class MockIframe {
    get contentWindow() {
      return childWin;
    }
    get contentDocument() {
      return childWin.document;
    }
  }
  rootWin.HTMLIFrameElement = MockIframe;

  const stubCookieState = {
    attachToWindow: () => ({ detach() {}, restore() {} }),
    getUnsyncedMutationsPayload: () => ({ b64: '', maxSeq: 0, list: [] }),
    pruneUnsyncedUpTo() {},
    applyDeltas() {},
  };

  const quota = beaconMod.createBeaconQuotaTracker();
  childMod.installChildIframePatch(makePatchCfg(), {
    parentWin: rootWin,
    swHandle: null,
    cookieState: stubCookieState,
    notifyPortalSwEvicted: () => {},
    stubServiceWorker: () => () => {},
    gatewayFetch,
    beaconQuota: quota,
  });

  // Accessing contentWindow installs the child realm bridge synchronously.
  const ifr = new MockIframe();
  assert.equal(ifr.contentWindow, childWin);

  // Same-origin & backendOrigin beacons from about:blank delegate to parent gatewayFetch (ZERO child native calls!).
  assert.equal(childNav.sendBeacon('/api/beacon?from=blank', 'blank-payload'), true);
  assert.equal(childNav.sendBeacon(`${BACKEND_ORIGIN}/api/beacon?from=blank-backend`, 'b2'), true);
  assert.equal(parentFetchCalls.length, 2);
  assert.equal(parentFetchCalls[0].url, `${SANDBOX_ORIGIN}/api/beacon?from=blank`);
  assert.equal(parentFetchCalls[1].url, `${SANDBOX_ORIGIN}/api/beacon?from=blank-backend`);
  assert.equal(childNativeBeacons.length, 0, 'about:blank same-origin beacon must NEVER hit native sendBeacon');
  assert.equal(rootNativeBeacons.length, 0);

  // Cross-origin beacon from about:blank passes straight to child's native sendBeacon.
  assert.equal(childNav.sendBeacon('https://external.example/collect', 'ext-child'), true);
  assert.equal(parentFetchCalls.length, 2);
  assert.equal(childNativeBeacons.length, 1);
  assert.equal(childNativeBeacons[0].url, 'https://external.example/collect');

  // Security negative (TOCTOU in about:blank child iframe): stateful url.toString() must coerce
  // strictly once so it cannot flip from cross-origin to same-origin and leak to Signal!
  let childToStringCalls = 0;
  const statefulChildUrl = {
    toString() {
      childToStringCalls += 1;
      return childToStringCalls === 1
        ? 'https://external.example/bait-child'
        : '/api/beacon?from=child-toctou-leak';
    },
  };
  assert.equal(childNav.sendBeacon(statefulChildUrl, 'c-toctou'), true);
  assert.equal(childToStringCalls, 1, 'about:blank child sendBeacon must coerce url exactly once');
  assert.equal(childNativeBeacons.length, 2);
  assert.equal(childNativeBeacons[1].url, 'https://external.example/bait-child');
  assert.equal(parentFetchCalls.length, 2);

  // Teardown cleanly restores child Navigator.prototype.sendBeacon.
  const ctrl = childWin[childMod.CHILD_BRIDGE_KEY];
  assert.ok(ctrl && typeof ctrl.teardown === 'function');
  ctrl.teardown();
  childNav.sendBeacon('/api/after-teardown', 'native-again');
  assert.equal(childNativeBeacons.length, 3);
  await flushEventLoop();
});

// ============================================================================
// WC-02: Referrer-Policy §8.1 normalization, <form rel="noreferrer"> & <meta name="referrer">
//        guards across all same-origin POST targets, and 403 card frame-ancestors + COI
// ============================================================================

test('WC-02: W3C Referrer Policy §8.1 comma-list & multi-header normalization in response_headers.ts', () => {
  assert.equal(respHeadersMod.parseEffectiveHttpReferrerPolicy(['no-referrer']), 'no-referrer');
  assert.equal(respHeadersMod.parseEffectiveHttpReferrerPolicy(['NO-REFERRER']), 'no-referrer');
  assert.equal(
    respHeadersMod.parseEffectiveHttpReferrerPolicy(['origin, no-referrer']),
    'no-referrer'
  );
  assert.equal(
    respHeadersMod.parseEffectiveHttpReferrerPolicy(['no-referrer, unknown-future-token']),
    'no-referrer'
  );
  assert.equal(
    respHeadersMod.parseEffectiveHttpReferrerPolicy(['origin', 'no-referrer']),
    'no-referrer'
  );
  assert.equal(
    respHeadersMod.parseEffectiveHttpReferrerPolicy(['no-referrer, strict-origin']),
    'strict-origin'
  );
  assert.equal(
    respHeadersMod.parseEffectiveHttpReferrerPolicy(['no-referrer', 'strict-origin-when-cross-origin']),
    'strict-origin-when-cross-origin'
  );
  assert.equal(
    respHeadersMod.parseEffectiveHttpReferrerPolicy(['never']),
    '',
    'legacy meta token "never" is not a valid HTTP Referrer-Policy token per W3C §8.1'
  );

  // buildSafeResponseHeaders rewrites effective `no-referrer` -> `same-origin` across all forms.
  for (const fields of [
    [{ name: 'Referrer-Policy', value: 'no-referrer' }],
    [{ name: 'Referrer-Policy', value: 'origin, NO-REFERRER, future-policy' }],
    [
      { name: 'Referrer-Policy', value: 'strict-origin' },
      { name: 'Referrer-Policy', value: 'no-referrer' },
    ],
    [], // missing defaults to same-origin
  ]) {
    const { headers } = respHeadersMod.buildSafeResponseHeaders(fields, {
      stripContentLength: false,
    });
    assert.equal(
      headers.get('referrer-policy'),
      'same-origin',
      `expected same-origin for ${JSON.stringify(fields)}`
    );
  }

  // Policies whose effective W3C §8.1 value is NOT `no-referrer` stay preserved.
  const keepStrict = respHeadersMod.buildSafeResponseHeaders(
    [{ name: 'Referrer-Policy', value: 'no-referrer, strict-origin' }],
    { stripContentLength: false }
  );
  assert.equal(keepStrict.headers.get('referrer-policy'), 'no-referrer, strict-origin');

  const keepMulti = respHeadersMod.buildSafeResponseHeaders(
    [
      { name: 'Referrer-Policy', value: 'no-referrer' },
      { name: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
    ],
    { stripContentLength: false }
  );
  assert.equal(
    keepMulti.headers.get('referrer-policy'),
    'no-referrer, strict-origin-when-cross-origin'
  );
});

test('WC-02: form_referrer_guard lifts rel="noreferrer" & <meta name="referrer" content="no-referrer|never|none"> with two-turn restore', async () => {
  assert.equal(guardMod.parseMetaReferrerPolicyValue('no-referrer'), 'no-referrer');
  assert.equal(guardMod.parseMetaReferrerPolicyValue('  NEVER  '), 'no-referrer');
  assert.equal(guardMod.parseMetaReferrerPolicyValue('NONE'), 'no-referrer');
  assert.equal(guardMod.parseMetaReferrerPolicyValue('default'), 'no-referrer-when-downgrade');
  assert.equal(guardMod.parseMetaReferrerPolicyValue('always'), 'unsafe-url');
  assert.equal(guardMod.parseMetaReferrerPolicyValue('origin-when-crossorigin'), 'origin-when-cross-origin');
  assert.equal(guardMod.parseMetaReferrerPolicyValue(''), null);
  assert.equal(guardMod.parseMetaReferrerPolicyValue('invalid-policy'), null);

  const attrOps = {
    getAttr: (el, name) => (el ? el.getAttribute(name) : null),
    setAttr: (el, name, val) => el.setAttribute(name, val),
    removeAttr: (el, name) => el.removeAttribute(name),
    getNamespaceUri: (el) => el.namespaceURI,
  };
  const tempAttrs = guardMod.createTempAttrManager(attrOps);

  // Case 1: <meta name="REFERRER" content="NEVER"> + <form rel="noopener noreferrer">
  const doc1 = createMockDocument([
    { name: 'referrer', content: 'origin' },
    { name: 'REFERRER', content: '  NEVER  ' },
    { name: 'referrer', content: 'bogus-ignored' },
  ]);
  const form1 = createMockElement('form', { method: 'POST', rel: 'noopener noreferrer' }, doc1);
  guardMod.applySameOriginPostGuards({ form: form1, attrOps, tempAttrs });

  assert.equal(form1.getAttribute('rel'), 'noopener', 'must strip only noreferrer');
  assert.equal(
    doc1.head.children[1].getAttribute('content'),
    'same-origin',
    'must temporarily lift effective NEVER meta to same-origin'
  );
  // Single macrotask turn must NOT restore yet (Gecko async submit safety).
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(form1.getAttribute('rel'), 'noopener');
  assert.equal(doc1.head.children[1].getAttribute('content'), 'same-origin');
  // Second macrotask turn restores exact original values!
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(form1.getAttribute('rel'), 'noopener noreferrer');
  assert.equal(doc1.head.children[1].getAttribute('content'), '  NEVER  ');

  // Case 2: Multiple meta tags where last valid is `origin` -> must NOT mutate!
  const doc2 = createMockDocument([
    { name: 'referrer', content: 'no-referrer' },
    { name: 'referrer', content: 'origin' },
  ]);
  const form2 = createMockElement('form', { method: 'POST' }, doc2);
  guardMod.applySameOriginPostGuards({ form: form2, attrOps, tempAttrs });
  assert.equal(doc2.head.children[0].getAttribute('content'), 'no-referrer');
  assert.equal(doc2.head.children[1].getAttribute('content'), 'origin');

  // Case 3: Rapid back-to-back submissions coalesce via generation guard without premature restore.
  const doc3 = createMockDocument([{ name: 'referrer', content: 'no-referrer' }]);
  const form3 = createMockElement('form', { method: 'POST', rel: 'noreferrer' }, doc3);
  guardMod.applySameOriginPostGuards({ form: form3, attrOps, tempAttrs });
  await new Promise((r) => setTimeout(r, 0));
  // Trigger a second submission right before the first submission's second turn fires!
  guardMod.applySameOriginPostGuards({ form: form3, attrOps, tempAttrs });
  await new Promise((r) => setTimeout(r, 0));
  assert.equal(form3.getAttribute('rel'), null, 'stale gen #1 must not prematurely restore gen #2');
  assert.equal(doc3.head.children[0].getAttribute('content'), 'same-origin');
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(form3.getAttribute('rel'), 'noreferrer');
  assert.equal(doc3.head.children[0].getAttribute('content'), 'no-referrer');
});

test('WC-02: nav_patch guards same-origin POST (same_frame, named frame, _blank) and leaves cross-origin POST untouched', async () => {
  const prevWindow = globalThis.window;
  const prevDocument = globalThis.document;
  const prevLocation = globalThis.location;
  const prevElement = globalThis.Element;
  const prevNode = globalThis.Node;
  const prevForm = globalThis.HTMLFormElement;

  const doc = createMockDocument([{ name: 'referrer', content: 'no-referrer' }]);
  const childDoc = createMockDocument([]);
  const childWin = {
    name: 'subframe',
    location: { origin: SANDBOX_ORIGIN, href: 'about:blank' },
    document: childDoc,
    frames: [],
  };
  childWin.frames.length = 0;

  const submitListeners = [];
  const mockWin = {
    origin: SANDBOX_ORIGIN,
    name: 'app-root',
    location: { origin: SANDBOX_ORIGIN, href: `${SANDBOX_ORIGIN}/page`, assign() {} },
    document: doc,
    frames: [childWin],
    parent: null,
    top: null,
    open: () => null,
    addEventListener(type, fn) {
      if (type === 'submit') submitListeners.push(fn);
    },
    removeEventListener() {},
  };
  mockWin.parent = mockWin;
  mockWin.top = mockWin;
  childWin.parent = mockWin;
  childWin.top = mockWin;

  doc.addEventListener = () => {};
  doc.removeEventListener = () => {};
  doc.querySelector = () => null;
  const origQsa = doc.querySelectorAll.bind(doc);
  doc.querySelectorAll = (sel) => {
    if (sel === 'iframe[name], frame[name]') {
      return [{
        namespaceURI: 'http://www.w3.org/1999/xhtml',
        getAttribute: (k) => (k === 'name' ? 'subframe' : null),
        contentWindow: childWin,
      }];
    }
    return origQsa(sel);
  };

  const swMessages = [];
  const swHandle = {
    getController: () => ({ postMessage: (msg) => swMessages.push(msg) }),
    getReady: () => Promise.resolve({ active: null }),
    addMessageListener: () => {},
  };

  globalThis.window = mockWin;
  globalThis.document = doc;
  globalThis.location = mockWin.location;
  globalThis.Element = undefined;
  globalThis.Node = undefined;
  globalThis.HTMLFormElement = undefined;

  try {
    navMod.installNavigationPatch(makePatchCfg(), swHandle);
    assert.equal(submitListeners.length, 1);
    const dispatchSubmit = (form) => {
      const ev = { target: form, submitter: null, defaultPrevented: false, preventDefault() { this.defaultPrevented = true; } };
      submitListeners[0](ev);
      return ev;
    };

    // 1. Same-frame POST with rel="noreferrer" + <meta name="referrer" content="no-referrer">
    const fSame = createMockElement('form', { method: 'POST', action: '/login', rel: 'noreferrer' }, doc);
    dispatchSubmit(fSame);
    assert.equal(fSame.getAttribute('rel'), null, 'same_frame POST must strip noreferrer');
    assert.equal(doc.head.children[0].getAttribute('content'), 'same-origin');
    assert.equal(swMessages.at(-1)?.type, 'SW_EXPECT_CHILD_NAV');
    assert.equal(swMessages.at(-1)?.sameFrame, true);
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(fSame.getAttribute('rel'), 'noreferrer');
    assert.equal(doc.head.children[0].getAttribute('content'), 'no-referrer');

    // 2. Existing named child frame POST with rel="noreferrer" + about:blank child sentinel
    const fNamed = createMockElement(
      'form',
      { method: 'POST', action: '/child-post', target: 'subframe', rel: 'noreferrer noopener' },
      doc
    );
    dispatchSubmit(fNamed);
    assert.equal(fNamed.getAttribute('rel'), 'noopener', 'existing_named_frame POST must strip noreferrer');
    assert.equal(doc.head.children[0].getAttribute('content'), 'same-origin');
    assert.equal(
      childDoc.head.children.length,
      1,
      'about:blank target frame must receive temporary same-origin meta sentinel for WebKit'
    );
    assert.equal(childDoc.head.children[0].getAttribute('content'), 'same-origin');
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(fNamed.getAttribute('rel'), 'noreferrer noopener');
    assert.equal(doc.head.children[0].getAttribute('content'), 'no-referrer');
    assert.equal(childDoc.head.children.length, 0, 'child sentinel meta must be cleanly removed after restore');

    // 3. External cross-origin POST MUST remain 100% untouched (zero privacy regression!)
    const fExt = createMockElement(
      'form',
      { method: 'POST', action: 'https://external.example/submit', rel: 'noreferrer' },
      doc
    );
    dispatchSubmit(fExt);
    assert.equal(fExt.getAttribute('rel'), 'noreferrer', 'cross-origin POST must keep rel="noreferrer"');
    assert.equal(
      doc.head.children[0].getAttribute('content'),
      'no-referrer',
      'cross-origin POST must keep <meta name="referrer" content="no-referrer">'
    );
  } finally {
    globalThis.window = prevWindow;
    globalThis.document = prevDocument;
    globalThis.location = prevLocation;
    globalThis.Element = prevElement;
    globalThis.Node = prevNode;
    globalThis.HTMLFormElement = prevForm;
  }
});

test('WC-02: 403 navigation error card emits allowedPortalOrigins frame-ancestors + COI headers for iframes & stays Fail-Closed for top-level/invalid origins', async () => {
  // 1. Direct buildGatewayNavErrorResponse with readonly string[] + invalid injection filtering.
  const respList = gatewayPagesMod.buildGatewayNavErrorResponse(
    403,
    'Forbidden: test',
    true,
    [PORTAL_ORIGIN, 'https://portal2.example', 'https://evil.example; script-src *', 'javascript:alert(1)']
  );
  assert.equal(respList.status, 403);
  const cspList = respList.headers.get('content-security-policy') || '';
  assert.match(cspList, /frame-ancestors 'self' https:\/\/portal\.example https:\/\/portal2\.example$/);
  assert.equal(cspList.includes('evil.example'), false);
  assert.equal(respList.headers.get('cross-origin-resource-policy'), 'cross-origin');
  assert.equal(respList.headers.get('cross-origin-embedder-policy'), 'require-corp');

  // Empty / invalid list stays Fail-Closed to frame-ancestors 'none'.
  const respNone = gatewayPagesMod.buildGatewayNavErrorResponse(403, 'Forbidden', false, ['not-an-origin']);
  assert.match(respNone.headers.get('content-security-policy') || '', /frame-ancestors 'none'$/);

  // 2. resolveAuthorizedFetchSession integration: unbound iframe nav vs top-level document nav vs COI session.
  const reg = new sessionRegMod.SessionRegistry(new Set([PORTAL_ORIGIN]));
  const mockSwScope = {
    location: { origin: SANDBOX_ORIGIN },
    clients: { matchAll: async () => [], get: async () => null },
  };
  const makeNavEvent = (destination, method = 'POST', headers = {}) => ({
    clientId: '',
    resultingClientId: 'new-c1',
    replacesClientId: '',
    request: {
      url: `${SANDBOX_ORIGIN}/secret-form`,
      method,
      mode: 'navigate',
      destination,
      referrer: '',
      headers: new Headers(headers),
    },
  });

  // Unbound iframe POST with zero sessions (ambiguous COI -> fail-safe COI headers + allowed portal origins).
  const resIframe = await fetchAuthMod.resolveAuthorizedFetchSession(
    mockSwScope,
    reg,
    makeNavEvent('iframe', 'POST', { 'sec-fetch-dest': 'iframe' }),
    new URL(`${SANDBOX_ORIGIN}/secret-form`)
  );
  assert.equal(resIframe.ok, false);
  assert.equal(resIframe.response.status, 403);
  assert.match(
    resIframe.response.headers.get('content-security-policy') || '',
    new RegExp(`frame-ancestors 'self' ${PORTAL_ORIGIN.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`)
  );
  assert.equal(resIframe.response.headers.get('cross-origin-resource-policy'), 'cross-origin');
  assert.equal(resIframe.response.headers.get('cross-origin-embedder-policy'), 'require-corp');

  // Top-level document navigation MUST keep frame-ancestors 'none' and NO COI headers even if
  // an anomalous sec-fetch-dest: iframe header is present!
  const resDoc = await fetchAuthMod.resolveAuthorizedFetchSession(
    mockSwScope,
    reg,
    makeNavEvent('document', 'GET', { 'sec-fetch-dest': 'iframe' }),
    new URL(`${SANDBOX_ORIGIN}/secret-form`)
  );
  assert.equal(resDoc.ok, false);
  assert.equal(resDoc.response.status, 403);
  assert.match(resDoc.response.headers.get('content-security-policy') || '', /frame-ancestors 'none'$/);
  assert.equal(resDoc.response.headers.get('cross-origin-embedder-policy'), null);

  // Single active COI session -> iframe 403 includes COI headers; single non-COI session -> omits COI headers.
  const ch1 = new MessageChannel();
  reg.attachPort(
    'tab-coi',
    PORTAL_ORIGIN,
    { nodeId: 'n1', backendOrigin: BACKEND_ORIGIN, portalCrossOriginIsolated: true },
    ch1.port1
  );
  const resCoi = await fetchAuthMod.resolveAuthorizedFetchSession(
    mockSwScope,
    reg,
    makeNavEvent('iframe', 'POST', { 'sec-fetch-dest': 'iframe' }),
    new URL(`${SANDBOX_ORIGIN}/secret-form`)
  );
  assert.equal(resCoi.ok, false);
  assert.equal(resCoi.response.headers.get('cross-origin-embedder-policy'), 'require-corp');
  reg.removeSession('tab-coi');
  ch1.port2.close();

  const ch2 = new MessageChannel();
  reg.attachPort(
    'tab-plain',
    PORTAL_ORIGIN,
    { nodeId: 'n1', backendOrigin: BACKEND_ORIGIN, portalCrossOriginIsolated: false },
    ch2.port1
  );
  const resPlain = await fetchAuthMod.resolveAuthorizedFetchSession(
    mockSwScope,
    reg,
    makeNavEvent('iframe', 'POST', { 'sec-fetch-dest': 'iframe' }),
    new URL(`${SANDBOX_ORIGIN}/secret-form`)
  );
  assert.equal(resPlain.ok, false);
  assert.equal(resPlain.response.headers.get('cross-origin-embedder-policy'), null);
  assert.match(
    resPlain.response.headers.get('content-security-policy') || '',
    new RegExp(`frame-ancestors 'self' ${PORTAL_ORIGIN.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`)
  );
  reg.removeSession('tab-plain');
  ch2.port2.close();

  // Security negative: Anti-CSRF proof check MUST NOT be relaxed!
  assert.equal(
    sessionRegMod.hasValidChildNavOriginProof('POST', '', SANDBOX_ORIGIN, '', 'null'),
    false,
    'Origin: null + empty referrer POST MUST remain rejected'
  );
  assert.equal(
    sessionRegMod.hasValidChildNavOriginProof('POST', '', SANDBOX_ORIGIN, '', ''),
    false,
    'proof-less POST MUST remain rejected'
  );
});

// ============================================================================
// WC-03: StreamingHtmlInjector <meta http-equiv="Content-Security-Policy">
// ============================================================================

function injectChunked(html, chunkSize, opts = {}) {
  const inj = new htmlMod.StreamingHtmlInjector(SANDBOX_ORIGIN, opts);
  const bytes = new TextEncoder().encode(html);
  const parts = [];
  for (let i = 0; i < bytes.byteLength; i += chunkSize) {
    parts.push(...inj.push(bytes.subarray(i, i + chunkSize)));
  }
  parts.push(...inj.finish());
  const total = parts.reduce((acc, p) => acc + p.byteLength, 0);
  const merged = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    merged.set(p, off);
    off += p.byteLength;
  }
  return new TextDecoder().decode(merged);
}

test('WC-03: StreamingHtmlInjector injects before <meta http-equiv="Content-Security-Policy"> (prescan, no-charset, headless) & fixes </head>/<body> fallback', () => {
  const snippet = htmlMod.buildPatchInjectionSnippet(SANDBOX_ORIGIN);

  // 1. hasHttpCharset=false + <meta csp> BEFORE <meta charset> -> injects immediately BEFORE <meta csp>!
  const docBeforeCharset =
    '<!doctype html><html><head>' +
    '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src \'unsafe-inline\'">' +
    '<meta charset="utf-8"><script>window.ok=1</script></head><body>hi</body></html>';
  for (const sz of [1, 3, 17, 512]) {
    const out = injectChunked(docBeforeCharset, sz, { hasHttpCharset: false });
    const snipIdx = out.indexOf(snippet);
    const cspIdx = out.indexOf('<meta http-equiv="Content-Security-Policy"');
    assert.equal(snipIdx, docBeforeCharset.indexOf('<meta http-equiv="Content-Security-Policy"'), `chunk=${sz}`);
    assert.ok(snipIdx >= 0 && snipIdx < cspIdx, `chunk=${sz}: snippet must precede <meta csp>`);
  }

  // 2. hasHttpCharset=false + <meta csp> with NO <meta charset> (case/whitespace variation) -> injects BEFORE <meta csp>!
  const docNoCharset =
    '<!doctype html><html><head><title>App</title>' +
    '<META HTTP-EQUIV="  Content-Security-Policy  " content="default-src \'none\'">' +
    '</head><body><script>1</script></body></html>';
  for (const sz of [1, 5, 512]) {
    const out = injectChunked(docNoCharset, sz, { hasHttpCharset: false });
    const snipIdx = out.indexOf(snippet);
    const cspIdx = out.indexOf('<META HTTP-EQUIV=');
    assert.equal(snipIdx, docNoCharset.indexOf('<META HTTP-EQUIV='), `chunk=${sz}`);
    assert.ok(snipIdx < cspIdx);
  }

  // 3. <head>-less minimal HTML document -> injects BEFORE <meta csp> for BOTH hasHttpCharset=false & true!
  const docHeadless =
    '<!doctype html><meta http-equiv="Content-Security-Policy" content="default-src \'none\'">' +
    '<p>Minimal</p><script>window.ok=1</script>';
  for (const hasHttpCharset of [false, true]) {
    for (const sz of [1, 4, 512]) {
      const out = injectChunked(docHeadless, sz, { hasHttpCharset });
      const snipIdx = out.indexOf(snippet);
      const cspIdx = out.indexOf('<meta http-equiv="Content-Security-Policy"');
      assert.equal(
        snipIdx,
        docHeadless.indexOf('<meta http-equiv="Content-Security-Policy"'),
        `headless hasHttpCharset=${hasHttpCharset} chunk=${sz}`
      );
      assert.ok(snipIdx < cspIdx);
    }
  }

  // 4. hasHttpCharset=false + NO <meta charset> and NO <meta csp>: </head> and <body> fallbacks
  //    inject at headCloseEndGlobalOffset (immediately after <head>), matching 1024B prescan timeout.
  const docCloseHead = '<!doctype html><html><head><title>NoCharset</title><link rel="stylesheet" href="/a.css"></head><body>ok</body></html>';
  const outCloseHead = injectChunked(docCloseHead, 7, { hasHttpCharset: false });
  assert.equal(
    outCloseHead.indexOf(snippet),
    docCloseHead.indexOf('<head>') + '<head>'.length,
    '</head> prescan fallback must inject immediately after <head>'
  );

  const docImplicitBody = '<!doctype html><html><head><title>NoClose</title><body>ok</body></html>';
  const outImplicitBody = injectChunked(docImplicitBody, 7, { hasHttpCharset: false });
  assert.equal(
    outImplicitBody.indexOf(snippet),
    docImplicitBody.indexOf('<head>') + '<head>'.length,
    '<body> prescan fallback must inject immediately after <head>'
  );

  // 5. <meta charset> BEFORE <meta csp> -> still injects after <meta charset> and before <meta csp>.
  const docCharsetFirst =
    '<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'"></head></html>';
  const outCharsetFirst = injectChunked(docCharsetFirst, 4, { hasHttpCharset: false });
  const afterCharset = docCharsetFirst.indexOf('<meta charset="utf-8">') + '<meta charset="utf-8">'.length;
  assert.equal(outCharsetFirst.indexOf(snippet), afterCharset);
  assert.ok(outCharsetFirst.indexOf(snippet) < outCharsetFirst.indexOf('<meta http-equiv="Content-Security-Policy"'));

  // 6. Security/correctness negative: fake <meta csp> inside <template>, <noscript>, <svg>, and comments MUST NOT trigger!
  const docDecoys =
    '<!doctype html><html><head>' +
    '<!-- <meta http-equiv="Content-Security-Policy" content="default-src \'none\'"> -->' +
    '<template><meta http-equiv="Content-Security-Policy" content="default-src \'none\'"></template>' +
    '<noscript><meta http-equiv="Content-Security-Policy" content="default-src \'none\'"></noscript>' +
    '<meta charset="utf-8">' +
    '</head><body>ok</body></html>';
  const outDecoys = injectChunked(docDecoys, 5, { hasHttpCharset: false });
  const realCharsetEnd = docDecoys.indexOf('<meta charset="utf-8">') + '<meta charset="utf-8">'.length;
  assert.equal(
    outDecoys.indexOf(snippet),
    realCharsetEnd,
    'decoy <meta csp> inside comments/<template>/<noscript> must be ignored'
  );
});
