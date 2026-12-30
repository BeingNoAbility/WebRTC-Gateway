import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';

const [
  fetchMod,
  sessionRegMod,
  streamBridgeMod,
  cookieSyncMod,
  cookieMirrorMod,
  ipcMod,
  htmlMod,
  navPatchMod,
  objPatchMod,
  cookiePatchMod,
  fetchXhrPatchMod,
  childIframeMod,
  wsClientPatchMod,
  muxMod,
  frameMod,
  modalsMod,
  stageRecoveryMod,
  sigClientMod,
  i18nMod,
  bridgeMod,
  xhrProgMod,
  peerSessionMod,
  sdpMod,
  cryptoMod,
  tlvMod,
] = await Promise.all([
  loadTsModule('web/src/sw/fetch_router.ts'),
  loadTsModule('web/src/sw/session_registry.ts'),
  loadTsModule('web/src/sw/stream_bridge.ts'),
  loadTsModule('web/src/sw/cookie_sync.ts'),
  loadTsModule('web/src/shared/cookie_mirror.ts'),
  loadTsModule('web/src/shared/ipc.ts'),
  loadTsModule('web/src/sw/html_injector.ts'),
  loadTsModule('web/src/patch/nav_patch.ts'),
  loadTsModule('web/src/patch/object_embed_patch.ts'),
  loadTsModule('web/src/patch/cookie_patch.ts'),
  loadTsModule('web/src/patch/fetch_xhr_patch.ts'),
  loadTsModule('web/src/patch/child_iframe_patch.ts'),
  loadTsModule('web/src/patch/ws_client_patch.ts'),
  loadTsModule('web/src/protocol/mux.ts'),
  loadTsModule('web/src/protocol/frame.ts'),
  loadTsModule('web/src/portal/ui/modals.ts'),
  loadTsModule('web/src/portal/core/stage_recovery.ts'),
  loadTsModule('web/src/portal/core/signaling_client.ts'),
  loadTsModule('web/src/portal/i18n.ts'),
  loadTsModule('web/src/portal/core/bridge.ts'),
  loadTsModule('web/src/patch/xhr_upload_progress.ts'),
  loadTsModule('web/src/portal/core/peer_session.ts'),
  loadTsModule('web/src/shared/sdp.ts'),
  loadTsModule('web/src/shared/crypto.ts'),
  loadTsModule('web/src/protocol/tlv.ts'),
]);

test('B2-F04 (Gecko sw.js:8): handleEnterNavigation useHtmlMetaRefresh returns scriptless 200 <meta refresh>, escapes HTML & binds rootClientId', async () => {
  const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
  const ch = new MessageChannel();
  try {
    assert.equal(
      reg.attachPort(
        'tab-gecko',
        'https://portal.example',
        { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080', portalCrossOriginIsolated: true },
        ch.port2
      ),
      true
    );
    const nonce = 'b2f04geckononce0123456789abcdef';
    const nextPath = '/app/view?a=1&b="x"#sec';
    reg.registerEnterNonce(nonce, 'tab-gecko', nextPath);
    const enterUrl = new URL(
      `https://sbx-g.sandbox.example/__p2p_gw__/enter?tab=tab-gecko&nonce=${nonce}&next=${encodeURIComponent(nextPath)}`
    );
    const resp = reg.handleEnterNavigation(enterUrl, 'cid-enter-1', '', {
      method: 'GET',
      mode: 'navigate',
      destination: 'iframe',
      useHtmlMetaRefresh: true,
    });
    assert.equal(resp.status, 200);
    assert.equal(resp.headers.get('content-type'), 'text/html; charset=utf-8');
    assert.equal(resp.headers.get('cache-control'), 'no-store');
    assert.equal(resp.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(resp.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(
      resp.headers.get('content-security-policy'),
      "default-src 'none'; frame-ancestors 'self' https://portal.example"
    );
    assert.equal(resp.headers.get('cross-origin-resource-policy'), 'cross-origin');
    assert.equal(resp.headers.get('cross-origin-embedder-policy'), 'require-corp');
    const body = await resp.text();
    assert.ok(!body.includes('<script'), 'meta refresh document must be strictly scriptless');
    assert.ok(
      body.includes('content="0;url=/app/view?a=1&amp;b=%22x%22#sec"') ||
        body.includes('content="0;url=/app/view?a=1&amp;b=&quot;x&quot;#sec"'),
      `meta refresh URL must be HTML-attribute escaped, got: ${body}`
    );

    // Follow-up navigation from the enter document must inherit rootClientId via path-bound expectRedirectTarget:
    const sess = reg.getBoundSession(
      'cid-enter-1',
      'cid-app-2',
      '',
      true,
      Date.now(),
      '/app/view?a=1&b=%22x%22',
      'GET'
    );
    assert.ok(sess);
    assert.equal(sess.rootClientId, 'cid-app-2', 'follow-up navigation after Gecko meta refresh must inherit rootClientId');
    assert.equal(sess.expectRedirectTarget, '', 'expectRedirectTarget must be disarmed after consumption');

    // Non-Gecko default MUST still return 302 redirect:
    const nonce2 = 'b2f04chromiumnonce0123456789abcd';
    reg.registerEnterNonce(nonce2, 'tab-gecko', '/home');
    const resp302 = reg.handleEnterNavigation(
      new URL(`https://sbx-g.sandbox.example/__p2p_gw__/enter?tab=tab-gecko&nonce=${nonce2}&next=%2Fhome`),
      'cid-enter-3',
      '',
      { method: 'GET', mode: 'navigate', destination: 'iframe', useHtmlMetaRefresh: false }
    );
    assert.equal(resp302.status, 302);
    assert.equal(resp302.headers.get('location'), '/home');
  } finally {
    ch.port1.close();
    ch.port2.close();
  }
});

test('B2-F03: checkUncontrolledRootNav detects Firefox SW-bypassing reload once and fails closed on controlled/ambiguous clients', async () => {
  const swOrigin = 'https://sbx-b2f03.sandbox.example';
  let allClients = [];
  let controlledClients = [];
  const fakeSw = {
    location: { origin: swOrigin },
    clients: {
      matchAll: async (opts) => (opts?.includeUncontrolled ? allClients : controlledClients),
    },
  };

  let reg;
  reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']), {
    onCheckUncontrolledNav: (tabId) => reg.checkUncontrolledRootNav(fakeSw, tabId),
  });
  const bridge = new bridgeMod.TunnelBridge({});
  const ch = new MessageChannel();
  try {
    assert.equal(
      reg.attachPort(
        'tab-b2f03',
        'https://portal.example',
        { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080' },
        ch.port2
      ),
      true
    );
    bridge.attachBridgePort(ch.port1);
    reg.bindClient('cid-root', 'tab-b2f03', true);

    // 1) No pending beforeunload expectation -> must return uncontrolled: false even if an uncontrolled client exists:
    allClients = [{ id: 'c-un', frameType: 'nested', url: `${swOrigin}/dash?x=1` }];
    controlledClients = [];
    assert.deepEqual(await bridge.checkUncontrolledRootNav(1000), { uncontrolled: false });

    // 2) Pending beforeunload + controlled client (normal reload intercepted by SW) -> uncontrolled: false:
    assert.equal(reg.markExpectedRootNav('cid-root'), true);
    allClients = [{ id: 'c-ctrl', frameType: 'nested', url: `${swOrigin}/dash?x=1` }];
    controlledClients = [{ id: 'c-ctrl', frameType: 'nested', url: `${swOrigin}/dash?x=1` }];
    assert.deepEqual(await bridge.checkUncontrolledRootNav(1000), { uncontrolled: false });

    // 3) Pending beforeunload + uncontrolled nested app client (Firefox location.reload(true)) -> uncontrolled: true + exact path!
    allClients = [
      { id: 'c-un', frameType: 'nested', url: `${swOrigin}/dash?tab=2` },
      { id: 'c-top', frameType: 'top-level', url: `${swOrigin}/ignored` },
      { id: 'c-gw', frameType: 'nested', url: `${swOrigin}/__p2p_gw__/bridge.html` },
    ];
    controlledClients = [];
    const detected = await bridge.checkUncontrolledRootNav(1000);
    assert.deepEqual(detected, { uncontrolled: true, recoveryPath: '/dash?tab=2' });

    // 4) Single-use disarm: immediate second check without a new beforeunload MUST return uncontrolled: false:
    assert.deepEqual(await bridge.checkUncontrolledRootNav(1000), { uncontrolled: false });

    // 5) Ambiguous multiple uncontrolled nested clients (shared sandbox origin) -> uncontrolled: true WITHOUT leaking path:
    assert.equal(reg.markExpectedRootNav('cid-root'), true);
    allClients = [
      { id: 'c-un-1', frameType: 'nested', url: `${swOrigin}/tab-a` },
      { id: 'c-un-2', frameType: 'nested', url: `${swOrigin}/tab-b` },
    ];
    controlledClients = [];
    assert.deepEqual(await bridge.checkUncontrolledRootNav(1000), { uncontrolled: true });
  } finally {
    bridge.destroy();
    ch.port1.close();
    ch.port2.close();
  }
});

test('Adversarial review regressions: redirect target survival across subresource fetches, PDF frame-ancestors, B2-F03 hash recovery, evicted origin sanitization & PortalModals capture trap', async () => {
  const swOrigin = 'https://sbx-adv.sandbox.example';
  const portalOrigin = 'https://portal.example';

  // 1. A3-01 / B2-F04: Subresource fetch from Worker/child & explicit child nav MUST NOT wipe expectRedirectTarget!
  {
    const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const ch = new MessageChannel();
    try {
      reg.attachPort('tab-adv', portalOrigin, { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080' }, ch.port1);
      reg.bindClient('root-1', 'tab-adv', true);
      reg.bindClient('worker-1', 'tab-adv', false);

      // 1a. Worker subresource fetch racing a root 302 redirect MUST NOT destroy expectRedirectTarget!
      reg.armPostRedirectRootNav('tab-adv', '/after-302?ok=1');
      reg.getBoundSession('worker-1', '', '', false, Date.now(), '/api-ping', 'GET');
      assert.equal(reg.getSessionByTabId('tab-adv').expectRedirectTarget, '/after-302?ok=1');
      const promoted = reg.getBoundSession('root-1', 'root-2', '', true, Date.now(), '/after-302?ok=1', 'GET');
      assert.ok(promoted);
      assert.equal(promoted.rootClientId, 'root-2', 'rootClientId must promote after concurrent Worker subresource fetch');
      assert.equal(promoted.expectRedirectTarget, '', 'expectRedirectTarget must disarm after root nav transition');

      // 1b. Empty-clientId redirect hop after concurrent subresource fetch MUST still resolve via consumeExpectedRootNav!
      reg.armPostRedirectRootNav('tab-adv', '/redir-hop-2');
      reg.getBoundSession('worker-1', '', '', false, Date.now(), '/poll', 'GET');
      const consumed = reg.consumeExpectedRootNav('/redir-hop-2');
      assert.ok(consumed && consumed.tabId === 'tab-adv');

      // 1c. Registered non-root child iframe navigation MUST NOT wipe pending root expectRedirectTarget!
      reg.armPostRedirectRootNav('tab-adv', '/root-redir');
      reg.registerChildNavExpectation('root-2', '/sub-child', 'GET', false);
      reg.getBoundSession('root-2', 'child-1', '', true, Date.now(), '/sub-child', 'GET');
      assert.equal(reg.getSessionByTabId('tab-adv').expectRedirectTarget, '/root-redir');

      // 1d. armPostRedirectRootNav strips #hash (including backslash inside fragment) before sanitizing target!
      reg.armPostRedirectRootNav('tab-adv', '/app?a=1#frag\\with\\slash');
      assert.equal(reg.getSessionByTabId('tab-adv').expectRedirectTarget, '/app?a=1');
    } finally {
      ch.port1.close();
      ch.port2.close();
    }
  }

  // 2. B2-F03: mergeUncontrolledRecoveryPath preserves #hash fragments on matching path+search!
  assert.equal(
    stageRecoveryMod.mergeUncontrolledRecoveryPath('/sub-reload?k=42', '/sub-reload?k=42#sec'),
    '/sub-reload?k=42#sec'
  );
  assert.equal(
    stageRecoveryMod.mergeUncontrolledRecoveryPath('/', '/#/torrents'),
    '/#/torrents'
  );
  assert.equal(
    stageRecoveryMod.mergeUncontrolledRecoveryPath('/new-page', '/old-page#stale'),
    '/new-page'
  );
  assert.equal(
    stageRecoveryMod.mergeUncontrolledRecoveryPath(undefined, '/#/torrents'),
    '/#/torrents'
  );

  // 3. A3-03: Non-active <object> (e.g. application/pdf) MUST fail closed on CSP frame-ancestors 'none'
  //    while still permitting CSP default-src 'none' / sandbox / frame-ancestors 'self'!
  assert.equal(
    objPatchMod.validateObjectEmbedResponse(
      {
        ok: true,
        type: 'basic',
        url: `${swOrigin}/secret.pdf`,
        headers: new Headers({
          'content-type': 'application/pdf',
          'content-security-policy': "frame-ancestors 'none'",
        }),
      },
      swOrigin,
      ''
    ).ok,
    false,
    'A3-03: application/pdf with CSP frame-ancestors none must fail closed'
  );
  assert.equal(
    objPatchMod.validateObjectEmbedResponse(
      {
        ok: true,
        type: 'basic',
        url: `${swOrigin}/multi.pdf`,
        headers: new Headers({
          'content-type': 'application/pdf',
          'content-security-policy': "frame-ancestors 'self', frame-ancestors 'none'",
        }),
      },
      swOrigin,
      ''
    ).ok,
    false,
    'A3-03: multi-policy CSP with any restrictive frame-ancestors must fail closed'
  );
  assert.deepEqual(
    objPatchMod.validateObjectEmbedResponse(
      {
        ok: true,
        type: 'basic',
        url: `${swOrigin}/ok.pdf`,
        headers: new Headers({
          'content-type': 'application/pdf',
          'content-security-policy': "default-src 'none'; frame-ancestors 'self'",
        }),
      },
      swOrigin,
      ''
    ),
    { ok: true, effectiveMime: 'application/pdf' }
  );

  // 4. A3-04: buildSwEvictedResponse rejects injected semicolon/whitespace in portal origin allowlist!
  {
    const resp = fetchMod.buildSwEvictedResponse(true, [
      portalOrigin,
      'https://evil.example; script-src *',
      'https://evil.example/path',
    ]);
    const csp = resp.headers.get('content-security-policy') || '';
    assert.ok(csp.includes(`frame-ancestors 'self' ${portalOrigin}`), `unexpected CSP: ${csp}`);
    assert.ok(!csp.includes('evil.example'), `injected origin leaked into CSP: ${csp}`);
    const body = await resp.text();
    assert.ok(!body.includes('evil.example'), 'injected origin leaked into postMessage list');
  }

  // 5. A4-02 & A4-11: PortalModals capture-phase Tab/Escape trap, Ctrl+Tab pass-through & closeAuthModal isolation!
  {
    const origWin = globalThis.window;
    const origDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
    const origHTMLEl = Object.getOwnPropertyDescriptor(globalThis, 'HTMLElement');
    const captureListeners = [];
    let activeEl = null;

    const makeEl = (tag) => {
      const attrs = new Map();
      const children = [];
      const el = {
        tagName: tag.toUpperCase(),
        className: '',
        textContent: '',
        type: '',
        value: '',
        tabIndex: 0,
        disabled: false,
        hidden: false,
        inert: false,
        style: {},
        parentElement: null,
        isConnected: true,
        children,
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        hasAttribute(k) { return attrs.has(k); },
        removeAttribute(k) { attrs.delete(k); },
        appendChild(c) { c.parentElement = el; children.push(c); return c; },
        append(...nodes) { for (const n of nodes) if (n && typeof n === 'object') el.appendChild(n); },
        remove() {
          el.isConnected = false;
          if (el.parentElement) {
            const idx = el.parentElement.children.indexOf(el);
            if (idx >= 0) el.parentElement.children.splice(idx, 1);
            el.parentElement = null;
          }
        },
        addEventListener() {},
        focus() { activeEl = el; },
        contains(target) {
          let cur = target;
          while (cur) {
            if (cur === el) return true;
            cur = cur.parentElement;
          }
          return false;
        },
        querySelector(sel) { return el.querySelectorAll(sel)[0] ?? null; },
        querySelectorAll(sel) {
          const out = [];
          const walk = (n) => {
            for (const c of n.children || []) {
              if (sel === 'input[type="password"]' && c.tagName === 'INPUT' && c.type === 'password') {
                out.push(c);
              } else if (sel.includes('button') && (c.tagName === 'BUTTON' || c.tagName === 'INPUT' || c.tagName === 'SELECT')) {
                if (!c.disabled && c.type !== 'hidden') out.push(c);
              }
              walk(c);
            }
          };
          walk(el);
          return out;
        },
      };
      return el;
    };

    const fakeDoc = {
      get activeElement() { return activeEl; },
      createElement: (tag) => makeEl(tag),
    };
    const fakeWin = {
      addEventListener(type, fn, capture) {
        if (type === 'keydown' && capture === true) captureListeners.push(fn);
      },
      removeEventListener(type, fn, capture) {
        if (type === 'keydown' && capture === true) {
          const idx = captureListeners.indexOf(fn);
          if (idx >= 0) captureListeners.splice(idx, 1);
        }
      },
    };
    globalThis.window = fakeWin;
    Object.defineProperty(globalThis, 'document', { configurable: true, value: fakeDoc });
    Object.defineProperty(globalThis, 'HTMLElement', { configurable: true, value: Object });

    try {
      const host = makeEl('div');
      const openChanges = [];
      const modals = new modalsMod.PortalModals(host, {
        onOpenChange: (isOpen) => openChanges.push(isOpen),
      });

      // Open non-dismissible Auth modal
      modals.showAuthModal('demo', null, async () => {}, () => {});
      assert.equal(modals.isOpen(), true);
      assert.equal(captureListeners.length, 1, 'capture-phase keydown listener must bind on non-dismissible modal');
      const firstFocused = activeEl;
      assert.ok(firstFocused, 'focus must move inside Auth modal');

      // Escape on non-dismissible Auth modal MUST preventDefault + stopPropagation + stopImmediatePropagation AND stay open!
      let escPrevented = false;
      let escStopped = false;
      let escImmStopped = false;
      captureListeners[0]({
        key: 'Escape',
        preventDefault() { escPrevented = true; },
        stopPropagation() { escStopped = true; },
        stopImmediatePropagation() { escImmStopped = true; },
      });
      assert.equal(escPrevented, true);
      assert.equal(escStopped, true);
      assert.equal(escImmStopped, true);
      assert.equal(modals.isOpen(), true, 'non-dismissible modal must NOT close on Escape');

      // Ctrl+Tab MUST NOT be prevented (browser tab switching preserved):
      let ctrlTabPrevented = false;
      captureListeners[0]({
        key: 'Tab',
        ctrlKey: true,
        preventDefault() { ctrlTabPrevented = true; },
      });
      assert.equal(ctrlTabPrevented, false, 'Ctrl+Tab must pass through without preventDefault');

      // Shift+Tab from first focusable wraps to last focusable inside modal:
      let shiftTabPrevented = false;
      captureListeners[0]({
        key: 'Tab',
        shiftKey: true,
        preventDefault() { shiftTabPrevented = true; },
      });
      assert.equal(shiftTabPrevented, true);
      assert.notEqual(activeEl, firstFocused, 'Shift+Tab at first control must wrap to last visible control');

      // closeAuthModal() closes Auth modal cleanly:
      modals.closeAuthModal();
      assert.equal(modals.isOpen(), false);
      assert.equal(captureListeners.length, 0);

      // A4-11: closeAuthModal() MUST NOT close Settings modal!
      modals.showSettingsModal({ customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false }, () => {});
      assert.equal(modals.isOpen(), true);
      modals.closeAuthModal();
      assert.equal(modals.isOpen(), true, 'closeAuthModal must NOT dismiss Settings modal during silent reconnect');
      modals.close();
      assert.equal(modals.isOpen(), false);
    } finally {
      if (origWin === undefined) delete globalThis.window;
      else globalThis.window = origWin;
      if (origDoc) Object.defineProperty(globalThis, 'document', origDoc);
      else delete globalThis.document;
      if (origHTMLEl) Object.defineProperty(globalThis, 'HTMLElement', origHTMLEl);
      else delete globalThis.HTMLElement;
    }
  }
});

test('A3-08 (P2-2): stream_bridge releasePrebuffer/pull/cancel races, reason propagation, failRequest & RESP_START abort unbind', async () => {
  const swOrigin = 'https://sbx-a308.sandbox.example';
  const unhandledRejections = [];
  const onUnhandledRejection = (reason) => {
    unhandledRejections.push(reason);
  };
  process.on('unhandledRejection', onUnhandledRejection);
  try {

  // 1a. cancel(reason) propagates exact reason without locked-stream error when reader is locked (prebuffer timeout):
  {
    const cancelReasons = [];
    const customReason = { kind: 'custom-cancel', id: 42 };
    const slowBody = new ReadableStream({
      pull() {
        return new Promise(() => {}); // stays pending past prebufferTimeoutMs
      },
      cancel(reason) {
        cancelReasons.push(reason);
      },
    });
    const req = new Request(`${swOrigin}/upload`, { method: 'POST', body: slowBody, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(req, undefined, {
      prebufferForContentLength: true,
      prebufferTimeoutMs: 5,
    });
    assert.equal(created.hasBody, true);
    assert.equal(slowBody.locked, true, 'prebuffer timeout leaves underlying stream locked by reader');
    await created.bodyStream.cancel(customReason);
    assert.equal(cancelReasons.length, 1);
    assert.strictEqual(cancelReasons[0], customReason, 'cancel(reason) must forward exact reason through locked reader');
    assert.equal(streamBridgeMod.getActivePrebufferBytes(), 0);
  }

  // 1b. cancel(reason) propagates exact reason on non-prebuffered streaming body without locked-stream error:
  {
    const cancelReasons = [];
    const customReason = new Error('immediate-cancel');
    const body = new ReadableStream({
      pull() {
        return new Promise(() => {});
      },
      cancel(reason) {
        cancelReasons.push(reason);
      },
    });
    const req = new Request(`${swOrigin}/upload2`, { method: 'POST', body, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(req, undefined, {
      prebufferForContentLength: false,
    });
    await created.bodyStream.cancel(customReason);
    assert.equal(cancelReasons.length, 1);
    assert.strictEqual(cancelReasons[0], customReason);
  }

  // 1c. Prebuffer catch (err) on aborted signal forwards exact AbortError to source cancel(reason) & frees budget:
  {
    const cancelReasons = [];
    const ac = new AbortController();
    let reads = 0;
    const abortBody = new ReadableStream({
      pull(controller) {
        reads++;
        if (reads === 1) {
          controller.enqueue(new Uint8Array(128));
          return;
        }
        queueMicrotask(() => ac.abort());
        return new Promise(() => {});
      },
      cancel(reason) {
        cancelReasons.push(reason);
      },
    });
    const req = new Request(`${swOrigin}/upload-abort`, {
      method: 'POST',
      body: abortBody,
      duplex: 'half',
      signal: ac.signal,
    });
    await assert.rejects(
      () =>
        streamBridgeMod.createTransferableRequestBody(req, undefined, {
          prebufferForContentLength: true,
          prebufferTimeoutMs: 500,
        }),
      (err) => err && err.name === 'AbortError'
    );
    assert.equal(streamBridgeMod.getActivePrebufferBytes(), 0);
    assert.equal(cancelReasons.length, 1);
    assert.equal(cancelReasons[0]?.name, 'AbortError');
  }

  // 2a. releasePrebuffer() during pending pull() MUST error the stream with releaseReason
  //     (NEVER resolve clean EOF { done: true }) and MUST NOT invoke hooks.onComplete():
  {
    let completeCalls = 0;
    const cancelReasons = [];
    let markPullEntered;
    const pullEntered = new Promise((r) => {
      markPullEntered = r;
    });
    const body = new ReadableStream({
      pull() {
        markPullEntered();
        return new Promise(() => {});
      },
      cancel(reason) {
        cancelReasons.push(reason);
      },
    });
    const req = new Request(`${swOrigin}/pull-abort`, { method: 'POST', body, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(
      req,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    const outReader = created.bodyStream.getReader();
    const pendingRead = outReader.read();
    await pullEntered;
    await created.releasePrebuffer('early-204');
    await assert.rejects(
      () => pendingRead,
      (err) => err === 'early-204',
      'A3-08: releasePrebuffer() during pending pull() must reject consumer read with releaseReason (never clean EOF)'
    );
    assert.equal(completeCalls, 0, 'A3-08: releasePrebuffer() during pending pull() must NEVER fire onComplete()');
    assert.deepEqual(cancelReasons, ['early-204']);
    outReader.releaseLock();
  }

  // 2b. 0-byte chunk resolving right as releasePrebuffer() runs MUST reject with releaseReason
  //     (NEVER resolve clean EOF or throw TypeError(reading 'read')):
  {
    let completeCalls = 0;
    let srcCtrl;
    let markPullEntered;
    const pullEntered = new Promise((r) => {
      markPullEntered = r;
    });
    const body = new ReadableStream({
      pull(controller) {
        srcCtrl = controller;
        markPullEntered();
      },
    });
    const req = new Request(`${swOrigin}/zero-race`, { method: 'POST', body, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(
      req,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    const outReader = created.bodyStream.getReader();
    const pendingRead = outReader.read();
    await pullEntered;
    assert.ok(srcCtrl, 'underlying source pull must be active');
    // Same-turn race: enqueue 0-byte chunk (queues pull continuation microtask) then releasePrebuffer():
    srcCtrl.enqueue(new Uint8Array(0));
    const relP = created.releasePrebuffer('abort-zero-race');
    await assert.rejects(
      () => pendingRead,
      (err) => err === 'abort-zero-race',
      'A3-08: 0-byte chunk resolving after releasePrebuffer() must error with releaseReason (never clean EOF or TypeError)'
    );
    await relP;
    assert.equal(completeCalls, 0);
    outReader.releaseLock();
  }

  // 2c. Non-empty chunk resolving right as releasePrebuffer() runs MUST reject with releaseReason
  //     and MUST NOT enqueue post-release chunks or emit clean EOF:
  {
    let completeCalls = 0;
    let srcCtrl;
    let markPullEntered;
    const pullEntered = new Promise((r) => {
      markPullEntered = r;
    });
    const body = new ReadableStream({
      pull(controller) {
        srcCtrl = controller;
        markPullEntered();
      },
    });
    const req = new Request(`${swOrigin}/chunk-race`, { method: 'POST', body, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(
      req,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    const outReader = created.bodyStream.getReader();
    const pendingRead = outReader.read();
    await pullEntered;
    assert.ok(srcCtrl);
    // Same-turn race: enqueue non-empty chunk then immediately releasePrebuffer() before pull() resumes:
    srcCtrl.enqueue(new Uint8Array([9, 8, 7]));
    const relP = created.releasePrebuffer('abort-nonempty-race');
    await assert.rejects(
      () => pendingRead,
      (err) => err === 'abort-nonempty-race',
      'A3-08: post-release chunk must NOT be enqueued and must reject with releaseReason (never clean EOF)'
    );
    await relP;
    assert.equal(completeCalls, 0);
    outReader.releaseLock();
  }

  // 2d. Positive control: genuine EOF fires onComplete() once and unlocks rawBody:
  {
    let completeCalls = 0;
    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array([1, 2, 3]));
        controller.close();
      },
    });
    const req = new Request(`${swOrigin}/eof-ok`, { method: 'POST', body, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(
      req,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    const outReader = created.bodyStream.getReader();
    const c1 = await outReader.read();
    assert.deepEqual(Array.from(c1.value), [1, 2, 3]);
    const c2 = await outReader.read();
    assert.equal(c2.done, true);
    assert.equal(completeCalls, 1);
    assert.equal(body.locked, false, 'genuine EOF must releaseLock on rawBody');
    outReader.releaseLock();
  }

  // 2e. Re-entrant releasePrebuffer() from synchronous hooks.onBytes or hooks.onActivity during pull()
  //     MUST error the stream with releaseReason and MUST neither fire onComplete() nor enqueue chunks post-release:
  {
    let completeCalls = 0;
    let releaseFn;
    const prebufBody = new ReadableStream({
      start(c) {
        c.enqueue(new Uint8Array([1, 2, 3]));
        c.close();
      },
    });
    const req = new Request(`${swOrigin}/reentrant-bytes`, { method: 'POST', body: prebufBody, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(
      req,
      {
        onBytes() {
          void releaseFn?.('reentrant-onBytes');
        },
        onComplete() {
          completeCalls++;
        },
      },
      { prebufferForContentLength: true }
    );
    releaseFn = created.releasePrebuffer;
    const outReader = created.bodyStream.getReader();
    const first = await outReader.read();
    assert.deepEqual(Array.from(first.value), [1, 2, 3]);
    await assert.rejects(
      () => outReader.read(),
      (err) => err === 'reentrant-onBytes',
      'A3-08: re-entrant releasePrebuffer() inside onBytes must error stream (never emit clean EOF)'
    );
    assert.equal(completeCalls, 0, 'A3-08: re-entrant releasePrebuffer() inside onBytes must suppress onComplete()');
    outReader.releaseLock();
  }
  {
    let completeCalls = 0;
    let releaseFn;
    const liveBody = new ReadableStream({
      start(c) {
        c.enqueue(new Uint8Array([9, 8, 7]));
        c.close();
      },
    });
    const req = new Request(`${swOrigin}/reentrant-activity`, { method: 'POST', body: liveBody, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(
      req,
      {
        onActivity() {
          void releaseFn?.('reentrant-onActivity');
        },
        onComplete() {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    releaseFn = created.releasePrebuffer;
    const outReader = created.bodyStream.getReader();
    await assert.rejects(
      () => outReader.read(),
      (err) => err === 'reentrant-onActivity',
      'A3-08: re-entrant releasePrebuffer() inside onActivity must error stream without post-release enqueue'
    );
    assert.equal(completeCalls, 0);
    outReader.releaseLock();
  }

  // 2f. Unread stream, default AbortError reason, already-cancelled stream, and unexpected locked rawBody:
  //     all MUST produce 0 unhandled rejections and NEVER emit clean EOF on abort/lock error:
  {
    // Unread stream released with custom reason (never read before release; reading later rejects):
    let completeCalls = 0;
    const cancelReasons = [];
    const unreadBody = new ReadableStream({
      pull() {
        return new Promise(() => {});
      },
      cancel(r) {
        cancelReasons.push(r);
      },
    });
    const unreadReq = new Request(`${swOrigin}/unread-release`, { method: 'POST', body: unreadBody, duplex: 'half' });
    const unreadCreated = await streamBridgeMod.createTransferableRequestBody(
      unreadReq,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    const unreadErr = new DOMException('unread abort', 'AbortError');
    await unreadCreated.releasePrebuffer(unreadErr);
    assert.deepEqual(cancelReasons, [unreadErr]);
    const lateReader = unreadCreated.bodyStream.getReader();
    await assert.rejects(
      () => lateReader.read(),
      (err) => err === unreadErr,
      'A3-08: reading an unread stream after releasePrebuffer() must reject with releaseReason'
    );
    assert.equal(completeCalls, 0);
    lateReader.releaseLock();

    // Completely abandoned unread stream (never read OR cancelled after releasePrebuffer): 0 unhandled rejections:
    const abandonedBody = new ReadableStream({
      pull() {
        return new Promise(() => {});
      },
    });
    const abandonedReq = new Request(`${swOrigin}/abandoned`, { method: 'POST', body: abandonedBody, duplex: 'half' });
    const abandonedCreated = await streamBridgeMod.createTransferableRequestBody(abandonedReq, undefined, {
      prebufferForContentLength: false,
    });
    await abandonedCreated.releasePrebuffer();

    // Default reason (undefined) falls back to DOMException(..., 'AbortError'):
    const defBody = new ReadableStream({
      pull() {
        return new Promise(() => {});
      },
    });
    const defReq = new Request(`${swOrigin}/default-reason`, { method: 'POST', body: defBody, duplex: 'half' });
    const defCreated = await streamBridgeMod.createTransferableRequestBody(
      defReq,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    await defCreated.releasePrebuffer();
    const defReader = defCreated.bodyStream.getReader();
    await assert.rejects(
      () => defReader.read(),
      (err) => err instanceof DOMException && err.name === 'AbortError',
      'A3-08: releasePrebuffer() without reason must reject consumer with AbortError'
    );
    assert.equal(completeCalls, 0);
    defReader.releaseLock();

    // Explicit null reason preserves null consistently (never coerces to clean EOF):
    const nullBody = new ReadableStream({
      pull() {
        return new Promise(() => {});
      },
    });
    const nullReq = new Request(`${swOrigin}/null-reason`, { method: 'POST', body: nullBody, duplex: 'half' });
    const nullCreated = await streamBridgeMod.createTransferableRequestBody(
      nullReq,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    await nullCreated.releasePrebuffer(null);
    const nullReader = nullCreated.bodyStream.getReader();
    await assert.rejects(
      () => nullReader.read(),
      (err) => err === null,
      'A3-08: releasePrebuffer(null) must reject consumer with null (never emit clean EOF)'
    );
    assert.equal(completeCalls, 0);
    nullReader.releaseLock();

    // Already-cancelled consumer stream + subsequent releasePrebuffer() produces 0 unhandled rejections:
    const cancelReasons2 = [];
    const cancelledBody = new ReadableStream({
      pull() {
        return new Promise(() => {});
      },
      cancel(r) {
        cancelReasons2.push(r);
      },
    });
    const cancelledReq = new Request(`${swOrigin}/already-cancelled`, {
      method: 'POST',
      body: cancelledBody,
      duplex: 'half',
    });
    const cancelledCreated = await streamBridgeMod.createTransferableRequestBody(cancelledReq, undefined, {
      prebufferForContentLength: false,
    });
    await cancelledCreated.bodyStream.cancel('consumer-cancel');
    await cancelledCreated.releasePrebuffer('late-release');
    assert.deepEqual(cancelReasons2, ['consumer-cancel']);

    // Unexpected externally locked rawBody (without preReleased or preReachedEof) MUST error, NEVER emit clean EOF:
    const lockedBody = new ReadableStream({
      start(c) {
        c.enqueue(new Uint8Array([4, 5, 6]));
      },
    });
    const lockedReq = new Request(`${swOrigin}/locked-body`, { method: 'POST', body: lockedBody, duplex: 'half' });
    // Lock req.body externally BEFORE createTransferableRequestBody's pull() acquires its reader:
    const externalReader = lockedReq.body.getReader();
    const lockedCreated = await streamBridgeMod.createTransferableRequestBody(
      lockedReq,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    const outLockedReader = lockedCreated.bodyStream.getReader();
    await assert.rejects(
      () => outLockedReader.read(),
      (err) => err instanceof DOMException && err.name === 'AbortError',
      'A3-08: unexpected rawBody.locked in pull() must error stream (never emit clean EOF)'
    );
    assert.equal(completeCalls, 0);
    outLockedReader.releaseLock();
    externalReader.releaseLock();
    await lockedReq.body.cancel().catch(() => {});
  }

  // 3. executeTunnelRequest: early 204 response cancels mid-pull upload without onComplete();
  //    RESP_START unbinds abort listener so post-header abort does not kill chunked response;
  //    and failRequest / RESP_ERROR signal chunkedDownloader.error(...):
  {
    const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
    const bridgeCh = new MessageChannel();
    const fakeScope = { location: { origin: swOrigin } };
    try {
      assert.equal(
        reg.attachPort(
          'tab-a308',
          'https://portal.example',
          { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080' },
          bridgeCh.port1
        ),
        true
      );
      const sess = reg.getSessionByTabId('tab-a308');

      // 3a. Early 204 response during active upload pull cancels upload without calling uploadProgress.onComplete():
      {
        let uploadCompleteCalls = 0;
        let sourceCancelled = false;
        let portalReadPromise = null;
        let markUploadPullActive;
        const uploadPullActive = new Promise((r) => {
          markUploadPullActive = r;
        });
        bridgeCh.port2.onmessage = (ev) => {
          const reqPort = ev.ports?.[0];
          if (!reqPort) return;
          if (ev.data.bodyStream) {
            portalReadPromise = ev.data.bodyStream.getReader().read().catch(() => {});
          }
          void uploadPullActive.then(() => {
            reqPort.postMessage({ type: 'RESP_START', status: 204, headers: [], hasBody: false });
          });
        };
        const hangingUpload = new ReadableStream({
          pull() {
            markUploadPullActive();
            return new Promise(() => {});
          },
          cancel() {
            sourceCancelled = true;
          },
        });
        const req = new Request(`${swOrigin}/early-204`, { method: 'POST', body: hangingUpload, duplex: 'half' });
        const { response } = await streamBridgeMod.executeTunnelRequest(
          fakeScope,
          reg,
          sess,
          req,
          '/early-204',
          [{ name: 'content-length', value: '100' }],
          0,
          [],
          undefined,
          {
            onBytes() {},
            onComplete() {
              uploadCompleteCalls++;
            },
          }
        );
        await response.done;
        if (portalReadPromise) await portalReadPromise;
        assert.equal(response.status, 204);
        assert.equal(sourceCancelled, true, 'early 204 cleanupPort must cancel underlying upload stream');
        assert.equal(uploadCompleteCalls, 0, 'early 204 must NOT invoke uploadProgress.onComplete()');
      }

      // 3b. RESP_START removes request.signal abort listener so post-header abort does NOT kill chunked response:
      {
        let activeReqPort = null;
        bridgeCh.port2.onmessage = (ev) => {
          activeReqPort = ev.ports?.[0] || null;
          activeReqPort?.postMessage({
            type: 'RESP_START',
            status: 200,
            headers: [{ name: 'content-type', value: 'text/plain' }],
            hasBody: true,
            chunkedBody: true,
          });
        };
        const ac = new AbortController();
        const req = new Request(`${swOrigin}/post-head-abort`, { method: 'GET', signal: ac.signal });
        const { response } = await streamBridgeMod.executeTunnelRequest(
          fakeScope,
          reg,
          sess,
          req,
          '/post-head-abort',
          []
        );
        assert.equal(response.status, 200);
        assert.ok(response.bodyStream);
        // Abort AFTER RESP_START: must NOT error the chunked response stream!
        ac.abort();
        const payload = new TextEncoder().encode('survived-post-header-abort');
        activeReqPort.postMessage({ type: 'RESP_CHUNK', data: payload.buffer }, [payload.buffer]);
        activeReqPort.postMessage({ type: 'RESP_DONE' });
        const bodyText = await new Response(response.bodyStream).text();
        assert.equal(bodyText, 'survived-post-header-abort', 'A3-08: post-RESP_START abort must not kill response');
        await response.done;
      }

      // 3c. failRequest signals chunkedDownloader.error(...) if triggered while chunkedDownloader is active:
      {
        let activeReqPort = null;
        bridgeCh.port2.onmessage = (ev) => {
          activeReqPort = ev.ports?.[0] || null;
          activeReqPort?.postMessage({
            type: 'RESP_START',
            status: 200,
            headers: [],
            hasBody: true,
            chunkedBody: true,
          });
        };
        // Synthetic signal that retains the listener to directly test failRequest's chunkedDownloader.error(err):
        let capturedAbortCb = null;
        let removedCount = 0;
        const fakeReq = {
          method: 'GET',
          body: null,
          signal: {
            aborted: false,
            addEventListener(type, fn) {
              if (type === 'abort') capturedAbortCb = fn;
            },
            removeEventListener(type, fn) {
              if (type === 'abort' && fn === capturedAbortCb) removedCount++;
            },
          },
        };
        const { response } = await streamBridgeMod.executeTunnelRequest(
          fakeScope,
          reg,
          sess,
          fakeReq,
          '/fail-req-chunked',
          []
        );
        assert.equal(removedCount, 1, 'RESP_START must call removeEventListener for abort');
        assert.ok(typeof capturedAbortCb === 'function');
        const dlReader = response.bodyStream.getReader();
        const readP = dlReader.read();
        capturedAbortCb(); // directly invokes failRequest(AbortError) while chunkedDownloader is live
        await assert.rejects(() => readP, (err) => err && err.name === 'AbortError');
        await response.done;
      }
    } finally {
      bridgeCh.port1.close();
      bridgeCh.port2.close();
    }
  }

  // Flush microtasks + one macrotask turn so any latent unhandledRejection surfaces before asserting 0:
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(
    unhandledRejections.length,
    0,
    `A3-08: expected 0 unhandledRejections across releasePrebuffer/cancel/abort tests, got: ${unhandledRejections.map(String).join('; ')}`
  );
  } finally {
    process.off('unhandledRejection', onUnhandledRejection);
  }
});

test('A3-08 (E2E): mid-upload abort with delayed RESP_CANCEL emits RESET and ZERO DATA|FIN frames across stream_bridge -> TunnelBridge -> PoolMux', async () => {
  const swOrigin = 'https://sbx-a308-e2e.sandbox.example';
  const unhandledRejections = [];
  const onUnhandledRejection = (reason) => {
    unhandledRejections.push(reason);
  };
  process.on('unhandledRejection', onUnhandledRejection);

  const mux = new muxMod.PoolMux(1, {});
  const bridge = new bridgeMod.TunnelBridge();
  const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
  const bridgeCh = new MessageChannel();
  const reqProxyCh = new MessageChannel();
  const fakeScope = { location: { origin: swOrigin } };
  let swReqPort = null;

  try {
    const emittedFrames = [];
    let markFirstData;
    const firstDataSent = new Promise((r) => {
      markFirstData = r;
    });
    let markTerminalFrame;
    const terminalFrameSent = new Promise((r) => {
      markTerminalFrame = r;
    });
    const fakeCtrlDC = { readyState: 'open', bufferedAmount: 0, send() {}, close() {} };
    const fakeLaneDC = {
      readyState: 'open',
      bufferedAmount: 0,
      send(buf) {
        const f = frameMod.decodeFrame(new Uint8Array(buf));
        emittedFrames.push({
          streamId: f.streamId,
          type: f.type,
          flags: f.flags,
          payloadLen: f.payload.byteLength,
        });
        if (f.type === frameMod.FrameType.DATA && f.payload.byteLength > 0) {
          markFirstData();
        }
        if (
          f.type === frameMod.FrameType.RESET ||
          (f.type === frameMod.FrameType.DATA && (f.flags & frameMod.FrameFlag.FIN) !== 0)
        ) {
          markTerminalFrame(f);
        }
      },
      close() {},
    };

    mux.attachControlDC(fakeCtrlDC);
    mux.attachLaneDC(0, fakeLaneDC);
    bridge.setContext(
      mux,
      swOrigin,
      { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080', sameSiteMode: false },
      null
    );

    assert.equal(
      reg.attachPort(
        'tab-e2e-abort',
        'https://portal.example',
        { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080' },
        bridgeCh.port1
      ),
      true
    );
    const sess = reg.getSessionByTabId('tab-e2e-abort');

    // Deterministic cross-port delay gate: hold RESP_CANCEL on reqPort while the transferred
    // ReadableStream delivers its signal over its independent internal MessagePort first!
    const heldCancels = [];
    let markCancelHeld;
    const cancelHeld = new Promise((r) => {
      markCancelHeld = r;
    });
    let sawTransferredStream = false;

    bridgeCh.port2.onmessage = (ev) => {
      const msg = ev.data;
      if (!msg || msg.type !== 'TUNNEL_FETCH_REQUEST') return;
      swReqPort = ev.ports?.[0] || null;
      if (!swReqPort) return;
      sawTransferredStream = Boolean(msg.bodyStream);

      reqProxyCh.port1.onmessage = (portalEv) => {
        try {
          swReqPort.postMessage(portalEv.data);
        } catch {
          // ignore if SW already closed port
        }
      };
      swReqPort.onmessage = (swEv) => {
        if (swEv.data?.type === 'RESP_CANCEL') {
          heldCancels.push(swEv.data);
          markCancelHeld();
          return;
        }
        try {
          reqProxyCh.port1.postMessage(swEv.data);
        } catch {
          // ignore
        }
      };
      void bridge.handleFetchRequest(msg, reqProxyCh.port2);
    };

    let uploadCompleteCalls = 0;
    let chunkPulls = 0;
    const chunkedBody = new ReadableStream({
      pull(controller) {
        chunkPulls++;
        if (chunkPulls === 1) {
          controller.enqueue(new Uint8Array(64).fill(0x41));
          return;
        }
        // Stay open past PREBUFFER_CL_DEADLINE_MS (chunked upload, no Content-Length) until aborted:
        return new Promise(() => {});
      },
    });
    const ac = new AbortController();
    const req = new Request(`${swOrigin}/chunked-abort-e2e`, {
      method: 'POST',
      body: chunkedBody,
      duplex: 'half',
      signal: ac.signal,
    });

    const reqPromise = streamBridgeMod.executeTunnelRequest(
      fakeScope,
      reg,
      sess,
      req,
      '/chunked-abort-e2e',
      [{ name: 'content-type', value: 'application/octet-stream' }],
      0,
      [],
      undefined,
      {
        onBytes() {},
        onComplete() {
          uploadCompleteCalls++;
        },
      }
    );

    // Wait until Portal has actually put the first chunked DATA frame onto PoolMux:
    await firstDataSent;
    assert.equal(sawTransferredStream, true, 'E2E test must exercise Transferable ReadableStream fast path');

    // Abort mid-upload while RESP_CANCEL is deterministically held on reqPort:
    ac.abort();
    await assert.rejects(() => reqPromise, (err) => err && err.name === 'AbortError');
    await cancelHeld;
    const terminalFrame = await terminalFrameSent;

    // Now release the delayed RESP_CANCEL and flush MessagePorts to confirm no late DATA|FIN ever emits:
    for (const m of heldCancels) {
      try {
        reqProxyCh.port1.postMessage(m);
      } catch {
        // ignore
      }
    }
    await new Promise((resolve) => {
      const fence = new MessageChannel();
      fence.port1.onmessage = () => {
        fence.port1.close();
        fence.port2.close();
        resolve();
      };
      fence.port2.postMessage(null);
    });

    const dataFinFrames = emittedFrames.filter(
      (f) => f.type === frameMod.FrameType.DATA && (f.flags & frameMod.FrameFlag.FIN) !== 0
    );
    const resetFrames = emittedFrames.filter((f) => f.type === frameMod.FrameType.RESET);
    const headerFrames = emittedFrames.filter((f) => f.type === frameMod.FrameType.HEADERS);
    const bodyDataFrames = emittedFrames.filter(
      (f) => f.type === frameMod.FrameType.DATA && f.payloadLen > 0
    );

    assert.equal(
      dataFinFrames.length,
      0,
      `A3-08 P2 data-integrity regression: aborted chunked upload emitted DATA|FIN before/despite delayed RESP_CANCEL: ${JSON.stringify(emittedFrames)}`
    );
    assert.equal(terminalFrame.type, frameMod.FrameType.RESET, 'terminal mux frame on mid-upload abort MUST be RESET');
    assert.equal(
      frameMod.decodeResetPayload(terminalFrame.payload),
      frameMod.ErrorCode.CANCEL,
      'A3-08 (E2E): AbortError on transferred upload stream must emit RESET(CANCEL), not INTERNAL_ERROR'
    );
    assert.ok(headerFrames.length >= 1, 'HEADERS frame must have been emitted');
    assert.ok(bodyDataFrames.length >= 1, 'initial DATA chunk must have been emitted before abort');
    assert.ok(resetFrames.length >= 1, 'RESET frame must be emitted when transferred upload stream errors');
    assert.equal(uploadCompleteCalls, 0, 'aborted upload must NEVER fire uploadProgress.onComplete()');

    // Second E2E sub-case: non-abort source stream error mid-upload must emit RESET(INTERNAL_ERROR) and ZERO DATA|FIN:
    {
      const emittedFrames2 = [];
      let markFirstData2;
      const firstDataSent2 = new Promise((r) => {
        markFirstData2 = r;
      });
      let markTerminal2;
      const terminalSent2 = new Promise((r) => {
        markTerminal2 = r;
      });
      const prevSend = fakeLaneDC.send;
      fakeLaneDC.send = (buf) => {
        const f = frameMod.decodeFrame(new Uint8Array(buf));
        emittedFrames2.push({
          streamId: f.streamId,
          type: f.type,
          flags: f.flags,
          payloadLen: f.payload.byteLength,
        });
        if (f.type === frameMod.FrameType.DATA && f.payload.byteLength > 0) {
          markFirstData2();
        }
        if (
          f.type === frameMod.FrameType.RESET ||
          (f.type === frameMod.FrameType.DATA && (f.flags & frameMod.FrameFlag.FIN) !== 0)
        ) {
          markTerminal2(f);
        }
      };
      const reqProxyCh2 = new MessageChannel();
      let swReqPort2 = null;
      bridgeCh.port2.onmessage = (ev) => {
        const msg = ev.data;
        if (!msg || msg.type !== 'TUNNEL_FETCH_REQUEST') return;
        swReqPort2 = ev.ports?.[0] || null;
        if (!swReqPort2) return;
        reqProxyCh2.port1.onmessage = (portalEv) => {
          try {
            swReqPort2.postMessage(portalEv.data);
          } catch {
            // ignore
          }
        };
        swReqPort2.onmessage = (swEv) => {
          try {
            reqProxyCh2.port1.postMessage(swEv.data);
          } catch {
            // ignore
          }
        };
        void bridge.handleFetchRequest(msg, reqProxyCh2.port2);
      };
      try {
        let errCtrl;
        let pulls2 = 0;
        const errBody = new ReadableStream({
          start(c) {
            errCtrl = c;
          },
          pull(c) {
            pulls2++;
            if (pulls2 === 1) {
              c.enqueue(new Uint8Array(64).fill(0x42));
              return;
            }
            return new Promise(() => {});
          },
        });
        const req2 = new Request(`${swOrigin}/chunked-err-e2e`, {
          method: 'POST',
          body: errBody,
          duplex: 'half',
        });
        const req2P = streamBridgeMod.executeTunnelRequest(
          fakeScope,
          reg,
          sess,
          req2,
          '/chunked-err-e2e',
          [{ name: 'content-type', value: 'application/octet-stream' }]
        );
        await firstDataSent2;
        errCtrl.error(new Error('disk read boom'));
        const term2 = await terminalSent2;
        const resp2 = await req2P;
        await resp2.response.done;
        const dataFin2 = emittedFrames2.filter(
          (f) => f.type === frameMod.FrameType.DATA && (f.flags & frameMod.FrameFlag.FIN) !== 0
        );
        assert.equal(dataFin2.length, 0, 'non-abort upload stream error must emit ZERO DATA|FIN frames');
        assert.equal(term2.type, frameMod.FrameType.RESET);
        assert.equal(
          frameMod.decodeResetPayload(term2.payload),
          frameMod.ErrorCode.INTERNAL_ERROR,
          'non-abort upload stream error must preserve RESET(INTERNAL_ERROR)'
        );
        assert.equal(resp2.response.status, 502);
      } finally {
        fakeLaneDC.send = prevSend;
        swReqPort2?.close();
        reqProxyCh2.port1.close();
        reqProxyCh2.port2.close();
      }
    }

    // Flush one macrotask turn so any latent unhandledRejection surfaces before asserting 0:
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(
      unhandledRejections.length,
      0,
      `A3-08 (E2E): expected 0 unhandledRejections, got: ${unhandledRejections.map(String).join('; ')}`
    );
  } finally {
    process.off('unhandledRejection', onUnhandledRejection);
    bridge.destroy();
    mux.close();
    swReqPort?.close();
    bridgeCh.port1.close();
    bridgeCh.port2.close();
    reqProxyCh.port1.close();
    reqProxyCh.port2.close();
  }
});
