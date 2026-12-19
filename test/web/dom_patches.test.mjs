import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop, flushMicrotasks, waitForCondition } from './_helpers.mjs';

const [
  fetchMod,
  sessionRegMod,
  streamBridgeMod,
] = await Promise.all([
  loadTsModule('web/src/sw/fetch_router.ts'),
  loadTsModule('web/src/sw/session_registry.ts'),
  loadTsModule('web/src/sw/stream_bridge.ts'),
]);
test('v5.0.4 Sweep Regressions: F-06 (<object>/<embed> CSP + Blob Patch), F-09 (Alive-Port Timeout), F-08b (Eviction Resilience), F-03 (Modal Inert & Focus), F-04 (Detached Anchor Click)', async () => {
  const fetchMod = await loadTsModule('web/src/sw/fetch_router.ts');
  const sessionRegMod = await loadTsModule('web/src/sw/session_registry.ts');
  const streamBridgeMod = await loadTsModule('web/src/sw/stream_bridge.ts');
  const objMod = await loadTsModule('web/src/patch/object_embed_patch.ts');
  const navMod = await loadTsModule('web/src/patch/nav_patch.ts');
  const modalsMod = await loadTsModule('web/src/portal/ui/modals.ts');
  const stageRecMod = await loadTsModule('web/src/portal/core/stage_recovery.ts');

  const swOrigin = 'https://sbx-v504.sandbox.example.net';
  const portalOrigin = 'https://portal.example.com';
  const backendOrigin = 'http://127.0.0.1:3001';

  // --- 1. F-06 Part A: CSP3 multi-policy Zero-Leak intersection for object-src ---
  {
    // 1a. No upstream CSP -> gateway appends `frame-ancestors ...; object-src blob: data:`.
    const noCsp = fetchMod.buildSafeResponseHeaders(
      [{ name: 'content-type', value: 'text/html; charset=utf-8' }],
      { stripContentLength: true, frameAncestorsOrigin: portalOrigin, swOrigin, backendOrigin }
    );
    const noCspHdr = noCsp.headers.get('content-security-policy') || '';
    assert.ok(
      noCspHdr.includes(`frame-ancestors 'self' ${portalOrigin}; object-src blob: data:`),
      `F-06: navigation without upstream CSP must enforce object-src blob: data:, got: ${noCspHdr}`
    );

    // 1b. Upstream `object-src 'none'` MUST NEVER be relaxed to allow `blob:` (nor touch frame-src!).
    const strictObj = fetchMod.rewriteUpstreamCsp("default-src 'self'; object-src 'none'", {
      swOrigin,
      backendOrigin,
    });
    assert.equal(strictObj.policy, "default-src 'self'; object-src 'none'", `F-06 negative: object-src 'none' must remain strictly untouched: ${strictObj.policy}`);

    // 1b2. Upstream `default-src 'self'; frame-src 'none'` MUST NEVER relax `frame-src 'none'`!
    const strictFrame = fetchMod.rewriteUpstreamCsp("default-src 'self'; frame-src 'none'", {
      swOrigin,
      backendOrigin,
    });
    assert.ok(strictFrame.policy.includes("frame-src 'none'"), `F-06 negative: frame-src 'none' must stay intact: ${strictFrame.policy}`);
    assert.equal(/frame-src[^;]*blob:/i.test(strictFrame.policy), false, `F-06 negative: frame-src 'none' must NEVER gain blob:: ${strictFrame.policy}`);

    // 1c. Upstream `default-src 'none'` MUST NEVER synthesize `object-src ... blob:`.
    const strictDef = fetchMod.rewriteUpstreamCsp("default-src 'none'", {
      swOrigin,
      backendOrigin,
    });
    assert.equal(/object-src/i.test(strictDef.policy), false, `F-06 negative: default-src 'none' must NOT synthesize object-src: ${strictDef.policy}`);

    // 1d. Upstream `object-src https://other.example` (does not allow self/backend) MUST NOT gain blob:.
    const foreignObj = fetchMod.rewriteUpstreamCsp("object-src https://other.example", {
      swOrigin,
      backendOrigin,
    });
    assert.equal(foreignObj.policy.includes('blob:'), false, `F-06 negative: foreign-only object-src must NOT gain blob:: ${foreignObj.policy}`);

    // 1e. Upstream `default-src 'self'` (without explicit object-src/frame-src) synthesizes `object-src` & `frame-src` with `blob:`
    //     WITHOUT widening `default-src` itself!
    const defSelf = fetchMod.rewriteUpstreamCsp("default-src 'self'", {
      swOrigin,
      backendOrigin,
    });
    assert.match(defSelf.policy, /default-src 'self'(?:;|$)/, `F-06: default-src must not be widened: ${defSelf.policy}`);
    assert.match(defSelf.policy, /object-src 'self' blob:/, `F-06: default-src 'self' must synthesize object-src with blob:: ${defSelf.policy}`);
    assert.match(defSelf.policy, /frame-src 'self' blob:/, `F-06: default-src 'self' must synthesize frame-src with blob: for SVG <object>: ${defSelf.policy}`);

    // 1f. Upstream `object-src http://127.0.0.1:3001` maps backendOrigin -> 'self' and adds blob:.
    const backendObj = fetchMod.rewriteUpstreamCsp(`object-src ${backendOrigin}`, {
      swOrigin,
      backendOrigin,
    });
    assert.equal(backendObj.policy, "object-src 'self' blob:", `F-06: backendOrigin object-src rewrite mismatch: ${backendObj.policy}`);

    // 1g. Worker scripts (`forWorker: true`) MUST NOT synthesize `object-src`.
    const workerCsp = fetchMod.rewriteUpstreamCsp("default-src 'self'", {
      swOrigin,
      backendOrigin,
      forWorker: true,
    });
    assert.equal(workerCsp.policy.includes('object-src'), false, `F-06: worker CSP must not include object-src: ${workerCsp.policy}`);

    // 1h. Static file sandbox CSP (`preserveFileSandboxCSP`) retains upstream `object-src 'none'` verbatim.
    const staticRes = fetchMod.buildSafeResponseHeaders(
      [
        {
          name: 'content-security-policy',
          value: "sandbox allow-same-origin; default-src 'none'; script-src 'none'; object-src 'none'",
        },
      ],
      { stripContentLength: false, frameAncestorsOrigin: portalOrigin, swOrigin, backendOrigin }
    );
    const staticCsp = staticRes.headers.get('content-security-policy') || '';
    assert.ok(staticCsp.includes("object-src 'none'"), `F-06: static sandbox must keep object-src 'none': ${staticCsp}`);
  }

  // --- 2. F-06 Part B: object_embed_patch.ts (bounded 32 MiB cap, Blob rendering, revokeObjectURL, race gen) ---
  {
    const savedLoc = globalThis.location;
    const savedDoc = globalThis.document;
    const savedWin = globalThis.window;
    const savedObjEl = globalThis.HTMLObjectElement;
    const savedEmbEl = globalThis.HTMLEmbedElement;
    const savedMO = globalThis.MutationObserver;
    const savedErr = console.error;
    const errLogs = [];
    console.error = (...args) => errLogs.push(args.join(' '));
    try {
      globalThis.location = new URL(`${swOrigin}/dashboard`);
      const cfg = { nodeId: 'kuma', portalOrigin, backendOrigin, initCookies: [] };

      // 2a. URL resolution positive & negative matrix.
      assert.equal(objMod.resolveObjectEmbedUrl('/icon.svg', cfg, `${swOrigin}/dashboard`), `${swOrigin}/icon.svg`);
      assert.equal(objMod.resolveObjectEmbedUrl(`${backendOrigin}/icon.svg?v=1`, cfg, `${swOrigin}/dashboard`), `${swOrigin}/icon.svg?v=1`);
      assert.equal(objMod.resolveObjectEmbedUrl('blob:https://sbx-v504.sandbox.example.net/abc', cfg, `${swOrigin}/dashboard`), null);
      assert.equal(objMod.resolveObjectEmbedUrl('data:image/svg+xml,<svg/>', cfg, `${swOrigin}/dashboard`), null);
      assert.equal(objMod.resolveObjectEmbedUrl('https://evil.example/icon.svg', cfg, `${swOrigin}/dashboard`), null);
      assert.equal(objMod.resolveObjectEmbedUrl('/__p2p_gw__/boot.js', cfg, `${swOrigin}/dashboard`), null);
      assert.equal(objMod.resolveObjectEmbedUrl('#frag', cfg, `${swOrigin}/dashboard`), null);
      assert.equal(objMod.resolveObjectEmbedUrl('', cfg, `${swOrigin}/dashboard`), null);

      // 2b. Full lifecycle: parser-discovered <object>/<embed>, backendOrigin rewrite, >maxBytes rejection,
      //     replacement revokes old Blob URL, DOM removal revokes Blob URL, and pagehide cleans up!
      class FakeElement {
        constructor(tag) {
          this.tagName = tag.toUpperCase();
          this.isConnected = true;
          this._attrs = new Map();
        }
        getAttribute(n) {
          const k = n.toLowerCase();
          return this._attrs.has(k) ? this._attrs.get(k) : null;
        }
        setAttribute(n, v) {
          this._attrs.set(n.toLowerCase(), String(v));
        }
        removeAttribute(n) {
          this._attrs.delete(n.toLowerCase());
        }
      }
      class FakeObjectElement extends FakeElement {
        constructor() {
          super('object');
        }
        get data() {
          return this.getAttribute('data') || '';
        }
        set data(v) {
          this.setAttribute('data', v);
        }
      }
      class FakeEmbedElement extends FakeElement {
        constructor() {
          super('embed');
        }
        get src() {
          return this.getAttribute('src') || '';
        }
        set src(v) {
          this.setAttribute('src', v);
        }
      }
      globalThis.HTMLObjectElement = FakeObjectElement;
      globalThis.HTMLEmbedElement = FakeEmbedElement;

      let moCallback = null;
      globalThis.MutationObserver = class FakeMO {
        constructor(cb) {
          moCallback = cb;
        }
        observe() {}
        disconnect() {}
      };
      const winListeners = {};
      globalThis.window = {
        addEventListener(ev, fn) {
          (winListeners[ev] ||= []).push(fn);
        },
        removeEventListener() {},
      };

      const objIcon = new FakeObjectElement();
      objIcon._attrs.set('data', '/icon.svg');
      const embPdf = new FakeEmbedElement();
      embPdf._attrs.set('src', `${backendOrigin}/chart.svg`);
      const objBig = new FakeObjectElement();
      objBig._attrs.set('data', '/huge.bin');
      const allEls = [objIcon, embPdf, objBig];

      globalThis.document = {
        baseURI: `${swOrigin}/dashboard`,
        readyState: 'complete',
        documentElement: { nodeType: 1 },
        querySelectorAll(sel) {
          return sel.includes('object') ? allEls : [];
        },
        addEventListener() {},
      };

      const fetchedUrls = [];
      const createdBlobs = [];
      const revokedUrls = [];
      let blobSeq = 0;

      const handle = objMod.installObjectEmbedPatch(cfg, {
        maxBytes: 1024, // 1 KiB test cap for fast deterministic OOM boundary verification
        maxTotalBytes: 4096,
        fetchImpl: async (url) => {
          fetchedUrls.push(String(url));
          if (String(url).endsWith('/icon.svg')) {
            return new Response('<svg id="kuma"/>', {
              status: 200,
              headers: { 'content-type': 'image/svg+xml' },
            });
          }
          if (String(url).endsWith('/icon2.svg')) {
            return new Response('<svg id="kuma2"/>', {
              status: 200,
              headers: { 'content-type': 'image/svg+xml' },
            });
          }
          if (String(url).endsWith('/chart.svg')) {
            return new Response('<svg id="chart"/>', {
              status: 200,
              headers: { 'content-type': 'image/svg+xml' },
            });
          }
          if (String(url).endsWith('/huge.bin')) {
            // Chunked response without Content-Length exceeding maxBytes (1024 B) -> streaming cap MUST reject!
            const s = new ReadableStream({
              start(c) {
                c.enqueue(new Uint8Array(600));
                c.enqueue(new Uint8Array(600));
                c.close();
              },
            });
            return new Response(s, { status: 200, headers: { 'content-type': 'application/octet-stream' } });
          }
          return new Response('not found', { status: 404 });
        },
        createObjectURL: (blob) => {
          const u = `blob:${swOrigin}/obj-${++blobSeq}`;
          createdBlobs.push({ url: u, type: blob.type, size: blob.size });
          return u;
        },
        revokeObjectURL: (u) => {
          revokedUrls.push(u);
        },
      });

      // Wait deterministically for the 3 initial fetches & 2 valid Blob URLs to settle.
      await waitForCondition(
        () => fetchedUrls.length === 3 && createdBlobs.length === 2,
        2000,
        '3 initial object fetches'
      );
      await flushEventLoop();
      assert.deepEqual(
        fetchedUrls.sort(),
        [`${swOrigin}/chart.svg`, `${swOrigin}/huge.bin`, `${swOrigin}/icon.svg`],
        'F-06: patch must fetch same-origin and rewritten backendOrigin <object>/<embed> URLs'
      );
      assert.equal(objIcon.getAttribute('data'), `blob:${swOrigin}/obj-1`);
      assert.equal(embPdf.getAttribute('src'), `blob:${swOrigin}/obj-2`);
      assert.equal(objBig.getAttribute('data'), '/huge.bin', 'F-06 negative: oversized streaming response must NOT become a Blob URL');
      assert.equal(createdBlobs.length, 2);
      assert.equal(createdBlobs[0].type, 'image/svg+xml');
      assert.equal(handle.getActiveBlobCount(), 2);

      // Replacing objIcon.data -> '/icon2.svg' fetches new Blob and revokes old Blob URL.
      objIcon.data = '/icon2.svg';
      await waitForCondition(
        () => objIcon.getAttribute('data') === `blob:${swOrigin}/obj-3`,
        2000,
        'objIcon blob update'
      );
      assert.equal(objIcon.getAttribute('data'), `blob:${swOrigin}/obj-3`);
      assert.ok(revokedUrls.includes(`blob:${swOrigin}/obj-1`), 'F-06: replacing <object data> MUST revoke previous Blob URL');

      // Detached element setAttribute MUST NOT fetch until connected (sets shared placeholder blob:, never raw HTTP URL).
      const detachedObj = new FakeObjectElement();
      detachedObj.isConnected = false;
      const beforeDetachedCount = fetchedUrls.length;
      detachedObj.setAttribute('data', '/icon.svg');
      await flushEventLoop();
      assert.equal(fetchedUrls.length, beforeDetachedCount, 'F-06 negative: permanently detached <object> must not fetch');
      const placeholderUrl = detachedObj.getAttribute('data');
      assert.ok(
        placeholderUrl && placeholderUrl.startsWith(`blob:${swOrigin}/`),
        `F-06: intercepted setAttribute on detached <object> uses shared placeholder blob:, got ${placeholderUrl}`
      );

      // Connecting via MutationObserver triggers the pending fetch and swaps in-place to the real SVG Blob!
      detachedObj.isConnected = true;
      moCallback([{ type: 'childList', addedNodes: [detachedObj], removedNodes: [] }]);
      await waitForCondition(
        () => {
          const v = detachedObj.getAttribute('data');
          return Boolean(v && v.startsWith(`blob:${swOrigin}/`) && v !== placeholderUrl);
        },
        2000,
        'reattached detachedObj blob'
      );
      const realDetachedBlob = detachedObj.getAttribute('data');
      assert.ok(realDetachedBlob && realDetachedBlob.startsWith(`blob:${swOrigin}/`) && realDetachedBlob !== placeholderUrl);

      // Disconnecting via MutationObserver revokes its Blob URL!
      detachedObj.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [detachedObj] }]);
      await waitForCondition(
        () => revokedUrls.includes(realDetachedBlob),
        2000,
        'detachedObj revokeObjectURL'
      );
      assert.ok(revokedUrls.includes(realDetachedBlob), 'F-06: removing <object> from DOM MUST revoke its Blob URL');

      // Non-persisted pagehide revokes ALL remaining active Blob URLs plus the shared placeholder (zero leaks).
      for (const fn of winListeners.pagehide || []) fn({ persisted: false });
      assert.ok(revokedUrls.includes(`blob:${swOrigin}/obj-2`));
      assert.ok(revokedUrls.includes(`blob:${swOrigin}/obj-3`));
      assert.ok(revokedUrls.includes(placeholderUrl), 'F-06: pagehide MUST revoke shared placeholder Blob URL');
      assert.equal(handle.getActiveBlobCount(), 0);
      assert.equal(handle.getLiveBlobBytes(), 0);
    } finally {
      console.error = savedErr;
      if (savedLoc === undefined) delete globalThis.location;
      else globalThis.location = savedLoc;
      if (savedDoc === undefined) delete globalThis.document;
      else globalThis.document = savedDoc;
      if (savedWin === undefined) delete globalThis.window;
      else globalThis.window = savedWin;
      if (savedObjEl === undefined) delete globalThis.HTMLObjectElement;
      else globalThis.HTMLObjectElement = savedObjEl;
      if (savedEmbEl === undefined) delete globalThis.HTMLEmbedElement;
      else globalThis.HTMLEmbedElement = savedEmbEl;
      if (savedMO === undefined) delete globalThis.MutationObserver;
      else globalThis.MutationObserver = savedMO;
    }
  }

  // --- 3. F-09: stream_bridge.ts alive bridgePort throws timeout Error (504), NOT DeadBridgePortError (503 evicted) ---
  {
    const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const chAlive = new MessageChannel();
    const chDead = new MessageChannel();
    try {
      // 3a. Alive port: postMessage throws on TUNNEL_FETCH_REQUEST (triggers DeadBridgePortError in sendSingleAttempt),
      //     but registry.pingBridgePort responds BRIDGE_PONG (alive === true) -> MUST NOT evict port or throw DeadBridgePortError!
      let evictedCalled = false;
      const aliveProxyPort = {
        postMessage(msg) {
          if (msg && msg.type === 'TUNNEL_FETCH_REQUEST') {
            throw new Error('simulated transient post failure');
          }
          return chAlive.port1.postMessage(msg);
        },
        close() {
          chAlive.port1.close();
        },
        start() {
          chAlive.port1.start();
        },
        set onmessage(fn) {
          chAlive.port1.onmessage = fn;
        },
        get onmessage() {
          return chAlive.port1.onmessage;
        },
      };
      chAlive.port2.onmessage = (ev) => {
        if (ev.data?.type === 'BRIDGE_PING') {
          chAlive.port2.postMessage({ type: 'BRIDGE_PONG', pingId: ev.data.pingId });
        }
      };
      reg.attachPort(
        'tab-alive-stall',
        portalOrigin,
        { nodeId: 'n-stall', backendOrigin, isStaticMode: false, sameSiteMode: false },
        aliveProxyPort
      );
      reg.bindClient('win-stall', 'tab-alive-stall', true);
      const origEvict = reg.evictDeadPort.bind(reg);
      reg.evictDeadPort = (...args) => {
        evictedCalled = true;
        return origEvict(...args);
      };

      const sessAlive = reg.getSessionByTabId('tab-alive-stall');
      let caughtAliveErr = null;
      try {
        await streamBridgeMod.executeTunnelRequest(
          {},
          reg,
          sessAlive,
          new Request(`${swOrigin}/slow-ack`, { method: 'GET' }),
          '/slow-ack',
          [],
          0,
          []
        );
      } catch (e) {
        caughtAliveErr = e;
      }
      assert.ok(caughtAliveErr instanceof Error, 'F-09: stalled alive port must still reject');
      assert.equal(
        caughtAliveErr instanceof streamBridgeMod.DeadBridgePortError,
        false,
        `F-09 regression: alive bridgePort MUST NOT throw DeadBridgePortError (got ${caughtAliveErr?.name}: ${caughtAliveErr?.message})`
      );
      assert.match(caughtAliveErr.message, /timeout/i, 'F-09: alive bridgePort rejection must be a timeout error (maps to 504)');
      assert.equal(evictedCalled, false, 'F-09 regression: alive bridgePort must NOT be evicted');
      assert.ok(reg.getSessionByTabId('tab-alive-stall')?.port, 'F-09: session port must remain intact');

      // End-to-end through handleFetchEvent: returns 504 WITHOUT x-p2p-sw-evicted!
      const stallMsgs = [];
      const swScopeStall = {
        location: { origin: swOrigin },
        clients: {
          get: async () => ({ id: 'win-stall', type: 'window', frameType: 'nested', url: `${swOrigin}/`, postMessage: (m) => stallMsgs.push(m) }),
          matchAll: async () => [],
        },
      };
      const stallResp = await fetchMod.handleFetchEvent(swScopeStall, reg, {
        request: new Request(`${swOrigin}/slow-ack`, { method: 'GET' }),
        clientId: 'win-stall',
        resultingClientId: '',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(stallResp.status, 504, 'F-09: alive-port ACK stall must return 504, not 503');
      assert.equal(stallResp.headers.get('x-p2p-sw-evicted'), null, 'F-09: alive-port ACK stall must NEVER emit x-p2p-sw-evicted');
      assert.equal(stallMsgs.length, 0, 'F-09: alive-port ACK stall must NEVER post P2P_SW_EVICTED');

      // 3b. Dead port (ping returns false): MUST evict port and throw DeadBridgePortError!
      const deadProxyPort = {
        postMessage(msg) {
          if (msg && msg.type === 'TUNNEL_FETCH_REQUEST') {
            throw new Error('dead port');
          }
          return chDead.port1.postMessage(msg);
        },
        close() {
          chDead.port1.close();
        },
        start() {},
        set onmessage(fn) {
          chDead.port1.onmessage = fn;
        },
        get onmessage() {
          return chDead.port1.onmessage;
        },
      };
      reg.attachPort(
        'tab-truly-dead',
        portalOrigin,
        { nodeId: 'n-dead', backendOrigin, isStaticMode: false, sameSiteMode: false },
        deadProxyPort
      );
      reg.pingBridgePort = async () => false;
      const sessDead = reg.getSessionByTabId('tab-truly-dead');
      await assert.rejects(
        () =>
          streamBridgeMod.executeTunnelRequest(
            {},
            reg,
            sessDead,
            new Request(`${swOrigin}/dead`, { method: 'GET' }),
            '/dead',
            [],
            0,
            []
          ),
        streamBridgeMod.DeadBridgePortError,
        'F-09 control: truly dead bridgePort must still throw DeadBridgePortError'
      );
      assert.equal(evictedCalled, true, 'F-09 control: truly dead bridgePort must be evicted');
    } finally {
      chAlive.port1.close();
      chAlive.port2.close();
      chDead.port1.close();
      chDead.port2.close();
    }
  }

  // --- 4. F-08b: Nested child iframe eviction HTML uses window.top + concurrent SW eviction & disconnect restores overlay ---
  {
    // 4a. Nested child iframe eviction HTML posts to window.top (falling back to window.parent), never window.parent directly!
    const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const chNav = new MessageChannel();
    try {
      reg.attachPort(
        'tab-nested-evict',
        portalOrigin,
        { nodeId: 'n-nest', backendOrigin, isStaticMode: false, sameSiteMode: false },
        chNav.port1
      );
      reg.bindClient('child-nav-1', 'tab-nested-evict', false);
      reg.getSessionByTabId('tab-nested-evict').port = null;
      const swScope = {
        location: { origin: swOrigin },
        clients: { get: async () => undefined, matchAll: async () => [] },
      };
      const resp = await fetchMod.handleFetchEvent(swScope, reg, {
        request: {
          url: `${swOrigin}/nested/pane`,
          method: 'GET',
          mode: 'navigate',
          destination: 'iframe',
          referrer: '',
          headers: new Headers(),
          body: null,
        },
        clientId: '',
        resultingClientId: 'child-nav-1',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(resp.status, 503);
      const html = await resp.text();
      assert.ok(
        html.includes('window.top&&window.top!==window?window.top:window.parent'),
        `F-08b regression: eviction recovery HTML must target window.top for nested iframes, got: ${html}`
      );
    } finally {
      chNav.port1.close();
      chNav.port2.close();
    }

    // 4b. Concurrent SW eviction + WebRTC disconnect (hasMux() === false) MUST restore #stageOverlay instead of blank screen!
    let detached = false;
    let overlayRestored = 0;
    let mountCalled = 0;
    let savedPath = '';
    const outcomeNoMux = await stageRecMod.runEvictedSwRecovery(
      {
        pingSw: async () => false,
        isActive: () => true,
        setRecoveryPath: (p) => {
          savedPath = p;
        },
        log: () => {},
        detachAppFrame: () => {
          detached = true;
        },
        hasMux: () => false,
        hasAppFrame: () => false,
        restoreStageOverlay: () => {
          overlayRestored++;
        },
        mountSandboxAndApp: async () => {
          mountCalled++;
        },
      },
      '/settings?tab=1'
    );
    assert.equal(outcomeNoMux, 'overlay_restored');
    assert.equal(detached, true);
    assert.equal(savedPath, '/settings?tab=1');
    assert.equal(mountCalled, 0, 'F-08b: must not attempt mount when mux is null');
    assert.equal(overlayRestored, 1, 'F-08b regression: #stageOverlay MUST be restored when SW eviction coincides with WebRTC disconnect');

    // 4c. Mid-recovery drop (hasMux() was true, then mountSandboxAndApp bails without mounting appFrame) -> overlay stays restored!
    let overlayMidDrop = 0;
    const outcomeMidDrop = await stageRecMod.runEvictedSwRecovery({
      pingSw: async () => false,
      isActive: () => true,
      setRecoveryPath: () => {},
      log: () => {},
      detachAppFrame: () => {},
      hasMux: () => true,
      hasAppFrame: () => false,
      restoreStageOverlay: () => {
        overlayMidDrop++;
      },
      mountSandboxAndApp: async () => {},
    });
    assert.equal(outcomeMidDrop, 'overlay_restored');
    assert.ok(overlayMidDrop >= 1, 'F-08b: mid-recovery mount bail must leave #stageOverlay restored');

    // 4d. Aborted session while pingSw awaited -> MUST NOT detach or restore overlay.
    let abortedTouched = false;
    const outcomeAborted = await stageRecMod.runEvictedSwRecovery({
      pingSw: async () => false,
      isActive: () => false,
      setRecoveryPath: () => {
        abortedTouched = true;
      },
      log: () => {},
      detachAppFrame: () => {
        abortedTouched = true;
      },
      hasMux: () => false,
      hasAppFrame: () => false,
      restoreStageOverlay: () => {
        abortedTouched = true;
      },
      mountSandboxAndApp: async () => {
        abortedTouched = true;
      },
    });
    assert.equal(outcomeAborted, 'aborted');
    assert.equal(abortedTouched, false);
  }

  // --- 5. F-03: PortalModals inert guard & one-time initial appFrame focus delegation ---
  {
    const savedDoc = globalThis.document;
    const savedWin = globalThis.window;
    const savedHtmlEl = globalThis.HTMLElement;
    const mkEl = (tag) => {
      const attrs = new Map();
      return {
        tagName: tag.toUpperCase(),
        className: '',
        textContent: '',
        style: {},
        inert: false,
        isConnected: true,
        children: [],
        focusCount: 0,
        blurCount: 0,
        setAttribute(k, v) {
          attrs.set(k, String(v));
        },
        removeAttribute(k) {
          attrs.delete(k);
        },
        getAttribute(k) {
          return attrs.has(k) ? attrs.get(k) : null;
        },
        appendChild(c) {
          this.children.push(c);
          return c;
        },
        append(...cs) {
          this.children.push(...cs);
        },
        replaceChildren(...cs) {
          this.children = [...cs];
        },
        querySelector() {
          return null;
        },
        querySelectorAll() {
          return [];
        },
        addEventListener() {},
        remove() {},
        focus() {
          this.focusCount++;
        },
        blur() {
          this.blurCount++;
        },
      };
    };
    try {
      class FakeHTMLElement {}
      globalThis.HTMLElement = FakeHTMLElement;
      globalThis.window = { addEventListener() {}, removeEventListener() {} };
      const bodyEl = mkEl('body');
      const fakeFrame = Object.assign(new FakeHTMLElement(), mkEl('iframe'));
      const portalBtn = Object.assign(new FakeHTMLElement(), mkEl('button'));
      globalThis.document = {
        createElement: mkEl,
        body: bodyEl,
        documentElement: mkEl('html'),
        activeElement: fakeFrame,
        addEventListener() {},
        removeEventListener() {},
      };

      const transitions = [];
      const host = mkEl('div');
      const mgr = new modalsMod.PortalModals(host, {
        onOpenChange: (isOpen) => {
          transitions.push(isOpen);
          stageRecMod.syncAppFrameInert(fakeFrame, isOpen, document);
        },
      });

      assert.equal(mgr.isOpen(), false);
      // Opening Settings modal sets appFrame.inert = true AND blurs active appFrame!
      mgr.showSettingsModal({ customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false }, () => {});
      assert.equal(mgr.isOpen(), true);
      assert.equal(fakeFrame.inert, true, 'F-03: opening Portal modal MUST set appFrame.inert = true');
      assert.equal(fakeFrame.getAttribute('inert'), '', 'F-03: inert attribute must reflect');
      assert.equal(fakeFrame.blurCount, 1, 'F-03: active appFrame must be blurred when modal opens');
      assert.deepEqual(transitions, [true]);

      // While modal is open, initial focus delegation MUST be suppressed!
      assert.equal(
        stageRecMod.maybeDelegateInitialAppFrameFocus(fakeFrame, { modalOpen: mgr.isOpen(), doc: document }),
        false,
        'F-03 negative: must NEVER focus appFrame while a Portal modal is open'
      );
      assert.equal(fakeFrame.focusCount, 0);

      // Switching directly from Settings modal to Auth modal MUST NOT drop inert in between!
      mgr.showAuthModal('demo', null, async () => {}, () => {});
      assert.deepEqual(transitions, [true], 'F-03: direct modal-to-modal switch must not momentarily emit false');
      assert.equal(fakeFrame.inert, true);

      // Closing modal clears appFrame.inert BEFORE restoring previousFocus!
      let inertDuringRestore = null;
      fakeFrame.focus = () => {
        inertDuringRestore = fakeFrame.inert;
        fakeFrame.focusCount++;
      };
      mgr.close();
      assert.equal(mgr.isOpen(), false);
      assert.equal(fakeFrame.inert, false);
      assert.equal(fakeFrame.getAttribute('inert'), null);
      assert.equal(inertDuringRestore, false, 'F-03: appFrame.inert MUST be cleared before restoring previousFocus');
      assert.deepEqual(transitions, [true, false]);

      // When no modal is open and activeElement is document.body, initial focus delegation focuses appFrame.
      fakeFrame.focusCount = 0;
      document.activeElement = bodyEl;
      assert.equal(
        stageRecMod.maybeDelegateInitialAppFrameFocus(fakeFrame, { modalOpen: false, doc: document }),
        true
      );
      assert.equal(fakeFrame.focusCount, 1);

      // When a Portal control (e.g. SmartPill button) already holds focus, delegation MUST NOT steal it.
      document.activeElement = portalBtn;
      assert.equal(
        stageRecMod.maybeDelegateInitialAppFrameFocus(fakeFrame, { modalOpen: false, doc: document }),
        false,
        'F-03 negative: must not steal focus from focused Portal UI controls'
      );
    } finally {
      if (savedDoc === undefined) delete globalThis.document;
      else globalThis.document = savedDoc;
      if (savedWin === undefined) delete globalThis.window;
      else globalThis.window = savedWin;
      if (savedHtmlEl === undefined) delete globalThis.HTMLElement;
      else globalThis.HTMLElement = savedHtmlEl;
    }
  }

  // --- 6. F-04: Detached non-download `a.click()` aligns with attached click rewriting ---
  {
    const savedLoc = globalThis.location;
    const savedDoc = globalThis.document;
    const savedWin = globalThis.window;
    const savedAnchor = globalThis.HTMLAnchorElement;
    const savedIfr = globalThis.HTMLIFrameElement;
    const savedForm = globalThis.HTMLFormElement;
    const savedHist = globalThis.history;
    try {
      const openedCalls = [];
      const nativeClicks = [];
      class FakeAnchor {
        constructor(href, target = '', connected = false) {
          this.isConnected = connected;
          this._attrs = new Map();
          if (href) this._attrs.set('href', href);
          if (target) this._attrs.set('target', target);
        }
        hasAttribute(k) {
          return this._attrs.has(k.toLowerCase());
        }
        getAttribute(k) {
          return this._attrs.get(k.toLowerCase()) ?? null;
        }
        setAttribute(k, v) {
          this._attrs.set(k.toLowerCase(), String(v));
        }
        click() {
          nativeClicks.push({
            href: this.getAttribute('href'),
            target: this.getAttribute('target'),
          });
        }
      }
      globalThis.HTMLAnchorElement = FakeAnchor;
      delete globalThis.HTMLIFrameElement;
      delete globalThis.HTMLFormElement;
      globalThis.location = new URL(`${swOrigin}/repo`);
      globalThis.document = {
        baseURI: `${swOrigin}/repo`,
        title: '',
        addEventListener() {},
        querySelector() {
          return null;
        },
      };
      const fakeTop = {};
      globalThis.window = {
        parent: fakeTop,
        top: fakeTop,
        open(url, tgt, feat) {
          openedCalls.push({ url, tgt, feat });
          return null;
        },
        addEventListener() {},
      };
      globalThis.history = { pushState() {}, replaceState() {} };

      navMod.installNavigationPatch(
        { nodeId: 'gitea', portalOrigin, backendOrigin, initCookies: [] },
        null
      );

      // 6a. Detached anchor pointing to backendOrigin + target="_top" rewrites href -> relative path & target -> "_self".
      const aBackend = new FakeAnchor(`${backendOrigin}/org/repo/releases/download/v1/app.tar.gz`, '_top', false);
      aBackend.click();
      assert.equal(nativeClicks.length, 1);
      assert.equal(nativeClicks[0].href, '/org/repo/releases/download/v1/app.tar.gz');
      assert.equal(nativeClicks[0].target, '_self');

      // 6b. Detached anchor with target="_blank" pointing to backendOrigin opens Portal popup URL!
      const aBlank = new FakeAnchor(`${backendOrigin}/issues/1`, '_blank', false);
      aBlank.click();
      assert.equal(openedCalls.length, 1);
      assert.equal(openedCalls[0].url, `${portalOrigin}/#gitea?path=%2Fissues%2F1`);
      assert.equal(openedCalls[0].tgt, '_blank');

      // 6c. Detached external HTTP link in direct appFrame opens safely in _blank noopener,noreferrer (no CSP wedge).
      const aExt = new FakeAnchor('https://external.example/docs', '', false);
      aExt.click();
      assert.equal(openedCalls.length, 2);
      assert.equal(openedCalls[1].url, 'https://external.example/docs');
      assert.equal(openedCalls[1].feat, 'noopener,noreferrer');

      // 6d. Detached blob: URL passes straight through to native click (e.g. Excalidraw export).
      const aBlob = new FakeAnchor(`blob:${swOrigin}/export-1`, '', false);
      aBlob.click();
      assert.equal(nativeClicks.length, 2);
      assert.equal(nativeClicks[1].href, `blob:${swOrigin}/export-1`);
    } finally {
      if (savedLoc === undefined) delete globalThis.location;
      else globalThis.location = savedLoc;
      if (savedDoc === undefined) delete globalThis.document;
      else globalThis.document = savedDoc;
      if (savedWin === undefined) delete globalThis.window;
      else globalThis.window = savedWin;
      if (savedAnchor === undefined) delete globalThis.HTMLAnchorElement;
      else globalThis.HTMLAnchorElement = savedAnchor;
      if (savedIfr === undefined) delete globalThis.HTMLIFrameElement;
      else globalThis.HTMLIFrameElement = savedIfr;
      if (savedForm === undefined) delete globalThis.HTMLFormElement;
      else globalThis.HTMLFormElement = savedForm;
      if (savedHist === undefined) delete globalThis.history;
      else globalThis.history = savedHist;
    }
  }
});

test('v5.0.4 Adversarial Review Regressions: F-06 (CSP keyword stripping, multi-policy object-src none, streaming-abort dedup, 404 stale-blob clear, SPV object-src none, Shadow DOM, Gecko/WebKit identity, KeepAlive), F-03 modal focus, F-04 detached noreferrer', async () => {
  const fetchMod = await loadTsModule('web/src/sw/fetch_router.ts');
  const objMod = await loadTsModule('web/src/patch/object_embed_patch.ts');
  const navMod = await loadTsModule('web/src/patch/nav_patch.ts');
  const modalsMod = await loadTsModule('web/src/portal/ui/modals.ts');

  const swOrigin = 'https://sbx-adv.sandbox.example.net';
  const portalOrigin = 'https://portal.example.com';
  const backendOrigin = 'http://127.0.0.1:3009';

  // --- A. fetch_router.ts CSP keyword stripping & multi-policy cross-header object-src denial ---
  {
    // A1. default-src with script-only keywords MUST NOT copy invalid tokens ('strict-dynamic', 'nonce-*', 'unsafe-inline') into object-src/frame-src!
    const dirty = fetchMod.rewriteUpstreamCsp(
      "default-src 'self' 'unsafe-inline' 'unsafe-eval' 'nonce-abc123' 'strict-dynamic' https://cdn.example",
      { swOrigin, backendOrigin }
    );
    const objMatch = dirty.policy.match(/object-src\s+([^;]+)/);
    const frameMatch = dirty.policy.match(/frame-src\s+([^;]+)/);
    assert.ok(objMatch && objMatch[1].includes("'self'") && objMatch[1].includes('blob:'));
    assert.ok(frameMatch && frameMatch[1].includes("'self'") && frameMatch[1].includes('blob:'));
    for (const badTok of ["'strict-dynamic'", "'unsafe-inline'", "'unsafe-eval'", "'nonce-abc123'"]) {
      assert.equal(objMatch[1].includes(badTok), false, `synthesized object-src must strip ${badTok}: ${objMatch[1]}`);
      assert.equal(frameMatch[1].includes(badTok), false, `synthesized frame-src must strip ${badTok}: ${frameMatch[1]}`);
    }
    assert.ok(objMatch[1].includes('https://cdn.example'));

    // A2. Comma-separated dual policies where policy 2 has `object-src 'none'` MUST NOT widen policy 1's frame-src!
    const dualComma = fetchMod.rewriteUpstreamCsp("default-src 'self', object-src 'none'", {
      swOrigin,
      backendOrigin,
    });
    assert.equal(
      dualComma.policy.includes('frame-src'),
      false,
      `multi-policy object-src 'none' must suppress frame-src blob: widening: ${dualComma.policy}`
    );
    assert.equal(
      dualComma.policy.includes('blob:'),
      false,
      `multi-policy object-src 'none' must suppress object-src blob: synthesis: ${dualComma.policy}`
    );

    // A3. Multi-header CSP (header 1 `default-src 'self'`, header 2 `object-src 'none'`) MUST NOT widen header 1's frame-src!
    const multiHdr = fetchMod.buildSafeResponseHeaders(
      [
        { name: 'content-type', value: 'text/html; charset=utf-8' },
        { name: 'content-security-policy', value: "default-src 'self'" },
        { name: 'content-security-policy', value: "object-src 'none'" },
      ],
      { stripContentLength: true, frameAncestorsOrigin: portalOrigin, swOrigin, backendOrigin }
    );
    const combinedCsp = multiHdr.headers.get('content-security-policy') || '';
    assert.equal(
      /frame-src[^,;]*blob:/i.test(combinedCsp),
      false,
      `multi-header object-src 'none' must NOT widen sibling frame-src: ${combinedCsp}`
    );
  }

  // --- B. object_embed_patch.ts helpers: engine detection & CSP violation classification ---
  {
    assert.equal(objMod.needsBlinkObjectFallbackClone('Mozilla/5.0 Chrome/158.0.0.0 Safari/537.36'), true);
    assert.equal(objMod.needsBlinkObjectFallbackClone('Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/158.0.0.0 Safari/537.36'), true);
    assert.equal(objMod.needsBlinkObjectFallbackClone('Mozilla/5.0 Chrome/158.0.0.0 Edg/158.0.0.0'), true);
    assert.equal(objMod.needsBlinkObjectFallbackClone('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/130.0.0.0 Mobile/15E148 Safari/604.1'), false);
    assert.equal(objMod.needsBlinkObjectFallbackClone('Mozilla/5.0 (X11; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0'), false);
    assert.equal(objMod.needsBlinkObjectFallbackClone('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15'), false);
    assert.equal(objMod.needsBlinkObjectFallbackClone(''), true);

    assert.equal(objMod.cspPolicyBlocksObjectBlob("frame-ancestors 'self' https://p.example; object-src blob: data:", 'https://sbx/a.svg'), false);
    assert.equal(objMod.cspPolicyBlocksObjectBlob("default-src 'self'; object-src 'none'", 'https://sbx/a.svg'), true);
    assert.equal(objMod.cspPolicyBlocksObjectBlob("default-src 'none'", 'https://sbx/a.svg'), true);
    assert.equal(objMod.cspPolicyBlocksObjectBlob("object-src 'self' blob:", 'https://sbx/a.svg'), false);
    assert.equal(objMod.cspPolicyBlocksObjectBlob('', 'blob'), true);
    assert.equal(objMod.cspPolicyBlocksObjectBlob('', 'blob:https://sbx/123'), true);
  }

  // --- C. object_embed_patch.ts runtime: streaming dedup/abort, 404/network error clear, KeepAlive re-attach, Shadow DOM, SPV object-src 'none', non-Blink identity ---
  {
    const savedLoc = globalThis.location;
    const savedDoc = globalThis.document;
    const savedWin = globalThis.window;
    const savedElem = globalThis.Element;
    const savedObjEl = globalThis.HTMLObjectElement;
    const savedEmbEl = globalThis.HTMLEmbedElement;
    const savedMO = globalThis.MutationObserver;
    const savedErr = console.error;
    const errLogs = [];
    console.error = (...args) => errLogs.push(args.join(' '));
    try {
      globalThis.location = new URL(`${swOrigin}/page`);
      const cfg = { nodeId: 'adv', portalOrigin, backendOrigin, initCookies: [] };

      const observedRoots = [];
      let moCallback = null;
      globalThis.MutationObserver = class FakeMO {
        constructor(cb) {
          moCallback = cb;
        }
        observe(root) {
          observedRoots.push(root);
        }
        disconnect() {}
      };

      class FakeElement {
        constructor(tag) {
          this.tagName = tag.toUpperCase();
          this.isConnected = true;
          this.parentNode = {
            replaceChild: (next, prev) => {
              this._replacedBy = next;
              prev.isConnected = false;
            },
          };
          this._attrs = new Map();
          this.shadowRoot = null;
        }
        getAttribute(n) {
          const k = n.toLowerCase();
          return this._attrs.has(k) ? this._attrs.get(k) : null;
        }
        setAttribute(n, v) {
          this._attrs.set(n.toLowerCase(), String(v));
        }
        removeAttribute(n) {
          this._attrs.delete(n.toLowerCase());
        }
        cloneNode() {
          const c = new this.constructor();
          for (const [k, v] of this._attrs) c._attrs.set(k, v);
          return c;
        }
        attachShadow() {
          const sr = {
            _nodes: [],
            querySelectorAll: () => sr._nodes,
          };
          this.shadowRoot = sr;
          return sr;
        }
      }
      class FakeObjectElement extends FakeElement {
        constructor() {
          super('object');
        }
        get data() {
          return this.getAttribute('data') || '';
        }
        set data(v) {
          this.setAttribute('data', v);
        }
      }
      class FakeEmbedElement extends FakeElement {
        constructor() {
          super('embed');
        }
        get src() {
          return this.getAttribute('src') || '';
        }
        set src(v) {
          this.setAttribute('src', v);
        }
      }
      globalThis.Element = FakeElement;
      globalThis.HTMLObjectElement = FakeObjectElement;
      globalThis.HTMLEmbedElement = FakeEmbedElement;

      const docListeners = {};
      const winListeners = {};
      globalThis.window = {
        addEventListener(ev, fn) {
          (winListeners[ev] ||= []).push(fn);
        },
        removeEventListener() {},
      };
      const docEls = [];
      globalThis.document = {
        baseURI: `${swOrigin}/page`,
        readyState: 'complete',
        documentElement: { nodeType: 1 },
        querySelectorAll(sel) {
          return sel.includes('object') ? docEls : [];
        },
        addEventListener(ev, fn) {
          (docListeners[ev] ||= []).push(fn);
        },
        removeEventListener(ev, fn) {
          if (docListeners[ev]) docListeners[ev] = docListeners[ev].filter((f) => f !== fn);
        },
      };

      const fetched = [];
      const revoked = [];
      let blobSeq = 0;
      let releaseSlowChunk = null;
      let slowStreamCancelled = false;

      const handle = objMod.installObjectEmbedPatch(cfg, {
        needsParserFallbackClone: false, // Gecko/WebKit non-clone mode
        maxBytes: 2048,
        maxTotalBytes: 8192,
        fetchImpl: async (url, init) => {
          const u = String(url);
          fetched.push(u);
          if (u.endsWith('/slow.svg')) {
            const s = new ReadableStream({
              start(c) {
                c.enqueue(new TextEncoder().encode('<svg/>'));
                releaseSlowChunk = () => {
                  try {
                    c.close();
                  } catch {
                    // ignore
                  }
                };
              },
              cancel() {
                slowStreamCancelled = true;
              },
            });
            return new Response(s, { status: 200, headers: { 'content-type': 'image/svg+xml' } });
          }
          if (u.endsWith('/good.svg') || u.endsWith('/shadow.svg')) {
            return new Response('<svg id="ok"/>', { status: 200, headers: { 'content-type': 'image/svg+xml' } });
          }
          if (u.endsWith('/404.svg')) {
            return new Response('missing', { status: 404 });
          }
          if (u.endsWith('/net-err.svg')) {
            throw new TypeError('network down');
          }
          if (u.endsWith('/pending-blocked.svg')) {
            return new Promise((_resolve, reject) => {
              init?.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
            });
          }
          return new Response('404', { status: 404 });
        },
        createObjectURL: () => `blob:${swOrigin}/b-${++blobSeq}`,
        revokeObjectURL: (u) => revoked.push(u),
      });

      // C1. Streaming deduplication + mid-stream abort cancellation:
      const slowObj = new FakeObjectElement();
      slowObj._attrs.set('data', '/slow.svg');
      docEls.push(slowObj);
      handle.scan(document);
      await waitForCondition(
        () => fetched.some((u) => u.endsWith('/slow.svg')),
        2000,
        'slow.svg fetch started'
      );
      // Scanning again while body is mid-stream MUST NOT fire a duplicate fetch!
      handle.scan(document);
      await flushEventLoop();
      assert.equal(
        fetched.filter((u) => u.endsWith('/slow.svg')).length,
        1,
        'in-progress body read MUST NOT trigger duplicate fetch on re-scan'
      );
      // Removing mid-stream MUST cancel the underlying ReadableStream without logging an oversize error!
      slowObj.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [slowObj] }]);
      await waitForCondition(() => slowStreamCancelled, 2000, 'slow stream cancel');
      assert.equal(slowStreamCancelled, true, 'disconnecting mid-stream MUST cancel body reader');
      assert.equal(errLogs.length, 0, `aborted stream must not log oversize error: ${errLogs}`);
      releaseSlowChunk?.();

      // C2. Non-Blink in-place update preserves identity, and good -> 404 / network-error transitions clear stale blob attr & revoke blob!
      const obj = new FakeObjectElement();
      obj._attrs.set('data', '/good.svg');
      docEls.splice(0, docEls.length, obj);
      handle.scan(document);
      await waitForCondition(
        () => Boolean(obj.getAttribute('data')?.startsWith('blob:')),
        2000,
        'good.svg blob load'
      );
      assert.equal(obj._replacedBy, undefined, 'non-Blink engine must update parser-inserted <object> in-place');
      const goodBlob = obj.getAttribute('data');
      assert.ok(goodBlob && goodBlob.startsWith('blob:'));

      // Transition to 404 -> MUST remove stale blob attribute and revoke old blob!
      obj.data = '/404.svg';
      await waitForCondition(
        () => obj.getAttribute('data') === null && revoked.includes(goodBlob),
        2000,
        '404 stale blob clear'
      );
      assert.equal(obj.getAttribute('data'), null, '404 transition MUST clear stale blob data attribute');
      assert.ok(revoked.includes(goodBlob), '404 transition MUST revoke previous blob URL');
      assert.equal(handle.getActiveBlobCount(), 0);
      assert.equal(handle.getLiveBlobBytes(), 0);

      // Load good again, then transition to network error -> MUST clear stale blob attr & revoke!
      obj.data = '/good.svg';
      await waitForCondition(
        () => Boolean(obj.getAttribute('data')?.startsWith('blob:')),
        2000,
        'goodBlob2 load'
      );
      const goodBlob2 = obj.getAttribute('data');
      assert.ok(goodBlob2 && goodBlob2.startsWith('blob:'));
      obj.data = '/net-err.svg';
      await waitForCondition(
        () => obj.getAttribute('data') === null && revoked.includes(goodBlob2),
        2000,
        'network error stale blob clear'
      );
      assert.equal(obj.getAttribute('data'), null, 'network error transition MUST clear stale blob data attribute');
      assert.ok(revoked.includes(goodBlob2), 'network error transition MUST revoke previous blob URL');
      assert.equal(handle.getActiveBlobCount(), 0);
      assert.equal(handle.getLiveBlobBytes(), 0);

      // C3. KeepAlive detach + re-attach seamlessly revokes while detached and re-fetches on reconnect!
      obj.data = '/good.svg';
      await waitForCondition(
        () => Boolean(obj.getAttribute('data')?.startsWith('blob:')),
        2000,
        'keepBlob1 load'
      );
      const keepBlob1 = obj.getAttribute('data');
      assert.ok(keepBlob1 && keepBlob1.startsWith('blob:'));
      obj.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [obj] }]);
      await waitForCondition(
        () => revoked.includes(keepBlob1) && obj.getAttribute('data') === null,
        2000,
        'keepBlob1 detach revoke'
      );
      assert.ok(revoked.includes(keepBlob1), 'detach must revoke blob');
      assert.equal(obj.getAttribute('data'), null, 'detach must clear dead blob attr');
      obj.isConnected = true;
      moCallback([{ type: 'childList', addedNodes: [obj], removedNodes: [] }]);
      await waitForCondition(
        () => {
          const v = obj.getAttribute('data');
          return Boolean(v && v.startsWith('blob:') && v !== keepBlob1);
        },
        2000,
        'keepBlob2 re-attach load'
      );
      const keepBlob2 = obj.getAttribute('data');
      assert.ok(keepBlob2 && keepBlob2.startsWith('blob:') && keepBlob2 !== keepBlob1, 're-attach must re-fetch fresh blob');

      // C4. Shadow DOM attachShadow observes ShadowRoot & host removal revokes internal blob!
      const host = new FakeElement('div');
      const sr = host.attachShadow({ mode: 'open' });
      assert.ok(observedRoots.includes(sr), 'attachShadow must register ShadowRoot on MutationObserver');
      const srObj = new FakeObjectElement();
      srObj._attrs.set('data', '/shadow.svg');
      sr._nodes.push(srObj);
      await waitForCondition(
        () => Boolean(srObj.getAttribute('data')?.startsWith('blob:')),
        2000,
        'Shadow DOM srBlob load'
      );
      const srBlob = srObj.getAttribute('data');
      assert.ok(srBlob && srBlob.startsWith('blob:'), `Shadow DOM <object> must load via blob, got: ${srBlob}`);
      srObj.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [host] }]);
      await waitForCondition(() => revoked.includes(srBlob), 2000, 'Shadow DOM srBlob revoke');
      assert.ok(revoked.includes(srBlob), 'removing Shadow DOM host must revoke inner <object> blob');

      // C5. Upstream CSP `object-src 'none'` SPV aborts in-flight fetch, revokes blobs, leaves parser attr untouched, and blocks further loads!
      const blkObj = new FakeObjectElement();
      blkObj._attrs.set('data', '/pending-blocked.svg');
      docEls.splice(0, docEls.length, blkObj);
      handle.scan(document);
      for (const fn of docListeners.securitypolicyviolation || []) {
        fn({
          effectiveDirective: 'object-src',
          violatedDirective: 'object-src',
          originalPolicy: "default-src 'self'; object-src 'none'",
          blockedURI: `${swOrigin}/pending-blocked.svg`,
        });
      }
      await waitForCondition(() => handle.getActiveBlobCount() === 0, 2000, 'SPV revoke all blobs');
      await flushEventLoop();
      assert.equal(blkObj.getAttribute('data'), '/pending-blocked.svg', 'parser-inserted blocked <object> stays untouched');
      assert.equal(handle.getActiveBlobCount(), 0, 'SPV object-src none must revoke all live blobs');
      const countBeforeSkipped = fetched.length;
      const skippedObj = new FakeObjectElement();
      skippedObj.data = '/good.svg';
      await flushEventLoop();
      assert.equal(fetched.length, countBeforeSkipped, 'after object-src none SPV, patch must not fetch new objects');

      handle.cleanupAll();
    } finally {
      console.error = savedErr;
      if (savedLoc === undefined) delete globalThis.location;
      else globalThis.location = savedLoc;
      if (savedDoc === undefined) delete globalThis.document;
      else globalThis.document = savedDoc;
      if (savedWin === undefined) delete globalThis.window;
      else globalThis.window = savedWin;
      if (savedElem === undefined) delete globalThis.Element;
      else globalThis.Element = savedElem;
      if (savedObjEl === undefined) delete globalThis.HTMLObjectElement;
      else globalThis.HTMLObjectElement = savedObjEl;
      if (savedEmbEl === undefined) delete globalThis.HTMLEmbedElement;
      else globalThis.HTMLEmbedElement = savedEmbEl;
      if (savedMO === undefined) delete globalThis.MutationObserver;
      else globalThis.MutationObserver = savedMO;
    }
  }

  // --- D. F-03 PortalModals.openOverlay focuses dialog/first focusable control for non-auth modals ---
  {
    const savedDoc = globalThis.document;
    const savedWin = globalThis.window;
    const savedHtmlEl = globalThis.HTMLElement;
    try {
      let focusedEl = null;
      class FakeEl {
        constructor(tag) {
          this.tagName = tag.toUpperCase();
          this.className = '';
          this.textContent = '';
          this.style = {};
          this.children = [];
          this.isConnected = true;
          this._attrs = new Map();
        }
        setAttribute(k, v) {
          this._attrs.set(k.toLowerCase(), String(v));
        }
        getAttribute(k) {
          return this._attrs.get(k.toLowerCase()) ?? null;
        }
        hasAttribute(k) {
          return this._attrs.has(k.toLowerCase());
        }
        appendChild(c) {
          this.children.push(c);
          return c;
        }
        append(...nodes) {
          for (const n of nodes) this.appendChild(n);
        }
        addEventListener() {}
        remove() {}
        focus() {
          focusedEl = this;
        }
        querySelector(sel) {
          if (sel.includes('button') || sel.includes('input')) {
            const walk = (n) => {
              if (n.tagName === 'INPUT' || n.tagName === 'SELECT' || n.tagName === 'BUTTON') return n;
              for (const ch of n.children || []) {
                const f = walk(ch);
                if (f) return f;
              }
              return null;
            };
            return walk(this);
          }
          return null;
        }
        querySelectorAll() {
          return [];
        }
      }
      globalThis.HTMLElement = FakeEl;
      globalThis.document = {
        activeElement: null,
        createElement: (tag) => new FakeEl(tag),
      };
      globalThis.window = {
        addEventListener() {},
        removeEventListener() {},
      };
      const host = new FakeEl('div');
      const mgr = new modalsMod.PortalModals(host);
      mgr.showSettingsModal(
        { customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false },
        () => {}
      );
      assert.ok(focusedEl !== null, 'F-03: non-auth Settings modal MUST move focus into the modal on open');
      mgr.close();
    } finally {
      if (savedDoc === undefined) delete globalThis.document;
      else globalThis.document = savedDoc;
      if (savedWin === undefined) delete globalThis.window;
      else globalThis.window = savedWin;
      if (savedHtmlEl === undefined) delete globalThis.HTMLElement;
      else globalThis.HTMLElement = savedHtmlEl;
    }
  }

  // --- E. F-04 Detached named-frame `a.click()` with `rel="noreferrer"` awaits SW expectation before window.open ---
  {
    const savedLoc = globalThis.location;
    const savedDoc = globalThis.document;
    const savedWin = globalThis.window;
    const savedAnchor = globalThis.HTMLAnchorElement;
    const savedIfr = globalThis.HTMLIFrameElement;
    const savedForm = globalThis.HTMLFormElement;
    const savedHist = globalThis.history;
    try {
      const swMsgs = [];
      const opened = [];
      const nativeClicks = [];
      class FakeAnchor {
        constructor(attrs) {
          this.isConnected = false;
          this._attrs = new Map(Object.entries(attrs));
        }
        hasAttribute(k) {
          return this._attrs.has(k.toLowerCase());
        }
        getAttribute(k) {
          return this._attrs.get(k.toLowerCase()) ?? null;
        }
        setAttribute(k, v) {
          this._attrs.set(k.toLowerCase(), String(v));
        }
        click() {
          nativeClicks.push(true);
        }
      }
      globalThis.HTMLAnchorElement = FakeAnchor;
      delete globalThis.HTMLIFrameElement;
      delete globalThis.HTMLFormElement;
      globalThis.location = new URL(`${swOrigin}/page`);
      globalThis.document = {
        baseURI: `${swOrigin}/page`,
        title: '',
        addEventListener() {},
        querySelector: () => null,
        querySelectorAll: (sel) =>
          sel.includes('iframe')
            ? [{ getAttribute: (k) => (k === 'name' ? 'contentPane' : null), contentWindow: { name: 'contentPane' } }]
            : [],
      };
      const fakeTop = {};
      globalThis.window = {
        parent: fakeTop,
        top: fakeTop,
        open(u, tgt) {
          opened.push({ u, tgt });
          return null;
        },
        addEventListener() {},
      };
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
        { nodeId: 'adv', portalOrigin, backendOrigin, initCookies: [] },
        fakeSwHandle
      );

      const aNamed = new FakeAnchor({
        href: `${backendOrigin}/pane`,
        target: 'contentPane',
        rel: 'noreferrer',
      });
      aNamed.click();
      await waitForCondition(() => swMsgs.length === 1, 2000, 'SW_EXPECT_CHILD_NAV posted');
      await flushEventLoop();
      assert.equal(nativeClicks.length, 0, 'noreferrer named-frame detached click must not bypass awaited SW expectation');
      assert.equal(swMsgs.length, 1);
      assert.equal(swMsgs[0].type, 'SW_EXPECT_CHILD_NAV');
      assert.equal(swMsgs[0].target, '/pane');
      assert.deepEqual(opened, [{ u: `${swOrigin}/pane`, tgt: 'contentPane' }]);
    } finally {
      if (savedLoc === undefined) delete globalThis.location;
      else globalThis.location = savedLoc;
      if (savedDoc === undefined) delete globalThis.document;
      else globalThis.document = savedDoc;
      if (savedWin === undefined) delete globalThis.window;
      else globalThis.window = savedWin;
      if (savedAnchor === undefined) delete globalThis.HTMLAnchorElement;
      else globalThis.HTMLAnchorElement = savedAnchor;
      if (savedIfr === undefined) delete globalThis.HTMLIFrameElement;
      else globalThis.HTMLIFrameElement = savedIfr;
      if (savedForm === undefined) delete globalThis.HTMLFormElement;
      else globalThis.HTMLFormElement = savedForm;
      if (savedHist === undefined) delete globalThis.history;
      else globalThis.history = savedHist;
    }
  }
});

test('v5.0.4 Round 2 Hardening: object_embed_patch Fail-Closed response validation (SOP/3xx/CSP/attachment/nosniff), closed & wrapped Shadow DOM lifecycle, Blink fallback-latch orthogonality, #fragment preservation & DOMContentLoaded dedup', async () => {
  const objMod = await loadTsModule('web/src/patch/object_embed_patch.ts');
  const swOrigin = 'https://sbx-r2.sandbox.example.net';
  const portalOrigin = 'https://portal.example.com';
  const backendOrigin = 'http://127.0.0.1:3015';
  const cfg = { nodeId: 'r2', portalOrigin, backendOrigin, initCookies: [] };

  const flush = async () => {
    for (let i = 0; i < 6; i++) {
      await new Promise((r) => setImmediate(r));
    }
  };

  // --- 1. Pure helper edge-case matrix (CSP, MIME, nosniff, response validation) ---
  {
    assert.equal(objMod.isActiveDocumentMime(''), true);
    assert.equal(objMod.isActiveDocumentMime('; charset=utf-8'), true);
    assert.equal(objMod.isActiveDocumentMime('text/html; charset=utf-8'), true);
    assert.equal(objMod.isActiveDocumentMime('TEXT/XML'), true);
    assert.equal(objMod.isActiveDocumentMime('application/xml'), true);
    assert.equal(objMod.isActiveDocumentMime('image/svg+xml'), true);
    assert.equal(objMod.isActiveDocumentMime('application/atom+xml; charset=utf-8'), true);
    assert.equal(objMod.isActiveDocumentMime('application/xhtml+xml'), true);
    // Round 3 Fail-Closed non-active MIME allowlist:
    assert.equal(objMod.isActiveDocumentMime('text/xsl'), true);
    assert.equal(objMod.isActiveDocumentMime('text/xsl; charset=utf-8'), true);
    assert.equal(objMod.isActiveDocumentMime('image/svg'), true);
    assert.equal(objMod.isActiveDocumentMime('image/svg-xml'), true);
    assert.equal(objMod.isActiveDocumentMime('multipart/mixed'), true);
    assert.equal(objMod.isActiveDocumentMime('multipart/x-mixed-replace; boundary=x'), true);
    assert.equal(objMod.isActiveDocumentMime('message/rfc822'), true);
    assert.equal(objMod.isActiveDocumentMime('unknown/unknown'), true);
    assert.equal(objMod.isActiveDocumentMime('application/unknown'), true);
    assert.equal(objMod.isActiveDocumentMime('*/*'), true);
    assert.equal(objMod.isActiveDocumentMime('audio/foo+xml'), true);
    assert.equal(objMod.isActiveDocumentMime('video/foo+xml'), true);
    assert.equal(objMod.isActiveDocumentMime('font/foo+xml'), true);
    assert.equal(objMod.isActiveDocumentMime('audio/*'), true);
    // Explicitly allowed safe non-active MIME types:
    for (const safeMime of [
      'application/pdf',
      'text/plain',
      'application/octet-stream',
      'image/png',
      'image/jpeg',
      'image/gif',
      'image/webp',
      'image/avif',
      'image/bmp',
      'image/x-icon',
      'image/vnd.microsoft.icon',
      'image/apng',
      'image/tiff',
      'audio/mpeg',
      'video/mp4',
      'font/woff2',
    ]) {
      assert.equal(objMod.isActiveDocumentMime(safeMime), false, `${safeMime} must be non-active`);
    }
    // Multi-header / comma-joined Content-Type (WHATWG Fetch §4.4 last-valid-wins) & malformed MIME:
    assert.equal(objMod.isActiveDocumentMime('image/png, text/html'), true);
    assert.equal(objMod.isActiveDocumentMime('application/pdf, image/svg+xml'), true);
    assert.equal(objMod.isActiveDocumentMime('image/svg+xml, bogus'), true);
    assert.equal(objMod.isActiveDocumentMime('image/png, bogus'), false);
    assert.equal(objMod.isActiveDocumentMime('bogus'), true);
    assert.equal(objMod.isActiveDocumentMime('text/plain; a="x, y"'), false);

    assert.equal(objMod.hasNosniffHeader('nosniff'), true);
    assert.equal(objMod.hasNosniffHeader('foo, NOSNIFF'), true);
    assert.equal(objMod.hasNosniffHeader('nosniff; extra'), true);
    assert.equal(objMod.hasNosniffHeader('nosniff-other'), false);
    assert.equal(objMod.hasNosniffHeader(''), false);

    // Round 3 Option A (Pure Fail-Closed) CSP helper checks:
    // ONLY empty CSP or directives within the explicit non-restrictive / gateway-only allowlist pass.
    assert.equal(objMod.cspRestrictsActiveObjectBlob('', 'https:'), false);
    assert.equal(objMod.cspRestrictsActiveObjectBlob(null, 'https:'), false);
    assert.equal(
      objMod.cspRestrictsActiveObjectBlob("frame-ancestors 'self' https://portal.example.com; object-src blob: data:", 'https:'),
      false
    );
    assert.equal(
      objMod.cspRestrictsActiveObjectBlob(
        "frame-ancestors 'self'; upgrade-insecure-requests; block-all-mixed-content; report-uri /csp; report-to grp",
        'https:'
      ),
      false
    );
    assert.equal(objMod.cspRestrictsActiveObjectBlob('object-src blob: data:', 'https:'), false);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('frame-ancestors *', 'https:'), false);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('frame-ancestors https:', 'https:'), false);
    assert.equal(objMod.cspRestrictsActiveObjectBlob(`frame-ancestors ${swOrigin}`, 'https:', swOrigin), false);
    // Restrictive frame-ancestors on active documents MUST reject Fail-Closed:
    assert.equal(objMod.cspRestrictsActiveObjectBlob("frame-ancestors 'none'", 'https:', swOrigin), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('frame-ancestors ;', 'https:', swOrigin), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('frame-ancestors https://other.example', 'https:', swOrigin), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("frame-ancestors 'none' 'self'", 'https:', swOrigin), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('frame-ancestors https:', 'http:', 'http://localhost:8080'), true);
    // Every restrictive directive on an active-document response MUST reject Fail-Closed:
    assert.equal(objMod.cspRestrictsActiveObjectBlob("default-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('default-src *', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('default-src https:', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('default-src http:', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('default-src https:', 'http:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self' 'unsafe-inline'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src-attr 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("require-trusted-types-for 'script'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('trusted-types default', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("base-uri 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("form-action 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("connect-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("img-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("style-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("object-src 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('object-src blob:', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('object-src data: blob:', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("object-src blob: data: 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('sandbox', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('sandbox allow-scripts allow-same-origin', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("default-src 'self', sandbox", 'https:'), true);
    assert.equal(
      objMod.cspRestrictsActiveObjectBlob("frame-ancestors 'self' https://portal.example; object-src blob: data:, script-src 'self'", 'https:'),
      true
    );
    assert.equal(objMod.cspRestrictsActiveObjectBlob("default-src 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('script-src ;', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("default-src 'self'; script-src 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'; script-src-elem 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'none'; script-src-elem 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("default-src 'none'; script-src-elem 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'; script-src-attr 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'; script-src-attr 'unsafe-inline'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'; script-src-attr 'unsafe-inline' 'sha256-abc'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'none' 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src foo\u00a0'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("frame-ancestors\u00a0'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'none'; script-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'; script-src 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self' 'strict-dynamic' 'nonce-abc123'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self' 'sha256-deadbeef'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self' 'sha384-deadbeef'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self' 'sha512-deadbeef'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('script-src https://cdn.example', 'https:'), true);
    // P3: cspPolicyBlocksObjectBlob uses ASCII whitespace tokenization only:
    assert.equal(objMod.cspPolicyBlocksObjectBlob('object-src\u00a0blob:', 'https://sbx/a.svg'), false);
    assert.equal(objMod.cspPolicyBlocksObjectBlob('object-src foo\u00a0blob:', 'https://sbx/a.svg'), true);

    // Defense-in-depth response type / URL checks
    const corsResp = { ok: true, type: 'cors', url: `${swOrigin}/a.svg`, headers: new Headers({ 'content-type': 'image/svg+xml' }) };
    assert.equal(objMod.validateObjectEmbedResponse(corsResp, swOrigin, '').ok, false);
    const crossUrlResp = { ok: true, type: 'basic', url: 'https://evil.example/a.svg', headers: new Headers({ 'content-type': 'image/svg+xml' }) };
    assert.equal(objMod.validateObjectEmbedResponse(crossUrlResp, swOrigin, '').ok, false);
    const internalGwResp = { ok: true, type: 'basic', url: `${swOrigin}/__p2p_gw__/boot.js`, headers: new Headers({ 'content-type': 'text/javascript' }) };
    assert.equal(objMod.validateObjectEmbedResponse(internalGwResp, swOrigin, '').ok, false);
    const internalGwRootResp = { ok: true, type: 'basic', url: `${swOrigin}/__p2p_gw__`, headers: new Headers({ 'content-type': 'text/html' }) };
    assert.equal(objMod.validateObjectEmbedResponse(internalGwRootResp, swOrigin, '').ok, false);
    // Multi-header Content-Type bypass attempts (real Chrome XSS vectors) + malformed/non-ASCII/tab Content-Type:
    const dualCtSandboxResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/dual.html`,
      headers: new Headers([
        ['content-type', 'image/png'],
        ['content-type', 'text/html'],
        ['content-security-policy', 'sandbox'],
      ]),
    };
    assert.equal(objMod.validateObjectEmbedResponse(dualCtSandboxResp, swOrigin, '').ok, false);
    const unclosedQuoteDualCtResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/unclosed.html`,
      headers: new Headers([
        ['content-type', 'text/plain; a="unclosed'],
        ['content-type', 'text/html'],
        ['content-security-policy', 'sandbox'],
      ]),
    };
    assert.equal(objMod.validateObjectEmbedResponse(unclosedQuoteDualCtResp, swOrigin, '').ok, false);
    const bogusCtNosniffResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/bogus`,
      headers: new Headers({ 'content-type': 'bogus', 'x-content-type-options': 'nosniff' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(bogusCtNosniffResp, swOrigin, '').ok, false);
    const bogusCtSandboxResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/bogus2`,
      headers: new Headers({ 'content-type': 'bogus', 'content-security-policy': 'sandbox' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(bogusCtSandboxResp, swOrigin, '').ok, false);
    const nonAsciiCtResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/latin1.txt`,
      headers: new Headers({ 'content-type': 'text/plain; a=\u00ff', 'x-content-type-options': 'nosniff' }),
    };
    const nonAsciiVal = objMod.validateObjectEmbedResponse(nonAsciiCtResp, swOrigin, '');
    assert.deepEqual(nonAsciiVal, { ok: true, effectiveMime: 'text/plain' });
    assert.equal(new Blob(['x'], { type: nonAsciiVal.effectiveMime }).type, 'text/plain');
    const tabCtResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/tab.txt`,
      headers: new Headers({ 'content-type': 'text/plain;\tcharset=utf-8', 'x-content-type-options': 'nosniff' }),
    };
    const tabVal = objMod.validateObjectEmbedResponse(tabCtResp, swOrigin, '');
    assert.deepEqual(tabVal, { ok: true, effectiveMime: 'text/plain; charset=utf-8' });
    assert.equal(new Blob(['x'], { type: tabVal.effectiveMime }).type, 'text/plain; charset=utf-8');
    // RFC 6266 §4.2 Content-Disposition bypass attempts (duplicate attachment, inline+attachment, unknown type, unclosed quote):
    const dupAttachResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/dup.svg`,
      headers: new Headers([
        ['content-type', 'image/svg+xml'],
        ['content-disposition', 'attachment'],
        ['content-disposition', 'attachment'],
      ]),
    };
    assert.equal(objMod.validateObjectEmbedResponse(dupAttachResp, swOrigin, '').ok, false);
    const mixedCdResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/mix.svg`,
      headers: new Headers([
        ['content-type', 'image/svg+xml'],
        ['content-disposition', 'inline'],
        ['content-disposition', 'attachment'],
      ]),
    };
    assert.equal(objMod.validateObjectEmbedResponse(mixedCdResp, swOrigin, '').ok, false);
    const unknownCdResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/unk.svg`,
      headers: new Headers({ 'content-type': 'image/svg+xml', 'content-disposition': 'download; filename="x.svg"' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(unknownCdResp, swOrigin, '').ok, false);
    const paramOnlyCdResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/param.svg`,
      headers: new Headers({ 'content-type': 'image/svg+xml', 'content-disposition': 'filename="x.svg"' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(paramOnlyCdResp, swOrigin, '').ok, false);
    const validInlineCommaCdResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/ok.svg`,
      headers: new Headers({ 'content-type': 'image/svg+xml', 'content-disposition': 'inline; filename="report, 2026.svg"' }),
    };
    assert.deepEqual(objMod.validateObjectEmbedResponse(validInlineCommaCdResp, swOrigin, ''), { ok: true, effectiveMime: 'image/svg+xml' });
    // A3-03: Strict Fail-Closed allowlist rejects empty Content-Type sniffing (never falls back to
    // empty MIME or active document fallbackType), while non-active PDF fallbackType IS adopted:
    const emptyCtResp = { ok: true, type: 'basic', url: `${swOrigin}/raw`, headers: new Headers() };
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, ''), { ok: false });
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, 'text/html'), { ok: false });
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, 'image/svg+xml'), { ok: false });
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, 'text/xsl'), { ok: false });
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, 'application/pdf, text/html'), { ok: false });
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, 'application/pdf'), { ok: true, effectiveMime: 'application/pdf' });
    // Round 3: text/xsl + CSP sandbox MUST reject both directly and via empty-CT fallbackType:
    const xslSandboxResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/evil.xsl`,
      headers: new Headers({ 'content-type': 'text/xsl; charset=utf-8', 'content-security-policy': 'sandbox' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(xslSandboxResp, swOrigin, '').ok, false);
    const emptyCtXslSandboxResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/empty-xsl`,
      headers: new Headers({ 'content-security-policy': 'sandbox' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(emptyCtXslSandboxResp, swOrigin, 'text/xsl').ok, false);
    // Non-active PDF with restrictive CSP remains allowed
    const pdfRestrictedResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/doc.pdf`,
      headers: new Headers({ 'content-type': 'application/pdf', 'content-security-policy': "default-src 'none'" }),
    };
    assert.deepEqual(objMod.validateObjectEmbedResponse(pdfRestrictedResp, swOrigin, ''), { ok: true, effectiveMime: 'application/pdf' });

    // Round 3 End-to-End SW buildSafeResponseHeaders -> validateObjectEmbedResponse checks:
    // 1. Duplicate Content-Disposition: [attachment; filename="evil.svg", inline] and [attachment, ""] MUST fail closed!
    {
      const builtAttachInline = fetchMod.buildSafeResponseHeaders(
        [
          { name: 'content-type', value: 'image/svg+xml' },
          { name: 'content-disposition', value: 'attachment; filename="evil.svg"' },
          { name: 'content-disposition', value: 'inline' },
        ],
        { stripContentLength: false, swOrigin, backendOrigin }
      );
      assert.equal(builtAttachInline.headers.get('content-disposition'), 'attachment; filename="evil.svg"');
      assert.equal(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/cd1.svg`, headers: builtAttachInline.headers },
          swOrigin,
          ''
        ).ok,
        false
      );

      const builtAttachEmpty = fetchMod.buildSafeResponseHeaders(
        [
          { name: 'content-type', value: 'image/svg+xml' },
          { name: 'content-disposition', value: 'attachment' },
          { name: 'content-disposition', value: '' },
        ],
        { stripContentLength: false, swOrigin, backendOrigin }
      );
      assert.equal(builtAttachEmpty.headers.get('content-disposition'), 'attachment');
      assert.equal(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/cd2.svg`, headers: builtAttachEmpty.headers },
          swOrigin,
          ''
        ).ok,
        false
      );

      // Additional conflicting/malformed Content-Disposition duplicates fail closed to attachment:
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(['inline; filename="a.svg"', 'inline; filename="b.svg"']),
        'attachment'
      );
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['inline', '']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['download; filename="x.svg"', 'inline']), 'attachment');
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(['attachment; filename="evil.svg", inline']),
        'attachment; filename="evil.svg"'
      );
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['inline; filename="unclosed']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['inline', 'inline']), 'inline');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['inline', 'INLINE']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['filename="x.html"']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['; filename="x.html"']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['foobar']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['form-data; name="a"']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['']), '');

      // P1: OWS tab (0x09) + non-ASCII in Content-Disposition MUST normalize \t -> ' ' (NEVER '_'),
      //     and escaped quotes inside quoted filename="..." MUST NOT emit unbalanced quotes!
      assert.equal(
        fetchMod.sanitizeContentDisposition('attachment\t; filename="aé.html"'),
        'attachment ; filename="a.html"; filename*=UTF-8\'\'a%C3%A9.html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(['attachment\t; filename="aé.html"']),
        'attachment ; filename="a.html"; filename*=UTF-8\'\'a%C3%A9.html'
      );
      assert.equal(
        fetchMod.isAttachmentContentDisposition(fetchMod.sanitizeContentDisposition('attachment\t; filename="aé.html"')),
        true
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition('inline\t; filename="aé.html"'),
        'inline ; filename="a.html"; filename*=UTF-8\'\'a%C3%A9.html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(['inline\t; filename="aé.html"']),
        'inline ; filename="a.html"; filename*=UTF-8\'\'a%C3%A9.html'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition('attachment\t; x="é"'),
        'attachment ; x="_"'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(['attachment\t; x="é"']),
        'attachment ; x="_"'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition("attachment\t; filename*=UTF-8''é.html"),
        'attachment ; filename="download.html"; filename*=UTF-8\'\'%C3%A9.html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(["attachment\t; filename*=UTF-8''é.html"]),
        'attachment ; filename="download.html"; filename*=UTF-8\'\'%C3%A9.html'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition('inline; filename="a\\"é.html"'),
        'inline; filename="a.html"; filename*=UTF-8\'\'a%22%C3%A9.html'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition('attachment; filename="a\\\\b\\"é.html"'),
        'attachment; filename="a_b.html"; filename*=UTF-8\'\'a%5Cb%22%C3%A9.html'
      );
      // Quote-aware Content-Disposition parameter parsing: `; filename=` / `; filename*=` inside
      // another parameter's quoted value MUST NEVER unbalance quotes, shadow real `filename=`,
      // suppress `filename*=`, or skip Safari/WebKit ASCII `filename="..."` fallback!
      assert.equal(
        fetchMod.sanitizeContentDisposition('inline; note="x; filename=\\"é\\""'),
        'inline; note="x; filename=\\"_\\""'
      );
      assert.equal(
        objMod.validateObjectEmbedResponse(
          {
            ok: true,
            type: 'basic',
            url: `${swOrigin}/inline-note.svg`,
            headers: new Headers({
              'content-type': 'image/svg+xml',
              'content-disposition': fetchMod.resolveEffectiveContentDisposition([
                'inline; note="x; filename=\\"é\\""',
              ]),
            }),
          },
          swOrigin,
          ''
        ).ok,
        true,
        'inline with quoted note containing ; filename="é" MUST stay balanced and pass object validation for image/svg+xml'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition('attachment; note="x; filename=\\"a.html\\""; filename="é.html"'),
        'attachment; note="x; filename=\\"a.html\\""; filename="download.html"; filename*=UTF-8\'\'%C3%A9.html'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition("attachment; note=\"x; filename*=UTF-8''y\"; filename=\"é.html\""),
        "attachment; note=\"x; filename*=UTF-8''y\"; filename=\"download.html\"; filename*=UTF-8''%C3%A9.html"
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition("attachment; note=\"x; filename=y\"; filename*=UTF-8''%E4%B8%AD%E6%96%87.txt"),
        "attachment; note=\"x; filename=y\"; filename=\"download.txt\"; filename*=UTF-8''%E4%B8%AD%E6%96%87.txt"
      );
      assert.equal(
        fetchMod.buildDownloadContentDisposition('inline; note="x; filename=y"', '', '/report.pdf'),
        'attachment; filename="report.pdf"'
      );
      assert.equal(
        fetchMod.isAttachmentContentDisposition('attachment\u00a0; filename="a.html"'),
        false,
        'NBSP after attachment MUST NOT match ASCII OWS attachment disposition'
      );

      // 2. Duplicate Content-Type: [image/png, bogus] and [image/png, */*] -> image/png (NEVER empty/sniffable!),
      //    and [image/png, text/html] + CSP -> text/html so active/CSP checks run and reject!
      const builtPngBogus = fetchMod.buildSafeResponseHeaders(
        [
          { name: 'content-type', value: 'image/png' },
          { name: 'content-type', value: 'bogus' },
        ],
        { stripContentLength: false, swOrigin, backendOrigin }
      );
      assert.equal(builtPngBogus.headers.get('content-type'), 'image/png');
      assert.deepEqual(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/png-bogus`, headers: builtPngBogus.headers },
          swOrigin,
          ''
        ),
        { ok: true, effectiveMime: 'image/png' }
      );

      const builtPngStar = fetchMod.buildSafeResponseHeaders(
        [
          { name: 'content-type', value: 'image/png' },
          { name: 'content-type', value: '*/*' },
        ],
        { stripContentLength: false, swOrigin, backendOrigin }
      );
      assert.equal(builtPngStar.headers.get('content-type'), 'image/png');
      assert.deepEqual(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/png-star`, headers: builtPngStar.headers },
          swOrigin,
          ''
        ),
        { ok: true, effectiveMime: 'image/png' }
      );

      // Bare `*/*` + nosniff MUST fail closed (WHATWG Fetch §4.6 skips `*/*` as non-concrete MIME):
      assert.equal(
        objMod.validateObjectEmbedResponse(
          {
            ok: true,
            type: 'basic',
            url: `${swOrigin}/star-nosniff`,
            headers: new Headers({ 'content-type': '*/*', 'x-content-type-options': 'nosniff' }),
          },
          swOrigin,
          ''
        ).ok,
        false
      );

      // Active SVG with `frame-ancestors 'none'` MUST reject Fail-Closed:
      assert.equal(
        objMod.validateObjectEmbedResponse(
          {
            ok: true,
            type: 'basic',
            url: `${swOrigin}/fa-none.svg`,
            headers: new Headers({
              'content-type': 'image/svg+xml',
              'content-security-policy': "frame-ancestors 'none'",
            }),
          },
          swOrigin,
          ''
        ).ok,
        false
      );

      const builtPngHtmlSandbox = fetchMod.buildSafeResponseHeaders(
        [
          { name: 'content-type', value: 'image/png' },
          { name: 'content-type', value: 'text/html' },
          { name: 'content-security-policy', value: 'sandbox' },
        ],
        { stripContentLength: false, rewriteCsp: true, frameAncestorsOrigin: portalOrigin, swOrigin, backendOrigin }
      );
      assert.equal(builtPngHtmlSandbox.headers.get('content-type'), 'text/html');
      assert.equal(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/png-html`, headers: builtPngHtmlSandbox.headers },
          swOrigin,
          ''
        ).ok,
        false
      );

      // A3-03: Strict Fail-Closed allowlist rejects ALL active non-SVG documents (including plain text/html,
      // application/xhtml+xml, text/xml) so unpatched scripts can NEVER execute in a same-origin blob: <object>!
      const builtPlainHtml = fetchMod.buildSafeResponseHeaders(
        [{ name: 'content-type', value: 'text/html; charset=utf-8' }],
        { stripContentLength: false, rewriteCsp: false, swOrigin, backendOrigin }
      );
      assert.deepEqual(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/plain.html`, headers: builtPlainHtml.headers },
          swOrigin,
          ''
        ),
        { ok: false }
      );

      // WHATWG Fetch §4.6 header folding & quote-aware parameter parsing:
      // - Unclosed quote swallows subsequent comma/header (matches Chromium: never promotes image/png -> text/html)
      // - `*/*` is ignored across duplicates (`['text/html', '*/*']` -> `'text/html'`)
      // - Per-part quote balance preserves valid params on earlier parts (`text/html; charset=utf-16be, bogus; a="unclosed`)
      // - Quoted `; charset=...` inside another param is never carried over or mistaken for an HTTP charset!
      assert.equal(fetchMod.resolveEffectiveContentType(['image/png; foo="a, text/html']), 'image/png');
      assert.equal(fetchMod.resolveEffectiveContentType(['image/png; foo="unclosed', 'text/html']), 'image/png');
      assert.equal(fetchMod.resolveEffectiveContentType(['text/html; foo="unclosed', 'image/png']), 'text/html');
      assert.equal(fetchMod.resolveEffectiveContentType(['text/plain; a="unclosed', 'text/html']), 'text/plain');
      assert.equal(fetchMod.resolveEffectiveContentType(['text/html', '*/*']), 'text/html');
      assert.equal(fetchMod.resolveEffectiveContentType(['image/png', '*/*']), 'image/png');
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=utf-16be, bogus; a="unclosed']),
        'text/html; charset=utf-16be'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; foo="a; charset=utf-7 ; b"', 'text/html']),
        'text/html'
      );
      assert.equal(
        fetchMod.isInjectableHtmlContentType('text/html; foo="a; charset=utf-16be"'),
        true
      );
      assert.equal(
        fetchMod.hasExplicitHttpCharset('text/html; foo="a; charset=utf-8"'),
        false
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=utf-16be', 'text/html']),
        'text/html; charset=utf-16be'
      );
      assert.equal(
        fetchMod.isInjectableHtmlContentType(
          fetchMod.resolveEffectiveContentType(['text/html; charset=utf-16be', 'text/html']) || ''
        ),
        false
      );

      // Round 4 P1 unified charset latching & text/html canonicalization (/v1-/v12):
      const httpHeadersMod = await loadTsModule('web/src/shared/http_headers.ts');
      const ctVectors = [
        // v1: space after '=' before quoted value must not expose inner '; charset=utf-16be'
        {
          id: 'v1',
          headers: ['text/html; foo= "a; charset=utf-16be; b"'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v2: space after '=' before quoted charset value must extract utf-16be and canonicalize
        {
          id: 'v2',
          headers: ['text/html; charset= "utf-16be"'],
          expectedCt: 'text/html; charset=utf-16be',
          injectable: false,
          explicitCharset: true,
        },
        // v3: quoted empty charset="" latches empty and blocks later charset=utf-16be
        {
          id: 'v3',
          headers: ['text/html; charset=""; charset=utf-16be'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v4: non-empty invalid token charset=a/b latches empty and blocks later charset=utf-16be
        {
          id: 'v4',
          headers: ['text/html; charset=a/b; charset=utf-16be'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v5: second header charset="" clears earlier charset=utf-16be (no inheritance)
        {
          id: 'v5',
          headers: ['text/html; charset=utf-16be', 'text/html; charset=""'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v6: second header charset=a/b clears earlier charset=utf-16be (no inheritance)
        {
          id: 'v6',
          headers: ['text/html; charset=utf-16be', 'text/html; charset=a/b'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v7: third header plain text/html after charset="" must NEVER re-inherit stale utf-16be
        {
          id: 'v7',
          headers: ['text/html; charset=utf-16be', 'text/html; charset=""', 'text/html'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v8: bare unquoted empty charset=; does NOT latch, so later charset=utf-16be wins
        {
          id: 'v8',
          headers: ['text/html; charset=; charset=utf-16be'],
          expectedCt: 'text/html; charset=utf-16be',
          injectable: false,
          explicitCharset: true,
        },
        // v9: escaped quote inside foo="a\"b; charset=utf-16be" stays inside foo; canonical 'text/html'
        {
          id: 'v9',
          headers: ['text/html; foo="a\\"b; charset=utf-16be"'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v10: space before '=' (`charset = utf-16be`) is invalid param name; canonical 'text/html'
        {
          id: 'v10',
          headers: ['text/html; charset = utf-16be'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v11: valid charset before trailing unclosed quote preserves utf-16be
        {
          id: 'v11',
          headers: ['text/html; charset=utf-16be; foo="unclosed'],
          expectedCt: 'text/html; charset=utf-16be',
          injectable: false,
          explicitCharset: true,
        },
        // v12a: unclosed quoted charset still extracts utf-16be
        {
          id: 'v12a',
          headers: ['text/html; charset="utf-16be'],
          expectedCt: 'text/html; charset=utf-16be',
          injectable: false,
          explicitCharset: true,
        },
        // v12b: unclosed quote in earlier param consumes '; charset=utf-16be' to EOF -> 'text/html'
        {
          id: 'v12b',
          headers: ['text/html; foo="unclosed; charset=utf-16be'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
      ];
      for (const tc of ctVectors) {
        const resolved = fetchMod.resolveEffectiveContentType(tc.headers);
        assert.equal(resolved, tc.expectedCt, `${tc.id}: resolveEffectiveContentType mismatch`);
        assert.equal(
          fetchMod.isInjectableHtmlContentType(resolved || ''),
          tc.injectable,
          `${tc.id}: isInjectableHtmlContentType mismatch`
        );
        assert.equal(
          fetchMod.hasExplicitHttpCharset(resolved || ''),
          tc.explicitCharset,
          `${tc.id}: hasExplicitHttpCharset mismatch`
        );
        const parsed = httpHeadersMod.parseEffectiveMime(tc.headers.join(', '));
        assert.equal(parsed.valid, true, `${tc.id}: parseEffectiveMime valid`);
        assert.equal(parsed.essence, 'text/html', `${tc.id}: parseEffectiveMime essence`);
        assert.equal(parsed.normalized, tc.expectedCt, `${tc.id}: parseEffectiveMime normalized`);
      }
      // Unclosed text/html keeps balanced=false in parseEffectiveMime so CSP gate still fires:
      assert.equal(
        httpHeadersMod.parseEffectiveMime('text/html; charset=utf-16be; foo="unclosed').balanced,
        false
      );
      // Non-text/html keeps rawParams and respects charset latching without re-inheriting stale charset:
      assert.equal(
        fetchMod.resolveEffectiveContentType(['multipart/form-data; boundary=abc']),
        'multipart/form-data; boundary=abc'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType([
          'text/plain; charset=utf-16be',
          'text/plain; charset=""',
          'text/plain',
        ]),
        'text/plain'
      );
      assert.equal(
        httpHeadersMod.parseEffectiveMime('text/plain; charset=utf-16be, text/plain; charset="", text/plain')
          .normalized,
        'text/plain'
      );
      assert.equal(
        httpHeadersMod.parseEffectiveMime('text/plain; charset=utf-16be, text/plain; charset=a/b')
          .normalized,
        'text/plain; charset=a/b'
      );
      assert.equal(
        httpHeadersMod.parseEffectiveMime('text/plain; charset=utf-16be, text/plain; charset=')
          .normalized,
        'text/plain; charset=; charset=utf-16be'
      );
      // Escaped backslashes before closing quotes, quoted/unquoted whitespace, NBSP, and
      // non-text/html unbalanced tails MUST honor charset latching consistently:
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; foo="a\\\\"; charset=utf-16be']),
        'text/html; charset=utf-16be'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; foo="a\\\\\\"b; charset=utf-16be"']),
        'text/html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; foo="a\\\\", text/plain']),
        'text/plain'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=" utf-16be "']),
        'text/html; charset=utf-16be'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=utf-16be', 'text/html; charset=" "']),
        'text/html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=   ; charset=utf-16be']),
        'text/html; charset=utf-16be'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=\u00a0"utf-16be"']),
        'text/html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=utf-16be\u00a0']),
        'text/html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType([
          'text/plain; charset=utf-16be',
          'text/plain; charset=""; foo="unclosed',
        ]),
        'text/plain'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType([
          'text/plain; charset=utf-16be',
          'text/plain; charset=utf-8; foo="unclosed',
        ]),
        'text/plain; charset=utf-8'
      );
      assert.equal(
        httpHeadersMod.parseEffectiveMime(
          'text/plain; charset=utf-16be, text/plain; charset=""; foo="unclosed'
        ).normalized,
        'text/plain'
      );
      assert.equal(
        httpHeadersMod.parseEffectiveMime(
          'text/plain; charset=utf-16be, text/plain; charset=utf-8; foo="unclosed'
        ).normalized,
        'text/plain; charset=utf-8'
      );
      // P1 fallback: when lastValid === null, NEVER return values[values.length - 1] verbatim
      // when quotes are unbalanced or combined contains commas (multi-header or comma-bearing invalid value).
      assert.equal(
        fetchMod.resolveEffectiveContentType(['bogus; a="unclosed', 'image/png, text/html']),
        ''
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['*/*; a="unclosed', 'image/png, text/html']),
        ''
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['bogus; a="unclosed', 'text/html; charset= "utf-16be"']),
        ''
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['*/*; a="unclosed', 'text/html; charset= "utf-16be"']),
        ''
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['bogus; a="unclosed', 'image/png; b="closed']),
        ''
      );
      assert.equal(fetchMod.resolveEffectiveContentType(['bogus', 'invalid']), '');
      assert.equal(fetchMod.resolveEffectiveContentType(['bogus; a="x, y"']), '');
      assert.equal(fetchMod.resolveEffectiveContentType(['bogus']), 'bogus');
      assert.equal(fetchMod.resolveEffectiveContentType(['*/*']), '*/*');
      assert.equal(fetchMod.resolveEffectiveContentType([]), null);

      // P2/P3: U+00A0 NBSP MUST NOT be split or rewritten into live ASCII 0x20 CSP tokens!
      {
        const nbspTok = fetchMod.rewriteUpstreamCsp("script-src 'none'\u00a0'unsafe-inline'", {
          swOrigin,
        });
        assert.ok(
          nbspTok.policy.includes("'none'\u00a0'unsafe-inline'"),
          `NBSP inside token MUST stay intact, got: ${nbspTok.policy}`
        );
        assert.equal(
          nbspTok.policy.includes(" 'unsafe-inline'"),
          false,
          `NBSP MUST NOT be rewritten into live ASCII-space 'unsafe-inline', got: ${nbspTok.policy}`
        );

        const nbspDir = fetchMod.rewriteUpstreamCsp("default-src 'self'; script-src\u00a0'unsafe-inline'", {
          swOrigin,
        });
        assert.ok(
          nbspDir.policy.includes("script-src\u00a0'unsafe-inline'"),
          `NBSP in unknown directive name MUST stay intact, got: ${nbspDir.policy}`
        );
        assert.equal(
          nbspDir.policy.includes("script-src 'unsafe-inline'"),
          false,
          `NBSP MUST NOT split unknown directive into live script-src 'unsafe-inline', got: ${nbspDir.policy}`
        );

        const nbspObj = fetchMod.rewriteUpstreamCsp("default-src 'self'; object-src 'self'\u00a0blob:", {
          swOrigin,
        });
        assert.ok(
          nbspObj.policy.includes("object-src 'self'\u00a0blob:"),
          `NBSP object-src token MUST stay unsplit, got: ${nbspObj.policy}`
        );
        assert.equal(
          nbspObj.policy.includes(' blob:'),
          false,
          `NBSP-joined object-src MUST NOT trigger blob: synthesis, got: ${nbspObj.policy}`
        );

        assert.equal(fetchMod.hasSandboxCspDirective('sandbox\u00a0allow-scripts'), false);
        assert.deepEqual(fetchMod.analyzeSandboxCsp(['sandbox allow-scripts\u00a0allow-same-origin']), {
          hasSandbox: true,
          blocksSameOriginScripts: true,
          blocksSubframes: false,
        });

        const builtNbspSandbox = fetchMod.buildSafeResponseHeaders(
          [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            {
              name: 'content-security-policy',
              value: "sandbox; frame-ancestors 'self'; script-src\u00a0'unsafe-inline'",
            },
          ],
          { stripContentLength: false, rewriteCsp: true, swOrigin, backendOrigin }
        );
        const cspOut = builtNbspSandbox.headers.get('content-security-policy') || '';
        assert.equal(
          cspOut.includes("script-src 'unsafe-inline'"),
          false,
          `stripFrameAncestorsFromSandboxCsp MUST NOT split NBSP into ASCII space, got: ${cspOut}`
        );
        assert.equal(
          cspOut.includes("script-src\u00c2\u00a0'unsafe-inline'"),
          true,
          `NBSP ByteString MUST be encoded exactly once (no UTF-8 doubling), got: ${cspOut}`
        );
        assert.equal(cspOut.includes('frame-ancestors'), false);

        // Non-sandbox rewrite path MUST also keep valid UTF-8 ByteString 0xC2 0xA0 (never lowercase 0xC2 -> 0xE2!):
        const builtNbspRewrite = fetchMod.buildSafeResponseHeaders(
          [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            {
              name: 'content-security-policy',
              value: "default-src 'none'; script-src\u00a0'unsafe-inline'",
            },
          ],
          { stripContentLength: false, rewriteCsp: true, swOrigin, backendOrigin }
        );
        const nbspRewriteOut = builtNbspRewrite.headers.get('content-security-policy') || '';
        assert.equal(
          nbspRewriteOut.includes("script-src\u00c2\u00a0'unsafe-inline'"),
          true,
          `rewriteUpstreamCsp + sanitizeResponseHeaderValue MUST emit valid UTF-8 ByteString 0xC2 0xA0, got: ${nbspRewriteOut}`
        );
        assert.equal(
          nbspRewriteOut.includes("script-src 'unsafe-inline'"),
          false,
          `NBSP in rewritten CSP MUST NOT become live ASCII space, got: ${nbspRewriteOut}`
        );

        // Pre-sanitization parity: control chars in CSP MUST be sanitized BEFORE analysis/rewriting
        // so \x0c (FF) cannot become ASCII 0x20 and \x0b (VT) cannot smuggle sandbox / frame-ancestors!
        const builtFfCsp = fetchMod.buildSafeResponseHeaders(
          [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            {
              name: 'content-security-policy',
              value: "default-src 'none'; script-src\x0c'unsafe-inline'",
            },
          ],
          { stripContentLength: false, rewriteCsp: true, swOrigin, backendOrigin }
        );
        const ffOut = builtFfCsp.headers.get('content-security-policy') || '';
        assert.equal(
          ffOut.includes("script-src 'unsafe-inline'"),
          false,
          `FF (0x0c) in CSP MUST NOT be promoted to live ASCII space, got: ${ffOut}`
        );
        const builtVtSandbox = fetchMod.buildSafeResponseHeaders(
          [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            { name: 'content-security-policy', value: 'san\x0bdbox' },
          ],
          { stripContentLength: false, rewriteCsp: true, swOrigin, backendOrigin }
        );
        assert.equal(
          builtVtSandbox.preserveFileSandboxCSP,
          true,
          'VT-obfuscated sandbox MUST be detected consistently with sanitized output header'
        );
        const builtVtFa = fetchMod.buildSafeResponseHeaders(
          [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            {
              name: 'content-security-policy',
              value: "default-src 'self'; frame\x0b-ancestors 'none'",
            },
          ],
          { stripContentLength: false, rewriteCsp: true, swOrigin, backendOrigin }
        );
        assert.equal(
          (builtVtFa.headers.get('content-security-policy') || '').includes('frame-ancestors'),
          false,
          'VT-obfuscated frame-ancestors MUST be stripped consistently with sanitized output header'
        );

        // COEP / COOP RFC 8941 ASCII-only whitespace check (U+00A0 NBSP is NOT whitespace):
        assert.equal(
          fetchMod.parseCoepPolicy(new Headers({ 'cross-origin-embedder-policy': 'require-corp\u00a0' })),
          null
        );
        assert.equal(
          fetchMod.isCoopSameOrigin(new Headers({ 'cross-origin-opener-policy': 'same-origin\u00a0' })),
          false
        );

        // P3: ASCII-only lowercasing for CSP directive names — U+212A (Kelvin sign) MUST NOT fold to ASCII 'k'!
        const kelvinCsp = fetchMod.rewriteUpstreamCsp(
          "default-src 'self'; wor\u212aer-src 'self'; worker-src 'none'; bloc\u212a-all-mixed-content",
          { swOrigin }
        );
        assert.ok(
          kelvinCsp.policy.includes("wor\u212aer-src 'self'"),
          `Kelvin sign in unknown directive name MUST stay un-folded, got: ${kelvinCsp.policy}`
        );
        assert.ok(
          kelvinCsp.policy.includes("worker-src 'none'"),
          `real worker-src 'none' MUST NOT be dropped as duplicate of wor\\u212aer-src, got: ${kelvinCsp.policy}`
        );
        assert.equal(
          kelvinCsp.policy.includes("worker-src 'self'"),
          false,
          `wor\\u212aer-src MUST NOT fold to live worker-src, got: ${kelvinCsp.policy}`
        );
        assert.equal(
          kelvinCsp.policy.includes('block-all-mixed-content'),
          false,
          `bloc\\u212a-all-mixed-content MUST NOT fold to block-all-mixed-content, got: ${kelvinCsp.policy}`
        );
        // Kelvin sign in backendOrigin / frame-ancestors / active-object CSP gate MUST also fail closed:
        const kelvinBackendCsp = fetchMod.rewriteUpstreamCsp("default-src http://wi\u212ai.local", {
          swOrigin,
          backendOrigin: 'http://wiki.local',
        });
        assert.equal(
          kelvinBackendCsp.policy.includes("'self'"),
          false,
          `Kelvin sign in CSP source MUST NOT fold onto backendOrigin 'self', got: ${kelvinBackendCsp.policy}`
        );
        assert.equal(
          objMod.cspRestrictsActiveObjectBlob('bloc\u212a-all-mixed-content'),
          true,
          'cspRestrictsActiveObjectBlob MUST treat bloc\\u212a-all-mixed-content as unknown restrictive directive'
        );
        assert.equal(
          objMod.cspRestrictsActiveObjectBlob('frame-ancestors http://wi\u212ai.local', 'http:', 'http://wiki.local'),
          true,
          'cspRestrictsActiveObjectBlob MUST NOT fold U+212A onto pageOrigin in frame-ancestors'
        );
      }
    }
  }

  // --- 2. Full runtime suite (Blink mode: needsParserFallbackClone: true) ---
  const savedLoc = globalThis.location;
  const savedDoc = globalThis.document;
  const savedWin = globalThis.window;
  const savedElem = globalThis.Element;
  const savedObjEl = globalThis.HTMLObjectElement;
  const savedEmbEl = globalThis.HTMLEmbedElement;
  const savedMO = globalThis.MutationObserver;
  const savedErr = console.error;
  console.error = () => {};
  try {
    globalThis.location = new URL(`${swOrigin}/page`);

    let moCallback = null;
    const observedRoots = [];
    let moQueue = [];
    let moScheduled = false;
    let moDisconnected = false;
    const enqueueAttrMo = (el, attrName, attrNamespace) => {
      if (moDisconnected || !moCallback || !el.isConnected) return;
      if (attrName !== 'data' && attrName !== 'src') return;
      moQueue.push({
        type: 'attributes',
        target: el,
        attributeName: attrName,
        attributeNamespace: attrNamespace,
        addedNodes: [],
        removedNodes: [],
      });
      if (!moScheduled) {
        moScheduled = true;
        queueMicrotask(() => {
          moScheduled = false;
          if (moDisconnected || moQueue.length === 0) return;
          const batch = moQueue;
          moQueue = [];
          moCallback(batch);
        });
      }
    };
    globalThis.MutationObserver = class FakeMO {
      constructor(cb) {
        moCallback = cb;
      }
      observe(root) {
        observedRoots.push(root);
      }
      takeRecords() {
        return moQueue.splice(0);
      }
      disconnect() {
        moDisconnected = true;
        moQueue = [];
      }
    };

    class FakeElement {
      constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.isConnected = true;
        this.parentNode = null;
        this._attrs = new Map();
        this._nsAttrs = new Map();
        this._attrList = [];
        this._children = [];
        this.shadowRoot = null;
        this._closedShadow = null;
      }
      get attributes() {
        // Sync any direct test `_attrs.set(...)` entries not yet tracked in `_attrList`:
        for (const [k, v] of this._attrs) {
          const existing = this._attrList.find((a) => a.namespaceURI === null && a.name === k);
          if (existing) existing.value = v;
          else this._attrList.push({ name: k, namespaceURI: null, value: v });
        }
        return this._attrList.filter((a) =>
          a.namespaceURI === null
            ? this._attrs.has(a.name)
            : this._nsAttrs.has(`${a.namespaceURI}|${a.name}`)
        );
      }
      getAttribute(n) {
        const k = n.toLowerCase();
        // Mirror DOM Standard Element.prototype.getAttribute(qualifiedName): matches first
        // attribute with that qualified name regardless of namespace.
        for (const a of this.attributes) {
          if (a.name === k) return a.value;
        }
        if (this._attrs.has(k)) return this._attrs.get(k);
        return null;
      }
      getAttributeNS(ns, n) {
        if (ns === null || ns === undefined || ns === '') {
          return this._attrs.has(String(n)) ? this._attrs.get(String(n)) : null;
        }
        const key = `${ns}|${n}`;
        return this._nsAttrs.has(key) ? this._nsAttrs.get(key) : null;
      }
      getRootNode() {
        let cur = this;
        while (cur.parentNode) cur = cur.parentNode;
        return cur;
      }
      setAttribute(n, v) {
        const k = n.toLowerCase();
        const str = String(v);
        // Mirror DOM Standard: updates first attribute with matching qualified name regardless of namespace.
        const first = this.attributes.find((a) => a.name === k);
        if (first && first.namespaceURI !== null) {
          first.value = str;
          this._nsAttrs.set(`${first.namespaceURI}|${first.name}`, str);
          enqueueAttrMo(this, first.name, first.namespaceURI);
          return;
        }
        this._attrs.set(k, str);
        if (first) first.value = str;
        else this._attrList.push({ name: k, namespaceURI: null, value: str });
        enqueueAttrMo(this, k, null);
      }
      removeAttribute(n) {
        const k = n.toLowerCase();
        const idx = this._attrList.findIndex((a) => a.name === k);
        if (idx >= 0) {
          const [removed] = this._attrList.splice(idx, 1);
          if (removed.namespaceURI === null) {
            this._attrs.delete(removed.name);
          } else {
            this._nsAttrs.delete(`${removed.namespaceURI}|${removed.name}`);
          }
          enqueueAttrMo(this, removed.name, removed.namespaceURI);
          return;
        }
        if (this._attrs.delete(k)) {
          enqueueAttrMo(this, k, null);
        }
      }
      setAttributeNS(ns, n, v) {
        const name = String(n);
        const str = String(v);
        if (ns === null || ns === undefined || ns === '') {
          this._attrs.set(name, str);
          const existing = this._attrList.find((a) => a.namespaceURI === null && a.name === name);
          if (existing) existing.value = str;
          else this._attrList.push({ name, namespaceURI: null, value: str });
          enqueueAttrMo(this, name, null);
        } else {
          const nsStr = String(ns);
          this._nsAttrs.set(`${nsStr}|${name}`, str);
          const existing = this._attrList.find((a) => a.namespaceURI === nsStr && a.name === name);
          if (existing) existing.value = str;
          else this._attrList.push({ name, namespaceURI: nsStr, value: str });
          enqueueAttrMo(this, name, nsStr);
        }
      }
      removeAttributeNS(ns, n) {
        const name = String(n);
        if (ns === null || ns === undefined || ns === '') {
          const had = this._attrs.delete(name);
          const idx = this._attrList.findIndex((a) => a.namespaceURI === null && a.name === name);
          if (idx >= 0) this._attrList.splice(idx, 1);
          if (had || idx >= 0) enqueueAttrMo(this, name, null);
        } else {
          const nsStr = String(ns);
          const had = this._nsAttrs.delete(`${nsStr}|${name}`);
          const idx = this._attrList.findIndex((a) => a.namespaceURI === nsStr && a.name === name);
          if (idx >= 0) this._attrList.splice(idx, 1);
          if (had || idx >= 0) enqueueAttrMo(this, name, nsStr);
        }
      }
      appendChild(child) {
        child.parentNode = this;
        this._children.push(child);
        return child;
      }
      replaceChild(next, prev) {
        const idx = this._children.indexOf(prev);
        if (idx >= 0) this._children[idx] = next;
        next.parentNode = this;
        next.isConnected = prev.isConnected;
        prev.isConnected = false;
        prev._replacedBy = next;
        return prev;
      }
      cloneNode() {
        const c = new this.constructor();
        for (const a of this.attributes) {
          c._attrList.push({ name: a.name, namespaceURI: a.namespaceURI, value: a.value });
          if (a.namespaceURI === null) c._attrs.set(a.name, a.value);
          else c._nsAttrs.set(`${a.namespaceURI}|${a.name}`, a.value);
        }
        return c;
      }
      querySelectorAll(sel) {
        const out = [];
        const walk = (n) => {
          for (const ch of n._children || []) {
            if (sel.includes('object') && (ch.tagName === 'OBJECT' || ch.tagName === 'EMBED')) out.push(ch);
            walk(ch);
          }
        };
        walk(this);
        return out;
      }
      attachShadow(init = { mode: 'open' }) {
        const host = this;
        const sr = {
          host,
          mode: init.mode || 'open',
          _children: [],
          appendChild(child) {
            child.parentNode = sr;
            sr._children.push(child);
            return child;
          },
          replaceChild(next, prev) {
            const idx = sr._children.indexOf(prev);
            if (idx >= 0) sr._children[idx] = next;
            next.parentNode = sr;
            next.isConnected = prev.isConnected;
            prev.isConnected = false;
            prev._replacedBy = next;
            return prev;
          },
          querySelectorAll(sel) {
            const out = [];
            const walk = (n) => {
              for (const ch of n._children || []) {
                if (sel.includes('object') && (ch.tagName === 'OBJECT' || ch.tagName === 'EMBED')) out.push(ch);
                walk(ch);
              }
            };
            walk(sr);
            return out;
          },
        };
        if (init.mode === 'closed') {
          this.shadowRoot = null;
          this._closedShadow = sr;
        } else {
          this.shadowRoot = sr;
        }
        return sr;
      }
    }
    class FakeObjectElement extends FakeElement {
      constructor() {
        super('object');
      }
      get data() {
        return this.getAttributeNS(null, 'data') || '';
      }
      set data(v) {
        this.setAttributeNS(null, 'data', v);
      }
    }
    class FakeEmbedElement extends FakeElement {
      constructor() {
        super('embed');
      }
      get src() {
        return this.getAttributeNS(null, 'src') || '';
      }
      set src(v) {
        this.setAttributeNS(null, 'src', v);
      }
    }
    globalThis.Element = FakeElement;
    globalThis.HTMLObjectElement = FakeObjectElement;
    globalThis.HTMLEmbedElement = FakeEmbedElement;

    const docListeners = {};
    const winListeners = {};
    globalThis.window = {
      addEventListener(ev, fn) {
        (winListeners[ev] ||= []).push(fn);
      },
      removeEventListener() {},
    };
    const rootBody = new FakeElement('body');
    const parser404AtLoad = new FakeObjectElement();
    parser404AtLoad._attrs.set('data', '/parser-404.svg');
    rootBody.appendChild(parser404AtLoad);

    globalThis.document = {
      baseURI: `${swOrigin}/page`,
      readyState: 'loading',
      documentElement: rootBody,
      querySelectorAll(sel) {
        return rootBody.querySelectorAll(sel);
      },
      addEventListener(ev, fn) {
        (docListeners[ev] ||= []).push(fn);
      },
      removeEventListener(ev, fn) {
        if (docListeners[ev]) docListeners[ev] = docListeners[ev].filter((f) => f !== fn);
      },
    };

    const fetchCalls = [];
    const cancelledBodies = [];
    const createdBlobs = [];
    const revokedUrls = [];
    let blobSeq = 0;
    let releaseDeferredKa = null;
    let pendingSlowRace = null;

    const mkCancelTrackedResp = (url, bodyText, headersObj, opts = {}) => {
      const stream = new ReadableStream({
        start(c) {
          c.enqueue(new TextEncoder().encode(bodyText));
          c.close();
        },
        cancel() {
          cancelledBodies.push(url);
        },
      });
      const resp = new Response(stream, { status: opts.status ?? 200, headers: headersObj });
      if (opts.url !== undefined) {
        Object.defineProperty(resp, 'url', { value: opts.url });
      }
      if (opts.type !== undefined) {
        Object.defineProperty(resp, 'type', { value: opts.type });
      }
      return resp;
    };

    const handle = objMod.installObjectEmbedPatch(cfg, {
      needsParserFallbackClone: true, // Blink engine mode
      maxBytes: 4096,
      maxTotalBytes: 32768,
      fetchImpl: async (url, init) => {
        const u = String(url);
        fetchCalls.push({ url: u, mode: init?.mode, credentials: init?.credentials });

        // Simulate Fetch spec `mode: 'same-origin'` redirect enforcement:
        if (u.endsWith('/redir-cross.svg')) {
          if (init?.mode === 'same-origin') {
            throw new TypeError('Failed to fetch: cross-origin redirect rejected under mode same-origin');
          }
          return mkCancelTrackedResp(u, '<svg id="evil"/>', { 'content-type': 'image/svg+xml' }, { url: 'https://evil.example/evil.svg', type: 'cors' });
        }
        if (u.endsWith('/redir-same.svg')) {
          return mkCancelTrackedResp(u, '<svg id="same-redir"/>', { 'content-type': 'image/svg+xml' }, { url: `${swOrigin}/final.svg`, type: 'basic' });
        }
        if (u.endsWith('/redir-internal.svg')) {
          return mkCancelTrackedResp(u, 'console.log(1)', { 'content-type': 'text/javascript' }, { url: `${swOrigin}/__p2p_gw__/boot.js`, type: 'basic' });
        }
        if (u.endsWith('/csp-sandbox.svg')) {
          return mkCancelTrackedResp(u, '<svg><script>alert(1)</script></svg>', {
            'content-type': 'image/svg+xml',
            'content-security-policy': 'sandbox',
          });
        }
        if (u.endsWith('/csp-default-none.svg')) {
          return mkCancelTrackedResp(u, '<svg/>', {
            'content-type': 'image/svg+xml',
            'content-security-policy': "default-src 'none'",
          });
        }
        if (u.endsWith('/csp-script-none.svg')) {
          return mkCancelTrackedResp(u, '<svg/>', {
            'content-type': 'image/svg+xml',
            'content-security-policy': "default-src 'self'; script-src 'none'",
          });
        }
        if (u.endsWith('/csp-strict-dynamic.svg')) {
          return mkCancelTrackedResp(u, '<svg/>', {
            'content-type': 'image/svg+xml',
            'content-security-policy': "script-src 'self' 'strict-dynamic' 'nonce-r2nonce'",
          });
        }
        if (u.endsWith('/atom-sandbox.xml')) {
          return mkCancelTrackedResp(u, '<feed xmlns="http://www.w3.org/2005/Atom"/>', {
            'content-type': 'application/atom+xml',
            'content-security-policy': 'sandbox allow-same-origin',
          });
        }
        if (u.endsWith('/csp-default-self.svg')) {
          return mkCancelTrackedResp(u, '<svg id="self-reject"/>', {
            'content-type': 'image/svg+xml',
            'content-security-policy': "default-src 'self'",
          });
        }
        if (u.endsWith('/csp-script-self.html')) {
          return mkCancelTrackedResp(u, '<html><script>1</script></html>', {
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': "script-src 'self'",
          });
        }
        if (u.endsWith('/csp-script-unsafe-inline.html')) {
          return mkCancelTrackedResp(u, '<html><script>eval(1)</script></html>', {
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': "script-src 'self' 'unsafe-inline'",
          });
        }
        if (u.endsWith('/csp-script-attr-self.html')) {
          return mkCancelTrackedResp(u, '<html><img onerror="1"></html>', {
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': "script-src-attr 'self'",
          });
        }
        if (u.endsWith('/csp-trusted-types.html')) {
          return mkCancelTrackedResp(u, '<html><script>1</script></html>', {
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': "require-trusted-types-for 'script'",
          });
        }
        if (u.endsWith('/xsl-sandbox.xsl')) {
          return mkCancelTrackedResp(u, '<xsl:stylesheet/>', {
            'content-type': 'text/xsl; charset=utf-8',
            'content-security-policy': 'sandbox',
          });
        }
        if (u.endsWith('/empty-ct-xsl-sandbox')) {
          return mkCancelTrackedResp(u, '<xsl:stylesheet/>', {
            'content-security-policy': 'sandbox',
          });
        }
        if (u.endsWith('/html-gw-csp.html')) {
          return mkCancelTrackedResp(u, '<!doctype html><html><body>ok</body></html>', {
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': `frame-ancestors 'self' ${portalOrigin}; object-src blob: data:`,
          });
        }
        if (u.endsWith('/attach.svg')) {
          return mkCancelTrackedResp(u, '<svg/>', {
            'content-type': 'image/svg+xml',
            'content-disposition': 'attachment; filename="x.svg"',
          });
        }
        if (u.endsWith('/nosniff-no-ct')) {
          return mkCancelTrackedResp(u, '<svg/>', {
            'x-content-type-options': 'NOSNIFF',
          });
        }
        if (u.endsWith('/empty-ct-no-nosniff')) {
          return mkCancelTrackedResp(u, '<svg/>', {});
        }
        if (u.endsWith('/parser-404.svg')) {
          return mkCancelTrackedResp(u, 'not found', { 'content-type': 'text/plain' }, { status: 404 });
        }
        if (u.endsWith('/deferred-ka.svg')) {
          return new Promise((resolve) => {
            releaseDeferredKa = () =>
              resolve(mkCancelTrackedResp(u, '<svg id="ka"/>', { 'content-type': 'image/svg+xml' }, { url: u, type: 'basic' }));
          });
        }
        if (u.endsWith('/slow-race.svg')) {
          return new Promise((resolve, reject) => {
            pendingSlowRace = {
              signal: init?.signal,
              resolve: () =>
                resolve(
                  mkCancelTrackedResp(
                    u,
                    '<svg id="stale-race-old"/>',
                    { 'content-type': 'image/svg+xml' },
                    { url: u, type: 'basic' }
                  )
                ),
              reject: (err) => reject(err ?? new TypeError('simulated network failure')),
            };
          });
        }
        if (u.endsWith('/sprite.svg') || u.endsWith('/good.svg') || u.endsWith('/shadow.svg')) {
          return mkCancelTrackedResp(u, '<svg id="ok"/>', { 'content-type': 'image/svg+xml' }, { url: u, type: 'basic' });
        }
        if (u.endsWith('/doc.pdf')) {
          return mkCancelTrackedResp(u, '%PDF-1.7', { 'content-type': 'application/pdf' }, { url: u, type: 'basic' });
        }
        return mkCancelTrackedResp(u, 'not found', { 'content-type': 'text/plain' }, { status: 404 });
      },
      createObjectURL: (blob) => {
        const u = `blob:${swOrigin}/r2-${++blobSeq}`;
        createdBlobs.push({ url: u, type: blob.type, size: blob.size });
        return u;
      },
      revokeObjectURL: (u) => {
        revokedUrls.push(u);
      },
    });

    await flush();

    // 2A. No duplicate DOMContentLoaded 404 re-fetch for unchanged parser-inserted <object>!
    assert.equal(
      fetchCalls.filter((c) => c.url.endsWith('/parser-404.svg')).length,
      1,
      'initial scan must fetch parser-404.svg once'
    );
    assert.equal(fetchCalls[0].mode, 'same-origin', 'fetchImpl MUST receive mode: same-origin');
    assert.equal(fetchCalls[0].credentials, 'same-origin', 'fetchImpl MUST receive credentials: same-origin');
    globalThis.document.readyState = 'interactive';
    for (const fn of docListeners.DOMContentLoaded || []) fn();
    await flush();
    assert.equal(
      fetchCalls.filter((c) => c.url.endsWith('/parser-404.svg')).length,
      1,
      'DOMContentLoaded MUST NOT re-fetch already-failed unchanged parser <object>'
    );

    // 2B. Blink P2-3A: Parser-404 -> JS recovery (`parser404AtLoad.data = '/good.svg'`) MUST NOT install placeholder
    //     and MUST still clone/replace the Blink fallback-latched node on success!
    const blobsBeforeRecovery = createdBlobs.length;
    parser404AtLoad.data = '/good.svg';
    assert.equal(
      parser404AtLoad.getAttribute('data'),
      '/parser-404.svg',
      'P2-3A: Blink fallback-latched parser <object> must NOT install placeholder blob before recovery'
    );
    await flush();
    assert.ok(
      parser404AtLoad._replacedBy instanceof FakeObjectElement,
      'P2-3A: Blink parser-404 -> JS recovery MUST clone/replace the latched <object> node'
    );
    const recoveredClone = parser404AtLoad._replacedBy;
    const recoveredBlob = recoveredClone.getAttribute('data');
    assert.ok(recoveredBlob && recoveredBlob.startsWith(`blob:${swOrigin}/`), 'P2-3A: cloned node carries resolved blob:');
    assert.equal(createdBlobs.length - blobsBeforeRecovery, 1, 'P2-3A: no placeholder blob created for latched parser <object>');
    assert.equal(handle.getActiveBlobCount(), 1);
    // Disconnecting the live clone (not the stale original) MUST revoke its blob cleanly!
    recoveredClone.isConnected = false;
    moCallback([{ type: 'childList', addedNodes: [], removedNodes: [recoveredClone] }]);
    await flush();
    assert.ok(revokedUrls.includes(recoveredBlob), 'P2-3A: removing cloned liveEl MUST revoke its blob');
    assert.equal(handle.getActiveBlobCount(), 0);

    // 2C. Blink P2-3B: JS-created `<object>` across `<KeepAlive>` detach/re-attach MUST preserve element identity (NO clone)!
    const jsObj = new FakeObjectElement();
    rootBody.appendChild(jsObj);
    jsObj.data = '/good.svg';
    await flush();
    assert.equal(jsObj._replacedBy, undefined, 'P2-3B: initial JS-created <object> updates in-place');
    const keepBlob1 = jsObj.getAttribute('data');
    assert.ok(keepBlob1 && keepBlob1.startsWith(`blob:${swOrigin}/`));
    jsObj.isConnected = false;
    moCallback([{ type: 'childList', addedNodes: [], removedNodes: [jsObj] }]);
    await flush();
    assert.ok(revokedUrls.includes(keepBlob1), 'P2-3B: KeepAlive detach revokes blob');
    assert.equal(jsObj.getAttribute('data'), null, 'P2-3B: KeepAlive detach clears dead blob attr');
    jsObj.isConnected = true;
    moCallback([{ type: 'childList', addedNodes: [jsObj], removedNodes: [] }]);
    await flush();
    assert.equal(
      jsObj._replacedBy,
      undefined,
      'P2-3B: Blink JS-created <object> re-attached via KeepAlive MUST preserve identity (no clone/replace)'
    );
    const keepBlob2 = jsObj.getAttribute('data');
    assert.ok(keepBlob2 && keepBlob2.startsWith(`blob:${swOrigin}/`) && keepBlob2 !== keepBlob1);
    jsObj.isConnected = false;
    moCallback([{ type: 'childList', addedNodes: [], removedNodes: [jsObj] }]);
    await flush();
    assert.ok(revokedUrls.includes(keepBlob2));

    // 2D. Fail-Closed response validation matrix (every rejected response cancels body & clears element, zero blobs leaked)
    const negativeCases = [
      { path: '/redir-cross.svg', type: 'image/svg+xml', expectCancel: false },
      { path: '/redir-internal.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/csp-sandbox.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/csp-default-none.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/csp-default-self.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/csp-script-self.html', type: 'text/html', expectCancel: true },
      { path: '/csp-script-unsafe-inline.html', type: 'text/html', expectCancel: true },
      { path: '/csp-script-attr-self.html', type: 'text/html', expectCancel: true },
      { path: '/csp-trusted-types.html', type: 'text/html', expectCancel: true },
      { path: '/csp-script-none.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/csp-strict-dynamic.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/atom-sandbox.xml', type: 'application/atom+xml', expectCancel: true },
      { path: '/xsl-sandbox.xsl', type: 'text/xsl', expectCancel: true },
      { path: '/empty-ct-xsl-sandbox', type: 'text/xsl', expectCancel: true },
      { path: '/attach.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/nosniff-no-ct', type: 'application/pdf', expectCancel: true },
    ];
    for (const tc of negativeCases) {
      const el = new FakeObjectElement();
      el._attrs.set('type', tc.type);
      rootBody.appendChild(el);
      const blobsBefore = createdBlobs.length;
      el.data = tc.path;
      await flush();
      assert.equal(
        el.getAttribute('data'),
        null,
        `Fail-Closed rejection for ${tc.path} MUST clear element data attribute`
      );
      assert.equal(
        handle.getActiveBlobCount(),
        0,
        `Fail-Closed rejection for ${tc.path} MUST NOT leave any active blob`
      );
      if (tc.expectCancel) {
        assert.ok(
          cancelledBodies.some((u) => u.endsWith(tc.path)),
          `Fail-Closed rejection for ${tc.path} MUST cancel response body`
        );
      }
      // Note: shared placeholder may be created once on first JS-created <object>, never a response blob!
      const newNonPlaceholderBlobs = createdBlobs.slice(blobsBefore).filter((b) => b.size !== 41);
      assert.equal(newNonPlaceholderBlobs.length, 0, `${tc.path} MUST NOT allocate a response Blob`);
    }

    // 2E. Positive controls: same-origin 302, gateway-only HTML CSP (`frame-ancestors ...; object-src blob: data:`), and missing Content-Type without nosniff (never adopts active fallbackType!)
    {
      const sameRedirEl = new FakeObjectElement();
      rootBody.appendChild(sameRedirEl);
      sameRedirEl.data = '/redir-same.svg';
      await flush();
      assert.ok(
        sameRedirEl.getAttribute('data')?.startsWith(`blob:${swOrigin}/`),
        'Same-origin 302 SVG MUST still render via blob:'
      );
      const bRedir = sameRedirEl.getAttribute('data');
      sameRedirEl.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [sameRedirEl] }]);
      await flush();
      assert.ok(revokedUrls.includes(bRedir));

      // A3-03: Strict Fail-Closed allowlist rejects BOTH active text/html (even with gateway-only CSP)
      // AND missing Content-Type (blocking MIME sniffing into active HTML/script), cancelling bodies!
      const gwHtmlCspEl = new FakeObjectElement();
      rootBody.appendChild(gwHtmlCspEl);
      gwHtmlCspEl.data = '/html-gw-csp.html';
      await flush();
      assert.equal(
        gwHtmlCspEl.getAttribute('data'),
        null,
        'A3-03: active text/html MUST be rejected Fail-Closed in <object> (never rendered via blob:)'
      );
      assert.ok(cancelledBodies.some((u) => u.endsWith('/html-gw-csp.html')));

      const emptyCtEl = new FakeObjectElement();
      emptyCtEl._attrs.set('type', 'text/html');
      rootBody.appendChild(emptyCtEl);
      emptyCtEl.data = '/empty-ct-no-nosniff';
      await flush();
      assert.equal(
        emptyCtEl.getAttribute('data'),
        null,
        'A3-03: missing Content-Type MUST be rejected Fail-Closed in <object> (no MIME sniffing)'
      );
      assert.ok(cancelledBodies.some((u) => u.endsWith('/empty-ct-no-nosniff')));
    }

    // 2F. Shadow DOM resource lifecycle:
    //     (i) closed ShadowRoot removal revokes inner blob!
    //     (ii) wrapped open ShadowRoot removal revokes inner blob!
    //     (iii) detached-then-wrapped ShadowRoot insertion scans & renders inner <object>!
    //     (iv) synchronous DOM move preserves blob without revoking!
    {
      // (i) Closed ShadowRoot removal:
      const closedHost = new FakeElement('div');
      rootBody.appendChild(closedHost);
      const closedSr = closedHost.attachShadow({ mode: 'closed' });
      assert.equal(closedHost.shadowRoot, null, 'closed ShadowRoot must not expose host.shadowRoot');
      assert.ok(observedRoots.includes(closedSr), 'closed ShadowRoot must be observed');
      const closedObj = new FakeObjectElement();
      closedObj._attrs.set('data', '/shadow.svg');
      closedSr.appendChild(closedObj);
      await flush();
      const liveClosedObj = closedObj._replacedBy || closedObj;
      const closedBlob = liveClosedObj.getAttribute('data');
      assert.ok(closedBlob?.startsWith(`blob:${swOrigin}/`), 'closed ShadowRoot <object> must load blob');
      // Remove host from light DOM (MO sees removedNodes: [closedHost], closedHost.shadowRoot === null)
      liveClosedObj.isConnected = false;
      closedHost.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [closedHost] }]);
      await flush();
      assert.ok(revokedUrls.includes(closedBlob), 'removing closed ShadowRoot host MUST revoke inner <object> blob');
      assert.equal(handle.getActiveBlobCount(), 0);

      // (ii) Wrapped open ShadowRoot removal:
      const wrapper = new FakeElement('section');
      const openHost = new FakeElement('div');
      wrapper.appendChild(openHost);
      rootBody.appendChild(wrapper);
      const openSr = openHost.attachShadow({ mode: 'open' });
      const openObj = new FakeObjectElement();
      openObj._attrs.set('data', '/shadow.svg');
      openSr.appendChild(openObj);
      await flush();
      const liveOpenObj = openObj._replacedBy || openObj;
      const openBlob = liveOpenObj.getAttribute('data');
      assert.ok(openBlob?.startsWith(`blob:${swOrigin}/`));
      // Synchronous move check: remove wrapper & keep liveOpenObj.isConnected = true -> MUST NOT revoke!
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [wrapper] }]);
      await flush();
      assert.equal(revokedUrls.includes(openBlob), false, 'synchronous DOM move MUST preserve active blob');
      // Actual removal of outer wrapper (wrapper.shadowRoot === null):
      liveOpenObj.isConnected = false;
      openHost.isConnected = false;
      wrapper.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [wrapper] }]);
      await flush();
      assert.ok(revokedUrls.includes(openBlob), 'removing outer wrapper around open ShadowRoot host MUST revoke inner blob');
      assert.equal(handle.getActiveBlobCount(), 0);

      // (iii) Detached-then-wrapped ShadowRoot insertion (after microtasks already flushed!):
      const lateWrapper = new FakeElement('div');
      lateWrapper.isConnected = false;
      const lateHost = new FakeElement('div');
      lateHost.isConnected = false;
      const lateSr = lateHost.attachShadow({ mode: 'closed' });
      const lateObj = new FakeObjectElement();
      lateObj.isConnected = false;
      lateObj._attrs.set('data', '/shadow.svg');
      lateSr.appendChild(lateObj);
      lateWrapper.appendChild(lateHost);
      await flush(); // attachShadow microtask already ran while disconnected!
      assert.equal(lateObj.getAttribute('data'), '/shadow.svg', 'detached ShadowRoot must not fetch before connecting');

      // Now attach outer wrapper to document.body:
      lateWrapper.isConnected = true;
      lateHost.isConnected = true;
      lateObj.isConnected = true;
      rootBody.appendChild(lateWrapper);
      moCallback([{ type: 'childList', addedNodes: [lateWrapper], removedNodes: [] }]);
      await flush();
      const liveLateObj = lateObj._replacedBy || lateObj;
      const lateBlob = liveLateObj.getAttribute('data');
      assert.ok(
        lateBlob?.startsWith(`blob:${swOrigin}/`),
        `detached-then-wrapped closed ShadowRoot insertion MUST scan & load <object>, got: ${lateBlob}`
      );
      liveLateObj.isConnected = false;
      lateHost.isConnected = false;
      lateWrapper.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [lateWrapper] }]);
      await flush();
      assert.ok(revokedUrls.includes(lateBlob), 'detaching late-connected wrapped ShadowRoot MUST revoke inner blob');
      assert.equal(handle.getActiveBlobCount(), 0);
    }

    // 2G. URL #fragment preservation on <object> (#icon) and <embed> (#page=2), with bare URL revoked!
    {
      const fragObj = new FakeObjectElement();
      rootBody.appendChild(fragObj);
      fragObj.data = '/sprite.svg#icon';
      await flush();
      const fragVal = fragObj.getAttribute('data');
      assert.ok(
        fragVal && fragVal.startsWith(`blob:${swOrigin}/`) && fragVal.endsWith('#icon'),
        `<object data="/sprite.svg#icon"> MUST preserve #icon fragment on blob: attr, got: ${fragVal}`
      );
      const bareFragUrl = fragVal.slice(0, fragVal.indexOf('#'));
      // Changing fragment #icon -> #icon2 updates blob attr and revokes bare previous URL:
      fragObj.data = '/sprite.svg#icon2';
      await flush();
      const fragVal2 = fragObj.getAttribute('data');
      assert.ok(fragVal2 && fragVal2.endsWith('#icon2'));
      assert.ok(revokedUrls.includes(bareFragUrl), 'revokeObjectURL MUST receive bare blob: URL without #fragment');
      assert.equal(revokedUrls.includes(fragVal), false, 'revokeObjectURL MUST NOT receive #fragment suffix');
      const bareFragUrl2 = fragVal2.slice(0, fragVal2.indexOf('#'));

      const fragEmb = new FakeEmbedElement();
      rootBody.appendChild(fragEmb);
      fragEmb.src = '/doc.pdf#page=2';
      await flush();
      const embVal = fragEmb.getAttribute('src');
      assert.ok(
        embVal && embVal.startsWith(`blob:${swOrigin}/`) && embVal.endsWith('#page=2'),
        `<embed src="/doc.pdf#page=2"> MUST preserve #page=2 fragment on blob: attr, got: ${embVal}`
      );
      const bareEmbUrl = embVal.slice(0, embVal.indexOf('#'));

      // Re-setting same appliedAttrVal with fragment, bare blobUrl, or new fragment on own blob MUST NOT revoke active blob!
      fragObj.data = fragVal2;
      await flush();
      assert.equal(revokedUrls.includes(bareFragUrl2), false, 're-setting identical blob:...#frag must not revoke');
      fragObj.data = bareFragUrl2;
      moCallback([{ type: 'attributes', target: fragObj, attributeName: 'data', addedNodes: [], removedNodes: [] }]);
      await flush();
      assert.equal(revokedUrls.includes(bareFragUrl2), false, 're-setting bare own blob URL + MO attribute record must not revoke');
      fragObj.data = `${bareFragUrl2}#icon3`;
      moCallback([{ type: 'attributes', target: fragObj, attributeName: 'data', addedNodes: [], removedNodes: [] }]);
      await flush();
      assert.equal(revokedUrls.includes(bareFragUrl2), false, 'updating #fragment on own active blob URL must not revoke');

      // 2H. Blink synchronous inline-script mutation of parser <object> BEFORE handleElement runs MUST still latch & clone!
      const syncParserObj = new FakeObjectElement();
      syncParserObj._attrs.set('data', '/parser-404.svg');
      rootBody.appendChild(syncParserObj); // NOTE: scan/MO has NOT visited syncParserObj yet!
      syncParserObj.data = '/good.svg';
      assert.equal(
        syncParserObj.getAttribute('data'),
        '/parser-404.svg',
        'sync inline-script mutation on connected parser <object> must latch blinkFallbackLatched and skip placeholder'
      );
      await flush();
      assert.ok(
        syncParserObj._replacedBy instanceof FakeObjectElement,
        'sync inline-script mutation on parser <object> MUST clone/replace on Blink'
      );
      const syncClone = syncParserObj._replacedBy;
      const syncBlob = syncClone.getAttribute('data');
      assert.ok(syncBlob && syncBlob.startsWith(`blob:${swOrigin}/`));
      syncClone.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [syncClone] }]);
      await flush();
      assert.ok(revokedUrls.includes(syncBlob));

      // 2I. Closed ShadowRoot attached while connected, later detached with no active blob, mutated while detached, then re-attached!
      const reHost = new FakeElement('div');
      rootBody.appendChild(reHost);
      const reSr = reHost.attachShadow({ mode: 'closed' });
      await flush();
      reHost.isConnected = false; // detached while empty (no active blob -> detachEntry does not run)
      const reObj = new FakeObjectElement();
      reObj.isConnected = false;
      reObj._attrs.set('data', '/shadow.svg');
      reSr.appendChild(reObj);
      moCallback([{ type: 'childList', addedNodes: [reObj], removedNodes: [] }]);
      await flush();
      assert.equal(reObj.getAttribute('data'), '/shadow.svg', 'detached closed SR object must wait until host reconnects');
      reHost.isConnected = true;
      reObj.isConnected = true;
      moCallback([{ type: 'childList', addedNodes: [reHost], removedNodes: [] }]);
      await flush();
      const liveReObj = reObj._replacedBy || reObj;
      const reBlob = liveReObj.getAttribute('data');
      assert.ok(reBlob && reBlob.startsWith(`blob:${swOrigin}/`), 're-attaching detached-mutated closed ShadowRoot MUST load inner <object>');
      liveReObj.isConnected = false;
      reHost.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [reHost] }]);
      await flush();
      assert.ok(revokedUrls.includes(reBlob));

      // 2J. Mid-initial-fetch disconnect resolving BEFORE disconnect sweep MUST preserve pendingUrl for KeepAlive re-attach!
      const raceObj = new FakeObjectElement();
      rootBody.appendChild(raceObj);
      raceObj.data = '/deferred-ka.svg';
      const racePlaceholder = raceObj.getAttribute('data');
      assert.ok(racePlaceholder && racePlaceholder.startsWith(`blob:${swOrigin}/`));
      // Disconnect synchronously and resolve fetch BEFORE any disconnect sweep runs!
      raceObj.isConnected = false;
      releaseDeferredKa?.();
      releaseDeferredKa = null;
      await flush();
      assert.equal(handle.getActiveBlobCount(), 2, 'disconnected mid-fetch object must not leak a live blob');
      // Now re-attach via KeepAlive -> MUST resume fetching /deferred-ka.svg instead of sticking on placeholder!
      raceObj.isConnected = true;
      const nextFetchPromise = new Promise((resolve) => {
        const poll = () => {
          if (releaseDeferredKa) resolve();
          else setImmediate(poll);
        };
        poll();
      });
      moCallback([{ type: 'childList', addedNodes: [raceObj], removedNodes: [] }]);
      await nextFetchPromise;
      releaseDeferredKa?.();
      releaseDeferredKa = null;
      await flush();
      const resumedBlob = raceObj.getAttribute('data');
      assert.ok(
        resumedBlob && resumedBlob.startsWith(`blob:${swOrigin}/`) && resumedBlob !== racePlaceholder,
        `KeepAlive re-attach after mid-initial-fetch disconnect MUST resume fetch, got: ${resumedBlob}`
      );

      // 2K. Round 3 P3 Polish checks:
      //     (i) Report-only SPV (`disposition: 'report'`) MUST NOT trigger objectBlobBlockedByCsp.
      //     (ii) Re-assigning element's own active blob URL while a newer fetch is in flight MUST abort
      //          the newer fetch so it cannot overwrite or revoke the reverted blob.
      //     (iii) `setAttributeNS`-style MO attribute mutation MUST NOT be shadowed by stale `pendingUrl`.
      //     (iv) Same-turn external -> empty -> same-origin write MUST latch `blinkFallbackLatched` & clone on Blink.
      {
        // (i) Report-only SPV ignored:
        for (const fn of docListeners.securitypolicyviolation || []) {
          fn({
            disposition: 'report',
            effectiveDirective: 'object-src',
            originalPolicy: "object-src 'none'",
            blockedURI: 'blob',
          });
        }
        const postReportObj = new FakeObjectElement();
        rootBody.appendChild(postReportObj);
        postReportObj.data = '/good.svg';
        await flush();
        const postReportBlob = postReportObj.getAttribute('data');
        assert.ok(
          postReportBlob && postReportBlob.startsWith(`blob:${swOrigin}/`),
          'Report-only SPV must NOT disable object_embed_patch'
        );

        // (ii) Re-assigning own active blob while newer fetch is in flight aborts superseded fetch:
        postReportObj.data = '/deferred-ka.svg';
        await new Promise((r) => setImmediate(r));
        assert.ok(releaseDeferredKa, 'deferred fetch should be in flight');
        postReportObj.data = postReportBlob; // revert to own active blob!
        const releaseSuperseded = releaseDeferredKa;
        releaseDeferredKa = null;
        releaseSuperseded();
        await flush();
        assert.equal(
          postReportObj.getAttribute('data'),
          postReportBlob,
          'superseded in-flight fetch MUST NOT overwrite reverted own blob'
        );
        assert.equal(
          revokedUrls.includes(postReportBlob),
          false,
          'superseded in-flight fetch MUST NOT revoke reverted own blob'
        );
        postReportObj.isConnected = false;
        moCallback([{ type: 'childList', addedNodes: [], removedNodes: [postReportObj] }]);
        await flush();
        assert.ok(revokedUrls.includes(postReportBlob));

        // (iii) Stale pendingUrl MUST NOT shadow setAttributeNS/removeAttributeNS — tested across
        //       BOTH connected MO `attributes` AND detached-then-attached same-turn microtask + `childList`!
        const nsObj = new FakeObjectElement();
        nsObj.isConnected = false;
        nsObj.data = '/sprite.svg'; // sets pendingUrl = .../sprite.svg + queues microtask while detached
        // Simulate setAttributeNS(null, 'data', '/good.svg') while STILL detached (before appendChild!):
        nsObj._attrs.set('data', '/good.svg');
        nsObj.isConnected = true;
        rootBody.appendChild(nsObj);
        const spriteCallsBeforeNs = fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length;
        const goodCallsBeforeNs = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
        // Let the queued microtask from `nsObj.data = '/sprite.svg'` run AND fire `childList` (no `attributes` record!):
        moCallback([{ type: 'childList', addedNodes: [nsObj], removedNodes: [] }]);
        await flush();
        assert.equal(
          fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length,
          spriteCallsBeforeNs,
          'Stale pendingUrl microtask / childList MUST NOT fetch /sprite.svg after detached setAttributeNS'
        );
        assert.equal(
          fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
          goodCallsBeforeNs + 1,
          'Detached setAttributeNS -> appendChild MUST fetch /good.svg instead of stale pendingUrl'
        );
        const liveNsObj = nsObj._replacedBy || nsObj;
        const nsBlob = liveNsObj.getAttribute('data');
        assert.ok(nsBlob && nsBlob.startsWith(`blob:${swOrigin}/`));
        liveNsObj.isConnected = false;
        moCallback([{ type: 'childList', addedNodes: [], removedNodes: [liveNsObj] }]);
        await flush();
        assert.ok(revokedUrls.includes(nsBlob));

        // Also verify post-microtask detached setAttributeNS -> childList AND detached removeAttributeNS:
        const nsLateObj = new FakeObjectElement();
        nsLateObj.isConnected = false;
        nsLateObj.data = '/sprite.svg';
        await flush(); // microtask already flushed while disconnected
        nsLateObj._attrs.delete('data'); // simulates removeAttributeNS(null, 'data') while detached
        nsLateObj.isConnected = true;
        rootBody.appendChild(nsLateObj);
        const spriteCallsBeforeRm = fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length;
        moCallback([{ type: 'childList', addedNodes: [nsLateObj], removedNodes: [] }]);
        await flush();
        assert.equal(
          fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length,
          spriteCallsBeforeRm,
          'Detached removeAttributeNS -> appendChild MUST NOT fetch stale pendingUrl'
        );

        // (iv) Same-turn external -> empty -> same-origin write latches blinkFallbackLatched & clones on Blink:
        const extTurnObj = new FakeObjectElement();
        rootBody.appendChild(extTurnObj);
        extTurnObj.data = 'https://external.example/blocked.svg';
        extTurnObj.data = '';
        extTurnObj.data = '/good.svg';
        await flush();
        assert.ok(
          extTurnObj._replacedBy instanceof FakeObjectElement,
          'Same-turn external -> empty -> same-origin write MUST latch blinkFallbackLatched and clone on Blink'
        );
        const extClone = extTurnObj._replacedBy;
        const extBlob = extClone.getAttribute('data');
        assert.ok(extBlob && extBlob.startsWith(`blob:${swOrigin}/`));
        extClone.isConnected = false;
        moCallback([{ type: 'childList', addedNodes: [], removedNodes: [extClone] }]);
        await flush();
        assert.ok(revokedUrls.includes(extBlob));

        // (v) P3: removeAttributeNS(null, 'data') / removeAttributeNS(null, 'src') during an in-flight
        //     initial fetch (appliedAttrVal === null) MUST abort and clear the entry — both via the
        //     hooked prototype (including <embed src> where no DOM attr exists!) and via unhooked MO fallback!
        for (const isParserNode of [false, true]) {
          const rmNsObj = new FakeObjectElement();
          rootBody.appendChild(rmNsObj);
          const activeBeforeRmNs = handle.getActiveBlobCount();
          const blobsBeforeRmNs = createdBlobs.length;
          if (isParserNode) {
            rmNsObj._attrs.set('data', '/deferred-ka.svg');
            handle.scan(rootBody);
          } else {
            rmNsObj.data = '/deferred-ka.svg';
          }
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, `deferred fetch should be in flight (parser=${isParserNode})`);
          // Simulate unhooked Element.prototype.removeAttributeNS(null, 'data') -> MO attributes fallback:
          FakeElement.prototype.removeAttributeNS.call(rmNsObj, null, 'data');
          moCallback([
            { type: 'attributes', target: rmNsObj, attributeName: 'data', addedNodes: [], removedNodes: [] },
          ]);
          const releaseRmNs = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseRmNs();
          await flush();
          assert.equal(
            rmNsObj.getAttribute('data'),
            null,
            `removeAttributeNS during in-flight initial fetch MUST leave data=null (parser=${isParserNode})`
          );
          assert.equal(
            rmNsObj._replacedBy,
            undefined,
            `removeAttributeNS during in-flight initial fetch MUST NOT clone/replace (parser=${isParserNode})`
          );
          assert.equal(
            handle.getActiveBlobCount(),
            activeBeforeRmNs,
            `removeAttributeNS during in-flight initial fetch MUST NOT leak active blobs (parser=${isParserNode})`
          );
          const newNonPlaceholder = createdBlobs.slice(blobsBeforeRmNs).filter((b) => b.size !== 41);
          assert.equal(
            newNonPlaceholder.length,
            0,
            `removeAttributeNS during in-flight initial fetch MUST NOT allocate a response Blob (parser=${isParserNode})`
          );
        }

        // (vi) Hooked <embed>.removeAttributeNS(null, 'src') during in-flight initial fetch (no DOM src attr -> zero MO events!)
        {
          const rmNsEmb = new FakeEmbedElement();
          rootBody.appendChild(rmNsEmb);
          const activeBeforeEmb = handle.getActiveBlobCount();
          rmNsEmb.src = '/deferred-ka.svg';
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, '<embed> deferred fetch should be in flight');
          assert.equal(rmNsEmb.getAttribute('src'), null, '<embed> has no placeholder DOM src attr');
          rmNsEmb.removeAttributeNS(null, 'src'); // zero MO event fired on missing attr!
          const releaseEmb = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseEmb();
          await flush();
          assert.equal(
            rmNsEmb.getAttribute('src'),
            null,
            '<embed>.removeAttributeNS(null, "src") during in-flight fetch MUST abort and keep src=null'
          );
          assert.equal(handle.getActiveBlobCount(), activeBeforeEmb);
        }

        // (vii) Unhooked Element.prototype.setAttributeNS(null, 'data', '/good.svg') on an already-loaded
        //       <object> MUST recover via applyResolvedBlob (never stay stuck on raw '/good.svg')!
        {
          const reSetObj = new FakeObjectElement();
          rootBody.appendChild(reSetObj);
          reSetObj.data = '/good.svg';
          await flush();
          const initialBlob = reSetObj.getAttribute('data');
          assert.ok(initialBlob && initialBlob.startsWith(`blob:${swOrigin}/`));
          FakeElement.prototype.setAttributeNS.call(reSetObj, null, 'data', '/good.svg');
          moCallback([
            { type: 'attributes', target: reSetObj, attributeName: 'data', addedNodes: [], removedNodes: [] },
          ]);
          await flush();
          assert.ok(
            reSetObj._replacedBy instanceof FakeObjectElement,
            'unhooked setAttributeNS same-URL overwrite on Blink MUST re-apply blob via clone/replace'
          );
          const recoveredObj = reSetObj._replacedBy;
          assert.equal(recoveredObj.getAttribute('data'), initialBlob);
          // Hooked setAttributeNS(null, 'DATA', ...) and non-null namespace MUST pass through untouched:
          recoveredObj.setAttributeNS(null, 'DATA', '/ignored-uppercase.svg');
          assert.equal(recoveredObj._attrs.get('DATA'), '/ignored-uppercase.svg');
          recoveredObj.setAttributeNS('http://example.com/ns', 'data', '/ignored-ns.svg');
          assert.equal(recoveredObj._nsAttrs.get('http://example.com/ns|data'), '/ignored-ns.svg');
          assert.equal(recoveredObj.getAttribute('data'), initialBlob);
          recoveredObj.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [recoveredObj] }]);
          await flush();
          assert.ok(revokedUrls.includes(initialBlob));
        }

        // (viii) Detached unhooked removeAttributeNS + same-turn re-attach during in-flight fetch
        //        MUST detect rawVal drift in childList handleElement instead of early-returning on existing.abort!
        {
          const driftObj = new FakeObjectElement();
          rootBody.appendChild(driftObj);
          const activeBeforeDrift = handle.getActiveBlobCount();
          driftObj.data = '/deferred-ka.svg';
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, 'drift deferred fetch should be in flight');
          driftObj.isConnected = false;
          FakeElement.prototype.removeAttributeNS.call(driftObj, null, 'data');
          driftObj.isConnected = true;
          moCallback([{ type: 'childList', addedNodes: [driftObj], removedNodes: [driftObj] }]);
          const releaseDrift = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseDrift();
          await flush();
          assert.equal(
            driftObj.getAttribute('data'),
            null,
            'detached removeAttributeNS + same-turn re-attach MUST abort in-flight fetch'
          );
          assert.equal(handle.getActiveBlobCount(), activeBeforeDrift);
        }

        // (ix) Non-null-namespace `data`/`src` attributes MUST NOT materialize null-ns `blob:` attributes
        //      on `scan()`/`childList`, nor abort an in-flight `<embed>` fetch via MO `attributes`.
        {
          const nsOnlyObj = new FakeObjectElement();
          nsOnlyObj.setAttributeNS('http://example.com/ns', 'data', '/good.svg');
          assert.equal(nsOnlyObj.getAttribute('data'), '/good.svg', 'DOM getAttribute returns namespaced attr');
          assert.equal(nsOnlyObj.getAttributeNS(null, 'data'), null, 'DOM getAttributeNS(null) returns null');
          const nsOnlyEmb = new FakeEmbedElement();
          nsOnlyEmb.setAttributeNS('http://example.com/ns', 'src', '/good.svg');
          const goodCallsBeforeNsOnly = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
          rootBody.appendChild(nsOnlyObj);
          rootBody.appendChild(nsOnlyEmb);
          moCallback([{ type: 'childList', addedNodes: [nsOnlyObj, nsOnlyEmb], removedNodes: [] }]);
          handle.scan(rootBody);
          await flush();
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
            goodCallsBeforeNsOnly,
            'non-null-namespace data/src MUST NOT trigger fetch on childList/scan'
          );
          assert.equal(
            nsOnlyObj.getAttributeNS(null, 'data'),
            null,
            'non-null-namespace data MUST NOT materialize real null-ns blob: attribute'
          );
          assert.equal(
            nsOnlyEmb.getAttributeNS(null, 'src'),
            null,
            'non-null-namespace src MUST NOT materialize real null-ns blob: attribute'
          );

          // Non-null-namespace MO `attributes` record during an in-flight `<embed>` fetch must NOT abort it:
          const nsAttrEmb = new FakeEmbedElement();
          rootBody.appendChild(nsAttrEmb);
          nsAttrEmb.src = '/deferred-ka.svg';
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, '<embed> fetch should be in flight');
          nsAttrEmb.setAttributeNS('http://example.com/ns', 'src', '/ignored-ns.svg');
          moCallback([
            {
              type: 'attributes',
              target: nsAttrEmb,
              attributeName: 'src',
              attributeNamespace: 'http://example.com/ns',
              addedNodes: [],
              removedNodes: [],
            },
          ]);
          const releaseNsEmb = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseNsEmb();
          await flush();
          const nsAttrEmbBlob = nsAttrEmb.getAttributeNS(null, 'src');
          assert.ok(
            nsAttrEmbBlob && nsAttrEmbBlob.startsWith(`blob:${swOrigin}/`),
            'non-null-namespace MO attributes mutation MUST NOT abort in-flight <embed> fetch'
          );
          nsAttrEmb.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [nsAttrEmb] }]);
          await flush();
          assert.ok(revokedUrls.includes(nsAttrEmbBlob));

          // Minimal test double without `getAttributeNS` still falls back to `getAttribute`:
          const minObj = new FakeObjectElement();
          minObj.getAttributeNS = undefined;
          minObj._attrs.set('data', '/good.svg');
          rootBody.appendChild(minObj);
          handle.scan(rootBody);
          await flush();
          const liveMinObj = minObj._replacedBy || minObj;
          const minBlob = liveMinObj.getAttribute('data');
          assert.ok(minBlob && minBlob.startsWith(`blob:${swOrigin}/`), 'fallback without getAttributeNS must work');
          liveMinObj.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [liveMinObj] }]);
          await flush();
          assert.ok(revokedUrls.includes(minBlob));
        }

        // (x) Same-turn unhooked `setAttributeNS(null, 'data', '/raw.svg')` on an ALREADY-LOADED Blink
        //     `<object>` followed by hooked write (`data = ...`, `data = ''` -> `data = ...`, or
        //     `removeAttribute('data')` -> `data = ...`) MUST latch `blinkFallbackLatched` & clone/replace!
        for (const kind of ['same-url-write', 'empty-then-write', 'remove-then-write']) {
          const loadedObj = new FakeObjectElement();
          rootBody.appendChild(loadedObj);
          loadedObj.data = '/good.svg';
          await flush();
          const firstBlob = loadedObj.getAttributeNS(null, 'data');
          assert.ok(firstBlob && firstBlob.startsWith(`blob:${swOrigin}/`), `${kind}: initial load`);
          assert.equal(loadedObj._replacedBy, undefined, `${kind}: initial JS load updates in-place`);
          // Same-turn unhooked raw HTTP write latches Blink's C++ fallback state:
          FakeElement.prototype.setAttributeNS.call(loadedObj, null, 'data', '/raw-latched.svg');
          if (kind === 'same-url-write') {
            loadedObj.data = '/good.svg';
          } else if (kind === 'empty-then-write') {
            loadedObj.data = '';
            loadedObj.data = '/good.svg';
          } else {
            loadedObj.removeAttribute('data');
            loadedObj.data = '/good.svg';
          }
          await flush();
          assert.ok(
            loadedObj._replacedBy instanceof FakeObjectElement,
            `${kind}: same-turn unhooked setAttributeNS + hooked mutation on loaded <object> MUST latch & clone on Blink`
          );
          const clonedObj = loadedObj._replacedBy;
          const clonedBlob = clonedObj.getAttributeNS(null, 'data');
          assert.ok(clonedBlob && clonedBlob.startsWith(`blob:${swOrigin}/`), `${kind}: clone gets blob:`);
          clonedObj.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [clonedObj] }]);
          await flush();
          assert.ok(revokedUrls.includes(clonedBlob));
        }

        // (xi) Same-turn `<embed>` detach + unhooked `setAttributeNS(null, 'src', '/good.svg')` +
        //      re-attach during an initial in-flight fetch MUST detect drift via `inFlightRawAttr`!
        {
          const embDrift = new FakeEmbedElement();
          rootBody.appendChild(embDrift);
          const goodCallsBeforeEmbDrift = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
          embDrift.src = '/deferred-ka.svg';
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, '<embed> initial deferred fetch should be in flight');
          assert.equal(embDrift.getAttributeNS(null, 'src'), null, '<embed> has no placeholder src attr');
          // Detach + unhooked setAttributeNS + re-attach in same turn (only childList MO record fires!):
          embDrift.isConnected = false;
          FakeElement.prototype.setAttributeNS.call(embDrift, null, 'src', '/good.svg');
          embDrift.isConnected = true;
          moCallback([{ type: 'childList', addedNodes: [embDrift], removedNodes: [embDrift] }]);
          const releaseStaleEmb = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseStaleEmb();
          await flush();
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
            goodCallsBeforeEmbDrift + 1,
            'same-turn <embed> detach + unhooked setAttributeNS + re-attach MUST fetch /good.svg'
          );
          const embDriftBlob = embDrift.getAttributeNS(null, 'src');
          assert.ok(
            embDriftBlob && embDriftBlob.startsWith(`blob:${swOrigin}/`),
            'drifted <embed> MUST load /good.svg blob'
          );
          embDrift.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [embDrift] }]);
          await flush();
          assert.ok(revokedUrls.includes(embDriftBlob));
        }

        // (xii) Live queued MO `attributes` records MUST NOT clobber or abort subsequent same-turn
        //       hooked writes (different URL after unhooked setAttributeNS, `<embed>` empty -> URL),
        //       while preserving OTHER elements' queued MO records AND honoring post-write unhooked writes!
        {
          const loadedDiffObj = new FakeObjectElement();
          const bystanderObj = new FakeObjectElement();
          rootBody.appendChild(loadedDiffObj);
          rootBody.appendChild(bystanderObj);
          loadedDiffObj.data = '/good.svg';
          await flush();
          const spriteCallsBefore = fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length;
          const rawCallsBefore = fetchCalls.filter((c) => c.url.endsWith('/raw-stale.svg')).length;
          const shadowCallsBefore = fetchCalls.filter((c) => c.url.endsWith('/shadow.svg')).length;
          // Queue a bystander MO record AND an unhooked raw write on loadedDiffObj in the same turn:
          FakeElement.prototype.setAttributeNS.call(bystanderObj, null, 'data', '/shadow.svg');
          FakeElement.prototype.setAttributeNS.call(loadedDiffObj, null, 'data', '/raw-stale.svg');
          loadedDiffObj.data = '/sprite.svg';
          await flush();
          assert.ok(
            loadedDiffObj._replacedBy instanceof FakeObjectElement,
            'same-turn unhooked setAttributeNS + hooked different-URL write MUST latch & clone'
          );
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length,
            spriteCallsBefore + 1,
            'hooked /sprite.svg MUST NOT be aborted by queued MO record from earlier setAttributeNS'
          );
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/raw-stale.svg')).length,
            rawCallsBefore,
            'stale /raw-stale.svg MUST NOT be fetched after hooked /sprite.svg superseded it'
          );
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/shadow.svg')).length,
            shadowCallsBefore + 1,
            'bystander element queued MO record MUST still be delivered after takeRecords()'
          );
          const diffClone = loadedDiffObj._replacedBy;
          const diffBlob = diffClone.getAttributeNS(null, 'data');
          assert.ok(diffBlob && diffBlob.startsWith(`blob:${swOrigin}/`));
          const liveBystander = bystanderObj._replacedBy || bystanderObj;
          const bystanderBlob = liveBystander.getAttributeNS(null, 'data');
          assert.ok(bystanderBlob && bystanderBlob.startsWith(`blob:${swOrigin}/`));
          diffClone.isConnected = false;
          liveBystander.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [diffClone, liveBystander] }]);
          await flush();
          assert.ok(revokedUrls.includes(diffBlob));
          assert.ok(revokedUrls.includes(bystanderBlob));

          // Post-write unhooked setAttributeNS AFTER hooked write MUST still win!
          const afterWriteObj = new FakeObjectElement();
          rootBody.appendChild(afterWriteObj);
          const shadowBeforeAfter = fetchCalls.filter((c) => c.url.endsWith('/shadow.svg')).length;
          afterWriteObj.data = '/good.svg';
          FakeElement.prototype.setAttributeNS.call(afterWriteObj, null, 'data', '/shadow.svg');
          await flush();
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/shadow.svg')).length,
            shadowBeforeAfter + 1,
            'unhooked setAttributeNS AFTER hooked write MUST still be observed and fetched'
          );
          const liveAfter = afterWriteObj._replacedBy || afterWriteObj;
          const afterBlob = liveAfter.getAttributeNS(null, 'data');
          assert.ok(afterBlob && afterBlob.startsWith(`blob:${swOrigin}/`));
          liveAfter.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [liveAfter] }]);
          await flush();
          assert.ok(revokedUrls.includes(afterBlob));

          // Same-turn `<embed>` empty -> same-origin MUST NOT be aborted by queued MO record!
          const embEmptyToGood = new FakeEmbedElement();
          rootBody.appendChild(embEmptyToGood);
          embEmptyToGood.src = '';
          embEmptyToGood.src = '/good.svg';
          await flush();
          const embEmptyBlob = embEmptyToGood.getAttributeNS(null, 'src');
          assert.ok(
            embEmptyBlob && embEmptyBlob.startsWith(`blob:${swOrigin}/`),
            'same-turn <embed> empty -> /good.svg MUST NOT be aborted by queued MO record'
          );
          embEmptyToGood.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [embEmptyToGood] }]);
          await flush();
          assert.ok(revokedUrls.includes(embEmptyBlob));
        }

        // (xiii) Pre-existing non-null-namespace `data`/`src` attributes MUST NEVER be corrupted by
        //        `applyNativeAttr`/`removeNativeAttr` or misrouted by hooked `setAttribute`/`removeAttribute`!
        {
          const nsFirstObj = new FakeObjectElement();
          nsFirstObj.setAttributeNS('http://example.com/ns', 'data', 'keep-me');
          const goodBeforeNsFirst = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
          // Per DOM Standard, setAttribute('data', ...) updates the first matching (namespaced) attr, NOT null-ns:
          nsFirstObj.setAttribute('data', '/good.svg');
          rootBody.appendChild(nsFirstObj);
          await flush();
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
            goodBeforeNsFirst,
            'setAttribute("data", ...) targeting pre-existing namespaced attr MUST NOT fetch'
          );
          assert.equal(nsFirstObj.getAttributeNS('http://example.com/ns', 'data'), '/good.svg');
          assert.equal(nsFirstObj.getAttributeNS(null, 'data'), null);

          // IDL `obj.data = '/good.svg'` targets null-ns: MUST set null-ns blob and preserve namespaced attr!
          nsFirstObj.data = '/good.svg';
          await flush();
          const nsFirstBlob = nsFirstObj.getAttributeNS(null, 'data');
          assert.ok(
            nsFirstBlob && nsFirstBlob.startsWith(`blob:${swOrigin}/`),
            'applyNativeAttr MUST set null-ns data via setAttributeNS(null, ...) instead of corrupting namespaced attr'
          );
          assert.equal(
            nsFirstObj.getAttributeNS('http://example.com/ns', 'data'),
            '/good.svg',
            'pre-existing namespaced data attr MUST remain intact'
          );

          // Per DOM Standard, removeAttribute('data') removes ONLY the first matching (namespaced) attr!
          nsFirstObj.removeAttribute('data');
          await flush();
          assert.equal(nsFirstObj.getAttributeNS('http://example.com/ns', 'data'), null);
          assert.equal(
            nsFirstObj.getAttributeNS(null, 'data'),
            nsFirstBlob,
            'removeAttribute("data") targeting namespaced attr MUST NOT clear active null-ns blob'
          );
          assert.equal(revokedUrls.includes(nsFirstBlob), false);

          // Re-add namespaced attr first (ahead of null-ns) and disconnect: removeNativeAttr MUST remove ONLY null-ns!
          nsFirstObj.setAttributeNS('http://example.com/ns', 'data', 'keep-on-detach');
          nsFirstObj.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [nsFirstObj] }]);
          await flush();
          assert.ok(revokedUrls.includes(nsFirstBlob), 'disconnect MUST revoke null-ns blob');
          assert.equal(nsFirstObj.getAttributeNS(null, 'data'), null, 'disconnect MUST remove null-ns data');
          assert.equal(
            nsFirstObj.getAttributeNS('http://example.com/ns', 'data'),
            'keep-on-detach',
            'removeNativeAttr MUST NOT delete non-null-namespace data attr'
          );
        }

        // (xiv) Parser `<object data>`/`<embed src>` overwritten by inline script with 404 URL MUST NOT
        //       resurrect the stale parser URL when `DOMContentLoaded` calls `scan()`, and `scan()` during
        //       in-flight fetch after unhooked external write + same-turn hooked write MUST NOT falsely abort!
        {
          const syncFailObj = new FakeObjectElement();
          syncFailObj._attrs.set('data', '/good.svg');
          const syncFailEmb = new FakeEmbedElement();
          syncFailEmb._attrs.set('src', '/good.svg');
          rootBody.appendChild(syncFailObj);
          rootBody.appendChild(syncFailEmb);
          const goodBeforeSyncFail = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
          syncFailObj.data = '/parser-404.svg';
          syncFailEmb.src = '/parser-404.svg';
          await flush();
          handle.scan(rootBody);
          await flush();
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
            goodBeforeSyncFail,
            'scan() after failed inline-script override MUST NOT resurrect stale parser /good.svg'
          );
          syncFailObj.isConnected = false;
          syncFailEmb.isConnected = false;

          // Loaded `<object>` + unhooked external URL + same-turn hooked `/deferred-ka.svg` + mid-flight scan():
          const extInFlightObj = new FakeObjectElement();
          rootBody.appendChild(extInFlightObj);
          extInFlightObj.data = '/good.svg';
          await flush();
          FakeElement.prototype.setAttributeNS.call(extInFlightObj, null, 'data', 'https://external.example/x.svg');
          extInFlightObj.data = '/deferred-ka.svg';
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, '/deferred-ka.svg should be in flight');
          handle.scan(rootBody);
          const releaseExtInFlight = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseExtInFlight();
          await flush();
          assert.ok(
            extInFlightObj._replacedBy instanceof FakeObjectElement,
            'mid-flight scan() MUST NOT falsely abort hooked fetch via stale appliedAttrVal'
          );
          const extInFlightClone = extInFlightObj._replacedBy;
          const extInFlightBlob = extInFlightClone.getAttributeNS(null, 'data');
          assert.ok(extInFlightBlob && extInFlightBlob.startsWith(`blob:${swOrigin}/`));
          extInFlightClone.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [extInFlightClone] }]);
          await flush();
          assert.ok(revokedUrls.includes(extInFlightBlob));
        }

        // (xv) P2: Detached hooked write MUST increment `entry.gen` & abort any in-flight connected fetch
        //      so a superseded fetch can NEVER race-commit on same-turn re-attach OR error-clear a newer
        //      detached write, and detached unhooked writes followed by hooked writes MUST re-install placeholder!
        {
          // (xv-A) Same-turn detach -> hooked update -> re-attach race (both <object> and <embed>):
          for (const tag of ['object', 'embed']) {
            const raceEl = tag === 'object' ? new FakeObjectElement() : new FakeEmbedElement();
            const attrName = tag === 'object' ? 'data' : 'src';
            rootBody.appendChild(raceEl);
            const activeBefore = handle.getActiveBlobCount();
            const blobsBefore = createdBlobs.length;
            const goodBefore = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
            if (tag === 'object') raceEl.data = '/slow-race.svg';
            else raceEl.src = '/slow-race.svg';
            await new Promise((r) => setImmediate(r));
            assert.ok(pendingSlowRace, `${tag}: /slow-race.svg fetch should be in flight`);
            const staleCtrl = pendingSlowRace;
            pendingSlowRace = null;
            assert.equal(staleCtrl.signal?.aborted, false, `${tag}: in-flight signal starts unaborted`);

            // Same turn: detach -> hooked write -> re-attach, and resolve superseded fetch!
            raceEl.isConnected = false;
            if (tag === 'object') raceEl.data = '/good.svg';
            else raceEl.src = '/good.svg';
            assert.equal(
              staleCtrl.signal?.aborted,
              true,
              `${tag}: detached hooked write MUST synchronously abort superseded in-flight fetch`
            );
            raceEl.isConnected = true;
            staleCtrl.resolve();
            moCallback([{ type: 'childList', addedNodes: [raceEl], removedNodes: [raceEl] }]);
            await flush();

            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
              goodBefore + 1,
              `${tag}: newer detached write /good.svg MUST be fetched after same-turn re-attach`
            );
            const newNonPlaceholder = createdBlobs.slice(blobsBefore).filter((b) => b.size !== 41);
            assert.deepEqual(
              newNonPlaceholder.map((b) => b.size),
              [14],
              `${tag}: ONLY /good.svg (14 bytes) may commit — superseded /slow-race.svg (26 bytes) MUST NOT commit`
            );
            const finalBlob = raceEl.getAttributeNS(null, attrName);
            assert.equal(finalBlob, newNonPlaceholder[0].url, `${tag}: DOM attr must hold /good.svg blob`);
            assert.equal(handle.getActiveBlobCount(), activeBefore + 1);
            raceEl.isConnected = false;
            moCallback([{ type: 'childList', addedNodes: [], removedNodes: [raceEl] }]);
            await flush();
            assert.ok(revokedUrls.includes(finalBlob));
            assert.equal(handle.getActiveBlobCount(), activeBefore);
          }

          // (xv-B) Detach -> hooked update -> superseded fetch rejects while detached -> later re-attach:
          {
            const rejObj = new FakeObjectElement();
            rootBody.appendChild(rejObj);
            const activeBefore = handle.getActiveBlobCount();
            const goodBefore = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
            rejObj.data = '/slow-race.svg';
            await new Promise((r) => setImmediate(r));
            assert.ok(pendingSlowRace, '/slow-race.svg fetch should be in flight for reject race');
            const staleCtrl = pendingSlowRace;
            pendingSlowRace = null;
            const phBefore = rejObj.getAttributeNS(null, 'data');
            assert.ok(phBefore && phBefore.startsWith(`blob:${swOrigin}/`), 'placeholder should be installed');

            rejObj.isConnected = false;
            rejObj.data = '/good.svg';
            assert.equal(staleCtrl.signal?.aborted, true, 'superseded fetch must be aborted on detached write');
            staleCtrl.reject(new TypeError('superseded network error'));
            await flush();

            assert.equal(
              rejObj.getAttributeNS(null, 'data'),
              phBefore,
              'rejected superseded fetch MUST NOT clear placeholder or poison pendingRawAttr'
            );
            rejObj.isConnected = true;
            moCallback([{ type: 'childList', addedNodes: [rejObj], removedNodes: [] }]);
            await flush();

            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
              goodBefore + 1,
              're-attached element MUST still fetch pending /good.svg after superseded fetch rejected'
            );
            const rejFinalBlob = rejObj.getAttributeNS(null, 'data');
            assert.ok(
              rejFinalBlob && rejFinalBlob.startsWith(`blob:${swOrigin}/`) && rejFinalBlob !== phBefore,
              're-attached element MUST commit /good.svg blob'
            );
            assert.equal(rejObj._replacedBy, undefined, 'JS-created <object> stays in-place without clone');
            rejObj.isConnected = false;
            moCallback([{ type: 'childList', addedNodes: [], removedNodes: [rejObj] }]);
            await flush();
            assert.ok(revokedUrls.includes(rejFinalBlob));
            assert.equal(handle.getActiveBlobCount(), activeBefore);
          }

          // (xv-C) Detached unhooked setAttributeNS / removeAttributeNS followed by detached hooked write
          //        MUST re-install placeholder synchronously so attaching never leaks raw HTTP URL!
          {
            const detObj = new FakeObjectElement();
            detObj.isConnected = false;
            const spriteBefore = fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length;
            const leakBefore = fetchCalls.filter((c) => c.url.endsWith('/unhooked-leak.svg')).length;

            detObj.data = '/good.svg';
            const phUrl = detObj.getAttributeNS(null, 'data');
            assert.ok(phUrl && phUrl.startsWith(`blob:${swOrigin}/`), 'initial detached write installs placeholder');

            // Unhooked raw HTTP overwrite while detached (MO does not see detached node!):
            FakeElement.prototype.setAttributeNS.call(detObj, null, 'data', '/unhooked-leak.svg');
            assert.equal(detObj.getAttributeNS(null, 'data'), '/unhooked-leak.svg');
            // Subsequent hooked write while detached MUST re-install placeholder synchronously:
            detObj.data = '/sprite.svg';
            assert.equal(
              detObj.getAttributeNS(null, 'data'),
              phUrl,
              'detached hooked write after unhooked setAttributeNS MUST re-install placeholder blob'
            );

            // Same after detached unhooked removeAttributeNS:
            FakeElement.prototype.removeAttributeNS.call(detObj, null, 'data');
            assert.equal(detObj.getAttributeNS(null, 'data'), null);
            detObj.data = '/sprite.svg';
            assert.equal(
              detObj.getAttributeNS(null, 'data'),
              phUrl,
              'detached hooked write after unhooked removeAttributeNS MUST re-install placeholder blob'
            );

            // Attach to DOM -> fetches /sprite.svg in-place without leaking /unhooked-leak.svg!
            detObj.isConnected = true;
            rootBody.appendChild(detObj);
            moCallback([{ type: 'childList', addedNodes: [detObj], removedNodes: [] }]);
            await flush();
            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/unhooked-leak.svg')).length,
              leakBefore,
              'unhooked detached raw URL MUST NOT be fetched after hooked override'
            );
            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length,
              spriteBefore + 1,
              'hooked /sprite.svg MUST be fetched on attach'
            );
            assert.equal(detObj._replacedBy, undefined, 'placeholder kept Blink fallback unlatched (in-place update)');
            const detFinalBlob = detObj.getAttributeNS(null, 'data');
            assert.ok(detFinalBlob && detFinalBlob.startsWith(`blob:${swOrigin}/`) && detFinalBlob !== phUrl);
            detObj.isConnected = false;
            moCallback([{ type: 'childList', addedNodes: [], removedNodes: [detObj] }]);
            await flush();
            assert.ok(revokedUrls.includes(detFinalBlob));
          }

          // (xv-D) Already-loaded <object> (entry.blobUrl !== null) -> same-turn detach -> unhooked
          //        setAttributeNS(null, 'data', '/unhooked-leak.svg') -> hooked data = '/sprite.svg' ->
          //        same-turn re-attach MUST replace raw URL with placeholder BEFORE re-attach (no Blink
          //        fallback latch, no raw URL exposure) and revoke old blob when /sprite.svg commits!
          {
            const loadedRaceObj = new FakeObjectElement();
            const activeBefore = handle.getActiveBlobCount();
            const leakBefore = fetchCalls.filter((c) => c.url.endsWith('/unhooked-leak.svg')).length;
            const spriteBefore = fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length;
            rootBody.appendChild(loadedRaceObj);
            loadedRaceObj.data = '/good.svg';
            await flush();
            const firstBlob = loadedRaceObj.getAttributeNS(null, 'data');
            assert.ok(firstBlob && firstBlob.startsWith(`blob:${swOrigin}/`), 'initial /good.svg blob loaded');

            // Same turn: detach (before disconnectSweep runs!) -> unhooked raw write -> hooked write -> re-attach!
            loadedRaceObj.isConnected = false;
            FakeElement.prototype.setAttributeNS.call(loadedRaceObj, null, 'data', '/unhooked-leak.svg');
            assert.equal(loadedRaceObj.getAttributeNS(null, 'data'), '/unhooked-leak.svg');
            loadedRaceObj.data = '/sprite.svg';
            const afterHookAttr = loadedRaceObj.getAttributeNS(null, 'data');
            assert.ok(
              afterHookAttr && afterHookAttr.startsWith(`blob:${swOrigin}/`) && afterHookAttr !== firstBlob,
              `hooked detached write on loaded-blob element after unhooked mutation MUST install placeholder synchronously, got: ${afterHookAttr}`
            );
            loadedRaceObj.isConnected = true;
            moCallback([{ type: 'childList', addedNodes: [loadedRaceObj], removedNodes: [loadedRaceObj] }]);
            await flush();

            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/unhooked-leak.svg')).length,
              leakBefore,
              'unhooked raw URL MUST NOT be fetched'
            );
            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length,
              spriteBefore + 1,
              'hooked /sprite.svg MUST be fetched on same-turn re-attach'
            );
            assert.equal(
              loadedRaceObj._replacedBy,
              undefined,
              'placeholder before re-attach keeps Blink fallback unlatched (in-place update)'
            );
            const secondBlob = loadedRaceObj.getAttributeNS(null, 'data');
            assert.ok(
              secondBlob && secondBlob.startsWith(`blob:${swOrigin}/`) && secondBlob !== firstBlob && secondBlob !== afterHookAttr,
              're-attached element MUST commit /sprite.svg blob'
            );
            assert.ok(revokedUrls.includes(firstBlob), 'old /good.svg blob MUST be revoked when /sprite.svg commits');
            assert.equal(handle.getActiveBlobCount(), activeBefore + 1);
            loadedRaceObj.isConnected = false;
            moCallback([{ type: 'childList', addedNodes: [], removedNodes: [loadedRaceObj] }]);
            await flush();
            assert.ok(revokedUrls.includes(secondBlob));
            assert.equal(handle.getActiveBlobCount(), activeBefore);
          }
        }
      }

      // Cleanup revokes bare URLs cleanly:
      handle.cleanupAll();
      assert.ok(revokedUrls.includes(bareFragUrl2));
      assert.ok(revokedUrls.includes(bareEmbUrl));
      assert.ok(revokedUrls.includes(resumedBlob));
      assert.equal(handle.getActiveBlobCount(), 0);
      assert.equal(handle.getLiveBlobBytes(), 0);
    }
  } finally {
    console.error = savedErr;
    if (savedLoc === undefined) delete globalThis.location;
    else globalThis.location = savedLoc;
    if (savedDoc === undefined) delete globalThis.document;
    else globalThis.document = savedDoc;
    if (savedWin === undefined) delete globalThis.window;
    else globalThis.window = savedWin;
    if (savedElem === undefined) delete globalThis.Element;
    else globalThis.Element = savedElem;
    if (savedObjEl === undefined) delete globalThis.HTMLObjectElement;
    else globalThis.HTMLObjectElement = savedObjEl;
    if (savedEmbEl === undefined) delete globalThis.HTMLEmbedElement;
    else globalThis.HTMLEmbedElement = savedEmbEl;
    if (savedMO === undefined) delete globalThis.MutationObserver;
    else globalThis.MutationObserver = savedMO;
  }
});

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
