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
      assert.deepEqual(opened, [{ u: '/pane', tgt: 'contentPane' }]);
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
