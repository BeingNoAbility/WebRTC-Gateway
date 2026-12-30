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
