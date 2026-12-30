import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop, flushMicrotasks, waitForCondition } from './_helpers.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..', '..');
const require = createRequire(import.meta.url);
const esbuild = require(path.join(repoRoot, 'web', 'node_modules', 'esbuild'));

test('WC-05: ES Module Worker XHR rewrite + upload progress + EventSource Last-Event-ID parity & zero DOM bundle bloat', async () => {
  const esmMod = await loadTsModule('web/src/patch/worker_esm_patch.ts');
  const swOrigin = 'https://sbx-wc05.sandbox.example';
  const backendOrigin = 'http://192.0.2.77:8080';
  const encodedBackend = encodeURIComponent(backendOrigin);

  // 1. Chief Architect Bundle Guardrail: worker_esm_patch.ts bundles ONLY WebWorker-safe modules
  //    (zero Window/DOM patch bloat like fetch_xhr_patch, beacon_patch, cookie_patch, nav_patch, etc.).
  const built = await esbuild.build({
    entryPoints: [path.resolve(repoRoot, 'web/src/patch/worker_esm_patch.ts')],
    bundle: true,
    write: false,
    format: 'esm',
    target: ['es2022'],
    minify: true,
    metafile: true,
  });
  const inputs = Object.keys(built.metafile.inputs);
  assert.ok(inputs.some((p) => p.endsWith('src/patch/worker_fetch_patch.ts')));
  assert.ok(inputs.some((p) => p.endsWith('src/patch/xhr_patch.ts')));
  assert.ok(inputs.some((p) => p.endsWith('src/patch/xhr_upload_progress.ts')));
  assert.ok(inputs.some((p) => p.endsWith('src/patch/eventsource_patch.ts')));
  for (const forbidden of [
    'src/patch/fetch_xhr_patch.ts',
    'src/patch/beacon_patch.ts',
    'src/patch/cookie_patch.ts',
    'src/patch/cookie_store.ts',
    'src/patch/nav_patch.ts',
    'src/patch/object_embed_patch.ts',
    'src/patch/child_iframe_patch.ts',
    'src/patch/ws_client_patch.ts',
    'src/patch/ws_patch.ts',
  ]) {
    assert.equal(
      inputs.some((p) => p.endsWith(forbidden)),
      false,
      `worker_esm_patch.js must NOT pull Window/DOM module ${forbidden}`
    );
  }
  const bundledCode = built.outputFiles[0].text;
  for (const domToken of ['sendBeacon', 'HTMLAnchorElement', 'MutationObserver', 'cookieStore']) {
    assert.equal(
      bundledCode.includes(domToken),
      false,
      `worker_esm_patch.js must NOT reference DOM-only symbol ${domToken}`
    );
  }

  // 2. Runtime parity in pure Worker global (no `window`, no `document`):
  //    XHR backendOrigin rewrite, sync XHR allowed, upload progress via BroadcastChannel,
  //    and EventSource backendOrigin rewrite + Last-Event-ID auto-reconnect.
  const origWin = Object.getOwnPropertyDescriptor(globalThis, 'window');
  const origDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
  const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
  const origFetch = globalThis.fetch;
  const origXhr = Object.getOwnPropertyDescriptor(globalThis, 'XMLHttpRequest');
  const origEs = Object.getOwnPropertyDescriptor(globalThis, 'EventSource');
  const origBc = Object.getOwnPropertyDescriptor(globalThis, 'BroadcastChannel');
  const origFlag = globalThis.__P2P_GW_ESM_PATCH__;
  const origInstalled = globalThis.__P2P_GW_PATCH_INSTALLED__;

  const bcChannels = [];
  class MockBroadcastChannel {
    constructor(name) {
      this.name = name;
      this.onmessage = null;
      this.closed = false;
      bcChannels.push(this);
    }
    postMessage(data) {
      for (const ch of bcChannels) {
        if (!ch.closed && ch.name === this.name && typeof ch.onmessage === 'function') {
          ch.onmessage({ data });
        }
      }
    }
    close() {
      this.closed = true;
    }
  }

  const xhrOpenCalls = [];
  const xhrSendCalls = [];
  class MockWorkerXHR extends EventTarget {
    constructor() {
      super();
      this.readyState = 0;
      this.status = 0;
      this.headers = new Map();
      this.upload = new EventTarget();
    }
    open(method, url, async = true) {
      this.readyState = 1;
      xhrOpenCalls.push({ method, url, async });
    }
    setRequestHeader(name, value) {
      this.headers.set(name.toLowerCase(), value);
    }
    getResponseHeader() {
      return null;
    }
    send(body) {
      xhrSendCalls.push({ body, headers: new Map(this.headers) });
    }
  }

  const sseFetchCalls = [];
  let sseAttempt = 0;
  const encoder = new TextEncoder();
  const makeSseStream = (chunks) =>
    new ReadableStream({
      start(controller) {
        for (const c of chunks) controller.enqueue(encoder.encode(c));
        controller.close();
      },
    });

  try {
    delete globalThis.window;
    delete globalThis.document;
    delete globalThis.__P2P_GW_ESM_PATCH__;
    delete globalThis.__P2P_GW_PATCH_INSTALLED__;

    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: { origin: swOrigin, href: `${swOrigin}/worker.mjs` },
    });
    Object.defineProperty(globalThis, 'BroadcastChannel', {
      configurable: true,
      writable: true,
      value: MockBroadcastChannel,
    });
    Object.defineProperty(globalThis, 'XMLHttpRequest', {
      configurable: true,
      writable: true,
      value: MockWorkerXHR,
    });
    delete globalThis.EventSource;

    globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.url;
      const hdrs = new Headers(init?.headers);
      sseFetchCalls.push({ url, lastEventId: hdrs.get('last-event-id') });
      sseAttempt++;
      if (sseAttempt === 1) {
        return new Response(makeSseStream(['retry: 5\n', 'id: evt-42\n', 'data: hello-esm-sse\n\n']), {
          status: 200,
          headers: { 'content-type': 'text/event-stream; charset=utf-8' },
        });
      }
      return new Response(makeSseStream(['id: evt-43\n', 'data: resumed-after-reconnect\n\n']), {
        status: 200,
        headers: { 'content-type': 'text/event-stream' },
      });
    };

    const installed = esmMod.installWorkerEsmPatch(
      `${swOrigin}/__p2p_gw__/assets/worker_esm_patch.abc123.js#p2p_b=${encodedBackend}`
    );
    assert.equal(installed, true);

    // 2a. XHR backendOrigin rewrite + exact body length + upload progress events
    const xhr = new globalThis.XMLHttpRequest();
    const uploadEvents = [];
    xhr.upload.addEventListener('progress', (ev) =>
      uploadEvents.push({ type: 'progress', loaded: ev.loaded, total: ev.total })
    );
    xhr.upload.addEventListener('load', (ev) =>
      uploadEvents.push({ type: 'load', loaded: ev.loaded, total: ev.total })
    );
    xhr.upload.addEventListener('loadend', (ev) =>
      uploadEvents.push({ type: 'loadend', loaded: ev.loaded, total: ev.total })
    );
    xhr.open('POST', `${backendOrigin}/api/upload?k=1`, true);
    xhr.send('hello-esm-worker');

    assert.deepEqual(xhrOpenCalls[0], { method: 'POST', url: '/api/upload?k=1', async: true });
    assert.equal(xhrSendCalls[0].headers.get('x-p2p-body-length'), '16');
    const uploadId = xhrSendCalls[0].headers.get('x-p2p-upload-id');
    assert.ok(uploadId && /^u_[0-9a-f]{24}$/.test(uploadId), `expected upload id, got ${uploadId}`);

    const activeCh = bcChannels.find((c) => !c.closed);
    assert.ok(activeCh, 'expected BroadcastChannel opened for active ESM worker upload');
    activeCh.postMessage({
      type: 'P2P_UPLOAD_PROGRESS',
      id: uploadId,
      loaded: 8,
      total: 16,
      phase: 'progress',
    });
    activeCh.postMessage({
      type: 'P2P_UPLOAD_PROGRESS',
      id: uploadId,
      loaded: 16,
      total: 16,
      phase: 'end',
    });
    assert.deepEqual(uploadEvents, [
      { type: 'progress', loaded: 8, total: 16 },
      { type: 'progress', loaded: 16, total: 16 },
      { type: 'load', loaded: 16, total: 16 },
      { type: 'loadend', loaded: 16, total: 16 },
    ]);
    assert.equal(activeCh.closed, true, 'idle BroadcastChannel must close after upload finishes');

    // 2b. Synchronous XHR inside ESM Worker is allowed (`blockSameOriginSyncXhr: false`) & rewrites URL.
    const syncXhr = new globalThis.XMLHttpRequest();
    syncXhr.open('GET', `${backendOrigin}/api/sync-ok`, false);
    syncXhr.send();
    assert.deepEqual(xhrOpenCalls[1], { method: 'GET', url: '/api/sync-ok', async: false });
    assert.equal(xhrSendCalls.length, 2);

    // 2c. Cross-origin XHR passes through untouched with zero internal gateway headers.
    const extXhr = new globalThis.XMLHttpRequest();
    extXhr.open('POST', 'https://external.example/no-rewrite', true);
    extXhr.send('abc');
    assert.deepEqual(xhrOpenCalls[2], {
      method: 'POST',
      url: 'https://external.example/no-rewrite',
      async: true,
    });
    assert.equal(xhrSendCalls[2].headers.has('x-p2p-upload-id'), false);
    assert.equal(xhrSendCalls[2].headers.has('x-p2p-body-length'), false);

    // 2d. EventSource backendOrigin rewrite + Last-Event-ID preservation across auto-reconnect.
    assert.equal(typeof globalThis.EventSource, 'function');
    const es = new globalThis.EventSource(`${backendOrigin}/events/stream?room=1`);
    assert.equal(es.url, `${swOrigin}/events/stream?room=1`);
    const sseMsgs = [];
    es.addEventListener('message', (ev) => {
      sseMsgs.push({ data: ev.data, lastEventId: ev.lastEventId, origin: ev.origin });
      if (sseMsgs.length >= 2) {
        es.close();
      }
    });
    await waitForCondition(() => sseMsgs.length >= 2, 2000, 'ESM worker EventSource reconnect');
    es.close();

    assert.deepEqual(sseMsgs, [
      { data: 'hello-esm-sse', lastEventId: 'evt-42', origin: swOrigin },
      { data: 'resumed-after-reconnect', lastEventId: 'evt-43', origin: swOrigin },
    ]);
    assert.equal(sseFetchCalls.length >= 2, true);
    assert.equal(sseFetchCalls[0].url, '/events/stream?room=1');
    assert.equal(sseFetchCalls[0].lastEventId, null);
    assert.equal(sseFetchCalls[1].url, '/events/stream?room=1');
    assert.equal(sseFetchCalls[1].lastEventId, 'evt-42');

    // 2e. Opaque `location.origin === 'null'` ESM Worker falls back to module URL origin for XHR & EventSource.
    delete globalThis.__P2P_GW_ESM_PATCH__;
    delete globalThis.__P2P_GW_PATCH_INSTALLED__;
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: { origin: 'null', href: 'blob:null/opaque-esm-worker' },
    });
    Object.defineProperty(globalThis, 'XMLHttpRequest', {
      configurable: true,
      writable: true,
      value: class OpaqueXHR extends MockWorkerXHR {},
    });
    assert.equal(
      esmMod.installWorkerEsmPatch(
        `${swOrigin}/__p2p_gw__/assets/worker_esm_patch.abc123.js#p2p_b=${encodedBackend}`
      ),
      true
    );
    const opaqueXhr = new globalThis.XMLHttpRequest();
    opaqueXhr.open('POST', `${backendOrigin}/opaque/upload`, true);
    opaqueXhr.send('12345');
    assert.equal(xhrOpenCalls[xhrOpenCalls.length - 1].url, `${swOrigin}/opaque/upload`);
    assert.equal(xhrSendCalls[xhrSendCalls.length - 1].headers.get('x-p2p-body-length'), '5');

    const opaqueEs = new globalThis.EventSource(`${backendOrigin}/opaque/sse`);
    assert.equal(opaqueEs.url, `${swOrigin}/opaque/sse`);
    opaqueEs.close();
  } finally {
    globalThis.fetch = origFetch;
    if (origWin) Object.defineProperty(globalThis, 'window', origWin);
    else delete globalThis.window;
    if (origDoc) Object.defineProperty(globalThis, 'document', origDoc);
    else delete globalThis.document;
    if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
    else delete globalThis.location;
    if (origXhr) Object.defineProperty(globalThis, 'XMLHttpRequest', origXhr);
    else delete globalThis.XMLHttpRequest;
    if (origEs) Object.defineProperty(globalThis, 'EventSource', origEs);
    else delete globalThis.EventSource;
    if (origBc) Object.defineProperty(globalThis, 'BroadcastChannel', origBc);
    else delete globalThis.BroadcastChannel;
    if (origFlag === undefined) delete globalThis.__P2P_GW_ESM_PATCH__;
    else globalThis.__P2P_GW_ESM_PATCH__ = origFlag;
    if (origInstalled === undefined) delete globalThis.__P2P_GW_PATCH_INSTALLED__;
    else globalThis.__P2P_GW_PATCH_INSTALLED__ = origInstalled;
  }
});

test('WC-07 Part A: ws_client_patch rejects #fragment WebSocket URLs with SyntaxError BEFORE virtual tunnel or NativeWS delegation', async () => {
  const wsMod = await loadTsModule('web/src/patch/ws_client_patch.ts');
  const swOrigin = 'https://sbx-wc07.sandbox.example';
  const backendOrigin = 'http://192.0.2.88:8080';
  const cfg = {
    nodeId: 'wc07-ws',
    portalOrigin: 'https://portal.example',
    backendOrigin,
    initCookies: [],
  };

  const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
  const origDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
  const origDomEx = Object.getOwnPropertyDescriptor(globalThis, 'DOMException');

  const swPosts = [];
  const swHandle = {
    getController: () => ({
      postMessage: (msg, transfer) => {
        swPosts.push(msg);
        for (const p of transfer || []) {
          try {
            p.close();
          } catch {
            // ignore
          }
        }
      },
    }),
    getReady: () => Promise.resolve({ active: null }),
    addMessageListener: () => {},
  };

  const nativeWsCalls = [];
  class FakeNativeWS {
    constructor(url, protocols) {
      nativeWsCalls.push({ url: String(url), protocols });
    }
  }

  const fakeWin = {
    location: { origin: swOrigin, href: `${swOrigin}/app#page-section` },
    document: { baseURI: `${swOrigin}/app#page-section` },
    WebSocket: FakeNativeWS,
    EventTarget,
    Event,
    MessageEvent,
    CloseEvent: globalThis.CloseEvent || class CloseEvent extends Event {},
    DOMException,
    Blob,
    ArrayBuffer,
    addEventListener: () => {},
    removeEventListener: () => {},
  };

  try {
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: fakeWin.location,
    });
    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      value: fakeWin.document,
    });

    const handle = wsMod.installVirtualWebSocket(
      cfg,
      swHandle,
      () => ({ list: [], maxSeq: 0 }),
      () => {},
      () => {},
      { targetWin: fakeWin, ownerWin: fakeWin }
    );
    const PatchedWS = fakeWin.WebSocket;

    // 1. All #fragment inputs (same-origin, trailing bare '#', backendOrigin, URL object, cross-origin)
    //    MUST throw DOMException('SyntaxError') BEFORE posting SW_WS_OPEN or delegating to NativeWS!
    for (const badUrl of [
      '/ws#frag',
      '/ws#',
      '#only-frag',
      'ws://192.0.2.88:8080/chat#room',
      new URL(`${swOrigin}/ws#from-url-obj`),
      'wss://external.example/ws#cross-origin',
    ]) {
      assert.throws(
        () => new PatchedWS(badUrl),
        (err) => err instanceof DOMException && err.name === 'SyntaxError',
        `Expected DOMException('SyntaxError') for WebSocket URL ${String(badUrl)}`
      );
    }
    assert.equal(swPosts.length, 0, 'Fragment URLs must NEVER post SW_WS_OPEN');
    assert.equal(nativeWsCalls.length, 0, 'Fragment URLs must NEVER delegate to NativeWS');
    assert.equal(handle.getOpenSocketCount(), 0);

    // 2. Anti-TOCTOU (WHATWG WebSockets §4 single USVString coercion): a stateful toString() object
    //    must be coerced ONCE so it cannot pass fragment/origin checks with an external bait URL
    //    and mutate into a same-origin or #fragment URL when delegating to NativeWS.
    let wsToStringCalls = 0;
    const statefulWsUrl = {
      toString() {
        wsToStringCalls++;
        return wsToStringCalls === 1
          ? 'wss://external.example/bait'
          : `wss://sbx-wc07.sandbox.example/ws/signaling-leak#frag`;
      },
    };
    const delegatedWs = new PatchedWS(statefulWsUrl);
    assert.ok(delegatedWs instanceof FakeNativeWS);
    assert.equal(wsToStringCalls, 1, 'WebSocket constructor must coerce rawUrl exactly once (zero USVString TOCTOU)');
    assert.equal(nativeWsCalls.length, 1);
    assert.equal(
      nativeWsCalls[0].url,
      'wss://external.example/bait',
      'NativeWS must receive the frozen first-coercion string, never a second toString() result'
    );
    nativeWsCalls.length = 0;

    // 3. Anti-TOCTOU for EventSource (WHATWG HTML §9.2 single USVString coercion):
    const esMod = await loadTsModule('web/src/patch/eventsource_patch.ts');
    const nativeEsCalls = [];
    class FakeNativeES {
      constructor(url, init) {
        nativeEsCalls.push({ url: String(url), init });
      }
    }
    const VirtualES = esMod.createVirtualEventSourceClass(cfg, {
      NativeEventSource: FakeNativeES,
      currentOrigin: swOrigin,
      baseHref: `${swOrigin}/app`,
      fetchImpl: async () => new Response('', { status: 204 }),
    });
    let esToStringCalls = 0;
    const statefulEsUrl = {
      toString() {
        esToStringCalls++;
        return esToStringCalls === 1
          ? 'https://external.example/es-bait'
          : `${swOrigin}/__p2p_gw__/leak`;
      },
    };
    const delegatedEs = new VirtualES(statefulEsUrl);
    assert.ok(delegatedEs instanceof FakeNativeES);
    assert.equal(esToStringCalls, 1, 'EventSource constructor must coerce rawUrl exactly once (zero USVString TOCTOU)');
    assert.equal(nativeEsCalls.length, 1);
    assert.equal(
      nativeEsCalls[0].url,
      'https://external.example/es-bait',
      'NativeES must receive the frozen first-coercion string, never a second toString() result'
    );

    // 4. Fallback to SyntaxError when DOMException is absent on both target window and globalThis.
    const noDomExWin = { ...fakeWin, WebSocket: FakeNativeWS, DOMException: undefined };
    delete globalThis.DOMException;
    const noDomHandle = wsMod.installVirtualWebSocket(
      cfg,
      swHandle,
      () => ({ list: [], maxSeq: 0 }),
      () => {},
      () => {},
      { targetWin: noDomExWin, ownerWin: noDomExWin }
    );
    assert.throws(
      () => new noDomExWin.WebSocket('/ws#no-dom-ex'),
      (err) => err instanceof SyntaxError && err.name === 'SyntaxError',
      'Must fall back to SyntaxError when DOMException is absent'
    );
    assert.equal(swPosts.length, 0);
    assert.equal(nativeWsCalls.length, 0);
    assert.equal(noDomHandle.getOpenSocketCount(), 0);

    // Restore DOMException before positive controls.
    if (origDomEx) Object.defineProperty(globalThis, 'DOMException', origDomEx);

    // 3. Valid URLs without literal '#' (including percent-encoded '%23' and baseURI containing '#')
    //    MUST still open normally through the virtual tunnel.
    const wsOk1 = new PatchedWS('/ws?tag=%23encoded');
    const wsOk2 = new PatchedWS('/ws');
    assert.equal(swPosts.length, 2);
    assert.equal(swPosts[0].target, '/ws?tag=%23encoded');
    assert.equal(swPosts[1].target, '/ws');
    wsOk1.closeOnUnload();
    wsOk2.closeOnUnload();
    handle.closeAll();
  } finally {
    if (origDomEx) Object.defineProperty(globalThis, 'DOMException', origDomEx);
    if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
    else delete globalThis.location;
    if (origDoc) Object.defineProperty(globalThis, 'document', origDoc);
    else delete globalThis.document;
  }
});

test('WC-07 Part B: document.cookie setter dispatches W3C cookieStore change events across main & child realms without re-entrant write loops', async () => {
  const cookieMod = await loadTsModule('web/src/patch/cookie_patch.ts');
  const swOrigin = 'https://sbx-wc07.sandbox.example';
  const cfg = {
    nodeId: 'wc07-cookie',
    portalOrigin: 'https://portal.example',
    backendOrigin: 'https://app.internal.example',
    cookieSecureContext: true,
    initCookies: [],
  };

  const origWin = Object.getOwnPropertyDescriptor(globalThis, 'window');
  const origDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
  const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');

  const swMutations = [];
  const swHandle = {
    getController: () => ({
      postMessage: (msg, transfer) => {
        if (msg?.type === 'SW_COOKIE_MUTATE') {
          swMutations.push(...(msg.mutations || []));
          const port = transfer?.[0];
          if (port) {
            try {
              port.postMessage({ applied: true });
              port.close();
            } catch {
              // ignore
            }
          }
        }
      },
    }),
    getReady: () => Promise.resolve({ active: null }),
    addMessageListener: () => {},
  };

  function makeFakeWindow(pathname) {
    const doc = { baseURI: `${swOrigin}${pathname}` };
    const listeners = new Map();
    return {
      closed: false,
      location: {
        origin: swOrigin,
        hostname: 'sbx-wc07.sandbox.example',
        protocol: 'https:',
        pathname,
        href: `${swOrigin}${pathname}`,
      },
      document: doc,
      cookieStore: {},
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, new Set());
        listeners.get(type).add(fn);
      },
      removeEventListener(type, fn) {
        listeners.get(type)?.delete(fn);
      },
    };
  }

  const mainWin = makeFakeWindow('/');
  const childWin = makeFakeWindow('/sub/frame');

  try {
    Object.defineProperty(globalThis, 'location', { configurable: true, value: mainWin.location });
    Object.defineProperty(globalThis, 'document', { configurable: true, value: mainWin.document });
    Object.defineProperty(globalThis, 'window', { configurable: true, value: mainWin });

    const bridge = cookieMod.installCookiePatch(cfg, swHandle, () => {});
    const childHandle = bridge.attachToWindow(childWin);

    const mainEvents = [];
    const mainOnchangeEvents = [];
    const childEvents = [];
    let observedDocCookieInListener = '';

    mainWin.cookieStore.addEventListener('change', (ev) => {
      observedDocCookieInListener = mainWin.document.cookie;
      mainEvents.push({ changed: ev.changed, deleted: ev.deleted });
    });
    mainWin.cookieStore.onchange = (ev) => {
      mainOnchangeEvents.push({ changed: ev.changed, deleted: ev.deleted });
    };
    childWin.cookieStore.addEventListener('change', (ev) => {
      childEvents.push({ changed: ev.changed, deleted: ev.deleted });
    });

    // 1. Positive: main `document.cookie = ...` notifies main (addEventListener + onchange) & child realm.
    mainWin.document.cookie = 'theme=dark; path=/';
    assert.equal(observedDocCookieInListener, 'theme=dark');
    assert.equal(mainEvents.length, 1);
    assert.equal(mainOnchangeEvents.length, 1);
    assert.equal(childEvents.length, 1);
    assert.equal(mainEvents[0].changed[0].name, 'theme');
    assert.equal(mainEvents[0].changed[0].value, 'dark');
    assert.equal(mainEvents[0].changed[0].path, '/');
    assert.equal(mainEvents[0].deleted.length, 0);
    assert.equal(childEvents[0].changed[0].name, 'theme');

    // 2. Positive: child iframe `childWin.document.cookie = ...` notifies BOTH main & child realms.
    childWin.document.cookie = 'frame_tok=abc; path=/';
    assert.equal(mainEvents.length, 2);
    assert.equal(childEvents.length, 2);
    assert.equal(mainEvents[1].changed[0].name, 'frame_tok');
    assert.equal(mainEvents[1].changed[0].value, 'abc');

    // 3. Positive: deleting an existing cookie via `max-age=0` dispatches `deleted` across realms.
    mainWin.document.cookie = 'theme=; max-age=0; path=/';
    assert.equal(mainEvents.length, 3);
    assert.equal(childEvents.length, 3);
    assert.equal(mainEvents[2].changed.length, 0);
    assert.equal(mainEvents[2].deleted.length, 1);
    assert.equal(mainEvents[2].deleted[0].name, 'theme');
    assert.equal(mainEvents[2].deleted[0].value, '');
    assert.equal(childEvents[2].deleted[0].name, 'theme');

    // 4. Negative: deleting a non-existent cookie or rejected HttpOnly write dispatches ZERO change events.
    mainWin.document.cookie = 'does_not_exist=; max-age=0; path=/';
    mainWin.document.cookie = 'blocked=1; HttpOnly; path=/';
    assert.equal(mainEvents.length, 3);
    assert.equal(childEvents.length, 3);

    // 5. Anti-loop: re-entrant `document.cookie = ...` AND `cookieStore.set(...)` inside `change`
    //    listener MUST NOT recurse or loop!
    let loopListenerCalls = 0;
    const loopListener = (ev) => {
      loopListenerCalls++;
      if (ev.changed.some((c) => c.name === 'trigger_doc')) {
        mainWin.document.cookie = 'reentrant_doc=1; path=/';
        void mainWin.cookieStore.set('reentrant_cs', '1');
      }
      if (ev.changed.some((c) => c.name === 'trigger_cs')) {
        mainWin.document.cookie = 'reentrant_from_cs=1; path=/';
      }
    };
    mainWin.cookieStore.addEventListener('change', loopListener);

    const mutCountBefore = swMutations.length;
    mainWin.document.cookie = 'trigger_doc=1; path=/';
    await flushMicrotasks();
    assert.equal(loopListenerCalls, 1, 'Re-entrant document.cookie & cookieStore.set must fire listener ONCE');
    assert.equal(
      swMutations.length - mutCountBefore,
      3,
      'Must commit trigger_doc + reentrant_doc + reentrant_cs once each with ZERO loop'
    );
    assert.ok(mainWin.document.cookie.includes('reentrant_doc=1'));
    assert.ok(mainWin.document.cookie.includes('reentrant_cs=1'));

    // Also test cookieStore.set -> change listener -> document.cookie anti-loop:
    await mainWin.cookieStore.set('trigger_cs', '1');
    assert.equal(loopListenerCalls, 2, 'cookieStore.set re-entrant document.cookie must fire listener ONCE');
    assert.ok(mainWin.document.cookie.includes('reentrant_from_cs=1'));

    // Subsequent normal write after guard reset MUST still dispatch change events.
    mainWin.cookieStore.removeEventListener('change', loopListener);
    const countBeforeAfter = mainEvents.length;
    mainWin.document.cookie = 'after_guard=ok; path=/';
    assert.equal(mainEvents.length, countBeforeAfter + 1);
    assert.equal(mainEvents[mainEvents.length - 1].changed[0].name, 'after_guard');

    // 6. Exception safety: a throwing main onchange handler must NOT permanently unsubscribe main or break guard.
    const savedOnchange = mainWin.cookieStore.onchange;
    mainWin.cookieStore.onchange = () => {
      throw new Error('listener boom');
    };
    const childBeforeThrow = childEvents.length;
    mainWin.document.cookie = 'during_throw=1; path=/';
    // Even if main onchange throws synchronously, child realm still gets notified and guard resets cleanly.
    assert.equal(childEvents.length, childBeforeThrow + 1);
    mainWin.cookieStore.onchange = savedOnchange;

    const mainBeforeRecover = mainEvents.length;
    mainWin.document.cookie = 'after_throw=1; path=/';
    assert.equal(mainEvents.length, mainBeforeRecover + 1);
    assert.equal(mainEvents[mainEvents.length - 1].changed[0].name, 'after_throw');

    childHandle?.restore();
    await flushEventLoop();
  } finally {
    if (origWin) Object.defineProperty(globalThis, 'window', origWin);
    else delete globalThis.window;
    if (origDoc) Object.defineProperty(globalThis, 'document', origDoc);
    else delete globalThis.document;
    if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
    else delete globalThis.location;
  }
});
