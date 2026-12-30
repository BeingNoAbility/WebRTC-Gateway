import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop } from './_helpers.mjs';

const [
  urlMod,
  fetchMod,
  patchMod,
  identityMod,
  authClientMod,
  portalBridgeMod,
  frameMod,
  tlvMod,
] = await Promise.all([
  loadTsModule('web/src/shared/url_rewrite.ts'),
  loadTsModule('web/src/sw/fetch_router.ts'),
  loadTsModule('web/src/patch/ws_patch.ts'),
  loadTsModule('web/src/shared/identity.ts'),
  loadTsModule('web/src/portal/core/auth_client.ts'),
  loadTsModule('web/src/portal/core/bridge.ts'),
  loadTsModule('web/src/protocol/frame.ts'),
  loadTsModule('web/src/protocol/tlv.ts'),
]);

test('Round 2 black-box regressions (Tickets 4, 5, 8a, 9, 10, 11 & 12-A): multi-value headers, statusText, tab cookie resume, WS subprotocol/1005, EventSource Last-Event-ID & external links', async () => {
  const openPorts = [];
  const makeCh = () => {
    const ch = new MessageChannel();
    openPorts.push(ch.port1, ch.port2);
    return ch;
  };

  try {
    // 1. Ticket 4 & Ticket 5: multi-value response headers combine via append(), singleton headers stay single, standard statusText populated.
    const { headers: multiHdrs } = fetchMod.buildSafeResponseHeaders(
      [
        { name: 'x-multi', value: 'alpha' },
        { name: 'x-multi', value: 'beta' },
        { name: 'x-multi', value: 'gamma' },
        { name: 'warning', value: '199 gw "w1"' },
        { name: 'warning', value: '299 gw "w2"' },
        { name: 'via', value: '1.1 alpha' },
        { name: 'via', value: '1.1 beta' },
        { name: 'content-language', value: 'en' },
        { name: 'content-language', value: 'de' },
        { name: 'x-custom', value: 'one' },
        { name: 'x-custom', value: 'two' },
        { name: 'location', value: '/first' },
        { name: 'location', value: '/second' },
        { name: 'content-location', value: '/v1' },
        { name: 'content-location', value: '/v2' },
        { name: 'content-type', value: 'text/plain' },
        { name: 'content-type', value: 'application/json' },
      ],
      { stripContentLength: false, stripEtag: false }
    );
    assert.equal(multiHdrs.get('x-multi'), 'alpha, beta, gamma');
    assert.equal(multiHdrs.get('warning'), '199 gw "w1", 299 gw "w2"');
    assert.equal(multiHdrs.get('via'), '1.1 alpha, 1.1 beta');
    assert.equal(multiHdrs.get('content-language'), 'en, de');
    assert.equal(multiHdrs.get('x-custom'), 'one, two');
    assert.equal(multiHdrs.get('location'), '/second', 'singleton Location must not comma-join');
    assert.equal(multiHdrs.get('content-location'), '/v2', 'P3-1: singleton Content-Location must not comma-join');
    assert.equal(multiHdrs.get('content-type'), 'application/json', 'singleton Content-Type must not comma-join');

    assert.equal(fetchMod.standardStatusText(200), 'OK');
    assert.equal(fetchMod.standardStatusText(404), 'Not Found');
    assert.equal(fetchMod.standardStatusText(418), "I'm a Teapot");
    assert.equal(fetchMod.standardStatusText(429), 'Too Many Requests');
    assert.equal(fetchMod.standardStatusText(500), 'Internal Server Error');
    assert.equal(fetchMod.standardStatusText(299), '', 'non-standard custom status code must return empty statusText');

    // 2. Ticket 9 & Ticket 10: TunnelBridge rejects missing/mismatched/unsolicited WS subprotocol and preserves 1005 close code.
    const runWsBridgeCase = async (offeredProtocols, respHeaders, peerCloseCode) => {
      let resetCalled = false;
      let closeCb = null;
      const fakeMux = {
        async openWSStream() {
          return {
            isClosed: false,
            async waitResponseHeaders() {
              return tlvMod.encodeResponseHeaders({
                status: 101,
                respFlags: 0,
                headers: respHeaders,
                cookieDeltas: [],
              });
            },
            onMessage() {},
            onClose(cb) {
              closeCb = cb;
              if (peerCloseCode !== null) {
                queueMicrotask(() => cb(peerCloseCode, ''));
              }
            },
            reset() {
              resetCalled = true;
            },
            close() {},
            async sendMessage() {},
          };
        },
      };
      const bridge = new portalBridgeMod.TunnelBridge({});
      bridge.setContext(
        fakeMux,
        'https://sbx-ws.sandbox.example',
        { nodeId: 'n1', backendOrigin: 'http://192.0.2.10:8080', sameSiteMode: false, initialCookies: [] },
        null
      );
      const wsCh = makeCh();
      const msgs = [];
      const done = new Promise((resolve) => {
        wsCh.port1.onmessage = (ev) => {
          msgs.push(ev.data);
          if (ev.data?.type === 'WS_ERROR' || ev.data?.type === 'WS_CLOSE') {
            resolve();
          }
        };
      });
      wsCh.port1.start?.();
      await bridge.handleWsOpen(
        {
          type: 'TUNNEL_WS_OPEN',
          target: '/ws',
          protocols: offeredProtocols,
          fetchCtx: tlvMod.FetchCtxFlag.SAME_ORIGIN_CLIENT,
          cookieMutations: [],
        },
        wsCh.port2
      );
      await done;
      bridge.destroy();
      return { msgs, resetCalled, hasCloseCb: Boolean(closeCb) };
    };

    const wsMissingSub = await runWsBridgeCase(['chat.v2', 'chat.v1'], [], null);
    assert.equal(wsMissingSub.msgs[0]?.type, 'WS_ERROR', '101 without requested subprotocol MUST fail');
    assert.equal(wsMissingSub.resetCalled, true);

    const wsWrongCase = await runWsBridgeCase(['chat.v2'], [{ name: 'sec-websocket-protocol', value: 'CHAT.V2' }], null);
    assert.equal(wsWrongCase.msgs[0]?.type, 'WS_ERROR', 'case-mismatched subprotocol MUST fail');

    const wsUnsolicited = await runWsBridgeCase([], [{ name: 'sec-websocket-protocol', value: 'chat.v2' }], null);
    assert.equal(wsUnsolicited.msgs[0]?.type, 'WS_ERROR', 'unsolicited subprotocol MUST fail');

    // P2-1 TS: duplicate Sec-WebSocket-Protocol response headers and invalid/duplicate offered protocols MUST fail.
    const wsDupResp = await runWsBridgeCase(
      ['chat.v2'],
      [
        { name: 'sec-websocket-protocol', value: 'chat.v2' },
        { name: 'sec-websocket-protocol', value: 'evil.v1' },
      ],
      null
    );
    assert.equal(wsDupResp.msgs[0]?.type, 'WS_ERROR', 'P2-1: duplicate Sec-WebSocket-Protocol response headers MUST fail');
    assert.equal(wsDupResp.resetCalled, true);

    const wsEmptyUnsol = await runWsBridgeCase([], [{ name: 'sec-websocket-protocol', value: '' }], null);
    assert.equal(wsEmptyUnsol.msgs[0]?.type, 'WS_ERROR', 'P2-1: even empty unsolicited Sec-WebSocket-Protocol MUST fail');

    const wsBadOffer = await runWsBridgeCase(['chat.v2, evil'], [], null);
    assert.equal(wsBadOffer.msgs[0]?.type, 'WS_ERROR', 'P2-1: invalid comma-containing offered subprotocol MUST fail');

    const wsEmptyClose = await runWsBridgeCase(['chat.v2'], [{ name: 'sec-websocket-protocol', value: 'chat.v2' }], 1005);
    assert.equal(wsEmptyClose.msgs[0]?.type, 'WS_OPEN');
    assert.equal(wsEmptyClose.msgs[0]?.protocol, 'chat.v2');
    assert.deepEqual(wsEmptyClose.msgs[1], { type: 'WS_CLOSE', code: 1005, reason: '', wasClean: true });

    // 3. Ticket 8a & P1-2: AuthClient persists opaque cookieResumeToken bound strictly to (nodeId, verifiedPkHash, role) — never capability, never cross-Agent!
    const origSessionStorage = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage');
    const storageMap = new Map();
    Object.defineProperty(globalThis, 'sessionStorage', {
      configurable: true,
      value: {
        get length() {
          return storageMap.size;
        },
        key: (i) => Array.from(storageMap.keys())[i] ?? null,
        getItem: (k) => (storageMap.has(k) ? storageMap.get(k) : null),
        setItem: (k, v) => storageMap.set(String(k), String(v)),
        removeItem: (k) => storageMap.delete(String(k)),
        clear: () => storageMap.clear(),
      },
    });
    const origIndexedDB = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
    identityMod.clearMemoryTofuStoreForTests();
    try {
      const makeAuthRun = async (nodeId, pkHash, capToken, authMethod, serverIssuedTok, portalOrigin = 'https://portal.example') => {
        const sentResponses = [];
        const ac = new authClientMod.AuthClient(
          nodeId,
          portalOrigin,
          false,
          '',
          capToken,
          {
            onStatus() {},
            onLog() {},
            onAuthRequired() {},
            onAuthFailed() {},
            onFatalSecurityError(r) {
              throw new Error(`unexpected fatal: ${r}`);
            },
            onAuthenticated() {},
          }
        );
        const mockMux = {
          sendControlFrame(type, payload) {
            if (type === frameMod.FrameType.AUTH_RESPONSE) {
              sentResponses.push(JSON.parse(new TextDecoder().decode(payload)));
            }
          },
          setMaxMessageSize() {},
        };
        const gen = ac.beginChannel({
          mux: mockMux,
          offerDesc: { fp: 'aa:bb' },
          answerDesc: { fp: 'cc:dd' },
          visitorNonce: 'vn1',
          agentPkB64: `pk-${pkHash}`,
          verifiedPkHash: pkHash,
          verifiedKeyStatus: 'tofu_matched',
        });
        await ac.handleControlFrame(gen, {
          streamId: 0,
          type: frameMod.FrameType.AUTH_CHALLENGE,
          flags: 0,
          payload: new TextEncoder().encode(JSON.stringify({ agent_nonce: 'an1', auth_methods: [authMethod] })),
        });
        await ac.handleControlFrame(gen, {
          streamId: 0,
          type: frameMod.FrameType.AUTH_RESULT,
          flags: 0,
          payload: new TextEncoder().encode(
            JSON.stringify({
              ok: true,
              role: authMethod === 'cap' ? 'capability' : 'public',
              cookie_resume_token: serverIssuedTok,
              meta: { nodeId, backendOrigin: 'http://192.0.2.10:8080', initialCookies: [] },
            })
          ),
        });
        return { ac, sentResponses };
      };

      const run1 = await makeAuthRun('nodeA', 'pkHashA', '', 'public', 'resume-tok-A1');
      assert.equal(run1.sentResponses[0]?.cookie_resume_token, undefined, 'initial connect has no stored token');
      run1.ac.destroy();

      const run2 = await makeAuthRun('nodeA', 'pkHashA', '', 'public', 'resume-tok-A1');
      assert.equal(
        run2.sentResponses[0]?.cookie_resume_token,
        'resume-tok-A1',
        'reloaded tab MUST send sessionStorage cookie_resume_token for exact (nodeId, verifiedPkHash, role)'
      );

      // P1-2 Negative: DIFFERENT Agent public key on same nodeId MUST NEVER receive Agent A's public cookie_resume_token!
      const runEvilB = await makeAuthRun('nodeA', 'pkHashEvilB', '', 'public', 'resume-tok-EvilB', 'https://portal-reset.example');
      assert.equal(
        runEvilB.sentResponses[0]?.cookie_resume_token,
        undefined,
        'P1-2: cross-Agent public cookie_resume_token MUST NOT leak across different verifiedPkHash'
      );
      runEvilB.ac.destroy();

      const runNodeB = await makeAuthRun('nodeB', 'pkHashNodeB', '', 'public', 'resume-tok-B1');
      assert.equal(runNodeB.sentResponses[0]?.cookie_resume_token, undefined);
      runNodeB.ac.destroy();

      const runCap = await makeAuthRun('nodeA', 'pkHashA', 'cap-token-xyz', 'cap', 'cap-resume-ignored');
      assert.equal(runCap.sentResponses[0]?.cookie_resume_token, undefined);
      assert.equal(
        Array.from(storageMap.values()).includes('cap-resume-ignored'),
        false,
        'capability cookie_resume_token must never persist in sessionStorage'
      );
      runCap.ac.destroy();

      // P1-2: Reset Sandbox must wipe ALL pkHash entries for nodeA, leaving nodeB intact.
      run2.ac.clearCookieResumeToken();
      run2.ac.destroy();
      const run3 = await makeAuthRun('nodeA', 'pkHashA', '', 'public', 'resume-tok-A2');
      assert.equal(
        run3.sentResponses[0]?.cookie_resume_token,
        undefined,
        'Reset Sandbox must clear sessionStorage cookie_resume_token'
      );
      run3.ac.destroy();
      const run3Evil = await makeAuthRun('nodeA', 'pkHashEvilB', '', 'public', '', 'https://portal-reset.example');
      assert.equal(
        run3Evil.sentResponses[0]?.cookie_resume_token,
        undefined,
        'Reset Sandbox must clear all pkHash keys under nodeA'
      );
      run3Evil.ac.destroy();
      const runNodeBReload = await makeAuthRun('nodeB', 'pkHashNodeB', '', 'public', 'resume-tok-B1');
      assert.equal(
        runNodeBReload.sentResponses[0]?.cookie_resume_token,
        'resume-tok-B1',
        'Reset Sandbox on nodeA must NOT wipe nodeB resume token'
      );
      runNodeBReload.ac.destroy();
      // Empty cookie_resume_token in AUTH_RESULT must purge stale stored entry.
      const runEmpty = await makeAuthRun('nodeA', 'pkHashA', '', 'public', '');
      assert.equal(runEmpty.sentResponses[0]?.cookie_resume_token, 'resume-tok-A2');
      runEmpty.ac.destroy();
      const runAfterEmpty = await makeAuthRun('nodeA', 'pkHashA', '', 'public', 'resume-tok-A3');
      assert.equal(runAfterEmpty.sentResponses[0]?.cookie_resume_token, undefined, 'empty AUTH_RESULT token must purge stale entry');
      runAfterEmpty.ac.destroy();
    } finally {
      identityMod.clearMemoryTofuStoreForTests();
      if (origSessionStorage) Object.defineProperty(globalThis, 'sessionStorage', origSessionStorage);
      else delete globalThis.sessionStorage;
      if (origIndexedDB) Object.defineProperty(globalThis, 'indexedDB', origIndexedDB);
    }

    // 4. Ticket 11: VirtualEventSource preserves Last-Event-ID across auto-reconnects, handles BOM/CRLF/UTF-8/null-id/204/evicted/cross-origin.
    const sseCfg = {
      nodeId: 'sseNode',
      portalOrigin: 'https://portal.example',
      backendOrigin: 'http://192.0.2.20:8080',
      initCookies: [],
    };
    const sseRequests = [];
    let sseAttempt = 0;
    let swEvictedNotified = 0;
    const enc = new TextEncoder();
    const makeChunkedStream = (parts) =>
      new ReadableStream({
        start(controller) {
          for (const p of parts) {
            controller.enqueue(typeof p === 'string' ? enc.encode(p) : p);
          }
          controller.close();
        },
      });

    const mockFetch = async (url, init) => {
      const hdrs = new Headers(init?.headers);
      sseRequests.push({
        url: String(url),
        accept: hdrs.get('accept'),
        lastEventId: hdrs.get('last-event-id'),
        credentials: init?.credentials,
      });
      sseAttempt++;
      if (sseAttempt === 1) {
        return new Response(
          makeChunkedStream([
            new Uint8Array([0xef, 0xbb, 0xbf]),
            'retry: 15\r',
            '\n: comment\nid: 1\ndata: alpha\n\n',
            'id: 事件2\r\ndata: line1\rdata: line2\r\n\r\n',
            'id: bad\0null\ndata: keep-id\n\n',
            'data: unterminated-tail',
          ]),
          { status: 200, headers: { 'content-type': 'text/event-stream; charset=utf-8' } }
        );
      }
      if (sseAttempt === 2) {
        return new Response('evicted', { status: 503, headers: { 'x-p2p-sw-evicted': '1' } });
      }
      if (sseAttempt === 3) {
        return new Response(
          makeChunkedStream(['event: tick\ndata: resumed\n\n', 'id:\n\n']),
          { status: 200, headers: { 'content-type': 'text/event-stream' } }
        );
      }
      return new Response(null, { status: 204 });
    };

    const nativeCalls = [];
    class FakeNativeES extends EventTarget {
      constructor(u, init) {
        super();
        nativeCalls.push({ url: String(u), init });
      }
    }

    const VirtualES = patchMod.createVirtualEventSourceClass(sseCfg, {
      fetchImpl: mockFetch,
      NativeEventSource: FakeNativeES,
      currentOrigin: 'https://sbx-sse.sandbox.example',
      baseHref: 'https://sbx-sse.sandbox.example/app/',
      notifyPortalSwEvicted: () => {
        swEvictedNotified++;
      },
      registerUnloadCleanup() {},
    });

    const extEs = new VirtualES('https://other.example/stream', { withCredentials: true });
    assert.ok(extEs instanceof FakeNativeES);
    assert.ok(extEs instanceof VirtualES, 'Symbol.hasInstance must match native passthrough too');
    assert.equal(nativeCalls.length, 1);
    assert.equal(nativeCalls[0].url, 'https://other.example/stream');

    assert.throws(() => new VirtualES('http://[::1'), { name: 'SyntaxError' });

    const received = [];
    let openCount = 0;
    let errCount = 0;
    const esDone = new Promise((resolve) => {
      const es = new VirtualES('http://192.0.2.20:8080/sse');
      assert.equal(es.url, 'https://sbx-sse.sandbox.example/sse');
      es.onopen = () => {
        openCount++;
      };
      es.onmessage = (e) => {
        received.push({ type: e.type, data: e.data, id: e.lastEventId, origin: e.origin });
      };
      es.addEventListener('tick', (e) => {
        received.push({ type: e.type, data: e.data, id: e.lastEventId, origin: e.origin });
      });
      es.onerror = () => {
        errCount++;
        if (es.readyState === VirtualES.CLOSED) {
          resolve(es.readyState);
        }
      };
    });
    const finalState = await esDone;
    assert.equal(finalState, VirtualES.CLOSED);
    assert.equal(openCount, 2);
    assert.ok(errCount >= 3);
    assert.equal(swEvictedNotified, 1);
    assert.equal(sseRequests.length, 4);
    assert.equal(sseRequests[0].lastEventId, null);
    assert.equal(sseRequests[0].accept, 'text/event-stream');
    const decodeLatin1ToUtf8 = (s) => {
      const bytes = new Uint8Array(s.length);
      for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
      return new TextDecoder().decode(bytes);
    };
    assert.equal(decodeLatin1ToUtf8(sseRequests[1].lastEventId), '事件2');
    assert.equal(decodeLatin1ToUtf8(sseRequests[2].lastEventId), '事件2');
    assert.equal(sseRequests[3].lastEventId, null, 'empty id: line must reset Last-Event-ID to empty (omitted)');
    assert.deepEqual(received, [
      { type: 'message', data: 'alpha', id: '1', origin: 'https://sbx-sse.sandbox.example' },
      { type: 'message', data: 'line1\nline2', id: '事件2', origin: 'https://sbx-sse.sandbox.example' },
      { type: 'message', data: 'keep-id', id: '事件2', origin: 'https://sbx-sse.sandbox.example' },
      { type: 'tick', data: 'resumed', id: '事件2', origin: 'https://sbx-sse.sandbox.example' },
    ]);

    let badCtAttempts = 0;
    const VirtualESBadCt = patchMod.createVirtualEventSourceClass(sseCfg, {
      fetchImpl: async () => {
        badCtAttempts++;
        return new Response('plain', { status: 200, headers: { 'content-type': 'text/plain' } });
      },
      currentOrigin: 'https://sbx-sse.sandbox.example',
      baseHref: 'https://sbx-sse.sandbox.example/',
      registerUnloadCleanup() {},
    });
    await new Promise((resolve) => {
      const es = new VirtualESBadCt('/bad-ct');
      es.onerror = () => {
        assert.equal(es.readyState, VirtualESBadCt.CLOSED);
        resolve();
      };
    });
    assert.equal(badCtAttempts, 1, 'non-text/event-stream response must NOT reconnect');

    // P3-3: WebIDL prototype constants
    assert.equal(VirtualES.prototype.CONNECTING, 0);
    assert.equal(VirtualES.prototype.OPEN, 1);
    assert.equal(VirtualES.prototype.CLOSED, 2);

    // P1-3: Non-ASCII Last-Event-ID ByteString -> collectRequestHeaders -> TLV roundtrip MUST NOT double-UTF-8-encode!
    {
      const utf8Bytes = new TextEncoder().encode('事件-café-42');
      let byteStr = '';
      for (const b of utf8Bytes) byteStr += String.fromCharCode(b);
      const sseReq = new Request('https://sbx-sse.sandbox.example/sse', {
        headers: { 'Last-Event-ID': byteStr },
      });
      const collected = fetchMod.collectRequestHeaders(sseReq, 'https://sbx-sse.sandbox.example', [], true);
      const tlvBytes = tlvMod.encodeRequestHeaders({
        kind: tlvMod.StreamKind.HTTP,
        fetchCtx: tlvMod.FetchCtxFlag.SAME_ORIGIN_CLIENT,
        method: 'GET',
        target: '/sse',
        headers: collected.headers,
        cookieMutations: [],
      });
      const decoded = tlvMod.decodeRequestHeaders(tlvBytes);
      const leiHdr = decoded.headers.find((h) => h.name === 'last-event-id');
      assert.equal(leiHdr?.value, '事件-café-42', 'P1-3: non-ASCII Last-Event-ID must survive SW + TLV without mojibake');
    }

    // P1-4a: Cross-origin redirect MUST reflect final resp.url origin in MessageEvent.origin (never spoof sandboxOrigin)!
    {
      const VirtualESRedir = patchMod.createVirtualEventSourceClass(sseCfg, {
        fetchImpl: async () => {
          const resp = new Response(makeChunkedStream(['data: from-external\n\n']), {
            status: 200,
            headers: { 'content-type': 'text/event-stream' },
          });
          Object.defineProperty(resp, 'url', { value: 'https://external.example/sse' });
          return resp;
        },
        currentOrigin: 'https://sbx-sse.sandbox.example',
        baseHref: 'https://sbx-sse.sandbox.example/',
        registerUnloadCleanup() {},
      });
      const redirOrigin = await new Promise((resolve) => {
        const es = new VirtualESRedir('/redir-sse');
        es.onmessage = (e) => {
          es.close();
          resolve(e.origin);
        };
      });
      assert.equal(redirOrigin, 'https://external.example', 'P1-4: MessageEvent.origin must use final redirected resp.url origin');
    }

    // P1-4b: >16 MiB SSE event MUST Fail-Closed (CLOSED) with ZERO reconnect loop even after retry: 0!
    {
      let bigAttempts = 0;
      const chunk2MiB = `data: ${'a'.repeat(2 * 1024 * 1024)}\n`;
      const VirtualESBig = patchMod.createVirtualEventSourceClass(sseCfg, {
        fetchImpl: async () => {
          bigAttempts++;
          return new Response(
            makeChunkedStream(['retry: 0\n', chunk2MiB, chunk2MiB, chunk2MiB, chunk2MiB, chunk2MiB, chunk2MiB, chunk2MiB, chunk2MiB, chunk2MiB]),
            { status: 200, headers: { 'content-type': 'text/event-stream' } }
          );
        },
        currentOrigin: 'https://sbx-sse.sandbox.example',
        baseHref: 'https://sbx-sse.sandbox.example/',
        registerUnloadCleanup() {},
      });
      await new Promise((resolve) => {
        const es = new VirtualESBig('/huge-event');
        es.onerror = () => {
          assert.equal(es.readyState, VirtualESBig.CLOSED, 'P1-4: oversized SSE event must Fail-Closed to CLOSED');
          resolve();
        };
      });
      await flushEventLoop(6);
      assert.equal(bigAttempts, 1, 'P1-4: oversized SSE event must NOT trigger infinite reconnect storm');
    }

    // P1-4c: retry: 0 + 503 x-p2p-sw-evicted: 1 MUST enforce >=250ms reconnect floor (no tight storm)!
    {
      const timestamps = [];
      let evictCalls = 0;
      const VirtualESEvict = patchMod.createVirtualEventSourceClass(sseCfg, {
        fetchImpl: async () => {
          timestamps.push(Date.now());
          evictCalls++;
          if (evictCalls === 1) {
            return new Response(makeChunkedStream(['retry: 0\n']), {
              status: 200,
              headers: { 'content-type': 'text/event-stream' },
            });
          }
          if (evictCalls === 2) {
            return new Response('evicted', { status: 503, headers: { 'x-p2p-sw-evicted': '1' } });
          }
          return new Response(null, { status: 204 });
        },
        currentOrigin: 'https://sbx-sse.sandbox.example',
        baseHref: 'https://sbx-sse.sandbox.example/',
        registerUnloadCleanup() {},
      });
      await new Promise((resolve) => {
        const es = new VirtualESEvict('/evict-floor');
        es.onerror = () => {
          if (es.readyState === VirtualESEvict.CLOSED) resolve();
        };
      });
      assert.equal(timestamps.length, 3);
      assert.ok(
        timestamps[2] - timestamps[1] >= 220,
        `P1-4: 503 x-p2p-sw-evicted must clamp reconnect floor >=250ms, got ${timestamps[2] - timestamps[1]}ms`
      );
    }

    // P1-4d: Credentialed same-origin URL without NativeES fails cleanly instead of spinning in a retry loop.
    {
      let credFetches = 0;
      const VirtualESCred = patchMod.createVirtualEventSourceClass(sseCfg, {
        fetchImpl: async () => {
          credFetches++;
          return new Response(null, { status: 204 });
        },
        NativeEventSource: undefined,
        currentOrigin: 'https://sbx-sse.sandbox.example',
        baseHref: 'https://sbx-sse.sandbox.example/',
        registerUnloadCleanup() {},
      });
      await new Promise((resolve) => {
        const es = new VirtualESCred('https://user:pass@sbx-sse.sandbox.example/sse');
        es.onerror = () => {
          assert.equal(es.readyState, VirtualESCred.CLOSED);
          resolve();
        };
      });
      assert.equal(credFetches, 0);
    }

    // 5. Ticket 12-A + P2-2 + P3-2: installNavigationPatch redirects same-frame external HTTP(S) <a href> in direct appFrame to _blank noopener,noreferrer.
    const savedGlobals = {
      window: Object.getOwnPropertyDescriptor(globalThis, 'window'),
      document: Object.getOwnPropertyDescriptor(globalThis, 'document'),
      location: Object.getOwnPropertyDescriptor(globalThis, 'location'),
      history: Object.getOwnPropertyDescriptor(globalThis, 'history'),
    };
    try {
      const runNavClickCase = (isDirectFrame, opts = {}) => {
        const openedPopups = [];
        const docListeners = new Map();
        const topObj = { postMessage() {} };
        const fakeWin = {
          top: topObj,
          parent: isDirectFrame ? topObj : { postMessage() {} },
          open: (...args) => {
            openedPopups.push(args);
            return null;
          },
          addEventListener() {},
        };
        const fakeDoc = {
          baseURI: opts.baseURI || 'https://sbx-nav.sandbox.example/app/',
          title: 'App',
          querySelector: (sel) => {
            if (sel === 'base[target]' && opts.baseTarget) {
              return { getAttribute: (k) => (k === 'target' ? opts.baseTarget : null) };
            }
            return null;
          },
          addEventListener(type, fn) {
            docListeners.set(type, fn);
          },
        };
        Object.defineProperty(globalThis, 'window', { configurable: true, value: fakeWin });
        Object.defineProperty(globalThis, 'document', { configurable: true, value: fakeDoc });
        Object.defineProperty(globalThis, 'location', {
          configurable: true,
          value: {
            origin: opts.origin ?? 'https://sbx-nav.sandbox.example',
            href: 'https://sbx-nav.sandbox.example/app/',
            pathname: '/app/',
            search: '',
            hash: '',
          },
        });
        Object.defineProperty(globalThis, 'history', {
          configurable: true,
          value: { pushState() {}, replaceState() {} },
        });
        patchMod.installNavigationPatch(
          {
            nodeId: 'navNode',
            portalOrigin: 'https://portal.example',
            backendOrigin: 'http://192.0.2.30:8080',
            initCookies: [],
          },
          null
        );
        const clickHandler = docListeners.get('click');
        const fireClick = (attrs, alreadyPrevented = false, evMods = {}) => {
          const map = new Map(Object.entries(attrs));
          const anchor = {
            tagName: evMods.tagName || 'A',
            getAttribute: (k) => (map.has(k) ? map.get(k) : null),
            getAttributeNS: (_ns, k) => (k === 'href' && map.has('xlink:href') ? map.get('xlink:href') : null),
            setAttribute: (k, v) => map.set(k, v),
            hasAttribute: (k) => map.has(k),
          };
          let prevented = alreadyPrevented;
          const evObj = {
            defaultPrevented: prevented,
            button: 0,
            ctrlKey: false,
            metaKey: false,
            shiftKey: Boolean(evMods.shiftKey),
            altKey: Boolean(evMods.altKey),
            target: { closest: () => anchor },
            preventDefault: () => {
              prevented = true;
            },
          };
          if (evMods.useComposedPath) {
            evObj.target = { closest: () => null };
            evObj.composedPath = () => [anchor, fakeDoc];
          }
          clickHandler(evObj);
          return { prevented, attrs: Object.fromEntries(map) };
        };
        return { fireClick, openedPopups };
      };

      const directNav = runNavClickCase(true);
      const extRes = directNav.fireClick({ href: 'https://docs.example.org/guide', rel: 'noreferrer' });
      assert.equal(extRes.prevented, true, 'direct appFrame same-frame external link MUST preventDefault');
      assert.deepEqual(directNav.openedPopups[0], ['https://docs.example.org/guide', '_blank', 'noopener,noreferrer']);

      assert.equal(directNav.fireClick({ href: '/local/page' }).prevented, false);
      const backendClick = directNav.fireClick({ href: 'http://192.0.2.30:8080/internal' });
      assert.equal(backendClick.prevented, false);
      assert.equal(backendClick.attrs.href, '/internal');
      assert.equal(directNav.fireClick({ href: 'https://docs.example.org/embed', target: 'childFrame' }).prevented, false);
      assert.equal(directNav.fireClick({ href: 'mailto:hello@example.com' }).prevented, false);
      assert.equal(directNav.fireClick({ href: 'https://docs.example.org/spa' }, true).prevented, true);
      // P2-2: Shift+Click and Alt+Click must NOT be hijacked.
      assert.equal(directNav.fireClick({ href: 'https://docs.example.org/shift' }, false, { shiftKey: true }).prevented, false);
      assert.equal(directNav.fireClick({ href: 'https://docs.example.org/alt' }, false, { altKey: true }).prevented, false);
      assert.equal(directNav.openedPopups.length, 1, 'only the uncancelled same-frame external link should open _blank');

      // P3-2: SVG <a xlink:href> and Shadow DOM composedPath() links are handled cleanly.
      const svgRes = directNav.fireClick({ 'xlink:href': 'https://svg.example.org/doc' }, false, { useComposedPath: true });
      assert.equal(svgRes.prevented, true, 'P3-2: SVG/ShadowDOM external link must preventDefault');
      assert.deepEqual(directNav.openedPopups[1], ['https://svg.example.org/doc', '_blank', 'noopener,noreferrer']);

      // P2-2: <base target="childFrame"> must NOT be hijacked into _blank.
      const baseTargetNav = runNavClickCase(true, { baseTarget: 'childFrame' });
      assert.equal(baseTargetNav.fireClick({ href: 'https://docs.example.org/in-child' }).prevented, false);
      assert.equal(baseTargetNav.openedPopups.length, 0);

      // P2-2: opaque location.origin === 'null' must NOT misclassify relative links as external.
      const opaqueNav = runNavClickCase(true, { origin: 'null', baseURI: 'https://sbx-nav.sandbox.example/app/' });
      assert.equal(opaqueNav.fireClick({ href: '/local/page' }).prevented, false);
      assert.equal(opaqueNav.openedPopups.length, 0);

      const nestedNav = runNavClickCase(false);
      assert.equal(nestedNav.fireClick({ href: 'https://docs.example.org/nested' }).prevented, false);
      assert.equal(nestedNav.openedPopups.length, 0);
    } finally {
      for (const [k, desc] of Object.entries(savedGlobals)) {
        if (desc) Object.defineProperty(globalThis, k, desc);
        else delete globalThis[k];
      }
    }

    // 6. Ticket 3 (SW / URL layer): extractRawSearch preserves lone trailing `?` even with userinfo or fragment.
    assert.equal(urlMod.extractRawSearch(new URL('https://sbx.example/echo?')), '?');
    assert.equal(urlMod.extractRawSearch(new URL('https://sbx.example/echo?#frag')), '?');
    assert.equal(urlMod.extractRawSearch(new URL('https://user:pass@sbx.example/echo?')), '?');
    assert.equal(urlMod.extractRawSearch(new URL('https://sbx.example/echo?a=1#?')), '?a=1');
    assert.equal(urlMod.extractRawSearch(new URL('https://sbx.example/echo#?')), '');
    assert.equal(urlMod.extractRawSearch(new URL('https://sbx.example/echo%3F')), '');
    assert.equal(
      urlMod.rewriteBackendUrl('http://192.0.2.30:8080/echo?#h', {
        currentOrigin: 'https://sbx.example',
        portalOrigin: 'https://portal.example',
        nodeId: 'n1',
        targetOrigin: 'http://192.0.2.30:8080',
        baseHref: 'https://sbx.example/',
      }),
      '/echo?#h'
    );
    assert.equal(
      urlMod.rewriteWebSocketTarget('ws://192.0.2.30:8080/ws?', {
        currentOrigin: 'https://sbx.example',
        portalOrigin: 'https://portal.example',
        nodeId: 'n1',
        targetOrigin: 'http://192.0.2.30:8080',
        baseHref: 'https://sbx.example/',
      }),
      '/ws?'
    );
  } finally {
    for (const p of openPorts) {
      try {
        p.onmessage = null;
        p.close();
      } catch {
        // ignore
      }
    }
  }
});
