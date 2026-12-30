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

test('A4-01 & A4-07: PeerSession resets waitingForPasswordBeforePC/joinedAgentPk on offline & ignores duplicate answer', async () => {
  const origWS = globalThis.WebSocket;
  const origPC = globalThis.RTCPeerConnection;
  const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
  const origLS = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');

  const lsStore = new Map();
  const fakeLocalStorage = {
    getItem: (k) => (lsStore.has(k) ? lsStore.get(k) : null),
    setItem: (k, v) => lsStore.set(k, String(v)),
    removeItem: (k) => lsStore.delete(k),
  };

  let lastWS = null;
  let onWsOpenResolve = null;
  let onOfferResolve = null;
  class MockSignalingWS {
    static OPEN = 1;
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      this.sent = [];
      lastWS = this;
      queueMicrotask(() => {
        this.onopen?.();
        const r = onWsOpenResolve;
        onWsOpenResolve = null;
        r?.(this);
      });
    }
    send(data) {
      const parsed = JSON.parse(data);
      this.sent.push(parsed);
      if (parsed.type === 'offer' && onOfferResolve) {
        const r = onOfferResolve;
        onOfferResolve = null;
        r(parsed);
      }
    }
    close() {
      this.readyState = 3;
    }
    deliver(obj) {
      this.onmessage?.({ data: JSON.stringify(obj) });
    }
  }

  let setRemoteDescCount = 0;
  let onSetRemoteDescResolve = null;
  const validOfferSdp = sdpMod.synthesizeSDP(
    {
      fp: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      ice_ufrag: 'ufrag1234',
      ice_pwd: 'password12345678901234567890',
      setup: 'actpass',
      mid: '0',
      sctp_port: 5000,
      max_msg_size: 262144,
      sdp_ver: 2,
    },
    true
  );

  class MockRTCPeerConnection {
    constructor() {
      this.connectionState = 'new';
      this.localDescription = null;
      this.closed = false;
    }
    createDataChannel(label) {
      return { label, readyState: 'connecting', binaryType: 'arraybuffer', close() {} };
    }
    async createOffer() {
      return { type: 'offer', sdp: validOfferSdp };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    async setRemoteDescription() {
      setRemoteDescCount++;
      const r = onSetRemoteDescResolve;
      onSetRemoteDescResolve = null;
      r?.();
    }
    async addIceCandidate() {}
    close() {
      this.closed = true;
    }
  }

  const kp1 = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const pk1Raw = new Uint8Array(await crypto.subtle.exportKey('raw', kp1.publicKey));
  const pk1B64 = cryptoMod.base64UrlEncode(pk1Raw);

  const kp2 = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const pk2Raw = new Uint8Array(await crypto.subtle.exportKey('raw', kp2.publicKey));
  const pk2B64 = cryptoMod.base64UrlEncode(pk2Raw);

  let ps1;
  let ps2;
  try {
    globalThis.WebSocket = MockSignalingWS;
    globalThis.RTCPeerConnection = MockRTCPeerConnection;
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: { origin: 'https://portal.example' },
    });
    Object.defineProperty(globalThis, 'localStorage', {
      configurable: true,
      value: fakeLocalStorage,
    });
    // Part 1 (A4-01): onPeerStatus(!msg.online) clears waitingForPasswordBeforePC & joinedAgentPk:
    const statuses1 = [];
    let authRequiredCalls = 0;
    let onAuthRequiredResolve = null;
    const waitAuthRequired = () =>
      new Promise((r) => {
        onAuthRequiredResolve = r;
      });
    ps1 = new peerSessionMod.PeerSession(
      'node-a401',
      'https://portal.example',
      false,
      '',
      '',
      { customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false },
      {
        onStatus: (st, detail) => statuses1.push({ st, detail }),
        onLog: () => {},
        onAuthRequired: () => {
          authRequiredCalls++;
          const r = onAuthRequiredResolve;
          onAuthRequiredResolve = null;
          r?.();
        },
        onAuthFailed: () => {},
        onKeyMismatch: () => {},
        onAuthenticated: () => {},
        onDisconnected: () => {},
      }
    );
    const ws1Opened = new Promise((r) => {
      onWsOpenResolve = r;
    });
    const firstAuthPrompt = waitAuthRequired();
    const connectP1 = ps1.connect();
    await ws1Opened;
    lastWS.deliver({
      type: 'joined',
      node_id: 'node-a401',
      session_id: 's1',
      online: true,
      agent_pk: pk1B64,
      require_visitor_auth: true,
    });
    await Promise.all([connectP1, firstAuthPrompt]);
    assert.equal(authRequiredCalls, 1, 'initial online agent with auth must prompt for password');

    // Agent goes offline while waiting for password -> must reset waitingForPasswordBeforePC & joinedAgentPk:
    lastWS.deliver({
      type: 'peer_status',
      node_id: 'node-a401',
      online: false,
      agent_pk: '',
      require_visitor_auth: true,
    });
    await assert.rejects(
      () => ps1.submitOwnerPassword('secret-pass'),
      /Agent identity key not yet received/,
      'A4-01: onPeerStatus(!online) must clear joinedAgentPk'
    );

    // Agent returns online -> because waitingForPasswordBeforePC was reset, PeerSession must NOT stay wedged:
    const secondAuthPrompt = waitAuthRequired();
    lastWS.deliver({
      type: 'peer_status',
      node_id: 'node-a401',
      online: true,
      agent_pk: pk2B64,
      require_visitor_auth: true,
    });
    await secondAuthPrompt;
    assert.equal(
      authRequiredCalls,
      2,
      'A4-01: onPeerStatus(!online) must reset waitingForPasswordBeforePC so reconnected agent proceeds'
    );

    // Part 2 (A4-07): answerReceived ignores duplicate signaling answer without tearing down PC:
    const logs2 = [];
    const statuses2 = [];
    let onDupLogResolve = null;
    ps2 = new peerSessionMod.PeerSession(
      'node-a407',
      'https://portal.example',
      false,
      '',
      '',
      { customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false },
      {
        onStatus: (st, detail) => statuses2.push({ st, detail }),
        onLog: (line) => {
          logs2.push(line);
          if (line.includes('Ignoring duplicate signaling answer') && onDupLogResolve) {
            const r = onDupLogResolve;
            onDupLogResolve = null;
            r();
          }
        },
        onAuthRequired: () => {},
        onAuthFailed: () => {},
        onKeyMismatch: () => {},
        onAuthenticated: () => {},
        onDisconnected: () => {},
      }
    );
    const ws2Opened = new Promise((r) => {
      onWsOpenResolve = r;
    });
    const offerSent = new Promise((r) => {
      onOfferResolve = r;
    });
    const connectP2 = ps2.connect();
    await ws2Opened;
    lastWS.deliver({
      type: 'joined',
      node_id: 'node-a407',
      session_id: 's2',
      online: true,
      agent_pk: pk1B64,
      require_visitor_auth: false,
    });
    const [, offerMsg] = await Promise.all([connectP2, offerSent]);
    assert.ok(offerMsg && offerMsg.desc && offerMsg.nonce, 'PeerSession must send structured offer');

    const answerDesc = {
      fp: 'aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899',
      ice_ufrag: 'ansUfrag1',
      ice_pwd: 'answerPassword12345678901234',
      setup: 'active',
      mid: '0',
      sctp_port: 5000,
      max_msg_size: 262144,
      sdp_ver: 2,
    };
    const transcript = sdpMod.encodeAnswerTranscript('node-a407', offerMsg.nonce, offerMsg.desc, answerDesc);
    const sigBytes = new Uint8Array(await crypto.subtle.sign('Ed25519', kp1.privateKey, transcript));
    const sigB64 = cryptoMod.base64UrlEncode(sigBytes);

    // First valid signed answer:
    const remoteDescDone = new Promise((r) => {
      onSetRemoteDescResolve = r;
    });
    lastWS.deliver({
      type: 'answer',
      node_id: 'node-a407',
      session_id: 's2',
      desc: answerDesc,
      pk: pk1B64,
      sig: sigB64,
    });
    await remoteDescDone;
    assert.equal(setRemoteDescCount, 1, 'first valid answer must call setRemoteDescription once');
    assert.ok(ps2.getPeerConnection(), 'PC must remain open after valid answer');

    // Duplicate answer with mismatched pk & invalid sig: MUST be ignored cleanly (NOT tear down PC or emit error)!
    const dupIgnored = new Promise((r) => {
      onDupLogResolve = r;
    });
    lastWS.deliver({
      type: 'answer',
      node_id: 'node-a407',
      session_id: 's2',
      desc: answerDesc,
      pk: pk2B64,
      sig: cryptoMod.base64UrlEncode(new Uint8Array(64)),
    });
    await dupIgnored;
    assert.equal(setRemoteDescCount, 1, 'A4-07: duplicate answer must not re-apply setRemoteDescription');
    assert.ok(ps2.getPeerConnection(), 'A4-07: duplicate answer must NOT tear down live PeerConnection');
    assert.equal(
      statuses2.some((s) => s.st === 'error'),
      false,
      `A4-07: duplicate answer must NOT emit error status, got: ${JSON.stringify(statuses2)}`
    );
    assert.ok(
      logs2.some((l) => l.includes('Ignoring duplicate signaling answer')),
      'A4-07: duplicate answer must be logged and ignored'
    );
  } finally {
    ps1?.destroy();
    ps2?.destroy();
    globalThis.WebSocket = origWS;
    if (origPC === undefined) delete globalThis.RTCPeerConnection;
    else globalThis.RTCPeerConnection = origPC;
    if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
    else delete globalThis.location;
    if (origLS) Object.defineProperty(globalThis, 'localStorage', origLS);
    else delete globalThis.localStorage;
  }
});

test('A2-03: TS TunnelBridge applies cookieDeltas on non-101 WS responses before early return', async () => {
  const callbackDeltas = [];
  const bridgePortMsgs = [];
  const wsPortMsgs = [];

  const mux = new muxMod.PoolMux(1, {});
  const bridgeCh = new MessageChannel();
  const wsCh = new MessageChannel();
  const bridge = new bridgeMod.TunnelBridge({
    onCookieDeltas: (deltas) => callbackDeltas.push(...deltas),
  });

  try {
    const fakeCtrlDC = { readyState: 'open', bufferedAmount: 0, send() {}, close() {} };
    let openedStreamId = 0;
    const fakeLaneDC = {
      readyState: 'open',
      bufferedAmount: 0,
      send(buf) {
        const f = frameMod.decodeFrame(new Uint8Array(buf));
        if (f.type === frameMod.FrameType.HEADERS && openedStreamId === 0) {
          openedStreamId = f.streamId;
          // Respond with HTTP 401 (non-101) carrying authoritative rollback/set cookieDeltas:
          const respTLV = tlvMod.encodeResponseHeaders({
            status: 401,
            headers: [],
            cookieDeltas: [
              { op: tlvMod.CookieOp.DEL, name: 'sid', value: '', path: '/', expiresMs: 0 },
              { op: tlvMod.CookieOp.SET, name: 'ws_err', value: 'unauth', path: '/', expiresMs: 0 },
            ],
          });
          const respFrame = frameMod.encodeFrame(
            openedStreamId,
            frameMod.FrameType.HEADERS,
            frameMod.FrameFlag.FIN,
            respTLV
          );
          queueMicrotask(() => fakeLaneDC.onmessage({ data: respFrame.buffer }));
        }
      },
      close() {},
    };

    mux.attachControlDC(fakeCtrlDC);
    mux.attachLaneDC(0, fakeLaneDC);
    bridge.attachBridgePort(bridgeCh.port1);
    bridge.setContext(
      mux,
      'https://sbx-a203.sandbox.example',
      { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080', sameSiteMode: false },
      null
    );

    const bridgeDeltaReceived = new Promise((resolve) => {
      bridgeCh.port2.onmessage = (ev) => {
        bridgePortMsgs.push(ev.data);
        if (ev.data?.type === 'BRIDGE_COOKIE_DELTAS') resolve();
      };
    });
    const wsErrorReceived = new Promise((resolve) => {
      wsCh.port1.onmessage = (ev) => {
        wsPortMsgs.push(ev.data);
        if (ev.data?.type === 'WS_ERROR') resolve();
      };
    });

    await bridge.handleWsOpen(
      {
        type: 'TUNNEL_WS_OPEN',
        wsId: 'ws-non101',
        tabId: 'tab-1',
        target: '/ws',
        protocols: [],
      },
      wsCh.port2
    );
    await Promise.all([bridgeDeltaReceived, wsErrorReceived]);

    assert.equal(wsPortMsgs.length, 1);
    assert.equal(wsPortMsgs[0].type, 'WS_ERROR');
    assert.match(wsPortMsgs[0].message, /HTTP 401/);
    assert.deepEqual(callbackDeltas, [
      { op: 'del', name: 'sid', path: '/' },
      { op: 'set', name: 'ws_err', value: 'unauth', path: '/' },
    ]);
    const bridgeMsg = bridgePortMsgs.find((m) => m.type === 'BRIDGE_COOKIE_DELTAS');
    assert.ok(bridgeMsg, 'A2-03: non-101 WS cookieDeltas must be pushed over bridgePort before early return');
    assert.deepEqual(bridgeMsg.deltas, callbackDeltas);
  } finally {
    bridge.destroy();
    mux.close();
    bridgeCh.port1.close();
    bridgeCh.port2.close();
    wsCh.port1.close();
    wsCh.port2.close();
  }
});

test('A3-05 & A3-10: object_embed_patch replaceChild migration/rollback, HTML namespace guard & recursive ShadowRoot discovery', async () => {
  const swOrigin = 'https://sbx-a305.sandbox.example';
  const origDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
  const origWin = globalThis.window;
  const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
  const origMO = Object.getOwnPropertyDescriptor(globalThis, 'MutationObserver');
  const origObjCtor = Object.getOwnPropertyDescriptor(globalThis, 'HTMLObjectElement');
  const origEmbCtor = Object.getOwnPropertyDescriptor(globalThis, 'HTMLEmbedElement');
  const origElCtor = Object.getOwnPropertyDescriptor(globalThis, 'Element');

  const makeMockEl = (tagName, attrs = {}, namespaceURI = 'http://www.w3.org/1999/xhtml', onAttrSet = null) => {
    const attrMap = new Map(Object.entries(attrs));
    const el = {
      tagName: tagName.toUpperCase(),
      namespaceURI,
      isConnected: true,
      parentNode: null,
      shadowRoot: null,
      getAttribute(k) {
        return attrMap.has(k) ? attrMap.get(k) : null;
      },
      getAttributeNS(_ns, k) {
        return attrMap.has(k) ? attrMap.get(k) : null;
      },
      setAttribute(k, v) {
        attrMap.set(k, String(v));
        onAttrSet?.(k, String(v));
      },
      setAttributeNS(_ns, k, v) {
        attrMap.set(k, String(v));
        onAttrSet?.(k, String(v));
      },
      removeAttribute(k) {
        attrMap.delete(k);
      },
      removeAttributeNS(_ns, k) {
        attrMap.delete(k);
      },
      cloneNode() {
        return makeMockEl(tagName, Object.fromEntries(attrMap.entries()), namespaceURI, onAttrSet);
      },
      querySelectorAll() {
        return [];
      },
    };
    return el;
  };

  let handle;
  try {
    const observedTargets = [];
    let moCallback = null;
    class FakeMO {
      constructor(cb) {
        moCallback = cb;
      }
      observe(target) {
        observedTargets.push(target);
      }
      disconnect() {}
      takeRecords() {
        return [];
      }
    }

    let markSwapDone;
    const swapDone = new Promise((r) => {
      markSwapDone = r;
    });
    let markClearSwapDone;
    const clearSwapDone = new Promise((r) => {
      markClearSwapDone = r;
    });
    let markThrowRevoked;
    const throwRevoked = new Promise((r) => {
      markThrowRevoked = r;
    });
    let markNestedApplied;
    const nestedApplied = new Promise((r) => {
      markNestedApplied = r;
    });

    // 1. A3-05: replaceChild pre-swap migration (both tracking maps & appliedAttrVal) & rollback on throw:
    const swapParent = {
      children: [],
      replaceCalls: 0,
      replaceChild(newChild, oldChild) {
        this.replaceCalls++;
        const idx = this.children.indexOf(oldChild);
        if (idx >= 0) this.children[idx] = newChild;
        newChild.parentNode = this;
        oldChild.parentNode = null;
        oldChild.isConnected = false;
        // Re-entrant synchronous scan of `newChild` during replaceChild MUST see migrated
        // appliedAttrVal and preserve the new blob (never revoke it prematurely):
        handle.scan(newChild);
        markSwapDone();
        return oldChild;
      },
    };

    const okObj = makeMockEl('object', { data: '/good.pdf' });
    okObj.parentNode = swapParent;
    swapParent.children.push(okObj);

    // Second swap element proves `states.set(clone, entry)` happened BEFORE replaceChild:
    // clearing `newChild`'s `data` attr and re-scanning synchronously inside replaceChild MUST
    // immediately revoke `newChild`'s blob (would leak if migration happened after replaceChild!).
    const clearSwapParent = {
      children: [],
      revokedDuringSwap: 0,
      replaceChild(newChild, oldChild) {
        const idx = this.children.indexOf(oldChild);
        if (idx >= 0) this.children[idx] = newChild;
        newChild.parentNode = this;
        oldChild.parentNode = null;
        oldChild.isConnected = false;
        const beforeRevokes = revokedBlobs.length;
        newChild.removeAttribute('data');
        handle.scan(newChild);
        this.revokedDuringSwap = revokedBlobs.length - beforeRevokes;
        markClearSwapDone();
        return oldChild;
      },
    };
    const clearDuringSwapObj = makeMockEl('object', { data: '/clear-during-swap.pdf' });
    clearDuringSwapObj.parentNode = clearSwapParent;
    clearSwapParent.children.push(clearDuringSwapObj);

    const throwParent = {
      children: [],
      shouldThrow: true,
      replaceCalls: 0,
      replaceChild(newChild, oldChild) {
        this.replaceCalls++;
        if (this.shouldThrow) {
          throw new Error('replaceChild boom');
        }
        const idx = this.children.indexOf(oldChild);
        if (idx >= 0) this.children[idx] = newChild;
        newChild.parentNode = this;
        oldChild.parentNode = null;
        oldChild.isConnected = false;
        return oldChild;
      },
    };
    const throwObj = makeMockEl('object', { data: '/fail-swap.pdf' });
    throwObj.parentNode = throwParent;
    throwParent.children.push(throwObj);

    // 2. A3-10: non-HTML namespace <object> & deeply nested ShadowRoot (document -> outerHost.sr1 -> innerHost.sr2):
    const svgObjTop = makeMockEl('object', { data: '/svg-top.pdf' }, 'http://www.w3.org/2000/svg');
    const nestedHtmlObj = makeMockEl(
      'object',
      { data: '/nested-shadow.pdf' },
      'http://www.w3.org/1999/xhtml',
      (k, v) => {
        if (k === 'data' && v.startsWith('blob:')) markNestedApplied();
      }
    );
    const nestedSvgObj = makeMockEl('object', { data: '/nested-svg.pdf' }, 'http://www.w3.org/2000/svg');

    const innerShadow = {
      querySelectorAll(sel) {
        if (sel === 'object, embed') return [nestedHtmlObj, nestedSvgObj];
        if (sel === '*') return [nestedHtmlObj, nestedSvgObj];
        return [];
      },
    };
    const innerHost = makeMockEl('div');
    innerHost.shadowRoot = innerShadow;

    const outerShadow = {
      querySelectorAll(sel) {
        if (sel === 'object, embed') return [];
        if (sel === '*') return [innerHost];
        return [];
      },
    };
    const outerHost = makeMockEl('div');
    outerHost.shadowRoot = outerShadow;

    const fakeDoc = {
      readyState: 'complete',
      baseURI: `${swOrigin}/`,
      documentElement: null,
      addEventListener() {},
      removeEventListener() {},
      querySelectorAll(sel) {
        if (sel === 'object, embed') return [okObj, clearDuringSwapObj, throwObj, svgObjTop];
        if (sel === '*') return [okObj, clearDuringSwapObj, throwObj, svgObjTop, outerHost];
        return [];
      },
    };
    fakeDoc.documentElement = fakeDoc;

    Object.defineProperty(globalThis, 'document', { configurable: true, value: fakeDoc });
    globalThis.window = { addEventListener() {}, removeEventListener() {} };
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: { origin: swOrigin, href: `${swOrigin}/` },
    });
    Object.defineProperty(globalThis, 'MutationObserver', { configurable: true, value: FakeMO });
    Object.defineProperty(globalThis, 'HTMLObjectElement', { configurable: true, value: undefined });
    Object.defineProperty(globalThis, 'HTMLEmbedElement', { configurable: true, value: undefined });
    Object.defineProperty(globalThis, 'Element', { configurable: true, value: undefined });

    let blobSeq = 0;
    const createdBlobs = [];
    const revokedBlobs = [];
    const fetchedUrls = [];
    let onNextRevoke = null;
    let slowFetchHook = null;

    handle = objPatchMod.installObjectEmbedPatch(
      {
        nodeId: 'n1',
        portalOrigin: 'https://portal.example',
        backendOrigin: 'http://192.0.2.1:8080',
        initCookies: [],
      },
      {
        needsParserFallbackClone: true,
        fetchImpl: async (url, init) => {
          fetchedUrls.push(String(url));
          if (slowFetchHook) {
            await slowFetchHook(String(url), init);
          }
          const bytes = new Uint8Array([0x25, 0x50, 0x44, 0x46]); // "%PDF" (4 bytes)
          return {
            ok: true,
            type: 'basic',
            url: String(url),
            headers: new Headers({ 'content-type': 'application/pdf' }),
            body: null,
            arrayBuffer: async () => bytes.buffer.slice(0),
          };
        },
        createObjectURL: () => {
          const u = `blob:${swOrigin}/obj-${++blobSeq}`;
          createdBlobs.push(u);
          return u;
        },
        revokeObjectURL: (u) => {
          revokedBlobs.push(u);
          if (revokedBlobs.length >= 2) markThrowRevoked();
          if (onNextRevoke) {
            const cb = onNextRevoke;
            onNextRevoke = null;
            cb(u);
          }
        },
      }
    );

    await Promise.all([swapDone, clearSwapDone, throwRevoked, nestedApplied]);
    await Promise.resolve();

    // A3-10 assertions: HTML namespace guard & recursive ShadowRoot discovery:
    assert.ok(observedTargets.includes(outerShadow), 'A3-10: outer ShadowRoot must be observed');
    assert.ok(observedTargets.includes(innerShadow), 'A3-10: nested inner ShadowRoot must be recursively discovered & observed');
    assert.ok(fetchedUrls.includes(`${swOrigin}/nested-shadow.pdf`), 'A3-10: HTML <object> inside nested ShadowRoot must be fetched');
    assert.equal(fetchedUrls.includes(`${swOrigin}/svg-top.pdf`), false, 'A3-10: non-HTML namespace <object> must be ignored');
    assert.equal(fetchedUrls.includes(`${swOrigin}/nested-svg.pdf`), false, 'A3-10: non-HTML namespace <object> in ShadowRoot must be ignored');
    assert.ok(nestedHtmlObj.getAttribute('data')?.startsWith(`blob:${swOrigin}/obj-`));

    // A3-05 assertions: pre-swap migration (both tracking maps & appliedAttrVal) and rollback on throw:
    assert.equal(swapParent.replaceCalls, 1);
    assert.equal(
      clearSwapParent.revokedDuringSwap,
      1,
      'A3-05: clone must be migrated into states BEFORE replaceChild so synchronous mutation revokes its blob'
    );
    const swappedClone = swapParent.children[0];
    assert.notEqual(swappedClone, okObj);
    assert.ok(swappedClone.getAttribute('data')?.startsWith(`blob:${swOrigin}/obj-`));

    // clearDuringSwapObj (1) + throwObj's failed replaceChild (1) = 2 blobs immediately revoked;
    // okObj's swappedClone (survived re-entrant scan!) + nestedHtmlObj (4 bytes each = 8 bytes) remain active:
    assert.equal(revokedBlobs.length, 2, 'A3-05: cleared-during-swap + failed replaceChild must immediately revoke both blobs');
    assert.equal(handle.getActiveBlobCount(), 2, 'A3-05: re-entrant scan during replaceChild must preserve swappedClone blob');
    assert.equal(handle.getLiveBlobBytes(), 8);

    // Recovering throwObj on a new URL after rollback MUST STILL take the replaceChild path
    // (proving blinkFallbackLatched & states rolled back cleanly onto throwObj):
    throwParent.shouldThrow = false;
    let markRetryDone;
    const retryDone = new Promise((r) => {
      markRetryDone = r;
    });
    const origRetryReplace = throwParent.replaceChild.bind(throwParent);
    throwParent.replaceChild = (n, o) => {
      const r = origRetryReplace(n, o);
      markRetryDone();
      return r;
    };
    throwObj.setAttribute('data', '/recovered-after-rollback.pdf');
    handle.scan(fakeDoc);
    await retryDone;
    await Promise.resolve();
    assert.equal(throwParent.replaceCalls, 2, 'A3-05: rolled-back throwObj must preserve blinkFallbackLatched and retry replaceChild');
    assert.notEqual(throwParent.children[0], throwObj);
    assert.equal(handle.getActiveBlobCount(), 3);
    assert.equal(handle.getLiveBlobBytes(), 12);

    // Polish check (prevSourceUrl rollback): if a previously loaded element (/prev-a.pdf) switches to /prev-b.pdf
    // and replaceChild throws, entry.sourceUrl MUST roll back to /prev-a.pdf so retrying /prev-b.pdf fetches /prev-b.pdf
    // instead of misidentifying it as already loaded with stale blobA!
    {
      let onPrevBlobApplied = null;
      const prevEl = makeMockEl('object', { data: '/prev-a.pdf' }, 'http://www.w3.org/1999/xhtml', (k, v) => {
        if (k === 'data' && String(v).startsWith('blob:')) {
          onPrevBlobApplied?.(String(v));
        }
      });
      const aLoaded = new Promise((r) => {
        onPrevBlobApplied = r;
      });
      handle.scan(prevEl);
      const blobA = await aLoaded;
      assert.ok(blobA.startsWith(`blob:${swOrigin}/obj-`));

      // Now attach prevEl to a parent whose replaceChild throws on the /prev-b.pdf switch:
      let markPrevSwapDone;
      const prevSwapDone = new Promise((r) => {
        markPrevSwapDone = r;
      });
      const prevParent = {
        children: [prevEl],
        shouldThrow: true,
        replaceChild(newChild, oldChild) {
          if (this.shouldThrow) {
            throw new Error('replaceChild boom on /prev-b.pdf');
          }
          const idx = this.children.indexOf(oldChild);
          if (idx >= 0) this.children[idx] = newChild;
          newChild.parentNode = this;
          oldChild.parentNode = null;
          oldChild.isConnected = false;
          markPrevSwapDone(newChild);
          return oldChild;
        },
      };
      prevEl.parentNode = prevParent;

      const fetchesBeforeFailB = fetchedUrls.filter((u) => u.endsWith('/prev-b.pdf')).length;
      const failBRevoked = new Promise((resolve) => {
        onNextRevoke = resolve;
      });
      prevEl.setAttribute('data', '/prev-b.pdf');
      moCallback([{ type: 'attributes', target: prevEl, attributeName: 'data' }]);
      await failBRevoked;
      assert.equal(
        fetchedUrls.filter((u) => u.endsWith('/prev-b.pdf')).length,
        fetchesBeforeFailB + 1,
        'initial /prev-b.pdf fetch must have run'
      );

      // Now allow replaceChild and retry /prev-b.pdf via attribute mutation:
      // MUST fetch /prev-b.pdf again and apply a fresh blobB (NOT re-apply stale blobA!).
      prevParent.shouldThrow = false;
      prevEl.setAttribute('data', '/prev-b.pdf');
      moCallback([{ type: 'attributes', target: prevEl, attributeName: 'data' }]);
      const swappedPrev = await prevSwapDone;
      await Promise.resolve();
      const blobB = swappedPrev.getAttribute('data');
      assert.notEqual(
        blobB,
        blobA,
        'A3-05: retrying /prev-b.pdf after replaceChild rollback must apply a fresh blob (not stale blobA)'
      );
      assert.equal(
        fetchedUrls.filter((u) => u.endsWith('/prev-b.pdf')).length,
        fetchesBeforeFailB + 2,
        'A3-05: entry.sourceUrl rollback must prevent false-positive same-URL short-circuit on retry'
      );

      // Deeper rollback check (blobSourceUrl across aborted intermediate fetch):
      // Load /inter-a.pdf -> start slow /inter-b.pdf -> switch to /inter-c.pdf (aborts /inter-b.pdf,
      // replaceChild throws) -> retry /inter-b.pdf MUST fetch /inter-b.pdf fresh (never reuse /inter-a.pdf blob!).
      let onInterApplied = null;
      const interEl = makeMockEl('object', { data: '/inter-a.pdf' }, 'http://www.w3.org/1999/xhtml', (k, v) => {
        if (k === 'data' && String(v).startsWith('blob:')) {
          onInterApplied?.(String(v));
        }
      });
      const interALoaded = new Promise((r) => {
        onInterApplied = r;
      });
      handle.scan(interEl);
      const interBlobA = await interALoaded;
      assert.ok(interBlobA.startsWith(`blob:${swOrigin}/obj-`));

      let markInterSwapDone;
      const interSwapDone = new Promise((r) => {
        markInterSwapDone = r;
      });
      const interParent = {
        children: [interEl],
        shouldThrow: true,
        replaceChild(newChild, oldChild) {
          if (this.shouldThrow) {
            throw new Error('replaceChild boom on /inter-c.pdf');
          }
          const idx = this.children.indexOf(oldChild);
          if (idx >= 0) this.children[idx] = newChild;
          newChild.parentNode = this;
          oldChild.parentNode = null;
          oldChild.isConnected = false;
          markInterSwapDone(newChild);
          return oldChild;
        },
      };
      interEl.parentNode = interParent;

      let interBSlowCount = 0;
      slowFetchHook = async (url, init) => {
        if (url.endsWith('/inter-b.pdf') && interBSlowCount === 0) {
          interBSlowCount++;
          await new Promise((_res, rej) => {
            init?.signal?.addEventListener('abort', () => rej(new DOMException('aborted', 'AbortError')), {
              once: true,
            });
          });
        }
      };
      try {
        interEl.setAttribute('data', '/inter-b.pdf');
        moCallback([{ type: 'attributes', target: interEl, attributeName: 'data' }]);
        await Promise.resolve();

        const interCRevoked = new Promise((resolve) => {
          onNextRevoke = resolve;
        });
        interEl.setAttribute('data', '/inter-c.pdf');
        moCallback([{ type: 'attributes', target: interEl, attributeName: 'data' }]);
        await interCRevoked;

        interParent.shouldThrow = false;
        const interBFetchesBefore = fetchedUrls.filter((u) => u.endsWith('/inter-b.pdf')).length;
        assert.equal(interBFetchesBefore, 1, 'initial slow /inter-b.pdf fetch must have started before abort');
        interEl.setAttribute('data', '/inter-b.pdf');
        moCallback([{ type: 'attributes', target: interEl, attributeName: 'data' }]);
        const swappedInter = await interSwapDone;
        await Promise.resolve();
        const interBlobB = swappedInter.getAttribute('data');
        assert.notEqual(
          interBlobB,
          interBlobA,
          'A3-05: aborted /inter-b.pdf -> throwing /inter-c.pdf rollback must NOT misidentify /inter-b.pdf as loaded with stale /inter-a.pdf blob'
        );
        assert.equal(
          fetchedUrls.filter((u) => u.endsWith('/inter-b.pdf')).length,
          interBFetchesBefore + 1,
          'A3-05: retrying /inter-b.pdf after aborted intermediate fetch + throwing /inter-c.pdf must re-fetch /inter-b.pdf'
        );
      } finally {
        slowFetchHook = null;
      }
    }

    // cleanupAll must revoke ALL live migrated blobs cleanly:
    handle.cleanupAll();
    assert.equal(handle.getActiveBlobCount(), 0);
    assert.equal(handle.getLiveBlobBytes(), 0);
    assert.equal(revokedBlobs.length, createdBlobs.length, 'all created blob URLs must be revoked cleanly');
  } finally {
    handle?.cleanupAll();
    if (origDoc) Object.defineProperty(globalThis, 'document', origDoc);
    else delete globalThis.document;
    if (origWin === undefined) delete globalThis.window;
    else globalThis.window = origWin;
    if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
    else delete globalThis.location;
    if (origMO) Object.defineProperty(globalThis, 'MutationObserver', origMO);
    else delete globalThis.MutationObserver;
    if (origObjCtor) Object.defineProperty(globalThis, 'HTMLObjectElement', origObjCtor);
    else delete globalThis.HTMLObjectElement;
    if (origEmbCtor) Object.defineProperty(globalThis, 'HTMLEmbedElement', origEmbCtor);
    else delete globalThis.HTMLEmbedElement;
    if (origElCtor) Object.defineProperty(globalThis, 'Element', origElCtor);
    else delete globalThis.Element;
  }
});

test('A3-09: postCookieMutationToSW FIFO serialization, applied:false retention & HTTPS secure attribute retention', async () => {
  const origWin = globalThis.window;
  const origDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
  const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');

  const runScenario = async (isSecureTarget) => {
    const fakeDoc = {};
    const fakeWin = {
      document: fakeDoc,
      cookieStore: undefined,
      addEventListener() {},
      removeEventListener() {},
    };
    globalThis.window = fakeWin;
    Object.defineProperty(globalThis, 'document', { configurable: true, value: fakeDoc });
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: {
        origin: 'https://sbx-a309.sandbox.example',
        hostname: 'sbx-a309.sandbox.example',
        protocol: 'https:',
        pathname: '/',
        href: 'https://sbx-a309.sandbox.example/',
      },
    });

    const posted = [];
    let onPostWaiter = null;
    const waitPostedCount = (n) =>
      posted.length >= n
        ? Promise.resolve()
        : new Promise((r) => {
            onPostWaiter = { n, r };
          });
    let controller = null;
    let resolveReady;
    const readyPromise = new Promise((r) => {
      resolveReady = r;
    });
    const mockSw = {
      postMessage(msg, transfer) {
        posted.push({ msg, ackPort: transfer?.[0] || null });
        if (onPostWaiter && posted.length >= onPostWaiter.n) {
          const w = onPostWaiter;
          onPostWaiter = null;
          w.r();
        }
      },
    };
    const swHandle = {
      getController: () => controller,
      getReady: () => readyPromise,
      addMessageListener: () => {},
    };

    const state = cookiePatchMod.installCookiePatch(
      {
        nodeId: 'n1',
        portalOrigin: 'https://portal.example',
        backendOrigin: isSecureTarget ? 'https://192.0.2.1:8443' : 'http://192.0.2.1:8080',
        cookieSecureContext: isSecureTarget,
        initCookies: [{ op: 'set', name: 'sec_tok', value: 'orig', path: '/', secure: true }],
      },
      swHandle,
      () => {}
    );

    return { fakeWin, fakeDoc, state, posted, waitPostedCount, setController: (c) => (controller = c), resolveReady, mockSw };
  };

  try {
    // 1. HTTPS secure context: serialization, applied:false rollback/retention, and Secure flag retention:
    const s1 = await runScenario(true);

    // Mutation #1 runs while getController() === null -> queues behind swPostQueue awaiting getReady():
    s1.fakeDoc.cookie = 'm1=v1; Path=/';
    // Controller appears BEFORE getReady() resolves!
    s1.setController(s1.mockSw);
    // Mutation #2 MUST serialize behind Mutation #1 on swPostQueue (not overtake synchronously!):
    s1.fakeDoc.cookie = 'm2=v2; Path=/';
    assert.equal(s1.posted.length, 0, 'A3-09: mutation #2 must wait behind in-flight swPostQueue instead of overtaking #1');

    // Overwrite existing secure cookie WITHOUT specifying Secure attribute -> MUST retain secure: true!
    s1.fakeDoc.cookie = 'sec_tok=updated; Path=/';

    const allThreePosted = s1.waitPostedCount(3);
    s1.resolveReady({ active: s1.mockSw });
    await allThreePosted;

    assert.equal(s1.posted.length, 3);
    assert.deepEqual(
      s1.posted.map((p) => [p.msg.seq, p.msg.mutations[0].name]),
      [
        [1, 'm1'],
        [2, 'm2'],
        [3, 'sec_tok'],
      ],
      'A3-09: postCookieMutationToSW must preserve strict FIFO sequence order'
    );
    assert.equal(
      s1.posted[2].msg.mutations[0].secure,
      true,
      'A3-09: overwriting existing Secure cookie on HTTPS target without Secure attr must retain secure: true'
    );
    const storedSec = await s1.fakeWin.cookieStore.get('sec_tok');
    assert.equal(storedSec?.value, 'updated');
    assert.equal(storedSec?.secure, true);

    // Reply applied:false for seq 1 (must stay in unsyncedMuts!) and applied:true for seq 2 & 3 (must be pruned!):
    s1.posted[0].ackPort.postMessage({ applied: false });
    s1.posted[1].ackPort.postMessage({ applied: true });
    s1.posted[2].ackPort.postMessage({ ok: true });
    // MessagePort messages deliver on the macrotask queue; flush with a paired MessageChannel fence:
    await new Promise((resolve) => {
      const fence = new MessageChannel();
      fence.port1.onmessage = () => {
        fence.port1.close();
        fence.port2.close();
        resolve();
      };
      fence.port2.postMessage(null);
    });
    const remaining = s1.state.getUnsyncedMutationsPayload().list;
    assert.deepEqual(
      remaining.map((m) => m.name),
      ['m1'],
      'A3-09: applied:false must retain mutation in unsyncedMuts while applied:true/ok prunes it'
    );
    for (const p of s1.posted) p.ackPort?.close();

    // 2. Non-secure target context: overwriting existing secure:true cookie MUST be rejected:
    const s2 = await runScenario(false);
    s2.setController(s2.mockSw);
    s2.fakeDoc.cookie = 'sec_tok=downgraded; Path=/';
    assert.equal(s2.posted.length, 0, 'A3-09: non-secure context must refuse overwriting Secure cookie');
    assert.equal((await s2.fakeWin.cookieStore.get('sec_tok'))?.value, 'orig');
  } finally {
    if (origWin === undefined) delete globalThis.window;
    else globalThis.window = origWin;
    if (origDoc) Object.defineProperty(globalThis, 'document', origDoc);
    else delete globalThis.document;
    if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
    else delete globalThis.location;
  }
});
