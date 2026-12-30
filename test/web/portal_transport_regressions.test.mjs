import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop } from './_helpers.mjs';

const [
  fetchMod,
  sessionRegMod,
  cookieSyncMod,
  patchMod,
  cryptoMod,
  configMod,
  authClientMod,
  muxMod,
  frameMod,
  tlvMod,
] = await Promise.all([
  loadTsModule('web/src/sw/fetch_router.ts'),
  loadTsModule('web/src/sw/session_registry.ts'),
  loadTsModule('web/src/sw/cookie_sync.ts'),
  loadTsModule('web/src/patch/ws_patch.ts'),
  loadTsModule('web/src/shared/crypto.ts'),
  loadTsModule('web/src/portal/core/config.ts'),
  loadTsModule('web/src/portal/core/auth_client.ts'),
  loadTsModule('web/src/protocol/mux.ts'),
  loadTsModule('web/src/protocol/frame.ts'),
  loadTsModule('web/src/protocol/tlv.ts'),
]);

test('Chief-Architect Audit Regressions: WSStream credit deadlock (P0-4), close ordering (P2-2), SW eviction reload (P1-5), multi-tab -dir (P1-6), CSP default-src none (P2-1), Cookie broadcast (P1-4), Ed25519 NotSupportedError (P2-3), CAP_RESP.revoked (P3-1)', async () => {
  const [cookiePatchMod, fetchPatchMod] = await Promise.all([
    loadTsModule('web/src/patch/cookie_patch.ts'),
    loadTsModule('web/src/patch/fetch_xhr_patch.ts'),
  ]);

  const makeFakeDC = (onSend) => ({
    readyState: 'open',
    bufferedAmount: 0,
    bufferedAmountLowThreshold: 0,
    onbufferedamountlow: null,
    onmessage: null,
    onopen: null,
    onclose: null,
    onerror: null,
    send(data) {
      onSend(data instanceof Uint8Array ? data : new Uint8Array(data));
    },
    close() {
      this.readyState = 'closed';
    },
  });

  // 1. P0-4: WSStream MUST flush deferred credit for in-progress asmChunks when onMessage() attaches.
  {
    const sentFrames = [];
    const laneDC = makeFakeDC((raw) => sentFrames.push(frameMod.decodeFrame(raw)));
    const mux = new muxMod.PoolMux(1);
    mux.attachControlDC(makeFakeDC(() => {}));
    mux.attachLaneDC(0, laneDC);

    const wsReq = tlvMod.encodeRequestHeaders({ kind: tlvMod.StreamKind.WS, method: 'GET', target: '/ws', headers: [] });
    const wsStream = await mux.openWSStream(wsReq);
    const resp101 = tlvMod.encodeResponseHeaders({ status: 101, headers: [] });
    laneDC.onmessage({ data: frameMod.encodeFrame(wsStream.streamId, frameMod.FrameType.HEADERS, 0, resp101) });
    await wsStream.waitResponseHeaders();

    // Msg 1 arrives while msgCb === null, then 512 KiB partial Msg 2 arrives before onMessage() is attached.
    laneDC.onmessage({
      data: frameMod.encodeFrame(
        wsStream.streamId,
        frameMod.FrameType.WS_TEXT,
        frameMod.FrameFlag.MSG_FIN,
        new TextEncoder().encode('msg1')
      ),
    });
    const chunk16k = new Uint8Array(16384).fill(0x41);
    for (let i = 0; i < 32; i++) {
      laneDC.onmessage({
        data: frameMod.encodeFrame(wsStream.streamId, frameMod.FrameType.WS_BINARY, 0, chunk16k),
      });
    }
    sentFrames.length = 0;
    const delivered = [];
    wsStream.onMessage((ev) => delivered.push(ev));
    const credited = sentFrames
      .filter((f) => f.type === frameMod.FrameType.CREDIT)
      .reduce((acc, f) => acc + frameMod.decodeCreditPayload(f.payload), 0);
    assert.equal(delivered.length, 1);
    // 4 bytes from msg1 (below threshold earlier) + 512 KiB deferred from partial msg2 = 524292 exact!
    assert.equal(credited, 512 * 1024 + 4, 'P0-4: onMessage() must flush exact deferred asmChunks credit immediately');
    mux.close();
  }

  // 2. P2-2: WSStream.close() MUST serialize after in-flight multi-chunk sendMessage().
  {
    const sentFrames = [];
    const laneDC = makeFakeDC((raw) => sentFrames.push(frameMod.decodeFrame(raw)));
    const mux = new muxMod.PoolMux(1);
    mux.attachControlDC(makeFakeDC(() => {}));
    mux.attachLaneDC(0, laneDC);

    const wsReq = tlvMod.encodeRequestHeaders({ kind: tlvMod.StreamKind.WS, method: 'GET', target: '/ws', headers: [] });
    const wsStream = await mux.openWSStream(wsReq);
    sentFrames.length = 0;

    laneDC.bufferedAmount = 1024 * 1024;
    const sendPromise = wsStream.sendMessage(new Uint8Array(64 * 1024).fill(0x55));
    wsStream.close(1000, 'bye');
    laneDC.bufferedAmount = 0;
    if (laneDC.onbufferedamountlow) laneDC.onbufferedamountlow();
    await sendPromise;
    await flushEventLoop();

    const types = sentFrames.map((f) => f.type);
    const binIdx = types.indexOf(frameMod.FrameType.WS_BINARY);
    const closeIdx = types.indexOf(frameMod.FrameType.WS_CLOSE);
    assert.ok(binIdx >= 0, 'P2-2: in-flight WS_BINARY chunks must be transmitted before WS_CLOSE');
    assert.ok(closeIdx > binIdx, `P2-2: WS_CLOSE must follow WS_BINARY (got ${JSON.stringify(types)})`);
    mux.close();
  }

  // 3. P2-1 & Round 8 A1: rewriteUpstreamCsp("default-src 'none'") MUST NOT relax default-src or script-src-elem to 'self'.
  {
    const res = fetchMod.rewriteUpstreamCsp("default-src 'none'", {
      swOrigin: 'https://sbx-1.sandbox.example',
    });
    assert.equal(
      res.policy,
      "default-src 'none'; script-src-elem https://sbx-1.sandbox.example/__p2p_gw__/boot.js https://sbx-1.sandbox.example/__p2p_gw__/assets/patch.js",
      'A1: default-src none must stay none and permit ONLY exact gateway script URLs (never self)'
    );
    assert.ok(!res.policy.includes("'self'"), 'A1: default-src none rewrite must never inject self');
  }

  // 4. R1 / P2-10: Unbound iframe navigation fails closed uniformly even with multiple static `-dir` tabs;
  //    each bound tab routes deterministically to its own session (even across DIFFERENT static nodes!).
  {
    const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
    const mkPort = () => ({ postMessage() {}, close() {}, onmessage: null });
    reg.attachPort('tab-1', 'https://portal.example', { nodeId: 'docs', backendOrigin: 'http://static.invalid', isStaticMode: true }, mkPort());
    reg.attachPort('tab-2', 'https://portal.example', { nodeId: 'other-docs', backendOrigin: 'http://static.invalid', isStaticMode: true }, mkPort());
    const unboundStatic = fetchMod.authorizeFetchRequest(reg, {
      clientId: '',
      resultingClientId: 'r-1',
      replacesClientId: '',
      mode: 'navigate',
      destination: 'iframe',
      method: 'GET',
      referrer: '',
      secFetchSite: 'same-origin',
      swOrigin: 'https://sbx.example',
    });
    assert.equal(unboundStatic.allowed, false, 'R1: unbound static iframe must fail closed with no SW fallback hole');

    reg.bindClient('c-tab-1', 'tab-1', true);
    reg.bindClient('c-tab-2', 'tab-2', true);
    const authTab2 = fetchMod.authorizeFetchRequest(reg, {
      clientId: 'c-tab-2',
      resultingClientId: 'c-tab-2-next',
      replacesClientId: '',
      mode: 'navigate',
      destination: 'iframe',
      method: 'GET',
      referrer: 'https://sbx.example/',
      secFetchSite: 'same-origin',
      swOrigin: 'https://sbx.example',
    });
    assert.equal(authTab2.allowed, true, 'R1: bound static client works cleanly even with mixed static nodes on shared origin');
    assert.equal(authTab2.session.tabId, 'tab-2');
  }

  // 5. P1-5: SW-evicted iframe reload with clientId === '' recovers via 503 SW_EVICTED (while cross-site stays 403).
  {
    const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
    const makeNavReq = (secFetchSite = 'same-origin') => {
      const req = new Request('https://sbx-1.sandbox.example/dashboard', {
        method: 'GET',
        headers: secFetchSite ? { 'sec-fetch-site': secFetchSite } : {},
      });
      Object.defineProperty(req, 'mode', { value: 'navigate' });
      Object.defineProperty(req, 'destination', { value: 'iframe' });
      return req;
    };
    const posted = [];
    const nestedClient = {
      id: 'old-iframe-client-1',
      type: 'window',
      frameType: 'nested',
      url: 'https://sbx-1.sandbox.example/dashboard',
      postMessage(m) { posted.push(m); },
    };
    const fakeSw = {
      location: { origin: 'https://sbx-1.sandbox.example' },
      clients: {
        async get(id) { return id === nestedClient.id ? nestedClient : undefined; },
        async matchAll() { return [nestedClient]; },
      },
    };
    const respReplaces = await fetchMod.handleFetchEvent(fakeSw, reg, {
      request: makeNavReq('same-origin'),
      clientId: '',
      resultingClientId: 'new-client-2',
      replacesClientId: 'old-iframe-client-1',
      waitUntil() {},
    });
    assert.equal(respReplaces.status, 503, 'P1-5: SW-evicted iframe reload must return 503 recovery instead of 403');
    assert.equal(respReplaces.headers.get('x-p2p-sw-evicted'), '1');

    // Cross-site embedder with empty replacesClientId must STILL get 403!
    const respCrossSite = await fetchMod.handleFetchEvent(fakeSw, reg, {
      request: makeNavReq('cross-site'),
      clientId: '',
      resultingClientId: 'evil-client-3',
      replacesClientId: '',
      waitUntil() {},
    });
    assert.equal(respCrossSite.status, 403, 'P1-5: cross-site iframe must stay 403');
  }

  // 6. P1-4: Cookie patch name/value parity + unified Portal/sibling broadcast helper.
  {
    assert.equal(cookiePatchMod.parseDocumentCookieAssignment('bad name=1')?.name ?? null, null);
    assert.equal(cookiePatchMod.parseDocumentCookieAssignment('prefs=en,zh; Path=/')?.value, 'en,zh');
    assert.equal(cookiePatchMod.parseDocumentCookieAssignment('ok=' + 'a'.repeat(4097)), null);

    const portalMsgs = [];
    const siblingMsgs = [];
    const fakeSw = {
      clients: {
        async get(id) {
          if (id === 'sib-1') {
            return { id, url: 'https://sbx.example/sub', postMessage(m) { siblingMsgs.push(m); } };
          }
          return undefined;
        },
      },
    };
    await cookieSyncMod.broadcastClientCookieDeltas(
      fakeSw,
      {
        clientIds: new Set(['origin-1', 'sib-1']),
        port: { postMessage(m) { portalMsgs.push(m); } },
      },
      'origin-1',
      [{ op: 'set', name: 'xsrf', value: 'tok1', path: '/' }]
    );
    assert.equal(portalMsgs.length, 1);
    assert.equal(portalMsgs[0].type, 'BRIDGE_CLIENT_COOKIE_DELTAS');
    assert.equal(siblingMsgs.length, 1);
    assert.equal(siblingMsgs[0].type, 'P2P_COOKIE_MIRROR_UPDATE');
  }

  // 7. Pure-JS BigInt RFC 8032 Ed25519 Verify fallback when WebCrypto Ed25519 throws NotSupportedError.
  {
    const fromHex = (h) => new Uint8Array(Buffer.from(h, 'hex'));
    // RFC 8032 §7.1 Test Vector 1 (empty message) & Test Vector 2 (1-byte 0x72)
    const vec1Pub = fromHex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
    const vec1Sig = fromHex('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b');
    const vec2Pub = fromHex('3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c');
    const vec2Sig = fromHex('92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00');

    const origImport = crypto.subtle.importKey;
    try {
      crypto.subtle.importKey = async () => {
        const err = new Error('Algorithm: Unrecognized name');
        err.name = 'NotSupportedError';
        throw err;
      };
      assert.equal(await cryptoMod.verifyEd25519(vec1Pub, new Uint8Array(0), vec1Sig), true, 'RFC 8032 Vec 1 pure-JS verify');
      assert.equal(await cryptoMod.verifyEd25519(vec2Pub, new Uint8Array([0x72]), vec2Sig), true, 'RFC 8032 Vec 2 pure-JS verify');
      assert.equal(await cryptoMod.verifyEd25519(vec2Pub, new Uint8Array([0x73]), vec2Sig), false, 'tampered message must fail pure-JS verify');
      const nonCanonicalSig = new Uint8Array(vec1Sig);
      nonCanonicalSig[63] |= 0x80; // S >= L
      assert.equal(await cryptoMod.verifyEd25519(vec1Pub, new Uint8Array(0), nonCanonicalSig), false, 'non-canonical S >= L must fail');
    } finally {
      crypto.subtle.importKey = origImport;
    }
  }

  // 7b. P2-6: RFC 6455 WebSocket subprotocol validation rejects empty, duplicate, and invalid tokens.
  {
    const wsPatchMod = await loadTsModule('web/src/patch/ws_client_patch.ts');
    wsPatchMod.validateWebSocketSubprotocols(['chat.v1', 'json-rpc']);
    assert.throws(() => wsPatchMod.validateWebSocketSubprotocols(['chat', 'chat']), /SyntaxError|duplicate/i);
    assert.throws(() => wsPatchMod.validateWebSocketSubprotocols(['']), /SyntaxError|Invalid/i);
    assert.throws(() => wsPatchMod.validateWebSocketSubprotocols(['bad proto']), /SyntaxError|Invalid/i);
  }

  // 8. P3-1: AuthClient CAP_RESP preserves boolean `revoked` field.
  {
    let sentReqId = '';
    const te = new TextEncoder();
    const mockMux = {
      sendControlFrame(_type, payload) {
        sentReqId = JSON.parse(new TextDecoder().decode(payload)).req_id;
      },
      setMaxMessageSize() {},
    };
    const ac = new authClientMod.AuthClient('n1', 'https://portal.example', false, '', '', {
      onStatus() {},
      onLog() {},
      onAuthRequired() {},
      onAuthFailed() {},
      onFatalSecurityError(m) { throw new Error(m); },
      onAuthenticated() {},
    });
    const gen = ac.beginChannel({
      mux: mockMux,
      offerDesc: { fp: 'a'.repeat(64), ice_ufrag: 'u1', ice_pwd: 'p'.repeat(24), setup: 'actpass', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 },
      answerDesc: { fp: 'b'.repeat(64), ice_ufrag: 'u2', ice_pwd: 'q'.repeat(24), setup: 'active', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 },
      visitorNonce: 'vn',
      agentPkB64: cryptoMod.base64UrlEncode(new Uint8Array(32).fill(1)),
      verifiedPkHash: 'HASH_12345678901234567',
      verifiedKeyStatus: 'tofu_match',
    });
    await ac.handleControlFrame(gen, {
      type: frameMod.FrameType.AUTH_CHALLENGE,
      flags: 0,
      payload: te.encode(JSON.stringify({ agent_nonce: 'an', auth_methods: ['public'] })),
    });
    await ac.handleControlFrame(gen, {
      type: frameMod.FrameType.AUTH_RESULT,
      flags: 0,
      payload: te.encode(JSON.stringify({ ok: true, role: 'public', meta: { nodeId: 'n1', backendOrigin: 'http://app.local', isStaticMode: false } })),
    });
    const capPromise = ac.requestCapabilityOp({ action: 'revoke', jti: 'jti-123' });
    await ac.handleControlFrame(gen, {
      type: frameMod.FrameType.CAP_RESP,
      flags: 0,
      payload: te.encode(JSON.stringify({ req_id: sentReqId, ok: true, jti: 'jti-123', revoked: false })),
    });
    const capRes = await capPromise;
    assert.equal(capRes.ok, true);
    assert.equal(capRes.revoked, false, 'P3-1: CAP_RESP must preserve boolean revoked field');
  }

  // 9. P2-4: isSameCanonicalRequestUrl confirms Request passthrough helper stays sound.
  assert.equal(
    fetchPatchMod.isSameCanonicalRequestUrl('/api/x', 'https://sbx.example/api/x', 'https://sbx.example/app/'),
    true
  );

  // 10. P1-1: Sub-iframe P2P_NAV_SETTLED MUST NOT hijack rootClientId!
  {
    const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
    const mkPort = () => ({ postMessage() {}, close() {}, onmessage: null });
    reg.attachPort('tab-r1', 'https://portal.example', { nodeId: 'n1', backendOrigin: 'http://app.local', isStaticMode: false }, mkPort());
    reg.registerEnterNonce('nonce-root-guard-1234', 'tab-r1', '/');
    reg.handleEnterNavigation(
      new URL('https://sbx.example/__p2p_gw__/enter?tab=tab-r1&nonce=nonce-root-guard-1234&next=/'),
      'root-frame-1',
      ''
    );
    reg.bindClient('sub-iframe-2', 'tab-r1');
    reg.clearExpectedRootNav('sub-iframe-2');
    const sess = reg.getBoundSession('root-frame-1', '', '');
    assert.equal(sess.rootClientId, 'root-frame-1', 'P1-1: sub-iframe must not hijack rootClientId via P2P_NAV_SETTLED');
    assert.equal(reg.markExpectedRootNav('root-frame-1'), true, 'P1-1: real root frame must retain root nav tracking');
  }
});

test('Round 3 black-box regressions (Bugs #1, #6, #7): Fail-Closed TURN creds, relay timeout diagnostics & child iframe realm bridge', async () => {
  const peerSessionMod = await loadTsModule('web/src/portal/core/peer_session.ts');

  // 1. Bug #6: validateIcePreferences strictly rejects incomplete TURN credentials (Fail-Closed).
  const basePrefs = { customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false };
  assert.equal(configMod.validateIcePreferences(basePrefs).ok, true);
  assert.equal(
    configMod.validateIcePreferences({ ...basePrefs, customStun: 'stun:stun.example.com:3478' }).ok,
    true
  );
  assert.equal(
    configMod.validateIcePreferences({
      ...basePrefs,
      turnUrl: 'turn:192.0.2.1:3478?transport=udp',
      turnUser: 'u1',
      turnPass: 'p1',
    }).ok,
    true
  );
  assert.equal(
    configMod.validateIcePreferences({
      ...basePrefs,
      turnUrl: 'turn:192.0.2.1:3478?transport=udp',
      turnUser: 'u1',
      turnPass: 'p1',
      relayOnly: true,
    }).ok,
    true
  );

  // All incomplete credential variants MUST fail closed with settings.turnIncompleteCreds.
  for (const incomplete of [
    { ...basePrefs, turnUrl: 'turn:192.0.2.1:3478', turnUser: '', turnPass: '' },
    { ...basePrefs, turnUrl: 'turn:192.0.2.1:3478', turnUser: 'user1', turnPass: '' },
    { ...basePrefs, turnUrl: 'turn:192.0.2.1:3478', turnUser: 'user1', turnPass: '   ' },
    { ...basePrefs, turnUrl: 'turn:192.0.2.1:3478', turnUser: '', turnPass: 'pass1' },
  ]) {
    const res = configMod.validateIcePreferences(incomplete);
    assert.equal(res.ok, false, `incomplete TURN prefs must fail closed: ${JSON.stringify(incomplete)}`);
    assert.equal(res.errorKey, 'settings.turnIncompleteCreds');
  }

  // Orphan credentials without TURN URI MUST fail closed.
  for (const orphan of [
    { ...basePrefs, turnUser: 'user1' },
    { ...basePrefs, turnPass: 'pass1' },
    { ...basePrefs, turnUser: 'user1', turnPass: 'pass1' },
  ]) {
    const res = configMod.validateIcePreferences(orphan);
    assert.equal(res.ok, false, `orphan TURN creds must fail closed: ${JSON.stringify(orphan)}`);
    assert.equal(res.errorKey, 'settings.turnCredsNeedUrl');
  }

  // relayOnly without TURN URI MUST fail closed.
  const relayNoTurn = configMod.validateIcePreferences({ ...basePrefs, relayOnly: true });
  assert.equal(relayNoTurn.ok, false);
  assert.equal(relayNoTurn.errorKey, 'settings.relayNeedsTurn');

  // RFC 7065 `://` syntax and trailing-comma empty STUN items MUST fail closed.
  const badTurnProto = configMod.validateIcePreferences({
    ...basePrefs,
    turnUrl: 'turn://192.0.2.1:3478',
    turnUser: 'u',
    turnPass: 'p',
  });
  assert.equal(badTurnProto.ok, false);
  assert.match(badTurnProto.error || '', /RFC 7065/);
  assert.equal(
    configMod.validateIcePreferences({ ...basePrefs, customStun: 'stun:stun.example.com:3478,' }).ok,
    false,
    'trailing comma empty STUN item must fail closed'
  );

  // buildIceServers still safely skips whitespace-only turnPass after reload.
  assert.deepEqual(
    configMod.buildIceServers({
      ...basePrefs,
      turnUrl: 'turn:192.0.2.1:3478',
      turnUser: 'u1',
      turnPass: '   ',
      relayOnly: true,
    }),
    []
  );

  // 2. Bug #7: formatHandshakeTimeoutReason distinguishes relayOnly / 0-remote-candidate scenarios
  //    while preserving the `WebRTC handshake timed out` prefix.
  const rRelayNoRemote = peerSessionMod.formatHandshakeTimeoutReason({
    relayOnly: true,
    localRelayCandidateGathered: true,
    remoteCandidatesReceived: 0,
    remoteDescApplied: true,
  });
  assert.ok(rRelayNoRemote.startsWith('WebRTC handshake timed out'));
  assert.match(rRelayNoRemote, /0 ICE candidates from Agent.*-turn-url.*-ice-mdns=false/);

  const rRelayNoLocal = peerSessionMod.formatHandshakeTimeoutReason({
    relayOnly: true,
    localRelayCandidateGathered: false,
    remoteCandidatesReceived: 1,
    remoteDescApplied: true,
  });
  assert.ok(rRelayNoLocal.startsWith('WebRTC handshake timed out'));
  assert.match(rRelayNoLocal, /failed to gather local TURN relay candidate/);

  const rRelayOther = peerSessionMod.formatHandshakeTimeoutReason({
    relayOnly: true,
    localRelayCandidateGathered: true,
    remoteCandidatesReceived: 2,
    remoteDescApplied: true,
  });
  assert.ok(rRelayOther.startsWith('WebRTC handshake timed out'));
  assert.match(rRelayOther, /TURN Relay Only/);

  const rAllNoRemote = peerSessionMod.formatHandshakeTimeoutReason({
    relayOnly: false,
    localRelayCandidateGathered: false,
    remoteCandidatesReceived: 0,
    remoteDescApplied: true,
  });
  assert.ok(rAllNoRemote.startsWith('WebRTC handshake timed out'));
  assert.match(rAllNoRemote, /0 ICE candidates from Agent/);

  assert.equal(
    peerSessionMod.formatHandshakeTimeoutReason({
      relayOnly: false,
      localRelayCandidateGathered: false,
      remoteCandidatesReceived: 3,
      remoteDescApplied: true,
    }),
    'WebRTC handshake timed out'
  );

  // Bug #6/#7 + P1-5: PeerSession in relayOnly mode with cleared post-reload turnPass fails fast at
  // `connect()` entry BEFORE opening signaling WS, prompting the non-dismissible auth modal, or creating a PC!
  {
    const statuses = [];
    const logs = [];
    let pcConstructed = 0;
    let wsConstructed = 0;
    let authModalRequested = 0;
    const origRTC = globalThis.RTCPeerConnection;
    const origWS = globalThis.WebSocket;
    globalThis.RTCPeerConnection = class {
      constructor() {
        pcConstructed++;
      }
    };
    globalThis.WebSocket = class {
      constructor() {
        wsConstructed++;
        throw new Error('signaling WS must NOT open when relayOnly lacks TURN creds');
      }
    };
    try {
      const ps = new peerSessionMod.PeerSession(
        'r3node',
        'https://portal.example',
        false,
        '',
        '',
        {
          customStun: '',
          turnUrl: 'turn:192.0.2.1:3478?transport=udp',
          turnUser: 'u1',
          turnPass: '',
          relayOnly: true,
        },
        {
          onStatus: (st, detail) => statuses.push({ st, detail }),
          onLog: (line) => logs.push(line),
          onAuthRequired: () => {
            authModalRequested++;
          },
          onAuthFailed: () => {},
          onKeyMismatch: () => {},
          onAuthenticated: () => {},
          onDisconnected: () => {},
        }
      );
      await ps.connect();
      assert.equal(wsConstructed, 0, 'relayOnly without TURN creds must fail fast before opening signaling WS');
      assert.equal(authModalRequested, 0, 'relayOnly without TURN creds must NOT open non-dismissible auth modal');
      assert.equal(pcConstructed, 0, 'relayOnly without active TURN credentials must fail fast without creating RTCPeerConnection');
      assert.equal(statuses.at(-1)?.st, 'error');
      assert.match(statuses.at(-1)?.detail || '', /re-entering the TURN password/i);
      ps.destroy();
    } finally {
      if (origRTC !== undefined) globalThis.RTCPeerConnection = origRTC;
      else delete globalThis.RTCPeerConnection;
      if (origWS !== undefined) globalThis.WebSocket = origWS;
      else delete globalThis.WebSocket;
    }
  }

  // 3. Bug #1: child_iframe_patch same-origin guards, effective cookie pathname & realm delegation.
  const fakeParent = {
    origin: 'https://sbx-r3.sandbox.example',
    location: { origin: 'https://sbx-r3.sandbox.example', href: 'https://sbx-r3.sandbox.example/app/page', pathname: '/app/page' },
    document: { baseURI: 'https://sbx-r3.sandbox.example/app/page' },
  };
  assert.equal(
    patchMod.isPatchableSameOriginChildWindow(
      {
        origin: 'https://sbx-r3.sandbox.example',
        location: { origin: 'null', href: 'about:blank' },
        document: { baseURI: 'https://sbx-r3.sandbox.example/app/page' },
        closed: false,
      },
      fakeParent
    ),
    true,
    'unpatched same-origin about:blank child (with location.origin==="null" but window.origin===parent) MUST be patchable'
  );
  assert.equal(
    patchMod.isPatchableSameOriginChildWindow(
      {
        origin: 'https://evil.example',
        location: { origin: 'https://evil.example', href: 'https://evil.example/' },
        document: {},
        closed: false,
      },
      fakeParent
    ),
    false,
    'cross-origin child window must NOT be patched'
  );
  assert.equal(
    patchMod.isPatchableSameOriginChildWindow(
      {
        origin: 'null',
        location: { origin: 'null', href: 'about:srcdoc' },
        document: {},
        closed: false,
      },
      fakeParent
    ),
    false,
    'opaque sandboxed child (origin==="null") must NOT be patched'
  );
  assert.equal(
    patchMod.isPatchableSameOriginChildWindow(
      {
        origin: 'https://sbx-r3.sandbox.example',
        location: { origin: 'https://sbx-r3.sandbox.example', href: 'https://sbx-r3.sandbox.example/realchild' },
        document: {},
        closed: false,
      },
      fakeParent
    ),
    false,
    'unpatched real same-origin HTTP child iframe must NOT be hijacked before its own patch.js runs (P1-2)'
  );
  assert.equal(
    patchMod.isPatchableSameOriginChildWindow(
      {
        origin: 'https://sbx-r3.sandbox.example',
        location: { origin: 'https://sbx-r3.sandbox.example', href: 'https://sbx-r3.sandbox.example/realchild' },
        document: {},
        closed: false,
        __P2P_GW_PATCH_INSTALLED__: true,
      },
      fakeParent
    ),
    false,
    'already-patched navigated same-origin child iframe must NOT be double-patched'
  );
  assert.equal(
    patchMod.isPatchableSameOriginChildWindow(
      {
        origin: 'https://sbx-r3.sandbox.example',
        get document() {
          throw new Error('SecurityError');
        },
        closed: false,
      },
      fakeParent
    ),
    false,
    'window throwing SecurityError on document access must NOT be patched'
  );

  // Effective cookie pathname for about:blank / about:srcdoc never returns literal "blank" or "srcdoc",
  // and cross-origin `<base href>` MUST NOT pollute cookie pathname (P2-3).
  assert.equal(
    patchMod.resolveEffectiveCookiePathname(
      { location: { href: 'about:blank', pathname: 'blank' }, document: { baseURI: 'https://sbx-r3.sandbox.example/sub/page' } },
      '/',
      'https://sbx-r3.sandbox.example'
    ),
    '/sub/page'
  );
  assert.equal(
    patchMod.resolveEffectiveCookiePathname(
      { location: { href: 'about:srcdoc', pathname: 'srcdoc' }, document: { baseURI: 'about:srcdoc' } },
      '/root/',
      'https://sbx-r3.sandbox.example'
    ),
    '/root/'
  );
  assert.equal(
    patchMod.resolveEffectiveCookiePathname(
      { location: { href: 'about:blank', pathname: 'blank' }, document: { baseURI: 'https://cdn.external.example/assets/v2/' } },
      '/app/',
      'https://sbx-r3.sandbox.example'
    ),
    '/app/',
    'cross-origin <base href> must NEVER override document cookie pathname'
  );

  // P1-3 & P2-1 cross-realm helpers: ReadableStream duplex + keepalive:false and XHR body byte lengths across realms.
  {
    const foreignStream = {
      [Symbol.toStringTag]: 'ReadableStream',
      getReader() {},
      pipeThrough() {},
    };
    assert.equal(foreignStream instanceof ReadableStream, false);
    const fakeForeignReq = {
      method: 'POST',
      headers: new Headers({ 'x-test': '1' }),
      body: foreignStream,
      mode: 'cors',
      credentials: 'same-origin',
      cache: 'default',
      redirect: 'follow',
      referrer: 'about:client',
      referrerPolicy: '',
      integrity: '',
      keepalive: true,
      signal: undefined,
    };
    const built = patchMod.buildPatchedRequestInit(fakeForeignReq, undefined);
    assert.equal(built.duplex, 'half', 'cross-realm ReadableStream body MUST set duplex="half"');
    assert.equal(built.keepalive, false, 'cross-realm ReadableStream body MUST clear keepalive');

    const foreignAB = vm.runInNewContext('new ArrayBuffer(64)');
    assert.equal(foreignAB instanceof ArrayBuffer, false);
    assert.deepEqual(patchMod.computeXhrBodyByteLength(foreignAB), { hasBody: true, exactTotal: 64, total: 64 });
    const foreignBlob = { [Symbol.toStringTag]: 'Blob', size: 42 };
    assert.deepEqual(patchMod.computeXhrBodyByteLength(foreignBlob), { hasBody: true, exactTotal: 42, total: 42 });
    const foreignUSP = { [Symbol.toStringTag]: 'URLSearchParams', toString: () => 'a=1&b=2' };
    assert.deepEqual(patchMod.computeXhrBodyByteLength(foreignUSP), { hasBody: true, exactTotal: 7, total: 7 });
  }

  // End-to-end mock realm bridge check covering P1-1..P1-4 & P2-1..P2-2:
  // - contentDocument/contentWindow access bridges fetch/XHR/cookie/SW without setting __P2P_GW_PATCH_INSTALLED__
  // - WindowProxy navigating to a new srcdoc realm bridges the new realm (P1-1)
  // - teardown() restores all native descriptors cleanly for real HTTP patch.js takeover (P1-2)
  // - blob: URLs stay on childOrigFetch and fetch errors reject asynchronously (P1-3)
  // - rootWin accumulates exactly ONE pagehide listener across many child iframes & d.open() re-arms listeners (P1-4, P2-2)
  // - child XMLHttpRequest.prototype is isolated from parent XMLHttpRequest.prototype and does not shadow .open (P2-1)
  {
    const parentFetchCalls = [];
    const childFetchCalls = [];
    const xhrOpenCalls = [];
    const attachedCookieWins = [];
    const detachedCookieWins = [];
    const restoredCookieWins = [];
    const stubbedSwWins = [];
    const restoredSwWins = [];

    class FakeParentXHR {
      open(method, url, async = true) {
        xhrOpenCalls.push({ method, url, async });
      }
      send() {}
    }
    class FakeIframeElement {
      constructor(cw) {
        this._cw = cw;
      }
      get contentWindow() {
        return this._cw;
      }
      get contentDocument() {
        return this._cw ? this._cw.document : null;
      }
    }

    const rootListeners = new Map();
    const rootDocListeners = new Map();
    const addMapListener = (m, type, fn) => {
      if (!m.has(type)) m.set(type, new Set());
      m.get(type).add(fn);
    };
    const mockParentWin = {
      origin: 'https://sbx-r3.sandbox.example',
      location: { origin: 'https://sbx-r3.sandbox.example', href: 'https://sbx-r3.sandbox.example/app/', pathname: '/app/' },
      document: {
        baseURI: 'https://sbx-r3.sandbox.example/app/',
        addEventListener: (type, fn) => addMapListener(rootDocListeners, type, fn),
        removeEventListener: (type, fn) => rootDocListeners.get(type)?.delete(fn),
      },
      HTMLIFrameElement: FakeIframeElement,
      XMLHttpRequest: FakeParentXHR,
      Request,
      fetch: async (input, init) => {
        if (init?.method && !/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(init.method)) {
          throw new TypeError(`Invalid HTTP method: ${init.method}`);
        }
        parentFetchCalls.push({ url: input instanceof Request ? input.url : String(input), method: input instanceof Request ? input.method : init?.method || 'GET' });
        return new Response('from-parent', { status: 200 });
      },
      addEventListener: (type, fn) => addMapListener(rootListeners, type, fn),
      removeEventListener: (type, fn) => rootListeners.get(type)?.delete(fn),
    };

    const makeMockChildRealm = (href, baseURI) => {
      const listeners = new Map();
      const docListeners = new Map();
      class ChildDoc {
        open() {
          // Simulate WHATWG HTML §8.4.5.2 clearing all window & document listeners on document.open().
          listeners.clear();
          docListeners.clear();
          return this;
        }
        write() {
          // Simulate WHATWG HTML §8.4.5.3 implicit open clearing listeners on direct document.write().
          listeners.clear();
          docListeners.clear();
        }
        writeln() {
          listeners.clear();
          docListeners.clear();
        }
        addEventListener(type, fn) {
          addMapListener(docListeners, type, fn);
        }
        removeEventListener(type, fn) {
          docListeners.get(type)?.delete(fn);
        }
      }
      class ChildIframe {}
      const doc = new ChildDoc();
      doc.baseURI = baseURI;
      const origChildFetch = async (input) => {
        childFetchCalls.push(String(input));
        return new Response('from-child-native', { status: 200 });
      };
      const origChildXHR = function OrigChildXHR() {};
      const realm = {
        origin: 'https://sbx-r3.sandbox.example',
        location: { origin: 'null', href, pathname: href.replace(/^about:/, '') },
        document: doc,
        Document: ChildDoc,
        HTMLIFrameElement: ChildIframe,
        closed: false,
        Request,
        EventTarget,
        Event,
        MessageEvent,
        XMLHttpRequest: origChildXHR,
        fetch: origChildFetch,
        _listeners: listeners,
        _docListeners: docListeners,
        _origFetch: origChildFetch,
        _origXHR: origChildXHR,
        addEventListener: (type, fn) => addMapListener(listeners, type, fn),
        removeEventListener: (type, fn) => {
          listeners.get(type)?.delete(fn);
        },
        dispatch: (type, ev = {}) => {
          for (const fn of Array.from(listeners.get(type) || [])) {
            fn(ev);
          }
        },
      };
      doc.defaultView = realm;
      return realm;
    };

    // Simulate a WHATWG WindowProxy whose JS identity stays identical across realm swaps!
    let activeRealm = makeMockChildRealm('about:blank', 'https://sbx-r3.sandbox.example/sub/base/');
    const windowProxy = new Proxy(
      {},
      {
        get(_t, p) {
          const val = Reflect.get(activeRealm, p);
          return typeof val === 'function' && (p === 'addEventListener' || p === 'removeEventListener')
            ? val.bind(activeRealm)
            : val;
        },
        set(_t, p, v) {
          return Reflect.set(activeRealm, p, v);
        },
        has(_t, p) {
          return Reflect.has(activeRealm, p);
        },
        deleteProperty(_t, p) {
          return Reflect.deleteProperty(activeRealm, p);
        },
        defineProperty(_t, p, d) {
          return Reflect.defineProperty(activeRealm, p, d);
        },
        getOwnPropertyDescriptor(_t, p) {
          return Reflect.getOwnPropertyDescriptor(activeRealm, p);
        },
        ownKeys() {
          return Reflect.ownKeys(activeRealm);
        },
      }
    );
    activeRealm.document.defaultView = windowProxy;

    const origLocDesc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    const origDocDesc = Object.getOwnPropertyDescriptor(globalThis, 'document');
    Object.defineProperty(globalThis, 'location', { configurable: true, value: mockParentWin.location });
    Object.defineProperty(globalThis, 'document', { configurable: true, value: mockParentWin.document });
    try {
      patchMod.installChildIframePatch(
        {
          nodeId: 'r3',
          portalOrigin: 'https://portal.example',
          backendOrigin: 'http://192.0.2.30:8080',
          initCookies: [],
        },
        {
          parentWin: mockParentWin,
          swHandle: null,
          cookieState: {
            getUnsyncedMutationsPayload: () => ({ b64: '', maxSeq: 0, list: [] }),
            pruneUnsyncedUpTo: () => {},
            applyDeltas: () => {},
            attachToWindow: (w) => {
              attachedCookieWins.push(w);
              return {
                detach: () => detachedCookieWins.push(w),
                restore: () => restoredCookieWins.push(w),
              };
            },
          },
          notifyPortalSwEvicted: () => {},
          stubServiceWorker: (w) => {
            stubbedSwWins.push(w);
            return () => restoredSwWins.push(w);
          },
        }
      );

      const frame = new FakeIframeElement(windowProxy);
      const doc = frame.contentDocument;
      assert.equal(doc, activeRealm.document);
      assert.equal(activeRealm.__P2P_GW_PATCH_INSTALLED__, undefined, 'child bridge must NOT set __P2P_GW_PATCH_INSTALLED__ (P1-2)');
      assert.ok(activeRealm.__P2P_GW_CHILD_BRIDGE__?.teardown, 'child bridge must attach teardown controller');
      assert.equal(attachedCookieWins.length, 1);
      assert.equal(stubbedSwWins.length, 1);

      // Relative same-origin fetch resolves against child baseURI (/sub/base/) and delegates to parentFetch!
      const r1 = await windowProxy.fetch('api/item?x=1');
      assert.equal(await r1.text(), 'from-parent');
      // Explicit backendOrigin fetch is rewritten to sandbox origin and delegates to parentFetch!
      const r2 = await windowProxy.fetch('http://192.0.2.30:8080/backend/ok');
      assert.equal(await r2.text(), 'from-parent');
      // Request object preserves method/URL and delegates to parentFetch!
      const r3 = await windowProxy.fetch(new Request('https://sbx-r3.sandbox.example/req-obj', { method: 'POST', body: 'hi' }));
      assert.equal(await r3.text(), 'from-parent');
      // Truly cross-origin fetch AND same-origin blob: URL stay on childOrigFetch (P1-3)!
      const r4 = await windowProxy.fetch('https://external.example/data');
      assert.equal(await r4.text(), 'from-child-native');
      const r5 = await windowProxy.fetch('blob:https://sbx-r3.sandbox.example/local-blob-id');
      assert.equal(await r5.text(), 'from-child-native');
      // Invalid RequestInit (e.g., forbidden method token) must reject asynchronously, NEVER throw synchronously (P1-3)!
      let syncThrew = false;
      let rejectedAsync = false;
      try {
        await windowProxy.fetch(new Request('https://sbx-r3.sandbox.example/bad-init'), { method: 'BAD METHOD' }).catch(() => {
          rejectedAsync = true;
        });
      } catch {
        syncThrew = true;
      }
      assert.equal(syncThrew, false, 'patchedChildFetch must NEVER throw synchronously');
      assert.equal(rejectedAsync, true, 'invalid RequestInit must return rejected Promise');

      assert.deepEqual(parentFetchCalls, [
        { url: 'https://sbx-r3.sandbox.example/sub/base/api/item?x=1', method: 'GET' },
        { url: 'https://sbx-r3.sandbox.example/backend/ok', method: 'GET' },
        { url: 'https://sbx-r3.sandbox.example/req-obj', method: 'POST' },
      ]);
      assert.deepEqual(childFetchCalls, [
        'https://external.example/data',
        'blob:https://sbx-r3.sandbox.example/local-blob-id',
      ]);

      // P2-1: Child XHR uses isolated prototype (never mutates FakeParentXHR.prototype) and does not shadow .open!
      assert.notEqual(windowProxy.XMLHttpRequest.prototype, FakeParentXHR.prototype);
      const origParentSend = FakeParentXHR.prototype.send;
      windowProxy.XMLHttpRequest.prototype.send = function customChildSend() {};
      assert.equal(FakeParentXHR.prototype.send, origParentSend, 'mutating child XHR prototype must NOT pollute parent');
      let protoOpenIntercepted = 0;
      const origChildProtoOpen = windowProxy.XMLHttpRequest.prototype.open;
      windowProxy.XMLHttpRequest.prototype.open = function wrappedOpen(...args) {
        protoOpenIntercepted++;
        return origChildProtoOpen.apply(this, args);
      };
      const xhr = new windowProxy.XMLHttpRequest();
      assert.ok(xhr instanceof FakeParentXHR);
      assert.equal(Object.prototype.hasOwnProperty.call(xhr, 'open'), false, 'instance must not shadow prototype.open');
      xhr.open('GET', 'rel-xhr');
      xhr.open('GET', 'rel-undef-3', undefined);
      xhr.open('GET', 'rel-undef-5', undefined, null, null);
      xhr.open('GET', 'rel-sync', false);
      assert.equal(protoOpenIntercepted, 4, 'child XMLHttpRequest.prototype.open wrapper must be invoked');
      assert.deepEqual(xhrOpenCalls, [
        { method: 'GET', url: 'https://sbx-r3.sandbox.example/sub/base/rel-xhr', async: true },
        { method: 'GET', url: 'https://sbx-r3.sandbox.example/sub/base/rel-undef-3', async: true },
        { method: 'GET', url: 'https://sbx-r3.sandbox.example/sub/base/rel-undef-5', async: true },
        { method: 'GET', url: 'https://sbx-r3.sandbox.example/sub/base/rel-sync', async: false },
      ]);

      // P1-4 & P2-2: Calling document.open() OR direct document.write()/writeln() clears listeners,
      // and our hooks immediately re-arm BOTH document capture load & window pagehide!
      activeRealm.document.open();
      assert.equal(activeRealm._docListeners.get('load')?.size, 1, 'document.open() must re-arm document capture load listener');
      assert.equal(activeRealm._listeners.get('pagehide')?.size, 1, 'document.open() must re-arm pagehide cleanup listener');
      activeRealm.document.write('<p>implicit open</p>');
      assert.equal(activeRealm._docListeners.get('load')?.size, 1, 'direct document.write() must re-arm document capture load listener');
      assert.equal(activeRealm._listeners.get('pagehide')?.size, 1, 'direct document.write() must re-arm pagehide cleanup listener');

      // P1-2: Calling teardown() cleanly restores every native descriptor (reused Window -> /realchild takeover)!
      const realm1 = activeRealm;
      realm1.__P2P_GW_CHILD_BRIDGE__.teardown();
      assert.equal(realm1.__P2P_GW_CHILD_BRIDGE__, undefined);
      assert.equal(realm1.fetch, realm1._origFetch);
      assert.equal(realm1.XMLHttpRequest, realm1._origXHR);
      assert.equal(restoredCookieWins.length, 1);
      assert.equal(detachedCookieWins.length, 1, 'teardown() must also detach cookie notifier');
      assert.equal(restoredSwWins.length, 1);

      // P1-1: Same WindowProxy navigating to a NEW srcdoc realm MUST bridge the fresh realm!
      activeRealm = makeMockChildRealm('about:srcdoc', 'https://sbx-r3.sandbox.example/app/');
      activeRealm.document.defaultView = windowProxy;
      // Trigger root document capture `load` event on the same FakeIframeElement / same WindowProxy!
      for (const fn of rootDocListeners.get('load') || []) {
        fn({ target: frame });
      }
      assert.ok(activeRealm.__P2P_GW_CHILD_BRIDGE__?.teardown, 'new srcdoc realm behind same WindowProxy MUST be bridged (P1-1)');
      assert.equal(attachedCookieWins.length, 2);
      assert.equal(stubbedSwWins.length, 2);
      activeRealm.dispatch('pagehide');
      assert.equal(detachedCookieWins.length, 2, 'child pagehide must detach cookie notifier');

      // P1-4: Creating & unloading 10 child realms must keep rootWin pagehide listener count at exactly 1!
      for (let i = 0; i < 10; i++) {
        const tempRealm = makeMockChildRealm('about:blank', 'https://sbx-r3.sandbox.example/app/');
        const tempFrame = new FakeIframeElement(tempRealm);
        void tempFrame.contentWindow;
        tempRealm.document.open();
        tempRealm.dispatch('pagehide');
      }
      assert.equal(
        rootListeners.get('pagehide')?.size,
        1,
        'rootWin must keep exactly ONE pagehide listener regardless of child iframe count (P1-4)'
      );
    } finally {
      if (origLocDesc) Object.defineProperty(globalThis, 'location', origLocDesc);
      else delete globalThis.location;
      if (origDocDesc) Object.defineProperty(globalThis, 'document', origDocDesc);
      else delete globalThis.document;
    }
  }
});
