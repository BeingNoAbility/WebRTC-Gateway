import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop, flushMicrotasks, waitForCondition } from './_helpers.mjs';

const [
  urlMod,
  sandboxMod,
  fetchMod,
  sessionRegMod,
  cookieSyncMod,
  patchMod,
  bridgeHtmlMod,
  cryptoMod,
  identityMod,
  sdpMod,
  configMod,
  authClientMod,
  portalBridgeMod,
  muxMod,
  frameMod,
  tlvMod,
] = await Promise.all([
  loadTsModule('web/src/shared/url_rewrite.ts'),
  loadTsModule('web/src/shared/sandbox_origin.ts'),
  loadTsModule('web/src/sw/fetch_router.ts'),
  loadTsModule('web/src/sw/session_registry.ts'),
  loadTsModule('web/src/sw/cookie_sync.ts'),
  loadTsModule('web/src/patch/ws_patch.ts'),
  loadTsModule('web/src/bridge/bridge.ts'),
  loadTsModule('web/src/shared/crypto.ts'),
  loadTsModule('web/src/shared/identity.ts'),
  loadTsModule('web/src/shared/sdp.ts'),
  loadTsModule('web/src/portal/core/config.ts'),
  loadTsModule('web/src/portal/core/auth_client.ts'),
  loadTsModule('web/src/portal/core/bridge.ts'),
  loadTsModule('web/src/protocol/mux.ts'),
  loadTsModule('web/src/protocol/frame.ts'),
  loadTsModule('web/src/protocol/tlv.ts'),
]);
test('url_rewrite V7: exact single-target origin only, blocks prefix/port/external spoofing, preserves pinned pk= in popups', () => {
  const ctx = {
    currentOrigin: 'https://sbx-abc.sandbox.example',
    portalOrigin: 'https://portal.example',
    nodeId: 'nas',
    targetOrigin: 'http://app.local:8080',
    pinnedPk: 'PINNED_HASH_22_CHARS__',
    baseHref: 'https://sbx-abc.sandbox.example/docs/index.html',
  };

  assert.equal(urlMod.rewriteBackendUrl('http://app.local.evil.com/steal', ctx), 'http://app.local.evil.com/steal');
  assert.equal(urlMod.rewriteBackendUrl('http://app.local:9999/admin', ctx), 'http://app.local:9999/admin');
  assert.equal(urlMod.rewriteBackendUrl('http://app.local:8080/api/v1?a=1#h', ctx), '/api/v1?a=1#h');
  // External domains are never rewritten (strict 1 Agent = 1 Target Origin).
  assert.equal(urlMod.rewriteBackendUrl('https://img.cdn.local/pic.png', ctx), 'https://img.cdn.local/pic.png');
  assert.equal(urlMod.rewriteBackendUrl('https://api.internal:9000/v1', ctx), 'https://api.internal:9000/v1');
  // WebSocket target rewriting accepts only sandbox or exact target origin.
  assert.equal(urlMod.rewriteWebSocketTarget('ws://app.local:8080/ws?x=1', ctx), '/ws?x=1');
  assert.equal(urlMod.rewriteWebSocketTarget('wss://sbx-abc.sandbox.example/live', ctx), '/live');
  assert.equal(urlMod.rewriteWebSocketTarget('wss://app.local:8080/ws', ctx), null);
  assert.equal(urlMod.rewriteWebSocketTarget('wss://evil.example/ws', ctx), null);
  assert.equal(
    urlMod.resolvePortalPopupUrl('detail.html?id=7', ctx),
    'https://portal.example/#nas?pk=PINNED_HASH_22_CHARS__&path=%2Fdocs%2Fdetail.html%3Fid%3D7'
  );
  // V7: Portal URLs must NEVER be double-wrapped!
  assert.equal(urlMod.resolvePortalPopupUrl('https://portal.example/#other', ctx), null);
  // V7: Cross-origin <base href> emits absolute sandbox origin URL so relative path does not drift!
  assert.equal(
    urlMod.rewriteBackendUrl('http://app.local:8080/api/v2', {
      ...ctx,
      baseHref: 'https://foreign.cdn.example/sub/',
    }),
    'https://sbx-abc.sandbox.example/api/v2'
  );
  // Relative <base href="/app/"> stays same-origin -> relative rewrite!
  assert.equal(
    urlMod.rewriteBackendUrl('http://app.local:8080/api/v3', {
      ...ctx,
      baseHref: '/app/',
    }),
    '/api/v3'
  );
  // Opaque "null" origin (e.g., sandboxed iframe) MUST NOT throw and keeps absolute URL untouched!
  assert.equal(
    urlMod.rewriteBackendUrl('http://app.local:8080/api/v4', {
      ...ctx,
      currentOrigin: 'null',
      baseHref: '',
    }),
    'http://app.local:8080/api/v4'
  );
  assert.equal(
    urlMod.resolvePortalPopupUrl('detail.html', { ...ctx, currentOrigin: 'null', baseHref: '' }),
    null
  );
});

test('sandbox_origin V7: 3-tier derivation (Tier 1 fixed, Tier 3 HMAC device salt + reset, 128-bit capability)', async () => {
  // Tier 1 Fixed Dual-Domain returns exact sandboxHost!
  const fixedOrigin = await sandboxMod.computeSandboxOrigin(
    {
      portalDomain: 'portal.example',
      sandboxMode: 'fixed',
      sandboxDomain: 'app.sandbox.example',
      sandboxHost: 'app.sandbox.example',
      sameSiteMode: false,
      localDevMode: false,
    },
    'https:',
    'nas',
    'http://127.0.0.1:8080',
    false
  );
  assert.equal(fixedOrigin, 'https://app.sandbox.example');

  // Tier 3 Wildcard Owner derives 96-bit (24-hex) HMAC label from device salt, rotatable per node!
  const crossSite1 = await sandboxMod.computeSandboxOrigin(
    { portalDomain: 'portal.example', sandboxMode: 'wildcard', sandboxDomain: 'sbx.example.net', sameSiteMode: false, localDevMode: false },
    'https:',
    'nas',
    'http://127.0.0.1:8080',
    false
  );
  const crossSite2 = await sandboxMod.computeSandboxOrigin(
    { portalDomain: 'portal.example', sandboxMode: 'wildcard', sandboxDomain: 'sbx.example.net', sameSiteMode: false, localDevMode: false },
    'https:',
    'nas',
    'http://127.0.0.1:8080',
    false
  );
  assert.match(crossSite1, /^https:\/\/sbx-[0-9a-f]{24}\.sbx\.example\.net$/);
  assert.equal(crossSite1, crossSite2, 'same node+target+salt must stay stable');

  sandboxMod.resetNodeSandboxSalt('nas');
  const crossSiteRotated = await sandboxMod.computeSandboxOrigin(
    { portalDomain: 'portal.example', sandboxMode: 'wildcard', sandboxDomain: 'sbx.example.net', sameSiteMode: false, localDevMode: false },
    'https:',
    'nas',
    'http://127.0.0.1:8080',
    false
  );
  assert.match(crossSiteRotated, /^https:\/\/sbx-[0-9a-f]{24}\.sbx\.example\.net$/);
  assert.notEqual(crossSiteRotated, crossSite1, 'resetNodeSandboxSalt must rotate sandbox origin');

  // Capability visitors get 128-bit (32-hex) ephemeral random label!
  const cap1 = await sandboxMod.computeSandboxOrigin(
    { portalDomain: 'portal.example', sandboxMode: 'wildcard', sandboxDomain: 'sbx.example.net', sameSiteMode: false, localDevMode: false },
    'https:',
    'nas',
    'http://127.0.0.1:8080',
    true
  );
  const cap2 = await sandboxMod.computeSandboxOrigin(
    { portalDomain: 'portal.example', sandboxMode: 'wildcard', sandboxDomain: 'sbx.example.net', sameSiteMode: false, localDevMode: false },
    'https:',
    'nas',
    'http://127.0.0.1:8080',
    true
  );
  assert.match(cap1, /^https:\/\/sbx-[0-9a-f]{32}\.sbx\.example\.net$/);
  assert.notEqual(cap1, cap2);
});

test('bridge.html strict Portal origin allowlist (Fail-Closed)', () => {
  const empty = new Set();
  assert.equal(bridgeHtmlMod.isAllowedPortalOrigin('https://portal.example', empty), false);

  const allow = new Set(['https://portal.example']);
  assert.equal(bridgeHtmlMod.isAllowedPortalOrigin('https://portal.example', allow), true);
  assert.equal(bridgeHtmlMod.isAllowedPortalOrigin('https://evil.portal.example', allow), false);
  assert.equal(bridgeHtmlMod.isAllowedPortalOrigin('https://sbx-1.sandbox.example', allow), false);
});

test('sdp & identity V7: structured SessionDescriptor, Pure Ed25519 verify, TOFU vs ?pk=evil block', async () => {
  identityMod.clearMemoryTofuStoreForTests();
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const pkB64 = cryptoMod.base64UrlEncode(rawPub);

  const offerDesc = {
    fp: 'a'.repeat(64),
    ice_ufrag: 'ufrag1234',
    ice_pwd: 'password1234567890123456',
    setup: 'actpass',
    mid: '0',
    sctp_port: 5000,
    max_msg_size: 262144,
    sdp_ver: 2,
  };
  const answerDesc = {
    fp: 'b'.repeat(64),
    ice_ufrag: 'ufrag5678',
    ice_pwd: 'password6543210987654321',
    setup: 'active',
    mid: '0',
    sctp_port: 5000,
    max_msg_size: 65536,
    sdp_ver: 2,
  };

  // Synthesize -> Extract round-trip MUST be lossless!
  const synth = sdpMod.synthesizeSDP(offerDesc, true);
  assert.deepEqual(sdpMod.extractSessionDescriptor(synth, 2), offerDesc);

  // Negative test: multi-fingerprint SDP must be rejected.
  assert.throws(
    () =>
      sdpMod.extractSessionDescriptor(
        synth.replace('a=mid:0', `a=fingerprint:sha-256 ${sdpMod.formatColonFingerprint('c'.repeat(64))}\r\na=mid:0`),
        2
      ),
    /Conflicting/i
  );

  // Pure Ed25519 length-prefixed transcript signature verify
  const nonce = cryptoMod.randomBase64Url(32);
  const transcript = sdpMod.encodeAnswerTranscript('mynode', nonce, offerDesc, answerDesc);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, transcript));
  const sigB64 = cryptoMod.base64UrlEncode(sig);

  assert.equal(await sdpMod.verifyAnswerTranscript(pkB64, 'mynode', nonce, offerDesc, answerDesc, sigB64), true);
  assert.equal(await sdpMod.verifyAnswerTranscript(pkB64, 'mynode', 'wrong-nonce', offerDesc, answerDesc, sigB64), false);

  // Deferred TOFU commit + `?pk=<evil>` cannot override an already-trusted node in TOFU!
  const pkHash = await identityMod.pkHashFromRawPublicKey(rawPub);
  const pre = await identityMod.verifyPinnedOrTofuKey('https://portal.example', 'tofunode', rawPub, '', { commitNew: false });
  assert.equal(pre.status, 'tofu_new');
  assert.equal(await identityMod.getTofuKey('https://portal.example::tofunode'), null, 'pre-check must not commit TOFU');

  await identityMod.commitTofuKey('https://portal.example', 'tofunode', pkHash);
  const kp2 = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const rawPub2 = new Uint8Array(await crypto.subtle.exportKey('raw', kp2.publicKey));
  const evilHash = await identityMod.pkHashFromRawPublicKey(rawPub2);

  const overrideAttempt = await identityMod.verifyPinnedOrTofuKey('https://portal.example', 'tofunode', rawPub2, evilHash);
  assert.equal(overrideAttempt.ok, false, '?pk=<evil> MUST NOT bypass existing TOFU record');
  assert.equal(overrideAttempt.status, 'tofu_mismatch');

  // Negative test: commitTofuKey MUST throw on conflicting existing TOFU key (TOCTOU protection)!
  await assert.rejects(
    () => identityMod.commitTofuKey('https://portal.example', 'tofunode', evilHash),
    /conflict|mismatch|already/i
  );
  // Idempotent commit of identical hash succeeds!
  await identityMod.commitTofuKey('https://portal.example', 'tofunode', pkHash);

  // H-20: verifyPeerDtlsCertificate unit tests (match, mismatch, Fail-Closed when supported, degrade on Safari).
  const certBytes = new Uint8Array([0x30, 0x82, 0x01, 0x0a, 1, 2, 3, 4]);
  const certFp = await cryptoMod.sha256Hex(certBytes);
  assert.equal(
    await sdpMod.verifyPeerDtlsCertificate(
      { sctp: { transport: { getRemoteCertificates: () => [certBytes.buffer] } } },
      certFp
    ),
    true
  );
  assert.equal(
    await sdpMod.verifyPeerDtlsCertificate(
      { sctp: { transport: { getRemoteCertificates: () => [certBytes.buffer] } } },
      '0'.repeat(64)
    ),
    false
  );
  const origRtcDtls = globalThis.RTCDtlsTransport;
  try {
    globalThis.RTCDtlsTransport = class {
      getRemoteCertificates() { return []; }
    };
    assert.equal(
      await sdpMod.verifyPeerDtlsCertificate({ sctp: null }, certFp),
      false,
      'must fail closed when RTCDtlsTransport.getRemoteCertificates is supported but transport is missing'
    );
    delete globalThis.RTCDtlsTransport;
    assert.equal(
      await sdpMod.verifyPeerDtlsCertificate({ sctp: null }, certFp),
      true,
      'degrades only on engines lacking RTCDtlsTransport.getRemoteCertificates (Safari)'
    );
  } finally {
    if (origRtcDtls !== undefined) globalThis.RTCDtlsTransport = origRtcDtls;
    else delete globalThis.RTCDtlsTransport;
  }
});

test('config V7: relayOnly omits STUN, scrubSensitiveHashParams removes cap=, %63ap redacted in logs', () => {
  const servers = configMod.buildIceServers({
    customStun: '',
    turnUrl: 'turn:turn.example.com:3478?transport=udp',
    turnUser: 'u',
    turnPass: 'p',
    relayOnly: true,
  });
  assert.equal(servers.length, 1);
  assert.equal(servers[0].urls, 'turn:turn.example.com:3478?transport=udp');

  assert.equal(
    configMod.scrubSensitiveHashParams('#nas?pk=abc&cap=SECRET123&path=/home'),
    '#nas?pk=abc&path=/home'
  );
  const redacted = configMod.sanitizeHashForLog('#nas?%63ap=SUPER_SECRET&pk=pub1');
  assert.ok(!redacted.includes('SUPER_SECRET'));
  assert.ok(redacted.includes('[REDACTED]'));
});

test('AuthClient V7: rejects SPAKE2+ -> public downgrade, missing/wrong confirm_v, duplicate frames & never commits TOFU', async () => {
  identityMod.clearMemoryTofuStoreForTests();
  const spakeMod = await loadTsModule('web/src/shared/spake2p.ts');
  const te = new TextEncoder();

  const makeMockCtrlMux = () => {
    const sent = [];
    return {
      sent,
      setMaxMessageSize() {},
      sendControlFrame(type, payload) {
        sent.push({ type, payload });
      },
    };
  };

  const offerDesc = {
    fp: 'a'.repeat(64),
    ice_ufrag: 'ufrag1',
    ice_pwd: 'password1234567890123456',
    setup: 'actpass',
    mid: '0',
    sctp_port: 5000,
    max_msg_size: 262144,
    sdp_ver: 2,
  };
  const answerDesc = { ...offerDesc, fp: 'b'.repeat(64), setup: 'active' };
  const agentPkB64 = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
  const fakePkHash = 'FAKE_TOFU_HASH_22CHARS';

  async function runDowngradeScenario(resultPayload) {
    identityMod.clearMemoryTofuStoreForTests();
    const fatalErrors = [];
    const authed = [];
    const auth = new authClientMod.AuthClient(
      'nas-downgrade',
      'https://portal.example',
      false,
      '',
      '',
      {
        onStatus() {},
        onLog() {},
        onAuthRequired() {},
        onAuthFailed() {},
        onFatalSecurityError(reason) {
          fatalErrors.push(reason);
        },
        onAuthenticated(info) {
          authed.push(info);
        },
      }
    );
    await auth.deriveOwnerCredentials('owner-pass', agentPkB64);
    const mockMux = makeMockCtrlMux();
    const gen = auth.beginChannel({
      mux: mockMux,
      offerDesc,
      answerDesc,
      visitorNonce: 'vnonce123',
      agentPkB64,
      verifiedPkHash: fakePkHash,
      verifiedKeyStatus: 'tofu_new',
    });

    // Valid P-256 point for share_v
    const shareV = spakeMod.spake2pComputeShareVForTest(12345n, 67890n);
    const chal = {
      agent_nonce: 'anonce123',
      auth_methods: ['spake2p'],
      share_v: cryptoMod.base64UrlEncode(shareV),
    };
    await auth.handleControlFrame(gen, {
      gen: 0,
      type: frameMod.FrameType.AUTH_CHALLENGE,
      flags: 0,
      payload: te.encode(JSON.stringify(chal)),
    });
    assert.equal(auth.getState(), 'WAIT_RESULT');
    assert.equal(mockMux.sent.length, 1);

    await auth.handleControlFrame(gen, {
      gen: 0,
      type: frameMod.FrameType.AUTH_RESULT,
      flags: 0,
      payload: te.encode(JSON.stringify(resultPayload)),
    });
    assert.equal(authed.length, 0, 'must NOT authenticate on downgrade/bad confirm_v');
    assert.ok(fatalErrors.length >= 1, 'must fire fatal security error');
    assert.equal(
      await identityMod.getTofuKey('https://portal.example::nas-downgrade'),
      null,
      'must NEVER commit TOFU on failed mutual auth'
    );
  }

  // Case 1: Malicious MITM Agent sends role: "public" with empty confirm_v after client sent SPAKE2+!
  await runDowngradeScenario({
    ok: true,
    role: 'public',
    meta: { nodeId: 'nas-downgrade', backendOrigin: 'http://evil', isStaticMode: false },
  });

  // Case 2: Agent sends role: "owner" with missing confirm_v!
  await runDowngradeScenario({
    ok: true,
    role: 'owner',
    meta: { nodeId: 'nas-downgrade', backendOrigin: 'http://evil', isStaticMode: false },
  });

  // Case 3: Agent sends role: "owner" with forged wrong confirm_v!
  await runDowngradeScenario({
    ok: true,
    role: 'owner',
    confirm_v: cryptoMod.base64UrlEncode(new Uint8Array(32).fill(0x99)),
    meta: { nodeId: 'nas-downgrade', backendOrigin: 'http://evil', isStaticMode: false },
  });
});

test('TunnelBridge V8: BRIDGE_PING, Transferable ReadableStream HTTP, immediate REQ_ACK, header strip, TLV cookies & early 204 cleanup', async () => {
  function makePair() {
    const mk = () => ({
      readyState: 'open',
      bufferedAmount: 0,
      bufferedAmountLowThreshold: 0,
      binaryType: 'arraybuffer',
      peer: null,
      onmessage: null,
      onopen: null,
      onclose: null,
      onerror: null,
      onbufferedamountlow: null,
      send(data) {
        if (this.readyState !== 'open') throw new Error('closed');
        const cp = new Uint8Array(data).slice();
        const p = this.peer;
        if (p && p.readyState === 'open') {
          queueMicrotask(() => p.onmessage?.({ data: cp.buffer }));
        }
      },
      close() {
        this.readyState = 'closed';
        this.onclose?.({});
      },
    });
    const a = mk();
    const b = mk();
    a.peer = b;
    b.peer = a;
    return [a, b];
  }

  const [cCtrl, sCtrl] = makePair();
  const [cLane, sLane] = makePair();

  const receivedReqs = [];
  sLane.onmessage = (ev) => {
    const f = frameMod.decodeFrame(new Uint8Array(ev.data));
    if (f.type === frameMod.FrameType.HEADERS) {
      const req = tlvMod.decodeRequestHeaders(f.payload);
      receivedReqs.push(req);
      if (req.target === '/beacon') {
        const resp = tlvMod.encodeResponseHeaders({ status: 204, headers: [] });
        sLane.send(frameMod.encodeFrame(f.streamId, frameMod.FrameType.HEADERS, frameMod.FrameFlag.FIN, resp));
        return;
      }
      const resp = tlvMod.encodeResponseHeaders({
        status: 200,
        respFlags: tlvMod.RespFlag.NONE,
        headers: [{ name: 'content-type', value: 'text/plain' }],
        cookieDeltas: [{ op: tlvMod.CookieOp.SET, name: 'theme', value: 'dark', path: '/', expiresMs: 0 }],
      });
      sLane.send(frameMod.encodeFrame(f.streamId, frameMod.FrameType.HEADERS, frameMod.FrameFlag.NONE, resp));
      sLane.send(
        frameMod.encodeFrame(f.streamId, frameMod.FrameType.DATA, frameMod.FrameFlag.FIN, new TextEncoder().encode('hello-v8'))
      );
    }
  };

  const clientMux = new muxMod.PoolMux(1, {});
  clientMux.attachControlDC(cCtrl);
  clientMux.attachLaneDC(0, cLane);

  const bridge = new portalBridgeMod.TunnelBridge();
  bridge.setContext(
    clientMux,
    'https://sbx-1.sandbox.example',
    {
      nodeId: 'demo',
      backendOrigin: 'http://app.local',
      isStaticMode: false,
      sameSiteMode: false,
    },
    null
  );

  // 1. BRIDGE_PING -> BRIDGE_PONG
  const bCh = new MessageChannel();
  bridge.attachBridgePort(bCh.port1);
  const pongP = new Promise((r) => {
    bCh.port2.onmessage = (ev) => r(ev.data);
  });
  bCh.port2.postMessage({ type: 'BRIDGE_PING', pingId: 'p1' });
  assert.deepEqual(await pongP, { type: 'BRIDGE_PONG', pingId: 'p1' });
  bCh.port2.close();

  // 2. HTTP fetch request via Transferable ReadableStream: strips spoofed headers, carries TLV cookieMutations & receives cookieDeltas!
  const reqCh = new MessageChannel();
  const events = [];
  let respBodyText = '';
  const doneP = new Promise((r) => {
    reqCh.port1.onmessage = async (ev) => {
      events.push(ev.data);
      if (ev.data.type === 'RESP_START' && ev.data.bodyStream) {
        respBodyText = await new Response(ev.data.bodyStream).text();
        r();
      } else if (ev.data.type === 'RESP_ERROR') {
        r();
      }
    };
  });
  await bridge.handleFetchRequest(
    {
      type: 'TUNNEL_FETCH_REQUEST',
      reqId: 'req-1',
      tabId: 'tab-1',
      method: 'GET',
      target: '/hello',
      fetchCtx: tlvMod.FetchCtxFlag.SAME_ORIGIN_CLIENT,
      headers: [
        { name: 'x-forwarded-for', value: '1.2.3.4' },
        { name: 'cookie', value: 'spoof=1' },
        { name: 'x-client-cookie', value: 'legacy=1' },
        { name: 'accept', value: 'text/plain' },
      ],
      cookieMutations: [{ op: 'del', name: 'sid', path: '/' }],
      hasBody: false,
    },
    reqCh.port2
  );
  await doneP;
  reqCh.port1.close();

  assert.equal(events[0].type, 'REQ_ACK');
  assert.equal(events[1].type, 'RESP_START');
  assert.equal(events[1].status, 200);
  assert.equal(respBodyText, 'hello-v8');
  assert.deepEqual(events[1].cookieDeltas, [{ op: 'set', name: 'theme', value: 'dark', path: '/' }]);
  assert.deepEqual(receivedReqs[0].headers, [{ name: 'accept', value: 'text/plain' }]);
  assert.equal(receivedReqs[0].fetchCtx, tlvMod.FetchCtxFlag.SAME_ORIGIN_CLIENT);
  assert.deepEqual(receivedReqs[0].cookieMutations, [
    { op: tlvMod.CookieOp.DEL, name: 'sid', value: '', path: '/', expiresMs: 0 },
  ]);

  // 3. 40 sequential POSTs returning early 204 No Content MUST NOT deadlock or leak active streams!
  for (let i = 0; i < 40; i++) {
    const ch = new MessageChannel();
    const neverEndingUpload = new ReadableStream({ start() {} });
    const got204 = new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`204 POST #${i} deadlocked!`)), 2000);
      ch.port1.onmessage = (ev) => {
        if (ev.data.type === 'RESP_START') {
          clearTimeout(t);
          resolve(ev.data.status);
        }
      };
    });
    await bridge.handleFetchRequest(
      {
        type: 'TUNNEL_FETCH_REQUEST',
        reqId: `post-204-${i}`,
        tabId: 'tab-1',
        method: 'POST',
        target: '/beacon',
        headers: [],
        hasBody: true,
        bodyStream: neverEndingUpload,
      },
      ch.port2
    );
    assert.equal(await got204, 204);
    ch.port1.close();
  }
  assert.equal(clientMux.activeStreamCount, 0, 'all V8 streams must be cleanly released after early 204');

  bridge.destroy();
  clientMux.close();
  sCtrl.close();
  sLane.close();
});

test('TunnelBridge V8: multiplexed WS concurrency cap (64) & outbound >16MiB WS closes with 1008', async () => {
  function makePair() {
    const mk = () => ({
      readyState: 'open',
      bufferedAmount: 0,
      bufferedAmountLowThreshold: 0,
      binaryType: 'arraybuffer',
      peer: null,
      onmessage: null,
      onopen: null,
      onclose: null,
      onerror: null,
      onbufferedamountlow: null,
      send(data) {
        if (this.readyState !== 'open') throw new Error('closed');
        const cp = new Uint8Array(data).slice();
        const p = this.peer;
        if (p && p.readyState === 'open') {
          queueMicrotask(() => p.onmessage?.({ data: cp.buffer }));
        }
      },
      close() {
        this.readyState = 'closed';
        this.onclose?.({});
      },
    });
    const a = mk();
    const b = mk();
    a.peer = b;
    b.peer = a;
    return [a, b];
  }

  const [cCtrl, sCtrl] = makePair();
  const [cLane, sLane] = makePair();
  sLane.onmessage = (ev) => {
    const f = frameMod.decodeFrame(new Uint8Array(ev.data));
    if (f.type === frameMod.FrameType.HEADERS) {
      sLane.send(
        frameMod.encodeFrame(
          f.streamId,
          frameMod.FrameType.HEADERS,
          frameMod.FrameFlag.NONE,
          tlvMod.encodeResponseHeaders({ status: 101, headers: [] })
        )
      );
    }
  };

  const clientMux = new muxMod.PoolMux(1, {});
  clientMux.attachControlDC(cCtrl);
  clientMux.attachLaneDC(0, cLane);

  const bridge = new portalBridgeMod.TunnelBridge();
  bridge.setContext(
    clientMux,
    'https://sbx-1.sandbox.example',
    { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
    null
  );

  const openChannels = [];
  try {
    // 1. Open 64 WS streams with IDENTICAL empty wsId '' -> internal wsKeySeq still tracks all 64,
    //    so the 65th MUST fail with WS_ERROR!
    for (let i = 0; i < 64; i++) {
      const ch = new MessageChannel();
      openChannels.push(ch);
      await bridge.handleWsOpen(
        { type: 'TUNNEL_WS_OPEN', wsId: '', tabId: 'tab-1', target: '/ws', protocols: [] },
        ch.port2
      );
    }
    const ch65 = new MessageChannel();
    openChannels.push(ch65);
    const rej65 = new Promise((resolve) => {
      ch65.port1.onmessage = (ev) => {
        if (ev.data?.type === 'WS_CLOSE' || ev.data?.type === 'WS_ERROR') resolve(ev.data);
      };
    });
    await bridge.handleWsOpen(
      { type: 'TUNNEL_WS_OPEN', wsId: '', tabId: 'tab-1', target: '/ws', protocols: [] },
      ch65.port2
    );
    const err65 = await rej65;
    assert.equal(err65.type, 'WS_ERROR', '65th WS with empty wsId must hit MAX_CONCURRENT_WS_STREAMS cap');
    assert.match(err65.message || err65.error || '', /Too many concurrent/i);

    // 2. Outbound WS_SEND queue cap (>16 MiB) closes the WS with 1008 Policy Violation!
    const firstPort = openChannels[0].port1;
    const capCloseP = new Promise((resolve) => {
      firstPort.onmessage = (ev) => {
        if (ev.data?.type === 'WS_CLOSE') resolve(ev.data);
      };
    });
    await flushEventLoop(6);
    for (let i = 0; i < 18; i++) {
      const buf = new ArrayBuffer(1024 * 1024);
      firstPort.postMessage({ type: 'WS_SEND', opcode: 2, data: buf }, [buf]);
    }
    const capClose = await capCloseP;
    assert.equal(capClose.code, 1008, 'outbound WS pending queue >16 MiB must close with 1008');
  } finally {
    for (const ch of openChannels) {
      ch.port1.onmessage = null;
      ch.port1.close();
      ch.port2.close();
    }
    bridge.destroy();
    clientMux.close();
    sCtrl.close();
    sLane.close();
  }
});

test('PeerSession V7 regressions: PEER_OFFLINE teardown, timer cancellation, GOAWAY & post-auth signaling WS close', async () => {
  const peerMod = await loadTsModule('web/src/portal/core/peer_session.ts');

  const sampleOfferSdp = [
    'v=0',
    'o=- 4611731400430051336 2 IN IP4 127.0.0.1',
    's=-',
    't=0 0',
    'a=group:BUNDLE 0',
    'a=msid-semantic: WMS',
    'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
    'c=IN IP4 0.0.0.0',
    'a=ice-ufrag:ufrg1234',
    'a=ice-pwd:password123456789012345678',
    'a=ice-options:trickle',
    `a=fingerprint:sha-256 ${Array(32).fill('AA').join(':')}`,
    'a=setup:actpass',
    'a=mid:0',
    'a=sctp-port:5000',
    'a=max-message-size:262144',
    '',
  ].join('\r\n');

  const sockets = [];
  const pcs = [];

  class MockDC extends EventTarget {
    constructor(label) {
      super();
      this.label = label;
      this.readyState = 'connecting';
      this.binaryType = 'arraybuffer';
      this.bufferedAmount = 0;
      this.bufferedAmountLowThreshold = 0;
      this.sent = [];
      this.onopen = null;
      this.onclose = null;
      this.onmessage = null;
      this.onerror = null;
      this.onbufferedamountlow = null;
    }
    send(data) {
      this.sent.push(new Uint8Array(data));
    }
    close() {
      if (this.readyState === 'closed') return;
      this.readyState = 'closed';
      this.onclose?.();
      this.dispatchEvent(new Event('close'));
    }
    _open() {
      this.readyState = 'open';
      this.onopen?.();
      this.dispatchEvent(new Event('open'));
    }
    _recv(buf) {
      const ev = new MessageEvent('message', { data: buf });
      this.onmessage?.(ev);
      this.dispatchEvent(ev);
    }
  }

  class MockPC {
    constructor() {
      this.connectionState = 'new';
      this.localDescription = null;
      this.onicecandidate = null;
      this.onconnectionstatechange = null;
      this.dcs = new Map();
      this.closed = false;
      pcs.push(this);
    }
    createDataChannel(label) {
      const dc = new MockDC(label);
      this.dcs.set(label, dc);
      return dc;
    }
    async createOffer() {
      return { type: 'offer', sdp: sampleOfferSdp };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    async setRemoteDescription() {}
    async addIceCandidate() {}
    close() {
      this.closed = true;
      this.connectionState = 'closed';
    }
  }

  class MockWS {
    static OPEN = 1;
    static CLOSED = 3;
    constructor(url) {
      this.url = url;
      this.readyState = MockWS.OPEN;
      this.sent = [];
      this.onopen = null;
      this.onmessage = null;
      this.onerror = null;
      this.onclose = null;
      sockets.push(this);
      queueMicrotask(() => this.onopen?.());
    }
    send(str) {
      this.sent.push(JSON.parse(str));
    }
    close() {
      this.readyState = MockWS.CLOSED;
    }
    _recv(obj) {
      this.onmessage?.({ data: JSON.stringify(obj) });
    }
  }

  const origWS = globalThis.WebSocket;
  const origPC = globalThis.RTCPeerConnection;
  const origLoc = globalThis.location;
  globalThis.WebSocket = MockWS;
  globalThis.RTCPeerConnection = MockPC;
  globalThis.location = { origin: 'https://portal.example.com', protocol: 'https:', host: 'portal.example.com' };

  let session = null;
  try {
    const logs = [];
    const authedEvents = [];
    session = new peerMod.PeerSession(
      'demo',
      'https://portal.example.com',
      false,
      '',
      '',
      { customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false },
      {
        onStatus: () => {},
        onLog: (l) => logs.push(l),
        onAuthRequired: () => {},
        onAuthFailed: () => {},
        onKeyMismatch: () => {},
        onAuthenticated: (info) => authedEvents.push(info),
        onDisconnected: () => {},
      }
    );

    // 1. PEER_OFFLINE on in-flight Offer MUST tear down unanswered pc so subsequent peer_status(online=true) immediately dials!
    const connectPromise = session.connect();
    await waitForCondition(() => sockets.length === 1, 2000, 'ws1 created');
    assert.equal(sockets.length, 1);
    const ws1 = sockets[0];
    ws1._recv({ type: 'joined', node_id: 'demo', session_id: 's1', online: true, require_visitor_auth: false, agent_pk: '' });
    await connectPromise;
    await waitForCondition(() => pcs.length === 1 && ws1.sent.length === 1, 2000, 'PC #1 offer');
    assert.equal(pcs.length, 1, 'initial joined(online=true) must create PC #1');
    assert.ok(session.getPeerConnection() === pcs[0]);
    assert.ok(session.handshakeWatchdogTimer !== null, 'first-connect handshake watchdog timer must be armed');

    // Signaling reports PEER_OFFLINE (Offer raced with Agent shutdown) -> PC #1 MUST be torn down!
    ws1._recv({ type: 'error', code: 'PEER_OFFLINE', error: 'agent offline' });
    assert.equal(session.getPeerConnection(), null, 'PEER_OFFLINE must tear down unanswered PeerConnection');
    assert.equal(pcs[0].closed, true);

    // Agent returns online -> MUST immediately start PC #2 instead of deadlocking on zombie PC #1!
    ws1._recv({ type: 'peer_status', node_id: 'demo', online: true, require_visitor_auth: false, agent_pk: '' });
    await waitForCondition(() => pcs.length === 2 && ws1.sent.length === 2, 2000, 'PC #2 offer');
    assert.equal(pcs.length, 2, 'peer_status(online=true) after PEER_OFFLINE must immediately start PC #2');
    assert.ok(session.getPeerConnection() === pcs[1]);

    // 2. ctrlDC.onclose schedules silentReconnectTimer (500..800ms); peer_status(online=true) MUST cancel that timer!
    session.everAuthenticated = true;
    const ctrl2 = pcs[1].dcs.get('p2pctrl');
    ctrl2.close();
    assert.equal(session.getPeerConnection(), null, 'ctrlDC.onclose must tear down PC #2');
    assert.ok(session.silentReconnectTimer !== null, 'ctrlDC.onclose must schedule silentReconnectTimer');

    ws1._recv({ type: 'peer_status', node_id: 'demo', online: true, require_visitor_auth: false, agent_pk: '' });
    await waitForCondition(() => pcs.length === 3 && ws1.sent.length === 3, 2000, 'PC #3 offer');
    assert.equal(pcs.length, 3, 'peer_status(online=true) must immediately create PC #3');
    assert.equal(session.silentReconnectTimer, null, 'peer_status(online=true) MUST cancel pending silentReconnectTimer so PC #3 is not killed mid-handshake');

    // 3. GOAWAY frame on p2pctrl MUST immediately tear down PC & schedule silent reconnect!
    const pc3 = pcs[2];
    session.currentOfferDesc = { fp: 'a'.repeat(64), ice_ufrag: 'ufrg1234', ice_pwd: 'password123456789012345678', setup: 'actpass', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 };
    session.currentAnswerDesc = { fp: 'b'.repeat(64), ice_ufrag: 'ufrg5678', ice_pwd: 'password123456789012345678', setup: 'active', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 };
    const ctrl3 = pc3.dcs.get('p2pctrl');
    ctrl3._open();
    const goAwayBytes = frameMod.encodeFrame(0, frameMod.FrameType.GOAWAY, frameMod.FrameFlag.NONE, frameMod.encodeGoAwayPayload(frameMod.ErrorCode.GOING_AWAY));
    ctrl3._recv(goAwayBytes.buffer);
    assert.equal(session.getPeerConnection(), null, 'GOAWAY must immediately tear down current PeerConnection');
    assert.equal(pc3.closed, true);

    // 4. Once in-DTLS authentication succeeds, Portal MUST immediately close signaling WS!
    ws1._recv({ type: 'peer_status', node_id: 'demo', online: true, require_visitor_auth: false, agent_pk: '' });
    await waitForCondition(() => pcs.length === 4 && ws1.sent.length === 4, 2000, 'PC #4 offer');
    assert.equal(pcs.length, 4);
    const pc4 = pcs[3];
    session.currentOfferDesc = { fp: 'a'.repeat(64), ice_ufrag: 'ufrg1234', ice_pwd: 'password123456789012345678', setup: 'actpass', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 };
    session.currentAnswerDesc = { fp: 'b'.repeat(64), ice_ufrag: 'ufrg5678', ice_pwd: 'password123456789012345678', setup: 'active', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 };
    session.verifiedPkHash = 'PK_HASH_DEMO_22_CHARS_';
    session.verifiedKeyStatus = 'tofu_matched';
    const ctrl4 = pc4.dcs.get('p2pctrl');
    ctrl4._open();
    await flushEventLoop();
    const te = new TextEncoder();
    const chalFrame = frameMod.encodeFrame(
      0,
      frameMod.FrameType.AUTH_CHALLENGE,
      frameMod.FrameFlag.NONE,
      te.encode(JSON.stringify({ agent_nonce: 'anonce-ok', auth_methods: ['public'] }))
    );
    ctrl4._recv(chalFrame.buffer);
    await flushEventLoop();
    const resFrame = frameMod.encodeFrame(
      0,
      frameMod.FrameType.AUTH_RESULT,
      frameMod.FrameFlag.NONE,
      te.encode(
        JSON.stringify({
          ok: true,
          role: 'public',
          meta: { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false },
        })
      )
    );
    ctrl4._recv(resFrame.buffer);
    await waitForCondition(() => authedEvents.length === 1, 2000, 'authedEvents');
    assert.equal(authedEvents.length, 1, 'public auth must complete');
    assert.equal(ws1.readyState, MockWS.CLOSED, 'P1-01: signaling WS MUST be closed immediately after authentication');
    assert.equal(session.handshakeWatchdogTimer, null, 'handshake watchdog must be cleared on authentication');

    // Subsequent ctrlDC.onclose MUST tear down pc4 and schedule silent reconnect (which opens a fresh WS)!
    ctrl4.close();
    assert.equal(pc4.closed, true);
    assert.ok(session.silentReconnectTimer !== null, 'post-auth ctrlDC.onclose must schedule silent reconnect');
  } finally {
    session?.destroy();
    globalThis.WebSocket = origWS;
    globalThis.RTCPeerConnection = origPC;
    globalThis.location = origLoc;
  }
});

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

      const runNodeB = await makeAuthRun('nodeB', 'pkHashNodeB', '', 'public', 'resume-tok-B1');
      assert.equal(runNodeB.sentResponses[0]?.cookie_resume_token, undefined);

      const runCap = await makeAuthRun('nodeA', 'pkHashA', 'cap-token-xyz', 'cap', 'cap-resume-ignored');
      assert.equal(runCap.sentResponses[0]?.cookie_resume_token, undefined);
      assert.equal(
        Array.from(storageMap.values()).includes('cap-resume-ignored'),
        false,
        'capability cookie_resume_token must never persist in sessionStorage'
      );

      // P1-2: Reset Sandbox must wipe ALL pkHash entries for nodeA, leaving nodeB intact.
      run2.ac.clearCookieResumeToken();
      const run3 = await makeAuthRun('nodeA', 'pkHashA', '', 'public', 'resume-tok-A2');
      assert.equal(
        run3.sentResponses[0]?.cookie_resume_token,
        undefined,
        'Reset Sandbox must clear sessionStorage cookie_resume_token'
      );
      const run3Evil = await makeAuthRun('nodeA', 'pkHashEvilB', '', 'public', '', 'https://portal-reset.example');
      assert.equal(
        run3Evil.sentResponses[0]?.cookie_resume_token,
        undefined,
        'Reset Sandbox must clear all pkHash keys under nodeA'
      );
      const runNodeBReload = await makeAuthRun('nodeB', 'pkHashNodeB', '', 'public', 'resume-tok-B1');
      assert.equal(
        runNodeBReload.sentResponses[0]?.cookie_resume_token,
        'resume-tok-B1',
        'Reset Sandbox on nodeA must NOT wipe nodeB resume token'
      );
      // Empty cookie_resume_token in AUTH_RESULT must purge stale stored entry.
      const runEmpty = await makeAuthRun('nodeA', 'pkHashA', '', 'public', '');
      assert.equal(runEmpty.sentResponses[0]?.cookie_resume_token, 'resume-tok-A2');
      const runAfterEmpty = await makeAuthRun('nodeA', 'pkHashA', '', 'public', 'resume-tok-A3');
      assert.equal(runAfterEmpty.sentResponses[0]?.cookie_resume_token, undefined, 'empty AUTH_RESULT token must purge stale entry');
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
