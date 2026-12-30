import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop, waitForCondition } from './_helpers.mjs';

const [
  urlMod,
  sandboxMod,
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
