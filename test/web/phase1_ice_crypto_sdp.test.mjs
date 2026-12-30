import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { loadTsModule, repoRoot } from './_loader.mjs';

const configVectors = JSON.parse(
  fs.readFileSync(path.join(repoRoot, 'test/fixtures/config_validation_vectors.json'), 'utf8')
);
const protoVectors = JSON.parse(
  fs.readFileSync(path.join(repoRoot, 'test/fixtures/protocol_v8_golden_vectors.json'), 'utf8')
);

const configMod = await loadTsModule('web/src/portal/core/config.ts');
const peerSessionMod = await loadTsModule('web/src/portal/core/peer_session.ts');
const cryptoMod = await loadTsModule('web/src/shared/crypto.ts');
const sdpMod = await loadTsModule('web/src/shared/sdp.ts');

const fromHex = (hex) => new Uint8Array(Buffer.from(hex, 'hex'));

test('NS-01: RFC 7064/7065 STUN/TURN URL validation & lowercase normalization parity with Go', () => {
  assert.ok(configVectors.stun_url.valid.length > 0);
  assert.ok(configVectors.stun_url.invalid.length > 0);
  assert.ok(configVectors.turn_url.valid.length > 0);
  assert.ok(configVectors.turn_url.invalid.length > 0);

  const basePrefs = { customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false };

  for (const okStun of configVectors.stun_url.valid) {
    const expected = okStun.trim().toLowerCase();
    const res = configMod.validateIceServerUrl(okStun, 'stun');
    assert.equal(res.ok, true, `stun_url.valid ${JSON.stringify(okStun)} must pass: ${res.error}`);
    assert.equal(res.normalized, expected);
    assert.equal(configMod.validateIceServerUrl(okStun).ok, true);
    assert.equal(configMod.validateIcePreferences({ ...basePrefs, customStun: okStun }).ok, true);

    const servers = configMod.buildIceServers({ ...basePrefs, customStun: okStun });
    assert.deepEqual(servers, [{ urls: [expected] }]);
  }

  for (const badStun of configVectors.stun_url.invalid) {
    const res = configMod.validateIceServerUrl(badStun, 'stun');
    assert.equal(res.ok, false, `stun_url.invalid ${JSON.stringify(badStun)} must fail`);
    assert.equal(
      configMod.validateIcePreferences({ ...basePrefs, customStun: badStun }).ok,
      false,
      `validateIcePreferences must reject invalid customStun ${JSON.stringify(badStun)}`
    );
  }

  for (const okTurn of configVectors.turn_url.valid) {
    const expected = okTurn.trim().toLowerCase();
    const res = configMod.validateIceServerUrl(okTurn, 'turn');
    assert.equal(res.ok, true, `turn_url.valid ${JSON.stringify(okTurn)} must pass: ${res.error}`);
    assert.equal(res.normalized, expected);
    assert.equal(configMod.validateIceServerUrl(okTurn).ok, true);

    const prefs = {
      ...basePrefs,
      turnUrl: okTurn,
      turnUser: 'relay-user',
      turnPass: 'relay-pass-123456',
      relayOnly: true,
    };
    assert.equal(configMod.validateIcePreferences(prefs).ok, true);
    const servers = configMod.buildIceServers(prefs);
    assert.deepEqual(servers, [
      { urls: expected, username: 'relay-user', credential: 'relay-pass-123456' },
    ]);
  }

  for (const badTurn of configVectors.turn_url.invalid) {
    const res = configMod.validateIceServerUrl(badTurn, 'turn');
    assert.equal(res.ok, false, `turn_url.invalid ${JSON.stringify(badTurn)} must fail`);
    assert.equal(
      configMod.validateIcePreferences({
        ...basePrefs,
        turnUrl: badTurn,
        turnUser: 'relay-user',
        turnPass: 'relay-pass-123456',
      }).ok,
      false,
      `validateIcePreferences must reject invalid turnUrl ${JSON.stringify(badTurn)}`
    );
  }

  // Control characters must fail closed even before trim.
  assert.equal(configMod.validateIceServerUrl('stun:stun.example.com:3478\n', 'stun').ok, false);
  assert.equal(configMod.validateIceServerUrl('turn:turn.example.com:3478\r\n', 'turn').ok, false);
});

test('NS-01: buildIceServers strictly filters corrupt legacy localStorage entries and normalizes valid ones', () => {
  // Corrupt STUN query + invalid IPv6 mixed with valid uppercase STUN/TURN entries.
  const mixed = configMod.buildIceServers({
    customStun:
      'stun:stun.cloudflare.com:3478?transport=udp, STUN:STUN.EXAMPLE.COM:3478, stun:[::::]:3478, stuns:[2001:DB8::1]:5349',
    turnUrl: 'TURN:Turn.Example.Com:3478?TRANSPORT=UDP',
    turnUser: 'u1',
    turnPass: 'p1',
    relayOnly: false,
  });
  assert.deepEqual(mixed, [
    { urls: ['stun:stun.example.com:3478', 'stuns:[2001:db8::1]:5349'] },
    { urls: 'turn:turn.example.com:3478?transport=udp', username: 'u1', credential: 'p1' },
  ]);

  // All-corrupt customStun with relayOnly=false falls back to built-in STUN defaults.
  const allBadStun = configMod.buildIceServers({
    customStun: 'stun:stun.cloudflare.com:3478?transport=udp, stun:[::::]:3478, stun:stun.example.com:03478',
    turnUrl: '',
    turnUser: '',
    turnPass: '',
    relayOnly: false,
  });
  assert.equal(allBadStun.length, 1);
  assert.ok(Array.isArray(allBadStun[0].urls) && allBadStun[0].urls.includes('stun:stun.cloudflare.com:3478'));

  // relayOnly=true with corrupt legacy TURN URI MUST return [] (NEVER fall back to default STUN!).
  const badRelayTurn = configMod.buildIceServers({
    customStun: 'stun:stun.example.com:3478',
    turnUrl: 'turn:[::::]:3478',
    turnUser: 'u1',
    turnPass: 'p1',
    relayOnly: true,
  });
  assert.deepEqual(badRelayTurn, []);
});

test('NS-01: PeerSession fails closed when RTCPeerConnection constructor throws (never falls back to STUN)', async () => {
  const origRTCPC = globalThis.RTCPeerConnection;
  const origWS = globalThis.WebSocket;
  const origLocation = globalThis.location;

  let wsCloseCount = 0;
  let rtcCtorCalls = 0;
  const seenConfigs = [];

  class FakeWebSocket {
    static OPEN = 1;
    static CLOSED = 3;
    readyState = 1;
    constructor() {
      queueMicrotask(() => {
        this.onopen?.();
        this.onmessage?.({
          data: JSON.stringify({
            type: 'joined',
            node_id: 'nas',
            session_id: 'sess-1',
            online: true,
            require_visitor_auth: false,
            agent_pk: '',
          }),
        });
      });
    }
    send() {}
    close() {
      this.readyState = 3;
      wsCloseCount++;
    }
  }

  class ThrowingRTCPeerConnection {
    constructor(cfg) {
      rtcCtorCalls++;
      seenConfigs.push(cfg);
      const err = new Error('Simulated engine SyntaxError: invalid ICE server');
      err.name = 'SyntaxError';
      throw err;
    }
  }

  try {
    globalThis.location = { protocol: 'https:', host: 'portal.example.com', origin: 'https://portal.example.com' };
    globalThis.WebSocket = FakeWebSocket;
    globalThis.RTCPeerConnection = ThrowingRTCPeerConnection;

    // Case 1: relayOnly=true + valid TURN config, RTCPeerConnection throws -> MUST fail closed with 1 attempt only!
    const statuses1 = [];
    const logs1 = [];
    const session1 = new peerSessionMod.PeerSession(
      'nas',
      'https://portal.example.com',
      false,
      '',
      '',
      {
        customStun: '',
        turnUrl: 'TURN:turn.example.com:3478?TRANSPORT=UDP',
        turnUser: 'u1',
        turnPass: 'p1',
        relayOnly: true,
      },
      {
        onStatus: (s, detail) => statuses1.push({ s, detail }),
        onLog: (line) => logs1.push(line),
        onAuthRequired: () => {},
        onAuthFailed: () => {},
        onKeyMismatch: () => {},
        onAuthenticated: () => {},
        onDisconnected: () => {},
      }
    );

    await session1.connect();
    await new Promise((r) => setTimeout(r, 30));

    assert.equal(rtcCtorCalls, 1, 'must not retry RTCPeerConnection with fallback default STUN');
    assert.equal(seenConfigs[0].iceTransportPolicy, 'relay');
    assert.deepEqual(seenConfigs[0].iceServers, [
      { urls: 'turn:turn.example.com:3478?transport=udp', username: 'u1', credential: 'p1' },
    ]);
    assert.equal(session1.getPeerConnection(), null);
    assert.ok(wsCloseCount >= 1, 'signaling socket must be closed on Fail-Closed RTCPeerConnection error');
    const lastStatus = statuses1.at(-1);
    assert.equal(lastStatus?.s, 'error');
    assert.match(lastStatus?.detail || '', /ICE|TURN/i);
    assert.match(lastStatus?.detail || '', /Simulated engine SyntaxError/);
    session1.destroy();

    // Case 2: relayOnly=true + corrupt legacy TURN URI -> fast-fails BEFORE even opening signaling or calling RTCPeerConnection.
    const prevWsCalls = wsCloseCount;
    const prevRtcCalls = rtcCtorCalls;
    const statuses2 = [];
    const session2 = new peerSessionMod.PeerSession(
      'nas',
      'https://portal.example.com',
      false,
      '',
      '',
      {
        customStun: 'stun:stun.example.com:3478',
        turnUrl: 'turn:[::::]:3478',
        turnUser: 'u1',
        turnPass: 'p1',
        relayOnly: true,
      },
      {
        onStatus: (s, detail) => statuses2.push({ s, detail }),
        onLog: () => {},
        onAuthRequired: () => {},
        onAuthFailed: () => {},
        onKeyMismatch: () => {},
        onAuthenticated: () => {},
        onDisconnected: () => {},
      }
    );
    await session2.connect();
    assert.equal(rtcCtorCalls, prevRtcCalls, 'corrupt relayOnly TURN must fail before RTCPeerConnection');
    assert.equal(wsCloseCount, prevWsCalls, 'corrupt relayOnly TURN must fail before opening signaling');
    assert.equal(statuses2.at(-1)?.s, 'error');
    assert.match(statuses2.at(-1)?.detail || '', /TURN Relay Only.*valid TURN URI/i);
    session2.destroy();

    // Case 3 (NS-02 pre-handshake): signaling advertising a small-order Ed25519 agent_pk fails closed before RTCPeerConnection.
    const smallOrderPk = protoVectors.ed25519_small_order_pubkeys[0].pk_b64;
    globalThis.WebSocket = class SmallOrderAgentWS {
      static OPEN = 1;
      static CLOSED = 3;
      readyState = 1;
      constructor() {
        queueMicrotask(() => {
          this.onopen?.();
          this.onmessage?.({
            data: JSON.stringify({
              type: 'joined',
              node_id: 'nas',
              session_id: 'sess-small-pk',
              online: true,
              require_visitor_auth: false,
              agent_pk: smallOrderPk,
            }),
          });
        });
      }
      send() {}
      close() {
        this.readyState = 3;
        wsCloseCount++;
      }
    };
    const prevRtcBeforeSmall = rtcCtorCalls;
    const statuses3 = [];
    const session3 = new peerSessionMod.PeerSession(
      'nas',
      'https://portal.example.com',
      false,
      '',
      '',
      { customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false },
      {
        onStatus: (s, detail) => statuses3.push({ s, detail }),
        onLog: () => {},
        onAuthRequired: () => {},
        onAuthFailed: () => {},
        onKeyMismatch: () => {},
        onAuthenticated: () => {},
        onDisconnected: () => {},
      }
    );
    await session3.connect();
    await new Promise((r) => setTimeout(r, 30));
    assert.equal(rtcCtorCalls, prevRtcBeforeSmall, 'small-order agent_pk must fail before RTCPeerConnection');
    assert.equal(statuses3.at(-1)?.s, 'error');
    assert.match(statuses3.at(-1)?.detail || '', /Invalid agent_pk/i);
    session3.destroy();
  } finally {
    globalThis.RTCPeerConnection = origRTCPC;
    globalThis.WebSocket = origWS;
    globalThis.location = origLocation;
  }
});

test('NS-02: Ed25519 small-order torsion keys & non-canonical Base64URL rejected in both WebCrypto and PureJS paths', async () => {
  assert.equal(protoVectors.ed25519_small_order_pubkeys.length, 8);
  const nc = protoVectors.ed25519_non_canonical_b64;

  // 1. All 8 canonical small-order keys + non-canonical encodings flagged and rejected across WebCrypto & PureJS.
  for (const tc of protoVectors.ed25519_small_order_pubkeys) {
    const pkBytes = fromHex(tc.pk_hex);
    const sigBytes = fromHex(tc.sig_hex);
    const msg = cryptoMod.appendLenPrefixed('p2pgw-v7:register-v2:', [tc.node_id, tc.nonce]);

    assert.equal(
      cryptoMod.isSmallOrderEd25519PublicKey(pkBytes),
      true,
      `${tc.name} must be detected as small-order`
    );
    assert.equal(
      await cryptoMod.verifyEd25519(pkBytes, msg, sigBytes),
      false,
      `verifyEd25519 (WebCrypto) must reject small-order key ${tc.name}`
    );
    assert.equal(
      await cryptoMod.verifyEd25519PureJS(pkBytes, msg, sigBytes),
      false,
      `verifyEd25519PureJS must reject small-order key ${tc.name}`
    );
  }

  for (const nonCanonHex of [
    '0100000000000000000000000000000000000000000000000000000000000080',
    'ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
    'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    'edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
    'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f',
    'eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
  ]) {
    assert.equal(cryptoMod.isSmallOrderEd25519PublicKey(fromHex(nonCanonHex)), true);
  }

  // 2. Valid RFC 8032 key & signature succeeds in BOTH WebCrypto and PureJS fallback paths.
  const validPK = fromHex(nc.valid_pk_hex);
  const validSig = fromHex(nc.valid_sig_hex);
  const validMsg = cryptoMod.appendLenPrefixed('p2pgw-v7:register-v2:', [nc.node_id, nc.nonce]);
  assert.equal(cryptoMod.isSmallOrderEd25519PublicKey(validPK), false);
  assert.equal(await cryptoMod.verifyEd25519(validPK, validMsg, validSig), true);
  assert.equal(await cryptoMod.verifyEd25519PureJS(validPK, validMsg, validSig), true);

  // Also test verifyEd25519 fallback path when WebCrypto throws NotSupportedError.
  const origImportKey = crypto.subtle.importKey;
  try {
    crypto.subtle.importKey = async () => {
      const err = new Error('Ed25519 not supported');
      err.name = 'NotSupportedError';
      throw err;
    };
    assert.equal(await cryptoMod.verifyEd25519(validPK, validMsg, validSig), true);
    for (const tc of protoVectors.ed25519_small_order_pubkeys) {
      const msg = cryptoMod.appendLenPrefixed('p2pgw-v7:register-v2:', [tc.node_id, tc.nonce]);
      assert.equal(
        await cryptoMod.verifyEd25519(fromHex(tc.pk_hex), msg, fromHex(tc.sig_hex)),
        false,
        `verifyEd25519 NotSupportedError fallback must reject ${tc.name}`
      );
    }
  } finally {
    crypto.subtle.importKey = origImportKey;
  }

  // 3. verifyAnswerTranscript rejects all 8 small-order keys & non-canonical Base64URL.
  const offerDesc = {
    fp: 'a'.repeat(64),
    ice_ufrag: 'ufrag1234',
    ice_pwd: 'password1234567890123456',
    setup: 'actpass',
    mid: '0',
    sctp_port: 5000,
    max_msg_size: 65536,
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
  for (const tc of protoVectors.ed25519_small_order_pubkeys) {
    assert.equal(
      await sdpMod.verifyAnswerTranscript(tc.pk_b64, 'testnode', tc.nonce, offerDesc, answerDesc, tc.sig_b64),
      false,
      `verifyAnswerTranscript must reject small-order key ${tc.name}`
    );
  }

  // 4. base64UrlDecode accepts canonical and throws on every non-canonical variant.
  assert.deepEqual(cryptoMod.base64UrlDecode(nc.valid_pk_b64), validPK);
  assert.deepEqual(cryptoMod.base64UrlDecode(nc.valid_sig_b64), validSig);
  for (const v of [...nc.invalid_pk_variants, ...nc.invalid_sig_variants]) {
    assert.throws(
      () => cryptoMod.base64UrlDecode(v.value),
      /base64url/i,
      `base64UrlDecode must reject ${v.name}`
    );
  }
});

test('NS-04: extractSessionDescriptor RFC 8841 §6.1 omitted max-message-size defaults to 65536', () => {
  assert.ok(protoVectors.sdp_max_message_size.length > 0);
  const fp = 'ab'.repeat(32);
  const buildSdp = (mmsAttr) => {
    const lines = [
      'v=0',
      'o=- 1 2 IN IP4 127.0.0.1',
      's=-',
      't=0 0',
      'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
      'c=IN IP4 0.0.0.0',
      'a=ice-ufrag:ufrag1234',
      'a=ice-pwd:passwordpasswordpassword1234',
      `a=fingerprint:sha-256 ${sdpMod.formatColonFingerprint(fp)}`,
      'a=setup:actpass',
      'a=mid:0',
      'a=sctp-port:5000',
    ];
    if (mmsAttr !== null) {
      lines.push(`a=max-message-size:${mmsAttr}`);
    }
    return lines.join('\r\n') + '\r\n';
  };

  for (const tc of protoVectors.sdp_max_message_size) {
    if (tc.valid) {
      const desc = sdpMod.extractSessionDescriptor(buildSdp(tc.attr_value), 2);
      assert.equal(desc.max_msg_size, tc.expected, `NS-04 ${tc.name}`);
    } else {
      assert.throws(
        () => sdpMod.extractSessionDescriptor(buildSdp(tc.attr_value), 2),
        /below minimum/i,
        `NS-04 ${tc.name} must throw`
      );
    }
  }
});
