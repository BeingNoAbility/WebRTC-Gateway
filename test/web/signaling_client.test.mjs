import assert from 'node:assert/strict';
import test from 'node:test';
import { loadTsModule } from './_loader.mjs';

const sigMod = await loadTsModule('web/src/portal/core/signaling_client.ts');
const { SignalingClient } = sigMod;

const VALID_DESC = {
  fp: 'a'.repeat(64),
  ice_ufrag: 'abcd1234',
  ice_pwd: 'abcdefghijklmnopqrstuvwx',
  setup: 'active',
  mid: '0',
  sctp_port: 5000,
  max_msg_size: 262144,
  sdp_ver: 2,
};

function installFakeWebSocketAndLocation(origin) {
  const prevLocation = globalThis.location;
  const prevWs = globalThis.WebSocket;
  const instances = [];

  class FakeWebSocket {
    static CONNECTING = 0;
    static OPEN = 1;
    static CLOSING = 2;
    static CLOSED = 3;

    constructor(url) {
      this.url = url;
      this.readyState = FakeWebSocket.OPEN;
      this.sent = [];
      this.closedCalls = [];
      this.onopen = null;
      this.onmessage = null;
      this.onerror = null;
      this.onclose = null;
      instances.push(this);
    }
    send(payload) {
      this.sent.push(payload);
    }
    close(code, reason) {
      this.readyState = FakeWebSocket.CLOSED;
      this.closedCalls.push({ code, reason });
    }
    emitMessage(objOrStr) {
      const data = typeof objOrStr === 'string' ? objOrStr : JSON.stringify(objOrStr);
      this.onmessage?.({ data });
    }
    emitError() {
      this.onerror?.(new Event('error'));
    }
    emitClose() {
      this.readyState = FakeWebSocket.CLOSED;
      this.onclose?.({});
    }
  }

  Object.defineProperty(globalThis, 'location', {
    value: new URL(origin),
    configurable: true,
    writable: true,
  });
  globalThis.WebSocket = FakeWebSocket;

  return {
    instances,
    FakeWebSocket,
    restore() {
      Object.defineProperty(globalThis, 'location', {
        value: prevLocation,
        configurable: true,
        writable: true,
      });
      globalThis.WebSocket = prevWs;
    },
  };
}

test('SignalingClient: http->ws and https->wss URL construction & concurrent connect() deduplication', async () => {
  // 1. https -> wss with URI-encoded nodeId
  const httpsEnv = installFakeWebSocketAndLocation('https://portal.example:8443');
  try {
    const joinedEvents = [];
    const client = new SignalingClient('node/with space', {
      onJoined: (m) => joinedEvents.push(m),
    });

    const p1 = client.connect();
    const p2 = client.connect();
    assert.equal(p1, p2, 'concurrent connect() calls MUST return the exact same pending promise');
    assert.equal(httpsEnv.instances.length, 1);
    assert.equal(
      httpsEnv.instances[0].url,
      'wss://portal.example:8443/ws/client/node%2Fwith%20space'
    );

    httpsEnv.instances[0].emitMessage({
      type: 'joined',
      node_id: 'node/with space',
      session_id: 'sess-1',
      online: true,
      require_visitor_auth: true,
      cross_origin_isolated: true,
      agent_pk: 'pk_base64',
    });

    const msg = await p1;
    assert.equal(msg.sessionId, 'sess-1');
    assert.equal(msg.online, true);
    assert.equal(msg.crossOriginIsolated, true);
    assert.equal(msg.agentPk, 'pk_base64');
    assert.equal(joinedEvents.length, 1);
    assert.equal(client.isOpen(), true);

    // Calling connect() when already open & joined resolves immediately without opening a 2nd socket
    const cached = await client.connect();
    assert.equal(cached.sessionId, 'sess-1');
    assert.equal(httpsEnv.instances.length, 1);
    client.close();
  } finally {
    httpsEnv.restore();
  }

  // 2. http -> ws
  const httpEnv = installFakeWebSocketAndLocation('http://127.0.0.1:8888');
  try {
    const client = new SignalingClient('devnode', {});
    const p = client.connect();
    assert.equal(httpEnv.instances[0].url, 'ws://127.0.0.1:8888/ws/client/devnode');
    client.close();
    await assert.rejects(p, /Signaling client closed/);
  } finally {
    httpEnv.restore();
  }
});

test('SignalingClient: peer_status, valid/malformed answer Fail-Closed drop, candidate, error, sendOffer & sendCandidate', async () => {
  const env = installFakeWebSocketAndLocation('https://portal.example');
  try {
    const peerStatuses = [];
    const answers = [];
    const candidates = [];
    const errors = [];
    let disconnects = 0;

    const client = new SignalingClient('home', {
      onPeerStatus: (m) => peerStatuses.push(m),
      onAnswer: (m) => answers.push(m),
      onCandidate: (m) => candidates.push(m),
      onError: (m) => errors.push(m),
      onDisconnected: () => disconnects++,
    });

    // Fail-Closed before open
    assert.throws(() => client.sendOffer({ desc: VALID_DESC, nonce: 'n1' }), /not open/);

    const p = client.connect();
    const ws = env.instances[0];
    ws.emitMessage({ type: 'joined', session_id: 's1', online: false, agent_pk: 'pk1' });
    await p;

    // Garbage / non-JSON / non-string payloads must be silently ignored
    ws.onmessage({ data: 12345 });
    ws.emitMessage('{bad-json');
    ws.emitMessage({ noType: true });

    ws.emitMessage({
      type: 'peer_status',
      online: true,
      require_visitor_auth: false,
      cross_origin_isolated: true,
      agent_pk: 'pk2',
    });
    assert.equal(peerStatuses.length, 1);
    assert.equal(peerStatuses[0].online, true);
    assert.equal(peerStatuses[0].agentPk, 'pk2');

    // Malformed SessionDescriptor answer MUST be dropped Fail-Closed
    ws.emitMessage({
      type: 'answer',
      desc: { ice_ufrag: 'bad', ice_pwd: 'short', fp_alg: 'md5', fp_val: '00', setup: 'actpass' },
      pk: 'pk2',
      sig: 'sig1',
    });
    assert.equal(answers.length, 0, 'malformed answer descriptor must be dropped');

    // Valid answer forwarded
    ws.emitMessage({
      type: 'answer',
      desc: VALID_DESC,
      pk: 'pk2',
      sig: 'sig_ok',
    });
    assert.equal(answers.length, 1);
    assert.equal(answers[0].sig, 'sig_ok');
    assert.equal(answers[0].sessionId, 's1');

    // Candidate & error
    ws.emitMessage({ type: 'candidate', candidate: 'cand:1', sdp_mid: '0', sdp_mline_index: 0 });
    ws.emitMessage({ type: 'candidate', candidate: 999 }); // ignored
    assert.equal(candidates.length, 1);
    assert.equal(candidates[0].sdpMLineIndex, 0);

    ws.emitMessage({ type: 'error', code: 'OFFER_RATE_LIMITED', error: 'slow down' });
    assert.equal(errors.length, 1);
    assert.equal(errors[0].code, 'OFFER_RATE_LIMITED');

    // sendOffer & sendCandidate serialization
    client.sendOffer({ desc: VALID_DESC, nonce: 'nonce-abc' });
    client.sendCandidate('cand:local', '0', 0);
    client.sendCandidate('cand:null-idx', null, null);
    assert.deepEqual(JSON.parse(ws.sent[0]), { type: 'offer', desc: VALID_DESC, nonce: 'nonce-abc' });
    assert.deepEqual(JSON.parse(ws.sent[1]), {
      type: 'candidate',
      candidate: 'cand:local',
      sdp_mid: '0',
      sdp_mline_index: 0,
    });
    assert.deepEqual(JSON.parse(ws.sent[2]), {
      type: 'candidate',
      candidate: 'cand:null-idx',
      sdp_mid: '',
    });

    // Unplanned drop after join fires onDisconnected and rejects subsequent sends
    ws.emitClose();
    assert.equal(disconnects, 1);
    assert.equal(client.isOpen(), false);
    assert.throws(() => client.sendCandidate('x', '0', 0), /not open/);
  } finally {
    env.restore();
  }
});

test('SignalingClient: close() cancels pending connect, superseded old WS is isolated & joinTimer timeout rejects', async () => {
  const env = installFakeWebSocketAndLocation('https://portal.example');
  const prevSetTimeout = globalThis.setTimeout;
  const prevClearTimeout = globalThis.clearTimeout;
  let capturedTimers = [];
  let clearedTimers = new Set();
  let timerSeq = 1;

  globalThis.setTimeout = (fn, ms) => {
    const id = timerSeq++;
    capturedTimers.push({ id, fn, ms });
    return id;
  };
  globalThis.clearTimeout = (id) => {
    clearedTimers.add(id);
  };

  try {
    let disconnects = 0;
    const client = new SignalingClient('home', {
      onDisconnected: () => disconnects++,
    });

    // 1. close() cancels pending connect & clears joinTimer without firing onDisconnected
    const pClose = client.connect();
    const timer1 = capturedTimers.at(-1);
    assert.equal(timer1.ms, 10_000);
    client.close();
    await assert.rejects(pClose, /Signaling client closed/);
    assert.equal(clearedTimers.has(timer1.id), true, 'close() must clear joinTimer');
    assert.equal(disconnects, 0);

    // 2. Join timeout triggers close and rejects with 'Signaling join timeout'
    const pTimeout = client.connect();
    const wsTimedOut = env.instances.at(-1);
    const timer2 = capturedTimers.at(-1);
    timer2.fn();
    await assert.rejects(pTimeout, /Signaling join timeout/);
    assert.equal(wsTimedOut.closedCalls.length, 1);
    assert.equal(disconnects, 0);

    // 3. Superseded old WS callbacks MUST be isolated from new connection
    const p1 = client.connect();
    const oldWs = env.instances.at(-1);
    oldWs.emitMessage({ type: 'joined', session_id: 's-old', online: true, agent_pk: 'pk' });
    await p1;
    // Simulate broken readyState so a fresh connect() supersedes oldWs while oldWs still exists
    oldWs.readyState = env.FakeWebSocket.CLOSING;
    const p2 = client.connect();
    const newWs = env.instances.at(-1);
    assert.notEqual(newWs, oldWs);
    // Firing onclose on oldWs MUST NOT affect newWs or fire onDisconnected
    oldWs.onclose?.({});
    assert.equal(disconnects, 0);
    newWs.emitMessage({ type: 'joined', session_id: 's-new', online: true, agent_pk: 'pk' });
    const joined2 = await p2;
    assert.equal(joined2.sessionId, 's-new');
    client.close();
  } finally {
    globalThis.setTimeout = prevSetTimeout;
    globalThis.clearTimeout = prevClearTimeout;
    env.restore();
  }
});
