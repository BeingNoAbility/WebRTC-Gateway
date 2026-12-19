import assert from 'node:assert/strict';
import test from 'node:test';
import { loadTsModule } from './_loader.mjs';
import {
  createMockExtendableEvent,
  createMockExtendableMessageEvent,
  createMockFetchEvent,
  createMockPortPair,
  createMockSwScope,
  flushMicrotasks,
} from './_helpers.mjs';

const swMod = await loadTsModule('web/src/sw/sw.ts');
const regMod = await loadTsModule('web/src/sw/session_registry.ts');
const { createServiceWorkerRuntime } = swMod;
const { SessionRegistry } = regMod;

const SW_ORIGIN = 'https://sbx-unit.sandbox.example';
const PORTAL_ORIGIN = 'https://portal.example';

function makeValidMeta(overrides = {}) {
  return {
    nodeId: 'homeserver',
    backendOrigin: 'http://192.0.2.10:8080',
    sameSiteMode: false,
    cookieSecureContext: true,
    pinnedPk: '',
    initialCookies: [],
    targetSubpath: '/',
    ...overrides,
  };
}

function attachResponsiveBridge(runtime, swScope, tabId = 'tab_1', meta = makeValidMeta()) {
  const bridgePair = createMockPortPair();
  const ackPair = createMockPortPair();
  const receivedOnPortal = [];
  bridgePair.port1.onmessage = (ev) => {
    receivedOnPortal.push(ev);
    if (ev.data?.type === 'BRIDGE_PING') {
      bridgePair.port1.postMessage({ type: 'BRIDGE_PONG', pingId: ev.data.pingId });
    }
  };

  const ev = createMockExtendableMessageEvent(
    {
      type: 'SW_ATTACH_PORT',
      tabId,
      portalOrigin: PORTAL_ORIGIN,
      meta,
    },
    {
      source: { id: 'bridge-win', type: 'window', url: `${SW_ORIGIN}/__p2p_gw__/bridge.html?tab=${tabId}` },
      ports: [bridgePair.port2, ackPair.port2],
    }
  );
  runtime.handleMessage(ev);
  return { ev, bridgePair, ackPair, receivedOnPortal };
}

test('sw.ts: install/activate/attach lifecycle and SW_ATTACH_PORT Fail-Closed source/origin/meta validation', async () => {
  const swScope = createMockSwScope({ origin: SW_ORIGIN });
  const registry = new SessionRegistry(new Set([PORTAL_ORIGIN]));
  const runtime = createServiceWorkerRuntime(swScope, { registry });

  runtime.attach();
  assert.ok(swScope._listeners.get('install')?.length === 1);
  assert.ok(swScope._listeners.get('activate')?.length === 1);
  assert.ok(swScope._listeners.get('message')?.length === 1);
  assert.ok(swScope._listeners.get('fetch')?.length === 1);

  const installEv = createMockExtendableEvent();
  runtime.handleInstall(installEv);
  await installEv.waitAll();
  assert.equal(swScope._getSkipWaitingCalls(), 1);

  const activateEv = createMockExtendableEvent();
  runtime.handleActivate(activateEv);
  await activateEv.waitAll();
  assert.equal(swScope._getClaimCalls(), 1);

  // Fail-Closed SW_ATTACH_PORT cases:
  const badCases = [
    {
      label: 'non-bridge pathname',
      source: { id: 'c1', type: 'window', url: `${SW_ORIGIN}/index.html` },
      data: { type: 'SW_ATTACH_PORT', tabId: 't1', portalOrigin: PORTAL_ORIGIN, meta: makeValidMeta() },
    },
    {
      label: 'wrong source origin',
      source: { id: 'c2', type: 'window', url: 'https://evil.example/__p2p_gw__/bridge.html' },
      data: { type: 'SW_ATTACH_PORT', tabId: 't1', portalOrigin: PORTAL_ORIGIN, meta: makeValidMeta() },
    },
    {
      label: 'worker source instead of window',
      source: { id: 'c3', type: 'worker', url: `${SW_ORIGIN}/__p2p_gw__/bridge.html` },
      data: { type: 'SW_ATTACH_PORT', tabId: 't1', portalOrigin: PORTAL_ORIGIN, meta: makeValidMeta() },
    },
    {
      label: 'malformed BackendMeta',
      source: { id: 'c4', type: 'window', url: `${SW_ORIGIN}/__p2p_gw__/bridge.html` },
      data: { type: 'SW_ATTACH_PORT', tabId: 't1', portalOrigin: PORTAL_ORIGIN, meta: { bad: true } },
    },
    {
      label: 'untrusted portalOrigin',
      source: { id: 'c5', type: 'window', url: `${SW_ORIGIN}/__p2p_gw__/bridge.html` },
      data: { type: 'SW_ATTACH_PORT', tabId: 't1', portalOrigin: 'https://evil-portal.example', meta: makeValidMeta() },
    },
  ];

  for (const tc of badCases) {
    const portPair = createMockPortPair();
    const ackPair = createMockPortPair();
    const acks = [];
    ackPair.port1.onmessage = (e) => acks.push(e.data);
    runtime.handleMessage(
      createMockExtendableMessageEvent(tc.data, {
        source: tc.source,
        ports: [portPair.port2, ackPair.port2],
      })
    );
    await flushMicrotasks();
    assert.deepEqual(acks, [{ type: 'SW_ATTACH_ACK', ok: false }], `expected Fail-Closed reject for ${tc.label}`);
    assert.equal(portPair.port2.closed, true, `rejected bridgePort must be closed (${tc.label})`);
  }
  assert.equal(registry.getActiveSessionCount(), 0);

  // Valid SW_ATTACH_PORT succeeds:
  const okAcks = [];
  const { ev, ackPair } = attachResponsiveBridge(runtime, swScope, 'tab_ok');
  ackPair.port1.onmessage = (e) => okAcks.push(e.data);
  await ev.waitAll();
  await flushMicrotasks();
  assert.deepEqual(okAcks, [{ type: 'SW_ATTACH_ACK', ok: true }]);
  assert.equal(registry.getActiveSessionCount(), 1);
});

test('sw.ts: SW_WS_OPEN invalid target, unbound eviction, dead bridgePort eviction & live TUNNEL_WS_OPEN with cookie broadcast', async () => {
  const swScope = createMockSwScope({ origin: SW_ORIGIN });
  const registry = new SessionRegistry(new Set([PORTAL_ORIGIN]));
  const runtime = createServiceWorkerRuntime(swScope, { registry });

  const appClient = swScope._registerClient({
    id: 'client-root',
    type: 'window',
    frameType: 'nested',
    url: `${SW_ORIGIN}/app`,
  });
  const siblingClient = swScope._registerClient({
    id: 'client-sibling',
    type: 'window',
    frameType: 'nested',
    url: `${SW_ORIGIN}/child`,
  });

  // 1. Invalid target (not starting with '/')
  {
    const wsPair = createMockPortPair();
    const wsMsgs = [];
    wsPair.port1.onmessage = (e) => wsMsgs.push(e.data);
    runtime.handleMessage(
      createMockExtendableMessageEvent(
        { type: 'SW_WS_OPEN', target: 'https://evil.example/ws' },
        { source: appClient, ports: [wsPair.port2] }
      )
    );
    await flushMicrotasks();
    assert.equal(wsMsgs[0]?.type, 'WS_ERROR');
    assert.match(wsMsgs[0]?.message, /Invalid WebSocket target/);
    assert.equal(wsPair.port2.closed, true);
  }

  // 2. Unbound live nested app client -> emits P2P_SW_EVICTED + WS_ERROR
  {
    const wsPair = createMockPortPair();
    const wsMsgs = [];
    wsPair.port1.onmessage = (e) => wsMsgs.push(e.data);
    const ev = createMockExtendableMessageEvent(
      { type: 'SW_WS_OPEN', target: '/ws/chat' },
      { source: appClient, ports: [wsPair.port2] }
    );
    runtime.handleMessage(ev);
    await ev.waitAll();
    await flushMicrotasks();
    assert.equal(wsMsgs[0]?.type, 'WS_ERROR');
    assert.match(wsMsgs[0]?.message, /unbound WebSocket client/);
    assert.equal(appClient.messages.at(-1)?.type, 'P2P_SW_EVICTED');
  }

  // 3. Bound client with live bridgePort -> forwards TUNNEL_WS_OPEN + commits & broadcasts inline cookies
  const { ev: attachEv, receivedOnPortal } = attachResponsiveBridge(runtime, swScope, 'tab_ws');
  await attachEv.waitAll();
  registry.bindClient('client-root', 'tab_ws', true);
  registry.bindClient('client-sibling', 'tab_ws', false);

  {
    const wsPair = createMockPortPair();
    const ev = createMockExtendableMessageEvent(
      {
        type: 'SW_WS_OPEN',
        target: '/ws/live',
        protocols: ['chat.v1'],
        seq: 1,
        mutations: [{ op: 'set', name: 'sid', value: 'abc', path: '/' }],
      },
      { source: appClient, ports: [wsPair.port2] }
    );
    runtime.handleMessage(ev);
    await ev.waitAll();
    await flushMicrotasks();
    const openMsg = receivedOnPortal.find((m) => m.data?.type === 'TUNNEL_WS_OPEN');
    assert.ok(openMsg, 'expected TUNNEL_WS_OPEN forwarded over bridgePort');
    assert.equal(openMsg.data.target, '/ws/live');
    assert.deepEqual(openMsg.data.protocols, ['chat.v1']);
    assert.equal(openMsg.data.cookieMutations.length, 1);
    assert.equal(openMsg.ports[0], wsPair.port2);
    // Sibling client receives cookie delta broadcast
    assert.ok(
      siblingClient.messages.some(
        (m) => m.type === 'P2P_COOKIE_MIRROR_UPDATE' && m.deltas?.some((d) => d.name === 'sid')
      ),
      'sibling client must receive broadcast of inline WS cookie mutation'
    );
  }

  // 4. Dead bridgePort -> evicts port, notifies P2P_SW_EVICTED, sends WS_ERROR
  {
    const sess = registry.getSessionByTabId('tab_ws');
    sess.port.close();
    appClient.messages.length = 0;
    const wsPair = createMockPortPair();
    const wsMsgs = [];
    wsPair.port1.onmessage = (e) => wsMsgs.push(e.data);
    const ev = createMockExtendableMessageEvent(
      { type: 'SW_WS_OPEN', target: '/ws/after-drop' },
      { source: appClient, ports: [wsPair.port2] }
    );
    runtime.handleMessage(ev);
    await ev.waitAll();
    await flushMicrotasks();
    assert.equal(wsMsgs[0]?.type, 'WS_ERROR');
    assert.match(wsMsgs[0]?.message, /session unavailable/);
    assert.equal(appClient.messages.at(-1)?.type, 'P2P_SW_EVICTED');
    assert.equal(registry.getSessionByTabId('tab_ws') ?? null, null);
  }
});

test('sw.ts: P2P_SW_KEEPALIVE, SW_PREPARE_DOWNLOAD (bound & evicted) & SW_COOKIE_MUTATE stale-seq rejection', async () => {
  const swScope = createMockSwScope({ origin: SW_ORIGIN });
  const registry = new SessionRegistry(new Set([PORTAL_ORIGIN]));
  const runtime = createServiceWorkerRuntime(swScope, { registry });

  const rootClient = swScope._registerClient({
    id: 'c-root',
    type: 'window',
    frameType: 'nested',
    url: `${SW_ORIGIN}/`,
  });
  const siblingClient = swScope._registerClient({
    id: 'c-sib',
    type: 'window',
    frameType: 'nested',
    url: `${SW_ORIGIN}/sub`,
  });

  // 1. P2P_SW_KEEPALIVE when unbound does NOT emit P2P_SW_EVICTED
  {
    const ev = createMockExtendableMessageEvent(
      { type: 'P2P_SW_KEEPALIVE' },
      { source: rootClient }
    );
    runtime.handleMessage(ev);
    assert.equal(ev._pending.length, 0);
    assert.equal(rootClient.messages.length, 0);
  }

  // 2. SW_PREPARE_DOWNLOAD when evicted (0 active sessions + live nested client) emits P2P_SW_EVICTED
  {
    const replyPair = createMockPortPair();
    const replies = [];
    replyPair.port1.onmessage = (e) => replies.push(e.data);
    const ev = createMockExtendableMessageEvent(
      { type: 'SW_PREPARE_DOWNLOAD', target: '/file.bin', filename: 'file.bin' },
      { source: rootClient, ports: [replyPair.port2] }
    );
    runtime.handleMessage(ev);
    await ev.waitAll();
    await flushMicrotasks();
    assert.deepEqual(replies, [{ ok: false, evicted: true }]);
    assert.equal(rootClient.messages.at(-1)?.type, 'P2P_SW_EVICTED');
  }

  // Attach & bind session
  const { ev: attachEv } = attachResponsiveBridge(runtime, swScope, 'tab_misc');
  await attachEv.waitAll();
  registry.bindClient('c-root', 'tab_misc', true);
  registry.bindClient('c-sib', 'tab_misc', false);

  // 3. P2P_SW_KEEPALIVE when bound extends event via waitUntil
  {
    const ev = createMockExtendableMessageEvent(
      { type: 'P2P_SW_KEEPALIVE' },
      { source: rootClient }
    );
    runtime.handleMessage(ev);
    assert.equal(ev._pending.length, 1);
  }

  // 4. SW_PREPARE_DOWNLOAD when bound issues valid single-use download token
  {
    const replyPair = createMockPortPair();
    const replies = [];
    replyPair.port1.onmessage = (e) => replies.push(e.data);
    runtime.handleMessage(
      createMockExtendableMessageEvent(
        { type: 'SW_PREPARE_DOWNLOAD', target: '/report.pdf', filename: 'report.pdf' },
        { source: rootClient, ports: [replyPair.port2] }
      )
    );
    await flushMicrotasks();
    assert.equal(replies[0]?.ok, true);
    assert.equal(typeof replies[0]?.token, 'string');
    assert.ok(replies[0].token.length >= 16);
  }

  // 5. SW_COOKIE_MUTATE: fresh seq applies & broadcasts; stale seq returns applied:false without broadcast
  {
    const ack1 = createMockPortPair();
    const acks1 = [];
    ack1.port1.onmessage = (e) => acks1.push(e.data);
    const ev1 = createMockExtendableMessageEvent(
      {
        type: 'SW_COOKIE_MUTATE',
        seq: 5,
        mutations: [{ op: 'set', name: 'theme', value: 'dark', path: '/' }],
      },
      { source: rootClient, ports: [ack1.port2] }
    );
    runtime.handleMessage(ev1);
    await ev1.waitAll();
    await flushMicrotasks();
    assert.deepEqual(acks1, [{ type: 'COOKIE_MUTATE_ACK', seq: 5, applied: true }]);
    assert.equal(siblingClient.messages.length, 1);

    // Stale seq=3 MUST be rejected Fail-Closed with applied:false and zero sibling broadcast
    siblingClient.messages.length = 0;
    const ack2 = createMockPortPair();
    const acks2 = [];
    ack2.port1.onmessage = (e) => acks2.push(e.data);
    const ev2 = createMockExtendableMessageEvent(
      {
        type: 'SW_COOKIE_MUTATE',
        seq: 3,
        mutations: [{ op: 'set', name: 'theme', value: 'light', path: '/' }],
      },
      { source: rootClient, ports: [ack2.port2] }
    );
    runtime.handleMessage(ev2);
    await ev2.waitAll();
    await flushMicrotasks();
    assert.deepEqual(acks2, [{ type: 'COOKIE_MUTATE_ACK', seq: 3, applied: false }]);
    assert.equal(siblingClient.messages.length, 0);
  }
});

test('sw.ts: fetch routing priority (/enter -> /boot.js -> /download -> bypass -> handleFetchEvent)', async () => {
  const swScope = createMockSwScope({
    origin: SW_ORIGIN,
    userAgent: 'Mozilla/5.0 (X11; Linux x86_64; rv:136.0) Gecko/20100101 Firefox/136.0',
  });
  const registry = new SessionRegistry(new Set([PORTAL_ORIGIN]));
  const calls = [];
  const runtime = createServiceWorkerRuntime(swScope, {
    registry,
    handleBootScriptRequest: async () => {
      calls.push('boot');
      return new Response('// boot', { status: 200 });
    },
    handleDownloadRequest: async () => {
      calls.push('download');
      return new Response('bin', { status: 200 });
    },
    handleFetchEvent: async () => {
      calls.push('fetch');
      return new Response('app', { status: 200 });
    },
  });

  // 1. /__p2p_gw__/enter (Firefox UA -> uses scriptless 200 <meta refresh>)
  const { ev: attachEv } = attachResponsiveBridge(runtime, swScope, 'tab_route');
  await attachEv.waitAll();
  registry.registerEnterNonce('nonce_abc123', 'tab_route', '/dashboard');
  const enterEv = createMockFetchEvent(
    {
      url: `${SW_ORIGIN}/__p2p_gw__/enter?tab=tab_route&nonce=nonce_abc123&next=%2Fdashboard`,
      method: 'GET',
      mode: 'navigate',
      destination: 'iframe',
    },
    { resultingClientId: 'root-gecko' }
  );
  runtime.handleFetch(enterEv);
  assert.equal(enterEv.wasResponded(), true);
  const enterResp = await enterEv.getResponse();
  assert.equal(enterResp.status, 200);
  assert.ok((await enterResp.text()).includes('http-equiv="refresh"'));

  // 2. /__p2p_gw__/boot.js
  const bootEv = createMockFetchEvent({
    url: `${SW_ORIGIN}/__p2p_gw__/boot.js`,
    method: 'GET',
    mode: 'no-cors',
    destination: 'script',
  });
  runtime.handleFetch(bootEv);
  assert.equal((await bootEv.getResponse()).status, 200);

  // 3. /__p2p_gw__/download
  const dlEv = createMockFetchEvent({
    url: `${SW_ORIGIN}/__p2p_gw__/download?token=abc`,
    method: 'GET',
    mode: 'navigate',
    destination: 'iframe',
  });
  runtime.handleFetch(dlEv);
  assert.equal((await dlEv.getResponse()).status, 200);

  // 4. Bypass: cross-origin, blob:, and static /__p2p_gw__/assets/* MUST NOT call respondWith
  for (const bypassUrl of [
    'https://external.example/img.png',
    'blob:https://sbx-unit.sandbox.example/1234',
    `${SW_ORIGIN}/__p2p_gw__/assets/patch.abc123.js`,
  ]) {
    const bypassEv = createMockFetchEvent({ url: bypassUrl, method: 'GET' });
    runtime.handleFetch(bypassEv);
    assert.equal(bypassEv.wasResponded(), false, `must bypass ${bypassUrl}`);
  }

  // 5. Regular same-origin app request -> handleFetchEvent
  const appEv = createMockFetchEvent({ url: `${SW_ORIGIN}/api/items`, method: 'GET' });
  runtime.handleFetch(appEv);
  assert.equal(appEv.wasResponded(), true);
  assert.equal(await (await appEv.getResponse()).text(), 'app');

  assert.deepEqual(calls, ['boot', 'download', 'fetch']);
});
