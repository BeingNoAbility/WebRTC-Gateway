import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop, flushMicrotasks, waitForCondition } from './_helpers.mjs';

const [
  htmlMod,
  urlMod,
  fetchMod,
  sessionRegMod,
  cookieSyncMod,
  patchMod,
  portalBridgeMod,
  muxMod,
  frameMod,
  tlvMod,
] = await Promise.all([
  loadTsModule('web/src/sw/html_injector.ts'),
  loadTsModule('web/src/shared/url_rewrite.ts'),
  loadTsModule('web/src/sw/fetch_router.ts'),
  loadTsModule('web/src/sw/session_registry.ts'),
  loadTsModule('web/src/sw/cookie_sync.ts'),
  loadTsModule('web/src/patch/ws_patch.ts'),
  loadTsModule('web/src/portal/core/bridge.ts'),
  loadTsModule('web/src/protocol/mux.ts'),
  loadTsModule('web/src/protocol/frame.ts'),
  loadTsModule('web/src/protocol/tlv.ts'),
]);
test('CookieMirror & parseDocumentCookieAssignment: JS set + delete (Max-Age=0), UTF-8 safe, zero document.cookie', () => {
  const mirror = new cookieSyncMod.CookieMirror();
  mirror.applyDeltas([{ op: 'set', name: 'theme', value: 'dark', path: '/' }]);
  assert.equal(mirror.serializeForPath('/app'), 'theme=dark');

  const setMut = patchMod.parseDocumentCookieAssignment('csrf=中文🚀tok; Path=/; Max-Age=3600', '/app/page');
  assert.equal(setMut.op, 'set');
  assert.equal(setMut.value, '中文🚀tok');

  mirror.applyClientMutations([setMut], { clientId: 'c1', seq: 1 });
  assert.ok(mirror.serializeForPath('/app').includes('csrf=中文🚀tok'));
  const pending1 = mirror.drainPendingMutations();
  assert.equal(pending1.length, 1);
  assert.equal(pending1[0].op, 'set');

  // Delete mutation (`Max-Age=0`) removes cookie cleanly (no zombie cookie!).
  const delMut = patchMod.parseDocumentCookieAssignment('theme=; Max-Age=0; Path=/', '/');
  assert.equal(delMut.op, 'del');
  mirror.applyClientMutations([delMut], { clientId: 'c1', seq: 2 });
  assert.ok(!mirror.serializeForPath('/').includes('theme='));
  const pending2 = mirror.drainPendingMutations();
  assert.equal(pending2.length, 1);
  assert.equal(pending2[0].op, 'del');

  // Out-of-order lower seq is ignored.
  mirror.applyClientMutations([{ op: 'set', name: 'theme', value: 'stale', path: '/' }], { clientId: 'c1', seq: 1 });
  assert.ok(!mirror.serializeForPath('/').includes('theme=stale'));

  // V7 RFC 6265 strict validation in parseDocumentCookieAssignment:
  assert.equal(patchMod.parseDocumentCookieAssignment('sid=1; HttpOnly', '/'), null, 'JS must not set HttpOnly');
  assert.equal(
    patchMod.parseDocumentCookieAssignment('a=1; Domain=evil.example', { pathname: '/', allowedHosts: ['app.local'] }),
    null,
    'mismatched Domain must be rejected'
  );
  assert.equal(
    patchMod.parseDocumentCookieAssignment('__Host-x=1; Secure; Path=/app', { pathname: '/', isSecureContext: true }),
    null,
    '__Host- with non-root Path must be rejected'
  );
  assert.equal(
    patchMod.parseDocumentCookieAssignment('__Secure-x=1; Secure', { pathname: '/', isSecureContext: false }),
    null,
    '__Secure- on HTTP must be rejected'
  );
  const badMaxAge = patchMod.parseDocumentCookieAssignment('k=v; Max-Age=10abc', '/');
  assert.equal(badMaxAge?.expires, undefined, 'non-integer Max-Age must be ignored per RFC 6265');

  // Non-destructive peekPendingMutations / commitPendingMutations preserves mutations on failed send!
  mirror.applyClientMutations([{ op: 'set', name: 'k1', value: 'v1', path: '/' }], { clientId: 'c1', seq: 3 });
  const peek1 = mirror.peekPendingMutations();
  assert.equal(peek1.mutations.length, 1);
  // Before commit, another peek still sees k1!
  assert.equal(mirror.peekPendingMutations().mutations.length, 1);
  // New mutation arrives while first request is in-flight; committing old watermark preserves newer mutation!
  mirror.applyClientMutations([{ op: 'set', name: 'k2', value: 'v2', path: '/' }], { clientId: 'c1', seq: 4 });
  mirror.commitPendingMutations(peek1.watermark);
  const peek2 = mirror.peekPendingMutations();
  assert.deepEqual(peek2.mutations.map((m) => m.name), ['k2']);
});

test('Pre-RC Stability Regressions (G25 wsByClient cleanup & G23 Agent-restart cookie snapshot sync)', async () => {
  const regMod = await loadTsModule('web/src/sw/session_registry.ts');
  const bridgeMod = await loadTsModule('web/src/portal/core/bridge.ts');

  // 1. G25: Long-lived SPA WS churn MUST clean up wsByClient via BRIDGE_WS_CLOSED (zero unbounded growth).
  {
    const syncedDeltas = [];
    const reg = new regMod.SessionRegistry(new Set(['https://portal.example.com']), {
      onBridgeCookieDeltas: (_sess, deltas) => syncedDeltas.push(...deltas),
    });
    const ch = new MessageChannel();
    const attached = reg.attachPort(
      'tab-g25',
      'https://portal.example.com',
      {
        nodeId: 'demo',
        backendOrigin: 'http://127.0.0.1:8080',
        sameSiteMode: false,
        initialCookies: [
          { op: 'set', name: 'theme', value: 'dark', path: '/' },
          { op: 'set', name: 'stale_tok', value: 'old', path: '/' },
        ],
      },
      ch.port1
    );
    assert.equal(attached, true);
    const sess = reg.getSessionByTabId('tab-g25');
    assert.ok(sess);

    for (let i = 0; i < 100; i++) {
      reg.registerClientWebSocket(sess, 'client-spa', `ws_${i}`);
    }
    assert.equal(sess.wsByClient.get('client-spa')?.size, 100);
    for (let i = 0; i < 100; i++) {
      ch.port2.postMessage({ type: 'BRIDGE_WS_CLOSED', wsId: `ws_${i}` });
    }
    await waitForCondition(() => sess.wsByClient.size === 0, 2000, 'wsByClient cleanup');
    assert.equal(sess.wsByClient.size, 0, 'BRIDGE_WS_CLOSED must reclaim wsByClient entries and empty client sets');

    // Negative: pruning a closed client MUST NOT emit stale TUNNEL_WS_ABORT after clean closes.
    const aborts = [];
    ch.port2.onmessage = (ev) => {
      if (ev.data?.type === 'TUNNEL_WS_ABORT') aborts.push(ev.data.wsId);
    };
    await reg.pruneDeadClientWebSockets({ clients: { get: async () => undefined } });
    await flushEventLoop();
    assert.deepEqual(aborts, [], 'cleaned-up WS IDs must never trigger spurious TUNNEL_WS_ABORT');

    // 2. G23: Authoritative cookie replacement on silent reconnect.
    // 2a. Same Agent snapshot -> zero redundant deltas.
    syncedDeltas.length = 0;
    ch.port2.postMessage({
      type: 'BRIDGE_META_UPDATE',
      replaceCookies: true,
      meta: {
        nodeId: 'demo',
        backendOrigin: 'http://127.0.0.1:8080',
        sameSiteMode: false,
        initialCookies: [
          { op: 'set', name: 'theme', value: 'dark', path: '/' },
          { op: 'set', name: 'stale_tok', value: 'old', path: '/' },
        ],
      },
    });
    await flushEventLoop();
    assert.deepEqual(syncedDeltas, [], 'identical snapshot on normal silent reconnect must emit zero redundant deltas');

    // 2b. Queue an offline JS cookie mutation, then simulate Agent restart (empty initialCookies).
    sess.cookieMirror.applyClientMutations(
      [{ op: 'set', name: 'draft', value: '1', path: '/' }],
      { queueForUpstream: true }
    );
    ch.port2.postMessage({
      type: 'BRIDGE_META_UPDATE',
      replaceCookies: true,
      meta: {
        nodeId: 'demo',
        backendOrigin: 'http://127.0.0.1:8080',
        sameSiteMode: false,
        initialCookies: [],
      },
    });
    await waitForCondition(
      () => syncedDeltas.filter((d) => d.op === 'del').length >= 2,
      2000,
      'Agent restart cookie del deltas'
    );
    const deletedNames = syncedDeltas.filter((d) => d.op === 'del').map((d) => d.name).sort();
    assert.deepEqual(deletedNames, ['stale_tok', 'theme'], 'Agent restart must clear stale cookies and emit del deltas');
    const serialized = sess.cookieMirror.serializeForPath('/');
    assert.equal(serialized, 'draft=1', 'unsent offline JS cookie mutation must survive authoritative snapshot replacement');

    ch.port1.close();
    ch.port2.close();
  }

  // 3. TunnelBridge emits BRIDGE_WS_CLOSED when a WS stream terminates.
  {
    const bridge = new bridgeMod.TunnelBridge();
    const bCh = new MessageChannel();
    const bridgeDown = [];
    bCh.port2.onmessage = (ev) => bridgeDown.push(ev.data);
    bridge.attachBridgePort(bCh.port1);
    bridge.setContext(
      {
        openWSStream: async () => {
          throw new Error('simulated dial failure');
        },
      },
      'https://sbx.example.net',
      { nodeId: 'demo', backendOrigin: 'http://127.0.0.1:8080', sameSiteMode: false },
      null,
      true
    );
    const wsCh = new MessageChannel();
    await bridge.handleWsOpen(
      { type: 'TUNNEL_WS_OPEN', wsId: 'ws_fail_1', tabId: 'tab-1', target: '/ws', protocols: [] },
      wsCh.port1
    );
    await waitForCondition(
      () => bridgeDown.some((m) => m.type === 'BRIDGE_META_UPDATE' && m.replaceCookies === true),
      2000,
      'BRIDGE_META_UPDATE replaceCookies'
    );
    assert.ok(
      bridgeDown.some((m) => m.type === 'BRIDGE_META_UPDATE' && m.replaceCookies === true),
      'TunnelBridge.setContext(..., true) must forward replaceCookies flag'
    );
    assert.ok(
      bridgeDown.some((m) => m.type === 'BRIDGE_WS_CLOSED' && m.wsId === 'ws_fail_1'),
      'TunnelBridge must emit BRIDGE_WS_CLOSED when WS finishes or fails to open'
    );
    bridge.destroy();
    bCh.port2.close();
    wsCh.port2.close();
  }

  // 4. Firefox/Gecko W3C reserved-client race: `maybePruneClosedClients` and `pruneDeadSessions`
  //    MUST NOT evict a freshly bound `resultingClientId` while `clients.get(id)` still returns
  //    `undefined` prior to document commit!
  {
    const reg = new regMod.SessionRegistry(new Set(['https://portal.example.com']));
    const ch = new MessageChannel();
    reg.attachPort(
      'tab-ff-reserved',
      'https://portal.example.com',
      { nodeId: 'demo', backendOrigin: 'http://127.0.0.1:8080', sameSiteMode: false },
      ch.port1
    );
    reg.registerEnterNonce('nonce-firefox-reserved-16b', 'tab-ff-reserved', '/');
    const enterResp = reg.handleEnterNavigation(
      new URL('https://sbx.example.net/__p2p_gw__/enter?tab=tab-ff-reserved&nonce=nonce-firefox-reserved-16b&next=%2F'),
      'reserved-ff-uuid-1',
      '',
      { method: 'GET', mode: 'navigate', destination: 'iframe' }
    );
    assert.equal(enterResp.status, 302);
    assert.equal(reg.isBoundClient('reserved-ff-uuid-1'), true);

    // Simulate Firefox `clients.get(reservedId) === undefined` during the initial `GET /` FetchEvent!
    const fakeSwScope = { clients: { get: async () => undefined } };
    await reg.maybePruneClosedClients(fakeSwScope);
    assert.equal(
      reg.isBoundClient('reserved-ff-uuid-1'),
      true,
      'maybePruneClosedClients MUST preserve freshly bound reserved resultingClientId during commit grace window'
    );
    assert.equal(
      reg.getSessionByTabId('tab-ff-reserved')?.rootClientId,
      'reserved-ff-uuid-1',
      'rootClientId MUST NOT be wiped while initial navigation is committing'
    );

    ch.port1.close();
    ch.port2.close();
  }

  // 5. Oversized single-chunk Request.body (e.g. Chromium xhr.send(Uint8Array)) MUST be sliced to
  //    <=256 KiB tight chunks so upload progress & headTimer keepalive advance smoothly under backpressure.
  {
    const sbMod = await loadTsModule('web/src/sw/stream_bridge.ts');
    const big = new Uint8Array(1024 * 1024);
    for (let i = 0; i < big.length; i++) big[i] = (i * 17) & 0xff;
    const singleChunkReq = {
      method: 'POST',
      body: new ReadableStream({
        start(c) {
          c.enqueue(big);
          c.close();
        },
      }),
    };
    const byteTicks = [];
    let activityTicks = 0;
    let completed = 0;
    const { hasBody, bodyStream } = await sbMod.createTransferableRequestBody(singleChunkReq, {
      onActivity: () => activityTicks++,
      onBytes: (n) => byteTicks.push(n),
      onComplete: () => completed++,
    });
    assert.equal(hasBody, true);
    const reader = bodyStream.getReader();
    const out = [];
    let total = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      assert.ok(value.byteLength <= 256 * 1024, `chunk must be <=256 KiB, got ${value.byteLength}`);
      assert.equal(value.buffer.byteLength, value.byteLength, 'slice must have tight ArrayBuffer (no 64MiB structuredClone amplification)');
      out.push(value);
      total += value.byteLength;
    }
    assert.equal(total, big.byteLength);
    assert.equal(out.length, 4);
    assert.ok(byteTicks.length >= 3, `expected progressive onBytes ticks, got ${JSON.stringify(byteTicks)}`);
    assert.equal(byteTicks.reduce((a, b) => a + b, 0), big.byteLength);
    assert.ok(activityTicks >= 4, `expected periodic onActivity keepalive ticks, got ${activityTicks}`);
    assert.equal(completed, 1);
  }
});

test('Black-box repro regressions (Bugs 2, 3, 4, 5A & Obs 4.3a): protocol-relative URL, CookieStore, download tokens, child iframe & inherited subcontexts', async () => {
  const swOrigin = 'https://sbx-repro.sandbox.example:8443';
  const portalOrigin = 'https://portal.example:8443';
  const openPorts = [];
  const makeCh = () => {
    const ch = new MessageChannel();
    openPorts.push(ch.port1, ch.port2);
    return ch;
  };

  try {
    // --- 1. Observation 4.3a: Protocol-relative URLs under HTTPS sandbox wrapping HTTP target ---
    const rwCtx = {
      currentOrigin: swOrigin,
      portalOrigin,
      nodeId: 'node-a',
      targetOrigin: 'http://127.0.0.1:18081',
      baseHref: `${swOrigin}/app/`,
    };
    assert.equal(
      urlMod.rewriteBackendUrl('//127.0.0.1:18081/api/echo?x=1', rwCtx),
      '/api/echo?x=1',
      'protocol-relative URL targeting HTTP backend must rewrite to root-relative path under HTTPS sandbox'
    );
    assert.equal(
      urlMod.resolvePortalPopupUrl('//127.0.0.1:18081/page', rwCtx),
      `${portalOrigin}/#node-a?path=%2Fpage`,
      'protocol-relative popup URL targeting HTTP backend must resolve to Portal URL'
    );
    // Negative: explicit wrong scheme or foreign protocol-relative host MUST NOT be rewritten!
    assert.equal(
      urlMod.rewriteBackendUrl('https://127.0.0.1:18081/api/echo', rwCtx),
      'https://127.0.0.1:18081/api/echo',
      'explicit https:// against http:// targetOrigin must NOT be rewritten'
    );
    assert.equal(
      urlMod.rewriteBackendUrl('//evil.example/api/echo', rwCtx),
      '//evil.example/api/echo',
      'foreign protocol-relative host must NOT be rewritten'
    );
    // P3-3: rewriteWebSocketTarget protocol-relative parity + negative explicit-scheme/foreign checks
    assert.equal(
      urlMod.rewriteWebSocketTarget('//127.0.0.1:18081/ws?t=1', rwCtx),
      '/ws?t=1',
      'P3-3: protocol-relative WebSocket URL targeting HTTP backend must rewrite'
    );
    assert.equal(
      urlMod.rewriteWebSocketTarget('wss://127.0.0.1:18081/ws', rwCtx),
      null,
      'P3-3: explicit wss:// against http:// targetOrigin must NOT be rewritten'
    );
    assert.equal(
      urlMod.rewriteWebSocketTarget('//evil.example/ws', rwCtx),
      null,
      'P3-3: foreign protocol-relative WebSocket host must NOT be rewritten'
    );

    // --- 2. Bug 4: W3C window.cookieStore backed by ClientCookieMirror ---
    const cookieMirror = new (await loadTsModule('web/src/patch/cookie_patch.ts')).ClientCookieMirror();
    const emittedMuts = [];
    let fakeNow = 1_700_000_000_000;
    const { store: cs, notifyDeltas } = patchMod.createVirtualCookieStore({
      mirror: cookieMirror,
      getOrigin: () => swOrigin,
      getPathname: () => '/app/view',
      getHref: () => `${swOrigin}/app/view`,
      isSecureContext: true,
      allowedHosts: ['sbx-repro.sandbox.example', '127.0.0.1'],
      commitMutation: (m) => {
        cookieMirror.applyMutation(m, fakeNow);
        emittedMuts.push(m);
      },
      now: () => fakeNow,
    });
    const changeEvents = [];
    cs.addEventListener('change', (ev) => {
      changeEvents.push({ changed: ev.changed.map((c) => `${c.name}=${c.value}`), deleted: ev.deleted.map((c) => c.name) });
    });

    await cs.set({ name: 'k1', value: 'v1' });
    await cs.set({ name: 'k2', value: 'v2', path: '/' });
    await cs.set({ name: 'k3', value: 'v3', path: '/', secure: true });
    await cs.set({ name: 'k4', value: 'v4', path: '/', sameSite: 'strict' });
    await cs.set({ name: 'k5', value: 'v5', path: '/', expires: fakeNow + 3_600_000 });
    await cs.set({ name: 'k6', value: 'v6', path: '/', domain: 'sbx-repro.sandbox.example' });
    await cs.set('k7', 'v7');
    await cs.delete('k1');

    const allCookies = await cs.getAll();
    const names = allCookies.map((c) => `${c.name}=${c.value}`).sort();
    assert.deepEqual(names, ['k2=v2', 'k3=v3', 'k4=v4', 'k5=v5', 'k6=v6', 'k7=v7']);
    const k4 = await cs.get('k4');
    assert.equal(k4?.sameSite, 'strict');
    assert.equal(await cs.get('k1'), null);
    assert.ok(cookieMirror.serialize('/app/view', fakeNow).includes('k7=v7'));
    assert.ok(!cookieMirror.serialize('/app/view', fakeNow).includes('k1=v1'));
    assert.equal(changeEvents.length, 8, 'every set/delete must dispatch change event');
    notifyDeltas([{ op: 'set', name: 'srv', value: 'ok', path: '/' }]);
    assert.equal(changeEvents[changeEvents.length - 1].changed[0], 'srv=ok');

    // Negative tests for virtual CookieStore: cross-origin url, foreign domain, illegal chars, non-secure target!
    await assert.rejects(() => cs.get({ url: 'https://evil.example/' }), TypeError);
    await assert.rejects(() => cs.set({ name: 'bad', value: 'x', domain: 'evil.example' }), TypeError);
    await assert.rejects(() => cs.set({ name: 'bad', value: 'x', domain: '1' }), TypeError);
    await assert.rejects(() => cs.set({ name: 'bad', value: 'x', domain: 'example' }), TypeError);
    await assert.rejects(() => cs.set({ name: 'bad', value: 'x', domain: '.sandbox.example' }), TypeError);
    await assert.rejects(() => cs.set({ name: 'bad;name', value: 'x' }), TypeError);
    await assert.rejects(() => cs.set({ name: 'k', value: 'a;b' }), TypeError);
    await assert.rejects(() => cs.set({ name: '__Host-x', value: '1', path: '/sub' }), TypeError);
    await assert.rejects(() => cs.set({ name: '__Secure-x', value: '1', secure: false }), TypeError);
    await assert.rejects(() => cs.set({ name: 'k', value: 'v', sameSite: 'none', secure: false }), TypeError);
    await assert.rejects(() => cs.set({ name: 'k', value: 'x'.repeat(4096) }), TypeError);
    await cs.set({ name: 'k_max', value: 'x'.repeat(4091) }); // 5 + 4091 == 4096 (RFC 6265bis §5.6)
    await cs.delete('k_max');

    // P2-4: Inheriting Secure on update + no spurious delete event on missing cookie + expired set delta -> deleted + ev.target === cs!
    await cs.set({ name: 'sec_tok', value: 'old', path: '/', secure: true });
    await cs.set('sec_tok', 'new');
    assert.equal((await cs.get('sec_tok'))?.secure, true, 'P2-4: updating existing Secure cookie must preserve secure=true');
    const prevEventCount = changeEvents.length;
    await cs.delete('nonexistent_cookie');
    assert.equal(changeEvents.length, prevEventCount, 'P2-4: deleting non-existent cookie must not emit change event');
    let lastEventTarget = null;
    cs.addEventListener('change', (ev) => { lastEventTarget = ev.target; }, { once: true });
    notifyDeltas([{ op: 'set', name: 'exp_srv', value: 'gone', path: '/', expires: fakeNow - 1000 }]);
    assert.equal(lastEventTarget, cs, 'P2-4: CookieStore change event target must be cookieStore itself');
    assert.equal(changeEvents[changeEvents.length - 1].deleted[0], 'exp_srv', 'P2-4: expired set delta must report in deleted[]');

    const { store: httpCs } = patchMod.createVirtualCookieStore({
      mirror: new (await loadTsModule('web/src/patch/cookie_patch.ts')).ClientCookieMirror(),
      getOrigin: () => swOrigin,
      getPathname: () => '/',
      getHref: () => `${swOrigin}/`,
      isSecureContext: false,
      allowedHosts: ['sbx-repro.localhost', '192.0.2.10'],
      commitMutation: () => {},
      now: () => fakeNow,
    });
    await assert.rejects(() => httpCs.set({ name: 'k', value: 'v', secure: true }), TypeError);
    await assert.rejects(() => httpCs.set({ name: 'k', value: 'v', sameSite: 'none' }), TypeError);
    await assert.rejects(() => httpCs.set({ name: 'k', value: 'v', domain: 'localhost' }), TypeError);
    await assert.rejects(() => httpCs.set({ name: '__Secure-k', value: 'v' }), TypeError);
    await httpCs.set({ name: 'plain', value: 'ok' }); // non-secure cookie allowed on HTTP target!

    // --- 3. Bug 5A: /__p2p_gw__/download single-use tokens, Content-Disposition & 302 redirect chaining ---
    assert.equal(
      fetchMod.buildDownloadContentDisposition(
        'attachment; filename="fallback.bin"; filename*=UTF-8\'\'%E4%B8%AD%E6%96%87%E6%96%87%E4%BB%B6.bin',
        '',
        '/dl-attachment'
      ),
      'attachment; filename="fallback.bin"; filename*=UTF-8\'\'%E4%B8%AD%E6%96%87%E6%96%87%E4%BB%B6.bin'
    );
    const customCd = fetchMod.buildDownloadContentDisposition('', '中文报表.csv', '/export');
    assert.ok(customCd.startsWith('attachment; filename="download.csv"; filename*=UTF-8\'\'%E4%B8%AD%E6%96%87%E6%8A%A5%E8%A1%A8.csv'));
    // P3-2: ASCII control characters (0x01..0x1F, 0x7F) must be stripped from Content-Disposition filenames!
    const ctlCd = fetchMod.buildDownloadContentDisposition('', 'a\x07\x1bb\x7fc.txt', '/dl/%1bfile');
    assert.equal(/[\x00-\x1f\x7f]/.test(ctlCd), false, `Content-Disposition must never contain CTL bytes: ${JSON.stringify(ctlCd)}`);

    const dlReg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const dlCh = makeCh();
    dlReg.attachPort(
      'tab-dl',
      portalOrigin,
      { nodeId: 'formnode', backendOrigin: 'http://127.0.0.1:18102', isStaticMode: false, sameSiteMode: false },
      dlCh.port1
    );
    dlReg.bindClient('c-dl-root', 'tab-dl', true);
    // Negative: gateway internal or protocol-relative download target rejected!
    assert.equal(dlReg.registerDownloadToken('tab-dl', '/__p2p_gw__/sw.js', ''), null);
    assert.equal(dlReg.registerDownloadToken('tab-dl', '//evil.example/a', ''), null);

    dlCh.port2.onmessage = (ev) => {
      const msg = ev.data;
      if (msg?.type !== 'TUNNEL_FETCH_REQUEST') return;
      const reqPort = ev.ports[0];
      reqPort.postMessage({ type: 'REQ_ACK' });
      if (msg.target === '/dl-redir') {
        reqPort.postMessage({
          type: 'RESP_START',
          status: 302,
          respFlags: 0,
          headers: [{ name: 'location', value: '/dl-final' }],
          cookieDeltas: [],
          hasBody: false,
        });
        reqPort.postMessage({ type: 'RESP_DONE' });
      } else if (msg.target === '/dl-ext-redir') {
        reqPort.postMessage({
          type: 'RESP_START',
          status: 302,
          respFlags: 0,
          headers: [{ name: 'location', value: 'https://evil.example/phish.exe' }],
          cookieDeltas: [],
          hasBody: false,
        });
        reqPort.postMessage({ type: 'RESP_DONE' });
      } else if (msg.target === '/dl-404') {
        reqPort.postMessage({
          type: 'RESP_START',
          status: 404,
          respFlags: 0,
          headers: [{ name: 'content-type', value: 'text/plain' }],
          cookieDeltas: [],
          hasBody: false,
        });
        reqPort.postMessage({ type: 'RESP_DONE' });
      } else {
        const bodyStream = new ReadableStream({
          start(c) {
            c.enqueue(new TextEncoder().encode('DATA'));
            c.close();
          },
        });
        reqPort.postMessage(
          {
            type: 'RESP_START',
            status: 200,
            respFlags: 0,
            headers: [
              { name: 'content-type', value: 'application/octet-stream' },
              {
                name: 'content-disposition',
                value: 'attachment; filename="fallback.bin"; filename*=UTF-8\'\'%E4%B8%AD%E6%96%87%E6%96%87%E4%BB%B6.bin',
              },
            ],
            cookieDeltas: [],
            hasBody: true,
            bodyStream,
          },
          [bodyStream]
        );
        reqPort.postMessage({ type: 'RESP_DONE' });
      }
    };

    const mockDlSwScope = {
      location: { origin: swOrigin },
      clients: { get: async () => undefined, matchAll: async () => [] },
    };
    const makeDlEvent = (tok, overrides = {}) => ({
      clientId: '',
      resultingClientId: '',
      waitUntil() {},
      request: {
        url: `${swOrigin}/__p2p_gw__/download?token=${encodeURIComponent(tok)}`,
        method: overrides.method ?? 'GET',
        mode: overrides.mode ?? 'navigate',
        destination: overrides.destination ?? 'iframe',
        credentials: 'include',
        referrer: `${swOrigin}/`,
        headers: new Headers(),
      },
    });

    // Negative: destination === 'document' MUST be blocked 403!
    const tokDoc = dlReg.registerDownloadToken('tab-dl', '/dl-final', '');
    const respDoc = await fetchMod.handleDownloadRequest(mockDlSwScope, dlReg, makeDlEvent(tokDoc, { destination: 'document' }));
    assert.equal(respDoc.status, 403, 'download route MUST reject destination=document');

    // Positive: 302 same-origin redirect -> chained single-use token -> 200 DATA + exact filename*!
    const tokRedir = dlReg.registerDownloadToken('tab-dl', '/dl-redir', '');
    const respRedir = await fetchMod.handleDownloadRequest(mockDlSwScope, dlReg, makeDlEvent(tokRedir));
    assert.equal(respRedir.status, 302);
    const nextLoc = respRedir.headers.get('location') || '';
    assert.ok(nextLoc.startsWith('/__p2p_gw__/download?token='), `expected chained download token, got ${nextLoc}`);
    // Replay of consumed token MUST fail 403!
    const respReplay = await fetchMod.handleDownloadRequest(mockDlSwScope, dlReg, makeDlEvent(tokRedir));
    assert.equal(respReplay.status, 403, 'download token must be strictly single-use');

    const chainedTok = new URL(nextLoc, swOrigin).searchParams.get('token');
    const respFinal = await fetchMod.handleDownloadRequest(mockDlSwScope, dlReg, makeDlEvent(chainedTok));
    assert.equal(respFinal.status, 200);
    assert.equal(
      respFinal.headers.get('content-disposition'),
      'attachment; filename="fallback.bin"; filename*=UTF-8\'\'%E4%B8%AD%E6%96%87%E6%96%87%E4%BB%B6.bin'
    );
    assert.equal(await respFinal.text(), 'DATA');

    // Negative: cross-origin redirect -> 403; 404 upstream HTML -> sandboxed text/plain on dlFrame OR 204 on bound fallback!
    const tokExt = dlReg.registerDownloadToken('tab-dl', '/dl-ext-redir', '');
    assert.equal((await fetchMod.handleDownloadRequest(mockDlSwScope, dlReg, makeDlEvent(tokExt))).status, 403);
    const tok404 = dlReg.registerDownloadToken('tab-dl', '/dl-404', 'err.bin');
    const resp404 = await fetchMod.handleDownloadRequest(mockDlSwScope, dlReg, makeDlEvent(tok404));
    assert.equal(resp404.status, 404);
    assert.equal(resp404.headers.get('content-disposition'), null, 'non-2xx download response must NOT force Content-Disposition: attachment');
    assert.ok(
      resp404.headers.get('content-security-policy')?.includes('sandbox'),
      'P1-2: non-2xx hidden-iframe download error MUST enforce CSP sandbox (zero script execution / SW exposure)'
    );
    const tok404Bound = dlReg.registerDownloadToken('tab-dl', '/dl-404', 'err.bin');
    const resp404Bound = await fetchMod.handleDownloadRequest(mockDlSwScope, dlReg, {
      ...makeDlEvent(tok404Bound),
      clientId: 'c-dl-root',
    });
    assert.equal(resp404Bound.status, 204, 'P1-2: non-2xx fallback download from bound appFrame must return 204 to keep appFrame intact');

    // P2-3: DeadBridgePortError in Tier 2 multi-tab download MUST notify ONLY dead tab's clients, NEVER healthy sibling tab!
    const dlCh2 = makeCh();
    dlReg.attachPort(
      'tab-dl-healthy',
      portalOrigin,
      { nodeId: 'formnode2', backendOrigin: 'http://127.0.0.1:18103', isStaticMode: false, sameSiteMode: false },
      dlCh2.port1
    );
    dlReg.bindClient('c-dl-healthy-root', 'tab-dl-healthy', true);
    const deadTabEvictMsgs = [];
    const healthyTabEvictMsgs = [];
    const tier2DlSwScope = {
      location: { origin: swOrigin },
      clients: {
        get: async (id) => {
          if (id === 'c-dl-root') return { id, type: 'window', frameType: 'nested', url: `${swOrigin}/a`, postMessage: (m) => deadTabEvictMsgs.push(m) };
          if (id === 'c-dl-healthy-root') return { id, type: 'window', frameType: 'nested', url: `${swOrigin}/b`, postMessage: (m) => healthyTabEvictMsgs.push(m) };
          return undefined;
        },
        matchAll: async () => [
          { id: 'c-dl-healthy-root', type: 'window', frameType: 'nested', url: `${swOrigin}/b`, postMessage: (m) => healthyTabEvictMsgs.push(m) },
        ],
      },
    };
    const tokDead = dlReg.registerDownloadToken('tab-dl', '/dl-final', '');
    dlReg.getSessionByTabId('tab-dl').port = null; // trigger immediate DeadBridgePortError for tab-dl
    const deadDlResp = await fetchMod.handleDownloadRequest(tier2DlSwScope, dlReg, makeDlEvent(tokDead));
    assert.equal(deadDlResp.status, 503);
    assert.equal(deadTabEvictMsgs.length, 1, 'P2-3: dead download tab must receive P2P_SW_EVICTED');
    assert.equal(healthyTabEvictMsgs.length, 0, 'P2-3: healthy sibling Tier 2 tab must NEVER receive P2P_SW_EVICTED');

    // --- 4. Bug 3 & Bug 2: Same-origin child iframe authorization + blob Worker & srcdoc binding ---
    const subReg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const subCh1 = makeCh();
    subReg.attachPort(
      'tab-1',
      portalOrigin,
      { nodeId: 'repro3', backendOrigin: 'http://127.0.0.1:18093', isStaticMode: false, sameSiteMode: false },
      subCh1.port1
    );
    subReg.bindClient('c-root-1', 'tab-1', true);

    const mockSubClients = new Map([
      ['c-root-1', { id: 'c-root-1', type: 'window', frameType: 'nested', url: `${swOrigin}/app` }],
      ['c-bridge', { id: 'c-bridge', type: 'window', frameType: 'nested', url: `${swOrigin}/__p2p_gw__/bridge.html?tab=x` }],
      ['c-blob-1', { id: 'c-blob-1', type: 'worker', frameType: 'none', url: `blob:${swOrigin}/1111-aaaa` }],
      ['c-blob-evil', { id: 'c-blob-evil', type: 'worker', frameType: 'none', url: 'blob:https://evil.example/9999' }],
      ['c-srcdoc-1', { id: 'c-srcdoc-1', type: 'window', frameType: 'nested', url: 'about:srcdoc' }],
    ]);
    const mockSubSwScope = {
      location: { origin: swOrigin },
      clients: {
        get: async (id) => mockSubClients.get(id),
        matchAll: async () => Array.from(mockSubClients.values()).filter((c) => c.type === 'window'),
      },
    };

    // Bug 3 Positive: bound WindowClient referrer authorizes initial HTML child iframe (isRoot=false!)
    const refSess = await subReg.resolveBoundReferrerSession(mockSubSwScope, `${swOrigin}/app`);
    assert.equal(refSess?.tabId, 'tab-1');
    // Origin-only referrer (`Referrer-Policy: origin`) also resolves cleanly when unambiguous:
    assert.equal((await subReg.resolveBoundReferrerSession(mockSubSwScope, `${swOrigin}/`))?.tabId, 'tab-1');
    // Bug 3 Negative: empty, cross-site, and bridge.html referrers MUST all return null!
    assert.equal(await subReg.resolveBoundReferrerSession(mockSubSwScope, ''), null);
    assert.equal(await subReg.resolveBoundReferrerSession(mockSubSwScope, 'https://evil.example/app'), null);
    assert.equal(await subReg.resolveBoundReferrerSession(mockSubSwScope, `${swOrigin}/__p2p_gw__/bridge.html?tab=x`), null);

    // Bug 3 Positive + Negative for SW_EXPECT_CHILD_NAV (including P1-1 Sec-Fetch-Site / Origin / dangling clear!):
    assert.equal(subReg.registerChildNavExpectation('c-bridge', '/inner.html', 'GET'), false, 'unbound bridge.html MUST NOT register child nav');
    assert.equal(subReg.registerChildNavExpectation('c-root-1', '/inner.html?dyn=1', 'POST'), true);
    // P1-1 Negative: Cross-site referrer, Sec-Fetch-Site: cross-site/same-site, cross-origin Origin, Origin: null, or missing Origin on POST MUST ALL fail WITHOUT consuming the expectation!
    assert.equal(subReg.consumeChildNavExpectation('/inner.html?dyn=1', 'POST', 'https://evil.example/', swOrigin, '', swOrigin), null);
    assert.equal(subReg.consumeChildNavExpectation('/inner.html?dyn=1', 'POST', '', swOrigin, 'cross-site', 'https://evil.example'), null);
    assert.equal(subReg.consumeChildNavExpectation('/inner.html?dyn=1', 'POST', '', swOrigin, 'same-site', swOrigin), null);
    assert.equal(subReg.consumeChildNavExpectation('/inner.html?dyn=1', 'POST', '', swOrigin, '', 'https://evil.example'), null);
    assert.equal(subReg.consumeChildNavExpectation('/inner.html?dyn=1', 'POST', '', swOrigin, '', 'null'), null);
    assert.equal(subReg.consumeChildNavExpectation('/inner.html?dyn=1', 'POST', '', swOrigin, '', ''), null, 'P1-1: POST child nav MUST require Origin === swOrigin');
    // Matching same-origin POST (even with no-referrer) succeeds once:
    assert.equal(subReg.consumeChildNavExpectation('/inner.html?dyn=1', 'POST', '', swOrigin, 'same-origin', swOrigin)?.tabId, 'tab-1');
    assert.equal(subReg.consumeChildNavExpectation('/inner.html?dyn=1', 'POST', '', swOrigin, 'same-origin', swOrigin), null, 'child nav expectation must be single-use');
    // P1-1: clearChildNavExpectation removes dangling token immediately when bound child navigates via replacesClientId!
    assert.equal(subReg.registerChildNavExpectation('c-root-1', '/rebound.html', 'GET'), true);
    subReg.clearChildNavExpectation('tab-1', '/rebound.html', 'GET');
    assert.equal(subReg.consumeChildNavExpectation('/rebound.html', 'GET', '', swOrigin, '', ''), null, 'P1-1: cleared expectation must not dangle');

    // Bug 2 Positive: blob Worker & srcdoc iframe resolve and bind with isRoot=false!
    assert.equal(subReg.registerBlobWorker('c-bridge', `blob:${swOrigin}/1111-aaaa`, swOrigin), false);
    assert.equal(subReg.registerBlobWorker('c-root-1', `blob:${swOrigin}/1111-aaaa`, swOrigin), true);
    const blobSess = await subReg.resolveInheritedSubcontextSession(mockSubSwScope, 'c-blob-1', '');
    assert.equal(blobSess?.tabId, 'tab-1');
    assert.equal(subReg.isBoundClient('c-blob-1'), true);
    assert.equal(subReg.getSessionByTabId('tab-1').rootClientId, 'c-root-1', 'blob Worker MUST NOT overwrite rootClientId');

    const srcdocSess = await subReg.resolveInheritedSubcontextSession(mockSubSwScope, 'c-srcdoc-1', `${swOrigin}/app`);
    assert.equal(srcdocSess?.tabId, 'tab-1');
    assert.equal(subReg.isBoundClient('c-srcdoc-1'), true);
    assert.equal(subReg.getSessionByTabId('tab-1').rootClientId, 'c-root-1', 'srcdoc iframe MUST NOT overwrite rootClientId');

    // Bug 2 Negative: foreign blob Worker & unbound bridge.html MUST return null!
    assert.equal(await subReg.resolveInheritedSubcontextSession(mockSubSwScope, 'c-blob-evil', ''), null);
    assert.equal(await subReg.resolveInheritedSubcontextSession(mockSubSwScope, 'c-bridge', `${swOrigin}/app`), null);

    // Tier 2 multi-tab isolation negative test: 2 tabs on same origin with identical URL -> ambiguous referrer/unregistered blob MUST fail closed (403, NOT 503!)
    const subCh2 = makeCh();
    subReg.attachPort(
      'tab-2',
      portalOrigin,
      { nodeId: 'repro3-b', backendOrigin: 'http://127.0.0.1:18094', isStaticMode: false, sameSiteMode: false },
      subCh2.port1
    );
    subReg.bindClient('c-root-2', 'tab-2', true);
    mockSubClients.set('c-root-2', { id: 'c-root-2', type: 'window', frameType: 'nested', url: `${swOrigin}/app` });
    mockSubClients.set('c-blob-unreg', { id: 'c-blob-unreg', type: 'worker', frameType: 'none', url: `blob:${swOrigin}/unreg` });
    assert.equal(
      await subReg.resolveBoundReferrerSession(mockSubSwScope, `${swOrigin}/app`),
      null,
      'Tier 2 multi-tab exact URL collision MUST fail closed'
    );
    const ambigResp = await fetchMod.handleFetchEvent(mockSubSwScope, subReg, {
      clientId: 'c-blob-unreg',
      resultingClientId: '',
      waitUntil() {},
      request: {
        url: `${swOrigin}/api/echo`,
        method: 'GET',
        mode: 'cors',
        destination: '',
        credentials: 'include',
        referrer: '',
        headers: new Headers(),
      },
    });
    assert.equal(ambigResp.status, 403, 'unresolvable multi-tab blob Worker MUST return 403 (never false 503 SW evicted!)');

    // True SW eviction (0 sessions): blob Worker fetch returns 503 AND notifies live nested appFrame WindowClient!
    const emptyReg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const evictedMessages = [];
    const evictedClients = new Map([
      ['c-blob-ev', { id: 'c-blob-ev', type: 'worker', frameType: 'none', url: `blob:${swOrigin}/ev`, postMessage(m) { evictedMessages.push(['worker', m]); } }],
      ['c-app-win', { id: 'c-app-win', type: 'window', frameType: 'nested', url: `${swOrigin}/app`, postMessage(m) { evictedMessages.push(['window', m]); } }],
    ]);
    const emptySwScope = {
      location: { origin: swOrigin },
      clients: {
        get: async (id) => evictedClients.get(id),
        matchAll: async () => [evictedClients.get('c-app-win')],
      },
    };
    const evResp = await fetchMod.handleFetchEvent(emptySwScope, emptyReg, {
      clientId: 'c-blob-ev',
      resultingClientId: '',
      waitUntil() {},
      request: {
        url: `${swOrigin}/api/echo`,
        method: 'GET',
        mode: 'cors',
        destination: '',
        credentials: 'include',
        referrer: '',
        headers: new Headers(),
      },
    });
    assert.equal(evResp.status, 503);
    assert.ok(
      evictedMessages.some(([who, m]) => who === 'window' && m?.type === 'P2P_SW_EVICTED'),
      'evicted SW blob Worker request MUST notify live appFrame WindowClient for Portal recovery'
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

test('Round 4 black-box regressions (Bugs 1, 5, 7, 9, 12, 13, 14, 15): SW 3xx cookie deadlock, Content-Length/FormData progress, srcdoc pagehide, WS 1005, Sec-Fetch-*, CSP & ByteString', async () => {
  const cookieSyncMod = await loadTsModule('web/src/sw/cookie_sync.ts');
  const regMod = await loadTsModule('web/src/sw/session_registry.ts');
  const streamMod = await loadTsModule('web/src/sw/stream_bridge.ts');
  const fetchMod = await loadTsModule('web/src/sw/fetch_router.ts');
  const uploadMod = await loadTsModule('web/src/patch/xhr_upload_progress.ts');
  const wsPatchMod = await loadTsModule('web/src/patch/ws_client_patch.ts');
  const childMod = await loadTsModule('web/src/patch/child_iframe_patch.ts');
  const fetchXhrMod = await loadTsModule('web/src/patch/fetch_xhr_patch.ts');
  const bridgeMod = await loadTsModule('web/src/portal/core/bridge.ts');

  const swOrigin = 'https://sbx-r4.sandbox.example';
  const portalOrigin = 'https://portal.example';

  // 1. Bug 14 (P0): syncCookieDeltasToClients & SessionRegistry MUST use clients.matchAll() and NEVER deadlock
  //    calling clients.get(reservedResultingClientId) when a navigation's resultingClientId is in session.clientIds!
  {
    const delivered = [];
    const deadlockingGetCalls = [];
    const readySibling = {
      id: 'ready-sibling',
      type: 'window',
      url: `${swOrigin}/`,
      postMessage: (msg) => delivered.push({ to: 'ready-sibling', msg }),
    };
    const mockSwScope = {
      location: { origin: swOrigin },
      clients: {
        get: (id) => {
          if (id === 'reserved-rcid') {
            deadlockingGetCalls.push(id);
            return new Promise(() => {}); // simulates Chromium blocking until navigation commits!
          }
          if (id === 'ready-sibling') return Promise.resolve(readySibling);
          return Promise.resolve(undefined);
        },
        matchAll: async () => [readySibling],
      },
    };

    const deltas = [{ op: 'set', name: 'vis', value: 'v1', path: '/' }];
    await Promise.race([
      cookieSyncMod.syncCookieDeltasToClients(
        mockSwScope,
        '',
        ['ready-sibling', 'reserved-rcid'],
        deltas,
        'reserved-rcid'
      ),
      new Promise((_, rej) => setTimeout(() => rej(new Error('Bug 14 deadlock in syncCookieDeltasToClients')), 500)),
    ]);
    assert.equal(deadlockingGetCalls.length, 0, 'must NEVER call clients.get on reserved resultingClientId');
    assert.equal(delivered.length, 1);
    assert.equal(delivered[0].to, 'ready-sibling');

    // Also verify SessionRegistry.resolveBoundReferrerSession does NOT deadlock when reserved-rcid is bound!
    const reg = new regMod.SessionRegistry(new Set([portalOrigin]));
    const ch = new MessageChannel();
    try {
      assert.equal(
        reg.attachPort('tab-r4', portalOrigin, { nodeId: 'n1', backendOrigin: 'http://192.0.2.5:8080' }, ch.port1),
        true
      );
      reg.bindClient('ready-sibling', 'tab-r4', true);
      reg.bindClient('reserved-rcid', 'tab-r4', false);
      const resolved = await Promise.race([
        reg.resolveBoundReferrerSession(mockSwScope, `${swOrigin}/`),
        new Promise((_, rej) => setTimeout(() => rej(new Error('Bug 14 deadlock in resolveBoundReferrerSession')), 500)),
      ]);
      assert.equal(resolved?.tabId, 'tab-r4');
      assert.equal(deadlockingGetCalls.length, 0, 'resolveBoundReferrerSession must NEVER block on clients.get(reserved)');
    } finally {
      ch.port1.close();
      ch.port2.close();
    }
  }

  // 2. Bug 1 + Bug 9: X-P2P-Body-Length synthesis, SW bounded pre-buffering (small EOF, oversize fallback,
  //    slow-stream 50ms timeout without dropping chunks, zero budget leak) & FormData XhrUploadProgressTracker!
  {
    const reqWithHint = new Request(`${swOrigin}/strict`, {
      method: 'POST',
      headers: { 'x-p2p-body-length': '8', 'x-p2p-upload-id': 'u_1234567890' },
      body: '12345678',
    });
    const col = fetchMod.collectRequestHeaders(reqWithHint, swOrigin, [], true);
    assert.equal(col.headers.some((h) => h.name === 'x-p2p-body-length'), false, 'x-p2p-body-length must be stripped');
    assert.equal(col.headers.find((h) => h.name === 'content-length')?.value, '8');
    assert.equal(col.declaredUploadTotal, 8);
    // Negative: Portal sanitizeSandboxHeaders also strips x-p2p-body-length!
    const san = bridgeMod.sanitizeSandboxHeaders([
      { name: 'x-p2p-body-length', value: '8' },
      { name: 'content-length', value: '8' },
    ]);
    assert.deepEqual(san, [{ name: 'content-length', value: '8' }]);

    // SW bounded pre-buffer: small body <= cap discovers exact knownContentLength and drains cleanly with 0 leaked budget.
    const smallReq = new Request(`${swOrigin}/strict`, { method: 'POST', body: '12345678' });
    const smallRes = await streamMod.createTransferableRequestBody(smallReq, undefined, {
      prebufferForContentLength: true,
      maxPrebufferBytes: 1024,
    });
    assert.equal(smallRes.hasBody, true);
    assert.equal(smallRes.knownContentLength, 8);
    const smallBytes = new Uint8Array(await new Response(smallRes.bodyStream).arrayBuffer());
    assert.equal(new TextDecoder().decode(smallBytes), '12345678');
    assert.equal(streamMod.getActivePrebufferBytes(), 0, 'pre-buffer global budget must return to 0 after drain');

    // SW bounded pre-buffer: oversize body > cap falls back cleanly to chunked streaming without losing bytes, and cancel releases budget.
    const bigPayload = new Uint8Array(2048);
    for (let i = 0; i < bigPayload.length; i++) bigPayload[i] = i & 0xff;
    const bigReq = new Request(`${swOrigin}/up`, { method: 'POST', body: bigPayload });
    const bigRes = await streamMod.createTransferableRequestBody(bigReq, undefined, {
      prebufferForContentLength: true,
      maxPrebufferBytes: 512,
    });
    assert.equal(bigRes.hasBody, true);
    assert.equal(bigRes.knownContentLength, undefined, 'oversize body must fall back to chunked streaming');
    const bigOut = new Uint8Array(await new Response(bigRes.bodyStream).arrayBuffer());
    assert.deepEqual(bigOut, bigPayload, 'oversize pre-buffer fallback must preserve every byte intact');
    assert.equal(streamMod.getActivePrebufferBytes(), 0);

    // SW bounded pre-buffer: slow/interactive ReadableStream hits timeout and does NOT drop the pending chunk!
    let emitSlowChunk;
    const slowStream = new ReadableStream({
      start(ctrl) {
        emitSlowChunk = () => {
          ctrl.enqueue(new TextEncoder().encode('late-chunk'));
          ctrl.close();
        };
      },
    });
    const slowReq = { method: 'POST', body: slowStream, signal: undefined };
    const slowRes = await streamMod.createTransferableRequestBody(slowReq, undefined, {
      prebufferForContentLength: true,
      maxPrebufferBytes: 1024,
      prebufferTimeoutMs: 15,
    });
    assert.equal(slowRes.hasBody, true);
    assert.equal(slowRes.knownContentLength, undefined);
    setTimeout(emitSlowChunk, 5);
    const slowText = await new Response(slowRes.bodyStream).text();
    assert.equal(slowText, 'late-chunk', 'slow stream timeout handoff must NEVER drop the in-flight chunk');
    assert.equal(streamMod.getActivePrebufferBytes(), 0);

    // Bug 9: FormData estimation gives total > 0 (exactTotal: null) and fast FormData 200 fires upload progress before onload!
    const fd = new FormData();
    fd.append('title', 'demo');
    fd.append('file', new Blob([new Uint8Array(4096)], { type: 'application/pdf' }), 'doc.pdf');
    const fdSize = uploadMod.computeXhrBodyByteLength(fd);
    assert.equal(fdSize.hasBody, true);
    assert.equal(fdSize.exactTotal, null, 'FormData must NEVER claim an exact wire Content-Length');
    assert.ok(fdSize.total >= 4096, `FormData estimated total must include File size, got ${fdSize.total}`);

    const fired = [];
    const uploadListeners = new Map();
    const xhrListeners = new Map();
    const fakeUpload = {
      addEventListener: (t, fn) => { (uploadListeners.get(t) || uploadListeners.set(t, new Set()).get(t)).add(fn); },
      removeEventListener: (t, fn) => { uploadListeners.get(t)?.delete(fn); },
      dispatchEvent: (ev) => {
        fired.push({ type: ev.type, loaded: ev.loaded, total: ev.total, lc: ev.lengthComputable });
        for (const fn of uploadListeners.get(ev.type) || []) fn(ev);
        return true;
      },
    };
    const fakeXhr = {
      upload: fakeUpload,
      readyState: 1,
      status: 0,
      addEventListener: (t, fn) => { (xhrListeners.get(t) || xhrListeners.set(t, new Set()).get(t)).add(fn); },
      removeEventListener: (t, fn) => { xhrListeners.get(t)?.delete(fn); },
    };
    const tracker = new uploadMod.XhrUploadProgressTracker(() => ({ onmessage: null, close() {} }));
    const upId = tracker.track(fakeXhr, fd);
    assert.ok(upId);
    // Simulate fast 200 response arriving before BroadcastChannel delivers progress!
    fakeXhr.readyState = 2;
    fakeXhr.status = 200;
    for (const fn of xhrListeners.get('readystatechange') || []) fn();
    assert.ok(fired.some((e) => e.type === 'progress' && e.lc === true && e.total >= 4096 && e.loaded === e.total));
    assert.ok(fired.some((e) => e.type === 'load' && e.lc === true));
    assert.ok(fired.some((e) => e.type === 'loadend' && e.lc === true));
  }

  // 3. Bug 7: VirtualWebSocket.close() without args sends code 1005 + empty reason (not 1000).
  {
    const postedToSW = [];
    const origLocDesc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: { origin: swOrigin, href: `${swOrigin}/`, protocol: 'https:', host: 'sbx-r4.sandbox.example' },
    });
    try {
      const mockWin = {
        location: globalThis.location,
        origin: swOrigin,
        document: { baseURI: `${swOrigin}/` },
        WebSocket: class NativeWS {},
        EventTarget,
        Event,
        MessageEvent,
        DOMException,
        Blob,
        addEventListener: () => {},
        removeEventListener: () => {},
      };
      wsPatchMod.installVirtualWebSocket(
        { nodeId: 'n1', portalOrigin, backendOrigin: 'http://192.0.2.5:8080', cookieSecureContext: true },
        {
          getController: () => ({
            postMessage: (msg, ports) => postedToSW.push({ msg, port: ports?.[0] }),
          }),
          getReady: async () => ({ active: null }),
          addMessageListener: () => {},
        },
        () => ({ b64: '', maxSeq: 0, list: [] }),
        () => {},
        () => {},
        { targetWin: mockWin, ownerWin: mockWin }
      );
      const ws = new mockWin.WebSocket('/ws');
      const swPort = postedToSW[0].port;
      const clientMsgs = [];
      swPort.onmessage = (ev) => clientMsgs.push(ev.data);
      swPort.start?.();
      swPort.postMessage({ type: 'WS_OPEN', protocol: '' });
      await waitForCondition(() => ws.readyState === 1, 2000, 'ws OPEN');
      ws.close();
      await waitForCondition(() => clientMsgs.some((m) => m.type === 'WS_CLOSE'), 2000, 'ws WS_CLOSE');
      const closeMsg = clientMsgs.find((m) => m.type === 'WS_CLOSE');
      assert.deepEqual(closeMsg, { type: 'WS_CLOSE', code: 1005, reason: '' });
      swPort.close();
    } finally {
      if (origLocDesc) Object.defineProperty(globalThis, 'location', origLocDesc);
      else delete globalThis.location;
    }
  }

  // 4. Bug 12: collectRequestHeaders synthesizes Sec-Fetch-Site/Mode/Dest when omitted (and never spoofs same-origin).
  {
    const subReq = {
      method: 'GET',
      mode: 'cors',
      destination: '',
      credentials: 'same-origin',
      referrer: `${swOrigin}/`,
      headers: new Headers(),
    };
    const subCol = fetchMod.collectRequestHeaders(subReq, swOrigin, [], true, 'en-US', false);
    const toMap = (arr) => Object.fromEntries(arr.map((h) => [h.name, h.value]));
    const sm = toMap(subCol.headers);
    assert.equal(sm['sec-fetch-site'], 'same-origin');
    assert.equal(sm['sec-fetch-mode'], 'cors');
    assert.equal(sm['sec-fetch-dest'], 'empty');

    const rootNavReq = {
      method: 'GET',
      mode: 'navigate',
      destination: 'iframe',
      credentials: 'include',
      referrer: `${swOrigin}/`,
      headers: new Headers(),
    };
    const rootMap = toMap(fetchMod.collectRequestHeaders(rootNavReq, swOrigin, [], true, 'en-US', true).headers);
    assert.equal(rootMap['sec-fetch-dest'], 'document', 'root appFrame nav synthesizes Sec-Fetch-Dest: document');
    const childMap = toMap(fetchMod.collectRequestHeaders(rootNavReq, swOrigin, [], true, 'en-US', false).headers);
    assert.equal(childMap['sec-fetch-dest'], 'iframe', 'nested child iframe nav preserves Sec-Fetch-Dest: iframe');

    const crossMap = toMap(fetchMod.collectRequestHeaders(subReq, swOrigin, [], false, 'en-US', false).headers);
    assert.equal(crossMap['sec-fetch-site'], 'cross-site', 'untrusted client must NEVER synthesize same-origin');
  }

  // 5. Bug 13 & Bug 15 polish: non-HTML fetch preserves raw CSP; Content-Disposition trims leading space; 0x80..0x9F kept.
  {
    const nonHtml = fetchMod.buildSafeResponseHeaders(
      [{ name: 'content-security-policy', value: "default-src 'self'" }],
      { stripContentLength: false, rewriteCsp: false }
    );
    assert.equal(
      nonHtml.headers.get('content-security-policy'),
      "default-src 'self'",
      'Bug 13 polish: non-HTML subresource must not append script-src-elem'
    );

    const cd = fetchMod.sanitizeContentDisposition(
      `attachment; filename="测试 image.png"; filename*=UTF-8''%E6%B5%8B%E8%AF%95%20image.png`
    );
    assert.equal(
      cd,
      `attachment; filename="image.png"; filename*=UTF-8''%E6%B5%8B%E8%AF%95%20image.png`,
      'Bug 15 polish: filename fallback must not leave a leading space'
    );

    const c1Val = fetchMod.sanitizeResponseHeaderValue('x-custom', 'a\u0080\u009fb');
    assert.equal(c1Val, 'a\u00c2\u0080\u00c2\u009fb', 'R-01 P1-2: U+0080..U+00FF code points encode consistently as UTF-8 Fetch ByteString');
  }

  // 6. Bug 5: initial about:blank -> about:srcdoc reused-Window pagehide preserves active WS/SSE & re-arms listeners,
  //    while real removal (`about:blank`) and subsequent `srcdoc v1 -> v2` pagehide still clean up immediately!
  {
    const childListeners = new Map();
    const childDocListeners = new Map();
    let detached = 0;
    const mockFrame = { isConnected: true, hasAttribute: (a) => a === 'srcdoc' };
    const childWin = {
      origin: swOrigin,
      closed: false,
      frameElement: mockFrame,
      location: { href: 'about:blank', origin: swOrigin },
      document: {
        baseURI: `${swOrigin}/`,
        addEventListener: (t, fn) => (childDocListeners.get(t) || childDocListeners.set(t, new Set()).get(t)).add(fn),
        removeEventListener: (t, fn) => childDocListeners.get(t)?.delete(fn),
      },
      fetch: async () => new Response('ok'),
      XMLHttpRequest: class {},
      HTMLIFrameElement: class {},
      addEventListener: (t, fn) => (childListeners.get(t) || childListeners.set(t, new Set()).get(t)).add(fn),
      removeEventListener: (t, fn) => childListeners.get(t)?.delete(fn),
      dispatch: (t, ev) => { for (const fn of [...(childListeners.get(t) || [])]) fn(ev); },
    };
    const rootWin = {
      origin: swOrigin,
      location: { href: `${swOrigin}/`, origin: swOrigin },
      document: { baseURI: `${swOrigin}/`, addEventListener: () => {}, removeEventListener: () => {} },
      fetch: async () => new Response('ok'),
      XMLHttpRequest: class { open() {} },
      HTMLIFrameElement: class { get contentWindow() { return childWin; } get contentDocument() { return childWin.document; } },
      addEventListener: () => {},
      removeEventListener: () => {},
    };
    Object.defineProperty(rootWin.HTMLIFrameElement.prototype, 'contentWindow', {
      configurable: true,
      get() { return childWin; },
    });
    childMod.installChildIframePatch(
      { nodeId: 'n1', portalOrigin, backendOrigin: 'http://192.0.2.5:8080', cookieSecureContext: true },
      {
        parentWin: rootWin,
        swHandle: null,
        cookieState: {
          getUnsyncedMutationsPayload: () => ({ b64: '', maxSeq: 0, list: [] }),
          pruneUnsyncedUpTo: () => {},
          applyDeltas: () => {},
          attachToWindow: () => ({ detach: () => { detached++; }, restore: () => {} }),
        },
        notifyPortalSwEvicted: () => {},
        stubServiceWorker: () => () => {},
      }
    );
    const iframeInst = new rootWin.HTMLIFrameElement();
    void iframeInst.contentWindow;
    assert.equal(detached, 0);

    // Simulate Blink initial about:blank -> about:srcdoc commit:
    // href is still 'about:blank' synchronously during pagehide & microtask, then commits to 'about:srcdoc' before next macrotask.
    childWin.dispatch('pagehide', { persisted: false });
    await Promise.resolve();
    assert.equal(detached, 0, 'Bug 5: initial about:blank -> about:srcdoc microtask must NOT tear down live connected iframe');
    childWin.location.href = 'about:srcdoc';
    await flushEventLoop();
    assert.equal(detached, 0, 'Bug 5: initial about:blank -> about:srcdoc transition must NOT tear down reused Window');
    assert.equal(childListeners.get('pagehide')?.size, 1, 'Bug 5: pagehide listener must remain armed after srcdoc commit');

    // Simulate subsequent srcdoc v1 -> v2 reload or removal: MUST clean up immediately!
    childWin.dispatch('pagehide', { persisted: false });
    assert.equal(detached, 1, 'subsequent srcdoc pagehide MUST tear down cleanly');

    // Negative: synchronous iframe.remove() on initial about:blank srcdoc MUST clean up by microtask!
    let removedDetached = 0;
    const remFrame = { isConnected: true, hasAttribute: (a) => a === 'srcdoc' };
    const remListeners = new Map();
    const remWin = {
      origin: swOrigin,
      closed: false,
      frameElement: remFrame,
      location: { href: 'about:blank', origin: swOrigin },
      document: { baseURI: `${swOrigin}/`, addEventListener: () => {}, removeEventListener: () => {} },
      fetch: async () => new Response('ok'),
      XMLHttpRequest: class {},
      HTMLIFrameElement: class {},
      addEventListener: (t, fn) => (remListeners.get(t) || remListeners.set(t, new Set()).get(t)).add(fn),
      removeEventListener: (t, fn) => remListeners.get(t)?.delete(fn),
      dispatch: (t, ev) => { for (const fn of [...(remListeners.get(t) || [])]) fn(ev); },
    };
    const rootWin2 = {
      ...rootWin,
      HTMLIFrameElement: class {},
    };
    Object.defineProperty(rootWin2.HTMLIFrameElement.prototype, 'contentWindow', {
      configurable: true,
      get() { return remWin; },
    });
    childMod.installChildIframePatch(
      { nodeId: 'n1', portalOrigin, backendOrigin: 'http://192.0.2.5:8080', cookieSecureContext: true },
      {
        parentWin: rootWin2,
        swHandle: null,
        cookieState: {
          getUnsyncedMutationsPayload: () => ({ b64: '', maxSeq: 0, list: [] }),
          pruneUnsyncedUpTo: () => {},
          applyDeltas: () => {},
          attachToWindow: () => ({ detach: () => { removedDetached++; }, restore: () => {} }),
        },
        notifyPortalSwEvicted: () => {},
        stubServiceWorker: () => () => {},
      }
    );
    void new rootWin2.HTMLIFrameElement().contentWindow;
    remWin.dispatch('pagehide', { persisted: false });
    remFrame.isConnected = false;
    remWin.closed = true;
    await Promise.resolve();
    assert.equal(removedDetached, 1, 'Bug 5 negative: iframe.remove() on initial about:blank MUST clean up by microtask');
  }

  // 7. Adversarial P1-2: slow navigation (>15s past CLIENT_PRUNE_GRACE_MS) must NEVER deadlock pruneDeadSessions
  //    or maybePruneClosedClients on Chromium (hanging clients.get) or unbind reserved client on Firefox (omitted from matchAll)!
  {
    const reg = new regMod.SessionRegistry(new Set([portalOrigin]));
    const ch = new MessageChannel();
    const deadlockingGetIds = [];
    const committedClient = { id: 'committed-win', type: 'window', url: `${swOrigin}/` };
    const slowSwScope = {
      location: { origin: swOrigin },
      clients: {
        get: (id) => {
          deadlockingGetIds.push(id);
          return new Promise(() => {}); // simulates Chromium blocking clients.get on uncommitted resultingClientId
        },
        matchAll: async () => [committedClient], // omits reserved-slow just like Firefox/Chromium before commit
      },
    };
    try {
      reg.attachPort('tab-slow', portalOrigin, { nodeId: 'n1', backendOrigin: 'http://192.0.2.5:8080' }, ch.port1);
      ch.port2.onmessage = (ev) => {
        if (ev.data?.type === 'BRIDGE_PING') {
          ch.port2.postMessage({ type: 'BRIDGE_PONG', pingId: ev.data.pingId });
        }
      };
      ch.port2.start?.();
      reg.bindClient('committed-win', 'tab-slow', false);
      reg.bindClient('reserved-slow', 'tab-slow', true);
      reg.beginInFlightNavClient('reserved-slow');

      // Fast-forward clientBoundAt past 15s CLIENT_PRUNE_GRACE_MS and reset lastClientPruneAt.
      const origNow = Date.now;
      const baseNow = origNow();
      Date.now = () => baseNow + 60_000;
      try {
        await Promise.race([
          reg.pruneDeadSessions(slowSwScope, '', 200),
          new Promise((_, rej) => setTimeout(() => rej(new Error('P1-2 deadlock in pruneDeadSessions')), 500)),
        ]);
        await Promise.race([
          reg.maybePruneClosedClients(slowSwScope),
          new Promise((_, rej) => setTimeout(() => rej(new Error('P1-2 deadlock in maybePruneClosedClients')), 500)),
        ]);
        assert.equal(deadlockingGetIds.length, 0, 'P1-2: prune loops must use matchAll() and NEVER call clients.get()');
        assert.equal(reg.isBoundClient('reserved-slow'), true, 'P1-2: in-flight slow navigation client must NOT be pruned');
        assert.equal(reg.getBoundSession('reserved-slow')?.rootClientId, 'reserved-slow');

        // Ending in-flight navigation refreshes commit grace window so immediate post-return prune still preserves it!
        reg.endInFlightNavClient('reserved-slow');
        Date.now = () => baseNow + 65_000; // only +5s after endInFlightNavClient (< 15s grace)
        await reg.pruneDeadSessions(slowSwScope, '', 200);
        assert.equal(reg.isBoundClient('reserved-slow'), true, 'P1-2: post-return grace window must protect committing nav client');
      } finally {
        Date.now = origNow;
      }
    } finally {
      ch.port1.close();
      ch.port2.close();
    }
  }

  // 8. Adversarial P1-3: releasePrebuffer releases global budget on orphaned transferred streams,
  //    abort during slow pre-buffer rejects immediately, and saturated global cap skips pre-buffering.
  {
    // (a) Unconsumed pre-buffered stream (> 4 * 64 KiB HWM so bytes remain reserved in preChunks)
    //     released via releasePrebuffer returns activePrebufferBytes to 0.
    const orphanReq = new Request(`${swOrigin}/orphan`, { method: 'POST', body: new Uint8Array(512 * 1024) });
    const orphanRes = await streamMod.createTransferableRequestBody(orphanReq, undefined, {
      prebufferForContentLength: true,
      maxPrebufferBytes: 1024 * 1024,
    });
    assert.equal(orphanRes.knownContentLength, 512 * 1024);
    assert.ok(streamMod.getActivePrebufferBytes() > 0, 'unconsumed >256KiB pre-buffered body should reserve global budget');
    assert.equal(typeof orphanRes.releasePrebuffer, 'function');
    orphanRes.releasePrebuffer();
    assert.equal(streamMod.getActivePrebufferBytes(), 0, 'P1-3: releasePrebuffer must free orphaned pre-buffer budget');
    await orphanRes.bodyStream.cancel().catch(() => {});

    // (b) Immediate abort during slow pre-buffer rejects promptly (< 100ms vs 500ms timeout) and leaks 0 bytes.
    const ac = new AbortController();
    const stalledStream = new ReadableStream({
      start() {}, // never emits
    });
    const t0 = Date.now();
    setTimeout(() => ac.abort(), 10);
    await assert.rejects(
      () =>
        streamMod.createTransferableRequestBody(
          { method: 'POST', body: stalledStream, signal: ac.signal },
          undefined,
          { prebufferForContentLength: true, maxPrebufferBytes: 1024, prebufferTimeoutMs: 500 }
        ),
      (err) => err?.name === 'AbortError'
    );
    assert.ok(Date.now() - t0 < 200, 'P1-3: abort during pre-buffer must reject immediately without waiting timeout');
    assert.equal(streamMod.getActivePrebufferBytes(), 0);
  }

  // 9. Adversarial P2-4, P2-5, P2-6: ws.close(undefined, 'bad') -> (1000, 'bad'); empty FormData -> 44B;
  //    unknown-size fetch strips caller-supplied X-P2P-Body-Length!
  {
    // P2-5: empty FormData estimates 44B closing boundary (not 0).
    const emptyFd = uploadMod.computeXhrBodyByteLength(new FormData());
    assert.equal(emptyFd.hasBody, true);
    assert.equal(emptyFd.exactTotal, null);
    assert.equal(emptyFd.total, 44, 'P2-5: empty FormData must report non-zero closing boundary estimate');

    // P2-6: buildPatchedRequestInit strips caller-supplied X-P2P-Body-Length when exactTotal is unknown.
    const poisonedReq = new Request(`${swOrigin}/up`, {
      method: 'POST',
      headers: { 'X-P2P-Body-Length': '99999', 'X-App': '1' },
      body: new FormData(),
    });
    const patchedInit = fetchXhrMod.buildPatchedRequestInit(poisonedReq, undefined, undefined);
    assert.equal(patchedInit.headers.has('x-p2p-body-length'), false, 'P2-6: must strip caller-supplied x-p2p-body-length');
    assert.equal(patchedInit.headers.get('x-app'), '1');

    // P2-4: ws.close(undefined, 'bad') sends (1000, 'bad'), while ws.close(undefined, '') sends (1005, '').
    const postedToSW = [];
    const origLocDesc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: { origin: swOrigin, href: `${swOrigin}/`, protocol: 'https:', host: 'sbx-r4.sandbox.example' },
    });
    try {
      const mockWin = {
        location: globalThis.location,
        origin: swOrigin,
        document: { baseURI: `${swOrigin}/` },
        WebSocket: class NativeWS {},
        EventTarget,
        Event,
        MessageEvent,
        DOMException,
        Blob,
        addEventListener: () => {},
        removeEventListener: () => {},
      };
      wsPatchMod.installVirtualWebSocket(
        { nodeId: 'n1', portalOrigin, backendOrigin: 'http://192.0.2.5:8080', cookieSecureContext: true },
        {
          getController: () => ({ postMessage: (msg, ports) => postedToSW.push({ msg, port: ports?.[0] }) }),
          getReady: async () => ({ active: null }),
          addMessageListener: () => {},
        },
        () => ({ b64: '', maxSeq: 0, list: [] }),
        () => {},
        () => {},
        { targetWin: mockWin, ownerWin: mockWin }
      );
      const ws1 = new mockWin.WebSocket('/ws');
      const p1 = postedToSW[0].port;
      const msgs1 = [];
      p1.onmessage = (ev) => msgs1.push(ev.data);
      p1.start?.();
      p1.postMessage({ type: 'WS_OPEN', protocol: '' });
      await waitForCondition(() => ws1.readyState === 1, 2000, 'ws1 OPEN');
      ws1.close(undefined, 'bad');
      await waitForCondition(() => msgs1.some((m) => m.type === 'WS_CLOSE'), 2000, 'ws1 WS_CLOSE');
      assert.deepEqual(msgs1.find((m) => m.type === 'WS_CLOSE'), { type: 'WS_CLOSE', code: 1000, reason: 'bad' });
      p1.close();

      const ws2 = new mockWin.WebSocket('/ws');
      const p2 = postedToSW[1].port;
      const msgs2 = [];
      p2.onmessage = (ev) => msgs2.push(ev.data);
      p2.start?.();
      p2.postMessage({ type: 'WS_OPEN', protocol: '' });
      await waitForCondition(() => ws2.readyState === 1, 2000, 'ws2 OPEN');
      ws2.close(undefined, '');
      await waitForCondition(() => msgs2.some((m) => m.type === 'WS_CLOSE'), 2000, 'ws2 WS_CLOSE');
      assert.deepEqual(msgs2.find((m) => m.type === 'WS_CLOSE'), { type: 'WS_CLOSE', code: 1005, reason: '' });
      p2.close();
    } finally {
      if (origLocDesc) Object.defineProperty(globalThis, 'location', origLocDesc);
      else delete globalThis.location;
    }
  }
});

test('Round 6 regressions: HttpOnly value-less guards, 4096B name+value cap, boot.js script-only gate & on-demand COI', async () => {
  const mirrorMod = await loadTsModule('web/src/shared/cookie_mirror.ts');
  const cookiePatchMod = await loadTsModule('web/src/patch/cookie_patch.ts');
  const cookieSyncMod = await loadTsModule('web/src/sw/cookie_sync.ts');
  const htmlMod = await loadTsModule('web/src/sw/html_injector.ts');
  const fetchRouterMod = await loadTsModule('web/src/sw/fetch_router.ts');
  const sessionRegMod = await loadTsModule('web/src/sw/session_registry.ts');
  const portalBridgeMod = await loadTsModule('web/src/portal/core/bridge.ts');
  const portalCfgMod = await loadTsModule('web/src/portal/core/config.ts');
  const tlvMod = await loadTsModule('web/src/protocol/tlv.ts');
  const ipcMod = await loadTsModule('web/src/shared/ipc.ts');

  const portalOrigin = 'https://portal.example';
  const swOrigin = 'https://sbx-r6.sandbox.example';
  const now = 1_750_000_000_000;

  // 1. Ticket 5: CookieMirrorStore isolates httpOnlyGuards from visible quota & blocks colliding JS writes synchronously.
  assert.equal(ipcMod.isCookieDelta({ op: 'set', name: 'sid', path: '/', httpOnly: true }), true);
  assert.equal(ipcMod.isCookieDelta({ op: 'set', name: 'sid', value: 'leak', path: '/', httpOnly: true }), false);

  const mirror = new mirrorMod.CookieMirrorStore();
  // Fill 256 visible cookies + add HttpOnly guard: guard MUST NOT evict or be evicted by visible quota.
  const vis256 = Array.from({ length: 256 }, (_, i) => ({
    op: 'set',
    name: `v${i}`,
    value: `val${i}`,
    path: '/',
  }));
  mirror.applyDeltas(vis256, now);
  mirror.applyDeltas([{ op: 'set', name: 'sid', path: '/', httpOnly: true }], now);
  assert.equal(mirror.isHttpOnlyBlocked('sid', now), true);
  assert.equal(mirror.serializeForPath('/', now).includes('sid='), false, 'HttpOnly guard must never leak into document.cookie');
  assert.equal(mirror.queryForPath('/', undefined, now).length, 256, 'HttpOnly guard must use separate quota map');

  // Setting HttpOnly guard sweeps colliding visible cookie.
  mirror.applyDeltas([{ op: 'set', name: 'v0', path: '/', httpOnly: true }], now);
  assert.equal(mirror.isHttpOnlyBlocked('v0', now), true);
  assert.equal(mirror.serializeForPath('/', now).includes('v0='), false);

  // Snapshot places HttpOnly guards FIRST so 16 KiB boot.js bound retains guards even with huge visible cookies.
  const snap = mirror.snapshot(now);
  assert.equal(snap[0].httpOnly, true);
  const bootJs = htmlMod.buildBootScriptPayload({
    nodeId: 'r6',
    portalOrigin,
    backendOrigin: 'http://app.local',
    initCookies: [
      { op: 'set', name: 'big1', value: 'x'.repeat(4000), path: '/' },
      { op: 'set', name: 'big2', value: 'y'.repeat(4000), path: '/' },
      { op: 'set', name: 'big3', value: 'z'.repeat(4000), path: '/' },
      { op: 'set', name: 'big4', value: 'w'.repeat(4000), path: '/' },
      { op: 'set', name: 'big5', value: 'q'.repeat(4000), path: '/' },
      { op: 'set', name: 'sid_ho', path: '/', httpOnly: true },
    ],
  });
  assert.ok(bootJs.includes('"sid_ho"') && bootJs.includes('"httpOnly":true'), 'boot.js 16 KiB bound must prioritize HttpOnly guards');

  // VirtualCookieStore: HttpOnly collision ignores set/delete with zero onchange & zero outbound mutation;
  // notifyDeltas ignores httpOnly guards; RFC 6265bis 4096B name+value enforced on document.cookie & cookieStore.
  const cm = new cookiePatchMod.ClientCookieMirror();
  cm.applyDeltas([{ op: 'set', name: 'sid', path: '/', httpOnly: true }], now);
  const committed = [];
  const csEvents = [];
  const { store: cs, notifyDeltas } = cookiePatchMod.createVirtualCookieStore({
    mirror: cm,
    getOrigin: () => swOrigin,
    getPathname: () => '/',
    getHref: () => `${swOrigin}/`,
    isSecureContext: true,
    allowedHosts: ['sbx-r6.sandbox.example'],
    commitMutation: (m) => committed.push(m),
    now: () => now,
  });
  cs.addEventListener('change', (ev) => csEvents.push(ev));
  await cs.set('sid', 'phantom');
  await cs.delete('sid');
  notifyDeltas([{ op: 'set', name: 'sid2', path: '/', httpOnly: true }]);
  assert.equal(committed.length, 0, 'HttpOnly collision must not queue outbound mutation');
  assert.equal(csEvents.length, 0, 'HttpOnly collision/guard delta must not dispatch CookieStore change event');
  assert.equal(cm.serialize('/', now), '');

  // Ticket 6: parseDocumentCookieAssignment enforces len(name) + len(value) <= 4096.
  assert.ok(
    cookiePatchMod.parseDocumentCookieAssignment(`sz=${'a'.repeat(4094)}; Path=/`, {
      pathname: '/',
      isSecureContext: true,
      allowedHosts: ['sbx-r6.sandbox.example'],
    })
  );
  assert.equal(
    cookiePatchMod.parseDocumentCookieAssignment(`sz=${'a'.repeat(4095)}; Path=/`, {
      pathname: '/',
      isSecureContext: true,
      allowedHosts: ['sbx-r6.sandbox.example'],
    }),
    null,
    'Ticket 6: name(2) + value(4095) = 4097 > 4096 must be rejected'
  );

  // SW CookieMirror ignores client mutations targeting HttpOnly guards & purges blocked pendingMutations
  // on both applyDeltas and replaceFromAuthoritative (P2-3: zero stale cookie resurrection after HttpOnly delete).
  const swMirror = new cookieSyncMod.CookieMirror();
  swMirror.applyClientMutations([{ op: 'set', name: 'sid', value: 'offline_phantom', path: '/' }], {
    queueForUpstream: true,
    now,
  });
  swMirror.replaceFromAuthoritative([{ op: 'set', name: 'sid', path: '/', httpOnly: true }], now);
  assert.equal(swMirror.isHttpOnlyBlocked('sid', now), true);
  assert.equal(swMirror.serializeForPath('/', now), '', 'replaceFromAuthoritative must not replay client mutation over HttpOnly guard');
  assert.equal(swMirror.peekPendingMutations().mutations.length, 0, 'P2-3: replaceFromAuthoritative must purge blocked pendingMutations');
  const ignoredDeltas = swMirror.applyClientMutations([{ op: 'set', name: 'sid', value: 'again', path: '/' }], {
    queueForUpstream: true,
    now,
  });
  assert.equal(ignoredDeltas.length, 0);

  // P2-3 negative: queue client mutation -> apply HttpOnly guard -> delete HttpOnly guard -> peekPendingMutations MUST stay empty!
  const swMirror2 = new cookieSyncMod.CookieMirror();
  swMirror2.applyClientMutations([{ op: 'set', name: 'sid', value: 'pre_login', path: '/' }], {
    queueForUpstream: true,
    now,
  });
  assert.equal(swMirror2.peekPendingMutations().mutations.length, 1);
  swMirror2.applyDeltas([{ op: 'set', name: 'sid', path: '/', httpOnly: true }], now);
  swMirror2.applyDeltas([{ op: 'del', name: 'sid', path: '/', httpOnly: true }], now);
  assert.equal(
    swMirror2.peekPendingMutations().mutations.length,
    0,
    'P2-3: HttpOnly guard sweep must purge matching pendingMutations to prevent resurrection after delete'
  );

  // 2. Ticket 5 hardening: /__p2p_gw__/boot.js rejects non-script destinations (e.g. fetch() empty destination).
  const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
  const bootCh = new MessageChannel();
  try {
    reg.attachPort(
      'tab-coi',
      portalOrigin,
      {
        nodeId: 'coi-app',
        backendOrigin: 'http://app.local',
        portalCrossOriginIsolated: true,
      },
      bootCh.port1
    );
    reg.bindClient('c-root', 'tab-coi', true);
    const fakeSwScope = {
      location: { origin: swOrigin },
      clients: { async get() { return null; }, async matchAll() { return []; } },
    };
    const fetchDestResp = await fetchRouterMod.handleBootScriptRequest(fakeSwScope, reg, {
      clientId: 'c-root',
      request: { method: 'GET', destination: '' },
    });
    assert.equal(fetchDestResp.status, 403, 'boot.js must reject fetch() destination="" with 403');
    const scriptDestResp = await fetchRouterMod.handleBootScriptRequest(fakeSwScope, reg, {
      clientId: 'c-root',
      request: { method: 'GET', destination: 'script' },
    });
    assert.equal(scriptDestResp.status, 200, 'boot.js must serve bound destination="script"');

    // 3. Ticket 1: /__p2p_gw__/enter adds CORP: cross-origin + COEP: require-corp when portalCrossOriginIsolated === true.
    reg.registerEnterNonce('nonce-coi-1234567890', 'tab-coi', '/');
    const enterResp = reg.handleEnterNavigation(
      new URL(`${swOrigin}/__p2p_gw__/enter?tab=tab-coi&nonce=nonce-coi-1234567890&next=%2F`),
      'c-root-2',
      '',
      { method: 'GET', mode: 'navigate', destination: 'iframe' }
    );
    assert.equal(enterResp.status, 302);
    assert.equal(enterResp.headers.get('cross-origin-resource-policy'), 'cross-origin');
    assert.equal(enterResp.headers.get('cross-origin-embedder-policy'), 'require-corp');

    // Helper checks: parseCoepPolicy, isCoopSameOrigin, applyCoiIframeHeaders (P2-1 Safari require-corp normalization),
    // buildCrossOriginRedirectInterstitial(coiMode=true), and P2-2 capability COI banner guard.
    const credHdrs = new Headers({
      'cross-origin-opener-policy': 'same-origin; report-to="default"',
      'cross-origin-embedder-policy': 'credentialless; report-to="x"',
    });
    assert.equal(fetchRouterMod.isCoopSameOrigin(credHdrs), true);
    assert.equal(fetchRouterMod.parseCoepPolicy(credHdrs), 'credentialless');
    fetchRouterMod.applyCoiIframeHeaders(credHdrs);
    assert.equal(credHdrs.get('cross-origin-resource-policy'), 'cross-origin');
    assert.equal(
      credHdrs.get('cross-origin-embedder-policy'),
      'require-corp',
      'P2-1: COI mode must normalize COEP: credentialless to require-corp so Safari never hard-blocks appFrame'
    );

    const reqCorpHdrs = new Headers({
      'cross-origin-embedder-policy': 'require-corp; report-to="default"',
    });
    fetchRouterMod.applyCoiIframeHeaders(reqCorpHdrs);
    assert.equal(
      reqCorpHdrs.get('cross-origin-embedder-policy'),
      'require-corp; report-to="default"',
      'existing COEP: require-corp parameters must be preserved'
    );

    const plainHdrs = new Headers({ 'cross-origin-resource-policy': 'same-origin' });
    fetchRouterMod.applyCoiIframeHeaders(plainHdrs);
    assert.equal(plainHdrs.get('cross-origin-resource-policy'), 'cross-origin');
    assert.equal(plainHdrs.get('cross-origin-embedder-policy'), 'require-corp');

    // P2-2: Capability share-link guests must NOT get #coiSwitchBtn (would wipe session & trap at Owner password prompt).
    assert.equal(portalCfgMod.canSwitchToCoiFromBanner('owner', false), true);
    assert.equal(portalCfgMod.canSwitchToCoiFromBanner('capability', true), false);
    assert.equal(portalCfgMod.canSwitchToCoiFromBanner('capability', false), false);
    assert.equal(portalCfgMod.canSwitchToCoiFromBanner(undefined, true), false);

    const coiInterstitial = fetchRouterMod.buildCrossOriginRedirectInterstitial(
      'https://external.example/login',
      `${swOrigin}/`,
      `${swOrigin}/`,
      swOrigin,
      portalOrigin,
      false,
      true
    );
    assert.ok(coiInterstitial);
    assert.equal(coiInterstitial.headers.get('cross-origin-resource-policy'), 'cross-origin');
    assert.equal(coiInterstitial.headers.get('cross-origin-embedder-policy'), 'require-corp');

    // 4. TunnelBridge: propagates HttpOnly guard deltas (with undefined value) & relays PORTAL_COI_REQUIRED.
    const gotDeltas = [];
    let coiSignalCount = 0;
    const bridge = new portalBridgeMod.TunnelBridge({
      onCookieDeltas: (ds) => gotDeltas.push(...ds),
      onCoiRequired: () => coiSignalCount++,
    });
    const bCh = new MessageChannel();
    const rCh = new MessageChannel();
    try {
      bridge.attachBridgePort(bCh.port1);
      bCh.port2.postMessage({ type: 'PORTAL_COI_REQUIRED' });
      await waitForCondition(() => coiSignalCount === 1, 2000, 'onCoiRequired');
      assert.equal(coiSignalCount, 1, 'TunnelBridge must invoke onCoiRequired on PORTAL_COI_REQUIRED');

      const respTlv = tlvMod.encodeResponseHeaders({
        status: 204,
        headers: [],
        cookieDeltas: [{ op: tlvMod.CookieOp.SET, name: 'sid', value: '', path: '/', expiresMs: 0, httpOnly: true }],
      });
      bridge.setContext(
        {
          isClosed: false,
          async openHTTPStream() {
            return {
              isClosed: false,
              hasResponseBody: false,
              async waitResponseHeaders() { return respTlv; },
              reset() {},
            };
          },
        },
        swOrigin,
        { nodeId: 'coi-app', backendOrigin: 'http://app.local' },
        null
      );
      await bridge.handleFetchRequest(
        {
          type: 'TUNNEL_FETCH_REQUEST',
          reqId: 'r-ho',
          method: 'GET',
          target: '/ping',
          headers: [],
          fetchCtx: 1,
          hasBody: false,
        },
        rCh.port2
      );
      assert.equal(gotDeltas.length, 1);
      assert.equal(gotDeltas[0].name, 'sid');
      assert.equal(gotDeltas[0].httpOnly, true);
      assert.equal(gotDeltas[0].value, undefined);
    } finally {
      bCh.port1.close();
      bCh.port2.close();
      rCh.port1.close();
      rCh.port2.close();
      bridge.destroy();
    }
  } finally {
    bootCh.port1.close();
    bootCh.port2.close();
  }
});

test('Audit Phase 3 regressions: EXT-01 TunnelBridge fast WS close, CA-06 wasClean/close-ACK timeout, CA-07 WS cookie trim, CA-11 document.cookie domain', async () => {
  const portalBridgeMod = await loadTsModule('web/src/portal/core/bridge.ts');
  const muxMod = await loadTsModule('web/src/protocol/mux.ts');
  const frameMod = await loadTsModule('web/src/protocol/frame.ts');
  const tlvMod = await loadTsModule('web/src/protocol/tlv.ts');
  const wsPatchMod = await loadTsModule('web/src/patch/ws_client_patch.ts');
  const cookiePatchMod = await loadTsModule('web/src/patch/cookie_patch.ts');

  const swOrigin = 'https://sandbox.example';
  const makeMuxEnv = () => {
    const sent = [];
    const dc = {
      readyState: 'open',
      bufferedAmount: 0,
      bufferedAmountLowThreshold: 0,
      binaryType: 'arraybuffer',
      onmessage: null,
      onclose: null,
      onerror: null,
      onbufferedamountlow: null,
      send(data) {
        const frame = frameMod.decodeFrame(new Uint8Array(data));
        sent.push(frame);
        this._onClientFrame?.(frame);
      },
      close() {
        this.readyState = 'closed';
      },
      _onClientFrame: null,
    };
    const ctrl = { ...dc, send() {}, close() {} };
    const mux = new muxMod.PoolMux(1, {});
    mux.attachControlDC(ctrl);
    mux.attachLaneDC(0, dc);
    return { mux, dc, sent };
  };

  // 1. EXT-01 end-to-end: real TunnelBridge.handleWsOpen + real PoolMux/WSStream when server sends
  //    101 + immediate WS_CLOSE(4001, 'unauthorized') in the same burst.
  {
    const { mux, dc } = makeMuxEnv();
    dc._onClientFrame = (frame) => {
      if (frame.type === frameMod.FrameType.HEADERS) {
        const resp101 = tlvMod.encodeResponseHeaders({ status: 101, headers: [] });
        dc.onmessage({
          data: frameMod.encodeFrame(frame.streamId, frameMod.FrameType.HEADERS, frameMod.FrameFlag.NONE, resp101).buffer,
        });
        dc.onmessage({
          data: frameMod.encodeFrame(
            frame.streamId,
            frameMod.FrameType.WS_CLOSE,
            frameMod.FrameFlag.NONE,
            frameMod.encodeWSClosePayload(4001, 'unauthorized')
          ).buffer,
        });
      }
    };
    const bridge = new portalBridgeMod.TunnelBridge({});
    bridge.setContext(
      mux,
      swOrigin,
      { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
      null
    );
    const ch = new MessageChannel();
    const got = [];
    const closeSeen = new Promise((resolve) => {
      ch.port1.onmessage = (ev) => {
        got.push(ev.data);
        if (ev.data?.type === 'WS_CLOSE') resolve(ev.data);
      };
    });
    try {
      await bridge.handleWsOpen(
        { type: 'TUNNEL_WS_OPEN', wsId: 'ws-ext01', tabId: 'tab-1', target: '/ws-auth', protocols: [] },
        ch.port2
      );
      const closeMsg = await closeSeen;
      assert.equal(got[0]?.type, 'WS_OPEN');
      assert.deepEqual(closeMsg, { type: 'WS_CLOSE', code: 4001, reason: 'unauthorized', wasClean: true });
    } finally {
      ch.port1.onmessage = null;
      ch.port1.close();
      ch.port2.close();
      bridge.destroy();
      mux.close();
    }
  }

  // 2. CA-06: Client closes WS cleanly (1000), peer never echoes Close -> closeAckTimer must report
  //    abnormal closure (code 1006, wasClean: false) instead of fake clean 1000.
  {
    const { mux, dc, sent } = makeMuxEnv();
    dc._onClientFrame = (frame) => {
      if (frame.type === frameMod.FrameType.HEADERS) {
        const resp101 = tlvMod.encodeResponseHeaders({ status: 101, headers: [] });
        dc.onmessage({
          data: frameMod.encodeFrame(frame.streamId, frameMod.FrameType.HEADERS, frameMod.FrameFlag.NONE, resp101).buffer,
        });
      }
    };
    const origSetTimeout = globalThis.setTimeout;
    const origClearTimeout = globalThis.clearTimeout;
    const timers = [];
    globalThis.setTimeout = (fn, ms) => {
      const id = timers.length + 1;
      timers.push({ id, fn, ms, cleared: false });
      return id;
    };
    globalThis.clearTimeout = (id) => {
      const t = timers.find((x) => x.id === id);
      if (t) t.cleared = true;
    };
    const bridge = new portalBridgeMod.TunnelBridge({});
    bridge.setContext(
      mux,
      swOrigin,
      { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
      null
    );
    const ch = new MessageChannel();
    const got = [];
    const openSeen = new Promise((resolve) => {
      ch.port1.onmessage = (ev) => {
        got.push(ev.data);
        if (ev.data?.type === 'WS_OPEN') resolve(ev.data);
      };
    });
    try {
      await bridge.handleWsOpen(
        { type: 'TUNNEL_WS_OPEN', wsId: 'ws-ca06', tabId: 'tab-1', target: '/ws-silent', protocols: [] },
        ch.port2
      );
      await openSeen;

      // Also verify CA-12 text send emits WS_TEXT without double UTF-8 corruption.
      const ackSeen = new Promise((resolve) => {
        ch.port1.onmessage = (ev) => {
          got.push(ev.data);
          if (ev.data?.type === 'WS_ACK') resolve(ev.data);
        };
      });
      ch.port1.postMessage({ type: 'WS_SEND', opcode: 1, data: 'hello-世界' });
      const ack = await ackSeen;
      assert.equal(ack.bytes, new TextEncoder().encode('hello-世界').byteLength);
      const txtFrame = sent.find((f) => f.type === frameMod.FrameType.WS_TEXT);
      assert.ok(txtFrame && new TextDecoder().decode(txtFrame.payload) === 'hello-世界');

      const closeSeen = new Promise((resolve) => {
        ch.port1.onmessage = (ev) => {
          got.push(ev.data);
          if (ev.data?.type === 'WS_CLOSE') resolve(ev.data);
        };
      });
      ch.port1.postMessage({ type: 'WS_CLOSE', code: 1000, reason: 'bye' });
      // Wait for MessagePort delivery & writeChain promise resolution.
      for (let i = 0; i < 20 && timers.length === 0; i++) {
        await new Promise((r) => origSetTimeout(r, 5));
      }
      const ackTimer = timers.find((t) => !t.cleared && t.ms === 2000);
      assert.ok(ackTimer, 'expected 2000ms closeAckTimer scheduled after WS_CLOSE');
      ackTimer.fn();
      const closeMsg = await closeSeen;
      assert.deepEqual(closeMsg, { type: 'WS_CLOSE', code: 1006, reason: '', wasClean: false });
    } finally {
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
      ch.port1.onmessage = null;
      ch.port1.close();
      ch.port2.close();
      bridge.destroy();
      mux.close();
    }
  }

  // 3. CA-07 & CA-06 in VirtualWebSocket: WS_ERROR (SW evicted) must NOT trim pending cookie mutations;
  //    WS_OPEN trims them once; explicit wasClean: false on WS_CLOSE is honored verbatim.
  {
    const postedToSw = [];
    const fakeSw = {
      postMessage(payload, transfer) {
        postedToSw.push({ payload, port: transfer[0] });
      },
    };
    const fakeSwHandle = {
      getController: () => fakeSw,
      getReady: async () => ({ active: fakeSw }),
    };
    class FakeCloseEvent extends Event {
      constructor(type, init = {}) {
        super(type);
        this.code = init.code ?? 1000;
        this.reason = init.reason ?? '';
        this.wasClean = Boolean(init.wasClean);
      }
    }
    class FakeNativeWS {}
    const fakeWin = {
      WebSocket: FakeNativeWS,
      EventTarget,
      Event,
      MessageEvent,
      CloseEvent: FakeCloseEvent,
      DOMException,
      Blob,
      ArrayBuffer,
      location: { href: 'https://sandbox.example/app', origin: 'https://sandbox.example', protocol: 'https:', host: 'sandbox.example' },
      document: { baseURI: 'https://sandbox.example/app' },
      addEventListener() {},
      removeEventListener() {},
    };
    const origLoc = globalThis.location;
    globalThis.location = fakeWin.location;
    let trimmedSeqs = [];
    try {
      wsPatchMod.installVirtualWebSocket(
        { swOrigin: 'https://sandbox.example', backendOrigin: 'http://app.local', allowedCookieHosts: [] },
        fakeSwHandle,
        () => ({ list: [{ op: 'set', name: 'k', value: 'v', path: '/' }], maxSeq: 7 }),
        (seq) => trimmedSeqs.push(seq),
        () => {},
        { targetWin: fakeWin, ownerWin: fakeWin, registerUnloadCleanup: () => {} }
      );

      // 3a. SW replies WS_ERROR -> onMutationsSent must NOT be called (cookies kept for retry).
      const wsFail = new fakeWin.WebSocket('wss://sandbox.example/ws');
      assert.equal(postedToSw.length, 1);
      assert.deepEqual(trimmedSeqs, [], 'CA-07: posting SW_WS_OPEN must NOT trim cookies before WS_OPEN');
      const failCloseP = new Promise((resolve) => {
        wsFail.onclose = (ev) => resolve(ev);
      });
      postedToSw[0].port.postMessage({ type: 'WS_ERROR', message: 'SW evicted' });
      const failEv = await failCloseP;
      assert.equal(failEv.code, 1006);
      assert.equal(failEv.wasClean, false);
      assert.deepEqual(trimmedSeqs, [], 'CA-07: WS_ERROR must leave unsynced cookie mutations intact');
      postedToSw[0].port.close();

      // 3b. Retry succeeds with WS_OPEN -> onMutationsSent(7) called once; WS_CLOSE honors explicit wasClean: false.
      const wsOk = new fakeWin.WebSocket('wss://sandbox.example/ws');
      assert.equal(postedToSw.length, 2);
      const openP = new Promise((resolve) => {
        wsOk.onopen = () => resolve();
      });
      const closeP = new Promise((resolve) => {
        wsOk.onclose = (ev) => resolve(ev);
      });
      postedToSw[1].port.postMessage({ type: 'WS_OPEN', protocol: '', cookieDeltas: [] });
      await openP;
      assert.deepEqual(trimmedSeqs, [7], 'CA-07: WS_OPEN must acknowledge pending cookie mutations');
      postedToSw[1].port.postMessage({ type: 'WS_CLOSE', code: 1000, reason: '', wasClean: false });
      const closeEv = await closeP;
      assert.equal(closeEv.code, 1000);
      assert.equal(closeEv.wasClean, false, 'CA-06: VirtualWebSocket must honor explicit msg.wasClean=false');
      postedToSw[1].port.close();

      // 3c. Adversarial Finding #2: VirtualWebSocket.close(1000, 'bye') wired end-to-end into real TunnelBridge
      //     with a silent peer -> bridge's 2000ms closeAckTimer fires BEFORE patch's 4000ms fallback timer and
      //     delivers RFC 6455 §7.1.5 abnormal closure { code: 1006, reason: '', wasClean: false }!
      //     And even if Portal never replies (4000ms fallback fires), VirtualWebSocket still emits 1006/wasClean=false.
      const origSetTimeout = globalThis.setTimeout;
      const origClearTimeout = globalThis.clearTimeout;
      const scheduled = [];
      globalThis.setTimeout = (fn, ms) => {
        const id = scheduled.length + 1;
        scheduled.push({ id, fn, ms, cleared: false });
        return id;
      };
      globalThis.clearTimeout = (id) => {
        const t = scheduled.find((x) => x.id === id);
        if (t) t.cleared = true;
      };
      const { mux: silentMux, dc: silentDc } = makeMuxEnv();
      silentDc._onClientFrame = (frame) => {
        if (frame.type === frameMod.FrameType.HEADERS) {
          const resp101 = tlvMod.encodeResponseHeaders({ status: 101, headers: [] });
          silentDc.onmessage({
            data: frameMod.encodeFrame(frame.streamId, frameMod.FrameType.HEADERS, frameMod.FrameFlag.NONE, resp101).buffer,
          });
        }
      };
      const silentBridge = new portalBridgeMod.TunnelBridge({});
      silentBridge.setContext(
        silentMux,
        swOrigin,
        { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
        null
      );
      try {
        const wsWired = new fakeWin.WebSocket('wss://sandbox.example/ws-wired-timeout');
        const reqPort = postedToSw[2].port;
        const wiredOpenP = new Promise((resolve) => {
          wsWired.onopen = () => resolve();
        });
        const wiredCloseP = new Promise((resolve) => {
          wsWired.onclose = (ev) => resolve(ev);
        });
        await silentBridge.handleWsOpen(
          { type: 'TUNNEL_WS_OPEN', wsId: 'ws-wired', tabId: 'tab-1', target: '/ws-wired-timeout', protocols: [] },
          reqPort
        );
        await wiredOpenP;
        wsWired.close(1000, 'bye');
        // Wait for both timers (patch 4000ms + bridge 2000ms) to be scheduled.
        for (let i = 0; i < 30 && scheduled.filter((t) => !t.cleared).length < 2; i++) {
          await new Promise((r) => origSetTimeout(r, 5));
        }
        const active = scheduled.filter((t) => !t.cleared).sort((a, b) => a.ms - b.ms);
        assert.equal(active.length, 2, `expected bridge (2000ms) & patch (4000ms) timers, got ${JSON.stringify(active.map((t) => t.ms))}`);
        assert.equal(active[0].ms, 2000, 'bridge closeAckTimer must fire strictly before patch closeFallbackTimer');
        assert.ok(active[1].ms > active[0].ms, 'patch closeFallbackTimer must exceed bridge closeAckTimer');
        // Fire earliest timer (bridge 2000ms) -> patch must receive 1006, '', false and clear its 4000ms timer.
        active[0].fn();
        const wiredCloseEv = await wiredCloseP;
        assert.equal(wiredCloseEv.code, 1006);
        assert.equal(wiredCloseEv.reason, '');
        assert.equal(wiredCloseEv.wasClean, false);
        assert.equal(active[1].cleared, true, 'patch closeFallbackTimer must be cleared once bridge delivers WS_CLOSE');

        // Standalone dead-Portal fallback (only patch's 4000ms timer fires) must also report 1006, '', false.
        scheduled.length = 0;
        const wsDead = new fakeWin.WebSocket('wss://sandbox.example/ws-dead-portal');
        const deadOpenP = new Promise((resolve) => {
          wsDead.onopen = () => resolve();
        });
        const deadCloseP = new Promise((resolve) => {
          wsDead.onclose = (ev) => resolve(ev);
        });
        postedToSw[3].port.postMessage({ type: 'WS_OPEN', protocol: '', cookieDeltas: [] });
        await deadOpenP;
        wsDead.close(1000, 'bye');
        for (let i = 0; i < 20 && scheduled.filter((t) => !t.cleared).length === 0; i++) {
          await new Promise((r) => origSetTimeout(r, 5));
        }
        const patchFallback = scheduled.find((t) => !t.cleared);
        assert.ok(patchFallback && patchFallback.ms >= 3500);
        patchFallback.fn();
        const deadCloseEv = await deadCloseP;
        assert.equal(deadCloseEv.code, 1006);
        assert.equal(deadCloseEv.reason, '');
        assert.equal(deadCloseEv.wasClean, false);
        postedToSw[3].port.close();
      } finally {
        globalThis.setTimeout = origSetTimeout;
        globalThis.clearTimeout = origClearTimeout;
        silentBridge.destroy();
        silentMux.close();
      }
    } finally {
      globalThis.location = origLoc;
    }
  }

  // 4. CA-11: parseDocumentCookieAssignment aligns with CookieStore domain suffix rules.
  {
    assert.equal(
      cookiePatchMod.parseDocumentCookieAssignment('a=1; Domain=com', { allowedHosts: ['app.example.com'] }),
      null,
      'CA-11: single-label TLD suffix must be rejected in document.cookie'
    );
    assert.equal(
      cookiePatchMod.parseDocumentCookieAssignment('a=1; Domain=1', { allowedHosts: ['127.0.0.1'] }),
      null,
      'CA-11: IP literal suffix must be rejected in document.cookie'
    );
    assert.equal(
      cookiePatchMod.parseDocumentCookieAssignment('a=1; Domain=localhost', { allowedHosts: ['app.localhost'] }),
      null,
      'CA-11: .localhost parent suffix must be rejected in document.cookie'
    );
    const valid = cookiePatchMod.parseDocumentCookieAssignment('a=1; Domain=.example.com', {
      allowedHosts: ['app.example.com'],
    });
    assert.ok(valid && valid.name === 'a' && valid.value === '1', 'valid parent domain must still be accepted');
  }
});
