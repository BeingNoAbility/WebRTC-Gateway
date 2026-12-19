import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop, flushMicrotasks, waitForCondition } from './_helpers.mjs';

const [
  htmlMod,
  urlMod,
  fetchMod,
  sessionRegMod,
  streamBridgeMod,
  cookieSyncMod,
  patchMod,
  cryptoMod,
  identityMod,
  configMod,
  authClientMod,
  portalBridgeMod,
  frameMod,
  tlvMod,
] = await Promise.all([
  loadTsModule('web/src/sw/html_injector.ts'),
  loadTsModule('web/src/shared/url_rewrite.ts'),
  loadTsModule('web/src/sw/fetch_router.ts'),
  loadTsModule('web/src/sw/session_registry.ts'),
  loadTsModule('web/src/sw/stream_bridge.ts'),
  loadTsModule('web/src/sw/cookie_sync.ts'),
  loadTsModule('web/src/patch/ws_patch.ts'),
  loadTsModule('web/src/shared/crypto.ts'),
  loadTsModule('web/src/shared/identity.ts'),
  loadTsModule('web/src/portal/core/config.ts'),
  loadTsModule('web/src/portal/core/auth_client.ts'),
  loadTsModule('web/src/portal/core/bridge.ts'),
  loadTsModule('web/src/protocol/frame.ts'),
  loadTsModule('web/src/protocol/tlv.ts'),
]);
test('SW Anti-CSRF Gate (P0-2), SessionRegistry Fail-Closed / pruneDeadSessions, TOP_LEVEL_NAV, CREDENTIALS_OMIT & Brotli', async () => {
  const swOrigin = 'https://sbx-a.sandbox.example';
  const portalOrigin = 'https://portal.example';

  // 0. Empty allowlist MUST fail closed, and CSP-injection strings MUST be rejected!
  const emptyReg = new sessionRegMod.SessionRegistry(new Set());
  assert.equal(emptyReg.isAllowedPortalOrigin(portalOrigin), false, 'empty allowlist must fail closed');
  const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
  assert.equal(reg.isAllowedPortalOrigin(`${portalOrigin}; script-src 'unsafe-inline'`), false);

  const openPorts = [];
  const makeCh = () => {
    const ch = new MessageChannel();
    openPorts.push(ch.port1, ch.port2);
    return ch;
  };

  try {
    // 1. Forged portalOrigin outside server-injected allowlist MUST be rejected!
    const badCh = makeCh();
    assert.equal(
      reg.attachPort(
        'tab-evil',
        'https://evil.example',
        { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
        badCh.port1
      ),
      false
    );

    // Attach legitimate tab-1 (proxy `-target` mode: isStaticMode = false)
    const ch1 = makeCh();
    assert.equal(
      reg.attachPort(
        'tab-1',
        portalOrigin,
        {
          nodeId: 'demo',
          backendOrigin: 'http://app.local',
          isStaticMode: false,
          sameSiteMode: false,
          initialCookies: [{ op: 'set', name: 'theme', value: 'dark', path: '/' }],
        },
        ch1.port1
      ),
      true
    );

    // PORTAL_PING -> PORTAL_PONG liveness handshake on bridgePort!
    const pongP = new Promise((resolve) => {
      ch1.port2.onmessage = (ev) => {
        if (ev.data?.type === 'PORTAL_PONG') resolve(ev.data.pingId);
      };
    });
    ch1.port2.postMessage({ type: 'PORTAL_PING', pingId: 'alive-1' });
    assert.equal(await pongP, 'alive-1');

    // 2. handleEnterNavigation: requires registered one-time enterNonce bound to nextPath + GET/navigate/iframe!
    const noNonce = reg.handleEnterNavigation(new URL(`${swOrigin}/__p2p_gw__/enter?tab=tab-1&next=/app`), 'c1', '');
    assert.equal(noNonce.status, 403, 'enter without nonce must return 403');

    // M-24: tampered ?next= path or non-GET / non-iframe enter MUST fail with 403!
    reg.registerEnterNonce('nonce-bound-path-1234', 'tab-1', '/dashboard');
    const tamperedNext = reg.handleEnterNavigation(
      new URL(`${swOrigin}/__p2p_gw__/enter?tab=tab-1&nonce=nonce-bound-path-1234&next=/admin`),
      'c-tamper',
      '',
      { method: 'GET', mode: 'navigate', destination: 'iframe' }
    );
    assert.equal(tamperedNext.status, 403, 'M-24: enterNonce must reject tampered ?next= path');

    reg.registerEnterNonce('nonce-doc-dest-1234', 'tab-1', '/');
    const docEnter = reg.handleEnterNavigation(
      new URL(`${swOrigin}/__p2p_gw__/enter?tab=tab-1&nonce=nonce-doc-dest-1234&next=/`),
      'c-doc-enter',
      '',
      { method: 'GET', mode: 'navigate', destination: 'document' }
    );
    assert.equal(docEnter.status, 403, 'M-24: /enter must reject destination=document');

    reg.registerEnterNonce('nonce-tab-redirect-1234', 'tab-1', '/');
    const tabAttack = reg.handleEnterNavigation(
      new URL(`${swOrigin}/__p2p_gw__/enter?tab=tab-1&nonce=nonce-tab-redirect-1234&next=%2F%09%2Fevil.example`),
      'c-tab',
      ''
    );
    assert.equal(tabAttack.status, 302);
    assert.equal(tabAttack.headers.get('location'), '/', '\\t open-redirect must collapse to /');

    // Replaying consumed nonce MUST fail with 403!
    const replay = reg.handleEnterNavigation(
      new URL(`${swOrigin}/__p2p_gw__/enter?tab=tab-1&nonce=nonce-tab-redirect-1234&next=/app`),
      'c-replay',
      ''
    );
    assert.equal(replay.status, 403, 'replayed enterNonce must be rejected');

    // Chinese path & query must succeed cleanly with ASCII percent-encoded Location header!
    const cnNext = '/目录/文档?q=中文#节';
    reg.registerEnterNonce('nonce-cn-path-567890', 'tab-1', cnNext);
    const cnResp = reg.handleEnterNavigation(
      new URL(`${swOrigin}/__p2p_gw__/enter?tab=tab-1&nonce=nonce-cn-path-567890&next=${encodeURIComponent(cnNext)}`),
      'c-app',
      '',
      { method: 'GET', mode: 'navigate', destination: 'iframe' }
    );
    assert.equal(cnResp.status, 302);
    assert.equal(cnResp.headers.get('location'), '/%E7%9B%AE%E5%BD%95/%E6%96%87%E6%A1%A3?q=%E4%B8%AD%E6%96%87#%E8%8A%82');

    // 3. C-1 Negative Test: destination === 'document' MUST be rejected EVEN WHEN clientId IS BOUND!
    const boundDocEscape = fetchMod.authorizeFetchRequest(reg, {
      clientId: 'c-app',
      resultingClientId: 'r-popup-escape',
      mode: 'navigate',
      destination: 'document',
      method: 'GET',
      referrer: `${swOrigin}/`,
      swOrigin,
    });
    assert.equal(boundDocEscape.allowed, false, 'C-1: destination=document MUST be blocked even for a bound clientId');

    // W3C Fetch Anti-CSRF Gate:
    assert.equal(
      fetchMod.authorizeFetchRequest(reg, {
        clientId: '',
        resultingClientId: '',
        mode: 'no-cors',
        destination: 'image',
        method: 'GET',
        referrer: 'https://evil.example/',
        swOrigin,
      }).allowed,
      false
    );
    assert.equal(
      fetchMod.authorizeFetchRequest(reg, {
        clientId: '',
        resultingClientId: 'r-post',
        mode: 'navigate',
        destination: 'iframe',
        method: 'POST',
        referrer: '',
        swOrigin,
      }).allowed,
      false
    );
    assert.equal(
      fetchMod.authorizeFetchRequest(reg, {
        clientId: '',
        resultingClientId: 'r-ext',
        mode: 'navigate',
        destination: 'iframe',
        method: 'GET',
        referrer: 'https://evil.example/frame',
        swOrigin,
      }).allowed,
      false
    );

    // M-24 Negative test: proxy `-target` mode rejects unbound iframe even with portalOrigin referrer!
    const portalRefProxy = fetchMod.authorizeFetchRequest(reg, {
      clientId: '',
      resultingClientId: 'r-portalref',
      mode: 'navigate',
      destination: 'iframe',
      method: 'GET',
      referrer: `${portalOrigin}/`,
      swOrigin,
    });
    assert.equal(portalRefProxy.allowed, false, 'M-24: proxy mode must NOT authorize unbound iframe via referrer fallback');

    // M-24 Positive test: W3C `replacesClientId` authorizes Back/Forward/Reload strictly via bound client!
    const reloadAuth = fetchMod.authorizeFetchRequest(reg, {
      clientId: '',
      resultingClientId: 'c-app-reloaded',
      replacesClientId: 'c-app',
      mode: 'navigate',
      destination: 'iframe',
      method: 'GET',
      referrer: '',
      swOrigin,
    });
    assert.equal(reloadAuth.allowed, true, 'replacesClientId must preserve bound session across Back/Forward/Reload');
    assert.equal(reloadAuth.sameOriginClient, true);
    assert.equal(reg.getSessionByTabId('tab-1').rootClientId, 'c-app-reloaded', 'rootClientId must transfer on reload');

    // R1 / P2-10: Static `-dir`/`-file` preserves sandbox origin (`sandbox allow-same-origin` without
    // `allow-scripts`) so unbound cross-site/empty-clientId iframe navigations MUST fail closed uniformly!
    const staticReg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const chStatic = makeCh();
    staticReg.attachPort(
      'tab-dir',
      portalOrigin,
      { nodeId: 'docs', backendOrigin: 'http://static.local', isStaticMode: true, sameSiteMode: false },
      chStatic.port1
    );
    const emptyRefStatic = fetchMod.authorizeFetchRequest(staticReg, {
      clientId: '',
      resultingClientId: 'r-emptyref-dir',
      mode: 'navigate',
      destination: 'iframe',
      method: 'GET',
      referrer: '',
      swOrigin,
    });
    assert.equal(emptyRefStatic.allowed, false, 'R1: unbound iframe navigation must fail closed even in static mode');
    staticReg.bindClient('c-static-root', 'tab-dir', true);
    const boundStaticLink = fetchMod.authorizeFetchRequest(staticReg, {
      clientId: 'c-static-root',
      resultingClientId: 'c-static-sub',
      mode: 'navigate',
      destination: 'iframe',
      method: 'GET',
      referrer: `${swOrigin}/`,
      swOrigin,
    });
    assert.equal(boundStaticLink.allowed, true, 'R1: bound static client link navigation must succeed cleanly');
    assert.equal(staticReg.isBoundClient('c-static-sub'), true, 'R1: bound static navigation must bind resultingClientId');

    // Bound appFrame client spawning Worker -> inherits session, sameOriginClient === true, binds resultingClientId!
    const workerAuth = fetchMod.authorizeFetchRequest(reg, {
      clientId: 'c-app-reloaded',
      resultingClientId: 'c-worker-1',
      mode: 'same-origin',
      destination: 'worker',
      method: 'GET',
      referrer: `${swOrigin}/app`,
      swOrigin,
    });
    assert.equal(workerAuth.allowed, true);
    assert.equal(workerAuth.sameOriginClient, true);
    assert.equal(reg.isBoundClient('c-worker-1'), true, 'Worker resultingClientId must be bound to parent tab session');

    // C-2 Negative test: Tab-2 flooding 200 child clients MUST NEVER evict Tab-1's root appFrame!
    const ch2 = makeCh();
    reg.attachPort(
      'tab-2',
      portalOrigin,
      { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
      ch2.port1
    );
    reg.bindClient('tab2-root', 'tab-2', true);
    for (let i = 0; i < 200; i++) {
      reg.bindClient(`tab2-spam-${i}`, 'tab-2', false);
    }
    assert.equal(reg.isBoundClient('c-app-reloaded'), true, 'C-2: Tab-2 flood MUST NOT evict Tab-1 root appFrame');
    assert.equal(reg.isBoundClient('tab2-root'), true, 'C-2: Tab-2 flood MUST NOT evict its own root appFrame');
    assert.ok(reg.getSessionByTabId('tab-2').clientIds.size <= sessionRegMod.MAX_CLIENTS_PER_TAB);

    // 4. pruneDeadSessions deletes closed/reloaded tab whose bridgePort does not answer BRIDGE_PING!
    ch2.port2.onmessage = (ev) => {
      if (ev.data?.type === 'BRIDGE_PING') {
        ch2.port2.postMessage({ type: 'BRIDGE_PONG', pingId: ev.data.pingId });
      }
    };
    ch1.port2.onmessage = null;
    const pruneScope = {
      location: { origin: swOrigin },
      clients: { get: async () => undefined },
    };
    await reg.pruneDeadSessions(pruneScope, '', 100);
    assert.equal(reg.getSessionByTabId('tab-1'), null, 'dead tab-1 session must be removed on pruneDeadSessions');
    assert.equal(reg.getActiveSessionCount(), 1, 'only live tab-2 must remain');
    assert.equal(reg.getSingleActiveSession()?.tabId, 'tab-2', 'getSingleActiveSession must recover after reload');

    // 5. isLiveNestedAppClient: accepts nested appFrame & worker, rejects bridge.html / top-level / empty!
    const mockClients = new Map([
      ['nested-app', { id: 'nested-app', type: 'window', frameType: 'nested', url: `${swOrigin}/dashboard` }],
      ['app-worker', { id: 'app-worker', type: 'worker', url: `${swOrigin}/sw-worker.js` }],
      ['top-doc', { id: 'top-doc', type: 'window', frameType: 'top-level', url: `${swOrigin}/dashboard` }],
      ['bridge-win', { id: 'bridge-win', type: 'window', frameType: 'nested', url: `${swOrigin}/__p2p_gw__/bridge.html?tab=tab-cold` }],
      ['cross-origin', { id: 'cross-origin', type: 'window', frameType: 'nested', url: 'https://evil.example/x' }],
    ]);
    const mockSwScope = {
      location: { origin: swOrigin },
      clients: { get: async (id) => mockClients.get(id) },
    };
    assert.equal(await reg.isLiveNestedAppClient(mockSwScope, ''), null);
    assert.equal(await reg.isLiveNestedAppClient(mockSwScope, 'bridge-win'), null);
    assert.equal(await reg.isLiveNestedAppClient(mockSwScope, 'top-doc'), null);
    assert.equal(await reg.isLiveNestedAppClient(mockSwScope, 'cross-origin'), null);
    assert.ok(await reg.isLiveNestedAppClient(mockSwScope, 'nested-app'));
    assert.ok(await reg.isLiveNestedAppClient(mockSwScope, 'app-worker'));

    // 6. P0-2 / P1-23 / P3-2 collectRequestHeaders: no reserved FetchCtx bits are ever set,
    //    and credentials==='omit' sets CREDENTIALS_OMIT and suppresses mutations!
    const iframeNavReq = {
      mode: 'navigate',
      destination: 'iframe',
      credentials: 'include',
      referrer: `${swOrigin}/`,
      headers: new Headers(),
    };
    const iframeCtx = fetchMod.collectRequestHeaders(iframeNavReq, swOrigin, [], true);
    assert.equal(
      iframeCtx.fetchCtx & ~tlvMod.FETCH_CTX_VALID_MASK,
      0,
      'reserved FetchCtx bits must NEVER be set'
    );
    const docNavReq = {
      mode: 'navigate',
      destination: 'document',
      credentials: 'include',
      referrer: `${swOrigin}/`,
      headers: new Headers(),
    };
    const docCtx = fetchMod.collectRequestHeaders(docNavReq, swOrigin, [], true);
    assert.equal(docCtx.fetchCtx & ~tlvMod.FETCH_CTX_VALID_MASK, 0, 'reserved FetchCtx bits must NEVER be set on document');

    const omitReq = {
      mode: 'cors',
      destination: '',
      credentials: 'omit',
      referrer: `${swOrigin}/`,
      headers: new Headers(),
    };
    const omitCtx = fetchMod.collectRequestHeaders(
      omitReq,
      swOrigin,
      [{ op: 'set', name: 'k', value: 'v', path: '/' }],
      true
    );
    assert.equal((omitCtx.fetchCtx & tlvMod.FetchCtxFlag.CREDENTIALS_OMIT) !== 0, true);
    assert.equal(omitCtx.combinedMutations.length, 0, 'credentials:omit must not send cookie mutations');

    // 7. buildSafeResponseHeaders preserves Brotli Content-Encoding & upstream CSP alongside frame-ancestors!
    const brRes = fetchMod.buildSafeResponseHeaders(
      [
        { name: 'content-type', value: 'text/html; charset=utf-8' },
        { name: 'content-encoding', value: 'br' },
        { name: 'content-security-policy', value: "default-src 'self'" },
      ],
      { stripContentLength: false, stripContentEncoding: false, frameAncestorsOrigin: portalOrigin }
    );
    assert.equal(brRes.headers.get('content-encoding'), 'br', 'non-gzip Content-Encoding must not be stripped');
    assert.ok(brRes.headers.get('content-security-policy')?.includes("default-src 'self'"), 'upstream CSP preserved');
    assert.ok(brRes.headers.get('content-security-policy')?.includes(`frame-ancestors 'self' ${portalOrigin}`));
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

test('Audit Regressions (P1-2, P1-5, P2-2, P2-4, P2-5, P2-6, P2-9): Cross-Browser Nav, Gzip ETag, Cookie Parity, Multi-CSP, Nested SW Eviction, Worker Hashbang & Pinned TOFU', async () => {
  const swOrigin = 'https://sbx-1.sandbox.example';
  const portalOrigin = 'https://portal.example';

  // 1. P1-2: Firefox & Safari (`replacesClientId === ''`) link click + reload/Back/Forward + CSRF immunity!
  const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
  const ch1 = new MessageChannel();
  const ch2 = new MessageChannel();
  try {
    reg.attachPort(
      'tab-1',
      portalOrigin,
      { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
      ch1.port1
    );
    reg.registerEnterNonce('nonce-ff-safari-1234', 'tab-1', '/home');
    const enterRes = reg.handleEnterNavigation(
      new URL(`${swOrigin}/__p2p_gw__/enter?tab=tab-1&nonce=nonce-ff-safari-1234&next=/home`),
      'c-root-1',
      '',
      { method: 'GET', mode: 'navigate', destination: 'iframe' }
    );
    assert.equal(enterRes.status, 302);
    assert.equal(reg.getSessionByTabId('tab-1').rootClientId, 'c-root-1');

    // Unbound client or child iframe MUST NOT be allowed to arm expected root nav!
    reg.bindClient('c-child-iframe', 'tab-1', false);
    assert.equal(reg.markExpectedRootNav('c-unknown'), false);
    assert.equal(reg.markExpectedRootNav('c-child-iframe'), false);

    // Without P2P_EXPECT_NAV, external unbound GET iframe navigation STILL returns 403 (CSRF intact!).
    assert.equal(
      fetchMod.authorizeFetchRequest(reg, {
        clientId: '',
        resultingClientId: 'c-csrf',
        replacesClientId: '',
        mode: 'navigate',
        destination: 'iframe',
        method: 'GET',
        referrer: '',
        swOrigin,
      }).allowed,
      false
    );

    // Bound root appFrame fires beforeunload -> P2P_EXPECT_NAV -> link click without replacesClientId transfers rootClientId!
    assert.equal(reg.markExpectedRootNav('c-root-1'), true);
    const clickNav = fetchMod.authorizeFetchRequest(reg, {
      clientId: 'c-root-1',
      resultingClientId: 'c-root-2',
      replacesClientId: '',
      mode: 'navigate',
      destination: 'iframe',
      method: 'GET',
      referrer: `${swOrigin}/home`,
      swOrigin,
    });
    assert.equal(clickNav.allowed, true);
    assert.equal(reg.getSessionByTabId('tab-1').rootClientId, 'c-root-2', 'rootClientId must transfer on Firefox/Safari link click');

    // Reload / Back / Forward in Firefox/Safari: clientId='', replacesClientId='' succeeds ONCE and re-binds rootClientId!
    // First prove a cross-site / same-site attacker iframe CANNOT race-steal an armed P2P_EXPECT_NAV token!
    assert.equal(reg.markExpectedRootNav('c-root-2'), true);
    assert.equal(
      fetchMod.authorizeFetchRequest(reg, {
        clientId: '',
        resultingClientId: 'c-csrf-race',
        replacesClientId: '',
        mode: 'navigate',
        destination: 'iframe',
        method: 'GET',
        referrer: '',
        secFetchSite: 'cross-site',
        swOrigin,
      }).allowed,
      false,
      'cross-site iframe MUST NOT steal armed P2P_EXPECT_NAV token'
    );
    const reloadNav = fetchMod.authorizeFetchRequest(reg, {
      clientId: '',
      resultingClientId: 'c-root-3',
      replacesClientId: '',
      mode: 'navigate',
      destination: 'iframe',
      method: 'GET',
      referrer: '',
      secFetchSite: 'none',
      swOrigin,
    });
    assert.equal(reloadNav.allowed, true);
    assert.equal(reloadNav.sameOriginClient, true);
    assert.equal(reg.getSessionByTabId('tab-1').rootClientId, 'c-root-3');

    // Replay of consumed single-use expectRootNav MUST fail closed (403)!
    assert.equal(
      fetchMod.authorizeFetchRequest(reg, {
        clientId: '',
        resultingClientId: 'c-replay',
        replacesClientId: '',
        mode: 'navigate',
        destination: 'iframe',
        method: 'GET',
        referrer: '',
        swOrigin,
      }).allowed,
      false
    );

    // Multi-tab ambiguity (2 tabs armed simultaneously) MUST fail closed (403)!
    reg.attachPort(
      'tab-2',
      portalOrigin,
      { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
      ch2.port1
    );
    reg.bindClient('c-tab2-root', 'tab-2', true);
    assert.equal(reg.markExpectedRootNav('c-root-3'), true);
    assert.equal(reg.markExpectedRootNav('c-tab2-root'), true);
    assert.equal(
      fetchMod.authorizeFetchRequest(reg, {
        clientId: '',
        resultingClientId: 'c-ambig',
        replacesClientId: '',
        mode: 'navigate',
        destination: 'iframe',
        method: 'GET',
        referrer: '',
        swOrigin,
      }).allowed,
      false
    );

    // P2P_NAV_SETTLED (`pageshow` / BFCache restore) must disarm pending expectation & restore rootClientId!
    reg.clearExpectedRootNav('c-root-3');
    reg.clearExpectedRootNav('c-tab2-root');
    assert.equal(reg.consumeExpectedRootNav(), null, 'clearExpectedRootNav must disarm pending tokens');

    // Once Chromium reports a non-empty replacesClientId, P2P_EXPECT_NAV fallback is permanently disabled!
    const chromNav = fetchMod.authorizeFetchRequest(reg, {
      clientId: 'c-root-3',
      resultingClientId: 'c-root-4',
      replacesClientId: 'c-root-3',
      mode: 'navigate',
      destination: 'iframe',
      method: 'GET',
      referrer: `${swOrigin}/home`,
      swOrigin,
    });
    assert.equal(chromNav.allowed, true);
    assert.equal(reg.markExpectedRootNav('c-root-4'), false, 'Chromium must ignore P2P_EXPECT_NAV once replacesClientId is observed');

    // 2. P1-5: Transparent gzipped non-HTML/non-Worker asset MUST preserve ETag!
    ch1.port2.onmessage = (ev) => {
      if (ev.data?.type === 'TUNNEL_FETCH_REQUEST') {
        const reqPort = ev.ports[0];
        reqPort.postMessage({ type: 'REQ_ACK', reqId: ev.data.reqId });
        const gz = new Blob(['console.log("cached");'.repeat(64)])
          .stream()
          .pipeThrough(new CompressionStream('gzip'));
        reqPort.postMessage(
          {
            type: 'RESP_START',
            status: 200,
            respFlags: tlvMod.RespFlag.DECOMPRESS_GZIP,
            headers: [
              { name: 'content-type', value: 'application/javascript' },
              { name: 'etag', value: '"v1-preserved-etag"' },
            ],
            cookieDeltas: [],
            hasBody: true,
            bodyStream: gz,
          },
          [gz]
        );
        reqPort.close();
      }
    };
    const gzResp = await fetchMod.handleFetchEvent(
      { location: { origin: swOrigin }, clients: { get: async () => undefined } },
      reg,
      {
        clientId: 'c-root-3',
        resultingClientId: '',
        replacesClientId: '',
        request: new Request(`${swOrigin}/bundle.js`, { method: 'GET' }),
        waitUntil() {},
      }
    );
    assert.equal(gzResp.status, 200);
    assert.equal(gzResp.headers.get('etag'), '"v1-preserved-etag"', 'P1-5: ETag must be preserved on transparent gzip');
    assert.ok((await gzResp.text()).includes('console.log("cached")'));
  } finally {
    ch1.port1.close();
    ch1.port2.close();
    ch2.port1.close();
    ch2.port2.close();
  }

  // 3. P1-9: RFC 6265bis __Host- & __Secure- parity with Go ProxyCookieJar (via TLV CookieOpFlagSecure).
  assert.deepEqual(
    patchMod.parseDocumentCookieAssignment('__Host-csrf=tok1; Secure; Path=/', { pathname: '/', isSecureContext: true }),
    { op: 'set', name: '__Host-csrf', value: 'tok1', path: '/', expires: undefined, secure: true }
  );
  assert.deepEqual(
    patchMod.parseDocumentCookieAssignment('__Secure-pref=1; Secure; Path=/app', { pathname: '/app', isSecureContext: true }),
    { op: 'set', name: '__Secure-pref', value: '1', path: '/app', expires: undefined, secure: true }
  );
  // Missing Secure, non-root Path, Domain attribute, or non-secure origin MUST still be rejected!
  assert.equal(
    patchMod.parseDocumentCookieAssignment('__Host-csrf=tok1; Path=/', { pathname: '/', isSecureContext: true }),
    null
  );
  assert.equal(
    patchMod.parseDocumentCookieAssignment('__Host-csrf=tok1; Secure; Domain=app.example; Path=/', { pathname: '/', isSecureContext: true }),
    null
  );
  assert.equal(
    patchMod.parseDocumentCookieAssignment('__Host-csrf=tok1; Secure; Path=/', { pathname: '/', isSecureContext: false }),
    null
  );
  assert.equal(
    patchMod.parseDocumentCookieAssignment('__Secure-pref=1; Path=/', { pathname: '/', isSecureContext: true }),
    null
  );

  // 4. P2-4: Multi-header CSP with distinct nonces shares Policy 1's nonce into Policy 2!
  const multiCsp = fetchMod.buildSafeResponseHeaders(
    [
      { name: 'content-security-policy', value: "default-src 'self'; script-src 'nonce-AAA111'" },
      { name: 'content-security-policy', value: "default-src 'self'; script-src 'nonce-BBB222'" },
    ],
    { stripContentLength: true, swOrigin, backendOrigin: 'http://app.local' }
  );
  assert.equal(multiCsp.scriptNonce, 'AAA111');
  const combinedCsp = multiCsp.headers.get('content-security-policy') || '';
  assert.ok(combinedCsp.includes("'nonce-BBB222' 'nonce-AAA111'"), `Policy 2 must permit shared gateway nonce: ${combinedCsp}`);

  // 5. P2-5: TunnelBridge accepts P2P_SW_EVICTED from nested child iframe on sandboxOrigin,
  //    while keeping P2P_ROUTE_SYNC / P2P_TITLE_SYNC strictly restricted to appFrame.contentWindow!
  let evictedCount = 0;
  let routeSynced = '';
  const bridge = new portalBridgeMod.TunnelBridge({
    onSwEvicted: () => evictedCount++,
    onRouteSync: (p) => { routeSynced = p; },
  });
  const fakeAppWin = {};
  const fakeNestedChildWin = {};
  bridge.setContext(
    null,
    swOrigin,
    { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
    { contentWindow: fakeAppWin }
  );
  bridge.handleWindowMessage({ isTrusted: true, origin: swOrigin, source: fakeNestedChildWin, data: { type: 'P2P_SW_EVICTED' } });
  assert.equal(evictedCount, 1, 'P2-5: nested child iframe on sandboxOrigin must trigger onSwEvicted');
  bridge.handleWindowMessage({ isTrusted: true, origin: 'https://evil.example', source: fakeNestedChildWin, data: { type: 'P2P_SW_EVICTED' } });
  assert.equal(evictedCount, 1, 'foreign origin P2P_SW_EVICTED must be ignored');
  bridge.handleWindowMessage({ isTrusted: true, origin: swOrigin, source: fakeNestedChildWin, data: { type: 'P2P_ROUTE_SYNC', path: '/hijack' } });
  assert.equal(routeSynced, '', 'nested child iframe MUST NOT spoof P2P_ROUTE_SYNC');

  // 6. P2-6: Worker script with ES2023 `#!` hashbang preserves hashbang on line 1!
  const workerWithHashbang = htmlMod.injectWorkerBootstrap(
    '#!/usr/bin/env worker\n"use strict";\npostMessage("ok");',
    swOrigin,
    { backendOrigin: 'http://app.local' }
  );
  assert.ok(workerWithHashbang.startsWith('#!/usr/bin/env worker\n"use strict";\n'), 'hashbang + use strict must stay before preamble');

  // 7. P2-9: Verified first visit with pinned `?pk=<good>` commits TOFU so subsequent bare `#node` blocks rogue keys!
  identityMod.clearMemoryTofuStoreForTests();
  const pinnedHash = 'GOOD_PINNED_PK_HASH_22';
  let pinnedAuthedInfo = null;
  const authCli = new authClientMod.AuthClient(
    'pinned-node',
    portalOrigin,
    false,
    pinnedHash,
    '',
    {
      onStatus() {},
      onLog() {},
      onAuthRequired() {},
      onAuthFailed() {},
      onFatalSecurityError(msg) { throw new Error(msg); },
      onAuthenticated(info) { pinnedAuthedInfo = info; },
    }
  );
  const mockCtrlMux = { sendControlFrame() {} };
  const gen = authCli.beginChannel({
    mux: mockCtrlMux,
    offerDesc: { fp: 'a'.repeat(64), ice_ufrag: 'u1', ice_pwd: 'p'.repeat(24), setup: 'actpass', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 },
    answerDesc: { fp: 'b'.repeat(64), ice_ufrag: 'u2', ice_pwd: 'q'.repeat(24), setup: 'active', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 },
    visitorNonce: 'vnonce',
    agentPkB64: cryptoMod.base64UrlEncode(new Uint8Array(32).fill(7)),
    verifiedPkHash: pinnedHash,
    verifiedKeyStatus: 'pinned_ok',
  });
  const te = new TextEncoder();
  await authCli.handleControlFrame(gen, {
    type: frameMod.FrameType.AUTH_CHALLENGE,
    flags: 0,
    payload: te.encode(JSON.stringify({ agent_nonce: 'anonce', auth_methods: ['public'] })),
  });
  await authCli.handleControlFrame(gen, {
    type: frameMod.FrameType.AUTH_RESULT,
    flags: 0,
    payload: te.encode(
      JSON.stringify({
        ok: true,
        role: 'public',
        meta: { nodeId: 'pinned-node', backendOrigin: 'http://app.local', isStaticMode: false, cookieSecureContext: false },
      })
    ),
  });
  assert.ok(pinnedAuthedInfo, 'pinned visit must authenticate cleanly');
  assert.equal(pinnedAuthedInfo.meta.cookieSecureContext, false, 'cookieSecureContext must propagate through BackendMeta');

  // Verify TOFU was actually committed by attempting a bare `#pinned-node` auth with a DIFFERENT key
  // in the same module instance: commitTofuKey MUST detect the conflict and fire onFatalSecurityError!
  const conflictErrors = [];
  const bareRogueAuth = new authClientMod.AuthClient(
    'pinned-node',
    portalOrigin,
    false,
    '',
    '',
    {
      onStatus() {},
      onLog() {},
      onAuthRequired() {},
      onAuthFailed() {},
      onFatalSecurityError(msg) { conflictErrors.push(msg); },
      onAuthenticated() { throw new Error('rogue key must NOT authenticate after pinned TOFU commit'); },
    }
  );
  const gen2 = bareRogueAuth.beginChannel({
    mux: mockCtrlMux,
    offerDesc: { fp: 'a'.repeat(64), ice_ufrag: 'u1', ice_pwd: 'p'.repeat(24), setup: 'actpass', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 },
    answerDesc: { fp: 'b'.repeat(64), ice_ufrag: 'u2', ice_pwd: 'q'.repeat(24), setup: 'active', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 },
    visitorNonce: 'vnonce2',
    agentPkB64: cryptoMod.base64UrlEncode(new Uint8Array(32).fill(9)),
    verifiedPkHash: 'EVIL_ROGUE_PK_HASH_22_',
    verifiedKeyStatus: 'tofu_new',
  });
  await bareRogueAuth.handleControlFrame(gen2, {
    type: frameMod.FrameType.AUTH_CHALLENGE,
    flags: 0,
    payload: te.encode(JSON.stringify({ agent_nonce: 'anonce2', auth_methods: ['public'] })),
  });
  await bareRogueAuth.handleControlFrame(gen2, {
    type: frameMod.FrameType.AUTH_RESULT,
    flags: 0,
    payload: te.encode(
      JSON.stringify({
        ok: true,
        role: 'public',
        meta: { nodeId: 'pinned-node', backendOrigin: 'http://app.local', isStaticMode: false },
      })
    ),
  });
  assert.ok(
    conflictErrors.some((e) => /TOFU key conflict/i.test(e)),
    `P2-9: subsequent bare #node visit with rogue key must fail with TOFU conflict, got: ${JSON.stringify(conflictErrors)}`
  );
});

test('Release Audit Stage 3 Web/SW/Portal P1 Regressions (G4, G11, G14, G16, G22, G26, G27, G28, G29, i18n)', async () => {
  // 1. P1-2 (G4): Same-origin leading // pathname must stay anchored to curUrl.origin, never //host/...
  {
    const ctx = {
      currentOrigin: 'https://sbx-1.sandbox.example',
      portalOrigin: 'https://portal.example',
      nodeId: 'nas',
      targetOrigin: 'http://127.0.0.1:8080',
      baseHref: 'https://sbx-1.sandbox.example/app/',
    };
    const got1 = urlMod.rewriteBackendUrl('https://sbx-1.sandbox.example//evil.example/steal?x=1', ctx);
    assert.equal(got1, 'https://sbx-1.sandbox.example//evil.example/steal?x=1');
    assert.equal(new URL(got1, ctx.baseHref).origin, 'https://sbx-1.sandbox.example');

    const got2 = urlMod.rewriteBackendUrl('http://127.0.0.1:8080//evil.example/post', ctx);
    assert.equal(got2, 'https://sbx-1.sandbox.example//evil.example/post');
    assert.equal(new URL(got2, ctx.baseHref).origin, 'https://sbx-1.sandbox.example');
  }

  // 2. P1-5b (G11): Portal share link appends &path= for non-root path prefixes.
  {
    const modalsMod = await loadTsModule('web/src/portal/ui/modals.ts');
    assert.equal(
      modalsMod.formatPortalShareLink('https://portal.example.com/', 'nas', 'PK', 'CAP', '/public/files'),
      'https://portal.example.com/#nas?pk=PK&cap=CAP&path=%2Fpublic%2Ffiles'
    );
    assert.equal(
      modalsMod.formatPortalShareLink('https://portal.example.com', 'nas', 'PK', 'CAP', '/'),
      'https://portal.example.com/#nas?pk=PK&cap=CAP'
    );
  }

  // 3. P1-6b (G29): buildIceServers omits incomplete TURN entries (e.g. after reload clears turnPass).
  {
    const noPass = configMod.buildIceServers({
      customStun: '',
      turnUrl: 'turn:turn.example.com:3478?transport=udp',
      turnUser: 'alice',
      turnPass: '',
      relayOnly: false,
    });
    assert.equal(noPass.length, 1, 'incomplete TURN entry must be omitted while keeping STUN');
    assert.ok(Array.isArray(noPass[0].urls), 'remaining entry must be STUN list');

    const noUser = configMod.buildIceServers({
      customStun: '',
      turnUrl: 'turn:turn.example.com:3478?transport=udp',
      turnUser: '',
      turnPass: 'secret',
      relayOnly: true,
    });
    assert.equal(noUser.length, 0, 'TURN without username must not be emitted');
  }

  // 4. P1-7 (G26): SessionRegistry.pruneDeadSessions clears pruneInFlight so subsequent prunes execute!
  {
    const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
    let pingCount = 0;
    const mkPort = (alive) => {
      const ch = new MessageChannel();
      ch.port2.onmessage = (ev) => {
        if (ev.data?.type === 'BRIDGE_PING') {
          pingCount++;
          if (alive) {
            ch.port2.postMessage({ type: 'BRIDGE_PONG', pingId: ev.data.pingId });
          }
        }
      };
      return { local: ch.port1, remote: ch.port2 };
    };
    const p1 = mkPort(true);
    const mockSwScope = { clients: { get: async () => ({ id: 'c1' }) } };
    try {
      reg.attachPort('tab-prune', 'https://portal.example', { nodeId: 'n', backendOrigin: 'http://app.local', sameSiteMode: false }, p1.local);
      await reg.pruneDeadSessions(mockSwScope, '', 40);
      assert.equal(pingCount, 1);

      // Make bridge stop replying; a second pruneDeadSessions call MUST actually run and evict it!
      p1.remote.onmessage = null;
      await reg.pruneDeadSessions(mockSwScope, '', 40);
      assert.equal(reg.getSessionByTabId('tab-prune'), null, 'P1-7 (G26): second pruneDeadSessions must not be stuck on cached promise');
    } finally {
      p1.local.close();
      p1.remote.close();
    }
  }

  // 5. P1-9 (G22): (a) >32 cookie mutations drain in 32-item batches without silent loss;
  //    (b) synthetic 503 RESP_ERROR before REQ_ACK does NOT wipe pending cookie mutations!
  {
    const cm = new cookieSyncMod.CookieMirror();
    const batch = [];
    for (let i = 0; i < 40; i++) {
      batch.push({ op: 'set', name: `c${i}`, value: `v${i}`, path: '/' });
    }
    cm.applyClientMutations(batch);
    const first = cm.peekPendingMutations(32);
    assert.equal(first.mutations.length, 32);
    assert.equal(first.keys.length, 32);
    cm.commitPendingMutations(first.watermark, first.keys);
    const rest = cm.peekPendingMutations(32);
    assert.equal(rest.mutations.length, 8, 'P1-9 (G22): remaining 8 mutations beyond 32 must stay queued');
    cm.commitPendingMutations(rest.watermark, rest.keys);
    assert.equal(cm.peekPendingMutations(32).mutations.length, 0);

    // 5a-2: CookieMirror.prepareOutboundBatch() consolidates 32-item capping, overflow queueing,
    // idempotent commit(), and stale client seq rejection.
    const cmBatch = new cookieSyncMod.CookieMirror();
    cmBatch.applyClientMutations([
      { op: 'set', name: 'p1', value: 'v1', path: '/' },
      { op: 'set', name: 'p2', value: 'v2', path: '/' },
    ]);
    const inline35 = [];
    for (let i = 0; i < 35; i++) {
      inline35.push({ op: 'set', name: `in${i}`, value: `iv${i}`, path: '/' });
    }
    const ob1 = cmBatch.prepareOutboundBatch(inline35);
    assert.equal(ob1.mutations.length, 32, 'prepareOutboundBatch must cap outbound mutations at 32');
    assert.equal(ob1.mutations[0].name, 'in0');
    const deltas1 = ob1.commit({ clientId: 'c-batch', seq: 2 });
    assert.equal(deltas1.length, 35, 'commit must return deltas for both sent and overflow inline mutations');
    assert.deepEqual(ob1.commit({ clientId: 'c-batch', seq: 2 }), [], 'repeated commit must be idempotent');
    // Stale seq must not apply or queue inline mutations (including overflow).
    const obStale = cmBatch.prepareOutboundBatch(inline35);
    assert.deepEqual(obStale.commit({ clientId: 'c-batch', seq: 1 }), []);
    // Next batch drains the 2 previously pending + 3 overflow inline mutations (5 total).
    const ob2 = cmBatch.prepareOutboundBatch([]);
    assert.equal(ob2.mutations.length, 5, 'pending + inline overflow must drain on next request');
    ob2.commit();
    assert.equal(cmBatch.prepareOutboundBatch([]).mutations.length, 0);

    // 5b: fetch_router with Portal returning 503 RESP_ERROR (no REQ_ACK) preserves pending cookie mutations.
    const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
    const bCh = new MessageChannel();
    bCh.port2.onmessage = (ev) => {
      if (ev.data?.type === 'TUNNEL_FETCH_REQUEST' && ev.ports[0]) {
        const reqPort = ev.ports[0];
        reqPort.postMessage({ type: 'RESP_ERROR', status: 503, message: 'P2P tunnel not connected' });
        reqPort.close();
      }
    };
    try {
      reg.attachPort('tab-503', 'https://portal.example', { nodeId: 'n', backendOrigin: 'http://app.local', sameSiteMode: false }, bCh.port1);
      reg.bindClient('c-503', 'tab-503');
      const sess = reg.getSessionByTabId('tab-503');
      sess.cookieMirror.applyClientMutations([{ op: 'set', name: 'csrf', value: 'keepme', path: '/' }]);

      const mockSw = {
        location: { origin: 'https://sbx-1.sandbox.example' },
        clients: { get: async () => ({ id: 'c-503', type: 'window', url: 'https://sbx-1.sandbox.example/' }) },
      };
      const waitPromises = [];
      const resp = await fetchMod.handleFetchEvent(
        mockSw,
        reg,
        {
          request: new Request('https://sbx-1.sandbox.example/api', { method: 'GET' }),
          clientId: 'c-503',
          resultingClientId: '',
          waitUntil(p) { waitPromises.push(p); },
        }
      );
      await Promise.all(waitPromises);
      assert.equal(resp.status, 503);
      const stillPending = sess.cookieMirror.peekPendingMutations(32);
      assert.equal(stillPending.mutations.length, 1, 'P1-9 (G22): synthetic 503 before REQ_ACK must NOT discard pending cookie mutations');
      assert.equal(stillPending.mutations[0].name, 'csrf');
    } finally {
      bCh.port1.close();
      bCh.port2.close();
    }
  }

  // 6. P1-10 (G16): createTransferableRequestBody invokes hooks.onActivity() on upload chunks & EOF.
  {
    let touches = 0;
    const req = new Request('https://sbx-1.sandbox.example/big-upload', {
      method: 'POST',
      body: new ReadableStream({
        start(c) {
          c.enqueue(new Uint8Array([1, 2, 3]));
          c.enqueue(new Uint8Array([4, 5, 6]));
          c.close();
        },
      }),
      duplex: 'half',
    });
    const { hasBody, bodyStream } = await streamBridgeMod.createTransferableRequestBody(req, {
      onActivity() { touches++; },
    });
    assert.equal(hasBody, true);
    const reader = bodyStream.getReader();
    while (!(await reader.read()).done) { /* drain */ }
    assert.ok(touches >= 3, `P1-10 (G16): expected progress touch on each chunk + EOF, got ${touches}`);
  }

  // 7. P1-11 (G27): ES Module Worker loads bundled worker_esm_patch via static import (zero importScripts)
  //    and guards `//` protocol-relative paths against cross-origin drift.
  {
    const injected = htmlMod.injectWorkerBootstrap(
      'export const x = 1;',
      'https://sbx-1.sandbox.example',
      { backendOrigin: 'http://127.0.0.1:8080' },
      { isModule: true }
    );
    assert.ok(
      injected.startsWith(
        'import "https://sbx-1.sandbox.example/__p2p_gw__/assets/worker_esm_patch.js#p2p_b=http%3A%2F%2F127.0.0.1%3A8080";\n'
      )
    );
    assert.ok(!injected.includes('worker_boot.js'));
    assert.ok(!injected.includes('importScripts'));

    const origFetch = globalThis.fetch;
    const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    const origCfg = globalThis.__P2P_GW_WORKER_CFG__;
    const origFlag = globalThis.__P2P_GW_ESM_PATCH__;
    const origInstalled = globalThis.__P2P_GW_PATCH_INSTALLED__;
    const fetchedUrls = [];
    try {
      delete globalThis.__P2P_GW_ESM_PATCH__;
      delete globalThis.__P2P_GW_PATCH_INSTALLED__;
      Object.defineProperty(globalThis, 'location', {
        configurable: true,
        value: { href: 'https://sbx-1.sandbox.example/worker.js', origin: 'https://sbx-1.sandbox.example' },
      });
      globalThis.fetch = async (u) => {
        fetchedUrls.push(String(u));
        return { ok: true };
      };
      globalThis.__P2P_GW_WORKER_CFG__ = {
        currentOrigin: 'https://sbx-1.sandbox.example',
        backendOrigin: 'http://127.0.0.1:8080',
      };
      await loadTsModule('web/src/patch/worker_esm_patch.ts', { fresh: true });
      await globalThis.fetch('http://127.0.0.1:8080/api/data');
      await globalThis.fetch('http://127.0.0.1:8080//evil.example/leak');
      assert.deepEqual(fetchedUrls, ['/api/data', 'https://sbx-1.sandbox.example//evil.example/leak']);
    } finally {
      globalThis.fetch = origFetch;
      if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
      else delete globalThis.location;
      if (origCfg === undefined) delete globalThis.__P2P_GW_WORKER_CFG__;
      else globalThis.__P2P_GW_WORKER_CFG__ = origCfg;
      if (origFlag === undefined) delete globalThis.__P2P_GW_ESM_PATCH__;
      else globalThis.__P2P_GW_ESM_PATCH__ = origFlag;
      if (origInstalled === undefined) delete globalThis.__P2P_GW_PATCH_INSTALLED__;
      else globalThis.__P2P_GW_PATCH_INSTALLED__ = origInstalled;
    }
  }

  // 8. P1-12 (G28): buildPatchedRequestInit clears keepalive when rebuilding a Request with ReadableStream body.
  {
    const fetchPatchMod = await loadTsModule('web/src/patch/fetch_xhr_patch.ts');
    const origReq = new Request('http://127.0.0.1:8080/beacon', {
      method: 'POST',
      body: 'payload',
      keepalive: true,
    });
    const patchedInit = fetchPatchMod.buildPatchedRequestInit(origReq, undefined);
    assert.equal(patchedInit.duplex, 'half');
    assert.equal(patchedInit.keepalive, false, 'P1-12 (G28): keepalive must be false when body is ReadableStream');
    // Constructing new Request must NOT throw TypeError!
    const rebuilt = new Request('https://sbx-1.sandbox.example/beacon', patchedInit);
    assert.equal(rebuilt.method, 'POST');
  }

  // 9. P1-13 (G14): When localStorage.setItem throws QuotaExceededError and getItem returns null,
  //    getOrCreateSandboxSalt falls back to memorySalts and stays stable across reconnects.
  {
    const origLS = globalThis.localStorage;
    let setItemCalls = 0;
    try {
      Object.defineProperty(globalThis, 'localStorage', {
        configurable: true,
        value: {
          getItem() { return null; },
          setItem() {
            setItemCalls++;
            throw new DOMException('QuotaExceededError', 'QuotaExceededError');
          },
        },
      });
      const freshSandboxMod = await loadTsModule('web/src/shared/sandbox_origin.ts', { fresh: true });
      const s1 = freshSandboxMod.getOrCreateSandboxSalt('quota-node');
      const s2 = freshSandboxMod.getOrCreateSandboxSalt('quota-node');
      assert.ok(setItemCalls >= 1, 'P1-13 (G14): QuotaExceededError setItem branch must actually execute');
      assert.match(s1, /^[0-9a-f]{32}$/);
      assert.equal(s1, s2, 'P1-13 (G14): sandbox salt must stay stable via memorySalts when localStorage is full');
    } finally {
      if (origLS === undefined) {
        delete globalThis.localStorage;
      } else {
        Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: origLS });
      }
    }
  }

  // 10. P1-14 (R1-P1-2): i18n exposes 'common.error' in both zh and en (never falls back to raw key).
  {
    const i18nMod = await loadTsModule('web/src/portal/i18n.ts');
    i18nMod.setLang('zh');
    assert.notEqual(i18nMod.t('common.error'), 'common.error');
    i18nMod.setLang('en');
    assert.notEqual(i18nMod.t('common.error'), 'common.error');
  }
});

test('Round 5 regressions: GW-02 cross-origin 3xx interstitial, BUG-C-1 external <a download>, GW-06 Origin synthesis, GW-14 download banner, GW-17 sanitized errors', async () => {
  const navPatchMod = await loadTsModule('web/src/patch/nav_patch.ts');
  const swOrigin = 'https://sbx-r5.sandbox.example';
  const portalOrigin = 'https://portal.example';

  // 1. GW-06 residual: collectRequestHeaders synthesizes Origin on same-origin non-GET/HEAD requests,
  //    never on GET/HEAD, never for untrusted/cross-site clients, and never overwrites explicit Origin (incl. Origin: null).
  {
    const toMap = (arr) => Object.fromEntries(arr.map((h) => [h.name, h.value]));
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
      const req = {
        method,
        mode: 'cors',
        destination: '',
        credentials: 'same-origin',
        referrer: `${swOrigin}/form`,
        headers: new Headers(),
      };
      const m = toMap(fetchMod.collectRequestHeaders(req, swOrigin, [], true, 'en-US', false).headers);
      assert.equal(m.origin, swOrigin, `GW-06: ${method} same-origin client must synthesize Origin`);
    }
    for (const method of ['GET', 'HEAD']) {
      const req = {
        method,
        mode: 'cors',
        destination: '',
        credentials: 'same-origin',
        referrer: `${swOrigin}/`,
        headers: new Headers(),
      };
      const m = toMap(fetchMod.collectRequestHeaders(req, swOrigin, [], true, 'en-US', false).headers);
      assert.equal(m.origin, undefined, `GW-06: ${method} must NOT synthesize Origin`);
    }
    const crossPost = {
      method: 'POST',
      mode: 'cors',
      destination: '',
      credentials: 'omit',
      referrer: 'https://evil.example/',
      headers: new Headers(),
    };
    const crossM = toMap(fetchMod.collectRequestHeaders(crossPost, swOrigin, [], false, 'en-US', false).headers);
    assert.equal(crossM.origin, undefined, 'GW-06: untrusted cross-site client must NEVER synthesize same-origin Origin');

    const nullOriginPost = {
      method: 'POST',
      mode: 'cors',
      destination: '',
      credentials: 'same-origin',
      referrer: `${swOrigin}/`,
      headers: new Headers({ Origin: 'null' }),
    };
    const nullM = toMap(fetchMod.collectRequestHeaders(nullOriginPost, swOrigin, [], true, 'en-US', false).headers);
    assert.equal(nullM.origin, 'null', 'GW-06: explicit Origin: null must be preserved untouched');
  }

  // 2. GW-02: buildCrossOriginRedirectInterstitial & handleFetchEvent cross-origin 3xx anti-wedge
  //    (zero-script CSP, HTML-escaped target, http(s) only, Set-Cookie synced, same-origin & subresource untouched).
  {
    const httpInterstitial = fetchMod.buildCrossOriginRedirectInterstitial(
      "https://idp.example.com/auth?a=1&b='x'",
      `${swOrigin}/sso`,
      `${swOrigin}/dashboard`,
      swOrigin,
      portalOrigin
    );
    assert.ok(httpInterstitial, 'GW-02: external http(s) redirect must produce an interstitial');
    assert.equal(httpInterstitial.status, 200);
    assert.equal(httpInterstitial.headers.get('content-type'), 'text/html; charset=utf-8');
    const csp = httpInterstitial.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("default-src 'none'"), 'GW-02 interstitial must enforce zero-script CSP');
    assert.ok(csp.includes(`frame-ancestors 'self' ${portalOrigin}`));
    const html = await httpInterstitial.text();
    assert.equal(html.includes('<script'), false, 'GW-02 interstitial must contain zero script tags');
    assert.ok(
      html.includes('href="https://idp.example.com/auth?a=1&amp;b=%27x%27"'),
      `GW-02 interstitial must escape HTML special chars in target href: ${html}`
    );
    assert.ok(html.includes('target="_blank"') && html.includes('noopener noreferrer'));
    assert.ok(html.includes('href="/dashboard"'), 'GW-02 interstitial must include safe same-origin Return link');

    // Same-origin Location MUST return null (normal 3xx pass-through).
    assert.equal(
      fetchMod.buildCrossOriginRedirectInterstitial('/local/next', `${swOrigin}/sso`, `${swOrigin}/`, swOrigin, portalOrigin),
      null,
      'GW-02: same-origin Location must return null'
    );

    // Negative: javascript: / data: target MUST NOT render an actionable open-link anchor and MUST HTML-escape payload!
    const jsInterstitial = fetchMod.buildCrossOriginRedirectInterstitial(
      'javascript:<script>alert(1)</script>',
      `${swOrigin}/sso`,
      `${swOrigin}/`,
      swOrigin,
      portalOrigin
    );
    assert.ok(jsInterstitial);
    const jsHtml = await jsInterstitial.text();
    assert.equal(jsHtml.includes('href="javascript:'), false, 'GW-02 negative: javascript: href must NEVER be rendered');
    assert.equal(jsHtml.includes('<script>'), false, 'GW-02 negative: raw <script> must be HTML-escaped');
    assert.ok(jsHtml.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(jsHtml.includes('href="/"'), 'non-HTTP(S) interstitial still provides safe same-origin Return link');

    // P1-2 negative: protocol-relative `//evil.example/phish` referrer MUST fall back to href="/" (never open redirect)!
    const protoRelRef = fetchMod.buildCrossOriginRedirectInterstitial(
      'https://idp.example.com/login',
      `${swOrigin}/sso`,
      `${swOrigin}//evil.example/phish`,
      swOrigin,
      portalOrigin
    );
    assert.ok(protoRelRef);
    const protoRelHtml = await protoRelRef.text();
    assert.equal(protoRelHtml.includes('href="//evil.example'), false, 'P1-2: Return link must NEVER emit protocol-relative //evil');
    assert.ok(protoRelHtml.includes('href="/"'), 'P1-2: protocol-relative referrer must fall back to /');

    // P1-3 negative: `blob:<swOrigin>/...` MUST NOT bypass interstitial (even though URL.origin === swOrigin)!
    const blobInterstitial = fetchMod.buildCrossOriginRedirectInterstitial(
      `blob:${swOrigin}/550e8400-e29b-41d4-a716-446655440000`,
      `${swOrigin}/sso`,
      `${swOrigin}/`,
      swOrigin,
      portalOrigin
    );
    assert.ok(blobInterstitial, 'P1-3: blob:<swOrigin> redirect must return zero-script interstitial instead of null');
    const blobHtml = await blobInterstitial.text();
    assert.equal(blobHtml.includes('target="_blank"'), false, 'P1-3: blob: interstitial must NOT render external open button');

    // Full handleFetchEvent integration: root appFrame 302 to external origin returns interstitial & syncs Set-Cookie,
    // while same-origin 302 and subresource fetch() 302 pass through untouched!
    const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const ch = new MessageChannel();
    const portalMsgs = [];
    let nextResp = null;
    try {
      reg.attachPort(
        'tab-r5-gw02',
        portalOrigin,
        { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
        ch.port1
      );
      reg.bindClient('root-client-1', 'tab-r5-gw02', true);
      ch.port2.onmessage = (ev) => {
        if (ev.data?.type === 'TUNNEL_FETCH_REQUEST') {
          const rp = ev.ports[0];
          rp.postMessage({ type: 'REQ_ACK', reqId: ev.data.reqId });
          rp.postMessage({
            type: 'RESP_START',
            status: nextResp.status,
            headers: nextResp.headers,
            cookieDeltas: nextResp.cookieDeltas || [],
            hasBody: Boolean(nextResp.body),
            chunkedBody: Boolean(nextResp.body),
          });
          if (nextResp.body) {
            rp.postMessage({ type: 'RESP_CHUNK', data: new TextEncoder().encode(nextResp.body).buffer });
            rp.postMessage({ type: 'RESP_DONE' });
          }
          return;
        }
        portalMsgs.push(ev.data);
      };
      const clientMsgs = [];
      const rootClientObj = {
        id: 'root-client-1',
        type: 'window',
        frameType: 'nested',
        url: `${swOrigin}/start`,
        postMessage(m, ports) {
          clientMsgs.push(m);
          if (ports?.[0]) {
            try { ports[0].postMessage({ ack: true }); ports[0].close(); } catch {}
          }
        },
      };
      const fakeSw = {
        location: { origin: swOrigin },
        clients: {
          async get(id) { return id === 'root-client-1' ? rootClientObj : undefined; },
          async matchAll() { return [rootClientObj]; },
        },
      };

      const makeNav = (url, dest = 'iframe') => {
        const req = new Request(url, { method: 'GET' });
        Object.defineProperty(req, 'mode', { value: 'navigate' });
        Object.defineProperty(req, 'destination', { value: dest });
        return req;
      };

      // (a) Root appFrame cross-origin 302 -> interstitial + cookie delta synced!
      nextResp = {
        status: 302,
        headers: [{ name: 'location', value: 'https://external-idp.example/login' }],
        cookieDeltas: [{ op: 'set', name: 'oauth_state', value: 'xyz', path: '/' }],
      };
      const extResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeNav(`${swOrigin}/sso`),
        clientId: 'root-client-1',
        resultingClientId: 'root-client-2',
        replacesClientId: 'root-client-1',
        waitUntil() {},
      });
      assert.equal(extResp.status, 200, 'GW-02: root cross-origin 302 must become 200 interstitial');
      const extHtml = await extResp.text();
      assert.ok(extHtml.includes('https://external-idp.example/login'));
      assert.equal(
        reg.getSessionByTabId('tab-r5-gw02')?.cookieMirror.getEntry('/', 'oauth_state')?.value,
        'xyz',
        'GW-02: Set-Cookie delta on cross-origin 302 must still be applied to SW CookieMirror'
      );
      assert.ok(
        clientMsgs.some((m) => m?.type === 'P2P_COOKIE_MIRROR_UPDATE' && m.deltas?.some((d) => d.name === 'oauth_state')),
        'GW-02: Set-Cookie delta on cross-origin 302 must still broadcast to sandbox clients'
      );

      // (b) Same-origin 302 on root appFrame MUST pass through as 302!
      nextResp = {
        status: 302,
        headers: [{ name: 'location', value: '/next-page' }],
      };
      const sameResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeNav(`${swOrigin}/go`),
        clientId: 'root-client-2',
        resultingClientId: 'root-client-3',
        replacesClientId: 'root-client-2',
        waitUntil() {},
      });
      assert.equal(sameResp.status, 302, 'GW-02: same-origin 302 must pass through untouched');
      assert.equal(sameResp.headers.get('location'), '/next-page');

      // (c) Subresource fetch() 302 to external origin MUST pass through as 302 (not interstitial)!
      nextResp = {
        status: 302,
        headers: [{ name: 'location', value: 'https://external-idp.example/api' }],
      };
      const subReq = new Request(`${swOrigin}/api/redir`, { method: 'GET' });
      Object.defineProperty(subReq, 'mode', { value: 'cors' });
      Object.defineProperty(subReq, 'destination', { value: '' });
      const subResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: subReq,
        clientId: 'root-client-3',
        resultingClientId: '',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(subResp.status, 302, 'GW-02: non-root fetch() 302 must stay 302');

      // 3. GW-14: Root appFrame 200 attachment / application/octet-stream posts PORTAL_DOWNLOAD_STARTED!
      portalMsgs.length = 0;
      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'application/octet-stream' },
          { name: 'content-disposition', value: 'attachment; filename="firmware.bin"' },
        ],
        body: 'BIN',
      };
      const dlResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeNav(`${swOrigin}/`),
        clientId: 'root-client-3',
        resultingClientId: 'root-client-4',
        replacesClientId: 'root-client-3',
        waitUntil() {},
      });
      assert.equal(dlResp.status, 200);
      await waitForCondition(
        () => portalMsgs.some((m) => m?.type === 'PORTAL_DOWNLOAD_STARTED'),
        2000,
        'PORTAL_DOWNLOAD_STARTED notice'
      );
      const dlNotice = portalMsgs.find((m) => m?.type === 'PORTAL_DOWNLOAD_STARTED');
      assert.ok(dlNotice, 'GW-14: root binary/attachment response must notify Portal with PORTAL_DOWNLOAD_STARTED');
      assert.equal(dlNotice.filename, 'firmware.bin');

      // Negative GW-14: subresource attachment fetch() must NOT trigger PORTAL_DOWNLOAD_STARTED!
      portalMsgs.length = 0;
      const subDlReq = new Request(`${swOrigin}/api/export`, { method: 'GET' });
      Object.defineProperty(subDlReq, 'mode', { value: 'cors' });
      Object.defineProperty(subDlReq, 'destination', { value: '' });
      await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: subDlReq,
        clientId: 'root-client-3',
        resultingClientId: '',
        replacesClientId: '',
        waitUntil() {},
      });
      await flushEventLoop();
      assert.equal(
        portalMsgs.some((m) => m?.type === 'PORTAL_DOWNLOAD_STARTED'),
        false,
        'GW-14 negative: subresource attachment fetch must NOT trigger root download banner'
      );

      // 4. Round 3 handleFetchEvent duplicate Content-Disposition & Content-Type Fail-Closed checks:
      //    (i) [attachment; filename="evil.html", inline] -> preserves attachment & skips HTML script injection!
      //    (ii) [attachment, ""] -> preserves attachment & skips HTML script injection!
      //    (iii) [image/png, bogus] -> resolves to image/png (never bogus/empty) & skips HTML script injection!
      //    (iv) [image/png, text/html] + CSP: sandbox -> resolves to text/html, preserves sandbox, skips injection!
      const makeChildIframeNav = (urlStr) => {
        const r = new Request(urlStr, { method: 'GET' });
        Object.defineProperty(r, 'mode', { value: 'navigate' });
        Object.defineProperty(r, 'destination', { value: 'iframe' });
        return r;
      };
      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'text/html; charset=utf-8' },
          { name: 'content-disposition', value: 'attachment; filename="evil.html"' },
          { name: 'content-disposition', value: 'inline' },
        ],
        body: '<!doctype html><html><body><script>parent.__XSS__=1;</script></body></html>',
      };
      const cdInlineResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/cd-attach-inline`),
        clientId: 'root-client-3',
        resultingClientId: 'child-cd-1',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(cdInlineResp.headers.get('content-disposition'), 'attachment; filename="evil.html"');
      const cdInlineBody = await cdInlineResp.text();
      assert.equal(cdInlineBody.includes('parent.__XSS__=1'), true);
      assert.equal(cdInlineBody.includes('/__p2p_gw__/boot.js'), false);

      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'text/html; charset=utf-8' },
          { name: 'content-disposition', value: 'attachment' },
          { name: 'content-disposition', value: '' },
        ],
        body: '<!doctype html><html><body><script>parent.__XSS__=1;</script></body></html>',
      };
      const cdEmptyResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/cd-attach-empty`),
        clientId: 'root-client-3',
        resultingClientId: 'child-cd-2',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(cdEmptyResp.headers.get('content-disposition'), 'attachment');
      const cdEmptyBody = await cdEmptyResp.text();
      assert.equal(cdEmptyBody.includes('parent.__XSS__=1'), true);
      assert.equal(cdEmptyBody.includes('/__p2p_gw__/boot.js'), false);

      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'image/png' },
          { name: 'content-type', value: 'bogus' },
        ],
        body: '<!doctype html><html><body><script>parent.__XSS__=1;</script></body></html>',
      };
      const ctBogusResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/ct-png-bogus`),
        clientId: 'root-client-3',
        resultingClientId: 'child-ct-1',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(ctBogusResp.headers.get('content-type'), 'image/png');
      const ctBogusBody = await ctBogusResp.text();
      assert.equal(ctBogusBody.includes('parent.__XSS__=1'), true);
      assert.equal(ctBogusBody.includes('/__p2p_gw__/boot.js'), false);

      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'image/png' },
          { name: 'content-type', value: 'text/html; charset=utf-8' },
          { name: 'content-security-policy', value: 'sandbox' },
        ],
        body: '<!doctype html><html><body><script>parent.__XSS__=1;</script></body></html>',
      };
      const ctHtmlSandboxResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/ct-png-html-sandbox`),
        clientId: 'root-client-3',
        resultingClientId: 'child-ct-2',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(ctHtmlSandboxResp.headers.get('content-type'), 'text/html; charset=utf-8');
      assert.ok((ctHtmlSandboxResp.headers.get('content-security-policy') || '').includes('sandbox'));
      const ctHtmlSandboxBody = await ctHtmlSandboxResp.text();
      assert.equal(ctHtmlSandboxBody.includes('parent.__XSS__=1'), true);
      assert.equal(ctHtmlSandboxBody.includes('/__p2p_gw__/boot.js'), false);

      //    (v) [image/png, */*] -> resolves to image/png (WHATWG Fetch §4.6 skips */*),
      //        [text/html, */*] -> resolves to text/html & MUST inject boot.js (no unpatched SW escape!),
      //        [image/png; foo="unclosed, text/html] -> stays image/png (never promotes to text/html!),
      //        single malformed CD (`filename="x.html"`, `; filename="x.html"`) -> normalized to attachment!
      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'image/png' },
          { name: 'content-type', value: '*/*' },
        ],
        body: '<!doctype html><html><body><script>parent.__XSS__=1;</script></body></html>',
      };
      const ctPngStarResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/ct-png-star`),
        clientId: 'root-client-3',
        resultingClientId: 'child-ct-star-1',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(ctPngStarResp.headers.get('content-type'), 'image/png');
      const ctPngStarBody = await ctPngStarResp.text();
      assert.equal(ctPngStarBody.includes('parent.__XSS__=1'), true);
      assert.equal(ctPngStarBody.includes('/__p2p_gw__/boot.js'), false);

      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'text/html' },
          { name: 'content-type', value: '*/*' },
        ],
        body: '<!doctype html><html><body>ok</body></html>',
      };
      const ctHtmlStarResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/ct-html-star`),
        clientId: 'root-client-3',
        resultingClientId: 'child-ct-star-2',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(ctHtmlStarResp.headers.get('content-type'), 'text/html');
      const ctHtmlStarBody = await ctHtmlStarResp.text();
      assert.equal(ctHtmlStarBody.includes('ok'), true);
      assert.equal(ctHtmlStarBody.includes('/__p2p_gw__/boot.js'), true);

      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'image/png; foo="unclosed' },
          { name: 'content-type', value: 'text/html' },
        ],
        body: '<!doctype html><html><body><script>parent.__XSS__=1;</script></body></html>',
      };
      const ctUnclosedResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/ct-png-unclosed`),
        clientId: 'root-client-3',
        resultingClientId: 'child-ct-unclosed',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(ctUnclosedResp.headers.get('content-type'), 'image/png');
      const ctUnclosedBody = await ctUnclosedResp.text();
      assert.equal(ctUnclosedBody.includes('parent.__XSS__=1'), true);
      assert.equal(ctUnclosedBody.includes('/__p2p_gw__/boot.js'), false);

      for (const badCd of ['filename="x.html"', '; filename="x.html"', 'foobar']) {
        nextResp = {
          status: 200,
          headers: [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            { name: 'content-disposition', value: badCd },
          ],
          body: '<!doctype html><html><body><script>navigator.serviceWorker</script></body></html>',
        };
        const badCdResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
          request: makeChildIframeNav(`${swOrigin}/bad-cd`),
          clientId: 'root-client-3',
          resultingClientId: `child-bad-cd-${badCd.length}`,
          replacesClientId: '',
          waitUntil() {},
        });
        assert.equal(
          badCdResp.headers.get('content-disposition'),
          'attachment',
          `Single malformed Content-Disposition ${JSON.stringify(badCd)} MUST fail closed to attachment`
        );
        const badCdBody = await badCdResp.text();
        assert.equal(badCdBody.includes('navigator.serviceWorker'), true);
        assert.equal(badCdBody.includes('/__p2p_gw__/boot.js'), false);
      }

      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'text/html; foo="a; charset=utf-16be"' },
        ],
        body: '<!doctype html><html><body>quoted-charset-ok</body></html>',
      };
      const quotedCharsetResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/quoted-charset`),
        clientId: 'root-client-3',
        resultingClientId: 'child-quoted-charset',
        replacesClientId: '',
        waitUntil() {},
      });
      const quotedCharsetBody = await quotedCharsetResp.text();
      assert.equal(quotedCharsetBody.includes('quoted-charset-ok'), true);
      assert.equal(
        quotedCharsetBody.includes('/__p2p_gw__/boot.js'),
        true,
        'Quoted `; charset=utf-16be` inside another param MUST NOT bypass HTML patch injection'
      );

      // P1 fallback negative tests: when `lastValid === null` after an earlier unclosed-quote
      // `bogus` or `*/*` header, SW MUST emit empty `content-type: ""` instead of leaking the
      // trailing unsplit/uncanonicalized header verbatim (`image/png, text/html` or `text/html; charset= "utf-16be"`).
      for (const tc of [
        {
          id: 'bogus-unclosed-comma',
          cts: ['bogus; a="unclosed', 'image/png, text/html'],
        },
        {
          id: 'star-unclosed-comma',
          cts: ['*/*; a="unclosed', 'image/png, text/html'],
        },
        {
          id: 'bogus-unclosed-utf16be',
          cts: ['bogus; a="unclosed', 'text/html; charset= "utf-16be"'],
        },
        {
          id: 'star-unclosed-utf16be',
          cts: ['*/*; a="unclosed', 'text/html; charset= "utf-16be"'],
        },
      ]) {
        nextResp = {
          status: 200,
          headers: [
            ...tc.cts.map((value) => ({ name: 'content-type', value })),
            { name: 'x-content-type-options', value: 'nosniff' },
          ],
          body: '<!doctype html><html><body><script>parent.__XSS__=1;</script></body></html>',
        };
        const resp = await fetchMod.handleFetchEvent(fakeSw, reg, {
          request: makeChildIframeNav(`${swOrigin}/${tc.id}`),
          clientId: 'root-client-3',
          resultingClientId: `child-${tc.id}`,
          replacesClientId: '',
          waitUntil() {},
        });
        assert.equal(
          resp.headers.get('content-type'),
          '',
          `${tc.id}: handleFetchEvent MUST NOT leak trailing Content-Type verbatim when lastValid === null`
        );
        const body = await resp.text();
        assert.equal(body.includes('/__p2p_gw__/boot.js'), false, `${tc.id}: must not inject boot.js`);
      }
    } finally {
      ch.port1.onmessage = null;
      ch.port1.close();
      ch.port2.close();
    }
  }

  // 4. BUG-C-1: nav_patch routes cross-origin `<a download>` (click + detached a.click()) to `_blank noopener,noreferrer`.
  {
    const docListeners = new Map();
    const openedCalls = [];
    const origWin = globalThis.window;
    const origDoc = globalThis.document;
    const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    const origHistory = globalThis.history;
    const origAnchor = globalThis.HTMLAnchorElement;
    const origForm = globalThis.HTMLFormElement;

    class MockAnchor {
      constructor(href, hasDownload) {
        this.tagName = 'A';
        this.isConnected = false;
        this._attrs = { href };
        if (hasDownload) this._attrs.download = 'out.bin';
      }
      hasAttribute(n) { return Object.prototype.hasOwnProperty.call(this._attrs, n); }
      getAttribute(n) { return this._attrs[n] ?? null; }
      click() { openedCalls.push({ nativeClick: true, href: this._attrs.href }); }
    }
    class MockForm {
      submit() {}
    }

    const fakeParent = {};
    const fakeWin = {
      parent: fakeParent,
      top: fakeParent,
      open: (url, target, features) => {
        openedCalls.push({ url, target, features });
        return null;
      },
      addEventListener() {},
      removeEventListener() {},
    };
    const fakeDoc = {
      baseURI: `${swOrigin}/`,
      addEventListener: (type, fn, capture) => {
        docListeners.set(`${type}:${Boolean(capture)}`, fn);
      },
      removeEventListener() {},
      querySelector: () => null,
    };

    try {
      globalThis.window = fakeWin;
      globalThis.document = fakeDoc;
      Object.defineProperty(globalThis, 'location', {
        configurable: true,
        value: { origin: swOrigin, href: `${swOrigin}/`, pathname: '/', search: '', hash: '', assign() {} },
      });
      globalThis.history = { pushState() {}, replaceState() {} };
      globalThis.HTMLAnchorElement = MockAnchor;
      globalThis.HTMLFormElement = MockForm;

      navPatchMod.installNavigationPatch(
        { nodeId: 'demo', portalOrigin, backendOrigin: 'http://app.local', cookieSecureContext: true },
        null
      );

      // (a) Click on cross-origin `<a href="https://cdn.example/f.bin" download>` in direct root appFrame
      const clickHandler = docListeners.get('click:false');
      assert.equal(typeof clickHandler, 'function');
      const extLink = new MockAnchor('https://cdn.example/f.bin', true);
      let prevented = false;
      clickHandler({
        defaultPrevented: false,
        button: 0,
        metaKey: false,
        ctrlKey: false,
        shiftKey: false,
        altKey: false,
        target: extLink,
        composedPath: () => [extLink],
        preventDefault() { prevented = true; },
      });
      assert.equal(prevented, true, 'BUG-C-1: cross-origin <a download> click must call preventDefault()');
      assert.deepEqual(openedCalls[0], {
        url: 'https://cdn.example/f.bin',
        target: '_blank',
        features: 'noopener,noreferrer',
      });

      // (b) Detached cross-origin `a.click()` with download attribute
      openedCalls.length = 0;
      const detachedExt = new MockAnchor('https://cdn.example/detached.bin', true);
      detachedExt.click();
      assert.deepEqual(openedCalls[0], {
        url: 'https://cdn.example/detached.bin',
        target: '_blank',
        features: 'noopener,noreferrer',
      });
    } finally {
      globalThis.window = origWin;
      globalThis.document = origDoc;
      if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
      else delete globalThis.location;
      if (origHistory === undefined) delete globalThis.history;
      else globalThis.history = origHistory;
      globalThis.HTMLAnchorElement = origAnchor;
      globalThis.HTMLFormElement = origForm;
    }
  }

  // 5. GW-17 & GW-08: TunnelBridge sanitizes raw internal mux/reset errors to sandbox while logging raw diagnostics
  //    to Portal onLog, and accepts >256 headers up to MAX_HEADER_COUNT (1024).
  {
    const logs = [];
    const bridge = new portalBridgeMod.TunnelBridge({ onLog: (line) => logs.push(line) });
    const fakeMux = {
      isClosed: false,
      async openHTTPStream() {
        return {
          async waitResponseHeaders() {
            throw new Error('P2P stream reset (7)');
          },
          onData() {},
          onEnd() {},
          onReset() {},
          reset() {},
        };
      },
    };
    bridge.setContext(
      fakeMux,
      swOrigin,
      { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
      null
    );
    const ch = new MessageChannel();
    try {
      const errMsgP = new Promise((resolve) => {
        ch.port1.onmessage = (ev) => {
          if (ev.data?.type === 'RESP_ERROR') resolve(ev.data);
        };
      });
      // Include 300 custom headers to also verify GW-08 >256 headers pass sanitizeSandboxHeaders!
      const reqHeaders300 = Array.from({ length: 300 }, (_, i) => ({ name: `x-req-${i}`, value: '1' }));
      await bridge.handleFetchRequest(
        {
          type: 'TUNNEL_FETCH_REQUEST',
          reqId: 'r-gw17',
          method: 'GET',
          target: '/secret-check',
          headers: reqHeaders300,
          fetchCtx: 0,
          hasBody: false,
        },
        ch.port2
      );
      const errMsg = await errMsgP;
      assert.equal(errMsg.message, 'Gateway stream error', 'GW-17: sandbox must receive sanitized error, not raw reset code');
      assert.equal(errMsg.message.includes('P2P stream reset'), false);
      assert.ok(
        logs.some((l) => l.includes('P2P stream reset (7)')),
        'GW-17: Portal diagnostic log must preserve full raw mux error'
      );

      // P2-3 negative: WS waitResponseHeaders reset MUST ALSO sanitize error to sandbox while preserving Portal log!
      logs.length = 0;
      const wsBridge = new portalBridgeMod.TunnelBridge({ onLog: (line) => logs.push(line) });
      wsBridge.setContext(
        {
          isClosed: false,
          async openWSStream() {
            return {
              isClosed: false,
              async waitResponseHeaders() {
                throw new Error('P2P stream reset (7)');
              },
              onMessage() {},
              onClose() {},
              reset() {},
            };
          },
        },
        swOrigin,
        { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
        null
      );
      const wsCh = new MessageChannel();
      try {
        const wsErrP = new Promise((resolve) => {
          wsCh.port1.onmessage = (ev) => {
            if (ev.data?.type === 'WS_ERROR') resolve(ev.data);
          };
        });
        await wsBridge.handleWsOpen(
          { type: 'TUNNEL_WS_OPEN', wsId: 'ws-p23', tabId: 'tab-1', target: '/ws', protocols: [] },
          wsCh.port2
        );
        const wsErr = await wsErrP;
        assert.equal(wsErr.message, 'WebSocket handshake failed', 'P2-3: WS handshake error must be sanitized');
        assert.equal(wsErr.message.includes('P2P stream reset'), false);
        assert.ok(logs.some((l) => l.includes('P2P stream reset (7)')), 'P2-3: raw WS error must be logged to Portal');
      } finally {
        wsCh.port1.onmessage = null;
        wsCh.port1.close();
        wsCh.port2.close();
        wsBridge.destroy();
      }

      // P2-5: Returning from zero-script interstitial on engines without replacesClientId (Firefox/Safari)
      // MUST preserve rootClientId inheritance!
      const ffReg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
      const ffCh = new MessageChannel();
      try {
        ffReg.attachPort('tab-ff', portalOrigin, { nodeId: 'demo', backendOrigin: 'http://app.local' }, ffCh.port1);
        ffReg.bindClient('ff-interstitial', 'tab-ff', true);
        ffReg.markInterstitialClient('tab-ff', 'ff-interstitial');
        const resolved = ffReg.getBoundSession('ff-interstitial', 'ff-returned-root', '', true);
        assert.ok(resolved);
        assert.equal(resolved.rootClientId, 'ff-returned-root', 'P2-5: returning from zero-script interstitial must inherit rootClientId');
        assert.equal(resolved.interstitialClientId, '', 'P2-5: interstitialClientId must be cleared after single-use return');
      } finally {
        ffCh.port1.close();
        ffCh.port2.close();
      }
    } finally {
      ch.port1.onmessage = null;
      ch.port1.close();
      ch.port2.close();
      bridge.destroy();
    }
  }
});

test('v5.0 GA UX & correctness regressions: i18n mappers, SW nav HTML error cards (XSS-safe), and ESM Worker duplex rewrite', async () => {
  const i18nMod = await loadTsModule('web/src/portal/i18n.ts');
  const fetchRouterMod = await loadTsModule('web/src/sw/fetch_router.ts');
  const htmlInjMod = await loadTsModule('web/src/sw/html_injector.ts');

  // 1. i18n mappers localize technical English statuses/errors cleanly in both ZH and EN.
  const prevLang = i18nMod.getLang();
  try {
    i18nMod.setLang('zh');
    const zhNat = i18nMod.localizeStatusNotice('error', 'nas', 'WebRTC handshake timed out (received 0 ICE candidates from Agent)');
    assert.equal(zhNat.isError, true);
    assert.equal(zhNat.showSettings, true);
    assert.equal(zhNat.showRetry, true);
    assert.match(zhNat.desc, /NAT|TURN/);
    assert.match(zhNat.techDetail || '', /WebRTC handshake timed out/);

    const zhWrongPw = i18nMod.localizeAuthError('AUTH_FAILED', 'invalid access password', undefined, false);
    assert.match(zhWrongPw.summary, /密码不正确/);
    const zhRevoked = i18nMod.localizeAuthError('CAP_REVOKED_OR_FULL', 'capability token revoked or connection limit reached', undefined, true);
    assert.match(zhRevoked.summary, /撤销/);
    assert.match(zhRevoked.summary, /上限/);
    const zhExpired = i18nMod.localizeAuthError('CAP_INVALID', 'capability token expired', undefined, true);
    assert.match(zhExpired.summary, /已过期/);
    const zhSwDenied = i18nMod.localizeBridgeError('SW_DENIED', 'SecurityError: denied');
    assert.match(zhSwDenied.title, /隔离沙箱/);
    const zhSwAttach = i18nMod.localizeBridgeError('SW_ATTACH_FAILED', 'boom');
    const zhSwTimeout = i18nMod.localizeBridgeError('SW_TIMEOUT', 'timeout');
    assert.notEqual(zhSwAttach.title, zhSwTimeout.title, 'SW_ATTACH_FAILED should have distinct title from SW_TIMEOUT');

    i18nMod.setLang('en');
    const enRevoked = i18nMod.localizeAuthError('CAP_REVOKED_OR_FULL', 'capability token revoked or connection limit reached', undefined, true);
    assert.match(enRevoked.summary, /revoked/i);
    assert.match(enRevoked.summary, /limit/i);
    const enTurnRelogin = i18nMod.localizeStatusNotice('error', 'nas', 'TURN Relay Only requires re-entering the TURN password in ICE Settings');
    assert.equal(enTurnRelogin.showSettings, true);
    assert.match(enTurnRelogin.desc, /TURN password/i);
  } finally {
    i18nMod.setLang(prevLang);
  }

  // 2. SW navigation error card is zero-script HTML, escapes XSS, blocks unsafe retry hrefs (incl. /\), and preserves strict CSP.
  {
    const resp502 = fetchRouterMod.buildGatewayNavErrorResponse(
      502,
      '<script>alert(1)</script> upstream failed',
      true,
      'https://portal.example.com',
      '/app/page?x=1'
    );
    assert.equal(resp502.status, 502);
    assert.match(resp502.headers.get('content-type') || '', /^text\/html/i);
    const csp502 = resp502.headers.get('content-security-policy') || '';
    assert.match(csp502, /default-src 'none'/);
    assert.match(csp502, /script-src 'none'/);
    assert.match(csp502, /base-uri 'none'/);
    assert.match(csp502, /form-action 'none'/);
    assert.match(csp502, /frame-ancestors 'self' https:\/\/portal\.example\.com/);
    assert.equal(resp502.headers.get('cross-origin-embedder-policy'), 'require-corp');
    const html502 = await resp502.text();
    assert.equal(html502.includes('<script>alert(1)</script>'), false, 'must HTML-escape techDetail');
    assert.ok(html502.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(html502.includes('href="/app/page?x=1"'), '502 nav card includes safe same-origin retry link');

    const respBackslash = fetchRouterMod.buildGatewayNavErrorResponse(
      502,
      'upstream err',
      false,
      'https://portal.example.com',
      '/\\evil.example/steal'
    );
    const htmlBackslash = await respBackslash.text();
    assert.equal(htmlBackslash.includes('evil.example'), false, 'must reject /\\ backslash open-redirect retryPath');

    const resp403 = fetchRouterMod.buildGatewayNavErrorResponse(
      403,
      'Forbidden: unbound',
      false,
      undefined,
      '//evil.example/steal'
    );
    assert.equal(resp403.status, 403);
    const html403 = await resp403.text();
    assert.equal(html403.includes('evil.example'), false, '403 nav card must never emit retry link or protocol-relative href');
    assert.equal(html403.includes('<script'), false, 'nav error card must be strictly zero-script');
  }

  // 3. Bundled ESM Worker patch (`worker_esm_patch.ts`) rewrites streaming Request(backendOrigin) with
  //    duplex:'half', keepalive:false, init.body overrides, and mode:'navigate' clamping.
  {
    const swOrigin = 'https://sbx-11223344556677889900aabb.sandbox.example.net';
    const backendOrigin = 'http://127.0.0.1:8080';
    const injected = htmlInjMod.injectWorkerBootstrap(
      'export const ok = 1;',
      swOrigin,
      { backendOrigin },
      { isModule: true }
    );
    assert.ok(
      injected.includes(
        `import "${swOrigin}/__p2p_gw__/assets/worker_esm_patch.js#p2p_b=${encodeURIComponent(backendOrigin)}";`
      )
    );
    assert.ok(!injected.includes('worker_boot.js'));

    const seen = [];
    class FakeRequest {
      constructor(input, init) {
        this.url = typeof input === 'string' ? input : input.url;
        this.method = init?.method || 'POST';
        this.headers = init?.headers || new Headers();
        this.mode = init?.mode || 'cors';
        this.body = init?.body ?? null;
        this.keepalive = Boolean(init?.keepalive);
        this.duplex = init?.duplex;
        if (this.mode === 'navigate') {
          throw new TypeError('Request mode cannot be navigate');
        }
        if (this.body instanceof ReadableStream && this.duplex !== 'half') {
          throw new TypeError('RequestInit: duplex option is required when sending a stream body.');
        }
        if (this.body instanceof ReadableStream && this.keepalive) {
          throw new TypeError('RequestInit: keepalive is not supported with ReadableStream body.');
        }
      }
      arrayBuffer() {
        return Promise.resolve(new ArrayBuffer(0));
      }
    }

    const origFetch = globalThis.fetch;
    const origReq = globalThis.Request;
    const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    const origNav = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
    const origCfg = globalThis.__P2P_GW_WORKER_CFG__;
    const origFlag = globalThis.__P2P_GW_ESM_PATCH__;
    const origInstalled = globalThis.__P2P_GW_PATCH_INSTALLED__;
    try {
      delete globalThis.__P2P_GW_ESM_PATCH__;
      delete globalThis.__P2P_GW_PATCH_INSTALLED__;
      Object.defineProperty(globalThis, 'location', {
        configurable: true,
        value: { href: `${swOrigin}/worker.mjs`, origin: swOrigin },
      });
      Object.defineProperty(globalThis, 'navigator', {
        configurable: true,
        value: { userAgent: 'Mozilla/5.0 Chrome/137.0.0.0 Safari/537.36' },
      });
      globalThis.Request = FakeRequest;
      globalThis.fetch = (u, init) => {
        if (u instanceof FakeRequest && u.body instanceof ReadableStream && init?.keepalive) {
          throw new TypeError('fetch: keepalive is not supported with ReadableStream body.');
        }
        seen.push({ u, init });
        return Promise.resolve('ok');
      };
      globalThis.__P2P_GW_WORKER_CFG__ = { currentOrigin: swOrigin, backendOrigin };
      await loadTsModule('web/src/patch/worker_esm_patch.ts', { fresh: true });
      const mkStream = () => new ReadableStream({ start(c) { c.enqueue(new Uint8Array([1])); c.close(); } });

      // 3a: Streaming POST with keepalive:true on Request + init.keepalive:true (must drop keepalive & stay rewritten!)
      const kaReq = new FakeRequest(`${backendOrigin}/beacon`, {
        method: 'POST',
        body: mkStream(),
        duplex: 'half',
      });
      kaReq.keepalive = true;
      await globalThis.fetch(kaReq, { keepalive: true });
      assert.equal(seen[0].u.url, '/beacon');
      assert.equal(seen[0].u.duplex, 'half');
      assert.equal(seen[0].u.keepalive, false);

      // 3b: Request with body overridden by init.body (rebuilds with replacement body & rewritten URL!)
      const overrideReq = new FakeRequest(`${backendOrigin}/override`, {
        method: 'POST',
        body: mkStream(),
        duplex: 'half',
      });
      await globalThis.fetch(overrideReq, { body: 'replacement-body' });
      assert.equal(seen[1].u.url, '/override');
      assert.equal(seen[1].u.body, 'replacement-body');

      // 3c: Request with mode:'navigate' clamped to same-origin and method override to GET drops stream body
      const navReq = new FakeRequest(`${backendOrigin}/to-get`, {
        method: 'POST',
        body: mkStream(),
        duplex: 'half',
      });
      navReq.mode = 'navigate';
      await globalThis.fetch(navReq, { method: 'GET' });
      assert.equal(seen[2].u.url, '/to-get');
      assert.equal(seen[2].u.mode, 'same-origin');
      assert.equal(seen[2].u.body, null);
    } finally {
      globalThis.fetch = origFetch;
      globalThis.Request = origReq;
      if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
      else delete globalThis.location;
      if (origNav) Object.defineProperty(globalThis, 'navigator', origNav);
      else delete globalThis.navigator;
      if (origCfg === undefined) delete globalThis.__P2P_GW_WORKER_CFG__;
      else globalThis.__P2P_GW_WORKER_CFG__ = origCfg;
      if (origFlag === undefined) delete globalThis.__P2P_GW_ESM_PATCH__;
      else globalThis.__P2P_GW_ESM_PATCH__ = origFlag;
      if (origInstalled === undefined) delete globalThis.__P2P_GW_PATCH_INSTALLED__;
      else globalThis.__P2P_GW_PATCH_INSTALLED__ = origInstalled;
    }
  }

  // 4. Event-driven waitForExpectedRootNav closes P2P_EXPECT_NAV vs FetchEvent IPC race without letting child iframes hijack rootClientId.
  {
    const regMod = await loadTsModule('web/src/sw/session_registry.ts');
    const reg = new regMod.SessionRegistry(new Set(['https://portal.example.com']));
    const ch = new MessageChannel();
    reg.attachPort(
      'tab-race',
      'https://portal.example.com',
      { nodeId: 'demo', backendOrigin: 'http://127.0.0.1:8080', isStaticMode: false, sameSiteMode: false },
      ch.port1
    );
    reg.bindClient('c-root-1', 'tab-race', true);
    reg.bindClient('c-child-1', 'tab-race', false);

    // 4a: Late P2P_EXPECT_NAV wakes waiter immediately and consumes single-use expectation.
    const waiterP = reg.waitForExpectedRootNav('tab-race', 'c-root-1', 200);
    setTimeout(() => reg.markExpectedRootNav('c-root-1'), 5);
    assert.equal(await waiterP, true, 'late P2P_EXPECT_NAV from root must wake waiter');
    assert.equal(reg.consumeExpectedRootNav(), null, 'woken waiter must consume single-use expectation');

    // 4b: Child client cannot wait for or arm root nav.
    assert.equal(await reg.waitForExpectedRootNav('tab-race', 'c-child-1', 50), false);

    // 4c: clearExpectedRootNav cancels pending waiter with false (no promotion).
    const cancelP = reg.waitForExpectedRootNav('tab-race', 'c-root-1', 200);
    setTimeout(() => reg.clearExpectedRootNav('c-root-1'), 5);
    assert.equal(await cancelP, false, 'pageshow/clearExpectedRootNav must cancel pending waiter cleanly');

    reg.removeSession('tab-race');
    ch.port1.close();
    ch.port2.close();
  }
});

test('Audit Phase 4 regressions: EXT-02 Sandbox CSP, EXT-04 static no-script/no-frame root inheritance, EXT-07 download 3xx, CA-03 DeadBridgePortError', async () => {
  const fetchMod = await loadTsModule('web/src/sw/fetch_router.ts');
  const sessionRegMod = await loadTsModule('web/src/sw/session_registry.ts');

  const swOrigin = 'https://sandbox.example';
  const portalOrigin = 'https://portal.example';
  const enc = new TextEncoder();

  // 1. EXT-02: Fine-grained Sandbox CSP analysis, multi-policy intersection, nonce preservation & frame-ancestors stripping.
  {
    // 1a. `sandbox allow-scripts allow-same-origin; frame-ancestors 'none'` allows gateway script injection & strips frame-ancestors.
    const r1 = fetchMod.buildSafeResponseHeaders(
      [
        { name: 'content-type', value: 'text/html; charset=utf-8' },
        { name: 'content-security-policy', value: "sandbox allow-scripts allow-same-origin; frame-ancestors 'none'" },
      ],
      {
        stripContentLength: true,
        rewriteCsp: true,
        frameAncestorsOrigin: portalOrigin,
        swOrigin,
        backendOrigin: 'http://app.local',
      }
    );
    assert.equal(r1.preserveFileSandboxCSP, false, 'EXT-02: allow-scripts+allow-same-origin must not suppress patch injection');
    const csp1 = r1.headers.get('content-security-policy') || '';
    assert.ok(csp1.includes('sandbox allow-scripts allow-same-origin'), `sandbox tokens must be preserved: ${csp1}`);
    assert.equal(csp1.includes("frame-ancestors 'none'"), false, `upstream frame-ancestors 'none' must be stripped: ${csp1}`);
    assert.ok(csp1.includes(`frame-ancestors 'self' ${portalOrigin}`), `gateway frame-ancestors must be appended: ${csp1}`);

    // 1b. Multi-header intersection: no-script sandbox header + allow-scripts sandbox header with frame-ancestors 'none'.
    const r2 = fetchMod.buildSafeResponseHeaders(
      [
        { name: 'content-type', value: 'text/html; charset=utf-8' },
        { name: 'content-security-policy', value: "sandbox allow-same-origin allow-downloads; default-src 'none'" },
        { name: 'content-security-policy', value: "sandbox allow-scripts allow-same-origin; frame-ancestors 'none'" },
      ],
      {
        stripContentLength: false,
        rewriteCsp: true,
        frameAncestorsOrigin: portalOrigin,
        swOrigin,
        backendOrigin: 'http://app.local',
      }
    );
    assert.equal(r2.preserveFileSandboxCSP, true, 'EXT-02: multi-header intersection must block patch injection when any header omits allow-scripts');
    assert.equal(r2.blocksSubframes, true, 'EXT-02: default-src none must report blocksSubframes=true');
    const csp2 = r2.headers.get('content-security-policy') || '';
    assert.equal(csp2.includes("frame-ancestors 'none'"), false, `frame-ancestors 'none' must be stripped even under no-script sandbox: ${csp2}`);
    assert.ok(csp2.includes("sandbox allow-same-origin allow-downloads; default-src 'none'"), `no-script sandbox header must stay intact: ${csp2}`);
    assert.ok(csp2.includes('sandbox allow-scripts allow-same-origin'), `second sandbox header must preserve sandbox directive: ${csp2}`);

    // 1c. Nonce extraction works when sandbox allows scripts + same-origin.
    const r3 = fetchMod.buildSafeResponseHeaders(
      [
        { name: 'content-type', value: 'text/html; charset=utf-8' },
        { name: 'content-security-policy', value: "sandbox allow-scripts allow-same-origin; script-src 'nonce-xyz123'" },
      ],
      {
        stripContentLength: true,
        rewriteCsp: true,
        frameAncestorsOrigin: portalOrigin,
        swOrigin,
        backendOrigin: 'http://app.local',
      }
    );
    assert.equal(r3.preserveFileSandboxCSP, false);
    assert.equal(r3.scriptNonce, 'xyz123', 'EXT-02: nonce must be extracted from script-enabled sandbox CSP');

    // 1d. W3C CSP3 first-directive-wins on duplicate directives.
    const dup = fetchMod.analyzeSandboxCsp([
      "sandbox allow-same-origin; sandbox allow-scripts allow-same-origin; default-src 'none'; default-src *",
    ]);
    assert.deepEqual(dup, { hasSandbox: true, blocksSameOriginScripts: true, blocksSubframes: true });
  }

  // Helper to spin up a controlled SessionRegistry + mock Portal responder for handleFetchEvent / handleDownloadRequest.
  const makeSwEnv = (responder) => {
    const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const ch = new MessageChannel();
    const portalMsgs = [];
    const reqLog = [];
    ch.port2.onmessage = (ev) => {
      const m = ev.data;
      if (m?.type === 'TUNNEL_FETCH_REQUEST') {
        const reqPort = ev.ports[0];
        reqLog.push(m);
        const reply = responder(m);
        reqPort.postMessage({ type: 'REQ_ACK' });
        if (reply.body) {
          const bytes = typeof reply.body === 'string' ? enc.encode(reply.body) : reply.body;
          const bodyStream = new ReadableStream({
            start(c) {
              c.enqueue(bytes);
              c.close();
            },
          });
          reqPort.postMessage(
            {
              type: 'RESP_START',
              status: reply.status,
              respFlags: 0,
              headers: reply.headers,
              cookieDeltas: [],
              hasBody: true,
              bodyStream,
            },
            [bodyStream]
          );
        } else {
          reqPort.postMessage({
            type: 'RESP_START',
            status: reply.status,
            respFlags: 0,
            headers: reply.headers,
            cookieDeltas: [],
            hasBody: false,
          });
        }
        reqPort.postMessage({ type: 'RESP_DONE' });
        reqPort.close();
      } else {
        portalMsgs.push(m);
      }
    };
    ch.port2.start?.();
    reg.attachPort(
      'tab-p4',
      portalOrigin,
      { nodeId: 'p4node', backendOrigin: 'http://app.local', isStaticMode: true, sameSiteMode: false },
      ch.port1
    );
    return {
      reg,
      ch,
      portalMsgs,
      reqLog,
      close() {
        ch.port1.onmessage = null;
        ch.port2.onmessage = null;
        ch.port1.close();
        ch.port2.close();
      },
    };
  };

  // 2. EXT-02 + EXT-04 end-to-end via handleFetchEvent:
  //    - Script-enabled sandbox HTML gets boot.js + patch.js injected.
  //    - `-dir` no-script/no-frame root page synchronously inherits rootClientId in <20ms (zero 80ms stall),
  //      retains Sec-Fetch-Dest: document, emits PORTAL_DOWNLOAD_STARTED on binary file clicks, and preserves
  //      rootClientNoScriptNoFrame across uncommitted downloads.
  //    - Negative anti-hijack: `sandbox allow-same-origin; default-src 'self'` (subframes allowed) keeps
  //      rootClientNoScriptNoFrame=false so child iframes cannot hijack rootClientId.
  {
    const staticDirCSP =
      "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; sandbox allow-same-origin allow-downloads";
    const env = makeSwEnv((m) => {
      if (m.target === '/sandbox-scripted') {
        return {
          status: 200,
          headers: [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            { name: 'content-security-policy', value: "sandbox allow-scripts allow-same-origin; frame-ancestors 'none'" },
          ],
          body: '<!doctype html><html><head><title>S</title></head><body>ok</body></html>',
        };
      }
      if (m.target === '/' || m.target === '/subdir/') {
        return {
          status: 200,
          headers: [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            { name: 'content-security-policy', value: staticDirCSP },
          ],
          body: '<!doctype html><html><body><a href="/subdir/">subdir</a></body></html>',
        };
      }
      if (m.target === '/subdir/app.bin' || m.target === '/subdir/second.bin') {
        return {
          status: 200,
          headers: [
            { name: 'content-type', value: 'application/octet-stream' },
            { name: 'content-disposition', value: `attachment; filename="${m.target.split('/').pop()}"` },
          ],
          body: new Uint8Array([1, 2, 3, 4]),
        };
      }
      if (m.target === '/allows-subframes') {
        return {
          status: 200,
          headers: [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            { name: 'content-security-policy', value: "sandbox allow-same-origin; default-src 'self'" },
          ],
          body: '<!doctype html><html><body><iframe src="/child"></iframe></body></html>',
        };
      }
      return {
        status: 200,
        headers: [{ name: 'content-type', value: 'text/html; charset=utf-8' }],
        body: '<!doctype html><html><body>child</body></html>',
      };
    });

    const swScope = {
      location: { origin: swOrigin },
      clients: { get: async () => undefined, matchAll: async () => [] },
    };
    const makeNavEvent = (urlPath, clientId, resultingClientId) => ({
      request: {
        url: `${swOrigin}${urlPath}`,
        method: 'GET',
        mode: 'navigate',
        destination: 'iframe',
        referrer: `${swOrigin}/`,
        headers: new Headers(),
        body: null,
      },
      clientId,
      resultingClientId,
      replacesClientId: '',
      waitUntil() {},
    });

    try {
      // 2a. EXT-02 end-to-end: script-enabled sandbox HTML gets boot.js injected.
      env.reg.bindClient('c0', 'tab-p4', true);
      const resScripted = await fetchMod.handleFetchEvent(
        swScope,
        env.reg,
        makeNavEvent('/sandbox-scripted', '', 'c0')
      );
      const htmlScripted = await resScripted.text();
      assert.ok(htmlScripted.includes('/__p2p_gw__/boot.js'), 'EXT-02: script-enabled sandbox HTML must inject boot.js');
      assert.equal(env.reg.getSessionByTabId('tab-p4').rootClientNoScriptNoFrame, false);

      // 2b. EXT-04: Enter `/` with staticDirSandboxCSP -> sets rootClientNoScriptNoFrame = true.
      env.reg.bindClient('c1', 'tab-p4', true);
      const resRoot = await fetchMod.handleFetchEvent(swScope, env.reg, makeNavEvent('/', '', 'c1'));
      const htmlRoot = await resRoot.text();
      assert.equal(htmlRoot.includes('/__p2p_gw__/boot.js'), false, 'static dir sandbox must not inject boot.js');
      assert.equal(env.reg.getSessionByTabId('tab-p4').rootClientNoScriptNoFrame, true);

      // 2c. EXT-04: Click `/subdir/` without replacesClientId or beforeunload -> zero 80ms stall & root advances to c2.
      const t0 = Date.now();
      const resSub = await fetchMod.handleFetchEvent(swScope, env.reg, makeNavEvent('/subdir/', 'c1', 'c2'));
      const elapsedMs = Date.now() - t0;
      await resSub.text();
      assert.ok(elapsedMs < 60, `EXT-04: static dir navigation must inherit root synchronously without 80ms stall (took ${elapsedMs}ms)`);
      assert.equal(env.reg.getSessionByTabId('tab-p4').rootClientId, 'c2');
      assert.equal(env.reg.getSessionByTabId('tab-p4').rootClientNoScriptNoFrame, true);
      const subReq = env.reqLog[env.reqLog.length - 1];
      const subDest = subReq.headers.find((h) => h.name === 'sec-fetch-dest');
      assert.equal(subDest?.value, 'document', 'EXT-04: inherited root navigation must send Sec-Fetch-Dest: document');

      // 2d. EXT-04: Click binary `/subdir/app.bin` -> PORTAL_DOWNLOAD_STARTED emitted & rootClientId + noScriptNoFrame restored to c2.
      const resBin1 = await fetchMod.handleFetchEvent(swScope, env.reg, makeNavEvent('/subdir/app.bin', 'c2', 'c3'));
      await resBin1.arrayBuffer();
      assert.equal(env.reg.getSessionByTabId('tab-p4').rootClientId, 'c2', 'uncommitted download must restore rootClientId to c2');
      assert.equal(env.reg.getSessionByTabId('tab-p4').rootClientNoScriptNoFrame, true, 'uncommitted download must restore rootClientNoScriptNoFrame');
      assert.ok(
        env.portalMsgs.some((m) => m?.type === 'PORTAL_DOWNLOAD_STARTED' && m.filename === 'app.bin'),
        'EXT-04: binary download from static dir must emit PORTAL_DOWNLOAD_STARTED'
      );

      // 2e. Second binary click from c2 still emits PORTAL_DOWNLOAD_STARTED.
      const resBin2 = await fetchMod.handleFetchEvent(swScope, env.reg, makeNavEvent('/subdir/second.bin', 'c2', 'c4'));
      await resBin2.arrayBuffer();
      assert.ok(
        env.portalMsgs.some((m) => m?.type === 'PORTAL_DOWNLOAD_STARTED' && m.filename === 'second.bin'),
        'EXT-04: repeated binary downloads from static dir must continue emitting PORTAL_DOWNLOAD_STARTED'
      );

      // 2e-bis. Adversarial Finding #3: Interrupted slow link click or BFCache Back on still-mounted
      //         no-script/no-frame prevRootClientId (c2 -> slow c-slow, then click c-fast from c2)
      //         MUST still synchronously inherit rootClientId without stranding it on c-slow!
      const boundSlow = env.reg.getBoundSession('c2', 'c-slow', '', true);
      assert.ok(boundSlow && env.reg.getSessionByTabId('tab-p4').rootClientId === 'c-slow');
      assert.equal(env.reg.getSessionByTabId('tab-p4').prevRootClientId, 'c2');
      assert.equal(env.reg.getSessionByTabId('tab-p4').prevRootClientNoScriptNoFrame, true);
      const boundFast = env.reg.getBoundSession('c2', 'c-fast', '', true);
      assert.ok(boundFast);
      assert.equal(
        env.reg.getSessionByTabId('tab-p4').rootClientId,
        'c-fast',
        'EXT-04: second click from still-mounted no-script/no-frame prevRootClientId must inherit rootClientId'
      );

      // 2f. Negative anti-hijack: root doc allowing subframes (`sandbox allow-same-origin; default-src 'self'`)
      //     MUST set rootClientNoScriptNoFrame = false so a child iframe cannot synchronously hijack rootClientId!
      env.reg.bindClient('c-allow-frame', 'tab-p4', true);
      const resAllow = await fetchMod.handleFetchEvent(swScope, env.reg, makeNavEvent('/allows-subframes', '', 'c-allow-frame'));
      await resAllow.text();
      assert.equal(env.reg.getSessionByTabId('tab-p4').rootClientNoScriptNoFrame, false);
      const boundAfterChild = env.reg.getBoundSession('c-allow-frame', 'child-iframe-1', '', true);
      assert.ok(boundAfterChild);
      assert.equal(
        env.reg.getSessionByTabId('tab-p4').rootClientId,
        'c-allow-frame',
        'EXT-04 negative: child iframe under subframe-allowing sandbox MUST NOT hijack rootClientId'
      );

      // 2g. Final adversarial sign-off negative: pruning a dead no-script/no-frame rootClientId via
      //     maybePruneClosedClients() MUST clear rootClientNoScriptNoFrame AND prevRootClientNoScriptNoFrame,
      //     and clearExpectedRootNav(interactiveClient) MUST NOT inherit stale rootClientNoScriptNoFrame=true!
      {
        const origNow = Date.now;
        let fakeNow = origNow() + 60_000;
        Date.now = () => fakeNow;
        try {
          const pReg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
          const pCh = new MessageChannel();
          pReg.attachPort(
            'tab-prune-sbx',
            portalOrigin,
            { nodeId: 'p4prune', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
            pCh.port1
          );
          try {
            pReg.bindClient('static-root-1', 'tab-prune-sbx', true);
            pReg.setRootClientSandboxState('tab-prune-sbx', 'static-root-1', true);
            pReg.bindClient('interactive-win-2', 'tab-prune-sbx', false);
            // Advance clock past CLIENT_PRUNE_GRACE_MS & CLIENT_PRUNE_INTERVAL_MS so maybePruneClosedClients runs.
            fakeNow += 60_000;
            const pruneScope = {
              location: { origin: swOrigin },
              clients: {
                get: async (id) =>
                  id === 'interactive-win-2'
                    ? { id, type: 'window', frameType: 'nested', url: `${swOrigin}/app` }
                    : undefined,
                matchAll: async () => [
                  { id: 'interactive-win-2', type: 'window', frameType: 'nested', url: `${swOrigin}/app` },
                ],
              },
            };
            await pReg.maybePruneClosedClients(pruneScope);
            const sessAfterPrune = pReg.getSessionByTabId('tab-prune-sbx');
            assert.equal(sessAfterPrune.rootClientId, '', 'dead static root must be pruned');
            assert.equal(
              sessAfterPrune.rootClientNoScriptNoFrame,
              false,
              'pruning dead static root MUST clear rootClientNoScriptNoFrame'
            );

            // Interactive client fires pageshow -> clearExpectedRootNav; subsequent child iframe MUST NOT hijack rootClientId!
            pReg.clearExpectedRootNav('interactive-win-2');
            assert.equal(sessAfterPrune.rootClientId, 'interactive-win-2');
            assert.equal(sessAfterPrune.rootClientNoScriptNoFrame, false);
            pReg.getBoundSession('interactive-win-2', 'child-hijack-attempt', '', true);
            assert.equal(
              sessAfterPrune.rootClientId,
              'interactive-win-2',
              'child iframe from interactive client restored via clearExpectedRootNav MUST NOT hijack rootClientId'
            );
          } finally {
            pCh.port1.onmessage = null;
            pCh.port1.close();
            pCh.port2.close();
          }
        } finally {
          Date.now = origNow;
        }
      }
    } finally {
      env.close();
    }
  }

  // 3. EXT-07: handleDownloadRequest 3xx same-origin absolute URL & relative path redirects (positive + Fail-Closed negative).
  {
    assert.equal(
      fetchMod.resolveSameOriginDownloadRedirect(`${swOrigin}/files/final.zip?v=1`, '/dl/start.zip', swOrigin),
      '/files/final.zip?v=1'
    );
    assert.equal(
      fetchMod.resolveSameOriginDownloadRedirect('../final.zip?a=2', '/a/b/start.zip', swOrigin),
      '/a/final.zip?a=2'
    );
    for (const badLoc of [
      'https://evil.example/a.zip',
      '//evil.example/a.zip',
      `${swOrigin}/__p2p_gw__/bridge.html`,
      'javascript:alert(1)',
      `https://user:pass@sandbox.example/a.zip`,
      '/\\evil.example/a.zip',
    ]) {
      assert.equal(
        fetchMod.resolveSameOriginDownloadRedirect(badLoc, '/a/b/start.zip', swOrigin),
        null,
        `EXT-07 negative: unsafe redirect ${badLoc} must be rejected`
      );
    }

    // End-to-end handleDownloadRequest redirect test for absolute same-origin & relative paths.
    const env = makeSwEnv((m) => {
      if (m.target === '/dl/abs') {
        return { status: 302, headers: [{ name: 'location', value: `${swOrigin}/files/final.zip?v=1` }] };
      }
      if (m.target === '/a/b/rel') {
        return { status: 302, headers: [{ name: 'location', value: '../final.zip' }] };
      }
      if (m.target === '/dl/evil') {
        return { status: 302, headers: [{ name: 'location', value: 'https://evil.example/pwn.zip' }] };
      }
      return { status: 200, headers: [{ name: 'content-type', value: 'application/octet-stream' }], body: 'ZIPDATA' };
    });
    const dlSwScope = {
      location: { origin: swOrigin },
      clients: { get: async () => undefined, matchAll: async () => [] },
    };
    const makeDlEvt = (token) => ({
      request: {
        url: `${swOrigin}/__p2p_gw__/download?token=${encodeURIComponent(token)}`,
        method: 'GET',
        mode: 'navigate',
        destination: 'iframe',
        credentials: 'include',
        referrer: `${swOrigin}/`,
        headers: new Headers(),
      },
      clientId: '',
      resultingClientId: '',
      waitUntil() {},
    });
    try {
      const tokAbs = env.reg.registerDownloadToken('tab-p4', '/dl/abs', 'final.zip');
      const rAbs = await fetchMod.handleDownloadRequest(dlSwScope, env.reg, makeDlEvt(tokAbs));
      assert.equal(rAbs.status, 302, 'EXT-07: same-origin absolute URL download redirect must return 302');
      const nextTokAbs = new URL(rAbs.headers.get('location'), swOrigin).searchParams.get('token');
      const consumedAbs = env.reg.consumeDownloadToken(nextTokAbs);
      assert.equal(consumedAbs?.target, '/files/final.zip?v=1');

      const tokRel = env.reg.registerDownloadToken('tab-p4', '/a/b/rel', 'final.zip');
      const rRel = await fetchMod.handleDownloadRequest(dlSwScope, env.reg, makeDlEvt(tokRel));
      assert.equal(rRel.status, 302, 'EXT-07: relative download redirect must return 302');
      const nextTokRel = new URL(rRel.headers.get('location'), swOrigin).searchParams.get('token');
      const consumedRel = env.reg.consumeDownloadToken(nextTokRel);
      assert.equal(consumedRel?.target, '/a/final.zip');

      const tokEvil = env.reg.registerDownloadToken('tab-p4', '/dl/evil', 'pwn.zip');
      const rEvil = await fetchMod.handleDownloadRequest(dlSwScope, env.reg, makeDlEvt(tokEvil));
      assert.equal(rEvil.status, 403, 'EXT-07 negative: cross-origin download redirect must return 403');
    } finally {
      env.close();
    }
  }

  // 4. CA-03: handleFetchEvent DeadBridgePortError recovery for empty-clientId navigations AND Worker subresources
  //    (strictly isolated to dead tab, never touching healthy sibling Tier 2 tabs).
  {
    const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const chDead = new MessageChannel();
    const chHealthy = new MessageChannel();
    reg.attachPort(
      'tab-dead',
      portalOrigin,
      { nodeId: 'n1', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
      chDead.port1
    );
    reg.attachPort(
      'tab-healthy',
      portalOrigin,
      { nodeId: 'n2', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
      chHealthy.port1
    );
    reg.bindClient('win-dead', 'tab-dead', true);
    reg.bindClient('worker-dead', 'tab-dead', false);
    reg.bindClient('win-healthy', 'tab-healthy', true);

    const deadWinMsgs = [];
    const deadWorkerMsgs = [];
    const healthyWinMsgs = [];
    const swScope = {
      location: { origin: swOrigin },
      clients: {
        get: async (id) => {
          if (id === 'win-dead') {
            return { id, type: 'window', frameType: 'nested', url: `${swOrigin}/app`, postMessage: (m) => deadWinMsgs.push(m) };
          }
          if (id === 'worker-dead') {
            return { id, type: 'worker', frameType: 'none', url: `${swOrigin}/sw-worker.js`, postMessage: (m) => deadWorkerMsgs.push(m) };
          }
          if (id === 'win-healthy') {
            return { id, type: 'window', frameType: 'nested', url: `${swOrigin}/other`, postMessage: (m) => healthyWinMsgs.push(m) };
          }
          return undefined;
        },
        matchAll: async () => [
          { id: 'win-healthy', type: 'window', frameType: 'nested', url: `${swOrigin}/other`, postMessage: (m) => healthyWinMsgs.push(m) },
        ],
      },
    };

    try {
      // 4a. Worker subresource hits DeadBridgePortError -> notifies owning tab's window client (win-dead),
      //     NEVER notifies healthy sibling tab (win-healthy), returns 503 + x-p2p-sw-evicted: 1.
      reg.getSessionByTabId('tab-dead').port = null;
      const workerResp = await fetchMod.handleFetchEvent(swScope, reg, {
        request: new Request(`${swOrigin}/api/data`, { method: 'GET' }),
        clientId: 'worker-dead',
        resultingClientId: '',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(workerResp.status, 503);
      assert.equal(workerResp.headers.get('x-p2p-sw-evicted'), '1');
      assert.equal(deadWinMsgs.length, 1, 'CA-03: Worker DeadBridgePortError must notify owning tab window client');
      assert.equal(deadWinMsgs[0]?.type, 'P2P_SW_EVICTED');
      assert.equal(healthyWinMsgs.length, 0, 'CA-03: Worker DeadBridgePortError must NOT notify healthy sibling tab');

      // 4b. Empty-clientId navigation (reload / /enter) hits DeadBridgePortError -> returns auto-recovery eviction HTML.
      const chDead2 = new MessageChannel();
      reg.attachPort(
        'tab-dead-nav',
        portalOrigin,
        { nodeId: 'n3', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
        chDead2.port1
      );
      reg.bindClient('nav-target-1', 'tab-dead-nav', true);
      reg.getSessionByTabId('tab-dead-nav').port = null;
      const navResp = await fetchMod.handleFetchEvent(swScope, reg, {
        request: {
          url: `${swOrigin}/dashboard`,
          method: 'GET',
          mode: 'navigate',
          destination: 'iframe',
          referrer: '',
          headers: new Headers(),
          body: null,
        },
        clientId: '',
        resultingClientId: 'nav-target-1',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(navResp.status, 503);
      assert.equal(navResp.headers.get('x-p2p-sw-evicted'), '1');
      const navHtml = await navResp.text();
      assert.ok(navHtml.includes('P2P_SW_EVICTED'), 'CA-03: empty-clientId navigate DeadBridgePortError must return auto-recovery HTML');
      chDead2.port1.close();
      chDead2.port2.close();
    } finally {
      chDead.port1.close();
      chDead.port2.close();
      chHealthy.port1.close();
      chHealthy.port2.close();
    }
  }
});
