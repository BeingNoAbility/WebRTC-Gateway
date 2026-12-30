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
