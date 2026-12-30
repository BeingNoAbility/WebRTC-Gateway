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

test('B2-F02: WebKit-only concurrent identical-URL HTTP Worker dedupe & raw query segment strip', () => {
  assert.equal(
    navPatchMod.isWebKitEngine('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15'),
    true
  );
  assert.equal(
    navPatchMod.isWebKitEngine('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36'),
    false
  );
  assert.equal(
    navPatchMod.isWebKitEngine('Mozilla/5.0 (X11; Linux x86_64; rv:138.0) Gecko/20100101 Firefox/138.0'),
    false
  );

  const origin = 'https://sbx-wk.sandbox.example';
  const baseHref = `${origin}/app/`;
  const state = navPatchMod.createWebKitWorkerDedupeState();

  // First concurrent spawn of a given URL MUST NOT be mutated!
  const w1 = navPatchMod.dedupeWebKitWorkerUrl(`${origin}/w.js?x=1#frag`, baseHref, origin, state, 1000);
  assert.equal(w1, `${origin}/w.js?x=1#frag`);

  // Concurrent colliding #2 and #3 spawns MUST get unique __p2p_gw_wk=<n> strictly BEFORE #hash!
  const w2 = navPatchMod.dedupeWebKitWorkerUrl(`${origin}/w.js?x=1#frag`, baseHref, origin, state, 1050);
  const w3 = navPatchMod.dedupeWebKitWorkerUrl(`${origin}/w.js?x=1#frag`, baseHref, origin, state, 1100);
  assert.equal(w2, `${origin}/w.js?x=1&__p2p_gw_wk=2#frag`);
  assert.equal(w3, `${origin}/w.js?x=1&__p2p_gw_wk=3#frag`);

  // Non-colliding URL and sequential spawn after coalescing window MUST stay untouched!
  const other = navPatchMod.dedupeWebKitWorkerUrl(`${origin}/other.js`, baseHref, origin, state, 1110);
  assert.equal(other, `${origin}/other.js`);
  const seq = navPatchMod.dedupeWebKitWorkerUrl(`${origin}/w.js?x=1#frag`, baseHref, origin, state, 4000);
  assert.equal(seq, `${origin}/w.js?x=1#frag`);

  // blob: and cross-origin URLs MUST NEVER be mutated!
  assert.equal(
    navPatchMod.dedupeWebKitWorkerUrl(`blob:${origin}/uuid-1`, baseHref, origin, state, 1000),
    `blob:${origin}/uuid-1`
  );
  assert.equal(
    navPatchMod.dedupeWebKitWorkerUrl('https://cdn.example/w.js', baseHref, origin, state, 1000),
    'https://cdn.example/w.js'
  );

  // Raw query segment strip in fetch_router.ts preserves unrelated percent-encoding & leaves non-numeric untouched:
  assert.equal(fetchMod.stripGatewayWorkerDedupeParam('?__p2p_gw_wk=1'), '');
  assert.equal(fetchMod.stripGatewayWorkerDedupeParam('?a=1%2B2&__p2p_gw_wk=2&b=c%20d'), '?a=1%2B2&b=c%20d');
  assert.equal(fetchMod.stripGatewayWorkerDedupeParam('?__p2p_gw_wk=3&a=1'), '?a=1');
  assert.equal(fetchMod.stripGatewayWorkerDedupeParam('?a=1&__p2p_gw_wk=abc'), '?a=1&__p2p_gw_wk=abc');
});

test('A3-03: Subresource fetch preserves XFO/frame-ancestors & object_embed_patch enforces Fail-Closed allowlist', () => {
  const swOrigin = 'https://sbx-a303.sandbox.example';
  const backendOrigin = 'http://192.0.2.10:8080';
  const portalOrigin = 'https://portal.example';

  // Subresource fetch (rewriteCsp: false, stripXFrameOptions: false) preserves upstream XFO & frame-ancestors!
  const subBuilt = fetchMod.buildSafeResponseHeaders(
    [
      { name: 'content-type', value: 'text/html; charset=utf-8' },
      { name: 'x-frame-options', value: 'DENY' },
      { name: 'content-security-policy', value: "frame-ancestors 'none'; default-src 'self'" },
    ],
    { stripContentLength: false, rewriteCsp: false, stripXFrameOptions: false, swOrigin, backendOrigin }
  );
  assert.equal(subBuilt.headers.get('x-frame-options'), 'DENY');
  assert.ok(subBuilt.headers.get('content-security-policy')?.includes("frame-ancestors 'none'"));

  // Navigate (rewriteCsp: true, stripXFrameOptions: true, frameAncestorsOrigin) strips XFO & rewrites frame-ancestors!
  const navBuilt = fetchMod.buildSafeResponseHeaders(
    [
      { name: 'content-type', value: 'text/html; charset=utf-8' },
      { name: 'x-frame-options', value: 'DENY' },
      { name: 'content-security-policy', value: "frame-ancestors 'none'" },
    ],
    {
      stripContentLength: false,
      rewriteCsp: true,
      stripXFrameOptions: true,
      frameAncestorsOrigin: portalOrigin,
      swOrigin,
      backendOrigin,
    }
  );
  assert.equal(navBuilt.headers.get('x-frame-options'), null);
  assert.ok(navBuilt.headers.get('content-security-policy')?.includes(portalOrigin));

  // Strict Fail-Closed allowlist in validateObjectEmbedResponse:
  for (const blockedMime of [
    'text/html',
    'text/html; charset=utf-8',
    'application/xhtml+xml',
    'text/xml',
    'application/xml',
    'text/xsl',
    'application/xslt+xml',
    'text/javascript',
  ]) {
    const res = objPatchMod.validateObjectEmbedResponse(
      { ok: true, type: 'basic', url: `${swOrigin}/active`, headers: new Headers({ 'content-type': blockedMime }) },
      swOrigin,
      ''
    );
    assert.equal(res.ok, false, `active MIME ${blockedMime} must be rejected Fail-Closed`);
  }

  // Empty Content-Type (sniffing) & unbalanced Content-Type quotes MUST reject:
  assert.equal(
    objPatchMod.validateObjectEmbedResponse(
      { ok: true, type: 'basic', url: `${swOrigin}/sniff`, headers: new Headers() },
      swOrigin,
      ''
    ).ok,
    false
  );
  assert.equal(
    objPatchMod.validateObjectEmbedResponse(
      { ok: true, type: 'basic', url: `${swOrigin}/unbal`, headers: new Headers({ 'content-type': 'image/svg+xml; x="unclosed' }) },
      swOrigin,
      ''
    ).ok,
    false
  );

  // X-Frame-Options: DENY / conflicting tokens MUST reject even for image/svg+xml and application/pdf:
  assert.equal(
    objPatchMod.validateObjectEmbedResponse(
      {
        ok: true,
        type: 'basic',
        url: `${swOrigin}/deny.svg`,
        headers: new Headers({ 'content-type': 'image/svg+xml', 'x-frame-options': 'DENY' }),
      },
      swOrigin,
      ''
    ).ok,
    false
  );
  assert.equal(
    objPatchMod.validateObjectEmbedResponse(
      {
        ok: true,
        type: 'basic',
        url: `${swOrigin}/mixed.pdf`,
        headers: new Headers({ 'content-type': 'application/pdf', 'x-frame-options': 'SAMEORIGIN, DENY' }),
      },
      swOrigin,
      ''
    ).ok,
    false
  );

  // Positive: static image/svg+xml with SAMEORIGIN and application/pdf remain allowed:
  assert.deepEqual(
    objPatchMod.validateObjectEmbedResponse(
      {
        ok: true,
        type: 'basic',
        url: `${swOrigin}/ok.svg`,
        headers: new Headers({ 'content-type': 'image/svg+xml', 'x-frame-options': 'SAMEORIGIN' }),
      },
      swOrigin,
      ''
    ),
    { ok: true, effectiveMime: 'image/svg+xml' }
  );
  assert.deepEqual(
    objPatchMod.validateObjectEmbedResponse(
      { ok: true, type: 'basic', url: `${swOrigin}/ok.pdf`, headers: new Headers({ 'content-type': 'application/pdf' }) },
      swOrigin,
      ''
    ),
    { ok: true, effectiveMime: 'application/pdf' }
  );
});

test('A3-02, A3-09, A3-12: Cookie CTL/Path/Expires/__Host-/Secure guards, defaultCookiePath parity, pending cap 256, stale seq & expired-first eviction', () => {
  // A3-02: Path with CTL or ';' MUST be rejected by parseDocumentCookieAssignment & isClientCookieMutation:
  assert.equal(
    cookiePatchMod.parseDocumentCookieAssignment('poison=1; Path=/foo\x01bar', { pathname: '/', isSecureContext: true }),
    null
  );
  assert.equal(
    cookiePatchMod.parseDocumentCookieAssignment('poison=1; Path=/foo\r\nbar', { pathname: '/', isSecureContext: true }),
    null
  );
  assert.equal(
    cookiePatchMod.parseDocumentCookieAssignment('poison=1; Path=/foo\x7fbar', { pathname: '/', isSecureContext: true }),
    null
  );

  // A3-02 (P3-2): defaultCookiePath falls back to '/' on matrix-URI ';', ASCII CTLs, or >1024 UTF-8 bytes
  // so ClientCookieMirror and SW isClientCookieMutation never diverge:
  for (const weirdPathname of [
    '/app;jsessionid=xyz/page',
    '/app\x01bad/page',
    '/app\r\nbad/page',
    '/app\x7fbad/page',
    `/${'a'.repeat(1025)}/page`,
    `/${'中'.repeat(342)}/page`, // 1 + 342*3 = 1027 UTF-8 bytes > 1024
  ]) {
    const mut = cookiePatchMod.parseDocumentCookieAssignment('k=v', {
      pathname: weirdPathname,
      isSecureContext: true,
    });
    assert.ok(mut, `cookie on pathname ${JSON.stringify(weirdPathname.slice(0, 32))} must succeed with fallback path`);
    assert.equal(mut.path, '/', `defaultCookiePath must fall back to '/' for ${JSON.stringify(weirdPathname.slice(0, 32))}`);
    assert.equal(ipcMod.isClientCookieMutation(mut), true, 'derived mutation must pass SW isClientCookieMutation');
  }
  // Boundary: exact 1024-byte derived path & semicolon ONLY after last slash preserve derived path:
  const exact1024 = `/${'a'.repeat(1023)}`;
  const mut1024 = cookiePatchMod.parseDocumentCookieAssignment('k=v', {
    pathname: `${exact1024}/page`,
    isSecureContext: true,
  });
  assert.equal(mut1024?.path, exact1024);
  assert.equal(ipcMod.isClientCookieMutation(mut1024), true);
  const mutTailSemi = cookiePatchMod.parseDocumentCookieAssignment('k=v', {
    pathname: '/app/page;v=2',
    isSecureContext: true,
  });
  assert.equal(mutTailSemi?.path, '/app');
  // __Host- on a matrix-URI pathname falling back to '/' MUST still fail closed without explicit Path=/:
  assert.equal(
    cookiePatchMod.parseDocumentCookieAssignment('__Host-sid=abc; Secure', {
      pathname: '/app;jsessionid=xyz/page',
      isSecureContext: true,
    }),
    null
  );

  assert.equal(
    ipcMod.isClientCookieMutation({ op: 'set', name: 'ok', value: '1', path: '/foo\x01bar' }),
    false
  );
  assert.equal(
    ipcMod.isClientCookieMutation({ op: 'set', name: 'bad name', value: '1', path: '/' }),
    false
  );
  assert.equal(
    ipcMod.isClientCookieMutation({ op: 'set', name: 'ok', value: 'a\x00b', path: '/' }),
    false
  );
  assert.equal(
    ipcMod.isClientCookieMutation({ op: 'set', name: 'ok', value: '1', path: 'relative' }),
    false
  );
  assert.equal(
    ipcMod.isClientCookieMutation({ op: 'set', name: 'ok', value: '1', path: '/', expires: -5 }),
    false
  );
  assert.equal(
    ipcMod.isClientCookieMutation({ op: 'set', name: 'ok', value: '1', path: '/', expires: Number.POSITIVE_INFINITY }),
    false
  );
  assert.equal(
    ipcMod.isClientCookieMutation({ op: 'set', name: 'ok', value: '1', path: '/app', expires: 0 }),
    true
  );

  // A3-09: __Host- MUST require explicit Path=/ attribute (even when current doc pathname is '/'):
  assert.equal(
    cookiePatchMod.parseDocumentCookieAssignment('__Host-sid=abc; Secure', { pathname: '/', isSecureContext: true }),
    null,
    '__Host- without explicit Path=/ must fail closed'
  );
  assert.ok(
    cookiePatchMod.parseDocumentCookieAssignment('__Host-sid=abc; Secure; Path=/', {
      pathname: '/sub/page',
      isSecureContext: true,
    }),
    '__Host- with explicit Secure + Path=/ must succeed'
  );
  // Non-secure target context MUST reject Secure / __Secure- / __Host- cookies:
  assert.equal(
    cookiePatchMod.parseDocumentCookieAssignment('s=1; Secure; Path=/', { pathname: '/', isSecureContext: false }),
    null
  );
  assert.equal(
    cookiePatchMod.parseDocumentCookieAssignment('__Secure-s=1; Secure; Path=/', { pathname: '/', isSecureContext: false }),
    null
  );
  assert.equal(
    cookiePatchMod.parseDocumentCookieAssignment('__Host-s=1; Secure; Path=/', { pathname: '/', isSecureContext: false }),
    null
  );

  // A3-09: Expires= capped at 400 days from now:
  const farFuture = cookiePatchMod.parseDocumentCookieAssignment(
    'long=1; Path=/; Expires=Fri, 31 Dec 2099 23:59:59 GMT',
    { pathname: '/', isSecureContext: true }
  );
  assert.ok(farFuture && typeof farFuture.expires === 'number');
  const maxAllowed = Date.now() + 400 * 86_400_000 + 5_000;
  assert.ok(farFuture.expires <= maxAllowed, 'Expires= must be capped at 400 days');

  // A3-02 & A3-09: CookieMirror pendingMutations cap (256) & stale seq detection:
  const cm = new cookieSyncMod.CookieMirror();
  for (let i = 0; i < 300; i++) {
    cm.applyClientMutations([{ op: 'set', name: `c${i}`, value: `v${i}`, path: '/' }]);
  }
  const peeked = cm.peekPendingMutations(500);
  assert.equal(peeked.mutations.length, 256, 'pendingMutations must be capped at 256');
  assert.equal(peeked.mutations[0].name, 'c44', 'FIFO eviction must drop oldest 44 entries');
  assert.equal(peeked.mutations[255].name, 'c299');

  cm.applyClientMutations([{ op: 'set', name: 'seqk', value: '1', path: '/' }], { clientId: 'client-1', seq: 5 });
  assert.equal(cm.isStaleClientSeq('client-1', 3), true, 'older seq must be flagged stale');
  assert.equal(cm.isStaleClientSeq('client-1', 5), true, 'duplicate seq must be flagged stale');
  assert.equal(cm.isStaleClientSeq('client-1', 6), false);

  // A3-12: CookieMirrorStore.setOrDelete prunes expired entries BEFORE evicting oldest live entry!
  const store = new cookieMirrorMod.CookieMirrorStore();
  const t0 = 1_700_000_000_000;
  const now = t0 + 2_000;
  // Insert 10 entries that are live at t0 but expired by `now`, plus 246 live entries (total 256 = cap):
  for (let i = 0; i < 10; i++) {
    store.setOrDelete('set', `exp_${i}`, 'old', '/', t0 + 1_000, t0);
  }
  for (let i = 0; i < 246; i++) {
    store.setOrDelete('set', `live_${i}`, 'ok', '/', now + 60_000, t0);
  }
  // Next insert at `now` hits cap (256): pruning the 10 expired cookies MUST spare live_0!
  store.setOrDelete('set', 'live_new', 'ok', '/', now + 60_000, now);
  const snapNames = new Set(store.snapshot(now).map((d) => d.name));
  assert.equal(snapNames.has('live_0'), true, 'A3-12: expired entries must be pruned before evicting live oldest');
  assert.equal(snapNames.has('live_new'), true);
  assert.equal(snapNames.has('exp_0'), false);
});

test('A3-01, A3-04, A3-06: Origin proof on expected root nav, empty referrer allowed, child nav isolation & evicted CSP/postMessage', () => {
  const swOrigin = 'https://sbx-a301.sandbox.example';
  const portalOrigin = 'https://portal.example';
  const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
  const ch = new MessageChannel();
  try {
    assert.equal(
      reg.attachPort('tab-1', portalOrigin, { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080' }, ch.port1),
      true
    );
    reg.bindClient('root-1', 'tab-1', true);

    // A3-01: Empty referrer (Portal sends Referrer-Policy: no-referrer) MUST succeed on expected root nav!
    reg.markExpectedRootNav('root-1');
    const emptyRefAuth = fetchMod.authorizeFetchRequest(reg, {
      clientId: '',
      resultingClientId: 'root-reload',
      replacesClientId: '',
      mode: 'navigate',
      destination: 'iframe',
      method: 'GET',
      secFetchSite: '',
      referrer: '',
      origin: '',
      swOrigin,
      target: '/dashboard',
    });
    assert.equal(emptyRefAuth.allowed, true, 'A3-01: empty referrer reload must NOT be rejected');
    assert.ok(emptyRefAuth.session, 'A3-01: empty referrer reload must resolve session');

    // A3-01 Negative: cross-site referrer / Origin / gateway referrer MUST fail closed!
    reg.markExpectedRootNav('root-reload');
    const evilRefAuth = fetchMod.authorizeFetchRequest(reg, {
      clientId: '',
      resultingClientId: 'attacker-1',
      replacesClientId: '',
      mode: 'navigate',
      destination: 'iframe',
      method: 'GET',
      secFetchSite: '',
      referrer: 'https://evil.example/csrf',
      origin: '',
      swOrigin,
      target: '/dashboard',
    });
    assert.equal(evilRefAuth.allowed, false, 'A3-01: cross-site referrer must be rejected');

    reg.markExpectedRootNav('root-reload');
    const evilOriginAuth = fetchMod.authorizeFetchRequest(reg, {
      clientId: '',
      resultingClientId: 'attacker-2',
      replacesClientId: '',
      mode: 'navigate',
      destination: 'iframe',
      method: 'GET',
      secFetchSite: '',
      referrer: '',
      origin: 'https://evil.example',
      swOrigin,
      target: '/dashboard',
    });
    assert.equal(evilOriginAuth.allowed, false, 'A3-01: cross-site Origin must be rejected');

    // A3-06: Child iframe nav expectation (`isRoot: false`) MUST NEVER hijack rootClientId even while expectRootNavUntil is armed!
    reg.registerChildNavExpectation('root-reload', '/child-frame', 'GET', false);
    reg.markExpectedRootNav('root-reload');
    const childSess = reg.getBoundSession('root-reload', 'child-cid', '', true, Date.now(), '/child-frame', 'GET');
    assert.ok(childSess);
    assert.equal(childSess.rootClientId, 'root-reload', 'A3-06: explicit child nav must NOT promote child-cid to rootClientId');
    assert.ok(childSess.clientIds.has('child-cid'));

    // A3-04: buildSwEvictedResponse(true, origins) MUST emit frame-ancestors and non-wildcard postMessage!
    const evictedHtmlResp = fetchMod.buildSwEvictedResponse(true, [portalOrigin]);
    const csp = evictedHtmlResp.headers.get('content-security-policy') || '';
    assert.ok(csp.includes(`frame-ancestors 'self' ${portalOrigin}`), `unexpected CSP: ${csp}`);
    assert.equal(reg.getAllowedPortalOrigins().includes(portalOrigin), true);

    const evictedEmptyResp = fetchMod.buildSwEvictedResponse(true, []);
    assert.ok(
      (evictedEmptyResp.headers.get('content-security-policy') || '').includes("frame-ancestors 'none'"),
      'empty portal origin allowlist must fail closed to frame-ancestors none'
    );
  } finally {
    ch.port1.close();
    ch.port2.close();
  }
});

test('A3-04 (P3-4): empty-registry eviction fallback passes req.method to block cross-site no-referrer POST forms', async () => {
  const swOrigin = 'https://sbx-a304-post.sandbox.example';
  const portalOrigin = 'https://portal.example';
  const emptyReg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
  const postedToLiveClient = [];
  const fakeSwScope = {
    location: { origin: swOrigin },
    clients: {
      get: async () => undefined,
      matchAll: async () => [
        {
          id: 'live-app-1',
          type: 'window',
          frameType: 'nested',
          url: `${swOrigin}/app`,
          postMessage(msg) {
            postedToLiveClient.push(msg);
          },
        },
      ],
    },
  };

  const makeNavEvent = (method, referrer = '', extraHeaders = {}) => ({
    clientId: '',
    resultingClientId: 'new-cid',
    replacesClientId: '',
    waitUntil() {},
    request: {
      url: `${swOrigin}/submit`,
      method,
      mode: 'navigate',
      destination: 'iframe',
      referrer,
      headers: new Headers(extraHeaders),
    },
  });

  // Negative: cross-site no-referrer POST form (no Origin, no Sec-Fetch-Site, empty referrer)
  // AND sandboxed/no-referrer POST with Origin: null MUST be rejected with 403 and NEVER emit
  // P2P_SW_EVICTED when getActiveSessionCount() === 0!
  const evilPostResp = await fetchMod.handleFetchEvent(fakeSwScope, emptyReg, makeNavEvent('POST', ''));
  assert.equal(evilPostResp.status, 403, 'A3-04: proof-less POST on empty registry must fail closed with 403');
  assert.equal(evilPostResp.headers.get('x-p2p-sw-evicted'), null);
  assert.equal(postedToLiveClient.length, 0, 'A3-04: proof-less POST must NOT trigger P2P_SW_EVICTED on live app client');

  const nullOriginPostResp = await fetchMod.handleFetchEvent(
    fakeSwScope,
    emptyReg,
    makeNavEvent('POST', '', { origin: 'null' })
  );
  assert.equal(nullOriginPostResp.status, 403, 'A3-04: Origin: null POST on empty registry must fail closed with 403');
  assert.equal(nullOriginPostResp.headers.get('x-p2p-sw-evicted'), null);
  assert.equal(postedToLiveClient.length, 0);

  // Positive: legitimate empty-referrer GET reload on empty registry still triggers eviction recovery:
  const reloadGetResp = await fetchMod.handleFetchEvent(fakeSwScope, emptyReg, makeNavEvent('GET', ''));
  assert.equal(reloadGetResp.status, 503);
  assert.equal(reloadGetResp.headers.get('x-p2p-sw-evicted'), '1');
  assert.equal(postedToLiveClient.length, 1);
  assert.deepEqual(postedToLiveClient[0], { type: 'P2P_SW_EVICTED' });

  // Positive: same-origin POST with same-origin referrer proof still triggers eviction recovery:
  postedToLiveClient.length = 0;
  const sameOriginPostResp = await fetchMod.handleFetchEvent(
    fakeSwScope,
    emptyReg,
    makeNavEvent('POST', `${swOrigin}/form`)
  );
  assert.equal(sameOriginPostResp.status, 503);
  assert.equal(sameOriginPostResp.headers.get('x-p2p-sw-evicted'), '1');
  assert.equal(postedToLiveClient.length, 1);
});

test('A3-11: COEP/COOP strict RFC 8941 lowercase token enforcement', () => {
  assert.equal(fetchMod.parseCoepPolicy(new Headers({ 'cross-origin-embedder-policy': 'require-corp' })), 'require-corp');
  assert.equal(
    fetchMod.parseCoepPolicy(new Headers({ 'cross-origin-embedder-policy': 'credentialless; report-to="x"' })),
    'credentialless'
  );
  assert.equal(
    fetchMod.parseCoepPolicy(new Headers({ 'cross-origin-embedder-policy': 'REQUIRE-CORP' })),
    null,
    'uppercase COEP token must be rejected'
  );
  assert.equal(
    fetchMod.parseCoepPolicy(new Headers({ 'cross-origin-embedder-policy': 'Credentialless' })),
    null,
    'mixed-case COEP token must be rejected'
  );

  assert.equal(fetchMod.isCoopSameOrigin(new Headers({ 'cross-origin-opener-policy': 'same-origin' })), true);
  assert.equal(
    fetchMod.isCoopSameOrigin(new Headers({ 'cross-origin-opener-policy': 'same-origin; report-to="x"' })),
    true
  );
  assert.equal(
    fetchMod.isCoopSameOrigin(new Headers({ 'cross-origin-opener-policy': 'SAME-ORIGIN' })),
    false,
    'uppercase COOP token must be rejected'
  );
});

test('A3-08 & B2-F04: blob: bypass, HTTP worker subcontext inheritance, and stream_bridge mutating DeadBridgePortError', async () => {
  const swOrigin = 'https://sbx-f04.sandbox.example';
  assert.equal(fetchMod.shouldBypassGatewayRequest(new URL(`blob:${swOrigin}/uuid-1`), swOrigin), true);
  assert.equal(fetchMod.shouldBypassGatewayRequest(new URL(`${swOrigin}/api`), swOrigin), false);

  const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
  const ch = new MessageChannel();
  try {
    assert.equal(
      reg.attachPort('tab-w', 'https://portal.example', { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080' }, ch.port1),
      true
    );
    reg.bindClient('win-1', 'tab-w', true);

    const fakeScope = {
      location: { origin: swOrigin },
      clients: {
        get: async (id) => {
          if (id === 'http-worker-1') return { id: 'http-worker-1', type: 'worker', url: `${swOrigin}/worker.js` };
          if (id === 'gw-worker') return { id: 'gw-worker', type: 'worker', url: `${swOrigin}/__p2p_gw__/sw.js` };
          return undefined;
        },
        matchAll: async () => [{ id: 'win-1', type: 'window', url: `${swOrigin}/app` }],
      },
    };
    const inherited = await reg.resolveInheritedSubcontextSession(fakeScope, 'http-worker-1', '');
    assert.ok(inherited && inherited.tabId === 'tab-w', 'B2-F04: same-origin HTTP worker without resultingClientId must inherit live session');
    assert.equal(
      await reg.resolveInheritedSubcontextSession(fakeScope, 'gw-worker', ''),
      null,
      'gateway /__p2p_gw__/ worker must NEVER inherit session'
    );

    // A3-08: Mutating POST whose port postMessage throws MUST reject with DeadBridgePortError (not generic Error):
    const throwingPort = {
      postMessage() {
        throw new Error('port detached');
      },
      close() {},
    };
    assert.equal(
      reg.attachPort('tab-dead', 'https://portal.example', { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080' }, throwingPort),
      true
    );
    const deadSess = reg.getSessionByTabId('tab-dead');
    const req = new Request(`${swOrigin}/mutate`, { method: 'POST', body: 'payload' });
    await assert.rejects(
      () => streamBridgeMod.executeTunnelRequest(fakeScope, reg, deadSess, req, '/mutate', []),
      (err) => err instanceof streamBridgeMod.DeadBridgePortError
    );
  } finally {
    ch.port1.close();
    ch.port2.close();
  }
});

test('A4-02: syncPortalModalInert inerts #hudHost & PortalModals traps Tab/Escape across non-dismissible & hidden subtrees', () => {
  const mkNode = (tagName, id = '', attrs = {}) => {
    const attrMap = new Map(Object.entries(attrs));
    const el = {
      tagName,
      id,
      inert: false,
      hidden: false,
      tabIndex: 0,
      style: {},
      children: [],
      parentElement: null,
      isConnected: true,
      focused: false,
      blurred: false,
      setAttribute(k, v) { attrMap.set(k, v); },
      removeAttribute(k) { attrMap.delete(k); },
      hasAttribute(k) { return attrMap.has(k); },
      getAttribute(k) { return attrMap.get(k) ?? null; },
      focus() { el.focused = true; },
      blur() { el.blurred = true; },
    };
    return el;
  };

  const banner = mkNode('DIV', 'sameSiteBanner');
  const landing = mkNode('MAIN', 'landingView');
  const stage = mkNode('DIV', 'appStage');
  const hud = mkNode('DIV', 'hudHost');
  const modalHost = mkNode('DIV', 'modalHost');
  const script = mkNode('SCRIPT', '');
  const appFrame = mkNode('IFRAME', 'appFrame');
  const fakeDoc = {
    activeElement: appFrame,
    body: { children: [banner, landing, stage, hud, modalHost, script] },
  };

  stageRecoveryMod.syncPortalModalInert(modalHost, appFrame, true, fakeDoc);
  assert.equal(appFrame.inert, true);
  assert.equal(appFrame.blurred, true);
  assert.equal(hud.inert, true, 'A4-02: #hudHost MUST become inert when modal opens (blocks TOFU -> SmartPill bypass)');
  assert.equal(stage.inert, true);
  assert.equal(landing.inert, true);
  assert.equal(banner.inert, true);
  assert.equal(modalHost.inert, false, '#modalHost itself MUST stay interactive');
  assert.equal(script.inert, false, '<script> MUST be skipped');

  stageRecoveryMod.syncPortalModalInert(modalHost, appFrame, false, fakeDoc);
  assert.equal(hud.inert, false);
  assert.equal(appFrame.inert, false);

  // getVisibleFocusableElements excludes hidden ancestor subtrees (e.g. showShareModal outWrap display:none):
  const card = mkNode('DIV');
  const visibleBtn = mkNode('BUTTON');
  visibleBtn.parentElement = card;
  const hiddenWrap = mkNode('DIV');
  hiddenWrap.style.display = 'none';
  hiddenWrap.parentElement = card;
  const hiddenInput = mkNode('INPUT');
  hiddenInput.parentElement = hiddenWrap;
  const hiddenBtn = mkNode('BUTTON');
  hiddenBtn.parentElement = hiddenWrap;
  card.querySelectorAll = () => [visibleBtn, hiddenInput, hiddenBtn];

  const focusables = modalsMod.getVisibleFocusableElements(card);
  assert.deepEqual(focusables, [visibleBtn], 'hidden display:none subtree controls must be excluded from Tab focus trap');
});

test('A4-03 & A4-11: Cross-realm isRequestLike, Gecko arrayBuffer rebuild, ESM worker patch & sync XHR throw cleanup', async () => {
  // Cross-realm Request-like detection:
  const foreignReq = {
    url: 'http://192.0.2.10:8080/api/post',
    method: 'POST',
    headers: new Headers({ 'content-type': 'text/plain' }),
    body: new ReadableStream({
      start(c) {
        c.enqueue(new TextEncoder().encode('hello-gecko'));
        c.close();
      },
    }),
    mode: 'cors',
    credentials: 'same-origin',
    cache: 'default',
    redirect: 'follow',
    referrer: 'about:client',
    referrerPolicy: '',
    integrity: '',
    keepalive: false,
    signal: undefined,
    arrayBuffer: async () => new TextEncoder().encode('hello-gecko').buffer,
  };
  assert.equal(fetchXhrPatchMod.isRequestLike(foreignReq), true);
  assert.equal(fetchXhrPatchMod.isRequestLike({ url: '/x' }), false);

  // Gecko body materialization via arrayBuffer() preserves full POST payload even when Gecko's
  // Request.prototype.body is undefined (A4-03 real Firefox 159.0 behavior!):
  const geckoUndefBodyReq = {
    ...foreignReq,
    body: undefined,
    arrayBuffer: async () => new TextEncoder().encode('gecko-undef-body-456').buffer,
  };
  const rebuiltUndef = await fetchXhrPatchMod.rebuildPatchedRequest(
    'https://sbx.sandbox.example/api/post',
    geckoUndefBodyReq,
    undefined,
    undefined,
    false,
    Request,
    true
  );
  assert.ok(rebuiltUndef instanceof Request);
  assert.equal(await rebuiltUndef.text(), 'gecko-undef-body-456');

  const rebuilt = await fetchXhrPatchMod.rebuildPatchedRequest(
    'https://sbx.sandbox.example/api/post',
    foreignReq,
    undefined,
    undefined,
    false,
    Request,
    true
  );
  assert.ok(rebuilt instanceof Request);
  assert.equal(await rebuilt.text(), 'hello-gecko');

  // html_injector.ts ESM Worker bootstrap imports bundled worker_esm_patch (which delegates to
  // rebuildPatchedRequest and materializes Gecko Request body via arrayBuffer() even when body is undefined):
  const workerOut = htmlMod.injectWorkerBootstrap(
    'export default 1;\n',
    'https://sbx.sandbox.example',
    { backendOrigin: 'http://192.0.2.10:8080' },
    { isModule: true }
  );
  assert.ok(
    workerOut.includes(
      'import "https://sbx.sandbox.example/__p2p_gw__/assets/worker_esm_patch.js#p2p_b=http%3A%2F%2F192.0.2.10%3A8080";'
    ) && !workerOut.includes('worker_boot.js'),
    'TD-FE-07: ESM Worker bootstrap must statically import bundled worker_esm_patch with #p2p_b= fragment'
  );
  {
    const origFetch = globalThis.fetch;
    const origReq = globalThis.Request;
    const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    const origNav = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
    const origCfg = globalThis.__P2P_GW_WORKER_CFG__;
    const origFlag = globalThis.__P2P_GW_ESM_PATCH__;
    const origInstalled = globalThis.__P2P_GW_PATCH_INSTALLED__;
    const captured = [];
    class BrowserLikeRequest extends origReq {
      constructor(u, init) {
        super(typeof u === 'string' ? new URL(u, 'https://sbx.sandbox.example/w.mjs').href : u, init);
      }
    }
    try {
      delete globalThis.__P2P_GW_ESM_PATCH__;
      delete globalThis.__P2P_GW_PATCH_INSTALLED__;
      Object.defineProperty(globalThis, 'location', {
        configurable: true,
        value: { origin: 'https://sbx.sandbox.example', href: 'https://sbx.sandbox.example/w.mjs' },
      });
      Object.defineProperty(globalThis, 'navigator', {
        configurable: true,
        value: { userAgent: 'Mozilla/5.0 (X11; Linux x86_64; rv:136.0) Gecko/20100101 Firefox/136.0' },
      });
      globalThis.Request = BrowserLikeRequest;
      globalThis.fetch = async (req) => {
        captured.push(req);
        return new Response('ok');
      };
      globalThis.__P2P_GW_WORKER_CFG__ = {
        currentOrigin: 'https://sbx.sandbox.example',
        backendOrigin: 'http://192.0.2.10:8080',
      };
      await loadTsModule('web/src/patch/worker_esm_patch.ts', { fresh: true });
      const fakeGeckoReq = {
        url: 'http://192.0.2.10:8080/api/gecko-esm',
        method: 'POST',
        headers: new Headers({ 'content-type': 'text/plain' }),
        mode: 'cors',
        credentials: 'same-origin',
        cache: 'default',
        redirect: 'follow',
        referrer: 'about:client',
        referrerPolicy: '',
        integrity: '',
        keepalive: false,
        signal: new AbortController().signal,
        body: undefined,
        arrayBuffer: async () => new TextEncoder().encode('hello-gecko-esm').buffer,
      };
      await globalThis.fetch(fakeGeckoReq);
      assert.equal(captured.length, 1);
      assert.ok(captured[0] instanceof origReq);
      assert.equal(captured[0].url, 'https://sbx.sandbox.example/api/gecko-esm');
      assert.equal(await captured[0].text(), 'hello-gecko-esm');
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

  // A4-11: installXhrPatch cleans up XhrUploadProgressTracker & 'load' listener when origSend throws,
  // and blocks main-thread sync XHR Fail-Closed with NetworkError before reaching origSend:
  {
    const origXHR = globalThis.XMLHttpRequest;
    const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    const origDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
    let origSendCalls = 0;
    let activeCountDuringOrigSend = -1;
    let bcClosedCount = 0;
    const uploadTracker = new xhrProgMod.XhrUploadProgressTracker(() => ({
      onmessage: null,
      close() {
        bcClosedCount++;
      },
    }));

    const makeFakeXHR = () =>
      class FakeXHR {
        constructor() {
          this.upload = new EventTarget();
          this.status = 200;
          this.readyState = 1;
          this._listeners = new Map();
          this._headers = new Map();
          this._respHeaders = new Map([['x-p2p-sw-evicted', '1']]);
        }
        addEventListener(type, fn) {
          if (!this._listeners.has(type)) this._listeners.set(type, new Set());
          this._listeners.get(type).add(fn);
        }
        removeEventListener(type, fn) {
          this._listeners.get(type)?.delete(fn);
        }
        dispatchEvent(ev) {
          for (const fn of Array.from(this._listeners.get(ev.type) || [])) {
            fn.call(this, ev);
          }
          return true;
        }
        open() {}
        setRequestHeader(k, v) {
          this._headers.set(k.toLowerCase(), v);
        }
        getResponseHeader(k) {
          return this._respHeaders.get(k.toLowerCase()) ?? null;
        }
        send() {
          origSendCalls++;
          activeCountDuringOrigSend = uploadTracker.activeCount;
          throw new DOMException('Invalid XHR state', 'InvalidStateError');
        }
      };

    const FakeXHR = makeFakeXHR();
    globalThis.XMLHttpRequest = FakeXHR;
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: { origin: 'https://sbx.sandbox.example', href: 'https://sbx.sandbox.example/' },
    });
    Object.defineProperty(globalThis, 'document', {
      configurable: true,
      value: { baseURI: 'https://sbx.sandbox.example/' },
    });

    try {
      let evictedCalls = 0;
      let prunedSeq = 0;
      fetchXhrPatchMod.installXhrPatch(
        {
          nodeId: 'n1',
          portalOrigin: 'https://portal.example',
          backendOrigin: 'http://192.0.2.10:8080',
          initCookies: [],
        },
        {
          uploadTracker,
          blockSameOriginSyncXhr: true,
          notifyPortalSwEvicted: () => {
            evictedCalls++;
          },
          cookieState: {
            getUnsyncedMutationsPayload: () => ({ b64: 'W10', maxSeq: 7, list: [] }),
            pruneUnsyncedUpTo: (seq) => {
              prunedSeq = seq;
            },
            applyDeltas: () => {},
            attachToWindow: () => {},
          },
        }
      );

      // Sync same-origin XHR must fail closed with NetworkError BEFORE invoking origSend:
      const syncXhr = new FakeXHR();
      syncXhr.open('POST', '/sync-blocked', false);
      assert.throws(
        () => syncXhr.send('data'),
        (err) => err && err.name === 'NetworkError'
      );
      assert.equal(origSendCalls, 0, 'blocked sync XHR must not invoke origSend');
      assert.equal(uploadTracker.activeCount, 0);

      // Async XHR whose origSend throws must reset uploadTracker active map AND detach load listener:
      const asyncXhr = new FakeXHR();
      asyncXhr.open('POST', '/upload-throws', true);
      assert.throws(
        () => asyncXhr.send('upload-payload'),
        (err) => err && err.name === 'InvalidStateError'
      );
      assert.equal(origSendCalls, 1);
      assert.equal(activeCountDuringOrigSend, 1, 'uploadTracker must have been active before origSend threw');
      assert.equal(uploadTracker.activeCount, 0, 'A4-11: uploadTracker active map must be cleaned up when origSend throws');
      assert.equal(bcClosedCount, 1, 'A4-11: BroadcastChannel must close when active upload count drops to 0');
      assert.equal(
        asyncXhr._listeners.get('load')?.size ?? 0,
        0,
        'A4-11: load listener must be removed when origSend throws'
      );
      // Dispatching a later load event on the reused XHR must NOT trigger leaked listeners:
      asyncXhr.dispatchEvent(new Event('load'));
      assert.equal(evictedCalls, 0);
      assert.equal(prunedSeq, 0);

      // Unblocked sync XHR (e.g. Worker mode) whose origSend throws must also clean up its load listener:
      const FakeWorkerXHR = makeFakeXHR();
      globalThis.XMLHttpRequest = FakeWorkerXHR;
      fetchXhrPatchMod.installXhrPatch(
        {
          nodeId: 'n1',
          portalOrigin: 'https://portal.example',
          backendOrigin: 'http://192.0.2.10:8080',
          initCookies: [],
        },
        {
          uploadTracker,
          blockSameOriginSyncXhr: false,
          notifyPortalSwEvicted: () => {
            evictedCalls++;
          },
        }
      );
      const workerSyncXhr = new FakeWorkerXHR();
      workerSyncXhr.open('POST', '/worker-sync-throws', false);
      assert.throws(
        () => workerSyncXhr.send('sync-payload'),
        (err) => err && err.name === 'InvalidStateError'
      );
      assert.equal(origSendCalls, 2);
      assert.equal(uploadTracker.activeCount, 0);
      assert.equal(
        workerSyncXhr._listeners.get('load')?.size ?? 0,
        0,
        'A4-11: unblocked sync XHR load listener must be removed when origSend throws'
      );
      workerSyncXhr.dispatchEvent(new Event('load'));
      assert.equal(evictedCalls, 0);
    } finally {
      if (origXHR === undefined) delete globalThis.XMLHttpRequest;
      else globalThis.XMLHttpRequest = origXHR;
      if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
      else delete globalThis.location;
      if (origDoc) Object.defineProperty(globalThis, 'document', origDoc);
      else delete globalThis.document;
    }
  }
});

test('A4-04: Reused about:blank iframe recovers after pagehide & same-origin blob: iframe is patchable', () => {
  const swOrigin = 'https://sbx-a404.sandbox.example';
  const parentWin = {
    origin: swOrigin,
    location: { origin: swOrigin, href: `${swOrigin}/app` },
  };
  const blobChild = {
    closed: false,
    origin: swOrigin,
    location: { origin: swOrigin, href: `blob:${swOrigin}/1234-5678` },
    document: {},
  };
  const crossBlobChild = {
    closed: false,
    origin: 'https://other.example',
    location: { origin: 'https://other.example', href: 'blob:https://other.example/1234' },
    document: {},
  };
  assert.equal(childIframeMod.isPatchableSameOriginChildWindow(blobChild, parentWin), true);
  assert.equal(childIframeMod.isPatchableSameOriginChildWindow(crossBlobChild, parentWin), false);

  // Reused about:blank child Window recovers after BOTH rootWin pagehide (cleanup leaving
  // CHILD_BRIDGE_KEY with isCleanedUp() === true) AND childWin pagehide (teardown):
  const makeEventHub = () => {
    const map = new Map();
    return {
      addEventListener(type, fn) {
        if (!map.has(type)) map.set(type, new Set());
        map.get(type).add(fn);
      },
      removeEventListener(type, fn) {
        map.get(type)?.delete(fn);
      },
      emit(type, ev = { type }) {
        for (const fn of Array.from(map.get(type) || [])) {
          fn(ev);
        }
      },
    };
  };

  class FakeParentXHR {
    open() {}
  }
  const origChildFetch = async () => new Response('child-native');
  const childHub = makeEventHub();
  const childDocHub = makeEventHub();
  const childWin = {
    closed: false,
    origin: swOrigin,
    location: { origin: swOrigin, href: 'about:blank' },
    document: {
      baseURI: 'about:blank',
      addEventListener: childDocHub.addEventListener,
      removeEventListener: childDocHub.removeEventListener,
    },
    fetch: origChildFetch,
    addEventListener: childHub.addEventListener,
    removeEventListener: childHub.removeEventListener,
    frameElement: { isConnected: true, hasAttribute: () => false },
  };

  class FakeIframe {
    get contentWindow() {
      return childWin;
    }
    get contentDocument() {
      return { defaultView: childWin };
    }
  }

  const rootHub = makeEventHub();
  const rootDocHub = makeEventHub();
  const rootWin = {
    origin: swOrigin,
    location: { origin: swOrigin, href: `${swOrigin}/app` },
    document: {
      baseURI: `${swOrigin}/app`,
      addEventListener: rootDocHub.addEventListener,
      removeEventListener: rootDocHub.removeEventListener,
    },
    fetch: async () => new Response('parent-ok'),
    XMLHttpRequest: FakeParentXHR,
    HTMLIFrameElement: FakeIframe,
    addEventListener: rootHub.addEventListener,
    removeEventListener: rootHub.removeEventListener,
  };

  let stubSwCalls = 0;
  let stubRestoreCalls = 0;
  let attachCookieCalls = 0;
  let detachCookieCalls = 0;
  let restoreCookieCalls = 0;
  childIframeMod.installChildIframePatch(
    {
      nodeId: 'n1',
      portalOrigin: 'https://portal.example',
      backendOrigin: 'http://192.0.2.10:8080',
      initCookies: [],
    },
    {
      parentWin: rootWin,
      swHandle: null,
      cookieState: {
        getUnsyncedMutationsPayload: () => ({ b64: '', maxSeq: 0, list: [] }),
        pruneUnsyncedUpTo: () => {},
        applyDeltas: () => {},
        attachToWindow: () => {
          attachCookieCalls++;
          return {
            detach: () => {
              detachCookieCalls++;
            },
            restore: () => {
              restoreCookieCalls++;
            },
          };
        },
      },
      notifyPortalSwEvicted: () => {},
      stubServiceWorker: () => {
        stubSwCalls++;
        return () => {
          stubRestoreCalls++;
        };
      },
    }
  );

  const iframe = new FakeIframe();
  assert.equal(iframe.contentWindow, childWin);
  const ctrl1 = childWin[childIframeMod.CHILD_BRIDGE_KEY];
  assert.ok(ctrl1, 'initial access must install child bridge');
  assert.equal(ctrl1.isCleanedUp(), false);
  assert.equal(stubSwCalls, 1);
  assert.equal(attachCookieCalls, 1);
  assert.notEqual(childWin.fetch, origChildFetch);

  // Trigger root pagehide -> cleanup() runs while CHILD_BRIDGE_KEY remains on the reused Window:
  rootHub.emit('pagehide', { persisted: false });
  assert.equal(ctrl1.isCleanedUp(), true);
  assert.equal(detachCookieCalls, 1);

  // Subsequent access to the SAME reused about:blank Window must tear down stale bridge & reinstall cleanly!
  assert.equal(iframe.contentWindow, childWin);
  const ctrl2 = childWin[childIframeMod.CHILD_BRIDGE_KEY];
  assert.ok(ctrl2 && ctrl2 !== ctrl1, 'A4-04: reused about:blank iframe must reinstall fresh bridge after root pagehide');
  assert.equal(ctrl2.isCleanedUp(), false);
  assert.equal(stubRestoreCalls, 1);
  assert.equal(restoreCookieCalls, 1);
  assert.equal(stubSwCalls, 2);
  assert.equal(attachCookieCalls, 2);
  assert.notEqual(childWin.fetch, origChildFetch);

  // Trigger child pagehide directly -> teardown() removes bridge & restores fetch -> next access reinstalls again!
  childHub.emit('pagehide', { persisted: false });
  assert.equal(childWin[childIframeMod.CHILD_BRIDGE_KEY], undefined);
  assert.equal(childWin.fetch, origChildFetch);
  assert.equal(iframe.contentWindow, childWin);
  const ctrl3 = childWin[childIframeMod.CHILD_BRIDGE_KEY];
  assert.ok(ctrl3 && ctrl3 !== ctrl2, 'A4-04: reused about:blank iframe must recover after child pagehide');
  assert.equal(ctrl3.isCleanedUp(), false);
  assert.equal(stubSwCalls, 3);
  assert.equal(attachCookieCalls, 3);
});

test('A4-05: WSStream rejects pre-header WS_CLOSE with PROTOCOL_ERROR & PoolStream enforces 16384 chunk cap and 64B overhead', async () => {
  const sentFrames = [];
  const fakeCtrlDC = {
    readyState: 'open',
    bufferedAmount: 0,
    send: () => {},
    close: () => {},
  };
  const fakeLaneDC = {
    readyState: 'open',
    bufferedAmount: 0,
    send: (buf) => {
      sentFrames.push(frameMod.decodeFrame(new Uint8Array(buf)));
    },
    close: () => {},
  };
  const mux = new muxMod.PoolMux(1, {});
  try {
    mux.attachControlDC(fakeCtrlDC);
    mux.attachLaneDC(0, fakeLaneDC);

    const ws = await mux.openWSStream(new Uint8Array([1, 2, 3]));
    // Inject WS_CLOSE BEFORE response HEADERS arrive -> must RESET with PROTOCOL_ERROR!
    const closeFrame = frameMod.encodeFrame(
      ws.streamId,
      frameMod.FrameType.WS_CLOSE,
      0,
      new Uint8Array([0x03, 0xe8])
    );
    fakeLaneDC.onmessage({ data: closeFrame.buffer });
    const resetFrame = sentFrames.find((f) => f.type === frameMod.FrameType.RESET && f.streamId === ws.streamId);
    assert.ok(resetFrame, 'A4-05: WS_CLOSE before response HEADERS must trigger RESET(PROTOCOL_ERROR)');
    assert.equal(frameMod.decodeResetPayload(resetFrame.payload), frameMod.ErrorCode.PROTOCOL_ERROR);

    // PoolStream 16,384 inbound chunk cap & exact 64B INBOUND_CHUNK_OVERHEAD accounting:
    const http1 = await mux.openHTTPStream(new Uint8Array([1]), false);
    const respHdr1 = frameMod.encodeFrame(http1.streamId, frameMod.FrameType.HEADERS, 0, new Uint8Array([1]));
    fakeLaneDC.onmessage({ data: respHdr1.buffer });

    const oneByteFrame = frameMod.encodeFrame(http1.streamId, frameMod.FrameType.DATA, 0, new Uint8Array([0x41]));
    fakeLaneDC.onmessage({ data: oneByteFrame.buffer });
    assert.equal(
      mux.sessionMemUsed,
      65,
      'A4-05: single 1B inbound DATA chunk must reserve 1 + 64B INBOUND_CHUNK_OVERHEAD'
    );

    for (let i = 1; i < muxMod.MAX_STREAM_INBOUND_CHUNKS; i++) {
      fakeLaneDC.onmessage({ data: oneByteFrame.buffer });
    }
    assert.equal(
      sentFrames.some((f) => f.type === frameMod.FrameType.RESET && f.streamId === http1.streamId),
      false,
      'exactly 16,384 inbound chunks must be accepted'
    );
    assert.equal(mux.sessionMemUsed, muxMod.MAX_STREAM_INBOUND_CHUNKS * 65);

    // 16,385th chunk MUST trigger RESET(FLOW_CONTROL_ERROR) and release reserved session memory:
    fakeLaneDC.onmessage({ data: oneByteFrame.buffer });
    const capReset = sentFrames.find((f) => f.type === frameMod.FrameType.RESET && f.streamId === http1.streamId);
    assert.ok(capReset, 'A4-05: 16,385th inbound chunk must trigger RESET(FLOW_CONTROL_ERROR)');
    assert.equal(frameMod.decodeResetPayload(capReset.payload), frameMod.ErrorCode.FLOW_CONTROL_ERROR);
    assert.equal(mux.sessionMemUsed, 0, 'A4-05: reset must release all reserved session memory');

    // Verify 64B INBOUND_CHUNK_OVERHEAD enforces MAX_STREAM_INBOUND_BYTES (2 MiB) even when raw payload is ~1 MiB:
    const http2 = await mux.openHTTPStream(new Uint8Array([2]), false);
    const respHdr2 = frameMod.encodeFrame(http2.streamId, frameMod.FrameType.HEADERS, 0, new Uint8Array([1]));
    fakeLaneDC.onmessage({ data: respHdr2.buffer });
    const chunk64 = frameMod.encodeFrame(http2.streamId, frameMod.FrameType.DATA, 0, new Uint8Array(64));
    for (let i = 0; i < 16383; i++) {
      fakeLaneDC.onmessage({ data: chunk64.buffer });
    }
    // 16383 * (64 + 64) = 2,097,024 <= 2,097,152 (while raw payload is only 1,048,512 B):
    assert.equal(mux.sessionMemUsed, 16383 * 128);
    assert.equal(
      sentFrames.some((f) => f.type === frameMod.FrameType.RESET && f.streamId === http2.streamId),
      false
    );
    // Next 65B chunk costs 65 + 64 = 129 -> 2,097,024 + 129 = 2,097,153 > 2,097,152 (2 MiB):
    const chunk65 = frameMod.encodeFrame(http2.streamId, frameMod.FrameType.DATA, 0, new Uint8Array(65));
    fakeLaneDC.onmessage({ data: chunk65.buffer });
    const memReset = sentFrames.find((f) => f.type === frameMod.FrameType.RESET && f.streamId === http2.streamId);
    assert.ok(memReset, 'A4-05: 64B per-chunk overhead must trigger 2 MiB FLOW_CONTROL_ERROR before chunk cap');
    assert.equal(frameMod.decodeResetPayload(memReset.payload), frameMod.ErrorCode.FLOW_CONTROL_ERROR);
    assert.equal(mux.sessionMemUsed, 0);
  } finally {
    mux.close();
  }
});

test('A4-07: SignalingClient initial connection failure before joined does not fire onDisconnected', async () => {
  const origWS = globalThis.WebSocket;
  const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
  let disconnectedCalls = 0;
  class FailingWS {
    static OPEN = 1;
    constructor() {
      this.readyState = 0;
      queueMicrotask(() => {
        this.onerror?.();
        this.readyState = 3;
        this.onclose?.();
      });
    }
    close() {}
  }
  globalThis.WebSocket = FailingWS;
  Object.defineProperty(globalThis, 'location', {
    configurable: true,
    value: { origin: 'https://portal.example' },
  });
  try {
    const client = new sigClientMod.SignalingClient('demo', {
      onDisconnected: () => {
        disconnectedCalls++;
      },
    });
    await assert.rejects(() => client.connect(), /Signaling WebSocket connection failed/);
    assert.equal(disconnectedCalls, 0, 'A4-07: onDisconnected must NOT fire when WS fails before joined');
  } finally {
    globalThis.WebSocket = origWS;
    if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
    else delete globalThis.location;
  }
});

test('A4-08, A4-09, A4-10: window.open external _self normalization, WS CLOSED-before-error->close ordering & security i18n copy', async () => {
  // A4-09: WS finalizeClose sets CLOSED before dispatching 'error' then 'close' on unclean 1006!
  const origWS = globalThis.WebSocket;
  const origWin = globalThis.window;
  const origDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
  const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
  const events = [];
  const fakeWin = {
    location: { origin: 'https://sbx.sandbox.example', href: 'https://sbx.sandbox.example/' },
    document: { baseURI: 'https://sbx.sandbox.example/' },
    WebSocket: class NativeWS {},
    EventTarget,
    Event,
    MessageEvent,
    CloseEvent: class FakeCloseEvent extends Event {
      constructor(type, init = {}) {
        super(type);
        this.code = init.code ?? 1000;
        this.reason = init.reason ?? '';
        this.wasClean = Boolean(init.wasClean);
      }
    },
    addEventListener: () => {},
  };
  globalThis.window = fakeWin;
  Object.defineProperty(globalThis, 'document', { configurable: true, value: fakeWin.document });
  Object.defineProperty(globalThis, 'location', { configurable: true, value: fakeWin.location });
  let transferredPort = null;
  try {
    const swHandle = {
      getController: () => ({
        postMessage: (_m, transfer) => {
          if (Array.isArray(transfer) && transfer[0]) transferredPort = transfer[0];
        },
      }),
      getReady: async () => ({
        active: {
          postMessage: (_m, transfer) => {
            if (Array.isArray(transfer) && transfer[0]) transferredPort = transfer[0];
          },
        },
      }),
      addMessageListener: () => {},
    };
    wsClientPatchMod.installVirtualWebSocket(
      { nodeId: 'n1', portalOrigin: 'https://portal.example', backendOrigin: 'http://192.0.2.1:8080', initCookies: [] },
      swHandle,
      () => ({ b64: '', maxSeq: 0, list: [] }),
      () => {},
      () => {},
      { targetWin: fakeWin, ownerWin: fakeWin, registerUnloadCleanup: () => {} }
    );
    const sock = new fakeWin.WebSocket('wss://sbx.sandbox.example/ws');
    const closedDone = new Promise((resolve) => {
      sock.addEventListener('error', () => events.push({ ev: 'error', rs: sock.readyState }));
      sock.addEventListener('close', (e) => {
        events.push({ ev: 'close', rs: sock.readyState, code: e.code, wasClean: e.wasClean });
        resolve();
      });
    });
    assert.ok(transferredPort, 'VirtualWebSocket must transfer MessagePort to SW');
    transferredPort.postMessage({ type: 'WS_CLOSE', code: 1006, reason: 'dropped', wasClean: false });
    await closedDone;
    assert.deepEqual(events, [
      { ev: 'error', rs: 3 },
      { ev: 'close', rs: 3, code: 1006, wasClean: false },
    ]);

    // A4-10: Security verification failures get dedicated localized security notice (not generic disconnect):
    i18nMod.setLang('en');
    const secNotice = i18nMod.localizeStatusNotice(
      'error',
      'demo',
      'Negotiated remote DTLS certificate does not match signed Agent fingerprint'
    );
    assert.ok(secNotice.title.includes('Security Verification Failed'), `got: ${secNotice.title}`);
    const spakeNotice = i18nMod.localizeDisconnectReason('SPAKE2+ verifier key confirmation failed');
    assert.ok(spakeNotice.title.includes('Security Verification Failed'), `got: ${spakeNotice.title}`);
    const normalNotice = i18nMod.localizeStatusNotice('error', 'demo', 'Signaling WebSocket closed');
    assert.ok(!normalNotice.title.includes('Security Verification Failed'));

    // A4-08: window.open external _self/_top/_parent normalization in direct appFrame -> _blank noopener,noreferrer:
    const origHistory = Object.getOwnPropertyDescriptor(globalThis, 'history');
    const openCalls = [];
    const fakeTop = { postMessage() {} };
    fakeWin.parent = fakeTop;
    fakeWin.top = fakeTop;
    fakeWin.open = (u, t, f) => {
      openCalls.push([u, t, f]);
      return null;
    };
    fakeWin.document.addEventListener = () => {};
    fakeWin.document.title = '';
    Object.defineProperty(globalThis, 'history', {
      configurable: true,
      value: { pushState() {}, replaceState() {} },
    });
    try {
      navPatchMod.installNavigationPatch(
        {
          nodeId: 'n1',
          portalOrigin: 'https://portal.example',
          backendOrigin: 'http://192.0.2.1:8080',
          initCookies: [],
        },
        null
      );
      fakeWin.open('https://external.example/docs', '_self');
      fakeWin.open('https://external.example/docs', '_TOP');
      fakeWin.open('https://external.example/docs', '_parent');
      fakeWin.open('http://192.0.2.1:8080/internal', '_self');
      fakeWin.open('/same-origin', '_self');
      assert.deepEqual(openCalls, [
        ['https://external.example/docs', '_blank', 'noopener,noreferrer'],
        ['https://external.example/docs', '_blank', 'noopener,noreferrer'],
        ['https://external.example/docs', '_blank', 'noopener,noreferrer'],
        ['/internal', '_self', undefined],
        ['/same-origin', '_self', undefined],
      ]);
    } finally {
      if (origHistory) Object.defineProperty(globalThis, 'history', origHistory);
      else delete globalThis.history;
    }
  } finally {
    transferredPort?.close();
    globalThis.WebSocket = origWS;
    if (origWin === undefined) delete globalThis.window;
    else globalThis.window = origWin;
    if (origDoc) Object.defineProperty(globalThis, 'document', origDoc);
    else delete globalThis.document;
    if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
    else delete globalThis.location;
  }
});
