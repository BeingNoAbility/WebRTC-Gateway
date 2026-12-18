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

test('B2-F04 (Gecko sw.js:8): handleEnterNavigation useHtmlMetaRefresh returns scriptless 200 <meta refresh>, escapes HTML & binds rootClientId', async () => {
  const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
  const ch = new MessageChannel();
  try {
    assert.equal(
      reg.attachPort(
        'tab-gecko',
        'https://portal.example',
        { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080', portalCrossOriginIsolated: true },
        ch.port2
      ),
      true
    );
    const nonce = 'b2f04geckononce0123456789abcdef';
    const nextPath = '/app/view?a=1&b="x"#sec';
    reg.registerEnterNonce(nonce, 'tab-gecko', nextPath);
    const enterUrl = new URL(
      `https://sbx-g.sandbox.example/__p2p_gw__/enter?tab=tab-gecko&nonce=${nonce}&next=${encodeURIComponent(nextPath)}`
    );
    const resp = reg.handleEnterNavigation(enterUrl, 'cid-enter-1', '', {
      method: 'GET',
      mode: 'navigate',
      destination: 'iframe',
      useHtmlMetaRefresh: true,
    });
    assert.equal(resp.status, 200);
    assert.equal(resp.headers.get('content-type'), 'text/html; charset=utf-8');
    assert.equal(resp.headers.get('cache-control'), 'no-store');
    assert.equal(resp.headers.get('referrer-policy'), 'no-referrer');
    assert.equal(resp.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(
      resp.headers.get('content-security-policy'),
      "default-src 'none'; frame-ancestors 'self' https://portal.example"
    );
    assert.equal(resp.headers.get('cross-origin-resource-policy'), 'cross-origin');
    assert.equal(resp.headers.get('cross-origin-embedder-policy'), 'require-corp');
    const body = await resp.text();
    assert.ok(!body.includes('<script'), 'meta refresh document must be strictly scriptless');
    assert.ok(
      body.includes('content="0;url=/app/view?a=1&amp;b=%22x%22#sec"') ||
        body.includes('content="0;url=/app/view?a=1&amp;b=&quot;x&quot;#sec"'),
      `meta refresh URL must be HTML-attribute escaped, got: ${body}`
    );

    // Follow-up navigation from the enter document must inherit rootClientId via path-bound expectRedirectTarget:
    const sess = reg.getBoundSession(
      'cid-enter-1',
      'cid-app-2',
      '',
      true,
      Date.now(),
      '/app/view?a=1&b=%22x%22',
      'GET'
    );
    assert.ok(sess);
    assert.equal(sess.rootClientId, 'cid-app-2', 'follow-up navigation after Gecko meta refresh must inherit rootClientId');
    assert.equal(sess.expectRedirectTarget, '', 'expectRedirectTarget must be disarmed after consumption');

    // Non-Gecko default MUST still return 302 redirect:
    const nonce2 = 'b2f04chromiumnonce0123456789abcd';
    reg.registerEnterNonce(nonce2, 'tab-gecko', '/home');
    const resp302 = reg.handleEnterNavigation(
      new URL(`https://sbx-g.sandbox.example/__p2p_gw__/enter?tab=tab-gecko&nonce=${nonce2}&next=%2Fhome`),
      'cid-enter-3',
      '',
      { method: 'GET', mode: 'navigate', destination: 'iframe', useHtmlMetaRefresh: false }
    );
    assert.equal(resp302.status, 302);
    assert.equal(resp302.headers.get('location'), '/home');
  } finally {
    ch.port1.close();
    ch.port2.close();
  }
});

test('B2-F03: checkUncontrolledRootNav detects Firefox SW-bypassing reload once and fails closed on controlled/ambiguous clients', async () => {
  const swOrigin = 'https://sbx-b2f03.sandbox.example';
  let allClients = [];
  let controlledClients = [];
  const fakeSw = {
    location: { origin: swOrigin },
    clients: {
      matchAll: async (opts) => (opts?.includeUncontrolled ? allClients : controlledClients),
    },
  };

  let reg;
  reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']), {
    onCheckUncontrolledNav: (tabId) => reg.checkUncontrolledRootNav(fakeSw, tabId),
  });
  const bridge = new bridgeMod.TunnelBridge({});
  const ch = new MessageChannel();
  try {
    assert.equal(
      reg.attachPort(
        'tab-b2f03',
        'https://portal.example',
        { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080' },
        ch.port2
      ),
      true
    );
    bridge.attachBridgePort(ch.port1);
    reg.bindClient('cid-root', 'tab-b2f03', true);

    // 1) No pending beforeunload expectation -> must return uncontrolled: false even if an uncontrolled client exists:
    allClients = [{ id: 'c-un', frameType: 'nested', url: `${swOrigin}/dash?x=1` }];
    controlledClients = [];
    assert.deepEqual(await bridge.checkUncontrolledRootNav(1000), { uncontrolled: false });

    // 2) Pending beforeunload + controlled client (normal reload intercepted by SW) -> uncontrolled: false:
    assert.equal(reg.markExpectedRootNav('cid-root'), true);
    allClients = [{ id: 'c-ctrl', frameType: 'nested', url: `${swOrigin}/dash?x=1` }];
    controlledClients = [{ id: 'c-ctrl', frameType: 'nested', url: `${swOrigin}/dash?x=1` }];
    assert.deepEqual(await bridge.checkUncontrolledRootNav(1000), { uncontrolled: false });

    // 3) Pending beforeunload + uncontrolled nested app client (Firefox location.reload(true)) -> uncontrolled: true + exact path!
    allClients = [
      { id: 'c-un', frameType: 'nested', url: `${swOrigin}/dash?tab=2` },
      { id: 'c-top', frameType: 'top-level', url: `${swOrigin}/ignored` },
      { id: 'c-gw', frameType: 'nested', url: `${swOrigin}/__p2p_gw__/bridge.html` },
    ];
    controlledClients = [];
    const detected = await bridge.checkUncontrolledRootNav(1000);
    assert.deepEqual(detected, { uncontrolled: true, recoveryPath: '/dash?tab=2' });

    // 4) Single-use disarm: immediate second check without a new beforeunload MUST return uncontrolled: false:
    assert.deepEqual(await bridge.checkUncontrolledRootNav(1000), { uncontrolled: false });

    // 5) Ambiguous multiple uncontrolled nested clients (shared sandbox origin) -> uncontrolled: true WITHOUT leaking path:
    assert.equal(reg.markExpectedRootNav('cid-root'), true);
    allClients = [
      { id: 'c-un-1', frameType: 'nested', url: `${swOrigin}/tab-a` },
      { id: 'c-un-2', frameType: 'nested', url: `${swOrigin}/tab-b` },
    ];
    controlledClients = [];
    assert.deepEqual(await bridge.checkUncontrolledRootNav(1000), { uncontrolled: true });
  } finally {
    bridge.destroy();
    ch.port1.close();
    ch.port2.close();
  }
});

test('Adversarial review regressions: redirect target survival across subresource fetches, PDF frame-ancestors, B2-F03 hash recovery, evicted origin sanitization & PortalModals capture trap', async () => {
  const swOrigin = 'https://sbx-adv.sandbox.example';
  const portalOrigin = 'https://portal.example';

  // 1. A3-01 / B2-F04: Subresource fetch from Worker/child & explicit child nav MUST NOT wipe expectRedirectTarget!
  {
    const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const ch = new MessageChannel();
    try {
      reg.attachPort('tab-adv', portalOrigin, { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080' }, ch.port1);
      reg.bindClient('root-1', 'tab-adv', true);
      reg.bindClient('worker-1', 'tab-adv', false);

      // 1a. Worker subresource fetch racing a root 302 redirect MUST NOT destroy expectRedirectTarget!
      reg.armPostRedirectRootNav('tab-adv', '/after-302?ok=1');
      reg.getBoundSession('worker-1', '', '', false, Date.now(), '/api-ping', 'GET');
      assert.equal(reg.getSessionByTabId('tab-adv').expectRedirectTarget, '/after-302?ok=1');
      const promoted = reg.getBoundSession('root-1', 'root-2', '', true, Date.now(), '/after-302?ok=1', 'GET');
      assert.ok(promoted);
      assert.equal(promoted.rootClientId, 'root-2', 'rootClientId must promote after concurrent Worker subresource fetch');
      assert.equal(promoted.expectRedirectTarget, '', 'expectRedirectTarget must disarm after root nav transition');

      // 1b. Empty-clientId redirect hop after concurrent subresource fetch MUST still resolve via consumeExpectedRootNav!
      reg.armPostRedirectRootNav('tab-adv', '/redir-hop-2');
      reg.getBoundSession('worker-1', '', '', false, Date.now(), '/poll', 'GET');
      const consumed = reg.consumeExpectedRootNav('/redir-hop-2');
      assert.ok(consumed && consumed.tabId === 'tab-adv');

      // 1c. Registered non-root child iframe navigation MUST NOT wipe pending root expectRedirectTarget!
      reg.armPostRedirectRootNav('tab-adv', '/root-redir');
      reg.registerChildNavExpectation('root-2', '/sub-child', 'GET', false);
      reg.getBoundSession('root-2', 'child-1', '', true, Date.now(), '/sub-child', 'GET');
      assert.equal(reg.getSessionByTabId('tab-adv').expectRedirectTarget, '/root-redir');

      // 1d. armPostRedirectRootNav strips #hash (including backslash inside fragment) before sanitizing target!
      reg.armPostRedirectRootNav('tab-adv', '/app?a=1#frag\\with\\slash');
      assert.equal(reg.getSessionByTabId('tab-adv').expectRedirectTarget, '/app?a=1');
    } finally {
      ch.port1.close();
      ch.port2.close();
    }
  }

  // 2. B2-F03: mergeUncontrolledRecoveryPath preserves #hash fragments on matching path+search!
  assert.equal(
    stageRecoveryMod.mergeUncontrolledRecoveryPath('/sub-reload?k=42', '/sub-reload?k=42#sec'),
    '/sub-reload?k=42#sec'
  );
  assert.equal(
    stageRecoveryMod.mergeUncontrolledRecoveryPath('/', '/#/torrents'),
    '/#/torrents'
  );
  assert.equal(
    stageRecoveryMod.mergeUncontrolledRecoveryPath('/new-page', '/old-page#stale'),
    '/new-page'
  );
  assert.equal(
    stageRecoveryMod.mergeUncontrolledRecoveryPath(undefined, '/#/torrents'),
    '/#/torrents'
  );

  // 3. A3-03: Non-active <object> (e.g. application/pdf) MUST fail closed on CSP frame-ancestors 'none'
  //    while still permitting CSP default-src 'none' / sandbox / frame-ancestors 'self'!
  assert.equal(
    objPatchMod.validateObjectEmbedResponse(
      {
        ok: true,
        type: 'basic',
        url: `${swOrigin}/secret.pdf`,
        headers: new Headers({
          'content-type': 'application/pdf',
          'content-security-policy': "frame-ancestors 'none'",
        }),
      },
      swOrigin,
      ''
    ).ok,
    false,
    'A3-03: application/pdf with CSP frame-ancestors none must fail closed'
  );
  assert.equal(
    objPatchMod.validateObjectEmbedResponse(
      {
        ok: true,
        type: 'basic',
        url: `${swOrigin}/multi.pdf`,
        headers: new Headers({
          'content-type': 'application/pdf',
          'content-security-policy': "frame-ancestors 'self', frame-ancestors 'none'",
        }),
      },
      swOrigin,
      ''
    ).ok,
    false,
    'A3-03: multi-policy CSP with any restrictive frame-ancestors must fail closed'
  );
  assert.deepEqual(
    objPatchMod.validateObjectEmbedResponse(
      {
        ok: true,
        type: 'basic',
        url: `${swOrigin}/ok.pdf`,
        headers: new Headers({
          'content-type': 'application/pdf',
          'content-security-policy': "default-src 'none'; frame-ancestors 'self'",
        }),
      },
      swOrigin,
      ''
    ),
    { ok: true, effectiveMime: 'application/pdf' }
  );

  // 4. A3-04: buildSwEvictedResponse rejects injected semicolon/whitespace in portal origin allowlist!
  {
    const resp = fetchMod.buildSwEvictedResponse(true, [
      portalOrigin,
      'https://evil.example; script-src *',
      'https://evil.example/path',
    ]);
    const csp = resp.headers.get('content-security-policy') || '';
    assert.ok(csp.includes(`frame-ancestors 'self' ${portalOrigin}`), `unexpected CSP: ${csp}`);
    assert.ok(!csp.includes('evil.example'), `injected origin leaked into CSP: ${csp}`);
    const body = await resp.text();
    assert.ok(!body.includes('evil.example'), 'injected origin leaked into postMessage list');
  }

  // 5. A4-02 & A4-11: PortalModals capture-phase Tab/Escape trap, Ctrl+Tab pass-through & closeAuthModal isolation!
  {
    const origWin = globalThis.window;
    const origDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
    const origHTMLEl = Object.getOwnPropertyDescriptor(globalThis, 'HTMLElement');
    const captureListeners = [];
    let activeEl = null;

    const makeEl = (tag) => {
      const attrs = new Map();
      const children = [];
      const el = {
        tagName: tag.toUpperCase(),
        className: '',
        textContent: '',
        type: '',
        value: '',
        tabIndex: 0,
        disabled: false,
        hidden: false,
        inert: false,
        style: {},
        parentElement: null,
        isConnected: true,
        children,
        setAttribute(k, v) { attrs.set(k, String(v)); },
        getAttribute(k) { return attrs.get(k) ?? null; },
        hasAttribute(k) { return attrs.has(k); },
        removeAttribute(k) { attrs.delete(k); },
        appendChild(c) { c.parentElement = el; children.push(c); return c; },
        append(...nodes) { for (const n of nodes) if (n && typeof n === 'object') el.appendChild(n); },
        remove() {
          el.isConnected = false;
          if (el.parentElement) {
            const idx = el.parentElement.children.indexOf(el);
            if (idx >= 0) el.parentElement.children.splice(idx, 1);
            el.parentElement = null;
          }
        },
        addEventListener() {},
        focus() { activeEl = el; },
        contains(target) {
          let cur = target;
          while (cur) {
            if (cur === el) return true;
            cur = cur.parentElement;
          }
          return false;
        },
        querySelector(sel) { return el.querySelectorAll(sel)[0] ?? null; },
        querySelectorAll(sel) {
          const out = [];
          const walk = (n) => {
            for (const c of n.children || []) {
              if (sel === 'input[type="password"]' && c.tagName === 'INPUT' && c.type === 'password') {
                out.push(c);
              } else if (sel.includes('button') && (c.tagName === 'BUTTON' || c.tagName === 'INPUT' || c.tagName === 'SELECT')) {
                if (!c.disabled && c.type !== 'hidden') out.push(c);
              }
              walk(c);
            }
          };
          walk(el);
          return out;
        },
      };
      return el;
    };

    const fakeDoc = {
      get activeElement() { return activeEl; },
      createElement: (tag) => makeEl(tag),
    };
    const fakeWin = {
      addEventListener(type, fn, capture) {
        if (type === 'keydown' && capture === true) captureListeners.push(fn);
      },
      removeEventListener(type, fn, capture) {
        if (type === 'keydown' && capture === true) {
          const idx = captureListeners.indexOf(fn);
          if (idx >= 0) captureListeners.splice(idx, 1);
        }
      },
    };
    globalThis.window = fakeWin;
    Object.defineProperty(globalThis, 'document', { configurable: true, value: fakeDoc });
    Object.defineProperty(globalThis, 'HTMLElement', { configurable: true, value: Object });

    try {
      const host = makeEl('div');
      const openChanges = [];
      const modals = new modalsMod.PortalModals(host, {
        onOpenChange: (isOpen) => openChanges.push(isOpen),
      });

      // Open non-dismissible Auth modal
      modals.showAuthModal('demo', null, async () => {}, () => {});
      assert.equal(modals.isOpen(), true);
      assert.equal(captureListeners.length, 1, 'capture-phase keydown listener must bind on non-dismissible modal');
      const firstFocused = activeEl;
      assert.ok(firstFocused, 'focus must move inside Auth modal');

      // Escape on non-dismissible Auth modal MUST preventDefault + stopPropagation + stopImmediatePropagation AND stay open!
      let escPrevented = false;
      let escStopped = false;
      let escImmStopped = false;
      captureListeners[0]({
        key: 'Escape',
        preventDefault() { escPrevented = true; },
        stopPropagation() { escStopped = true; },
        stopImmediatePropagation() { escImmStopped = true; },
      });
      assert.equal(escPrevented, true);
      assert.equal(escStopped, true);
      assert.equal(escImmStopped, true);
      assert.equal(modals.isOpen(), true, 'non-dismissible modal must NOT close on Escape');

      // Ctrl+Tab MUST NOT be prevented (browser tab switching preserved):
      let ctrlTabPrevented = false;
      captureListeners[0]({
        key: 'Tab',
        ctrlKey: true,
        preventDefault() { ctrlTabPrevented = true; },
      });
      assert.equal(ctrlTabPrevented, false, 'Ctrl+Tab must pass through without preventDefault');

      // Shift+Tab from first focusable wraps to last focusable inside modal:
      let shiftTabPrevented = false;
      captureListeners[0]({
        key: 'Tab',
        shiftKey: true,
        preventDefault() { shiftTabPrevented = true; },
      });
      assert.equal(shiftTabPrevented, true);
      assert.notEqual(activeEl, firstFocused, 'Shift+Tab at first control must wrap to last visible control');

      // closeAuthModal() closes Auth modal cleanly:
      modals.closeAuthModal();
      assert.equal(modals.isOpen(), false);
      assert.equal(captureListeners.length, 0);

      // A4-11: closeAuthModal() MUST NOT close Settings modal!
      modals.showSettingsModal({ customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false }, () => {});
      assert.equal(modals.isOpen(), true);
      modals.closeAuthModal();
      assert.equal(modals.isOpen(), true, 'closeAuthModal must NOT dismiss Settings modal during silent reconnect');
      modals.close();
      assert.equal(modals.isOpen(), false);
    } finally {
      if (origWin === undefined) delete globalThis.window;
      else globalThis.window = origWin;
      if (origDoc) Object.defineProperty(globalThis, 'document', origDoc);
      else delete globalThis.document;
      if (origHTMLEl) Object.defineProperty(globalThis, 'HTMLElement', origHTMLEl);
      else delete globalThis.HTMLElement;
    }
  }
});

test('A3-08 (P2-2): stream_bridge releasePrebuffer/pull/cancel races, reason propagation, failRequest & RESP_START abort unbind', async () => {
  const swOrigin = 'https://sbx-a308.sandbox.example';
  const unhandledRejections = [];
  const onUnhandledRejection = (reason) => {
    unhandledRejections.push(reason);
  };
  process.on('unhandledRejection', onUnhandledRejection);
  try {

  // 1a. cancel(reason) propagates exact reason without locked-stream error when reader is locked (prebuffer timeout):
  {
    const cancelReasons = [];
    const customReason = { kind: 'custom-cancel', id: 42 };
    const slowBody = new ReadableStream({
      pull() {
        return new Promise(() => {}); // stays pending past prebufferTimeoutMs
      },
      cancel(reason) {
        cancelReasons.push(reason);
      },
    });
    const req = new Request(`${swOrigin}/upload`, { method: 'POST', body: slowBody, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(req, undefined, {
      prebufferForContentLength: true,
      prebufferTimeoutMs: 5,
    });
    assert.equal(created.hasBody, true);
    assert.equal(slowBody.locked, true, 'prebuffer timeout leaves underlying stream locked by reader');
    await created.bodyStream.cancel(customReason);
    assert.equal(cancelReasons.length, 1);
    assert.strictEqual(cancelReasons[0], customReason, 'cancel(reason) must forward exact reason through locked reader');
    assert.equal(streamBridgeMod.getActivePrebufferBytes(), 0);
  }

  // 1b. cancel(reason) propagates exact reason on non-prebuffered streaming body without locked-stream error:
  {
    const cancelReasons = [];
    const customReason = new Error('immediate-cancel');
    const body = new ReadableStream({
      pull() {
        return new Promise(() => {});
      },
      cancel(reason) {
        cancelReasons.push(reason);
      },
    });
    const req = new Request(`${swOrigin}/upload2`, { method: 'POST', body, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(req, undefined, {
      prebufferForContentLength: false,
    });
    await created.bodyStream.cancel(customReason);
    assert.equal(cancelReasons.length, 1);
    assert.strictEqual(cancelReasons[0], customReason);
  }

  // 1c. Prebuffer catch (err) on aborted signal forwards exact AbortError to source cancel(reason) & frees budget:
  {
    const cancelReasons = [];
    const ac = new AbortController();
    let reads = 0;
    const abortBody = new ReadableStream({
      pull(controller) {
        reads++;
        if (reads === 1) {
          controller.enqueue(new Uint8Array(128));
          return;
        }
        queueMicrotask(() => ac.abort());
        return new Promise(() => {});
      },
      cancel(reason) {
        cancelReasons.push(reason);
      },
    });
    const req = new Request(`${swOrigin}/upload-abort`, {
      method: 'POST',
      body: abortBody,
      duplex: 'half',
      signal: ac.signal,
    });
    await assert.rejects(
      () =>
        streamBridgeMod.createTransferableRequestBody(req, undefined, {
          prebufferForContentLength: true,
          prebufferTimeoutMs: 500,
        }),
      (err) => err && err.name === 'AbortError'
    );
    assert.equal(streamBridgeMod.getActivePrebufferBytes(), 0);
    assert.equal(cancelReasons.length, 1);
    assert.equal(cancelReasons[0]?.name, 'AbortError');
  }

  // 2a. releasePrebuffer() during pending pull() MUST error the stream with releaseReason
  //     (NEVER resolve clean EOF { done: true }) and MUST NOT invoke hooks.onComplete():
  {
    let completeCalls = 0;
    const cancelReasons = [];
    let markPullEntered;
    const pullEntered = new Promise((r) => {
      markPullEntered = r;
    });
    const body = new ReadableStream({
      pull() {
        markPullEntered();
        return new Promise(() => {});
      },
      cancel(reason) {
        cancelReasons.push(reason);
      },
    });
    const req = new Request(`${swOrigin}/pull-abort`, { method: 'POST', body, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(
      req,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    const outReader = created.bodyStream.getReader();
    const pendingRead = outReader.read();
    await pullEntered;
    await created.releasePrebuffer('early-204');
    await assert.rejects(
      () => pendingRead,
      (err) => err === 'early-204',
      'A3-08: releasePrebuffer() during pending pull() must reject consumer read with releaseReason (never clean EOF)'
    );
    assert.equal(completeCalls, 0, 'A3-08: releasePrebuffer() during pending pull() must NEVER fire onComplete()');
    assert.deepEqual(cancelReasons, ['early-204']);
    outReader.releaseLock();
  }

  // 2b. 0-byte chunk resolving right as releasePrebuffer() runs MUST reject with releaseReason
  //     (NEVER resolve clean EOF or throw TypeError(reading 'read')):
  {
    let completeCalls = 0;
    let srcCtrl;
    let markPullEntered;
    const pullEntered = new Promise((r) => {
      markPullEntered = r;
    });
    const body = new ReadableStream({
      pull(controller) {
        srcCtrl = controller;
        markPullEntered();
      },
    });
    const req = new Request(`${swOrigin}/zero-race`, { method: 'POST', body, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(
      req,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    const outReader = created.bodyStream.getReader();
    const pendingRead = outReader.read();
    await pullEntered;
    assert.ok(srcCtrl, 'underlying source pull must be active');
    // Same-turn race: enqueue 0-byte chunk (queues pull continuation microtask) then releasePrebuffer():
    srcCtrl.enqueue(new Uint8Array(0));
    const relP = created.releasePrebuffer('abort-zero-race');
    await assert.rejects(
      () => pendingRead,
      (err) => err === 'abort-zero-race',
      'A3-08: 0-byte chunk resolving after releasePrebuffer() must error with releaseReason (never clean EOF or TypeError)'
    );
    await relP;
    assert.equal(completeCalls, 0);
    outReader.releaseLock();
  }

  // 2c. Non-empty chunk resolving right as releasePrebuffer() runs MUST reject with releaseReason
  //     and MUST NOT enqueue post-release chunks or emit clean EOF:
  {
    let completeCalls = 0;
    let srcCtrl;
    let markPullEntered;
    const pullEntered = new Promise((r) => {
      markPullEntered = r;
    });
    const body = new ReadableStream({
      pull(controller) {
        srcCtrl = controller;
        markPullEntered();
      },
    });
    const req = new Request(`${swOrigin}/chunk-race`, { method: 'POST', body, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(
      req,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    const outReader = created.bodyStream.getReader();
    const pendingRead = outReader.read();
    await pullEntered;
    assert.ok(srcCtrl);
    // Same-turn race: enqueue non-empty chunk then immediately releasePrebuffer() before pull() resumes:
    srcCtrl.enqueue(new Uint8Array([9, 8, 7]));
    const relP = created.releasePrebuffer('abort-nonempty-race');
    await assert.rejects(
      () => pendingRead,
      (err) => err === 'abort-nonempty-race',
      'A3-08: post-release chunk must NOT be enqueued and must reject with releaseReason (never clean EOF)'
    );
    await relP;
    assert.equal(completeCalls, 0);
    outReader.releaseLock();
  }

  // 2d. Positive control: genuine EOF fires onComplete() once and unlocks rawBody:
  {
    let completeCalls = 0;
    const body = new ReadableStream({
      start(controller) {
        controller.enqueue(new Uint8Array([1, 2, 3]));
        controller.close();
      },
    });
    const req = new Request(`${swOrigin}/eof-ok`, { method: 'POST', body, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(
      req,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    const outReader = created.bodyStream.getReader();
    const c1 = await outReader.read();
    assert.deepEqual(Array.from(c1.value), [1, 2, 3]);
    const c2 = await outReader.read();
    assert.equal(c2.done, true);
    assert.equal(completeCalls, 1);
    assert.equal(body.locked, false, 'genuine EOF must releaseLock on rawBody');
    outReader.releaseLock();
  }

  // 2e. Re-entrant releasePrebuffer() from synchronous hooks.onBytes or hooks.onActivity during pull()
  //     MUST error the stream with releaseReason and MUST neither fire onComplete() nor enqueue chunks post-release:
  {
    let completeCalls = 0;
    let releaseFn;
    const prebufBody = new ReadableStream({
      start(c) {
        c.enqueue(new Uint8Array([1, 2, 3]));
        c.close();
      },
    });
    const req = new Request(`${swOrigin}/reentrant-bytes`, { method: 'POST', body: prebufBody, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(
      req,
      {
        onBytes() {
          void releaseFn?.('reentrant-onBytes');
        },
        onComplete() {
          completeCalls++;
        },
      },
      { prebufferForContentLength: true }
    );
    releaseFn = created.releasePrebuffer;
    const outReader = created.bodyStream.getReader();
    const first = await outReader.read();
    assert.deepEqual(Array.from(first.value), [1, 2, 3]);
    await assert.rejects(
      () => outReader.read(),
      (err) => err === 'reentrant-onBytes',
      'A3-08: re-entrant releasePrebuffer() inside onBytes must error stream (never emit clean EOF)'
    );
    assert.equal(completeCalls, 0, 'A3-08: re-entrant releasePrebuffer() inside onBytes must suppress onComplete()');
    outReader.releaseLock();
  }
  {
    let completeCalls = 0;
    let releaseFn;
    const liveBody = new ReadableStream({
      start(c) {
        c.enqueue(new Uint8Array([9, 8, 7]));
        c.close();
      },
    });
    const req = new Request(`${swOrigin}/reentrant-activity`, { method: 'POST', body: liveBody, duplex: 'half' });
    const created = await streamBridgeMod.createTransferableRequestBody(
      req,
      {
        onActivity() {
          void releaseFn?.('reentrant-onActivity');
        },
        onComplete() {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    releaseFn = created.releasePrebuffer;
    const outReader = created.bodyStream.getReader();
    await assert.rejects(
      () => outReader.read(),
      (err) => err === 'reentrant-onActivity',
      'A3-08: re-entrant releasePrebuffer() inside onActivity must error stream without post-release enqueue'
    );
    assert.equal(completeCalls, 0);
    outReader.releaseLock();
  }

  // 2f. Unread stream, default AbortError reason, already-cancelled stream, and unexpected locked rawBody:
  //     all MUST produce 0 unhandled rejections and NEVER emit clean EOF on abort/lock error:
  {
    // Unread stream released with custom reason (never read before release; reading later rejects):
    let completeCalls = 0;
    const cancelReasons = [];
    const unreadBody = new ReadableStream({
      pull() {
        return new Promise(() => {});
      },
      cancel(r) {
        cancelReasons.push(r);
      },
    });
    const unreadReq = new Request(`${swOrigin}/unread-release`, { method: 'POST', body: unreadBody, duplex: 'half' });
    const unreadCreated = await streamBridgeMod.createTransferableRequestBody(
      unreadReq,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    const unreadErr = new DOMException('unread abort', 'AbortError');
    await unreadCreated.releasePrebuffer(unreadErr);
    assert.deepEqual(cancelReasons, [unreadErr]);
    const lateReader = unreadCreated.bodyStream.getReader();
    await assert.rejects(
      () => lateReader.read(),
      (err) => err === unreadErr,
      'A3-08: reading an unread stream after releasePrebuffer() must reject with releaseReason'
    );
    assert.equal(completeCalls, 0);
    lateReader.releaseLock();

    // Completely abandoned unread stream (never read OR cancelled after releasePrebuffer): 0 unhandled rejections:
    const abandonedBody = new ReadableStream({
      pull() {
        return new Promise(() => {});
      },
    });
    const abandonedReq = new Request(`${swOrigin}/abandoned`, { method: 'POST', body: abandonedBody, duplex: 'half' });
    const abandonedCreated = await streamBridgeMod.createTransferableRequestBody(abandonedReq, undefined, {
      prebufferForContentLength: false,
    });
    await abandonedCreated.releasePrebuffer();

    // Default reason (undefined) falls back to DOMException(..., 'AbortError'):
    const defBody = new ReadableStream({
      pull() {
        return new Promise(() => {});
      },
    });
    const defReq = new Request(`${swOrigin}/default-reason`, { method: 'POST', body: defBody, duplex: 'half' });
    const defCreated = await streamBridgeMod.createTransferableRequestBody(
      defReq,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    await defCreated.releasePrebuffer();
    const defReader = defCreated.bodyStream.getReader();
    await assert.rejects(
      () => defReader.read(),
      (err) => err instanceof DOMException && err.name === 'AbortError',
      'A3-08: releasePrebuffer() without reason must reject consumer with AbortError'
    );
    assert.equal(completeCalls, 0);
    defReader.releaseLock();

    // Explicit null reason preserves null consistently (never coerces to clean EOF):
    const nullBody = new ReadableStream({
      pull() {
        return new Promise(() => {});
      },
    });
    const nullReq = new Request(`${swOrigin}/null-reason`, { method: 'POST', body: nullBody, duplex: 'half' });
    const nullCreated = await streamBridgeMod.createTransferableRequestBody(
      nullReq,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    await nullCreated.releasePrebuffer(null);
    const nullReader = nullCreated.bodyStream.getReader();
    await assert.rejects(
      () => nullReader.read(),
      (err) => err === null,
      'A3-08: releasePrebuffer(null) must reject consumer with null (never emit clean EOF)'
    );
    assert.equal(completeCalls, 0);
    nullReader.releaseLock();

    // Already-cancelled consumer stream + subsequent releasePrebuffer() produces 0 unhandled rejections:
    const cancelReasons2 = [];
    const cancelledBody = new ReadableStream({
      pull() {
        return new Promise(() => {});
      },
      cancel(r) {
        cancelReasons2.push(r);
      },
    });
    const cancelledReq = new Request(`${swOrigin}/already-cancelled`, {
      method: 'POST',
      body: cancelledBody,
      duplex: 'half',
    });
    const cancelledCreated = await streamBridgeMod.createTransferableRequestBody(cancelledReq, undefined, {
      prebufferForContentLength: false,
    });
    await cancelledCreated.bodyStream.cancel('consumer-cancel');
    await cancelledCreated.releasePrebuffer('late-release');
    assert.deepEqual(cancelReasons2, ['consumer-cancel']);

    // Unexpected externally locked rawBody (without preReleased or preReachedEof) MUST error, NEVER emit clean EOF:
    const lockedBody = new ReadableStream({
      start(c) {
        c.enqueue(new Uint8Array([4, 5, 6]));
      },
    });
    const lockedReq = new Request(`${swOrigin}/locked-body`, { method: 'POST', body: lockedBody, duplex: 'half' });
    // Lock req.body externally BEFORE createTransferableRequestBody's pull() acquires its reader:
    const externalReader = lockedReq.body.getReader();
    const lockedCreated = await streamBridgeMod.createTransferableRequestBody(
      lockedReq,
      {
        onComplete: () => {
          completeCalls++;
        },
      },
      { prebufferForContentLength: false }
    );
    const outLockedReader = lockedCreated.bodyStream.getReader();
    await assert.rejects(
      () => outLockedReader.read(),
      (err) => err instanceof DOMException && err.name === 'AbortError',
      'A3-08: unexpected rawBody.locked in pull() must error stream (never emit clean EOF)'
    );
    assert.equal(completeCalls, 0);
    outLockedReader.releaseLock();
    externalReader.releaseLock();
    await lockedReq.body.cancel().catch(() => {});
  }

  // 3. executeTunnelRequest: early 204 response cancels mid-pull upload without onComplete();
  //    RESP_START unbinds abort listener so post-header abort does not kill chunked response;
  //    and failRequest / RESP_ERROR signal chunkedDownloader.error(...):
  {
    const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
    const bridgeCh = new MessageChannel();
    const fakeScope = { location: { origin: swOrigin } };
    try {
      assert.equal(
        reg.attachPort(
          'tab-a308',
          'https://portal.example',
          { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080' },
          bridgeCh.port1
        ),
        true
      );
      const sess = reg.getSessionByTabId('tab-a308');

      // 3a. Early 204 response during active upload pull cancels upload without calling uploadProgress.onComplete():
      {
        let uploadCompleteCalls = 0;
        let sourceCancelled = false;
        let portalReadPromise = null;
        let markUploadPullActive;
        const uploadPullActive = new Promise((r) => {
          markUploadPullActive = r;
        });
        bridgeCh.port2.onmessage = (ev) => {
          const reqPort = ev.ports?.[0];
          if (!reqPort) return;
          if (ev.data.bodyStream) {
            portalReadPromise = ev.data.bodyStream.getReader().read().catch(() => {});
          }
          void uploadPullActive.then(() => {
            reqPort.postMessage({ type: 'RESP_START', status: 204, headers: [], hasBody: false });
          });
        };
        const hangingUpload = new ReadableStream({
          pull() {
            markUploadPullActive();
            return new Promise(() => {});
          },
          cancel() {
            sourceCancelled = true;
          },
        });
        const req = new Request(`${swOrigin}/early-204`, { method: 'POST', body: hangingUpload, duplex: 'half' });
        const { response } = await streamBridgeMod.executeTunnelRequest(
          fakeScope,
          reg,
          sess,
          req,
          '/early-204',
          [{ name: 'content-length', value: '100' }],
          0,
          [],
          undefined,
          {
            onBytes() {},
            onComplete() {
              uploadCompleteCalls++;
            },
          }
        );
        await response.done;
        if (portalReadPromise) await portalReadPromise;
        assert.equal(response.status, 204);
        assert.equal(sourceCancelled, true, 'early 204 cleanupPort must cancel underlying upload stream');
        assert.equal(uploadCompleteCalls, 0, 'early 204 must NOT invoke uploadProgress.onComplete()');
      }

      // 3b. RESP_START removes request.signal abort listener so post-header abort does NOT kill chunked response:
      {
        let activeReqPort = null;
        bridgeCh.port2.onmessage = (ev) => {
          activeReqPort = ev.ports?.[0] || null;
          activeReqPort?.postMessage({
            type: 'RESP_START',
            status: 200,
            headers: [{ name: 'content-type', value: 'text/plain' }],
            hasBody: true,
            chunkedBody: true,
          });
        };
        const ac = new AbortController();
        const req = new Request(`${swOrigin}/post-head-abort`, { method: 'GET', signal: ac.signal });
        const { response } = await streamBridgeMod.executeTunnelRequest(
          fakeScope,
          reg,
          sess,
          req,
          '/post-head-abort',
          []
        );
        assert.equal(response.status, 200);
        assert.ok(response.bodyStream);
        // Abort AFTER RESP_START: must NOT error the chunked response stream!
        ac.abort();
        const payload = new TextEncoder().encode('survived-post-header-abort');
        activeReqPort.postMessage({ type: 'RESP_CHUNK', data: payload.buffer }, [payload.buffer]);
        activeReqPort.postMessage({ type: 'RESP_DONE' });
        const bodyText = await new Response(response.bodyStream).text();
        assert.equal(bodyText, 'survived-post-header-abort', 'A3-08: post-RESP_START abort must not kill response');
        await response.done;
      }

      // 3c. failRequest signals chunkedDownloader.error(...) if triggered while chunkedDownloader is active:
      {
        let activeReqPort = null;
        bridgeCh.port2.onmessage = (ev) => {
          activeReqPort = ev.ports?.[0] || null;
          activeReqPort?.postMessage({
            type: 'RESP_START',
            status: 200,
            headers: [],
            hasBody: true,
            chunkedBody: true,
          });
        };
        // Synthetic signal that retains the listener to directly test failRequest's chunkedDownloader.error(err):
        let capturedAbortCb = null;
        let removedCount = 0;
        const fakeReq = {
          method: 'GET',
          body: null,
          signal: {
            aborted: false,
            addEventListener(type, fn) {
              if (type === 'abort') capturedAbortCb = fn;
            },
            removeEventListener(type, fn) {
              if (type === 'abort' && fn === capturedAbortCb) removedCount++;
            },
          },
        };
        const { response } = await streamBridgeMod.executeTunnelRequest(
          fakeScope,
          reg,
          sess,
          fakeReq,
          '/fail-req-chunked',
          []
        );
        assert.equal(removedCount, 1, 'RESP_START must call removeEventListener for abort');
        assert.ok(typeof capturedAbortCb === 'function');
        const dlReader = response.bodyStream.getReader();
        const readP = dlReader.read();
        capturedAbortCb(); // directly invokes failRequest(AbortError) while chunkedDownloader is live
        await assert.rejects(() => readP, (err) => err && err.name === 'AbortError');
        await response.done;
      }
    } finally {
      bridgeCh.port1.close();
      bridgeCh.port2.close();
    }
  }

  // Flush microtasks + one macrotask turn so any latent unhandledRejection surfaces before asserting 0:
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(
    unhandledRejections.length,
    0,
    `A3-08: expected 0 unhandledRejections across releasePrebuffer/cancel/abort tests, got: ${unhandledRejections.map(String).join('; ')}`
  );
  } finally {
    process.off('unhandledRejection', onUnhandledRejection);
  }
});

test('A3-08 (E2E): mid-upload abort with delayed RESP_CANCEL emits RESET and ZERO DATA|FIN frames across stream_bridge -> TunnelBridge -> PoolMux', async () => {
  const swOrigin = 'https://sbx-a308-e2e.sandbox.example';
  const unhandledRejections = [];
  const onUnhandledRejection = (reason) => {
    unhandledRejections.push(reason);
  };
  process.on('unhandledRejection', onUnhandledRejection);

  const mux = new muxMod.PoolMux(1, {});
  const bridge = new bridgeMod.TunnelBridge();
  const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
  const bridgeCh = new MessageChannel();
  const reqProxyCh = new MessageChannel();
  const fakeScope = { location: { origin: swOrigin } };
  let swReqPort = null;

  try {
    const emittedFrames = [];
    let markFirstData;
    const firstDataSent = new Promise((r) => {
      markFirstData = r;
    });
    let markTerminalFrame;
    const terminalFrameSent = new Promise((r) => {
      markTerminalFrame = r;
    });
    const fakeCtrlDC = { readyState: 'open', bufferedAmount: 0, send() {}, close() {} };
    const fakeLaneDC = {
      readyState: 'open',
      bufferedAmount: 0,
      send(buf) {
        const f = frameMod.decodeFrame(new Uint8Array(buf));
        emittedFrames.push({
          streamId: f.streamId,
          type: f.type,
          flags: f.flags,
          payloadLen: f.payload.byteLength,
        });
        if (f.type === frameMod.FrameType.DATA && f.payload.byteLength > 0) {
          markFirstData();
        }
        if (
          f.type === frameMod.FrameType.RESET ||
          (f.type === frameMod.FrameType.DATA && (f.flags & frameMod.FrameFlag.FIN) !== 0)
        ) {
          markTerminalFrame(f);
        }
      },
      close() {},
    };

    mux.attachControlDC(fakeCtrlDC);
    mux.attachLaneDC(0, fakeLaneDC);
    bridge.setContext(
      mux,
      swOrigin,
      { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080', sameSiteMode: false },
      null
    );

    assert.equal(
      reg.attachPort(
        'tab-e2e-abort',
        'https://portal.example',
        { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080' },
        bridgeCh.port1
      ),
      true
    );
    const sess = reg.getSessionByTabId('tab-e2e-abort');

    // Deterministic cross-port delay gate: hold RESP_CANCEL on reqPort while the transferred
    // ReadableStream delivers its signal over its independent internal MessagePort first!
    const heldCancels = [];
    let markCancelHeld;
    const cancelHeld = new Promise((r) => {
      markCancelHeld = r;
    });
    let sawTransferredStream = false;

    bridgeCh.port2.onmessage = (ev) => {
      const msg = ev.data;
      if (!msg || msg.type !== 'TUNNEL_FETCH_REQUEST') return;
      swReqPort = ev.ports?.[0] || null;
      if (!swReqPort) return;
      sawTransferredStream = Boolean(msg.bodyStream);

      reqProxyCh.port1.onmessage = (portalEv) => {
        try {
          swReqPort.postMessage(portalEv.data);
        } catch {
          // ignore if SW already closed port
        }
      };
      swReqPort.onmessage = (swEv) => {
        if (swEv.data?.type === 'RESP_CANCEL') {
          heldCancels.push(swEv.data);
          markCancelHeld();
          return;
        }
        try {
          reqProxyCh.port1.postMessage(swEv.data);
        } catch {
          // ignore
        }
      };
      void bridge.handleFetchRequest(msg, reqProxyCh.port2);
    };

    let uploadCompleteCalls = 0;
    let chunkPulls = 0;
    const chunkedBody = new ReadableStream({
      pull(controller) {
        chunkPulls++;
        if (chunkPulls === 1) {
          controller.enqueue(new Uint8Array(64).fill(0x41));
          return;
        }
        // Stay open past PREBUFFER_CL_DEADLINE_MS (chunked upload, no Content-Length) until aborted:
        return new Promise(() => {});
      },
    });
    const ac = new AbortController();
    const req = new Request(`${swOrigin}/chunked-abort-e2e`, {
      method: 'POST',
      body: chunkedBody,
      duplex: 'half',
      signal: ac.signal,
    });

    const reqPromise = streamBridgeMod.executeTunnelRequest(
      fakeScope,
      reg,
      sess,
      req,
      '/chunked-abort-e2e',
      [{ name: 'content-type', value: 'application/octet-stream' }],
      0,
      [],
      undefined,
      {
        onBytes() {},
        onComplete() {
          uploadCompleteCalls++;
        },
      }
    );

    // Wait until Portal has actually put the first chunked DATA frame onto PoolMux:
    await firstDataSent;
    assert.equal(sawTransferredStream, true, 'E2E test must exercise Transferable ReadableStream fast path');

    // Abort mid-upload while RESP_CANCEL is deterministically held on reqPort:
    ac.abort();
    await assert.rejects(() => reqPromise, (err) => err && err.name === 'AbortError');
    await cancelHeld;
    const terminalFrame = await terminalFrameSent;

    // Now release the delayed RESP_CANCEL and flush MessagePorts to confirm no late DATA|FIN ever emits:
    for (const m of heldCancels) {
      try {
        reqProxyCh.port1.postMessage(m);
      } catch {
        // ignore
      }
    }
    await new Promise((resolve) => {
      const fence = new MessageChannel();
      fence.port1.onmessage = () => {
        fence.port1.close();
        fence.port2.close();
        resolve();
      };
      fence.port2.postMessage(null);
    });

    const dataFinFrames = emittedFrames.filter(
      (f) => f.type === frameMod.FrameType.DATA && (f.flags & frameMod.FrameFlag.FIN) !== 0
    );
    const resetFrames = emittedFrames.filter((f) => f.type === frameMod.FrameType.RESET);
    const headerFrames = emittedFrames.filter((f) => f.type === frameMod.FrameType.HEADERS);
    const bodyDataFrames = emittedFrames.filter(
      (f) => f.type === frameMod.FrameType.DATA && f.payloadLen > 0
    );

    assert.equal(
      dataFinFrames.length,
      0,
      `A3-08 P2 data-integrity regression: aborted chunked upload emitted DATA|FIN before/despite delayed RESP_CANCEL: ${JSON.stringify(emittedFrames)}`
    );
    assert.equal(terminalFrame.type, frameMod.FrameType.RESET, 'terminal mux frame on mid-upload abort MUST be RESET');
    assert.equal(
      frameMod.decodeResetPayload(terminalFrame.payload),
      frameMod.ErrorCode.CANCEL,
      'A3-08 (E2E): AbortError on transferred upload stream must emit RESET(CANCEL), not INTERNAL_ERROR'
    );
    assert.ok(headerFrames.length >= 1, 'HEADERS frame must have been emitted');
    assert.ok(bodyDataFrames.length >= 1, 'initial DATA chunk must have been emitted before abort');
    assert.ok(resetFrames.length >= 1, 'RESET frame must be emitted when transferred upload stream errors');
    assert.equal(uploadCompleteCalls, 0, 'aborted upload must NEVER fire uploadProgress.onComplete()');

    // Second E2E sub-case: non-abort source stream error mid-upload must emit RESET(INTERNAL_ERROR) and ZERO DATA|FIN:
    {
      const emittedFrames2 = [];
      let markFirstData2;
      const firstDataSent2 = new Promise((r) => {
        markFirstData2 = r;
      });
      let markTerminal2;
      const terminalSent2 = new Promise((r) => {
        markTerminal2 = r;
      });
      const prevSend = fakeLaneDC.send;
      fakeLaneDC.send = (buf) => {
        const f = frameMod.decodeFrame(new Uint8Array(buf));
        emittedFrames2.push({
          streamId: f.streamId,
          type: f.type,
          flags: f.flags,
          payloadLen: f.payload.byteLength,
        });
        if (f.type === frameMod.FrameType.DATA && f.payload.byteLength > 0) {
          markFirstData2();
        }
        if (
          f.type === frameMod.FrameType.RESET ||
          (f.type === frameMod.FrameType.DATA && (f.flags & frameMod.FrameFlag.FIN) !== 0)
        ) {
          markTerminal2(f);
        }
      };
      const reqProxyCh2 = new MessageChannel();
      let swReqPort2 = null;
      bridgeCh.port2.onmessage = (ev) => {
        const msg = ev.data;
        if (!msg || msg.type !== 'TUNNEL_FETCH_REQUEST') return;
        swReqPort2 = ev.ports?.[0] || null;
        if (!swReqPort2) return;
        reqProxyCh2.port1.onmessage = (portalEv) => {
          try {
            swReqPort2.postMessage(portalEv.data);
          } catch {
            // ignore
          }
        };
        swReqPort2.onmessage = (swEv) => {
          try {
            reqProxyCh2.port1.postMessage(swEv.data);
          } catch {
            // ignore
          }
        };
        void bridge.handleFetchRequest(msg, reqProxyCh2.port2);
      };
      try {
        let errCtrl;
        let pulls2 = 0;
        const errBody = new ReadableStream({
          start(c) {
            errCtrl = c;
          },
          pull(c) {
            pulls2++;
            if (pulls2 === 1) {
              c.enqueue(new Uint8Array(64).fill(0x42));
              return;
            }
            return new Promise(() => {});
          },
        });
        const req2 = new Request(`${swOrigin}/chunked-err-e2e`, {
          method: 'POST',
          body: errBody,
          duplex: 'half',
        });
        const req2P = streamBridgeMod.executeTunnelRequest(
          fakeScope,
          reg,
          sess,
          req2,
          '/chunked-err-e2e',
          [{ name: 'content-type', value: 'application/octet-stream' }]
        );
        await firstDataSent2;
        errCtrl.error(new Error('disk read boom'));
        const term2 = await terminalSent2;
        const resp2 = await req2P;
        await resp2.response.done;
        const dataFin2 = emittedFrames2.filter(
          (f) => f.type === frameMod.FrameType.DATA && (f.flags & frameMod.FrameFlag.FIN) !== 0
        );
        assert.equal(dataFin2.length, 0, 'non-abort upload stream error must emit ZERO DATA|FIN frames');
        assert.equal(term2.type, frameMod.FrameType.RESET);
        assert.equal(
          frameMod.decodeResetPayload(term2.payload),
          frameMod.ErrorCode.INTERNAL_ERROR,
          'non-abort upload stream error must preserve RESET(INTERNAL_ERROR)'
        );
        assert.equal(resp2.response.status, 502);
      } finally {
        fakeLaneDC.send = prevSend;
        swReqPort2?.close();
        reqProxyCh2.port1.close();
        reqProxyCh2.port2.close();
      }
    }

    // Flush one macrotask turn so any latent unhandledRejection surfaces before asserting 0:
    await new Promise((resolve) => setImmediate(resolve));
    assert.equal(
      unhandledRejections.length,
      0,
      `A3-08 (E2E): expected 0 unhandledRejections, got: ${unhandledRejections.map(String).join('; ')}`
    );
  } finally {
    process.off('unhandledRejection', onUnhandledRejection);
    bridge.destroy();
    mux.close();
    swReqPort?.close();
    bridgeCh.port1.close();
    bridgeCh.port2.close();
    reqProxyCh.port1.close();
    reqProxyCh.port2.close();
  }
});

test('A4-01 & A4-07: PeerSession resets waitingForPasswordBeforePC/joinedAgentPk on offline & ignores duplicate answer', async () => {
  const origWS = globalThis.WebSocket;
  const origPC = globalThis.RTCPeerConnection;
  const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
  const origLS = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');

  const lsStore = new Map();
  const fakeLocalStorage = {
    getItem: (k) => (lsStore.has(k) ? lsStore.get(k) : null),
    setItem: (k, v) => lsStore.set(k, String(v)),
    removeItem: (k) => lsStore.delete(k),
  };

  let lastWS = null;
  let onWsOpenResolve = null;
  let onOfferResolve = null;
  class MockSignalingWS {
    static OPEN = 1;
    constructor(url) {
      this.url = url;
      this.readyState = 1;
      this.sent = [];
      lastWS = this;
      queueMicrotask(() => {
        this.onopen?.();
        const r = onWsOpenResolve;
        onWsOpenResolve = null;
        r?.(this);
      });
    }
    send(data) {
      const parsed = JSON.parse(data);
      this.sent.push(parsed);
      if (parsed.type === 'offer' && onOfferResolve) {
        const r = onOfferResolve;
        onOfferResolve = null;
        r(parsed);
      }
    }
    close() {
      this.readyState = 3;
    }
    deliver(obj) {
      this.onmessage?.({ data: JSON.stringify(obj) });
    }
  }

  let setRemoteDescCount = 0;
  let onSetRemoteDescResolve = null;
  const validOfferSdp = sdpMod.synthesizeSDP(
    {
      fp: '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
      ice_ufrag: 'ufrag1234',
      ice_pwd: 'password12345678901234567890',
      setup: 'actpass',
      mid: '0',
      sctp_port: 5000,
      max_msg_size: 262144,
      sdp_ver: 2,
    },
    true
  );

  class MockRTCPeerConnection {
    constructor() {
      this.connectionState = 'new';
      this.localDescription = null;
      this.closed = false;
    }
    createDataChannel(label) {
      return { label, readyState: 'connecting', binaryType: 'arraybuffer', close() {} };
    }
    async createOffer() {
      return { type: 'offer', sdp: validOfferSdp };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    async setRemoteDescription() {
      setRemoteDescCount++;
      const r = onSetRemoteDescResolve;
      onSetRemoteDescResolve = null;
      r?.();
    }
    async addIceCandidate() {}
    close() {
      this.closed = true;
    }
  }

  const kp1 = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const pk1Raw = new Uint8Array(await crypto.subtle.exportKey('raw', kp1.publicKey));
  const pk1B64 = cryptoMod.base64UrlEncode(pk1Raw);

  const kp2 = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify']);
  const pk2Raw = new Uint8Array(await crypto.subtle.exportKey('raw', kp2.publicKey));
  const pk2B64 = cryptoMod.base64UrlEncode(pk2Raw);

  let ps1;
  let ps2;
  try {
    globalThis.WebSocket = MockSignalingWS;
    globalThis.RTCPeerConnection = MockRTCPeerConnection;
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: { origin: 'https://portal.example' },
    });
    Object.defineProperty(globalThis, 'localStorage', {
      configurable: true,
      value: fakeLocalStorage,
    });
    // Part 1 (A4-01): onPeerStatus(!msg.online) clears waitingForPasswordBeforePC & joinedAgentPk:
    const statuses1 = [];
    let authRequiredCalls = 0;
    let onAuthRequiredResolve = null;
    const waitAuthRequired = () =>
      new Promise((r) => {
        onAuthRequiredResolve = r;
      });
    ps1 = new peerSessionMod.PeerSession(
      'node-a401',
      'https://portal.example',
      false,
      '',
      '',
      { customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false },
      {
        onStatus: (st, detail) => statuses1.push({ st, detail }),
        onLog: () => {},
        onAuthRequired: () => {
          authRequiredCalls++;
          const r = onAuthRequiredResolve;
          onAuthRequiredResolve = null;
          r?.();
        },
        onAuthFailed: () => {},
        onKeyMismatch: () => {},
        onAuthenticated: () => {},
        onDisconnected: () => {},
      }
    );
    const ws1Opened = new Promise((r) => {
      onWsOpenResolve = r;
    });
    const firstAuthPrompt = waitAuthRequired();
    const connectP1 = ps1.connect();
    await ws1Opened;
    lastWS.deliver({
      type: 'joined',
      node_id: 'node-a401',
      session_id: 's1',
      online: true,
      agent_pk: pk1B64,
      require_visitor_auth: true,
    });
    await Promise.all([connectP1, firstAuthPrompt]);
    assert.equal(authRequiredCalls, 1, 'initial online agent with auth must prompt for password');

    // Agent goes offline while waiting for password -> must reset waitingForPasswordBeforePC & joinedAgentPk:
    lastWS.deliver({
      type: 'peer_status',
      node_id: 'node-a401',
      online: false,
      agent_pk: '',
      require_visitor_auth: true,
    });
    await assert.rejects(
      () => ps1.submitOwnerPassword('secret-pass'),
      /Agent identity key not yet received/,
      'A4-01: onPeerStatus(!online) must clear joinedAgentPk'
    );

    // Agent returns online -> because waitingForPasswordBeforePC was reset, PeerSession must NOT stay wedged:
    const secondAuthPrompt = waitAuthRequired();
    lastWS.deliver({
      type: 'peer_status',
      node_id: 'node-a401',
      online: true,
      agent_pk: pk2B64,
      require_visitor_auth: true,
    });
    await secondAuthPrompt;
    assert.equal(
      authRequiredCalls,
      2,
      'A4-01: onPeerStatus(!online) must reset waitingForPasswordBeforePC so reconnected agent proceeds'
    );

    // Part 2 (A4-07): answerReceived ignores duplicate signaling answer without tearing down PC:
    const logs2 = [];
    const statuses2 = [];
    let onDupLogResolve = null;
    ps2 = new peerSessionMod.PeerSession(
      'node-a407',
      'https://portal.example',
      false,
      '',
      '',
      { customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false },
      {
        onStatus: (st, detail) => statuses2.push({ st, detail }),
        onLog: (line) => {
          logs2.push(line);
          if (line.includes('Ignoring duplicate signaling answer') && onDupLogResolve) {
            const r = onDupLogResolve;
            onDupLogResolve = null;
            r();
          }
        },
        onAuthRequired: () => {},
        onAuthFailed: () => {},
        onKeyMismatch: () => {},
        onAuthenticated: () => {},
        onDisconnected: () => {},
      }
    );
    const ws2Opened = new Promise((r) => {
      onWsOpenResolve = r;
    });
    const offerSent = new Promise((r) => {
      onOfferResolve = r;
    });
    const connectP2 = ps2.connect();
    await ws2Opened;
    lastWS.deliver({
      type: 'joined',
      node_id: 'node-a407',
      session_id: 's2',
      online: true,
      agent_pk: pk1B64,
      require_visitor_auth: false,
    });
    const [, offerMsg] = await Promise.all([connectP2, offerSent]);
    assert.ok(offerMsg && offerMsg.desc && offerMsg.nonce, 'PeerSession must send structured offer');

    const answerDesc = {
      fp: 'aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899',
      ice_ufrag: 'ansUfrag1',
      ice_pwd: 'answerPassword12345678901234',
      setup: 'active',
      mid: '0',
      sctp_port: 5000,
      max_msg_size: 262144,
      sdp_ver: 2,
    };
    const transcript = sdpMod.encodeAnswerTranscript('node-a407', offerMsg.nonce, offerMsg.desc, answerDesc);
    const sigBytes = new Uint8Array(await crypto.subtle.sign('Ed25519', kp1.privateKey, transcript));
    const sigB64 = cryptoMod.base64UrlEncode(sigBytes);

    // First valid signed answer:
    const remoteDescDone = new Promise((r) => {
      onSetRemoteDescResolve = r;
    });
    lastWS.deliver({
      type: 'answer',
      node_id: 'node-a407',
      session_id: 's2',
      desc: answerDesc,
      pk: pk1B64,
      sig: sigB64,
    });
    await remoteDescDone;
    assert.equal(setRemoteDescCount, 1, 'first valid answer must call setRemoteDescription once');
    assert.ok(ps2.getPeerConnection(), 'PC must remain open after valid answer');

    // Duplicate answer with mismatched pk & invalid sig: MUST be ignored cleanly (NOT tear down PC or emit error)!
    const dupIgnored = new Promise((r) => {
      onDupLogResolve = r;
    });
    lastWS.deliver({
      type: 'answer',
      node_id: 'node-a407',
      session_id: 's2',
      desc: answerDesc,
      pk: pk2B64,
      sig: cryptoMod.base64UrlEncode(new Uint8Array(64)),
    });
    await dupIgnored;
    assert.equal(setRemoteDescCount, 1, 'A4-07: duplicate answer must not re-apply setRemoteDescription');
    assert.ok(ps2.getPeerConnection(), 'A4-07: duplicate answer must NOT tear down live PeerConnection');
    assert.equal(
      statuses2.some((s) => s.st === 'error'),
      false,
      `A4-07: duplicate answer must NOT emit error status, got: ${JSON.stringify(statuses2)}`
    );
    assert.ok(
      logs2.some((l) => l.includes('Ignoring duplicate signaling answer')),
      'A4-07: duplicate answer must be logged and ignored'
    );
  } finally {
    ps1?.destroy();
    ps2?.destroy();
    globalThis.WebSocket = origWS;
    if (origPC === undefined) delete globalThis.RTCPeerConnection;
    else globalThis.RTCPeerConnection = origPC;
    if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
    else delete globalThis.location;
    if (origLS) Object.defineProperty(globalThis, 'localStorage', origLS);
    else delete globalThis.localStorage;
  }
});

test('A2-03: TS TunnelBridge applies cookieDeltas on non-101 WS responses before early return', async () => {
  const callbackDeltas = [];
  const bridgePortMsgs = [];
  const wsPortMsgs = [];

  const mux = new muxMod.PoolMux(1, {});
  const bridgeCh = new MessageChannel();
  const wsCh = new MessageChannel();
  const bridge = new bridgeMod.TunnelBridge({
    onCookieDeltas: (deltas) => callbackDeltas.push(...deltas),
  });

  try {
    const fakeCtrlDC = { readyState: 'open', bufferedAmount: 0, send() {}, close() {} };
    let openedStreamId = 0;
    const fakeLaneDC = {
      readyState: 'open',
      bufferedAmount: 0,
      send(buf) {
        const f = frameMod.decodeFrame(new Uint8Array(buf));
        if (f.type === frameMod.FrameType.HEADERS && openedStreamId === 0) {
          openedStreamId = f.streamId;
          // Respond with HTTP 401 (non-101) carrying authoritative rollback/set cookieDeltas:
          const respTLV = tlvMod.encodeResponseHeaders({
            status: 401,
            headers: [],
            cookieDeltas: [
              { op: tlvMod.CookieOp.DEL, name: 'sid', value: '', path: '/', expiresMs: 0 },
              { op: tlvMod.CookieOp.SET, name: 'ws_err', value: 'unauth', path: '/', expiresMs: 0 },
            ],
          });
          const respFrame = frameMod.encodeFrame(
            openedStreamId,
            frameMod.FrameType.HEADERS,
            frameMod.FrameFlag.FIN,
            respTLV
          );
          queueMicrotask(() => fakeLaneDC.onmessage({ data: respFrame.buffer }));
        }
      },
      close() {},
    };

    mux.attachControlDC(fakeCtrlDC);
    mux.attachLaneDC(0, fakeLaneDC);
    bridge.attachBridgePort(bridgeCh.port1);
    bridge.setContext(
      mux,
      'https://sbx-a203.sandbox.example',
      { nodeId: 'n1', backendOrigin: 'http://192.0.2.1:8080', sameSiteMode: false },
      null
    );

    const bridgeDeltaReceived = new Promise((resolve) => {
      bridgeCh.port2.onmessage = (ev) => {
        bridgePortMsgs.push(ev.data);
        if (ev.data?.type === 'BRIDGE_COOKIE_DELTAS') resolve();
      };
    });
    const wsErrorReceived = new Promise((resolve) => {
      wsCh.port1.onmessage = (ev) => {
        wsPortMsgs.push(ev.data);
        if (ev.data?.type === 'WS_ERROR') resolve();
      };
    });

    await bridge.handleWsOpen(
      {
        type: 'TUNNEL_WS_OPEN',
        wsId: 'ws-non101',
        tabId: 'tab-1',
        target: '/ws',
        protocols: [],
      },
      wsCh.port2
    );
    await Promise.all([bridgeDeltaReceived, wsErrorReceived]);

    assert.equal(wsPortMsgs.length, 1);
    assert.equal(wsPortMsgs[0].type, 'WS_ERROR');
    assert.match(wsPortMsgs[0].message, /HTTP 401/);
    assert.deepEqual(callbackDeltas, [
      { op: 'del', name: 'sid', path: '/' },
      { op: 'set', name: 'ws_err', value: 'unauth', path: '/' },
    ]);
    const bridgeMsg = bridgePortMsgs.find((m) => m.type === 'BRIDGE_COOKIE_DELTAS');
    assert.ok(bridgeMsg, 'A2-03: non-101 WS cookieDeltas must be pushed over bridgePort before early return');
    assert.deepEqual(bridgeMsg.deltas, callbackDeltas);
  } finally {
    bridge.destroy();
    mux.close();
    bridgeCh.port1.close();
    bridgeCh.port2.close();
    wsCh.port1.close();
    wsCh.port2.close();
  }
});

test('A3-05 & A3-10: object_embed_patch replaceChild migration/rollback, HTML namespace guard & recursive ShadowRoot discovery', async () => {
  const swOrigin = 'https://sbx-a305.sandbox.example';
  const origDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
  const origWin = globalThis.window;
  const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
  const origMO = Object.getOwnPropertyDescriptor(globalThis, 'MutationObserver');
  const origObjCtor = Object.getOwnPropertyDescriptor(globalThis, 'HTMLObjectElement');
  const origEmbCtor = Object.getOwnPropertyDescriptor(globalThis, 'HTMLEmbedElement');
  const origElCtor = Object.getOwnPropertyDescriptor(globalThis, 'Element');

  const makeMockEl = (tagName, attrs = {}, namespaceURI = 'http://www.w3.org/1999/xhtml', onAttrSet = null) => {
    const attrMap = new Map(Object.entries(attrs));
    const el = {
      tagName: tagName.toUpperCase(),
      namespaceURI,
      isConnected: true,
      parentNode: null,
      shadowRoot: null,
      getAttribute(k) {
        return attrMap.has(k) ? attrMap.get(k) : null;
      },
      getAttributeNS(_ns, k) {
        return attrMap.has(k) ? attrMap.get(k) : null;
      },
      setAttribute(k, v) {
        attrMap.set(k, String(v));
        onAttrSet?.(k, String(v));
      },
      setAttributeNS(_ns, k, v) {
        attrMap.set(k, String(v));
        onAttrSet?.(k, String(v));
      },
      removeAttribute(k) {
        attrMap.delete(k);
      },
      removeAttributeNS(_ns, k) {
        attrMap.delete(k);
      },
      cloneNode() {
        return makeMockEl(tagName, Object.fromEntries(attrMap.entries()), namespaceURI, onAttrSet);
      },
      querySelectorAll() {
        return [];
      },
    };
    return el;
  };

  let handle;
  try {
    const observedTargets = [];
    let moCallback = null;
    class FakeMO {
      constructor(cb) {
        moCallback = cb;
      }
      observe(target) {
        observedTargets.push(target);
      }
      disconnect() {}
      takeRecords() {
        return [];
      }
    }

    let markSwapDone;
    const swapDone = new Promise((r) => {
      markSwapDone = r;
    });
    let markClearSwapDone;
    const clearSwapDone = new Promise((r) => {
      markClearSwapDone = r;
    });
    let markThrowRevoked;
    const throwRevoked = new Promise((r) => {
      markThrowRevoked = r;
    });
    let markNestedApplied;
    const nestedApplied = new Promise((r) => {
      markNestedApplied = r;
    });

    // 1. A3-05: replaceChild pre-swap migration (both tracking maps & appliedAttrVal) & rollback on throw:
    const swapParent = {
      children: [],
      replaceCalls: 0,
      replaceChild(newChild, oldChild) {
        this.replaceCalls++;
        const idx = this.children.indexOf(oldChild);
        if (idx >= 0) this.children[idx] = newChild;
        newChild.parentNode = this;
        oldChild.parentNode = null;
        oldChild.isConnected = false;
        // Re-entrant synchronous scan of `newChild` during replaceChild MUST see migrated
        // appliedAttrVal and preserve the new blob (never revoke it prematurely):
        handle.scan(newChild);
        markSwapDone();
        return oldChild;
      },
    };

    const okObj = makeMockEl('object', { data: '/good.pdf' });
    okObj.parentNode = swapParent;
    swapParent.children.push(okObj);

    // Second swap element proves `states.set(clone, entry)` happened BEFORE replaceChild:
    // clearing `newChild`'s `data` attr and re-scanning synchronously inside replaceChild MUST
    // immediately revoke `newChild`'s blob (would leak if migration happened after replaceChild!).
    const clearSwapParent = {
      children: [],
      revokedDuringSwap: 0,
      replaceChild(newChild, oldChild) {
        const idx = this.children.indexOf(oldChild);
        if (idx >= 0) this.children[idx] = newChild;
        newChild.parentNode = this;
        oldChild.parentNode = null;
        oldChild.isConnected = false;
        const beforeRevokes = revokedBlobs.length;
        newChild.removeAttribute('data');
        handle.scan(newChild);
        this.revokedDuringSwap = revokedBlobs.length - beforeRevokes;
        markClearSwapDone();
        return oldChild;
      },
    };
    const clearDuringSwapObj = makeMockEl('object', { data: '/clear-during-swap.pdf' });
    clearDuringSwapObj.parentNode = clearSwapParent;
    clearSwapParent.children.push(clearDuringSwapObj);

    const throwParent = {
      children: [],
      shouldThrow: true,
      replaceCalls: 0,
      replaceChild(newChild, oldChild) {
        this.replaceCalls++;
        if (this.shouldThrow) {
          throw new Error('replaceChild boom');
        }
        const idx = this.children.indexOf(oldChild);
        if (idx >= 0) this.children[idx] = newChild;
        newChild.parentNode = this;
        oldChild.parentNode = null;
        oldChild.isConnected = false;
        return oldChild;
      },
    };
    const throwObj = makeMockEl('object', { data: '/fail-swap.pdf' });
    throwObj.parentNode = throwParent;
    throwParent.children.push(throwObj);

    // 2. A3-10: non-HTML namespace <object> & deeply nested ShadowRoot (document -> outerHost.sr1 -> innerHost.sr2):
    const svgObjTop = makeMockEl('object', { data: '/svg-top.pdf' }, 'http://www.w3.org/2000/svg');
    const nestedHtmlObj = makeMockEl(
      'object',
      { data: '/nested-shadow.pdf' },
      'http://www.w3.org/1999/xhtml',
      (k, v) => {
        if (k === 'data' && v.startsWith('blob:')) markNestedApplied();
      }
    );
    const nestedSvgObj = makeMockEl('object', { data: '/nested-svg.pdf' }, 'http://www.w3.org/2000/svg');

    const innerShadow = {
      querySelectorAll(sel) {
        if (sel === 'object, embed') return [nestedHtmlObj, nestedSvgObj];
        if (sel === '*') return [nestedHtmlObj, nestedSvgObj];
        return [];
      },
    };
    const innerHost = makeMockEl('div');
    innerHost.shadowRoot = innerShadow;

    const outerShadow = {
      querySelectorAll(sel) {
        if (sel === 'object, embed') return [];
        if (sel === '*') return [innerHost];
        return [];
      },
    };
    const outerHost = makeMockEl('div');
    outerHost.shadowRoot = outerShadow;

    const fakeDoc = {
      readyState: 'complete',
      baseURI: `${swOrigin}/`,
      documentElement: null,
      addEventListener() {},
      removeEventListener() {},
      querySelectorAll(sel) {
        if (sel === 'object, embed') return [okObj, clearDuringSwapObj, throwObj, svgObjTop];
        if (sel === '*') return [okObj, clearDuringSwapObj, throwObj, svgObjTop, outerHost];
        return [];
      },
    };
    fakeDoc.documentElement = fakeDoc;

    Object.defineProperty(globalThis, 'document', { configurable: true, value: fakeDoc });
    globalThis.window = { addEventListener() {}, removeEventListener() {} };
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: { origin: swOrigin, href: `${swOrigin}/` },
    });
    Object.defineProperty(globalThis, 'MutationObserver', { configurable: true, value: FakeMO });
    Object.defineProperty(globalThis, 'HTMLObjectElement', { configurable: true, value: undefined });
    Object.defineProperty(globalThis, 'HTMLEmbedElement', { configurable: true, value: undefined });
    Object.defineProperty(globalThis, 'Element', { configurable: true, value: undefined });

    let blobSeq = 0;
    const createdBlobs = [];
    const revokedBlobs = [];
    const fetchedUrls = [];
    let onNextRevoke = null;
    let slowFetchHook = null;

    handle = objPatchMod.installObjectEmbedPatch(
      {
        nodeId: 'n1',
        portalOrigin: 'https://portal.example',
        backendOrigin: 'http://192.0.2.1:8080',
        initCookies: [],
      },
      {
        needsParserFallbackClone: true,
        fetchImpl: async (url, init) => {
          fetchedUrls.push(String(url));
          if (slowFetchHook) {
            await slowFetchHook(String(url), init);
          }
          const bytes = new Uint8Array([0x25, 0x50, 0x44, 0x46]); // "%PDF" (4 bytes)
          return {
            ok: true,
            type: 'basic',
            url: String(url),
            headers: new Headers({ 'content-type': 'application/pdf' }),
            body: null,
            arrayBuffer: async () => bytes.buffer.slice(0),
          };
        },
        createObjectURL: () => {
          const u = `blob:${swOrigin}/obj-${++blobSeq}`;
          createdBlobs.push(u);
          return u;
        },
        revokeObjectURL: (u) => {
          revokedBlobs.push(u);
          if (revokedBlobs.length >= 2) markThrowRevoked();
          if (onNextRevoke) {
            const cb = onNextRevoke;
            onNextRevoke = null;
            cb(u);
          }
        },
      }
    );

    await Promise.all([swapDone, clearSwapDone, throwRevoked, nestedApplied]);
    await Promise.resolve();

    // A3-10 assertions: HTML namespace guard & recursive ShadowRoot discovery:
    assert.ok(observedTargets.includes(outerShadow), 'A3-10: outer ShadowRoot must be observed');
    assert.ok(observedTargets.includes(innerShadow), 'A3-10: nested inner ShadowRoot must be recursively discovered & observed');
    assert.ok(fetchedUrls.includes(`${swOrigin}/nested-shadow.pdf`), 'A3-10: HTML <object> inside nested ShadowRoot must be fetched');
    assert.equal(fetchedUrls.includes(`${swOrigin}/svg-top.pdf`), false, 'A3-10: non-HTML namespace <object> must be ignored');
    assert.equal(fetchedUrls.includes(`${swOrigin}/nested-svg.pdf`), false, 'A3-10: non-HTML namespace <object> in ShadowRoot must be ignored');
    assert.ok(nestedHtmlObj.getAttribute('data')?.startsWith(`blob:${swOrigin}/obj-`));

    // A3-05 assertions: pre-swap migration (both tracking maps & appliedAttrVal) and rollback on throw:
    assert.equal(swapParent.replaceCalls, 1);
    assert.equal(
      clearSwapParent.revokedDuringSwap,
      1,
      'A3-05: clone must be migrated into states BEFORE replaceChild so synchronous mutation revokes its blob'
    );
    const swappedClone = swapParent.children[0];
    assert.notEqual(swappedClone, okObj);
    assert.ok(swappedClone.getAttribute('data')?.startsWith(`blob:${swOrigin}/obj-`));

    // clearDuringSwapObj (1) + throwObj's failed replaceChild (1) = 2 blobs immediately revoked;
    // okObj's swappedClone (survived re-entrant scan!) + nestedHtmlObj (4 bytes each = 8 bytes) remain active:
    assert.equal(revokedBlobs.length, 2, 'A3-05: cleared-during-swap + failed replaceChild must immediately revoke both blobs');
    assert.equal(handle.getActiveBlobCount(), 2, 'A3-05: re-entrant scan during replaceChild must preserve swappedClone blob');
    assert.equal(handle.getLiveBlobBytes(), 8);

    // Recovering throwObj on a new URL after rollback MUST STILL take the replaceChild path
    // (proving blinkFallbackLatched & states rolled back cleanly onto throwObj):
    throwParent.shouldThrow = false;
    let markRetryDone;
    const retryDone = new Promise((r) => {
      markRetryDone = r;
    });
    const origRetryReplace = throwParent.replaceChild.bind(throwParent);
    throwParent.replaceChild = (n, o) => {
      const r = origRetryReplace(n, o);
      markRetryDone();
      return r;
    };
    throwObj.setAttribute('data', '/recovered-after-rollback.pdf');
    handle.scan(fakeDoc);
    await retryDone;
    await Promise.resolve();
    assert.equal(throwParent.replaceCalls, 2, 'A3-05: rolled-back throwObj must preserve blinkFallbackLatched and retry replaceChild');
    assert.notEqual(throwParent.children[0], throwObj);
    assert.equal(handle.getActiveBlobCount(), 3);
    assert.equal(handle.getLiveBlobBytes(), 12);

    // Polish check (prevSourceUrl rollback): if a previously loaded element (/prev-a.pdf) switches to /prev-b.pdf
    // and replaceChild throws, entry.sourceUrl MUST roll back to /prev-a.pdf so retrying /prev-b.pdf fetches /prev-b.pdf
    // instead of misidentifying it as already loaded with stale blobA!
    {
      let onPrevBlobApplied = null;
      const prevEl = makeMockEl('object', { data: '/prev-a.pdf' }, 'http://www.w3.org/1999/xhtml', (k, v) => {
        if (k === 'data' && String(v).startsWith('blob:')) {
          onPrevBlobApplied?.(String(v));
        }
      });
      const aLoaded = new Promise((r) => {
        onPrevBlobApplied = r;
      });
      handle.scan(prevEl);
      const blobA = await aLoaded;
      assert.ok(blobA.startsWith(`blob:${swOrigin}/obj-`));

      // Now attach prevEl to a parent whose replaceChild throws on the /prev-b.pdf switch:
      let markPrevSwapDone;
      const prevSwapDone = new Promise((r) => {
        markPrevSwapDone = r;
      });
      const prevParent = {
        children: [prevEl],
        shouldThrow: true,
        replaceChild(newChild, oldChild) {
          if (this.shouldThrow) {
            throw new Error('replaceChild boom on /prev-b.pdf');
          }
          const idx = this.children.indexOf(oldChild);
          if (idx >= 0) this.children[idx] = newChild;
          newChild.parentNode = this;
          oldChild.parentNode = null;
          oldChild.isConnected = false;
          markPrevSwapDone(newChild);
          return oldChild;
        },
      };
      prevEl.parentNode = prevParent;

      const fetchesBeforeFailB = fetchedUrls.filter((u) => u.endsWith('/prev-b.pdf')).length;
      const failBRevoked = new Promise((resolve) => {
        onNextRevoke = resolve;
      });
      prevEl.setAttribute('data', '/prev-b.pdf');
      moCallback([{ type: 'attributes', target: prevEl, attributeName: 'data' }]);
      await failBRevoked;
      assert.equal(
        fetchedUrls.filter((u) => u.endsWith('/prev-b.pdf')).length,
        fetchesBeforeFailB + 1,
        'initial /prev-b.pdf fetch must have run'
      );

      // Now allow replaceChild and retry /prev-b.pdf via attribute mutation:
      // MUST fetch /prev-b.pdf again and apply a fresh blobB (NOT re-apply stale blobA!).
      prevParent.shouldThrow = false;
      prevEl.setAttribute('data', '/prev-b.pdf');
      moCallback([{ type: 'attributes', target: prevEl, attributeName: 'data' }]);
      const swappedPrev = await prevSwapDone;
      await Promise.resolve();
      const blobB = swappedPrev.getAttribute('data');
      assert.notEqual(
        blobB,
        blobA,
        'A3-05: retrying /prev-b.pdf after replaceChild rollback must apply a fresh blob (not stale blobA)'
      );
      assert.equal(
        fetchedUrls.filter((u) => u.endsWith('/prev-b.pdf')).length,
        fetchesBeforeFailB + 2,
        'A3-05: entry.sourceUrl rollback must prevent false-positive same-URL short-circuit on retry'
      );

      // Deeper rollback check (blobSourceUrl across aborted intermediate fetch):
      // Load /inter-a.pdf -> start slow /inter-b.pdf -> switch to /inter-c.pdf (aborts /inter-b.pdf,
      // replaceChild throws) -> retry /inter-b.pdf MUST fetch /inter-b.pdf fresh (never reuse /inter-a.pdf blob!).
      let onInterApplied = null;
      const interEl = makeMockEl('object', { data: '/inter-a.pdf' }, 'http://www.w3.org/1999/xhtml', (k, v) => {
        if (k === 'data' && String(v).startsWith('blob:')) {
          onInterApplied?.(String(v));
        }
      });
      const interALoaded = new Promise((r) => {
        onInterApplied = r;
      });
      handle.scan(interEl);
      const interBlobA = await interALoaded;
      assert.ok(interBlobA.startsWith(`blob:${swOrigin}/obj-`));

      let markInterSwapDone;
      const interSwapDone = new Promise((r) => {
        markInterSwapDone = r;
      });
      const interParent = {
        children: [interEl],
        shouldThrow: true,
        replaceChild(newChild, oldChild) {
          if (this.shouldThrow) {
            throw new Error('replaceChild boom on /inter-c.pdf');
          }
          const idx = this.children.indexOf(oldChild);
          if (idx >= 0) this.children[idx] = newChild;
          newChild.parentNode = this;
          oldChild.parentNode = null;
          oldChild.isConnected = false;
          markInterSwapDone(newChild);
          return oldChild;
        },
      };
      interEl.parentNode = interParent;

      let interBSlowCount = 0;
      slowFetchHook = async (url, init) => {
        if (url.endsWith('/inter-b.pdf') && interBSlowCount === 0) {
          interBSlowCount++;
          await new Promise((_res, rej) => {
            init?.signal?.addEventListener('abort', () => rej(new DOMException('aborted', 'AbortError')), {
              once: true,
            });
          });
        }
      };
      try {
        interEl.setAttribute('data', '/inter-b.pdf');
        moCallback([{ type: 'attributes', target: interEl, attributeName: 'data' }]);
        await Promise.resolve();

        const interCRevoked = new Promise((resolve) => {
          onNextRevoke = resolve;
        });
        interEl.setAttribute('data', '/inter-c.pdf');
        moCallback([{ type: 'attributes', target: interEl, attributeName: 'data' }]);
        await interCRevoked;

        interParent.shouldThrow = false;
        const interBFetchesBefore = fetchedUrls.filter((u) => u.endsWith('/inter-b.pdf')).length;
        assert.equal(interBFetchesBefore, 1, 'initial slow /inter-b.pdf fetch must have started before abort');
        interEl.setAttribute('data', '/inter-b.pdf');
        moCallback([{ type: 'attributes', target: interEl, attributeName: 'data' }]);
        const swappedInter = await interSwapDone;
        await Promise.resolve();
        const interBlobB = swappedInter.getAttribute('data');
        assert.notEqual(
          interBlobB,
          interBlobA,
          'A3-05: aborted /inter-b.pdf -> throwing /inter-c.pdf rollback must NOT misidentify /inter-b.pdf as loaded with stale /inter-a.pdf blob'
        );
        assert.equal(
          fetchedUrls.filter((u) => u.endsWith('/inter-b.pdf')).length,
          interBFetchesBefore + 1,
          'A3-05: retrying /inter-b.pdf after aborted intermediate fetch + throwing /inter-c.pdf must re-fetch /inter-b.pdf'
        );
      } finally {
        slowFetchHook = null;
      }
    }

    // cleanupAll must revoke ALL live migrated blobs cleanly:
    handle.cleanupAll();
    assert.equal(handle.getActiveBlobCount(), 0);
    assert.equal(handle.getLiveBlobBytes(), 0);
    assert.equal(revokedBlobs.length, createdBlobs.length, 'all created blob URLs must be revoked cleanly');
  } finally {
    handle?.cleanupAll();
    if (origDoc) Object.defineProperty(globalThis, 'document', origDoc);
    else delete globalThis.document;
    if (origWin === undefined) delete globalThis.window;
    else globalThis.window = origWin;
    if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
    else delete globalThis.location;
    if (origMO) Object.defineProperty(globalThis, 'MutationObserver', origMO);
    else delete globalThis.MutationObserver;
    if (origObjCtor) Object.defineProperty(globalThis, 'HTMLObjectElement', origObjCtor);
    else delete globalThis.HTMLObjectElement;
    if (origEmbCtor) Object.defineProperty(globalThis, 'HTMLEmbedElement', origEmbCtor);
    else delete globalThis.HTMLEmbedElement;
    if (origElCtor) Object.defineProperty(globalThis, 'Element', origElCtor);
    else delete globalThis.Element;
  }
});

test('A3-09: postCookieMutationToSW FIFO serialization, applied:false retention & HTTPS secure attribute retention', async () => {
  const origWin = globalThis.window;
  const origDoc = Object.getOwnPropertyDescriptor(globalThis, 'document');
  const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');

  const runScenario = async (isSecureTarget) => {
    const fakeDoc = {};
    const fakeWin = {
      document: fakeDoc,
      cookieStore: undefined,
      addEventListener() {},
      removeEventListener() {},
    };
    globalThis.window = fakeWin;
    Object.defineProperty(globalThis, 'document', { configurable: true, value: fakeDoc });
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: {
        origin: 'https://sbx-a309.sandbox.example',
        hostname: 'sbx-a309.sandbox.example',
        protocol: 'https:',
        pathname: '/',
        href: 'https://sbx-a309.sandbox.example/',
      },
    });

    const posted = [];
    let onPostWaiter = null;
    const waitPostedCount = (n) =>
      posted.length >= n
        ? Promise.resolve()
        : new Promise((r) => {
            onPostWaiter = { n, r };
          });
    let controller = null;
    let resolveReady;
    const readyPromise = new Promise((r) => {
      resolveReady = r;
    });
    const mockSw = {
      postMessage(msg, transfer) {
        posted.push({ msg, ackPort: transfer?.[0] || null });
        if (onPostWaiter && posted.length >= onPostWaiter.n) {
          const w = onPostWaiter;
          onPostWaiter = null;
          w.r();
        }
      },
    };
    const swHandle = {
      getController: () => controller,
      getReady: () => readyPromise,
      addMessageListener: () => {},
    };

    const state = cookiePatchMod.installCookiePatch(
      {
        nodeId: 'n1',
        portalOrigin: 'https://portal.example',
        backendOrigin: isSecureTarget ? 'https://192.0.2.1:8443' : 'http://192.0.2.1:8080',
        cookieSecureContext: isSecureTarget,
        initCookies: [{ op: 'set', name: 'sec_tok', value: 'orig', path: '/', secure: true }],
      },
      swHandle,
      () => {}
    );

    return { fakeWin, fakeDoc, state, posted, waitPostedCount, setController: (c) => (controller = c), resolveReady, mockSw };
  };

  try {
    // 1. HTTPS secure context: serialization, applied:false rollback/retention, and Secure flag retention:
    const s1 = await runScenario(true);

    // Mutation #1 runs while getController() === null -> queues behind swPostQueue awaiting getReady():
    s1.fakeDoc.cookie = 'm1=v1; Path=/';
    // Controller appears BEFORE getReady() resolves!
    s1.setController(s1.mockSw);
    // Mutation #2 MUST serialize behind Mutation #1 on swPostQueue (not overtake synchronously!):
    s1.fakeDoc.cookie = 'm2=v2; Path=/';
    assert.equal(s1.posted.length, 0, 'A3-09: mutation #2 must wait behind in-flight swPostQueue instead of overtaking #1');

    // Overwrite existing secure cookie WITHOUT specifying Secure attribute -> MUST retain secure: true!
    s1.fakeDoc.cookie = 'sec_tok=updated; Path=/';

    const allThreePosted = s1.waitPostedCount(3);
    s1.resolveReady({ active: s1.mockSw });
    await allThreePosted;

    assert.equal(s1.posted.length, 3);
    assert.deepEqual(
      s1.posted.map((p) => [p.msg.seq, p.msg.mutations[0].name]),
      [
        [1, 'm1'],
        [2, 'm2'],
        [3, 'sec_tok'],
      ],
      'A3-09: postCookieMutationToSW must preserve strict FIFO sequence order'
    );
    assert.equal(
      s1.posted[2].msg.mutations[0].secure,
      true,
      'A3-09: overwriting existing Secure cookie on HTTPS target without Secure attr must retain secure: true'
    );
    const storedSec = await s1.fakeWin.cookieStore.get('sec_tok');
    assert.equal(storedSec?.value, 'updated');
    assert.equal(storedSec?.secure, true);

    // Reply applied:false for seq 1 (must stay in unsyncedMuts!) and applied:true for seq 2 & 3 (must be pruned!):
    s1.posted[0].ackPort.postMessage({ applied: false });
    s1.posted[1].ackPort.postMessage({ applied: true });
    s1.posted[2].ackPort.postMessage({ ok: true });
    // MessagePort messages deliver on the macrotask queue; flush with a paired MessageChannel fence:
    await new Promise((resolve) => {
      const fence = new MessageChannel();
      fence.port1.onmessage = () => {
        fence.port1.close();
        fence.port2.close();
        resolve();
      };
      fence.port2.postMessage(null);
    });
    const remaining = s1.state.getUnsyncedMutationsPayload().list;
    assert.deepEqual(
      remaining.map((m) => m.name),
      ['m1'],
      'A3-09: applied:false must retain mutation in unsyncedMuts while applied:true/ok prunes it'
    );
    for (const p of s1.posted) p.ackPort?.close();

    // 2. Non-secure target context: overwriting existing secure:true cookie MUST be rejected:
    const s2 = await runScenario(false);
    s2.setController(s2.mockSw);
    s2.fakeDoc.cookie = 'sec_tok=downgraded; Path=/';
    assert.equal(s2.posted.length, 0, 'A3-09: non-secure context must refuse overwriting Secure cookie');
    assert.equal((await s2.fakeWin.cookieStore.get('sec_tok'))?.value, 'orig');
  } finally {
    if (origWin === undefined) delete globalThis.window;
    else globalThis.window = origWin;
    if (origDoc) Object.defineProperty(globalThis, 'document', origDoc);
    else delete globalThis.document;
    if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
    else delete globalThis.location;
  }
});
