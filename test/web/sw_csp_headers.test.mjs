import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop, flushMicrotasks, waitForCondition } from './_helpers.mjs';

const [
  htmlMod,
  urlMod,
  fetchMod,
  sessionRegMod,
  decompMod,
  portalBridgeMod,
  frameMod,
  tlvMod,
] = await Promise.all([
  loadTsModule('web/src/sw/html_injector.ts'),
  loadTsModule('web/src/shared/url_rewrite.ts'),
  loadTsModule('web/src/sw/fetch_router.ts'),
  loadTsModule('web/src/sw/session_registry.ts'),
  loadTsModule('web/src/sw/decompress_pipeline.ts'),
  loadTsModule('web/src/portal/core/bridge.ts'),
  loadTsModule('web/src/protocol/frame.ts'),
  loadTsModule('web/src/protocol/tlv.ts'),
]);
test('fetch_router H-16/M-25: CSP directive rewriter preserves upstream CSP, extracts nonce, strips transformed ETag & checks multi Content-Encoding', () => {
  // Two CSP headers — first has `sandbox` (preserved verbatim), second is rewritten (preserving directives).
  const { headers, preserveFileSandboxCSP } = fetchMod.buildSafeResponseHeaders(
    [
      { name: 'content-security-policy', value: "SANDBOX; default-src 'none'" },
      { name: 'content-security-policy', value: "default-src 'self'; object-src 'none'; report-to sandbox" },
      { name: 'content-disposition', value: 'attachment; filename="年度财务报告 2026.pdf"' },
      { name: 'x-emoji-note', value: 'Hello 🚀 世界!' },
      { name: 'service-worker-allowed', value: '/' },
      { name: 'x-p2p-cookie-delta', value: 'eyJ0ZXN0IjoxfQ' },
      { name: 'etag', value: '"strong-123"' },
    ],
    { stripContentLength: true, stripContentEncoding: false, backendOrigin: 'http://app.local' }
  );

  assert.equal(preserveFileSandboxCSP, true);
  assert.ok(headers.get('content-security-policy')?.includes("SANDBOX; default-src 'none'"));
  assert.ok(headers.get('content-security-policy')?.includes("object-src 'none'"), 'H-16: upstream CSP directives must be preserved');
  assert.equal(headers.get('etag'), null, 'M-25: strong ETag must be stripped when response body is transformed');
  assert.equal(headers.get('service-worker-allowed'), null, 'service-worker-allowed must be stripped');
  assert.equal(headers.get('x-p2p-cookie-delta'), null, 'internal cookie delta header must be stripped');
  const emojiRaw = headers.get('x-emoji-note');
  assert.equal(
    emojiRaw,
    'Hello \u00f0\u009f\u009a\u0080 \u00e4\u00b8\u0096\u00e7\u0095\u008c!',
    'R-01: non-ASCII response header must round-trip as exact UTF-8 Fetch ByteString'
  );
  const emojiBytes = Uint8Array.from(emojiRaw, (c) => c.charCodeAt(0));
  assert.equal(new TextDecoder().decode(emojiBytes), 'Hello 🚀 世界!');

  // H-16: rewriteUpstreamCsp extracts nonce, maps backendOrigin -> 'self', strips frame-ancestors!
  const rewritten = fetchMod.rewriteUpstreamCsp(
    "default-src 'none'; script-src 'nonce-secret99' 'strict-dynamic'; connect-src http://app.local ws://app.local; frame-ancestors https://old.example",
    { swOrigin: 'https://sbx-1.sandbox.example', backendOrigin: 'http://app.local' }
  );
  assert.equal(rewritten.scriptNonce, 'secret99');
  assert.ok(!rewritten.policy.includes('frame-ancestors'), 'upstream frame-ancestors must be replaced');
  assert.ok(rewritten.policy.includes("connect-src 'self'"), 'backendOrigin must rewrite to self');
  assert.ok(rewritten.policy.includes("'nonce-secret99'"), 'nonce must be preserved');

  // M-25: Multi-header Content-Encoding detection!
  assert.equal(fetchMod.hasUndecodedContentEncoding(['gzip'], true), false);
  assert.equal(fetchMod.hasUndecodedContentEncoding(['gzip', 'br'], true), true);
  assert.equal(fetchMod.hasUndecodedContentEncoding(['br, gzip'], true), true);
  assert.equal(fetchMod.hasUndecodedContentEncoding(['identity'], false), false);
  assert.equal(fetchMod.hasUndecodedContentEncoding(['br'], false), true);
  // HTTP whitespace only (ASCII): NBSP U+00A0 must NOT be trimmed to masquerade as identity/gzip!
  assert.equal(fetchMod.hasUndecodedContentEncoding(['\u00a0identity'], false), true);
  assert.equal(fetchMod.hasUndecodedContentEncoding(['\u00a0gzip'], true), true);
  assert.equal(fetchMod.hasUndecodedContentEncoding(['gzip\u00a0'], true), true);
  assert.equal(fetchMod.hasUndecodedContentEncoding(['\t gzip \t'], true), false);

  // Negative test: `report-to sandbox` must not be mistaken for a `sandbox` directive.
  assert.equal(fetchMod.hasSandboxCspDirective("default-src 'self'; report-to sandbox"), false);
  assert.equal(fetchMod.hasSandboxCspDirective("img-src https://sandbox.example"), false);
  assert.equal(fetchMod.hasSandboxCspDirective("default-src 'none'; sandbox allow-downloads"), true);

  // Tier 2 sameSiteMode emits Origin-Agent-Cluster: ?1 and strips any upstream origin-agent-cluster: ?0!
  const oacRes = fetchMod.buildSafeResponseHeaders(
    [
      { name: 'content-type', value: 'text/html' },
      { name: 'origin-agent-cluster', value: '?0' },
    ],
    { stripContentLength: false, originAgentCluster: true }
  );
  assert.equal(oacRes.headers.get('origin-agent-cluster'), '?1');

  const noOacRes = fetchMod.buildSafeResponseHeaders(
    [{ name: 'origin-agent-cluster', value: '?0' }],
    { stripContentLength: false, originAgentCluster: false }
  );
  assert.equal(noOacRes.headers.get('origin-agent-cluster'), null, 'upstream origin-agent-cluster must be stripped');
});

test('Accept-Language synthesis & TargetSubpath initial path alignment (positive + negative)', async () => {
  const langMod = await loadTsModule('web/src/shared/accept_language.ts');
  const fetchMod = await loadTsModule('web/src/sw/fetch_router.ts');
  const cfgMod = await loadTsModule('web/src/portal/core/config.ts');
  const authMod = await loadTsModule('web/src/portal/core/auth_client.ts');
  const frameMod = await loadTsModule('web/src/protocol/frame.ts');

  // 1. RFC 9110 Accept-Language synthesis + BCP 47 sanitization + cap at 10.
  assert.equal(
    langMod.buildAcceptLanguageHeader(['zh-CN', 'zh', 'en-US', 'en']),
    'zh-CN,zh;q=0.9,en-US;q=0.8,en;q=0.7'
  );
  assert.equal(langMod.buildAcceptLanguageHeader(['zh-CN']), 'zh-CN');
  assert.equal(langMod.buildAcceptLanguageHeader([], 'zh-CN'), 'zh-CN');
  assert.equal(
    langMod.buildAcceptLanguageHeader(['zh-CN', 'zh-cn', 'en-US']),
    'zh-CN,en-US;q=0.9',
    'case-insensitive duplicate tags must be deduplicated'
  );

  // Negative: CRLF/header-injection/malformed tags must be rejected Fail-Closed; >10 capped without q=0.0.
  assert.equal(
    langMod.buildAcceptLanguageHeader([
      'zh-CN\r\nX-Injected: 1',
      'en;q=0.1,evil',
      'bad tag',
      'a'.repeat(70),
      'ja-JP',
    ]),
    'ja-JP'
  );
  assert.equal(langMod.buildAcceptLanguageHeader(['\r\n', 'bad;tag'], ''), '');
  const twelve = Array.from({ length: 12 }, (_, i) => `en-${String(i + 1).padStart(2, '0')}`);
  const capped = langMod.buildAcceptLanguageHeader(twelve);
  assert.equal(capped.split(',').length, 10, 'Accept-Language list must be capped at 10 entries');
  assert.ok(capped.endsWith('en-10;q=0.1'), `10th entry must have q=0.1, got ${capped}`);
  assert.ok(!capped.includes('q=0.0'), 'must never emit q=0.0');

  // 2. SW collectRequestHeaders synthesizes Accept-Language when absent, NEVER overrides explicit header.
  const swOrigin = 'https://sbx-1.sandbox.example';
  const navReq = new Request(`${swOrigin}/`, { method: 'GET' });
  const collectedDefault = fetchMod.collectRequestHeaders(navReq, swOrigin, [], true, 'zh-CN,zh;q=0.9');
  assert.deepEqual(
    collectedDefault.headers.filter((h) => h.name === 'accept-language'),
    [{ name: 'accept-language', value: 'zh-CN,zh;q=0.9' }]
  );

  const explicitReq = new Request(`${swOrigin}/api`, {
    method: 'GET',
    headers: { 'Accept-Language': 'fr-FR,fr;q=0.9' },
  });
  const collectedExplicit = fetchMod.collectRequestHeaders(explicitReq, swOrigin, [], true, 'zh-CN,zh;q=0.9');
  assert.deepEqual(
    collectedExplicit.headers.filter((h) => h.name === 'accept-language'),
    [{ name: 'accept-language', value: 'fr-FR,fr;q=0.9' }],
    'explicit Accept-Language header set by application must NEVER be overwritten'
  );

  // 3. TargetSubpath normalization & initial path alignment (positive + negative).
  assert.equal(cfgMod.normalizeTargetSubpath('/openlist'), '/openlist');
  assert.equal(cfgMod.normalizeTargetSubpath('/openlist/'), '/openlist');
  assert.equal(cfgMod.normalizeTargetSubpath('/a/b/'), '/a/b');
  for (const badSub of [
    '',
    '/',
    'openlist',
    '//evil.example',
    '/\\evil.example',
    '/__p2p_gw__',
    '/__p2p_gw__/enter',
    '/openlist?x=1',
    '/openlist#frag',
    '/openlist\r\nX:1',
    '/openlist/..',
  ]) {
    assert.equal(
      cfgMod.normalizeTargetSubpath(badSub),
      '',
      `malicious/empty targetSubpath ${JSON.stringify(badSub)} must fail closed`
    );
  }

  assert.equal(cfgMod.resolveInitialAppPath('/', '/openlist'), '/openlist/');
  assert.equal(cfgMod.resolveInitialAppPath('/?tab=1#top', '/openlist'), '/openlist/?tab=1#top');
  assert.equal(cfgMod.resolveInitialAppPath('/openlist', '/openlist'), '/openlist');
  assert.equal(cfgMod.resolveInitialAppPath('/openlist/', '/openlist'), '/openlist/');
  assert.equal(
    cfgMod.resolveInitialAppPath('/openlist/login?redirect=%2Fopenlist%2F', '/openlist'),
    '/openlist/login?redirect=%2Fopenlist%2F'
  );
  assert.equal(
    cfgMod.resolveInitialAppPath('/docs', '/openlist'),
    '/openlist/docs',
    'capability share link ?path=/docs must compose cleanly under targetSubpath'
  );
  assert.equal(
    cfgMod.resolveInitialAppPath('/openlist2/a', '/openlist'),
    '/openlist/openlist2/a',
    'must enforce literal slash segment boundary'
  );
  assert.equal(
    cfgMod.resolveInitialAppPath('/openlist%2Fsecret', '/openlist'),
    '/openlist/openlist%2Fsecret',
    'negative: %2F must never satisfy targetSubpath boundary'
  );
  assert.equal(
    cfgMod.resolveInitialAppPath('/../admin', '/openlist'),
    '/openlist/admin',
    'negative: dot-segment traversal must stay confined under targetSubpath'
  );
  assert.equal(
    cfgMod.resolveInitialAppPath('/', '//evil.example'),
    '/',
    'negative: protocol-relative targetSubpath must fail closed to /'
  );
  assert.equal(cfgMod.resolveInitialAppPath('/custom?a=1', ''), '/custom?a=1');

  // 4. AuthClient propagates valid meta.targetSubpath and rejects malicious values Fail-Closed.
  for (const tc of [
    { raw: '/openlist', want: '/openlist' },
    { raw: '//evil.example/steal', want: undefined },
    { raw: '/__p2p_gw__/bridge.html', want: undefined },
  ]) {
    let authedInfo = null;
    const sent = [];
    const mockMux = {
      setMaxMessageSize() {},
      sendControlFrame(type, payload) {
        sent.push({ type, payload });
      },
    };
    const ac = new authMod.AuthClient('subnode', 'https://portal.example.com', false, '', '', {
      onStatus() {},
      onLog() {},
      onAuthRequired() {},
      onAuthFailed(code, msg) {
        throw new Error(`unexpected auth failure: ${code} ${msg}`);
      },
      onFatalSecurityError(reason) {
        throw new Error(`unexpected fatal security error: ${reason}`);
      },
      onAuthenticated(info) {
        authedInfo = info;
      },
    });
    const gen = ac.beginChannel({
      mux: mockMux,
      offerDesc: { fp: 'a'.repeat(64) },
      answerDesc: { fp: 'b'.repeat(64) },
      visitorNonce: 'n'.repeat(32),
      agentPkB64: 'pk',
      verifiedPkHash: '',
      verifiedKeyStatus: 'tofu_matched',
    });
    const enc = new TextEncoder();
    await ac.handleControlFrame(gen, {
      streamId: 0,
      type: frameMod.FrameType.AUTH_CHALLENGE,
      flags: 0,
      payload: enc.encode(JSON.stringify({ agent_nonce: 'anonce-1234', auth_methods: ['public'] })),
    });
    await ac.handleControlFrame(gen, {
      streamId: 0,
      type: frameMod.FrameType.AUTH_RESULT,
      flags: 0,
      payload: enc.encode(
        JSON.stringify({
          ok: true,
          role: 'public',
          meta: {
            nodeId: 'subnode',
            backendOrigin: 'http://subnode.internal',
            targetSubpath: tc.raw,
          },
        })
      ),
    });
    assert.ok(authedInfo, 'expected authentication to succeed');
    assert.equal(authedInfo.meta.targetSubpath, tc.want);
  }
});

test('Round 7 regressions: WebDAV Destination, User-Agent synthesis, Firefox/WebKit form POST, Gecko keepalive & RFC 5987 download fallback', async () => {
  const urlMod = await loadTsModule('web/src/shared/url_rewrite.ts');
  const langMod = await loadTsModule('web/src/shared/accept_language.ts');
  const htmlMod = await loadTsModule('web/src/sw/html_injector.ts');
  const fetchRouterMod = await loadTsModule('web/src/sw/fetch_router.ts');
  const sessionRegMod = await loadTsModule('web/src/sw/session_registry.ts');
  const navPatchMod = await loadTsModule('web/src/patch/nav_patch.ts');
  const fetchXhrMod = await loadTsModule('web/src/patch/fetch_xhr_patch.ts');
  const portalBridgeMod = await loadTsModule('web/src/portal/core/bridge.ts');
  const tlvMod = await loadTsModule('web/src/protocol/tlv.ts');

  const portalOrigin = 'https://portal.example';
  const swOrigin = 'https://sbx-r7.sandbox.example';
  const backendOrigin = 'http://192.0.2.25:8080';

  // --- 1. BUG-01: RFC 4918 WebDAV Destination rewriting (positive + negative) ---
  {
    assert.equal(
      urlMod.rewriteSameOriginDestinationHeader(
        `${swOrigin}/dav/a%2Fb/c..d?keep=1&raw=%2f`,
        swOrigin,
        backendOrigin
      ),
      `${backendOrigin}/dav/a%2Fb/c..d?keep=1&raw=%2f`,
      'BUG-01: exact swOrigin absolute Destination must rewrite authority while preserving raw path & query'
    );
    assert.equal(
      urlMod.rewriteSameOriginDestinationHeader(`${swOrigin}/dav/lone?`, swOrigin, backendOrigin),
      `${backendOrigin}/dav/lone?`,
      'BUG-01: must preserve lone trailing ?'
    );
    assert.equal(
      urlMod.rewriteSameOriginDestinationHeader(swOrigin, swOrigin, backendOrigin),
      `${backendOrigin}/`,
      'BUG-01: bare swOrigin Destination normalizes empty path to /'
    );
    assert.equal(
      urlMod.rewriteSameOriginDestinationHeader(
        '//sbx-r7.sandbox.example/dav/proto-rel%2Ffile',
        swOrigin,
        backendOrigin
      ),
      `${backendOrigin}/dav/proto-rel%2Ffile`,
      'BUG-01: protocol-relative exact swOrigin Destination must rewrite authority'
    );
    // Relative & adversarial/cross-origin destinations MUST stay verbatim (never rewritten!).
    for (const unchanged of [
      '/dav/relative/path',
      'https://evil.example/dav/target',
      'https://sbx-r7.sandbox.example.evil/dav/prefix-spoof',
      'http://sbx-r7.sandbox.example/dav/wrong-scheme',
      'https://sbx-r7.sandbox.example:8443/dav/wrong-port',
      'https://user:pass@sbx-r7.sandbox.example/dav/userinfo',
      'https://sbx-r7.sandbox.example\\@evil.example/dav/bs',
      '///sbx-r7.sandbox.example/dav/triple-slash',
      '//\\sbx-r7.sandbox.example/dav/bs-rel',
      `${swOrigin}/dav/ctl\r\nX-Inject: 1`,
      'ftp://sbx-r7.sandbox.example/dav/ftp',
    ]) {
      assert.equal(
        urlMod.rewriteSameOriginDestinationHeader(unchanged, swOrigin, backendOrigin),
        unchanged,
        `BUG-01 negative: must NOT rewrite ${JSON.stringify(unchanged)}`
      );
    }

    // collectRequestHeaders rewrites Destination ONLY when sameOriginClient === true && backendOrigin is set.
    const davReq = {
      method: 'MOVE',
      mode: 'cors',
      destination: '',
      credentials: 'same-origin',
      referrer: `${swOrigin}/dav/`,
      headers: new Headers({ Destination: `${swOrigin}/dav/dest%2F1.txt` }),
    };
    const sameCol = fetchRouterMod.collectRequestHeaders(
      davReq,
      swOrigin,
      [],
      true,
      'en-US',
      false,
      backendOrigin,
      'TestUA/1.0'
    );
    const sameMap = Object.fromEntries(sameCol.headers.map((h) => [h.name, h.value]));
    assert.equal(sameMap.destination, `${backendOrigin}/dav/dest%2F1.txt`);

    const crossCol = fetchRouterMod.collectRequestHeaders(
      davReq,
      swOrigin,
      [],
      false,
      'en-US',
      false,
      backendOrigin,
      'TestUA/1.0'
    );
    const crossMap = Object.fromEntries(crossCol.headers.map((h) => [h.name, h.value]));
    assert.equal(
      crossMap.destination,
      `${swOrigin}/dav/dest%2F1.txt`,
      'BUG-01 negative: cross-origin client must NOT rewrite Destination'
    );
  }

  // --- 2. BUG-02: User-Agent synthesis across SW HTTP/Worker & Portal WS handshake ---
  {
    assert.equal(
      langMod.buildUserAgentHeader('  Mozilla/5.0\r\n\x00(Gecko)\x7f  '),
      'Mozilla/5.0(Gecko)',
      'BUG-02: buildUserAgentHeader must strip ASCII CTLs and trim'
    );
    assert.equal(
      langMod.buildUserAgentHeader('Mozilla/5.0 (设备\u0085😀) Gecko/20100101'),
      'Mozilla/5.0 () Gecko/20100101',
      'P2-2: buildUserAgentHeader must strip non-ASCII, C1 controls, and UTF-16 surrogates'
    );
    assert.equal(langMod.buildUserAgentHeader('A'.repeat(2000)).length, 1024);
    assert.equal(langMod.buildUserAgentHeader('   \r\n\t  '), '');

    const noUaReq = {
      method: 'GET',
      mode: 'same-origin',
      destination: 'worker',
      credentials: 'same-origin',
      referrer: `${swOrigin}/`,
      headers: new Headers(),
    };
    const synthMap = Object.fromEntries(
      fetchRouterMod
        .collectRequestHeaders(
          noUaReq,
          swOrigin,
          [],
          true,
          'en-US',
          false,
          backendOrigin,
          'Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0'
        )
        .headers.map((h) => [h.name, h.value])
    );
    assert.equal(
      synthMap['user-agent'],
      'Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0'
    );

    const explicitUaReq = {
      ...noUaReq,
      headers: new Headers({ 'User-Agent': 'CustomApp/2.0' }),
    };
    const explicitMap = Object.fromEntries(
      fetchRouterMod
        .collectRequestHeaders(
          explicitUaReq,
          swOrigin,
          [],
          true,
          'en-US',
          false,
          backendOrigin,
          'Mozilla/5.0 Fallback'
        )
        .headers.map((h) => [h.name, h.value])
    );
    assert.equal(explicitMap['user-agent'], 'CustomApp/2.0', 'BUG-02: must never overwrite explicit User-Agent');

    // TunnelBridge.handleWsOpen attaches sanitized user-agent from navigator.userAgent.
    const capturedWsTlvs = [];
    const bridge = new portalBridgeMod.TunnelBridge({});
    const wsPortCh = new MessageChannel();
    const origNav = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: {
        userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X) AppleWebKit/605.1.15 Safari/605.1.15',
        languages: ['en-US'],
        language: 'en-US',
      },
    });
    try {
      const resp101 = tlvMod.encodeResponseHeaders({ status: 101, headers: [] });
      bridge.setContext(
        {
          isClosed: false,
          async openWSStream(rawTlv) {
            capturedWsTlvs.push(tlvMod.decodeRequestHeaders(rawTlv));
            return {
              isClosed: false,
              async waitResponseHeaders() { return resp101; },
              onMessage() {},
              onClose() {},
              onReset() {},
              sendMessage() {},
              close() {},
              reset() {},
            };
          },
        },
        swOrigin,
        { nodeId: 'r7', backendOrigin },
        null
      );
      await bridge.handleWsOpen(
        { type: 'TUNNEL_WS_OPEN', wsId: 'ws-ua-1', target: '/ws', protocols: [] },
        wsPortCh.port2
      );
      assert.equal(capturedWsTlvs.length, 1);
      const wsUa = capturedWsTlvs[0].headers.find((h) => h.name === 'user-agent')?.value;
      assert.equal(wsUa, 'Mozilla/5.0 (Macintosh; Intel Mac OS X) AppleWebKit/605.1.15 Safari/605.1.15');
    } finally {
      if (origNav) Object.defineProperty(globalThis, 'navigator', origNav);
      wsPortCh.port1.close();
      wsPortCh.port2.close();
      bridge.destroy();
    }
  }

  // --- 3. BUG-03: Firefox/WebKit native <form method="POST"> + anti-CSRF gate + nav_patch ---
  {
    const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const ch = new MessageChannel();
    try {
      reg.attachPort('tab-r7', portalOrigin, { nodeId: 'r7', backendOrigin }, ch.port1);
      reg.bindClient('root-1', 'tab-r7', true);
      reg.bindClient('child-1', 'tab-r7', false);

      // (a) Negative (P1-1 Fail-Closed intact): missing Origin + Sec-Fetch-Site + referrer => 0ms null!
      reg.registerChildNavExpectation('root-1', '/submit', 'POST', true);
      const t0 = Date.now();
      const noProof = await reg.waitForChildNavExpectation('/submit', 'POST', '', swOrigin, '', '', 120);
      assert.equal(noProof, null, 'BUG-03 negative: POST with zero same-origin proof MUST fail closed');
      assert.ok(Date.now() - t0 < 50, 'BUG-03 negative: proof-less POST must reject in 0ms without waiting');

      // (b) Negative: cross-site / same-site / Origin: null / foreign or gateway referrer => 0ms null!
      for (const [ref, site, orig] of [
        [`${swOrigin}/form`, 'cross-site', ''],
        [`${swOrigin}/form`, 'same-site', ''],
        [`${swOrigin}/form`, '', 'null'],
        [`${swOrigin}/form`, '', 'https://evil.example'],
        ['https://evil.example/csrf', '', ''],
        [`${swOrigin}/__p2p_gw__/bridge.html`, '', ''],
      ]) {
        const res = await reg.waitForChildNavExpectation('/submit', 'POST', ref, swOrigin, site, orig, 120);
        assert.equal(res, null, `BUG-03 negative: must reject (${ref}, ${site}, ${orig})`);
      }

      // (c) Positive: Firefox/WebKit same-frame POST (empty Origin & Sec-Fetch-Site, valid same-origin referrer)
      //     consumes the expectation with isRoot === true!
      const ffSameFrame = reg.consumeChildNavExpectationWithMeta('/submit', 'POST', `${swOrigin}/login`, swOrigin, '', '');
      assert.ok(ffSameFrame, 'BUG-03: Firefox/WebKit same-frame POST with same-origin referrer must succeed');
      assert.equal(ffSameFrame.session.tabId, 'tab-r7');
      assert.equal(ffSameFrame.isRoot, true, 'same-frame POST from rootClientId must preserve isRoot = true');

      // (d) Negative (Root-hijack prevention): nested child iframe spoofing sameFrame: true gets isRoot === false!
      reg.registerChildNavExpectation('child-1', '/nested-post', 'POST', true);
      const childSpoof = reg.consumeChildNavExpectationWithMeta('/nested-post', 'POST', `${swOrigin}/frame`, swOrigin, '', '');
      assert.ok(childSpoof);
      assert.equal(childSpoof.isRoot, false, 'BUG-03 security: nested child iframe MUST NEVER gain isRoot = true');

      // (e) Positive: Async IPC race — FetchEvent arrives BEFORE SW_EXPECT_CHILD_NAV; waiter wakes on registration!
      const waiterPromise = reg.waitForChildNavExpectation('/race-post', 'POST', `${swOrigin}/form`, swOrigin, '', '', 200);
      setTimeout(() => {
        reg.registerChildNavExpectation('root-1', '/race-post', 'POST', true);
      }, 20);
      const raceMatch = await waiterPromise;
      assert.ok(raceMatch, 'BUG-03: waiter must wake when SW_EXPECT_CHILD_NAV arrives 20ms later');
      assert.equal(raceMatch.isRoot, true);

      // (e2) Positive & Negative (CI #91): no-referrer dynamic child iframe GET FetchEvent racing ahead of
      //      SW_EXPECT_CHILD_NAV wakes cleanly with isRoot: false, while cross-site/same-site GET rejects in 0ms!
      const getRacePromise = reg.waitForChildNavExpectation('/inner.html?dyn=1', 'GET', '', swOrigin, '', '', 200);
      setTimeout(() => {
        reg.registerChildNavExpectation('root-1', '/inner.html?dyn=1', 'GET', false);
      }, 20);
      const getRaceMatch = await getRacePromise;
      assert.ok(getRaceMatch, 'CI #91: GET no-referrer waiter must wake when SW_EXPECT_CHILD_NAV arrives 20ms later');
      assert.equal(getRaceMatch.isRoot, false);
      const tCrossGet = Date.now();
      assert.equal(
        await reg.waitForChildNavExpectation('/inner.html?dyn=1', 'GET', '', swOrigin, 'cross-site', '', 200),
        null,
        'CI #91 negative: cross-site GET must reject immediately'
      );
      assert.equal(
        await reg.waitForChildNavExpectation('/inner.html?dyn=1', 'GET', '', swOrigin, 'same-site', '', 200),
        null,
        'CI #91 negative: same-site GET must reject immediately'
      );
      assert.ok(Date.now() - tCrossGet < 50, 'CI #91 negative: cross-site/same-site GET must reject in 0ms without waiting');

      // (e3) Adversarial P2: saturating GET no-referrer read waiter bucket (16) MUST NOT starve a proven same-origin POST waiter!
      const readFlood = [];
      for (let i = 0; i < 18; i++) {
        readFlood.push(reg.waitForChildNavExpectation(`/probe-${i}`, 'GET', '', swOrigin, '', '', 80));
      }
      const postUnderFlood = reg.waitForChildNavExpectation('/post-under-flood', 'POST', `${swOrigin}/form`, swOrigin, '', '', 200);
      setTimeout(() => {
        reg.registerChildNavExpectation('root-1', '/post-under-flood', 'POST', true);
      }, 15);
      const postFloodMatch = await postUnderFlood;
      assert.ok(postFloodMatch && postFloodMatch.isRoot === true, 'P2: proof-less GET waiters must NEVER starve proven POST waiters');
      // 17th/18th GET probes above cap (16) must fail closed immediately as null; remaining time out cleanly to null.
      const floodResults = await Promise.all(readFlood);
      assert.ok(floodResults.every((r) => r === null));

      // (f) Negative: Valid same-origin referrer with NO matching expectation times out cleanly to null!
      const miss = await reg.waitForChildNavExpectation('/unregistered', 'POST', `${swOrigin}/form`, swOrigin, '', '', 35);
      assert.equal(miss, null, 'BUG-03 negative: unregistered POST must fail closed after timeout');

      // (g) Post-redirect root nav arming on engines without replacesClientId (Firefox/WebKit):
      //     A3-01: armPostRedirectRootNav is strictly path-bound (`expectRedirectTarget`)!
      //     Hop 1 binds 'hop1-302' as root (moving 'root-2' into prevRootClientId) and arms post-redirect nav;
      //     Hop 2 arriving with departing clientId='root-2', rotated resultingClientId='root-3', and matching target MUST promote rootClientId!
      reg.bindClient('root-2', 'tab-r7', true);
      reg.bindClient('hop1-302', 'tab-r7', true);
      reg.armPostRedirectRootNav('tab-r7', '/after-302');
      // Negative: mismatched target path must fail closed and NOT promote rootClientId!
      const wrongTargetSess = reg.getBoundSession('root-2', 'root-wrong', '', true, Date.now(), '/wrong-target');
      assert.ok(wrongTargetSess);
      assert.equal(wrongTargetSess.rootClientId, 'hop1-302', 'A3-01: mismatched redirect target must NOT promote rootClientId');
      // Re-arm for exact target match:
      reg.armPostRedirectRootNav('tab-r7', '/after-302');
      const postRedirSess = reg.getBoundSession('root-2', 'root-3', '', true, Date.now(), '/after-302');
      assert.ok(postRedirSess, 'P2-1: departing prevRootClientId must promote rotated resultingClientId after 3xx');
      assert.equal(postRedirSess.rootClientId, 'root-3');
      // Path 2: engine passes empty clientId on redirect hop -> consumeExpectedRootNav resolves tab ONLY for matching target!
      reg.armPostRedirectRootNav('tab-r7', '/redir-hop-2?ok=1');
      assert.equal(reg.consumeExpectedRootNav('/other-path'), null, 'A3-01: consumeExpectedRootNav must reject mismatched redirect target');
      const consumedRedir = reg.consumeExpectedRootNav('/redir-hop-2?ok=1');
      assert.ok(consumedRedir && consumedRedir.tabId === 'tab-r7', 'BUG-03: consumeExpectedRootNav must resolve empty-clientId redirect hop for exact target');

      // P2-1: clearChildNavExpectation returns `{ isRoot }` so bound-clientId same-frame POST promotes resultingClientId
      //       on engines without replacesClientId (while child iframe returns `{ isRoot: false }`).
      reg.registerChildNavExpectation('root-3', '/bound-root-post', 'POST', true);
      const clearedRoot = reg.clearChildNavExpectation('tab-r7', '/bound-root-post', 'POST');
      assert.deepEqual(clearedRoot, { isRoot: true });
      reg.registerChildNavExpectation('child-1', '/bound-child-post', 'POST', true);
      const clearedChild = reg.clearChildNavExpectation('tab-r7', '/bound-child-post', 'POST');
      assert.deepEqual(clearedChild, { isRoot: false });

      // On Chromium (engineSupportsReplacesClientId === true), armPostRedirectRootNav is a no-op.
      reg.getBoundSession('root-3', 'root-4', 'root-3', true); // flips engineSupportsReplacesClientId = true
      reg.armPostRedirectRootNav('tab-r7', '/noop-chromium');
      assert.equal(reg.consumeExpectedRootNav('/noop-chromium'), null);
    } finally {
      ch.port1.close();
      ch.port2.close();
    }

    // (h) nav_patch.ts: window bubble-phase submit, preventDefault respected, no double-submit, form.submit() hooked!
    const winListeners = new Map();
    const postedToSw = [];
    const origWin = globalThis.window;
    const origDoc = globalThis.document;
    const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    const origHistory = globalThis.history;
    const origAnchor = globalThis.HTMLAnchorElement;
    const origForm = globalThis.HTMLFormElement;

    class MockForm {
      constructor(attrs) {
        this.tagName = 'FORM';
        this._attrs = { ...attrs };
        this.nativeSubmitted = 0;
      }
      getAttribute(n) { return Object.prototype.hasOwnProperty.call(this._attrs, n) ? this._attrs[n] : null; }
      setAttribute(n, v) { this._attrs[n] = String(v); }
      submit() { this.nativeSubmitted++; }
    }
    let mockBaseTarget = '';
    const fakeParent = {};
    const fakeWin = {
      parent: fakeParent,
      top: fakeParent,
      open: () => null,
      addEventListener: (type, fn, capture) => {
        winListeners.set(`${type}:${Boolean(capture)}`, fn);
      },
      removeEventListener() {},
    };
    const fakeDoc = {
      baseURI: `${swOrigin}/`,
      addEventListener() {},
      removeEventListener() {},
      querySelector: (sel) => (sel === 'base[target]' && mockBaseTarget ? { getAttribute: () => mockBaseTarget } : null),
      querySelectorAll: (sel) =>
        sel.includes('iframe') && mockBaseTarget === 'sink'
          ? [{ getAttribute: (k) => (k === 'name' ? 'sink' : null), contentWindow: { name: 'sink' } }]
          : [],
    };
    try {
      globalThis.window = fakeWin;
      globalThis.document = fakeDoc;
      Object.defineProperty(globalThis, 'location', {
        configurable: true,
        value: { origin: swOrigin, href: `${swOrigin}/app`, pathname: '/app', search: '', hash: '', assign() {} },
      });
      globalThis.history = { pushState() {}, replaceState() {} };
      globalThis.HTMLAnchorElement = undefined;
      globalThis.HTMLFormElement = MockForm;

      navPatchMod.installNavigationPatch(
        { nodeId: 'r7', portalOrigin, backendOrigin, cookieSecureContext: true },
        {
          getController: () => ({ postMessage: (msg) => postedToSw.push(msg) }),
          getReady: async () => ({ active: null }),
          addMessageListener() {},
        }
      );

      const submitHandler = winListeners.get('submit:false');
      assert.equal(typeof submitHandler, 'function', 'BUG-03: submit listener must be registered on window bubble phase');

      // Respects defaultPrevented (app form/document validation blocked submission):
      const cancelledForm = new MockForm({ method: 'POST', action: '/login' });
      submitHandler({ defaultPrevented: true, target: cancelledForm, submitter: null, preventDefault() { throw new Error('must not preventDefault'); } });
      assert.equal(postedToSw.length, 0);

      // Same-frame POST: posts sameFrame: true synchronously WITHOUT calling preventDefault()!
      const sfForm = new MockForm({ method: 'POST', action: `${backendOrigin}/login?next=1` });
      let preventCalled = false;
      submitHandler({ defaultPrevented: false, target: sfForm, submitter: null, preventDefault() { preventCalled = true; } });
      assert.equal(preventCalled, false, 'BUG-03: must NOT call ev.preventDefault() / requestSubmit()');
      assert.equal(sfForm.getAttribute('action'), '/login?next=1');
      assert.deepEqual(postedToSw.shift(), {
        type: 'SW_EXPECT_CHILD_NAV',
        target: '/login?next=1',
        method: 'POST',
        sameFrame: true,
      });

      // Named-iframe POST (and `<base target="sink">`): posts without sameFrame: true!
      mockBaseTarget = 'sink';
      const namedForm = new MockForm({ method: 'POST', action: '/frame-post' });
      submitHandler({ defaultPrevented: false, target: namedForm, submitter: null, preventDefault() { preventCalled = true; } });
      mockBaseTarget = '';
      assert.equal(preventCalled, false);
      assert.deepEqual(postedToSw.shift(), {
        type: 'SW_EXPECT_CHILD_NAV',
        target: '/frame-post',
        method: 'POST',
      });

      // Programmatic form.submit() normalizes _top -> _self, rewrites backend action, and registers expectation!
      const progForm = new MockForm({ method: 'POST', action: `${backendOrigin}/prog`, target: '_top' });
      progForm.submit();
      assert.equal(progForm.nativeSubmitted, 1);
      assert.equal(progForm.getAttribute('target'), '_self');
      assert.equal(progForm.getAttribute('action'), '/prog');
      assert.deepEqual(postedToSw.shift(), {
        type: 'SW_EXPECT_CHILD_NAV',
        target: '/prog',
        method: 'POST',
        sameFrame: true,
      });

      // P3-1: `<form method="POST" action="#section">` resolves against `document.baseURI` (`/`),
      //       and explicit empty `<button formaction="">` resolves to `location.href` (`/app`),
      //       both registering SW_EXPECT_CHILD_NAV!
      const hashForm = new MockForm({ method: 'POST', action: '#section' });
      submitHandler({ defaultPrevented: false, target: hashForm, submitter: null, preventDefault() {} });
      assert.deepEqual(postedToSw.shift(), {
        type: 'SW_EXPECT_CHILD_NAV',
        target: '/',
        method: 'POST',
        sameFrame: true,
      });
      const emptyFormActionForm = new MockForm({ method: 'POST', action: '/ignored' });
      const emptyActionBtn = { getAttribute: (n) => (n === 'formaction' ? '' : null), setAttribute() {} };
      submitHandler({ defaultPrevented: false, target: emptyFormActionForm, submitter: emptyActionBtn, preventDefault() {} });
      assert.deepEqual(postedToSw.shift(), {
        type: 'SW_EXPECT_CHILD_NAV',
        target: '/app',
        method: 'POST',
        sameFrame: true,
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

  // --- 4. BUG-04: Gecko/Firefox same-origin fetch keepalive downgrade (Window + Worker) ---
  {
    assert.equal(
      fetchXhrMod.isGeckoFetchKeepaliveSwBypass('Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0'),
      true
    );
    assert.equal(
      fetchXhrMod.isGeckoFetchKeepaliveSwBypass('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36'),
      false
    );
    assert.equal(
      fetchXhrMod.isGeckoFetchKeepaliveSwBypass('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15'),
      false
    );

    const origWin = globalThis.window;
    const origDoc = globalThis.document;
    const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    const origGlobalFetch = globalThis.fetch;
    const noopCookieState = {
      getUnsyncedMutationsPayload: () => ({ b64: '', maxSeq: 0, list: [] }),
      pruneUnsyncedUpTo() {},
    };
    try {
      Object.defineProperty(globalThis, 'location', {
        configurable: true,
        value: { origin: swOrigin, href: `${swOrigin}/`, pathname: '/', search: '', hash: '' },
      });
      globalThis.document = { baseURI: `${swOrigin}/` };

      // (a) Window fetch with stripSameOriginKeepalive = true (Gecko):
      const geckoCalls = [];
      globalThis.window = {
        fetch: async (input, init) => {
          geckoCalls.push({ input, init });
          return new Response('ok');
        },
      };
      fetchXhrMod.installFetchAndXhrPatch(
        { nodeId: 'r7', portalOrigin, backendOrigin, cookieSecureContext: true },
        noopCookieState,
        () => {},
        { stripSameOriginKeepalive: true }
      );
      await globalThis.window.fetch('/beacon-str', { method: 'POST', keepalive: true, body: 'hi' });
      await globalThis.window.fetch(new Request(`${swOrigin}/beacon-req`, { method: 'POST', keepalive: true, body: 'hi' }));
      await globalThis.window.fetch('https://external.example/telemetry', { method: 'POST', keepalive: true, body: 'hi' });

      assert.equal(geckoCalls[0].init.keepalive, false, 'BUG-04: Gecko same-origin string fetch must force keepalive: false');
      assert.equal(geckoCalls[1].init.keepalive, false, 'BUG-04: Gecko same-origin Request fetch must force keepalive: false');
      assert.equal(geckoCalls[2].init.keepalive, true, 'BUG-04: cross-origin fetch must preserve keepalive: true');

      // Rewritten Request path (`buildPatchedRequestInit`): stripKeepalive=true forces false, false preserves true.
      const rewGet = new Request(`${backendOrigin}/beacon-rew`, { method: 'GET', keepalive: true });
      assert.equal(fetchXhrMod.buildPatchedRequestInit(rewGet, undefined, undefined, true).keepalive, false);
      assert.equal(fetchXhrMod.buildPatchedRequestInit(rewGet, undefined, undefined, false).keepalive, true);
      const rewPost = new Request(`${backendOrigin}/beacon-rew`, { method: 'POST', keepalive: true });
      assert.equal(fetchXhrMod.buildPatchedRequestInit(rewPost, { body: 'hi' }, undefined, true).keepalive, false);
      assert.equal(fetchXhrMod.buildPatchedRequestInit(rewPost, { body: 'hi' }, undefined, false).keepalive, true);

      // (b) Window fetch with stripSameOriginKeepalive = false (Chrome/Safari): preserves keepalive: true!
      const chromeCalls = [];
      globalThis.window = {
        fetch: async (input, init) => {
          chromeCalls.push({ input, init });
          return new Response('ok');
        },
      };
      fetchXhrMod.installFetchAndXhrPatch(
        { nodeId: 'r7', portalOrigin, backendOrigin, cookieSecureContext: true },
        noopCookieState,
        () => {},
        { stripSameOriginKeepalive: false }
      );
      await globalThis.window.fetch('/beacon-chrome', { method: 'POST', keepalive: true, body: 'hi' });
      assert.equal(chromeCalls[0].init.keepalive, true, 'Chrome/Safari same-origin fetch must keep keepalive: true');

      // (c) Worker fetch with stripSameOriginKeepalive = true (Gecko):
      const workerCalls = [];
      globalThis.fetch = async (input, init) => {
        workerCalls.push({ input, init });
        return new Response('ok');
      };
      fetchXhrMod.installWorkerFetchPatch(
        { nodeId: 'r7', portalOrigin, backendOrigin, cookieSecureContext: true },
        { stripSameOriginKeepalive: true }
      );
      await globalThis.fetch('/w-beacon', { method: 'POST', keepalive: true, body: 'hi' });
      await globalThis.fetch(new Request(`${swOrigin}/w-req`, { method: 'POST', keepalive: true, body: 'hi' }));
      await globalThis.fetch('https://external.example/w-ext', { method: 'POST', keepalive: true, body: 'hi' });
      assert.equal(workerCalls[0].init.keepalive, false, 'BUG-04: Gecko Worker string fetch must force keepalive: false');
      assert.equal(workerCalls[1].init.keepalive, false, 'BUG-04: Gecko Worker Request fetch must force keepalive: false');
      assert.equal(workerCalls[2].init.keepalive, true, 'BUG-04: Gecko Worker cross-origin fetch preserves keepalive: true');

      // (d) Adversarial P1-2: ES Module Worker bundled patch (`worker_esm_patch.ts`) on Gecko MUST ALSO
      //     force keepalive: false for same-origin string, Request, and rewritten backendOrigin fetches!
      const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
      const origCfg = globalThis.__P2P_GW_WORKER_CFG__;
      const origFlag = globalThis.__P2P_GW_ESM_PATCH__;
      const origInstalled = globalThis.__P2P_GW_PATCH_INSTALLED__;
      try {
        for (const [ua, expectDrop] of [
          ['Mozilla/5.0 (X11; Linux x86_64; rv:135.0) Gecko/20100101 Firefox/135.0', true],
          ['Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/135.0.0.0 Safari/537.36', false],
        ]) {
          const esmCalls = [];
          delete globalThis.__P2P_GW_ESM_PATCH__;
          delete globalThis.__P2P_GW_PATCH_INSTALLED__;
          Object.defineProperty(globalThis, 'navigator', {
            configurable: true,
            value: { userAgent: ua },
          });
          Object.defineProperty(globalThis, 'location', {
            configurable: true,
            value: { origin: swOrigin, href: `${swOrigin}/worker.mjs` },
          });
          globalThis.fetch = async (input, init) => {
            esmCalls.push({ input, init });
            return new Response('ok');
          };
          globalThis.__P2P_GW_WORKER_CFG__ = { currentOrigin: swOrigin, backendOrigin };
          await loadTsModule('web/src/patch/worker_esm_patch.ts', { fresh: true });

          await globalThis.fetch('/esm-beacon', { method: 'POST', keepalive: true, body: 's' });
          await globalThis.fetch(new Request(`${swOrigin}/esm-req`, { method: 'GET', keepalive: true }));
          await globalThis.fetch(`${backendOrigin}/esm-rew`, { method: 'POST', keepalive: true, body: 's' });
          await globalThis.fetch('https://external.example/esm-ext', { method: 'POST', keepalive: true, body: 's' });

          if (expectDrop) {
            assert.equal(esmCalls[0].init.keepalive, false, 'P1-2: Gecko ESM Worker string fetch must force keepalive: false');
            assert.equal(esmCalls[1].init.keepalive, false, 'P1-2: Gecko ESM Worker Request fetch must force keepalive: false');
            assert.equal(esmCalls[2].input, '/esm-rew');
            assert.equal(esmCalls[2].init.keepalive, false, 'P1-2: Gecko ESM Worker rewritten backendOrigin fetch must force keepalive: false');
          } else {
            assert.equal(esmCalls[0].init.keepalive, true, 'P1-2: Chrome ESM Worker preserves keepalive: true');
            assert.equal(esmCalls[2].init.keepalive, true);
          }
          assert.equal(esmCalls[3].init.keepalive, true, 'P1-2: ESM Worker cross-origin fetch always preserves keepalive: true');
        }
      } finally {
        if (origNavDesc) Object.defineProperty(globalThis, 'navigator', origNavDesc);
        else delete globalThis.navigator;
        if (origCfg === undefined) delete globalThis.__P2P_GW_WORKER_CFG__;
        else globalThis.__P2P_GW_WORKER_CFG__ = origCfg;
        if (origFlag === undefined) delete globalThis.__P2P_GW_ESM_PATCH__;
        else globalThis.__P2P_GW_ESM_PATCH__ = origFlag;
        if (origInstalled === undefined) delete globalThis.__P2P_GW_PATCH_INSTALLED__;
        else globalThis.__P2P_GW_PATCH_INSTALLED__ = origInstalled;
      }
    } finally {
      globalThis.window = origWin;
      globalThis.document = origDoc;
      globalThis.fetch = origGlobalFetch;
      if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
      else delete globalThis.location;
    }
  }

  // --- 5. BUG-05: RFC 5987 Content-Disposition ASCII fallback + non-committing download rootClientId protection ---
  {
    assert.equal(
      fetchRouterMod.sanitizeContentDisposition("attachment; filename*=UTF-8''%E4%B8%AD%E6%96%87.txt"),
      `attachment; filename="download.txt"; filename*=UTF-8''%E4%B8%AD%E6%96%87.txt`,
      'BUG-05: RFC 5987-only filename*= must gain RFC 6266 ASCII fallback retaining .txt extension'
    );
    assert.equal(
      fetchRouterMod.sanitizeContentDisposition("attachment; filename*=UTF-8''%E6%B5%8B%E8%AF%95%20report%20v2.pdf"),
      `attachment; filename="report v2.pdf"; filename*=UTF-8''%E6%B5%8B%E8%AF%95%20report%20v2.pdf`
    );
    assert.equal(
      fetchRouterMod.sanitizeContentDisposition(`attachment; filename="keep.bin"; filename*=UTF-8''%E4%B8%AD%E6%96%87.bin`),
      `attachment; filename="keep.bin"; filename*=UTF-8''%E4%B8%AD%E6%96%87.bin`,
      'BUG-05: existing dual-write header must remain unchanged without duplicating filename='
    );
    const rawUtf8 = fetchRouterMod.sanitizeContentDisposition("attachment; filename*=UTF-8''中文.txt");
    assert.equal(
      rawUtf8,
      `attachment; filename="download.txt"; filename*=UTF-8''%E4%B8%AD%E6%96%87.txt`,
      'BUG-05: raw non-ASCII filename*= must be percent-encoded and paired with ASCII filename='
    );
    const malformed = fetchRouterMod.sanitizeContentDisposition("attachment; filename*=UTF-8''%ZZbad.tar.gz");
    assert.ok(malformed.includes('filename="') && malformed.includes('.gz"'), `BUG-05 malformed %ZZ fallback: ${malformed}`);

    // Adversarial P1-1: `$` replacement-pattern injection (`$1`, `$'`, `$&`) & unanchored `x-filename*=` collision!
    assert.equal(
      fetchRouterMod.sanitizeContentDisposition("attachment; filename*=UTF-8''price%24100.pdf"),
      `attachment; filename="price$100.pdf"; filename*=UTF-8''price%24100.pdf`,
      'P1-1: $1 in decoded filename must NEVER be interpreted as regex capture substitution'
    );
    assert.equal(
      fetchRouterMod.sanitizeContentDisposition(`attachment; filename*=UTF-8''a%24%27.txt; note="evil"`),
      `attachment; filename="a$'.txt"; filename*=UTF-8''a%24%27.txt; note="evil"`,
      "P1-1: $' in decoded filename must NEVER expand trailing suffix / break out of quotes"
    );
    assert.equal(
      fetchRouterMod.sanitizeContentDisposition("attachment; x-filename*=ignored; filename*=UTF-8''%E4%B8%AD%E6%96%87.txt"),
      `attachment; x-filename*=ignored; filename="download.txt"; filename*=UTF-8''%E4%B8%AD%E6%96%87.txt`,
      'P1-1: must anchor replacement to real filename*= parameter, not x-filename*='
    );
    // P3-2: dot-only stem & pathological long filename bounded cleanly
    assert.equal(
      fetchRouterMod.sanitizeContentDisposition("attachment; filename*=UTF-8''.."),
      `attachment; filename="download"; filename*=UTF-8''..`
    );
    const longCd = fetchRouterMod.sanitizeContentDisposition(`attachment; filename*=UTF-8''${'x'.repeat(500)}.txt`);
    const longMatch = /filename="([^"]+)"/.exec(longCd);
    assert.ok(longMatch && longMatch[1].length <= 216 && longMatch[1].endsWith('.txt'));

    // Non-committing root download / 204 must restore previous rootClientId (even under child-iframe flood, P3-2),
    // and never clobber a newer root!
    const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const ch = new MessageChannel();
    try {
      reg.attachPort('tab-dl', portalOrigin, { nodeId: 'r7', backendOrigin }, ch.port1);
      reg.bindClient('root-page', 'tab-dl', true);
      // Simulate non-committing download navigation grabbing rootClientId during request dispatch:
      reg.bindClient('dl-ephemeral', 'tab-dl', true);
      // P3-2: Flood 70 child iframes while download is in-flight; prevRootClientId MUST NOT be evicted!
      for (let i = 0; i < 70; i++) {
        reg.bindClient(`flood-child-${i}`, 'tab-dl', false);
      }
      assert.equal(reg.getBoundSession('root-page')?.rootClientId, 'dl-ephemeral');
      reg.restoreRootClientIfUncommitted('tab-dl', 'dl-ephemeral');
      assert.equal(
        reg.getBoundSession('root-page')?.rootClientId,
        'root-page',
        'BUG-05: non-committing download must restore rootClientId to surviving document client even after child flood'
      );

      // Negative: if another navigation already promoted a newer rootClientId, restoring the old one MUST be a no-op!
      reg.bindClient('root-newer', 'tab-dl', true);
      reg.restoreRootClientIfUncommitted('tab-dl', 'dl-ephemeral');
      assert.equal(reg.getBoundSession('root-newer')?.rootClientId, 'root-newer');
    } finally {
      ch.port1.close();
      ch.port2.close();
    }
  }
});

test('Round 8 black-box regressions (A1–A5, A7): least-privilege CSP, sync XHR Fail-Closed, SSE tunnel-unavailable reconnect, Content-Length preservation, share modal default readonly & Z_SYNC_FLUSH gzip fallback', async () => {
  const fetchMod = await loadTsModule('web/src/sw/fetch_router.ts');
  const decompMod = await loadTsModule('web/src/sw/decompress_pipeline.ts');
  const xhrMod = await loadTsModule('web/src/patch/fetch_xhr_patch.ts');
  const esMod = await loadTsModule('web/src/patch/eventsource_patch.ts');
  const modalsMod = await loadTsModule('web/src/portal/ui/modals.ts');
  const regMod = await loadTsModule('web/src/sw/session_registry.ts');
  const tlvMod = await loadTsModule('web/src/protocol/tlv.ts');
  const zlib = await import('node:zlib');

  const swOrigin = 'https://sbx-r8.sandbox.example';
  const bootUrl = `${swOrigin}/__p2p_gw__/boot.js`;
  const patchUrl = `${swOrigin}/__p2p_gw__/assets/patch.js`;

  // 1. A1: Least-privilege CSP rewriting matrix (never widens 'none' to 'self', preserves 'unsafe-inline' & 'strict-dynamic').
  {
    const rNone = fetchMod.rewriteUpstreamCsp("script-src 'none'", { swOrigin });
    assert.equal(rNone.policy, `script-src ${bootUrl} ${patchUrl}`);
    assert.ok(!rNone.policy.includes("'self'") && !rNone.policy.includes("'none'"));

    const workerEsmPatchUrl = `${swOrigin}/__p2p_gw__/assets/worker_esm_patch.js`;
    const rWorkerNone = fetchMod.rewriteUpstreamCsp("default-src 'none'", { swOrigin, forWorker: true });
    assert.equal(
      rWorkerNone.policy,
      `default-src 'none'; script-src ${workerEsmPatchUrl} ${patchUrl}`
    );

    const rInline = fetchMod.rewriteUpstreamCsp("script-src 'unsafe-inline' https://cdn.example", { swOrigin });
    assert.equal(rInline.policy, `script-src 'unsafe-inline' https://cdn.example ${bootUrl} ${patchUrl}`);
    assert.ok(!rInline.policy.includes("'nonce-"), 'must not inject nonce that disables unsafe-inline');
    assert.ok(!rInline.policy.includes("'self'"), 'must not inject self');

    const rStrictDyn = fetchMod.rewriteUpstreamCsp("script-src 'strict-dynamic' 'sha256-abc123'", { swOrigin });
    assert.ok(rStrictDyn.scriptNonce && rStrictDyn.scriptNonce.length >= 16, 'strict-dynamic without nonce must generate random nonce');
    assert.ok(rStrictDyn.policy.includes("'strict-dynamic'"));
    assert.ok(rStrictDyn.policy.includes(`'nonce-${rStrictDyn.scriptNonce}'`));
    assert.ok(!rStrictDyn.policy.includes("'self'"));

    // Multi-header order independence: [script-src 'none', script-src 'nonce-UP1'] and reverse order.
    const mh1 = fetchMod.buildSafeResponseHeaders(
      [
        { name: 'content-security-policy', value: "script-src 'none'" },
        { name: 'content-security-policy', value: "script-src 'nonce-UP1'" },
      ],
      { stripContentLength: false, swOrigin }
    );
    const mh2 = fetchMod.buildSafeResponseHeaders(
      [
        { name: 'content-security-policy', value: "script-src 'nonce-UP1'" },
        { name: 'content-security-policy', value: "script-src 'none'" },
      ],
      { stripContentLength: false, swOrigin }
    );
    assert.equal(mh1.scriptNonce, 'UP1');
    assert.equal(mh2.scriptNonce, 'UP1');
    assert.ok(!(mh1.headers.get('content-security-policy') || '').includes("'self'"));
    assert.ok(!(mh2.headers.get('content-security-policy') || '').includes("'self'"));

    // No swOrigin fallback for script-src 'none': random nonce, never 'self'.
    const rNoOrigin = fetchMod.rewriteUpstreamCsp("script-src 'none'", {});
    assert.ok(rNoOrigin.scriptNonce && rNoOrigin.policy === `script-src 'nonce-${rNoOrigin.scriptNonce}'`);

    // Already permissive default-src 'self' avoids redundant script-src-elem while synthesizing
    // object-src/frame-src with blob: so gateway's `object-src blob: data:` intersection permits Blob <object>/<embed>.
    const rSelf = fetchMod.rewriteUpstreamCsp("default-src 'self'", { swOrigin });
    assert.equal(rSelf.policy, "default-src 'self'; object-src 'self' blob:; frame-src 'self' blob:");
    assert.equal(rSelf.policy.includes('script-src'), false);

    // P2 #5a: Worker with default-src 'none'; script-src-elem https://cdn.example MUST synthesize script-src (importScripts ignores script-src-elem).
    const rWorkerMixed = fetchMod.rewriteUpstreamCsp("default-src 'none'; script-src-elem https://cdn.example", { swOrigin, forWorker: true });
    assert.equal(
      rWorkerMixed.policy,
      `default-src 'none'; script-src-elem https://cdn.example; script-src ${workerEsmPatchUrl} ${patchUrl}`
    );

    // P2 #5a: HTML with script-src 'none'; script-src-elem 'self' leaves script-src 'none' untouched!
    const rHtmlElemSelf = fetchMod.rewriteUpstreamCsp("script-src 'none'; script-src-elem 'self'", { swOrigin });
    assert.equal(rHtmlElemSelf.policy, "script-src 'none'; script-src-elem 'self'");

    // P2 #5b (W3C CSP3 §2.2.1): duplicate directive names are ignored (first directive wins).
    const rDupDefault = fetchMod.rewriteUpstreamCsp("default-src 'self'; default-src 'none'", { swOrigin });
    assert.equal(rDupDefault.policy, "default-src 'self'; object-src 'self' blob:; frame-src 'self' blob:");
    const rDupNonce = fetchMod.rewriteUpstreamCsp("script-src 'strict-dynamic'; script-src 'nonce-IGNORED'", { swOrigin });
    assert.notEqual(rDupNonce.scriptNonce, 'IGNORED', 'ignored duplicate script-src nonce must NOT be activated');
    assert.ok(rDupNonce.scriptNonce && rDupNonce.policy.includes(`'nonce-${rDupNonce.scriptNonce}'`));

    // P2 #5c: Worker with script-src 'strict-dynamic' 'nonce-W1' strips 'strict-dynamic' and appends exact gateway URLs for importScripts().
    const rWorkerSDNonce = fetchMod.rewriteUpstreamCsp("script-src 'strict-dynamic' 'nonce-W1'", { swOrigin, forWorker: true });
    assert.ok(!rWorkerSDNonce.policy.includes("'strict-dynamic'"), 'Worker script-src must strip strict-dynamic');
    assert.ok(rWorkerSDNonce.policy.includes(patchUrl), 'Worker script-src must allow exact patch URL');
  }

  // 2. A2: Main-thread sync XHR Fail-Closed on Chromium/WebKit Window (0 origSend calls, 0 cookie-header leaks).
  {
    const firefoxUa = 'Mozilla/5.0 (X11; Linux x86_64; rv:138.0) Gecko/20100101 Firefox/138.0';
    const chromeUa = 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36';
    const edgeUa = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36 Edg/137.0.0.0';
    const safariUa = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15';
    const fxIosUa = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/138.0 Mobile/15E148 Safari/605.1.15';
    const unknownUa = 'CustomEngine/1.0';

    assert.equal(xhrMod.isGeckoEngine(firefoxUa), true);
    assert.equal(xhrMod.isGeckoEngine(chromeUa), false);
    assert.equal(xhrMod.isGeckoEngine(edgeUa), false);
    assert.equal(xhrMod.isGeckoEngine(safariUa), false);
    assert.equal(xhrMod.isGeckoEngine(fxIosUa), false, 'Firefox on iOS runs WebKit, not Gecko');
    assert.equal(xhrMod.isGeckoEngine(unknownUa), false);
    assert.equal(xhrMod.isGeckoEngine(''), false);

    assert.equal(xhrMod.isGeckoFetchKeepaliveSwBypass(firefoxUa), true);
    assert.equal(xhrMod.isGeckoFetchKeepaliveSwBypass(chromeUa), false);
    assert.equal(xhrMod.isGeckoFetchKeepaliveSwBypass(edgeUa), false);
    assert.equal(xhrMod.isGeckoFetchKeepaliveSwBypass(safariUa), false);
    assert.equal(xhrMod.isGeckoFetchKeepaliveSwBypass(fxIosUa), false);
    assert.equal(xhrMod.isGeckoFetchKeepaliveSwBypass(unknownUa), false);

    assert.equal(xhrMod.isMainThreadSyncXhrSwBypass(chromeUa, true), true);
    assert.equal(xhrMod.isMainThreadSyncXhrSwBypass(edgeUa, true), true);
    assert.equal(xhrMod.isMainThreadSyncXhrSwBypass(safariUa, true), true);
    assert.equal(xhrMod.isMainThreadSyncXhrSwBypass(fxIosUa, true), true, 'WebKit-backed FxiOS must fail closed for main-thread sync XHR');
    assert.equal(xhrMod.isMainThreadSyncXhrSwBypass(unknownUa, true), true, 'unknown engine must fail closed for main-thread sync XHR');
    assert.equal(xhrMod.isMainThreadSyncXhrSwBypass('', true), true, 'empty UA must fail closed for main-thread sync XHR');
    assert.equal(xhrMod.isMainThreadSyncXhrSwBypass(firefoxUa, true), true, 'F-09: Gecko Window must fail closed for main-thread sync XHR (prevents Portal main-thread deadlock)');
    assert.equal(xhrMod.isMainThreadSyncXhrSwBypass(firefoxUa, false), false, 'Gecko Worker must allow sync XHR');
    assert.equal(xhrMod.isMainThreadSyncXhrSwBypass(chromeUa, false), false);
    assert.equal(xhrMod.isMainThreadSyncXhrSwBypass(unknownUa, false), false);

    // Fallback when userAgent is omitted (undefined) and when default isWindow auto-detects Window vs Worker.
    const savedNavDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
    const savedWin0 = globalThis.window;
    const savedDoc0 = globalThis.document;
    try {
      Object.defineProperty(globalThis, 'navigator', { configurable: true, value: undefined });
      assert.equal(xhrMod.isGeckoEngine(), false);
      assert.equal(xhrMod.isMainThreadSyncXhrSwBypass(undefined, true), true, 'missing navigator must fail closed on Window');
      Object.defineProperty(globalThis, 'navigator', { configurable: true, value: null });
      assert.equal(xhrMod.isGeckoEngine(), false, 'null navigator must not throw');
      Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { userAgent: firefoxUa } });
      assert.equal(xhrMod.isGeckoEngine(), true);
      assert.equal(xhrMod.isMainThreadSyncXhrSwBypass(undefined, true), true, 'F-09: Gecko navigator on Window must fail closed');
      Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { userAgent: chromeUa } });
      delete globalThis.window;
      delete globalThis.document;
      assert.equal(xhrMod.isMainThreadSyncXhrSwBypass(), false, 'Worker-like env without window/document defaults isWindow=false');
      globalThis.window = {};
      globalThis.document = {};
      assert.equal(xhrMod.isMainThreadSyncXhrSwBypass(), true, 'Window env with Chromium navigator defaults isWindow=true and fails closed');
    } finally {
      if (savedNavDesc) Object.defineProperty(globalThis, 'navigator', savedNavDesc);
      else delete globalThis.navigator;
      if (savedWin0 === undefined) delete globalThis.window;
      else globalThis.window = savedWin0;
      if (savedDoc0 === undefined) delete globalThis.document;
      else globalThis.document = savedDoc0;
    }

    const savedXHR = globalThis.XMLHttpRequest;
    const savedLoc = globalThis.location;
    const savedDoc = globalThis.document;
    const savedErr = console.error;
    const sentCalls = [];
    const headerCalls = [];
    const errLogs = [];
    const prunedSeqs = [];
    let trackerTracks = 0;
    let trackerResets = 0;
    const fakeUploadTracker = {
      track(_xhr, body) {
        if (!body) return null;
        trackerTracks++;
        return `u_${trackerTracks}`;
      },
      reset() {
        trackerResets++;
      },
    };
    class FakeXHR {
      constructor() {
        this._listeners = {};
        this.status = 200;
        this.readyState = 0;
        this.onreadystatechange = null;
        this._respHeaders = {};
      }
      open(m, u, a) {
        if (String(m).includes(' ')) {
          throw new DOMException('Invalid HTTP method', 'SyntaxError');
        }
        this._open = { m, u, a };
        this.readyState = 1;
        // WHATWG XHR §4.5.1 Step 14: dispatch readystatechange synchronously before open() returns!
        if (typeof this.onreadystatechange === 'function') {
          this.onreadystatechange();
        }
      }
      setRequestHeader(k, v) {
        headerCalls.push({ k, v });
      }
      send(body) {
        sentCalls.push({ open: this._open, body });
      }
      addEventListener(type, fn) {
        this._listeners[type] = fn;
      }
      getResponseHeader(name) {
        return this._respHeaders[String(name).toLowerCase()] ?? null;
      }
    }
    try {
      globalThis.XMLHttpRequest = FakeXHR;
      Object.defineProperty(globalThis, 'location', {
        configurable: true,
        value: { origin: swOrigin, href: `${swOrigin}/app/` },
      });
      Object.defineProperty(globalThis, 'document', {
        configurable: true,
        value: { baseURI: `${swOrigin}/app/` },
      });
      console.error = (...args) => errLogs.push(args.join(' '));

      const fakeCookieState = {
        getUnsyncedMutationsPayload: () => ({ b64: 'c2VjcmV0PTE=', maxSeq: 7, list: [] }),
        pruneUnsyncedUpTo(seq) {
          prunedSeqs.push(seq);
        },
      };
      xhrMod.installXhrPatch(
        { nodeId: 'n1', portalOrigin: 'https://portal.example', backendOrigin: 'http://127.0.0.1:8080' },
        { cookieState: fakeCookieState, uploadTracker: fakeUploadTracker, blockSameOriginSyncXhr: true }
      );

      // Same-origin sync POST -> throws NetworkError, 0 origSend, 0 cookie mutation headers!
      const x1 = new FakeXHR();
      x1.open('POST', '/secret-sync', false);
      assert.throws(() => x1.send('top-secret-body'), (err) => err && err.name === 'NetworkError');
      assert.equal(sentCalls.length, 0, 'A2: blocked sync XHR must NEVER invoke origSend');
      assert.equal(headerCalls.length, 0, 'A2: blocked sync XHR must NEVER attach X-P2P-Cookie-Mutations');
      assert.equal(errLogs.length, 1, 'A2: logs actionable console.error once');

      // P1 #3: A throwing second open('BAD METHOD', crossOrigin, true) MUST NOT clobber xhrMeta and bypass sync XHR block!
      assert.throws(() => x1.open('BAD METHOD', 'https://other.example/x', true), (err) => err && err.name === 'SyntaxError');
      assert.throws(() => x1.send('still-blocked'), (err) => err && err.name === 'NetworkError');
      assert.equal(sentCalls.length, 0, 'P1 #3: throwing second open() must not bypass sync XHR block');

      // Final-review P1 (a): sync XHR calling send() synchronously inside onreadystatechange MUST throw NetworkError with 0 origSend!
      const xSyncRsc = new FakeXHR();
      let rscSyncErr = null;
      xSyncRsc.onreadystatechange = () => {
        if (xSyncRsc.readyState === 1) {
          try {
            xSyncRsc.send('LEAKED-IN-RSC');
          } catch (err) {
            rscSyncErr = err;
          }
        }
      };
      xSyncRsc.open('POST', '/secret-sync-rsc', false);
      assert.equal(rscSyncErr?.name, 'NetworkError', 'sync XHR send() inside onreadystatechange must throw NetworkError');
      assert.equal(sentCalls.length, 0, 'sync XHR send() inside onreadystatechange must NEVER invoke origSend');
      // Even when listener does NOT catch the NetworkError (propagates out of open), subsequent send() must STILL be blocked!
      const xSyncRscUncaught = new FakeXHR();
      xSyncRscUncaught.onreadystatechange = () => {
        if (xSyncRscUncaught.readyState === 1) {
          xSyncRscUncaught.onreadystatechange = null;
          xSyncRscUncaught.send('UNCAUGHT-RSC');
        }
      };
      assert.throws(() => xSyncRscUncaught.open('POST', '/secret-sync-uncaught', false), (err) => err && err.name === 'NetworkError');
      assert.throws(() => xSyncRscUncaught.send('FOLLOWUP-AFTER-UNCAUGHT'), (err) => err && err.name === 'NetworkError');
      assert.equal(sentCalls.length, 0);

      // Final-review P1 (b): async XHR calling send() inside onreadystatechange MUST attach cookie/body-length/upload headers and NOT wipe uploadTracker on open() return!
      headerCalls.length = 0;
      const resetsBeforeRscAsync = trackerResets;
      const tracksBeforeRscAsync = trackerTracks;
      const xAsyncRsc = new FakeXHR();
      xAsyncRsc.onreadystatechange = () => {
        if (xAsyncRsc.readyState === 1) {
          xAsyncRsc.onreadystatechange = null;
          xAsyncRsc.send('async-in-rsc-body');
        }
      };
      xAsyncRsc.open('POST', '/async-rsc', true);
      assert.equal(sentCalls.length, 1);
      assert.ok(headerCalls.some((h) => h.k === 'X-P2P-Cookie-Mutations'), 'async send() in onreadystatechange must attach cookie mutations');
      assert.ok(headerCalls.some((h) => h.k.toLowerCase() === 'x-p2p-body-length'), 'async send() in onreadystatechange must attach body length');
      assert.equal(trackerTracks, tracksBeforeRscAsync + 1, 'async send() in onreadystatechange must start upload tracker');
      assert.equal(trackerResets, resetsBeforeRscAsync, 'outer open() return MUST NOT wipe uploadTracker started by onreadystatechange send()');

      // Final-review P1 (d): re-entrant open() inside onreadystatechange MUST NOT be clobbered by outer open()!
      const xReentrant = new FakeXHR();
      xReentrant.onreadystatechange = () => {
        if (xReentrant.readyState === 1) {
          xReentrant.onreadystatechange = null;
          xReentrant.open('POST', '/inner-sync', false);
        }
      };
      xReentrant.open('GET', '/outer-async', true);
      assert.throws(() => xReentrant.send('blocked-inner-sync'), (err) => err && err.name === 'NetworkError');
      assert.equal(sentCalls.length, 1, 're-entrant sync open() inside onreadystatechange must stay protected');

      // Backend-origin rewritten sync GET -> also blocked, no duplicate console spam.
      const x2 = new FakeXHR();
      x2.open('GET', 'http://127.0.0.1:8080/leak', false);
      assert.throws(() => x2.send(), (err) => err && err.name === 'NetworkError');
      assert.equal(sentCalls.length, 1);
      assert.equal(errLogs.length, 1);

      // Async same-origin POST -> allowed normally; HTTP 504 or x-p2p-tunnel-unavailable MUST NOT prune cookie mutations (P1 #1)!
      headerCalls.length = 0;
      const x3 = new FakeXHR();
      x3.open('POST', '/async-ok', true);
      x3.send('hello');
      assert.equal(sentCalls.length, 2);
      assert.ok(headerCalls.some((h) => h.k === 'X-P2P-Cookie-Mutations'));
      x3.status = 504;
      x3._respHeaders['x-p2p-tunnel-unavailable'] = '1';
      x3._listeners.load?.();
      assert.equal(prunedSeqs.length, 0, 'P1 #1: XHR 504 / x-p2p-tunnel-unavailable must NOT prune unsynced cookie mutations');

      // Cross-origin sync GET & blob: sync GET -> allowed without attaching internal headers.
      headerCalls.length = 0;
      const x4 = new FakeXHR();
      x4.open('GET', 'https://other.example/pub', false);
      x4.send();
      const x5 = new FakeXHR();
      x5.open('GET', `blob:${swOrigin}/local-id`, false);
      x5.send();
      assert.equal(sentCalls.length, 4);
      assert.equal(headerCalls.length, 0, 'cross-origin and blob: XHR must never attach internal headers');

      // P1 #1 & P3: window.fetch 504 + x-p2p-tunnel-unavailable and blob: fetch MUST NOT prune cookie mutations!
      const savedWin = globalThis.window;
      try {
        let nextFetchResp = new Response('timeout', { status: 504, headers: { 'x-p2p-tunnel-unavailable': '1' } });
        globalThis.window = {
          fetch: async () => nextFetchResp,
        };
        xhrMod.installFetchAndXhrPatch(
          { nodeId: 'n1', portalOrigin: 'https://portal.example', backendOrigin: 'http://127.0.0.1:8080' },
          fakeCookieState,
          () => {},
          { blockSameOriginSyncXhr: true }
        );
        await globalThis.window.fetch('/timeout-test');
        assert.equal(prunedSeqs.length, 0, 'P1 #1: fetch 504 must NOT prune unsynced cookie mutations');

        nextFetchResp = new Response('blob-data', { status: 200 });
        await globalThis.window.fetch(`blob:${swOrigin}/local-blob`);
        assert.equal(prunedSeqs.length, 0, 'P3: blob: fetch must NOT prune unsynced cookie mutations');

        nextFetchResp = new Response('ok', { status: 200 });
        await globalThis.window.fetch('/ok-test');
        assert.deepEqual(prunedSeqs, [7], 'normal 200 same-origin fetch commits unsynced cookie mutations');
      } finally {
        if (savedWin === undefined) delete globalThis.window;
        else globalThis.window = savedWin;
      }
    } finally {
      globalThis.XMLHttpRequest = savedXHR;
      if (savedLoc === undefined) delete globalThis.location;
      else Object.defineProperty(globalThis, 'location', { configurable: true, value: savedLoc });
      if (savedDoc === undefined) delete globalThis.document;
      else Object.defineProperty(globalThis, 'document', { configurable: true, value: savedDoc });
      console.error = savedErr;
    }
  }

  // 3. A3: SSE auto-reconnects on gateway x-p2p-tunnel-unavailable: 1, strips upstream spoof, closes on genuine upstream 503.
  {
    const spoofed = fetchMod.buildSafeResponseHeaders(
      [
        { name: 'x-p2p-tunnel-unavailable', value: '1' },
        { name: 'x-p2p-sw-evicted', value: '1' },
        { name: 'content-type', value: 'text/plain' },
      ],
      { stripContentLength: false }
    );
    assert.equal(spoofed.headers.get('x-p2p-tunnel-unavailable'), null, 'A3: upstream must not spoof x-p2p-tunnel-unavailable');
    assert.equal(spoofed.headers.get('x-p2p-sw-evicted'), null, 'A3: upstream must not spoof x-p2p-sw-evicted');

    // SW handleFetchEvent attaches x-p2p-tunnel-unavailable: 1 for transient RESP_ERROR.
    const reg = new regMod.SessionRegistry(new Set(['https://portal.example']));
    const ch = new MessageChannel();
    reg.attachPort('tab-r8-sse', 'https://portal.example', { nodeId: 'n', backendOrigin: 'http://127.0.0.1:8080', sameSiteMode: false }, ch.port1);
    reg.bindClient('c-sse', 'tab-r8-sse', true);
    ch.port2.onmessage = (ev) => {
      if (ev.data?.type === 'TUNNEL_FETCH_REQUEST') {
        const reqPort = ev.ports[0];
        reqPort.postMessage({ type: 'RESP_ERROR', status: 503, message: 'P2P tunnel is not connected', transient: true });
        reqPort.close();
      }
    };
    const errResp = await fetchMod.handleFetchEvent(
      { location: { origin: swOrigin }, clients: { get: async () => undefined } },
      reg,
      {
        clientId: 'c-sse',
        resultingClientId: '',
        replacesClientId: '',
        request: new Request(`${swOrigin}/events`, { method: 'GET' }),
        waitUntil() {},
      }
    );
    assert.equal(errResp.status, 503);
    assert.equal(errResp.headers.get('x-p2p-tunnel-unavailable'), '1');
    ch.port1.close();
    ch.port2.close();

    // VirtualEventSource reconnects after mid-stream drop + gateway 503 x-p2p-tunnel-unavailable: 1, carrying Last-Event-ID!
    let attempt = 0;
    const seenLastIds = [];
    const VirtualES = esMod.createVirtualEventSourceClass(
      { nodeId: 'n', portalOrigin: 'https://portal.example', backendOrigin: 'http://127.0.0.1:8080' },
      {
        currentOrigin: swOrigin,
        baseHref: `${swOrigin}/`,
        fetchImpl: async (_url, init) => {
          attempt++;
          const hdrs = new Headers(init?.headers);
          seenLastIds.push(hdrs.get('last-event-id') || '');
          if (attempt === 1) {
            // Open briefly, set retry: 100 and id: 41, then drop stream (simulating P2P tunnel drop)
            return new Response(
              new ReadableStream({
                start(c) {
                  c.enqueue(new TextEncoder().encode('retry: 100\nid: 41\ndata: before-drop\n\n'));
                  c.close();
                },
              }),
              { status: 200, headers: { 'content-type': 'text/event-stream' } }
            );
          }
          if (attempt === 2) {
            // Reconnect attempt while Agent is still restarting -> gateway 503 with x-p2p-tunnel-unavailable: 1
            return new Response('tunnel down', {
              status: 503,
              headers: { 'content-type': 'text/plain', 'x-p2p-tunnel-unavailable': '1' },
            });
          }
          return new Response(
            new ReadableStream({
              start(c) {
                c.enqueue(new TextEncoder().encode('id: 42\ndata: recovered\n\n'));
              },
            }),
            { status: 200, headers: { 'content-type': 'text/event-stream' } }
          );
        },
      }
    );
    const es = new VirtualES('/events');
    const msgs = [];
    const received = await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`SSE did not reconnect (attempt=${attempt}, state=${es.readyState})`)), 3500);
      let sawErrorWhileConnecting = false;
      es.onerror = () => {
        if (es.readyState === 0) sawErrorWhileConnecting = true;
      };
      es.onmessage = (ev) => {
        msgs.push({ data: ev.data, id: ev.lastEventId });
        if (ev.data === 'recovered') {
          clearTimeout(t);
          resolve({ msgs, sawErrorWhileConnecting, attempt });
        }
      };
    });
    es.close();
    assert.deepEqual(received.msgs, [
      { data: 'before-drop', id: '41' },
      { data: 'recovered', id: '42' },
    ]);
    assert.equal(received.sawErrorWhileConnecting, true);
    assert.equal(received.attempt, 3);
    assert.deepEqual(seenLastIds, ['', '41', '41'], 'A3: Last-Event-ID must survive transient 503 tunnel outage');

    // Genuine upstream HTTP 503 (without x-p2p-tunnel-unavailable) MUST close (readyState === 2).
    const VirtualES503 = esMod.createVirtualEventSourceClass(
      { nodeId: 'n', portalOrigin: 'https://portal.example', backendOrigin: 'http://127.0.0.1:8080' },
      {
        currentOrigin: swOrigin,
        baseHref: `${swOrigin}/`,
        fetchImpl: async () => new Response('upstream maintenance', { status: 503, headers: { 'content-type': 'text/plain' } }),
      }
    );
    const esClosed = new VirtualES503('/events');
    const closedState = await new Promise((resolve) => {
      esClosed.onerror = () => resolve(esClosed.readyState);
    });
    assert.equal(closedState, 2, 'genuine upstream HTTP 503 must close EventSource (CLOSED=2)');
  }

  // 4. A4: SW preserves plaintext Content-Length on transparent gzip non-HTML response, strips on HTML & legacy CE.
  {
    const reg = new regMod.SessionRegistry(new Set(['https://portal.example']));
    const ch = new MessageChannel();
    reg.attachPort('tab-r8-cl', 'https://portal.example', { nodeId: 'n', backendOrigin: 'http://127.0.0.1:8080', sameSiteMode: false }, ch.port1);
    reg.bindClient('c-cl', 'tab-r8-cl', true);
    const plain2048 = 'A'.repeat(2048);
    ch.port2.onmessage = (ev) => {
      if (ev.data?.type === 'TUNNEL_FETCH_REQUEST') {
        const reqPort = ev.ports[0];
        reqPort.postMessage({ type: 'REQ_ACK', reqId: ev.data.reqId });
        const gz = new Blob([ev.data.target === '/doc' ? `<html><body>${plain2048}</body></html>` : plain2048])
          .stream()
          .pipeThrough(new CompressionStream('gzip'));
        const hdrs =
          ev.data.target === '/doc'
            ? [
                { name: 'content-type', value: 'text/html; charset=utf-8' },
                { name: 'content-length', value: String(plain2048.length + 26) },
              ]
            : ev.data.target === '/legacy-ce'
              ? [
                  { name: 'content-type', value: 'text/plain' },
                  { name: 'content-encoding', value: 'gzip' },
                  { name: 'content-length', value: '50' },
                ]
              : [
                  { name: 'content-type', value: 'text/plain' },
                  { name: 'content-length', value: '2048' },
                ];
        reqPort.postMessage(
          { type: 'RESP_START', status: 200, respFlags: tlvMod.RespFlag.DECOMPRESS_GZIP, headers: hdrs, cookieDeltas: [], hasBody: true, bodyStream: gz },
          [gz]
        );
        reqPort.close();
      }
    };
    const rPlain = await fetchMod.handleFetchEvent(
      { location: { origin: swOrigin }, clients: { get: async () => undefined } },
      reg,
      { clientId: 'c-cl', resultingClientId: '', replacesClientId: '', request: new Request(`${swOrigin}/data.txt`), waitUntil() {} }
    );
    assert.equal(rPlain.headers.get('content-length'), '2048', 'A4: transparent tunnel gzip must preserve plaintext Content-Length');
    assert.equal((await rPlain.text()).length, 2048);

    const navReq = new Request(`${swOrigin}/doc`);
    Object.defineProperty(navReq, 'mode', { value: 'navigate' });
    Object.defineProperty(navReq, 'destination', { value: 'iframe' });
    const rHtml = await fetchMod.handleFetchEvent(
      { location: { origin: swOrigin }, clients: { get: async () => undefined } },
      reg,
      { clientId: 'c-cl', resultingClientId: 'c-cl-2', replacesClientId: '', request: navReq, waitUntil() {} }
    );
    assert.equal(rHtml.headers.get('content-length'), null, 'A4: injected HTML must still strip Content-Length');
    await rHtml.text();

    const rLegacy = await fetchMod.handleFetchEvent(
      { location: { origin: swOrigin }, clients: { get: async () => undefined } },
      reg,
      { clientId: 'c-cl', resultingClientId: '', replacesClientId: '', request: new Request(`${swOrigin}/legacy-ce`), waitUntil() {} }
    );
    assert.equal(rLegacy.headers.get('content-length'), null, 'A4: legacy unstripped CE + DECOMPRESS_GZIP must still strip wire Content-Length');
    await rLegacy.text();

    ch.port1.close();
    ch.port2.close();
  }

  // 5. A5: Portal Share Modal defaults the read-only checkbox to checked (least privilege).
  {
    const savedDoc = globalThis.document;
    const savedWin = globalThis.window;
    const savedHtmlEl = globalThis.HTMLElement;
    const createdInputs = [];
    const createdForms = [];
    const mkEl = (tag) => {
      const el = {
        tagName: tag.toUpperCase(),
        className: '',
        textContent: '',
        style: {},
        children: [],
        checked: false,
        type: '',
        value: '',
        disabled: false,
        appendChild(c) {
          this.children.push(c);
          return c;
        },
        append(...args) {
          this.children.push(...args);
        },
        replaceChildren(...args) {
          this.children = [...args];
        },
        setAttribute() {},
        querySelector() {
          return null;
        },
        querySelectorAll() {
          return [];
        },
        remove() {},
        addEventListener() {},
        focus() {},
      };
      if (tag === 'input') createdInputs.push(el);
      if (tag === 'form') createdForms.push(el);
      return el;
    };
    try {
      globalThis.HTMLElement = class FakeHTMLElement {};
      globalThis.window = {
        addEventListener() {},
        removeEventListener() {},
      };
      globalThis.document = {
        createElement: mkEl,
        body: mkEl('body'),
        activeElement: null,
        addEventListener() {},
        removeEventListener() {},
      };
      const host = mkEl('div');
      const mgr = new modalsMod.PortalModals(host);
      let mintedOpts = null;
      mgr.showShareModal('demo', 'https://portal.example', {
        mint: async (opts) => {
          mintedOpts = opts;
          return { ok: true, token: 'tok1', pk_hash: 'PK123' };
        },
        list: async () => ({ ok: true, records: [] }),
        revoke: async () => ({ ok: true }),
      });
      const roCheckbox = createdInputs.find((i) => i.type === 'checkbox');
      assert.ok(roCheckbox, 'share modal must render a read-only checkbox');
      assert.equal(roCheckbox.checked, true, 'A5: share modal read-only checkbox MUST default to checked=true');
      assert.ok(createdForms[0]?.onsubmit, 'share modal must wire form.onsubmit');
      await createdForms[0].onsubmit({ preventDefault() {} });
      assert.equal(mintedOpts?.readonly, true, 'A5: submitting unmodified share modal MUST mint readonly: true');
      mgr.close();
    } finally {
      if (savedDoc === undefined) delete globalThis.document;
      else globalThis.document = savedDoc;
      if (savedWin === undefined) delete globalThis.window;
      else globalThis.window = savedWin;
      if (savedHtmlEl === undefined) delete globalThis.HTMLElement;
      else globalThis.HTMLElement = savedHtmlEl;
    }
  }

  // 6. A7: Z_SYNC_FLUSH truncated gzip fallback (18 B vector) + strict negative security tests.
  {
    const syncFlushVec = new Uint8Array(Buffer.from('1f8b0800000000000003f2f706000000ffff', 'hex'));
    assert.equal(decompMod.parseGzipHeaderLength(syncFlushVec), 10);
    assert.equal(decompMod.parseGzipHeaderLength(new Uint8Array([0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])), -1);
    // Header with FNAME ("a.txt\0") -> 10 + 6 = 16
    assert.equal(
      decompMod.parseGzipHeaderLength(new Uint8Array([0x1f, 0x8b, 0x08, 0x08, 0, 0, 0, 0, 0, 3, 0x61, 0x2e, 0x74, 0x78, 0x74, 0x00, 0x03, 0x00])),
      16
    );
    // Reserved FLG bit 0x20 -> -1
    assert.equal(
      decompMod.parseGzipHeaderLength(new Uint8Array([0x1f, 0x8b, 0x08, 0x20, 0, 0, 0, 0, 0, 3, 0, 0, 0xff, 0xff])),
      -1
    );
    // P1 #2: Corrupted FHCRC (FLG=0x02 with wrong CRC16 0xdead) MUST be rejected by parseGzipHeaderLength AND pipeline!
    const badFhcrc = new Uint8Array(Buffer.from('1f8b0802000000000003deadf2f706000000ffff', 'hex'));
    assert.equal(decompMod.parseGzipHeaderLength(badFhcrc), -1, 'P1 #2: corrupted FHCRC must fail parseGzipHeaderLength');

    const readStreamDetail = async (chunks, failAfterAll = false) => {
      let i = 0;
      const src = new ReadableStream({
        pull(c) {
          if (i < chunks.length) {
            c.enqueue(chunks[i++]);
          } else if (failAfterAll) {
            c.error(new Error('tunnel reset'));
          } else {
            c.close();
          }
        },
      });
      const out = decompMod.pipeThroughBoundedDecompression(src, 'gzip');
      const r = out.getReader();
      const parts = [];
      try {
        while (true) {
          const { done, value } = await r.read();
          if (done) break;
          parts.push(Buffer.from(value));
        }
        return { ok: true, text: Buffer.concat(parts).toString('utf8'), emittedChunks: parts.length };
      } catch (err) {
        return { ok: false, err, emittedChunks: parts.length, partial: Buffer.concat(parts).toString('utf8') };
      }
    };
    const readStreamText = async (chunks, failAfterAll = false) => {
      const res = await readStreamDetail(chunks, failAfterAll);
      if (!res.ok) throw res.err;
      return res.text;
    };

    // 6a. Fast-close single-chunk 18 B Z_SYNC_FLUSH -> "OK"
    assert.equal(await readStreamText([syncFlushVec]), 'OK');

    // 6b. Byte-by-byte slow-close 18 B Z_SYNC_FLUSH -> exact "OK" (zero duplicates, zero loss)
    const byteChunks = Array.from(syncFlushVec, (b) => new Uint8Array([b]));
    assert.equal(await readStreamText(byteChunks), 'OK');

    // 6c. Multi-chunk Z_SYNC_FLUSH gzip generated by Node zlib (without calling end() trailer)
    const syncFlushBuf = await new Promise((resolve, reject) => {
      const gz = zlib.createGzip();
      const bufs = [];
      gz.on('data', (d) => bufs.push(d));
      gz.on('error', reject);
      gz.write('hello ', () => {
        gz.flush(zlib.constants.Z_SYNC_FLUSH, () => {
          gz.write('trailerless-sync-flush!', () => {
            gz.flush(zlib.constants.Z_SYNC_FLUSH, () => {
              resolve(new Uint8Array(Buffer.concat(bufs)));
              gz.destroy();
            });
          });
        });
      });
    });
    assert.equal(await readStreamText([syncFlushBuf.subarray(0, 14), syncFlushBuf.subarray(14)]), 'hello trailerless-sync-flush!');

    // 6d. Negative: corrupted FHCRC + Z_SYNC_FLUSH MUST reject with 0 bytes emitted (P1 #2).
    const badFhcrcRes = await readStreamDetail([badFhcrc]);
    assert.equal(badFhcrcRes.ok, false, 'P1 #2: corrupted FHCRC must be rejected');
    assert.equal(badFhcrcRes.emittedChunks, 0);

    // 6e. Negative: standard gzip with bad CRC32 MUST reject.
    const badCrc = new Uint8Array(zlib.gzipSync(Buffer.from('integrity-check')));
    badCrc[badCrc.length - 8] ^= 0xff;
    await assert.rejects(() => readStreamText([badCrc]));

    // 6f. Negative (P2 #8): forged bad CRC32 with 00 00 ff ff ISIZE MUST reject with 0 bytes leaked!
    const forgedTrailer = new Uint8Array(zlib.gzipSync(Buffer.from('CORRUPT-DATA-SHOULD-NOT-LEAK')));
    forgedTrailer[forgedTrailer.length - 8] ^= 0xff;
    forgedTrailer[forgedTrailer.length - 4] = 0x00;
    forgedTrailer[forgedTrailer.length - 3] = 0x00;
    forgedTrailer[forgedTrailer.length - 2] = 0xff;
    forgedTrailer[forgedTrailer.length - 1] = 0xff;
    const forgedRes = await readStreamDetail([forgedTrailer]);
    assert.equal(forgedRes.ok, false, 'forged bad-CRC with 00 00 ff ff ISIZE must be rejected');
    assert.equal(forgedRes.emittedChunks, 0, 'P2 #8: forged bad-CRC with 00 00 ff ff ISIZE must leak 0 bytes before rejecting');

    // 6g. Negative: mid-stream truncation without 00 00 ff ff MUST reject.
    const validGz = new Uint8Array(zlib.gzipSync(Buffer.from('truncated-mid-stream-payload')));
    await assert.rejects(() => readStreamText([validGz.subarray(0, validGz.length - 5)]));

    // 6h. Negative: garbage bytes ending in 00 00 ff ff MUST reject.
    await assert.rejects(() => readStreamText([new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 0x00, 0x00, 0xff, 0xff])]));

    // 6i. Negative: valid RFC 1952 header + invalid deflate bytes ending in 00 00 ff ff MUST reject.
    const badDeflate = new Uint8Array([0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 3, 0xff, 0xff, 0xff, 0x00, 0x00, 0xff, 0xff]);
    await assert.rejects(() => readStreamText([badDeflate]));

    // 6j. Negative: transport error after Z_SYNC_FLUSH bytes (not clean HTTP EOF) MUST reject!
    await assert.rejects(() => readStreamText([syncFlushVec], true), /tunnel reset/);
  }
});

test('Round 9 black-box regressions (R-01, R-03, R-08, R-15): UTF-8 ByteString response headers, >1024 header 400 Fail-Closed, RATE_LIMITED UI & COI banner copy', async () => {
  const swOrigin = 'https://sbx-r9.sandbox.example';
  const portalOrigin = 'https://portal.example';

  // 1. R-01: Non-ASCII response headers (including U+0080..U+00FF like `café` and >0xFF like `中文-Ω`)
  //    preserve exact UTF-8 Fetch ByteString bytes, control chars are stripped, Content-Disposition keeps
  //    RFC 5987, and Location percent-encodes ALL >=0x80 code points (RFC 3986) to prevent Chromium SW double-encoding.
  {
    const val = 'café-值-中文-Ω';
    const bs = fetchMod.sanitizeResponseHeaderValue('x-utf8', val);
    const bytes = Uint8Array.from(bs, (c) => c.charCodeAt(0));
    assert.equal(Buffer.from(bytes).toString('hex'), '636166c3a92de580bc2de4b8ade696872dcea9');
    assert.equal(new TextDecoder('utf-8', { fatal: true }).decode(bytes), val);
    // Must be accepted by standard Fetch Headers without TypeError!
    const h = new Headers();
    h.set('x-utf8', bs);
    assert.equal(h.get('x-utf8'), bs);

    // Control chars (\r, \n, \0) MUST still be stripped while HTAB (0x09) passes and C1 U+0080..U+009F UTF-8 encodes cleanly.
    assert.equal(fetchMod.sanitizeResponseHeaderValue('x-ctl', 'a\r\nb\x00\tc\u0080\u009f'), 'ab\tc\u00c2\u0080\u00c2\u009f');
    // Lone surrogate MUST NOT throw in either generic header or Location.
    const loneBs = fetchMod.sanitizeResponseHeaderValue('x-lone', 'a\uD800b');
    assert.doesNotThrow(() => new Headers().set('x-lone', loneBs));
    assert.equal(fetchMod.sanitizeResponseHeaderValue('Location', '/a\uD800b'), '/a_b');

    // Content-Disposition MUST remain normalized via RFC 6266 / 5987.
    const cd = fetchMod.sanitizeResponseHeaderValue('Content-Disposition', 'attachment; filename="中文名.txt"');
    assert.ok(cd.includes("filename*=UTF-8''%E4%B8%AD%E6%96%87%E5%90%8D.txt"));

    // Location MUST stay RFC 3986 ASCII percent-encoded for BOTH U+0080..U+00FF (`café`) AND >0xFF (`中文`).
    const locAscii = fetchMod.sanitizeResponseHeaderValue('Location', 'https://other.example/café/中文/路径');
    assert.equal(locAscii, 'https://other.example/caf%C3%A9/%E4%B8%AD%E6%96%87/%E8%B7%AF%E5%BE%84');
    const inter = fetchMod.buildCrossOriginRedirectInterstitial(
      locAscii,
      `${swOrigin}/start`,
      `${swOrigin}/`,
      swOrigin,
      portalOrigin
    );
    assert.ok(inter instanceof Response);
    const html = await inter.text();
    assert.ok(
      html.includes('https://other.example/caf%C3%A9/%E4%B8%AD%E6%96%87/%E8%B7%AF%E5%BE%84'),
      `expected single UTF-8 percent-encoded URL in interstitial, got: ${html.slice(0, 600)}`
    );
    // Also verify raw UTF-8 ByteString Location decodes cleanly without double-encoding.
    const rawBsLoc = 'https://other.example/\u00e4\u00b8\u00ad\u00e6\u0096\u0087';
    const interBs = fetchMod.buildCrossOriginRedirectInterstitial(
      rawBsLoc,
      `${swOrigin}/start`,
      `${swOrigin}/`,
      swOrigin,
      portalOrigin
    );
    assert.ok((await interBs.text()).includes('https://other.example/%E4%B8%AD%E6%96%87'));
  }

  // 2. R-03: sanitizeSandboxHeaders bounds copy to MAX_HEADER_COUNT + 1 (1025) so TunnelBridge
  //    fails closed with HTTP 400 instead of silently truncating >1024 request headers.
  {
    const mkHeaders = (n) => Array.from({ length: n }, (_, i) => ({ name: `x-h-${i}`, value: '1' }));
    assert.equal(portalBridgeMod.sanitizeSandboxHeaders(mkHeaders(1024)).length, 1024);
    assert.equal(portalBridgeMod.sanitizeSandboxHeaders(mkHeaders(1025)).length, 1025);
    assert.equal(portalBridgeMod.sanitizeSandboxHeaders(mkHeaders(2000)).length, 1025);

    // Forbidden headers stripped BEFORE counting: 1020 valid + 10 forbidden => 1020 (allowed).
    const mixed = mkHeaders(1020).concat(Array.from({ length: 10 }, () => ({ name: 'x-p2p-upload-id', value: 'bad' })));
    assert.equal(portalBridgeMod.sanitizeSandboxHeaders(mixed).length, 1020);

    // End-to-end TunnelBridge.handleFetchRequest negative test: 1025 headers -> RESP_ERROR 400 & 0 mux calls!
    let muxOpened = 0;
    const bridge = new portalBridgeMod.TunnelBridge();
    bridge.setContext(
      {
        isClosed: false,
        async openHTTPStream() {
          muxOpened++;
          throw new Error('must not be called for >1024 headers');
        },
      },
      swOrigin,
      { nodeId: 'r9', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
      null
    );
    const ch = new MessageChannel();
    try {
      const respErrP = new Promise((resolve) => {
        ch.port1.onmessage = (ev) => {
          if (ev.data?.type === 'RESP_ERROR') resolve(ev.data);
        };
      });
      await bridge.handleFetchRequest(
        {
          type: 'TUNNEL_FETCH_REQUEST',
          reqId: 'r9-1025',
          method: 'GET',
          target: '/many',
          headers: mkHeaders(1025),
          fetchCtx: 0,
          hasBody: false,
        },
        ch.port2
      );
      const errMsg = await respErrP;
      assert.equal(errMsg.status, 400, 'R-03: >1024 headers MUST fail closed with HTTP 400');
      assert.match(errMsg.message, /too many headers/i);
      assert.equal(muxOpened, 0, 'R-03: >1024 headers MUST be rejected before opening P2P stream');
    } finally {
      ch.port1.close();
      ch.port2.close();
      bridge.destroy();
    }
  }

  // 3. R-08 & R-15: localizeStatusNotice renders explicit rate-limit & busy notices (ZH/EN) instead of
  //    generic network-disconnect copy, and COI banner informs visitors of reload + password re-entry.
  {
    const i18nMod = await loadTsModule('web/src/portal/i18n.ts');
    const origLang = i18nMod.getLang();
    try {
      i18nMod.setLang('en');
      const rlSecEn = i18nMod.localizeStatusNotice(
        'error',
        'homeserver',
        '[RATE_LIMITED] too many failed authentication attempts (retry after 295s)'
      );
      assert.equal(rlSecEn.title, 'Too Many Failed Attempts');
      assert.ok(rlSecEn.desc.includes('295s'), `expected 295s in EN desc, got: ${rlSecEn.desc}`);
      assert.equal(rlSecEn.desc.includes('interrupted'), false);

      const rlGenericEn = i18nMod.localizeStatusNotice('error', 'homeserver', '[OFFER_RATE_LIMITED] too many offers');
      assert.equal(rlGenericEn.title, 'Too Many Connection Attempts');
      assert.ok(rlGenericEn.desc.includes('rate-limited'));

      // P2-2 negative: overflowing retry-after digits MUST NOT render "Infinitys".
      const rlOverflowEn = i18nMod.localizeStatusNotice(
        'error',
        'homeserver',
        `[RATE_LIMITED] locked (retry after ${'9'.repeat(320)}s)`
      );
      assert.equal(rlOverflowEn.title, 'Too Many Connection Attempts');
      assert.equal(rlOverflowEn.desc.includes('Infinity'), false);

      const busyEn = i18nMod.localizeStatusNotice('error', 'homeserver', '[AGENT_BUSY] too many concurrent offers');
      assert.equal(busyEn.title, 'Node Currently Busy');

      assert.ok(i18nMod.t('banner.coiRequired').toLowerCase().includes('password'));
      assert.ok(i18nMod.t('banner.coiRequired').toLowerCase().includes('reload'));

      i18nMod.setLang('zh');
      const rlSecZh = i18nMod.localizeStatusNotice(
        'error',
        'homeserver',
        '[RATE_LIMITED] too many failed authentication attempts (retry after 180s)'
      );
      assert.equal(rlSecZh.title, '验证失败次数过多');
      assert.ok(rlSecZh.desc.includes('180'), `expected 180 in ZH desc, got: ${rlSecZh.desc}`);
      const rlOfferZh = i18nMod.localizeStatusNotice('error', 'homeserver', '[OFFER_RATE_LIMITED] too many offers');
      assert.equal(rlOfferZh.title, '连接尝试过于频繁');
      assert.ok(i18nMod.t('banner.coiRequired').includes('密码'));
      assert.ok(i18nMod.t('banner.coiRequired').includes('重载'));
    } finally {
      i18nMod.setLang(origLang);
    }
  }

  // 4. R-08 real PeerSession: signaling ErrorDTO with code=RATE_LIMITED propagates `[RATE_LIMITED]`
  //    through onStatus('error', detail) so Portal UI renders the localized rate-limit notice.
  {
    const peerMod = await loadTsModule('web/src/portal/core/peer_session.ts');
    const i18nMod = await loadTsModule('web/src/portal/i18n.ts');
    const sockets = [];
    class MockWS {
      static OPEN = 1;
      static CLOSED = 3;
      constructor(url) {
        this.url = url;
        this.readyState = MockWS.OPEN;
        this.onopen = null;
        this.onmessage = null;
        this.onerror = null;
        this.onclose = null;
        sockets.push(this);
        queueMicrotask(() => this.onopen?.());
      }
      send() {}
      close() {
        this.readyState = MockWS.CLOSED;
      }
      _recv(obj) {
        this.onmessage?.({ data: JSON.stringify(obj) });
      }
    }
    const origWS = globalThis.WebSocket;
    const origLoc = globalThis.location;
    const origLang = i18nMod.getLang();
    globalThis.WebSocket = MockWS;
    globalThis.location = { origin: 'https://portal.example.com', protocol: 'https:', host: 'portal.example.com' };
    let sess = null;
    try {
      const statuses = [];
      sess = new peerMod.PeerSession(
        'r9-rl',
        'https://portal.example.com',
        false,
        '',
        '',
        { customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false },
        {
          onStatus: (st, detail) => statuses.push({ st, detail }),
          onLog: () => {},
          onAuthRequired: () => {},
          onAuthFailed: () => {},
          onKeyMismatch: () => {},
          onAuthenticated: () => {},
          onDisconnected: () => {},
        }
      );
      void sess.connect();
      await Promise.resolve();
      assert.equal(sockets.length, 1);
      sockets[0]._recv({
        type: 'error',
        code: 'RATE_LIMITED',
        error: 'too many failed authentication attempts (retry after 240s)',
      });
      // EXT-08 regression: flush microtasks so closeSignaling()'s rejected connectPromise settles,
      // and verify PeerSession.connect() catch does NOT overwrite [RATE_LIMITED] with 'Signaling client closed'.
      await flushEventLoop();
      const errStatuses = statuses.filter((s) => s.st === 'error');
      assert.equal(errStatuses.length, 1, `expected single error status, got ${JSON.stringify(errStatuses)}`);
      const errStatus = errStatuses[0];
      assert.equal(
        errStatus.detail,
        '[RATE_LIMITED] too many failed authentication attempts (retry after 240s)'
      );
      i18nMod.setLang('en');
      const notice = i18nMod.localizeStatusNotice('error', 'r9-rl', errStatus.detail);
      assert.equal(notice.title, 'Too Many Failed Attempts');
      assert.ok(notice.desc.includes('240s'));
    } finally {
      sess?.destroy();
      i18nMod.setLang(origLang);
      globalThis.WebSocket = origWS;
      globalThis.location = origLoc;
    }
  }

  // 5. SignalingClient joinTimer lifecycle & stale-onclose isolation (zero leaked timers, zero real sleep).
  {
    const sigMod = await loadTsModule('web/src/portal/core/signaling_client.ts');
    const sockets = [];
    class FakeWS {
      static OPEN = 1;
      static CLOSED = 3;
      constructor() {
        this.readyState = FakeWS.OPEN;
        this.onopen = null;
        this.onmessage = null;
        this.onerror = null;
        this.onclose = null;
        sockets.push(this);
      }
      send() {}
      close() {
        this.readyState = FakeWS.CLOSED;
      }
    }
    let nextTimerId = 1;
    const activeTimers = new Map();
    const origWS = globalThis.WebSocket;
    const origLoc = globalThis.location;
    const origSetTimeout = globalThis.setTimeout;
    const origClearTimeout = globalThis.clearTimeout;
    globalThis.WebSocket = FakeWS;
    globalThis.location = { origin: 'https://portal.example.com', protocol: 'https:', host: 'portal.example.com' };
    globalThis.setTimeout = (fn, ms) => {
      const id = nextTimerId++;
      activeTimers.set(id, { fn, ms });
      return id;
    };
    globalThis.clearTimeout = (id) => {
      activeTimers.delete(id);
    };
    try {
      // 5a. EXT-08: close() before joined clears joinTimer AND rejects pending connectPromise (no hang/leak).
      const sClose = new sigMod.SignalingClient('n-close', {});
      const closeP = sClose.connect();
      assert.equal(activeTimers.size, 1);
      sClose.close();
      assert.equal(activeTimers.size, 0, 'SignalingClient.close() must clear pending joinTimer');
      await assert.rejects(closeP, /Signaling client closed/i, 'SignalingClient.close() must reject pending connect()');

      // 5b. joined clears joinTimer cleanly.
      const sJoin = new sigMod.SignalingClient('n-join', {});
      const joinP = sJoin.connect();
      assert.equal(activeTimers.size, 1);
      sockets[sockets.length - 1].onmessage?.({
        data: JSON.stringify({ type: 'joined', node_id: 'n-join', session_id: 's1', online: true }),
      });
      await joinP;
      assert.equal(activeTimers.size, 0, 'SignalingClient joined must clear joinTimer');
      sJoin.close();

      // 5c. Negative: stale ws1.onclose arriving AFTER ws1.onerror + immediate connect() #2 MUST NOT disarm ws2's joinTimer!
      const sRetry = new sigMod.SignalingClient('n-retry', {});
      const p1 = sRetry.connect();
      const ws1 = sockets[sockets.length - 1];
      const staleOnClose = ws1.onclose;
      assert.equal(activeTimers.size, 1);
      ws1.onerror?.();
      await assert.rejects(p1, /connection failed/i);
      assert.equal(activeTimers.size, 0, 'ws1.onerror must clear timer1');

      const p2 = sRetry.connect();
      assert.equal(activeTimers.size, 1);
      const timer2Id = [...activeTimers.keys()][0];
      // Simulate delayed async WHATWG close event firing on stale ws1!
      staleOnClose?.();
      assert.equal(activeTimers.has(timer2Id), true, 'stale ws1.onclose MUST NOT clear newer connect() joinTimer');

      // Firing timer2 still times out stalled connect() #2 cleanly.
      const entry = activeTimers.get(timer2Id);
      activeTimers.delete(timer2Id);
      entry.fn();
      await assert.rejects(p2, /join timeout/i);
      assert.equal(activeTimers.size, 0);
      sRetry.close();
    } finally {
      globalThis.WebSocket = origWS;
      globalThis.location = origLoc;
      globalThis.setTimeout = origSetTimeout;
      globalThis.clearTimeout = origClearTimeout;
    }
  }
});

test('TD-FE-01: least-privilege backendOrigin/path CSP source rewriting (HTTP/HTTPS/WS/WSS, default ports, case-sensitive paths, anti-spoofing & whole-origin object-src)', () => {
  const swOrigin = 'https://sbx-a1b2c3.sandbox.example';
  const backendHttps = 'https://intranet.internal:8080';
  const backendHttpsDefaultPort = 'https://intranet.internal:443';
  const backendHttpDefaultPort = 'http://intranet.internal:80';

  // 1. Exact origin matches (with/without trailing slash, default ports, case-insensitive host/scheme) -> 'self'
  const exactRes = fetchMod.rewriteUpstreamCsp(
    "default-src https://intranet.internal:8080; img-src https://intranet.internal:8080/; connect-src wss://intranet.internal:8080/",
    { swOrigin, backendOrigin: backendHttps }
  );
  assert.ok(exactRes.policy.includes("default-src 'self'"));
  assert.ok(exactRes.policy.includes("img-src 'self'"));
  assert.ok(exactRes.policy.includes("connect-src 'self'"));

  const defPortHttps = fetchMod.rewriteUpstreamCsp(
    "img-src HTTPS://Intranet.Internal:443/ https://intranet.internal/Assets/Logo.PNG; connect-src WSS://intranet.internal:443/api/WsStream",
    { swOrigin, backendOrigin: backendHttpsDefaultPort }
  );
  assert.ok(defPortHttps.policy.includes("img-src 'self' https://sbx-a1b2c3.sandbox.example/Assets/Logo.PNG"));
  assert.ok(
    defPortHttps.policy.includes('connect-src wss://sbx-a1b2c3.sandbox.example/api/WsStream'),
    `expected case-preserving wss path rewrite, got: ${defPortHttps.policy}`
  );

  const defPortHttp = fetchMod.rewriteUpstreamCsp(
    "script-src http://intranet.internal/static/js/; connect-src ws://intranet.internal:80/live/",
    { swOrigin: 'http://sbx.localhost:8888', backendOrigin: backendHttpDefaultPort }
  );
  assert.ok(defPortHttp.policy.includes('http://sbx.localhost:8888/static/js/'));
  assert.ok(defPortHttp.policy.includes('http://sbx.localhost:8888/__p2p_gw__/boot.js'));
  assert.equal(
    defPortHttp.policy.includes("script-src 'self'"),
    false,
    `path-scoped script-src MUST NOT widen to 'self', got: ${defPortHttp.policy}`
  );
  assert.ok(defPortHttp.policy.includes('connect-src ws://sbx.localhost:8888/live/'));

  // 2. Fallback to 'self' ONLY when swOrigin is omitted
  const noSwOriginRes = fetchMod.rewriteUpstreamCsp(
    'img-src https://intranet.internal:8080/static/img/',
    { backendOrigin: backendHttps }
  );
  assert.equal(noSwOriginRes.policy, "img-src 'self'");

  // 3. Path-scoped WS token on non-connect-src directive or scheme mismatch MUST stay untouched
  const schemeMismatch = fetchMod.rewriteUpstreamCsp(
    'script-src wss://intranet.internal:8080/ws/ http://intranet.internal:8080/static/; connect-src ws://intranet.internal:8080/ws/',
    { swOrigin, backendOrigin: backendHttps }
  );
  assert.ok(schemeMismatch.policy.includes('wss://intranet.internal:8080/ws/'));
  assert.ok(schemeMismatch.policy.includes('http://intranet.internal:8080/static/'));
  assert.ok(schemeMismatch.policy.includes('ws://intranet.internal:8080/ws/'));
  assert.equal(schemeMismatch.policy.includes('sbx-a1b2c3.sandbox.example/ws/'), false);
  assert.equal(schemeMismatch.policy.includes('sbx-a1b2c3.sandbox.example/static/'), false);

  // 4. Fail-Closed anti-spoofing negative tests: userinfo, empty userinfo, suffix, port, query, fragment, backslash, dot-segments (literal + percent-encoded), empty/leading-zero port, non-canonical IPv4, CTL/delimiter injection, Kelvin sign
  const spoofTokens = [
    'https://intranet.internal:8080@evil.example/static/',
    'https://@intranet.internal:8080/static/',
    'https://intranet.internal.evil.example/static/',
    'https://intranet.internal:80800/static/',
    'https://intranet.internal:8080/static/?q=1',
    'https://intranet.internal:8080/static/?',
    'https://intranet.internal:8080/static/#frag',
    'https://intranet.internal:8080\\static',
    'https://intranet.internal:8080/static/..',
    'https://intranet.internal:8080/static/../admin/',
    'https://intranet.internal:8080/./static/',
    'https://intranet.internal:8080/static/sub/%2e%2e/',
    'https://intranet.internal:8080/static/sub/%2e%2e',
    'https://intranet.internal:8080/static/%2e/app.js',
    'https://intranet.internal:8080/static/sub/.%2E/secret.js',
    'https://intranet.internal:8080/static/sub/%2E./secret.js',
    'https://intranet.internal:08080/static/js/',
    'https://intranet.internal:8080/static/ ',
    'https://intranet.internal:8080/static/;script-src',
    'https://intranet.internal:8080/static/,default-src',
  ];
  for (const tok of spoofTokens) {
    const out = fetchMod.rewriteBackendCspToken(
      tok,
      'img-src',
      backendHttps,
      'wss://intranet.internal:8080',
      swOrigin,
      'wss://sbx-a1b2c3.sandbox.example'
    );
    assert.equal(out, tok, `spoofed/malformed CSP token MUST NOT be rewritten: ${tok}`);
  }

  // Empty port colon & leading-zero default port are invalid/non-canonical CSP3 host-sources -> MUST stay untouched
  for (const badDefaultPortTok of [
    'https://intranet.internal:',
    'https://intranet.internal:/static/js/',
    'https://intranet.internal:0443/static/js/',
    'https://[::1]:/static/js/',
  ]) {
    const backend = badDefaultPortTok.includes('[::1]') ? 'https://[::1]' : 'https://intranet.internal';
    const backendWs = badDefaultPortTok.includes('[::1]') ? 'wss://[::1]' : 'wss://intranet.internal';
    assert.equal(
      fetchMod.rewriteBackendCspToken(
        badDefaultPortTok,
        'script-src',
        backend,
        backendWs,
        swOrigin,
        'wss://sbx-a1b2c3.sandbox.example'
      ),
      badDefaultPortTok,
      `non-canonical port token MUST NOT be rewritten: ${badDefaultPortTok}`
    );
  }

  // Non-canonical IPv4 WHATWG URL folding (short/hex/octal) MUST NOT match canonical dotted-quad backendOrigin
  for (const nonCanonIpv4 of [
    'http://127.1:8080/static/js/',
    'http://0x7f000001:8080/static/js/',
    'http://0177.0.0.1:8080/static/js/',
  ]) {
    assert.equal(
      fetchMod.rewriteBackendCspToken(
        nonCanonIpv4,
        'script-src',
        'http://127.0.0.1:8080',
        'ws://127.0.0.1:8080',
        swOrigin,
        'wss://sbx-a1b2c3.sandbox.example'
      ),
      nonCanonIpv4,
      `non-canonical IPv4 token MUST NOT be rewritten: ${nonCanonIpv4}`
    );
  }

  // Canonical IPv6 host-source (exact, default port, and non-default port) IS rewritten cleanly
  assert.equal(
    fetchMod.rewriteBackendCspToken(
      'http://[::1]:8080/static/js/',
      'script-src',
      'http://[::1]:8080',
      'ws://[::1]:8080',
      swOrigin,
      'wss://sbx-a1b2c3.sandbox.example'
    ),
    `${swOrigin}/static/js/`
  );
  assert.equal(
    fetchMod.rewriteBackendCspToken(
      'https://[2001:DB8::1]:443/Assets/App.js',
      'script-src',
      'https://[2001:db8::1]',
      'wss://[2001:db8::1]',
      swOrigin,
      'wss://sbx-a1b2c3.sandbox.example'
    ),
    `${swOrigin}/Assets/App.js`
  );

  // Direct exported rewriteBackendCspToken normalizes unnormalized origins & uppercase directive names safely
  assert.equal(
    fetchMod.rewriteBackendCspToken(
      'https://intranet.internal/static/js/',
      'SCRIPT-SRC',
      'https://intranet.internal:443/',
      'wss://intranet.internal:443/',
      `${swOrigin}/`,
      'wss://sbx-a1b2c3.sandbox.example/'
    ),
    `${swOrigin}/static/js/`
  );
  assert.equal(
    fetchMod.rewriteBackendCspToken(
      'wss://intranet.internal:8080/ws/live',
      'CONNECT-SRC',
      'https://intranet.internal:8080/',
      '',
      swOrigin,
      ''
    ),
    'wss://sbx-a1b2c3.sandbox.example/ws/live'
  );

  // Non-origin backendOrigin containing a path MUST be rejected Fail-Closed (no silent path stripping)
  const pathBackend = fetchMod.rewriteUpstreamCsp(
    'img-src https://intranet.internal:8080/static/',
    { swOrigin, backendOrigin: 'https://intranet.internal:8080/subpath' }
  );
  assert.equal(pathBackend.policy, 'img-src https://intranet.internal:8080/static/');

  // Uppercase swOrigin scheme MUST still normalize cleanly for object-src scheme matching
  const upperSwObj = fetchMod.rewriteUpstreamCsp(
    'object-src https:',
    { swOrigin: 'HTTPS://SBX-A1B2C3.SANDBOX.EXAMPLE', backendOrigin: 'http://intranet.internal:8080' }
  );
  assert.equal(upperSwObj.policy, 'object-src https: blob:');

  // Kelvin sign (U+212A) in path-scoped authority MUST NOT fold via IDNA onto ASCII backendOrigin
  assert.equal(
    fetchMod.rewriteBackendCspToken(
      'http://wi\u212ai.local/static/js/',
      'script-src',
      'http://wiki.local',
      'ws://wiki.local',
      swOrigin,
      'wss://sbx-a1b2c3.sandbox.example'
    ),
    'http://wi\u212ai.local/static/js/'
  );

  // Legitimate '@' in pathname (e.g. scoped packages) IS rewritten safely
  assert.equal(
    fetchMod.rewriteBackendCspToken(
      'https://intranet.internal:8080/pkg/@scope/app.js',
      'script-src',
      backendHttps,
      'wss://intranet.internal:8080',
      swOrigin,
      'wss://sbx-a1b2c3.sandbox.example'
    ),
    `${swOrigin}/pkg/@scope/app.js`
  );

  // 5. objectTokensPermitSameOrigin stays strictly whole-origin-only (Fail-Closed):
  // path-scoped object-src MUST NOT gain whole-origin `blob:` synthesis
  const pathScopedObj = fetchMod.rewriteUpstreamCsp(
    'object-src https://intranet.internal:8080/pdfs/',
    { swOrigin, backendOrigin: backendHttps }
  );
  assert.equal(pathScopedObj.policy, `object-src ${swOrigin}/pdfs/`);
  assert.equal(pathScopedObj.policy.includes('blob:'), false);

  // Whole-origin object-src with default port DOES permit blob: synthesis
  const wholeOriginObj = fetchMod.rewriteUpstreamCsp(
    'object-src https://intranet.internal:443',
    { swOrigin, backendOrigin: 'https://intranet.internal' }
  );
  assert.equal(wholeOriginObj.policy, "object-src 'self' blob:");
});

test('v5.1 Sweep F-V51-01: Gecko-only least-privilege /__p2p_gw__/sw.js CSP allowance (path-scoped Fetch, mixed nonce, default-src none boot.js, HTTP vs HTTPS scheme, forWorker & Fail-Closed guards)', async () => {
  const swHttps = 'https://sbx-gecko.sandbox.example';
  const swHttp = 'http://sbx-gecko.localhost:8888';
  const backend = 'http://192.0.2.55:3000';
  const geckoHttpsSw = `${swHttps}/__p2p_gw__/sw.js`;
  const geckoHttpSw = `${swHttp}/__p2p_gw__/sw.js`;

  // 1. normalizeGeckoSwScriptUrl strict Fail-Closed validation
  assert.equal(fetchMod.normalizeGeckoSwScriptUrl(geckoHttpsSw, swHttps), geckoHttpsSw);
  assert.equal(
    fetchMod.normalizeGeckoSwScriptUrl('HTTPS://SBX-GECKO.SANDBOX.EXAMPLE:443/__p2p_gw__/sw.js', swHttps),
    geckoHttpsSw
  );
  for (const bad of [
    undefined,
    '',
    'https://evil.example/__p2p_gw__/sw.js',
    `${swHttps}/__p2p_gw__/other.js`,
    `${swHttps}/__p2p_gw__/SW.JS`,
    `${swHttps}/__p2p_gw__/sw.js?x=1`,
    `${swHttps}/__p2p_gw__/sw.js#h`,
    `${swHttps}/a/../__p2p_gw__/sw.js`,
    `wss://sbx-gecko.sandbox.example/__p2p_gw__/sw.js`,
    `${swHttps}/__p2p_gw__/sw.js; script-src *`,
    `https://user@sbx-gecko.sandbox.example/__p2p_gw__/sw.js`,
  ]) {
    assert.equal(
      fetchMod.normalizeGeckoSwScriptUrl(bad, swHttps),
      '',
      `forged geckoSwScriptUrl must fail closed: ${JSON.stringify(bad)}`
    );
  }

  // 2. Non-Gecko (Blink / WebKit — geckoSwScriptUrl omitted): ZERO sw.js tokens anywhere!
  const blinkPath = fetchMod.rewriteUpstreamCsp(
    `default-src 'none'; script-src ${backend}/js/ 'nonce-n1'; style-src ${backend}/css/; connect-src ${backend}/api/`,
    { swOrigin: swHttps, backendOrigin: backend }
  );
  assert.equal(blinkPath.policy.includes('/__p2p_gw__/sw.js'), false, `non-Gecko must stay untouched: ${blinkPath.policy}`);
  const blinkNone = fetchMod.rewriteUpstreamCsp("default-src 'none'", { swOrigin: swHttps, backendOrigin: backend });
  assert.equal(blinkNone.policy.includes('/__p2p_gw__/sw.js'), false, `non-Gecko default-src none must stay untouched: ${blinkNone.policy}`);

  // 3. Gecko: path-scoped Fetch directives + mixed nonce + path-scoped default-src synthesis
  const geckoMixed = fetchMod.rewriteUpstreamCsp(
    `default-src 'none'; script-src ${backend}/js/ 'nonce-n1'; style-src ${backend}/css/; connect-src ${backend}/api/; img-src ${backend}/img/`,
    { swOrigin: swHttps, backendOrigin: backend, geckoSwScriptUrl: geckoHttpsSw }
  );
  assert.equal(geckoMixed.scriptNonce, 'n1');
  assert.ok(
    geckoMixed.policy.includes(`script-src ${swHttps}/js/ 'nonce-n1' ${geckoHttpsSw}`),
    `Gecko mixed nonce+path script-src must include sw.js: ${geckoMixed.policy}`
  );
  assert.ok(
    geckoMixed.policy.includes(`style-src ${swHttps}/css/ ${geckoHttpsSw}`),
    `Gecko path-scoped style-src must include sw.js: ${geckoMixed.policy}`
  );
  assert.ok(
    geckoMixed.policy.includes(`connect-src ${swHttps}/api/ ${geckoHttpsSw}`),
    `Gecko path-scoped connect-src must include sw.js: ${geckoMixed.policy}`
  );
  assert.ok(
    geckoMixed.policy.includes(`img-src ${swHttps}/img/ ${geckoHttpsSw}`),
    `Gecko path-scoped img-src must include sw.js: ${geckoMixed.policy}`
  );

  // Path-scoped default-src synthesizes script-src-elem with sw.js (deduped) and NEVER widens object-src to blob:
  const geckoPathDefault = fetchMod.rewriteUpstreamCsp(`default-src ${backend}/assets/`, {
    swOrigin: swHttps,
    backendOrigin: backend,
    geckoSwScriptUrl: geckoHttpsSw,
  });
  assert.ok(
    geckoPathDefault.policy.includes(`default-src ${swHttps}/assets/ ${geckoHttpsSw}`),
    `Gecko path-scoped default-src must include sw.js: ${geckoPathDefault.policy}`
  );
  const synthElemMatch = geckoPathDefault.policy.match(/script-src-elem ([^;]+)/);
  assert.ok(synthElemMatch, `expected synthesized script-src-elem: ${geckoPathDefault.policy}`);
  assert.equal(
    synthElemMatch[1].split(geckoHttpsSw).length - 1,
    1,
    `synthesized script-src-elem must include sw.js exactly once: ${synthElemMatch[1]}`
  );
  assert.equal(geckoPathDefault.policy.includes('object-src'), false, 'path-scoped default-src must not synthesize object-src blob:');

  // 4. Gecko non-nonce default-src 'none' & script-src https://cdn.example: boot.js needs sw.js in gatewayScriptSources!
  const geckoDefNone = fetchMod.rewriteUpstreamCsp("default-src 'none'", {
    swOrigin: swHttps,
    backendOrigin: backend,
    geckoSwScriptUrl: geckoHttpsSw,
  });
  assert.ok(geckoDefNone.policy.includes("default-src 'none';"), `default-src 'none' must remain intact: ${geckoDefNone.policy}`);
  assert.ok(
    geckoDefNone.policy.includes(`script-src-elem ${swHttps}/__p2p_gw__/boot.js`) &&
      geckoDefNone.policy.includes(geckoHttpsSw),
    `Gecko default-src 'none' must include sw.js alongside boot.js: ${geckoDefNone.policy}`
  );
  const geckoCdn = fetchMod.rewriteUpstreamCsp('script-src https://cdn.example', {
    swOrigin: swHttps,
    backendOrigin: backend,
    geckoSwScriptUrl: geckoHttpsSw,
  });
  assert.ok(
    geckoCdn.policy.includes(`${swHttps}/__p2p_gw__/boot.js`) && geckoCdn.policy.includes(geckoHttpsSw),
    `Gecko external-only script-src must include sw.js alongside boot.js: ${geckoCdn.policy}`
  );

  // 5. HTTP vs HTTPS scheme coverage (W3C CSP3 §6.7.2.4: https: does NOT cover http:!)
  const httpWithHttpsScheme = fetchMod.rewriteUpstreamCsp(`style-src https: ${backend}/css/`, {
    swOrigin: swHttp,
    backendOrigin: backend,
    geckoSwScriptUrl: geckoHttpSw,
  });
  assert.ok(
    httpWithHttpsScheme.policy.includes(geckoHttpSw),
    `HTTP sandbox with https: token MUST still append http://.../sw.js: ${httpWithHttpsScheme.policy}`
  );
  const httpsWithHttpsScheme = fetchMod.rewriteUpstreamCsp(`style-src https: ${backend}/css/`, {
    swOrigin: swHttps,
    backendOrigin: backend,
    geckoSwScriptUrl: geckoHttpsSw,
  });
  assert.equal(
    httpsWithHttpsScheme.policy.includes(geckoHttpsSw),
    false,
    `HTTPS sandbox with https: token is already covered: ${httpsWithHttpsScheme.policy}`
  );
  const httpWithHttpScheme = fetchMod.rewriteUpstreamCsp(`style-src http: ${backend}/css/`, {
    swOrigin: swHttps,
    backendOrigin: backend,
    geckoSwScriptUrl: geckoHttpsSw,
  });
  assert.equal(
    httpWithHttpScheme.policy.includes(geckoHttpsSw),
    false,
    `http: covers both http and https sandboxes: ${httpWithHttpScheme.policy}`
  );

  // 6. forWorker vs HTML with 'strict-dynamic'
  const workerStrictDyn = fetchMod.rewriteUpstreamCsp(`script-src 'strict-dynamic' ${backend}/js/`, {
    swOrigin: swHttps,
    backendOrigin: backend,
    forWorker: true,
    geckoSwScriptUrl: geckoHttpsSw,
  });
  assert.ok(
    workerStrictDyn.policy.includes(geckoHttpsSw),
    `forWorker: true must not suppress sw.js on 'strict-dynamic' path directive: ${workerStrictDyn.policy}`
  );
  const htmlStrictDyn = fetchMod.rewriteUpstreamCsp(`script-src 'strict-dynamic' ${backend}/js/`, {
    swOrigin: swHttps,
    backendOrigin: backend,
    forWorker: false,
    geckoSwScriptUrl: geckoHttpsSw,
  });
  assert.equal(
    htmlStrictDyn.policy.includes(geckoHttpsSw),
    false,
    `HTML script-src 'strict-dynamic' uses nonce and must not append sw.js: ${htmlStrictDyn.policy}`
  );
  // W3C CSP3 §6.7.2.1: `'strict-dynamic'` has NO effect on non-script Fetch directives or on
  // `default-src` when serving as fallback for style-src / connect-src / img-src; Gecko MUST still
  // append sw.js to `default-src` and non-script Fetch directives carrying `'strict-dynamic'`!
  const htmlDefaultStrictDyn = fetchMod.rewriteUpstreamCsp(
    `default-src ${backend}/ok/ 'strict-dynamic' 'nonce-n1'`,
    {
      swOrigin: swHttps,
      backendOrigin: backend,
      forWorker: false,
      geckoSwScriptUrl: geckoHttpsSw,
    }
  );
  assert.ok(
    htmlDefaultStrictDyn.policy.includes(`default-src ${swHttps}/ok/ 'strict-dynamic' 'nonce-n1' ${geckoHttpsSw}`),
    `HTML path-scoped default-src with 'strict-dynamic' must still append sw.js for style/connect fallback: ${htmlDefaultStrictDyn.policy}`
  );
  const htmlStyleStrictDyn = fetchMod.rewriteUpstreamCsp(`style-src ${backend}/css/ 'strict-dynamic'`, {
    swOrigin: swHttps,
    backendOrigin: backend,
    forWorker: false,
    geckoSwScriptUrl: geckoHttpsSw,
  });
  assert.ok(
    htmlStyleStrictDyn.policy.includes(`style-src ${swHttps}/css/ 'strict-dynamic' ${geckoHttpsSw}`),
    `non-script Fetch directive with 'strict-dynamic' must still append sw.js: ${htmlStyleStrictDyn.policy}`
  );

  // 7. Negative: excluded directives, broader sources, foreign paths, and forged geckoSwScriptUrl NEVER emit sw.js!
  const excludedDirs = fetchMod.rewriteUpstreamCsp(
    `object-src ${backend}/pdfs/; form-action ${backend}/submit; base-uri ${backend}/app/`,
    { swOrigin: swHttps, backendOrigin: backend, geckoSwScriptUrl: geckoHttpsSw }
  );
  assert.equal(excludedDirs.policy.includes(geckoHttpsSw), false, `excluded directives must NEVER gain sw.js: ${excludedDirs.policy}`);
  assert.equal(excludedDirs.policy.includes('blob:'), false, `path-scoped object-src must NEVER gain blob:: ${excludedDirs.policy}`);

  for (const coveredPolicy of [
    `style-src 'self' ${backend}/css/`,
    `style-src * ${backend}/css/`,
    `style-src ${swHttps} ${backend}/css/`,
    `style-src ${swHttps}/ ${backend}/css/`,
    'style-src https://cdn.example/css/',
  ]) {
    const res = fetchMod.rewriteUpstreamCsp(coveredPolicy, {
      swOrigin: swHttps,
      backendOrigin: backend,
      geckoSwScriptUrl: geckoHttpsSw,
    });
    assert.equal(
      res.policy.includes(geckoHttpsSw),
      false,
      `covered/foreign directive must not append sw.js (${coveredPolicy}) -> ${res.policy}`
    );
  }

  const forgedRes = fetchMod.rewriteUpstreamCsp(`style-src ${backend}/css/`, {
    swOrigin: swHttps,
    backendOrigin: backend,
    geckoSwScriptUrl: 'https://evil.example/__p2p_gw__/sw.js',
  });
  assert.equal(forgedRes.policy.includes('sw.js'), false, `forged geckoSwScriptUrl must be rejected: ${forgedRes.policy}`);

  // 8. isGeckoSwScope & handleFetchEvent end-to-end wiring (Gecko vs Chrome vs WebKit)
  assert.equal(
    fetchMod.isGeckoSwScope({ navigator: { userAgent: 'Mozilla/5.0 (X11; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0' } }),
    true
  );
  assert.equal(
    fetchMod.isGeckoSwScope({ navigator: { userAgent: 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36' } }),
    false
  );
  assert.equal(
    fetchMod.isGeckoSwScope({ navigator: { userAgent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Safari/605.1.15' } }),
    false
  );

  for (const [label, ua, wantSwJs] of [
    ['Firefox', 'Mozilla/5.0 (X11; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0', true],
    ['Chrome', 'Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36', false],
    ['WebKit', 'Mozilla/5.0 (Macintosh; Intel Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Safari/605.1.15', false],
  ]) {
    const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
    const ch = new MessageChannel();
    try {
      ch.port2.onmessage = (ev) => {
        if (ev.data?.type !== 'TUNNEL_FETCH_REQUEST') return;
        const respPort = ev.ports[0];
        respPort.postMessage({ type: 'TUNNEL_FETCH_ACK' });
        respPort.postMessage({
          type: 'RESP_START',
          status: 200,
          respFlags: 0,
          headers: [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            { name: 'content-security-policy', value: `default-src 'none'; style-src ${backend}/css/` },
          ],
          cookieDeltas: [],
        });
        respPort.postMessage({ type: 'RESP_CHUNK', data: new TextEncoder().encode('<!doctype html><html><body>ok</body></html>') });
        respPort.postMessage({ type: 'RESP_END' });
      };
      reg.attachPort('tab-ua', 'https://portal.example', { nodeId: 'n51', backendOrigin: backend }, ch.port1);
      reg.bindClient('cid-root', 'tab-ua', true);
      const swScope = {
        location: { origin: swHttps },
        navigator: { userAgent: ua },
        clients: { get: async () => undefined, matchAll: async () => [] },
      };
      const resp = await fetchMod.handleFetchEvent(swScope, reg, {
        request: {
          url: `${swHttps}/page`,
          method: 'GET',
          mode: 'navigate',
          destination: 'iframe',
          referrer: `${swHttps}/`,
          headers: new Headers(),
          body: null,
        },
        clientId: 'cid-root',
        resultingClientId: 'cid-root-2',
        replacesClientId: 'cid-root',
        waitUntil() {},
      });
      await resp.text();
      const csp = resp.headers.get('content-security-policy') || '';
      assert.equal(
        csp.includes(geckoHttpsSw),
        wantSwJs,
        `${label} handleFetchEvent CSP sw.js expectation mismatch: ${csp}`
      );
    } finally {
      ch.port1.close();
      ch.port2.close();
    }
  }
});
