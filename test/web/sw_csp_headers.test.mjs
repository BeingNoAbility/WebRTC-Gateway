import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';

const [fetchMod, sessionRegMod] = await Promise.all([
  loadTsModule('web/src/sw/fetch_router.ts'),
  loadTsModule('web/src/sw/session_registry.ts'),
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

test('WC-04: Worker CSP rewrites explicit script-src-elem alongside script-src without widening default-src or synthesizing absent script-src-elem', () => {
  const swOrigin = 'https://sbx-wc04.sandbox.example';
  const bootUrl = `${swOrigin}/__p2p_gw__/boot.js`;
  const patchUrl = `${swOrigin}/__p2p_gw__/assets/patch.js`;
  const workerEsmPatchUrl = `${swOrigin}/__p2p_gw__/assets/worker_esm_patch.js`;
  const workerUrls = `${workerEsmPatchUrl} ${patchUrl}`;
  const geckoSwUrl = `${swOrigin}/__p2p_gw__/sw.js`;

  // 1. Classic Worker `script-src-elem 'none'` alone: rewrite explicit script-src-elem, never synthesize script-src or widen to 'self'.
  const elemOnly = fetchMod.rewriteUpstreamCsp("script-src-elem 'none'", {
    swOrigin,
    forWorker: true,
  });
  assert.equal(elemOnly.policy, `script-src-elem ${workerUrls}`);
  assert.ok(!elemOnly.policy.includes("'none'"));
  assert.ok(!elemOnly.policy.includes("'self'"));
  assert.ok(!/(?:^|;\s*)script-src\s/.test(elemOnly.policy), 'must not synthesize script-src without default-src');

  // 2. Classic Worker `script-src 'self'; script-src-elem 'none'` (3-engine importScripts block):
  //    preserve `script-src 'self'` AND rewrite explicit `script-src-elem` to exact Worker patch URLs.
  const selfAndElemNone = fetchMod.rewriteUpstreamCsp("script-src 'self'; script-src-elem 'none'", {
    swOrigin,
    forWorker: true,
  });
  assert.equal(selfAndElemNone.policy, `script-src 'self'; script-src-elem ${workerUrls}`);
  assert.ok(!selfAndElemNone.policy.includes("'none'"));

  // 3. ESM + Classic Worker `default-src 'none'; script-src-elem 'none'` (Firefox/WebKit ESM static import + 3-engine importScripts):
  //    keep `default-src 'none'` untouched, rewrite explicit `script-src-elem`, AND synthesize `script-src`.
  const defNoneAndElemNone = fetchMod.rewriteUpstreamCsp(
    "default-src 'none'; script-src-elem 'none'",
    { swOrigin, forWorker: true }
  );
  assert.equal(
    defNoneAndElemNone.policy,
    `default-src 'none'; script-src-elem ${workerUrls}; script-src ${workerUrls}`
  );
  assert.ok(!defNoneAndElemNone.policy.includes("'self'"), 'must never widen to self');

  // 4. Negative check: Worker `default-src 'none'` alone stays untouched, synthesizes `script-src` ONLY,
  //    and MUST NOT synthesize `script-src-elem` when absent!
  const defNoneOnly = fetchMod.rewriteUpstreamCsp("default-src 'none'", {
    swOrigin,
    forWorker: true,
  });
  assert.equal(defNoneOnly.policy, `default-src 'none'; script-src ${workerUrls}`);
  assert.ok(!defNoneOnly.policy.includes('script-src-elem'), 'must not synthesize script-src-elem on Workers');

  // 5. Negative check: Worker `script-src 'none'` alone rewrites `script-src` ONLY and does NOT synthesize `script-src-elem`.
  const scriptNoneOnly = fetchMod.rewriteUpstreamCsp("script-src 'none'", {
    swOrigin,
    forWorker: true,
  });
  assert.equal(scriptNoneOnly.policy, `script-src ${workerUrls}`);
  assert.ok(!scriptNoneOnly.policy.includes('script-src-elem'));

  // 6. Worker `script-src 'none'; script-src-elem 'self'` rewrites `script-src` and preserves permissive `script-src-elem 'self'`.
  const scriptNoneElemSelf = fetchMod.rewriteUpstreamCsp(
    "script-src 'none'; script-src-elem 'self'",
    { swOrigin, forWorker: true }
  );
  assert.equal(scriptNoneElemSelf.policy, `script-src ${workerUrls}; script-src-elem 'self'`);

  // 7. Worker `script-src-elem 'strict-dynamic' 'nonce-W2'` strips `'strict-dynamic'` and allows exact Worker patch URLs.
  const elemStrictDyn = fetchMod.rewriteUpstreamCsp(
    "script-src-elem 'strict-dynamic' 'nonce-W2'",
    { swOrigin, forWorker: true }
  );
  assert.ok(!elemStrictDyn.policy.includes("'strict-dynamic'"));
  assert.ok(!elemStrictDyn.policy.includes("'self'"));
  assert.equal(elemStrictDyn.policy, `script-src-elem 'nonce-W2' ${workerUrls}`);

  // 8. Gecko sw.js guard: `forWorker: true` must not leak sw.js into `default-src 'none'; script-src-elem 'none'`.
  const geckoWorker = fetchMod.rewriteUpstreamCsp(
    "default-src 'none'; script-src-elem 'none'",
    { swOrigin, forWorker: true, geckoSwScriptUrl: geckoSwUrl }
  );
  assert.equal(
    geckoWorker.policy,
    `default-src 'none'; script-src-elem ${workerUrls}; script-src ${workerUrls}`
  );
  assert.ok(!geckoWorker.policy.includes(geckoSwUrl));

  // 9. HTML non-Worker contrast: `default-src 'none'; script-src-elem 'none'` rewrites `script-src-elem`
  //    to HTML boot+patch URLs and does NOT synthesize `script-src`.
  const htmlContrast = fetchMod.rewriteUpstreamCsp(
    "default-src 'none'; script-src-elem 'none'",
    { swOrigin, forWorker: false }
  );
  assert.equal(htmlContrast.policy, `default-src 'none'; script-src-elem ${bootUrl} ${patchUrl}`);
  assert.ok(!/(?:^|;\s*)script-src\s/.test(htmlContrast.policy));
});

test('WC-04: buildSafeResponseHeaders & handleFetchEvent enforce Worker script-src + script-src-elem dual-directive rewrite end-to-end', async () => {
  const swOrigin = 'https://sbx-wc04-e2e.sandbox.example';
  const portalOrigin = 'https://portal.example';
  const backendOrigin = 'http://intranet.internal';
  const patchUrl = `${swOrigin}/__p2p_gw__/assets/patch.js`;
  const workerEsmPatchUrl = `${swOrigin}/__p2p_gw__/assets/worker_esm_patch.js`;
  const workerUrls = `${workerEsmPatchUrl} ${patchUrl}`;

  // 1. Multi-policy buildSafeResponseHeaders({ forWorker: true }) rewrites BOTH policies safely.
  const multi = fetchMod.buildSafeResponseHeaders(
    [
      { name: 'content-type', value: 'application/javascript; charset=utf-8' },
      { name: 'content-security-policy', value: "default-src 'none'; script-src-elem 'none'" },
      { name: 'content-security-policy', value: "script-src 'self'; script-src-elem https://cdn.example" },
    ],
    { stripContentLength: true, rewriteCsp: true, forWorker: true, swOrigin, backendOrigin }
  );
  const multiCsp = multi.headers.get('content-security-policy') || '';
  assert.ok(
    multiCsp.includes(`default-src 'none'; script-src-elem ${workerUrls}; script-src ${workerUrls}`),
    `policy 1 must preserve default-src 'none' and allow worker patch URLs in both script-src-elem and script-src: ${multiCsp}`
  );
  assert.ok(
    multiCsp.includes(`script-src 'self'; script-src-elem https://cdn.example ${workerUrls}`),
    `policy 2 must keep script-src 'self' and allow worker patch URLs in script-src-elem: ${multiCsp}`
  );

  // 2. End-to-end handleFetchEvent for BOTH Classic Worker and ESM Worker under `default-src 'none'; script-src-elem 'none'`.
  for (const isModule of [false, true]) {
    const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const ch = new MessageChannel();
    try {
      ch.port2.onmessage = (ev) => {
        if (ev.data?.type !== 'TUNNEL_FETCH_REQUEST') return;
        const respPort = ev.ports[0];
        respPort.postMessage({ type: 'REQ_ACK' });
        respPort.postMessage({
          type: 'RESP_START',
          status: 200,
          respFlags: 0,
          headers: [
            { name: 'content-type', value: 'application/javascript; charset=utf-8' },
            { name: 'content-security-policy', value: "default-src 'none'; script-src-elem 'none'" },
          ],
          cookieDeltas: [],
          chunkedBody: true,
          hasBody: true,
        });
        respPort.postMessage({
          type: 'RESP_CHUNK',
          data: new TextEncoder().encode('self.onmessage = () => {};'),
        });
        respPort.postMessage({ type: 'RESP_DONE' });
      };
      reg.attachPort('tab-wc04', portalOrigin, { nodeId: 'n-wc04', backendOrigin }, ch.port1);
      reg.bindClient('cid-root', 'tab-wc04', true);
      const workerPath = isModule ? '/esm-worker.js' : '/classic-worker.js';
      if (isModule) {
        reg.registerModuleWorkerHint('cid-root', workerPath);
      }
      const swScope = {
        location: { origin: swOrigin },
        navigator: { userAgent: 'Mozilla/5.0 (X11; Linux x86_64) Gecko/20100101 Firefox/159.0' },
        clients: { get: async () => undefined, matchAll: async () => [] },
      };
      const resp = await fetchMod.handleFetchEvent(swScope, reg, {
        request: {
          url: `${swOrigin}${workerPath}`,
          method: 'GET',
          mode: 'same-origin',
          destination: 'worker',
          referrer: `${swOrigin}/`,
          headers: new Headers(),
          body: null,
        },
        clientId: 'cid-root',
        resultingClientId: 'cid-worker',
        waitUntil() {},
      });
      const body = await resp.text();
      const csp = resp.headers.get('content-security-policy') || '';
      assert.equal(
        csp,
        `default-src 'none'; script-src-elem ${workerUrls}; script-src ${workerUrls}`,
        `${isModule ? 'ESM' : 'Classic'} Worker CSP must preserve default-src 'none' and allow exact Worker patch URLs in both script-src-elem and script-src`
      );
      if (isModule) {
        assert.ok(body.includes(`import "${workerEsmPatchUrl}`), `expected ESM import bootstrap: ${body}`);
      } else {
        assert.ok(body.includes(`importScripts("${patchUrl}")`), `expected Classic importScripts bootstrap: ${body}`);
      }
    } finally {
      ch.port1.close();
      ch.port2.close();
    }
  }
});
