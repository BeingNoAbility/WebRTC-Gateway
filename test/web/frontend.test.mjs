import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import { loadTsModule } from './_loader.mjs';

const [
  htmlMod,
  urlMod,
  sandboxMod,
  fetchMod,
  sessionRegMod,
  decompMod,
  streamBridgeMod,
  cookieSyncMod,
  patchMod,
  bridgeHtmlMod,
  cryptoMod,
  identityMod,
  sdpMod,
  configMod,
  authClientMod,
  portalBridgeMod,
  muxMod,
  frameMod,
  tlvMod,
] = await Promise.all([
  loadTsModule('web/src/sw/html_injector.ts'),
  loadTsModule('web/src/shared/url_rewrite.ts'),
  loadTsModule('web/src/shared/sandbox_origin.ts'),
  loadTsModule('web/src/sw/fetch_router.ts'),
  loadTsModule('web/src/sw/session_registry.ts'),
  loadTsModule('web/src/sw/decompress_pipeline.ts'),
  loadTsModule('web/src/sw/stream_bridge.ts'),
  loadTsModule('web/src/sw/cookie_sync.ts'),
  loadTsModule('web/src/patch/ws_patch.ts'),
  loadTsModule('web/src/bridge/bridge.ts'),
  loadTsModule('web/src/shared/crypto.ts'),
  loadTsModule('web/src/shared/identity.ts'),
  loadTsModule('web/src/shared/sdp.ts'),
  loadTsModule('web/src/portal/core/config.ts'),
  loadTsModule('web/src/portal/core/auth_client.ts'),
  loadTsModule('web/src/portal/core/bridge.ts'),
  loadTsModule('web/src/protocol/mux.ts'),
  loadTsModule('web/src/protocol/frame.ts'),
  loadTsModule('web/src/protocol/tlv.ts'),
]);

function runHtmlInjector(chunks, cfgOverrides = {}, opts = { hasHttpCharset: true }) {
  const inj = new htmlMod.StreamingHtmlInjector('https://sbx-1.sandbox.example', {
    ...opts,
    scriptNonce: cfgOverrides.scriptNonce ?? opts.scriptNonce,
  });
  const parts = [];
  for (const c of chunks) {
    const bytes = typeof c === 'string' ? new TextEncoder().encode(c) : c;
    parts.push(...inj.push(bytes));
  }
  parts.push(...inj.finish());
  const total = parts.reduce((acc, p) => acc + p.byteLength, 0);
  const merged = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    merged.set(p, off);
    off += p.byteLength;
  }
  return merged;
}

test('html_injector V8: external boot.js + patch.js (zero inline data-p2p-boot), nonce propagation, HTML5 comments, <template>/<svg>, UTF-16 skip', async () => {
  const html =
    '<!doctype html>' +
    '<!--><!---><!-- fake <head> --!>' +
    '<html data-raw=a"b>c>' +
    '<template><head>fake</head><svg><head>fake</head><title/><script>svgScript()</script></svg><script>ignored()</script></template>' +
    '<noscript><head>fake</head></noscript>' +
    '<style>/* <head> */</style>' +
    '<head data-expr="a>b" data-sq=\'c>d\'><base href="/sub/"><meta charset="utf-8" /></head>' +
    '<body>ok</body></html>';

  const chunks = [];
  for (let i = 0; i < html.length; i += 3) {
    chunks.push(html.slice(i, i + 3));
  }
  const out = new TextDecoder().decode(runHtmlInjector(chunks));
  const realHeadTag = '<head data-expr="a>b" data-sq=\'c>d\'>';
  const realHeadEnd = out.indexOf(realHeadTag) + realHeadTag.length;
  const expectedSnippet =
    '<script src="https://sbx-1.sandbox.example/__p2p_gw__/boot.js"></script>' +
    '<script src="https://sbx-1.sandbox.example/__p2p_gw__/assets/patch.js"></script>';
  const snippetStart = out.indexOf(expectedSnippet);
  assert.equal(snippetStart, realHeadEnd, 'snippet must inject immediately after real <head>');
  assert.ok(!out.includes('data-p2p-boot'), 'H-16: must NOT embed 22 KiB inline data-p2p-boot in HTML');

  // H-16: CSP scriptNonce propagation onto both injected external scripts!
  const noncedOut = new TextDecoder().decode(
    runHtmlInjector(['<!doctype html><head></head><body>x</body>'], {}, { hasHttpCharset: true, scriptNonce: 'abc123XYZ' })
  );
  assert.ok(
    noncedOut.includes('<script src="https://sbx-1.sandbox.example/__p2p_gw__/boot.js" nonce="abc123XYZ"></script>'),
    'must propagate upstream CSP nonce to boot.js'
  );
  assert.ok(
    noncedOut.includes('<script src="https://sbx-1.sandbox.example/__p2p_gw__/assets/patch.js" nonce="abc123XYZ"></script>'),
    'must propagate upstream CSP nonce to patch.js'
  );

  // buildBootScriptPayload escapes </script> and bounds expired cookies
  const bootJs = htmlMod.buildBootScriptPayload({
    nodeId: 'demo',
    portalOrigin: 'https://portal.example',
    backendOrigin: 'http://app.local',
    initCookies: [
      { op: 'set', name: 'fresh', value: '</script><x>', path: '/' },
      { op: 'set', name: 'old', value: 'expired', path: '/', expires: 1000 },
    ],
  });
  assert.ok(bootJs.startsWith('globalThis.__P2P_GW_BOOT__='));
  assert.ok(!bootJs.includes('</script>'), 'boot.js must escape < as \\u003c');
  assert.ok(bootJs.includes('fresh') && !bootJs.includes('expired'));

  // A3-07: Executable <svg>/<math> outside <template> MUST inject strictly BEFORE <svg>/<math>!
  const svgBeforeHead = '<!doctype html><html><svg><script>svgScript()</script></svg><head><title>t</title></head></html>';
  const svgBeforeHeadOut = new TextDecoder().decode(runHtmlInjector([svgBeforeHead]));
  assert.equal(
    svgBeforeHeadOut.indexOf('<script src="https://sbx-1.sandbox.example/__p2p_gw__/boot.js"'),
    svgBeforeHead.indexOf('<svg><script>svgScript()'),
    'A3-07: snippet must inject strictly before top-level <svg> outside <template>'
  );
  const mathBeforeHead = '<!doctype html><html><math><mtext>x</mtext></math><head><title>t</title></head></html>';
  const mathBeforeHeadOut = new TextDecoder().decode(runHtmlInjector([mathBeforeHead]));
  assert.equal(
    mathBeforeHeadOut.indexOf('<script src="https://sbx-1.sandbox.example/__p2p_gw__/boot.js"'),
    mathBeforeHead.indexOf('<math>'),
    'A3-07: snippet must inject strictly before top-level <math> outside <template>'
  );

  // Executable <script> before <head> MUST inject strictly BEFORE that <script> so patch runs first!
  const scriptFirst = '<!doctype html><html><script>window.x=1;</script><head><title>t</title></head></html>';
  const scriptFirstOut = new TextDecoder().decode(runHtmlInjector([scriptFirst]));
  assert.equal(
    scriptFirstOut.indexOf('<script src="https://sbx-1.sandbox.example/__p2p_gw__/boot.js"'),
    scriptFirst.indexOf('<script>window.x=1;'),
    'snippet must inject before first executable <script>'
  );

  // Headless HTML with DOCTYPE MUST inject AFTER <!doctype html> (zero Quirks Mode!).
  const headless = new TextDecoder().decode(runHtmlInjector(['<!doctype html><div>hello</div>']));
  assert.ok(headless.startsWith('<!doctype html><script src='), `must keep DOCTYPE at byte 0: ${headless}`);

  // UTF-16 LE BOM must pass through untouched without UTF-8 corruption.
  const utf16 = new Uint8Array([0xff, 0xfe, 0x3c, 0x00, 0x68, 0x00]);
  const utf16Out = runHtmlInjector([utf16]);
  assert.deepEqual(Array.from(utf16Out), Array.from(utf16));

  // Split UTF-8 BOM stays at byte 0.
  const bomOut = runHtmlInjector([new Uint8Array([0xef]), new Uint8Array([0xbb]), new Uint8Array([0xbf]), '<div>hi</div>']);
  assert.deepEqual(Array.from(bomOut.slice(0, 3)), [0xef, 0xbb, 0xbf]);
  assert.ok(new TextDecoder().decode(bomOut.slice(3)).startsWith('<script src='));

  // Classic Worker bootstrap preserves 'use strict', sets worker config, and loads bundled patch.js via importScripts.
  const workerOut = htmlMod.injectWorkerBootstrap(
    `// banner\n'use strict';\npostMessage('ok');`,
    'https://sbx-1.sandbox.example',
    { backendOrigin: 'http://app.local' }
  );
  assert.ok(workerOut.indexOf('__P2P_GW_WORKER_CFG__') > workerOut.indexOf("'use strict';"));
  assert.ok(workerOut.includes('importScripts('));
  assert.ok(!workerOut.includes('globalThis.fetch=function'), 'must not embed legacy inline ESM fetch patch');

  // ES Module Worker bootstrap emits a single static import with #p2p_b= fragment BEFORE user code/imports (TD-FE-07).
  const esmCode = htmlMod.injectWorkerBootstrap(
    `// banner\n'use strict';\nimport { x } from './m.js';\nconsole.log(x);`,
    'https://sbx-1.sandbox.example',
    { backendOrigin: 'http://app.local' },
    { isModule: true }
  );
  const expectedEsmImport =
    'import "https://sbx-1.sandbox.example/__p2p_gw__/assets/worker_esm_patch.js#p2p_b=http%3A%2F%2Fapp.local";';
  assert.ok(esmCode.startsWith(`${expectedEsmImport}\n`));
  assert.ok(esmCode.indexOf(expectedEsmImport) < esmCode.indexOf("import { x } from './m.js';"));
  assert.ok(!esmCode.includes('worker_boot.js'));
  assert.ok(!esmCode.includes('importScripts'));

  // Runtime behavior verification of bundled worker_esm_patch.ts (global fallback + #p2p_b= URL parser).
  const origGlobalFetch = globalThis.fetch;
  const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
  const origWorkerCfg = globalThis.__P2P_GW_WORKER_CFG__;
  const origEsmPatch = globalThis.__P2P_GW_ESM_PATCH__;
  const origPatchInstalled = globalThis.__P2P_GW_PATCH_INSTALLED__;
  const seenUrls = [];
  try {
    delete globalThis.__P2P_GW_ESM_PATCH__;
    delete globalThis.__P2P_GW_PATCH_INSTALLED__;
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: { origin: 'https://sbx-1.sandbox.example', href: 'https://sbx-1.sandbox.example/worker.js' },
    });
    globalThis.fetch = async (u) => {
      seenUrls.push(typeof u === 'string' ? u : u.url);
      return { ok: true };
    };
    globalThis.__P2P_GW_WORKER_CFG__ = {
      currentOrigin: 'https://sbx-1.sandbox.example',
      backendOrigin: 'http://app.local',
    };
    await loadTsModule('web/src/patch/worker_esm_patch.ts', { fresh: true });
    await globalThis.fetch('http://app.local/api/esm?k=1');
    await globalThis.fetch('https://other.example/keep');
    assert.equal(globalThis.__P2P_GW_ESM_PATCH__, true);
    assert.deepEqual(seenUrls, ['/api/esm?k=1', 'https://other.example/keep']);
  } finally {
    globalThis.fetch = origGlobalFetch;
    if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
    else delete globalThis.location;
    if (origWorkerCfg === undefined) delete globalThis.__P2P_GW_WORKER_CFG__;
    else globalThis.__P2P_GW_WORKER_CFG__ = origWorkerCfg;
    if (origEsmPatch === undefined) delete globalThis.__P2P_GW_ESM_PATCH__;
    else globalThis.__P2P_GW_ESM_PATCH__ = origEsmPatch;
    if (origPatchInstalled === undefined) delete globalThis.__P2P_GW_PATCH_INSTALLED__;
    else globalThis.__P2P_GW_PATCH_INSTALLED__ = origPatchInstalled;
  }
});

test('url_rewrite V7: exact single-target origin only, blocks prefix/port/external spoofing, preserves pinned pk= in popups', () => {
  const ctx = {
    currentOrigin: 'https://sbx-abc.sandbox.example',
    portalOrigin: 'https://portal.example',
    nodeId: 'nas',
    targetOrigin: 'http://app.local:8080',
    pinnedPk: 'PINNED_HASH_22_CHARS__',
    baseHref: 'https://sbx-abc.sandbox.example/docs/index.html',
  };

  assert.equal(urlMod.rewriteBackendUrl('http://app.local.evil.com/steal', ctx), 'http://app.local.evil.com/steal');
  assert.equal(urlMod.rewriteBackendUrl('http://app.local:9999/admin', ctx), 'http://app.local:9999/admin');
  assert.equal(urlMod.rewriteBackendUrl('http://app.local:8080/api/v1?a=1#h', ctx), '/api/v1?a=1#h');
  // External domains are never rewritten (strict 1 Agent = 1 Target Origin).
  assert.equal(urlMod.rewriteBackendUrl('https://img.cdn.local/pic.png', ctx), 'https://img.cdn.local/pic.png');
  assert.equal(urlMod.rewriteBackendUrl('https://api.internal:9000/v1', ctx), 'https://api.internal:9000/v1');
  // WebSocket target rewriting accepts only sandbox or exact target origin.
  assert.equal(urlMod.rewriteWebSocketTarget('ws://app.local:8080/ws?x=1', ctx), '/ws?x=1');
  assert.equal(urlMod.rewriteWebSocketTarget('wss://sbx-abc.sandbox.example/live', ctx), '/live');
  assert.equal(urlMod.rewriteWebSocketTarget('wss://app.local:8080/ws', ctx), null);
  assert.equal(urlMod.rewriteWebSocketTarget('wss://evil.example/ws', ctx), null);
  assert.equal(
    urlMod.resolvePortalPopupUrl('detail.html?id=7', ctx),
    'https://portal.example/#nas?pk=PINNED_HASH_22_CHARS__&path=%2Fdocs%2Fdetail.html%3Fid%3D7'
  );
  // V7: Portal URLs must NEVER be double-wrapped!
  assert.equal(urlMod.resolvePortalPopupUrl('https://portal.example/#other', ctx), null);
  // V7: Cross-origin <base href> emits absolute sandbox origin URL so relative path does not drift!
  assert.equal(
    urlMod.rewriteBackendUrl('http://app.local:8080/api/v2', {
      ...ctx,
      baseHref: 'https://foreign.cdn.example/sub/',
    }),
    'https://sbx-abc.sandbox.example/api/v2'
  );
  // Relative <base href="/app/"> stays same-origin -> relative rewrite!
  assert.equal(
    urlMod.rewriteBackendUrl('http://app.local:8080/api/v3', {
      ...ctx,
      baseHref: '/app/',
    }),
    '/api/v3'
  );
  // Opaque "null" origin (e.g., sandboxed iframe) MUST NOT throw and keeps absolute URL untouched!
  assert.equal(
    urlMod.rewriteBackendUrl('http://app.local:8080/api/v4', {
      ...ctx,
      currentOrigin: 'null',
      baseHref: '',
    }),
    'http://app.local:8080/api/v4'
  );
  assert.equal(
    urlMod.resolvePortalPopupUrl('detail.html', { ...ctx, currentOrigin: 'null', baseHref: '' }),
    null
  );
});

test('sandbox_origin V7: 3-tier derivation (Tier 1 fixed, Tier 3 HMAC device salt + reset, 128-bit capability)', async () => {
  // Tier 1 Fixed Dual-Domain returns exact sandboxHost!
  const fixedOrigin = await sandboxMod.computeSandboxOrigin(
    {
      portalDomain: 'portal.example',
      sandboxMode: 'fixed',
      sandboxDomain: 'app.sandbox.example',
      sandboxHost: 'app.sandbox.example',
      sameSiteMode: false,
      localDevMode: false,
    },
    'https:',
    'nas',
    'http://127.0.0.1:8080',
    false
  );
  assert.equal(fixedOrigin, 'https://app.sandbox.example');

  // Tier 3 Wildcard Owner derives 96-bit (24-hex) HMAC label from device salt, rotatable per node!
  const crossSite1 = await sandboxMod.computeSandboxOrigin(
    { portalDomain: 'portal.example', sandboxMode: 'wildcard', sandboxDomain: 'sbx.example.net', sameSiteMode: false, localDevMode: false },
    'https:',
    'nas',
    'http://127.0.0.1:8080',
    false
  );
  const crossSite2 = await sandboxMod.computeSandboxOrigin(
    { portalDomain: 'portal.example', sandboxMode: 'wildcard', sandboxDomain: 'sbx.example.net', sameSiteMode: false, localDevMode: false },
    'https:',
    'nas',
    'http://127.0.0.1:8080',
    false
  );
  assert.match(crossSite1, /^https:\/\/sbx-[0-9a-f]{24}\.sbx\.example\.net$/);
  assert.equal(crossSite1, crossSite2, 'same node+target+salt must stay stable');

  sandboxMod.resetNodeSandboxSalt('nas');
  const crossSiteRotated = await sandboxMod.computeSandboxOrigin(
    { portalDomain: 'portal.example', sandboxMode: 'wildcard', sandboxDomain: 'sbx.example.net', sameSiteMode: false, localDevMode: false },
    'https:',
    'nas',
    'http://127.0.0.1:8080',
    false
  );
  assert.match(crossSiteRotated, /^https:\/\/sbx-[0-9a-f]{24}\.sbx\.example\.net$/);
  assert.notEqual(crossSiteRotated, crossSite1, 'resetNodeSandboxSalt must rotate sandbox origin');

  // Capability visitors get 128-bit (32-hex) ephemeral random label!
  const cap1 = await sandboxMod.computeSandboxOrigin(
    { portalDomain: 'portal.example', sandboxMode: 'wildcard', sandboxDomain: 'sbx.example.net', sameSiteMode: false, localDevMode: false },
    'https:',
    'nas',
    'http://127.0.0.1:8080',
    true
  );
  const cap2 = await sandboxMod.computeSandboxOrigin(
    { portalDomain: 'portal.example', sandboxMode: 'wildcard', sandboxDomain: 'sbx.example.net', sameSiteMode: false, localDevMode: false },
    'https:',
    'nas',
    'http://127.0.0.1:8080',
    true
  );
  assert.match(cap1, /^https:\/\/sbx-[0-9a-f]{32}\.sbx\.example\.net$/);
  assert.notEqual(cap1, cap2);
});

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

test('bridge.html strict Portal origin allowlist (Fail-Closed)', () => {
  const empty = new Set();
  assert.equal(bridgeHtmlMod.isAllowedPortalOrigin('https://portal.example', empty), false);

  const allow = new Set(['https://portal.example']);
  assert.equal(bridgeHtmlMod.isAllowedPortalOrigin('https://portal.example', allow), true);
  assert.equal(bridgeHtmlMod.isAllowedPortalOrigin('https://evil.portal.example', allow), false);
  assert.equal(bridgeHtmlMod.isAllowedPortalOrigin('https://sbx-1.sandbox.example', allow), false);
});

test('decompress_pipeline V7: native gzip bomb aborts, rejects zstd, safe transferable slice', async () => {
  assert.throws(
    () => decompMod.pipeThroughBoundedDecompression(new ReadableStream(), 'zstd'),
    /Unsupported tunnel compression/i
  );

  if (typeof CompressionStream === 'function' && typeof DecompressionStream === 'function') {
    const zeros = new Uint8Array(64 * 1024);
    const compressedStream = new Blob([zeros]).stream().pipeThrough(new CompressionStream('gzip'));
    const guarded = decompMod.pipeThroughBoundedDecompression(compressedStream, 'gzip', {
      maxRatio: 4,
      minOutputForRatio: 8 * 1024,
      maxOutputBytes: 1024 * 1024,
    });
    await assert.rejects(() => new Response(guarded).arrayBuffer(), /bomb|exceeded/i);

    // V7 Negative test: 0-byte empty EOF stream MUST NOT crash DecompressionStream('gzip')!
    const emptyStream = new ReadableStream({
      start(c) {
        c.close();
      },
    });
    const emptyOut = await new Response(decompMod.pipeThroughBoundedDecompression(emptyStream, 'gzip')).arrayBuffer();
    assert.equal(emptyOut.byteLength, 0, '0-byte gzip stream must resolve cleanly to 0 bytes');

    // Negative test: corrupt gzip cancels upstream srcReader (no leaked stream/slot!).
    let srcCancelled = false;
    let pulled = 0;
    const corruptSrc = new ReadableStream({
      pull(ctrl) {
        if (pulled++ === 0) {
          ctrl.enqueue(new Uint8Array([0x1f, 0x8b, 0xff, 0xff, 0x00, 0x01, 0x02, 0x03]));
        } else {
          ctrl.enqueue(new Uint8Array(1024));
        }
      },
      cancel() {
        srcCancelled = true;
      },
    });
    await assert.rejects(() => new Response(decompMod.pipeThroughBoundedDecompression(corruptSrc, 'gzip')).arrayBuffer());
    assert.equal(srcCancelled, true, 'corrupt gzip error must cancel upstream srcReader');

    // P0-2 Negative test: mid-stream upstream error MUST propagate as stream error (NEVER silent HTTP 200 truncation!).
    const randomPayload = new Uint8Array(256 * 1024);
    for (let off = 0; off < randomPayload.byteLength; off += 65536) {
      crypto.getRandomValues(randomPayload.subarray(off, off + 65536));
    }
    const fullGz = new Uint8Array(
      await new Response(new Blob([randomPayload]).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer()
    );
    const halfGz = fullGz.subarray(0, Math.floor(fullGz.byteLength / 2));
    let midStep = 0;
    const midErrSrc = new ReadableStream({
      pull(ctrl) {
        if (midStep++ === 0) {
          ctrl.enqueue(halfGz);
        } else {
          ctrl.error(new Error('P2P_STREAM_RESET mid-download'));
        }
      },
    });
    await assert.rejects(
      () => new Response(decompMod.pipeThroughBoundedDecompression(midErrSrc, 'gzip')).arrayBuffer(),
      /P2P_STREAM_RESET/i,
      'P0-2: mid-stream upstream error must reject consumer instead of silently truncating as HTTP 200'
    );

    // Negative test: gzip stream with empty 0-byte input chunks between header and payload must not hang!
    const realGz = new Uint8Array(
      await new Response(new Blob(['hello-zero-chunk']).stream().pipeThrough(new CompressionStream('gzip'))).arrayBuffer()
    );
    const interleavedSrc = new ReadableStream({
      start(ctrl) {
        ctrl.enqueue(realGz.subarray(0, 4));
        ctrl.enqueue(new Uint8Array(0));
        ctrl.enqueue(realGz.subarray(4, 10));
        ctrl.enqueue(new Uint8Array(0));
        ctrl.enqueue(realGz.subarray(10));
        ctrl.close();
      },
    });
    const textOut = await new Response(decompMod.pipeThroughBoundedDecompression(interleavedSrc, 'gzip')).text();
    assert.equal(textOut, 'hello-zero-chunk');

    // H-17 Negative test: cancelling BEFORE first pull() MUST still cancel upstream source!
    let prePullCancelled = false;
    const lazySrc = new ReadableStream({
      pull(c) {
        c.enqueue(realGz);
        c.close();
      },
      cancel() {
        prePullCancelled = true;
      },
    });
    const decomp = decompMod.pipeThroughBoundedDecompression(lazySrc, 'gzip');
    await decomp.cancel('abort-early');
    assert.equal(prePullCancelled, true, 'H-17: cancel() before first pull() must cancel upstream source');
  }

  // C-3a: Firefox request.body === undefined fallback via arrayBuffer()!
  const fakeFirefoxReq = {
    method: 'POST',
    body: undefined,
    async arrayBuffer() {
      return new TextEncoder().encode('firefox-post-body').buffer;
    },
  };
  const extracted = await streamBridgeMod.createTransferableRequestBody(fakeFirefoxReq);
  assert.equal(extracted.hasBody, true);
  assert.equal(await new Response(extracted.bodyStream).text(), 'firefox-post-body');

  const emptyFirefoxReq = {
    method: 'POST',
    body: undefined,
    async arrayBuffer() {
      return new ArrayBuffer(0);
    },
  };
  const emptyExtracted = await streamBridgeMod.createTransferableRequestBody(emptyFirefoxReq);
  assert.equal(emptyExtracted.hasBody, false);

  // C-3b: Canonical URL comparison avoids rebuilding same-origin Request objects!
  assert.equal(
    patchMod.isSameCanonicalRequestUrl('/api/v1?x=1', 'https://sbx-1.sandbox.example/api/v1?x=1', 'https://sbx-1.sandbox.example/page'),
    true
  );
  assert.equal(
    patchMod.isSameCanonicalRequestUrl('/api/v2', 'https://sbx-1.sandbox.example/api/v1', 'https://sbx-1.sandbox.example/page'),
    false
  );
});

test('sdp & identity V7: structured SessionDescriptor, Pure Ed25519 verify, TOFU vs ?pk=evil block', async () => {
  identityMod.clearMemoryTofuStoreForTests();
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const rawPub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const pkB64 = cryptoMod.base64UrlEncode(rawPub);

  const offerDesc = {
    fp: 'a'.repeat(64),
    ice_ufrag: 'ufrag1234',
    ice_pwd: 'password1234567890123456',
    setup: 'actpass',
    mid: '0',
    sctp_port: 5000,
    max_msg_size: 262144,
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

  // Synthesize -> Extract round-trip MUST be lossless!
  const synth = sdpMod.synthesizeSDP(offerDesc, true);
  assert.deepEqual(sdpMod.extractSessionDescriptor(synth, 2), offerDesc);

  // Negative test: multi-fingerprint SDP must be rejected.
  assert.throws(
    () =>
      sdpMod.extractSessionDescriptor(
        synth.replace('a=mid:0', `a=fingerprint:sha-256 ${sdpMod.formatColonFingerprint('c'.repeat(64))}\r\na=mid:0`),
        2
      ),
    /Conflicting/i
  );

  // Pure Ed25519 length-prefixed transcript signature verify
  const nonce = cryptoMod.randomBase64Url(32);
  const transcript = sdpMod.encodeAnswerTranscript('mynode', nonce, offerDesc, answerDesc);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, transcript));
  const sigB64 = cryptoMod.base64UrlEncode(sig);

  assert.equal(await sdpMod.verifyAnswerTranscript(pkB64, 'mynode', nonce, offerDesc, answerDesc, sigB64), true);
  assert.equal(await sdpMod.verifyAnswerTranscript(pkB64, 'mynode', 'wrong-nonce', offerDesc, answerDesc, sigB64), false);

  // Deferred TOFU commit + `?pk=<evil>` cannot override an already-trusted node in TOFU!
  const pkHash = await identityMod.pkHashFromRawPublicKey(rawPub);
  const pre = await identityMod.verifyPinnedOrTofuKey('https://portal.example', 'tofunode', rawPub, '', { commitNew: false });
  assert.equal(pre.status, 'tofu_new');
  assert.equal(await identityMod.getTofuKey('https://portal.example::tofunode'), null, 'pre-check must not commit TOFU');

  await identityMod.commitTofuKey('https://portal.example', 'tofunode', pkHash);
  const kp2 = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const rawPub2 = new Uint8Array(await crypto.subtle.exportKey('raw', kp2.publicKey));
  const evilHash = await identityMod.pkHashFromRawPublicKey(rawPub2);

  const overrideAttempt = await identityMod.verifyPinnedOrTofuKey('https://portal.example', 'tofunode', rawPub2, evilHash);
  assert.equal(overrideAttempt.ok, false, '?pk=<evil> MUST NOT bypass existing TOFU record');
  assert.equal(overrideAttempt.status, 'tofu_mismatch');

  // Negative test: commitTofuKey MUST throw on conflicting existing TOFU key (TOCTOU protection)!
  await assert.rejects(
    () => identityMod.commitTofuKey('https://portal.example', 'tofunode', evilHash),
    /conflict|mismatch|already/i
  );
  // Idempotent commit of identical hash succeeds!
  await identityMod.commitTofuKey('https://portal.example', 'tofunode', pkHash);

  // H-20: verifyPeerDtlsCertificate unit tests (match, mismatch, Fail-Closed when supported, degrade on Safari).
  const certBytes = new Uint8Array([0x30, 0x82, 0x01, 0x0a, 1, 2, 3, 4]);
  const certFp = await cryptoMod.sha256Hex(certBytes);
  assert.equal(
    await sdpMod.verifyPeerDtlsCertificate(
      { sctp: { transport: { getRemoteCertificates: () => [certBytes.buffer] } } },
      certFp
    ),
    true
  );
  assert.equal(
    await sdpMod.verifyPeerDtlsCertificate(
      { sctp: { transport: { getRemoteCertificates: () => [certBytes.buffer] } } },
      '0'.repeat(64)
    ),
    false
  );
  const origRtcDtls = globalThis.RTCDtlsTransport;
  try {
    globalThis.RTCDtlsTransport = class {
      getRemoteCertificates() { return []; }
    };
    assert.equal(
      await sdpMod.verifyPeerDtlsCertificate({ sctp: null }, certFp),
      false,
      'must fail closed when RTCDtlsTransport.getRemoteCertificates is supported but transport is missing'
    );
    delete globalThis.RTCDtlsTransport;
    assert.equal(
      await sdpMod.verifyPeerDtlsCertificate({ sctp: null }, certFp),
      true,
      'degrades only on engines lacking RTCDtlsTransport.getRemoteCertificates (Safari)'
    );
  } finally {
    if (origRtcDtls !== undefined) globalThis.RTCDtlsTransport = origRtcDtls;
    else delete globalThis.RTCDtlsTransport;
  }
});

test('config V7: relayOnly omits STUN, scrubSensitiveHashParams removes cap=, %63ap redacted in logs', () => {
  const servers = configMod.buildIceServers({
    customStun: '',
    turnUrl: 'turn:turn.example.com:3478?transport=udp',
    turnUser: 'u',
    turnPass: 'p',
    relayOnly: true,
  });
  assert.equal(servers.length, 1);
  assert.equal(servers[0].urls, 'turn:turn.example.com:3478?transport=udp');

  assert.equal(
    configMod.scrubSensitiveHashParams('#nas?pk=abc&cap=SECRET123&path=/home'),
    '#nas?pk=abc&path=/home'
  );
  const redacted = configMod.sanitizeHashForLog('#nas?%63ap=SUPER_SECRET&pk=pub1');
  assert.ok(!redacted.includes('SUPER_SECRET'));
  assert.ok(redacted.includes('[REDACTED]'));
});

test('AuthClient V7: rejects SPAKE2+ -> public downgrade, missing/wrong confirm_v, duplicate frames & never commits TOFU', async () => {
  identityMod.clearMemoryTofuStoreForTests();
  const spakeMod = await loadTsModule('web/src/shared/spake2p.ts');
  const te = new TextEncoder();

  const makeMockCtrlMux = () => {
    const sent = [];
    return {
      sent,
      setMaxMessageSize() {},
      sendControlFrame(type, payload) {
        sent.push({ type, payload });
      },
    };
  };

  const offerDesc = {
    fp: 'a'.repeat(64),
    ice_ufrag: 'ufrag1',
    ice_pwd: 'password1234567890123456',
    setup: 'actpass',
    mid: '0',
    sctp_port: 5000,
    max_msg_size: 262144,
    sdp_ver: 2,
  };
  const answerDesc = { ...offerDesc, fp: 'b'.repeat(64), setup: 'active' };
  const agentPkB64 = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
  const fakePkHash = 'FAKE_TOFU_HASH_22CHARS';

  async function runDowngradeScenario(resultPayload) {
    identityMod.clearMemoryTofuStoreForTests();
    const fatalErrors = [];
    const authed = [];
    const auth = new authClientMod.AuthClient(
      'nas-downgrade',
      'https://portal.example',
      false,
      '',
      '',
      {
        onStatus() {},
        onLog() {},
        onAuthRequired() {},
        onAuthFailed() {},
        onFatalSecurityError(reason) {
          fatalErrors.push(reason);
        },
        onAuthenticated(info) {
          authed.push(info);
        },
      }
    );
    await auth.deriveOwnerCredentials('owner-pass', agentPkB64);
    const mockMux = makeMockCtrlMux();
    const gen = auth.beginChannel({
      mux: mockMux,
      offerDesc,
      answerDesc,
      visitorNonce: 'vnonce123',
      agentPkB64,
      verifiedPkHash: fakePkHash,
      verifiedKeyStatus: 'tofu_new',
    });

    // Valid P-256 point for share_v
    const shareV = spakeMod.spake2pComputeShareVForTest(12345n, 67890n);
    const chal = {
      agent_nonce: 'anonce123',
      auth_methods: ['spake2p'],
      share_v: cryptoMod.base64UrlEncode(shareV),
    };
    await auth.handleControlFrame(gen, {
      gen: 0,
      type: frameMod.FrameType.AUTH_CHALLENGE,
      flags: 0,
      payload: te.encode(JSON.stringify(chal)),
    });
    assert.equal(auth.getState(), 'WAIT_RESULT');
    assert.equal(mockMux.sent.length, 1);

    await auth.handleControlFrame(gen, {
      gen: 0,
      type: frameMod.FrameType.AUTH_RESULT,
      flags: 0,
      payload: te.encode(JSON.stringify(resultPayload)),
    });
    assert.equal(authed.length, 0, 'must NOT authenticate on downgrade/bad confirm_v');
    assert.ok(fatalErrors.length >= 1, 'must fire fatal security error');
    assert.equal(
      await identityMod.getTofuKey('https://portal.example::nas-downgrade'),
      null,
      'must NEVER commit TOFU on failed mutual auth'
    );
  }

  // Case 1: Malicious MITM Agent sends role: "public" with empty confirm_v after client sent SPAKE2+!
  await runDowngradeScenario({
    ok: true,
    role: 'public',
    meta: { nodeId: 'nas-downgrade', backendOrigin: 'http://evil', isStaticMode: false },
  });

  // Case 2: Agent sends role: "owner" with missing confirm_v!
  await runDowngradeScenario({
    ok: true,
    role: 'owner',
    meta: { nodeId: 'nas-downgrade', backendOrigin: 'http://evil', isStaticMode: false },
  });

  // Case 3: Agent sends role: "owner" with forged wrong confirm_v!
  await runDowngradeScenario({
    ok: true,
    role: 'owner',
    confirm_v: cryptoMod.base64UrlEncode(new Uint8Array(32).fill(0x99)),
    meta: { nodeId: 'nas-downgrade', backendOrigin: 'http://evil', isStaticMode: false },
  });
});

test('TunnelBridge V8: BRIDGE_PING, Transferable ReadableStream HTTP, immediate REQ_ACK, header strip, TLV cookies & early 204 cleanup', async () => {
  function makePair() {
    const mk = () => ({
      readyState: 'open',
      bufferedAmount: 0,
      bufferedAmountLowThreshold: 0,
      binaryType: 'arraybuffer',
      peer: null,
      onmessage: null,
      onopen: null,
      onclose: null,
      onerror: null,
      onbufferedamountlow: null,
      send(data) {
        if (this.readyState !== 'open') throw new Error('closed');
        const cp = new Uint8Array(data).slice();
        const p = this.peer;
        if (p && p.readyState === 'open') {
          queueMicrotask(() => p.onmessage?.({ data: cp.buffer }));
        }
      },
      close() {
        this.readyState = 'closed';
        this.onclose?.({});
      },
    });
    const a = mk();
    const b = mk();
    a.peer = b;
    b.peer = a;
    return [a, b];
  }

  const [cCtrl, sCtrl] = makePair();
  const [cLane, sLane] = makePair();

  const receivedReqs = [];
  sLane.onmessage = (ev) => {
    const f = frameMod.decodeFrame(new Uint8Array(ev.data));
    if (f.type === frameMod.FrameType.HEADERS) {
      const req = tlvMod.decodeRequestHeaders(f.payload);
      receivedReqs.push(req);
      if (req.target === '/beacon') {
        const resp = tlvMod.encodeResponseHeaders({ status: 204, headers: [] });
        sLane.send(frameMod.encodeFrame(f.streamId, frameMod.FrameType.HEADERS, frameMod.FrameFlag.FIN, resp));
        return;
      }
      const resp = tlvMod.encodeResponseHeaders({
        status: 200,
        respFlags: tlvMod.RespFlag.NONE,
        headers: [{ name: 'content-type', value: 'text/plain' }],
        cookieDeltas: [{ op: tlvMod.CookieOp.SET, name: 'theme', value: 'dark', path: '/', expiresMs: 0 }],
      });
      sLane.send(frameMod.encodeFrame(f.streamId, frameMod.FrameType.HEADERS, frameMod.FrameFlag.NONE, resp));
      sLane.send(
        frameMod.encodeFrame(f.streamId, frameMod.FrameType.DATA, frameMod.FrameFlag.FIN, new TextEncoder().encode('hello-v8'))
      );
    }
  };

  const clientMux = new muxMod.PoolMux(1, {});
  clientMux.attachControlDC(cCtrl);
  clientMux.attachLaneDC(0, cLane);

  const bridge = new portalBridgeMod.TunnelBridge();
  bridge.setContext(
    clientMux,
    'https://sbx-1.sandbox.example',
    {
      nodeId: 'demo',
      backendOrigin: 'http://app.local',
      isStaticMode: false,
      sameSiteMode: false,
    },
    null
  );

  // 1. BRIDGE_PING -> BRIDGE_PONG
  const bCh = new MessageChannel();
  bridge.attachBridgePort(bCh.port1);
  const pongP = new Promise((r) => {
    bCh.port2.onmessage = (ev) => r(ev.data);
  });
  bCh.port2.postMessage({ type: 'BRIDGE_PING', pingId: 'p1' });
  assert.deepEqual(await pongP, { type: 'BRIDGE_PONG', pingId: 'p1' });
  bCh.port2.close();

  // 2. HTTP fetch request via Transferable ReadableStream: strips spoofed headers, carries TLV cookieMutations & receives cookieDeltas!
  const reqCh = new MessageChannel();
  const events = [];
  let respBodyText = '';
  const doneP = new Promise((r) => {
    reqCh.port1.onmessage = async (ev) => {
      events.push(ev.data);
      if (ev.data.type === 'RESP_START' && ev.data.bodyStream) {
        respBodyText = await new Response(ev.data.bodyStream).text();
        r();
      } else if (ev.data.type === 'RESP_ERROR') {
        r();
      }
    };
  });
  await bridge.handleFetchRequest(
    {
      type: 'TUNNEL_FETCH_REQUEST',
      reqId: 'req-1',
      tabId: 'tab-1',
      method: 'GET',
      target: '/hello',
      fetchCtx: tlvMod.FetchCtxFlag.SAME_ORIGIN_CLIENT,
      headers: [
        { name: 'x-forwarded-for', value: '1.2.3.4' },
        { name: 'cookie', value: 'spoof=1' },
        { name: 'x-client-cookie', value: 'legacy=1' },
        { name: 'accept', value: 'text/plain' },
      ],
      cookieMutations: [{ op: 'del', name: 'sid', path: '/' }],
      hasBody: false,
    },
    reqCh.port2
  );
  await doneP;
  reqCh.port1.close();

  assert.equal(events[0].type, 'REQ_ACK');
  assert.equal(events[1].type, 'RESP_START');
  assert.equal(events[1].status, 200);
  assert.equal(respBodyText, 'hello-v8');
  assert.deepEqual(events[1].cookieDeltas, [{ op: 'set', name: 'theme', value: 'dark', path: '/' }]);
  assert.deepEqual(receivedReqs[0].headers, [{ name: 'accept', value: 'text/plain' }]);
  assert.equal(receivedReqs[0].fetchCtx, tlvMod.FetchCtxFlag.SAME_ORIGIN_CLIENT);
  assert.deepEqual(receivedReqs[0].cookieMutations, [
    { op: tlvMod.CookieOp.DEL, name: 'sid', value: '', path: '/', expiresMs: 0 },
  ]);

  // 3. 40 sequential POSTs returning early 204 No Content MUST NOT deadlock or leak active streams!
  for (let i = 0; i < 40; i++) {
    const ch = new MessageChannel();
    const neverEndingUpload = new ReadableStream({ start() {} });
    const got204 = new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`204 POST #${i} deadlocked!`)), 2000);
      ch.port1.onmessage = (ev) => {
        if (ev.data.type === 'RESP_START') {
          clearTimeout(t);
          resolve(ev.data.status);
        }
      };
    });
    await bridge.handleFetchRequest(
      {
        type: 'TUNNEL_FETCH_REQUEST',
        reqId: `post-204-${i}`,
        tabId: 'tab-1',
        method: 'POST',
        target: '/beacon',
        headers: [],
        hasBody: true,
        bodyStream: neverEndingUpload,
      },
      ch.port2
    );
    assert.equal(await got204, 204);
    ch.port1.close();
  }
  assert.equal(clientMux.activeStreamCount, 0, 'all V8 streams must be cleanly released after early 204');

  bridge.destroy();
  clientMux.close();
  sCtrl.close();
  sLane.close();
});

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

test('stream_bridge V8: pre-aborted Request.signal rejects with AbortError & onAck fires before RESP_START (H-18a)', async () => {
  const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
  const ch = new MessageChannel();
  try {
    reg.attachPort(
      'tab-abort',
      'https://portal.example',
      { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
      ch.port1
    );
    const sess = reg.getSessionByTabId('tab-abort');
    const ac = new AbortController();
    ac.abort();
    const req = new Request('https://sbx-a.sandbox.example/api', { method: 'GET', signal: ac.signal });
    await assert.rejects(
      () => streamBridgeMod.executeTunnelRequest({}, reg, sess, req, '/api', [], 0, []),
      (err) => err && (err.name === 'AbortError' || /abort/i.test(err.message))
    );

    // H-18a: verify onAck callback triggers as soon as REQ_ACK arrives (even while RESP_START is delayed!).
    let ackedBeforeResp = false;
    ch.port2.onmessage = (ev) => {
      if (ev.data?.type === 'TUNNEL_FETCH_REQUEST') {
        const rp = ev.ports[0];
        rp.postMessage({ type: 'REQ_ACK', reqId: ev.data.reqId });
        setTimeout(() => {
          rp.postMessage({ type: 'RESP_START', status: 200, headers: [], hasBody: false });
        }, 40);
      }
    };
    const okReq = new Request('https://sbx-a.sandbox.example/slow', { method: 'GET' });
    const resP = streamBridgeMod.executeTunnelRequest({}, reg, sess, okReq, '/slow', [], 0, [], () => {
      ackedBeforeResp = true;
    });
    await new Promise((r) => setTimeout(r, 15));
    assert.equal(ackedBeforeResp, true, 'H-18a: onAck must fire immediately on REQ_ACK before RESP_START');
    const res = await resP;
    assert.equal(res.response.status, 200);

    // C-3a Negative test: Firefox FetchEvent.request where request.body === undefined MUST fall back to arrayBuffer()!
    let uploadedText = '';
    ch.port2.onmessage = async (ev) => {
      if (ev.data?.type === 'TUNNEL_FETCH_REQUEST') {
        const rp = ev.ports[0];
        assert.equal(ev.data.hasBody, true, 'C-3a: Firefox POST fallback must mark hasBody=true');
        assert.ok(ev.data.bodyStream, 'C-3a: Firefox POST fallback must transfer a ReadableStream');
        uploadedText = await new Response(ev.data.bodyStream).text();
        rp.postMessage({ type: 'REQ_ACK', reqId: ev.data.reqId });
        rp.postMessage({ type: 'RESP_START', status: 201, headers: [], hasBody: false });
      }
    };
    const firefoxMockReq = {
      method: 'POST',
      body: undefined,
      signal: undefined,
      async arrayBuffer() {
        return new TextEncoder().encode('firefox-post-body').buffer;
      },
    };
    const ffRes = await streamBridgeMod.executeTunnelRequest({}, reg, sess, firefoxMockReq, '/submit', [], 0, []);
    assert.equal(ffRes.response.status, 201);
    assert.equal(uploadedText, 'firefox-post-body', 'C-3a: Firefox POST body must NOT be silently dropped');
  } finally {
    ch.port1.onmessage = null;
    ch.port1.close();
    ch.port2.close();
  }
});

test('TunnelBridge V8: multiplexed WS concurrency cap (64) & outbound >16MiB WS closes with 1008', async () => {
  function makePair() {
    const mk = () => ({
      readyState: 'open',
      bufferedAmount: 0,
      bufferedAmountLowThreshold: 0,
      binaryType: 'arraybuffer',
      peer: null,
      onmessage: null,
      onopen: null,
      onclose: null,
      onerror: null,
      onbufferedamountlow: null,
      send(data) {
        if (this.readyState !== 'open') throw new Error('closed');
        const cp = new Uint8Array(data).slice();
        const p = this.peer;
        if (p && p.readyState === 'open') {
          queueMicrotask(() => p.onmessage?.({ data: cp.buffer }));
        }
      },
      close() {
        this.readyState = 'closed';
        this.onclose?.({});
      },
    });
    const a = mk();
    const b = mk();
    a.peer = b;
    b.peer = a;
    return [a, b];
  }

  const [cCtrl, sCtrl] = makePair();
  const [cLane, sLane] = makePair();
  sLane.onmessage = (ev) => {
    const f = frameMod.decodeFrame(new Uint8Array(ev.data));
    if (f.type === frameMod.FrameType.HEADERS) {
      sLane.send(
        frameMod.encodeFrame(
          f.streamId,
          frameMod.FrameType.HEADERS,
          frameMod.FrameFlag.NONE,
          tlvMod.encodeResponseHeaders({ status: 101, headers: [] })
        )
      );
    }
  };

  const clientMux = new muxMod.PoolMux(1, {});
  clientMux.attachControlDC(cCtrl);
  clientMux.attachLaneDC(0, cLane);

  const bridge = new portalBridgeMod.TunnelBridge();
  bridge.setContext(
    clientMux,
    'https://sbx-1.sandbox.example',
    { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
    null
  );

  const openChannels = [];
  try {
    // 1. Open 64 WS streams with IDENTICAL empty wsId '' -> internal wsKeySeq still tracks all 64,
    //    so the 65th MUST fail with WS_ERROR!
    for (let i = 0; i < 64; i++) {
      const ch = new MessageChannel();
      openChannels.push(ch);
      await bridge.handleWsOpen(
        { type: 'TUNNEL_WS_OPEN', wsId: '', tabId: 'tab-1', target: '/ws', protocols: [] },
        ch.port2
      );
    }
    const ch65 = new MessageChannel();
    openChannels.push(ch65);
    const rej65 = new Promise((resolve) => {
      ch65.port1.onmessage = (ev) => {
        if (ev.data?.type === 'WS_CLOSE' || ev.data?.type === 'WS_ERROR') resolve(ev.data);
      };
    });
    await bridge.handleWsOpen(
      { type: 'TUNNEL_WS_OPEN', wsId: '', tabId: 'tab-1', target: '/ws', protocols: [] },
      ch65.port2
    );
    const err65 = await rej65;
    assert.equal(err65.type, 'WS_ERROR', '65th WS with empty wsId must hit MAX_CONCURRENT_WS_STREAMS cap');
    assert.match(err65.message || err65.error || '', /Too many concurrent/i);

    // 2. Outbound WS_SEND queue cap (>16 MiB) closes the WS with 1008 Policy Violation!
    const firstPort = openChannels[0].port1;
    const capCloseP = new Promise((resolve) => {
      firstPort.onmessage = (ev) => {
        if (ev.data?.type === 'WS_CLOSE') resolve(ev.data);
      };
    });
    await new Promise((r) => setTimeout(r, 20));
    for (let i = 0; i < 18; i++) {
      const buf = new ArrayBuffer(1024 * 1024);
      firstPort.postMessage({ type: 'WS_SEND', opcode: 2, data: buf }, [buf]);
    }
    const capClose = await capCloseP;
    assert.equal(capClose.code, 1008, 'outbound WS pending queue >16 MiB must close with 1008');
  } finally {
    for (const ch of openChannels) {
      ch.port1.onmessage = null;
      ch.port1.close();
      ch.port2.close();
    }
    bridge.destroy();
    clientMux.close();
    sCtrl.close();
    sLane.close();
  }
});

test('PeerSession V7 regressions: PEER_OFFLINE teardown, timer cancellation, GOAWAY & post-auth signaling WS close', async () => {
  const peerMod = await loadTsModule('web/src/portal/core/peer_session.ts');

  const sampleOfferSdp = [
    'v=0',
    'o=- 4611731400430051336 2 IN IP4 127.0.0.1',
    's=-',
    't=0 0',
    'a=group:BUNDLE 0',
    'a=msid-semantic: WMS',
    'm=application 9 UDP/DTLS/SCTP webrtc-datachannel',
    'c=IN IP4 0.0.0.0',
    'a=ice-ufrag:ufrg1234',
    'a=ice-pwd:password123456789012345678',
    'a=ice-options:trickle',
    `a=fingerprint:sha-256 ${Array(32).fill('AA').join(':')}`,
    'a=setup:actpass',
    'a=mid:0',
    'a=sctp-port:5000',
    'a=max-message-size:262144',
    '',
  ].join('\r\n');

  const sockets = [];
  const pcs = [];

  class MockDC extends EventTarget {
    constructor(label) {
      super();
      this.label = label;
      this.readyState = 'connecting';
      this.binaryType = 'arraybuffer';
      this.bufferedAmount = 0;
      this.bufferedAmountLowThreshold = 0;
      this.sent = [];
      this.onopen = null;
      this.onclose = null;
      this.onmessage = null;
      this.onerror = null;
      this.onbufferedamountlow = null;
    }
    send(data) {
      this.sent.push(new Uint8Array(data));
    }
    close() {
      if (this.readyState === 'closed') return;
      this.readyState = 'closed';
      this.onclose?.();
      this.dispatchEvent(new Event('close'));
    }
    _open() {
      this.readyState = 'open';
      this.onopen?.();
      this.dispatchEvent(new Event('open'));
    }
    _recv(buf) {
      const ev = new MessageEvent('message', { data: buf });
      this.onmessage?.(ev);
      this.dispatchEvent(ev);
    }
  }

  class MockPC {
    constructor() {
      this.connectionState = 'new';
      this.localDescription = null;
      this.onicecandidate = null;
      this.onconnectionstatechange = null;
      this.dcs = new Map();
      this.closed = false;
      pcs.push(this);
    }
    createDataChannel(label) {
      const dc = new MockDC(label);
      this.dcs.set(label, dc);
      return dc;
    }
    async createOffer() {
      return { type: 'offer', sdp: sampleOfferSdp };
    }
    async setLocalDescription(desc) {
      this.localDescription = desc;
    }
    async setRemoteDescription() {}
    async addIceCandidate() {}
    close() {
      this.closed = true;
      this.connectionState = 'closed';
    }
  }

  class MockWS {
    static OPEN = 1;
    static CLOSED = 3;
    constructor(url) {
      this.url = url;
      this.readyState = MockWS.OPEN;
      this.sent = [];
      this.onopen = null;
      this.onmessage = null;
      this.onerror = null;
      this.onclose = null;
      sockets.push(this);
      queueMicrotask(() => this.onopen?.());
    }
    send(str) {
      this.sent.push(JSON.parse(str));
    }
    close() {
      this.readyState = MockWS.CLOSED;
    }
    _recv(obj) {
      this.onmessage?.({ data: JSON.stringify(obj) });
    }
  }

  const origWS = globalThis.WebSocket;
  const origPC = globalThis.RTCPeerConnection;
  const origLoc = globalThis.location;
  globalThis.WebSocket = MockWS;
  globalThis.RTCPeerConnection = MockPC;
  globalThis.location = { origin: 'https://portal.example.com', protocol: 'https:', host: 'portal.example.com' };

  let session = null;
  try {
    const logs = [];
    const authedEvents = [];
    session = new peerMod.PeerSession(
      'demo',
      'https://portal.example.com',
      false,
      '',
      '',
      { customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false },
      {
        onStatus: () => {},
        onLog: (l) => logs.push(l),
        onAuthRequired: () => {},
        onAuthFailed: () => {},
        onKeyMismatch: () => {},
        onAuthenticated: (info) => authedEvents.push(info),
        onDisconnected: () => {},
      }
    );

    // 1. PEER_OFFLINE on in-flight Offer MUST tear down unanswered pc so subsequent peer_status(online=true) immediately dials!
    const connectPromise = session.connect();
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(sockets.length, 1);
    const ws1 = sockets[0];
    ws1._recv({ type: 'joined', node_id: 'demo', session_id: 's1', online: true, require_visitor_auth: false, agent_pk: '' });
    await connectPromise;
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(pcs.length, 1, 'initial joined(online=true) must create PC #1');
    assert.ok(session.getPeerConnection() === pcs[0]);
    assert.ok(session.handshakeWatchdogTimer !== null, 'first-connect handshake watchdog timer must be armed');

    // Signaling reports PEER_OFFLINE (Offer raced with Agent shutdown) -> PC #1 MUST be torn down!
    ws1._recv({ type: 'error', code: 'PEER_OFFLINE', error: 'agent offline' });
    assert.equal(session.getPeerConnection(), null, 'PEER_OFFLINE must tear down unanswered PeerConnection');
    assert.equal(pcs[0].closed, true);

    // Agent returns online -> MUST immediately start PC #2 instead of deadlocking on zombie PC #1!
    ws1._recv({ type: 'peer_status', node_id: 'demo', online: true, require_visitor_auth: false, agent_pk: '' });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(pcs.length, 2, 'peer_status(online=true) after PEER_OFFLINE must immediately start PC #2');
    assert.ok(session.getPeerConnection() === pcs[1]);

    // 2. ctrlDC.onclose schedules silentReconnectTimer (500..800ms); peer_status(online=true) MUST cancel that timer!
    session.everAuthenticated = true;
    const ctrl2 = pcs[1].dcs.get('p2pctrl');
    ctrl2.close();
    assert.equal(session.getPeerConnection(), null, 'ctrlDC.onclose must tear down PC #2');
    assert.ok(session.silentReconnectTimer !== null, 'ctrlDC.onclose must schedule silentReconnectTimer');

    ws1._recv({ type: 'peer_status', node_id: 'demo', online: true, require_visitor_auth: false, agent_pk: '' });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(pcs.length, 3, 'peer_status(online=true) must immediately create PC #3');
    assert.equal(session.silentReconnectTimer, null, 'peer_status(online=true) MUST cancel pending silentReconnectTimer so PC #3 is not killed mid-handshake');

    // 3. GOAWAY frame on p2pctrl MUST immediately tear down PC & schedule silent reconnect!
    const pc3 = pcs[2];
    session.currentOfferDesc = { fp: 'a'.repeat(64), ice_ufrag: 'ufrg1234', ice_pwd: 'password123456789012345678', setup: 'actpass', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 };
    session.currentAnswerDesc = { fp: 'b'.repeat(64), ice_ufrag: 'ufrg5678', ice_pwd: 'password123456789012345678', setup: 'active', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 };
    const ctrl3 = pc3.dcs.get('p2pctrl');
    ctrl3._open();
    const goAwayBytes = frameMod.encodeFrame(0, frameMod.FrameType.GOAWAY, frameMod.FrameFlag.NONE, frameMod.encodeGoAwayPayload(frameMod.ErrorCode.GOING_AWAY));
    ctrl3._recv(goAwayBytes.buffer);
    assert.equal(session.getPeerConnection(), null, 'GOAWAY must immediately tear down current PeerConnection');
    assert.equal(pc3.closed, true);

    // 4. Once in-DTLS authentication succeeds, Portal MUST immediately close signaling WS!
    ws1._recv({ type: 'peer_status', node_id: 'demo', online: true, require_visitor_auth: false, agent_pk: '' });
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(pcs.length, 4);
    const pc4 = pcs[3];
    session.currentOfferDesc = { fp: 'a'.repeat(64), ice_ufrag: 'ufrg1234', ice_pwd: 'password123456789012345678', setup: 'actpass', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 };
    session.currentAnswerDesc = { fp: 'b'.repeat(64), ice_ufrag: 'ufrg5678', ice_pwd: 'password123456789012345678', setup: 'active', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 };
    session.verifiedPkHash = 'PK_HASH_DEMO_22_CHARS_';
    session.verifiedKeyStatus = 'tofu_matched';
    const ctrl4 = pc4.dcs.get('p2pctrl');
    ctrl4._open();
    await new Promise((r) => setTimeout(r, 15));
    const te = new TextEncoder();
    const chalFrame = frameMod.encodeFrame(
      0,
      frameMod.FrameType.AUTH_CHALLENGE,
      frameMod.FrameFlag.NONE,
      te.encode(JSON.stringify({ agent_nonce: 'anonce-ok', auth_methods: ['public'] }))
    );
    ctrl4._recv(chalFrame.buffer);
    await new Promise((r) => setTimeout(r, 15));
    const resFrame = frameMod.encodeFrame(
      0,
      frameMod.FrameType.AUTH_RESULT,
      frameMod.FrameFlag.NONE,
      te.encode(
        JSON.stringify({
          ok: true,
          role: 'public',
          meta: { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false },
        })
      )
    );
    ctrl4._recv(resFrame.buffer);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(authedEvents.length, 1, 'public auth must complete');
    assert.equal(ws1.readyState, MockWS.CLOSED, 'P1-01: signaling WS MUST be closed immediately after authentication');
    assert.equal(session.handshakeWatchdogTimer, null, 'handshake watchdog must be cleared on authentication');

    // Subsequent ctrlDC.onclose MUST tear down pc4 and schedule silent reconnect (which opens a fresh WS)!
    ctrl4.close();
    assert.equal(pc4.closed, true);
    assert.ok(session.silentReconnectTimer !== null, 'post-auth ctrlDC.onclose must schedule silent reconnect');
  } finally {
    session?.destroy();
    globalThis.WebSocket = origWS;
    globalThis.RTCPeerConnection = origPC;
    globalThis.location = origLoc;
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

test('Chief-Architect Audit Regressions: WSStream credit deadlock (P0-4), close ordering (P2-2), SW eviction reload (P1-5), multi-tab -dir (P1-6), CSP default-src none (P2-1), Cookie broadcast (P1-4), Ed25519 NotSupportedError (P2-3), CAP_RESP.revoked (P3-1)', async () => {
  const [cookiePatchMod, fetchPatchMod] = await Promise.all([
    loadTsModule('web/src/patch/cookie_patch.ts'),
    loadTsModule('web/src/patch/fetch_xhr_patch.ts'),
  ]);

  const makeFakeDC = (onSend) => ({
    readyState: 'open',
    bufferedAmount: 0,
    bufferedAmountLowThreshold: 0,
    onbufferedamountlow: null,
    onmessage: null,
    onopen: null,
    onclose: null,
    onerror: null,
    send(data) {
      onSend(data instanceof Uint8Array ? data : new Uint8Array(data));
    },
    close() {
      this.readyState = 'closed';
    },
  });

  // 1. P0-4: WSStream MUST flush deferred credit for in-progress asmChunks when onMessage() attaches.
  {
    const sentFrames = [];
    const laneDC = makeFakeDC((raw) => sentFrames.push(frameMod.decodeFrame(raw)));
    const mux = new muxMod.PoolMux(1);
    mux.attachControlDC(makeFakeDC(() => {}));
    mux.attachLaneDC(0, laneDC);

    const wsReq = tlvMod.encodeRequestHeaders({ kind: tlvMod.StreamKind.WS, method: 'GET', target: '/ws', headers: [] });
    const wsStream = await mux.openWSStream(wsReq);
    const resp101 = tlvMod.encodeResponseHeaders({ status: 101, headers: [] });
    laneDC.onmessage({ data: frameMod.encodeFrame(wsStream.streamId, frameMod.FrameType.HEADERS, 0, resp101) });
    await wsStream.waitResponseHeaders();

    // Msg 1 arrives while msgCb === null, then 512 KiB partial Msg 2 arrives before onMessage() is attached.
    laneDC.onmessage({
      data: frameMod.encodeFrame(
        wsStream.streamId,
        frameMod.FrameType.WS_TEXT,
        frameMod.FrameFlag.MSG_FIN,
        new TextEncoder().encode('msg1')
      ),
    });
    const chunk16k = new Uint8Array(16384).fill(0x41);
    for (let i = 0; i < 32; i++) {
      laneDC.onmessage({
        data: frameMod.encodeFrame(wsStream.streamId, frameMod.FrameType.WS_BINARY, 0, chunk16k),
      });
    }
    sentFrames.length = 0;
    const delivered = [];
    wsStream.onMessage((ev) => delivered.push(ev));
    const credited = sentFrames
      .filter((f) => f.type === frameMod.FrameType.CREDIT)
      .reduce((acc, f) => acc + frameMod.decodeCreditPayload(f.payload), 0);
    assert.equal(delivered.length, 1);
    // 4 bytes from msg1 (below threshold earlier) + 512 KiB deferred from partial msg2 = 524292 exact!
    assert.equal(credited, 512 * 1024 + 4, 'P0-4: onMessage() must flush exact deferred asmChunks credit immediately');
    mux.close();
  }

  // 2. P2-2: WSStream.close() MUST serialize after in-flight multi-chunk sendMessage().
  {
    const sentFrames = [];
    const laneDC = makeFakeDC((raw) => sentFrames.push(frameMod.decodeFrame(raw)));
    const mux = new muxMod.PoolMux(1);
    mux.attachControlDC(makeFakeDC(() => {}));
    mux.attachLaneDC(0, laneDC);

    const wsReq = tlvMod.encodeRequestHeaders({ kind: tlvMod.StreamKind.WS, method: 'GET', target: '/ws', headers: [] });
    const wsStream = await mux.openWSStream(wsReq);
    sentFrames.length = 0;

    laneDC.bufferedAmount = 1024 * 1024;
    const sendPromise = wsStream.sendMessage(new Uint8Array(64 * 1024).fill(0x55));
    wsStream.close(1000, 'bye');
    laneDC.bufferedAmount = 0;
    if (laneDC.onbufferedamountlow) laneDC.onbufferedamountlow();
    await sendPromise;
    await new Promise((r) => setTimeout(r, 0));

    const types = sentFrames.map((f) => f.type);
    const binIdx = types.indexOf(frameMod.FrameType.WS_BINARY);
    const closeIdx = types.indexOf(frameMod.FrameType.WS_CLOSE);
    assert.ok(binIdx >= 0, 'P2-2: in-flight WS_BINARY chunks must be transmitted before WS_CLOSE');
    assert.ok(closeIdx > binIdx, `P2-2: WS_CLOSE must follow WS_BINARY (got ${JSON.stringify(types)})`);
    mux.close();
  }

  // 3. P2-1 & Round 8 A1: rewriteUpstreamCsp("default-src 'none'") MUST NOT relax default-src or script-src-elem to 'self'.
  {
    const res = fetchMod.rewriteUpstreamCsp("default-src 'none'", {
      swOrigin: 'https://sbx-1.sandbox.example',
    });
    assert.equal(
      res.policy,
      "default-src 'none'; script-src-elem https://sbx-1.sandbox.example/__p2p_gw__/boot.js https://sbx-1.sandbox.example/__p2p_gw__/assets/patch.js",
      'A1: default-src none must stay none and permit ONLY exact gateway script URLs (never self)'
    );
    assert.ok(!res.policy.includes("'self'"), 'A1: default-src none rewrite must never inject self');
  }

  // 4. R1 / P2-10: Unbound iframe navigation fails closed uniformly even with multiple static `-dir` tabs;
  //    each bound tab routes deterministically to its own session (even across DIFFERENT static nodes!).
  {
    const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
    const mkPort = () => ({ postMessage() {}, close() {}, onmessage: null });
    reg.attachPort('tab-1', 'https://portal.example', { nodeId: 'docs', backendOrigin: 'http://static.invalid', isStaticMode: true }, mkPort());
    reg.attachPort('tab-2', 'https://portal.example', { nodeId: 'other-docs', backendOrigin: 'http://static.invalid', isStaticMode: true }, mkPort());
    const unboundStatic = fetchMod.authorizeFetchRequest(reg, {
      clientId: '',
      resultingClientId: 'r-1',
      replacesClientId: '',
      mode: 'navigate',
      destination: 'iframe',
      method: 'GET',
      referrer: '',
      secFetchSite: 'same-origin',
      swOrigin: 'https://sbx.example',
    });
    assert.equal(unboundStatic.allowed, false, 'R1: unbound static iframe must fail closed with no SW fallback hole');

    reg.bindClient('c-tab-1', 'tab-1', true);
    reg.bindClient('c-tab-2', 'tab-2', true);
    const authTab2 = fetchMod.authorizeFetchRequest(reg, {
      clientId: 'c-tab-2',
      resultingClientId: 'c-tab-2-next',
      replacesClientId: '',
      mode: 'navigate',
      destination: 'iframe',
      method: 'GET',
      referrer: 'https://sbx.example/',
      secFetchSite: 'same-origin',
      swOrigin: 'https://sbx.example',
    });
    assert.equal(authTab2.allowed, true, 'R1: bound static client works cleanly even with mixed static nodes on shared origin');
    assert.equal(authTab2.session.tabId, 'tab-2');
  }

  // 5. P1-5: SW-evicted iframe reload with clientId === '' recovers via 503 SW_EVICTED (while cross-site stays 403).
  {
    const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
    const makeNavReq = (secFetchSite = 'same-origin') => {
      const req = new Request('https://sbx-1.sandbox.example/dashboard', {
        method: 'GET',
        headers: secFetchSite ? { 'sec-fetch-site': secFetchSite } : {},
      });
      Object.defineProperty(req, 'mode', { value: 'navigate' });
      Object.defineProperty(req, 'destination', { value: 'iframe' });
      return req;
    };
    const posted = [];
    const nestedClient = {
      id: 'old-iframe-client-1',
      type: 'window',
      frameType: 'nested',
      url: 'https://sbx-1.sandbox.example/dashboard',
      postMessage(m) { posted.push(m); },
    };
    const fakeSw = {
      location: { origin: 'https://sbx-1.sandbox.example' },
      clients: {
        async get(id) { return id === nestedClient.id ? nestedClient : undefined; },
        async matchAll() { return [nestedClient]; },
      },
    };
    const respReplaces = await fetchMod.handleFetchEvent(fakeSw, reg, {
      request: makeNavReq('same-origin'),
      clientId: '',
      resultingClientId: 'new-client-2',
      replacesClientId: 'old-iframe-client-1',
      waitUntil() {},
    });
    assert.equal(respReplaces.status, 503, 'P1-5: SW-evicted iframe reload must return 503 recovery instead of 403');
    assert.equal(respReplaces.headers.get('x-p2p-sw-evicted'), '1');

    // Cross-site embedder with empty replacesClientId must STILL get 403!
    const respCrossSite = await fetchMod.handleFetchEvent(fakeSw, reg, {
      request: makeNavReq('cross-site'),
      clientId: '',
      resultingClientId: 'evil-client-3',
      replacesClientId: '',
      waitUntil() {},
    });
    assert.equal(respCrossSite.status, 403, 'P1-5: cross-site iframe must stay 403');
  }

  // 6. P1-4: Cookie patch name/value parity + unified Portal/sibling broadcast helper.
  {
    assert.equal(cookiePatchMod.parseDocumentCookieAssignment('bad name=1')?.name ?? null, null);
    assert.equal(cookiePatchMod.parseDocumentCookieAssignment('prefs=en,zh; Path=/')?.value, 'en,zh');
    assert.equal(cookiePatchMod.parseDocumentCookieAssignment('ok=' + 'a'.repeat(4097)), null);

    const portalMsgs = [];
    const siblingMsgs = [];
    const fakeSw = {
      clients: {
        async get(id) {
          if (id === 'sib-1') {
            return { id, url: 'https://sbx.example/sub', postMessage(m) { siblingMsgs.push(m); } };
          }
          return undefined;
        },
      },
    };
    await cookieSyncMod.broadcastClientCookieDeltas(
      fakeSw,
      {
        clientIds: new Set(['origin-1', 'sib-1']),
        port: { postMessage(m) { portalMsgs.push(m); } },
      },
      'origin-1',
      [{ op: 'set', name: 'xsrf', value: 'tok1', path: '/' }]
    );
    assert.equal(portalMsgs.length, 1);
    assert.equal(portalMsgs[0].type, 'BRIDGE_CLIENT_COOKIE_DELTAS');
    assert.equal(siblingMsgs.length, 1);
    assert.equal(siblingMsgs[0].type, 'P2P_COOKIE_MIRROR_UPDATE');
  }

  // 7. Pure-JS BigInt RFC 8032 Ed25519 Verify fallback when WebCrypto Ed25519 throws NotSupportedError.
  {
    const fromHex = (h) => new Uint8Array(Buffer.from(h, 'hex'));
    // RFC 8032 §7.1 Test Vector 1 (empty message) & Test Vector 2 (1-byte 0x72)
    const vec1Pub = fromHex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a');
    const vec1Sig = fromHex('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b');
    const vec2Pub = fromHex('3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c');
    const vec2Sig = fromHex('92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00');

    const origImport = crypto.subtle.importKey;
    try {
      crypto.subtle.importKey = async () => {
        const err = new Error('Algorithm: Unrecognized name');
        err.name = 'NotSupportedError';
        throw err;
      };
      assert.equal(await cryptoMod.verifyEd25519(vec1Pub, new Uint8Array(0), vec1Sig), true, 'RFC 8032 Vec 1 pure-JS verify');
      assert.equal(await cryptoMod.verifyEd25519(vec2Pub, new Uint8Array([0x72]), vec2Sig), true, 'RFC 8032 Vec 2 pure-JS verify');
      assert.equal(await cryptoMod.verifyEd25519(vec2Pub, new Uint8Array([0x73]), vec2Sig), false, 'tampered message must fail pure-JS verify');
      const nonCanonicalSig = new Uint8Array(vec1Sig);
      nonCanonicalSig[63] |= 0x80; // S >= L
      assert.equal(await cryptoMod.verifyEd25519(vec1Pub, new Uint8Array(0), nonCanonicalSig), false, 'non-canonical S >= L must fail');
    } finally {
      crypto.subtle.importKey = origImport;
    }
  }

  // 7b. P2-6: RFC 6455 WebSocket subprotocol validation rejects empty, duplicate, and invalid tokens.
  {
    const wsPatchMod = await loadTsModule('web/src/patch/ws_client_patch.ts');
    wsPatchMod.validateWebSocketSubprotocols(['chat.v1', 'json-rpc']);
    assert.throws(() => wsPatchMod.validateWebSocketSubprotocols(['chat', 'chat']), /SyntaxError|duplicate/i);
    assert.throws(() => wsPatchMod.validateWebSocketSubprotocols(['']), /SyntaxError|Invalid/i);
    assert.throws(() => wsPatchMod.validateWebSocketSubprotocols(['bad proto']), /SyntaxError|Invalid/i);
  }

  // 8. P3-1: AuthClient CAP_RESP preserves boolean `revoked` field.
  {
    let sentReqId = '';
    const te = new TextEncoder();
    const mockMux = {
      sendControlFrame(_type, payload) {
        sentReqId = JSON.parse(new TextDecoder().decode(payload)).req_id;
      },
      setMaxMessageSize() {},
    };
    const ac = new authClientMod.AuthClient('n1', 'https://portal.example', false, '', '', {
      onStatus() {},
      onLog() {},
      onAuthRequired() {},
      onAuthFailed() {},
      onFatalSecurityError(m) { throw new Error(m); },
      onAuthenticated() {},
    });
    const gen = ac.beginChannel({
      mux: mockMux,
      offerDesc: { fp: 'a'.repeat(64), ice_ufrag: 'u1', ice_pwd: 'p'.repeat(24), setup: 'actpass', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 },
      answerDesc: { fp: 'b'.repeat(64), ice_ufrag: 'u2', ice_pwd: 'q'.repeat(24), setup: 'active', mid: '0', sctp_port: 5000, max_msg_size: 262144, sdp_ver: 2 },
      visitorNonce: 'vn',
      agentPkB64: cryptoMod.base64UrlEncode(new Uint8Array(32).fill(1)),
      verifiedPkHash: 'HASH_12345678901234567',
      verifiedKeyStatus: 'tofu_match',
    });
    await ac.handleControlFrame(gen, {
      type: frameMod.FrameType.AUTH_CHALLENGE,
      flags: 0,
      payload: te.encode(JSON.stringify({ agent_nonce: 'an', auth_methods: ['public'] })),
    });
    await ac.handleControlFrame(gen, {
      type: frameMod.FrameType.AUTH_RESULT,
      flags: 0,
      payload: te.encode(JSON.stringify({ ok: true, role: 'public', meta: { nodeId: 'n1', backendOrigin: 'http://app.local', isStaticMode: false } })),
    });
    const capPromise = ac.requestCapabilityOp({ action: 'revoke', jti: 'jti-123' });
    await ac.handleControlFrame(gen, {
      type: frameMod.FrameType.CAP_RESP,
      flags: 0,
      payload: te.encode(JSON.stringify({ req_id: sentReqId, ok: true, jti: 'jti-123', revoked: false })),
    });
    const capRes = await capPromise;
    assert.equal(capRes.ok, true);
    assert.equal(capRes.revoked, false, 'P3-1: CAP_RESP must preserve boolean revoked field');
  }

  // 9. P2-4: isSameCanonicalRequestUrl confirms Request passthrough helper stays sound.
  assert.equal(
    fetchPatchMod.isSameCanonicalRequestUrl('/api/x', 'https://sbx.example/api/x', 'https://sbx.example/app/'),
    true
  );

  // 10. P1-1: Sub-iframe P2P_NAV_SETTLED MUST NOT hijack rootClientId!
  {
    const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
    const mkPort = () => ({ postMessage() {}, close() {}, onmessage: null });
    reg.attachPort('tab-r1', 'https://portal.example', { nodeId: 'n1', backendOrigin: 'http://app.local', isStaticMode: false }, mkPort());
    reg.registerEnterNonce('nonce-root-guard-1234', 'tab-r1', '/');
    reg.handleEnterNavigation(
      new URL('https://sbx.example/__p2p_gw__/enter?tab=tab-r1&nonce=nonce-root-guard-1234&next=/'),
      'root-frame-1',
      ''
    );
    reg.bindClient('sub-iframe-2', 'tab-r1');
    reg.clearExpectedRootNav('sub-iframe-2');
    const sess = reg.getBoundSession('root-frame-1', '', '');
    assert.equal(sess.rootClientId, 'root-frame-1', 'P1-1: sub-iframe must not hijack rootClientId via P2P_NAV_SETTLED');
    assert.equal(reg.markExpectedRootNav('root-frame-1'), true, 'P1-1: real root frame must retain root nav tracking');
  }
});

test('Release Audit P0-1 (G9 Safari fallback), P0-2 (G15 budget zero-return) & P1-8 (G18 cancel RESP_DONE)', async () => {
  function makePair() {
    const mk = () => ({
      readyState: 'open',
      bufferedAmount: 0,
      bufferedAmountLowThreshold: 0,
      binaryType: 'arraybuffer',
      peer: null,
      onmessage: null,
      onopen: null,
      onclose: null,
      onerror: null,
      onbufferedamountlow: null,
      send(data) {
        if (this.readyState !== 'open') throw new Error('closed');
        const cp = new Uint8Array(data).slice();
        const p = this.peer;
        if (p && p.readyState === 'open') {
          queueMicrotask(() => p.onmessage?.({ data: cp.buffer }));
        }
      },
      close() {
        this.readyState = 'closed';
        this.onclose?.({});
      },
    });
    const a = mk();
    const b = mk();
    a.peer = b;
    b.peer = a;
    return [a, b];
  }

  // 1. P0-1 (G9): Simulate Safari 17–26.x where transferring ReadableStream over MessagePort throws DataCloneError.
  {
    const origPostMessage = MessagePort.prototype.postMessage;
    MessagePort.prototype.postMessage = function (message, transfer) {
      if (Array.isArray(transfer) && transfer.some((t) => typeof ReadableStream !== 'undefined' && t instanceof ReadableStream)) {
        throw new DOMException('The object can not be cloned.', 'DataCloneError');
      }
      return origPostMessage.call(this, message, transfer);
    };
    try {
      // Load fresh bundles so supportsTransferableReadableStream() probes under Safari 17–26.x semantics.
      const [safariBridgeMod, safariStreamMod] = await Promise.all([
        loadTsModule('web/src/portal/core/bridge.ts'),
        loadTsModule('web/src/sw/stream_bridge.ts'),
      ]);

      const [cCtrl, sCtrl] = makePair();
      const [cLane, sLane] = makePair();
      const receivedBodyChunks = [];
      let receivedTarget = '';

      sLane.onmessage = (ev) => {
        const f = frameMod.decodeFrame(new Uint8Array(ev.data));
        if (f.type === frameMod.FrameType.HEADERS) {
          const req = tlvMod.decodeRequestHeaders(f.payload);
          receivedTarget = req.target;
          if ((f.flags & frameMod.FrameFlag.FIN) !== 0) {
            const resp = tlvMod.encodeResponseHeaders({
              status: 200,
              headers: [{ name: 'content-type', value: 'application/octet-stream' }],
            });
            sLane.send(frameMod.encodeFrame(f.streamId, frameMod.FrameType.HEADERS, frameMod.FrameFlag.NONE, resp));
            sLane.send(frameMod.encodeFrame(f.streamId, frameMod.FrameType.DATA, frameMod.FrameFlag.NONE, new Uint8Array(32 * 1024).fill(0xaa)));
            sLane.send(frameMod.encodeFrame(f.streamId, frameMod.FrameType.DATA, frameMod.FrameFlag.FIN, new Uint8Array(16 * 1024).fill(0xbb)));
          }
        } else if (f.type === frameMod.FrameType.DATA) {
          if (f.payload.byteLength > 0) receivedBodyChunks.push(f.payload);
          if ((f.flags & frameMod.FrameFlag.FIN) !== 0) {
            const totalLen = receivedBodyChunks.reduce((a, b) => a + b.byteLength, 0);
            const echoed = new Uint8Array(totalLen);
            let off = 0;
            for (const c of receivedBodyChunks) {
              echoed.set(c, off);
              off += c.byteLength;
            }
            const resp = tlvMod.encodeResponseHeaders({
              status: 200,
              headers: [{ name: 'content-type', value: 'application/octet-stream' }],
            });
            sLane.send(frameMod.encodeFrame(f.streamId, frameMod.FrameType.HEADERS, frameMod.FrameFlag.NONE, resp));
            for (let pos = 0; pos < echoed.byteLength; pos += 32760) {
              const end = Math.min(pos + 32760, echoed.byteLength);
              const fl = end >= echoed.byteLength ? frameMod.FrameFlag.FIN : frameMod.FrameFlag.NONE;
              sLane.send(frameMod.encodeFrame(f.streamId, frameMod.FrameType.DATA, fl, echoed.subarray(pos, end)));
            }
          }
        }
      };

      const clientMux = new muxMod.PoolMux(1, {});
      clientMux.attachControlDC(cCtrl);
      clientMux.attachLaneDC(0, cLane);

      const bridge = new safariBridgeMod.TunnelBridge();
      bridge.setContext(
        clientMux,
        'https://sbx-safari.sandbox.example',
        { nodeId: 'safari', backendOrigin: 'http://app.local', sameSiteMode: false },
        null
      );
      const bCh = new MessageChannel();
      bridge.attachBridgePort(bCh.port1);
      const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
      reg.attachPort('tab-safari', 'https://portal.example', { nodeId: 'safari', backendOrigin: 'http://app.local', sameSiteMode: false }, bCh.port2);
      const sess = reg.getSessionByTabId('tab-safari');
      try {
        // 1a. Multi-chunk POST upload + echo response under Safari fallback
        const uploadPayload = new Uint8Array(96 * 1024);
        for (let i = 0; i < uploadPayload.length; i++) uploadPayload[i] = i & 0xff;
        const uploadReq = new Request('https://sbx-safari.sandbox.example/upload', {
          method: 'POST',
          body: new ReadableStream({
            start(c) {
              c.enqueue(uploadPayload.subarray(0, 48 * 1024));
              c.enqueue(uploadPayload.subarray(48 * 1024));
              c.close();
            },
          }),
          duplex: 'half',
        });
        const upRes = await safariStreamMod.executeTunnelRequest({}, reg, sess, uploadReq, '/upload', [], 0, []);
        assert.equal(receivedTarget, '/upload');
        assert.equal(upRes.response.status, 200);
        assert.ok(upRes.response.bodyStream, 'Safari fallback must yield readable bodyStream');
        const echoedBuf = new Uint8Array(await new Response(upRes.response.bodyStream).arrayBuffer());
        assert.equal(echoedBuf.byteLength, uploadPayload.byteLength);
        assert.deepEqual(echoedBuf, uploadPayload);
        await upRes.response.done;
        assert.equal(clientMux.sessionMemUsed, 0, 'Safari fallback POST must return sessionMemUsed to 0');

        // 1b. GET multi-chunk download under Safari fallback
        const getReq = new Request('https://sbx-safari.sandbox.example/download', { method: 'GET' });
        const dlRes = await safariStreamMod.executeTunnelRequest({}, reg, sess, getReq, '/download', [], 0, []);
        const dlBuf = new Uint8Array(await new Response(dlRes.response.bodyStream).arrayBuffer());
        assert.equal(dlBuf.byteLength, 48 * 1024);
        assert.equal(dlBuf[0], 0xaa);
        assert.equal(dlBuf[32 * 1024], 0xbb);
        await dlRes.response.done;
        assert.equal(clientMux.sessionMemUsed, 0, 'Safari fallback GET must return sessionMemUsed to 0');
      } finally {
        bridge.destroy();
        clientMux.close();
        bCh.port2.close();
      }
    } finally {
      MessagePort.prototype.postMessage = origPostMessage;
    }
  }

  // 2. P0-2 (G15): Slow download fills ReadableStream queue (desiredSize <= 0) before FIN ->
  //    PoolMux sessionMemUsed MUST return to 0 after completion (never leak 32 MiB budget!).
  {
    const [cCtrl, sCtrl] = makePair();
    const [cLane, sLane] = makePair();
    sLane.onmessage = (ev) => {
      const f = frameMod.decodeFrame(new Uint8Array(ev.data));
      if (f.type === frameMod.FrameType.HEADERS) {
        const resp = tlvMod.encodeResponseHeaders({
          status: 200,
          headers: [{ name: 'content-type', value: 'application/octet-stream' }],
        });
        sLane.send(frameMod.encodeFrame(f.streamId, frameMod.FrameType.HEADERS, frameMod.FrameFlag.NONE, resp));
        // Burst 640 KiB (> 512 KiB DOWNLOAD_STREAM_HWM_BYTES) + FIN before consumer reads anything!
        const chunk = new Uint8Array(32 * 1024).fill(0x5a);
        for (let i = 0; i < 19; i++) {
          sLane.send(frameMod.encodeFrame(f.streamId, frameMod.FrameType.DATA, frameMod.FrameFlag.NONE, chunk));
        }
        sLane.send(frameMod.encodeFrame(f.streamId, frameMod.FrameType.DATA, frameMod.FrameFlag.FIN, chunk));
      }
    };

    const clientMux = new muxMod.PoolMux(1, {});
    clientMux.attachControlDC(cCtrl);
    clientMux.attachLaneDC(0, cLane);

    const bridge = new portalBridgeMod.TunnelBridge();
    bridge.setContext(
      clientMux,
      'https://sbx-slow.sandbox.example',
      { nodeId: 'slow', backendOrigin: 'http://app.local', sameSiteMode: false },
      null
    );
    const bCh = new MessageChannel();
    bridge.attachBridgePort(bCh.port1);
    const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
    reg.attachPort('tab-slow', 'https://portal.example', { nodeId: 'slow', backendOrigin: 'http://app.local', sameSiteMode: false }, bCh.port2);
    const sess = reg.getSessionByTabId('tab-slow');

    try {
      for (let round = 0; round < 3; round++) {
        const req = new Request(`https://sbx-slow.sandbox.example/file-${round}`, { method: 'GET' });
        const res = await streamBridgeMod.executeTunnelRequest({}, reg, sess, req, `/file-${round}`, [], 0, []);
        // Deliberately pause so all 640 KiB + FIN arrive while ReadableStream queue is full (desiredSize <= 0).
        await new Promise((r) => setTimeout(r, 25));
        const got = new Uint8Array(await new Response(res.response.bodyStream).arrayBuffer());
        assert.equal(got.byteLength, 20 * 32 * 1024);
        await res.response.done;
        assert.equal(clientMux.sessionMemUsed, 0, `P0-2 (G15) round ${round}: sessionMemUsed leaked (${clientMux.sessionMemUsed})`);
      }
    } finally {
      bridge.destroy();
      clientMux.close();
      bCh.port2.close();
    }
  }

  // 3. P1-8 (G18): Page cancels response bodyStream directly (without aborting Request.signal) ->
  //    Portal MUST send RESP_DONE so tunnelResp.done resolves promptly and never hangs waitUntil().
  {
    const [cCtrl, sCtrl] = makePair();
    const [cLane, sLane] = makePair();
    let gotReset = false;
    let resolveReset = null;
    const resetPromise = new Promise((r) => {
      resolveReset = r;
    });
    sLane.onmessage = (ev) => {
      const f = frameMod.decodeFrame(new Uint8Array(ev.data));
      if (f.type === frameMod.FrameType.HEADERS) {
        const resp = tlvMod.encodeResponseHeaders({
          status: 200,
          headers: [{ name: 'content-type', value: 'text/event-stream' }],
        });
        sLane.send(frameMod.encodeFrame(f.streamId, frameMod.FrameType.HEADERS, frameMod.FrameFlag.NONE, resp));
        sLane.send(frameMod.encodeFrame(f.streamId, frameMod.FrameType.DATA, frameMod.FrameFlag.NONE, new TextEncoder().encode('data: 1\n\n')));
      } else if (f.type === frameMod.FrameType.RESET) {
        gotReset = true;
        resolveReset?.();
      }
    };

    const clientMux = new muxMod.PoolMux(1, {});
    clientMux.attachControlDC(cCtrl);
    clientMux.attachLaneDC(0, cLane);

    const bridge = new portalBridgeMod.TunnelBridge();
    bridge.setContext(
      clientMux,
      'https://sbx-cancel.sandbox.example',
      { nodeId: 'cancel', backendOrigin: 'http://app.local', sameSiteMode: false },
      null
    );
    const bCh = new MessageChannel();
    bridge.attachBridgePort(bCh.port1);
    const reg = new sessionRegMod.SessionRegistry(new Set(['https://portal.example']));
    reg.attachPort('tab-cancel', 'https://portal.example', { nodeId: 'cancel', backendOrigin: 'http://app.local', sameSiteMode: false }, bCh.port2);
    const sess = reg.getSessionByTabId('tab-cancel');

    try {
      const req = new Request('https://sbx-cancel.sandbox.example/events', { method: 'GET' });
      const res = await streamBridgeMod.executeTunnelRequest({}, reg, sess, req, '/events', [], 0, []);
      const reader = res.response.bodyStream.getReader();
      const first = await reader.read();
      assert.equal(first.done, false);
      await reader.cancel('page stopped reading');

      const settled = await Promise.race([
        res.response.done.then(() => 'done'),
        new Promise((r) => setTimeout(() => r('timeout'), 1500)),
      ]);
      assert.equal(settled, 'done', 'P1-8 (G18): cancelling response bodyStream must resolve tunnelResp.done via RESP_DONE');
      await Promise.race([
        resetPromise,
        new Promise((r) => setTimeout(r, 1500)),
      ]);
      assert.equal(gotReset, true, 'P1-8 (G18): cancelling response bodyStream must reset upstream P2PMux stream');
      assert.equal(clientMux.sessionMemUsed, 0);
    } finally {
      bridge.destroy();
      clientMux.close();
      bCh.port2.close();
    }
  }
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

test('Lifecycle & UX regressions: SW keepalive, XHR upload progress pipeline, SmartPill geometry & i18n', async () => {
  // 1. SW keepalive sends ExtendableMessageEvent only from direct root appFrame when visible or WS active.
  {
    const keepaliveMod = await loadTsModule('web/src/patch/sw_keepalive.ts');
    const posted = [];
    const fakeSwHandle = {
      getController: () => ({
        postMessage(msg) {
          posted.push(msg);
        },
      }),
      getReady: async () => ({ active: null }),
      addMessageListener: () => {},
    };

    // Negative: nested child iframe MUST NOT spawn keepalive timers.
    const childCtrl = keepaliveMod.installSwKeepalive(fakeSwHandle, {
      intervalMs: 10,
      isDirectAppFrame: false,
      isDocumentVisible: () => true,
      hasActiveActivity: () => true,
    });
    childCtrl.pingNow();
    assert.equal(posted.length, 0, 'nested sub-iframe must not send SW keepalive');
    childCtrl.stop();

    // Direct root appFrame: ticks when visible, pauses when hidden+idle, keeps ticking when hidden+active WS.
    let visible = true;
    let wsActive = false;
    const rootCtrl = keepaliveMod.installSwKeepalive(fakeSwHandle, {
      intervalMs: 20,
      isDirectAppFrame: true,
      isDocumentVisible: () => visible,
      hasActiveActivity: () => wsActive,
    });
    try {
      rootCtrl.pingNow();
      assert.equal(posted.length, 1);
      assert.equal(posted[0].type, 'P2P_SW_KEEPALIVE');

      visible = false;
      wsActive = false;
      rootCtrl.pingNow();
      assert.equal(posted.length, 1, 'hidden tab with no active WS must skip keepalive');

      wsActive = true;
      rootCtrl.pingNow();
      assert.equal(posted.length, 2, 'hidden tab with active WebSocket must continue keepalive');
    } finally {
      rootCtrl.stop();
    }
    const afterStopCount = posted.length;
    rootCtrl.pingNow();
    assert.equal(posted.length, afterStopCount, 'stopped keepalive controller must remain silent');
  }

  // 2. SW collectRequestHeaders strips x-p2p-upload-id unconditionally and validates sameOriginClient + ID format.
  {
    const reqGood = new Request('https://sbx-1.sandbox.example/upload', {
      method: 'POST',
      headers: {
        'x-p2p-upload-id': 'u_0123456789abcdef01234567',
        'content-length': '1048576',
        'content-type': 'application/octet-stream',
      },
      body: new Uint8Array(16),
    });
    const collectedGood = fetchMod.collectRequestHeaders(reqGood, 'https://sbx-1.sandbox.example', [], true);
    assert.equal(collectedGood.uploadProgressId, 'u_0123456789abcdef01234567');
    assert.equal(collectedGood.declaredUploadTotal, 1048576);
    assert.ok(
      !collectedGood.headers.some((h) => h.name === 'x-p2p-upload-id'),
      'x-p2p-upload-id MUST be stripped before forwarding to Portal/Agent'
    );

    // Negative: cross-origin or malformed upload ID must be ignored AND still stripped!
    const reqCross = new Request('https://sbx-1.sandbox.example/upload', {
      method: 'POST',
      headers: { 'x-p2p-upload-id': 'u_0123456789abcdef01234567' },
      body: new Uint8Array(8),
    });
    const collectedCross = fetchMod.collectRequestHeaders(reqCross, 'https://sbx-1.sandbox.example', [], false);
    assert.equal(collectedCross.uploadProgressId, '');
    assert.ok(!collectedCross.headers.some((h) => h.name === 'x-p2p-upload-id'));

    const reqBadId = new Request('https://sbx-1.sandbox.example/upload', {
      method: 'POST',
      headers: { 'x-p2p-upload-id': '../bad id!' },
      body: new Uint8Array(8),
    });
    const collectedBad = fetchMod.collectRequestHeaders(reqBadId, 'https://sbx-1.sandbox.example', [], true);
    assert.equal(collectedBad.uploadProgressId, '');
    assert.ok(!collectedBad.headers.some((h) => h.name === 'x-p2p-upload-id'));
  }

  // 3. createTransferableRequestBody reports ONLY genuinely pulled bytes (no pre-fill phantom bytes)
  //    and never emits onComplete when aborted/cancelled mid-upload (plus Firefox arrayBuffer fallback).
  {
    const uploadProgMod = await loadTsModule('web/src/sw/upload_progress.ts');
    const emitted = [];
    let clock = 1000;
    const sink = uploadProgMod.createUploadProgressSink('u_testuploadid0001', 256, {
      post: (m) => emitted.push(m),
      now: () => clock,
      throttleMs: 50,
    });
    const req = new Request('https://sbx-1.sandbox.example/upload', {
      method: 'POST',
      body: new ReadableStream({
        start(c) {
          c.enqueue(new Uint8Array(64));
          c.enqueue(new Uint8Array(64));
          c.enqueue(new Uint8Array(64));
          c.enqueue(new Uint8Array(64));
          c.close();
        },
      }),
      duplex: 'half',
    });
    const { hasBody, bodyStream } = await streamBridgeMod.createTransferableRequestBody(req, sink);
    assert.equal(hasBody, true);
    // Allow initial highWaterMark pre-fill ticks without consumer reading -> MUST report 0 phantom bytes!
    await new Promise((r) => setTimeout(r, 10));
    assert.equal(emitted.length, 0, 'pre-fill queue must not emit phantom upload progress before consumer reads');

    const reader = bodyStream.getReader();
    let totalRead = 0;
    while (true) {
      clock += 60;
      const { done, value } = await reader.read();
      if (done) break;
      totalRead += value.byteLength;
    }
    assert.equal(totalRead, 256);
    assert.ok(emitted.some((m) => m.phase === 'progress' && m.loaded > 0 && m.loaded < 256), 'must emit incremental progress');
    const last = emitted[emitted.length - 1];
    assert.equal(last.phase, 'end');
    assert.equal(last.loaded, 256);
    assert.equal(last.total, 256);

    // Negative: cancelling mid-upload MUST NOT fire onComplete ('end').
    const abortedMsgs = [];
    const abortSink = uploadProgMod.createUploadProgressSink('u_testuploadid0002', 256, {
      post: (m) => abortedMsgs.push(m),
      now: () => 2000,
    });
    const reqAbort = new Request('https://sbx-1.sandbox.example/upload', {
      method: 'POST',
      body: new ReadableStream({
        start(c) {
          c.enqueue(new Uint8Array(64));
          c.enqueue(new Uint8Array(64));
          c.enqueue(new Uint8Array(64));
        },
      }),
      duplex: 'half',
    });
    const { bodyStream: abortStream } = await streamBridgeMod.createTransferableRequestBody(
      reqAbort,
      abortSink
    );
    const abortReader = abortStream.getReader();
    await abortReader.read();
    await abortReader.cancel('user aborted');
    assert.ok(!abortedMsgs.some((m) => m.phase === 'end'), 'cancelled upload must never emit synthetic end/load');

    // Firefox fallback (request.body === undefined): yields chunked stream with smooth upload progress.
    const ffMsgs = [];
    let ffClock = 5000;
    const ffSink = uploadProgMod.createUploadProgressSink('u_testuploadid0003', 150 * 1024, {
      post: (m) => ffMsgs.push(m),
      now: () => (ffClock += 60),
      throttleMs: 50,
    });
    const fakeFirefoxReq = {
      method: 'POST',
      body: undefined,
      arrayBuffer: async () => new Uint8Array(150 * 1024).buffer,
    };
    const ffRes = await streamBridgeMod.createTransferableRequestBody(fakeFirefoxReq, ffSink);
    assert.equal(ffRes.hasBody, true);
    const ffReader = ffRes.bodyStream.getReader();
    let ffTotal = 0;
    let ffChunks = 0;
    while (true) {
      const { done, value } = await ffReader.read();
      if (done) break;
      ffTotal += value.byteLength;
      ffChunks++;
    }
    assert.equal(ffTotal, 150 * 1024);
    assert.equal(ffChunks, 3, '150 KiB Firefox fallback must stream in 64 KiB chunks');
    assert.equal(ffMsgs[ffMsgs.length - 1].phase, 'end');
    assert.equal(ffMsgs[ffMsgs.length - 1].loaded, 150 * 1024);
  }

  // 4. XhrUploadProgressTracker: synthetic monotonic progress, FormData Content-Length total,
  //    isTrusted native suppression, and clean channel teardown on abort/loadend.
  {
    const trackerMod = await loadTsModule('web/src/patch/xhr_upload_progress.ts');
    let openChannels = 0;
    let activeCh = null;
    const tracker = new trackerMod.XhrUploadProgressTracker(() => {
      openChannels++;
      activeCh = {
        onmessage: null,
        close() {
          openChannels--;
          if (activeCh === this) activeCh = null;
        },
      };
      return activeCh;
    });

    const makeMockXhr = () => {
      const xhr = new EventTarget();
      xhr.upload = new EventTarget();
      return xhr;
    };

    // Empty body is ignored (no channel opened).
    const emptyXhr = makeMockXhr();
    assert.equal(tracker.track(emptyXhr, null), null);
    assert.equal(tracker.track(emptyXhr, new Uint8Array(0)), null);
    assert.equal(openChannels, 0);

    // Track FormData (client total=0 -> adopts SW Content-Length total) + monotonic progress + load/loadend.
    const xhr1 = makeMockXhr();
    const events1 = [];
    xhr1.upload.addEventListener('progress', (e) => events1.push({ t: 'progress', l: e.loaded, tot: e.total, c: e.lengthComputable }));
    xhr1.upload.addEventListener('load', (e) => events1.push({ t: 'load', l: e.loaded, tot: e.total }));
    xhr1.upload.addEventListener('loadend', (e) => events1.push({ t: 'loadend', l: e.loaded, tot: e.total }));
    const id1 = tracker.track(xhr1, new FormData());
    assert.ok(id1);
    assert.equal(openChannels, 1);
    activeCh.onmessage({ data: { type: 'P2P_UPLOAD_PROGRESS', id: id1, phase: 'progress', loaded: 500, total: 1000 } });
    // Out-of-order lower loaded must be ignored (monotonic).
    activeCh.onmessage({ data: { type: 'P2P_UPLOAD_PROGRESS', id: id1, phase: 'progress', loaded: 300, total: 1000 } });
    activeCh.onmessage({ data: { type: 'P2P_UPLOAD_PROGRESS', id: id1, phase: 'end', loaded: 1000, total: 1000 } });
    assert.deepEqual(events1, [
      { t: 'progress', l: 500, tot: 1000, c: true },
      { t: 'progress', l: 1000, tot: 1000, c: true },
      { t: 'load', l: 1000, tot: 1000 },
      { t: 'loadend', l: 1000, tot: 1000 },
    ]);
    assert.equal(tracker.activeCount, 0);
    assert.equal(openChannels, 0, 'idle BroadcastChannel must close when activeCount drops to 0');

    // Negative: trusted native progress suppresses synthetic progress (zero double-counting).
    const xhrNative = makeMockXhr();
    const syntheticSeen = [];
    xhrNative.upload.addEventListener('progress', (e) => {
      if (!e.isTrusted) syntheticSeen.push(e.loaded);
    });
    const idNative = tracker.track(xhrNative, new Uint8Array(1000));
    const fakeTrusted = new Event('progress');
    Object.defineProperty(fakeTrusted, 'isTrusted', { value: true });
    xhrNative.upload.dispatchEvent(fakeTrusted);
    activeCh.onmessage({ data: { type: 'P2P_UPLOAD_PROGRESS', id: idNative, phase: 'progress', loaded: 500, total: 1000 } });
    activeCh.onmessage({ data: { type: 'P2P_UPLOAD_PROGRESS', id: idNative, phase: 'end', loaded: 1000, total: 1000 } });
    assert.deepEqual(syntheticSeen, [], 'trusted native progress must suppress synthetic events');
    xhrNative.dispatchEvent(new Event('abort'));
    assert.equal(tracker.activeCount, 0);
    assert.equal(openChannels, 0);

    // Regression: when HTTP 200 HEADERS_RECEIVED overtakes SW BroadcastChannel `{ phase: 'end' }`,
    // finalize synchronously before `xhr.onload` and ignore the late BroadcastChannel end message.
    {
      const xhrFast = makeMockXhr();
      xhrFast.readyState = 1;
      xhrFast.status = 0;
      const fastEvents = [];
      xhrFast.upload.addEventListener('progress', (e) => fastEvents.push({ t: 'progress', l: e.loaded, tot: e.total }));
      xhrFast.upload.addEventListener('load', (e) => fastEvents.push({ t: 'load', l: e.loaded, tot: e.total }));
      xhrFast.upload.addEventListener('loadend', (e) => fastEvents.push({ t: 'loadend', l: e.loaded, tot: e.total }));
      const idFast = tracker.track(xhrFast, new Uint8Array(1024 * 1024));
      assert.ok(idFast);
      activeCh.onmessage({ data: { type: 'P2P_UPLOAD_PROGRESS', id: idFast, phase: 'progress', loaded: 262144, total: 1048576 } });
      xhrFast.readyState = 2;
      xhrFast.status = 200;
      const lateCh = activeCh;
      xhrFast.dispatchEvent(new Event('readystatechange'));
      assert.deepEqual(fastEvents, [
        { t: 'progress', l: 262144, tot: 1048576 },
        { t: 'progress', l: 1048576, tot: 1048576 },
        { t: 'load', l: 1048576, tot: 1048576 },
        { t: 'loadend', l: 1048576, tot: 1048576 },
      ]);
      assert.equal(tracker.activeCount, 0);
      assert.equal(openChannels, 0);
      // Late BroadcastChannel end arriving after response must not duplicate events.
      lateCh.onmessage?.({ data: { type: 'P2P_UPLOAD_PROGRESS', id: idFast, phase: 'end', loaded: 1048576, total: 1048576 } });
      assert.equal(fastEvents.length, 4);
    }

    // Negative: early 413/503 responses MUST NOT falsely synthesize 100% upload completion.
    {
      const xhrErr = makeMockXhr();
      xhrErr.readyState = 1;
      xhrErr.status = 0;
      const errEvents = [];
      xhrErr.upload.addEventListener('progress', (e) => errEvents.push({ t: 'progress', l: e.loaded }));
      xhrErr.upload.addEventListener('load', () => errEvents.push({ t: 'load' }));
      const idErr = tracker.track(xhrErr, new Uint8Array(1024 * 1024));
      activeCh.onmessage({ data: { type: 'P2P_UPLOAD_PROGRESS', id: idErr, phase: 'progress', loaded: 262144, total: 1048576 } });
      xhrErr.readyState = 2;
      xhrErr.status = 503;
      xhrErr.dispatchEvent(new Event('readystatechange'));
      assert.deepEqual(errEvents, [{ t: 'progress', l: 262144 }]);
      xhrErr.dispatchEvent(new Event('loadend'));
      assert.equal(tracker.activeCount, 0);
      assert.equal(openChannels, 0);
    }

    // Negative: native isTrusted upload.load suppresses readystatechange synthetic finalization.
    {
      const xhrNativeLoad = makeMockXhr();
      xhrNativeLoad.readyState = 1;
      xhrNativeLoad.status = 0;
      const synth = [];
      xhrNativeLoad.upload.addEventListener('progress', (e) => { if (!e.isTrusted) synth.push('progress'); });
      xhrNativeLoad.upload.addEventListener('load', (e) => { if (!e.isTrusted) synth.push('load'); });
      tracker.track(xhrNativeLoad, new Uint8Array(1024));
      const nativeLoadEv = new Event('load');
      Object.defineProperty(nativeLoadEv, 'isTrusted', { value: true });
      xhrNativeLoad.upload.dispatchEvent(nativeLoadEv);
      xhrNativeLoad.readyState = 2;
      xhrNativeLoad.status = 200;
      xhrNativeLoad.dispatchEvent(new Event('readystatechange'));
      assert.deepEqual(synth, []);
      xhrNativeLoad.dispatchEvent(new Event('loadend'));
      assert.equal(tracker.activeCount, 0);
      assert.equal(openChannels, 0);
    }
  }

  // 5. SmartPill geometry clamping, 4-quadrant drawer placement & new i18n keys.
  {
    const pillMod = await loadTsModule('web/src/portal/ui/smart_pill.ts');
    const vp = { width: 1280, height: 720 };
    assert.deepEqual(pillMod.clampHudCoords(-50, -20, 160, 32, vp, 8), { left: 8, top: 8 });
    assert.deepEqual(pillMod.clampHudCoords(2000, 1000, 160, 32, vp, 8), { left: 1112, top: 680 });
    assert.deepEqual(pillMod.computeDrawerPlacement({ left: 1100, top: 660, width: 160, height: 32 }, vp), {
      vertical: 'above',
      horizontal: 'right',
    });
    assert.deepEqual(pillMod.computeDrawerPlacement({ left: 20, top: 20, width: 160, height: 32 }, vp), {
      vertical: 'below',
      horizontal: 'left',
    });
    assert.deepEqual(pillMod.computeDrawerPlacement({ left: 1100, top: 20, width: 160, height: 32 }, vp), {
      vertical: 'below',
      horizontal: 'right',
    });
    assert.deepEqual(pillMod.computeDrawerPlacement({ left: 20, top: 660, width: 160, height: 32 }, vp), {
      vertical: 'above',
      horizontal: 'left',
    });

    const i18nMod = await loadTsModule('web/src/portal/i18n.ts');
    for (const lang of ['zh', 'en']) {
      i18nMod.setLang(lang);
      for (const k of ['banner.dismiss', 'pill.minimize', 'pill.restore', 'pill.hide', 'pill.hideTitle', 'pill.dragHint']) {
        assert.notEqual(i18nMod.t(k), k, `missing i18n key ${k} for ${lang}`);
      }
    }
  }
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
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(sess.wsByClient.size, 0, 'BRIDGE_WS_CLOSED must reclaim wsByClient entries and empty client sets');

    // Negative: pruning a closed client MUST NOT emit stale TUNNEL_WS_ABORT after clean closes.
    const aborts = [];
    ch.port2.onmessage = (ev) => {
      if (ev.data?.type === 'TUNNEL_WS_ABORT') aborts.push(ev.data.wsId);
    };
    await reg.pruneDeadClientWebSockets({ clients: { get: async () => undefined } });
    await new Promise((r) => setTimeout(r, 10));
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
    await new Promise((r) => setTimeout(r, 20));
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
    await new Promise((r) => setTimeout(r, 20));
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
    await new Promise((r) => setTimeout(r, 20));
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

test('Round 2 black-box regressions (Tickets 4, 5, 8a, 9, 10, 11 & 12-A): multi-value headers, statusText, tab cookie resume, WS subprotocol/1005, EventSource Last-Event-ID & external links', async () => {
  const openPorts = [];
  const makeCh = () => {
    const ch = new MessageChannel();
    openPorts.push(ch.port1, ch.port2);
    return ch;
  };

  try {
    // 1. Ticket 4 & Ticket 5: multi-value response headers combine via append(), singleton headers stay single, standard statusText populated.
    const { headers: multiHdrs } = fetchMod.buildSafeResponseHeaders(
      [
        { name: 'x-multi', value: 'alpha' },
        { name: 'x-multi', value: 'beta' },
        { name: 'x-multi', value: 'gamma' },
        { name: 'warning', value: '199 gw "w1"' },
        { name: 'warning', value: '299 gw "w2"' },
        { name: 'via', value: '1.1 alpha' },
        { name: 'via', value: '1.1 beta' },
        { name: 'content-language', value: 'en' },
        { name: 'content-language', value: 'de' },
        { name: 'x-custom', value: 'one' },
        { name: 'x-custom', value: 'two' },
        { name: 'location', value: '/first' },
        { name: 'location', value: '/second' },
        { name: 'content-location', value: '/v1' },
        { name: 'content-location', value: '/v2' },
        { name: 'content-type', value: 'text/plain' },
        { name: 'content-type', value: 'application/json' },
      ],
      { stripContentLength: false, stripEtag: false }
    );
    assert.equal(multiHdrs.get('x-multi'), 'alpha, beta, gamma');
    assert.equal(multiHdrs.get('warning'), '199 gw "w1", 299 gw "w2"');
    assert.equal(multiHdrs.get('via'), '1.1 alpha, 1.1 beta');
    assert.equal(multiHdrs.get('content-language'), 'en, de');
    assert.equal(multiHdrs.get('x-custom'), 'one, two');
    assert.equal(multiHdrs.get('location'), '/second', 'singleton Location must not comma-join');
    assert.equal(multiHdrs.get('content-location'), '/v2', 'P3-1: singleton Content-Location must not comma-join');
    assert.equal(multiHdrs.get('content-type'), 'application/json', 'singleton Content-Type must not comma-join');

    assert.equal(fetchMod.standardStatusText(200), 'OK');
    assert.equal(fetchMod.standardStatusText(404), 'Not Found');
    assert.equal(fetchMod.standardStatusText(418), "I'm a Teapot");
    assert.equal(fetchMod.standardStatusText(429), 'Too Many Requests');
    assert.equal(fetchMod.standardStatusText(500), 'Internal Server Error');
    assert.equal(fetchMod.standardStatusText(299), '', 'non-standard custom status code must return empty statusText');

    // 2. Ticket 9 & Ticket 10: TunnelBridge rejects missing/mismatched/unsolicited WS subprotocol and preserves 1005 close code.
    const runWsBridgeCase = async (offeredProtocols, respHeaders, peerCloseCode) => {
      let resetCalled = false;
      let closeCb = null;
      const fakeMux = {
        async openWSStream() {
          return {
            isClosed: false,
            async waitResponseHeaders() {
              return tlvMod.encodeResponseHeaders({
                status: 101,
                respFlags: 0,
                headers: respHeaders,
                cookieDeltas: [],
              });
            },
            onMessage() {},
            onClose(cb) {
              closeCb = cb;
              if (peerCloseCode !== null) {
                queueMicrotask(() => cb(peerCloseCode, ''));
              }
            },
            reset() {
              resetCalled = true;
            },
            close() {},
            async sendMessage() {},
          };
        },
      };
      const bridge = new portalBridgeMod.TunnelBridge({});
      bridge.setContext(
        fakeMux,
        'https://sbx-ws.sandbox.example',
        { nodeId: 'n1', backendOrigin: 'http://192.0.2.10:8080', sameSiteMode: false, initialCookies: [] },
        null
      );
      const wsCh = makeCh();
      const msgs = [];
      const done = new Promise((resolve) => {
        wsCh.port1.onmessage = (ev) => {
          msgs.push(ev.data);
          if (ev.data?.type === 'WS_ERROR' || ev.data?.type === 'WS_CLOSE') {
            resolve();
          }
        };
      });
      wsCh.port1.start?.();
      await bridge.handleWsOpen(
        {
          type: 'TUNNEL_WS_OPEN',
          target: '/ws',
          protocols: offeredProtocols,
          fetchCtx: tlvMod.FetchCtxFlag.SAME_ORIGIN_CLIENT,
          cookieMutations: [],
        },
        wsCh.port2
      );
      await done;
      bridge.destroy();
      return { msgs, resetCalled, hasCloseCb: Boolean(closeCb) };
    };

    const wsMissingSub = await runWsBridgeCase(['chat.v2', 'chat.v1'], [], null);
    assert.equal(wsMissingSub.msgs[0]?.type, 'WS_ERROR', '101 without requested subprotocol MUST fail');
    assert.equal(wsMissingSub.resetCalled, true);

    const wsWrongCase = await runWsBridgeCase(['chat.v2'], [{ name: 'sec-websocket-protocol', value: 'CHAT.V2' }], null);
    assert.equal(wsWrongCase.msgs[0]?.type, 'WS_ERROR', 'case-mismatched subprotocol MUST fail');

    const wsUnsolicited = await runWsBridgeCase([], [{ name: 'sec-websocket-protocol', value: 'chat.v2' }], null);
    assert.equal(wsUnsolicited.msgs[0]?.type, 'WS_ERROR', 'unsolicited subprotocol MUST fail');

    // P2-1 TS: duplicate Sec-WebSocket-Protocol response headers and invalid/duplicate offered protocols MUST fail.
    const wsDupResp = await runWsBridgeCase(
      ['chat.v2'],
      [
        { name: 'sec-websocket-protocol', value: 'chat.v2' },
        { name: 'sec-websocket-protocol', value: 'evil.v1' },
      ],
      null
    );
    assert.equal(wsDupResp.msgs[0]?.type, 'WS_ERROR', 'P2-1: duplicate Sec-WebSocket-Protocol response headers MUST fail');
    assert.equal(wsDupResp.resetCalled, true);

    const wsEmptyUnsol = await runWsBridgeCase([], [{ name: 'sec-websocket-protocol', value: '' }], null);
    assert.equal(wsEmptyUnsol.msgs[0]?.type, 'WS_ERROR', 'P2-1: even empty unsolicited Sec-WebSocket-Protocol MUST fail');

    const wsBadOffer = await runWsBridgeCase(['chat.v2, evil'], [], null);
    assert.equal(wsBadOffer.msgs[0]?.type, 'WS_ERROR', 'P2-1: invalid comma-containing offered subprotocol MUST fail');

    const wsEmptyClose = await runWsBridgeCase(['chat.v2'], [{ name: 'sec-websocket-protocol', value: 'chat.v2' }], 1005);
    assert.equal(wsEmptyClose.msgs[0]?.type, 'WS_OPEN');
    assert.equal(wsEmptyClose.msgs[0]?.protocol, 'chat.v2');
    assert.deepEqual(wsEmptyClose.msgs[1], { type: 'WS_CLOSE', code: 1005, reason: '', wasClean: true });

    // 3. Ticket 8a & P1-2: AuthClient persists opaque cookieResumeToken bound strictly to (nodeId, verifiedPkHash, role) — never capability, never cross-Agent!
    const origSessionStorage = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage');
    const storageMap = new Map();
    Object.defineProperty(globalThis, 'sessionStorage', {
      configurable: true,
      value: {
        get length() {
          return storageMap.size;
        },
        key: (i) => Array.from(storageMap.keys())[i] ?? null,
        getItem: (k) => (storageMap.has(k) ? storageMap.get(k) : null),
        setItem: (k, v) => storageMap.set(String(k), String(v)),
        removeItem: (k) => storageMap.delete(String(k)),
        clear: () => storageMap.clear(),
      },
    });
    const origIndexedDB = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
    identityMod.clearMemoryTofuStoreForTests();
    try {
      const makeAuthRun = async (nodeId, pkHash, capToken, authMethod, serverIssuedTok, portalOrigin = 'https://portal.example') => {
        const sentResponses = [];
        const ac = new authClientMod.AuthClient(
          nodeId,
          portalOrigin,
          false,
          '',
          capToken,
          {
            onStatus() {},
            onLog() {},
            onAuthRequired() {},
            onAuthFailed() {},
            onFatalSecurityError(r) {
              throw new Error(`unexpected fatal: ${r}`);
            },
            onAuthenticated() {},
          }
        );
        const mockMux = {
          sendControlFrame(type, payload) {
            if (type === frameMod.FrameType.AUTH_RESPONSE) {
              sentResponses.push(JSON.parse(new TextDecoder().decode(payload)));
            }
          },
          setMaxMessageSize() {},
        };
        const gen = ac.beginChannel({
          mux: mockMux,
          offerDesc: { fp: 'aa:bb' },
          answerDesc: { fp: 'cc:dd' },
          visitorNonce: 'vn1',
          agentPkB64: `pk-${pkHash}`,
          verifiedPkHash: pkHash,
          verifiedKeyStatus: 'tofu_matched',
        });
        await ac.handleControlFrame(gen, {
          streamId: 0,
          type: frameMod.FrameType.AUTH_CHALLENGE,
          flags: 0,
          payload: new TextEncoder().encode(JSON.stringify({ agent_nonce: 'an1', auth_methods: [authMethod] })),
        });
        await ac.handleControlFrame(gen, {
          streamId: 0,
          type: frameMod.FrameType.AUTH_RESULT,
          flags: 0,
          payload: new TextEncoder().encode(
            JSON.stringify({
              ok: true,
              role: authMethod === 'cap' ? 'capability' : 'public',
              cookie_resume_token: serverIssuedTok,
              meta: { nodeId, backendOrigin: 'http://192.0.2.10:8080', initialCookies: [] },
            })
          ),
        });
        return { ac, sentResponses };
      };

      const run1 = await makeAuthRun('nodeA', 'pkHashA', '', 'public', 'resume-tok-A1');
      assert.equal(run1.sentResponses[0]?.cookie_resume_token, undefined, 'initial connect has no stored token');
      run1.ac.destroy();

      const run2 = await makeAuthRun('nodeA', 'pkHashA', '', 'public', 'resume-tok-A1');
      assert.equal(
        run2.sentResponses[0]?.cookie_resume_token,
        'resume-tok-A1',
        'reloaded tab MUST send sessionStorage cookie_resume_token for exact (nodeId, verifiedPkHash, role)'
      );

      // P1-2 Negative: DIFFERENT Agent public key on same nodeId MUST NEVER receive Agent A's public cookie_resume_token!
      const runEvilB = await makeAuthRun('nodeA', 'pkHashEvilB', '', 'public', 'resume-tok-EvilB', 'https://portal-reset.example');
      assert.equal(
        runEvilB.sentResponses[0]?.cookie_resume_token,
        undefined,
        'P1-2: cross-Agent public cookie_resume_token MUST NOT leak across different verifiedPkHash'
      );

      const runNodeB = await makeAuthRun('nodeB', 'pkHashNodeB', '', 'public', 'resume-tok-B1');
      assert.equal(runNodeB.sentResponses[0]?.cookie_resume_token, undefined);

      const runCap = await makeAuthRun('nodeA', 'pkHashA', 'cap-token-xyz', 'cap', 'cap-resume-ignored');
      assert.equal(runCap.sentResponses[0]?.cookie_resume_token, undefined);
      assert.equal(
        Array.from(storageMap.values()).includes('cap-resume-ignored'),
        false,
        'capability cookie_resume_token must never persist in sessionStorage'
      );

      // P1-2: Reset Sandbox must wipe ALL pkHash entries for nodeA, leaving nodeB intact.
      run2.ac.clearCookieResumeToken();
      const run3 = await makeAuthRun('nodeA', 'pkHashA', '', 'public', 'resume-tok-A2');
      assert.equal(
        run3.sentResponses[0]?.cookie_resume_token,
        undefined,
        'Reset Sandbox must clear sessionStorage cookie_resume_token'
      );
      const run3Evil = await makeAuthRun('nodeA', 'pkHashEvilB', '', 'public', '', 'https://portal-reset.example');
      assert.equal(
        run3Evil.sentResponses[0]?.cookie_resume_token,
        undefined,
        'Reset Sandbox must clear all pkHash keys under nodeA'
      );
      const runNodeBReload = await makeAuthRun('nodeB', 'pkHashNodeB', '', 'public', 'resume-tok-B1');
      assert.equal(
        runNodeBReload.sentResponses[0]?.cookie_resume_token,
        'resume-tok-B1',
        'Reset Sandbox on nodeA must NOT wipe nodeB resume token'
      );
      // Empty cookie_resume_token in AUTH_RESULT must purge stale stored entry.
      const runEmpty = await makeAuthRun('nodeA', 'pkHashA', '', 'public', '');
      assert.equal(runEmpty.sentResponses[0]?.cookie_resume_token, 'resume-tok-A2');
      const runAfterEmpty = await makeAuthRun('nodeA', 'pkHashA', '', 'public', 'resume-tok-A3');
      assert.equal(runAfterEmpty.sentResponses[0]?.cookie_resume_token, undefined, 'empty AUTH_RESULT token must purge stale entry');
    } finally {
      identityMod.clearMemoryTofuStoreForTests();
      if (origSessionStorage) Object.defineProperty(globalThis, 'sessionStorage', origSessionStorage);
      else delete globalThis.sessionStorage;
      if (origIndexedDB) Object.defineProperty(globalThis, 'indexedDB', origIndexedDB);
    }

    // 4. Ticket 11: VirtualEventSource preserves Last-Event-ID across auto-reconnects, handles BOM/CRLF/UTF-8/null-id/204/evicted/cross-origin.
    const sseCfg = {
      nodeId: 'sseNode',
      portalOrigin: 'https://portal.example',
      backendOrigin: 'http://192.0.2.20:8080',
      initCookies: [],
    };
    const sseRequests = [];
    let sseAttempt = 0;
    let swEvictedNotified = 0;
    const enc = new TextEncoder();
    const makeChunkedStream = (parts) =>
      new ReadableStream({
        start(controller) {
          for (const p of parts) {
            controller.enqueue(typeof p === 'string' ? enc.encode(p) : p);
          }
          controller.close();
        },
      });

    const mockFetch = async (url, init) => {
      const hdrs = new Headers(init?.headers);
      sseRequests.push({
        url: String(url),
        accept: hdrs.get('accept'),
        lastEventId: hdrs.get('last-event-id'),
        credentials: init?.credentials,
      });
      sseAttempt++;
      if (sseAttempt === 1) {
        return new Response(
          makeChunkedStream([
            new Uint8Array([0xef, 0xbb, 0xbf]),
            'retry: 15\r',
            '\n: comment\nid: 1\ndata: alpha\n\n',
            'id: 事件2\r\ndata: line1\rdata: line2\r\n\r\n',
            'id: bad\0null\ndata: keep-id\n\n',
            'data: unterminated-tail',
          ]),
          { status: 200, headers: { 'content-type': 'text/event-stream; charset=utf-8' } }
        );
      }
      if (sseAttempt === 2) {
        return new Response('evicted', { status: 503, headers: { 'x-p2p-sw-evicted': '1' } });
      }
      if (sseAttempt === 3) {
        return new Response(
          makeChunkedStream(['event: tick\ndata: resumed\n\n', 'id:\n\n']),
          { status: 200, headers: { 'content-type': 'text/event-stream' } }
        );
      }
      return new Response(null, { status: 204 });
    };

    const nativeCalls = [];
    class FakeNativeES extends EventTarget {
      constructor(u, init) {
        super();
        nativeCalls.push({ url: String(u), init });
      }
    }

    const VirtualES = patchMod.createVirtualEventSourceClass(sseCfg, {
      fetchImpl: mockFetch,
      NativeEventSource: FakeNativeES,
      currentOrigin: 'https://sbx-sse.sandbox.example',
      baseHref: 'https://sbx-sse.sandbox.example/app/',
      notifyPortalSwEvicted: () => {
        swEvictedNotified++;
      },
      registerUnloadCleanup() {},
    });

    const extEs = new VirtualES('https://other.example/stream', { withCredentials: true });
    assert.ok(extEs instanceof FakeNativeES);
    assert.ok(extEs instanceof VirtualES, 'Symbol.hasInstance must match native passthrough too');
    assert.equal(nativeCalls.length, 1);
    assert.equal(nativeCalls[0].url, 'https://other.example/stream');

    assert.throws(() => new VirtualES('http://[::1'), { name: 'SyntaxError' });

    const received = [];
    let openCount = 0;
    let errCount = 0;
    const esDone = new Promise((resolve) => {
      const es = new VirtualES('http://192.0.2.20:8080/sse');
      assert.equal(es.url, 'https://sbx-sse.sandbox.example/sse');
      es.onopen = () => {
        openCount++;
      };
      es.onmessage = (e) => {
        received.push({ type: e.type, data: e.data, id: e.lastEventId, origin: e.origin });
      };
      es.addEventListener('tick', (e) => {
        received.push({ type: e.type, data: e.data, id: e.lastEventId, origin: e.origin });
      });
      es.onerror = () => {
        errCount++;
        if (es.readyState === VirtualES.CLOSED) {
          resolve(es.readyState);
        }
      };
    });
    const finalState = await esDone;
    assert.equal(finalState, VirtualES.CLOSED);
    assert.equal(openCount, 2);
    assert.ok(errCount >= 3);
    assert.equal(swEvictedNotified, 1);
    assert.equal(sseRequests.length, 4);
    assert.equal(sseRequests[0].lastEventId, null);
    assert.equal(sseRequests[0].accept, 'text/event-stream');
    const decodeLatin1ToUtf8 = (s) => {
      const bytes = new Uint8Array(s.length);
      for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
      return new TextDecoder().decode(bytes);
    };
    assert.equal(decodeLatin1ToUtf8(sseRequests[1].lastEventId), '事件2');
    assert.equal(decodeLatin1ToUtf8(sseRequests[2].lastEventId), '事件2');
    assert.equal(sseRequests[3].lastEventId, null, 'empty id: line must reset Last-Event-ID to empty (omitted)');
    assert.deepEqual(received, [
      { type: 'message', data: 'alpha', id: '1', origin: 'https://sbx-sse.sandbox.example' },
      { type: 'message', data: 'line1\nline2', id: '事件2', origin: 'https://sbx-sse.sandbox.example' },
      { type: 'message', data: 'keep-id', id: '事件2', origin: 'https://sbx-sse.sandbox.example' },
      { type: 'tick', data: 'resumed', id: '事件2', origin: 'https://sbx-sse.sandbox.example' },
    ]);

    let badCtAttempts = 0;
    const VirtualESBadCt = patchMod.createVirtualEventSourceClass(sseCfg, {
      fetchImpl: async () => {
        badCtAttempts++;
        return new Response('plain', { status: 200, headers: { 'content-type': 'text/plain' } });
      },
      currentOrigin: 'https://sbx-sse.sandbox.example',
      baseHref: 'https://sbx-sse.sandbox.example/',
      registerUnloadCleanup() {},
    });
    await new Promise((resolve) => {
      const es = new VirtualESBadCt('/bad-ct');
      es.onerror = () => {
        assert.equal(es.readyState, VirtualESBadCt.CLOSED);
        resolve();
      };
    });
    assert.equal(badCtAttempts, 1, 'non-text/event-stream response must NOT reconnect');

    // P3-3: WebIDL prototype constants
    assert.equal(VirtualES.prototype.CONNECTING, 0);
    assert.equal(VirtualES.prototype.OPEN, 1);
    assert.equal(VirtualES.prototype.CLOSED, 2);

    // P1-3: Non-ASCII Last-Event-ID ByteString -> collectRequestHeaders -> TLV roundtrip MUST NOT double-UTF-8-encode!
    {
      const utf8Bytes = new TextEncoder().encode('事件-café-42');
      let byteStr = '';
      for (const b of utf8Bytes) byteStr += String.fromCharCode(b);
      const sseReq = new Request('https://sbx-sse.sandbox.example/sse', {
        headers: { 'Last-Event-ID': byteStr },
      });
      const collected = fetchMod.collectRequestHeaders(sseReq, 'https://sbx-sse.sandbox.example', [], true);
      const tlvBytes = tlvMod.encodeRequestHeaders({
        kind: tlvMod.StreamKind.HTTP,
        fetchCtx: tlvMod.FetchCtxFlag.SAME_ORIGIN_CLIENT,
        method: 'GET',
        target: '/sse',
        headers: collected.headers,
        cookieMutations: [],
      });
      const decoded = tlvMod.decodeRequestHeaders(tlvBytes);
      const leiHdr = decoded.headers.find((h) => h.name === 'last-event-id');
      assert.equal(leiHdr?.value, '事件-café-42', 'P1-3: non-ASCII Last-Event-ID must survive SW + TLV without mojibake');
    }

    // P1-4a: Cross-origin redirect MUST reflect final resp.url origin in MessageEvent.origin (never spoof sandboxOrigin)!
    {
      const VirtualESRedir = patchMod.createVirtualEventSourceClass(sseCfg, {
        fetchImpl: async () => {
          const resp = new Response(makeChunkedStream(['data: from-external\n\n']), {
            status: 200,
            headers: { 'content-type': 'text/event-stream' },
          });
          Object.defineProperty(resp, 'url', { value: 'https://external.example/sse' });
          return resp;
        },
        currentOrigin: 'https://sbx-sse.sandbox.example',
        baseHref: 'https://sbx-sse.sandbox.example/',
        registerUnloadCleanup() {},
      });
      const redirOrigin = await new Promise((resolve) => {
        const es = new VirtualESRedir('/redir-sse');
        es.onmessage = (e) => {
          es.close();
          resolve(e.origin);
        };
      });
      assert.equal(redirOrigin, 'https://external.example', 'P1-4: MessageEvent.origin must use final redirected resp.url origin');
    }

    // P1-4b: >16 MiB SSE event MUST Fail-Closed (CLOSED) with ZERO reconnect loop even after retry: 0!
    {
      let bigAttempts = 0;
      const chunk2MiB = `data: ${'a'.repeat(2 * 1024 * 1024)}\n`;
      const VirtualESBig = patchMod.createVirtualEventSourceClass(sseCfg, {
        fetchImpl: async () => {
          bigAttempts++;
          return new Response(
            makeChunkedStream(['retry: 0\n', chunk2MiB, chunk2MiB, chunk2MiB, chunk2MiB, chunk2MiB, chunk2MiB, chunk2MiB, chunk2MiB, chunk2MiB]),
            { status: 200, headers: { 'content-type': 'text/event-stream' } }
          );
        },
        currentOrigin: 'https://sbx-sse.sandbox.example',
        baseHref: 'https://sbx-sse.sandbox.example/',
        registerUnloadCleanup() {},
      });
      await new Promise((resolve) => {
        const es = new VirtualESBig('/huge-event');
        es.onerror = () => {
          assert.equal(es.readyState, VirtualESBig.CLOSED, 'P1-4: oversized SSE event must Fail-Closed to CLOSED');
          resolve();
        };
      });
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(bigAttempts, 1, 'P1-4: oversized SSE event must NOT trigger infinite reconnect storm');
    }

    // P1-4c: retry: 0 + 503 x-p2p-sw-evicted: 1 MUST enforce >=250ms reconnect floor (no tight storm)!
    {
      const timestamps = [];
      let evictCalls = 0;
      const VirtualESEvict = patchMod.createVirtualEventSourceClass(sseCfg, {
        fetchImpl: async () => {
          timestamps.push(Date.now());
          evictCalls++;
          if (evictCalls === 1) {
            return new Response(makeChunkedStream(['retry: 0\n']), {
              status: 200,
              headers: { 'content-type': 'text/event-stream' },
            });
          }
          if (evictCalls === 2) {
            return new Response('evicted', { status: 503, headers: { 'x-p2p-sw-evicted': '1' } });
          }
          return new Response(null, { status: 204 });
        },
        currentOrigin: 'https://sbx-sse.sandbox.example',
        baseHref: 'https://sbx-sse.sandbox.example/',
        registerUnloadCleanup() {},
      });
      await new Promise((resolve) => {
        const es = new VirtualESEvict('/evict-floor');
        es.onerror = () => {
          if (es.readyState === VirtualESEvict.CLOSED) resolve();
        };
      });
      assert.equal(timestamps.length, 3);
      assert.ok(
        timestamps[2] - timestamps[1] >= 220,
        `P1-4: 503 x-p2p-sw-evicted must clamp reconnect floor >=250ms, got ${timestamps[2] - timestamps[1]}ms`
      );
    }

    // P1-4d: Credentialed same-origin URL without NativeES fails cleanly instead of spinning in a retry loop.
    {
      let credFetches = 0;
      const VirtualESCred = patchMod.createVirtualEventSourceClass(sseCfg, {
        fetchImpl: async () => {
          credFetches++;
          return new Response(null, { status: 204 });
        },
        NativeEventSource: undefined,
        currentOrigin: 'https://sbx-sse.sandbox.example',
        baseHref: 'https://sbx-sse.sandbox.example/',
        registerUnloadCleanup() {},
      });
      await new Promise((resolve) => {
        const es = new VirtualESCred('https://user:pass@sbx-sse.sandbox.example/sse');
        es.onerror = () => {
          assert.equal(es.readyState, VirtualESCred.CLOSED);
          resolve();
        };
      });
      assert.equal(credFetches, 0);
    }

    // 5. Ticket 12-A + P2-2 + P3-2: installNavigationPatch redirects same-frame external HTTP(S) <a href> in direct appFrame to _blank noopener,noreferrer.
    const savedGlobals = {
      window: Object.getOwnPropertyDescriptor(globalThis, 'window'),
      document: Object.getOwnPropertyDescriptor(globalThis, 'document'),
      location: Object.getOwnPropertyDescriptor(globalThis, 'location'),
      history: Object.getOwnPropertyDescriptor(globalThis, 'history'),
    };
    try {
      const runNavClickCase = (isDirectFrame, opts = {}) => {
        const openedPopups = [];
        const docListeners = new Map();
        const topObj = { postMessage() {} };
        const fakeWin = {
          top: topObj,
          parent: isDirectFrame ? topObj : { postMessage() {} },
          open: (...args) => {
            openedPopups.push(args);
            return null;
          },
          addEventListener() {},
        };
        const fakeDoc = {
          baseURI: opts.baseURI || 'https://sbx-nav.sandbox.example/app/',
          title: 'App',
          querySelector: (sel) => {
            if (sel === 'base[target]' && opts.baseTarget) {
              return { getAttribute: (k) => (k === 'target' ? opts.baseTarget : null) };
            }
            return null;
          },
          addEventListener(type, fn) {
            docListeners.set(type, fn);
          },
        };
        Object.defineProperty(globalThis, 'window', { configurable: true, value: fakeWin });
        Object.defineProperty(globalThis, 'document', { configurable: true, value: fakeDoc });
        Object.defineProperty(globalThis, 'location', {
          configurable: true,
          value: {
            origin: opts.origin ?? 'https://sbx-nav.sandbox.example',
            href: 'https://sbx-nav.sandbox.example/app/',
            pathname: '/app/',
            search: '',
            hash: '',
          },
        });
        Object.defineProperty(globalThis, 'history', {
          configurable: true,
          value: { pushState() {}, replaceState() {} },
        });
        patchMod.installNavigationPatch(
          {
            nodeId: 'navNode',
            portalOrigin: 'https://portal.example',
            backendOrigin: 'http://192.0.2.30:8080',
            initCookies: [],
          },
          null
        );
        const clickHandler = docListeners.get('click');
        const fireClick = (attrs, alreadyPrevented = false, evMods = {}) => {
          const map = new Map(Object.entries(attrs));
          const anchor = {
            tagName: evMods.tagName || 'A',
            getAttribute: (k) => (map.has(k) ? map.get(k) : null),
            getAttributeNS: (_ns, k) => (k === 'href' && map.has('xlink:href') ? map.get('xlink:href') : null),
            setAttribute: (k, v) => map.set(k, v),
            hasAttribute: (k) => map.has(k),
          };
          let prevented = alreadyPrevented;
          const evObj = {
            defaultPrevented: prevented,
            button: 0,
            ctrlKey: false,
            metaKey: false,
            shiftKey: Boolean(evMods.shiftKey),
            altKey: Boolean(evMods.altKey),
            target: { closest: () => anchor },
            preventDefault: () => {
              prevented = true;
            },
          };
          if (evMods.useComposedPath) {
            evObj.target = { closest: () => null };
            evObj.composedPath = () => [anchor, fakeDoc];
          }
          clickHandler(evObj);
          return { prevented, attrs: Object.fromEntries(map) };
        };
        return { fireClick, openedPopups };
      };

      const directNav = runNavClickCase(true);
      const extRes = directNav.fireClick({ href: 'https://docs.example.org/guide', rel: 'noreferrer' });
      assert.equal(extRes.prevented, true, 'direct appFrame same-frame external link MUST preventDefault');
      assert.deepEqual(directNav.openedPopups[0], ['https://docs.example.org/guide', '_blank', 'noopener,noreferrer']);

      assert.equal(directNav.fireClick({ href: '/local/page' }).prevented, false);
      const backendClick = directNav.fireClick({ href: 'http://192.0.2.30:8080/internal' });
      assert.equal(backendClick.prevented, false);
      assert.equal(backendClick.attrs.href, '/internal');
      assert.equal(directNav.fireClick({ href: 'https://docs.example.org/embed', target: 'childFrame' }).prevented, false);
      assert.equal(directNav.fireClick({ href: 'mailto:hello@example.com' }).prevented, false);
      assert.equal(directNav.fireClick({ href: 'https://docs.example.org/spa' }, true).prevented, true);
      // P2-2: Shift+Click and Alt+Click must NOT be hijacked.
      assert.equal(directNav.fireClick({ href: 'https://docs.example.org/shift' }, false, { shiftKey: true }).prevented, false);
      assert.equal(directNav.fireClick({ href: 'https://docs.example.org/alt' }, false, { altKey: true }).prevented, false);
      assert.equal(directNav.openedPopups.length, 1, 'only the uncancelled same-frame external link should open _blank');

      // P3-2: SVG <a xlink:href> and Shadow DOM composedPath() links are handled cleanly.
      const svgRes = directNav.fireClick({ 'xlink:href': 'https://svg.example.org/doc' }, false, { useComposedPath: true });
      assert.equal(svgRes.prevented, true, 'P3-2: SVG/ShadowDOM external link must preventDefault');
      assert.deepEqual(directNav.openedPopups[1], ['https://svg.example.org/doc', '_blank', 'noopener,noreferrer']);

      // P2-2: <base target="childFrame"> must NOT be hijacked into _blank.
      const baseTargetNav = runNavClickCase(true, { baseTarget: 'childFrame' });
      assert.equal(baseTargetNav.fireClick({ href: 'https://docs.example.org/in-child' }).prevented, false);
      assert.equal(baseTargetNav.openedPopups.length, 0);

      // P2-2: opaque location.origin === 'null' must NOT misclassify relative links as external.
      const opaqueNav = runNavClickCase(true, { origin: 'null', baseURI: 'https://sbx-nav.sandbox.example/app/' });
      assert.equal(opaqueNav.fireClick({ href: '/local/page' }).prevented, false);
      assert.equal(opaqueNav.openedPopups.length, 0);

      const nestedNav = runNavClickCase(false);
      assert.equal(nestedNav.fireClick({ href: 'https://docs.example.org/nested' }).prevented, false);
      assert.equal(nestedNav.openedPopups.length, 0);
    } finally {
      for (const [k, desc] of Object.entries(savedGlobals)) {
        if (desc) Object.defineProperty(globalThis, k, desc);
        else delete globalThis[k];
      }
    }

    // 6. Ticket 3 (SW / URL layer): extractRawSearch preserves lone trailing `?` even with userinfo or fragment.
    assert.equal(urlMod.extractRawSearch(new URL('https://sbx.example/echo?')), '?');
    assert.equal(urlMod.extractRawSearch(new URL('https://sbx.example/echo?#frag')), '?');
    assert.equal(urlMod.extractRawSearch(new URL('https://user:pass@sbx.example/echo?')), '?');
    assert.equal(urlMod.extractRawSearch(new URL('https://sbx.example/echo?a=1#?')), '?a=1');
    assert.equal(urlMod.extractRawSearch(new URL('https://sbx.example/echo#?')), '');
    assert.equal(urlMod.extractRawSearch(new URL('https://sbx.example/echo%3F')), '');
    assert.equal(
      urlMod.rewriteBackendUrl('http://192.0.2.30:8080/echo?#h', {
        currentOrigin: 'https://sbx.example',
        portalOrigin: 'https://portal.example',
        nodeId: 'n1',
        targetOrigin: 'http://192.0.2.30:8080',
        baseHref: 'https://sbx.example/',
      }),
      '/echo?#h'
    );
    assert.equal(
      urlMod.rewriteWebSocketTarget('ws://192.0.2.30:8080/ws?', {
        currentOrigin: 'https://sbx.example',
        portalOrigin: 'https://portal.example',
        nodeId: 'n1',
        targetOrigin: 'http://192.0.2.30:8080',
        baseHref: 'https://sbx.example/',
      }),
      '/ws?'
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

test('Round 3 black-box regressions (Bugs #1, #6, #7): Fail-Closed TURN creds, relay timeout diagnostics & child iframe realm bridge', async () => {
  const peerSessionMod = await loadTsModule('web/src/portal/core/peer_session.ts');

  // 1. Bug #6: validateIcePreferences strictly rejects incomplete TURN credentials (Fail-Closed).
  const basePrefs = { customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false };
  assert.equal(configMod.validateIcePreferences(basePrefs).ok, true);
  assert.equal(
    configMod.validateIcePreferences({ ...basePrefs, customStun: 'stun:stun.example.com:3478' }).ok,
    true
  );
  assert.equal(
    configMod.validateIcePreferences({
      ...basePrefs,
      turnUrl: 'turn:192.0.2.1:3478?transport=udp',
      turnUser: 'u1',
      turnPass: 'p1',
    }).ok,
    true
  );
  assert.equal(
    configMod.validateIcePreferences({
      ...basePrefs,
      turnUrl: 'turn:192.0.2.1:3478?transport=udp',
      turnUser: 'u1',
      turnPass: 'p1',
      relayOnly: true,
    }).ok,
    true
  );

  // All incomplete credential variants MUST fail closed with settings.turnIncompleteCreds.
  for (const incomplete of [
    { ...basePrefs, turnUrl: 'turn:192.0.2.1:3478', turnUser: '', turnPass: '' },
    { ...basePrefs, turnUrl: 'turn:192.0.2.1:3478', turnUser: 'user1', turnPass: '' },
    { ...basePrefs, turnUrl: 'turn:192.0.2.1:3478', turnUser: 'user1', turnPass: '   ' },
    { ...basePrefs, turnUrl: 'turn:192.0.2.1:3478', turnUser: '', turnPass: 'pass1' },
  ]) {
    const res = configMod.validateIcePreferences(incomplete);
    assert.equal(res.ok, false, `incomplete TURN prefs must fail closed: ${JSON.stringify(incomplete)}`);
    assert.equal(res.errorKey, 'settings.turnIncompleteCreds');
  }

  // Orphan credentials without TURN URI MUST fail closed.
  for (const orphan of [
    { ...basePrefs, turnUser: 'user1' },
    { ...basePrefs, turnPass: 'pass1' },
    { ...basePrefs, turnUser: 'user1', turnPass: 'pass1' },
  ]) {
    const res = configMod.validateIcePreferences(orphan);
    assert.equal(res.ok, false, `orphan TURN creds must fail closed: ${JSON.stringify(orphan)}`);
    assert.equal(res.errorKey, 'settings.turnCredsNeedUrl');
  }

  // relayOnly without TURN URI MUST fail closed.
  const relayNoTurn = configMod.validateIcePreferences({ ...basePrefs, relayOnly: true });
  assert.equal(relayNoTurn.ok, false);
  assert.equal(relayNoTurn.errorKey, 'settings.relayNeedsTurn');

  // RFC 7065 `://` syntax and trailing-comma empty STUN items MUST fail closed.
  const badTurnProto = configMod.validateIcePreferences({
    ...basePrefs,
    turnUrl: 'turn://192.0.2.1:3478',
    turnUser: 'u',
    turnPass: 'p',
  });
  assert.equal(badTurnProto.ok, false);
  assert.match(badTurnProto.error || '', /RFC 7065/);
  assert.equal(
    configMod.validateIcePreferences({ ...basePrefs, customStun: 'stun:stun.example.com:3478,' }).ok,
    false,
    'trailing comma empty STUN item must fail closed'
  );

  // buildIceServers still safely skips whitespace-only turnPass after reload.
  assert.deepEqual(
    configMod.buildIceServers({
      ...basePrefs,
      turnUrl: 'turn:192.0.2.1:3478',
      turnUser: 'u1',
      turnPass: '   ',
      relayOnly: true,
    }),
    []
  );

  // 2. Bug #7: formatHandshakeTimeoutReason distinguishes relayOnly / 0-remote-candidate scenarios
  //    while preserving the `WebRTC handshake timed out` prefix.
  const rRelayNoRemote = peerSessionMod.formatHandshakeTimeoutReason({
    relayOnly: true,
    localRelayCandidateGathered: true,
    remoteCandidatesReceived: 0,
    remoteDescApplied: true,
  });
  assert.ok(rRelayNoRemote.startsWith('WebRTC handshake timed out'));
  assert.match(rRelayNoRemote, /0 ICE candidates from Agent.*-turn-url.*-ice-mdns=false/);

  const rRelayNoLocal = peerSessionMod.formatHandshakeTimeoutReason({
    relayOnly: true,
    localRelayCandidateGathered: false,
    remoteCandidatesReceived: 1,
    remoteDescApplied: true,
  });
  assert.ok(rRelayNoLocal.startsWith('WebRTC handshake timed out'));
  assert.match(rRelayNoLocal, /failed to gather local TURN relay candidate/);

  const rRelayOther = peerSessionMod.formatHandshakeTimeoutReason({
    relayOnly: true,
    localRelayCandidateGathered: true,
    remoteCandidatesReceived: 2,
    remoteDescApplied: true,
  });
  assert.ok(rRelayOther.startsWith('WebRTC handshake timed out'));
  assert.match(rRelayOther, /TURN Relay Only/);

  const rAllNoRemote = peerSessionMod.formatHandshakeTimeoutReason({
    relayOnly: false,
    localRelayCandidateGathered: false,
    remoteCandidatesReceived: 0,
    remoteDescApplied: true,
  });
  assert.ok(rAllNoRemote.startsWith('WebRTC handshake timed out'));
  assert.match(rAllNoRemote, /0 ICE candidates from Agent/);

  assert.equal(
    peerSessionMod.formatHandshakeTimeoutReason({
      relayOnly: false,
      localRelayCandidateGathered: false,
      remoteCandidatesReceived: 3,
      remoteDescApplied: true,
    }),
    'WebRTC handshake timed out'
  );

  // Bug #6/#7 + P1-5: PeerSession in relayOnly mode with cleared post-reload turnPass fails fast at
  // `connect()` entry BEFORE opening signaling WS, prompting the non-dismissible auth modal, or creating a PC!
  {
    const statuses = [];
    const logs = [];
    let pcConstructed = 0;
    let wsConstructed = 0;
    let authModalRequested = 0;
    const origRTC = globalThis.RTCPeerConnection;
    const origWS = globalThis.WebSocket;
    globalThis.RTCPeerConnection = class {
      constructor() {
        pcConstructed++;
      }
    };
    globalThis.WebSocket = class {
      constructor() {
        wsConstructed++;
        throw new Error('signaling WS must NOT open when relayOnly lacks TURN creds');
      }
    };
    try {
      const ps = new peerSessionMod.PeerSession(
        'r3node',
        'https://portal.example',
        false,
        '',
        '',
        {
          customStun: '',
          turnUrl: 'turn:192.0.2.1:3478?transport=udp',
          turnUser: 'u1',
          turnPass: '',
          relayOnly: true,
        },
        {
          onStatus: (st, detail) => statuses.push({ st, detail }),
          onLog: (line) => logs.push(line),
          onAuthRequired: () => {
            authModalRequested++;
          },
          onAuthFailed: () => {},
          onKeyMismatch: () => {},
          onAuthenticated: () => {},
          onDisconnected: () => {},
        }
      );
      await ps.connect();
      assert.equal(wsConstructed, 0, 'relayOnly without TURN creds must fail fast before opening signaling WS');
      assert.equal(authModalRequested, 0, 'relayOnly without TURN creds must NOT open non-dismissible auth modal');
      assert.equal(pcConstructed, 0, 'relayOnly without active TURN credentials must fail fast without creating RTCPeerConnection');
      assert.equal(statuses.at(-1)?.st, 'error');
      assert.match(statuses.at(-1)?.detail || '', /re-entering the TURN password/i);
      ps.destroy();
    } finally {
      if (origRTC !== undefined) globalThis.RTCPeerConnection = origRTC;
      else delete globalThis.RTCPeerConnection;
      if (origWS !== undefined) globalThis.WebSocket = origWS;
      else delete globalThis.WebSocket;
    }
  }

  // 3. Bug #1: child_iframe_patch same-origin guards, effective cookie pathname & realm delegation.
  const fakeParent = {
    origin: 'https://sbx-r3.sandbox.example',
    location: { origin: 'https://sbx-r3.sandbox.example', href: 'https://sbx-r3.sandbox.example/app/page', pathname: '/app/page' },
    document: { baseURI: 'https://sbx-r3.sandbox.example/app/page' },
  };
  assert.equal(
    patchMod.isPatchableSameOriginChildWindow(
      {
        origin: 'https://sbx-r3.sandbox.example',
        location: { origin: 'null', href: 'about:blank' },
        document: { baseURI: 'https://sbx-r3.sandbox.example/app/page' },
        closed: false,
      },
      fakeParent
    ),
    true,
    'unpatched same-origin about:blank child (with location.origin==="null" but window.origin===parent) MUST be patchable'
  );
  assert.equal(
    patchMod.isPatchableSameOriginChildWindow(
      {
        origin: 'https://evil.example',
        location: { origin: 'https://evil.example', href: 'https://evil.example/' },
        document: {},
        closed: false,
      },
      fakeParent
    ),
    false,
    'cross-origin child window must NOT be patched'
  );
  assert.equal(
    patchMod.isPatchableSameOriginChildWindow(
      {
        origin: 'null',
        location: { origin: 'null', href: 'about:srcdoc' },
        document: {},
        closed: false,
      },
      fakeParent
    ),
    false,
    'opaque sandboxed child (origin==="null") must NOT be patched'
  );
  assert.equal(
    patchMod.isPatchableSameOriginChildWindow(
      {
        origin: 'https://sbx-r3.sandbox.example',
        location: { origin: 'https://sbx-r3.sandbox.example', href: 'https://sbx-r3.sandbox.example/realchild' },
        document: {},
        closed: false,
      },
      fakeParent
    ),
    false,
    'unpatched real same-origin HTTP child iframe must NOT be hijacked before its own patch.js runs (P1-2)'
  );
  assert.equal(
    patchMod.isPatchableSameOriginChildWindow(
      {
        origin: 'https://sbx-r3.sandbox.example',
        location: { origin: 'https://sbx-r3.sandbox.example', href: 'https://sbx-r3.sandbox.example/realchild' },
        document: {},
        closed: false,
        __P2P_GW_PATCH_INSTALLED__: true,
      },
      fakeParent
    ),
    false,
    'already-patched navigated same-origin child iframe must NOT be double-patched'
  );
  assert.equal(
    patchMod.isPatchableSameOriginChildWindow(
      {
        origin: 'https://sbx-r3.sandbox.example',
        get document() {
          throw new Error('SecurityError');
        },
        closed: false,
      },
      fakeParent
    ),
    false,
    'window throwing SecurityError on document access must NOT be patched'
  );

  // Effective cookie pathname for about:blank / about:srcdoc never returns literal "blank" or "srcdoc",
  // and cross-origin `<base href>` MUST NOT pollute cookie pathname (P2-3).
  assert.equal(
    patchMod.resolveEffectiveCookiePathname(
      { location: { href: 'about:blank', pathname: 'blank' }, document: { baseURI: 'https://sbx-r3.sandbox.example/sub/page' } },
      '/',
      'https://sbx-r3.sandbox.example'
    ),
    '/sub/page'
  );
  assert.equal(
    patchMod.resolveEffectiveCookiePathname(
      { location: { href: 'about:srcdoc', pathname: 'srcdoc' }, document: { baseURI: 'about:srcdoc' } },
      '/root/',
      'https://sbx-r3.sandbox.example'
    ),
    '/root/'
  );
  assert.equal(
    patchMod.resolveEffectiveCookiePathname(
      { location: { href: 'about:blank', pathname: 'blank' }, document: { baseURI: 'https://cdn.external.example/assets/v2/' } },
      '/app/',
      'https://sbx-r3.sandbox.example'
    ),
    '/app/',
    'cross-origin <base href> must NEVER override document cookie pathname'
  );

  // P1-3 & P2-1 cross-realm helpers: ReadableStream duplex + keepalive:false and XHR body byte lengths across realms.
  {
    const foreignStream = {
      [Symbol.toStringTag]: 'ReadableStream',
      getReader() {},
      pipeThrough() {},
    };
    assert.equal(foreignStream instanceof ReadableStream, false);
    const fakeForeignReq = {
      method: 'POST',
      headers: new Headers({ 'x-test': '1' }),
      body: foreignStream,
      mode: 'cors',
      credentials: 'same-origin',
      cache: 'default',
      redirect: 'follow',
      referrer: 'about:client',
      referrerPolicy: '',
      integrity: '',
      keepalive: true,
      signal: undefined,
    };
    const built = patchMod.buildPatchedRequestInit(fakeForeignReq, undefined);
    assert.equal(built.duplex, 'half', 'cross-realm ReadableStream body MUST set duplex="half"');
    assert.equal(built.keepalive, false, 'cross-realm ReadableStream body MUST clear keepalive');

    const foreignAB = vm.runInNewContext('new ArrayBuffer(64)');
    assert.equal(foreignAB instanceof ArrayBuffer, false);
    assert.deepEqual(patchMod.computeXhrBodyByteLength(foreignAB), { hasBody: true, exactTotal: 64, total: 64 });
    const foreignBlob = { [Symbol.toStringTag]: 'Blob', size: 42 };
    assert.deepEqual(patchMod.computeXhrBodyByteLength(foreignBlob), { hasBody: true, exactTotal: 42, total: 42 });
    const foreignUSP = { [Symbol.toStringTag]: 'URLSearchParams', toString: () => 'a=1&b=2' };
    assert.deepEqual(patchMod.computeXhrBodyByteLength(foreignUSP), { hasBody: true, exactTotal: 7, total: 7 });
  }

  // End-to-end mock realm bridge check covering P1-1..P1-4 & P2-1..P2-2:
  // - contentDocument/contentWindow access bridges fetch/XHR/cookie/SW without setting __P2P_GW_PATCH_INSTALLED__
  // - WindowProxy navigating to a new srcdoc realm bridges the new realm (P1-1)
  // - teardown() restores all native descriptors cleanly for real HTTP patch.js takeover (P1-2)
  // - blob: URLs stay on childOrigFetch and fetch errors reject asynchronously (P1-3)
  // - rootWin accumulates exactly ONE pagehide listener across many child iframes & d.open() re-arms listeners (P1-4, P2-2)
  // - child XMLHttpRequest.prototype is isolated from parent XMLHttpRequest.prototype and does not shadow .open (P2-1)
  {
    const parentFetchCalls = [];
    const childFetchCalls = [];
    const xhrOpenCalls = [];
    const attachedCookieWins = [];
    const detachedCookieWins = [];
    const restoredCookieWins = [];
    const stubbedSwWins = [];
    const restoredSwWins = [];

    class FakeParentXHR {
      open(method, url, async = true) {
        xhrOpenCalls.push({ method, url, async });
      }
      send() {}
    }
    class FakeIframeElement {
      constructor(cw) {
        this._cw = cw;
      }
      get contentWindow() {
        return this._cw;
      }
      get contentDocument() {
        return this._cw ? this._cw.document : null;
      }
    }

    const rootListeners = new Map();
    const rootDocListeners = new Map();
    const addMapListener = (m, type, fn) => {
      if (!m.has(type)) m.set(type, new Set());
      m.get(type).add(fn);
    };
    const mockParentWin = {
      origin: 'https://sbx-r3.sandbox.example',
      location: { origin: 'https://sbx-r3.sandbox.example', href: 'https://sbx-r3.sandbox.example/app/', pathname: '/app/' },
      document: {
        baseURI: 'https://sbx-r3.sandbox.example/app/',
        addEventListener: (type, fn) => addMapListener(rootDocListeners, type, fn),
        removeEventListener: (type, fn) => rootDocListeners.get(type)?.delete(fn),
      },
      HTMLIFrameElement: FakeIframeElement,
      XMLHttpRequest: FakeParentXHR,
      Request,
      fetch: async (input, init) => {
        if (init?.method && !/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(init.method)) {
          throw new TypeError(`Invalid HTTP method: ${init.method}`);
        }
        parentFetchCalls.push({ url: input instanceof Request ? input.url : String(input), method: input instanceof Request ? input.method : init?.method || 'GET' });
        return new Response('from-parent', { status: 200 });
      },
      addEventListener: (type, fn) => addMapListener(rootListeners, type, fn),
      removeEventListener: (type, fn) => rootListeners.get(type)?.delete(fn),
    };

    const makeMockChildRealm = (href, baseURI) => {
      const listeners = new Map();
      const docListeners = new Map();
      class ChildDoc {
        open() {
          // Simulate WHATWG HTML §8.4.5.2 clearing all window & document listeners on document.open().
          listeners.clear();
          docListeners.clear();
          return this;
        }
        write() {
          // Simulate WHATWG HTML §8.4.5.3 implicit open clearing listeners on direct document.write().
          listeners.clear();
          docListeners.clear();
        }
        writeln() {
          listeners.clear();
          docListeners.clear();
        }
        addEventListener(type, fn) {
          addMapListener(docListeners, type, fn);
        }
        removeEventListener(type, fn) {
          docListeners.get(type)?.delete(fn);
        }
      }
      class ChildIframe {}
      const doc = new ChildDoc();
      doc.baseURI = baseURI;
      const origChildFetch = async (input) => {
        childFetchCalls.push(String(input));
        return new Response('from-child-native', { status: 200 });
      };
      const origChildXHR = function OrigChildXHR() {};
      const realm = {
        origin: 'https://sbx-r3.sandbox.example',
        location: { origin: 'null', href, pathname: href.replace(/^about:/, '') },
        document: doc,
        Document: ChildDoc,
        HTMLIFrameElement: ChildIframe,
        closed: false,
        Request,
        EventTarget,
        Event,
        MessageEvent,
        XMLHttpRequest: origChildXHR,
        fetch: origChildFetch,
        _listeners: listeners,
        _docListeners: docListeners,
        _origFetch: origChildFetch,
        _origXHR: origChildXHR,
        addEventListener: (type, fn) => addMapListener(listeners, type, fn),
        removeEventListener: (type, fn) => {
          listeners.get(type)?.delete(fn);
        },
        dispatch: (type, ev = {}) => {
          for (const fn of Array.from(listeners.get(type) || [])) {
            fn(ev);
          }
        },
      };
      doc.defaultView = realm;
      return realm;
    };

    // Simulate a WHATWG WindowProxy whose JS identity stays identical across realm swaps!
    let activeRealm = makeMockChildRealm('about:blank', 'https://sbx-r3.sandbox.example/sub/base/');
    const windowProxy = new Proxy(
      {},
      {
        get(_t, p) {
          const val = Reflect.get(activeRealm, p);
          return typeof val === 'function' && (p === 'addEventListener' || p === 'removeEventListener')
            ? val.bind(activeRealm)
            : val;
        },
        set(_t, p, v) {
          return Reflect.set(activeRealm, p, v);
        },
        has(_t, p) {
          return Reflect.has(activeRealm, p);
        },
        deleteProperty(_t, p) {
          return Reflect.deleteProperty(activeRealm, p);
        },
        defineProperty(_t, p, d) {
          return Reflect.defineProperty(activeRealm, p, d);
        },
        getOwnPropertyDescriptor(_t, p) {
          return Reflect.getOwnPropertyDescriptor(activeRealm, p);
        },
        ownKeys() {
          return Reflect.ownKeys(activeRealm);
        },
      }
    );
    activeRealm.document.defaultView = windowProxy;

    const origLocDesc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    const origDocDesc = Object.getOwnPropertyDescriptor(globalThis, 'document');
    Object.defineProperty(globalThis, 'location', { configurable: true, value: mockParentWin.location });
    Object.defineProperty(globalThis, 'document', { configurable: true, value: mockParentWin.document });
    try {
      patchMod.installChildIframePatch(
        {
          nodeId: 'r3',
          portalOrigin: 'https://portal.example',
          backendOrigin: 'http://192.0.2.30:8080',
          initCookies: [],
        },
        {
          parentWin: mockParentWin,
          swHandle: null,
          cookieState: {
            getUnsyncedMutationsPayload: () => ({ b64: '', maxSeq: 0, list: [] }),
            pruneUnsyncedUpTo: () => {},
            applyDeltas: () => {},
            attachToWindow: (w) => {
              attachedCookieWins.push(w);
              return {
                detach: () => detachedCookieWins.push(w),
                restore: () => restoredCookieWins.push(w),
              };
            },
          },
          notifyPortalSwEvicted: () => {},
          stubServiceWorker: (w) => {
            stubbedSwWins.push(w);
            return () => restoredSwWins.push(w);
          },
        }
      );

      const frame = new FakeIframeElement(windowProxy);
      const doc = frame.contentDocument;
      assert.equal(doc, activeRealm.document);
      assert.equal(activeRealm.__P2P_GW_PATCH_INSTALLED__, undefined, 'child bridge must NOT set __P2P_GW_PATCH_INSTALLED__ (P1-2)');
      assert.ok(activeRealm.__P2P_GW_CHILD_BRIDGE__?.teardown, 'child bridge must attach teardown controller');
      assert.equal(attachedCookieWins.length, 1);
      assert.equal(stubbedSwWins.length, 1);

      // Relative same-origin fetch resolves against child baseURI (/sub/base/) and delegates to parentFetch!
      const r1 = await windowProxy.fetch('api/item?x=1');
      assert.equal(await r1.text(), 'from-parent');
      // Explicit backendOrigin fetch is rewritten to sandbox origin and delegates to parentFetch!
      const r2 = await windowProxy.fetch('http://192.0.2.30:8080/backend/ok');
      assert.equal(await r2.text(), 'from-parent');
      // Request object preserves method/URL and delegates to parentFetch!
      const r3 = await windowProxy.fetch(new Request('https://sbx-r3.sandbox.example/req-obj', { method: 'POST', body: 'hi' }));
      assert.equal(await r3.text(), 'from-parent');
      // Truly cross-origin fetch AND same-origin blob: URL stay on childOrigFetch (P1-3)!
      const r4 = await windowProxy.fetch('https://external.example/data');
      assert.equal(await r4.text(), 'from-child-native');
      const r5 = await windowProxy.fetch('blob:https://sbx-r3.sandbox.example/local-blob-id');
      assert.equal(await r5.text(), 'from-child-native');
      // Invalid RequestInit (e.g., forbidden method token) must reject asynchronously, NEVER throw synchronously (P1-3)!
      let syncThrew = false;
      let rejectedAsync = false;
      try {
        await windowProxy.fetch(new Request('https://sbx-r3.sandbox.example/bad-init'), { method: 'BAD METHOD' }).catch(() => {
          rejectedAsync = true;
        });
      } catch {
        syncThrew = true;
      }
      assert.equal(syncThrew, false, 'patchedChildFetch must NEVER throw synchronously');
      assert.equal(rejectedAsync, true, 'invalid RequestInit must return rejected Promise');

      assert.deepEqual(parentFetchCalls, [
        { url: 'https://sbx-r3.sandbox.example/sub/base/api/item?x=1', method: 'GET' },
        { url: 'https://sbx-r3.sandbox.example/backend/ok', method: 'GET' },
        { url: 'https://sbx-r3.sandbox.example/req-obj', method: 'POST' },
      ]);
      assert.deepEqual(childFetchCalls, [
        'https://external.example/data',
        'blob:https://sbx-r3.sandbox.example/local-blob-id',
      ]);

      // P2-1: Child XHR uses isolated prototype (never mutates FakeParentXHR.prototype) and does not shadow .open!
      assert.notEqual(windowProxy.XMLHttpRequest.prototype, FakeParentXHR.prototype);
      const origParentSend = FakeParentXHR.prototype.send;
      windowProxy.XMLHttpRequest.prototype.send = function customChildSend() {};
      assert.equal(FakeParentXHR.prototype.send, origParentSend, 'mutating child XHR prototype must NOT pollute parent');
      let protoOpenIntercepted = 0;
      const origChildProtoOpen = windowProxy.XMLHttpRequest.prototype.open;
      windowProxy.XMLHttpRequest.prototype.open = function wrappedOpen(...args) {
        protoOpenIntercepted++;
        return origChildProtoOpen.apply(this, args);
      };
      const xhr = new windowProxy.XMLHttpRequest();
      assert.ok(xhr instanceof FakeParentXHR);
      assert.equal(Object.prototype.hasOwnProperty.call(xhr, 'open'), false, 'instance must not shadow prototype.open');
      xhr.open('GET', 'rel-xhr');
      xhr.open('GET', 'rel-undef-3', undefined);
      xhr.open('GET', 'rel-undef-5', undefined, null, null);
      xhr.open('GET', 'rel-sync', false);
      assert.equal(protoOpenIntercepted, 4, 'child XMLHttpRequest.prototype.open wrapper must be invoked');
      assert.deepEqual(xhrOpenCalls, [
        { method: 'GET', url: 'https://sbx-r3.sandbox.example/sub/base/rel-xhr', async: true },
        { method: 'GET', url: 'https://sbx-r3.sandbox.example/sub/base/rel-undef-3', async: true },
        { method: 'GET', url: 'https://sbx-r3.sandbox.example/sub/base/rel-undef-5', async: true },
        { method: 'GET', url: 'https://sbx-r3.sandbox.example/sub/base/rel-sync', async: false },
      ]);

      // P1-4 & P2-2: Calling document.open() OR direct document.write()/writeln() clears listeners,
      // and our hooks immediately re-arm BOTH document capture load & window pagehide!
      activeRealm.document.open();
      assert.equal(activeRealm._docListeners.get('load')?.size, 1, 'document.open() must re-arm document capture load listener');
      assert.equal(activeRealm._listeners.get('pagehide')?.size, 1, 'document.open() must re-arm pagehide cleanup listener');
      activeRealm.document.write('<p>implicit open</p>');
      assert.equal(activeRealm._docListeners.get('load')?.size, 1, 'direct document.write() must re-arm document capture load listener');
      assert.equal(activeRealm._listeners.get('pagehide')?.size, 1, 'direct document.write() must re-arm pagehide cleanup listener');

      // P1-2: Calling teardown() cleanly restores every native descriptor (reused Window -> /realchild takeover)!
      const realm1 = activeRealm;
      realm1.__P2P_GW_CHILD_BRIDGE__.teardown();
      assert.equal(realm1.__P2P_GW_CHILD_BRIDGE__, undefined);
      assert.equal(realm1.fetch, realm1._origFetch);
      assert.equal(realm1.XMLHttpRequest, realm1._origXHR);
      assert.equal(restoredCookieWins.length, 1);
      assert.equal(detachedCookieWins.length, 1, 'teardown() must also detach cookie notifier');
      assert.equal(restoredSwWins.length, 1);

      // P1-1: Same WindowProxy navigating to a NEW srcdoc realm MUST bridge the fresh realm!
      activeRealm = makeMockChildRealm('about:srcdoc', 'https://sbx-r3.sandbox.example/app/');
      activeRealm.document.defaultView = windowProxy;
      // Trigger root document capture `load` event on the same FakeIframeElement / same WindowProxy!
      for (const fn of rootDocListeners.get('load') || []) {
        fn({ target: frame });
      }
      assert.ok(activeRealm.__P2P_GW_CHILD_BRIDGE__?.teardown, 'new srcdoc realm behind same WindowProxy MUST be bridged (P1-1)');
      assert.equal(attachedCookieWins.length, 2);
      assert.equal(stubbedSwWins.length, 2);
      activeRealm.dispatch('pagehide');
      assert.equal(detachedCookieWins.length, 2, 'child pagehide must detach cookie notifier');

      // P1-4: Creating & unloading 10 child realms must keep rootWin pagehide listener count at exactly 1!
      for (let i = 0; i < 10; i++) {
        const tempRealm = makeMockChildRealm('about:blank', 'https://sbx-r3.sandbox.example/app/');
        const tempFrame = new FakeIframeElement(tempRealm);
        void tempFrame.contentWindow;
        tempRealm.document.open();
        tempRealm.dispatch('pagehide');
      }
      assert.equal(
        rootListeners.get('pagehide')?.size,
        1,
        'rootWin must keep exactly ONE pagehide listener regardless of child iframe count (P1-4)'
      );
    } finally {
      if (origLocDesc) Object.defineProperty(globalThis, 'location', origLocDesc);
      else delete globalThis.location;
      if (origDocDesc) Object.defineProperty(globalThis, 'document', origDocDesc);
      else delete globalThis.document;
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
      await new Promise((r) => setTimeout(r, 20));
      ws.close();
      await new Promise((r) => setTimeout(r, 20));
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
    await new Promise((r) => setTimeout(r, 10));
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
      await new Promise((r) => setTimeout(r, 15));
      ws1.close(undefined, 'bad');
      await new Promise((r) => setTimeout(r, 15));
      assert.deepEqual(msgs1.find((m) => m.type === 'WS_CLOSE'), { type: 'WS_CLOSE', code: 1000, reason: 'bad' });
      p1.close();

      const ws2 = new mockWin.WebSocket('/ws');
      const p2 = postedToSW[1].port;
      const msgs2 = [];
      p2.onmessage = (ev) => msgs2.push(ev.data);
      p2.start?.();
      p2.postMessage({ type: 'WS_OPEN', protocol: '' });
      await new Promise((r) => setTimeout(r, 15));
      ws2.close(undefined, '');
      await new Promise((r) => setTimeout(r, 15));
      assert.deepEqual(msgs2.find((m) => m.type === 'WS_CLOSE'), { type: 'WS_CLOSE', code: 1005, reason: '' });
      p2.close();
    } finally {
      if (origLocDesc) Object.defineProperty(globalThis, 'location', origLocDesc);
      else delete globalThis.location;
    }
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
      await new Promise((r) => setTimeout(r, 15));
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
      await new Promise((r) => setTimeout(r, 15));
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
      await new Promise((r) => setTimeout(r, 15));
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
      await new Promise((r) => setTimeout(r, 0));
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

test('v5.0.4 Sweep Regressions: F-06 (<object>/<embed> CSP + Blob Patch), F-09 (Alive-Port Timeout), F-08b (Eviction Resilience), F-03 (Modal Inert & Focus), F-04 (Detached Anchor Click)', async () => {
  const fetchMod = await loadTsModule('web/src/sw/fetch_router.ts');
  const sessionRegMod = await loadTsModule('web/src/sw/session_registry.ts');
  const streamBridgeMod = await loadTsModule('web/src/sw/stream_bridge.ts');
  const objMod = await loadTsModule('web/src/patch/object_embed_patch.ts');
  const navMod = await loadTsModule('web/src/patch/nav_patch.ts');
  const modalsMod = await loadTsModule('web/src/portal/ui/modals.ts');
  const stageRecMod = await loadTsModule('web/src/portal/core/stage_recovery.ts');

  const swOrigin = 'https://sbx-v504.sandbox.example.net';
  const portalOrigin = 'https://portal.example.com';
  const backendOrigin = 'http://127.0.0.1:3001';

  // --- 1. F-06 Part A: CSP3 multi-policy Zero-Leak intersection for object-src ---
  {
    // 1a. No upstream CSP -> gateway appends `frame-ancestors ...; object-src blob: data:`.
    const noCsp = fetchMod.buildSafeResponseHeaders(
      [{ name: 'content-type', value: 'text/html; charset=utf-8' }],
      { stripContentLength: true, frameAncestorsOrigin: portalOrigin, swOrigin, backendOrigin }
    );
    const noCspHdr = noCsp.headers.get('content-security-policy') || '';
    assert.ok(
      noCspHdr.includes(`frame-ancestors 'self' ${portalOrigin}; object-src blob: data:`),
      `F-06: navigation without upstream CSP must enforce object-src blob: data:, got: ${noCspHdr}`
    );

    // 1b. Upstream `object-src 'none'` MUST NEVER be relaxed to allow `blob:` (nor touch frame-src!).
    const strictObj = fetchMod.rewriteUpstreamCsp("default-src 'self'; object-src 'none'", {
      swOrigin,
      backendOrigin,
    });
    assert.equal(strictObj.policy, "default-src 'self'; object-src 'none'", `F-06 negative: object-src 'none' must remain strictly untouched: ${strictObj.policy}`);

    // 1b2. Upstream `default-src 'self'; frame-src 'none'` MUST NEVER relax `frame-src 'none'`!
    const strictFrame = fetchMod.rewriteUpstreamCsp("default-src 'self'; frame-src 'none'", {
      swOrigin,
      backendOrigin,
    });
    assert.ok(strictFrame.policy.includes("frame-src 'none'"), `F-06 negative: frame-src 'none' must stay intact: ${strictFrame.policy}`);
    assert.equal(/frame-src[^;]*blob:/i.test(strictFrame.policy), false, `F-06 negative: frame-src 'none' must NEVER gain blob:: ${strictFrame.policy}`);

    // 1c. Upstream `default-src 'none'` MUST NEVER synthesize `object-src ... blob:`.
    const strictDef = fetchMod.rewriteUpstreamCsp("default-src 'none'", {
      swOrigin,
      backendOrigin,
    });
    assert.equal(/object-src/i.test(strictDef.policy), false, `F-06 negative: default-src 'none' must NOT synthesize object-src: ${strictDef.policy}`);

    // 1d. Upstream `object-src https://other.example` (does not allow self/backend) MUST NOT gain blob:.
    const foreignObj = fetchMod.rewriteUpstreamCsp("object-src https://other.example", {
      swOrigin,
      backendOrigin,
    });
    assert.equal(foreignObj.policy.includes('blob:'), false, `F-06 negative: foreign-only object-src must NOT gain blob:: ${foreignObj.policy}`);

    // 1e. Upstream `default-src 'self'` (without explicit object-src/frame-src) synthesizes `object-src` & `frame-src` with `blob:`
    //     WITHOUT widening `default-src` itself!
    const defSelf = fetchMod.rewriteUpstreamCsp("default-src 'self'", {
      swOrigin,
      backendOrigin,
    });
    assert.match(defSelf.policy, /default-src 'self'(?:;|$)/, `F-06: default-src must not be widened: ${defSelf.policy}`);
    assert.match(defSelf.policy, /object-src 'self' blob:/, `F-06: default-src 'self' must synthesize object-src with blob:: ${defSelf.policy}`);
    assert.match(defSelf.policy, /frame-src 'self' blob:/, `F-06: default-src 'self' must synthesize frame-src with blob: for SVG <object>: ${defSelf.policy}`);

    // 1f. Upstream `object-src http://127.0.0.1:3001` maps backendOrigin -> 'self' and adds blob:.
    const backendObj = fetchMod.rewriteUpstreamCsp(`object-src ${backendOrigin}`, {
      swOrigin,
      backendOrigin,
    });
    assert.equal(backendObj.policy, "object-src 'self' blob:", `F-06: backendOrigin object-src rewrite mismatch: ${backendObj.policy}`);

    // 1g. Worker scripts (`forWorker: true`) MUST NOT synthesize `object-src`.
    const workerCsp = fetchMod.rewriteUpstreamCsp("default-src 'self'", {
      swOrigin,
      backendOrigin,
      forWorker: true,
    });
    assert.equal(workerCsp.policy.includes('object-src'), false, `F-06: worker CSP must not include object-src: ${workerCsp.policy}`);

    // 1h. Static file sandbox CSP (`preserveFileSandboxCSP`) retains upstream `object-src 'none'` verbatim.
    const staticRes = fetchMod.buildSafeResponseHeaders(
      [
        {
          name: 'content-security-policy',
          value: "sandbox allow-same-origin; default-src 'none'; script-src 'none'; object-src 'none'",
        },
      ],
      { stripContentLength: false, frameAncestorsOrigin: portalOrigin, swOrigin, backendOrigin }
    );
    const staticCsp = staticRes.headers.get('content-security-policy') || '';
    assert.ok(staticCsp.includes("object-src 'none'"), `F-06: static sandbox must keep object-src 'none': ${staticCsp}`);
  }

  // --- 2. F-06 Part B: object_embed_patch.ts (bounded 32 MiB cap, Blob rendering, revokeObjectURL, race gen) ---
  {
    const savedLoc = globalThis.location;
    const savedDoc = globalThis.document;
    const savedWin = globalThis.window;
    const savedObjEl = globalThis.HTMLObjectElement;
    const savedEmbEl = globalThis.HTMLEmbedElement;
    const savedMO = globalThis.MutationObserver;
    const savedErr = console.error;
    const errLogs = [];
    console.error = (...args) => errLogs.push(args.join(' '));
    try {
      globalThis.location = new URL(`${swOrigin}/dashboard`);
      const cfg = { nodeId: 'kuma', portalOrigin, backendOrigin, initCookies: [] };

      // 2a. URL resolution positive & negative matrix.
      assert.equal(objMod.resolveObjectEmbedUrl('/icon.svg', cfg, `${swOrigin}/dashboard`), `${swOrigin}/icon.svg`);
      assert.equal(objMod.resolveObjectEmbedUrl(`${backendOrigin}/icon.svg?v=1`, cfg, `${swOrigin}/dashboard`), `${swOrigin}/icon.svg?v=1`);
      assert.equal(objMod.resolveObjectEmbedUrl('blob:https://sbx-v504.sandbox.example.net/abc', cfg, `${swOrigin}/dashboard`), null);
      assert.equal(objMod.resolveObjectEmbedUrl('data:image/svg+xml,<svg/>', cfg, `${swOrigin}/dashboard`), null);
      assert.equal(objMod.resolveObjectEmbedUrl('https://evil.example/icon.svg', cfg, `${swOrigin}/dashboard`), null);
      assert.equal(objMod.resolveObjectEmbedUrl('/__p2p_gw__/boot.js', cfg, `${swOrigin}/dashboard`), null);
      assert.equal(objMod.resolveObjectEmbedUrl('#frag', cfg, `${swOrigin}/dashboard`), null);
      assert.equal(objMod.resolveObjectEmbedUrl('', cfg, `${swOrigin}/dashboard`), null);

      // 2b. Full lifecycle: parser-discovered <object>/<embed>, backendOrigin rewrite, >maxBytes rejection,
      //     replacement revokes old Blob URL, DOM removal revokes Blob URL, and pagehide cleans up!
      class FakeElement {
        constructor(tag) {
          this.tagName = tag.toUpperCase();
          this.isConnected = true;
          this._attrs = new Map();
        }
        getAttribute(n) {
          const k = n.toLowerCase();
          return this._attrs.has(k) ? this._attrs.get(k) : null;
        }
        setAttribute(n, v) {
          this._attrs.set(n.toLowerCase(), String(v));
        }
        removeAttribute(n) {
          this._attrs.delete(n.toLowerCase());
        }
      }
      class FakeObjectElement extends FakeElement {
        constructor() {
          super('object');
        }
        get data() {
          return this.getAttribute('data') || '';
        }
        set data(v) {
          this.setAttribute('data', v);
        }
      }
      class FakeEmbedElement extends FakeElement {
        constructor() {
          super('embed');
        }
        get src() {
          return this.getAttribute('src') || '';
        }
        set src(v) {
          this.setAttribute('src', v);
        }
      }
      globalThis.HTMLObjectElement = FakeObjectElement;
      globalThis.HTMLEmbedElement = FakeEmbedElement;

      let moCallback = null;
      globalThis.MutationObserver = class FakeMO {
        constructor(cb) {
          moCallback = cb;
        }
        observe() {}
        disconnect() {}
      };
      const winListeners = {};
      globalThis.window = {
        addEventListener(ev, fn) {
          (winListeners[ev] ||= []).push(fn);
        },
        removeEventListener() {},
      };

      const objIcon = new FakeObjectElement();
      objIcon._attrs.set('data', '/icon.svg');
      const embPdf = new FakeEmbedElement();
      embPdf._attrs.set('src', `${backendOrigin}/chart.svg`);
      const objBig = new FakeObjectElement();
      objBig._attrs.set('data', '/huge.bin');
      const allEls = [objIcon, embPdf, objBig];

      globalThis.document = {
        baseURI: `${swOrigin}/dashboard`,
        readyState: 'complete',
        documentElement: { nodeType: 1 },
        querySelectorAll(sel) {
          return sel.includes('object') ? allEls : [];
        },
        addEventListener() {},
      };

      const fetchedUrls = [];
      const createdBlobs = [];
      const revokedUrls = [];
      let blobSeq = 0;

      const handle = objMod.installObjectEmbedPatch(cfg, {
        maxBytes: 1024, // 1 KiB test cap for fast deterministic OOM boundary verification
        maxTotalBytes: 4096,
        fetchImpl: async (url) => {
          fetchedUrls.push(String(url));
          if (String(url).endsWith('/icon.svg')) {
            return new Response('<svg id="kuma"/>', {
              status: 200,
              headers: { 'content-type': 'image/svg+xml' },
            });
          }
          if (String(url).endsWith('/icon2.svg')) {
            return new Response('<svg id="kuma2"/>', {
              status: 200,
              headers: { 'content-type': 'image/svg+xml' },
            });
          }
          if (String(url).endsWith('/chart.svg')) {
            return new Response('<svg id="chart"/>', {
              status: 200,
              headers: { 'content-type': 'image/svg+xml' },
            });
          }
          if (String(url).endsWith('/huge.bin')) {
            // Chunked response without Content-Length exceeding maxBytes (1024 B) -> streaming cap MUST reject!
            const s = new ReadableStream({
              start(c) {
                c.enqueue(new Uint8Array(600));
                c.enqueue(new Uint8Array(600));
                c.close();
              },
            });
            return new Response(s, { status: 200, headers: { 'content-type': 'application/octet-stream' } });
          }
          return new Response('not found', { status: 404 });
        },
        createObjectURL: (blob) => {
          const u = `blob:${swOrigin}/obj-${++blobSeq}`;
          createdBlobs.push({ url: u, type: blob.type, size: blob.size });
          return u;
        },
        revokeObjectURL: (u) => {
          revokedUrls.push(u);
        },
      });

      // Let async microtasks settle for the 3 initial fetches.
      await new Promise((r) => setTimeout(r, 20));
      assert.deepEqual(
        fetchedUrls.sort(),
        [`${swOrigin}/chart.svg`, `${swOrigin}/huge.bin`, `${swOrigin}/icon.svg`],
        'F-06: patch must fetch same-origin and rewritten backendOrigin <object>/<embed> URLs'
      );
      assert.equal(objIcon.getAttribute('data'), `blob:${swOrigin}/obj-1`);
      assert.equal(embPdf.getAttribute('src'), `blob:${swOrigin}/obj-2`);
      assert.equal(objBig.getAttribute('data'), '/huge.bin', 'F-06 negative: oversized streaming response must NOT become a Blob URL');
      assert.equal(createdBlobs.length, 2);
      assert.equal(createdBlobs[0].type, 'image/svg+xml');
      assert.equal(handle.getActiveBlobCount(), 2);

      // Replacing objIcon.data -> '/icon2.svg' fetches new Blob and revokes old Blob URL.
      objIcon.data = '/icon2.svg';
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(objIcon.getAttribute('data'), `blob:${swOrigin}/obj-3`);
      assert.ok(revokedUrls.includes(`blob:${swOrigin}/obj-1`), 'F-06: replacing <object data> MUST revoke previous Blob URL');

      // Detached element setAttribute MUST NOT fetch until connected (sets shared placeholder blob:, never raw HTTP URL).
      const detachedObj = new FakeObjectElement();
      detachedObj.isConnected = false;
      const beforeDetachedCount = fetchedUrls.length;
      detachedObj.setAttribute('data', '/icon.svg');
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(fetchedUrls.length, beforeDetachedCount, 'F-06 negative: permanently detached <object> must not fetch');
      const placeholderUrl = detachedObj.getAttribute('data');
      assert.ok(
        placeholderUrl && placeholderUrl.startsWith(`blob:${swOrigin}/`),
        `F-06: intercepted setAttribute on detached <object> uses shared placeholder blob:, got ${placeholderUrl}`
      );

      // Connecting via MutationObserver triggers the pending fetch and swaps in-place to the real SVG Blob!
      detachedObj.isConnected = true;
      moCallback([{ type: 'childList', addedNodes: [detachedObj], removedNodes: [] }]);
      await new Promise((r) => setTimeout(r, 20));
      const realDetachedBlob = detachedObj.getAttribute('data');
      assert.ok(realDetachedBlob && realDetachedBlob.startsWith(`blob:${swOrigin}/`) && realDetachedBlob !== placeholderUrl);

      // Disconnecting via MutationObserver revokes its Blob URL!
      detachedObj.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [detachedObj] }]);
      await new Promise((r) => setTimeout(r, 10));
      assert.ok(revokedUrls.includes(realDetachedBlob), 'F-06: removing <object> from DOM MUST revoke its Blob URL');

      // Non-persisted pagehide revokes ALL remaining active Blob URLs plus the shared placeholder (zero leaks).
      for (const fn of winListeners.pagehide || []) fn({ persisted: false });
      assert.ok(revokedUrls.includes(`blob:${swOrigin}/obj-2`));
      assert.ok(revokedUrls.includes(`blob:${swOrigin}/obj-3`));
      assert.ok(revokedUrls.includes(placeholderUrl), 'F-06: pagehide MUST revoke shared placeholder Blob URL');
      assert.equal(handle.getActiveBlobCount(), 0);
      assert.equal(handle.getLiveBlobBytes(), 0);
    } finally {
      console.error = savedErr;
      if (savedLoc === undefined) delete globalThis.location;
      else globalThis.location = savedLoc;
      if (savedDoc === undefined) delete globalThis.document;
      else globalThis.document = savedDoc;
      if (savedWin === undefined) delete globalThis.window;
      else globalThis.window = savedWin;
      if (savedObjEl === undefined) delete globalThis.HTMLObjectElement;
      else globalThis.HTMLObjectElement = savedObjEl;
      if (savedEmbEl === undefined) delete globalThis.HTMLEmbedElement;
      else globalThis.HTMLEmbedElement = savedEmbEl;
      if (savedMO === undefined) delete globalThis.MutationObserver;
      else globalThis.MutationObserver = savedMO;
    }
  }

  // --- 3. F-09: stream_bridge.ts alive bridgePort throws timeout Error (504), NOT DeadBridgePortError (503 evicted) ---
  {
    const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const chAlive = new MessageChannel();
    const chDead = new MessageChannel();
    try {
      // 3a. Alive port: postMessage throws on TUNNEL_FETCH_REQUEST (triggers DeadBridgePortError in sendSingleAttempt),
      //     but registry.pingBridgePort responds BRIDGE_PONG (alive === true) -> MUST NOT evict port or throw DeadBridgePortError!
      let evictedCalled = false;
      const aliveProxyPort = {
        postMessage(msg) {
          if (msg && msg.type === 'TUNNEL_FETCH_REQUEST') {
            throw new Error('simulated transient post failure');
          }
          return chAlive.port1.postMessage(msg);
        },
        close() {
          chAlive.port1.close();
        },
        start() {
          chAlive.port1.start();
        },
        set onmessage(fn) {
          chAlive.port1.onmessage = fn;
        },
        get onmessage() {
          return chAlive.port1.onmessage;
        },
      };
      chAlive.port2.onmessage = (ev) => {
        if (ev.data?.type === 'BRIDGE_PING') {
          chAlive.port2.postMessage({ type: 'BRIDGE_PONG', pingId: ev.data.pingId });
        }
      };
      reg.attachPort(
        'tab-alive-stall',
        portalOrigin,
        { nodeId: 'n-stall', backendOrigin, isStaticMode: false, sameSiteMode: false },
        aliveProxyPort
      );
      reg.bindClient('win-stall', 'tab-alive-stall', true);
      const origEvict = reg.evictDeadPort.bind(reg);
      reg.evictDeadPort = (...args) => {
        evictedCalled = true;
        return origEvict(...args);
      };

      const sessAlive = reg.getSessionByTabId('tab-alive-stall');
      let caughtAliveErr = null;
      try {
        await streamBridgeMod.executeTunnelRequest(
          {},
          reg,
          sessAlive,
          new Request(`${swOrigin}/slow-ack`, { method: 'GET' }),
          '/slow-ack',
          [],
          0,
          []
        );
      } catch (e) {
        caughtAliveErr = e;
      }
      assert.ok(caughtAliveErr instanceof Error, 'F-09: stalled alive port must still reject');
      assert.equal(
        caughtAliveErr instanceof streamBridgeMod.DeadBridgePortError,
        false,
        `F-09 regression: alive bridgePort MUST NOT throw DeadBridgePortError (got ${caughtAliveErr?.name}: ${caughtAliveErr?.message})`
      );
      assert.match(caughtAliveErr.message, /timeout/i, 'F-09: alive bridgePort rejection must be a timeout error (maps to 504)');
      assert.equal(evictedCalled, false, 'F-09 regression: alive bridgePort must NOT be evicted');
      assert.ok(reg.getSessionByTabId('tab-alive-stall')?.port, 'F-09: session port must remain intact');

      // End-to-end through handleFetchEvent: returns 504 WITHOUT x-p2p-sw-evicted!
      const stallMsgs = [];
      const swScopeStall = {
        location: { origin: swOrigin },
        clients: {
          get: async () => ({ id: 'win-stall', type: 'window', frameType: 'nested', url: `${swOrigin}/`, postMessage: (m) => stallMsgs.push(m) }),
          matchAll: async () => [],
        },
      };
      const stallResp = await fetchMod.handleFetchEvent(swScopeStall, reg, {
        request: new Request(`${swOrigin}/slow-ack`, { method: 'GET' }),
        clientId: 'win-stall',
        resultingClientId: '',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(stallResp.status, 504, 'F-09: alive-port ACK stall must return 504, not 503');
      assert.equal(stallResp.headers.get('x-p2p-sw-evicted'), null, 'F-09: alive-port ACK stall must NEVER emit x-p2p-sw-evicted');
      assert.equal(stallMsgs.length, 0, 'F-09: alive-port ACK stall must NEVER post P2P_SW_EVICTED');

      // 3b. Dead port (ping returns false): MUST evict port and throw DeadBridgePortError!
      const deadProxyPort = {
        postMessage(msg) {
          if (msg && msg.type === 'TUNNEL_FETCH_REQUEST') {
            throw new Error('dead port');
          }
          return chDead.port1.postMessage(msg);
        },
        close() {
          chDead.port1.close();
        },
        start() {},
        set onmessage(fn) {
          chDead.port1.onmessage = fn;
        },
        get onmessage() {
          return chDead.port1.onmessage;
        },
      };
      reg.attachPort(
        'tab-truly-dead',
        portalOrigin,
        { nodeId: 'n-dead', backendOrigin, isStaticMode: false, sameSiteMode: false },
        deadProxyPort
      );
      reg.pingBridgePort = async () => false;
      const sessDead = reg.getSessionByTabId('tab-truly-dead');
      await assert.rejects(
        () =>
          streamBridgeMod.executeTunnelRequest(
            {},
            reg,
            sessDead,
            new Request(`${swOrigin}/dead`, { method: 'GET' }),
            '/dead',
            [],
            0,
            []
          ),
        streamBridgeMod.DeadBridgePortError,
        'F-09 control: truly dead bridgePort must still throw DeadBridgePortError'
      );
      assert.equal(evictedCalled, true, 'F-09 control: truly dead bridgePort must be evicted');
    } finally {
      chAlive.port1.close();
      chAlive.port2.close();
      chDead.port1.close();
      chDead.port2.close();
    }
  }

  // --- 4. F-08b: Nested child iframe eviction HTML uses window.top + concurrent SW eviction & disconnect restores overlay ---
  {
    // 4a. Nested child iframe eviction HTML posts to window.top (falling back to window.parent), never window.parent directly!
    const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const chNav = new MessageChannel();
    try {
      reg.attachPort(
        'tab-nested-evict',
        portalOrigin,
        { nodeId: 'n-nest', backendOrigin, isStaticMode: false, sameSiteMode: false },
        chNav.port1
      );
      reg.bindClient('child-nav-1', 'tab-nested-evict', false);
      reg.getSessionByTabId('tab-nested-evict').port = null;
      const swScope = {
        location: { origin: swOrigin },
        clients: { get: async () => undefined, matchAll: async () => [] },
      };
      const resp = await fetchMod.handleFetchEvent(swScope, reg, {
        request: {
          url: `${swOrigin}/nested/pane`,
          method: 'GET',
          mode: 'navigate',
          destination: 'iframe',
          referrer: '',
          headers: new Headers(),
          body: null,
        },
        clientId: '',
        resultingClientId: 'child-nav-1',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(resp.status, 503);
      const html = await resp.text();
      assert.ok(
        html.includes('window.top&&window.top!==window?window.top:window.parent'),
        `F-08b regression: eviction recovery HTML must target window.top for nested iframes, got: ${html}`
      );
    } finally {
      chNav.port1.close();
      chNav.port2.close();
    }

    // 4b. Concurrent SW eviction + WebRTC disconnect (hasMux() === false) MUST restore #stageOverlay instead of blank screen!
    let detached = false;
    let overlayRestored = 0;
    let mountCalled = 0;
    let savedPath = '';
    const outcomeNoMux = await stageRecMod.runEvictedSwRecovery(
      {
        pingSw: async () => false,
        isActive: () => true,
        setRecoveryPath: (p) => {
          savedPath = p;
        },
        log: () => {},
        detachAppFrame: () => {
          detached = true;
        },
        hasMux: () => false,
        hasAppFrame: () => false,
        restoreStageOverlay: () => {
          overlayRestored++;
        },
        mountSandboxAndApp: async () => {
          mountCalled++;
        },
      },
      '/settings?tab=1'
    );
    assert.equal(outcomeNoMux, 'overlay_restored');
    assert.equal(detached, true);
    assert.equal(savedPath, '/settings?tab=1');
    assert.equal(mountCalled, 0, 'F-08b: must not attempt mount when mux is null');
    assert.equal(overlayRestored, 1, 'F-08b regression: #stageOverlay MUST be restored when SW eviction coincides with WebRTC disconnect');

    // 4c. Mid-recovery drop (hasMux() was true, then mountSandboxAndApp bails without mounting appFrame) -> overlay stays restored!
    let overlayMidDrop = 0;
    const outcomeMidDrop = await stageRecMod.runEvictedSwRecovery({
      pingSw: async () => false,
      isActive: () => true,
      setRecoveryPath: () => {},
      log: () => {},
      detachAppFrame: () => {},
      hasMux: () => true,
      hasAppFrame: () => false,
      restoreStageOverlay: () => {
        overlayMidDrop++;
      },
      mountSandboxAndApp: async () => {},
    });
    assert.equal(outcomeMidDrop, 'overlay_restored');
    assert.ok(overlayMidDrop >= 1, 'F-08b: mid-recovery mount bail must leave #stageOverlay restored');

    // 4d. Aborted session while pingSw awaited -> MUST NOT detach or restore overlay.
    let abortedTouched = false;
    const outcomeAborted = await stageRecMod.runEvictedSwRecovery({
      pingSw: async () => false,
      isActive: () => false,
      setRecoveryPath: () => {
        abortedTouched = true;
      },
      log: () => {},
      detachAppFrame: () => {
        abortedTouched = true;
      },
      hasMux: () => false,
      hasAppFrame: () => false,
      restoreStageOverlay: () => {
        abortedTouched = true;
      },
      mountSandboxAndApp: async () => {
        abortedTouched = true;
      },
    });
    assert.equal(outcomeAborted, 'aborted');
    assert.equal(abortedTouched, false);
  }

  // --- 5. F-03: PortalModals inert guard & one-time initial appFrame focus delegation ---
  {
    const savedDoc = globalThis.document;
    const savedWin = globalThis.window;
    const savedHtmlEl = globalThis.HTMLElement;
    const mkEl = (tag) => {
      const attrs = new Map();
      return {
        tagName: tag.toUpperCase(),
        className: '',
        textContent: '',
        style: {},
        inert: false,
        isConnected: true,
        children: [],
        focusCount: 0,
        blurCount: 0,
        setAttribute(k, v) {
          attrs.set(k, String(v));
        },
        removeAttribute(k) {
          attrs.delete(k);
        },
        getAttribute(k) {
          return attrs.has(k) ? attrs.get(k) : null;
        },
        appendChild(c) {
          this.children.push(c);
          return c;
        },
        append(...cs) {
          this.children.push(...cs);
        },
        replaceChildren(...cs) {
          this.children = [...cs];
        },
        querySelector() {
          return null;
        },
        querySelectorAll() {
          return [];
        },
        addEventListener() {},
        remove() {},
        focus() {
          this.focusCount++;
        },
        blur() {
          this.blurCount++;
        },
      };
    };
    try {
      class FakeHTMLElement {}
      globalThis.HTMLElement = FakeHTMLElement;
      globalThis.window = { addEventListener() {}, removeEventListener() {} };
      const bodyEl = mkEl('body');
      const fakeFrame = Object.assign(new FakeHTMLElement(), mkEl('iframe'));
      const portalBtn = Object.assign(new FakeHTMLElement(), mkEl('button'));
      globalThis.document = {
        createElement: mkEl,
        body: bodyEl,
        documentElement: mkEl('html'),
        activeElement: fakeFrame,
        addEventListener() {},
        removeEventListener() {},
      };

      const transitions = [];
      const host = mkEl('div');
      const mgr = new modalsMod.PortalModals(host, {
        onOpenChange: (isOpen) => {
          transitions.push(isOpen);
          stageRecMod.syncAppFrameInert(fakeFrame, isOpen, document);
        },
      });

      assert.equal(mgr.isOpen(), false);
      // Opening Settings modal sets appFrame.inert = true AND blurs active appFrame!
      mgr.showSettingsModal({ customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false }, () => {});
      assert.equal(mgr.isOpen(), true);
      assert.equal(fakeFrame.inert, true, 'F-03: opening Portal modal MUST set appFrame.inert = true');
      assert.equal(fakeFrame.getAttribute('inert'), '', 'F-03: inert attribute must reflect');
      assert.equal(fakeFrame.blurCount, 1, 'F-03: active appFrame must be blurred when modal opens');
      assert.deepEqual(transitions, [true]);

      // While modal is open, initial focus delegation MUST be suppressed!
      assert.equal(
        stageRecMod.maybeDelegateInitialAppFrameFocus(fakeFrame, { modalOpen: mgr.isOpen(), doc: document }),
        false,
        'F-03 negative: must NEVER focus appFrame while a Portal modal is open'
      );
      assert.equal(fakeFrame.focusCount, 0);

      // Switching directly from Settings modal to Auth modal MUST NOT drop inert in between!
      mgr.showAuthModal('demo', null, async () => {}, () => {});
      assert.deepEqual(transitions, [true], 'F-03: direct modal-to-modal switch must not momentarily emit false');
      assert.equal(fakeFrame.inert, true);

      // Closing modal clears appFrame.inert BEFORE restoring previousFocus!
      let inertDuringRestore = null;
      fakeFrame.focus = () => {
        inertDuringRestore = fakeFrame.inert;
        fakeFrame.focusCount++;
      };
      mgr.close();
      assert.equal(mgr.isOpen(), false);
      assert.equal(fakeFrame.inert, false);
      assert.equal(fakeFrame.getAttribute('inert'), null);
      assert.equal(inertDuringRestore, false, 'F-03: appFrame.inert MUST be cleared before restoring previousFocus');
      assert.deepEqual(transitions, [true, false]);

      // When no modal is open and activeElement is document.body, initial focus delegation focuses appFrame.
      fakeFrame.focusCount = 0;
      document.activeElement = bodyEl;
      assert.equal(
        stageRecMod.maybeDelegateInitialAppFrameFocus(fakeFrame, { modalOpen: false, doc: document }),
        true
      );
      assert.equal(fakeFrame.focusCount, 1);

      // When a Portal control (e.g. SmartPill button) already holds focus, delegation MUST NOT steal it.
      document.activeElement = portalBtn;
      assert.equal(
        stageRecMod.maybeDelegateInitialAppFrameFocus(fakeFrame, { modalOpen: false, doc: document }),
        false,
        'F-03 negative: must not steal focus from focused Portal UI controls'
      );
    } finally {
      if (savedDoc === undefined) delete globalThis.document;
      else globalThis.document = savedDoc;
      if (savedWin === undefined) delete globalThis.window;
      else globalThis.window = savedWin;
      if (savedHtmlEl === undefined) delete globalThis.HTMLElement;
      else globalThis.HTMLElement = savedHtmlEl;
    }
  }

  // --- 6. F-04: Detached non-download `a.click()` aligns with attached click rewriting ---
  {
    const savedLoc = globalThis.location;
    const savedDoc = globalThis.document;
    const savedWin = globalThis.window;
    const savedAnchor = globalThis.HTMLAnchorElement;
    const savedIfr = globalThis.HTMLIFrameElement;
    const savedForm = globalThis.HTMLFormElement;
    const savedHist = globalThis.history;
    try {
      const openedCalls = [];
      const nativeClicks = [];
      class FakeAnchor {
        constructor(href, target = '', connected = false) {
          this.isConnected = connected;
          this._attrs = new Map();
          if (href) this._attrs.set('href', href);
          if (target) this._attrs.set('target', target);
        }
        hasAttribute(k) {
          return this._attrs.has(k.toLowerCase());
        }
        getAttribute(k) {
          return this._attrs.get(k.toLowerCase()) ?? null;
        }
        setAttribute(k, v) {
          this._attrs.set(k.toLowerCase(), String(v));
        }
        click() {
          nativeClicks.push({
            href: this.getAttribute('href'),
            target: this.getAttribute('target'),
          });
        }
      }
      globalThis.HTMLAnchorElement = FakeAnchor;
      delete globalThis.HTMLIFrameElement;
      delete globalThis.HTMLFormElement;
      globalThis.location = new URL(`${swOrigin}/repo`);
      globalThis.document = {
        baseURI: `${swOrigin}/repo`,
        title: '',
        addEventListener() {},
        querySelector() {
          return null;
        },
      };
      const fakeTop = {};
      globalThis.window = {
        parent: fakeTop,
        top: fakeTop,
        open(url, tgt, feat) {
          openedCalls.push({ url, tgt, feat });
          return null;
        },
        addEventListener() {},
      };
      globalThis.history = { pushState() {}, replaceState() {} };

      navMod.installNavigationPatch(
        { nodeId: 'gitea', portalOrigin, backendOrigin, initCookies: [] },
        null
      );

      // 6a. Detached anchor pointing to backendOrigin + target="_top" rewrites href -> relative path & target -> "_self".
      const aBackend = new FakeAnchor(`${backendOrigin}/org/repo/releases/download/v1/app.tar.gz`, '_top', false);
      aBackend.click();
      assert.equal(nativeClicks.length, 1);
      assert.equal(nativeClicks[0].href, '/org/repo/releases/download/v1/app.tar.gz');
      assert.equal(nativeClicks[0].target, '_self');

      // 6b. Detached anchor with target="_blank" pointing to backendOrigin opens Portal popup URL!
      const aBlank = new FakeAnchor(`${backendOrigin}/issues/1`, '_blank', false);
      aBlank.click();
      assert.equal(openedCalls.length, 1);
      assert.equal(openedCalls[0].url, `${portalOrigin}/#gitea?path=%2Fissues%2F1`);
      assert.equal(openedCalls[0].tgt, '_blank');

      // 6c. Detached external HTTP link in direct appFrame opens safely in _blank noopener,noreferrer (no CSP wedge).
      const aExt = new FakeAnchor('https://external.example/docs', '', false);
      aExt.click();
      assert.equal(openedCalls.length, 2);
      assert.equal(openedCalls[1].url, 'https://external.example/docs');
      assert.equal(openedCalls[1].feat, 'noopener,noreferrer');

      // 6d. Detached blob: URL passes straight through to native click (e.g. Excalidraw export).
      const aBlob = new FakeAnchor(`blob:${swOrigin}/export-1`, '', false);
      aBlob.click();
      assert.equal(nativeClicks.length, 2);
      assert.equal(nativeClicks[1].href, `blob:${swOrigin}/export-1`);
    } finally {
      if (savedLoc === undefined) delete globalThis.location;
      else globalThis.location = savedLoc;
      if (savedDoc === undefined) delete globalThis.document;
      else globalThis.document = savedDoc;
      if (savedWin === undefined) delete globalThis.window;
      else globalThis.window = savedWin;
      if (savedAnchor === undefined) delete globalThis.HTMLAnchorElement;
      else globalThis.HTMLAnchorElement = savedAnchor;
      if (savedIfr === undefined) delete globalThis.HTMLIFrameElement;
      else globalThis.HTMLIFrameElement = savedIfr;
      if (savedForm === undefined) delete globalThis.HTMLFormElement;
      else globalThis.HTMLFormElement = savedForm;
      if (savedHist === undefined) delete globalThis.history;
      else globalThis.history = savedHist;
    }
  }
});

test('v5.0.4 Adversarial Review Regressions: F-06 (CSP keyword stripping, multi-policy object-src none, streaming-abort dedup, 404 stale-blob clear, SPV object-src none, Shadow DOM, Gecko/WebKit identity, KeepAlive), F-03 modal focus, F-04 detached noreferrer', async () => {
  const fetchMod = await loadTsModule('web/src/sw/fetch_router.ts');
  const objMod = await loadTsModule('web/src/patch/object_embed_patch.ts');
  const navMod = await loadTsModule('web/src/patch/nav_patch.ts');
  const modalsMod = await loadTsModule('web/src/portal/ui/modals.ts');

  const swOrigin = 'https://sbx-adv.sandbox.example.net';
  const portalOrigin = 'https://portal.example.com';
  const backendOrigin = 'http://127.0.0.1:3009';

  // --- A. fetch_router.ts CSP keyword stripping & multi-policy cross-header object-src denial ---
  {
    // A1. default-src with script-only keywords MUST NOT copy invalid tokens ('strict-dynamic', 'nonce-*', 'unsafe-inline') into object-src/frame-src!
    const dirty = fetchMod.rewriteUpstreamCsp(
      "default-src 'self' 'unsafe-inline' 'unsafe-eval' 'nonce-abc123' 'strict-dynamic' https://cdn.example",
      { swOrigin, backendOrigin }
    );
    const objMatch = dirty.policy.match(/object-src\s+([^;]+)/);
    const frameMatch = dirty.policy.match(/frame-src\s+([^;]+)/);
    assert.ok(objMatch && objMatch[1].includes("'self'") && objMatch[1].includes('blob:'));
    assert.ok(frameMatch && frameMatch[1].includes("'self'") && frameMatch[1].includes('blob:'));
    for (const badTok of ["'strict-dynamic'", "'unsafe-inline'", "'unsafe-eval'", "'nonce-abc123'"]) {
      assert.equal(objMatch[1].includes(badTok), false, `synthesized object-src must strip ${badTok}: ${objMatch[1]}`);
      assert.equal(frameMatch[1].includes(badTok), false, `synthesized frame-src must strip ${badTok}: ${frameMatch[1]}`);
    }
    assert.ok(objMatch[1].includes('https://cdn.example'));

    // A2. Comma-separated dual policies where policy 2 has `object-src 'none'` MUST NOT widen policy 1's frame-src!
    const dualComma = fetchMod.rewriteUpstreamCsp("default-src 'self', object-src 'none'", {
      swOrigin,
      backendOrigin,
    });
    assert.equal(
      dualComma.policy.includes('frame-src'),
      false,
      `multi-policy object-src 'none' must suppress frame-src blob: widening: ${dualComma.policy}`
    );
    assert.equal(
      dualComma.policy.includes('blob:'),
      false,
      `multi-policy object-src 'none' must suppress object-src blob: synthesis: ${dualComma.policy}`
    );

    // A3. Multi-header CSP (header 1 `default-src 'self'`, header 2 `object-src 'none'`) MUST NOT widen header 1's frame-src!
    const multiHdr = fetchMod.buildSafeResponseHeaders(
      [
        { name: 'content-type', value: 'text/html; charset=utf-8' },
        { name: 'content-security-policy', value: "default-src 'self'" },
        { name: 'content-security-policy', value: "object-src 'none'" },
      ],
      { stripContentLength: true, frameAncestorsOrigin: portalOrigin, swOrigin, backendOrigin }
    );
    const combinedCsp = multiHdr.headers.get('content-security-policy') || '';
    assert.equal(
      /frame-src[^,;]*blob:/i.test(combinedCsp),
      false,
      `multi-header object-src 'none' must NOT widen sibling frame-src: ${combinedCsp}`
    );
  }

  // --- B. object_embed_patch.ts helpers: engine detection & CSP violation classification ---
  {
    assert.equal(objMod.needsBlinkObjectFallbackClone('Mozilla/5.0 Chrome/158.0.0.0 Safari/537.36'), true);
    assert.equal(objMod.needsBlinkObjectFallbackClone('Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/158.0.0.0 Safari/537.36'), true);
    assert.equal(objMod.needsBlinkObjectFallbackClone('Mozilla/5.0 Chrome/158.0.0.0 Edg/158.0.0.0'), true);
    assert.equal(objMod.needsBlinkObjectFallbackClone('Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/130.0.0.0 Mobile/15E148 Safari/604.1'), false);
    assert.equal(objMod.needsBlinkObjectFallbackClone('Mozilla/5.0 (X11; Linux x86_64; rv:159.0) Gecko/20100101 Firefox/159.0'), false);
    assert.equal(objMod.needsBlinkObjectFallbackClone('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15'), false);
    assert.equal(objMod.needsBlinkObjectFallbackClone(''), true);

    assert.equal(objMod.cspPolicyBlocksObjectBlob("frame-ancestors 'self' https://p.example; object-src blob: data:", 'https://sbx/a.svg'), false);
    assert.equal(objMod.cspPolicyBlocksObjectBlob("default-src 'self'; object-src 'none'", 'https://sbx/a.svg'), true);
    assert.equal(objMod.cspPolicyBlocksObjectBlob("default-src 'none'", 'https://sbx/a.svg'), true);
    assert.equal(objMod.cspPolicyBlocksObjectBlob("object-src 'self' blob:", 'https://sbx/a.svg'), false);
    assert.equal(objMod.cspPolicyBlocksObjectBlob('', 'blob'), true);
    assert.equal(objMod.cspPolicyBlocksObjectBlob('', 'blob:https://sbx/123'), true);
  }

  // --- C. object_embed_patch.ts runtime: streaming dedup/abort, 404/network error clear, KeepAlive re-attach, Shadow DOM, SPV object-src 'none', non-Blink identity ---
  {
    const savedLoc = globalThis.location;
    const savedDoc = globalThis.document;
    const savedWin = globalThis.window;
    const savedElem = globalThis.Element;
    const savedObjEl = globalThis.HTMLObjectElement;
    const savedEmbEl = globalThis.HTMLEmbedElement;
    const savedMO = globalThis.MutationObserver;
    const savedErr = console.error;
    const errLogs = [];
    console.error = (...args) => errLogs.push(args.join(' '));
    try {
      globalThis.location = new URL(`${swOrigin}/page`);
      const cfg = { nodeId: 'adv', portalOrigin, backendOrigin, initCookies: [] };

      const observedRoots = [];
      let moCallback = null;
      globalThis.MutationObserver = class FakeMO {
        constructor(cb) {
          moCallback = cb;
        }
        observe(root) {
          observedRoots.push(root);
        }
        disconnect() {}
      };

      class FakeElement {
        constructor(tag) {
          this.tagName = tag.toUpperCase();
          this.isConnected = true;
          this.parentNode = {
            replaceChild: (next, prev) => {
              this._replacedBy = next;
              prev.isConnected = false;
            },
          };
          this._attrs = new Map();
          this.shadowRoot = null;
        }
        getAttribute(n) {
          const k = n.toLowerCase();
          return this._attrs.has(k) ? this._attrs.get(k) : null;
        }
        setAttribute(n, v) {
          this._attrs.set(n.toLowerCase(), String(v));
        }
        removeAttribute(n) {
          this._attrs.delete(n.toLowerCase());
        }
        cloneNode() {
          const c = new this.constructor();
          for (const [k, v] of this._attrs) c._attrs.set(k, v);
          return c;
        }
        attachShadow() {
          const sr = {
            _nodes: [],
            querySelectorAll: () => sr._nodes,
          };
          this.shadowRoot = sr;
          return sr;
        }
      }
      class FakeObjectElement extends FakeElement {
        constructor() {
          super('object');
        }
        get data() {
          return this.getAttribute('data') || '';
        }
        set data(v) {
          this.setAttribute('data', v);
        }
      }
      class FakeEmbedElement extends FakeElement {
        constructor() {
          super('embed');
        }
        get src() {
          return this.getAttribute('src') || '';
        }
        set src(v) {
          this.setAttribute('src', v);
        }
      }
      globalThis.Element = FakeElement;
      globalThis.HTMLObjectElement = FakeObjectElement;
      globalThis.HTMLEmbedElement = FakeEmbedElement;

      const docListeners = {};
      const winListeners = {};
      globalThis.window = {
        addEventListener(ev, fn) {
          (winListeners[ev] ||= []).push(fn);
        },
        removeEventListener() {},
      };
      const docEls = [];
      globalThis.document = {
        baseURI: `${swOrigin}/page`,
        readyState: 'complete',
        documentElement: { nodeType: 1 },
        querySelectorAll(sel) {
          return sel.includes('object') ? docEls : [];
        },
        addEventListener(ev, fn) {
          (docListeners[ev] ||= []).push(fn);
        },
        removeEventListener(ev, fn) {
          if (docListeners[ev]) docListeners[ev] = docListeners[ev].filter((f) => f !== fn);
        },
      };

      const fetched = [];
      const revoked = [];
      let blobSeq = 0;
      let releaseSlowChunk = null;
      let slowStreamCancelled = false;

      const handle = objMod.installObjectEmbedPatch(cfg, {
        needsParserFallbackClone: false, // Gecko/WebKit non-clone mode
        maxBytes: 2048,
        maxTotalBytes: 8192,
        fetchImpl: async (url, init) => {
          const u = String(url);
          fetched.push(u);
          if (u.endsWith('/slow.svg')) {
            const s = new ReadableStream({
              start(c) {
                c.enqueue(new TextEncoder().encode('<svg/>'));
                releaseSlowChunk = () => {
                  try {
                    c.close();
                  } catch {
                    // ignore
                  }
                };
              },
              cancel() {
                slowStreamCancelled = true;
              },
            });
            return new Response(s, { status: 200, headers: { 'content-type': 'image/svg+xml' } });
          }
          if (u.endsWith('/good.svg') || u.endsWith('/shadow.svg')) {
            return new Response('<svg id="ok"/>', { status: 200, headers: { 'content-type': 'image/svg+xml' } });
          }
          if (u.endsWith('/404.svg')) {
            return new Response('missing', { status: 404 });
          }
          if (u.endsWith('/net-err.svg')) {
            throw new TypeError('network down');
          }
          if (u.endsWith('/pending-blocked.svg')) {
            return new Promise((_resolve, reject) => {
              init?.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
            });
          }
          return new Response('404', { status: 404 });
        },
        createObjectURL: () => `blob:${swOrigin}/b-${++blobSeq}`,
        revokeObjectURL: (u) => revoked.push(u),
      });

      // C1. Streaming deduplication + mid-stream abort cancellation:
      const slowObj = new FakeObjectElement();
      slowObj._attrs.set('data', '/slow.svg');
      docEls.push(slowObj);
      handle.scan(document);
      await new Promise((r) => setTimeout(r, 15));
      // Scanning again while body is mid-stream MUST NOT fire a duplicate fetch!
      handle.scan(document);
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(
        fetched.filter((u) => u.endsWith('/slow.svg')).length,
        1,
        'in-progress body read MUST NOT trigger duplicate fetch on re-scan'
      );
      // Removing mid-stream MUST cancel the underlying ReadableStream without logging an oversize error!
      slowObj.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [slowObj] }]);
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(slowStreamCancelled, true, 'disconnecting mid-stream MUST cancel body reader');
      assert.equal(errLogs.length, 0, `aborted stream must not log oversize error: ${errLogs}`);
      releaseSlowChunk?.();

      // C2. Non-Blink in-place update preserves identity, and good -> 404 / network-error transitions clear stale blob attr & revoke blob!
      const obj = new FakeObjectElement();
      obj._attrs.set('data', '/good.svg');
      docEls.splice(0, docEls.length, obj);
      handle.scan(document);
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(obj._replacedBy, undefined, 'non-Blink engine must update parser-inserted <object> in-place');
      const goodBlob = obj.getAttribute('data');
      assert.ok(goodBlob && goodBlob.startsWith('blob:'));

      // Transition to 404 -> MUST remove stale blob attribute and revoke old blob!
      obj.data = '/404.svg';
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(obj.getAttribute('data'), null, '404 transition MUST clear stale blob data attribute');
      assert.ok(revoked.includes(goodBlob), '404 transition MUST revoke previous blob URL');
      assert.equal(handle.getActiveBlobCount(), 0);
      assert.equal(handle.getLiveBlobBytes(), 0);

      // Load good again, then transition to network error -> MUST clear stale blob attr & revoke!
      obj.data = '/good.svg';
      await new Promise((r) => setTimeout(r, 20));
      const goodBlob2 = obj.getAttribute('data');
      assert.ok(goodBlob2 && goodBlob2.startsWith('blob:'));
      obj.data = '/net-err.svg';
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(obj.getAttribute('data'), null, 'network error transition MUST clear stale blob data attribute');
      assert.ok(revoked.includes(goodBlob2), 'network error transition MUST revoke previous blob URL');
      assert.equal(handle.getActiveBlobCount(), 0);
      assert.equal(handle.getLiveBlobBytes(), 0);

      // C3. KeepAlive detach + re-attach seamlessly revokes while detached and re-fetches on reconnect!
      obj.data = '/good.svg';
      await new Promise((r) => setTimeout(r, 20));
      const keepBlob1 = obj.getAttribute('data');
      assert.ok(keepBlob1 && keepBlob1.startsWith('blob:'));
      obj.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [obj] }]);
      await new Promise((r) => setTimeout(r, 15));
      assert.ok(revoked.includes(keepBlob1), 'detach must revoke blob');
      assert.equal(obj.getAttribute('data'), null, 'detach must clear dead blob attr');
      obj.isConnected = true;
      moCallback([{ type: 'childList', addedNodes: [obj], removedNodes: [] }]);
      await new Promise((r) => setTimeout(r, 20));
      const keepBlob2 = obj.getAttribute('data');
      assert.ok(keepBlob2 && keepBlob2.startsWith('blob:') && keepBlob2 !== keepBlob1, 're-attach must re-fetch fresh blob');

      // C4. Shadow DOM attachShadow observes ShadowRoot & host removal revokes internal blob!
      const host = new FakeElement('div');
      const sr = host.attachShadow({ mode: 'open' });
      assert.ok(observedRoots.includes(sr), 'attachShadow must register ShadowRoot on MutationObserver');
      const srObj = new FakeObjectElement();
      srObj._attrs.set('data', '/shadow.svg');
      sr._nodes.push(srObj);
      await new Promise((r) => setTimeout(r, 25));
      const srBlob = srObj.getAttribute('data');
      assert.ok(srBlob && srBlob.startsWith('blob:'), `Shadow DOM <object> must load via blob, got: ${srBlob}`);
      srObj.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [host] }]);
      await new Promise((r) => setTimeout(r, 15));
      assert.ok(revoked.includes(srBlob), 'removing Shadow DOM host must revoke inner <object> blob');

      // C5. Upstream CSP `object-src 'none'` SPV aborts in-flight fetch, revokes blobs, leaves parser attr untouched, and blocks further loads!
      const blkObj = new FakeObjectElement();
      blkObj._attrs.set('data', '/pending-blocked.svg');
      docEls.splice(0, docEls.length, blkObj);
      handle.scan(document);
      for (const fn of docListeners.securitypolicyviolation || []) {
        fn({
          effectiveDirective: 'object-src',
          violatedDirective: 'object-src',
          originalPolicy: "default-src 'self'; object-src 'none'",
          blockedURI: `${swOrigin}/pending-blocked.svg`,
        });
      }
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(blkObj.getAttribute('data'), '/pending-blocked.svg', 'parser-inserted blocked <object> stays untouched');
      assert.equal(handle.getActiveBlobCount(), 0, 'SPV object-src none must revoke all live blobs');
      const countBeforeSkipped = fetched.length;
      const skippedObj = new FakeObjectElement();
      skippedObj.data = '/good.svg';
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(fetched.length, countBeforeSkipped, 'after object-src none SPV, patch must not fetch new objects');

      handle.cleanupAll();
    } finally {
      console.error = savedErr;
      if (savedLoc === undefined) delete globalThis.location;
      else globalThis.location = savedLoc;
      if (savedDoc === undefined) delete globalThis.document;
      else globalThis.document = savedDoc;
      if (savedWin === undefined) delete globalThis.window;
      else globalThis.window = savedWin;
      if (savedElem === undefined) delete globalThis.Element;
      else globalThis.Element = savedElem;
      if (savedObjEl === undefined) delete globalThis.HTMLObjectElement;
      else globalThis.HTMLObjectElement = savedObjEl;
      if (savedEmbEl === undefined) delete globalThis.HTMLEmbedElement;
      else globalThis.HTMLEmbedElement = savedEmbEl;
      if (savedMO === undefined) delete globalThis.MutationObserver;
      else globalThis.MutationObserver = savedMO;
    }
  }

  // --- D. F-03 PortalModals.openOverlay focuses dialog/first focusable control for non-auth modals ---
  {
    const savedDoc = globalThis.document;
    const savedWin = globalThis.window;
    const savedHtmlEl = globalThis.HTMLElement;
    try {
      let focusedEl = null;
      class FakeEl {
        constructor(tag) {
          this.tagName = tag.toUpperCase();
          this.className = '';
          this.textContent = '';
          this.style = {};
          this.children = [];
          this.isConnected = true;
          this._attrs = new Map();
        }
        setAttribute(k, v) {
          this._attrs.set(k.toLowerCase(), String(v));
        }
        getAttribute(k) {
          return this._attrs.get(k.toLowerCase()) ?? null;
        }
        hasAttribute(k) {
          return this._attrs.has(k.toLowerCase());
        }
        appendChild(c) {
          this.children.push(c);
          return c;
        }
        append(...nodes) {
          for (const n of nodes) this.appendChild(n);
        }
        addEventListener() {}
        remove() {}
        focus() {
          focusedEl = this;
        }
        querySelector(sel) {
          if (sel.includes('button') || sel.includes('input')) {
            const walk = (n) => {
              if (n.tagName === 'INPUT' || n.tagName === 'SELECT' || n.tagName === 'BUTTON') return n;
              for (const ch of n.children || []) {
                const f = walk(ch);
                if (f) return f;
              }
              return null;
            };
            return walk(this);
          }
          return null;
        }
        querySelectorAll() {
          return [];
        }
      }
      globalThis.HTMLElement = FakeEl;
      globalThis.document = {
        activeElement: null,
        createElement: (tag) => new FakeEl(tag),
      };
      globalThis.window = {
        addEventListener() {},
        removeEventListener() {},
      };
      const host = new FakeEl('div');
      const mgr = new modalsMod.PortalModals(host);
      mgr.showSettingsModal(
        { customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false },
        () => {}
      );
      assert.ok(focusedEl !== null, 'F-03: non-auth Settings modal MUST move focus into the modal on open');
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

  // --- E. F-04 Detached named-frame `a.click()` with `rel="noreferrer"` awaits SW expectation before window.open ---
  {
    const savedLoc = globalThis.location;
    const savedDoc = globalThis.document;
    const savedWin = globalThis.window;
    const savedAnchor = globalThis.HTMLAnchorElement;
    const savedIfr = globalThis.HTMLIFrameElement;
    const savedForm = globalThis.HTMLFormElement;
    const savedHist = globalThis.history;
    try {
      const swMsgs = [];
      const opened = [];
      const nativeClicks = [];
      class FakeAnchor {
        constructor(attrs) {
          this.isConnected = false;
          this._attrs = new Map(Object.entries(attrs));
        }
        hasAttribute(k) {
          return this._attrs.has(k.toLowerCase());
        }
        getAttribute(k) {
          return this._attrs.get(k.toLowerCase()) ?? null;
        }
        setAttribute(k, v) {
          this._attrs.set(k.toLowerCase(), String(v));
        }
        click() {
          nativeClicks.push(true);
        }
      }
      globalThis.HTMLAnchorElement = FakeAnchor;
      delete globalThis.HTMLIFrameElement;
      delete globalThis.HTMLFormElement;
      globalThis.location = new URL(`${swOrigin}/page`);
      globalThis.document = {
        baseURI: `${swOrigin}/page`,
        title: '',
        addEventListener() {},
        querySelector: () => null,
      };
      const fakeTop = {};
      globalThis.window = {
        parent: fakeTop,
        top: fakeTop,
        open(u, tgt) {
          opened.push({ u, tgt });
          return null;
        },
        addEventListener() {},
      };
      globalThis.history = { pushState() {}, replaceState() {} };

      const fakeSwHandle = {
        getController: () => ({
          postMessage(msg, ports) {
            swMsgs.push(msg);
            if (ports?.[0]) {
              ports[0].postMessage({ ok: true });
            }
          },
        }),
        getReady: async () => ({ active: null }),
        addMessageListener() {},
      };
      navMod.installNavigationPatch(
        { nodeId: 'adv', portalOrigin, backendOrigin, initCookies: [] },
        fakeSwHandle
      );

      const aNamed = new FakeAnchor({
        href: `${backendOrigin}/pane`,
        target: 'contentPane',
        rel: 'noreferrer',
      });
      aNamed.click();
      await new Promise((r) => setTimeout(r, 25));
      assert.equal(nativeClicks.length, 0, 'noreferrer named-frame detached click must not bypass awaited SW expectation');
      assert.equal(swMsgs.length, 1);
      assert.equal(swMsgs[0].type, 'SW_EXPECT_CHILD_NAV');
      assert.equal(swMsgs[0].target, '/pane');
      assert.deepEqual(opened, [{ u: '/pane', tgt: 'contentPane' }]);
    } finally {
      if (savedLoc === undefined) delete globalThis.location;
      else globalThis.location = savedLoc;
      if (savedDoc === undefined) delete globalThis.document;
      else globalThis.document = savedDoc;
      if (savedWin === undefined) delete globalThis.window;
      else globalThis.window = savedWin;
      if (savedAnchor === undefined) delete globalThis.HTMLAnchorElement;
      else globalThis.HTMLAnchorElement = savedAnchor;
      if (savedIfr === undefined) delete globalThis.HTMLIFrameElement;
      else globalThis.HTMLIFrameElement = savedIfr;
      if (savedForm === undefined) delete globalThis.HTMLFormElement;
      else globalThis.HTMLFormElement = savedForm;
      if (savedHist === undefined) delete globalThis.history;
      else globalThis.history = savedHist;
    }
  }
});

test('v5.0.4 Round 2 Hardening: object_embed_patch Fail-Closed response validation (SOP/3xx/CSP/attachment/nosniff), closed & wrapped Shadow DOM lifecycle, Blink fallback-latch orthogonality, #fragment preservation & DOMContentLoaded dedup', async () => {
  const objMod = await loadTsModule('web/src/patch/object_embed_patch.ts');
  const swOrigin = 'https://sbx-r2.sandbox.example.net';
  const portalOrigin = 'https://portal.example.com';
  const backendOrigin = 'http://127.0.0.1:3015';
  const cfg = { nodeId: 'r2', portalOrigin, backendOrigin, initCookies: [] };

  const flush = async () => {
    for (let i = 0; i < 6; i++) {
      await new Promise((r) => setImmediate(r));
    }
  };

  // --- 1. Pure helper edge-case matrix (CSP, MIME, nosniff, response validation) ---
  {
    assert.equal(objMod.isActiveDocumentMime(''), true);
    assert.equal(objMod.isActiveDocumentMime('; charset=utf-8'), true);
    assert.equal(objMod.isActiveDocumentMime('text/html; charset=utf-8'), true);
    assert.equal(objMod.isActiveDocumentMime('TEXT/XML'), true);
    assert.equal(objMod.isActiveDocumentMime('application/xml'), true);
    assert.equal(objMod.isActiveDocumentMime('image/svg+xml'), true);
    assert.equal(objMod.isActiveDocumentMime('application/atom+xml; charset=utf-8'), true);
    assert.equal(objMod.isActiveDocumentMime('application/xhtml+xml'), true);
    // Round 3 Fail-Closed non-active MIME allowlist:
    assert.equal(objMod.isActiveDocumentMime('text/xsl'), true);
    assert.equal(objMod.isActiveDocumentMime('text/xsl; charset=utf-8'), true);
    assert.equal(objMod.isActiveDocumentMime('image/svg'), true);
    assert.equal(objMod.isActiveDocumentMime('image/svg-xml'), true);
    assert.equal(objMod.isActiveDocumentMime('multipart/mixed'), true);
    assert.equal(objMod.isActiveDocumentMime('multipart/x-mixed-replace; boundary=x'), true);
    assert.equal(objMod.isActiveDocumentMime('message/rfc822'), true);
    assert.equal(objMod.isActiveDocumentMime('unknown/unknown'), true);
    assert.equal(objMod.isActiveDocumentMime('application/unknown'), true);
    assert.equal(objMod.isActiveDocumentMime('*/*'), true);
    assert.equal(objMod.isActiveDocumentMime('audio/foo+xml'), true);
    assert.equal(objMod.isActiveDocumentMime('video/foo+xml'), true);
    assert.equal(objMod.isActiveDocumentMime('font/foo+xml'), true);
    assert.equal(objMod.isActiveDocumentMime('audio/*'), true);
    // Explicitly allowed safe non-active MIME types:
    for (const safeMime of [
      'application/pdf',
      'text/plain',
      'application/octet-stream',
      'image/png',
      'image/jpeg',
      'image/gif',
      'image/webp',
      'image/avif',
      'image/bmp',
      'image/x-icon',
      'image/vnd.microsoft.icon',
      'image/apng',
      'image/tiff',
      'audio/mpeg',
      'video/mp4',
      'font/woff2',
    ]) {
      assert.equal(objMod.isActiveDocumentMime(safeMime), false, `${safeMime} must be non-active`);
    }
    // Multi-header / comma-joined Content-Type (WHATWG Fetch §4.4 last-valid-wins) & malformed MIME:
    assert.equal(objMod.isActiveDocumentMime('image/png, text/html'), true);
    assert.equal(objMod.isActiveDocumentMime('application/pdf, image/svg+xml'), true);
    assert.equal(objMod.isActiveDocumentMime('image/svg+xml, bogus'), true);
    assert.equal(objMod.isActiveDocumentMime('image/png, bogus'), false);
    assert.equal(objMod.isActiveDocumentMime('bogus'), true);
    assert.equal(objMod.isActiveDocumentMime('text/plain; a="x, y"'), false);

    assert.equal(objMod.hasNosniffHeader('nosniff'), true);
    assert.equal(objMod.hasNosniffHeader('foo, NOSNIFF'), true);
    assert.equal(objMod.hasNosniffHeader('nosniff; extra'), true);
    assert.equal(objMod.hasNosniffHeader('nosniff-other'), false);
    assert.equal(objMod.hasNosniffHeader(''), false);

    // Round 3 Option A (Pure Fail-Closed) CSP helper checks:
    // ONLY empty CSP or directives within the explicit non-restrictive / gateway-only allowlist pass.
    assert.equal(objMod.cspRestrictsActiveObjectBlob('', 'https:'), false);
    assert.equal(objMod.cspRestrictsActiveObjectBlob(null, 'https:'), false);
    assert.equal(
      objMod.cspRestrictsActiveObjectBlob("frame-ancestors 'self' https://portal.example.com; object-src blob: data:", 'https:'),
      false
    );
    assert.equal(
      objMod.cspRestrictsActiveObjectBlob(
        "frame-ancestors 'self'; upgrade-insecure-requests; block-all-mixed-content; report-uri /csp; report-to grp",
        'https:'
      ),
      false
    );
    assert.equal(objMod.cspRestrictsActiveObjectBlob('object-src blob: data:', 'https:'), false);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('frame-ancestors *', 'https:'), false);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('frame-ancestors https:', 'https:'), false);
    assert.equal(objMod.cspRestrictsActiveObjectBlob(`frame-ancestors ${swOrigin}`, 'https:', swOrigin), false);
    // Restrictive frame-ancestors on active documents MUST reject Fail-Closed:
    assert.equal(objMod.cspRestrictsActiveObjectBlob("frame-ancestors 'none'", 'https:', swOrigin), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('frame-ancestors ;', 'https:', swOrigin), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('frame-ancestors https://other.example', 'https:', swOrigin), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("frame-ancestors 'none' 'self'", 'https:', swOrigin), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('frame-ancestors https:', 'http:', 'http://localhost:8080'), true);
    // Every restrictive directive on an active-document response MUST reject Fail-Closed:
    assert.equal(objMod.cspRestrictsActiveObjectBlob("default-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('default-src *', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('default-src https:', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('default-src http:', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('default-src https:', 'http:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self' 'unsafe-inline'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src-attr 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("require-trusted-types-for 'script'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('trusted-types default', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("base-uri 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("form-action 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("connect-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("img-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("style-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("object-src 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('object-src blob:', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('object-src data: blob:', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("object-src blob: data: 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('sandbox', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('sandbox allow-scripts allow-same-origin', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("default-src 'self', sandbox", 'https:'), true);
    assert.equal(
      objMod.cspRestrictsActiveObjectBlob("frame-ancestors 'self' https://portal.example; object-src blob: data:, script-src 'self'", 'https:'),
      true
    );
    assert.equal(objMod.cspRestrictsActiveObjectBlob("default-src 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('script-src ;', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("default-src 'self'; script-src 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'; script-src-elem 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'none'; script-src-elem 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("default-src 'none'; script-src-elem 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'; script-src-attr 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'; script-src-attr 'unsafe-inline'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'; script-src-attr 'unsafe-inline' 'sha256-abc'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'none' 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src foo\u00a0'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("frame-ancestors\u00a0'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'none'; script-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'; script-src 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self' 'strict-dynamic' 'nonce-abc123'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self' 'sha256-deadbeef'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self' 'sha384-deadbeef'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self' 'sha512-deadbeef'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('script-src https://cdn.example', 'https:'), true);
    // P3: cspPolicyBlocksObjectBlob uses ASCII whitespace tokenization only:
    assert.equal(objMod.cspPolicyBlocksObjectBlob('object-src\u00a0blob:', 'https://sbx/a.svg'), false);
    assert.equal(objMod.cspPolicyBlocksObjectBlob('object-src foo\u00a0blob:', 'https://sbx/a.svg'), true);

    // Defense-in-depth response type / URL checks
    const corsResp = { ok: true, type: 'cors', url: `${swOrigin}/a.svg`, headers: new Headers({ 'content-type': 'image/svg+xml' }) };
    assert.equal(objMod.validateObjectEmbedResponse(corsResp, swOrigin, '').ok, false);
    const crossUrlResp = { ok: true, type: 'basic', url: 'https://evil.example/a.svg', headers: new Headers({ 'content-type': 'image/svg+xml' }) };
    assert.equal(objMod.validateObjectEmbedResponse(crossUrlResp, swOrigin, '').ok, false);
    const internalGwResp = { ok: true, type: 'basic', url: `${swOrigin}/__p2p_gw__/boot.js`, headers: new Headers({ 'content-type': 'text/javascript' }) };
    assert.equal(objMod.validateObjectEmbedResponse(internalGwResp, swOrigin, '').ok, false);
    const internalGwRootResp = { ok: true, type: 'basic', url: `${swOrigin}/__p2p_gw__`, headers: new Headers({ 'content-type': 'text/html' }) };
    assert.equal(objMod.validateObjectEmbedResponse(internalGwRootResp, swOrigin, '').ok, false);
    // Multi-header Content-Type bypass attempts (real Chrome XSS vectors) + malformed/non-ASCII/tab Content-Type:
    const dualCtSandboxResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/dual.html`,
      headers: new Headers([
        ['content-type', 'image/png'],
        ['content-type', 'text/html'],
        ['content-security-policy', 'sandbox'],
      ]),
    };
    assert.equal(objMod.validateObjectEmbedResponse(dualCtSandboxResp, swOrigin, '').ok, false);
    const unclosedQuoteDualCtResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/unclosed.html`,
      headers: new Headers([
        ['content-type', 'text/plain; a="unclosed'],
        ['content-type', 'text/html'],
        ['content-security-policy', 'sandbox'],
      ]),
    };
    assert.equal(objMod.validateObjectEmbedResponse(unclosedQuoteDualCtResp, swOrigin, '').ok, false);
    const bogusCtNosniffResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/bogus`,
      headers: new Headers({ 'content-type': 'bogus', 'x-content-type-options': 'nosniff' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(bogusCtNosniffResp, swOrigin, '').ok, false);
    const bogusCtSandboxResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/bogus2`,
      headers: new Headers({ 'content-type': 'bogus', 'content-security-policy': 'sandbox' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(bogusCtSandboxResp, swOrigin, '').ok, false);
    const nonAsciiCtResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/latin1.txt`,
      headers: new Headers({ 'content-type': 'text/plain; a=\u00ff', 'x-content-type-options': 'nosniff' }),
    };
    const nonAsciiVal = objMod.validateObjectEmbedResponse(nonAsciiCtResp, swOrigin, '');
    assert.deepEqual(nonAsciiVal, { ok: true, effectiveMime: 'text/plain' });
    assert.equal(new Blob(['x'], { type: nonAsciiVal.effectiveMime }).type, 'text/plain');
    const tabCtResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/tab.txt`,
      headers: new Headers({ 'content-type': 'text/plain;\tcharset=utf-8', 'x-content-type-options': 'nosniff' }),
    };
    const tabVal = objMod.validateObjectEmbedResponse(tabCtResp, swOrigin, '');
    assert.deepEqual(tabVal, { ok: true, effectiveMime: 'text/plain; charset=utf-8' });
    assert.equal(new Blob(['x'], { type: tabVal.effectiveMime }).type, 'text/plain; charset=utf-8');
    // RFC 6266 §4.2 Content-Disposition bypass attempts (duplicate attachment, inline+attachment, unknown type, unclosed quote):
    const dupAttachResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/dup.svg`,
      headers: new Headers([
        ['content-type', 'image/svg+xml'],
        ['content-disposition', 'attachment'],
        ['content-disposition', 'attachment'],
      ]),
    };
    assert.equal(objMod.validateObjectEmbedResponse(dupAttachResp, swOrigin, '').ok, false);
    const mixedCdResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/mix.svg`,
      headers: new Headers([
        ['content-type', 'image/svg+xml'],
        ['content-disposition', 'inline'],
        ['content-disposition', 'attachment'],
      ]),
    };
    assert.equal(objMod.validateObjectEmbedResponse(mixedCdResp, swOrigin, '').ok, false);
    const unknownCdResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/unk.svg`,
      headers: new Headers({ 'content-type': 'image/svg+xml', 'content-disposition': 'download; filename="x.svg"' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(unknownCdResp, swOrigin, '').ok, false);
    const paramOnlyCdResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/param.svg`,
      headers: new Headers({ 'content-type': 'image/svg+xml', 'content-disposition': 'filename="x.svg"' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(paramOnlyCdResp, swOrigin, '').ok, false);
    const validInlineCommaCdResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/ok.svg`,
      headers: new Headers({ 'content-type': 'image/svg+xml', 'content-disposition': 'inline; filename="report, 2026.svg"' }),
    };
    assert.deepEqual(objMod.validateObjectEmbedResponse(validInlineCommaCdResp, swOrigin, ''), { ok: true, effectiveMime: 'image/svg+xml' });
    // A3-03: Strict Fail-Closed allowlist rejects empty Content-Type sniffing (never falls back to
    // empty MIME or active document fallbackType), while non-active PDF fallbackType IS adopted:
    const emptyCtResp = { ok: true, type: 'basic', url: `${swOrigin}/raw`, headers: new Headers() };
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, ''), { ok: false });
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, 'text/html'), { ok: false });
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, 'image/svg+xml'), { ok: false });
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, 'text/xsl'), { ok: false });
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, 'application/pdf, text/html'), { ok: false });
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, 'application/pdf'), { ok: true, effectiveMime: 'application/pdf' });
    // Round 3: text/xsl + CSP sandbox MUST reject both directly and via empty-CT fallbackType:
    const xslSandboxResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/evil.xsl`,
      headers: new Headers({ 'content-type': 'text/xsl; charset=utf-8', 'content-security-policy': 'sandbox' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(xslSandboxResp, swOrigin, '').ok, false);
    const emptyCtXslSandboxResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/empty-xsl`,
      headers: new Headers({ 'content-security-policy': 'sandbox' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(emptyCtXslSandboxResp, swOrigin, 'text/xsl').ok, false);
    // Non-active PDF with restrictive CSP remains allowed
    const pdfRestrictedResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/doc.pdf`,
      headers: new Headers({ 'content-type': 'application/pdf', 'content-security-policy': "default-src 'none'" }),
    };
    assert.deepEqual(objMod.validateObjectEmbedResponse(pdfRestrictedResp, swOrigin, ''), { ok: true, effectiveMime: 'application/pdf' });

    // Round 3 End-to-End SW buildSafeResponseHeaders -> validateObjectEmbedResponse checks:
    // 1. Duplicate Content-Disposition: [attachment; filename="evil.svg", inline] and [attachment, ""] MUST fail closed!
    {
      const builtAttachInline = fetchMod.buildSafeResponseHeaders(
        [
          { name: 'content-type', value: 'image/svg+xml' },
          { name: 'content-disposition', value: 'attachment; filename="evil.svg"' },
          { name: 'content-disposition', value: 'inline' },
        ],
        { stripContentLength: false, swOrigin, backendOrigin }
      );
      assert.equal(builtAttachInline.headers.get('content-disposition'), 'attachment; filename="evil.svg"');
      assert.equal(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/cd1.svg`, headers: builtAttachInline.headers },
          swOrigin,
          ''
        ).ok,
        false
      );

      const builtAttachEmpty = fetchMod.buildSafeResponseHeaders(
        [
          { name: 'content-type', value: 'image/svg+xml' },
          { name: 'content-disposition', value: 'attachment' },
          { name: 'content-disposition', value: '' },
        ],
        { stripContentLength: false, swOrigin, backendOrigin }
      );
      assert.equal(builtAttachEmpty.headers.get('content-disposition'), 'attachment');
      assert.equal(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/cd2.svg`, headers: builtAttachEmpty.headers },
          swOrigin,
          ''
        ).ok,
        false
      );

      // Additional conflicting/malformed Content-Disposition duplicates fail closed to attachment:
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(['inline; filename="a.svg"', 'inline; filename="b.svg"']),
        'attachment'
      );
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['inline', '']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['download; filename="x.svg"', 'inline']), 'attachment');
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(['attachment; filename="evil.svg", inline']),
        'attachment; filename="evil.svg"'
      );
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['inline; filename="unclosed']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['inline', 'inline']), 'inline');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['inline', 'INLINE']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['filename="x.html"']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['; filename="x.html"']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['foobar']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['form-data; name="a"']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['']), '');

      // P1: OWS tab (0x09) + non-ASCII in Content-Disposition MUST normalize \t -> ' ' (NEVER '_'),
      //     and escaped quotes inside quoted filename="..." MUST NOT emit unbalanced quotes!
      assert.equal(
        fetchMod.sanitizeContentDisposition('attachment\t; filename="aé.html"'),
        'attachment ; filename="a.html"; filename*=UTF-8\'\'a%C3%A9.html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(['attachment\t; filename="aé.html"']),
        'attachment ; filename="a.html"; filename*=UTF-8\'\'a%C3%A9.html'
      );
      assert.equal(
        fetchMod.isAttachmentContentDisposition(fetchMod.sanitizeContentDisposition('attachment\t; filename="aé.html"')),
        true
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition('inline\t; filename="aé.html"'),
        'inline ; filename="a.html"; filename*=UTF-8\'\'a%C3%A9.html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(['inline\t; filename="aé.html"']),
        'inline ; filename="a.html"; filename*=UTF-8\'\'a%C3%A9.html'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition('attachment\t; x="é"'),
        'attachment ; x="_"'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(['attachment\t; x="é"']),
        'attachment ; x="_"'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition("attachment\t; filename*=UTF-8''é.html"),
        'attachment ; filename="download.html"; filename*=UTF-8\'\'%C3%A9.html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(["attachment\t; filename*=UTF-8''é.html"]),
        'attachment ; filename="download.html"; filename*=UTF-8\'\'%C3%A9.html'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition('inline; filename="a\\"é.html"'),
        'inline; filename="a.html"; filename*=UTF-8\'\'a%22%C3%A9.html'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition('attachment; filename="a\\\\b\\"é.html"'),
        'attachment; filename="a_b.html"; filename*=UTF-8\'\'a%5Cb%22%C3%A9.html'
      );
      // Quote-aware Content-Disposition parameter parsing: `; filename=` / `; filename*=` inside
      // another parameter's quoted value MUST NEVER unbalance quotes, shadow real `filename=`,
      // suppress `filename*=`, or skip Safari/WebKit ASCII `filename="..."` fallback!
      assert.equal(
        fetchMod.sanitizeContentDisposition('inline; note="x; filename=\\"é\\""'),
        'inline; note="x; filename=\\"_\\""'
      );
      assert.equal(
        objMod.validateObjectEmbedResponse(
          {
            ok: true,
            type: 'basic',
            url: `${swOrigin}/inline-note.svg`,
            headers: new Headers({
              'content-type': 'image/svg+xml',
              'content-disposition': fetchMod.resolveEffectiveContentDisposition([
                'inline; note="x; filename=\\"é\\""',
              ]),
            }),
          },
          swOrigin,
          ''
        ).ok,
        true,
        'inline with quoted note containing ; filename="é" MUST stay balanced and pass object validation for image/svg+xml'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition('attachment; note="x; filename=\\"a.html\\""; filename="é.html"'),
        'attachment; note="x; filename=\\"a.html\\""; filename="download.html"; filename*=UTF-8\'\'%C3%A9.html'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition("attachment; note=\"x; filename*=UTF-8''y\"; filename=\"é.html\""),
        "attachment; note=\"x; filename*=UTF-8''y\"; filename=\"download.html\"; filename*=UTF-8''%C3%A9.html"
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition("attachment; note=\"x; filename=y\"; filename*=UTF-8''%E4%B8%AD%E6%96%87.txt"),
        "attachment; note=\"x; filename=y\"; filename=\"download.txt\"; filename*=UTF-8''%E4%B8%AD%E6%96%87.txt"
      );
      assert.equal(
        fetchMod.buildDownloadContentDisposition('inline; note="x; filename=y"', '', '/report.pdf'),
        'attachment; filename="report.pdf"'
      );
      assert.equal(
        fetchMod.isAttachmentContentDisposition('attachment\u00a0; filename="a.html"'),
        false,
        'NBSP after attachment MUST NOT match ASCII OWS attachment disposition'
      );

      // 2. Duplicate Content-Type: [image/png, bogus] and [image/png, */*] -> image/png (NEVER empty/sniffable!),
      //    and [image/png, text/html] + CSP -> text/html so active/CSP checks run and reject!
      const builtPngBogus = fetchMod.buildSafeResponseHeaders(
        [
          { name: 'content-type', value: 'image/png' },
          { name: 'content-type', value: 'bogus' },
        ],
        { stripContentLength: false, swOrigin, backendOrigin }
      );
      assert.equal(builtPngBogus.headers.get('content-type'), 'image/png');
      assert.deepEqual(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/png-bogus`, headers: builtPngBogus.headers },
          swOrigin,
          ''
        ),
        { ok: true, effectiveMime: 'image/png' }
      );

      const builtPngStar = fetchMod.buildSafeResponseHeaders(
        [
          { name: 'content-type', value: 'image/png' },
          { name: 'content-type', value: '*/*' },
        ],
        { stripContentLength: false, swOrigin, backendOrigin }
      );
      assert.equal(builtPngStar.headers.get('content-type'), 'image/png');
      assert.deepEqual(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/png-star`, headers: builtPngStar.headers },
          swOrigin,
          ''
        ),
        { ok: true, effectiveMime: 'image/png' }
      );

      // Bare `*/*` + nosniff MUST fail closed (WHATWG Fetch §4.6 skips `*/*` as non-concrete MIME):
      assert.equal(
        objMod.validateObjectEmbedResponse(
          {
            ok: true,
            type: 'basic',
            url: `${swOrigin}/star-nosniff`,
            headers: new Headers({ 'content-type': '*/*', 'x-content-type-options': 'nosniff' }),
          },
          swOrigin,
          ''
        ).ok,
        false
      );

      // Active SVG with `frame-ancestors 'none'` MUST reject Fail-Closed:
      assert.equal(
        objMod.validateObjectEmbedResponse(
          {
            ok: true,
            type: 'basic',
            url: `${swOrigin}/fa-none.svg`,
            headers: new Headers({
              'content-type': 'image/svg+xml',
              'content-security-policy': "frame-ancestors 'none'",
            }),
          },
          swOrigin,
          ''
        ).ok,
        false
      );

      const builtPngHtmlSandbox = fetchMod.buildSafeResponseHeaders(
        [
          { name: 'content-type', value: 'image/png' },
          { name: 'content-type', value: 'text/html' },
          { name: 'content-security-policy', value: 'sandbox' },
        ],
        { stripContentLength: false, rewriteCsp: true, frameAncestorsOrigin: portalOrigin, swOrigin, backendOrigin }
      );
      assert.equal(builtPngHtmlSandbox.headers.get('content-type'), 'text/html');
      assert.equal(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/png-html`, headers: builtPngHtmlSandbox.headers },
          swOrigin,
          ''
        ).ok,
        false
      );

      // A3-03: Strict Fail-Closed allowlist rejects ALL active non-SVG documents (including plain text/html,
      // application/xhtml+xml, text/xml) so unpatched scripts can NEVER execute in a same-origin blob: <object>!
      const builtPlainHtml = fetchMod.buildSafeResponseHeaders(
        [{ name: 'content-type', value: 'text/html; charset=utf-8' }],
        { stripContentLength: false, rewriteCsp: false, swOrigin, backendOrigin }
      );
      assert.deepEqual(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/plain.html`, headers: builtPlainHtml.headers },
          swOrigin,
          ''
        ),
        { ok: false }
      );

      // WHATWG Fetch §4.6 header folding & quote-aware parameter parsing:
      // - Unclosed quote swallows subsequent comma/header (matches Chromium: never promotes image/png -> text/html)
      // - `*/*` is ignored across duplicates (`['text/html', '*/*']` -> `'text/html'`)
      // - Per-part quote balance preserves valid params on earlier parts (`text/html; charset=utf-16be, bogus; a="unclosed`)
      // - Quoted `; charset=...` inside another param is never carried over or mistaken for an HTTP charset!
      assert.equal(fetchMod.resolveEffectiveContentType(['image/png; foo="a, text/html']), 'image/png');
      assert.equal(fetchMod.resolveEffectiveContentType(['image/png; foo="unclosed', 'text/html']), 'image/png');
      assert.equal(fetchMod.resolveEffectiveContentType(['text/html; foo="unclosed', 'image/png']), 'text/html');
      assert.equal(fetchMod.resolveEffectiveContentType(['text/plain; a="unclosed', 'text/html']), 'text/plain');
      assert.equal(fetchMod.resolveEffectiveContentType(['text/html', '*/*']), 'text/html');
      assert.equal(fetchMod.resolveEffectiveContentType(['image/png', '*/*']), 'image/png');
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=utf-16be, bogus; a="unclosed']),
        'text/html; charset=utf-16be'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; foo="a; charset=utf-7 ; b"', 'text/html']),
        'text/html'
      );
      assert.equal(
        fetchMod.isInjectableHtmlContentType('text/html; foo="a; charset=utf-16be"'),
        true
      );
      assert.equal(
        fetchMod.hasExplicitHttpCharset('text/html; foo="a; charset=utf-8"'),
        false
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=utf-16be', 'text/html']),
        'text/html; charset=utf-16be'
      );
      assert.equal(
        fetchMod.isInjectableHtmlContentType(
          fetchMod.resolveEffectiveContentType(['text/html; charset=utf-16be', 'text/html']) || ''
        ),
        false
      );

      // Round 4 P1 unified charset latching & text/html canonicalization (/v1-/v12):
      const httpHeadersMod = await loadTsModule('web/src/shared/http_headers.ts');
      const ctVectors = [
        // v1: space after '=' before quoted value must not expose inner '; charset=utf-16be'
        {
          id: 'v1',
          headers: ['text/html; foo= "a; charset=utf-16be; b"'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v2: space after '=' before quoted charset value must extract utf-16be and canonicalize
        {
          id: 'v2',
          headers: ['text/html; charset= "utf-16be"'],
          expectedCt: 'text/html; charset=utf-16be',
          injectable: false,
          explicitCharset: true,
        },
        // v3: quoted empty charset="" latches empty and blocks later charset=utf-16be
        {
          id: 'v3',
          headers: ['text/html; charset=""; charset=utf-16be'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v4: non-empty invalid token charset=a/b latches empty and blocks later charset=utf-16be
        {
          id: 'v4',
          headers: ['text/html; charset=a/b; charset=utf-16be'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v5: second header charset="" clears earlier charset=utf-16be (no inheritance)
        {
          id: 'v5',
          headers: ['text/html; charset=utf-16be', 'text/html; charset=""'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v6: second header charset=a/b clears earlier charset=utf-16be (no inheritance)
        {
          id: 'v6',
          headers: ['text/html; charset=utf-16be', 'text/html; charset=a/b'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v7: third header plain text/html after charset="" must NEVER re-inherit stale utf-16be
        {
          id: 'v7',
          headers: ['text/html; charset=utf-16be', 'text/html; charset=""', 'text/html'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v8: bare unquoted empty charset=; does NOT latch, so later charset=utf-16be wins
        {
          id: 'v8',
          headers: ['text/html; charset=; charset=utf-16be'],
          expectedCt: 'text/html; charset=utf-16be',
          injectable: false,
          explicitCharset: true,
        },
        // v9: escaped quote inside foo="a\"b; charset=utf-16be" stays inside foo; canonical 'text/html'
        {
          id: 'v9',
          headers: ['text/html; foo="a\\"b; charset=utf-16be"'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v10: space before '=' (`charset = utf-16be`) is invalid param name; canonical 'text/html'
        {
          id: 'v10',
          headers: ['text/html; charset = utf-16be'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v11: valid charset before trailing unclosed quote preserves utf-16be
        {
          id: 'v11',
          headers: ['text/html; charset=utf-16be; foo="unclosed'],
          expectedCt: 'text/html; charset=utf-16be',
          injectable: false,
          explicitCharset: true,
        },
        // v12a: unclosed quoted charset still extracts utf-16be
        {
          id: 'v12a',
          headers: ['text/html; charset="utf-16be'],
          expectedCt: 'text/html; charset=utf-16be',
          injectable: false,
          explicitCharset: true,
        },
        // v12b: unclosed quote in earlier param consumes '; charset=utf-16be' to EOF -> 'text/html'
        {
          id: 'v12b',
          headers: ['text/html; foo="unclosed; charset=utf-16be'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
      ];
      for (const tc of ctVectors) {
        const resolved = fetchMod.resolveEffectiveContentType(tc.headers);
        assert.equal(resolved, tc.expectedCt, `${tc.id}: resolveEffectiveContentType mismatch`);
        assert.equal(
          fetchMod.isInjectableHtmlContentType(resolved || ''),
          tc.injectable,
          `${tc.id}: isInjectableHtmlContentType mismatch`
        );
        assert.equal(
          fetchMod.hasExplicitHttpCharset(resolved || ''),
          tc.explicitCharset,
          `${tc.id}: hasExplicitHttpCharset mismatch`
        );
        const parsed = httpHeadersMod.parseEffectiveMime(tc.headers.join(', '));
        assert.equal(parsed.valid, true, `${tc.id}: parseEffectiveMime valid`);
        assert.equal(parsed.essence, 'text/html', `${tc.id}: parseEffectiveMime essence`);
        assert.equal(parsed.normalized, tc.expectedCt, `${tc.id}: parseEffectiveMime normalized`);
      }
      // Unclosed text/html keeps balanced=false in parseEffectiveMime so CSP gate still fires:
      assert.equal(
        httpHeadersMod.parseEffectiveMime('text/html; charset=utf-16be; foo="unclosed').balanced,
        false
      );
      // Non-text/html keeps rawParams and respects charset latching without re-inheriting stale charset:
      assert.equal(
        fetchMod.resolveEffectiveContentType(['multipart/form-data; boundary=abc']),
        'multipart/form-data; boundary=abc'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType([
          'text/plain; charset=utf-16be',
          'text/plain; charset=""',
          'text/plain',
        ]),
        'text/plain'
      );
      assert.equal(
        httpHeadersMod.parseEffectiveMime('text/plain; charset=utf-16be, text/plain; charset="", text/plain')
          .normalized,
        'text/plain'
      );
      assert.equal(
        httpHeadersMod.parseEffectiveMime('text/plain; charset=utf-16be, text/plain; charset=a/b')
          .normalized,
        'text/plain; charset=a/b'
      );
      assert.equal(
        httpHeadersMod.parseEffectiveMime('text/plain; charset=utf-16be, text/plain; charset=')
          .normalized,
        'text/plain; charset=; charset=utf-16be'
      );
      // Escaped backslashes before closing quotes, quoted/unquoted whitespace, NBSP, and
      // non-text/html unbalanced tails MUST honor charset latching consistently:
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; foo="a\\\\"; charset=utf-16be']),
        'text/html; charset=utf-16be'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; foo="a\\\\\\"b; charset=utf-16be"']),
        'text/html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; foo="a\\\\", text/plain']),
        'text/plain'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=" utf-16be "']),
        'text/html; charset=utf-16be'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=utf-16be', 'text/html; charset=" "']),
        'text/html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=   ; charset=utf-16be']),
        'text/html; charset=utf-16be'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=\u00a0"utf-16be"']),
        'text/html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=utf-16be\u00a0']),
        'text/html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType([
          'text/plain; charset=utf-16be',
          'text/plain; charset=""; foo="unclosed',
        ]),
        'text/plain'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType([
          'text/plain; charset=utf-16be',
          'text/plain; charset=utf-8; foo="unclosed',
        ]),
        'text/plain; charset=utf-8'
      );
      assert.equal(
        httpHeadersMod.parseEffectiveMime(
          'text/plain; charset=utf-16be, text/plain; charset=""; foo="unclosed'
        ).normalized,
        'text/plain'
      );
      assert.equal(
        httpHeadersMod.parseEffectiveMime(
          'text/plain; charset=utf-16be, text/plain; charset=utf-8; foo="unclosed'
        ).normalized,
        'text/plain; charset=utf-8'
      );
      // P1 fallback: when lastValid === null, NEVER return values[values.length - 1] verbatim
      // when quotes are unbalanced or combined contains commas (multi-header or comma-bearing invalid value).
      assert.equal(
        fetchMod.resolveEffectiveContentType(['bogus; a="unclosed', 'image/png, text/html']),
        ''
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['*/*; a="unclosed', 'image/png, text/html']),
        ''
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['bogus; a="unclosed', 'text/html; charset= "utf-16be"']),
        ''
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['*/*; a="unclosed', 'text/html; charset= "utf-16be"']),
        ''
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['bogus; a="unclosed', 'image/png; b="closed']),
        ''
      );
      assert.equal(fetchMod.resolveEffectiveContentType(['bogus', 'invalid']), '');
      assert.equal(fetchMod.resolveEffectiveContentType(['bogus; a="x, y"']), '');
      assert.equal(fetchMod.resolveEffectiveContentType(['bogus']), 'bogus');
      assert.equal(fetchMod.resolveEffectiveContentType(['*/*']), '*/*');
      assert.equal(fetchMod.resolveEffectiveContentType([]), null);

      // P2/P3: U+00A0 NBSP MUST NOT be split or rewritten into live ASCII 0x20 CSP tokens!
      {
        const nbspTok = fetchMod.rewriteUpstreamCsp("script-src 'none'\u00a0'unsafe-inline'", {
          swOrigin,
        });
        assert.ok(
          nbspTok.policy.includes("'none'\u00a0'unsafe-inline'"),
          `NBSP inside token MUST stay intact, got: ${nbspTok.policy}`
        );
        assert.equal(
          nbspTok.policy.includes(" 'unsafe-inline'"),
          false,
          `NBSP MUST NOT be rewritten into live ASCII-space 'unsafe-inline', got: ${nbspTok.policy}`
        );

        const nbspDir = fetchMod.rewriteUpstreamCsp("default-src 'self'; script-src\u00a0'unsafe-inline'", {
          swOrigin,
        });
        assert.ok(
          nbspDir.policy.includes("script-src\u00a0'unsafe-inline'"),
          `NBSP in unknown directive name MUST stay intact, got: ${nbspDir.policy}`
        );
        assert.equal(
          nbspDir.policy.includes("script-src 'unsafe-inline'"),
          false,
          `NBSP MUST NOT split unknown directive into live script-src 'unsafe-inline', got: ${nbspDir.policy}`
        );

        const nbspObj = fetchMod.rewriteUpstreamCsp("default-src 'self'; object-src 'self'\u00a0blob:", {
          swOrigin,
        });
        assert.ok(
          nbspObj.policy.includes("object-src 'self'\u00a0blob:"),
          `NBSP object-src token MUST stay unsplit, got: ${nbspObj.policy}`
        );
        assert.equal(
          nbspObj.policy.includes(' blob:'),
          false,
          `NBSP-joined object-src MUST NOT trigger blob: synthesis, got: ${nbspObj.policy}`
        );

        assert.equal(fetchMod.hasSandboxCspDirective('sandbox\u00a0allow-scripts'), false);
        assert.deepEqual(fetchMod.analyzeSandboxCsp(['sandbox allow-scripts\u00a0allow-same-origin']), {
          hasSandbox: true,
          blocksSameOriginScripts: true,
          blocksSubframes: false,
        });

        const builtNbspSandbox = fetchMod.buildSafeResponseHeaders(
          [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            {
              name: 'content-security-policy',
              value: "sandbox; frame-ancestors 'self'; script-src\u00a0'unsafe-inline'",
            },
          ],
          { stripContentLength: false, rewriteCsp: true, swOrigin, backendOrigin }
        );
        const cspOut = builtNbspSandbox.headers.get('content-security-policy') || '';
        assert.equal(
          cspOut.includes("script-src 'unsafe-inline'"),
          false,
          `stripFrameAncestorsFromSandboxCsp MUST NOT split NBSP into ASCII space, got: ${cspOut}`
        );
        assert.equal(
          cspOut.includes("script-src\u00c2\u00a0'unsafe-inline'"),
          true,
          `NBSP ByteString MUST be encoded exactly once (no UTF-8 doubling), got: ${cspOut}`
        );
        assert.equal(cspOut.includes('frame-ancestors'), false);

        // Non-sandbox rewrite path MUST also keep valid UTF-8 ByteString 0xC2 0xA0 (never lowercase 0xC2 -> 0xE2!):
        const builtNbspRewrite = fetchMod.buildSafeResponseHeaders(
          [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            {
              name: 'content-security-policy',
              value: "default-src 'none'; script-src\u00a0'unsafe-inline'",
            },
          ],
          { stripContentLength: false, rewriteCsp: true, swOrigin, backendOrigin }
        );
        const nbspRewriteOut = builtNbspRewrite.headers.get('content-security-policy') || '';
        assert.equal(
          nbspRewriteOut.includes("script-src\u00c2\u00a0'unsafe-inline'"),
          true,
          `rewriteUpstreamCsp + sanitizeResponseHeaderValue MUST emit valid UTF-8 ByteString 0xC2 0xA0, got: ${nbspRewriteOut}`
        );
        assert.equal(
          nbspRewriteOut.includes("script-src 'unsafe-inline'"),
          false,
          `NBSP in rewritten CSP MUST NOT become live ASCII space, got: ${nbspRewriteOut}`
        );

        // Pre-sanitization parity: control chars in CSP MUST be sanitized BEFORE analysis/rewriting
        // so \x0c (FF) cannot become ASCII 0x20 and \x0b (VT) cannot smuggle sandbox / frame-ancestors!
        const builtFfCsp = fetchMod.buildSafeResponseHeaders(
          [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            {
              name: 'content-security-policy',
              value: "default-src 'none'; script-src\x0c'unsafe-inline'",
            },
          ],
          { stripContentLength: false, rewriteCsp: true, swOrigin, backendOrigin }
        );
        const ffOut = builtFfCsp.headers.get('content-security-policy') || '';
        assert.equal(
          ffOut.includes("script-src 'unsafe-inline'"),
          false,
          `FF (0x0c) in CSP MUST NOT be promoted to live ASCII space, got: ${ffOut}`
        );
        const builtVtSandbox = fetchMod.buildSafeResponseHeaders(
          [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            { name: 'content-security-policy', value: 'san\x0bdbox' },
          ],
          { stripContentLength: false, rewriteCsp: true, swOrigin, backendOrigin }
        );
        assert.equal(
          builtVtSandbox.preserveFileSandboxCSP,
          true,
          'VT-obfuscated sandbox MUST be detected consistently with sanitized output header'
        );
        const builtVtFa = fetchMod.buildSafeResponseHeaders(
          [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            {
              name: 'content-security-policy',
              value: "default-src 'self'; frame\x0b-ancestors 'none'",
            },
          ],
          { stripContentLength: false, rewriteCsp: true, swOrigin, backendOrigin }
        );
        assert.equal(
          (builtVtFa.headers.get('content-security-policy') || '').includes('frame-ancestors'),
          false,
          'VT-obfuscated frame-ancestors MUST be stripped consistently with sanitized output header'
        );

        // COEP / COOP RFC 8941 ASCII-only whitespace check (U+00A0 NBSP is NOT whitespace):
        assert.equal(
          fetchMod.parseCoepPolicy(new Headers({ 'cross-origin-embedder-policy': 'require-corp\u00a0' })),
          null
        );
        assert.equal(
          fetchMod.isCoopSameOrigin(new Headers({ 'cross-origin-opener-policy': 'same-origin\u00a0' })),
          false
        );

        // P3: ASCII-only lowercasing for CSP directive names — U+212A (Kelvin sign) MUST NOT fold to ASCII 'k'!
        const kelvinCsp = fetchMod.rewriteUpstreamCsp(
          "default-src 'self'; wor\u212aer-src 'self'; worker-src 'none'; bloc\u212a-all-mixed-content",
          { swOrigin }
        );
        assert.ok(
          kelvinCsp.policy.includes("wor\u212aer-src 'self'"),
          `Kelvin sign in unknown directive name MUST stay un-folded, got: ${kelvinCsp.policy}`
        );
        assert.ok(
          kelvinCsp.policy.includes("worker-src 'none'"),
          `real worker-src 'none' MUST NOT be dropped as duplicate of wor\\u212aer-src, got: ${kelvinCsp.policy}`
        );
        assert.equal(
          kelvinCsp.policy.includes("worker-src 'self'"),
          false,
          `wor\\u212aer-src MUST NOT fold to live worker-src, got: ${kelvinCsp.policy}`
        );
        assert.equal(
          kelvinCsp.policy.includes('block-all-mixed-content'),
          false,
          `bloc\\u212a-all-mixed-content MUST NOT fold to block-all-mixed-content, got: ${kelvinCsp.policy}`
        );
        // Kelvin sign in backendOrigin / frame-ancestors / active-object CSP gate MUST also fail closed:
        const kelvinBackendCsp = fetchMod.rewriteUpstreamCsp("default-src http://wi\u212ai.local", {
          swOrigin,
          backendOrigin: 'http://wiki.local',
        });
        assert.equal(
          kelvinBackendCsp.policy.includes("'self'"),
          false,
          `Kelvin sign in CSP source MUST NOT fold onto backendOrigin 'self', got: ${kelvinBackendCsp.policy}`
        );
        assert.equal(
          objMod.cspRestrictsActiveObjectBlob('bloc\u212a-all-mixed-content'),
          true,
          'cspRestrictsActiveObjectBlob MUST treat bloc\\u212a-all-mixed-content as unknown restrictive directive'
        );
        assert.equal(
          objMod.cspRestrictsActiveObjectBlob('frame-ancestors http://wi\u212ai.local', 'http:', 'http://wiki.local'),
          true,
          'cspRestrictsActiveObjectBlob MUST NOT fold U+212A onto pageOrigin in frame-ancestors'
        );
      }
    }
  }

  // --- 2. Full runtime suite (Blink mode: needsParserFallbackClone: true) ---
  const savedLoc = globalThis.location;
  const savedDoc = globalThis.document;
  const savedWin = globalThis.window;
  const savedElem = globalThis.Element;
  const savedObjEl = globalThis.HTMLObjectElement;
  const savedEmbEl = globalThis.HTMLEmbedElement;
  const savedMO = globalThis.MutationObserver;
  const savedErr = console.error;
  console.error = () => {};
  try {
    globalThis.location = new URL(`${swOrigin}/page`);

    let moCallback = null;
    const observedRoots = [];
    let moQueue = [];
    let moScheduled = false;
    let moDisconnected = false;
    const enqueueAttrMo = (el, attrName, attrNamespace) => {
      if (moDisconnected || !moCallback || !el.isConnected) return;
      if (attrName !== 'data' && attrName !== 'src') return;
      moQueue.push({
        type: 'attributes',
        target: el,
        attributeName: attrName,
        attributeNamespace: attrNamespace,
        addedNodes: [],
        removedNodes: [],
      });
      if (!moScheduled) {
        moScheduled = true;
        queueMicrotask(() => {
          moScheduled = false;
          if (moDisconnected || moQueue.length === 0) return;
          const batch = moQueue;
          moQueue = [];
          moCallback(batch);
        });
      }
    };
    globalThis.MutationObserver = class FakeMO {
      constructor(cb) {
        moCallback = cb;
      }
      observe(root) {
        observedRoots.push(root);
      }
      takeRecords() {
        return moQueue.splice(0);
      }
      disconnect() {
        moDisconnected = true;
        moQueue = [];
      }
    };

    class FakeElement {
      constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.isConnected = true;
        this.parentNode = null;
        this._attrs = new Map();
        this._nsAttrs = new Map();
        this._attrList = [];
        this._children = [];
        this.shadowRoot = null;
        this._closedShadow = null;
      }
      get attributes() {
        // Sync any direct test `_attrs.set(...)` entries not yet tracked in `_attrList`:
        for (const [k, v] of this._attrs) {
          const existing = this._attrList.find((a) => a.namespaceURI === null && a.name === k);
          if (existing) existing.value = v;
          else this._attrList.push({ name: k, namespaceURI: null, value: v });
        }
        return this._attrList.filter((a) =>
          a.namespaceURI === null
            ? this._attrs.has(a.name)
            : this._nsAttrs.has(`${a.namespaceURI}|${a.name}`)
        );
      }
      getAttribute(n) {
        const k = n.toLowerCase();
        // Mirror DOM Standard Element.prototype.getAttribute(qualifiedName): matches first
        // attribute with that qualified name regardless of namespace.
        for (const a of this.attributes) {
          if (a.name === k) return a.value;
        }
        if (this._attrs.has(k)) return this._attrs.get(k);
        return null;
      }
      getAttributeNS(ns, n) {
        if (ns === null || ns === undefined || ns === '') {
          return this._attrs.has(String(n)) ? this._attrs.get(String(n)) : null;
        }
        const key = `${ns}|${n}`;
        return this._nsAttrs.has(key) ? this._nsAttrs.get(key) : null;
      }
      getRootNode() {
        let cur = this;
        while (cur.parentNode) cur = cur.parentNode;
        return cur;
      }
      setAttribute(n, v) {
        const k = n.toLowerCase();
        const str = String(v);
        // Mirror DOM Standard: updates first attribute with matching qualified name regardless of namespace.
        const first = this.attributes.find((a) => a.name === k);
        if (first && first.namespaceURI !== null) {
          first.value = str;
          this._nsAttrs.set(`${first.namespaceURI}|${first.name}`, str);
          enqueueAttrMo(this, first.name, first.namespaceURI);
          return;
        }
        this._attrs.set(k, str);
        if (first) first.value = str;
        else this._attrList.push({ name: k, namespaceURI: null, value: str });
        enqueueAttrMo(this, k, null);
      }
      removeAttribute(n) {
        const k = n.toLowerCase();
        const idx = this._attrList.findIndex((a) => a.name === k);
        if (idx >= 0) {
          const [removed] = this._attrList.splice(idx, 1);
          if (removed.namespaceURI === null) {
            this._attrs.delete(removed.name);
          } else {
            this._nsAttrs.delete(`${removed.namespaceURI}|${removed.name}`);
          }
          enqueueAttrMo(this, removed.name, removed.namespaceURI);
          return;
        }
        if (this._attrs.delete(k)) {
          enqueueAttrMo(this, k, null);
        }
      }
      setAttributeNS(ns, n, v) {
        const name = String(n);
        const str = String(v);
        if (ns === null || ns === undefined || ns === '') {
          this._attrs.set(name, str);
          const existing = this._attrList.find((a) => a.namespaceURI === null && a.name === name);
          if (existing) existing.value = str;
          else this._attrList.push({ name, namespaceURI: null, value: str });
          enqueueAttrMo(this, name, null);
        } else {
          const nsStr = String(ns);
          this._nsAttrs.set(`${nsStr}|${name}`, str);
          const existing = this._attrList.find((a) => a.namespaceURI === nsStr && a.name === name);
          if (existing) existing.value = str;
          else this._attrList.push({ name, namespaceURI: nsStr, value: str });
          enqueueAttrMo(this, name, nsStr);
        }
      }
      removeAttributeNS(ns, n) {
        const name = String(n);
        if (ns === null || ns === undefined || ns === '') {
          const had = this._attrs.delete(name);
          const idx = this._attrList.findIndex((a) => a.namespaceURI === null && a.name === name);
          if (idx >= 0) this._attrList.splice(idx, 1);
          if (had || idx >= 0) enqueueAttrMo(this, name, null);
        } else {
          const nsStr = String(ns);
          const had = this._nsAttrs.delete(`${nsStr}|${name}`);
          const idx = this._attrList.findIndex((a) => a.namespaceURI === nsStr && a.name === name);
          if (idx >= 0) this._attrList.splice(idx, 1);
          if (had || idx >= 0) enqueueAttrMo(this, name, nsStr);
        }
      }
      appendChild(child) {
        child.parentNode = this;
        this._children.push(child);
        return child;
      }
      replaceChild(next, prev) {
        const idx = this._children.indexOf(prev);
        if (idx >= 0) this._children[idx] = next;
        next.parentNode = this;
        next.isConnected = prev.isConnected;
        prev.isConnected = false;
        prev._replacedBy = next;
        return prev;
      }
      cloneNode() {
        const c = new this.constructor();
        for (const a of this.attributes) {
          c._attrList.push({ name: a.name, namespaceURI: a.namespaceURI, value: a.value });
          if (a.namespaceURI === null) c._attrs.set(a.name, a.value);
          else c._nsAttrs.set(`${a.namespaceURI}|${a.name}`, a.value);
        }
        return c;
      }
      querySelectorAll(sel) {
        const out = [];
        const walk = (n) => {
          for (const ch of n._children || []) {
            if (sel.includes('object') && (ch.tagName === 'OBJECT' || ch.tagName === 'EMBED')) out.push(ch);
            walk(ch);
          }
        };
        walk(this);
        return out;
      }
      attachShadow(init = { mode: 'open' }) {
        const host = this;
        const sr = {
          host,
          mode: init.mode || 'open',
          _children: [],
          appendChild(child) {
            child.parentNode = sr;
            sr._children.push(child);
            return child;
          },
          replaceChild(next, prev) {
            const idx = sr._children.indexOf(prev);
            if (idx >= 0) sr._children[idx] = next;
            next.parentNode = sr;
            next.isConnected = prev.isConnected;
            prev.isConnected = false;
            prev._replacedBy = next;
            return prev;
          },
          querySelectorAll(sel) {
            const out = [];
            const walk = (n) => {
              for (const ch of n._children || []) {
                if (sel.includes('object') && (ch.tagName === 'OBJECT' || ch.tagName === 'EMBED')) out.push(ch);
                walk(ch);
              }
            };
            walk(sr);
            return out;
          },
        };
        if (init.mode === 'closed') {
          this.shadowRoot = null;
          this._closedShadow = sr;
        } else {
          this.shadowRoot = sr;
        }
        return sr;
      }
    }
    class FakeObjectElement extends FakeElement {
      constructor() {
        super('object');
      }
      get data() {
        return this.getAttributeNS(null, 'data') || '';
      }
      set data(v) {
        this.setAttributeNS(null, 'data', v);
      }
    }
    class FakeEmbedElement extends FakeElement {
      constructor() {
        super('embed');
      }
      get src() {
        return this.getAttributeNS(null, 'src') || '';
      }
      set src(v) {
        this.setAttributeNS(null, 'src', v);
      }
    }
    globalThis.Element = FakeElement;
    globalThis.HTMLObjectElement = FakeObjectElement;
    globalThis.HTMLEmbedElement = FakeEmbedElement;

    const docListeners = {};
    const winListeners = {};
    globalThis.window = {
      addEventListener(ev, fn) {
        (winListeners[ev] ||= []).push(fn);
      },
      removeEventListener() {},
    };
    const rootBody = new FakeElement('body');
    const parser404AtLoad = new FakeObjectElement();
    parser404AtLoad._attrs.set('data', '/parser-404.svg');
    rootBody.appendChild(parser404AtLoad);

    globalThis.document = {
      baseURI: `${swOrigin}/page`,
      readyState: 'loading',
      documentElement: rootBody,
      querySelectorAll(sel) {
        return rootBody.querySelectorAll(sel);
      },
      addEventListener(ev, fn) {
        (docListeners[ev] ||= []).push(fn);
      },
      removeEventListener(ev, fn) {
        if (docListeners[ev]) docListeners[ev] = docListeners[ev].filter((f) => f !== fn);
      },
    };

    const fetchCalls = [];
    const cancelledBodies = [];
    const createdBlobs = [];
    const revokedUrls = [];
    let blobSeq = 0;
    let releaseDeferredKa = null;
    let pendingSlowRace = null;

    const mkCancelTrackedResp = (url, bodyText, headersObj, opts = {}) => {
      const stream = new ReadableStream({
        start(c) {
          c.enqueue(new TextEncoder().encode(bodyText));
          c.close();
        },
        cancel() {
          cancelledBodies.push(url);
        },
      });
      const resp = new Response(stream, { status: opts.status ?? 200, headers: headersObj });
      if (opts.url !== undefined) {
        Object.defineProperty(resp, 'url', { value: opts.url });
      }
      if (opts.type !== undefined) {
        Object.defineProperty(resp, 'type', { value: opts.type });
      }
      return resp;
    };

    const handle = objMod.installObjectEmbedPatch(cfg, {
      needsParserFallbackClone: true, // Blink engine mode
      maxBytes: 4096,
      maxTotalBytes: 32768,
      fetchImpl: async (url, init) => {
        const u = String(url);
        fetchCalls.push({ url: u, mode: init?.mode, credentials: init?.credentials });

        // Simulate Fetch spec `mode: 'same-origin'` redirect enforcement:
        if (u.endsWith('/redir-cross.svg')) {
          if (init?.mode === 'same-origin') {
            throw new TypeError('Failed to fetch: cross-origin redirect rejected under mode same-origin');
          }
          return mkCancelTrackedResp(u, '<svg id="evil"/>', { 'content-type': 'image/svg+xml' }, { url: 'https://evil.example/evil.svg', type: 'cors' });
        }
        if (u.endsWith('/redir-same.svg')) {
          return mkCancelTrackedResp(u, '<svg id="same-redir"/>', { 'content-type': 'image/svg+xml' }, { url: `${swOrigin}/final.svg`, type: 'basic' });
        }
        if (u.endsWith('/redir-internal.svg')) {
          return mkCancelTrackedResp(u, 'console.log(1)', { 'content-type': 'text/javascript' }, { url: `${swOrigin}/__p2p_gw__/boot.js`, type: 'basic' });
        }
        if (u.endsWith('/csp-sandbox.svg')) {
          return mkCancelTrackedResp(u, '<svg><script>alert(1)</script></svg>', {
            'content-type': 'image/svg+xml',
            'content-security-policy': 'sandbox',
          });
        }
        if (u.endsWith('/csp-default-none.svg')) {
          return mkCancelTrackedResp(u, '<svg/>', {
            'content-type': 'image/svg+xml',
            'content-security-policy': "default-src 'none'",
          });
        }
        if (u.endsWith('/csp-script-none.svg')) {
          return mkCancelTrackedResp(u, '<svg/>', {
            'content-type': 'image/svg+xml',
            'content-security-policy': "default-src 'self'; script-src 'none'",
          });
        }
        if (u.endsWith('/csp-strict-dynamic.svg')) {
          return mkCancelTrackedResp(u, '<svg/>', {
            'content-type': 'image/svg+xml',
            'content-security-policy': "script-src 'self' 'strict-dynamic' 'nonce-r2nonce'",
          });
        }
        if (u.endsWith('/atom-sandbox.xml')) {
          return mkCancelTrackedResp(u, '<feed xmlns="http://www.w3.org/2005/Atom"/>', {
            'content-type': 'application/atom+xml',
            'content-security-policy': 'sandbox allow-same-origin',
          });
        }
        if (u.endsWith('/csp-default-self.svg')) {
          return mkCancelTrackedResp(u, '<svg id="self-reject"/>', {
            'content-type': 'image/svg+xml',
            'content-security-policy': "default-src 'self'",
          });
        }
        if (u.endsWith('/csp-script-self.html')) {
          return mkCancelTrackedResp(u, '<html><script>1</script></html>', {
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': "script-src 'self'",
          });
        }
        if (u.endsWith('/csp-script-unsafe-inline.html')) {
          return mkCancelTrackedResp(u, '<html><script>eval(1)</script></html>', {
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': "script-src 'self' 'unsafe-inline'",
          });
        }
        if (u.endsWith('/csp-script-attr-self.html')) {
          return mkCancelTrackedResp(u, '<html><img onerror="1"></html>', {
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': "script-src-attr 'self'",
          });
        }
        if (u.endsWith('/csp-trusted-types.html')) {
          return mkCancelTrackedResp(u, '<html><script>1</script></html>', {
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': "require-trusted-types-for 'script'",
          });
        }
        if (u.endsWith('/xsl-sandbox.xsl')) {
          return mkCancelTrackedResp(u, '<xsl:stylesheet/>', {
            'content-type': 'text/xsl; charset=utf-8',
            'content-security-policy': 'sandbox',
          });
        }
        if (u.endsWith('/empty-ct-xsl-sandbox')) {
          return mkCancelTrackedResp(u, '<xsl:stylesheet/>', {
            'content-security-policy': 'sandbox',
          });
        }
        if (u.endsWith('/html-gw-csp.html')) {
          return mkCancelTrackedResp(u, '<!doctype html><html><body>ok</body></html>', {
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': `frame-ancestors 'self' ${portalOrigin}; object-src blob: data:`,
          });
        }
        if (u.endsWith('/attach.svg')) {
          return mkCancelTrackedResp(u, '<svg/>', {
            'content-type': 'image/svg+xml',
            'content-disposition': 'attachment; filename="x.svg"',
          });
        }
        if (u.endsWith('/nosniff-no-ct')) {
          return mkCancelTrackedResp(u, '<svg/>', {
            'x-content-type-options': 'NOSNIFF',
          });
        }
        if (u.endsWith('/empty-ct-no-nosniff')) {
          return mkCancelTrackedResp(u, '<svg/>', {});
        }
        if (u.endsWith('/parser-404.svg')) {
          return mkCancelTrackedResp(u, 'not found', { 'content-type': 'text/plain' }, { status: 404 });
        }
        if (u.endsWith('/deferred-ka.svg')) {
          return new Promise((resolve) => {
            releaseDeferredKa = () =>
              resolve(mkCancelTrackedResp(u, '<svg id="ka"/>', { 'content-type': 'image/svg+xml' }, { url: u, type: 'basic' }));
          });
        }
        if (u.endsWith('/slow-race.svg')) {
          return new Promise((resolve, reject) => {
            pendingSlowRace = {
              signal: init?.signal,
              resolve: () =>
                resolve(
                  mkCancelTrackedResp(
                    u,
                    '<svg id="stale-race-old"/>',
                    { 'content-type': 'image/svg+xml' },
                    { url: u, type: 'basic' }
                  )
                ),
              reject: (err) => reject(err ?? new TypeError('simulated network failure')),
            };
          });
        }
        if (u.endsWith('/sprite.svg') || u.endsWith('/good.svg') || u.endsWith('/shadow.svg')) {
          return mkCancelTrackedResp(u, '<svg id="ok"/>', { 'content-type': 'image/svg+xml' }, { url: u, type: 'basic' });
        }
        if (u.endsWith('/doc.pdf')) {
          return mkCancelTrackedResp(u, '%PDF-1.7', { 'content-type': 'application/pdf' }, { url: u, type: 'basic' });
        }
        return mkCancelTrackedResp(u, 'not found', { 'content-type': 'text/plain' }, { status: 404 });
      },
      createObjectURL: (blob) => {
        const u = `blob:${swOrigin}/r2-${++blobSeq}`;
        createdBlobs.push({ url: u, type: blob.type, size: blob.size });
        return u;
      },
      revokeObjectURL: (u) => {
        revokedUrls.push(u);
      },
    });

    await flush();

    // 2A. No duplicate DOMContentLoaded 404 re-fetch for unchanged parser-inserted <object>!
    assert.equal(
      fetchCalls.filter((c) => c.url.endsWith('/parser-404.svg')).length,
      1,
      'initial scan must fetch parser-404.svg once'
    );
    assert.equal(fetchCalls[0].mode, 'same-origin', 'fetchImpl MUST receive mode: same-origin');
    assert.equal(fetchCalls[0].credentials, 'same-origin', 'fetchImpl MUST receive credentials: same-origin');
    globalThis.document.readyState = 'interactive';
    for (const fn of docListeners.DOMContentLoaded || []) fn();
    await flush();
    assert.equal(
      fetchCalls.filter((c) => c.url.endsWith('/parser-404.svg')).length,
      1,
      'DOMContentLoaded MUST NOT re-fetch already-failed unchanged parser <object>'
    );

    // 2B. Blink P2-3A: Parser-404 -> JS recovery (`parser404AtLoad.data = '/good.svg'`) MUST NOT install placeholder
    //     and MUST still clone/replace the Blink fallback-latched node on success!
    const blobsBeforeRecovery = createdBlobs.length;
    parser404AtLoad.data = '/good.svg';
    assert.equal(
      parser404AtLoad.getAttribute('data'),
      '/parser-404.svg',
      'P2-3A: Blink fallback-latched parser <object> must NOT install placeholder blob before recovery'
    );
    await flush();
    assert.ok(
      parser404AtLoad._replacedBy instanceof FakeObjectElement,
      'P2-3A: Blink parser-404 -> JS recovery MUST clone/replace the latched <object> node'
    );
    const recoveredClone = parser404AtLoad._replacedBy;
    const recoveredBlob = recoveredClone.getAttribute('data');
    assert.ok(recoveredBlob && recoveredBlob.startsWith(`blob:${swOrigin}/`), 'P2-3A: cloned node carries resolved blob:');
    assert.equal(createdBlobs.length - blobsBeforeRecovery, 1, 'P2-3A: no placeholder blob created for latched parser <object>');
    assert.equal(handle.getActiveBlobCount(), 1);
    // Disconnecting the live clone (not the stale original) MUST revoke its blob cleanly!
    recoveredClone.isConnected = false;
    moCallback([{ type: 'childList', addedNodes: [], removedNodes: [recoveredClone] }]);
    await flush();
    assert.ok(revokedUrls.includes(recoveredBlob), 'P2-3A: removing cloned liveEl MUST revoke its blob');
    assert.equal(handle.getActiveBlobCount(), 0);

    // 2C. Blink P2-3B: JS-created `<object>` across `<KeepAlive>` detach/re-attach MUST preserve element identity (NO clone)!
    const jsObj = new FakeObjectElement();
    rootBody.appendChild(jsObj);
    jsObj.data = '/good.svg';
    await flush();
    assert.equal(jsObj._replacedBy, undefined, 'P2-3B: initial JS-created <object> updates in-place');
    const keepBlob1 = jsObj.getAttribute('data');
    assert.ok(keepBlob1 && keepBlob1.startsWith(`blob:${swOrigin}/`));
    jsObj.isConnected = false;
    moCallback([{ type: 'childList', addedNodes: [], removedNodes: [jsObj] }]);
    await flush();
    assert.ok(revokedUrls.includes(keepBlob1), 'P2-3B: KeepAlive detach revokes blob');
    assert.equal(jsObj.getAttribute('data'), null, 'P2-3B: KeepAlive detach clears dead blob attr');
    jsObj.isConnected = true;
    moCallback([{ type: 'childList', addedNodes: [jsObj], removedNodes: [] }]);
    await flush();
    assert.equal(
      jsObj._replacedBy,
      undefined,
      'P2-3B: Blink JS-created <object> re-attached via KeepAlive MUST preserve identity (no clone/replace)'
    );
    const keepBlob2 = jsObj.getAttribute('data');
    assert.ok(keepBlob2 && keepBlob2.startsWith(`blob:${swOrigin}/`) && keepBlob2 !== keepBlob1);
    jsObj.isConnected = false;
    moCallback([{ type: 'childList', addedNodes: [], removedNodes: [jsObj] }]);
    await flush();
    assert.ok(revokedUrls.includes(keepBlob2));

    // 2D. Fail-Closed response validation matrix (every rejected response cancels body & clears element, zero blobs leaked)
    const negativeCases = [
      { path: '/redir-cross.svg', type: 'image/svg+xml', expectCancel: false },
      { path: '/redir-internal.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/csp-sandbox.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/csp-default-none.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/csp-default-self.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/csp-script-self.html', type: 'text/html', expectCancel: true },
      { path: '/csp-script-unsafe-inline.html', type: 'text/html', expectCancel: true },
      { path: '/csp-script-attr-self.html', type: 'text/html', expectCancel: true },
      { path: '/csp-trusted-types.html', type: 'text/html', expectCancel: true },
      { path: '/csp-script-none.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/csp-strict-dynamic.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/atom-sandbox.xml', type: 'application/atom+xml', expectCancel: true },
      { path: '/xsl-sandbox.xsl', type: 'text/xsl', expectCancel: true },
      { path: '/empty-ct-xsl-sandbox', type: 'text/xsl', expectCancel: true },
      { path: '/attach.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/nosniff-no-ct', type: 'application/pdf', expectCancel: true },
    ];
    for (const tc of negativeCases) {
      const el = new FakeObjectElement();
      el._attrs.set('type', tc.type);
      rootBody.appendChild(el);
      const blobsBefore = createdBlobs.length;
      el.data = tc.path;
      await flush();
      assert.equal(
        el.getAttribute('data'),
        null,
        `Fail-Closed rejection for ${tc.path} MUST clear element data attribute`
      );
      assert.equal(
        handle.getActiveBlobCount(),
        0,
        `Fail-Closed rejection for ${tc.path} MUST NOT leave any active blob`
      );
      if (tc.expectCancel) {
        assert.ok(
          cancelledBodies.some((u) => u.endsWith(tc.path)),
          `Fail-Closed rejection for ${tc.path} MUST cancel response body`
        );
      }
      // Note: shared placeholder may be created once on first JS-created <object>, never a response blob!
      const newNonPlaceholderBlobs = createdBlobs.slice(blobsBefore).filter((b) => b.size !== 41);
      assert.equal(newNonPlaceholderBlobs.length, 0, `${tc.path} MUST NOT allocate a response Blob`);
    }

    // 2E. Positive controls: same-origin 302, gateway-only HTML CSP (`frame-ancestors ...; object-src blob: data:`), and missing Content-Type without nosniff (never adopts active fallbackType!)
    {
      const sameRedirEl = new FakeObjectElement();
      rootBody.appendChild(sameRedirEl);
      sameRedirEl.data = '/redir-same.svg';
      await flush();
      assert.ok(
        sameRedirEl.getAttribute('data')?.startsWith(`blob:${swOrigin}/`),
        'Same-origin 302 SVG MUST still render via blob:'
      );
      const bRedir = sameRedirEl.getAttribute('data');
      sameRedirEl.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [sameRedirEl] }]);
      await flush();
      assert.ok(revokedUrls.includes(bRedir));

      // A3-03: Strict Fail-Closed allowlist rejects BOTH active text/html (even with gateway-only CSP)
      // AND missing Content-Type (blocking MIME sniffing into active HTML/script), cancelling bodies!
      const gwHtmlCspEl = new FakeObjectElement();
      rootBody.appendChild(gwHtmlCspEl);
      gwHtmlCspEl.data = '/html-gw-csp.html';
      await flush();
      assert.equal(
        gwHtmlCspEl.getAttribute('data'),
        null,
        'A3-03: active text/html MUST be rejected Fail-Closed in <object> (never rendered via blob:)'
      );
      assert.ok(cancelledBodies.some((u) => u.endsWith('/html-gw-csp.html')));

      const emptyCtEl = new FakeObjectElement();
      emptyCtEl._attrs.set('type', 'text/html');
      rootBody.appendChild(emptyCtEl);
      emptyCtEl.data = '/empty-ct-no-nosniff';
      await flush();
      assert.equal(
        emptyCtEl.getAttribute('data'),
        null,
        'A3-03: missing Content-Type MUST be rejected Fail-Closed in <object> (no MIME sniffing)'
      );
      assert.ok(cancelledBodies.some((u) => u.endsWith('/empty-ct-no-nosniff')));
    }

    // 2F. Shadow DOM resource lifecycle:
    //     (i) closed ShadowRoot removal revokes inner blob!
    //     (ii) wrapped open ShadowRoot removal revokes inner blob!
    //     (iii) detached-then-wrapped ShadowRoot insertion scans & renders inner <object>!
    //     (iv) synchronous DOM move preserves blob without revoking!
    {
      // (i) Closed ShadowRoot removal:
      const closedHost = new FakeElement('div');
      rootBody.appendChild(closedHost);
      const closedSr = closedHost.attachShadow({ mode: 'closed' });
      assert.equal(closedHost.shadowRoot, null, 'closed ShadowRoot must not expose host.shadowRoot');
      assert.ok(observedRoots.includes(closedSr), 'closed ShadowRoot must be observed');
      const closedObj = new FakeObjectElement();
      closedObj._attrs.set('data', '/shadow.svg');
      closedSr.appendChild(closedObj);
      await flush();
      const liveClosedObj = closedObj._replacedBy || closedObj;
      const closedBlob = liveClosedObj.getAttribute('data');
      assert.ok(closedBlob?.startsWith(`blob:${swOrigin}/`), 'closed ShadowRoot <object> must load blob');
      // Remove host from light DOM (MO sees removedNodes: [closedHost], closedHost.shadowRoot === null)
      liveClosedObj.isConnected = false;
      closedHost.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [closedHost] }]);
      await flush();
      assert.ok(revokedUrls.includes(closedBlob), 'removing closed ShadowRoot host MUST revoke inner <object> blob');
      assert.equal(handle.getActiveBlobCount(), 0);

      // (ii) Wrapped open ShadowRoot removal:
      const wrapper = new FakeElement('section');
      const openHost = new FakeElement('div');
      wrapper.appendChild(openHost);
      rootBody.appendChild(wrapper);
      const openSr = openHost.attachShadow({ mode: 'open' });
      const openObj = new FakeObjectElement();
      openObj._attrs.set('data', '/shadow.svg');
      openSr.appendChild(openObj);
      await flush();
      const liveOpenObj = openObj._replacedBy || openObj;
      const openBlob = liveOpenObj.getAttribute('data');
      assert.ok(openBlob?.startsWith(`blob:${swOrigin}/`));
      // Synchronous move check: remove wrapper & keep liveOpenObj.isConnected = true -> MUST NOT revoke!
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [wrapper] }]);
      await flush();
      assert.equal(revokedUrls.includes(openBlob), false, 'synchronous DOM move MUST preserve active blob');
      // Actual removal of outer wrapper (wrapper.shadowRoot === null):
      liveOpenObj.isConnected = false;
      openHost.isConnected = false;
      wrapper.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [wrapper] }]);
      await flush();
      assert.ok(revokedUrls.includes(openBlob), 'removing outer wrapper around open ShadowRoot host MUST revoke inner blob');
      assert.equal(handle.getActiveBlobCount(), 0);

      // (iii) Detached-then-wrapped ShadowRoot insertion (after microtasks already flushed!):
      const lateWrapper = new FakeElement('div');
      lateWrapper.isConnected = false;
      const lateHost = new FakeElement('div');
      lateHost.isConnected = false;
      const lateSr = lateHost.attachShadow({ mode: 'closed' });
      const lateObj = new FakeObjectElement();
      lateObj.isConnected = false;
      lateObj._attrs.set('data', '/shadow.svg');
      lateSr.appendChild(lateObj);
      lateWrapper.appendChild(lateHost);
      await flush(); // attachShadow microtask already ran while disconnected!
      assert.equal(lateObj.getAttribute('data'), '/shadow.svg', 'detached ShadowRoot must not fetch before connecting');

      // Now attach outer wrapper to document.body:
      lateWrapper.isConnected = true;
      lateHost.isConnected = true;
      lateObj.isConnected = true;
      rootBody.appendChild(lateWrapper);
      moCallback([{ type: 'childList', addedNodes: [lateWrapper], removedNodes: [] }]);
      await flush();
      const liveLateObj = lateObj._replacedBy || lateObj;
      const lateBlob = liveLateObj.getAttribute('data');
      assert.ok(
        lateBlob?.startsWith(`blob:${swOrigin}/`),
        `detached-then-wrapped closed ShadowRoot insertion MUST scan & load <object>, got: ${lateBlob}`
      );
      liveLateObj.isConnected = false;
      lateHost.isConnected = false;
      lateWrapper.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [lateWrapper] }]);
      await flush();
      assert.ok(revokedUrls.includes(lateBlob), 'detaching late-connected wrapped ShadowRoot MUST revoke inner blob');
      assert.equal(handle.getActiveBlobCount(), 0);
    }

    // 2G. URL #fragment preservation on <object> (#icon) and <embed> (#page=2), with bare URL revoked!
    {
      const fragObj = new FakeObjectElement();
      rootBody.appendChild(fragObj);
      fragObj.data = '/sprite.svg#icon';
      await flush();
      const fragVal = fragObj.getAttribute('data');
      assert.ok(
        fragVal && fragVal.startsWith(`blob:${swOrigin}/`) && fragVal.endsWith('#icon'),
        `<object data="/sprite.svg#icon"> MUST preserve #icon fragment on blob: attr, got: ${fragVal}`
      );
      const bareFragUrl = fragVal.slice(0, fragVal.indexOf('#'));
      // Changing fragment #icon -> #icon2 updates blob attr and revokes bare previous URL:
      fragObj.data = '/sprite.svg#icon2';
      await flush();
      const fragVal2 = fragObj.getAttribute('data');
      assert.ok(fragVal2 && fragVal2.endsWith('#icon2'));
      assert.ok(revokedUrls.includes(bareFragUrl), 'revokeObjectURL MUST receive bare blob: URL without #fragment');
      assert.equal(revokedUrls.includes(fragVal), false, 'revokeObjectURL MUST NOT receive #fragment suffix');
      const bareFragUrl2 = fragVal2.slice(0, fragVal2.indexOf('#'));

      const fragEmb = new FakeEmbedElement();
      rootBody.appendChild(fragEmb);
      fragEmb.src = '/doc.pdf#page=2';
      await flush();
      const embVal = fragEmb.getAttribute('src');
      assert.ok(
        embVal && embVal.startsWith(`blob:${swOrigin}/`) && embVal.endsWith('#page=2'),
        `<embed src="/doc.pdf#page=2"> MUST preserve #page=2 fragment on blob: attr, got: ${embVal}`
      );
      const bareEmbUrl = embVal.slice(0, embVal.indexOf('#'));

      // Re-setting same appliedAttrVal with fragment, bare blobUrl, or new fragment on own blob MUST NOT revoke active blob!
      fragObj.data = fragVal2;
      await flush();
      assert.equal(revokedUrls.includes(bareFragUrl2), false, 're-setting identical blob:...#frag must not revoke');
      fragObj.data = bareFragUrl2;
      moCallback([{ type: 'attributes', target: fragObj, attributeName: 'data', addedNodes: [], removedNodes: [] }]);
      await flush();
      assert.equal(revokedUrls.includes(bareFragUrl2), false, 're-setting bare own blob URL + MO attribute record must not revoke');
      fragObj.data = `${bareFragUrl2}#icon3`;
      moCallback([{ type: 'attributes', target: fragObj, attributeName: 'data', addedNodes: [], removedNodes: [] }]);
      await flush();
      assert.equal(revokedUrls.includes(bareFragUrl2), false, 'updating #fragment on own active blob URL must not revoke');

      // 2H. Blink synchronous inline-script mutation of parser <object> BEFORE handleElement runs MUST still latch & clone!
      const syncParserObj = new FakeObjectElement();
      syncParserObj._attrs.set('data', '/parser-404.svg');
      rootBody.appendChild(syncParserObj); // NOTE: scan/MO has NOT visited syncParserObj yet!
      syncParserObj.data = '/good.svg';
      assert.equal(
        syncParserObj.getAttribute('data'),
        '/parser-404.svg',
        'sync inline-script mutation on connected parser <object> must latch blinkFallbackLatched and skip placeholder'
      );
      await flush();
      assert.ok(
        syncParserObj._replacedBy instanceof FakeObjectElement,
        'sync inline-script mutation on parser <object> MUST clone/replace on Blink'
      );
      const syncClone = syncParserObj._replacedBy;
      const syncBlob = syncClone.getAttribute('data');
      assert.ok(syncBlob && syncBlob.startsWith(`blob:${swOrigin}/`));
      syncClone.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [syncClone] }]);
      await flush();
      assert.ok(revokedUrls.includes(syncBlob));

      // 2I. Closed ShadowRoot attached while connected, later detached with no active blob, mutated while detached, then re-attached!
      const reHost = new FakeElement('div');
      rootBody.appendChild(reHost);
      const reSr = reHost.attachShadow({ mode: 'closed' });
      await flush();
      reHost.isConnected = false; // detached while empty (no active blob -> detachEntry does not run)
      const reObj = new FakeObjectElement();
      reObj.isConnected = false;
      reObj._attrs.set('data', '/shadow.svg');
      reSr.appendChild(reObj);
      moCallback([{ type: 'childList', addedNodes: [reObj], removedNodes: [] }]);
      await flush();
      assert.equal(reObj.getAttribute('data'), '/shadow.svg', 'detached closed SR object must wait until host reconnects');
      reHost.isConnected = true;
      reObj.isConnected = true;
      moCallback([{ type: 'childList', addedNodes: [reHost], removedNodes: [] }]);
      await flush();
      const liveReObj = reObj._replacedBy || reObj;
      const reBlob = liveReObj.getAttribute('data');
      assert.ok(reBlob && reBlob.startsWith(`blob:${swOrigin}/`), 're-attaching detached-mutated closed ShadowRoot MUST load inner <object>');
      liveReObj.isConnected = false;
      reHost.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [reHost] }]);
      await flush();
      assert.ok(revokedUrls.includes(reBlob));

      // 2J. Mid-initial-fetch disconnect resolving BEFORE disconnect sweep MUST preserve pendingUrl for KeepAlive re-attach!
      const raceObj = new FakeObjectElement();
      rootBody.appendChild(raceObj);
      raceObj.data = '/deferred-ka.svg';
      const racePlaceholder = raceObj.getAttribute('data');
      assert.ok(racePlaceholder && racePlaceholder.startsWith(`blob:${swOrigin}/`));
      // Disconnect synchronously and resolve fetch BEFORE any disconnect sweep runs!
      raceObj.isConnected = false;
      releaseDeferredKa?.();
      releaseDeferredKa = null;
      await flush();
      assert.equal(handle.getActiveBlobCount(), 2, 'disconnected mid-fetch object must not leak a live blob');
      // Now re-attach via KeepAlive -> MUST resume fetching /deferred-ka.svg instead of sticking on placeholder!
      raceObj.isConnected = true;
      const nextFetchPromise = new Promise((resolve) => {
        const poll = () => {
          if (releaseDeferredKa) resolve();
          else setImmediate(poll);
        };
        poll();
      });
      moCallback([{ type: 'childList', addedNodes: [raceObj], removedNodes: [] }]);
      await nextFetchPromise;
      releaseDeferredKa?.();
      releaseDeferredKa = null;
      await flush();
      const resumedBlob = raceObj.getAttribute('data');
      assert.ok(
        resumedBlob && resumedBlob.startsWith(`blob:${swOrigin}/`) && resumedBlob !== racePlaceholder,
        `KeepAlive re-attach after mid-initial-fetch disconnect MUST resume fetch, got: ${resumedBlob}`
      );

      // 2K. Round 3 P3 Polish checks:
      //     (i) Report-only SPV (`disposition: 'report'`) MUST NOT trigger objectBlobBlockedByCsp.
      //     (ii) Re-assigning element's own active blob URL while a newer fetch is in flight MUST abort
      //          the newer fetch so it cannot overwrite or revoke the reverted blob.
      //     (iii) `setAttributeNS`-style MO attribute mutation MUST NOT be shadowed by stale `pendingUrl`.
      //     (iv) Same-turn external -> empty -> same-origin write MUST latch `blinkFallbackLatched` & clone on Blink.
      {
        // (i) Report-only SPV ignored:
        for (const fn of docListeners.securitypolicyviolation || []) {
          fn({
            disposition: 'report',
            effectiveDirective: 'object-src',
            originalPolicy: "object-src 'none'",
            blockedURI: 'blob',
          });
        }
        const postReportObj = new FakeObjectElement();
        rootBody.appendChild(postReportObj);
        postReportObj.data = '/good.svg';
        await flush();
        const postReportBlob = postReportObj.getAttribute('data');
        assert.ok(
          postReportBlob && postReportBlob.startsWith(`blob:${swOrigin}/`),
          'Report-only SPV must NOT disable object_embed_patch'
        );

        // (ii) Re-assigning own active blob while newer fetch is in flight aborts superseded fetch:
        postReportObj.data = '/deferred-ka.svg';
        await new Promise((r) => setImmediate(r));
        assert.ok(releaseDeferredKa, 'deferred fetch should be in flight');
        postReportObj.data = postReportBlob; // revert to own active blob!
        const releaseSuperseded = releaseDeferredKa;
        releaseDeferredKa = null;
        releaseSuperseded();
        await flush();
        assert.equal(
          postReportObj.getAttribute('data'),
          postReportBlob,
          'superseded in-flight fetch MUST NOT overwrite reverted own blob'
        );
        assert.equal(
          revokedUrls.includes(postReportBlob),
          false,
          'superseded in-flight fetch MUST NOT revoke reverted own blob'
        );
        postReportObj.isConnected = false;
        moCallback([{ type: 'childList', addedNodes: [], removedNodes: [postReportObj] }]);
        await flush();
        assert.ok(revokedUrls.includes(postReportBlob));

        // (iii) Stale pendingUrl MUST NOT shadow setAttributeNS/removeAttributeNS — tested across
        //       BOTH connected MO `attributes` AND detached-then-attached same-turn microtask + `childList`!
        const nsObj = new FakeObjectElement();
        nsObj.isConnected = false;
        nsObj.data = '/sprite.svg'; // sets pendingUrl = .../sprite.svg + queues microtask while detached
        // Simulate setAttributeNS(null, 'data', '/good.svg') while STILL detached (before appendChild!):
        nsObj._attrs.set('data', '/good.svg');
        nsObj.isConnected = true;
        rootBody.appendChild(nsObj);
        const spriteCallsBeforeNs = fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length;
        const goodCallsBeforeNs = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
        // Let the queued microtask from `nsObj.data = '/sprite.svg'` run AND fire `childList` (no `attributes` record!):
        moCallback([{ type: 'childList', addedNodes: [nsObj], removedNodes: [] }]);
        await flush();
        assert.equal(
          fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length,
          spriteCallsBeforeNs,
          'Stale pendingUrl microtask / childList MUST NOT fetch /sprite.svg after detached setAttributeNS'
        );
        assert.equal(
          fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
          goodCallsBeforeNs + 1,
          'Detached setAttributeNS -> appendChild MUST fetch /good.svg instead of stale pendingUrl'
        );
        const liveNsObj = nsObj._replacedBy || nsObj;
        const nsBlob = liveNsObj.getAttribute('data');
        assert.ok(nsBlob && nsBlob.startsWith(`blob:${swOrigin}/`));
        liveNsObj.isConnected = false;
        moCallback([{ type: 'childList', addedNodes: [], removedNodes: [liveNsObj] }]);
        await flush();
        assert.ok(revokedUrls.includes(nsBlob));

        // Also verify post-microtask detached setAttributeNS -> childList AND detached removeAttributeNS:
        const nsLateObj = new FakeObjectElement();
        nsLateObj.isConnected = false;
        nsLateObj.data = '/sprite.svg';
        await flush(); // microtask already flushed while disconnected
        nsLateObj._attrs.delete('data'); // simulates removeAttributeNS(null, 'data') while detached
        nsLateObj.isConnected = true;
        rootBody.appendChild(nsLateObj);
        const spriteCallsBeforeRm = fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length;
        moCallback([{ type: 'childList', addedNodes: [nsLateObj], removedNodes: [] }]);
        await flush();
        assert.equal(
          fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length,
          spriteCallsBeforeRm,
          'Detached removeAttributeNS -> appendChild MUST NOT fetch stale pendingUrl'
        );

        // (iv) Same-turn external -> empty -> same-origin write latches blinkFallbackLatched & clones on Blink:
        const extTurnObj = new FakeObjectElement();
        rootBody.appendChild(extTurnObj);
        extTurnObj.data = 'https://external.example/blocked.svg';
        extTurnObj.data = '';
        extTurnObj.data = '/good.svg';
        await flush();
        assert.ok(
          extTurnObj._replacedBy instanceof FakeObjectElement,
          'Same-turn external -> empty -> same-origin write MUST latch blinkFallbackLatched and clone on Blink'
        );
        const extClone = extTurnObj._replacedBy;
        const extBlob = extClone.getAttribute('data');
        assert.ok(extBlob && extBlob.startsWith(`blob:${swOrigin}/`));
        extClone.isConnected = false;
        moCallback([{ type: 'childList', addedNodes: [], removedNodes: [extClone] }]);
        await flush();
        assert.ok(revokedUrls.includes(extBlob));

        // (v) P3: removeAttributeNS(null, 'data') / removeAttributeNS(null, 'src') during an in-flight
        //     initial fetch (appliedAttrVal === null) MUST abort and clear the entry — both via the
        //     hooked prototype (including <embed src> where no DOM attr exists!) and via unhooked MO fallback!
        for (const isParserNode of [false, true]) {
          const rmNsObj = new FakeObjectElement();
          rootBody.appendChild(rmNsObj);
          const activeBeforeRmNs = handle.getActiveBlobCount();
          const blobsBeforeRmNs = createdBlobs.length;
          if (isParserNode) {
            rmNsObj._attrs.set('data', '/deferred-ka.svg');
            handle.scan(rootBody);
          } else {
            rmNsObj.data = '/deferred-ka.svg';
          }
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, `deferred fetch should be in flight (parser=${isParserNode})`);
          // Simulate unhooked Element.prototype.removeAttributeNS(null, 'data') -> MO attributes fallback:
          FakeElement.prototype.removeAttributeNS.call(rmNsObj, null, 'data');
          moCallback([
            { type: 'attributes', target: rmNsObj, attributeName: 'data', addedNodes: [], removedNodes: [] },
          ]);
          const releaseRmNs = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseRmNs();
          await flush();
          assert.equal(
            rmNsObj.getAttribute('data'),
            null,
            `removeAttributeNS during in-flight initial fetch MUST leave data=null (parser=${isParserNode})`
          );
          assert.equal(
            rmNsObj._replacedBy,
            undefined,
            `removeAttributeNS during in-flight initial fetch MUST NOT clone/replace (parser=${isParserNode})`
          );
          assert.equal(
            handle.getActiveBlobCount(),
            activeBeforeRmNs,
            `removeAttributeNS during in-flight initial fetch MUST NOT leak active blobs (parser=${isParserNode})`
          );
          const newNonPlaceholder = createdBlobs.slice(blobsBeforeRmNs).filter((b) => b.size !== 41);
          assert.equal(
            newNonPlaceholder.length,
            0,
            `removeAttributeNS during in-flight initial fetch MUST NOT allocate a response Blob (parser=${isParserNode})`
          );
        }

        // (vi) Hooked <embed>.removeAttributeNS(null, 'src') during in-flight initial fetch (no DOM src attr -> zero MO events!)
        {
          const rmNsEmb = new FakeEmbedElement();
          rootBody.appendChild(rmNsEmb);
          const activeBeforeEmb = handle.getActiveBlobCount();
          rmNsEmb.src = '/deferred-ka.svg';
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, '<embed> deferred fetch should be in flight');
          assert.equal(rmNsEmb.getAttribute('src'), null, '<embed> has no placeholder DOM src attr');
          rmNsEmb.removeAttributeNS(null, 'src'); // zero MO event fired on missing attr!
          const releaseEmb = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseEmb();
          await flush();
          assert.equal(
            rmNsEmb.getAttribute('src'),
            null,
            '<embed>.removeAttributeNS(null, "src") during in-flight fetch MUST abort and keep src=null'
          );
          assert.equal(handle.getActiveBlobCount(), activeBeforeEmb);
        }

        // (vii) Unhooked Element.prototype.setAttributeNS(null, 'data', '/good.svg') on an already-loaded
        //       <object> MUST recover via applyResolvedBlob (never stay stuck on raw '/good.svg')!
        {
          const reSetObj = new FakeObjectElement();
          rootBody.appendChild(reSetObj);
          reSetObj.data = '/good.svg';
          await flush();
          const initialBlob = reSetObj.getAttribute('data');
          assert.ok(initialBlob && initialBlob.startsWith(`blob:${swOrigin}/`));
          FakeElement.prototype.setAttributeNS.call(reSetObj, null, 'data', '/good.svg');
          moCallback([
            { type: 'attributes', target: reSetObj, attributeName: 'data', addedNodes: [], removedNodes: [] },
          ]);
          await flush();
          assert.ok(
            reSetObj._replacedBy instanceof FakeObjectElement,
            'unhooked setAttributeNS same-URL overwrite on Blink MUST re-apply blob via clone/replace'
          );
          const recoveredObj = reSetObj._replacedBy;
          assert.equal(recoveredObj.getAttribute('data'), initialBlob);
          // Hooked setAttributeNS(null, 'DATA', ...) and non-null namespace MUST pass through untouched:
          recoveredObj.setAttributeNS(null, 'DATA', '/ignored-uppercase.svg');
          assert.equal(recoveredObj._attrs.get('DATA'), '/ignored-uppercase.svg');
          recoveredObj.setAttributeNS('http://example.com/ns', 'data', '/ignored-ns.svg');
          assert.equal(recoveredObj._nsAttrs.get('http://example.com/ns|data'), '/ignored-ns.svg');
          assert.equal(recoveredObj.getAttribute('data'), initialBlob);
          recoveredObj.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [recoveredObj] }]);
          await flush();
          assert.ok(revokedUrls.includes(initialBlob));
        }

        // (viii) Detached unhooked removeAttributeNS + same-turn re-attach during in-flight fetch
        //        MUST detect rawVal drift in childList handleElement instead of early-returning on existing.abort!
        {
          const driftObj = new FakeObjectElement();
          rootBody.appendChild(driftObj);
          const activeBeforeDrift = handle.getActiveBlobCount();
          driftObj.data = '/deferred-ka.svg';
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, 'drift deferred fetch should be in flight');
          driftObj.isConnected = false;
          FakeElement.prototype.removeAttributeNS.call(driftObj, null, 'data');
          driftObj.isConnected = true;
          moCallback([{ type: 'childList', addedNodes: [driftObj], removedNodes: [driftObj] }]);
          const releaseDrift = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseDrift();
          await flush();
          assert.equal(
            driftObj.getAttribute('data'),
            null,
            'detached removeAttributeNS + same-turn re-attach MUST abort in-flight fetch'
          );
          assert.equal(handle.getActiveBlobCount(), activeBeforeDrift);
        }

        // (ix) Non-null-namespace `data`/`src` attributes MUST NOT materialize null-ns `blob:` attributes
        //      on `scan()`/`childList`, nor abort an in-flight `<embed>` fetch via MO `attributes`.
        {
          const nsOnlyObj = new FakeObjectElement();
          nsOnlyObj.setAttributeNS('http://example.com/ns', 'data', '/good.svg');
          assert.equal(nsOnlyObj.getAttribute('data'), '/good.svg', 'DOM getAttribute returns namespaced attr');
          assert.equal(nsOnlyObj.getAttributeNS(null, 'data'), null, 'DOM getAttributeNS(null) returns null');
          const nsOnlyEmb = new FakeEmbedElement();
          nsOnlyEmb.setAttributeNS('http://example.com/ns', 'src', '/good.svg');
          const goodCallsBeforeNsOnly = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
          rootBody.appendChild(nsOnlyObj);
          rootBody.appendChild(nsOnlyEmb);
          moCallback([{ type: 'childList', addedNodes: [nsOnlyObj, nsOnlyEmb], removedNodes: [] }]);
          handle.scan(rootBody);
          await flush();
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
            goodCallsBeforeNsOnly,
            'non-null-namespace data/src MUST NOT trigger fetch on childList/scan'
          );
          assert.equal(
            nsOnlyObj.getAttributeNS(null, 'data'),
            null,
            'non-null-namespace data MUST NOT materialize real null-ns blob: attribute'
          );
          assert.equal(
            nsOnlyEmb.getAttributeNS(null, 'src'),
            null,
            'non-null-namespace src MUST NOT materialize real null-ns blob: attribute'
          );

          // Non-null-namespace MO `attributes` record during an in-flight `<embed>` fetch must NOT abort it:
          const nsAttrEmb = new FakeEmbedElement();
          rootBody.appendChild(nsAttrEmb);
          nsAttrEmb.src = '/deferred-ka.svg';
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, '<embed> fetch should be in flight');
          nsAttrEmb.setAttributeNS('http://example.com/ns', 'src', '/ignored-ns.svg');
          moCallback([
            {
              type: 'attributes',
              target: nsAttrEmb,
              attributeName: 'src',
              attributeNamespace: 'http://example.com/ns',
              addedNodes: [],
              removedNodes: [],
            },
          ]);
          const releaseNsEmb = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseNsEmb();
          await flush();
          const nsAttrEmbBlob = nsAttrEmb.getAttributeNS(null, 'src');
          assert.ok(
            nsAttrEmbBlob && nsAttrEmbBlob.startsWith(`blob:${swOrigin}/`),
            'non-null-namespace MO attributes mutation MUST NOT abort in-flight <embed> fetch'
          );
          nsAttrEmb.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [nsAttrEmb] }]);
          await flush();
          assert.ok(revokedUrls.includes(nsAttrEmbBlob));

          // Minimal test double without `getAttributeNS` still falls back to `getAttribute`:
          const minObj = new FakeObjectElement();
          minObj.getAttributeNS = undefined;
          minObj._attrs.set('data', '/good.svg');
          rootBody.appendChild(minObj);
          handle.scan(rootBody);
          await flush();
          const liveMinObj = minObj._replacedBy || minObj;
          const minBlob = liveMinObj.getAttribute('data');
          assert.ok(minBlob && minBlob.startsWith(`blob:${swOrigin}/`), 'fallback without getAttributeNS must work');
          liveMinObj.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [liveMinObj] }]);
          await flush();
          assert.ok(revokedUrls.includes(minBlob));
        }

        // (x) Same-turn unhooked `setAttributeNS(null, 'data', '/raw.svg')` on an ALREADY-LOADED Blink
        //     `<object>` followed by hooked write (`data = ...`, `data = ''` -> `data = ...`, or
        //     `removeAttribute('data')` -> `data = ...`) MUST latch `blinkFallbackLatched` & clone/replace!
        for (const kind of ['same-url-write', 'empty-then-write', 'remove-then-write']) {
          const loadedObj = new FakeObjectElement();
          rootBody.appendChild(loadedObj);
          loadedObj.data = '/good.svg';
          await flush();
          const firstBlob = loadedObj.getAttributeNS(null, 'data');
          assert.ok(firstBlob && firstBlob.startsWith(`blob:${swOrigin}/`), `${kind}: initial load`);
          assert.equal(loadedObj._replacedBy, undefined, `${kind}: initial JS load updates in-place`);
          // Same-turn unhooked raw HTTP write latches Blink's C++ fallback state:
          FakeElement.prototype.setAttributeNS.call(loadedObj, null, 'data', '/raw-latched.svg');
          if (kind === 'same-url-write') {
            loadedObj.data = '/good.svg';
          } else if (kind === 'empty-then-write') {
            loadedObj.data = '';
            loadedObj.data = '/good.svg';
          } else {
            loadedObj.removeAttribute('data');
            loadedObj.data = '/good.svg';
          }
          await flush();
          assert.ok(
            loadedObj._replacedBy instanceof FakeObjectElement,
            `${kind}: same-turn unhooked setAttributeNS + hooked mutation on loaded <object> MUST latch & clone on Blink`
          );
          const clonedObj = loadedObj._replacedBy;
          const clonedBlob = clonedObj.getAttributeNS(null, 'data');
          assert.ok(clonedBlob && clonedBlob.startsWith(`blob:${swOrigin}/`), `${kind}: clone gets blob:`);
          clonedObj.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [clonedObj] }]);
          await flush();
          assert.ok(revokedUrls.includes(clonedBlob));
        }

        // (xi) Same-turn `<embed>` detach + unhooked `setAttributeNS(null, 'src', '/good.svg')` +
        //      re-attach during an initial in-flight fetch MUST detect drift via `inFlightRawAttr`!
        {
          const embDrift = new FakeEmbedElement();
          rootBody.appendChild(embDrift);
          const goodCallsBeforeEmbDrift = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
          embDrift.src = '/deferred-ka.svg';
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, '<embed> initial deferred fetch should be in flight');
          assert.equal(embDrift.getAttributeNS(null, 'src'), null, '<embed> has no placeholder src attr');
          // Detach + unhooked setAttributeNS + re-attach in same turn (only childList MO record fires!):
          embDrift.isConnected = false;
          FakeElement.prototype.setAttributeNS.call(embDrift, null, 'src', '/good.svg');
          embDrift.isConnected = true;
          moCallback([{ type: 'childList', addedNodes: [embDrift], removedNodes: [embDrift] }]);
          const releaseStaleEmb = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseStaleEmb();
          await flush();
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
            goodCallsBeforeEmbDrift + 1,
            'same-turn <embed> detach + unhooked setAttributeNS + re-attach MUST fetch /good.svg'
          );
          const embDriftBlob = embDrift.getAttributeNS(null, 'src');
          assert.ok(
            embDriftBlob && embDriftBlob.startsWith(`blob:${swOrigin}/`),
            'drifted <embed> MUST load /good.svg blob'
          );
          embDrift.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [embDrift] }]);
          await flush();
          assert.ok(revokedUrls.includes(embDriftBlob));
        }

        // (xii) Live queued MO `attributes` records MUST NOT clobber or abort subsequent same-turn
        //       hooked writes (different URL after unhooked setAttributeNS, `<embed>` empty -> URL),
        //       while preserving OTHER elements' queued MO records AND honoring post-write unhooked writes!
        {
          const loadedDiffObj = new FakeObjectElement();
          const bystanderObj = new FakeObjectElement();
          rootBody.appendChild(loadedDiffObj);
          rootBody.appendChild(bystanderObj);
          loadedDiffObj.data = '/good.svg';
          await flush();
          const spriteCallsBefore = fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length;
          const rawCallsBefore = fetchCalls.filter((c) => c.url.endsWith('/raw-stale.svg')).length;
          const shadowCallsBefore = fetchCalls.filter((c) => c.url.endsWith('/shadow.svg')).length;
          // Queue a bystander MO record AND an unhooked raw write on loadedDiffObj in the same turn:
          FakeElement.prototype.setAttributeNS.call(bystanderObj, null, 'data', '/shadow.svg');
          FakeElement.prototype.setAttributeNS.call(loadedDiffObj, null, 'data', '/raw-stale.svg');
          loadedDiffObj.data = '/sprite.svg';
          await flush();
          assert.ok(
            loadedDiffObj._replacedBy instanceof FakeObjectElement,
            'same-turn unhooked setAttributeNS + hooked different-URL write MUST latch & clone'
          );
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length,
            spriteCallsBefore + 1,
            'hooked /sprite.svg MUST NOT be aborted by queued MO record from earlier setAttributeNS'
          );
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/raw-stale.svg')).length,
            rawCallsBefore,
            'stale /raw-stale.svg MUST NOT be fetched after hooked /sprite.svg superseded it'
          );
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/shadow.svg')).length,
            shadowCallsBefore + 1,
            'bystander element queued MO record MUST still be delivered after takeRecords()'
          );
          const diffClone = loadedDiffObj._replacedBy;
          const diffBlob = diffClone.getAttributeNS(null, 'data');
          assert.ok(diffBlob && diffBlob.startsWith(`blob:${swOrigin}/`));
          const liveBystander = bystanderObj._replacedBy || bystanderObj;
          const bystanderBlob = liveBystander.getAttributeNS(null, 'data');
          assert.ok(bystanderBlob && bystanderBlob.startsWith(`blob:${swOrigin}/`));
          diffClone.isConnected = false;
          liveBystander.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [diffClone, liveBystander] }]);
          await flush();
          assert.ok(revokedUrls.includes(diffBlob));
          assert.ok(revokedUrls.includes(bystanderBlob));

          // Post-write unhooked setAttributeNS AFTER hooked write MUST still win!
          const afterWriteObj = new FakeObjectElement();
          rootBody.appendChild(afterWriteObj);
          const shadowBeforeAfter = fetchCalls.filter((c) => c.url.endsWith('/shadow.svg')).length;
          afterWriteObj.data = '/good.svg';
          FakeElement.prototype.setAttributeNS.call(afterWriteObj, null, 'data', '/shadow.svg');
          await flush();
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/shadow.svg')).length,
            shadowBeforeAfter + 1,
            'unhooked setAttributeNS AFTER hooked write MUST still be observed and fetched'
          );
          const liveAfter = afterWriteObj._replacedBy || afterWriteObj;
          const afterBlob = liveAfter.getAttributeNS(null, 'data');
          assert.ok(afterBlob && afterBlob.startsWith(`blob:${swOrigin}/`));
          liveAfter.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [liveAfter] }]);
          await flush();
          assert.ok(revokedUrls.includes(afterBlob));

          // Same-turn `<embed>` empty -> same-origin MUST NOT be aborted by queued MO record!
          const embEmptyToGood = new FakeEmbedElement();
          rootBody.appendChild(embEmptyToGood);
          embEmptyToGood.src = '';
          embEmptyToGood.src = '/good.svg';
          await flush();
          const embEmptyBlob = embEmptyToGood.getAttributeNS(null, 'src');
          assert.ok(
            embEmptyBlob && embEmptyBlob.startsWith(`blob:${swOrigin}/`),
            'same-turn <embed> empty -> /good.svg MUST NOT be aborted by queued MO record'
          );
          embEmptyToGood.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [embEmptyToGood] }]);
          await flush();
          assert.ok(revokedUrls.includes(embEmptyBlob));
        }

        // (xiii) Pre-existing non-null-namespace `data`/`src` attributes MUST NEVER be corrupted by
        //        `applyNativeAttr`/`removeNativeAttr` or misrouted by hooked `setAttribute`/`removeAttribute`!
        {
          const nsFirstObj = new FakeObjectElement();
          nsFirstObj.setAttributeNS('http://example.com/ns', 'data', 'keep-me');
          const goodBeforeNsFirst = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
          // Per DOM Standard, setAttribute('data', ...) updates the first matching (namespaced) attr, NOT null-ns:
          nsFirstObj.setAttribute('data', '/good.svg');
          rootBody.appendChild(nsFirstObj);
          await flush();
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
            goodBeforeNsFirst,
            'setAttribute("data", ...) targeting pre-existing namespaced attr MUST NOT fetch'
          );
          assert.equal(nsFirstObj.getAttributeNS('http://example.com/ns', 'data'), '/good.svg');
          assert.equal(nsFirstObj.getAttributeNS(null, 'data'), null);

          // IDL `obj.data = '/good.svg'` targets null-ns: MUST set null-ns blob and preserve namespaced attr!
          nsFirstObj.data = '/good.svg';
          await flush();
          const nsFirstBlob = nsFirstObj.getAttributeNS(null, 'data');
          assert.ok(
            nsFirstBlob && nsFirstBlob.startsWith(`blob:${swOrigin}/`),
            'applyNativeAttr MUST set null-ns data via setAttributeNS(null, ...) instead of corrupting namespaced attr'
          );
          assert.equal(
            nsFirstObj.getAttributeNS('http://example.com/ns', 'data'),
            '/good.svg',
            'pre-existing namespaced data attr MUST remain intact'
          );

          // Per DOM Standard, removeAttribute('data') removes ONLY the first matching (namespaced) attr!
          nsFirstObj.removeAttribute('data');
          await flush();
          assert.equal(nsFirstObj.getAttributeNS('http://example.com/ns', 'data'), null);
          assert.equal(
            nsFirstObj.getAttributeNS(null, 'data'),
            nsFirstBlob,
            'removeAttribute("data") targeting namespaced attr MUST NOT clear active null-ns blob'
          );
          assert.equal(revokedUrls.includes(nsFirstBlob), false);

          // Re-add namespaced attr first (ahead of null-ns) and disconnect: removeNativeAttr MUST remove ONLY null-ns!
          nsFirstObj.setAttributeNS('http://example.com/ns', 'data', 'keep-on-detach');
          nsFirstObj.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [nsFirstObj] }]);
          await flush();
          assert.ok(revokedUrls.includes(nsFirstBlob), 'disconnect MUST revoke null-ns blob');
          assert.equal(nsFirstObj.getAttributeNS(null, 'data'), null, 'disconnect MUST remove null-ns data');
          assert.equal(
            nsFirstObj.getAttributeNS('http://example.com/ns', 'data'),
            'keep-on-detach',
            'removeNativeAttr MUST NOT delete non-null-namespace data attr'
          );
        }

        // (xiv) Parser `<object data>`/`<embed src>` overwritten by inline script with 404 URL MUST NOT
        //       resurrect the stale parser URL when `DOMContentLoaded` calls `scan()`, and `scan()` during
        //       in-flight fetch after unhooked external write + same-turn hooked write MUST NOT falsely abort!
        {
          const syncFailObj = new FakeObjectElement();
          syncFailObj._attrs.set('data', '/good.svg');
          const syncFailEmb = new FakeEmbedElement();
          syncFailEmb._attrs.set('src', '/good.svg');
          rootBody.appendChild(syncFailObj);
          rootBody.appendChild(syncFailEmb);
          const goodBeforeSyncFail = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
          syncFailObj.data = '/parser-404.svg';
          syncFailEmb.src = '/parser-404.svg';
          await flush();
          handle.scan(rootBody);
          await flush();
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
            goodBeforeSyncFail,
            'scan() after failed inline-script override MUST NOT resurrect stale parser /good.svg'
          );
          syncFailObj.isConnected = false;
          syncFailEmb.isConnected = false;

          // Loaded `<object>` + unhooked external URL + same-turn hooked `/deferred-ka.svg` + mid-flight scan():
          const extInFlightObj = new FakeObjectElement();
          rootBody.appendChild(extInFlightObj);
          extInFlightObj.data = '/good.svg';
          await flush();
          FakeElement.prototype.setAttributeNS.call(extInFlightObj, null, 'data', 'https://external.example/x.svg');
          extInFlightObj.data = '/deferred-ka.svg';
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, '/deferred-ka.svg should be in flight');
          handle.scan(rootBody);
          const releaseExtInFlight = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseExtInFlight();
          await flush();
          assert.ok(
            extInFlightObj._replacedBy instanceof FakeObjectElement,
            'mid-flight scan() MUST NOT falsely abort hooked fetch via stale appliedAttrVal'
          );
          const extInFlightClone = extInFlightObj._replacedBy;
          const extInFlightBlob = extInFlightClone.getAttributeNS(null, 'data');
          assert.ok(extInFlightBlob && extInFlightBlob.startsWith(`blob:${swOrigin}/`));
          extInFlightClone.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [extInFlightClone] }]);
          await flush();
          assert.ok(revokedUrls.includes(extInFlightBlob));
        }

        // (xv) P2: Detached hooked write MUST increment `entry.gen` & abort any in-flight connected fetch
        //      so a superseded fetch can NEVER race-commit on same-turn re-attach OR error-clear a newer
        //      detached write, and detached unhooked writes followed by hooked writes MUST re-install placeholder!
        {
          // (xv-A) Same-turn detach -> hooked update -> re-attach race (both <object> and <embed>):
          for (const tag of ['object', 'embed']) {
            const raceEl = tag === 'object' ? new FakeObjectElement() : new FakeEmbedElement();
            const attrName = tag === 'object' ? 'data' : 'src';
            rootBody.appendChild(raceEl);
            const activeBefore = handle.getActiveBlobCount();
            const blobsBefore = createdBlobs.length;
            const goodBefore = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
            if (tag === 'object') raceEl.data = '/slow-race.svg';
            else raceEl.src = '/slow-race.svg';
            await new Promise((r) => setImmediate(r));
            assert.ok(pendingSlowRace, `${tag}: /slow-race.svg fetch should be in flight`);
            const staleCtrl = pendingSlowRace;
            pendingSlowRace = null;
            assert.equal(staleCtrl.signal?.aborted, false, `${tag}: in-flight signal starts unaborted`);

            // Same turn: detach -> hooked write -> re-attach, and resolve superseded fetch!
            raceEl.isConnected = false;
            if (tag === 'object') raceEl.data = '/good.svg';
            else raceEl.src = '/good.svg';
            assert.equal(
              staleCtrl.signal?.aborted,
              true,
              `${tag}: detached hooked write MUST synchronously abort superseded in-flight fetch`
            );
            raceEl.isConnected = true;
            staleCtrl.resolve();
            moCallback([{ type: 'childList', addedNodes: [raceEl], removedNodes: [raceEl] }]);
            await flush();

            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
              goodBefore + 1,
              `${tag}: newer detached write /good.svg MUST be fetched after same-turn re-attach`
            );
            const newNonPlaceholder = createdBlobs.slice(blobsBefore).filter((b) => b.size !== 41);
            assert.deepEqual(
              newNonPlaceholder.map((b) => b.size),
              [14],
              `${tag}: ONLY /good.svg (14 bytes) may commit — superseded /slow-race.svg (26 bytes) MUST NOT commit`
            );
            const finalBlob = raceEl.getAttributeNS(null, attrName);
            assert.equal(finalBlob, newNonPlaceholder[0].url, `${tag}: DOM attr must hold /good.svg blob`);
            assert.equal(handle.getActiveBlobCount(), activeBefore + 1);
            raceEl.isConnected = false;
            moCallback([{ type: 'childList', addedNodes: [], removedNodes: [raceEl] }]);
            await flush();
            assert.ok(revokedUrls.includes(finalBlob));
            assert.equal(handle.getActiveBlobCount(), activeBefore);
          }

          // (xv-B) Detach -> hooked update -> superseded fetch rejects while detached -> later re-attach:
          {
            const rejObj = new FakeObjectElement();
            rootBody.appendChild(rejObj);
            const activeBefore = handle.getActiveBlobCount();
            const goodBefore = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
            rejObj.data = '/slow-race.svg';
            await new Promise((r) => setImmediate(r));
            assert.ok(pendingSlowRace, '/slow-race.svg fetch should be in flight for reject race');
            const staleCtrl = pendingSlowRace;
            pendingSlowRace = null;
            const phBefore = rejObj.getAttributeNS(null, 'data');
            assert.ok(phBefore && phBefore.startsWith(`blob:${swOrigin}/`), 'placeholder should be installed');

            rejObj.isConnected = false;
            rejObj.data = '/good.svg';
            assert.equal(staleCtrl.signal?.aborted, true, 'superseded fetch must be aborted on detached write');
            staleCtrl.reject(new TypeError('superseded network error'));
            await flush();

            assert.equal(
              rejObj.getAttributeNS(null, 'data'),
              phBefore,
              'rejected superseded fetch MUST NOT clear placeholder or poison pendingRawAttr'
            );
            rejObj.isConnected = true;
            moCallback([{ type: 'childList', addedNodes: [rejObj], removedNodes: [] }]);
            await flush();

            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
              goodBefore + 1,
              're-attached element MUST still fetch pending /good.svg after superseded fetch rejected'
            );
            const rejFinalBlob = rejObj.getAttributeNS(null, 'data');
            assert.ok(
              rejFinalBlob && rejFinalBlob.startsWith(`blob:${swOrigin}/`) && rejFinalBlob !== phBefore,
              're-attached element MUST commit /good.svg blob'
            );
            assert.equal(rejObj._replacedBy, undefined, 'JS-created <object> stays in-place without clone');
            rejObj.isConnected = false;
            moCallback([{ type: 'childList', addedNodes: [], removedNodes: [rejObj] }]);
            await flush();
            assert.ok(revokedUrls.includes(rejFinalBlob));
            assert.equal(handle.getActiveBlobCount(), activeBefore);
          }

          // (xv-C) Detached unhooked setAttributeNS / removeAttributeNS followed by detached hooked write
          //        MUST re-install placeholder synchronously so attaching never leaks raw HTTP URL!
          {
            const detObj = new FakeObjectElement();
            detObj.isConnected = false;
            const spriteBefore = fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length;
            const leakBefore = fetchCalls.filter((c) => c.url.endsWith('/unhooked-leak.svg')).length;

            detObj.data = '/good.svg';
            const phUrl = detObj.getAttributeNS(null, 'data');
            assert.ok(phUrl && phUrl.startsWith(`blob:${swOrigin}/`), 'initial detached write installs placeholder');

            // Unhooked raw HTTP overwrite while detached (MO does not see detached node!):
            FakeElement.prototype.setAttributeNS.call(detObj, null, 'data', '/unhooked-leak.svg');
            assert.equal(detObj.getAttributeNS(null, 'data'), '/unhooked-leak.svg');
            // Subsequent hooked write while detached MUST re-install placeholder synchronously:
            detObj.data = '/sprite.svg';
            assert.equal(
              detObj.getAttributeNS(null, 'data'),
              phUrl,
              'detached hooked write after unhooked setAttributeNS MUST re-install placeholder blob'
            );

            // Same after detached unhooked removeAttributeNS:
            FakeElement.prototype.removeAttributeNS.call(detObj, null, 'data');
            assert.equal(detObj.getAttributeNS(null, 'data'), null);
            detObj.data = '/sprite.svg';
            assert.equal(
              detObj.getAttributeNS(null, 'data'),
              phUrl,
              'detached hooked write after unhooked removeAttributeNS MUST re-install placeholder blob'
            );

            // Attach to DOM -> fetches /sprite.svg in-place without leaking /unhooked-leak.svg!
            detObj.isConnected = true;
            rootBody.appendChild(detObj);
            moCallback([{ type: 'childList', addedNodes: [detObj], removedNodes: [] }]);
            await flush();
            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/unhooked-leak.svg')).length,
              leakBefore,
              'unhooked detached raw URL MUST NOT be fetched after hooked override'
            );
            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length,
              spriteBefore + 1,
              'hooked /sprite.svg MUST be fetched on attach'
            );
            assert.equal(detObj._replacedBy, undefined, 'placeholder kept Blink fallback unlatched (in-place update)');
            const detFinalBlob = detObj.getAttributeNS(null, 'data');
            assert.ok(detFinalBlob && detFinalBlob.startsWith(`blob:${swOrigin}/`) && detFinalBlob !== phUrl);
            detObj.isConnected = false;
            moCallback([{ type: 'childList', addedNodes: [], removedNodes: [detObj] }]);
            await flush();
            assert.ok(revokedUrls.includes(detFinalBlob));
          }

          // (xv-D) Already-loaded <object> (entry.blobUrl !== null) -> same-turn detach -> unhooked
          //        setAttributeNS(null, 'data', '/unhooked-leak.svg') -> hooked data = '/sprite.svg' ->
          //        same-turn re-attach MUST replace raw URL with placeholder BEFORE re-attach (no Blink
          //        fallback latch, no raw URL exposure) and revoke old blob when /sprite.svg commits!
          {
            const loadedRaceObj = new FakeObjectElement();
            const activeBefore = handle.getActiveBlobCount();
            const leakBefore = fetchCalls.filter((c) => c.url.endsWith('/unhooked-leak.svg')).length;
            const spriteBefore = fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length;
            rootBody.appendChild(loadedRaceObj);
            loadedRaceObj.data = '/good.svg';
            await flush();
            const firstBlob = loadedRaceObj.getAttributeNS(null, 'data');
            assert.ok(firstBlob && firstBlob.startsWith(`blob:${swOrigin}/`), 'initial /good.svg blob loaded');

            // Same turn: detach (before disconnectSweep runs!) -> unhooked raw write -> hooked write -> re-attach!
            loadedRaceObj.isConnected = false;
            FakeElement.prototype.setAttributeNS.call(loadedRaceObj, null, 'data', '/unhooked-leak.svg');
            assert.equal(loadedRaceObj.getAttributeNS(null, 'data'), '/unhooked-leak.svg');
            loadedRaceObj.data = '/sprite.svg';
            const afterHookAttr = loadedRaceObj.getAttributeNS(null, 'data');
            assert.ok(
              afterHookAttr && afterHookAttr.startsWith(`blob:${swOrigin}/`) && afterHookAttr !== firstBlob,
              `hooked detached write on loaded-blob element after unhooked mutation MUST install placeholder synchronously, got: ${afterHookAttr}`
            );
            loadedRaceObj.isConnected = true;
            moCallback([{ type: 'childList', addedNodes: [loadedRaceObj], removedNodes: [loadedRaceObj] }]);
            await flush();

            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/unhooked-leak.svg')).length,
              leakBefore,
              'unhooked raw URL MUST NOT be fetched'
            );
            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length,
              spriteBefore + 1,
              'hooked /sprite.svg MUST be fetched on same-turn re-attach'
            );
            assert.equal(
              loadedRaceObj._replacedBy,
              undefined,
              'placeholder before re-attach keeps Blink fallback unlatched (in-place update)'
            );
            const secondBlob = loadedRaceObj.getAttributeNS(null, 'data');
            assert.ok(
              secondBlob && secondBlob.startsWith(`blob:${swOrigin}/`) && secondBlob !== firstBlob && secondBlob !== afterHookAttr,
              're-attached element MUST commit /sprite.svg blob'
            );
            assert.ok(revokedUrls.includes(firstBlob), 'old /good.svg blob MUST be revoked when /sprite.svg commits');
            assert.equal(handle.getActiveBlobCount(), activeBefore + 1);
            loadedRaceObj.isConnected = false;
            moCallback([{ type: 'childList', addedNodes: [], removedNodes: [loadedRaceObj] }]);
            await flush();
            assert.ok(revokedUrls.includes(secondBlob));
            assert.equal(handle.getActiveBlobCount(), activeBefore);
          }
        }
      }

      // Cleanup revokes bare URLs cleanly:
      handle.cleanupAll();
      assert.ok(revokedUrls.includes(bareFragUrl2));
      assert.ok(revokedUrls.includes(bareEmbUrl));
      assert.ok(revokedUrls.includes(resumedBlob));
      assert.equal(handle.getActiveBlobCount(), 0);
      assert.equal(handle.getLiveBlobBytes(), 0);
    }
  } finally {
    console.error = savedErr;
    if (savedLoc === undefined) delete globalThis.location;
    else globalThis.location = savedLoc;
    if (savedDoc === undefined) delete globalThis.document;
    else globalThis.document = savedDoc;
    if (savedWin === undefined) delete globalThis.window;
    else globalThis.window = savedWin;
    if (savedElem === undefined) delete globalThis.Element;
    else globalThis.Element = savedElem;
    if (savedObjEl === undefined) delete globalThis.HTMLObjectElement;
    else globalThis.HTMLObjectElement = savedObjEl;
    if (savedEmbEl === undefined) delete globalThis.HTMLEmbedElement;
    else globalThis.HTMLEmbedElement = savedEmbEl;
    if (savedMO === undefined) delete globalThis.MutationObserver;
    else globalThis.MutationObserver = savedMO;
  }
});
