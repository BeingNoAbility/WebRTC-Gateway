import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import * as esbuild from '../../web/node_modules/esbuild/lib/main.js';
import { getLoaderBuildCount, loadTsModule, repoRoot } from './_loader.mjs';

test('Wave 1A.1: _loader.mjs memoizes esbuild.build() and supports { fresh: true } without rebuilding', async () => {
  const before = getLoaderBuildCount();
  const m1 = await loadTsModule('web/src/shared/csp.ts');
  const afterFirst = getLoaderBuildCount();
  const m2 = await loadTsModule('web/src/shared/csp.ts');
  const afterSecond = getLoaderBuildCount();
  assert.equal(m1, m2, 'repeated loadTsModule() must return identical cached module instance');
  assert.equal(afterSecond, afterFirst, 'repeated loadTsModule() must not invoke esbuild.build() again');
  assert.ok(afterFirst <= before + 1);

  // Key canonicalization: equivalent define object key order hits the same cache entry.
  const d1 = await loadTsModule('web/src/shared/csp.ts', {
    define: { __A__: '1', __B__: '2' },
  });
  const countD1 = getLoaderBuildCount();
  const d2 = await loadTsModule('web/src/shared/csp.ts', {
    define: { __B__: '2', __A__: '1' },
  });
  assert.equal(d1, d2, 'equivalent define keys in different insertion order must share cache entry');
  assert.equal(getLoaderBuildCount(), countD1);

  // { fresh: true } returns a brand-new module instance while still reusing compiled code cache.
  const fresh1 = await loadTsModule('web/src/shared/csp.ts', { fresh: true });
  const fresh2 = await loadTsModule('web/src/shared/csp.ts', { fresh: true });
  assert.notEqual(fresh1, m1, '{ fresh: true } must return a distinct module instance');
  assert.notEqual(fresh1, fresh2, 'consecutive { fresh: true } calls must return distinct instances');
  assert.equal(getLoaderBuildCount(), countD1, '{ fresh: true } must reuse compiled code cache');
});

test('Wave 1C.1: shared/csp.ts enforces W3C CSP3 §2.2.1 first-directive-wins, ASCII lowercase & case-preserving nonces', async () => {
  const cspMod = await loadTsModule('web/src/shared/csp.ts');

  // First-directive-wins + original case preserved on nonce tokens + Kelvin sign U+212A never folds to 'k'.
  const dirs = cspMod.parseCspPolicy(
    "  SCRIPT-SRC  'nonce-AbCdEf123==' ; script-src 'unsafe-inline' ; \u212Aey-src 'none' ; ; default-src 'self' "
  );
  assert.deepEqual(
    dirs.map((d) => ({ name: d.name, tokens: d.tokens })),
    [
      { name: 'script-src', tokens: ["'nonce-AbCdEf123=='"] },
      { name: '\u212Aey-src', tokens: ["'none'"] },
      { name: 'default-src', tokens: ["'self'"] },
    ]
  );

  // Multi-policy comma splitting with early exit on `return false`.
  const visited = [];
  cspMod.forEachCspPolicy(
    ["default-src 'none', frame-ancestors 'self'", "object-src 'none'"],
    (policyDirs) => {
      visited.push(policyDirs.map((d) => d.name));
      if (policyDirs.some((d) => d.name === 'frame-ancestors')) {
        return false;
      }
    }
  );
  assert.deepEqual(visited, [['default-src'], ['frame-ancestors']]);
});

test('Wave 1C.2 & 1C.3: shared cookie hygiene helpers & TunnelBridge IPC parsers reject malformed payloads', async () => {
  const ipcMod = await loadTsModule('web/src/shared/ipc.ts');
  const hdrMod = await loadTsModule('web/src/shared/http_headers.ts');

  assert.equal(ipcMod.MAX_CLIENT_COOKIE_PATH_BYTES, 1024);
  assert.equal(ipcMod.hasAsciiControlChar('ok/path'), false);
  assert.equal(ipcMod.hasAsciiControlChar('bad\x00path'), true);
  assert.equal(ipcMod.hasAsciiControlChar('bad\x1fpath'), true);
  assert.equal(ipcMod.hasAsciiControlChar('bad\x7fpath'), true);

  assert.equal(ipcMod.isValidClientCookiePath('/' + 'a'.repeat(1023)), true);
  assert.equal(ipcMod.isValidClientCookiePath('/' + 'a'.repeat(1024)), false, '1025B path must fail');
  assert.equal(ipcMod.isValidClientCookiePath('relative/path'), false, 'non-leading-slash path must fail');
  assert.equal(ipcMod.isValidClientCookiePath('/semi;colon'), false, 'semicolon in path must fail');
  assert.equal(ipcMod.isValidClientCookiePath('/ctl\r\n'), false, 'CRLF in path must fail');

  assert.equal(hdrMod.GATEWAY_INTERNAL_HEADERS.BODY_LENGTH, 'x-p2p-body-length');
  assert.equal(hdrMod.GATEWAY_INTERNAL_HEADERS.SW_EVICTED, 'x-p2p-sw-evicted');
  assert.equal(hdrMod.GATEWAY_INTERNAL_HEADERS.TUNNEL_UNAVAILABLE, 'x-p2p-tunnel-unavailable');

  // IPC parsers reject wrong message types / non-records and sanitize malformed nested items.
  assert.equal(ipcMod.parseTunnelFetchRequestMsg(null), null);
  assert.equal(ipcMod.parseTunnelFetchRequestMsg({ type: 'WRONG' }), null);
  const parsedFetch = ipcMod.parseTunnelFetchRequestMsg({
    type: 'TUNNEL_FETCH_REQUEST',
    reqId: 'r1',
    tabId: 't1',
    method: 'POST',
    target: '/api',
    headers: [{ name: 'accept', value: '*/*' }, { name: 123, value: 'bad' }, null],
    hasBody: false,
    cookieMutations: [
      { op: 'set', name: 'ok', value: 'v', path: '/' },
      { op: 'set', name: 'bad', value: 'a;b', path: '/' },
    ],
  });
  assert.ok(parsedFetch);
  assert.deepEqual(parsedFetch.headers, [{ name: 'accept', value: '*/*' }]);
  assert.deepEqual(parsedFetch.cookieMutations, [{ op: 'set', name: 'ok', value: 'v', path: '/' }]);

  assert.equal(ipcMod.parseTunnelWsOpenMsg({ type: 'TUNNEL_FETCH_REQUEST' }), null);
  const parsedWs = ipcMod.parseTunnelWsOpenMsg({
    type: 'TUNNEL_WS_OPEN',
    wsId: 'ws1',
    target: '/ws',
    protocols: ['chat', 42, null],
  });
  assert.ok(parsedWs);
  assert.deepEqual(parsedWs.protocols, ['chat']);
});

test('Wave 1B.4: ESM #p2p_b= fragment bootstrap, zero worker_boot.js & BOM/hashbang ordering', async () => {
  const htmlMod = await loadTsModule('web/src/sw/html_injector.ts');
  const fetchMod = await loadTsModule('web/src/sw/fetch_router.ts');
  const esmMod = await loadTsModule('web/src/patch/worker_esm_patch.ts');

  const swOrigin = 'https://sbx-w1.sandbox.example';
  const backendOrigin = 'http://192.0.2.50:8080';
  const encodedBackend = encodeURIComponent(backendOrigin);

  // worker_boot.js artifacts are fully deleted (eliminates Firefox default-src 'none' NS_ERROR_CONTENT_BLOCKED).
  assert.equal('GATEWAY_WORKER_BOOT_SCRIPT_PATH' in htmlMod, false);
  assert.equal('buildWorkerBootScriptPayload' in htmlMod, false);
  assert.equal('GATEWAY_WORKER_BOOT_SCRIPT_PATH' in fetchMod, false);
  assert.equal('handleWorkerBootScriptRequest' in fetchMod, false);

  // CSP rewrite for workers permits ONLY network-served worker_esm_patch + patch (never worker_boot.js).
  const rWorkerCsp = fetchMod.rewriteUpstreamCsp("default-src 'none'; connect-src 'self'", {
    swOrigin,
    forWorker: true,
  });
  assert.equal(
    rWorkerCsp.policy,
    `default-src 'none'; connect-src 'self'; script-src ${swOrigin}/__p2p_gw__/assets/worker_esm_patch.js ${swOrigin}/__p2p_gw__/assets/patch.js`
  );
  assert.equal(rWorkerCsp.policy.includes('worker_boot.js'), false);

  // resolveWorkerEsmPatchAssetUrl validates prefix Fail-Closed.
  const origUrl = globalThis.__P2P_GW_WORKER_ESM_PATCH_URL__;
  try {
    globalThis.__P2P_GW_WORKER_ESM_PATCH_URL__ = 'https://evil.example/x.js';
    assert.equal(htmlMod.resolveWorkerEsmPatchAssetUrl(), '/__p2p_gw__/assets/worker_esm_patch.js');
    globalThis.__P2P_GW_WORKER_ESM_PATCH_URL__ = '/__p2p_gw__/assets/worker_esm_patch.deadbeef01.js';
    assert.equal(
      htmlMod.resolveWorkerEsmPatchAssetUrl(),
      '/__p2p_gw__/assets/worker_esm_patch.deadbeef01.js'
    );

    // P1-2 + P1-3: ESM Worker emits a single static import with #p2p_b= directly after BOM + hashbang
    // (before any `'use strict'` or user imports), with zero worker_boot.js and zero secrets.
    const src = `\uFEFF#!/usr/bin/env node\n'use strict';\nimport './dep.js';\nexport const v = 1;`;
    const injected = htmlMod.injectWorkerBootstrap(src, swOrigin, { backendOrigin }, { isModule: true });
    assert.equal(injected.charCodeAt(0), 0xfeff, 'UTF-8 BOM must stay at index 0');
    const expectedImport = `import "${swOrigin}/__p2p_gw__/assets/worker_esm_patch.deadbeef01.js#p2p_b=${encodedBackend}";\n`;
    assert.ok(
      injected.startsWith(`\uFEFF#!/usr/bin/env node\n${expectedImport}'use strict';\nimport './dep.js';`),
      `ESM static import must land directly after BOM+hashbang, got:\n${injected}`
    );
    assert.equal(injected.includes('worker_boot.js'), false);

    // Empty backendOrigin (static mode) omits #p2p_b= fragment cleanly.
    const staticInjected = htmlMod.injectWorkerBootstrap(
      `export const ok = 1;`,
      swOrigin,
      { backendOrigin: '' },
      { isModule: true }
    );
    assert.equal(
      staticInjected,
      `import "${swOrigin}/__p2p_gw__/assets/worker_esm_patch.deadbeef01.js";\nexport const ok = 1;`
    );
  } finally {
    if (origUrl === undefined) delete globalThis.__P2P_GW_WORKER_ESM_PATCH_URL__;
    else globalThis.__P2P_GW_WORKER_ESM_PATCH_URL__ = origUrl;
  }

  // parseWorkerEsmConfigFromUrl + installWorkerEsmPatch: parses #p2p_b= fragment without __P2P_GW_WORKER_CFG__.
  assert.deepEqual(
    esmMod.parseWorkerEsmConfigFromUrl(
      `${swOrigin}/__p2p_gw__/assets/worker_esm_patch.deadbeef01.js#p2p_b=${encodedBackend}`
    ),
    { currentOrigin: swOrigin, backendOrigin }
  );
  assert.deepEqual(
    esmMod.parseWorkerEsmConfigFromUrl(`${swOrigin}/__p2p_gw__/assets/worker_esm_patch.deadbeef01.js`),
    { currentOrigin: swOrigin, backendOrigin: '' }
  );
  assert.equal(
    esmMod.parseWorkerEsmConfigFromUrl('data:text/javascript;base64,Cg==#fresh=1'),
    null,
    'non-HTTP data: URL without #p2p_b= must return null so Node unit tests can use global fallback'
  );

  // Runtime test: installWorkerEsmPatch(moduleUrl) installs fetch rewriting purely from #p2p_b= fragment!
  const origFetch = globalThis.fetch;
  const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
  const origCfg = globalThis.__P2P_GW_WORKER_CFG__;
  const origFlag = globalThis.__P2P_GW_ESM_PATCH__;
  const origInstalled = globalThis.__P2P_GW_PATCH_INSTALLED__;
  const seenUrls = [];
  try {
    delete globalThis.__P2P_GW_WORKER_CFG__;
    delete globalThis.__P2P_GW_ESM_PATCH__;
    delete globalThis.__P2P_GW_PATCH_INSTALLED__;
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: { origin: swOrigin, href: `${swOrigin}/worker.mjs` },
    });
    globalThis.fetch = async (u) => {
      seenUrls.push(String(u));
      return { ok: true };
    };
    const installed = esmMod.installWorkerEsmPatch(
      `${swOrigin}/__p2p_gw__/assets/worker_esm_patch.abc123.js#p2p_b=${encodedBackend}`
    );
    assert.equal(installed, true);
    await globalThis.fetch(`${backendOrigin}/api/from-hash?k=1`);
    await globalThis.fetch('https://external.example/keep');
    assert.deepEqual(seenUrls, ['/api/from-hash?k=1', 'https://external.example/keep']);

    // Opaque `location.origin === 'null'` must fall back to module URL origin in BOTH
    // worker_esm_patch.ts and worker_fetch_patch.ts (preserving same-origin body-length tagging).
    delete globalThis.__P2P_GW_ESM_PATCH__;
    delete globalThis.__P2P_GW_PATCH_INSTALLED__;
    const seenOpaque = [];
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: { origin: 'null', href: 'blob:null/opaque-worker' },
    });
    globalThis.fetch = async (u, init) => {
      seenOpaque.push({
        url: String(u),
        bodyLen: init?.headers ? new Headers(init.headers).get('x-p2p-body-length') : null,
      });
      return { ok: true };
    };
    const installedOpaque = esmMod.installWorkerEsmPatch(
      `${swOrigin}/__p2p_gw__/assets/worker_esm_patch.abc123.js#p2p_b=${encodedBackend}`
    );
    assert.equal(installedOpaque, true);
    await globalThis.fetch(`${backendOrigin}/api/opaque-post`, { method: 'POST', body: 'hello' });
    await globalThis.fetch('/relative-in-opaque');
    assert.deepEqual(seenOpaque, [
      { url: `${swOrigin}/api/opaque-post`, bodyLen: '5' },
      { url: '/relative-in-opaque', bodyLen: null },
    ]);

    // Real ESM `import.meta.url` auto-bootstrap test via dynamic `import(dataUrl + '#p2p_b=...')`.
    delete globalThis.__P2P_GW_ESM_PATCH__;
    delete globalThis.__P2P_GW_PATCH_INSTALLED__;
    const seenAuto = [];
    Object.defineProperty(globalThis, 'location', {
      configurable: true,
      value: { origin: swOrigin, href: `${swOrigin}/worker.mjs` },
    });
    globalThis.fetch = async (u) => {
      seenAuto.push(String(u));
      return { ok: true };
    };
    const builtEsm = await esbuild.build({
      entryPoints: [path.resolve(repoRoot, 'web/src/patch/worker_esm_patch.ts')],
      bundle: true,
      write: false,
      format: 'esm',
      platform: 'neutral',
      target: ['es2022'],
    });
    const autoDataUrl =
      `data:text/javascript;base64,${Buffer.from(builtEsm.outputFiles[0].text).toString('base64')}` +
      `#p2p_b=${encodedBackend}`;
    await import(autoDataUrl);
    assert.equal(globalThis.__P2P_GW_ESM_PATCH__, true);
    await globalThis.fetch(`${backendOrigin}/api/from-import-meta`);
    assert.deepEqual(seenAuto, ['/api/from-import-meta']);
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
});

test('Wave 1B Deterministic Module-Worker Signaling, Unicode Directive Prologues, 3xx Redirects, Nested/Child Workers & Bridge Hygiene', async () => {
  const htmlMod = await loadTsModule('web/src/sw/html_injector.ts');
  const fetchMod = await loadTsModule('web/src/sw/fetch_router.ts');
  const regMod = await loadTsModule('web/src/sw/session_registry.ts');
  const workerPatchMod = await loadTsModule('web/src/patch/worker_fetch_patch.ts');
  const childIframeMod = await loadTsModule('web/src/patch/child_iframe_patch.ts');
  const bridgeMod = await loadTsModule('web/src/portal/core/bridge.ts');

  const swOrigin = 'https://sbx-rev.sandbox.example';
  const portalOrigin = 'https://portal.example';
  const backendOrigin = 'http://192.0.2.55:8080';

  // 1. Hand-rolled JS lexer `hasStaticModuleSyntax()` is completely removed (zero Classic Worker FPs).
  assert.equal('hasStaticModuleSyntax' in htmlMod, false);

  // 2. P1-3 + R2-NEW-P1-1: findWorkerBootstrapInsertOffset — ESM inserts directly at afterHeader;
  //    Classic preserves multi-directive prologues (including Unicode whitespace/line terminators)
  //    and never splits multiline expression continuations (including `in\u00a0{}` / `instanceof\u00a0String`).
  const expectedEsmPrefix = `import "${swOrigin}/__p2p_gw__/assets/worker_esm_patch.js#p2p_b=${encodeURIComponent(backendOrigin)}";\n`;
  for (const exprSrc of [
    `"use strict".length;\npostMessage(1);`,
    `'use strict' + 'x';\npostMessage(1);`,
    `"use strict"\n.length;\npostMessage(1);`,
    `"use strict" // trailing comment\n.length;\npostMessage(1);`,
    `"use strict" /*\n*/ .length;\npostMessage(1);`,
    `'use strict'\nimport './dep.js';`,
  ]) {
    const out = htmlMod.injectWorkerBootstrap(exprSrc, swOrigin, { backendOrigin }, { isModule: true });
    assert.equal(
      out,
      `${expectedEsmPrefix}${exprSrc}`,
      `ESM must insert static import directly at afterHeader without directive scanning, got:\n${out}`
    );
  }

  // Classic multi-directive prologues (including U+3000, U+2028, U+2029, U+00A0) preserve strict mode!
  for (const multiDir of [
    `"use asm";\n"use strict";\nreturn (function(){ return this === undefined; })();`,
    `"license header"\n'use strict'\nreturn (function(){ return this === undefined; })();`,
    `"a" /*\n*/ ; "use strict";\nreturn (function(){ return this === undefined; })();`,
    `'use strict'\n!function(){ globalThis.__t = (this === undefined); }();\nreturn globalThis.__t;`,
    `"use strict"\u3000;\u3000\nreturn (function(){ return this === undefined; })();`,
    `"use strict"\u2028return (function(){ return this === undefined; })();`,
    `"use strict"\u3000\nreturn (function(){ return this === undefined; })();`,
    `"a\u2028b";\n"use strict"\u2029return (function(){ return this === undefined; })();`,
    `"use strict"\u2029return (function(){ return this === undefined; })();`,
    `"use strict"\nreturn instanceofFoo();\nfunction instanceofFoo(){ return (function(){ return this === undefined; })(); }`,
    `"use strict"\nreturn in\\u0061();\nfunction ina(){ return (function(){ return this === undefined; })(); }`,
    `"use strict"\nreturn instanceof\\u0061();\nfunction instanceofa(){ return (function(){ return this === undefined; })(); }`,
  ]) {
    const out = htmlMod.injectWorkerBootstrap(multiDir, swOrigin, { backendOrigin }, { isModule: false });
    const cfgIdx = out.indexOf('globalThis.__P2P_GW_WORKER_CFG__=');
    const strictIdx = out.indexOf('use strict');
    assert.ok(
      cfgIdx > strictIdx,
      `Classic multi-directive prologue must stay ahead of bootstrap, got:\n${out}`
    );
    const origImportScripts = globalThis.importScripts;
    const origCfg = globalThis.__P2P_GW_WORKER_CFG__;
    try {
      globalThis.importScripts = () => {};
      const isStrict = new Function(out)();
      assert.equal(isStrict, true, `Classic strict mode must remain active for:\n${multiDir}`);
    } finally {
      if (origImportScripts === undefined) delete globalThis.importScripts;
      else globalThis.importScripts = origImportScripts;
      if (origCfg === undefined) delete globalThis.__P2P_GW_WORKER_CFG__;
      else globalThis.__P2P_GW_WORKER_CFG__ = origCfg;
      delete globalThis.__t;
    }
  }

  // Classic multiline non-directive expressions (including all ECMA-262 Unicode whitespace) MUST NOT be split!
  for (const nonDirExpr of [
    `"use strict"\n.length;\npostMessage(1);`,
    `"use strict" // trailing comment\n.length;\npostMessage(1);`,
    `"use strict" /*\n*/ .length;\npostMessage(1);`,
    `"use strict"\n[0];\npostMessage(1);`,
    `"use strict"\n+ "x";\npostMessage(1);`,
    `"use strict"\n!= 1;\npostMessage(1);`,
    `"use strict"\nin {};\npostMessage(1);`,
    `"use strict"\ninstanceof String;\npostMessage(1);`,
    `"use strict"\n? 1 : 2;\npostMessage(1);`,
    `"use strict"\n/ 2;\npostMessage(1);`,
    // R2-NEW-P1-1: ECMA-262 non-ASCII whitespace & line terminators after `in` / `instanceof` and between lines
    `"use strict"\nin\u00a0{};\npostMessage(1);`,
    `"use strict"\ninstanceof\u00a0String;\npostMessage(1);`,
    `"use strict"\n\u3000in\u3000{};\npostMessage(1);`,
    `"use strict"\u2028in\u2028{};\npostMessage(1);`,
    `"use strict"\u2029instanceof\u2003String;\npostMessage(1);`,
    `"use strict"\nin\u1680{};\npostMessage(1);`,
    `"use strict"\nin\u202f{};\npostMessage(1);`,
    `"use strict"\nin\u205f{};\npostMessage(1);`,
    `"use strict"\nin\ufeff{};\npostMessage(1);`,
    `"use strict"\nin\u000b{};\npostMessage(1);`,
    `"use strict"\nin\u000c{};\npostMessage(1);`,
  ]) {
    const out = htmlMod.injectWorkerBootstrap(nonDirExpr, swOrigin, { backendOrigin }, { isModule: false });
    assert.ok(
      out.endsWith(nonDirExpr),
      `Classic multiline expression must NOT be split, got:\n${out}`
    );
    assert.doesNotThrow(
      () => new Function(out),
      `Injected Classic multiline expression must parse with zero SyntaxError:\n${out}`
    );
  }

  // 3. SessionRegistry module worker hints: FIFO ref-counting, TTL expiry, tab isolation, and cleanup.
  const reg = new regMod.SessionRegistry(new Set([portalOrigin]));
  const ch1 = new MessageChannel();
  const ch2 = new MessageChannel();
  try {
    reg.attachPort('tab-1', portalOrigin, { nodeId: 'n1', backendOrigin, sameSiteMode: false }, ch1.port1);
    reg.attachPort('tab-2', portalOrigin, { nodeId: 'n2', backendOrigin, sameSiteMode: false }, ch2.port1);
    reg.bindClient('c1', 'tab-1', true);
    reg.bindClient('c2', 'tab-2', true);

    assert.equal(reg.registerModuleWorkerHint('unbound', '/w.mjs', 1000), false);
    assert.equal(reg.registerModuleWorkerHint('c1', '/__p2p_gw__/sw.js', 1000), false);
    assert.equal(reg.registerModuleWorkerHintForTab('missing-tab', '/w.mjs', 1000), false);
    assert.equal(reg.registerModuleWorkerHintForTab('tab-1', '/__p2p_gw__/sw.js', 1000), false);
    assert.equal(reg.registerModuleWorkerHint('c1', '/single.mjs', 1000), true);
    assert.equal(reg.registerModuleWorkerHint('c1', '/single.mjs', 1001), true);

    // Tab isolation: tab-2 cannot consume tab-1's hint.
    assert.equal(reg.consumeModuleWorkerHint('tab-2', '/single.mjs', 1002), false);
    // Ref-counted consumption: 2 registrations -> exactly 2 consumptions, 3rd returns false (safe for later classic spawn).
    assert.equal(reg.consumeModuleWorkerHint('tab-1', '/single.mjs', 1002), true);
    assert.equal(reg.consumeModuleWorkerHint('tab-1', '/single.mjs', 1003), true);
    assert.equal(reg.consumeModuleWorkerHint('tab-1', '/single.mjs', 1004), false);

    // TTL expiry
    assert.equal(reg.registerModuleWorkerHint('c1', '/exp.mjs', 1000), true);
    assert.equal(reg.consumeModuleWorkerHint('tab-1', '/exp.mjs', 20_000), false);

    // removeSession clears hints
    assert.equal(reg.registerModuleWorkerHint('c1', '/gone.mjs', 1000), true);
    reg.removeSession('tab-1');
    assert.equal(reg.consumeModuleWorkerHint('tab-1', '/gone.mjs', 1001), false);
  } finally {
    ch1.port1.close();
    ch1.port2.close();
    ch2.port1.close();
    ch2.port2.close();
  }

  // 4. Nested Worker `__p2p_gw_esm=1` append in `worker_fetch_patch.ts` + strict strip in `fetch_router.ts`.
  assert.equal(
    workerPatchMod.appendNestedModuleWorkerMarker('/nested.mjs', `${swOrigin}/dir/parent.mjs`, swOrigin),
    '/nested.mjs?__p2p_gw_esm=1'
  );
  assert.equal(
    workerPatchMod.appendNestedModuleWorkerMarker('/nested.mjs#sec', `${swOrigin}/dir/parent.mjs`, swOrigin),
    '/nested.mjs?__p2p_gw_esm=1#sec'
  );
  assert.equal(
    workerPatchMod.appendNestedModuleWorkerMarker('/nested.mjs?a=1%2B2&b=c+d#sec', `${swOrigin}/dir/parent.mjs`, swOrigin),
    '/nested.mjs?a=1%2B2&b=c+d&__p2p_gw_esm=1#sec'
  );
  assert.equal(
    workerPatchMod.appendNestedModuleWorkerMarker('/nested.mjs?__p2p_gw_esm=1#sec', `${swOrigin}/dir/parent.mjs`, swOrigin),
    '/nested.mjs?__p2p_gw_esm=1#sec',
    'marker append must be idempotent'
  );
  assert.equal(
    workerPatchMod.appendNestedModuleWorkerMarker('https://external.example/w.mjs', `${swOrigin}/`, swOrigin),
    'https://external.example/w.mjs'
  );
  assert.equal(
    workerPatchMod.appendNestedModuleWorkerMarker(`blob:${swOrigin}/id-1`, `${swOrigin}/`, swOrigin),
    `blob:${swOrigin}/id-1`
  );
  assert.equal(
    workerPatchMod.appendNestedModuleWorkerMarker('/__p2p_gw__/assets/x.js', `${swOrigin}/`, swOrigin),
    '/__p2p_gw__/assets/x.js'
  );
  assert.equal(
    workerPatchMod.appendNestedModuleWorkerMarker('#child', `${swOrigin}/dir/w.mjs?mode=1`, swOrigin),
    '/dir/w.mjs?mode=1&__p2p_gw_esm=1#child',
    'hash-only nested module spawn must preserve parent query string'
  );
  assert.equal(
    workerPatchMod.appendNestedModuleWorkerMarker('', `${swOrigin}/dir/w.mjs?mode=1`, swOrigin),
    '/dir/w.mjs?mode=1&__p2p_gw_esm=1',
    'empty-string nested module self-spawn must still append __p2p_gw_esm=1'
  );
  assert.equal(
    workerPatchMod.appendNestedModuleWorkerMarker('  /nested.mjs  ', `${swOrigin}/`, swOrigin),
    '/nested.mjs?__p2p_gw_esm=1',
    'whitespace-padded URL must trim before splicing query marker'
  );
  assert.equal(
    workerPatchMod.appendNestedModuleWorkerMarker(`https://user:pass@sbx-rev.sandbox.example/w.mjs`, `${swOrigin}/`, swOrigin),
    `https://user:pass@sbx-rev.sandbox.example/w.mjs`,
    'credentialed URL must not be tagged'
  );

  assert.deepEqual(fetchMod.stripGatewayNestedEsmParam('?__p2p_gw_esm=1'), {
    search: '',
    hasNestedEsmMarker: true,
  });
  assert.deepEqual(fetchMod.stripGatewayNestedEsmParam('?a=1%2B2&__p2p_gw_esm=1&b=c%20d'), {
    search: '?a=1%2B2&b=c%20d',
    hasNestedEsmMarker: true,
  });
  assert.deepEqual(fetchMod.stripGatewayNestedEsmParam('?a=1&__p2p_gw_esm=2'), {
    search: '?a=1&__p2p_gw_esm=2',
    hasNestedEsmMarker: false,
  });
  assert.deepEqual(fetchMod.stripGatewayNestedEsmParam('?foo=__p2p_gw_esm=1'), {
    search: '?foo=__p2p_gw_esm=1',
    hasNestedEsmMarker: false,
  });

  {
    const origFetch = globalThis.fetch;
    const origWorkerDesc = Object.getOwnPropertyDescriptor(globalThis, 'Worker');
    const origLocDesc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    const workerCalls = [];
    class FakeNestedWorker {
      constructor(url, opts) {
        workerCalls.push({ url: String(url), opts, argCount: arguments.length });
      }
    }
    try {
      Object.defineProperty(globalThis, 'location', {
        configurable: true,
        value: { origin: swOrigin, href: `${swOrigin}/sub/outer.mjs` },
      });
      globalThis.fetch = async () => ({ ok: true });
      Object.defineProperty(globalThis, 'Worker', {
        configurable: true,
        writable: true,
        value: FakeNestedWorker,
      });

      workerPatchMod.installWorkerFetchPatch({ backendOrigin, currentOrigin: swOrigin });

      const w1 = new globalThis.Worker(`${backendOrigin}/nested/mod.mjs?a=1%2B2#top`, { type: 'module' });
      assert.equal(w1 instanceof FakeNestedWorker, true);
      class SubNestedWorker extends globalThis.Worker {}
      const wSub = new SubNestedWorker('./rel-mod.mjs#h', { type: 'module' });
      assert.equal(wSub instanceof SubNestedWorker, true, 'subclassing Worker must preserve instanceof');
      assert.equal(wSub instanceof FakeNestedWorker, true);
      assert.throws(() => globalThis.Worker('/no-new.js'), TypeError, 'calling Worker without new must throw TypeError');
      new globalThis.Worker(`${backendOrigin}/nested/classic.js`);
      new globalThis.Worker('https://external.example/ext.mjs', { type: 'module' });
      new globalThis.Worker(`blob:${swOrigin}/blob-nested`, { type: 'module' });

      // Inside a nested ESM Worker whose own location.href carries `__p2p_gw_esm=1`, spawning a
      // nested Classic Worker via `#hash`, `""`, or `location.href` MUST strip inherited `__p2p_gw_esm=1`
      // so the SW never injects ESM `import` into a Classic Worker!
      Object.defineProperty(globalThis, 'location', {
        configurable: true,
        value: { origin: swOrigin, href: `${swOrigin}/sub/dual.js?mode=1&__p2p_gw_esm=1` },
      });
      new globalThis.Worker('#classic-child');
      new globalThis.Worker('');
      new globalThis.Worker(globalThis.location.href);
      new globalThis.Worker('#nested-mod-child', { type: 'module' });

      // P3: Credentialed URLs must skip `rewriteBackendUrl` + marker tagging so userinfo rejection stays intact.
      const sbxHost = new URL(swOrigin).host;
      const backendHost = new URL(backendOrigin).host;
      new globalThis.Worker(`https://user:pass@${sbxHost}/cred-mod.mjs`, { type: 'module' });
      new globalThis.Worker(`http://user:pass@${backendHost}/cred-be.mjs`, { type: 'module' });
      new globalThis.Worker(`//user:pass@${sbxHost}/cred-proto.mjs`, { type: 'module' });

      assert.deepEqual(workerCalls, [
        { url: '/nested/mod.mjs?a=1%2B2&__p2p_gw_esm=1#top', opts: { type: 'module' }, argCount: 2 },
        { url: '/sub/rel-mod.mjs?__p2p_gw_esm=1#h', opts: { type: 'module' }, argCount: 2 },
        { url: '/nested/classic.js', opts: undefined, argCount: 1 },
        { url: 'https://external.example/ext.mjs', opts: { type: 'module' }, argCount: 2 },
        { url: `blob:${swOrigin}/blob-nested`, opts: { type: 'module' }, argCount: 2 },
        { url: '/sub/dual.js?mode=1#classic-child', opts: undefined, argCount: 1 },
        { url: '/sub/dual.js?mode=1', opts: undefined, argCount: 1 },
        { url: '/sub/dual.js?mode=1', opts: undefined, argCount: 1 },
        { url: '/sub/dual.js?mode=1&__p2p_gw_esm=1#nested-mod-child', opts: { type: 'module' }, argCount: 2 },
        { url: `https://user:pass@${sbxHost}/cred-mod.mjs`, opts: { type: 'module' }, argCount: 2 },
        { url: `http://user:pass@${backendHost}/cred-be.mjs`, opts: { type: 'module' }, argCount: 2 },
        { url: `//user:pass@${sbxHost}/cred-proto.mjs`, opts: { type: 'module' }, argCount: 2 },
      ]);

      // P1: Same-origin `blob:${swOrigin}/...` and `data:` Workers MUST emit absolute `${swOrigin}...`
      // URLs for fetch(), fetch(new Request(...)), new Worker(..., { type: 'module' }), and
      // new Worker('...?__p2p_gw_esm=1'), while leaving natively invalid relative URLs untouched!
      let zeroArgObserved = false;
      const blobFetchCalls = [];
      const blobWorkerCalls = [];
      Object.defineProperty(globalThis, 'location', {
        configurable: true,
        value: { origin: swOrigin, href: `blob:${swOrigin}/11111111-2222-3333-4444-555555555555` },
      });
      globalThis.fetch = async (input, init) => {
        if (input instanceof Request) {
          blobFetchCalls.push({
            kind: 'Request',
            ref: input,
            url: input.url,
            body: input.method === 'POST' ? await input.text() : '',
            bodyLen: input.headers.get('x-p2p-body-length'),
          });
        } else {
          blobFetchCalls.push({
            kind: 'string',
            url: String(input),
            bodyLen: init?.headers ? new Headers(init.headers).get('x-p2p-body-length') : null,
          });
        }
        return { ok: true };
      };
      Object.defineProperty(globalThis, 'Worker', {
        configurable: true,
        writable: true,
        value: class BlobNestedWorker {
          constructor(url, opts) {
            if (arguments.length === 0) {
              zeroArgObserved = true;
              throw new TypeError("Failed to construct 'Worker': 1 argument required, but only 0 present.");
            }
            blobWorkerCalls.push({ url: String(url), opts, argCount: arguments.length });
          }
        },
      });
      workerPatchMod.installWorkerFetchPatch({ backendOrigin, currentOrigin: swOrigin });

      assert.throws(() => new globalThis.Worker(), TypeError, 'zero-arg new Worker() must throw WebIDL TypeError');
      assert.equal(zeroArgObserved, true, 'zero-arg new Worker() must forward 0 args to OrigWorker');
      new globalThis.Worker(undefined);
      assert.deepEqual(blobWorkerCalls.splice(0), [
        { url: 'undefined', opts: undefined, argCount: 1 },
      ], '1-arg new Worker(undefined) must NOT hit 0-arg guard');

      await globalThis.fetch(`${backendOrigin}/api/blob-get?k=1`);
      await globalThis.fetch(`${backendOrigin}/api/blob-post`, { method: 'POST', body: 'abc' });
      await globalThis.fetch(`${swOrigin}/api/blob-same`);
      await globalThis.fetch('/relative-invalid-in-blob');
      const backendReq = new Request(`${backendOrigin}/api/req-post`, { method: 'POST', body: 'hello' });
      await globalThis.fetch(backendReq);
      const sameReq = new Request(`${swOrigin}/api/req-same`, { method: 'POST', body: 'keep' });
      await globalThis.fetch(sameReq);

      assert.deepEqual(
        blobFetchCalls.map(({ ref, ...rest }) => rest),
        [
          { kind: 'string', url: `${swOrigin}/api/blob-get?k=1`, bodyLen: null },
          { kind: 'string', url: `${swOrigin}/api/blob-post`, bodyLen: '3' },
          { kind: 'string', url: `${swOrigin}/api/blob-same`, bodyLen: null },
          { kind: 'string', url: '/relative-invalid-in-blob', bodyLen: null },
          { kind: 'Request', url: `${swOrigin}/api/req-post`, body: 'hello', bodyLen: null },
          { kind: 'Request', url: `${swOrigin}/api/req-same`, body: 'keep', bodyLen: null },
        ]
      );
      assert.equal(blobFetchCalls[5].ref, sameReq, 'unchanged same-origin Request in blob: worker must pass through without cloning');

      new globalThis.Worker(`${backendOrigin}/blob-nested.mjs#sec`, { type: 'module' });
      new globalThis.Worker(`${swOrigin}/blob-nested-same.mjs`, { type: 'module' });
      new globalThis.Worker(`${swOrigin}/classic.js?__p2p_gw_esm=1`);
      new globalThis.Worker(`${backendOrigin}/classic2.js?a=1&__p2p_gw_esm=1#h`);
      new globalThis.Worker('/rel-invalid.mjs', { type: 'module' });

      // Also verify `data:` opaque Worker base keeps absolute origin when stripping `__p2p_gw_esm=1`.
      Object.defineProperty(globalThis, 'location', {
        configurable: true,
        value: { origin: 'null', href: 'data:text/javascript,postMessage(1)' },
      });
      new globalThis.Worker(`${swOrigin}/classic-from-data.js?__p2p_gw_esm=1#f`);

      assert.deepEqual(blobWorkerCalls, [
        { url: `${swOrigin}/blob-nested.mjs?__p2p_gw_esm=1#sec`, opts: { type: 'module' }, argCount: 2 },
        { url: `${swOrigin}/blob-nested-same.mjs?__p2p_gw_esm=1`, opts: { type: 'module' }, argCount: 2 },
        { url: `${swOrigin}/classic.js`, opts: undefined, argCount: 1 },
        { url: `${swOrigin}/classic2.js?a=1#h`, opts: undefined, argCount: 1 },
        { url: '/rel-invalid.mjs', opts: { type: 'module' }, argCount: 2 },
        { url: `${swOrigin}/classic-from-data.js#f`, opts: undefined, argCount: 1 },
      ]);
    } finally {
      globalThis.fetch = origFetch;
      if (origWorkerDesc) Object.defineProperty(globalThis, 'Worker', origWorkerDesc);
      else delete globalThis.Worker;
      if (origLocDesc) Object.defineProperty(globalThis, 'location', origLocDesc);
      else delete globalThis.location;
    }
  }

  // 5. `child_iframe_patch.ts`: about:blank child iframe Worker & SharedWorker emit
  //    `SW_REGISTER_MODULE_WORKER` via `deps.swHandle`, rewrite `backendOrigin`, and restore on teardown.
  {
    const swMessages = [];
    const childWorkerCalls = [];
    const childSharedCalls = [];
    class FakeChildWorker {
      constructor(url, opts) {
        childWorkerCalls.push({ url: String(url), opts, argCount: arguments.length });
      }
    }
    class FakeChildSharedWorker {
      constructor(url, opts) {
        childSharedCalls.push({ url: String(url), opts, argCount: arguments.length });
      }
    }
    class FakeParentXHR {}
    const noopEventHub = () => ({
      addEventListener() {},
      removeEventListener() {},
    });
    const childDoc = { baseURI: `${swOrigin}/app/index.html`, ...noopEventHub() };
    const childWin = {
      closed: false,
      origin: swOrigin,
      location: { origin: swOrigin, href: 'about:blank' },
      document: childDoc,
      fetch: async () => new Response('child-native'),
      Worker: FakeChildWorker,
      SharedWorker: FakeChildSharedWorker,
      ...noopEventHub(),
      frameElement: { isConnected: true, hasAttribute: () => false },
    };
    childDoc.defaultView = childWin;
    class FakeIframe {
      get contentWindow() {
        return childWin;
      }
      get contentDocument() {
        return childDoc;
      }
    }
    const parentWin = {
      origin: swOrigin,
      location: { origin: swOrigin, href: `${swOrigin}/app/index.html` },
      document: { baseURI: `${swOrigin}/app/index.html`, ...noopEventHub() },
      fetch: async () => new Response('parent-ok'),
      XMLHttpRequest: FakeParentXHR,
      HTMLIFrameElement: FakeIframe,
      ...noopEventHub(),
    };

    childIframeMod.installChildIframePatch(
      { nodeId: 'n1', portalOrigin, backendOrigin, initCookies: [] },
      {
        parentWin,
        swHandle: {
          getController: () => ({
            postMessage: (msg) => swMessages.push(msg),
          }),
          getReady: async () => ({ active: null }),
          addMessageListener: () => {},
        },
        cookieState: {
          getUnsyncedMutationsPayload: () => ({ b64: '', maxSeq: 0, list: [] }),
          pruneUnsyncedUpTo: () => {},
          applyDeltas: () => {},
          attachToWindow: () => ({ detach() {}, restore() {} }),
        },
        notifyPortalSwEvicted: () => {},
        stubServiceWorker: () => () => {},
      }
    );

    const frame = new FakeIframe();
    assert.equal(frame.contentWindow, childWin);
    assert.notEqual(childWin.Worker, FakeChildWorker);
    assert.notEqual(childWin.SharedWorker, FakeChildSharedWorker);

    const cw = new childWin.Worker(`${backendOrigin}/child/mod.mjs?k=1#frag`, { type: 'module' });
    assert.equal(cw instanceof FakeChildWorker, true);
    new childWin.Worker('sub/rel.mjs', { type: 'module' });
    new childWin.Worker(`${backendOrigin}/child/classic.js`);
    new childWin.Worker(`blob:${swOrigin}/child-blob`, { type: 'module' });
    new childWin.Worker('https://external.example/ext.mjs', { type: 'module' });
    const csw = new childWin.SharedWorker(`${backendOrigin}/child/shared.mjs?x=2#h`, {
      type: 'module',
      name: 's1',
    });
    assert.equal(csw instanceof FakeChildSharedWorker, true);
    new childWin.SharedWorker('/child/classic-shared.js', 'plain-name');

    assert.deepEqual(swMessages, [
      { type: 'SW_REGISTER_MODULE_WORKER', target: '/child/mod.mjs?k=1' },
      { type: 'SW_REGISTER_MODULE_WORKER', target: '/app/sub/rel.mjs' },
      { type: 'SW_REGISTER_BLOB_WORKER', blobUrl: `blob:${swOrigin}/child-blob` },
      { type: 'SW_REGISTER_MODULE_WORKER', target: '/child/shared.mjs?x=2' },
    ]);
    assert.deepEqual(childWorkerCalls, [
      { url: '/child/mod.mjs?k=1#frag', opts: { type: 'module' }, argCount: 2 },
      { url: '/app/sub/rel.mjs', opts: { type: 'module' }, argCount: 2 },
      { url: '/child/classic.js', opts: undefined, argCount: 1 },
      { url: `blob:${swOrigin}/child-blob`, opts: { type: 'module' }, argCount: 2 },
      { url: 'https://external.example/ext.mjs', opts: { type: 'module' }, argCount: 2 },
    ]);
    assert.deepEqual(childSharedCalls, [
      { url: '/child/shared.mjs?x=2#h', opts: { type: 'module', name: 's1' }, argCount: 2 },
      { url: '/child/classic-shared.js', opts: 'plain-name', argCount: 2 },
    ]);

    childWin[childIframeMod.CHILD_BRIDGE_KEY].teardown();
    assert.equal(childWin.Worker, FakeChildWorker, 'teardown must restore childWin.Worker');
    assert.equal(childWin.SharedWorker, FakeChildSharedWorker, 'teardown must restore childWin.SharedWorker');
  }

  // 5b. `child_iframe_patch.ts` + `nav_patch.ts` delegation: when parentWin has SW-controlled
  //     Worker/SharedWorker (Chromium about:blank fix), childWin delegates to parentWin without
  //     double-posting `SW_REGISTER_MODULE_WORKER`, preserves child `<base href>`, supports
  //     subclassing, and terminates delegated Workers cleanly on teardown!
  {
    const navMod = await loadTsModule('web/src/patch/nav_patch.ts');
    const typesMod = await loadTsModule('web/src/patch/types.ts');
    const swMessages = [];
    const parentWorkerCalls = [];
    const parentSharedCalls = [];
    let terminatedCount = 0;
    class FakeParentWorker {
      constructor(url, opts) {
        parentWorkerCalls.push({ url: String(url), opts, argCount: arguments.length });
      }
      terminate() {
        terminatedCount++;
      }
    }
    class FakeParentSharedWorker {
      constructor(url, opts) {
        parentSharedCalls.push({ url: String(url), opts, argCount: arguments.length });
      }
    }
    class FakeChildWorkerUncontrolled {
      constructor() {
        throw new Error('childWin uncontrolled Worker must NOT be called when parentWin.Worker exists');
      }
    }
    class FakeChildSharedUncontrolled {
      constructor() {
        throw new Error('childWin uncontrolled SharedWorker must NOT be called when parentWin.SharedWorker exists');
      }
    }
    class FakeParentXHR {}
    const noopEventHub = () => ({ addEventListener() {}, removeEventListener() {} });
    const origWinDesc = Object.getOwnPropertyDescriptor(globalThis, 'window');
    const origDocDesc = Object.getOwnPropertyDescriptor(globalThis, 'document');
    const origLocDesc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
    try {
      const parentDoc = { baseURI: `${swOrigin}/root/index.html`, ...noopEventHub() };
      const parentWin = {
        origin: swOrigin,
        location: { origin: swOrigin, href: `${swOrigin}/root/index.html` },
        document: parentDoc,
        open: () => null,
        fetch: async () => new Response('parent-ok'),
        XMLHttpRequest: FakeParentXHR,
        Worker: FakeParentWorker,
        SharedWorker: FakeParentSharedWorker,
        ...noopEventHub(),
      };
      const childDoc = { baseURI: `${swOrigin}/custom/sub/frame.html`, ...noopEventHub() };
      const childWin = {
        closed: false,
        origin: swOrigin,
        location: { origin: swOrigin, href: 'about:blank' },
        document: childDoc,
        fetch: async () => new Response('child-native'),
        Worker: FakeChildWorkerUncontrolled,
        SharedWorker: FakeChildSharedUncontrolled,
        ...noopEventHub(),
        frameElement: { isConnected: true, hasAttribute: () => false },
      };
      childDoc.defaultView = childWin;
      class FakeIframe {
        get contentWindow() { return childWin; }
        get contentDocument() { return childDoc; }
      }
      parentWin.HTMLIFrameElement = FakeIframe;
      Object.defineProperty(globalThis, 'window', { configurable: true, value: parentWin });
      Object.defineProperty(globalThis, 'document', { configurable: true, value: parentDoc });
      Object.defineProperty(globalThis, 'location', { configurable: true, value: parentWin.location });
      Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { userAgent: 'Chrome/130.0.0.0' } });

      const swHandle = {
        getController: () => ({ postMessage: (msg) => swMessages.push(msg) }),
        getReady: async () => ({ active: null }),
        addMessageListener: () => {},
      };
      const patchCfg = { nodeId: 'n1', portalOrigin, backendOrigin, initCookies: [] };
      navMod.installNavigationPatch(patchCfg, swHandle);
      assert.equal(parentWin.Worker[typesMod.PATCHED_WORKER_SYM], true);
      assert.equal(parentWin.SharedWorker[typesMod.PATCHED_WORKER_SYM], true);

      childIframeMod.installChildIframePatch(patchCfg, {
        parentWin,
        swHandle,
        cookieState: {
          getUnsyncedMutationsPayload: () => ({ b64: '', maxSeq: 0, list: [] }),
          pruneUnsyncedUpTo: () => {},
          applyDeltas: () => {},
          attachToWindow: () => ({ detach() {}, restore() {} }),
        },
        notifyPortalSwEvicted: () => {},
        stubServiceWorker: () => () => {},
      });

      const frame = new FakeIframe();
      assert.equal(frame.contentWindow, childWin);
      class ChildSubWorker extends childWin.Worker {}
      const wSub = new ChildSubWorker('rel.mjs', { type: 'module' });
      assert.equal(wSub instanceof ChildSubWorker, true);
      assert.equal(wSub instanceof childWin.Worker, true);
      assert.equal(wSub instanceof FakeParentWorker, true);
      assert.throws(() => childWin.Worker('/no-new.js'), TypeError);

      new childWin.Worker('#hash-worker', { type: 'module' });
      new childWin.SharedWorker(`${backendOrigin}/shared/s.mjs?v=1#f`, { type: 'module' });

      // Must emit EXACTLY ONE hint per module worker (zero duplicate hints when delegating to nav_patch!).
      assert.deepEqual(swMessages, [
        { type: 'SW_REGISTER_MODULE_WORKER', target: '/custom/sub/rel.mjs' },
        { type: 'SW_REGISTER_MODULE_WORKER', target: '/custom/sub/frame.html' },
        { type: 'SW_REGISTER_MODULE_WORKER', target: '/shared/s.mjs?v=1' },
      ]);
      assert.deepEqual(parentWorkerCalls, [
        { url: '/custom/sub/rel.mjs', opts: { type: 'module' }, argCount: 2 },
        { url: '/custom/sub/frame.html#hash-worker', opts: { type: 'module' }, argCount: 2 },
      ]);
      assert.deepEqual(parentSharedCalls, [
        { url: '/shared/s.mjs?v=1#f', opts: { type: 'module' }, argCount: 2 },
      ]);

      childWin[childIframeMod.CHILD_BRIDGE_KEY].teardown();
      assert.equal(terminatedCount, 2, 'teardown must terminate all live delegated Workers');
      assert.equal(childWin.Worker, FakeChildWorkerUncontrolled);
      assert.equal(childWin.SharedWorker, FakeChildSharedUncontrolled);
    } finally {
      if (origWinDesc) Object.defineProperty(globalThis, 'window', origWinDesc);
      else delete globalThis.window;
      if (origDocDesc) Object.defineProperty(globalThis, 'document', origDocDesc);
      else delete globalThis.document;
      if (origLocDesc) Object.defineProperty(globalThis, 'location', origLocDesc);
      else delete globalThis.location;
      if (origNavDesc) Object.defineProperty(globalThis, 'navigator', origNavDesc);
      else delete globalThis.navigator;
    }
  }

  // 5c. P2 + P3: Cross-origin `<base href>` in BOTH directions (parentWin cross-origin vs childWin
  //     cross-origin), `""` / `"#hash"` module hints in `nav_patch.ts`, post-construct hint timing
  //     (zero dangling hints on sync throws), and zero-arg `new Worker()` / `new SharedWorker()`!
  {
    const navMod = await loadTsModule('web/src/patch/nav_patch.ts');
    const noopEventHub = () => ({ addEventListener() {}, removeEventListener() {} });
    const origWinDesc = Object.getOwnPropertyDescriptor(globalThis, 'window');
    const origDocDesc = Object.getOwnPropertyDescriptor(globalThis, 'document');
    const origLocDesc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
    try {
      const swMessages = [];
      const parentWorkerCalls = [];
      const parentSharedCalls = [];
      let failNextWorkerWith = null;
      let failNextSharedWith = null;
      class StrictParentWorker {
        constructor(url, opts) {
          if (arguments.length === 0) {
            throw new TypeError("Failed to construct 'Worker': 1 argument required, but only 0 present.");
          }
          if (failNextWorkerWith) {
            const err = failNextWorkerWith;
            failNextWorkerWith = null;
            throw err;
          }
          if (opts && typeof opts === 'object') {
            void opts.type;
            if (opts.credentials === 'bogus') {
              throw new TypeError("Failed to construct 'Worker': invalid credentials value 'bogus'");
            }
          }
          parentWorkerCalls.push({ url: String(url), opts, argCount: arguments.length });
        }
        terminate() {}
      }
      class StrictParentSharedWorker {
        constructor(url, opts) {
          if (arguments.length === 0) {
            throw new TypeError("Failed to construct 'SharedWorker': 1 argument required, but only 0 present.");
          }
          if (failNextSharedWith) {
            const err = failNextSharedWith;
            failNextSharedWith = null;
            throw err;
          }
          if (opts && typeof opts === 'object' && opts.credentials === 'bogus') {
            throw new TypeError("Failed to construct 'SharedWorker': invalid credentials value 'bogus'");
          }
          parentSharedCalls.push({ url: String(url), opts, argCount: arguments.length });
        }
      }
      class FakeParentXHR {}
      class UncontrolledChildWorker {
        constructor() {
          throw new Error('uncontrolled child Worker must NOT be called');
        }
      }

      const parentDoc = { baseURI: `${swOrigin}/app/entry.mjs?v=9`, ...noopEventHub() };
      const parentWin = {
        origin: swOrigin,
        location: { origin: swOrigin, href: `${swOrigin}/app/entry.mjs?v=9` },
        document: parentDoc,
        open: () => null,
        fetch: async () => new Response('ok'),
        XMLHttpRequest: FakeParentXHR,
        Worker: StrictParentWorker,
        SharedWorker: StrictParentSharedWorker,
        ...noopEventHub(),
      };
      const childDoc = { baseURI: `${swOrigin}/child/app.html?q=1`, ...noopEventHub() };
      const childWin = {
        closed: false,
        origin: swOrigin,
        location: { origin: swOrigin, href: 'about:blank' },
        document: childDoc,
        fetch: async () => new Response('child-ok'),
        Worker: UncontrolledChildWorker,
        SharedWorker: UncontrolledChildWorker,
        ...noopEventHub(),
        frameElement: { isConnected: true, hasAttribute: () => false },
      };
      childDoc.defaultView = childWin;
      class FakeIframe {
        get contentWindow() { return childWin; }
        get contentDocument() { return childDoc; }
      }
      parentWin.HTMLIFrameElement = FakeIframe;

      Object.defineProperty(globalThis, 'window', { configurable: true, value: parentWin });
      Object.defineProperty(globalThis, 'document', { configurable: true, value: parentDoc });
      Object.defineProperty(globalThis, 'location', { configurable: true, value: parentWin.location });
      Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { userAgent: 'Chrome/130.0.0.0' } });

      const swHandle = {
        getController: () => ({ postMessage: (msg) => swMessages.push(msg) }),
        getReady: async () => ({ active: null }),
        addMessageListener: () => {},
      };
      const patchCfg = { nodeId: 'n1', portalOrigin, backendOrigin, initCookies: [] };
      navMod.installNavigationPatch(patchCfg, swHandle);
      childIframeMod.installChildIframePatch(patchCfg, {
        parentWin,
        swHandle,
        cookieState: {
          getUnsyncedMutationsPayload: () => ({ b64: '', maxSeq: 0, list: [] }),
          pruneUnsyncedUpTo: () => {},
          applyDeltas: () => {},
          attachToWindow: () => ({ detach() {}, restore() {} }),
        },
        notifyPortalSwEvicted: () => {},
        stubServiceWorker: () => () => {},
      });
      new FakeIframe().contentWindow;

      // (a) Zero-arg arity TypeError in nav_patch & delegated child_iframe_patch (zero leaked hints!).
      assert.throws(() => new parentWin.Worker(), TypeError);
      assert.throws(() => new parentWin.SharedWorker(), TypeError);
      assert.throws(() => new childWin.Worker(), TypeError);
      assert.throws(() => new childWin.SharedWorker(), TypeError);
      assert.deepEqual(swMessages, [], 'zero-arg throws must not post SW hints');

      // (b) nav_patch: `""` and `"#hash"` resolve against `document.baseURI` for module hints.
      new parentWin.Worker('', { type: 'module' });
      new parentWin.Worker('#self-w', { type: 'module' });
      new parentWin.SharedWorker('', { type: 'module' });
      new parentWin.SharedWorker('#self-sw', { type: 'module' });
      assert.deepEqual(swMessages, [
        { type: 'SW_REGISTER_MODULE_WORKER', target: '/app/entry.mjs?v=9' },
        { type: 'SW_REGISTER_MODULE_WORKER', target: '/app/entry.mjs?v=9' },
        { type: 'SW_REGISTER_MODULE_WORKER', target: '/app/entry.mjs?v=9' },
        { type: 'SW_REGISTER_MODULE_WORKER', target: '/app/entry.mjs?v=9' },
      ]);

      // (c) Post-construct hint timing: sync throws (bogus credentials, CSP worker-src 'none', Trusted Types)
      //     MUST NEVER leak SW_REGISTER_MODULE_WORKER or SW_REGISTER_BLOB_WORKER hints!
      swMessages.length = 0;
      assert.throws(() => new parentWin.Worker('/never-hint.mjs', { type: 'module', credentials: 'bogus' }), TypeError);
      assert.throws(() => new parentWin.SharedWorker('/never-hint-sw.mjs', { type: 'module', credentials: 'bogus' }), TypeError);
      failNextWorkerWith = new DOMException('Blocked by CSP worker-src none', 'SecurityError');
      assert.throws(() => new parentWin.Worker('/csp-blocked.mjs', { type: 'module' }), /CSP/);
      failNextWorkerWith = new TypeError('TrustedScriptURL required');
      assert.throws(() => new parentWin.Worker(`blob:${swOrigin}/blocked-blob`, { type: 'module' }), TypeError);
      failNextSharedWith = new DOMException('Blocked by CSP', 'SecurityError');
      assert.throws(() => new parentWin.SharedWorker(`blob:${swOrigin}/blocked-shared-blob`), /CSP/);
      assert.deepEqual(swMessages, [], 'synchronous Reflect.construct throws must NEVER leak SW hints');

      // (d) Direction 1: parentWin has cross-origin `<base href="https://cdn.example/assets/">` while
      //     childWin has same-origin base -> child relative/root/hash/empty Workers MUST stay absolute
      //     `${swOrigin}/...` so parentWin's cross-origin base never hijacks them!
      parentWorkerCalls.length = 0;
      swMessages.length = 0;
      parentDoc.baseURI = 'https://cdn.example/assets/';
      childDoc.baseURI = `${swOrigin}/child/app.html?q=1`;

      new childWin.Worker('rel.mjs', { type: 'module' });
      new childWin.Worker('/root-classic.js');
      new childWin.Worker('#child-hash', { type: 'module' });
      new childWin.Worker('', { type: 'module' });
      new childWin.Worker(`${backendOrigin}/be.mjs`, { type: 'module' });

      assert.deepEqual(parentWorkerCalls, [
        { url: `${swOrigin}/child/rel.mjs`, opts: { type: 'module' }, argCount: 2 },
        { url: `${swOrigin}/root-classic.js`, opts: undefined, argCount: 1 },
        { url: `${swOrigin}/child/app.html?q=1#child-hash`, opts: { type: 'module' }, argCount: 2 },
        { url: `${swOrigin}/child/app.html?q=1`, opts: { type: 'module' }, argCount: 2 },
        { url: `${swOrigin}/be.mjs`, opts: { type: 'module' }, argCount: 2 },
      ]);
      assert.deepEqual(swMessages, [
        { type: 'SW_REGISTER_MODULE_WORKER', target: '/child/rel.mjs' },
        { type: 'SW_REGISTER_MODULE_WORKER', target: '/child/app.html?q=1' },
        { type: 'SW_REGISTER_MODULE_WORKER', target: '/child/app.html?q=1' },
        { type: 'SW_REGISTER_MODULE_WORKER', target: '/be.mjs' },
      ]);

      // (e) Direction 2: childWin has cross-origin `<base href="https://evil.example/dir/frame.html">`
      //     while parentWin has same-origin base -> child relative/root/hash/empty Workers MUST resolve
      //     to `https://evil.example/...` (NEVER same-origin in parentWin!) and emit ZERO hints;
      //     explicit backendOrigin still rewrites cleanly and non-HTTP `data:` stays untouched!
      parentWorkerCalls.length = 0;
      swMessages.length = 0;
      parentDoc.baseURI = `${swOrigin}/root/index.html`;
      childDoc.baseURI = 'https://evil.example/dir/frame.html';

      new childWin.Worker('rel.mjs', { type: 'module' });
      new childWin.Worker('/root.js');
      new childWin.Worker('#hash', { type: 'module' });
      new childWin.Worker('', { type: 'module' });
      new childWin.Worker(`${backendOrigin}/from-xbase.mjs`, { type: 'module' });
      new childWin.Worker('data:text/javascript,postMessage(1)');
      new childWin.Worker('filesystem:https://sbx-rev.sandbox.example/temporary/w.js');
      new childWin.Worker('chrome-extension://abcdef/w.js');
      new childWin.SharedWorker('rel-shared.mjs', { type: 'module' });

      assert.deepEqual(parentWorkerCalls, [
        { url: 'https://evil.example/dir/rel.mjs', opts: { type: 'module' }, argCount: 2 },
        { url: 'https://evil.example/root.js', opts: undefined, argCount: 1 },
        { url: 'https://evil.example/dir/frame.html#hash', opts: { type: 'module' }, argCount: 2 },
        { url: 'https://evil.example/dir/frame.html', opts: { type: 'module' }, argCount: 2 },
        { url: '/from-xbase.mjs', opts: { type: 'module' }, argCount: 2 },
        { url: 'data:text/javascript,postMessage(1)', opts: undefined, argCount: 1 },
        { url: 'filesystem:https://sbx-rev.sandbox.example/temporary/w.js', opts: undefined, argCount: 1 },
        { url: 'chrome-extension://abcdef/w.js', opts: undefined, argCount: 1 },
      ]);
      assert.deepEqual(parentSharedCalls.slice(-1), [
        { url: 'https://evil.example/dir/rel-shared.mjs', opts: { type: 'module' }, argCount: 2 },
      ]);
      assert.deepEqual(swMessages, [
        { type: 'SW_REGISTER_MODULE_WORKER', target: '/from-xbase.mjs' },
      ]);

      // (e2) Credentialed URLs in nav_patch & delegated child_iframe_patch MUST preserve userinfo
      //      verbatim (never stripped by rewriteBackendUrl) and emit ZERO hints, including when
      //      childWin has a credentialed cross-origin `<base href>`; whitespace-padded `blob:`
      //      Workers MUST register trimmed `SW_REGISTER_BLOB_WORKER`; throwing `options.type`
      //      getter after Reflect.construct MUST NOT discard the constructed Worker!
      parentWorkerCalls.length = 0;
      parentSharedCalls.length = 0;
      swMessages.length = 0;
      const sbxHost = new URL(swOrigin).host;
      const beHost = new URL(backendOrigin).host;
      parentDoc.baseURI = `${swOrigin}/app/entry.mjs?v=9`;
      childDoc.baseURI = `${swOrigin}/child/app.html?q=1`;

      new parentWin.Worker(`https://user:pass@${sbxHost}/cred-main.mjs`, { type: 'module' });
      new parentWin.SharedWorker(`http://user:pass@${beHost}/cred-sw.mjs`, { type: 'module' });
      new parentWin.Worker(`//user:pass@${sbxHost}/cred-proto.mjs`, { type: 'module' });
      new childWin.Worker(`https://user:pass@${sbxHost}/cred-child.mjs`, { type: 'module' });
      new childWin.Worker(`http://user:pass@${beHost}/cred-child-be.mjs`, { type: 'module' });
      childDoc.baseURI = 'https://user:pass@evil.example/dir/frame.html';
      new childWin.Worker('rel-cred-base.mjs', { type: 'module' });
      new parentWin.Worker(`  blob:${swOrigin}/padded-main  `, { type: 'module' });
      new childWin.Worker(`  blob:${swOrigin}/padded-child  `, { type: 'module' });
      let getterReads = 0;
      const hostileOpts = {
        get type() {
          getterReads++;
          if (getterReads > 1) throw new Error('second read boom');
          return 'module';
        },
      };
      const wHostile = new parentWin.Worker('/hostile-opts.mjs', hostileOpts);
      assert.equal(wHostile instanceof StrictParentWorker, true);

      assert.deepEqual(parentWorkerCalls, [
        { url: `https://user:pass@${sbxHost}/cred-main.mjs`, opts: { type: 'module' }, argCount: 2 },
        { url: `//user:pass@${sbxHost}/cred-proto.mjs`, opts: { type: 'module' }, argCount: 2 },
        { url: `https://user:pass@${sbxHost}/cred-child.mjs`, opts: { type: 'module' }, argCount: 2 },
        { url: `http://user:pass@${beHost}/cred-child-be.mjs`, opts: { type: 'module' }, argCount: 2 },
        { url: 'https://user:pass@evil.example/dir/rel-cred-base.mjs', opts: { type: 'module' }, argCount: 2 },
        { url: `  blob:${swOrigin}/padded-main  `, opts: { type: 'module' }, argCount: 2 },
        { url: `  blob:${swOrigin}/padded-child  `, opts: { type: 'module' }, argCount: 2 },
        { url: '/hostile-opts.mjs', opts: hostileOpts, argCount: 2 },
      ]);
      assert.deepEqual(parentSharedCalls, [
        { url: `http://user:pass@${beHost}/cred-sw.mjs`, opts: { type: 'module' }, argCount: 2 },
      ]);
      assert.deepEqual(swMessages, [
        { type: 'SW_REGISTER_BLOB_WORKER', blobUrl: `blob:${swOrigin}/padded-main` },
        { type: 'SW_REGISTER_BLOB_WORKER', blobUrl: `blob:${swOrigin}/padded-child` },
      ]);

      childWin[childIframeMod.CHILD_BRIDGE_KEY].teardown();

      // (e3) WebKit `dedupeWebKitWorkerUrl` concurrent `#hash`, `""`, whitespace-padded, `//` path,
      //      and credentialed URLs: preserves base query `?k=1` (matching module hint!) and never
      //      corrupts pathname with `%20`!
      {
        const wkBase = `${swOrigin}/app/worker.mjs?k=1`;
        const stHash = navMod.createWebKitWorkerDedupeState();
        assert.equal(navMod.dedupeWebKitWorkerUrl('#sub', wkBase, swOrigin, stHash, 1000), '#sub');
        assert.equal(
          navMod.dedupeWebKitWorkerUrl('#sub', wkBase, swOrigin, stHash, 1050),
          '/app/worker.mjs?k=1&__p2p_gw_wk=2#sub',
          'WebKit #hash dedupe must preserve base query ?k=1 before __p2p_gw_wk=2'
        );

        const stEmpty = navMod.createWebKitWorkerDedupeState();
        assert.equal(navMod.dedupeWebKitWorkerUrl('', wkBase, swOrigin, stEmpty, 1000), '');
        assert.equal(
          navMod.dedupeWebKitWorkerUrl('', wkBase, swOrigin, stEmpty, 1050),
          '/app/worker.mjs?k=1&__p2p_gw_wk=2',
          'WebKit empty-string self-spawn must dedupe while preserving base query ?k=1'
        );

        const stWs = navMod.createWebKitWorkerDedupeState();
        assert.equal(navMod.dedupeWebKitWorkerUrl('  /w.mjs  ', wkBase, swOrigin, stWs, 1000), '  /w.mjs  ');
        assert.equal(
          navMod.dedupeWebKitWorkerUrl('  /w.mjs  ', wkBase, swOrigin, stWs, 1050),
          '/w.mjs?__p2p_gw_wk=2',
          'WebKit whitespace-padded URL must trim before splicing query marker'
        );

        const stDouble = navMod.createWebKitWorkerDedupeState();
        const doubleBase = `${swOrigin}//double.mjs?k=1`;
        assert.equal(navMod.dedupeWebKitWorkerUrl('#h', doubleBase, swOrigin, stDouble, 1000), '#h');
        assert.equal(
          navMod.dedupeWebKitWorkerUrl('#h', doubleBase, swOrigin, stDouble, 1050),
          `${swOrigin}//double.mjs?k=1&__p2p_gw_wk=2#h`,
          'WebKit // double-slash pathname must preserve origin'
        );

        const stCred = navMod.createWebKitWorkerDedupeState();
        const credUrl = `https://user:pass@${sbxHost}/w.mjs`;
        assert.equal(navMod.dedupeWebKitWorkerUrl(credUrl, wkBase, swOrigin, stCred, 1000), credUrl);
        assert.equal(navMod.dedupeWebKitWorkerUrl(credUrl, wkBase, swOrigin, stCred, 1050), credUrl);
      }

      // (f) child_iframe_patch fallback mode (`usingParentCtor = false`): sync throws MUST NOT leak
      //     hints, zero-arg throws preserve arity TypeError, and `""` / `"#hash"` emit module hints!
      const fbMessages = [];
      const fbCalls = [];
      let fbFailWith = null;
      class FallbackChildWorker {
        constructor(url, opts) {
          if (arguments.length === 0) {
            throw new TypeError("Failed to construct 'Worker': 1 argument required, but only 0 present.");
          }
          if (fbFailWith) {
            const err = fbFailWith;
            fbFailWith = null;
            throw err;
          }
          if (opts && typeof opts === 'object' && opts.credentials === 'bogus') {
            throw new TypeError('invalid credentials');
          }
          fbCalls.push(String(url));
        }
      }
      const fbChildDoc = { baseURI: `${swOrigin}/fb/page.html?k=2`, ...noopEventHub() };
      const fbChildWin = {
        closed: false,
        origin: swOrigin,
        location: { origin: swOrigin, href: 'about:blank' },
        document: fbChildDoc,
        fetch: async () => new Response('ok'),
        Worker: FallbackChildWorker,
        ...noopEventHub(),
        frameElement: { isConnected: true, hasAttribute: () => false },
      };
      fbChildDoc.defaultView = fbChildWin;
      class FakeFbIframe {
        get contentWindow() { return fbChildWin; }
        get contentDocument() { return fbChildDoc; }
      }
      const fbParentWin = {
        origin: swOrigin,
        location: { origin: swOrigin, href: `${swOrigin}/fb/index.html` },
        document: { baseURI: `${swOrigin}/fb/index.html`, ...noopEventHub() },
        fetch: async () => new Response('ok'),
        XMLHttpRequest: FakeParentXHR,
        HTMLIFrameElement: FakeFbIframe,
        ...noopEventHub(),
      };
      childIframeMod.installChildIframePatch(patchCfg, {
        parentWin: fbParentWin,
        swHandle: {
          getController: () => ({ postMessage: (msg) => fbMessages.push(msg) }),
          getReady: async () => ({ active: null }),
          addMessageListener: () => {},
        },
        cookieState: {
          getUnsyncedMutationsPayload: () => ({ b64: '', maxSeq: 0, list: [] }),
          pruneUnsyncedUpTo: () => {},
          applyDeltas: () => {},
          attachToWindow: () => ({ detach() {}, restore() {} }),
        },
        notifyPortalSwEvicted: () => {},
        stubServiceWorker: () => () => {},
      });
      new FakeFbIframe().contentWindow;

      assert.throws(() => new fbChildWin.Worker(), TypeError);
      assert.throws(() => new fbChildWin.Worker('/bad-opt.mjs', { type: 'module', credentials: 'bogus' }), TypeError);
      fbFailWith = new DOMException('CSP blocked', 'SecurityError');
      assert.throws(() => new fbChildWin.Worker(`blob:${swOrigin}/fb-blocked`), /CSP/);
      assert.deepEqual(fbMessages, [], 'fallback child Worker sync throws must NEVER leak SW hints');

      new fbChildWin.Worker('', { type: 'module' });
      new fbChildWin.Worker('#fb-hash', { type: 'module' });
      const fbCredUrl = `https://user:pass@${sbxHost}/fb-cred.mjs`;
      new fbChildWin.Worker(fbCredUrl, { type: 'module' });
      new fbChildWin.Worker(`  blob:${swOrigin}/fb-padded  `, { type: 'module' });
      assert.deepEqual(fbCalls, ['', '#fb-hash', fbCredUrl, `  blob:${swOrigin}/fb-padded  `]);
      assert.deepEqual(fbMessages, [
        { type: 'SW_REGISTER_MODULE_WORKER', target: '/fb/page.html?k=2' },
        { type: 'SW_REGISTER_MODULE_WORKER', target: '/fb/page.html?k=2' },
        { type: 'SW_REGISTER_BLOB_WORKER', blobUrl: `blob:${swOrigin}/fb-padded` },
      ]);
      fbChildWin[childIframeMod.CHILD_BRIDGE_KEY].teardown();
    } finally {
      if (origWinDesc) Object.defineProperty(globalThis, 'window', origWinDesc);
      else delete globalThis.window;
      if (origDocDesc) Object.defineProperty(globalThis, 'document', origDocDesc);
      else delete globalThis.document;
      if (origLocDesc) Object.defineProperty(globalThis, 'location', origLocDesc);
      else delete globalThis.location;
      if (origNavDesc) Object.defineProperty(globalThis, 'navigator', origNavDesc);
      else delete globalThis.navigator;
    }
  }

  // 6. P2-1 + 3xx redirect hint propagation + strict worker-only `__p2p_gw_esm=1` strip in `fetch_router.ts`:
  {
    const fetchReg = new regMod.SessionRegistry(new Set([portalOrigin]));
    const bridgeCh = new MessageChannel();
    const plannedResponses = [];
    const seenTargets = [];
    bridgeCh.port2.onmessage = (ev) => {
      const msg = ev.data;
      if (msg?.type === 'BRIDGE_PING') {
        bridgeCh.port2.postMessage({ type: 'BRIDGE_PONG', pingId: msg.pingId });
        return;
      }
      if (msg?.type === 'TUNNEL_FETCH_REQUEST') {
        seenTargets.push(msg.target);
        const reqPort = ev.ports?.[0];
        const plan = plannedResponses.shift();
        assert.ok(plan && reqPort, `unexpected TUNNEL_FETCH_REQUEST for ${msg.target}`);
        if (plan.onTunnelStart) {
          plan.onTunnelStart();
        }
        if (plan.error) {
          reqPort.postMessage({ type: 'RESP_ERROR', status: 503, message: plan.error, transient: true });
          reqPort.close();
          return;
        }
        const respHeaders = plan.headers || [
          { name: 'content-type', value: plan.contentType || 'application/javascript; charset=utf-8' },
        ];
        if (plan.body === null) {
          reqPort.postMessage({
            type: 'RESP_START',
            status: plan.status,
            respFlags: 0,
            headers: respHeaders,
            cookieDeltas: [],
            hasBody: false,
          });
          reqPort.close();
          return;
        }
        const bytes = new TextEncoder().encode(plan.body);
        const bodyStream = new ReadableStream({
          start(ctrl) {
            ctrl.enqueue(bytes);
            ctrl.close();
          },
        });
        reqPort.postMessage(
          {
            type: 'RESP_START',
            status: plan.status,
            respFlags: 0,
            headers: respHeaders,
            cookieDeltas: [],
            hasBody: true,
            bodyStream,
          },
          [bodyStream]
        );
        reqPort.close();
      }
    };

    try {
      fetchReg.attachPort(
        'tab-p21',
        portalOrigin,
        { nodeId: 'n1', backendOrigin, sameSiteMode: false },
        bridgeCh.port1
      );
      fetchReg.bindClient('c-p21', 'tab-p21', true);
      const fakeSw = {
        location: { origin: swOrigin },
        clients: { get: async () => undefined, matchAll: async () => [] },
      };
      const mkEvent = (urlPath, mode = 'same-origin', destination = 'worker') => ({
        clientId: 'c-p21',
        resultingClientId: '',
        waitUntil: () => {},
        request: {
          url: `${swOrigin}${urlPath}`,
          method: 'GET',
          mode,
          destination,
          referrer: `${swOrigin}/`,
          headers: new Headers({ 'sec-fetch-site': 'same-origin' }),
          body: null,
        },
      });

      // Case A: 404 module worker fetch consumes hint -> subsequent Classic Worker gets Classic preamble!
      fetchReg.registerModuleWorkerHint('c-p21', '/dual.js');
      plannedResponses.push(
        { status: 404, contentType: 'text/plain', body: 'not found' },
        { status: 200, body: 'const x = obj.return / 2; // import foo from "bar"\npostMessage("classic-after-404");' }
      );
      const r404 = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/dual.js'));
      assert.equal(r404.status, 404);
      const rClassicAfter404 = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/dual.js'));
      assert.equal(rClassicAfter404.status, 200);
      const bodyAfter404 = await rClassicAfter404.text();
      assert.ok(bodyAfter404.includes('importScripts('), `Classic worker after 404 must get Classic preamble:\n${bodyAfter404}`);
      assert.equal(bodyAfter404.includes('worker_esm_patch'), false);

      // Case B: Tunnel RESP_ERROR (executeTunnelRequest throws) consumes hint -> subsequent Classic Worker gets Classic preamble!
      fetchReg.registerModuleWorkerHint('c-p21', '/dual.js');
      plannedResponses.push(
        { error: 'upstream reset' },
        { status: 200, body: 'class C { async delete() {} }\npostMessage("classic-after-err");' }
      );
      const rErr = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/dual.js'));
      assert.equal(rErr.status, 503);
      const rClassicAfterErr = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/dual.js'));
      assert.equal(rClassicAfterErr.status, 200);
      const bodyAfterErr = await rClassicAfterErr.text();
      assert.ok(bodyAfterErr.includes('importScripts('), `Classic worker after tunnel error must get Classic preamble:\n${bodyAfterErr}`);
      assert.equal(bodyAfterErr.includes('worker_esm_patch'), false);

      // Case C: `mode: 'cors'` module worker fetch still consumes hint (no short-circuit leak!) -> subsequent Classic Worker gets Classic preamble!
      fetchReg.registerModuleWorkerHint('c-p21', '/dual.js');
      plannedResponses.push(
        { status: 200, body: 'postMessage("esm-cors");' },
        { status: 200, body: 'const f = async x => y => ({ class: x });\npostMessage("classic-after-cors");' }
      );
      const rCors = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/dual.js', 'cors'));
      assert.equal(rCors.status, 200);
      const bodyCors = await rCors.text();
      assert.ok(bodyCors.includes('worker_esm_patch'), `CORS module worker must get ESM import:\n${bodyCors}`);
      const rClassicAfterCors = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/dual.js', 'same-origin'));
      const bodyAfterCors = await rClassicAfterCors.text();
      assert.ok(bodyAfterCors.includes('importScripts('), `Classic worker after CORS module worker must get Classic preamble:\n${bodyAfterCors}`);
      assert.equal(bodyAfterCors.includes('worker_esm_patch'), false);

      // Case D: Valid 200 single-file ESM worker (`mode: 'same-origin'`, zero static imports) still receives ESM patch!
      fetchReg.registerModuleWorkerHint('c-p21', '/single-ok.mjs');
      plannedResponses.push({ status: 200, body: 'postMessage("single-esm");' });
      const rSingleEsm = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/single-ok.mjs', 'same-origin'));
      const bodySingleEsm = await rSingleEsm.text();
      assert.ok(
        bodySingleEsm.startsWith(`import "${swOrigin}/__p2p_gw__/assets/worker_esm_patch.js#p2p_b=${encodeURIComponent(backendOrigin)}";\n`),
        `Single-file ESM worker with hint must get ESM static import:\n${bodySingleEsm}`
      );

      // Case E (CRITICAL TIMING CONSTRAINT): SW_REGISTER_MODULE_WORKER arrives *during* the in-flight
      // executeTunnelRequest RTT -> MUST still be consumed AFTER executeTunnelRequest and produce ESM static import!
      plannedResponses.push({
        status: 200,
        body: 'postMessage("late-hint-esm");',
        onTunnelStart: () => {
          fetchReg.registerModuleWorkerHint('c-p21', '/late-hint.mjs');
        },
      });
      const rLateHint = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/late-hint.mjs', 'same-origin'));
      const bodyLateHint = await rLateHint.text();
      assert.ok(
        bodyLateHint.startsWith(`import "${swOrigin}/__p2p_gw__/assets/worker_esm_patch.js#p2p_b=${encodeURIComponent(backendOrigin)}";\n`),
        `Hint arriving during executeTunnelRequest RTT must still yield ESM static import:\n${bodyLateHint}`
      );

      // Case F: SharedWorker 404 consumes hint so subsequent Classic SharedWorker gets Classic preamble.
      fetchReg.registerModuleWorkerHint('c-p21', '/shared-dual.js');
      plannedResponses.push(
        { status: 404, contentType: 'text/plain', body: 'missing' },
        { status: 200, body: 'onconnect = () => {};' }
      );
      const rSw404 = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/shared-dual.js', 'same-origin', 'sharedworker'));
      assert.equal(rSw404.status, 404);
      const rSwClassic = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/shared-dual.js', 'same-origin', 'sharedworker'));
      const bodySwClassic = await rSwClassic.text();
      assert.ok(bodySwClassic.includes('importScripts('), `Classic SharedWorker after 404 must get Classic preamble:\n${bodySwClassic}`);
      assert.equal(bodySwClassic.includes('worker_esm_patch'), false);

      // Case G: Same-origin 302 redirect of `{ type: 'module' }` Worker propagates hint (stripping `#hash`),
      //         while Classic Worker 302 and cross-origin 302 do NOT register hints!
      fetchReg.registerModuleWorkerHint('c-p21', '/dir/mod-start.mjs');
      plannedResponses.push(
        { status: 302, headers: [{ name: 'location', value: './mod-hop2.mjs?v=2#frag' }], body: null },
        { status: 307, headers: [{ name: 'location', value: '/mod-final.mjs#end' }], body: null },
        { status: 200, body: 'postMessage("redirected-single-esm");' },
        { status: 200, body: 'postMessage("subsequent-classic");' }
      );
      const rRedir1 = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/dir/mod-start.mjs'));
      assert.equal(rRedir1.status, 302);
      const rRedir2 = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/dir/mod-hop2.mjs?v=2'));
      assert.equal(rRedir2.status, 307);
      const rRedirFinal = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/mod-final.mjs'));
      const bodyRedirFinal = await rRedirFinal.text();
      assert.ok(
        bodyRedirFinal.startsWith(expectedEsmPrefix),
        `302->307 redirected single-file ESM worker must keep ESM static import:\n${bodyRedirFinal}`
      );
      const rClassicAfterRedir = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/mod-final.mjs'));
      const bodyClassicAfterRedir = await rClassicAfterRedir.text();
      assert.ok(bodyClassicAfterRedir.includes('importScripts('), 'propagated redirect hint must be single-use');

      // Classic Worker 302 MUST NOT propagate a module hint.
      plannedResponses.push(
        { status: 302, headers: [{ name: 'location', value: '/classic-target.js' }], body: null },
        { status: 200, body: 'postMessage("classic-redir-target");' }
      );
      await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/classic-start.js'));
      const rClassicRedir = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/classic-target.js'));
      const bodyClassicRedir = await rClassicRedir.text();
      assert.ok(bodyClassicRedir.includes('importScripts('), 'Classic worker 302 must stay Classic');

      // Cross-origin 302 on a module worker MUST NOT register a hint.
      fetchReg.registerModuleWorkerHint('c-p21', '/xorigin-mod.mjs');
      plannedResponses.push({
        status: 302,
        headers: [{ name: 'location', value: 'https://evil.example/evil.mjs' }],
        body: null,
      });
      await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/xorigin-mod.mjs'));
      assert.equal(fetchReg.consumeModuleWorkerHint('tab-p21', '/evil.mjs'), false);

      // Case H: Nested Worker `__p2p_gw_esm=1` stripped strictly on `destination === 'worker'`,
      //         preserves raw query encoding, triggers ESM injection, does NOT steal concurrent
      //         Window `SW_REGISTER_MODULE_WORKER` hints for the same URL, and propagates across 302 redirects,
      //         while non-worker `fetch()` / `script` / `sharedworker` NEVER strip `__p2p_gw_esm=1`!
      seenTargets.length = 0;
      fetchReg.registerModuleWorkerHint('c-p21', '/nested.mjs?a=1%2B2');
      plannedResponses.push(
        { status: 200, body: 'postMessage("nested-single-esm");' },
        { status: 200, body: 'postMessage("window-same-url-esm");' },
        { status: 302, headers: [{ name: 'location', value: '/nested-redir-dest.mjs' }], body: null },
        { status: 200, body: 'postMessage("nested-redir-esm");' },
        { status: 200, contentType: 'application/json', body: '{"ok":true}' },
        { status: 200, body: 'console.log(1);' },
        { status: 200, body: 'onconnect = () => {};' }
      );
      const rNested = await fetchMod.handleFetchEvent(
        fakeSw,
        fetchReg,
        mkEvent('/nested.mjs?a=1%2B2&__p2p_gw_esm=1', 'same-origin', 'worker')
      );
      const bodyNested = await rNested.text();
      assert.ok(
        bodyNested.startsWith(expectedEsmPrefix),
        `Nested worker with __p2p_gw_esm=1 must receive ESM static import:\n${bodyNested}`
      );
      // Concurrent Window module worker at the exact same URL MUST still find its hint intact!
      const rWinSameUrl = await fetchMod.handleFetchEvent(
        fakeSw,
        fetchReg,
        mkEvent('/nested.mjs?a=1%2B2', 'same-origin', 'worker')
      );
      assert.ok(
        (await rWinSameUrl.text()).startsWith(expectedEsmPrefix),
        'nested __p2p_gw_esm=1 fetch must NOT steal concurrent Window SW_REGISTER_MODULE_WORKER hint'
      );
      // Nested worker 302 propagates hint to `/nested-redir-dest.mjs` (which has no query marker).
      await fetchMod.handleFetchEvent(
        fakeSw,
        fetchReg,
        mkEvent('/nested-redir.mjs?__p2p_gw_esm=1', 'same-origin', 'worker')
      );
      const rNestedRedirDest = await fetchMod.handleFetchEvent(
        fakeSw,
        fetchReg,
        mkEvent('/nested-redir-dest.mjs', 'same-origin', 'worker')
      );
      assert.ok(
        (await rNestedRedirDest.text()).startsWith(expectedEsmPrefix),
        '302 redirect of nested ESM worker must propagate hint to redirect target'
      );
      // Non-worker destinations MUST NOT strip `__p2p_gw_esm=1`!
      await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/api/data?a=1&__p2p_gw_esm=1', 'cors', ''));
      await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/app.js?__p2p_gw_esm=1', 'no-cors', 'script'));
      const rSharedWithParam = await fetchMod.handleFetchEvent(
        fakeSw,
        fetchReg,
        mkEvent('/sw-classic.js?__p2p_gw_esm=1', 'same-origin', 'sharedworker')
      );
      assert.ok(
        (await rSharedWithParam.text()).includes('importScripts('),
        'sharedworker must NOT treat __p2p_gw_esm=1 as nested marker'
      );
      assert.deepEqual(seenTargets, [
        '/nested.mjs?a=1%2B2',
        '/nested.mjs?a=1%2B2',
        '/nested-redir.mjs',
        '/nested-redir-dest.mjs',
        '/api/data?a=1&__p2p_gw_esm=1',
        '/app.js?__p2p_gw_esm=1',
        '/sw-classic.js?__p2p_gw_esm=1',
      ]);

      // Case I: 302 Location: `#frag` on nested ESM Worker or `Location: /v2.mjs?__p2p_gw_esm=1`
      //         MUST NOT register a redundant unconsumable hint that poisons subsequent Classic Workers;
      //         302 Location: `#frag` on WebKit deduped `/wk.mjs?__p2p_gw_wk=2` strips `__p2p_gw_wk=2` cleanly.
      plannedResponses.push(
        { status: 302, headers: [{ name: 'location', value: '#loop' }], body: null },
        { status: 200, body: 'postMessage("classic-after-nested-hash-redir");' },
        { status: 302, headers: [{ name: 'location', value: '/v2-marked.mjs?__p2p_gw_esm=1' }], body: null },
        { status: 200, body: 'postMessage("classic-after-marked-redir");' },
        { status: 302, headers: [{ name: 'location', value: '#wk-frag' }], body: null },
        { status: 200, body: 'postMessage("wk-redir-esm");' }
      );
      await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/nested-self-hash.mjs?__p2p_gw_esm=1', 'same-origin', 'worker'));
      const rClassicAfterNestedHash = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/nested-self-hash.mjs', 'same-origin', 'worker'));
      assert.ok((await rClassicAfterNestedHash.text()).includes('importScripts('), 'nested #hash 302 must not leave dangling hint');

      fetchReg.registerModuleWorkerHint('c-p21', '/start-marked.mjs');
      await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/start-marked.mjs', 'same-origin', 'worker'));
      const rClassicAfterMarkedRedir = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/v2-marked.mjs', 'same-origin', 'worker'));
      assert.ok((await rClassicAfterMarkedRedir.text()).includes('importScripts('), '302 Location carrying __p2p_gw_esm=1 must not leave dangling hint');

      fetchReg.registerModuleWorkerHint('c-p21', '/wk-self.mjs');
      await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/wk-self.mjs?__p2p_gw_wk=2', 'same-origin', 'worker'));
      const rWkRedir = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/wk-self.mjs?__p2p_gw_wk=2', 'same-origin', 'worker'));
      assert.ok((await rWkRedir.text()).startsWith(expectedEsmPrefix), 'WebKit deduped 302 #hash must propagate clean stripped hint');
      assert.equal(fetchReg.consumeModuleWorkerHint('tab-p21', '/wk-self.mjs'), false, 'WebKit deduped redirect hint must be consumed cleanly');

      // Case J (P3): `mode: 'cors'` descendant module 3xx redirect MUST NOT register a redundant hint
      //         (browser follows descendant imports with `mode: 'cors'`, so registering a hint would
      //         leave a dangling hint that poisons subsequent Classic Workers at the redirect target!).
      plannedResponses.push(
        { status: 302, headers: [{ name: 'location', value: '/cors-dep-v2.js' }], body: null },
        { status: 200, body: 'postMessage("classic-at-cors-target");' }
      );
      const rCorsRedir = await fetchMod.handleFetchEvent(fakeSw, fetchReg, mkEvent('/cors-dep-v1.mjs', 'cors', 'worker'));
      assert.equal(rCorsRedir.status, 302);
      assert.equal(
        fetchReg.consumeModuleWorkerHint('tab-p21', '/cors-dep-v2.js'),
        false,
        'mode: cors 3xx worker redirect must NOT register redundant module hint'
      );
      const rClassicAtCorsTarget = await fetchMod.handleFetchEvent(
        fakeSw,
        fetchReg,
        mkEvent('/cors-dep-v2.js', 'same-origin', 'worker')
      );
      const bodyClassicAtCorsTarget = await rClassicAtCorsTarget.text();
      assert.ok(
        bodyClassicAtCorsTarget.includes('importScripts('),
        `Classic worker at mode:cors redirect target must stay Classic:\n${bodyClassicAtCorsTarget}`
      );
      assert.equal(bodyClassicAtCorsTarget.includes('worker_esm_patch'), false);

      // Same for `sharedworker` `mode: 'cors'` 302 redirect: must NOT register redundant hint!
      plannedResponses.push({
        status: 302,
        headers: [{ name: 'location', value: '/cors-shared-v2.js' }],
        body: null,
      });
      const rCorsSharedRedir = await fetchMod.handleFetchEvent(
        fakeSw,
        fetchReg,
        mkEvent('/cors-shared-v1.mjs', 'cors', 'sharedworker')
      );
      assert.equal(rCorsSharedRedir.status, 302);
      assert.equal(
        fetchReg.consumeModuleWorkerHint('tab-p21', '/cors-shared-v2.js'),
        false,
        'mode: cors 3xx sharedworker redirect must NOT register redundant module hint'
      );
    } finally {
      bridgeCh.port1.close();
      bridgeCh.port2.close();
    }
  }

  // 7. P3-1 + bridge.ts:488: TunnelBridge cancels unexpected transferred `bodyStream` on BOTH malformed
  //    AND structurally valid `hasBody: false` requests (even if `cancel()` throws synchronously).
  const bridge = new bridgeMod.TunnelBridge({});
  const bridgeCh = new MessageChannel();
  const reqCh = new MessageChannel();
  const wsCh = new MessageChannel();
  try {
    bridge.attachBridgePort(bridgeCh.port1);

    let bodyCancelled = false;
    let resolveCancel;
    const cancelPromise = new Promise((r) => {
      resolveCancel = r;
    });
    const malformedBody = new ReadableStream({
      start() {},
      cancel() {
        bodyCancelled = true;
        resolveCancel();
      },
    });
    const errResp = await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('reqPort leaked without error response')), 2000);
      reqCh.port1.onmessage = (ev) => {
        clearTimeout(t);
        resolve(ev.data);
      };
      bridgeCh.port2.postMessage(
        { type: 'TUNNEL_FETCH_REQUEST', hasBody: true, bodyStream: malformedBody },
        [reqCh.port2, malformedBody]
      );
    });
    assert.equal(errResp.type, 'RESP_ERROR');
    assert.equal(errResp.status, 400);
    await Promise.race([
      cancelPromise,
      new Promise((_, reject) => setTimeout(() => reject(new Error('malformed bodyStream was not cancelled')), 2000)),
    ]);
    assert.equal(bodyCancelled, true, 'P3-1: malformed TUNNEL_FETCH_REQUEST must cancel transferred bodyStream');

    const wsErr = await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error('wsPort closed silently without WS_ERROR')), 2000);
      wsCh.port1.onmessage = (ev) => {
        clearTimeout(t);
        resolve(ev.data);
      };
      bridgeCh.port2.postMessage({ type: 'TUNNEL_WS_OPEN' }, [wsCh.port2]);
    });
    assert.equal(wsErr.type, 'WS_ERROR');
    assert.equal(wsErr.message, 'Malformed tunnel WebSocket request');

    // Sync-throwing bodyStream.cancel() on malformed TUNNEL_FETCH_REQUEST must still fail reqPort cleanly.
    const reqCh2 = new MessageChannel();
    try {
      const syncErrResp = await new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error('reqPort leaked after sync-throwing cancel()')), 2000);
        reqCh2.port1.onmessage = (ev) => {
          clearTimeout(t);
          resolve(ev.data);
        };
        bridgeCh.port1.onmessage({
          data: {
            type: 'TUNNEL_FETCH_REQUEST',
            hasBody: true,
            bodyStream: {
              cancel() {
                throw new Error('sync cancel boom');
              },
            },
          },
          ports: [reqCh2.port2],
        });
      });
      assert.equal(syncErrResp.type, 'RESP_ERROR');
      assert.equal(syncErrResp.status, 400);
    } finally {
      reqCh2.port1.close();
      reqCh2.port2.close();
    }

    // bridge.ts:488: structurally valid TUNNEL_FETCH_REQUEST with `hasBody: false` AND unexpected
    // transferred `bodyStream` MUST cancel that stream cleanly without leaking!
    const reqCh3 = new MessageChannel();
    const reqCh4 = new MessageChannel();
    try {
      let unexpectedCancelled = false;
      let resolveUnexpectedCancel;
      const unexpectedCancelPromise = new Promise((r) => {
        resolveUnexpectedCancel = r;
      });
      const unexpectedBody = new ReadableStream({
        start() {},
        cancel() {
          unexpectedCancelled = true;
          resolveUnexpectedCancel();
        },
      });
      const validNoBodyResp = await new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error('reqPort leaked on valid hasBody:false request')), 2000);
        reqCh3.port1.onmessage = (ev) => {
          clearTimeout(t);
          resolve(ev.data);
        };
        bridgeCh.port2.postMessage(
          {
            type: 'TUNNEL_FETCH_REQUEST',
            reqId: 'r-nobody',
            tabId: 't1',
            method: 'GET',
            target: '/api/nobody',
            headers: [],
            hasBody: false,
            bodyStream: unexpectedBody,
          },
          [reqCh3.port2, unexpectedBody]
        );
      });
      assert.equal(validNoBodyResp.type, 'RESP_ERROR');
      assert.equal(validNoBodyResp.status, 503);
      await Promise.race([
        unexpectedCancelPromise,
        new Promise((_, reject) => setTimeout(() => reject(new Error('hasBody:false unexpected bodyStream was not cancelled')), 2000)),
      ]);
      assert.equal(unexpectedCancelled, true, 'bridge.ts:488 must cancel unexpected bodyStream when hasBody:false');

      // Sync-throwing cancel() on hasBody:false unexpected bodyStream must NOT abort handleFetchRequest!
      const syncNoBodyResp = await new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error('reqPort leaked on sync-throwing hasBody:false cancel()')), 2000);
        reqCh4.port1.onmessage = (ev) => {
          clearTimeout(t);
          resolve(ev.data);
        };
        void bridge.handleFetchRequest(
          {
            type: 'TUNNEL_FETCH_REQUEST',
            reqId: 'r-nobody-sync',
            tabId: 't1',
            method: 'GET',
            target: '/api/nobody-sync',
            headers: [],
            hasBody: false,
            bodyStream: {
              getReader() {},
              cancel() {
                throw new Error('sync cancel boom on hasBody:false');
              },
            },
          },
          reqCh4.port2
        );
      });
      assert.equal(syncNoBodyResp.type, 'RESP_ERROR');
      assert.equal(syncNoBodyResp.status, 503);
    } finally {
      reqCh3.port1.close();
      reqCh3.port2.close();
      reqCh4.port1.close();
      reqCh4.port2.close();
    }
  } finally {
    bridge.destroy();
    bridgeCh.port1.close();
    bridgeCh.port2.close();
    reqCh.port1.close();
    reqCh.port2.close();
    wsCh.port1.close();
    wsCh.port2.close();
  }
});
