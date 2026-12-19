import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop, flushMicrotasks, waitForCondition } from './_helpers.mjs';

const [
  htmlMod,
  fetchMod,
  sessionRegMod,
  decompMod,
  streamBridgeMod,
  patchMod,
  portalBridgeMod,
  muxMod,
  frameMod,
  tlvMod,
] = await Promise.all([
  loadTsModule('web/src/sw/html_injector.ts'),
  loadTsModule('web/src/sw/fetch_router.ts'),
  loadTsModule('web/src/sw/session_registry.ts'),
  loadTsModule('web/src/sw/decompress_pipeline.ts'),
  loadTsModule('web/src/sw/stream_bridge.ts'),
  loadTsModule('web/src/patch/ws_patch.ts'),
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
    await waitForCondition(() => ackedBeforeResp, 2000, 'onAck on REQ_ACK');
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
        // Deliberately yield so all 640 KiB + FIN arrive while ReadableStream queue is full (desiredSize <= 0).
        await flushEventLoop(6);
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
    await flushEventLoop();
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
