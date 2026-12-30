/**
 * Cross-Engine Playwright Smoke Suite (Chromium + Firefox + WebKit) — TD-FE-08 Phase A
 *
 * Tests REAL compiled `signal` (-tags embedweb) + `agent` + local backend against all 3 browser engines:
 *   1. SPAKE2+ Owner auth + initial app mount (zero `sw.js:8` console errors on Firefox).
 *   2. Classic Worker (`importScripts`) + ESM Module Worker with hoisted static `import './dep.mjs'`
 *      calling `fetch(backendOrigin + '/api/echo')` BEFORE worker body runs, with `import.meta.url`
 *      untouched (direct cross-engine proof of Track 1B `TD-FE-07`!).
 *   3. WebKit 4x concurrent identical-URL HTTP Workers (`B2-F02`, zero leaks to signaling).
 *   4. Firefox `POST Request` body fidelity across rewritten `backendOrigin` & child `about:blank`
 *      iframe (`A4-03`) + `location.reload(true)` `#hash`-preserving recovery (`B2-F03`).
 *   5. Chromium `<object>` Fail-Closed active HTML & `CSP: frame-ancestors 'none'` PDF rejection vs
 *      allowed SVG (`A3-03`) + Cookie CTL non-bricking (`A3-02`).
 *
 * Usage:
 *   PLAYWRIGHT_CORE_PATH=/path/to/playwright-core REQUIRE_CROSS_ENGINE=1 \
 *     SIGNAL_BIN="$PWD/bin/signal" AGENT_BIN="$PWD/bin/agent" \
 *     node --test test/e2e/cross_engine_smoke.test.mjs
 */


import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {
  buildV7Binaries,
  createTempWorkdir,
  findBrowserBinary,
  spawnLoggedProcess,
  waitFor,
} from './cdp_harness.mjs';
import {
  assertZeroSignalLeaks,
  loadPlaywrightCore,
  openAuthenticatedAppFrame,
  startLocalhostProxy,
  startSignalReverseProxySpy,
} from './cross_engine/harness.mjs';
import { startCrossEngineBackend } from './cross_engine/backend.mjs';
import { runWorkerChecks } from './cross_engine/worker_checks.mjs';
import { runV51SweepChecks } from './cross_engine/v51_sweep_checks.mjs';

const REQUIRE_CROSS_ENGINE = process.env.REQUIRE_CROSS_ENGINE === '1';

test('Signal Spy allowlist fails closed on SW-only virtual routes and >= 400 gateway responses', () => {
  // Real signal-served gateway paths with < 400 status pass:
  assert.doesNotThrow(() =>
    assertZeroSignalLeaks(
      [
        { method: 'GET', host: 'sbx-1234.localhost:8888', path: '/__p2p_gw__/sw.js', status: 200 },
        { method: 'GET', host: 'sbx-1234.localhost:8888', path: '/__p2p_gw__/bridge.html', status: 200 },
        { method: 'GET', host: 'sbx-1234.localhost:8888', path: '/__p2p_gw__/assets/patch.deadbeef.js', status: 200 },
        { method: 'GET', host: 'localhost:8888', path: '/__p2p_gw__/portal.deadbeef.js', status: 200 },
        { method: 'GET', host: 'localhost:8888', path: '/__p2p_gw__/portal.deadbeef.css', status: 304 },
        { method: 'GET', host: 'localhost:8888', path: '/__p2p_gw__/favicon.svg', status: 200 },
      ],
      0,
      'SpySelfTest'
    )
  );
  // SW-only virtual routes and >= 400 gateway responses MUST fail:
  for (const leaked of [
    { method: 'GET', host: 'sbx-1234.localhost:8888', path: '/__p2p_gw__/enter?tab=1', status: 404 },
    { method: 'GET', host: 'sbx-1234.localhost:8888', path: '/__p2p_gw__/boot.js', status: 200 },
    { method: 'GET', host: 'sbx-1234.localhost:8888', path: '/__p2p_gw__/download?token=abc', status: 404 },
    { method: 'GET', host: 'sbx-1234.localhost:8888', path: '/__p2p_gw__/sw.js', status: 403 },
    { method: 'GET', host: 'sbx-1234.localhost:8888', path: '/__p2p_gw__/sw.js', status: 0 },
    { method: 'GET', host: 'sbx-1234.localhost:8888', path: '/__p2p_gw__/assets/missing.js', status: 404 },
    { method: 'GET', host: 'sbx-1234.localhost:8888', path: '/favicon.ico', status: 404 },
  ]) {
    assert.throws(() => assertZeroSignalLeaks([leaked], 0, 'SpySelfTest'), /leaked directly/);
  }
});

test('Cross-Engine Playwright Smoke Suite (Chromium + Firefox + WebKit)', async (t) => {
  const pw = loadPlaywrightCore();
  if (!pw) {
    const msg =
      'playwright-core not found (set PLAYWRIGHT_CORE_PATH or install playwright-core to run cross-engine smoke suite)';
    if (REQUIRE_CROSS_ENGINE) {
      assert.fail(msg);
    }
    t.skip(msg);
    return;
  }

  let chromeBin = '';
  try {
    chromeBin = findBrowserBinary();
  } catch {
    const pwChrome = pw.chromium.executablePath();
    if (pwChrome && fs.existsSync(pwChrome)) {
      chromeBin = pwChrome;
    }
  }
  const firefoxBin = pw.firefox.executablePath();
  const webkitBin = pw.webkit.executablePath();
  const hasFirefox = Boolean(firefoxBin && fs.existsSync(firefoxBin));
  const hasWebkit = Boolean(webkitBin && fs.existsSync(webkitBin));

  const missing = [];
  if (!chromeBin) missing.push('chromium');
  if (!hasFirefox) missing.push('firefox');
  if (!hasWebkit) missing.push('webkit');
  if (missing.length > 0 && REQUIRE_CROSS_ENGINE) {
    assert.fail(
      `REQUIRE_CROSS_ENGINE=1 but missing browser binaries: ${missing.join(', ')}`
    );
  }
  if (!chromeBin && !hasFirefox && !hasWebkit) {
    t.skip('No Playwright browser binaries available on this host');
    return;
  }

  const workDir = createTempWorkdir('p2p-cross-engine-');
  let backend = null;
  let localhostProxy = null;
  let signalSpy = null;
  let signalProc = null;
  let agentProc = null;

  try {
    const { signalBin, agentBin } = buildV7Binaries(workDir);
    const sigSecret = 'cross-engine-sig-secret-16b';
    const ownerPass = 'cross-engine-owner-pass';
    const sigReadyFile = path.join(workDir, 'signal.ready.json');
    backend = await startCrossEngineBackend();
    localhostProxy = await startLocalhostProxy();

    // Start signal on an ephemeral internal port (:0) so LocalPort is empty and all 3 browser engines
    // unconditionally flow through our reverse-proxy Spy (sigPort -> sigInternalPort) preserving Host.
    signalProc = spawnLoggedProcess(signalBin, [
      '-addr', '127.0.0.1:0',
      '-dev',
      '-signal-secret', sigSecret,
      '-ready-file', sigReadyFile,
    ]);
    const sigReady = await waitFor(
      () => {
        if (!fs.existsSync(sigReadyFile)) return null;
        try {
          const parsed = JSON.parse(fs.readFileSync(sigReadyFile, 'utf8'));
          return parsed && typeof parsed.addr === 'string' && parsed.addr ? parsed : null;
        } catch {
          return null;
        }
      },
      10_000,
      'signal ready file'
    );
    const sigInternalPort = Number(sigReady.addr.slice(sigReady.addr.lastIndexOf(':') + 1));
    assert.ok(Number.isInteger(sigInternalPort) && sigInternalPort > 0, `invalid signal addr: ${sigReady.addr}`);

    signalSpy = await startSignalReverseProxySpy(sigInternalPort);
    const sigPort = signalSpy.port;

    await waitFor(
      async () => {
        const r = await fetch(`http://localhost:${sigPort}/healthz`);
        await r.body?.cancel();
        return r.ok;
      },
      10_000,
      'signal /healthz via Spy'
    );

    agentProc = spawnLoggedProcess(agentBin, [
      '-id', 'cross',
      '-signal', `ws://127.0.0.1:${sigInternalPort}/ws`,
      '-signal-secret', sigSecret,
      '-access-secret', ownerPass,
      '-identity-key', path.join(workDir, 'cross.ed25519.key'),
      '-target', backend.origin,
      '-ice-mdns=false',
    ]);
    await waitFor(
      () => agentProc.getLogs().includes('msg="Agent registered" component=agent node=cross'),
      10_000,
      'agent cross registration'
    );

    const portalOrigin = `http://localhost:${sigPort}`;
    const portalUrl = `${portalOrigin}/#cross`;

    // ---- 1. Chromium (Blink) ----
    await t.test('Chromium: SPAKE2+, Classic + Hoisted ESM Worker, <object> Fail-Closed (A3-03) & Cookie CTL (A3-02)', async (st) => {
      if (!chromeBin) {
        st.skip('Chromium binary not found');
        return;
      }
      const browser = await pw.chromium.launch({
        headless: true,
        executablePath: chromeBin,
        args: ['--no-sandbox', '--disable-dev-shm-usage', '--host-resolver-rules=MAP *.localhost 127.0.0.1'],
      });
      const spyStart = signalSpy.requests.length;
      try {
        const context = await browser.newContext({ acceptDownloads: true });
        const page = await context.newPage();
        const { appFrame, findAppFrame, pageErrors, leaked404s } = await openAuthenticatedAppFrame(
          page,
          portalUrl,
          ownerPass
        );

        await runWorkerChecks(appFrame, { checkZeroScriptCsp: true, checkBlobEsmWorker: true });

        // A3-03: <object> Fail-Closed active HTML & frame-ancestors:'none' PDF rejection vs allowed SVG.
        await appFrame.evaluate(() => {
          const mk = (id, data, type) => {
            const el = document.createElement('object');
            el.id = id;
            el.setAttribute('data', data);
            el.setAttribute('type', type);
            document.body.appendChild(el);
          };
          mk('obj-active-html', '/obj/active.html', 'text/html');
          mk('obj-pdf-deny', '/obj/deny.pdf', 'application/pdf');
          mk('obj-svg-ok', '/obj/ok.svg', 'image/svg+xml');
        });
        await waitFor(
          async () => {
            if (!backend.seenPaths.has('/obj/active.html') || !backend.seenPaths.has('/obj/deny.pdf')) {
              return false;
            }
            return appFrame.evaluate(() => {
              const svg = document.getElementById('obj-svg-ok');
              if (!svg || !(svg.getAttribute('data') || '').startsWith('blob:')) {
                return false;
              }
              const entries = performance.getEntriesByType('resource');
              const completed = (targetPath) =>
                entries.some((entry) => {
                  try {
                    return (
                      (!entry.initiatorType || entry.initiatorType === 'fetch') &&
                      new URL(entry.name).pathname === targetPath &&
                      entry.responseEnd > 0
                    );
                  } catch {
                    return false;
                  }
                });
              return completed('/obj/active.html') && completed('/obj/deny.pdf');
            });
          },
          15_000,
          'object_embed_patch evaluated all 3 <object> elements and materialized allowed SVG'
        );
        // Flush microtasks + 2 animation frames after all 3 responses arrived to verify disallowed objects stay rejected.
        await appFrame.evaluate(
          () =>
            new Promise((r) =>
              requestAnimationFrame(() => requestAnimationFrame(() => r(undefined)))
            )
        );
        const objState = await appFrame.evaluate(() => ({
          htmlData: document.getElementById('obj-active-html')?.getAttribute('data') || '',
          pdfData: document.getElementById('obj-pdf-deny')?.getAttribute('data') || '',
          svgData: document.getElementById('obj-svg-ok')?.getAttribute('data') || '',
        }));
        assert.equal(
          objState.htmlData.startsWith('blob:'),
          false,
          `A3-03: active HTML with CSP: sandbox MUST NOT materialize to blob:, got ${objState.htmlData}`
        );
        assert.equal(
          objState.pdfData.startsWith('blob:'),
          false,
          `A3-03: PDF with CSP: frame-ancestors 'none' MUST NOT materialize to blob:, got ${objState.pdfData}`
        );
        assert.ok(
          objState.svgData.startsWith('blob:'),
          `A3-03: allowed SVG MUST materialize to blob:, got ${objState.svgData}`
        );

        // A3-02: Cookie CTL non-bricking — invalid CTL assignment dropped without breaking valid cookies/fetches.
        const cookieEcho = await appFrame.evaluate(async () => {
          document.cookie = 'bad_ctl=val\x07evil; Path=/';
          document.cookie = 'good_cookie=ok123; Path=/';
          const r = await fetch('/api/cookie-echo');
          return r.json();
        });
        assert.equal(cookieEcho.ok, true);
        assert.ok(
          cookieEcho.cookie.includes('good_cookie=ok123'),
          `A3-02: valid cookie must survive after CTL cookie attempt: ${cookieEcho.cookie}`
        );
        assert.equal(
          cookieEcho.cookie.includes('bad_ctl'),
          false,
          `A3-02: CTL cookie must be rejected: ${cookieEcho.cookie}`
        );

        await runV51SweepChecks({
          engineLabel: 'Chromium',
          context,
          page,
          findAppFrame,
          portalOrigin,
          backend,
          signalSpy,
        });

        assertZeroSignalLeaks(signalSpy.requests, spyStart, 'Chromium');
        assert.deepEqual(pageErrors, [], `Chromium page errors: ${pageErrors.join('; ')}`);
        assert.deepEqual(leaked404s, [], `Chromium leaked 404s: ${leaked404s.join(', ')}`);
      } finally {
        await browser.close();
      }
    });

    // ---- 2. Firefox (Gecko) ----
    await t.test('Firefox: SPAKE2+ (zero sw.js:8 errors), Classic + Hoisted ESM Worker, POST Request + about:blank (A4-03) & reload(true) #hash (B2-F03)', async (st) => {
      if (!hasFirefox) {
        st.skip('Firefox Playwright binary not installed');
        return;
      }
      const browser = await pw.firefox.launch({
        headless: true,
        firefoxUserPrefs: {
          'media.peerconnection.ice.loopback': true,
        },
      });
      const spyStart = signalSpy.requests.length;
      try {
        const context = await browser.newContext({ acceptDownloads: true });
        const page = await context.newPage();
        const { appFrame, sbxOrigin, findAppFrame, consoleErrors, pageErrors, leaked404s } =
          await openAuthenticatedAppFrame(page, portalUrl, ownerPass);

        // Zero `sw.js:8` console errors on Firefox (B2-F04).
        const sw8Errors = consoleErrors.filter((line) => /sw\.js:8|redirection|ServiceWorker/i.test(line));
        assert.deepEqual(sw8Errors, [], `Firefox unexpected SW console errors: ${sw8Errors.join('; ')}`);

        // Note: Firefox bypasses Service Worker for `blob:` worker static imports by platform design.
        await runWorkerChecks(appFrame, {
          checkZeroScriptCsp: true,
          checkNestedWorkerFetch: true,
        });

        // A4-03: POST Request body fidelity across rewritten backendOrigin & child about:blank iframe.
        const postRes = await appFrame.evaluate(async () => {
          const bo = window.__BACKEND_ORIGIN__;
          const directResp = await fetch(
            new Request(bo + '/api/post-echo', {
              method: 'POST',
              headers: { 'Content-Type': 'text/plain' },
              body: 'gecko-direct-body',
            })
          ).then((r) => r.json());

          const childIframe = document.createElement('iframe');
          childIframe.src = 'about:blank';
          document.body.appendChild(childIframe);
          const cw = childIframe.contentWindow;
          const childResp = await cw
            .fetch(
              new cw.Request(bo + '/api/post-echo', {
                method: 'POST',
                headers: { 'Content-Type': 'text/plain' },
                body: 'gecko-child-body',
              })
            )
            .then((r) => r.json());
          childIframe.remove();
          return { directResp, childResp };
        });
        assert.equal(postRes.directResp?.body, 'gecko-direct-body', 'A4-03 direct Gecko POST Request body lost');
        assert.equal(postRes.childResp?.body, 'gecko-child-body', 'A4-03 child about:blank POST Request body lost');

        await runV51SweepChecks({
          engineLabel: 'Firefox',
          context,
          page,
          findAppFrame,
          portalOrigin,
          backend,
          signalSpy,
        });
        assertZeroSignalLeaks(signalSpy.requests, spyStart, 'Firefox (pre-reload)');

        // B2-F03: location.reload(true) #hash-preserving recovery on Firefox.
        const beforeReloadSpy = signalSpy.requests.length;
        const preReloadFrame = findAppFrame();
        assert.ok(preReloadFrame, 'Firefox appFrame missing before B2-F03');
        await preReloadFrame.evaluate(() => {
          window.location.assign('/hash-page#keep-me-123');
        });
        const hashFrame = await waitFor(
          async () => {
            const f = findAppFrame();
            if (!f) return null;
            const ok = await f
              .evaluate(
                () =>
                  document.getElementById('hash-page-status')?.textContent === 'HASH-READY' &&
                  location.hash === '#keep-me-123'
              )
              .catch(() => false);
            return ok ? f : null;
          },
          15_000,
          'Firefox /hash-page#keep-me-123 ready'
        );
        // Wait deterministically for nav_patch route/title sync to reach Portal before reload(true).
        await waitFor(
          () => page.evaluate(() => document.title.includes('Hash Page')),
          10_000,
          'Portal title/route sync for /hash-page#keep-me-123'
        );
        await hashFrame.evaluate(() => {
          window.__PRE_RELOAD_MARK__ = true;
          // Firefox-specific hard reload bypassing Service Worker -> recovered by Portal B2-F03!
          window.location.reload(true);
        });
        const recovered = await waitFor(
          async () => {
            const f = findAppFrame();
            if (!f) return null;
            return f
              .evaluate(() => ({
                ready: document.getElementById('hash-page-status')?.textContent === 'HASH-READY',
                reloaded: window.__PRE_RELOAD_MARK__ !== true,
                pathname: location.pathname,
                hash: location.hash,
              }))
              .then((st) => (st.ready && st.reloaded ? st : null))
              .catch(() => null);
          },
          20_000,
          'Firefox B2-F03 reload(true) recovery'
        );
        assert.equal(recovered.pathname, '/hash-page');
        assert.equal(
          recovered.hash,
          '#keep-me-123',
          `B2-F03: Firefox reload(true) must preserve #hash, got ${JSON.stringify(recovered)}`
        );

        // During B2-F03, Firefox intentionally bypasses SW once for GET /hash-page on location.reload(true).
        assertZeroSignalLeaks(signalSpy.requests, beforeReloadSpy, 'Firefox (B2-F03)', ['/hash-page']);
        assert.deepEqual(pageErrors, [], `Firefox page errors: ${pageErrors.join('; ')}`);
        assert.deepEqual(leaked404s, [], `Firefox leaked 404s: ${leaked404s.join(', ')}`);
        assert.ok(sbxOrigin.startsWith('http://sbx-'));
      } finally {
        await browser.close();
      }
    });

    // ---- 3. WebKit (WebKitGTK) ----
    await t.test('WebKit: SPAKE2+, Classic + Hoisted ESM Worker, 4x Concurrent Workers (B2-F02) & 2 MiB HTTP / 2.5 MiB WS Streaming Guard (TD-COMPAT-03)', async (st) => {
      if (!hasWebkit) {
        st.skip('WebKit Playwright binary not installed');
        return;
      }
      const browser = await pw.webkit.launch({
        headless: true,
        proxy: { server: `http://127.0.0.1:${localhostProxy.port}` },
      });
      const spyStart = signalSpy.requests.length;
      try {
        const context = await browser.newContext({ acceptDownloads: true });
        const page = await context.newPage();
        const { appFrame, findAppFrame, pageErrors, leaked404s } = await openAuthenticatedAppFrame(
          page,
          portalUrl,
          ownerPass
        );

        await runWorkerChecks(appFrame, {
          checkZeroScriptCsp: true,
          checkNestedWorkerFetch: true,
          checkBlobEsmWorker: true,
        });

        // B2-F02: 4x concurrent identical-URL HTTP Workers on WebKit — zero leaks to signaling!
        const beforeProxyCount = localhostProxy.proxiedRequests.length;
        const concurrentRes = await appFrame.evaluate(() =>
          Promise.all(
            Array.from({ length: 4 }, (_, idx) =>
              new Promise((resolve, reject) => {
                const w = new Worker('/concurrent-worker.js');
                const t = setTimeout(() => {
                  w.terminate();
                  reject(new Error(`WebKit concurrent worker #${idx} timed out`));
                }, 15_000);
                w.onmessage = (ev) => {
                  clearTimeout(t);
                  w.terminate();
                  resolve(ev.data);
                };
                w.onerror = (ev) => {
                  clearTimeout(t);
                  w.terminate();
                  reject(new Error(`WebKit concurrent worker #${idx} error: ${ev.message || 'unknown'}`));
                };
              })
            )
          )
        );
        assert.equal(concurrentRes.length, 4);
        for (let i = 0; i < 4; i++) {
          assert.equal(
            concurrentRes[i].ok,
            true,
            `B2-F02 worker #${i} failed: ${JSON.stringify(concurrentRes[i])}`
          );
          assert.equal(concurrentRes[i].data?.from, 'concurrent');
        }
        const leakedProxyHits = localhostProxy.proxiedRequests
          .slice(beforeProxyCount)
          .filter(
            (r) =>
              r.path.startsWith('/concurrent-worker.js') ||
              r.path.startsWith('/api/echo')
          );
        assert.deepEqual(
          leakedProxyHits,
          [],
          `B2-F02: WebKit concurrent workers leaked directly to signaling: ${JSON.stringify(leakedProxyHits)}`
        );

        // TD-COMPAT-03 regression guard: 2 MiB incompressible HTTP binary download + 2.5 MiB binary WS echo
        // verify exact SHA-256 byte integrity and bounded latency (<5000ms) guarding against SCTP stall cliffs.
        const httpStreamRes = await appFrame.evaluate(async () => {
          const toHex = (ab) =>
            Array.from(new Uint8Array(ab))
              .map((b) => b.toString(16).padStart(2, '0'))
              .join('');
          const t0 = performance.now();
          const resp = await fetch('/bin/2m');
          const buf = await resp.arrayBuffer();
          const elapsedMs = performance.now() - t0;
          const digest = await crypto.subtle.digest('SHA-256', buf);
          return {
            status: resp.status,
            byteLength: buf.byteLength,
            sha256Hex: toHex(digest),
            elapsedMs: Math.round(elapsedMs),
          };
        });
        assert.equal(httpStreamRes.status, 200);
        assert.equal(httpStreamRes.byteLength, backend.bin2mBytes);
        assert.equal(httpStreamRes.sha256Hex, backend.bin2mSha256);
        assert.ok(
          httpStreamRes.elapsedMs < 5_000,
          `TD-COMPAT-03: WebKit 2 MiB HTTP download regressed latency (${httpStreamRes.elapsedMs} ms >= 5000 ms)`
        );

        const wsStreamRes = await appFrame.evaluate(async () => {
          const toHex = (ab) =>
            Array.from(new Uint8Array(ab))
              .map((b) => b.toString(16).padStart(2, '0'))
              .join('');
          const size = Math.floor(2.5 * 1024 * 1024);
          const payload = new Uint8Array(size);
          let seed = 0x9e3779b9;
          for (let i = 0; i < size; i++) {
            seed ^= seed << 13;
            seed ^= seed >>> 17;
            seed ^= seed << 5;
            payload[i] = seed & 0xff;
          }
          const expectedSha256 = toHex(await crypto.subtle.digest('SHA-256', payload));
          const wsProto = location.protocol === 'https:' ? 'wss://' : 'ws://';
          return new Promise((resolve, reject) => {
            const ws = new WebSocket(`${wsProto}${location.host}/ws-echo`);
            ws.binaryType = 'arraybuffer';
            let t0 = 0;
            const timer = setTimeout(() => {
              try {
                ws.close();
              } catch {
                // ignore
              }
              reject(new Error('WebKit 2.5 MiB WS echo timed out'));
            }, 15_000);
            ws.onopen = () => {
              t0 = performance.now();
              ws.send(payload.buffer);
            };
            ws.onmessage = async (ev) => {
              clearTimeout(timer);
              const elapsedMs = performance.now() - t0;
              const recv = ev.data;
              const actualSha256 = toHex(await crypto.subtle.digest('SHA-256', recv));
              try {
                ws.close(1000, 'done');
              } catch {
                // ignore
              }
              resolve({
                byteLength: recv.byteLength,
                expectedSha256,
                actualSha256,
                elapsedMs: Math.round(elapsedMs),
              });
            };
            ws.onerror = () => {
              clearTimeout(timer);
              reject(new Error('WebKit 2.5 MiB WS echo error'));
            };
          });
        });
        assert.equal(wsStreamRes.byteLength, Math.floor(2.5 * 1024 * 1024));
        assert.equal(wsStreamRes.actualSha256, wsStreamRes.expectedSha256);
        assert.ok(
          wsStreamRes.elapsedMs < 5_000,
          `TD-COMPAT-03: WebKit 2.5 MiB WS binary echo regressed latency (${wsStreamRes.elapsedMs} ms >= 5000 ms)`
        );

        await runV51SweepChecks({
          engineLabel: 'WebKit',
          context,
          page,
          findAppFrame,
          portalOrigin,
          backend,
          signalSpy,
        });

        assertZeroSignalLeaks(signalSpy.requests, spyStart, 'WebKit');
        assert.deepEqual(pageErrors, [], `WebKit page errors: ${pageErrors.join('; ')}`);
        assert.deepEqual(leaked404s, [], `WebKit leaked 404s: ${leaked404s.join(', ')}`);
      } finally {
        await browser.close();
      }
    });
  } finally {
    await agentProc?.stop?.().catch(() => {});
    await signalProc?.stop?.().catch(() => {});
    await signalSpy?.close?.().catch(() => {});
    await localhostProxy?.close?.().catch(() => {});
    await backend?.close?.().catch(() => {});
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});
