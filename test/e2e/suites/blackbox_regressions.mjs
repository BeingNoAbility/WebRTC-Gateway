import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { getFreePort, launchHeadlessChrome, openPageTab, spawnLoggedProcess, waitFor } from '../cdp_harness.mjs';
import { submitOwnerPassword } from '../e2e_fixtures.mjs';

export function registerBlackboxRegressionSuites(ctx) {
  const { workDir, signalBin, agentBin, tlsCert } = ctx;
  test('V7 Suite 10: Round 5 Static ?download=1, Binary -file Banner, Signal Metrics /healthz, -mint-path Fail-Closed & Capability Expiry HTTP 403', async () => {
    const sigPort = await getFreePort();
    const metricsPort = await getFreePort();
    const capBackendPort = await getFreePort();
    const chromeProfile = path.join(workDir, 'chrome-suite10');
    const staticDir = path.join(workDir, 's10-static');
    fs.mkdirSync(chromeProfile, { recursive: true });
    fs.mkdirSync(staticDir, { recursive: true });
    const binPayload = Buffer.from([0x00, 0x01, 0x02, 0x03, 0xde, 0xad, 0xbe, 0xef]);
    const sampleBinPath = path.join(staticDir, 'sample.bin');
    fs.writeFileSync(sampleBinPath, binPayload);

    const capSockets = new Set();
    const capBackend = http.createServer((req, res) => {
      if (req.url === '/ping') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('PONG-CAP');
        return;
      }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><html><head><title>Cap10</title></head><body><h1 id="cap10-h1">CAP10 READY</h1></body></html>');
    });
    capBackend.on('connection', (s) => {
      capSockets.add(s);
      s.once('close', () => capSockets.delete(s));
    });
    await new Promise((resolve) => capBackend.listen(capBackendPort, '127.0.0.1', resolve));

    const sigSecret = 's10-secret-16bytes-ok';
    const portalOrigin = `http://localhost:${sigPort}`;
    const signalProc = spawnLoggedProcess(signalBin, [
      '-addr', `127.0.0.1:${sigPort}`,
      '-metrics-addr', `127.0.0.1:${metricsPort}`,
      '-dev',
      '-signal-secret', sigSecret,
    ]);
    let dirAgent = null;
    let fileAgent = null;
    let capAgent = null;
    let chrome = null;
    try {
      await waitFor(async () => {
        const r = await fetch(`${portalOrigin}/healthz`);
        await r.body?.cancel();
        return r.ok;
      }, 10_000, 'suite10 signal /healthz');

      // 1. GW-15: signal -metrics-addr serves 200 on BOTH /metrics and /healthz!
      const metricsHealth = await fetch(`http://127.0.0.1:${metricsPort}/healthz`);
      assert.equal(metricsHealth.status, 200, 'GW-15: signal -metrics-addr must serve /healthz');
      await metricsHealth.body?.cancel();
      const metricsBody = await fetch(`http://127.0.0.1:${metricsPort}/metrics`).then((r) => {
        assert.equal(r.status, 200);
        return r.text();
      });
      assert.ok(metricsBody.includes('webrtc_gateway_registered_nodes'), 'GW-15: signal -metrics-addr must still serve Prometheus metrics');

      // 2. GW-09: CLI -mint-path with traversal MUST fail closed (non-zero exit)!
      const capKey = path.join(workDir, 's10-cap.key');
      const capState = path.join(workDir, 's10-cap.state.json');
      assert.throws(
        () =>
          execFileSync(agentBin, [
            '-id', 's10-cap',
            '-identity-key', capKey,
            '-state-file', capState,
            '-portal-url', portalOrigin,
            '-mint-link', '10m',
            '-mint-path', '/public/../private',
          ], { stdio: 'pipe' }),
        'GW-09: CLI -mint-path /public/../private must exit non-zero'
      );

      // Mint a short-TTL capability token (5s) for GW-17 BEFORE starting capAgent on the same key+state.
      const mintStartMs = Date.now();
      const mintOut = execFileSync(agentBin, [
        '-id', 's10-cap',
        '-identity-key', capKey,
        '-state-file', capState,
        '-portal-url', portalOrigin,
        '-mint-link', '5s',
      ], { encoding: 'utf8' });
      const capUrlMatch = mintOut.match(/http:\/\/localhost:\d+\/#s10-cap\?[^\s]+/);
      assert.ok(capUrlMatch, `GW-17: failed to extract minted share URL from: ${mintOut}`);
      const capShareUrl = capUrlMatch[0];

      dirAgent = spawnLoggedProcess(agentBin, [
        '-id', 's10-dir',
        '-signal', `ws://127.0.0.1:${sigPort}/ws`,
        '-signal-secret', sigSecret,
        '-allow-public',
        '-identity-key', path.join(workDir, 's10-dir.key'),
        '-dir', staticDir,
        '-ice-mdns=false',
        '-stun-servers', 'none',
      ]);
      fileAgent = spawnLoggedProcess(agentBin, [
        '-id', 's10-file',
        '-signal', `ws://127.0.0.1:${sigPort}/ws`,
        '-signal-secret', sigSecret,
        '-allow-public',
        '-identity-key', path.join(workDir, 's10-file.key'),
        '-file', sampleBinPath,
        '-ice-mdns=false',
        '-stun-servers', 'none',
      ]);
      capAgent = spawnLoggedProcess(agentBin, [
        '-id', 's10-cap',
        '-signal', `ws://127.0.0.1:${sigPort}/ws`,
        '-signal-secret', sigSecret,
        '-access-secret', 's10-owner-pass',
        '-identity-key', capKey,
        '-state-file', capState,
        '-target', `http://127.0.0.1:${capBackendPort}`,
        '-ice-mdns=false',
        '-stun-servers', 'none',
      ]);
      await waitFor(
        () =>
          dirAgent.getLogs().includes('msg="Agent registered" component=agent node=s10-dir') &&
          fileAgent.getLogs().includes('msg="Agent registered" component=agent node=s10-file') &&
          capAgent.getLogs().includes('msg="Agent registered" component=agent node=s10-cap'),
        15_000,
        'suite10 agents registered'
      );

      chrome = await launchHeadlessChrome(chromeProfile, ['--host-resolver-rules=MAP *.localhost 127.0.0.1']);
      const isS10Frame = (u) => u.includes('.localhost:') && !u.includes('/__p2p_gw__/');

      // 3. GW-17: Short-TTL capability authenticates -> fetches 200 -> after expiry returns clean HTTP 403 (never 502 / raw reset)!
      const capTab = await openPageTab(chrome.client, capShareUrl);
      await waitFor(
        () => capTab.evalInChildFrame(isS10Frame, `document.getElementById('cap10-h1')?.textContent === 'CAP10 READY'`).catch(() => false),
        15_000,
        'GW-17: cap10 appFrame READY before expiry'
      );
      const beforeExp = await capTab.evalInChildFrame(isS10Frame, `fetch('/ping').then(async r => ({ status: r.status, body: await r.text() }))`);
      assert.deepEqual(beforeExp, { status: 200, body: 'PONG-CAP' });

      // Wait until right around the 5s expiry boundary, then probe every 150ms until rejected:
      // - If caught in dispatchStream before the 1s background sweeper closes the session -> HTTP 403.
      // - If the 1s background sweeper already closed the session -> sanitized HTTP 503 ("Gateway tunnel unavailable").
      // In BOTH cases it MUST NEVER return 200, MUST NEVER return 502, and MUST NEVER leak "P2P stream reset"!
      const preWaitMs = mintStartMs + 4400 - Date.now();
      if (preWaitMs > 0) {
        await new Promise((r) => setTimeout(r, preWaitMs));
      }
      let afterExp = null;
      await waitFor(
        async () => {
          const res = await capTab
            .evalInChildFrame(
              isS10Frame,
              `fetch('/ping').then(async r => ({ status: r.status, body: await r.text() })).catch(e => ({ err: String(e) }))`,
              4_000
            )
            .catch((e) => ({ err: String(e) }));
          if (res && res.status && res.status !== 200) {
            afterExp = res;
            return true;
          }
          return false;
        },
        6_000,
        'GW-17: expired capability session must reject subsequent requests'
      );
      assert.ok(
        afterExp.status === 403 || afterExp.status === 503,
        `GW-17: expired capability must return clean 403 or sanitized 503 (never 502), got ${JSON.stringify(afterExp)}`
      );
      assert.equal((afterExp.body || '').includes('P2P stream reset'), false, 'GW-17: must never leak raw P2P stream reset string');
      await capTab.close();

      // 4. GW-03: Static `-dir` listing renders script-free `[download]` link & clicking it downloads exact bytes!
      const dlDir = path.join(workDir, 's10-downloads');
      fs.mkdirSync(dlDir, { recursive: true });
      const dlEvents = [];
      chrome.client.on('Browser.downloadWillBegin', (p) => dlEvents.push({ ev: 'begin', ...p }));
      chrome.client.on('Browser.downloadProgress', (p) => dlEvents.push({ ev: 'prog', ...p }));
      await chrome.client.send('Browser.setDownloadBehavior', {
        behavior: 'allow',
        downloadPath: dlDir,
        eventsEnabled: true,
      });

      const dirTab = await openPageTab(chrome.client, `${portalOrigin}/#s10-dir`);
      await waitFor(
        () =>
          dirTab
            .evalInChildFrame(
              isS10Frame,
              `Boolean(document.querySelector('a[href="./sample.bin?download=1"]'))`
            )
            .catch(() => false),
        15_000,
        'GW-03: static -dir listing must render script-free [download] link'
      );
      const dirCheck = await dirTab.evalInChildFrame(
        isS10Frame,
        `(() => {
          const dlA = document.querySelector('a[href="./sample.bin?download=1"]');
          return {
            text: dlA?.textContent || '',
            scripts: document.querySelectorAll('script').length,
          };
        })()`
      );
      assert.equal(dirCheck.text, '[download]');
      assert.equal(dirCheck.scripts, 0, 'GW-03: static -dir listing must remain 100% script-free');
      const dirListResp = dirTab.getCapturedResponses().find((r) => r.url.endsWith('.localhost:' + sigPort + '/'));
      assert.ok(dirListResp?.headers, 'GW-03: must capture sandbox directory listing response');
      const cspKey = Object.keys(dirListResp.headers).find((k) => k.toLowerCase() === 'content-security-policy');
      assert.ok(cspKey, 'GW-03: sandbox directory listing must carry Content-Security-Policy');
      assert.ok(
        dirListResp.headers[cspKey].includes('sandbox') && !dirListResp.headers[cspKey].includes('allow-scripts'),
        `GW-03: static -dir CSP must preserve script-free sandbox: ${dirListResp.headers[cspKey]}`
      );
      await dirTab.evalInChildFrame(isS10Frame, `document.querySelector('a[href="./sample.bin?download=1"]').click()`);
      await waitFor(
        () => dlEvents.some((e) => e.ev === 'prog' && e.state === 'completed'),
        10_000,
        'GW-03: clicking [download] in static -dir must complete browser download'
      );
      const dlBegin = dlEvents.find((e) => e.ev === 'begin');
      assert.equal(dlBegin?.suggestedFilename, 'sample.bin');
      const savedPath = path.join(dlDir, 'sample.bin');
      assert.ok(fs.existsSync(savedPath), 'GW-03: downloaded sample.bin must exist on disk');
      assert.deepEqual(fs.readFileSync(savedPath), binPayload, 'GW-03: downloaded bytes must match exact file');
      await dirTab.close();

      // 5. GW-14: Static `-file <binary>` triggers Portal's non-error download-started banner (never silent blank panel)!
      dlEvents.length = 0;
      const fileTab = await openPageTab(chrome.client, `${portalOrigin}/#s10-file`);
      await waitFor(
        () =>
          fileTab
            .eval(`(() => {
              const b = document.getElementById('statusBanner');
              return Boolean(b && b.style.display === 'block' && !b.classList.contains('p2p-status-error') && b.textContent.includes('sample.bin'));
            })()`)
            .catch(() => false),
        20_000,
        'GW-14: binary -file mode must show Portal info download-started banner with filename'
      );
      await waitFor(
        () => dlEvents.some((e) => e.ev === 'prog' && e.state === 'completed'),
        10_000,
        'GW-14: binary -file mode must also complete actual file download'
      );
      assert.equal(dlEvents.find((e) => e.ev === 'begin')?.suggestedFilename, 'sample.bin');
      await fileTab.close();
    } finally {
      if (chrome) await chrome.close();
      if (capAgent) await capAgent.stop();
      if (fileAgent) await fileAgent.stop();
      if (dirAgent) await dirAgent.stop();
      if (signalProc) await signalProc.stop();
      for (const s of capSockets) s.destroy();
      capBackend.closeAllConnections?.();
      await new Promise((resolve) => capBackend.close(resolve));
    }
  });

  // ============================================================================
  // Suite 13: Round 8 Black-Box Regressions (A1–A7)
  //   - A1: `script-src 'none'` & `script-src 'unsafe-inline'` block `/probe.js` while gateway patch loads
  //   - A2: Main-thread same-origin sync XHR throws NetworkError & zero requests leak to Signaling/Backend
  //   - A3: VirtualEventSource auto-reconnects seamlessly across Agent restart (tunnel outage)
  //   - A4: Uncompressed >=1024 B text preserves Content-Length & XHR.lengthComputable === true
  //   - A5: Portal Share modal defaults read-only checkbox to checked=true
  //   - A6: Non-negotiated `Content-Encoding: zstd` decodes transparently to plaintext
  //   - A7: Truncated 18 B `Z_SYNC_FLUSH` gzip (`1f8b08...0000ffff`) decodes cleanly to `"OK"`
  // ============================================================================
  test('V8 Suite 13: Round 8 Black-Box Regressions (A1–A7): CSP, Sync XHR, Content-Length, Zstd, Z_SYNC_FLUSH Gzip, Share Readonly & SSE Reconnect', async () => {
    const sigPort = await getFreePort();
    const backendPort = await getFreePort();
    const chromeProfile = path.join(workDir, 'suite13-profile');
    fs.mkdirSync(chromeProfile, { recursive: true });

    const recorded = {
      syncLeakHits: 0,
      sseLastEventIds: [],
      sseConnCount: 0,
    };
    const sseStreams = new Set();
    const r8Sockets = new Set();
    // Valid zstd frame for "zstd-non-negotiated-ok" (works on Node 20/22/24 identically).
    const zstdPayload = Buffer.from('28b52ffd2016b100007a7374642d6e6f6e2d6e65676f7469617465642d6f6b', 'hex');
    const syncFlushGz = Buffer.from('1f8b0800000000000003f2f706000000ffff', 'hex');
    const plain2048 = 'R'.repeat(2048);

    const r8Backend = http.createServer((req, res) => {
      const u = new URL(req.url || '/', 'http://127.0.0.1');
      if (u.pathname === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<!doctype html><html><body><h1 id="r8-h1">ROUND8 READY</h1></body></html>');
        return;
      }
      if (u.pathname === '/probe.js') {
        res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
        res.end('window.__PROBE_EXECUTED__ = true;');
        return;
      }
      if (u.pathname === '/csp-none') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': "script-src 'none'",
        });
        res.end(
          '<!doctype html><html><head><title>CSP None</title></head><body>' +
            '<h1 id="csp-none-h1">CSP NONE PAGE</h1>' +
            '<script src="/probe.js"></script>' +
            '</body></html>'
        );
        return;
      }
      if (u.pathname === '/csp-inline') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': "script-src 'unsafe-inline' https://cdn.example",
        });
        res.end(
          '<!doctype html><html><head><title>CSP Inline</title></head><body>' +
            '<h1 id="csp-inline-h1">CSP INLINE PAGE</h1>' +
            '<script>window.__INLINE_OK__ = true;</script>' +
            '<script src="/probe.js"></script>' +
            '</body></html>'
        );
        return;
      }
      if (u.pathname === '/sync-xhr-leak-probe') {
        recorded.syncLeakHits++;
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('leaked');
        return;
      }
      if (u.pathname === '/plain-2048') {
        res.writeHead(200, {
          'Content-Type': 'text/plain; charset=utf-8',
          'Content-Length': String(plain2048.length),
        });
        res.end(plain2048);
        return;
      }
      if (u.pathname === '/zstd-payload') {
        res.writeHead(200, {
          'Content-Type': 'text/plain; charset=utf-8',
          'Content-Encoding': 'zstd',
          'Content-Length': String(zstdPayload.length),
        });
        res.end(zstdPayload);
        return;
      }
      if (u.pathname === '/gzip-sync-flush') {
        res.writeHead(200, {
          'Content-Type': 'text/plain; charset=utf-8',
          'Content-Encoding': 'gzip',
          'Content-Length': String(syncFlushGz.length),
        });
        res.end(syncFlushGz);
        return;
      }
      if (u.pathname === '/sse-reconnect') {
        recorded.sseConnCount++;
        const lastId = String(req.headers['last-event-id'] || '');
        recorded.sseLastEventIds.push(lastId);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
        });
        sseStreams.add(res);
        res.on('close', () => sseStreams.delete(res));
        if (lastId === '') {
          res.write('retry: 200\nid: 1\ndata: before-outage\n\n');
        } else {
          res.write(`id: 2\ndata: after-outage:${lastId}\n\n`);
        }
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });

    r8Backend.on('connection', (sock) => {
      r8Sockets.add(sock);
      sock.on('close', () => r8Sockets.delete(sock));
    });
    await new Promise((resolve) => r8Backend.listen(backendPort, '127.0.0.1', resolve));

    const sigSecret = 's13-secret-16bytes-ok';
    const ownerPass = 's13-owner-pass-ok';
    const portalOrigin = `http://localhost:${sigPort}`;
    const keyPath = path.join(workDir, 'r8-node.ed25519.key');
    const signalProc = spawnLoggedProcess(signalBin, [
      '-addr', `127.0.0.1:${sigPort}`,
      '-dev',
      '-signal-secret', sigSecret,
    ]);
    const startR8Agent = () =>
      spawnLoggedProcess(agentBin, [
        '-id', 'r8-node',
        '-signal', `ws://127.0.0.1:${sigPort}/ws`,
        '-signal-secret', sigSecret,
        '-access-secret', ownerPass,
        '-identity-key', keyPath,
        '-target', `http://127.0.0.1:${backendPort}`,
        '-ice-mdns=false',
        '-stun-servers', 'none',
      ]);

    let agentProc = null;
    let chrome = null;
    try {
      await waitFor(async () => {
        const r = await fetch(`${portalOrigin}/healthz`);
        await r.body?.cancel();
        return r.ok;
      }, 10_000, 'suite13 signal /healthz');

      agentProc = startR8Agent();
      await waitFor(() => agentProc.getLogs().includes('msg="Agent registered" component=agent node=r8-node'), 10_000, 'suite13 agent reg');

      chrome = await launchHeadlessChrome(chromeProfile, ['--host-resolver-rules=MAP *.localhost 127.0.0.1']);
      const tab = await openPageTab(chrome.client, `${portalOrigin}/#r8-node`);
      await submitOwnerPassword(tab, ownerPass);

      const sbxSrc = await waitFor(
        () => tab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
        20_000,
        'suite13 appFrame src'
      );
      const sbxOrigin = new URL(sbxSrc).origin;
      const isRootApp = (u) => u.startsWith(sbxOrigin) && !u.includes('/__p2p_gw__/');

      await waitFor(
        () => tab.evalInChildFrame(isRootApp, `document.getElementById('r8-h1')?.textContent === 'ROUND8 READY'`).catch(() => false),
        15_000,
        'suite13 root READY'
      );

      // 13A (A5): Portal Share Modal MUST default read-only checkbox to checked=true!
      await tab.eval(`(() => {
        document.querySelector('.p2p-pill-btn').click();
        document.querySelector('.p2p-pill-actions .p2p-btn-primary').click();
      })()`);
      const shareDefaultRo = await waitFor(
        () =>
          tab.eval(`(() => {
            const cb = document.querySelector('.p2p-modal-form input[type="checkbox"]');
            return cb ? cb.checked : null;
          })()`),
        5_000,
        'suite13 share modal default readonly'
      );
      assert.equal(shareDefaultRo, true, 'A5 E2E: Share modal read-only checkbox MUST default to checked=true');
      // Close modal cleanly via Escape
      await tab.eval(`window.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape' })); document.querySelector('.p2p-pill-btn').click();`);

      // 13B (A2, A4, A6, A7): Sync XHR Fail-Closed, Content-Length >= 1024 B + lengthComputable, zstd, Z_SYNC_FLUSH gzip
      tab.clearCapturedResponses();
      const fetchChecks = await tab.evalInChildFrame(
        isRootApp,
        `(async () => {
          // A2: Same-origin sync XHR throws NetworkError without hitting signaling/backend
          let syncErrName = '';
          try {
            const sx = new XMLHttpRequest();
            sx.open('POST', '/sync-xhr-leak-probe', false);
            sx.send('secret=1');
          } catch (err) {
            syncErrName = err && err.name ? String(err.name) : String(err);
          }

          // A4: >=1024 B uncompressed response keeps Content-Length and XHR.lengthComputable === true
          const clResp = await fetch('/plain-2048');
          const clHeader = clResp.headers.get('content-length');
          const clLen = (await clResp.text()).length;
          const xhrProg = await new Promise((resolve, reject) => {
            const x = new XMLHttpRequest();
            let computable = false;
            let total = 0;
            x.onprogress = (ev) => {
              if (ev.lengthComputable) {
                computable = true;
                total = ev.total;
              }
            };
            x.onload = () => resolve({ status: x.status, cl: x.getResponseHeader('content-length'), len: x.responseText.length, computable, total });
            x.onerror = () => reject(new Error('xhr /plain-2048 error'));
            x.open('GET', '/plain-2048', true);
            x.send();
          });

          // A6: Non-negotiated zstd decoded transparently
          const zResp = await fetch('/zstd-payload');
          const zText = await zResp.text();

          // A7: Truncated 18 B Z_SYNC_FLUSH gzip decoded cleanly to "OK"
          const gResp = await fetch('/gzip-sync-flush');
          const gText = await gResp.text();

          return {
            syncErrName,
            clHeader,
            clLen,
            xhrProg,
            zStatus: zResp.status,
            zCe: zResp.headers.get('content-encoding'),
            zText,
            gStatus: gResp.status,
            gText,
          };
        })()`,
        25_000
      );

      assert.equal(fetchChecks.syncErrName, 'NetworkError', 'A2 E2E: sync XHR must throw NetworkError');
      assert.equal(recorded.syncLeakHits, 0, 'A2 E2E: sync XHR must not reach backend');
      assert.equal(
        tab.getCapturedResponses().some((r) => r.url.includes('/sync-xhr-leak-probe')),
        false,
        'A2 E2E: sync XHR must NEVER send a network request to signaling server'
      );
      assert.equal(fetchChecks.clHeader, '2048', 'A4 E2E: fetch must receive exact Content-Length: 2048');
      assert.equal(fetchChecks.clLen, 2048);
      assert.equal(fetchChecks.xhrProg.status, 200);
      assert.equal(fetchChecks.xhrProg.cl, '2048');
      assert.equal(fetchChecks.xhrProg.computable, true, 'A4 E2E: XHR progress must report lengthComputable === true');
      assert.equal(fetchChecks.xhrProg.total, 2048);
      assert.equal(fetchChecks.zStatus, 200);
      assert.equal(fetchChecks.zCe, null);
      assert.equal(fetchChecks.zText, 'zstd-non-negotiated-ok', 'A6 E2E: non-negotiated zstd must decode transparently');
      assert.equal(fetchChecks.gStatus, 200);
      assert.equal(fetchChecks.gText, 'OK', 'A7 E2E: Z_SYNC_FLUSH 18 B gzip must decode cleanly to OK');

      // 13C (A3): EventSource survives Agent restart (data-plane outage) and auto-reconnects with Last-Event-ID!
      await tab.evalInChildFrame(
        isRootApp,
        `(() => {
          window.__SSE_EVENTS__ = [];
          window.__SSE_ERRORS__ = 0;
          window.__SSE_CLOSED__ = false;
          const es = new EventSource('/sse-reconnect');
          window.__SSE_OBJ__ = es;
          es.onmessage = (ev) => window.__SSE_EVENTS__.push({ data: ev.data, id: ev.lastEventId });
          es.onerror = () => {
            window.__SSE_ERRORS__++;
            if (es.readyState === 2) window.__SSE_CLOSED__ = true;
          };
        })()`
      );
      await waitFor(
        () => tab.evalInChildFrame(isRootApp, `window.__SSE_EVENTS__?.length >= 1`),
        10_000,
        'suite13 initial SSE event'
      );
      // Kill Agent and close backend SSE sockets so the tunnel genuinely drops, wait deterministically until EventSource observes the outage (onerror + readyState !== CLOSED), then restart Agent!
      await agentProc.stop();
      for (const r of sseStreams) {
        try { r.end(); } catch { /* ignore */ }
      }
      sseStreams.clear();
      await waitFor(
        () => tab.evalInChildFrame(isRootApp, `window.__SSE_ERRORS__ >= 1 && window.__SSE_OBJ__?.readyState === 0`).catch(() => false),
        10_000,
        'suite13 SSE outage error observed'
      );
      agentProc = startR8Agent();
      await waitFor(() => agentProc.getLogs().includes('msg="Agent registered" component=agent node=r8-node'), 10_000, 'suite13 restarted agent reg');

      const sseAfter = await waitFor(
        async () => {
          const st = await tab.evalInChildFrame(
            isRootApp,
            `({ events: window.__SSE_EVENTS__, closed: window.__SSE_CLOSED__, readyState: window.__SSE_OBJ__?.readyState })`
          );
          return st.events.length >= 2 ? st : null;
        },
        25_000,
        'suite13 SSE auto-reconnect after Agent restart'
      );
      assert.equal(sseAfter.closed, false, 'A3 E2E: EventSource must NEVER enter CLOSED(2) during tunnel outage');
      assert.equal(sseAfter.readyState, 1, 'A3 E2E: EventSource must return to OPEN(1) after recovery');
      assert.deepEqual(sseAfter.events, [
        { data: 'before-outage', id: '1' },
        { data: 'after-outage:1', id: '2' },
      ]);
      await tab.evalInChildFrame(isRootApp, `window.__SSE_OBJ__?.close();`);

      // 13D (A1): `script-src 'none'` & `script-src 'unsafe-inline'` block `/probe.js` while gateway patch loads!
      await tab.evalInChildFrame(isRootApp, `location.assign('/csp-none'); true;`);
      await waitFor(
        () => tab.evalInChildFrame(isRootApp, `document.getElementById('csp-none-h1')?.textContent === 'CSP NONE PAGE'`).catch(() => false),
        15_000,
        'suite13 /csp-none loaded'
      );
      const cspNoneState = await tab.evalInChildFrame(
        isRootApp,
        `({ patched: Boolean(window.__P2P_GW_PATCH_INSTALLED__), probeRan: Boolean(window.__PROBE_EXECUTED__) })`
      );
      assert.equal(cspNoneState.patched, true, 'A1 E2E: gateway patch must load on script-src none page');
      assert.equal(cspNoneState.probeRan, false, 'A1 E2E: /probe.js MUST remain blocked under script-src none');

      await tab.evalInChildFrame(isRootApp, `location.assign('/csp-inline'); true;`);
      await waitFor(
        () => tab.evalInChildFrame(isRootApp, `document.getElementById('csp-inline-h1')?.textContent === 'CSP INLINE PAGE'`).catch(() => false),
        15_000,
        'suite13 /csp-inline loaded'
      );
      const cspInlineState = await tab.evalInChildFrame(
        isRootApp,
        `({ patched: Boolean(window.__P2P_GW_PATCH_INSTALLED__), inlineOk: Boolean(window.__INLINE_OK__), probeRan: Boolean(window.__PROBE_EXECUTED__) })`
      );
      assert.equal(cspInlineState.patched, true, 'A1 E2E: gateway patch must load on script-src unsafe-inline page');
      assert.equal(cspInlineState.inlineOk, true, 'A1 E2E: upstream unsafe-inline script MUST still execute');
      assert.equal(cspInlineState.probeRan, false, 'A1 E2E: /probe.js MUST remain blocked under script-src unsafe-inline');

      assert.deepEqual(tab.getGatewayErrors(), []);
      assert.deepEqual(tab.getExceptions(), []);
      await tab.close();
    } finally {
      if (chrome) await chrome.close();
      if (agentProc) await agentProc.stop();
      await signalProc.stop();
      for (const r of sseStreams) {
        try { r.end(); } catch { /* ignore */ }
      }
      for (const s of r8Sockets) s.destroy();
      r8Backend.closeAllConnections?.();
      await new Promise((resolve) => r8Backend.close(resolve));
    }
  });

  // =================================================================================================
  // SUITE 14: Round 9 Black-Box Regressions (R-01, R-03, R-08, R-14b/A-27)
  //   - 14A (R-01): Raw UTF-8 response header (`X-Utf8: 值-中文-Ω`) round-trips byte-for-byte as Fetch
  //     ByteString matching direct Chrome `fetch()`, while `Content-Disposition` retains RFC 5987.
  //   - 14B (R-03): Request with 1025 headers fails closed with HTTP 400 and 0 upstream hits (300 -> 200).
  //   - 14C (R-14b / A-27): Flooding 300 visible cookies never evicts `HttpOnly`, deterministically keeps
  //     newest `c044..c299`, and cross-response 257th cookie evicts `c044` from browser `document.cookie`.
  //   - 14D (R-08): 10 failed auth attempts lock IP and 11th attempt renders explicit rate-limit UI
  //     with retry-after seconds instead of generic network-interrupted copy.
  // =================================================================================================
  test('Suite 14: Round 9 Regressions (UTF-8 ByteString headers, >1024 header 400, dual-table deterministic cookies, RATE_LIMITED UX)', async () => {
    const sigPort = await getFreePort();
    const rawTcpPort = await getFreePort();
    const chromeProfile = path.join(workDir, 'chrome-suite14');
    fs.mkdirSync(chromeProfile, { recursive: true });

    const recorded = {
      manyHdrHits: 0,
      lastHeaderCount: 0,
      lastCookieHeader: '',
    };

    // Raw TCP HTTP/1.1 server so we can legally emit raw non-ASCII UTF-8 bytes in `X-Utf8` and
    // inspect arbitrary header counts without Node http's header validation limits.
    const tcpSockets = new Set();
    const rawBackend = net.createServer((sock) => {
      tcpSockets.add(sock);
      sock.on('close', () => tcpSockets.delete(sock));
      let buf = Buffer.alloc(0);
      sock.on('data', (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        const hdrEnd = buf.indexOf('\r\n\r\n');
        if (hdrEnd === -1) return;
        const head = buf.subarray(0, hdrEnd).toString('latin1');
        buf = buf.subarray(hdrEnd + 4);
        const lines = head.split('\r\n');
        const reqPath = (lines[0] || '').split(' ')[1] || '/';
        const hdrCount = Math.max(0, lines.length - 1);
        let cookieHdr = '';
        for (let i = 1; i < lines.length; i++) {
          const idx = lines[i].indexOf(':');
          if (idx > 0 && lines[i].slice(0, idx).trim().toLowerCase() === 'cookie') {
            cookieHdr = lines[i].slice(idx + 1).trim();
          }
        }

        if (reqPath === '/') {
          const body = Buffer.from('<!doctype html><html><head><title>R9</title></head><body><h1 id="r9-h1">ROUND9 READY</h1></body></html>');
          sock.end(
            `HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n` +
              body.toString('utf8')
          );
          return;
        }
        if (reqPath === '/utf8-hdr') {
          const body = Buffer.from('{"ok":true}');
          const rawHdr = Buffer.concat([
            Buffer.from('HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Utf8: ', 'ascii'),
            Buffer.from('café-值-中文-Ω', 'utf8'),
            Buffer.from('\r\nContent-Disposition: attachment; filename="', 'ascii'),
            Buffer.from('中文名.txt', 'utf8'),
            Buffer.from(`"\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n`, 'ascii'),
            body,
          ]);
          sock.end(rawHdr);
          return;
        }
        if (reqPath === '/utf8-redir') {
          const rawHdr = Buffer.concat([
            Buffer.from('HTTP/1.1 302 Found\r\nLocation: ', 'ascii'),
            Buffer.from('/café-目标-中文', 'utf8'),
            Buffer.from('\r\nContent-Length: 0\r\nConnection: close\r\n\r\n', 'ascii'),
          ]);
          sock.end(rawHdr);
          return;
        }
        if (reqPath === '/caf%C3%A9-%E7%9B%AE%E6%A0%87-%E4%B8%AD%E6%96%87') {
          const body = Buffer.from('UTF8-REDIR-OK');
          sock.end(
            `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\nUTF8-REDIR-OK`
          );
          return;
        }
        if (reqPath === '/many-hdr-ok' || reqPath === '/many-hdr-over') {
          if (reqPath === '/many-hdr-over') recorded.manyHdrHits++;
          recorded.lastHeaderCount = hdrCount;
          const body = Buffer.from(JSON.stringify({ hdrCount }));
          sock.end(
            `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n` +
              body.toString('utf8')
          );
          return;
        }
        if (reqPath === '/set-httponly') {
          const body = Buffer.from('ok');
          sock.end(
            `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: ho_secret=TOPSECRET; Path=/; HttpOnly\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\nok`
          );
          return;
        }
        if (reqPath === '/flood-300') {
          const scLines = [];
          for (let i = 0; i < 300; i++) {
            scLines.push(`Set-Cookie: c${String(i).padStart(3, '0')}=v${i}; Path=/`);
          }
          const body = Buffer.from('flooded');
          sock.end(
            `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n${scLines.join('\r\n')}\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\nflooded`
          );
          return;
        }
        if (reqPath === '/add-c300') {
          const body = Buffer.from('added');
          sock.end(
            `HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nSet-Cookie: c300=v300; Path=/\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\nadded`
          );
          return;
        }
        if (reqPath === '/echo-cookies') {
          recorded.lastCookieHeader = cookieHdr;
          const body = Buffer.from(JSON.stringify({ cookie: cookieHdr }));
          sock.end(
            `HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: ${body.length}\r\nConnection: close\r\n\r\n` +
              body.toString('utf8')
          );
          return;
        }
        sock.end('HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found');
      });
    });
    await new Promise((resolve) => rawBackend.listen(rawTcpPort, '127.0.0.1', resolve));

    const sigSecret = 's14-secret-16bytes-ok';
    const ownerPass = 's14-owner-pass-ok';
    const portalOrigin = `http://localhost:${sigPort}`;
    const signalProc = spawnLoggedProcess(signalBin, [
      '-addr', `127.0.0.1:${sigPort}`,
      '-dev',
      '-signal-secret', sigSecret,
    ]);
    const agentMainProc = spawnLoggedProcess(agentBin, [
      '-id', 'r9-main',
      '-signal', `ws://127.0.0.1:${sigPort}/ws`,
      '-signal-secret', sigSecret,
      '-access-secret', ownerPass,
      '-ephemeral-identity',
      '-target', `http://127.0.0.1:${rawTcpPort}`,
      '-ice-mdns=false',
      '-stun-servers', 'none',
    ]);
    const agentRlProc = spawnLoggedProcess(agentBin, [
      '-id', 'r9-rl',
      '-signal', `ws://127.0.0.1:${sigPort}/ws`,
      '-signal-secret', sigSecret,
      '-access-secret', ownerPass,
      '-ephemeral-identity',
      '-target', `http://127.0.0.1:${rawTcpPort}`,
      '-ice-mdns=false',
      '-stun-servers', 'none',
    ]);

    let chrome = null;
    try {
      await waitFor(async () => {
        const r = await fetch(`${portalOrigin}/healthz`);
        await r.body?.cancel();
        return r.ok;
      }, 10_000, 'suite14 signal /healthz');
      await waitFor(() => agentMainProc.getLogs().includes('msg="Agent registered" component=agent node=r9-main'), 10_000, 'suite14 main agent reg');
      await waitFor(() => agentRlProc.getLogs().includes('msg="Agent registered" component=agent node=r9-rl'), 10_000, 'suite14 rl agent reg');

      chrome = await launchHeadlessChrome(chromeProfile, ['--host-resolver-rules=MAP *.localhost 127.0.0.1']);
      const tab = await openPageTab(chrome.client, `${portalOrigin}/#r9-main`);
      await submitOwnerPassword(tab, ownerPass);

      const sbxSrc = await waitFor(
        () => tab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
        20_000,
        'suite14 appFrame src'
      );
      const sbxOrigin = new URL(sbxSrc).origin;
      const isRootApp = (u) => u.startsWith(sbxOrigin) && !u.includes('/__p2p_gw__/');
      await waitFor(
        () => tab.evalInChildFrame(isRootApp, `document.getElementById('r9-h1')?.textContent === 'ROUND9 READY'`).catch(() => false),
        15_000,
        'suite14 root READY'
      );

      // 14A (R-01) + 14B (R-03) + 14C (R-14b / A-27)
      const checks = await tab.evalInChildFrame(
        isRootApp,
        `(async () => {
          // 14A: Raw UTF-8 response header ByteString fidelity + non-ASCII 302 Location redirect
          const rUtf8 = await fetch('/utf8-hdr');
          const rawXUtf8 = rUtf8.headers.get('x-utf8') || '';
          const utf8Hex = Array.from(rawXUtf8, (ch) => ch.charCodeAt(0).toString(16).padStart(2, '0')).join('');
          const cdHdr = rUtf8.headers.get('content-disposition') || '';
          const rRedir = await fetch('/utf8-redir');
          const redirText = await rRedir.text();
          const redirPath = new URL(rRedir.url).pathname;

          // 14B: 300 headers -> 200; 1025 headers -> HTTP 400 Fail-Closed
          const h300 = {};
          for (let i = 0; i < 300; i++) h300['x-ok-' + i] = '1';
          const r300 = await fetch('/many-hdr-ok', { headers: h300 });
          const r300Json = await r300.json();

          const h1025 = {};
          for (let i = 0; i < 1025; i++) h1025['x-over-' + i] = '1';
          const r1025 = await fetch('/many-hdr-over', { headers: h1025 });
          const r1025Body = await r1025.text();

          // 14C: HttpOnly survives 300-cookie visible flood; deterministic c044..c299; c300 evicts c044
          await fetch('/set-httponly');
          await fetch('/flood-300');
          const parseCookieNames = (s) => s ? s.split(';').map((p) => p.trim().split('=')[0]).filter(Boolean) : [];
          const namesAfter300 = parseCookieNames(document.cookie);
          const echo1 = await (await fetch('/echo-cookies')).json();

          await fetch('/add-c300');
          const namesAfter301 = parseCookieNames(document.cookie);
          const echo2 = await (await fetch('/echo-cookies')).json();

          return {
            utf8Hex,
            rawXUtf8,
            cdHdr,
            redirStatus: rRedir.status,
            redirText,
            redirPath,
            r300Status: r300.status,
            r300Count: r300Json.hdrCount,
            r1025Status: r1025.status,
            r1025Body,
            countAfter300: namesAfter300.length,
            hasC000After300: namesAfter300.includes('c000'),
            hasC043After300: namesAfter300.includes('c043'),
            hasC044After300: namesAfter300.includes('c044'),
            hasC299After300: namesAfter300.includes('c299'),
            hasHoInDocCookie: namesAfter300.includes('ho_secret'),
            echo1Cookie: echo1.cookie,
            countAfter301: namesAfter301.length,
            hasC044After301: namesAfter301.includes('c044'),
            hasC045After301: namesAfter301.includes('c045'),
            hasC300After301: namesAfter301.includes('c300'),
            echo2Cookie: echo2.cookie,
          };
        })()`,
        30_000
      );

      // R-01 E2E (including U+0080..U+00FF `café` + >0xFF `值-中文-Ω`): X-Utf8 MUST NOT be percent-encoded;
      // matches W3C Fetch ByteString or Chromium's native SW Mojo passthrough (`respondWith(fetch())`).
      const expectedDirectHex = '636166c3a92de580bc2de4b8ade696872dcea9';
      const expectedChromeSwMojoHex = '636166c383c2a92dc3a5c280c2bc2dc3a4c2b8c2adc3a6c296c2872dc38ec2a9';
      assert.equal(checks.rawXUtf8.includes('%E5'), false, `R-01 E2E: X-Utf8 must not be percent-encoded, got ${checks.rawXUtf8}`);
      assert.ok(
        checks.utf8Hex === expectedDirectHex || checks.utf8Hex === expectedChromeSwMojoHex,
        `R-01 E2E: unexpected X-Utf8 ByteString hex=${checks.utf8Hex}`
      );
      assert.ok(
        checks.cdHdr.includes("filename*=UTF-8''%E4%B8%AD%E6%96%87%E5%90%8D.txt"),
        `R-01 E2E: Content-Disposition must retain RFC 5987, got ${checks.cdHdr}`
      );
      assert.equal(checks.redirStatus, 200, 'R-01 E2E: non-ASCII (incl. U+0080..U+00FF) 302 Location redirect must resolve cleanly');
      assert.equal(checks.redirText, 'UTF8-REDIR-OK');
      assert.equal(checks.redirPath, '/caf%C3%A9-%E7%9B%AE%E6%A0%87-%E4%B8%AD%E6%96%87');
      assert.equal(checks.r300Status, 200);
      assert.ok(checks.r300Count >= 300);
      assert.equal(checks.r1025Status, 400, 'R-03 E2E: 1025 request headers MUST fail closed with HTTP 400');
      assert.equal(recorded.manyHdrHits, 0, 'R-03 E2E: rejected >1024-header request must not hit upstream');
      assert.equal(checks.hasHoInDocCookie, false, 'R-14a E2E: HttpOnly must remain invisible to document.cookie');
      assert.ok(checks.echo1Cookie.includes('ho_secret=TOPSECRET'), 'R-14b E2E: HttpOnly cookie MUST survive 300-cookie visible flood');
      assert.equal(checks.countAfter300, 256, 'A-27 E2E: visible cookie mirror must hold exact 256 entries');
      assert.equal(checks.hasC000After300, false);
      assert.equal(checks.hasC043After300, false);
      assert.equal(checks.hasC044After300, true, 'A-27 E2E: deterministic FIFO/LRU must retain c044..c299');
      assert.equal(checks.hasC299After300, true);
      assert.equal(checks.countAfter301, 256);
      assert.equal(checks.hasC044After301, false, 'R-14b E2E: cross-response eviction must remove c044 from document.cookie');
      assert.equal(checks.hasC045After301, true);
      assert.equal(checks.hasC300After301, true);
      assert.ok(checks.echo2Cookie.includes('ho_secret=TOPSECRET'));

      assert.deepEqual(tab.getGatewayErrors(), []);
      assert.deepEqual(tab.getExceptions(), []);
      await tab.close();

      // 14D (R-08): 10 failed SPAKE2+ auth attempts lock IP on r9-rl -> 11th attempt shows explicit RATE_LIMITED UI!
      const rlTab = await openPageTab(chrome.client, `${portalOrigin}/#r9-rl`);
      for (let attempt = 1; attempt <= 10; attempt++) {
        await waitFor(
          () =>
            rlTab.eval(`(() => {
              const inp = document.querySelector('.p2p-modal-form input[type="password"]');
              const btn = document.querySelector('.p2p-modal-form button[type="submit"]');
              return Boolean(inp && btn && !btn.disabled);
            })()`),
          15_000,
          `suite14 auth modal ready attempt=${attempt}`
        );
        await rlTab.eval(`(() => {
          const errEl = document.querySelector('.p2p-modal-card .p2p-modal-error');
          if (errEl) errEl.textContent = '';
          const inp = document.querySelector('.p2p-modal-form input[type="password"]');
          inp.value = ${JSON.stringify(`wrong-pass-${attempt}`)};
          document.querySelector('.p2p-modal-form').requestSubmit();
        })()`);
        try {
          await waitFor(
            () =>
              rlTab.eval(`(() => {
                const errEl = document.querySelector('.p2p-modal-card .p2p-modal-error');
                const btn = document.querySelector('.p2p-modal-form button[type="submit"]');
                return Boolean(errEl && errEl.textContent.trim().length > 0 && btn && !btn.disabled);
              })()`),
            15_000,
            `suite14 AUTH_FAILED feedback attempt=${attempt}`
          );
        } catch (err) {
          const diag = await rlTab.eval(`({ text: document.body?.innerText || '', errHtml: document.querySelector('.p2p-modal-card .p2p-modal-error')?.outerHTML || '', btnDisabled: document.querySelector('.p2p-modal-form button[type="submit"]')?.disabled })`).catch(() => ({}));
          throw new Error(`${err.message} | dom=${JSON.stringify(diag)} | agentLogs=${agentRlProc.getLogs()} | sigLogs=${signalProc.getLogs()}`);
        }
      }

      // 11th attempt (even with the CORRECT password) hits Agent acceptOffer RATE_LIMITED!
      await rlTab.eval(`(() => {
        const inp = document.querySelector('.p2p-modal-form input[type="password"]');
        inp.value = ${JSON.stringify(ownerPass)};
        document.querySelector('.p2p-modal-form').requestSubmit();
      })()`);

      const stageText = await waitFor(
        async () => {
          const txt = await rlTab.eval(`document.body ? document.body.innerText : ''`);
          return /(Too Many Failed Attempts|验证失败次数过多)/.test(txt) ? txt : null;
        },
        15_000,
        'suite14 RATE_LIMITED stage notice'
      );
      assert.match(stageText, /(Too Many Failed Attempts|验证失败次数过多)/);
      assert.match(stageText, /(\d+s|\d+\s*秒)/, `R-08 E2E: expected retry-after seconds in Portal UI, got: ${stageText}`);
      assert.equal(/(was interrupted|已中断)/.test(stageText), false, 'R-08 E2E: must NOT render generic network-interrupted message');
      assert.ok(
        agentRlProc.getLogs().includes('msg="Offer rejected" component=agent code=RATE_LIMITED') &&
          agentRlProc.getLogs().includes('retry_after='),
        'R-08 E2E: expected Agent log to record RATE_LIMITED with retry_after'
      );
      await rlTab.close();
    } finally {
      if (chrome) await chrome.close();
      await agentMainProc.stop();
      await agentRlProc.stop();
      await signalProc.stop();
      for (const s of tcpSockets) s.destroy();
      await new Promise((resolve) => rawBackend.close(resolve));
    }
  });

  // ============================================================================
  // Suite 15: v5.0.4 Real-World Sweep Regressions (F-06, F-03, F-04)
  //   15A (F-06): Static/dynamic/backendOrigin `<object>` & `<embed>` + `default-src 'self'` CSP
  //               render cleanly via SW-backed `blob:` URLs with ZERO non-SW signaling leaks,
  //               while upstream `object-src 'none'` stays strictly enforced.
  //   15B (F-03): Opening Portal Settings modal marks `appFrame.inert = true`; closing restores `false`.
  //   15C (F-04): Detached non-`download` `a.click()` rewrites `backendOrigin` URL and navigates cleanly.
  // ============================================================================
  test('V8 Suite 15: v5.0.4 Sweep Regressions (F-06 <object>/<embed> Zero-Leak, F-03 Modal Inert, F-04 Detached Anchor)', async () => {
    const sigPort = await getFreePort();
    const backendPort = await getFreePort();
    const crossOriginPort = await getFreePort();
    const chromeProfile = path.join(workDir, 'suite15-profile');
    const dlDir = path.join(workDir, 'suite15-downloads');
    fs.mkdirSync(chromeProfile, { recursive: true });
    fs.mkdirSync(dlDir, { recursive: true });

    const recorded = {
      svgHits: [],
      detachedDestHits: 0,
      crossOriginHits: 0,
      redirCrossHits: 0,
      redirSameHits: 0,
      cspSandboxHits: 0,
      dualCtHits: 0,
      attachHits: 0,
      dupAttachHits: 0,
      nosniffHits: 0,
      parser404Hits: 0,
      cdAttachInlineHits: 0,
      cdAttachEmptyHits: 0,
      ctPngBogusHits: 0,
      ctPngStarHits: 0,
      ctHtmlStarHits: 0,
      ctPngUnclosedHtmlHits: 0,
      cdFilenameOnlyHits: 0,
      cdSemiFilenameHits: 0,
      cspFaNoneSvgHits: 0,
      xslSandboxHits: 0,
      emptyCtXslSandboxHits: 0,
      cspScriptSelfHits: 0,
      cspScriptUnsafeInlineHits: 0,
      cspScriptAttrSelfHits: 0,
      cspTrustedTypesHits: 0,
      plainHtmlObjHits: 0,
      ctVectorHits: {},
      nbspCspHits: 0,
      cdAttachTabUtf8Hits: 0,
      cdInlineTabUtf8Hits: 0,
      cdInlineQuotedNoteHits: 0,
      slowRmNsHits: 0,
      slowRmNsEmbHits: 0,
      slowDetachRaceHits: 0,
    };
    const pendingSlowRmNs = [];
    const pendingSlowRmNsEmb = [];
    const pendingSlowDetachRace = [];
    const ctVectorDefs = [
      { path: '/v1', id: 'v1', headers: [['Content-Type', 'text/html; foo= "a; charset=utf-16be; b"']], mode: 'patched' },
      { path: '/v2', id: 'v2', headers: [['Content-Type', 'text/html; charset= "utf-16be"']], mode: 'utf16be' },
      { path: '/v3', id: 'v3', headers: [['Content-Type', 'text/html; charset=""; charset=utf-16be']], mode: 'patched' },
      { path: '/v4', id: 'v4', headers: [['Content-Type', 'text/html; charset=a/b; charset=utf-16be']], mode: 'patched' },
      {
        path: '/v5',
        id: 'v5',
        headers: [
          ['Content-Type', 'text/html; charset=utf-16be'],
          ['Content-Type', 'text/html; charset=""'],
        ],
        mode: 'patched',
      },
      {
        path: '/v6',
        id: 'v6',
        headers: [
          ['Content-Type', 'text/html; charset=utf-16be'],
          ['Content-Type', 'text/html; charset=a/b'],
        ],
        mode: 'patched',
      },
      {
        path: '/v7',
        id: 'v7',
        headers: [
          ['Content-Type', 'text/html; charset=utf-16be'],
          ['Content-Type', 'text/html; charset=""'],
          ['Content-Type', 'text/html'],
        ],
        mode: 'patched',
      },
      { path: '/v8', id: 'v8', headers: [['Content-Type', 'text/html; charset=; charset=utf-16be']], mode: 'utf16be' },
      { path: '/v9', id: 'v9', headers: [['Content-Type', 'text/html; foo="a\\"b; charset=utf-16be"']], mode: 'patched' },
      { path: '/v10', id: 'v10', headers: [['Content-Type', 'text/html; charset = utf-16be']], mode: 'patched' },
      { path: '/v11', id: 'v11', headers: [['Content-Type', 'text/html; charset=utf-16be; foo="unclosed']], mode: 'utf16be' },
      { path: '/v12', id: 'v12', headers: [['Content-Type', 'text/html; charset="utf-16be']], mode: 'utf16be' },
      { path: '/v12b', id: 'v12b', headers: [['Content-Type', 'text/html; foo="unclosed; charset=utf-16be']], mode: 'patched' },
      {
        path: '/v13',
        id: 'v13',
        headers: [
          ['Content-Type', 'bogus; a="unclosed'],
          ['Content-Type', 'image/png, text/html'],
          ['X-Content-Type-Options', 'nosniff'],
        ],
        mode: 'empty-ct',
      },
      {
        path: '/v14',
        id: 'v14',
        headers: [
          ['Content-Type', '*/*; a="unclosed'],
          ['Content-Type', 'image/png, text/html'],
          ['X-Content-Type-Options', 'nosniff'],
        ],
        mode: 'empty-ct',
      },
      {
        path: '/v15',
        id: 'v15',
        headers: [
          ['Content-Type', 'bogus; a="unclosed'],
          ['Content-Type', 'text/html; charset= "utf-16be"'],
          ['X-Content-Type-Options', 'nosniff'],
        ],
        mode: 'empty-ct',
      },
      {
        path: '/v15b',
        id: 'v15b',
        headers: [
          ['Content-Type', '*/*; a="unclosed'],
          ['Content-Type', 'text/html; charset= "utf-16be"'],
          ['X-Content-Type-Options', 'nosniff'],
        ],
        mode: 'empty-ct',
      },
    ];
    const ctVectorByPath = new Map(ctVectorDefs.map((d) => [d.path, d]));

    const crossOriginSockets = new Set();
    const crossOriginServer = http.createServer((_req, res) => {
      recorded.crossOriginHits++;
      res.writeHead(200, {
        'Content-Type': 'image/svg+xml; charset=utf-8',
        'Access-Control-Allow-Origin': '*',
      });
      res.end(
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" data-svg-id="evil-cors"><rect width="32" height="32" fill="#ef4444"/></svg>'
      );
    });
    crossOriginServer.on('connection', (s) => {
      crossOriginSockets.add(s);
      s.on('close', () => crossOriginSockets.delete(s));
    });
    await new Promise((resolve) => crossOriginServer.listen(crossOriginPort, '127.0.0.1', resolve));

    const backendOrigin = `http://127.0.0.1:${backendPort}`;
    const sockets = new Set();
    const backend = http.createServer((req, res) => {
      const u = new URL(req.url || '/', 'http://127.0.0.1');
      if (u.pathname === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(
          '<!doctype html><html><head><meta charset="utf-8"><title>Suite 15</title></head><body>' +
            '<h1 id="s15-h1">SUITE15 READY</h1>' +
            '<object id="obj-static" type="image/svg+xml" data="/icon.svg" width="40" height="40">fallback-obj</object>' +
            '<object id="obj-parser-404" type="image/svg+xml" data="/parser-missing-404.svg" width="40" height="40">fallback-404</object>' +
            '<object id="obj-parser-sync" type="image/svg+xml" data="/parser-sync-404.svg" width="40" height="40">fallback-sync</object>' +
            '<script>document.getElementById("obj-parser-sync").data = "/sync-recovered.svg";</script>' +
            '<embed id="emb-static" type="image/svg+xml" src="/embed.svg" width="40" height="40">' +
            `<div id="backend-origin" data-origin="${backendOrigin}"></div>` +
            '</body></html>'
        );
        return;
      }
      if (u.pathname === '/csp-default-self') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': "default-src 'self'",
        });
        res.end(
          '<!doctype html><html><head><meta charset="utf-8"><title>CSP Self</title></head><body>' +
            '<h1 id="csp-self-h1">CSP SELF READY</h1>' +
            '<object id="obj-csp-self" type="image/svg+xml" data="/csp-self.svg" width="40" height="40">fallback</object>' +
            '</body></html>'
        );
        return;
      }
      if (u.pathname === '/strict-obj-none') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': "default-src 'self'; object-src 'none'",
        });
        res.end(
          '<!doctype html><html><head><meta charset="utf-8"><title>Strict Object None</title></head><body>' +
            '<h1 id="strict-none-h1">STRICT NONE READY</h1>' +
            '<object id="obj-blocked" type="image/svg+xml" data="/secret-blocked.svg" width="40" height="40">BLOCKED_FALLBACK</object>' +
            '</body></html>'
        );
        return;
      }
      if (u.pathname === '/redir-cross.svg') {
        recorded.redirCrossHits++;
        res.writeHead(302, { Location: `http://127.0.0.1:${crossOriginPort}/evil-cors.svg` });
        res.end();
        return;
      }
      if (u.pathname === '/redir-same.svg') {
        recorded.redirSameHits++;
        res.writeHead(302, { Location: '/redir-target.svg' });
        res.end();
        return;
      }
      if (u.pathname === '/csp-sandbox.svg') {
        recorded.cspSandboxHits++;
        res.writeHead(200, {
          'Content-Type': 'image/svg+xml; charset=utf-8',
          'Content-Security-Policy': 'sandbox',
        });
        res.end(
          '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" data-svg-id="sandbox-evil"><script>window.__SANDBOX_XSS__=1;</script></svg>'
        );
        return;
      }
      if (u.pathname === '/dual-ct-sandbox') {
        recorded.dualCtHits++;
        res.writeHead(200, [
          ['Content-Type', 'image/png'],
          ['Content-Type', 'text/html; charset=utf-8'],
          ['Content-Security-Policy', 'sandbox'],
        ]);
        res.end('<!doctype html><html><body><script>parent.__DUAL_CT_XSS__=1;</script></body></html>');
        return;
      }
      if (u.pathname === '/attach.svg') {
        recorded.attachHits++;
        res.writeHead(200, {
          'Content-Type': 'image/svg+xml; charset=utf-8',
          'Content-Disposition': 'attachment; filename="attach.svg"',
        });
        res.end(
          '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" data-svg-id="attach-evil"><circle cx="16" cy="16" r="10"/></svg>'
        );
        return;
      }
      if (u.pathname === '/dup-attach.svg') {
        recorded.dupAttachHits++;
        res.writeHead(200, [
          ['Content-Type', 'image/svg+xml; charset=utf-8'],
          ['Content-Disposition', 'attachment'],
          ['Content-Disposition', 'attachment'],
        ]);
        res.end(
          '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" data-svg-id="dup-attach-evil"><circle cx="16" cy="16" r="10"/></svg>'
        );
        return;
      }
      if (u.pathname === '/nosniff-no-ct') {
        recorded.nosniffHits++;
        res.writeHead(200, { 'X-Content-Type-Options': 'nosniff' });
        res.end(
          '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" data-svg-id="nosniff-evil"><circle cx="16" cy="16" r="10"/></svg>'
        );
        return;
      }
      // Round 3 P1 adversarial Chrome E2E endpoints:
      if (u.pathname === '/cd-attach-inline') {
        recorded.cdAttachInlineHits++;
        res.writeHead(200, [
          ['Content-Type', 'text/html; charset=utf-8'],
          ['Content-Disposition', 'attachment; filename="evil-inline.html"'],
          ['Content-Disposition', 'inline'],
        ]);
        res.end('<!doctype html><html><body><script>parent.__CD_ATTACH_INLINE_XSS__=1;</script></body></html>');
        return;
      }
      if (u.pathname === '/cd-attach-empty') {
        recorded.cdAttachEmptyHits++;
        res.writeHead(200, [
          ['Content-Type', 'text/html; charset=utf-8'],
          ['Content-Disposition', 'attachment'],
          ['Content-Disposition', ''],
        ]);
        res.end('<!doctype html><html><body><script>parent.__CD_ATTACH_EMPTY_XSS__=1;</script></body></html>');
        return;
      }
      if (u.pathname === '/ct-png-bogus') {
        recorded.ctPngBogusHits++;
        res.writeHead(200, [
          ['Content-Type', 'image/png'],
          ['Content-Type', 'bogus'],
        ]);
        res.end('<!doctype html><html><body><script>parent.__CT_PNG_BOGUS_XSS__=1;</script></body></html>');
        return;
      }
      if (u.pathname === '/ct-png-star') {
        recorded.ctPngStarHits++;
        res.writeHead(200, [
          ['Content-Type', 'image/png'],
          ['Content-Type', '*/*'],
        ]);
        res.end('<!doctype html><html><body><script>parent.__CT_PNG_STAR_XSS__=1;</script></body></html>');
        return;
      }
      if (u.pathname === '/ct-html-star') {
        recorded.ctHtmlStarHits++;
        res.writeHead(200, [
          ['Content-Type', 'text/html'],
          ['Content-Type', '*/*'],
        ]);
        res.end(
          '<!doctype html><html><body><script>parent.__CT_HTML_STAR_PROBE__={hasCtrl:Boolean(navigator.serviceWorker&&navigator.serviceWorker.controller),patched:Boolean(globalThis.__P2P_GW_PATCH_INSTALLED__)};</script></body></html>'
        );
        return;
      }
      if (u.pathname === '/ct-png-unclosed-html') {
        recorded.ctPngUnclosedHtmlHits++;
        res.writeHead(200, [
          ['Content-Type', 'image/png; foo="unclosed'],
          ['Content-Type', 'text/html'],
        ]);
        res.end('<!doctype html><html><body><script>parent.__CT_PNG_UNCLOSED_XSS__=1;</script></body></html>');
        return;
      }
      if (u.pathname === '/cd-filename-only') {
        recorded.cdFilenameOnlyHits++;
        res.writeHead(200, [
          ['Content-Type', 'text/html; charset=utf-8'],
          ['Content-Disposition', 'filename="evil.html"'],
        ]);
        res.end('<!doctype html><html><body><script>parent.__CD_FILENAME_ONLY_XSS__=1;</script></body></html>');
        return;
      }
      if (u.pathname === '/cd-semi-filename') {
        recorded.cdSemiFilenameHits++;
        res.writeHead(200, [
          ['Content-Type', 'text/html; charset=utf-8'],
          ['Content-Disposition', '; filename="evil.html"'],
        ]);
        res.end('<!doctype html><html><body><script>parent.__CD_SEMI_FILENAME_XSS__=1;</script></body></html>');
        return;
      }
      if (u.pathname === '/csp-fa-none.svg') {
        recorded.cspFaNoneSvgHits++;
        res.writeHead(200, {
          'Content-Type': 'image/svg+xml; charset=utf-8',
          'Content-Security-Policy': "frame-ancestors 'none'",
        });
        res.end(
          '<svg xmlns="http://www.w3.org/2000/svg"><script>parent.__CSP_FA_NONE_XSS__=1;</script></svg>'
        );
        return;
      }
      if (u.pathname === '/xsl-sandbox') {
        recorded.xslSandboxHits++;
        res.writeHead(200, {
          'Content-Type': 'text/xsl; charset=utf-8',
          'Content-Security-Policy': 'sandbox',
        });
        res.end(
          '<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><html xmlns="http://www.w3.org/1999/xhtml"><script>parent.__XSL_SANDBOX_XSS__=1;</script></html></xsl:stylesheet>'
        );
        return;
      }
      if (u.pathname === '/empty-ct-xsl-sandbox') {
        recorded.emptyCtXslSandboxHits++;
        res.writeHead(200, {
          'Content-Security-Policy': 'sandbox',
        });
        res.end(
          '<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><html xmlns="http://www.w3.org/1999/xhtml"><script>parent.__XSL_EMPTY_CT_XSS__=1;</script></html></xsl:stylesheet>'
        );
        return;
      }
      if (u.pathname === '/csp-script-self') {
        recorded.cspScriptSelfHits++;
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': "script-src 'self'",
        });
        res.end('<!doctype html><html><body><script>parent.__CSP_SCRIPT_SELF_XSS__=1;</script></body></html>');
        return;
      }
      if (u.pathname === '/csp-script-unsafe-inline') {
        recorded.cspScriptUnsafeInlineHits++;
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': "script-src 'self' 'unsafe-inline'",
        });
        res.end(
          "<!doctype html><html><body><script>try{eval('parent.__CSP_UNSAFE_INLINE_EVAL_XSS__=1');}catch{}const s=document.createElement('script');s.src='data:text/javascript,parent.__CSP_UNSAFE_INLINE_DATA_XSS__=1';document.body.appendChild(s);</script></body></html>"
        );
        return;
      }
      if (u.pathname === '/csp-script-attr-self') {
        recorded.cspScriptAttrSelfHits++;
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': "script-src-attr 'self'",
        });
        res.end('<!doctype html><html><body><img src="x" onerror="parent.__CSP_SCRIPT_ATTR_XSS__=1"></body></html>');
        return;
      }
      if (u.pathname === '/csp-trusted-types') {
        recorded.cspTrustedTypesHits++;
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': "require-trusted-types-for 'script'",
        });
        res.end(
          "<!doctype html><html><body><script>try{const s=document.createElement('script');s.text='parent.__CSP_TRUSTED_TYPES_XSS__=1';document.body.appendChild(s);}catch{}</script></body></html>"
        );
        return;
      }
      if (u.pathname === '/plain-html-obj') {
        recorded.plainHtmlObjHits++;
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<!doctype html><html><body><p id="plain-html-ok">PLAIN_HTML_OBJ_OK</p></body></html>');
        return;
      }
      const ctVec = ctVectorByPath.get(u.pathname);
      if (ctVec) {
        recorded.ctVectorHits[ctVec.id] = (recorded.ctVectorHits[ctVec.id] || 0) + 1;
        res.writeHead(200, ctVec.headers);
        res.end(
          `<!doctype html><html><body><script>(parent.__CT_V_PROBES__=parent.__CT_V_PROBES__||{})[${JSON.stringify(ctVec.id)}]={hasCtrl:Boolean(navigator.serviceWorker&&navigator.serviceWorker.controller),patched:Boolean(globalThis.__P2P_GW_PATCH_INSTALLED__)};</script></body></html>`
        );
        return;
      }
      if (u.pathname === '/nbsp-csp') {
        recorded.nbspCspHits++;
        const body = Buffer.from(
          '<!doctype html><html><body><script>parent.__NBSP_CSP_XSS__=1;</script><p id="nbsp-ok">NBSP</p></body></html>',
          'utf8'
        );
        req.socket.end(
          Buffer.concat([
            Buffer.from(
              'HTTP/1.1 200 OK\r\n' +
                'Content-Type: text/html; charset=utf-8\r\n' +
                "Content-Security-Policy: default-src 'none'; script-src\xc2\xa0'unsafe-inline'\r\n" +
                `Content-Length: ${body.length}\r\n` +
                'Connection: close\r\n\r\n',
              'latin1'
            ),
            body,
          ])
        );
        return;
      }
      if (u.pathname === '/cd-attach-tab-utf8') {
        recorded.cdAttachTabUtf8Hits++;
        const body = Buffer.from(
          '<!doctype html><html><body><script>parent.__CD_ATTACH_TAB_UTF8_XSS__=1;</script></body></html>',
          'utf8'
        );
        req.socket.end(
          Buffer.concat([
            Buffer.from(
              'HTTP/1.1 200 OK\r\n' +
                'Content-Type: text/html; charset=utf-8\r\n' +
                'Content-Disposition: attachment\t; filename="a\xc3\xa9.html"\r\n' +
                `Content-Length: ${body.length}\r\n` +
                'Connection: close\r\n\r\n',
              'latin1'
            ),
            body,
          ])
        );
        return;
      }
      if (u.pathname === '/cd-inline-tab-utf8') {
        recorded.cdInlineTabUtf8Hits++;
        const body = Buffer.from(
          '<!doctype html><html><body><script>parent.__CD_INLINE_TAB_UTF8_PROBE__={hasCtrl:Boolean(navigator.serviceWorker&&navigator.serviceWorker.controller),patched:Boolean(globalThis.__P2P_GW_PATCH_INSTALLED__)};</script><p id="cd-inline-ok">INLINE_TAB_UTF8_OK</p></body></html>',
          'utf8'
        );
        req.socket.end(
          Buffer.concat([
            Buffer.from(
              'HTTP/1.1 200 OK\r\n' +
                'Content-Type: text/html; charset=utf-8\r\n' +
                'Content-Disposition: inline\t; filename="a\xc3\xa9.html"\r\n' +
                `Content-Length: ${body.length}\r\n` +
                'Connection: close\r\n\r\n',
              'latin1'
            ),
            body,
          ])
        );
        return;
      }
      if (u.pathname === '/cd-inline-quoted-note') {
        recorded.cdInlineQuotedNoteHits++;
        const body = Buffer.from(
          '<!doctype html><html><body><script>parent.__CD_INLINE_NOTE_PROBE__={hasCtrl:Boolean(navigator.serviceWorker&&navigator.serviceWorker.controller),patched:Boolean(globalThis.__P2P_GW_PATCH_INSTALLED__)};</script><p id="cd-note-ok">INLINE_NOTE_OK</p></body></html>',
          'utf8'
        );
        req.socket.end(
          Buffer.concat([
            Buffer.from(
              'HTTP/1.1 200 OK\r\n' +
                'Content-Type: text/html; charset=utf-8\r\n' +
                'Content-Disposition: inline; note="x; filename=\\"\xc3\xa9\\""\r\n' +
                `Content-Length: ${body.length}\r\n` +
                'Connection: close\r\n\r\n',
              'latin1'
            ),
            body,
          ])
        );
        return;
      }
      if (u.pathname === '/slow-rmns.svg') {
        recorded.slowRmNsHits++;
        pendingSlowRmNs.push(res);
        res.on('close', () => {
          const idx = pendingSlowRmNs.indexOf(res);
          if (idx >= 0) pendingSlowRmNs.splice(idx, 1);
        });
        return;
      }
      if (u.pathname === '/slow-rmns-emb.svg') {
        recorded.slowRmNsEmbHits++;
        pendingSlowRmNsEmb.push(res);
        res.on('close', () => {
          const idx = pendingSlowRmNsEmb.indexOf(res);
          if (idx >= 0) pendingSlowRmNsEmb.splice(idx, 1);
        });
        return;
      }
      if (u.pathname === '/slow-detach-race.svg') {
        recorded.slowDetachRaceHits++;
        pendingSlowDetachRace.push(res);
        res.on('close', () => {
          const idx = pendingSlowDetachRace.indexOf(res);
          if (idx >= 0) pendingSlowDetachRace.splice(idx, 1);
        });
        return;
      }
      if (u.pathname === '/slow-rmns-status') {
        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(
          JSON.stringify({
            hits: recorded.slowRmNsHits,
            embHits: recorded.slowRmNsEmbHits,
            detachHits: recorded.slowDetachRaceHits,
          })
        );
        return;
      }
      if (u.pathname === '/release-slow-rmns') {
        let released = 0;
        for (const q of [pendingSlowRmNs, pendingSlowRmNsEmb, pendingSlowDetachRace]) {
          while (q.length > 0) {
            const pendingRes = q.shift();
            if (pendingRes && !pendingRes.writableEnded && !pendingRes.destroyed) {
              released++;
              pendingRes.writeHead(200, { 'Content-Type': 'image/svg+xml; charset=utf-8' });
              pendingRes.end(
                '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" data-svg-id="slow-rmnssvg"><circle cx="16" cy="16" r="14" fill="#ef4444"/></svg>'
              );
            }
          }
        }
        res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ released }));
        return;
      }
      if (u.pathname === '/parser-missing-404.svg') {
        recorded.parser404Hits++;
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('not found');
        return;
      }
      if (u.pathname === '/missing-404.svg') {
        res.writeHead(404, { 'Content-Type': 'text/plain' });
        res.end('not found');
        return;
      }
      if (u.pathname.endsWith('.svg')) {
        recorded.svgHits.push(u.pathname);
        const label = u.pathname.replace(/[^a-z0-9_-]/gi, '');
        res.writeHead(200, { 'Content-Type': 'image/svg+xml; charset=utf-8' });
        res.end(
          `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" data-svg-id="${label}"><circle cx="16" cy="16" r="14" fill="#22c55e"/></svg>`
        );
        return;
      }
      if (u.pathname === '/detached-dest') {
        recorded.detachedDestHits++;
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<!doctype html><html><body><h1 id="detached-ok">DETACHED_NAV_OK</h1></body></html>');
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });
    backend.on('connection', (s) => {
      sockets.add(s);
      s.on('close', () => sockets.delete(s));
    });
    await new Promise((resolve) => backend.listen(backendPort, '127.0.0.1', resolve));

    const sigSecret = 's15-secret-16bytes-ok';
    const ownerPass = 's15-owner-pass-ok';
    const portalOrigin = `http://localhost:${sigPort}`;
    const signalProc = spawnLoggedProcess(signalBin, [
      '-addr', `127.0.0.1:${sigPort}`,
      '-dev',
      '-signal-secret', sigSecret,
    ]);
    let agentProc = null;
    let chrome = null;
    try {
      await waitFor(async () => {
        const r = await fetch(`${portalOrigin}/healthz`);
        await r.body?.cancel();
        return r.ok;
      }, 10_000, 'suite15 signal /healthz');

      agentProc = spawnLoggedProcess(agentBin, [
        '-id', 's15-node',
        '-signal', `ws://127.0.0.1:${sigPort}/ws`,
        '-signal-secret', sigSecret,
        '-access-secret', ownerPass,
        '-identity-key', path.join(workDir, 's15-node.key'),
        '-target', backendOrigin,
        '-ice-mdns=false',
        '-stun-servers', 'none',
      ]);
      await waitFor(() => agentProc.getLogs().includes('msg="Agent registered" component=agent node=s15-node'), 10_000, 'suite15 agent reg');

      chrome = await launchHeadlessChrome(chromeProfile, ['--host-resolver-rules=MAP *.localhost 127.0.0.1']);
      await chrome.client.send('Browser.setDownloadBehavior', {
        behavior: 'allow',
        downloadPath: dlDir,
      });

      // Track EVERY non-SW HTTP response received by Chrome across all OOPIF targets to assert ZERO signaling leaks!
      const nonSwSandboxResponses = [];
      let sbxOrigin = '';
      const offNet = chrome.client.on('Network.responseReceived', (params) => {
        const resp = params?.response;
        if (!resp || resp.fromServiceWorker) return;
        const u = String(resp.url || '');
        if (sbxOrigin && u.startsWith(sbxOrigin) && !u.includes('/__p2p_gw__/')) {
          nonSwSandboxResponses.push({ url: u, status: resp.status });
        }
      });

      const tab = await openPageTab(chrome.client, `${portalOrigin}/#s15-node`);
      await waitFor(
        () => tab.eval(`Boolean(document.querySelector('.p2p-modal-form input[type="password"]'))`),
        15_000,
        'suite15 auth modal visible'
      );
      await tab.eval(`(() => {
        const inp = document.querySelector('.p2p-modal-form input[type="password"]');
        inp.value = ${JSON.stringify(ownerPass)};
        document.querySelector('.p2p-modal-form').requestSubmit();
      })()`);
      const sbxSrc = await waitFor(
        () => tab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
        20_000,
        'suite15 appFrame src'
      );
      sbxOrigin = new URL(sbxSrc).origin;
      const isRootApp = (u) => u.startsWith(sbxOrigin) && !u.includes('/__p2p_gw__/');

      await waitFor(
        () => tab.evalInChildFrame(isRootApp, `document.getElementById('s15-h1')?.textContent === 'SUITE15 READY'`).catch(() => false),
        15_000,
        'suite15 root ready'
      );

      // 15A-1 (F-06): Static <object data="/icon.svg"> & <embed src="/embed.svg"> load via SW -> blob: URL and render SVG!
      let staticObjState;
      try {
        staticObjState = await waitFor(
          () =>
            tab
              .evalInChildFrame(
                isRootApp,
                `(() => {
                  const obj = document.getElementById('obj-static');
                  const emb = document.getElementById('emb-static');
                  const objDocTag = obj?.contentDocument?.documentElement?.tagName?.toLowerCase() || '';
                  const objSvgId = obj?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
                  const embSrc = emb?.getAttribute('src') || '';
                  const objData = obj?.getAttribute('data') || '';
                  if (!objData.startsWith('blob:') || objDocTag !== 'svg' || !embSrc.startsWith('blob:')) return null;
                  return { objData, objDocTag, objSvgId, embSrc };
                })()`
              )
              .catch(() => null),
          10_000,
          'suite15 static <object> and <embed> rendered via blob:'
        );
      } catch (err) {
        const diag = await tab
          .evalInChildFrame(
            isRootApp,
            `(() => {
              const obj = document.getElementById('obj-static');
              const emb = document.getElementById('emb-static');
              return {
                objData: obj?.getAttribute('data'),
                objProp: obj?.data,
                objDocTag: obj?.contentDocument?.documentElement?.tagName || null,
                objDocHtml: obj?.contentDocument?.documentElement?.outerHTML?.slice(0, 200) || null,
                embSrc: emb?.getAttribute('src'),
                embProp: emb?.src,
                patchInstalled: Boolean(globalThis.__P2P_GW_PATCH_INSTALLED__),
              };
            })()`
          )
          .catch((e) => ({ evalErr: String(e) }));
        throw new Error(
          `${err.message} | diag=${JSON.stringify(diag)} | svgHits=${JSON.stringify(recorded.svgHits)} | nonSw=${JSON.stringify(nonSwSandboxResponses)} | gwErr=${JSON.stringify(tab.getGatewayErrors())} | ex=${JSON.stringify(tab.getExceptions())}`
        );
      }
      assert.equal(staticObjState.objDocTag, 'svg');
      assert.equal(staticObjState.objSvgId, 'iconsvg');
      assert.ok(staticObjState.embSrc.startsWith('blob:'));

      // 15A-2 (F-06): Dynamically created <object> pointing to explicit backendOrigin renders via SW -> blob:!
      const dynObjState = await tab.evalInChildFrame(
        isRootApp,
        `(async () => {
          const bo = document.getElementById('backend-origin').dataset.origin;
          const el = document.createElement('object');
          el.id = 'obj-dyn';
          el.type = 'image/svg+xml';
          el.setAttribute('data', bo + '/dyn.svg');
          document.body.appendChild(el);
          const deadline = Date.now() + 10000;
          while (Date.now() < deadline) {
            const tag = el.contentDocument?.documentElement?.tagName?.toLowerCase() || '';
            const id = el.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            if (tag === 'svg' && id === 'dynsvg') {
              return { data: el.getAttribute('data'), tag, id };
            }
            await new Promise((r) => setTimeout(r, 50));
          }
          return { data: el.getAttribute('data'), tag: el.contentDocument?.documentElement?.tagName || '' };
        })()`,
        15_000
      );
      assert.equal(dynObjState.tag, 'svg');
      assert.equal(dynObjState.id, 'dynsvg');
      assert.ok(dynObjState.data.startsWith('blob:'));

      // 15A-2b (F-06): Shadow DOM `<object>` renders via attachShadow observer, and 404 transition clears stale blob:!
      const shadowAnd404State = await tab.evalInChildFrame(
        isRootApp,
        `(async () => {
          const host = document.createElement('div');
          document.body.appendChild(host);
          const sr = host.attachShadow({ mode: 'open' });
          sr.innerHTML = '<object id="obj-shadow" type="image/svg+xml" data="/shadow.svg" width="32" height="32">sr-fb</object>';
          let shadowSvgId = '';
          const deadline = Date.now() + 8000;
          while (Date.now() < deadline) {
            const srObj = sr.getElementById('obj-shadow');
            const id = srObj?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            if (id === 'shadowsvg') {
              shadowSvgId = id;
              break;
            }
            await new Promise((r) => setTimeout(r, 50));
          }
          const dynEl = document.getElementById('obj-dyn');
          dynEl.data = '/missing-404.svg';
          let dataAfter404 = dynEl.getAttribute('data');
          const d2 = Date.now() + 5000;
          while (Date.now() < d2) {
            dataAfter404 = dynEl.getAttribute('data');
            if (dataAfter404 === null) break;
            await new Promise((r) => setTimeout(r, 50));
          }
          return { shadowSvgId, dataAfter404 };
        })()`,
        15_000
      );
      assert.equal(shadowAnd404State.shadowSvgId, 'shadowsvg', 'F-06: Shadow DOM <object> must render via SW-backed blob:');
      assert.equal(shadowAnd404State.dataAfter404, null, 'F-06: 404 transition MUST clear stale blob: attribute');

      // 15A-2c (F-06 Round 2 Security & Blink P2-3A): Fail-Closed rejection of cross-origin 302 (before cross-origin hop!),
      // CSP: sandbox, Content-Disposition: attachment, and nosniff missing-Content-Type, plus same-origin 302 SVG positive
      // and real-Chrome Blink parser-404 -> JS recovery!
      await waitFor(() => recorded.parser404Hits >= 1, 5_000, 'suite15 initial parser-404 hit');
      assert.equal(recorded.parser404Hits, 1, 'F-06: DOMContentLoaded MUST NOT duplicate-fetch failed parser <object>');
      const securityAndRecoveryState = await tab.evalInChildFrame(
        isRootApp,
        `(async () => {
          const mkObj = (id, url) => {
            const el = document.createElement('object');
            el.id = id;
            el.type = 'image/svg+xml';
            el.width = '32';
            el.height = '32';
            el.data = url;
            document.body.appendChild(el);
            return el;
          };
          const elRedirSame = mkObj('obj-redir-same', '/redir-same.svg');
          const elCross = mkObj('obj-redir-cross', '/redir-cross.svg');
          const elSandbox = mkObj('obj-csp-sandbox', '/csp-sandbox.svg');
          const elDualCt = mkObj('obj-dual-ct', '/dual-ct-sandbox');
          const elAttach = mkObj('obj-attach', '/attach.svg');
          const elDupAttach = mkObj('obj-dup-attach', '/dup-attach.svg');
          const elNosniff = mkObj('obj-nosniff', '/nosniff-no-ct');
          const elFrag = mkObj('obj-frag', '/frag.svg#icon');

          const parser404 = document.getElementById('obj-parser-404');
          parser404.data = '/recovered.svg';

          const deadline = Date.now() + 10000;
          let state = null;
          while (Date.now() < deadline) {
            const sameId = elRedirSame.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            const sameData = elRedirSame.getAttribute('data') || '';
            const crossData = elCross.getAttribute('data');
            const sandboxData = elSandbox.getAttribute('data');
            const dualCtData = elDualCt.getAttribute('data');
            const attachData = elAttach.getAttribute('data');
            const dupAttachData = elDupAttach.getAttribute('data');
            const nosniffData = elNosniff.getAttribute('data');
            const fragData = elFrag.getAttribute('data') || '';
            const fragId = elFrag.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            const recEl = document.getElementById('obj-parser-404');
            const recId = recEl?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            const recData = recEl?.getAttribute('data') || '';
            const syncRecEl = document.getElementById('obj-parser-sync');
            const syncRecId = syncRecEl?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            const syncRecData = syncRecEl?.getAttribute('data') || '';
            state = {
              sameId,
              sameData,
              crossData,
              crossSvgId: elCross.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '',
              sandboxData,
              sandboxSvgId: elSandbox.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '',
              dualCtData,
              dualCtXss: Boolean(window.__DUAL_CT_XSS__),
              attachData,
              dupAttachData,
              nosniffData,
              fragData,
              fragId,
              recId,
              recData,
              syncRecId,
              syncRecData,
            };
            if (
              sameId === 'redir-targetsvg' &&
              sameData.startsWith('blob:') &&
              crossData === null &&
              sandboxData === null &&
              dualCtData === null &&
              attachData === null &&
              dupAttachData === null &&
              nosniffData === null &&
              fragId === 'fragsvg' &&
              fragData.startsWith('blob:') &&
              fragData.endsWith('#icon') &&
              recId === 'recoveredsvg' &&
              recData.startsWith('blob:') &&
              syncRecId === 'sync-recoveredsvg' &&
              syncRecData.startsWith('blob:')
            ) {
              return state;
            }
            await new Promise((r) => setTimeout(r, 50));
          }
          return state;
        })()`,
        15_000
      );
      assert.equal(securityAndRecoveryState.sameId, 'redir-targetsvg', 'F-06: same-origin 302 SVG MUST render via blob:');
      assert.ok(securityAndRecoveryState.sameData.startsWith('blob:'));
      assert.equal(securityAndRecoveryState.crossData, null, 'F-06 negative: cross-origin 302 MUST fail closed');
      assert.equal(securityAndRecoveryState.crossSvgId, '', 'F-06 negative: cross-origin 302 MUST NOT render SVG');
      assert.equal(recorded.redirCrossHits, 1, 'F-06: /redir-cross.svg must hit backend once');
      assert.equal(recorded.crossOriginHits, 0, 'F-06 negative: mode=same-origin MUST abort cross-origin 302 BEFORE sending cross-origin hop');
      assert.equal(securityAndRecoveryState.sandboxData, null, 'F-06 negative: CSP sandbox SVG MUST fail closed');
      assert.equal(securityAndRecoveryState.sandboxSvgId, '', 'F-06 negative: CSP sandbox SVG MUST NOT render');
      assert.equal(recorded.cspSandboxHits, 1);
      assert.equal(securityAndRecoveryState.dualCtData, null, 'F-06 negative: dual Content-Type (image/png, text/html) + CSP sandbox MUST fail closed');
      assert.equal(securityAndRecoveryState.dualCtXss, false, 'F-06 negative: dual Content-Type + CSP sandbox MUST NOT execute XSS');
      assert.equal(recorded.dualCtHits, 1);
      assert.equal(securityAndRecoveryState.attachData, null, 'F-06 negative: Content-Disposition attachment MUST fail closed');
      assert.equal(recorded.attachHits, 1);
      assert.equal(securityAndRecoveryState.dupAttachData, null, 'F-06 negative: duplicate Content-Disposition attachment MUST fail closed');
      assert.equal(recorded.dupAttachHits, 1);
      assert.equal(securityAndRecoveryState.nosniffData, null, 'F-06 negative: nosniff missing Content-Type MUST fail closed');
      assert.equal(recorded.nosniffHits, 1);
      assert.equal(securityAndRecoveryState.fragId, 'fragsvg', 'F-06 P3: #fragment <object> MUST render SVG');
      assert.ok(
        securityAndRecoveryState.fragData.startsWith('blob:') && securityAndRecoveryState.fragData.endsWith('#icon'),
        `F-06 P3: #icon fragment MUST be preserved on blob: attr, got: ${securityAndRecoveryState.fragData}`
      );
      assert.equal(securityAndRecoveryState.recId, 'recoveredsvg', 'F-06 P2-3A: Blink parser-404 -> JS recovery MUST render recovered SVG');
      assert.ok(securityAndRecoveryState.recData.startsWith('blob:'));
      assert.equal(
        securityAndRecoveryState.syncRecId,
        'sync-recoveredsvg',
        'F-06 P2-3A: Blink synchronous inline-script mutation of parser <object> MUST still latch & render'
      );
      assert.ok(securityAndRecoveryState.syncRecData.startsWith('blob:'));

      // 15A-2d (F-06 Real-Chrome Shadow DOM Lifecycle & Blink KeepAlive Identity):
      //   (i) Detached-then-wrapped closed ShadowRoot insertion renders inner <object>, and removing wrapper revokes its Blob URL!
      //   (ii) JS-created <object> KeepAlive detach + re-attach preserves exact DOM node identity in Blink!
      const lifecycleState = await tab.evalInChildFrame(
        isRootApp,
        `(async () => {
          // (i) Detached-then-wrapped closed ShadowRoot:
          const wrapper = document.createElement('section');
          const host = document.createElement('div');
          const sr = host.attachShadow({ mode: 'closed' });
          sr.innerHTML = '<object id="closed-obj" type="image/svg+xml" data="/closed-sr.svg" width="32" height="32">fb</object>';
          wrapper.appendChild(host);
          await new Promise((r) => setTimeout(r, 80)); // flush attachShadow microtasks while detached
          document.body.appendChild(wrapper);
          let closedBlob = '';
          let closedSvgId = '';
          const d1 = Date.now() + 8000;
          while (Date.now() < d1) {
            const obj = sr.getElementById('closed-obj');
            const d = obj?.getAttribute('data') || '';
            const id = obj?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            if (d.startsWith('blob:') && id === 'closed-srsvg') {
              closedBlob = d;
              closedSvgId = id;
              break;
            }
            await new Promise((r) => setTimeout(r, 50));
          }
          const blobAliveBeforeRemove = closedBlob ? await fetch(closedBlob).then((r) => r.ok, () => false) : false;
          wrapper.remove();
          await new Promise((r) => setTimeout(r, 80));
          const blobRevokedAfterRemove = closedBlob ? await fetch(closedBlob).then(() => false, () => true) : false;

          // (ii) Blink KeepAlive JS-created <object> detach + re-attach identity preservation:
          const ka = document.createElement('object');
          ka.id = 'obj-ka-real';
          ka.type = 'image/svg+xml';
          ka.width = '32';
          ka.height = '32';
          ka.data = '/ka-one.svg';
          document.body.appendChild(ka);
          let kaBlob1 = '';
          const d2 = Date.now() + 8000;
          while (Date.now() < d2) {
            const d = ka.getAttribute('data') || '';
            const id = ka.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            if (d.startsWith('blob:') && id === 'ka-onesvg') {
              kaBlob1 = d;
              break;
            }
            await new Promise((r) => setTimeout(r, 50));
          }
          ka.remove();
          await new Promise((r) => setTimeout(r, 80));
          const kaRevokedOnDetach = kaBlob1 ? await fetch(kaBlob1).then(() => false, () => true) : false;
          document.body.appendChild(ka);
          let kaBlob2 = '';
          let kaId2 = '';
          const d3 = Date.now() + 8000;
          while (Date.now() < d3) {
            const d = ka.getAttribute('data') || '';
            const id = ka.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            if (d.startsWith('blob:') && d !== kaBlob1 && id === 'ka-onesvg') {
              kaBlob2 = d;
              kaId2 = id;
              break;
            }
            await new Promise((r) => setTimeout(r, 50));
          }
          const kaSameIdentity = document.getElementById('obj-ka-real') === ka;
          ka.remove();
          return {
            closedSvgId,
            blobAliveBeforeRemove,
            blobRevokedAfterRemove,
            kaRevokedOnDetach,
            kaId2,
            kaSameIdentity,
            kaBlobChanged: Boolean(kaBlob1 && kaBlob2 && kaBlob1 !== kaBlob2),
          };
        })()`,
        20_000
      );
      assert.equal(lifecycleState.closedSvgId, 'closed-srsvg', 'F-06 P2: detached-then-wrapped closed ShadowRoot MUST render SVG in Chrome');
      assert.equal(lifecycleState.blobAliveBeforeRemove, true);
      assert.equal(lifecycleState.blobRevokedAfterRemove, true, 'F-06 P2: removing wrapper around closed ShadowRoot MUST revoke inner Blob in Chrome');
      assert.equal(lifecycleState.kaRevokedOnDetach, true, 'F-06 P2-3B: KeepAlive detach MUST revoke Blob in Chrome');
      assert.equal(lifecycleState.kaId2, 'ka-onesvg', 'F-06 P2-3B: KeepAlive re-attach MUST re-render SVG in Chrome');
      assert.equal(lifecycleState.kaSameIdentity, true, 'F-06 P2-3B: Blink KeepAlive re-attach MUST preserve exact DOM node identity');
      assert.equal(lifecycleState.kaBlobChanged, true);

      // 15A-2e (F-06 Round 3 P1 Adversarial Chrome E2E Regressions):
      //   1. Duplicate Content-Disposition ([attachment, inline], [attachment, ""]) on BOTH <object> and <iframe> -> ZERO XSS!
      //   2. Duplicate Content-Type ([image/png, bogus] with HTML body) on BOTH <object> and <iframe> -> ZERO XSS!
      //   3. text/xsl + CSP: sandbox (direct and empty-CT <object type="text/xsl">) -> Fail-Closed, ZERO XSS!
      //   4. Pure Fail-Closed CSP on active HTML <object>: script-src 'self', script-src 'self' 'unsafe-inline' (eval/data:),
      //      script-src-attr 'self', and require-trusted-types-for 'script' -> Fail-Closed, ZERO XSS!
      //   5. Positive control: CSP-less text/html <object> (carrying only gateway frame-ancestors + object-src blob: data:) still renders!
      const r3State = await tab.evalInChildFrame(
        isRootApp,
        `(async () => {
          const mkObj = (id, url, mime) => {
            const el = document.createElement('object');
            el.id = id;
            if (mime) el.type = mime;
            el.width = '32';
            el.height = '32';
            el.data = url;
            document.body.appendChild(el);
            return el;
          };
          const mkIframe = (id, url) => {
            const ifr = document.createElement('iframe');
            ifr.id = id;
            ifr.width = '32';
            ifr.height = '32';
            ifr.src = url;
            document.body.appendChild(ifr);
            return ifr;
          };

          const objCdInline = mkObj('r3-obj-cd-inline', '/cd-attach-inline?via=obj', 'text/html');
          const objCdEmpty = mkObj('r3-obj-cd-empty', '/cd-attach-empty?via=obj', 'text/html');
          const objCtBogus = mkObj('r3-obj-ct-bogus', '/ct-png-bogus?via=obj', '');
          const objCtStar = mkObj('r3-obj-ct-star', '/ct-png-star?via=obj', '');
          const objCtUnclosed = mkObj('r3-obj-ct-unclosed', '/ct-png-unclosed-html?via=obj', '');
          const objFaNone = mkObj('r3-obj-fa-none', '/csp-fa-none.svg', 'image/svg+xml');
          const objXsl = mkObj('r3-obj-xsl', '/xsl-sandbox', 'text/xsl');
          const objEmptyXsl = mkObj('r3-obj-empty-xsl', '/empty-ct-xsl-sandbox', 'text/xsl');
          const objScriptSelf = mkObj('r3-obj-script-self', '/csp-script-self', 'text/html');
          const objUnsafeInline = mkObj('r3-obj-unsafe-inline', '/csp-script-unsafe-inline', 'text/html');
          const objScriptAttr = mkObj('r3-obj-script-attr', '/csp-script-attr-self', 'text/html');
          const objTrustedTypes = mkObj('r3-obj-trusted-types', '/csp-trusted-types', 'text/html');
          const objPlainHtml = mkObj('r3-obj-plain-html', '/plain-html-obj', 'text/html');

          // Detached obj.data -> setAttributeNS(null, 'data', ...) -> appendChild MUST NOT be shadowed by stale pendingUrl!
          const objDetachedNs = document.createElement('object');
          objDetachedNs.id = 'r3-obj-detached-ns';
          objDetachedNs.type = 'image/svg+xml';
          objDetachedNs.width = '32';
          objDetachedNs.height = '32';
          objDetachedNs.data = '/stale-pending.svg';
          objDetachedNs.setAttributeNS(null, 'data', '/ns-winner.svg');
          document.body.appendChild(objDetachedNs);

          mkIframe('r3-ifr-cd-inline', '/cd-attach-inline?via=iframe');
          mkIframe('r3-ifr-cd-empty', '/cd-attach-empty?via=iframe');
          mkIframe('r3-ifr-ct-bogus', '/ct-png-bogus?via=iframe');
          mkIframe('r3-ifr-ct-star', '/ct-png-star?via=iframe');
          mkIframe('r3-ifr-ct-html-star', '/ct-html-star');
          mkIframe('r3-ifr-ct-unclosed', '/ct-png-unclosed-html?via=iframe');
          mkIframe('r3-ifr-cd-filename-only', '/cd-filename-only');
          mkIframe('r3-ifr-cd-semi-filename', '/cd-semi-filename');

          const deadline = Date.now() + 10000;
          while (Date.now() < deadline) {
            const ctBogusData = objCtBogus.getAttribute('data') || '';
            const ctStarData = objCtStar.getAttribute('data') || '';
            const ctUnclosedData = objCtUnclosed.getAttribute('data') || '';
            const nsLiveEl = document.getElementById('r3-obj-detached-ns');
            const nsSvgId = nsLiveEl?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            const allBlockedCleared =
              objPlainHtml.getAttribute('data') === null &&
              objCdInline.getAttribute('data') === null &&
              objCdEmpty.getAttribute('data') === null &&
              objFaNone.getAttribute('data') === null &&
              objXsl.getAttribute('data') === null &&
              objEmptyXsl.getAttribute('data') === null &&
              objScriptSelf.getAttribute('data') === null &&
              objUnsafeInline.getAttribute('data') === null &&
              objScriptAttr.getAttribute('data') === null &&
              objTrustedTypes.getAttribute('data') === null;
            if (
              ctBogusData.startsWith('blob:') &&
              ctStarData.startsWith('blob:') &&
              ctUnclosedData.startsWith('blob:') &&
              nsSvgId === 'ns-winnersvg' &&
              window.__CT_HTML_STAR_PROBE__ &&
              allBlockedCleared
            ) {
              break;
            }
            await new Promise((r) => setTimeout(r, 50));
          }
          // Let any iframe/blob scripts settle before checking XSS flags:
          await new Promise((r) => setTimeout(r, 350));

          const readBlobMime = async (el) => {
            const d = el.getAttribute('data') || '';
            return d.startsWith('blob:')
              ? await fetch(d).then((r) => r.headers.get('content-type') || '', () => '')
              : '';
          };
          const ctBogusDataFinal = objCtBogus.getAttribute('data') || '';
          const ctBogusBlobType = await readBlobMime(objCtBogus);
          const ctStarBlobType = await readBlobMime(objCtStar);
          const ctUnclosedBlobType = await readBlobMime(objCtUnclosed);
          const nsLiveFinal = document.getElementById('r3-obj-detached-ns');

          return {
            objCdInlineData: objCdInline.getAttribute('data'),
            objCdEmptyData: objCdEmpty.getAttribute('data'),
            objCtBogusData: ctBogusDataFinal,
            ctBogusBlobType,
            ctStarBlobType,
            ctUnclosedBlobType,
            objFaNoneData: objFaNone.getAttribute('data'),
            objXslData: objXsl.getAttribute('data'),
            objEmptyXslData: objEmptyXsl.getAttribute('data'),
            objScriptSelfData: objScriptSelf.getAttribute('data'),
            objUnsafeInlineData: objUnsafeInline.getAttribute('data'),
            objScriptAttrData: objScriptAttr.getAttribute('data'),
            objTrustedTypesData: objTrustedTypes.getAttribute('data'),
            plainHtmlText: objPlainHtml.contentDocument?.getElementById?.('plain-html-ok')?.textContent || '',
            plainHtmlData: objPlainHtml.getAttribute('data') || '',
            nsSvgId: nsLiveFinal?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '',
            ctHtmlStarProbe: window.__CT_HTML_STAR_PROBE__ || null,
            xss: {
              cdAttachInline: Boolean(window.__CD_ATTACH_INLINE_XSS__),
              cdAttachEmpty: Boolean(window.__CD_ATTACH_EMPTY_XSS__),
              ctPngBogus: Boolean(window.__CT_PNG_BOGUS_XSS__),
              ctPngStar: Boolean(window.__CT_PNG_STAR_XSS__),
              ctPngUnclosed: Boolean(window.__CT_PNG_UNCLOSED_XSS__),
              cdFilenameOnly: Boolean(window.__CD_FILENAME_ONLY_XSS__),
              cdSemiFilename: Boolean(window.__CD_SEMI_FILENAME_XSS__),
              cspFaNone: Boolean(window.__CSP_FA_NONE_XSS__),
              xslSandbox: Boolean(window.__XSL_SANDBOX_XSS__),
              xslEmptyCt: Boolean(window.__XSL_EMPTY_CT_XSS__),
              cspScriptSelf: Boolean(window.__CSP_SCRIPT_SELF_XSS__),
              cspUnsafeInlineEval: Boolean(window.__CSP_UNSAFE_INLINE_EVAL_XSS__),
              cspUnsafeInlineData: Boolean(window.__CSP_UNSAFE_INLINE_DATA_XSS__),
              cspScriptAttr: Boolean(window.__CSP_SCRIPT_ATTR_XSS__),
              cspTrustedTypes: Boolean(window.__CSP_TRUSTED_TYPES_XSS__),
            },
          };
        })()`,
        20_000
      );
      await waitFor(
        () =>
          recorded.cdAttachInlineHits >= 2 &&
          recorded.cdAttachEmptyHits >= 2 &&
          recorded.ctPngBogusHits >= 2 &&
          recorded.ctPngStarHits >= 2 &&
          recorded.ctPngUnclosedHtmlHits >= 2 &&
          recorded.ctHtmlStarHits >= 1 &&
          recorded.cdFilenameOnlyHits >= 1 &&
          recorded.cdSemiFilenameHits >= 1 &&
          recorded.cspFaNoneSvgHits >= 1,
        5_000,
        'suite15 Round 3 both <object> and <iframe> hits recorded'
      );
      assert.equal(r3State.objCdInlineData, null, 'R3 P1: [attachment, inline] <object> MUST fail closed');
      assert.equal(r3State.objCdEmptyData, null, 'R3 P1: [attachment, ""] <object> MUST fail closed');
      assert.ok(r3State.objCtBogusData.startsWith('blob:'), 'R3 P1: [image/png, bogus] <object> resolves to image/png blob');
      assert.equal(r3State.ctBogusBlobType, 'image/png', 'R3 P1: [image/png, bogus] blob MUST carry image/png MIME, never empty sniffable MIME');
      assert.equal(r3State.ctStarBlobType, 'image/png', 'R3 P1: [image/png, */*] blob MUST carry image/png MIME (WHATWG Fetch §4.6 skips */*)');
      assert.equal(r3State.ctUnclosedBlobType, 'image/png', 'R3 P1: [image/png; foo="unclosed, text/html] blob MUST stay image/png');
      assert.deepEqual(
        r3State.ctHtmlStarProbe,
        { hasCtrl: false, patched: true },
        'R3 P1: [text/html, */*] iframe MUST inject patch.js and hide navigator.serviceWorker.controller'
      );
      assert.equal(r3State.objFaNoneData, null, "R3 P1: active SVG with frame-ancestors 'none' MUST fail closed");
      assert.equal(r3State.nsSvgId, 'ns-winnersvg', 'R3 P3: detached setAttributeNS MUST override stale pendingUrl');
      assert.equal(
        recorded.svgHits.includes('/stale-pending.svg'),
        false,
        `R3 P3: stale pendingUrl /stale-pending.svg MUST NOT be fetched after detached setAttributeNS, got svgHits=${JSON.stringify(recorded.svgHits)}`
      );
      assert.equal(r3State.objXslData, null, 'R3 P1: text/xsl + CSP sandbox <object> MUST fail closed');
      assert.equal(r3State.objEmptyXslData, null, 'R3 P1: empty-CT <object type="text/xsl"> + CSP sandbox MUST fail closed');
      assert.equal(r3State.objScriptSelfData, null, "R3 P1: script-src 'self' active <object> MUST fail closed");
      assert.equal(r3State.objUnsafeInlineData, null, "R3 P1: script-src 'self' 'unsafe-inline' active <object> MUST fail closed");
      assert.equal(r3State.objScriptAttrData, null, "R3 P1: script-src-attr 'self' active <object> MUST fail closed");
      assert.equal(r3State.objTrustedTypesData, null, "R3 P1: require-trusted-types-for 'script' active <object> MUST fail closed");
      assert.equal(r3State.plainHtmlData, '', 'A3-03: active text/html <object> MUST fail closed (strict Fail-Closed allowlist)');
      assert.equal(r3State.plainHtmlText, '', 'A3-03: active text/html <object> MUST NOT render unpatched DOM');
      assert.deepEqual(
        r3State.xss,
        {
          cdAttachInline: false,
          cdAttachEmpty: false,
          ctPngBogus: false,
          ctPngStar: false,
          ctPngUnclosed: false,
          cdFilenameOnly: false,
          cdSemiFilename: false,
          cspFaNone: false,
          xslSandbox: false,
          xslEmptyCt: false,
          cspScriptSelf: false,
          cspUnsafeInlineEval: false,
          cspUnsafeInlineData: false,
          cspScriptAttr: false,
          cspTrustedTypes: false,
        },
        `R3 P1 XSS check FAILED: ${JSON.stringify(r3State.xss)}`
      );
      assert.equal(recorded.xslSandboxHits, 1);
      assert.equal(recorded.emptyCtXslSandboxHits, 1);
      assert.equal(recorded.cspScriptSelfHits, 1);
      assert.equal(recorded.cspScriptUnsafeInlineHits, 1);
      assert.equal(recorded.cspScriptAttrSelfHits, 1);
      assert.equal(recorded.cspTrustedTypesHits, 1);
      assert.equal(recorded.plainHtmlObjHits, 1);

      // 15A-2f (Round 4 P1/P3 Regressions): Canonical text/html charset latching (/v1-/v12b) +
      //   removeAttributeNS(null, 'data') abort during an in-flight initial <object> fetch!
      const r4State = await tab.evalInChildFrame(
        isRootApp,
        `(async () => {
          const vectors = ${JSON.stringify(ctVectorDefs.map(({ path: p, id, mode }) => ({ path: p, id, mode })))};
          window.__CT_V_PROBES__ = {};
          const frames = new Map();
          const loadPromises = vectors.map((v) => new Promise((resolve) => {
            const ifr = document.createElement('iframe');
            ifr.id = 'r4-ifr-' + v.id;
            ifr.width = '16';
            ifr.height = '16';
            ifr.addEventListener('load', () => resolve(), { once: true });
            ifr.src = v.path;
            document.body.appendChild(ifr);
            frames.set(v.id, ifr);
          }));
          await Promise.race([
            Promise.all(loadPromises),
            new Promise((r) => setTimeout(r, 10000)),
          ]);
          await new Promise((r) => setTimeout(r, 150));

          const vectorResults = {};
          for (const v of vectors) {
            const ifr = frames.get(v.id);
            let headerCt = null;
            if (v.mode === 'empty-ct') {
              headerCt = await fetch(v.path).then((r) => r.headers.get('content-type'), () => 'ERR');
            }
            vectorResults[v.id] = {
              mode: v.mode,
              probe: window.__CT_V_PROBES__[v.id] || null,
              charset: ifr?.contentDocument?.characterSet || '',
              headerCt,
            };
          }

          // NBSP CSP check: U+00A0 in unknown directive MUST NOT be rewritten into live ASCII space!
          window.__NBSP_CSP_XSS__ = 0;
          const nbspIfr = document.createElement('iframe');
          nbspIfr.id = 'r4-ifr-nbsp';
          await new Promise((resolve) => {
            nbspIfr.addEventListener('load', () => resolve(), { once: true });
            nbspIfr.src = '/nbsp-csp';
            document.body.appendChild(nbspIfr);
          });
          await new Promise((r) => setTimeout(r, 100));
          const nbspXss = window.__NBSP_CSP_XSS__;
          const nbspOkText = nbspIfr.contentDocument?.getElementById('nbsp-ok')?.textContent || '';
          nbspIfr.remove();

          // OWS tab + UTF-8 Content-Disposition check:
          //   - attachment\t; filename="aé.html" MUST stay attachment (never attachment_ -> unpatched inline)
          //   - inline\t; filename="aé.html" MUST stay inline and render patched (never inline_)
          window.__CD_ATTACH_TAB_UTF8_XSS__ = 0;
          window.__CD_INLINE_TAB_UTF8_PROBE__ = null;
          const cdAttachTabHeader = await fetch('/cd-attach-tab-utf8?via=fetch').then(
            (r) => r.headers.get('content-disposition') || '',
            () => 'ERR'
          );
          const cdInlineTabHeader = await fetch('/cd-inline-tab-utf8?via=fetch').then(
            (r) => r.headers.get('content-disposition') || '',
            () => 'ERR'
          );
          const cdAttachTabObj = document.createElement('object');
          cdAttachTabObj.id = 'r4-obj-cd-attach-tab';
          cdAttachTabObj.type = 'text/html';
          cdAttachTabObj.data = '/cd-attach-tab-utf8?via=object';
          document.body.appendChild(cdAttachTabObj);
          const cdAttachTabIfr = document.createElement('iframe');
          cdAttachTabIfr.id = 'r4-ifr-cd-attach-tab';
          cdAttachTabIfr.src = '/cd-attach-tab-utf8?via=iframe';
          document.body.appendChild(cdAttachTabIfr);
          const cdInlineTabIfr = document.createElement('iframe');
          cdInlineTabIfr.id = 'r4-ifr-cd-inline-tab';
          await new Promise((resolve) => {
            cdInlineTabIfr.addEventListener('load', () => resolve(), { once: true });
            cdInlineTabIfr.src = '/cd-inline-tab-utf8?via=iframe';
            document.body.appendChild(cdInlineTabIfr);
          });
          const cdDeadline = Date.now() + 5000;
          while (Date.now() < cdDeadline) {
            if (cdAttachTabObj.getAttribute('data') === null && window.__CD_INLINE_TAB_UTF8_PROBE__) break;
            await new Promise((r) => setTimeout(r, 30));
          }
          await new Promise((r) => setTimeout(r, 250));
          const cdAttachTabXss = window.__CD_ATTACH_TAB_UTF8_XSS__;
          const cdAttachTabObjData = cdAttachTabObj.getAttribute('data');
          const cdInlineTabProbe = window.__CD_INLINE_TAB_UTF8_PROBE__;
          const cdInlineTabText = cdInlineTabIfr.contentDocument?.getElementById('cd-inline-ok')?.textContent || '';
          cdAttachTabObj.remove();
          cdAttachTabIfr.remove();
          cdInlineTabIfr.remove();

          // Quoted param containing '; filename="é"' MUST stay balanced and render in both <iframe> and <object>:
          window.__CD_INLINE_NOTE_PROBE__ = null;
          const cdNoteHeader = await fetch('/cd-inline-quoted-note?via=fetch').then(
            (r) => r.headers.get('content-disposition') || '',
            () => 'ERR'
          );
          const cdNoteIfr = document.createElement('iframe');
          cdNoteIfr.id = 'r4-ifr-cd-note';
          await new Promise((resolve) => {
            cdNoteIfr.addEventListener('load', () => resolve(), { once: true });
            cdNoteIfr.src = '/cd-inline-quoted-note?via=iframe';
            document.body.appendChild(cdNoteIfr);
          });
          const cdNoteProbe = window.__CD_INLINE_NOTE_PROBE__;
          const cdNoteIfrText = cdNoteIfr.contentDocument?.getElementById('cd-note-ok')?.textContent || '';
          const cdNoteObj = document.createElement('object');
          cdNoteObj.id = 'r4-obj-cd-note';
          cdNoteObj.type = 'text/html';
          cdNoteObj.data = '/cd-inline-quoted-note?via=object';
          document.body.appendChild(cdNoteObj);
          const cdNoteDeadline = Date.now() + 5000;
          let cdNoteObjData = '';
          let cdNoteObjText = '';
          while (Date.now() < cdNoteDeadline) {
            cdNoteObjData = cdNoteObj.getAttribute('data');
            cdNoteObjText = cdNoteObj.contentDocument?.getElementById?.('cd-note-ok')?.textContent || '';
            if (cdNoteObjData === null) {
              break;
            }
            await new Promise((r) => setTimeout(r, 30));
          }
          cdNoteIfr.remove();
          cdNoteObj.remove();

          // Deterministic in-flight removeAttributeNS check for BOTH <object data> AND <embed src>:
          const rmNsObj = document.createElement('object');
          rmNsObj.id = 'r4-obj-rmns';
          rmNsObj.type = 'image/svg+xml';
          rmNsObj.width = '32';
          rmNsObj.height = '32';
          document.body.appendChild(rmNsObj);
          rmNsObj.data = '/slow-rmns.svg';

          const rmNsEmb = document.createElement('embed');
          rmNsEmb.id = 'r4-emb-rmns';
          rmNsEmb.type = 'image/svg+xml';
          rmNsEmb.width = '32';
          rmNsEmb.height = '32';
          document.body.appendChild(rmNsEmb);
          rmNsEmb.src = '/slow-rmns-emb.svg';

          // Wait until backend actually received BOTH in-flight requests before calling removeAttributeNS:
          const hitDeadline = Date.now() + 5000;
          let sawHit = false;
          let sawEmbHit = false;
          while (Date.now() < hitDeadline) {
            const st = await fetch('/slow-rmns-status').then((r) => r.json(), () => ({ hits: 0, embHits: 0 }));
            if (st.hits >= 1) sawHit = true;
            if (st.embHits >= 1) sawEmbHit = true;
            if (sawHit && sawEmbHit) break;
            await new Promise((r) => setTimeout(r, 30));
          }
          rmNsObj.removeAttributeNS(null, 'data');
          rmNsEmb.removeAttributeNS(null, 'src');
          await new Promise((r) => setTimeout(r, 50));
          await fetch('/release-slow-rmns').then((r) => r.json(), () => null);
          await new Promise((r) => setTimeout(r, 200));

          const rmNsData = rmNsObj.getAttribute('data');
          const rmNsSvgId = rmNsObj.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
          const rmNsEmbSrc = rmNsEmb.getAttribute('src');
          rmNsObj.remove();
          rmNsEmb.remove();

          // Unhooked Element.prototype.setAttributeNS same-URL overwrite on an already-loaded <object>
          // MUST recover to blob: (never stay stuck on raw '/icon.svg')!
          const reSetObj = document.createElement('object');
          reSetObj.id = 'r4-obj-resetns';
          reSetObj.type = 'image/svg+xml';
          reSetObj.width = '32';
          reSetObj.height = '32';
          document.body.appendChild(reSetObj);
          reSetObj.data = '/icon.svg';
          const loadDeadline = Date.now() + 5000;
          while (Date.now() < loadDeadline) {
            if (reSetObj.contentDocument?.documentElement?.getAttribute?.('data-svg-id') === 'iconsvg') break;
            await new Promise((r) => setTimeout(r, 30));
          }
          Element.prototype.setAttributeNS.call(reSetObj, null, 'data', '/icon.svg');
          const recoverDeadline = Date.now() + 5000;
          let liveReSet = document.getElementById('r4-obj-resetns');
          let reSetAttr = '';
          let reSetSvgId = '';
          while (Date.now() < recoverDeadline) {
            liveReSet = document.getElementById('r4-obj-resetns');
            reSetAttr = liveReSet?.getAttribute('data') || '';
            reSetSvgId = liveReSet?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            if (reSetAttr.startsWith('blob:') && reSetSvgId === 'iconsvg') break;
            await new Promise((r) => setTimeout(r, 30));
          }
          liveReSet?.remove();

          // Same-turn unhooked setAttributeNS('/stale-raw.svg') + hooked obj.data = '/winner.svg' on loaded
          // Blink <object>: queued MO attributes record MUST NOT clobber /winner.svg with /stale-raw.svg!
          const sameTurnDiffObj = document.createElement('object');
          sameTurnDiffObj.id = 'r4-obj-sameturn-diff';
          sameTurnDiffObj.type = 'image/svg+xml';
          sameTurnDiffObj.width = '32';
          sameTurnDiffObj.height = '32';
          document.body.appendChild(sameTurnDiffObj);
          sameTurnDiffObj.data = '/icon.svg';
          const diffInitDeadline = Date.now() + 5000;
          while (Date.now() < diffInitDeadline) {
            if (sameTurnDiffObj.contentDocument?.documentElement?.getAttribute?.('data-svg-id') === 'iconsvg') break;
            await new Promise((r) => setTimeout(r, 30));
          }
          Element.prototype.setAttributeNS.call(sameTurnDiffObj, null, 'data', '/stale-raw.svg');
          sameTurnDiffObj.data = '/winner.svg';
          const diffDoneDeadline = Date.now() + 5000;
          let sameTurnDiffAttr = '';
          let sameTurnDiffSvgId = '';
          while (Date.now() < diffDoneDeadline) {
            const liveDiff = document.getElementById('r4-obj-sameturn-diff');
            sameTurnDiffAttr = liveDiff?.getAttributeNS(null, 'data') || '';
            sameTurnDiffSvgId = liveDiff?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            if (sameTurnDiffAttr.startsWith('blob:') && sameTurnDiffSvgId === 'winnersvg') break;
            await new Promise((r) => setTimeout(r, 30));
          }
          document.getElementById('r4-obj-sameturn-diff')?.remove();

          // Same-turn unhooked setAttributeNS('/stale-empty.svg') + obj.data = '' + obj.data = '/after-empty.svg':
          // queued MO attributes records MUST NOT abort /after-empty.svg!
          const sameTurnEmptyObj = document.createElement('object');
          sameTurnEmptyObj.id = 'r4-obj-sameturn-empty';
          sameTurnEmptyObj.type = 'image/svg+xml';
          sameTurnEmptyObj.width = '32';
          sameTurnEmptyObj.height = '32';
          document.body.appendChild(sameTurnEmptyObj);
          sameTurnEmptyObj.data = '/icon.svg';
          const emptyInitDeadline = Date.now() + 5000;
          while (Date.now() < emptyInitDeadline) {
            if (sameTurnEmptyObj.contentDocument?.documentElement?.getAttribute?.('data-svg-id') === 'iconsvg') break;
            await new Promise((r) => setTimeout(r, 30));
          }
          Element.prototype.setAttributeNS.call(sameTurnEmptyObj, null, 'data', '/stale-empty.svg');
          sameTurnEmptyObj.data = '';
          sameTurnEmptyObj.data = '/after-empty.svg';
          const emptyDoneDeadline = Date.now() + 5000;
          let sameTurnEmptyAttr = '';
          let sameTurnEmptySvgId = '';
          while (Date.now() < emptyDoneDeadline) {
            const liveEmpty = document.getElementById('r4-obj-sameturn-empty');
            sameTurnEmptyAttr = liveEmpty?.getAttributeNS(null, 'data') || '';
            sameTurnEmptySvgId = liveEmpty?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            if (sameTurnEmptyAttr.startsWith('blob:') && sameTurnEmptySvgId === 'after-emptysvg') break;
            await new Promise((r) => setTimeout(r, 30));
          }
          document.getElementById('r4-obj-sameturn-empty')?.remove();

          // Pre-existing non-null-namespace 'data' attribute + obj.data = '/ns-coexist.svg':
          // applyNativeAttr MUST set null-ns data via setAttributeNS(null, ...) without corrupting namespaced attr!
          const nsCoexistObj = document.createElement('object');
          nsCoexistObj.id = 'r4-obj-ns-coexist';
          nsCoexistObj.type = 'image/svg+xml';
          nsCoexistObj.width = '32';
          nsCoexistObj.height = '32';
          nsCoexistObj.setAttributeNS('http://example.com/ns', 'data', 'keep-me');
          document.body.appendChild(nsCoexistObj);
          nsCoexistObj.data = '/ns-coexist.svg';
          const nsCoexistDeadline = Date.now() + 5000;
          let nsCoexistNullAttr = '';
          let nsCoexistCustomAttr = '';
          let nsCoexistSvgId = '';
          while (Date.now() < nsCoexistDeadline) {
            const liveNs = document.getElementById('r4-obj-ns-coexist');
            nsCoexistNullAttr = liveNs?.getAttributeNS(null, 'data') || '';
            nsCoexistCustomAttr = liveNs?.getAttributeNS('http://example.com/ns', 'data') || '';
            nsCoexistSvgId = liveNs?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            if (nsCoexistNullAttr.startsWith('blob:') && nsCoexistSvgId === 'ns-coexistsvg') break;
            await new Promise((r) => setTimeout(r, 30));
          }
          document.getElementById('r4-obj-ns-coexist')?.remove();

          // Live P2 race 1: connected in-flight <object> -> same-turn detach -> hooked write -> re-attach:
          const detachRaceObj = document.createElement('object');
          detachRaceObj.id = 'r4-obj-detach-race';
          detachRaceObj.type = 'image/svg+xml';
          detachRaceObj.width = '32';
          detachRaceObj.height = '32';
          document.body.appendChild(detachRaceObj);
          detachRaceObj.data = '/slow-detach-race.svg';
          const detachHitDeadline = Date.now() + 5000;
          let sawDetachRaceHit = false;
          while (Date.now() < detachHitDeadline) {
            const st = await fetch('/slow-rmns-status').then((r) => r.json(), () => ({ detachHits: 0 }));
            if (st.detachHits >= 1) {
              sawDetachRaceHit = true;
              break;
            }
            await new Promise((r) => setTimeout(r, 30));
          }
          detachRaceObj.remove();
          detachRaceObj.data = '/winner.svg';
          document.body.appendChild(detachRaceObj);
          await fetch('/release-slow-rmns').then((r) => r.json(), () => null);
          const detachRaceDeadline = Date.now() + 5000;
          let detachRaceAttr = '';
          let detachRaceSvgId = '';
          while (Date.now() < detachRaceDeadline) {
            const live = document.getElementById('r4-obj-detach-race');
            detachRaceAttr = live?.getAttributeNS(null, 'data') || '';
            detachRaceSvgId = live?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            if (detachRaceAttr.startsWith('blob:') && detachRaceSvgId === 'winnersvg') break;
            await new Promise((r) => setTimeout(r, 30));
          }
          await new Promise((r) => setTimeout(r, 150));
          const detachRaceFinalSvgId =
            document.getElementById('r4-obj-detach-race')?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
          document.getElementById('r4-obj-detach-race')?.remove();

          // Live P2 race 2: loaded-blob <object> -> same-turn detach -> unhooked setAttributeNS('/stale-detached.svg')
          // -> hooked obj.data = '/winner.svg' -> same-turn re-attach MUST stay in-place & render winnersvg on Blink!
          const loadedDetachObj = document.createElement('object');
          loadedDetachObj.id = 'r4-obj-loaded-detach';
          loadedDetachObj.type = 'image/svg+xml';
          loadedDetachObj.width = '32';
          loadedDetachObj.height = '32';
          document.body.appendChild(loadedDetachObj);
          loadedDetachObj.data = '/icon.svg';
          const ldInitDeadline = Date.now() + 5000;
          while (Date.now() < ldInitDeadline) {
            if (loadedDetachObj.contentDocument?.documentElement?.getAttribute?.('data-svg-id') === 'iconsvg') break;
            await new Promise((r) => setTimeout(r, 30));
          }
          loadedDetachObj.remove();
          Element.prototype.setAttributeNS.call(loadedDetachObj, null, 'data', '/stale-detached.svg');
          loadedDetachObj.data = '/winner.svg';
          const loadedDetachAttrBeforeReattach = loadedDetachObj.getAttributeNS(null, 'data') || '';
          document.body.appendChild(loadedDetachObj);
          const ldDoneDeadline = Date.now() + 5000;
          let loadedDetachSvgId = '';
          let loadedDetachSameRef = false;
          while (Date.now() < ldDoneDeadline) {
            const liveLd = document.getElementById('r4-obj-loaded-detach');
            loadedDetachSameRef = liveLd === loadedDetachObj;
            loadedDetachSvgId = liveLd?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
            if (loadedDetachSvgId === 'winnersvg') break;
            await new Promise((r) => setTimeout(r, 30));
          }
          document.getElementById('r4-obj-loaded-detach')?.remove();

          for (const ifr of frames.values()) ifr.remove();
          return {
            vectorResults,
            nbspXss,
            nbspOkText,
            cdAttachTabHeader,
            cdInlineTabHeader,
            cdAttachTabXss,
            cdAttachTabObjData,
            cdInlineTabProbe,
            cdInlineTabText,
            cdNoteHeader,
            cdNoteProbe,
            cdNoteIfrText,
            cdNoteObjData,
            cdNoteObjText,
            sawHit,
            sawEmbHit,
            rmNsData,
            rmNsSvgId,
            rmNsEmbSrc,
            reSetAttr,
            reSetSvgId,
            sameTurnDiffAttr,
            sameTurnDiffSvgId,
            sameTurnEmptyAttr,
            sameTurnEmptySvgId,
            nsCoexistNullAttr,
            nsCoexistCustomAttr,
            nsCoexistSvgId,
            sawDetachRaceHit,
            detachRaceAttr,
            detachRaceSvgId,
            detachRaceFinalSvgId,
            loadedDetachAttrBeforeReattach,
            loadedDetachSvgId,
            loadedDetachSameRef,
          };
        })()`,
        25_000
      );
      for (const v of ctVectorDefs) {
        const expectedHits = v.mode === 'empty-ct' ? 2 : 1;
        assert.equal(recorded.ctVectorHits[v.id], expectedHits, `R4 ${v.id}: backend must serve ${v.path} ${expectedHits}x`);
        const res = r4State.vectorResults[v.id];
        if (v.mode === 'patched') {
          assert.deepEqual(
            res.probe,
            { hasCtrl: false, patched: true },
            `R4 ${v.id} (${v.path}): UTF-8 HTML MUST inject patch.js and hide SW controller, got ${JSON.stringify(res)}`
          );
        } else if (v.mode === 'empty-ct') {
          assert.equal(
            res.probe,
            null,
            `R4 ${v.id} (${v.path}): unclosed bogus/*/* fallback + nosniff MUST NOT execute unpatched script, got ${JSON.stringify(res)}`
          );
          assert.equal(
            res.headerCt,
            '',
            `R4 ${v.id} (${v.path}): SW MUST emit empty Content-Type instead of leaking trailing header verbatim, got ${JSON.stringify(res)}`
          );
          assert.notEqual(
            res.charset,
            'UTF-16BE',
            `R4 ${v.id} (${v.path}): trailing uncanonicalized charset MUST NOT leak to browser, got ${JSON.stringify(res)}`
          );
        } else {
          assert.equal(
            res.probe,
            null,
            `R4 ${v.id} (${v.path}): UTF-16BE HTML MUST NOT execute UTF-8 ASCII script, got ${JSON.stringify(res)}`
          );
          assert.equal(
            res.charset,
            'UTF-16BE',
            `R4 ${v.id} (${v.path}): browser MUST decode canonical header as UTF-16BE, got ${JSON.stringify(res)}`
          );
        }
      }
      assert.equal(recorded.nbspCspHits, 1, 'R4 P2: backend must serve /nbsp-csp once');
      assert.equal(r4State.nbspOkText, 'NBSP', 'R4 P2: /nbsp-csp iframe must render');
      assert.equal(r4State.nbspXss, 0, 'R4 P2: NBSP in upstream CSP directive MUST NOT enable inline script');
      await waitFor(
        () => recorded.cdAttachTabUtf8Hits >= 3 && recorded.cdInlineTabUtf8Hits >= 2,
        5_000,
        'suite15 OWS tab + UTF-8 Content-Disposition backend hits recorded'
      );
      assert.equal(
        r4State.cdAttachTabHeader,
        'attachment ; filename="a.html"; filename*=UTF-8\'\'a%C3%A9.html',
        `P1: attachment\\t; UTF-8 Content-Disposition MUST normalize \\t -> space, got: ${r4State.cdAttachTabHeader}`
      );
      assert.equal(
        r4State.cdInlineTabHeader,
        'inline ; filename="a.html"; filename*=UTF-8\'\'a%C3%A9.html',
        `P1: inline\\t; UTF-8 Content-Disposition MUST normalize \\t -> space, got: ${r4State.cdInlineTabHeader}`
      );
      assert.equal(r4State.cdAttachTabXss, 0, 'P1: attachment\\t; UTF-8 HTML MUST NEVER execute inline');
      assert.equal(r4State.cdAttachTabObjData, null, 'P1: attachment\\t; UTF-8 <object> MUST fail closed');
      assert.deepEqual(
        r4State.cdInlineTabProbe,
        { hasCtrl: false, patched: true },
        `P1: inline\\t; UTF-8 HTML MUST render patched and hide SW controller, got: ${JSON.stringify(r4State.cdInlineTabProbe)}`
      );
      assert.equal(r4State.cdInlineTabText, 'INLINE_TAB_UTF8_OK', 'P1: inline\\t; UTF-8 iframe must render body');
      assert.equal(recorded.cdInlineQuotedNoteHits >= 3, true, 'quoted-note inline CD endpoint must be hit 3x');
      assert.equal(
        r4State.cdNoteHeader,
        'inline; note="x; filename=\\"_\\""',
        `quoted-note inline CD MUST stay balanced, got: ${r4State.cdNoteHeader}`
      );
      assert.deepEqual(r4State.cdNoteProbe, { hasCtrl: false, patched: true });
      assert.equal(r4State.cdNoteIfrText, 'INLINE_NOTE_OK');
      assert.equal(r4State.cdNoteObjData, null, `A3-03: text/html <object> MUST fail closed even with valid inline CD, got: ${r4State.cdNoteObjData}`);
      assert.equal(r4State.cdNoteObjText, '');
      assert.equal(r4State.sawHit, true, 'R4 P3: /slow-rmns.svg must have reached backend before removeAttributeNS');
      assert.equal(r4State.sawEmbHit, true, 'R4 P3: /slow-rmns-emb.svg must have reached backend before removeAttributeNS');
      assert.equal(r4State.rmNsData, null, 'R4 P3: removeAttributeNS during in-flight initial fetch MUST keep data=null');
      assert.equal(r4State.rmNsSvgId, '', 'R4 P3: removeAttributeNS during in-flight initial fetch MUST NOT render aborted SVG');
      assert.equal(r4State.rmNsEmbSrc, null, 'R4 P3: <embed>.removeAttributeNS during in-flight initial fetch MUST keep src=null');
      assert.ok(
        r4State.reSetAttr.startsWith(`blob:${sbxOrigin}/`),
        `R4 P3: unhooked Element.prototype.setAttributeNS same-URL overwrite MUST recover to blob:, got ${r4State.reSetAttr}`
      );
      assert.equal(r4State.reSetSvgId, 'iconsvg', 'R4 P3: recovered <object> MUST render SVG');
      assert.ok(
        r4State.sameTurnDiffAttr.startsWith(`blob:${sbxOrigin}/`),
        `R4 P3: same-turn unhooked setAttributeNS + hooked different-URL write MUST load blob:, got ${r4State.sameTurnDiffAttr}`
      );
      assert.equal(
        r4State.sameTurnDiffSvgId,
        'winnersvg',
        'R4 P3: queued MO record MUST NOT clobber /winner.svg with stale /stale-raw.svg'
      );
      assert.equal(
        recorded.svgHits.includes('/stale-raw.svg'),
        false,
        'R4 P3: stale /stale-raw.svg MUST NOT be fetched after hooked /winner.svg superseded it'
      );
      assert.ok(
        r4State.sameTurnEmptyAttr.startsWith(`blob:${sbxOrigin}/`),
        `R4 P3: same-turn unhooked setAttributeNS + empty + write MUST load blob:, got ${r4State.sameTurnEmptyAttr}`
      );
      assert.equal(
        r4State.sameTurnEmptySvgId,
        'after-emptysvg',
        'R4 P3: queued MO records MUST NOT abort /after-empty.svg'
      );
      assert.ok(
        r4State.nsCoexistNullAttr.startsWith(`blob:${sbxOrigin}/`),
        `R4 P3: pre-existing namespaced data attr MUST NOT block null-ns blob:, got ${r4State.nsCoexistNullAttr}`
      );
      assert.equal(
        r4State.nsCoexistCustomAttr,
        'keep-me',
        'R4 P3: applyNativeAttr MUST preserve pre-existing non-null-namespace data attr'
      );
      assert.equal(
        r4State.nsCoexistSvgId,
        'ns-coexistsvg',
        'R4 P3: <object> with pre-existing namespaced data attr MUST still render /ns-coexist.svg'
      );
      assert.equal(r4State.sawDetachRaceHit, true, 'P2 live: /slow-detach-race.svg must reach backend before detach');
      assert.ok(r4State.detachRaceAttr.startsWith(`blob:${sbxOrigin}/`));
      assert.equal(r4State.detachRaceSvgId, 'winnersvg', 'P2 live: detached hooked write /winner.svg must commit after same-turn re-attach');
      assert.equal(r4State.detachRaceFinalSvgId, 'winnersvg', 'P2 live: superseded /slow-detach-race.svg must never clobber /winner.svg');
      assert.ok(
        r4State.loadedDetachAttrBeforeReattach.startsWith(`blob:${sbxOrigin}/`),
        `P2 live: loaded-blob detach + unhooked raw write + hooked write must install placeholder before re-attach, got: ${r4State.loadedDetachAttrBeforeReattach}`
      );
      assert.equal(r4State.loadedDetachSvgId, 'winnersvg', 'P2 live: loaded-blob detach/unhooked/hooked/re-attach must render winnersvg on Blink');
      assert.equal(r4State.loadedDetachSameRef, true, 'P2 live: placeholder before re-attach must avoid Blink fallback clone');
      assert.equal(
        recorded.svgHits.includes('/stale-detached.svg'),
        false,
        'P2 live: unhooked detached /stale-detached.svg must never be fetched'
      );

      // 15B (F-03): Portal modal marks appFrame.inert = true, focuses modal dialog, and clears inert on close.
      const inertBefore = await tab.eval(`document.querySelector('iframe.p2p-app-frame')?.inert === true`);
      assert.equal(inertBefore, false, 'F-03: appFrame must not be inert when no modal is open');
      await tab.eval(`(() => {
        document.querySelector('.p2p-pill-main')?.click();
        const btns = Array.from(document.querySelectorAll('#hudHost button'));
        const settingsBtn = btns.find((b) => /Settings|网络设置/.test(b.textContent || ''));
        if (!settingsBtn) throw new Error('settings button not found');
        settingsBtn.click();
      })()`);
      const modalFocusAndInert = await waitFor(
        () =>
          tab.eval(`(() => {
            const ov = document.querySelector('.p2p-modal-overlay');
            const inert = document.querySelector('iframe.p2p-app-frame')?.inert === true;
            const focusInside = Boolean(ov && document.activeElement && ov.contains(document.activeElement));
            return ov && inert && focusInside ? { inert, focusInside } : null;
          })()`),
        5_000,
        'suite15 F-03 modal sets appFrame.inert = true and focuses modal'
      );
      assert.deepEqual(modalFocusAndInert, { inert: true, focusInside: true });
      await tab.eval(`(() => {
        const closeBtn = Array.from(document.querySelectorAll('.p2p-modal-overlay button')).find((b) => /Close|关闭/.test(b.textContent || ''));
        if (!closeBtn) throw new Error('modal close button not found');
        closeBtn.click();
      })()`);
      const inertAfterClose = await waitFor(
        () => tab.eval(`!document.querySelector('.p2p-modal-overlay') && document.querySelector('iframe.p2p-app-frame')?.inert === false`),
        5_000,
        'suite15 F-03 modal close clears appFrame.inert'
      );
      assert.equal(inertAfterClose, true);

      // 15A-3 (F-06): Upstream `CSP: default-src 'self'` still renders <object data="/csp-self.svg"> via blob: intersection!
      await tab.evalInChildFrame(isRootApp, `location.assign('/csp-default-self'); true;`);
      let cspSelfState;
      try {
        cspSelfState = await waitFor(
          () =>
            tab
              .evalInChildFrame(
                isRootApp,
                `(() => {
                  if (document.getElementById('csp-self-h1')?.textContent !== 'CSP SELF READY') return null;
                  const obj = document.getElementById('obj-csp-self');
                  const tag = obj?.contentDocument?.documentElement?.tagName?.toLowerCase() || '';
                  const id = obj?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || '';
                  if (tag !== 'svg' || id !== 'csp-selfsvg') return null;
                  return { data: obj.getAttribute('data'), tag, id };
                })()`
              )
              .catch(() => null),
          8_000,
          'suite15 F-06 default-src self renders <object> via synthesized object-src blob:'
        );
      } catch (err) {
        const diag = await tab
          .evalInChildFrame(
            isRootApp,
            `({
              href: location.href,
              h1: document.getElementById('csp-self-h1')?.textContent || document.body?.innerText?.slice(0, 120),
              objData: document.getElementById('obj-csp-self')?.getAttribute('data') || null,
              objTag: document.getElementById('obj-csp-self')?.contentDocument?.documentElement?.tagName || null,
              objId: document.getElementById('obj-csp-self')?.contentDocument?.documentElement?.getAttribute?.('data-svg-id') || null,
            })`
          )
          .catch((e) => ({ evalErr: String(e) }));
        throw new Error(`${err.message} | diag=${JSON.stringify(diag)} | svgHits=${JSON.stringify(recorded.svgHits)}`);
      }
      assert.equal(cspSelfState.id, 'csp-selfsvg');
      assert.ok(cspSelfState.data.startsWith('blob:'));

      // 15A-4 (F-06 negative): Upstream `CSP: default-src 'self'; object-src 'none'` MUST keep <object> blocked!
      await tab.evalInChildFrame(isRootApp, `location.assign('/strict-obj-none'); true;`);
      await waitFor(
        () =>
          tab
            .evalInChildFrame(
              isRootApp,
              `document.getElementById('strict-none-h1')?.textContent === 'STRICT NONE READY' && document.readyState === 'complete'`
            )
            .catch(() => false),
        15_000,
        'suite15 strict-obj-none ready'
      );
      // Drain one full SW + P2PMux round-trip deterministically (no blind sleep) so any erroneous
      // unblocked <object> fetch/blob replacement would have settled before asserting negative state.
      await tab.evalInChildFrame(isRootApp, `fetch('/csp-self.svg').then((r) => r.text()).then(() => true)`);
      const strictBlockedState = await tab.evalInChildFrame(
        isRootApp,
        `(() => {
          const obj = document.getElementById('obj-blocked');
          const tag = obj?.contentDocument?.documentElement?.tagName?.toLowerCase() || '';
          const data = obj?.getAttribute('data') || '';
          return { tag, data };
        })()`
      );
      assert.notEqual(strictBlockedState.tag, 'svg', "F-06 negative: upstream object-src 'none' MUST NOT be relaxed to render SVG");
      assert.equal(
        strictBlockedState.data.startsWith('blob:'),
        false,
        `F-06 negative: upstream object-src 'none' MUST NOT retain a blocked blob: attribute, got: ${strictBlockedState.data}`
      );

      // 15C (F-04): Detached non-download a.click() with backendOrigin rewrites href & navigates through SW!
      await tab.evalInChildFrame(
        isRootApp,
        `(() => {
          const a = document.createElement('a');
          a.href = ${JSON.stringify(`${backendOrigin}/detached-dest`)};
          a.click();
          return true;
        })()`
      );
      await waitFor(
        () => tab.evalInChildFrame(isRootApp, `document.getElementById('detached-ok')?.textContent === 'DETACHED_NAV_OK'`).catch(() => false),
        15_000,
        'suite15 F-04 detached non-download a.click() navigation'
      );
      assert.equal(recorded.detachedDestHits, 1);

      // Zero-Leak verification: ZERO non-SW sandbox requests ever reached the signaling server!
      offNet();
      assert.deepEqual(
        nonSwSandboxResponses,
        [],
        `F-06 Zero-Leak violation: non-SW sandbox requests hit signaling: ${JSON.stringify(nonSwSandboxResponses)}`
      );
      assert.ok(recorded.svgHits.includes('/icon.svg'), 'backend must serve /icon.svg through P2P SW');
      assert.ok(recorded.svgHits.includes('/embed.svg'), 'backend must serve /embed.svg through P2P SW');
      assert.ok(recorded.svgHits.includes('/dyn.svg'), 'backend must serve /dyn.svg through P2P SW');
      assert.ok(recorded.svgHits.includes('/csp-self.svg'), 'backend must serve /csp-self.svg through P2P SW');

      assert.deepEqual(tab.getGatewayErrors(), []);
      assert.deepEqual(tab.getExceptions(), []);
      await tab.close();
    } finally {
      for (const q of [pendingSlowRmNs, pendingSlowRmNsEmb, pendingSlowDetachRace]) {
        while (q.length > 0) {
          const pendingRes = q.shift();
          if (pendingRes && !pendingRes.writableEnded && !pendingRes.destroyed) {
            pendingRes.destroy();
          }
        }
      }
      if (chrome) await chrome.close();
      if (agentProc) await agentProc.stop();
      await signalProc.stop();
      for (const s of sockets) s.destroy();
      await new Promise((resolve) => backend.close(resolve));
      for (const s of crossOriginSockets) s.destroy();
      await new Promise((resolve) => crossOriginServer.close(resolve));
    }
  });
}
