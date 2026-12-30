import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import path from 'node:path';
import { getFreePort, launchHeadlessChrome, openPageTab, spawnLoggedProcess, waitFor } from '../cdp_harness.mjs';
import { submitOwnerPassword } from '../e2e_fixtures.mjs';

export function registerBlackboxSuites10To14(ctx) {
  const { workDir, signalBin, agentBin } = ctx;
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
}
