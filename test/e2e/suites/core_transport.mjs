import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { getFreePort, launchHeadlessChrome, openPageTab, spawnLoggedProcess, waitFor } from '../cdp_harness.mjs';
import { chromeHttpsArgs as buildChromeHttpsArgs, httpsGet, startLoopbackConnectProxy, startMockAppBackend, submitOwnerPassword } from '../e2e_fixtures.mjs';

async function dispatchMouseClick(cdp, sessionId, x, y) {
  await cdp.send(
    'Input.dispatchMouseEvent',
    {
      type: 'mousePressed',
      x,
      y,
      button: 'left',
      buttons: 1,
      clickCount: 1,
    },
    sessionId
  );
  await cdp.send(
    'Input.dispatchMouseEvent',
    {
      type: 'mouseReleased',
      x,
      y,
      button: 'left',
      buttons: 0,
      clickCount: 1,
    },
    sessionId
  );
}

async function dispatchFastMouseDrag(cdp, sessionId, fromX, fromY, toX, toY) {
  await cdp.send(
    'Input.dispatchMouseEvent',
    {
      type: 'mousePressed',
      x: fromX,
      y: fromY,
      button: 'left',
      buttons: 1,
      clickCount: 1,
    },
    sessionId
  );
  await cdp.send(
    'Input.dispatchMouseEvent',
    {
      type: 'mouseMoved',
      x: toX,
      y: toY,
      button: 'left',
      buttons: 1,
    },
    sessionId
  );
  await cdp.send(
    'Input.dispatchMouseEvent',
    {
      type: 'mouseReleased',
      x: toX,
      y: toY,
      button: 'left',
      buttons: 0,
      clickCount: 1,
    },
    sessionId
  );
}

export function registerCoreTransportSuites(ctx) {
  const { workDir, signalBin, agentBin, tlsCert } = ctx;
  const chromeHttpsArgs = () => buildChromeHttpsArgs(tlsCert);
  // ============================================================================
  // Suite 1: Embedded DistFS + 3-Tier Deployment (Local / Tier 1 Fixed / Tier 3 Wildcard)
  // ============================================================================
  test('V7 Suite 1: Embedded DistFS & Deployment Tiers (Local / Tier 2 Fixed / Tier 1 Cross-Site Wildcard)', async () => {
    const backend = await startMockAppBackend();
    const connectProxy = await startLoopbackConnectProxy();
    const localPort = await getFreePort();
    const tier1Port = await getFreePort();
    const tier3Port = await getFreePort();
    const chromeProfile = path.join(workDir, 'suite1-profile');
    fs.mkdirSync(chromeProfile, { recursive: true });

    const localSig = spawnLoggedProcess(signalBin, [
      '-addr', `127.0.0.1:${localPort}`,
      '-dev',
      '-signal-secret', 's1-secret-16bytes-ok',
    ]);
    const tier1Sig = spawnLoggedProcess(signalBin, [
      '-addr', `127.0.0.1:${tier1Port}`,
      '-portal-origin', `https://portal.example.com:${tier1Port}`,
      '-sandbox-origin', `https://app.example.net:${tier1Port}`,
      '-tls-cert', tlsCert.certPath,
      '-tls-key', tlsCert.keyPath,
      '-signal-secret', 's1-secret-16bytes-ok',
    ]);
    const tier3Sig = spawnLoggedProcess(signalBin, [
      '-addr', `127.0.0.1:${tier3Port}`,
      '-portal-origin', `https://portal.example.com:${tier3Port}`,
      '-sandbox-origin', `https://*.sandbox.example.net:${tier3Port}`,
      '-tls-cert', tlsCert.certPath,
      '-tls-key', tlsCert.keyPath,
      '-signal-secret', 's1-secret-16bytes-ok',
    ]);

    let localAgent = null;
    let tier1Agent = null;
    let tier3Agent = null;
    let chrome = null;

    try {
      await waitFor(async () => {
        const r = await fetch(`http://localhost:${localPort}/healthz`);
        await r.body?.cancel();
        return r.ok;
      }, 10_000, 'local signal /healthz');
      await waitFor(async () => (await httpsGet(`https://portal.example.com:${tier1Port}/healthz`, tlsCert.certPem, 'portal.example.com')).status === 200, 10_000, 'tier1 signal /healthz');
      await waitFor(async () => (await httpsGet(`https://portal.example.com:${tier3Port}/healthz`, tlsCert.certPem, 'portal.example.com')).status === 200, 10_000, 'tier3 signal /healthz');

      // Verify embedded DistFS air-gap, content-hashed assets & strict CSP (zero unsafe-inline):
      const localHome = await fetch(`http://localhost:${localPort}/`);
      assert.equal(localHome.status, 200);
      const localCsp = localHome.headers.get('content-security-policy') || '';
      assert.ok(!localCsp.includes('unsafe-inline'), `Portal CSP must forbid unsafe-inline: ${localCsp}`);
      assert.ok(localCsp.includes("style-src 'self'"), `Portal CSP must pin style-src 'self': ${localCsp}`);
      const localHtml = await localHome.text();
      assert.ok(localHtml.includes('name="p2p-config"'));
      assert.match(localHtml, /\/__p2p_gw__\/portal\.[0-9a-f]{10}\.js/, 'Portal HTML must reference content-hashed portal.js');
      assert.match(localHtml, /\/__p2p_gw__\/portal\.[0-9a-f]{10}\.css/, 'Portal HTML must reference content-hashed portal.css');
      const portalSw = await fetch(`http://localhost:${localPort}/__p2p_gw__/sw.js`);
      assert.equal(portalSw.status, 404, 'Portal origin MUST NOT serve sw.js');
      await portalSw.body?.cancel();
      const sbxSwPlain = await fetch(`http://sbx-check.localhost:${localPort}/__p2p_gw__/sw.js`);
      assert.equal(sbxSwPlain.status, 403, 'M-20: plain fetch of sw.js without Service-Worker/Sec-Fetch-Dest must return 403');
      await sbxSwPlain.body?.cancel();
      const sbxSw = await fetch(`http://sbx-check.localhost:${localPort}/__p2p_gw__/sw.js`, {
        headers: { 'Service-Worker': 'script' },
      });
      assert.equal(sbxSw.status, 200, 'Sandbox origin must serve embedded sw.js to Service-Worker fetch');
      assert.equal(sbxSw.headers.get('service-worker-allowed'), '/');
      assert.equal(sbxSw.headers.get('cross-origin-resource-policy'), 'same-origin');
      const swBody = await sbxSw.text();
      const patchMatch = swBody.match(/\/__p2p_gw__\/assets\/patch\.[0-9a-f]{10}\.js/);
      assert.ok(patchMatch, 'Embedded sw.js preamble must reference /__p2p_gw__/assets/patch.<hash>.js');
      const patchAsSw = await fetch(`http://sbx-check.localhost:${localPort}${patchMatch[0]}`, {
        headers: { 'Sec-Fetch-Dest': 'serviceworker' },
      });
      assert.equal(patchAsSw.status, 403, 'P0-1 defense-in-depth: assets/patch.<hash>.js must reject Sec-Fetch-Dest: serviceworker');
      assert.ok((patchAsSw.headers.get('vary') || '').toLowerCase().includes('sec-fetch-dest'));
      await patchAsSw.body?.cancel();

      // Start 3 agents (local ws:// with default mDNS=true to exercise H-20, Tier 2 fixed wss://, Tier 1 wildcard wss://)
      localAgent = spawnLoggedProcess(agentBin, [
        '-id', 'localnode',
        '-signal', `ws://127.0.0.1:${localPort}/ws`,
        '-signal-secret', 's1-secret-16bytes-ok',
        '-allow-public',
        '-identity-key', path.join(workDir, 's1-local.key'),
        '-target', `http://127.0.0.1:${backend.port}`,
      ]);
      const proxyEnv = {
        SSL_CERT_FILE: tlsCert.certPath,
        HTTPS_PROXY: `http://127.0.0.1:${connectProxy.port}`,
        https_proxy: `http://127.0.0.1:${connectProxy.port}`,
        NO_PROXY: '',
        no_proxy: '',
      };
      tier1Agent = spawnLoggedProcess(agentBin, [
        '-id', 'tier1node',
        '-signal', `wss://portal.example.com:${tier1Port}/ws`,
        '-signal-secret', 's1-secret-16bytes-ok',
        '-allow-public',
        '-identity-key', path.join(workDir, 's1-tier1.key'),
        '-target', `http://127.0.0.1:${backend.port}`,
        '-ice-mdns=false',
      ], { env: proxyEnv });
      tier3Agent = spawnLoggedProcess(agentBin, [
        '-id', 'tier3node',
        '-signal', `wss://portal.example.com:${tier3Port}/ws`,
        '-signal-secret', 's1-secret-16bytes-ok',
        '-allow-public',
        '-identity-key', path.join(workDir, 's1-tier3.key'),
        '-target', `http://127.0.0.1:${backend.port}`,
        '-ice-mdns=false',
      ], { env: proxyEnv });

      await waitFor(() => localAgent.getLogs().includes('msg="Agent registered" component=agent node=localnode'), 10_000, 'localnode reg');
      await waitFor(() => tier1Agent.getLogs().includes('msg="Agent registered" component=agent node=tier1node'), 10_000, 'tier1node reg');
      await waitFor(() => tier3Agent.getLogs().includes('msg="Agent registered" component=agent node=tier3node'), 10_000, 'tier3node reg');

      chrome = await launchHeadlessChrome(chromeProfile, chromeHttpsArgs());

      // 1A. Local Dev (*.localhost)
      const localTab = await openPageTab(chrome.client, `http://localhost:${localPort}/#localnode`);
      const localSbxSrc = await waitFor(
        () => localTab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
        15_000,
        'local appFrame'
      );
      assert.match(localSbxSrc, /^http:\/\/sbx-[0-9a-f]{24}\.localhost:/);
      const localOrigin = new URL(localSbxSrc).origin;
      const localReady = await waitFor(
        () => localTab.evalInChildFrame((u) => u.startsWith(localOrigin) && !u.includes('/__p2p_gw__/'), `document.getElementById('app-status')?.textContent === 'READY'`),
        15_000,
        'local READY'
      );
      assert.equal(localReady, true);
      assert.deepEqual(localTab.getGatewayErrors(), []);
      assert.deepEqual(localTab.getExceptions(), []);
      await localTab.close();

      // 1B. Tier 2 Restricted Fixed Dual-Domain (https://portal.example.com -> https://app.example.net)
      const tier1Tab = await openPageTab(chrome.client, `https://portal.example.com:${tier1Port}/#tier1node`);
      const tier1SbxSrc = await waitFor(
        () => tier1Tab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
        15_000,
        'tier2 fixed appFrame'
      );
      const tier1Origin = new URL(tier1SbxSrc).origin;
      assert.equal(tier1Origin, `https://app.example.net:${tier1Port}`, 'Fixed sandbox MUST mount exact configured origin');
      const fixedBannerState = await tier1Tab.eval(`(() => {
        const b = document.getElementById('sameSiteBanner');
        const s = document.getElementById('appStage');
        const bRect = b.getBoundingClientRect();
        const sRect = s.getBoundingClientRect();
        return {
          visible: b && getComputedStyle(b).display !== 'none',
          tier: b?.getAttribute('data-sandbox-tier') || '',
          nonOverlapping: sRect.top >= Math.floor(bRect.bottom) && bRect.height > 0,
        };
      })()`);
      assert.equal(fixedBannerState.visible, true, 'Fixed single-host sandbox MUST show Tier 2 restricted warning banner');
      assert.equal(fixedBannerState.tier, 'tier2');
      assert.equal(fixedBannerState.nonOverlapping, true, 'Tier 2 warning banner MUST NOT overlap #appStage');
      const dismissedBannerState = await tier1Tab.eval(`(() => {
        document.getElementById('sameSiteBannerClose').click();
        const b = document.getElementById('sameSiteBanner');
        const s = document.getElementById('appStage');
        return {
          visible: getComputedStyle(b).display !== 'none',
          stageTop: Math.round(s.getBoundingClientRect().top),
        };
      })()`);
      assert.equal(dismissedBannerState.visible, false, 'Clicking Tier 2 banner close button MUST dismiss it for the session');
      assert.equal(dismissedBannerState.stageTop, 0, 'Dismissing Tier 2 banner MUST expand #appStage to full viewport height');
      const tier1Ready = await waitFor(
        () => tier1Tab.evalInChildFrame((u) => u.startsWith(tier1Origin) && !u.includes('/__p2p_gw__/'), `document.getElementById('app-status')?.textContent === 'READY'`),
        15_000,
        'tier2 fixed READY'
      );
      assert.equal(tier1Ready, true);
      assert.deepEqual(tier1Tab.getGatewayErrors(), []);
      assert.deepEqual(tier1Tab.getExceptions(), []);
      await tier1Tab.close();

      // 1C. Tier 1 Cross-Site Wildcard Dual-Domain (https://portal.example.com -> https://sbx-<24hex>.sandbox.example.net)
      const tier3Tab = await openPageTab(chrome.client, `https://portal.example.com:${tier3Port}/#tier3node`);
      const tier3SbxSrc = await waitFor(
        () => tier3Tab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
        15_000,
        'tier1 wildcard appFrame'
      );
      assert.match(tier3SbxSrc, /^https:\/\/sbx-[0-9a-f]{24}\.sandbox\.example\.net:/, 'Tier 1 wildcard MUST derive 96-bit HMAC sandbox origin');
      const wildcardBannerVisible = await tier3Tab.eval(`(() => {
        const b = document.getElementById('sameSiteBanner');
        return Boolean(b && getComputedStyle(b).display !== 'none');
      })()`);
      assert.equal(wildcardBannerVisible, false, 'Tier 1 cross-site wildcard MUST NOT show Tier 2 restricted warning banner');
      const tier3Origin = new URL(tier3SbxSrc).origin;
      const tier3Ready = await waitFor(
        () => tier3Tab.evalInChildFrame((u) => u.startsWith(tier3Origin) && !u.includes('/__p2p_gw__/'), `document.getElementById('app-status')?.textContent === 'READY'`),
        15_000,
        'tier3 READY'
      );
      assert.equal(tier3Ready, true);
      assert.deepEqual(tier3Tab.getGatewayErrors(), []);
      assert.deepEqual(tier3Tab.getExceptions(), []);
      await tier3Tab.close();
    } finally {
      if (chrome) await chrome.close();
      if (localAgent) await localAgent.stop();
      if (tier1Agent) await tier1Agent.stop();
      if (tier3Agent) await tier3Agent.stop();
      await localSig.stop();
      await tier1Sig.stop();
      await tier3Sig.stop();
      await connectProxy.close();
      await backend.close();
    }
  });

  // ============================================================================
  // Suite 2: SPAKE2+, 40x Early 204 POST, WS send+close, Close Codes 1008/1011 & 2.5MiB Streaming
  // Suite 3: Split-Pool CookieMirror Injection/Eviction, Chinese/No-Charset HTML & Attachment Non-Injection
  // ============================================================================
  test('V7 Suites 2 & 3: SPAKE2+, 40x 204 POST, WS send+close/1008/1011/2.5MiB, Split CookieMirror, Chinese <meta charset> & Attachment', async () => {
    const sigPort = await getFreePort();
    const backend = await startMockAppBackend();
    const chromeProfile = path.join(workDir, 'suite23-profile');
    fs.mkdirSync(chromeProfile, { recursive: true });

    const signalProc = spawnLoggedProcess(signalBin, [
      '-addr', `127.0.0.1:${sigPort}`,
      '-dev',
      '-signal-secret', 's23-secret-16bytes-ok',
    ]);
    let agentProc = null;
    let chrome = null;
    const portalOrigin = `http://localhost:${sigPort}`;

    try {
      await waitFor(async () => {
        const r = await fetch(`${portalOrigin}/healthz`);
        await r.body?.cancel();
        return r.ok;
      }, 10_000, 'signal /healthz');

      agentProc = spawnLoggedProcess(agentBin, [
        '-id', 'demo',
        '-signal', `ws://127.0.0.1:${sigPort}/ws`,
        '-signal-secret', 's23-secret-16bytes-ok',
        '-access-secret', 'cdp-owner-pass',
        '-identity-key', path.join(workDir, 's23-demo.key'),
        '-target', `http://127.0.0.1:${backend.port}`,
        '-ice-mdns=false',
      ]);
      await waitFor(() => agentProc.getLogs().includes('msg="Agent registered" component=agent node=demo'), 10_000, 'agent demo reg');

      chrome = await launchHeadlessChrome(chromeProfile);
      const tab = await openPageTab(chrome.client, `${portalOrigin}/#demo`);
      await submitOwnerPassword(tab, 'cdp-owner-pass');

      const sandboxSrc = await waitFor(
        () => tab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
        20_000,
        'appFrame'
      );
      const sbxOrigin = new URL(sandboxSrc).origin;
      const isDemoFrame = (u) => u.startsWith(sbxOrigin) && !u.includes('/__p2p_gw__/');
      await waitFor(
        () => tab.evalInChildFrame(isDemoFrame, `document.getElementById('app-status')?.textContent === 'READY'`),
        15_000,
        'app READY'
      );

      // --- Suite 2 checks: 40x early 204 POST, fast JSON POST, WS send+close, 1008/1011 close codes, 2.5 MiB binary ---
      const suite2Res = await tab.evalInChildFrame(isDemoFrame, `(async () => {
        // 1. 40 sequential POSTs returning early 204 No Content (> 32 pool slots!)
        const statuses204 = [];
        for (let i = 0; i < 40; i++) {
          const r = await fetch('/early-204', {
            method: 'POST',
            headers: { 'Content-Type': 'text/plain' },
            body: 'payload-' + i + '-' + 'x'.repeat(1024),
          });
          statuses204.push(r.status);
        }

        // 2. Subsequent normal POST verifies pool slots remain healthy and intact
        const postEcho = await fetch('/echo-post', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ hello: 'v7-post', ok: true }),
        }).then(r => r.json());

        // 3. WS send + immediate close(1000, 'bye') MUST flush message to backend!
        const sendCloseRes = await new Promise((resolve, reject) => {
          const ws = new WebSocket('ws://' + location.host + '/ws');
          const t = setTimeout(() => reject(new Error('send+close timeout')), 10000);
          ws.onopen = () => {
            ws.send('final-msg-before-close');
            ws.close(1000, 'bye');
          };
          ws.onclose = (ev) => {
            clearTimeout(t);
            resolve({ code: ev.code, reason: ev.reason, wasClean: ev.wasClean });
          };
          ws.onerror = () => { clearTimeout(t); reject(new Error('ws send+close error')); };
        });

        // 4. WS RFC 6455 close code preservation (1008 & 1011) with wasClean === true!
        const testCloseCode = (cmd) => new Promise((resolve, reject) => {
          const ws = new WebSocket('ws://' + location.host + '/ws');
          const t = setTimeout(() => reject(new Error(cmd + ' timeout')), 10000);
          ws.onopen = () => ws.send(cmd);
          ws.onclose = (ev) => {
            clearTimeout(t);
            resolve({ code: ev.code, reason: ev.reason, wasClean: ev.wasClean });
          };
          ws.onerror = () => { clearTimeout(t); reject(new Error(cmd + ' error')); };
        });
        const close1008 = await testCloseCode('close:1008');
        const close1011 = await testCloseCode('close:1011');

        // 5. Text + 2.5 MiB binary WS echo (> 2 MiB initial window, 16 KiB streaming!)
        const wsBig = await new Promise((resolve, reject) => {
          const ws = new WebSocket('ws://' + location.host + '/ws');
          ws.binaryType = 'arraybuffer';
          const t = setTimeout(() => reject(new Error('ws 2.5MiB timeout')), 15000);
          let textReply = '';
          ws.onopen = () => ws.send('hello-v7');
          ws.onmessage = (ev) => {
            if (typeof ev.data === 'string') {
              textReply = ev.data;
              const big = new Uint8Array(2.5 * 1024 * 1024);
              big[0] = 0x42;
              big[big.length - 1] = 0x99;
              ws.send(big);
            } else {
              clearTimeout(t);
              const arr = new Uint8Array(ev.data);
              ws.close(1000, 'done');
              resolve({ textReply, bigLen: arr.byteLength, first: arr[0], last: arr[arr.byteLength - 1] });
            }
          };
          ws.onerror = () => { clearTimeout(t); reject(new Error('ws big error')); };
        });

        // 6. Generic XHR upload.onprogress in BOTH Window AND Classic Dedicated Worker (512 KiB binary).
        const winXhrUpload = await new Promise((resolve, reject) => {
          const size = 512 * 1024;
          const progress = [];
          let uploadLoaded = 0;
          const xhr = new XMLHttpRequest();
          const t = setTimeout(() => reject(new Error('window xhr upload timeout')), 15000);
          xhr.upload.onprogress = (e) => {
            progress.push({ loaded: e.loaded, total: e.total, computable: e.lengthComputable });
          };
          xhr.upload.onload = (e) => {
            uploadLoaded = e.loaded || size;
          };
          xhr.onload = () => {
            clearTimeout(t);
            resolve({ status: xhr.status, progress, uploadLoaded, body: JSON.parse(xhr.responseText) });
          };
          xhr.onerror = () => { clearTimeout(t); reject(new Error('window xhr upload error')); };
          xhr.open('POST', '/upload-sink');
          xhr.send(new Uint8Array(size));
        });

        const workerXhrUpload = await new Promise((resolve, reject) => {
          const w = new Worker('/upload-worker.js');
          const t = setTimeout(() => { w.terminate(); reject(new Error('worker xhr upload timeout')); }, 15000);
          w.onmessage = (ev) => {
            clearTimeout(t);
            w.terminate();
            resolve(ev.data);
          };
          w.onerror = (err) => {
            clearTimeout(t);
            w.terminate();
            reject(new Error('worker error: ' + (err.message || 'unknown')));
          };
          w.postMessage({ size: 512 * 1024 });
        });

        return { statuses204, postEcho, sendCloseRes, close1008, close1011, wsBig, winXhrUpload, workerXhrUpload };
      })()`);

      assert.equal(suite2Res.statuses204.length, 40);
      assert.ok(suite2Res.statuses204.every((s) => s === 204), 'all 40 early-204 POSTs must complete without pool deadlock');
      assert.deepEqual(suite2Res.postEcho, { hello: 'v7-post', ok: true });
      for (const [label, up] of [
        ['Window XHR', suite2Res.winXhrUpload],
        ['Dedicated Worker XHR', suite2Res.workerXhrUpload],
      ]) {
        assert.equal(up.status, 200, `${label} upload must return 200`);
        assert.equal(up.body.receivedBytes, 512 * 1024, `${label} backend must receive full 512 KiB`);
        assert.equal(up.body.leakedUploadHeader, false, `${label} internal x-p2p-upload-id must NOT leak upstream`);
        assert.ok(up.progress.length >= 1, `${label} must emit xhr.upload.onprogress events under SW interception`);
        const lastProg = up.progress[up.progress.length - 1];
        assert.equal(lastProg.computable, true, `${label} progress lengthComputable must be true`);
        assert.equal(lastProg.total, 512 * 1024, `${label} progress total must equal 512 KiB`);
        assert.equal(lastProg.loaded, 512 * 1024, `${label} final loaded must reach 512 KiB`);
        assert.equal(up.uploadLoaded, 512 * 1024, `${label} xhr.upload.onload must fire`);
      }

      // Verify SmartPill HUD drag via REAL CDP Input.dispatchMouseEvent straight onto the live
      // cross-origin sandbox OOPIF (BB-011: both 31px pill and 28x28 minimized dot), persistence,
      // clean class teardown, minimize/restore, and session-only hide.
      await chrome.client.send('Page.bringToFront', {}, tab.sessionId);
      const pillDragBefore = await tab.eval(`(() => {
        const host = document.getElementById('hudHost');
        const pillBtn = document.querySelector('.p2p-pill-btn');
        const appFrame = document.querySelector('iframe.p2p-app-frame');
        const hostRect = host.getBoundingClientRect();
        const btnRect = pillBtn.getBoundingClientRect();
        const frameRect = appFrame.getBoundingClientRect();
        return {
          hostRect: { left: hostRect.left, top: hostRect.top, width: hostRect.width, height: hostRect.height },
          btnCenter: { x: btnRect.left + btnRect.width / 2, y: btnRect.top + btnRect.height / 2 },
          frameRect: { left: frameRect.left, top: frameRect.top, right: frameRect.right, bottom: frameRect.bottom },
        };
      })()`);
      const pillTarget = { x: 260, y: 220 };
      assert.ok(
        pillTarget.x > pillDragBefore.frameRect.left &&
          pillTarget.x < pillDragBefore.frameRect.right &&
          pillTarget.y > pillDragBefore.frameRect.top &&
          pillTarget.y < pillDragBefore.frameRect.bottom,
        `BB-011: drag target ${JSON.stringify(pillTarget)} must lie inside live cross-origin OOPIF ${JSON.stringify(pillDragBefore.frameRect)}`
      );
      // Normal click (< 4px) via real CDP mouse input must toggle drawer cleanly & clear p2p-hud-dragging
      await dispatchMouseClick(chrome.client, tab.sessionId, pillDragBefore.btnCenter.x, pillDragBefore.btnCenter.y);
      const afterNormalClickOpen = await tab.eval(`({
        drawerOpen: getComputedStyle(document.querySelector('.p2p-pill-drawer')).display !== 'none',
        bodyDragging: document.body.classList.contains('p2p-hud-dragging'),
      })`);
      assert.deepEqual(afterNormalClickOpen, { drawerOpen: true, bodyDragging: false });
      await dispatchMouseClick(chrome.client, tab.sessionId, pillDragBefore.btnCenter.x, pillDragBefore.btnCenter.y);
      const afterNormalClickClose = await tab.eval(`({
        drawerOpen: getComputedStyle(document.querySelector('.p2p-pill-drawer')).display !== 'none',
        bodyDragging: document.body.classList.contains('p2p-hud-dragging'),
      })`);
      assert.deepEqual(afterNormalClickClose, { drawerOpen: false, bodyDragging: false });

      await dispatchFastMouseDrag(
        chrome.client,
        tab.sessionId,
        pillDragBefore.btnCenter.x,
        pillDragBefore.btnCenter.y,
        pillTarget.x,
        pillTarget.y
      );
      const pillDragAfter = await tab.eval(`(() => {
        const host = document.getElementById('hudHost');
        const pillBtn = document.querySelector('.p2p-pill-btn');
        const drawer = document.querySelector('.p2p-pill-drawer');
        const rect = host.getBoundingClientRect();
        return {
          rect: { left: rect.left, top: rect.top },
          prefs: JSON.parse(localStorage.getItem('p2p_gw_hud_prefs_v1') || 'null'),
          bodyDragging: document.body.classList.contains('p2p-hud-dragging'),
          hostDragging: host.classList.contains('p2p-hud-dragging-host'),
          stagePointerEvents: getComputedStyle(document.getElementById('appStage')).pointerEvents,
          drawerClosed: getComputedStyle(drawer).display === 'none' && pillBtn.getAttribute('aria-expanded') === 'false',
        };
      })()`);
      assert.ok(
        pillDragAfter.rect.left < pillDragBefore.hostRect.left - 100 &&
          pillDragAfter.rect.top < pillDragBefore.hostRect.top - 100,
        `BB-011: fast CDP drag of 31px pill onto OOPIF must move #hudHost (before=${JSON.stringify(pillDragBefore.hostRect)}, after=${JSON.stringify(pillDragAfter.rect)})`
      );
      assert.equal(pillDragAfter.prefs?.mode, 'pill', 'BB-011: pill drag must persist mode=pill');
      assert.ok(
        Math.abs((pillDragAfter.prefs?.left ?? -1) - Math.round(pillDragAfter.rect.left)) <= 2 &&
          Math.abs((pillDragAfter.prefs?.top ?? -1) - Math.round(pillDragAfter.rect.top)) <= 2,
        `BB-011: persisted pill coords must match moved #hudHost (prefs=${JSON.stringify(pillDragAfter.prefs)}, rect=${JSON.stringify(pillDragAfter.rect)})`
      );
      assert.equal(pillDragAfter.bodyDragging, false, 'BB-011: p2p-hud-dragging must be cleared after pill drag');
      assert.equal(pillDragAfter.hostDragging, false, 'BB-011: p2p-hud-dragging-host must be cleared after pill drag');
      assert.notEqual(pillDragAfter.stagePointerEvents, 'none', 'BB-011: #appStage must remain interactive after pill drag');
      assert.equal(pillDragAfter.drawerClosed, true, 'BB-011: fast pill drag must NOT accidentally open drawer');

      // Minimize via quick '-' button -> repeat REAL CDP fast mouse drag on 28x28 minimized dot onto OOPIF
      const dotDragBefore = await tab.eval(`(() => {
        document.querySelector('.p2p-pill-min-btn').click();
        const host = document.getElementById('hudHost');
        const dotBtn = document.querySelector('.p2p-pill-dot-btn');
        const hostRect = host.getBoundingClientRect();
        const dotRect = dotBtn.getBoundingClientRect();
        return {
          mode: document.querySelector('.p2p-pill-wrap')?.getAttribute('data-view-mode'),
          dotVisible: getComputedStyle(dotBtn).display !== 'none',
          hostRect: { left: hostRect.left, top: hostRect.top },
          dotCenter: { x: dotRect.left + dotRect.width / 2, y: dotRect.top + dotRect.height / 2 },
        };
      })()`);
      assert.equal(dotDragBefore.mode, 'minimized');
      assert.equal(dotDragBefore.dotVisible, true);
      const dotTarget = { x: 460, y: 360 };
      assert.ok(
        dotTarget.x > pillDragBefore.frameRect.left &&
          dotTarget.x < pillDragBefore.frameRect.right &&
          dotTarget.y > pillDragBefore.frameRect.top &&
          dotTarget.y < pillDragBefore.frameRect.bottom,
        `BB-011: dot drag target ${JSON.stringify(dotTarget)} must lie inside live cross-origin OOPIF`
      );
      await dispatchFastMouseDrag(
        chrome.client,
        tab.sessionId,
        dotDragBefore.dotCenter.x,
        dotDragBefore.dotCenter.y,
        dotTarget.x,
        dotTarget.y
      );
      const dotDragAfter = await tab.eval(`(() => {
        const host = document.getElementById('hudHost');
        const drawer = document.querySelector('.p2p-pill-drawer');
        const rect = host.getBoundingClientRect();
        return {
          rect: { left: rect.left, top: rect.top },
          mode: document.querySelector('.p2p-pill-wrap')?.getAttribute('data-view-mode'),
          prefs: JSON.parse(localStorage.getItem('p2p_gw_hud_prefs_v1') || 'null'),
          bodyDragging: document.body.classList.contains('p2p-hud-dragging'),
          hostDragging: host.classList.contains('p2p-hud-dragging-host'),
          stagePointerEvents: getComputedStyle(document.getElementById('appStage')).pointerEvents,
          drawerClosed: getComputedStyle(drawer).display === 'none',
        };
      })()`);
      assert.ok(
        Math.hypot(
          dotDragAfter.rect.left - dotDragBefore.hostRect.left,
          dotDragAfter.rect.top - dotDragBefore.hostRect.top
        ) > 100,
        `BB-011: fast CDP drag of 28x28 minimized dot onto OOPIF must move #hudHost (before=${JSON.stringify(dotDragBefore.hostRect)}, after=${JSON.stringify(dotDragAfter.rect)})`
      );
      assert.equal(dotDragAfter.mode, 'minimized', 'BB-011: fast dot drag must NOT accidentally restore pill');
      assert.equal(dotDragAfter.prefs?.mode, 'minimized', 'BB-011: dot drag must persist mode=minimized');
      assert.ok(
        Math.abs((dotDragAfter.prefs?.left ?? -1) - Math.round(dotDragAfter.rect.left)) <= 2 &&
          Math.abs((dotDragAfter.prefs?.top ?? -1) - Math.round(dotDragAfter.rect.top)) <= 2,
        `BB-011: persisted dot coords must match moved #hudHost (prefs=${JSON.stringify(dotDragAfter.prefs)}, rect=${JSON.stringify(dotDragAfter.rect)})`
      );
      assert.equal(dotDragAfter.bodyDragging, false, 'BB-011: p2p-hud-dragging must be cleared after dot drag');
      assert.equal(dotDragAfter.hostDragging, false, 'BB-011: p2p-hud-dragging-host must be cleared after dot drag');
      assert.notEqual(dotDragAfter.stagePointerEvents, 'none', 'BB-011: #appStage must remain interactive after dot drag');
      assert.equal(dotDragAfter.drawerClosed, true, 'BB-011: fast dot drag must NOT open drawer');

      // Restore via normal click on minimized dot, open drawer via normal click, then session-only Hide.
      const hudRes = await tab.eval(`(() => {
        const host = document.getElementById('hudHost');
        const pillBtn = document.querySelector('.p2p-pill-btn');
        const drawer = document.querySelector('.p2p-pill-drawer');
        const dotBtn = document.querySelector('.p2p-pill-dot-btn');
        const hideBtn = document.querySelector('.p2p-pill-hide-btn');

        dotBtn.click();
        const afterRestore = {
          mode: document.querySelector('.p2p-pill-wrap')?.getAttribute('data-view-mode'),
          pillVisible: getComputedStyle(pillBtn).display !== 'none',
        };
        pillBtn.click();
        const drawerOpened = getComputedStyle(drawer).display !== 'none';
        hideBtn.click();
        const afterHide = {
          mode: document.querySelector('.p2p-pill-wrap')?.getAttribute('data-view-mode'),
          hostHidden: getComputedStyle(host).display === 'none',
        };
        return { afterRestore, drawerOpened, afterHide };
      })()`);
      assert.deepEqual(hudRes.afterRestore, { mode: 'pill', pillVisible: true });
      assert.equal(hudRes.drawerOpened, true);
      assert.deepEqual(hudRes.afterHide, { mode: 'hidden', hostHidden: true });
      assert.equal(suite2Res.sendCloseRes.code, 1000);
      assert.equal(suite2Res.sendCloseRes.wasClean, true);
      await waitFor(() => backend.wsReceivedTexts.includes('final-msg-before-close'), 5_000, 'backend received final-msg-before-close');
      assert.equal(suite2Res.close1008.code, 1008);
      assert.equal(suite2Res.close1008.reason, 'policy-violated');
      assert.equal(suite2Res.close1008.wasClean, true);
      assert.equal(suite2Res.close1011.code, 1011);
      assert.equal(suite2Res.close1011.reason, 'internal-err');
      assert.equal(suite2Res.close1011.wasClean, true);
      assert.equal(suite2Res.wsBig.textReply, 'echo:hello-v7');
      assert.equal(suite2Res.wsBig.bigLen, 2.5 * 1024 * 1024);
      assert.equal(suite2Res.wsBig.first, 0x42);
      assert.equal(suite2Res.wsBig.last, 0x99);

      // --- Suite 3 checks: Split-Pool CookieMirror injection/eviction, RFC 5987, HTML Attachment non-injection ---
      const suite3Res = await tab.evalInChildFrame(isDemoFrame, `(async () => {
        let parentBlocked = false;
        try { void window.parent.document.title; } catch { parentBlocked = true; }
        const initialDocCookie = document.cookie;

        // Normal JS set & delete
        document.cookie = 'js_tok=v7ok; Path=/';
        const whoSet = await fetch('/whoami', { headers: { 'X-Forwarded-For': '203.0.113.99' } }).then(r => r.json());
        document.cookie = 'js_tok=; Max-Age=0; Path=/';
        const whoDel = await fetch('/whoami').then(r => r.json());

        // Adversarial JS cookie attacks: semicolon injection, HttpOnly overwrite, and 40-cookie flood.
        document.cookie = 'evil=1; secret_session=hacked; Path=/';
        document.cookie = 'secret_session=forged; Path=/';
        for (let i = 0; i < 40; i++) {
          document.cookie = 'flood_' + i + '=val_' + i + '; Path=/';
        }
        const whoAfterAttack = await fetch('/whoami').then(r => r.json());

        // Non-ASCII RFC 5987 text download
        const dlResp = await fetch('/download-cn');
        const dlText = await dlResp.text();
        const dlCD = dlResp.headers.get('content-disposition') || '';

        // HTML Attachment download MUST NOT inject patch.js or leak data-p2p-boot!
        const htmlAttResp = await fetch('/download-html');
        const htmlAttText = await htmlAttResp.text();
        const htmlAttCD = htmlAttResp.headers.get('content-disposition') || '';

        return { parentBlocked, initialDocCookie, whoSet, whoDel, whoAfterAttack, dlStatus: dlResp.status, dlText, dlCD, htmlAttStatus: htmlAttResp.status, htmlAttText, htmlAttCD };
      })()`);

      assert.equal(suite3Res.parentBlocked, true);
      assert.ok(!suite3Res.initialDocCookie.includes('secret_session'));
      assert.ok(suite3Res.initialDocCookie.includes('theme=dark'));
      assert.ok(suite3Res.whoSet.cookie.includes('secret_session=httponly-v7-val'));
      assert.ok(suite3Res.whoSet.cookie.includes('js_tok=v7ok'));
      assert.notEqual(suite3Res.whoSet.xff, '203.0.113.99');
      assert.ok(!suite3Res.whoDel.cookie.includes('js_tok='));
      assert.ok(suite3Res.whoDel.cookie.includes('secret_session=httponly-v7-val'));
      // Assertions: HttpOnly server cookie is never evicted, overwritten, or duplicated.
      const pairs = suite3Res.whoAfterAttack.cookie.split('; ').filter(Boolean);
      const secretPairs = pairs.filter((p) => p.startsWith('secret_session='));
      assert.deepEqual(secretPairs, ['secret_session=httponly-v7-val'], `secret_session must survive injection & 40-cookie flood: ${suite3Res.whoAfterAttack.cookie}`);
      assert.equal(suite3Res.dlStatus, 200);
      assert.equal(suite3Res.dlText, 'chinese-download-ok');
      assert.ok(suite3Res.dlCD.includes("filename*=UTF-8''"));
      assert.equal(suite3Res.htmlAttStatus, 200);
      assert.ok(suite3Res.htmlAttCD.includes("filename*=UTF-8''"));
      assert.ok(suite3Res.htmlAttText.includes('RAW-ATTACHMENT-HTML'));
      assert.ok(
        !suite3Res.htmlAttText.includes('patch.js') &&
          !suite3Res.htmlAttText.includes('boot.js') &&
          !suite3Res.htmlAttText.includes('data-p2p-boot'),
        'HTML attachment MUST NOT receive boot.js, patch.js, or data-p2p-boot'
      );

      // Suite 3 Chinese path + no HTTP charset=<meta charset="utf-8"> prescan verification:
      const cnTab = await openPageTab(
        chrome.client,
        `${portalOrigin}/#demo?path=${encodeURIComponent('/目录/中文页')}`
      );
      await submitOwnerPassword(cnTab, 'cdp-owner-pass');
      const cnH1 = await waitFor(
        () => cnTab.evalInChildFrame(
          (u) => u.startsWith(sbxOrigin) && !u.includes('/__p2p_gw__/') && decodeURIComponent(new URL(u).pathname) === '/目录/中文页',
          `document.getElementById('cn-h1')?.textContent || ''`
        ),
        20_000,
        'Chinese no-HTTP-charset page rendered'
      );
      assert.equal(cnH1, '你好世界-UTF8', '1024B <meta charset="utf-8"> prescan must prevent UTF-8 mojibake');
      assert.deepEqual(cnTab.getGatewayErrors(), []);
      assert.deepEqual(cnTab.getExceptions(), []);
      await cnTab.close();

      assert.deepEqual(tab.getGatewayErrors(), []);
      assert.deepEqual(tab.getExceptions(), []);
      await tab.close();
    } finally {
      if (chrome) await chrome.close();
      if (agentProc) await agentProc.stop();
      await signalProc.stop();
      await backend.close();
    }
  });

  // ============================================================================
  // Suite 6: Safari 17–26.x Non-Transferable ReadableStream Fallback Real-Browser E2E
  // Forces MessagePort.prototype.postMessage(..., [ReadableStream]) to throw DataCloneError
  // in BOTH Portal window AND Service Worker to exercise ChunkedPortUploadSender/Writer
  // and ChunkedPortDownloadReceiver end-to-end against real signal + agent + WebRTC.
  // ============================================================================
  test('V8 Suite 6: Safari 17-26.x Chunked ArrayBuffer Stream Fallback (Download, Slow Cancel, XHR Upload Progress)', async () => {
    const sigPort = await getFreePort();
    const backend = await startMockAppBackend();
    const chromeProfile = path.join(workDir, 'suite6-safari-fallback-profile');
    fs.mkdirSync(chromeProfile, { recursive: true });

    const signalProc = spawnLoggedProcess(signalBin, [
      '-addr', `127.0.0.1:${sigPort}`,
      '-dev',
      '-signal-secret', 's6-secret-16bytes-ok',
    ]);
    let agentProc = null;
    let chrome = null;
    const portalOrigin = `http://localhost:${sigPort}`;

    const safariShimSource = `(() => {
      if (globalThis.__SAFARI_STREAM_SHIM_INSTALLED__) return;
      globalThis.__SAFARI_STREAM_SHIM_INSTALLED__ = true;
      globalThis.__SAFARI_STREAM_BLOCK_HITS__ = 0;
      const orig = MessagePort.prototype.postMessage;
      MessagePort.prototype.postMessage = function(message, transfer) {
        if (Array.isArray(transfer) && transfer.some((t) => typeof ReadableStream === 'function' && t instanceof ReadableStream)) {
          globalThis.__SAFARI_STREAM_BLOCK_HITS__++;
          throw new DOMException('Simulated Safari 17-26.x non-transferable ReadableStream', 'DataCloneError');
        }
        return orig.apply(this, arguments);
      };
    })();`;

    try {
      await waitFor(async () => {
        const r = await fetch(`${portalOrigin}/healthz`);
        await r.body?.cancel();
        return r.ok;
      }, 10_000, 's6 signal /healthz');

      agentProc = spawnLoggedProcess(agentBin, [
        '-id', 'safarinode',
        '-signal', `ws://127.0.0.1:${sigPort}/ws`,
        '-signal-secret', 's6-secret-16bytes-ok',
        '-allow-public',
        '-identity-key', path.join(workDir, 's6-safari.key'),
        '-target', `http://127.0.0.1:${backend.port}`,
        '-ice-mdns=false',
      ]);
      await waitFor(() => agentProc.getLogs().includes('msg="Agent registered" component=agent node=safarinode'), 10_000, 's6 agent reg');

      chrome = await launchHeadlessChrome(chromeProfile);

      // Intercept every Service Worker target before sw.js executes and inject the Safari DataCloneError shim.
      const swSessions = new Set();
      const offSwAttach = chrome.client.on('Target.attachedToTarget', (params) => {
        if (params.targetInfo?.type === 'service_worker' && params.sessionId) {
          const sid = params.sessionId;
          swSessions.add(sid);
          void (async () => {
            try {
              await chrome.client.send('Runtime.evaluate', { expression: safariShimSource }, sid);
            } catch {
              // ignore if target detached
            } finally {
              if (params.waitingForDebugger) {
                await chrome.client.send('Runtime.runIfWaitingForDebugger', {}, sid).catch(() => {});
              }
            }
          })();
        }
      });
      await chrome.client.send('Target.setAutoAttach', {
        autoAttach: true,
        waitForDebuggerOnStart: true,
        flatten: true,
        filter: [
          { type: 'service_worker', exclude: false },
          { type: 'browser', exclude: true },
          { type: 'page', exclude: true },
          { type: 'iframe', exclude: true },
        ],
      });

      try {
        const tab = await openPageTab(chrome.client, `${portalOrigin}/#safarinode`, {
          initScript: safariShimSource,
        });

        const sbxSrc = await waitFor(
          () => tab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
          20_000,
          's6 appFrame'
        );
        const sbxOrigin = new URL(sbxSrc).origin;
        const isAppFrame = (u) => u.startsWith(sbxOrigin) && !u.includes('/__p2p_gw__/');
        await waitFor(
          () => tab.evalInChildFrame(isAppFrame, `document.getElementById('app-status')?.textContent === 'READY'`),
          15_000,
          's6 app READY'
        );

        const res = await tab.evalInChildFrame(isAppFrame, `(async () => {
          // 1. 2 MiB binary download over ChunkedPortDownloadReceiver + byte-for-byte check
          const dlResp = await fetch('/big-blob');
          const dlBuf = new Uint8Array(await dlResp.arrayBuffer());
          let dlMismatch = -1;
          for (let i = 0; i < dlBuf.byteLength; i++) {
            if (dlBuf[i] !== ((i * 31 + 17) & 0xff)) {
              dlMismatch = i;
              break;
            }
          }

          // 2. Early stream cancel on 2 MiB download must not stall or leak budget
          const cancelResp = await fetch('/big-blob');
          const reader = cancelResp.body.getReader();
          const firstChunk = await reader.read();
          await reader.cancel();

          // 3. 1 MiB binary upload over ChunkedPortUploadSender/Writer with XHR progress events
          const uploadSize = 1024 * 1024;
          const xhrRes = await new Promise((resolve, reject) => {
            const progress = [];
            let uploadLoaded = 0;
            const xhr = new XMLHttpRequest();
            const t = setTimeout(() => reject(new Error('s6 xhr upload timeout')), 20000);
            xhr.upload.onprogress = (e) => {
              progress.push({ loaded: e.loaded, total: e.total, computable: e.lengthComputable });
            };
            xhr.upload.onload = (e) => { uploadLoaded = e.loaded || uploadSize; };
            xhr.onload = () => {
              clearTimeout(t);
              resolve({ status: xhr.status, progress, uploadLoaded, body: JSON.parse(xhr.responseText) });
            };
            xhr.onerror = () => { clearTimeout(t); reject(new Error('s6 xhr upload error')); };
            xhr.open('POST', '/upload-sink');
            xhr.send(new Uint8Array(uploadSize));
          });

          // 4. Subsequent request proves tunnel remains completely healthy after cancel + upload
          const afterWhoami = await fetch('/whoami').then(r => r.status);
          return {
            dlStatus: dlResp.status,
            dlLen: dlBuf.byteLength,
            dlMismatch,
            firstChunkBytes: firstChunk.value ? firstChunk.value.byteLength : 0,
            xhrRes,
            afterWhoami,
          };
        })()`);

        assert.equal(res.dlStatus, 200);
        assert.equal(res.dlLen, 2 * 1024 * 1024);
        assert.equal(res.dlMismatch, -1, '2 MiB chunked fallback download must match byte-for-byte');
        assert.ok(res.firstChunkBytes > 0, 'cancelled download must read initial chunk before cancel');
        assert.equal(res.xhrRes.status, 200);
        assert.equal(res.xhrRes.body.receivedBytes, 1024 * 1024);
        assert.equal(res.xhrRes.body.leakedUploadHeader, false);
        assert.ok(res.xhrRes.progress.length >= 1, 'Safari chunked upload fallback must still emit xhr.upload.onprogress');
        assert.equal(res.xhrRes.progress[res.xhrRes.progress.length - 1].loaded, 1024 * 1024);
        assert.equal(res.xhrRes.uploadLoaded, 1024 * 1024);
        assert.equal(res.afterWhoami, 200);

        // Verify BOTH Portal and Service Worker actually hit the DataCloneError fallback (never fast-path!).
        const portalHits = await tab.eval(`globalThis.__SAFARI_STREAM_BLOCK_HITS__ || 0`);
        assert.ok(portalHits >= 1, `Portal must have triggered Safari fallback shim, got hits=${portalHits}`);
        assert.ok(swSessions.size >= 1, 'Expected at least one Service Worker target to attach');
        let swHitsTotal = 0;
        for (const sid of swSessions) {
          try {
            const ev = await chrome.client.send('Runtime.evaluate', {
              expression: 'globalThis.__SAFARI_STREAM_BLOCK_HITS__ || 0',
              returnByValue: true,
            }, sid);
            swHitsTotal += Number(ev.result?.value || 0);
          } catch {
            // ignore closed sw target
          }
        }
        assert.ok(swHitsTotal >= 1, `Service Worker must have triggered Safari fallback shim, got hits=${swHitsTotal}`);
        assert.deepEqual(tab.getGatewayErrors(), []);
        assert.deepEqual(tab.getExceptions(), []);
        await tab.close();
      } finally {
        offSwAttach();
        await chrome.client.send('Target.setAutoAttach', {
          autoAttach: false,
          waitForDebuggerOnStart: false,
          flatten: true,
        }).catch(() => {});
      }
    } finally {
      if (chrome) await chrome.close();
      if (agentProc) await agentProc.stop();
      await signalProc.stop();
      await backend.close();
    }
  });

  test('Suite 7: Accept-Language Propagation, Subpath SPA Entry (-target .../subapp) & Connection Lifecycle Logs', async () => {
    const navAcceptLangs = [];
    const subpathBackend = http.createServer((req, res) => {
      const u = new URL(req.url || '/', 'http://127.0.0.1');
      if (u.pathname === '/subapp' || u.pathname === '/subapp/') {
        navAcceptLangs.push(String(req.headers['accept-language'] || ''));
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Set-Cookie': 'sub_pref=zh; Path=/subapp',
        });
        res.end(
          '<!doctype html><html><head><meta charset="utf-8"><title>SubApp</title></head><body>' +
            '<div id="spa-root"></div>' +
            '<script>' +
            'if (location.pathname === "/subapp" || location.pathname.startsWith("/subapp/")) {' +
            '  document.getElementById("spa-root").textContent = "SUBAPP_OK:" + location.pathname;' +
            '}' +
            '</script></body></html>'
        );
        return;
      }
      if (u.pathname === '/subapp/echo-lang') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            path: u.pathname,
            acceptLanguage: String(req.headers['accept-language'] || ''),
          })
        );
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });
    await new Promise((resolve) => subpathBackend.listen(0, '127.0.0.1', resolve));
    const backendPort = subpathBackend.address().port;

    const sigPort = await getFreePort();
    const sigSecret = 'suite7-signal-secret-16bytes';
    const portalOrigin = `http://localhost:${sigPort}`;
    const signalProc = spawnLoggedProcess(signalBin, [
      '-addr',
      `127.0.0.1:${sigPort}`,
      '-dev',
      '-signal-secret',
      sigSecret,
    ]);
    let agentProc = null;
    let chrome = null;

    try {
      await waitFor(async () => {
        const r = await fetch(`${portalOrigin}/healthz`);
        return r.ok;
      }, 10_000, 'suite7 signal healthz');

      agentProc = spawnLoggedProcess(agentBin, [
        '-id',
        'subnode',
        '-signal',
        `ws://127.0.0.1:${sigPort}/ws`,
        '-signal-secret',
        sigSecret,
        '-allow-public',
        '-target',
        `http://127.0.0.1:${backendPort}/subapp`,
        '-ice-mdns=false',
        '-stun-servers',
        'none',
        '-ephemeral-identity',
      ]);
      await waitFor(() => agentProc.getLogs().includes('msg="Agent registered" component=agent node=subnode'), 15_000, 'suite7 agent registered');
      await waitFor(
        () => signalProc.getLogs().includes('msg="Agent online" component=signal node=subnode pk='),
        10_000,
        'suite7 signal Agent online log'
      );

      const profileDir = path.join(workDir, 'chrome-suite7');
      fs.mkdirSync(path.join(profileDir, 'Default'), { recursive: true });
      // On Linux, Chromium ignores --lang for navigator.languages / Accept-Language and falls back to
      // the host LANG (e.g. C.UTF-8 on CI). Configure both --accept-lang and profile Preferences with
      // a multi-tag list ("zh-CN,ja") so host locales (zh_CN or en_US/C.UTF-8) can never mask drift.
      fs.writeFileSync(
        path.join(profileDir, 'Default', 'Preferences'),
        JSON.stringify({ intl: { accept_languages: 'zh-CN,ja' } })
      );
      chrome = await launchHeadlessChrome(profileDir, ['--accept-lang=zh-CN,ja', '--lang=zh-CN']);

      const tab = await openPageTab(chrome.client, `${portalOrigin}/#subnode`);
      const sbxSrc = await waitFor(
        () => tab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
        20_000,
        'suite7 appFrame src'
      );
      const sbxUrl = new URL(sbxSrc);
      assert.equal(sbxUrl.searchParams.get('next'), '/subapp/', 'Portal must align initial enter path to /subapp/');
      const sbxOrigin = sbxUrl.origin;
      const isAppFrame = (u) => u.startsWith(sbxOrigin) && !u.includes('/__p2p_gw__/');

      await waitFor(
        () => tab.evalInChildFrame(isAppFrame, `document.getElementById('spa-root')?.textContent === 'SUBAPP_OK:/subapp/'`),
        15_000,
        'suite7 subpath SPA rendered'
      );

      const appState = await tab.evalInChildFrame(
        isAppFrame,
        `(async () => {
          const defaultEcho = await fetch('/subapp/echo-lang').then((r) => r.json());
          const explicitEcho = await fetch('/subapp/echo-lang', {
            headers: { 'Accept-Language': 'fr-FR' },
          }).then((r) => r.json());
          return {
            pathname: location.pathname,
            cookie: document.cookie,
            defaultEcho,
            explicitEcho,
          };
        })()`
      );

      assert.equal(appState.pathname, '/subapp/');
      assert.ok(appState.cookie.includes('sub_pref=zh'), `expected RFC 6265 Path=/subapp cookie visible, got ${appState.cookie}`);
      assert.ok(
        navAcceptLangs.length >= 1 &&
          navAcceptLangs[0].toLowerCase().includes('zh-cn') &&
          navAcceptLangs[0].toLowerCase().includes('ja'),
        `initial navigation must carry browser Accept-Language zh-CN,ja, got ${JSON.stringify(navAcceptLangs)}`
      );
      assert.ok(
        appState.defaultEcho.acceptLanguage.toLowerCase().includes('zh-cn') &&
          appState.defaultEcho.acceptLanguage.toLowerCase().includes('ja'),
        `subresource fetch must synthesize Accept-Language zh-CN,ja, got ${JSON.stringify(appState.defaultEcho)}`
      );
      assert.equal(
        appState.explicitEcho.acceptLanguage,
        'fr-FR',
        'explicit application Accept-Language header must NOT be overwritten'
      );

      await waitFor(
        () => /msg="Visitor connected" component=agent session=\S+ remote=127\.0\.0\.1 role=public/.test(agentProc.getLogs()),
        10_000,
        'suite7 agent Visitor connected log'
      );
      assert.deepEqual(tab.getGatewayErrors(), []);
      assert.deepEqual(tab.getExceptions(), []);

      await tab.close();
      await agentProc.stop();
      const finalAgentLogs = agentProc.getLogs();
      assert.match(
        finalAgentLogs,
        /msg="Visitor disconnected" component=agent session=\S+ remote=127\.0\.0\.1 role=public duration=/,
        `agent must log Visitor disconnected on close; got:\n${finalAgentLogs}`
      );
      await waitFor(
        () => /msg="Agent offline" component=signal node=subnode pk=\S+ remote=127\.0\.0\.1 reason=disconnected uptime=/.test(signalProc.getLogs()),
        10_000,
        'suite7 signal Agent offline log'
      );
      assert.ok(!signalProc.getLogs().includes(sigSecret), 'SIGNAL_SECRET must never appear in signal logs');
    } finally {
      if (chrome) await chrome.close();
      if (agentProc) await agentProc.stop();
      await signalProc.stop();
      subpathBackend.closeAllConnections?.();
      await new Promise((resolve) => subpathBackend.close(resolve));
    }
  });
}
