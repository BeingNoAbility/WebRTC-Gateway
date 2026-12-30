import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { getFreePort, launchHeadlessChrome, openPageTab, spawnLoggedProcess, waitFor } from '../cdp_harness.mjs';
import { chromeHttpsArgs as buildChromeHttpsArgs, httpsGet, startEvilHttpsOrigin, startLoopbackConnectProxy, startMockAppBackend, submitOwnerPassword } from '../e2e_fixtures.mjs';

export function registerSecuritySandboxSuites(ctx) {
  const { workDir, signalBin, agentBin, tlsCert } = ctx;
  const chromeHttpsArgs = () => buildChromeHttpsArgs(tlsCert);
  // ============================================================================
  // Suite 4: Adversarial CSRF Matrix, Worker/Back/Reload, top.location Sandbox Block,
  //          PWA Self-Destruct Defense & Unified Silent Reconnect
  // ============================================================================
  test('V7 Suite 4: Adversarial CSRF Matrix, Worker/Back/Reload, top.location Block, PWA Defense & Silent Reconnect', async () => {
    const sigPort = await getFreePort();
    const backend = await startMockAppBackend();
    const connectProxy = await startLoopbackConnectProxy();
    const evilServer = await startEvilHttpsOrigin(tlsCert.certPath, tlsCert.keyPath);
    const chromeProfile = path.join(workDir, 'suite4-profile');
    fs.mkdirSync(chromeProfile, { recursive: true });

    // Run Tier 2 Fixed Dual-Domain so the evil attacker knows the EXACT fixed sandbox origin (`https://app.example.net`)!
    const signalProc = spawnLoggedProcess(signalBin, [
      '-addr', `127.0.0.1:${sigPort}`,
      '-portal-origin', `https://portal.example.com:${sigPort}`,
      '-sandbox-origin', `https://app.example.net:${sigPort}`,
      '-tls-cert', tlsCert.certPath,
      '-tls-key', tlsCert.keyPath,
      '-signal-secret', 's4-secret-16bytes-ok',
    ]);
    const keyPath = path.join(workDir, 's4-demo.key');
    const startDemoAgent = () =>
      spawnLoggedProcess(
        agentBin,
        [
          '-id', 'demo',
          '-signal', `wss://portal.example.com:${sigPort}/ws`,
          '-signal-secret', 's4-secret-16bytes-ok',
          '-access-secret', 's4-owner-pass',
          '-identity-key', keyPath,
          '-target', `http://127.0.0.1:${backend.port}`,
          '-ice-mdns=false',
        ],
        {
          env: {
            SSL_CERT_FILE: tlsCert.certPath,
            HTTPS_PROXY: `http://127.0.0.1:${connectProxy.port}`,
            https_proxy: `http://127.0.0.1:${connectProxy.port}`,
            NO_PROXY: '',
            no_proxy: '',
          },
        }
      );

    let agentProc = null;
    let chrome = null;
    const portalOrigin = `https://portal.example.com:${sigPort}`;
    const sandboxOrigin = `https://app.example.net:${sigPort}`;
    const evilOrigin = `https://evil.example.org:${evilServer.port}`;

    try {
      await waitFor(
        async () => (await httpsGet(`${portalOrigin}/healthz`, tlsCert.certPem, 'portal.example.com')).status === 200,
        10_000,
        'tier1 signal /healthz'
      );
      agentProc = startDemoAgent();
      await waitFor(() => agentProc.getLogs().includes('msg="Agent registered" component=agent node=demo'), 10_000, 's4 agent reg');

      chrome = await launchHeadlessChrome(chromeProfile, chromeHttpsArgs());
      const tab = await openPageTab(chrome.client, `${portalOrigin}/#demo`);
      await submitOwnerPassword(tab, 's4-owner-pass');

      await waitFor(
        () => tab.eval(`document.querySelector('iframe.p2p-app-frame')?.src?.startsWith(${JSON.stringify(sandboxOrigin)}) || false`),
        20_000,
        's4 appFrame mounted'
      );
      const isDemoFrame = (u) => u.startsWith(sandboxOrigin) && !u.includes('/__p2p_gw__/');
      await waitFor(
        () => tab.evalInChildFrame(isDemoFrame, `document.getElementById('app-status')?.textContent === 'READY'`),
        15_000,
        's4 app READY'
      );

      // 4A. Positive Legitimate Flows inside appFrame + P0-1 structural proof (zero resident bridgeFrame):
      //     - Zero temporal overlap: Portal DOM contains ONLY appFrame (window.parent.length === 1, no bridge.html sibling!)
      //     - Same-origin Web Worker fetch('/whoami')
      //     - Navigation /page2 -> history.back() -> location.reload()
      //     - top.location block via iframe sandbox attribute
      //     - PWA navigator.serviceWorker self-destruct defense
      const portalIframeCount = await tab.eval(`document.querySelectorAll('iframe').length`);
      assert.equal(portalIframeCount, 1, 'P0-1: Portal MUST destroy ephemeral bridgeFrame before mounting appFrame');
      const appParentFramesLen = await tab.evalInChildFrame(isDemoFrame, `window.parent.length`);
      assert.equal(appParentFramesLen, 1, 'P0-1: appFrame must see zero sibling bridgeFrame in window.parent');

      const workerRes = await tab.evalInChildFrame(isDemoFrame, `new Promise((resolve, reject) => {
        const w = new Worker('/worker.js');
        const t = setTimeout(() => reject(new Error('worker timeout')), 10000);
        w.onmessage = (ev) => { clearTimeout(t); w.terminate(); resolve(ev.data); };
        w.onerror = (err) => { clearTimeout(t); reject(new Error('worker error: ' + err.message)); };
        w.postMessage('go');
      })`);
      assert.equal(workerRes.ok, true, `same-origin Web Worker fetch must succeed: ${JSON.stringify(workerRes)}`);
      assert.ok(workerRes.cookie.includes('secret_session=httponly-v7-val'), 'same-origin Worker must inherit SameOriginClient cookie context');

      // Navigate -> /page2 -> history.back() -> location.reload()
      await tab.evalInChildFrame(isDemoFrame, `location.href = '/page2';`);
      await waitFor(
        () => tab.evalInChildFrame(isDemoFrame, `document.getElementById('page2-h1')?.textContent === 'PAGE2'`),
        10_000,
        'appFrame navigate /page2'
      );
      await tab.evalInChildFrame(isDemoFrame, `history.back();`);
      await waitFor(
        () => tab.evalInChildFrame(isDemoFrame, `document.getElementById('app-status')?.textContent === 'READY'`),
        10_000,
        'appFrame history.back()'
      );
      await tab.evalInChildFrame(isDemoFrame, `location.reload();`);
      await waitFor(
        () => tab.evalInChildFrame(isDemoFrame, `document.getElementById('app-status')?.textContent === 'READY'`),
        10_000,
        'appFrame location.reload()'
      );

      // top.location sandbox defense + PWA navigator.serviceWorker defense:
      const sandboxAndPwa = await tab.evalInChildFrame(isDemoFrame, `(async () => {
        let topBlocked = false;
        try {
          window.top.location.href = 'https://evil.example.org/';
        } catch {
          topBlocked = true;
        }
        const regs = await navigator.serviceWorker.getRegistrations();
        let regRejected = false;
        try {
          await navigator.serviceWorker.register('/evil-sw.js');
        } catch {
          regRejected = true;
        }
        const postPwaStatus = await fetch('/whoami').then(r => r.status);
        return { topBlocked, regCount: regs.length, regRejected, postPwaStatus };
      })()`);
      assert.equal(sandboxAndPwa.topBlocked, true, 'appFrame sandbox must block top.location navigation');
      assert.equal(await tab.eval(`location.origin`), portalOrigin, 'Portal origin must remain unchanged');
      assert.equal(sandboxAndPwa.regCount, 0, 'PWA getRegistrations() must hide gateway SW');
      assert.equal(sandboxAndPwa.regRejected, true, 'PWA register() must reject cleanly');
      assert.equal(sandboxAndPwa.postPwaStatus, 200, 'Tunnel must remain alive after PWA SW probes');

      // 4B. Adversarial Cross-Site CSRF Attacks:
      //     Layer 1 (External Site `https://evil.example.org`): blocked by Chrome Storage Partitioning + Signal air-gap (404/403), zero backend hits!
      //     Layer 2 (Same-Partition Unbound Probes from a separate `portal.example.com` page, simulating non-partitioned browsers):
      //             MUST hit SW Anti-CSRF Gate and enforce exact 403 / SameSite=Strict isolation / multi-tab 403!
      backend.resetLogs();
      const evilTab = await openPageTab(chrome.client, `${evilOrigin}/`);
      await waitFor(() => evilTab.eval(`document.body?.textContent?.includes('EVIL SITE')`), 5_000, 'evil site loaded');

      // Layer 1a: External cross-site fetch -> blocked (403 or 404) & never reaches backend!
      evilTab.clearCapturedResponses();
      await evilTab.eval(`fetch(${JSON.stringify(`${sandboxOrigin}/whoami?atk=evil-fetch`)}, { mode: 'no-cors' }).catch(() => {})`);
      const evilFetchResp = await waitFor(
        () => evilTab.getCapturedResponses().find((r) => r.url === `${sandboxOrigin}/whoami?atk=evil-fetch`),
        8_000,
        'evil cross-site fetch blocked'
      );
      assert.ok(evilFetchResp.status === 403 || evilFetchResp.status === 404, `external cross-site fetch must be blocked (403/404), got ${evilFetchResp.status}`);
      assert.equal(backend.whoamiRequests.some((r) => r.url.includes('atk=evil-fetch')), false);

      // Layer 1b: External cross-site <form method="POST"> -> blocked (403/404) & never reaches backend!
      evilTab.clearCapturedResponses();
      await evilTab.eval(`(() => {
        const f = document.createElement('iframe');
        f.name = 'evil-post-sink';
        document.body.appendChild(f);
        const form = document.createElement('form');
        form.method = 'POST';
        form.action = ${JSON.stringify(`${sandboxOrigin}/echo-post?atk=evil-formpost`)};
        form.target = 'evil-post-sink';
        document.body.appendChild(form);
        form.submit();
      })()`);
      const evilFormResp = await waitFor(
        () => evilTab.getCapturedResponses().find((r) => r.url.includes('atk=evil-formpost')),
        8_000,
        'evil cross-site form POST blocked'
      );
      assert.ok([403, 404, 405].includes(evilFormResp.status), `external form POST must be blocked (403/404/405), got ${evilFormResp.status}`);
      assert.equal(backend.postEchoRequests.length, 0);

      // Layer 1c: Direct top-level document navigation (`window.open` / `destination: 'document'`) -> blocked (403/404)!
      const directDocTab = await openPageTab(chrome.client, `${sandboxOrigin}/whoami?atk=doc`);
      const atkDocResp = await waitFor(
        () => directDocTab.getCapturedResponses().find((r) => r.url === `${sandboxOrigin}/whoami?atk=doc`),
        8_000,
        'direct document nav blocked'
      );
      assert.ok(atkDocResp.status === 403 || atkDocResp.status === 404, `unbound document nav must be blocked (403/404), got ${atkDocResp.status}`);
      assert.equal(backend.whoamiRequests.some((r) => r.url.includes('atk=doc')), false);
      await directDocTab.close();
      await evilTab.close();

      // Layer 2: Same-Partition SW Anti-CSRF Gate verification (exercises SW FetchEvent directly without Storage Partitioning masking it!)
      const swProbeTab = await openPageTab(chrome.client, `${portalOrigin}/`);
      await waitFor(() => swProbeTab.eval(`document.readyState === 'complete'`), 5_000, 'swProbeTab ready');

      // Mount a disposable unbound bridge.html iframe in swProbeTab (same SW partition) for 2a & 2b probes:
      await swProbeTab.eval(`(() => {
        const f = document.createElement('iframe');
        f.src = ${JSON.stringify(`${sandboxOrigin}/__p2p_gw__/bridge.html?tab=disposable-post`)};
        document.body.appendChild(f);
      })()`);
      const isDisposableBridge = (u) => u === `${sandboxOrigin}/__p2p_gw__/bridge.html?tab=disposable-post`;
      await waitFor(
        () => swProbeTab.evalInChildFrame(isDisposableBridge, `document.readyState === 'complete'`),
        8_000,
        'disposable bridge iframe ready'
      );

      // 2a. Unbound subresource fetch from unbound `bridge.html` inside the exact SW partition -> SW MUST return exact 403!
      const bridgeFetchStatus = await swProbeTab.evalInChildFrame(
        isDisposableBridge,
        `fetch('/whoami?atk=sw-fetch').then(r => r.status)`
      );
      assert.equal(bridgeFetchStatus, 403, 'SW Anti-CSRF Gate must return exact 403 for unbound subresource fetch');
      assert.equal(backend.whoamiRequests.some((r) => r.url.includes('atk=sw-fetch')), false);

      // 2b. Unbound POST from a disposable unbound bridge.html in the same SW partition:
      //     - <form method="POST"> is blocked upfront by bridge.html CSP `form-action 'none'`
      //     - Direct POST fetch hits SW Anti-CSRF Gate and MUST return exact 403!
      const bridgeCspViolated = await swProbeTab.evalInChildFrame(isDisposableBridge, `new Promise((resolve) => {
        const onCsp = (ev) => {
          if (ev.violatedDirective === 'form-action') resolve(true);
        };
        document.addEventListener('securitypolicyviolation', onCsp, { once: true });
        const form = document.createElement('form');
        form.method = 'POST';
        form.action = '/echo-post?atk=sw-formpost';
        document.body.appendChild(form);
        form.submit();
        setTimeout(() => resolve(false), 1500);
      })`);
      assert.equal(bridgeCspViolated, true, "bridge.html CSP must enforce form-action 'none'");
      const swPostStatus = await swProbeTab.evalInChildFrame(
        isDisposableBridge,
        `fetch('/echo-post?atk=sw-formpost', { method: 'POST', body: 'x' }).then(r => r.status)`
      );
      assert.equal(swPostStatus, 403, 'SW Anti-CSRF Gate must return exact 403 for unbound POST');
      assert.equal(backend.postEchoRequests.length, 0);

      // 2c. P0-2 Fail-Closed Anti-CSRF: Unbound <iframe referrerpolicy="no-referrer"> in `-target` proxy mode
      //     MUST return immediate exact 403 even when sessions.size === 1 (zero backend hit, zero SameSite=Lax/Strict leak)!
      swProbeTab.clearCapturedResponses();
      await swProbeTab.eval(`(() => {
        const f = document.createElement('iframe');
        f.referrerPolicy = 'no-referrer';
        f.src = ${JSON.stringify(`${sandboxOrigin}/whoami?atk=iframe-single`)};
        document.body.appendChild(f);
      })()`);
      const singleIframeResp = await waitFor(
        () => swProbeTab.getCapturedResponses().find((r) => r.url === `${sandboxOrigin}/whoami?atk=iframe-single`),
        8_000,
        'SW single-tab no-referrer iframe 403'
      );
      assert.equal(
        singleIframeResp.status,
        403,
        'P0-2: unbound empty-referrer iframe in -target proxy mode MUST be rejected with 403'
      );
      assert.equal(
        backend.whoamiRequests.some((r) => r.url.includes('atk=iframe-single')),
        false,
        'P0-2: unbound empty-referrer iframe MUST NEVER reach backend or send SameSite=Lax cookies'
      );

      // 2d. Open 2nd Portal tab (sessions.size === 2 on Tier 1 fixed origin!) ->
      //     Unbound <iframe referrerpolicy="no-referrer"> MUST get immediate exact 403 without reaching backend!
      const tab2 = await openPageTab(chrome.client, `${portalOrigin}/#demo`);
      await submitOwnerPassword(tab2, 's4-owner-pass');
      await waitFor(
        () => tab2.eval(`document.querySelector('iframe.p2p-app-frame')?.src?.startsWith(${JSON.stringify(sandboxOrigin)}) || false`),
        20_000,
        'second Portal tab connected'
      );

      swProbeTab.clearCapturedResponses();
      await swProbeTab.eval(`(() => {
        const f = document.createElement('iframe');
        f.referrerPolicy = 'no-referrer';
        f.src = ${JSON.stringify(`${sandboxOrigin}/whoami?atk=iframe-multi`)};
        document.body.appendChild(f);
      })()`);
      const multiIframeResp = await waitFor(
        () => swProbeTab.getCapturedResponses().find((r) => r.url === `${sandboxOrigin}/whoami?atk=iframe-multi`),
        8_000,
        'SW multi-tab no-referrer iframe 403'
      );
      assert.equal(multiIframeResp.status, 403, 'Tier 1 multi-tab (sessions.size > 1) MUST reject unbound iframe with exact 403');
      assert.equal(backend.whoamiRequests.some((r) => r.url.includes('atk=iframe-multi')), false, 'multi-tab probe must never reach backend');
      await tab2.close();
      await swProbeTab.close();
      await waitFor(
        async () => {
          const { targetInfos } = await chrome.client.send('Target.getTargets');
          return !targetInfos.some((t) => t.targetId === tab2.targetId || t.targetId === swProbeTab.targetId);
        },
        10_000,
        'tab2 and swProbeTab target cleanup'
      );

      // 4C. Unified Silent Reconnect: restart Agent -> appFrame stays alive & zero password re-prompt!
      await tab.evalInChildFrame(isDemoFrame, `window.__FRAME_SURVIVED_RECONNECT__ = 'yes';`);
      await agentProc.stop();
      agentProc = startDemoAgent();
      await waitFor(() => agentProc.getLogs().includes('msg="Agent registered" component=agent node=demo'), 10_000, 'restarted s4 agent reg');

      let lastReconnectStatus = null;
      let lastReconnectErr = null;
      let reconnectedOk = false;
      try {
        reconnectedOk = await waitFor(
          async () => {
            try {
              const st = await tab.evalInChildFrame(isDemoFrame, `fetch('/whoami?after=reconnect').then(r => r.status)`);
              lastReconnectStatus = st;
              lastReconnectErr = null;
              return st === 200;
            } catch (err) {
              lastReconnectErr = err instanceof Error ? err.message : String(err);
              return false;
            }
          },
          25_000,
          'silent reconnect recovery'
        );
      } catch (err) {
        const portalLogs = await tab
          .eval(`Array.from(document.querySelectorAll('.p2p-log-line')).map(e => e.textContent).join('\\n')`)
          .catch((e) => `<unavailable: ${e.message}>`);
        throw new Error(
          `${err instanceof Error ? err.message : String(err)}\n` +
            `lastStatus=${JSON.stringify(lastReconnectStatus)} lastErr=${JSON.stringify(lastReconnectErr)}\n` +
            `--- PORTAL LOGS ---\n${portalLogs}\n` +
            `--- AGENT2 LOGS ---\n${agentProc.getLogs()}\n` +
            `--- SIGNAL LOGS ---\n${signalProc.getLogs()}`
        );
      }
      assert.equal(reconnectedOk, true);
      const survivedMarker = await tab.evalInChildFrame(isDemoFrame, `window.__FRAME_SURVIVED_RECONNECT__`);
      assert.equal(survivedMarker, 'yes', 'Silent reconnect MUST keep appFrame mounted without reload');
      const cookieAfterRestart = await tab.evalInChildFrame(isDemoFrame, `document.cookie`);
      assert.ok(
        !cookieAfterRestart.includes('theme=dark'),
        `G23: Agent restart must clear stale visible cookies on silent reconnect, got ${JSON.stringify(cookieAfterRestart)}`
      );
      const authModalReopened = await tab.eval(`Boolean(document.querySelector('.p2p-modal-form input[type="password"]'))`);
      assert.equal(authModalReopened, false, 'Silent reconnect MUST reuse in-memory SPAKE2+ verifier without re-prompting password');

      assert.deepEqual(tab.getGatewayErrors(), []);
      assert.deepEqual(tab.getExceptions(), []);
      await tab.close();
    } finally {
      if (chrome) await chrome.close();
      if (agentProc) await agentProc.stop();
      await signalProc.stop();
      await connectProxy.close();
      await evilServer.close();
      await backend.close();
    }
  });

  // ============================================================================
  // Suite 5: Capability Live Revocation, Agent Restart Persistence,
  //          StaticFS Hardening & Ed25519 TOFU Key Rotation Red-Screen
  // ============================================================================
  test('V7 Suite 5: Capability Live Revocation, Restart Persistence, StaticFS Hardening & TOFU Red-Screen', async () => {
    const sigPort = await getFreePort();
    const backend = await startMockAppBackend();
    const chromeProfile = path.join(workDir, 'suite5-profile');
    fs.mkdirSync(chromeProfile, { recursive: true });

    const staticDir = path.join(workDir, 'suite5-static-root');
    fs.mkdirSync(staticDir, { recursive: true });
    fs.writeFileSync(path.join(staticDir, '100%_report.txt'), 'percent-file-ok');
    fs.writeFileSync(path.join(staticDir, '.env'), 'SECRET=NEVER_EXPOSE');
    fs.symlinkSync('.env', path.join(staticDir, 'readme'));
    fs.symlinkSync('.env', path.join(staticDir, 'hop2'));
    fs.symlinkSync('hop2', path.join(staticDir, 'hop1'));
    fs.writeFileSync(path.join(staticDir, 'payload'), '<!doctype html><html><body><script>alert(1)</script></body></html>');
    fs.writeFileSync(
      path.join(staticDir, 'sub.html'),
      '<!doctype html><html><body><h1 id="sub-h1">SUB-OK</h1></body></html>'
    );
    fs.writeFileSync(
      path.join(staticDir, 'index.html'),
      '<!doctype html><html><body><h1 id="static-h1">STATIC-OK</h1><a id="sub-link" href="/sub.html">sub</a><script>window.__INLINE_RAN__=true;</script></body></html>'
    );

    const signalProc = spawnLoggedProcess(signalBin, [
      '-addr', `127.0.0.1:${sigPort}`,
      '-dev',
      '-signal-secret', 's5-secret-16bytes-ok',
      '-allow-force-rekey',
    ]);
    const keyPath1 = path.join(workDir, 's5-key-1.ed25519.key');
    const keyPath2 = path.join(workDir, 's5-key-2.ed25519.key');
    const statePath = path.join(workDir, 's5-demo-state.json');
    const staticKeyPath = path.join(workDir, 's5-static.ed25519.key');
    const singleFileKeyPath = path.join(workDir, 's5-file.ed25519.key');

    const startDemoAgent = (keyPath, extraFlags = []) =>
      spawnLoggedProcess(agentBin, [
        '-id', 'demo',
        '-signal', `ws://127.0.0.1:${sigPort}/ws`,
        '-signal-secret', 's5-secret-16bytes-ok',
        '-access-secret', 's5-owner-pass',
        '-identity-key', keyPath,
        '-state-file', statePath,
        '-target', `http://127.0.0.1:${backend.port}`,
        '-ice-mdns=false',
        ...extraFlags,
      ]);

    let agentProc = null;
    let staticAgentProc = null;
    let singleFileAgentProc = null;
    let chrome = null;
    const portalOrigin = `http://localhost:${sigPort}`;

    try {
      await waitFor(async () => {
        const r = await fetch(`${portalOrigin}/healthz`);
        await r.body?.cancel();
        return r.ok;
      }, 10_000, 's5 signal /healthz');

      agentProc = startDemoAgent(keyPath1);
      staticAgentProc = spawnLoggedProcess(agentBin, [
        '-id', 'staticnode',
        '-signal', `ws://127.0.0.1:${sigPort}/ws`,
        '-signal-secret', 's5-secret-16bytes-ok',
        '-allow-public',
        '-identity-key', staticKeyPath,
        '-dir', staticDir,
        '-ice-mdns=false',
      ]);
      singleFileAgentProc = spawnLoggedProcess(agentBin, [
        '-id', 'filenode',
        '-signal', `ws://127.0.0.1:${sigPort}/ws`,
        '-signal-secret', 's5-secret-16bytes-ok',
        '-allow-public',
        '-identity-key', singleFileKeyPath,
        '-file', path.join(staticDir, '100%_report.txt'),
        '-ice-mdns=false',
      ]);
      await waitFor(() => agentProc.getLogs().includes('msg="Agent registered" component=agent node=demo'), 10_000, 's5 demo reg');
      await waitFor(() => staticAgentProc.getLogs().includes('msg="Agent registered" component=agent node=staticnode'), 10_000, 's5 static reg');
      await waitFor(() => singleFileAgentProc.getLogs().includes('msg="Agent registered" component=agent node=filenode'), 10_000, 's5 file reg');

      chrome = await launchHeadlessChrome(chromeProfile);
      const ownerTab = await openPageTab(chrome.client, `${portalOrigin}/#demo`);
      await submitOwnerPassword(ownerTab, 's5-owner-pass');

      const ownerSbxSrc = await waitFor(
        () => ownerTab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
        20_000,
        'owner appFrame'
      );
      const ownerOrigin = new URL(ownerSbxSrc).origin;

      // 5A. Mint scoped read-only capability `/public` via Share Modal
      await ownerTab.eval(`(() => {
        document.querySelector('.p2p-pill-btn').click();
        document.querySelector('.p2p-pill-actions .p2p-btn-primary').click();
      })()`);
      await waitFor(() => ownerTab.eval(`Boolean(document.querySelector('.p2p-modal-form input[type="text"]'))`), 5_000, 'Share modal');
      await ownerTab.eval(`(() => {
        const form = document.querySelector('.p2p-modal-form');
        form.querySelector('input[type="text"]').value = '/public';
        form.querySelector('input[type="checkbox"]').checked = true;
        form.requestSubmit();
      })()`);
      const shareLink = await waitFor(
        () => ownerTab.eval(`(() => {
          const el = document.querySelector('.p2p-share-result input');
          return el && el.value.includes('&cap=') ? el.value : null;
        })()`),
        8_000,
        'minted capability link'
      );
      assert.ok(shareLink.includes('#demo?pk=') && shareLink.includes('&cap='));

      // TD-UX-01 live Chrome CDP check: Share Modal renders CSP-safe inline <svg> QR (zero inline style, non-zero size).
      const qrCheck = await ownerTab.eval(`(() => {
        const svg = document.querySelector('.p2p-share-qr-box svg.p2p-share-qr-svg');
        if (!svg) return null;
        const r = svg.getBoundingClientRect();
        return {
          ns: svg.namespaceURI,
          role: svg.getAttribute('role'),
          hasInlineStyle: svg.hasAttribute('style'),
          hasRect: Boolean(svg.querySelector('rect')),
          pathLen: (svg.querySelector('path')?.getAttribute('d') || '').length,
          width: Math.round(r.width),
          height: Math.round(r.height),
          ownerDiagExpanded: document.querySelector('.p2p-pill-diag-toggle')?.getAttribute('aria-expanded'),
        };
      })()`);
      assert.ok(qrCheck, 'Share Modal must render inline SVG QR in live Chrome');
      assert.equal(qrCheck.ns, 'http://www.w3.org/2000/svg');
      assert.equal(qrCheck.role, 'img');
      assert.equal(qrCheck.hasInlineStyle, false, 'QR SVG must have zero inline style attribute under strict CSP');
      assert.equal(qrCheck.hasRect, true);
      assert.ok(qrCheck.pathLen > 100, `expected non-trivial QR path data, got len=${qrCheck.pathLen}`);
      assert.ok(qrCheck.width >= 150 && qrCheck.height >= 150, `expected visible QR box, got ${qrCheck.width}x${qrCheck.height}`);
      assert.equal(qrCheck.ownerDiagExpanded, 'true', 'Owner SmartPill diagnostics must default to expanded');

      const capTab = await openPageTab(chrome.client, `${shareLink}&path=%2Fpublic%2Fok`);
      const capSbxSrc = await waitFor(
        () => capTab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
        15_000,
        'capability appFrame'
      );
      const capOrigin = new URL(capSbxSrc).origin;
      assert.notEqual(capOrigin, ownerOrigin, 'Capability visitor must get isolated ephemeral sandbox origin');
      assert.ok(!(await capTab.eval(`location.hash`)).includes('cap='), 'cap= MUST be scrubbed from location.hash');

      // TD-UX-01 live Chrome CDP check: Guest SmartPill defaults diagnostics collapsed, toggles cleanly,
      // and records benign sessionStorage marker (zero tokens stored).
      const guestUx = await capTab.eval(`(() => {
        document.querySelector('.p2p-pill-btn')?.click();
        const btn = document.querySelector('.p2p-pill-diag-toggle');
        const panel = document.querySelector('#p2pPillDiag');
        const before = {
          expanded: btn?.getAttribute('aria-expanded'),
          hidden: Boolean(panel?.hidden),
        };
        btn?.click();
        const after = {
          expanded: btn?.getAttribute('aria-expanded'),
          hidden: Boolean(panel?.hidden),
        };
        const marker = sessionStorage.getItem('p2p_gw_was_cap:demo');
        const anySecretInStorage = Object.keys(sessionStorage).some((k) => {
          const v = sessionStorage.getItem(k) || '';
          return v.includes('cap-') || v.length > 64;
        });
        return { before, after, marker, anySecretInStorage };
      })()`);
      assert.equal(guestUx.before.expanded, 'false', 'Guest SmartPill diagnostics must collapse by default');
      assert.equal(guestUx.before.hidden, true);
      assert.equal(guestUx.after.expanded, 'true', 'Guest SmartPill toggle must expand diagnostics');
      assert.equal(guestUx.after.hidden, false);
      assert.equal(guestUx.marker, '1', 'Capability session must record benign p2p_gw_was_cap:demo marker');
      assert.equal(guestUx.anySecretInStorage, false, 'sessionStorage must never store capability tokens or secrets');

      const isCapFrame = (u) => u.startsWith(capOrigin) && !u.includes('/__p2p_gw__/');
      const capResults = await waitFor(
        () => capTab.evalInChildFrame(isCapFrame, `(async () => {
          const getOk = await fetch('/public/ok').then(async r => ({ s: r.status, t: await r.text() }));
          const postBlocked = await fetch('/public/ok', { method: 'POST' }).then(r => r.status);
          const secretBlocked = await fetch('/secret').then(r => r.status);
          return { getOk, postBlocked, secretBlocked };
        })()`),
        15_000,
        'capability scope checks'
      );
      assert.equal(capResults.getOk.s, 200);
      assert.equal(capResults.getOk.t, 'public:GET');
      assert.equal(capResults.postBlocked, 403);
      assert.equal(capResults.secretBlocked, 403);

      // 5B. Live Capability Revocation -> active visitor session MUST fail immediately (L-11: no catch-all swallow)!
      await waitFor(() => ownerTab.eval(`Boolean(document.querySelector('.p2p-cap-row .p2p-btn-danger'))`), 5_000, 'Revoke button');
      await ownerTab.eval(`document.querySelector('.p2p-cap-row .p2p-btn-danger').click()`);
      await waitFor(() => ownerTab.eval(`Boolean(document.querySelector('.p2p-cap-row .p2p-badge-muted'))`), 8_000, 'Revoked badge');

      const revokedOutcome = await waitFor(
        async () => {
          const probe = await capTab.evalInChildFrame(
            isCapFrame,
            `fetch('/public/ok?after=revoke').then(r => ({ kind: 'http', status: r.status })).catch(e => ({ kind: 'network-error', msg: String(e) }))`
          );
          if (probe && probe.kind === 'http' && (probe.status === 403 || probe.status === 502 || probe.status === 503)) {
            return probe;
          }
          if (probe && probe.kind === 'network-error') {
            return probe;
          }
          return null;
        },
        10_000,
        'live capability revocation enforcement'
      );
      assert.ok(
        revokedOutcome && (revokedOutcome.kind === 'network-error' || [403, 502, 503].includes(revokedOutcome.status)),
        `Revoked capability MUST return 403/502/503 or reset stream, got ${JSON.stringify(revokedOutcome)}`
      );
      // TD-UX-01 live Chrome CDP check: F5 reload on cap=-scrubbed tab renders emphasized share-link hint in Auth modal.
      await capTab.reload();
      const capReloadHint = await waitFor(
        () => capTab.eval(`(() => {
          const el = document.querySelector('.p2p-modal-hint.p2p-modal-hint-emphasized');
          return el && el.style.display !== 'none' ? (el.textContent || '') : null;
        })()`),
        15_000,
        'emphasized cap= reload hint in Auth modal after F5'
      );
      assert.ok(capReloadHint && capReloadHint.length > 10, 'expected non-empty emphasized F5 cap= hint');
      assert.deepEqual(capTab.getGatewayErrors(), []);
      assert.deepEqual(capTab.getExceptions(), []);
      await capTab.close();

      // 5C. Agent Restart Persistence: restart Agent with same -state-file -> revoked token stays permanently rejected.
      await agentProc.stop();
      agentProc = startDemoAgent(keyPath1);
      await waitFor(() => agentProc.getLogs().includes('msg="Agent registered" component=agent node=demo'), 10_000, 'restarted s5 demo reg');

      const capTabAfterRestart = await openPageTab(chrome.client, `${shareLink}&path=%2Fpublic%2Fok`);
      const restartErrorShown = await waitFor(
        () => capTabAfterRestart.eval(`(() => {
          const overlay = document.getElementById('stageOverlay');
          if (!overlay || getComputedStyle(overlay).display === 'none') return null;
          const title = document.getElementById('stageTitle')?.textContent || '';
          const desc = document.getElementById('stageDesc')?.textContent || '';
          const txt = title + ' ' + desc;
          if (!/revok|denied|auth|failed|reject|403|error|撤销|拒绝|失败|错误/i.test(txt)) return null;
          const banner = document.getElementById('statusBanner');
          const bannerHidden = !banner || getComputedStyle(banner).display === 'none';
          return { txt, bannerHidden };
        })()`),
        15_000,
        'revoked token rejection stageOverlay card after Agent restart'
      );
      assert.ok(restartErrorShown, 'Revoked capability must stay rejected after Agent restart');
      assert.equal(
        restartErrorShown.bannerHidden,
        true,
        'BB-006: floating #statusBanner MUST stay hidden while #stageOverlay revoked card is visible'
      );
      assert.equal(
        await capTabAfterRestart.eval(`Boolean(document.querySelector('iframe.p2p-app-frame'))`),
        false,
        'Revoked capability MUST NOT mount appFrame after Agent restart'
      );
      await capTabAfterRestart.close();

      // 5D. Ed25519 TOFU Key Rotation Red-Screen Hard Block
      await agentProc.stop();
      agentProc = startDemoAgent(keyPath2, ['-force-rekey']);
      await waitFor(() => agentProc.getLogs().includes('msg="Agent registered" component=agent node=demo'), 10_000, 'rekeyed demo reg');

      await ownerTab.reload();
      const tofuBlocked = await waitFor(
        () => ownerTab.eval(`Boolean(document.querySelector('.p2p-modal-card-danger'))`),
        15_000,
        'TOFU key mismatch red-screen modal'
      );
      assert.equal(tofuBlocked, true);
      assert.equal(await ownerTab.eval(`Boolean(document.querySelector('iframe.p2p-app-frame'))`), false);
      assert.deepEqual(ownerTab.getGatewayErrors(), []);
      assert.deepEqual(ownerTab.getExceptions(), []);
      await ownerTab.close();

      // 5E. StaticFS os.Root Hardening: %, .env 404, 1-hop & 2-hop symlink 404, extensionless HTML CSP: sandbox
      const staticTab = await openPageTab(chrome.client, `${portalOrigin}/#staticnode`);
      const staticSbxSrc = await waitFor(
        () => staticTab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
        15_000,
        'staticnode appFrame'
      );
      const staticOrigin = new URL(staticSbxSrc).origin;
      const isStaticApp = (u) => u.startsWith(staticOrigin) && !u.includes('/__p2p_gw__/');

      const idxResp = await waitFor(
        () => staticTab.getCapturedResponses().find((r) => r.url === `${staticOrigin}/`),
        15_000,
        'staticnode / response'
      );
      assert.equal(idxResp.status, 200);
      assert.match(idxResp.headers['content-security-policy'] || '', /\bsandbox\b/i);

      const staticDom = await waitFor(
        () => staticTab.evalInChildFrame(isStaticApp, `({ h1: document.getElementById('static-h1')?.textContent || '', inlineRan: Boolean(window.__INLINE_RAN__) })`),
        15_000,
        'staticnode index.html DOM'
      );
      assert.equal(staticDom.h1, 'STATIC-OK');
      assert.equal(staticDom.inlineRan, false, 'CSP: sandbox MUST block inline script');

      const navStatic = async (reqPath) => {
        const targetUrl = `${staticOrigin}${reqPath}`;
        staticTab.clearCapturedResponses();
        await staticTab.eval(`document.querySelector('iframe.p2p-app-frame').src = ${JSON.stringify(targetUrl)};`);
        return waitFor(
          () => staticTab.getCapturedResponses().find((r) => r.url === targetUrl),
          10_000,
          `staticnode ${reqPath}`
        );
      };

      const pctResp = await navStatic('/100%25_report.txt');
      assert.equal(pctResp.status, 200);
      const pctText = await waitFor(
        () => staticTab.evalInChildFrame((u) => u === `${staticOrigin}/100%25_report.txt`, `(document.body?.textContent || '').trim()`),
        10_000,
        'staticnode % file body'
      );
      assert.equal(pctText, 'percent-file-ok');
      assert.equal((await navStatic('/.env')).status, 404);
      assert.equal((await navStatic('/readme')).status, 404);
      assert.equal((await navStatic('/hop1')).status, 404);
      const payloadResp = await navStatic('/payload');
      assert.equal(payloadResp.status, 200);
      assert.match(payloadResp.headers['content-security-policy'] || '', /\bsandbox\b/i);

      // P1-25: Reloading Portal on `-dir` MUST prune the previous dead session so opaque-origin
      // link navigation (`<a href="/sub.html">`) continues returning 200 (never 403)!
      await staticTab.reload();
      await waitFor(
        () => staticTab.evalInChildFrame((u) => u === `${staticOrigin}/`, `document.getElementById('static-h1')?.textContent === 'STATIC-OK'`),
        20_000,
        'staticnode index.html after Portal reload'
      );
      staticTab.clearCapturedResponses();
      await staticTab.evalInChildFrame(isStaticApp, `document.getElementById('sub-link').click()`);
      const subResp = await waitFor(
        () => staticTab.getCapturedResponses().find((r) => r.url === `${staticOrigin}/sub.html`),
        10_000,
        'staticnode /sub.html after reload'
      );
      assert.equal(subResp.status, 200, 'P1-25: -dir link navigation after Portal reload must return 200');
      const subH1 = await waitFor(
        () => staticTab.evalInChildFrame((u) => u === `${staticOrigin}/sub.html`, `document.getElementById('sub-h1')?.textContent || ''`),
        10_000,
        'staticnode /sub.html DOM'
      );
      assert.equal(subH1, 'SUB-OK', 'P1-25: -dir linked page must render cleanly after Portal reload');

      assert.deepEqual(staticTab.getGatewayErrors(), []);
      assert.deepEqual(staticTab.getExceptions(), []);
      await staticTab.close();

      // 5F. Single-File Mode (`-file`): serves exact file with CSP: sandbox and rejects other paths with 404
      const fileTab = await openPageTab(chrome.client, `${portalOrigin}/#filenode`);
      const fileSbxSrc = await waitFor(
        () => fileTab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
        15_000,
        'filenode appFrame'
      );
      const fileOrigin = new URL(fileSbxSrc).origin;
      const fileResp = await waitFor(
        () => fileTab.getCapturedResponses().find((r) => r.url === `${fileOrigin}/`),
        15_000,
        'filenode / response'
      );
      assert.equal(fileResp.status, 200);
      assert.match(fileResp.headers['content-security-policy'] || '', /\bsandbox\b/i);
      const fileBody = await waitFor(
        () => fileTab.evalInChildFrame((u) => u === `${fileOrigin}/`, `(document.body?.textContent || '').trim()`),
        10_000,
        'filenode body'
      );
      assert.equal(fileBody, 'percent-file-ok');
      assert.deepEqual(fileTab.getGatewayErrors(), []);
      assert.deepEqual(fileTab.getExceptions(), []);
      await fileTab.close();
    } finally {
      if (chrome) await chrome.close();
      if (agentProc) await agentProc.stop();
      if (staticAgentProc) await staticAgentProc.stop();
      if (singleFileAgentProc) await singleFileAgentProc.stop();
      await signalProc.stop();
      await backend.close();
    }
  });

  // ============================================================================
  // Suite 11: Round 6 Black-Box Audit Regressions
  // Verifies:
  //  - Ticket 1: On-demand Cross-Origin Isolation (SharedArrayBuffer + Atomics +
  //    blob: & URL Workers) with Agent `-cross-origin-isolated` (single auth prompt),
  //    runtime auto-switch on Public nodes, and one-click Portal banner on Auth nodes;
  //  - Ticket 2: 100 visible Set-Cookie deltas in a single response;
  //  - Ticket 3: Mid-transfer static file truncate rejects fetch() instead of silent short read;
  //  - Ticket 5: Value-less HttpOnly guard sync (zero JS phantom, zero cookieStore onchange,
  //    boot.js rejects fetch() with 403);
  //  - Ticket 6: RFC 6265bis 4096-byte name+value single-cookie cap;
  //  - Ticket 7: Differentiated HTTP 502 header-limit messages ((64 KiB) vs (1024 headers)).
  // ============================================================================
  test('V8 Suite 11: Round 6 COI/SharedArrayBuffer, 100-Cookie Delta, Static Truncate, HttpOnly Zero-Phantom & 4096B Cap', async () => {
    const sigPort = await getFreePort();
    const coiBackendPort = await getFreePort();
    const cookieBackendPort = await getFreePort();
    const chromeProfile = path.join(workDir, 'suite11-profile');
    fs.mkdirSync(chromeProfile, { recursive: true });

    // 1. COI upstream backend (COOP: same-origin + COEP: require-corp).
    const coiSockets = new Set();
    const coiBackend = http.createServer((req, res) => {
      const rawUrl = req.url || '/';
      if (rawUrl === '/') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cross-Origin-Opener-Policy': 'same-origin',
          'Cross-Origin-Embedder-Policy': 'require-corp',
        });
        res.end(
          '<!doctype html><html><head><meta charset="utf-8"><title>COI App</title></head>' +
            '<body><h1 id="coi-h1">COI APP READY</h1></body></html>'
        );
        return;
      }
      if (rawUrl === '/coi-worker.js') {
        // Deliberately omit COEP header on worker script to verify SW injects COEP: require-corp in COI mode.
        res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
        res.end(
          'self.onmessage = (e) => { const view = new Int32Array(e.data); Atomics.store(view, 0, 99); self.postMessage({ coi: self.crossOriginIsolated, val: Atomics.load(view, 0) }); };'
        );
        return;
      }
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('NOT-FOUND');
    });
    coiBackend.on('connection', (s) => {
      coiSockets.add(s);
      s.once('close', () => coiSockets.delete(s));
    });
    await new Promise((resolve) => coiBackend.listen(coiBackendPort, '127.0.0.1', resolve));

    // 2. Cookie & Header lab backend (Tickets 2, 5, 6, 7).
    const cookieSockets = new Set();
    const cookieBackend = http.createServer((req, res) => {
      const u = new URL(req.url || '/', 'http://127.0.0.1');
      if (u.pathname === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(
          '<!doctype html><html><head><meta charset="utf-8"><title>Cookie Lab</title></head>' +
            '<body><h1 id="ck-h1">COOKIE LAB READY</h1></body></html>'
        );
        return;
      }
      if (u.pathname === '/cookies-100') {
        const hdrs = [['Content-Type', 'text/plain']];
        for (let i = 0; i < 100; i++) {
          hdrs.push(['Set-Cookie', `c${String(i).padStart(3, '0')}=v${String(i).padStart(3, '0')}; Path=/`]);
        }
        res.writeHead(200, hdrs);
        res.end('cookies-100-ok');
        return;
      }
      if (u.pathname === '/set-ho') {
        res.writeHead(200, {
          'Content-Type': 'text/plain',
          'Set-Cookie': 'sid=secret_v1; Path=/; HttpOnly',
        });
        res.end('ho-set');
        return;
      }
      if (u.pathname === '/del-ho') {
        res.writeHead(200, {
          'Content-Type': 'text/plain',
          'Set-Cookie': 'sid=; Path=/; Max-Age=0; HttpOnly',
        });
        res.end('ho-del');
        return;
      }
      if (u.pathname === '/cookie-size') {
        const n = Number(u.searchParams.get('n') || '0');
        res.writeHead(200, {
          'Content-Type': 'text/plain',
          'Set-Cookie': `sz=${'a'.repeat(n)}; Path=/`,
        });
        res.end(`set-${n}`);
        return;
      }
      if (u.pathname === '/echo-cookie') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ cookie: req.headers.cookie || '' }));
        return;
      }
      if (u.pathname === '/hdr-64k') {
        const hdrs = [['Content-Type', 'text/plain']];
        const v = 'x'.repeat(200);
        for (let i = 0; i < 400; i++) hdrs.push([`X-Big-${i}`, v]);
        res.writeHead(200, hdrs);
        res.end('hdr-64k');
        return;
      }
      if (u.pathname === '/hdr-1030') {
        const hdrs = [['Content-Type', 'text/plain']];
        for (let i = 0; i < 1030; i++) hdrs.push([`X-Cnt-${i}`, '1']);
        res.writeHead(200, hdrs);
        res.end('hdr-1030');
        return;
      }
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('NOT-FOUND');
    });
    cookieBackend.on('connection', (s) => {
      cookieSockets.add(s);
      s.once('close', () => cookieSockets.delete(s));
    });
    await new Promise((resolve) => cookieBackend.listen(cookieBackendPort, '127.0.0.1', resolve));

    // 3. Static dir for mid-transfer truncate test (Ticket 3).
    const truncDir = path.join(workDir, 'suite11-trunc');
    fs.mkdirSync(truncDir, { recursive: true });
    fs.writeFileSync(
      path.join(truncDir, 'index.html'),
      '<!doctype html><html><head><meta charset="utf-8"><title>Trunc Lab</title></head><body><h1 id="tr-h1">TRUNC LAB READY</h1></body></html>'
    );
    const bigBinPath = path.join(truncDir, 'big.bin');
    const bigBinSize = 8 * 1024 * 1024; // 8 MiB
    fs.writeFileSync(bigBinPath, Buffer.alloc(bigBinSize, 0x5a));

    const sigSecret = 's11-secret-16bytes-ok';
    const portalOrigin = `http://localhost:${sigPort}`;
    const signalProc = spawnLoggedProcess(signalBin, [
      '-addr', `127.0.0.1:${sigPort}`,
      '-dev',
      '-signal-secret', sigSecret,
    ]);
    const agents = [];
    let chrome = null;
    try {
      await waitFor(async () => {
        const r = await fetch(`${portalOrigin}/healthz`);
        await r.body?.cancel();
        return r.ok;
      }, 10_000, 'suite11 signal /healthz');

      const startAgent = async (nodeId, extraArgs) => {
        const proc = spawnLoggedProcess(agentBin, [
          '-id', nodeId,
          '-signal', `ws://127.0.0.1:${sigPort}/ws`,
          '-signal-secret', sigSecret,
          '-identity-key', path.join(workDir, `${nodeId}.key`),
          '-ice-mdns=false',
          '-stun-servers', 'none',
          ...extraArgs,
        ]);
        agents.push(proc);
        await waitFor(() => proc.getLogs().includes(`msg="Agent registered" component=agent node=${nodeId}`), 10_000, `${nodeId} reg`);
        return proc;
      };

      await startAgent('r6-coi-auth', [
        '-access-secret', 's11-coi-pass',
        '-target', `http://127.0.0.1:${coiBackendPort}`,
        '-cross-origin-isolated',
      ]);
      await startAgent('r6-coi-public', [
        '-allow-public',
        '-target', `http://127.0.0.1:${coiBackendPort}`,
      ]);
      await startAgent('r6-coi-banner', [
        '-access-secret', 's11-banner-pass',
        '-target', `http://127.0.0.1:${coiBackendPort}`,
      ]);
      await startAgent('r6-cookies', [
        '-allow-public',
        '-target', `http://127.0.0.1:${cookieBackendPort}`,
      ]);
      await startAgent('r6-trunc', [
        '-allow-public',
        '-dir', truncDir,
        '-file-inline-active',
      ]);

      chrome = await launchHeadlessChrome(chromeProfile, ['--host-resolver-rules=MAP *.localhost 127.0.0.1']);
      const isS11Frame = (u) => u.includes('.localhost:') && !u.includes('/__p2p_gw__/');

      // --- 11A. Ticket 1 (Opt-in `-cross-origin-isolated` + Password Auth: single prompt, full COI + SAB + Workers) ---
      {
        const tab = await openPageTab(chrome.client, `${portalOrigin}/#r6-coi-auth`);
        // Portal MUST redirect to /?coi=1 BEFORE showing the password modal!
        await waitFor(
          () => tab.eval(`location.search.includes('coi=1') && Boolean(document.querySelector('.p2p-modal-form input[type="password"]'))`).catch(() => false),
          15_000,
          'Ticket 1: Portal must switch to ?coi=1 before password prompt'
        );
        assert.equal(await tab.eval('self.crossOriginIsolated'), true, 'Portal top-level must be crossOriginIsolated');
        await submitOwnerPassword(tab, 's11-coi-pass');
        await waitFor(
          () => tab.evalInChildFrame(isS11Frame, `document.getElementById('coi-h1')?.textContent === 'COI APP READY'`).catch(() => false),
          20_000,
          'Ticket 1: COI auth appFrame READY'
        );
        const coiRes = await tab.evalInChildFrame(
          isS11Frame,
          `(async () => {
            const isCoi = self.crossOriginIsolated;
            const sab = new SharedArrayBuffer(16);
            const arr = new Int32Array(sab);
            Atomics.store(arr, 0, 7);
            const blobUrl = URL.createObjectURL(new Blob([
              'self.onmessage = (e) => { const v = new Int32Array(e.data); Atomics.store(v, 0, 42); self.postMessage({ coi: self.crossOriginIsolated, val: Atomics.load(v, 0) }); };'
            ], { type: 'application/javascript' }));
            const blobWorkerRes = await new Promise((resolve, reject) => {
              const w = new Worker(blobUrl);
              w.onmessage = (ev) => { w.terminate(); URL.revokeObjectURL(blobUrl); resolve(ev.data); };
              w.onerror = (err) => { w.terminate(); reject(new Error(err.message || 'blob worker err')); };
              w.postMessage(sab);
            });
            const urlWorkerRes = await new Promise((resolve, reject) => {
              const w = new Worker('/coi-worker.js');
              w.onmessage = (ev) => { w.terminate(); resolve(ev.data); };
              w.onerror = (err) => { w.terminate(); reject(new Error(err.message || 'url worker err')); };
              w.postMessage(sab);
            });
            return { isCoi, blobWorkerRes, urlWorkerRes, finalVal: Atomics.load(arr, 0) };
          })()`,
          15_000
        );
        assert.equal(coiRes.isCoi, true, 'Ticket 1: appFrame must have self.crossOriginIsolated === true');
        assert.deepEqual(coiRes.blobWorkerRes, { coi: true, val: 42 });
        assert.deepEqual(coiRes.urlWorkerRes, { coi: true, val: 99 });
        assert.equal(coiRes.finalVal, 99);
        assert.deepEqual(tab.getGatewayErrors(), []);
        assert.deepEqual(tab.getExceptions(), []);
        await tab.close();
      }

      // --- 11B. Ticket 1 (Runtime detection WITHOUT `-cross-origin-isolated`: Public auto-switch + Auth banner) ---
      {
        const pubTab = await openPageTab(chrome.client, `${portalOrigin}/#r6-coi-public`);
        await waitFor(
          () =>
            pubTab
              .evalInChildFrame(
                isS11Frame,
                `document.getElementById('coi-h1')?.textContent === 'COI APP READY' && self.crossOriginIsolated === true`
              )
              .catch(() => false),
          25_000,
          'Ticket 1: Public node without flag must auto-switch to ?coi=1 and reach crossOriginIsolated === true'
        );
        assert.equal(await pubTab.eval(`location.search.includes('coi=1') && self.crossOriginIsolated === true`), true);
        await pubTab.close();

        const bannerTab = await openPageTab(chrome.client, `${portalOrigin}/#r6-coi-banner`);
        await submitOwnerPassword(bannerTab, 's11-banner-pass');
        await waitFor(
          () => bannerTab.eval(`Boolean(document.getElementById('coiSwitchBtn'))`).catch(() => false),
          20_000,
          'Ticket 1: Auth node without flag must show #coiSwitchBtn banner'
        );
        assert.equal(await bannerTab.eval('self.crossOriginIsolated'), false, 'Default Portal stays non-COI before opt-in');
        await bannerTab.eval(`document.getElementById('coiSwitchBtn').click()`);
        await waitFor(
          () => bannerTab.eval(`location.search.includes('coi=1') && Boolean(document.querySelector('.p2p-modal-form input[type="password"]'))`).catch(() => false),
          15_000,
          'Ticket 1: Clicking #coiSwitchBtn must switch to ?coi=1 and re-prompt cleanly'
        );
        await submitOwnerPassword(bannerTab, 's11-banner-pass');
        await waitFor(
          () =>
            bannerTab
              .evalInChildFrame(
                isS11Frame,
                `document.getElementById('coi-h1')?.textContent === 'COI APP READY' && self.crossOriginIsolated === true`
              )
              .catch(() => false),
          20_000,
          'Ticket 1: After banner switch, appFrame must achieve crossOriginIsolated === true'
        );
        await bannerTab.close();
      }

      // --- 11C. Tickets 2, 5, 6, 7 (100 cookies, HttpOnly zero-phantom, 4096B cap, boot.js 403, differentiated 502) ---
      {
        const ckTab = await openPageTab(chrome.client, `${portalOrigin}/#r6-cookies`);
        await waitFor(
          () => ckTab.evalInChildFrame(isS11Frame, `document.getElementById('ck-h1')?.textContent === 'COOKIE LAB READY'`).catch(() => false),
          20_000,
          'Suite 11 cookie lab READY'
        );
        const ckRes = await ckTab.evalInChildFrame(
          isS11Frame,
          `(async () => {
            // Ticket 5 hardening: fetch('/__p2p_gw__/boot.js') must return 403.
            const bootFetchStatus = (await fetch('/__p2p_gw__/boot.js')).status;

            // Ticket 5: HttpOnly zero-phantom check.
            await fetch('/set-ho');
            const csChanges = [];
            const onChange = (ev) => csChanges.push({ changed: ev.changed.map(c => c.name), deleted: ev.deleted.map(c => c.name) });
            cookieStore.addEventListener('change', onChange);
            document.cookie = 'sid=phantom; path=/';
            const syncDocCookieAfterPhantom = document.cookie;
            await cookieStore.set('sid', 'phantom_cs');
            const csGetSid = await cookieStore.get('sid');
            const echoWhileHo = (await fetch('/echo-cookie').then(r => r.json())).cookie;

            // Delete HttpOnly sid -> JS can now set sid normally.
            await fetch('/del-ho');
            document.cookie = 'sid=now_vis; path=/';
            const docCookieAfterDel = document.cookie;
            const echoAfterDel = (await fetch('/echo-cookie').then(r => r.json())).cookie;
            document.cookie = 'sid=; path=/; Max-Age=0';
            cookieStore.removeEventListener('change', onChange);

            // Ticket 6: 4090 accepted (len=4092 <= 4096); 4096 (len=4098 > 4096) & 5000 rejected.
            await fetch('/cookie-size?n=4090');
            const has4090 = document.cookie.includes('sz=' + 'a'.repeat(4090));
            document.cookie = 'sz=; path=/; Max-Age=0';
            await fetch('/cookie-size?n=4096');
            const has4096 = document.cookie.includes('sz=');
            await fetch('/cookie-size?n=5000');
            const has5000 = document.cookie.includes('sz=');
            const echoAfterOversize = (await fetch('/echo-cookie').then(r => r.json())).cookie;

            // Ticket 2: 100 visible Set-Cookie headers in a single response.
            await fetch('/cookies-100');
            const pairs100 = document.cookie.split(';').map(s => s.trim()).filter(Boolean);
            const echo100 = (await fetch('/echo-cookie').then(r => r.json())).cookie;

            // Ticket 7: Differentiated 502 error messages.
            const r64k = await fetch('/hdr-64k');
            const b64k = await r64k.text();
            const r1030 = await fetch('/hdr-1030');
            const b1030 = await r1030.text();

            return {
              bootFetchStatus,
              syncDocCookieAfterPhantom,
              csGetSid,
              csChanges,
              echoWhileHo,
              docCookieAfterDel,
              echoAfterDel,
              has4090,
              has4096,
              has5000,
              echoAfterOversize,
              docCookieCount100: pairs100.length,
              hasC000: pairs100.includes('c000=v000'),
              hasC099: pairs100.includes('c099=v099'),
              echoHasC099: echo100.includes('c099=v099'),
              s64k: r64k.status,
              b64k,
              s1030: r1030.status,
              b1030,
            };
          })()`,
          25_000
        );

        assert.equal(ckRes.bootFetchStatus, 403, 'Ticket 5 hardening: fetch(/__p2p_gw__/boot.js) must return 403');
        assert.equal(ckRes.syncDocCookieAfterPhantom.includes('sid='), false, 'Ticket 5: synchronous document.cookie must have zero phantom entry');
        assert.equal(ckRes.csGetSid, null, 'Ticket 5: cookieStore.get(sid) must stay null');
        assert.equal(ckRes.echoWhileHo.includes('sid=secret_v1'), true, 'Ticket 5: upstream must still receive HttpOnly sid=secret_v1');
        assert.equal(ckRes.echoWhileHo.includes('phantom'), false);
        assert.ok(ckRes.docCookieAfterDel.includes('sid=now_vis'), 'Ticket 5: after HttpOnly delete, JS can set sid');
        assert.ok(ckRes.echoAfterDel.includes('sid=now_vis'));

        assert.equal(ckRes.has4090, true, 'Ticket 6: sz=<4090B> must be accepted');
        assert.equal(ckRes.has4096, false, 'Ticket 6: sz=<4096B> (4098B total) must be rejected');
        assert.equal(ckRes.has5000, false, 'Ticket 6: sz=<5000B> must be rejected');
        assert.equal(ckRes.echoAfterOversize.includes('sz='), false);

        assert.equal(ckRes.docCookieCount100, 100, `Ticket 2: expected all 100 cookies visible in document.cookie, got ${ckRes.docCookieCount100}`);
        assert.equal(ckRes.hasC000, true);
        assert.equal(ckRes.hasC099, true);
        assert.equal(ckRes.echoHasC099, true);

        assert.equal(ckRes.s64k, 502);
        assert.ok(ckRes.b64k.includes('(64 KiB)'), `Ticket 7: expected (64 KiB) in 502 body, got ${ckRes.b64k}`);
        assert.equal(ckRes.s1030, 502);
        assert.ok(ckRes.b1030.includes('(1024 headers)'), `Ticket 7: expected (1024 headers) in 502 body, got ${ckRes.b1030}`);

        assert.deepEqual(
          ckTab.getGatewayErrors().filter((e) => !(e.url.endsWith('/__p2p_gw__/boot.js') && e.status === 403)),
          []
        );
        assert.deepEqual(ckTab.getExceptions(), []);
        await ckTab.close();
      }

      // --- 11D. Ticket 3 (Deterministic mid-transfer static file truncate rejects fetch() instead of silent short read) ---
      {
        const trTab = await openPageTab(chrome.client, `${portalOrigin}/#r6-trunc`);
        await waitFor(
          () => trTab.evalInChildFrame(isS11Frame, `document.getElementById('tr-h1')?.textContent === 'TRUNC LAB READY'`).catch(() => false),
          20_000,
          'Suite 11 trunc lab READY'
        );
        await trTab.evalInChildFrame(
          isS11Frame,
          `(() => {
            window.__truncReady = false;
            window.__truncDone = (async () => {
              const resp = await fetch('/big.bin', { headers: { Range: 'bytes=0-${bigBinSize - 1}' } });
              if (resp.status !== 206) return { rejected: false, badStatus: resp.status };
              const reader = resp.body.getReader();
              const first = await reader.read();
              let total = first.value ? first.value.byteLength : 0;
              const gate = new Promise((resolve) => { window.__resumeTrunc = resolve; });
              window.__truncReady = true;
              await gate;
              while (true) {
                const next = await reader.read();
                if (next.done) return { rejected: false, total };
                total += next.value.byteLength;
              }
            })().catch((e) => ({ rejected: true, err: String(e) }));
            return true;
          })()`
        );
        await waitFor(
          () => trTab.evalInChildFrame(isS11Frame, `window.__truncReady === true`).catch(() => false),
          10_000,
          'Ticket 3: initial chunk read before truncate'
        );
        // Deterministically truncate backing file to 64 KiB while stream is paused on backpressure!
        fs.truncateSync(bigBinPath, 65536);
        const truncResult = await trTab.evalInChildFrame(
          isS11Frame,
          `(async () => { window.__resumeTrunc(); return await window.__truncDone; })()`,
          15_000
        );
        assert.equal(
          truncResult.rejected,
          true,
          `Ticket 3: mid-transfer truncated static response MUST reject fetch stream, got ${JSON.stringify(truncResult)}`
        );
        await trTab.close();
      }
    } finally {
      if (chrome) await chrome.close();
      for (const a of agents) await a.stop();
      if (signalProc) await signalProc.stop();
      for (const s of coiSockets) s.destroy();
      for (const s of cookieSockets) s.destroy();
      coiBackend.closeAllConnections?.();
      cookieBackend.closeAllConnections?.();
      await Promise.all([
        new Promise((resolve) => coiBackend.close(resolve)),
        new Promise((resolve) => cookieBackend.close(resolve)),
      ]);
    }
  });
}
