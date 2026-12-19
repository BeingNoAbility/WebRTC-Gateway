import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import zlib from 'node:zlib';
import { getFreePort, launchHeadlessChrome, openPageTab, spawnLoggedProcess, waitFor } from '../cdp_harness.mjs';
import { chromeHttpsArgs as buildChromeHttpsArgs, clickChildFrameElement, encodeServerWsClose, encodeServerWsFrame, httpsGet, startLoopbackConnectProxy, submitOwnerPassword } from '../e2e_fixtures.mjs';

export function registerWebCompatSuites(ctx) {
  const { workDir, signalBin, agentBin, tlsCert } = ctx;
  const chromeHttpsArgs = () => buildChromeHttpsArgs(tlsCert);
  // ============================================================================
  // Suite 8: Black-Box Exploratory Regressions (Pre-compressed br/deflate,
  //          blob Workers & srcdoc, Same-Origin Child Iframes, window.cookieStore,
  //          Streaming <a download> Zero-Signal-Leak & Protocol-Relative URLs)
  // ============================================================================
  test('V7 Suite 8: Non-Negotiated br/deflate, Blob Workers/srcdoc, Child Iframes, CookieStore, <a download> & Protocol-Relative URLs', async () => {
    const sigPort = await getFreePort();
    const backendPort = await getFreePort();
    const chromeProfile = path.join(workDir, 'suite8-profile');
    const dlDir = path.join(workDir, 'suite8-downloads');
    fs.mkdirSync(chromeProfile, { recursive: true });
    fs.mkdirSync(dlDir, { recursive: true });

    const brIndexPlain = `<!DOCTYPE html><html><head><title>precompressed-br</title></head><body><h1 id="br-h1">PRECOMPRESSED BR OK</h1><script src="/br-app.js"></script></body></html>`;
    const brJsPlain = `window.BR_JS_OK = 'PRECOMPRESSED-BR-JS-EXECUTED';`;
    const deflatePlain = `<!DOCTYPE html><html><head><title>precompressed-deflate</title></head><body><h1 id="def-h1">PRECOMPRESSED DEFLATE OK</h1></body></html>`;
    const brIndexBuf = zlib.brotliCompressSync(Buffer.from(brIndexPlain, 'utf8'));
    const brJsBuf = zlib.brotliCompressSync(Buffer.from(brJsPlain, 'utf8'));
    const deflateBuf = zlib.deflateSync(Buffer.from(deflatePlain, 'utf8'));

    const labBackend = http.createServer((req, res) => {
      const u = new URL(req.url || '/', 'http://127.0.0.1');
      if (u.pathname === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!DOCTYPE html><html><head><title>suite8-lab</title></head><body>
          <h1 id="s8-h1">SUITE8 READY</h1>
          <iframe id="pre" src="/inner.html"></iframe>
          <iframe id="tgt" name="tgt"></iframe>
          <iframe id="postTgt" name="postTgt"></iframe>
          <a id="lnkTgt" href="/target.html" target="tgt">go-tgt</a>
          <a id="dlAnchor" href="/dl-attachment" download style="display:block;width:200px;height:40px">DL</a>
          <form id="postForm" method="POST" action="/target-post" target="postTgt"><input name="v" value="42"></form>
          <form id="blockedForm" method="POST" action="/target-post" target="postTgt"><input name="v" value="blocked"></form>
        </body></html>`);
        return;
      }
      if (u.pathname === '/inner.html' || u.pathname === '/target.html') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!DOCTYPE html><html><body><h1 id="h">INNER ${u.pathname}</h1><script>fetch('/api/echo').then(r=>r.json()).then(d=>{document.getElementById('h').dataset.status=d.ok?'200':'err';});</script></body></html>`);
        return;
      }
      if (u.pathname === '/target-post' && req.method === 'POST') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          res.end(`<!DOCTYPE html><html><body><div id="posted">${Buffer.concat(chunks).toString('utf8')}</div></body></html>`);
        });
        return;
      }
      if (u.pathname === '/br-page') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Encoding': 'br',
          'Content-Length': String(brIndexBuf.length),
          'Cache-Control': 'no-transform',
        });
        res.end(brIndexBuf);
        return;
      }
      if (u.pathname === '/br-app.js') {
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Content-Encoding': 'br',
          'Content-Length': String(brJsBuf.length),
          'Cache-Control': 'no-transform',
        });
        res.end(brJsBuf);
        return;
      }
      if (u.pathname === '/deflate-page') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Encoding': 'deflate',
          'Content-Length': String(deflateBuf.length),
        });
        res.end(deflateBuf);
        return;
      }
      if (u.pathname === '/api/echo') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, cookie: req.headers.cookie || '' }));
        return;
      }
      if (u.pathname === '/dl-attachment') {
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Disposition': 'attachment; filename="fallback.bin"; filename*=UTF-8\'\'%E4%B8%AD%E6%96%87%E6%96%87%E4%BB%B6.bin',
          'Content-Length': '4',
        });
        res.end(Buffer.from('DATA'));
        return;
      }
      if (u.pathname === '/dl-inline') {
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8', 'Content-Length': '6' });
        res.end('EXPORT');
        return;
      }
      res.writeHead(404);
      res.end('nf');
    });
    await new Promise((resolve) => labBackend.listen(backendPort, '127.0.0.1', resolve));

    const sigSecret = 's8-secret-16bytes-ok';
    const portalOrigin = `https://portal.example.com:${sigPort}`;
    const connectProxy = await startLoopbackConnectProxy();
    const signalProc = spawnLoggedProcess(signalBin, [
      '-addr', `127.0.0.1:${sigPort}`,
      '-portal-origin', portalOrigin,
      '-sandbox-origin', `https://*.sandbox.example.net:${sigPort}`,
      '-tls-cert', tlsCert.certPath,
      '-tls-key', tlsCert.keyPath,
      '-signal-secret', sigSecret,
    ]);

    let agentProc = null;
    let chrome = null;
    try {
      await waitFor(
        async () => (await httpsGet(`${portalOrigin}/healthz`, tlsCert.certPem, 'portal.example.com')).status === 200,
        10_000,
        'suite8 signal /healthz'
      );
      agentProc = spawnLoggedProcess(
        agentBin,
        [
          '-id', 'suite8',
          '-signal', `wss://portal.example.com:${sigPort}/ws`,
          '-signal-secret', sigSecret,
          '-access-secret', 's8-owner-pass',
          '-ephemeral-identity',
          '-target', `http://127.0.0.1:${backendPort}`,
          '-ice-mdns=false',
          '-stun-servers', 'none',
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
      await waitFor(() => agentProc.getLogs().includes('msg="Agent registered" component=agent node=suite8'), 10_000, 'suite8 agent reg');

      chrome = await launchHeadlessChrome(chromeProfile, chromeHttpsArgs());
      const dlEvents = [];
      chrome.client.on('Browser.downloadWillBegin', (p) => dlEvents.push({ ev: 'begin', ...p }));
      chrome.client.on('Browser.downloadProgress', (p) => dlEvents.push({ ev: 'prog', ...p }));
      await chrome.client.send('Browser.setDownloadBehavior', {
        behavior: 'allow',
        downloadPath: dlDir,
        eventsEnabled: true,
      });

      const tab = await openPageTab(chrome.client, `${portalOrigin}/#suite8`);
      await submitOwnerPassword(tab, 's8-owner-pass');
      const isS8Frame = (u) => u.includes('.sandbox.example.net') && !u.includes('/__p2p_gw__/') && !u.includes('/inner.html') && !u.includes('/target');
      await waitFor(
        () => tab.evalInChildFrame(isS8Frame, `document.getElementById('s8-h1')?.textContent === 'SUITE8 READY'`).catch(() => false),
        20_000,
        'suite8 root appFrame READY'
      );

      // 8A. Bug 3: Initial HTML child iframe + <a target="tgt"> + dynamic iframe + POST form target!
      await waitFor(
        () => tab.evalInChildFrame(
          isS8Frame,
          `(() => {
            const pre = document.getElementById('pre');
            return pre?.contentDocument?.getElementById('h')?.textContent === 'INNER /inner.html' &&
                   pre?.contentDocument?.getElementById('h')?.dataset?.status === '200';
          })()`
        ).catch(() => false),
        15_000,
        'initial HTML child iframe #pre loaded & fetched /api/echo'
      );
      await tab.evalInChildFrame(isS8Frame, `document.getElementById('lnkTgt').click()`);
      await waitFor(
        () => tab.evalInChildFrame(
          isS8Frame,
          `document.getElementById('tgt')?.contentDocument?.getElementById('h')?.textContent === 'INNER /target.html'`
        ).catch(() => false),
        15_000,
        '<a target="tgt"> child iframe loaded'
      );
      await tab.evalInChildFrame(isS8Frame, `(() => {
        const f = document.createElement('iframe');
        f.id = 'dyn';
        f.referrerPolicy = 'no-referrer';
        f.src = '/inner.html?dyn=1';
        document.body.appendChild(f);
      })()`);
      await waitFor(
        () => tab.evalInChildFrame(
          isS8Frame,
          `document.getElementById('dyn')?.contentDocument?.getElementById('h')?.textContent === 'INNER /inner.html'`
        ).catch(() => false),
        15_000,
        'dynamic no-referrer child iframe loaded'
      );
      // P2-5: Application submit handler calling preventDefault() MUST block submission without double-firing!
      const preventedRes = await tab.evalInChildFrame(isS8Frame, `(() => {
        let calls = 0;
        const bf = document.getElementById('blockedForm');
        bf.addEventListener('submit', (e) => { calls++; e.preventDefault(); });
        bf.requestSubmit();
        return { calls, tgtHref: document.getElementById('postTgt')?.contentWindow?.location?.href };
      })()`);
      assert.equal(preventedRes.calls, 1, 'P2-5: prevented form submit must fire app handler once');
      assert.equal(preventedRes.tgtHref, 'about:blank', 'P2-5: prevented form submit must NOT navigate target iframe');

      // Fresh unbound <iframe name="postTgt"> receiving POST form (exercises SW_EXPECT_CHILD_NAV + Origin check live!)
      await tab.evalInChildFrame(isS8Frame, `document.getElementById('postForm').requestSubmit()`);
      await waitFor(
        () => tab.evalInChildFrame(
          isS8Frame,
          `document.getElementById('postTgt')?.contentDocument?.getElementById('posted')?.textContent === 'v=42'`
        ).catch(() => false),
        15_000,
        'POST <form target="postTgt"> fresh unbound child iframe submitted'
      );

      // 8B. Bug 2 (blob classic/module Workers + srcdoc), Bug 4 (cookieStore), Obs 4.3a (protocol-relative URL)
      const subRes = await tab.evalInChildFrame(isS8Frame, `(async () => {
        const abs = new URL('/api/echo', location.origin).href;
        const runWorker = (src, opts) => new Promise((resolve) => {
          const w = new Worker(URL.createObjectURL(new Blob([src], { type: 'text/javascript' })), opts);
          const t = setTimeout(() => { w.terminate(); resolve({ timeout: true }); }, 10000);
          w.onmessage = (e) => { clearTimeout(t); w.terminate(); resolve(e.data); };
          w.onerror = (e) => { clearTimeout(t); w.terminate(); resolve({ err: e.message || 'error' }); };
          if (!opts) w.postMessage('go');
        });
        const blobClassic = await runWorker("self.onmessage=async()=>{const r=await fetch('" + abs + "');postMessage({status:r.status,body:await r.json()});};");
        const blobModule = await runWorker("const r=await fetch('" + abs + "');postMessage({status:r.status,body:await r.json()});", { type: 'module' });
        const srcdocRes = await new Promise((resolve) => {
          const f = document.createElement('iframe');
          f.setAttribute('sandbox', 'allow-scripts allow-same-origin');
          const t = setTimeout(() => resolve({ timeout: true }), 10000);
          const onM = (e) => { if (e.data && e.data.sdEcho) { clearTimeout(t); window.removeEventListener('message', onM); resolve(e.data.sdEcho); } };
          window.addEventListener('message', onM);
          f.srcdoc = "<!doctype html><script>fetch('" + abs + "').then(async r=>parent.postMessage({sdEcho:{status:r.status,body:await r.json()}},'*'))<\\/script>";
          document.body.appendChild(f);
        });

        // Bug 4: cookieStore 7 sets + delete + getAll + upstream Cookie header
        await cookieStore.set({ name: 'k1', value: 'v1' });
        await cookieStore.set({ name: 'k2', value: 'v2', path: '/' });
        await cookieStore.set({ name: 'k3', value: 'v3', path: '/', secure: true });
        await cookieStore.set({ name: 'k4', value: 'v4', path: '/', sameSite: 'lax' });
        await cookieStore.set({ name: 'k5', value: 'v5', path: '/', expires: Date.now() + 3600000 });
        await cookieStore.set({ name: 'k6', value: 'v6', path: '/', domain: location.hostname });
        await cookieStore.set('k7', 'v7');
        await cookieStore.delete('k1');
        const csAll = (await cookieStore.getAll()).map(c => c.name + '=' + c.value).sort();
        const echoAfterCs = await fetch('/api/echo', { credentials: 'include' }).then(r => r.json());

        // Obs 4.3a: protocol-relative URL targeting HTTP backend under HTTPS sandbox
        const protoRelResp = await fetch('//127.0.0.1:${backendPort}/api/echo').then(r => ({ status: r.status }));

        return { blobClassic, blobModule, srcdocRes, csAll, upstreamCookie: echoAfterCs.cookie, docCookie: document.cookie, protoRelResp };
      })()`);

      assert.equal(subRes.blobClassic.status, 200, `blob-classic Worker must get 200, got ${JSON.stringify(subRes.blobClassic)}`);
      assert.equal(subRes.blobModule.status, 200, `blob-module Worker must get 200, got ${JSON.stringify(subRes.blobModule)}`);
      assert.equal(subRes.srcdocRes.status, 200, `srcdoc iframe must get 200, got ${JSON.stringify(subRes.srcdocRes)}`);
      assert.deepEqual(subRes.csAll, ['k2=v2', 'k3=v3', 'k4=v4', 'k5=v5', 'k6=v6', 'k7=v7']);
      for (const pair of ['k2=v2', 'k3=v3', 'k4=v4', 'k5=v5', 'k6=v6', 'k7=v7']) {
        assert.ok(subRes.upstreamCookie.includes(pair), `upstream Cookie missing ${pair}: got ${subRes.upstreamCookie}`);
      }
      assert.ok(!subRes.upstreamCookie.includes('k1=v1'), 'deleted k1 must not be sent upstream');
      assert.equal(subRes.protoRelResp.status, 200, 'protocol-relative URL targeting HTTP backend must succeed');

      // 8C. Bug 5A: Real click on <a href="/dl-attachment" download> + detached programmatic a.click()
      await tab.evalInChildFrame(isS8Frame, `window.__s8BeforeUnload = 0; window.addEventListener('beforeunload', () => { window.__s8BeforeUnload++; });`);
      await clickChildFrameElement(chrome.client, tab, isS8Frame, 'dlAnchor');

      await waitFor(
        () => dlEvents.some((e) => e.ev === 'prog' && e.state === 'completed'),
        15_000,
        'anchor <a download> completed'
      );
      const firstBegin = dlEvents.find((e) => e.ev === 'begin');
      assert.ok(
        firstBegin?.url?.includes('/__p2p_gw__/download?token='),
        `<a download> must route through SW /__p2p_gw__/download (never leak to signal), got ${JSON.stringify(firstBegin)}`
      );
      assert.equal(firstBegin?.suggestedFilename, '中文文件.bin', `expected 中文文件.bin, got ${JSON.stringify(firstBegin)}`);
      assert.equal(fs.readFileSync(path.join(dlDir, '中文文件.bin'), 'utf8'), 'DATA');
      assert.equal(await tab.evalInChildFrame(isS8Frame, `window.__s8BeforeUnload`), 0, '<a download> must NOT fire beforeunload on appFrame');
      assert.equal(
        tab.getCapturedResponses().some((r) => r.url.includes('/dl-attachment') && r.status === 404),
        false,
        '<a download> must never bypass SW to hit signal 404'
      );

      // Detached programmatic <a href="/dl-inline" download="导出.txt">.click()
      const prevDlCount = dlEvents.filter((e) => e.ev === 'prog' && e.state === 'completed').length;
      await tab.evalInChildFrame(isS8Frame, `(() => {
        const a = document.createElement('a');
        a.href = '/dl-inline';
        a.download = '导出.txt';
        a.click();
      })()`);
      await waitFor(
        () => dlEvents.filter((e) => e.ev === 'prog' && e.state === 'completed').length > prevDlCount,
        15_000,
        'detached programmatic a.click() download completed'
      );
      assert.equal(fs.readFileSync(path.join(dlDir, '导出.txt'), 'utf8'), 'EXPORT');

      // 8D. Bug 1: Non-negotiated pre-compressed Content-Encoding: br (HTML + JS) & deflate (HTML)
      await tab.evalInChildFrame(isS8Frame, `location.href = '/br-page'`);
      await waitFor(
        () => tab.evalInChildFrame(
          (u) => u.includes('/br-page'),
          `document.getElementById('br-h1')?.textContent === 'PRECOMPRESSED BR OK' && window.BR_JS_OK === 'PRECOMPRESSED-BR-JS-EXECUTED' && document.compatMode === 'CSS1Compat'`
        ).catch(() => false),
        15_000,
        'non-negotiated br HTML + br JS rendered and executed'
      );
      await tab.evalInChildFrame((u) => u.includes('/br-page'), `location.href = '/deflate-page'`);
      await waitFor(
        () => tab.evalInChildFrame(
          (u) => u.includes('/deflate-page'),
          `document.getElementById('def-h1')?.textContent === 'PRECOMPRESSED DEFLATE OK' && document.compatMode === 'CSS1Compat'`
        ).catch(() => false),
        15_000,
        'non-negotiated deflate HTML rendered'
      );

      assert.deepEqual(tab.getGatewayErrors(), []);
      assert.deepEqual(tab.getExceptions(), []);
      await tab.close();
    } finally {
      if (chrome) await chrome.close();
      if (agentProc) await agentProc.stop();
      if (signalProc) await signalProc.stop();
      await connectProxy.close();
      labBackend.closeAllConnections?.();
      await new Promise((resolve) => labBackend.close(resolve));
    }
  });

  // ============================================================================
  // Suite 9: Round 2 Black-Box Audit Regressions
  // Verifies Tickets 1-3 (exact wire path/query preservation + ..%2f non-collapse),
  // Ticket 4 (multi-value response headers), Ticket 5 (standard statusText),
  // Ticket 8a (top-level Portal reload preserves HttpOnly & visible cookies),
  // Tickets 9-10 (WS subprotocol strict rejection + empty Close frame -> 1005),
  // Ticket 11 (EventSource auto-reconnect preserves Last-Event-ID),
  // and Ticket 12-A (same-frame external <a href> opens _blank without crashing appFrame).
  // ============================================================================
  test('V8 Suite 9: Wire Paths, Multi-Value Headers/statusText, Portal Reload Cookies, WS Subprotocol/1005, SSE Last-Event-ID & External Links', async () => {
    const sigPort = await getFreePort();
    const backendPort = await getFreePort();
    const extPort = await getFreePort();
    const chromeProfile = path.join(workDir, 'suite9-profile');
    fs.mkdirSync(chromeProfile, { recursive: true });

    const extSockets = new Set();
    const extServer = http.createServer((_req, res) => {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><html><body><h1 id="ext-ok">EXTERNAL-OK</h1></body></html>');
    });
    extServer.on('connection', (s) => {
      extSockets.add(s);
      s.once('close', () => extSockets.delete(s));
    });
    await new Promise((resolve) => extServer.listen(extPort, '127.0.0.1', resolve));

    const labSockets = new Set();
    const sseSeenLeis = [];
    const labBackend = http.createServer((req, res) => {
      const rawUrl = req.url || '/';
      if (rawUrl === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(
          `<!doctype html><html><head><meta charset="utf-8"><title>Suite9</title></head><body>` +
          `<h1 id="s9-h1">SUITE9 READY</h1>` +
          `<a id="extLink" href="http://127.0.0.1:${extPort}/ext" style="display:inline-block;padding:12px;">External Link</a>` +
          `<a id="extDlLink" href="http://127.0.0.1:${extPort}/ext?dl=1" download="ext.bin" style="display:inline-block;padding:12px;">External Download</a>` +
          `</body></html>`
        );
        return;
      }
      if (rawUrl === '/r5-origin') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ method: req.method, origin: req.headers.origin || null }));
        return;
      }
      if (rawUrl === '/r5-206full') {
        const plain = Buffer.from('0123456789'.repeat(400));
        const gz = zlib.gzipSync(plain);
        res.writeHead(206, {
          'Content-Type': 'text/plain',
          'Content-Encoding': 'gzip',
          'ETag': '"r5-206-strong"',
          'Content-Range': `bytes 0-${gz.length - 1}/${gz.length}`,
          'Content-Length': String(gz.length),
        });
        res.end(gz);
        return;
      }
      if (rawUrl === '/r5-range-id') {
        res.writeHead(206, {
          'Content-Type': 'application/octet-stream',
          'Content-Range': 'bytes 0-9/36',
          'Content-Length': '10',
          'X-Upstream-Accept-Encoding': req.headers['accept-encoding'] || '',
        });
        res.end('0123456789');
        return;
      }
      if (rawUrl === '/r5-sandbox-scripted') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': "sandbox allow-scripts allow-same-origin; frame-ancestors 'none'",
        });
        res.end(
          '<!doctype html><html><head><title>sbx-scripted</title></head><body>' +
            '<h1 id="sbx-ok">SANDBOX-SCRIPTED-OK</h1>' +
            '<script>document.cookie="sbx_ck=ok; Path=/";' +
            'window.__sbxProbe={swCtrl:navigator.serviceWorker?navigator.serviceWorker.controller:null,cookie:document.cookie};</script>' +
            '</body></html>'
        );
        return;
      }
      if (rawUrl === '/r5-double-gzip') {
        const doubleGz = zlib.gzipSync(zlib.gzipSync(Buffer.from('R5-DOUBLE-GZIP-OK')));
        res.writeHead(200, {
          'Content-Type': 'text/plain',
          'Content-Encoding': 'gzip, gzip',
          'Content-Length': String(doubleGz.length),
        });
        res.end(doubleGz);
        return;
      }
      if (rawUrl === '/r5-hdr300') {
        const hdrs = [['Content-Type', 'text/plain']];
        for (let i = 0; i < 300; i++) hdrs.push([`X-R5-${i}`, '1']);
        res.writeHead(200, hdrs);
        res.end('R5-HDR300-OK');
        return;
      }
      if (rawUrl === '/r5-hdr1030') {
        const hdrs = [['Content-Type', 'text/plain']];
        for (let i = 0; i < 1030; i++) hdrs.push([`X-R5-${i}`, '1']);
        res.writeHead(200, hdrs);
        res.end('R5-HDR1030');
        return;
      }
      if (rawUrl === '/r5-ext-302') {
        res.writeHead(302, {
          Location: `http://127.0.0.1:${extPort}/ext?sso=1`,
          'Set-Cookie': 'r5_sso=ok; Path=/',
        });
        res.end();
        return;
      }
      if (rawUrl === '/admin/secret') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('ADMIN-SECRET');
        return;
      }
      if (rawUrl === '/bucket/a//b.txt') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('OBJECT-DOUBLE-SLASH');
        return;
      }
      if (rawUrl === '/bucket/a/b.txt') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('OBJECT-SINGLE-SLASH');
        return;
      }
      if (rawUrl === '/bucket/%2Fleading.txt') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('OBJECT-ENCODED-SLASH');
        return;
      }
      if (rawUrl === '/bucket/..%2F..%2Fescape.txt') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('OBJECT-DOTDOT-NAME');
        return;
      }
      if (rawUrl.startsWith('/echo') || rawUrl.startsWith('/%2f%2f')) {
        if (req.method === 'POST') {
          const chunks = [];
          req.on('data', (c) => chunks.push(c));
          req.on('end', () => {
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ rawUrl, method: req.method, body: Buffer.concat(chunks).toString('utf8') }));
          });
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ rawUrl }));
        return;
      }
      if (rawUrl === '/multi') {
        res.writeHead(200, [
          ['Content-Type', 'text/plain'],
          ['X-Multi', 'alpha'],
          ['X-Multi', 'beta'],
          ['X-Multi', 'gamma'],
          ['Warning', '199 gw "w1"'],
          ['Warning', '299 gw "w2"'],
          ['Via', '1.1 alpha'],
          ['Via', '1.1 beta'],
          ['Content-Language', 'en'],
          ['Content-Language', 'de'],
          ['X-Custom', 'one'],
          ['X-Custom', 'two'],
        ]);
        res.end('multi-ok');
        return;
      }
      if (rawUrl === '/st418') {
        res.writeHead(418, { 'Content-Type': 'text/plain' });
        res.end('teapot');
        return;
      }
      if (rawUrl === '/st429') {
        res.writeHead(429, { 'Content-Type': 'text/plain', 'Retry-After': '30' });
        res.end('slow');
        return;
      }
      if (rawUrl === '/login') {
        res.writeHead(200, [
          ['Content-Type', 'text/plain'],
          ['Set-Cookie', 'sid=s9-httponly; Path=/; HttpOnly'],
          ['Set-Cookie', 'theme=dark; Path=/'],
        ]);
        res.end('LOGGED-IN');
        return;
      }
      if (rawUrl === '/me') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ cookie: req.headers.cookie || '' }));
        return;
      }
      if (rawUrl === '/r4-strict-cl' && req.method === 'POST') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          const body = Buffer.concat(chunks);
          if (!req.headers['content-length']) {
            res.writeHead(411, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ err: 'missing-cl', te: req.headers['transfer-encoding'] || null }));
            return;
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({
            ok: true,
            cl: req.headers['content-length'],
            te: req.headers['transfer-encoding'] || null,
            bytes: body.length,
            leakedHint: req.headers['x-p2p-body-length'] || null,
          }));
        });
        return;
      }
      if (rawUrl === '/r4-sec-fetch') {
        const site = req.headers['sec-fetch-site'] || '';
        if (!site) {
          res.writeHead(403, { 'Content-Type': 'text/plain' });
          res.end('missing Sec-Fetch-Site');
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({
          site,
          mode: req.headers['sec-fetch-mode'] || '',
          dest: req.headers['sec-fetch-dest'] || '',
        }));
        return;
      }
      if (rawUrl === '/r4-set-cookies') {
        res.writeHead(200, [
          ['Content-Type', 'text/plain'],
          ['Set-Cookie', 'ord1=v1; Path=/r4-cookie-order'],
          ['Set-Cookie', 'ord2=v2; Path=/r4-cookie-order'],
          ['Set-Cookie', 'ord3=v3; Path=/r4-cookie-order'],
        ]);
        res.end('ok');
        return;
      }
      if (rawUrl === '/r4-cookie-order') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(req.headers.cookie || '');
        return;
      }
      if (rawUrl === '/r4-redir-vis') {
        res.writeHead(302, {
          Location: '/r4-dash',
          'Set-Cookie': 'r4_vis=1; Path=/',
        });
        res.end();
        return;
      }
      if (rawUrl === '/r4-dash') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<!doctype html><html><head><title>r4-dash</title></head><body><h1 id="r4-dash-h1">R4 DASH OK</h1></body></html>');
        return;
      }
      if (rawUrl === '/realchild') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<!DOCTYPE html><html><head><title>realchild</title></head><body><h1 id="rc-h1">REALCHILD OK</h1></body></html>');
        return;
      }
      if (rawUrl === '/sse-blank') {
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
        });
        res.write('id: b1\ndata: blank-sse-ok\n\n');
        setTimeout(() => res.end(), 50);
        return;
      }
      if (rawUrl === '/sse') {
        const rawLei = req.headers['last-event-id'] || null;
        // Node HTTP parser decodes header bytes as Latin-1; decode UTF-8 bytes sent on wire.
        const lei = rawLei === null ? null : Buffer.from(rawLei, 'latin1').toString('utf8');
        sseSeenLeis.push(lei);
        res.writeHead(200, {
          'Content-Type': 'text/event-stream; charset=utf-8',
          'Cache-Control': 'no-cache',
        });
        if (lei === '事件-3') {
          res.write('id: 4\ndata: e4\n\n');
          setTimeout(() => res.end(), 50);
        } else {
          res.write('retry: 80\nid: 1\ndata: e1\n\nid: 2\ndata: e2\n\nid: 事件-3\ndata: e3\n\n');
          setTimeout(() => res.end(), 50);
        }
        return;
      }
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('NOT-FOUND');
    });

    labBackend.on('connection', (s) => {
      labSockets.add(s);
      s.once('close', () => labSockets.delete(s));
    });
    labBackend.on('upgrade', (req, socket) => {
      labSockets.add(socket);
      socket.once('close', () => labSockets.delete(socket));
      const key = req.headers['sec-websocket-key'];
      const accept = crypto
        .createHash('sha1')
        .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
        .digest('base64');
      const lines = [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${accept}`,
      ];
      // Deliberately omit Sec-WebSocket-Protocol on both /ws/no-subproto and /ws/empty-close.
      const upgradeHead = Buffer.from(`${lines.join('\r\n')}\r\n\r\n`, 'utf8');
      socket.on('error', () => {});
      if (req.url === '/ws/fast-close-4001') {
        // EXT-01 E2E: coalesce HTTP 101 + Close(4001, "unauthorized") in one TCP write.
        const reasonBuf = Buffer.from('unauthorized', 'utf8');
        const payload = Buffer.concat([Buffer.from([0x0f, 0xa1]), reasonBuf]);
        const closeFrame = Buffer.concat([Buffer.from([0x88, payload.length]), payload]);
        try {
          socket.write(Buffer.concat([upgradeHead, closeFrame]));
        } catch {
          // ignore
        }
        setTimeout(() => socket.destroy(), 150);
        return;
      }
      socket.write(upgradeHead);
      if (req.url === '/ws/empty-close') {
        setTimeout(() => {
          try {
            socket.write(Buffer.from([0x88, 0x00]));
          } catch {
            // ignore
          }
          setTimeout(() => socket.destroy(), 150);
        }, 100);
      } else if (req.url === '/ws/close1009-custom') {
        setTimeout(() => {
          try {
            const reasonBuf = Buffer.from('中文reason', 'utf8');
            const payload = Buffer.concat([Buffer.from([0x03, 0xf1]), reasonBuf]);
            socket.write(Buffer.concat([Buffer.from([0x88, payload.length]), payload]));
          } catch {
            // ignore
          }
          setTimeout(() => socket.destroy(), 150);
        }, 60);
      } else if (req.url === '/ws/r4-capture') {
        let wsBuf = Buffer.alloc(0);
        socket.on('data', (chunk) => {
          wsBuf = Buffer.concat([wsBuf, chunk]);
          while (wsBuf.length >= 2) {
            const fin = (wsBuf[0] & 0x80) !== 0;
            const op = wsBuf[0] & 0x0f;
            const masked = (wsBuf[1] & 0x80) !== 0;
            const len = wsBuf[1] & 0x7f;
            if (len >= 126) return;
            const hdrLen = 2 + (masked ? 4 : 0);
            if (wsBuf.length < hdrLen + len) return;
            const pl = Buffer.alloc(len);
            if (masked) {
              const m = wsBuf.subarray(2, 6);
              for (let i = 0; i < len; i++) pl[i] = wsBuf[6 + i] ^ m[i & 3];
            } else {
              wsBuf.copy(pl, 0, 2, 2 + len);
            }
            wsBuf = wsBuf.subarray(hdrLen + len);
            if (op === 0x1) {
              const reply = Buffer.from(JSON.stringify({ fin, op, text: pl.toString('utf8') }), 'utf8');
              socket.write(Buffer.concat([Buffer.from([0x81, reply.length]), reply]));
            } else if (op === 0x8) {
              const echo = pl.length >= 2 ? pl.subarray(0, 2) : Buffer.alloc(0);
              socket.write(Buffer.concat([Buffer.from([0x88, echo.length]), echo]));
              socket.end();
              return;
            }
          }
        });
      } else if (req.url === '/ws/blank-echo') {
        let wsBuf = Buffer.alloc(0);
        socket.on('data', (chunk) => {
          wsBuf = Buffer.concat([wsBuf, chunk]);
          while (wsBuf.length >= 2) {
            const op = wsBuf[0] & 0x0f;
            const masked = (wsBuf[1] & 0x80) !== 0;
            const len = wsBuf[1] & 0x7f;
            if (len >= 126) return;
            const hdrLen = 2 + (masked ? 4 : 0);
            if (wsBuf.length < hdrLen + len) return;
            const pl = Buffer.alloc(len);
            if (masked) {
              const m = wsBuf.subarray(2, 6);
              for (let i = 0; i < len; i++) pl[i] = wsBuf[6 + i] ^ m[i & 3];
            } else {
              wsBuf.copy(pl, 0, 2, 2 + len);
            }
            wsBuf = wsBuf.subarray(hdrLen + len);
            if (op === 0x8) {
              try {
                socket.write(Buffer.from([0x88, 0x02, 0x03, 0xe8]));
              } catch {
                // ignore
              }
              socket.end();
              return;
            }
            if (op === 0x1) {
              const reply = Buffer.from(`echo:${pl.toString('utf8')}`, 'utf8');
              try {
                socket.write(Buffer.concat([Buffer.from([0x81, reply.length]), reply]));
              } catch {
                // ignore
              }
            }
          }
        });
      }
    });
    await new Promise((resolve) => labBackend.listen(backendPort, '127.0.0.1', resolve));

    const sigSecret = 's9-secret-16bytes-ok';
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
      }, 10_000, 'suite9 signal /healthz');

      agentProc = spawnLoggedProcess(agentBin, [
        '-id', 'suite9',
        '-signal', `ws://127.0.0.1:${sigPort}/ws`,
        '-signal-secret', sigSecret,
        '-access-secret', 's9-owner-pass',
        '-identity-key', path.join(workDir, 'suite9.key'),
        '-target', `http://127.0.0.1:${backendPort}`,
        '-ice-mdns=false',
        '-stun-servers', 'none',
      ]);
      await waitFor(() => agentProc.getLogs().includes('msg="Agent registered" component=agent node=suite9'), 10_000, 'suite9 agent reg');

      chrome = await launchHeadlessChrome(chromeProfile, ['--host-resolver-rules=MAP *.localhost 127.0.0.1']);
      const tab = await openPageTab(chrome.client, `${portalOrigin}/#suite9`);
      await submitOwnerPassword(tab, 's9-owner-pass');
      const isS9Frame = (u) => u.includes('.localhost:') && !u.includes('/__p2p_gw__/');
      await waitFor(
        () => tab.evalInChildFrame(isS9Frame, `document.getElementById('s9-h1')?.textContent === 'SUITE9 READY'`).catch(() => false),
        20_000,
        'suite9 appFrame READY'
      );

      // 9A + 9B + 9C + 9D: Run wire-path, multi-header, statusText, WS subprotocol/1005 & SSE Last-Event-ID probes inside appFrame.
      const probe = await tab.evalInChildFrame(isS9Frame, `(async () => {
        const getText = async (p) => { const r = await fetch(p); return { status: r.status, statusText: r.statusText, body: await r.text() }; };
        const getJson = async (p) => { const r = await fetch(p); return { status: r.status, json: await r.json() }; };

        // Tickets 1-3
        const traversal = await getText('/public/..%2f..%2fadmin/secret');
        const s3Double = await getText('/bucket/a//b.txt');
        const s3Encoded = await getText('/bucket/%2Fleading.txt');
        const s3DotDot = await getText('/bucket/..%2F..%2Fescape.txt');
        const emptyQ = await getJson('/echo?');
        const multiSlash = await getJson('/echo//double///slash');
        const reserved = await getJson("/echo/~user/!$&'()*+,;=:@[]");
        const pctCase = await getJson('/echo/a%0d%0aX-Injected:1');
        const leadingPct = await getJson('/%2f%2fevil.example/x');
        const semiBlock = await fetch('/echo/..;/..;/etc/passwd').then(r => r.status);

        // Ticket 4 & 5
        const multiR = await fetch('/multi');
        const multiHeaders = {
          xMulti: multiR.headers.get('x-multi'),
          warning: multiR.headers.get('warning'),
          via: multiR.headers.get('via'),
          contentLanguage: multiR.headers.get('content-language'),
          xCustom: multiR.headers.get('x-custom'),
          statusText: multiR.statusText,
        };
        const st418 = await getText('/st418');
        const st429 = await getText('/st429');
        const st404 = await getText('/missing');
        const xhr404 = await new Promise((resolve) => {
          const x = new XMLHttpRequest();
          x.open('GET', '/missing');
          x.onload = () => resolve({ status: x.status, statusText: x.statusText });
          x.send();
        });

        // Ticket 9: 101 omitting requested subprotocol MUST fail with error + close 1006 (never open)
        const wsOrigin = location.origin.replace(/^http/, 'ws');
        const wsNoSub = await new Promise((resolve) => {
          const events = [];
          const ws = new WebSocket(wsOrigin + '/ws/no-subproto', ['chat.v2', 'chat.v1']);
          const t = setTimeout(() => { ws.close(); resolve({ events, timeout: true }); }, 5000);
          ws.onopen = () => events.push('open');
          ws.onerror = () => events.push('error');
          ws.onclose = (e) => { clearTimeout(t); resolve({ events, code: e.code, protocol: ws.protocol }); };
        });

        // Ticket 10: empty Close frame -> code 1005, reason '', wasClean true
        const wsEmptyClose = await new Promise((resolve) => {
          const ws = new WebSocket(wsOrigin + '/ws/empty-close');
          const t = setTimeout(() => { ws.close(); resolve({ timeout: true }); }, 5000);
          ws.onclose = (e) => { clearTimeout(t); resolve({ code: e.code, reason: e.reason, wasClean: e.wasClean }); };
        });

        // Ticket 11: EventSource auto-reconnect preserves Last-Event-ID with zero duplicates
        const sseIds = await new Promise((resolve) => {
          const ids = [];
          const es = new EventSource('/sse');
          const t = setTimeout(() => { es.close(); resolve(ids); }, 8000);
          es.onmessage = (e) => {
            ids.push(e.lastEventId + ':' + e.data);
            if (ids.length >= 4) { clearTimeout(t); es.close(); resolve(ids); }
          };
        });

        // Ticket 8a step 1: login sets HttpOnly sid + visible theme
        await fetch('/login');
        const beforeReloadMe = await fetch('/me').then(r => r.json());
        const beforeReloadDocCookie = document.cookie;

        return {
          traversal, s3Double, s3Encoded, s3DotDot,
          emptyQ, multiSlash, reserved, pctCase, leadingPct, semiBlock,
          multiHeaders, st418, st429, st404, xhr404,
          wsNoSub, wsEmptyClose, sseIds,
          beforeReloadMe, beforeReloadDocCookie,
        };
      })()`, 30_000);

      // Assert Tickets 1-3
      assert.equal(probe.traversal.status, 404, 'Ticket 1: /public/..%2f..%2fadmin/secret must NOT fold to /admin/secret');
      assert.equal(probe.s3Double.body, 'OBJECT-DOUBLE-SLASH');
      assert.equal(probe.s3Encoded.body, 'OBJECT-ENCODED-SLASH');
      assert.equal(probe.s3DotDot.body, 'OBJECT-DOTDOT-NAME');
      assert.equal(probe.emptyQ.json.rawUrl, '/echo?');
      assert.equal(probe.multiSlash.json.rawUrl, '/echo//double///slash');
      assert.equal(probe.reserved.json.rawUrl, "/echo/~user/!$&'()*+,;=:@[]");
      assert.equal(probe.pctCase.json.rawUrl, '/echo/a%0d%0aX-Injected:1');
      assert.equal(probe.leadingPct.json.rawUrl, '/%2f%2fevil.example/x');
      assert.equal(probe.semiBlock, 403, '..; traversal must remain 403 Fail-Closed');

      // Assert Tickets 4 & 5
      assert.equal(probe.multiHeaders.xMulti, 'alpha, beta, gamma');
      assert.equal(probe.multiHeaders.warning, '199 gw "w1", 299 gw "w2"');
      assert.equal(probe.multiHeaders.via, '1.1 alpha, 1.1 beta');
      assert.equal(probe.multiHeaders.contentLanguage, 'en, de');
      assert.equal(probe.multiHeaders.xCustom, 'one, two');
      assert.equal(probe.multiHeaders.statusText, 'OK');
      assert.equal(probe.st418.statusText, "I'm a Teapot");
      assert.equal(probe.st429.statusText, 'Too Many Requests');
      assert.equal(probe.st404.statusText, 'Not Found');
      assert.equal(probe.xhr404.statusText, 'Not Found');

      // Assert Tickets 9 & 10
      assert.ok(!probe.wsNoSub.events.includes('open'), `Ticket 9: WS without subprotocol must not open: ${JSON.stringify(probe.wsNoSub)}`);
      assert.ok(probe.wsNoSub.events.includes('error'));
      assert.equal(probe.wsNoSub.code, 1006);
      assert.deepEqual(probe.wsEmptyClose, { code: 1005, reason: '', wasClean: true });

      // Assert Ticket 11 + P1-3 (non-ASCII UTF-8 Last-Event-ID without double-UTF-8 mojibake)
      assert.deepEqual(probe.sseIds, ['1:e1', '2:e2', '事件-3:e3', '4:e4']);
      assert.deepEqual(sseSeenLeis, [null, '事件-3'], 'Ticket 11 / P1-3: EventSource reconnect MUST deliver exact UTF-8 Last-Event-ID: 事件-3');

      // Assert Ticket 8a: Top-level Portal reload preserves BOTH HttpOnly sid and visible theme!
      assert.ok(probe.beforeReloadMe.cookie.includes('sid=s9-httponly'));
      assert.ok(probe.beforeReloadDocCookie.includes('theme=dark'));
      await tab.reload();
      await submitOwnerPassword(tab, 's9-owner-pass');
      await waitFor(
        () => tab.evalInChildFrame(isS9Frame, `document.getElementById('s9-h1')?.textContent === 'SUITE9 READY'`).catch(() => false),
        20_000,
        'suite9 appFrame READY after Portal reload'
      );
      const afterReload = await tab.evalInChildFrame(isS9Frame, `(async () => ({
        me: await fetch('/me').then(r => r.json()),
        docCookie: document.cookie,
      }))()`);
      assert.ok(
        afterReload.me.cookie.includes('sid=s9-httponly') && afterReload.me.cookie.includes('theme=dark'),
        `Ticket 8a: Portal reload lost proxied app cookies: ${JSON.stringify(afterReload)}`
      );
      assert.ok(afterReload.docCookie.includes('theme=dark'), 'Ticket 8a: visible cookie mirror must be restored after Portal reload');

      // Assert Ticket 12-A: Real user click on same-frame external <a href> opens new tab and preserves appFrame!
      await clickChildFrameElement(chrome.client, tab, isS9Frame, 'extLink');

      const extTargetUrl = `http://127.0.0.1:${extPort}/ext`;
      await waitFor(async () => {
        const { targetInfos } = await chrome.client.send('Target.getTargets');
        return targetInfos.some((t) => t.type === 'page' && t.url === extTargetUrl);
      }, 10_000, 'Ticket 12-A external link opened in new tab');

      const appStillAlive = await tab.evalInChildFrame(isS9Frame, `document.getElementById('s9-h1')?.textContent === 'SUITE9 READY'`);
      assert.equal(appStillAlive, true, 'Ticket 12-A: appFrame must stay intact instead of hitting chrome-error://');

      // Round 5 BUG-C-1: cross-origin `<a download>` click opens new tab instead of wedging appFrame on CSP!
      await clickChildFrameElement(chrome.client, tab, isS9Frame, 'extDlLink');
      const extDlUrl = `http://127.0.0.1:${extPort}/ext?dl=1`;
      await waitFor(async () => {
        const { targetInfos } = await chrome.client.send('Target.getTargets');
        return targetInfos.some((t) => t.type === 'page' && t.url === extDlUrl);
      }, 10_000, 'Round 5 BUG-C-1: cross-origin <a download> opened in new tab');
      assert.equal(
        await tab.evalInChildFrame(isS9Frame, `document.getElementById('s9-h1')?.textContent === 'SUITE9 READY'`),
        true,
        'Round 5 BUG-C-1: appFrame must remain intact after cross-origin <a download>'
      );

      // Round 3 Bug #1: about:blank + document.write() AND srcdoc + document.write() MUST tunnel
      // fetch (rel + abs), XHR, shared CookieMirror, WebSocket echo, and EventSource with ZERO signal 404s!
      const r3Blank = await tab.evalInChildFrame(isS9Frame, `(async () => {
        const wsOrigin = location.origin.replace(/^http/, 'ws');
        const runBlank = (useSrcdoc) => new Promise((resolve) => {
          const f = document.createElement('iframe');
          if (useSrcdoc) f.srcdoc = '';
          document.body.appendChild(f);
          const d = f.contentDocument;
          d.open();
          d.write(
            '<scr' + 'ipt>' +
            '(async () => {' +
            '  const res = {};' +
            '  try {' +
            '    document.cookie = "' + (useSrcdoc ? 'sd_c=2' : 'bl_c=1') + '; Path=/";' +
            '    res.cookie = document.cookie;' +
            '    const rRel = await fetch("/echo?tag=' + (useSrcdoc ? 'srcdoc' : 'blank-rel') + '");' +
            '    res.relStatus = rRel.status; res.relBody = await rRel.json();' +
            '    const rAbs = await fetch(location.origin + "/echo?tag=blank-abs");' +
            '    res.absStatus = rAbs.status; res.absBody = await rAbs.json();' +
            '    const rPost = await fetch(new Request("/echo?tag=blank-post-req", { method: "POST", body: "r3-post-payload" }));' +
            '    res.postStatus = rPost.status; res.postBody = await rPost.json();' +
            '    res.xhr = await new Promise((done) => {' +
            '      const x = new XMLHttpRequest(); x.open("GET", "/echo?tag=blank-xhr");' +
            '      x.onload = () => done({ status: x.status, body: JSON.parse(x.responseText) });' +
            '      x.onerror = () => done({ err: true }); x.send();' +
            '    });' +
            '    res.ws = await new Promise((done) => {' +
            '      const ws = new WebSocket("' + wsOrigin + '/ws/blank-echo");' +
            '      const t = setTimeout(() => { ws.close(); done({ timeout: true }); }, 6000);' +
            '      ws.onopen = () => ws.send("hi-blank");' +
            '      ws.onmessage = (e) => { clearTimeout(t); ws.close(); done({ opened: true, msg: e.data }); };' +
            '      ws.onerror = () => { clearTimeout(t); done({ error: true }); };' +
            '    });' +
            '    res.sse = await new Promise((done) => {' +
            '      const es = new EventSource("/sse-blank");' +
            '      const t = setTimeout(() => { es.close(); done({ timeout: true }); }, 6000);' +
            '      es.onmessage = (e) => { clearTimeout(t); es.close(); done({ data: e.data, id: e.lastEventId }); };' +
            '      es.onerror = () => {};' +
            '    });' +
            '  } catch (e) { res.caught = String(e); }' +
            '  window.__done = res;' +
            '})();' +
            '<\\/scr' + 'ipt>'
          );
          d.close();
          const deadline = Date.now() + 10000;
          const poll = () => {
            if (f.contentWindow && f.contentWindow.__done) { resolve(f.contentWindow.__done); return; }
            if (Date.now() > deadline) { resolve({ timeout: true }); return; }
            setTimeout(poll, 50);
          };
          poll();
        });

        const aboutBlank = await runBlank(false);
        const srcdocWrite = await runBlank(true);
        const parentCookie = document.cookie;
        const upstreamMe = await fetch('/me').then(r => r.json());
        const blankThenSrc = await new Promise((resolve) => {
          const f = document.createElement('iframe');
          document.body.appendChild(f);
          void f.contentWindow; // triggers initial about:blank bridge before real navigation
          f.onload = async () => {
            try {
              const cw = f.contentWindow;
              const r = await cw.fetch('/echo?tag=after-real');
              resolve({
                h1: f.contentDocument.getElementById('rc-h1')?.textContent,
                status: r.status,
                bootDeleted: cw.__P2P_GW_BOOT__ === undefined,
                patchInstalled: cw.__P2P_GW_PATCH_INSTALLED__ === true,
                childBridgeRemoved: cw.__P2P_GW_CHILD_BRIDGE__ === undefined,
                ownXhrProto:
                  cw.XMLHttpRequest !== window.XMLHttpRequest &&
                  Object.getPrototypeOf(cw.XMLHttpRequest.prototype) !== window.XMLHttpRequest.prototype,
              });
            } catch (e) { resolve({ err: String(e) }); }
          };
          f.src = '/realchild';
          setTimeout(() => resolve({ timeout: true }), 8000);
        });

        // P1-1 Path A + B: Sync contentWindow read on srcdoc AND reusing same iframe with a 2nd srcdoc
        // must BOTH bridge the fresh Window realm (CookieMirror, VirtualWebSocket, and SW stub)!
        const srcdocReload = await new Promise((resolve) => {
          const f = document.createElement('iframe');
          f.srcdoc = '<p id="v1">v1</p>';
          document.body.appendChild(f);
          void f.contentWindow; // sync read hits initial about:blank before srcdoc v1 commits!
          let step = 1;
          f.onload = async () => {
            try {
              if (step === 1) {
                const swBlocked1 = await f.contentWindow.navigator.serviceWorker
                  .register('/bad1.js')
                  .then(() => false, () => true);
                f.contentWindow.document.cookie = 'sd_r1=1; Path=/';
                const r1 = { swBlocked: swBlocked1, cookie: f.contentWindow.document.cookie };
                step = 2;
                f.__r1 = r1;
                f.srcdoc = '<p id="v2">v2</p>';
                return;
              }
              const swBlocked2 = await f.contentWindow.navigator.serviceWorker
                .register('/bad2.js')
                .then(() => false, () => true);
              f.contentWindow.document.cookie = 'sd_r2=2; Path=/';
              const ws2 = await new Promise((done) => {
                const ws = new f.contentWindow.WebSocket(wsOrigin + '/ws/blank-echo');
                const t = setTimeout(() => { ws.close(); done({ timeout: true }); }, 6000);
                ws.onopen = () => ws.send('reload-v2');
                ws.onmessage = (e) => { clearTimeout(t); ws.close(); done({ opened: true, msg: e.data }); };
                ws.onerror = () => { clearTimeout(t); done({ error: true }); };
              });
              resolve({
                v1: f.__r1,
                v2: { swBlocked: swBlocked2, cookie: f.contentWindow.document.cookie, ws: ws2 },
              });
            } catch (e) { resolve({ err: String(e) }); }
          };
          setTimeout(() => resolve({ timeout: true }), 10000);
        });

        // P2-2: document.open()/write() containing a nested declarative srcdoc iframe still bridges the
        // nested child via the re-armed capture-phase load listener (verified via frames[0] without
        // touching inner.contentWindow or inner.contentDocument getters!).
        const nestedAfterDocOpen = await new Promise((resolve) => {
          const outer = document.createElement('iframe');
          document.body.appendChild(outer);
          const od = outer.contentDocument;
          od.open();
          od.write(
            '<iframe id="nested-sd" srcdoc="<script>window.onload = () => { setTimeout(() => { parent.__nestedLoaded = true; }, 20); };</script>"></iframe>'
          );
          od.close();
          const deadline = Date.now() + 8000;
          const waitNested = async () => {
            const outerWin = outer.contentWindow;
            if (outerWin && outerWin.__nestedLoaded && outerWin.frames && outerWin.frames.length > 0) {
              const innerWin = outerWin.frames[0];
              try {
                const swBlocked = await innerWin.navigator.serviceWorker
                  .register('/bad-nested.js')
                  .then(() => false, () => true);
                innerWin.document.cookie = 'nested_c=9; Path=/';
                resolve({
                  bridgedByLoad: Boolean(innerWin.__P2P_GW_CHILD_BRIDGE__),
                  swBlocked,
                  cookie: innerWin.document.cookie,
                });
              } catch (e) { resolve({ err: String(e) }); }
              return;
            }
            if (Date.now() > deadline) { resolve({ timeout: true }); return; }
            setTimeout(waitNested, 30);
          };
          waitNested();
        });

        return { aboutBlank, srcdocWrite, parentCookie, upstreamMe, blankThenSrc, srcdocReload, nestedAfterDocOpen };
      })()`, 30_000);

      assert.equal(r3Blank.aboutBlank.relStatus, 200, `Round 3 Bug #1 about:blank rel fetch failed: ${JSON.stringify(r3Blank.aboutBlank)}`);
      assert.equal(r3Blank.aboutBlank.relBody.rawUrl, '/echo?tag=blank-rel');
      assert.equal(r3Blank.aboutBlank.absStatus, 200);
      assert.equal(r3Blank.aboutBlank.postStatus, 200, `P1-3 cross-realm POST Request failed: ${JSON.stringify(r3Blank.aboutBlank)}`);
      assert.equal(r3Blank.aboutBlank.postBody.body, 'r3-post-payload');
      assert.equal(r3Blank.aboutBlank.xhr.status, 200);
      assert.ok(r3Blank.aboutBlank.cookie.includes('bl_c=1'), `about:blank document.cookie missing bl_c=1: ${r3Blank.aboutBlank.cookie}`);
      assert.deepEqual(r3Blank.aboutBlank.ws, { opened: true, msg: 'echo:hi-blank' });
      assert.deepEqual(r3Blank.aboutBlank.sse, { data: 'blank-sse-ok', id: 'b1' });

      assert.equal(r3Blank.srcdocWrite.relStatus, 200, `Round 3 Bug #1 srcdoc write failed: ${JSON.stringify(r3Blank.srcdocWrite)}`);
      assert.equal(r3Blank.srcdocWrite.postStatus, 200);
      assert.equal(r3Blank.srcdocWrite.postBody.body, 'r3-post-payload');
      assert.ok(r3Blank.srcdocWrite.cookie.includes('sd_c=2'), `srcdoc document.cookie missing sd_c=2: ${r3Blank.srcdocWrite.cookie}`);
      assert.deepEqual(r3Blank.srcdocWrite.ws, { opened: true, msg: 'echo:hi-blank' });
      assert.ok(r3Blank.parentCookie.includes('bl_c=1') && r3Blank.parentCookie.includes('sd_c=2'));
      assert.ok(r3Blank.upstreamMe.cookie.includes('bl_c=1') && r3Blank.upstreamMe.cookie.includes('sd_c=2'));
      assert.deepEqual(r3Blank.blankThenSrc, {
        h1: 'REALCHILD OK',
        status: 200,
        bootDeleted: true,
        patchInstalled: true,
        childBridgeRemoved: true,
        ownXhrProto: true,
      });
      assert.equal(r3Blank.srcdocReload?.v1?.swBlocked, true, `P1-1 Path A SW stub failed: ${JSON.stringify(r3Blank.srcdocReload)}`);
      assert.ok(r3Blank.srcdocReload?.v1?.cookie?.includes('sd_r1=1'));
      assert.equal(r3Blank.srcdocReload?.v2?.swBlocked, true, `P1-1 Path B 2nd srcdoc SW stub failed: ${JSON.stringify(r3Blank.srcdocReload)}`);
      assert.ok(r3Blank.srcdocReload?.v2?.cookie?.includes('sd_r2=2'));
      assert.deepEqual(r3Blank.srcdocReload?.v2?.ws, { opened: true, msg: 'echo:reload-v2' });
      assert.equal(r3Blank.nestedAfterDocOpen?.bridgedByLoad, true, `P2-2 nested srcdoc must be bridged by capture load: ${JSON.stringify(r3Blank.nestedAfterDocOpen)}`);
      assert.equal(r3Blank.nestedAfterDocOpen?.swBlocked, true, `P2-2 nested srcdoc after document.open failed: ${JSON.stringify(r3Blank.nestedAfterDocOpen)}`);
      assert.ok(r3Blank.nestedAfterDocOpen?.cookie?.includes('nested_c=9'));
      assert.equal(
        tab.getCapturedResponses().some((r) => r.url.includes('tag=blank') && r.status === 404),
        false,
        'about:blank fetch must NEVER bypass SW to hit signal 404'
      );

      // Round 3 Bug #6: Portal ICE Settings modal rejects incomplete TURN credentials & orphan creds Fail-Closed (stays open, shows error, never saves).
      const turnModalCheck = await tab.eval(`(() => {
        localStorage.removeItem('p2p_gw_ice_prefs');
        const pillBtn = document.querySelector('.p2p-pill-btn');
        if (pillBtn) pillBtn.click();
        const settingsBtn = document.querySelector('button[data-action="settings"]') || [...document.querySelectorAll('button')].find(b => /Network Settings|ICE Settings|网络设置/.test(b.textContent || ''));
        if (!settingsBtn) return { noSettingsBtn: true };
        settingsBtn.click();
        const card = document.querySelector('.p2p-modal-card');
        if (!card) return { noModal: true };
        const inputs = [...card.querySelectorAll('input')];
        const turnInput = inputs.find(i => (i.placeholder || '').startsWith('turn:'));
        const userInput = inputs[inputs.indexOf(turnInput) + 1];
        const passInput = inputs.find(i => i.type === 'password');
        const relayCheck = inputs.find(i => i.type === 'checkbox');
        const saveBtn = [...card.querySelectorAll('button[type="submit"]')][0];
        const cases = [
          { label: 'url-no-creds', url: 'turn:192.0.2.1:3478', u: '', p: '', relay: false },
          { label: 'url-user-only', url: 'turn:192.0.2.1:3478', u: 'user1', p: '', relay: false },
          { label: 'url-pass-only', url: 'turn:192.0.2.1:3478', u: '', p: 'pass1', relay: false },
          { label: 'url-ws-pass', url: 'turn:192.0.2.1:3478', u: 'user1', p: '   ', relay: false },
          { label: 'orphan-user', url: '', u: 'orphan', p: '', relay: false },
          { label: 'relay-incomplete', url: 'turn:192.0.2.1:3478', u: 'user1', p: '', relay: true },
        ];
        const results = [];
        for (const c of cases) {
          turnInput.value = c.url;
          userInput.value = c.u;
          passInput.value = c.p;
          if (relayCheck) relayCheck.checked = c.relay;
          saveBtn.click();
          const errEl = card.querySelector('.p2p-modal-error');
          results.push({
            label: c.label,
            modalOpen: Boolean(document.querySelector('.p2p-modal-card')),
            errVisible: Boolean(errEl && getComputedStyle(errEl).display !== 'none'),
            errText: errEl?.textContent || '',
            saved: localStorage.getItem('p2p_gw_ice_prefs'),
          });
        }
        const closeBtn = [...card.querySelectorAll('button[type="button"]')][0];
        if (closeBtn) closeBtn.click();
        return { results };
      })()`);
      assert.equal(turnModalCheck.results?.length, 6, `unexpected turnModalCheck: ${JSON.stringify(turnModalCheck)}`);
      for (const r of turnModalCheck.results) {
        assert.equal(r.modalOpen, true, `invalid TURN case (${r.label}) must keep ICE modal open`);
        assert.equal(r.errVisible, true, `invalid TURN case (${r.label}) must display error`);
        assert.ok(r.errText.length > 0, `invalid TURN case (${r.label}) error text must be non-empty`);
        assert.equal(r.saved, null, `invalid TURN case (${r.label}) must NOT persist to localStorage`);
      }

      // Round 4 black-box regressions (Bugs 1, 3, 5, 7, 8, 9-FormData, 11, 12, 14):
      const r4 = await tab.evalInChildFrame(isS9Frame, `(async () => {
        const wsOrigin = location.origin.replace(/^http/, 'ws');
        // Bug 1: strict Content-Length POST (string + FormData)
        const clStr = await fetch('/r4-strict-cl', { method: 'POST', body: '12345678' }).then(async r => ({ status: r.status, body: await r.json() }));
        const fd = new FormData();
        fd.append('file', new Blob([new Uint8Array(8192)], { type: 'application/octet-stream' }), 'a.bin');
        const fdXhr = await new Promise((resolve) => {
          const x = new XMLHttpRequest();
          const prog = [];
          x.open('POST', '/r4-strict-cl');
          x.upload.onprogress = (e) => prog.push({ loaded: e.loaded, total: e.total, lc: e.lengthComputable });
          x.onload = () => resolve({ status: x.status, body: JSON.parse(x.responseText), prog });
          x.onerror = () => resolve({ err: true, prog });
          x.send(fd);
        });

        // Bug 12: Sec-Fetch-Site/Mode/Dest synthesis
        const sf = await fetch('/r4-sec-fetch').then(async r => ({ status: r.status, body: await r.json() }));

        // Bug 11: deterministic Cookie serialization order
        await fetch('/r4-set-cookies');
        const ordReads = [];
        for (let i = 0; i < 6; i++) {
          ordReads.push(await fetch('/r4-cookie-order').then(r => r.text()));
        }

        // Bug 3: upstream WS close(1009, '中文reason') preserves custom reason
        const ws1009 = await new Promise((resolve) => {
          const ws = new WebSocket(wsOrigin + '/ws/close1009-custom');
          ws.onclose = (e) => resolve({ code: e.code, reason: e.reason, clean: e.wasClean });
          ws.onerror = () => {};
          setTimeout(() => resolve({ timeout: true }), 5000);
        });

        // Bug 7 + Bug 8: single-frame FIN=1 client message + ws.close() empty Close -> 1005
        const wsCapture = await new Promise((resolve) => {
          const ws = new WebSocket(wsOrigin + '/ws/r4-capture');
          let frameInfo = null;
          ws.onopen = () => ws.send('{"MessageType":"KeepAlive"}');
          ws.onmessage = (e) => { frameInfo = JSON.parse(e.data); ws.close(); };
          ws.onclose = (e) => resolve({ frameInfo, code: e.code, reason: e.reason, clean: e.wasClean });
          setTimeout(() => resolve({ timeout: true }), 5000);
        });

        // Bug 5: immediate script injection into srcdoc iframe before load keeps WS & SSE alive!
        const srcdocImmediate = await new Promise((resolve) => {
          const f = document.createElement('iframe');
          f.srcdoc = '<!doctype html><body><h1>imm</h1></body>';
          document.body.appendChild(f);
          const w = f.contentWindow;
          const d = f.contentDocument;
          const s = d.createElement('script');
          s.textContent =
            'window.__r4Imm = { wsMsg: null, wsClosedEarly: false, sseData: null };' +
            'const ws = new WebSocket("/ws/blank-echo");' +
            'ws.onopen = () => ws.send("imm-ok");' +
            'ws.onmessage = (e) => { window.__r4Imm.wsMsg = e.data; ws.close(); };' +
            'ws.onclose = (e) => { if (!window.__r4Imm.wsMsg) window.__r4Imm.wsClosedEarly = e.code + ":" + e.reason; };' +
            'const es = new EventSource("/sse-blank");' +
            'es.onmessage = (e) => { window.__r4Imm.sseData = e.data; es.close(); };';
          d.body.appendChild(s);
          const deadline = Date.now() + 5000;
          const poll = () => {
            const st = w.__r4Imm;
            if (st && st.wsMsg && st.sseData) { resolve(st); return; }
            if (Date.now() > deadline) { resolve(st || { timeout: true }); return; }
            setTimeout(poll, 40);
          };
          poll();
        });

        return { clStr, fdXhr, sf, ordReads, ws1009, wsCapture, srcdocImmediate };
      })()`, 25_000);

      assert.equal(r4.clStr.status, 200, `Round 4 Bug 1 strict CL POST failed: ${JSON.stringify(r4.clStr)}`);
      assert.equal(r4.clStr.body.cl, '8');
      assert.equal(r4.clStr.body.te, null);
      assert.equal(r4.clStr.body.leakedHint, null, 'x-p2p-body-length must never reach upstream');
      assert.equal(r4.fdXhr.status, 200, `Round 4 Bug 1/9 FormData strict CL failed: ${JSON.stringify(r4.fdXhr)}`);
      assert.ok(Number(r4.fdXhr.body.cl) > 8192, `FormData must send exact Content-Length, got ${JSON.stringify(r4.fdXhr.body)}`);
      assert.equal(r4.fdXhr.body.te, null);
      assert.ok(
        r4.fdXhr.prog.some((p) => p.lc === true && p.total > 8192 && p.loaded === p.total),
        `Round 4 Bug 9 FormData XHR must emit lengthComputable progress: ${JSON.stringify(r4.fdXhr.prog)}`
      );
      assert.deepEqual(r4.sf, { status: 200, body: { site: 'same-origin', mode: 'cors', dest: 'empty' } });
      for (const c of r4.ordReads) {
        assert.ok(
          c.indexOf('ord1=v1') < c.indexOf('ord2=v2') && c.indexOf('ord2=v2') < c.indexOf('ord3=v3'),
          `Round 4 Bug 11 unstable Cookie order: ${JSON.stringify(r4.ordReads)}`
        );
      }
      assert.deepEqual(r4.ws1009, { code: 1009, reason: '中文reason', clean: true });
      assert.deepEqual(r4.wsCapture, {
        frameInfo: { fin: true, op: 1, text: '{"MessageType":"KeepAlive"}' },
        code: 1005,
        reason: '',
        clean: true,
      });
      assert.deepEqual(r4.srcdocImmediate, { wsMsg: 'echo:imm-ok', wsClosedEarly: false, sseData: 'blank-sse-ok' });

      // Round 4 Bug 14 (P0): navigating appFrame to a 302 with visible non-HttpOnly Set-Cookie MUST NOT deadlock!
      await tab.evalInChildFrame(
        (u) => isS9Frame(u) && !u.includes('/realchild'),
        `location.href = '/r4-redir-vis'`
      );
      await waitFor(
        () =>
          tab
            .evalInChildFrame(
              (u) => isS9Frame(u) && u.includes('/r4-dash'),
              `document.getElementById('r4-dash-h1')?.textContent === 'R4 DASH OK' && document.cookie.includes('r4_vis=1')`
            )
            .catch(() => false),
        10_000,
        'Round 4 Bug 14: 302 with visible Set-Cookie must redirect cleanly to /r4-dash without deadlocking'
      );

      // Round 5 probes inside live appFrame: GW-06 Origin synthesis, GW-07 complete 206+gzip,
      // GW-12 stacked gzip,gzip, GW-08 300/1030 response headers, GW-01 SW eviction recovery, GW-02 cross-origin 302 interstitial!
      const r5 = await tab.evalInChildFrame(
        (u) => isS9Frame(u) && u.includes('/r4-dash'),
        `(async () => {
          const postOrigin = await fetch('/r5-origin', { method: 'POST', body: 'x' }).then(r => r.json());
          const getOrigin = await fetch('/r5-origin').then(r => r.json());
          const r206 = await fetch('/r5-206full');
          const r206Text = await r206.text();
          const rRange = await fetch('/r5-range-id', { headers: { Range: 'bytes=0-9' } });
          const rRangeText = await rRange.text();
          const wsFast4001 = await new Promise((resolve) => {
            const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
            const ws = new WebSocket(proto + '//' + location.host + '/ws/fast-close-4001');
            ws.onclose = (ev) => resolve({ code: ev.code, reason: ev.reason, wasClean: ev.wasClean });
          });
          const rDG = await fetch('/r5-double-gzip');
          const rDGText = await rDG.text();
          const r300 = await fetch('/r5-hdr300');
          const r300Text = await r300.text();
          const r1030 = await fetch('/r5-hdr1030');
          const r1030Text = await r1030.text();
          return {
            postOrigin,
            getOrigin,
            r206Status: r206.status,
            r206ContentRange: r206.headers.get('content-range'),
            r206ETag: r206.headers.get('etag'),
            r206Len: r206Text.length,
            r206Prefix: r206Text.slice(0, 10),
            rRangeStatus: rRange.status,
            rRangeAE: rRange.headers.get('x-upstream-accept-encoding'),
            rRangeCR: rRange.headers.get('content-range'),
            rRangeText,
            wsFast4001,
            rDGStatus: rDG.status,
            rDGText,
            r300Status: r300.status,
            r300H0: r300.headers.get('x-r5-0'),
            r300H299: r300.headers.get('x-r5-299'),
            r300Text,
            r1030Status: r1030.status,
            r1030Text,
          };
        })()`,
        20_000
      );
      assert.equal(r5.postOrigin.origin, `http://127.0.0.1:${backendPort}`, `GW-06: POST must deliver synthesized Origin rewritten to backend origin: ${JSON.stringify(r5.postOrigin)}`);
      assert.equal(r5.getOrigin.origin, null, `GW-06: GET must not synthesize Origin: ${JSON.stringify(r5.getOrigin)}`);
      assert.equal(r5.r206Status, 200, 'GW-07/EXT-03: decompressed complete-range 206+gzip must normalize to 200 OK');
      assert.equal(r5.r206ContentRange, null, 'EXT-03: compressed-space Content-Range must be stripped after decompression');
      assert.equal(r5.r206ETag, 'W/"r5-206-strong"', 'EXT-03: strong ETag must be weakened when complete 206+gzip is decoded');
      assert.equal(r5.r206Len, 4000, `GW-07: complete 206+gzip must deliver 4000 plaintext bytes, got ${r5.r206Len}`);
      assert.equal(r5.r206Prefix, '0123456789');
      assert.equal(r5.rRangeStatus, 206, 'EXT-03: Range request must preserve native uncompressed 206');
      assert.equal(r5.rRangeAE, 'identity', 'EXT-03: Range request must force upstream Accept-Encoding=identity');
      assert.equal(r5.rRangeCR, 'bytes 0-9/36');
      assert.equal(r5.rRangeText, '0123456789');
      assert.deepEqual(
        r5.wsFast4001,
        { code: 4001, reason: 'unauthorized', wasClean: true },
        'EXT-01 E2E: immediate server Close(4001) after 101 must preserve exact code/reason/wasClean in browser'
      );
      assert.equal(r5.rDGStatus, 200);
      assert.equal(r5.rDGText, 'R5-DOUBLE-GZIP-OK', 'GW-12: stacked gzip, gzip must decode cleanly');
      assert.equal(r5.r300Status, 200);
      assert.equal(r5.r300H0, '1');
      assert.equal(r5.r300H299, '1');
      assert.equal(r5.r300Text, 'R5-HDR300-OK');
      assert.equal(r5.r1030Status, 502, 'GW-08: >1024 response headers must return clean HTTP 502');
      assert.equal(r5.r1030Text.includes('P2P stream reset'), false, 'GW-08/GW-17: 502 body must not expose raw P2P stream reset');

      // Round 5 GW-01: Evict sandbox Service Worker via CDP ServiceWorker.stopAllWorkers and verify prompt auto-recovery!
      await chrome.client.send('ServiceWorker.enable', {}, tab.sessionId);
      await chrome.client.send('ServiceWorker.stopAllWorkers', {}, tab.sessionId);
      await waitFor(
        async () => {
          const res = await tab
            .evalInChildFrame(
              (u) => isS9Frame(u) && u.includes('/r4-dash'),
              `fetch('/me').then(r => r.status).catch(() => 0)`,
              5_000
            )
            .catch(() => 0);
          return res === 200;
        },
        10_000,
        'GW-01: sandbox fetch() must auto-recover to 200 after ServiceWorker eviction'
      );

      // Round 5 GW-02: Navigating root appFrame to cross-origin 302 returns zero-script interstitial + syncs Set-Cookie + Return restores appFrame!
      await tab.evalInChildFrame(
        (u) => isS9Frame(u) && u.includes('/r4-dash'),
        `location.href = '/r5-ext-302'`
      );
      await waitFor(
        () =>
          tab
            .evalInChildFrame(
              (u) => isS9Frame(u) && u.includes('/r5-ext-302'),
              `Boolean(document.querySelector('a[target="_blank"][rel="noopener noreferrer"]') && document.querySelectorAll('script').length === 0)`
            )
            .catch(() => false),
        10_000,
        'GW-02: cross-origin 302 must render zero-script sandbox interstitial instead of wedging on chrome-error://'
      );
      const interstitialInfo = await tab.evalInChildFrame(
        (u) => isS9Frame(u) && u.includes('/r5-ext-302'),
        `(() => {
          const extA = document.querySelector('a[target="_blank"]');
          const backA = Array.from(document.querySelectorAll('a')).find(a => !a.target);
          return {
            extHref: extA?.getAttribute('href') || '',
            backHref: backA?.getAttribute('href') || '',
            scripts: document.querySelectorAll('script').length,
          };
        })()`
      );
      assert.equal(interstitialInfo.scripts, 0);
      assert.equal(interstitialInfo.extHref, `http://127.0.0.1:${extPort}/ext?sso=1`);
      assert.equal(interstitialInfo.backHref, '/r4-dash');
      await tab.evalInChildFrame(
        (u) => isS9Frame(u) && u.includes('/r5-ext-302'),
        `Array.from(document.querySelectorAll('a')).find(a => !a.target)?.click()`
      );
      await waitFor(
        () =>
          tab
            .evalInChildFrame(
              (u) => isS9Frame(u) && u.includes('/r4-dash'),
              `document.getElementById('r4-dash-h1')?.textContent === 'R4 DASH OK' && document.cookie.includes('r5_sso=ok')`
            )
            .catch(() => false),
        10_000,
        'GW-02: Return button on interstitial must navigate cleanly back to /r4-dash with synced Set-Cookie'
      );

      // EXT-02 E2E: HTML with `CSP: sandbox allow-scripts allow-same-origin; frame-ancestors 'none'`
      // MUST render inside appFrame (frame-ancestors stripped) AND receive patch.js (virtual cookie + hidden SW controller).
      await tab.evalInChildFrame(
        (u) => isS9Frame(u) && u.includes('/r4-dash'),
        `location.href = '/r5-sandbox-scripted'`
      );
      const sbxProbe = await waitFor(
        () =>
          tab
            .evalInChildFrame(
              (u) => isS9Frame(u) && u.includes('/r5-sandbox-scripted'),
              `document.getElementById('sbx-ok')?.textContent === 'SANDBOX-SCRIPTED-OK' ? window.__sbxProbe : null`
            )
            .catch(() => null),
        10_000,
        'EXT-02 E2E: script-enabled sandbox HTML must render and run patch.js inside appFrame'
      );
      assert.equal(sbxProbe.swCtrl, null, 'EXT-02 E2E: patch.js must hide navigator.serviceWorker.controller under script-enabled sandbox CSP');
      assert.ok(sbxProbe.cookie.includes('sbx_ck=ok'), `EXT-02 E2E: virtual document.cookie must work under script-enabled sandbox CSP, got ${sbxProbe.cookie}`);

      assert.deepEqual(tab.getGatewayErrors(), []);
      assert.deepEqual(tab.getExceptions(), []);
      await tab.close();
    } finally {
      if (chrome) await chrome.close();
      if (agentProc) await agentProc.stop();
      if (signalProc) await signalProc.stop();
      for (const s of labSockets) s.destroy();
      for (const s of extSockets) s.destroy();
      labBackend.closeAllConnections?.();
      extServer.closeAllConnections?.();
      await new Promise((resolve) => labBackend.close(resolve));
      await new Promise((resolve) => extServer.close(resolve));
    }
  });

  // ============================================================================
  // Suite 12: Round 7 Black-Box Regressions
  //   12A (BUG-01 + F-05): WebDAV MOVE/COPY same-origin absolute & protocol-relative Destination rewrite (+ cross-origin Fail-Closed 403, zero upstream dial)
  //   12B (BUG-02): Chrome URL Worker script & WebSocket handshake carry real Chrome User-Agent (never Go-http-client/1.1)
  //   12C (BUG-05): RFC 5987-only Content-Disposition ASCII fallback + root download preserves rootClientId / Sec-Fetch-Dest: document
  //   12D (BUG-07): WS inbound 17 MiB -> clean CloseEvent(1009, "frame exceeds 16 MiB") vs 8 MiB control pass
  //   12E (BUG-03): Native <form method="POST"> (named-iframe, same-frame with disabled submit button, multipart/form-data, form.submit())
  // ============================================================================
  test('V8 Suite 12: Round 7 Regressions (WebDAV Destination, Worker/WS UA, RFC 5987 Fallback, WS 17MiB 1009 & Native Form POST)', async () => {
    const sigPort = await getFreePort();
    const backendPort = await getFreePort();
    const chromeProfile = path.join(workDir, 'suite12-profile');
    const dlDir = path.join(workDir, 'suite12-downloads');
    fs.mkdirSync(chromeProfile, { recursive: true });
    fs.mkdirSync(dlDir, { recursive: true });

    const recorded = {
      davDestinations: [],
      workerScriptUa: '',
      wsHandshakeUa: '',
      dlHits: 0,
      afterDlSecFetchDest: '',
    };

    const r7Sockets = new Set();
    const r7Backend = http.createServer((req, res) => {
      const u = new URL(req.url || '/', 'http://127.0.0.1');
      if (u.pathname === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(
          '<!doctype html><html><head><meta charset="utf-8"><title>Round 7 Lab</title></head><body>' +
            '<h1 id="r7-h1">ROUND7 LAB READY</h1>' +
            '</body></html>'
        );
        return;
      }
      if (u.pathname === '/dav/src.txt' && (req.method === 'MOVE' || req.method === 'COPY')) {
        const dest = String(req.headers.destination || '');
        recorded.davDestinations.push({ method: req.method, dest });
        const expectedOriginPrefix = `http://127.0.0.1:${backendPort}/dav/`;
        if (dest.startsWith('/dav/') || dest.startsWith(expectedOriginPrefix)) {
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: true, destination: dest }));
        } else {
          res.writeHead(502, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ok: false, destination: dest }));
        }
        return;
      }
      if (u.pathname === '/ua-worker.js') {
        recorded.workerScriptUa = String(req.headers['user-agent'] || '');
        res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
        res.end(`self.postMessage({ ok: true });`);
        return;
      }
      if (u.pathname === '/dl-rfc5987') {
        recorded.dlHits++;
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Disposition': "attachment; filename*=UTF-8''%E4%B8%AD%E6%96%87.txt",
        });
        res.end('hello-rfc5987');
        return;
      }
      if (u.pathname === '/after-dl') {
        recorded.afterDlSecFetchDest = String(req.headers['sec-fetch-dest'] || '');
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<!doctype html><html><body><div id="after-dl-ok">AFTER_DL_OK</div></body></html>');
        return;
      }
      if (u.pathname === '/forms') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(
          '<!doctype html><html><head><meta charset="utf-8"><title>Forms</title></head><body>' +
            '<h1 id="forms-ready">FORMS READY</h1>' +
            '<iframe id="postSink" name="postSink"></iframe>' +
            '<form id="namedForm" method="POST" action="/form-echo" target="postSink"><input name="who" value="named-ok"></form>' +
            '<form id="sameForm" method="POST" action="/form-echo">' +
            '<input name="field" value="same-ok">' +
            '<button id="subBtn" type="submit" name="btn" value="go">Submit</button>' +
            '</form>' +
            '<form id="mpForm" method="POST" enctype="multipart/form-data" action="/form-echo">' +
            '<input name="mp" value="mp-ok">' +
            '<button id="mpBtn" type="submit" name="btn" value="go">Go</button>' +
            '</form>' +
            '<form id="progForm" method="POST" action="/form-echo">' +
            '<input name="prog" value="direct-ok">' +
            '</form>' +
            '<script>' +
            'document.getElementById("sameForm").addEventListener("submit", () => { document.getElementById("subBtn").disabled = true; });' +
            '</script>' +
            '</body></html>'
        );
        return;
      }
      if (u.pathname === '/form-echo' && req.method === 'POST') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          const ct = String(req.headers['content-type'] || '');
          res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
          res.end(
            `<!doctype html><html><body><pre id="form-result" data-ct="${ct.replace(/"/g, '&quot;')}">${body.replace(/</g, '&lt;')}</pre></body></html>`
          );
        });
        return;
      }
      res.writeHead(404);
      res.end('not found');
    });

    r7Backend.on('connection', (sock) => {
      r7Sockets.add(sock);
      sock.on('close', () => r7Sockets.delete(sock));
    });

    r7Backend.on('upgrade', (req, socket) => {
      const u = new URL(req.url || '/', 'http://127.0.0.1');
      const key = String(req.headers['sec-websocket-key'] || '').trim();
      const accept = crypto
        .createHash('sha1')
        .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
        .digest('base64');
      socket.write(
        'HTTP/1.1 101 Switching Protocols\r\n' +
          'Upgrade: websocket\r\n' +
          'Connection: Upgrade\r\n' +
          `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
      );
      if (u.pathname === '/ws-ua') {
        recorded.wsHandshakeUa = String(req.headers['user-agent'] || '');
        socket.write(encodeServerWsFrame(1, Buffer.from('ua-ok', 'utf8')));
        socket.write(encodeServerWsClose(1000, 'ua-done'));
        socket.end();
        return;
      }
      if (u.pathname === '/ws-8m') {
        const payload = Buffer.alloc(8 * 1024 * 1024, 0x61);
        socket.write(encodeServerWsFrame(1, payload));
        socket.write(encodeServerWsClose(1000, 'ok-8m'));
        socket.end();
        return;
      }
      if (u.pathname === '/ws-17m') {
        const payload = Buffer.alloc(17 * 1024 * 1024, 0x62);
        socket.write(encodeServerWsFrame(1, payload), () => {
          // Keep socket open briefly so WSProxy can read and respond with RFC 6455 Close(1009).
          setTimeout(() => {
            try { socket.end(); } catch { /* ignore */ }
          }, 2000);
        });
        return;
      }
      socket.destroy();
    });

    await new Promise((resolve) => r7Backend.listen(backendPort, '127.0.0.1', resolve));

    const sigSecret = 's12-secret-16bytes-ok';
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
      }, 10_000, 'suite12 signal /healthz');

      agentProc = spawnLoggedProcess(agentBin, [
        '-id', 'r7-node',
        '-signal', `ws://127.0.0.1:${sigPort}/ws`,
        '-signal-secret', sigSecret,
        '-allow-public',
        '-identity-key', path.join(workDir, 'r7-node.key'),
        '-target', `http://127.0.0.1:${backendPort}`,
        '-ice-mdns=false',
        '-stun-servers', 'none',
      ]);
      await waitFor(() => agentProc.getLogs().includes('msg="Agent registered" component=agent node=r7-node'), 10_000, 'suite12 agent reg');

      chrome = await launchHeadlessChrome(chromeProfile, ['--host-resolver-rules=MAP *.localhost 127.0.0.1']);
      await chrome.client.send('Browser.setDownloadBehavior', {
        behavior: 'allow',
        downloadPath: dlDir,
      });

      const tab = await openPageTab(chrome.client, `${portalOrigin}/#r7-node`);
      const sbxSrc = await waitFor(
        () => tab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
        20_000,
        'suite12 appFrame src'
      );
      const sbxOrigin = new URL(sbxSrc).origin;
      const isRootApp = (u) => u.startsWith(sbxOrigin) && !u.includes('/__p2p_gw__/');

      await waitFor(
        () => tab.evalInChildFrame(isRootApp, `document.getElementById('r7-h1')?.textContent === 'ROUND7 LAB READY'`).catch(() => false),
        15_000,
        'suite12 root READY'
      );

      // --- 12A (BUG-01) & 12B (BUG-02) & 12C header check & 12D (BUG-07) ---
      const probeRes = await tab.evalInChildFrame(
        isRootApp,
        `(async () => {
          // 12A: WebDAV MOVE/COPY Destination matrix
          const rAbs = await fetch('/dav/src.txt', {
            method: 'MOVE',
            headers: { Destination: location.origin + '/dav/abs%2Ftarget.txt?k=1' },
          });
          const jAbs = await rAbs.json();

          const rProtoRel = await fetch('/dav/src.txt', {
            method: 'COPY',
            headers: { Destination: '//' + location.host + '/dav/proto-rel.txt' },
          });
          const jProtoRel = await rProtoRel.json();

          const rRel = await fetch('/dav/src.txt', {
            method: 'COPY',
            headers: { Destination: '/dav/rel.txt' },
          });
          const jRel = await rRel.json();

          const rCross = await fetch('/dav/src.txt', {
            method: 'MOVE',
            headers: { Destination: 'https://evil.example/dav/evil.txt' },
          });
          const textCross = await rCross.text();

          // 12B: Dedicated Worker script UA + WebSocket handshake UA
          const workerOk = await new Promise((resolve, reject) => {
            const w = new Worker('/ua-worker.js');
            const t = setTimeout(() => { w.terminate(); reject(new Error('worker timeout')); }, 10000);
            w.onmessage = (ev) => { clearTimeout(t); w.terminate(); resolve(ev.data); };
            w.onerror = (err) => { clearTimeout(t); w.terminate(); reject(new Error(err.message || 'worker err')); };
          });
          const wsUaMsg = await new Promise((resolve, reject) => {
            const ws = new WebSocket('/ws-ua');
            let msg = '';
            const t = setTimeout(() => reject(new Error('ws-ua timeout')), 10000);
            ws.onmessage = (e) => { msg = String(e.data); };
            ws.onclose = (e) => { clearTimeout(t); resolve({ msg, code: e.code }); };
            ws.onerror = () => {};
          });

          // 12C: RFC 5987-only Content-Disposition dual-write check
          const dlResp = await fetch('/dl-rfc5987');
          const dlCd = dlResp.headers.get('content-disposition');
          await dlResp.arrayBuffer();

          // 12D: WebSocket 8 MiB control + 17 MiB oversize -> 1009
          const ws8m = await new Promise((resolve, reject) => {
            const ws = new WebSocket('/ws-8m');
            let msgs = 0;
            let lastLen = 0;
            const t = setTimeout(() => reject(new Error('ws-8m timeout')), 20000);
            ws.onmessage = (e) => { msgs++; lastLen = typeof e.data === 'string' ? e.data.length : e.data.byteLength; };
            ws.onclose = (e) => { clearTimeout(t); resolve({ msgs, lastLen, code: e.code, wasClean: e.wasClean, reason: e.reason }); };
            ws.onerror = () => {};
          });
          const ws17m = await new Promise((resolve, reject) => {
            const ws = new WebSocket('/ws-17m');
            let msgs = 0;
            const t = setTimeout(() => reject(new Error('ws-17m timeout')), 20000);
            ws.onmessage = () => { msgs++; };
            ws.onclose = (e) => { clearTimeout(t); resolve({ msgs, code: e.code, wasClean: e.wasClean, reason: e.reason }); };
            ws.onerror = () => {};
          });

          return {
            dav: {
              abs: { status: rAbs.status, dest: jAbs.destination },
              protoRel: { status: rProtoRel.status, dest: jProtoRel.destination },
              rel: { status: rRel.status, dest: jRel.destination },
              cross: { status: rCross.status, body: textCross },
            },
            workerOk,
            wsUaMsg,
            dlCd,
            ws8m,
            ws17m,
          };
        })()`,
        45_000
      );

      // Assert 12A (BUG-01)
      assert.equal(probeRes.dav.abs.status, 201);
      assert.equal(probeRes.dav.abs.dest, `http://127.0.0.1:${backendPort}/dav/abs%2Ftarget.txt?k=1`);
      assert.equal(probeRes.dav.protoRel.status, 201);
      assert.equal(probeRes.dav.protoRel.dest, `http://127.0.0.1:${backendPort}/dav/proto-rel.txt`);
      assert.equal(probeRes.dav.rel.status, 201);
      assert.equal(probeRes.dav.rel.dest, '/dav/rel.txt');
      assert.equal(probeRes.dav.cross.status, 403, 'F-05: cross-origin WebDAV Destination MUST fail closed with HTTP 403');
      assert.match(probeRes.dav.cross.body, /destination not allowed/i);
      assert.equal(
        recorded.davDestinations.some((d) => d.dest.includes('evil.example')),
        false,
        `F-05: cross-origin Destination MUST NOT reach upstream, got: ${JSON.stringify(recorded.davDestinations)}`
      );

      // Assert 12B (BUG-02)
      assert.deepEqual(probeRes.workerOk, { ok: true });
      assert.equal(probeRes.wsUaMsg.msg, 'ua-ok');
      assert.match(recorded.workerScriptUa, /Chrome\//, `BUG-02: Worker script UA must be real Chrome UA, got ${JSON.stringify(recorded.workerScriptUa)}`);
      assert.ok(!recorded.workerScriptUa.includes('Go-http-client'), `BUG-02: Worker UA leaked Go-http-client: ${recorded.workerScriptUa}`);
      assert.match(recorded.wsHandshakeUa, /Chrome\//, `BUG-02: WS handshake UA must be real Chrome UA, got ${JSON.stringify(recorded.wsHandshakeUa)}`);
      assert.ok(!recorded.wsHandshakeUa.includes('Go-http-client'), `BUG-02: WS UA leaked Go-http-client: ${recorded.wsHandshakeUa}`);

      // Assert 12C header synthesis (BUG-05)
      assert.equal(
        probeRes.dlCd,
        `attachment; filename="download.txt"; filename*=UTF-8''%E4%B8%AD%E6%96%87.txt`,
        'BUG-05: RFC 5987-only Content-Disposition must gain ASCII filename="download.txt"'
      );

      // Assert 12D (BUG-07)
      assert.equal(probeRes.ws8m.msgs, 1);
      assert.equal(probeRes.ws8m.lastLen, 8 * 1024 * 1024);
      assert.equal(probeRes.ws8m.code, 1000);
      assert.equal(probeRes.ws17m.msgs, 0, 'BUG-07: 17 MiB oversize WS must never deliver partial message');
      assert.equal(probeRes.ws17m.code, 1009, `BUG-07: expected close 1009, got ${JSON.stringify(probeRes.ws17m)}`);
      assert.equal(probeRes.ws17m.wasClean, true);
      assert.equal(probeRes.ws17m.reason, 'frame exceeds 16 MiB');

      // --- 12C secondary (BUG-05): non-committing root download preserves rootClientId -> subsequent nav has Sec-Fetch-Dest: document ---
      const hitsBefore = recorded.dlHits;
      await tab.evalInChildFrame(isRootApp, `location.assign('/dl-rfc5987'); true;`);
      await waitFor(() => recorded.dlHits > hitsBefore, 10_000, 'suite12 root download hit');
      await waitFor(
        () => fs.readdirSync(dlDir).some((f) => !f.endsWith('.crdownload') && !f.endsWith('.tmp')),
        10_000,
        'suite12 root download file committed'
      );
      await tab.evalInChildFrame(isRootApp, `location.assign('/after-dl'); true;`);
      await waitFor(
        () => tab.evalInChildFrame(isRootApp, `document.getElementById('after-dl-ok')?.textContent === 'AFTER_DL_OK'`).catch(() => false),
        15_000,
        'suite12 /after-dl loaded'
      );
      assert.equal(
        recorded.afterDlSecFetchDest,
        'document',
        `BUG-05 secondary: post-download root navigation must retain Sec-Fetch-Dest: document, got ${JSON.stringify(recorded.afterDlSecFetchDest)}`
      );

      // --- 12E (BUG-03): Native <form method="POST"> (named-iframe, same-frame with disabled submit button, multipart, programmatic form.submit()) ---
      const goForms = async () => {
        await tab.evalInChildFrame(isRootApp, `location.assign('/forms'); true;`);
        await waitFor(
          () => tab.evalInChildFrame(isRootApp, `document.getElementById('forms-ready')?.textContent === 'FORMS READY'`).catch(() => false),
          15_000,
          'suite12 /forms READY'
        );
      };

      // 1. Named-iframe POST
      await goForms();
      await tab.evalInChildFrame(isRootApp, `document.getElementById('namedForm').requestSubmit(); true;`);
      await waitFor(
        () =>
          tab
            .evalInChildFrame(
              isRootApp,
              `document.getElementById('postSink')?.contentDocument?.getElementById('form-result')?.textContent || ''`
            )
            .then((t) => t === 'who=named-ok')
            .catch(() => false),
        15_000,
        'suite12 named-iframe POST result'
      );

      // 2. Same-frame POST with submitter button that disables itself inside `submit` handler
      //    (HTML excludes disabled submitter from entry list -> body is `field=same-ok`, while still navigating;
      //     old preventDefault + requestSubmit(submitter) would fail to submit a disabled button!)
      await tab.evalInChildFrame(isRootApp, `document.getElementById('subBtn').click(); true;`);
      await waitFor(
        () =>
          tab
            .evalInChildFrame(isRootApp, `document.getElementById('form-result')?.textContent || ''`)
            .then((t) => t === 'field=same-ok')
            .catch(() => false),
        15_000,
        'suite12 same-frame POST with submitter disable'
      );

      // 3. Same-frame multipart/form-data POST via clicked submitter button (preserves submitter name=value)
      await goForms();
      await tab.evalInChildFrame(isRootApp, `document.getElementById('mpBtn').click(); true;`);
      await waitFor(
        () =>
          tab
            .evalInChildFrame(
              isRootApp,
              `(() => { const el = document.getElementById('form-result'); return el ? (el.dataset.ct || '') + '|' + el.textContent : ''; })()`
            )
            .then((s) => s.includes('multipart/form-data') && s.includes('mp-ok') && s.includes('name="btn"') && s.includes('go'))
            .catch(() => false),
        15_000,
        'suite12 multipart/form-data POST with submitter field'
      );

      // 4. Programmatic form.submit()
      await goForms();
      await tab.evalInChildFrame(isRootApp, `document.getElementById('progForm').submit(); true;`);
      await waitFor(
        () =>
          tab
            .evalInChildFrame(isRootApp, `document.getElementById('form-result')?.textContent || ''`)
            .then((t) => t === 'prog=direct-ok')
            .catch(() => false),
        15_000,
        'suite12 programmatic form.submit() POST'
      );

      assert.deepEqual(tab.getGatewayErrors(), []);
      assert.deepEqual(tab.getExceptions(), []);
      await tab.close();
    } finally {
      if (chrome) await chrome.close();
      if (agentProc) await agentProc.stop();
      await signalProc.stop();
      for (const s of r7Sockets) s.destroy();
      r7Backend.closeAllConnections?.();
      await new Promise((resolve) => r7Backend.close(resolve));
    }
  });
}
