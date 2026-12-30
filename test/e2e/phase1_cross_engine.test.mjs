/**
 * Phase 1 (v5.1.1) 3-Engine Playwright Regression Suite (Chromium + Firefox + WebKit)
 *
 * Verifies against REAL compiled `bin/signal` (-tags embedweb) + `bin/agent` + Signal Spy:
 *   - WC-01: `navigator.sendBeacon()` in `about:blank` / `about:srcdoc` child iframes (zero signal
 *     leaks), `backendOrigin` tunnel rewriting, CookieMirror synchronous inline sync, W3C §3.1
 *     validation/64 KiB quota, and true cross-origin native passthrough with zero internal headers.
 *   - WC-02: All 5 `Referrer-Policy` / `<meta name="referrer">` / `<form rel="noreferrer">` POST
 *     scenarios (`A1`–`A5`), cross-origin POST `Origin: null` + zero `Referer` privacy proof,
 *     and 403 navigation error card rendering inside nested & COI (`?coi=1`) iframes.
 *   - WC-03: `<meta http-equiv="Content-Security-Policy">` before `<meta charset>`, without
 *     `<meta charset>`, and in `<head>`-less minimal HTML (while preserving upstream `<meta>` CSP).
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import { createRequire } from 'node:module';
import net from 'node:net';
import path from 'node:path';
import {
  buildV7Binaries,
  createTempWorkdir,
  findBrowserBinary,
  spawnLoggedProcess,
  waitFor,
} from './cdp_harness.mjs';

const require = createRequire(import.meta.url);
const REQUIRE_CROSS_ENGINE = process.env.REQUIRE_CROSS_ENGINE === '1';

function loadPlaywrightCore() {
  const candidates = [];
  if (process.env.PLAYWRIGHT_CORE_PATH) {
    candidates.push(path.resolve(process.env.PLAYWRIGHT_CORE_PATH));
  }
  candidates.push('playwright-core', 'playwright');
  for (const modId of candidates) {
    try {
      const pw = require(modId);
      if (pw && pw.chromium && pw.firefox && pw.webkit) return pw;
    } catch {
      // try next
    }
  }
  return null;
}

function parseLocalTarget(hostHeader, urlStr) {
  let hostPort = '';
  if (urlStr && /^https?:\/\//i.test(urlStr)) {
    try {
      hostPort = new URL(urlStr).host;
    } catch {
      // ignore
    }
  }
  if (!hostPort && hostHeader) hostPort = hostHeader;
  const trimmed = hostPort.trim();
  const colonIdx = trimmed.lastIndexOf(':');
  const hostname = (colonIdx > 0 ? trimmed.slice(0, colonIdx) : trimmed).toLowerCase();
  const port = colonIdx > 0 ? Number(trimmed.slice(colonIdx + 1)) : 80;
  const isLocal =
    hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === '127.0.0.1';
  if (!isLocal || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { hostname, port, hostHeader: trimmed };
}

function startLocalhostProxy() {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const target = parseLocalTarget(req.headers.host, req.url);
      if (!target) {
        res.writeHead(502, { 'Content-Type': 'text/plain' });
        res.end('localhost-only proxy');
        return;
      }
      let pathPart = req.url || '/';
      if (/^(?:https?|wss?):\/\//i.test(pathPart)) {
        try {
          const u = new URL(pathPart);
          pathPart = `${u.pathname}${u.search}`;
        } catch {
          pathPart = '/';
        }
      }
      const headers = { ...req.headers };
      delete headers['proxy-connection'];
      headers.host = target.hostHeader;
      const upReq = http.request(
        { hostname: '127.0.0.1', port: target.port, method: req.method, path: pathPart, headers },
        (upRes) => {
          res.writeHead(upRes.statusCode || 502, upRes.statusMessage, upRes.headers);
          upRes.pipe(res);
        }
      );
      upReq.on('error', (err) => {
        if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'text/plain' });
        res.end(String(err));
      });
      req.pipe(upReq);
    });
    server.on('upgrade', (req, clientSock, head) => {
      const target = parseLocalTarget(req.headers.host, req.url);
      if (!target) {
        clientSock.destroy();
        return;
      }
      let pathPart = req.url || '/';
      if (/^(?:https?|wss?):\/\//i.test(pathPart)) {
        try {
          const u = new URL(pathPart);
          pathPart = `${u.pathname}${u.search}`;
        } catch {
          pathPart = '/';
        }
      }
      const upSock = net.connect(target.port, '127.0.0.1', () => {
        let raw = `${req.method} ${pathPart} HTTP/1.1\r\n`;
        for (let i = 0; i < req.rawHeaders.length; i += 2) {
          if (req.rawHeaders[i].toLowerCase() === 'proxy-connection') continue;
          raw += `${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}\r\n`;
        }
        upSock.write(`${raw}\r\n`);
        if (head && head.length > 0) upSock.write(head);
        clientSock.pipe(upSock);
        upSock.pipe(clientSock);
      });
      upSock.on('error', () => clientSock.destroy());
      clientSock.on('error', () => upSock.destroy());
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      resolve({
        port,
        close: () =>
          new Promise((r) => {
            server.closeAllConnections?.();
            server.close(() => r());
          }),
      });
    });
  });
}

function startSignalSpy(upstreamPort) {
  return new Promise((resolve, reject) => {
    const requests = [];
    const server = http.createServer((req, res) => {
      const entry = {
        method: req.method || 'GET',
        host: req.headers.host || '',
        path: req.url || '/',
        status: 0,
      };
      requests.push(entry);
      const upReq = http.request(
        {
          hostname: '127.0.0.1',
          port: upstreamPort,
          method: req.method,
          path: req.url || '/',
          headers: { ...req.headers },
        },
        (upRes) => {
          entry.status = upRes.statusCode || 502;
          res.writeHead(entry.status, upRes.statusMessage, upRes.headers);
          upRes.pipe(res);
        }
      );
      upReq.on('error', (err) => {
        entry.status = 502;
        if (!res.headersSent) res.writeHead(502, { 'Content-Type': 'text/plain' });
        res.end(String(err));
      });
      req.pipe(upReq);
    });
    server.on('upgrade', (req, clientSock, head) => {
      requests.push({
        method: 'UPGRADE',
        host: req.headers.host || '',
        path: req.url || '/',
        status: 101,
      });
      const upSock = net.connect(upstreamPort, '127.0.0.1', () => {
        let raw = `${req.method} ${req.url || '/'} HTTP/1.1\r\n`;
        for (let i = 0; i < req.rawHeaders.length; i += 2) {
          raw += `${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}\r\n`;
        }
        upSock.write(`${raw}\r\n`);
        if (head && head.length > 0) upSock.write(head);
        clientSock.pipe(upSock);
        upSock.pipe(clientSock);
      });
      upSock.on('error', () => clientSock.destroy());
      clientSock.on('error', () => upSock.destroy());
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      resolve({
        port: server.address().port,
        requests,
        close: () =>
          new Promise((r) => {
            server.closeAllConnections?.();
            server.close(() => r());
          }),
      });
    });
  });
}

function assertZeroSignalLeaks(spyRequests, fromIdx, engineLabel) {
  const leaks = spyRequests.slice(fromIdx).filter((entry) => {
    const rawPath = entry.path || '/';
    let pathname = rawPath.split('?', 1)[0];
    let hasQuery = rawPath.includes('?');
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(rawPath)) {
      try {
        const u = new URL(rawPath);
        pathname = u.pathname;
        hasQuery = u.search.length > 0;
      } catch {
        // fail closed
      }
    }
    const isSandboxHost = (entry.host || '').toLowerCase().startsWith('sbx-');
    const methodUpper = (entry.method || 'GET').toUpperCase();
    const status = entry.status || 0;
    const isGatewayStatic =
      pathname === '/__p2p_gw__/sw.js' ||
      pathname === '/__p2p_gw__/bridge.html' ||
      pathname === '/__p2p_gw__/favicon.svg' ||
      pathname.startsWith('/__p2p_gw__/assets/') ||
      (!isSandboxHost && /^\/__p2p_gw__\/portal(?:\.[0-9a-f]+)?\.(?:js|css)$/i.test(pathname));
    if (isGatewayStatic && (methodUpper === 'GET' || methodUpper === 'HEAD') && status >= 200 && status < 400) {
      return false;
    }
    if (!isSandboxHost && (pathname === '/favicon.svg' || pathname === '/favicon.ico')) {
      return false;
    }
    if (
      !isSandboxHost &&
      (pathname === '/ws' ||
        pathname.startsWith('/ws/') ||
        pathname === '/healthz' ||
        ((pathname === '/' || pathname === '/index.html') &&
          (methodUpper === 'GET' || methodUpper === 'HEAD') &&
          (!hasQuery || rawPath === '/?coi=1')))
    ) {
      return false;
    }
    return true;
  });
  assert.deepEqual(
    leaks,
    [],
    `${engineLabel}: unexpected traffic leaked to signaling server: ${JSON.stringify(leaks)}`
  );
}

function readReqBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
  });
}

function startExternalSpy() {
  return new Promise((resolve, reject) => {
    const hits = [];
    const server = http.createServer(async (req, res) => {
      const body = await readReqBody(req);
      hits.push({
        method: req.method,
        url: req.url,
        body,
        origin: req.headers.origin ?? null,
        referer: req.headers.referer ?? null,
        cookieMutations: req.headers['x-p2p-cookie-mutations'] ?? null,
        bodyLengthHint: req.headers['x-p2p-body-length'] ?? null,
      });
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Access-Control-Allow-Origin': req.headers.origin || '*',
        'Access-Control-Allow-Credentials': 'true',
      });
      res.end('EXT-OK');
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      resolve({
        port,
        origin: `http://127.0.0.1:${port}`,
        hits,
        close: () =>
          new Promise((r) => {
            server.closeAllConnections?.();
            server.close(() => r());
          }),
      });
    });
  });
}

function startPhase1Backend(extOrigin) {
  return new Promise((resolve, reject) => {
    let backendOrigin = '';
    const beaconHits = [];
    const postHits = [];
    const coiReports = [];

    const sendHtml = (res, html, extraHeaders = {}, omitCharset = false) => {
      res.writeHead(200, {
        'Content-Type': omitCharset ? 'text/html' : 'text/html; charset=utf-8',
        'Cache-Control': 'no-store',
        ...extraHeaders,
      });
      res.end(html);
    };

    const server = http.createServer(async (req, res) => {
      const u = new URL(req.url || '/', 'http://127.0.0.1');

      if (u.pathname === '/' || u.pathname === '/index.html') {
        sendHtml(
          res,
          `<!doctype html><html><head><meta charset="utf-8"><title>Phase1 Test App</title></head>
<body>
  <h1 id="app-status">READY</h1>
  <script>
    window.__BACKEND_ORIGIN__ = ${JSON.stringify(backendOrigin)};
    window.__EXT_ORIGIN__ = ${JSON.stringify(extOrigin)};
  </script>
</body></html>`
        );
        return;
      }

      if (u.pathname === '/api/beacon') {
        const body = await readReqBody(req);
        beaconHits.push({
          from: u.searchParams.get('from') || '',
          body,
          cookie: req.headers.cookie || '',
          secFetchSite: req.headers['sec-fetch-site'] || '',
        });
        res.writeHead(204, { 'Cache-Control': 'no-store' });
        res.end();
        return;
      }

      if (u.pathname === '/api/coi-report') {
        const body = await readReqBody(req);
        try {
          coiReports.push(JSON.parse(body));
        } catch {
          coiReports.push({ raw: body });
        }
        res.writeHead(204, { 'Cache-Control': 'no-store' });
        res.end();
        return;
      }

      if (u.pathname === '/coi-probe') {
        sendHtml(
          res,
          `<!doctype html><html><head><meta charset="utf-8"><title>COI 403 Probe</title></head><body>
  <h1 id="app-status">READY</h1>
  <script>
    (async () => {
      const box = document.createElement('div');
      box.innerHTML = '<iframe id="c403" name="card403" referrerpolicy="no-referrer" src="/wc02-unbound-403"></iframe>';
      document.body.appendChild(box);
      const ifr = document.getElementById('c403');
      let renderedText = '';
      const deadline = Date.now() + 10000;
      while (Date.now() < deadline) {
        try {
          const txt = ifr.contentDocument?.body?.textContent || '';
          if (txt.includes('HTTP 403') && txt.includes('Access Blocked (Sandbox Policy)')) {
            renderedText = txt.slice(0, 200);
            break;
          }
        } catch {
          // still loading or cross-origin error page
        }
        await new Promise((r) => setTimeout(r, 100));
      }
      await fetch('/api/coi-report', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          crossOriginIsolated: self.crossOriginIsolated === true,
          rendered403: renderedText.includes('HTTP 403') && renderedText.includes('Access Blocked (Sandbox Policy)'),
          snippet: renderedText,
        }),
      });
    })();
  </script>
</body></html>`
        );
        return;
      }

      if (u.pathname === '/api/form-post') {
        const body = await readReqBody(req);
        const tag = u.searchParams.get('tag') || '';
        postHits.push({ tag, body, origin: req.headers.origin || '', referer: req.headers.referer || '' });
        sendHtml(res, `<!doctype html><html><body><div id="post-res">POST-OK:${tag}:${body}</div></body></html>`);
        return;
      }

      // WC-02 A1: HTTP Referrer-Policy comma-list (`origin, no-referrer`) + child iframe POST + cross-origin POST
      if (u.pathname === '/wc02-a1') {
        sendHtml(
          res,
          `<!doctype html><html><head><meta charset="utf-8"></head><body>
  <div id="page-ready">A1</div>
  <iframe name="childA1"></iframe>
  <iframe name="extFrame"></iframe>
  <form id="f-a1" method="POST" action="/api/form-post?tag=a1" target="childA1"><input name="k" value="v1"></form>
  <form id="f-ext" method="POST" action="${extOrigin}/ext-post" target="extFrame"><input name="k" value="ext"></form>
</body></html>`,
          { 'Referrer-Policy': 'origin, no-referrer' }
        );
        return;
      }

      // WC-02 A2: HTTP Referrer-Policy: no-referrer + same-frame POST
      if (u.pathname === '/wc02-a2') {
        sendHtml(
          res,
          `<!doctype html><html><head><meta charset="utf-8"></head><body>
  <div id="page-ready">A2</div>
  <form id="f-a2" method="POST" action="/api/form-post?tag=a2"><input name="k" value="v2"></form>
</body></html>`,
          { 'Referrer-Policy': 'no-referrer' }
        );
        return;
      }

      // WC-02 A3a: <meta name="referrer" content="no-referrer"> + child about:blank iframe POST + same-frame POST
      if (u.pathname === '/wc02-a3') {
        sendHtml(
          res,
          `<!doctype html><html><head><meta charset="utf-8"><meta id="rm" name="referrer" content="no-referrer"></head><body>
  <div id="page-ready">A3</div>
  <iframe name="childA3"></iframe>
  <form id="f-a3-child" method="POST" action="/api/form-post?tag=a3-child" target="childA3"><input name="k" value="c3"></form>
  <form id="f-a3-self" method="POST" action="/api/form-post?tag=a3-self"><input name="k" value="s3"></form>
</body></html>`
        );
        return;
      }

      // WC-02 A3b: <meta name="REFERRER" content="never"> + same-frame POST
      if (u.pathname === '/wc02-a3-never') {
        sendHtml(
          res,
          `<!doctype html><html><head><meta charset="utf-8"><meta name="REFERRER" content="never"></head><body>
  <div id="page-ready">A3N</div>
  <form id="f-a3n" method="POST" action="/api/form-post?tag=a3-never"><input name="k" value="n3"></form>
</body></html>`
        );
        return;
      }

      // WC-02 A4 & A5: <form rel="noreferrer"> child iframe + same-frame POST
      if (u.pathname === '/wc02-a45') {
        sendHtml(
          res,
          `<!doctype html><html><head><meta charset="utf-8"></head><body>
  <div id="page-ready">A45</div>
  <iframe name="childA4"></iframe>
  <form id="f-a4" method="POST" rel="noreferrer" action="/api/form-post?tag=a4" target="childA4"><input name="k" value="v4"></form>
  <form id="f-a5" method="POST" rel="noreferrer" action="/api/form-post?tag=a5"><input name="k" value="v5"></form>
</body></html>`
        );
        return;
      }

      // WC-03: Three <meta http-equiv="Content-Security-Policy"> layouts (ALL omit HTTP charset=!)
      const cspBody = `<script>
  window.__WC03_RES__ = {
    appRan: true,
    patchInstalled: Boolean(window.__P2P_GW_PATCH_INSTALLED__),
    cspViolation: false,
  };
  document.addEventListener('securitypolicyviolation', (ev) => {
    if ((ev.blockedURI || '').includes('blocked-by-meta-csp')) {
      window.__WC03_RES__.cspViolation = true;
    }
  });
</script><script src="/blocked-by-meta-csp.js"></script>`;

      if (u.pathname === '/wc03-before-charset') {
        sendHtml(
          res,
          `<!doctype html><html><head><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'"><meta charset="utf-8"></head><body>${cspBody}</body></html>`,
          {},
          true
        );
        return;
      }
      if (u.pathname === '/wc03-no-charset') {
        sendHtml(
          res,
          `<!doctype html><html><head><title>NoCharset</title><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'"></head><body>${cspBody}</body></html>`,
          {},
          true
        );
        return;
      }
      if (u.pathname === '/wc03-headless') {
        sendHtml(
          res,
          `<!doctype html><meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'">${cspBody}`,
          {},
          true
        );
        return;
      }
      if (u.pathname === '/blocked-by-meta-csp.js') {
        res.writeHead(200, { 'Content-Type': 'application/javascript' });
        res.end('window.__WC03_RES__.externalRan = true;');
        return;
      }

      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('not found');
    });

    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const port = server.address().port;
      backendOrigin = `http://127.0.0.1:${port}`;
      resolve({
        port,
        backendOrigin,
        beaconHits,
        postHits,
        coiReports,
        close: () =>
          new Promise((r) => {
            server.closeAllConnections?.();
            server.close(() => r());
          }),
      });
    });
  });
}

async function openAuthenticatedAppFrame(page, portalUrl, password) {
  const consoleErrors = [];
  const pageErrors = [];
  page.on('console', (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text());
  });
  page.on('pageerror', (err) => pageErrors.push(String(err)));

  await page.goto(portalUrl, { waitUntil: 'domcontentloaded' });
  const pwInput = page.locator('.p2p-modal-form input[type="password"]');
  await pwInput.waitFor({ state: 'visible', timeout: 20_000 });
  await pwInput.fill(password);
  await page.evaluate(() => document.querySelector('.p2p-modal-form')?.requestSubmit());

  const sbxSrc = await waitFor(
    async () => {
      const src = await page.evaluate(
        () => document.querySelector('iframe.p2p-app-frame')?.getAttribute('src') || null
      );
      return src && /^http:\/\/sbx-[0-9a-f]{24}\.localhost:/i.test(src) ? src : null;
    },
    25_000,
    'appFrame mount'
  );
  const sbxOrigin = new URL(sbxSrc).origin;

  const findAppFrame = async () => {
    const byUrl = page
      .frames()
      .find((f) => f.url().startsWith(sbxOrigin) && !f.url().includes('/__p2p_gw__/'));
    if (byUrl) return byUrl;
    // Firefox Fission + COOP/COEP (?coi=1) can leave cross-origin Frame.url() empty in
    // Playwright's page.frames() list; resolve via elementHandle().contentFrame() instead.
    const handle = await page.locator('iframe.p2p-app-frame').elementHandle().catch(() => null);
    return handle ? await handle.contentFrame().catch(() => null) : null;
  };

  const appFrame = await waitFor(
    async () => {
      const f = await findAppFrame();
      if (!f) return null;
      return (await f.evaluate(() => document.getElementById('app-status')?.textContent === 'READY').catch(() => false))
        ? f
        : null;
    },
    25_000,
    'appFrame READY'
  );

  return { appFrame, sbxOrigin, findAppFrame, consoleErrors, pageErrors };
}

async function navigateAppFrame(appFrame, findAppFrame, targetPath, waitReadyText) {
  await appFrame.evaluate((p) => {
    location.href = p;
  }, targetPath);
  return waitFor(
    async () => {
      const f = await findAppFrame();
      if (!f || !f.url().includes(targetPath)) return null;
      if (!waitReadyText) return f;
      const txt = await f.evaluate(() => document.getElementById('page-ready')?.textContent || '').catch(() => '');
      return txt === waitReadyText ? f : null;
    },
    20_000,
    `navigate ${targetPath}`
  );
}

async function runWc01Checks(appFrame, backend, extSpy, engineLabel) {
  const bStart = backend.beaconHits.length;
  const eStart = extSpy.hits.length;

  const res = await appFrame.evaluate(async () => {
    // 1. W3C §3.1 negative checks: >64 KiB -> false, ReadableStream -> TypeError, non-HTTP(S) -> TypeError
    const overQuota = navigator.sendBeacon('/api/beacon?from=over', 'x'.repeat(65_537));
    let streamThrew = false;
    try {
      navigator.sendBeacon('/api/beacon?from=stream', new ReadableStream({ start(c) { c.close(); } }));
    } catch (e) {
      streamThrew = e instanceof TypeError;
    }
    let badSchemeThrew = false;
    try {
      navigator.sendBeacon('javascript:void(0)', 'x');
    } catch (e) {
      badSchemeThrew = e instanceof TypeError;
    }

    // 2. CookieMirror synchronous race: set cookie immediately before same-origin sendBeacon
    document.cookie = 'bc_sync=77; path=/';
    const okCookie = navigator.sendBeacon('/api/beacon?from=cookie', 'from-cookie');

    // 3. backendOrigin rewriting -> goes via tunnel (NOT cross-site direct)
    const okBackend = navigator.sendBeacon(
      window.__BACKEND_ORIGIN__ + '/api/beacon?from=backend',
      'from-backend'
    );

    // 4. about:blank child iframe sendBeacon (zero leak to signaling!)
    const blankIfr = document.createElement('iframe');
    document.body.appendChild(blankIfr);
    const okBlank = blankIfr.contentWindow.navigator.sendBeacon(
      '/api/beacon?from=blank-iframe',
      'from-blank'
    );

    // 4b. about:blank stateful url.toString() TOCTOU check: must coerce strictly once and never leak!
    let toctouCalls = 0;
    const toctouUrl = {
      toString() {
        toctouCalls += 1;
        return toctouCalls === 1
          ? window.__EXT_ORIGIN__ + '/ext-toctou'
          : '/api/beacon?from=toctou-leak';
      },
    };
    const okToctou = blankIfr.contentWindow.navigator.sendBeacon(toctouUrl, 'toctou-body');

    // 5. about:srcdoc child iframe sendBeacon
    const srcdocIfr = document.createElement('iframe');
    srcdocIfr.srcdoc = '<!doctype html><html><body>srcdoc</body></html>';
    const srcdocLoaded = new Promise((r) => srcdocIfr.addEventListener('load', r, { once: true }));
    document.body.appendChild(srcdocIfr);
    await srcdocLoaded;
    const okSrcdoc = srcdocIfr.contentWindow.navigator.sendBeacon(
      '/api/beacon?from=srcdoc-iframe',
      'from-srcdoc'
    );

    // 6. True cross-origin sendBeacon -> passes natively with ZERO internal headers
    const okExt = navigator.sendBeacon(window.__EXT_ORIGIN__ + '/ext-beacon', 'ext-ping');

    return {
      overQuota,
      streamThrew,
      badSchemeThrew,
      okCookie,
      okBackend,
      okBlank,
      toctouCalls,
      okToctou,
      okSrcdoc,
      okExt,
    };
  });

  assert.equal(res.overQuota, false, `${engineLabel}: >64 KiB sendBeacon must return false`);
  assert.equal(res.streamThrew, true, `${engineLabel}: ReadableStream must throw TypeError`);
  assert.equal(res.badSchemeThrew, true, `${engineLabel}: non-HTTP(S) URL must throw TypeError`);
  assert.equal(res.okCookie, true);
  assert.equal(res.okBackend, true);
  assert.equal(res.okBlank, true);
  assert.equal(res.toctouCalls, 1, `${engineLabel}: sendBeacon must coerce stateful url strictly once`);
  assert.equal(res.okToctou, true);
  assert.equal(res.okSrcdoc, true);
  assert.equal(res.okExt, true);

  await waitFor(
    () => {
      const slice = backend.beaconHits.slice(bStart);
      const froms = new Set(slice.map((h) => h.from));
      return froms.has('cookie') && froms.has('backend') && froms.has('blank-iframe') && froms.has('srcdoc-iframe');
    },
    15_000,
    `${engineLabel}: WC-01 backend beacons`
  );
  const hits = Object.fromEntries(backend.beaconHits.slice(bStart).map((h) => [h.from, h]));
  assert.match(hits.cookie.cookie, /bc_sync=77/, `${engineLabel}: CookieMirror must sync inline on sendBeacon`);
  assert.equal(hits.backend.body, 'from-backend');
  assert.notEqual(hits.backend.secFetchSite, 'cross-site', `${engineLabel}: backendOrigin beacon must tunnel`);
  assert.match(hits.backend.cookie, /bc_sync=77/, `${engineLabel}: rewritten backendOrigin beacon must carry tunnel cookie`);
  assert.equal(hits['blank-iframe'].body, 'from-blank');
  assert.equal(hits['srcdoc-iframe'].body, 'from-srcdoc');

  await waitFor(
    () => extSpy.hits.slice(eStart).some((h) => h.url === '/ext-beacon'),
    10_000,
    `${engineLabel}: WC-01 external beacon`
  );
  const extBeacon = extSpy.hits.slice(eStart).find((h) => h.url === '/ext-beacon');
  assert.equal(extBeacon.body, 'ext-ping');
  assert.equal(extBeacon.cookieMutations, null, `${engineLabel}: cross-origin beacon must not carry X-P2P-Cookie-Mutations`);
  assert.equal(extBeacon.bodyLengthHint, null, `${engineLabel}: cross-origin beacon must not carry X-P2P-Body-Length`);
}

async function runWc02Checks(page, appFrame, findAppFrame, extSpy, engineLabel) {
  // A1: HTTP Referrer-Policy: origin, no-referrer + child iframe POST + cross-origin POST privacy proof
  const fA1 = await navigateAppFrame(appFrame, findAppFrame, '/wc02-a1', 'A1');
  const extStart = extSpy.hits.length;
  await fA1.evaluate(() => {
    document.getElementById('f-a1').requestSubmit();
    document.getElementById('f-ext').requestSubmit();
  });
  await waitFor(
    async () => {
      const child = fA1.childFrames().find((cf) => cf.name() === 'childA1');
      if (!child) return false;
      const txt = await child.evaluate(() => document.getElementById('post-res')?.textContent || '').catch(() => '');
      return txt.includes('POST-OK:a1:k=v1');
    },
    15_000,
    `${engineLabel}: WC-02 A1 child iframe POST`
  );
  await waitFor(
    () => extSpy.hits.slice(extStart).some((h) => h.url === '/ext-post'),
    15_000,
    `${engineLabel}: WC-02 cross-origin POST`
  );
  const extPost = extSpy.hits.slice(extStart).find((h) => h.url === '/ext-post');
  assert.equal(extPost.origin, 'null', `${engineLabel}: cross-origin POST must keep Origin: null`);
  assert.equal(extPost.referer, null, `${engineLabel}: cross-origin POST must omit Referer`);

  // A2: HTTP Referrer-Policy: no-referrer + same-frame POST
  const fA2 = await navigateAppFrame(fA1, findAppFrame, '/wc02-a2', 'A2');
  await fA2.evaluate(() => document.getElementById('f-a2').requestSubmit());
  await waitFor(
    async () => {
      const cur = await findAppFrame();
      const txt = await cur?.evaluate(() => document.getElementById('post-res')?.textContent || '').catch(() => '');
      return txt && txt.includes('POST-OK:a2:k=v2');
    },
    15_000,
    `${engineLabel}: WC-02 A2 same-frame POST`
  );

  // A3a: <meta name="referrer" content="no-referrer"> + child about:blank iframe POST + restore + same-frame POST
  const fA3 = await navigateAppFrame(await findAppFrame(), findAppFrame, '/wc02-a3', 'A3');
  await fA3.evaluate(() => document.getElementById('f-a3-child').requestSubmit());
  await waitFor(
    async () => {
      const child = fA3.childFrames().find((cf) => cf.name() === 'childA3');
      const txt = await child?.evaluate(() => document.getElementById('post-res')?.textContent || '').catch(() => '');
      return txt && txt.includes('POST-OK:a3-child:k=c3');
    },
    15_000,
    `${engineLabel}: WC-02 A3 child iframe POST`
  );
  const restoredMeta = await fA3.evaluate(() => document.getElementById('rm').getAttribute('content'));
  assert.equal(restoredMeta, 'no-referrer', `${engineLabel}: <meta name="referrer"> must restore after submit`);
  await fA3.evaluate(() => document.getElementById('f-a3-self').requestSubmit());
  await waitFor(
    async () => {
      const cur = await findAppFrame();
      const txt = await cur?.evaluate(() => document.getElementById('post-res')?.textContent || '').catch(() => '');
      return txt && txt.includes('POST-OK:a3-self:k=s3');
    },
    15_000,
    `${engineLabel}: WC-02 A3 same-frame POST`
  );

  // A3b: <meta name="REFERRER" content="never"> + same-frame POST
  const fA3N = await navigateAppFrame(await findAppFrame(), findAppFrame, '/wc02-a3-never', 'A3N');
  await fA3N.evaluate(() => document.getElementById('f-a3n').requestSubmit());
  await waitFor(
    async () => {
      const cur = await findAppFrame();
      const txt = await cur?.evaluate(() => document.getElementById('post-res')?.textContent || '').catch(() => '');
      return txt && txt.includes('POST-OK:a3-never:k=n3');
    },
    15_000,
    `${engineLabel}: WC-02 A3 never same-frame POST`
  );

  // A4 & A5: <form rel="noreferrer"> child iframe + restore + same-frame POST
  const fA45 = await navigateAppFrame(await findAppFrame(), findAppFrame, '/wc02-a45', 'A45');
  await fA45.evaluate(() => document.getElementById('f-a4').requestSubmit());
  await waitFor(
    async () => {
      const child = fA45.childFrames().find((cf) => cf.name() === 'childA4');
      const txt = await child?.evaluate(() => document.getElementById('post-res')?.textContent || '').catch(() => '');
      return txt && txt.includes('POST-OK:a4:k=v4');
    },
    15_000,
    `${engineLabel}: WC-02 A4 rel="noreferrer" child POST`
  );
  const restoredRel = await fA45.evaluate(() => document.getElementById('f-a4').getAttribute('rel'));
  assert.equal(restoredRel, 'noreferrer', `${engineLabel}: form[rel] must restore after submit`);
  await fA45.evaluate(() => document.getElementById('f-a5').requestSubmit());
  await waitFor(
    async () => {
      const cur = await findAppFrame();
      const txt = await cur?.evaluate(() => document.getElementById('post-res')?.textContent || '').catch(() => '');
      return txt && txt.includes('POST-OK:a5:k=v5');
    },
    15_000,
    `${engineLabel}: WC-02 A5 rel="noreferrer" same-frame POST`
  );
}

async function runWc02CardCheck(appFrame, engineLabel, label) {
  // Mount an unbound child iframe via innerHTML + referrerpolicy="no-referrer" so it skips
  // patched `iframe.src` (no SW_EXPECT_CHILD_NAV) and omits Referer -> triggers real SW 403 card!
  await appFrame.evaluate(() => {
    const box = document.createElement('div');
    box.innerHTML = '<iframe name="card403" referrerpolicy="no-referrer" src="/wc02-unbound-403"></iframe>';
    document.body.appendChild(box);
  });
  await waitFor(
    async () => {
      let cf = appFrame.childFrames().find((f) => f.name() === 'card403') || null;
      if (!cf) {
        const h = await appFrame.locator('iframe[name="card403"]').elementHandle().catch(() => null);
        cf = h ? await h.contentFrame().catch(() => null) : null;
      }
      if (!cf) return false;
      const txt = await cf.evaluate(() => document.body?.textContent || '').catch(() => '');
      return txt.includes('HTTP 403') && txt.includes('Access Blocked (Sandbox Policy)');
    },
    15_000,
    `${engineLabel}: WC-02 403 card render (${label})`
  );
}

async function runWc03Checks(findAppFrame, engineLabel) {
  for (const p of ['/wc03-before-charset', '/wc03-no-charset', '/wc03-headless']) {
    const cur = await findAppFrame();
    await cur.evaluate((target) => {
      location.href = target;
    }, p);
    const res = await waitFor(
      async () => {
        const f = await findAppFrame();
        if (!f || !f.url().includes(p)) return null;
        const data = await f.evaluate(() => window.__WC03_RES__ || null).catch(() => null);
        return data && data.appRan && data.cspViolation ? data : null;
      },
      15_000,
      `${engineLabel}: WC-03 ${p}`
    );
    assert.equal(res.appRan, true, `${engineLabel} ${p}: app script must run`);
    assert.equal(res.patchInstalled, true, `${engineLabel} ${p}: gateway patch.js must install before <meta csp>`);
    assert.equal(res.cspViolation, true, `${engineLabel} ${p}: app <meta csp> must still block disallowed external script`);
    assert.equal(res.externalRan, undefined, `${engineLabel} ${p}: disallowed external script must not execute`);
  }
}

test('Phase 1 (v5.1.1) 3-Engine Playwright Suite: WC-01 Beacon, WC-02 Referrer/403 Card & WC-03 Meta CSP', async (t) => {
  const pw = loadPlaywrightCore();
  if (!pw) {
    if (REQUIRE_CROSS_ENGINE) assert.fail('playwright-core is required when REQUIRE_CROSS_ENGINE=1');
    t.skip('playwright-core not installed');
    return;
  }

  const chromeBin = findBrowserBinary();
  const hasFirefox = fs.existsSync(pw.firefox.executablePath());
  const hasWebkit = fs.existsSync(pw.webkit.executablePath());
  if (REQUIRE_CROSS_ENGINE && (!chromeBin || !hasFirefox || !hasWebkit)) {
    assert.fail(`Missing browser(s): chrome=${Boolean(chromeBin)} firefox=${hasFirefox} webkit=${hasWebkit}`);
  }

  const workdir = createTempWorkdir('p2p-phase1-e2e-');
  const binaries = buildV7Binaries(workdir);
  const extSpy = await startExternalSpy();
  const backend = await startPhase1Backend(extSpy.origin);
  const localhostProxy = await startLocalhostProxy();

  const sigSecret = `p1-sig-secret-${crypto.randomBytes(8).toString('hex')}`;
  const ownerPass = `p1-pass-${crypto.randomBytes(6).toString('hex')}`;
  const sigReadyFile = path.join(workdir, 'signal.ready.json');
  let signalSpy = null;
  const procs = [];

  try {
    const signalProc = spawnLoggedProcess(binaries.signalBin, [
      '-addr', '127.0.0.1:0',
      '-dev',
      '-signal-secret', sigSecret,
      '-ready-file', sigReadyFile,
    ]);
    procs.push(signalProc);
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
      15_000,
      'signal ready file'
    );
    const sigInternalPort = Number(sigReady.addr.slice(sigReady.addr.lastIndexOf(':') + 1));
    assert.ok(Number.isInteger(sigInternalPort) && sigInternalPort > 0, `invalid signal addr: ${sigReady.addr}`);

    signalSpy = await startSignalSpy(sigInternalPort);
    const sigPort = signalSpy.port;
    await waitFor(
      async () => {
        try {
          const r = await fetch(`http://localhost:${sigPort}/healthz`);
          await r.body?.cancel();
          return r.ok;
        } catch {
          return false;
        }
      },
      15_000,
      'signal healthz'
    );

    const agentPlain = spawnLoggedProcess(binaries.agentBin, [
      '-id', 'p1plain',
      '-signal', `ws://127.0.0.1:${sigInternalPort}/ws`,
      '-signal-secret', sigSecret,
      '-access-secret', ownerPass,
      '-identity-key', path.join(workdir, 'p1plain.ed25519.key'),
      '-target', backend.backendOrigin,
      '-ice-mdns=false',
    ]);
    const agentCoi = spawnLoggedProcess(binaries.agentBin, [
      '-id', 'p1coi',
      '-signal', `ws://127.0.0.1:${sigInternalPort}/ws`,
      '-signal-secret', sigSecret,
      '-access-secret', ownerPass,
      '-identity-key', path.join(workdir, 'p1coi.ed25519.key'),
      '-target', backend.backendOrigin,
      '-cross-origin-isolated',
      '-ice-mdns=false',
    ]);
    procs.push(agentPlain, agentCoi);
    await waitFor(
      () =>
        agentPlain.getLogs().includes('msg="Agent registered" component=agent node=p1plain') &&
        agentCoi.getLogs().includes('msg="Agent registered" component=agent node=p1coi'),
      20_000,
      'agents registered'
    );

    const engines = [
      {
        name: 'Chromium',
        enabled: Boolean(chromeBin),
        launch: () =>
          pw.chromium.launch({
            headless: true,
            executablePath: chromeBin,
            args: ['--no-sandbox', '--disable-dev-shm-usage', '--host-resolver-rules=MAP *.localhost 127.0.0.1'],
          }),
      },
      {
        name: 'Firefox',
        enabled: hasFirefox,
        launch: () =>
          pw.firefox.launch({
            headless: true,
            firefoxUserPrefs: { 'media.peerconnection.ice.loopback': true },
          }),
      },
      {
        name: 'WebKit',
        enabled: hasWebkit,
        launch: () =>
          pw.webkit.launch({
            headless: true,
            proxy: { server: `http://127.0.0.1:${localhostProxy.port}` },
          }),
      },
    ];

    for (const eng of engines) {
      await t.test(`${eng.name}: WC-01 + WC-02 (A1-A5, cross-origin null, 403 card plain & COI) + WC-03`, async (st) => {
        if (!eng.enabled) {
          st.skip(`${eng.name} binary not installed`);
          return;
        }
        const browser = await eng.launch();
        const spyStart = signalSpy.requests.length;
        try {
          // 1. Standard mode: WC-01, WC-02 (A1-A5 + plain 403 card), WC-03
          const ctxPlain = await browser.newContext({ acceptDownloads: true });
          const pagePlain = await ctxPlain.newPage();
          const { appFrame, findAppFrame, consoleErrors, pageErrors } =
            await openAuthenticatedAppFrame(pagePlain, `http://localhost:${sigPort}/#p1plain`, ownerPass);

          await runWc01Checks(appFrame, backend, extSpy, eng.name);
          await runWc02CardCheck(appFrame, eng.name, 'plain');
          await runWc02Checks(pagePlain, appFrame, findAppFrame, extSpy, eng.name);
          await runWc03Checks(findAppFrame, eng.name);

          const frameAncErrors = consoleErrors.filter((m) => /frame-ancestors|coep|cross-origin-resource-policy/i.test(m));
          assert.deepEqual(frameAncErrors, [], `${eng.name}: unexpected frame-ancestors/COEP errors: ${frameAncErrors.join('; ')}`);
          assert.deepEqual(pageErrors, [], `${eng.name}: page errors: ${pageErrors.join('; ')}`);
          await ctxPlain.close();

          // 2. COI mode (`/?coi=1#p1coi?path=%2Fcoi-probe`): verify COI isolation AND that the
          //    nested unbound 403 error card actually renders inside COI across ALL 3 engines
          //    (in-frame probe avoids Firefox Juggler's cross-origin COOP/COEP evaluate bug).
          const ctxCoi = await browser.newContext({ acceptDownloads: true });
          const pageCoi = await ctxCoi.newPage();
          const coiConsoleErrors = [];
          const coiPageErrors = [];
          pageCoi.on('console', (msg) => {
            if (msg.type() === 'error') coiConsoleErrors.push(msg.text());
          });
          pageCoi.on('pageerror', (err) => coiPageErrors.push(String(err)));
          const coiStart = backend.coiReports.length;
          await pageCoi.goto(`http://localhost:${sigPort}/?coi=1#p1coi?path=%2Fcoi-probe`, {
            waitUntil: 'domcontentloaded',
          });
          const coiPwInput = pageCoi.locator('.p2p-modal-form input[type="password"]');
          await coiPwInput.waitFor({ state: 'visible', timeout: 20_000 });
          await coiPwInput.fill(ownerPass);
          await pageCoi.evaluate(() => document.querySelector('.p2p-modal-form')?.requestSubmit());
          const coiReport = await waitFor(
            () => backend.coiReports[coiStart] || null,
            25_000,
            `${eng.name}: COI 403 card report`
          );
          assert.equal(coiReport.crossOriginIsolated, true, `${eng.name}: appFrame must be crossOriginIsolated under ?coi=1`);
          assert.equal(coiReport.rendered403, true, `${eng.name}: COI nested iframe must render 403 card (got: ${JSON.stringify(coiReport)})`);
          const coiBlockErrors = coiConsoleErrors.filter((m) => /frame-ancestors|coep|cross-origin-resource-policy/i.test(m));
          assert.deepEqual(coiBlockErrors, [], `${eng.name}: COI 403 card must not be blocked: ${coiBlockErrors.join('; ')}`);
          assert.deepEqual(coiPageErrors, [], `${eng.name}: COI page errors: ${coiPageErrors.join('; ')}`);
          await ctxCoi.close();

          // 3. Unconditional zero-leak check against Signal Spy across ALL tests!
          assertZeroSignalLeaks(signalSpy.requests, spyStart, eng.name);
        } finally {
          await browser.close();
        }
      });
    }
  } finally {
    for (const p of procs) {
      try { await p.stop?.(); } catch { /* ignore */ }
      try { p.proc?.kill('SIGTERM'); } catch { /* ignore */ }
    }
    await Promise.allSettled([
      signalSpy ? signalSpy.close() : Promise.resolve(),
      localhostProxy.close(),
      backend.close(),
      extSpy.close(),
    ]);
    fs.rmSync(workdir, { recursive: true, force: true });
  }
});
