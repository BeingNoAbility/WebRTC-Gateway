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
import { encodeServerWsFrame } from './e2e_fixtures.mjs';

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
      if (pw && pw.chromium && pw.firefox && pw.webkit) {
        return pw;
      }
    } catch {
      // try next candidate
    }
  }
  return null;
}

/**
 * Tiny local HTTP/WS/CONNECT proxy that resolves `localhost` and `*.localhost` strictly to 127.0.0.1.
 * Required for Linux WebKitGTK (libsoup/GLib does not implement RFC 6761 wildcard `*.localhost` DNS).
 */
function startLocalhostProxy() {
  return new Promise((resolve, reject) => {
    const proxiedRequests = [];

    const parseLocalTarget = (hostHeader, urlStr) => {
      let hostPort = '';
      if (urlStr && /^https?:\/\//i.test(urlStr)) {
        try {
          const u = new URL(urlStr);
          hostPort = u.host;
        } catch {
          // ignore
        }
      }
      if (!hostPort && hostHeader) {
        hostPort = hostHeader;
      }
      const trimmed = hostPort.trim();
      const colonIdx = trimmed.lastIndexOf(':');
      const hostname = (colonIdx > 0 ? trimmed.slice(0, colonIdx) : trimmed).toLowerCase();
      const port = colonIdx > 0 ? Number(trimmed.slice(colonIdx + 1)) : 80;
      const isLocal = hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === '127.0.0.1';
      if (!isLocal || !Number.isInteger(port) || port < 1 || port > 65535) {
        return null;
      }
      return { hostname, port, hostHeader: trimmed };
    };

    const server = http.createServer((req, res) => {
      const target = parseLocalTarget(req.headers.host, req.url);
      if (!target) {
        res.writeHead(502, { 'Content-Type': 'text/plain' });
        res.end('localhost-only test proxy');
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
      proxiedRequests.push({ method: req.method, host: target.hostHeader, path: pathPart });

      const headers = { ...req.headers };
      delete headers['proxy-connection'];
      headers.host = target.hostHeader;

      const upReq = http.request(
        {
          hostname: '127.0.0.1',
          port: target.port,
          method: req.method,
          path: pathPart,
          headers,
        },
        (upRes) => {
          res.writeHead(upRes.statusCode || 502, upRes.statusMessage, upRes.headers);
          upRes.pipe(res);
        }
      );
      upReq.on('error', (err) => {
        if (!res.headersSent) {
          res.writeHead(502, { 'Content-Type': 'text/plain' });
        }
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
          const k = req.rawHeaders[i];
          const v = req.rawHeaders[i + 1];
          if (k.toLowerCase() === 'proxy-connection') continue;
          raw += `${k}: ${v}\r\n`;
        }
        raw += '\r\n';
        upSock.write(raw);
        if (head && head.length > 0) upSock.write(head);
        clientSock.pipe(upSock);
        upSock.pipe(clientSock);
      });
      upSock.on('error', () => clientSock.destroy());
      clientSock.on('error', () => upSock.destroy());
    });

    server.on('connect', (req, clientSock, head) => {
      const target = parseLocalTarget(req.url, '');
      if (!target) {
        clientSock.write('HTTP/1.1 403 Forbidden\r\n\r\n');
        clientSock.destroy();
        return;
      }
      const upSock = net.connect(target.port, '127.0.0.1', () => {
        clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head && head.length > 0) upSock.write(head);
        clientSock.pipe(upSock);
        upSock.pipe(clientSock);
      });
      upSock.on('error', () => clientSock.destroy());
      clientSock.on('error', () => upSock.destroy());
    });

    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        port,
        proxiedRequests,
        close: () =>
          new Promise((r) => {
            server.closeAllConnections?.();
            server.close(() => r());
          }),
      });
    });
  });
}

/**
 * Transparent HTTP + WebSocket reverse-proxy Spy wrapping `signal` (`sigPort -> sigInternalPort`)
 * so Chromium, Firefox, AND WebKit main-page & popup traffic all pass through a single observation
 * point for unconditional Zero-Leak assertions.
 */
function startSignalReverseProxySpy(upstreamPort) {
  return new Promise((resolve, reject) => {
    const requests = [];

    const server = http.createServer((req, res) => {
      const host = req.headers.host || '';
      const rawPath = req.url || '/';
      const entry = { method: req.method || 'GET', host, path: rawPath, status: 0 };
      requests.push(entry);
      const headers = { ...req.headers };
      const upReq = http.request(
        {
          hostname: '127.0.0.1',
          port: upstreamPort,
          method: req.method,
          path: rawPath,
          headers,
        },
        (upRes) => {
          const status = upRes.statusCode || 502;
          entry.status = status;
          res.writeHead(status, upRes.statusMessage, upRes.headers);
          upRes.pipe(res);
        }
      );
      upReq.on('error', (err) => {
        entry.status = 502;
        if (!res.headersSent) {
          res.writeHead(502, { 'Content-Type': 'text/plain' });
        }
        res.end(String(err));
      });
      req.pipe(upReq);
    });

    server.on('upgrade', (req, clientSock, head) => {
      const host = req.headers.host || '';
      const rawPath = req.url || '/';
      requests.push({ method: 'UPGRADE', host, path: rawPath, status: 101 });
      const upSock = net.connect(upstreamPort, '127.0.0.1', () => {
        let raw = `${req.method} ${rawPath} HTTP/1.1\r\n`;
        for (let i = 0; i < req.rawHeaders.length; i += 2) {
          raw += `${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}\r\n`;
        }
        raw += '\r\n';
        upSock.write(raw);
        if (head && head.length > 0) upSock.write(head);
        clientSock.pipe(upSock);
        upSock.pipe(clientSock);
      });
      upSock.on('error', () => clientSock.destroy());
      clientSock.on('error', () => upSock.destroy());
    });

    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      resolve({
        port,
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

function assertZeroSignalLeaks(spyRequests, fromIdx, engineLabel, allowedExactPaths = []) {
  const allowedSet = new Set(allowedExactPaths);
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
        // keep raw pathname so malformed URLs fail closed
      }
    }
    const hostLower = (entry.host || '').toLowerCase();
    const isSandboxHost = hostLower.startsWith('sbx-');
    const methodUpper = (entry.method || 'GET').toUpperCase();
    const status = typeof entry.status === 'number' ? entry.status : 0;

    // Only allow real signal-served gateway paths returning non-error statuses (< 400).
    // SW-only virtual routes (`/__p2p_gw__/enter`, `/__p2p_gw__/boot.js`, `/__p2p_gw__/download`)
    // and any `/__p2p_gw__/` returning status >= 400 MUST fail as leaks!
    const isSignalServedGatewayPath =
      pathname === '/__p2p_gw__/sw.js' ||
      pathname === '/__p2p_gw__/bridge.html' ||
      pathname === '/__p2p_gw__/favicon.svg' ||
      pathname.startsWith('/__p2p_gw__/assets/') ||
      (!isSandboxHost && /^\/__p2p_gw__\/portal(?:\.[0-9a-f]+)?\.(?:js|css)$/i.test(pathname));
    if (
      isSignalServedGatewayPath &&
      (methodUpper === 'GET' || methodUpper === 'HEAD') &&
      status >= 200 &&
      status < 400
    ) {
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
          !hasQuery))
    ) {
      return false;
    }
    if (allowedSet.has(pathname) && methodUpper === 'GET') {
      return false;
    }
    return true;
  });
  assert.deepEqual(
    leaks,
    [],
    `${engineLabel}: business path(s) leaked directly to signaling server: ${JSON.stringify(leaks)}`
  );
}

function startCrossEngineBackend() {
  return new Promise((resolve, reject) => {
    let backendOrigin = '';
    const seenPaths = new Set();
    let wsOpenCount = 0;
    const bin2mBuf = crypto.randomBytes(2 * 1024 * 1024);
    const bin2mSha256 = crypto.createHash('sha256').update(bin2mBuf).digest('hex');

    const server = http.createServer((req, res) => {
      const u = new URL(req.url || '/', 'http://127.0.0.1');
      seenPaths.add(u.pathname);

      if (u.pathname === '/' || u.pathname === '/index.html') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html>
<html>
<head><meta charset="utf-8"><title>Cross-Engine Smoke App</title></head>
<body>
  <h1 id="app-status">READY</h1>
  <script>window.__BACKEND_ORIGIN__ = ${JSON.stringify(backendOrigin)};</script>
</body>
</html>`);
        return;
      }

      if (u.pathname === '/hash-page') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html>
<html>
<head><meta charset="utf-8"><title>Hash Page</title></head>
<body>
  <h1 id="hash-page-status">HASH-READY</h1>
  <script>window.__BACKEND_ORIGIN__ = ${JSON.stringify(backendOrigin)};</script>
</body>
</html>`);
        return;
      }

      if (u.pathname === '/api/echo') {
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(
          JSON.stringify({
            ok: true,
            from: u.searchParams.get('from') || '',
            host: req.headers.host || '',
          })
        );
        return;
      }

      if (u.pathname === '/api/post-echo') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          res.writeHead(200, {
            'Content-Type': 'application/json; charset=utf-8',
            'Cache-Control': 'no-store',
          });
          res.end(
            JSON.stringify({
              ok: true,
              body,
              contentLength: req.headers['content-length'] || '',
            })
          );
        });
        return;
      }

      if (u.pathname === '/api/cookie-echo') {
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(JSON.stringify({ ok: true, cookie: req.headers.cookie || '' }));
        return;
      }

      if (u.pathname === '/classic-worker.js') {
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(`(async () => {
  try {
    const r = await fetch(${JSON.stringify(backendOrigin)} + '/api/echo?from=classic');
    const data = await r.json();
    self.postMessage({ ok: r.ok, data });
  } catch (err) {
    self.postMessage({ ok: false, error: String(err) });
  }
})();`);
        return;
      }

      if (u.pathname === '/dep.mjs') {
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(`const r = await fetch(${JSON.stringify(backendOrigin)} + '/api/echo?from=hoisted-dep');
export const depResult = await r.json();
export const depMetaUrl = import.meta.url;
`);
        return;
      }

      if (u.pathname === '/esm-worker.mjs') {
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(`import { depResult, depMetaUrl } from './dep.mjs';
const ownMetaUrl = import.meta.url;
try {
  const r = await fetch(${JSON.stringify(backendOrigin)} + '/api/echo?from=esm-body');
  const bodyEcho = await r.json();
  self.postMessage({ ok: r.ok, depResult, depMetaUrl, bodyEcho, metaUrl: ownMetaUrl });
} catch (err) {
  self.postMessage({ ok: false, error: String(err), depResult, metaUrl: ownMetaUrl });
}
`);
        return;
      }

      if (u.pathname === '/single-file-esm-worker.mjs') {
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-store',
          'Content-Security-Policy': "default-src 'none'; script-src 'self'; connect-src 'self'",
        });
        // Zero static imports, leading non-directive `"use strict".length`, AND strict worker CSP!
        res.end(`"use strict".length;
try {
  const r = await fetch(${JSON.stringify(backendOrigin)} + '/api/echo?from=single-esm');
  const data = await r.json();
  self.postMessage({ ok: r.ok, patched: Boolean(globalThis.__P2P_GW_ESM_PATCH__), data });
} catch (err) {
  self.postMessage({ ok: false, patched: Boolean(globalThis.__P2P_GW_ESM_PATCH__), error: String(err) });
}
`);
        return;
      }

      if (u.pathname === '/single-file-esm-csp-none.mjs') {
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-store',
          'Content-Security-Policy': "default-src 'none'; connect-src 'self'",
        });
        res.end(`try {
  const r = await fetch(${JSON.stringify(backendOrigin)} + '/api/echo?from=single-esm-csp-none');
  const data = await r.json();
  self.postMessage({ ok: r.ok, patched: Boolean(globalThis.__P2P_GW_ESM_PATCH__), data });
} catch (err) {
  self.postMessage({ ok: false, patched: Boolean(globalThis.__P2P_GW_ESM_PATCH__), error: String(err) });
}
`);
        return;
      }

      if (u.pathname === '/redir-single-esm.mjs') {
        res.writeHead(302, {
          Location: '/single-file-esm-worker.mjs?from=redir#hop',
          'Cache-Control': 'no-store',
        });
        res.end();
        return;
      }

      if (u.pathname === '/dual-child-worker.js') {
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(`self.postMessage({ ok: true, esmPatched: Boolean(globalThis.__P2P_GW_ESM_PATCH__) });\n`);
        return;
      }

      if (u.pathname === '/nested-chain-worker.js') {
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(`if (location.hash === '#classic-grandchild') {
  self.postMessage({ ok: true, stage: 'classic-grandchild', esmPatched: Boolean(globalThis.__P2P_GW_ESM_PATCH__), href: location.href });
} else if (location.hash === '#nested-esm') {
  const w = new Worker('#classic-grandchild');
  w.onmessage = (e) => self.postMessage({ ok: true, stage: 'nested-esm', esmPatched: Boolean(globalThis.__P2P_GW_ESM_PATCH__), child: e.data });
  w.onerror = (e) => self.postMessage({ ok: false, stage: 'nested-esm', error: e.message || e.type });
} else {
  const w = new Worker('#nested-esm', { type: 'module' });
  w.onmessage = (e) => self.postMessage({ ok: true, stage: 'outer', nested: e.data });
  w.onerror = (e) => self.postMessage({ ok: false, stage: 'outer', error: e.message || e.type });
}
`);
        return;
      }

      if (u.pathname === '/nested-fetch-parent.mjs') {
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(`const w = new Worker(${JSON.stringify(backendOrigin)} + '/single-file-esm-worker.mjs?from=nested-fetch', { type: 'module' });
w.onmessage = (e) => self.postMessage({ ok: true, child: e.data });
w.onerror = (e) => self.postMessage({ ok: false, error: e.message || e.type });
`);
        return;
      }

      if (u.pathname === '/shared-esm-dep.mjs') {
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(`export const sharedDepPromise = fetch(${JSON.stringify(backendOrigin)} + '/api/echo?from=shared-esm').then((r) => r.json());\n`);
        return;
      }

      if (u.pathname === '/shared-esm-worker.mjs') {
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(`import { sharedDepPromise } from './shared-esm-dep.mjs';
onconnect = async (ev) => {
  const port = ev.ports[0];
  try {
    const dep = await sharedDepPromise;
    port.postMessage({ ok: true, dep, metaUrl: import.meta.url });
  } catch (err) {
    port.postMessage({ ok: false, error: String(err), metaUrl: import.meta.url });
  }
};
`);
        return;
      }

      if (u.pathname === '/concurrent-worker.js') {
        res.writeHead(200, {
          'Content-Type': 'application/javascript; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(`(async () => {
  try {
    const r = await fetch('/api/echo?from=concurrent');
    const data = await r.json();
    self.postMessage({ ok: r.ok, data });
  } catch (err) {
    self.postMessage({ ok: false, error: String(err) });
  }
})();`);
        return;
      }

      if (u.pathname === '/obj/active.html') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Content-Security-Policy': 'sandbox',
        });
        res.end('<!doctype html><html><body><p>active-html</p></body></html>');
        return;
      }

      if (u.pathname === '/obj/deny.pdf') {
        res.writeHead(200, {
          'Content-Type': 'application/pdf',
          'Content-Security-Policy': "frame-ancestors 'none'",
        });
        res.end('%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n');
        return;
      }

      if (u.pathname === '/bin/2m') {
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(bin2mBuf.length),
          'Cache-Control': 'no-store',
        });
        res.end(bin2mBuf);
        return;
      }

      if (u.pathname === '/obj/ok.svg') {
        res.writeHead(200, {
          'Content-Type': 'image/svg+xml',
        });
        res.end(
          '<svg xmlns="http://www.w3.org/2000/svg" width="40" height="40"><rect width="40" height="40" fill="green"/></svg>'
        );
        return;
      }

      // --- F-V51-03: Form new-context / attachment download & popup endpoints ---
      if (u.pathname === '/form-sandbox') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(`<!doctype html>
<html>
<head><meta charset="utf-8"><title>Form Sandbox</title></head>
<body>
  <h1 id="form-sandbox-ready">FORM-READY</h1>
  <form id="f-post-click" method="post" action="/dl-post" target="_blank" rel="noopener noreferrer">
    <input type="hidden" name="token" value="click-csrf">
    <button id="btn-post-click" type="submit">Download Click</button>
  </form>
  <form id="f-post-prog" method="post" action="/dl-post" target="_blank" rel="noopener noreferrer">
    <input type="hidden" name="token" value="prog-csrf">
  </form>
  <form id="f-get-blank" method="get" action="/form-get-target#sec1" target="_blank">
    <input type="hidden" name="q" value="hello-blank">
    <button id="btn-get-blank" type="submit">GET Blank</button>
  </form>
  <form id="f-get-named" method="get" action="/form-get-target#sec2" target="exportWin">
    <input type="hidden" name="q" value="hello-named">
    <button id="btn-get-named" type="submit">GET Named</button>
  </form>
  <a id="link-empty-href-blank" href="" target="_blank">Empty Href Blank</a>
  <a id="link-mod-nav" href="/form-get-target?from=modlink#m1">Mod Nav Link</a>
  <iframe name="renamedPane" src="/renamed-pane"></iframe>
  <a id="link-renamed-pane" href="/form-get-target?from=renamed" target="renamedPane">Renamed Pane Link</a>
  <iframe name="liveTargetPane" src="about:blank"></iframe>
  <svg width="20" height="20"><iframe name="svgFakeFrame"></iframe></svg>
  <a id="link-svg-fake" href="/form-get-target?from=svgfake" target="svgFakeFrame">SVG Fake Frame</a>
  <div id="open-shadow-host"></div>
  <div id="closed-shadow-host"></div>
  <div id="dsd-host"><template shadowrootmode="open"><form id="f-dsd-post" method="post" action="/dl-post" target="_blank" rel="noopener noreferrer"><input type="hidden" name="token" value="dsd-open"><button id="btn-dsd-post" type="submit">DSD Post</button></form></template></div>
  <form id="f-mod-get" method="get" action="/form-get-target#modget">
    <input type="hidden" name="q" value="ctrl-get">
    <button id="btn-mod-get" type="submit">Mod GET</button>
  </form>
  <form id="f-mod-post" method="post" action="/dl-post">
    <input type="hidden" name="token" value="mod-post-btn">
    <button id="btn-mod-post" type="submit">Mod POST</button>
  </form>
  <form id="f-mod-img" method="post" action="/dl-post">
    <input type="hidden" name="token" value="mod-post-img">
    <input id="img-mod-post" type="image" src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7" alt="ImgSubmit" width="24" height="24">
  </form>
  <form id="f-mod-nosub" method="post" action="/dl-post">
    <input id="inp-mod-nosub" type="text" name="token" value="mod-post-nosub">
  </form>
  <map name="e2e-map"><area id="area-nonbubble" shape="rect" coords="0,0,20,20" href="/form-get-target?from=area-nb#a1" target="_blank"></map>
  <img usemap="#e2e-map" width="20" height="20" src="data:image/gif;base64,R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7">
  <div id="open-spa-host"></div>
  <div id="closed-nested-dsd-host"></div>
  <script>
    (() => {
      const openSr = document.getElementById('open-shadow-host').attachShadow({ mode: 'open' });
      openSr.innerHTML = '<form id="f-open-shadow-post" method="post" action="/dl-post" target="_blank" rel="noopener noreferrer"><input type="hidden" name="token" value="open-shadow"><button id="btn-open-shadow-post" type="submit">Open Shadow Post</button></form>';

      const openSpaHost = document.getElementById('open-spa-host');
      const openSpaSr = openSpaHost.attachShadow({ mode: 'open' });
      openSpaSr.innerHTML = '<a id="link-open-spa" href="/form-get-target?from=open-spa" target="_blank">Open SPA Link</a>';
      window.__OPEN_SPA_PREVENTED__ = 0;
      openSpaHost.addEventListener('click', (e) => {
        e.preventDefault();
        window.__OPEN_SPA_PREVENTED__++;
      });

      const closedSr = document.getElementById('closed-shadow-host').attachShadow({ mode: 'closed' });
      closedSr.innerHTML = '<form id="f-closed-shadow-post" method="post" action="/dl-post" target="_blank" rel="noopener noreferrer"><input type="hidden" name="token" value="closed-shadow"><button id="btn-closed-shadow-post" type="submit">Closed Shadow Post</button></form><a id="link-closed-shadow" href="/form-get-target?from=closed-shadow#cs" target="_blank">Closed Shadow Link</a>';

      let nestedDsdBtn = null;
      const closedNestedSr = document.getElementById('closed-nested-dsd-host').attachShadow({ mode: 'closed' });
      if (typeof closedNestedSr.setHTMLUnsafe === 'function') {
        closedNestedSr.setHTMLUnsafe('<div><template shadowrootmode="open"><form id="f-nested-dsd-post" method="post" action="/dl-post" target="_blank" rel="noopener noreferrer"><input type="hidden" name="token" value="nested-dsd"><button id="btn-nested-dsd-post" type="submit">Nested DSD Post</button></form></template></div>');
        nestedDsdBtn = closedNestedSr.firstElementChild?.shadowRoot?.getElementById('btn-nested-dsd-post') || null;
      }
      window.__CLOSED_SHADOW_REFS__ = {
        btn: closedSr.getElementById('btn-closed-shadow-post'),
        link: closedSr.getElementById('link-closed-shadow'),
        nestedDsdBtn,
      };
    })();
  </script>
</body>
</html>`);
        return;
      }

      if (u.pathname === '/renamed-pane') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end('<!doctype html><html><body><script>window.name = "mutatedPane"; window.__RENAMED_DONE__ = true;</script>renamed</body></html>');
        return;
      }

      if (u.pathname === '/dl-post' && req.method === 'POST') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          const payload = Buffer.from(`POST-DL:${body}`, 'utf8');
          res.writeHead(200, {
            'Content-Type': 'application/octet-stream',
            'Content-Disposition': 'attachment; filename="post-export.bin"',
            'Content-Length': String(payload.length),
            'Cache-Control': 'no-store',
          });
          res.end(payload);
        });
        return;
      }

      if (u.pathname === '/form-get-target') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(`<!doctype html>
<html>
<head><meta charset="utf-8"><title>GET Target</title></head>
<body><h1 id="get-target-ready">GET-OK</h1></body>
</html>`);
        return;
      }

      // --- F-V51-01: Path-scoped CSP & non-nonce default-src 'none' endpoints ---
      if (u.pathname === '/path-csp') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'Content-Security-Policy': `default-src 'none'; script-src ${backendOrigin}/csp-ok/ 'nonce-n1'; style-src ${backendOrigin}/csp-ok/; connect-src ${backendOrigin}/csp-ok/`,
        });
        res.end(`<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Path CSP</title>
  <link rel="stylesheet" href="/csp-ok/ok.css">
</head>
<body>
  <div id="styled">PATH-CSP</div>
  <script src="/csp-ok/ok.js"></script>
  <script src="/csp-blocked/evil.js"></script>
  <script nonce="n1">
    (async () => {
      let okFetch = null;
      try {
        const r = await fetch('/csp-ok/data');
        okFetch = await r.json();
      } catch (e) {
        okFetch = { ok: false, error: String(e) };
      }
      let blockedFetchRejected = false;
      try {
        const rb = await fetch('/csp-blocked/data');
        blockedFetchRejected = !rb.ok;
      } catch {
        blockedFetchRejected = true;
      }
      const color = getComputedStyle(document.getElementById('styled')).color;
      window.__PATH_CSP_RESULT__ = {
        okJs: window.__CSP_OK_JS__ === true,
        evilJs: window.__CSP_EVIL_JS__ === true,
        okCssColor: color,
        okFetch,
        blockedFetchRejected,
      };
    })();
  </script>
</body>
</html>`);
        return;
      }

      if (u.pathname === '/csp-ok/ok.js') {
        res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end('window.__CSP_OK_JS__ = true;\n');
        return;
      }

      if (u.pathname === '/csp-ok/ok.css') {
        res.writeHead(200, { 'Content-Type': 'text/css; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end('#styled { color: rgb(1, 2, 3); }\n');
        return;
      }

      if (u.pathname === '/csp-ok/data') {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: true, scope: 'allowed' }));
        return;
      }

      if (u.pathname === '/csp-blocked/evil.js') {
        res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end('window.__CSP_EVIL_JS__ = true;\n');
        return;
      }

      if (u.pathname === '/csp-blocked/data') {
        res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ ok: true, scope: 'blocked' }));
        return;
      }

      if (u.pathname === '/csp-none-boot') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'Content-Security-Policy': "default-src 'none'",
        });
        res.end('<!doctype html><html><head><meta charset="utf-8"><title>None Boot</title></head><body><h1 id="none-boot-status">NONE-BOOT</h1></body></html>');
        return;
      }

      if (u.pathname === '/path-csp-strict-default') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
          'Content-Security-Policy': `default-src ${backendOrigin}/csp-ok/ 'strict-dynamic' 'nonce-n1'`,
        });
        res.end(`<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Strict Default Path CSP</title>
  <link rel="stylesheet" href="/csp-ok/ok.css">
</head>
<body>
  <div id="styled">STRICT-DEFAULT-CSP</div>
  <script nonce="n1">
    (async () => {
      let okFetch = null;
      try {
        const r = await fetch('/csp-ok/data');
        okFetch = await r.json();
      } catch (e) {
        okFetch = { ok: false, error: String(e) };
      }
      let blockedFetchRejected = false;
      try {
        const rb = await fetch('/csp-blocked/data');
        blockedFetchRejected = !rb.ok;
      } catch {
        blockedFetchRejected = true;
      }
      const color = getComputedStyle(document.getElementById('styled')).color;
      window.__STRICT_DEFAULT_CSP_RESULT__ = {
        okCssColor: color,
        okFetch,
        blockedFetchRejected,
      };
    })();
  </script>
</body>
</html>`);
        return;
      }

      // --- F-V51-04: WebSocket pagehide silent unload endpoints ---
      if (u.pathname === '/ws-unload-page') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end(`<!doctype html>
<html>
<head><meta charset="utf-8"><title>WS Unload</title></head>
<body>
  <div id="ws-ready">CONNECTING</div>
  <script>
    sessionStorage.removeItem('p2p_ws_unload_close');
    sessionStorage.removeItem('p2p_ws_unload_err');
    const proto = location.protocol === 'https:' ? 'wss://' : 'ws://';
    const ws = new WebSocket(proto + location.host + '/ws-echo');
    window.__UNLOAD_WS__ = ws;
    ws.onopen = () => {
      document.getElementById('ws-ready').textContent = 'WS-OPEN';
    };
    ws.onclose = (ev) => {
      sessionStorage.setItem('p2p_ws_unload_close', JSON.stringify({ code: ev.code, reason: ev.reason, wasClean: ev.wasClean }));
    };
    ws.onerror = () => {
      sessionStorage.setItem('p2p_ws_unload_err', '1');
    };
  </script>
</body>
</html>`);
        return;
      }

      if (u.pathname === '/ws-unload-done') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        res.end('<!doctype html><html><head><meta charset="utf-8"><title>WS Done</title></head><body><div id="ws-done">WS-DONE</div></body></html>');
        return;
      }

      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('not found');
    });

    server.on('upgrade', (req, socket) => {
      if (req.url !== '/ws-echo') {
        socket.destroy();
        return;
      }
      const key = req.headers['sec-websocket-key'];
      if (!key) {
        socket.destroy();
        return;
      }
      const accept = crypto
        .createHash('sha1')
        .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
        .digest('base64');
      socket.write(
        'HTTP/1.1 101 Switching Protocols\r\n' +
          'Upgrade: websocket\r\n' +
          'Connection: Upgrade\r\n' +
          `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
      );

      let buf = Buffer.alloc(0);
      let msgOpcode = 0;
      let msgParts = [];
      let closed = false;
      let decremented = false;
      wsOpenCount++;
      const decrementOpen = () => {
        if (!decremented) {
          decremented = true;
          wsOpenCount = Math.max(0, wsOpenCount - 1);
        }
      };
      const safeWrite = (data) => {
        if (!closed && !socket.destroyed && !socket.writableEnded) {
          socket.write(data);
        }
      };
      socket.on('error', () => {
        closed = true;
        decrementOpen();
      });
      socket.on('close', () => {
        closed = true;
        decrementOpen();
      });
      socket.on('data', (chunk) => {
        if (closed) return;
        buf = Buffer.concat([buf, chunk]);
        while (buf.length >= 2) {
          const fin = (buf[0] & 0x80) !== 0;
          const opcode = buf[0] & 0x0f;
          const masked = (buf[1] & 0x80) !== 0;
          let len = buf[1] & 0x7f;
          let off = 2;
          if (len === 126) {
            if (buf.length < 4) return;
            len = buf.readUInt16BE(2);
            off = 4;
          } else if (len === 127) {
            if (buf.length < 10) return;
            len = Number(buf.readBigUInt64BE(2));
            off = 10;
          }
          const maskLen = masked ? 4 : 0;
          if (buf.length < off + maskLen + len) return;
          const mask = masked ? buf.subarray(off, off + 4) : null;
          const raw = Buffer.from(buf.subarray(off + maskLen, off + maskLen + len));
          if (mask) {
            for (let i = 0; i < raw.length; i++) raw[i] ^= mask[i % 4];
          }
          buf = buf.subarray(off + maskLen + len);
          if (opcode === 8) {
            safeWrite(encodeServerWsFrame(8, raw.subarray(0, Math.min(raw.length, 125))));
            closed = true;
            if (!socket.destroyed) socket.end();
            return;
          }
          if (opcode === 9) {
            safeWrite(encodeServerWsFrame(10, raw));
            continue;
          }
          if (opcode === 1 || opcode === 2) {
            msgOpcode = opcode;
            msgParts = [raw];
          } else if (opcode === 0) {
            msgParts.push(raw);
          }
          if (fin && (msgOpcode === 1 || msgOpcode === 2)) {
            const full = Buffer.concat(msgParts);
            const op = msgOpcode;
            msgOpcode = 0;
            msgParts = [];
            safeWrite(encodeServerWsFrame(op, full));
          }
        }
      });
    });

    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      backendOrigin = `http://127.0.0.1:${port}`;
      resolve({
        port,
        origin: backendOrigin,
        seenPaths,
        getWsOpenCount: () => wsOpenCount,
        bin2mBytes: bin2mBuf.length,
        bin2mSha256,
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
  const leaked404s = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
    }
  });
  page.on('pageerror', (err) => {
    pageErrors.push(String(err));
  });
  page.on('response', (resp) => {
    if (resp.status() === 404) {
      try {
        const u = new URL(resp.url());
        if (
          u.pathname.startsWith('/api/') ||
          u.pathname === '/bin/2m' ||
          u.pathname === '/concurrent-worker.js' ||
          u.pathname === '/esm-worker.mjs' ||
          u.pathname === '/dep.mjs' ||
          u.pathname === '/classic-worker.js'
        ) {
          leaked404s.push(resp.url());
        }
      } catch {
        // ignore
      }
    }
  });

  await page.goto(portalUrl, { waitUntil: 'domcontentloaded' });
  const pwInput = page.locator('.p2p-modal-form input[type="password"]');
  await pwInput.waitFor({ state: 'visible', timeout: 20_000 });
  await pwInput.fill(password);
  await page.evaluate(() => {
    document.querySelector('.p2p-modal-form')?.requestSubmit();
  });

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

  const findAppFrame = () =>
    page.frames().find((f) => {
      const u = f.url();
      return u.startsWith(sbxOrigin) && !u.includes('/__p2p_gw__/');
    }) || null;

  const appFrame = await waitFor(
    async () => {
      const f = findAppFrame();
      if (!f) return null;
      const ready = await f
        .evaluate(() => document.getElementById('app-status')?.textContent === 'READY')
        .catch(() => false);
      return ready ? f : null;
    },
    25_000,
    'appFrame READY'
  );

  return { appFrame, sbxOrigin, findAppFrame, consoleErrors, pageErrors, leaked404s };
}

async function runWorkerChecks(
  appFrame,
  { checkZeroScriptCsp = false, checkNestedWorkerFetch = false, checkBlobEsmWorker = false } = {}
) {
  // 1. Classic Worker fetching backendOrigin -> rewritten & tunneled cleanly.
  const classicRes = await appFrame.evaluate(
    () =>
      new Promise((resolve, reject) => {
        const w = new Worker('/classic-worker.js');
        const t = setTimeout(() => {
          w.terminate();
          reject(new Error('Classic worker timed out'));
        }, 15_000);
        w.onmessage = (ev) => {
          clearTimeout(t);
          w.terminate();
          resolve(ev.data);
        };
        w.onerror = (ev) => {
          clearTimeout(t);
          w.terminate();
          reject(new Error(`Classic worker error: ${ev.message || 'unknown'}`));
        };
      })
  );
  assert.equal(classicRes.ok, true, `Classic worker failed: ${JSON.stringify(classicRes)}`);
  assert.equal(classicRes.data?.from, 'classic');

  // 2. ESM Module Worker with hoisted static `import './dep.mjs'` calling fetch(backendOrigin + '/api/echo')
  //    BEFORE worker body runs, while preserving user worker `import.meta.url` (TD-FE-07).
  const esmRes = await appFrame.evaluate(
    () =>
      new Promise((resolve, reject) => {
        const w = new Worker('/esm-worker.mjs', { type: 'module' });
        const t = setTimeout(() => {
          w.terminate();
          reject(new Error('ESM module worker timed out'));
        }, 15_000);
        w.onmessage = (ev) => {
          clearTimeout(t);
          w.terminate();
          resolve(ev.data);
        };
        w.onerror = (ev) => {
          clearTimeout(t);
          w.terminate();
          reject(new Error(`ESM module worker error: ${ev.message || 'unknown'}`));
        };
      })
  );
  assert.equal(esmRes.ok, true, `ESM module worker failed: ${JSON.stringify(esmRes)}`);
  assert.equal(
    esmRes.depResult?.ok,
    true,
    `Hoisted static import './dep.mjs' fetch failed: ${JSON.stringify(esmRes)}`
  );
  assert.equal(esmRes.depResult?.from, 'hoisted-dep');
  assert.equal(esmRes.bodyEcho?.ok, true);
  assert.equal(esmRes.bodyEcho?.from, 'esm-body');
  assert.ok(
    typeof esmRes.metaUrl === 'string' && esmRes.metaUrl.endsWith('/esm-worker.mjs'),
    `User ESM worker import.meta.url must remain /esm-worker.mjs, got: ${esmRes.metaUrl}`
  );
  assert.ok(
    typeof esmRes.depMetaUrl === 'string' && esmRes.depMetaUrl.endsWith('/dep.mjs'),
    `Dep module import.meta.url must remain /dep.mjs, got: ${esmRes.depMetaUrl}`
  );

  // 3. Single-file ES Module Worker (ZERO static imports, leading `"use strict".length` expression,
  //    AND strict `CSP: default-src 'none'; script-src 'self'; connect-src 'self'`) — proves top-level
  //    mode:'same-origin' ESM workers receive bundled static-import patching across all 3 engines!
  const singleEsmRes = await appFrame.evaluate(
    () =>
      new Promise((resolve, reject) => {
        const w = new Worker('/single-file-esm-worker.mjs', { type: 'module' });
        const t = setTimeout(() => {
          w.terminate();
          reject(new Error('Single-file ESM module worker timed out'));
        }, 15_000);
        w.onmessage = (ev) => {
          clearTimeout(t);
          w.terminate();
          resolve(ev.data);
        };
        w.onerror = (ev) => {
          clearTimeout(t);
          w.terminate();
          reject(new Error(`Single-file ESM module worker error: ${ev.message || 'unknown'}`));
        };
      })
  );
  assert.equal(singleEsmRes.ok, true, `Single-file ESM module worker failed: ${JSON.stringify(singleEsmRes)}`);
  assert.equal(singleEsmRes.patched, true, 'Single-file ESM module worker must run bundled worker_esm_patch');
  assert.equal(singleEsmRes.data?.from, 'single-esm');

  if (checkZeroScriptCsp) {
    // 3b. Strict `default-src 'none'; connect-src 'self'` (zero upstream script-src) ESM Worker:
    //     verifies least-privilege exact-path `gatewayScriptSources(swOrigin, true)` rewriting on
    //     ALL 3 engines (Chromium, Firefox & WebKit) with `#p2p_b=` fragment on network-served
    //     `worker_esm_patch.<hash>.js`.
    const cspNoneRes = await appFrame.evaluate(
      () =>
        new Promise((resolve, reject) => {
          const w = new Worker('/single-file-esm-csp-none.mjs', { type: 'module' });
          const t = setTimeout(() => {
            w.terminate();
            reject(new Error('CSP default-src none ESM worker timed out'));
          }, 15_000);
          w.onmessage = (ev) => {
            clearTimeout(t);
            w.terminate();
            resolve(ev.data);
          };
          w.onerror = (ev) => {
            clearTimeout(t);
            w.terminate();
            reject(new Error(`CSP default-src none ESM worker error: ${ev.message || 'unknown'}`));
          };
        })
    );
    assert.equal(cspNoneRes.ok, true, `CSP default-src none ESM worker failed: ${JSON.stringify(cspNoneRes)}`);
    assert.equal(cspNoneRes.patched, true);
    assert.equal(cspNoneRes.data?.from, 'single-esm-csp-none');
  }

  // 4. Module SharedWorker (Chromium, Firefox, WebKit where supported) with hoisted static import!
  const sharedEsmRes = await appFrame.evaluate(() => {
    if (typeof SharedWorker !== 'function') {
      return { unsupported: true };
    }
    return new Promise((resolve, reject) => {
      const sw = new SharedWorker('/shared-esm-worker.mjs', { type: 'module' });
      const t = setTimeout(() => reject(new Error('Module SharedWorker timed out')), 15_000);
      sw.port.onmessage = (ev) => {
        clearTimeout(t);
        sw.port.close();
        resolve(ev.data);
      };
      sw.port.start();
      sw.onerror = (ev) => {
        clearTimeout(t);
        sw.port.close();
        reject(new Error(`Module SharedWorker error: ${ev.message || 'unknown'}`));
      };
    });
  });
  if (!sharedEsmRes.unsupported) {
    assert.equal(sharedEsmRes.ok, true, `Module SharedWorker failed: ${JSON.stringify(sharedEsmRes)}`);
    assert.equal(sharedEsmRes.dep?.from, 'shared-esm');
    assert.ok(
      typeof sharedEsmRes.metaUrl === 'string' && sharedEsmRes.metaUrl.endsWith('/shared-esm-worker.mjs'),
      `SharedWorker import.meta.url must remain /shared-esm-worker.mjs, got: ${sharedEsmRes.metaUrl}`
    );
  }

  // 5. Same-origin 302-redirected single-file `{ type: 'module' }` Worker + subclassing check.
  const redirEsmRes = await appFrame.evaluate(
    () =>
      new Promise((resolve, reject) => {
        class SubWorker extends Worker {}
        const w = new SubWorker('/redir-single-esm.mjs', { type: 'module' });
        const subclassOk = w instanceof SubWorker && w instanceof Worker;
        const t = setTimeout(() => {
          w.terminate();
          reject(new Error('302-redirected single-file ESM worker timed out'));
        }, 15_000);
        w.onmessage = (ev) => {
          clearTimeout(t);
          w.terminate();
          resolve({ ...ev.data, subclassOk });
        };
        w.onerror = (ev) => {
          clearTimeout(t);
          w.terminate();
          reject(new Error(`302-redirected single-file ESM worker error: ${ev.message || 'unknown'}`));
        };
      })
  );
  assert.equal(redirEsmRes.ok, true, `302 ESM worker failed: ${JSON.stringify(redirEsmRes)}`);
  assert.equal(redirEsmRes.patched, true, '302-redirected single-file ESM worker must keep ESM patch');
  assert.equal(redirEsmRes.subclassOk, true, 'Worker subclassing must preserve instanceof');
  assert.equal(redirEsmRes.data?.from, 'single-esm');

  // 6. Same-origin `about:blank` & `about:srcdoc` child iframe `{ type: 'module' }` Workers
  //    (plus subsequent parent Classic Worker at the exact same URL proving zero hint poisoning!).
  const childIframeWorkerRes = await appFrame.evaluate(async () => {
    const runOne = (ctor, url, opts) =>
      new Promise((resolve, reject) => {
        const w = opts ? new ctor(url, opts) : new ctor(url);
        const t = setTimeout(() => {
          w.terminate();
          reject(new Error(`child iframe worker timed out: ${url}`));
        }, 15_000);
        w.onmessage = (ev) => {
          clearTimeout(t);
          w.terminate();
          resolve(ev.data);
        };
        w.onerror = (ev) => {
          clearTimeout(t);
          w.terminate();
          reject(new Error(`child iframe worker error (${url}): ${ev.message || 'unknown'}`));
        };
      });

    const fBlank = document.createElement('iframe');
    fBlank.src = 'about:blank';
    document.body.appendChild(fBlank);
    const blankRes = await runOne(fBlank.contentWindow.Worker, '/dual-child-worker.js', { type: 'module' });
    fBlank.remove();

    const parentClassicAfterBlank = await runOne(Worker, '/dual-child-worker.js');

    const fSrcdoc = document.createElement('iframe');
    fSrcdoc.srcdoc = '<!doctype html><html><body>srcdoc-worker</body></html>';
    const srcdocLoaded = new Promise((r) => fSrcdoc.addEventListener('load', r, { once: true }));
    document.body.appendChild(fSrcdoc);
    await srcdocLoaded;
    const srcdocRes = await runOne(fSrcdoc.contentWindow.Worker, '/single-file-esm-worker.mjs?from=srcdoc', {
      type: 'module',
    });
    fSrcdoc.remove();

    return { blankRes, parentClassicAfterBlank, srcdocRes };
  });
  assert.equal(childIframeWorkerRes.blankRes?.ok, true);
  assert.equal(childIframeWorkerRes.blankRes?.esmPatched, true, 'about:blank module worker must run ESM patch');
  assert.equal(childIframeWorkerRes.parentClassicAfterBlank?.ok, true);
  assert.equal(
    childIframeWorkerRes.parentClassicAfterBlank?.esmPatched,
    false,
    'about:blank module worker must not poison subsequent parent Classic Worker'
  );
  assert.equal(childIframeWorkerRes.srcdocRes?.ok, true);
  assert.equal(childIframeWorkerRes.srcdocRes?.patched, true, 'about:srcdoc module worker must run ESM patch');

  // 6b. Live P2 + P3 browser verification across all engines:
  //     - Zero-arg `new Worker()` throws WebIDL TypeError.
  //     - Sync-throwing `new Worker('/dual-child-worker.js', { type: 'module', credentials: 'bogus' })`
  //       never leaks a dangling SW hint (subsequent Classic Worker stays Classic).
  //     - Cross-origin `<base href>` BOTH directions on delegated `about:blank` child iframe:
  //       (a) child cross-origin `<base>` rejects relative Worker with SecurityError (never resolves in parent),
  //       (b) parent cross-origin `<base>` does NOT break same-origin child `<base>` Module Worker!
  const edgeHardeningRes = await appFrame.evaluate(async () => {
    const runOne = (ctor, url, opts) =>
      new Promise((resolve, reject) => {
        const w = opts ? new ctor(url, opts) : new ctor(url);
        const t = setTimeout(() => {
          w.terminate();
          reject(new Error(`edge worker timed out: ${url}`));
        }, 15_000);
        w.onmessage = (ev) => {
          clearTimeout(t);
          w.terminate();
          resolve(ev.data);
        };
        w.onerror = (ev) => {
          clearTimeout(t);
          w.terminate();
          reject(new Error(`edge worker error (${url}): ${ev.message || 'unknown'}`));
        };
      });

    let zeroArgErr = '';
    try {
      new Worker();
    } catch (e) {
      zeroArgErr = e?.name || String(e);
    }

    let bogusCredsErr = '';
    try {
      new Worker('/dual-child-worker.js', { type: 'module', credentials: 'bogus' });
    } catch (e) {
      bogusCredsErr = e?.name || String(e);
    }
    const classicAfterSyncThrow = await runOne(Worker, '/dual-child-worker.js');

    // Direction 2: childWin has cross-origin <base href="https://evil.example/dir/"> -> MUST be
    // rejected as cross-origin (sync SecurityError on Chromium, async onerror on Firefox/WebKit)
    // and NEVER resolve `/dual-child-worker.js` against parentWin's same-origin base or leak hints!
    const fChildXBase = document.createElement('iframe');
    fChildXBase.src = 'about:blank';
    document.body.appendChild(fChildXBase);
    const childXBaseEl = fChildXBase.contentDocument.createElement('base');
    childXBaseEl.href = 'https://evil.example/dir/';
    fChildXBase.contentDocument.head.appendChild(childXBaseEl);
    const childXBaseOutcome = await new Promise((resolve) => {
      try {
        const badW = new fChildXBase.contentWindow.Worker('dual-child-worker.js', { type: 'module' });
        const t = setTimeout(() => {
          badW.terminate();
          resolve({ kind: 'timeout' });
        }, 5_000);
        badW.onmessage = (ev) => {
          clearTimeout(t);
          badW.terminate();
          resolve({ kind: 'unexpected-message', data: ev.data });
        };
        badW.onerror = (ev) => {
          ev.preventDefault?.();
          clearTimeout(t);
          badW.terminate();
          resolve({ kind: 'async-error' });
        };
      } catch (e) {
        resolve({ kind: 'sync-error', name: e?.name || String(e) });
      }
    });
    fChildXBase.remove();
    const classicAfterChildXBase = await runOne(Worker, '/dual-child-worker.js');

    // Direction 1: parentWin has cross-origin <base href="https://cdn.example/assets/"> while
    // childWin has same-origin <base href="${location.origin}/"> -> child Module Worker succeeds!
    const parentBaseEl = document.createElement('base');
    parentBaseEl.href = 'https://cdn.example/assets/';
    document.head.appendChild(parentBaseEl);
    let parentXBaseChildRes = null;
    const fParentXBase = document.createElement('iframe');
    try {
      fParentXBase.src = 'about:blank';
      document.body.appendChild(fParentXBase);
      const childSameBaseEl = fParentXBase.contentDocument.createElement('base');
      childSameBaseEl.href = `${location.origin}/`;
      fParentXBase.contentDocument.head.appendChild(childSameBaseEl);
      parentXBaseChildRes = await runOne(
        fParentXBase.contentWindow.Worker,
        'single-file-esm-worker.mjs?from=parent-xbase',
        { type: 'module' }
      );
    } finally {
      fParentXBase.remove();
      parentBaseEl.remove();
    }

    return {
      zeroArgErr,
      bogusCredsErr,
      classicAfterSyncThrow,
      childXBaseOutcome,
      classicAfterChildXBase,
      parentXBaseChildRes,
    };
  });
  assert.equal(edgeHardeningRes.zeroArgErr, 'TypeError', 'zero-arg new Worker() must throw TypeError');
  assert.equal(edgeHardeningRes.bogusCredsErr, 'TypeError', 'bogus credentials must throw TypeError');
  assert.equal(edgeHardeningRes.classicAfterSyncThrow?.ok, true);
  assert.equal(
    edgeHardeningRes.classicAfterSyncThrow?.esmPatched,
    false,
    'sync-throwing new Worker() must not leak SW module hint to subsequent Classic Worker'
  );
  assert.ok(
    (edgeHardeningRes.childXBaseOutcome?.kind === 'sync-error' &&
      edgeHardeningRes.childXBaseOutcome?.name === 'SecurityError') ||
      edgeHardeningRes.childXBaseOutcome?.kind === 'async-error',
    `child iframe cross-origin <base> must reject relative Worker as cross-origin, got: ${JSON.stringify(edgeHardeningRes.childXBaseOutcome)}`
  );
  assert.equal(edgeHardeningRes.classicAfterChildXBase?.ok, true);
  assert.equal(
    edgeHardeningRes.classicAfterChildXBase?.esmPatched,
    false,
    'rejected cross-origin child <base> module Worker must not poison subsequent Classic Worker'
  );
  assert.equal(
    edgeHardeningRes.parentXBaseChildRes?.ok,
    true,
    `parent cross-origin <base> broke same-origin child Worker: ${JSON.stringify(edgeHardeningRes.parentXBaseChildRes)}`
  );
  assert.equal(edgeHardeningRes.parentXBaseChildRes?.patched, true);

  // 7. Nested `{ type: 'module' }` Worker -> Classic grandchild chain (verifies `__p2p_gw_esm=1`
  //    append preserving `?k=1`, strict SW worker strip, and inherited-marker strip on Classic spawn).
  const nestedChainRes = await appFrame.evaluate(
    () =>
      new Promise((resolve, reject) => {
        const w = new Worker('/nested-chain-worker.js?k=1');
        const t = setTimeout(() => {
          w.terminate();
          reject(new Error('Nested worker chain timed out'));
        }, 15_000);
        w.onmessage = (ev) => {
          clearTimeout(t);
          w.terminate();
          resolve(ev.data);
        };
        w.onerror = (ev) => {
          clearTimeout(t);
          w.terminate();
          reject(new Error(`Nested worker chain error: ${ev.message || 'unknown'}`));
        };
      })
  );
  assert.equal(nestedChainRes.ok, true, `Nested worker chain failed: ${JSON.stringify(nestedChainRes)}`);
  assert.equal(nestedChainRes.nested?.esmPatched, true, 'Nested module worker must run ESM patch');
  assert.equal(
    nestedChainRes.nested?.child?.esmPatched,
    false,
    'Nested Classic grandchild must strip inherited __p2p_gw_esm=1 and stay Classic'
  );
  assert.ok(
    typeof nestedChainRes.nested?.child?.href === 'string' &&
      nestedChainRes.nested.child.href.endsWith('/nested-chain-worker.js?k=1#classic-grandchild'),
    `Nested Classic grandchild must preserve ?k=1#classic-grandchild, got: ${nestedChainRes.nested?.child?.href}`
  );

  if (checkNestedWorkerFetch) {
    // Firefox & WebKit pass a real clientId for nested Worker sub-fetches (Chromium omits clientId
    // on nested Worker fetches per browser-compatibility.md §3.2).
    const nestedFetchRes = await appFrame.evaluate(
      () =>
        new Promise((resolve, reject) => {
          const w = new Worker('/nested-fetch-parent.mjs', { type: 'module' });
          const t = setTimeout(() => {
            w.terminate();
            reject(new Error('Nested module worker fetch timed out'));
          }, 15_000);
          w.onmessage = (ev) => {
            clearTimeout(t);
            w.terminate();
            resolve(ev.data);
          };
          w.onerror = (ev) => {
            clearTimeout(t);
            w.terminate();
            reject(new Error(`Nested module worker fetch error: ${ev.message || 'unknown'}`));
          };
        })
    );
    assert.equal(nestedFetchRes.ok, true, `Nested module worker fetch failed: ${JSON.stringify(nestedFetchRes)}`);
    assert.equal(nestedFetchRes.child?.ok, true, `Nested module worker inner fetch failed: ${JSON.stringify(nestedFetchRes)}`);
    assert.equal(nestedFetchRes.child?.patched, true);
    assert.equal(nestedFetchRes.child?.data?.from, 'single-esm');
  }

  if (checkBlobEsmWorker) {
    // 8. Live `blob:` ES Module Worker with static import of `${location.origin}/dep.mjs` +
    //    `fetch(backendOrigin)` + `fetch(new Request(backendOrigin, { method: 'POST', body }))`:
    //    proves `url_rewrite.ts` & `worker_fetch_patch.ts` preserve absolute `${swOrigin}...`
    //    when `location.href` is `blob:${swOrigin}/...` (Chromium & WebKit; Firefox bypasses
    //    SW for `blob:` worker static imports by platform design).
    const blobEsmRes = await appFrame.evaluate(
      () =>
        new Promise((resolve, reject) => {
          const bo = window.__BACKEND_ORIGIN__;
          const depUrl = `${location.origin}/dep.mjs`;
          const src = `import { depResult } from ${JSON.stringify(depUrl)};
try {
  const r = await fetch(${JSON.stringify(bo)} + '/api/echo?from=blob-esm');
  const echoData = await r.json();
  const rPost = await fetch(new Request(${JSON.stringify(bo)} + '/api/post-echo', {
    method: 'POST',
    headers: { 'Content-Type': 'text/plain' },
    body: 'blob-esm-post',
  }));
  const postData = await rPost.json();
  const classicChild = await new Promise((res, rej) => {
    const cw = new Worker(${JSON.stringify(location.origin)} + '/dual-child-worker.js?__p2p_gw_esm=1');
    const ct = setTimeout(() => { cw.terminate(); rej(new Error('blob nested classic timed out')); }, 10_000);
    cw.onmessage = (e) => { clearTimeout(ct); cw.terminate(); res(e.data); };
    cw.onerror = (e) => { clearTimeout(ct); cw.terminate(); rej(new Error(e.message || 'blob nested classic error')); };
  });
  self.postMessage({
    ok: r.ok && rPost.ok && Boolean(classicChild?.ok),
    href: location.href,
    depResult,
    echoData,
    postData,
    classicChild,
  });
} catch (err) {
  self.postMessage({ ok: false, href: location.href, error: String(err), depResult });
}
`;
          const blobUrl = URL.createObjectURL(new Blob([src], { type: 'application/javascript' }));
          const w = new Worker(blobUrl, { type: 'module' });
          const cleanup = () => {
            w.terminate();
            URL.revokeObjectURL(blobUrl);
          };
          const t = setTimeout(() => {
            cleanup();
            reject(new Error('blob: ESM module worker timed out'));
          }, 15_000);
          w.onmessage = (ev) => {
            clearTimeout(t);
            cleanup();
            resolve(ev.data);
          };
          w.onerror = (ev) => {
            clearTimeout(t);
            cleanup();
            reject(new Error(`blob: ESM module worker error: ${ev.message || 'unknown'}`));
          };
        })
    );
    assert.equal(blobEsmRes.ok, true, `blob: ESM module worker failed: ${JSON.stringify(blobEsmRes)}`);
    assert.ok(
      typeof blobEsmRes.href === 'string' && blobEsmRes.href.startsWith('blob:'),
      `blob: ESM worker must run under blob: location.href, got: ${blobEsmRes.href}`
    );
    assert.equal(blobEsmRes.depResult?.ok, true, `blob: static import dep failed: ${JSON.stringify(blobEsmRes)}`);
    assert.equal(blobEsmRes.depResult?.from, 'hoisted-dep');
    assert.equal(blobEsmRes.echoData?.ok, true);
    assert.equal(blobEsmRes.echoData?.from, 'blob-esm');
    assert.equal(blobEsmRes.postData?.ok, true);
    assert.equal(blobEsmRes.postData?.body, 'blob-esm-post');
    assert.equal(blobEsmRes.classicChild?.ok, true);
    assert.equal(
      blobEsmRes.classicChild?.esmPatched,
      false,
      'blob: ESM worker spawning Classic Worker with ?__p2p_gw_esm=1 must strip marker & keep absolute origin'
    );
  }
}

async function runV51SweepChecks({
  engineLabel,
  context,
  page,
  findAppFrame,
  portalOrigin,
  backend,
  signalSpy,
}) {
  const spyStart = signalSpy.requests.length;
  const popupUrls = [];
  const onPage = (p) => {
    popupUrls.push(p);
  };
  context.on('page', onPage);

  try {
    // --- 1. F-V51-03: POST target="_blank" rel="noopener noreferrer" (click + programmatic form.submit()),
    //        rootClientId survival, GET target="_blank" & unmatched target="exportWin" Portal popups ---
    const startFrame = findAppFrame();
    assert.ok(startFrame, `${engineLabel}: appFrame missing before F-V51-03`);
    await startFrame.evaluate(() => {
      window.location.assign('/form-sandbox');
    });
    const formFrame = await waitFor(
      async () => {
        const f = findAppFrame();
        if (!f) return null;
        const ready = await f
          .evaluate(() => document.getElementById('form-sandbox-ready')?.textContent === 'FORM-READY')
          .catch(() => false);
        return ready ? f : null;
      },
      15_000,
      `${engineLabel} /form-sandbox ready`
    );

    // 1a. Submit button click on <form method="post" target="_blank" rel="noopener noreferrer">
    const dlClickPromise = page.waitForEvent('download', { timeout: 15_000 });
    await formFrame.locator('#btn-post-click').click();
    const dlClick = await dlClickPromise;
    assert.equal(dlClick.suggestedFilename(), 'post-export.bin');
    const dlClickPath = await dlClick.path();
    assert.ok(dlClickPath, `${engineLabel}: POST click download path missing`);
    assert.equal(fs.readFileSync(dlClickPath, 'utf8'), 'POST-DL:token=click-csrf');

    // Verify guarded macrotask restored target & rel + rootClientId still alive!
    await waitFor(
      () =>
        formFrame.evaluate(() => {
          const f = document.getElementById('f-post-click');
          return f?.getAttribute('target') === '_blank' && f?.getAttribute('rel') === 'noopener noreferrer';
        }),
      5_000,
      `${engineLabel} POST click form target/rel restored`
    );
    const echoAfterClick = await formFrame.evaluate(() =>
      fetch('/api/echo?from=after-post-click').then((r) => r.json())
    );
    assert.equal(echoAfterClick.ok, true);
    assert.equal(echoAfterClick.from, 'after-post-click');

    // 1b. Programmatic form.submit() on <form method="post" target="_blank" rel="noopener noreferrer">
    const dlProgPromise = page.waitForEvent('download', { timeout: 15_000 });
    await formFrame.evaluate(() => {
      document.getElementById('f-post-prog').submit();
    });
    const dlProg = await dlProgPromise;
    assert.equal(dlProg.suggestedFilename(), 'post-export.bin');
    const dlProgPath = await dlProg.path();
    assert.ok(dlProgPath, `${engineLabel}: programmatic POST download path missing`);
    assert.equal(fs.readFileSync(dlProgPath, 'utf8'), 'POST-DL:token=prog-csrf');

    await waitFor(
      () =>
        formFrame.evaluate(() => {
          const f = document.getElementById('f-post-prog');
          return f?.getAttribute('target') === '_blank' && f?.getAttribute('rel') === 'noopener noreferrer';
        }),
      5_000,
      `${engineLabel} programmatic POST form target/rel restored`
    );
    // Verify ZERO popup pages opened for either POST form!
    assert.equal(popupUrls.length, 0, `${engineLabel}: POST target=_blank must not open bare sandbox popup`);

    // Verify rootClientId survived via a full same-origin root navigation and back!
    await formFrame.evaluate(() => {
      window.location.assign('/hash-page#post-survived');
    });
    const survivedFrame = await waitFor(
      async () => {
        const f = findAppFrame();
        if (!f) return null;
        const ok = await f
          .evaluate(
            () =>
              document.getElementById('hash-page-status')?.textContent === 'HASH-READY' &&
              location.hash === '#post-survived'
          )
          .catch(() => false);
        return ok ? f : null;
      },
      15_000,
      `${engineLabel} root navigation after POST download`
    );
    await survivedFrame.evaluate(() => {
      window.location.assign('/form-sandbox');
    });
    const formFrame2 = await waitFor(
      async () => {
        const f = findAppFrame();
        if (!f) return null;
        const ready = await f
          .evaluate(() => document.getElementById('form-sandbox-ready')?.textContent === 'FORM-READY')
          .catch(() => false);
        return ready ? f : null;
      },
      15_000,
      `${engineLabel} /form-sandbox reload for GET popups`
    );

    // 1c & 1d. <form method="GET" target="_blank"> & unmatched target="exportWin" -> Portal #hash popup (NEVER bare sbx-*)
    // Work around Playwright WebKitGTK inspector bug (`_WKPage._onTargetCreated`: `assert(!this._provisionalPage)`)
    // when a cross-origin iframe opens a popup whose response triggers a COOP `same-origin` process swap:
    // strip COOP ONLY on `portalOrigin/` navigation during popup checks (still fetching real `signal`
    // through `signalSpy`, and never touching `sbx-*` so any sandbox leak hits `signalSpy` directly!).
    let webkitPopupRoute = null;
    if (engineLabel === 'WebKit') {
      webkitPopupRoute = async (route) => {
        const req = route.request();
        if (req.isNavigationRequest() && req.url().startsWith(`${portalOrigin}/`)) {
          const resp = await route.fetch();
          const headers = { ...resp.headers() };
          delete headers['cross-origin-opener-policy'];
          await route.fulfill({ response: resp, headers });
          return;
        }
        await route.continue();
      };
      await context.route(`${portalOrigin}/`, webkitPopupRoute);
    }

    const assertPortalPopup = async (label, triggerFn, expectedSubPath) => {
      const popupPromise = context.waitForEvent('page', { timeout: 15_000 });
      await triggerFn();
      const popup = await popupPromise;
      const popupUrl = await waitFor(
        () => {
          const u = popup.url();
          return u && u !== 'about:blank' ? u : null;
        },
        10_000,
        `${engineLabel} ${label} popup URL`
      );
      assert.ok(
        popupUrl.startsWith(`${portalOrigin}/#cross?`),
        `${engineLabel}: ${label} must land on portalOrigin/#cross, got: ${popupUrl}`
      );
      assert.ok(
        decodeURIComponent(popupUrl).includes(expectedSubPath),
        `${engineLabel}: ${label} missing expected path ${expectedSubPath}: ${popupUrl}`
      );
      assert.equal(popupUrl.includes('sbx-'), false, `${engineLabel}: ${label} must never land on bare sbx-*`);
      await popup.close();
    };

    try {
      await assertPortalPopup(
        'GET target=_blank',
        () => formFrame2.locator('#btn-get-blank').click(),
        '/form-get-target?q=hello-blank#sec1'
      );
      await assertPortalPopup(
        'GET unmatched named target',
        () => formFrame2.locator('#btn-get-named').click(),
        '/form-get-target?q=hello-named#sec2'
      );
      // 1e. <a href="" target="_blank"> -> Portal #hash popup (must not bypass nav_patch on empty href="")
      await assertPortalPopup(
        'empty href="" target=_blank',
        () => formFrame2.locator('#link-empty-href-blank').click(),
        '/form-sandbox'
      );

      // 1f. <a target="renamedPane"> after child iframe mutated `window.name = "mutatedPane"` -> Portal popup (ZERO bare sbx-* leak!)
      await waitFor(
        () =>
          formFrame2.evaluate(() => {
            const ifr = document.querySelector('iframe[name="renamedPane"]');
            return Boolean(ifr && ifr.contentWindow && ifr.contentWindow.name === 'mutatedPane');
          }),
        10_000,
        `${engineLabel} renamedPane mutated window.name`
      );
      await assertPortalPopup(
        'renamedPane stale target',
        () => formFrame2.locator('#link-renamed-pane').click(),
        '/form-get-target?from=renamed'
      );

      // 1g. [P2-5] Middle-click (auxclick) & Shift+Click on <a> -> Portal #hash popup across all 3 engines
      await assertPortalPopup(
        'middle-click (auxclick) on <a>',
        () => formFrame2.locator('#link-mod-nav').click({ button: 'middle' }),
        '/form-get-target?from=modlink#m1'
      );
      await assertPortalPopup(
        'Shift+Click on <a>',
        () => formFrame2.locator('#link-mod-nav').click({ modifiers: ['Shift'] }),
        '/form-get-target?from=modlink#m1'
      );

      // 1h. [P1-3] <svg><iframe name="svgFakeFrame"> -> Fail-Closed to Portal popup across all 3 engines
      await assertPortalPopup(
        'SVG fake <iframe name> target',
        () => formFrame2.locator('#link-svg-fake').click(),
        '/form-get-target?from=svgfake'
      );

      // 1i. [P2-1] window.open(..., { toString: () => 'noopener' }) on live named iframe -> Portal popup
      await assertPortalPopup(
        'window.open noopener object features coercion',
        () =>
          formFrame2.evaluate(() => {
            window.open('/form-get-target?from=featobj', 'liveTargetPane', {
              toString() {
                return 'noopener';
              },
            });
          }),
        '/form-get-target?from=featobj'
      );

      // 1j. [P2-2] Detached a/svg:a & connected area non-bubbling dispatchEvent -> Portal popup,
      //     AND cancelable non-bubbling a.dispatchEvent respects a's own preventDefault() listener!
      await assertPortalPopup(
        'detached a.dispatchEvent(MouseEvent click)',
        () =>
          formFrame2.evaluate(() => {
            const a = document.createElement('a');
            a.href = '/form-get-target?from=det-dispatch#d1';
            a.target = '_blank';
            a.dispatchEvent(new MouseEvent('click'));
          }),
        '/form-get-target?from=det-dispatch#d1'
      );
      await assertPortalPopup(
        'detached <svg><a>.dispatchEvent(MouseEvent click)',
        () =>
          formFrame2.evaluate(() => {
            const a = document.createElementNS('http://www.w3.org/2000/svg', 'a');
            a.setAttribute('href', '/form-get-target?from=det-svga#s1');
            a.setAttribute('target', '_blank');
            a.dispatchEvent(new MouseEvent('click'));
          }),
        '/form-get-target?from=det-svga#s1'
      );
      await assertPortalPopup(
        'connected <area>.dispatchEvent(non-bubbling non-cancelable click)',
        () =>
          formFrame2.evaluate(() => {
            document.getElementById('area-nonbubble').dispatchEvent(
              new MouseEvent('click', { bubbles: false, cancelable: false })
            );
          }),
        '/form-get-target?from=area-nb#a1'
      );
      const popupsBeforeCancelableNb = popupUrls.length;
      const cancelableNbRes = await formFrame2.evaluate(() => {
        const a = document.createElement('a');
        a.href = '/form-get-target?from=cancelable-nb';
        a.target = '_blank';
        let fired = 0;
        a.addEventListener('click', (e) => {
          fired++;
          e.preventDefault();
        });
        document.body.appendChild(a);
        const ret = a.dispatchEvent(new MouseEvent('click', { bubbles: false, cancelable: true }));
        a.remove();
        return { fired, ret };
      });
      assert.equal(cancelableNbRes.fired, 1, `${engineLabel}: cancelable non-bubbling dispatchEvent must invoke link listener`);
      assert.equal(cancelableNbRes.ret, false);
      assert.equal(
        popupUrls.length,
        popupsBeforeCancelableNb,
        `${engineLabel}: cancelable non-bubbling preventDefault() must NOT open Portal popup`
      );

      // 1k. [P1-1] Open Shadow DOM <form> + SPA host preventDefault, Closed Shadow DOM <form> + <a>,
      //     Open Declarative Shadow DOM <form>, AND Open DSD nested INSIDE a Closed ShadowRoot!
      const popupsBeforeOpenSpa = popupUrls.length;
      await formFrame2.locator('#link-open-spa').click();
      const openSpaPrevented = await formFrame2.evaluate(() => window.__OPEN_SPA_PREVENTED__);
      assert.equal(openSpaPrevented, 1, `${engineLabel}: open Shadow DOM host SPA click handler must run`);
      assert.equal(
        popupUrls.length,
        popupsBeforeOpenSpa,
        `${engineLabel}: open Shadow DOM click prevented by host SPA listener must NOT open Portal popup`
      );

      const popupsBeforeShadowDl = popupUrls.length;
      const dlOpenShadowP = page.waitForEvent('download', { timeout: 15_000 });
      await formFrame2.locator('#btn-open-shadow-post').click();
      const dlOpenShadow = await dlOpenShadowP;
      assert.equal(fs.readFileSync(await dlOpenShadow.path(), 'utf8'), 'POST-DL:token=open-shadow');

      const appFrameBox = await page.locator('iframe.p2p-app-frame').boundingBox();
      assert.ok(appFrameBox, `${engineLabel}: appFrame boundingBox missing`);
      const clickClosedRef = async (refKey) => {
        const rect = await formFrame2.evaluate((k) => {
          const el = window.__CLOSED_SHADOW_REFS__[k];
          el.scrollIntoView({ block: 'center', inline: 'center' });
          const r = el.getBoundingClientRect();
          return { x: r.x + r.width / 2, y: r.y + r.height / 2 };
        }, refKey);
        await page.mouse.click(appFrameBox.x + rect.x, appFrameBox.y + rect.y);
      };

      const dlClosedShadowP = page.waitForEvent('download', { timeout: 15_000 });
      await clickClosedRef('btn');
      const dlClosedShadow = await dlClosedShadowP;
      assert.equal(fs.readFileSync(await dlClosedShadow.path(), 'utf8'), 'POST-DL:token=closed-shadow');

      const dlDsdP = page.waitForEvent('download', { timeout: 15_000 });
      await formFrame2.locator('#btn-dsd-post').click();
      const dlDsd = await dlDsdP;
      assert.equal(fs.readFileSync(await dlDsd.path(), 'utf8'), 'POST-DL:token=dsd-open');

      const hasNestedDsd = await formFrame2.evaluate(() => Boolean(window.__CLOSED_SHADOW_REFS__?.nestedDsdBtn));
      assert.equal(hasNestedDsd, true, `${engineLabel}: nested open DSD inside closed ShadowRoot fixture missing`);
      const dlNestedDsdP = page.waitForEvent('download', { timeout: 15_000 });
      await clickClosedRef('nestedDsdBtn');
      const dlNestedDsd = await dlNestedDsdP;
      assert.equal(fs.readFileSync(await dlNestedDsd.path(), 'utf8'), 'POST-DL:token=nested-dsd');

      assert.equal(
        popupUrls.length,
        popupsBeforeShadowDl,
        `${engineLabel}: Shadow DOM / DSD / nested-DSD POST target=_blank forms must NOT open bare sandbox popups`
      );

      await assertPortalPopup(
        'closed Shadow DOM <a> click',
        () => clickClosedRef('link'),
        '/form-get-target?from=closed-shadow#cs'
      );

      // 1l. [P1-2] Chromium modifier-triggered form submissions (Ctrl/Shift+Click on <button>/<input type="image"> + Shift+Enter)
      if (engineLabel === 'Chromium') {
        await assertPortalPopup(
          'Chromium Ctrl+Click on GET <button type="submit">',
          () => formFrame2.locator('#btn-mod-get').click({ modifiers: ['Control'] }),
          '/form-get-target?q=ctrl-get#modget'
        );
        await assertPortalPopup(
          'Chromium Shift+Enter on focused GET <button type="submit">',
          async () => {
            await formFrame2.locator('#btn-mod-get').focus();
            await page.keyboard.press('Shift+Enter');
          },
          '/form-get-target?q=ctrl-get#modget'
        );

        const popupsBeforeModPost = popupUrls.length;
        const dlModPostBtnP = page.waitForEvent('download', { timeout: 15_000 });
        await formFrame2.locator('#btn-mod-post').click({ modifiers: ['Shift'] });
        const dlModPostBtn = await dlModPostBtnP;
        assert.equal(fs.readFileSync(await dlModPostBtn.path(), 'utf8'), 'POST-DL:token=mod-post-btn');

        const dlModPostImgP = page.waitForEvent('download', { timeout: 15_000 });
        await formFrame2.locator('#img-mod-post').click({ modifiers: ['Shift'] });
        const dlModPostImg = await dlModPostImgP;
        const imgPostBody = fs.readFileSync(await dlModPostImg.path(), 'utf8');
        assert.ok(
          imgPostBody.startsWith('POST-DL:token=mod-post-img') &&
            imgPostBody.includes('x=') &&
            imgPostBody.includes('y='),
          `Chromium Shift+Click on <input type="image"> must submit in-frame with image coords, got: ${imgPostBody}`
        );

        const dlModShiftEnterP = page.waitForEvent('download', { timeout: 15_000 });
        await formFrame2.locator('#btn-mod-post').focus();
        await page.keyboard.press('Shift+Enter');
        const dlModShiftEnter = await dlModShiftEnterP;
        assert.equal(fs.readFileSync(await dlModShiftEnter.path(), 'utf8'), 'POST-DL:token=mod-post-btn');

        const dlModNoSubP = page.waitForEvent('download', { timeout: 15_000 });
        await formFrame2.locator('#inp-mod-nosub').focus();
        await page.keyboard.press('Shift+Enter');
        const dlModNoSub = await dlModNoSubP;
        assert.equal(fs.readFileSync(await dlModNoSub.path(), 'utf8'), 'POST-DL:token=mod-post-nosub');

        assert.equal(
          popupUrls.length,
          popupsBeforeModPost,
          'Chromium modifier POST submissions must stay in-frame and never open bare sbx-* popups'
        );
      }
    } finally {
      if (webkitPopupRoute) {
        await context.unroute(`${portalOrigin}/`, webkitPopupRoute);
      }
    }

    // --- 2. F-V51-01: Path-scoped CSP (allowed vs blocked) & non-nonce default-src 'none' boot.js ---
    await formFrame2.evaluate(() => {
      window.location.assign('/path-csp');
    });
    const cspResult = await waitFor(
      async () => {
        const f = findAppFrame();
        if (!f) return null;
        return f.evaluate(() => window.__PATH_CSP_RESULT__ || null).catch(() => null);
      },
      15_000,
      `${engineLabel} /path-csp result`
    );
    assert.equal(cspResult.okJs, true, `${engineLabel}: un-nonced /csp-ok/ok.js must execute: ${JSON.stringify(cspResult)}`);
    assert.equal(cspResult.okCssColor, 'rgb(1, 2, 3)', `${engineLabel}: /csp-ok/ok.css must apply: ${JSON.stringify(cspResult)}`);
    assert.equal(cspResult.okFetch?.ok, true, `${engineLabel}: fetch(/csp-ok/data) must succeed: ${JSON.stringify(cspResult)}`);
    assert.equal(cspResult.okFetch?.scope, 'allowed');
    assert.equal(cspResult.evilJs, false, `${engineLabel}: /csp-blocked/evil.js MUST remain blocked by CSP`);
    assert.equal(cspResult.blockedFetchRejected, true, `${engineLabel}: fetch(/csp-blocked/data) MUST remain blocked by CSP`);

    const cspFrameNow = findAppFrame();
    assert.ok(cspFrameNow);
    await cspFrameNow.evaluate(() => {
      window.location.assign('/csp-none-boot');
    });
    const noneBootReady = await waitFor(
      async () => {
        const f = findAppFrame();
        if (!f) return null;
        return f
          .evaluate(() => ({
            ready: document.getElementById('none-boot-status')?.textContent === 'NONE-BOOT',
            patched: window.__P2P_GW_PATCH_INSTALLED__ === true,
          }))
          .then((st) => (st.ready ? st : null))
          .catch(() => null);
      },
      15_000,
      `${engineLabel} /csp-none-boot ready`
    );
    assert.equal(
      noneBootReady.patched,
      true,
      `${engineLabel}: /__p2p_gw__/boot.js must load and bootstrap patches under default-src 'none'`
    );

    // 2b. F-V51-01: default-src <backend>/csp-ok/ 'strict-dynamic' 'nonce-n1' (style-src/connect-src fallback on Gecko!)
    const beforeStrictDefaultFrame = findAppFrame();
    assert.ok(beforeStrictDefaultFrame);
    await beforeStrictDefaultFrame.evaluate(() => {
      window.location.assign('/path-csp-strict-default');
    });
    const strictDefaultRes = await waitFor(
      async () => {
        const f = findAppFrame();
        if (!f) return null;
        return f.evaluate(() => window.__STRICT_DEFAULT_CSP_RESULT__ || null).catch(() => null);
      },
      15_000,
      `${engineLabel} /path-csp-strict-default result`
    );
    assert.equal(
      strictDefaultRes.okCssColor,
      'rgb(1, 2, 3)',
      `${engineLabel}: /csp-ok/ok.css must apply under default-src path + 'strict-dynamic': ${JSON.stringify(strictDefaultRes)}`
    );
    assert.equal(
      strictDefaultRes.okFetch?.ok,
      true,
      `${engineLabel}: fetch(/csp-ok/data) must succeed under default-src path + 'strict-dynamic': ${JSON.stringify(strictDefaultRes)}`
    );
    assert.equal(strictDefaultRes.okFetch?.scope, 'allowed');
    assert.equal(
      strictDefaultRes.blockedFetchRejected,
      true,
      `${engineLabel}: fetch(/csp-blocked/data) MUST stay blocked under default-src path + 'strict-dynamic'`
    );

    // --- 3. F-V51-04: VirtualWebSocket silent pagehide unload (zero sync onclose + backend wsOpenCount -> 0) ---
    const noneBootFrame = findAppFrame();
    assert.ok(noneBootFrame);
    await noneBootFrame.evaluate(() => {
      window.location.assign('/ws-unload-page');
    });
    const wsPageFrame = await waitFor(
      async () => {
        const f = findAppFrame();
        if (!f) return null;
        const ok = await f
          .evaluate(() => document.getElementById('ws-ready')?.textContent === 'WS-OPEN')
          .catch(() => false);
        return ok ? f : null;
      },
      15_000,
      `${engineLabel} /ws-unload-page WS-OPEN`
    );
    await waitFor(
      () => backend.getWsOpenCount() >= 1,
      5_000,
      `${engineLabel} backend wsOpenCount >= 1`
    );

    await wsPageFrame.evaluate(() => {
      window.location.assign('/ws-unload-done');
    });
    const wsUnloadState = await waitFor(
      async () => {
        const f = findAppFrame();
        if (!f) return null;
        return f
          .evaluate(() => {
            if (document.getElementById('ws-done')?.textContent !== 'WS-DONE') return null;
            return {
              unloadClose: sessionStorage.getItem('p2p_ws_unload_close'),
              unloadErr: sessionStorage.getItem('p2p_ws_unload_err'),
            };
          })
          .catch(() => null);
      },
      15_000,
      `${engineLabel} /ws-unload-done ready`
    );
    assert.equal(
      wsUnloadState.unloadClose,
      null,
      `${engineLabel}: F-V51-04 pagehide must not synchronously dispatch WS onclose, got: ${wsUnloadState.unloadClose}`
    );
    assert.equal(
      wsUnloadState.unloadErr,
      null,
      `${engineLabel}: F-V51-04 pagehide must not synchronously dispatch WS onerror`
    );
    await waitFor(
      () => backend.getWsOpenCount() === 0,
      10_000,
      `${engineLabel} backend wsOpenCount drops to 0 after unload`
    );

    // Hard Zero-Leak assertion on the engine-agnostic signal reverse-proxy Spy!
    assertZeroSignalLeaks(signalSpy.requests, spyStart, `${engineLabel} (F-V51-03/01/04)`);
  } finally {
    context.off('page', onPage);
  }
}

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
