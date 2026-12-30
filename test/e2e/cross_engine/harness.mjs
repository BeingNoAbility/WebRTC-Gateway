/**
 * Cross-Engine Playwright Harness: playwright-core loader, *.localhost HTTP/WS proxy,
 * signal reverse-proxy zero-leak spy, and authenticated appFrame mount helper.
 */

import assert from 'node:assert/strict';
import http from 'node:http';
import { createRequire } from 'node:module';
import net from 'node:net';
import path from 'node:path';
import { waitFor } from '../cdp_harness.mjs';

const require = createRequire(import.meta.url);

export function loadPlaywrightCore() {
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
export function startLocalhostProxy() {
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
export function startSignalReverseProxySpy(upstreamPort) {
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

export function assertZeroSignalLeaks(spyRequests, fromIdx, engineLabel, allowedExactPaths = []) {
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

export async function openAuthenticatedAppFrame(page, portalUrl, password) {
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
