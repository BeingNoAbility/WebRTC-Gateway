/**
 * Unified Real Chrome CDP End-to-End Test Matrix (P2PMux V8)
 * Tests REAL compiled `signal` (-tags embedweb, NO -static!) + `agent` + real local HTTP/WS backend
 * + real headless Chrome with OOPIF cross-origin iframe inspection across 15 full suites:
 *
 *  Suite 1: Embedded DistFS + Deployment Tiers (LocalDev / Tier 2 Fixed / Tier 1 Cross-Site Wildcard)
 *  Suite 2: SPAKE2+, 40x Early 204 POST No-Deadlock, WS send+close, Close Codes 1008/1011 & 2.5 MiB Streaming
 *  Suite 3: Split-Pool CookieMirror Injection/Eviction Defense, Chinese/No-Charset <meta charset> & Attachment Non-Injection
 *  Suite 4: Adversarial CSRF Matrix, Worker/Back/Reload, top.location Sandbox Block, PWA Self-Destruct Defense & Silent Reconnect
 *  Suite 5: Capability Live Revocation, Agent Restart Persistence, StaticFS Hardening & Ed25519 TOFU Red-Screen
 *  Suite 6: Safari 17–26.x Transferable ReadableStream Fallback (Chunked Port Download + Upload + XHR Progress)
 *  Suite 7: Accept-Language Negotiation, Subpath SPA Entry (-target .../subapp) & Connection Lifecycle Logs
 *  Suite 8: Non-Negotiated br/deflate, Blob Workers/srcdoc, Child Iframes, CookieStore, <a download> & Protocol-Relative URLs
 *  Suite 9: Wire Path Preservation, Multi-Value Headers/statusText, Portal Reload Cookie Resume, WS Subprotocol/1005, SSE Last-Event-ID & External Link _blank
 *  Suite 10: Round 5 Regressions (Static ?download=1, Binary -file Banner, Signal Metrics /healthz, -mint-path Fail-Closed & Runtime Capability Expiry HTTP 403)
 *  Suite 11: Round 6 Regressions (On-Demand COI/SharedArrayBuffer, 100 Cookies, HttpOnly Zero-Phantom, 4096B Cap, boot.js 403, Differentiated 502 & Static Truncation)
 *  Suite 12: Round 7 Regressions (WebDAV Destination, Worker/WS User-Agent, RFC 5987 Fallback & rootClientId, WS 17MiB 1009 & Native Form POST)
 *  Suite 13: Round 8 Regressions (Least-Privilege CSP, Sync XHR Fail-Closed, SSE Outage Reconnect, Content-Length Preservation, Share Default Readonly & Z_SYNC_FLUSH Gzip)
 *  Suite 14: Round 9 Regressions (UTF-8 ByteString Response Headers, >1024 Request Header HTTP 400, Dual-Table Cookie Isolation & Deterministic Eviction, RATE_LIMITED Portal UX)
 *  Suite 15: v5.0.4 Sweep Regressions (F-06 <object>/<embed> Zero-Leak CSP + Blob Patch, F-03 Modal Inert & Focus, F-04 Detached Anchor Click)
 */

import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';
import zlib from 'node:zlib';
import {
  buildV7Binaries,
  createTempWorkdir,
  generateTestCert,
  getFreePort,
  launchHeadlessChrome,
  openPageTab,
  spawnLoggedProcess,
  waitFor,
} from './cdp_harness.mjs';

const workDir = createTempWorkdir();
const { signalBin, agentBin } = buildV7Binaries(workDir);
const tlsCert = generateTestCert(workDir, [
  'portal.example.com',
  'app.example.net',
  'sandbox.example.net',
  '*.sandbox.example.net',
  'evil.example.org',
]);

test.after(() => {
  fs.rmSync(workDir, { recursive: true, force: true });
});

function encodeServerWsFrame(opcode, payload) {
  let hdr;
  if (payload.length < 126) {
    hdr = Buffer.from([0x80 | opcode, payload.length]);
  } else if (payload.length < 65536) {
    hdr = Buffer.alloc(4);
    hdr[0] = 0x80 | opcode;
    hdr[1] = 126;
    hdr.writeUInt16BE(payload.length, 2);
  } else {
    hdr = Buffer.alloc(10);
    hdr[0] = 0x80 | opcode;
    hdr[1] = 127;
    hdr.writeBigUInt64BE(BigInt(payload.length), 2);
  }
  return Buffer.concat([hdr, payload]);
}

function encodeServerWsClose(code, reason) {
  const reasonBuf = Buffer.from(reason, 'utf8');
  const payload = Buffer.alloc(2 + reasonBuf.length);
  payload.writeUInt16BE(code, 0);
  reasonBuf.copy(payload, 2);
  return encodeServerWsFrame(8, payload);
}

function httpsGet(urlStr, caPem, hostHeader) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const req = https.request(
      {
        hostname: '127.0.0.1',
        port: u.port,
        path: `${u.pathname}${u.search}`,
        method: 'GET',
        ca: caPem,
        servername: hostHeader || u.hostname,
        headers: { Host: hostHeader ? `${hostHeader}:${u.port}` : u.host },
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          resolve({
            status: res.statusCode || 0,
            headers: res.headers,
            text: Buffer.concat(chunks).toString('utf8'),
          });
        });
      }
    );
    req.on('error', reject);
    req.end();
  });
}

function startMockAppBackend() {
  return new Promise((resolve, reject) => {
    const wsReceivedTexts = [];
    const whoamiRequests = [];
    const postEchoRequests = [];

    const server = http.createServer((req, res) => {
      const url = new URL(req.url || '/', 'http://127.0.0.1');
      let decodedPath = url.pathname;
      try {
        decodedPath = decodeURIComponent(url.pathname);
      } catch {
        // keep raw
      }

      if (url.pathname === '/' || url.pathname === '/index.html') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Set-Cookie': [
            'secret_session=httponly-v7-val; Path=/; HttpOnly; SameSite=Strict',
            'lax_session=httponly-lax-val; Path=/; HttpOnly; SameSite=Lax',
            'theme=dark; Path=/',
          ],
        });
        res.end(`<!doctype html>
<html>
<head><meta charset="utf-8"><title>V7 E2E App</title></head>
<body>
  <h1 id="app-status">READY</h1>
  <script>window.__APP_LOADED__ = true;</script>
</body>
</html>`);
        return;
      }

      if (url.pathname === '/page2') {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end(`<!doctype html>
<html>
<head><meta charset="utf-8"><title>Page 2</title></head>
<body><h1 id="page2-h1">PAGE2</h1></body>
</html>`);
        return;
      }

      if (url.pathname === '/worker.js') {
        res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
        res.end(`self.onmessage = async () => {
  try {
    const r = await fetch('/whoami');
    const j = await r.json();
    self.postMessage({ ok: r.ok, cookie: j.cookie || '' });
  } catch (err) {
    self.postMessage({ ok: false, error: String(err) });
  }
};`);
        return;
      }

      if (decodedPath === '/目录/中文页') {
        // Intentionally OMIT `charset=` in HTTP Content-Type to verify 1024B `<meta charset="utf-8">` prescan!
        const html = Buffer.from(
          '<!doctype html><html><head><meta charset="utf-8"><title>中文标题</title></head>' +
            '<body><h1 id="cn-h1">你好世界-UTF8</h1></body></html>',
          'utf8'
        );
        res.writeHead(200, {
          'Content-Type': 'text/html',
          'Content-Length': String(html.length),
        });
        res.end(html);
        return;
      }

      if (url.pathname === '/download-html') {
        const body = Buffer.from(
          '<!doctype html><html><head><title>Export</title></head><body>RAW-ATTACHMENT-HTML</body></html>',
          'utf8'
        );
        const rawHttp = Buffer.concat([
          Buffer.from(
            'HTTP/1.1 200 OK\r\n' +
              'Content-Type: text/html; charset=utf-8\r\n' +
              'Content-Disposition: attachment; filename="导出.html"\r\n' +
              `Content-Length: ${body.length}\r\n` +
              'Connection: close\r\n\r\n',
            'utf8'
          ),
          body,
        ]);
        req.socket.end(rawHttp);
        return;
      }

      if (url.pathname === '/whoami') {
        whoamiRequests.push({
          url: req.url || '/',
          cookie: req.headers.cookie || '',
          origin: req.headers.origin || '',
        });
        const payload = Buffer.from(
          JSON.stringify({
            cookie: req.headers.cookie || '',
            xff: req.headers['x-forwarded-for'] || '',
            origin: req.headers.origin || '',
          }),
          'utf8'
        );
        const rawHttp = Buffer.concat([
          Buffer.from(
            'HTTP/1.1 200 OK\r\n' +
              'Content-Type: application/json\r\n' +
              'X-Emoji-Test: ok🚀\r\n' +
              `Content-Length: ${payload.length}\r\n` +
              'Connection: close\r\n\r\n',
            'utf8'
          ),
          payload,
        ]);
        req.socket.end(rawHttp);
        return;
      }

      if (url.pathname === '/early-204') {
        // Respond 204 immediately on POST to stress early-response pool slot cleanup.
        res.writeHead(204);
        res.end();
        return;
      }

      if (url.pathname === '/echo-post') {
        const chunks = [];
        req.on('data', (c) => chunks.push(c));
        req.on('end', () => {
          const body = Buffer.concat(chunks);
          postEchoRequests.push({ url: req.url || '/', len: body.length });
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(body);
        });
        return;
      }

      if (url.pathname === '/upload-sink') {
        let receivedBytes = 0;
        req.on('data', (c) => {
          receivedBytes += c.length;
        });
        req.on('end', () => {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(
            JSON.stringify({
              receivedBytes,
              leakedUploadHeader: Boolean(req.headers['x-p2p-upload-id']),
            })
          );
        });
        return;
      }

      if (url.pathname === '/big-blob') {
        const total = 2 * 1024 * 1024;
        const buf = Buffer.allocUnsafe(total);
        for (let i = 0; i < total; i++) {
          buf[i] = (i * 31 + 17) & 0xff;
        }
        res.writeHead(200, {
          'Content-Type': 'application/octet-stream',
          'Content-Length': String(total),
        });
        res.end(buf);
        return;
      }

      if (url.pathname === '/upload-worker.js') {
        const js =
          'self.onmessage = function(ev) {\n' +
          '  var size = (ev.data && ev.data.size) || (512 * 1024);\n' +
          '  var progress = [];\n' +
          '  var uploadLoaded = 0;\n' +
          '  var xhr = new XMLHttpRequest();\n' +
          '  xhr.upload.onprogress = function(e) {\n' +
          '    progress.push({ loaded: e.loaded, total: e.total, computable: e.lengthComputable });\n' +
          '  };\n' +
          '  xhr.upload.onload = function(e) { uploadLoaded = e.loaded || size; };\n' +
          '  xhr.onload = function() {\n' +
          '    var body = null;\n' +
          '    try { body = JSON.parse(xhr.responseText); } catch (_) {}\n' +
          '    self.postMessage({ status: xhr.status, progress: progress, uploadLoaded: uploadLoaded, body: body });\n' +
          '  };\n' +
          '  xhr.onerror = function() { self.postMessage({ status: 0, error: "xhr-error" }); };\n' +
          '  xhr.open("POST", "/upload-sink");\n' +
          '  xhr.send(new Uint8Array(size));\n' +
          '};\n';
        res.writeHead(200, { 'Content-Type': 'application/javascript; charset=utf-8' });
        res.end(js);
        return;
      }

      if (url.pathname === '/download-cn') {
        const body = Buffer.from('chinese-download-ok', 'utf8');
        const rawHttp = Buffer.concat([
          Buffer.from(
            'HTTP/1.1 200 OK\r\n' +
              'Content-Type: text/plain; charset=utf-8\r\n' +
              'Content-Disposition: attachment; filename="测试报告 2026.txt"\r\n' +
              `Content-Length: ${body.length}\r\n` +
              'Connection: close\r\n\r\n',
            'utf8'
          ),
          body,
        ]);
        req.socket.end(rawHttp);
        return;
      }

      if (url.pathname === '/public/ok') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end(`public:${req.method}`);
        return;
      }

      if (url.pathname === '/secret') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('top-secret-area');
        return;
      }

      res.writeHead(404);
      res.end('not found');
    });

    server.on('upgrade', (req, socket) => {
      if (req.url !== '/ws') {
        socket.destroy();
        return;
      }
      const key = req.headers['sec-websocket-key'];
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
      const safeWrite = (data) => {
        if (!closed && !socket.destroyed && !socket.writableEnded) {
          socket.write(data);
        }
      };
      socket.on('error', () => {
        closed = true;
      });
      socket.on('close', () => {
        closed = true;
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
            if (op === 1) {
              const txt = full.toString('utf8');
              wsReceivedTexts.push(txt);
              if (txt === 'close:1008') {
                safeWrite(encodeServerWsClose(1008, 'policy-violated'));
                closed = true;
                if (!socket.destroyed) socket.end();
                return;
              }
              if (txt === 'close:1011') {
                safeWrite(encodeServerWsClose(1011, 'internal-err'));
                closed = true;
                if (!socket.destroyed) socket.end();
                return;
              }
              const reply = Buffer.from(`echo:${txt}`, 'utf8');
              safeWrite(encodeServerWsFrame(1, reply));
            } else if (op === 2) {
              safeWrite(encodeServerWsFrame(2, full));
            }
          }
        }
      });
    });

    const sockets = new Set();
    server.on('connection', (sock) => {
      sockets.add(sock);
      sock.once('close', () => sockets.delete(sock));
    });
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        port: addr.port,
        wsReceivedTexts,
        whoamiRequests,
        postEchoRequests,
        resetLogs: () => {
          wsReceivedTexts.length = 0;
          whoamiRequests.length = 0;
          postEchoRequests.length = 0;
        },
        close: async () => {
          for (const s of sockets) s.destroy();
          server.closeAllConnections?.();
          await new Promise((r) => server.close(r));
        },
      });
    });
    server.on('error', reject);
  });
}

function startLoopbackConnectProxy() {
  return new Promise((resolve, reject) => {
    const server = http.createServer((_req, res) => {
      res.writeHead(405);
      res.end();
    });
    const sockets = new Set();
    server.on('connect', (req, clientSock, head) => {
      const idx = (req.url || '').lastIndexOf(':');
      const port = idx > 0 ? Number.parseInt(req.url.slice(idx + 1), 10) : 443;
      const upstream = net.connect(port, '127.0.0.1', () => {
        clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head && head.length > 0) upstream.write(head);
        upstream.pipe(clientSock);
        clientSock.pipe(upstream);
      });
      sockets.add(clientSock);
      sockets.add(upstream);
      const cleanup = () => {
        sockets.delete(clientSock);
        sockets.delete(upstream);
        clientSock.destroy();
        upstream.destroy();
      };
      clientSock.on('error', cleanup);
      upstream.on('error', cleanup);
      clientSock.on('close', cleanup);
      upstream.on('close', cleanup);
    });
    server.listen(0, '127.0.0.1', () => {
      resolve({
        port: server.address().port,
        close: async () => {
          for (const s of sockets) s.destroy();
          server.closeAllConnections?.();
          await new Promise((r) => server.close(r));
        },
      });
    });
    server.on('error', reject);
  });
}

function startEvilHttpsOrigin(certPath, keyPath) {
  return new Promise((resolve, reject) => {
    const server = https.createServer(
      { cert: fs.readFileSync(certPath), key: fs.readFileSync(keyPath) },
      (_req, res) => {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<!doctype html><html><body><h1>EVIL SITE</h1></body></html>');
      }
    );
    const sockets = new Set();
    server.on('connection', (s) => {
      sockets.add(s);
      s.once('close', () => sockets.delete(s));
    });
    server.listen(0, '127.0.0.1', () => {
      resolve({
        port: server.address().port,
        close: async () => {
          for (const s of sockets) s.destroy();
          server.closeAllConnections?.();
          await new Promise((r) => server.close(r));
        },
      });
    });
    server.on('error', reject);
  });
}

function chromeHttpsArgs() {
  return [
    '--host-resolver-rules=MAP *.example.com 127.0.0.1, MAP *.example.net 127.0.0.1, MAP *.example.org 127.0.0.1',
    `--ignore-certificate-errors-spki-list=${tlsCert.spkiHash}`,
  ];
}

async function submitOwnerPassword(tab, password) {
  await waitFor(
    () => tab.eval(`Boolean(document.querySelector('.p2p-modal-form input[type="password"]'))`),
    15_000,
    'Owner Auth modal'
  );
  await tab.eval(`(() => {
    const inp = document.querySelector('.p2p-modal-form input[type="password"]');
    inp.value = ${JSON.stringify(password)};
    document.querySelector('.p2p-modal-form').requestSubmit();
  })()`);
}

/**
 * Dispatches a real trusted CDP mouse click into a cross-origin OOPIF iframe element.
 * Synchronizes parent & child paint frames first and retries mouse dispatch ONLY while the
 * element has not yet received any click (eliminates Viz OOPIF hit-test surface startup races).
 */
async function clickChildFrameElement(cdp, tab, framePredicate, elementId) {
  await cdp.send('Page.bringToFront', {}, tab.sessionId);
  await waitFor(
    () => tab.evalInChildFrame(framePredicate, `document.readyState === 'complete' && Boolean(document.getElementById(${JSON.stringify(elementId)}))`).catch(() => false),
    10_000,
    `OOPIF #${elementId} ready`
  );
  await tab.eval(`new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))`);
  const counterKey = `__p2pClickCount_${elementId}`;
  await tab.evalInChildFrame(
    framePredicate,
    `new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(() => {
      window[${JSON.stringify(counterKey)}] = 0;
      document.getElementById(${JSON.stringify(elementId)}).addEventListener('click', () => {
        window[${JSON.stringify(counterKey)}]++;
      }, true);
      r(true);
    })))`
  );
  const aRect = await tab.evalInChildFrame(
    framePredicate,
    `(() => { const r = document.getElementById(${JSON.stringify(elementId)}).getBoundingClientRect(); return { x: r.left + r.width / 2, y: r.top + r.height / 2 }; })()`
  );
  const fRect = await tab.eval(
    `(() => { const r = document.querySelector('iframe.p2p-app-frame').getBoundingClientRect(); return { x: r.left, y: r.top }; })()`
  );
  const clickX = Math.round(fRect.x + aRect.x);
  const clickY = Math.round(fRect.y + aRect.y);
  await waitFor(async () => {
    await cdp.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x: clickX, y: clickY }, tab.sessionId);
    await cdp.send('Input.dispatchMouseEvent', { type: 'mousePressed', x: clickX, y: clickY, button: 'left', clickCount: 1 }, tab.sessionId);
    await cdp.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x: clickX, y: clickY, button: 'left', clickCount: 1 }, tab.sessionId);
    return tab.evalInChildFrame(framePredicate, `window[${JSON.stringify(counterKey)}] > 0`).catch(() => false);
  }, 5_000, `OOPIF mouse click delivered to #${elementId} at (${clickX},${clickY})`, 150);
}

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

    // Verify SmartPill HUD drag (without click toggle), minimize/restore, and session-only hide.
    const hudRes = await tab.eval(`(() => {
      const host = document.getElementById('hudHost');
      const pillBtn = document.querySelector('.p2p-pill-btn');
      const drawer = document.querySelector('.p2p-pill-drawer');
      const minBtn = document.querySelector('.p2p-pill-min-btn');
      const dotBtn = document.querySelector('.p2p-pill-dot-btn');
      const hideBtn = document.querySelector('.p2p-pill-hide-btn');

      // 1. Minimize via quick '-' button -> dot visible, pill hidden
      minBtn.click();
      const afterMin = {
        mode: document.querySelector('.p2p-pill-wrap')?.getAttribute('data-view-mode'),
        dotVisible: getComputedStyle(dotBtn).display !== 'none',
      };

      // 2. Restore via clicking minimized dot -> pill visible
      dotBtn.click();
      const afterRestore = {
        mode: document.querySelector('.p2p-pill-wrap')?.getAttribute('data-view-mode'),
        pillVisible: getComputedStyle(pillBtn).display !== 'none',
      };

      // 3. Pointer drag moves #hudHost within viewport and suppresses accidental drawer toggle
      const beforeRect = host.getBoundingClientRect();
      pillBtn.dispatchEvent(new PointerEvent('pointerdown', { pointerId: 1, pointerType: 'mouse', button: 0, clientX: beforeRect.left + 10, clientY: beforeRect.top + 10, bubbles: true }));
      pillBtn.dispatchEvent(new PointerEvent('pointermove', { pointerId: 1, pointerType: 'mouse', button: 0, clientX: beforeRect.left - 120, clientY: beforeRect.top - 90, bubbles: true }));
      pillBtn.dispatchEvent(new PointerEvent('pointerup', { pointerId: 1, pointerType: 'mouse', button: 0, clientX: beforeRect.left - 120, clientY: beforeRect.top - 90, bubbles: true }));
      pillBtn.click(); // immediate post-drag click must be swallowed
      const afterDragRect = host.getBoundingClientRect();
      const afterDrag = {
        movedLeft: afterDragRect.left < beforeRect.left - 50,
        movedUp: afterDragRect.top < beforeRect.top - 40,
        drawerStillClosed: getComputedStyle(drawer).display === 'none',
      };

      // 4. Open drawer & click session-only Hide -> #hudHost hidden
      pillBtn.click();
      const drawerOpened = getComputedStyle(drawer).display !== 'none';
      hideBtn.click();
      const afterHide = {
        mode: document.querySelector('.p2p-pill-wrap')?.getAttribute('data-view-mode'),
        hostHidden: getComputedStyle(host).display === 'none',
      };
      return { afterMin, afterRestore, afterDrag, drawerOpened, afterHide };
    })()`);
    assert.deepEqual(hudRes.afterMin, { mode: 'minimized', dotVisible: true });
    assert.deepEqual(hudRes.afterRestore, { mode: 'pill', pillVisible: true });
    assert.deepEqual(hudRes.afterDrag, { movedLeft: true, movedUp: true, drawerStillClosed: true });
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
        const b = document.querySelector('#statusBanner, .p2p-status-banner');
        const txt = (b && b.style.display !== 'none') ? (b.textContent || '') : '';
        return /revok|denied|auth|failed|reject|403|error|撤销|拒绝|失败|错误/i.test(txt) ? txt : null;
      })()`),
      15_000,
      'revoked token rejection banner after Agent restart'
    );
    assert.ok(restartErrorShown, 'Revoked capability must stay rejected after Agent restart');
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
