import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { waitFor } from './cdp_harness.mjs';

export function encodeServerWsFrame(opcode, payload) {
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

export function encodeServerWsClose(code, reason) {
  const reasonBuf = Buffer.from(reason, 'utf8');
  const payload = Buffer.alloc(2 + reasonBuf.length);
  payload.writeUInt16BE(code, 0);
  reasonBuf.copy(payload, 2);
  return encodeServerWsFrame(8, payload);
}

export function httpsGet(urlStr, caPem, hostHeader) {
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

export function startMockAppBackend() {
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

export function startLoopbackConnectProxy() {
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

export function startEvilHttpsOrigin(certPath, keyPath) {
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

export function chromeHttpsArgs(tlsCert) {
  return [
    '--host-resolver-rules=MAP *.example.com 127.0.0.1, MAP *.example.net 127.0.0.1, MAP *.example.org 127.0.0.1',
    `--ignore-certificate-errors-spki-list=${tlsCert.spkiHash}`,
  ];
}

export async function submitOwnerPassword(tab, password) {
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
export async function clickChildFrameElement(cdp, tab, framePredicate, elementId) {
  await cdp.send('Page.bringToFront', {}, tab.sessionId);
  await waitFor(
    () =>
      tab
        .evalInChildFrame(
          framePredicate,
          `document.readyState === 'complete' && Boolean(document.getElementById(${JSON.stringify(elementId)}))`
        )
        .catch(() => false),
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
  await waitFor(
    async () => {
      await cdp.send(
        'Input.dispatchMouseEvent',
        { type: 'mouseMoved', x: clickX, y: clickY },
        tab.sessionId
      );
      await cdp.send(
        'Input.dispatchMouseEvent',
        { type: 'mousePressed', x: clickX, y: clickY, button: 'left', clickCount: 1 },
        tab.sessionId
      );
      await cdp.send(
        'Input.dispatchMouseEvent',
        { type: 'mouseReleased', x: clickX, y: clickY, button: 'left', clickCount: 1 },
        tab.sessionId
      );
      return tab
        .evalInChildFrame(framePredicate, `window[${JSON.stringify(counterKey)}] > 0`)
        .catch(() => false);
    },
    5_000,
    `OOPIF mouse click delivered to #${elementId} at (${clickX},${clickY})`,
    150
  );
}
