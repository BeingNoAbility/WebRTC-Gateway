/**
 * Cross-Engine Smoke Backend Server: HTML fixtures, Classic/ESM/Blob Workers,
 * binary 2 MiB download stream, WebSocket echo, and v5.1 sweep endpoints.
 */

import crypto from 'node:crypto';
import http from 'node:http';
import { encodeServerWsFrame } from '../e2e_fixtures.mjs';

export function startCrossEngineBackend() {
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

      if (u.pathname === '/api/srcdoc-bb007') {
        const tag = u.searchParams.get('tag') || 'inline';
        res.writeHead(200, {
          'Content-Type': 'application/json; charset=utf-8',
          'Cache-Control': 'no-store',
          'Set-Cookie': `bb007_srv=${tag}; Path=/`,
        });
        res.end(
          JSON.stringify({
            ok: true,
            tag,
            reqCookie: req.headers.cookie || '',
          })
        );
        return;
      }

      if (u.pathname === '/srcdoc-parser') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'no-store',
        });
        const srcdocBody = `<!doctype html><script>(async () => {
          const hasChildBridgeBeforeFetch = Boolean(window.__P2P_GW_CHILD_BRIDGE__);
          const childChanges = [];
          const hasChildCookieStore = Boolean(window.cookieStore && typeof window.cookieStore.addEventListener === 'function');
          if (hasChildCookieStore) {
            window.cookieStore.addEventListener('change', (ev) => {
              for (const c of ev.changed || []) {
                childChanges.push({ name: c.name, value: c.value });
              }
            });
          }
          try {
            const resp = await fetch('/api/srcdoc-bb007?tag=parser');
            const body = await resp.json().catch(() => null);
            window.parent.postMessage({
              type: 'BB007_PARSER_RES',
              tag: 'parser',
              status: resp.status,
              body,
              childCookie: document.cookie,
              hasChildBridgeBeforeFetch,
              hasChildBridge: Boolean(window.__P2P_GW_CHILD_BRIDGE__),
              hasChildCookieStore,
              childChanges,
            }, window.origin);
          } catch (err) {
            window.parent.postMessage({
              type: 'BB007_PARSER_RES',
              tag: 'parser',
              status: -1,
              error: String(err),
            }, window.origin);
          }
        })();</script>`;
        const escaped = srcdocBody.replace(/&/g, '&amp;').replace(/"/g, '&quot;');
        res.end(`<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Srcdoc Parser BB-007</title>
  <script>
    window.__BB007_PARSER_CHANGES__ = [];
    window.__BB007_HAS_CS__ = Boolean(window.cookieStore && typeof window.cookieStore.addEventListener === 'function');
    if (window.__BB007_HAS_CS__) {
      window.cookieStore.addEventListener('change', (ev) => {
        for (const c of ev.changed || []) {
          window.__BB007_PARSER_CHANGES__.push({ name: c.name, value: c.value });
        }
      });
    }
    window.addEventListener('message', (ev) => {
      if (ev.data && ev.data.type === 'BB007_PARSER_RES') {
        window.__BB007_PARSER_RESULT__ = {
          ...ev.data,
          parentCookie: document.cookie,
          hasParentCookieStore: window.__BB007_HAS_CS__,
          parentStoreChanges: window.__BB007_PARSER_CHANGES__.slice(),
        };
      }
    });
  </script>
</head>
<body>
  <div id="srcdoc-parser-ready">SRCDOC-PARSER-READY</div>
  <iframe id="parser-srcdoc-frame" srcdoc="${escaped}"></iframe>
</body>
</html>`);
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
