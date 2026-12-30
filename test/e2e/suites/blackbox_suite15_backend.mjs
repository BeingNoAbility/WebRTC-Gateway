import http from 'node:http';

export async function startSuite15Backends(backendPort, crossOriginPort) {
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

  const close = async () => {
    for (const q of [pendingSlowRmNs, pendingSlowRmNsEmb, pendingSlowDetachRace]) {
      while (q.length > 0) {
        const pendingRes = q.shift();
        if (pendingRes && !pendingRes.writableEnded && !pendingRes.destroyed) {
          pendingRes.destroy();
        }
      }
    }
    for (const s of sockets) s.destroy();
    await new Promise((resolve) => backend.close(resolve));
    for (const s of crossOriginSockets) s.destroy();
    await new Promise((resolve) => crossOriginServer.close(resolve));
  };

  return { recorded, ctVectorDefs, backendOrigin, close };
}
