import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop, waitForCondition } from './_helpers.mjs';

const [fetchMod, sessionRegMod, portalBridgeMod] = await Promise.all([
  loadTsModule('web/src/sw/fetch_router.ts'),
  loadTsModule('web/src/sw/session_registry.ts'),
  loadTsModule('web/src/portal/core/bridge.ts'),
]);
test('Round 5 regressions: GW-02 cross-origin 3xx interstitial, BUG-C-1 external <a download>, GW-06 Origin synthesis, GW-14 download banner, GW-17 sanitized errors', async () => {
  const navPatchMod = await loadTsModule('web/src/patch/nav_patch.ts');
  const swOrigin = 'https://sbx-r5.sandbox.example';
  const portalOrigin = 'https://portal.example';

  // 1. GW-06 residual: collectRequestHeaders synthesizes Origin on same-origin non-GET/HEAD requests,
  //    never on GET/HEAD, never for untrusted/cross-site clients, and never overwrites explicit Origin (incl. Origin: null).
  {
    const toMap = (arr) => Object.fromEntries(arr.map((h) => [h.name, h.value]));
    for (const method of ['POST', 'PUT', 'PATCH', 'DELETE']) {
      const req = {
        method,
        mode: 'cors',
        destination: '',
        credentials: 'same-origin',
        referrer: `${swOrigin}/form`,
        headers: new Headers(),
      };
      const m = toMap(fetchMod.collectRequestHeaders(req, swOrigin, [], true, 'en-US', false).headers);
      assert.equal(m.origin, swOrigin, `GW-06: ${method} same-origin client must synthesize Origin`);
    }
    for (const method of ['GET', 'HEAD']) {
      const req = {
        method,
        mode: 'cors',
        destination: '',
        credentials: 'same-origin',
        referrer: `${swOrigin}/`,
        headers: new Headers(),
      };
      const m = toMap(fetchMod.collectRequestHeaders(req, swOrigin, [], true, 'en-US', false).headers);
      assert.equal(m.origin, undefined, `GW-06: ${method} must NOT synthesize Origin`);
    }
    const crossPost = {
      method: 'POST',
      mode: 'cors',
      destination: '',
      credentials: 'omit',
      referrer: 'https://evil.example/',
      headers: new Headers(),
    };
    const crossM = toMap(fetchMod.collectRequestHeaders(crossPost, swOrigin, [], false, 'en-US', false).headers);
    assert.equal(crossM.origin, undefined, 'GW-06: untrusted cross-site client must NEVER synthesize same-origin Origin');

    const nullOriginPost = {
      method: 'POST',
      mode: 'cors',
      destination: '',
      credentials: 'same-origin',
      referrer: `${swOrigin}/`,
      headers: new Headers({ Origin: 'null' }),
    };
    const nullM = toMap(fetchMod.collectRequestHeaders(nullOriginPost, swOrigin, [], true, 'en-US', false).headers);
    assert.equal(nullM.origin, 'null', 'GW-06: explicit Origin: null must be preserved untouched');
  }

  // 2. GW-02: buildCrossOriginRedirectInterstitial & handleFetchEvent cross-origin 3xx anti-wedge
  //    (zero-script CSP, HTML-escaped target, http(s) only, Set-Cookie synced, same-origin & subresource untouched).
  {
    const httpInterstitial = fetchMod.buildCrossOriginRedirectInterstitial(
      "https://idp.example.com/auth?a=1&b='x'",
      `${swOrigin}/sso`,
      `${swOrigin}/dashboard`,
      swOrigin,
      portalOrigin
    );
    assert.ok(httpInterstitial, 'GW-02: external http(s) redirect must produce an interstitial');
    assert.equal(httpInterstitial.status, 200);
    assert.equal(httpInterstitial.headers.get('content-type'), 'text/html; charset=utf-8');
    const csp = httpInterstitial.headers.get('content-security-policy') || '';
    assert.ok(csp.includes("default-src 'none'"), 'GW-02 interstitial must enforce zero-script CSP');
    assert.ok(csp.includes(`frame-ancestors 'self' ${portalOrigin}`));
    const html = await httpInterstitial.text();
    assert.equal(html.includes('<script'), false, 'GW-02 interstitial must contain zero script tags');
    assert.ok(
      html.includes('href="https://idp.example.com/auth?a=1&amp;b=%27x%27"'),
      `GW-02 interstitial must escape HTML special chars in target href: ${html}`
    );
    assert.ok(html.includes('target="_blank"') && html.includes('noopener noreferrer'));
    assert.ok(html.includes('href="/dashboard"'), 'GW-02 interstitial must include safe same-origin Return link');

    // Same-origin Location MUST return null (normal 3xx pass-through).
    assert.equal(
      fetchMod.buildCrossOriginRedirectInterstitial('/local/next', `${swOrigin}/sso`, `${swOrigin}/`, swOrigin, portalOrigin),
      null,
      'GW-02: same-origin Location must return null'
    );

    // Negative: javascript: / data: target MUST NOT render an actionable open-link anchor and MUST HTML-escape payload!
    const jsInterstitial = fetchMod.buildCrossOriginRedirectInterstitial(
      'javascript:<script>alert(1)</script>',
      `${swOrigin}/sso`,
      `${swOrigin}/`,
      swOrigin,
      portalOrigin
    );
    assert.ok(jsInterstitial);
    const jsHtml = await jsInterstitial.text();
    assert.equal(jsHtml.includes('href="javascript:'), false, 'GW-02 negative: javascript: href must NEVER be rendered');
    assert.equal(jsHtml.includes('<script>'), false, 'GW-02 negative: raw <script> must be HTML-escaped');
    assert.ok(jsHtml.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(jsHtml.includes('href="/"'), 'non-HTTP(S) interstitial still provides safe same-origin Return link');

    // P1-2 negative: protocol-relative `//evil.example/phish` referrer MUST fall back to href="/" (never open redirect)!
    const protoRelRef = fetchMod.buildCrossOriginRedirectInterstitial(
      'https://idp.example.com/login',
      `${swOrigin}/sso`,
      `${swOrigin}//evil.example/phish`,
      swOrigin,
      portalOrigin
    );
    assert.ok(protoRelRef);
    const protoRelHtml = await protoRelRef.text();
    assert.equal(protoRelHtml.includes('href="//evil.example'), false, 'P1-2: Return link must NEVER emit protocol-relative //evil');
    assert.ok(protoRelHtml.includes('href="/"'), 'P1-2: protocol-relative referrer must fall back to /');

    // P1-3 negative: `blob:<swOrigin>/...` MUST NOT bypass interstitial (even though URL.origin === swOrigin)!
    const blobInterstitial = fetchMod.buildCrossOriginRedirectInterstitial(
      `blob:${swOrigin}/550e8400-e29b-41d4-a716-446655440000`,
      `${swOrigin}/sso`,
      `${swOrigin}/`,
      swOrigin,
      portalOrigin
    );
    assert.ok(blobInterstitial, 'P1-3: blob:<swOrigin> redirect must return zero-script interstitial instead of null');
    const blobHtml = await blobInterstitial.text();
    assert.equal(blobHtml.includes('target="_blank"'), false, 'P1-3: blob: interstitial must NOT render external open button');

    // Full handleFetchEvent integration: root appFrame 302 to external origin returns interstitial & syncs Set-Cookie,
    // while same-origin 302 and subresource fetch() 302 pass through untouched!
    const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const ch = new MessageChannel();
    const portalMsgs = [];
    let nextResp = null;
    try {
      reg.attachPort(
        'tab-r5-gw02',
        portalOrigin,
        { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
        ch.port1
      );
      reg.bindClient('root-client-1', 'tab-r5-gw02', true);
      ch.port2.onmessage = (ev) => {
        if (ev.data?.type === 'TUNNEL_FETCH_REQUEST') {
          const rp = ev.ports[0];
          rp.postMessage({ type: 'REQ_ACK', reqId: ev.data.reqId });
          rp.postMessage({
            type: 'RESP_START',
            status: nextResp.status,
            headers: nextResp.headers,
            cookieDeltas: nextResp.cookieDeltas || [],
            hasBody: Boolean(nextResp.body),
            chunkedBody: Boolean(nextResp.body),
          });
          if (nextResp.body) {
            rp.postMessage({ type: 'RESP_CHUNK', data: new TextEncoder().encode(nextResp.body).buffer });
            rp.postMessage({ type: 'RESP_DONE' });
          }
          return;
        }
        portalMsgs.push(ev.data);
      };
      const clientMsgs = [];
      const rootClientObj = {
        id: 'root-client-1',
        type: 'window',
        frameType: 'nested',
        url: `${swOrigin}/start`,
        postMessage(m, ports) {
          clientMsgs.push(m);
          if (ports?.[0]) {
            try { ports[0].postMessage({ ack: true }); ports[0].close(); } catch {}
          }
        },
      };
      const fakeSw = {
        location: { origin: swOrigin },
        clients: {
          async get(id) { return id === 'root-client-1' ? rootClientObj : undefined; },
          async matchAll() { return [rootClientObj]; },
        },
      };

      const makeNav = (url, dest = 'iframe') => {
        const req = new Request(url, { method: 'GET' });
        Object.defineProperty(req, 'mode', { value: 'navigate' });
        Object.defineProperty(req, 'destination', { value: dest });
        return req;
      };

      // (a) Root appFrame cross-origin 302 -> interstitial + cookie delta synced!
      nextResp = {
        status: 302,
        headers: [{ name: 'location', value: 'https://external-idp.example/login' }],
        cookieDeltas: [{ op: 'set', name: 'oauth_state', value: 'xyz', path: '/' }],
      };
      const extResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeNav(`${swOrigin}/sso`),
        clientId: 'root-client-1',
        resultingClientId: 'root-client-2',
        replacesClientId: 'root-client-1',
        waitUntil() {},
      });
      assert.equal(extResp.status, 200, 'GW-02: root cross-origin 302 must become 200 interstitial');
      const extHtml = await extResp.text();
      assert.ok(extHtml.includes('https://external-idp.example/login'));
      assert.equal(
        reg.getSessionByTabId('tab-r5-gw02')?.cookieMirror.getEntry('/', 'oauth_state')?.value,
        'xyz',
        'GW-02: Set-Cookie delta on cross-origin 302 must still be applied to SW CookieMirror'
      );
      assert.ok(
        clientMsgs.some((m) => m?.type === 'P2P_COOKIE_MIRROR_UPDATE' && m.deltas?.some((d) => d.name === 'oauth_state')),
        'GW-02: Set-Cookie delta on cross-origin 302 must still broadcast to sandbox clients'
      );

      // (b) Same-origin 302 on root appFrame MUST pass through as 302!
      nextResp = {
        status: 302,
        headers: [{ name: 'location', value: '/next-page' }],
      };
      const sameResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeNav(`${swOrigin}/go`),
        clientId: 'root-client-2',
        resultingClientId: 'root-client-3',
        replacesClientId: 'root-client-2',
        waitUntil() {},
      });
      assert.equal(sameResp.status, 302, 'GW-02: same-origin 302 must pass through untouched');
      assert.equal(sameResp.headers.get('location'), '/next-page');

      // (c) Subresource fetch() 302 to external origin MUST pass through as 302 (not interstitial)!
      nextResp = {
        status: 302,
        headers: [{ name: 'location', value: 'https://external-idp.example/api' }],
      };
      const subReq = new Request(`${swOrigin}/api/redir`, { method: 'GET' });
      Object.defineProperty(subReq, 'mode', { value: 'cors' });
      Object.defineProperty(subReq, 'destination', { value: '' });
      const subResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: subReq,
        clientId: 'root-client-3',
        resultingClientId: '',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(subResp.status, 302, 'GW-02: non-root fetch() 302 must stay 302');

      // 3. GW-14: Root appFrame 200 attachment / application/octet-stream posts PORTAL_DOWNLOAD_STARTED!
      portalMsgs.length = 0;
      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'application/octet-stream' },
          { name: 'content-disposition', value: 'attachment; filename="firmware.bin"' },
        ],
        body: 'BIN',
      };
      const dlResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeNav(`${swOrigin}/`),
        clientId: 'root-client-3',
        resultingClientId: 'root-client-4',
        replacesClientId: 'root-client-3',
        waitUntil() {},
      });
      assert.equal(dlResp.status, 200);
      await waitForCondition(
        () => portalMsgs.some((m) => m?.type === 'PORTAL_DOWNLOAD_STARTED'),
        2000,
        'PORTAL_DOWNLOAD_STARTED notice'
      );
      const dlNotice = portalMsgs.find((m) => m?.type === 'PORTAL_DOWNLOAD_STARTED');
      assert.ok(dlNotice, 'GW-14: root binary/attachment response must notify Portal with PORTAL_DOWNLOAD_STARTED');
      assert.equal(dlNotice.filename, 'firmware.bin');

      // Negative GW-14: subresource attachment fetch() must NOT trigger PORTAL_DOWNLOAD_STARTED!
      portalMsgs.length = 0;
      const subDlReq = new Request(`${swOrigin}/api/export`, { method: 'GET' });
      Object.defineProperty(subDlReq, 'mode', { value: 'cors' });
      Object.defineProperty(subDlReq, 'destination', { value: '' });
      await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: subDlReq,
        clientId: 'root-client-3',
        resultingClientId: '',
        replacesClientId: '',
        waitUntil() {},
      });
      await flushEventLoop();
      assert.equal(
        portalMsgs.some((m) => m?.type === 'PORTAL_DOWNLOAD_STARTED'),
        false,
        'GW-14 negative: subresource attachment fetch must NOT trigger root download banner'
      );

      // 4. Round 3 handleFetchEvent duplicate Content-Disposition & Content-Type Fail-Closed checks:
      //    (i) [attachment; filename="evil.html", inline] -> preserves attachment & skips HTML script injection!
      //    (ii) [attachment, ""] -> preserves attachment & skips HTML script injection!
      //    (iii) [image/png, bogus] -> resolves to image/png (never bogus/empty) & skips HTML script injection!
      //    (iv) [image/png, text/html] + CSP: sandbox -> resolves to text/html, preserves sandbox, skips injection!
      const makeChildIframeNav = (urlStr) => {
        const r = new Request(urlStr, { method: 'GET' });
        Object.defineProperty(r, 'mode', { value: 'navigate' });
        Object.defineProperty(r, 'destination', { value: 'iframe' });
        return r;
      };
      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'text/html; charset=utf-8' },
          { name: 'content-disposition', value: 'attachment; filename="evil.html"' },
          { name: 'content-disposition', value: 'inline' },
        ],
        body: '<!doctype html><html><body><script>parent.__XSS__=1;</script></body></html>',
      };
      const cdInlineResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/cd-attach-inline`),
        clientId: 'root-client-3',
        resultingClientId: 'child-cd-1',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(cdInlineResp.headers.get('content-disposition'), 'attachment; filename="evil.html"');
      const cdInlineBody = await cdInlineResp.text();
      assert.equal(cdInlineBody.includes('parent.__XSS__=1'), true);
      assert.equal(cdInlineBody.includes('/__p2p_gw__/boot.js'), false);

      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'text/html; charset=utf-8' },
          { name: 'content-disposition', value: 'attachment' },
          { name: 'content-disposition', value: '' },
        ],
        body: '<!doctype html><html><body><script>parent.__XSS__=1;</script></body></html>',
      };
      const cdEmptyResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/cd-attach-empty`),
        clientId: 'root-client-3',
        resultingClientId: 'child-cd-2',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(cdEmptyResp.headers.get('content-disposition'), 'attachment');
      const cdEmptyBody = await cdEmptyResp.text();
      assert.equal(cdEmptyBody.includes('parent.__XSS__=1'), true);
      assert.equal(cdEmptyBody.includes('/__p2p_gw__/boot.js'), false);

      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'image/png' },
          { name: 'content-type', value: 'bogus' },
        ],
        body: '<!doctype html><html><body><script>parent.__XSS__=1;</script></body></html>',
      };
      const ctBogusResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/ct-png-bogus`),
        clientId: 'root-client-3',
        resultingClientId: 'child-ct-1',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(ctBogusResp.headers.get('content-type'), 'image/png');
      const ctBogusBody = await ctBogusResp.text();
      assert.equal(ctBogusBody.includes('parent.__XSS__=1'), true);
      assert.equal(ctBogusBody.includes('/__p2p_gw__/boot.js'), false);

      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'image/png' },
          { name: 'content-type', value: 'text/html; charset=utf-8' },
          { name: 'content-security-policy', value: 'sandbox' },
        ],
        body: '<!doctype html><html><body><script>parent.__XSS__=1;</script></body></html>',
      };
      const ctHtmlSandboxResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/ct-png-html-sandbox`),
        clientId: 'root-client-3',
        resultingClientId: 'child-ct-2',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(ctHtmlSandboxResp.headers.get('content-type'), 'text/html; charset=utf-8');
      assert.ok((ctHtmlSandboxResp.headers.get('content-security-policy') || '').includes('sandbox'));
      const ctHtmlSandboxBody = await ctHtmlSandboxResp.text();
      assert.equal(ctHtmlSandboxBody.includes('parent.__XSS__=1'), true);
      assert.equal(ctHtmlSandboxBody.includes('/__p2p_gw__/boot.js'), false);

      //    (v) [image/png, */*] -> resolves to image/png (WHATWG Fetch §4.6 skips */*),
      //        [text/html, */*] -> resolves to text/html & MUST inject boot.js (no unpatched SW escape!),
      //        [image/png; foo="unclosed, text/html] -> stays image/png (never promotes to text/html!),
      //        single malformed CD (`filename="x.html"`, `; filename="x.html"`) -> normalized to attachment!
      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'image/png' },
          { name: 'content-type', value: '*/*' },
        ],
        body: '<!doctype html><html><body><script>parent.__XSS__=1;</script></body></html>',
      };
      const ctPngStarResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/ct-png-star`),
        clientId: 'root-client-3',
        resultingClientId: 'child-ct-star-1',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(ctPngStarResp.headers.get('content-type'), 'image/png');
      const ctPngStarBody = await ctPngStarResp.text();
      assert.equal(ctPngStarBody.includes('parent.__XSS__=1'), true);
      assert.equal(ctPngStarBody.includes('/__p2p_gw__/boot.js'), false);

      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'text/html' },
          { name: 'content-type', value: '*/*' },
        ],
        body: '<!doctype html><html><body>ok</body></html>',
      };
      const ctHtmlStarResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/ct-html-star`),
        clientId: 'root-client-3',
        resultingClientId: 'child-ct-star-2',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(ctHtmlStarResp.headers.get('content-type'), 'text/html');
      const ctHtmlStarBody = await ctHtmlStarResp.text();
      assert.equal(ctHtmlStarBody.includes('ok'), true);
      assert.equal(ctHtmlStarBody.includes('/__p2p_gw__/boot.js'), true);

      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'image/png; foo="unclosed' },
          { name: 'content-type', value: 'text/html' },
        ],
        body: '<!doctype html><html><body><script>parent.__XSS__=1;</script></body></html>',
      };
      const ctUnclosedResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/ct-png-unclosed`),
        clientId: 'root-client-3',
        resultingClientId: 'child-ct-unclosed',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(ctUnclosedResp.headers.get('content-type'), 'image/png');
      const ctUnclosedBody = await ctUnclosedResp.text();
      assert.equal(ctUnclosedBody.includes('parent.__XSS__=1'), true);
      assert.equal(ctUnclosedBody.includes('/__p2p_gw__/boot.js'), false);

      for (const badCd of ['filename="x.html"', '; filename="x.html"', 'foobar']) {
        nextResp = {
          status: 200,
          headers: [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            { name: 'content-disposition', value: badCd },
          ],
          body: '<!doctype html><html><body><script>navigator.serviceWorker</script></body></html>',
        };
        const badCdResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
          request: makeChildIframeNav(`${swOrigin}/bad-cd`),
          clientId: 'root-client-3',
          resultingClientId: `child-bad-cd-${badCd.length}`,
          replacesClientId: '',
          waitUntil() {},
        });
        assert.equal(
          badCdResp.headers.get('content-disposition'),
          'attachment',
          `Single malformed Content-Disposition ${JSON.stringify(badCd)} MUST fail closed to attachment`
        );
        const badCdBody = await badCdResp.text();
        assert.equal(badCdBody.includes('navigator.serviceWorker'), true);
        assert.equal(badCdBody.includes('/__p2p_gw__/boot.js'), false);
      }

      nextResp = {
        status: 200,
        headers: [
          { name: 'content-type', value: 'text/html; foo="a; charset=utf-16be"' },
        ],
        body: '<!doctype html><html><body>quoted-charset-ok</body></html>',
      };
      const quotedCharsetResp = await fetchMod.handleFetchEvent(fakeSw, reg, {
        request: makeChildIframeNav(`${swOrigin}/quoted-charset`),
        clientId: 'root-client-3',
        resultingClientId: 'child-quoted-charset',
        replacesClientId: '',
        waitUntil() {},
      });
      const quotedCharsetBody = await quotedCharsetResp.text();
      assert.equal(quotedCharsetBody.includes('quoted-charset-ok'), true);
      assert.equal(
        quotedCharsetBody.includes('/__p2p_gw__/boot.js'),
        true,
        'Quoted `; charset=utf-16be` inside another param MUST NOT bypass HTML patch injection'
      );

      // P1 fallback negative tests: when `lastValid === null` after an earlier unclosed-quote
      // `bogus` or `*/*` header, SW MUST emit empty `content-type: ""` instead of leaking the
      // trailing unsplit/uncanonicalized header verbatim (`image/png, text/html` or `text/html; charset= "utf-16be"`).
      for (const tc of [
        {
          id: 'bogus-unclosed-comma',
          cts: ['bogus; a="unclosed', 'image/png, text/html'],
        },
        {
          id: 'star-unclosed-comma',
          cts: ['*/*; a="unclosed', 'image/png, text/html'],
        },
        {
          id: 'bogus-unclosed-utf16be',
          cts: ['bogus; a="unclosed', 'text/html; charset= "utf-16be"'],
        },
        {
          id: 'star-unclosed-utf16be',
          cts: ['*/*; a="unclosed', 'text/html; charset= "utf-16be"'],
        },
      ]) {
        nextResp = {
          status: 200,
          headers: [
            ...tc.cts.map((value) => ({ name: 'content-type', value })),
            { name: 'x-content-type-options', value: 'nosniff' },
          ],
          body: '<!doctype html><html><body><script>parent.__XSS__=1;</script></body></html>',
        };
        const resp = await fetchMod.handleFetchEvent(fakeSw, reg, {
          request: makeChildIframeNav(`${swOrigin}/${tc.id}`),
          clientId: 'root-client-3',
          resultingClientId: `child-${tc.id}`,
          replacesClientId: '',
          waitUntil() {},
        });
        assert.equal(
          resp.headers.get('content-type'),
          '',
          `${tc.id}: handleFetchEvent MUST NOT leak trailing Content-Type verbatim when lastValid === null`
        );
        const body = await resp.text();
        assert.equal(body.includes('/__p2p_gw__/boot.js'), false, `${tc.id}: must not inject boot.js`);
      }
    } finally {
      ch.port1.onmessage = null;
      ch.port1.close();
      ch.port2.close();
    }
  }

  // 4. BUG-C-1: nav_patch routes cross-origin `<a download>` (click + detached a.click()) to `_blank noopener,noreferrer`.
  {
    const docListeners = new Map();
    const openedCalls = [];
    const origWin = globalThis.window;
    const origDoc = globalThis.document;
    const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    const origHistory = globalThis.history;
    const origAnchor = globalThis.HTMLAnchorElement;
    const origForm = globalThis.HTMLFormElement;

    class MockAnchor {
      constructor(href, hasDownload) {
        this.tagName = 'A';
        this.isConnected = false;
        this._attrs = { href };
        if (hasDownload) this._attrs.download = 'out.bin';
      }
      hasAttribute(n) { return Object.prototype.hasOwnProperty.call(this._attrs, n); }
      getAttribute(n) { return this._attrs[n] ?? null; }
      click() { openedCalls.push({ nativeClick: true, href: this._attrs.href }); }
    }
    class MockForm {
      submit() {}
    }

    const fakeParent = {};
    const fakeWin = {
      parent: fakeParent,
      top: fakeParent,
      open: (url, target, features) => {
        openedCalls.push({ url, target, features });
        return null;
      },
      addEventListener() {},
      removeEventListener() {},
    };
    const fakeDoc = {
      baseURI: `${swOrigin}/`,
      addEventListener: (type, fn, capture) => {
        docListeners.set(`${type}:${Boolean(capture)}`, fn);
      },
      removeEventListener() {},
      querySelector: () => null,
    };

    try {
      globalThis.window = fakeWin;
      globalThis.document = fakeDoc;
      Object.defineProperty(globalThis, 'location', {
        configurable: true,
        value: { origin: swOrigin, href: `${swOrigin}/`, pathname: '/', search: '', hash: '', assign() {} },
      });
      globalThis.history = { pushState() {}, replaceState() {} };
      globalThis.HTMLAnchorElement = MockAnchor;
      globalThis.HTMLFormElement = MockForm;

      navPatchMod.installNavigationPatch(
        { nodeId: 'demo', portalOrigin, backendOrigin: 'http://app.local', cookieSecureContext: true },
        null
      );

      // (a) Click on cross-origin `<a href="https://cdn.example/f.bin" download>` in direct root appFrame
      const clickHandler = docListeners.get('click:false');
      assert.equal(typeof clickHandler, 'function');
      const extLink = new MockAnchor('https://cdn.example/f.bin', true);
      let prevented = false;
      clickHandler({
        defaultPrevented: false,
        button: 0,
        metaKey: false,
        ctrlKey: false,
        shiftKey: false,
        altKey: false,
        target: extLink,
        composedPath: () => [extLink],
        preventDefault() { prevented = true; },
      });
      assert.equal(prevented, true, 'BUG-C-1: cross-origin <a download> click must call preventDefault()');
      assert.deepEqual(openedCalls[0], {
        url: 'https://cdn.example/f.bin',
        target: '_blank',
        features: 'noopener,noreferrer',
      });

      // (b) Detached cross-origin `a.click()` with download attribute
      openedCalls.length = 0;
      const detachedExt = new MockAnchor('https://cdn.example/detached.bin', true);
      detachedExt.click();
      assert.deepEqual(openedCalls[0], {
        url: 'https://cdn.example/detached.bin',
        target: '_blank',
        features: 'noopener,noreferrer',
      });
    } finally {
      globalThis.window = origWin;
      globalThis.document = origDoc;
      if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
      else delete globalThis.location;
      if (origHistory === undefined) delete globalThis.history;
      else globalThis.history = origHistory;
      globalThis.HTMLAnchorElement = origAnchor;
      globalThis.HTMLFormElement = origForm;
    }
  }

  // 5. GW-17 & GW-08: TunnelBridge sanitizes raw internal mux/reset errors to sandbox while logging raw diagnostics
  //    to Portal onLog, and accepts >256 headers up to MAX_HEADER_COUNT (1024).
  {
    const logs = [];
    const bridge = new portalBridgeMod.TunnelBridge({ onLog: (line) => logs.push(line) });
    const fakeMux = {
      isClosed: false,
      async openHTTPStream() {
        return {
          async waitResponseHeaders() {
            throw new Error('P2P stream reset (7)');
          },
          onData() {},
          onEnd() {},
          onReset() {},
          reset() {},
        };
      },
    };
    bridge.setContext(
      fakeMux,
      swOrigin,
      { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
      null
    );
    const ch = new MessageChannel();
    try {
      const errMsgP = new Promise((resolve) => {
        ch.port1.onmessage = (ev) => {
          if (ev.data?.type === 'RESP_ERROR') resolve(ev.data);
        };
      });
      // Include 300 custom headers to also verify GW-08 >256 headers pass sanitizeSandboxHeaders!
      const reqHeaders300 = Array.from({ length: 300 }, (_, i) => ({ name: `x-req-${i}`, value: '1' }));
      await bridge.handleFetchRequest(
        {
          type: 'TUNNEL_FETCH_REQUEST',
          reqId: 'r-gw17',
          method: 'GET',
          target: '/secret-check',
          headers: reqHeaders300,
          fetchCtx: 0,
          hasBody: false,
        },
        ch.port2
      );
      const errMsg = await errMsgP;
      assert.equal(errMsg.message, 'Gateway stream error', 'GW-17: sandbox must receive sanitized error, not raw reset code');
      assert.equal(errMsg.message.includes('P2P stream reset'), false);
      assert.ok(
        logs.some((l) => l.includes('P2P stream reset (7)')),
        'GW-17: Portal diagnostic log must preserve full raw mux error'
      );

      // P2-3 negative: WS waitResponseHeaders reset MUST ALSO sanitize error to sandbox while preserving Portal log!
      logs.length = 0;
      const wsBridge = new portalBridgeMod.TunnelBridge({ onLog: (line) => logs.push(line) });
      wsBridge.setContext(
        {
          isClosed: false,
          async openWSStream() {
            return {
              isClosed: false,
              async waitResponseHeaders() {
                throw new Error('P2P stream reset (7)');
              },
              onMessage() {},
              onClose() {},
              reset() {},
            };
          },
        },
        swOrigin,
        { nodeId: 'demo', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
        null
      );
      const wsCh = new MessageChannel();
      try {
        const wsErrP = new Promise((resolve) => {
          wsCh.port1.onmessage = (ev) => {
            if (ev.data?.type === 'WS_ERROR') resolve(ev.data);
          };
        });
        await wsBridge.handleWsOpen(
          { type: 'TUNNEL_WS_OPEN', wsId: 'ws-p23', tabId: 'tab-1', target: '/ws', protocols: [] },
          wsCh.port2
        );
        const wsErr = await wsErrP;
        assert.equal(wsErr.message, 'WebSocket handshake failed', 'P2-3: WS handshake error must be sanitized');
        assert.equal(wsErr.message.includes('P2P stream reset'), false);
        assert.ok(logs.some((l) => l.includes('P2P stream reset (7)')), 'P2-3: raw WS error must be logged to Portal');
      } finally {
        wsCh.port1.onmessage = null;
        wsCh.port1.close();
        wsCh.port2.close();
        wsBridge.destroy();
      }

      // P2-5: Returning from zero-script interstitial on engines without replacesClientId (Firefox/Safari)
      // MUST preserve rootClientId inheritance!
      const ffReg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
      const ffCh = new MessageChannel();
      try {
        ffReg.attachPort('tab-ff', portalOrigin, { nodeId: 'demo', backendOrigin: 'http://app.local' }, ffCh.port1);
        ffReg.bindClient('ff-interstitial', 'tab-ff', true);
        ffReg.markInterstitialClient('tab-ff', 'ff-interstitial');
        const resolved = ffReg.getBoundSession('ff-interstitial', 'ff-returned-root', '', true);
        assert.ok(resolved);
        assert.equal(resolved.rootClientId, 'ff-returned-root', 'P2-5: returning from zero-script interstitial must inherit rootClientId');
        assert.equal(resolved.interstitialClientId, '', 'P2-5: interstitialClientId must be cleared after single-use return');
      } finally {
        ffCh.port1.close();
        ffCh.port2.close();
      }
    } finally {
      ch.port1.onmessage = null;
      ch.port1.close();
      ch.port2.close();
      bridge.destroy();
    }
  }
});

test('v5.0 GA UX & correctness regressions: i18n mappers, SW nav HTML error cards (XSS-safe), and ESM Worker duplex rewrite', async () => {
  const i18nMod = await loadTsModule('web/src/portal/i18n.ts');
  const fetchRouterMod = await loadTsModule('web/src/sw/fetch_router.ts');
  const htmlInjMod = await loadTsModule('web/src/sw/html_injector.ts');

  // 1. i18n mappers localize technical English statuses/errors cleanly in both ZH and EN.
  const prevLang = i18nMod.getLang();
  try {
    i18nMod.setLang('zh');
    const zhNat = i18nMod.localizeStatusNotice('error', 'nas', 'WebRTC handshake timed out (received 0 ICE candidates from Agent)');
    assert.equal(zhNat.isError, true);
    assert.equal(zhNat.showSettings, true);
    assert.equal(zhNat.showRetry, true);
    assert.match(zhNat.desc, /NAT|TURN/);
    assert.match(zhNat.techDetail || '', /WebRTC handshake timed out/);

    const zhWrongPw = i18nMod.localizeAuthError('AUTH_FAILED', 'invalid access password', undefined, false);
    assert.match(zhWrongPw.summary, /密码不正确/);
    const zhRevoked = i18nMod.localizeAuthError('CAP_REVOKED_OR_FULL', 'capability token revoked or connection limit reached', undefined, true);
    assert.match(zhRevoked.summary, /撤销/);
    assert.match(zhRevoked.summary, /上限/);
    const zhExpired = i18nMod.localizeAuthError('CAP_INVALID', 'capability token expired', undefined, true);
    assert.match(zhExpired.summary, /已过期/);
    const zhSwDenied = i18nMod.localizeBridgeError('SW_DENIED', 'SecurityError: denied');
    assert.match(zhSwDenied.title, /隔离沙箱/);
    const zhSwAttach = i18nMod.localizeBridgeError('SW_ATTACH_FAILED', 'boom');
    const zhSwTimeout = i18nMod.localizeBridgeError('SW_TIMEOUT', 'timeout');
    assert.notEqual(zhSwAttach.title, zhSwTimeout.title, 'SW_ATTACH_FAILED should have distinct title from SW_TIMEOUT');

    i18nMod.setLang('en');
    const enRevoked = i18nMod.localizeAuthError('CAP_REVOKED_OR_FULL', 'capability token revoked or connection limit reached', undefined, true);
    assert.match(enRevoked.summary, /revoked/i);
    assert.match(enRevoked.summary, /limit/i);
    const enTurnRelogin = i18nMod.localizeStatusNotice('error', 'nas', 'TURN Relay Only requires re-entering the TURN password in ICE Settings');
    assert.equal(enTurnRelogin.showSettings, true);
    assert.match(enTurnRelogin.desc, /TURN password/i);
  } finally {
    i18nMod.setLang(prevLang);
  }

  // 2. SW navigation error card is zero-script HTML, escapes XSS, blocks unsafe retry hrefs (incl. /\), and preserves strict CSP.
  {
    const resp502 = fetchRouterMod.buildGatewayNavErrorResponse(
      502,
      '<script>alert(1)</script> upstream failed',
      true,
      'https://portal.example.com',
      '/app/page?x=1'
    );
    assert.equal(resp502.status, 502);
    assert.match(resp502.headers.get('content-type') || '', /^text\/html/i);
    const csp502 = resp502.headers.get('content-security-policy') || '';
    assert.match(csp502, /default-src 'none'/);
    assert.match(csp502, /script-src 'none'/);
    assert.match(csp502, /base-uri 'none'/);
    assert.match(csp502, /form-action 'none'/);
    assert.match(csp502, /frame-ancestors 'self' https:\/\/portal\.example\.com/);
    assert.equal(resp502.headers.get('cross-origin-embedder-policy'), 'require-corp');
    const html502 = await resp502.text();
    assert.equal(html502.includes('<script>alert(1)</script>'), false, 'must HTML-escape techDetail');
    assert.ok(html502.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
    assert.ok(html502.includes('href="/app/page?x=1"'), '502 nav card includes safe same-origin retry link');

    const respBackslash = fetchRouterMod.buildGatewayNavErrorResponse(
      502,
      'upstream err',
      false,
      'https://portal.example.com',
      '/\\evil.example/steal'
    );
    const htmlBackslash = await respBackslash.text();
    assert.equal(htmlBackslash.includes('evil.example'), false, 'must reject /\\ backslash open-redirect retryPath');

    const resp403 = fetchRouterMod.buildGatewayNavErrorResponse(
      403,
      'Forbidden: unbound',
      false,
      undefined,
      '//evil.example/steal'
    );
    assert.equal(resp403.status, 403);
    const html403 = await resp403.text();
    assert.equal(html403.includes('evil.example'), false, '403 nav card must never emit retry link or protocol-relative href');
    assert.equal(html403.includes('<script'), false, 'nav error card must be strictly zero-script');
  }

  // 3. Bundled ESM Worker patch (`worker_esm_patch.ts`) rewrites streaming Request(backendOrigin) with
  //    duplex:'half', keepalive:false, init.body overrides, and mode:'navigate' clamping.
  {
    const swOrigin = 'https://sbx-11223344556677889900aabb.sandbox.example.net';
    const backendOrigin = 'http://127.0.0.1:8080';
    const injected = htmlInjMod.injectWorkerBootstrap(
      'export const ok = 1;',
      swOrigin,
      { backendOrigin },
      { isModule: true }
    );
    assert.ok(
      injected.includes(
        `import "${swOrigin}/__p2p_gw__/assets/worker_esm_patch.js#p2p_b=${encodeURIComponent(backendOrigin)}";`
      )
    );
    assert.ok(!injected.includes('worker_boot.js'));

    const seen = [];
    class FakeRequest {
      constructor(input, init) {
        this.url = typeof input === 'string' ? input : input.url;
        this.method = init?.method || 'POST';
        this.headers = init?.headers || new Headers();
        this.mode = init?.mode || 'cors';
        this.body = init?.body ?? null;
        this.keepalive = Boolean(init?.keepalive);
        this.duplex = init?.duplex;
        if (this.mode === 'navigate') {
          throw new TypeError('Request mode cannot be navigate');
        }
        if (this.body instanceof ReadableStream && this.duplex !== 'half') {
          throw new TypeError('RequestInit: duplex option is required when sending a stream body.');
        }
        if (this.body instanceof ReadableStream && this.keepalive) {
          throw new TypeError('RequestInit: keepalive is not supported with ReadableStream body.');
        }
      }
      arrayBuffer() {
        return Promise.resolve(new ArrayBuffer(0));
      }
    }

    const origFetch = globalThis.fetch;
    const origReq = globalThis.Request;
    const origLoc = Object.getOwnPropertyDescriptor(globalThis, 'location');
    const origNav = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
    const origCfg = globalThis.__P2P_GW_WORKER_CFG__;
    const origFlag = globalThis.__P2P_GW_ESM_PATCH__;
    const origInstalled = globalThis.__P2P_GW_PATCH_INSTALLED__;
    try {
      delete globalThis.__P2P_GW_ESM_PATCH__;
      delete globalThis.__P2P_GW_PATCH_INSTALLED__;
      Object.defineProperty(globalThis, 'location', {
        configurable: true,
        value: { href: `${swOrigin}/worker.mjs`, origin: swOrigin },
      });
      Object.defineProperty(globalThis, 'navigator', {
        configurable: true,
        value: { userAgent: 'Mozilla/5.0 Chrome/137.0.0.0 Safari/537.36' },
      });
      globalThis.Request = FakeRequest;
      globalThis.fetch = (u, init) => {
        if (u instanceof FakeRequest && u.body instanceof ReadableStream && init?.keepalive) {
          throw new TypeError('fetch: keepalive is not supported with ReadableStream body.');
        }
        seen.push({ u, init });
        return Promise.resolve('ok');
      };
      globalThis.__P2P_GW_WORKER_CFG__ = { currentOrigin: swOrigin, backendOrigin };
      await loadTsModule('web/src/patch/worker_esm_patch.ts', { fresh: true });
      const mkStream = () => new ReadableStream({ start(c) { c.enqueue(new Uint8Array([1])); c.close(); } });

      // 3a: Streaming POST with keepalive:true on Request + init.keepalive:true (must drop keepalive & stay rewritten!)
      const kaReq = new FakeRequest(`${backendOrigin}/beacon`, {
        method: 'POST',
        body: mkStream(),
        duplex: 'half',
      });
      kaReq.keepalive = true;
      await globalThis.fetch(kaReq, { keepalive: true });
      assert.equal(seen[0].u.url, '/beacon');
      assert.equal(seen[0].u.duplex, 'half');
      assert.equal(seen[0].u.keepalive, false);

      // 3b: Request with body overridden by init.body (rebuilds with replacement body & rewritten URL!)
      const overrideReq = new FakeRequest(`${backendOrigin}/override`, {
        method: 'POST',
        body: mkStream(),
        duplex: 'half',
      });
      await globalThis.fetch(overrideReq, { body: 'replacement-body' });
      assert.equal(seen[1].u.url, '/override');
      assert.equal(seen[1].u.body, 'replacement-body');

      // 3c: Request with mode:'navigate' clamped to same-origin and method override to GET drops stream body
      const navReq = new FakeRequest(`${backendOrigin}/to-get`, {
        method: 'POST',
        body: mkStream(),
        duplex: 'half',
      });
      navReq.mode = 'navigate';
      await globalThis.fetch(navReq, { method: 'GET' });
      assert.equal(seen[2].u.url, '/to-get');
      assert.equal(seen[2].u.mode, 'same-origin');
      assert.equal(seen[2].u.body, null);
    } finally {
      globalThis.fetch = origFetch;
      globalThis.Request = origReq;
      if (origLoc) Object.defineProperty(globalThis, 'location', origLoc);
      else delete globalThis.location;
      if (origNav) Object.defineProperty(globalThis, 'navigator', origNav);
      else delete globalThis.navigator;
      if (origCfg === undefined) delete globalThis.__P2P_GW_WORKER_CFG__;
      else globalThis.__P2P_GW_WORKER_CFG__ = origCfg;
      if (origFlag === undefined) delete globalThis.__P2P_GW_ESM_PATCH__;
      else globalThis.__P2P_GW_ESM_PATCH__ = origFlag;
      if (origInstalled === undefined) delete globalThis.__P2P_GW_PATCH_INSTALLED__;
      else globalThis.__P2P_GW_PATCH_INSTALLED__ = origInstalled;
    }
  }

  // 4. Event-driven waitForExpectedRootNav closes P2P_EXPECT_NAV vs FetchEvent IPC race without letting child iframes hijack rootClientId.
  {
    const regMod = await loadTsModule('web/src/sw/session_registry.ts');
    const reg = new regMod.SessionRegistry(new Set(['https://portal.example.com']));
    const ch = new MessageChannel();
    reg.attachPort(
      'tab-race',
      'https://portal.example.com',
      { nodeId: 'demo', backendOrigin: 'http://127.0.0.1:8080', isStaticMode: false, sameSiteMode: false },
      ch.port1
    );
    reg.bindClient('c-root-1', 'tab-race', true);
    reg.bindClient('c-child-1', 'tab-race', false);

    // 4a: Late P2P_EXPECT_NAV wakes waiter immediately and consumes single-use expectation.
    const waiterP = reg.waitForExpectedRootNav('tab-race', 'c-root-1', 200);
    setTimeout(() => reg.markExpectedRootNav('c-root-1'), 5);
    assert.equal(await waiterP, true, 'late P2P_EXPECT_NAV from root must wake waiter');
    assert.equal(reg.consumeExpectedRootNav(), null, 'woken waiter must consume single-use expectation');

    // 4b: Child client cannot wait for or arm root nav.
    assert.equal(await reg.waitForExpectedRootNav('tab-race', 'c-child-1', 50), false);

    // 4c: clearExpectedRootNav cancels pending waiter with false (no promotion).
    const cancelP = reg.waitForExpectedRootNav('tab-race', 'c-root-1', 200);
    setTimeout(() => reg.clearExpectedRootNav('c-root-1'), 5);
    assert.equal(await cancelP, false, 'pageshow/clearExpectedRootNav must cancel pending waiter cleanly');

    reg.removeSession('tab-race');
    ch.port1.close();
    ch.port2.close();
  }
});

test('Audit Phase 4 regressions: EXT-02 Sandbox CSP, EXT-04 static no-script/no-frame root inheritance, EXT-07 download 3xx, CA-03 DeadBridgePortError', async () => {
  const fetchMod = await loadTsModule('web/src/sw/fetch_router.ts');
  const sessionRegMod = await loadTsModule('web/src/sw/session_registry.ts');

  const swOrigin = 'https://sandbox.example';
  const portalOrigin = 'https://portal.example';
  const enc = new TextEncoder();

  // 1. EXT-02: Fine-grained Sandbox CSP analysis, multi-policy intersection, nonce preservation & frame-ancestors stripping.
  {
    // 1a. `sandbox allow-scripts allow-same-origin; frame-ancestors 'none'` allows gateway script injection & strips frame-ancestors.
    const r1 = fetchMod.buildSafeResponseHeaders(
      [
        { name: 'content-type', value: 'text/html; charset=utf-8' },
        { name: 'content-security-policy', value: "sandbox allow-scripts allow-same-origin; frame-ancestors 'none'" },
      ],
      {
        stripContentLength: true,
        rewriteCsp: true,
        frameAncestorsOrigin: portalOrigin,
        swOrigin,
        backendOrigin: 'http://app.local',
      }
    );
    assert.equal(r1.preserveFileSandboxCSP, false, 'EXT-02: allow-scripts+allow-same-origin must not suppress patch injection');
    const csp1 = r1.headers.get('content-security-policy') || '';
    assert.ok(csp1.includes('sandbox allow-scripts allow-same-origin'), `sandbox tokens must be preserved: ${csp1}`);
    assert.equal(csp1.includes("frame-ancestors 'none'"), false, `upstream frame-ancestors 'none' must be stripped: ${csp1}`);
    assert.ok(csp1.includes(`frame-ancestors 'self' ${portalOrigin}`), `gateway frame-ancestors must be appended: ${csp1}`);

    // 1b. Multi-header intersection: no-script sandbox header + allow-scripts sandbox header with frame-ancestors 'none'.
    const r2 = fetchMod.buildSafeResponseHeaders(
      [
        { name: 'content-type', value: 'text/html; charset=utf-8' },
        { name: 'content-security-policy', value: "sandbox allow-same-origin allow-downloads; default-src 'none'" },
        { name: 'content-security-policy', value: "sandbox allow-scripts allow-same-origin; frame-ancestors 'none'" },
      ],
      {
        stripContentLength: false,
        rewriteCsp: true,
        frameAncestorsOrigin: portalOrigin,
        swOrigin,
        backendOrigin: 'http://app.local',
      }
    );
    assert.equal(r2.preserveFileSandboxCSP, true, 'EXT-02: multi-header intersection must block patch injection when any header omits allow-scripts');
    assert.equal(r2.blocksSubframes, true, 'EXT-02: default-src none must report blocksSubframes=true');
    const csp2 = r2.headers.get('content-security-policy') || '';
    assert.equal(csp2.includes("frame-ancestors 'none'"), false, `frame-ancestors 'none' must be stripped even under no-script sandbox: ${csp2}`);
    assert.ok(csp2.includes("sandbox allow-same-origin allow-downloads; default-src 'none'"), `no-script sandbox header must stay intact: ${csp2}`);
    assert.ok(csp2.includes('sandbox allow-scripts allow-same-origin'), `second sandbox header must preserve sandbox directive: ${csp2}`);

    // 1c. Nonce extraction works when sandbox allows scripts + same-origin.
    const r3 = fetchMod.buildSafeResponseHeaders(
      [
        { name: 'content-type', value: 'text/html; charset=utf-8' },
        { name: 'content-security-policy', value: "sandbox allow-scripts allow-same-origin; script-src 'nonce-xyz123'" },
      ],
      {
        stripContentLength: true,
        rewriteCsp: true,
        frameAncestorsOrigin: portalOrigin,
        swOrigin,
        backendOrigin: 'http://app.local',
      }
    );
    assert.equal(r3.preserveFileSandboxCSP, false);
    assert.equal(r3.scriptNonce, 'xyz123', 'EXT-02: nonce must be extracted from script-enabled sandbox CSP');

    // 1d. W3C CSP3 first-directive-wins on duplicate directives.
    const dup = fetchMod.analyzeSandboxCsp([
      "sandbox allow-same-origin; sandbox allow-scripts allow-same-origin; default-src 'none'; default-src *",
    ]);
    assert.deepEqual(dup, { hasSandbox: true, blocksSameOriginScripts: true, blocksSubframes: true });
  }

  // Helper to spin up a controlled SessionRegistry + mock Portal responder for handleFetchEvent / handleDownloadRequest.
  const makeSwEnv = (responder) => {
    const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const ch = new MessageChannel();
    const portalMsgs = [];
    const reqLog = [];
    ch.port2.onmessage = (ev) => {
      const m = ev.data;
      if (m?.type === 'TUNNEL_FETCH_REQUEST') {
        const reqPort = ev.ports[0];
        reqLog.push(m);
        const reply = responder(m);
        reqPort.postMessage({ type: 'REQ_ACK' });
        if (reply.body) {
          const bytes = typeof reply.body === 'string' ? enc.encode(reply.body) : reply.body;
          const bodyStream = new ReadableStream({
            start(c) {
              c.enqueue(bytes);
              c.close();
            },
          });
          reqPort.postMessage(
            {
              type: 'RESP_START',
              status: reply.status,
              respFlags: 0,
              headers: reply.headers,
              cookieDeltas: [],
              hasBody: true,
              bodyStream,
            },
            [bodyStream]
          );
        } else {
          reqPort.postMessage({
            type: 'RESP_START',
            status: reply.status,
            respFlags: 0,
            headers: reply.headers,
            cookieDeltas: [],
            hasBody: false,
          });
        }
        reqPort.postMessage({ type: 'RESP_DONE' });
        reqPort.close();
      } else {
        portalMsgs.push(m);
      }
    };
    ch.port2.start?.();
    reg.attachPort(
      'tab-p4',
      portalOrigin,
      { nodeId: 'p4node', backendOrigin: 'http://app.local', isStaticMode: true, sameSiteMode: false },
      ch.port1
    );
    return {
      reg,
      ch,
      portalMsgs,
      reqLog,
      close() {
        ch.port1.onmessage = null;
        ch.port2.onmessage = null;
        ch.port1.close();
        ch.port2.close();
      },
    };
  };

  // 2. EXT-02 + EXT-04 end-to-end via handleFetchEvent:
  //    - Script-enabled sandbox HTML gets boot.js + patch.js injected.
  //    - `-dir` no-script/no-frame root page synchronously inherits rootClientId in <20ms (zero 80ms stall),
  //      retains Sec-Fetch-Dest: document, emits PORTAL_DOWNLOAD_STARTED on binary file clicks, and preserves
  //      rootClientNoScriptNoFrame across uncommitted downloads.
  //    - Negative anti-hijack: `sandbox allow-same-origin; default-src 'self'` (subframes allowed) keeps
  //      rootClientNoScriptNoFrame=false so child iframes cannot hijack rootClientId.
  {
    const staticDirCSP =
      "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; sandbox allow-same-origin allow-downloads";
    const env = makeSwEnv((m) => {
      if (m.target === '/sandbox-scripted') {
        return {
          status: 200,
          headers: [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            { name: 'content-security-policy', value: "sandbox allow-scripts allow-same-origin; frame-ancestors 'none'" },
          ],
          body: '<!doctype html><html><head><title>S</title></head><body>ok</body></html>',
        };
      }
      if (m.target === '/' || m.target === '/subdir/') {
        return {
          status: 200,
          headers: [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            { name: 'content-security-policy', value: staticDirCSP },
          ],
          body: '<!doctype html><html><body><a href="/subdir/">subdir</a></body></html>',
        };
      }
      if (m.target === '/subdir/app.bin' || m.target === '/subdir/second.bin') {
        return {
          status: 200,
          headers: [
            { name: 'content-type', value: 'application/octet-stream' },
            { name: 'content-disposition', value: `attachment; filename="${m.target.split('/').pop()}"` },
          ],
          body: new Uint8Array([1, 2, 3, 4]),
        };
      }
      if (m.target === '/allows-subframes') {
        return {
          status: 200,
          headers: [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            { name: 'content-security-policy', value: "sandbox allow-same-origin; default-src 'self'" },
          ],
          body: '<!doctype html><html><body><iframe src="/child"></iframe></body></html>',
        };
      }
      return {
        status: 200,
        headers: [{ name: 'content-type', value: 'text/html; charset=utf-8' }],
        body: '<!doctype html><html><body>child</body></html>',
      };
    });

    const swScope = {
      location: { origin: swOrigin },
      clients: { get: async () => undefined, matchAll: async () => [] },
    };
    const makeNavEvent = (urlPath, clientId, resultingClientId) => ({
      request: {
        url: `${swOrigin}${urlPath}`,
        method: 'GET',
        mode: 'navigate',
        destination: 'iframe',
        referrer: `${swOrigin}/`,
        headers: new Headers(),
        body: null,
      },
      clientId,
      resultingClientId,
      replacesClientId: '',
      waitUntil() {},
    });

    try {
      // 2a. EXT-02 end-to-end: script-enabled sandbox HTML gets boot.js injected.
      env.reg.bindClient('c0', 'tab-p4', true);
      const resScripted = await fetchMod.handleFetchEvent(
        swScope,
        env.reg,
        makeNavEvent('/sandbox-scripted', '', 'c0')
      );
      const htmlScripted = await resScripted.text();
      assert.ok(htmlScripted.includes('/__p2p_gw__/boot.js'), 'EXT-02: script-enabled sandbox HTML must inject boot.js');
      assert.equal(env.reg.getSessionByTabId('tab-p4').rootClientNoScriptNoFrame, false);

      // 2b. EXT-04: Enter `/` with staticDirSandboxCSP -> sets rootClientNoScriptNoFrame = true.
      env.reg.bindClient('c1', 'tab-p4', true);
      const resRoot = await fetchMod.handleFetchEvent(swScope, env.reg, makeNavEvent('/', '', 'c1'));
      const htmlRoot = await resRoot.text();
      assert.equal(htmlRoot.includes('/__p2p_gw__/boot.js'), false, 'static dir sandbox must not inject boot.js');
      assert.equal(env.reg.getSessionByTabId('tab-p4').rootClientNoScriptNoFrame, true);

      // 2c. EXT-04: Click `/subdir/` without replacesClientId or beforeunload -> zero 80ms stall & root advances to c2.
      const t0 = Date.now();
      const resSub = await fetchMod.handleFetchEvent(swScope, env.reg, makeNavEvent('/subdir/', 'c1', 'c2'));
      const elapsedMs = Date.now() - t0;
      await resSub.text();
      assert.ok(elapsedMs < 60, `EXT-04: static dir navigation must inherit root synchronously without 80ms stall (took ${elapsedMs}ms)`);
      assert.equal(env.reg.getSessionByTabId('tab-p4').rootClientId, 'c2');
      assert.equal(env.reg.getSessionByTabId('tab-p4').rootClientNoScriptNoFrame, true);
      const subReq = env.reqLog[env.reqLog.length - 1];
      const subDest = subReq.headers.find((h) => h.name === 'sec-fetch-dest');
      assert.equal(subDest?.value, 'document', 'EXT-04: inherited root navigation must send Sec-Fetch-Dest: document');

      // 2d. EXT-04: Click binary `/subdir/app.bin` -> PORTAL_DOWNLOAD_STARTED emitted & rootClientId + noScriptNoFrame restored to c2.
      const resBin1 = await fetchMod.handleFetchEvent(swScope, env.reg, makeNavEvent('/subdir/app.bin', 'c2', 'c3'));
      await resBin1.arrayBuffer();
      assert.equal(env.reg.getSessionByTabId('tab-p4').rootClientId, 'c2', 'uncommitted download must restore rootClientId to c2');
      assert.equal(env.reg.getSessionByTabId('tab-p4').rootClientNoScriptNoFrame, true, 'uncommitted download must restore rootClientNoScriptNoFrame');
      assert.ok(
        env.portalMsgs.some((m) => m?.type === 'PORTAL_DOWNLOAD_STARTED' && m.filename === 'app.bin'),
        'EXT-04: binary download from static dir must emit PORTAL_DOWNLOAD_STARTED'
      );

      // 2e. Second binary click from c2 still emits PORTAL_DOWNLOAD_STARTED.
      const resBin2 = await fetchMod.handleFetchEvent(swScope, env.reg, makeNavEvent('/subdir/second.bin', 'c2', 'c4'));
      await resBin2.arrayBuffer();
      assert.ok(
        env.portalMsgs.some((m) => m?.type === 'PORTAL_DOWNLOAD_STARTED' && m.filename === 'second.bin'),
        'EXT-04: repeated binary downloads from static dir must continue emitting PORTAL_DOWNLOAD_STARTED'
      );

      // 2e-bis. Adversarial Finding #3: Interrupted slow link click or BFCache Back on still-mounted
      //         no-script/no-frame prevRootClientId (c2 -> slow c-slow, then click c-fast from c2)
      //         MUST still synchronously inherit rootClientId without stranding it on c-slow!
      const boundSlow = env.reg.getBoundSession('c2', 'c-slow', '', true);
      assert.ok(boundSlow && env.reg.getSessionByTabId('tab-p4').rootClientId === 'c-slow');
      assert.equal(env.reg.getSessionByTabId('tab-p4').prevRootClientId, 'c2');
      assert.equal(env.reg.getSessionByTabId('tab-p4').prevRootClientNoScriptNoFrame, true);
      const boundFast = env.reg.getBoundSession('c2', 'c-fast', '', true);
      assert.ok(boundFast);
      assert.equal(
        env.reg.getSessionByTabId('tab-p4').rootClientId,
        'c-fast',
        'EXT-04: second click from still-mounted no-script/no-frame prevRootClientId must inherit rootClientId'
      );

      // 2f. Negative anti-hijack: root doc allowing subframes (`sandbox allow-same-origin; default-src 'self'`)
      //     MUST set rootClientNoScriptNoFrame = false so a child iframe cannot synchronously hijack rootClientId!
      env.reg.bindClient('c-allow-frame', 'tab-p4', true);
      const resAllow = await fetchMod.handleFetchEvent(swScope, env.reg, makeNavEvent('/allows-subframes', '', 'c-allow-frame'));
      await resAllow.text();
      assert.equal(env.reg.getSessionByTabId('tab-p4').rootClientNoScriptNoFrame, false);
      const boundAfterChild = env.reg.getBoundSession('c-allow-frame', 'child-iframe-1', '', true);
      assert.ok(boundAfterChild);
      assert.equal(
        env.reg.getSessionByTabId('tab-p4').rootClientId,
        'c-allow-frame',
        'EXT-04 negative: child iframe under subframe-allowing sandbox MUST NOT hijack rootClientId'
      );

      // 2g. Final adversarial sign-off negative: pruning a dead no-script/no-frame rootClientId via
      //     maybePruneClosedClients() MUST clear rootClientNoScriptNoFrame AND prevRootClientNoScriptNoFrame,
      //     and clearExpectedRootNav(interactiveClient) MUST NOT inherit stale rootClientNoScriptNoFrame=true!
      {
        const origNow = Date.now;
        let fakeNow = origNow() + 60_000;
        Date.now = () => fakeNow;
        try {
          const pReg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
          const pCh = new MessageChannel();
          pReg.attachPort(
            'tab-prune-sbx',
            portalOrigin,
            { nodeId: 'p4prune', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
            pCh.port1
          );
          try {
            pReg.bindClient('static-root-1', 'tab-prune-sbx', true);
            pReg.setRootClientSandboxState('tab-prune-sbx', 'static-root-1', true);
            pReg.bindClient('interactive-win-2', 'tab-prune-sbx', false);
            // Advance clock past CLIENT_PRUNE_GRACE_MS & CLIENT_PRUNE_INTERVAL_MS so maybePruneClosedClients runs.
            fakeNow += 60_000;
            const pruneScope = {
              location: { origin: swOrigin },
              clients: {
                get: async (id) =>
                  id === 'interactive-win-2'
                    ? { id, type: 'window', frameType: 'nested', url: `${swOrigin}/app` }
                    : undefined,
                matchAll: async () => [
                  { id: 'interactive-win-2', type: 'window', frameType: 'nested', url: `${swOrigin}/app` },
                ],
              },
            };
            await pReg.maybePruneClosedClients(pruneScope);
            const sessAfterPrune = pReg.getSessionByTabId('tab-prune-sbx');
            assert.equal(sessAfterPrune.rootClientId, '', 'dead static root must be pruned');
            assert.equal(
              sessAfterPrune.rootClientNoScriptNoFrame,
              false,
              'pruning dead static root MUST clear rootClientNoScriptNoFrame'
            );

            // Interactive client fires pageshow -> clearExpectedRootNav; subsequent child iframe MUST NOT hijack rootClientId!
            pReg.clearExpectedRootNav('interactive-win-2');
            assert.equal(sessAfterPrune.rootClientId, 'interactive-win-2');
            assert.equal(sessAfterPrune.rootClientNoScriptNoFrame, false);
            pReg.getBoundSession('interactive-win-2', 'child-hijack-attempt', '', true);
            assert.equal(
              sessAfterPrune.rootClientId,
              'interactive-win-2',
              'child iframe from interactive client restored via clearExpectedRootNav MUST NOT hijack rootClientId'
            );
          } finally {
            pCh.port1.onmessage = null;
            pCh.port1.close();
            pCh.port2.close();
          }
        } finally {
          Date.now = origNow;
        }
      }
    } finally {
      env.close();
    }
  }

  // 3. EXT-07: handleDownloadRequest 3xx same-origin absolute URL & relative path redirects (positive + Fail-Closed negative).
  {
    assert.equal(
      fetchMod.resolveSameOriginDownloadRedirect(`${swOrigin}/files/final.zip?v=1`, '/dl/start.zip', swOrigin),
      '/files/final.zip?v=1'
    );
    assert.equal(
      fetchMod.resolveSameOriginDownloadRedirect('../final.zip?a=2', '/a/b/start.zip', swOrigin),
      '/a/final.zip?a=2'
    );
    for (const badLoc of [
      'https://evil.example/a.zip',
      '//evil.example/a.zip',
      `${swOrigin}/__p2p_gw__/bridge.html`,
      'javascript:alert(1)',
      `https://user:pass@sandbox.example/a.zip`,
      '/\\evil.example/a.zip',
    ]) {
      assert.equal(
        fetchMod.resolveSameOriginDownloadRedirect(badLoc, '/a/b/start.zip', swOrigin),
        null,
        `EXT-07 negative: unsafe redirect ${badLoc} must be rejected`
      );
    }

    // End-to-end handleDownloadRequest redirect test for absolute same-origin & relative paths.
    const env = makeSwEnv((m) => {
      if (m.target === '/dl/abs') {
        return { status: 302, headers: [{ name: 'location', value: `${swOrigin}/files/final.zip?v=1` }] };
      }
      if (m.target === '/a/b/rel') {
        return { status: 302, headers: [{ name: 'location', value: '../final.zip' }] };
      }
      if (m.target === '/dl/evil') {
        return { status: 302, headers: [{ name: 'location', value: 'https://evil.example/pwn.zip' }] };
      }
      return { status: 200, headers: [{ name: 'content-type', value: 'application/octet-stream' }], body: 'ZIPDATA' };
    });
    const dlSwScope = {
      location: { origin: swOrigin },
      clients: { get: async () => undefined, matchAll: async () => [] },
    };
    const makeDlEvt = (token) => ({
      request: {
        url: `${swOrigin}/__p2p_gw__/download?token=${encodeURIComponent(token)}`,
        method: 'GET',
        mode: 'navigate',
        destination: 'iframe',
        credentials: 'include',
        referrer: `${swOrigin}/`,
        headers: new Headers(),
      },
      clientId: '',
      resultingClientId: '',
      waitUntil() {},
    });
    try {
      const tokAbs = env.reg.registerDownloadToken('tab-p4', '/dl/abs', 'final.zip');
      const rAbs = await fetchMod.handleDownloadRequest(dlSwScope, env.reg, makeDlEvt(tokAbs));
      assert.equal(rAbs.status, 302, 'EXT-07: same-origin absolute URL download redirect must return 302');
      const nextTokAbs = new URL(rAbs.headers.get('location'), swOrigin).searchParams.get('token');
      const consumedAbs = env.reg.consumeDownloadToken(nextTokAbs);
      assert.equal(consumedAbs?.target, '/files/final.zip?v=1');

      const tokRel = env.reg.registerDownloadToken('tab-p4', '/a/b/rel', 'final.zip');
      const rRel = await fetchMod.handleDownloadRequest(dlSwScope, env.reg, makeDlEvt(tokRel));
      assert.equal(rRel.status, 302, 'EXT-07: relative download redirect must return 302');
      const nextTokRel = new URL(rRel.headers.get('location'), swOrigin).searchParams.get('token');
      const consumedRel = env.reg.consumeDownloadToken(nextTokRel);
      assert.equal(consumedRel?.target, '/a/final.zip');

      const tokEvil = env.reg.registerDownloadToken('tab-p4', '/dl/evil', 'pwn.zip');
      const rEvil = await fetchMod.handleDownloadRequest(dlSwScope, env.reg, makeDlEvt(tokEvil));
      assert.equal(rEvil.status, 403, 'EXT-07 negative: cross-origin download redirect must return 403');
    } finally {
      env.close();
    }
  }

  // 4. CA-03: handleFetchEvent DeadBridgePortError recovery for empty-clientId navigations AND Worker subresources
  //    (strictly isolated to dead tab, never touching healthy sibling Tier 2 tabs).
  {
    const reg = new sessionRegMod.SessionRegistry(new Set([portalOrigin]));
    const chDead = new MessageChannel();
    const chHealthy = new MessageChannel();
    reg.attachPort(
      'tab-dead',
      portalOrigin,
      { nodeId: 'n1', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
      chDead.port1
    );
    reg.attachPort(
      'tab-healthy',
      portalOrigin,
      { nodeId: 'n2', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
      chHealthy.port1
    );
    reg.bindClient('win-dead', 'tab-dead', true);
    reg.bindClient('worker-dead', 'tab-dead', false);
    reg.bindClient('win-healthy', 'tab-healthy', true);

    const deadWinMsgs = [];
    const deadWorkerMsgs = [];
    const healthyWinMsgs = [];
    const swScope = {
      location: { origin: swOrigin },
      clients: {
        get: async (id) => {
          if (id === 'win-dead') {
            return { id, type: 'window', frameType: 'nested', url: `${swOrigin}/app`, postMessage: (m) => deadWinMsgs.push(m) };
          }
          if (id === 'worker-dead') {
            return { id, type: 'worker', frameType: 'none', url: `${swOrigin}/sw-worker.js`, postMessage: (m) => deadWorkerMsgs.push(m) };
          }
          if (id === 'win-healthy') {
            return { id, type: 'window', frameType: 'nested', url: `${swOrigin}/other`, postMessage: (m) => healthyWinMsgs.push(m) };
          }
          return undefined;
        },
        matchAll: async () => [
          { id: 'win-healthy', type: 'window', frameType: 'nested', url: `${swOrigin}/other`, postMessage: (m) => healthyWinMsgs.push(m) },
        ],
      },
    };

    try {
      // 4a. Worker subresource hits DeadBridgePortError -> notifies owning tab's window client (win-dead),
      //     NEVER notifies healthy sibling tab (win-healthy), returns 503 + x-p2p-sw-evicted: 1.
      reg.getSessionByTabId('tab-dead').port = null;
      const workerResp = await fetchMod.handleFetchEvent(swScope, reg, {
        request: new Request(`${swOrigin}/api/data`, { method: 'GET' }),
        clientId: 'worker-dead',
        resultingClientId: '',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(workerResp.status, 503);
      assert.equal(workerResp.headers.get('x-p2p-sw-evicted'), '1');
      assert.equal(deadWinMsgs.length, 1, 'CA-03: Worker DeadBridgePortError must notify owning tab window client');
      assert.equal(deadWinMsgs[0]?.type, 'P2P_SW_EVICTED');
      assert.equal(healthyWinMsgs.length, 0, 'CA-03: Worker DeadBridgePortError must NOT notify healthy sibling tab');

      // 4b. Empty-clientId navigation (reload / /enter) hits DeadBridgePortError -> returns auto-recovery eviction HTML.
      const chDead2 = new MessageChannel();
      reg.attachPort(
        'tab-dead-nav',
        portalOrigin,
        { nodeId: 'n3', backendOrigin: 'http://app.local', isStaticMode: false, sameSiteMode: false },
        chDead2.port1
      );
      reg.bindClient('nav-target-1', 'tab-dead-nav', true);
      reg.getSessionByTabId('tab-dead-nav').port = null;
      const navResp = await fetchMod.handleFetchEvent(swScope, reg, {
        request: {
          url: `${swOrigin}/dashboard`,
          method: 'GET',
          mode: 'navigate',
          destination: 'iframe',
          referrer: '',
          headers: new Headers(),
          body: null,
        },
        clientId: '',
        resultingClientId: 'nav-target-1',
        replacesClientId: '',
        waitUntil() {},
      });
      assert.equal(navResp.status, 503);
      assert.equal(navResp.headers.get('x-p2p-sw-evicted'), '1');
      const navHtml = await navResp.text();
      assert.ok(navHtml.includes('P2P_SW_EVICTED'), 'CA-03: empty-clientId navigate DeadBridgePortError must return auto-recovery HTML');
      chDead2.port1.close();
      chDead2.port2.close();
    } finally {
      chDead.port1.close();
      chDead.port2.close();
      chHealthy.port1.close();
      chHealthy.port2.close();
    }
  }
});
