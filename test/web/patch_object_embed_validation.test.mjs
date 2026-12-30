import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop, flushMicrotasks, waitForCondition } from './_helpers.mjs';

const [fetchMod] = await Promise.all([
  loadTsModule('web/src/sw/fetch_router.ts'),
]);

test('v5.0.4 Round 2 Hardening (Part 1): object_embed_patch Fail-Closed response validation (SOP/3xx/CSP/attachment/nosniff/charset/headers)', async () => {
  const objMod = await loadTsModule('web/src/patch/object_embed_patch.ts');
  const swOrigin = 'https://sbx-r2.sandbox.example.net';
  const portalOrigin = 'https://portal.example.com';
  const backendOrigin = 'http://127.0.0.1:3015';
  const cfg = { nodeId: 'r2', portalOrigin, backendOrigin, initCookies: [] };

  const flush = async () => {
    for (let i = 0; i < 6; i++) {
      await new Promise((r) => setImmediate(r));
    }
  };

  // --- 1. Pure helper edge-case matrix (CSP, MIME, nosniff, response validation) ---
  {
    assert.equal(objMod.isActiveDocumentMime(''), true);
    assert.equal(objMod.isActiveDocumentMime('; charset=utf-8'), true);
    assert.equal(objMod.isActiveDocumentMime('text/html; charset=utf-8'), true);
    assert.equal(objMod.isActiveDocumentMime('TEXT/XML'), true);
    assert.equal(objMod.isActiveDocumentMime('application/xml'), true);
    assert.equal(objMod.isActiveDocumentMime('image/svg+xml'), true);
    assert.equal(objMod.isActiveDocumentMime('application/atom+xml; charset=utf-8'), true);
    assert.equal(objMod.isActiveDocumentMime('application/xhtml+xml'), true);
    // Round 3 Fail-Closed non-active MIME allowlist:
    assert.equal(objMod.isActiveDocumentMime('text/xsl'), true);
    assert.equal(objMod.isActiveDocumentMime('text/xsl; charset=utf-8'), true);
    assert.equal(objMod.isActiveDocumentMime('image/svg'), true);
    assert.equal(objMod.isActiveDocumentMime('image/svg-xml'), true);
    assert.equal(objMod.isActiveDocumentMime('multipart/mixed'), true);
    assert.equal(objMod.isActiveDocumentMime('multipart/x-mixed-replace; boundary=x'), true);
    assert.equal(objMod.isActiveDocumentMime('message/rfc822'), true);
    assert.equal(objMod.isActiveDocumentMime('unknown/unknown'), true);
    assert.equal(objMod.isActiveDocumentMime('application/unknown'), true);
    assert.equal(objMod.isActiveDocumentMime('*/*'), true);
    assert.equal(objMod.isActiveDocumentMime('audio/foo+xml'), true);
    assert.equal(objMod.isActiveDocumentMime('video/foo+xml'), true);
    assert.equal(objMod.isActiveDocumentMime('font/foo+xml'), true);
    assert.equal(objMod.isActiveDocumentMime('audio/*'), true);
    // Explicitly allowed safe non-active MIME types:
    for (const safeMime of [
      'application/pdf',
      'text/plain',
      'application/octet-stream',
      'image/png',
      'image/jpeg',
      'image/gif',
      'image/webp',
      'image/avif',
      'image/bmp',
      'image/x-icon',
      'image/vnd.microsoft.icon',
      'image/apng',
      'image/tiff',
      'audio/mpeg',
      'video/mp4',
      'font/woff2',
    ]) {
      assert.equal(objMod.isActiveDocumentMime(safeMime), false, `${safeMime} must be non-active`);
    }
    // Multi-header / comma-joined Content-Type (WHATWG Fetch §4.4 last-valid-wins) & malformed MIME:
    assert.equal(objMod.isActiveDocumentMime('image/png, text/html'), true);
    assert.equal(objMod.isActiveDocumentMime('application/pdf, image/svg+xml'), true);
    assert.equal(objMod.isActiveDocumentMime('image/svg+xml, bogus'), true);
    assert.equal(objMod.isActiveDocumentMime('image/png, bogus'), false);
    assert.equal(objMod.isActiveDocumentMime('bogus'), true);
    assert.equal(objMod.isActiveDocumentMime('text/plain; a="x, y"'), false);

    assert.equal(objMod.hasNosniffHeader('nosniff'), true);
    assert.equal(objMod.hasNosniffHeader('foo, NOSNIFF'), true);
    assert.equal(objMod.hasNosniffHeader('nosniff; extra'), true);
    assert.equal(objMod.hasNosniffHeader('nosniff-other'), false);
    assert.equal(objMod.hasNosniffHeader(''), false);

    // Round 3 Option A (Pure Fail-Closed) CSP helper checks:
    // ONLY empty CSP or directives within the explicit non-restrictive / gateway-only allowlist pass.
    assert.equal(objMod.cspRestrictsActiveObjectBlob('', 'https:'), false);
    assert.equal(objMod.cspRestrictsActiveObjectBlob(null, 'https:'), false);
    assert.equal(
      objMod.cspRestrictsActiveObjectBlob("frame-ancestors 'self' https://portal.example.com; object-src blob: data:", 'https:'),
      false
    );
    assert.equal(
      objMod.cspRestrictsActiveObjectBlob(
        "frame-ancestors 'self'; upgrade-insecure-requests; block-all-mixed-content; report-uri /csp; report-to grp",
        'https:'
      ),
      false
    );
    assert.equal(objMod.cspRestrictsActiveObjectBlob('object-src blob: data:', 'https:'), false);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('frame-ancestors *', 'https:'), false);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('frame-ancestors https:', 'https:'), false);
    assert.equal(objMod.cspRestrictsActiveObjectBlob(`frame-ancestors ${swOrigin}`, 'https:', swOrigin), false);
    // Restrictive frame-ancestors on active documents MUST reject Fail-Closed:
    assert.equal(objMod.cspRestrictsActiveObjectBlob("frame-ancestors 'none'", 'https:', swOrigin), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('frame-ancestors ;', 'https:', swOrigin), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('frame-ancestors https://other.example', 'https:', swOrigin), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("frame-ancestors 'none' 'self'", 'https:', swOrigin), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('frame-ancestors https:', 'http:', 'http://localhost:8080'), true);
    // Every restrictive directive on an active-document response MUST reject Fail-Closed:
    assert.equal(objMod.cspRestrictsActiveObjectBlob("default-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('default-src *', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('default-src https:', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('default-src http:', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('default-src https:', 'http:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self' 'unsafe-inline'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src-attr 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("require-trusted-types-for 'script'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('trusted-types default', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("base-uri 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("form-action 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("connect-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("img-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("style-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("object-src 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('object-src blob:', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('object-src data: blob:', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("object-src blob: data: 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('sandbox', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('sandbox allow-scripts allow-same-origin', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("default-src 'self', sandbox", 'https:'), true);
    assert.equal(
      objMod.cspRestrictsActiveObjectBlob("frame-ancestors 'self' https://portal.example; object-src blob: data:, script-src 'self'", 'https:'),
      true
    );
    assert.equal(objMod.cspRestrictsActiveObjectBlob("default-src 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('script-src ;', 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("default-src 'self'; script-src 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'; script-src-elem 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'none'; script-src-elem 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("default-src 'none'; script-src-elem 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'; script-src-attr 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'; script-src-attr 'unsafe-inline'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'; script-src-attr 'unsafe-inline' 'sha256-abc'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'none' 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src foo\u00a0'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("frame-ancestors\u00a0'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'none'; script-src 'self'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self'; script-src 'none'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self' 'strict-dynamic' 'nonce-abc123'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self' 'sha256-deadbeef'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self' 'sha384-deadbeef'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob("script-src 'self' 'sha512-deadbeef'", 'https:'), true);
    assert.equal(objMod.cspRestrictsActiveObjectBlob('script-src https://cdn.example', 'https:'), true);
    // P3: cspPolicyBlocksObjectBlob uses ASCII whitespace tokenization only:
    assert.equal(objMod.cspPolicyBlocksObjectBlob('object-src\u00a0blob:', 'https://sbx/a.svg'), false);
    assert.equal(objMod.cspPolicyBlocksObjectBlob('object-src foo\u00a0blob:', 'https://sbx/a.svg'), true);

    // Defense-in-depth response type / URL checks
    const corsResp = { ok: true, type: 'cors', url: `${swOrigin}/a.svg`, headers: new Headers({ 'content-type': 'image/svg+xml' }) };
    assert.equal(objMod.validateObjectEmbedResponse(corsResp, swOrigin, '').ok, false);
    const crossUrlResp = { ok: true, type: 'basic', url: 'https://evil.example/a.svg', headers: new Headers({ 'content-type': 'image/svg+xml' }) };
    assert.equal(objMod.validateObjectEmbedResponse(crossUrlResp, swOrigin, '').ok, false);
    const internalGwResp = { ok: true, type: 'basic', url: `${swOrigin}/__p2p_gw__/boot.js`, headers: new Headers({ 'content-type': 'text/javascript' }) };
    assert.equal(objMod.validateObjectEmbedResponse(internalGwResp, swOrigin, '').ok, false);
    const internalGwRootResp = { ok: true, type: 'basic', url: `${swOrigin}/__p2p_gw__`, headers: new Headers({ 'content-type': 'text/html' }) };
    assert.equal(objMod.validateObjectEmbedResponse(internalGwRootResp, swOrigin, '').ok, false);
    // Multi-header Content-Type bypass attempts (real Chrome XSS vectors) + malformed/non-ASCII/tab Content-Type:
    const dualCtSandboxResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/dual.html`,
      headers: new Headers([
        ['content-type', 'image/png'],
        ['content-type', 'text/html'],
        ['content-security-policy', 'sandbox'],
      ]),
    };
    assert.equal(objMod.validateObjectEmbedResponse(dualCtSandboxResp, swOrigin, '').ok, false);
    const unclosedQuoteDualCtResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/unclosed.html`,
      headers: new Headers([
        ['content-type', 'text/plain; a="unclosed'],
        ['content-type', 'text/html'],
        ['content-security-policy', 'sandbox'],
      ]),
    };
    assert.equal(objMod.validateObjectEmbedResponse(unclosedQuoteDualCtResp, swOrigin, '').ok, false);
    const bogusCtNosniffResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/bogus`,
      headers: new Headers({ 'content-type': 'bogus', 'x-content-type-options': 'nosniff' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(bogusCtNosniffResp, swOrigin, '').ok, false);
    const bogusCtSandboxResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/bogus2`,
      headers: new Headers({ 'content-type': 'bogus', 'content-security-policy': 'sandbox' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(bogusCtSandboxResp, swOrigin, '').ok, false);
    const nonAsciiCtResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/latin1.txt`,
      headers: new Headers({ 'content-type': 'text/plain; a=\u00ff', 'x-content-type-options': 'nosniff' }),
    };
    const nonAsciiVal = objMod.validateObjectEmbedResponse(nonAsciiCtResp, swOrigin, '');
    assert.deepEqual(nonAsciiVal, { ok: true, effectiveMime: 'text/plain' });
    assert.equal(new Blob(['x'], { type: nonAsciiVal.effectiveMime }).type, 'text/plain');
    const tabCtResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/tab.txt`,
      headers: new Headers({ 'content-type': 'text/plain;\tcharset=utf-8', 'x-content-type-options': 'nosniff' }),
    };
    const tabVal = objMod.validateObjectEmbedResponse(tabCtResp, swOrigin, '');
    assert.deepEqual(tabVal, { ok: true, effectiveMime: 'text/plain; charset=utf-8' });
    assert.equal(new Blob(['x'], { type: tabVal.effectiveMime }).type, 'text/plain; charset=utf-8');
    // RFC 6266 §4.2 Content-Disposition bypass attempts (duplicate attachment, inline+attachment, unknown type, unclosed quote):
    const dupAttachResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/dup.svg`,
      headers: new Headers([
        ['content-type', 'image/svg+xml'],
        ['content-disposition', 'attachment'],
        ['content-disposition', 'attachment'],
      ]),
    };
    assert.equal(objMod.validateObjectEmbedResponse(dupAttachResp, swOrigin, '').ok, false);
    const mixedCdResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/mix.svg`,
      headers: new Headers([
        ['content-type', 'image/svg+xml'],
        ['content-disposition', 'inline'],
        ['content-disposition', 'attachment'],
      ]),
    };
    assert.equal(objMod.validateObjectEmbedResponse(mixedCdResp, swOrigin, '').ok, false);
    const unknownCdResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/unk.svg`,
      headers: new Headers({ 'content-type': 'image/svg+xml', 'content-disposition': 'download; filename="x.svg"' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(unknownCdResp, swOrigin, '').ok, false);
    const paramOnlyCdResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/param.svg`,
      headers: new Headers({ 'content-type': 'image/svg+xml', 'content-disposition': 'filename="x.svg"' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(paramOnlyCdResp, swOrigin, '').ok, false);
    const validInlineCommaCdResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/ok.svg`,
      headers: new Headers({ 'content-type': 'image/svg+xml', 'content-disposition': 'inline; filename="report, 2026.svg"' }),
    };
    assert.deepEqual(objMod.validateObjectEmbedResponse(validInlineCommaCdResp, swOrigin, ''), { ok: true, effectiveMime: 'image/svg+xml' });
    // A3-03: Strict Fail-Closed allowlist rejects empty Content-Type sniffing (never falls back to
    // empty MIME or active document fallbackType), while non-active PDF fallbackType IS adopted:
    const emptyCtResp = { ok: true, type: 'basic', url: `${swOrigin}/raw`, headers: new Headers() };
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, ''), { ok: false });
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, 'text/html'), { ok: false });
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, 'image/svg+xml'), { ok: false });
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, 'text/xsl'), { ok: false });
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, 'application/pdf, text/html'), { ok: false });
    assert.deepEqual(objMod.validateObjectEmbedResponse(emptyCtResp, swOrigin, 'application/pdf'), { ok: true, effectiveMime: 'application/pdf' });
    // Round 3: text/xsl + CSP sandbox MUST reject both directly and via empty-CT fallbackType:
    const xslSandboxResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/evil.xsl`,
      headers: new Headers({ 'content-type': 'text/xsl; charset=utf-8', 'content-security-policy': 'sandbox' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(xslSandboxResp, swOrigin, '').ok, false);
    const emptyCtXslSandboxResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/empty-xsl`,
      headers: new Headers({ 'content-security-policy': 'sandbox' }),
    };
    assert.equal(objMod.validateObjectEmbedResponse(emptyCtXslSandboxResp, swOrigin, 'text/xsl').ok, false);
    // Non-active PDF with restrictive CSP remains allowed
    const pdfRestrictedResp = {
      ok: true,
      type: 'basic',
      url: `${swOrigin}/doc.pdf`,
      headers: new Headers({ 'content-type': 'application/pdf', 'content-security-policy': "default-src 'none'" }),
    };
    assert.deepEqual(objMod.validateObjectEmbedResponse(pdfRestrictedResp, swOrigin, ''), { ok: true, effectiveMime: 'application/pdf' });

    // Round 3 End-to-End SW buildSafeResponseHeaders -> validateObjectEmbedResponse checks:
    // 1. Duplicate Content-Disposition: [attachment; filename="evil.svg", inline] and [attachment, ""] MUST fail closed!
    {
      const builtAttachInline = fetchMod.buildSafeResponseHeaders(
        [
          { name: 'content-type', value: 'image/svg+xml' },
          { name: 'content-disposition', value: 'attachment; filename="evil.svg"' },
          { name: 'content-disposition', value: 'inline' },
        ],
        { stripContentLength: false, swOrigin, backendOrigin }
      );
      assert.equal(builtAttachInline.headers.get('content-disposition'), 'attachment; filename="evil.svg"');
      assert.equal(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/cd1.svg`, headers: builtAttachInline.headers },
          swOrigin,
          ''
        ).ok,
        false
      );

      const builtAttachEmpty = fetchMod.buildSafeResponseHeaders(
        [
          { name: 'content-type', value: 'image/svg+xml' },
          { name: 'content-disposition', value: 'attachment' },
          { name: 'content-disposition', value: '' },
        ],
        { stripContentLength: false, swOrigin, backendOrigin }
      );
      assert.equal(builtAttachEmpty.headers.get('content-disposition'), 'attachment');
      assert.equal(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/cd2.svg`, headers: builtAttachEmpty.headers },
          swOrigin,
          ''
        ).ok,
        false
      );

      // Additional conflicting/malformed Content-Disposition duplicates fail closed to attachment:
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(['inline; filename="a.svg"', 'inline; filename="b.svg"']),
        'attachment'
      );
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['inline', '']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['download; filename="x.svg"', 'inline']), 'attachment');
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(['attachment; filename="evil.svg", inline']),
        'attachment; filename="evil.svg"'
      );
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['inline; filename="unclosed']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['inline', 'inline']), 'inline');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['inline', 'INLINE']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['filename="x.html"']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['; filename="x.html"']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['foobar']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['form-data; name="a"']), 'attachment');
      assert.equal(fetchMod.resolveEffectiveContentDisposition(['']), '');

      // P1: OWS tab (0x09) + non-ASCII in Content-Disposition MUST normalize \t -> ' ' (NEVER '_'),
      //     and escaped quotes inside quoted filename="..." MUST NOT emit unbalanced quotes!
      assert.equal(
        fetchMod.sanitizeContentDisposition('attachment\t; filename="aé.html"'),
        'attachment ; filename="a.html"; filename*=UTF-8\'\'a%C3%A9.html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(['attachment\t; filename="aé.html"']),
        'attachment ; filename="a.html"; filename*=UTF-8\'\'a%C3%A9.html'
      );
      assert.equal(
        fetchMod.isAttachmentContentDisposition(fetchMod.sanitizeContentDisposition('attachment\t; filename="aé.html"')),
        true
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition('inline\t; filename="aé.html"'),
        'inline ; filename="a.html"; filename*=UTF-8\'\'a%C3%A9.html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(['inline\t; filename="aé.html"']),
        'inline ; filename="a.html"; filename*=UTF-8\'\'a%C3%A9.html'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition('attachment\t; x="é"'),
        'attachment ; x="_"'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(['attachment\t; x="é"']),
        'attachment ; x="_"'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition("attachment\t; filename*=UTF-8''é.html"),
        'attachment ; filename="download.html"; filename*=UTF-8\'\'%C3%A9.html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentDisposition(["attachment\t; filename*=UTF-8''é.html"]),
        'attachment ; filename="download.html"; filename*=UTF-8\'\'%C3%A9.html'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition('inline; filename="a\\"é.html"'),
        'inline; filename="a.html"; filename*=UTF-8\'\'a%22%C3%A9.html'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition('attachment; filename="a\\\\b\\"é.html"'),
        'attachment; filename="a_b.html"; filename*=UTF-8\'\'a%5Cb%22%C3%A9.html'
      );
      // Quote-aware Content-Disposition parameter parsing: `; filename=` / `; filename*=` inside
      // another parameter's quoted value MUST NEVER unbalance quotes, shadow real `filename=`,
      // suppress `filename*=`, or skip Safari/WebKit ASCII `filename="..."` fallback!
      assert.equal(
        fetchMod.sanitizeContentDisposition('inline; note="x; filename=\\"é\\""'),
        'inline; note="x; filename=\\"_\\""'
      );
      assert.equal(
        objMod.validateObjectEmbedResponse(
          {
            ok: true,
            type: 'basic',
            url: `${swOrigin}/inline-note.svg`,
            headers: new Headers({
              'content-type': 'image/svg+xml',
              'content-disposition': fetchMod.resolveEffectiveContentDisposition([
                'inline; note="x; filename=\\"é\\""',
              ]),
            }),
          },
          swOrigin,
          ''
        ).ok,
        true,
        'inline with quoted note containing ; filename="é" MUST stay balanced and pass object validation for image/svg+xml'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition('attachment; note="x; filename=\\"a.html\\""; filename="é.html"'),
        'attachment; note="x; filename=\\"a.html\\""; filename="download.html"; filename*=UTF-8\'\'%C3%A9.html'
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition("attachment; note=\"x; filename*=UTF-8''y\"; filename=\"é.html\""),
        "attachment; note=\"x; filename*=UTF-8''y\"; filename=\"download.html\"; filename*=UTF-8''%C3%A9.html"
      );
      assert.equal(
        fetchMod.sanitizeContentDisposition("attachment; note=\"x; filename=y\"; filename*=UTF-8''%E4%B8%AD%E6%96%87.txt"),
        "attachment; note=\"x; filename=y\"; filename=\"download.txt\"; filename*=UTF-8''%E4%B8%AD%E6%96%87.txt"
      );
      assert.equal(
        fetchMod.buildDownloadContentDisposition('inline; note="x; filename=y"', '', '/report.pdf'),
        'attachment; filename="report.pdf"'
      );
      assert.equal(
        fetchMod.isAttachmentContentDisposition('attachment\u00a0; filename="a.html"'),
        false,
        'NBSP after attachment MUST NOT match ASCII OWS attachment disposition'
      );

      // 2. Duplicate Content-Type: [image/png, bogus] and [image/png, */*] -> image/png (NEVER empty/sniffable!),
      //    and [image/png, text/html] + CSP -> text/html so active/CSP checks run and reject!
      const builtPngBogus = fetchMod.buildSafeResponseHeaders(
        [
          { name: 'content-type', value: 'image/png' },
          { name: 'content-type', value: 'bogus' },
        ],
        { stripContentLength: false, swOrigin, backendOrigin }
      );
      assert.equal(builtPngBogus.headers.get('content-type'), 'image/png');
      assert.deepEqual(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/png-bogus`, headers: builtPngBogus.headers },
          swOrigin,
          ''
        ),
        { ok: true, effectiveMime: 'image/png' }
      );

      const builtPngStar = fetchMod.buildSafeResponseHeaders(
        [
          { name: 'content-type', value: 'image/png' },
          { name: 'content-type', value: '*/*' },
        ],
        { stripContentLength: false, swOrigin, backendOrigin }
      );
      assert.equal(builtPngStar.headers.get('content-type'), 'image/png');
      assert.deepEqual(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/png-star`, headers: builtPngStar.headers },
          swOrigin,
          ''
        ),
        { ok: true, effectiveMime: 'image/png' }
      );

      // Bare `*/*` + nosniff MUST fail closed (WHATWG Fetch §4.6 skips `*/*` as non-concrete MIME):
      assert.equal(
        objMod.validateObjectEmbedResponse(
          {
            ok: true,
            type: 'basic',
            url: `${swOrigin}/star-nosniff`,
            headers: new Headers({ 'content-type': '*/*', 'x-content-type-options': 'nosniff' }),
          },
          swOrigin,
          ''
        ).ok,
        false
      );

      // Active SVG with `frame-ancestors 'none'` MUST reject Fail-Closed:
      assert.equal(
        objMod.validateObjectEmbedResponse(
          {
            ok: true,
            type: 'basic',
            url: `${swOrigin}/fa-none.svg`,
            headers: new Headers({
              'content-type': 'image/svg+xml',
              'content-security-policy': "frame-ancestors 'none'",
            }),
          },
          swOrigin,
          ''
        ).ok,
        false
      );

      const builtPngHtmlSandbox = fetchMod.buildSafeResponseHeaders(
        [
          { name: 'content-type', value: 'image/png' },
          { name: 'content-type', value: 'text/html' },
          { name: 'content-security-policy', value: 'sandbox' },
        ],
        { stripContentLength: false, rewriteCsp: true, frameAncestorsOrigin: portalOrigin, swOrigin, backendOrigin }
      );
      assert.equal(builtPngHtmlSandbox.headers.get('content-type'), 'text/html');
      assert.equal(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/png-html`, headers: builtPngHtmlSandbox.headers },
          swOrigin,
          ''
        ).ok,
        false
      );

      // A3-03: Strict Fail-Closed allowlist rejects ALL active non-SVG documents (including plain text/html,
      // application/xhtml+xml, text/xml) so unpatched scripts can NEVER execute in a same-origin blob: <object>!
      const builtPlainHtml = fetchMod.buildSafeResponseHeaders(
        [{ name: 'content-type', value: 'text/html; charset=utf-8' }],
        { stripContentLength: false, rewriteCsp: false, swOrigin, backendOrigin }
      );
      assert.deepEqual(
        objMod.validateObjectEmbedResponse(
          { ok: true, type: 'basic', url: `${swOrigin}/plain.html`, headers: builtPlainHtml.headers },
          swOrigin,
          ''
        ),
        { ok: false }
      );

      // WHATWG Fetch §4.6 header folding & quote-aware parameter parsing:
      // - Unclosed quote swallows subsequent comma/header (matches Chromium: never promotes image/png -> text/html)
      // - `*/*` is ignored across duplicates (`['text/html', '*/*']` -> `'text/html'`)
      // - Per-part quote balance preserves valid params on earlier parts (`text/html; charset=utf-16be, bogus; a="unclosed`)
      // - Quoted `; charset=...` inside another param is never carried over or mistaken for an HTTP charset!
      assert.equal(fetchMod.resolveEffectiveContentType(['image/png; foo="a, text/html']), 'image/png');
      assert.equal(fetchMod.resolveEffectiveContentType(['image/png; foo="unclosed', 'text/html']), 'image/png');
      assert.equal(fetchMod.resolveEffectiveContentType(['text/html; foo="unclosed', 'image/png']), 'text/html');
      assert.equal(fetchMod.resolveEffectiveContentType(['text/plain; a="unclosed', 'text/html']), 'text/plain');
      assert.equal(fetchMod.resolveEffectiveContentType(['text/html', '*/*']), 'text/html');
      assert.equal(fetchMod.resolveEffectiveContentType(['image/png', '*/*']), 'image/png');
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=utf-16be, bogus; a="unclosed']),
        'text/html; charset=utf-16be'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; foo="a; charset=utf-7 ; b"', 'text/html']),
        'text/html'
      );
      assert.equal(
        fetchMod.isInjectableHtmlContentType('text/html; foo="a; charset=utf-16be"'),
        true
      );
      assert.equal(
        fetchMod.hasExplicitHttpCharset('text/html; foo="a; charset=utf-8"'),
        false
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=utf-16be', 'text/html']),
        'text/html; charset=utf-16be'
      );
      assert.equal(
        fetchMod.isInjectableHtmlContentType(
          fetchMod.resolveEffectiveContentType(['text/html; charset=utf-16be', 'text/html']) || ''
        ),
        false
      );

      // Round 4 P1 unified charset latching & text/html canonicalization (/v1-/v12):
      const httpHeadersMod = await loadTsModule('web/src/shared/http_headers.ts');
      const ctVectors = [
        // v1: space after '=' before quoted value must not expose inner '; charset=utf-16be'
        {
          id: 'v1',
          headers: ['text/html; foo= "a; charset=utf-16be; b"'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v2: space after '=' before quoted charset value must extract utf-16be and canonicalize
        {
          id: 'v2',
          headers: ['text/html; charset= "utf-16be"'],
          expectedCt: 'text/html; charset=utf-16be',
          injectable: false,
          explicitCharset: true,
        },
        // v3: quoted empty charset="" latches empty and blocks later charset=utf-16be
        {
          id: 'v3',
          headers: ['text/html; charset=""; charset=utf-16be'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v4: non-empty invalid token charset=a/b latches empty and blocks later charset=utf-16be
        {
          id: 'v4',
          headers: ['text/html; charset=a/b; charset=utf-16be'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v5: second header charset="" clears earlier charset=utf-16be (no inheritance)
        {
          id: 'v5',
          headers: ['text/html; charset=utf-16be', 'text/html; charset=""'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v6: second header charset=a/b clears earlier charset=utf-16be (no inheritance)
        {
          id: 'v6',
          headers: ['text/html; charset=utf-16be', 'text/html; charset=a/b'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v7: third header plain text/html after charset="" must NEVER re-inherit stale utf-16be
        {
          id: 'v7',
          headers: ['text/html; charset=utf-16be', 'text/html; charset=""', 'text/html'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v8: bare unquoted empty charset=; does NOT latch, so later charset=utf-16be wins
        {
          id: 'v8',
          headers: ['text/html; charset=; charset=utf-16be'],
          expectedCt: 'text/html; charset=utf-16be',
          injectable: false,
          explicitCharset: true,
        },
        // v9: escaped quote inside foo="a\"b; charset=utf-16be" stays inside foo; canonical 'text/html'
        {
          id: 'v9',
          headers: ['text/html; foo="a\\"b; charset=utf-16be"'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v10: space before '=' (`charset = utf-16be`) is invalid param name; canonical 'text/html'
        {
          id: 'v10',
          headers: ['text/html; charset = utf-16be'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
        // v11: valid charset before trailing unclosed quote preserves utf-16be
        {
          id: 'v11',
          headers: ['text/html; charset=utf-16be; foo="unclosed'],
          expectedCt: 'text/html; charset=utf-16be',
          injectable: false,
          explicitCharset: true,
        },
        // v12a: unclosed quoted charset still extracts utf-16be
        {
          id: 'v12a',
          headers: ['text/html; charset="utf-16be'],
          expectedCt: 'text/html; charset=utf-16be',
          injectable: false,
          explicitCharset: true,
        },
        // v12b: unclosed quote in earlier param consumes '; charset=utf-16be' to EOF -> 'text/html'
        {
          id: 'v12b',
          headers: ['text/html; foo="unclosed; charset=utf-16be'],
          expectedCt: 'text/html',
          injectable: true,
          explicitCharset: false,
        },
      ];
      for (const tc of ctVectors) {
        const resolved = fetchMod.resolveEffectiveContentType(tc.headers);
        assert.equal(resolved, tc.expectedCt, `${tc.id}: resolveEffectiveContentType mismatch`);
        assert.equal(
          fetchMod.isInjectableHtmlContentType(resolved || ''),
          tc.injectable,
          `${tc.id}: isInjectableHtmlContentType mismatch`
        );
        assert.equal(
          fetchMod.hasExplicitHttpCharset(resolved || ''),
          tc.explicitCharset,
          `${tc.id}: hasExplicitHttpCharset mismatch`
        );
        const parsed = httpHeadersMod.parseEffectiveMime(tc.headers.join(', '));
        assert.equal(parsed.valid, true, `${tc.id}: parseEffectiveMime valid`);
        assert.equal(parsed.essence, 'text/html', `${tc.id}: parseEffectiveMime essence`);
        assert.equal(parsed.normalized, tc.expectedCt, `${tc.id}: parseEffectiveMime normalized`);
      }
      // Unclosed text/html keeps balanced=false in parseEffectiveMime so CSP gate still fires:
      assert.equal(
        httpHeadersMod.parseEffectiveMime('text/html; charset=utf-16be; foo="unclosed').balanced,
        false
      );
      // Non-text/html keeps rawParams and respects charset latching without re-inheriting stale charset:
      assert.equal(
        fetchMod.resolveEffectiveContentType(['multipart/form-data; boundary=abc']),
        'multipart/form-data; boundary=abc'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType([
          'text/plain; charset=utf-16be',
          'text/plain; charset=""',
          'text/plain',
        ]),
        'text/plain'
      );
      assert.equal(
        httpHeadersMod.parseEffectiveMime('text/plain; charset=utf-16be, text/plain; charset="", text/plain')
          .normalized,
        'text/plain'
      );
      assert.equal(
        httpHeadersMod.parseEffectiveMime('text/plain; charset=utf-16be, text/plain; charset=a/b')
          .normalized,
        'text/plain; charset=a/b'
      );
      assert.equal(
        httpHeadersMod.parseEffectiveMime('text/plain; charset=utf-16be, text/plain; charset=')
          .normalized,
        'text/plain; charset=; charset=utf-16be'
      );
      // Escaped backslashes before closing quotes, quoted/unquoted whitespace, NBSP, and
      // non-text/html unbalanced tails MUST honor charset latching consistently:
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; foo="a\\\\"; charset=utf-16be']),
        'text/html; charset=utf-16be'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; foo="a\\\\\\"b; charset=utf-16be"']),
        'text/html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; foo="a\\\\", text/plain']),
        'text/plain'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=" utf-16be "']),
        'text/html; charset=utf-16be'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=utf-16be', 'text/html; charset=" "']),
        'text/html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=   ; charset=utf-16be']),
        'text/html; charset=utf-16be'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=\u00a0"utf-16be"']),
        'text/html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['text/html; charset=utf-16be\u00a0']),
        'text/html'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType([
          'text/plain; charset=utf-16be',
          'text/plain; charset=""; foo="unclosed',
        ]),
        'text/plain'
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType([
          'text/plain; charset=utf-16be',
          'text/plain; charset=utf-8; foo="unclosed',
        ]),
        'text/plain; charset=utf-8'
      );
      assert.equal(
        httpHeadersMod.parseEffectiveMime(
          'text/plain; charset=utf-16be, text/plain; charset=""; foo="unclosed'
        ).normalized,
        'text/plain'
      );
      assert.equal(
        httpHeadersMod.parseEffectiveMime(
          'text/plain; charset=utf-16be, text/plain; charset=utf-8; foo="unclosed'
        ).normalized,
        'text/plain; charset=utf-8'
      );
      // P1 fallback: when lastValid === null, NEVER return values[values.length - 1] verbatim
      // when quotes are unbalanced or combined contains commas (multi-header or comma-bearing invalid value).
      assert.equal(
        fetchMod.resolveEffectiveContentType(['bogus; a="unclosed', 'image/png, text/html']),
        ''
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['*/*; a="unclosed', 'image/png, text/html']),
        ''
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['bogus; a="unclosed', 'text/html; charset= "utf-16be"']),
        ''
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['*/*; a="unclosed', 'text/html; charset= "utf-16be"']),
        ''
      );
      assert.equal(
        fetchMod.resolveEffectiveContentType(['bogus; a="unclosed', 'image/png; b="closed']),
        ''
      );
      assert.equal(fetchMod.resolveEffectiveContentType(['bogus', 'invalid']), '');
      assert.equal(fetchMod.resolveEffectiveContentType(['bogus; a="x, y"']), '');
      assert.equal(fetchMod.resolveEffectiveContentType(['bogus']), 'bogus');
      assert.equal(fetchMod.resolveEffectiveContentType(['*/*']), '*/*');
      assert.equal(fetchMod.resolveEffectiveContentType([]), null);

      // P2/P3: U+00A0 NBSP MUST NOT be split or rewritten into live ASCII 0x20 CSP tokens!
      {
        const nbspTok = fetchMod.rewriteUpstreamCsp("script-src 'none'\u00a0'unsafe-inline'", {
          swOrigin,
        });
        assert.ok(
          nbspTok.policy.includes("'none'\u00a0'unsafe-inline'"),
          `NBSP inside token MUST stay intact, got: ${nbspTok.policy}`
        );
        assert.equal(
          nbspTok.policy.includes(" 'unsafe-inline'"),
          false,
          `NBSP MUST NOT be rewritten into live ASCII-space 'unsafe-inline', got: ${nbspTok.policy}`
        );

        const nbspDir = fetchMod.rewriteUpstreamCsp("default-src 'self'; script-src\u00a0'unsafe-inline'", {
          swOrigin,
        });
        assert.ok(
          nbspDir.policy.includes("script-src\u00a0'unsafe-inline'"),
          `NBSP in unknown directive name MUST stay intact, got: ${nbspDir.policy}`
        );
        assert.equal(
          nbspDir.policy.includes("script-src 'unsafe-inline'"),
          false,
          `NBSP MUST NOT split unknown directive into live script-src 'unsafe-inline', got: ${nbspDir.policy}`
        );

        const nbspObj = fetchMod.rewriteUpstreamCsp("default-src 'self'; object-src 'self'\u00a0blob:", {
          swOrigin,
        });
        assert.ok(
          nbspObj.policy.includes("object-src 'self'\u00a0blob:"),
          `NBSP object-src token MUST stay unsplit, got: ${nbspObj.policy}`
        );
        assert.equal(
          nbspObj.policy.includes(' blob:'),
          false,
          `NBSP-joined object-src MUST NOT trigger blob: synthesis, got: ${nbspObj.policy}`
        );

        assert.equal(fetchMod.hasSandboxCspDirective('sandbox\u00a0allow-scripts'), false);
        assert.deepEqual(fetchMod.analyzeSandboxCsp(['sandbox allow-scripts\u00a0allow-same-origin']), {
          hasSandbox: true,
          blocksSameOriginScripts: true,
          blocksSubframes: false,
        });

        const builtNbspSandbox = fetchMod.buildSafeResponseHeaders(
          [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            {
              name: 'content-security-policy',
              value: "sandbox; frame-ancestors 'self'; script-src\u00a0'unsafe-inline'",
            },
          ],
          { stripContentLength: false, rewriteCsp: true, swOrigin, backendOrigin }
        );
        const cspOut = builtNbspSandbox.headers.get('content-security-policy') || '';
        assert.equal(
          cspOut.includes("script-src 'unsafe-inline'"),
          false,
          `stripFrameAncestorsFromSandboxCsp MUST NOT split NBSP into ASCII space, got: ${cspOut}`
        );
        assert.equal(
          cspOut.includes("script-src\u00c2\u00a0'unsafe-inline'"),
          true,
          `NBSP ByteString MUST be encoded exactly once (no UTF-8 doubling), got: ${cspOut}`
        );
        assert.equal(cspOut.includes('frame-ancestors'), false);

        // Non-sandbox rewrite path MUST also keep valid UTF-8 ByteString 0xC2 0xA0 (never lowercase 0xC2 -> 0xE2!):
        const builtNbspRewrite = fetchMod.buildSafeResponseHeaders(
          [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            {
              name: 'content-security-policy',
              value: "default-src 'none'; script-src\u00a0'unsafe-inline'",
            },
          ],
          { stripContentLength: false, rewriteCsp: true, swOrigin, backendOrigin }
        );
        const nbspRewriteOut = builtNbspRewrite.headers.get('content-security-policy') || '';
        assert.equal(
          nbspRewriteOut.includes("script-src\u00c2\u00a0'unsafe-inline'"),
          true,
          `rewriteUpstreamCsp + sanitizeResponseHeaderValue MUST emit valid UTF-8 ByteString 0xC2 0xA0, got: ${nbspRewriteOut}`
        );
        assert.equal(
          nbspRewriteOut.includes("script-src 'unsafe-inline'"),
          false,
          `NBSP in rewritten CSP MUST NOT become live ASCII space, got: ${nbspRewriteOut}`
        );

        // Pre-sanitization parity: control chars in CSP MUST be sanitized BEFORE analysis/rewriting
        // so \x0c (FF) cannot become ASCII 0x20 and \x0b (VT) cannot smuggle sandbox / frame-ancestors!
        const builtFfCsp = fetchMod.buildSafeResponseHeaders(
          [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            {
              name: 'content-security-policy',
              value: "default-src 'none'; script-src\x0c'unsafe-inline'",
            },
          ],
          { stripContentLength: false, rewriteCsp: true, swOrigin, backendOrigin }
        );
        const ffOut = builtFfCsp.headers.get('content-security-policy') || '';
        assert.equal(
          ffOut.includes("script-src 'unsafe-inline'"),
          false,
          `FF (0x0c) in CSP MUST NOT be promoted to live ASCII space, got: ${ffOut}`
        );
        const builtVtSandbox = fetchMod.buildSafeResponseHeaders(
          [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            { name: 'content-security-policy', value: 'san\x0bdbox' },
          ],
          { stripContentLength: false, rewriteCsp: true, swOrigin, backendOrigin }
        );
        assert.equal(
          builtVtSandbox.preserveFileSandboxCSP,
          true,
          'VT-obfuscated sandbox MUST be detected consistently with sanitized output header'
        );
        const builtVtFa = fetchMod.buildSafeResponseHeaders(
          [
            { name: 'content-type', value: 'text/html; charset=utf-8' },
            {
              name: 'content-security-policy',
              value: "default-src 'self'; frame\x0b-ancestors 'none'",
            },
          ],
          { stripContentLength: false, rewriteCsp: true, swOrigin, backendOrigin }
        );
        assert.equal(
          (builtVtFa.headers.get('content-security-policy') || '').includes('frame-ancestors'),
          false,
          'VT-obfuscated frame-ancestors MUST be stripped consistently with sanitized output header'
        );

        // COEP / COOP RFC 8941 ASCII-only whitespace check (U+00A0 NBSP is NOT whitespace):
        assert.equal(
          fetchMod.parseCoepPolicy(new Headers({ 'cross-origin-embedder-policy': 'require-corp\u00a0' })),
          null
        );
        assert.equal(
          fetchMod.isCoopSameOrigin(new Headers({ 'cross-origin-opener-policy': 'same-origin\u00a0' })),
          false
        );

        // P3: ASCII-only lowercasing for CSP directive names — U+212A (Kelvin sign) MUST NOT fold to ASCII 'k'!
        const kelvinCsp = fetchMod.rewriteUpstreamCsp(
          "default-src 'self'; wor\u212aer-src 'self'; worker-src 'none'; bloc\u212a-all-mixed-content",
          { swOrigin }
        );
        assert.ok(
          kelvinCsp.policy.includes("wor\u212aer-src 'self'"),
          `Kelvin sign in unknown directive name MUST stay un-folded, got: ${kelvinCsp.policy}`
        );
        assert.ok(
          kelvinCsp.policy.includes("worker-src 'none'"),
          `real worker-src 'none' MUST NOT be dropped as duplicate of wor\\u212aer-src, got: ${kelvinCsp.policy}`
        );
        assert.equal(
          kelvinCsp.policy.includes("worker-src 'self'"),
          false,
          `wor\\u212aer-src MUST NOT fold to live worker-src, got: ${kelvinCsp.policy}`
        );
        assert.equal(
          kelvinCsp.policy.includes('block-all-mixed-content'),
          false,
          `bloc\\u212a-all-mixed-content MUST NOT fold to block-all-mixed-content, got: ${kelvinCsp.policy}`
        );
        // Kelvin sign in backendOrigin / frame-ancestors / active-object CSP gate MUST also fail closed:
        const kelvinBackendCsp = fetchMod.rewriteUpstreamCsp("default-src http://wi\u212ai.local", {
          swOrigin,
          backendOrigin: 'http://wiki.local',
        });
        assert.equal(
          kelvinBackendCsp.policy.includes("'self'"),
          false,
          `Kelvin sign in CSP source MUST NOT fold onto backendOrigin 'self', got: ${kelvinBackendCsp.policy}`
        );
        assert.equal(
          objMod.cspRestrictsActiveObjectBlob('bloc\u212a-all-mixed-content'),
          true,
          'cspRestrictsActiveObjectBlob MUST treat bloc\\u212a-all-mixed-content as unknown restrictive directive'
        );
        assert.equal(
          objMod.cspRestrictsActiveObjectBlob('frame-ancestors http://wi\u212ai.local', 'http:', 'http://wiki.local'),
          true,
          'cspRestrictsActiveObjectBlob MUST NOT fold U+212A onto pageOrigin in frame-ancestors'
        );
      }
    }
  }

});
