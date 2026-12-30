import test from 'node:test';
import assert from 'node:assert/strict';
import { loadTsModule } from './_loader.mjs';
import { flushEventLoop, flushMicrotasks, waitForCondition } from './_helpers.mjs';

test('v5.0.4 Round 2 Hardening (Part 2): object_embed_patch Blink runtime, closed & wrapped Shadow DOM lifecycle, Blink fallback-latch orthogonality, #fragment preservation & DOMContentLoaded dedup', async () => {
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


  // --- 2. Full runtime suite (Blink mode: needsParserFallbackClone: true) ---
  const savedLoc = globalThis.location;
  const savedDoc = globalThis.document;
  const savedWin = globalThis.window;
  const savedElem = globalThis.Element;
  const savedObjEl = globalThis.HTMLObjectElement;
  const savedEmbEl = globalThis.HTMLEmbedElement;
  const savedMO = globalThis.MutationObserver;
  const savedErr = console.error;
  console.error = () => {};
  try {
    globalThis.location = new URL(`${swOrigin}/page`);

    let moCallback = null;
    const observedRoots = [];
    let moQueue = [];
    let moScheduled = false;
    let moDisconnected = false;
    const enqueueAttrMo = (el, attrName, attrNamespace) => {
      if (moDisconnected || !moCallback || !el.isConnected) return;
      if (attrName !== 'data' && attrName !== 'src') return;
      moQueue.push({
        type: 'attributes',
        target: el,
        attributeName: attrName,
        attributeNamespace: attrNamespace,
        addedNodes: [],
        removedNodes: [],
      });
      if (!moScheduled) {
        moScheduled = true;
        queueMicrotask(() => {
          moScheduled = false;
          if (moDisconnected || moQueue.length === 0) return;
          const batch = moQueue;
          moQueue = [];
          moCallback(batch);
        });
      }
    };
    globalThis.MutationObserver = class FakeMO {
      constructor(cb) {
        moCallback = cb;
      }
      observe(root) {
        observedRoots.push(root);
      }
      takeRecords() {
        return moQueue.splice(0);
      }
      disconnect() {
        moDisconnected = true;
        moQueue = [];
      }
    };

    class FakeElement {
      constructor(tag) {
        this.tagName = tag.toUpperCase();
        this.isConnected = true;
        this.parentNode = null;
        this._attrs = new Map();
        this._nsAttrs = new Map();
        this._attrList = [];
        this._children = [];
        this.shadowRoot = null;
        this._closedShadow = null;
      }
      get attributes() {
        // Sync any direct test `_attrs.set(...)` entries not yet tracked in `_attrList`:
        for (const [k, v] of this._attrs) {
          const existing = this._attrList.find((a) => a.namespaceURI === null && a.name === k);
          if (existing) existing.value = v;
          else this._attrList.push({ name: k, namespaceURI: null, value: v });
        }
        return this._attrList.filter((a) =>
          a.namespaceURI === null
            ? this._attrs.has(a.name)
            : this._nsAttrs.has(`${a.namespaceURI}|${a.name}`)
        );
      }
      getAttribute(n) {
        const k = n.toLowerCase();
        // Mirror DOM Standard Element.prototype.getAttribute(qualifiedName): matches first
        // attribute with that qualified name regardless of namespace.
        for (const a of this.attributes) {
          if (a.name === k) return a.value;
        }
        if (this._attrs.has(k)) return this._attrs.get(k);
        return null;
      }
      getAttributeNS(ns, n) {
        if (ns === null || ns === undefined || ns === '') {
          return this._attrs.has(String(n)) ? this._attrs.get(String(n)) : null;
        }
        const key = `${ns}|${n}`;
        return this._nsAttrs.has(key) ? this._nsAttrs.get(key) : null;
      }
      getRootNode() {
        let cur = this;
        while (cur.parentNode) cur = cur.parentNode;
        return cur;
      }
      setAttribute(n, v) {
        const k = n.toLowerCase();
        const str = String(v);
        // Mirror DOM Standard: updates first attribute with matching qualified name regardless of namespace.
        const first = this.attributes.find((a) => a.name === k);
        if (first && first.namespaceURI !== null) {
          first.value = str;
          this._nsAttrs.set(`${first.namespaceURI}|${first.name}`, str);
          enqueueAttrMo(this, first.name, first.namespaceURI);
          return;
        }
        this._attrs.set(k, str);
        if (first) first.value = str;
        else this._attrList.push({ name: k, namespaceURI: null, value: str });
        enqueueAttrMo(this, k, null);
      }
      removeAttribute(n) {
        const k = n.toLowerCase();
        const idx = this._attrList.findIndex((a) => a.name === k);
        if (idx >= 0) {
          const [removed] = this._attrList.splice(idx, 1);
          if (removed.namespaceURI === null) {
            this._attrs.delete(removed.name);
          } else {
            this._nsAttrs.delete(`${removed.namespaceURI}|${removed.name}`);
          }
          enqueueAttrMo(this, removed.name, removed.namespaceURI);
          return;
        }
        if (this._attrs.delete(k)) {
          enqueueAttrMo(this, k, null);
        }
      }
      setAttributeNS(ns, n, v) {
        const name = String(n);
        const str = String(v);
        if (ns === null || ns === undefined || ns === '') {
          this._attrs.set(name, str);
          const existing = this._attrList.find((a) => a.namespaceURI === null && a.name === name);
          if (existing) existing.value = str;
          else this._attrList.push({ name, namespaceURI: null, value: str });
          enqueueAttrMo(this, name, null);
        } else {
          const nsStr = String(ns);
          this._nsAttrs.set(`${nsStr}|${name}`, str);
          const existing = this._attrList.find((a) => a.namespaceURI === nsStr && a.name === name);
          if (existing) existing.value = str;
          else this._attrList.push({ name, namespaceURI: nsStr, value: str });
          enqueueAttrMo(this, name, nsStr);
        }
      }
      removeAttributeNS(ns, n) {
        const name = String(n);
        if (ns === null || ns === undefined || ns === '') {
          const had = this._attrs.delete(name);
          const idx = this._attrList.findIndex((a) => a.namespaceURI === null && a.name === name);
          if (idx >= 0) this._attrList.splice(idx, 1);
          if (had || idx >= 0) enqueueAttrMo(this, name, null);
        } else {
          const nsStr = String(ns);
          const had = this._nsAttrs.delete(`${nsStr}|${name}`);
          const idx = this._attrList.findIndex((a) => a.namespaceURI === nsStr && a.name === name);
          if (idx >= 0) this._attrList.splice(idx, 1);
          if (had || idx >= 0) enqueueAttrMo(this, name, nsStr);
        }
      }
      appendChild(child) {
        child.parentNode = this;
        this._children.push(child);
        return child;
      }
      replaceChild(next, prev) {
        const idx = this._children.indexOf(prev);
        if (idx >= 0) this._children[idx] = next;
        next.parentNode = this;
        next.isConnected = prev.isConnected;
        prev.isConnected = false;
        prev._replacedBy = next;
        return prev;
      }
      cloneNode() {
        const c = new this.constructor();
        for (const a of this.attributes) {
          c._attrList.push({ name: a.name, namespaceURI: a.namespaceURI, value: a.value });
          if (a.namespaceURI === null) c._attrs.set(a.name, a.value);
          else c._nsAttrs.set(`${a.namespaceURI}|${a.name}`, a.value);
        }
        return c;
      }
      querySelectorAll(sel) {
        const out = [];
        const walk = (n) => {
          for (const ch of n._children || []) {
            if (sel.includes('object') && (ch.tagName === 'OBJECT' || ch.tagName === 'EMBED')) out.push(ch);
            walk(ch);
          }
        };
        walk(this);
        return out;
      }
      attachShadow(init = { mode: 'open' }) {
        const host = this;
        const sr = {
          host,
          mode: init.mode || 'open',
          _children: [],
          appendChild(child) {
            child.parentNode = sr;
            sr._children.push(child);
            return child;
          },
          replaceChild(next, prev) {
            const idx = sr._children.indexOf(prev);
            if (idx >= 0) sr._children[idx] = next;
            next.parentNode = sr;
            next.isConnected = prev.isConnected;
            prev.isConnected = false;
            prev._replacedBy = next;
            return prev;
          },
          querySelectorAll(sel) {
            const out = [];
            const walk = (n) => {
              for (const ch of n._children || []) {
                if (sel.includes('object') && (ch.tagName === 'OBJECT' || ch.tagName === 'EMBED')) out.push(ch);
                walk(ch);
              }
            };
            walk(sr);
            return out;
          },
        };
        if (init.mode === 'closed') {
          this.shadowRoot = null;
          this._closedShadow = sr;
        } else {
          this.shadowRoot = sr;
        }
        return sr;
      }
    }
    class FakeObjectElement extends FakeElement {
      constructor() {
        super('object');
      }
      get data() {
        return this.getAttributeNS(null, 'data') || '';
      }
      set data(v) {
        this.setAttributeNS(null, 'data', v);
      }
    }
    class FakeEmbedElement extends FakeElement {
      constructor() {
        super('embed');
      }
      get src() {
        return this.getAttributeNS(null, 'src') || '';
      }
      set src(v) {
        this.setAttributeNS(null, 'src', v);
      }
    }
    globalThis.Element = FakeElement;
    globalThis.HTMLObjectElement = FakeObjectElement;
    globalThis.HTMLEmbedElement = FakeEmbedElement;

    const docListeners = {};
    const winListeners = {};
    globalThis.window = {
      addEventListener(ev, fn) {
        (winListeners[ev] ||= []).push(fn);
      },
      removeEventListener() {},
    };
    const rootBody = new FakeElement('body');
    const parser404AtLoad = new FakeObjectElement();
    parser404AtLoad._attrs.set('data', '/parser-404.svg');
    rootBody.appendChild(parser404AtLoad);

    globalThis.document = {
      baseURI: `${swOrigin}/page`,
      readyState: 'loading',
      documentElement: rootBody,
      querySelectorAll(sel) {
        return rootBody.querySelectorAll(sel);
      },
      addEventListener(ev, fn) {
        (docListeners[ev] ||= []).push(fn);
      },
      removeEventListener(ev, fn) {
        if (docListeners[ev]) docListeners[ev] = docListeners[ev].filter((f) => f !== fn);
      },
    };

    const fetchCalls = [];
    const cancelledBodies = [];
    const createdBlobs = [];
    const revokedUrls = [];
    let blobSeq = 0;
    let releaseDeferredKa = null;
    let pendingSlowRace = null;

    const mkCancelTrackedResp = (url, bodyText, headersObj, opts = {}) => {
      const stream = new ReadableStream({
        start(c) {
          c.enqueue(new TextEncoder().encode(bodyText));
          c.close();
        },
        cancel() {
          cancelledBodies.push(url);
        },
      });
      const resp = new Response(stream, { status: opts.status ?? 200, headers: headersObj });
      if (opts.url !== undefined) {
        Object.defineProperty(resp, 'url', { value: opts.url });
      }
      if (opts.type !== undefined) {
        Object.defineProperty(resp, 'type', { value: opts.type });
      }
      return resp;
    };

    const handle = objMod.installObjectEmbedPatch(cfg, {
      needsParserFallbackClone: true, // Blink engine mode
      maxBytes: 4096,
      maxTotalBytes: 32768,
      fetchImpl: async (url, init) => {
        const u = String(url);
        fetchCalls.push({ url: u, mode: init?.mode, credentials: init?.credentials });

        // Simulate Fetch spec `mode: 'same-origin'` redirect enforcement:
        if (u.endsWith('/redir-cross.svg')) {
          if (init?.mode === 'same-origin') {
            throw new TypeError('Failed to fetch: cross-origin redirect rejected under mode same-origin');
          }
          return mkCancelTrackedResp(u, '<svg id="evil"/>', { 'content-type': 'image/svg+xml' }, { url: 'https://evil.example/evil.svg', type: 'cors' });
        }
        if (u.endsWith('/redir-same.svg')) {
          return mkCancelTrackedResp(u, '<svg id="same-redir"/>', { 'content-type': 'image/svg+xml' }, { url: `${swOrigin}/final.svg`, type: 'basic' });
        }
        if (u.endsWith('/redir-internal.svg')) {
          return mkCancelTrackedResp(u, 'console.log(1)', { 'content-type': 'text/javascript' }, { url: `${swOrigin}/__p2p_gw__/boot.js`, type: 'basic' });
        }
        if (u.endsWith('/csp-sandbox.svg')) {
          return mkCancelTrackedResp(u, '<svg><script>alert(1)</script></svg>', {
            'content-type': 'image/svg+xml',
            'content-security-policy': 'sandbox',
          });
        }
        if (u.endsWith('/csp-default-none.svg')) {
          return mkCancelTrackedResp(u, '<svg/>', {
            'content-type': 'image/svg+xml',
            'content-security-policy': "default-src 'none'",
          });
        }
        if (u.endsWith('/csp-script-none.svg')) {
          return mkCancelTrackedResp(u, '<svg/>', {
            'content-type': 'image/svg+xml',
            'content-security-policy': "default-src 'self'; script-src 'none'",
          });
        }
        if (u.endsWith('/csp-strict-dynamic.svg')) {
          return mkCancelTrackedResp(u, '<svg/>', {
            'content-type': 'image/svg+xml',
            'content-security-policy': "script-src 'self' 'strict-dynamic' 'nonce-r2nonce'",
          });
        }
        if (u.endsWith('/atom-sandbox.xml')) {
          return mkCancelTrackedResp(u, '<feed xmlns="http://www.w3.org/2005/Atom"/>', {
            'content-type': 'application/atom+xml',
            'content-security-policy': 'sandbox allow-same-origin',
          });
        }
        if (u.endsWith('/csp-default-self.svg')) {
          return mkCancelTrackedResp(u, '<svg id="self-reject"/>', {
            'content-type': 'image/svg+xml',
            'content-security-policy': "default-src 'self'",
          });
        }
        if (u.endsWith('/csp-script-self.html')) {
          return mkCancelTrackedResp(u, '<html><script>1</script></html>', {
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': "script-src 'self'",
          });
        }
        if (u.endsWith('/csp-script-unsafe-inline.html')) {
          return mkCancelTrackedResp(u, '<html><script>eval(1)</script></html>', {
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': "script-src 'self' 'unsafe-inline'",
          });
        }
        if (u.endsWith('/csp-script-attr-self.html')) {
          return mkCancelTrackedResp(u, '<html><img onerror="1"></html>', {
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': "script-src-attr 'self'",
          });
        }
        if (u.endsWith('/csp-trusted-types.html')) {
          return mkCancelTrackedResp(u, '<html><script>1</script></html>', {
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': "require-trusted-types-for 'script'",
          });
        }
        if (u.endsWith('/xsl-sandbox.xsl')) {
          return mkCancelTrackedResp(u, '<xsl:stylesheet/>', {
            'content-type': 'text/xsl; charset=utf-8',
            'content-security-policy': 'sandbox',
          });
        }
        if (u.endsWith('/empty-ct-xsl-sandbox')) {
          return mkCancelTrackedResp(u, '<xsl:stylesheet/>', {
            'content-security-policy': 'sandbox',
          });
        }
        if (u.endsWith('/html-gw-csp.html')) {
          return mkCancelTrackedResp(u, '<!doctype html><html><body>ok</body></html>', {
            'content-type': 'text/html; charset=utf-8',
            'content-security-policy': `frame-ancestors 'self' ${portalOrigin}; object-src blob: data:`,
          });
        }
        if (u.endsWith('/attach.svg')) {
          return mkCancelTrackedResp(u, '<svg/>', {
            'content-type': 'image/svg+xml',
            'content-disposition': 'attachment; filename="x.svg"',
          });
        }
        if (u.endsWith('/nosniff-no-ct')) {
          return mkCancelTrackedResp(u, '<svg/>', {
            'x-content-type-options': 'NOSNIFF',
          });
        }
        if (u.endsWith('/empty-ct-no-nosniff')) {
          return mkCancelTrackedResp(u, '<svg/>', {});
        }
        if (u.endsWith('/parser-404.svg')) {
          return mkCancelTrackedResp(u, 'not found', { 'content-type': 'text/plain' }, { status: 404 });
        }
        if (u.endsWith('/deferred-ka.svg')) {
          return new Promise((resolve) => {
            releaseDeferredKa = () =>
              resolve(mkCancelTrackedResp(u, '<svg id="ka"/>', { 'content-type': 'image/svg+xml' }, { url: u, type: 'basic' }));
          });
        }
        if (u.endsWith('/slow-race.svg')) {
          return new Promise((resolve, reject) => {
            pendingSlowRace = {
              signal: init?.signal,
              resolve: () =>
                resolve(
                  mkCancelTrackedResp(
                    u,
                    '<svg id="stale-race-old"/>',
                    { 'content-type': 'image/svg+xml' },
                    { url: u, type: 'basic' }
                  )
                ),
              reject: (err) => reject(err ?? new TypeError('simulated network failure')),
            };
          });
        }
        if (u.endsWith('/sprite.svg') || u.endsWith('/good.svg') || u.endsWith('/shadow.svg')) {
          return mkCancelTrackedResp(u, '<svg id="ok"/>', { 'content-type': 'image/svg+xml' }, { url: u, type: 'basic' });
        }
        if (u.endsWith('/doc.pdf')) {
          return mkCancelTrackedResp(u, '%PDF-1.7', { 'content-type': 'application/pdf' }, { url: u, type: 'basic' });
        }
        return mkCancelTrackedResp(u, 'not found', { 'content-type': 'text/plain' }, { status: 404 });
      },
      createObjectURL: (blob) => {
        const u = `blob:${swOrigin}/r2-${++blobSeq}`;
        createdBlobs.push({ url: u, type: blob.type, size: blob.size });
        return u;
      },
      revokeObjectURL: (u) => {
        revokedUrls.push(u);
      },
    });

    await flush();

    // 2A. No duplicate DOMContentLoaded 404 re-fetch for unchanged parser-inserted <object>!
    assert.equal(
      fetchCalls.filter((c) => c.url.endsWith('/parser-404.svg')).length,
      1,
      'initial scan must fetch parser-404.svg once'
    );
    assert.equal(fetchCalls[0].mode, 'same-origin', 'fetchImpl MUST receive mode: same-origin');
    assert.equal(fetchCalls[0].credentials, 'same-origin', 'fetchImpl MUST receive credentials: same-origin');
    globalThis.document.readyState = 'interactive';
    for (const fn of docListeners.DOMContentLoaded || []) fn();
    await flush();
    assert.equal(
      fetchCalls.filter((c) => c.url.endsWith('/parser-404.svg')).length,
      1,
      'DOMContentLoaded MUST NOT re-fetch already-failed unchanged parser <object>'
    );

    // 2B. Blink P2-3A: Parser-404 -> JS recovery (`parser404AtLoad.data = '/good.svg'`) MUST NOT install placeholder
    //     and MUST still clone/replace the Blink fallback-latched node on success!
    const blobsBeforeRecovery = createdBlobs.length;
    parser404AtLoad.data = '/good.svg';
    assert.equal(
      parser404AtLoad.getAttribute('data'),
      '/parser-404.svg',
      'P2-3A: Blink fallback-latched parser <object> must NOT install placeholder blob before recovery'
    );
    await flush();
    assert.ok(
      parser404AtLoad._replacedBy instanceof FakeObjectElement,
      'P2-3A: Blink parser-404 -> JS recovery MUST clone/replace the latched <object> node'
    );
    const recoveredClone = parser404AtLoad._replacedBy;
    const recoveredBlob = recoveredClone.getAttribute('data');
    assert.ok(recoveredBlob && recoveredBlob.startsWith(`blob:${swOrigin}/`), 'P2-3A: cloned node carries resolved blob:');
    assert.equal(createdBlobs.length - blobsBeforeRecovery, 1, 'P2-3A: no placeholder blob created for latched parser <object>');
    assert.equal(handle.getActiveBlobCount(), 1);
    // Disconnecting the live clone (not the stale original) MUST revoke its blob cleanly!
    recoveredClone.isConnected = false;
    moCallback([{ type: 'childList', addedNodes: [], removedNodes: [recoveredClone] }]);
    await flush();
    assert.ok(revokedUrls.includes(recoveredBlob), 'P2-3A: removing cloned liveEl MUST revoke its blob');
    assert.equal(handle.getActiveBlobCount(), 0);

    // 2C. Blink P2-3B: JS-created `<object>` across `<KeepAlive>` detach/re-attach MUST preserve element identity (NO clone)!
    const jsObj = new FakeObjectElement();
    rootBody.appendChild(jsObj);
    jsObj.data = '/good.svg';
    await flush();
    assert.equal(jsObj._replacedBy, undefined, 'P2-3B: initial JS-created <object> updates in-place');
    const keepBlob1 = jsObj.getAttribute('data');
    assert.ok(keepBlob1 && keepBlob1.startsWith(`blob:${swOrigin}/`));
    jsObj.isConnected = false;
    moCallback([{ type: 'childList', addedNodes: [], removedNodes: [jsObj] }]);
    await flush();
    assert.ok(revokedUrls.includes(keepBlob1), 'P2-3B: KeepAlive detach revokes blob');
    assert.equal(jsObj.getAttribute('data'), null, 'P2-3B: KeepAlive detach clears dead blob attr');
    jsObj.isConnected = true;
    moCallback([{ type: 'childList', addedNodes: [jsObj], removedNodes: [] }]);
    await flush();
    assert.equal(
      jsObj._replacedBy,
      undefined,
      'P2-3B: Blink JS-created <object> re-attached via KeepAlive MUST preserve identity (no clone/replace)'
    );
    const keepBlob2 = jsObj.getAttribute('data');
    assert.ok(keepBlob2 && keepBlob2.startsWith(`blob:${swOrigin}/`) && keepBlob2 !== keepBlob1);
    jsObj.isConnected = false;
    moCallback([{ type: 'childList', addedNodes: [], removedNodes: [jsObj] }]);
    await flush();
    assert.ok(revokedUrls.includes(keepBlob2));

    // 2D. Fail-Closed response validation matrix (every rejected response cancels body & clears element, zero blobs leaked)
    const negativeCases = [
      { path: '/redir-cross.svg', type: 'image/svg+xml', expectCancel: false },
      { path: '/redir-internal.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/csp-sandbox.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/csp-default-none.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/csp-default-self.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/csp-script-self.html', type: 'text/html', expectCancel: true },
      { path: '/csp-script-unsafe-inline.html', type: 'text/html', expectCancel: true },
      { path: '/csp-script-attr-self.html', type: 'text/html', expectCancel: true },
      { path: '/csp-trusted-types.html', type: 'text/html', expectCancel: true },
      { path: '/csp-script-none.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/csp-strict-dynamic.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/atom-sandbox.xml', type: 'application/atom+xml', expectCancel: true },
      { path: '/xsl-sandbox.xsl', type: 'text/xsl', expectCancel: true },
      { path: '/empty-ct-xsl-sandbox', type: 'text/xsl', expectCancel: true },
      { path: '/attach.svg', type: 'image/svg+xml', expectCancel: true },
      { path: '/nosniff-no-ct', type: 'application/pdf', expectCancel: true },
    ];
    for (const tc of negativeCases) {
      const el = new FakeObjectElement();
      el._attrs.set('type', tc.type);
      rootBody.appendChild(el);
      const blobsBefore = createdBlobs.length;
      el.data = tc.path;
      await flush();
      assert.equal(
        el.getAttribute('data'),
        null,
        `Fail-Closed rejection for ${tc.path} MUST clear element data attribute`
      );
      assert.equal(
        handle.getActiveBlobCount(),
        0,
        `Fail-Closed rejection for ${tc.path} MUST NOT leave any active blob`
      );
      if (tc.expectCancel) {
        assert.ok(
          cancelledBodies.some((u) => u.endsWith(tc.path)),
          `Fail-Closed rejection for ${tc.path} MUST cancel response body`
        );
      }
      // Note: shared placeholder may be created once on first JS-created <object>, never a response blob!
      const newNonPlaceholderBlobs = createdBlobs.slice(blobsBefore).filter((b) => b.size !== 41);
      assert.equal(newNonPlaceholderBlobs.length, 0, `${tc.path} MUST NOT allocate a response Blob`);
    }

    // 2E. Positive controls: same-origin 302, gateway-only HTML CSP (`frame-ancestors ...; object-src blob: data:`), and missing Content-Type without nosniff (never adopts active fallbackType!)
    {
      const sameRedirEl = new FakeObjectElement();
      rootBody.appendChild(sameRedirEl);
      sameRedirEl.data = '/redir-same.svg';
      await flush();
      assert.ok(
        sameRedirEl.getAttribute('data')?.startsWith(`blob:${swOrigin}/`),
        'Same-origin 302 SVG MUST still render via blob:'
      );
      const bRedir = sameRedirEl.getAttribute('data');
      sameRedirEl.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [sameRedirEl] }]);
      await flush();
      assert.ok(revokedUrls.includes(bRedir));

      // A3-03: Strict Fail-Closed allowlist rejects BOTH active text/html (even with gateway-only CSP)
      // AND missing Content-Type (blocking MIME sniffing into active HTML/script), cancelling bodies!
      const gwHtmlCspEl = new FakeObjectElement();
      rootBody.appendChild(gwHtmlCspEl);
      gwHtmlCspEl.data = '/html-gw-csp.html';
      await flush();
      assert.equal(
        gwHtmlCspEl.getAttribute('data'),
        null,
        'A3-03: active text/html MUST be rejected Fail-Closed in <object> (never rendered via blob:)'
      );
      assert.ok(cancelledBodies.some((u) => u.endsWith('/html-gw-csp.html')));

      const emptyCtEl = new FakeObjectElement();
      emptyCtEl._attrs.set('type', 'text/html');
      rootBody.appendChild(emptyCtEl);
      emptyCtEl.data = '/empty-ct-no-nosniff';
      await flush();
      assert.equal(
        emptyCtEl.getAttribute('data'),
        null,
        'A3-03: missing Content-Type MUST be rejected Fail-Closed in <object> (no MIME sniffing)'
      );
      assert.ok(cancelledBodies.some((u) => u.endsWith('/empty-ct-no-nosniff')));
    }

    // 2F. Shadow DOM resource lifecycle:
    //     (i) closed ShadowRoot removal revokes inner blob!
    //     (ii) wrapped open ShadowRoot removal revokes inner blob!
    //     (iii) detached-then-wrapped ShadowRoot insertion scans & renders inner <object>!
    //     (iv) synchronous DOM move preserves blob without revoking!
    {
      // (i) Closed ShadowRoot removal:
      const closedHost = new FakeElement('div');
      rootBody.appendChild(closedHost);
      const closedSr = closedHost.attachShadow({ mode: 'closed' });
      assert.equal(closedHost.shadowRoot, null, 'closed ShadowRoot must not expose host.shadowRoot');
      assert.ok(observedRoots.includes(closedSr), 'closed ShadowRoot must be observed');
      const closedObj = new FakeObjectElement();
      closedObj._attrs.set('data', '/shadow.svg');
      closedSr.appendChild(closedObj);
      await flush();
      const liveClosedObj = closedObj._replacedBy || closedObj;
      const closedBlob = liveClosedObj.getAttribute('data');
      assert.ok(closedBlob?.startsWith(`blob:${swOrigin}/`), 'closed ShadowRoot <object> must load blob');
      // Remove host from light DOM (MO sees removedNodes: [closedHost], closedHost.shadowRoot === null)
      liveClosedObj.isConnected = false;
      closedHost.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [closedHost] }]);
      await flush();
      assert.ok(revokedUrls.includes(closedBlob), 'removing closed ShadowRoot host MUST revoke inner <object> blob');
      assert.equal(handle.getActiveBlobCount(), 0);

      // (ii) Wrapped open ShadowRoot removal:
      const wrapper = new FakeElement('section');
      const openHost = new FakeElement('div');
      wrapper.appendChild(openHost);
      rootBody.appendChild(wrapper);
      const openSr = openHost.attachShadow({ mode: 'open' });
      const openObj = new FakeObjectElement();
      openObj._attrs.set('data', '/shadow.svg');
      openSr.appendChild(openObj);
      await flush();
      const liveOpenObj = openObj._replacedBy || openObj;
      const openBlob = liveOpenObj.getAttribute('data');
      assert.ok(openBlob?.startsWith(`blob:${swOrigin}/`));
      // Synchronous move check: remove wrapper & keep liveOpenObj.isConnected = true -> MUST NOT revoke!
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [wrapper] }]);
      await flush();
      assert.equal(revokedUrls.includes(openBlob), false, 'synchronous DOM move MUST preserve active blob');
      // Actual removal of outer wrapper (wrapper.shadowRoot === null):
      liveOpenObj.isConnected = false;
      openHost.isConnected = false;
      wrapper.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [wrapper] }]);
      await flush();
      assert.ok(revokedUrls.includes(openBlob), 'removing outer wrapper around open ShadowRoot host MUST revoke inner blob');
      assert.equal(handle.getActiveBlobCount(), 0);

      // (iii) Detached-then-wrapped ShadowRoot insertion (after microtasks already flushed!):
      const lateWrapper = new FakeElement('div');
      lateWrapper.isConnected = false;
      const lateHost = new FakeElement('div');
      lateHost.isConnected = false;
      const lateSr = lateHost.attachShadow({ mode: 'closed' });
      const lateObj = new FakeObjectElement();
      lateObj.isConnected = false;
      lateObj._attrs.set('data', '/shadow.svg');
      lateSr.appendChild(lateObj);
      lateWrapper.appendChild(lateHost);
      await flush(); // attachShadow microtask already ran while disconnected!
      assert.equal(lateObj.getAttribute('data'), '/shadow.svg', 'detached ShadowRoot must not fetch before connecting');

      // Now attach outer wrapper to document.body:
      lateWrapper.isConnected = true;
      lateHost.isConnected = true;
      lateObj.isConnected = true;
      rootBody.appendChild(lateWrapper);
      moCallback([{ type: 'childList', addedNodes: [lateWrapper], removedNodes: [] }]);
      await flush();
      const liveLateObj = lateObj._replacedBy || lateObj;
      const lateBlob = liveLateObj.getAttribute('data');
      assert.ok(
        lateBlob?.startsWith(`blob:${swOrigin}/`),
        `detached-then-wrapped closed ShadowRoot insertion MUST scan & load <object>, got: ${lateBlob}`
      );
      liveLateObj.isConnected = false;
      lateHost.isConnected = false;
      lateWrapper.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [lateWrapper] }]);
      await flush();
      assert.ok(revokedUrls.includes(lateBlob), 'detaching late-connected wrapped ShadowRoot MUST revoke inner blob');
      assert.equal(handle.getActiveBlobCount(), 0);
    }

    // 2G. URL #fragment preservation on <object> (#icon) and <embed> (#page=2), with bare URL revoked!
    {
      const fragObj = new FakeObjectElement();
      rootBody.appendChild(fragObj);
      fragObj.data = '/sprite.svg#icon';
      await flush();
      const fragVal = fragObj.getAttribute('data');
      assert.ok(
        fragVal && fragVal.startsWith(`blob:${swOrigin}/`) && fragVal.endsWith('#icon'),
        `<object data="/sprite.svg#icon"> MUST preserve #icon fragment on blob: attr, got: ${fragVal}`
      );
      const bareFragUrl = fragVal.slice(0, fragVal.indexOf('#'));
      // Changing fragment #icon -> #icon2 updates blob attr and revokes bare previous URL:
      fragObj.data = '/sprite.svg#icon2';
      await flush();
      const fragVal2 = fragObj.getAttribute('data');
      assert.ok(fragVal2 && fragVal2.endsWith('#icon2'));
      assert.ok(revokedUrls.includes(bareFragUrl), 'revokeObjectURL MUST receive bare blob: URL without #fragment');
      assert.equal(revokedUrls.includes(fragVal), false, 'revokeObjectURL MUST NOT receive #fragment suffix');
      const bareFragUrl2 = fragVal2.slice(0, fragVal2.indexOf('#'));

      const fragEmb = new FakeEmbedElement();
      rootBody.appendChild(fragEmb);
      fragEmb.src = '/doc.pdf#page=2';
      await flush();
      const embVal = fragEmb.getAttribute('src');
      assert.ok(
        embVal && embVal.startsWith(`blob:${swOrigin}/`) && embVal.endsWith('#page=2'),
        `<embed src="/doc.pdf#page=2"> MUST preserve #page=2 fragment on blob: attr, got: ${embVal}`
      );
      const bareEmbUrl = embVal.slice(0, embVal.indexOf('#'));

      // Re-setting same appliedAttrVal with fragment, bare blobUrl, or new fragment on own blob MUST NOT revoke active blob!
      fragObj.data = fragVal2;
      await flush();
      assert.equal(revokedUrls.includes(bareFragUrl2), false, 're-setting identical blob:...#frag must not revoke');
      fragObj.data = bareFragUrl2;
      moCallback([{ type: 'attributes', target: fragObj, attributeName: 'data', addedNodes: [], removedNodes: [] }]);
      await flush();
      assert.equal(revokedUrls.includes(bareFragUrl2), false, 're-setting bare own blob URL + MO attribute record must not revoke');
      fragObj.data = `${bareFragUrl2}#icon3`;
      moCallback([{ type: 'attributes', target: fragObj, attributeName: 'data', addedNodes: [], removedNodes: [] }]);
      await flush();
      assert.equal(revokedUrls.includes(bareFragUrl2), false, 'updating #fragment on own active blob URL must not revoke');

      // 2H. Blink synchronous inline-script mutation of parser <object> BEFORE handleElement runs MUST still latch & clone!
      const syncParserObj = new FakeObjectElement();
      syncParserObj._attrs.set('data', '/parser-404.svg');
      rootBody.appendChild(syncParserObj); // NOTE: scan/MO has NOT visited syncParserObj yet!
      syncParserObj.data = '/good.svg';
      assert.equal(
        syncParserObj.getAttribute('data'),
        '/parser-404.svg',
        'sync inline-script mutation on connected parser <object> must latch blinkFallbackLatched and skip placeholder'
      );
      await flush();
      assert.ok(
        syncParserObj._replacedBy instanceof FakeObjectElement,
        'sync inline-script mutation on parser <object> MUST clone/replace on Blink'
      );
      const syncClone = syncParserObj._replacedBy;
      const syncBlob = syncClone.getAttribute('data');
      assert.ok(syncBlob && syncBlob.startsWith(`blob:${swOrigin}/`));
      syncClone.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [syncClone] }]);
      await flush();
      assert.ok(revokedUrls.includes(syncBlob));

      // 2I. Closed ShadowRoot attached while connected, later detached with no active blob, mutated while detached, then re-attached!
      const reHost = new FakeElement('div');
      rootBody.appendChild(reHost);
      const reSr = reHost.attachShadow({ mode: 'closed' });
      await flush();
      reHost.isConnected = false; // detached while empty (no active blob -> detachEntry does not run)
      const reObj = new FakeObjectElement();
      reObj.isConnected = false;
      reObj._attrs.set('data', '/shadow.svg');
      reSr.appendChild(reObj);
      moCallback([{ type: 'childList', addedNodes: [reObj], removedNodes: [] }]);
      await flush();
      assert.equal(reObj.getAttribute('data'), '/shadow.svg', 'detached closed SR object must wait until host reconnects');
      reHost.isConnected = true;
      reObj.isConnected = true;
      moCallback([{ type: 'childList', addedNodes: [reHost], removedNodes: [] }]);
      await flush();
      const liveReObj = reObj._replacedBy || reObj;
      const reBlob = liveReObj.getAttribute('data');
      assert.ok(reBlob && reBlob.startsWith(`blob:${swOrigin}/`), 're-attaching detached-mutated closed ShadowRoot MUST load inner <object>');
      liveReObj.isConnected = false;
      reHost.isConnected = false;
      moCallback([{ type: 'childList', addedNodes: [], removedNodes: [reHost] }]);
      await flush();
      assert.ok(revokedUrls.includes(reBlob));

      // 2J. Mid-initial-fetch disconnect resolving BEFORE disconnect sweep MUST preserve pendingUrl for KeepAlive re-attach!
      const raceObj = new FakeObjectElement();
      rootBody.appendChild(raceObj);
      raceObj.data = '/deferred-ka.svg';
      const racePlaceholder = raceObj.getAttribute('data');
      assert.ok(racePlaceholder && racePlaceholder.startsWith(`blob:${swOrigin}/`));
      // Disconnect synchronously and resolve fetch BEFORE any disconnect sweep runs!
      raceObj.isConnected = false;
      releaseDeferredKa?.();
      releaseDeferredKa = null;
      await flush();
      assert.equal(handle.getActiveBlobCount(), 2, 'disconnected mid-fetch object must not leak a live blob');
      // Now re-attach via KeepAlive -> MUST resume fetching /deferred-ka.svg instead of sticking on placeholder!
      raceObj.isConnected = true;
      const nextFetchPromise = new Promise((resolve) => {
        const poll = () => {
          if (releaseDeferredKa) resolve();
          else setImmediate(poll);
        };
        poll();
      });
      moCallback([{ type: 'childList', addedNodes: [raceObj], removedNodes: [] }]);
      await nextFetchPromise;
      releaseDeferredKa?.();
      releaseDeferredKa = null;
      await flush();
      const resumedBlob = raceObj.getAttribute('data');
      assert.ok(
        resumedBlob && resumedBlob.startsWith(`blob:${swOrigin}/`) && resumedBlob !== racePlaceholder,
        `KeepAlive re-attach after mid-initial-fetch disconnect MUST resume fetch, got: ${resumedBlob}`
      );

      // 2K. Round 3 P3 Polish checks:
      //     (i) Report-only SPV (`disposition: 'report'`) MUST NOT trigger objectBlobBlockedByCsp.
      //     (ii) Re-assigning element's own active blob URL while a newer fetch is in flight MUST abort
      //          the newer fetch so it cannot overwrite or revoke the reverted blob.
      //     (iii) `setAttributeNS`-style MO attribute mutation MUST NOT be shadowed by stale `pendingUrl`.
      //     (iv) Same-turn external -> empty -> same-origin write MUST latch `blinkFallbackLatched` & clone on Blink.
      {
        // (i) Report-only SPV ignored:
        for (const fn of docListeners.securitypolicyviolation || []) {
          fn({
            disposition: 'report',
            effectiveDirective: 'object-src',
            originalPolicy: "object-src 'none'",
            blockedURI: 'blob',
          });
        }
        const postReportObj = new FakeObjectElement();
        rootBody.appendChild(postReportObj);
        postReportObj.data = '/good.svg';
        await flush();
        const postReportBlob = postReportObj.getAttribute('data');
        assert.ok(
          postReportBlob && postReportBlob.startsWith(`blob:${swOrigin}/`),
          'Report-only SPV must NOT disable object_embed_patch'
        );

        // (ii) Re-assigning own active blob while newer fetch is in flight aborts superseded fetch:
        postReportObj.data = '/deferred-ka.svg';
        await new Promise((r) => setImmediate(r));
        assert.ok(releaseDeferredKa, 'deferred fetch should be in flight');
        postReportObj.data = postReportBlob; // revert to own active blob!
        const releaseSuperseded = releaseDeferredKa;
        releaseDeferredKa = null;
        releaseSuperseded();
        await flush();
        assert.equal(
          postReportObj.getAttribute('data'),
          postReportBlob,
          'superseded in-flight fetch MUST NOT overwrite reverted own blob'
        );
        assert.equal(
          revokedUrls.includes(postReportBlob),
          false,
          'superseded in-flight fetch MUST NOT revoke reverted own blob'
        );
        postReportObj.isConnected = false;
        moCallback([{ type: 'childList', addedNodes: [], removedNodes: [postReportObj] }]);
        await flush();
        assert.ok(revokedUrls.includes(postReportBlob));

        // (iii) Stale pendingUrl MUST NOT shadow setAttributeNS/removeAttributeNS — tested across
        //       BOTH connected MO `attributes` AND detached-then-attached same-turn microtask + `childList`!
        const nsObj = new FakeObjectElement();
        nsObj.isConnected = false;
        nsObj.data = '/sprite.svg'; // sets pendingUrl = .../sprite.svg + queues microtask while detached
        // Simulate setAttributeNS(null, 'data', '/good.svg') while STILL detached (before appendChild!):
        nsObj._attrs.set('data', '/good.svg');
        nsObj.isConnected = true;
        rootBody.appendChild(nsObj);
        const spriteCallsBeforeNs = fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length;
        const goodCallsBeforeNs = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
        // Let the queued microtask from `nsObj.data = '/sprite.svg'` run AND fire `childList` (no `attributes` record!):
        moCallback([{ type: 'childList', addedNodes: [nsObj], removedNodes: [] }]);
        await flush();
        assert.equal(
          fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length,
          spriteCallsBeforeNs,
          'Stale pendingUrl microtask / childList MUST NOT fetch /sprite.svg after detached setAttributeNS'
        );
        assert.equal(
          fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
          goodCallsBeforeNs + 1,
          'Detached setAttributeNS -> appendChild MUST fetch /good.svg instead of stale pendingUrl'
        );
        const liveNsObj = nsObj._replacedBy || nsObj;
        const nsBlob = liveNsObj.getAttribute('data');
        assert.ok(nsBlob && nsBlob.startsWith(`blob:${swOrigin}/`));
        liveNsObj.isConnected = false;
        moCallback([{ type: 'childList', addedNodes: [], removedNodes: [liveNsObj] }]);
        await flush();
        assert.ok(revokedUrls.includes(nsBlob));

        // Also verify post-microtask detached setAttributeNS -> childList AND detached removeAttributeNS:
        const nsLateObj = new FakeObjectElement();
        nsLateObj.isConnected = false;
        nsLateObj.data = '/sprite.svg';
        await flush(); // microtask already flushed while disconnected
        nsLateObj._attrs.delete('data'); // simulates removeAttributeNS(null, 'data') while detached
        nsLateObj.isConnected = true;
        rootBody.appendChild(nsLateObj);
        const spriteCallsBeforeRm = fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length;
        moCallback([{ type: 'childList', addedNodes: [nsLateObj], removedNodes: [] }]);
        await flush();
        assert.equal(
          fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length,
          spriteCallsBeforeRm,
          'Detached removeAttributeNS -> appendChild MUST NOT fetch stale pendingUrl'
        );

        // (iv) Same-turn external -> empty -> same-origin write latches blinkFallbackLatched & clones on Blink:
        const extTurnObj = new FakeObjectElement();
        rootBody.appendChild(extTurnObj);
        extTurnObj.data = 'https://external.example/blocked.svg';
        extTurnObj.data = '';
        extTurnObj.data = '/good.svg';
        await flush();
        assert.ok(
          extTurnObj._replacedBy instanceof FakeObjectElement,
          'Same-turn external -> empty -> same-origin write MUST latch blinkFallbackLatched and clone on Blink'
        );
        const extClone = extTurnObj._replacedBy;
        const extBlob = extClone.getAttribute('data');
        assert.ok(extBlob && extBlob.startsWith(`blob:${swOrigin}/`));
        extClone.isConnected = false;
        moCallback([{ type: 'childList', addedNodes: [], removedNodes: [extClone] }]);
        await flush();
        assert.ok(revokedUrls.includes(extBlob));

        // (v) P3: removeAttributeNS(null, 'data') / removeAttributeNS(null, 'src') during an in-flight
        //     initial fetch (appliedAttrVal === null) MUST abort and clear the entry — both via the
        //     hooked prototype (including <embed src> where no DOM attr exists!) and via unhooked MO fallback!
        for (const isParserNode of [false, true]) {
          const rmNsObj = new FakeObjectElement();
          rootBody.appendChild(rmNsObj);
          const activeBeforeRmNs = handle.getActiveBlobCount();
          const blobsBeforeRmNs = createdBlobs.length;
          if (isParserNode) {
            rmNsObj._attrs.set('data', '/deferred-ka.svg');
            handle.scan(rootBody);
          } else {
            rmNsObj.data = '/deferred-ka.svg';
          }
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, `deferred fetch should be in flight (parser=${isParserNode})`);
          // Simulate unhooked Element.prototype.removeAttributeNS(null, 'data') -> MO attributes fallback:
          FakeElement.prototype.removeAttributeNS.call(rmNsObj, null, 'data');
          moCallback([
            { type: 'attributes', target: rmNsObj, attributeName: 'data', addedNodes: [], removedNodes: [] },
          ]);
          const releaseRmNs = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseRmNs();
          await flush();
          assert.equal(
            rmNsObj.getAttribute('data'),
            null,
            `removeAttributeNS during in-flight initial fetch MUST leave data=null (parser=${isParserNode})`
          );
          assert.equal(
            rmNsObj._replacedBy,
            undefined,
            `removeAttributeNS during in-flight initial fetch MUST NOT clone/replace (parser=${isParserNode})`
          );
          assert.equal(
            handle.getActiveBlobCount(),
            activeBeforeRmNs,
            `removeAttributeNS during in-flight initial fetch MUST NOT leak active blobs (parser=${isParserNode})`
          );
          const newNonPlaceholder = createdBlobs.slice(blobsBeforeRmNs).filter((b) => b.size !== 41);
          assert.equal(
            newNonPlaceholder.length,
            0,
            `removeAttributeNS during in-flight initial fetch MUST NOT allocate a response Blob (parser=${isParserNode})`
          );
        }

        // (vi) Hooked <embed>.removeAttributeNS(null, 'src') during in-flight initial fetch (no DOM src attr -> zero MO events!)
        {
          const rmNsEmb = new FakeEmbedElement();
          rootBody.appendChild(rmNsEmb);
          const activeBeforeEmb = handle.getActiveBlobCount();
          rmNsEmb.src = '/deferred-ka.svg';
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, '<embed> deferred fetch should be in flight');
          assert.equal(rmNsEmb.getAttribute('src'), null, '<embed> has no placeholder DOM src attr');
          rmNsEmb.removeAttributeNS(null, 'src'); // zero MO event fired on missing attr!
          const releaseEmb = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseEmb();
          await flush();
          assert.equal(
            rmNsEmb.getAttribute('src'),
            null,
            '<embed>.removeAttributeNS(null, "src") during in-flight fetch MUST abort and keep src=null'
          );
          assert.equal(handle.getActiveBlobCount(), activeBeforeEmb);
        }

        // (vii) Unhooked Element.prototype.setAttributeNS(null, 'data', '/good.svg') on an already-loaded
        //       <object> MUST recover via applyResolvedBlob (never stay stuck on raw '/good.svg')!
        {
          const reSetObj = new FakeObjectElement();
          rootBody.appendChild(reSetObj);
          reSetObj.data = '/good.svg';
          await flush();
          const initialBlob = reSetObj.getAttribute('data');
          assert.ok(initialBlob && initialBlob.startsWith(`blob:${swOrigin}/`));
          FakeElement.prototype.setAttributeNS.call(reSetObj, null, 'data', '/good.svg');
          moCallback([
            { type: 'attributes', target: reSetObj, attributeName: 'data', addedNodes: [], removedNodes: [] },
          ]);
          await flush();
          assert.ok(
            reSetObj._replacedBy instanceof FakeObjectElement,
            'unhooked setAttributeNS same-URL overwrite on Blink MUST re-apply blob via clone/replace'
          );
          const recoveredObj = reSetObj._replacedBy;
          assert.equal(recoveredObj.getAttribute('data'), initialBlob);
          // Hooked setAttributeNS(null, 'DATA', ...) and non-null namespace MUST pass through untouched:
          recoveredObj.setAttributeNS(null, 'DATA', '/ignored-uppercase.svg');
          assert.equal(recoveredObj._attrs.get('DATA'), '/ignored-uppercase.svg');
          recoveredObj.setAttributeNS('http://example.com/ns', 'data', '/ignored-ns.svg');
          assert.equal(recoveredObj._nsAttrs.get('http://example.com/ns|data'), '/ignored-ns.svg');
          assert.equal(recoveredObj.getAttribute('data'), initialBlob);
          recoveredObj.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [recoveredObj] }]);
          await flush();
          assert.ok(revokedUrls.includes(initialBlob));
        }

        // (viii) Detached unhooked removeAttributeNS + same-turn re-attach during in-flight fetch
        //        MUST detect rawVal drift in childList handleElement instead of early-returning on existing.abort!
        {
          const driftObj = new FakeObjectElement();
          rootBody.appendChild(driftObj);
          const activeBeforeDrift = handle.getActiveBlobCount();
          driftObj.data = '/deferred-ka.svg';
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, 'drift deferred fetch should be in flight');
          driftObj.isConnected = false;
          FakeElement.prototype.removeAttributeNS.call(driftObj, null, 'data');
          driftObj.isConnected = true;
          moCallback([{ type: 'childList', addedNodes: [driftObj], removedNodes: [driftObj] }]);
          const releaseDrift = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseDrift();
          await flush();
          assert.equal(
            driftObj.getAttribute('data'),
            null,
            'detached removeAttributeNS + same-turn re-attach MUST abort in-flight fetch'
          );
          assert.equal(handle.getActiveBlobCount(), activeBeforeDrift);
        }

        // (ix) Non-null-namespace `data`/`src` attributes MUST NOT materialize null-ns `blob:` attributes
        //      on `scan()`/`childList`, nor abort an in-flight `<embed>` fetch via MO `attributes`.
        {
          const nsOnlyObj = new FakeObjectElement();
          nsOnlyObj.setAttributeNS('http://example.com/ns', 'data', '/good.svg');
          assert.equal(nsOnlyObj.getAttribute('data'), '/good.svg', 'DOM getAttribute returns namespaced attr');
          assert.equal(nsOnlyObj.getAttributeNS(null, 'data'), null, 'DOM getAttributeNS(null) returns null');
          const nsOnlyEmb = new FakeEmbedElement();
          nsOnlyEmb.setAttributeNS('http://example.com/ns', 'src', '/good.svg');
          const goodCallsBeforeNsOnly = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
          rootBody.appendChild(nsOnlyObj);
          rootBody.appendChild(nsOnlyEmb);
          moCallback([{ type: 'childList', addedNodes: [nsOnlyObj, nsOnlyEmb], removedNodes: [] }]);
          handle.scan(rootBody);
          await flush();
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
            goodCallsBeforeNsOnly,
            'non-null-namespace data/src MUST NOT trigger fetch on childList/scan'
          );
          assert.equal(
            nsOnlyObj.getAttributeNS(null, 'data'),
            null,
            'non-null-namespace data MUST NOT materialize real null-ns blob: attribute'
          );
          assert.equal(
            nsOnlyEmb.getAttributeNS(null, 'src'),
            null,
            'non-null-namespace src MUST NOT materialize real null-ns blob: attribute'
          );

          // Non-null-namespace MO `attributes` record during an in-flight `<embed>` fetch must NOT abort it:
          const nsAttrEmb = new FakeEmbedElement();
          rootBody.appendChild(nsAttrEmb);
          nsAttrEmb.src = '/deferred-ka.svg';
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, '<embed> fetch should be in flight');
          nsAttrEmb.setAttributeNS('http://example.com/ns', 'src', '/ignored-ns.svg');
          moCallback([
            {
              type: 'attributes',
              target: nsAttrEmb,
              attributeName: 'src',
              attributeNamespace: 'http://example.com/ns',
              addedNodes: [],
              removedNodes: [],
            },
          ]);
          const releaseNsEmb = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseNsEmb();
          await flush();
          const nsAttrEmbBlob = nsAttrEmb.getAttributeNS(null, 'src');
          assert.ok(
            nsAttrEmbBlob && nsAttrEmbBlob.startsWith(`blob:${swOrigin}/`),
            'non-null-namespace MO attributes mutation MUST NOT abort in-flight <embed> fetch'
          );
          nsAttrEmb.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [nsAttrEmb] }]);
          await flush();
          assert.ok(revokedUrls.includes(nsAttrEmbBlob));

          // Minimal test double without `getAttributeNS` still falls back to `getAttribute`:
          const minObj = new FakeObjectElement();
          minObj.getAttributeNS = undefined;
          minObj._attrs.set('data', '/good.svg');
          rootBody.appendChild(minObj);
          handle.scan(rootBody);
          await flush();
          const liveMinObj = minObj._replacedBy || minObj;
          const minBlob = liveMinObj.getAttribute('data');
          assert.ok(minBlob && minBlob.startsWith(`blob:${swOrigin}/`), 'fallback without getAttributeNS must work');
          liveMinObj.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [liveMinObj] }]);
          await flush();
          assert.ok(revokedUrls.includes(minBlob));
        }

        // (x) Same-turn unhooked `setAttributeNS(null, 'data', '/raw.svg')` on an ALREADY-LOADED Blink
        //     `<object>` followed by hooked write (`data = ...`, `data = ''` -> `data = ...`, or
        //     `removeAttribute('data')` -> `data = ...`) MUST latch `blinkFallbackLatched` & clone/replace!
        for (const kind of ['same-url-write', 'empty-then-write', 'remove-then-write']) {
          const loadedObj = new FakeObjectElement();
          rootBody.appendChild(loadedObj);
          loadedObj.data = '/good.svg';
          await flush();
          const firstBlob = loadedObj.getAttributeNS(null, 'data');
          assert.ok(firstBlob && firstBlob.startsWith(`blob:${swOrigin}/`), `${kind}: initial load`);
          assert.equal(loadedObj._replacedBy, undefined, `${kind}: initial JS load updates in-place`);
          // Same-turn unhooked raw HTTP write latches Blink's C++ fallback state:
          FakeElement.prototype.setAttributeNS.call(loadedObj, null, 'data', '/raw-latched.svg');
          if (kind === 'same-url-write') {
            loadedObj.data = '/good.svg';
          } else if (kind === 'empty-then-write') {
            loadedObj.data = '';
            loadedObj.data = '/good.svg';
          } else {
            loadedObj.removeAttribute('data');
            loadedObj.data = '/good.svg';
          }
          await flush();
          assert.ok(
            loadedObj._replacedBy instanceof FakeObjectElement,
            `${kind}: same-turn unhooked setAttributeNS + hooked mutation on loaded <object> MUST latch & clone on Blink`
          );
          const clonedObj = loadedObj._replacedBy;
          const clonedBlob = clonedObj.getAttributeNS(null, 'data');
          assert.ok(clonedBlob && clonedBlob.startsWith(`blob:${swOrigin}/`), `${kind}: clone gets blob:`);
          clonedObj.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [clonedObj] }]);
          await flush();
          assert.ok(revokedUrls.includes(clonedBlob));
        }

        // (xi) Same-turn `<embed>` detach + unhooked `setAttributeNS(null, 'src', '/good.svg')` +
        //      re-attach during an initial in-flight fetch MUST detect drift via `inFlightRawAttr`!
        {
          const embDrift = new FakeEmbedElement();
          rootBody.appendChild(embDrift);
          const goodCallsBeforeEmbDrift = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
          embDrift.src = '/deferred-ka.svg';
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, '<embed> initial deferred fetch should be in flight');
          assert.equal(embDrift.getAttributeNS(null, 'src'), null, '<embed> has no placeholder src attr');
          // Detach + unhooked setAttributeNS + re-attach in same turn (only childList MO record fires!):
          embDrift.isConnected = false;
          FakeElement.prototype.setAttributeNS.call(embDrift, null, 'src', '/good.svg');
          embDrift.isConnected = true;
          moCallback([{ type: 'childList', addedNodes: [embDrift], removedNodes: [embDrift] }]);
          const releaseStaleEmb = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseStaleEmb();
          await flush();
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
            goodCallsBeforeEmbDrift + 1,
            'same-turn <embed> detach + unhooked setAttributeNS + re-attach MUST fetch /good.svg'
          );
          const embDriftBlob = embDrift.getAttributeNS(null, 'src');
          assert.ok(
            embDriftBlob && embDriftBlob.startsWith(`blob:${swOrigin}/`),
            'drifted <embed> MUST load /good.svg blob'
          );
          embDrift.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [embDrift] }]);
          await flush();
          assert.ok(revokedUrls.includes(embDriftBlob));
        }

        // (xii) Live queued MO `attributes` records MUST NOT clobber or abort subsequent same-turn
        //       hooked writes (different URL after unhooked setAttributeNS, `<embed>` empty -> URL),
        //       while preserving OTHER elements' queued MO records AND honoring post-write unhooked writes!
        {
          const loadedDiffObj = new FakeObjectElement();
          const bystanderObj = new FakeObjectElement();
          rootBody.appendChild(loadedDiffObj);
          rootBody.appendChild(bystanderObj);
          loadedDiffObj.data = '/good.svg';
          await flush();
          const spriteCallsBefore = fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length;
          const rawCallsBefore = fetchCalls.filter((c) => c.url.endsWith('/raw-stale.svg')).length;
          const shadowCallsBefore = fetchCalls.filter((c) => c.url.endsWith('/shadow.svg')).length;
          // Queue a bystander MO record AND an unhooked raw write on loadedDiffObj in the same turn:
          FakeElement.prototype.setAttributeNS.call(bystanderObj, null, 'data', '/shadow.svg');
          FakeElement.prototype.setAttributeNS.call(loadedDiffObj, null, 'data', '/raw-stale.svg');
          loadedDiffObj.data = '/sprite.svg';
          await flush();
          assert.ok(
            loadedDiffObj._replacedBy instanceof FakeObjectElement,
            'same-turn unhooked setAttributeNS + hooked different-URL write MUST latch & clone'
          );
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length,
            spriteCallsBefore + 1,
            'hooked /sprite.svg MUST NOT be aborted by queued MO record from earlier setAttributeNS'
          );
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/raw-stale.svg')).length,
            rawCallsBefore,
            'stale /raw-stale.svg MUST NOT be fetched after hooked /sprite.svg superseded it'
          );
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/shadow.svg')).length,
            shadowCallsBefore + 1,
            'bystander element queued MO record MUST still be delivered after takeRecords()'
          );
          const diffClone = loadedDiffObj._replacedBy;
          const diffBlob = diffClone.getAttributeNS(null, 'data');
          assert.ok(diffBlob && diffBlob.startsWith(`blob:${swOrigin}/`));
          const liveBystander = bystanderObj._replacedBy || bystanderObj;
          const bystanderBlob = liveBystander.getAttributeNS(null, 'data');
          assert.ok(bystanderBlob && bystanderBlob.startsWith(`blob:${swOrigin}/`));
          diffClone.isConnected = false;
          liveBystander.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [diffClone, liveBystander] }]);
          await flush();
          assert.ok(revokedUrls.includes(diffBlob));
          assert.ok(revokedUrls.includes(bystanderBlob));

          // Post-write unhooked setAttributeNS AFTER hooked write MUST still win!
          const afterWriteObj = new FakeObjectElement();
          rootBody.appendChild(afterWriteObj);
          const shadowBeforeAfter = fetchCalls.filter((c) => c.url.endsWith('/shadow.svg')).length;
          afterWriteObj.data = '/good.svg';
          FakeElement.prototype.setAttributeNS.call(afterWriteObj, null, 'data', '/shadow.svg');
          await flush();
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/shadow.svg')).length,
            shadowBeforeAfter + 1,
            'unhooked setAttributeNS AFTER hooked write MUST still be observed and fetched'
          );
          const liveAfter = afterWriteObj._replacedBy || afterWriteObj;
          const afterBlob = liveAfter.getAttributeNS(null, 'data');
          assert.ok(afterBlob && afterBlob.startsWith(`blob:${swOrigin}/`));
          liveAfter.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [liveAfter] }]);
          await flush();
          assert.ok(revokedUrls.includes(afterBlob));

          // Same-turn `<embed>` empty -> same-origin MUST NOT be aborted by queued MO record!
          const embEmptyToGood = new FakeEmbedElement();
          rootBody.appendChild(embEmptyToGood);
          embEmptyToGood.src = '';
          embEmptyToGood.src = '/good.svg';
          await flush();
          const embEmptyBlob = embEmptyToGood.getAttributeNS(null, 'src');
          assert.ok(
            embEmptyBlob && embEmptyBlob.startsWith(`blob:${swOrigin}/`),
            'same-turn <embed> empty -> /good.svg MUST NOT be aborted by queued MO record'
          );
          embEmptyToGood.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [embEmptyToGood] }]);
          await flush();
          assert.ok(revokedUrls.includes(embEmptyBlob));
        }

        // (xiii) Pre-existing non-null-namespace `data`/`src` attributes MUST NEVER be corrupted by
        //        `applyNativeAttr`/`removeNativeAttr` or misrouted by hooked `setAttribute`/`removeAttribute`!
        {
          const nsFirstObj = new FakeObjectElement();
          nsFirstObj.setAttributeNS('http://example.com/ns', 'data', 'keep-me');
          const goodBeforeNsFirst = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
          // Per DOM Standard, setAttribute('data', ...) updates the first matching (namespaced) attr, NOT null-ns:
          nsFirstObj.setAttribute('data', '/good.svg');
          rootBody.appendChild(nsFirstObj);
          await flush();
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
            goodBeforeNsFirst,
            'setAttribute("data", ...) targeting pre-existing namespaced attr MUST NOT fetch'
          );
          assert.equal(nsFirstObj.getAttributeNS('http://example.com/ns', 'data'), '/good.svg');
          assert.equal(nsFirstObj.getAttributeNS(null, 'data'), null);

          // IDL `obj.data = '/good.svg'` targets null-ns: MUST set null-ns blob and preserve namespaced attr!
          nsFirstObj.data = '/good.svg';
          await flush();
          const nsFirstBlob = nsFirstObj.getAttributeNS(null, 'data');
          assert.ok(
            nsFirstBlob && nsFirstBlob.startsWith(`blob:${swOrigin}/`),
            'applyNativeAttr MUST set null-ns data via setAttributeNS(null, ...) instead of corrupting namespaced attr'
          );
          assert.equal(
            nsFirstObj.getAttributeNS('http://example.com/ns', 'data'),
            '/good.svg',
            'pre-existing namespaced data attr MUST remain intact'
          );

          // Per DOM Standard, removeAttribute('data') removes ONLY the first matching (namespaced) attr!
          nsFirstObj.removeAttribute('data');
          await flush();
          assert.equal(nsFirstObj.getAttributeNS('http://example.com/ns', 'data'), null);
          assert.equal(
            nsFirstObj.getAttributeNS(null, 'data'),
            nsFirstBlob,
            'removeAttribute("data") targeting namespaced attr MUST NOT clear active null-ns blob'
          );
          assert.equal(revokedUrls.includes(nsFirstBlob), false);

          // Re-add namespaced attr first (ahead of null-ns) and disconnect: removeNativeAttr MUST remove ONLY null-ns!
          nsFirstObj.setAttributeNS('http://example.com/ns', 'data', 'keep-on-detach');
          nsFirstObj.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [nsFirstObj] }]);
          await flush();
          assert.ok(revokedUrls.includes(nsFirstBlob), 'disconnect MUST revoke null-ns blob');
          assert.equal(nsFirstObj.getAttributeNS(null, 'data'), null, 'disconnect MUST remove null-ns data');
          assert.equal(
            nsFirstObj.getAttributeNS('http://example.com/ns', 'data'),
            'keep-on-detach',
            'removeNativeAttr MUST NOT delete non-null-namespace data attr'
          );
        }

        // (xiv) Parser `<object data>`/`<embed src>` overwritten by inline script with 404 URL MUST NOT
        //       resurrect the stale parser URL when `DOMContentLoaded` calls `scan()`, and `scan()` during
        //       in-flight fetch after unhooked external write + same-turn hooked write MUST NOT falsely abort!
        {
          const syncFailObj = new FakeObjectElement();
          syncFailObj._attrs.set('data', '/good.svg');
          const syncFailEmb = new FakeEmbedElement();
          syncFailEmb._attrs.set('src', '/good.svg');
          rootBody.appendChild(syncFailObj);
          rootBody.appendChild(syncFailEmb);
          const goodBeforeSyncFail = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
          syncFailObj.data = '/parser-404.svg';
          syncFailEmb.src = '/parser-404.svg';
          await flush();
          handle.scan(rootBody);
          await flush();
          assert.equal(
            fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
            goodBeforeSyncFail,
            'scan() after failed inline-script override MUST NOT resurrect stale parser /good.svg'
          );
          syncFailObj.isConnected = false;
          syncFailEmb.isConnected = false;

          // Loaded `<object>` + unhooked external URL + same-turn hooked `/deferred-ka.svg` + mid-flight scan():
          const extInFlightObj = new FakeObjectElement();
          rootBody.appendChild(extInFlightObj);
          extInFlightObj.data = '/good.svg';
          await flush();
          FakeElement.prototype.setAttributeNS.call(extInFlightObj, null, 'data', 'https://external.example/x.svg');
          extInFlightObj.data = '/deferred-ka.svg';
          await new Promise((r) => setImmediate(r));
          assert.ok(releaseDeferredKa, '/deferred-ka.svg should be in flight');
          handle.scan(rootBody);
          const releaseExtInFlight = releaseDeferredKa;
          releaseDeferredKa = null;
          releaseExtInFlight();
          await flush();
          assert.ok(
            extInFlightObj._replacedBy instanceof FakeObjectElement,
            'mid-flight scan() MUST NOT falsely abort hooked fetch via stale appliedAttrVal'
          );
          const extInFlightClone = extInFlightObj._replacedBy;
          const extInFlightBlob = extInFlightClone.getAttributeNS(null, 'data');
          assert.ok(extInFlightBlob && extInFlightBlob.startsWith(`blob:${swOrigin}/`));
          extInFlightClone.isConnected = false;
          moCallback([{ type: 'childList', addedNodes: [], removedNodes: [extInFlightClone] }]);
          await flush();
          assert.ok(revokedUrls.includes(extInFlightBlob));
        }

        // (xv) P2: Detached hooked write MUST increment `entry.gen` & abort any in-flight connected fetch
        //      so a superseded fetch can NEVER race-commit on same-turn re-attach OR error-clear a newer
        //      detached write, and detached unhooked writes followed by hooked writes MUST re-install placeholder!
        {
          // (xv-A) Same-turn detach -> hooked update -> re-attach race (both <object> and <embed>):
          for (const tag of ['object', 'embed']) {
            const raceEl = tag === 'object' ? new FakeObjectElement() : new FakeEmbedElement();
            const attrName = tag === 'object' ? 'data' : 'src';
            rootBody.appendChild(raceEl);
            const activeBefore = handle.getActiveBlobCount();
            const blobsBefore = createdBlobs.length;
            const goodBefore = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
            if (tag === 'object') raceEl.data = '/slow-race.svg';
            else raceEl.src = '/slow-race.svg';
            await new Promise((r) => setImmediate(r));
            assert.ok(pendingSlowRace, `${tag}: /slow-race.svg fetch should be in flight`);
            const staleCtrl = pendingSlowRace;
            pendingSlowRace = null;
            assert.equal(staleCtrl.signal?.aborted, false, `${tag}: in-flight signal starts unaborted`);

            // Same turn: detach -> hooked write -> re-attach, and resolve superseded fetch!
            raceEl.isConnected = false;
            if (tag === 'object') raceEl.data = '/good.svg';
            else raceEl.src = '/good.svg';
            assert.equal(
              staleCtrl.signal?.aborted,
              true,
              `${tag}: detached hooked write MUST synchronously abort superseded in-flight fetch`
            );
            raceEl.isConnected = true;
            staleCtrl.resolve();
            moCallback([{ type: 'childList', addedNodes: [raceEl], removedNodes: [raceEl] }]);
            await flush();

            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
              goodBefore + 1,
              `${tag}: newer detached write /good.svg MUST be fetched after same-turn re-attach`
            );
            const newNonPlaceholder = createdBlobs.slice(blobsBefore).filter((b) => b.size !== 41);
            assert.deepEqual(
              newNonPlaceholder.map((b) => b.size),
              [14],
              `${tag}: ONLY /good.svg (14 bytes) may commit — superseded /slow-race.svg (26 bytes) MUST NOT commit`
            );
            const finalBlob = raceEl.getAttributeNS(null, attrName);
            assert.equal(finalBlob, newNonPlaceholder[0].url, `${tag}: DOM attr must hold /good.svg blob`);
            assert.equal(handle.getActiveBlobCount(), activeBefore + 1);
            raceEl.isConnected = false;
            moCallback([{ type: 'childList', addedNodes: [], removedNodes: [raceEl] }]);
            await flush();
            assert.ok(revokedUrls.includes(finalBlob));
            assert.equal(handle.getActiveBlobCount(), activeBefore);
          }

          // (xv-B) Detach -> hooked update -> superseded fetch rejects while detached -> later re-attach:
          {
            const rejObj = new FakeObjectElement();
            rootBody.appendChild(rejObj);
            const activeBefore = handle.getActiveBlobCount();
            const goodBefore = fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length;
            rejObj.data = '/slow-race.svg';
            await new Promise((r) => setImmediate(r));
            assert.ok(pendingSlowRace, '/slow-race.svg fetch should be in flight for reject race');
            const staleCtrl = pendingSlowRace;
            pendingSlowRace = null;
            const phBefore = rejObj.getAttributeNS(null, 'data');
            assert.ok(phBefore && phBefore.startsWith(`blob:${swOrigin}/`), 'placeholder should be installed');

            rejObj.isConnected = false;
            rejObj.data = '/good.svg';
            assert.equal(staleCtrl.signal?.aborted, true, 'superseded fetch must be aborted on detached write');
            staleCtrl.reject(new TypeError('superseded network error'));
            await flush();

            assert.equal(
              rejObj.getAttributeNS(null, 'data'),
              phBefore,
              'rejected superseded fetch MUST NOT clear placeholder or poison pendingRawAttr'
            );
            rejObj.isConnected = true;
            moCallback([{ type: 'childList', addedNodes: [rejObj], removedNodes: [] }]);
            await flush();

            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/good.svg')).length,
              goodBefore + 1,
              're-attached element MUST still fetch pending /good.svg after superseded fetch rejected'
            );
            const rejFinalBlob = rejObj.getAttributeNS(null, 'data');
            assert.ok(
              rejFinalBlob && rejFinalBlob.startsWith(`blob:${swOrigin}/`) && rejFinalBlob !== phBefore,
              're-attached element MUST commit /good.svg blob'
            );
            assert.equal(rejObj._replacedBy, undefined, 'JS-created <object> stays in-place without clone');
            rejObj.isConnected = false;
            moCallback([{ type: 'childList', addedNodes: [], removedNodes: [rejObj] }]);
            await flush();
            assert.ok(revokedUrls.includes(rejFinalBlob));
            assert.equal(handle.getActiveBlobCount(), activeBefore);
          }

          // (xv-C) Detached unhooked setAttributeNS / removeAttributeNS followed by detached hooked write
          //        MUST re-install placeholder synchronously so attaching never leaks raw HTTP URL!
          {
            const detObj = new FakeObjectElement();
            detObj.isConnected = false;
            const spriteBefore = fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length;
            const leakBefore = fetchCalls.filter((c) => c.url.endsWith('/unhooked-leak.svg')).length;

            detObj.data = '/good.svg';
            const phUrl = detObj.getAttributeNS(null, 'data');
            assert.ok(phUrl && phUrl.startsWith(`blob:${swOrigin}/`), 'initial detached write installs placeholder');

            // Unhooked raw HTTP overwrite while detached (MO does not see detached node!):
            FakeElement.prototype.setAttributeNS.call(detObj, null, 'data', '/unhooked-leak.svg');
            assert.equal(detObj.getAttributeNS(null, 'data'), '/unhooked-leak.svg');
            // Subsequent hooked write while detached MUST re-install placeholder synchronously:
            detObj.data = '/sprite.svg';
            assert.equal(
              detObj.getAttributeNS(null, 'data'),
              phUrl,
              'detached hooked write after unhooked setAttributeNS MUST re-install placeholder blob'
            );

            // Same after detached unhooked removeAttributeNS:
            FakeElement.prototype.removeAttributeNS.call(detObj, null, 'data');
            assert.equal(detObj.getAttributeNS(null, 'data'), null);
            detObj.data = '/sprite.svg';
            assert.equal(
              detObj.getAttributeNS(null, 'data'),
              phUrl,
              'detached hooked write after unhooked removeAttributeNS MUST re-install placeholder blob'
            );

            // Attach to DOM -> fetches /sprite.svg in-place without leaking /unhooked-leak.svg!
            detObj.isConnected = true;
            rootBody.appendChild(detObj);
            moCallback([{ type: 'childList', addedNodes: [detObj], removedNodes: [] }]);
            await flush();
            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/unhooked-leak.svg')).length,
              leakBefore,
              'unhooked detached raw URL MUST NOT be fetched after hooked override'
            );
            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length,
              spriteBefore + 1,
              'hooked /sprite.svg MUST be fetched on attach'
            );
            assert.equal(detObj._replacedBy, undefined, 'placeholder kept Blink fallback unlatched (in-place update)');
            const detFinalBlob = detObj.getAttributeNS(null, 'data');
            assert.ok(detFinalBlob && detFinalBlob.startsWith(`blob:${swOrigin}/`) && detFinalBlob !== phUrl);
            detObj.isConnected = false;
            moCallback([{ type: 'childList', addedNodes: [], removedNodes: [detObj] }]);
            await flush();
            assert.ok(revokedUrls.includes(detFinalBlob));
          }

          // (xv-D) Already-loaded <object> (entry.blobUrl !== null) -> same-turn detach -> unhooked
          //        setAttributeNS(null, 'data', '/unhooked-leak.svg') -> hooked data = '/sprite.svg' ->
          //        same-turn re-attach MUST replace raw URL with placeholder BEFORE re-attach (no Blink
          //        fallback latch, no raw URL exposure) and revoke old blob when /sprite.svg commits!
          {
            const loadedRaceObj = new FakeObjectElement();
            const activeBefore = handle.getActiveBlobCount();
            const leakBefore = fetchCalls.filter((c) => c.url.endsWith('/unhooked-leak.svg')).length;
            const spriteBefore = fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length;
            rootBody.appendChild(loadedRaceObj);
            loadedRaceObj.data = '/good.svg';
            await flush();
            const firstBlob = loadedRaceObj.getAttributeNS(null, 'data');
            assert.ok(firstBlob && firstBlob.startsWith(`blob:${swOrigin}/`), 'initial /good.svg blob loaded');

            // Same turn: detach (before disconnectSweep runs!) -> unhooked raw write -> hooked write -> re-attach!
            loadedRaceObj.isConnected = false;
            FakeElement.prototype.setAttributeNS.call(loadedRaceObj, null, 'data', '/unhooked-leak.svg');
            assert.equal(loadedRaceObj.getAttributeNS(null, 'data'), '/unhooked-leak.svg');
            loadedRaceObj.data = '/sprite.svg';
            const afterHookAttr = loadedRaceObj.getAttributeNS(null, 'data');
            assert.ok(
              afterHookAttr && afterHookAttr.startsWith(`blob:${swOrigin}/`) && afterHookAttr !== firstBlob,
              `hooked detached write on loaded-blob element after unhooked mutation MUST install placeholder synchronously, got: ${afterHookAttr}`
            );
            loadedRaceObj.isConnected = true;
            moCallback([{ type: 'childList', addedNodes: [loadedRaceObj], removedNodes: [loadedRaceObj] }]);
            await flush();

            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/unhooked-leak.svg')).length,
              leakBefore,
              'unhooked raw URL MUST NOT be fetched'
            );
            assert.equal(
              fetchCalls.filter((c) => c.url.endsWith('/sprite.svg')).length,
              spriteBefore + 1,
              'hooked /sprite.svg MUST be fetched on same-turn re-attach'
            );
            assert.equal(
              loadedRaceObj._replacedBy,
              undefined,
              'placeholder before re-attach keeps Blink fallback unlatched (in-place update)'
            );
            const secondBlob = loadedRaceObj.getAttributeNS(null, 'data');
            assert.ok(
              secondBlob && secondBlob.startsWith(`blob:${swOrigin}/`) && secondBlob !== firstBlob && secondBlob !== afterHookAttr,
              're-attached element MUST commit /sprite.svg blob'
            );
            assert.ok(revokedUrls.includes(firstBlob), 'old /good.svg blob MUST be revoked when /sprite.svg commits');
            assert.equal(handle.getActiveBlobCount(), activeBefore + 1);
            loadedRaceObj.isConnected = false;
            moCallback([{ type: 'childList', addedNodes: [], removedNodes: [loadedRaceObj] }]);
            await flush();
            assert.ok(revokedUrls.includes(secondBlob));
            assert.equal(handle.getActiveBlobCount(), activeBefore);
          }
        }
      }

      // Cleanup revokes bare URLs cleanly:
      handle.cleanupAll();
      assert.ok(revokedUrls.includes(bareFragUrl2));
      assert.ok(revokedUrls.includes(bareEmbUrl));
      assert.ok(revokedUrls.includes(resumedBlob));
      assert.equal(handle.getActiveBlobCount(), 0);
      assert.equal(handle.getLiveBlobBytes(), 0);
    }
  } finally {
    console.error = savedErr;
    if (savedLoc === undefined) delete globalThis.location;
    else globalThis.location = savedLoc;
    if (savedDoc === undefined) delete globalThis.document;
    else globalThis.document = savedDoc;
    if (savedWin === undefined) delete globalThis.window;
    else globalThis.window = savedWin;
    if (savedElem === undefined) delete globalThis.Element;
    else globalThis.Element = savedElem;
    if (savedObjEl === undefined) delete globalThis.HTMLObjectElement;
    else globalThis.HTMLObjectElement = savedObjEl;
    if (savedEmbEl === undefined) delete globalThis.HTMLEmbedElement;
    else globalThis.HTMLEmbedElement = savedEmbEl;
    if (savedMO === undefined) delete globalThis.MutationObserver;
    else globalThis.MutationObserver = savedMO;
  }
});
