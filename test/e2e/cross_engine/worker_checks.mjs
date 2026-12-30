/**
 * Cross-Engine Worker Verification Scenarios (Classic, ESM hoisted-import,
 * single-file strict-CSP, nested workers, and blob: ESM workers).
 */

import assert from 'node:assert/strict';

export async function runWorkerChecks(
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
