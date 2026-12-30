/**
 * Cross-Engine v5.1 Sweep Verification Scenarios (F-V51-03 popups/forms,
 * F-V51-01 dynamic subframes/cookies, F-V51-04 pagehide WS cleanup, and zero-leak spy).
 */

import assert from 'node:assert/strict';
import fs from 'node:fs';
import { waitFor } from '../cdp_harness.mjs';
import { assertZeroSignalLeaks } from './harness.mjs';

async function runBb007SrcdocChecks({ engineLabel, findAppFrame, signalSpy }) {
  const spyBefore = signalSpy.requests.length;

  // 0. Server-rendered HTML parser `<iframe srcdoc="<script>fetch('/api/srcdoc-bb007?tag=parser')...</script>">`
  const startFrame = findAppFrame();
  assert.ok(startFrame, `${engineLabel}: appFrame missing before BB-007 srcdoc checks`);
  await startFrame.evaluate(() => {
    window.location.assign('/srcdoc-parser');
  });
  const parserFrame = await waitFor(
    async () => {
      const f = findAppFrame();
      if (!f) return null;
      const ready = await f
        .evaluate(() => document.getElementById('srcdoc-parser-ready')?.textContent === 'SRCDOC-PARSER-READY')
        .catch(() => false);
      return ready ? f : null;
    },
    15_000,
    `${engineLabel} /srcdoc-parser ready`
  );
  const parserRes = await waitFor(
    () => parserFrame.evaluate(() => window.__BB007_PARSER_RESULT__ || null).catch(() => null),
    15_000,
    `${engineLabel} BB-007 parser <iframe srcdoc> result`
  );

  const res = await parserFrame.evaluate(async () => {
    const hasParentCookieStore = Boolean(window.cookieStore && typeof window.cookieStore.addEventListener === 'function');
    const parentStoreChanges = [];
    const onParentChange = (ev) => {
      for (const c of ev.changed || []) {
        parentStoreChanges.push({ name: c.name, value: c.value });
      }
    };
    if (hasParentCookieStore) {
      window.cookieStore.addEventListener('change', onParentChange);
    }

    const waitSrcdocMessage = (expectedType, expectedTag) =>
      new Promise((resolve, reject) => {
        const timer = setTimeout(
          () => {
            window.removeEventListener('message', onMsg);
            reject(new Error(`BB-007 timed out waiting for ${expectedType}:${expectedTag}`));
          },
          15_000
        );
        const onMsg = (ev) => {
          const d = ev.data;
          if (!d || d.type !== expectedType) return;
          if (expectedTag !== undefined && d.tag !== expectedTag) return;
          clearTimeout(timer);
          window.removeEventListener('message', onMsg);
          resolve(d);
        };
        window.addEventListener('message', onMsg);
      });

    const makeSrcdocHtml = (tag) =>
      `<!doctype html><script>(async () => {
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
          const resp = await fetch('/api/srcdoc-bb007?tag=${tag}');
          const body = await resp.json().catch(() => null);
          window.parent.postMessage({
            type: 'BB007_SRCDOC_RES',
            tag: '${tag}',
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
            type: 'BB007_SRCDOC_RES',
            tag: '${tag}',
            status: -1,
            error: String(err),
          }, window.origin);
        }
      })();<` + `/script>`;

    const created = [];
    try {
      // 1. Direct appendChild(<iframe srcdoc>) WITHOUT reading .contentWindow beforehand!
      const pDirect = waitSrcdocMessage('BB007_SRCDOC_RES', 'direct');
      const fDirect = document.createElement('iframe');
      fDirect.setAttribute('srcdoc', makeSrcdocHtml('direct'));
      document.body.appendChild(fDirect);
      created.push(fDirect);
      const direct = await pDirect;
      const parentCookieAfterDirect = document.cookie;

      // 2. Nested innerHTML subtree containing <iframe srcdoc> WITHOUT reading .contentWindow!
      const pNested = waitSrcdocMessage('BB007_SRCDOC_RES', 'innerhtml');
      const hostDiv = document.createElement('div');
      document.body.appendChild(hostDiv);
      created.push(hostDiv);
      hostDiv.innerHTML = `<div><iframe srcdoc="${makeSrcdocHtml('innerhtml').replace(/"/g, '&quot;')}"></iframe></div>`;
      const nested = await pNested;
      const parentCookieAfterNested = document.cookie;

      // 3. insertAdjacentHTML('<iframe srcdoc>') WITHOUT reading .contentWindow!
      const pAdj = waitSrcdocMessage('BB007_SRCDOC_RES', 'adjacent');
      const adjDiv = document.createElement('div');
      document.body.appendChild(adjDiv);
      created.push(adjDiv);
      adjDiv.insertAdjacentHTML(
        'beforeend',
        `<iframe srcdoc="${makeSrcdocHtml('adjacent').replace(/"/g, '&quot;')}"></iframe>`
      );
      const adjacent = await pAdj;
      const parentCookieAfterAdjacent = document.cookie;

      // 4. Fail-Closed negative check: sandbox="allow-scripts" (opaque origin, NO allow-same-origin) MUST NOT be bridged!
      const pOpaque = waitSrcdocMessage('BB007_OPAQUE_RES', 'opaque');
      const fOpaque = document.createElement('iframe');
      fOpaque.setAttribute('sandbox', 'allow-scripts');
      fOpaque.setAttribute(
        'srcdoc',
        '<!doctype html><script>window.parent.postMessage({ type: "BB007_OPAQUE_RES", tag: "opaque", origin: window.origin, hasBridge: Boolean(window.__P2P_GW_CHILD_BRIDGE__) }, "*");</' +
          'script>'
      );
      document.body.appendChild(fOpaque);
      created.push(fOpaque);
      const opaque = await pOpaque;

      return {
        hasParentCookieStore,
        parentStoreChanges,
        direct,
        parentCookieAfterDirect,
        nested,
        parentCookieAfterNested,
        adjacent,
        parentCookieAfterAdjacent,
        opaque,
      };
    } finally {
      if (hasParentCookieStore) {
        window.cookieStore.removeEventListener('change', onParentChange);
      }
      for (const el of created) {
        try {
          el.remove();
        } catch {
          // ignore
        }
      }
    }
  });

  const assertSrcdocCase = (label, item, parentCookie, tag, hasParentCS, parentChanges) => {
    assert.equal(
      item.status,
      200,
      `${engineLabel} BB-007 (${label}): expected 200, got ${JSON.stringify(item)}`
    );
    assert.equal(item.body?.ok, true, `${engineLabel} BB-007 (${label}): invalid JSON body ${JSON.stringify(item)}`);
    assert.equal(item.body?.tag, tag);
    assert.ok(
      parentCookie.includes(`bb007_srv=${tag}`),
      `${engineLabel} BB-007 (${label}): Set-Cookie must sync to parent document.cookie, got "${parentCookie}"`
    );
    if (engineLabel === 'Chromium' || engineLabel === 'Firefox') {
      assert.equal(
        item.hasChildBridgeBeforeFetch,
        true,
        `${engineLabel} BB-007 (${label}): child bridge must be installed BEFORE inline script fetch() runs`
      );
      assert.equal(
        item.hasChildBridge,
        true,
        `${engineLabel} BB-007 (${label}): child bridge must survive through inline script completion`
      );
      assert.ok(
        item.childCookie.includes(`bb007_srv=${tag}`),
        `${engineLabel} BB-007 (${label}): Set-Cookie must sync to child document.cookie, got "${item.childCookie}"`
      );
      assert.equal(
        item.hasChildCookieStore,
        true,
        `${engineLabel} BB-007 (${label}): expected cookieStore on ${engineLabel}`
      );
      assert.ok(
        item.childChanges.some((c) => c.name === 'bb007_srv' && c.value === tag),
        `${engineLabel} BB-007 (${label}): child cookieStore 'change' missing bb007_srv=${tag}: ${JSON.stringify(item.childChanges)}`
      );
    }
    if (hasParentCS) {
      assert.ok(
        parentChanges.some((c) => c.name === 'bb007_srv' && c.value === tag),
        `${engineLabel} BB-007 (${label}): parent cookieStore 'change' missing bb007_srv=${tag}: ${JSON.stringify(parentChanges)}`
      );
    }
  };

  assertSrcdocCase(
    'HTML parser <iframe srcdoc>',
    parserRes,
    parserRes.parentCookie,
    'parser',
    parserRes.hasParentCookieStore,
    parserRes.parentStoreChanges
  );
  for (const [label, item, parentCookie, tag] of [
    ['direct appendChild', res.direct, res.parentCookieAfterDirect, 'direct'],
    ['nested innerHTML', res.nested, res.parentCookieAfterNested, 'innerhtml'],
    ['insertAdjacentHTML', res.adjacent, res.parentCookieAfterAdjacent, 'adjacent'],
  ]) {
    assertSrcdocCase(label, item, parentCookie, tag, res.hasParentCookieStore, res.parentStoreChanges);
  }

  assert.equal(res.opaque.origin, 'null', `${engineLabel} BB-007 opaque sandbox iframe must stay opaque`);
  assert.equal(
    res.opaque.hasBridge,
    false,
    `${engineLabel} BB-007 opaque sandbox iframe MUST NOT receive child bridge`
  );

  // Hard Zero-Leak check specifically for BB-007 srcdoc inline fetches!
  assertZeroSignalLeaks(signalSpy.requests, spyBefore, `${engineLabel} (BB-007 srcdoc)`);
}

export async function runV51SweepChecks({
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

    // --- 4. BB-007: about:srcdoc inline <script>fetch('/api/srcdoc-bb007')</script> zero-leak & Cookie sync ---
    await runBb007SrcdocChecks({ engineLabel, findAppFrame, signalSpy });

    // Hard Zero-Leak assertion on the engine-agnostic signal reverse-proxy Spy!
    assertZeroSignalLeaks(signalSpy.requests, spyStart, `${engineLabel} (F-V51-03/01/04/BB-007)`);
  } finally {
    context.off('page', onPage);
  }
}
