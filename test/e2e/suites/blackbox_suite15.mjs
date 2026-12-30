import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { getFreePort, launchHeadlessChrome, openPageTab, spawnLoggedProcess, waitFor } from '../cdp_harness.mjs';
import { startSuite15Backends } from './blackbox_suite15_backend.mjs';

export function registerBlackboxSuite15(ctx) {
  const { workDir, signalBin, agentBin } = ctx;

  // ============================================================================
  // Suite 15: v5.0.4 Real-World Sweep Regressions (F-06, F-03, F-04)
  //   15A (F-06): Static/dynamic/ShadowDOM <object>/<embed> SVG render via SW-backed blob: with ZERO signaling leaks;
  //               cross-origin 302, CSP sandbox, dual Content-Type, attachment, nosniff, and active HTML fail closed.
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

    const { recorded, ctVectorDefs, backendOrigin, close: closeBackends } =
      await startSuite15Backends(backendPort, crossOriginPort);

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
    } finally {
      if (chrome) await chrome.close();
      if (agentProc) await agentProc.stop();
      await signalProc.stop();
      await closeBackends();
    }
  });
}
