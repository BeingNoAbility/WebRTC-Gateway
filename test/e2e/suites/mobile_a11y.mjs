import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {
  getFreePort,
  launchHeadlessChrome,
  openPageTab,
  spawnLoggedProcess,
  waitFor,
} from '../cdp_harness.mjs';
import { startMockAppBackend } from '../e2e_fixtures.mjs';

const MOBILE_WIDTH = 390;
const MOBILE_HEIGHT = 844;

async function setMobileViewport(cdp, sessionId) {
  await cdp.send(
    'Emulation.setDeviceMetricsOverride',
    {
      width: MOBILE_WIDTH,
      height: MOBILE_HEIGHT,
      deviceScaleFactor: 2,
      mobile: true,
    },
    sessionId
  );
  await cdp.send('Page.bringToFront', {}, sessionId);
}

async function dispatchKey(cdp, sessionId, key, opts = {}) {
  const modifiers = opts.shift ? 8 : 0;
  const specMap = {
    Tab: { key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9, nativeVirtualKeyCode: 9 },
    Enter: {
      key: 'Enter',
      code: 'Enter',
      windowsVirtualKeyCode: 13,
      nativeVirtualKeyCode: 13,
      text: '\r',
    },
    Escape: {
      key: 'Escape',
      code: 'Escape',
      windowsVirtualKeyCode: 27,
      nativeVirtualKeyCode: 27,
    },
    Space: {
      key: ' ',
      code: 'Space',
      windowsVirtualKeyCode: 32,
      nativeVirtualKeyCode: 32,
      text: ' ',
    },
  };
  const spec = specMap[key];
  if (!spec) throw new Error(`Unsupported test key: ${key}`);
  await cdp.send(
    'Input.dispatchKeyEvent',
    {
      type: 'rawKeyDown',
      modifiers,
      key: spec.key,
      code: spec.code,
      windowsVirtualKeyCode: spec.windowsVirtualKeyCode,
      nativeVirtualKeyCode: spec.nativeVirtualKeyCode,
    },
    sessionId
  );
  if (spec.text) {
    await cdp.send(
      'Input.dispatchKeyEvent',
      {
        type: 'char',
        modifiers,
        text: spec.text,
        unmodifiedText: spec.text,
        key: spec.key,
        code: spec.code,
        windowsVirtualKeyCode: spec.windowsVirtualKeyCode,
        nativeVirtualKeyCode: spec.nativeVirtualKeyCode,
      },
      sessionId
    );
  }
  await cdp.send(
    'Input.dispatchKeyEvent',
    {
      type: 'keyUp',
      modifiers,
      key: spec.key,
      code: spec.code,
      windowsVirtualKeyCode: spec.windowsVirtualKeyCode,
      nativeVirtualKeyCode: spec.nativeVirtualKeyCode,
    },
    sessionId
  );
}

async function assertMobileLayout(tab, label, selectors = []) {
  await tab.eval(`new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(r)))`);
  const metrics = await tab.eval(`(() => {
    const sw = document.documentElement.scrollWidth;
    const iw = window.innerWidth;
    const items = ${JSON.stringify(selectors)}.map((sel) => {
      const el = document.querySelector(sel);
      if (!el) return { sel, found: false };
      const r = el.getBoundingClientRect();
      return {
        sel,
        found: true,
        left: Math.round(r.left * 10) / 10,
        right: Math.round(r.right * 10) / 10,
        top: Math.round(r.top * 10) / 10,
        bottom: Math.round(r.bottom * 10) / 10,
        width: Math.round(r.width * 10) / 10,
        height: Math.round(r.height * 10) / 10,
      };
    });
    return { sw, iw, items };
  })()`);

  assert.ok(
    metrics.sw <= MOBILE_WIDTH,
    `${label}: horizontal overflow at ${MOBILE_WIDTH}px viewport (scrollWidth=${metrics.sw}, innerWidth=${metrics.iw})`
  );
  for (const item of metrics.items) {
    assert.equal(item.found, true, `${label}: expected selector ${item.sel} to exist`);
    assert.ok(item.width > 0 && item.height > 0, `${label}: ${item.sel} must be visible (${JSON.stringify(item)})`);
    assert.ok(
      item.left >= -1 && item.right <= MOBILE_WIDTH + 1,
      `${label}: ${item.sel} exceeds 390px horizontal bounds (${JSON.stringify(item)})`
    );
  }
  return metrics;
}

export function registerMobileA11ySuites(ctx) {
  const { workDir, signalBin, agentBin } = ctx;

  // ============================================================================
  // Suite 16: Mobile 390x844 Viewport & Real CDP Keyboard Accessibility
  // ============================================================================
  test('V8 Suite 16: Mobile 390x844 Viewport Layout & Keyboard Accessibility (Tab/Shift+Tab/Enter/Escape/Space, inert, QR SVG & TOFU trap)', async () => {
    const backend = await startMockAppBackend();
    const port = await getFreePort();
    const portalOrigin = `http://localhost:${port}`;
    const keyPath = path.join(workDir, 'suite16-agent.key');
    const capStorePath = path.join(workDir, 'suite16-caps.json');
    const chromeProfile = path.join(workDir, 'suite16-profile');
    fs.mkdirSync(chromeProfile, { recursive: true });

    let sigProc = null;
    let agentProc = null;
    let chrome = null;
    let ownerTab = null;
    let guestTab = null;
    let tofuTab = null;

    try {
      sigProc = spawnLoggedProcess(signalBin, [
        '-addr', `127.0.0.1:${port}`,
        '-dev',
        '-signal-secret', 'suite16-secret-key-9999',
      ]);
      await waitFor(
        async () => {
          try {
            const r = await fetch(`${portalOrigin}/healthz`);
            await r.body?.cancel();
            return r.ok;
          } catch {
            return false;
          }
        },
        10_000,
        'Suite 16 signal /healthz'
      );

      agentProc = spawnLoggedProcess(agentBin, [
        '-id', 'mobileapp',
        '-signal', `ws://127.0.0.1:${port}/ws`,
        '-signal-secret', 'suite16-secret-key-9999',
        '-access-secret', 'mobile-pass-16',
        '-identity-key', keyPath,
        '-state-file', capStorePath,
        '-target', `http://127.0.0.1:${backend.port}`,
        '-ice-mdns=false',
      ]);
      await waitFor(
        () => agentProc.getLogs().includes('msg="Agent registered" component=agent node=mobileapp'),
        10_000,
        'Suite 16 agent ready'
      );

      chrome = await launchHeadlessChrome(chromeProfile);
      // 16A. Mobile 390x844 Landing View
      ownerTab = await openPageTab(chrome.client, `${portalOrigin}/`);
      await setMobileViewport(chrome.client, ownerTab.sessionId);
      await waitFor(
        () => ownerTab.eval(`getComputedStyle(document.getElementById('landingView')).display !== 'none'`),
        10_000,
        'Landing view visible'
      );
      await assertMobileLayout(ownerTab, 'Landing view (390x844)', [
        '.p2p-landing-card',
        '#nodeIdInput',
        '#connectBtn',
        '#langToggleBtn',
      ]);

      // 16B. Auth Modal at 390x844 + Strict Focus Trap (Tab / Shift+Tab) + inert + Enter submit
      await ownerTab.eval(`location.hash = '#mobileapp'`);
      await waitFor(
        () => ownerTab.eval(`Boolean(document.querySelector('.p2p-modal-form input[type="password"]'))`),
        15_000,
        'Auth modal open'
      );
      await assertMobileLayout(ownerTab, 'Auth modal (390x844)', [
        '.p2p-modal-card',
        '.p2p-modal-form input[type="password"]',
        '.p2p-modal-form button[type="submit"]',
      ]);

      const initialModalState = await ownerTab.eval(`(() => {
        const card = document.querySelector('.p2p-modal-card');
        const hud = document.getElementById('hudHost');
        return {
          focusInCard: Boolean(card && card.contains(document.activeElement)),
          activeTag: document.activeElement?.tagName || '',
          activeType: document.activeElement?.getAttribute?.('type') || '',
          hudInert: Boolean(hud && hud.inert),
        };
      })()`);
      assert.equal(initialModalState.focusInCard, true, 'Auth modal must capture initial focus');
      assert.equal(initialModalState.activeTag, 'INPUT');
      assert.equal(initialModalState.activeType, 'password');
      assert.equal(initialModalState.hudInert, true, '#hudHost must be inert while Auth modal is open');

      // Tab forward 6 times and Shift+Tab backward 4 times — focus MUST cycle across multiple controls inside .p2p-modal-card
      const authVisitedForward = new Set();
      for (let i = 0; i < 6; i++) {
        await dispatchKey(chrome.client, ownerTab.sessionId, 'Tab');
        const step = await ownerTab.eval(`(() => {
          const card = document.querySelector('.p2p-modal-card');
          const el = document.activeElement;
          const focusables = card ? Array.from(card.querySelectorAll('button,input,select,textarea,a,[tabindex]')) : [];
          return {
            inside: Boolean(card && card.contains(el)),
            idx: focusables.indexOf(el),
          };
        })()`);
        assert.equal(step.inside, true, `Auth modal Tab #${i + 1} escaped .p2p-modal-card`);
        if (step.idx >= 0) authVisitedForward.add(step.idx);
      }
      assert.ok(
        authVisitedForward.size >= 2,
        `Auth modal Tab must cycle across multiple focusable controls (visited indices=${JSON.stringify([...authVisitedForward])})`
      );
      const authVisitedBackward = new Set();
      for (let i = 0; i < 4; i++) {
        await dispatchKey(chrome.client, ownerTab.sessionId, 'Tab', { shift: true });
        const step = await ownerTab.eval(`(() => {
          const card = document.querySelector('.p2p-modal-card');
          const el = document.activeElement;
          const focusables = card ? Array.from(card.querySelectorAll('button,input,select,textarea,a,[tabindex]')) : [];
          return {
            inside: Boolean(card && card.contains(el)),
            idx: focusables.indexOf(el),
          };
        })()`);
        assert.equal(step.inside, true, `Auth modal Shift+Tab #${i + 1} escaped .p2p-modal-card`);
        if (step.idx >= 0) authVisitedBackward.add(step.idx);
      }
      assert.ok(
        authVisitedBackward.size >= 2,
        `Auth modal Shift+Tab must cycle across multiple focusable controls (visited indices=${JSON.stringify([...authVisitedBackward])})`
      );

      // Focus password field, type via real CDP Input.insertText, and submit with real CDP Enter
      await ownerTab.eval(`(() => {
        const inp = document.querySelector('.p2p-modal-form input[type="password"]');
        inp.focus();
        inp.value = '';
      })()`);
      await chrome.client.send('Input.insertText', { text: 'mobile-pass-16' }, ownerTab.sessionId);
      await dispatchKey(chrome.client, ownerTab.sessionId, 'Enter');

      const sbxSrc = await waitFor(
        () => ownerTab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
        20_000,
        'Owner appFrame mounted after Enter submit'
      );
      const sbxOrigin = new URL(sbxSrc).origin;
      const isAppFrame = (u) => u.startsWith(sbxOrigin) && !u.includes('/__p2p_gw__/');
      await waitFor(
        () => ownerTab.evalInChildFrame(isAppFrame, `document.getElementById('app-status')?.textContent || ''`).catch(() => ''),
        15_000,
        'Owner appFrame READY'
      );

      const postAuthInert = await ownerTab.eval(`({
        modalExists: Boolean(document.querySelector('.p2p-modal-card')),
        hudInert: Boolean(document.getElementById('hudHost')?.inert),
        frameInert: Boolean(document.querySelector('iframe.p2p-app-frame')?.inert),
      })`);
      assert.deepEqual(postAuthInert, { modalExists: false, hudInert: false, frameInert: false });

      // 16C. Expanded Owner SmartPill at 390x844 + Settings Modal closes drawer, Escape restores focus to visible .p2p-pill-btn
      await ownerTab.eval(`document.querySelector('.p2p-pill-btn').click()`);
      await waitFor(
        () => ownerTab.eval(`document.querySelector('.p2p-pill-btn')?.getAttribute('aria-expanded') === 'true'`),
        5_000,
        'Owner SmartPill expanded'
      );
      await assertMobileLayout(ownerTab, 'Expanded Owner SmartPill (390x844)', [
        '.p2p-pill-drawer',
        '.p2p-pill-fp',
        '.p2p-pill-diag-toggle',
        '#p2pPillDiag',
      ]);
      const fpStyle = await ownerTab.eval(`(() => {
        const fp = document.querySelector('.p2p-pill-fp');
        if (!fp) return null;
        return {
          whiteSpace: getComputedStyle(fp).whiteSpace,
          rects: fp.getClientRects().length,
        };
      })()`);
      assert.deepEqual(fpStyle, { whiteSpace: 'nowrap', rects: 1 }, 'BB-003: fingerprint must render on a single unbroken line');
      const ownerDiagState = await ownerTab.eval(`({
        expanded: document.querySelector('.p2p-pill-diag-toggle')?.getAttribute('aria-expanded'),
        panelVisible: getComputedStyle(document.getElementById('p2pPillDiag')).display !== 'none',
      })`);
      assert.deepEqual(ownerDiagState, { expanded: 'true', panelVisible: true });

      // Open Settings modal from SmartPill (button index 1 in .p2p-pill-actions)
      await ownerTab.eval(`(() => {
        const btns = Array.from(document.querySelectorAll('.p2p-pill-actions button'));
        const settingsBtn = btns[1];
        settingsBtn.focus();
        settingsBtn.click();
      })()`);
      await waitFor(
        () => ownerTab.eval(`Boolean(document.querySelector('.p2p-modal-card'))`),
        5_000,
        'Settings modal open'
      );
      await assertMobileLayout(ownerTab, 'Settings modal (390x844)', ['.p2p-modal-card']);
      const settingsInert = await ownerTab.eval(`({
        hudInert: Boolean(document.getElementById('hudHost')?.inert),
        frameInert: Boolean(document.querySelector('iframe.p2p-app-frame')?.inert),
        drawerExpanded: document.querySelector('.p2p-pill-btn')?.getAttribute('aria-expanded'),
        drawerVisible: getComputedStyle(document.querySelector('.p2p-pill-drawer')).display !== 'none',
      })`);
      assert.deepEqual(settingsInert, {
        hudInert: true,
        frameInert: true,
        drawerExpanded: 'false',
        drawerVisible: false,
      });

      // Escape MUST close Settings modal, clear inert, and restore focus to visible .p2p-pill-btn trigger
      await dispatchKey(chrome.client, ownerTab.sessionId, 'Escape');
      await waitFor(
        () => ownerTab.eval(`!document.querySelector('.p2p-modal-card')`),
        5_000,
        'Settings modal closed via Escape'
      );
      const afterSettingsEsc = await ownerTab.eval(`({
        hudInert: Boolean(document.getElementById('hudHost')?.inert),
        frameInert: Boolean(document.querySelector('iframe.p2p-app-frame')?.inert),
        focusRestoredToPillBtn: document.activeElement === document.querySelector('.p2p-pill-btn'),
      })`);
      assert.deepEqual(afterSettingsEsc, {
        hudInert: false,
        frameInert: false,
        focusRestoredToPillBtn: true,
      });

      // 16D. Re-expand SmartPill drawer -> Share Link Modal closes drawer + SVG QR Code at 390x844 + Escape restores focus to .p2p-pill-btn
      await ownerTab.eval(`document.querySelector('.p2p-pill-btn').click()`);
      await waitFor(
        () => ownerTab.eval(`document.querySelector('.p2p-pill-btn')?.getAttribute('aria-expanded') === 'true'`),
        5_000,
        'Owner SmartPill re-expanded before Share'
      );
      await ownerTab.eval(`(() => {
        const shareBtn = document.querySelector('.p2p-pill-actions button');
        shareBtn.focus();
        shareBtn.click();
      })()`);
      await waitFor(
        () => ownerTab.eval(`Boolean(document.querySelector('.p2p-modal-card .p2p-modal-form button[type="submit"]'))`),
        5_000,
        'Share modal open'
      );
      const shareDrawerClosed = await ownerTab.eval(`({
        drawerExpanded: document.querySelector('.p2p-pill-btn')?.getAttribute('aria-expanded'),
        drawerVisible: getComputedStyle(document.querySelector('.p2p-pill-drawer')).display !== 'none',
      })`);
      assert.deepEqual(shareDrawerClosed, { drawerExpanded: 'false', drawerVisible: false });
      await ownerTab.eval(`document.querySelector('.p2p-modal-card .p2p-modal-form button[type="submit"]').click()`);
      const shareData = await waitFor(
        () =>
          ownerTab.eval(`(() => {
            const svg = document.querySelector('.p2p-share-qr-box svg');
            const inp = document.querySelector('.p2p-share-result input');
            if (!svg || !inp || !inp.value) return null;
            const cardRect = document.querySelector('.p2p-modal-card').getBoundingClientRect();
            const svgRect = svg.getBoundingClientRect();
            return {
              link: inp.value,
              card: { left: cardRect.left, right: cardRect.right, width: cardRect.width },
              svg: { left: svgRect.left, right: svgRect.right, width: svgRect.width, height: svgRect.height },
            };
          })()`),
        10_000,
        'Share modal SVG QR rendered'
      );
      await assertMobileLayout(ownerTab, 'Share modal with SVG QR (390x844)', [
        '.p2p-modal-card',
        '.p2p-share-qr-box svg',
      ]);
      assert.ok(shareData.svg.width >= 100 && shareData.svg.height >= 100, `QR SVG must have non-zero size: ${JSON.stringify(shareData.svg)}`);
      assert.ok(
        shareData.svg.left >= shareData.card.left - 1 && shareData.svg.right <= shareData.card.right + 1,
        `QR SVG must fit inside modal card bounds: svg=${JSON.stringify(shareData.svg)}, card=${JSON.stringify(shareData.card)}`
      );

      // Escape closes Share modal cleanly & restores inert=false + focus to visible .p2p-pill-btn
      await dispatchKey(chrome.client, ownerTab.sessionId, 'Escape');
      await waitFor(
        () => ownerTab.eval(`!document.querySelector('.p2p-modal-card')`),
        5_000,
        'Share modal closed via Escape'
      );
      const afterShareEsc = await ownerTab.eval(`({
        hudInert: Boolean(document.getElementById('hudHost')?.inert),
        frameInert: Boolean(document.querySelector('iframe.p2p-app-frame')?.inert),
        focusRestoredToPillBtn: document.activeElement === document.querySelector('.p2p-pill-btn'),
      })`);
      assert.deepEqual(afterShareEsc, {
        hudInert: false,
        frameInert: false,
        focusRestoredToPillBtn: true,
      });

      // 16E. Capability Guest SmartPill at 390x844 + Enter / Space diagnostics keyboard toggle
      guestTab = await openPageTab(chrome.client, shareData.link);
      await setMobileViewport(chrome.client, guestTab.sessionId);
      const guestSbxSrc = await waitFor(
        () => guestTab.eval(`document.querySelector('iframe.p2p-app-frame')?.src || null`),
        20_000,
        'Capability guest appFrame mounted'
      );
      const guestOrigin = new URL(guestSbxSrc).origin;
      const isGuestApp = (u) => u.startsWith(guestOrigin) && !u.includes('/__p2p_gw__/');
      await waitFor(
        () => guestTab.evalInChildFrame(isGuestApp, `document.getElementById('app-status')?.textContent || ''`).catch(() => ''),
        15_000,
        'Capability guest appFrame READY'
      );

      await guestTab.eval(`document.querySelector('.p2p-pill-btn').click()`);
      await waitFor(
        () => guestTab.eval(`document.querySelector('.p2p-pill-btn')?.getAttribute('aria-expanded') === 'true'`),
        5_000,
        'Capability guest SmartPill expanded'
      );
      await assertMobileLayout(guestTab, 'Capability Guest SmartPill collapsed (390x844)', [
        '.p2p-pill-drawer',
        '.p2p-pill-diag-toggle',
      ]);

      const guestInitialDiag = await guestTab.eval(`({
        expanded: document.querySelector('.p2p-pill-diag-toggle')?.getAttribute('aria-expanded'),
        panelHidden: getComputedStyle(document.getElementById('p2pPillDiag')).display === 'none',
      })`);
      assert.deepEqual(guestInitialDiag, { expanded: 'false', panelHidden: true });

      // Focus toggle and press Enter -> expands diagnostics cleanly with zero horizontal overflow
      await guestTab.eval(`document.querySelector('.p2p-pill-diag-toggle').focus()`);
      await dispatchKey(chrome.client, guestTab.sessionId, 'Enter');
      await waitFor(
        () => guestTab.eval(`document.querySelector('.p2p-pill-diag-toggle')?.getAttribute('aria-expanded') === 'true'`),
        5_000,
        'Capability guest diagnostics expanded via Enter'
      );
      assert.equal(
        await guestTab.eval(`getComputedStyle(document.getElementById('p2pPillDiag')).display !== 'none'`),
        true
      );
      await assertMobileLayout(guestTab, 'Capability Guest SmartPill expanded (390x844)', [
        '.p2p-pill-drawer',
        '#p2pPillDiag',
      ]);

      // Press Space -> collapses diagnostics cleanly back to aria-expanded="false"
      await dispatchKey(chrome.client, guestTab.sessionId, 'Space');
      await waitFor(
        () => guestTab.eval(`document.querySelector('.p2p-pill-diag-toggle')?.getAttribute('aria-expanded') === 'false'`),
        5_000,
        'Capability guest diagnostics collapsed via Space'
      );
      assert.equal(
        await guestTab.eval(`getComputedStyle(document.getElementById('p2pPillDiag')).display === 'none'`),
        true
      );

      // 16F. Non-Dismissible TOFU Key Mismatch Modal: Escape MUST NOT dismiss & Tab stays trapped
      const wrongPkHash = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';
      tofuTab = await openPageTab(chrome.client, `${portalOrigin}/#mobileapp?pk=${wrongPkHash}`);
      await setMobileViewport(chrome.client, tofuTab.sessionId);
      await waitFor(
        () => tofuTab.eval(`Boolean(document.querySelector('.p2p-modal-card-danger'))`),
        15_000,
        'TOFU key mismatch danger modal'
      );
      await assertMobileLayout(tofuTab, 'TOFU Key Mismatch modal (390x844)', [
        '.p2p-modal-card-danger',
      ]);
      assert.equal(await tofuTab.eval(`Boolean(document.getElementById('hudHost')?.inert)`), true);

      // Escape MUST NOT dismiss non-dismissible TOFU modal
      await dispatchKey(chrome.client, tofuTab.sessionId, 'Escape');
      await dispatchKey(chrome.client, tofuTab.sessionId, 'Escape');
      assert.equal(
        await tofuTab.eval(`Boolean(document.querySelector('.p2p-modal-card-danger'))`),
        true,
        'Escape MUST NOT dismiss non-dismissible TOFU Key Mismatch modal'
      );

      // Tab & Shift+Tab MUST stay strictly trapped inside .p2p-modal-card-danger and cycle across controls
      const tofuVisited = new Set();
      for (let i = 0; i < 4; i++) {
        await dispatchKey(chrome.client, tofuTab.sessionId, 'Tab');
        const step = await tofuTab.eval(`(() => {
          const card = document.querySelector('.p2p-modal-card-danger');
          const el = document.activeElement;
          const focusables = card ? Array.from(card.querySelectorAll('button,input,select,textarea,a,[tabindex]')) : [];
          return {
            inside: Boolean(card && card.contains(el)),
            idx: focusables.indexOf(el),
          };
        })()`);
        assert.equal(step.inside, true, `TOFU modal Tab #${i + 1} escaped modal card`);
        if (step.idx >= 0) tofuVisited.add(step.idx);
      }
      for (let i = 0; i < 2; i++) {
        await dispatchKey(chrome.client, tofuTab.sessionId, 'Tab', { shift: true });
        const step = await tofuTab.eval(`(() => {
          const card = document.querySelector('.p2p-modal-card-danger');
          const el = document.activeElement;
          const focusables = card ? Array.from(card.querySelectorAll('button,input,select,textarea,a,[tabindex]')) : [];
          return {
            inside: Boolean(card && card.contains(el)),
            idx: focusables.indexOf(el),
          };
        })()`);
        assert.equal(step.inside, true, `TOFU modal Shift+Tab #${i + 1} escaped modal card`);
        if (step.idx >= 0) tofuVisited.add(step.idx);
      }
      assert.ok(
        tofuVisited.size >= 1,
        `TOFU modal must hold focus on focusable control(s) (visited=${JSON.stringify([...tofuVisited])})`
      );

      assert.deepEqual(ownerTab.getGatewayErrors(), []);
      assert.deepEqual(ownerTab.getExceptions(), []);
      assert.deepEqual(guestTab.getGatewayErrors(), []);
      assert.deepEqual(guestTab.getExceptions(), []);
      assert.deepEqual(tofuTab.getGatewayErrors(), []);
      assert.deepEqual(tofuTab.getExceptions(), []);
    } finally {
      if (tofuTab) await tofuTab.close().catch(() => {});
      if (guestTab) await guestTab.close().catch(() => {});
      if (ownerTab) await ownerTab.close().catch(() => {});
      if (chrome) await chrome.close().catch(() => {});
      if (agentProc) await agentProc.stop().catch(() => {});
      if (sigProc) await sigProc.stop().catch(() => {});
      await backend.close().catch(() => {});
    }
  });
}
