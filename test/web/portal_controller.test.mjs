import assert from 'node:assert/strict';
import test from 'node:test';
import { loadTsModule } from './_loader.mjs';
import { createFakePortalEnv, flushMicrotasks, waitForCondition } from './_helpers.mjs';

const appMod = await loadTsModule('web/src/portal/app.ts');
const {
  PortalController,
  SandboxMountManager,
  BridgeInitError,
  CAP_SESSION_MARKER_PREFIX,
  MAX_UNCONTROLLED_NAV_RECOVERIES,
  bootPortalApp,
} = appMod;

function makeMetaCfg(overrides = {}) {
  return {
    sandboxOrigin: 'https://*.sandbox.example',
    sandboxMode: 'wildcard',
    sameSiteMode: false,
    version: 'v5.0.5',
    ...overrides,
  };
}

function makeAuthInfo(overrides = {}) {
  return {
    role: 'owner',
    pkHash: 'abcdef0123456789',
    meta: {
      nodeId: 'homeserver',
      backendOrigin: 'http://192.0.2.10:8080',
      sameSiteMode: false,
      cookieSecureContext: true,
      pinnedPk: '',
      initialCookies: [],
      targetSubpath: '/',
    },
    ...overrides,
  };
}

function createFakeModals() {
  const calls = [];
  let open = false;
  return {
    calls,
    isOpen: () => open,
    close: () => {
      open = false;
      calls.push({ kind: 'close' });
    },
    closeAuthModal: () => {
      open = false;
      calls.push({ kind: 'closeAuthModal' });
    },
    showAuthModal: (nodeId, errorText, onSubmit, onCancel, opts) => {
      open = true;
      calls.push({ kind: 'showAuthModal', nodeId, errorText, onSubmit, onCancel, opts });
    },
    showKeyMismatchModal: (result, isPinned, onResetTofu, onCancel) => {
      open = true;
      calls.push({ kind: 'showKeyMismatchModal', result, isPinned, onResetTofu, onCancel });
    },
    showShareModal: (nodeId, portalOrigin, ops) => {
      open = true;
      calls.push({ kind: 'showShareModal', nodeId, portalOrigin, ops });
    },
    showSettingsModal: (current, onSave) => {
      open = true;
      calls.push({ kind: 'showSettingsModal', current, onSave });
    },
  };
}

function createFakePill() {
  let viewMode = 'pill';
  const statuses = [];
  const logs = [];
  const sessionInfos = [];
  return {
    statuses,
    logs,
    sessionInfos,
    getViewMode: () => viewMode,
    setViewMode: (m) => {
      viewMode = m;
    },
    setStatus: (status, nodeId) => {
      statuses.push({ status, nodeId });
    },
    setSessionInfo: (info) => {
      sessionInfos.push(info);
    },
    updateStats: () => {},
    appendLog: (line) => {
      logs.push(line);
    },
    refreshLabels: () => {},
  };
}

function createFakeStats() {
  return {
    starts: 0,
    stops: 0,
    start() {
      this.starts++;
    },
    stop() {
      this.stops++;
    },
  };
}

function createFakeBridge(callbacks, opts = {}) {
  const state = {
    callbacks,
    attachedPorts: [],
    appFrames: [],
    contexts: [],
    enterNonces: [],
    pingCalls: 0,
    destroyed: false,
    windowListenerAttached: false,
    pingResult: opts.pingResult ?? true,
    uncontrolledResult: opts.uncontrolledResult ?? { uncontrolled: false },
    registerEnterNonceError: opts.registerEnterNonceError ?? null,
    attachWindowListener() {
      state.windowListenerAttached = true;
    },
    detachWindowListener() {
      state.windowListenerAttached = false;
    },
    destroy() {
      state.destroyed = true;
    },
    setAppFrame(frame) {
      state.appFrames.push(frame);
    },
    attachBridgePort(port) {
      state.attachedPorts.push(port);
      try {
        port.close?.();
      } catch {
        // ignore
      }
    },
    async pingSw() {
      state.pingCalls++;
      return typeof state.pingResult === 'function' ? await state.pingResult() : state.pingResult;
    },
    async checkUncontrolledRootNav() {
      return typeof state.uncontrolledResult === 'function'
        ? await state.uncontrolledResult()
        : state.uncontrolledResult;
    },
    async registerEnterNonce(nonce, nextPath) {
      if (state.registerEnterNonceError) throw state.registerEnterNonceError;
      state.enterNonces.push({ nonce, nextPath });
    },
    setContext(mux, sandboxOrigin, meta, appFrame, preserveBridge = false) {
      state.contexts.push({ mux, sandboxOrigin, meta, appFrame, preserveBridge });
    },
  };
  return state;
}

function respondBridgeReady(env, sandboxOrigin, tabId, reply = { type: 'P2P_BRIDGE_READY' }) {
  const stageEl = env.byId.get('appStage');
  const bFrame = stageEl.children.find((el) => el.className === 'p2p-hidden-bridge');
  assert.ok(bFrame, 'expected hidden bridge iframe in #appStage');
  bFrame.dispatchEvent('load');
  // Drain MessagePort created during bridge load if any
  const initPost = bFrame.contentWindow.posted[0];
  if (initPost?.transfer?.[0]?.close) {
    initPost.transfer[0].close();
  }
  env.win.dispatchEvent('message', {
    isTrusted: true,
    origin: sandboxOrigin,
    source: bFrame.contentWindow,
    data: { ...reply, tabId },
  });
}

test('PortalController: importing app.ts in Node has zero DOM/network side effects', () => {
  assert.equal(bootPortalApp(), null, 'bootPortalApp MUST return null outside Portal DOM');
  assert.equal(typeof PortalController, 'function');
  assert.equal(typeof SandboxMountManager, 'function');
});

test('PortalController: route parsing, cap= hash scrubbing, form validation & pagehide/pageshow recovery', async () => {
  const env = createFakePortalEnv({
    href: 'https://portal.example/#homeserver?pk=abc123&cap=SECRET_TOKEN_XYZ&path=%2Fdash',
  });
  const createdSessions = [];
  const modals = createFakeModals();
  const pill = createFakePill();
  const stats = createFakeStats();

  const controller = new PortalController({
    win: env.win,
    doc: env.doc,
    metaCfg: makeMetaCfg(),
    tabId: 'tab_test_01',
    createModals: () => modals,
    createPill: () => pill,
    createStatsCollector: () => stats,
    loadIcePrefsFn: () => ({ customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false }),
    createPeerSession: (args) => {
      const sess = {
        args,
        connectCalls: 0,
        destroyed: false,
        mux: { id: createdSessions.length + 1 },
        async connect() {
          this.connectCalls++;
        },
        destroy() {
          this.destroyed = true;
        },
        getPeerConnection: () => null,
        getMux: () => this.mux,
        updateIcePreferences: () => {},
        submitOwnerPassword: async () => {},
        requestCapabilityOp: async () => ({ ok: true }),
        resetCookieSessionAndReconnect: async () => {},
      };
      createdSessions.push(sess);
      return sess;
    },
  });

  controller.start();
  assert.equal(createdSessions.length, 1);
  assert.equal(createdSessions[0].args.nodeId, 'homeserver');
  assert.equal(createdSessions[0].args.pinnedPk, 'abc123');
  assert.equal(createdSessions[0].args.capToken, 'SECRET_TOKEN_XYZ');
  assert.equal(createdSessions[0].connectCalls, 1);
  // cap= MUST be scrubbed from URL via history.replaceState while keeping pk= and path=
  assert.equal(env.replaceHistoryCalls.length, 1);
  assert.equal(env.win.location.hash.includes('cap='), false, 'cap= must be scrubbed from hash');
  assert.ok(env.win.location.hash.includes('pk=abc123'));
  assert.equal(
    pill.logs.some((line) => line.includes('SECRET_TOKEN_XYZ')),
    false,
    'cap token must never be logged in plaintext'
  );

  // Invalid node ID form submission shows error and leaves hash intact
  const prevHash = env.win.location.hash;
  const nodeInput = env.byId.get('nodeIdInput');
  const landingErr = env.byId.get('landingError');
  const landingForm = env.byId.get('landingForm');
  nodeInput.value = 'sbx-reserved';
  let prevented = false;
  landingForm.dispatchEvent('submit', {
    preventDefault() {
      prevented = true;
    },
  });
  assert.equal(prevented, true);
  assert.equal(landingErr.style.display, 'block');
  assert.equal(env.win.location.hash, prevHash);

  // Valid node ID form submission sets hash
  nodeInput.value = 'my-node-1';
  landingForm.dispatchEvent('submit', { preventDefault() {} });
  assert.equal(landingErr.style.display, 'none');
  assert.equal(env.win.location.hash, '#my-node-1');

  // pagehide MUST tear down active session and stop stats
  env.win.dispatchEvent('pagehide');
  assert.equal(createdSessions[0].destroyed, true);
  assert.ok(stats.stops >= 1);
  assert.equal(controller.getActiveNodeId(), '');

  // pageshow(persisted: false) does NOT reconnect
  env.win.dispatchEvent('pageshow', { persisted: false });
  assert.equal(createdSessions.length, 1);

  // pageshow(persisted: true) cleanly recovers session from current hash
  env.win.dispatchEvent('pageshow', { persisted: true });
  assert.equal(createdSessions.length, 2);
  assert.equal(createdSessions[1].args.nodeId, 'my-node-1');

  controller.destroy();
  assert.equal(createdSessions[1].destroyed, true);
});

test('PortalController: capability session marker sets emphasizedCapHint and owner auth clears it', async () => {
  const env = createFakePortalEnv({
    href: 'https://portal.example/#lab?cap=CAP_TOK_1',
  });
  const sessions = [];
  const modals = createFakeModals();
  const pill = createFakePill();
  const stats = createFakeStats();

  const controller = new PortalController({
    win: env.win,
    doc: env.doc,
    metaCfg: makeMetaCfg(),
    tabId: 'tab_cap_marker',
    createModals: () => modals,
    createPill: () => pill,
    createStatsCollector: () => stats,
    loadIcePrefsFn: () => ({ customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false }),
    computeOrigin: async () => 'https://sbx-cap.sandbox.example',
    createBridge: (cbs) => createFakeBridge(cbs),
    createPeerSession: (args) => {
      const sess = {
        args,
        mux: null, // keep mount returning early so test stays focused on marker behavior
        async connect() {},
        destroy() {},
        getPeerConnection: () => null,
        getMux: () => null,
        updateIcePreferences: () => {},
        submitOwnerPassword: async () => {},
        requestCapabilityOp: async () => ({ ok: true }),
        resetCookieSessionAndReconnect: async () => {},
      };
      sessions.push(sess);
      return sess;
    },
  });

  controller.start();
  assert.equal(controller.readCapSessionMarker('lab'), false);

  // Authenticate via capability link -> marker written
  sessions[0].args.callbacks.onAuthenticated(
    makeAuthInfo({ role: 'capability', meta: { ...makeAuthInfo().meta, nodeId: 'lab' } }),
    null
  );
  assert.equal(env.storage.getItem(`${CAP_SESSION_MARKER_PREFIX}lab`), '1');
  assert.equal(controller.readCapSessionMarker('lab'), true);

  // Simulate reload after cap= was scrubbed -> PeerSession requests owner auth with emphasizedCapHint=true
  env.win.location.hash = '#lab';
  env.win.dispatchEvent('hashchange');
  sessions[1].args.callbacks.onAuthRequired('lab');
  const firstAuthModal = modals.calls.filter((c) => c.kind === 'showAuthModal').at(-1);
  assert.equal(firstAuthModal.opts.showCapReloadHint, true);
  assert.equal(firstAuthModal.opts.emphasizedCapHint, true);

  // Authenticating as owner clears marker -> subsequent auth prompt has emphasizedCapHint=false
  sessions[1].args.callbacks.onAuthenticated(
    makeAuthInfo({ role: 'owner', meta: { ...makeAuthInfo().meta, nodeId: 'lab' } }),
    null
  );
  assert.equal(controller.readCapSessionMarker('lab'), false);
  sessions[1].args.callbacks.onAuthRequired('lab');
  const secondAuthModal = modals.calls.filter((c) => c.kind === 'showAuthModal').at(-1);
  assert.equal(secondAuthModal.opts.emphasizedCapHint, false);

  controller.destroy();
});

test('SandboxMountManager: silent reconnect fast path (pingSw alive vs dead), stale mountGeneration abort & BridgeInitError localization', async () => {
  const env = createFakePortalEnv({ href: 'https://portal.example/#homeserver' });
  const modals = createFakeModals();
  const pill = createFakePill();
  const stats = createFakeStats();
  const bridges = [];
  let activeMux = { tag: 'mux-1' };
  let activeSession = null;

  const controller = new PortalController({
    win: env.win,
    doc: env.doc,
    metaCfg: makeMetaCfg(),
    tabId: 'tab_mount_01',
    createModals: () => modals,
    createPill: () => pill,
    createStatsCollector: () => stats,
    loadIcePrefsFn: () => ({ customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false }),
    computeOrigin: async () => 'https://sbx-home.sandbox.example',
    createBridge: (cbs) => {
      const b = createFakeBridge(cbs);
      bridges.push(b);
      return b;
    },
    createPeerSession: (args) => {
      activeSession = {
        args,
        async connect() {},
        destroy() {},
        getPeerConnection: () => null,
        getMux: () => activeMux,
        updateIcePreferences: () => {},
        submitOwnerPassword: async () => {},
        requestCapabilityOp: async () => ({ ok: true }),
        resetCookieSessionAndReconnect: async () => {},
      };
      return activeSession;
    },
  });

  controller.start();
  const mm = controller.getMountManager();
  const authInfo = makeAuthInfo();

  // 1. Initial mount completes cleanly via ephemeral bridge.html
  const mount1 = mm.mount(authInfo, false);
  await waitForCondition(
    () => env.byId.get('appStage').children.some((c) => c.className === 'p2p-hidden-bridge'),
    1_000,
    'initial bridge iframe'
  );
  respondBridgeReady(env, 'https://sbx-home.sandbox.example', 'tab_mount_01');
  await mount1;
  const firstAppFrame = mm.getAppFrame();
  assert.ok(firstAppFrame, 'initial mount must create appFrame');
  assert.equal(mm.getBridgeFrame(), null, 'bridgeFrame must be removed after P2P_BRIDGE_READY');
  assert.equal(bridges[0].enterNonces.length, 1);

  // 2. Silent WebRTC reconnect with SW alive (pingSw=true) preserves appFrame without re-bootstrapping
  activeMux = { tag: 'mux-2' };
  bridges[0].pingResult = true;
  await mm.mount(authInfo, false);
  assert.equal(mm.getAppFrame(), firstAppFrame, 'silent reconnect with live SW must preserve appFrame');
  assert.equal(bridges[0].pingCalls, 1);
  assert.equal(bridges[0].enterNonces.length, 1, 'no new enterNonce needed on fast path');
  assert.equal(bridges[0].contexts.at(-1).preserveBridge, true);
  assert.equal(bridges[0].contexts.at(-1).mux, activeMux);

  // 3. Silent reconnect with SW dead (pingSw=false) detaches appFrame & re-bootstraps
  activeMux = { tag: 'mux-3' };
  bridges[0].pingResult = false;
  const mountDead = mm.mount(authInfo, false);
  await waitForCondition(
    () => env.byId.get('appStage').children.some((c) => c.className === 'p2p-hidden-bridge'),
    1_000,
    're-bootstrap bridge iframe'
  );
  respondBridgeReady(env, 'https://sbx-home.sandbox.example', 'tab_mount_01');
  await mountDead;
  assert.notEqual(mm.getAppFrame(), firstAppFrame, 'dead SW must mount a fresh appFrame');
  assert.equal(bridges[0].enterNonces.length, 2);

  // 4. BridgeInitError localization (P2P_BRIDGE_ERROR -> SW_DENIED)
  bridges[0].pingResult = false;
  const mountErr = mm.mount(authInfo, false);
  await waitForCondition(
    () => env.byId.get('appStage').children.some((c) => c.className === 'p2p-hidden-bridge'),
    1_000,
    'error test bridge iframe'
  );
  respondBridgeReady(env, 'https://sbx-home.sandbox.example', 'tab_mount_01', {
    type: 'P2P_BRIDGE_ERROR',
    code: 'SW_DENIED',
    message: 'ServiceWorker registration blocked by browser policy',
  });
  await mountErr;
  assert.equal(mm.getAppFrame(), null);
  assert.equal(pill.statuses.at(-1).status, 'error');
  assert.ok(pill.logs.some((l) => l.includes('[Bridge] Error (SW_DENIED)')));
  assert.equal(env.byId.get('stageOverlay').style.display, 'flex');
  assert.ok(
    env.byId.get('stageDetailsText').textContent.includes('ServiceWorker registration blocked')
  );

  // 5. Stale mountGeneration abort race: starting a second mount aborts the first mid-flight
  let resolveSlowOrigin;
  const slowOriginPromise = new Promise((r) => {
    resolveSlowOrigin = r;
  });
  let originCall = 0;
  const envRace = createFakePortalEnv({ href: 'https://portal.example/#race' });
  const raceMux = { tag: 'race-mux' };
  const raceController = new PortalController({
    win: envRace.win,
    doc: envRace.doc,
    metaCfg: makeMetaCfg(),
    tabId: 'tab_race',
    createModals: () => createFakeModals(),
    createPill: () => createFakePill(),
    createStatsCollector: () => createFakeStats(),
    loadIcePrefsFn: () => ({ customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false }),
    computeOrigin: async () => {
      originCall++;
      if (originCall === 1) return slowOriginPromise;
      return 'https://sbx-fast.sandbox.example';
    },
    createBridge: (cbs) => createFakeBridge(cbs),
    createPeerSession: (args) => ({
      args,
      async connect() {},
      destroy() {},
      getPeerConnection: () => null,
      getMux: () => raceMux,
      updateIcePreferences: () => {},
      submitOwnerPassword: async () => {},
      requestCapabilityOp: async () => ({ ok: true }),
      resetCookieSessionAndReconnect: async () => {},
    }),
  });
  raceController.start();
  const raceMm = raceController.getMountManager();
  const slowMount = raceMm.mount(authInfo, false);
  const fastMount = raceMm.mount(authInfo, false);
  await waitForCondition(
    () => envRace.byId.get('appStage').children.some((c) => c.className === 'p2p-hidden-bridge'),
    1_000,
    'fast mount bridge iframe'
  );
  respondBridgeReady(envRace, 'https://sbx-fast.sandbox.example', 'tab_race');
  await fastMount;
  const fastFrame = raceMm.getAppFrame();
  assert.ok(fastFrame);
  // Now resolve the stale first mount's origin computation -> MUST be ignored!
  resolveSlowOrigin('https://sbx-stale.sandbox.example');
  await slowMount;
  assert.equal(raceMm.getAppFrame(), fastFrame, 'stale mount must never overwrite newer appFrame');
  assert.equal(raceMm.getActiveSandboxOrigin(), 'https://sbx-fast.sandbox.example');

  controller.destroy();
  raceController.destroy();
});

test('SandboxMountManager & PortalController: uncontrolled root-nav loop guard (MAX=2) and COI owner/cap banner vs public auto-switch', async () => {
  let fakeNow = 100_000;
  const env = createFakePortalEnv({ href: 'https://portal.example/#homeserver?path=%2Fapp' });
  const modals = createFakeModals();
  const pill = createFakePill();
  let bridge = null;
  let activeSession = null;

  const guardMux = { tag: 'mux-guard' };
  const controller = new PortalController({
    win: env.win,
    doc: env.doc,
    metaCfg: makeMetaCfg(),
    tabId: 'tab_guard',
    now: () => fakeNow,
    isGecko: () => false,
    createModals: () => modals,
    createPill: () => pill,
    createStatsCollector: () => createFakeStats(),
    loadIcePrefsFn: () => ({ customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false }),
    computeOrigin: async () => 'https://sbx-guard.sandbox.example',
    createBridge: (cbs) => {
      bridge = createFakeBridge(cbs, {
        uncontrolledResult: { uncontrolled: true, recoveryPath: '/reloaded' },
      });
      return bridge;
    },
    createPeerSession: (args) => {
      activeSession = {
        args,
        async connect() {},
        destroy() {},
        getPeerConnection: () => null,
        getMux: () => guardMux,
        updateIcePreferences: () => {},
        submitOwnerPassword: async () => {},
        requestCapabilityOp: async () => ({ ok: true }),
        resetCookieSessionAndReconnect: async () => {},
      };
      return activeSession;
    },
  });

  controller.start();
  const mm = controller.getMountManager();
  const mountP = mm.mount(makeAuthInfo({ role: 'owner' }), false);
  await waitForCondition(
    () => env.byId.get('appStage').children.some((c) => c.className === 'p2p-hidden-bridge'),
    1_000,
    'guard bridge iframe'
  );
  respondBridgeReady(env, 'https://sbx-guard.sandbox.example', 'tab_guard');
  await mountP;
  const appFrame = mm.getAppFrame();
  assert.equal(bridge.enterNonces.length, 1);

  // Perform MAX_UNCONTROLLED_NAV_RECOVERIES (2) recoveries within the 10s window:
  assert.equal(MAX_UNCONTROLLED_NAV_RECOVERIES, 2);
  await mm.maybeRecoverUncontrolledRootNav(appFrame);
  assert.equal(bridge.enterNonces.length, 2);
  assert.ok(appFrame.src.includes('/__p2p_gw__/enter?'));
  assert.ok(appFrame.src.includes('next=%2Freloaded'));

  fakeNow += 1_000;
  await mm.maybeRecoverUncontrolledRootNav(appFrame);
  assert.equal(bridge.enterNonces.length, 3);

  // 3rd attempt within 10s window MUST trip loop guard and skip re-entry:
  fakeNow += 1_000;
  await mm.maybeRecoverUncontrolledRootNav(appFrame);
  assert.equal(bridge.enterNonces.length, 3, '3rd uncontrolled recovery inside window must be blocked');
  assert.ok(pill.logs.some((l) => l.includes('recovery loop guard tripped')));

  // COI notice for owner shows switch button and does NOT auto-navigate:
  bridge.callbacks.onCoiRequired();
  assert.equal(controller.isCoiNoticeActive(), true);
  assert.equal(env.locationReplaceCalls.length, 0);
  const statusBanner = env.byId.get('statusBanner');
  assert.ok(
    statusBanner.children.some((c) => c.id === 'coiSwitchBtn'),
    'owner COI banner must render Switch button'
  );

  // COI notice for capability guest omits switch button:
  const capMount = mm.mount(makeAuthInfo({ role: 'capability' }), true);
  await flushMicrotasks(10);
  await capMount;
  bridge.callbacks.onCoiRequired();
  assert.equal(controller.isCoiNoticeActive(), true);
  assert.equal(
    statusBanner.children.some((c) => c.id === 'coiSwitchBtn'),
    false,
    'capability guest COI banner must NOT render Switch button'
  );

  // COI notice for public role auto-switches immediately via location.replace(?coi=1):
  const pubMount = mm.mount(makeAuthInfo({ role: 'public' }), false);
  await flushMicrotasks(10);
  await pubMount;
  bridge.callbacks.onCoiRequired();
  assert.equal(env.locationReplaceCalls.length, 1);
  assert.ok(env.locationReplaceCalls[0].includes('?coi=1#homeserver'));

  controller.destroy();
});

test('PortalController & SandboxMountManager: doc-scoped metaCfg DI, win.crypto capability check, stale PeerSession callback isolation & stale isCap tabCapSandboxOrigin guard', async () => {
  // 1. Constructing without explicit metaCfg reads <meta name="p2p-config"> from injected doc (no global document crash)
  //    AND synchronous onOpenChange during createModals does not crash before mountManager is initialized.
  const env = createFakePortalEnv({ href: 'https://portal.example/#nodea' });
  env.doc.querySelector = (sel) => {
    if (sel === 'meta[name="p2p-config"]') {
      return {
        getAttribute(name) {
          if (name !== 'content') return null;
          return JSON.stringify({
            sandboxMode: 'fixed',
            sandboxOrigin: 'https://fixed.sandbox.example',
            sameSiteMode: false,
            version: 'v5.0.5-meta',
          });
        },
      };
    }
    return null;
  };
  env.win.crypto = {}; // missing crypto.subtle -> capability check must fail cleanly via injected win.crypto
  const pill = createFakePill();
  const modals = createFakeModals();
  let syncModalOpenChangeRan = false;
  const createdSessions = [];

  const controller = new PortalController({
    win: env.win,
    doc: env.doc,
    tabId: 'tab_di_guard',
    loadIcePrefsFn: () => ({ customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false }),
    createModals: (_host, modalOpts) => {
      modalOpts.onOpenChange(false);
      syncModalOpenChangeRan = true;
      return modals;
    },
    createPill: () => pill,
    createStatsCollector: () => createFakeStats(),
    createPeerSession: (args) => {
      const sess = {
        args,
        async connect() {},
        destroy() {},
        getPeerConnection: () => null,
        getMux: () => ({ tag: 'mux' }),
        updateIcePreferences: () => {},
        submitOwnerPassword: async () => {},
        requestCapabilityOp: async () => ({ ok: true }),
        resetCookieSessionAndReconnect: async () => {},
      };
      createdSessions.push(sess);
      return sess;
    },
  });

  assert.equal(syncModalOpenChangeRan, true);
  controller.start();
  assert.equal(env.byId.get('versionBadge').textContent, 'v5.0.5-meta');
  // Capability failure on win.crypto (without subtle) blocks PeerSession creation and shows error overlay
  assert.equal(createdSessions.length, 0);
  assert.equal(pill.statuses.at(-1).status, 'error');
  assert.ok(env.byId.get('stageDetailsText').textContent.includes('crypto.subtle'));
  controller.destroy();

  // 2. Stale PeerSession callbacks after route switch MUST be completely ignored
  const envStale = createFakePortalEnv({ href: 'https://portal.example/#node1' });
  const staleModals = createFakeModals();
  const stalePill = createFakePill();
  const staleSessions = [];
  const staleController = new PortalController({
    win: envStale.win,
    doc: envStale.doc,
    metaCfg: makeMetaCfg(),
    tabId: 'tab_stale_cb',
    loadIcePrefsFn: () => ({ customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false }),
    createModals: () => staleModals,
    createPill: () => stalePill,
    createStatsCollector: () => createFakeStats(),
    createPeerSession: (args) => {
      const sess = {
        args,
        async connect() {},
        destroy() {},
        getPeerConnection: () => null,
        getMux: () => null,
        updateIcePreferences: () => {},
        submitOwnerPassword: async () => {},
        requestCapabilityOp: async () => ({ ok: true }),
        resetCookieSessionAndReconnect: async () => {},
      };
      staleSessions.push(sess);
      return sess;
    },
  });
  staleController.start();
  assert.equal(staleSessions.length, 1);

  // Switch route to #node2 -> session #1 is now superseded
  envStale.win.location.hash = '#node2';
  envStale.win.dispatchEvent('hashchange');
  assert.equal(staleSessions.length, 2);
  const statusCountBefore = stalePill.statuses.length;
  const modalCountBefore = staleModals.calls.length;
  const logCountBefore = stalePill.logs.length;

  // Fire every callback on superseded session #1 -> ZERO state mutations allowed
  const deadCbs = staleSessions[0].args.callbacks;
  deadCbs.onStatus('error', 'stale error');
  deadCbs.onLog('[Stale] should never appear');
  deadCbs.onAuthRequired('node1');
  deadCbs.onAuthFailed('BAD_PASS', 'stale failure');
  deadCbs.onDisconnected('stale drop', false);
  assert.equal(deadCbs.onCrossOriginIsolationRequired(), false);
  deadCbs.onAuthenticated(makeAuthInfo({ role: 'capability' }), null);

  assert.equal(stalePill.statuses.length, statusCountBefore);
  assert.equal(staleModals.calls.length, modalCountBefore);
  assert.equal(stalePill.logs.length, logCountBefore);
  assert.equal(staleController.readCapSessionMarker('node2'), false);
  assert.equal(envStale.locationReplaceCalls.length, 0);
  staleController.destroy();

  // 3. Stale isCap=true mount resolving computeOrigin after teardown MUST NOT poison tabCapSandboxOrigin
  let resolveStaleCapOrigin;
  const staleCapOriginPromise = new Promise((r) => {
    resolveStaleCapOrigin = r;
  });
  let capOriginCalls = 0;
  const envCapRace = createFakePortalEnv({ href: 'https://portal.example/#capnode?cap=TOK1' });
  const capMux = { tag: 'cap-mux' };
  const capController = new PortalController({
    win: envCapRace.win,
    doc: envCapRace.doc,
    metaCfg: makeMetaCfg(),
    tabId: 'tab_cap_race',
    loadIcePrefsFn: () => ({ customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false }),
    computeOrigin: async () => {
      capOriginCalls++;
      if (capOriginCalls === 1) return staleCapOriginPromise;
      return 'https://sbx-fresh-cap.sandbox.example';
    },
    createModals: () => createFakeModals(),
    createPill: () => createFakePill(),
    createStatsCollector: () => createFakeStats(),
    createBridge: (cbs) => createFakeBridge(cbs),
    createPeerSession: (args) => ({
      args,
      async connect() {},
      destroy() {},
      getPeerConnection: () => null,
      getMux: () => capMux,
      updateIcePreferences: () => {},
      submitOwnerPassword: async () => {},
      requestCapabilityOp: async () => ({ ok: true }),
      resetCookieSessionAndReconnect: async () => {},
    }),
  });
  capController.start();
  const capMm = capController.getMountManager();
  const staleCapMount = capMm.mount(makeAuthInfo({ role: 'capability' }), true);
  // Abort first session via hashchange to a new capability route, then resolve the stale computeOrigin
  envCapRace.win.location.hash = '#capnode2?cap=TOK2';
  envCapRace.win.dispatchEvent('hashchange');
  resolveStaleCapOrigin('https://sbx-stale-cap.sandbox.example');
  await staleCapMount;

  // Now mount the new capability session -> MUST compute a fresh origin, NOT reuse the stale origin!
  const freshCapMount = capMm.mount(makeAuthInfo({ role: 'capability' }), true);
  await waitForCondition(
    () => envCapRace.byId.get('appStage').children.some((c) => c.className === 'p2p-hidden-bridge'),
    1_000,
    'fresh cap bridge iframe'
  );
  respondBridgeReady(envCapRace, 'https://sbx-fresh-cap.sandbox.example', 'tab_cap_race');
  await freshCapMount;
  assert.equal(capOriginCalls, 2, 'fresh cap session must compute its own origin instead of reusing stale one');
  assert.equal(capMm.getActiveSandboxOrigin(), 'https://sbx-fresh-cap.sandbox.example');
  capController.destroy();
});
