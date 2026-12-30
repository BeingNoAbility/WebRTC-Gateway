import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { loadTsModule } from './_loader.mjs';
import { createFakePortalEnv, waitForCondition } from './_helpers.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '../..');

const [
  appMod,
  authClientMod,
  configMod,
  cookieBusMod,
  frameMod,
  i18nMod,
  identityMod,
  spakeMod,
  tabPathMod,
  cryptoMod,
] = await Promise.all([
  loadTsModule('web/src/portal/app.ts'),
  loadTsModule('web/src/portal/core/auth_client.ts'),
  loadTsModule('web/src/portal/core/config.ts'),
  loadTsModule('web/src/portal/core/cookie_resume_bus.ts'),
  loadTsModule('web/src/protocol/frame.ts'),
  loadTsModule('web/src/portal/i18n.ts'),
  loadTsModule('web/src/shared/identity.ts'),
  loadTsModule('web/src/shared/spake2p.ts'),
  loadTsModule('web/src/portal/core/tab_path_store.ts'),
  loadTsModule('web/src/shared/crypto.ts'),
]);

const { PortalController } = appMod;

function createInMemoryStorage() {
  const map = new Map();
  return {
    get length() {
      return map.size;
    },
    key: (i) => Array.from(map.keys())[i] ?? null,
    getItem: (k) => (map.has(k) ? map.get(k) : null),
    setItem: (k, v) => {
      map.set(String(k), String(v));
    },
    removeItem: (k) => {
      map.delete(String(k));
    },
    clear: () => {
      map.clear();
    },
    _map: map,
  };
}

function createMockBroadcastChannelClass() {
  const channelsByName = new Map();
  const postedLog = [];

  class MockBroadcastChannel {
    constructor(name) {
      this.name = name;
      this.onmessage = null;
      this.closed = false;
      if (!channelsByName.has(name)) {
        channelsByName.set(name, new Set());
      }
      channelsByName.get(name).add(this);
    }
    postMessage(data) {
      if (this.closed) throw new Error('BroadcastChannel is closed');
      const copy = structuredClone(data);
      postedLog.push({ name: this.name, data: copy });
      const peers = Array.from(channelsByName.get(this.name) ?? []);
      queueMicrotask(() => {
        for (const peer of peers) {
          if (peer === this || peer.closed || typeof peer.onmessage !== 'function') continue;
          peer.onmessage({ data: structuredClone(copy) });
        }
      });
    }
    close() {
      this.closed = true;
      channelsByName.get(this.name)?.delete(this);
    }
  }

  return { MockBroadcastChannel, postedLog };
}

function makeFakeSmartPillDom() {
  const winListeners = new Map();
  let innerHtmlWrites = 0;

  class MockClassList {
    constructor(el) {
      this._el = el;
    }
    _tokens() {
      return (this._el.className || '').split(/\s+/).filter(Boolean);
    }
    add(...cls) {
      const s = new Set(this._tokens());
      for (const c of cls) s.add(c);
      this._el.className = [...s].join(' ');
    }
    remove(...cls) {
      const s = new Set(this._tokens());
      for (const c of cls) s.delete(c);
      this._el.className = [...s].join(' ');
    }
    toggle(c, force) {
      const s = new Set(this._tokens());
      const next = force === undefined ? !s.has(c) : Boolean(force);
      if (next) s.add(c);
      else s.delete(c);
      this._el.className = [...s].join(' ');
      return next;
    }
    contains(c) {
      return this._tokens().includes(c);
    }
  }

  class MockEl {
    constructor(tag) {
      this.tagName = tag.toUpperCase();
      this.id = '';
      this.className = '';
      this.textContent = '';
      this.title = '';
      this.hidden = false;
      this.style = {};
      this.dataset = {};
      this.attributes = new Map();
      this.children = [];
      this.parentElement = null;
      this.scrollTop = 0;
      this.scrollHeight = 0;
      this._listeners = new Map();
      this.capturedPointers = new Set();
      this._rect = { left: 1000, top: 700, width: 140, height: 32 };
      this.classList = new MockClassList(this);
      this.isConnected = true;
    }
    get innerHTML() {
      return '';
    }
    set innerHTML(_v) {
      innerHtmlWrites++;
      throw new Error('innerHTML must not be used');
    }
    get firstChild() {
      return this.children[0] ?? null;
    }
    setAttribute(name, value) {
      const v = String(value);
      this.attributes.set(name, v);
      if (name === 'id') this.id = v;
      if (name === 'class') this.className = v;
    }
    getAttribute(name) {
      if (name === 'id' && this.id) return this.id;
      if (name === 'class' && this.className) return this.className;
      return this.attributes.has(name) ? this.attributes.get(name) : null;
    }
    appendChild(child) {
      if (child.parentElement) {
        const idx = child.parentElement.children.indexOf(child);
        if (idx >= 0) child.parentElement.children.splice(idx, 1);
      }
      child.parentElement = this;
      this.children.push(child);
      return child;
    }
    append(...nodes) {
      for (const n of nodes) this.appendChild(n);
    }
    removeChild(child) {
      const idx = this.children.indexOf(child);
      if (idx >= 0) {
        this.children.splice(idx, 1);
        child.parentElement = null;
      }
      return child;
    }
    replaceChildren(...nodes) {
      for (const c of this.children) c.parentElement = null;
      this.children = [];
      for (const n of nodes) this.appendChild(n);
    }
    remove() {
      if (this.parentElement) this.parentElement.removeChild(this);
    }
    addEventListener(type, fn) {
      if (!this._listeners.has(type)) this._listeners.set(type, new Set());
      this._listeners.get(type).add(fn);
    }
    dispatchEvent(type, ev = {}) {
      const event = {
        type,
        target: this,
        preventDefault() {},
        stopPropagation() {},
        ...ev,
      };
      for (const fn of this._listeners.get(type) ?? []) fn(event);
    }
    click() {
      this.dispatchEvent('click');
    }
    focus() {
      doc.activeElement = this;
    }
    setPointerCapture(pointerId) {
      this.capturedPointers.add(pointerId);
    }
    releasePointerCapture(pointerId) {
      this.capturedPointers.delete(pointerId);
    }
    closest(sel) {
      const tags = sel.split(',').map((s) => s.trim().toUpperCase());
      let cur = this;
      while (cur) {
        if (tags.includes(cur.tagName)) return cur;
        cur = cur.parentElement;
      }
      return null;
    }
    getBoundingClientRect() {
      const l = Number.parseFloat(this.style.left);
      const t = Number.parseFloat(this.style.top);
      return {
        left: Number.isFinite(l) ? l : this._rect.left,
        top: Number.isFinite(t) ? t : this._rect.top,
        width: this._rect.width,
        height: this._rect.height,
      };
    }
    querySelectorAll(sel) {
      const out = [];
      const walk = (el) => {
        for (const ch of el.children) {
          if (sel.startsWith('.') && ch.classList.contains(sel.slice(1))) out.push(ch);
          else if (sel.startsWith('#') && ch.id === sel.slice(1)) out.push(ch);
          walk(ch);
        }
      };
      walk(this);
      return out;
    }
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] ?? null;
    }
  }

  const doc = {
    documentElement: new MockEl('html'),
    body: new MockEl('body'),
    activeElement: null,
    createElement: (tag) => new MockEl(tag),
  };
  const win = {
    innerWidth: 1280,
    innerHeight: 800,
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, new Set());
      winListeners.get(type).add(fn);
    },
    removeEventListener(type, fn) {
      winListeners.get(type)?.delete(fn);
    },
    dispatchEvent(type, ev = {}) {
      for (const fn of winListeners.get(type) ?? []) fn(ev);
    },
  };
  const localStorageMock = createInMemoryStorage();

  const saved = {
    window: Object.getOwnPropertyDescriptor(globalThis, 'window'),
    document: Object.getOwnPropertyDescriptor(globalThis, 'document'),
    Element: Object.getOwnPropertyDescriptor(globalThis, 'Element'),
    localStorage: Object.getOwnPropertyDescriptor(globalThis, 'localStorage'),
    requestAnimationFrame: Object.getOwnPropertyDescriptor(globalThis, 'requestAnimationFrame'),
    cancelAnimationFrame: Object.getOwnPropertyDescriptor(globalThis, 'cancelAnimationFrame'),
  };

  Object.defineProperty(globalThis, 'window', { configurable: true, value: win });
  Object.defineProperty(globalThis, 'document', { configurable: true, value: doc });
  Object.defineProperty(globalThis, 'Element', { configurable: true, value: MockEl });
  Object.defineProperty(globalThis, 'localStorage', { configurable: true, value: localStorageMock });
  Object.defineProperty(globalThis, 'requestAnimationFrame', { configurable: true, value: undefined });
  Object.defineProperty(globalThis, 'cancelAnimationFrame', { configurable: true, value: undefined });

  const restore = () => {
    for (const [k, desc] of Object.entries(saved)) {
      if (desc) Object.defineProperty(globalThis, k, desc);
      else delete globalThis[k];
    }
  };

  return {
    win,
    doc,
    localStorageMock,
    getInnerHtmlWrites: () => innerHtmlWrites,
    getWindowListenerCount: (type) => winListeners.get(type)?.size ?? 0,
    restore,
  };
}

function makeSignedCapToken(payloadObj) {
  const rawJson = new TextEncoder().encode(JSON.stringify(payloadObj));
  return `${cryptoMod.base64UrlEncode(rawJson)}.${'A'.repeat(86)}`;
}

// ============================================================================
// BB-001: Same-browser multi-tab HttpOnly CookieJar sharing via BroadcastChannel
// ============================================================================
test('BB-001: AuthClient & CookieResumeBus share owner/public tokens via pure-memory BroadcastChannel, enforce strict tuple + capability isolation, broadcast clear, and honor channelGen', async () => {
  const origBC = Object.getOwnPropertyDescriptor(globalThis, 'BroadcastChannel');
  const origSession = Object.getOwnPropertyDescriptor(globalThis, 'sessionStorage');
  const origLocal = Object.getOwnPropertyDescriptor(globalThis, 'localStorage');
  const { MockBroadcastChannel, postedLog } = createMockBroadcastChannelClass();
  const localStore = createInMemoryStorage();
  const tabASession = createInMemoryStorage();
  let activeSessionStorage = tabASession;

  Object.defineProperty(globalThis, 'BroadcastChannel', {
    configurable: true,
    value: MockBroadcastChannel,
  });
  Object.defineProperty(globalThis, 'localStorage', {
    configurable: true,
    value: localStore,
  });
  Object.defineProperty(globalThis, 'sessionStorage', {
    configurable: true,
    get: () => activeSessionStorage,
  });
  identityMod.clearMemoryTofuStoreForTests();

  const createdClients = [];
  const createClient = ({ nodeId, portalOrigin = 'https://portal.example', capToken = '' }) => {
    const sentResponses = [];
    const ac = new authClientMod.AuthClient(nodeId, portalOrigin, false, '', capToken, {
      onStatus() {},
      onLog() {},
      onAuthRequired() {},
      onAuthFailed() {},
      onFatalSecurityError(reason) {
        throw new Error(`unexpected fatal: ${reason}`);
      },
      onAuthenticated() {},
    });
    createdClients.push(ac);
    const mux = {
      sendControlFrame(type, payload) {
        if (type === frameMod.FrameType.AUTH_RESPONSE) {
          sentResponses.push(JSON.parse(new TextDecoder().decode(payload)));
        }
      },
      setMaxMessageSize() {},
    };
    return { ac, mux, sentResponses };
  };

  try {
    // 1. Public Tab A authenticates and receives resume token 'pub-tok-1'
    const tabA = createClient({ nodeId: 'memos' });
    const genA = tabA.ac.beginChannel({
      mux: tabA.mux,
      offerDesc: { fp: 'aa' },
      answerDesc: { fp: 'bb' },
      visitorNonce: 'v1',
      agentPkB64: 'pkA',
      verifiedPkHash: 'pkHashMemosA',
      verifiedKeyStatus: 'tofu_matched',
    });
    await tabA.ac.handleControlFrame(genA, {
      streamId: 0,
      type: frameMod.FrameType.AUTH_CHALLENGE,
      flags: 0,
      payload: new TextEncoder().encode(JSON.stringify({ agent_nonce: 'an1', auth_methods: ['public'] })),
    });
    await tabA.ac.handleControlFrame(genA, {
      streamId: 0,
      type: frameMod.FrameType.AUTH_RESULT,
      flags: 0,
      payload: new TextEncoder().encode(
        JSON.stringify({
          ok: true,
          role: 'public',
          cookie_resume_token: 'pub-tok-1',
          meta: { nodeId: 'memos', backendOrigin: 'http://192.0.2.10:5230', initialCookies: [] },
        })
      ),
    });
    assert.equal(localStore.length, 0, 'BB-001: cookie_resume_token MUST NEVER be written to localStorage');

    // 2. Sibling Tab B (brand new empty sessionStorage) queries live Tab A and receives 'pub-tok-1' immediately!
    const tabBSession = createInMemoryStorage();
    activeSessionStorage = tabBSession;
    const tabB = createClient({ nodeId: 'memos' });
    const t0 = Date.now();
    const genB = tabB.ac.beginChannel({
      mux: tabB.mux,
      offerDesc: { fp: 'aa' },
      answerDesc: { fp: 'bb' },
      visitorNonce: 'v2',
      agentPkB64: 'pkA',
      verifiedPkHash: 'pkHashMemosA',
      verifiedKeyStatus: 'tofu_matched',
    });
    await tabB.ac.handleControlFrame(genB, {
      streamId: 0,
      type: frameMod.FrameType.AUTH_CHALLENGE,
      flags: 0,
      payload: new TextEncoder().encode(JSON.stringify({ agent_nonce: 'an2', auth_methods: ['public'] })),
    });
    const elapsedMs = Date.now() - t0;
    assert.equal(tabB.sentResponses[0]?.cookie_resume_token, 'pub-tok-1');
    assert.ok(elapsedMs < 40, `BB-001: sibling reply should resolve immediately (<40ms), got ${elapsedMs}ms`);
    await tabB.ac.handleControlFrame(genB, {
      streamId: 0,
      type: frameMod.FrameType.AUTH_RESULT,
      flags: 0,
      payload: new TextEncoder().encode(
        JSON.stringify({
          ok: true,
          role: 'public',
          cookie_resume_token: 'pub-tok-1',
          meta: { nodeId: 'memos', backendOrigin: 'http://192.0.2.10:5230', initialCookies: [] },
        })
      ),
    });
    assert.equal(localStore.length, 0, 'BB-001: localStorage must stay completely untouched');

    // 3. Owner SPAKE2+ Tab A -> Sibling Owner Tab B shares owner token from RAM (and NEVER leaks to public!)
    activeSessionStorage = createInMemoryStorage();
    const ownerA = createClient({ nodeId: 'nas' });
    const ownerB = createClient({ nodeId: 'nas' });
    const ownerCreds = await spakeMod.deriveSPAKE2PProverCreds('owner-secret-bb001', 'nas', 'agentPkNas');
    const shareVA = spakeMod.spake2pComputeShareVForTest(ownerCreds.w0, 12345n);
    const shareVB = spakeMod.spake2pComputeShareVForTest(ownerCreds.w0, 67890n);
    const spakeCtxA = spakeMod.buildSPAKE2PContext('nas', 'aa', 'bb', 'agentPkNas', 'vnA', 'anA');
    const fixedXBytes = new Uint8Array(40).fill(0x07);
    const expectedProverA = await spakeMod.spake2pProverComputeWithScalar(
      ownerCreds,
      spakeMod.bytesToBigint(fixedXBytes),
      spakeCtxA,
      new TextEncoder().encode('webrtc-gateway-visitor'),
      new TextEncoder().encode('webrtc-gateway-agent'),
      shareVA
    );
    await ownerA.ac.deriveOwnerCredentials('owner-secret-bb001', 'agentPkNas');
    const genOwnerA = ownerA.ac.beginChannel({
      mux: ownerA.mux,
      offerDesc: { fp: 'aa' },
      answerDesc: { fp: 'bb' },
      visitorNonce: 'vnA',
      agentPkB64: 'agentPkNas',
      verifiedPkHash: 'pkHashNas',
      verifiedKeyStatus: 'tofu_matched',
    });
    const origGetRandomValues = crypto.getRandomValues.bind(crypto);
    crypto.getRandomValues = (arr) => {
      if (arr instanceof Uint8Array && arr.length === 40) {
        arr.fill(0x07);
        return arr;
      }
      return origGetRandomValues(arr);
    };
    try {
      await ownerA.ac.handleControlFrame(genOwnerA, {
        streamId: 0,
        type: frameMod.FrameType.AUTH_CHALLENGE,
        flags: 0,
        payload: new TextEncoder().encode(
          JSON.stringify({
            agent_nonce: 'anA',
            auth_methods: ['spake2p'],
            share_v: cryptoMod.base64UrlEncode(shareVA),
          })
        ),
      });
    } finally {
      crypto.getRandomValues = origGetRandomValues;
    }
    await ownerA.ac.handleControlFrame(genOwnerA, {
      streamId: 0,
      type: frameMod.FrameType.AUTH_RESULT,
      flags: 0,
      payload: new TextEncoder().encode(
        JSON.stringify({
          ok: true,
          role: 'owner',
          confirm_v: cryptoMod.base64UrlEncode(expectedProverA.expectedConfirmV),
          cookie_resume_token: 'owner-tok-nas-1',
          meta: { nodeId: 'nas', backendOrigin: 'http://192.0.2.11:8080', initialCookies: [] },
        })
      ),
    });

    // Owner Tab B with empty sessionStorage queries live Owner Tab A!
    activeSessionStorage = createInMemoryStorage();
    await ownerB.ac.deriveOwnerCredentials('owner-secret-bb001', 'agentPkNas');
    const genOwnerB = ownerB.ac.beginChannel({
      mux: ownerB.mux,
      offerDesc: { fp: 'aa' },
      answerDesc: { fp: 'bb' },
      visitorNonce: 'vnB',
      agentPkB64: 'agentPkNas',
      verifiedPkHash: 'pkHashNas',
      verifiedKeyStatus: 'tofu_matched',
    });
    await ownerB.ac.handleControlFrame(genOwnerB, {
      streamId: 0,
      type: frameMod.FrameType.AUTH_CHALLENGE,
      flags: 0,
      payload: new TextEncoder().encode(
        JSON.stringify({
          agent_nonce: 'anB',
          auth_methods: ['spake2p'],
          share_v: cryptoMod.base64UrlEncode(shareVB),
        })
      ),
    });
    assert.equal(ownerB.sentResponses[0]?.cookie_resume_token, 'owner-tok-nas-1');
    const fakeShareV = cryptoMod.base64UrlEncode(shareVB);

    // 4. Negative isolation checks:
    // 4a. Capability guest MUST NEVER query or receive sibling owner/public tokens!
    const queriesBeforeCap = postedLog.length;
    const capClient = createClient({ nodeId: 'memos', capToken: 'cap-secret-123' });
    const genCap = capClient.ac.beginChannel({
      mux: capClient.mux,
      offerDesc: { fp: 'aa' },
      answerDesc: { fp: 'bb' },
      visitorNonce: 'vcap',
      agentPkB64: 'pkA',
      verifiedPkHash: 'pkHashMemosA',
      verifiedKeyStatus: 'tofu_matched',
    });
    await capClient.ac.handleControlFrame(genCap, {
      streamId: 0,
      type: frameMod.FrameType.AUTH_CHALLENGE,
      flags: 0,
      payload: new TextEncoder().encode(JSON.stringify({ agent_nonce: 'ancap', auth_methods: ['cap'] })),
    });
    assert.equal(capClient.sentResponses[0]?.cookie_resume_token, undefined);
    assert.equal(postedLog.length, queriesBeforeCap, 'capability AuthClient must NEVER touch BroadcastChannel');

    // 4b. Different nodeId, different verifiedPkHash, different role, and different portalOrigin MUST NEVER match!
    const wrongNode = createClient({ nodeId: 'other-node' });
    const wrongPk = createClient({ nodeId: 'memos' });
    const wrongRole = createClient({ nodeId: 'nas' }); // ownerA has 'owner', wrongRole uses 'public'
    const wrongOrigin = createClient({ nodeId: 'memos', portalOrigin: 'https://other-portal.example' });
    for (const [label, c, pkHash] of [
      ['wrong nodeId', wrongNode, 'pkHashMemosA'],
      ['wrong verifiedPkHash', wrongPk, 'pkHashEvil'],
      ['wrong role (public vs owner)', wrongRole, 'pkHashNas'],
      ['wrong portalOrigin', wrongOrigin, 'pkHashMemosA'],
    ]) {
      activeSessionStorage = createInMemoryStorage();
      const g = c.ac.beginChannel({
        mux: c.mux,
        offerDesc: { fp: 'aa' },
        answerDesc: { fp: 'bb' },
        visitorNonce: 'vx',
        agentPkB64: 'pkX',
        verifiedPkHash: pkHash,
        verifiedKeyStatus: 'tofu_matched',
      });
      await c.ac.handleControlFrame(g, {
        streamId: 0,
        type: frameMod.FrameType.AUTH_CHALLENGE,
        flags: 0,
        payload: new TextEncoder().encode(
          JSON.stringify({ agent_nonce: 'anx', auth_methods: ['public'], share_v: fakeShareV })
        ),
      });
      assert.equal(c.sentResponses[0]?.cookie_resume_token, undefined, `BB-001 isolation failed for ${label}`);
    }

    // 5. Reset Sandbox (`clearCookieResumeToken`) broadcasts COOKIE_RESUME_CLEAR to sibling Tab B!
    activeSessionStorage = tabBSession;
    assert.equal(
      tabBSession.getItem('p2p_gw_cookie_resume_v1:memos:pkHashMemosA:public'),
      'pub-tok-1',
      'Tab B must hold sessionStorage token prior to sibling Reset Sandbox'
    );
    tabA.ac.clearCookieResumeToken();
    await new Promise((r) => queueMicrotask(r));
    assert.equal(
      tabBSession.getItem('p2p_gw_cookie_resume_v1:memos:pkHashMemosA:public'),
      null,
      'BB-001: COOKIE_RESUME_CLEAR must wipe sibling Tab B sessionStorage token'
    );
    // New Tab C opening memos after Reset Sandbox MUST get undefined (both Tab A and Tab B cleared RAM + sessionStorage)!
    activeSessionStorage = createInMemoryStorage();
    const tabC = createClient({ nodeId: 'memos' });
    const genC = tabC.ac.beginChannel({
      mux: tabC.mux,
      offerDesc: { fp: 'aa' },
      answerDesc: { fp: 'bb' },
      visitorNonce: 'vc',
      agentPkB64: 'pkA',
      verifiedPkHash: 'pkHashMemosA',
      verifiedKeyStatus: 'tofu_matched',
    });
    await tabC.ac.handleControlFrame(genC, {
      streamId: 0,
      type: frameMod.FrameType.AUTH_CHALLENGE,
      flags: 0,
      payload: new TextEncoder().encode(JSON.stringify({ agent_nonce: 'anc', auth_methods: ['public'] })),
    });
    assert.equal(tabC.sentResponses[0]?.cookie_resume_token, undefined, 'cleared sibling tabs must not hand out stale token');

    // 6. Stale channelGen guard: replacing channel mid-query must abort stale AUTH_RESPONSE!
    const raceTab = createClient({ nodeId: 'race-node' });
    const genRace1 = raceTab.ac.beginChannel({
      mux: raceTab.mux,
      offerDesc: { fp: 'aa' },
      answerDesc: { fp: 'bb' },
      visitorNonce: 'vr1',
      agentPkB64: 'pkR',
      verifiedPkHash: 'pkHashRace',
      verifiedKeyStatus: 'tofu_matched',
    });
    const inFlight = raceTab.ac.handleControlFrame(genRace1, {
      streamId: 0,
      type: frameMod.FrameType.AUTH_CHALLENGE,
      flags: 0,
      payload: new TextEncoder().encode(JSON.stringify({ agent_nonce: 'anr1', auth_methods: ['public'] })),
    });
    raceTab.ac.resetChannel('channel replaced mid-query');
    await inFlight;
    assert.equal(raceTab.sentResponses.length, 0, 'BB-001: stale channelGen must abort AUTH_RESPONSE');
  } finally {
    for (const ac of createdClients) ac.destroy();
    identityMod.clearMemoryTofuStoreForTests();
    if (origBC) Object.defineProperty(globalThis, 'BroadcastChannel', origBC);
    else delete globalThis.BroadcastChannel;
    if (origSession) Object.defineProperty(globalThis, 'sessionStorage', origSession);
    else delete globalThis.sessionStorage;
    if (origLocal) Object.defineProperty(globalThis, 'localStorage', origLocal);
    else delete globalThis.localStorage;
  }
});

test('BB-001 negative: CookieResumeBus degrades cleanly when BroadcastChannel is undefined or throws', async () => {
  const origBC = Object.getOwnPropertyDescriptor(globalThis, 'BroadcastChannel');
  try {
    Object.defineProperty(globalThis, 'BroadcastChannel', { configurable: true, value: undefined });
    const bus1 = new cookieBusMod.CookieResumeBus('https://portal.example', 'n1', {
      getActiveToken: () => 'tok',
      onRemoteClear: () => {},
    });
    assert.equal(await bus1.queryToken('pk1', 'owner'), '');
    bus1.broadcastClear('pk1', 'owner');
    bus1.close();

    Object.defineProperty(globalThis, 'BroadcastChannel', {
      configurable: true,
      value: class ThrowingBC {
        constructor() {
          throw new Error('SecurityError: BroadcastChannel blocked');
        }
      },
    });
    const bus2 = new cookieBusMod.CookieResumeBus('https://portal.example', 'n1', {
      getActiveToken: () => 'tok',
      onRemoteClear: () => {},
    });
    assert.equal(await bus2.queryToken('pk1', 'public'), '');
    bus2.broadcastClear('pk1', 'public');
    bus2.close();
  } finally {
    if (origBC) Object.defineProperty(globalThis, 'BroadcastChannel', origBC);
    else delete globalThis.BroadcastChannel;
  }
});

// ============================================================================
// BB-003 ① & ④: Fingerprint nowrap + SmartPill drag/mode persistence (NEVER 'hidden') + clamping
// ============================================================================
test('BB-003 ① & ④: SmartPill wraps fingerprint in .p2p-pill-fp, persists coords & pill|minimized (NEVER hidden), and clamps on init & resize', async () => {
  const dom = makeFakeSmartPillDom();
  try {
    dom.localStorageMock.setItem('p2p_gw_lang', 'en');
    const smartPillMod = await loadTsModule('web/src/portal/ui/smart_pill.ts', { fresh: true });
    const { SmartPill, SMART_PILL_PREFS_STORAGE_KEY } = smartPillMod;

    // 1. Fingerprint wraps inside .p2p-pill-fp with zero innerHTML
    const host1 = dom.doc.createElement('div');
    dom.doc.body.appendChild(host1);
    const pill1 = new SmartPill(host1, {
      onShare: () => {},
      onSettings: () => {},
      onReconnect: () => {},
    });
    pill1.setSessionInfo({
      nodeId: 'memos',
      role: 'owner',
      pkHash: 'AbCdEf1234567890XyZ',
      version: 'v5.1.0',
      sameSiteMode: false,
    });
    const fpEl = host1.querySelector('.p2p-pill-fp');
    assert.ok(fpEl, 'BB-003 ①: SmartPill must wrap 12-char fingerprint in .p2p-pill-fp');
    assert.equal(fpEl.textContent, 'AbCdEf123456…');
    assert.equal(dom.getInnerHtmlWrites(), 0);

    // 2. Drag + minimize persist to localStorage; 'hidden' is NEVER persisted!
    const pillBtn = host1.querySelector('.p2p-pill-btn');
    pillBtn.dispatchEvent('pointerdown', { pointerId: 1, pointerType: 'mouse', button: 0, clientX: 1010, clientY: 710 });
    dom.win.dispatchEvent('pointermove', { pointerId: 1, pointerType: 'mouse', button: 0, clientX: 210, clientY: 160 });
    dom.win.dispatchEvent('pointerup', { pointerId: 1, pointerType: 'mouse', button: 0, clientX: 210, clientY: 160 });
    const afterDragSaved = JSON.parse(dom.localStorageMock.getItem(SMART_PILL_PREFS_STORAGE_KEY));
    assert.equal(afterDragSaved.mode, 'pill');
    assert.equal(afterDragSaved.left, 200);
    assert.equal(afterDragSaved.top, 150);

    pill1.setViewMode('minimized');
    const afterMinSaved = JSON.parse(dom.localStorageMock.getItem(SMART_PILL_PREFS_STORAGE_KEY));
    assert.equal(afterMinSaved.mode, 'minimized');
    assert.equal(afterMinSaved.left, 200);
    assert.equal(afterMinSaved.top, 150);

    // Clicking Hide MUST NOT persist 'hidden'!
    pill1.setViewMode('hidden');
    assert.equal(pill1.getViewMode(), 'hidden');
    const afterHideSaved = JSON.parse(dom.localStorageMock.getItem(SMART_PILL_PREFS_STORAGE_KEY));
    assert.equal(afterHideSaved.mode, 'minimized', 'BB-003 ④: hidden mode MUST NEVER be persisted');
    pill1.destroy();

    // 3. Re-initializing SmartPill restores 'minimized' + persisted coords clamped to viewport!
    const host2 = dom.doc.createElement('div');
    dom.doc.body.appendChild(host2);
    const pill2 = new SmartPill(host2, {
      onShare: () => {},
      onSettings: () => {},
      onReconnect: () => {},
    });
    assert.equal(pill2.getViewMode(), 'minimized');
    assert.equal(host2.style.left, '200px');
    assert.equal(host2.style.top, '150px');

    // Shrinking viewport on resize reclamps HUD into visible mobile bounds (390x844)!
    dom.win.innerWidth = 300;
    dom.win.innerHeight = 140;
    dom.win.dispatchEvent('resize');
    assert.ok(Number.parseInt(host2.style.left, 10) <= 300 - 140 - 8, `left must clamp on resize, got ${host2.style.left}`);
    assert.ok(Number.parseInt(host2.style.top, 10) <= 140 - 32 - 8, `top must clamp on resize, got ${host2.style.top}`);
    pill2.destroy();

    // 4. Negative: tampered localStorage with mode='hidden' and wild coords MUST restore 'pill' clamped inside viewport!
    dom.win.innerWidth = 390;
    dom.win.innerHeight = 844;
    dom.localStorageMock.setItem(
      SMART_PILL_PREFS_STORAGE_KEY,
      JSON.stringify({ mode: 'hidden', left: 99999, top: -500 })
    );
    const host3 = dom.doc.createElement('div');
    dom.doc.body.appendChild(host3);
    const pill3 = new SmartPill(host3, {
      onShare: () => {},
      onSettings: () => {},
      onReconnect: () => {},
    });
    assert.equal(pill3.getViewMode(), 'pill', 'tampered hidden mode in localStorage must fall back to pill');
    assert.equal(host3.style.left, `${390 - 140 - 8}px`);
    assert.equal(host3.style.top, '8px');
    pill3.destroy();
  } finally {
    dom.restore();
  }
});

// ============================================================================
// BB-003 ② & ③ + BB-006 + BB-009: Drawer close/focus, Unified Single-Banner, Cap Guidance & COI Flow
// ============================================================================
test('BB-003 ② & ③ + BB-006 + BB-009: drawer closes with focusTrigger before modal, single-banner suppresses duplicates without hiding download/COI, and COI uses flex flow', async () => {
  const env = createFakePortalEnv({ href: 'https://portal.example/#homeserver' });
  const events = [];
  let modalOpen = false;
  const sessions = [];
  const bridges = [];

  const modals = {
    isOpen: () => modalOpen,
    close: () => {
      modalOpen = false;
    },
    closeAuthModal: () => {
      modalOpen = false;
    },
    showAuthModal: () => {
      modalOpen = true;
      events.push('showAuthModal');
    },
    showKeyMismatchModal: () => {
      modalOpen = true;
      events.push('showKeyMismatchModal');
    },
    showShareModal: () => {
      modalOpen = true;
      events.push('showShareModal');
    },
    showSettingsModal: () => {
      modalOpen = true;
      events.push('showSettingsModal');
    },
  };

  let pillHandlers = null;
  let pillExpanded = true;
  const pill = {
    getViewMode: () => 'pill',
    setViewMode: () => {},
    setExpanded: (open) => {
      pillExpanded = open;
      events.push(`pill.setExpanded(${open})`);
    },
    focusTrigger: () => {
      events.push('pill.focusTrigger');
    },
    setStatus: () => {},
    setSessionInfo: () => {},
    updateStats: () => {},
    appendLog: () => {},
    refreshLabels: () => {},
  };

  let activeMux = { tag: 'mux-bb' };
  const controller = new PortalController({
    win: env.win,
    doc: env.doc,
    metaCfg: { sandboxOrigin: 'https://*.sandbox.example', sandboxMode: 'wildcard', sameSiteMode: false, version: 'v5.1.0' },
    tabId: 'tab_bb_ui',
    loadIcePrefsFn: () => ({ customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false }),
    createModals: (_host, opts) => {
      const origShowAuth = modals.showAuthModal;
      modals.showAuthModal = (...args) => {
        origShowAuth(...args);
        opts.onOpenChange?.(true);
      };
      return modals;
    },
    createPill: (_host, handlers) => {
      pillHandlers = handlers;
      return pill;
    },
    createStatsCollector: () => ({ start() {}, stop() {} }),
    computeOrigin: async () => 'https://sbx-bb.sandbox.example',
    createBridge: (cbs) => {
      const b = {
        cbs,
        attachWindowListener() {},
        detachWindowListener() {},
        destroy() {},
        setAppFrame() {},
        attachBridgePort(p) {
          p.close?.();
        },
        pingSw: async () => true,
        checkUncontrolledRootNav: async () => ({ uncontrolled: false }),
        registerEnterNonce: async () => {},
        setContext() {},
      };
      bridges.push(b);
      return b;
    },
    createPeerSession: (args) => {
      const sess = {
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
      sessions.push(sess);
      return sess;
    },
  });

  controller.start();
  const statusBanner = env.byId.get('statusBanner');
  const stageOverlay = env.byId.get('stageOverlay');

  // BB-003 ③: Initial connecting state shows #stageOverlay and hides floating #statusBanner
  assert.equal(stageOverlay.style.display, 'flex');
  assert.equal(statusBanner.style.display, 'none', 'connecting #stageOverlay must suppress duplicate #statusBanner');

  // BB-003 ③: Password modal (onAuthRequired) keeps #statusBanner hidden and collapses any open SmartPill drawer!
  pillExpanded = true;
  sessions[0].args.callbacks.onStatus('auth_required', 'Access secret required');
  sessions[0].args.callbacks.onAuthRequired('homeserver');
  assert.equal(statusBanner.style.display, 'none', 'onAuthRequired must suppress duplicate #statusBanner');
  assert.equal(pillExpanded, false, 'opening Auth modal must collapse any open SmartPill drawer');

  // BB-006 + M6 RATE_LIMITED: error stage overlay suppresses floating #statusBanner!
  modalOpen = false;
  sessions[0].args.callbacks.onStatus('error', '[RATE_LIMITED] retry after 60s');
  assert.equal(stageOverlay.style.display, 'flex');
  assert.equal(statusBanner.style.display, 'none', 'RATE_LIMITED stage card must suppress duplicate #statusBanner');

  // BB-003 ②: Opening Settings and Share from SmartPill collapses drawer & moves focus to trigger BEFORE opening modal!
  events.length = 0;
  pillExpanded = true;
  pillHandlers.onSettings();
  assert.equal(pillExpanded, false);
  assert.deepEqual(events, ['pill.setExpanded(false)', 'pill.focusTrigger', 'showSettingsModal']);

  events.length = 0;
  pillExpanded = true;
  pillHandlers.onShare();
  assert.equal(pillExpanded, false);
  assert.deepEqual(events, ['pill.setExpanded(false)', 'pill.focusTrigger', 'showShareModal']);

  // Mount appFrame so hasAppFrame() === true -> download banner & COI flow banner MUST display!
  modalOpen = false;
  const mm = controller.getMountManager();
  const mountP = mm.mount(
    {
      role: 'owner',
      pkHash: 'pkHashBannerTest',
      meta: { nodeId: 'homeserver', backendOrigin: 'http://192.0.2.10:8080', sameSiteMode: false, initialCookies: [] },
    },
    false
  );
  await waitForCondition(
    () => env.byId.get('appStage').children.some((c) => c.className === 'p2p-hidden-bridge'),
    1_000,
    'bridge iframe'
  );
  const bFrame = env.byId.get('appStage').children.find((c) => c.className === 'p2p-hidden-bridge');
  bFrame.dispatchEvent('load');
  bFrame.contentWindow.posted[0]?.transfer?.[0]?.close?.();
  env.win.dispatchEvent('message', {
    isTrusted: true,
    origin: 'https://sbx-bb.sandbox.example',
    source: bFrame.contentWindow,
    data: { type: 'P2P_BRIDGE_READY', tabId: 'tab_bb_ui' },
  });
  await mountP;

  // Root download banner stays visible when appFrame is mounted
  bridges[0].cbs.onRootDownloadStarted('archive.zip');
  assert.equal(statusBanner.style.display, 'block');
  assert.ok(statusBanner.textContent.includes('archive.zip'));

  // Reconnect status banner stays visible when appFrame is mounted
  sessions[0].args.callbacks.onStatus('connecting', 'reconnecting');
  assert.equal(statusBanner.style.display, 'block');

  // BB-009: COI banner uses existing #statusBanner with display: 'flex' and preserves #coiSwitchBtn
  bridges[0].cbs.onCoiRequired();
  assert.equal(statusBanner.style.display, 'flex', 'BB-009: COI flow banner must use display: flex');
  assert.equal(statusBanner.className, 'p2p-status-banner p2p-status-coi');
  assert.ok(statusBanner.children.some((c) => c.id === 'coiSwitchBtn'));

  // BB-006: Capability link rejection hides #statusBanner and shows reopen guidance in #stageDesc!
  env.win.location.hash = '#homeserver?cap=REVOKED_TOK';
  env.win.dispatchEvent('hashchange');
  sessions[1].args.callbacks.onAuthFailed('CAP_REVOKED_OR_FULL', 'capability token revoked or max_conns reached');
  assert.equal(stageOverlay.style.display, 'flex');
  assert.equal(statusBanner.style.display, 'none', 'BB-006: cap error card must suppress duplicate #statusBanner');
  assert.ok(env.byId.get('stageDesc').textContent.length > 20);

  controller.destroy();
});

// ============================================================================
// BB-003 ⑤: Single-tab sessionStorage F5 deep-link recovery + all security guards
// ============================================================================
test('BB-003 ⑤: Single-tab sessionStorage F5 deep-link recovery preserves path across reload without touching location.hash and enforces all guards', async () => {
  // Pure helper boundary checks
  assert.equal(configMod.parseRouteHash('#homeserver').hasExplicitPath, false);
  assert.equal(configMod.parseRouteHash('#homeserver?path=%2F').hasExplicitPath, true);
  assert.equal(configMod.parseRouteHash('#homeserver?path=%2Fnotes').hasExplicitPath, true);
  assert.equal(tabPathMod.sanitizeStoredAppPath('/memos/42?a=1#h'), '/memos/42?a=1#h');
  assert.equal(tabPathMod.sanitizeStoredAppPath('//evil.example/x'), '');
  assert.equal(tabPathMod.sanitizeStoredAppPath('/\\evil'), '');
  assert.equal(tabPathMod.sanitizeStoredAppPath('/__p2p_gw__/enter'), '');
  assert.equal(tabPathMod.sanitizeStoredAppPath('/ok\r\nheader'), '');

  assert.equal(
    tabPathMod.resolveMountAppPath({
      requestedPath: '/',
      hasExplicitPath: false,
      storedPath: '/dashboard?x=1',
      targetSubpath: '/openlist',
      capPathPrefix: '',
    }),
    '/openlist/dashboard?x=1',
    'stored path must run through resolveInitialAppPath + targetSubpath'
  );
  assert.equal(
    tabPathMod.resolveMountAppPath({
      requestedPath: '/explicit',
      hasExplicitPath: true,
      storedPath: '/stored/deep',
      targetSubpath: '',
      capPathPrefix: '',
    }),
    '/explicit',
    'explicit &path= must always override stored sessionStorage path'
  );
  assert.equal(
    tabPathMod.resolveMountAppPath({
      requestedPath: '/',
      hasExplicitPath: false,
      storedPath: '/admin/secret',
      targetSubpath: '',
      capPathPrefix: '/public',
    }),
    '/public',
    'stored owner path outside capability path_prefix MUST be rejected'
  );
  assert.equal(
    tabPathMod.resolveMountAppPath({
      requestedPath: '/',
      hasExplicitPath: false,
      storedPath: '/public/../admin',
      targetSubpath: '',
      capPathPrefix: '/public',
    }),
    '/public',
    'traversal path against capability path_prefix MUST be rejected'
  );
  assert.equal(
    tabPathMod.resolveMountAppPath({
      requestedPath: '/',
      hasExplicitPath: false,
      storedPath: '/public/doc?v=2#sec',
      targetSubpath: '',
      capPathPrefix: '/public',
    }),
    '/public/doc?v=2#sec',
    'stored path inside capability path_prefix is allowed'
  );

  // Full PortalController + SandboxMountManager F5 reload flow
  const sharedTabStorage = createInMemoryStorage();
  const mountController = async (href, authInfo, isCap = false) => {
    const env = createFakePortalEnv({ href });
    const bridges = [];
    let pillHandlers = null;
    const ctrl = new PortalController({
      win: env.win,
      doc: env.doc,
      storage: sharedTabStorage,
      metaCfg: { sandboxOrigin: 'https://*.sandbox.example', sandboxMode: 'wildcard', sameSiteMode: false, version: 'v5.1.0' },
      tabId: 'tab_deeplink',
      loadIcePrefsFn: () => ({ customStun: '', turnUrl: '', turnUser: '', turnPass: '', relayOnly: false }),
      createModals: () => ({
        isOpen: () => false,
        close() {},
        closeAuthModal() {},
        showAuthModal() {},
        showKeyMismatchModal() {},
        showShareModal() {},
        showSettingsModal() {},
      }),
      createPill: (_h, handlers) => {
        pillHandlers = handlers;
        return {
          getViewMode: () => 'pill',
          setViewMode() {},
          setExpanded() {},
          focusTrigger() {},
          setStatus() {},
          setSessionInfo() {},
          updateStats() {},
          appendLog() {},
          refreshLabels() {},
        };
      },
      createStatsCollector: () => ({ start() {}, stop() {} }),
      computeOrigin: async () => 'https://sbx-deep.sandbox.example',
      createBridge: (cbs) => {
        const b = {
          cbs,
          enterNonces: [],
          attachWindowListener() {},
          detachWindowListener() {},
          destroy() {},
          setAppFrame() {},
          attachBridgePort(p) {
            p.close?.();
          },
          pingSw: async () => true,
          checkUncontrolledRootNav: async () => ({ uncontrolled: false }),
          async registerEnterNonce(nonce, nextPath) {
            b.enterNonces.push({ nonce, nextPath });
          },
          setContext() {},
        };
        bridges.push(b);
        return b;
      },
      createPeerSession: () => {
        const stableMux = { tag: 'mux-deep' };
        return {
          async connect() {},
          destroy() {},
          getPeerConnection: () => null,
          getMux: () => stableMux,
          updateIcePreferences() {},
          submitOwnerPassword: async () => {},
          requestCapabilityOp: async () => ({ ok: true }),
          resetCookieSessionAndReconnect: async () => {},
        };
      },
    });
    ctrl.start();
    const mountP = ctrl.getMountManager().mount(authInfo, isCap);
    await waitForCondition(
      () => env.byId.get('appStage').children.some((c) => c.className === 'p2p-hidden-bridge'),
      1_000,
      'deeplink bridge iframe'
    );
    const bFrame = env.byId.get('appStage').children.find((c) => c.className === 'p2p-hidden-bridge');
    bFrame.dispatchEvent('load');
    bFrame.contentWindow.posted[0]?.transfer?.[0]?.close?.();
    env.win.dispatchEvent('message', {
      isTrusted: true,
      origin: 'https://sbx-deep.sandbox.example',
      source: bFrame.contentWindow,
      data: { type: 'P2P_BRIDGE_READY', tabId: 'tab_deeplink' },
    });
    await mountP;
    return { env, ctrl, bridge: bridges[0], pillHandlers };
  };

  const ownerAuthA = {
    role: 'owner',
    pkHash: 'pkHashMemos1',
    meta: { nodeId: 'memos', backendOrigin: 'http://192.0.2.10:5230', sameSiteMode: false, initialCookies: [] },
  };

  // 1. User navigates inside app to /explore/42?sort=new#comments -> saved in sessionStorage, NEVER in location.hash!
  const visit1 = await mountController('https://portal.example/#memos', ownerAuthA);
  assert.equal(visit1.bridge.enterNonces[0].nextPath, '/');
  visit1.bridge.cbs.onRouteSync('/explore/42?sort=new#comments');
  assert.equal(visit1.env.win.location.hash, '#memos', 'BB-003 ⑤: outer location.hash MUST NEVER leak intranet paths');
  assert.equal(
    sharedTabStorage.getItem(tabPathMod.tabAppPathKey('memos', 'pkHashMemos1')),
    '/explore/42?sort=new#comments'
  );
  // Simulate F5 pagehide teardown -> sessionStorage path MUST survive pagehide!
  visit1.env.win.dispatchEvent('pagehide');
  visit1.ctrl.destroy();

  // 2. Same-tab F5 reload on #memos (no &path=) restores /explore/42?sort=new#comments!
  const visit2 = await mountController('https://portal.example/#memos', ownerAuthA);
  assert.equal(visit2.bridge.enterNonces[0].nextPath, '/explore/42?sort=new#comments');
  assert.equal(visit2.env.win.location.hash, '#memos');
  visit2.ctrl.destroy();

  // 3. Explicit &path=/settings overrides stored path!
  const visitExplicit = await mountController('https://portal.example/#memos?path=%2Fsettings', ownerAuthA);
  assert.equal(visitExplicit.bridge.enterNonces[0].nextPath, '/settings');
  visitExplicit.ctrl.destroy();

  // 4. Different verifiedPkHash on same nodeId MUST NOT inherit stored path!
  const visitRekeyed = await mountController('https://portal.example/#memos', {
    ...ownerAuthA,
    pkHash: 'pkHashMemosRotated',
  });
  assert.equal(visitRekeyed.bridge.enterNonces[0].nextPath, '/');
  visitRekeyed.ctrl.destroy();

  // 5. Capability link scoped to /public without &path= MUST NOT enter stored Owner path /explore/42!
  const capTok = makeSignedCapToken({
    v: 7,
    jti: 'cap-jti-1',
    node: 'memos',
    exp: 4102444800,
    path_prefix: '/public',
    readonly: true,
  });
  const visitCap = await mountController(
    `https://portal.example/#memos?cap=${encodeURIComponent(capTok)}`,
    { ...ownerAuthA, role: 'capability' },
    true
  );
  assert.equal(
    visitCap.bridge.enterNonces[0].nextPath,
    '/public',
    'BB-003 ⑤: capability session must reject stored path outside path_prefix'
  );
  // Capability onRouteSync MUST NOT overwrite sessionStorage tab path!
  visitCap.bridge.cbs.onRouteSync('/public/cap-guest-subpath');
  assert.equal(
    sharedTabStorage.getItem(tabPathMod.tabAppPathKey('memos', 'pkHashMemos1')),
    '/explore/42?sort=new#comments',
    'BB-003 ⑤: capability onRouteSync must not overwrite owner sessionStorage path'
  );
  visitCap.ctrl.destroy();

  // 6. Reset Sandbox clears stored deep-link path from sessionStorage!
  const visitReset = await mountController('https://portal.example/#memos', ownerAuthA);
  visitReset.pillHandlers.onResetSandbox();
  assert.equal(
    sharedTabStorage.getItem(tabPathMod.tabAppPathKey('memos', 'pkHashMemos1')),
    null,
    'BB-003 ⑤: Reset Sandbox must clear stored sessionStorage deep-link path'
  );
  visitReset.ctrl.destroy();
});

// ============================================================================
// BB-006 & BB-009: Bilingual capability reopen guidance, COI layout-independent copy & CSS guards
// ============================================================================
test('BB-006 & BB-009: bilingual capability reopen guidance, COI layout-independent copy, and portal.css rules', () => {
  const prevLang = i18nMod.getLang();
  try {
    i18nMod.setLang('zh');
    for (const [code, msg] of [
      ['CAP_REVOKED_OR_FULL', 'revoked or full'],
      ['CAP_EXPIRED', 'token expired'],
      ['CAP_INVALID', 'malformed token'],
    ]) {
      const loc = i18nMod.localizeAuthError(code, msg, undefined, true);
      assert.ok(loc.summary.includes('地址栏'), `zh ${code} must mention address bar scrub`);
      assert.ok(loc.summary.includes('原始分享链接'), `zh ${code} must tell visitor to reopen original share link`);
      assert.ok(loc.summary.includes('管理员密码'), `zh ${code} must warn refresh enters owner password login`);
    }
    const zhWrongPw = i18nMod.localizeAuthError('AUTH_FAILED', 'invalid access password', undefined, false);
    assert.equal(zhWrongPw.summary.includes('原始分享链接'), false, 'owner wrong password must not append cap reopen note');

    const zhCoi = i18nMod.t('banner.coiRequired');
    assert.equal(zhCoi.includes('右侧'), false, 'BB-009: zh COI copy must not reference layout-coupled "右侧"');
    assert.ok(zhCoi.includes('「切换至隔离模式」'));
    assert.ok(zhCoi.includes('重载') && zhCoi.includes('密码'));

    i18nMod.setLang('en');
    for (const [code, msg] of [
      ['CAP_REVOKED_OR_FULL', 'revoked or full'],
      ['CAP_EXPIRED', 'token expired'],
      ['CAP_INVALID', 'malformed token'],
    ]) {
      const loc = i18nMod.localizeAuthError(code, msg, undefined, true);
      assert.match(loc.summary, /address bar/i);
      assert.match(loc.summary, /reopen the original share link/i);
      assert.match(loc.summary, /owner password/i);
    }
    const enCoi = i18nMod.t('banner.coiRequired');
    assert.ok(enCoi.includes('"Enable Isolated Mode"'));
    assert.match(enCoi, /reload/i);
    assert.match(enCoi, /password/i);
  } finally {
    i18nMod.setLang(prevLang);
  }

  // Verify CSS contract rules in web/src/portal/portal.css
  const css = fs.readFileSync(path.join(REPO_ROOT, 'web/src/portal/portal.css'), 'utf8');
  assert.equal(css.includes('word-break: break-all'), false, 'BB-003 ①: must not use word-break: break-all');
  assert.match(css, /\.p2p-pill-meta,\s*\.p2p-pill-stats\s*\{[^}]*overflow-wrap:\s*anywhere;[^}]*word-break:\s*normal;/);
  assert.match(css, /\.p2p-pill-fp-group\s*\{[^}]*white-space:\s*nowrap;/);
  assert.match(css, /\.p2p-pill-fp\s*\{[^}]*white-space:\s*nowrap;[^}]*font-family:[^}]*monospace;/);
  assert.match(
    css,
    /\.p2p-status-banner\.p2p-status-coi\s*\{[^}]*position:\s*relative;[^}]*top:\s*auto;[^}]*left:\s*auto;[^}]*transform:\s*none;[^}]*flex:\s*0\s+0\s+auto;[^}]*width:\s*100%;[^}]*max-width:\s*none;[^}]*border-radius:\s*0;/
  );
  assert.match(
    css,
    /@media\s*\(max-width:\s*520px\)\s*\{[\s\S]*\.p2p-pill-btn\s*\{[^}]*max-width:/
  );
});

// ============================================================================
// BB-011: Immediate pointerdown OOPIF shield + window-level drag tracking & cleanup
// ============================================================================
test('BB-011: SmartPill enables p2p-hud-dragging on pointerdown, tracks window pointermove/up across viewport, cleans up on pointercancel/blur/destroy, and preserves normal clicks', async () => {
  const dom = makeFakeSmartPillDom();
  const dragEvents = ['pointermove', 'pointerup', 'pointercancel', 'blur'];
  const assertNoDragListeners = (label) => {
    for (const ev of dragEvents) {
      assert.equal(dom.getWindowListenerCount(ev), 0, `${label}: window ${ev} listener must be detached`);
    }
  };
  try {
    dom.localStorageMock.setItem('p2p_gw_lang', 'en');
    const { SmartPill, SMART_PILL_PREFS_STORAGE_KEY } = await loadTsModule('web/src/portal/ui/smart_pill.ts', {
      fresh: true,
    });

    const host = dom.doc.createElement('div');
    dom.doc.body.appendChild(host);
    const pill = new SmartPill(host, {
      onShare: () => {},
      onSettings: () => {},
      onReconnect: () => {},
    });

    const pillBtn = host.querySelector('.p2p-pill-btn');
    const dotBtn = host.querySelector('.p2p-pill-dot-btn');
    const drawer = host.querySelector('.p2p-pill-drawer');
    const drawerHead = host.querySelector('.p2p-pill-drawer-head');
    const drawerMinBtn = host.querySelector('.p2p-pill-ctrl-btn');

    // Secondary mouse button must be ignored (no body class, no window listeners)
    pillBtn.dispatchEvent('pointerdown', { pointerId: 1, pointerType: 'mouse', button: 2, clientX: 1010, clientY: 710 });
    assert.equal(dom.doc.body.classList.contains('p2p-hud-dragging'), false);
    assertNoDragListeners('secondary mouse button');

    // Interactive child button inside drawerHeadEl must be ignored (ignoreInteractiveChildren=true)
    drawerHead.dispatchEvent('pointerdown', {
      pointerId: 1,
      pointerType: 'mouse',
      button: 0,
      target: drawerMinBtn,
      clientX: 1010,
      clientY: 710,
    });
    assert.equal(dom.doc.body.classList.contains('p2p-hud-dragging'), false);
    assertNoDragListeners('interactive drawer button');

    // Normal click (< DRAG_THRESHOLD_PX): p2p-hud-dragging toggled immediately on pointerdown,
    // p2p-hud-dragging-host NOT added, cleared on pointerup, click NOT suppressed!
    pillBtn.dispatchEvent('pointerdown', { pointerId: 2, pointerType: 'mouse', button: 0, clientX: 1010, clientY: 710 });
    assert.equal(dom.doc.body.classList.contains('p2p-hud-dragging'), true, 'BB-011: pointerdown must immediately add p2p-hud-dragging');
    assert.equal(host.classList.contains('p2p-hud-dragging-host'), false, 'normal press must not flicker grabbing cursor');
    assert.equal(pillBtn.capturedPointers.has(2), true);
    for (const ev of dragEvents) {
      assert.equal(dom.getWindowListenerCount(ev), 1, `pointerdown must attach window ${ev}`);
    }
    dom.win.dispatchEvent('pointermove', { pointerId: 2, pointerType: 'mouse', clientX: 1012, clientY: 711 });
    assert.equal(host.classList.contains('p2p-hud-dragging-host'), false, '< 4px move must not enter dragging-host');
    dom.win.dispatchEvent('pointerup', { pointerId: 2, pointerType: 'mouse', clientX: 1012, clientY: 711 });
    assert.equal(dom.doc.body.classList.contains('p2p-hud-dragging'), false, 'pointerup must clear p2p-hud-dragging');
    assert.equal(pillBtn.capturedPointers.has(2), false);
    assertNoDragListeners('after normal click');
    assert.equal(dom.localStorageMock.getItem(SMART_PILL_PREFS_STORAGE_KEY), null, 'normal click must not persist coords');

    pillBtn.click();
    assert.equal(drawer.style.display, 'flex', 'normal click (< 4px) MUST NOT suppress subsequent click');
    assert.equal(pillBtn.getAttribute('aria-expanded'), 'true');
    pillBtn.click();
    assert.equal(drawer.style.display, 'none');

    // Fast single-step drag across viewport via window pointermove + window pointerup moves & persists coords
    pillBtn.dispatchEvent('pointerdown', { pointerId: 3, pointerType: 'mouse', button: 0, clientX: 1010, clientY: 710 });
    assert.equal(dom.doc.body.classList.contains('p2p-hud-dragging'), true);
    // Unrelated pointerId must be ignored
    dom.win.dispatchEvent('pointermove', { pointerId: 99, pointerType: 'mouse', clientX: 50, clientY: 50 });
    assert.equal(host.classList.contains('p2p-hud-dragging-host'), false);
    // Fast jump straight across viewport onto OOPIF coordinates
    dom.win.dispatchEvent('pointermove', { pointerId: 3, pointerType: 'mouse', clientX: 260, clientY: 220 });
    assert.equal(host.classList.contains('p2p-hud-dragging-host'), true, 'moving >= 4px must apply p2p-hud-dragging-host');
    assert.equal(host.style.left, '250px');
    assert.equal(host.style.top, '210px');
    dom.win.dispatchEvent('pointerup', { pointerId: 3, pointerType: 'mouse', clientX: 260, clientY: 220 });
    assert.equal(dom.doc.body.classList.contains('p2p-hud-dragging'), false);
    assert.equal(host.classList.contains('p2p-hud-dragging-host'), false);
    assert.equal(pillBtn.capturedPointers.has(3), false);
    assertNoDragListeners('after fast pill drag');
    assert.deepEqual(JSON.parse(dom.localStorageMock.getItem(SMART_PILL_PREFS_STORAGE_KEY)), {
      mode: 'pill',
      left: 250,
      top: 210,
    });
    // Immediate click right after drag MUST be suppressed (drawer stays closed)
    pillBtn.click();
    assert.equal(drawer.style.display, 'none', 'post-drag click must be suppressed');

    // Minimized dot fast drag + pointercancel cleanup
    pill.setViewMode('minimized');
    dotBtn.dispatchEvent('pointerdown', { pointerId: 4, pointerType: 'touch', clientX: 260, clientY: 220 });
    assert.equal(dom.doc.body.classList.contains('p2p-hud-dragging'), true);
    dom.win.dispatchEvent('pointermove', { pointerId: 4, pointerType: 'touch', clientX: 460, clientY: 360 });
    assert.equal(host.classList.contains('p2p-hud-dragging-host'), true);
    dom.win.dispatchEvent('pointercancel', { pointerId: 4, pointerType: 'touch', clientX: 460, clientY: 360 });
    assert.equal(dom.doc.body.classList.contains('p2p-hud-dragging'), false, 'pointercancel must clear p2p-hud-dragging');
    assert.equal(host.classList.contains('p2p-hud-dragging-host'), false);
    assert.equal(dotBtn.capturedPointers.has(4), false);
    assertNoDragListeners('after pointercancel');

    // Window blur mid-drag MUST clear p2p-hud-dragging & detach all window drag listeners
    dotBtn.dispatchEvent('pointerdown', { pointerId: 5, pointerType: 'mouse', button: 0, clientX: 460, clientY: 360 });
    dom.win.dispatchEvent('pointermove', { pointerId: 5, pointerType: 'mouse', clientX: 520, clientY: 400 });
    assert.equal(dom.doc.body.classList.contains('p2p-hud-dragging'), true);
    assert.equal(host.classList.contains('p2p-hud-dragging-host'), true);
    dom.win.dispatchEvent('blur');
    assert.equal(dom.doc.body.classList.contains('p2p-hud-dragging'), false, 'blur must clear p2p-hud-dragging');
    assert.equal(host.classList.contains('p2p-hud-dragging-host'), false);
    assert.equal(dotBtn.capturedPointers.has(5), false);
    assertNoDragListeners('after window blur');

    // destroy() mid-drag MUST clear p2p-hud-dragging & detach all window drag listeners
    dotBtn.dispatchEvent('pointerdown', { pointerId: 6, pointerType: 'mouse', button: 0, clientX: 520, clientY: 400 });
    dom.win.dispatchEvent('pointermove', { pointerId: 6, pointerType: 'mouse', clientX: 600, clientY: 450 });
    assert.equal(dom.doc.body.classList.contains('p2p-hud-dragging'), true);
    pill.destroy();
    assert.equal(dom.doc.body.classList.contains('p2p-hud-dragging'), false, 'destroy() must clear p2p-hud-dragging');
    assert.equal(host.classList.contains('p2p-hud-dragging-host'), false);
    assert.equal(dotBtn.capturedPointers.has(6), false);
    assertNoDragListeners('after destroy()');
  } finally {
    dom.restore();
  }
});

// ============================================================================
// R1 Honest TURN Relay Pill Status + BB-003 .p2p-pill-fp-group nowrap pairing
// ============================================================================
test('R1 & BB-003: SmartPill switches live between direct and TURN relay status (ZH/EN), resets relay on disconnect, and wraps keyVerified + .p2p-pill-fp inside .p2p-pill-fp-group', async () => {
  const dom = makeFakeSmartPillDom();
  try {
    const baseStats = { rttMs: 35, txBps: 2048, rxBps: 4096, activeStreams: 2, poolSize: 4 };

    // 1. English mode
    dom.localStorageMock.setItem('p2p_gw_lang', 'en');
    const enPillMod = await loadTsModule('web/src/portal/ui/smart_pill.ts', { fresh: true });
    const hostEn = dom.doc.createElement('div');
    dom.doc.body.appendChild(hostEn);
    const pillEn = new enPillMod.SmartPill(hostEn, {
      onShare: () => {},
      onSettings: () => {},
      onReconnect: () => {},
    });
    const labelEn = hostEn.querySelector('.p2p-pill-label');
    const dotEn = hostEn.querySelector('.p2p-pill-dot-btn');

    pillEn.setStatus('connecting', 'nas');
    pillEn.updateStats({ ...baseStats, candidateType: 'relay' });
    assert.equal(labelEn.textContent, 'nas · Connecting...', 'non-connected status must not display Connected (Relay)');

    pillEn.setStatus('connected', 'nas');
    assert.equal(labelEn.textContent, 'nas · Connected (Relay)');
    assert.ok(dotEn.getAttribute('aria-label').startsWith('nas · Connected (Relay)'));

    // Switching candidateType to non-relay updates pill back to Connected (E2E)
    pillEn.updateStats({ ...baseStats, candidateType: 'srflx' });
    assert.equal(labelEn.textContent, 'nas · Connected (E2E)');

    // Live transition from direct -> relay updates collapsed pill immediately
    pillEn.updateStats({ ...baseStats, candidateType: 'relay' });
    assert.equal(labelEn.textContent, 'nas · Connected (Relay)');

    // Disconnect clears lastStats so reconnect NEVER shows stale relay status
    pillEn.setStatus('disconnected', 'nas');
    assert.equal(labelEn.textContent, 'nas · Disconnected');
    pillEn.setStatus('connected', 'nas');
    assert.equal(labelEn.textContent, 'nas · Connected (E2E)', 'reconnect after disconnect must not show stale relay');

    // BB-003: .p2p-pill-fp-group pairs keyVerified label + .p2p-pill-fp
    pillEn.setSessionInfo({
      nodeId: 'nas',
      role: 'owner',
      pkHash: 'AbCdEf1234567890XyZ',
      version: 'v5.1.0',
      sameSiteMode: false,
    });
    const groupEn = hostEn.querySelector('.p2p-pill-fp-group');
    assert.ok(groupEn, 'BB-003: .p2p-pill-fp-group must exist');
    assert.equal(groupEn.children.length, 2);
    assert.equal(groupEn.children[0].textContent, 'Identity Verified: ');
    assert.equal(groupEn.children[1].className, 'p2p-pill-fp');
    assert.equal(groupEn.children[1].textContent, 'AbCdEf123456…');
    pillEn.destroy();

    // 2. Chinese mode
    dom.localStorageMock.setItem('p2p_gw_lang', 'zh');
    const zhPillMod = await loadTsModule('web/src/portal/ui/smart_pill.ts', { fresh: true });
    const hostZh = dom.doc.createElement('div');
    dom.doc.body.appendChild(hostZh);
    const pillZh = new zhPillMod.SmartPill(hostZh, {
      onShare: () => {},
      onSettings: () => {},
      onReconnect: () => {},
    });
    const labelZh = hostZh.querySelector('.p2p-pill-label');

    pillZh.setStatus('connected', 'nas');
    assert.equal(labelZh.textContent, 'nas · 已加密直连');
    pillZh.updateStats({ ...baseStats, candidateType: 'relay' });
    assert.equal(labelZh.textContent, 'nas · 已加密中继');
    pillZh.updateStats({ ...baseStats, candidateType: 'host' });
    assert.equal(labelZh.textContent, 'nas · 已加密直连');

    pillZh.setSessionInfo({
      nodeId: 'nas',
      role: 'owner',
      pkHash: 'AbCdEf1234567890XyZ',
      version: 'v5.1.0',
      sameSiteMode: false,
    });
    const groupZh = hostZh.querySelector('.p2p-pill-fp-group');
    assert.ok(groupZh, 'BB-003: ZH .p2p-pill-fp-group must exist');
    assert.equal(groupZh.children[0].textContent, '身份已校验: ');
    assert.equal(groupZh.children[1].className, 'p2p-pill-fp');
    assert.equal(groupZh.children[1].textContent, 'AbCdEf123456…');
    assert.equal(dom.getInnerHtmlWrites(), 0);
    pillZh.destroy();
  } finally {
    dom.restore();
  }
});
