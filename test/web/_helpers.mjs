import assert from 'node:assert/strict';

/**
 * Deterministically drains pending microtask turns without arbitrary timer sleeps.
 */
export async function flushMicrotasks(ticks = 6) {
  for (let i = 0; i < ticks; i++) {
    await Promise.resolve();
  }
}

/**
 * Deterministically drains pending microtasks and Node MessagePort / I/O immediate turns
 * without arbitrary fixed `setTimeout` sleeps (useful for negative "zero side effects" checks).
 */
export async function flushEventLoop(turns = 4) {
  for (let i = 0; i < turns; i++) {
    await flushMicrotasks(4);
    await new Promise((resolve) => setImmediate(resolve));
  }
}

/**
 * Waits deterministically until `predicate()` returns a truthy value (or throws on timeout),
 * yielding on `setImmediate` turns instead of sleeping for fixed durations.
 */
export async function waitForCondition(predicate, timeoutMs = 2_000, label = 'condition') {
  const deadline = Date.now() + timeoutMs;
  while (true) {
    const val = await predicate();
    if (val) return val;
    if (Date.now() >= deadline) {
      throw new Error(`Timed out after ${timeoutMs}ms waiting for ${label}`);
    }
    await new Promise((resolve) => setImmediate(resolve));
  }
}

/**
 * Creates a pair of lightweight in-memory MessagePorts that deliver messages via microtasks
 * (never keeping Node's event loop alive with unclosed MessageChannel handles).
 */
export function createMockPortPair() {
  function makePort() {
    const listeners = new Set();
    const queue = [];
    let peer = null;
    let started = false;
    let onmessageHandler = null;

    const deliver = (ev) => {
      if (port.closed) return;
      if (onmessageHandler) onmessageHandler(ev);
      for (const fn of Array.from(listeners)) {
        fn(ev);
      }
    };

    const flush = () => {
      if (!started || port.closed) return;
      while (queue.length > 0 && !port.closed) {
        const ev = queue.shift();
        deliver(ev);
      }
    };

    const port = {
      closed: false,
      sent: [],
      received: [],
      _setPeer(other) {
        peer = other;
      },
      _enqueue(data, ports) {
        if (port.closed) return;
        const ev = { data, ports: ports ?? [] };
        port.received.push(ev);
        queueMicrotask(() => {
          if (port.closed) return;
          if (!started) {
            queue.push(ev);
            return;
          }
          deliver(ev);
        });
      },
      get onmessage() {
        return onmessageHandler;
      },
      set onmessage(fn) {
        onmessageHandler = typeof fn === 'function' ? fn : null;
        if (onmessageHandler) {
          started = true;
          queueMicrotask(flush);
        }
      },
      start() {
        started = true;
        queueMicrotask(flush);
      },
      addEventListener(type, fn) {
        if (type === 'message' && typeof fn === 'function') {
          listeners.add(fn);
        }
      },
      removeEventListener(type, fn) {
        if (type === 'message') {
          listeners.delete(fn);
        }
      },
      postMessage(data, transfer = []) {
        if (port.closed) {
          throw new Error('MockMessagePort is closed');
        }
        port.sent.push({ data, transfer });
        if (peer && !peer.closed) {
          peer._enqueue(data, Array.isArray(transfer) ? transfer : []);
        }
      },
      close() {
        port.closed = true;
        listeners.clear();
        onmessageHandler = null;
      },
    };
    return port;
  }

  const port1 = makePort();
  const port2 = makePort();
  port1._setPeer(port2);
  port2._setPeer(port1);
  return { port1, port2 };
}

/**
 * Creates a deterministic mock ServiceWorkerGlobalScope for unit tests.
 */
export function createMockSwScope(opts = {}) {
  const origin = opts.origin ?? 'https://sbx-test.sandbox.example';
  const userAgent =
    opts.userAgent ??
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36';
  const clientsMap = new Map();
  const listeners = new Map();
  let skipWaitingCalls = 0;
  let claimCalls = 0;

  for (const c of opts.clients ?? []) {
    clientsMap.set(c.id, c);
  }

  const scope = {
    location: new URL(`${origin}/__p2p_gw__/sw.js`),
    navigator: { userAgent },
    clients: {
      async get(id) {
        return clientsMap.get(id);
      },
      async matchAll(matchOpts) {
        const all = Array.from(clientsMap.values());
        if (matchOpts?.type && matchOpts.type !== 'all') {
          return all.filter((c) => c.type === matchOpts.type);
        }
        return all;
      },
      async claim() {
        claimCalls++;
      },
    },
    async skipWaiting() {
      skipWaitingCalls++;
    },
    addEventListener(type, fn) {
      let list = listeners.get(type);
      if (!list) {
        list = [];
        listeners.set(type, list);
      }
      list.push(fn);
    },
    removeEventListener(type, fn) {
      const list = listeners.get(type);
      if (!list) return;
      const idx = list.indexOf(fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    _clients: clientsMap,
    _listeners: listeners,
    _getSkipWaitingCalls: () => skipWaitingCalls,
    _getClaimCalls: () => claimCalls,
    _registerClient(client) {
      const c = {
        messages: [],
        postMessage(msg) {
          this.messages.push(msg);
        },
        ...client,
      };
      clientsMap.set(c.id, c);
      return c;
    },
    _removeClient(id) {
      clientsMap.delete(id);
    },
  };
  return scope;
}

export function createMockExtendableEvent() {
  const pending = [];
  return {
    waitUntil(promise) {
      pending.push(Promise.resolve(promise));
    },
    async waitAll() {
      await Promise.all(pending);
    },
    _pending: pending,
  };
}

export function createMockExtendableMessageEvent(data, opts = {}) {
  const base = createMockExtendableEvent();
  return {
    ...base,
    data,
    source: opts.source ?? null,
    ports: opts.ports ?? [],
  };
}

export function createMockFetchEvent(request, opts = {}) {
  const base = createMockExtendableEvent();
  let responded = false;
  let responsePromise = null;
  return {
    ...base,
    request,
    clientId: opts.clientId ?? '',
    resultingClientId: opts.resultingClientId ?? '',
    replacesClientId: opts.replacesClientId ?? '',
    respondWith(respOrPromise) {
      assert.equal(responded, false, 'respondWith() must not be called twice');
      responded = true;
      responsePromise = Promise.resolve(respOrPromise);
    },
    wasResponded() {
      return responded;
    },
    async getResponse() {
      return responsePromise ? await responsePromise : null;
    },
  };
}

/**
 * Lightweight mock HTML Element + Document + Window harness for PortalController / SandboxMountManager tests.
 */
export function createFakePortalEnv(opts = {}) {
  const winListeners = new Map();
  const initialHref = opts.href ?? 'https://portal.example/';
  const urlObj = new URL(initialHref);
  const replaceHistoryCalls = [];
  const locationReplaceCalls = [];

  class FakeClassList {
    constructor() {
      this._set = new Set();
    }
    add(...names) {
      for (const n of names) this._set.add(n);
    }
    remove(...names) {
      for (const n of names) this._set.delete(n);
    }
    toggle(name, force) {
      if (force === undefined) {
        if (this._set.has(name)) {
          this._set.delete(name);
          return false;
        }
        this._set.add(name);
        return true;
      }
      if (force) this._set.add(name);
      else this._set.delete(name);
      return Boolean(force);
    }
    contains(name) {
      return this._set.has(name);
    }
  }

  class FakeElement {
    constructor(tagName, id = '') {
      this.tagName = String(tagName).toUpperCase();
      this.id = id;
      this.className = '';
      this.textContent = '';
      this.value = '';
      this.placeholder = '';
      this.title = '';
      this.src = '';
      this.type = '';
      this.open = false;
      this.inert = false;
      this.style = {
        display: '',
        _props: new Map(),
        setProperty(k, v) {
          this._props.set(k, v);
        },
        removeProperty(k) {
          this._props.delete(k);
        },
        getPropertyValue(k) {
          return this._props.get(k) ?? '';
        },
      };
      this.classList = new FakeClassList();
      this.attributes = new Map();
      this.children = [];
      this.parentNode = null;
      this._listeners = new Map();
      this._rect = { height: 32, width: 320, left: 0, top: 0 };
      this.contentWindow =
        this.tagName === 'IFRAME'
          ? {
              posted: [],
              postMessage(msg, origin, transfer) {
                this.posted.push({ msg, origin, transfer });
              },
            }
          : null;
      this.focused = false;
    }
    setAttribute(k, v) {
      this.attributes.set(k, String(v));
    }
    getAttribute(k) {
      return this.attributes.has(k) ? this.attributes.get(k) : null;
    }
    removeAttribute(k) {
      this.attributes.delete(k);
    }
    appendChild(child) {
      child.parentNode = this;
      this.children.push(child);
      return child;
    }
    append(...nodes) {
      for (const n of nodes) this.appendChild(n);
    }
    replaceChildren(...nodes) {
      for (const c of this.children) c.parentNode = null;
      this.children = [];
      for (const n of nodes) this.appendChild(n);
    }
    remove() {
      if (!this.parentNode) return;
      const idx = this.parentNode.children.indexOf(this);
      if (idx >= 0) this.parentNode.children.splice(idx, 1);
      this.parentNode = null;
    }
    addEventListener(type, fn, listenerOpts) {
      let list = this._listeners.get(type);
      if (!list) {
        list = [];
        this._listeners.set(type, list);
      }
      list.push({ fn, once: Boolean(listenerOpts && listenerOpts.once) });
    }
    removeEventListener(type, fn) {
      const list = this._listeners.get(type);
      if (!list) return;
      const idx = list.findIndex((item) => item.fn === fn);
      if (idx >= 0) list.splice(idx, 1);
    }
    dispatchEvent(type, ev = {}) {
      const list = this._listeners.get(type);
      if (!list) return;
      for (const item of Array.from(list)) {
        if (item.once) this.removeEventListener(type, item.fn);
        item.fn(ev);
      }
    }
    querySelector(sel) {
      if (sel.startsWith('.')) {
        const cls = sel.slice(1);
        for (const c of this.children) {
          if (c.className.split(/\s+/).includes(cls)) return c;
          const nested = c.querySelector(sel);
          if (nested) return nested;
        }
      }
      return null;
    }
    getBoundingClientRect() {
      return this._rect;
    }
    focus() {
      this.focused = true;
    }
  }

  const byId = new Map();
  const reg = (tag, id) => {
    const el = new FakeElement(tag, id);
    byId.set(id, el);
    return el;
  };

  const body = new FakeElement('body');
  const documentElement = new FakeElement('html');

  const landingView = reg('div', 'landingView');
  reg('p', 'landingSubtitle');
  reg('input', 'nodeIdInput');
  reg('button', 'connectBtn');
  reg('div', 'landingError');
  reg('form', 'landingForm');
  reg('button', 'langToggleBtn');
  reg('span', 'versionBadge');
  const statusBanner = reg('div', 'statusBanner');
  const sameSiteBanner = reg('div', 'sameSiteBanner');
  reg('span', 'sameSiteBannerText');
  reg('button', 'sameSiteBannerClose');
  const appStage = reg('div', 'appStage');
  const stageOverlay = reg('div', 'stageOverlay');
  const stageCard = new FakeElement('div');
  stageCard.className = 'p2p-stage-card';
  stageOverlay.appendChild(stageCard);
  reg('div', 'stageIndicator');
  reg('h2', 'stageTitle');
  reg('p', 'stageDesc');
  reg('details', 'stageDetailsWrap');
  reg('summary', 'stageDetailsSummary');
  reg('pre', 'stageDetailsText');
  reg('button', 'stageRetryBtn');
  reg('button', 'stageSettingsBtn');
  reg('button', 'stageHomeBtn');
  const modalHost = reg('div', 'modalHost');
  const hudHost = reg('div', 'hudHost');

  body.append(landingView, statusBanner, sameSiteBanner, appStage, modalHost, hudHost);

  const storageMap = new Map();
  const storage = {
    getItem(k) {
      return storageMap.has(k) ? storageMap.get(k) : null;
    },
    setItem(k, v) {
      storageMap.set(k, String(v));
    },
    removeItem(k) {
      storageMap.delete(k);
    },
    _map: storageMap,
  };

  const doc = {
    title: 'WebRTC Gateway',
    body,
    documentElement,
    activeElement: body,
    getElementById(id) {
      return byId.get(id) ?? null;
    },
    createElement(tag) {
      return new FakeElement(tag);
    },
    _byId: byId,
  };

  const location = {
    get href() {
      return urlObj.toString();
    },
    get origin() {
      return urlObj.origin;
    },
    get protocol() {
      return urlObj.protocol;
    },
    get search() {
      return urlObj.search;
    },
    set search(v) {
      urlObj.search = v;
    },
    get hash() {
      return urlObj.hash;
    },
    set hash(v) {
      urlObj.hash = v;
    },
    replace(nextUrl) {
      locationReplaceCalls.push(nextUrl);
      const parsed = new URL(nextUrl, urlObj.toString());
      urlObj.href = parsed.href;
    },
  };

  const history = {
    replaceState(_state, _title, nextUrl) {
      replaceHistoryCalls.push(nextUrl);
      if (typeof nextUrl === 'string') {
        if (nextUrl.startsWith('#')) {
          urlObj.hash = nextUrl;
        } else {
          const parsed = new URL(nextUrl, urlObj.toString());
          urlObj.href = parsed.href;
        }
      }
    },
  };

  const win = {
    location,
    history,
    sessionStorage: storage,
    isSecureContext: opts.isSecureContext ?? true,
    crossOriginIsolated: opts.crossOriginIsolated ?? false,
    navigator: {
      userAgent:
        opts.userAgent ??
        'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/137.0.0.0 Safari/537.36',
    },
    RTCPeerConnection: opts.RTCPeerConnection ?? function FakeRTCPeerConnection() {},
    addEventListener(type, fn, listenerOpts) {
      let list = winListeners.get(type);
      if (!list) {
        list = [];
        winListeners.set(type, list);
      }
      list.push({ fn, once: Boolean(listenerOpts && listenerOpts.once) });
    },
    removeEventListener(type, fn) {
      const list = winListeners.get(type);
      if (!list) return;
      const idx = list.findIndex((item) => item.fn === fn);
      if (idx >= 0) list.splice(idx, 1);
    },
    dispatchEvent(type, ev = {}) {
      const list = winListeners.get(type);
      if (!list) return;
      for (const item of Array.from(list)) {
        if (item.once) this.removeEventListener(type, item.fn);
        item.fn(ev);
      }
    },
    _listeners: winListeners,
  };

  return {
    win,
    doc,
    storage,
    byId,
    replaceHistoryCalls,
    locationReplaceCalls,
    FakeElement,
  };
}
