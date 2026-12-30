import { base64UrlEncode } from '../shared/crypto';
import {
  isCookieDelta,
  isRecord,
  type ClientCookieMutation,
  type CookieDelta,
} from '../shared/ipc';
import {
  ClientCookieMirror,
  parseDocumentCookieAssignment,
  type CookieParseContext,
} from './cookie_parser';
import {
  createVirtualCookieStore,
  type VirtualCookieListItem,
  type VirtualCookieSameSite,
  type VirtualCookieStore,
  type VirtualCookieStoreDeps,
} from './cookie_store';
import type { PrivateSWHandle, RuntimePatchConfig } from './types';

export {
  ClientCookieMirror,
  createVirtualCookieStore,
  parseDocumentCookieAssignment,
  type CookieParseContext,
  type VirtualCookieListItem,
  type VirtualCookieSameSite,
  type VirtualCookieStore,
  type VirtualCookieStoreDeps,
};

const textEncoder = new TextEncoder();

export function resolveEffectiveCookiePathname(
  targetWin: Window | undefined,
  fallbackPathname: string,
  expectedOrigin?: string
): string {
  const allowedOrigin = expectedOrigin ?? (typeof location !== 'undefined' ? location.origin : '');
  try {
    const href = targetWin?.location?.href || '';
    if (href.startsWith('http://') || href.startsWith('https://')) {
      const parsed = new URL(href);
      if (!allowedOrigin || parsed.origin === allowedOrigin) {
        return parsed.pathname || '/';
      }
      return fallbackPathname || '/';
    }
    const base = targetWin?.document?.baseURI || '';
    if (base.startsWith('http://') || base.startsWith('https://')) {
      const parsed = new URL(base);
      // RFC 6265 / WHATWG HTML: a cross-origin `<base href>` must NEVER change a document's cookie path.
      if (!allowedOrigin || parsed.origin === allowedOrigin) {
        return parsed.pathname || '/';
      }
    }
  } catch {
    // ignore detached / opaque / cross-origin errors
  }
  return fallbackPathname || '/';
}

function resolveEffectiveCookieHref(targetWin: Window | undefined): string {
  if (!targetWin) return location.href;
  try {
    const href = targetWin.location?.href || '';
    if (href.startsWith('http://') || href.startsWith('https://')) {
      const parsed = new URL(href);
      if (parsed.origin === location.origin) return parsed.href;
    }
    const base = targetWin.document?.baseURI || '';
    if (base.startsWith('http://') || base.startsWith('https://')) {
      const parsed = new URL(base);
      if (parsed.origin === location.origin) return parsed.href;
    }
  } catch {
    // ignore
  }
  return location.href;
}

interface InstalledCookieProp {
  restore: () => void;
}

function installDocumentCookieDescriptor(
  targetWin: Window,
  descriptor: PropertyDescriptor
): InstalledCookieProp {
  const TargetDocument = (targetWin as unknown as { Document?: typeof Document }).Document;
  let cookieTarget: object | null = null;
  let origDesc: PropertyDescriptor | undefined;
  let hadOwn = false;
  let patchedProto = false;

  if (typeof TargetDocument !== 'undefined' && TargetDocument?.prototype) {
    try {
      origDesc = Object.getOwnPropertyDescriptor(TargetDocument.prototype, 'cookie');
      hadOwn = Object.prototype.hasOwnProperty.call(TargetDocument.prototype, 'cookie');
      Object.defineProperty(TargetDocument.prototype, 'cookie', descriptor);
      cookieTarget = TargetDocument.prototype;
      patchedProto = true;
    } catch {
      patchedProto = false;
    }
  }
  if (!patchedProto && targetWin.document) {
    try {
      origDesc = Object.getOwnPropertyDescriptor(targetWin.document, 'cookie');
      hadOwn = Object.prototype.hasOwnProperty.call(targetWin.document, 'cookie');
      Object.defineProperty(targetWin.document, 'cookie', descriptor);
      cookieTarget = targetWin.document;
    } catch {
      // ignore
    }
  }

  return {
    restore: () => {
      if (!cookieTarget) return;
      try {
        if (hadOwn && origDesc) {
          Object.defineProperty(cookieTarget, 'cookie', origDesc);
        } else {
          delete (cookieTarget as Record<string, unknown>).cookie;
        }
      } catch {
        // ignore
      }
    },
  };
}

function installCookieStoreOnWindow(
  targetWin: Window,
  getWin: () => Window | undefined,
  virtualStore: VirtualCookieStore
): InstalledCookieProp {
  if (!('cookieStore' in targetWin)) {
    return { restore: () => {} };
  }

  let installedProp = false;
  let origDesc: PropertyDescriptor | undefined;
  let hadOwn = false;
  let fallbackTarget: Record<string, unknown> | null = null;
  const fallbackOrigDescs: Array<[string, PropertyDescriptor | undefined, boolean]> = [];

  try {
    origDesc = Object.getOwnPropertyDescriptor(targetWin, 'cookieStore');
    hadOwn = Object.prototype.hasOwnProperty.call(targetWin, 'cookieStore');
    Object.defineProperty(targetWin, 'cookieStore', {
      configurable: true,
      enumerable: true,
      get: () => virtualStore,
    });
    installedProp = true;
  } catch {
    installedProp = false;
  }

  if (!installedProp) {
    const cs = (targetWin as unknown as { cookieStore?: Record<string, unknown> }).cookieStore;
    if (cs) {
      fallbackTarget = cs;
      const methods = [
        'get',
        'getAll',
        'set',
        'delete',
        'addEventListener',
        'removeEventListener',
        'dispatchEvent',
      ] as const;
      for (const name of methods) {
        try {
          fallbackOrigDescs.push([
            name,
            Object.getOwnPropertyDescriptor(cs, name),
            Object.prototype.hasOwnProperty.call(cs, name),
          ]);
          Object.defineProperty(cs, name, {
            configurable: true,
            value: (...args: unknown[]) =>
              (virtualStore as unknown as Record<string, (...a: unknown[]) => unknown>)[name](...args),
          });
        } catch {
          // ignore
        }
      }
      try {
        fallbackOrigDescs.push([
          'onchange',
          Object.getOwnPropertyDescriptor(cs, 'onchange'),
          Object.prototype.hasOwnProperty.call(cs, 'onchange'),
        ]);
        Object.defineProperty(cs, 'onchange', {
          configurable: true,
          get: () => virtualStore.onchange,
          set: (fn: ((ev: Event) => unknown) | null) => {
            virtualStore.onchange = fn;
          },
        });
      } catch {
        // ignore
      }
    }
  }

  return {
    restore: () => {
      const w = getWin();
      if (installedProp && w) {
        try {
          if (hadOwn && origDesc) {
            Object.defineProperty(w, 'cookieStore', origDesc);
          } else {
            delete (w as unknown as Record<string, unknown>).cookieStore;
          }
        } catch {
          // ignore
        }
        return;
      }
      if (fallbackTarget) {
        for (const [key, desc, hadKey] of fallbackOrigDescs) {
          try {
            if (hadKey && desc) {
              Object.defineProperty(fallbackTarget, key, desc);
            } else {
              delete fallbackTarget[key];
            }
          } catch {
            // ignore
          }
        }
      }
    },
  };
}

export interface AttachedCookieWindowHandle {
  detach: () => void;
  restore: () => void;
}

export interface AttachCookieWindowOptions {
  skipPagehideListener?: boolean;
}

export interface CookieBridgeState {
  getUnsyncedMutationsPayload: () => { b64: string; maxSeq: number; list: ClientCookieMutation[] };
  pruneUnsyncedUpTo: (maxSeq: number) => void;
  applyDeltas: (deltas: CookieDelta[]) => void;
  attachToWindow: (
    targetWin: Window,
    opts?: AttachCookieWindowOptions
  ) => AttachedCookieWindowHandle | void;
}

interface NotifierEntry {
  isMain: boolean;
  getWin: () => Window | undefined;
  notify: (deltas: CookieDelta[]) => void;
  clearSameSite: (path: string, name: string) => void;
}

export function installCookiePatch(
  cfg: RuntimePatchConfig,
  swHandle: PrivateSWHandle | null,
  notifyPortalSwEvicted: () => void
): CookieBridgeState {
  const mirror = new ClientCookieMirror();
  mirror.applyDeltas(cfg.initCookies);

  const allowedCookieHosts: string[] = [location.hostname];
  if (cfg.backendOrigin) {
    try {
      allowedCookieHosts.push(new URL(cfg.backendOrigin).hostname);
    } catch {
      // ignore
    }
  }
  // Authoritative secure-origin flag delivered by Go Agent (ProxyCookieJar.IsSecureCookieOrigin),
  // falling back to browser protocol only if omitted in standalone unit tests.
  const isTargetSecureContext =
    typeof cfg.cookieSecureContext === 'boolean'
      ? cfg.cookieSecureContext
      : location.protocol === 'https:';

  let mutSeq = 0;
  const unsyncedMuts: Array<{ seq: number; ts: number; mut: ClientCookieMutation }> = [];

  const pruneUnsyncedUpTo = (maxSeq: number) => {
    if (maxSeq <= 0 || unsyncedMuts.length === 0) return;
    while (unsyncedMuts.length > 0 && unsyncedMuts[0].seq <= maxSeq) {
      unsyncedMuts.shift();
    }
  };

  let swPostQueue: Promise<void> | null = null;
  const postCookieMutationToSW = (seq: number, mut: ClientCookieMutation) => {
    if (!swHandle) return;
    const send = (target: ServiceWorker) => {
      const ch = new MessageChannel();
      let settled = false;
      let cleanupTimer: ReturnType<typeof setTimeout> | undefined;
      const cleanup = () => {
        if (cleanupTimer !== undefined) {
          clearTimeout(cleanupTimer);
          cleanupTimer = undefined;
        }
        ch.port1.onmessage = null;
        try {
          ch.port1.close();
        } catch {
          // ignore
        }
      };
      ch.port1.onmessage = (ev: MessageEvent) => {
        if (settled) return;
        settled = true;
        const msg = ev.data;
        if (!isRecord(msg) || msg.applied !== false) {
          const idx = unsyncedMuts.findIndex((x) => x.seq === seq);
          if (idx >= 0) unsyncedMuts.splice(idx, 1);
        }
        cleanup();
      };
      cleanupTimer = setTimeout(cleanup, 5_000);
      try {
        target.postMessage({ type: 'SW_COOKIE_MUTATE', seq, mutations: [mut] }, [ch.port2]);
      } catch {
        cleanup();
      }
    };
    const ctrl = swHandle.getController();
    if (ctrl && !swPostQueue) {
      send(ctrl);
      return;
    }
    const prev = swPostQueue ?? Promise.resolve();
    const next = prev
      .then(async () => {
        const liveCtrl = swHandle.getController();
        if (liveCtrl) {
          send(liveCtrl);
          return;
        }
        const reg = await swHandle.getReady();
        if (reg.active) send(reg.active);
      })
      .catch(() => {})
      .finally(() => {
        if (swPostQueue === next) {
          swPostQueue = null;
        }
      });
    swPostQueue = next;
  };

  const commitClientMutation = (mut: ClientCookieMutation) => {
    mirror.applyMutation(mut);
    const seq = ++mutSeq;
    unsyncedMuts.push({ seq, ts: Date.now(), mut });
    if (unsyncedMuts.length > 128) unsyncedMuts.shift();
    postCookieMutationToSW(seq, mut);
  };

  const childNotifiers = new Set<NotifierEntry>();
  let changeDispatchDepth = 0;
  const isDispatchingChange = () => changeDispatchDepth > 0;
  const runWithChangeGuard = (fn: () => void) => {
    changeDispatchDepth++;
    try {
      fn();
    } finally {
      changeDispatchDepth--;
    }
  };

  const isClosedChildEntry = (entry: NotifierEntry): boolean => {
    if (entry.isMain) return false;
    try {
      const w = entry.getWin();
      return !w || Boolean(w.closed);
    } catch {
      return true;
    }
  };

  const pruneClosedNotifiers = () => {
    for (const entry of Array.from(childNotifiers)) {
      if (isClosedChildEntry(entry)) {
        childNotifiers.delete(entry);
      }
    }
  };

  const clearSameSiteOnNotifiers = (mutPath: string, name: string) => {
    for (const entry of childNotifiers) {
      entry.clearSameSite(mutPath, name);
    }
  };

  const notifyAllRealms = (deltas: CookieDelta[]) => {
    if (deltas.length === 0 || isDispatchingChange()) return;
    runWithChangeGuard(() => {
      for (const entry of Array.from(childNotifiers)) {
        if (isClosedChildEntry(entry)) {
          childNotifiers.delete(entry);
          continue;
        }
        try {
          entry.notify(deltas);
        } catch {
          if (!entry.isMain) {
            childNotifiers.delete(entry);
          }
        }
      }
    });
  };

  const attachToWindow = (
    targetWin: Window,
    opts: AttachCookieWindowOptions = {}
  ): AttachedCookieWindowHandle => {
    pruneClosedNotifiers();
    const isMain = targetWin === window;
    const winRef = !isMain && typeof WeakRef === 'function' ? new WeakRef(targetWin) : null;
    const getWin = (): Window | undefined => (isMain ? window : winRef ? winRef.deref() : targetWin);

    const getEffectivePath = () => {
      if (isMain) return location.pathname;
      const w = getWin();
      return w
        ? resolveEffectiveCookiePathname(w, location.pathname, location.origin)
        : location.pathname;
    };
    const getEffectiveHref = () => (isMain ? location.href : resolveEffectiveCookieHref(getWin()));

    const virtualCookieStore = createVirtualCookieStore({
      mirror,
      getOrigin: () => location.origin,
      getPathname: getEffectivePath,
      getHref: getEffectiveHref,
      isSecureContext: isTargetSecureContext,
      allowedHosts: allowedCookieHosts,
      commitMutation: commitClientMutation,
      isDispatchingChange,
      runWithChangeGuard,
    });

    const cookieDescriptor: PropertyDescriptor = {
      configurable: true,
      enumerable: true,
      get() {
        return mirror.serialize(getEffectivePath());
      },
      set(val: string) {
        const mut = parseDocumentCookieAssignment(String(val), {
          pathname: getEffectivePath(),
          isSecureContext: isTargetSecureContext,
          allowedHosts: allowedCookieHosts,
        });
        if (!mut) return;
        if (mirror.isHttpOnlyBlocked(mut.name)) return;
        const mutPath = mut.path || '/';
        const existing = mirror.getEntry(mutPath, mut.name);
        if (existing?.secure) {
          if (!isTargetSecureContext) return;
          if (!mut.secure) mut.secure = true;
        }
        commitClientMutation(mut);
        // W3C Cookie Store API parity (WC-07): dispatch 'change' events across main & child
        // realms on document.cookie set/delete without triggering re-entrant write loops.
        if (mut.op === 'del') {
          if (!existing || isDispatchingChange()) {
            clearSameSiteOnNotifiers(mutPath, mut.name);
            return;
          }
          notifyAllRealms([
            {
              op: 'del',
              name: mut.name,
              path: mutPath,
              secure: Boolean(existing.secure || mut.secure),
            },
          ]);
          return;
        }
        if (isDispatchingChange()) {
          clearSameSiteOnNotifiers(mutPath, mut.name);
          return;
        }
        notifyAllRealms([
          {
            op: 'set',
            name: mut.name,
            value: mut.value ?? '',
            path: mutPath,
            expires: mut.expires,
            secure: mut.secure,
          },
        ]);
      },
    };

    const installedDocCookie = installDocumentCookieDescriptor(targetWin, cookieDescriptor);
    const installedStore = installCookieStoreOnWindow(targetWin, getWin, virtualCookieStore.store);

    const entry: NotifierEntry = {
      isMain,
      getWin,
      notify: virtualCookieStore.notifyDeltas,
      clearSameSite: virtualCookieStore.clearSameSite,
    };
    childNotifiers.add(entry);
    const detach = () => {
      childNotifiers.delete(entry);
    };
    if (!isMain && !opts.skipPagehideListener) {
      try {
        targetWin.addEventListener('pagehide', detach, { once: true });
      } catch {
        // ignore
      }
    }

    const restore = () => {
      detach();
      installedDocCookie.restore();
      installedStore.restore();
    };

    return { detach, restore };
  };

  attachToWindow(window);

  const applyIncomingDeltas = (deltas: CookieDelta[]) => {
    const valid = deltas.filter(isCookieDelta);
    if (valid.length === 0) return;
    mirror.applyDeltas(valid);
    notifyAllRealms(valid);
  };

  if (swHandle) {
    swHandle.addMessageListener((ev: MessageEvent) => {
      const data = ev.data;
      if (!isRecord(data) || typeof data.type !== 'string') return;
      if (data.type === 'P2P_SW_EVICTED') {
        notifyPortalSwEvicted();
        return;
      }
      if (data.type !== 'P2P_COOKIE_MIRROR_UPDATE' || !Array.isArray(data.deltas)) {
        return;
      }
      applyIncomingDeltas(data.deltas);
      const ackPort = ev.ports?.[0];
      if (ackPort) {
        try {
          ackPort.postMessage({ type: 'COOKIE_SYNC_ACK' });
          ackPort.close();
        } catch {
          // ignore
        }
      }
    });
  }

  const getUnsyncedMutationsPayload = (): {
    b64: string;
    maxSeq: number;
    list: ClientCookieMutation[];
  } => {
    const cutoff = Date.now() - 30_000;
    while (unsyncedMuts.length > 0 && unsyncedMuts[0].ts < cutoff) {
      unsyncedMuts.shift();
    }
    if (unsyncedMuts.length === 0) return { b64: '', maxSeq: 0, list: [] };
    const list = unsyncedMuts.map((x) => x.mut);
    const maxSeq = unsyncedMuts[unsyncedMuts.length - 1].seq;
    const b64 = base64UrlEncode(textEncoder.encode(JSON.stringify(list)));
    return { b64, maxSeq, list };
  };

  return {
    getUnsyncedMutationsPayload,
    pruneUnsyncedUpTo,
    applyDeltas: applyIncomingDeltas,
    attachToWindow,
  };
}
