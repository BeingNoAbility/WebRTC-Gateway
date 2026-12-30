/**
 * Dedicated ES Module Worker Static-Import Patch Entrypoint (`/__p2p_gw__/assets/worker_esm_patch.<hash>.js`).
 * Imported statically as the first statement of every proxied ES Module Worker (with optional
 * `#p2p_b=<encodedBackendOrigin>` fragment — stripped over HTTP per RFC 3986 §3.5 and ignored by
 * W3C CSP3 §6.7.2.5 exact path matching) so ECMA-262 module graph evaluation installs
 * `installWorkerFetchPatch()`, `installXhrPatch()`, and `installEventSourcePatch()` BEFORE any
 * user static `import './dep.js'` runs, while keeping `import.meta.url` of the user's module worker
 * untouched and preserving `immutable` caching.
 */

import { installEventSourcePatch } from './eventsource_patch';
import { installWorkerFetchPatch } from './worker_fetch_patch';
import { installXhrPatch } from './xhr_patch';

export interface WorkerEsmBootstrapConfig {
  currentOrigin: string;
  backendOrigin: string;
}

function readValidLocationOrigin(): string {
  if (
    typeof location !== 'undefined' &&
    location &&
    typeof location.origin === 'string' &&
    location.origin !== 'null'
  ) {
    return location.origin;
  }
  return '';
}

/**
 * Extracts `{ currentOrigin, backendOrigin }` from the ESM patch module URL (`import.meta.url`).
 * Returns `null` for non-HTTP(S) module URLs lacking a `#p2p_b=` fragment (e.g. Node `data:` tests),
 * allowing callers to fall back to `globalThis.__P2P_GW_WORKER_CFG__`.
 */
export function parseWorkerEsmConfigFromUrl(moduleUrl: string): WorkerEsmBootstrapConfig | null {
  try {
    const parsed = new URL(moduleUrl);
    const isHttp = parsed.protocol === 'http:' || parsed.protocol === 'https:';
    const hashParams = parsed.hash.length > 1 ? new URLSearchParams(parsed.hash.slice(1)) : null;
    const hashBackend = hashParams?.get('p2p_b') ?? null;
    if (!isHttp && hashBackend === null) {
      return null;
    }
    return {
      currentOrigin: readValidLocationOrigin() || (isHttp ? parsed.origin : ''),
      backendOrigin: hashBackend ?? '',
    };
  } catch {
    return null;
  }
}

export function installWorkerEsmPatch(moduleUrl: string = import.meta.url): boolean {
  if (globalThis.__P2P_GW_ESM_PATCH__ || globalThis.__P2P_GW_PATCH_INSTALLED__) {
    return false;
  }
  if (typeof globalThis.fetch !== 'function') {
    return false;
  }
  let cfg = parseWorkerEsmConfigFromUrl(moduleUrl);
  if (!cfg) {
    const wCfg = globalThis.__P2P_GW_WORKER_CFG__;
    if (!wCfg || typeof wCfg !== 'object') {
      return false;
    }
    cfg = {
      currentOrigin:
        readValidLocationOrigin() || (typeof wCfg.currentOrigin === 'string' ? wCfg.currentOrigin : ''),
      backendOrigin: typeof wCfg.backendOrigin === 'string' ? wCfg.backendOrigin : '',
    };
  }
  globalThis.__P2P_GW_ESM_PATCH__ = true;
  installWorkerFetchPatch(cfg);
  installXhrPatch(cfg, { blockSameOriginSyncXhr: false });
  installEventSourcePatch(cfg);
  return true;
}

installWorkerEsmPatch();
