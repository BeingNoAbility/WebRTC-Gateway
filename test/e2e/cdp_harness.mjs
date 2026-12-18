/**
 * Unified Real Chrome / Edge CDP E2E Harness (V7)
 * - Ephemeral :0 ports everywhere (zero port collisions in parallel/CI runs).
 * - Supports BROWSER_BIN / EDGE_BIN / system google-chrome / chromium / microsoft-edge.
 * - Single-build signal (-tags embedweb, tested WITHOUT -static!) and agent binaries.
 * - Real CDP cross-origin iframe / OOPIF evaluation (NEVER fakes PASS on SecurityError!).
 */

import { execFileSync, spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = path.resolve(__dirname, '../..');

export function findBrowserBinary() {
  const candidates = [
    process.env.BROWSER_BIN,
    process.env.EDGE_BIN,
    '/usr/bin/google-chrome',
    '/usr/bin/google-chrome-stable',
    '/usr/bin/chromium',
    '/usr/bin/chromium-browser',
    '/usr/bin/microsoft-edge',
  ].filter(Boolean);

  for (const bin of candidates) {
    if (fs.existsSync(bin)) return bin;
  }
  throw new Error(`No Chrome/Chromium/Edge binary found (tried: ${candidates.join(', ')})`);
}

export function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

export async function waitFor(fn, timeoutMs = 15_000, label = 'condition', intervalMs = 100) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    try {
      const val = await fn();
      if (val) return val;
    } catch (err) {
      lastErr = err;
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  const suffix = lastErr ? ` (last error: ${lastErr instanceof Error ? lastErr.message : String(lastErr)})` : '';
  throw new Error(`Timed out after ${timeoutMs}ms waiting for ${label}${suffix}`);
}

export function buildV7Binaries(outDir) {
  if (
    process.env.SIGNAL_BIN &&
    process.env.AGENT_BIN &&
    fs.existsSync(process.env.SIGNAL_BIN) &&
    fs.existsSync(process.env.AGENT_BIN)
  ) {
    return { signalBin: process.env.SIGNAL_BIN, agentBin: process.env.AGENT_BIN };
  }
  if (!fs.existsSync(path.join(REPO_ROOT, 'web/dist/__p2p_gw__/manifest.json'))) {
    execFileSync('npm', ['--prefix', path.join(REPO_ROOT, 'web'), 'run', 'build'], {
      stdio: 'pipe',
    });
  }
  const signalBin = path.join(outDir, 'signal');
  const agentBin = path.join(outDir, 'agent');
  execFileSync('go', ['build', '-tags', 'embedweb', '-o', signalBin, './cmd/signal'], {
    cwd: REPO_ROOT,
    stdio: 'pipe',
  });
  execFileSync('go', ['build', '-o', agentBin, './cmd/agent'], {
    cwd: REPO_ROOT,
    stdio: 'pipe',
  });
  return { signalBin, agentBin };
}

/**
 * Generates an ephemeral ECDSA P-256 self-signed TLS cert with custom SANs plus its base64 SPKI SHA-256
 * pin (accepted by Chrome `--ignore-certificate-errors-spki-list=...` even for Service Workers!).
 */
export function generateTestCert(outDir, dnsNames = []) {
  const certPath = path.join(outDir, 'test-cert.pem');
  const keyPath = path.join(outDir, 'test-key.pem');
  const sanEntries = ['IP:127.0.0.1', 'DNS:localhost', ...dnsNames.map((d) => `DNS:${d}`)].join(',');
  execFileSync(
    'openssl',
    [
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-days',
      '1',
      '-subj',
      '/CN=portal.example.com',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
      '-addext',
      `subjectAltName=${sanEntries}`,
      '-keyout',
      keyPath,
      '-out',
      certPath,
    ],
    { stdio: 'pipe' }
  );
  const certPem = fs.readFileSync(certPath, 'utf8');
  const spkiDer = crypto.createPublicKey(certPem).export({ type: 'spki', format: 'der' });
  const spkiHash = crypto.createHash('sha256').update(spkiDer).digest('base64');
  return { certPath, keyPath, spkiHash, certPem };
}

export function spawnLoggedProcess(bin, args, opts = {}) {
  const logs = [];
  const child = spawn(bin, args, {
    cwd: opts.cwd || REPO_ROOT,
    env: { ...process.env, ...(opts.env || {}) },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  const capture = (chunk) => {
    const str = chunk.toString('utf8');
    logs.push(str);
    if (logs.length > 200) logs.shift();
  };
  child.stdout?.on('data', capture);
  child.stderr?.on('data', capture);
  return {
    child,
    getLogs: () => logs.join(''),
    stop: async () => {
      if (child.exitCode === null) {
        child.kill('SIGTERM');
        await new Promise((resolve) => {
          const timer = setTimeout(() => {
            try {
              child.kill('SIGKILL');
            } catch {
              // ignore
            }
            resolve();
          }, 3000);
          timer.unref?.();
          child.once('exit', () => {
            clearTimeout(timer);
            resolve();
          });
        });
      }
      child.stdout?.destroy();
      child.stderr?.destroy();
      child.unref?.();
    },
  };
}

/**
 * Lightweight zero-dependency Chrome DevTools Protocol client over Node 24 native WebSocket.
 */
export class CDPClient {
  constructor(ws) {
    this.ws = ws;
    this.nextId = 1;
    this.pending = new Map();
    this.listeners = new Map();
    ws.addEventListener('message', (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (typeof msg.id === 'number') {
        const p = this.pending.get(msg.id);
        if (p) {
          this.pending.delete(msg.id);
          if (msg.error) p.reject(new Error(`CDP ${p.method}: ${msg.error.message}`));
          else p.resolve(msg.result || {});
        }
      } else if (msg.method) {
        if (msg.method === 'Target.detachedFromTarget' && msg.params?.sessionId) {
          this.rejectSession(msg.params.sessionId, 'CDP session detached');
        }
        const set = this.listeners.get(msg.method);
        if (set) {
          for (const fn of set) fn(msg.params || {}, msg.sessionId);
        }
      }
    });
    const rejectAll = (reason) => {
      for (const [id, p] of this.pending) {
        this.pending.delete(id);
        p.reject(new Error(reason));
      }
    };
    ws.addEventListener('close', () => rejectAll('CDP WebSocket closed'));
    ws.addEventListener('error', () => rejectAll('CDP WebSocket error'));
  }

  rejectSession(sessionId, reason) {
    for (const [id, p] of this.pending) {
      if (p.sessionId === sessionId) {
        this.pending.delete(id);
        p.reject(new Error(`${reason} during ${p.method}`));
      }
    }
  }

  send(method, params = {}, sessionId = undefined, timeoutMs = 20_000) {
    const id = this.nextId++;
    const payload = { id, method, params };
    if (sessionId) payload.sessionId = sessionId;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP timeout on ${method}`));
      }, timeoutMs);
      this.pending.set(id, {
        method,
        sessionId,
        resolve: (v) => {
          clearTimeout(timer);
          resolve(v);
        },
        reject: (e) => {
          clearTimeout(timer);
          reject(e);
        },
      });
      try {
        this.ws.send(JSON.stringify(payload));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err);
      }
    });
  }

  on(method, fn) {
    if (!this.listeners.has(method)) this.listeners.set(method, new Set());
    this.listeners.get(method).add(fn);
    return () => this.listeners.get(method)?.delete(fn);
  }

  close() {
    try {
      this.ws.close();
    } catch {
      // ignore
    }
  }
}

async function terminateChromeProcess(proc, detached) {
  const signalTree = (sig) => {
    if (detached && typeof proc.pid === 'number' && proc.pid > 0) {
      try {
        process.kill(-proc.pid, sig);
      } catch {
        // ignore if group already empty
      }
    }
    try {
      proc.kill(sig);
    } catch {
      // ignore if main process already exited
    }
  };

  if (proc.exitCode === null) {
    signalTree('SIGTERM');
    await new Promise((r) => {
      const t = setTimeout(() => {
        signalTree('SIGKILL');
        r();
      }, 3000);
      t.unref?.();
      proc.once('exit', () => {
        clearTimeout(t);
        r();
      });
    });
  }
  if (detached && typeof proc.pid === 'number' && proc.pid > 0) {
    // Reap any lingering crashpad/helper processes in the process group even after main pid exits.
    try {
      process.kill(-proc.pid, 'SIGKILL');
    } catch {
      // ignore (ESRCH when group already empty)
    }
  }
  proc.stdout?.destroy();
  proc.stderr?.destroy();
  proc.unref?.();
}

const MAX_CHROME_STDERR_TAIL_CHARS = 8 * 1024;
const CDP_WS_CONNECT_ATTEMPTS = 4;
const CDP_WS_CONNECT_TIMEOUT_MS = 5_000;

async function connectDevToolsWebSocketOnce(wsUrl, proc, getStderrTail, timeoutMs) {
  if (proc.exitCode !== null) {
    throw new Error(`Chrome exited (${proc.exitCode}) before CDP WebSocket connected. stderr:\n${getStderrTail()}`);
  }
  const ws = new WebSocket(wsUrl);
  await new Promise((resolve, reject) => {
    let settled = false;
    const cleanup = () => {
      clearTimeout(timer);
      ws.removeEventListener('open', onOpen);
      ws.removeEventListener('error', onError);
      ws.removeEventListener('close', onClose);
      proc.off('exit', onProcExit);
    };
    const fail = (err, shouldCloseWs) => {
      if (settled) return;
      settled = true;
      cleanup();
      // Reject BEFORE ws.close() so undici's synchronous 'error' event emitted during close
      // can NEVER mask the true timeout / exit error (A5-01).
      reject(err);
      if (shouldCloseWs) {
        try {
          ws.close();
        } catch {
          // ignore
        }
      }
    };
    const onOpen = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve();
    };
    const onError = (ev) => {
      const detail = ev && typeof ev.message === 'string' && ev.message ? `: ${ev.message}` : '';
      fail(new Error(`Failed to open CDP WebSocket to ${wsUrl}${detail}. stderr:\n${getStderrTail()}`), false);
    };
    const onClose = (ev) => {
      const code = ev && typeof ev.code === 'number' ? ev.code : 'unknown';
      fail(new Error(`CDP WebSocket closed before open (code=${code}) to ${wsUrl}. stderr:\n${getStderrTail()}`), false);
    };
    const onProcExit = (code, signal) => {
      fail(
        new Error(
          `Chrome exited prematurely while opening CDP WebSocket (code=${code}, signal=${signal}). stderr:\n${getStderrTail()}`
        ),
        true
      );
    };
    const timer = setTimeout(() => {
      fail(new Error(`Timed out after ${timeoutMs}ms opening CDP WebSocket to ${wsUrl}. stderr:\n${getStderrTail()}`), true);
    }, timeoutMs);
    timer.unref?.();
    ws.addEventListener('open', onOpen);
    ws.addEventListener('error', onError);
    ws.addEventListener('close', onClose);
    proc.once('exit', onProcExit);
  });
  return ws;
}

async function connectDevToolsWebSocket(wsUrl, proc, getStderrTail) {
  const attemptErrors = [];
  for (let attempt = 1; attempt <= CDP_WS_CONNECT_ATTEMPTS; attempt++) {
    try {
      return await connectDevToolsWebSocketOnce(wsUrl, proc, getStderrTail, CDP_WS_CONNECT_TIMEOUT_MS);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      attemptErrors.push(`ws-attempt-${attempt}: ${msg}`);
      if (proc.exitCode !== null || attempt === CDP_WS_CONNECT_ATTEMPTS) {
        throw new Error(attemptErrors.join(' | '));
      }
      await new Promise((r) => setTimeout(r, 150 * attempt));
    }
  }
  throw new Error(attemptErrors.join(' | '));
}

async function launchHeadlessChromeOnce(bin, userDataDir, extraArgs, startupTimeoutMs) {
  const detached = process.platform !== 'win32';
  const proc = spawn(
    bin,
    [
      '--headless=new',
      '--remote-debugging-port=0',
      `--user-data-dir=${userDataDir}`,
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-gpu',
      '--disable-dev-shm-usage',
      '--disable-background-networking',
      '--disable-crash-reporter',
      '--disable-breakpad',
      '--disable-extensions',
      '--disable-sync',
      '--disable-component-update',
      '--password-store=basic',
      '--use-mock-keychain',
      '--no-first-run',
      '--no-default-browser-check',
      ...extraArgs,
      'about:blank',
    ],
    { stdio: ['ignore', 'ignore', 'pipe'], detached }
  );

  try {
    let stderrTail = '';
    const appendStderr = (chunk) => {
      stderrTail += chunk.toString('utf8');
      if (stderrTail.length > MAX_CHROME_STDERR_TAIL_CHARS) {
        stderrTail = stderrTail.slice(stderrTail.length - MAX_CHROME_STDERR_TAIL_CHARS);
      }
    };
    const getStderrTail = () => stderrTail.trim();
    proc.stderr?.on('data', appendStderr);

    const wsUrl = await new Promise((resolve, reject) => {
      let settled = false;
      const cleanup = () => {
        clearTimeout(timer);
        proc.stderr?.off('data', onData);
        proc.off('exit', onExit);
      };
      const timer = setTimeout(() => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(new Error(`Chrome failed to emit DevTools WS URL within ${startupTimeoutMs}ms. stderr:\n${getStderrTail()}`));
      }, startupTimeoutMs);
      timer.unref?.();
      const onData = () => {
        // Require a trailing newline so a chunk-split DevTools URL is never parsed prematurely (A5-01).
        const m = /DevTools listening on (ws:\/\/[^\r\n\s]+)\r?\n/.exec(stderrTail);
        if (m && !settled) {
          settled = true;
          cleanup();
          resolve(m[1]);
        }
      };
      const onExit = (code, signal) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(new Error(`Chrome exited prematurely (code=${code}, signal=${signal}). stderr:\n${getStderrTail()}`));
      };
      proc.stderr?.on('data', onData);
      proc.once('exit', onExit);
    });

    const ws = await connectDevToolsWebSocket(wsUrl, proc, getStderrTail);
    const client = new CDPClient(ws);
    return {
      client,
      proc,
      close: async () => {
        await client.send('Browser.close', {}, undefined, 2_000).catch(() => {});
        client.close();
        await terminateChromeProcess(proc, detached);
      },
    };
  } catch (err) {
    // Always terminate the entire Chrome process group on startup failure so leaked
    // crashpad/cat/chrome children can NEVER keep Node's event loop alive indefinitely!
    await terminateChromeProcess(proc, detached);
    throw err;
  }
}

export async function launchHeadlessChrome(userDataDir, extraArgs = []) {
  const bin = findBrowserBinary();
  const attemptErrors = [];
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const dir = attempt === 0 ? userDataDir : `${userDataDir}-retry${attempt}`;
      if (attempt > 0) fs.mkdirSync(dir, { recursive: true });
      return await launchHeadlessChromeOnce(bin, dir, extraArgs, 20_000);
    } catch (err) {
      attemptErrors.push(`chrome-launch-${attempt + 1}: ${err instanceof Error ? err.message : String(err)}`);
    }
  }
  throw new Error(`Failed to launch headless Chrome after 2 attempts: ${attemptErrors.join(' || ')}`);
}

export async function openPageTab(cdp, url, opts = {}) {
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  const attachedSessions = new Set([sessionId]);
  /** @type {Map<string, { sid: string, ready: Promise<void> }>} */
  const childSessionsByTarget = new Map();
  const portalOrigin = new URL(url).origin;
  const gatewayErrors = [];
  const uncaughtExceptions = [];
  const capturedResponses = [];

  const isGatewayAssetUrl = (rawUrl) => {
    try {
      const u = new URL(rawUrl);
      if (u.pathname.startsWith('/__p2p_gw__/')) return true;
      if (u.origin === portalOrigin && (u.pathname === '/' || u.pathname === '/index.html' || u.pathname === '/favicon.svg')) {
        return true;
      }
      return false;
    } catch {
      return false;
    }
  };

  const offAttached = cdp.on('Target.attachedToTarget', (params, parentSid) => {
    if (parentSid && attachedSessions.has(parentSid) && params.targetInfo?.type === 'service_worker') {
      // Never leave a restarting Service Worker belonging to this tab paused on waitForDebuggerOnStart,
      // while never interfering with top-level browser SW debugger sessions (e.g. Suite 6 Safari shim).
      if (params.waitingForDebugger && params.sessionId) {
        void cdp.send('Runtime.runIfWaitingForDebugger', {}, params.sessionId).catch(() => {});
      }
      return;
    }
    if (parentSid && attachedSessions.has(parentSid) && params.sessionId) {
      const childSid = params.sessionId;
      attachedSessions.add(childSid);
      const ready = Promise.all([
        cdp.send('Network.enable', {}, childSid).catch(() => {}),
        cdp.send('Runtime.enable', {}, childSid).catch(() => {}),
      ]).then(() => {
        if (params.waitingForDebugger) {
          return cdp.send('Runtime.runIfWaitingForDebugger', {}, childSid).catch(() => {});
        }
      });
      if (params.targetInfo?.targetId) {
        childSessionsByTarget.set(params.targetInfo.targetId, { sid: childSid, ready });
      }
    }
  });
  const offDetached = cdp.on('Target.detachedFromTarget', (params) => {
    if (!params.sessionId || !attachedSessions.has(params.sessionId)) return;
    attachedSessions.delete(params.sessionId);
    for (const [tid, entry] of childSessionsByTarget) {
      if (entry.sid === params.sessionId) {
        childSessionsByTarget.delete(tid);
      }
    }
  });
  const offResponse = cdp.on('Network.responseReceived', (params, sid) => {
    if (!sid || !attachedSessions.has(sid)) return;
    const resp = params.response;
    if (!resp || typeof resp.status !== 'number') return;
    const lowerHeaders = {};
    if (resp.headers && typeof resp.headers === 'object') {
      for (const [k, v] of Object.entries(resp.headers)) {
        lowerHeaders[k.toLowerCase()] = String(v);
      }
    }
    capturedResponses.push({
      url: resp.url,
      status: resp.status,
      statusText: resp.statusText || '',
      headers: lowerHeaders,
    });
    if (resp.status >= 400 && isGatewayAssetUrl(resp.url)) {
      gatewayErrors.push({ url: resp.url, status: resp.status, statusText: resp.statusText || '' });
    }
  });
  const offException = cdp.on('Runtime.exceptionThrown', (params, sid) => {
    if (!sid || !attachedSessions.has(sid)) return;
    const details = params.exceptionDetails || {};
    uncaughtExceptions.push({
      text: details.exception?.description || details.text || 'unknown exception',
      url: details.url || '',
    });
  });

  await cdp.send('Page.enable', {}, sessionId);
  await cdp.send('Network.enable', {}, sessionId);
  await cdp.send('Runtime.enable', {}, sessionId);
  if (opts.initScript) {
    await cdp.send('Page.addScriptToEvaluateOnNewDocument', { source: opts.initScript }, sessionId);
  }
  await cdp.send('Target.setAutoAttach', {
    autoAttach: true,
    waitForDebuggerOnStart: true,
    flatten: true,
    filter: [
      { type: 'service_worker', exclude: true },
      { type: 'shared_worker', exclude: true },
      {},
    ],
  }, sessionId);
  await cdp.send('Page.navigate', { url }, sessionId);

  const evalInSession = async (sid, expression, timeoutMs = 20_000) => {
    const res = await cdp.send(
      'Runtime.evaluate',
      { expression, awaitPromise: true, returnByValue: true },
      sid,
      timeoutMs
    );
    if (res.exceptionDetails) {
      throw new Error(
        `Browser eval exception: ${res.exceptionDetails.exception?.description || res.exceptionDetails.text}`
      );
    }
    return res.result?.value;
  };

  /**
   * Evaluates JS inside a real cross-origin OOPIF iframe belonging to THIS tab and
   * matching `urlPredicate` using its auto-attached CDP Target session (never leaks
   * duplicate sessions and never cross-matches another tab's iframes).
   */
  const evalInChildFrame = async (urlPredicate, expression, timeoutMs = 20_000) => {
    const { targetInfos } = await cdp.send('Target.getTargets');
    const ownTargets = targetInfos.filter(
      (t) => (t.type === 'iframe' || t.type === 'page') && childSessionsByTarget.has(t.targetId)
    );
    const frameTarget = ownTargets.find((t) => urlPredicate(t.url));
    if (!frameTarget) {
      throw new Error(
        `No child iframe target matched predicate for tab ${targetId}. Own child targets: ${ownTargets.map((t) => `${t.type}:${t.url}`).join(', ')}`
      );
    }
    const entry = childSessionsByTarget.get(frameTarget.targetId);
    if (!entry) {
      throw new Error(`Child iframe target ${frameTarget.targetId} detached before eval`);
    }
    await entry.ready;
    if (childSessionsByTarget.get(frameTarget.targetId) !== entry) {
      throw new Error(`Child iframe target ${frameTarget.targetId} detached before eval`);
    }
    return evalInSession(entry.sid, expression, timeoutMs);
  };

  return {
    targetId,
    sessionId,
    eval: (expr, timeoutMs = 20_000) => evalInSession(sessionId, expr, timeoutMs),
    evalInChildFrame,
    getGatewayErrors: () => [...gatewayErrors],
    getExceptions: () => [...uncaughtExceptions],
    getCapturedResponses: () => [...capturedResponses],
    clearCapturedErrors: () => {
      gatewayErrors.length = 0;
      uncaughtExceptions.length = 0;
    },
    clearCapturedResponses: () => {
      capturedResponses.length = 0;
    },
    navigate: (nextUrl) => cdp.send('Page.navigate', { url: nextUrl }, sessionId),
    reload: () => cdp.send('Page.reload', { ignoreCache: true }, sessionId),
    close: async () => {
      // Disable auto-attach and resume any in-flight debugger-paused child OOPIFs
      // BEFORE detaching listeners so Target.closeTarget cannot deadlock on a frozen iframe.
      await cdp.send('Target.setAutoAttach', {
        autoAttach: false,
        waitForDebuggerOnStart: false,
        flatten: true,
      }, sessionId).catch(() => {});
      for (const entry of [...childSessionsByTarget.values()]) {
        await cdp.send('Runtime.runIfWaitingForDebugger', {}, entry.sid).catch(() => {});
      }
      await cdp.send('Target.closeTarget', { targetId }).catch(() => {});
      offAttached();
      offDetached();
      offResponse();
      offException();
      attachedSessions.clear();
      childSessionsByTarget.clear();
    },
  };
}

export function createTempWorkdir(prefix = 'v7-cdp-e2e-') {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}
