/**
 * Pure-Memory Portal-Origin BroadcastChannel Bus for Cookie Resume Tokens (BB-001)
 * - Strictly RAM-only handoff between live Portal tabs on the same Portal origin (zero `localStorage`).
 * - Strictly limited to `'owner' | 'public'` roles — NEVER queries, replies, or clears `'capability'`.
 * - Enforces exact `(portalOrigin, nodeId, verifiedPkHash, role)` tuple match so Tier 2 fixed
 *   single-host deployments and re-keyed nodes never share tokens across identities.
 * - Guards cleanly when `BroadcastChannel` is unavailable or blocked by browser privacy policy.
 */

import { randomBase64Url } from '../../shared/crypto';
import { isRecord } from '../../shared/ipc';

export const COOKIE_RESUME_CHANNEL_NAME = 'p2p_gw_cookie_resume_v1';
export const DEFAULT_COOKIE_RESUME_QUERY_TIMEOUT_MS = 50;
const MAX_COOKIE_RESUME_TOKEN_LEN = 256;
const MAX_REQ_ID_LEN = 64;

export type CookieResumeRole = 'owner' | 'public';

export interface CookieResumeBusCallbacks {
  getActiveToken: (verifiedPkHash: string, role: CookieResumeRole) => string;
  onRemoteClear: (verifiedPkHash: string, role: CookieResumeRole) => void;
}

interface PendingQuery {
  verifiedPkHash: string;
  role: CookieResumeRole;
  resolve: (token: string) => void;
  timer: ReturnType<typeof setTimeout>;
}

function isCookieResumeRole(v: unknown): v is CookieResumeRole {
  return v === 'owner' || v === 'public';
}

function isValidToken(v: unknown): v is string {
  return typeof v === 'string' && v.length > 0 && v.length <= MAX_COOKIE_RESUME_TOKEN_LEN;
}

function isValidNonEmptyId(v: unknown, maxLen: number): v is string {
  return typeof v === 'string' && v.length > 0 && v.length <= maxLen;
}

export class CookieResumeBus {
  private readonly senderId = randomBase64Url(12);
  private readonly pendingQueries = new Map<string, PendingQuery>();
  private channel: BroadcastChannel | null = null;
  private closed = false;

  constructor(
    private readonly portalOrigin: string,
    private readonly nodeId: string,
    private readonly callbacks: CookieResumeBusCallbacks,
    private readonly queryTimeoutMs = DEFAULT_COOKIE_RESUME_QUERY_TIMEOUT_MS
  ) {
    this.openChannel();
  }

  private openChannel(): void {
    const BC = (globalThis as { BroadcastChannel?: typeof BroadcastChannel }).BroadcastChannel;
    if (typeof BC !== 'function') return;
    try {
      const ch = new BC(COOKIE_RESUME_CHANNEL_NAME);
      // Avoid keeping Node.js test event loops alive when a test does not call destroy().
      (ch as unknown as { unref?: () => void }).unref?.();
      ch.onmessage = (ev: MessageEvent) => {
        this.handleMessage(ev.data);
      };
      this.channel = ch;
    } catch {
      this.channel = null;
    }
  }

  private post(payload: Record<string, unknown>): boolean {
    if (this.closed || !this.channel) return false;
    try {
      this.channel.postMessage(payload);
      return true;
    } catch {
      return false;
    }
  }

  private handleMessage(raw: unknown): void {
    if (this.closed || !isRecord(raw)) return;
    if (raw.senderId === this.senderId) return;
    if (raw.portalOrigin !== this.portalOrigin || raw.nodeId !== this.nodeId) return;

    const type = raw.type;
    if (type === 'COOKIE_RESUME_QUERY') {
      this.handleQuery(raw);
    } else if (type === 'COOKIE_RESUME_REPLY') {
      this.handleReply(raw);
    } else if (type === 'COOKIE_RESUME_CLEAR') {
      this.handleClear(raw);
    }
  }

  private handleQuery(msg: Record<string, unknown>): void {
    if (
      !isValidNonEmptyId(msg.reqId, MAX_REQ_ID_LEN) ||
      !isValidNonEmptyId(msg.verifiedPkHash, 128) ||
      !isCookieResumeRole(msg.role)
    ) {
      return;
    }
    const token = this.callbacks.getActiveToken(msg.verifiedPkHash, msg.role);
    if (!isValidToken(token)) return;
    this.post({
      type: 'COOKIE_RESUME_REPLY',
      reqId: msg.reqId,
      senderId: this.senderId,
      portalOrigin: this.portalOrigin,
      nodeId: this.nodeId,
      verifiedPkHash: msg.verifiedPkHash,
      role: msg.role,
      token,
    });
  }

  private handleReply(msg: Record<string, unknown>): void {
    if (
      !isValidNonEmptyId(msg.reqId, MAX_REQ_ID_LEN) ||
      !isValidNonEmptyId(msg.verifiedPkHash, 128) ||
      !isCookieResumeRole(msg.role) ||
      !isValidToken(msg.token)
    ) {
      return;
    }
    const pending = this.pendingQueries.get(msg.reqId);
    if (!pending) return;
    if (pending.verifiedPkHash !== msg.verifiedPkHash || pending.role !== msg.role) {
      return;
    }
    this.pendingQueries.delete(msg.reqId);
    clearTimeout(pending.timer);
    pending.resolve(msg.token);
  }

  private handleClear(msg: Record<string, unknown>): void {
    if (!isValidNonEmptyId(msg.verifiedPkHash, 128) || !isCookieResumeRole(msg.role)) {
      return;
    }
    for (const [reqId, pending] of this.pendingQueries) {
      if (pending.verifiedPkHash === msg.verifiedPkHash && pending.role === msg.role) {
        this.pendingQueries.delete(reqId);
        clearTimeout(pending.timer);
        pending.resolve('');
      }
    }
    this.callbacks.onRemoteClear(msg.verifiedPkHash, msg.role);
  }

  queryToken(verifiedPkHash: string, role: CookieResumeRole): Promise<string> {
    if (this.closed || !this.channel || !verifiedPkHash) {
      return Promise.resolve('');
    }
    const reqId = randomBase64Url(12);
    return new Promise<string>((resolve) => {
      const timer = setTimeout(() => {
        if (this.pendingQueries.delete(reqId)) {
          resolve('');
        }
      }, this.queryTimeoutMs);
      (timer as unknown as { unref?: () => void }).unref?.();
      this.pendingQueries.set(reqId, { verifiedPkHash, role, resolve, timer });
      const sent = this.post({
        type: 'COOKIE_RESUME_QUERY',
        reqId,
        senderId: this.senderId,
        portalOrigin: this.portalOrigin,
        nodeId: this.nodeId,
        verifiedPkHash,
        role,
      });
      if (!sent) {
        this.pendingQueries.delete(reqId);
        clearTimeout(timer);
        resolve('');
      }
    });
  }

  broadcastClear(verifiedPkHash: string, role: CookieResumeRole): void {
    if (this.closed || !this.channel || !verifiedPkHash) return;
    this.post({
      type: 'COOKIE_RESUME_CLEAR',
      senderId: this.senderId,
      portalOrigin: this.portalOrigin,
      nodeId: this.nodeId,
      verifiedPkHash,
      role,
    });
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const [, pending] of this.pendingQueries) {
      clearTimeout(pending.timer);
      pending.resolve('');
    }
    this.pendingQueries.clear();
    if (this.channel) {
      const ch = this.channel;
      this.channel = null;
      ch.onmessage = null;
      try {
        ch.close();
      } catch {
        // ignore
      }
    }
  }
}
