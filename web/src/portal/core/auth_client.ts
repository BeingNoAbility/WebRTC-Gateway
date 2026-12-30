/**
 * Strict 3-State Authentication Client FSM (`WAIT_CHALLENGE -> WAIT_RESULT -> AUTHENTICATED`)
 * - Binds `AUTH_RESULT.role` strictly to `sentMethod` and unconditionally verifies `confirm_v`
 *   when `sentMethod === 'spake2p'` (prevents mutual-auth downgrade & TOFU poisoning).
 * - Rejects duplicate AUTH_CHALLENGE / AUTH_RESULT frames.
 * - Retains stretched `(w0, w1)` (never plaintext password) + `cookieResumeToken` in RAM across
 *   same-tab silent tunnel reconnects; clears on `destroy()` or auth failure.
 * - Strictly validates paginated `CAP_RESP` payloads at runtime.
 */

import { FrameType, HEADER_SIZE, MIN_CHUNK_SIZE, type Frame } from '../../protocol/frame';
import type { PoolMux } from '../../protocol/mux';
import { base64UrlDecode, base64UrlEncode, randomBase64Url } from '../../shared/crypto';
import { commitTofuKey, type KeyVerifyResult } from '../../shared/identity';
import { isCookieDelta, isRecord, type BackendMeta } from '../../shared/ipc';
import type { SessionDescriptor } from '../../shared/sdp';
import {
  buildSPAKE2PContext,
  constantTimeEqual,
  deriveSPAKE2PProverCreds,
  spake2pProverCompute,
  type SPAKE2PProverCreds,
} from '../../shared/spake2p';
import { normalizeTargetSubpath } from './config';
import { CookieResumeBus, type CookieResumeRole } from './cookie_resume_bus';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const TAB_COOKIE_RESUME_PREFIX = 'p2p_gw_cookie_resume_v1:';
const MAX_COOKIE_RESUME_TOKEN_LEN = 256;

function tabCookieResumePrefix(nodeId: string): string {
  return `${TAB_COOKIE_RESUME_PREFIX}${encodeURIComponent(nodeId)}:`;
}

function tabCookieResumeKey(nodeId: string, pkHash: string, role: 'owner' | 'public'): string {
  return `${tabCookieResumePrefix(nodeId)}${encodeURIComponent(pkHash)}:${role}`;
}

function loadTabCookieResumeToken(
  nodeId: string,
  pkHash: string,
  role: 'owner' | 'public'
): string {
  if (!pkHash) return '';
  try {
    if (typeof sessionStorage === 'undefined') return '';
    const v = sessionStorage.getItem(tabCookieResumeKey(nodeId, pkHash, role));
    return typeof v === 'string' && v.length > 0 && v.length <= MAX_COOKIE_RESUME_TOKEN_LEN ? v : '';
  } catch {
    return '';
  }
}

function saveTabCookieResumeToken(
  nodeId: string,
  pkHash: string,
  role: 'owner' | 'public',
  token: string
): void {
  if (!pkHash || !token || token.length > MAX_COOKIE_RESUME_TOKEN_LEN) return;
  try {
    if (typeof sessionStorage === 'undefined') return;
    sessionStorage.setItem(tabCookieResumeKey(nodeId, pkHash, role), token);
  } catch {
    // ignore storage quota/privacy restrictions
  }
}

function removeTabCookieResumeToken(
  nodeId: string,
  pkHash: string,
  role: 'owner' | 'public'
): void {
  if (!pkHash) return;
  try {
    if (typeof sessionStorage === 'undefined') return;
    sessionStorage.removeItem(tabCookieResumeKey(nodeId, pkHash, role));
  } catch {
    // ignore
  }
}

function clearTabCookieResumeTokens(nodeId: string): void {
  try {
    if (typeof sessionStorage === 'undefined') return;
    const prefix = tabCookieResumePrefix(nodeId);
    const toRemove: string[] = [];
    for (let i = 0; i < sessionStorage.length; i++) {
      const k = sessionStorage.key(i);
      if (k && k.startsWith(prefix)) {
        toRemove.push(k);
      }
    }
    for (const k of toRemove) {
      sessionStorage.removeItem(k);
    }
  } catch {
    // ignore
  }
}

export type AuthFsmState = 'WAIT_CHALLENGE' | 'WAIT_RESULT' | 'AUTHENTICATED' | 'FAILED';
export type AuthMethod = 'spake2p' | 'cap' | 'public';

export interface AuthSuccessInfo {
  role: 'owner' | 'capability' | 'public';
  meta: BackendMeta;
  pkHash: string;
  keyStatus: KeyVerifyResult['status'];
}

export interface CapabilityRecordDTO {
  payload: {
    v: number;
    jti: string;
    node: string;
    exp: number;
    path_prefix?: string;
    readonly?: boolean;
    max_conns?: number;
  };
  revoked: boolean;
  active_conns: number;
}

export interface CapMintResult {
  ok: boolean;
  error?: string;
  token?: string;
  jti?: string;
  revoked?: boolean;
  pkHash?: string;
  records?: CapabilityRecordDTO[];
  total?: number;
  offset?: number;
  limit?: number;
  hasMore?: boolean;
}

export interface AuthChannelContext {
  mux: PoolMux;
  offerDesc: SessionDescriptor;
  answerDesc: SessionDescriptor;
  visitorNonce: string;
  agentPkB64: string;
  verifiedPkHash: string;
  verifiedKeyStatus: KeyVerifyResult['status'];
}

export interface AuthClientCallbacks {
  onStatus: (status: string, detail?: string) => void;
  onLog: (line: string) => void;
  onAuthRequired: (nodeId: string) => void;
  onAuthFailed: (code: string, message: string, retryAfterSec?: number) => void;
  onFatalSecurityError: (reason: string) => void;
  onAuthenticated: (info: AuthSuccessInfo, mux: PoolMux) => void;
}

interface PendingCapReq {
  resolve: (res: CapMintResult) => void;
  reject: (err: Error) => void;
  timer: ReturnType<typeof setTimeout>;
}

function isCapabilityRecordDTO(v: unknown): v is CapabilityRecordDTO {
  if (!isRecord(v) || !isRecord(v.payload)) return false;
  const p = v.payload;
  return (
    typeof p.v === 'number' &&
    typeof p.jti === 'string' &&
    p.jti.length > 0 &&
    typeof p.node === 'string' &&
    typeof p.exp === 'number' &&
    typeof v.revoked === 'boolean' &&
    typeof v.active_conns === 'number'
  );
}

export class AuthClient {
  private state: AuthFsmState = 'WAIT_CHALLENGE';
  private sentMethod: AuthMethod | null = null;
  private channelCtx: AuthChannelContext | null = null;
  private channelGen = 0;

  // Retained in RAM within this Tab across silent reconnects (never persisted, never plaintext).
  private spakeCreds: SPAKE2PProverCreds | null = null;
  private spakeCredsAgentPk = '';
  private cookieResumeToken = '';
  private cookieResumePkHash = '';
  private cookieResumeRole: 'owner' | 'public' | 'capability' | '' = '';
  private lastSharedResumePkHash = '';
  private lastSharedResumeRole: CookieResumeRole | '' = '';
  private readonly cookieResumeBus: CookieResumeBus | null;

  // Per-handshake ephemeral state.
  private expectedConfirmV: Uint8Array | null = null;
  private currentAgentNonce = '';
  private currentShareVB64 = '';
  private waitingForPasswordOnChallenge = false;
  private pendingCapReqs = new Map<string, PendingCapReq>();

  constructor(
    readonly nodeId: string,
    readonly portalOrigin: string,
    readonly sameSiteMode: boolean,
    readonly pinnedPkHash: string,
    readonly capToken: string,
    private readonly callbacks: AuthClientCallbacks
  ) {
    // Capability sessions MUST NEVER participate in cross-tab cookie resume handoff.
    this.cookieResumeBus = capToken
      ? null
      : new CookieResumeBus(portalOrigin, nodeId, {
          getActiveToken: (verifiedPkHash, role) =>
            this.lookupLocalResumeTokenForSibling(verifiedPkHash, role),
          onRemoteClear: (verifiedPkHash, role) => {
            this.applyRemoteResumeClear(verifiedPkHash, role);
          },
        });
  }

  getState(): AuthFsmState {
    return this.state;
  }

  isAuthenticated(): boolean {
    return this.state === 'AUTHENTICATED';
  }

  hasCachedCredentialsFor(agentPkB64: string): boolean {
    return Boolean(this.capToken || (this.spakeCreds && this.spakeCredsAgentPk === agentPkB64));
  }

  /**
   * Derives V7 SPAKE2+ (w0, w1) in memory bound to (nodeId, agentPkB64).
   * Plaintext password is never retained.
   */
  async deriveOwnerCredentials(secret: string, agentPkB64: string): Promise<void> {
    if (!secret) throw new Error('empty password');
    if (!agentPkB64) throw new Error('missing verified Agent public key');
    const creds = await deriveSPAKE2PProverCreds(secret, this.nodeId, agentPkB64);
    this.spakeCreds = creds;
    this.spakeCredsAgentPk = agentPkB64;
  }

  /**
   * Resets per-connection FSM state for a newly opened DTLS control channel while preserving
   * cached RAM credentials (`spakeCreds`) and `cookieResumeToken` for silent reconnects.
   */
  beginChannel(ctx: AuthChannelContext): number {
    this.failPendingCapReqs('channel replaced');
    this.channelGen++;
    this.channelCtx = ctx;
    this.state = 'WAIT_CHALLENGE';
    this.sentMethod = null;
    this.expectedConfirmV = null;
    this.currentAgentNonce = '';
    this.currentShareVB64 = '';
    this.waitingForPasswordOnChallenge = false;
    return this.channelGen;
  }

  clearCookieResumeToken(): void {
    const broadcastPkHash =
      this.cookieResumePkHash || this.lastSharedResumePkHash || this.channelCtx?.verifiedPkHash || '';
    const broadcastRole: CookieResumeRole | '' =
      this.cookieResumeRole === 'owner' || this.cookieResumeRole === 'public'
        ? this.cookieResumeRole
        : this.lastSharedResumeRole;
    this.cookieResumeToken = '';
    this.cookieResumePkHash = '';
    this.cookieResumeRole = '';
    clearTabCookieResumeTokens(this.nodeId);
    if (!this.capToken && broadcastPkHash && broadcastRole) {
      this.cookieResumeBus?.broadcastClear(broadcastPkHash, broadcastRole);
    }
  }

  private lookupLocalResumeTokenForSibling(
    verifiedPkHash: string,
    role: CookieResumeRole
  ): string {
    if (this.capToken || !verifiedPkHash) return '';
    if (
      this.cookieResumeToken &&
      this.cookieResumePkHash === verifiedPkHash &&
      this.cookieResumeRole === role
    ) {
      return this.cookieResumeToken;
    }
    return loadTabCookieResumeToken(this.nodeId, verifiedPkHash, role);
  }

  private applyRemoteResumeClear(verifiedPkHash: string, role: CookieResumeRole): void {
    if (this.cookieResumePkHash === verifiedPkHash && this.cookieResumeRole === role) {
      this.cookieResumeToken = '';
      this.cookieResumePkHash = '';
      this.cookieResumeRole = '';
    }
    removeTabCookieResumeToken(this.nodeId, verifiedPkHash, role);
  }

  resetChannel(reason: string): void {
    this.channelGen++;
    this.failPendingCapReqs(reason);
    this.channelCtx = null;
    this.state = 'WAIT_CHALLENGE';
    this.sentMethod = null;
    this.expectedConfirmV = null;
    this.currentAgentNonce = '';
    this.currentShareVB64 = '';
    this.waitingForPasswordOnChallenge = false;
  }

  /**
   * Completes an in-flight challenge if the user entered the password after AUTH_CHALLENGE arrived.
   * Returns true if handled on the live channel; false if caller should open a fresh connection.
   */
  async tryResumePendingChallenge(): Promise<boolean> {
    if (
      !this.waitingForPasswordOnChallenge ||
      this.state !== 'WAIT_CHALLENGE' ||
      !this.channelCtx ||
      !this.currentAgentNonce ||
      !this.currentShareVB64 ||
      !this.spakeCreds ||
      this.spakeCredsAgentPk !== this.channelCtx.agentPkB64
    ) {
      return false;
    }
    this.waitingForPasswordOnChallenge = false;
    await this.sendAuthResponse(this.channelGen, 'spake2p');
    return true;
  }

  async handleControlFrame(gen: number, frame: Frame): Promise<void> {
    if (gen !== this.channelGen || !this.channelCtx) return;
    const ctx = this.channelCtx;

    let parsed: unknown;
    try {
      parsed = JSON.parse(textDecoder.decode(frame.payload));
    } catch {
      return;
    }
    if (!isRecord(parsed)) return;

    switch (frame.type) {
      case FrameType.SETTINGS:
        this.handleSettingsFrame(ctx, parsed);
        break;
      case FrameType.AUTH_CHALLENGE:
        await this.handleAuthChallengeFrame(gen, ctx, parsed);
        break;
      case FrameType.AUTH_RESULT:
        await this.handleAuthResultFrame(gen, ctx, parsed);
        break;
      case FrameType.CAP_RESP:
        this.handleCapRespFrame(parsed);
        break;
    }
  }

  private handleSettingsFrame(ctx: AuthChannelContext, parsed: Record<string, unknown>): void {
    if (
      typeof parsed.max_frame_payload === 'number' &&
      Number.isInteger(parsed.max_frame_payload) &&
      parsed.max_frame_payload >= MIN_CHUNK_SIZE
    ) {
      ctx.mux.setMaxMessageSize(parsed.max_frame_payload + HEADER_SIZE);
    }
  }

  private async handleAuthChallengeFrame(
    gen: number,
    ctx: AuthChannelContext,
    parsed: Record<string, unknown>
  ): Promise<void> {
    // Strict 3-state FSM: AUTH_CHALLENGE is ONLY valid once in WAIT_CHALLENGE!
    if (this.state !== 'WAIT_CHALLENGE' || this.currentAgentNonce !== '') {
      this.failSecurity('Unexpected duplicate AUTH_CHALLENGE frame');
      return;
    }
    const agentNonce = typeof parsed.agent_nonce === 'string' ? parsed.agent_nonce : '';
    const authMethods = Array.isArray(parsed.auth_methods)
      ? parsed.auth_methods.filter((m): m is string => typeof m === 'string')
      : [];
    const shareV = typeof parsed.share_v === 'string' ? parsed.share_v : '';
    if (!agentNonce) {
      this.failSecurity('Malformed AUTH_CHALLENGE missing agent_nonce');
      return;
    }
    this.currentAgentNonce = agentNonce;
    this.currentShareVB64 = shareV;

    if (this.capToken) {
      await this.sendAuthResponse(gen, 'cap');
    } else if (authMethods.includes('public') && !this.hasCachedCredentialsFor(ctx.agentPkB64)) {
      await this.sendAuthResponse(gen, 'public');
    } else if (this.spakeCreds && this.spakeCredsAgentPk === ctx.agentPkB64 && shareV) {
      await this.sendAuthResponse(gen, 'spake2p');
    } else {
      this.waitingForPasswordOnChallenge = true;
      this.callbacks.onStatus('auth_required', 'Access secret required');
      this.callbacks.onAuthRequired(this.nodeId);
    }
  }

  private handleAuthRejection(sentMethod: AuthMethod, parsed: Record<string, unknown>): void {
    this.state = 'FAILED';
    const code = typeof parsed.code === 'string' ? parsed.code : 'AUTH_FAILED';
    const errMsg = typeof parsed.error === 'string' ? parsed.error : 'Authentication failed';
    const retryAfter =
      typeof parsed.retry_after_sec === 'number' ? parsed.retry_after_sec : undefined;
    if (sentMethod === 'spake2p') {
      this.spakeCreds = null;
      this.spakeCredsAgentPk = '';
    }
    this.callbacks.onAuthFailed(code, errMsg, retryAfter);
  }

  private verifySpakeConfirmV(confirmVRaw: unknown, expectedConfirmV: Uint8Array | null): boolean {
    const confirmVB64 = typeof confirmVRaw === 'string' ? confirmVRaw : '';
    if (!confirmVB64 || !expectedConfirmV) return false;
    try {
      return constantTimeEqual(base64UrlDecode(confirmVB64), expectedConfirmV);
    } catch {
      return false;
    }
  }

  private updateCookieResumeState(
    ctx: AuthChannelContext,
    expectedRole: 'owner' | 'capability' | 'public',
    rawToken: unknown
  ): void {
    if ((expectedRole === 'owner' || expectedRole === 'public') && ctx.verifiedPkHash) {
      this.lastSharedResumePkHash = ctx.verifiedPkHash;
      this.lastSharedResumeRole = expectedRole;
    }
    if (typeof rawToken === 'string' && rawToken) {
      this.cookieResumeToken = rawToken;
      this.cookieResumePkHash = ctx.verifiedPkHash;
      this.cookieResumeRole = expectedRole;
      if ((expectedRole === 'owner' || expectedRole === 'public') && ctx.verifiedPkHash) {
        saveTabCookieResumeToken(this.nodeId, ctx.verifiedPkHash, expectedRole, rawToken);
      }
      return;
    }
    if ((expectedRole === 'owner' || expectedRole === 'public') && ctx.verifiedPkHash) {
      this.cookieResumeToken = '';
      this.cookieResumePkHash = '';
      this.cookieResumeRole = '';
      removeTabCookieResumeToken(this.nodeId, ctx.verifiedPkHash, expectedRole);
      this.cookieResumeBus?.broadcastClear(ctx.verifiedPkHash, expectedRole);
    }
  }

  private buildBackendMeta(rawMeta: Record<string, unknown>): BackendMeta {
    const initialCookies = Array.isArray(rawMeta.initialCookies)
      ? rawMeta.initialCookies.filter(isCookieDelta)
      : [];
    const targetSubpath = normalizeTargetSubpath(rawMeta.targetSubpath);
    return {
      nodeId: this.nodeId,
      backendOrigin: typeof rawMeta.backendOrigin === 'string' ? rawMeta.backendOrigin : '',
      targetSubpath: targetSubpath || undefined,
      sameSiteMode: this.sameSiteMode,
      cookieSecureContext:
        typeof rawMeta.cookieSecureContext === 'boolean'
          ? rawMeta.cookieSecureContext
          : undefined,
      pinnedPk: this.pinnedPkHash || undefined,
      initialCookies,
    };
  }

  private async handleAuthResultFrame(
    gen: number,
    ctx: AuthChannelContext,
    parsed: Record<string, unknown>
  ): Promise<void> {
    // Strict 3-state FSM: AUTH_RESULT is ONLY valid once in WAIT_RESULT!
    if (this.state !== 'WAIT_RESULT' || this.sentMethod === null) {
      this.failSecurity('Unexpected AUTH_RESULT outside WAIT_RESULT state');
      return;
    }
    const sentMethod = this.sentMethod;
    const expectedConfirmV = this.expectedConfirmV;
    this.expectedConfirmV = null;

    if (!Boolean(parsed.ok)) {
      this.handleAuthRejection(sentMethod, parsed);
      return;
    }

    // Strict sentMethod -> role binding (blocks auth downgrade from spake2p to public).
    const rawRole = typeof parsed.role === 'string' ? parsed.role : '';
    const expectedRole: 'owner' | 'capability' | 'public' =
      sentMethod === 'spake2p' ? 'owner' : sentMethod === 'cap' ? 'capability' : 'public';
    if (rawRole !== expectedRole) {
      this.failSecurity(
        `Auth role downgrade rejected: sent method=${sentMethod} requires role=${expectedRole}, got ${rawRole || '<empty>'}`
      );
      return;
    }

    // Unconditional mutual SPAKE2+ verifier confirmation check whenever sentMethod === 'spake2p'!
    if (sentMethod === 'spake2p' && !this.verifySpakeConfirmV(parsed.confirm_v, expectedConfirmV)) {
      this.failSecurity('SPAKE2+ verifier key confirmation failed');
      return;
    }

    // Commit TOFU key ONLY AFTER Ed25519 signature + DTLS cert + strict channel auth succeed!
    // Also record TOFU on first verified `?pk=` pinned visit so subsequent bare `#node` visits
    // are protected against MITM (idempotent if already matched, Fail-Closed on conflict).
    if (ctx.verifiedPkHash) {
      try {
        await commitTofuKey(this.portalOrigin, this.nodeId, ctx.verifiedPkHash);
      } catch (err) {
        this.failSecurity(
          `Failed to commit TOFU identity key: ${err instanceof Error ? err.message : String(err)}`
        );
        return;
      }
    }
    if (gen !== this.channelGen || this.channelCtx !== ctx) return;

    this.updateCookieResumeState(ctx, expectedRole, parsed.cookie_resume_token);
    const meta = this.buildBackendMeta(isRecord(parsed.meta) ? parsed.meta : {});

    this.state = 'AUTHENTICATED';
    this.callbacks.onLog(`[Auth] DTLS channel authenticated (role=${expectedRole})`);
    this.callbacks.onAuthenticated(
      {
        role: expectedRole,
        meta,
        pkHash: ctx.verifiedPkHash,
        keyStatus: ctx.verifiedKeyStatus,
      },
      ctx.mux
    );
  }

  private handleCapRespFrame(parsed: Record<string, unknown>): void {
    if (this.state !== 'AUTHENTICATED') return;
    const reqId = typeof parsed.req_id === 'string' ? parsed.req_id : '';
    const pending = this.pendingCapReqs.get(reqId);
    if (!pending) return;
    this.pendingCapReqs.delete(reqId);
    clearTimeout(pending.timer);

    const payloadObj = isRecord(parsed.payload) ? parsed.payload : null;
    const jti =
      typeof parsed.jti === 'string'
        ? parsed.jti
        : payloadObj && typeof payloadObj.jti === 'string'
          ? payloadObj.jti
          : undefined;
    const rawItems = Array.isArray(parsed.items)
      ? parsed.items
      : Array.isArray(parsed.records)
        ? parsed.records
        : undefined;
    const records = rawItems ? rawItems.filter(isCapabilityRecordDTO) : undefined;

    pending.resolve({
      ok: Boolean(parsed.ok),
      error: typeof parsed.error === 'string' ? parsed.error : undefined,
      token: typeof parsed.token === 'string' ? parsed.token : undefined,
      jti,
      revoked: typeof parsed.revoked === 'boolean' ? parsed.revoked : undefined,
      pkHash: typeof parsed.pk_hash === 'string' ? parsed.pk_hash : undefined,
      records,
      total: typeof parsed.total === 'number' ? parsed.total : undefined,
      offset: typeof parsed.offset === 'number' ? parsed.offset : undefined,
      limit: typeof parsed.limit === 'number' ? parsed.limit : undefined,
      hasMore: typeof parsed.has_more === 'boolean' ? parsed.has_more : undefined,
    });
  }

  requestCapabilityOp(payload: {
    action: 'mint' | 'list' | 'revoke';
    ttlSec?: number;
    pathPrefix?: string;
    readonly?: boolean;
    maxConns?: number;
    jti?: string;
    offset?: number;
    limit?: number;
  }): Promise<CapMintResult> {
    if (this.state !== 'AUTHENTICATED' || !this.channelCtx) {
      return Promise.reject(new Error('Not authenticated'));
    }
    const mux = this.channelCtx.mux;
    const reqId = randomBase64Url(12);
    const body = {
      req_id: reqId,
      action: payload.action,
      ttl_sec: payload.ttlSec,
      path_prefix: payload.pathPrefix,
      readonly: payload.readonly,
      max_conns: payload.maxConns,
      jti: payload.jti,
      offset: payload.offset,
      limit: payload.limit,
    };

    return new Promise<CapMintResult>((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pendingCapReqs.delete(reqId);
        reject(new Error('Capability request timed out'));
      }, 10_000);
      this.pendingCapReqs.set(reqId, { resolve, reject, timer });
      try {
        mux.sendControlFrame(FrameType.CAP_REQ, textEncoder.encode(JSON.stringify(body)));
      } catch (err) {
        clearTimeout(timer);
        this.pendingCapReqs.delete(reqId);
        reject(err instanceof Error ? err : new Error(String(err)));
      }
    });
  }

  destroy(): void {
    this.resetChannel('client destroyed');
    this.cookieResumeBus?.close();
    this.spakeCreds = null;
    this.spakeCredsAgentPk = '';
    this.cookieResumeToken = '';
    this.cookieResumePkHash = '';
    this.cookieResumeRole = '';
    this.lastSharedResumePkHash = '';
    this.lastSharedResumeRole = '';
  }

  private async resolveCookieResumeToken(
    gen: number,
    ctx: AuthChannelContext,
    expectedRole: 'owner' | 'public' | 'capability'
  ): Promise<string> {
    if (
      this.cookieResumeToken &&
      this.cookieResumePkHash === ctx.verifiedPkHash &&
      this.cookieResumeRole === expectedRole
    ) {
      return this.cookieResumeToken;
    }
    if ((expectedRole !== 'owner' && expectedRole !== 'public') || !ctx.verifiedPkHash) {
      return '';
    }
    const tabToken = loadTabCookieResumeToken(this.nodeId, ctx.verifiedPkHash, expectedRole);
    if (tabToken) {
      return tabToken;
    }
    const busToken = (await this.cookieResumeBus?.queryToken(ctx.verifiedPkHash, expectedRole)) ?? '';
    if (gen !== this.channelGen || this.channelCtx !== ctx || this.state !== 'WAIT_CHALLENGE') {
      return '';
    }
    return busToken;
  }

  private async sendAuthResponse(gen: number, method: AuthMethod): Promise<void> {
    if (gen !== this.channelGen || !this.channelCtx || this.state !== 'WAIT_CHALLENGE') return;
    const ctx = this.channelCtx;
    if (
      method === 'spake2p' &&
      (!this.spakeCreds || this.spakeCredsAgentPk !== ctx.agentPkB64 || !this.currentShareVB64)
    ) {
      return;
    }
    const resp: Record<string, unknown> = { method };
    const expectedRole: 'owner' | 'public' | 'capability' =
      method === 'spake2p' ? 'owner' : method === 'cap' ? 'capability' : 'public';
    const resumeToken = await this.resolveCookieResumeToken(gen, ctx, expectedRole);
    if (gen !== this.channelGen || this.channelCtx !== ctx || this.state !== 'WAIT_CHALLENGE') {
      return;
    }
    if (resumeToken) {
      resp.cookie_resume_token = resumeToken;
    }

    try {
      if (method === 'cap') {
        resp.cap_token = this.capToken;
      } else if (method === 'spake2p') {
        if (!this.spakeCreds || this.spakeCredsAgentPk !== ctx.agentPkB64 || !this.currentShareVB64) {
          return;
        }
        const spakeCtx = buildSPAKE2PContext(
          this.nodeId,
          ctx.offerDesc.fp,
          ctx.answerDesc.fp,
          ctx.agentPkB64,
          ctx.visitorNonce,
          this.currentAgentNonce
        );
        const res = await spake2pProverCompute(
          this.spakeCreds,
          spakeCtx,
          base64UrlDecode(this.currentShareVB64)
        );
        if (gen !== this.channelGen || this.channelCtx !== ctx || this.state !== 'WAIT_CHALLENGE') {
          return;
        }
        this.expectedConfirmV = res.expectedConfirmV;
        resp.share_p = base64UrlEncode(res.shareP);
        resp.confirm_p = base64UrlEncode(res.confirmP);
      }

      // Transition WAIT_CHALLENGE -> WAIT_RESULT strictly BEFORE sending wire frame.
      this.sentMethod = method;
      this.state = 'WAIT_RESULT';
      ctx.mux.sendControlFrame(FrameType.AUTH_RESPONSE, textEncoder.encode(JSON.stringify(resp)));
    } catch (err) {
      if (gen !== this.channelGen || this.channelCtx !== ctx) return;
      this.failSecurity(
        `Failed to construct auth response: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  private failSecurity(reason: string): void {
    this.state = 'FAILED';
    this.expectedConfirmV = null;
    this.callbacks.onLog(`[Security] BLOCKED: ${reason}`);
    this.callbacks.onFatalSecurityError(reason);
  }

  private failPendingCapReqs(reason: string): void {
    for (const [, p] of this.pendingCapReqs) {
      clearTimeout(p.timer);
      p.reject(new Error(reason));
    }
    this.pendingCapReqs.clear();
  }
}
