/**
 * PeerSession — WebRTC / SDP / ICE / DTLS Lifecycle & Unified Silent Reconnect (P2PMux V8)
 * - Pre-negotiates 1 chunked Control DC (`p2pctrl`, id=0) + 12 ordered lanes (`p2p_01..p2p_12`)
 *   multiplexing both HTTP and WebSocket streams with zero dynamic DCEP channel overhead.
 * - Closes signaling WebSocket immediately on auth success OR initial ICE failure (zero leaks).
 * - Synchronously buffers control DC frames inside `ctrlDC.onopen` before async DTLS cert verify.
 */

import {
  CONTROL_CHANNEL_ID,
  CONTROL_CHANNEL_LABEL,
  DEFAULT_CHUNK_SIZE,
  DEFAULT_POOL_SIZE,
  FrameType,
  poolChannelId,
  poolChannelLabel,
  type Frame,
} from '../../protocol/frame';
import { PoolMux, type DataChannelLike } from '../../protocol/mux';
import { base64UrlDecode, isSmallOrderEd25519PublicKey, randomBase64Url } from '../../shared/crypto';
import { verifyPinnedOrTofuKey, type KeyVerifyResult } from '../../shared/identity';
import {
  extractSessionDescriptor,
  synthesizeSDP,
  validateSessionDescriptor,
  verifyAnswerTranscript,
  verifyPeerDtlsCertificate,
  type SessionDescriptor,
} from '../../shared/sdp';
import { AuthClient, type AuthSuccessInfo, type CapMintResult } from './auth_client';
import { buildIceServers, type IcePreferences } from './config';
import {
  SignalingClient,
  type SignalAnswerMsg,
  type SignalCandidateMsg,
  type SignalJoinedMsg,
} from './signaling_client';

export type { AuthSuccessInfo } from './auth_client';

const textEncoder = new TextEncoder();
const SILENT_RECONNECT_INITIAL_MS = 500;
const SILENT_RECONNECT_MAX_MS = 10_000;
const DISCONNECT_GRACE_MS = 2_500;
const INITIAL_HANDSHAKE_TIMEOUT_MS = 15_000;
const RECONNECT_HANDSHAKE_TIMEOUT_MS = 10_000;

export interface HandshakeTimeoutDiag {
  relayOnly: boolean;
  localRelayCandidateGathered: boolean;
  remoteCandidatesReceived: number;
  remoteDescApplied: boolean;
}

/**
 * Formats an actionable initial WebRTC handshake timeout status message using only
 * locally observable ICE/signaling state (preserving the `WebRTC handshake timed out` prefix).
 */
export function formatHandshakeTimeoutReason(diag: HandshakeTimeoutDiag): string {
  if (diag.relayOnly) {
    if (diag.remoteDescApplied && diag.remoteCandidatesReceived === 0) {
      return 'WebRTC handshake timed out (TURN Relay Only: received 0 ICE candidates from Agent — configure -turn-url on Agent, or set -ice-mdns=false on a trusted LAN)';
    }
    if (!diag.localRelayCandidateGathered) {
      return 'WebRTC handshake timed out (TURN Relay Only: failed to gather local TURN relay candidate — verify TURN URI, credentials, and reachability)';
    }
    return 'WebRTC handshake timed out (TURN Relay Only: verify Agent -turn-url or network path to TURN server)';
  }
  if (diag.remoteDescApplied && diag.remoteCandidatesReceived === 0) {
    return 'WebRTC handshake timed out (received 0 ICE candidates from Agent — check Agent -ice-mdns or -turn-url)';
  }
  return 'WebRTC handshake timed out';
}

export interface PeerSessionCallbacks {
  onStatus: (status: string, detail?: string) => void;
  onLog: (line: string) => void;
  onCrossOriginIsolationRequired?: () => boolean;
  onAuthRequired: (nodeId: string) => void;
  onAuthFailed: (code: string, message: string, retryAfterSec?: number) => void;
  onKeyMismatch: (result: KeyVerifyResult, isPinned: boolean) => void;
  onAuthenticated: (info: AuthSuccessInfo, mux: PoolMux) => void;
  onDisconnected: (reason: string, willReconnect: boolean) => void;
}

export class PeerSession {
  private generation = 0;
  private pc: RTCPeerConnection | null = null;
  private mux: PoolMux | null = null;
  private signaling: SignalingClient | null = null;
  private readonly authClient: AuthClient;

  private destroyed = false;
  private pcInFlight = false;
  private everAuthenticated = false;
  private silentReconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private silentReconnectBackoffMs = SILENT_RECONNECT_INITIAL_MS;
  private disconnectGraceTimer: ReturnType<typeof setTimeout> | null = null;
  private handshakeWatchdogTimer: ReturnType<typeof setTimeout> | null = null;

  private joinedAgentPk = '';
  private currentAgentPkB64 = '';
  private currentOfferDesc: SessionDescriptor | null = null;
  private currentAnswerDesc: SessionDescriptor | null = null;
  private currentVisitorNonce = '';
  private verifiedPkHash = '';
  private verifiedKeyStatus: KeyVerifyResult['status'] = 'tofu_new';

  private offerSent = false;
  private answerReceived = false;
  private pendingLocalCandidates: Array<{ candidate: string; sdpMid: string | null; sdpMLineIndex: number | null }> = [];
  private pendingRemoteCandidates: RTCIceCandidateInit[] = [];
  private remoteDescApplied = false;
  private localRelayCandidateGathered = false;
  private remoteCandidatesReceived = 0;
  private waitingForPasswordBeforePC = false;

  constructor(
    readonly nodeId: string,
    readonly portalOrigin: string,
    readonly sameSiteMode: boolean,
    readonly pinnedPkHash: string,
    readonly capToken: string,
    private icePrefs: IcePreferences,
    private readonly callbacks: PeerSessionCallbacks
  ) {
    this.authClient = new AuthClient(
      nodeId,
      portalOrigin,
      sameSiteMode,
      pinnedPkHash,
      capToken,
      {
        onStatus: callbacks.onStatus,
        onLog: callbacks.onLog,
        onAuthRequired: callbacks.onAuthRequired,
        onAuthFailed: (code, msg, retryAfter) => {
          this.teardownPeerConnection('auth rejected');
          this.closeSignaling();
          callbacks.onAuthFailed(code, msg, retryAfter);
        },
        onFatalSecurityError: (reason) => {
          this.cancelSilentReconnect();
          this.teardownPeerConnection(reason);
          this.closeSignaling();
          callbacks.onStatus('error', reason);
        },
        onAuthenticated: (info, mux) => {
          this.everAuthenticated = true;
          this.silentReconnectBackoffMs = SILENT_RECONNECT_INITIAL_MS;
          this.cancelSilentReconnect();
          if (this.handshakeWatchdogTimer) {
            clearTimeout(this.handshakeWatchdogTimer);
            this.handshakeWatchdogTimer = null;
          }
          // Strictly short-lived signaling: close WS immediately once DTLS tunnel is authenticated.
          this.closeSignaling();
          callbacks.onAuthenticated(info, mux);
        },
      }
    );
  }

  getPeerConnection(): RTCPeerConnection | null {
    return this.pc;
  }

  getMux(): PoolMux | null {
    return this.mux;
  }

  updateIcePreferences(prefs: IcePreferences): void {
    this.icePrefs = prefs;
  }

  private closeSignaling(): void {
    const sig = this.signaling;
    this.signaling = null;
    if (sig) {
      sig.close();
    }
  }

  async connect(isSilentReconnect = false): Promise<void> {
    if (this.destroyed) return;
    const gen = ++this.generation;
    this.cancelSilentReconnect();
    this.teardownPeerConnection('reconnecting');
    this.closeSignaling();
    this.pcInFlight = false;
    this.waitingForPasswordBeforePC = false;
    this.joinedAgentPk = '';

    // Fail-Closed fast-fail BEFORE opening signaling or prompting for Owner password:
    // if `relayOnly` was persisted across a full reload while the RAM-only TURN password was cleared
    // (or if a legacy persisted TURN URI is invalid), immediately surface an actionable error without
    // falling back to default STUN or stranding the non-dismissible auth modal.
    if (this.icePrefs.relayOnly && buildIceServers(this.icePrefs).length === 0) {
      const hasTurnCreds =
        this.icePrefs.turnUrl.trim().length > 0 &&
        this.icePrefs.turnUser.trim().length > 0 &&
        this.icePrefs.turnPass.trim().length > 0;
      const reason = hasTurnCreds
        ? 'TURN Relay Only requires a valid TURN URI in ICE Settings'
        : 'TURN Relay Only requires re-entering the TURN password in ICE Settings';
      this.callbacks.onLog(`[Tunnel] ${reason}`);
      this.callbacks.onStatus('error', reason);
      return;
    }

    if (!isSilentReconnect) {
      this.callbacks.onStatus('connecting', 'Connecting to signaling server...');
    }
    this.callbacks.onLog(`[Signal] Connecting to /ws/client/${this.nodeId}`);

    const sig = new SignalingClient(this.nodeId, {
      onJoined: (msg) => {
        if (this.generation !== gen || this.destroyed) return;
        void this.handleSignalingJoined(gen, msg);
      },
      onPeerStatus: (msg) => {
        if (this.generation !== gen || this.destroyed || this.authClient.isAuthenticated()) return;
        this.callbacks.onLog(`[Signal] Agent status: ${msg.online ? 'ONLINE' : 'OFFLINE'}`);
        if (msg.online) {
          if (!this.pc && !this.pcInFlight && !this.waitingForPasswordBeforePC) {
            this.cancelSilentReconnect();
            void this.handleAgentReady(gen, msg.agentPk, msg.requireVisitorAuth, msg.crossOriginIsolated);
          }
        } else {
          this.waitingForPasswordBeforePC = false;
          this.joinedAgentPk = '';
          if (this.pc) {
            this.teardownPeerConnection('Agent went offline during handshake');
          }
          if (this.everAuthenticated) {
            this.callbacks.onDisconnected('Agent went offline', true);
          } else {
            this.callbacks.onStatus('waiting', 'Waiting for Agent to come online...');
          }
        }
      },
      onAnswer: (msg) => {
        if (this.generation !== gen || this.destroyed || this.authClient.isAuthenticated()) return;
        void this.handleSignalingAnswer(gen, msg);
      },
      onCandidate: (msg) => {
        if (this.generation !== gen || this.destroyed || this.authClient.isAuthenticated()) return;
        void this.handleSignalingCandidate(gen, msg);
      },
      onError: (msg) => {
        if (this.generation !== gen || this.destroyed || this.authClient.isAuthenticated()) return;
        this.callbacks.onLog(`[Signal] Error [${msg.code}]: ${msg.error}`);
        if (msg.code === 'PEER_OFFLINE' || msg.code === 'AGENT_OFFLINE') {
          this.waitingForPasswordBeforePC = false;
          this.joinedAgentPk = '';
          this.teardownPeerConnection('Agent is offline');
          if (this.everAuthenticated) {
            this.callbacks.onDisconnected('Agent is currently offline', true);
          } else {
            this.callbacks.onStatus('waiting', 'Agent is currently offline...');
          }
        } else if (this.everAuthenticated) {
          this.teardownPeerConnection(`Signaling error: ${msg.error}`);
          this.scheduleSilentReconnect(`Signaling error: ${msg.error}`);
        } else {
          const detail = msg.code ? `[${msg.code}] ${msg.error}` : msg.error;
          this.waitingForPasswordBeforePC = false;
          this.joinedAgentPk = '';
          this.teardownPeerConnection(`Signaling error: ${detail}`);
          this.closeSignaling();
          this.callbacks.onStatus('error', detail);
        }
      },
      onDisconnected: () => {
        if (this.generation !== gen || this.destroyed || this.authClient.isAuthenticated()) return;
        if (this.everAuthenticated) {
          this.teardownPeerConnection('Signaling closed before reconnect completed');
          this.scheduleSilentReconnect('Signaling disconnected');
        } else if (!this.waitingForPasswordBeforePC && !this.pc) {
          this.callbacks.onStatus('disconnected', 'Signaling connection closed');
        }
      },
    });
    this.signaling = sig;

    try {
      await sig.connect();
    } catch (err) {
      if (this.generation !== gen || this.destroyed || this.signaling !== sig) return;
      const msg = err instanceof Error ? err.message : 'Signaling failed';
      if (this.everAuthenticated) {
        this.scheduleSilentReconnect(msg);
      } else {
        this.callbacks.onStatus('error', msg);
      }
    }
  }

  private async handleSignalingJoined(gen: number, joined: SignalJoinedMsg): Promise<void> {
    if (this.generation !== gen || this.destroyed) return;
    if (!joined.online) {
      if (!this.authClient.isAuthenticated() && !this.everAuthenticated) {
        this.callbacks.onStatus('waiting', 'Agent is offline — waiting for Agent...');
      }
      return;
    }
    if (!this.pc && !this.pcInFlight && !this.waitingForPasswordBeforePC) {
      this.cancelSilentReconnect();
      await this.handleAgentReady(
        gen,
        joined.agentPk,
        joined.requireVisitorAuth,
        joined.crossOriginIsolated
      );
    }
  }

  private async handleAgentReady(
    gen: number,
    agentPk: string,
    requireVisitorAuth: boolean,
    crossOriginIsolated: boolean
  ): Promise<void> {
    if (this.generation !== gen || this.destroyed || this.pc || this.pcInFlight) return;
    this.pcInFlight = true;
    try {
      if (agentPk) {
        this.joinedAgentPk = agentPk;
        const pkBytes = base64UrlDecode(agentPk);
        if (pkBytes.byteLength !== 32 || isSmallOrderEd25519PublicKey(pkBytes)) {
          throw new Error('Invalid agent_pk from signaling');
        }
        const preCheck = await verifyPinnedOrTofuKey(
          this.portalOrigin,
          this.nodeId,
          pkBytes,
          this.pinnedPkHash,
          { commitNew: false }
        );
        if (this.generation !== gen || this.destroyed) return;
        if (!preCheck.ok) {
          this.callbacks.onLog(
            `[Security] PRE-HANDSHAKE KEY MISMATCH (${preCheck.status}): expected=${preCheck.expectedHash} actual=${preCheck.actualHash}`
          );
          this.cancelSilentReconnect();
          this.teardownPeerConnection('Agent identity key mismatch');
          this.closeSignaling();
          this.callbacks.onKeyMismatch(preCheck, preCheck.status === 'pinned_mismatch');
          return;
        }
      }

      if (
        !this.everAuthenticated &&
        crossOriginIsolated &&
        this.callbacks.onCrossOriginIsolationRequired?.()
      ) {
        this.cancelSilentReconnect();
        this.closeSignaling();
        return;
      }

      if (requireVisitorAuth && !this.authClient.hasCachedCredentialsFor(agentPk)) {
        this.waitingForPasswordBeforePC = true;
        this.callbacks.onStatus('auth_required', 'Access secret required');
        this.callbacks.onAuthRequired(this.nodeId);
        return;
      }

      await this.startPeerConnection(gen);
    } catch (err) {
      if (this.generation !== gen || this.destroyed) return;
      const msg = err instanceof Error ? err.message : 'Failed to initialize peer connection';
      if (this.everAuthenticated) {
        this.scheduleSilentReconnect(msg);
      } else {
        this.closeSignaling();
        this.callbacks.onStatus('error', msg);
      }
    } finally {
      if (this.generation === gen) {
        this.pcInFlight = false;
      }
    }
  }

  async submitOwnerPassword(secret: string): Promise<void> {
    if (!secret) throw new Error('empty password');
    const gen = this.generation;
    const pkForSalt = this.joinedAgentPk || this.currentAgentPkB64;
    if (!pkForSalt) {
      throw new Error('Agent identity key not yet received');
    }
    await this.authClient.deriveOwnerCredentials(secret, pkForSalt);
    if (this.generation !== gen || this.destroyed) return;

    if (this.waitingForPasswordBeforePC) {
      this.waitingForPasswordBeforePC = false;
      if (this.signaling?.isOpen()) {
        await this.startPeerConnection(gen);
      } else {
        await this.connect();
      }
      return;
    }

    if (await this.authClient.tryResumePendingChallenge()) {
      return;
    }

    await this.connect();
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
    return this.authClient.requestCapabilityOp(payload);
  }

  /**
   * Clears the server-issued CookieResumeToken and silently reconnects so the Agent allocates
   * a fresh empty ProxyCookieJar (wiping HttpOnly and visible cookies alongside sandbox reset).
   */
  async resetCookieSessionAndReconnect(): Promise<void> {
    if (this.destroyed) return;
    this.authClient.clearCookieResumeToken();
    await this.connect();
  }

  destroy(): void {
    this.destroyed = true;
    this.generation++;
    this.cancelSilentReconnect();
    this.teardownPeerConnection('client destroyed');
    this.closeSignaling();
    this.authClient.destroy();
  }

  private cancelSilentReconnect(): void {
    if (this.silentReconnectTimer) {
      clearTimeout(this.silentReconnectTimer);
      this.silentReconnectTimer = null;
    }
  }

  private scheduleSilentReconnect(reason: string): void {
    if (this.destroyed || this.silentReconnectTimer) return;
    const jitter = Math.floor(Math.random() * 300);
    const delay = Math.min(this.silentReconnectBackoffMs + jitter, SILENT_RECONNECT_MAX_MS);
    this.silentReconnectBackoffMs = Math.min(this.silentReconnectBackoffMs * 2, SILENT_RECONNECT_MAX_MS);
    this.callbacks.onLog(`[Tunnel] Scheduling silent reconnect in ${delay}ms (${reason})`);
    this.callbacks.onDisconnected(reason, true);
    this.silentReconnectTimer = setTimeout(() => {
      this.silentReconnectTimer = null;
      if (this.destroyed) return;
      void this.connect(true);
    }, delay);
  }

  private teardownPeerConnection(reason: string): void {
    if (this.disconnectGraceTimer) {
      clearTimeout(this.disconnectGraceTimer);
      this.disconnectGraceTimer = null;
    }
    if (this.handshakeWatchdogTimer) {
      clearTimeout(this.handshakeWatchdogTimer);
      this.handshakeWatchdogTimer = null;
    }
    this.authClient.resetChannel(reason);
    if (this.mux) {
      this.mux.close();
      this.mux = null;
    }
    if (this.pc) {
      const pc = this.pc;
      this.pc = null;
      pc.onicecandidate = null;
      pc.onconnectionstatechange = null;
      try {
        pc.close();
      } catch {
        // ignore
      }
    }
    this.offerSent = false;
    this.answerReceived = false;
    this.pendingLocalCandidates = [];
    this.pendingRemoteCandidates = [];
    this.remoteDescApplied = false;
    this.localRelayCandidateGathered = false;
    this.remoteCandidatesReceived = 0;
    this.currentOfferDesc = null;
    this.currentAnswerDesc = null;
    this.currentVisitorNonce = '';
  }

  private async startPeerConnection(gen: number): Promise<void> {
    if (this.generation !== gen || this.destroyed || !this.signaling) return;
    this.teardownPeerConnection('new pc');
    if (!this.everAuthenticated) {
      this.callbacks.onStatus('connecting', 'Negotiating P2P WebRTC tunnel...');
    }

    const iceServers = buildIceServers(this.icePrefs);
    if (this.icePrefs.relayOnly && iceServers.length === 0) {
      const hasTurnCreds =
        this.icePrefs.turnUrl.trim().length > 0 &&
        this.icePrefs.turnUser.trim().length > 0 &&
        this.icePrefs.turnPass.trim().length > 0;
      const reason = hasTurnCreds
        ? 'TURN Relay Only requires a valid TURN URI in ICE Settings'
        : 'TURN Relay Only requires re-entering the TURN password in ICE Settings';
      this.callbacks.onLog(`[Tunnel] ${reason}`);
      this.cancelSilentReconnect();
      this.closeSignaling();
      this.callbacks.onStatus('error', reason);
      return;
    }
    if (this.icePrefs.turnUrl.trim() && (!this.icePrefs.turnUser.trim() || !this.icePrefs.turnPass.trim())) {
      this.callbacks.onLog(
        '[Tunnel] Saved TURN server is inactive until TURN credentials are re-entered in ICE Settings'
      );
    }
    const rtcConfig: RTCConfiguration = {
      iceServers,
      iceTransportPolicy: this.icePrefs.relayOnly ? 'relay' : 'all',
    };
    let pc: RTCPeerConnection;
    try {
      pc = new RTCPeerConnection(rtcConfig);
    } catch (err) {
      // Fail-Closed: never silently fall back to default STUN (especially when relayOnly === true).
      const detail = err instanceof Error && err.message ? err.message : String(err);
      const reason = `Failed to initialize WebRTC ICE/TURN configuration (${detail}) — check ICE Settings`;
      this.callbacks.onLog(`[Tunnel] ${reason}`);
      this.cancelSilentReconnect();
      this.closeSignaling();
      this.callbacks.onStatus('error', reason);
      return;
    }
    this.pc = pc;

    const watchdogMs = this.everAuthenticated
      ? RECONNECT_HANDSHAKE_TIMEOUT_MS
      : INITIAL_HANDSHAKE_TIMEOUT_MS;
    this.handshakeWatchdogTimer = setTimeout(() => {
      this.handshakeWatchdogTimer = null;
      if (this.generation !== gen || this.pc !== pc || this.destroyed) return;
      if (!this.authClient.isAuthenticated()) {
        if (this.everAuthenticated) {
          this.callbacks.onLog('[Tunnel] Reconnect handshake timed out — retrying silently');
          this.teardownPeerConnection('WebRTC reconnect handshake timed out');
          this.scheduleSilentReconnect('WebRTC reconnect handshake timed out');
        } else {
          const reason = formatHandshakeTimeoutReason({
            relayOnly: this.icePrefs.relayOnly,
            localRelayCandidateGathered: this.localRelayCandidateGathered,
            remoteCandidatesReceived: this.remoteCandidatesReceived,
            remoteDescApplied: this.remoteDescApplied,
          });
          this.callbacks.onLog(`[Tunnel] Initial ${reason}`);
          this.teardownPeerConnection(reason);
          this.closeSignaling();
          this.callbacks.onStatus('error', reason);
        }
      }
    }, watchdogMs);

    // Pre-negotiate 1 Control DC (id=0) + 12 unified HTTP/WS ordered data lanes (id=1..12).
    const ctrlDC = pc.createDataChannel(CONTROL_CHANNEL_LABEL, {
      negotiated: true,
      id: CONTROL_CHANNEL_ID,
      ordered: true,
    });
    ctrlDC.binaryType = 'arraybuffer';

    const laneDCs: RTCDataChannel[] = [];
    for (let i = 0; i < DEFAULT_POOL_SIZE; i++) {
      const dc = pc.createDataChannel(poolChannelLabel(i), {
        negotiated: true,
        id: poolChannelId(i),
        ordered: true,
      });
      dc.binaryType = 'arraybuffer';
      laneDCs.push(dc);
    }

    let muxStarted = false;
    ctrlDC.onopen = () => {
      if (this.generation !== gen || this.pc !== pc || muxStarted) return;
      muxStarted = true;
      const earlyControlFrames: Frame[] = [];
      let dtlsVerified = false;
      let authGen = -1;
      let controlChain: Promise<void> = Promise.resolve();

      const enqueueControlFrame = (frame: Frame) => {
        controlChain = controlChain
          .then(async () => {
            if (this.generation !== gen || this.pc !== pc) return;
            await this.authClient.handleControlFrame(authGen, frame);
          })
          .catch((err) => {
            if (this.generation !== gen || this.pc !== pc) return;
            const msg = err instanceof Error ? err.message : String(err);
            this.callbacks.onLog(`[Auth] Control frame handler error (recovered): ${msg}`);
          });
      };

      const mux = new PoolMux(laneDCs.length, {
        onControlFrame: (frame) => {
          if (this.generation !== gen || this.pc !== pc) return;
          if (!dtlsVerified) {
            if (earlyControlFrames.length < 32) {
              earlyControlFrames.push(frame);
            }
            return;
          }
          enqueueControlFrame(frame);
        },
        onGoAway: () => {
          if (this.generation !== gen || this.pc !== pc) return;
          this.callbacks.onLog('[Mux] Received GOAWAY — rebuilding tunnel silently');
          this.teardownPeerConnection('Agent requested tunnel rotation (GOAWAY)');
          this.scheduleSilentReconnect('Agent requested tunnel rotation (GOAWAY)');
        },
        onProtocolError: (err) => {
          if (this.generation !== gen || this.pc !== pc) return;
          this.callbacks.onLog(`[Mux] Protocol error: ${err.message}`);
          this.teardownPeerConnection(err.message);
          if (this.everAuthenticated) {
            this.scheduleSilentReconnect(err.message);
          } else {
            this.closeSignaling();
            this.callbacks.onStatus('error', err.message);
          }
        },
      });
      mux.attachControlDC(ctrlDC as unknown as DataChannelLike);
      for (let i = 0; i < laneDCs.length; i++) {
        mux.attachLaneDC(i, laneDCs[i] as unknown as DataChannelLike);
      }
      this.mux = mux;

      void (async () => {
        if (this.generation !== gen || this.pc !== pc || !this.currentAnswerDesc || !this.currentOfferDesc) {
          return;
        }
        const certOk = await verifyPeerDtlsCertificate(pc, this.currentAnswerDesc.fp);
        if (this.generation !== gen || this.pc !== pc || this.mux !== mux) return;
        if (!certOk) {
          const reason = 'Negotiated remote DTLS certificate does not match signed Agent fingerprint';
          this.callbacks.onLog(`[Security] BLOCKED: ${reason}`);
          this.cancelSilentReconnect();
          this.teardownPeerConnection(reason);
          this.closeSignaling();
          this.callbacks.onStatus('error', reason);
          return;
        }

        if (!this.everAuthenticated) {
          this.callbacks.onStatus('authenticating', 'Verifying in-DTLS channel authentication...');
        }

        mux.setMaxMessageSize(this.currentAnswerDesc.max_msg_size);
        const sctpMax = pc.sctp?.maxMessageSize;
        if (typeof sctpMax === 'number' && Number.isFinite(sctpMax) && sctpMax > 0) {
          mux.setMaxMessageSize(sctpMax);
        }

        authGen = this.authClient.beginChannel({
          mux,
          offerDesc: this.currentOfferDesc,
          answerDesc: this.currentAnswerDesc,
          visitorNonce: this.currentVisitorNonce,
          agentPkB64: this.currentAgentPkB64,
          verifiedPkHash: this.verifiedPkHash,
          verifiedKeyStatus: this.verifiedKeyStatus,
        });

        try {
          mux.sendControlFrame(
            FrameType.SETTINGS,
            textEncoder.encode(
              JSON.stringify({
                max_frame_payload: mux.chunkSize || DEFAULT_CHUNK_SIZE,
              })
            )
          );
        } catch {
          // ignore
        }

        while (earlyControlFrames.length > 0) {
          const batch = earlyControlFrames.splice(0);
          for (const early of batch) {
            if (this.generation !== gen || this.pc !== pc) return;
            await this.authClient.handleControlFrame(authGen, early);
          }
        }
        if (this.generation !== gen || this.pc !== pc) return;
        dtlsVerified = true;
      })();
    };

    ctrlDC.onclose = () => {
      if (this.generation !== gen || this.pc !== pc || this.destroyed) return;
      this.teardownPeerConnection('Control DataChannel closed');
      if (this.everAuthenticated) {
        this.scheduleSilentReconnect('Control DataChannel closed');
      } else {
        this.closeSignaling();
        this.callbacks.onDisconnected('Control DataChannel closed', false);
      }
    };

    pc.onicecandidate = (ev) => {
      if (this.generation !== gen || this.pc !== pc || !ev.candidate) return;
      if (/\btyp\s+relay\b/i.test(ev.candidate.candidate)) {
        this.localRelayCandidateGathered = true;
      }
      const item = {
        candidate: ev.candidate.candidate,
        sdpMid: ev.candidate.sdpMid,
        sdpMLineIndex: ev.candidate.sdpMLineIndex,
      };
      if (!this.offerSent) {
        if (this.pendingLocalCandidates.length < 64) {
          this.pendingLocalCandidates.push(item);
        }
        return;
      }
      if (!this.signaling?.isOpen()) return;
      try {
        this.signaling.sendCandidate(item.candidate, item.sdpMid, item.sdpMLineIndex);
      } catch {
        // ignore transient disconnect
      }
    };

    pc.onconnectionstatechange = () => {
      if (this.generation !== gen || this.pc !== pc || this.destroyed) return;
      const st = pc.connectionState;
      this.callbacks.onLog(`[WebRTC] connectionState=${st}`);
      if (st === 'connected') {
        if (this.disconnectGraceTimer) {
          clearTimeout(this.disconnectGraceTimer);
          this.disconnectGraceTimer = null;
        }
      } else if (st === 'disconnected') {
        if ((this.authClient.isAuthenticated() || this.everAuthenticated) && !this.disconnectGraceTimer) {
          this.disconnectGraceTimer = setTimeout(() => {
            this.disconnectGraceTimer = null;
            if (this.generation !== gen || this.pc !== pc || this.destroyed) return;
            if (pc.connectionState === 'disconnected') {
              this.teardownPeerConnection('WebRTC ICE disconnected');
              this.scheduleSilentReconnect('WebRTC ICE disconnected');
            }
          }, DISCONNECT_GRACE_MS);
        }
      } else if (st === 'failed' || st === 'closed') {
        this.teardownPeerConnection(`WebRTC ICE connection ${st}`);
        if (this.everAuthenticated) {
          this.scheduleSilentReconnect(`WebRTC ICE connection ${st}`);
        } else {
          this.closeSignaling();
          this.callbacks.onDisconnected(`WebRTC ICE connection ${st}`, false);
        }
      }
    };

    const offer = await pc.createOffer();
    if (this.generation !== gen || this.pc !== pc) return;
    await pc.setLocalDescription(offer);
    if (this.generation !== gen || this.pc !== pc) return;

    const sdp = pc.localDescription?.sdp || offer.sdp || '';
    const offerDesc = extractSessionDescriptor(sdp, 2);
    const visitorNonce = randomBase64Url(32);
    this.currentOfferDesc = offerDesc;
    this.currentVisitorNonce = visitorNonce;

    this.signaling.sendOffer({ desc: offerDesc, nonce: visitorNonce });
    this.offerSent = true;
    this.callbacks.onLog(`[WebRTC] Sent structured Offer (${DEFAULT_POOL_SIZE} V8 lanes + p2pctrl)`);

    for (const c of this.pendingLocalCandidates.splice(0)) {
      if (!this.signaling?.isOpen()) break;
      try {
        this.signaling.sendCandidate(c.candidate, c.sdpMid, c.sdpMLineIndex);
      } catch {
        break;
      }
    }
  }

  private async handleSignalingAnswer(gen: number, msg: SignalAnswerMsg): Promise<void> {
    if (this.generation !== gen || !this.pc || !this.currentOfferDesc) return;
    if (this.answerReceived) {
      this.callbacks.onLog('[WebRTC] Ignoring duplicate signaling answer');
      return;
    }
    this.answerReceived = true;
    const pc = this.pc;

    if (!validateSessionDescriptor(msg.desc, false)) {
      this.teardownPeerConnection('Invalid answer SessionDescriptor');
      this.closeSignaling();
      this.callbacks.onStatus('error', 'Invalid answer descriptor from Agent');
      return;
    }

    if (this.joinedAgentPk && msg.pk !== this.joinedAgentPk) {
      const reason = 'Answer public key does not match signaled Agent identity';
      this.callbacks.onLog(`[Security] BLOCKED: ${reason}`);
      this.cancelSilentReconnect();
      this.teardownPeerConnection(reason);
      this.closeSignaling();
      this.callbacks.onStatus('error', reason);
      return;
    }

    let pkBytes: Uint8Array;
    try {
      pkBytes = base64UrlDecode(msg.pk);
      const sigOk = await verifyAnswerTranscript(
        msg.pk,
        this.nodeId,
        this.currentVisitorNonce,
        this.currentOfferDesc,
        msg.desc,
        msg.sig
      );
      if (!sigOk) {
        throw new Error('Ed25519 answer signature verification failed');
      }
    } catch (err) {
      if (this.generation !== gen) return;
      const reason = err instanceof Error ? err.message : 'Ed25519 signature verification failed';
      this.callbacks.onLog(`[Security] BLOCKED: ${reason}`);
      this.cancelSilentReconnect();
      this.teardownPeerConnection(reason);
      this.closeSignaling();
      this.callbacks.onStatus('error', reason);
      return;
    }

    if (this.generation !== gen || this.pc !== pc) return;

    let keyRes: KeyVerifyResult;
    try {
      keyRes = await verifyPinnedOrTofuKey(
        this.portalOrigin,
        this.nodeId,
        pkBytes,
        this.pinnedPkHash,
        { commitNew: false }
      );
    } catch (err) {
      if (this.generation !== gen) return;
      const reason = err instanceof Error ? err.message : 'TOFU identity store error';
      this.cancelSilentReconnect();
      this.teardownPeerConnection(reason);
      this.closeSignaling();
      this.callbacks.onStatus('error', reason);
      return;
    }
    if (this.generation !== gen || this.pc !== pc) return;

    if (!keyRes.ok) {
      this.callbacks.onLog(
        `[Security] KEY MISMATCH (${keyRes.status}): expected=${keyRes.expectedHash} actual=${keyRes.actualHash}`
      );
      this.cancelSilentReconnect();
      this.teardownPeerConnection('Agent identity key mismatch');
      this.closeSignaling();
      this.callbacks.onKeyMismatch(keyRes, keyRes.status === 'pinned_mismatch');
      return;
    }

    this.verifiedPkHash = keyRes.actualHash;
    this.verifiedKeyStatus = keyRes.status;
    this.currentAgentPkB64 = msg.pk;
    this.currentAnswerDesc = msg.desc;

    try {
      const synthSdp = synthesizeSDP(msg.desc, false);
      await pc.setRemoteDescription({ type: 'answer', sdp: synthSdp });
      if (this.generation !== gen || this.pc !== pc) return;
      this.remoteDescApplied = true;

      for (const c of this.pendingRemoteCandidates.splice(0)) {
        await pc.addIceCandidate(c).catch(() => {});
      }
      this.callbacks.onLog(`[Security] Ed25519 Answer verified (${keyRes.status}: ${keyRes.actualHash})`);
    } catch (err) {
      if (this.generation !== gen) return;
      const reason = err instanceof Error ? err.message : 'setRemoteDescription failed';
      if (this.everAuthenticated) {
        this.scheduleSilentReconnect(reason);
      } else {
        this.closeSignaling();
        this.callbacks.onStatus('error', reason);
      }
    }
  }

  private async handleSignalingCandidate(gen: number, msg: SignalCandidateMsg): Promise<void> {
    if (this.generation !== gen || !this.pc) return;
    if (msg.candidate && msg.candidate.trim() !== '') {
      this.remoteCandidatesReceived++;
    }
    const init: RTCIceCandidateInit = {
      candidate: msg.candidate,
      sdpMid: msg.sdpMid || undefined,
      sdpMLineIndex: msg.sdpMLineIndex,
    };
    if (!this.remoteDescApplied) {
      if (this.pendingRemoteCandidates.length < 64) {
        this.pendingRemoteCandidates.push(init);
      }
      return;
    }
    await this.pc.addIceCandidate(init).catch(() => {});
  }
}
