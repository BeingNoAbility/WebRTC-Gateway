/**
 * Portal Short-Lived Signaling Client (Single Authoritative Embedded Go Signal)
 * - Connects strictly to same-origin `location.origin` ONLY during WebRTC negotiation.
 * - Immediately closed by PeerSession as soon as in-DTLS authentication succeeds
 *   (no long-lived signaling connection or competing reconnect loop).
 * - Exchanges structured `SessionDescriptor` Offer/Answer over WebSocket.
 */

import { isRecord } from '../../shared/ipc';
import { validateSessionDescriptor, type SessionDescriptor } from '../../shared/sdp';

export interface SignalJoinedMsg {
  nodeId: string;
  sessionId: string;
  online: boolean;
  requireVisitorAuth: boolean;
  crossOriginIsolated: boolean;
  agentPk: string;
}

export interface SignalPeerStatusMsg {
  nodeId: string;
  online: boolean;
  requireVisitorAuth: boolean;
  crossOriginIsolated: boolean;
  agentPk: string;
}

export interface SignalAnswerMsg {
  nodeId: string;
  sessionId: string;
  desc: SessionDescriptor;
  pk: string;
  sig: string;
}

export interface SignalCandidateMsg {
  nodeId: string;
  sessionId: string;
  candidate: string;
  sdpMid: string;
  sdpMLineIndex?: number;
}

export interface SignalErrorMsg {
  code: string;
  error: string;
}

export interface OfferPayload {
  desc: SessionDescriptor;
  nonce: string;
}

export interface SignalingClientCallbacks {
  onJoined?: (msg: SignalJoinedMsg) => void;
  onPeerStatus?: (msg: SignalPeerStatusMsg) => void;
  onAnswer?: (msg: SignalAnswerMsg) => void;
  onCandidate?: (msg: SignalCandidateMsg) => void;
  onError?: (msg: SignalErrorMsg) => void;
  onDisconnected?: () => void;
}

export class SignalingClient {
  private ws: WebSocket | null = null;
  private connectPromise: Promise<SignalJoinedMsg> | null = null;
  private cancelPendingConnect: ((err: Error) => void) | null = null;
  private closedManually = false;
  private joinedOnce = false;
  private sessionId = '';
  private online = false;
  private requireVisitorAuth = true;
  private crossOriginIsolated = false;
  private agentPk = '';
  private joinTimer: ReturnType<typeof setTimeout> | null = null;

  constructor(
    readonly nodeId: string,
    private readonly callbacks: SignalingClientCallbacks
  ) {}

  private clearJoinTimer(): void {
    if (this.joinTimer !== null) {
      clearTimeout(this.joinTimer);
      this.joinTimer = null;
    }
  }

  isOpen(): boolean {
    return this.ws !== null && this.ws.readyState === WebSocket.OPEN;
  }

  private buildWsUrl(): string {
    const u = new URL(location.origin);
    const proto = u.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${proto}//${u.host}/ws/client/${encodeURIComponent(this.nodeId)}`;
  }

  connect(): Promise<SignalJoinedMsg> {
    this.closedManually = false;
    if (this.ws && this.ws.readyState === WebSocket.OPEN && this.sessionId) {
      return Promise.resolve({
        nodeId: this.nodeId,
        sessionId: this.sessionId,
        online: this.online,
        requireVisitorAuth: this.requireVisitorAuth,
        crossOriginIsolated: this.crossOriginIsolated,
        agentPk: this.agentPk,
      });
    }
    if (this.connectPromise) {
      return this.connectPromise;
    }

    this.connectPromise = new Promise<SignalJoinedMsg>((resolve, reject) => {
      let settled = false;
      if (this.ws) {
        const prev = this.ws;
        this.ws = null;
        prev.onopen = null;
        prev.onmessage = null;
        prev.onerror = null;
        prev.onclose = null;
        try {
          prev.close(1000, 'superseded');
        } catch {
          // ignore
        }
      }
      const ws = new WebSocket(this.buildWsUrl());
      this.ws = ws;
      this.joinedOnce = false;

      const failConnect = (err: Error) => {
        if (!settled) {
          settled = true;
          this.connectPromise = null;
          this.cancelPendingConnect = null;
          reject(err);
        }
      };
      this.cancelPendingConnect = failConnect;

      this.clearJoinTimer();
      const timer = setTimeout(() => {
        if (this.joinTimer === timer) {
          this.joinTimer = null;
        }
        if (this.ws !== ws || settled) return;
        try {
          ws.close();
        } catch {
          // ignore
        }
        failConnect(new Error('Signaling join timeout'));
      }, 10_000);
      this.joinTimer = timer;

      ws.onmessage = (ev: MessageEvent) => {
        if (this.ws !== ws || typeof ev.data !== 'string') return;
        this.handleIncomingMessage(ev.data, (msg) => {
          if (!settled) {
            settled = true;
            this.connectPromise = null;
            this.cancelPendingConnect = null;
            resolve(msg);
          }
        });
      };

      ws.onerror = () => {
        if (this.ws !== ws) return;
        this.clearJoinTimer();
        failConnect(new Error('Signaling WebSocket connection failed'));
      };

      ws.onclose = () => {
        if (this.ws !== ws) return;
        const wasJoined = this.joinedOnce;
        this.joinedOnce = false;
        this.clearJoinTimer();
        this.ws = null;
        this.sessionId = '';
        failConnect(new Error('Signaling WebSocket closed before join'));

        if (!this.closedManually && wasJoined) {
          this.callbacks.onDisconnected?.();
        }
      };
    });

    return this.connectPromise;
  }

  sendOffer(offer: OfferPayload): void {
    this.sendRaw({
      type: 'offer',
      desc: offer.desc,
      nonce: offer.nonce,
    });
  }

  sendCandidate(candidate: string, sdpMid: string | null, sdpMLineIndex: number | null): void {
    const payload: Record<string, unknown> = {
      type: 'candidate',
      candidate,
      sdp_mid: sdpMid ?? '',
    };
    if (sdpMLineIndex !== null) {
      payload.sdp_mline_index = sdpMLineIndex;
    }
    this.sendRaw(payload);
  }

  private sendRaw(obj: Record<string, unknown>): void {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      throw new Error('Signaling WebSocket is not open');
    }
    this.ws.send(JSON.stringify(obj));
  }

  private handleIncomingMessage(raw: string, onJoinSettled: (msg: SignalJoinedMsg) => void): void {
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch {
      return;
    }
    if (!isRecord(parsed) || typeof parsed.type !== 'string') return;

    switch (parsed.type) {
      case 'joined':
        this.handleJoinedMessage(parsed, onJoinSettled);
        break;
      case 'peer_status':
        this.handlePeerStatusMessage(parsed);
        break;
      case 'answer':
        this.handleAnswerMessage(parsed);
        break;
      case 'candidate':
        this.handleCandidateMessage(parsed);
        break;
      case 'error':
        this.handleErrorMessage(parsed);
        break;
    }
  }

  private handleJoinedMessage(
    parsed: Record<string, unknown>,
    onJoinSettled: (msg: SignalJoinedMsg) => void
  ): void {
    const msg: SignalJoinedMsg = {
      nodeId: typeof parsed.node_id === 'string' ? parsed.node_id : this.nodeId,
      sessionId: typeof parsed.session_id === 'string' ? parsed.session_id : '',
      online: Boolean(parsed.online),
      requireVisitorAuth: Boolean(parsed.require_visitor_auth),
      crossOriginIsolated: Boolean(parsed.cross_origin_isolated),
      agentPk: typeof parsed.agent_pk === 'string' ? parsed.agent_pk : '',
    };
    this.sessionId = msg.sessionId;
    this.joinedOnce = true;
    this.online = msg.online;
    this.requireVisitorAuth = msg.requireVisitorAuth;
    this.crossOriginIsolated = msg.crossOriginIsolated;
    this.agentPk = msg.agentPk;
    this.clearJoinTimer();
    onJoinSettled(msg);
    this.callbacks.onJoined?.(msg);
  }

  private handlePeerStatusMessage(parsed: Record<string, unknown>): void {
    const msg: SignalPeerStatusMsg = {
      nodeId: typeof parsed.node_id === 'string' ? parsed.node_id : this.nodeId,
      online: Boolean(parsed.online),
      requireVisitorAuth: Boolean(parsed.require_visitor_auth),
      crossOriginIsolated: Boolean(parsed.cross_origin_isolated),
      agentPk: typeof parsed.agent_pk === 'string' ? parsed.agent_pk : '',
    };
    this.online = msg.online;
    this.requireVisitorAuth = msg.requireVisitorAuth;
    this.crossOriginIsolated = msg.crossOriginIsolated;
    if (msg.agentPk) this.agentPk = msg.agentPk;
    this.callbacks.onPeerStatus?.(msg);
  }

  private handleAnswerMessage(parsed: Record<string, unknown>): void {
    if (
      validateSessionDescriptor(parsed.desc, false) &&
      typeof parsed.pk === 'string' &&
      typeof parsed.sig === 'string'
    ) {
      this.callbacks.onAnswer?.({
        nodeId: typeof parsed.node_id === 'string' ? parsed.node_id : this.nodeId,
        sessionId: typeof parsed.session_id === 'string' ? parsed.session_id : this.sessionId,
        desc: parsed.desc,
        pk: parsed.pk,
        sig: parsed.sig,
      });
    }
  }

  private handleCandidateMessage(parsed: Record<string, unknown>): void {
    if (typeof parsed.candidate === 'string') {
      this.callbacks.onCandidate?.({
        nodeId: typeof parsed.node_id === 'string' ? parsed.node_id : this.nodeId,
        sessionId: typeof parsed.session_id === 'string' ? parsed.session_id : this.sessionId,
        candidate: parsed.candidate,
        sdpMid: typeof parsed.sdp_mid === 'string' ? parsed.sdp_mid : '',
        sdpMLineIndex:
          typeof parsed.sdp_mline_index === 'number' ? parsed.sdp_mline_index : undefined,
      });
    }
  }

  private handleErrorMessage(parsed: Record<string, unknown>): void {
    this.callbacks.onError?.({
      code: typeof parsed.code === 'string' ? parsed.code : 'SIGNAL_ERROR',
      error: typeof parsed.error === 'string' ? parsed.error : 'Signaling error',
    });
  }

  close(): void {
    this.closedManually = true;
    this.joinedOnce = false;
    this.clearJoinTimer();
    const cancel = this.cancelPendingConnect;
    this.cancelPendingConnect = null;
    this.connectPromise = null;
    if (this.ws) {
      const ws = this.ws;
      this.ws = null;
      ws.onopen = null;
      ws.onmessage = null;
      ws.onerror = null;
      ws.onclose = null;
      try {
        ws.close(1000, 'client closed');
      } catch {
        // ignore
      }
    }
    cancel?.(new Error('Signaling client closed'));
  }
}
