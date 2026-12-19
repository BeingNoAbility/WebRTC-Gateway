/**
 * Service Worker Shared Tunnel Execution & Dead-Bridge Recovery Helper.
 * Consolidates outbound cookie-batch preparation, `REQ_ACK`-gated mutation commit/broadcast,
 * `executeTunnelRequest`, `DeadBridgePortError` per-tab recovery, and `event.waitUntil(done)`
 * lifecycle across both `handleFetchEvent` and `handleDownloadRequest`.
 */

import type { HeaderField } from '../protocol/tlv';
import type { ClientCookieMutation } from '../shared/ipc';
import { broadcastClientCookieDeltas } from './cookie_sync';
import { buildSwEvictedResponse } from './gateway_pages';
import type { SessionRegistry, TabSession } from './session_registry';
import {
  DeadBridgePortError,
  executeTunnelRequest,
  type TunnelResponseHead,
} from './stream_bridge';
import type { UploadProgressSink } from './upload_progress';

/**
 * Shared DeadBridgePortError recovery helper for both `/__p2p_gw__/download` and normal
 * `handleFetchEvent` requests. Notifies only live clients snapshotted from THIS tab before
 * eviction (never touching healthy sibling Tier 2 tabs), ensures Workers/srcdoc callers also
 * wake their owning window client, and unconditionally returns auto-recovering eviction HTML
 * for navigations even when `event.clientId === ''` (reload / `/enter`).
 */
export async function recoverFromDeadBridgePort(
  swScope: ServiceWorkerGlobalScope,
  registry: SessionRegistry,
  sessionClientIds: string[],
  callerClientId: string,
  isNavigate: boolean
): Promise<Response> {
  const candidateIds = new Set<string>(sessionClientIds);
  if (callerClientId) candidateIds.add(callerClientId);

  let notifiedWindow = false;
  for (const cid of candidateIds) {
    const c = await registry.isLiveNestedAppClient(swScope, cid);
    if (!c) continue;
    const isTopAppWindow =
      c.type === 'window' && c.url !== 'about:srcdoc' && c.url !== 'about:blank';
    if (isTopAppWindow || cid === callerClientId) {
      try {
        c.postMessage({ type: 'P2P_SW_EVICTED' });
        if (isTopAppWindow) notifiedWindow = true;
      } catch {
        // ignore
      }
    }
  }
  if (!notifiedWindow && registry.getActiveSessionCount() === 0) {
    const liveWin = await registry.findAnyLiveNestedAppClient(swScope);
    if (liveWin) {
      try {
        liveWin.postMessage({ type: 'P2P_SW_EVICTED' });
      } catch {
        // ignore
      }
    }
  }
  return buildSwEvictedResponse(isNavigate, registry.getAllowedPortalOrigins());
}

export interface ExecuteAuthorizedTunnelFetchParams {
  swScope: ServiceWorkerGlobalScope;
  registry: SessionRegistry;
  session: TabSession;
  event: FetchEvent;
  target: string;
  reqHeaders: HeaderField[];
  fetchCtx: number;
  sameOriginClient: boolean;
  credentialsOmit: boolean;
  inlineMutations: ClientCookieMutation[];
  inlineMutationSeq: number;
  deadPortIsNavigate: boolean;
  uploadProgressSink?: UploadProgressSink;
  onBeforeError?: (session: TabSession, err: unknown) => void;
  onTunnelError: (err: unknown, session: TabSession) => Response;
}

export type ExecuteAuthorizedTunnelFetchResult =
  | { ok: true; session: TabSession; response: TunnelResponseHead }
  | { ok: false; response: Response };

export async function executeAuthorizedTunnelFetch(
  params: ExecuteAuthorizedTunnelFetchParams
): Promise<ExecuteAuthorizedTunnelFetchResult> {
  const {
    swScope,
    registry,
    session,
    event,
    target,
    reqHeaders,
    fetchCtx,
    sameOriginClient,
    credentialsOmit,
    inlineMutations,
    inlineMutationSeq,
    deadPortIsNavigate,
    uploadProgressSink,
    onBeforeError,
    onTunnelError,
  } = params;

  // Snapshot this tab's bound clients BEFORE executeTunnelRequest may evict a dead bridgePort,
  // preventing Tier 2 cross-tab eviction signals from ever hitting healthy sibling tabs (P2-3).
  const sessionClientIds = Array.from(
    new Set([session.rootClientId, ...session.clientIds].filter(Boolean))
  );

  const cookieBatch =
    sameOriginClient && !credentialsOmit
      ? session.cookieMirror.prepareOutboundBatch(inlineMutations)
      : null;
  const combinedMutations = cookieBatch ? cookieBatch.mutations : [];

  // P1-9 (G22): Commit mutations strictly on REQ_ACK or RESP_START, never on synthetic 503 RESP_ERROR.
  const commitMutationsOnAck = () => {
    if (!cookieBatch) return;
    const inlineDeltas = cookieBatch.commit({
      clientId: event.clientId,
      seq: inlineMutationSeq,
    });
    if (inlineDeltas.length > 0) {
      event.waitUntil(
        broadcastClientCookieDeltas(swScope, session, event.clientId, inlineDeltas).catch(() => {})
      );
    }
  };

  try {
    const res = await executeTunnelRequest(
      swScope,
      registry,
      session,
      event.request,
      target,
      reqHeaders,
      fetchCtx,
      combinedMutations,
      commitMutationsOnAck,
      uploadProgressSink
    );
    event.waitUntil(res.response.done);
    return { ok: true, session: res.session, response: res.response };
  } catch (err) {
    onBeforeError?.(session, err);
    if (err instanceof DeadBridgePortError) {
      const evictedResp = await recoverFromDeadBridgePort(
        swScope,
        registry,
        sessionClientIds,
        event.clientId,
        deadPortIsNavigate
      );
      return { ok: false, response: evictedResp };
    }
    return { ok: false, response: onTunnelError(err, session) };
  }
}
