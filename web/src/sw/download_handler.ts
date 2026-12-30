/**
 * Service Worker Streaming `<a download>` Route Handler (`/__p2p_gw__/download`).
 * Enforces single-use 128-bit download tokens bound to `(tabId, target)`, follows bounded
 * same-origin 3xx redirects Fail-Closed, and streams O(1) memory directly into the browser
 * download manager via the shared `executeAuthorizedTunnelFetch` helper.
 */

import { RespFlag, type HeaderField } from '../protocol/tlv';
import { extractRawSearch } from '../shared/url_rewrite';
import { syncCookieDeltasToClients } from './cookie_sync';
import { pipeThroughBoundedDecompression } from './decompress_pipeline';
import { collectRequestHeaders } from './request_headers';
import {
  applyCoiIframeHeaders,
  buildDownloadContentDisposition,
  buildSafeResponseHeaders,
  decodeUtf8ByteString,
  resolveEffectiveContentDisposition,
  standardStatusText,
} from './response_headers';
import { sanitizeGatewaySubTarget, type SessionRegistry, type TabSession } from './session_registry';
import type { TunnelResponseHead } from './stream_bridge';
import { executeAuthorizedTunnelFetch } from './tunnel_exec';

export const GATEWAY_DOWNLOAD_PATH = '/__p2p_gw__/download';

/**
 * Resolves a 3xx `Location` header from `/__p2p_gw__/download` against `(currentTarget, swOrigin)`
 * so same-origin absolute URLs and directory-relative redirects (`../final.zip`) work cleanly
 * while rejecting cross-origin, credentialed, gateway-internal, non-HTTP(S), backslash, and
 * control-character targets Fail-Closed.
 */
export function resolveSameOriginDownloadRedirect(
  rawLocation: string,
  currentTarget: string,
  swOrigin: string
): string | null {
  if (!rawLocation || typeof rawLocation !== 'string') return null;
  const cleaned = decodeUtf8ByteString(rawLocation).trim();
  if (!cleaned) return null;
  for (let i = 0; i < cleaned.length; i++) {
    const c = cleaned.charCodeAt(i);
    if (c < 0x20 || c === 0x7f || c === 0x5c) {
      return null;
    }
  }
  try {
    const base = new URL(currentTarget || '/', swOrigin);
    const parsed = new URL(cleaned, base);
    if (
      (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
      parsed.origin !== swOrigin ||
      parsed.username ||
      parsed.password
    ) {
      return null;
    }
    return sanitizeGatewaySubTarget(`${parsed.pathname}${extractRawSearch(parsed)}`);
  } catch {
    return null;
  }
}

function plainTextDownloadResponse(status: number, body: string): Response {
  return new Response(body, {
    status,
    headers: { 'content-type': 'text/plain; charset=utf-8', 'cache-control': 'no-store' },
  });
}

function withOptionalCoiRecord(
  headers: Record<string, string>,
  portalCrossOriginIsolated?: boolean
): Record<string, string> {
  if (portalCrossOriginIsolated) {
    headers['cross-origin-resource-policy'] = 'cross-origin';
    headers['cross-origin-embedder-policy'] = 'require-corp';
  }
  return headers;
}

function isDownloadRedirectStatus(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

function handleDownloadRedirectResponse(
  registry: SessionRegistry,
  activeSession: TabSession,
  tunnelResp: TunnelResponseHead,
  target: string,
  filename: string,
  redirectsLeft: number,
  swOrigin: string
): Response {
  let locField: HeaderField | undefined;
  for (const h of tunnelResp.headers) {
    if (h.name.toLowerCase() === 'location') {
      locField = h;
    }
  }
  tunnelResp.cancel();
  if (!locField) {
    return plainTextDownloadResponse(502, 'Upstream redirect missing Location header');
  }
  const nextTarget = resolveSameOriginDownloadRedirect(locField.value, target, swOrigin);
  if (!nextTarget) {
    return plainTextDownloadResponse(403, 'Forbidden: cross-origin download redirect blocked');
  }
  if (redirectsLeft <= 0) {
    return plainTextDownloadResponse(502, 'Too many download redirects');
  }
  const nextToken = registry.registerDownloadToken(
    activeSession.tabId,
    nextTarget,
    filename,
    redirectsLeft - 1
  );
  if (!nextToken) {
    return plainTextDownloadResponse(403, 'Forbidden: download session unavailable');
  }
  return new Response(null, {
    status: 302,
    headers: withOptionalCoiRecord(
      {
        location: `${GATEWAY_DOWNLOAD_PATH}?token=${encodeURIComponent(nextToken)}`,
        'cache-control': 'no-store',
      },
      activeSession.meta.portalCrossOriginIsolated
    ),
  });
}

function handleNon2xxDownloadResponse(
  registry: SessionRegistry,
  activeSession: TabSession,
  event: FetchEvent,
  status: number
): Response {
  // P1-2: Never render unpatched upstream active HTML inside `/__p2p_gw__/download` on non-2xx!
  // Doing so would expose raw `navigator.serviceWorker` & real browser cookies in the hidden iframe,
  // or strand `appFrame` under `frame-src 'none'` fallback (`location.assign`).
  if (event.clientId && registry.isBoundClient(event.clientId)) {
    // Same-frame fallback under upstream `frame-src 'none'`: 204 preserves current appFrame document intact.
    return new Response(null, {
      status: 204,
      headers: withOptionalCoiRecord(
        { 'cache-control': 'no-store' },
        activeSession.meta.portalCrossOriginIsolated
      ),
    });
  }
  return new Response(`Download failed (HTTP ${status})`, {
    status,
    headers: withOptionalCoiRecord(
      {
        'content-type': 'text/plain; charset=utf-8',
        'cache-control': 'no-store',
        'content-security-policy': `sandbox; frame-ancestors 'self' ${activeSession.portalOrigin}`,
      },
      activeSession.meta.portalCrossOriginIsolated
    ),
  });
}

function build2xxDownloadResponse(
  activeSession: TabSession,
  tunnelResp: TunnelResponseHead,
  filename: string,
  target: string,
  swOrigin: string
): Response {
  const status = tunnelResp.status;
  const isNullBody = status === 204 || status === 205 || status === 304;
  const decompressGzip = (tunnelResp.respFlags & RespFlag.DECOMPRESS_GZIP) !== 0;
  const cdValues: string[] = [];
  let hasUpstreamCE = false;
  for (const f of tunnelResp.headers) {
    const lk = f.name.toLowerCase();
    if (lk === 'content-disposition') {
      cdValues.push(f.value);
    } else if (lk === 'content-encoding') {
      hasUpstreamCE = true;
    }
  }
  const upstreamCD = resolveEffectiveContentDisposition(cdValues) ?? '';

  const { headers } = buildSafeResponseHeaders(tunnelResp.headers, {
    stripContentLength: decompressGzip && hasUpstreamCE,
    stripContentEncoding: decompressGzip,
    stripEtag: false,
    frameAncestorsOrigin: activeSession.portalOrigin,
    originAgentCluster: Boolean(activeSession.meta.sameSiteMode),
    swOrigin,
    backendOrigin: activeSession.meta.backendOrigin,
  });

  headers.set('content-disposition', buildDownloadContentDisposition(upstreamCD, filename, target));
  if (activeSession.meta.portalCrossOriginIsolated) {
    applyCoiIframeHeaders(headers);
  }

  const statusText = standardStatusText(status);
  if (isNullBody || !tunnelResp.bodyStream) {
    if (isNullBody && tunnelResp.bodyStream) {
      tunnelResp.cancel();
    }
    return new Response(null, { status, statusText, headers });
  }

  let body: ReadableStream<Uint8Array> = tunnelResp.bodyStream;
  if (decompressGzip) {
    body = pipeThroughBoundedDecompression(body, 'gzip');
  }
  return new Response(body, { status, statusText, headers });
}

/**
 * Serves streaming `<a download>` downloads via `/__p2p_gw__/download?token=<128-bit-nonce>`.
 * Prevents Chromium's `<a download>` SW-bypass from leaking download paths to the signaling
 * server, enforces strictly single-use tokens bound to `(tabId, target)`, streams O(1) memory
 * straight into the browser download manager, and follows bounded same-origin 3xx redirects.
 */
export async function handleDownloadRequest(
  swScope: ServiceWorkerGlobalScope,
  registry: SessionRegistry,
  event: FetchEvent
): Promise<Response> {
  const req = event.request;
  const reqUrl = new URL(req.url);
  if (
    req.method.toUpperCase() !== 'GET' ||
    req.mode !== 'navigate' ||
    req.destination !== 'iframe'
  ) {
    return plainTextDownloadResponse(403, 'Forbidden: download requires iframe GET navigation');
  }

  const token = reqUrl.searchParams.get('token') || '';
  const consumed = registry.consumeDownloadToken(token);
  if (!consumed) {
    return plainTextDownloadResponse(403, 'Forbidden: invalid or expired download token');
  }

  const { session, target, filename, redirectsLeft } = consumed;
  const {
    headers: reqHeaders,
    inlineMutations,
    inlineMutationSeq,
    fetchCtx,
    credentialsOmit,
  } = collectRequestHeaders(
    req,
    swScope.location.origin,
    [],
    true,
    undefined,
    true,
    session.meta.backendOrigin
  );

  const exec = await executeAuthorizedTunnelFetch({
    swScope,
    registry,
    session,
    event,
    target,
    reqHeaders,
    fetchCtx,
    sameOriginClient: true,
    credentialsOmit,
    inlineMutations,
    inlineMutationSeq,
    deadPortIsNavigate: false,
    onTunnelError: (err) =>
      plainTextDownloadResponse(502, err instanceof Error ? err.message : 'Tunnel download failed'),
  });
  if (!exec.ok) {
    return exec.response;
  }

  const activeSession = exec.session;
  const tunnelResp = exec.response;

  try {
    const status = tunnelResp.status;
    if (status < 200 || status > 599) {
      tunnelResp.cancel();
      return plainTextDownloadResponse(502, `Invalid upstream HTTP status: ${status}`);
    }

    const deltas = credentialsOmit ? [] : tunnelResp.cookieDeltas;
    if (deltas.length > 0) {
      activeSession.cookieMirror.applyDeltas(deltas);
      await syncCookieDeltasToClients(
        swScope,
        '',
        activeSession.clientIds,
        deltas,
        event.resultingClientId
      );
    }

    if (isDownloadRedirectStatus(status)) {
      return handleDownloadRedirectResponse(
        registry,
        activeSession,
        tunnelResp,
        target,
        filename,
        redirectsLeft,
        swScope.location.origin
      );
    }

    if (status < 200 || status >= 300) {
      tunnelResp.cancel();
      return handleNon2xxDownloadResponse(registry, activeSession, event, status);
    }

    return build2xxDownloadResponse(
      activeSession,
      tunnelResp,
      filename,
      target,
      swScope.location.origin
    );
  } catch (err) {
    tunnelResp.cancel();
    const msg = err instanceof Error ? err.message : 'Failed to build gateway download response';
    return plainTextDownloadResponse(502, `Gateway download error: ${msg}`);
  }
}
