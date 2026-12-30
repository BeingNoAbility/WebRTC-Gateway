/**
 * Service Worker Request Header Collection, Fetch Metadata / Origin / UA / Accept-Language
 * Synthesis, WebDAV Destination Rewriting, and Worker Query-Marker Stripping.
 */

import { FetchCtxFlag, type HeaderField } from '../protocol/tlv';
import { buildAcceptLanguageHeader, buildUserAgentHeader } from '../shared/accept_language';
import { GATEWAY_INTERNAL_HEADERS } from '../shared/http_headers';
import type { ClientCookieMutation } from '../shared/ipc';
import {
  BODY_LENGTH_HEADER,
  UPLOAD_PROGRESS_HEADER,
  isValidUploadId,
  parseBodyLengthHeader,
} from '../shared/upload_progress';
import { rewriteSameOriginDestinationHeader } from '../shared/url_rewrite';
import { decodeClientMutationsHeader } from './cookie_sync';
import { decodeUtf8ByteString } from './response_headers';

const VALID_SEC_FETCH_MODES = new Set([
  'cors',
  'navigate',
  'no-cors',
  'same-origin',
  'websocket',
]);

const VALID_SEC_FETCH_DESTS = new Set([
  'audio',
  'audioworklet',
  'document',
  'embed',
  'empty',
  'font',
  'frame',
  'iframe',
  'image',
  'manifest',
  'object',
  'paintworklet',
  'report',
  'script',
  'serviceworker',
  'sharedworker',
  'style',
  'track',
  'video',
  'worker',
  'xslt',
]);

/**
 * Strips the WebKit-only concurrent identical-URL Worker dedupe query segment (`__p2p_gw_wk=<n>`)
 * directly on raw query segments without re-encoding or mangling sibling parameters (`+`, `%2F`, UTF-8).
 */
export function stripGatewayWorkerDedupeParam(rawSearch: string): string {
  if (!rawSearch || rawSearch.charCodeAt(0) !== 0x3f /* '?' */) return rawSearch;
  const body = rawSearch.slice(1);
  if (!body || !body.includes('__p2p_gw_wk=')) return rawSearch;
  const parts = body.split('&');
  let changed = false;
  const kept: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    if (/^__p2p_gw_wk=\d+$/.test(parts[i])) {
      changed = true;
      continue;
    }
    kept.push(parts[i]);
  }
  if (!changed) return rawSearch;
  return kept.length > 0 ? `?${kept.join('&')}` : '';
}

/**
 * Strips the nested-Worker ES module marker query segment (`__p2p_gw_esm=1`) directly on raw
 * query segments without re-encoding or mangling sibling parameters (`+`, `%2F`, UTF-8).
 * Called strictly when `req.destination === 'worker'`.
 */
export function stripGatewayNestedEsmParam(rawSearch: string): {
  search: string;
  hasNestedEsmMarker: boolean;
} {
  if (!rawSearch || rawSearch.charCodeAt(0) !== 0x3f /* '?' */) {
    return { search: rawSearch, hasNestedEsmMarker: false };
  }
  const body = rawSearch.slice(1);
  if (!body || !body.includes('__p2p_gw_esm=')) {
    return { search: rawSearch, hasNestedEsmMarker: false };
  }
  const parts = body.split('&');
  let found = false;
  const kept: string[] = [];
  for (let i = 0; i < parts.length; i++) {
    if (parts[i] === '__p2p_gw_esm=1') {
      found = true;
      continue;
    }
    kept.push(parts[i]);
  }
  if (!found) {
    return { search: rawSearch, hasNestedEsmMarker: false };
  }
  return {
    search: kept.length > 0 ? `?${kept.join('&')}` : '',
    hasNestedEsmMarker: true,
  };
}

interface PresentRequestHeaders {
  referer: boolean;
  origin: boolean;
  acceptLanguage: boolean;
  userAgent: boolean;
  contentLength: boolean;
  secFetchSite: boolean;
  secFetchMode: boolean;
  secFetchDest: boolean;
}

function appendSynthesizedFetchMetadataHeaders(
  out: HeaderField[],
  request: Request,
  present: PresentRequestHeaders,
  opts: {
    swOrigin: string;
    sameOriginClient: boolean;
    isBodylessMethod: boolean;
    isRootNavigation: boolean;
  }
): void {
  // Synthesize W3C Fetch Metadata headers & same-origin Origin header (omitted from
  // FetchEvent.request.headers per Fetch §4.5 because browsers attach them at the post-SW HTTP
  // network layer). Never spoof `same-origin` or `Origin` when `sameOriginClient` is false,
  // and never overwrite an explicit `Origin` (including opaque `Origin: null`).
  if (!present.origin && opts.sameOriginClient && !opts.isBodylessMethod && opts.swOrigin) {
    out.push({ name: 'origin', value: opts.swOrigin });
  }
  if (!present.secFetchSite) {
    out.push({
      name: 'sec-fetch-site',
      value: opts.sameOriginClient ? 'same-origin' : 'cross-site',
    });
  }
  const reqMode = (request.mode || '').toLowerCase();
  if (!present.secFetchMode && VALID_SEC_FETCH_MODES.has(reqMode)) {
    out.push({ name: 'sec-fetch-mode', value: reqMode });
  }
  if (!present.secFetchDest) {
    const rawDest = (request.destination || '').toLowerCase();
    const mappedDest =
      rawDest === '' ? 'empty' : opts.isRootNavigation && rawDest === 'iframe' ? 'document' : rawDest;
    if (VALID_SEC_FETCH_DESTS.has(mappedDest)) {
      out.push({ name: 'sec-fetch-dest', value: mappedDest });
    }
  }
}

function appendSynthesizedClientHeaders(
  out: HeaderField[],
  request: Request,
  present: PresentRequestHeaders,
  opts: {
    swOrigin: string;
    sameOriginClient: boolean;
    defaultAcceptLanguage?: string;
    defaultUserAgent?: string;
  }
): void {
  if (!present.acceptLanguage) {
    const acceptLang =
      opts.defaultAcceptLanguage !== undefined
        ? opts.defaultAcceptLanguage
        : buildAcceptLanguageHeader();
    if (acceptLang) {
      out.push({ name: 'accept-language', value: acceptLang });
    }
  }
  if (!present.userAgent) {
    const ua =
      opts.defaultUserAgent !== undefined
        ? buildUserAgentHeader(opts.defaultUserAgent)
        : buildUserAgentHeader();
    if (ua) {
      out.push({ name: 'user-agent', value: ua });
    }
  }
  if (opts.sameOriginClient && !present.referer && request.referrer && request.referrer !== 'about:client') {
    try {
      if (new URL(request.referrer).origin === opts.swOrigin) {
        out.push({ name: 'referer', value: request.referrer });
      }
    } catch {
      // ignore invalid referrer
    }
  }
}

function computeFetchCtxFlags(sameOriginClient: boolean, credentialsOmit: boolean): number {
  let fetchCtx = 0;
  if (sameOriginClient) fetchCtx |= FetchCtxFlag.SAME_ORIGIN_CLIENT;
  if (typeof DecompressionStream === 'function') fetchCtx |= FetchCtxFlag.CLIENT_DECOMPRESS_GZIP;
  if (credentialsOmit) fetchCtx |= FetchCtxFlag.CREDENTIALS_OMIT;
  return fetchCtx;
}

export function collectRequestHeaders(
  request: Request,
  swOrigin: string,
  extraMutations: ClientCookieMutation[],
  sameOriginClient: boolean,
  defaultAcceptLanguage?: string,
  isRootNavigation = false,
  backendOrigin = '',
  defaultUserAgent?: string
): {
  headers: HeaderField[];
  inlineMutations: ClientCookieMutation[];
  inlineMutationSeq: number;
  combinedMutations: ClientCookieMutation[];
  fetchCtx: number;
  credentialsOmit: boolean;
  uploadProgressId: string;
  declaredUploadTotal: number;
} {
  const credentialsOmit = request.credentials === 'omit';
  const method = (request.method || 'GET').toUpperCase();
  const isBodylessMethod = method === 'GET' || method === 'HEAD';
  const out: HeaderField[] = [];
  const present: PresentRequestHeaders = {
    referer: false,
    origin: false,
    acceptLanguage: false,
    userAgent: false,
    contentLength: false,
    secFetchSite: false,
    secFetchMode: false,
    secFetchDest: false,
  };
  let inlineMutations: ClientCookieMutation[] = [];
  let inlineMutationSeq = 0;
  let uploadProgressId = '';
  let declaredUploadTotal = 0;
  let hintedBodyLength: number | null = null;

  request.headers.forEach((value, name) => {
    const lower = name.toLowerCase();
    if (lower === GATEWAY_INTERNAL_HEADERS.TAB_ID) return;
    if (lower === UPLOAD_PROGRESS_HEADER) {
      if (sameOriginClient && isValidUploadId(value.trim())) {
        uploadProgressId = value.trim();
      }
      return;
    }
    if (lower === BODY_LENGTH_HEADER) {
      if (sameOriginClient && !isBodylessMethod) {
        hintedBodyLength = parseBodyLengthHeader(value);
      }
      return;
    }
    if (lower === GATEWAY_INTERNAL_HEADERS.COOKIE_SEQ) {
      const n = Number.parseInt(value, 10);
      if (Number.isFinite(n) && n > 0) inlineMutationSeq = n;
      return;
    }
    if (lower === GATEWAY_INTERNAL_HEADERS.COOKIE_MUTATIONS) {
      if (sameOriginClient && !credentialsOmit) {
        inlineMutations = inlineMutations.concat(decodeClientMutationsHeader(value));
      }
      return;
    }
    if (lower === 'content-length') {
      present.contentLength = true;
      const parsed = parseBodyLengthHeader(value);
      if (parsed !== null && parsed > 0) {
        declaredUploadTotal = parsed;
      }
    }
    if (lower === 'referer') present.referer = true;
    if (lower === 'origin') present.origin = true;
    if (lower === 'accept-language') present.acceptLanguage = true;
    if (lower === 'user-agent') present.userAgent = true;
    if (lower === 'sec-fetch-site') present.secFetchSite = true;
    if (lower === 'sec-fetch-mode') present.secFetchMode = true;
    if (lower === 'sec-fetch-dest') present.secFetchDest = true;
    // Fetch Headers stores UTF-8 Last-Event-ID bytes as Latin-1 ByteString code units;
    // restore UTF-8 string once before TLV UTF-8 encoding so non-ASCII event IDs never double-encode.
    let normalizedValue = lower === 'last-event-id' ? decodeUtf8ByteString(value) : value;
    if (lower === 'destination' && sameOriginClient && backendOrigin) {
      normalizedValue = rewriteSameOriginDestinationHeader(normalizedValue, swOrigin, backendOrigin);
    }
    out.push({ name: lower, value: normalizedValue });
  });

  if (
    !present.contentLength &&
    !isBodylessMethod &&
    hintedBodyLength !== null &&
    (hintedBodyLength === 0 || request.body !== null)
  ) {
    out.push({ name: 'content-length', value: String(hintedBodyLength) });
    if (hintedBodyLength > 0 && declaredUploadTotal === 0) {
      declaredUploadTotal = hintedBodyLength;
    }
  }

  appendSynthesizedFetchMetadataHeaders(out, request, present, {
    swOrigin,
    sameOriginClient,
    isBodylessMethod,
    isRootNavigation,
  });
  appendSynthesizedClientHeaders(out, request, present, {
    swOrigin,
    sameOriginClient,
    defaultAcceptLanguage,
    defaultUserAgent,
  });

  const combinedMutations =
    sameOriginClient && !credentialsOmit ? extraMutations.concat(inlineMutations) : [];
  return {
    headers: out,
    inlineMutations,
    inlineMutationSeq,
    combinedMutations,
    fetchCtx: computeFetchCtxFlags(sameOriginClient, credentialsOmit),
    credentialsOmit,
    uploadProgressId,
    declaredUploadTotal,
  };
}
