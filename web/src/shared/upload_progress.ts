/**
 * Shared XHR Upload Progress IPC Contract (Same-Origin Sandbox Patch <-> Service Worker)
 * - Strictly scoped to sandboxOrigin; carries ONLY opaque uploadId + numeric byte counts
 *   (zero URLs, headers, cookies, body bytes, or tabIds).
 * - Internal request header `x-p2p-upload-id` is stripped by SW (and defense-in-depth blocked
 *   in Portal TunnelBridge & Go DestinationPolicy) so it never leaks to upstream servers.
 */

import { GATEWAY_INTERNAL_HEADERS } from './http_headers';
import { isRecord } from './ipc';

export const UPLOAD_PROGRESS_HEADER = GATEWAY_INTERNAL_HEADERS.UPLOAD_ID;
export const BODY_LENGTH_HEADER = GATEWAY_INTERNAL_HEADERS.BODY_LENGTH;
export const UPLOAD_PROGRESS_CHANNEL = '__p2p_gw_xhr_up__';

const UPLOAD_ID_RE = /^[A-Za-z0-9_-]{8,64}$/;
const BODY_LENGTH_RE = /^\d{1,16}$/;

export function parseBodyLengthHeader(raw: string): number | null {
  const trimmed = raw.trim();
  if (!BODY_LENGTH_RE.test(trimmed)) return null;
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 0) return null;
  return parsed;
}

export interface UploadProgressMsg {
  type: 'P2P_UPLOAD_PROGRESS';
  id: string;
  phase: 'progress' | 'end';
  loaded: number;
  total: number;
}

export function isValidUploadId(raw: unknown): raw is string {
  return typeof raw === 'string' && UPLOAD_ID_RE.test(raw);
}

export function isUploadProgressMsg(raw: unknown): raw is UploadProgressMsg {
  return (
    isRecord(raw) &&
    raw.type === 'P2P_UPLOAD_PROGRESS' &&
    isValidUploadId(raw.id) &&
    (raw.phase === 'progress' || raw.phase === 'end') &&
    typeof raw.loaded === 'number' &&
    Number.isFinite(raw.loaded) &&
    raw.loaded >= 0 &&
    typeof raw.total === 'number' &&
    Number.isFinite(raw.total) &&
    raw.total >= 0
  );
}
