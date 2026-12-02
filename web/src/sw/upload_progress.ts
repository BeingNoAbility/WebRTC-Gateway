/**
 * Service Worker Upload Progress Reporter
 * - Emits throttled (~20 Hz) monotonic upload byte counts over same-origin BroadcastChannel
 *   so Window and Dedicated Worker XHR clients receive real-time `xhr.upload.onprogress`
 *   events paced by P2PMux V8 SCTP + CREDIT backpressure.
 * - Lazily opens the channel only when a tracked upload runs; never leaks secrets or URLs.
 */

import {
  UPLOAD_PROGRESS_CHANNEL,
  isValidUploadId,
  type UploadProgressMsg,
} from '../shared/upload_progress';

export const UPLOAD_PROGRESS_THROTTLE_MS = 50;

export interface UploadProgressSink {
  onBytes: (deltaBytes: number) => void;
  onComplete: () => void;
  setTotal?: (totalBytes: number) => void;
}

let sharedChannel: BroadcastChannel | null = null;

function postProgressDefault(msg: UploadProgressMsg): void {
  if (typeof BroadcastChannel !== 'function') return;
  if (!sharedChannel) {
    try {
      sharedChannel = new BroadcastChannel(UPLOAD_PROGRESS_CHANNEL);
    } catch {
      return;
    }
  }
  try {
    sharedChannel.postMessage(msg);
  } catch {
    try {
      sharedChannel.close();
    } catch {
      // ignore
    }
    sharedChannel = null;
  }
}

export function createUploadProgressSink(
  uploadId: string,
  totalBytes = 0,
  opts: {
    post?: (msg: UploadProgressMsg) => void;
    now?: () => number;
    throttleMs?: number;
  } = {}
): UploadProgressSink | undefined {
  if (!isValidUploadId(uploadId)) return undefined;
  const post = opts.post ?? postProgressDefault;
  const nowFn = opts.now ?? (() => Date.now());
  const throttleMs = opts.throttleMs ?? UPLOAD_PROGRESS_THROTTLE_MS;
  let total = Number.isFinite(totalBytes) && totalBytes > 0 ? Math.trunc(totalBytes) : 0;

  let loaded = 0;
  let lastSentLoaded = 0;
  let lastSentAt = 0;
  let completed = false;

  return {
    setTotal(nextTotal: number) {
      if (Number.isFinite(nextTotal) && nextTotal > 0) {
        total = Math.trunc(nextTotal);
      }
    },
    onBytes(deltaBytes: number) {
      if (completed || !Number.isFinite(deltaBytes) || deltaBytes <= 0) return;
      loaded += Math.trunc(deltaBytes);
      const now = nowFn();
      if (lastSentLoaded === 0 || now - lastSentAt >= throttleMs) {
        lastSentLoaded = loaded;
        lastSentAt = now;
        post({
          type: 'P2P_UPLOAD_PROGRESS',
          id: uploadId,
          phase: 'progress',
          loaded,
          total,
        });
      }
    },
    onComplete() {
      if (completed) return;
      completed = true;
      const finalLoaded = total > 0 && loaded === 0 ? total : loaded;
      post({
        type: 'P2P_UPLOAD_PROGRESS',
        id: uploadId,
        phase: 'end',
        loaded: finalLoaded,
        total,
      });
    },
  };
}
