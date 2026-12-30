/**
 * Native Bounded Streaming Gzip Decompression Pipeline
 * - Peeks first non-empty chunk BEFORE constructing `DecompressionStream('gzip')` so
 *   0-byte empty bodies close cleanly instead of throwing on empty gzip EOF.
 * - Cancels upstream `source` even if consumer calls `cancel()` BEFORE the first `pull()`.
 * - Synchronizes `totalIn` / `totalOut` accounting via a 1-chunk-buffered counting stage
 *   so read-ahead buffering cannot mask decompression bombs.
 * - Safely tolerates bounded (<= 64 KiB) `Z_SYNC_FLUSH`-terminated gzip responses missing
 *   their final 8-byte CRC32/ISIZE trailer (strictly on clean HTTP EOF + valid RFC 1952 header
 *   + exact trailing `00 00 ff ff`), verified through `DecompressionStream('deflate-raw')`
 *   with an appended final empty deflate block (`0x03 0x00`) under the exact same bomb guards.
 */

const MAX_EXPANSION_RATIO = 1024;
const RATIO_CHECK_MIN_OUTPUT = 16 * 1024 * 1024; // 16 MiB
const SYNC_FLUSH_REPLAY_MAX_BYTES = 64 * 1024; // 64 KiB bounded replay copy (dropped for large streams)

export interface BombGuardOptions {
  maxRatio?: number;
  minOutputForRatio?: number;
  maxOutputBytes?: number; // optional explicit cap (default Infinity: rely on expansion ratio so >512 MiB streaming downloads succeed)
}

let crc32Table: Uint32Array | null = null;

function computeCrc32(bytes: Uint8Array): number {
  if (!crc32Table) {
    crc32Table = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) {
        c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      }
      crc32Table[n] = c >>> 0;
    }
  }
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.byteLength; i++) {
    crc = crc32Table[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

/**
 * Parses an RFC 1952 gzip header and returns the byte offset where the raw DEFLATE stream begins,
 * or `-1` if the buffer does not start with a structurally valid gzip header (including FHCRC CRC16).
 */
export function parseGzipHeaderLength(buf: Uint8Array): number {
  if (buf.byteLength < 10) return -1;
  if (buf[0] !== 0x1f || buf[1] !== 0x8b || buf[2] !== 0x08) return -1;
  const flg = buf[3];
  if ((flg & 0xe0) !== 0) return -1; // reserved FLG bits must be zero (RFC 1952 §2.3.1)
  let pos = 10;
  if (flg & 0x04) {
    // FEXTRA
    if (pos + 2 > buf.byteLength) return -1;
    const xlen = buf[pos] | (buf[pos + 1] << 8);
    pos += 2 + xlen;
    if (pos > buf.byteLength) return -1;
  }
  if (flg & 0x08) {
    // FNAME (zero-terminated)
    while (pos < buf.byteLength && buf[pos] !== 0) pos++;
    if (pos >= buf.byteLength) return -1;
    pos++;
  }
  if (flg & 0x10) {
    // FCOMMENT (zero-terminated)
    while (pos < buf.byteLength && buf[pos] !== 0) pos++;
    if (pos >= buf.byteLength) return -1;
    pos++;
  }
  if (flg & 0x02) {
    // FHCRC: 2-byte little-endian lower 16 bits of CRC32 over all preceding header bytes (RFC 1952 §2.3.1.2).
    if (pos + 2 > buf.byteLength) return -1;
    const expectedCrc16 = computeCrc32(buf.subarray(0, pos)) & 0xffff;
    const actualCrc16 = buf[pos] | (buf[pos + 1] << 8);
    if (actualCrc16 !== expectedCrc16) return -1;
    pos += 2;
  }
  return pos;
}

export function pipeThroughBoundedDecompression(
  source: ReadableStream<Uint8Array>,
  encoding: string,
  opts: BombGuardOptions = {}
): ReadableStream<Uint8Array> {
  const enc = encoding.trim().toLowerCase();
  if (enc !== 'gzip') {
    throw new Error(`Unsupported tunnel compression encoding: ${encoding}`);
  }
  if (typeof DecompressionStream !== 'function') {
    throw new Error('Native DecompressionStream API unavailable in this browser');
  }

  const maxRatio = opts.maxRatio ?? MAX_EXPANSION_RATIO;
  const minOut = opts.minOutputForRatio ?? RATIO_CHECK_MIN_OUTPUT;
  const maxOut = opts.maxOutputBytes ?? Number.POSITIVE_INFINITY;

  let totalIn = 0;
  let totalOut = 0;

  // Track exact trailing 4 bytes + bounded <= 64 KiB replay copy for clean-EOF Z_SYNC_FLUSH fallback.
  const tail4 = new Uint8Array(4);
  let tailLen = 0;
  let replayChunks: Uint8Array[] | null = [];
  let replayBytes = 0;
  let srcCleanEof = false;
  let writeFailed = false;
  let syncFlushCloseFailed = false;
  let syncFlushCloseErr: unknown = null;
  let syncFlushFallbackActive = false;
  let skipFallbackBytes = 0;
  let pendingFallbackChunk: Uint8Array | null = null;

  let srcReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  let decompReader: ReadableStreamDefaultReader<Uint8Array> | null = null;
  let decompWriter: WritableStreamDefaultWriter<Uint8Array> | null = null;
  let pumpPromise: Promise<void> | null = null;
  let pumpError: unknown = null;
  let hasPumpError = false;
  let started = false;
  let cancelled = false;

  const recordTailAndReplay = (chunk: Uint8Array) => {
    const len = chunk.byteLength;
    if (len >= 4) {
      tail4.set(chunk.subarray(len - 4));
      tailLen = 4;
    } else if (len > 0) {
      const keep = Math.min(tailLen, 4 - len);
      if (keep > 0) {
        tail4.copyWithin(0, tailLen - keep, tailLen);
      }
      tail4.set(chunk, keep);
      tailLen = keep + len;
    }
    if (replayChunks !== null) {
      if (replayBytes + len <= SYNC_FLUSH_REPLAY_MAX_BYTES) {
        replayChunks.push(chunk.slice());
        replayBytes += len;
      } else {
        replayChunks = null;
        replayBytes = 0;
      }
    }
  };

  const endsWithSyncFlush = (): boolean =>
    tailLen === 4 &&
    tail4[0] === 0x00 &&
    tail4[1] === 0x00 &&
    tail4[2] === 0xff &&
    tail4[3] === 0xff;

  const takeReplayBuffer = (): Uint8Array | null => {
    if (!replayChunks || replayBytes === 0) return null;
    const merged = new Uint8Array(replayBytes);
    let off = 0;
    for (const c of replayChunks) {
      merged.set(c, off);
      off += c.byteLength;
    }
    replayChunks = null;
    replayBytes = 0;
    return merged;
  };

  const failFromPump = (reason: unknown) => {
    if (!hasPumpError) {
      hasPumpError = true;
      pumpError = reason instanceof Error ? reason : new Error(String(reason));
    }
    if (srcReader) {
      const r = srcReader;
      srcReader = null;
      void r.cancel(pumpError).catch(() => {});
    }
    // Abort decompWriter BEFORE touching decompReader so any pending decompReader.read()
    // rejects with pumpError instead of resolving cleanly as { done: true }!
    if (decompWriter) {
      const dw = decompWriter;
      decompWriter = null;
      void dw.abort(pumpError).catch(() => {});
    }
  };

  const abortAll = (reason: unknown) => {
    cancelled = true;
    replayChunks = null;
    replayBytes = 0;
    pendingFallbackChunk = null;
    if (srcReader) {
      const r = srcReader;
      srcReader = null;
      void r.cancel(reason).catch(() => {});
    } else if (!started) {
      // Cancel upstream `source` directly when cancelled BEFORE first `pull()`!
      started = true;
      void source.cancel(reason).catch(() => {});
    }
    if (decompWriter) {
      const dw = decompWriter;
      decompWriter = null;
      void dw.abort(reason).catch(() => {});
    }
    if (decompReader) {
      const dr = decompReader;
      decompReader = null;
      void dr.cancel(reason).catch(() => {});
    }
  };

  const tryStartSyncFlushFallback = (): boolean => {
    if (
      cancelled ||
      syncFlushFallbackActive ||
      !syncFlushCloseFailed ||
      !srcCleanEof ||
      writeFailed ||
      !endsWithSyncFlush()
    ) {
      return false;
    }
    const raw = takeReplayBuffer();
    if (!raw) return false;
    const hdrLen = parseGzipHeaderLength(raw);
    if (hdrLen < 0 || hdrLen + 4 > raw.byteLength) return false;

    const deflateLen = raw.byteLength - hdrLen;
    const deflatePayload = new Uint8Array(deflateLen + 2);
    deflatePayload.set(raw.subarray(hdrLen), 0);
    // Append RFC 1951 final empty fixed-Huffman block (BFINAL=1, BTYPE=01, EOB=0000000 -> 0x03 0x00).
    deflatePayload[deflateLen] = 0x03;
    deflatePayload[deflateLen + 1] = 0x00;

    let rawDs: TransformStream<Uint8Array, Uint8Array>;
    try {
      rawDs = new DecompressionStream('deflate-raw') as unknown as TransformStream<
        Uint8Array,
        Uint8Array
      >;
    } catch {
      return false;
    }

    if (decompReader) {
      const prevReader = decompReader;
      decompReader = null;
      void prevReader.cancel().catch(() => {});
    }
    syncFlushFallbackActive = true;
    syncFlushCloseFailed = false;
    syncFlushCloseErr = null;
    skipFallbackBytes = totalOut;
    decompWriter = rawDs.writable.getWriter();
    decompReader = rawDs.readable.getReader();

    pumpPromise = (async () => {
      try {
        await decompWriter!.ready;
        if (cancelled || !decompWriter) return;
        await decompWriter.write(deflatePayload);
        if (cancelled || !decompWriter) return;
        await decompWriter.close();
        decompWriter = null;
      } catch (err) {
        if (!cancelled) {
          failFromPump(err);
        }
      }
    })();
    return true;
  };

  const initDecompressorWithFirstChunk = (firstChunk: Uint8Array) => {
    const ds = new DecompressionStream('gzip') as unknown as TransformStream<Uint8Array, Uint8Array>;
    decompWriter = ds.writable.getWriter();
    decompReader = ds.readable.getReader();

    pumpPromise = (async () => {
      try {
        await decompWriter!.ready;
        if (cancelled) return;
        recordTailAndReplay(firstChunk);
        totalIn += firstChunk.byteLength;
        try {
          await decompWriter!.write(firstChunk);
        } catch (wErr) {
          writeFailed = true;
          throw wErr;
        }
        while (srcReader && !cancelled) {
          await decompWriter!.ready;
          if (!srcReader || cancelled) break;
          const { done, value } = await srcReader.read();
          if (done) {
            srcCleanEof = true;
            try {
              srcReader.releaseLock();
            } catch {
              // ignore
            }
            srcReader = null;
            break;
          }
          if (!value || value.byteLength === 0) continue;
          recordTailAndReplay(value);
          totalIn += value.byteLength;
          try {
            await decompWriter!.write(value);
          } catch (wErr) {
            writeFailed = true;
            throw wErr;
          }
        }
        if (!cancelled && decompWriter) {
          try {
            await decompWriter.close();
            decompWriter = null;
          } catch (closeErr) {
            decompWriter = null;
            if (srcCleanEof && !writeFailed && endsWithSyncFlush() && replayChunks !== null) {
              syncFlushCloseFailed = true;
              syncFlushCloseErr = closeErr;
              return;
            }
            throw closeErr;
          }
        }
      } catch (err) {
        if (!cancelled) {
          failFromPump(err);
        }
      }
    })();
  };

  const ensureDecompressorStarted = async (
    controller: ReadableStreamDefaultController<Uint8Array>
  ): Promise<'ready' | 'done'> => {
    started = true;
    srcReader = source.getReader();
    // Peek until first non-empty chunk or clean 0-byte EOF (never feeds 0 bytes to DecompressionStream!).
    try {
      while (!cancelled && srcReader) {
        const { done, value } = await srcReader.read();
        if (done) {
          try {
            srcReader.releaseLock();
          } catch {
            // ignore
          }
          srcReader = null;
          controller.close();
          return 'done';
        }
        if (value && value.byteLength > 0) {
          initDecompressorWithFirstChunk(value);
          return 'ready';
        }
      }
      return 'ready';
    } catch (err) {
      abortAll(err);
      controller.error(err);
      return 'done';
    }
  };

  const handleDecompReadError = async (
    controller: ReadableStreamDefaultController<Uint8Array>,
    err: unknown
  ): Promise<'retry' | 'done'> => {
    if (pumpPromise) await pumpPromise.catch(() => {});
    if (tryStartSyncFlushFallback()) {
      return 'retry';
    }
    const finalErr = hasPumpError ? pumpError : (syncFlushCloseErr ?? err);
    abortAll(finalErr);
    controller.error(finalErr);
    return 'done';
  };

  const handleDecompEof = async (
    controller: ReadableStreamDefaultController<Uint8Array>
  ): Promise<'retry' | 'done'> => {
    if (pumpPromise) await pumpPromise.catch(() => {});
    if (hasPumpError) {
      const err = pumpError;
      abortAll(err);
      controller.error(err);
      return 'done';
    }
    if (tryStartSyncFlushFallback()) {
      return 'retry';
    }
    if (syncFlushCloseFailed) {
      const err = syncFlushCloseErr ?? new Error('truncated gzip stream');
      abortAll(err);
      controller.error(err);
      return 'done';
    }
    if (syncFlushFallbackActive && skipFallbackBytes > 0) {
      const err = new Error('sync-flush gzip replay produced fewer bytes than already emitted');
      abortAll(err);
      controller.error(err);
      return 'done';
    }
    if (pendingFallbackChunk) {
      const lastChunk = pendingFallbackChunk;
      pendingFallbackChunk = null;
      controller.enqueue(lastChunk);
    }
    replayChunks = null;
    replayBytes = 0;
    controller.close();
    return 'done';
  };

  const processDecompChunk = (
    controller: ReadableStreamDefaultController<Uint8Array>,
    value: Uint8Array
  ): boolean => {
    let emitChunk = value;
    if (syncFlushFallbackActive && skipFallbackBytes > 0) {
      if (emitChunk.byteLength <= skipFallbackBytes) {
        skipFallbackBytes -= emitChunk.byteLength;
        return false;
      }
      emitChunk = emitChunk.subarray(skipFallbackBytes);
      skipFallbackBytes = 0;
    }
    totalOut += emitChunk.byteLength;
    if (totalOut > maxOut) {
      const err = new Error('decompressed response exceeded maximum allowed size');
      abortAll(err);
      controller.error(err);
      return true;
    }
    if (totalOut >= minOut && totalIn > 0 && totalOut / totalIn > maxRatio) {
      const err = new Error('decompression bomb detected (expansion ratio exceeded)');
      abortAll(err);
      controller.error(err);
      return true;
    }
    if (syncFlushFallbackActive) {
      // Hold back 1 chunk during deflate-raw verification so forged bad-CRC32 streams with
      // trailing 00 00 ff ff ISIZE fail on ERR_TRAILING_JUNK_AFTER_STREAM_END with 0 bytes leaked.
      if (pendingFallbackChunk === null) {
        pendingFallbackChunk = emitChunk;
        return false;
      }
      const readyChunk = pendingFallbackChunk;
      pendingFallbackChunk = emitChunk;
      controller.enqueue(readyChunk);
      return true;
    }
    controller.enqueue(emitChunk);
    return true;
  };

  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (hasPumpError) {
        const err = pumpError;
        abortAll(err);
        controller.error(err);
        return;
      }
      if (cancelled) {
        controller.close();
        return;
      }
      if (!started && (await ensureDecompressorStarted(controller)) !== 'ready') {
        return;
      }
      if (hasPumpError) {
        const err = pumpError;
        abortAll(err);
        controller.error(err);
        return;
      }
      if (!decompReader || cancelled) {
        controller.close();
        return;
      }

      while (!cancelled && decompReader) {
        let readRes: ReadableStreamReadResult<Uint8Array>;
        try {
          readRes = await decompReader.read();
        } catch (err) {
          if ((await handleDecompReadError(controller, err)) === 'retry') continue;
          return;
        }
        if (readRes.done) {
          if ((await handleDecompEof(controller)) === 'retry') continue;
          return;
        }
        if (!readRes.value || readRes.value.byteLength === 0) continue;
        if (processDecompChunk(controller, readRes.value)) return;
      }
    },
    cancel(reason) {
      abortAll(reason);
    },
  });
}
