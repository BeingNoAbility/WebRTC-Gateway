/**
 * Streaming Byte-Level HTML5 Head Tokenizer & Safe Injector
 * - Emits ONLY two compact synchronous external `<script>` tags (~140B total, zero 22 KiB inline
 *   `data-p2p-boot` payload): `/__p2p_gw__/boot.js` (SW-synthesized per-session config) +
 *   immutable hashed `/__p2p_gw__/assets/patch.<hash>.js`.
 * - Propagates upstream CSP `nonce` onto injected `<script>` tags when present.
 * - Injects strictly BEFORE the first executable `<script>` and respects 1024-byte `<meta charset>`
 *   prescan, `<template>` / `<svg>` / `<math>` skip stacks, `<![CDATA[...]]>`, and UTF-16 BOMs.
 */

import type { CookieDelta } from '../shared/ipc';

export interface PatchInjectConfig {
  nodeId: string;
  portalOrigin: string;
  backendOrigin: string;
  cookieSecureContext?: boolean;
  pinnedPk?: string;
  initCookies: CookieDelta[];
}

export interface HtmlInjectorOptions {
  /** True when the HTTP `Content-Type` header already carries an explicit `charset=` parameter. */
  hasHttpCharset?: boolean;
  /** Optional upstream CSP script nonce (e.g. from `script-src 'nonce-XYZ'`). */
  scriptNonce?: string;
}

const textEncoder = new TextEncoder();
const MAX_BOOT_JSON_BYTES = 16 * 1024;
const CHARSET_PRESCAN_LIMIT_BYTES = 1024;
const MAX_SCAN_BUFFER_BYTES = 256 * 1024;
const SAFE_NONCE_RE = /^[A-Za-z0-9+/=_-]{1,128}$/;

export const GATEWAY_BOOT_SCRIPT_PATH = '/__p2p_gw__/boot.js';

export function resolvePatchAssetUrl(): string {
  const injected: unknown = globalThis.__P2P_GW_PATCH_URL__;
  if (typeof injected === 'string' && injected.startsWith('/__p2p_gw__/')) {
    return injected;
  }
  return '/__p2p_gw__/assets/patch.js';
}

export function resolveWorkerEsmPatchAssetUrl(): string {
  const injected: unknown = globalThis.__P2P_GW_WORKER_ESM_PATCH_URL__;
  if (typeof injected === 'string' && injected.startsWith('/__p2p_gw__/')) {
    return injected;
  }
  return '/__p2p_gw__/assets/worker_esm_patch.js';
}

export function pruneAndBoundBootConfig(cfg: PatchInjectConfig, now = Date.now()): PatchInjectConfig {
  const freshGuards: CookieDelta[] = [];
  const freshVisible: CookieDelta[] = [];
  for (const c of cfg.initCookies || []) {
    if (c.expires && c.expires > 0 && c.expires <= now) continue;
    if (c.httpOnly) {
      freshGuards.push(c);
    } else {
      freshVisible.push(c);
    }
  }
  const out: PatchInjectConfig = {
    nodeId: cfg.nodeId,
    portalOrigin: cfg.portalOrigin,
    backendOrigin: cfg.backendOrigin,
    cookieSecureContext: cfg.cookieSecureContext,
    pinnedPk: cfg.pinnedPk,
    initCookies: freshGuards.concat(freshVisible),
  };
  let encoded = textEncoder.encode(JSON.stringify(out));
  while (encoded.byteLength > MAX_BOOT_JSON_BYTES && out.initCookies.length > 0) {
    out.initCookies.pop();
    encoded = textEncoder.encode(JSON.stringify(out));
  }
  return out;
}

/**
 * Generates the Service-Worker-served `/__p2p_gw__/boot.js` script body containing
 * bounded per-session bootstrap config (zero inline HTML attributes).
 */
export function buildBootScriptPayload(cfg: PatchInjectConfig): string {
  const bounded = pruneAndBoundBootConfig(cfg);
  const safeJson = JSON.stringify(bounded)
    .replace(/</g, '\\u003c')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
  return `globalThis.__P2P_GW_BOOT__=${safeJson};\n`;
}

export function buildPatchInjectionSnippet(
  sandboxOrigin: string,
  opts: { scriptNonce?: string } = {}
): string {
  const safeOrigin = sandboxOrigin.replace(/\/+$/, '');
  const nonceAttr =
    opts.scriptNonce && SAFE_NONCE_RE.test(opts.scriptNonce)
      ? ` nonce="${opts.scriptNonce}"`
      : '';
  return (
    `<script src="${safeOrigin}${GATEWAY_BOOT_SCRIPT_PATH}"${nonceAttr}></script>` +
    `<script src="${safeOrigin}${resolvePatchAssetUrl()}"${nonceAttr}></script>`
  );
}

const enum State {
  DATA = 0,
  TAG_OPEN = 1,
  END_TAG_OPEN = 2,
  TAG_NAME = 3,
  BEFORE_ATTR_NAME = 4,
  ATTR_NAME = 5,
  AFTER_ATTR_NAME = 6,
  BEFORE_ATTR_VALUE = 7,
  ATTR_VAL_DQ = 8,
  ATTR_VAL_SQ = 9,
  ATTR_VAL_UNQUOTED = 10,
  SELF_CLOSING_START_TAG = 11,
  BANG = 12,
  COMMENT_START_1 = 13,
  COMMENT_START_2 = 14,
  COMMENT_START_DASH = 15,
  COMMENT = 16,
  COMMENT_END_1 = 17,
  COMMENT_END_2 = 18,
  COMMENT_END_BANG = 19,
  BOGUS_COMMENT = 20,
  DOCTYPE = 21,
  CDATA = 22,
  CDATA_BRACKET_1 = 23,
  CDATA_BRACKET_2 = 24,
  RAWTEXT = 25,
}

function asciiLower(b: number): number {
  return b >= 0x41 && b <= 0x5a ? b + 32 : b;
}

function isAsciiAlpha(b: number): boolean {
  return (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a);
}

function isWhitespace(b: number): boolean {
  return b === 0x20 || b === 0x09 || b === 0x0a || b === 0x0d || b === 0x0c;
}

const RAWTEXT_TAGS = new Set([
  'style',
  'title',
  'textarea',
  'xmp',
  'noscript',
  'iframe',
  'noembed',
  'noframes',
]);

const NESTED_SKIP_TAGS = new Set(['template']);
const FOREIGN_CONTAINER_TAGS = new Set(['svg', 'math']);

export class StreamingHtmlInjector {
  private readonly snippetBytes: Uint8Array;
  private readonly hasHttpCharset: boolean;
  private injected = false;
  private bypassed = false;
  private bomState = 0; // 0=start, 1=saw EF/FF/FE, 2=saw EF BB, 3=done
  private bomFirstByte = 0;

  private state: State = State.DATA;
  private tagName = '';
  private isEndTag = false;
  private selfClosing = false;
  private tagOpenGlobalOffset = 0;
  private bangBuf = '';

  private rawTextEndTag = '';
  private rawTextMatchPos = 0;

  private readonly skipStack: string[] = [];

  private inHeadPrescan = false;
  private headCloseEndGlobalOffset = 0;
  private prescanLimitGlobalOffset = CHARSET_PRESCAN_LIMIT_BYTES;
  private curAttrName = '';
  private curAttrVal = '';
  private metaIsCharset = false;
  private metaIsCsp = false;

  private pendingChunks: Uint8Array[] = [];
  private pendingBytes = 0;
  private fallbackInsertGlobalOffset = 0;

  constructor(sandboxOrigin: string, _cfgOrOpts?: PatchInjectConfig | HtmlInjectorOptions, opts: HtmlInjectorOptions = {}) {
    const resolvedOpts: HtmlInjectorOptions =
      _cfgOrOpts && !('nodeId' in _cfgOrOpts) ? _cfgOrOpts : opts;
    this.snippetBytes = textEncoder.encode(
      buildPatchInjectionSnippet(sandboxOrigin, { scriptNonce: resolvedOpts.scriptNonce })
    );
    this.hasHttpCharset = Boolean(resolvedOpts.hasHttpCharset);
  }

  private inForeignContent(): boolean {
    if (this.skipStack.length === 0) return false;
    const top = this.skipStack[this.skipStack.length - 1];
    return top === 'svg' || top === 'math';
  }

  push(chunk: Uint8Array): Uint8Array[] {
    if (chunk.byteLength === 0) return [];
    if (this.injected || this.bypassed) return [chunk];

    let data = chunk;
    if (this.bomState < 3) {
      let i = 0;
      while (i < data.byteLength && this.bomState < 3) {
        const b = data[i];
        if (this.bomState === 0) {
          if (b === 0xef || b === 0xff || b === 0xfe) {
            this.bomState = 1;
            this.bomFirstByte = b;
            i++;
          } else {
            this.bomState = 3;
            break;
          }
        } else if (this.bomState === 1) {
          if (this.bomFirstByte === 0xef && b === 0xbb) {
            this.bomState = 2;
            i++;
          } else if (
            (this.bomFirstByte === 0xff && b === 0xfe) ||
            (this.bomFirstByte === 0xfe && b === 0xff)
          ) {
            this.bomState = 3;
            this.bypassed = true;
            const prefix = new Uint8Array([this.bomFirstByte, b]);
            const rest = data.subarray(i + 1);
            return rest.byteLength > 0 ? [prefix, rest] : [prefix];
          } else {
            const prefix = new Uint8Array([this.bomFirstByte]);
            this.bomState = 3;
            const combined = new Uint8Array(1 + (data.byteLength - i));
            combined.set(prefix, 0);
            combined.set(data.subarray(i), 1);
            data = combined;
            i = 0;
            break;
          }
        } else if (this.bomState === 2) {
          if (b === 0xbf) {
            this.bomState = 3;
            i++;
            this.pendingChunks.push(new Uint8Array([0xef, 0xbb, 0xbf]));
            this.pendingBytes += 3;
            this.fallbackInsertGlobalOffset = 3;
            this.prescanLimitGlobalOffset = 3 + CHARSET_PRESCAN_LIMIT_BYTES;
          } else {
            const prefix = new Uint8Array([0xef, 0xbb]);
            this.bomState = 3;
            const combined = new Uint8Array(2 + (data.byteLength - i));
            combined.set(prefix, 0);
            combined.set(data.subarray(i), 2);
            data = combined;
            i = 0;
            break;
          }
        }
      }
      if (i > 0) {
        data = data.subarray(i);
      }
      if (data.byteLength === 0) return [];
    }

    const baseOffset = this.pendingBytes;
    const insertGlobalOffset = this.scanChunkForInsertGlobalOffset(data, baseOffset);
    this.pendingChunks.push(data);
    this.pendingBytes += data.byteLength;

    if (insertGlobalOffset >= 0) {
      return this.flushAtGlobalOffset(insertGlobalOffset);
    }
    if (this.pendingBytes >= MAX_SCAN_BUFFER_BYTES) {
      const target = this.inHeadPrescan
        ? this.headCloseEndGlobalOffset
        : this.fallbackInsertGlobalOffset;
      return this.flushAtGlobalOffset(target);
    }
    return [];
  }

  finish(): Uint8Array[] {
    if (this.injected || this.bypassed) return [];
    if (this.bomState === 1) {
      this.pendingChunks.push(new Uint8Array([this.bomFirstByte]));
      this.pendingBytes += 1;
      this.bomState = 3;
    } else if (this.bomState === 2) {
      this.pendingChunks.push(new Uint8Array([0xef, 0xbb]));
      this.pendingBytes += 2;
      this.bomState = 3;
    }
    const target = this.inHeadPrescan
      ? this.headCloseEndGlobalOffset
      : this.fallbackInsertGlobalOffset;
    return this.flushAtGlobalOffset(target);
  }

  private flushAtGlobalOffset(rawTarget: number): Uint8Array[] {
    this.injected = true;
    const chunks = this.pendingChunks.splice(0);
    const total = this.pendingBytes;
    this.pendingBytes = 0;

    const insertAt = Math.max(0, Math.min(rawTarget, total));
    if (insertAt === 0) {
      return [this.snippetBytes, ...chunks];
    }

    const out: Uint8Array[] = [];
    let pos = 0;
    let placed = false;
    for (const c of chunks) {
      if (!placed && pos + c.byteLength >= insertAt) {
        const split = insertAt - pos;
        if (split > 0) out.push(c.subarray(0, split));
        out.push(this.snippetBytes);
        if (split < c.byteLength) out.push(c.subarray(split));
        placed = true;
      } else {
        out.push(c);
      }
      pos += c.byteLength;
    }
    if (!placed) {
      out.push(this.snippetBytes);
    }
    return out;
  }

  private commitAttr(): void {
    if (this.skipStack.length === 0 && !this.isEndTag && this.tagName === 'meta') {
      const name = this.curAttrName.toLowerCase();
      if (name === 'http-equiv') {
        const val = this.curAttrVal.trim().toLowerCase();
        if (val === 'content-security-policy') {
          this.metaIsCsp = true;
        } else if (this.inHeadPrescan && val === 'content-type') {
          this.metaIsCharset = true;
        }
      } else if (this.inHeadPrescan && name === 'charset') {
        this.metaIsCharset = true;
      }
    }
    this.curAttrName = '';
    this.curAttrVal = '';
  }

  private resetTagState(openGlobalOffset: number): void {
    this.tagName = '';
    this.isEndTag = false;
    this.selfClosing = false;
    this.tagOpenGlobalOffset = openGlobalOffset;
    this.bangBuf = '';
    this.curAttrName = '';
    this.curAttrVal = '';
    this.metaIsCharset = false;
    this.metaIsCsp = false;
  }

  private scanChunkForInsertGlobalOffset(data: Uint8Array, baseOffset: number): number {
    for (let i = 0; i < data.byteLength; i++) {
      const b = data[i];
      const absPos = baseOffset + i;

      if (this.inHeadPrescan && absPos >= this.prescanLimitGlobalOffset) {
        return this.headCloseEndGlobalOffset;
      }

      switch (this.state) {
        case State.DATA:
          if (b === 0x3c) {
            this.resetTagState(absPos);
            this.state = State.TAG_OPEN;
          }
          break;

        case State.TAG_OPEN:
          if (b === 0x21) {
            this.state = State.BANG;
            this.bangBuf = '';
          } else if (b === 0x3f) {
            this.state = State.BOGUS_COMMENT;
          } else if (b === 0x2f) {
            this.state = State.END_TAG_OPEN;
          } else if (isAsciiAlpha(b)) {
            this.tagName = String.fromCharCode(asciiLower(b));
            this.state = State.TAG_NAME;
          } else if (b === 0x3c) {
            this.resetTagState(absPos);
            this.state = State.TAG_OPEN;
          } else {
            this.state = State.DATA;
          }
          break;

        case State.END_TAG_OPEN:
          if (isAsciiAlpha(b)) {
            this.isEndTag = true;
            this.tagName = String.fromCharCode(asciiLower(b));
            this.state = State.TAG_NAME;
          } else if (b === 0x3e) {
            this.state = State.DATA;
          } else {
            this.state = State.BOGUS_COMMENT;
          }
          break;

        case State.BANG:
          if (b === 0x2d && this.bangBuf === '') {
            this.state = State.COMMENT_START_1;
          } else if (b === 0x3e) {
            if (this.bangBuf.toLowerCase().startsWith('doctype')) {
              this.fallbackInsertGlobalOffset = absPos + 1;
            }
            this.state = State.DATA;
          } else {
            if (this.bangBuf.length < 8) {
              this.bangBuf += String.fromCharCode(b);
              if (this.bangBuf.toLowerCase() === 'doctype') {
                this.state = State.DOCTYPE;
              } else if (this.bangBuf === '[CDATA[' && this.inForeignContent()) {
                this.state = State.CDATA;
              }
            } else {
              this.state = State.BOGUS_COMMENT;
            }
          }
          break;

        case State.DOCTYPE:
          if (b === 0x3e) {
            this.fallbackInsertGlobalOffset = absPos + 1;
            this.state = State.DATA;
          }
          break;

        case State.CDATA:
          if (b === 0x5d) this.state = State.CDATA_BRACKET_1;
          break;

        case State.CDATA_BRACKET_1:
          if (b === 0x5d) this.state = State.CDATA_BRACKET_2;
          else this.state = State.CDATA;
          break;

        case State.CDATA_BRACKET_2:
          if (b === 0x3e) this.state = State.DATA;
          else if (b === 0x5d) this.state = State.CDATA_BRACKET_2;
          else this.state = State.CDATA;
          break;

        case State.COMMENT_START_1:
          if (b === 0x2d) this.state = State.COMMENT_START_2;
          else if (b === 0x3e) this.state = State.DATA;
          else this.state = State.BOGUS_COMMENT;
          break;

        case State.COMMENT_START_2:
          if (b === 0x2d) this.state = State.COMMENT_START_DASH;
          else if (b === 0x3e) this.state = State.DATA;
          else this.state = State.COMMENT;
          break;

        case State.COMMENT_START_DASH:
          if (b === 0x2d) this.state = State.COMMENT_END_2;
          else if (b === 0x3e) this.state = State.DATA;
          else this.state = State.COMMENT;
          break;

        case State.COMMENT:
          if (b === 0x2d) this.state = State.COMMENT_END_1;
          break;

        case State.COMMENT_END_1:
          if (b === 0x2d) this.state = State.COMMENT_END_2;
          else this.state = State.COMMENT;
          break;

        case State.COMMENT_END_2:
          if (b === 0x3e) this.state = State.DATA;
          else if (b === 0x21) this.state = State.COMMENT_END_BANG;
          else if (b === 0x2d) this.state = State.COMMENT_END_2;
          else this.state = State.COMMENT;
          break;

        case State.COMMENT_END_BANG:
          if (b === 0x3e) this.state = State.DATA;
          else if (b === 0x2d) this.state = State.COMMENT_END_1;
          else this.state = State.COMMENT;
          break;

        case State.BOGUS_COMMENT:
          if (b === 0x3e) this.state = State.DATA;
          break;

        case State.TAG_NAME:
          if (isWhitespace(b)) {
            this.state = State.BEFORE_ATTR_NAME;
          } else if (b === 0x2f) {
            this.state = State.SELF_CLOSING_START_TAG;
          } else if (b === 0x3e) {
            const found = this.onTagClosed(absPos);
            if (found >= 0) return found;
          } else if (this.tagName.length < 32) {
            this.tagName += String.fromCharCode(asciiLower(b));
          }
          break;

        case State.SELF_CLOSING_START_TAG:
          if (b === 0x3e) {
            this.selfClosing = true;
            const found = this.onTagClosed(absPos);
            if (found >= 0) return found;
          } else {
            this.state = State.BEFORE_ATTR_NAME;
            i--;
          }
          break;

        case State.BEFORE_ATTR_NAME:
          if (isWhitespace(b)) {
            // skip
          } else if (b === 0x2f) {
            this.state = State.SELF_CLOSING_START_TAG;
          } else if (b === 0x3e) {
            const found = this.onTagClosed(absPos);
            if (found >= 0) return found;
          } else {
            this.curAttrName = String.fromCharCode(asciiLower(b));
            this.curAttrVal = '';
            this.state = State.ATTR_NAME;
          }
          break;

        case State.ATTR_NAME:
          if (isWhitespace(b)) {
            this.state = State.AFTER_ATTR_NAME;
          } else if (b === 0x2f) {
            this.commitAttr();
            this.state = State.SELF_CLOSING_START_TAG;
          } else if (b === 0x3d) {
            this.state = State.BEFORE_ATTR_VALUE;
          } else if (b === 0x3e) {
            this.commitAttr();
            const found = this.onTagClosed(absPos);
            if (found >= 0) return found;
          } else if (this.curAttrName.length < 32) {
            this.curAttrName += String.fromCharCode(asciiLower(b));
          }
          break;

        case State.AFTER_ATTR_NAME:
          if (isWhitespace(b)) {
            // skip
          } else if (b === 0x2f) {
            this.commitAttr();
            this.state = State.SELF_CLOSING_START_TAG;
          } else if (b === 0x3d) {
            this.state = State.BEFORE_ATTR_VALUE;
          } else if (b === 0x3e) {
            this.commitAttr();
            const found = this.onTagClosed(absPos);
            if (found >= 0) return found;
          } else {
            this.commitAttr();
            this.curAttrName = String.fromCharCode(asciiLower(b));
            this.curAttrVal = '';
            this.state = State.ATTR_NAME;
          }
          break;

        case State.BEFORE_ATTR_VALUE:
          if (isWhitespace(b)) {
            // skip
          } else if (b === 0x22) {
            this.state = State.ATTR_VAL_DQ;
          } else if (b === 0x27) {
            this.state = State.ATTR_VAL_SQ;
          } else if (b === 0x3e) {
            this.commitAttr();
            const found = this.onTagClosed(absPos);
            if (found >= 0) return found;
          } else {
            if (this.curAttrVal.length < 64) {
              this.curAttrVal += String.fromCharCode(b);
            }
            this.state = State.ATTR_VAL_UNQUOTED;
          }
          break;

        case State.ATTR_VAL_DQ:
          if (b === 0x22) {
            this.commitAttr();
            this.state = State.BEFORE_ATTR_NAME;
          } else if (this.curAttrVal.length < 64) {
            this.curAttrVal += String.fromCharCode(b);
          }
          break;

        case State.ATTR_VAL_SQ:
          if (b === 0x27) {
            this.commitAttr();
            this.state = State.BEFORE_ATTR_NAME;
          } else if (this.curAttrVal.length < 64) {
            this.curAttrVal += String.fromCharCode(b);
          }
          break;

        case State.ATTR_VAL_UNQUOTED:
          if (isWhitespace(b)) {
            this.commitAttr();
            this.state = State.BEFORE_ATTR_NAME;
          } else if (b === 0x3e) {
            this.commitAttr();
            const found = this.onTagClosed(absPos);
            if (found >= 0) return found;
          } else if (this.curAttrVal.length < 64) {
            this.curAttrVal += String.fromCharCode(b);
          }
          break;

        case State.RAWTEXT: {
          const target = this.rawTextEndTag;
          if (this.rawTextMatchPos < target.length) {
            if (asciiLower(b) === target.charCodeAt(this.rawTextMatchPos)) {
              this.rawTextMatchPos++;
            } else {
              this.rawTextMatchPos = b === 0x3c ? 1 : 0;
            }
          } else {
            if (b === 0x3e) {
              this.state = State.DATA;
              this.rawTextMatchPos = 0;
            } else if (isWhitespace(b) || b === 0x2f) {
              this.resetTagState(absPos);
              this.isEndTag = true;
              this.state = b === 0x2f ? State.SELF_CLOSING_START_TAG : State.BEFORE_ATTR_NAME;
              this.rawTextMatchPos = 0;
            } else {
              this.rawTextMatchPos = b === 0x3c ? 1 : 0;
            }
          }
          break;
        }
      }
    }
    return -1;
  }

  private enterRawtext(tag: string): void {
    this.rawTextEndTag = `</${tag}`;
    this.rawTextMatchPos = 0;
    this.state = State.RAWTEXT;
  }

  private onHeadPrescanTagClosed(tag: string, closeBracketGlobalOffset: number): number {
    if (!this.isEndTag && tag === 'meta') {
      if (this.metaIsCsp) {
        return this.tagOpenGlobalOffset;
      }
      if (this.metaIsCharset) {
        return closeBracketGlobalOffset + 1;
      }
    }
    if ((!this.isEndTag && tag === 'body') || (this.isEndTag && tag === 'head')) {
      return this.headCloseEndGlobalOffset;
    }
    if (!this.isEndTag && (tag === 'script' || FOREIGN_CONTAINER_TAGS.has(tag))) {
      return this.tagOpenGlobalOffset >= this.headCloseEndGlobalOffset
        ? this.tagOpenGlobalOffset
        : this.headCloseEndGlobalOffset;
    }
    if (!this.isEndTag && NESTED_SKIP_TAGS.has(tag)) {
      this.skipStack.push(tag);
      return -1;
    }
    if (!this.isEndTag && RAWTEXT_TAGS.has(tag)) {
      this.enterRawtext(tag);
    }
    return -1;
  }

  private onTagClosed(closeBracketGlobalOffset: number): number {
    this.state = State.DATA;
    const tag = this.tagName;
    if (!tag) return -1;

    if (this.skipStack.length > 0) {
      if (this.isEndTag) {
        if (this.skipStack[this.skipStack.length - 1] === tag) {
          this.skipStack.pop();
        }
        return -1;
      }
      if (NESTED_SKIP_TAGS.has(tag) || FOREIGN_CONTAINER_TAGS.has(tag)) {
        if (!(this.selfClosing && FOREIGN_CONTAINER_TAGS.has(tag))) {
          this.skipStack.push(tag);
        }
        return -1;
      }
      if (!this.inForeignContent() && (tag === 'script' || RAWTEXT_TAGS.has(tag))) {
        this.enterRawtext(tag);
      }
      return -1;
    }

    if (this.inHeadPrescan) {
      return this.onHeadPrescanTagClosed(tag, closeBracketGlobalOffset);
    }

    if (this.isEndTag) return -1;

    if (tag === 'head') {
      const afterHead = closeBracketGlobalOffset + 1;
      if (this.hasHttpCharset || afterHead >= this.prescanLimitGlobalOffset) {
        return afterHead;
      }
      this.inHeadPrescan = true;
      this.headCloseEndGlobalOffset = afterHead;
      return -1;
    }

    if (tag === 'html') {
      this.fallbackInsertGlobalOffset = closeBracketGlobalOffset + 1;
      return -1;
    }

    if (NESTED_SKIP_TAGS.has(tag)) {
      this.skipStack.push(tag);
      return -1;
    }

    if (tag === 'script' || FOREIGN_CONTAINER_TAGS.has(tag) || (tag === 'meta' && this.metaIsCsp)) {
      return this.tagOpenGlobalOffset;
    }

    if (RAWTEXT_TAGS.has(tag)) {
      this.enterRawtext(tag);
      return -1;
    }

    if (tag === 'body') {
      return closeBracketGlobalOffset + 1;
    }

    return -1;
  }
}

export function createHtmlInjectorTransform(
  sandboxOrigin: string,
  opts: HtmlInjectorOptions = {}
): TransformStream<Uint8Array, Uint8Array> {
  const injector = new StreamingHtmlInjector(sandboxOrigin, opts);
  return new TransformStream<Uint8Array, Uint8Array>({
    transform(chunk, controller) {
      for (const out of injector.push(chunk)) {
        controller.enqueue(out);
      }
    },
    flush(controller) {
      for (const out of injector.finish()) {
        controller.enqueue(out);
      }
    },
  });
}

function isJsLineTerminator(c: number): boolean {
  return c === 0x0a || c === 0x0d || c === 0x2028 || c === 0x2029;
}

function isJsWhitespace(c: number): boolean {
  return (
    c === 0x20 || c === 0x09 || c === 0x0b || c === 0x0c || c === 0x00a0 || c === 0x1680 ||
    (c >= 0x2000 && c <= 0x200a) || c === 0x202f || c === 0x205f || c === 0x3000 || c === 0xfeff ||
    isJsLineTerminator(c)
  );
}

function isJsIdentPart(c: number): boolean {
  // Include `\` (0x5c) so UnicodeEscapeSequence identifiers (`in\u0061`) are never split as `in`.
  return (
    !isJsWhitespace(c) &&
    ((c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a) || (c >= 0x30 && c <= 0x39) ||
      c === 0x5f || c === 0x24 || c === 0x5c || c >= 0x80)
  );
}

function skipToLineEnd(s: string, i: number): number {
  while (i < s.length && !isJsLineTerminator(s.charCodeAt(i))) i++;
  return i;
}

function consumeLineBreak(s: string, i: number): number {
  if (i >= s.length) return i;
  const c = s.charCodeAt(i);
  if (c === 0x0d && i + 1 < s.length && s.charCodeAt(i + 1) === 0x0a) return i + 2;
  return isJsLineTerminator(c) ? i + 1 : i;
}

function consumeAfterSemicolon(s: string, semiPos: number): number {
  let i = semiPos + 1;
  while (i < s.length && isJsWhitespace(s.charCodeAt(i)) && !isJsLineTerminator(s.charCodeAt(i))) i++;
  return consumeLineBreak(s, i);
}

function skipBlockComment(s: string, start: number): { end: number; hasLineBreak: boolean } {
  let i = start + 2;
  let hasLineBreak = false;
  while (i + 1 < s.length && !(s.charCodeAt(i) === 0x2a && s.charCodeAt(i + 1) === 0x2f)) {
    if (isJsLineTerminator(s.charCodeAt(i))) hasLineBreak = true;
    i++;
  }
  return { end: i + 1 < s.length ? i + 2 : s.length, hasLineBreak };
}

function skipWsAndComments(s: string, i: number, atLineStart = false): number {
  while (i < s.length) {
    const c = s.charCodeAt(i);
    if (isJsWhitespace(c)) {
      if (isJsLineTerminator(c)) atLineStart = true;
      i++;
    } else if (c === 0x2f && s.startsWith('//', i)) {
      i = skipToLineEnd(s, i + 2);
    } else if (c === 0x2f && s.startsWith('/*', i)) {
      const blk = skipBlockComment(s, i);
      if (blk.hasLineBreak) atLineStart = true;
      i = blk.end;
    } else if (c === 0x3c && s.startsWith('<!--', i)) {
      i = skipToLineEnd(s, i + 4);
    } else if (atLineStart && c === 0x2d && s.startsWith('-->', i)) {
      i = skipToLineEnd(s, i + 3);
    } else {
      break;
    }
  }
  return i;
}

const CONTINUING_EXPR_PUNCT = '.([`?*/%,:=&|^<>';

function continuesStringExpression(s: string, pos: number): boolean {
  if (pos >= s.length) return false;
  const ch = s[pos];
  if (CONTINUING_EXPR_PUNCT.includes(ch)) return true;
  if (ch === '+' || ch === '-') return !(pos + 1 < s.length && s[pos + 1] === ch);
  if (ch === '!') return pos + 1 < s.length && s[pos + 1] === '=';
  if (s.startsWith('in', pos) && (pos + 2 >= s.length || !isJsIdentPart(s.charCodeAt(pos + 2)))) {
    return true;
  }
  return s.startsWith('instanceof', pos) && (pos + 10 >= s.length || !isJsIdentPart(s.charCodeAt(pos + 10)));
}

/**
 * Finds the safe worker bootstrap insertion offset:
 * - ESM (`isModule === true`): right after leading BOM + ES2023 `#!` hashbang.
 * - Classic (`isModule === false`): also preserves consecutive ECMA-262 directive prologue
 *   strings while rejecting multiline non-directive expressions (`"use strict"\nin\u00a0{}`).
 */
function findWorkerBootstrapInsertOffset(source: string, isModule = false): number {
  const n = source.length;
  let pos = source.charCodeAt(0) === 0xfeff ? 1 : 0;
  if (source.startsWith('#!', pos)) {
    pos = consumeLineBreak(source, skipToLineEnd(source, pos + 2));
  }
  if (isModule) return pos;

  let insertAt = pos;
  let cursor = pos;
  let atLineStart = true;
  while (cursor < n) {
    const strStart = skipWsAndComments(source, cursor, atLineStart);
    if (strStart >= n) break;
    const quote = source.charCodeAt(strStart);
    if (quote !== 0x27 && quote !== 0x22) break;

    let k = strStart + 1;
    let closed = false;
    while (k < n) {
      const sc = source.charCodeAt(k);
      if (sc === 0x5c) {
        k += k + 2 < n && source.charCodeAt(k + 1) === 0x0d && source.charCodeAt(k + 2) === 0x0a ? 3 : 2;
      } else if (sc === quote) {
        k++;
        closed = true;
        break;
      } else if (sc === 0x0a || sc === 0x0d) {
        break;
      } else {
        k++;
      }
    }
    if (!closed) break;

    let hasLineBreak = false;
    while (k < n) {
      const c = source.charCodeAt(k);
      if (isJsWhitespace(c) && !isJsLineTerminator(c)) {
        k++;
      } else if (c === 0x2f && source.startsWith('/*', k)) {
        const blk = skipBlockComment(source, k);
        k = blk.end;
        if (blk.hasLineBreak) {
          hasLineBreak = true;
          break;
        }
      } else {
        break;
      }
    }

    let stmtEnd = n;
    let endedWithSemi = false;
    if (k < n && !hasLineBreak) {
      const term = source.charCodeAt(k);
      if (term === 0x3b) {
        endedWithSemi = true;
        stmtEnd = consumeAfterSemicolon(source, k);
      } else if (isJsLineTerminator(term)) {
        hasLineBreak = true;
        stmtEnd = consumeLineBreak(source, k);
      } else if ((term === 0x2f && source.startsWith('//', k)) || (term === 0x3c && source.startsWith('<!--', k))) {
        hasLineBreak = true;
        stmtEnd = consumeLineBreak(source, skipToLineEnd(source, k + (term === 0x2f ? 2 : 4)));
      } else {
        break;
      }
    } else if (hasLineBreak) {
      stmtEnd = k;
    }

    if (!endedWithSemi && hasLineBreak) {
      const nextPos = skipWsAndComments(source, stmtEnd, true);
      if (nextPos < n && source.charCodeAt(nextPos) === 0x3b) {
        stmtEnd = consumeAfterSemicolon(source, nextPos);
        endedWithSemi = true;
      } else if (nextPos < n && continuesStringExpression(source, nextPos)) {
        break;
      }
    }

    insertAt = stmtEnd;
    cursor = stmtEnd;
    atLineStart =
      (hasLineBreak && !endedWithSemi) ||
      (stmtEnd > 0 && isJsLineTerminator(source.charCodeAt(stmtEnd - 1)));
  }
  return insertAt;
}

/**
 * Injects Web Worker bootstrap URL rewrite helper while preserving BOM, `#!` hashbang, and
 * (for Classic Workers) ECMA-262 directive prologues:
 * - ESM (`opts?.isModule === true`): static `import` of hashed `worker_esm_patch.<hash>.js` with
 *   optional `#p2p_b=<encodedBackendOrigin>` fragment (stripped over HTTP, CSP3 exact-path safe).
 * - Classic (`!opts?.isModule`): initializes `__P2P_GW_WORKER_CFG__` and loads `patch.<hash>.js`.
 */
export function injectWorkerBootstrap(
  source: string,
  sandboxOrigin: string,
  cfg: Pick<PatchInjectConfig, 'backendOrigin'>,
  opts?: { isModule?: boolean }
): string {
  const safeOrigin = sandboxOrigin.replace(/\/+$/, '');
  const isModule = Boolean(opts?.isModule);
  let preamble: string;
  if (isModule) {
    const frag = cfg.backendOrigin ? `#p2p_b=${encodeURIComponent(cfg.backendOrigin)}` : '';
    const esmPatchUrlJson = JSON.stringify(`${safeOrigin}${resolveWorkerEsmPatchAssetUrl()}${frag}`);
    preamble = `import ${esmPatchUrlJson};\n`;
  } else {
    const safeCfgJson = JSON.stringify({
      currentOrigin: safeOrigin,
      backendOrigin: cfg.backendOrigin || '',
    })
      .replace(/</g, '\\u003c')
      .replace(/\u2028/g, '\\u2028')
      .replace(/\u2029/g, '\\u2029');
    const patchUrlJson = JSON.stringify(`${safeOrigin}${resolvePatchAssetUrl()}`);
    preamble = `globalThis.__P2P_GW_WORKER_CFG__=${safeCfgJson};\ntry{importScripts(${patchUrlJson});}catch(_){}\n`;
  }

  const insertAt = findWorkerBootstrapInsertOffset(source, isModule);
  if (insertAt > 0) {
    const prefix = source.slice(0, insertAt);
    const sep =
      prefix === '\uFEFF' || isJsLineTerminator(prefix.charCodeAt(prefix.length - 1)) ? '' : '\n';
    return `${prefix}${sep}${preamble}${source.slice(insertAt)}`;
  }
  return `${preamble}${source}`;
}
