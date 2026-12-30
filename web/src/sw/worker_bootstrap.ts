/**
 * Web Worker Bootstrap Injector & Shared Gateway Asset URL Resolvers.
 * - Resolves hashed gateway patch asset URLs from SW-injected globals.
 * - Injects Classic or ES Module Web Worker bootstrap preambles while preserving
 *   leading BOM, ES2023 `#!` hashbang, and Classic ECMA-262 directive prologues.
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

function scanJsStringLiteralEnd(source: string, strStart: number, quote: number): number {
  const n = source.length;
  let k = strStart + 1;
  while (k < n) {
    const sc = source.charCodeAt(k);
    if (sc === 0x5c) {
      k += k + 2 < n && source.charCodeAt(k + 1) === 0x0d && source.charCodeAt(k + 2) === 0x0a ? 3 : 2;
    } else if (sc === quote) {
      return k + 1;
    } else if (sc === 0x0a || sc === 0x0d) {
      return -1;
    } else {
      k++;
    }
  }
  return -1;
}

function skipSameLineWsAndComments(
  source: string,
  start: number
): { pos: number; hasLineBreak: boolean } {
  const n = source.length;
  let k = start;
  while (k < n) {
    const c = source.charCodeAt(k);
    if (isJsWhitespace(c) && !isJsLineTerminator(c)) {
      k++;
    } else if (c === 0x2f && source.startsWith('/*', k)) {
      const blk = skipBlockComment(source, k);
      k = blk.end;
      if (blk.hasLineBreak) {
        return { pos: k, hasLineBreak: true };
      }
    } else {
      break;
    }
  }
  return { pos: k, hasLineBreak: false };
}

function resolveDirectiveStatementEnd(
  source: string,
  k: number,
  initialLineBreak: boolean
): { stmtEnd: number; endedWithSemi: boolean; hasLineBreak: boolean } | null {
  const n = source.length;
  let hasLineBreak = initialLineBreak;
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
    } else if (
      (term === 0x2f && source.startsWith('//', k)) ||
      (term === 0x3c && source.startsWith('<!--', k))
    ) {
      hasLineBreak = true;
      stmtEnd = consumeLineBreak(source, skipToLineEnd(source, k + (term === 0x2f ? 2 : 4)));
    } else {
      return null;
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
      return null;
    }
  }

  return { stmtEnd, endedWithSemi, hasLineBreak };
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

    const afterQuote = scanJsStringLiteralEnd(source, strStart, quote);
    if (afterQuote < 0) break;

    const afterTrail = skipSameLineWsAndComments(source, afterQuote);
    const resolved = resolveDirectiveStatementEnd(source, afterTrail.pos, afterTrail.hasLineBreak);
    if (!resolved) break;

    insertAt = resolved.stmtEnd;
    cursor = resolved.stmtEnd;
    atLineStart =
      (resolved.hasLineBreak && !resolved.endedWithSemi) ||
      (resolved.stmtEnd > 0 && isJsLineTerminator(source.charCodeAt(resolved.stmtEnd - 1)));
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
