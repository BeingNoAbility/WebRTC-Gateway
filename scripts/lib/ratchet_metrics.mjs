/**
 * Deterministic SLOC lexer, oxc-parser ECMAScript-exact comment masking & per-function non-rollup
 * AST metrics (SLOC & Cognitive Complexity), and Go coverprofile weighted-block parser.
 */

import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);

// ---- Zero-dependency SLOC Lexer (Go / Vue template+style / JS fallback) ----

const SLOC_MODE = {
  CODE: 0,
  LINE_COMMENT: 1,
  BLOCK_COMMENT: 2,
  HTML_COMMENT: 3,
  STR_DOUBLE: 4,
  STR_SINGLE: 5,
  STR_BACKTICK: 6,
};

function advanceNonCodeMode(state, src, i, backtickEscapes) {
  const ch = src[i];
  const next = src[i + 1] || '';
  if (state.mode === SLOC_MODE.LINE_COMMENT) return 0;
  if (state.mode === SLOC_MODE.BLOCK_COMMENT) {
    if (ch === '*' && next === '/') {
      state.mode = SLOC_MODE.CODE;
      return 1;
    }
    return 0;
  }
  if (state.mode === SLOC_MODE.HTML_COMMENT) {
    if (ch === '-' && next === '-' && src[i + 2] === '>') {
      state.mode = SLOC_MODE.CODE;
      return 2;
    }
    return 0;
  }
  // String / backtick modes
  state.lineHasCode = true;
  const escaped =
    (state.mode !== SLOC_MODE.STR_BACKTICK || backtickEscapes) && ch === '\\';
  if (escaped) return 1;
  const closed =
    (state.mode === SLOC_MODE.STR_DOUBLE && ch === '"') ||
    (state.mode === SLOC_MODE.STR_SINGLE && ch === "'") ||
    (state.mode === SLOC_MODE.STR_BACKTICK && ch === '`');
  if (closed) state.mode = SLOC_MODE.CODE;
  return 0;
}

function advanceCodeMode(state, src, i, opts) {
  const ch = src[i];
  if (ch === ' ' || ch === '\t' || ch === '\f' || ch === '\v') return 0;
  const next = src[i + 1] || '';
  if (opts.allowHtmlComment && ch === '<' && next === '!' && src[i + 2] === '-' && src[i + 3] === '-') {
    state.mode = SLOC_MODE.HTML_COMMENT;
    return 3;
  }
  if (!opts.allowHtmlComment && ch === '/' && next === '/') {
    state.mode = SLOC_MODE.LINE_COMMENT;
    return 1;
  }
  if (ch === '/' && next === '*') {
    state.mode = SLOC_MODE.BLOCK_COMMENT;
    return 1;
  }
  state.lineHasCode = true;
  if (ch === '"') state.mode = SLOC_MODE.STR_DOUBLE;
  else if (opts.allowSingleQuote && ch === "'") state.mode = SLOC_MODE.STR_SINGLE;
  else if (ch === '`') state.mode = SLOC_MODE.STR_BACKTICK;
  return 0;
}

function scanCodeSloc(src, opts = {}) {
  const normOpts = {
    allowSingleQuote: opts.allowSingleQuote ?? true,
    allowHtmlComment: opts.allowHtmlComment ?? false,
    backtickEscapes: opts.backtickEscapes ?? true,
  };
  const state = { mode: SLOC_MODE.CODE, lineHasCode: false };
  let sloc = 0;

  for (let i = 0; i < src.length; i++) {
    const ch = src[i];
    if (ch === '\r') continue;
    if (ch === '\n') {
      if (state.lineHasCode) sloc++;
      state.lineHasCode = false;
      if (state.mode === SLOC_MODE.LINE_COMMENT) state.mode = SLOC_MODE.CODE;
      continue;
    }
    const skip =
      state.mode === SLOC_MODE.CODE
        ? advanceCodeMode(state, src, i, normOpts)
        : advanceNonCodeMode(state, src, i, normOpts.backtickEscapes);
    i += skip;
  }
  if (state.lineHasCode) sloc++;
  return sloc;
}

function maskRangesPreserveNewlines(src, sliceStart, sliceEnd, ranges) {
  const clamped = [];
  for (const [rawS, rawE] of ranges) {
    const s = Math.max(sliceStart, rawS);
    const e = Math.min(sliceEnd, rawE);
    if (e > s) clamped.push([s, e]);
  }
  if (clamped.length === 0) return src.slice(sliceStart, sliceEnd);
  clamped.sort((a, b) => a[0] - b[0]);

  let out = '';
  let cursor = sliceStart;
  for (const [s, e] of clamped) {
    if (e <= cursor) continue;
    const start = Math.max(s, cursor);
    if (start > cursor) out += src.slice(cursor, start);
    out += src.slice(start, e).replace(/[^\n]/g, ' ');
    cursor = e;
  }
  if (cursor < sliceEnd) out += src.slice(cursor, sliceEnd);
  return out;
}

function countNonEmptyLines(text) {
  let count = 0;
  let lineHasNonWs = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 10) {
      if (lineHasNonWs) count++;
      lineHasNonWs = false;
    } else if (c !== 13 && c !== 32 && c !== 9 && c !== 12 && c !== 11) {
      lineHasNonWs = true;
    }
  }
  if (lineHasNonWs) count++;
  return count;
}

export function extractVueScriptBlocks(vueSrc) {
  const blocks = [];
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = re.exec(vueSrc)) !== null) {
    const attrs = m[1] || '';
    const langMatch = attrs.match(/\blang\s*=\s*["']([^"']+)["']/i);
    const lang = langMatch ? langMatch[1].toLowerCase() : 'js';
    blocks.push({
      content: m[2],
      lang: lang === 'ts' || lang === 'tsx' ? lang : 'js',
    });
  }
  return blocks;
}

// ---- oxc-parser Per-Root Loader & ECMAScript-Exact Comment SLOC ----

const oxcParserCache = new Map();

export function loadOxcParser(rootDir) {
  const resolvedRoot = path.resolve(rootDir);
  if (oxcParserCache.has(resolvedRoot)) {
    return oxcParserCache.get(resolvedRoot);
  }
  const localPath = path.join(resolvedRoot, 'web', 'node_modules', 'oxc-parser');
  if (!fs.existsSync(localPath)) {
    oxcParserCache.set(resolvedRoot, null);
    return null;
  }
  const mod = require(localPath);
  oxcParserCache.set(resolvedRoot, mod);
  return mod;
}

export function parseJsTsSource(filename, src, oxcParser) {
  const ext = path.extname(filename).toLowerCase();
  const lang = ext === '.ts' || ext === '.tsx' ? 'ts' : 'js';
  const parsed = oxcParser.parseSync(filename, src, { lang });
  if (parsed.errors && parsed.errors.length > 0) {
    const first = parsed.errors[0];
    throw new Error(`oxc-parser failed on ${filename}: ${first.message || JSON.stringify(first)}`);
  }
  return parsed;
}

export function countJsTsSlocFromAst(src, parsed) {
  const commentRanges = (parsed.comments || []).map((c) => [c.start, c.end]);
  return countNonEmptyLines(maskRangesPreserveNewlines(src, 0, src.length, commentRanges));
}

export function countFileSloc(relPath, content, oxcParser = null) {
  if (relPath.endsWith('.go')) {
    return scanCodeSloc(content, { allowSingleQuote: true, allowHtmlComment: false, backtickEscapes: false });
  }
  if (relPath.endsWith('.vue')) {
    let total = 0;
    const tagRe = /<(script|style)\b([^>]*)>([\s\S]*?)<\/\1>/gi;
    let cursor = 0;
    let scriptIdx = 0;
    let m;
    while ((m = tagRe.exec(content)) !== null) {
      total += scanCodeSloc(content.slice(cursor, m.index), {
        allowSingleQuote: true,
        allowHtmlComment: true,
      });
      total += 2; // Opening and closing tag lines
      if (m[1].toLowerCase() === 'script' && oxcParser) {
        const langMatch = (m[2] || '').match(/\blang\s*=\s*["']([^"']+)["']/i);
        const lang = langMatch && (langMatch[1].toLowerCase() === 'ts' || langMatch[1].toLowerCase() === 'tsx')
          ? langMatch[1].toLowerCase()
          : 'js';
        const parsed = parseJsTsSource(`${relPath}.script${scriptIdx++}.${lang}`, m[3], oxcParser);
        total += countJsTsSlocFromAst(m[3], parsed);
      } else {
        total += scanCodeSloc(m[3], { allowSingleQuote: true, allowHtmlComment: false });
      }
      cursor = m.index + m[0].length;
    }
    total += scanCodeSloc(content.slice(cursor), { allowSingleQuote: true, allowHtmlComment: true });
    return total;
  }
  if (oxcParser && /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(relPath)) {
    return countJsTsSlocFromAst(content, parseJsTsSource(relPath, content, oxcParser));
  }
  return scanCodeSloc(content, { allowSingleQuote: true, allowHtmlComment: false, backtickEscapes: true });
}

// ---- Per-Function Non-Rollup SLOC & Cognitive Complexity (Includes Default Params) ----

const FN_NODE_TYPES = new Set(['FunctionDeclaration', 'FunctionExpression', 'ArrowFunctionExpression']);

const NESTED_CONTROL_TYPES = new Set([
  'ForStatement',
  'ForInStatement',
  'ForOfStatement',
  'WhileStatement',
  'DoWhileStatement',
  'SwitchStatement',
  'CatchClause',
  'ConditionalExpression',
]);

function getPropertyKeyName(key) {
  if (!key || typeof key !== 'object') return '<computed>';
  if (key.type === 'Identifier' || key.type === 'PrivateIdentifier') return key.name;
  if (key.type === 'Literal') return String(key.value);
  return '<computed>';
}

function getCalleeLabel(callee) {
  if (!callee || typeof callee !== 'object') return 'cb';
  if (callee.type === 'Identifier') return callee.name;
  if (callee.type === 'MemberExpression' && !callee.computed && callee.property?.name) {
    return callee.property.name;
  }
  return 'cb';
}

function forEachChildNode(node, visitor) {
  if (!node || typeof node !== 'object') return;
  for (const key of Object.keys(node)) {
    if (key === 'start' || key === 'end' || key === 'type' || key === 'loc' || key === 'range') continue;
    const val = node[key];
    if (!val) continue;
    if (Array.isArray(val)) {
      for (const item of val) {
        if (item && typeof item.type === 'string') visitor(item);
      }
    } else if (typeof val.type === 'string') {
      visitor(val);
    }
  }
}

function collectLogicalSequenceScore(expr) {
  let score = 0;
  function walk(node, parentOp) {
    if (!node || typeof node !== 'object') return;
    if (node.type === 'LogicalExpression') {
      if (node.operator !== parentOp) score += 1;
      walk(node.left, node.operator);
      walk(node.right, node.operator);
      return;
    }
    if (node.type === 'ParenthesizedExpression') {
      walk(node.expression, null);
    }
  }
  walk(expr, null);
  return score;
}

function computeOwnCognitiveAndChildRanges(fnNode, selfName) {
  let score = 0;
  const childFnRanges = [];

  function walk(node, nesting, skipLogicalRoot) {
    if (!node || typeof node !== 'object') return;
    if (FN_NODE_TYPES.has(node.type)) {
      if (typeof node.start === 'number' && typeof node.end === 'number') {
        childFnRanges.push([node.start, node.end]);
      }
      return;
    }
    if (node.type === 'IfStatement') {
      score += 1 + nesting;
      walk(node.test, nesting, false);
      walk(node.consequent, nesting + 1, false);
      let alt = node.alternate;
      while (alt) {
        score += 1;
        if (alt.type === 'IfStatement') {
          walk(alt.test, nesting, false);
          walk(alt.consequent, nesting + 1, false);
          alt = alt.alternate;
        } else {
          walk(alt, nesting + 1, false);
          alt = null;
        }
      }
      return;
    }
    if (NESTED_CONTROL_TYPES.has(node.type)) {
      score += 1 + nesting;
      forEachChildNode(node, (child) => walk(child, nesting + 1, false));
      return;
    }
    if ((node.type === 'BreakStatement' || node.type === 'ContinueStatement') && node.label) {
      score += 1;
      return;
    }
    if (node.type === 'LogicalExpression') {
      if (!skipLogicalRoot) score += collectLogicalSequenceScore(node);
      walk(node.left, nesting, true);
      walk(node.right, nesting, true);
      return;
    }
    if (selfName && node.type === 'CallExpression' && node.callee?.type === 'Identifier' && node.callee.name === selfName) {
      score += 1;
    }
    forEachChildNode(node, (child) => walk(child, nesting, false));
  }

  for (const param of fnNode.params || []) {
    walk(param, 0, false);
  }
  walk(fnNode.body, 0, false);
  return { cog: score, childFnRanges };
}

function computeOwnFunctionSloc(src, fnNode, childFnRanges, commentRanges) {
  const fnStart = fnNode.start;
  const fnEnd = fnNode.end;
  if (typeof fnStart !== 'number' || typeof fnEnd !== 'number' || fnEnd <= fnStart) return 0;
  const masked = maskRangesPreserveNewlines(src, fnStart, fnEnd, [...commentRanges, ...childFnRanges]);
  return countNonEmptyLines(masked);
}

export function analyzeJsTsFunctions(filename, src, oxcParser, sharedNameCounts = null, preParsed = null) {
  const parsed = preParsed || parseJsTsSource(filename, src, oxcParser);
  const commentRanges = (parsed.comments || []).map((c) => [c.start, c.end]);

  const results = [];
  const visitedFns = new WeakSet();
  const nameCounts = sharedNameCounts || new Map();

  function registerAndDescend(fnNode, rawName, selfName, className) {
    if (!fnNode || visitedFns.has(fnNode)) return;
    visitedFns.add(fnNode);
    const { cog, childFnRanges } = computeOwnCognitiveAndChildRanges(fnNode, selfName);
    const sloc = computeOwnFunctionSloc(src, fnNode, childFnRanges, commentRanges);
    const count = (nameCounts.get(rawName) || 0) + 1;
    nameCounts.set(rawName, count);
    const uniqueName = count === 1 ? rawName : `${rawName}#${count}`;
    results.push({ name: uniqueName, sloc, cog });
    for (const param of fnNode.params || []) {
      walk(param, uniqueName, className);
    }
    forEachChildNode(fnNode.body, (child) => walk(child, uniqueName, className));
  }

  function walk(node, scopePrefix, className) {
    if (!node || typeof node !== 'object') return;

    if (node.type === 'ClassDeclaration' || node.type === 'ClassExpression') {
      const nextClass = node.id?.name || className || 'AnonymousClass';
      forEachChildNode(node, (child) => walk(child, scopePrefix, nextClass));
      return;
    }

    if (node.type === 'MethodDefinition' && node.value && FN_NODE_TYPES.has(node.value.type)) {
      const label = className ? `${className}.${getPropertyKeyName(node.key)}` : getPropertyKeyName(node.key);
      registerAndDescend(node.value, scopePrefix ? `${scopePrefix} > ${label}` : label, null, className);
      return;
    }

    if (node.type === 'Property' && node.value && FN_NODE_TYPES.has(node.value.type)) {
      const key = getPropertyKeyName(node.key);
      registerAndDescend(
        node.value,
        scopePrefix ? `${scopePrefix} > ${key}` : key,
        node.value.id?.name || null,
        className
      );
      return;
    }

    if (node.type === 'VariableDeclarator' && node.init && FN_NODE_TYPES.has(node.init.type)) {
      const varName = node.id?.type === 'Identifier' ? node.id.name : '<anon>';
      registerAndDescend(node.init, scopePrefix ? `${scopePrefix} > ${varName}` : varName, varName, className);
      return;
    }

    if (node.type === 'CallExpression' && Array.isArray(node.arguments)) {
      walk(node.callee, scopePrefix, className);
      const calleeLabel = getCalleeLabel(node.callee);
      for (const arg of node.arguments) {
        if (arg && FN_NODE_TYPES.has(arg.type)) {
          const cbName = arg.id?.name || `<call:${calleeLabel}>`;
          registerAndDescend(
            arg,
            scopePrefix ? `${scopePrefix} > ${cbName}` : cbName,
            arg.id?.name || null,
            className
          );
        } else {
          walk(arg, scopePrefix, className);
        }
      }
      return;
    }

    if (FN_NODE_TYPES.has(node.type)) {
      const fnName = node.id?.name || '<anon>';
      registerAndDescend(
        node,
        scopePrefix ? `${scopePrefix} > ${fnName}` : fnName,
        node.id?.name || null,
        className
      );
      return;
    }

    forEachChildNode(node, (child) => walk(child, scopePrefix, className));
  }

  walk(parsed.program, '', '');
  return results;
}

// ---- Pure-JS Go Coverprofile Parser (Weighted Block Aggregation by (file, range)) ----

export function parseGoCoverProfile(profileText, modulePrefix = 'webrtc-gateway/') {
  const blocksByKey = new Map();
  const lines = profileText.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].trim();
    if (!line || line.startsWith('mode:')) continue;
    const m = line.match(/^([^:]+):(\d+\.\d+,\d+\.\d+)\s+(\d+)\s+(\d+)$/);
    if (!m) continue;
    const rawFile = m[1];
    const range = m[2];
    const stmts = Number(m[3]);
    const count = Number(m[4]);
    const key = `${rawFile}:${range}`;
    const prev = blocksByKey.get(key);
    if (prev) {
      prev.count += count;
    } else {
      blocksByKey.set(key, { rawFile, stmts, count });
    }
  }

  const pkgTotals = new Map();
  for (const { rawFile, stmts, count } of blocksByKey.values()) {
    const relFile = rawFile.startsWith(modulePrefix) ? rawFile.slice(modulePrefix.length) : rawFile;
    const slash = relFile.lastIndexOf('/');
    const pkg = slash > 0 ? relFile.slice(0, slash) : '.';
    let entry = pkgTotals.get(pkg);
    if (!entry) {
      entry = { totalStmts: 0, coveredStmts: 0 };
      pkgTotals.set(pkg, entry);
    }
    entry.totalStmts += stmts;
    if (count > 0) entry.coveredStmts += stmts;
  }

  const percentages = {};
  for (const pkg of [...pkgTotals.keys()].sort()) {
    const { totalStmts, coveredStmts } = pkgTotals.get(pkg);
    percentages[pkg] = totalStmts > 0 ? (coveredStmts / totalStmts) * 100 : 100;
  }
  return percentages;
}
