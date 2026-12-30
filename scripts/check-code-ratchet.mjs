#!/usr/bin/env node
/**
 * Unified Code Budget & Ratchet Machine Gate (Pre-v5.2.0 Hard Sunset).
 *
 * Enforces SLOC caps (prod-logic / data-ui / test), per-function SLOC & Cognitive Complexity caps,
 * temporary Go B-tier lint counts, quantized Go package coverage floors (with 3% anti-flake hysteresis),
 * mandatory anti-stale tightening (`--prune`), and hard v5.2.0 sunset validation.
 *
 * Usage:
 *   node scripts/check-code-ratchet.mjs [options]
 *     --write-baseline           Regenerate .code-ratchet.json from current measurements
 *     --prune                    Tighten/remove improved entries monotonically (never raises ceilings / lowers coverage floors)
 *     --go-coverprofile <path>   Validate Go per-package coverage against goCoverageFloors
 *     --go-lint-json <path>      Read pre-generated golangci-lint JSON output instead of invoking binary
 *     --strict-go-lint           Fail closed if golangci-lint v2 is unavailable (default in CI)
 *     --root <dir>               Override repository root (for isolated tests)
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  CORE_SECURITY_PACKAGES,
  MAX_STATE_MACHINE_EXEMPTIONS,
  RATCHET_FILENAME,
  validateRatchetForVersion,
} from './lib/ratchet_sunset.mjs';
import {
  analyzeJsTsFunctions,
  countFileSloc,
  countJsTsSlocFromAst,
  extractVueScriptBlocks,
  loadOxcParser,
  parseGoCoverProfile,
  parseJsTsSource,
} from './lib/ratchet_metrics.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_ROOT = path.resolve(__dirname, '..');

export const LIMITS = Object.freeze({
  file: {
    'prod-logic': { soft: 600, hard: 900 },
    'data-ui': { soft: 1000, hard: 1500 },
    test: { soft: 1200, hard: 2000 },
  },
  func: {
    slocSoft: 80,
    slocHard: 150,
    cogSoft: 25,
    cogHard: 45,
  },
  goCoverageHysteresisPct: 3,
});

const GO_RATCHET_LINTERS = new Set([
  'errcheck',
  'errchkjson',
  'errorlint',
  'exhaustive',
  'noctx',
  'unparam',
]);

const CODE_EXT_RE = /\.(?:go|ts|tsx|js|jsx|mjs|cjs|vue)$/i;
const GO_METHOD_DECL_RE = /^\s*func\s*\(\s*(?:[A-Za-z_]\w*\s+)?(\*?[A-Za-z_]\w*(?:\[[^\]]+\])?)\s*\)\s*([A-Za-z_]\w*)\b/;

export function classifyFileBucket(relPath) {
  const norm = relPath.replace(/\\/g, '/');
  if (!CODE_EXT_RE.test(norm)) return null;
  if (norm.endsWith('.d.ts')) return null;
  if (
    norm.startsWith('web/dist/') ||
    norm.startsWith('web/node_modules/') ||
    norm.startsWith('docs/node_modules/') ||
    norm.startsWith('docs/.vitepress/cache/') ||
    norm.startsWith('docs/.vitepress/dist/')
  ) {
    return null;
  }
  if (norm.endsWith('_test.go') || norm.startsWith('test/')) return 'test';
  if (
    norm === 'web/src/portal/i18n.ts' ||
    norm === 'docs/.vitepress/theme/config-generator/i18n.mjs' ||
    norm.endsWith('.vue')
  ) {
    return 'data-ui';
  }
  return 'prod-logic';
}

function listTrackedCodeFiles(rootDir, useGit) {
  if (useGit && fs.existsSync(path.join(rootDir, '.git'))) {
    const out = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], {
      cwd: rootDir,
    });
    return out
      .toString('utf8')
      .split('\0')
      .filter((rel) => rel && classifyFileBucket(rel) !== null)
      .filter((rel) => fs.existsSync(path.join(rootDir, rel)))
      .sort();
  }
  const files = [];
  function walk(dir) {
    for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
      if (ent.name === '.git' || ent.name === 'node_modules' || ent.name === 'dist' || ent.name === 'cache') {
        continue;
      }
      const full = path.join(dir, ent.name);
      if (ent.isDirectory()) walk(full);
      else if (ent.isFile()) {
        const rel = path.relative(rootDir, full).replace(/\\/g, '/');
        if (classifyFileBucket(rel) !== null) files.push(rel);
      }
    }
  }
  walk(rootDir);
  return files.sort();
}

function findGolangciLintBin() {
  const candidates = ['golangci-lint'];
  try {
    const gobin = execFileSync('go', ['env', 'GOBIN'], { encoding: 'utf8' }).trim();
    const gopath = execFileSync('go', ['env', 'GOPATH'], { encoding: 'utf8' }).trim();
    if (gobin) candidates.push(path.join(gobin, 'golangci-lint'));
    if (gopath) candidates.push(path.join(gopath, 'bin', 'golangci-lint'));
  } catch {
    // ignore if go is unavailable in isolated tests
  }
  for (const bin of candidates) {
    const probe = spawnSync(bin, ['--version'], { encoding: 'utf8' });
    const verOut = `${probe.stdout || ''}\n${probe.stderr || ''}`;
    if (probe.status === 0 && /\bversion\s+2\./i.test(verOut)) return bin;
  }
  return null;
}

function resolveGoMethodCanonicalName(rootDir, relFile, lineNum, fallbackName, lineCache) {
  if (!rootDir || lineNum <= 0) return fallbackName;
  const full = path.join(rootDir, relFile);
  if (!fs.existsSync(full)) return fallbackName;
  let lines = lineCache.get(relFile);
  if (!lines) {
    lines = fs.readFileSync(full, 'utf8').split(/\r?\n/);
    lineCache.set(relFile, lines);
  }
  const declLine = lines[lineNum - 1] || '';
  const m = declLine.match(GO_METHOD_DECL_RE);
  if (m && m[2] === fallbackName) {
    return `(${m[1]}).${m[2]}`;
  }
  return fallbackName;
}

export function parseGolangciRatchetIssues(rawJson, rootDir = null) {
  const parsed = JSON.parse(rawJson);
  const issues = Array.isArray(parsed.Issues) ? parsed.Issues : [];
  const goLintCounts = {};
  const cogByFileLine = new Map();
  const funlenByFileLine = new Map();

  for (const iss of issues) {
    const linter = iss.FromLinter;
    const file = String(iss.Pos?.Filename || '').replace(/\\/g, '/');
    const line = Number(iss.Pos?.Line || 0);
    const text = String(iss.Text || '');

    if (GO_RATCHET_LINTERS.has(linter)) {
      const key = `${file}::${linter}`;
      goLintCounts[key] = (goLintCounts[key] || 0) + 1;
    } else if (linter === 'gocognit') {
      const m = text.match(/cognitive complexity (\d+) of func `([^`]+)`/);
      if (!m) throw new Error(`Unrecognized gocognit output format at ${file}:${line}: ${text}`);
      cogByFileLine.set(`${file}:${line}`, { file, line, func: m[2], cog: Number(m[1]) });
    } else if (linter === 'funlen') {
      const m = text.match(/Function '([^']+)' is too long \((\d+) > \d+\)/);
      if (!m) throw new Error(`Unrecognized funlen output format at ${file}:${line}: ${text}`);
      funlenByFileLine.set(`${file}:${line}`, { file, line, func: m[1], sloc: Number(m[2]) });
    }
  }

  const goFunctions = {};
  const lineCache = new Map();
  const keyCounts = new Map();
  const seenLines = new Set([...cogByFileLine.keys(), ...funlenByFileLine.keys()]);

  for (const fl of [...seenLines].sort()) {
    const cogEntry = cogByFileLine.get(fl);
    const lenEntry = funlenByFileLine.get(fl);
    const file = cogEntry ? cogEntry.file : lenEntry.file;
    const line = cogEntry ? cogEntry.line : lenEntry.line;
    const canonicalFunc = cogEntry
      ? cogEntry.func
      : resolveGoMethodCanonicalName(rootDir, file, line, lenEntry.func, lineCache);
    const baseKey = `${file}::${canonicalFunc}`;
    const seen = (keyCounts.get(baseKey) || 0) + 1;
    keyCounts.set(baseKey, seen);
    const key = seen === 1 ? baseKey : `${baseKey}#${seen}`;
    const entry = {};
    if (lenEntry) entry.sloc = lenEntry.sloc;
    if (cogEntry) entry.cog = cogEntry.cog;
    goFunctions[key] = entry;
  }

  return { goLintCounts, goFunctions };
}

function collectGoRatchetData(rootDir, opts) {
  if (opts.goLintJsonPath) {
    const raw = fs.readFileSync(opts.goLintJsonPath, 'utf8');
    return { available: true, configExists: true, ...parseGolangciRatchetIssues(raw, rootDir) };
  }
  const cfgPath = path.join(rootDir, '.golangci.ratchet.yml');
  if (!fs.existsSync(cfgPath)) {
    return { available: false, configExists: false, goLintCounts: {}, goFunctions: {} };
  }
  const bin = findGolangciLintBin();
  if (!bin) {
    return { available: false, configExists: true, goLintCounts: {}, goFunctions: {} };
  }
  const res = spawnSync(
    bin,
    [
      'run',
      '--config',
      cfgPath,
      '--output.json.path=stdout',
      '--show-stats=false',
      '--issues-exit-code=0',
    ],
    { cwd: rootDir, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 }
  );
  if (res.status !== 0 || !res.stdout.trim()) {
    throw new Error(`golangci-lint ratchet execution failed (status=${res.status}): ${res.stderr}`);
  }
  return { available: true, configExists: true, ...parseGolangciRatchetIssues(res.stdout, rootDir) };
}

function sortObjectKeys(obj) {
  const out = {};
  for (const k of Object.keys(obj).sort()) out[k] = obj[k];
  return out;
}

function recordJsTsFunctions(rel, fns, funcViolations, warnings) {
  for (const fn of fns) {
    const exceedsSloc = fn.sloc > LIMITS.func.slocHard;
    const exceedsCog = fn.cog > LIMITS.func.cogHard;
    if (exceedsSloc || exceedsCog) {
      const entry = {};
      if (exceedsSloc) entry.sloc = fn.sloc;
      if (exceedsCog) entry.cog = fn.cog;
      funcViolations[`${rel}::${fn.name}`] = entry;
    } else if (fn.sloc > LIMITS.func.slocSoft || fn.cog > LIMITS.func.cogSoft) {
      warnings.push(`SOFT func [${rel}::${fn.name}]: SLOC=${fn.sloc}, Cog=${fn.cog}`);
    }
  }
}

function measureVueScripts(rel, content, oxcParser, fileMeasures, funcViolations, warnings) {
  const blocks = extractVueScriptBlocks(content);
  if (blocks.length === 0) return;
  const sharedNameCounts = new Map();
  let totalScriptSloc = 0;
  for (let idx = 0; idx < blocks.length; idx++) {
    const b = blocks[idx];
    const virtualName = `${rel}.script${idx}.${b.lang}`;
    const parsed = parseJsTsSource(virtualName, b.content, oxcParser);
    totalScriptSloc += countJsTsSlocFromAst(b.content, parsed);
    const fns = analyzeJsTsFunctions(virtualName, b.content, oxcParser, sharedNameCounts, parsed);
    recordJsTsFunctions(rel, fns, funcViolations, warnings);
  }
  fileMeasures.set(`${rel}::<script>`, { bucket: 'prod-logic', sloc: totalScriptSloc });
}

function measureWorkspace(rootDir, opts) {
  const files = listTrackedCodeFiles(rootDir, !opts.rootOverride);
  const oxcParser = loadOxcParser(rootDir);
  const fileMeasures = new Map();
  const funcViolations = {};
  const warnings = [];
  let missingOxcForJsTs = false;

  for (const rel of files) {
    const bucket = classifyFileBucket(rel);
    const content = fs.readFileSync(path.join(rootDir, rel), 'utf8');
    const isJsTs = /\.(?:ts|tsx|js|jsx|mjs|cjs)$/i.test(rel);
    const isJsTsProd = bucket === 'prod-logic' && isJsTs;
    const isVue = rel.endsWith('.vue');

    let preParsed = null;
    if ((isJsTs || isVue) && !oxcParser && (isJsTsProd || isVue)) {
      missingOxcForJsTs = true;
    }
    if (isJsTs && oxcParser) {
      preParsed = parseJsTsSource(rel, content, oxcParser);
    }

    const sloc = preParsed ? countJsTsSlocFromAst(content, preParsed) : countFileSloc(rel, content, oxcParser);
    const lim = LIMITS.file[bucket];
    fileMeasures.set(rel, { bucket, sloc });
    if (sloc > lim.soft && sloc <= lim.hard) {
      warnings.push(`SOFT file SLOC [${bucket}]: ${rel} (${sloc} > ${lim.soft})`);
    }

    if (isJsTsProd && oxcParser) {
      const fns = analyzeJsTsFunctions(rel, content, oxcParser, null, preParsed);
      recordJsTsFunctions(rel, fns, funcViolations, warnings);
    } else if (isVue && oxcParser) {
      measureVueScripts(rel, content, oxcParser, fileMeasures, funcViolations, warnings);
    }
  }

  return { fileMeasures, funcViolations, warnings, missingOxcForJsTs };
}

function buildExemptionMap(exemptions) {
  const map = new Map();
  for (const ex of exemptions?.stateMachines || []) {
    map.set(`${ex.file}::${ex.func}`, ex);
  }
  return map;
}

function evaluateFileRatchet(fileMeasures, baselineFiles, errors, stale) {
  const seen = new Set();
  for (const [key, { bucket, sloc }] of fileMeasures.entries()) {
    const hard = LIMITS.file[bucket].hard;
    const base = baselineFiles[key];
    if (base !== undefined) seen.add(key);

    if (sloc > hard) {
      if (base === undefined) {
        errors.push(`File SLOC exceeds hard limit [${bucket}]: ${key} (${sloc} > ${hard}; new debt forbidden)`);
      } else if (sloc > base) {
        errors.push(`File SLOC regressed above ratchet baseline: ${key} (${sloc} > baseline ${base})`);
      } else if (sloc < base) {
        stale.push(`File SLOC improved: ${key} (${sloc} < baseline ${base}); run --prune`);
      }
    } else if (base !== undefined) {
      stale.push(`File SLOC retired under hard limit (${hard}): ${key} (${sloc}); run --prune`);
    }
  }
  for (const key of Object.keys(baselineFiles)) {
    if (!seen.has(key)) {
      stale.push(`Baseline file no longer exists: ${key}; run --prune`);
    }
  }
}

function evaluateExemptFunc(key, actual, base, ex, errors, stale) {
  if (base !== undefined) {
    stale.push(`Exempt state machine should not remain in functions baseline: ${key}; run --prune`);
  }
  if (!actual) return;
  if (actual.cog !== undefined && actual.cog > ex.maxCog) {
    errors.push(`Exempt state machine Cog regressed: ${key} (${actual.cog} > maxCog ${ex.maxCog})`);
  }
  if (actual.sloc !== undefined && actual.sloc > ex.maxSloc) {
    errors.push(`Exempt state machine SLOC regressed: ${key} (${actual.sloc} > maxSloc ${ex.maxSloc})`);
  }
}

function compareFuncMetric(key, metric, aVal, bVal, errors, stale) {
  if (aVal !== undefined && bVal === undefined) {
    errors.push(`Function ${metric} newly exceeded hard cap: ${key} (${metric}=${aVal})`);
  } else if (aVal === undefined && bVal !== undefined) {
    stale.push(`Function ${metric} retired under hard cap: ${key}; run --prune`);
  } else if (aVal !== undefined && bVal !== undefined) {
    if (aVal > bVal) {
      errors.push(`Function ${metric} regressed above baseline: ${key} (${aVal} > ${bVal})`);
    } else if (aVal < bVal) {
      stale.push(`Function ${metric} improved: ${key} (${metric} ${aVal} < ${bVal}); run --prune`);
    }
  }
}

function evaluateFuncRatchet(actualFuncs, baselineFuncs, exemptionMap, goLintAvailable, errors, stale) {
  const allKeys = new Set([...Object.keys(actualFuncs), ...Object.keys(baselineFuncs)]);
  for (const key of [...allKeys].sort()) {
    if (key.includes('.go::') && !goLintAvailable) continue;
    const actual = actualFuncs[key];
    const base = baselineFuncs[key];
    const ex = exemptionMap.get(key);
    if (ex) {
      evaluateExemptFunc(key, actual, base, ex, errors, stale);
      continue;
    }
    if (actual && !base) {
      errors.push(
        `Function exceeds hard cap (SLOC ${LIMITS.func.slocHard} / Cog ${LIMITS.func.cogHard}): ${key} (${JSON.stringify(actual)}; new debt forbidden)`
      );
      continue;
    }
    if (!actual && base) {
      stale.push(`Function debt retired under hard cap: ${key}; run --prune`);
      continue;
    }
    compareFuncMetric(key, 'sloc', actual.sloc, base.sloc, errors, stale);
    compareFuncMetric(key, 'cog', actual.cog, base.cog, errors, stale);
  }
}

function evaluateGoLintRatchet(actualGoLint, baselineGoLint, errors, stale) {
  const allKeys = new Set([...Object.keys(actualGoLint), ...Object.keys(baselineGoLint)]);
  for (const key of [...allKeys].sort()) {
    const actual = actualGoLint[key] || 0;
    const base = baselineGoLint[key] || 0;
    if (actual > base) {
      errors.push(`Go lint debt regressed: ${key} (${actual} > baseline ${base})`);
    } else if (actual < base) {
      stale.push(`Go lint debt reduced: ${key} (${actual} < baseline ${base}); run --prune`);
    }
  }
}

function packageHasProdGoFiles(rootDir, pkg) {
  const pkgDir = path.join(rootDir, pkg);
  if (!fs.existsSync(pkgDir) || !fs.statSync(pkgDir).isDirectory()) return false;
  return fs.readdirSync(pkgDir).some((name) => name.endsWith('.go') && !name.endsWith('_test.go'));
}

function evaluateGoCoverageRatchet(actualCov, baselineFloors, rootDir, errors, stale) {
  const allPkgs = new Set([...Object.keys(actualCov), ...Object.keys(baselineFloors)]);
  for (const pkg of [...allPkgs].sort()) {
    const actual = actualCov[pkg];
    const floor = baselineFloors[pkg];
    if (actual === undefined) {
      if (packageHasProdGoFiles(rootDir, pkg)) {
        errors.push(
          `Go package ${pkg} exists on disk but is missing from coverprofile (partial coverprofile rejected Fail-Closed)`
        );
      } else {
        stale.push(`Go coverage baseline package removed from repository: ${pkg}; run --prune`);
      }
      continue;
    }
    if (floor === undefined) {
      errors.push(`New Go package missing from goCoverageFloors: ${pkg} (${actual.toFixed(1)}%); run --prune`);
      continue;
    }
    if (actual < floor) {
      errors.push(`Go package coverage regressed: ${pkg} (${actual.toFixed(1)}% < floor ${floor}%)`);
    } else if (actual >= floor + LIMITS.goCoverageHysteresisPct) {
      const nextFloor = Math.max(floor, Math.floor(actual - 1));
      if (nextFloor > floor) {
        stale.push(
          `Go package coverage improved (>= +${LIMITS.goCoverageHysteresisPct}%): ${pkg} (${actual.toFixed(1)}%, floor ${floor}% -> ${nextFloor}%); run --prune`
        );
      }
    }
  }
}

function buildPrunedBaseline(prevData, fileMeasures, allFuncs, goData, actualCov) {
  const exemptionMap = buildExemptionMap(prevData.exemptions);
  const nextFiles = {};
  for (const [key, { bucket, sloc }] of fileMeasures.entries()) {
    if (sloc > LIMITS.file[bucket].hard && prevData.files[key] !== undefined) {
      nextFiles[key] = Math.min(prevData.files[key], sloc);
    }
  }

  const nextFuncs = {};
  for (const [key, base] of Object.entries(prevData.functions)) {
    if (exemptionMap.has(key)) continue;
    if (key.includes('.go::') && !goData.available) {
      nextFuncs[key] = base;
      continue;
    }
    const actual = allFuncs[key];
    if (!actual) continue;
    const merged = {};
    if (actual.sloc !== undefined && base.sloc !== undefined) merged.sloc = Math.min(base.sloc, actual.sloc);
    if (actual.cog !== undefined && base.cog !== undefined) merged.cog = Math.min(base.cog, actual.cog);
    if (Object.keys(merged).length > 0) nextFuncs[key] = merged;
  }

  const nextGoLint = goData.available ? {} : { ...prevData.goLint };
  if (goData.available) {
    for (const [key, base] of Object.entries(prevData.goLint)) {
      const actual = goData.goLintCounts[key] || 0;
      if (actual > 0) nextGoLint[key] = Math.min(base, actual);
    }
  }

  const nextCovFloors = { ...prevData.goCoverageFloors };
  if (actualCov) {
    for (const [pkg, actual] of Object.entries(actualCov)) {
      const prevFloor = nextCovFloors[pkg];
      const quantized = Math.max(0, Math.floor(actual - 1));
      if (prevFloor === undefined) {
        nextCovFloors[pkg] = quantized;
      } else if (actual >= prevFloor + LIMITS.goCoverageHysteresisPct) {
        nextCovFloors[pkg] = Math.max(prevFloor, quantized);
      }
    }
    for (const pkg of Object.keys(nextCovFloors)) {
      if (actualCov[pkg] === undefined) delete nextCovFloors[pkg];
    }
  }

  return {
    schemaVersion: 1,
    sunsetVersion: '5.2.0',
    coreSecurityPackages: [...CORE_SECURITY_PACKAGES],
    exemptions: prevData.exemptions,
    files: sortObjectKeys(nextFiles),
    functions: sortObjectKeys(nextFuncs),
    goLint: sortObjectKeys(nextGoLint),
    goCoverageFloors: sortObjectKeys(nextCovFloors),
  };
}

function buildFreshBaseline(fileMeasures, allFuncs, goData, actualCov, prevExemptions) {
  const exemptions = prevExemptions || { stateMachines: [] };
  const exemptionMap = buildExemptionMap(exemptions);

  const files = {};
  for (const [key, { bucket, sloc }] of fileMeasures.entries()) {
    if (sloc > LIMITS.file[bucket].hard) files[key] = sloc;
  }
  const functions = {};
  for (const [key, entry] of Object.entries(allFuncs)) {
    if (!exemptionMap.has(key)) functions[key] = entry;
  }
  const goCoverageFloors = {};
  if (actualCov) {
    for (const [pkg, pct] of Object.entries(actualCov)) {
      goCoverageFloors[pkg] = Math.max(0, Math.floor(pct - 1));
    }
  }
  return {
    schemaVersion: 1,
    sunsetVersion: '5.2.0',
    coreSecurityPackages: [...CORE_SECURITY_PACKAGES],
    exemptions,
    files: sortObjectKeys(files),
    functions: sortObjectKeys(functions),
    goLint: sortObjectKeys(goData.goLintCounts),
    goCoverageFloors: sortObjectKeys(goCoverageFloors),
  };
}

export function runRatchet(opts = {}) {
  const rootDir = opts.rootDir ? path.resolve(opts.rootDir) : DEFAULT_ROOT;
  const strictGoLint = Boolean(opts.strictGoLint || process.env.CI === 'true' || process.env.CI === '1');
  const strictOxc = Boolean(opts.strictOxc || process.env.CI === 'true' || process.env.CI === '1');
  const versionStr = fs.existsSync(path.join(rootDir, 'VERSION'))
    ? fs.readFileSync(path.join(rootDir, 'VERSION'), 'utf8').trim()
    : '0.0.0';

  const { fileMeasures, funcViolations, warnings, missingOxcForJsTs } = measureWorkspace(rootDir, {
    rootOverride: Boolean(opts.rootDir),
  });
  const errors = [];
  const stale = [];

  if (missingOxcForJsTs) {
    const msg = 'web/node_modules/oxc-parser is not installed (run: npm --prefix web ci)';
    if (strictOxc || opts.writeBaseline || opts.prune) errors.push(msg);
    else warnings.push(`WARN: ${msg}; skipping TS/JS function AST checks`);
  }

  const goData = collectGoRatchetData(rootDir, opts);
  if (!goData.available && goData.configExists) {
    const msg = 'golangci-lint v2 is not installed (install v2.16.0 for Go B-tier & function ratchet)';
    if (strictGoLint || opts.writeBaseline) errors.push(msg);
    else warnings.push(`WARN: ${msg}; skipping Go B-tier & function checks locally`);
  }

  const allFuncs = { ...funcViolations, ...goData.goFunctions };
  const actualCov = opts.goCoverProfilePath
    ? parseGoCoverProfile(fs.readFileSync(opts.goCoverProfilePath, 'utf8'))
    : null;

  const ratchetPath = path.join(rootDir, RATCHET_FILENAME);

  if (opts.writeBaseline) {
    if (errors.length > 0) return { ok: false, errors, stale, warnings };
    const existing = fs.existsSync(ratchetPath) ? JSON.parse(fs.readFileSync(ratchetPath, 'utf8')) : null;
    const fresh = buildFreshBaseline(fileMeasures, allFuncs, goData, actualCov, existing?.exemptions);
    fs.writeFileSync(ratchetPath, `${JSON.stringify(fresh, null, 2)}\n`);
    return { ok: true, errors: [], stale: [], warnings, written: fresh };
  }

  const sunsetCheck = validateRatchetForVersion(rootDir, versionStr);
  if (!sunsetCheck.ok) {
    return { ok: false, errors: [...errors, ...sunsetCheck.errors], stale, warnings };
  }
  const baseline = sunsetCheck.data;

  const hasBaselineGoDebt =
    Object.keys(baseline.goLint).length > 0 ||
    Object.keys(baseline.functions).some((k) => k.includes('.go::'));
  if (!goData.configExists && hasBaselineGoDebt) {
    errors.push(
      `Missing .golangci.ratchet.yml while ${RATCHET_FILENAME} still tracks Go lint/function debt (Fail-Closed)`
    );
  }

  const exemptionMap = buildExemptionMap(baseline.exemptions);
  evaluateFileRatchet(fileMeasures, baseline.files, errors, stale);
  evaluateFuncRatchet(allFuncs, baseline.functions, exemptionMap, goData.available, errors, stale);
  if (goData.available) {
    evaluateGoLintRatchet(goData.goLintCounts, baseline.goLint, errors, stale);
  }
  if (actualCov) {
    evaluateGoCoverageRatchet(actualCov, baseline.goCoverageFloors, rootDir, errors, stale);
  }

  if (opts.prune) {
    if (errors.length > 0) return { ok: false, errors, stale, warnings };
    const pruned = buildPrunedBaseline(baseline, fileMeasures, allFuncs, goData, actualCov);
    fs.writeFileSync(ratchetPath, `${JSON.stringify(pruned, null, 2)}\n`);
    return { ok: true, errors: [], stale: [], warnings, pruned };
  }

  return {
    ok: errors.length === 0 && stale.length === 0,
    errors,
    stale,
    warnings,
    stats: {
      filesChecked: fileMeasures.size,
      fileDebt: Object.keys(baseline.files).length,
      funcDebt: Object.keys(baseline.functions).length,
      goLintDebt: Object.keys(baseline.goLint).length,
      exemptions: baseline.exemptions.stateMachines.length,
    },
  };
}

function requireOptionValue(argv, idx, flagName) {
  if (idx + 1 >= argv.length || !argv[idx + 1] || argv[idx + 1].startsWith('-')) {
    console.error(`ERROR: ${flagName} requires a value`);
    process.exit(2);
  }
  return argv[idx + 1];
}

function parseCliArgs(argv) {
  const opts = {
    writeBaseline: false,
    prune: false,
    strictGoLint: false,
    goCoverProfilePath: null,
    goLintJsonPath: null,
    rootDir: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--write-baseline') opts.writeBaseline = true;
    else if (a === '--prune') opts.prune = true;
    else if (a === '--strict-go-lint') opts.strictGoLint = true;
    else if (a === '--go-coverprofile') {
      opts.goCoverProfilePath = requireOptionValue(argv, i, '--go-coverprofile');
      i++;
    } else if (a === '--go-lint-json') {
      opts.goLintJsonPath = requireOptionValue(argv, i, '--go-lint-json');
      i++;
    } else if (a === '--root') {
      opts.rootDir = requireOptionValue(argv, i, '--root');
      i++;
    } else {
      console.error(`ERROR: unknown argument "${a}"`);
      process.exit(2);
    }
  }
  return opts;
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const opts = parseCliArgs(process.argv.slice(2));
  const res = runRatchet(opts);
  for (const w of res.warnings) {
    if (w.startsWith('WARN:')) console.warn(w);
  }
  if (!res.ok) {
    for (const e of res.errors) console.error(`FAIL: ${e}`);
    for (const s of res.stale) console.error(`STALE: ${s}`);
    process.exit(1);
  }
  if (opts.writeBaseline) {
    console.log(`PASS: wrote fresh ${RATCHET_FILENAME}`);
  } else if (opts.prune) {
    console.log(`PASS: pruned ${RATCHET_FILENAME}`);
  } else {
    const s = res.stats;
    console.log(
      `PASS: code ratchet verified (${s.filesChecked} files checked; debt: files=${s.fileDebt}, funcs=${s.funcDebt}, goLint=${s.goLintDebt}, stateMachineExemptions=${s.exemptions}/${MAX_STATE_MACHINE_EXEMPTIONS})`
    );
  }
}
