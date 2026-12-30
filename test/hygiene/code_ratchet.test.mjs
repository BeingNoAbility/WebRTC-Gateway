import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  analyzeJsTsFunctions,
  countFileSloc,
  loadOxcParser,
  parseGoCoverProfile,
} from '../../scripts/lib/ratchet_metrics.mjs';
import {
  CORE_SECURITY_PACKAGES,
  validateRatchetForVersion,
} from '../../scripts/lib/ratchet_sunset.mjs';
import {
  parseGolangciRatchetIssues,
  runRatchet,
} from '../../scripts/check-code-ratchet.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const repoRoot = path.resolve(__dirname, '..', '..');

function makeTempRepo(version = '5.1.0', withOxc = true) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'webrtc-ratchet-test-'));
  fs.writeFileSync(path.join(dir, 'VERSION'), `${version}\n`);
  if (withOxc) {
    fs.mkdirSync(path.join(dir, 'web'), { recursive: true });
    fs.symlinkSync(path.join(repoRoot, 'web', 'node_modules'), path.join(dir, 'web', 'node_modules'));
  }
  return dir;
}

function writeBaseline(dir, overrides = {}) {
  const base = {
    schemaVersion: 1,
    sunsetVersion: '5.2.0',
    coreSecurityPackages: [...CORE_SECURITY_PACKAGES],
    exemptions: { stateMachines: [] },
    files: {},
    functions: {},
    goLint: {},
    goCoverageFloors: {},
    ...overrides,
  };
  fs.writeFileSync(path.join(dir, '.code-ratchet.json'), `${JSON.stringify(base, null, 2)}\n`);
}

function makeSimpleGoLines(n) {
  const lines = ['package demo', '', 'func small() int {', '  x := 0'];
  for (let i = 0; i < n; i++) lines.push(`  x += ${i}`);
  lines.push('  return x', '}');
  return lines.join('\n') + '\n';
}

function makeComplexJsFunc(name, branches) {
  const body = [];
  for (let i = 0; i < branches; i++) {
    body.push(`  if (x === ${i}) { r += ${i}; }`);
  }
  return `export function ${name}(x) {\n  let r = 0;\n${body.join('\n')}\n  return r;\n}\n`;
}

test('SLOC measurement uses ECMAScript-exact oxc comment masking (defeats /[/*]/ regex bypass) and handles Go/Vue', () => {
  const oxc = loadOxcParser(repoRoot);
  assert.ok(oxc, 'oxc-parser must be installed in web/node_modules');

  // Adversarial MF-1: regex containing `/*` and `'` must NOT swallow subsequent lines or inflate SLOC!
  const evilLines = ['export const re = /[/*]/;', "export const re2 = /['()*]/g;"];
  for (let i = 0; i < 950; i++) evilLines.push(`export const v${i} = ${i};`);
  evilLines.push('// trailing comment');
  const evilSrc = `${evilLines.join('\n')}\n`;
  assert.equal(countFileSloc('web/src/evil.ts', evilSrc, oxc), 952);

  const goSrc = [
    'package p',
    '// doc comment',
    'const raw = `// inside raw string',
    'line 2`',
    '/* block */',
    'var a = 1',
  ].join('\n');
  assert.equal(countFileSloc('pkg/demo/a.go', goSrc), 4);

  const vueSrc = [
    '<template>',
    '  <!-- HTML comment -->',
    '  <div>hello</div>',
    '</template>',
    '<script setup>',
    'const re = /[/*]/;',
    '// js comment',
    'const msg = "hi";',
    '</script>',
    '<style>',
    '/* css comment */',
    '.a { color: red; }',
    '</style>',
  ].join('\n');
  assert.equal(countFileSloc('docs/Demo.vue', vueSrc, oxc), 10);
});

test('oxc-parser AST metrics enforce per-function non-rollup, avoid Property double-count, and inspect default params (MF-2)', () => {
  const oxc = loadOxcParser(repoRoot);
  assert.ok(oxc);

  const innerLines = Array.from({ length: 40 }, (_, i) => `      if (n === ${i}) return ${i};`).join('\n');
  const src = `
export function installWrapper(cfg) {
  const obj = {
    methodA(n) {
${innerLines}
      return -1;
    },
    get propB() {
      return cfg.ok ? 1 : 0;
    },
  };
  return obj;
}
`;
  const fns = analyzeJsTsFunctions('web/src/patch/sample.ts', src, oxc);
  assert.deepEqual(
    fns.map((f) => f.name),
    ['installWrapper', 'installWrapper > methodA', 'installWrapper > propB']
  );
  const outer = fns.find((f) => f.name === 'installWrapper');
  const methodA = fns.find((f) => f.name === 'installWrapper > methodA');
  assert.ok(outer.sloc <= 10, `outer factory own SLOC should be small, got ${outer.sloc}`);
  assert.equal(outer.cog, 0, 'outer factory must not inherit child cognitive complexity');
  assert.equal(methodA.cog, 40, 'child method must retain exact own cognitive complexity');
  assert.ok(methodA.sloc >= 42, `child method own SLOC expected >= 42, got ${methodA.sloc}`);

  // Adversarial MF-2: high-complexity default-parameter function MUST be detected and NOT escape!
  const paramBranches = Array.from({ length: 50 }, (_, i) => `  if (x === ${i}) return ${i};`).join('\n');
  const defaultParamSrc = `export function innocent(fn = (x) => {\n${paramBranches}\n  return -1;\n}) { return fn(1); }\n`;
  const dpFns = analyzeJsTsFunctions('web/src/patch/dp.ts', defaultParamSrc, oxc);
  assert.equal(dpFns.length, 2);
  assert.equal(dpFns[0].cog, 0);
  assert.equal(dpFns[1].cog, 50, 'default parameter arrow function must be measured for cognitive complexity');
});

test('Go funlen receiver canonicalization prevents key-flipping deadlock and throws on malformed output (MF-4 & MF-8)', () => {
  const dir = makeTempRepo('5.1.0');
  try {
    fs.mkdirSync(path.join(dir, 'pkg', 'proxy'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'pkg', 'proxy', 'ws_proxy.go'),
      ['package proxy', '', 'type WSProxy struct{}', 'func (wp *WSProxy) HandleStream() {}', ''].join('\n')
    );
    const funlenOnlyJson = JSON.stringify({
      Issues: [
        {
          FromLinter: 'funlen',
          Pos: { Filename: 'pkg/proxy/ws_proxy.go', Line: 4 },
          Text: "Function 'HandleStream' is too long (180 > 150)",
        },
      ],
    });
    const parsed = parseGolangciRatchetIssues(funlenOnlyJson, dir);
    assert.deepEqual(parsed.goFunctions, {
      'pkg/proxy/ws_proxy.go::(*WSProxy).HandleStream': { sloc: 180 },
    });

    // Verify pruning succeeds smoothly when Cog drops <= 45 and only funlen remains!
    const lintPath = path.join(dir, 'gl.json');
    fs.writeFileSync(lintPath, funlenOnlyJson);
    writeBaseline(dir, {
      functions: {
        'pkg/proxy/ws_proxy.go::(*WSProxy).HandleStream': { sloc: 466, cog: 259 },
      },
    });
    const prunedRes = runRatchet({ rootDir: dir, goLintJsonPath: lintPath, prune: true });
    assert.equal(prunedRes.ok, true);
    const after = JSON.parse(fs.readFileSync(path.join(dir, '.code-ratchet.json'), 'utf8'));
    assert.deepEqual(after.functions, {
      'pkg/proxy/ws_proxy.go::(*WSProxy).HandleStream': { sloc: 180 },
    });

    // Malformed gocognit/funlen message MUST throw Fail-Closed (never silently drop).
    assert.throws(
      () =>
        parseGolangciRatchetIssues(
          JSON.stringify({
            Issues: [{ FromLinter: 'funlen', Pos: { Filename: 'a.go', Line: 1 }, Text: 'unexpected format' }],
          }),
          dir
        ),
      /Unrecognized funlen output format/
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('ratchet engine rejects new over-limit files/functions, Vue multi-script overflow, missing .golangci.ratchet.yml, and schema tampering (MF-5, MF-7, SF-1, SF-2)', () => {
  const dir = makeTempRepo('5.1.0');
  try {
    // 1. Unlisted over-limit prod file (> 900 SLOC) fails closed.
    fs.mkdirSync(path.join(dir, 'pkg', 'demo'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'pkg', 'demo', 'big.go'), makeSimpleGoLines(910));
    writeBaseline(dir);
    let res = runRatchet({ rootDir: dir, strictOxc: true });
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('pkg/demo/big.go') && e.includes('exceeds hard limit')));

    // 2. Listed at exact SLOC passes; regressing fails; shrinking triggers stale until --prune.
    const exactSloc = countFileSloc('pkg/demo/big.go', fs.readFileSync(path.join(dir, 'pkg', 'demo', 'big.go'), 'utf8'));
    writeBaseline(dir, { files: { 'pkg/demo/big.go': exactSloc } });
    res = runRatchet({ rootDir: dir, strictOxc: true });
    assert.equal(res.ok, true);

    fs.writeFileSync(path.join(dir, 'pkg', 'demo', 'big.go'), makeSimpleGoLines(920));
    res = runRatchet({ rootDir: dir, strictOxc: true });
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('regressed above ratchet baseline')));

    fs.writeFileSync(path.join(dir, 'pkg', 'demo', 'big.go'), makeSimpleGoLines(905));
    res = runRatchet({ rootDir: dir, strictOxc: true });
    assert.equal(res.ok, false);
    assert.ok(res.stale.some((s) => s.includes('File SLOC improved')));

    res = runRatchet({ rootDir: dir, strictOxc: true, prune: true });
    assert.equal(res.ok, true);
    res = runRatchet({ rootDir: dir, strictOxc: true });
    assert.equal(res.ok, true);

    // 3. Adversarial MF-5: string/negative tampering in .code-ratchet.json MUST fail closed!
    writeBaseline(dir, { files: { 'pkg/demo/big.go': 'disabled' } });
    res = runRatchet({ rootDir: dir, strictOxc: true });
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('must be a positive integer')));

    writeBaseline(dir, { goCoverageFloors: { 'pkg/mux': -999 } });
    res = runRatchet({ rootDir: dir, strictOxc: true });
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('must be an integer in [0, 100]')));

    writeBaseline(dir, { functions: { 'scripts/a.mjs::fn': { sloc: 'nope' } } });
    res = runRatchet({ rootDir: dir, strictOxc: true });
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('must be a positive integer')));

    // 4. Adversarial MF-7: deleting .golangci.ratchet.yml while Go debt exists MUST fail closed!
    writeBaseline(dir, {
      files: { 'pkg/demo/big.go': countFileSloc('pkg/demo/big.go', fs.readFileSync(path.join(dir, 'pkg', 'demo', 'big.go'), 'utf8')) },
      goLint: { 'pkg/proxy/ws_proxy.go::errorlint': 5 },
    });
    res = runRatchet({ rootDir: dir, strictOxc: true, strictGoLint: true });
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('Missing .golangci.ratchet.yml')));

    // 5. Unlisted over-complexity JS function (> Cog 45) & Vue multi-<script> accumulation (SF-1)
    writeBaseline(dir, {
      files: { 'pkg/demo/big.go': countFileSloc('pkg/demo/big.go', fs.readFileSync(path.join(dir, 'pkg', 'demo', 'big.go'), 'utf8')) },
    });
    fs.mkdirSync(path.join(dir, 'scripts'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'scripts', 'complex.mjs'), makeComplexJsFunc('tooComplex', 48));
    res = runRatchet({ rootDir: dir, strictOxc: true });
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('scripts/complex.mjs::tooComplex')));
    fs.unlinkSync(path.join(dir, 'scripts', 'complex.mjs'));

    fs.mkdirSync(path.join(dir, 'docs'), { recursive: true });
    const blockA = Array.from({ length: 500 }, (_, i) => `const a${i} = ${i};`).join('\n');
    const blockB = Array.from({ length: 450 }, (_, i) => `const b${i} = ${i};`).join('\n');
    fs.writeFileSync(
      path.join(dir, 'docs', 'Dual.vue'),
      `<template><div/></template>\n<script>\n${blockA}\n</script>\n<script setup>\n${blockB}\n</script>\n`
    );
    res = runRatchet({ rootDir: dir, strictOxc: true });
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('docs/Dual.vue::<script>') && e.includes('950 > 900')));
    fs.unlinkSync(path.join(dir, 'docs', 'Dual.vue'));

    // 6. State-machine exemption quota (> 3) & duplicate entries fail closed.
    writeBaseline(dir, {
      exemptions: {
        stateMachines: [
          { file: 'web/src/f.ts', func: 'fn', maxSloc: 200, maxCog: 100, justification: 'Valid single-pass tokenizer.' },
          { file: 'web/src/f.ts', func: 'fn', maxSloc: 200, maxCog: 100, justification: 'Duplicate entry must fail.' },
        ],
      },
    });
    res = runRatchet({ rootDir: dir, strictOxc: true });
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('duplicate entry')));
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('loadOxcParser isolates cache per rootDir and CLI exits 2 on missing option values (SF-2 & SF-3)', () => {
  const emptyDir = makeTempRepo('5.1.0', false);
  try {
    // Loading real repo first MUST NOT leak cached oxc-parser into emptyDir!
    assert.ok(loadOxcParser(repoRoot));
    assert.equal(loadOxcParser(emptyDir), null);
  } finally {
    fs.rmSync(emptyDir, { recursive: true, force: true });
  }

  for (const flag of ['--go-coverprofile', '--go-lint-json', '--root']) {
    const proc = spawnSync('node', [path.join(repoRoot, 'scripts', 'check-code-ratchet.mjs'), flag], {
      encoding: 'utf8',
    });
    assert.equal(proc.status, 2, `${flag} without value must exit 2`);
  }
});

test('Go coverage hysteresis ratchet tolerates +2.9% jitter, blocks partial coverprofile --prune (MF-6), and prunes monotonically', () => {
  const dir = makeTempRepo('5.1.0');
  try {
    fs.mkdirSync(path.join(dir, 'pkg', 'mux'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'pkg', 'mux', 'a.go'), 'package mux\nfunc f() {}\n');
    fs.mkdirSync(path.join(dir, 'pkg', 'agent'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'pkg', 'agent', 'a.go'), 'package agent\nfunc g() {}\n');

    const writeCov = (covered, total, includeAgent = true) => {
      const p = path.join(dir, 'cover.out');
      const lines = ['mode: atomic'];
      lines.push(`webrtc-gateway/pkg/mux/a.go:1.1,10.1 ${covered} 1`);
      if (total > covered) {
        lines.push(`webrtc-gateway/pkg/mux/a.go:11.1,20.1 ${total - covered} 0`);
      }
      if (includeAgent) {
        lines.push('webrtc-gateway/pkg/agent/a.go:1.1,10.1 80 1');
        lines.push('webrtc-gateway/pkg/agent/a.go:11.1,20.1 20 0');
      }
      fs.writeFileSync(p, `${lines.join('\n')}\n`);
      return p;
    };

    writeBaseline(dir, { goCoverageFloors: { 'pkg/mux': 75, 'pkg/agent': 79 } });

    // Adversarial MF-6: partial coverprofile omitting existing pkg/agent MUST fail closed and NOT delete floor on --prune!
    const partialCov = writeCov(76, 100, false);
    let res = runRatchet({ rootDir: dir, goCoverProfilePath: partialCov, prune: true });
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('pkg/agent') && e.includes('partial coverprofile')));
    const preserved = JSON.parse(fs.readFileSync(path.join(dir, '.code-ratchet.json'), 'utf8'));
    assert.equal(preserved.goCoverageFloors['pkg/agent'], 79);

    // 75.0% -> PASS; 77.9% (< 75 + 3 hysteresis) -> PASS with no stale flake
    assert.equal(runRatchet({ rootDir: dir, goCoverProfilePath: writeCov(75, 100) }).ok, true);
    assert.equal(runRatchet({ rootDir: dir, goCoverProfilePath: writeCov(779, 1000) }).ok, true);

    // 74.9% (< floor 75) -> FAIL regression
    res = runRatchet({ rootDir: dir, goCoverProfilePath: writeCov(749, 1000) });
    assert.equal(res.ok, false);
    assert.ok(res.errors.some((e) => e.includes('Go package coverage regressed')));

    // 78.2% (>= 75 + 3) -> STALE fail until --prune raises floor monotonically to 77
    const cov78 = writeCov(782, 1000);
    res = runRatchet({ rootDir: dir, goCoverProfilePath: cov78 });
    assert.equal(res.ok, false);
    assert.ok(res.stale.some((s) => s.includes('Go package coverage improved')));

    res = runRatchet({ rootDir: dir, goCoverProfilePath: cov78, prune: true });
    assert.equal(res.ok, true);
    const updated = JSON.parse(fs.readFileSync(path.join(dir, '.code-ratchet.json'), 'utf8'));
    assert.equal(updated.goCoverageFloors['pkg/mux'], 77);

    // Monotonicity check: pruning at 77.0% (floor(77-1)=76 < 77) MUST NOT lower floor 77!
    res = runRatchet({ rootDir: dir, goCoverProfilePath: writeCov(77, 100), prune: true });
    assert.equal(res.ok, true);
    const afterMono = JSON.parse(fs.readFileSync(path.join(dir, '.code-ratchet.json'), 'utf8'));
    assert.equal(afterMono.goCoverageFloors['pkg/mux'], 77);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('Go coverprofile parser aggregates duplicate (file, range) blocks accurately', () => {
  const sample = [
    'mode: atomic',
    'webrtc-gateway/pkg/agent/a.go:1.1,5.1 4 0',
    'webrtc-gateway/pkg/agent/a.go:1.1,5.1 4 2',
    'webrtc-gateway/pkg/agent/a.go:6.1,10.1 6 0',
  ].join('\n');
  const pct = parseGoCoverProfile(sample);
  assert.equal(pct['pkg/agent'], 40);
});

test('v5.2.0 hard sunset validator blocks debt, preview prereleases, invalid semver, or low coverage (MF-8)', () => {
  const dir = makeTempRepo('5.2.0-preview.1');
  try {
    writeBaseline(dir, {
      files: { 'pkg/proxy/cookie_jar.go': 1276 },
      goCoverageFloors: Object.fromEntries(CORE_SECURITY_PACKAGES.map((p) => [p, 80])),
    });
    // Generic SemVer prerelease (5.2.0-preview.1) & +build metadata MUST trigger sunset!
    for (const ver of ['5.2.0-preview.1', '5.2.0-rc.1', '5.2.0+build.42']) {
      const chk = validateRatchetForVersion(dir, ver);
      assert.equal(chk.ok, false, `${ver} must trigger sunset`);
      assert.ok(chk.errors.some((e) => e.includes('unretired file debt')));
    }

    // Invalid semver MUST fail closed!
    const badVer = validateRatchetForVersion(dir, 'not-a-semver');
    assert.equal(badVer.ok, false);
    assert.ok(badVer.errors.some((e) => e.includes('Invalid semver VERSION')));

    // Retire debt but leave pkg/mux at 78 (< 79) -> still blocked!
    writeBaseline(dir, {
      goCoverageFloors: {
        ...Object.fromEntries(CORE_SECURITY_PACKAGES.map((p) => [p, 80])),
        'pkg/mux': 78,
      },
    });
    let chk = validateRatchetForVersion(dir, '5.2.0');
    assert.equal(chk.ok, false);
    assert.ok(chk.errors.some((e) => e.includes('pkg/mux') && e.includes('below required 79%')));

    // Retire all debt + meet all 6 core security package floors >= 79 + keep 1 audited state machine -> PASS!
    writeBaseline(dir, {
      exemptions: {
        stateMachines: [
          {
            file: 'web/src/sw/html_injector.ts',
            func: 'StreamingHtmlInjector.scanChunkForInsertGlobalOffset',
            maxSloc: 265,
            maxCog: 215,
            justification: 'Single-pass 26-state WHATWG HTML5 streaming byte tokenizer.',
          },
        ],
      },
      goCoverageFloors: Object.fromEntries(CORE_SECURITY_PACKAGES.map((p) => [p, 79])),
    });
    chk = validateRatchetForVersion(dir, '5.2.0');
    assert.equal(chk.ok, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
