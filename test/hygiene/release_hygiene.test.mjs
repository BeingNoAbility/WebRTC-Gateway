import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..', '..');
const gateScript = path.join(rootDir, 'scripts', 'verify-release-hygiene.mjs');
const bumpScript = path.join(rootDir, 'scripts', 'bump-version.mjs');

function createIsolatedFixtureRoot() {
  const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'webrtc-hygiene-'));
  const relFiles = [
    'VERSION',
    'web/package.json',
    'docs/package.json',
    'web/package-lock.json',
    'docs/package-lock.json',
    'docs/RELEASE_NOTES.md',
    'CHANGELOG.md',
    'docker-compose.yml',
    'docs/.vitepress/theme/config-generator/generator.mjs',
    'README.md',
    'README_en.md',
    'docs/guide/server-use-cases.md',
    'docs/en/guide/server-use-cases.md',
    '.github/ISSUE_TEMPLATE/01-bug-report.yml',
    '.github/ISSUE_TEMPLATE/02-app-compatibility.yml',
  ];
  for (const rel of relFiles) {
    const src = path.join(rootDir, rel);
    const dst = path.join(tmpRoot, rel);
    if (fs.existsSync(src)) {
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.copyFileSync(src, dst);
    }
  }
  return tmpRoot;
}

function runGate(args = [], envExtra = {}) {
  return execFileSync('node', [gateScript, ...args], {
    cwd: rootDir,
    env: { ...process.env, ...envExtra },
    encoding: 'utf8',
    stdio: 'pipe',
  });
}

test('Release hygiene gate: live workspace passes version parity and --check-tag', () => {
  const ver = fs.readFileSync(path.join(rootDir, 'VERSION'), 'utf8').trim();
  const output = runGate(['--check-tag', `v${ver}`]);
  assert.ok(output.includes('All release hygiene and version parity checks PASSED'));
});

test('Release hygiene gate: rejects mismatched --check-tag', () => {
  const tmpRoot = createIsolatedFixtureRoot();
  try {
    assert.throws(
      () => runGate(['--check-tag', 'v9.9.9'], { HYGIENE_ROOT_DIR: tmpRoot }),
      (err) => ((err.stdout || '') + (err.stderr || '')).includes('Requested tag (v9.9.9) matches VERSION')
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Release hygiene gate: flags docs/package.json version tampering', () => {
  const tmpRoot = createIsolatedFixtureRoot();
  try {
    const docsPkgPath = path.join(tmpRoot, 'docs', 'package.json');
    const tampered = JSON.parse(fs.readFileSync(docsPkgPath, 'utf8'));
    tampered.version = '9.9.9-tampered';
    fs.writeFileSync(docsPkgPath, JSON.stringify(tampered, null, 2));

    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpRoot }),
      (err) =>
        ((err.stdout || '') + (err.stderr || '')).includes(
          'FAIL: docs/package.json version (9.9.9-tampered) matches VERSION'
        )
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Release hygiene gate: flags docker-compose.yml image tag drift', () => {
  const tmpRoot = createIsolatedFixtureRoot();
  try {
    const composePath = path.join(tmpRoot, 'docker-compose.yml');
    const drifted = fs.readFileSync(composePath, 'utf8').replace(/webrtc-p2p-agent:v[^\s]+/, 'webrtc-p2p-agent:v0.0.1');
    fs.writeFileSync(composePath, drifted);
    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpRoot }),
      (err) => ((err.stdout || '') + (err.stderr || '')).includes('FAIL: docker-compose.yml image tags match')
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Release hygiene gate: flags config-generator DEFAULT_IMAGE_TAG drift', () => {
  const tmpRoot = createIsolatedFixtureRoot();
  try {
    const genPath = path.join(tmpRoot, 'docs', '.vitepress', 'theme', 'config-generator', 'generator.mjs');
    const drifted = fs
      .readFileSync(genPath, 'utf8')
      .replace(/DEFAULT_IMAGE_TAG\s*=\s*['"][^'"]+['"]/, "DEFAULT_IMAGE_TAG = 'v0.0.1'");
    fs.writeFileSync(genPath, drifted);
    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpRoot }),
      (err) =>
        ((err.stdout || '') + (err.stderr || '')).includes(
          'FAIL: docs/.vitepress/theme/config-generator/generator.mjs DEFAULT_IMAGE_TAG (v0.0.1) matches'
        )
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Release hygiene gate: rejects forbidden .env file', () => {
  const tmpRoot = createIsolatedFixtureRoot();
  try {
    fs.writeFileSync(path.join(tmpRoot, '.env'), 'ACCESS_SECRET=leaked-demo-secret\n');
    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpRoot }),
      (err) => ((err.stdout || '') + (err.stderr || '')).includes('Forbidden .env file')
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Release hygiene gate: rejects GitHub PAT, Ed25519 private key, and file:/// leaks', () => {
  const tmpRoot = createIsolatedFixtureRoot();
  try {
    const fakePat = ['github', 'pat', '11ABCDEF0123456789_0123456789'].join('_');
    fs.writeFileSync(path.join(tmpRoot, 'docs', 'pat_leak.txt'), `token=${fakePat}\n`);
    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpRoot }),
      (err) => ((err.stdout || '') + (err.stderr || '')).includes('GitHub token')
    );
    fs.unlinkSync(path.join(tmpRoot, 'docs', 'pat_leak.txt'));

    const beginKey = ['-----BEGIN ', 'ED25519 PRIVATE ', 'KEY-----'].join('');
    fs.writeFileSync(path.join(tmpRoot, 'docs', 'key_leak.txt'), `${beginKey}\n`);
    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpRoot }),
      (err) => ((err.stdout || '') + (err.stderr || '')).includes('Private cryptographic key block')
    );
    fs.unlinkSync(path.join(tmpRoot, 'docs', 'key_leak.txt'));

    const fileLink = ['file:', '', '', 'c:', 'mock', 'leak.txt'].join('/');
    fs.writeFileSync(path.join(tmpRoot, 'docs', 'link_leak.md'), `Link: ${fileLink}\n`);
    assert.throws(() => runGate([], { HYGIENE_ROOT_DIR: tmpRoot }));
    fs.unlinkSync(path.join(tmpRoot, 'docs', 'link_leak.md'));

    // RFC 1918 private LAN IP in docs/configs must be rejected (use RFC 5737 instead).
    const fakeLanIp = ['192', '168', '10', '42'].join('.');
    fs.writeFileSync(path.join(tmpRoot, 'docs', 'lan_leak.md'), `Target: http://${fakeLanIp}:8080\n`);
    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpRoot }),
      (err) => ((err.stdout || '') + (err.stderr || '')).includes('RFC 1918 private IP')
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Release hygiene gate: rejects regex-escaped user home paths', () => {
  const tmpRoot = createIsolatedFixtureRoot();
  try {
    const escapedMacPath = ['\\/', 'Users', '\\/', 'alice'].join('');
    fs.writeFileSync(path.join(tmpRoot, 'docs', 'escaped_leak.js'), `const re = /${escapedMacPath}/i;\n`);
    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpRoot }),
      (err) => ((err.stdout || '') + (err.stderr || '')).includes('Local macOS home directory path')
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Release hygiene gate: enforces gitignored .hygiene-private-patterns.local without echoing secrets', () => {
  const tmpRoot = createIsolatedFixtureRoot();
  try {
    const syntheticPrivate = 'private-sentinel-998811';
    fs.writeFileSync(
      path.join(tmpRoot, '.hygiene-private-patterns.local'),
      `# Local-only private tokens\n\n${syntheticPrivate}\n`
    );

    // Clean workspace passes with denylist loaded (and denylist file does not self-match)
    const okOut = runGate([], { HYGIENE_ROOT_DIR: tmpRoot });
    assert.ok(okOut.includes('+ 1 local denylist entries'));
    assert.ok(!okOut.includes(syntheticPrivate));

    // Leaked token in a workspace file is caught without leaking the token into stdout/stderr
    fs.writeFileSync(path.join(tmpRoot, 'docs', 'note.txt'), `endpoint: ${syntheticPrivate.toUpperCase()}\n`);
    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpRoot }),
      (err) => {
        const combined = (err.stdout || '') + (err.stderr || '');
        return combined.includes('local denylist entry #1 matched') && !combined.includes(syntheticPrivate);
      }
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

function runBump(args = [], envExtra = {}) {
  return execFileSync('node', [bumpScript, ...args], {
    cwd: rootDir,
    env: { ...process.env, ...envExtra },
    encoding: 'utf8',
    stdio: 'pipe',
  });
}

test('bump-version: rejects invalid semver (including leading v) without mutating files', () => {
  const tmpRoot = createIsolatedFixtureRoot();
  try {
    const before = fs.readFileSync(path.join(tmpRoot, 'VERSION'), 'utf8');
    for (const bad of ['v5.1.0', '5.1', '5.1.0-foo.1', '']) {
      assert.throws(() => runBump(bad ? [bad] : [], { BUMP_ROOT_DIR: tmpRoot }));
    }
    assert.equal(fs.readFileSync(path.join(tmpRoot, 'VERSION'), 'utf8'), before);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('bump-version: --dry-run does not modify workspace files', () => {
  const tmpRoot = createIsolatedFixtureRoot();
  try {
    const beforeVer = fs.readFileSync(path.join(tmpRoot, 'VERSION'), 'utf8');
    const beforeCompose = fs.readFileSync(path.join(tmpRoot, 'docker-compose.yml'), 'utf8');
    const out = runBump(['5.2.0', '--dry-run'], { BUMP_ROOT_DIR: tmpRoot });
    assert.ok(out.includes('[DRY-RUN]'));
    assert.equal(fs.readFileSync(path.join(tmpRoot, 'VERSION'), 'utf8'), beforeVer);
    assert.equal(fs.readFileSync(path.join(tmpRoot, 'docker-compose.yml'), 'utf8'), beforeCompose);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('bump-version: fails closed with zero partial writes when an expected marker is missing', () => {
  const tmpRoot = createIsolatedFixtureRoot();
  try {
    const beforeVer = fs.readFileSync(path.join(tmpRoot, 'VERSION'), 'utf8');
    const genPath = path.join(tmpRoot, 'docs', '.vitepress', 'theme', 'config-generator', 'generator.mjs');
    fs.writeFileSync(genPath, '// corrupted file without DEFAULT_IMAGE_TAG\n');
    assert.throws(
      () => runBump(['5.3.0'], { BUMP_ROOT_DIR: tmpRoot }),
      (err) => ((err.stdout || '') + (err.stderr || '')).includes('0 files modified')
    );
    assert.equal(fs.readFileSync(path.join(tmpRoot, 'VERSION'), 'utf8'), beforeVer);
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('bump-version: updates all version-tracked files in parity with verify-release-hygiene', () => {
  const tmpRoot = createIsolatedFixtureRoot();
  try {
    const targetVer = '5.1.0';
    const targetTag = `v${targetVer}`;
    const out = runBump([targetVer], { BUMP_ROOT_DIR: tmpRoot });
    assert.ok(out.includes(`-> ${targetVer} (${targetTag})`));

    // Simulate the two manual release prose files, then run the real hygiene gate.
    fs.writeFileSync(
      path.join(tmpRoot, 'CHANGELOG.md'),
      `# Changelog\n\n## [Unreleased]\n\n## [${targetTag}] - 2026-12-01\n- Release.\n`
    );
    fs.writeFileSync(
      path.join(tmpRoot, 'docs', 'RELEASE_NOTES.md'),
      `## [${targetTag}]\n\ndocker pull ghcr.io/beingnoability/webrtc-p2p-server:${targetTag}\ndocker pull ghcr.io/beingnoability/webrtc-p2p-agent:${targetTag}\n`
    );

    const gateOut = runGate(['--check-tag', targetTag], { HYGIENE_ROOT_DIR: tmpRoot });
    assert.ok(gateOut.includes('All release hygiene and version parity checks PASSED'));
    assert.ok(fs.readFileSync(path.join(tmpRoot, 'README.md'), 'utf8').includes(`**${targetTag}**`));
    assert.ok(fs.readFileSync(path.join(tmpRoot, 'README_en.md'), 'utf8').includes(`**${targetTag}**`));
    assert.ok(
      fs
        .readFileSync(path.join(tmpRoot, 'docs', 'guide', 'server-use-cases.md'), 'utf8')
        .includes(`webrtc-p2p-agent:${targetTag}`)
    );
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Release hygiene gate (A5-05 & A5-08): rejects unknown/incomplete CLI args, detects compose build-arg drift, skips symlinks & anchors README bump', () => {
  const tmpRoot = createIsolatedFixtureRoot();
  try {
    // Unknown arg / missing --check-tag value must exit with code 2
    assert.throws(
      () => runGate(['--unknown-flag'], { HYGIENE_ROOT_DIR: tmpRoot }),
      (err) => err.status === 2
    );
    assert.throws(
      () => runGate(['--check-tag'], { HYGIENE_ROOT_DIR: tmpRoot }),
      (err) => err.status === 2
    );

    // Symlink in workspace must be skipped without crashing or traversing outside root
    fs.symlinkSync('/nonexistent-target-for-hygiene-test', path.join(tmpRoot, 'dangling-link.txt'));
    assert.ok(runGate([], { HYGIENE_ROOT_DIR: tmpRoot }).includes('PASSED'));
    fs.unlinkSync(path.join(tmpRoot, 'dangling-link.txt'));

    // docker-compose.yml VERSION build-arg drift must fail closed
    const composePath = path.join(tmpRoot, 'docker-compose.yml');
    const origCompose = fs.readFileSync(composePath, 'utf8');
    fs.writeFileSync(composePath, origCompose.replace('VERSION: ${VERSION:-v', 'VERSION: ${VERSION:-v0.0.0-drift-'));
    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpRoot }),
      (err) => ((err.stdout || '') + (err.stderr || '')).includes('VERSION build-arg defaults match')
    );
    fs.writeFileSync(composePath, origCompose);

    // A5-08: bump-version anchors README bold version replacement strictly to the status callout line
    const readmePath = path.join(tmpRoot, 'README.md');
    const readmeEnPath = path.join(tmpRoot, 'README_en.md');
    fs.appendFileSync(readmePath, '\nNote: historical milestone **v5.0.0** must not be overwritten.\n');
    runBump(['5.9.0'], { BUMP_ROOT_DIR: tmpRoot });
    const bumpedReadme = fs.readFileSync(readmePath, 'utf8');
    const bumpedReadmeEn = fs.readFileSync(readmeEnPath, 'utf8');
    assert.ok(bumpedReadme.includes('> **版本状态**：'), 'README.md must preserve status callout prefix');
    assert.ok(!bumpedReadme.includes('$1'), 'README.md must not contain literal $1 placeholder');
    assert.ok(bumpedReadme.includes('**v5.9.0**'), 'status callout must update to v5.9.0');
    assert.ok(bumpedReadme.includes('historical milestone **v5.0.0**'), 'non-status bold version must NOT be mutated');
    assert.ok(bumpedReadmeEn.includes('> **Release Status**:'), 'README_en.md must preserve status callout prefix');
    assert.ok(!bumpedReadmeEn.includes('$1'), 'README_en.md must not contain literal $1 placeholder');
    // Consecutive second bump must also succeed idempotently against the preserved callout line
    runBump(['5.9.1'], { BUMP_ROOT_DIR: tmpRoot });
    assert.ok(fs.readFileSync(readmePath, 'utf8').includes('**v5.9.1**'));
    assert.ok(fs.readFileSync(readmeEnPath, 'utf8').includes('**v5.9.1**'));
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('CI workflow hygiene (A5-04): docker-build-check keeps cache-from and gates cache-to off pull_request', () => {
  const ciYaml = fs.readFileSync(path.join(rootDir, '.github', 'workflows', 'ci.yml'), 'utf8');
  assert.match(
    ciYaml,
    /^\s+cache-from:\s+type=gha,scope=ci-\$\{\{\s*matrix\.service\s*\}\}\s*$/m,
    'docker-build-check must retain cache-from on all runs'
  );
  const cacheToMatches = ciYaml.match(/^\s+cache-to:.*$/gm) || [];
  assert.ok(cacheToMatches.length > 0, 'docker-build-check must declare cache-to');
  for (const line of cacheToMatches) {
    assert.ok(
      line.includes("github.event_name != 'pull_request'"),
      `A5-04 regression: cache-to must be gated off pull_request for fork PR safety, got: ${line.trim()}`
    );
    assert.ok(
      line.includes("format('type=gha,mode=max,scope=ci-{0}', matrix.service)"),
      `A5-04 regression: cache-to must write scoped gha cache on non-PR runs, got: ${line.trim()}`
    );
    assert.match(
      line,
      /^\s+cache-to:\s+\$\{\{\s*github\.event_name\s*!=\s*'pull_request'\s*&&\s*format\('type=gha,mode=max,scope=ci-\{0\}',\s*matrix\.service\)\s*\|\|\s*''\s*\}\}\s*$/,
      `A5-04 regression: cache-to must gate format(...) with "&&" off pull_request and "|| ''" fallback so pull_request evaluates to empty string (never literal 'false'), got: ${line.trim()}`
    );
  }
});
