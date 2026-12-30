import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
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
    '.code-ratchet.json',
    'web/package.json',
    'docs/package.json',
    'web/package-lock.json',
    'docs/package-lock.json',
    'docs/RELEASE_NOTES.md',
    'CHANGELOG.md',
    'docker-compose.yml',
    'docs/.vitepress/theme/config-generator/generator.mjs',
    'docs/.vitepress/theme/config-generator/server_proxy_yaml.mjs',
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
  assert.ok(output.includes('PASS: No secrets/ or *.secret files are tracked or unignored'));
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

test('Release hygiene gate: rejects secrets/ and *.secret in workspace scan and git ls-files guard', () => {
  // 1. Non-git workspace scan (HYGIENE_ROOT_DIR) must reject secrets/ and *.secret
  //    (including binary extensions, *.local.secret, nested sub/secrets, and unreadable 0000 files)
  const tmpNonGit = createIsolatedFixtureRoot();
  const nonGitUnreadable = path.join(tmpNonGit, 'secrets', 'unreadable.secret');
  try {
    fs.mkdirSync(path.join(tmpNonGit, 'secrets'), { recursive: true });
    fs.writeFileSync(path.join(tmpNonGit, 'secrets', 'signal.secret'), 'dummy-secret-value\n');
    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpNonGit }),
      (err) =>
        ((err.stdout || '') + (err.stderr || '')).includes(
          'Forbidden secret file detected in repository workspace: secrets/signal.secret'
        )
    );
    fs.unlinkSync(path.join(tmpNonGit, 'secrets', 'signal.secret'));

    // Unreadable 0000 secret file (simulating UID 10001 0600) must fail closed without EACCES crash
    fs.writeFileSync(nonGitUnreadable, 'dummy-secret-value\n', { mode: 0o600 });
    fs.chmodSync(nonGitUnreadable, 0o000);
    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpNonGit }),
      (err) =>
        ((err.stdout || '') + (err.stderr || '')).includes(
          'Forbidden secret file detected in repository workspace: secrets/unreadable.secret'
        )
    );
    fs.chmodSync(nonGitUnreadable, 0o600);
    fs.unlinkSync(nonGitUnreadable);

    // Binary extension inside secrets/ must not bypass via BINARY_OR_GENERATED_EXTS
    fs.writeFileSync(path.join(tmpNonGit, 'secrets', 'cert.bin'), 'dummy-binary-secret');
    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpNonGit }),
      (err) =>
        ((err.stdout || '') + (err.stderr || '')).includes(
          'Forbidden secret file detected in repository workspace: secrets/cert.bin'
        )
    );
    fs.rmSync(path.join(tmpNonGit, 'secrets'), { recursive: true, force: true });

    // Root *.secret and *.local.secret must not bypass via .local. filter
    for (const secretName of ['local.secret', 'foo.local.secret']) {
      const secretPath = path.join(tmpNonGit, secretName);
      fs.writeFileSync(secretPath, 'dummy-secret-value\n');
      assert.throws(
        () => runGate([], { HYGIENE_ROOT_DIR: tmpNonGit }),
        (err) =>
          ((err.stdout || '') + (err.stderr || '')).includes(
            `Forbidden secret file detected in repository workspace: ${secretName}`
          )
      );
      fs.unlinkSync(secretPath);
    }

    // Nested sub/secrets/ directory (binary) and regular file sub/secrets must both be rejected
    fs.mkdirSync(path.join(tmpNonGit, 'sub', 'secrets'), { recursive: true });
    fs.writeFileSync(path.join(tmpNonGit, 'sub', 'secrets', 'bundle.tar.gz'), 'dummy-tar-secret');
    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpNonGit }),
      (err) =>
        ((err.stdout || '') + (err.stderr || '')).includes(
          'Forbidden secret file detected in repository workspace: sub/secrets/bundle.tar.gz'
        )
    );
    fs.rmSync(path.join(tmpNonGit, 'sub'), { recursive: true, force: true });

    fs.mkdirSync(path.join(tmpNonGit, 'sub'), { recursive: true });
    fs.writeFileSync(path.join(tmpNonGit, 'sub', 'secrets'), 'dummy-file-named-secrets\n');
    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpNonGit }),
      (err) =>
        ((err.stdout || '') + (err.stderr || '')).includes(
          'Forbidden secret file detected in repository workspace: sub/secrets'
        )
    );
  } finally {
    if (fs.existsSync(nonGitUnreadable)) {
      fs.chmodSync(nonGitUnreadable, 0o600);
    }
    fs.rmSync(tmpNonGit, { recursive: true, force: true });
  }

  // 2. Real git repo with real .gitignore + real verify-release-hygiene.mjs
  const tmpGit = createIsolatedFixtureRoot();
  const gitUnreadableSecret = path.join(tmpGit, 'secrets', 'unreadable.secret');
  try {
    const tmpScript = path.join(tmpGit, 'scripts', 'verify-release-hygiene.mjs');
    const tmpSunset = path.join(tmpGit, 'scripts', 'lib', 'ratchet_sunset.mjs');
    fs.mkdirSync(path.dirname(tmpSunset), { recursive: true });
    fs.copyFileSync(gateScript, tmpScript);
    fs.copyFileSync(path.join(rootDir, 'scripts', 'lib', 'ratchet_sunset.mjs'), tmpSunset);
    fs.copyFileSync(path.join(rootDir, '.gitignore'), path.join(tmpGit, '.gitignore'));
    fs.copyFileSync(
      path.join(rootDir, 'docker-compose.secrets.example.yml'),
      path.join(tmpGit, 'docker-compose.secrets.example.yml')
    );

    execFileSync('git', ['init', '-q'], { cwd: tmpGit, stdio: 'pipe' });
    // Isolate from developer host global core.excludesFile so emptied-.gitignore checks stay deterministic
    execFileSync('git', ['config', 'core.excludesFile', os.devNull], { cwd: tmpGit, stdio: 'pipe' });

    const runGitGate = () => {
      const env = { ...process.env };
      delete env.HYGIENE_ROOT_DIR;
      return execFileSync('node', [tmpScript], {
        cwd: tmpGit,
        env,
        encoding: 'utf8',
        stdio: 'pipe',
      });
    };

    // Properly gitignored ./secrets/*.secret (including unreadable 0000 simulating UID 10001 0600)
    // and ./*.secret must pass alongside docker-compose.secrets.example.yml
    fs.mkdirSync(path.join(tmpGit, 'secrets'), { recursive: true });
    fs.writeFileSync(path.join(tmpGit, 'secrets', 'signal.secret'), 'dummy-signal-secret\n', { mode: 0o600 });
    fs.writeFileSync(path.join(tmpGit, 'secrets', 'access.secret'), 'dummy-access-secret\n', { mode: 0o600 });
    fs.writeFileSync(gitUnreadableSecret, 'dummy-uid10001-secret\n', { mode: 0o600 });
    fs.chmodSync(gitUnreadableSecret, 0o000);
    fs.writeFileSync(path.join(tmpGit, 'stray.secret'), 'dummy-stray-secret\n', { mode: 0o600 });

    const cleanOut = runGitGate();
    assert.ok(cleanOut.includes('PASS: No secrets/ or *.secret files are tracked or unignored'));
    fs.chmodSync(gitUnreadableSecret, 0o600);
    fs.unlinkSync(gitUnreadableSecret);

    // Force-tracking root secrets/, nested sub/secrets/ (including binary ext), nested *.secret,
    // and non-ASCII UTF-8 secret filenames MUST fail closed in Section 4's git ls-files guard
    fs.mkdirSync(path.join(tmpGit, 'sub', 'secrets'), { recursive: true });
    fs.writeFileSync(path.join(tmpGit, 'sub', 'secrets', 'bundle.bin'), 'dummy-binary-secret');
    fs.writeFileSync(path.join(tmpGit, 'sub', 'secrets', 'foo.txt'), 'dummy-nested-secret\n');
    fs.writeFileSync(path.join(tmpGit, 'sub', 'nested.secret'), 'dummy-nested-ext-secret\n');
    fs.writeFileSync(path.join(tmpGit, 'secrets', '密钥.secret'), 'dummy-utf8-secret\n');

    for (const relSecret of [
      'secrets/signal.secret',
      'stray.secret',
      'sub/secrets/bundle.bin',
      'sub/secrets/foo.txt',
      'sub/nested.secret',
      'secrets/密钥.secret',
    ]) {
      execFileSync('git', ['add', '-f', relSecret], { cwd: tmpGit, stdio: 'pipe' });
      assert.throws(
        () => runGitGate(),
        (err) => {
          const combined = (err.stdout || '') + (err.stderr || '');
          return (
            combined.includes('FAIL: No secrets/ or *.secret files are tracked or unignored') &&
            combined.includes(relSecret)
          );
        },
        `force-tracking ${relSecret} must fail Section 4 git ls-files guard with unquoted path`
      );
      execFileSync('git', ['rm', '--cached', '-q', relSecret], { cwd: tmpGit, stdio: 'pipe' });
    }

    // Removing secrets/ and *.secret from .gitignore leaves them unignored -> MUST fail closed
    fs.writeFileSync(path.join(tmpGit, '.gitignore'), '# empty gitignore\n');
    assert.throws(
      () => runGitGate(),
      (err) => {
        const combined = (err.stdout || '') + (err.stderr || '');
        return (
          combined.includes('FAIL: No secrets/ or *.secret files are tracked or unignored') &&
          combined.includes('secrets/signal.secret') &&
          combined.includes('stray.secret') &&
          combined.includes('sub/secrets/bundle.bin')
        );
      }
    );
  } finally {
    if (fs.existsSync(gitUnreadableSecret)) {
      fs.chmodSync(gitUnreadableSecret, 0o600);
    }
    fs.rmSync(tmpGit, { recursive: true, force: true });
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
    const out = runBump(['5.1.9', '--dry-run'], { BUMP_ROOT_DIR: tmpRoot });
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
      () => runBump(['5.1.9'], { BUMP_ROOT_DIR: tmpRoot }),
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
    runBump(['5.1.9'], { BUMP_ROOT_DIR: tmpRoot });
    const bumpedReadme = fs.readFileSync(readmePath, 'utf8');
    const bumpedReadmeEn = fs.readFileSync(readmeEnPath, 'utf8');
    assert.ok(bumpedReadme.includes('> **版本状态**：'), 'README.md must preserve status callout prefix');
    assert.ok(!bumpedReadme.includes('$1'), 'README.md must not contain literal $1 placeholder');
    assert.ok(bumpedReadme.includes('**v5.1.9**'), 'status callout must update to v5.1.9');
    assert.ok(bumpedReadme.includes('historical milestone **v5.0.0**'), 'non-status bold version must NOT be mutated');
    assert.ok(bumpedReadmeEn.includes('> **Release Status**:'), 'README_en.md must preserve status callout prefix');
    assert.ok(!bumpedReadmeEn.includes('$1'), 'README_en.md must not contain literal $1 placeholder');
    // Consecutive second bump must also succeed idempotently against the preserved callout line
    runBump(['5.1.10'], { BUMP_ROOT_DIR: tmpRoot });
    assert.ok(fs.readFileSync(readmePath, 'utf8').includes('**v5.1.10**'));
    assert.ok(fs.readFileSync(readmeEnPath, 'utf8').includes('**v5.1.10**'));
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('Release hygiene & bump-version: enforce v5.2.0 hard-sunset fuse Fail-Closed', () => {
  const tmpRoot = createIsolatedFixtureRoot();
  try {
    const ratchetPath = path.join(tmpRoot, '.code-ratchet.json');
    const beforeVer = fs.readFileSync(path.join(tmpRoot, 'VERSION'), 'utf8');

    // 1. Missing .code-ratchet.json fails release hygiene closed.
    fs.unlinkSync(ratchetPath);
    assert.throws(
      () => runGate([], { HYGIENE_ROOT_DIR: tmpRoot }),
      (err) => ((err.stdout || '') + (err.stderr || '')).includes('Missing required .code-ratchet.json')
    );

    // 2. Synthetic non-empty baseline: bump-version to 5.2.0-rc.1, 5.2.0, and 5.9.0 must fail closed.
    const liveRatchet = JSON.parse(fs.readFileSync(path.join(rootDir, '.code-ratchet.json'), 'utf8'));
    fs.writeFileSync(
      ratchetPath,
      JSON.stringify(
        {
          ...liveRatchet,
          files: { 'pkg/proxy/cookie_jar.go': 1276 },
          functions: { 'pkg/proxy/ws_proxy.go::(*WSProxy).HandleStream': { sloc: 466, cog: 259 } },
          goLint: { 'pkg/proxy/ws_proxy.go::errorlint': 5 },
          goCoverageFloors: { ...liveRatchet.goCoverageFloors, 'pkg/agent': 73 },
        },
        null,
        2
      ) + '\n'
    );
    for (const target of ['5.2.0-rc.1', '5.2.0', '5.9.0']) {
      assert.throws(
        () => runBump([target], { BUMP_ROOT_DIR: tmpRoot }),
        (err) => ((err.stdout || '') + (err.stderr || '')).includes('v5.2.0 sunset fuse')
      );
    }
    assert.equal(fs.readFileSync(path.join(tmpRoot, 'VERSION'), 'utf8'), beforeVer);

    // 3. Live zero-debt .code-ratchet.json (all 6 core security package floors >= 79) allows bump to 5.2.0 & passes gate.
    fs.copyFileSync(path.join(rootDir, '.code-ratchet.json'), ratchetPath);
    const out = runBump(['5.2.0'], { BUMP_ROOT_DIR: tmpRoot });
    assert.ok(out.includes('-> 5.2.0 (v5.2.0)'));
    fs.writeFileSync(
      path.join(tmpRoot, 'CHANGELOG.md'),
      '# Changelog\n\n## [Unreleased]\n\n## [v5.2.0] - 2026-12-30\n- Sunset achieved.\n'
    );
    fs.writeFileSync(
      path.join(tmpRoot, 'docs', 'RELEASE_NOTES.md'),
      '## [v5.2.0]\n\ndocker pull ghcr.io/beingnoability/webrtc-p2p-server:v5.2.0\ndocker pull ghcr.io/beingnoability/webrtc-p2p-agent:v5.2.0\n'
    );
    const gateOut = runGate(['--check-tag', 'v5.2.0'], { HYGIENE_ROOT_DIR: tmpRoot });
    assert.ok(gateOut.includes('All release hygiene and version parity checks PASSED'));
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

test('TD-OPS-01: scripts/docker-healthcheck.sh handles PID 1 CLI overrides, spaces, fallbacks & Fail-Closed errors', () => {
  const healthcheckScript = path.join(rootDir, 'scripts', 'docker-healthcheck.sh');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webrtc-hc-'));
  try {
    const captureLog = path.join(tmpDir, 'args.log');
    const mockBin = path.join(tmpDir, 'mock-bin.sh');
    fs.writeFileSync(
      mockBin,
      [
        '#!/bin/sh',
        'printf "%s\\n" "$@" > "$MOCK_CAPTURE_FILE"',
        'exit "${MOCK_EXIT_CODE:-0}"',
      ].join('\n') + '\n',
      { mode: 0o755 }
    );

    const writeCmdline = (name, argv) => {
      const p = path.join(tmpDir, name);
      fs.writeFileSync(p, Buffer.from(argv.join('\0') + '\0', 'utf8'));
      return p;
    };

    const runHC = (mode, cmdlinePath, extraEnv = {}) => {
      fs.rmSync(captureLog, { force: true });
      const cleanEnv = {
        PATH: process.env.PATH || '/usr/bin:/bin',
        HEALTHCHECK_CMDLINE_FILE: cmdlinePath,
        HEALTHCHECK_SERVER_BIN: mockBin,
        HEALTHCHECK_AGENT_BIN: mockBin,
        HEALTHCHECK_LIVENESS_PID: String(process.pid),
        MOCK_CAPTURE_FILE: captureLog,
        MOCK_EXIT_CODE: '0',
        ...extraEnv,
      };
      return execFileSync('/bin/sh', [healthcheckScript, mode], {
        cwd: rootDir,
        env: cleanEnv,
        encoding: 'utf8',
        stdio: 'pipe',
      });
    };

    // 1. Server with -addr :9443 -tls-auto (plus unrelated secret flags that MUST NOT be forwarded)
    const srvCmd1 = writeCmdline('srv1', [
      '/app/server',
      '-signal-secret',
      'should-not-forward',
      '-addr',
      ':9443',
      '-tls-auto',
    ]);
    runHC('server', srvCmd1);
    assert.deepEqual(
      fs.readFileSync(captureLog, 'utf8').trim().split('\n'),
      ['-health', '-addr', ':9443', '-tls-auto']
    );

    // 2. Server with --flag=val and path containing spaces
    const srvCmd2 = writeCmdline('srv2', [
      '/app/server',
      '--addr=:8443',
      '--config',
      '/etc/my config/server.yaml',
      '--tls-auto=false',
    ]);
    runHC('server', srvCmd2);
    assert.deepEqual(
      fs.readFileSync(captureLog, 'utf8').trim().split('\n'),
      ['-health', '-addr=:8443', '-config', '/etc/my config/server.yaml', '-tls-auto=false']
    );

    // 3. Agent with -metrics-addr=127.0.0.1:9099 (no env vars set)
    const agCmd1 = writeCmdline('ag1', ['/app/agent', '-id', 'nas', '-metrics-addr=127.0.0.1:9099']);
    runHC('agent', agCmd1);
    assert.deepEqual(
      fs.readFileSync(captureLog, 'utf8').trim().split('\n'),
      ['-health', '-metrics-addr=127.0.0.1:9099']
    );

    // 4. Agent with -config where metrics are disabled (exit 2) falls back to kill -0 -> exit 0
    const agCmd2 = writeCmdline('ag2', ['/app/agent', '-config', '/etc/p2pgw/agent.yaml']);
    runHC('agent', agCmd2, { MOCK_EXIT_CODE: '2' });
    assert.deepEqual(
      fs.readFileSync(captureLog, 'utf8').trim().split('\n'),
      ['-health', '-config', '/etc/p2pgw/agent.yaml']
    );

    // 5. Agent probe failure (exit 1) MUST fail closed (never masked by kill -0 fallback)
    assert.throws(
      () => runHC('agent', agCmd2, { MOCK_EXIT_CODE: '1' }),
      (err) => err.status === 1
    );

    // 6. Agent plain defaults (no CLI flags, no env vars): skips binary and checks liveness directly
    const agCmdPlain = writeCmdline('ag-plain', ['/app/agent', '-id', 'nas', '-target', 'http://127.0.0.1:8080']);
    runHC('agent', agCmdPlain);
    assert.equal(fs.existsSync(captureLog), false, 'plain agent without metrics/config must use liveness check only');

    // 7. Unreadable /proc/1/cmdline (e.g. hidepid=2) MUST NOT fall through to `tr < cmdline` or emit stderr
    const missingCmdline = path.join(tmpDir, 'nonexistent-cmdline');
    const agentMissingRes = spawnSync('/bin/sh', [healthcheckScript, 'agent'], {
      cwd: rootDir,
      env: {
        PATH: process.env.PATH || '/usr/bin:/bin',
        HEALTHCHECK_CMDLINE_FILE: missingCmdline,
        HEALTHCHECK_AGENT_BIN: mockBin,
        HEALTHCHECK_LIVENESS_PID: String(process.pid),
        MOCK_CAPTURE_FILE: captureLog,
      },
      encoding: 'utf8',
    });
    assert.equal(agentMissingRes.status, 0, `agent unreadable cmdline exit: ${agentMissingRes.stderr}`);
    assert.equal(agentMissingRes.stderr, '', 'agent unreadable cmdline must emit zero stderr');
    assert.equal(fs.existsSync(captureLog), false, 'agent unreadable cmdline must not invoke binary');

    runHC('server', missingCmdline);
    assert.deepEqual(fs.readFileSync(captureLog, 'utf8').trim().split('\n'), ['-health']);

    // 8. Non-boolean flag values matching healthcheck flag names MUST NOT poison forwarding
    const srvPoison = writeCmdline('srv-poison', ['/app/server', '-signal-secret', '-addr', '-dev']);
    runHC('server', srvPoison);
    assert.deepEqual(fs.readFileSync(captureLog, 'utf8').trim().split('\n'), ['-health']);

    const agPoison = writeCmdline('ag-poison', [
      '/app/agent',
      '-signal-secret',
      '-metrics-addr',
      '-target',
      'http://127.0.0.1:8080',
    ]);
    runHC('agent', agPoison);
    assert.equal(fs.existsSync(captureLog), false, 'value of -signal-secret must not trigger -metrics-addr forwarding');

    // 9. `--` stops flag scanning
    const agAfterDash = writeCmdline('ag-dash', ['/app/agent', '--', '-metrics-addr', '127.0.0.1:9999']);
    runHC('agent', agAfterDash);
    assert.equal(fs.existsSync(captureLog), false, 'flags after -- must be ignored');

    // 10. Invalid mode exits 2 (Fail-Closed)
    assert.throws(
      () => runHC('bogus', agCmdPlain),
      (err) => err.status === 2
    );

    // 11. If BusyBox ash is installed, also verify POSIX compatibility under BusyBox ash directly
    const bbProbe = spawnSync('busybox', ['sh', '-c', 'echo ok'], { encoding: 'utf8' });
    if (bbProbe.status === 0) {
      const bbRes = spawnSync('busybox', ['sh', healthcheckScript, 'server'], {
        cwd: rootDir,
        env: {
          PATH: process.env.PATH || '/usr/bin:/bin',
          HEALTHCHECK_CMDLINE_FILE: srvCmd2,
          HEALTHCHECK_SERVER_BIN: mockBin,
          MOCK_CAPTURE_FILE: captureLog,
        },
        encoding: 'utf8',
      });
      assert.equal(bbRes.status, 0, `busybox ash failed: ${bbRes.stderr}`);
      assert.deepEqual(
        fs.readFileSync(captureLog, 'utf8').trim().split('\n'),
        ['-health', '-addr=:8443', '-config', '/etc/my config/server.yaml', '-tls-auto=false']
      );
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('TD-OPS-01: CI workflows deduplicate tag gates, bundle deploy/, pin attest-build-provenance & decouple Compose', () => {
  const releaseYml = fs.readFileSync(path.join(rootDir, '.github', 'workflows', 'release.yml'), 'utf8');
  const dockerYml = fs.readFileSync(path.join(rootDir, '.github', 'workflows', 'docker.yml'), 'utf8');
  const composeYml = fs.readFileSync(path.join(rootDir, 'docker-compose.yml'), 'utf8');
  const dockerignore = fs.readFileSync(path.join(rootDir, '.dockerignore'), 'utf8');
  const dfServer = fs.readFileSync(path.join(rootDir, 'Dockerfile.server'), 'utf8');
  const dfAgent = fs.readFileSync(path.join(rootDir, 'Dockerfile.agent'), 'utf8');

  // release.yml assertions
  assert.ok(releaseYml.includes('cp -r deploy "${STAGE_DIR}/deploy"'), 'release.yml must bundle deploy/ templates');
  assert.match(releaseYml, /^\s*build-docker:\s*$/m, 'release.yml must contain build-docker job');
  assert.ok(
    releaseYml.includes('actions/attest-build-provenance@4d101475d8b20a2381f78447822ac1eab6504dd8'),
    'release.yml must pin actions/attest-build-provenance by commit SHA'
  );
  assert.ok(releaseYml.includes('id-token: write') && releaseYml.includes('attestations: write'));
  const glIdx = releaseYml.indexOf('golangci/golangci-lint-action@cc093231b8ee9ab1ca0dcfd8cd421bed99bc4d2d');
  const gateIdx = releaseYml.indexOf('bash scripts/gate.sh --full');
  assert.ok(
    glIdx >= 0 && gateIdx > glIdx && releaseYml.includes('version: v2.16.0') && releaseYml.includes('install-only: true'),
    'release.yml must install golangci-lint v2.16.0 (install-only: true) before running scripts/gate.sh --full'
  );

  // docker.yml assertions: workflow_dispatch-only (no duplicate push: tags: v*)
  assert.ok(!/push:\s*\n\s*tags:/m.test(dockerYml), 'docker.yml must not duplicate tag-push trigger');
  assert.ok(/on:\s*\n\s*workflow_dispatch:/m.test(dockerYml), 'docker.yml must remain workflow_dispatch-only');

  // docker-compose.yml & secrets overlay assertions
  assert.ok(composeYml.includes('profiles: ["server"]'), 'server service must declare server profile');
  assert.ok(composeYml.includes('profiles: ["agent"]'), 'agent service must declare agent profile');
  assert.ok(!/^\s*depends_on:/m.test(composeYml), 'agent service must not hard-depend on server');
  assert.ok(fs.existsSync(path.join(rootDir, 'docker-compose.secrets.example.yml')));

  // Dockerfiles, .gitignore & .dockerignore assertions
  const gitignore = fs.readFileSync(path.join(rootDir, '.gitignore'), 'utf8');
  assert.match(gitignore, /^secrets\/\s*$/m, '.gitignore must exclude secrets/');
  assert.match(gitignore, /^\*\.secret\s*$/m, '.gitignore must exclude *.secret');
  assert.match(dockerignore, /^secrets\s*$/m, '.dockerignore must exclude secrets');
  assert.match(dockerignore, /^\*\*\/secrets\s*$/m, '.dockerignore must exclude **/secrets');
  assert.match(dockerignore, /^\*\.secret\s*$/m, '.dockerignore must exclude *.secret');
  assert.match(dockerignore, /^\*\*\/\*\.secret\s*$/m, '.dockerignore must exclude **/*.secret');
  if (fs.existsSync(path.join(rootDir, '.git'))) {
    const ignoredPaths = [
      'secrets/signal.secret',
      'secrets/nested/token.txt',
      'sub/secrets/token.txt',
      'local.secret',
      'sub/nested.secret',
    ];
    const checkIgnoreOut = execFileSync(
      'git',
      ['-c', `core.excludesFile=${os.devNull}`, 'check-ignore', '--no-index', ...ignoredPaths],
      {
        cwd: rootDir,
        encoding: 'utf8',
        stdio: 'pipe',
      }
    )
      .trim()
      .split(/\r?\n/);
    assert.deepEqual(checkIgnoreOut, ignoredPaths, '.gitignore must actively ignore secrets/ and *.secret paths');

    const exampleCheck = spawnSync(
      'git',
      ['-c', `core.excludesFile=${os.devNull}`, 'check-ignore', '--no-index', 'docker-compose.secrets.example.yml'],
      {
        cwd: rootDir,
        encoding: 'utf8',
      }
    );
    assert.equal(exampleCheck.status, 1, '.gitignore must NOT ignore docker-compose.secrets.example.yml');
  }
  assert.ok(dockerignore.includes('!scripts/docker-healthcheck.sh'), '.dockerignore must include scripts/docker-healthcheck.sh');
  assert.ok(dfServer.includes('scripts/docker-healthcheck.sh /app/healthcheck.sh'));
  assert.ok(dfAgent.includes('scripts/docker-healthcheck.sh /app/healthcheck.sh'));
});

test('TD-OPS-01: docker-compose profiles isolate server and agent without cross-profile mandatory interpolation guards', () => {
  const composeFiles = ['docker-compose.yml', 'docker-compose.secrets.example.yml'];
  const mandatoryInterpRe = /\$\{[A-Za-z_][A-Za-z0-9_]*:?\?/;
  assert.equal(mandatoryInterpRe.test('${SIGNAL_SECRET:?required}'), true);
  assert.equal(mandatoryInterpRe.test('${SIGNAL_SECRET?required}'), true);
  assert.equal(mandatoryInterpRe.test('${TURN_URL:-turn:host:3478?transport=udp}'), false);
  for (const rel of composeFiles) {
    const content = fs.readFileSync(path.join(rootDir, rel), 'utf8');
    assert.ok(
      !mandatoryInterpRe.test(content),
      `${rel} must not use mandatory interpolation guards (\${VAR?err} / \${VAR:?err}) because compose-go evaluates them across all profiles`
    );
  }

  const stripYamlInlineComment = (raw) => {
    let quote = null;
    for (let i = 0; i < raw.length; i++) {
      const ch = raw[i];
      if (quote === '"') {
        if (ch === '\\' && i + 1 < raw.length) {
          i++;
        } else if (ch === '"') {
          quote = null;
        }
      } else if (quote === "'") {
        if (ch === "'" && raw[i + 1] === "'") {
          i++;
        } else if (ch === "'") {
          quote = null;
        }
      } else if (ch === '"' || ch === "'") {
        quote = ch;
      } else if (ch === '#' && (i === 0 || /\s/.test(raw[i - 1]))) {
        return raw.slice(0, i);
      }
    }
    return raw;
  };
  const unwrapYamlScalar = (s) => {
    if (s.length >= 2 && ((s.startsWith('"') && s.endsWith('"')) || (s.startsWith("'") && s.endsWith("'")))) {
      return { value: s.slice(1, -1), quoted: true };
    }
    return { value: s, quoted: false };
  };
  const findNonEmptyStaticOnlyDefaults = (yamlText) => {
    const offending = [];
    for (const rawLine of yamlText.split(/\r?\n/)) {
      const line = stripYamlInlineComment(rawLine).trim();
      if (!line) continue;
      let key = null;
      let val = null;
      if (/^-\s+/.test(line)) {
        // In YAML sequence `environment: [ - KEY=VAL ]`, YAML only strips quotes wrapping the
        // entire list item, never quotes after `=` (e.g. `- FOLLOW_SYMLINKS=""` renders literal `""`).
        const { value: item, quoted } = unwrapYamlScalar(line.replace(/^-\s+/, '').trim());
        const eq = /^(FOLLOW_SYMLINKS|HIDE_DOTFILES|FILE_INLINE_ACTIVE)=(.*)$/.exec(item);
        if (eq) {
          key = eq[1];
          val = quoted ? eq[2] : eq[2].trim();
        }
      } else {
        const map =
          /^(?:(['"])(FOLLOW_SYMLINKS|HIDE_DOTFILES|FILE_INLINE_ACTIVE)\1|(FOLLOW_SYMLINKS|HIDE_DOTFILES|FILE_INLINE_ACTIVE))\s*:(.*)$/.exec(
            line
          );
        if (map) {
          key = map[2] || map[3];
          const rawVal = map[4].trim();
          const { value: unwrapped, quoted } = unwrapYamlScalar(rawVal);
          val = !quoted && (rawVal === 'null' || rawVal === '~') ? '' : unwrapped;
        }
      }
      if (key !== null && val !== '' && !/^\$\{[A-Za-z_][A-Za-z0-9_]*(?::-|-)?\}$/.test(val)) {
        offending.push(rawLine.trim());
      }
    }
    return offending;
  };

  // Guard self-checks: reject :-val, -val, :+val, literal =false/=true/=""/='', quoted mapping keys,
  // multiline block scalars; allow empty defaults only
  assert.deepEqual(
    findNonEmptyStaticOnlyDefaults(
      [
        '      - FOLLOW_SYMLINKS=${FOLLOW_SYMLINKS:-}',
        '      - HIDE_DOTFILES=${HIDE_DOTFILES-}',
        '      - FILE_INLINE_ACTIVE=',
        '      - "FOLLOW_SYMLINKS="',
        '      FOLLOW_SYMLINKS: ""',
        '      HIDE_DOTFILES: "${HIDE_DOTFILES:-}"',
        '      FILE_INLINE_ACTIVE: null',
        '      # - FOLLOW_SYMLINKS=true',
      ].join('\n')
    ),
    []
  );
  const badSamples = [
    '      - FOLLOW_SYMLINKS=${FOLLOW_SYMLINKS:-false}',
    '      - HIDE_DOTFILES=${HIDE_DOTFILES-true}',
    '      - FILE_INLINE_ACTIVE=false',
    '      - FOLLOW_SYMLINKS=true',
    '      - FOLLOW_SYMLINKS=""',
    "      - HIDE_DOTFILES=''",
    '      - "FOLLOW_SYMLINKS= "',
    '      - FOLLOW_SYMLINKS=${FOLLOW_SYMLINKS:+1}',
    '      HIDE_DOTFILES: false',
    '      "FOLLOW_SYMLINKS": true',
    "      'FILE_INLINE_ACTIVE': \"false\"",
    '      FOLLOW_SYMLINKS: >',
  ];
  assert.equal(findNonEmptyStaticOnlyDefaults(badSamples.join('\n')).length, badSamples.length);

  for (const rel of composeFiles) {
    const content = fs.readFileSync(path.join(rootDir, rel), 'utf8');
    const badStaticDefaults = findNonEmptyStaticOnlyDefaults(content);
    assert.deepEqual(
      badStaticDefaults,
      [],
      `${rel} must not assign non-empty defaults to static-only env vars alongside default TARGET_URL (cmd/agent fails closed when set in -target mode): ${badStaticDefaults.join('; ')}`
    );
  }

  const dcProbe = spawnSync('docker', ['compose', 'version'], { encoding: 'utf8' });
  if (dcProbe.status !== 0) {
    return;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'webrtc-compose-'));
  try {
    const emptyEnvFile = path.join(tmpDir, 'empty.env');
    fs.writeFileSync(emptyEnvFile, '', 'utf8');

    const makeRoleEnv = (roleVars) => {
      const env = { ...process.env };
      for (const key of Object.keys(env)) {
        if (key.startsWith('COMPOSE_')) {
          delete env[key];
        }
      }
      for (const key of [
        'PORTAL_ORIGIN',
        'SANDBOX_ORIGIN',
        'SIGNAL_URL',
        'SIGNAL_SECRET',
        'ACCESS_SECRET',
        'NODE_ID',
        'TARGET_URL',
        'FOLLOW_SYMLINKS',
        'HIDE_DOTFILES',
        'FILE_INLINE_ACTIVE',
        'ALLOW_PUBLIC',
        'ALLOW_FORCE_REKEY',
        'ALLOW_ANONYMOUS_AGENTS',
        'ALLOW_SAME_SITE_SANDBOX',
        'TLS_AUTO',
        'INSECURE_TARGET',
      ]) {
        delete env[key];
      }
      return { ...env, ...roleVars };
    };

    const parseComposeServices = (yamlText) => {
      const lines = yamlText.split(/\r?\n/);
      const services = [];
      let inServices = false;
      let serviceIndent = null;
      for (const line of lines) {
        if (!inServices) {
          if (line === 'services:') inServices = true;
          continue;
        }
        if (!line.trim() || line.trim().startsWith('#')) continue;
        if (/^\S/.test(line)) break;
        const m = /^(\s+)([a-zA-Z0-9_.-]+):\s*$/.exec(line);
        if (!m) continue;
        if (serviceIndent === null) serviceIndent = m[1].length;
        if (m[1].length === serviceIndent) {
          services.push(m[2]);
        }
      }
      return services;
    };

    const runComposeConfig = (extraArgs, roleVars) =>
      spawnSync('docker', ['compose', '--env-file', emptyEnvFile, ...extraArgs, 'config'], {
        cwd: rootDir,
        env: makeRoleEnv(roleVars),
        encoding: 'utf8',
      });

    const assertRenderedStaticOnlyEmpty = (renderedYaml, label) => {
      const badMatch = /^\s+(?:FOLLOW_SYMLINKS|HIDE_DOTFILES|FILE_INLINE_ACTIVE):\s+(?!""\s*$|null\s*$).+/m.exec(
        renderedYaml
      );
      assert.equal(
        badMatch,
        null,
        `${label} must not render any non-empty static-only env default, got: ${badMatch ? badMatch[0].trim() : ''}`
      );
    };

    // 1. --profile server with ONLY server env vars (no SIGNAL_URL)
    const serverRes = runComposeConfig(['--profile', 'server'], {
      PORTAL_ORIGIN: 'https://portal.example.com',
      SANDBOX_ORIGIN: 'https://*.sandbox.example.net',
      SIGNAL_SECRET: 'test-signal-secret-0123456789',
    });
    assert.equal(serverRes.status, 0, `--profile server config failed: ${serverRes.stderr}`);
    assert.deepEqual(
      parseComposeServices(serverRes.stdout),
      ['server'],
      `--profile server config must define only server service, got:\n${serverRes.stdout}`
    );
    assert.ok(
      serverRes.stdout.includes('PORTAL_ORIGIN: https://portal.example.com') &&
        serverRes.stdout.includes('SANDBOX_ORIGIN: https://*.sandbox.example.net'),
      'server profile must interpolate PORTAL_ORIGIN and SANDBOX_ORIGIN'
    );

    // 2. --profile agent with ONLY agent env vars (no PORTAL_ORIGIN / SANDBOX_ORIGIN)
    const agentRes = runComposeConfig(['--profile', 'agent'], {
      SIGNAL_URL: 'wss://portal.example.com/ws',
      SIGNAL_SECRET: 'test-signal-secret-0123456789',
      ACCESS_SECRET: 'test-access-secret-0123456789',
    });
    assert.equal(agentRes.status, 0, `--profile agent config failed: ${agentRes.stderr}`);
    assert.deepEqual(
      parseComposeServices(agentRes.stdout),
      ['agent'],
      `--profile agent config must define only agent service, got:\n${agentRes.stdout}`
    );
    assert.ok(
      agentRes.stdout.includes('SIGNAL_URL: wss://portal.example.com/ws'),
      'agent profile must interpolate SIGNAL_URL'
    );
    assert.ok(
      agentRes.stdout.includes('FOLLOW_SYMLINKS: ""'),
      'agent profile must leave FOLLOW_SYMLINKS empty by default so -target mode passes cmd/agent Fail-Closed checks'
    );
    assertRenderedStaticOnlyEmpty(agentRes.stdout, 'agent profile');

    // 3. Secrets overlay + --profile server with polluted host SIGNAL_SECRET (must be cleared to "")
    const pollutedSignalSecret = 'polluted-host-signal-secret-must-be-cleared';
    const pollutedAccessSecret = 'polluted-host-access-secret-must-be-cleared';
    const serverSecretsRes = runComposeConfig(
      ['-f', 'docker-compose.yml', '-f', 'docker-compose.secrets.example.yml', '--profile', 'server'],
      {
        PORTAL_ORIGIN: 'https://portal.example.com',
        SANDBOX_ORIGIN: 'https://*.sandbox.example.net',
        SIGNAL_SECRET: pollutedSignalSecret,
      }
    );
    assert.equal(
      serverSecretsRes.status,
      0,
      `secrets overlay --profile server config failed: ${serverSecretsRes.stderr}`
    );
    assert.deepEqual(
      parseComposeServices(serverSecretsRes.stdout),
      ['server'],
      `secrets overlay --profile server config must define only server service, got:\n${serverSecretsRes.stdout}`
    );
    assert.ok(
      serverSecretsRes.stdout.includes('SIGNAL_SECRET: ""') &&
        !serverSecretsRes.stdout.includes(pollutedSignalSecret) &&
        serverSecretsRes.stdout.includes('SIGNAL_SECRET_FILE: /run/secrets/signal_secret'),
      'secrets overlay server must clear host SIGNAL_SECRET to "" and wire SIGNAL_SECRET_FILE'
    );

    // 4. Secrets overlay + --profile agent with polluted host SIGNAL_SECRET & ACCESS_SECRET (both must be cleared to "")
    const agentSecretsRes = runComposeConfig(
      ['-f', 'docker-compose.yml', '-f', 'docker-compose.secrets.example.yml', '--profile', 'agent'],
      {
        SIGNAL_URL: 'wss://portal.example.com/ws',
        SIGNAL_SECRET: pollutedSignalSecret,
        ACCESS_SECRET: pollutedAccessSecret,
      }
    );
    assert.equal(
      agentSecretsRes.status,
      0,
      `secrets overlay --profile agent config failed: ${agentSecretsRes.stderr}`
    );
    assert.deepEqual(
      parseComposeServices(agentSecretsRes.stdout),
      ['agent'],
      `secrets overlay --profile agent config must define only agent service, got:\n${agentSecretsRes.stdout}`
    );
    assert.ok(
      agentSecretsRes.stdout.includes('SIGNAL_SECRET: ""') &&
        agentSecretsRes.stdout.includes('ACCESS_SECRET: ""') &&
        !agentSecretsRes.stdout.includes(pollutedSignalSecret) &&
        !agentSecretsRes.stdout.includes(pollutedAccessSecret) &&
        agentSecretsRes.stdout.includes('SIGNAL_SECRET_FILE: /run/secrets/signal_secret') &&
        agentSecretsRes.stdout.includes('ACCESS_SECRET_FILE: /run/secrets/access_secret') &&
        agentSecretsRes.stdout.includes('FOLLOW_SYMLINKS: ""'),
      'secrets overlay agent must clear host env secrets to "", wire *_FILE secrets, and keep FOLLOW_SYMLINKS empty'
    );
    assertRenderedStaticOnlyEmpty(agentSecretsRes.stdout, 'secrets overlay agent');

    // 5. Combined single-host mode (--profile server --profile agent with production wss:// SIGNAL_URL)
    // Production server enforces Host == portal.example.com (returns 421 on raw loopback 127.0.0.1:8888).
    const combinedRes = runComposeConfig(['--profile', 'server', '--profile', 'agent'], {
      PORTAL_ORIGIN: 'https://portal.example.com',
      SANDBOX_ORIGIN: 'https://*.sandbox.example.net',
      SIGNAL_URL: 'wss://portal.example.com/ws',
      SIGNAL_SECRET: 'test-signal-secret-0123456789',
      ACCESS_SECRET: 'test-access-secret-0123456789',
    });
    assert.equal(combinedRes.status, 0, `combined --profile server --profile agent config failed: ${combinedRes.stderr}`);
    assert.deepEqual(
      parseComposeServices(combinedRes.stdout).sort(),
      ['agent', 'server'],
      `combined profile config must define both agent and server, got:\n${combinedRes.stdout}`
    );
    assert.ok(
      combinedRes.stdout.includes('SIGNAL_URL: wss://portal.example.com/ws') &&
        combinedRes.stdout.includes('FOLLOW_SYMLINKS: ""'),
      'combined profile must interpolate SIGNAL_URL and keep FOLLOW_SYMLINKS empty'
    );
    assertRenderedStaticOnlyEmpty(combinedRes.stdout, 'combined profile');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('OA-02: Release hygiene gate allows only standard Docker bridge CIDR literals (172.16.0.0/12 & 172.17.0.0/16) and fails closed on RFC 1918 host IPs & non-allowlisted subnets', () => {
  const tmpRoot = createIsolatedFixtureRoot();
  const sampleDoc = path.join(tmpRoot, 'docs', 'docker_proxy_hygiene_check.md');
  try {
    // Allowed: ONLY the exact two standard Docker bridge CIDR network literals.
    const allowedSamples = [
      'trusted_proxies: "127.0.0.0/8,::1/128,172.16.0.0/12"\n',
      'TRUSTED_PROXIES=127.0.0.0/8,::1/128,172.17.0.0/16\n',
      'Docker default bridge pool is 172.16.0.0/12. Legacy default bridge is 172.17.0.0/16.\n',
    ];
    for (const sample of allowedSamples) {
      fs.writeFileSync(sampleDoc, sample);
      const out = runGate([], { HYGIENE_ROOT_DIR: tmpRoot });
      assert.ok(out.includes('All release hygiene and version parity checks PASSED'));
    }

    // Forbidden: host IPs, bare network IPs without prefix, non-allowlisted subnets, and malformed suffixes MUST fail closed.
    const forbiddenSamples = [
      'gateway: 172.16.0.1\n',
      'gateway: 172.17.0.1\n',
      'gateway: 172.18.0.1\n',
      'gateway: 172.19.0.1\n',
      'bare_net: 172.16.0.0\n',
      'wrong_prefix: 172.16.0.0/16\n',
      'wrong_prefix: 172.17.0.0/12\n',
      'compose_subnet: 172.18.0.0/16\n',
      'malformed_suffix: 172.16.0.0/120\n',
      'malformed_dotted: 172.16.0.0/12.1\n',
      'malformed_slash: 172.16.0.0/12/24\n',
      'mixed_allow_and_host: "172.16.0.0/12,172.18.0.1"\n',
      'lan_10: 10.0.0.1\n',
      'lan_192: 192.168.1.1\n',
    ];
    for (const sample of forbiddenSamples) {
      fs.writeFileSync(sampleDoc, sample);
      assert.throws(
        () => runGate([], { HYGIENE_ROOT_DIR: tmpRoot }),
        (err) => ((err.stdout || '') + (err.stderr || '')).includes('RFC 1918 private IP'),
        `expected Fail-Closed RFC 1918 rejection for sample: ${sample.trim()}`
      );
    }
  } finally {
    fs.rmSync(tmpRoot, { recursive: true, force: true });
  }
});

test('OA-05: release.yml publish-release depends on build-docker alongside verify-release-readiness and build-matrix', () => {
  const extractJobNeeds = (workflowYaml, jobName) => {
    const lines = workflowYaml.split(/\r?\n/);
    let inJobs = false;
    let inTargetJob = false;
    let jobIndent = null;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      if (!inJobs) {
        if (/^jobs:\s*$/.test(line)) inJobs = true;
        continue;
      }
      if (!line.trim() || line.trim().startsWith('#')) continue;
      if (/^\S/.test(line)) break;
      const mJob = /^(\s+)([A-Za-z0-9_-]+):\s*$/.exec(line);
      if (mJob) {
        if (jobIndent === null) jobIndent = mJob[1].length;
        if (mJob[1].length === jobIndent) {
          if (inTargetJob) break;
          if (mJob[2] === jobName) inTargetJob = true;
          continue;
        }
      }
      if (!inTargetJob) continue;
      const mNeeds = /^(\s+)needs:\s*(.*)$/.exec(line);
      if (!mNeeds || mNeeds[1].length <= jobIndent) continue;
      const rest = mNeeds[2].replace(/\s+#.*$/, '').trim();
      if (rest.startsWith('[') && rest.endsWith(']')) {
        return rest
          .slice(1, -1)
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean);
      }
      if (rest) return [rest];
      const items = [];
      for (let j = i + 1; j < lines.length; j++) {
        const sub = lines[j];
        if (!sub.trim() || sub.trim().startsWith('#')) continue;
        const mItem = /^(\s+)-\s+([A-Za-z0-9_-]+)\s*(?:#.*)?$/.exec(sub);
        if (!mItem || mItem[1].length <= mNeeds[1].length) break;
        items.push(mItem[2]);
      }
      return items;
    }
    return [];
  };

  const releaseYml = fs.readFileSync(path.join(rootDir, '.github', 'workflows', 'release.yml'), 'utf8');
  const publishNeeds = extractJobNeeds(releaseYml, 'publish-release');
  assert.ok(
    publishNeeds.includes('verify-release-readiness'),
    `publish-release.needs must include verify-release-readiness, got: ${JSON.stringify(publishNeeds)}`
  );
  assert.ok(
    publishNeeds.includes('build-matrix'),
    `publish-release.needs must include build-matrix, got: ${JSON.stringify(publishNeeds)}`
  );
  assert.ok(
    publishNeeds.includes('build-docker'),
    `OA-05 regression: publish-release.needs must include build-docker before publishing Docker pull notes, got: ${JSON.stringify(publishNeeds)}`
  );

  // Negative self-check: removing build-docker from publish-release.needs MUST fail the check.
  const mutated = releaseYml.replace(
    /needs:\s*\[\s*verify-release-readiness,\s*build-matrix,\s*build-docker\s*\]/,
    'needs: [ verify-release-readiness, build-matrix ]'
  );
  assert.notEqual(mutated, releaseYml, 'self-check mutation must modify publish-release.needs');
  assert.equal(
    extractJobNeeds(mutated, 'publish-release').includes('build-docker'),
    false,
    'mutated release.yml without build-docker must fail the publish-release.needs dependency check'
  );
});
