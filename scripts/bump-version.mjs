#!/usr/bin/env node
/**
 * Deterministic Multi-File Version Bumper (Fail-Closed).
 *
 * Updates `VERSION` and every tracked manifest/image/doc version marker atomically
 * in one command, eliminating manual multi-file drift before tagging a release.
 *
 * Usage:
 *   node scripts/bump-version.mjs <X.Y.Z|X.Y.Z-rc.N> [--dry-run]
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validateRatchetForVersion } from './lib/ratchet_sunset.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = process.env.BUMP_ROOT_DIR
  ? path.resolve(process.env.BUMP_ROOT_DIR)
  : path.resolve(__dirname, '..');

const SEMVER_STR = '[0-9]+\\.[0-9]+\\.[0-9]+(?:-(?:alpha|beta|rc)\\.[0-9]+)?';
const SEMVER_RE = new RegExp(`^${SEMVER_STR}$`);

function usageAndExit(msg) {
  if (msg) console.error(`ERROR: ${msg}`);
  console.error('Usage: node scripts/bump-version.mjs <X.Y.Z|X.Y.Z-alpha.N|X.Y.Z-beta.N|X.Y.Z-rc.N> [--dry-run]');
  process.exit(2);
}

let newVersion = null;
let dryRun = false;

for (const arg of process.argv.slice(2)) {
  if (arg === '--dry-run') {
    dryRun = true;
  } else if (arg.startsWith('-')) {
    usageAndExit(`unknown option "${arg}"`);
  } else if (newVersion === null) {
    newVersion = arg;
  } else {
    usageAndExit(`unexpected extra argument "${arg}"`);
  }
}

if (!newVersion) {
  usageAndExit('missing target version');
}
if (!SEMVER_RE.test(newVersion)) {
  usageAndExit(
    `invalid semver "${newVersion}" (expected X.Y.Z or X.Y.Z-(alpha|beta|rc).N without leading "v")`
  );
}

const newTag = `v${newVersion}`;
const versionPath = path.join(rootDir, 'VERSION');
if (!fs.existsSync(versionPath)) {
  console.error(`ERROR: root VERSION file not found at ${versionPath}`);
  process.exit(1);
}
const oldVersion = fs.readFileSync(versionPath, 'utf8').trim();
if (!SEMVER_RE.test(oldVersion)) {
  console.error(`ERROR: current VERSION (${oldVersion}) is not valid semver`);
  process.exit(1);
}

const plannedWrites = []; // { rel, full, content, changed }
const errors = [];

const ratchetSunset = validateRatchetForVersion(rootDir, newVersion);
if (!ratchetSunset.ok) {
  errors.push(...ratchetSunset.errors);
}

function planTextReplace(rel, required, rules) {
  const full = path.join(rootDir, rel);
  if (!fs.existsSync(full)) {
    if (required) errors.push(`missing required file: ${rel}`);
    return;
  }
  const orig = fs.readFileSync(full, 'utf8');
  let next = orig;
  for (const { label, regex, replace } of rules) {
    let matches = 0;
    next = next.replace(regex, (...args) => {
      matches++;
      return typeof replace === 'function' ? replace(...args) : replace;
    });
    if (matches === 0) {
      errors.push(`${rel}: expected pattern not found (${label})`);
    }
  }
  plannedWrites.push({ rel, full, content: next, changed: next !== orig });
}

function planPackageJson(rel, isLock) {
  const full = path.join(rootDir, rel);
  if (!fs.existsSync(full)) return;
  const orig = fs.readFileSync(full, 'utf8');
  let parsed;
  try {
    parsed = JSON.parse(orig);
  } catch (err) {
    errors.push(`${rel}: invalid JSON (${err.message})`);
    return;
  }
  if (typeof parsed.version !== 'string') {
    errors.push(`${rel}: missing top-level "version" field`);
    return;
  }
  parsed.version = newVersion;
  if (isLock && parsed.packages && parsed.packages['']) {
    parsed.packages[''].version = newVersion;
  }
  const next = JSON.stringify(parsed, null, 2) + '\n';
  plannedWrites.push({ rel, full, content: next, changed: next !== orig });
}

// 1. Root VERSION file (Single Source of Truth)
plannedWrites.push({
  rel: 'VERSION',
  full: versionPath,
  content: `${newVersion}\n`,
  changed: fs.readFileSync(versionPath, 'utf8') !== `${newVersion}\n`,
});

// 2. npm manifests & lockfiles
planPackageJson('web/package.json', false);
planPackageJson('web/package-lock.json', true);
planPackageJson('docs/package.json', false);
planPackageJson('docs/package-lock.json', true);

// 3. Container compose file
planTextReplace('docker-compose.yml', true, [
  {
    label: 'VERSION build arg default',
    regex: new RegExp(`VERSION: \\$\\{VERSION:-v${SEMVER_STR}\\}`, 'g'),
    replace: `VERSION: \${VERSION:-${newTag}}`,
  },
  {
    label: 'server/agent GHCR image tags',
    regex: new RegExp(`ghcr\\.io/beingnoability/webrtc-p2p-(server|agent):v${SEMVER_STR}`, 'g'),
    replace: (_m, role) => `ghcr.io/beingnoability/webrtc-p2p-${role}:${newTag}`,
  },
]);

// 4. Docs interactive config generator default image tag
planTextReplace('docs/.vitepress/theme/config-generator/generator.mjs', true, [
  {
    label: 'DEFAULT_IMAGE_TAG',
    regex: new RegExp(`export\\s+const\\s+DEFAULT_IMAGE_TAG\\s*=\\s*['"]v${SEMVER_STR}['"]`, 'g'),
    replace: `export const DEFAULT_IMAGE_TAG = '${newTag}'`,
  },
]);

// 5. Bilingual READMEs & server-use-cases image tags (optional in minimal test fixtures)
for (const readme of ['README.md', 'README_en.md']) {
  planTextReplace(readme, false, [
    {
      label: 'release status bold version tag',
      regex: new RegExp(`(>\\s*\\*\\*(?:版本状态|Release Status)\\*\\*[^\\n]*?)\\*\\*v${SEMVER_STR}\\*\\*`, 'g'),
      replace: (_m, prefix) => `${prefix}**${newTag}**`,
    },
  ]);
}

for (const guide of ['docs/guide/server-use-cases.md', 'docs/en/guide/server-use-cases.md']) {
  planTextReplace(guide, false, [
    {
      label: 'GHCR container tag example',
      regex: new RegExp(`ghcr\\.io/beingnoability/webrtc-p2p-(server|agent):v${SEMVER_STR}`, 'g'),
      replace: (_m, role) => `ghcr.io/beingnoability/webrtc-p2p-${role}:${newTag}`,
    },
  ]);
}

// 6. GitHub Issue template placeholders (optional in minimal test fixtures)
for (const tmpl of [
  '.github/ISSUE_TEMPLATE/01-bug-report.yml',
  '.github/ISSUE_TEMPLATE/02-app-compatibility.yml',
]) {
  planTextReplace(tmpl, false, [
    {
      label: 'issue template example version',
      regex: new RegExp(`e\\.g\\. v${SEMVER_STR}`, 'g'),
      replace: `e.g. ${newTag}`,
    },
  ]);
}

// Fail closed before writing any file so partial updates never happen.
if (errors.length > 0) {
  console.error('Version bump aborted (Fail-Closed, 0 files modified):');
  for (const e of errors) console.error(`  - ${e}`);
  process.exit(1);
}

console.log(`${dryRun ? '[DRY-RUN] ' : ''}Bumping version: ${oldVersion} -> ${newVersion} (${newTag})`);
for (const item of plannedWrites) {
  const status = item.changed ? (dryRun ? 'would update' : 'updated') : 'unchanged';
  if (!dryRun && item.changed) {
    fs.writeFileSync(item.full, item.content, 'utf8');
  }
  console.log(`  [${status}] ${item.rel}`);
}

const wasPre = oldVersion.includes('-');
const isPre = newVersion.includes('-');
console.log('\nNext manual steps:');
console.log(`  1. Fold [Unreleased] into "## [${newTag}] - YYYY-MM-DD" in CHANGELOG.md`);
console.log(`  2. Update docs/RELEASE_NOTES.md with single-version notes and ${newTag} docker pull tags`);
if (wasPre !== isPre) {
  console.log('  3. Verify pre-release vs stable wording in README.md and README_en.md');
}
console.log(`  ${wasPre !== isPre ? '4' : '3'}. Run: node scripts/verify-release-hygiene.mjs --check-tag ${newTag}`);
