/**
 * Zero-dependency O(1) ratchet schema & v5.2.0 hard-sunset validator.
 * Shared single source of truth across:
 *   - scripts/verify-release-hygiene.mjs (pre-commit / pre-push / gate / CI)
 *   - scripts/bump-version.mjs           (version bump guard)
 *   - scripts/check-code-ratchet.mjs     (full ratchet engine)
 */

import fs from 'node:fs';
import path from 'node:path';

export const RATCHET_FILENAME = '.code-ratchet.json';
export const SUNSET_MAJOR = 5;
export const SUNSET_MINOR = 2;
export const MAX_STATE_MACHINE_EXEMPTIONS = 3;
export const MIN_CORE_SECURITY_COVERAGE_FLOOR = 79; // Corresponds to >= 80% measured under floor(actual - 1%).

export const CORE_SECURITY_PACKAGES = Object.freeze([
  'pkg/protocol',
  'pkg/mux',
  'pkg/agent',
  'pkg/proxy',
  'pkg/signaling',
  'pkg/state',
]);

export function parseSemverMajorMinor(versionStr) {
  const m = String(versionStr || '')
    .trim()
    .replace(/^v/, '')
    .match(/^([0-9]+)\.([0-9]+)\.([0-9]+)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/);
  if (!m) return null;
  return { major: Number(m[1]), minor: Number(m[2]), patch: Number(m[3]) };
}

export function isVersionAtOrAboveSunset(versionStr) {
  const parsed = parseSemverMajorMinor(versionStr);
  if (!parsed) return false;
  return parsed.major > SUNSET_MAJOR || (parsed.major === SUNSET_MAJOR && parsed.minor >= SUNSET_MINOR);
}

function isPlainObject(v) {
  return Boolean(v && typeof v === 'object' && !Array.isArray(v));
}

function isPositiveInt(v) {
  return typeof v === 'number' && Number.isInteger(v) && v > 0;
}

function validatePositiveIntMap(map, fieldName, errors) {
  if (!isPlainObject(map)) {
    errors.push(`${RATCHET_FILENAME}.${fieldName} must be an object`);
    return;
  }
  for (const [k, v] of Object.entries(map)) {
    if (!isPositiveInt(v)) {
      errors.push(`${RATCHET_FILENAME}.${fieldName}["${k}"] must be a positive integer (got ${JSON.stringify(v)})`);
    }
  }
}

function validateFunctionsMap(map, errors) {
  if (!isPlainObject(map)) {
    errors.push(`${RATCHET_FILENAME}.functions must be an object`);
    return;
  }
  for (const [k, v] of Object.entries(map)) {
    if (!isPlainObject(v)) {
      errors.push(`${RATCHET_FILENAME}.functions["${k}"] must be an object`);
      continue;
    }
    const keys = Object.keys(v);
    if (keys.length === 0) {
      errors.push(`${RATCHET_FILENAME}.functions["${k}"] must specify sloc and/or cog`);
      continue;
    }
    for (const metric of keys) {
      if (metric !== 'sloc' && metric !== 'cog') {
        errors.push(`${RATCHET_FILENAME}.functions["${k}"] contains unsupported metric "${metric}"`);
      } else if (!isPositiveInt(v[metric])) {
        errors.push(
          `${RATCHET_FILENAME}.functions["${k}"].${metric} must be a positive integer (got ${JSON.stringify(v[metric])})`
        );
      }
    }
  }
}

function validateCoverageFloorMap(map, errors) {
  if (!isPlainObject(map)) {
    errors.push(`${RATCHET_FILENAME}.goCoverageFloors must be an object`);
    return;
  }
  for (const [pkg, floor] of Object.entries(map)) {
    if (typeof floor !== 'number' || !Number.isInteger(floor) || floor < 0 || floor > 100) {
      errors.push(
        `${RATCHET_FILENAME}.goCoverageFloors["${pkg}"] must be an integer in [0, 100] (got ${JSON.stringify(floor)})`
      );
    }
  }
}

export function validateStateMachineExemptions(exemptions) {
  const errors = [];
  if (!isPlainObject(exemptions)) {
    return ['exemptions must be an object'];
  }
  const list = exemptions.stateMachines;
  if (!Array.isArray(list)) {
    return ['exemptions.stateMachines must be an array'];
  }
  if (list.length > MAX_STATE_MACHINE_EXEMPTIONS) {
    errors.push(
      `exemptions.stateMachines exceeds hard quota (${list.length} > ${MAX_STATE_MACHINE_EXEMPTIONS})`
    );
  }
  const seenKeys = new Set();
  for (let i = 0; i < list.length; i++) {
    const item = list[i];
    if (!isPlainObject(item)) {
      errors.push(`exemptions.stateMachines[${i}] must be an object`);
      continue;
    }
    const hasFile = typeof item.file === 'string' && Boolean(item.file.trim());
    const hasFunc = typeof item.func === 'string' && Boolean(item.func.trim());
    if (!hasFile) errors.push(`exemptions.stateMachines[${i}].file must be a non-empty string`);
    if (!hasFunc) errors.push(`exemptions.stateMachines[${i}].func must be a non-empty string`);
    if (hasFile && hasFunc) {
      const key = `${item.file}::${item.func}`;
      if (seenKeys.has(key)) {
        errors.push(`exemptions.stateMachines contains duplicate entry for ${key}`);
      }
      seenKeys.add(key);
    }
    if (typeof item.justification !== 'string' || item.justification.trim().length < 10) {
      errors.push(`exemptions.stateMachines[${i}].justification must explain why the state machine is exempt`);
    }
    if (!isPositiveInt(item.maxCog)) {
      errors.push(`exemptions.stateMachines[${i}].maxCog must be a positive integer`);
    }
    if (!isPositiveInt(item.maxSloc)) {
      errors.push(`exemptions.stateMachines[${i}].maxSloc must be a positive integer`);
    }
  }
  return errors;
}

export function validateRatchetSchema(data) {
  const errors = [];
  if (!isPlainObject(data)) {
    return [`${RATCHET_FILENAME} root must be a JSON object`];
  }
  if (data.schemaVersion !== 1) {
    errors.push(`${RATCHET_FILENAME} schemaVersion must be 1`);
  }
  validatePositiveIntMap(data.files, 'files', errors);
  validateFunctionsMap(data.functions, errors);
  validatePositiveIntMap(data.goLint, 'goLint', errors);
  validateCoverageFloorMap(data.goCoverageFloors, errors);
  errors.push(...validateStateMachineExemptions(data.exemptions));
  return errors;
}

/**
 * Validates `.code-ratchet.json` existence, schema, state-machine quota, and v5.2.0 hard sunset.
 * O(1) JSON-only check with zero external dependencies (safe in git pre-commit hook).
 */
export function validateRatchetForVersion(rootDir, versionStr) {
  const trimmedVer = String(versionStr || '').trim();
  if (!parseSemverMajorMinor(trimmedVer)) {
    return {
      ok: false,
      errors: [`Invalid semver VERSION "${trimmedVer}" for ${RATCHET_FILENAME} sunset check (Fail-Closed)`],
    };
  }

  const ratchetPath = path.join(rootDir, RATCHET_FILENAME);
  if (!fs.existsSync(ratchetPath)) {
    return { ok: false, errors: [`Missing required ${RATCHET_FILENAME} baseline file`] };
  }
  let data;
  try {
    data = JSON.parse(fs.readFileSync(ratchetPath, 'utf8'));
  } catch (err) {
    return { ok: false, errors: [`Invalid JSON in ${RATCHET_FILENAME}: ${err.message}`] };
  }

  const errors = validateRatchetSchema(data);
  if (errors.length > 0) {
    return { ok: false, errors };
  }

  if (isVersionAtOrAboveSunset(trimmedVer)) {
    const fileDebt = Object.keys(data.files).length;
    const funcDebt = Object.keys(data.functions).length;
    const goLintDebt = Object.keys(data.goLint).length;
    if (fileDebt > 0) {
      errors.push(
        `v5.2.0 sunset fuse (${trimmedVer}): ${RATCHET_FILENAME}.files still has ${fileDebt} unretired file debt entries`
      );
    }
    if (funcDebt > 0) {
      errors.push(
        `v5.2.0 sunset fuse (${trimmedVer}): ${RATCHET_FILENAME}.functions still has ${funcDebt} unretired function debt entries`
      );
    }
    if (goLintDebt > 0) {
      errors.push(
        `v5.2.0 sunset fuse (${trimmedVer}): ${RATCHET_FILENAME}.goLint still has ${goLintDebt} unretired Go lint debt entries`
      );
    }
    for (const pkg of CORE_SECURITY_PACKAGES) {
      const floor = data.goCoverageFloors[pkg];
      if (typeof floor !== 'number' || floor < MIN_CORE_SECURITY_COVERAGE_FLOOR) {
        errors.push(
          `v5.2.0 sunset fuse (${trimmedVer}): core security package ${pkg} coverage floor (${floor ?? 'missing'}%) is below required ${MIN_CORE_SECURITY_COVERAGE_FLOOR}% (>= 80% measured)`
        );
      }
    }
  }

  return { ok: errors.length === 0, errors, data };
}
