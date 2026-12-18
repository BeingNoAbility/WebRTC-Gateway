import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from '../../web/node_modules/esbuild/lib/main.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const repoRoot = path.resolve(__dirname, '..', '..');

const codeCache = new Map();
const moduleCache = new Map();
let freshSeq = 0;
let esbuildBuildCount = 0;

/**
 * Returns the cumulative number of `esbuild.build()` invocations executed in this process.
 */
export function getLoaderBuildCount() {
  return esbuildBuildCount;
}

/**
 * Bundles a TypeScript module in-memory via esbuild and imports it as a zero-disk ESM data URL.
 * Compiled bundles and imported module instances are memoized by canonical
 * `(resolvedEntry, platform, sortedDefine)` unless `opts.fresh === true`.
 */
export async function loadTsModule(entryRel, opts = {}) {
  const absEntry = path.resolve(repoRoot, entryRel);
  const platform = opts.platform ?? 'neutral';
  const effectiveDefine = {
    __APP_VERSION__: '"v7.0.0-test"',
    ...(opts.define ?? {}),
  };
  const sortedDefineJson = JSON.stringify(
    Object.keys(effectiveDefine)
      .sort()
      .map((k) => [k, effectiveDefine[k]])
  );
  const cacheKey = `${absEntry}|${platform}|${sortedDefineJson}`;

  const getCompiledCode = () => {
    let codePromise = codeCache.get(cacheKey);
    if (!codePromise) {
      esbuildBuildCount += 1;
      codePromise = esbuild
        .build({
          entryPoints: [absEntry],
          bundle: true,
          write: false,
          format: 'esm',
          platform,
          mainFields: ['module', 'main'],
          target: ['es2022'],
          define: effectiveDefine,
        })
        .then((res) => res.outputFiles[0].text)
        .catch((err) => {
          codeCache.delete(cacheKey);
          throw err;
        });
      codeCache.set(cacheKey, codePromise);
    }
    return codePromise;
  };

  if (opts.fresh) {
    const code = await getCompiledCode();
    const seq = ++freshSeq;
    const freshCode = `${code}\n// fresh=${seq}\n`;
    const dataUrl = `data:text/javascript;base64,${Buffer.from(freshCode).toString('base64')}#fresh=${seq}`;
    return import(dataUrl);
  }

  let modPromise = moduleCache.get(cacheKey);
  if (!modPromise) {
    modPromise = getCompiledCode()
      .then((code) => {
        const dataUrl = `data:text/javascript;base64,${Buffer.from(code).toString('base64')}`;
        return import(dataUrl);
      })
      .catch((err) => {
        moduleCache.delete(cacheKey);
        throw err;
      });
    moduleCache.set(cacheKey, modPromise);
  }
  return modPromise;
}
