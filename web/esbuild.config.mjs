import * as esbuild from 'esbuild';
import * as crypto from 'node:crypto';
import * as fs from 'node:fs';
import * as path from 'node:path';

const outdir = path.resolve('dist');
const gwDir = path.join(outdir, '__p2p_gw__');
const assetsDir = path.join(gwDir, 'assets');
const versionFile = path.resolve('..', 'VERSION');
const appVersion = fs.existsSync(versionFile)
  ? `v${fs.readFileSync(versionFile, 'utf8').trim()}`
  : 'v0.0.0-dev';

// Always clean web/dist before building to guarantee zero stale assets or stray .map files.
fs.rmSync(outdir, { recursive: true, force: true });
fs.mkdirSync(assetsDir, { recursive: true });

function shortHash(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex').slice(0, 10);
}

function writeHashedBuffer(data, baseName, ext, subDir = '') {
  const hash = shortHash(data);
  const hashedName = `${baseName}.${hash}.${ext}`;
  const targetDir = subDir ? path.join(gwDir, subDir) : gwDir;
  fs.writeFileSync(path.join(targetDir, hashedName), data);
  return subDir ? `/__p2p_gw__/${subDir}/${hashedName}` : `/__p2p_gw__/${hashedName}`;
}

async function finalizeHtmlAndManifest(isWatch) {
  if (fs.existsSync('src/favicon.svg')) {
    fs.copyFileSync('src/favicon.svg', path.join(outdir, 'favicon.svg'));
  }

  let portalJS = '/__p2p_gw__/portal.js';
  let portalCSS = '/__p2p_gw__/portal.css';
  let bridgeJS = '/__p2p_gw__/assets/bridge.js';
  let patchJS = '/__p2p_gw__/assets/patch.js';
  let workerEsmPatchJS = '/__p2p_gw__/assets/worker_esm_patch.js';
  const swJS = '/__p2p_gw__/sw.js';

  if (fs.existsSync('src/portal/portal.css')) {
    const rawCss = fs.readFileSync('src/portal/portal.css', 'utf8');
    const transformed = await esbuild.transform(rawCss, {
      loader: 'css',
      minify: !isWatch,
    });
    const cssBytes = Buffer.from(transformed.code, 'utf8');
    if (isWatch) {
      fs.writeFileSync(path.join(gwDir, 'portal.css'), cssBytes);
    } else {
      portalCSS = writeHashedBuffer(cssBytes, 'portal', 'css');
    }
  }

  if (!isWatch) {
    const renameToHashed = (name, subDir = '') => {
      const targetDir = subDir ? path.join(gwDir, subDir) : gwDir;
      const rawPath = path.join(targetDir, `${name}.js`);
      const data = fs.readFileSync(rawPath);
      const hashedName = `${name}.${shortHash(data)}.js`;
      fs.renameSync(rawPath, path.join(targetDir, hashedName));
      return subDir ? `/__p2p_gw__/${subDir}/${hashedName}` : `/__p2p_gw__/${hashedName}`;
    };
    portalJS = renameToHashed('portal');
    bridgeJS = renameToHashed('bridge', 'assets');
    patchJS = renameToHashed('patch', 'assets');
    workerEsmPatchJS = renameToHashed('worker_esm_patch', 'assets');
  }

  const manifest = {
    portal_js: portalJS,
    portal_css: portalCSS,
    bridge_js: bridgeJS,
    patch_js: patchJS,
    worker_esm_patch_js: workerEsmPatchJS,
    sw_js: swJS,
  };
  fs.writeFileSync(path.join(gwDir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');

  const replaceRequired = (html, placeholder, replacement, fileLabel) => {
    if (!html.includes(placeholder)) {
      throw new Error(`esbuild: required asset placeholder ${JSON.stringify(placeholder)} not found in ${fileLabel}`);
    }
    return html.replace(placeholder, replacement);
  };

  if (fs.existsSync('src/index.html')) {
    let html = fs.readFileSync('src/index.html', 'utf8');
    html = replaceRequired(html, '/__p2p_gw__/portal.css', portalCSS, 'src/index.html');
    html = replaceRequired(html, '/__p2p_gw__/portal.js', portalJS, 'src/index.html');
    fs.writeFileSync(path.join(outdir, 'index.html'), html);
  }
  if (fs.existsSync('src/bridge/bridge.html')) {
    let html = fs.readFileSync('src/bridge/bridge.html', 'utf8');
    html = replaceRequired(html, '/__p2p_gw__/assets/bridge.js', bridgeJS, 'src/bridge/bridge.html');
    fs.writeFileSync(path.join(gwDir, 'bridge.html'), html);
  }
}

function watchStaticSourceAssets() {
  // Watch parent directories rather than individual file paths so atomic rename-replace saves
  // (Vim/VS Code/editors) never detach Linux inotify watchers from the replaced inode.
  const watchedDirs = new Map([
    ['src', new Set(['index.html', 'favicon.svg'])],
    [path.join('src', 'bridge'), new Set(['bridge.html'])],
    [path.join('src', 'portal'), new Set(['portal.css'])],
  ]);

  let timer = null;
  let syncing = false;
  let pendingResync = false;
  let closed = false;
  const watchers = [];

  const runSync = async () => {
    if (closed) return;
    if (syncing) {
      pendingResync = true;
      return;
    }
    syncing = true;
    try {
      do {
        pendingResync = false;
        await finalizeHtmlAndManifest(true);
      } while (pendingResync && !closed);
    } catch (err) {
      console.error('[watch] Failed to sync static HTML/CSS/SVG assets:', err);
    } finally {
      syncing = false;
    }
  };

  const scheduleSync = () => {
    if (closed) return;
    if (timer) clearTimeout(timer);
    timer = setTimeout(() => {
      timer = null;
      void runSync();
    }, 50);
  };

  for (const [dir, targetNames] of watchedDirs) {
    if (!fs.existsSync(dir)) continue;
    try {
      const watcher = fs.watch(dir, (_eventType, filename) => {
        if (!filename || targetNames.has(String(filename))) {
          scheduleSync();
        }
      });
      watcher.on('error', (err) => {
        console.error(`[watch] Watcher error on ${dir}:`, err);
      });
      watchers.push(watcher);
    } catch (err) {
      console.error(`[watch] Unable to watch ${dir}:`, err);
    }
  }

  return () => {
    closed = true;
    if (timer) {
      clearTimeout(timer);
      timer = null;
    }
    for (const watcher of watchers) {
      try {
        watcher.close();
      } catch {
        // ignore
      }
    }
  };
}

async function build() {
  const isWatch = process.argv.includes('--watch');

  const commonDefine = {
    __APP_VERSION__: JSON.stringify(appVersion),
  };

  const portalOptions = {
    entryPoints: {
      portal: 'src/portal/app.ts',
      'assets/worker_esm_patch': 'src/patch/worker_esm_patch.ts',
    },
    bundle: true,
    outdir: gwDir,
    format: 'esm',
    target: ['es2022'],
    sourcemap: isWatch,
    minify: !isWatch,
    define: commonDefine,
    logLevel: 'info',
  };

  const classicOptions = {
    entryPoints: {
      sw: 'src/sw/sw.ts',
      'assets/patch': 'src/patch/ws_patch.ts',
      'assets/bridge': 'src/bridge/bridge.ts',
    },
    bundle: true,
    outdir: gwDir,
    format: 'iife',
    target: ['es2022'],
    sourcemap: isWatch,
    minify: !isWatch,
    define: commonDefine,
    logLevel: 'info',
  };

  if (isWatch) {
    await finalizeHtmlAndManifest(true);
    const stopStaticWatch = watchStaticSourceAssets();
    const [portalCtx, classicCtx] = await Promise.all([
      esbuild.context(portalOptions),
      esbuild.context(classicOptions),
    ]);
    await Promise.all([portalCtx.watch(), classicCtx.watch()]);
    let shuttingDown = false;
    const shutdown = () => {
      if (shuttingDown) return;
      shuttingDown = true;
      stopStaticWatch();
      void Promise.all([portalCtx.dispose(), classicCtx.dispose()])
        .catch(() => {})
        .finally(() => process.exit(0));
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
    console.log(`Watching web assets (${appVersion})...`);
    return;
  }

  await Promise.all([esbuild.build(portalOptions), esbuild.build(classicOptions)]);
  await finalizeHtmlAndManifest(false);
  console.log(`Web build completed successfully (${appVersion}).`);
}

build().catch((err) => {
  console.error(err);
  process.exit(1);
});
