import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

import {
  PRESETS,
  approximateRegistrableDomain,
  cleanHostInput,
  createDefaultInput,
  deriveSameSiteSandboxBase,
  generateConfigBundle,
  isPlaceholderSecret,
  shQuote,
  yamlQuote,
} from '../../docs/.vitepress/theme/config-generator/generator.mjs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(__dirname, '..', '..')

const TEST_SECRETS = {
  signalSecret: 'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718',
  accessSecret: 'k9Lm2Np4Qr7St0Vw3Xy6Za8B',
}

function withTestSecrets(presetKey = 'tier1-dual-domain', overrides = {}) {
  return {
    ...createDefaultInput(presetKey),
    ...TEST_SECRETS,
    ...overrides,
  }
}

test('ConfigGenerator: all built-in presets produce zero validation errors when valid secrets are supplied', () => {
  assert.deepEqual(Object.keys(PRESETS), [
    'tier1-dual-domain',
    'tier2-single-domain',
    'tier2-no-wildcard',
    'file-share',
    'local-try',
  ])

  for (const presetKey of Object.keys(PRESETS)) {
    const input = withTestSecrets(presetKey)
    const out = generateConfigBundle(input)
    const errs = out.issues.filter((i) => i.level === 'error')
    assert.deepEqual(errs, [], `preset "${presetKey}" unexpectedly emitted errors: ${JSON.stringify(errs)}`)
    assert.ok(out.server.yaml.includes('addr:'), `preset "${presetKey}" missing server addr`)
    assert.ok(out.agent.yaml.includes('node_id:'), `preset "${presetKey}" missing agent node_id`)
    assert.ok(out.meta.visitorUrl.includes(`#${out.meta.nodeId}`), `preset "${presetKey}" visitorUrl mismatch`)
    // GW-04: Public Nginx reverse-proxy template MUST preserve non-443 ports via `$http_host` (never `$host`).
    if (out.server.nginx) {
      assert.ok(
        out.server.nginx.includes('proxy_set_header Host $http_host;'),
        `preset "${presetKey}" Nginx template must use Host $http_host`
      )
      assert.equal(
        out.server.nginx.includes('proxy_set_header Host $host;'),
        false,
        `preset "${presetKey}" Nginx template must not use port-stripping Host $host`
      )
    }
  }
})

test('ConfigGenerator: negative validation rejects empty/placeholder secrets and Fail-Closed misconfigurations', () => {
  // 0. Default input MUST NOT contain pre-filled placeholder secrets and MUST fail closed until populated
  const rawDefault = createDefaultInput('tier1-dual-domain')
  assert.equal(rawDefault.signalSecret, '')
  assert.equal(rawDefault.accessSecret, '')
  assert.equal(rawDefault.turnPass, '')
  const rawOut = generateConfigBundle(rawDefault)
  assert.ok(rawOut.issues.some((i) => i.level === 'error' && i.code === 'empty_signal_secret'))
  assert.ok(rawOut.issues.some((i) => i.level === 'error' && i.code === 'empty_access_secret'))

  // 0b. Known unsafe placeholder strings MUST be rejected Fail-Closed
  assert.equal(isPlaceholderSecret('replace-with-random-secret-at-least-16-bytes'), true)
  assert.equal(isPlaceholderSecret('replace-with-strong-visitor-password'), true)
  assert.equal(isPlaceholderSecret('changeme'), true)
  assert.equal(isPlaceholderSecret('password'), true)
  assert.equal(isPlaceholderSecret(TEST_SECRETS.signalSecret), false)

  const placeholderOut = generateConfigBundle({
    ...createDefaultInput('tier1-dual-domain'),
    signalSecret: 'replace-with-random-secret-at-least-16-bytes',
    accessSecret: 'replace-with-strong-visitor-password',
    enableTurn: true,
    turnPass: 'replace-with-turn-password',
  })
  assert.ok(placeholderOut.issues.some((i) => i.level === 'error' && i.code === 'placeholder_signal_secret'))
  assert.ok(placeholderOut.issues.some((i) => i.level === 'error' && i.code === 'placeholder_access_secret'))
  assert.ok(placeholderOut.issues.some((i) => i.level === 'error' && i.code === 'placeholder_turn_pass'))

  // 0c. Short custom access secret emits non-blocking weak_access_secret warning
  const weakAcc = generateConfigBundle(withTestSecrets('tier1-dual-domain', { accessSecret: 'short99' }))
  assert.ok(weakAcc.issues.some((i) => i.level === 'warning' && i.code === 'weak_access_secret'))
  assert.equal(weakAcc.issues.some((i) => i.level === 'error'), false)

  // 1. Tier 1 with same registrable root domain
  const sameRootT1 = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      domainTier: 'tier1',
      portalDomain: 'portal.example.com',
      sandboxBaseDomain: 'sbx.example.com',
    }),
  )
  assert.ok(
    sameRootT1.issues.some((i) => i.level === 'error' && i.code === 'tier1_same_root_domain'),
    'expected tier1_same_root_domain error',
  )

  // 2. Tier 2 fixed with same registrable root domain
  const sameRootFixed = generateConfigBundle(
    withTestSecrets('tier2-no-wildcard', {
      domainTier: 'tier2_fixed',
      portalDomain: 'portal.example.com',
      sandboxFixedDomain: 'app.example.com',
    }),
  )
  assert.ok(
    sameRootFixed.issues.some((i) => i.level === 'error' && i.code === 'tier2_fixed_same_root_domain'),
    'expected tier2_fixed_same_root_domain error',
  )

  // 3. Short SIGNAL_SECRET (< 16 bytes)
  const shortSec = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', { signalSecret: 'too-short' }),
  )
  assert.ok(
    shortSec.issues.some((i) => i.level === 'error' && i.code === 'short_signal_secret'),
    'expected short_signal_secret error',
  )

  // 4. Reserved sbx- node ID prefix
  const reservedNode = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', { nodeId: 'sbx-reserved' }),
  )
  assert.ok(
    reservedNode.issues.some((i) => i.level === 'error' && i.code === 'invalid_node_id'),
    'expected invalid_node_id error for sbx-*',
  )

  // 5. Incomplete TURN config
  const badTurn = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      enableTurn: true,
      turnUrl: 'http://not-turn.example.com',
      turnUser: '',
      turnPass: '',
    }),
  )
  assert.ok(badTurn.issues.some((i) => i.code === 'invalid_turn_url'))
  assert.ok(badTurn.issues.some((i) => i.code === 'incomplete_turn_credentials'))

  // 6. Empty ACCESS_SECRET in password mode
  const emptyPass = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', { accessMode: 'password', accessSecret: '   ' }),
  )
  assert.ok(emptyPass.issues.some((i) => i.code === 'empty_access_secret'))

  // 7. Invalid intranet reverse proxy backend / strip prefix / upstreamHost / sni
  const badProxy = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      agentTargetKind: 'reverse_proxy',
      targetUrl: 'https://127.0.0.1:8443',
      agentProxyBackendUrl: 'ftp://127.0.0.1:21',
      agentProxyStripPrefix: '/bad; inject',
      upstreamHost: 'bad host name',
      sni: 'bad sni',
    }),
  )
  assert.ok(badProxy.issues.some((i) => i.code === 'invalid_proxy_backend_url'))
  assert.ok(badProxy.issues.some((i) => i.code === 'invalid_proxy_strip_prefix'))
  assert.ok(badProxy.issues.some((i) => i.code === 'invalid_upstream_host'))
  assert.ok(badProxy.issues.some((i) => i.code === 'invalid_sni'))
})

test('ConfigGenerator: intranet reverse-proxy templates (Nginx, Caddy, Apache) & TLS ignore semantics', () => {
  // 1. Nginx with HTTPS local proxy + insecure_target + HTTPS backend + backend skip verify + X-Forwarded-Proto + prefix strip
  const nginxOut = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      agentTargetKind: 'reverse_proxy',
      agentProxySoftware: 'nginx',
      targetUrl: 'https://127.0.0.1:18443',
      agentProxyBackendUrl: 'https://192.0.2.20:8443',
      upstreamHost: 'app.internal.example',
      sni: 'app.internal.example',
      agentProxyInsecureTarget: true,
      agentProxyBackendInsecure: true,
      agentProxyForceHttpsProto: true,
      agentProxyWebsocket: true,
      agentProxyStripPrefix: '/app',
    }),
  )
  assert.deepEqual(nginxOut.issues.filter((i) => i.level === 'error'), [])
  assert.equal(nginxOut.meta.agentReverseProxyKind, 'nginx')
  assert.match(nginxOut.agent.yaml, /insecure_target: true/)
  assert.match(nginxOut.agent.yaml, /upstream_host: "app\.internal\.example"/)
  assert.match(nginxOut.agent.yaml, /sni: "app\.internal\.example"/)
  assert.match(nginxOut.agent.reverseProxyConfig, /listen 127\.0\.0\.1:18443 ssl;/)
  assert.match(nginxOut.agent.reverseProxyConfig, /server_name app\.internal\.example;/)
  assert.match(nginxOut.agent.reverseProxyConfig, /location \/app\/ \{/)
  assert.match(nginxOut.agent.reverseProxyConfig, /proxy_set_header X-Forwarded-Proto https;/)
  assert.match(nginxOut.agent.reverseProxyConfig, /proxy_set_header Upgrade \$http_upgrade;/)
  assert.match(nginxOut.agent.reverseProxyConfig, /proxy_ssl_verify off;/)

  // 2. HTTP proxy target MUST NOT emit insecure_target or sni even if checkbox/field was toggled earlier
  const caddyHttp = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      agentTargetKind: 'reverse_proxy',
      agentProxySoftware: 'caddy',
      targetUrl: 'http://127.0.0.1:18080',
      agentProxyBackendUrl: 'https://192.0.2.20:8006',
      agentProxyInsecureTarget: true,
      agentProxyBackendInsecure: true,
      agentProxyForceHttpsProto: true,
      agentProxyStripPrefix: '/panel',
      sni: 'ignored-for-http.example',
    }),
  )
  assert.deepEqual(caddyHttp.issues.filter((i) => i.level === 'error'), [])
  assert.equal(caddyHttp.meta.agentReverseProxyKind, 'caddy')
  assert.doesNotMatch(caddyHttp.agent.yaml, /insecure_target:/)
  assert.doesNotMatch(caddyHttp.agent.yaml, /\bsni:/)
  assert.match(caddyHttp.agent.reverseProxyConfig, /auto_https off/)
  assert.match(caddyHttp.agent.reverseProxyConfig, /bind 127\.0\.0\.1/)
  assert.match(caddyHttp.agent.reverseProxyConfig, /handle_path \/panel\/\* \{/)
  assert.match(caddyHttp.agent.reverseProxyConfig, /header_up X-Forwarded-Proto https/)
  assert.match(caddyHttp.agent.reverseProxyConfig, /tls_insecure_skip_verify/)

  // 3. Apache reverse proxy (HTTPS backend + WS upgrade + X-Forwarded-Proto + prefix)
  const apacheOut = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      agentTargetKind: 'reverse_proxy',
      agentProxySoftware: 'apache',
      targetUrl: 'https://127.0.0.1:18443',
      agentProxyBackendUrl: 'https://192.0.2.30:9443',
      upstreamHost: 'portal.internal.example',
      agentProxyInsecureTarget: true,
      agentProxyBackendInsecure: true,
      agentProxyForceHttpsProto: true,
      agentProxyWebsocket: true,
      agentProxyStripPrefix: '/legacy',
    }),
  )
  assert.deepEqual(apacheOut.issues.filter((i) => i.level === 'error'), [])
  assert.equal(apacheOut.meta.agentReverseProxyKind, 'apache')
  assert.match(apacheOut.agent.reverseProxyConfig, /<VirtualHost 127\.0\.0\.1:18443>/)
  assert.match(apacheOut.agent.reverseProxyConfig, /ServerName portal\.internal\.example/)
  assert.match(apacheOut.agent.reverseProxyConfig, /SSLEngine on/)
  assert.match(apacheOut.agent.reverseProxyConfig, /SSLProxyEngine on/)
  assert.match(apacheOut.agent.reverseProxyConfig, /SSLProxyVerify none/)
  assert.match(apacheOut.agent.reverseProxyConfig, /RequestHeader set X-Forwarded-Proto "https"/)
  assert.match(apacheOut.agent.reverseProxyConfig, /ProxyPass\s+\/legacy\/ https:\/\/192\.0\.2\.30:9443\/ upgrade=websocket/)
})

test('ConfigGenerator: Docker non-root port, Docker Desktop rewrite, and escaping invariants', () => {
  // Direct TLS in Docker must bind non-root container port 8443 and map 443:8443
  const dockerDirectTls = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'direct_tls',
      serverRuntime: 'docker',
    }),
  )
  assert.match(dockerDirectTls.server.yaml, /addr: "0\.0\.0\.0:8443"/)
  assert.match(dockerDirectTls.server.dockerCompose, /"443:8443"/)
  assert.match(dockerDirectTls.server.dockerCompose, /CONFIG_FILE=\/etc\/webrtc-gateway\/server\.yaml/)

  // Nginx behind Docker includes Docker bridge subnet in trusted_proxies and reverse proxy snippet
  const dockerNginx = generateConfigBundle(withTestSecrets('tier1-dual-domain'))
  assert.match(dockerNginx.server.yaml, /trusted_proxies: "127\.0\.0\.0\/8,::1\/128,172\.17\.0\.0\/16"/)
  assert.match(dockerNginx.server.reverseProxyConfig, /proxy_set_header Host \$http_host;/)
  assert.doesNotMatch(dockerNginx.server.reverseProxyConfig, /proxy_set_header Host \$host;/)

  // Docker Desktop flag rewrites localhost/127.0.0.1 target to host.docker.internal (including reverse_proxy mode)
  const desktop = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      agentRuntime: 'docker',
      agentTargetKind: 'reverse_proxy',
      dockerDesktopHost: true,
      targetUrl: 'http://127.0.0.1:18080',
    }),
  )
  assert.match(desktop.agent.yaml, /target_url: "http:\/\/host\.docker\.internal:18080"/)
  assert.match(desktop.agent.dockerCompose, /host\.docker\.internal:host-gateway/)
  assert.doesNotMatch(desktop.agent.dockerCompose, /network_mode:\s*"host"/)

  // Domain helpers & shell/YAML escaping
  assert.equal(cleanHostInput('https://*.Portal.Example.com/path'), 'portal.example.com')
  assert.equal(approximateRegistrableDomain('portal.sub.example.co.uk'), 'example.co.uk')
  assert.equal(deriveSameSiteSandboxBase('portal.example.com:8443'), 'sbx.example.com:8443')
  assert.equal(yamlQuote('a"b\nc'), '"a\\"b\\nc"')
  assert.equal(shQuote("sec'ret$1"), `'sec'\\''ret$1'`)

  // Secrets must NEVER be written into generated YAML files
  const withCustomSecrets = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      signalSecret: 'super-secret-cluster-token-2026',
      accessSecret: 'super-secret-visitor-pass-2026',
      enableTurn: true,
      turnPass: 'super-secret-turn-pass-2026',
    }),
  )
  assert.doesNotMatch(withCustomSecrets.server.yaml, /super-secret-/)
  assert.doesNotMatch(withCustomSecrets.agent.yaml, /super-secret-/)
  assert.doesNotMatch(withCustomSecrets.agent.yaml, /cross_origin_isolated:/)
  assert.doesNotMatch(withCustomSecrets.agent.cli, /-cross-origin-isolated/)

  // Opt-in Cross-Origin Isolation flag emits cross_origin_isolated: true in YAML and -cross-origin-isolated in CLI
  const coiBundle = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', { crossOriginIsolated: true }),
  )
  assert.deepEqual(coiBundle.issues.filter((i) => i.level === 'error'), [])
  assert.match(coiBundle.agent.yaml, /cross_origin_isolated: true/)
  assert.match(coiBundle.agent.cli, /-cross-origin-isolated/)

  // v5.0 GA ConfigGenerator hygiene: systemd creates/chowns p2pgw & aligns /usr/local/bin paths,
  // Tier 1 Nginx emits two independent server {} blocks with separate TLS cert paths and Host $http_host.
  const sysdTier1 = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      serverRuntime: 'systemd',
      agentRuntime: 'systemd',
      nodeId: 'nas-home',
    }),
  )
  assert.match(sysdTier1.server.secretSetup, /useradd -r -s \/usr\/sbin\/nologin p2pgw/)
  assert.match(sysdTier1.server.secretSetup, /chown -R p2pgw:p2pgw \/etc\/webrtc-gateway \/var\/lib\/webrtc-gateway/)
  assert.match(sysdTier1.server.checkCmd, /\/usr\/local\/bin\/signal -config \/etc\/webrtc-gateway\/server\.yaml -check/)
  assert.match(sysdTier1.agent.secretSetup, /useradd -r -s \/usr\/sbin\/nologin p2pgw/)
  assert.match(sysdTier1.agent.secretSetup, /chown -R p2pgw:p2pgw \/etc\/webrtc-gateway \/var\/lib\/webrtc-gateway/)
  assert.match(sysdTier1.agent.systemd, /agent-nas-home\.yaml/)
  assert.match(sysdTier1.agent.checkCmd, /\/usr\/local\/bin\/agent -config \/etc\/webrtc-gateway\/agent-nas-home\.yaml -check/)
  const nginxBlocks = sysdTier1.server.reverseProxyConfig.match(/^server \{$/gm) || []
  assert.equal(nginxBlocks.length, 2, 'Tier 1 cross-site Nginx config must emit 2 server blocks for independent certs')
  assert.match(sysdTier1.server.reverseProxyConfig, /server_name portal\.example\.com;/)
  assert.match(sysdTier1.server.reverseProxyConfig, /server_name \*\.sandbox\.example\.net;/)
  assert.doesNotMatch(sysdTier1.server.reverseProxyConfig, /proxy_set_header Host \$host;/)

  // Tier 2 same-site Nginx still uses a single server block; Caddy wildcard notes DNS plugin requirement.
  const sameSiteNginx = generateConfigBundle(withTestSecrets('tier2-single-domain', { tlsMode: 'nginx' }))
  assert.equal((sameSiteNginx.server.reverseProxyConfig.match(/^server \{$/gm) || []).length, 1)
  const caddyWildcard = generateConfigBundle(withTestSecrets('tier1-dual-domain', { tlsMode: 'caddy' }))
  assert.match(caddyWildcard.server.reverseProxyConfig, /xcaddy/)
})

test('ConfigGenerator <-> Go binaries (-check): every generated YAML passes strict KnownFields & Fail-Closed validation', (t) => {
  const signalBin = process.env.SIGNAL_BIN || path.join(repoRoot, 'bin', 'signal')
  const agentBin = process.env.AGENT_BIN || path.join(repoRoot, 'bin', 'agent')
  if (!fs.existsSync(signalBin) || !fs.existsSync(agentBin)) {
    t.skip(`compiled binaries not found (${signalBin}, ${agentBin}); run 'make build' or pass SIGNAL_BIN/AGENT_BIN`)
    return
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wg-cfg-gen-'))
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }))

  // Create real temporary share dir & file so static os.Root checks run end-to-end
  const shareDir = path.join(tmpDir, 'share')
  fs.mkdirSync(shareDir)
  const shareFile = path.join(shareDir, 'release.tar.gz')
  fs.writeFileSync(shareFile, 'demo-artifact')

  // Create a real temporary self-signed cert/key pair when openssl is available
  let certPath = ''
  let keyPath = ''
  try {
    certPath = path.join(tmpDir, 'fullchain.pem')
    keyPath = path.join(tmpDir, 'privkey.pem')
    execFileSync('openssl', [
      'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
      '-nodes', '-subj', '/CN=portal.example.com',
      '-addext', 'subjectAltName=DNS:portal.example.com,DNS:*.sandbox.example.net,DNS:*.sbx.example.com,DNS:app.example.net',
      '-days', '1',
      '-keyout', keyPath, '-out', certPath,
    ], { stdio: 'ignore' })
  } catch {
    certPath = ''
    keyPath = ''
  }

  const scenarios = [
    ...Object.keys(PRESETS).map((preset) => ({
      name: `preset:${preset}`,
      input: withTestSecrets(preset, {
        serverRuntime: preset === 'file-share' ? 'systemd' : PRESETS[preset].serverRuntime,
        agentRuntime: preset === 'file-share' ? 'systemd' : PRESETS[preset].agentRuntime,
        dirPath: shareDir,
        filePath: shareFile,
      }),
    })),
    {
      name: 'cdn-fronting-https-selfsigned',
      input: withTestSecrets('tier1-dual-domain', {
        tlsMode: 'cdn',
        serverRuntime: 'systemd',
        agentRuntime: 'systemd',
        agentTargetKind: 'https_selfsigned',
        targetUrl: 'https://192.0.2.10:8006',
        enableMetrics: true,
      }),
    },
    {
      name: 'intranet-reverse-proxy-nginx-https-insecure',
      input: withTestSecrets('tier1-dual-domain', {
        agentRuntime: 'systemd',
        agentTargetKind: 'reverse_proxy',
        agentProxySoftware: 'nginx',
        targetUrl: 'https://127.0.0.1:18443',
        agentProxyBackendUrl: 'https://192.0.2.20:8443',
        upstreamHost: 'app.internal.example',
        sni: 'app.internal.example',
        agentProxyInsecureTarget: true,
        agentProxyBackendInsecure: true,
        agentProxyForceHttpsProto: true,
        agentProxyStripPrefix: '/app',
      }),
    },
    {
      name: 'intranet-reverse-proxy-caddy-http',
      input: withTestSecrets('tier2-single-domain', {
        agentRuntime: 'systemd',
        agentTargetKind: 'reverse_proxy',
        agentProxySoftware: 'caddy',
        targetUrl: 'http://127.0.0.1:18080',
        agentProxyBackendUrl: 'http://127.0.0.1:8080',
        proxyUrl: 'socks5://127.0.0.1:1080',
      }),
    },
    {
      name: 'intranet-reverse-proxy-apache-https',
      input: withTestSecrets('tier2-no-wildcard', {
        agentRuntime: 'systemd',
        agentTargetKind: 'reverse_proxy',
        agentProxySoftware: 'apache',
        targetUrl: 'https://127.0.0.1:18443',
        agentProxyBackendUrl: 'https://192.0.2.30:9443',
        upstreamHost: 'portal.internal.example',
        agentProxyInsecureTarget: true,
      }),
    },
    {
      name: 'single-file-public-turn-metrics',
      input: withTestSecrets('tier1-dual-domain', {
        serverRuntime: 'systemd',
        agentRuntime: 'systemd',
        agentTargetKind: 'file',
        filePath: shareFile,
        accessMode: 'public',
        enableTurn: true,
        turnUrl: 'turns:turn.example.com:5349?transport=tcp',
        turnUser: 'relay',
        turnPass: 'turn-pass-9876543210ab',
        enableMetrics: true,
      }),
    },
    {
      name: 'cross-origin-isolated-http',
      input: withTestSecrets('tier1-dual-domain', {
        serverRuntime: 'systemd',
        agentRuntime: 'systemd',
        agentTargetKind: 'http',
        crossOriginIsolated: true,
      }),
    },
  ]

  for (const sc of scenarios) {
    const out = generateConfigBundle(sc.input)
    assert.deepEqual(
      out.issues.filter((i) => i.level === 'error'),
      [],
      `scenario "${sc.name}" had validation errors`,
    )
    const subDir = path.join(tmpDir, sc.name.replace(/[^a-z0-9_-]/gi, '_'))
    fs.mkdirSync(subDir, { recursive: true })

    // Rewrite container/system paths to temp dir while preserving EVERY generated YAML key verbatim
    let serverYaml = out.server.yaml.replace(
      '/var/lib/webrtc-gateway/bound-keys.json',
      path.join(subDir, 'bound-keys.json'),
    )
    if (out.meta.directTls) {
      if (!certPath) continue
      serverYaml = serverYaml
        .replace('/etc/webrtc-gateway/certs/fullchain.pem', certPath)
        .replace('/etc/webrtc-gateway/certs/privkey.pem', keyPath)
    }
    const serverYamlPath = path.join(subDir, 'server.yaml')
    fs.writeFileSync(serverYamlPath, serverYaml, { mode: 0o600 })

    execFileSync(signalBin, ['-config', serverYamlPath, '-check'], {
      env: {
        PATH: process.env.PATH || '',
        HOME: tmpDir,
        SIGNAL_SECRET: sc.input.signalSecret,
      },
      stdio: 'pipe',
    })

    let agentYaml = out.agent.yaml
      .replace(/\/var\/lib\/webrtc-gateway\/[^"\n]+\.ed25519\.key/g, path.join(subDir, 'node.ed25519.key'))
      .replace('"/srv/share"', JSON.stringify(shareDir))
      .replace('"/srv/share/file"', JSON.stringify(shareFile))
    const agentYamlPath = path.join(subDir, 'agent.yaml')
    fs.writeFileSync(agentYamlPath, agentYaml, { mode: 0o600 })

    const agentEnv = {
      PATH: process.env.PATH || '',
      HOME: tmpDir,
      SIGNAL_SECRET: sc.input.signalSecret,
    }
    if (sc.input.accessMode === 'password') {
      agentEnv.ACCESS_SECRET = sc.input.accessSecret
    }
    if (sc.input.enableTurn) {
      agentEnv.TURN_PASS = sc.input.turnPass
    }

    execFileSync(agentBin, ['-config', agentYamlPath, '-check'], {
      env: agentEnv,
      stdio: 'pipe',
    })
  }

  // Also verify repo example YAML templates pass strict -check validation
  const exServerYaml = fs
    .readFileSync(path.join(repoRoot, 'configs', 'server.example.yaml'), 'utf8')
    .replace('/var/lib/webrtc-gateway/bound-keys.json', path.join(tmpDir, 'ex-bound-keys.json'))
  const exServerPath = path.join(tmpDir, 'server.example.yaml')
  fs.writeFileSync(exServerPath, exServerYaml, { mode: 0o600 })
  execFileSync(signalBin, ['-config', exServerPath, '-check'], {
    env: { PATH: process.env.PATH || '', HOME: tmpDir, SIGNAL_SECRET: TEST_SECRETS.signalSecret },
    stdio: 'pipe',
  })

  const exAgentYaml = fs
    .readFileSync(path.join(repoRoot, 'configs', 'agent.example.yaml'), 'utf8')
    .replace('/var/lib/webrtc-gateway/homeserver.ed25519.key', path.join(tmpDir, 'ex-node.ed25519.key'))
  const exAgentPath = path.join(tmpDir, 'agent.example.yaml')
  fs.writeFileSync(exAgentPath, exAgentYaml, { mode: 0o600 })
  execFileSync(agentBin, ['-config', exAgentPath, '-check'], {
    env: {
      PATH: process.env.PATH || '',
      HOME: tmpDir,
      SIGNAL_SECRET: TEST_SECRETS.signalSecret,
      ACCESS_SECRET: TEST_SECRETS.accessSecret,
    },
    stdio: 'pipe',
  })
})
