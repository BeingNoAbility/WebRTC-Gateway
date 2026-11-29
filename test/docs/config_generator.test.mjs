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
  shQuote,
  yamlQuote,
} from '../../docs/.vitepress/theme/config-generator/generator.mjs'

const __dirname = path.dirname(fileURLToPath(import.meta.url))
const repoRoot = path.resolve(__dirname, '..', '..')

test('ConfigGenerator: all built-in presets produce zero validation errors', () => {
  for (const presetKey of Object.keys(PRESETS)) {
    const input = createDefaultInput(presetKey)
    const out = generateConfigBundle(input)
    const errs = out.issues.filter((i) => i.level === 'error')
    assert.deepEqual(errs, [], `preset "${presetKey}" unexpectedly emitted errors: ${JSON.stringify(errs)}`)
    assert.ok(out.server.yaml.includes('addr:'), `preset "${presetKey}" missing server addr`)
    assert.ok(out.agent.yaml.includes('node_id:'), `preset "${presetKey}" missing agent node_id`)
    assert.ok(out.meta.visitorUrl.includes(`#${out.meta.nodeId}`), `preset "${presetKey}" visitorUrl mismatch`)
  }
})

test('ConfigGenerator: negative validation catches Fail-Closed misconfigurations', () => {
  // 1. Tier 1 with same registrable root domain
  const sameRootT1 = generateConfigBundle({
    ...createDefaultInput('nas-tier1-nginx'),
    domainTier: 'tier1',
    portalDomain: 'portal.example.com',
    sandboxBaseDomain: 'sbx.example.com',
  })
  assert.ok(
    sameRootT1.issues.some((i) => i.level === 'error' && i.code === 'tier1_same_root_domain'),
    'expected tier1_same_root_domain error',
  )

  // 2. Tier 2 fixed with same registrable root domain
  const sameRootFixed = generateConfigBundle({
    ...createDefaultInput('no-wildcard-caddy'),
    domainTier: 'tier2_fixed',
    portalDomain: 'portal.example.com',
    sandboxFixedDomain: 'app.example.com',
  })
  assert.ok(
    sameRootFixed.issues.some((i) => i.level === 'error' && i.code === 'tier2_fixed_same_root_domain'),
    'expected tier2_fixed_same_root_domain error',
  )

  // 3. Short SIGNAL_SECRET (< 16 bytes)
  const shortSec = generateConfigBundle({
    ...createDefaultInput('nas-tier1-nginx'),
    signalSecret: 'too-short',
  })
  assert.ok(
    shortSec.issues.some((i) => i.level === 'error' && i.code === 'short_signal_secret'),
    'expected short_signal_secret error',
  )

  // 4. Reserved sbx- node ID prefix
  const reservedNode = generateConfigBundle({
    ...createDefaultInput('nas-tier1-nginx'),
    nodeId: 'sbx-reserved',
  })
  assert.ok(
    reservedNode.issues.some((i) => i.level === 'error' && i.code === 'invalid_node_id'),
    'expected invalid_node_id error for sbx-*',
  )

  // 5. Incomplete TURN config
  const badTurn = generateConfigBundle({
    ...createDefaultInput('nas-tier1-nginx'),
    enableTurn: true,
    turnUrl: 'http://not-turn.example.com',
    turnUser: '',
    turnPass: '',
  })
  assert.ok(badTurn.issues.some((i) => i.code === 'invalid_turn_url'))
  assert.ok(badTurn.issues.some((i) => i.code === 'incomplete_turn_credentials'))

  // 6. Empty ACCESS_SECRET in password mode
  const emptyPass = generateConfigBundle({
    ...createDefaultInput('nas-tier1-nginx'),
    accessMode: 'password',
    accessSecret: '   ',
  })
  assert.ok(emptyPass.issues.some((i) => i.code === 'empty_access_secret'))
})

test('ConfigGenerator: Docker non-root port, Docker Desktop rewrite, and escaping invariants', () => {
  // Direct TLS in Docker must bind non-root container port 8443 and map 443:8443
  const dockerDirectTls = generateConfigBundle({
    ...createDefaultInput('nas-tier1-nginx'),
    tlsMode: 'direct_tls',
    serverRuntime: 'docker',
  })
  assert.match(dockerDirectTls.server.yaml, /addr: "0\.0\.0\.0:8443"/)
  assert.match(dockerDirectTls.server.dockerCompose, /"443:8443"/)
  assert.match(dockerDirectTls.server.dockerCompose, /CONFIG_FILE=\/etc\/webrtc-gateway\/server\.yaml/)

  // Nginx behind Docker includes Docker bridge subnet in trusted_proxies and reverse proxy snippet
  const dockerNginx = generateConfigBundle(createDefaultInput('nas-tier1-nginx'))
  assert.match(dockerNginx.server.yaml, /trusted_proxies: "127\.0\.0\.0\/8,::1\/128,172\.17\.0\.0\/16"/)
  assert.match(dockerNginx.server.reverseProxyConfig, /proxy_set_header Host \$host;/)

  // Docker Desktop flag rewrites localhost/127.0.0.1 target to host.docker.internal
  const desktop = generateConfigBundle({
    ...createDefaultInput('nas-tier1-nginx'),
    agentRuntime: 'docker',
    dockerDesktopHost: true,
    targetUrl: 'http://127.0.0.1:8096',
  })
  assert.match(desktop.agent.yaml, /target_url: "http:\/\/host\.docker\.internal:8096"/)
  assert.match(desktop.agent.dockerCompose, /host\.docker\.internal:host-gateway/)
  assert.doesNotMatch(desktop.agent.dockerCompose, /network_mode:\s*"host"/)

  // Domain helpers & shell/YAML escaping
  assert.equal(cleanHostInput('https://*.Portal.Example.com/path'), 'portal.example.com')
  assert.equal(approximateRegistrableDomain('portal.sub.example.co.uk'), 'example.co.uk')
  assert.equal(deriveSameSiteSandboxBase('portal.example.com:8443'), 'sbx.example.com:8443')
  assert.equal(yamlQuote('a"b\nc'), '"a\\"b\\nc"')
  assert.equal(shQuote("sec'ret$1"), `'sec'\\''ret$1'`)

  // Secrets must NEVER be written into generated YAML files
  const withCustomSecrets = generateConfigBundle({
    ...createDefaultInput('nas-tier1-nginx'),
    signalSecret: 'super-secret-cluster-token-2026',
    accessSecret: 'super-secret-visitor-pass-2026',
    enableTurn: true,
    turnPass: 'super-secret-turn-pass-2026',
  })
  assert.doesNotMatch(withCustomSecrets.server.yaml, /super-secret-/)
  assert.doesNotMatch(withCustomSecrets.agent.yaml, /super-secret-/)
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
      '-nodes', '-subj', '/CN=portal.example.com', '-days', '1',
      '-keyout', keyPath, '-out', certPath,
    ], { stdio: 'ignore' })
  } catch {
    certPath = ''
    keyPath = ''
  }

  const scenarios = [
    ...Object.keys(PRESETS).map((preset) => ({
      name: `preset:${preset}`,
      input: {
        ...createDefaultInput(preset),
        // Use non-docker runtime when testing direct host paths for dir/file & temp certs
        serverRuntime: preset === 'file-share' || preset === 'cdn-cloudflare' ? 'systemd' : PRESETS[preset].serverRuntime,
        agentRuntime: preset === 'file-share' ? 'systemd' : PRESETS[preset].agentRuntime,
        dirPath: shareDir,
        filePath: shareFile,
      },
    })),
    {
      name: 'single-file-public-turn-metrics',
      input: {
        ...createDefaultInput('nas-tier1-nginx'),
        serverRuntime: 'systemd',
        agentRuntime: 'systemd',
        agentTargetKind: 'file',
        filePath: shareFile,
        accessMode: 'public',
        enableTurn: true,
        turnUrl: 'turns:turn.example.com:5349?transport=tcp',
        turnUser: 'relay',
        turnPass: 'turn-pass-123456',
        enableMetrics: true,
      },
    },
    {
      name: 'upstream-host-sni-proxy',
      input: {
        ...createDefaultInput('truenas-single-domain'),
        agentRuntime: 'systemd',
        upstreamHost: 'truenas.internal.example',
        sni: 'truenas.internal.example',
        proxyUrl: 'socks5://127.0.0.1:1080',
      },
    },
  ]

  for (const sc of scenarios) {
    const out = generateConfigBundle(sc.input)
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
    env: { PATH: process.env.PATH || '', HOME: tmpDir, SIGNAL_SECRET: 'example-cluster-secret-24b' },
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
      SIGNAL_SECRET: 'example-cluster-secret-24b',
      ACCESS_SECRET: 'example-visitor-pass',
    },
    stdio: 'pipe',
  })
})
