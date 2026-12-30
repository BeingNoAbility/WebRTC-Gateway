import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

import {
  PRESETS,
  createDefaultInput,
  generateConfigBundle,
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

function parseGeneratedCli(cliStr) {
  const collapsed = cliStr.replace(/\\\n\s*/g, ' ').trim()
  const tokens = []
  let i = 0
  while (i < collapsed.length) {
    while (i < collapsed.length && /\s/.test(collapsed[i])) i++
    if (i >= collapsed.length) break
    let cur = ''
    let inSingle = false
    let sawQuote = false
    let eqAt = -1
    while (i < collapsed.length) {
      const ch = collapsed[i]
      if (inSingle) {
        if (ch === "'") inSingle = false
        else cur += ch
        i++
      } else if (ch === "'") {
        inSingle = true
        sawQuote = true
        i++
      } else if (ch === '\\' && i + 1 < collapsed.length) {
        cur += collapsed[i + 1]
        i += 2
      } else if (/\s/.test(ch)) {
        break
      } else {
        if (ch === '=' && eqAt < 0 && !sawQuote) eqAt = cur.length
        cur += ch
        i++
      }
    }
    assert.equal(inSingle, false, `unterminated single quote in CLI: ${cliStr}`)
    tokens.push({ value: cur, eqAt })
  }

  const env = {}
  let idx = 0
  while (
    idx < tokens.length &&
    tokens[idx].eqAt > 0 &&
    /^[A-Z0-9_]+$/.test(tokens[idx].value.slice(0, tokens[idx].eqAt))
  ) {
    const tok = tokens[idx]
    env[tok.value.slice(0, tok.eqAt)] = tok.value.slice(tok.eqAt + 1)
    idx++
  }
  return {
    binary: tokens[idx]?.value || '',
    env,
    args: tokens.slice(idx + 1).map((t) => t.value),
  }
}

test('ConfigGenerator <-> Go binaries (-check): every generated YAML passes strict KnownFields & Fail-Closed validation', (t) => {
  const signalBin = process.env.SIGNAL_BIN || path.join(repoRoot, 'bin', 'signal')
  const agentBin = process.env.AGENT_BIN || path.join(repoRoot, 'bin', 'agent')
  if (!fs.existsSync(signalBin) || !fs.existsSync(agentBin)) {
    t.skip(`compiled binaries not found (${signalBin}, ${agentBin}); run 'make build' or pass SIGNAL_BIN/AGENT_BIN`)
    return
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wg-cfg-gen-'))
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }))

  const shareDir = path.join(tmpDir, 'share')
  fs.mkdirSync(shareDir)
  const shareFile = path.join(shareDir, 'release.tar.gz')
  fs.writeFileSync(shareFile, 'demo-artifact')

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
      name: 'oa03-docker-direct-tls-same-dir',
      input: withTestSecrets('tier1-dual-domain', {
        tlsMode: 'direct_tls',
        serverRuntime: 'docker',
        tlsCertPath: '/opt/certs/site.crt',
        tlsKeyPath: '/opt/certs/site.key',
      }),
    },
    {
      name: 'oa03-docker-direct-tls-diff-dirs',
      input: withTestSecrets('tier1-dual-domain', {
        tlsMode: 'direct_tls',
        serverRuntime: 'docker',
        tlsCertPath: '/etc/ssl/certs/site.crt',
        tlsKeyPath: '/etc/ssl/private/site.key',
      }),
    },
    {
      name: 'oa03-docker-direct-tls-certbot',
      input: withTestSecrets('tier1-dual-domain', {
        tlsMode: 'direct_tls',
        serverRuntime: 'docker',
        tlsCertPath: '/etc/letsencrypt/live/portal.example.com/fullchain.pem',
        tlsKeyPath: '/etc/letsencrypt/live/portal.example.com/privkey.pem',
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
    {
      name: 'caddy-non443-custom-port',
      input: withTestSecrets('tier1-dual-domain', {
        tlsMode: 'caddy',
        serverRuntime: 'systemd',
        agentRuntime: 'systemd',
        portalDomain: 'portal.example.com:8443',
        sandboxBaseDomain: 'sandbox.example.net:8443',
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

    let serverYaml = out.server.yaml.replace(
      '/var/lib/webrtc-gateway/bound-keys.json',
      path.join(subDir, 'bound-keys.json'),
    )
    if (out.meta.directTls) {
      if (!certPath) continue
      serverYaml = serverYaml
        .replace(/^tls_cert:\s*"[^"]+"/m, `tls_cert: ${yamlQuote(certPath)}`)
        .replace(/^tls_key:\s*"[^"]+"/m, `tls_key: ${yamlQuote(keyPath)}`)
    }
    const serverYamlPath = path.join(subDir, 'server.yaml')
    fs.writeFileSync(serverYamlPath, serverYaml, { mode: 0o600 })

    execFileSync(signalBin, ['-config', serverYamlPath, '-check'], {
      env: { PATH: process.env.PATH || '', HOME: tmpDir, SIGNAL_SECRET: sc.input.signalSecret },
      stdio: 'pipe',
    })

    const agentYaml = out.agent.yaml
      .replace(/\/var\/lib\/webrtc-gateway\/[^"\n]+\.ed25519\.key/g, path.join(subDir, 'node.ed25519.key'))
      .replace('"/srv/share"', JSON.stringify(shareDir))
      .replace(/"\/srv\/share\/[^"\n]+"/g, JSON.stringify(shareFile))
    const agentYamlPath = path.join(subDir, 'agent.yaml')
    fs.writeFileSync(agentYamlPath, agentYaml, { mode: 0o600 })

    const agentEnv = { PATH: process.env.PATH || '', HOME: tmpDir, SIGNAL_SECRET: sc.input.signalSecret }
    if (sc.input.accessMode === 'password') agentEnv.ACCESS_SECRET = sc.input.accessSecret
    if (sc.input.enableTurn) agentEnv.TURN_PASS = sc.input.turnPass

    execFileSync(agentBin, ['-config', agentYamlPath, '-check'], { env: agentEnv, stdio: 'pipe' })
  }

  // Verify repo example YAML templates pass strict -check validation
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

  // Cross-runtime secret hygiene parity
  for (const okSig of ['安全密钥六字', '🔑🔑🔑🔑']) {
    execFileSync(signalBin, ['-config', exServerPath, '-check'], {
      env: { PATH: process.env.PATH || '', HOME: tmpDir, SIGNAL_SECRET: okSig },
      stdio: 'pipe',
    })
  }
  const exTurnAgentPath = path.join(tmpDir, 'agent.turn.yaml')
  fs.writeFileSync(
    exTurnAgentPath,
    `${exAgentYaml}\nturn_url: "turn:turn.example.com:3478?transport=udp"\nturn_user: "relay"\n`,
    { mode: 0o600 },
  )
  execFileSync(agentBin, ['-config', exTurnAgentPath, '-check'], {
    env: {
      PATH: process.env.PATH || '',
      HOME: tmpDir,
      SIGNAL_SECRET: '安全密钥六字',
      ACCESS_SECRET: 'my visitor pass 2026',
      TURN_PASS: 'turn relay pass 2026',
    },
    stdio: 'pipe',
  })

  const expectFailClosed = (fieldRe) => (err) => {
    const stderr = String(err?.stderr || err?.message || '')
    assert.match(stderr, /Fail-Closed/i, `expected Fail-Closed in stderr, got: ${stderr}`)
    assert.match(stderr, fieldRe, `expected ${fieldRe} in stderr, got: ${stderr}`)
    return true
  }

  assert.throws(
    () =>
      execFileSync(signalBin, ['-config', exServerPath, '-check'], {
        env: { PATH: process.env.PATH || '', HOME: tmpDir, SIGNAL_SECRET: '安全密钥五' },
        stdio: 'pipe',
      }),
    expectFailClosed(/SIGNAL_SECRET/),
  )

  for (const badSecret of [
    '0123456789abcdef ',
    ' 0123456789abcdef',
    '01234567\t89abcdef',
    '01234567\x7f89abcdef',
    '\u0085'.repeat(8),
  ]) {
    assert.throws(
      () =>
        execFileSync(signalBin, ['-config', exServerPath, '-check'], {
          env: { PATH: process.env.PATH || '', HOME: tmpDir, SIGNAL_SECRET: badSecret },
          stdio: 'pipe',
        }),
      expectFailClosed(/SIGNAL_SECRET/),
    )
    assert.throws(
      () =>
        execFileSync(agentBin, ['-config', exAgentPath, '-check'], {
          env: { PATH: process.env.PATH || '', HOME: tmpDir, SIGNAL_SECRET: badSecret, ACCESS_SECRET: TEST_SECRETS.accessSecret },
          stdio: 'pipe',
        }),
      expectFailClosed(/SIGNAL_SECRET/),
    )
    assert.throws(
      () =>
        execFileSync(agentBin, ['-config', exAgentPath, '-check'], {
          env: { PATH: process.env.PATH || '', HOME: tmpDir, SIGNAL_SECRET: TEST_SECRETS.signalSecret, ACCESS_SECRET: badSecret },
          stdio: 'pipe',
        }),
      expectFailClosed(/ACCESS_SECRET/),
    )
    assert.throws(
      () =>
        execFileSync(agentBin, ['-config', exTurnAgentPath, '-check'], {
          env: {
            PATH: process.env.PATH || '',
            HOME: tmpDir,
            SIGNAL_SECRET: TEST_SECRETS.signalSecret,
            ACCESS_SECRET: TEST_SECRETS.accessSecret,
            TURN_PASS: badSecret,
          },
          stdio: 'pipe',
        }),
      expectFailClosed(/TURN_PASS/),
    )
  }
})

test('ConfigGenerator <-> Go binaries (-check): decoupled role YAML + direct CLI flag parity', (t) => {
  const signalBin = process.env.SIGNAL_BIN || path.join(repoRoot, 'bin', 'signal')
  const agentBin = process.env.AGENT_BIN || path.join(repoRoot, 'bin', 'agent')
  if (!fs.existsSync(signalBin) || !fs.existsSync(agentBin)) {
    t.skip(`compiled binaries not found (${signalBin}, ${agentBin}); run 'make build' or pass SIGNAL_BIN/AGENT_BIN`)
    return
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wg-cfg-decouple-'))
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }))

  const shareDir = path.join(tmpDir, 'share')
  fs.mkdirSync(shareDir)
  const shareFile = path.join(shareDir, 'release.tar.gz')
  fs.writeFileSync(shareFile, 'demo-artifact')

  const signalScenarios = [
    {
      name: 'signal-node-secrets-ratelimit-jsonlog',
      input: withTestSecrets('signal-multi-node', {
        serverRuntime: 'systemd',
        maxIpConns: '32',
        maxIpMsgs: '240',
        serverLogLevel: 'warn',
        serverLogFormat: 'json',
        enableMetrics: true,
      }),
    },
    {
      name: 'signal-shared-secret-force-rekey',
      input: withTestSecrets('signal-tier1', {
        serverRuntime: 'systemd',
        allowForceRekey: true,
        maxIpConns: '128',
        serverLogLevel: 'debug',
      }),
    },
    {
      name: 'both-local-9090-metrics-avoid-conflict',
      input: withTestSecrets('local-try', { localPort: '9090', enableMetrics: true }),
    },
    {
      name: 'signal-docker-metrics-node-secrets',
      input: withTestSecrets('signal-multi-node', { serverRuntime: 'docker', enableMetrics: true }),
    },
    {
      name: 'both-node-secrets-yaml-null-node-id',
      input: withTestSecrets('tier1-dual-domain', {
        signalAuthMode: 'node_secrets',
        serverRuntime: 'systemd',
        nodeId: 'null',
      }),
    },
  ]

  for (const sc of signalScenarios) {
    const out = generateConfigBundle(sc.input)
    assert.deepEqual(out.issues.filter((i) => i.level === 'error'), [], `signal scenario "${sc.name}" had errors`)

    const subDir = path.join(tmpDir, sc.name)
    fs.mkdirSync(subDir, { recursive: true })
    const boundKeysPath = path.join(subDir, 'bound-keys.json')
    const nodeSecretsPath = path.join(subDir, 'node-secrets.yaml')
    if (out.server.nodeSecretsYaml) {
      fs.writeFileSync(nodeSecretsPath, out.server.nodeSecretsYaml, { mode: 0o600 })
    }

    const serverYaml = out.server.yaml
      .replace('/var/lib/webrtc-gateway/bound-keys.json', boundKeysPath)
      .replace('/etc/webrtc-gateway/node-secrets.yaml', nodeSecretsPath)
    const serverYamlPath = path.join(subDir, 'server.yaml')
    fs.writeFileSync(serverYamlPath, serverYaml, { mode: 0o600 })
    const yamlEnv = { PATH: process.env.PATH || '', HOME: tmpDir }
    if (out.meta.hasServerEnv) yamlEnv.SIGNAL_SECRET = sc.input.signalSecret
    execFileSync(signalBin, ['-config', serverYamlPath, '-check'], { env: yamlEnv, stdio: 'pipe' })

    if (sc.name === 'both-node-secrets-yaml-null-node-id') {
      const unquotedPath = path.join(subDir, 'unquoted-null.yaml')
      fs.writeFileSync(unquotedPath, `null: ${yamlQuote(sc.input.signalSecret)}\n`, { mode: 0o600 })
      const unquotedServerYamlPath = path.join(subDir, 'server-unquoted.yaml')
      fs.writeFileSync(unquotedServerYamlPath, serverYaml.replace(nodeSecretsPath, unquotedPath), { mode: 0o600 })
      assert.throws(
        () => execFileSync(signalBin, ['-config', unquotedServerYamlPath, '-check'], { env: yamlEnv, stdio: 'pipe' }),
        (err) => {
          assert.match(String(err?.stderr || err?.message || ''), /Fail-Closed/i)
          return true
        },
      )
    }

    const parsedCli = parseGeneratedCli(out.server.cli)
    assert.equal(parsedCli.binary, './signal')
    const cliArgs = parsedCli.args.map((a) =>
      a.replace('/var/lib/webrtc-gateway/bound-keys.json', boundKeysPath).replace('/etc/webrtc-gateway/node-secrets.yaml', nodeSecretsPath),
    )
    execFileSync(signalBin, [...cliArgs, '-check'], {
      env: { PATH: process.env.PATH || '', HOME: tmpDir, ...parsedCli.env },
      stdio: 'pipe',
    })
  }

  const agentScenarios = [
    {
      name: 'agent-custom-signal-ice-streams-jsonlog',
      input: withTestSecrets('agent-web-app', {
        agentRuntime: 'systemd',
        agentPortalUrl: 'https://portal.example.com',
        agentSignalUrlOverride: 'wss://sig.example.com/ws',
        maxStreams: '256',
        stunServers: 'none',
        iceMdns: false,
        agentLogLevel: 'debug',
        agentLogFormat: 'json',
        enableMetrics: true,
        crossOriginIsolated: true,
      }),
    },
    {
      name: 'agent-docker-desktop-metrics',
      input: withTestSecrets('agent-web-app', {
        agentRuntime: 'docker',
        dockerDesktopHost: true,
        enableMetrics: true,
        signalSecret: "sec'ret with $HOME \\01234567\\",
        accessSecret: "acc'pass $TOKEN \\01234567\\",
      }),
    },
    {
      name: 'agent-dir-all-static-flags',
      input: withTestSecrets('agent-file-share', {
        agentRuntime: 'systemd',
        agentTargetKind: 'dir',
        dirPath: shareDir,
        hideDotfiles: false,
        followSymlinks: true,
        fileInlineActive: true,
        stunServers: 'stun:stun.cloudflare.com:3478,stuns:[2001:db8::1]:5349',
      }),
    },
    {
      name: 'agent-file-all-static-flags',
      input: withTestSecrets('agent-file-share', {
        agentRuntime: 'systemd',
        agentTargetKind: 'file',
        filePath: shareFile,
        hideDotfiles: false,
        followSymlinks: true,
        fileInlineActive: true,
      }),
    },
    {
      name: 'agent-anonymous-public-loopback',
      input: {
        ...createDefaultInput('agent-web-app'),
        agentRuntime: 'systemd',
        agentPortalUrl: 'http://127.0.0.1:8888',
        agentSignalAuthMode: 'anonymous',
        accessMode: 'public',
      },
    },
    {
      name: 'agent-http-portal-with-wss-override',
      input: withTestSecrets('agent-web-app', {
        agentRuntime: 'systemd',
        agentPortalUrl: 'http://portal.example.com',
        agentSignalUrlOverride: 'wss://sig.example.com/ws',
      }),
    },
    {
      name: 'agent-http-portal-anonymous',
      input: {
        ...createDefaultInput('agent-web-app'),
        agentRuntime: 'systemd',
        agentPortalUrl: 'http://portal.example.com',
        agentSignalAuthMode: 'anonymous',
        accessMode: 'public',
      },
    },
    {
      name: 'agent-https-selfsigned-sni-proxy-turn',
      input: withTestSecrets('agent-web-app', {
        agentRuntime: 'systemd',
        agentTargetKind: 'https_selfsigned',
        targetUrl: 'https://192.0.2.10:8443',
        upstreamHost: 'app.internal.example:8443',
        sni: 'app.internal.example',
        proxyUrl: 'socks5://127.0.0.1:1080',
        enableTurn: true,
        turnUrl: 'turns:turn.example.com:5349?transport=tcp',
        turnUser: 'relay-user',
        turnPass: 'turn-relay-pass-2026',
        maxStreams: '1024',
        agentLogLevel: 'warn',
        agentLogFormat: 'json',
      }),
    },
  ]

  for (const sc of agentScenarios) {
    const out = generateConfigBundle(sc.input)
    assert.deepEqual(out.issues.filter((i) => i.level === 'error'), [], `agent scenario "${sc.name}" had errors`)

    const subDir = path.join(tmpDir, sc.name)
    fs.mkdirSync(subDir, { recursive: true })
    const keyPath = path.join(subDir, 'node.ed25519.key')

    const agentYaml = out.agent.yaml
      .replace(/\/var\/lib\/webrtc-gateway\/[^"\n]+\.ed25519\.key/g, keyPath)
      .replace('"/srv/share"', JSON.stringify(shareDir))
      .replace(/"\/srv\/share\/[^"\n]+"/g, JSON.stringify(shareFile))
    const agentYamlPath = path.join(subDir, 'agent.yaml')
    fs.writeFileSync(agentYamlPath, agentYaml, { mode: 0o600 })

    const yamlEnv = { PATH: process.env.PATH || '', HOME: tmpDir }
    if (out.meta.agentSignalAuthMode === 'secret') yamlEnv.SIGNAL_SECRET = sc.input.signalSecret
    if (sc.input.accessMode === 'password') yamlEnv.ACCESS_SECRET = sc.input.accessSecret
    if (sc.input.enableTurn) yamlEnv.TURN_PASS = sc.input.turnPass
    execFileSync(agentBin, ['-config', agentYamlPath, '-check'], { env: yamlEnv, stdio: 'pipe' })

    const parsedCli = parseGeneratedCli(out.agent.cli)
    assert.equal(parsedCli.binary, './agent')
    const cliArgs = parsedCli.args.map((a) => a.replace(/\/var\/lib\/webrtc-gateway\/[^"\n]+\.ed25519\.key/g, keyPath))
    execFileSync(agentBin, [...cliArgs, '-check'], {
      env: { PATH: process.env.PATH || '', HOME: tmpDir, ...parsedCli.env },
      stdio: 'pipe',
    })
  }

  // Generic Agent Template YAML + CLI `-check`
  const tplBundle = generateConfigBundle(withTestSecrets('signal-tier1'))
  const tplDir = path.join(tmpDir, 'agent-template')
  fs.mkdirSync(tplDir, { recursive: true })
  const tplKeyPath = path.join(tplDir, 'my-app.ed25519.key')
  const tplYamlPath = path.join(tplDir, 'agent.yaml')
  fs.writeFileSync(
    tplYamlPath,
    tplBundle.agentTemplate.yaml.replace('/var/lib/webrtc-gateway/my-app.ed25519.key', tplKeyPath),
    { mode: 0o600 },
  )
  execFileSync(agentBin, ['-config', tplYamlPath, '-check'], {
    env: {
      PATH: process.env.PATH || '',
      HOME: tmpDir,
      SIGNAL_SECRET: TEST_SECRETS.signalSecret,
      ACCESS_SECRET: TEST_SECRETS.accessSecret,
    },
    stdio: 'pipe',
  })
  const parsedTplCli = parseGeneratedCli(tplBundle.agentTemplate.cli)
  const tplCliArgs = parsedTplCli.args.map((a) => a.replace('/var/lib/webrtc-gateway/my-app.ed25519.key', tplKeyPath))
  execFileSync(agentBin, [...tplCliArgs, '-check'], {
    env: {
      PATH: process.env.PATH || '',
      HOME: tmpDir,
      SIGNAL_SECRET: TEST_SECRETS.signalSecret,
      ACCESS_SECRET: TEST_SECRETS.accessSecret,
    },
    stdio: 'pipe',
  })

  // shareLinkCmd (`-mint-link`) across cli, systemd, docker, and local
  for (const rt of ['cli', 'systemd', 'docker', 'local']) {
    const shareBundle =
      rt === 'local'
        ? generateConfigBundle(withTestSecrets('local-try', { nodeId: 'team-files', includeShareLinkCmd: true }))
        : generateConfigBundle(
            withTestSecrets('agent-file-share', { agentRuntime: rt, dirPath: shareDir, includeShareLinkCmd: true }),
          )
    assert.deepEqual(shareBundle.issues.filter((i) => i.level === 'error'), [])
    const shareSubDir = path.join(tmpDir, `share-link-${rt}`)
    fs.mkdirSync(shareSubDir, { recursive: true })
    const shareKeyPath = path.join(shareSubDir, 'team-files.ed25519.key')

    const parsedShare = parseGeneratedCli(shareBundle.agent.shareLinkCmd)
    let mintArgs
    const mintEnv = { PATH: process.env.PATH || '', HOME: tmpDir, XDG_CONFIG_HOME: shareSubDir }
    if (rt === 'docker') {
      assert.equal(parsedShare.binary, 'docker')
      const agentIdx = parsedShare.args.indexOf('agent')
      assert.ok(agentIdx >= 0)
      mintArgs = parsedShare.args.slice(agentIdx + 1)
      const dockerAgentYamlPath = path.join(shareSubDir, 'agent.yaml')
      fs.writeFileSync(
        dockerAgentYamlPath,
        shareBundle.agent.yaml
          .replace(/\/var\/lib\/webrtc-gateway\/[^"\n]+\.ed25519\.key/g, shareKeyPath)
          .replace('"/srv/share"', JSON.stringify(shareDir)),
        { mode: 0o600 },
      )
      mintEnv.CONFIG_FILE = dockerAgentYamlPath
    } else if (rt === 'systemd') {
      assert.equal(parsedShare.binary, 'sudo')
      assert.deepEqual(parsedShare.args.slice(0, 3), ['-u', 'p2pgw', '/usr/local/bin/agent'])
      mintArgs = parsedShare.args
        .slice(3)
        .map((a) => a.replace(/\/var\/lib\/webrtc-gateway\/[^"\n]+\.ed25519\.key/g, shareKeyPath))
    } else if (rt === 'local') {
      assert.equal(parsedShare.binary, './agent')
      mintArgs = parsedShare.args
    } else {
      assert.equal(parsedShare.binary, '/usr/local/bin/agent')
      mintArgs = parsedShare.args.map((a) => a.replace(/\/var\/lib\/webrtc-gateway\/[^"\n]+\.ed25519\.key/g, shareKeyPath))
    }

    const mintedOut = execFileSync(agentBin, mintArgs, { env: mintEnv, encoding: 'utf8' }).trim()
    const expectedPrefix = rt === 'local' ? 'http://localhost:8888' : 'https://portal.example.com'
    assert.match(
      mintedOut,
      new RegExp(`^${expectedPrefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/#team-files\\?pk=[A-Za-z0-9_-]+&cap=[^\\s]+$`),
    )
  }

  // P2-1 shell execution test
  if (process.platform !== 'win32') {
    for (const parentUmask of ['022', '077']) {
      const setupRoot = path.join(tmpDir, `secret-setup-umask-${parentUmask}`)
      const targetSecretFile = path.join(setupRoot, 'nested', 'secrets', 'node-secrets.yaml')
      const setupBundle = generateConfigBundle({
        ...createDefaultInput('signal-multi-node'),
        ...TEST_SECRETS,
        serverRuntime: 'systemd',
        nodeSecretsFile: targetSecretFile,
      })
      assert.deepEqual(setupBundle.issues.filter((i) => i.level === 'error'), [])
      execFileSync('sh', ['-n'], { input: setupBundle.server.secretSetup, stdio: ['pipe', 'pipe', 'pipe'] })
      const execLines = setupBundle.server.secretSetup
        .split('\n')
        .filter((l) => !/^(?:id -u|install -d -m 0700|chown |chmod )/.test(l))
        .join('\n')
      execFileSync('sh', ['-e', '-c', `umask ${parentUmask}\n${execLines}`], { stdio: 'pipe' })
      assert.equal(fs.statSync(path.join(setupRoot, 'nested')).mode & 0o777, 0o755)
      assert.equal(fs.statSync(path.dirname(targetSecretFile)).mode & 0o777, 0o755)
      assert.equal(fs.statSync(targetSecretFile).mode & 0o777, 0o600)

      fs.chmodSync(path.dirname(targetSecretFile), 0o750)
      fs.chmodSync(targetSecretFile, 0o644)
      execFileSync('sh', ['-e', '-c', `umask ${parentUmask}\n${execLines}`], { stdio: 'pipe' })
      assert.equal(fs.statSync(path.dirname(targetSecretFile)).mode & 0o777, 0o750)
      assert.equal(fs.statSync(targetSecretFile).mode & 0o777, 0o600)

      const decoyTarget = path.join(setupRoot, 'decoy.txt')
      fs.writeFileSync(decoyTarget, 'untouched-decoy', { mode: 0o644 })
      fs.rmSync(targetSecretFile)
      fs.symlinkSync(decoyTarget, targetSecretFile)
      execFileSync('sh', ['-e', '-c', `umask ${parentUmask}\n${execLines}`], { stdio: 'pipe' })
      const lstat = fs.lstatSync(targetSecretFile)
      assert.equal(lstat.isSymbolicLink(), false)
      assert.equal(lstat.mode & 0o777, 0o600)
      assert.equal(fs.readFileSync(decoyTarget, 'utf8'), 'untouched-decoy')
    }

    const sharedDir = path.join(tmpDir, 'etc-shared')
    fs.mkdirSync(sharedDir, { mode: 0o700 })
    const sharedBundle = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        serverRuntime: 'systemd',
        agentRuntime: 'systemd',
        enableTurn: true,
        turnPass: 'turn-relay-pass-2026',
      }),
    )
    for (const [label, script, expectedFiles] of [
      ['server-shared', sharedBundle.server.secretSetup, ['signal.secret']],
      ['agent-systemd', sharedBundle.agent.secretSetup, ['signal.secret', 'access-my-app.secret', 'turn.secret']],
    ]) {
      execFileSync('sh', ['-n'], { input: script, stdio: ['pipe', 'pipe', 'pipe'] })
      for (const f of expectedFiles) {
        const p = path.join(sharedDir, f)
        fs.writeFileSync(p, 'stale', { mode: 0o644 })
        fs.chmodSync(p, 0o644)
      }
      const rewritten = script
        .split('\n')
        .filter((l) => !/^(?:id -u|install -d -m 0700|chown |chmod )/.test(l))
        .map((l) => l.replaceAll('/etc/webrtc-gateway', sharedDir))
        .join('\n')
      execFileSync('sh', ['-e', '-c', `umask 022\n${rewritten}`], { stdio: 'pipe' })
      for (const f of expectedFiles) {
        assert.equal(
          fs.statSync(path.join(sharedDir, f)).mode & 0o777,
          0o600,
          `${label}: pre-existing 0644 ${f} must be reset to 0600 before writing`,
        )
      }
    }
  }
})
