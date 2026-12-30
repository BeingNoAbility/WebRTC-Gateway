/**
 * Phase 1 (v5.1.1) OA-02 Regression & Live Signal Verification Suite
 *
 * Verifies:
 *  1. ConfigGenerator emits `trusted_proxies: "127.0.0.0/8,::1/128,172.16.0.0/12"` with
 *     concise narrowing guidance (`docker network inspect`, custom `default-address-pools`)
 *     for Dockerized `signal` fronted by host Nginx/Caddy, while keeping non-Docker/direct_tls
 *     configurations Fail-Closed (loopback-only Go runtime default).
 *  2. `docker-compose.yml` and bilingual `server-use-cases.md` stay synced with `172.16.0.0/12`
 *     and `docker network inspect` guidance without loosening Compose's loopback-only default.
 *  3. Generated Docker + Nginx/Caddy `server.yaml` passes strict `bin/signal -check`.
 *  4. Live `bin/signal` booted with generated `server.yaml` trusts Docker Compose bridge peers
 *     (`172.18.0.1`, `172.19.0.1`, `172.31.255.1`) for right-to-left `X-Forwarded-For` peeling
 *     without site-wide rate-limit collisions, fails closed on untrusted proxy hops, reproduces
 *     the collision under the legacy `172.17.0.0/16` CIDR, and preserves Go's loopback-only
 *     runtime default when `trusted_proxies` is omitted.
 */

import test from 'node:test'
import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import fs from 'node:fs'
import net from 'node:net'
import os from 'node:os'
import path from 'node:path'
import { execFileSync, spawn } from 'node:child_process'
import { fileURLToPath } from 'node:url'

import {
  createDefaultInput,
  generateConfigBundle,
} from '../../docs/.vitepress/theme/config-generator/generator.mjs'
import {
  DOCKER_BRIDGE_POOL_CIDR,
  DOCKER_BRIDGE_TRUSTED_PROXIES,
  hasDockerBridgePoolCidr,
} from '../../docs/.vitepress/theme/config-generator/server_proxy_yaml.mjs'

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

function b64url(buf) {
  return Buffer.from(buf)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '')
}

function appendLenPrefixed(prefix, fields) {
  const parts = [Buffer.from(prefix, 'utf8')]
  for (const f of fields) {
    const b = Buffer.from(f, 'utf8')
    const hdr = Buffer.alloc(2)
    hdr.writeUInt16BE(b.length, 0)
    parts.push(hdr, b)
  }
  return Buffer.concat(parts)
}

function genEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519')
  const spki = publicKey.export({ type: 'spki', format: 'der' })
  const rawPub = spki.subarray(spki.length - 32)
  return {
    pkB64: b64url(rawPub),
    signRegisterV2(nodeId, nonce) {
      const msg = appendLenPrefixed('p2pgw-v7:register-v2:', [nodeId, nonce])
      return b64url(crypto.sign(null, msg, privateKey))
    },
  }
}

function connectRawWS({ port, hostHeader, reqPath, headers = {} }) {
  return new Promise((resolve, reject) => {
    const sock = net.connect(port, '127.0.0.1', () => {
      const key = crypto.randomBytes(16).toString('base64')
      let req =
        `GET ${reqPath} HTTP/1.1\r\n` +
        `Host: ${hostHeader}\r\n` +
        `Upgrade: websocket\r\n` +
        `Connection: Upgrade\r\n` +
        `Sec-WebSocket-Key: ${key}\r\n` +
        `Sec-WebSocket-Version: 13\r\n`
      for (const [k, v] of Object.entries(headers)) {
        req += `${k}: ${v}\r\n`
      }
      req += '\r\n'
      sock.write(req)
    })

    let handshakeDone = false
    let buf = Buffer.alloc(0)
    const queue = []
    const waiters = []

    const pushMsg = (obj) => {
      if (waiters.length > 0) {
        waiters.shift().resolve(obj)
      } else {
        queue.push(obj)
      }
    }

    const parseFrames = () => {
      while (buf.length >= 2) {
        const opcode = buf[0] & 0x0f
        let len = buf[1] & 0x7f
        let off = 2
        if (len === 126) {
          if (buf.length < 4) return
          len = buf.readUInt16BE(2)
          off = 4
        } else if (len === 127) {
          if (buf.length < 10) return
          len = Number(buf.readBigUInt64BE(2))
          off = 10
        }
        if (buf.length < off + len) return
        const payload = buf.subarray(off, off + len)
        buf = buf.subarray(off + len)
        if (opcode === 1) {
          pushMsg(JSON.parse(payload.toString('utf8')))
        } else if (opcode === 8) {
          sock.end()
        }
      }
    }

    sock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk])
      if (!handshakeDone) {
        const sep = buf.indexOf('\r\n\r\n')
        if (sep < 0) return
        const head = buf.subarray(0, sep).toString('utf8')
        buf = buf.subarray(sep + 4)
        const status = Number(head.split('\r\n')[0].split(' ')[1])
        handshakeDone = true
        if (status !== 101) {
          sock.destroy()
          resolve({ status, ws: null })
          return
        }
        const ws = {
          sendJSON(obj) {
            const payload = Buffer.from(JSON.stringify(obj), 'utf8')
            const mask = crypto.randomBytes(4)
            let hdr
            if (payload.length < 126) {
              hdr = Buffer.from([0x81, 0x80 | payload.length])
            } else {
              hdr = Buffer.alloc(4)
              hdr[0] = 0x81
              hdr[1] = 0x80 | 126
              hdr.writeUInt16BE(payload.length, 2)
            }
            const masked = Buffer.alloc(payload.length)
            for (let i = 0; i < payload.length; i++) masked[i] = payload[i] ^ mask[i % 4]
            sock.write(Buffer.concat([hdr, mask, masked]))
          },
          nextJSON(timeoutMs = 5000) {
            if (queue.length > 0) return Promise.resolve(queue.shift())
            return new Promise((res, rej) => {
              const timer = setTimeout(() => rej(new Error('ws nextJSON timeout')), timeoutMs)
              waiters.push({
                resolve: (v) => {
                  clearTimeout(timer)
                  res(v)
                },
              })
            })
          },
          close() {
            sock.destroy()
          },
        }
        resolve({ status: 101, ws })
        parseFrames()
      } else {
        parseFrames()
      }
    })
    sock.on('error', reject)
  })
}

async function waitForReadyFile(proc, readyFile, stderrChunks, timeoutMs = 5000) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (proc.exitCode !== null) {
      throw new Error(`signal exited prematurely (code=${proc.exitCode}): ${stderrChunks.join('')}`)
    }
    if (fs.existsSync(readyFile)) {
      const raw = fs.readFileSync(readyFile, 'utf8').trim()
      if (raw) return JSON.parse(raw)
    }
    await new Promise((r) => setTimeout(r, 25))
  }
  throw new Error(`timed out waiting for ready_file ${readyFile}: ${stderrChunks.join('')}`)
}

async function startSignalWithYaml(signalBin, tmpDir, name, yamlContent, signalSecret) {
  const dir = path.join(tmpDir, name)
  fs.mkdirSync(dir, { recursive: true })
  const boundKeysPath = path.join(dir, 'bound-keys.json')
  const readyFilePath = path.join(dir, 'signal.ready.json')
  const yamlPath = path.join(dir, 'server.yaml')

  const rewritten =
    yamlContent
      .replace(/^addr:\s*"[^"]+"/m, 'addr: "127.0.0.1:0"')
      .replace('/var/lib/webrtc-gateway/bound-keys.json', boundKeysPath) +
    `max_ip_conns: 1\nready_file: ${JSON.stringify(readyFilePath)}\n`
  fs.writeFileSync(yamlPath, rewritten, { mode: 0o600 })

  const stderrChunks = []
  const proc = spawn(signalBin, ['-config', yamlPath], {
    env: {
      PATH: process.env.PATH || '',
      HOME: tmpDir,
      SIGNAL_SECRET: signalSecret,
    },
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  proc.stderr.setEncoding('utf8')
  proc.stderr.on('data', (chunk) => stderrChunks.push(chunk))

  try {
    const ready = await waitForReadyFile(proc, readyFilePath, stderrChunks)
    const port = Number(String(ready.addr || '').split(':').pop())
    assert.ok(Number.isInteger(port) && port > 0, `invalid ready_file addr: ${JSON.stringify(ready)}`)
    return {
      port,
      async stop() {
        if (proc.exitCode === null) {
          proc.kill('SIGTERM')
          await new Promise((resolve) => {
            const timer = setTimeout(() => {
              if (proc.exitCode === null) proc.kill('SIGKILL')
              resolve()
            }, 3000)
            proc.once('exit', () => {
              clearTimeout(timer)
              resolve()
            })
          })
        }
      },
    }
  } catch (err) {
    if (proc.exitCode === null) proc.kill('SIGKILL')
    throw err
  }
}

async function registerAgent(port, hostHeader, nodeId, signalSecret) {
  const kp = genEd25519Keypair()
  const ag = await connectRawWS({
    port,
    hostHeader,
    reqPath: `/ws/agent/${nodeId}`,
    headers: { Authorization: `Bearer ${signalSecret}` },
  })
  assert.equal(ag.status, 101, 'agent WS upgrade must succeed')
  const chal = await ag.ws.nextJSON()
  assert.equal(chal.type, 'challenge')
  ag.ws.sendJSON({
    type: 'register',
    pk: kp.pkB64,
    sig: kp.signRegisterV2(nodeId, chal.nonce),
    require_visitor_auth: true,
  })
  const reg = await ag.ws.nextJSON()
  assert.equal(reg.type, 'registered')
  return ag.ws
}

const VALID_OFFER_DESC = {
  fp: 'a'.repeat(64),
  ice_ufrag: 'ufrag1234',
  ice_pwd: 'password1234567890123456',
  setup: 'actpass',
  mid: '0',
  sctp_port: 5000,
  max_msg_size: 65536,
  sdp_ver: 2,
}

test('OA-02: ConfigGenerator emits 172.16.0.0/12 + narrowing comment for Dockerized Nginx/Caddy and stays synced with Compose & bilingual docs', () => {
  assert.equal(DOCKER_BRIDGE_POOL_CIDR, '172.16.0.0/12')
  assert.equal(DOCKER_BRIDGE_TRUSTED_PROXIES, '127.0.0.0/8,::1/128,172.16.0.0/12')
  assert.equal(hasDockerBridgePoolCidr('127.0.0.0/8,::1/128,172.16.0.0/12'), true)
  assert.equal(hasDockerBridgePoolCidr('192.0.2.0/24, 172.16.0.0/12'), true)
  assert.equal(hasDockerBridgePoolCidr('127.0.0.0/8,::1/128,172.17.0.0/16'), false)
  assert.equal(hasDockerBridgePoolCidr('127.0.0.0/8,::1/128,172.16.0.0/120'), false)

  // 1. Docker + Nginx and Docker + Caddy across presets MUST emit 172.16.0.0/12 + concise inline narrowing guidance
  const dockerProxyCases = [
    ['tier1-dual-domain', { tlsMode: 'nginx', serverRuntime: 'docker' }],
    ['tier1-dual-domain', { tlsMode: 'caddy', serverRuntime: 'docker' }],
    ['tier2-single-domain', { tlsMode: 'nginx', serverRuntime: 'docker' }],
    ['tier2-no-wildcard', { tlsMode: 'caddy', serverRuntime: 'docker' }],
    ['signal-tier1', { tlsMode: 'nginx', serverRuntime: 'docker' }],
    ['signal-tier1', { tlsMode: 'caddy', serverRuntime: 'docker' }],
    ['signal-multi-node', { tlsMode: 'nginx', serverRuntime: 'docker' }],
  ]
  for (const [preset, overrides] of dockerProxyCases) {
    const out = generateConfigBundle(withTestSecrets(preset, overrides))
    assert.deepEqual(out.issues.filter((i) => i.level === 'error'), [], `${preset} ${overrides.tlsMode} must have no errors`)
    assert.match(
      out.server.yaml,
      /# Covers Docker default bridge pool \(172\.16\.0\.0\/12\); narrow to exact bridge gateway IP \(`docker network inspect`\)\n# if untrusted containers share the network, or match custom Docker default-address-pools \(10\.x\/192\.168\.x\)\.\ntrusted_proxies: "127\.0\.0\.0\/8,::1\/128,172\.16\.0\.0\/12"\n/,
      `${preset} (${overrides.tlsMode}) server.yaml must emit 172.16.0.0/12 with concise narrowing comment`
    )
    assert.doesNotMatch(out.server.yaml, /172\.17\.0\.0\/16/, `${preset} must not emit stale 172.17.0.0/16`)
  }

  // 2. Non-Docker runtimes (systemd/cli), direct_tls, and local-try MUST NOT widen trusted_proxies or emit Docker bridge comment
  const nonBridgeCases = [
    ['tier1-dual-domain', { tlsMode: 'nginx', serverRuntime: 'systemd' }],
    ['tier1-dual-domain', { tlsMode: 'caddy', serverRuntime: 'cli' }],
    ['tier1-dual-domain', { tlsMode: 'direct_tls', serverRuntime: 'docker' }],
    ['local-try', {}],
  ]
  for (const [preset, overrides] of nonBridgeCases) {
    const out = generateConfigBundle(withTestSecrets(preset, overrides))
    assert.deepEqual(out.issues.filter((i) => i.level === 'error'), [])
    assert.doesNotMatch(out.server.yaml, /trusted_proxies:/, `${preset} (${JSON.stringify(overrides)}) must rely on loopback runtime default`)
    assert.doesNotMatch(out.server.yaml, /docker network inspect/, `${preset} must not emit Docker bridge comment`)
  }

  // 3. CDN mode emits bridge comment ONLY when cdnTrustedProxies includes 172.16.0.0/12
  const cdnDefault = generateConfigBundle(withTestSecrets('tier1-dual-domain', { tlsMode: 'cdn', serverRuntime: 'docker' }))
  assert.match(cdnDefault.server.yaml, /trusted_proxies: "192\.0\.2\.0\/24,198\.51\.100\.0\/24"/)
  assert.doesNotMatch(cdnDefault.server.yaml, /docker network inspect/)

  const cdnWithBridge = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'cdn',
      serverRuntime: 'docker',
      cdnTrustedProxies: '192.0.2.0/24,172.16.0.0/12',
    })
  )
  assert.match(cdnWithBridge.server.yaml, /docker network inspect/)
  assert.match(cdnWithBridge.server.yaml, /trusted_proxies: "192\.0\.2\.0\/24,172\.16\.0\.0\/12"/)

  // 4. Sync check across docker-compose.yml and bilingual docs/guide/server-use-cases.md
  const compose = fs.readFileSync(path.join(repoRoot, 'docker-compose.yml'), 'utf8')
  assert.match(compose, /172\.16\.0\.0\/12/, 'docker-compose.yml comment must document 172.16.0.0/12')
  assert.match(compose, /docker network inspect/, 'docker-compose.yml comment must include docker network inspect narrowing guidance')
  assert.match(compose, /TRUSTED_PROXIES=\$\{TRUSTED_PROXIES:-127\.0\.0\.0\/8,::1\/128\}/, 'docker-compose.yml runtime default must remain loopback-only')
  assert.doesNotMatch(compose, /172\.17\.0\.0\/16/, 'docker-compose.yml must not keep stale 172.17.0.0/16')

  for (const relDoc of ['docs/guide/server-use-cases.md', 'docs/en/guide/server-use-cases.md']) {
    const md = fs.readFileSync(path.join(repoRoot, relDoc), 'utf8')
    assert.match(md, /TRUSTED_PROXIES=127\.0\.0\.0\/8,::1\/128,172\.16\.0\.0\/12/, `${relDoc} must set 172.16.0.0/12`)
    assert.match(md, /docker network inspect/, `${relDoc} must document docker network inspect narrowing`)
    assert.doesNotMatch(md, /172\.17\.0\.0\/16/, `${relDoc} must not keep stale 172.17.0.0/16`)
  }
})

test('OA-02: Generated Docker + Nginx/Caddy server.yaml passes bin/signal -check and peels X-Forwarded-For across 172.18.0.1 / 172.19.0.1 without rate-limit collision', async (t) => {
  const signalBin = process.env.SIGNAL_BIN || path.join(repoRoot, 'bin', 'signal')
  if (!fs.existsSync(signalBin)) {
    t.skip(`compiled signal binary not found (${signalBin}); run 'make build' or pass SIGNAL_BIN`)
    return
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wg-oa02-docker-proxy-'))
  t.after(() => fs.rmSync(tmpDir, { recursive: true, force: true }))

  // 1. Both Docker + Nginx and Docker + Caddy generated server.yaml MUST pass strict `signal -check`
  for (const tlsMode of ['nginx', 'caddy']) {
    const bundle = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', { tlsMode, serverRuntime: 'docker' })
    )
    const checkDir = path.join(tmpDir, `check-${tlsMode}`)
    fs.mkdirSync(checkDir, { recursive: true })
    const yamlPath = path.join(checkDir, 'server.yaml')
    fs.writeFileSync(
      yamlPath,
      bundle.server.yaml.replace('/var/lib/webrtc-gateway/bound-keys.json', path.join(checkDir, 'bound-keys.json')),
      { mode: 0o600 }
    )
    execFileSync(signalBin, ['-config', yamlPath, '-check'], {
      env: { PATH: process.env.PATH || '', HOME: tmpDir, SIGNAL_SECRET: TEST_SECRETS.signalSecret },
      stdio: 'pipe',
    })
  }

  // 2. Live bin/signal booted from generated Docker + Nginx server.yaml (172.16.0.0/12)
  const dockerNginxBundle = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', { tlsMode: 'nginx', serverRuntime: 'docker' })
  )
  const fixedSrv = await startSignalWithYaml(
    signalBin,
    tmpDir,
    'live-fixed-docker-nginx',
    dockerNginxBundle.server.yaml,
    TEST_SECRETS.signalSecret
  )
  t.after(() => fixedSrv.stop())

  const portalHost = 'portal.example.com'
  const portalOrigin = 'https://portal.example.com'
  const agWs = await registerAgent(fixedSrv.port, portalHost, 'my-app', TEST_SECRETS.signalSecret)
  t.after(() => agWs.close())

  const openClients = []
  t.after(() => {
    for (const c of openClients) c.close()
  })

  // Distinct visitors traversing Docker Compose bridge gateways 172.18.0.1, 172.19.0.1, 172.31.255.1
  // MUST all succeed simultaneously under max_ip_conns: 1 and relay their real visitor IPs.
  const bridgeCases = [
    { visitorIp: '203.0.113.10', bridgeGw: '172.18.0.1', nonce: 'visitor-nonce-172-18-0001' },
    { visitorIp: '203.0.113.11', bridgeGw: '172.19.0.1', nonce: 'visitor-nonce-172-19-0002' },
    { visitorIp: '203.0.113.12', bridgeGw: '172.31.255.1', nonce: 'visitor-nonce-172-31-0003' },
  ]
  for (const bc of bridgeCases) {
    const conn = await connectRawWS({
      port: fixedSrv.port,
      hostHeader: portalHost,
      reqPath: '/ws/client/my-app',
      headers: {
        Origin: portalOrigin,
        'X-Forwarded-For': `${bc.visitorIp}, ${bc.bridgeGw}`,
      },
    })
    assert.equal(conn.status, 101, `visitor ${bc.visitorIp} via ${bc.bridgeGw} must not collide under max_ip_conns=1`)
    openClients.push(conn.ws)
    const joined = await conn.ws.nextJSON()
    assert.equal(joined.type, 'joined')
    conn.ws.sendJSON({ type: 'offer', desc: VALID_OFFER_DESC, nonce: bc.nonce })
    const relayed = await agWs.nextJSON()
    assert.equal(relayed.type, 'offer')
    assert.equal(
      relayed.client_ip,
      bc.visitorIp,
      `signal must peel trusted Docker bridge hop ${bc.bridgeGw} to visitor IP ${bc.visitorIp}`
    )
  }

  // Same visitor IP (203.0.113.10 via 172.18.0.1) MUST hit max_ip_conns=1 -> 429 Too Many Requests
  const dupVisitor = await connectRawWS({
    port: fixedSrv.port,
    hostHeader: portalHost,
    reqPath: '/ws/client/my-app',
    headers: {
      Origin: portalOrigin,
      'X-Forwarded-For': '203.0.113.10, 172.18.0.1',
    },
  })
  assert.equal(dupVisitor.status, 429, 'same peeled visitor IP must be rate-limited at max_ip_conns=1')

  // Fail-Closed anti-spoofing: untrusted hops (198.51.100.77 and exact /12 out-of-range
  // boundaries 172.15.255.1 & 172.32.0.1) MUST stop XFF peeling Fail-Closed!
  for (const [untrustedHop, nonce] of [
    ['198.51.100.77', 'visitor-nonce-spoof-0001'],
    ['172.15.255.1', 'visitor-nonce-below12-01'],
    ['172.32.0.1', 'visitor-nonce-above12-01'],
  ]) {
    const spoof = await connectRawWS({
      port: fixedSrv.port,
      hostHeader: portalHost,
      reqPath: '/ws/client/my-app',
      headers: {
        Origin: portalOrigin,
        'X-Forwarded-For': `203.0.113.99, ${untrustedHop}`,
      },
    })
    assert.equal(spoof.status, 101)
    openClients.push(spoof.ws)
    await spoof.ws.nextJSON()
    spoof.ws.sendJSON({ type: 'offer', desc: VALID_OFFER_DESC, nonce })
    const spoofRelayed = await agWs.nextJSON()
    assert.equal(
      spoofRelayed.client_ip,
      untrustedHop,
      `untrusted hop ${untrustedHop} must stop XFF peeling Fail-Closed`
    )
  }

  const spoof2 = await connectRawWS({
    port: fixedSrv.port,
    hostHeader: portalHost,
    reqPath: '/ws/client/my-app',
    headers: {
      Origin: portalOrigin,
      'X-Forwarded-For': '203.0.113.88, 198.51.100.77',
    },
  })
  assert.equal(spoof2.status, 429, 'second spoofed XFF behind same untrusted hop must collide at max_ip_conns=1')

  // 3. Negative control: legacy unfixed 172.17.0.0/16 collapses 172.18.0.1 visitors into a single rate-limit bucket
  const legacyYaml = dockerNginxBundle.server.yaml.replace(
    'trusted_proxies: "127.0.0.0/8,::1/128,172.16.0.0/12"',
    'trusted_proxies: "127.0.0.0/8,::1/128,172.17.0.0/16"'
  )
  assert.match(legacyYaml, /trusted_proxies: "127\.0\.0\.0\/8,::1\/128,172\.17\.0\.0\/16"/)
  const legacySrv = await startSignalWithYaml(
    signalBin,
    tmpDir,
    'live-legacy-172-17',
    legacyYaml,
    TEST_SECRETS.signalSecret
  )
  t.after(() => legacySrv.stop())

  const legacyAg = await registerAgent(legacySrv.port, portalHost, 'my-app', TEST_SECRETS.signalSecret)
  t.after(() => legacyAg.close())

  const legacyClient1 = await connectRawWS({
    port: legacySrv.port,
    hostHeader: portalHost,
    reqPath: '/ws/client/my-app',
    headers: { Origin: portalOrigin, 'X-Forwarded-For': '203.0.113.10, 172.18.0.1' },
  })
  assert.equal(legacyClient1.status, 101)
  t.after(() => legacyClient1.ws.close())
  await legacyClient1.ws.nextJSON()
  legacyClient1.ws.sendJSON({ type: 'offer', desc: VALID_OFFER_DESC, nonce: 'legacy-nonce-0000000001' })
  const legacyOffer = await legacyAg.nextJSON()
  assert.equal(legacyOffer.client_ip, '172.18.0.1', 'legacy 172.17.0.0/16 fails to peel 172.18.0.1')

  const legacyClient2 = await connectRawWS({
    port: legacySrv.port,
    hostHeader: portalHost,
    reqPath: '/ws/client/my-app',
    headers: { Origin: portalOrigin, 'X-Forwarded-For': '203.0.113.11, 172.18.0.1' },
  })
  assert.equal(legacyClient2.status, 429, 'legacy 172.17.0.0/16 causes distinct 172.18.0.1 visitors to collide')

  // 4. Go runtime default invariant (CONSTITUTION.md §3): omitting trusted_proxies (systemd + Nginx)
  //    MUST remain strictly loopback-only and NOT trust 172.18.0.1 or 172.17.0.1 implicitly.
  const systemdBundle = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', { tlsMode: 'nginx', serverRuntime: 'systemd' })
  )
  assert.doesNotMatch(systemdBundle.server.yaml, /trusted_proxies:/)
  const defaultSrv = await startSignalWithYaml(
    signalBin,
    tmpDir,
    'live-runtime-default',
    systemdBundle.server.yaml,
    TEST_SECRETS.signalSecret
  )
  t.after(() => defaultSrv.stop())

  const defaultAg = await registerAgent(defaultSrv.port, portalHost, 'my-app', TEST_SECRETS.signalSecret)
  t.after(() => defaultAg.close())

  const defClient = await connectRawWS({
    port: defaultSrv.port,
    hostHeader: portalHost,
    reqPath: '/ws/client/my-app',
    headers: { Origin: portalOrigin, 'X-Forwarded-For': '203.0.113.10, 172.18.0.1' },
  })
  assert.equal(defClient.status, 101)
  t.after(() => defClient.ws.close())
  await defClient.ws.nextJSON()
  defClient.ws.sendJSON({ type: 'offer', desc: VALID_OFFER_DESC, nonce: 'default-nonce-000000001' })
  const defOffer = await defaultAg.nextJSON()
  assert.equal(
    defOffer.client_ip,
    '172.18.0.1',
    'Go signal runtime default must stay loopback-only and refuse to peel 172.18.0.1 when trusted_proxies is omitted'
  )
})
