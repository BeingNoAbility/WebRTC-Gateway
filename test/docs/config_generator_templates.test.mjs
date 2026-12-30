import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync, spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

import {
  approximateRegistrableDomain,
  buildAgentHandoffUrl,
  cleanHostInput,
  createDefaultInput,
  deriveSameSiteSandboxBase,
  generateConfigBundle,
  isExactLoopbackHost,
  isValidStunServers,
  parseGeneratorQueryParams,
  parseOptionalIntInRange,
  parsePortalUrlStrict,
  parseSignalUrlOverrideStrict,
  shQuote,
  yamlQuote,
} from '../../docs/.vitepress/theme/config-generator/generator.mjs'
import { MESSAGES } from '../../docs/.vitepress/theme/config-generator/i18n.mjs'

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

test('ConfigGenerator: intranet reverse-proxy templates (Nginx, Caddy, Apache) & TLS ignore semantics', () => {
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

  // HTTP proxy target MUST NOT emit insecure_target or sni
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
  assert.match(apacheOut.agent.reverseProxyConfig, /SSLCertificateFile\s+\/etc\/ssl\/certs\/local-proxy\.pem$/m)
  assert.match(apacheOut.agent.reverseProxyConfig, /SSLCertificateKeyFile\s+\/etc\/ssl\/private\/local-proxy\.key$/m)
  assert.match(apacheOut.agent.reverseProxyConfig, /SSLProxyEngine on/)
  assert.match(apacheOut.agent.reverseProxyConfig, /SSLProxyVerify none/)
  assert.match(apacheOut.agent.reverseProxyConfig, /RequestHeader set X-Forwarded-Proto "https"/)
  assert.match(apacheOut.agent.reverseProxyConfig, /ProxyPass\s+\/legacy\/ https:\/\/192\.0\.2\.30:9443\/ upgrade=websocket/)
})

test('ConfigGenerator: Docker non-root port, Docker Desktop rewrite, Caddy non-443, and escaping invariants', () => {
  const dockerDirectTls = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', { tlsMode: 'direct_tls', serverRuntime: 'docker' }),
  )
  assert.match(dockerDirectTls.server.yaml, /addr: "0\.0\.0\.0:8443"/)
  assert.match(dockerDirectTls.server.dockerCompose, /"443:8443"/)
  assert.match(dockerDirectTls.server.dockerCompose, /CONFIG_FILE=\/etc\/webrtc-gateway\/server\.yaml/)

  const dockerNginx = generateConfigBundle(withTestSecrets('tier1-dual-domain'))
  assert.match(dockerNginx.server.yaml, /trusted_proxies: "127\.0\.0\.0\/8,::1\/128,172\.16\.0\.0\/12"/)
  assert.match(dockerNginx.server.reverseProxyConfig, /proxy_set_header Host \$http_host;/)
  assert.doesNotMatch(dockerNginx.server.reverseProxyConfig, /proxy_set_header Host \$host;/)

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

  const coiBundle = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', { crossOriginIsolated: true }),
  )
  assert.deepEqual(coiBundle.issues.filter((i) => i.level === 'error'), [])
  assert.match(coiBundle.agent.yaml, /cross_origin_isolated: true/)
  assert.match(coiBundle.agent.cli, /-cross-origin-isolated/)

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

  const sameSiteNginx = generateConfigBundle(withTestSecrets('tier2-single-domain', { tlsMode: 'nginx' }))
  assert.equal((sameSiteNginx.server.reverseProxyConfig.match(/^server \{$/gm) || []).length, 1)
  const caddyWildcard = generateConfigBundle(withTestSecrets('tier1-dual-domain', { tlsMode: 'caddy' }))
  assert.match(caddyWildcard.server.reverseProxyConfig, /xcaddy/)
  assert.match(caddyWildcard.server.reverseProxyConfig, /# header_up Host \{http\.request\.hostport\}/)

  const caddyNon443 = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'caddy',
      portalDomain: 'portal.example.com:8443',
      sandboxBaseDomain: 'sandbox.example.net:8443',
    }),
  )
  assert.deepEqual(caddyNon443.issues.filter((i) => i.level === 'error'), [])
  assert.match(caddyNon443.server.reverseProxyConfig, /^https:\/\/portal\.example\.com:8443, https:\/\/\*\.sandbox\.example\.net:8443 \{/m)
  assert.match(caddyNon443.server.reverseProxyConfig, /^\s+header_up Host \{http\.request\.hostport\}$/m)
  assert.doesNotMatch(caddyNon443.server.reverseProxyConfig, /# header_up Host \{http\.request\.hostport\}/)

  const caddyExplicit443 = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'caddy',
      portalDomain: 'portal.example.com:443',
      sandboxBaseDomain: 'sandbox.example.net:443',
    }),
  )
  assert.deepEqual(caddyExplicit443.issues.filter((i) => i.level === 'error'), [])
  assert.match(caddyExplicit443.server.reverseProxyConfig, /^portal\.example\.com, \*\.sandbox\.example\.net \{/m)
  assert.match(caddyExplicit443.server.reverseProxyConfig, /# header_up Host \{http\.request\.hostport\}/)

  const caddyMixed = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'caddy',
      portalDomain: 'portal.example.com:8443',
      sandboxBaseDomain: 'sandbox.example.net',
    }),
  )
  assert.deepEqual(caddyMixed.issues.filter((i) => i.level === 'error'), [])
  assert.match(caddyMixed.server.reverseProxyConfig, /^https:\/\/portal\.example\.com:8443, \*\.sandbox\.example\.net \{/m)
  assert.match(caddyMixed.server.reverseProxyConfig, /^\s+header_up Host \{http\.request\.hostport\}$/m)

  const caddyPort8080 = generateConfigBundle(
    withTestSecrets('tier2-no-wildcard', {
      tlsMode: 'caddy',
      portalDomain: 'portal.example.com:8080',
      sandboxFixedDomain: 'app.example.net:8080',
    }),
  )
  assert.deepEqual(caddyPort8080.issues.filter((i) => i.level === 'error'), [])
  assert.match(caddyPort8080.server.reverseProxyConfig, /^https:\/\/portal\.example\.com:8080, https:\/\/app\.example\.net:8080 \{/m)
  assert.match(caddyPort8080.server.reverseProxyConfig, /^\s+header_up Host \{http\.request\.hostport\}$/m)

  for (const overrides of [
    { portalDomain: 'portal.example.com:80', sandboxFixedDomain: 'app.example.net' },
    { portalDomain: 'portal.example.com', sandboxFixedDomain: 'app.example.net:80' },
  ]) {
    const caddyPort80 = generateConfigBundle(
      withTestSecrets('tier2-no-wildcard', { tlsMode: 'caddy', ...overrides }),
    )
    assert.ok(caddyPort80.issues.some((i) => i.level === 'error' && i.code === 'caddy_https_port_80'))
  }
  assert.ok(MESSAGES.zh.issues.caddy_https_port_80)
  assert.ok(MESSAGES.en.issues.caddy_https_port_80)

  const caddyFixedNon443 = generateConfigBundle(
    withTestSecrets('tier2-no-wildcard', {
      tlsMode: 'caddy',
      portalDomain: 'portal.example.com:8443',
      sandboxFixedDomain: 'app.example.net:8443',
    }),
  )
  assert.deepEqual(caddyFixedNon443.issues.filter((i) => i.level === 'error'), [])
  assert.match(caddyFixedNon443.server.reverseProxyConfig, /^https:\/\/portal\.example\.com:8443, https:\/\/app\.example\.net:8443 \{/m)

  const caddySameSiteAutoNon443 = generateConfigBundle(
    withTestSecrets('tier2-single-domain', {
      tlsMode: 'caddy',
      portalDomain: 'portal.example.com:8443',
      sameSiteSandboxBase: '',
    }),
  )
  assert.deepEqual(caddySameSiteAutoNon443.issues.filter((i) => i.level === 'error'), [])
  assert.match(caddySameSiteAutoNon443.server.reverseProxyConfig, /^https:\/\/portal\.example\.com:8443, https:\/\/\*\.sbx\.example\.com:8443 \{/m)
})

test('ConfigGenerator v5.0.5 (A5-02 & A5-08): SNI port reject, RFC 7065 TURN/proxyUrl parity, non-443 Nginx, systemd sudo -u p2pgw & Docker file basename', () => {
  const sniWithPort = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      agentTargetKind: 'https_selfsigned',
      targetUrl: 'https://192.0.2.10:8443',
      sni: 'app.internal.example:8443',
    }),
  )
  assert.ok(sniWithPort.issues.some((i) => i.level === 'error' && i.code === 'invalid_sni'))

  for (const badTurn of [
    'turn://turn.example.com:3478',
    'turn:turn.example.com:0',
    'turn:turn.example.com:03478',
    'turn:turn.example.com:70000',
    'turn:turn.example.com:3478?transport=sctp',
    'turn:.leadingdot.example:3478',
    'turn:trailingdot.example.:3478',
    'turn:..doubledot.example:3478',
    'turn:.:3478',
  ]) {
    const res = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        enableTurn: true,
        turnUrl: badTurn,
        turnUser: 'relay',
        turnPass: 'turn-secret-123456',
      }),
    )
    assert.ok(res.issues.some((i) => i.level === 'error' && i.code === 'invalid_turn_url'), `bad TURN ${badTurn} must fail`)
  }
  for (const okTurn of ['turn:turn.example.com:3478?transport=udp', 'turns:[2001:db8::1]:5349?transport=tcp']) {
    const res = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        enableTurn: true,
        turnUrl: okTurn,
        turnUser: 'relay',
        turnPass: 'turn-secret-123456',
      }),
    )
    assert.deepEqual(res.issues.filter((i) => i.level === 'error'), [])
  }

  for (const badProxy of ['ftp://127.0.0.1:21', 'not a url', 'socks4://127.0.0.1:1080']) {
    const res = generateConfigBundle(withTestSecrets('tier1-dual-domain', { proxyUrl: badProxy }))
    assert.ok(res.issues.some((i) => i.level === 'error' && i.code === 'invalid_proxy_url'))
    assert.ok(MESSAGES.zh.issues.invalid_proxy_url)
    assert.ok(MESSAGES.en.issues.invalid_proxy_url)
  }

  // A5-02 + OA-04: Nginx snippet honors custom non-443 listen ports with Nginx 1.25.1+ IPv6 & `http2 on;`
  const nginxNon443 = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'nginx',
      portalDomain: 'portal.example.com:8443',
      sandboxBaseDomain: 'sandbox.example.net:9443',
    }),
  )
  assert.deepEqual(nginxNon443.issues.filter((i) => i.level === 'error'), [])
  assert.match(nginxNon443.server.reverseProxyConfig, /listen 8443 ssl;/)
  assert.match(nginxNon443.server.reverseProxyConfig, /listen \[::\]:8443 ssl;/)
  assert.match(nginxNon443.server.reverseProxyConfig, /listen 9443 ssl;/)
  assert.match(nginxNon443.server.reverseProxyConfig, /listen \[::\]:9443 ssl;/)
  assert.match(nginxNon443.server.reverseProxyConfig, /http2 on;/)
  assert.doesNotMatch(nginxNon443.server.reverseProxyConfig, /listen\s+[^\n]*\bhttp2;/)

  const sysd = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', { serverRuntime: 'systemd', agentRuntime: 'systemd' }),
  )
  assert.match(sysd.server.checkCmd, /^sudo -u p2pgw env /)
  assert.match(sysd.agent.checkCmd, /^sudo -u p2pgw env /)

  const dockerFile = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      agentRuntime: 'docker',
      agentTargetKind: 'file',
      filePath: '/data/docs/manual-v2.pdf',
    }),
  )
  assert.match(dockerFile.agent.yaml, /file_path: "\/srv\/share\/manual-v2\.pdf"/)
  assert.match(dockerFile.agent.dockerCompose, /\/data\/docs\/manual-v2\.pdf:\/srv\/share\/manual-v2\.pdf:ro/)
})

test('ConfigGenerator decoupling: Go vector parity (portal_url), loopback/ws Fail-Closed, ints, STUN, handoff URL, redaction & Docker/systemd', () => {
  const vectorsPath = path.join(repoRoot, 'test', 'fixtures', 'config_validation_vectors.json')
  const vec = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'))

  for (const okPortal of vec.portal_url.valid) {
    assert.equal(parsePortalUrlStrict(okPortal).valid, true)
    const out = generateConfigBundle(withTestSecrets('agent-web-app', { agentPortalUrl: okPortal }))
    assert.equal(out.issues.some((i) => i.level === 'error' && i.code === 'invalid_agent_portal_url'), false)
    assert.equal(out.meta.portalOrigin.endsWith('/'), false)
  }
  for (const badPortal of [
    ...vec.portal_url.invalid,
    '',
    '   ',
    'https://portal.example.com:',
    'https://portal.example.com?',
    'https://portal.example.com#',
    'https://portal.example.com:0443',
    'https://@portal.example.com',
    'http://[bad::ipv6::1]:8888',
    'http://127.1:8888',
  ]) {
    assert.equal(parsePortalUrlStrict(badPortal).valid, false)
    const out = generateConfigBundle(withTestSecrets('agent-web-app', { agentPortalUrl: badPortal }))
    assert.ok(out.issues.some((i) => i.level === 'error' && i.code === 'invalid_agent_portal_url'))
  }

  for (const okLoop of ['localhost', '127.0.0.1', '127.10.20.30', '::1', '[::1]', '0:0:0:0:0:0:0:1']) {
    assert.equal(isExactLoopbackHost(okLoop), true)
  }
  for (const notLoop of ['sub.localhost', '0.0.0.0', '::', '::ffff:127.0.0.1', '192.0.2.1', 'portal.example.com', '']) {
    assert.equal(isExactLoopbackHost(notLoop), false)
  }

  const httpNonLoopPortal = generateConfigBundle(
    withTestSecrets('agent-web-app', { agentPortalUrl: 'http://portal.example.com' }),
  )
  const derivedInsecure = httpNonLoopPortal.issues.find(
    (i) => i.level === 'error' && i.code === 'insecure_signal_url_with_secret',
  )
  assert.ok(derivedInsecure)
  assert.equal(Boolean(derivedInsecure.opsOnly), false)

  for (const badWs of [
    'ws://sub.localhost:8888/ws',
    'ws://0.0.0.0:8888/ws',
    'ws://[::]:8888/ws',
    'ws://[::ffff:127.0.0.1]:8888/ws',
    'http://signal.example.com',
  ]) {
    const res = generateConfigBundle(
      withTestSecrets('agent-web-app', {
        agentPortalUrl: 'https://portal.example.com',
        agentSignalUrlOverride: badWs,
      }),
    )
    const err = res.issues.find((i) => i.level === 'error' && i.code === 'insecure_signal_url_with_secret')
    assert.ok(err, `${badWs} with SIGNAL_SECRET must fail closed`)
    assert.equal(err.opsOnly, true)
  }

  for (const okLoopPortal of ['http://127.0.0.1:8888', 'http://[::1]:8888', 'http://localhost:8888']) {
    const res = generateConfigBundle(withTestSecrets('agent-web-app', { agentPortalUrl: okLoopPortal }))
    assert.deepEqual(res.issues.filter((i) => i.level === 'error'), [])
  }

  const customSigPath = generateConfigBundle(
    withTestSecrets('agent-web-app', {
      agentPortalUrl: 'https://portal.example.com',
      agentSignalUrlOverride: 'https://sig.example.com/custom/prefix',
    }),
  )
  assert.deepEqual(customSigPath.issues.filter((i) => i.level === 'error'), [])
  assert.equal(customSigPath.meta.signalUrl, 'wss://sig.example.com/ws')
  assert.ok(customSigPath.issues.some((i) => i.level === 'warning' && i.code === 'signal_url_custom_path_ignored' && i.opsOnly))
  assert.equal(parseSignalUrlOverrideStrict('wss://sig.example.com/ws').customPathIgnored, false)
  assert.equal(parseSignalUrlOverrideStrict('ftp://sig.example.com/ws').valid, false)

  const httpPortalWithWssOverride = generateConfigBundle(
    withTestSecrets('agent-web-app', {
      agentPortalUrl: 'http://portal.example.com',
      agentSignalUrlOverride: 'wss://sig.example.com/ws',
    }),
  )
  assert.deepEqual(httpPortalWithWssOverride.issues.filter((i) => i.level === 'error'), [])
  assert.equal(httpPortalWithWssOverride.meta.signalUrl, 'wss://sig.example.com/ws')

  const httpPortalWithAnon = generateConfigBundle(
    withTestSecrets('agent-web-app', {
      agentPortalUrl: 'http://portal.example.com',
      agentSignalAuthMode: 'anonymous',
      signalSecret: '',
    }),
  )
  assert.deepEqual(httpPortalWithAnon.issues.filter((i) => i.level === 'error'), [])
  assert.ok(httpPortalWithAnon.issues.some((i) => i.level === 'warning' && i.code === 'agent_anonymous_signal_notice' && i.opsOnly === true))

  const badSignalOverride = generateConfigBundle(
    withTestSecrets('agent-web-app', {
      agentSignalUrlOverride: 'ftp://sig.example.com/ws',
      agentLogLevel: 'verbose',
      agentLogFormat: 'yaml',
    }),
  )
  for (const code of ['invalid_signal_url', 'invalid_agent_log_level', 'invalid_agent_log_format']) {
    const found = badSignalOverride.issues.find((i) => i.level === 'error' && i.code === code)
    assert.ok(found && found.opsOnly === true)
  }

  const badServerLogOpts = generateConfigBundle(
    withTestSecrets('signal-tier1', { serverLogLevel: 'trace', serverLogFormat: 'xml' }),
  )
  for (const code of ['invalid_server_log_level', 'invalid_server_log_format']) {
    const found = badServerLogOpts.issues.find((i) => i.level === 'error' && i.code === code)
    assert.ok(found && found.opsOnly === true)
  }

  for (const emptyVal of [undefined, null, '', '   ']) {
    assert.deepEqual(parseOptionalIntInRange(emptyVal, 1, 10000), { empty: true, valid: true, value: undefined })
  }
  for (const badInt of [0, '0', -1, '-1', '1e2', '0x10', '64.0', '10001', Number.NaN, 'abc']) {
    assert.equal(parseOptionalIntInRange(badInt, 1, 10000).valid, false)
  }
  assert.deepEqual(parseOptionalIntInRange('64', 1, 10000), { empty: false, valid: true, value: 64 })
  assert.deepEqual(parseOptionalIntInRange(1, 1, 10000), { empty: false, valid: true, value: 1 })
  assert.deepEqual(parseOptionalIntInRange(10000, 1, 10000), { empty: false, valid: true, value: 10000 })

  const badOpsInts = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      maxIpConns: 0,
      maxIpMsgs: '1e2',
      maxStreams: '0x10',
      stunServers: 'stun://bad.example:3478',
    }),
  )
  for (const code of ['invalid_max_ip_conns', 'invalid_max_ip_msgs', 'invalid_max_streams', 'invalid_stun_servers']) {
    const found = badOpsInts.issues.find((i) => i.level === 'error' && i.code === code)
    assert.ok(found && found.opsOnly === true)
  }

  assert.equal(isValidStunServers(''), true)
  assert.equal(isValidStunServers('none'), true)
  assert.equal(isValidStunServers('OFF'), true)
  assert.equal(isValidStunServers('stun:stun.cloudflare.com:3478,stuns:[2001:db8::1]:5349'), true)
  for (const badStun of ['stun://host:3478', 'http://host:3478', 'stun:host:0', 'stun:host:03478', 'stun:host:70000', ' , , ', 'stun:host\r\n']) {
    assert.equal(isValidStunServers(badStun), false)
  }

  const local9090 = generateConfigBundle(withTestSecrets('local-try', { localPort: '9090', enableMetrics: true }))
  assert.deepEqual(local9090.issues.filter((i) => i.level === 'error'), [])
  assert.match(local9090.server.yaml, /metrics_addr: "127\.0\.0\.1:9092"/)
  assert.match(local9090.server.cli, /-metrics-addr 127\.0\.0\.1:9092/)

  const dockerMetrics = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      serverRuntime: 'docker',
      agentRuntime: 'docker',
      dockerDesktopHost: true,
      enableMetrics: true,
    }),
  )
  assert.match(dockerMetrics.server.yaml, /metrics_addr: "0\.0\.0\.0:9090"/)
  assert.match(dockerMetrics.server.dockerCompose, /"127\.0\.0\.1:9090:9090"/)
  assert.match(dockerMetrics.agent.yaml, /metrics_addr: "0\.0\.0\.0:9091"/)
  assert.match(dockerMetrics.agent.dockerCompose, /"127\.0\.0\.1:9091:9091"/)

  const dockerHostNetMetrics = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', { agentRuntime: 'docker', dockerDesktopHost: false, enableMetrics: true }),
  )
  assert.match(dockerHostNetMetrics.agent.yaml, /metrics_addr: "127\.0\.0\.1:9091"/)
  assert.doesNotMatch(dockerHostNetMetrics.agent.dockerCompose, /ports:/)

  // buildAgentHandoffUrl & parseGeneratorQueryParams
  const handoff = buildAgentHandoffUrl({
    pageBaseUrl: 'https://docs.example.com/guide/config-generator?old=1#hash',
    portalOrigin: 'https://portal.example.com/',
    signalUrlOverride: 'wss://sig.example.com/ws',
    profile: 'ops',
  })
  assert.equal(
    handoff,
    'https://docs.example.com/guide/config-generator?scope=agent&portal=https%3A%2F%2Fportal.example.com&signal=wss%3A%2F%2Fsig.example.com%2Fws&profile=ops',
  )
  assert.equal(buildAgentHandoffUrl({ pageBaseUrl: 'javascript:alert(1)', portalOrigin: 'https://portal.example.com' }), '')
  assert.equal(buildAgentHandoffUrl({ pageBaseUrl: 'file:///etc/passwd', portalOrigin: 'https://portal.example.com' }), '')
  assert.equal(buildAgentHandoffUrl({ pageBaseUrl: 'https://docs.example.com/gen', portalOrigin: 'ftp://bad.example' }), '')
  for (const badBase of [
    'https://user:pass@docs.example.com/guide/config-generator',
    'https://user@docs.example.com/guide/config-generator',
    'https://:pass@docs.example.com/guide/config-generator',
    'https://@docs.example.com/guide/config-generator',
    'https://user:pass@docs.example.com\\guide',
    'https://docs.example.com\\@evil.example/guide',
    'https://https://docs.example.com/guide',
    'https://docs.example.com:/guide',
    'https:///docs.example.com/guide',
  ]) {
    assert.equal(buildAgentHandoffUrl({ pageBaseUrl: badBase, portalOrigin: 'https://portal.example.com' }), '')
  }
  assert.equal(
    buildAgentHandoffUrl({
      pageBaseUrl: 'https://docs.example.com/@org/config-generator?email=ops@example.com',
      portalOrigin: 'https://portal.example.com',
    }),
    'https://docs.example.com/@org/config-generator?scope=agent&portal=https%3A%2F%2Fportal.example.com',
  )

  const userinfoBaseBundle = generateConfigBundle({
    ...withTestSecrets('signal-tier1'),
    pageBaseUrl: 'https://user:secret@docs.example.com/guide/config-generator',
  })
  assert.equal(userinfoBaseBundle.meta.agentHandoffUrl, '')
  assert.equal(generateConfigBundle(withTestSecrets('signal-tier1', { portalDomain: 'bad host name' })).meta.agentHandoffUrl, '')

  const parsedQ = parseGeneratorQueryParams(
    '?scope=agent&profile=ops&preset=agent-reverse-proxy&portal=https://portal.example.com/&signal=https://sig.example.com&signalSecret=LEAK1&accessSecret=LEAK2&turnPass=LEAK3',
  )
  assert.deepEqual(parsedQ, {
    preset: 'agent-reverse-proxy',
    scope: 'agent',
    profile: 'ops',
    portal: 'https://portal.example.com',
    signal: 'wss://sig.example.com/ws',
  })
  assert.equal('signalSecret' in parsedQ, false)
  assert.equal('accessSecret' in parsedQ, false)
  assert.equal('turnPass' in parsedQ, false)

  assert.deepEqual(
    parseGeneratorQueryParams('?preset=toString&scope=admin&profile=root&portal=javascript:alert(1)&signal=ftp://bad.example'),
    { preset: undefined, scope: undefined, profile: undefined, portal: undefined, signal: undefined },
  )

  // agentTemplate redaction & zero leakage
  const secretFixtures = {
    signalSecret: 'SIG-UNIQUE-SECRET-0123456789abcdef',
    accessSecret: 'ACC-UNIQUE-SECRET-0123456789abcdef',
    enableTurn: true,
    turnPass: 'TURN-UNIQUE-PASS-0123456789abcdef',
  }
  const tplMaskedOut = generateConfigBundle({ ...createDefaultInput('signal-tier1'), ...secretFixtures, maskTemplateSecrets: true })
  assert.equal(tplMaskedOut.agentTemplate.masked, true)
  for (const field of ['yaml', 'env', 'dockerCompose', 'cli', 'handoffUrl']) {
    assert.doesNotMatch(tplMaskedOut.agentTemplate[field], /SIG-UNIQUE-SECRET|ACC-UNIQUE-SECRET|TURN-UNIQUE-PASS/)
  }

  const tplUnmaskedShared = generateConfigBundle({ ...createDefaultInput('signal-tier1'), ...secretFixtures, maskTemplateSecrets: false })
  assert.equal(tplUnmaskedShared.agentTemplate.masked, false)
  assert.match(tplUnmaskedShared.agentTemplate.env, /SIG-UNIQUE-SECRET/)
  assert.doesNotMatch(tplUnmaskedShared.agentTemplate.env, /ACC-UNIQUE-SECRET|TURN-UNIQUE-PASS/)
  assert.doesNotMatch(tplUnmaskedShared.agentTemplate.cli, /ACC-UNIQUE-SECRET|TURN-UNIQUE-PASS/)
  assert.doesNotMatch(tplUnmaskedShared.agentTemplate.handoffUrl, /SIG-UNIQUE-SECRET/)

  const tplNodeSecrets = generateConfigBundle({ ...createDefaultInput('signal-multi-node'), ...secretFixtures, maskTemplateSecrets: false })
  assert.equal(tplNodeSecrets.agentTemplate.masked, true)
  for (const field of ['yaml', 'env', 'dockerCompose', 'cli', 'handoffUrl']) {
    assert.doesNotMatch(tplNodeSecrets.agentTemplate[field], /SIG-UNIQUE-SECRET|ACC-UNIQUE-SECRET|TURN-UNIQUE-PASS/)
  }

  // Docker node_secrets, .env omission, systemd setup, nodeSecretsFile paths
  const dockerNodeSecrets = generateConfigBundle({ ...createDefaultInput('signal-multi-node'), ...TEST_SECRETS, serverRuntime: 'docker' })
  assert.equal(dockerNodeSecrets.meta.hasServerEnv, false)
  assert.equal(dockerNodeSecrets.server.env, '')
  assert.doesNotMatch(dockerNodeSecrets.server.dockerCompose, /env_file:/)
  assert.match(dockerNodeSecrets.server.dockerCompose, /\.\/node-secrets\.yaml:\/etc\/webrtc-gateway\/node-secrets\.yaml:ro/)
  assert.match(dockerNodeSecrets.server.dockerStartCmd, /sudo chown 10001:10001 \.\/node-secrets\.yaml/)
  assert.match(dockerNodeSecrets.server.dockerStartCmd, /sudo chmod 0600 \.\/node-secrets\.yaml/)
  assert.doesNotMatch(dockerNodeSecrets.server.dockerStartCmd, /chmod 600 \.env/)

  const systemdNodeSecrets = generateConfigBundle({ ...createDefaultInput('signal-multi-node'), ...TEST_SECRETS, serverRuntime: 'systemd' })
  assert.doesNotMatch(systemdNodeSecrets.server.systemd, /SIGNAL_SECRET_FILE/)
  assert.doesNotMatch(systemdNodeSecrets.server.checkCmd, /SIGNAL_SECRET_FILE/)
  assert.match(systemdNodeSecrets.server.secretSetup, /chown p2pgw:p2pgw \/etc\/webrtc-gateway\/node-secrets\.yaml/)
  assert.doesNotMatch(systemdNodeSecrets.server.secretSetup, /mkdir -p|install -d -m 0755/)

  const systemdCustomNodeSecrets = generateConfigBundle({
    ...createDefaultInput('signal-multi-node'),
    ...TEST_SECRETS,
    serverRuntime: 'systemd',
    nodeSecretsFile: '/opt/p2pgw/secrets/node-secrets.yaml',
  })
  assert.deepEqual(systemdCustomNodeSecrets.issues.filter((i) => i.level === 'error'), [])
  assert.match(
    systemdCustomNodeSecrets.server.secretSetup,
    /\[ -d \/opt\/p2pgw\/secrets \] \|\| \(umask 022 && install -d -m 0755 \/opt\/p2pgw\/secrets\)\n/,
  )
  assert.match(
    systemdCustomNodeSecrets.server.secretSetup,
    /install -m 0600 \/dev\/null \/opt\/p2pgw\/secrets\/node-secrets\.yaml\n/,
  )

  for (const protectedPath of [
    '/etc/webrtc-gateway//node-secrets.yaml',
    '//etc/webrtc-gateway/node-secrets.yaml',
    '/etc/webrtc-gateway/./node-secrets.yaml',
    '/var/lib/webrtc-gateway//node-secrets.yaml',
    '///node-secrets.yaml',
    '/tmp/node-secrets.yaml',
    '/var/tmp/node-secrets.yaml',
    '/root/node-secrets.yaml',
  ]) {
    const protRes = generateConfigBundle({
      ...createDefaultInput('signal-multi-node'),
      ...TEST_SECRETS,
      serverRuntime: 'systemd',
      nodeSecretsFile: protectedPath,
    })
    assert.deepEqual(protRes.issues.filter((i) => i.level === 'error'), [])
    assert.doesNotMatch(protRes.server.secretSetup, /install -d -m 0755/)
  }
  assert.deepEqual(
    generateConfigBundle({
      ...createDefaultInput('signal-multi-node'),
      ...TEST_SECRETS,
      serverRuntime: 'systemd',
      nodeSecretsFile: '/etc/webrtc-gateway/.node-secrets.yaml',
    }).issues.filter((i) => i.level === 'error'),
    [],
  )

  for (const relPath of ['node-secrets.yaml', './node-secrets.yaml', 'secrets/node-secrets.yaml', './.node-secrets.yaml']) {
    const sysdRel = generateConfigBundle({
      ...createDefaultInput('signal-multi-node'),
      ...TEST_SECRETS,
      serverRuntime: 'systemd',
      nodeSecretsFile: relPath,
    })
    assert.ok(sysdRel.issues.some((i) => i.level === 'error' && i.code === 'invalid_node_secrets_file' && i.opsOnly))
    const cliRel = generateConfigBundle({
      ...createDefaultInput('signal-multi-node'),
      ...TEST_SECRETS,
      serverRuntime: 'cli',
      nodeSecretsFile: relPath,
    })
    assert.deepEqual(cliRel.issues.filter((i) => i.level === 'error'), [])
  }
  for (const badPath of ['', '   ', '/etc/webrtc-gateway/', 'secrets\\', '.', '..', '/etc/.', '/etc/..', './.', './..', 'dir/.', 'dir/..', '\\.', '\\..', '/etc/webrtc-gateway/node-secrets.yaml\n']) {
    for (const rt of ['systemd', 'cli']) {
      const badRes = generateConfigBundle({
        ...createDefaultInput('signal-multi-node'),
        ...TEST_SECRETS,
        serverRuntime: rt,
        nodeSecretsFile: badPath,
      })
      assert.ok(badRes.issues.some((i) => i.level === 'error' && i.code === 'invalid_node_secrets_file' && i.opsOnly))
    }
  }

  // YAML-quoted node_secrets keys & public domain IP/sbx-* rejections
  const bothNodeSecNull = generateConfigBundle(withTestSecrets('tier1-dual-domain', { signalAuthMode: 'node_secrets', nodeId: 'null' }))
  assert.match(bothNodeSecNull.server.nodeSecretsYaml, /^"null": "/m)
  for (const badNodeId of ['sbx-bad', 'bad: node']) {
    const badRes = generateConfigBundle(withTestSecrets('tier1-dual-domain', { signalAuthMode: 'node_secrets', nodeId: badNodeId }))
    assert.ok(badRes.issues.some((i) => i.level === 'error' && i.code === 'invalid_node_id'))
    assert.match(badRes.server.nodeSecretsYaml, /^"my-app": "/m)
  }

  for (const badDomain of ['192.0.2.1', '192.0.2.1:8443', '127.0.0.1', 'sbx-portal.example.com', 'a.sbx-sub.example.com']) {
    const badPortal = generateConfigBundle(withTestSecrets('signal-tier1', { portalDomain: badDomain }))
    assert.ok(badPortal.issues.some((i) => i.level === 'error' && i.code === 'invalid_portal_domain'))
    assert.equal(badPortal.meta.agentHandoffUrl, '')
    assert.ok(generateConfigBundle(withTestSecrets('signal-tier1', { sandboxBaseDomain: badDomain })).issues.some((i) => i.code === 'invalid_sandbox_domain'))
    assert.ok(generateConfigBundle(withTestSecrets('tier2-no-wildcard', { sandboxFixedDomain: badDomain })).issues.some((i) => i.code === 'invalid_sandbox_domain'))
    assert.ok(generateConfigBundle(withTestSecrets('signal-tier2-samesite', { sameSiteSandboxBase: badDomain })).issues.some((i) => i.code === 'invalid_sandbox_domain'))
  }

  // Docker Compose `.env` escaping ($VAR, quotes, backslashes)
  const envDollarSingle = generateConfigBundle(
    withTestSecrets('agent-web-app', {
      signalSecret: 'secret with $HOME and ${USER} #tag',
      accessSecret: 'pass with $TOKEN #1234',
    }),
  )
  assert.match(envDollarSingle.agent.env, /^SIGNAL_SECRET='secret with \$HOME and \$\{USER\} #tag'$/m)
  assert.match(envDollarSingle.agent.env, /^ACCESS_SECRET='pass with \$TOKEN #1234'$/m)

  const envDollarWithQuote = generateConfigBundle(
    withTestSecrets('agent-web-app', { signalSecret: "secret's $HOME \"quoted\" #tag" }),
  )
  assert.match(envDollarWithQuote.agent.env, /^SIGNAL_SECRET="secret's \\\$HOME \\"quoted\\" #tag"$/m)

  for (const { raw, encoded } of [
    { raw: 'secret0123456789\\', encoded: '"secret0123456789\\\\"' },
    { raw: 'secret0123456789\\\\', encoded: '"secret0123456789\\\\\\\\"' },
    { raw: 'secret0123456789\\\\\\', encoded: '"secret0123456789\\\\\\\\\\\\"' },
    { raw: 'secret\\$HOME-012345', encoded: '"secret\\\\\\$HOME-012345"' },
    { raw: "安全密钥'\\$HOME\\", encoded: '"安全密钥\'\\\\\\$HOME\\\\"' },
  ]) {
    const bsBoth = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', { signalSecret: raw, accessSecret: raw, enableTurn: true, turnPass: raw }),
    )
    assert.equal(bsBoth.server.env, `SIGNAL_SECRET=${encoded}\n`)
    assert.ok(bsBoth.agent.env.includes(`SIGNAL_SECRET=${encoded}\n`))
    assert.ok(bsBoth.agent.env.includes(`ACCESS_SECRET=${encoded}\n`))
    assert.ok(bsBoth.agent.env.includes(`TURN_PASS=${encoded}\n`))
    const bsTpl = generateConfigBundle(withTestSecrets('signal-tier1', { signalSecret: raw, maskTemplateSecrets: false }))
    assert.ok(bsTpl.agentTemplate.env.startsWith(`SIGNAL_SECRET=${encoded}\n`))
  }

  const trickySecret = "a' b\\c $HOME 'd'"
  const parsedTrickyCli = parseGeneratedCli(
    `SIGNAL_SECRET=${shQuote(trickySecret)} \\\n./signal \\\n  -addr 127.0.0.1:8888 \\\n  -portal-origin ${shQuote("https://a'b.example")}`,
  )
  assert.equal(parsedTrickyCli.env.SIGNAL_SECRET, trickySecret)
  assert.deepEqual(parsedTrickyCli.args, ['-addr', '127.0.0.1:8888', '-portal-origin', "https://a'b.example"])

  // Anonymous/public agent, static flags gating, allow_force_rekey
  const anonPublicAgent = generateConfigBundle({
    ...createDefaultInput('agent-web-app'),
    agentSignalAuthMode: 'anonymous',
    accessMode: 'public',
    enableTurn: false,
    agentRuntime: 'docker',
  })
  assert.equal(anonPublicAgent.meta.hasAgentEnv, false)
  assert.doesNotMatch(anonPublicAgent.agent.dockerCompose, /env_file:/)

  const anonPublicSystemd = generateConfigBundle({
    ...createDefaultInput('agent-web-app'),
    agentSignalAuthMode: 'anonymous',
    accessMode: 'public',
    enableTurn: false,
    agentRuntime: 'systemd',
  })
  assert.doesNotMatch(anonPublicSystemd.agent.secretSetup, /\*\.secret|chmod 0600/)
  assert.doesNotMatch(anonPublicSystemd.agent.systemd, /SECRET_FILE/)
  assert.match(anonPublicSystemd.agent.checkCmd, /^sudo -u p2pgw \/usr\/local\/bin\/agent -config /)

  const systemdWithSecrets = generateConfigBundle(withTestSecrets('agent-file-share', { agentRuntime: 'systemd' }))
  assert.match(systemdWithSecrets.agent.secretSetup, /chmod 0600 \/etc\/webrtc-gateway\/signal\.secret \/etc\/webrtc-gateway\/access-team-files\.secret/)
  assert.match(systemdWithSecrets.agent.shareLinkCmd, /^sudo -u p2pgw \/usr\/local\/bin\/agent /)

  const sharedForceRekey = generateConfigBundle(withTestSecrets('signal-tier1', { allowForceRekey: true }))
  assert.ok(sharedForceRekey.issues.some((i) => i.level === 'warning' && i.code === 'shared_secret_force_rekey_notice' && i.opsOnly))
  assert.match(sharedForceRekey.server.yaml, /allow_force_rekey: true/)
  assert.match(sharedForceRekey.server.cli, /-allow-force-rekey/)

  const httpWithStaticToggles = generateConfigBundle(
    withTestSecrets('agent-web-app', { agentTargetKind: 'http', hideDotfiles: false, followSymlinks: true, fileInlineActive: true }),
  )
  assert.doesNotMatch(httpWithStaticToggles.agent.yaml, /hide_dotfiles|follow_symlinks|file_inline_active/)
  assert.doesNotMatch(httpWithStaticToggles.agent.cli, /-hide-dotfiles|-follow-symlinks|-file-inline-active/)

  for (const staticKind of ['dir', 'file']) {
    const staticOut = generateConfigBundle(
      withTestSecrets('agent-file-share', { agentTargetKind: staticKind, hideDotfiles: false, followSymlinks: true, fileInlineActive: true }),
    )
    assert.match(staticOut.agent.yaml, /hide_dotfiles: false/)
    assert.match(staticOut.agent.yaml, /follow_symlinks: true/)
    assert.match(staticOut.agent.yaml, /file_inline_active: true/)
    assert.match(staticOut.agent.cli, /-hide-dotfiles=false/)
    assert.match(staticOut.agent.cli, /-follow-symlinks/)
    assert.match(staticOut.agent.cli, /-file-inline-active/)
  }
})

test('OA-03: Docker direct-TLS parent-directory bind mounts, Certbot layout & Fail-Closed root-path guard', () => {
  // 1. Default same non-root parent dir (/etc/webrtc-gateway/certs) in direct_tls & cdn modes
  for (const tlsMode of ['direct_tls', 'cdn']) {
    const out = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', { tlsMode, serverRuntime: 'docker' }),
    )
    assert.deepEqual(out.issues.filter((i) => i.level === 'error'), [], `${tlsMode} default must have zero errors`)
    assert.match(out.server.dockerCompose, /- \/etc\/webrtc-gateway\/certs:\/etc\/webrtc-gateway\/certs:ro/)
    assert.doesNotMatch(out.server.dockerCompose, /fullchain\.pem:\/etc\/webrtc-gateway\/certs\/fullchain\.pem:ro/)
    assert.doesNotMatch(out.server.dockerCompose, /privkey\.pem:\/etc\/webrtc-gateway\/certs\/privkey\.pem:ro/)
    assert.match(out.server.dockerCompose, /ACME.*hot-reload/i)
    assert.match(out.server.dockerCompose, /UID 10001/)
    assert.match(out.server.yaml, /tls_cert: "\/etc\/webrtc-gateway\/certs\/fullchain\.pem"/)
    assert.match(out.server.yaml, /tls_key: "\/etc\/webrtc-gateway\/certs\/privkey\.pem"/)
  }

  // 2. Custom filenames in the SAME non-root parent dir (with redundant slashes normalized)
  const sameDirCustom = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'direct_tls',
      serverRuntime: 'docker',
      tlsCertPath: '/opt/acme/certs//gateway.crt',
      tlsKeyPath: '/opt/acme/certs/./gateway.key',
    }),
  )
  assert.deepEqual(sameDirCustom.issues.filter((i) => i.level === 'error'), [])
  assert.match(sameDirCustom.server.dockerCompose, /- \/opt\/acme\/certs:\/etc\/webrtc-gateway\/certs:ro/)
  assert.match(sameDirCustom.server.yaml, /tls_cert: "\/etc\/webrtc-gateway\/certs\/gateway\.crt"/)
  assert.match(sameDirCustom.server.yaml, /tls_key: "\/etc\/webrtc-gateway\/certs\/gateway\.key"/)

  // 3. Different non-root parent dirs mount /etc/webrtc-gateway/certs/cert and /etc/webrtc-gateway/certs/key
  const diffDir = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'direct_tls',
      serverRuntime: 'docker',
      tlsCertPath: '/etc/ssl/certs/portal.crt',
      tlsKeyPath: '/etc/ssl/private/portal.key',
    }),
  )
  assert.deepEqual(diffDir.issues.filter((i) => i.level === 'error'), [])
  assert.match(diffDir.server.dockerCompose, /- \/etc\/ssl\/certs:\/etc\/webrtc-gateway\/certs\/cert:ro/)
  assert.match(diffDir.server.dockerCompose, /- \/etc\/ssl\/private:\/etc\/webrtc-gateway\/certs\/key:ro/)
  assert.match(diffDir.server.yaml, /tls_cert: "\/etc\/webrtc-gateway\/certs\/cert\/portal\.crt"/)
  assert.match(diffDir.server.yaml, /tls_key: "\/etc\/webrtc-gateway\/certs\/key\/portal\.key"/)

  // 4. Certbot /etc/letsencrypt/ layout preserves ../../archive symlinks
  const certbot = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'direct_tls',
      serverRuntime: 'docker',
      tlsCertPath: '/etc/letsencrypt/live/portal.example.com/fullchain.pem',
      tlsKeyPath: '/etc/letsencrypt/live/portal.example.com/privkey.pem',
    }),
  )
  assert.deepEqual(certbot.issues.filter((i) => i.level === 'error'), [])
  assert.match(certbot.server.dockerCompose, /- \/etc\/letsencrypt:\/etc\/letsencrypt:ro/)
  assert.equal((certbot.server.dockerCompose.match(/\/etc\/letsencrypt:\/etc\/letsencrypt:ro/g) || []).length, 1)
  assert.match(certbot.server.yaml, /tls_cert: "\/etc\/letsencrypt\/live\/portal\.example\.com\/fullchain\.pem"/)
  assert.match(certbot.server.yaml, /tls_key: "\/etc\/letsencrypt\/live\/portal\.example\.com\/privkey\.pem"/)

  // 4b. Mixed Certbot + custom dir and prefix-boundary non-Certbot (/etc/letsencrypt-custom/)
  const mixedCertbot = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'direct_tls',
      serverRuntime: 'docker',
      tlsCertPath: '/etc/letsencrypt/live/portal.example.com/fullchain.pem',
      tlsKeyPath: '/etc/ssl/private/custom.key',
    }),
  )
  assert.deepEqual(mixedCertbot.issues.filter((i) => i.level === 'error'), [])
  assert.match(mixedCertbot.server.dockerCompose, /- \/etc\/letsencrypt:\/etc\/letsencrypt:ro/)
  assert.match(mixedCertbot.server.dockerCompose, /- \/etc\/ssl\/private:\/etc\/webrtc-gateway\/certs\/key:ro/)
  assert.match(mixedCertbot.server.yaml, /tls_cert: "\/etc\/letsencrypt\/live\/portal\.example\.com\/fullchain\.pem"/)
  assert.match(mixedCertbot.server.yaml, /tls_key: "\/etc\/webrtc-gateway\/certs\/key\/custom\.key"/)

  const nonCertbotPrefix = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'direct_tls',
      serverRuntime: 'docker',
      tlsCertPath: '/etc/letsencrypt-custom/fullchain.pem',
      tlsKeyPath: '/etc/letsencrypt-custom/privkey.pem',
    }),
  )
  assert.deepEqual(nonCertbotPrefix.issues.filter((i) => i.level === 'error'), [])
  assert.match(nonCertbotPrefix.server.dockerCompose, /- \/etc\/letsencrypt-custom:\/etc\/webrtc-gateway\/certs:ro/)
  assert.doesNotMatch(nonCertbotPrefix.server.dockerCompose, /- \/etc\/letsencrypt:\/etc\/letsencrypt:ro/)

  // 5. Fail-Closed guard: NEVER mount host `/` and reject root-level, relative, traversal, trailing-slash, or malformed paths
  const invalidPaths = [
    '/',
    '///',
    '/cert.pem',
    '///cert.pem',
    'cert.pem',
    './certs/cert.pem',
    'certs/cert.pem',
    '/etc/certs/',
    '/etc/certs/.',
    '/etc/certs/..',
    '/etc/../cert.pem',
    '/etc/letsencrypt/live/../../etc/passwd',
    '/etc/certs/fullchain.pem:rw',
    '/etc/certs/fullchain.pem\n',
    '/etc/certs/my cert.pem',
    '',
    '   ',
  ]
  for (const badPath of invalidPaths) {
    const badCert = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        tlsMode: 'direct_tls',
        serverRuntime: 'docker',
        tlsCertPath: badPath,
      }),
    )
    const certErr = badCert.issues.find((i) => i.level === 'error' && i.code === 'invalid_tls_cert_path')
    assert.ok(certErr, `bad tlsCertPath ${JSON.stringify(badPath)} must emit invalid_tls_cert_path`)
    assert.equal(Boolean(certErr.opsOnly), false, 'invalid_tls_cert_path must be visible in simple view too')
    assert.doesNotMatch(badCert.server.dockerCompose, /- \/:/, `must NEVER mount host / for ${JSON.stringify(badPath)}`)
    assert.doesNotMatch(badCert.server.dockerCompose, /:\/etc\/webrtc-gateway\/certs/, `invalid path must not emit broken certs mount`)

    const badKey = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        tlsMode: 'direct_tls',
        serverRuntime: 'docker',
        tlsKeyPath: badPath,
      }),
    )
    const keyErr = badKey.issues.find((i) => i.level === 'error' && i.code === 'invalid_tls_key_path')
    assert.ok(keyErr, `bad tlsKeyPath ${JSON.stringify(badPath)} must emit invalid_tls_key_path`)
    assert.doesNotMatch(badKey.server.dockerCompose, /- \/:/, `must NEVER mount host / for key ${JSON.stringify(badPath)}`)
  }
})

test('OA-04: Nginx 1.25.1+ http2 on;, IPv6 [::], separateCerts custom paths & live nginx -t verification', () => {
  // 1. Single-server block (tier2_samesite) uses IPv6 + `http2 on;`, never `listen ... ssl http2;`
  const single = generateConfigBundle(
    withTestSecrets('tier2-single-domain', {
      tlsMode: 'nginx',
      tlsCertPath: '/etc/ssl/single/fullchain.pem',
      tlsKeyPath: '/etc/ssl/single/privkey.pem',
    }),
  )
  assert.deepEqual(single.issues.filter((i) => i.level === 'error'), [])
  assert.match(single.server.reverseProxyConfig, /listen 443 ssl;/)
  assert.match(single.server.reverseProxyConfig, /listen \[::\]:443 ssl;/)
  assert.match(single.server.reverseProxyConfig, /http2 on;/)
  assert.match(single.server.reverseProxyConfig, /Nginx < 1\.25\.1/)
  assert.doesNotMatch(single.server.reverseProxyConfig, /listen\s+[^\n]*\bhttp2;/)
  assert.match(single.server.reverseProxyConfig, /ssl_certificate\s+\/etc\/ssl\/single\/fullchain\.pem;/)
  assert.match(single.server.reverseProxyConfig, /ssl_certificate_key\s+\/etc\/ssl\/single\/privkey\.pem;/)

  // 2. Split Portal/Sandbox blocks (tier1) with default cert paths fall back to Let's Encrypt paths
  const splitDefault = generateConfigBundle(withTestSecrets('tier1-dual-domain', { tlsMode: 'nginx' }))
  assert.deepEqual(splitDefault.issues.filter((i) => i.level === 'error'), [])
  assert.equal((splitDefault.server.reverseProxyConfig.match(/listen 443 ssl;/g) || []).length, 2)
  assert.equal((splitDefault.server.reverseProxyConfig.match(/listen \[::\]:443 ssl;/g) || []).length, 2)
  assert.equal((splitDefault.server.reverseProxyConfig.match(/^\s+http2 on;$/gm) || []).length, 2)
  assert.doesNotMatch(splitDefault.server.reverseProxyConfig, /listen\s+[^\n]*\bhttp2;/)
  assert.match(splitDefault.server.reverseProxyConfig, /ssl_certificate\s+\/etc\/letsencrypt\/live\/portal\.example\.com\/fullchain\.pem;/)
  assert.match(splitDefault.server.reverseProxyConfig, /ssl_certificate_key\s+\/etc\/letsencrypt\/live\/portal\.example\.com\/privkey\.pem;/)
  assert.match(splitDefault.server.reverseProxyConfig, /ssl_certificate\s+\/etc\/letsencrypt\/live\/sandbox\.example\.net\/fullchain\.pem;/)
  assert.match(splitDefault.server.reverseProxyConfig, /ssl_certificate_key\s+\/etc\/letsencrypt\/live\/sandbox\.example\.net\/privkey\.pem;/)

  // 3. Split Portal/Sandbox blocks honor custom tlsCertPath/tlsKeyPath AND sandboxTlsCertPath/sandboxTlsKeyPath
  const splitCustom = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'nginx',
      tlsCertPath: '/etc/ssl/portal/custom-fullchain.pem',
      tlsKeyPath: '/etc/ssl/portal/custom-privkey.pem',
      sandboxTlsCertPath: '/etc/ssl/sandbox/wildcard-fullchain.pem',
      sandboxTlsKeyPath: '/etc/ssl/sandbox/wildcard-privkey.pem',
    }),
  )
  assert.deepEqual(splitCustom.issues.filter((i) => i.level === 'error'), [])
  assert.match(splitCustom.server.reverseProxyConfig, /ssl_certificate\s+\/etc\/ssl\/portal\/custom-fullchain\.pem;/)
  assert.match(splitCustom.server.reverseProxyConfig, /ssl_certificate_key\s+\/etc\/ssl\/portal\/custom-privkey\.pem;/)
  assert.match(splitCustom.server.reverseProxyConfig, /ssl_certificate\s+\/etc\/ssl\/sandbox\/wildcard-fullchain\.pem;/)
  assert.match(splitCustom.server.reverseProxyConfig, /ssl_certificate_key\s+\/etc\/ssl\/sandbox\/wildcard-privkey\.pem;/)
  assert.doesNotMatch(splitCustom.server.reverseProxyConfig, /\/etc\/letsencrypt\/live\//)

  // 4. Split fixed-domain (tier2_fixed) with partial customization (custom portal cert + default sandbox cert)
  const splitPartial = generateConfigBundle(
    withTestSecrets('tier2-no-wildcard', {
      tlsMode: 'nginx',
      tlsCertPath: '/etc/ssl/portal/cert.pem',
      sandboxTlsCertPath: '',
      sandboxTlsKeyPath: '/etc/ssl/sandbox/key.pem',
    }),
  )
  assert.deepEqual(splitPartial.issues.filter((i) => i.level === 'error'), [])
  assert.match(splitPartial.server.reverseProxyConfig, /ssl_certificate\s+\/etc\/ssl\/portal\/cert\.pem;/)
  assert.match(splitPartial.server.reverseProxyConfig, /ssl_certificate_key\s+\/etc\/letsencrypt\/live\/portal\.example\.com\/privkey\.pem;/)
  assert.match(splitPartial.server.reverseProxyConfig, /ssl_certificate\s+\/etc\/letsencrypt\/live\/app\.example\.net\/fullchain\.pem;/)
  assert.match(splitPartial.server.reverseProxyConfig, /ssl_certificate_key\s+\/etc\/ssl\/sandbox\/key\.pem;/)

  // 5. Live `nginx -t` validation via `nginx:alpine` when Docker + image is available
  const imgCheck = spawnSync('docker', ['image', 'inspect', 'nginx:alpine'], { stdio: 'ignore' })
  if (imgCheck.status === 0) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wg-oa04-nginx-'))
    try {
      const certFile = path.join(tmpDir, 'fullchain.pem')
      const keyFile = path.join(tmpDir, 'privkey.pem')
      execFileSync('openssl', [
        'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-nodes', '-subj', '/CN=portal.example.com', '-days', '1',
        '-keyout', keyFile, '-out', certFile,
      ], { stdio: 'ignore' })

      for (const [label, snippet] of [
        ['single-samesite', single.server.reverseProxyConfig],
        ['split-tier1', splitCustom.server.reverseProxyConfig],
      ]) {
        const rewritten = snippet
          .replace(/ssl_certificate\s+[^;]+;/g, 'ssl_certificate /tmp/test-certs/fullchain.pem;')
          .replace(/ssl_certificate_key\s+[^;]+;/g, 'ssl_certificate_key /tmp/test-certs/privkey.pem;')
        const confPath = path.join(tmpDir, `${label}.conf`)
        fs.writeFileSync(
          confPath,
          `events {}\nhttp {\n${rewritten}\n}\n`,
          'utf8',
        )
        const res = spawnSync(
          'docker',
          [
            'run', '--rm',
            '-v', `${tmpDir}:/tmp/test-certs:ro`,
            'nginx:alpine',
            'nginx', '-t', '-c', `/tmp/test-certs/${label}.conf`,
          ],
          { encoding: 'utf8' },
        )
        assert.equal(res.status, 0, `nginx -t failed for ${label}: ${res.stderr}`)
        assert.doesNotMatch(
          res.stderr || '',
          /deprecated/i,
          `nginx -t must emit zero deprecation warnings for ${label}, got: ${res.stderr}`,
        )
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  }
})

test('OA-06: systemd unit hardening parity with deploy/systemd/webrtc-{signal,agent}.service', () => {
  const deploySignal = fs.readFileSync(path.join(repoRoot, 'deploy', 'systemd', 'webrtc-signal.service'), 'utf8')
  const deployAgent = fs.readFileSync(path.join(repoRoot, 'deploy', 'systemd', 'webrtc-agent.service'), 'utf8')

  const requiredDirectives = [
    'StateDirectory=webrtc-gateway',
    'StateDirectoryMode=0700',
    'Restart=on-failure',
    'RestartSec=5s',
    'TimeoutStopSec=15s',
    'LimitNOFILE=65536',
    'NoNewPrivileges=true',
    'ProtectSystem=strict',
    'ProtectHome=true',
    'PrivateTmp=true',
    'PrivateDevices=true',
    'ProtectKernelTunables=true',
    'ProtectKernelModules=true',
    'ProtectControlGroups=true',
    'RestrictSUIDSGID=true',
    'LockPersonality=true',
    'ReadWritePaths=/var/lib/webrtc-gateway',
  ]
  for (const dir of requiredDirectives) {
    assert.ok(deploySignal.includes(dir), `deploy/systemd/webrtc-signal.service missing ${dir}`)
    assert.ok(deployAgent.includes(dir), `deploy/systemd/webrtc-agent.service missing ${dir}`)
  }

  const directTlsBundle = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'direct_tls',
      serverRuntime: 'systemd',
      agentRuntime: 'systemd',
      enableTurn: true,
      turnPass: 'turn-relay-pass-2026',
    }),
  )
  const nginxBundle = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'nginx',
      serverRuntime: 'systemd',
      agentRuntime: 'systemd',
    }),
  )

  for (const unit of [directTlsBundle.server.systemd, nginxBundle.server.systemd, directTlsBundle.agent.systemd]) {
    for (const dir of [...requiredDirectives, 'ReadOnlyPaths=/etc/webrtc-gateway']) {
      assert.ok(unit.includes(dir), `generated systemd unit missing required directive: ${dir}`)
    }
    assert.doesNotMatch(unit, /^Restart=always$/m)
    assert.doesNotMatch(unit, /^RestartSec=3$/m)
  }

  // Low-port capabilities kept ONLY when bindLowPort (direct_tls / cdn) is true
  assert.match(directTlsBundle.server.systemd, /^AmbientCapabilities=CAP_NET_BIND_SERVICE$/m)
  assert.match(directTlsBundle.server.systemd, /^CapabilityBoundingSet=CAP_NET_BIND_SERVICE$/m)
  assert.doesNotMatch(nginxBundle.server.systemd, /AmbientCapabilities|CapabilityBoundingSet/)

  // Environment= secret file directives preserved
  assert.match(directTlsBundle.server.systemd, /^Environment=SIGNAL_SECRET_FILE=\/etc\/webrtc-gateway\/signal\.secret$/m)
  assert.match(directTlsBundle.agent.systemd, /^Environment=SIGNAL_SECRET_FILE=\/etc\/webrtc-gateway\/signal\.secret$/m)
  assert.match(directTlsBundle.agent.systemd, /^Environment=ACCESS_SECRET_FILE=\/etc\/webrtc-gateway\/access-my-app\.secret$/m)
  assert.match(directTlsBundle.agent.systemd, /^Environment=TURN_PASS_FILE=\/etc\/webrtc-gateway\/turn\.secret$/m)

  // Offline `systemd-analyze security` check when available
  const saProbe = spawnSync('systemd-analyze', ['--version'], { stdio: 'ignore' })
  if (saProbe.status === 0) {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'wg-oa06-systemd-'))
    try {
      const genSigPath = path.join(tmpDir, 'p2p-signal.service')
      const genAgPath = path.join(tmpDir, 'p2p-agent.service')
      fs.writeFileSync(genSigPath, nginxBundle.server.systemd, 'utf8')
      fs.writeFileSync(genAgPath, directTlsBundle.agent.systemd, 'utf8')

      const scoreOf = (unitPath) => {
        const res = spawnSync('systemd-analyze', ['security', '--offline=yes', unitPath], { encoding: 'utf8' })
        assert.equal(res.status, 0, `systemd-analyze security failed for ${unitPath}: ${res.stderr}`)
        const m = (res.stdout || '').match(/Overall exposure level[^:]*:\s*([0-9.]+)/)
        assert.ok(m, `could not parse exposure score from systemd-analyze output for ${unitPath}`)
        return { score: Number(m[1]), out: res.stdout }
      }

      const refSig = scoreOf(path.join(repoRoot, 'deploy', 'systemd', 'webrtc-signal.service'))
      const refAg = scoreOf(path.join(repoRoot, 'deploy', 'systemd', 'webrtc-agent.service'))
      const genSig = scoreOf(genSigPath)
      const genAg = scoreOf(genAgPath)

      assert.ok(genSig.score <= refSig.score, `generated signal exposure (${genSig.score}) must be <= deploy reference (${refSig.score})`)
      assert.ok(genAg.score <= refAg.score, `generated agent exposure (${genAg.score}) must be <= deploy reference (${refAg.score})`)
      for (const checkName of ['ProtectHome=', 'PrivateTmp=', 'PrivateDevices=', 'ProtectKernelTunables=', 'ProtectKernelModules=', 'ProtectControlGroups=', 'RestrictSUIDSGID=', 'LockPersonality=']) {
        assert.match(genSig.out, new RegExp(`✓\\s+${checkName}`))
        assert.match(genAg.out, new RegExp(`✓\\s+${checkName}`))
      }
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  }
})
