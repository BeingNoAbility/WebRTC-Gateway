import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'

import {
  PRESETS,
  ROLE_PRESETS,
  approximateRegistrableDomain,
  buildAgentHandoffUrl,
  cleanHostInput,
  createDefaultInput,
  deriveSameSiteSandboxBase,
  generateConfigBundle,
  isExactLoopbackHost,
  isPlaceholderSecret,
  isValidStunServers,
  parseGeneratorQueryParams,
  parseOptionalIntInRange,
  parsePortalUrlStrict,
  parseSignalUrlOverrideStrict,
  shQuote,
  validateSecretHygiene,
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
    // GW-04: Public Nginx/Caddy reverse-proxy templates MUST preserve non-443 host:port.
    if (out.meta.reverseProxyKind === 'nginx') {
      assert.ok(
        out.server.reverseProxyConfig.includes('proxy_set_header Host $http_host;'),
        `preset "${presetKey}" Nginx template must use Host $http_host`
      )
      assert.equal(
        out.server.reverseProxyConfig.includes('proxy_set_header Host $host;'),
        false,
        `preset "${presetKey}" Nginx template must not use port-stripping Host $host`
      )
    } else if (out.meta.reverseProxyKind === 'caddy') {
      assert.ok(
        out.server.reverseProxyConfig.includes('header_up Host {http.request.hostport}'),
        `preset "${presetKey}" Caddy template must include non-443 hostport Host header guidance`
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

  // 6b. Secret hygiene Fail-Closed parity with Go pkg/config/loader.go:
  // leading/trailing ASCII whitespace and ASCII control chars MUST be rejected on SIGNAL_SECRET, ACCESS_SECRET, TURN_PASS;
  // interior spaces and multi-byte UTF-8 (>= 16 bytes for SIGNAL_SECRET) MUST be accepted.
  assert.equal(validateSecretHygiene('   \t\r\n '), 'empty')
  assert.equal(validateSecretHygiene('\u0085'.repeat(8)), 'empty', 'U+0085 NEL whitespace-only must match Go unicode.IsSpace')
  assert.equal(validateSecretHygiene('\u00a0\u3000'), 'empty')
  assert.equal(validateSecretHygiene('\f'), 'empty')
  assert.equal(validateSecretHygiene(' 0123456789abcdef'), 'outer_whitespace')
  assert.equal(validateSecretHygiene('0123456789abcdef '), 'outer_whitespace')
  assert.equal(validateSecretHygiene('\t0123456789abcdef'), 'outer_whitespace')
  assert.equal(validateSecretHygiene('0123456789abcdef\n'), 'outer_whitespace')
  assert.equal(validateSecretHygiene('01234567\t89abcdef'), 'control_chars')
  assert.equal(validateSecretHygiene('01234567\x0789abcdef'), 'control_chars')
  assert.equal(validateSecretHygiene('01234567\x7f89abcdef'), 'control_chars')
  assert.equal(validateSecretHygiene('\x0b0123456789abcdef'), 'control_chars')
  assert.equal(validateSecretHygiene('0123456789abcdef\f'), 'control_chars')
  assert.equal(validateSecretHygiene('valid interior space 1234'), '')
  assert.equal(validateSecretHygiene('安全密钥六字'), '')

  // U+0085 (NEL) whitespace-only MUST fail closed across SIGNAL_SECRET, ACCESS_SECRET, TURN_PASS
  const nelOnly = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      signalSecret: '\u0085'.repeat(8),
      accessSecret: '\u0085'.repeat(12),
      enableTurn: true,
      turnPass: '\u0085',
    }),
  )
  assert.ok(nelOnly.issues.some((i) => i.level === 'error' && i.code === 'empty_signal_secret'))
  assert.ok(nelOnly.issues.some((i) => i.level === 'error' && i.code === 'empty_access_secret'))
  assert.ok(nelOnly.issues.some((i) => i.level === 'error' && i.code === 'incomplete_turn_credentials'))

  // Placeholder vs whitespace interaction & mode gating
  const paddedPlaceholder = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      signalSecret: ' change-me ',
      accessSecret: '\u00a0change-me\u00a0',
      enableTurn: true,
      turnPass: '   ',
    }),
  )
  assert.ok(paddedPlaceholder.issues.some((i) => i.level === 'error' && i.code === 'whitespace_signal_secret'))
  assert.ok(paddedPlaceholder.issues.some((i) => i.level === 'error' && i.code === 'placeholder_access_secret'))
  assert.ok(paddedPlaceholder.issues.some((i) => i.level === 'error' && i.code === 'incomplete_turn_credentials'))

  // Public mode ignores accessSecret (and does not emit it); disabled TURN ignores turnPass
  const modeGated = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      accessMode: 'public',
      accessSecret: ' bad-access-secret\x07 ',
      enableTurn: false,
      turnPass: ' bad-turn-pass\x07 ',
    }),
  )
  assert.deepEqual(modeGated.issues.filter((i) => i.level === 'error'), [])
  assert.doesNotMatch(modeGated.agent.env, /ACCESS_SECRET/)
  assert.doesNotMatch(modeGated.agent.env, /TURN_PASS/)

  const outerWsCases = [
    ' 0123456789abcdef',
    '0123456789abcdef ',
    '\t0123456789abcdef',
    '0123456789abcdef\r\n',
  ]
  for (const bad of outerWsCases) {
    const out = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        signalSecret: bad,
        accessSecret: bad,
        enableTurn: true,
        turnPass: bad,
      }),
    )
    for (const code of ['whitespace_signal_secret', 'whitespace_access_secret', 'whitespace_turn_pass']) {
      assert.ok(
        out.issues.some((i) => i.level === 'error' && i.code === code),
        `expected ${code} for ${JSON.stringify(bad)}`,
      )
      assert.ok(MESSAGES.zh.issues[code], `missing zh i18n message for ${code}`)
      assert.ok(MESSAGES.en.issues[code], `missing en i18n message for ${code}`)
    }
  }

  const ctlCases = ['01234567\t89abcdef', '01234567\n89abcdef', '01234567\x0089abcdef', '01234567\x7f89abcdef', '0123456789abcdef\f']
  for (const bad of ctlCases) {
    const out = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        signalSecret: bad,
        accessSecret: bad,
        enableTurn: true,
        turnPass: bad,
      }),
    )
    for (const code of ['control_signal_secret', 'control_access_secret', 'control_turn_pass']) {
      assert.ok(
        out.issues.some((i) => i.level === 'error' && i.code === code),
        `expected ${code} for ${JSON.stringify(bad)}`,
      )
      assert.ok(MESSAGES.zh.issues[code], `missing zh i18n message for ${code}`)
      assert.ok(MESSAGES.en.issues[code], `missing en i18n message for ${code}`)
    }
  }

  // Multi-byte UTF-8 byte-length parity with Go len(secret) >= 16:
  // 5 CJK chars = 15 UTF-8 bytes & 3 emoji + 3 ASCII = 15 bytes -> rejected;
  // 6 CJK chars = 18 UTF-8 bytes & 4 emoji = 16 bytes -> accepted; interior spaces accepted.
  for (const shortUtf8 of ['安全密钥五', '🔑🔑🔑abc']) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { signalSecret: shortUtf8 }))
    assert.ok(
      out.issues.some((i) => i.level === 'error' && i.code === 'short_signal_secret'),
      `15-byte UTF-8 SIGNAL_SECRET ${JSON.stringify(shortUtf8)} must fail closed`,
    )
  }
  for (const okUtf8 of ['安全密钥六字', '🔑🔑🔑🔑']) {
    const out = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        signalSecret: okUtf8,
        accessSecret: 'my visitor pass 2026',
        enableTurn: true,
        turnPass: 'turn relay pass 2026',
      }),
    )
    assert.deepEqual(out.issues.filter((i) => i.level === 'error'), [])
  }

  // Out-of-range TCP ports (matching Go isValidPortString 1..65535) and leading-zero ports MUST be rejected Fail-Closed
  for (const badPort of ['0', '0443', '65536', '99999']) {
    const badDomains = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        portalDomain: `portal.example.com:${badPort}`,
        sandboxBaseDomain: `sandbox.example.net:${badPort}`,
        upstreamHost: `app.internal.example:${badPort}`,
      }),
    )
    assert.ok(
      badDomains.issues.some((i) => i.level === 'error' && i.code === 'invalid_portal_domain'),
      `portal port :${badPort} must be rejected`,
    )
    assert.ok(
      badDomains.issues.some((i) => i.level === 'error' && i.code === 'invalid_sandbox_domain'),
      `sandbox port :${badPort} must be rejected`,
    )
    assert.ok(
      badDomains.issues.some((i) => i.level === 'error' && i.code === 'invalid_upstream_host'),
      `upstreamHost port :${badPort} must be rejected`,
    )
    const badFixed = generateConfigBundle(
      withTestSecrets('tier2-no-wildcard', {
        sandboxFixedDomain: `app.example.net:${badPort}`,
      }),
    )
    assert.ok(
      badFixed.issues.some((i) => i.level === 'error' && i.code === 'invalid_sandbox_domain'),
      `tier2_fixed sandbox port :${badPort} must be rejected`,
    )
    const badSameSite = generateConfigBundle(
      withTestSecrets('tier2-single-domain', {
        sameSiteSandboxBase: `sbx.example.com:${badPort}`,
      }),
    )
    assert.ok(
      badSameSite.issues.some((i) => i.level === 'error' && i.code === 'invalid_sandbox_domain'),
      `tier2_samesite sandbox port :${badPort} must be rejected`,
    )
  }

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

  // Tier 2 same-site Nginx still uses a single server block; Caddy wildcard notes DNS plugin & non-443 hostport.
  const sameSiteNginx = generateConfigBundle(withTestSecrets('tier2-single-domain', { tlsMode: 'nginx' }))
  assert.equal((sameSiteNginx.server.reverseProxyConfig.match(/^server \{$/gm) || []).length, 1)
  const caddyWildcard = generateConfigBundle(withTestSecrets('tier1-dual-domain', { tlsMode: 'caddy' }))
  assert.match(caddyWildcard.server.reverseProxyConfig, /xcaddy/)
  assert.match(caddyWildcard.server.reverseProxyConfig, /# header_up Host \{http\.request\.hostport\}/)

  // Non-443 Caddy deployment preserves explicit https://host:port on site labels and uncomments header_up Host {http.request.hostport}.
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

  // Explicit :443 behaves identically to default 443 (strips :443, emits commented guidance).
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

  // Mixed-port (portal :8443 + sandbox 443) and non-443/non-80 custom port (:8080) keep explicit https:// + active hostport.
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

  // Caddy v2 rejects `https://<host>:80` ("scheme and port violate convention") -> MUST fail closed.
  for (const overrides of [
    { portalDomain: 'portal.example.com:80', sandboxFixedDomain: 'app.example.net' },
    { portalDomain: 'portal.example.com', sandboxFixedDomain: 'app.example.net:80' },
  ]) {
    const caddyPort80 = generateConfigBundle(
      withTestSecrets('tier2-no-wildcard', {
        tlsMode: 'caddy',
        ...overrides,
      }),
    )
    assert.ok(
      caddyPort80.issues.some((i) => i.level === 'error' && i.code === 'caddy_https_port_80'),
      `Caddy HTTPS on port :80 must fail closed (${JSON.stringify(overrides)})`,
    )
  }
  assert.ok(MESSAGES.zh.issues.caddy_https_port_80)
  assert.ok(MESSAGES.en.issues.caddy_https_port_80)

  // Non-443 tier2_fixed and auto-derived tier2_samesite Caddy deployments preserve https://host:port and active hostport.
  const caddyFixedNon443 = generateConfigBundle(
    withTestSecrets('tier2-no-wildcard', {
      tlsMode: 'caddy',
      portalDomain: 'portal.example.com:8443',
      sandboxFixedDomain: 'app.example.net:8443',
    }),
  )
  assert.deepEqual(caddyFixedNon443.issues.filter((i) => i.level === 'error'), [])
  assert.match(caddyFixedNon443.server.reverseProxyConfig, /^https:\/\/portal\.example\.com:8443, https:\/\/app\.example\.net:8443 \{/m)
  assert.match(caddyFixedNon443.server.reverseProxyConfig, /^\s+header_up Host \{http\.request\.hostport\}$/m)

  const caddySameSiteAutoNon443 = generateConfigBundle(
    withTestSecrets('tier2-single-domain', {
      tlsMode: 'caddy',
      portalDomain: 'portal.example.com:8443',
      sameSiteSandboxBase: '',
    }),
  )
  assert.deepEqual(caddySameSiteAutoNon443.issues.filter((i) => i.level === 'error'), [])
  assert.match(caddySameSiteAutoNon443.server.reverseProxyConfig, /^https:\/\/portal\.example\.com:8443, https:\/\/\*\.sbx\.example\.com:8443 \{/m)
  assert.match(caddySameSiteAutoNon443.server.reverseProxyConfig, /^\s+header_up Host \{http\.request\.hostport\}$/m)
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
      .replace(/"\/srv\/share\/[^"\n]+"/g, JSON.stringify(shareFile))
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

  // Cross-runtime secret hygiene parity: valid UTF-8 (>= 16 bytes) & interior-space secrets accepted by
  // ConfigGenerator MUST pass real Go `-check`, while short UTF-8, U+0085 NEL, trailing-space, and
  // control-char secrets rejected by ConfigGenerator MUST fail real Go `-check` too.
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

  // 15-byte UTF-8 SIGNAL_SECRET rejected by Go signal -check
  assert.throws(
    () =>
      execFileSync(signalBin, ['-config', exServerPath, '-check'], {
        env: { PATH: process.env.PATH || '', HOME: tmpDir, SIGNAL_SECRET: '安全密钥五' },
        stdio: 'pipe',
      }),
    expectFailClosed(/SIGNAL_SECRET/),
    'signal -check must reject 15-byte UTF-8 SIGNAL_SECRET',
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
      `signal -check must reject unhygienic SIGNAL_SECRET ${JSON.stringify(badSecret)}`,
    )
    assert.throws(
      () =>
        execFileSync(agentBin, ['-config', exAgentPath, '-check'], {
          env: {
            PATH: process.env.PATH || '',
            HOME: tmpDir,
            SIGNAL_SECRET: badSecret,
            ACCESS_SECRET: TEST_SECRETS.accessSecret,
          },
          stdio: 'pipe',
        }),
      expectFailClosed(/SIGNAL_SECRET/),
      `agent -check must reject unhygienic SIGNAL_SECRET ${JSON.stringify(badSecret)}`,
    )
    assert.throws(
      () =>
        execFileSync(agentBin, ['-config', exAgentPath, '-check'], {
          env: {
            PATH: process.env.PATH || '',
            HOME: tmpDir,
            SIGNAL_SECRET: TEST_SECRETS.signalSecret,
            ACCESS_SECRET: badSecret,
          },
          stdio: 'pipe',
        }),
      expectFailClosed(/ACCESS_SECRET/),
      `agent -check must reject unhygienic ACCESS_SECRET ${JSON.stringify(badSecret)}`,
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
      `agent -check must reject unhygienic TURN_PASS ${JSON.stringify(badSecret)}`,
    )
  }
})

test('ConfigGenerator v5.0.5 (A5-02 & A5-08): SNI port reject, RFC 7065 TURN/proxyUrl parity, non-443 Nginx, systemd sudo -u p2pgw & Docker file basename', () => {
  // A5-02: SNI MUST reject :port
  const sniWithPort = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      agentTargetKind: 'https_selfsigned',
      targetUrl: 'https://192.0.2.10:8443',
      sni: 'app.internal.example:8443',
    }),
  )
  assert.ok(sniWithPort.issues.some((i) => i.level === 'error' && i.code === 'invalid_sni'))

  // A5-02: turnUrl MUST reject RFC 7065 violations (//, bad port, bad transport, leading/trailing/double dots)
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
    assert.deepEqual(res.issues.filter((i) => i.level === 'error'), [], `valid TURN ${okTurn} must pass`)
  }

  // A5-02: proxyUrl MUST reject unsupported schemes & invalid URLs
  for (const badProxy of ['ftp://127.0.0.1:21', 'not a url', 'socks4://127.0.0.1:1080']) {
    const res = generateConfigBundle(withTestSecrets('tier1-dual-domain', { proxyUrl: badProxy }))
    assert.ok(res.issues.some((i) => i.level === 'error' && i.code === 'invalid_proxy_url'), `bad proxyUrl ${badProxy} must fail`)
    assert.ok(MESSAGES.zh.issues.invalid_proxy_url)
    assert.ok(MESSAGES.en.issues.invalid_proxy_url)
  }

  // A5-02: Nginx snippet MUST honor custom non-443 listen ports
  const nginxNon443 = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'nginx',
      portalDomain: 'portal.example.com:8443',
      sandboxBaseDomain: 'sandbox.example.net:9443',
    }),
  )
  assert.deepEqual(nginxNon443.issues.filter((i) => i.level === 'error'), [])
  assert.match(nginxNon443.server.reverseProxyConfig, /listen 8443 ssl http2;/)
  assert.match(nginxNon443.server.reverseProxyConfig, /listen 9443 ssl http2;/)

  // A5-08: systemd checkCmd uses sudo -u p2pgw, and Docker -file preserves original filename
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

test('ConfigGenerator v5.1 Wave 1 (TD-GO-05): single-source config_validation_vectors.json parity with Go', () => {
  const vectorsPath = path.join(repoRoot, 'test', 'fixtures', 'config_validation_vectors.json')
  const vec = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'))

  // 1. node_id parity (empty/whitespace falls back to default 'my-app' in UI, so test non-empty invalid vectors via generateConfigBundle)
  for (const okId of vec.node_id.valid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { nodeId: okId }))
    assert.equal(
      out.issues.some((i) => i.level === 'error' && i.code === 'invalid_node_id'),
      false,
      `node_id.valid ${JSON.stringify(okId)} must not emit invalid_node_id`,
    )
  }
  for (const badId of vec.node_id.invalid) {
    if (badId.trim() === '') continue
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { nodeId: badId }))
    assert.ok(
      out.issues.some((i) => i.level === 'error' && i.code === 'invalid_node_id'),
      `node_id.invalid ${JSON.stringify(badId)} must emit invalid_node_id`,
    )
  }

  // 2. secret (bearer >=16B & access) parity
  for (const okSig of vec.secret.bearer_valid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { signalSecret: okSig }))
    assert.equal(
      out.issues.some((i) => i.level === 'error' && i.code.includes('signal_secret')),
      false,
      `secret.bearer_valid ${JSON.stringify(okSig)} must pass`,
    )
  }
  for (const badSig of vec.secret.bearer_invalid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { signalSecret: badSig }))
    assert.ok(
      out.issues.some((i) => i.level === 'error' && i.code.includes('signal_secret')),
      `secret.bearer_invalid ${JSON.stringify(badSig)} must fail`,
    )
  }
  for (const okAcc of vec.secret.access_valid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { accessSecret: okAcc }))
    assert.equal(
      out.issues.some((i) => i.level === 'error' && i.code.includes('access_secret')),
      false,
      `secret.access_valid ${JSON.stringify(okAcc)} must pass`,
    )
  }
  for (const badAcc of vec.secret.access_invalid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { accessSecret: badAcc }))
    assert.ok(
      out.issues.some((i) => i.level === 'error' && i.code.includes('access_secret')),
      `secret.access_invalid ${JSON.stringify(badAcc)} must fail`,
    )
  }

  // 3. turn_url parity
  for (const okTurn of vec.turn_url.valid) {
    const out = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        enableTurn: true,
        turnUrl: okTurn,
        turnUser: 'relay-user',
        turnPass: 'turn-secret-123456',
      }),
    )
    assert.equal(
      out.issues.some((i) => i.level === 'error' && i.code === 'invalid_turn_url'),
      false,
      `turn_url.valid ${JSON.stringify(okTurn)} must pass`,
    )
  }
  for (const badTurn of vec.turn_url.invalid) {
    const out = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        enableTurn: true,
        turnUrl: badTurn,
        turnUser: 'relay-user',
        turnPass: 'turn-secret-123456',
      }),
    )
    assert.ok(
      out.issues.some((i) => i.level === 'error' && i.code === 'invalid_turn_url'),
      `turn_url.invalid ${JSON.stringify(badTurn)} must fail`,
    )
  }

  // 4. proxy_url parity
  for (const okProxy of vec.proxy_url.valid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { proxyUrl: okProxy }))
    assert.equal(
      out.issues.some((i) => i.level === 'error' && i.code === 'invalid_proxy_url'),
      false,
      `proxy_url.valid ${JSON.stringify(okProxy)} must pass`,
    )
  }
  for (const badProxy of vec.proxy_url.invalid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { proxyUrl: badProxy }))
    assert.ok(
      out.issues.some((i) => i.level === 'error' && i.code === 'invalid_proxy_url'),
      `proxy_url.invalid ${JSON.stringify(badProxy)} must fail`,
    )
  }

  // 5. upstream_host parity
  for (const okHost of vec.upstream_host.valid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { upstreamHost: okHost }))
    assert.equal(
      out.issues.some((i) => i.level === 'error' && i.code === 'invalid_upstream_host'),
      false,
      `upstream_host.valid ${JSON.stringify(okHost)} must pass`,
    )
  }
  for (const badHost of vec.upstream_host.invalid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { upstreamHost: badHost }))
    assert.ok(
      out.issues.some((i) => i.level === 'error' && i.code === 'invalid_upstream_host'),
      `upstream_host.invalid ${JSON.stringify(badHost)} must fail`,
    )
  }

  // 6. Fail-Closed CLI contradiction parity with Wave 1 Go `-check`:
  //    (a) https_selfsigned mode with plaintext http:// target MUST emit error & never write insecure_target: true on http://
  const badSelfSigned = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      agentTargetKind: 'https_selfsigned',
      targetUrl: 'http://192.0.2.10:8080',
    }),
  )
  assert.ok(
    badSelfSigned.issues.some((i) => i.level === 'error' && i.code === 'selfsigned_requires_https_target'),
    'https_selfsigned with http:// targetUrl must emit selfsigned_requires_https_target error',
  )
  assert.doesNotMatch(badSelfSigned.agent.yaml, /insecure_target:\s*true/)

  //    (b) tier2_samesite mode with distinct registrable root domain MUST emit error (Go rejects -allow-same-site-sandbox cross-site)
  const badSameSite = generateConfigBundle(
    withTestSecrets('tier2-single-domain', {
      portalDomain: 'portal.example.com',
      sameSiteSandboxBase: 'sandbox.example.net',
    }),
  )
  assert.ok(
    badSameSite.issues.some((i) => i.level === 'error' && i.code === 'tier2_samesite_diff_root_domain'),
    'tier2_samesite with cross-site sandbox base must emit tier2_samesite_diff_root_domain error',
  )
})

function parseGeneratedCli(cliStr) {
  // Collapse backslash-newline continuations generated by buildCliCommand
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
        if (ch === "'") {
          inSingle = false
        } else {
          cur += ch
        }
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
        if (ch === '=' && eqAt < 0 && !sawQuote) {
          eqAt = cur.length
        }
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
  const binary = tokens[idx]?.value || ''
  const args = tokens.slice(idx + 1).map((t) => t.value)
  return { binary, env, args }
}

test('ConfigGenerator decoupling: ROLE_PRESETS, scope isolation, and isLocal non-leakage', () => {
  // 1. All 6 ROLE_PRESETS exist and produce zero validation errors when valid secrets are supplied
  assert.deepEqual(Object.keys(ROLE_PRESETS), [
    'signal-tier1',
    'signal-tier2-samesite',
    'signal-multi-node',
    'agent-web-app',
    'agent-reverse-proxy',
    'agent-file-share',
  ])
  for (const key of Object.keys(ROLE_PRESETS)) {
    const out = generateConfigBundle({
      ...createDefaultInput(key),
      ...TEST_SECRETS,
    })
    assert.deepEqual(
      out.issues.filter((i) => i.level === 'error'),
      [],
      `ROLE_PRESETS["${key}"] unexpectedly emitted errors`,
    )
    assert.equal(out.meta.scope, ROLE_PRESETS[key].scope)
    assert.equal(out.meta.isLocal, false)
  }

  // 2. scope='signal' ignores invalid hidden Agent fields & never leaks mode='local'
  const sigIsolated = generateConfigBundle(
    withTestSecrets('local-try', {
      scope: 'signal',
      mode: 'local',
      signalAuthMode: 'node_secrets',
      nodeId: 'sbx-invalid!!',
      accessSecret: ' bad-access\x07 ',
      targetUrl: 'ftp://invalid-target',
      enableTurn: true,
      turnUrl: 'http://bad-turn',
      turnUser: '',
      turnPass: ' bad\x07 ',
      maxStreams: '0',
      stunServers: 'stun://bad',
      upstreamHost: 'bad host',
      sni: 'bad:8443',
      proxyUrl: 'ftp://bad',
    }),
  )
  assert.deepEqual(sigIsolated.issues.filter((i) => i.level === 'error'), [])
  assert.equal(sigIsolated.meta.isLocal, false)
  assert.doesNotMatch(sigIsolated.server.yaml, /\bdev:\s*true/)
  assert.match(sigIsolated.server.yaml, /portal_origin:/)
  // P1-5 & P1-2: scope='signal' node-secrets.yaml uses YAML-quoted fixed example node `"my-app"`, NEVER hidden invalid nodeId
  assert.match(sigIsolated.server.nodeSecretsYaml, /^"my-app": "/m)
  assert.doesNotMatch(sigIsolated.server.nodeSecretsYaml, /sbx-invalid/)

  // 3. scope='agent' ignores invalid hidden Server fields & never leaks mode='local'
  const agentIsolated = generateConfigBundle(
    withTestSecrets('local-try', {
      scope: 'agent',
      mode: 'local',
      agentPortalUrl: 'https://portal.example.com',
      portalDomain: '127.0.0.1',
      sandboxBaseDomain: 'bad host name',
      tlsMode: 'caddy',
      maxIpConns: '0',
      maxIpMsgs: '-5',
      nodeSecretsFile: '/bad/trailing/slash/',
      serverLogLevel: 'invalid',
      serverLogFormat: 'xml',
    }),
  )
  assert.deepEqual(agentIsolated.issues.filter((i) => i.level === 'error'), [])
  assert.equal(agentIsolated.meta.isLocal, false)
  assert.match(agentIsolated.agent.yaml, /identity_key: "\/var\/lib\/webrtc-gateway\/my-app\.ed25519\.key"/)
  assert.match(agentIsolated.agent.yaml, /portal_url: "https:\/\/portal\.example\.com"/)
  assert.deepEqual(agentIsolated.dnsRecords, [])

  // 4. scope='both' ignores leftover invalid agentPortalUrl/agentSignalUrlOverride and agentSignalAuthMode='anonymous'
  const bothIgnoresAgentOnly = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      scope: 'both',
      agentPortalUrl: 'javascript:alert(1)',
      agentSignalUrlOverride: 'ftp://invalid.example.com',
      agentSignalAuthMode: 'anonymous',
    }),
  )
  assert.deepEqual(bothIgnoresAgentOnly.issues.filter((i) => i.level === 'error'), [])
  assert.equal(bothIgnoresAgentOnly.meta.agentSignalAuthMode, 'secret')

  const bothEnforcesSignalSecret = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      scope: 'both',
      signalSecret: '',
      agentSignalAuthMode: 'anonymous',
    }),
  )
  assert.ok(
    bothEnforcesSignalSecret.issues.some((i) => i.level === 'error' && i.code === 'empty_signal_secret' && i.opsOnly === true),
    'scope=both must ignore agentSignalAuthMode=anonymous and fail closed on empty SIGNAL_SECRET',
  )

  // 5. scope='both' + mode='local' locks signalAuthMode='shared_secret' and ignores allowForceRekey
  const localLocksAuth = generateConfigBundle(
    withTestSecrets('local-try', {
      signalAuthMode: 'node_secrets',
      allowForceRekey: true,
    }),
  )
  assert.deepEqual(localLocksAuth.issues.filter((i) => i.level === 'error'), [])
  assert.equal(localLocksAuth.meta.isLocal, true)
  assert.equal(localLocksAuth.meta.signalAuthMode, 'shared_secret')
  assert.doesNotMatch(localLocksAuth.server.yaml, /node_secrets_file:/)
  assert.doesNotMatch(localLocksAuth.server.yaml, /allow_force_rekey:/)
})

test('ConfigGenerator decoupling: Go vector parity (portal_url), loopback/ws Fail-Closed, ints, STUN, handoff URL, redaction & Docker/systemd', () => {
  const vectorsPath = path.join(repoRoot, 'test', 'fixtures', 'config_validation_vectors.json')
  const vec = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'))

  // 1. portal_url golden vector parity (Go cmd/agent/config.go:validatePortalURL)
  for (const okPortal of vec.portal_url.valid) {
    assert.equal(parsePortalUrlStrict(okPortal).valid, true, `portal_url.valid ${JSON.stringify(okPortal)} must pass`)
    const out = generateConfigBundle(
      withTestSecrets('agent-web-app', { agentPortalUrl: okPortal }),
    )
    assert.equal(
      out.issues.some((i) => i.level === 'error' && i.code === 'invalid_agent_portal_url'),
      false,
      `scope=agent portal_url.valid ${JSON.stringify(okPortal)} must pass`,
    )
    // Trailing slash normalized away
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
    assert.equal(parsePortalUrlStrict(badPortal).valid, false, `portal_url.invalid ${JSON.stringify(badPortal)} must fail`)
    const out = generateConfigBundle(
      withTestSecrets('agent-web-app', { agentPortalUrl: badPortal }),
    )
    assert.ok(
      out.issues.some((i) => i.level === 'error' && i.code === 'invalid_agent_portal_url'),
      `scope=agent portal_url.invalid ${JSON.stringify(badPortal)} must emit invalid_agent_portal_url`,
    )
  }

  // 2. Exact loopback parity & Fail-Closed plaintext ws:// with SIGNAL_SECRET (derived & overridden)
  for (const okLoop of ['localhost', '127.0.0.1', '127.10.20.30', '::1', '[::1]', '0:0:0:0:0:0:0:1']) {
    assert.equal(isExactLoopbackHost(okLoop), true, `${okLoop} must be loopback`)
  }
  for (const notLoop of ['sub.localhost', '0.0.0.0', '::', '::ffff:127.0.0.1', '192.0.2.1', 'portal.example.com', '']) {
    assert.equal(isExactLoopbackHost(notLoop), false, `${notLoop} must NOT be loopback`)
  }

  // Plaintext non-loopback derived from http:// agentPortalUrl MUST fail closed (non-opsOnly because agentPortalUrl is in simple view)
  const httpNonLoopPortal = generateConfigBundle(
    withTestSecrets('agent-web-app', { agentPortalUrl: 'http://portal.example.com' }),
  )
  const derivedInsecure = httpNonLoopPortal.issues.find(
    (i) => i.level === 'error' && i.code === 'insecure_signal_url_with_secret',
  )
  assert.ok(derivedInsecure, 'http://portal.example.com with SIGNAL_SECRET must emit insecure_signal_url_with_secret')
  assert.equal(Boolean(derivedInsecure.opsOnly), false)

  // Plaintext non-loopback via agentSignalUrlOverride MUST fail closed with opsOnly: true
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

  // Loopback http:// portal URLs MUST pass with SIGNAL_SECRET
  for (const okLoopPortal of ['http://127.0.0.1:8888', 'http://[::1]:8888', 'http://localhost:8888']) {
    const res = generateConfigBundle(
      withTestSecrets('agent-web-app', { agentPortalUrl: okLoopPortal }),
    )
    assert.deepEqual(res.issues.filter((i) => i.level === 'error'), [], `${okLoopPortal} must pass`)
  }

  // Custom non-/ws path in agentSignalUrlOverride normalizes to /ws and emits warning
  const customSigPath = generateConfigBundle(
    withTestSecrets('agent-web-app', {
      agentPortalUrl: 'https://portal.example.com',
      agentSignalUrlOverride: 'https://sig.example.com/custom/prefix',
    }),
  )
  assert.deepEqual(customSigPath.issues.filter((i) => i.level === 'error'), [])
  assert.equal(customSigPath.meta.signalUrl, 'wss://sig.example.com/ws')
  assert.ok(
    customSigPath.issues.some((i) => i.level === 'warning' && i.code === 'signal_url_custom_path_ignored' && i.opsOnly),
  )
  assert.equal(parseSignalUrlOverrideStrict('wss://sig.example.com/ws').customPathIgnored, false)
  assert.equal(parseSignalUrlOverrideStrict('ftp://sig.example.com/ws').valid, false)

  // Plaintext http:// agentPortalUrl paired with secure wss:// override OR anonymous auth mode MUST NOT emit insecure_signal_url_with_secret
  const httpPortalWithWssOverride = generateConfigBundle(
    withTestSecrets('agent-web-app', {
      agentPortalUrl: 'http://portal.example.com',
      agentSignalUrlOverride: 'wss://sig.example.com/ws',
    }),
  )
  assert.deepEqual(httpPortalWithWssOverride.issues.filter((i) => i.level === 'error'), [])
  assert.equal(httpPortalWithWssOverride.meta.portalOrigin, 'http://portal.example.com')
  assert.equal(httpPortalWithWssOverride.meta.signalUrl, 'wss://sig.example.com/ws')

  const httpPortalWithAnon = generateConfigBundle(
    withTestSecrets('agent-web-app', {
      agentPortalUrl: 'http://portal.example.com',
      agentSignalAuthMode: 'anonymous',
      signalSecret: '',
    }),
  )
  assert.deepEqual(httpPortalWithAnon.issues.filter((i) => i.level === 'error'), [])
  assert.equal(httpPortalWithAnon.meta.signalUrl, 'ws://portal.example.com/ws')
  assert.ok(
    httpPortalWithAnon.issues.some(
      (i) => i.level === 'warning' && i.code === 'agent_anonymous_signal_notice' && i.opsOnly === true,
    ),
    'anonymous agent mode must emit opsOnly agent_anonymous_signal_notice warning',
  )

  // Invalid agentSignalUrlOverride, server log level/format, and agent log level/format MUST fail closed with opsOnly: true
  const badSignalOverride = generateConfigBundle(
    withTestSecrets('agent-web-app', {
      agentSignalUrlOverride: 'ftp://sig.example.com/ws',
      agentLogLevel: 'verbose',
      agentLogFormat: 'yaml',
    }),
  )
  for (const code of ['invalid_signal_url', 'invalid_agent_log_level', 'invalid_agent_log_format']) {
    const found = badSignalOverride.issues.find((i) => i.level === 'error' && i.code === code)
    assert.ok(found, `expected ${code}`)
    assert.equal(found.opsOnly, true, `${code} must be flagged opsOnly: true`)
  }

  const badServerLogOpts = generateConfigBundle(
    withTestSecrets('signal-tier1', {
      serverLogLevel: 'trace',
      serverLogFormat: 'xml',
    }),
  )
  for (const code of ['invalid_server_log_level', 'invalid_server_log_format']) {
    const found = badServerLogOpts.issues.find((i) => i.level === 'error' && i.code === code)
    assert.ok(found, `expected ${code}`)
    assert.equal(found.opsOnly, true, `${code} must be flagged opsOnly: true`)
  }

  // 3. parseOptionalIntInRange strict rejection of 0, negatives, scientific, hex, floats, out-of-range
  for (const emptyVal of [undefined, null, '', '   ']) {
    const r = parseOptionalIntInRange(emptyVal, 1, 10000)
    assert.deepEqual(r, { empty: true, valid: true, value: undefined })
  }
  for (const badInt of [0, '0', -1, '-1', '1e2', '0x10', '64.0', '10001', Number.NaN, 'abc']) {
    const r = parseOptionalIntInRange(badInt, 1, 10000)
    assert.equal(r.valid, false, `parseOptionalIntInRange(${JSON.stringify(badInt)}) must fail`)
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
    assert.ok(found, `expected ${code}`)
    assert.equal(found.opsOnly, true, `${code} must be flagged opsOnly: true`)
  }

  // STUN direct checks
  assert.equal(isValidStunServers(''), true)
  assert.equal(isValidStunServers('none'), true)
  assert.equal(isValidStunServers('OFF'), true)
  assert.equal(isValidStunServers('stun:stun.cloudflare.com:3478,stuns:[2001:db8::1]:5349'), true)
  for (const badStun of ['stun://host:3478', 'http://host:3478', 'stun:host:0', 'stun:host:03478', 'stun:host:70000', ' , , ', 'stun:host\r\n']) {
    assert.equal(isValidStunServers(badStun), false, `bad STUN ${JSON.stringify(badStun)} must fail`)
  }

  // 4. localPort=9090 + enableMetrics avoids port conflict by switching to 127.0.0.1:9092
  const local9090 = generateConfigBundle(
    withTestSecrets('local-try', { localPort: '9090', enableMetrics: true }),
  )
  assert.deepEqual(local9090.issues.filter((i) => i.level === 'error'), [])
  assert.match(local9090.server.yaml, /addr: "127\.0\.0\.1:9090"/)
  assert.match(local9090.server.yaml, /metrics_addr: "127\.0\.0\.1:9092"/)
  assert.match(local9090.server.cli, /-metrics-addr 127\.0\.0\.1:9092/)

  // Docker metrics bindings (Server Docker + Agent Docker Desktop bridge vs host mode)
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
  assert.match(dockerMetrics.server.cli, /-metrics-addr 127\.0\.0\.1:9090/)
  assert.match(dockerMetrics.agent.yaml, /metrics_addr: "0\.0\.0\.0:9091"/)
  assert.match(dockerMetrics.agent.dockerCompose, /"127\.0\.0\.1:9091:9091"/)

  const dockerHostNetMetrics = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      agentRuntime: 'docker',
      dockerDesktopHost: false,
      enableMetrics: true,
    }),
  )
  assert.match(dockerHostNetMetrics.agent.yaml, /metrics_addr: "127\.0\.0\.1:9091"/)
  assert.doesNotMatch(dockerHostNetMetrics.agent.dockerCompose, /ports:/)

  // 5. buildAgentHandoffUrl & parseGeneratorQueryParams Fail-Closed & secret-free invariants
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
  // P2-3: Reject embedded userinfo / raw `@` / trailing `:` / backslashes in pageBaseUrl Fail-Closed, while allowing `@` in path/query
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
    assert.equal(
      buildAgentHandoffUrl({ pageBaseUrl: badBase, portalOrigin: 'https://portal.example.com' }),
      '',
      `pageBaseUrl with userinfo/malformed authority ${JSON.stringify(badBase)} must be rejected`,
    )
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

  const badPortalSig = generateConfigBundle(
    withTestSecrets('signal-tier1', { portalDomain: 'bad host name' }),
  )
  assert.equal(badPortalSig.meta.agentHandoffUrl, '')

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

  const badQ = parseGeneratorQueryParams(
    '?preset=toString&scope=admin&profile=root&portal=javascript:alert(1)&signal=ftp://bad.example',
  )
  assert.deepEqual(badQ, {
    preset: undefined,
    scope: undefined,
    profile: undefined,
    portal: undefined,
    signal: undefined,
  })

  // 6. agentTemplate redaction & zero leakage of accessSecret / turnPass
  const secretFixtures = {
    signalSecret: 'SIG-UNIQUE-SECRET-0123456789abcdef',
    accessSecret: 'ACC-UNIQUE-SECRET-0123456789abcdef',
    enableTurn: true,
    turnPass: 'TURN-UNIQUE-PASS-0123456789abcdef',
  }
  const tplMaskedOut = generateConfigBundle({
    ...createDefaultInput('signal-tier1'),
    ...secretFixtures,
    maskTemplateSecrets: true,
  })
  assert.equal(tplMaskedOut.agentTemplate.masked, true)
  for (const field of ['yaml', 'env', 'dockerCompose', 'cli', 'handoffUrl']) {
    assert.doesNotMatch(tplMaskedOut.agentTemplate[field], /SIG-UNIQUE-SECRET/)
    assert.doesNotMatch(tplMaskedOut.agentTemplate[field], /ACC-UNIQUE-SECRET/)
    assert.doesNotMatch(tplMaskedOut.agentTemplate[field], /TURN-UNIQUE-PASS/)
  }

  const tplUnmaskedShared = generateConfigBundle({
    ...createDefaultInput('signal-tier1'),
    ...secretFixtures,
    maskTemplateSecrets: false,
  })
  assert.equal(tplUnmaskedShared.agentTemplate.masked, false)
  assert.match(tplUnmaskedShared.agentTemplate.env, /SIG-UNIQUE-SECRET/)
  assert.doesNotMatch(tplUnmaskedShared.agentTemplate.env, /ACC-UNIQUE-SECRET/)
  assert.doesNotMatch(tplUnmaskedShared.agentTemplate.env, /TURN-UNIQUE-PASS/)
  assert.doesNotMatch(tplUnmaskedShared.agentTemplate.cli, /ACC-UNIQUE-SECRET/)
  assert.doesNotMatch(tplUnmaskedShared.agentTemplate.cli, /TURN-UNIQUE-PASS/)
  assert.doesNotMatch(tplUnmaskedShared.agentTemplate.handoffUrl, /SIG-UNIQUE-SECRET/)

  // node_secrets mode FORCES template masking even if maskTemplateSecrets: false
  const tplNodeSecrets = generateConfigBundle({
    ...createDefaultInput('signal-multi-node'),
    ...secretFixtures,
    maskTemplateSecrets: false,
  })
  assert.equal(tplNodeSecrets.agentTemplate.masked, true)
  for (const field of ['yaml', 'env', 'dockerCompose', 'cli', 'handoffUrl']) {
    assert.doesNotMatch(tplNodeSecrets.agentTemplate[field], /SIG-UNIQUE-SECRET/)
    assert.doesNotMatch(tplNodeSecrets.agentTemplate[field], /ACC-UNIQUE-SECRET/)
    assert.doesNotMatch(tplNodeSecrets.agentTemplate[field], /TURN-UNIQUE-PASS/)
  }

  // 7. Docker node_secrets, empty .env omission, systemd exact chmod, shareLinkCmd sudo, allow_force_rekey warning, static flag gating
  const dockerNodeSecrets = generateConfigBundle({
    ...createDefaultInput('signal-multi-node'),
    ...TEST_SECRETS,
    serverRuntime: 'docker',
  })
  assert.equal(dockerNodeSecrets.meta.hasServerEnv, false)
  assert.equal(dockerNodeSecrets.server.env, '')
  assert.doesNotMatch(dockerNodeSecrets.server.dockerCompose, /env_file:/)
  assert.match(dockerNodeSecrets.server.dockerCompose, /\.\/node-secrets\.yaml:\/etc\/webrtc-gateway\/node-secrets\.yaml:ro/)
  assert.match(dockerNodeSecrets.server.dockerStartCmd, /sudo chown 10001:10001 \.\/node-secrets\.yaml/)
  assert.match(dockerNodeSecrets.server.dockerStartCmd, /sudo chmod 0600 \.\/node-secrets\.yaml/)
  assert.doesNotMatch(dockerNodeSecrets.server.dockerStartCmd, /chmod 600 \.env/)

  const systemdNodeSecrets = generateConfigBundle({
    ...createDefaultInput('signal-multi-node'),
    ...TEST_SECRETS,
    serverRuntime: 'systemd',
  })
  assert.doesNotMatch(systemdNodeSecrets.server.systemd, /SIGNAL_SECRET_FILE/)
  assert.doesNotMatch(systemdNodeSecrets.server.checkCmd, /SIGNAL_SECRET_FILE/)
  assert.match(systemdNodeSecrets.server.secretSetup, /chown p2pgw:p2pgw \/etc\/webrtc-gateway\/node-secrets\.yaml/)
  assert.match(
    systemdNodeSecrets.server.secretSetup,
    /\(umask 077 && cat <<'EOF' > \/etc\/webrtc-gateway\/node-secrets\.yaml\n[\s\S]*\nEOF\n\)/,
  )
  assert.doesNotMatch(systemdNodeSecrets.server.secretSetup, /mkdir -p/)
  assert.doesNotMatch(systemdNodeSecrets.server.secretSetup, /install -d -m 0755/)

  // P2-1: Custom nodeSecretsFile parent directory outside /etc/webrtc-gateway MUST guard with `[ -d ... ] || install -d -m 0755`
  // (never `mkdir -p` under `umask 077` and never clobbering existing dirs), pre-create 0600 before writing, and write under `umask 077`.
  const systemdCustomNodeSecrets = generateConfigBundle({
    ...createDefaultInput('signal-multi-node'),
    ...TEST_SECRETS,
    serverRuntime: 'systemd',
    nodeSecretsFile: '/opt/p2pgw/secrets/node-secrets.yaml',
  })
  assert.deepEqual(systemdCustomNodeSecrets.issues.filter((i) => i.level === 'error'), [])
  assert.doesNotMatch(systemdCustomNodeSecrets.server.secretSetup, /mkdir -p/)
  assert.match(
    systemdCustomNodeSecrets.server.secretSetup,
    /\[ -d \/opt\/p2pgw\/secrets \] \|\| \(umask 022 && install -d -m 0755 \/opt\/p2pgw\/secrets\)\n/,
  )
  assert.match(
    systemdCustomNodeSecrets.server.secretSetup,
    /install -m 0600 \/dev\/null \/opt\/p2pgw\/secrets\/node-secrets\.yaml\n/,
  )
  assert.match(
    systemdCustomNodeSecrets.server.secretSetup,
    /\(umask 077 && cat <<'EOF' > \/opt\/p2pgw\/secrets\/node-secrets\.yaml\n[\s\S]*\nEOF\n\)/,
  )
  // Redundant slashes / `.` / protected system dirs MUST NOT emit `install -d -m 0755` (which would downgrade 0700 or strip 1777 sticky bit)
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
    assert.deepEqual(protRes.issues.filter((i) => i.level === 'error'), [], `${protectedPath} must be accepted`)
    assert.doesNotMatch(
      protRes.server.secretSetup,
      /install -d -m 0755/,
      `${protectedPath} must NOT emit install -d -m 0755 on protected/system directory`,
    )
  }
  // Valid dotfile leaf in systemd and cli MUST pass
  assert.deepEqual(
    generateConfigBundle({
      ...createDefaultInput('signal-multi-node'),
      ...TEST_SECRETS,
      serverRuntime: 'systemd',
      nodeSecretsFile: '/etc/webrtc-gateway/.node-secrets.yaml',
    }).issues.filter((i) => i.level === 'error'),
    [],
  )

  // P2-1: nodeSecretsFile MUST reject relative paths on systemd (while allowing relative paths on cli),
  // and reject dot leaf segments (`.` / `..`), trailing slashes, empty/whitespace, and control chars across both systemd and cli.
  for (const relPath of ['node-secrets.yaml', './node-secrets.yaml', 'secrets/node-secrets.yaml', './.node-secrets.yaml']) {
    const sysdRel = generateConfigBundle({
      ...createDefaultInput('signal-multi-node'),
      ...TEST_SECRETS,
      serverRuntime: 'systemd',
      nodeSecretsFile: relPath,
    })
    const sysdErr = sysdRel.issues.find((i) => i.level === 'error' && i.code === 'invalid_node_secrets_file')
    assert.ok(sysdErr, `systemd relative nodeSecretsFile ${JSON.stringify(relPath)} must fail closed`)
    assert.equal(sysdErr.opsOnly, true)

    const cliRel = generateConfigBundle({
      ...createDefaultInput('signal-multi-node'),
      ...TEST_SECRETS,
      serverRuntime: 'cli',
      nodeSecretsFile: relPath,
    })
    assert.deepEqual(
      cliRel.issues.filter((i) => i.level === 'error'),
      [],
      `cli relative nodeSecretsFile ${JSON.stringify(relPath)} must be allowed`,
    )
  }
  for (const badPath of [
    '',
    '   ',
    '/etc/webrtc-gateway/',
    'secrets\\',
    '.',
    '..',
    '/etc/.',
    '/etc/..',
    './.',
    './..',
    'dir/.',
    'dir/..',
    '\\.',
    '\\..',
    '/etc/webrtc-gateway/node-secrets.yaml\n',
  ]) {
    for (const rt of ['systemd', 'cli']) {
      const badRes = generateConfigBundle({
        ...createDefaultInput('signal-multi-node'),
        ...TEST_SECRETS,
        serverRuntime: rt,
        nodeSecretsFile: badPath,
      })
      const found = badRes.issues.find((i) => i.level === 'error' && i.code === 'invalid_node_secrets_file')
      assert.ok(found, `${rt} invalid nodeSecretsFile ${JSON.stringify(badPath)} must emit invalid_node_secrets_file`)
      assert.equal(found.opsOnly, true)
    }
  }

  // scope='both' + node_secrets links VALID nodeId (YAML-quoted to prevent YAML 1.2 null/bool coercion),
  // and falls back to safe `"my-app"` when nodeId is invalid
  const bothNodeSecValid = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      signalAuthMode: 'node_secrets',
      nodeId: 'custom-app',
    }),
  )
  assert.deepEqual(bothNodeSecValid.issues.filter((i) => i.level === 'error'), [])
  assert.match(bothNodeSecValid.server.nodeSecretsYaml, /^"custom-app": "/m)

  const bothNodeSecNull = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      signalAuthMode: 'node_secrets',
      nodeId: 'null',
    }),
  )
  assert.deepEqual(bothNodeSecNull.issues.filter((i) => i.level === 'error'), [])
  assert.match(bothNodeSecNull.server.nodeSecretsYaml, /^"null": "/m)

  for (const badNodeId of ['sbx-bad', 'bad: node']) {
    const bothNodeSecInvalid = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        signalAuthMode: 'node_secrets',
        nodeId: badNodeId,
      }),
    )
    assert.ok(bothNodeSecInvalid.issues.some((i) => i.level === 'error' && i.code === 'invalid_node_id'))
    assert.match(bothNodeSecInvalid.server.nodeSecretsYaml, /^"my-app": "/m)
    assert.doesNotMatch(bothNodeSecInvalid.server.nodeSecretsYaml, /sbx-bad|bad: node/)
  }

  // Public domain validation parity with Go pkg/signaling/origin.go:
  // reject IPv4 literals and reserved sbx-* DNS labels in portal & sandbox domains, and suppress handoff URL.
  for (const badDomain of ['192.0.2.1', '192.0.2.1:8443', '127.0.0.1', 'sbx-portal.example.com', 'a.sbx-sub.example.com']) {
    const badPortal = generateConfigBundle(withTestSecrets('signal-tier1', { portalDomain: badDomain }))
    assert.ok(
      badPortal.issues.some((i) => i.level === 'error' && i.code === 'invalid_portal_domain'),
      `portalDomain ${badDomain} must emit invalid_portal_domain`,
    )
    assert.equal(badPortal.meta.agentHandoffUrl, '', `invalid portalDomain ${badDomain} must clear agentHandoffUrl`)

    const badSbxWildcard = generateConfigBundle(withTestSecrets('signal-tier1', { sandboxBaseDomain: badDomain }))
    assert.ok(
      badSbxWildcard.issues.some((i) => i.level === 'error' && i.code === 'invalid_sandbox_domain'),
      `sandboxBaseDomain ${badDomain} must emit invalid_sandbox_domain`,
    )

    const badSbxFixed = generateConfigBundle(
      withTestSecrets('tier2-no-wildcard', { sandboxFixedDomain: badDomain }),
    )
    assert.ok(
      badSbxFixed.issues.some((i) => i.level === 'error' && i.code === 'invalid_sandbox_domain'),
      `sandboxFixedDomain ${badDomain} must emit invalid_sandbox_domain`,
    )

    const badSbxSameSite = generateConfigBundle(
      withTestSecrets('signal-tier2-samesite', { sameSiteSandboxBase: badDomain }),
    )
    assert.ok(
      badSbxSameSite.issues.some((i) => i.level === 'error' && i.code === 'invalid_sandbox_domain'),
      `sameSiteSandboxBase ${badDomain} must emit invalid_sandbox_domain`,
    )
  }

  // Docker Compose .env escaping MUST prevent `$VAR` / `${VAR}` interpolation
  const envDollarSingle = generateConfigBundle(
    withTestSecrets('agent-web-app', {
      signalSecret: 'secret with $HOME and ${USER} #tag',
      accessSecret: 'pass with $TOKEN #1234',
    }),
  )
  assert.deepEqual(envDollarSingle.issues.filter((i) => i.level === 'error'), [])
  assert.match(envDollarSingle.agent.env, /^SIGNAL_SECRET='secret with \$HOME and \$\{USER\} #tag'$/m)
  assert.match(envDollarSingle.agent.env, /^ACCESS_SECRET='pass with \$TOKEN #1234'$/m)

  const envDollarWithQuote = generateConfigBundle(
    withTestSecrets('agent-web-app', {
      signalSecret: "secret's $HOME \"quoted\" #tag",
    }),
  )
  assert.deepEqual(envDollarWithQuote.issues.filter((i) => i.level === 'error'), [])
  assert.match(envDollarWithQuote.agent.env, /^SIGNAL_SECRET="secret's \\\$HOME \\"quoted\\" #tag"$/m)

  // P1-1: Docker Compose `.env` escaping MUST double-quote secrets containing `\` (trailing `\`, `\\`, `\\\`, `\$`, quotes, UTF-8)
  // across `server.env`, `agent.env`, and unmasked `agentTemplate.env`.
  const backslashEnvCases = [
    { raw: 'secret0123456789\\', encoded: '"secret0123456789\\\\"' },
    { raw: 'secret0123456789\\\\', encoded: '"secret0123456789\\\\\\\\"' },
    { raw: 'secret0123456789\\\\\\', encoded: '"secret0123456789\\\\\\\\\\\\"' },
    { raw: 'secret\\$HOME-012345', encoded: '"secret\\\\\\$HOME-012345"' },
    { raw: "安全密钥'\\$HOME\\", encoded: '"安全密钥\'\\\\\\$HOME\\\\"' },
  ]
  for (const { raw, encoded } of backslashEnvCases) {
    const bsBoth = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        signalSecret: raw,
        accessSecret: raw,
        enableTurn: true,
        turnPass: raw,
      }),
    )
    assert.deepEqual(bsBoth.issues.filter((i) => i.level === 'error'), [], `backslash secret ${JSON.stringify(raw)} must be valid`)
    assert.equal(bsBoth.server.env, `SIGNAL_SECRET=${encoded}\n`, `server.env mismatch for ${JSON.stringify(raw)}`)
    assert.ok(bsBoth.agent.env.includes(`SIGNAL_SECRET=${encoded}\n`), `agent.env SIGNAL_SECRET mismatch for ${JSON.stringify(raw)}`)
    assert.ok(bsBoth.agent.env.includes(`ACCESS_SECRET=${encoded}\n`), `agent.env ACCESS_SECRET mismatch for ${JSON.stringify(raw)}`)
    assert.ok(bsBoth.agent.env.includes(`TURN_PASS=${encoded}\n`), `agent.env TURN_PASS mismatch for ${JSON.stringify(raw)}`)

    const bsTpl = generateConfigBundle(
      withTestSecrets('signal-tier1', {
        signalSecret: raw,
        maskTemplateSecrets: false,
      }),
    )
    assert.ok(
      bsTpl.agentTemplate.env.startsWith(`SIGNAL_SECRET=${encoded}\n`),
      `unmasked agentTemplate.env mismatch for ${JSON.stringify(raw)}`,
    )
  }

  // parseGeneratedCli helper MUST handle `\'` escapes outside single quotes (e.g. shQuote output containing `'` + spaces + `\`)
  const trickySecret = "a' b\\c $HOME 'd'"
  const parsedTrickyCli = parseGeneratedCli(
    `SIGNAL_SECRET=${shQuote(trickySecret)} \\\n./signal \\\n  -addr 127.0.0.1:8888 \\\n  -portal-origin ${shQuote("https://a'b.example")}`,
  )
  assert.equal(parsedTrickyCli.binary, './signal')
  assert.equal(parsedTrickyCli.env.SIGNAL_SECRET, trickySecret)
  assert.deepEqual(parsedTrickyCli.args, ['-addr', '127.0.0.1:8888', '-portal-origin', "https://a'b.example"])

  const anonPublicAgent = generateConfigBundle({
    ...createDefaultInput('agent-web-app'),
    agentSignalAuthMode: 'anonymous',
    accessMode: 'public',
    enableTurn: false,
    agentRuntime: 'docker',
  })
  assert.deepEqual(anonPublicAgent.issues.filter((i) => i.level === 'error'), [])
  assert.equal(anonPublicAgent.meta.hasAgentEnv, false)
  assert.equal(anonPublicAgent.agent.env, '')
  assert.doesNotMatch(anonPublicAgent.agent.dockerCompose, /env_file:/)
  assert.doesNotMatch(anonPublicAgent.agent.dockerStartCmd, /chmod 600 \.env/)

  const anonPublicSystemd = generateConfigBundle({
    ...createDefaultInput('agent-web-app'),
    agentSignalAuthMode: 'anonymous',
    accessMode: 'public',
    enableTurn: false,
    agentRuntime: 'systemd',
  })
  assert.doesNotMatch(anonPublicSystemd.agent.secretSetup, /\*\.secret/)
  assert.doesNotMatch(anonPublicSystemd.agent.secretSetup, /chmod 0600/)
  assert.doesNotMatch(anonPublicSystemd.agent.systemd, /SECRET_FILE/)
  assert.match(anonPublicSystemd.agent.checkCmd, /^sudo -u p2pgw \/usr\/local\/bin\/agent -config /)

  const systemdWithSecrets = generateConfigBundle(
    withTestSecrets('agent-file-share', { agentRuntime: 'systemd' }),
  )
  assert.doesNotMatch(systemdWithSecrets.agent.secretSetup, /\*\.secret/)
  assert.match(
    systemdWithSecrets.agent.secretSetup,
    /chmod 0600 \/etc\/webrtc-gateway\/signal\.secret \/etc\/webrtc-gateway\/access-team-files\.secret/,
  )
  assert.match(systemdWithSecrets.agent.shareLinkCmd, /^sudo -u p2pgw \/usr\/local\/bin\/agent /)

  const sharedForceRekey = generateConfigBundle(
    withTestSecrets('signal-tier1', { allowForceRekey: true }),
  )
  assert.ok(
    sharedForceRekey.issues.some(
      (i) => i.level === 'warning' && i.code === 'shared_secret_force_rekey_notice' && i.opsOnly,
    ),
  )
  assert.match(sharedForceRekey.server.yaml, /allow_force_rekey: true/)
  assert.match(sharedForceRekey.server.cli, /-allow-force-rekey/)

  // Static flags MUST NOT leak into target_url modes, and MUST work for both dir and file modes
  const httpWithStaticToggles = generateConfigBundle(
    withTestSecrets('agent-web-app', {
      agentTargetKind: 'http',
      hideDotfiles: false,
      followSymlinks: true,
      fileInlineActive: true,
    }),
  )
  assert.deepEqual(httpWithStaticToggles.issues.filter((i) => i.level === 'error'), [])
  for (const field of ['hide_dotfiles', 'follow_symlinks', 'file_inline_active']) {
    assert.doesNotMatch(httpWithStaticToggles.agent.yaml, new RegExp(field))
  }
  for (const flag of ['-hide-dotfiles', '-follow-symlinks', '-file-inline-active']) {
    assert.doesNotMatch(httpWithStaticToggles.agent.cli, new RegExp(flag))
  }

  for (const staticKind of ['dir', 'file']) {
    const staticOut = generateConfigBundle(
      withTestSecrets('agent-file-share', {
        agentTargetKind: staticKind,
        hideDotfiles: false,
        followSymlinks: true,
        fileInlineActive: true,
      }),
    )
    assert.match(staticOut.agent.yaml, /hide_dotfiles: false/)
    assert.match(staticOut.agent.yaml, /follow_symlinks: true/)
    assert.match(staticOut.agent.yaml, /file_inline_active: true/)
    assert.match(staticOut.agent.cli, /-hide-dotfiles=false/)
    assert.match(staticOut.agent.cli, /-follow-symlinks/)
    assert.match(staticOut.agent.cli, /-file-inline-active/)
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

  // ---- A. Signal-only YAML & CLI -check scenarios ----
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
      input: withTestSecrets('local-try', {
        localPort: '9090',
        enableMetrics: true,
      }),
    },
    {
      name: 'signal-docker-metrics-node-secrets',
      input: withTestSecrets('signal-multi-node', {
        serverRuntime: 'docker',
        enableMetrics: true,
      }),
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

    // 1. YAML -check
    const serverYaml = out.server.yaml
      .replace('/var/lib/webrtc-gateway/bound-keys.json', boundKeysPath)
      .replace('/etc/webrtc-gateway/node-secrets.yaml', nodeSecretsPath)
    const serverYamlPath = path.join(subDir, 'server.yaml')
    fs.writeFileSync(serverYamlPath, serverYaml, { mode: 0o600 })
    const yamlEnv = { PATH: process.env.PATH || '', HOME: tmpDir }
    if (out.meta.hasServerEnv) {
      yamlEnv.SIGNAL_SECRET = sc.input.signalSecret
    }
    execFileSync(signalBin, ['-config', serverYamlPath, '-check'], {
      env: yamlEnv,
      stdio: 'pipe',
    })

    // P1-2 negative proof: unquoted `null:` in node-secrets.yaml MUST fail real bin/signal -check
    if (sc.name === 'both-node-secrets-yaml-null-node-id') {
      const unquotedPath = path.join(subDir, 'unquoted-null.yaml')
      fs.writeFileSync(unquotedPath, `null: ${yamlQuote(sc.input.signalSecret)}\n`, { mode: 0o600 })
      const unquotedServerYamlPath = path.join(subDir, 'server-unquoted.yaml')
      fs.writeFileSync(
        unquotedServerYamlPath,
        serverYaml.replace(nodeSecretsPath, unquotedPath),
        { mode: 0o600 },
      )
      assert.throws(
        () =>
          execFileSync(signalBin, ['-config', unquotedServerYamlPath, '-check'], {
            env: yamlEnv,
            stdio: 'pipe',
          }),
        (err) => {
          const stderr = String(err?.stderr || err?.message || '')
          assert.match(stderr, /Fail-Closed/i)
          return true
        },
        'unquoted null: key in node-secrets.yaml must fail real bin/signal -check',
      )
    }

    // 2. Direct CLI -check (parses exact generated out.server.cli flags + env)
    const parsedCli = parseGeneratedCli(out.server.cli)
    assert.equal(parsedCli.binary, './signal')
    const cliArgs = parsedCli.args.map((a) =>
      a
        .replace('/var/lib/webrtc-gateway/bound-keys.json', boundKeysPath)
        .replace('/etc/webrtc-gateway/node-secrets.yaml', nodeSecretsPath),
    )
    execFileSync(signalBin, [...cliArgs, '-check'], {
      env: { PATH: process.env.PATH || '', HOME: tmpDir, ...parsedCli.env },
      stdio: 'pipe',
    })
  }

  // ---- B. Agent-only YAML & CLI -check scenarios ----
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

    // 1. YAML -check
    const agentYaml = out.agent.yaml
      .replace(/\/var\/lib\/webrtc-gateway\/[^"\n]+\.ed25519\.key/g, keyPath)
      .replace('"/srv/share"', JSON.stringify(shareDir))
      .replace(/"\/srv\/share\/[^"\n]+"/g, JSON.stringify(shareFile))
    const agentYamlPath = path.join(subDir, 'agent.yaml')
    fs.writeFileSync(agentYamlPath, agentYaml, { mode: 0o600 })

    const yamlEnv = { PATH: process.env.PATH || '', HOME: tmpDir }
    if (out.meta.agentSignalAuthMode === 'secret') {
      yamlEnv.SIGNAL_SECRET = sc.input.signalSecret
    }
    if (sc.input.accessMode === 'password') {
      yamlEnv.ACCESS_SECRET = sc.input.accessSecret
    }
    if (sc.input.enableTurn) {
      yamlEnv.TURN_PASS = sc.input.turnPass
    }
    execFileSync(agentBin, ['-config', agentYamlPath, '-check'], {
      env: yamlEnv,
      stdio: 'pipe',
    })

    // 2. Direct CLI -check (verifies -hide-dotfiles=false, -ice-mdns=false, -portal-url, -max-streams, -log-format, etc.)
    const parsedCli = parseGeneratedCli(out.agent.cli)
    assert.equal(parsedCli.binary, './agent')
    const cliArgs = parsedCli.args.map((a) =>
      a.replace(/\/var\/lib\/webrtc-gateway\/[^"\n]+\.ed25519\.key/g, keyPath),
    )
    execFileSync(agentBin, [...cliArgs, '-check'], {
      env: { PATH: process.env.PATH || '', HOME: tmpDir, ...parsedCli.env },
      stdio: 'pipe',
    })
  }

  // ---- C. Signal role's Generic Agent Template (YAML + CLI) passes real Go bin/agent -check ----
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
  assert.equal(parsedTplCli.binary, './agent')
  const tplCliArgs = parsedTplCli.args.map((a) =>
    a.replace('/var/lib/webrtc-gateway/my-app.ed25519.key', tplKeyPath),
  )
  execFileSync(agentBin, [...tplCliArgs, '-check'], {
    env: {
      PATH: process.env.PATH || '',
      HOME: tmpDir,
      SIGNAL_SECRET: TEST_SECRETS.signalSecret,
      ACCESS_SECRET: TEST_SECRETS.accessSecret,
    },
    stdio: 'pipe',
  })

  // ---- D. shareLinkCmd (`-mint-link`) passes real Go bin/agent across cli, systemd, docker, and local runtimes ----
  for (const rt of ['cli', 'systemd', 'docker', 'local']) {
    const shareBundle =
      rt === 'local'
        ? generateConfigBundle(
            withTestSecrets('local-try', {
              nodeId: 'team-files',
              includeShareLinkCmd: true,
            }),
          )
        : generateConfigBundle(
            withTestSecrets('agent-file-share', {
              agentRuntime: rt,
              dirPath: shareDir,
              includeShareLinkCmd: true,
            }),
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
      assert.ok(agentIdx >= 0, 'docker shareLinkCmd must invoke agent service')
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
      mintArgs = parsedShare.args.map((a) =>
        a.replace(/\/var\/lib\/webrtc-gateway\/[^"\n]+\.ed25519\.key/g, shareKeyPath),
      )
    }

    const mintedOut = execFileSync(agentBin, mintArgs, {
      env: mintEnv,
      encoding: 'utf8',
    }).trim()
    const expectedPrefix = rt === 'local' ? 'http://localhost:8888' : 'https://portal.example.com'
    assert.match(
      mintedOut,
      new RegExp(`^${expectedPrefix.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}/#team-files\\?pk=[A-Za-z0-9_-]+&cap=[^\\s]+$`),
      `shareLinkCmd (${rt}) must mint a valid capability URL, got: ${mintedOut}`,
    )
  }

  // ---- E. P2-1 shell execution test: custom-dir `[ -d ... ] || install -d -m 0755` + `install -m 0600 /dev/null` + `(umask 077 && ...)` ----
  // Verify exact generated shell snippet creates 0755 intermediate + leaf parent dirs (never 0700 under umask 077),
  // preserves pre-existing stricter parent dir modes (e.g. 0750), creates 0600 secret files directly (never 0644 under umask 022),
  // closes the 0644 exposure window when overwriting pre-existing 0644 secret files, and never clobbers a symlink target.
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
      // Full script must pass `sh -n` syntax check
      execFileSync('sh', ['-n'], { input: setupBundle.server.secretSetup, stdio: ['pipe', 'pipe', 'pipe'] })
      // Execute the non-root directory + secret-file creation lines verbatim under parentUmask (omitting trailing chown/chmod)
      const execLines = setupBundle.server.secretSetup
        .split('\n')
        .filter((l) => !/^(?:id -u|install -d -m 0700|chown |chmod )/.test(l))
        .join('\n')
      execFileSync('sh', ['-e', '-c', `umask ${parentUmask}\n${execLines}`], { stdio: 'pipe' })
      assert.equal(
        fs.statSync(path.join(setupRoot, 'nested')).mode & 0o777,
        0o755,
        `intermediate parent dir must be 0755 under umask ${parentUmask}`,
      )
      assert.equal(
        fs.statSync(path.dirname(targetSecretFile)).mode & 0o777,
        0o755,
        `leaf parent dir must be 0755 under umask ${parentUmask}`,
      )
      assert.equal(
        fs.statSync(targetSecretFile).mode & 0o777,
        0o600,
        `node-secrets.yaml must be created directly as 0600 under umask ${parentUmask}`,
      )

      // Re-run against pre-existing 0750 dir + pre-existing 0644 secret file: dir MUST remain 0750 and file MUST become 0600 BEFORE chmod
      fs.chmodSync(path.dirname(targetSecretFile), 0o750)
      fs.chmodSync(targetSecretFile, 0o644)
      execFileSync('sh', ['-e', '-c', `umask ${parentUmask}\n${execLines}`], { stdio: 'pipe' })
      assert.equal(
        fs.statSync(path.dirname(targetSecretFile)).mode & 0o777,
        0o750,
        `pre-existing 0750 parent dir must not be weakened to 0755 under umask ${parentUmask}`,
      )
      assert.equal(
        fs.statSync(targetSecretFile).mode & 0o777,
        0o600,
        `overwriting pre-existing 0644 node-secrets.yaml must reset mode to 0600 before writing under umask ${parentUmask}`,
      )

      // Re-run against a pre-existing symlink at targetSecretFile: symlink must be replaced with 0600 regular file and target left untouched
      const decoyTarget = path.join(setupRoot, 'decoy.txt')
      fs.writeFileSync(decoyTarget, 'untouched-decoy', { mode: 0o644 })
      fs.rmSync(targetSecretFile)
      fs.symlinkSync(decoyTarget, targetSecretFile)
      execFileSync('sh', ['-e', '-c', `umask ${parentUmask}\n${execLines}`], { stdio: 'pipe' })
      const lstat = fs.lstatSync(targetSecretFile)
      assert.equal(lstat.isSymbolicLink(), false, 'secret path must replace symlink with regular file')
      assert.equal(lstat.mode & 0o777, 0o600, 'replaced secret file must be 0600')
      assert.equal(fs.readFileSync(decoyTarget, 'utf8'), 'untouched-decoy', 'symlink target must not be overwritten')
    }

    // Also verify shared_secret serverSecretSetup & agentSecretSetup reset pre-existing 0644 files to 0600 BEFORE trailing chmod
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
        const p = path.join(sharedDir, f)
        assert.equal(
          fs.statSync(p).mode & 0o777,
          0o600,
          `${label}: pre-existing 0644 ${f} must be reset to 0600 before writing`,
        )
      }
    }
  }
})

test('ConfigGenerator i18n: strict zh <-> en structural parity and 100% issue code coverage', () => {
  function assertShapeParity(a, b, trail = '') {
    assert.equal(typeof a, typeof b, `type mismatch at ${trail || 'root'}`)
    if (Array.isArray(a) || Array.isArray(b)) {
      assert.ok(Array.isArray(a) && Array.isArray(b), `array mismatch at ${trail}`)
      assert.equal(a.length, b.length, `array length mismatch at ${trail}`)
      for (let i = 0; i < a.length; i++) {
        if (a[i] && typeof a[i] === 'object') {
          if ('key' in a[i]) assert.equal(a[i].key, b[i].key, `key mismatch at ${trail}[${i}]`)
          if ('value' in a[i]) assert.equal(a[i].value, b[i].value, `value mismatch at ${trail}[${i}]`)
        }
        assertShapeParity(a[i], b[i], `${trail}[${i}]`)
      }
      return
    }
    if (a && typeof a === 'object') {
      const keysA = Object.keys(a).sort()
      const keysB = Object.keys(b).sort()
      assert.deepEqual(keysA, keysB, `object keys mismatch at ${trail || 'root'}`)
      for (const k of keysA) {
        assertShapeParity(a[k], b[k], trail ? `${trail}.${k}` : k)
      }
      return
    }
    if (typeof a === 'string') {
      assert.ok(a.trim().length > 0, `empty zh string at ${trail}`)
      assert.ok(b.trim().length > 0, `empty en string at ${trail}`)
    }
  }

  assertShapeParity(MESSAGES.zh, MESSAGES.en)

  // Nit-1 & Nit-2: dead `advancedToggle` removed; pure-agent secret copy keys exist and stay accurate
  assert.equal('advancedToggle' in MESSAGES.zh, false, 'unused advancedToggle key must be removed from zh')
  assert.equal('advancedToggle' in MESSAGES.en, false, 'unused advancedToggle key must be removed from en')
  assert.doesNotMatch(MESSAGES.zh.agentSecretAutoBannerAnonymous, /SIGNAL_SECRET/)
  assert.doesNotMatch(MESSAGES.en.agentSecretAutoBannerAnonymous, /SIGNAL_SECRET/)
  assert.doesNotMatch(MESSAGES.zh.agentEmptySignalSecretIssue, /生成/)
  assert.doesNotMatch(MESSAGES.en.agentEmptySignalSecretIssue, /generate/i)
  assert.match(MESSAGES.zh.issues.invalid_node_secrets_file, /systemd/)
  assert.match(MESSAGES.en.issues.invalid_node_secrets_file, /systemd/i)

  // Symmetrical 1:1 parity: every issue code emitted in generator.mjs MUST have zh & en translations,
  // and MESSAGES.{zh,en}.issues MUST have zero orphan keys not emitted by generator.mjs.
  const genSrc = fs.readFileSync(
    path.join(repoRoot, 'docs', '.vitepress', 'theme', 'config-generator', 'generator.mjs'),
    'utf8',
  )
  const emittedCodes = [...new Set([...genSrc.matchAll(/code:\s*'([a-z0-9_]+)'/g)].map((m) => m[1]))].sort()
  assert.ok(emittedCodes.length >= 30, `expected >= 30 issue codes, found ${emittedCodes.length}`)
  assert.deepEqual(
    Object.keys(MESSAGES.zh.issues).sort(),
    emittedCodes,
    'MESSAGES.zh.issues keys must match emittedCodes symmetrically (zero missing or orphan keys)',
  )
  assert.deepEqual(
    Object.keys(MESSAGES.en.issues).sort(),
    emittedCodes,
    'MESSAGES.en.issues keys must match emittedCodes symmetrically (zero missing or orphan keys)',
  )
})
