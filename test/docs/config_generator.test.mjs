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
