import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import * as generatorModule from '../../docs/.vitepress/theme/config-generator/generator.mjs'
import {
  DEFAULT_IMAGE_TAG,
  PRESETS,
  ROLE_PRESETS,
  createDefaultInput,
  generateConfigBundle,
  isPlaceholderSecret,
  validateSecretHygiene,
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

test('ConfigGenerator: public API surface preserves all 20 named exports and literal DEFAULT_IMAGE_TAG', () => {
  const expectedExports = [
    'DEFAULT_IMAGE_TAG',
    'PRESETS',
    'ROLE_PRESETS',
    'approximateRegistrableDomain',
    'buildAgentHandoffUrl',
    'cleanHostInput',
    'createDefaultInput',
    'deriveSameSiteSandboxBase',
    'generateConfigBundle',
    'isExactLoopbackHost',
    'isPlaceholderSecret',
    'isValidStunServers',
    'parseGeneratorQueryParams',
    'parseOptionalIntInRange',
    'parsePortalUrlStrict',
    'parseSignalUrlOverrideStrict',
    'shQuote',
    'splitHostAndPort',
    'validateSecretHygiene',
    'yamlQuote',
  ]
  assert.deepEqual(Object.keys(generatorModule).sort(), expectedExports)

  const genSrc = fs.readFileSync(
    path.join(repoRoot, 'docs', '.vitepress', 'theme', 'config-generator', 'generator.mjs'),
    'utf8',
  )
  const tagMatch = genSrc.match(/export\s+const\s+DEFAULT_IMAGE_TAG\s*=\s*['"]([^'"]+)['"]/)
  assert.ok(tagMatch, 'DEFAULT_IMAGE_TAG must remain literally declared in generator.mjs')
  assert.equal(tagMatch[1], DEFAULT_IMAGE_TAG)

  const defaults = createDefaultInput('tier1-dual-domain')
  assert.equal(defaults.sandboxTlsCertPath, '')
  assert.equal(defaults.sandboxTlsKeyPath, '')
})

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
        `preset "${presetKey}" Nginx template must use Host $http_host`,
      )
      assert.equal(
        out.server.reverseProxyConfig.includes('proxy_set_header Host $host;'),
        false,
        `preset "${presetKey}" Nginx template must not use port-stripping Host $host`,
      )
    } else if (out.meta.reverseProxyKind === 'caddy') {
      assert.ok(
        out.server.reverseProxyConfig.includes('header_up Host {http.request.hostport}'),
        `preset "${presetKey}" Caddy template must include non-443 hostport Host header guidance`,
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

  // 6b. Secret hygiene Fail-Closed parity with Go pkg/config/loader.go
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

  for (const bad of [' 0123456789abcdef', '0123456789abcdef ', '\t0123456789abcdef', '0123456789abcdef\r\n']) {
    const out = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        signalSecret: bad,
        accessSecret: bad,
        enableTurn: true,
        turnPass: bad,
      }),
    )
    for (const code of ['whitespace_signal_secret', 'whitespace_access_secret', 'whitespace_turn_pass']) {
      assert.ok(out.issues.some((i) => i.level === 'error' && i.code === code), `expected ${code}`)
      assert.ok(MESSAGES.zh.issues[code], `missing zh i18n message for ${code}`)
      assert.ok(MESSAGES.en.issues[code], `missing en i18n message for ${code}`)
    }
  }

  for (const bad of [
    '01234567\t89abcdef',
    '01234567\n89abcdef',
    '01234567\x0089abcdef',
    '01234567\x7f89abcdef',
    '0123456789abcdef\f',
  ]) {
    const out = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        signalSecret: bad,
        accessSecret: bad,
        enableTurn: true,
        turnPass: bad,
      }),
    )
    for (const code of ['control_signal_secret', 'control_access_secret', 'control_turn_pass']) {
      assert.ok(out.issues.some((i) => i.level === 'error' && i.code === code), `expected ${code}`)
      assert.ok(MESSAGES.zh.issues[code], `missing zh i18n message for ${code}`)
      assert.ok(MESSAGES.en.issues[code], `missing en i18n message for ${code}`)
    }
  }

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

  // Out-of-range TCP ports and leading-zero ports MUST be rejected Fail-Closed
  for (const badPort of ['0', '0443', '65536', '99999']) {
    const badDomains = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        portalDomain: `portal.example.com:${badPort}`,
        sandboxBaseDomain: `sandbox.example.net:${badPort}`,
        upstreamHost: `app.internal.example:${badPort}`,
      }),
    )
    assert.ok(badDomains.issues.some((i) => i.level === 'error' && i.code === 'invalid_portal_domain'))
    assert.ok(badDomains.issues.some((i) => i.level === 'error' && i.code === 'invalid_sandbox_domain'))
    assert.ok(badDomains.issues.some((i) => i.level === 'error' && i.code === 'invalid_upstream_host'))

    const badFixed = generateConfigBundle(
      withTestSecrets('tier2-no-wildcard', { sandboxFixedDomain: `app.example.net:${badPort}` }),
    )
    assert.ok(badFixed.issues.some((i) => i.level === 'error' && i.code === 'invalid_sandbox_domain'))

    const badSameSite = generateConfigBundle(
      withTestSecrets('tier2-single-domain', { sameSiteSandboxBase: `sbx.example.com:${badPort}` }),
    )
    assert.ok(badSameSite.issues.some((i) => i.level === 'error' && i.code === 'invalid_sandbox_domain'))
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

test('ConfigGenerator v5.1 Wave 1 (TD-GO-05): single-source config_validation_vectors.json parity with Go', () => {
  const vectorsPath = path.join(repoRoot, 'test', 'fixtures', 'config_validation_vectors.json')
  const vec = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'))

  for (const okId of vec.node_id.valid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { nodeId: okId }))
    assert.equal(out.issues.some((i) => i.level === 'error' && i.code === 'invalid_node_id'), false)
  }
  for (const badId of vec.node_id.invalid) {
    if (badId.trim() === '') continue
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { nodeId: badId }))
    assert.ok(out.issues.some((i) => i.level === 'error' && i.code === 'invalid_node_id'))
  }

  for (const okSig of vec.secret.bearer_valid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { signalSecret: okSig }))
    assert.equal(out.issues.some((i) => i.level === 'error' && i.code.includes('signal_secret')), false)
  }
  for (const badSig of vec.secret.bearer_invalid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { signalSecret: badSig }))
    assert.ok(out.issues.some((i) => i.level === 'error' && i.code.includes('signal_secret')))
  }
  for (const okAcc of vec.secret.access_valid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { accessSecret: okAcc }))
    assert.equal(out.issues.some((i) => i.level === 'error' && i.code.includes('access_secret')), false)
  }
  for (const badAcc of vec.secret.access_invalid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { accessSecret: badAcc }))
    assert.ok(out.issues.some((i) => i.level === 'error' && i.code.includes('access_secret')))
  }

  for (const okTurn of vec.turn_url.valid) {
    const out = generateConfigBundle(
      withTestSecrets('tier1-dual-domain', {
        enableTurn: true,
        turnUrl: okTurn,
        turnUser: 'relay-user',
        turnPass: 'turn-secret-123456',
      }),
    )
    assert.equal(out.issues.some((i) => i.level === 'error' && i.code === 'invalid_turn_url'), false)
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
    assert.ok(out.issues.some((i) => i.level === 'error' && i.code === 'invalid_turn_url'))
  }

  for (const okProxy of vec.proxy_url.valid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { proxyUrl: okProxy }))
    assert.equal(out.issues.some((i) => i.level === 'error' && i.code === 'invalid_proxy_url'), false)
  }
  for (const badProxy of vec.proxy_url.invalid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { proxyUrl: badProxy }))
    assert.ok(out.issues.some((i) => i.level === 'error' && i.code === 'invalid_proxy_url'))
  }

  for (const okHost of vec.upstream_host.valid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { upstreamHost: okHost }))
    assert.equal(out.issues.some((i) => i.level === 'error' && i.code === 'invalid_upstream_host'), false)
  }
  for (const badHost of vec.upstream_host.invalid) {
    const out = generateConfigBundle(withTestSecrets('tier1-dual-domain', { upstreamHost: badHost }))
    assert.ok(out.issues.some((i) => i.level === 'error' && i.code === 'invalid_upstream_host'))
  }

  // Fail-Closed CLI contradiction parity with Wave 1 Go `-check`
  const badSelfSigned = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      agentTargetKind: 'https_selfsigned',
      targetUrl: 'http://192.0.2.10:8080',
    }),
  )
  assert.ok(badSelfSigned.issues.some((i) => i.level === 'error' && i.code === 'selfsigned_requires_https_target'))
  assert.doesNotMatch(badSelfSigned.agent.yaml, /insecure_target:\s*true/)

  const badSameSite = generateConfigBundle(
    withTestSecrets('tier2-single-domain', {
      portalDomain: 'portal.example.com',
      sameSiteSandboxBase: 'sandbox.example.net',
    }),
  )
  assert.ok(badSameSite.issues.some((i) => i.level === 'error' && i.code === 'tier2_samesite_diff_root_domain'))
})

test('ConfigGenerator decoupling: ROLE_PRESETS, scope isolation, and isLocal non-leakage', () => {
  assert.deepEqual(Object.keys(ROLE_PRESETS), [
    'signal-tier1',
    'signal-tier2-samesite',
    'signal-multi-node',
    'agent-web-app',
    'agent-reverse-proxy',
    'agent-file-share',
  ])
  for (const key of Object.keys(ROLE_PRESETS)) {
    const out = generateConfigBundle({ ...createDefaultInput(key), ...TEST_SECRETS })
    assert.deepEqual(out.issues.filter((i) => i.level === 'error'), [], `ROLE_PRESETS["${key}"] had errors`)
    assert.equal(out.meta.scope, ROLE_PRESETS[key].scope)
    assert.equal(out.meta.isLocal, false)
  }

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
  assert.match(sigIsolated.server.nodeSecretsYaml, /^"my-app": "/m)
  assert.doesNotMatch(sigIsolated.server.nodeSecretsYaml, /sbx-invalid/)

  const agentIsolated = generateConfigBundle(
    withTestSecrets('local-try', {
      scope: 'agent',
      mode: 'local',
      agentPortalUrl: 'https://portal.example.com',
      portalDomain: '127.0.0.1',
      sandboxBaseDomain: 'bad host name',
      tlsMode: 'caddy',
      tlsCertPath: '/',
      tlsKeyPath: '/',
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

test('ConfigGenerator i18n: strict zh <-> en structural parity and 100% issue code coverage across all modules', () => {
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

  // Nit-1 & Nit-2 + OA-04 frozen keys
  assert.equal('advancedToggle' in MESSAGES.zh, false, 'unused advancedToggle key must be removed from zh')
  assert.equal('advancedToggle' in MESSAGES.en, false, 'unused advancedToggle key must be removed from en')
  assert.doesNotMatch(MESSAGES.zh.agentSecretAutoBannerAnonymous, /SIGNAL_SECRET/)
  assert.doesNotMatch(MESSAGES.en.agentSecretAutoBannerAnonymous, /SIGNAL_SECRET/)
  assert.doesNotMatch(MESSAGES.zh.agentEmptySignalSecretIssue, /生成/)
  assert.doesNotMatch(MESSAGES.en.agentEmptySignalSecretIssue, /generate/i)
  assert.match(MESSAGES.zh.issues.invalid_node_secrets_file, /systemd/)
  assert.match(MESSAGES.en.issues.invalid_node_secrets_file, /systemd/i)

  for (const key of [
    'portalTlsCertPathLabel',
    'portalTlsKeyPathLabel',
    'sandboxTlsCertPathLabel',
    'sandboxTlsKeyPathLabel',
  ]) {
    assert.ok(typeof MESSAGES.zh[key] === 'string' && MESSAGES.zh[key].trim().length > 0, `missing zh.${key}`)
    assert.ok(typeof MESSAGES.en[key] === 'string' && MESSAGES.en[key].trim().length > 0, `missing en.${key}`)
  }

  // Symmetrical 1:1 parity across ALL `.mjs` modules in docs/.vitepress/theme/config-generator/ (excluding i18n.mjs)
  const genDir = path.join(repoRoot, 'docs', '.vitepress', 'theme', 'config-generator')
  const moduleFiles = fs
    .readdirSync(genDir)
    .filter((f) => f.endsWith('.mjs') && f !== 'i18n.mjs')
    .sort()
  assert.ok(moduleFiles.length >= 5, `expected modular config-generator files, found: ${moduleFiles.join(', ')}`)

  const emittedSet = new Set()
  for (const file of moduleFiles) {
    const src = fs.readFileSync(path.join(genDir, file), 'utf8')
    for (const m of src.matchAll(/code:\s*'([a-z0-9_]+)'/g)) {
      emittedSet.add(m[1])
    }
  }
  const emittedCodes = [...emittedSet].sort()
  assert.ok(emittedCodes.length >= 32, `expected >= 32 issue codes, found ${emittedCodes.length}`)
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

test('BB-004: Nginx separateCerts WYSIWYG (explicit default path verbatim, blank -> Let\'s Encrypt) and Compose healthcheck/logging parity', () => {
  // 1. Preset defaults: separateCerts Nginx presets default blank (WYSIWYG), while direct_tls / single-cert Nginx keep /etc/webrtc-gateway/certs/*.pem
  for (const blankPreset of ['tier1-dual-domain', 'signal-tier1', 'signal-multi-node', 'tier2-no-wildcard']) {
    const d = createDefaultInput(blankPreset)
    assert.equal(d.tlsCertPath, '', `${blankPreset} must default tlsCertPath to blank`)
    assert.equal(d.tlsKeyPath, '', `${blankPreset} must default tlsKeyPath to blank`)
  }
  for (const singlePreset of ['file-share', 'tier2-single-domain', 'signal-tier2-samesite']) {
    const d = createDefaultInput(singlePreset)
    assert.equal(d.tlsCertPath, '/etc/webrtc-gateway/certs/fullchain.pem', `${singlePreset} must keep default cert path`)
    assert.equal(d.tlsKeyPath, '/etc/webrtc-gateway/certs/privkey.pem', `${singlePreset} must keep default key path`)
  }

  // 2. Positive WYSIWYG: explicit /etc/webrtc-gateway/certs/*.pem in separateCerts Nginx MUST be emitted verbatim (never rewritten to Let's Encrypt)
  for (const [preset, tierOverrides] of [
    ['tier1-dual-domain', { tlsMode: 'nginx' }],
    ['tier2-no-wildcard', { tlsMode: 'nginx', domainTier: 'tier2_fixed' }],
  ]) {
    const explicitDefault = generateConfigBundle(
      withTestSecrets(preset, {
        ...tierOverrides,
        tlsCertPath: '/etc/webrtc-gateway/certs/fullchain.pem',
        tlsKeyPath: '/etc/webrtc-gateway/certs/privkey.pem',
        sandboxTlsCertPath: '/etc/webrtc-gateway/certs/sandbox-fullchain.pem',
        sandboxTlsKeyPath: '/etc/webrtc-gateway/certs/sandbox-privkey.pem',
      }),
    )
    assert.deepEqual(explicitDefault.issues.filter((i) => i.level === 'error'), [])
    assert.match(explicitDefault.server.reverseProxyConfig, /ssl_certificate\s+\/etc\/webrtc-gateway\/certs\/fullchain\.pem;/)
    assert.match(explicitDefault.server.reverseProxyConfig, /ssl_certificate_key\s+\/etc\/webrtc-gateway\/certs\/privkey\.pem;/)
    assert.match(explicitDefault.server.reverseProxyConfig, /ssl_certificate\s+\/etc\/webrtc-gateway\/certs\/sandbox-fullchain\.pem;/)
    assert.match(explicitDefault.server.reverseProxyConfig, /ssl_certificate_key\s+\/etc\/webrtc-gateway\/certs\/sandbox-privkey\.pem;/)
    assert.doesNotMatch(explicitDefault.server.reverseProxyConfig, /\/etc\/letsencrypt\/live\//)
  }

  // 3. Blank or whitespace-only input in separateCerts Nginx falls back to Let's Encrypt
  const whitespaceFallback = generateConfigBundle(
    withTestSecrets('tier1-dual-domain', {
      tlsMode: 'nginx',
      portalDomain: 'gw.example.org',
      sandboxBaseDomain: 'sbx.example.net',
      tlsCertPath: '   ',
      tlsKeyPath: '',
      sandboxTlsCertPath: '  ',
      sandboxTlsKeyPath: '',
    }),
  )
  assert.deepEqual(whitespaceFallback.issues.filter((i) => i.level === 'error'), [])
  assert.match(whitespaceFallback.server.reverseProxyConfig, /ssl_certificate\s+\/etc\/letsencrypt\/live\/gw\.example\.org\/fullchain\.pem;/)
  assert.match(whitespaceFallback.server.reverseProxyConfig, /ssl_certificate_key\s+\/etc\/letsencrypt\/live\/gw\.example\.org\/privkey\.pem;/)
  assert.match(whitespaceFallback.server.reverseProxyConfig, /ssl_certificate\s+\/etc\/letsencrypt\/live\/sbx\.example\.net\/fullchain\.pem;/)
  assert.match(whitespaceFallback.server.reverseProxyConfig, /ssl_certificate_key\s+\/etc\/letsencrypt\/live\/sbx\.example\.net\/privkey\.pem;/)

  // 4. Omitting tlsCertPath/tlsKeyPath directly in direct_tls/cdn still defaults safely, while explicit empty fails closed in Docker
  const omittedDirectTls = generateConfigBundle({
    ...TEST_SECRETS,
    tlsMode: 'direct_tls',
    serverRuntime: 'docker',
  })
  assert.deepEqual(omittedDirectTls.issues.filter((i) => i.level === 'error'), [])
  assert.match(omittedDirectTls.server.yaml, /tls_cert: "\/etc\/webrtc-gateway\/certs\/fullchain\.pem"/)
  const explicitEmptyDirectTls = generateConfigBundle({
    ...TEST_SECRETS,
    tlsMode: 'direct_tls',
    serverRuntime: 'docker',
    tlsCertPath: '',
    tlsKeyPath: '',
  })
  assert.ok(explicitEmptyDirectTls.issues.some((i) => i.level === 'error' && i.code === 'invalid_tls_cert_path'))
  assert.ok(explicitEmptyDirectTls.issues.some((i) => i.level === 'error' && i.code === 'invalid_tls_key_path'))

  // 5. Docker Compose healthcheck: and logging: parity with root docker-compose.yml
  const rootCompose = fs.readFileSync(path.join(repoRoot, 'docker-compose.yml'), 'utf8')
  const serverHealthBlock = [
    '    healthcheck:',
    '      test: ["CMD", "/app/healthcheck.sh", "server"]',
    '      interval: 30s',
    '      timeout: 5s',
    '      retries: 3',
    '      start_period: 5s',
  ].join('\n')
  const agentHealthBlock = [
    '    healthcheck:',
    '      test: ["CMD", "/app/healthcheck.sh", "agent"]',
    '      interval: 30s',
    '      timeout: 5s',
    '      retries: 3',
    '      start_period: 5s',
  ].join('\n')
  const loggingBlock = [
    '    logging:',
    '      driver: "json-file"',
    '      options:',
    '        max-size: "10m"',
    '        max-file: "3"',
  ].join('\n')

  assert.ok(rootCompose.includes(serverHealthBlock), 'root docker-compose.yml server healthcheck drift')
  assert.ok(rootCompose.includes(loggingBlock), 'root docker-compose.yml logging drift')

  const bothBundle = generateConfigBundle(withTestSecrets('tier1-dual-domain', { serverRuntime: 'docker', agentRuntime: 'docker' }))
  assert.ok(bothBundle.server.dockerCompose.includes(serverHealthBlock), 'generated server docker-compose.yml missing healthcheck matching root')
  assert.ok(bothBundle.server.dockerCompose.includes(loggingBlock), 'generated server docker-compose.yml missing logging matching root')
  assert.ok(bothBundle.agent.dockerCompose.includes(agentHealthBlock), 'generated agent docker-compose.yml missing healthcheck')
  assert.ok(bothBundle.agent.dockerCompose.includes(loggingBlock), 'generated agent docker-compose.yml missing logging matching root')

  const sigBundle = generateConfigBundle(withTestSecrets('signal-tier1', { serverRuntime: 'docker' }))
  assert.ok(sigBundle.agentTemplate.dockerCompose.includes(agentHealthBlock), 'generated agentTemplate docker-compose.yml missing healthcheck')
  assert.ok(sigBundle.agentTemplate.dockerCompose.includes(loggingBlock), 'generated agentTemplate docker-compose.yml missing logging')
})
