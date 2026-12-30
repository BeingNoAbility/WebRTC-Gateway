/**
 * Scope-aware input validation and parameter resolution helpers for `generateConfigBundle`.
 * Zero DOM or Node.js runtime dependencies.
 */

import { DEFAULT_TLS_CERT_PATH, DEFAULT_TLS_KEY_PATH } from './presets.mjs'
import { resolveDockerTlsMounts } from './templates_runtime.mjs'
import {
  ASCII_CTL_RE,
  NODE_ID_RE,
  VALID_LOG_FORMATS,
  VALID_LOG_LEVELS,
  approximateRegistrableDomain,
  cleanHostInput,
  deriveSameSiteSandboxBase,
  isExactLoopbackHost,
  isPlaceholderSecret,
  isValidHostPort,
  isValidHostnameOnly,
  isValidProxyUrl,
  isValidPublicDomainHostPort,
  isValidStunServers,
  isValidTurnUrl,
  parseOptionalIntInRange,
  parsePortalUrlStrict,
  parseSignalUrlOverrideStrict,
  safeDockerFileBasename,
  splitHostAndPort,
  utf8ByteLength,
  validateSecretHygiene,
} from './validators.mjs'

export function validateSignalSecret(issues, signalSecret, opsOnly) {
  const signalHygiene = validateSecretHygiene(signalSecret)
  const extra = opsOnly ? { opsOnly: true } : {}
  if (signalHygiene === 'empty') {
    issues.push({ level: 'error', code: 'empty_signal_secret', ...extra })
  } else if (signalHygiene === 'outer_whitespace') {
    issues.push({ level: 'error', code: 'whitespace_signal_secret', ...extra })
  } else if (signalHygiene === 'control_chars') {
    issues.push({ level: 'error', code: 'control_signal_secret', ...extra })
  } else if (isPlaceholderSecret(signalSecret)) {
    issues.push({ level: 'error', code: 'placeholder_signal_secret', ...extra })
  } else if (utf8ByteLength(signalSecret) < 16) {
    issues.push({ level: 'error', code: 'short_signal_secret', ...extra })
  }
}

export function validateAgentIdentityAndAccess(issues, { scope, nodeId, accessMode, accessSecret }) {
  const nodeIdValid = NODE_ID_RE.test(nodeId) && !nodeId.startsWith('sbx-') && !nodeId.includes('..')
  if (scope === 'signal') return nodeIdValid

  if (!nodeIdValid) {
    issues.push({ level: 'error', code: 'invalid_node_id' })
  }
  if (accessMode !== 'password') return nodeIdValid

  const accessHygiene = validateSecretHygiene(accessSecret)
  if (accessHygiene === 'empty') {
    issues.push({ level: 'error', code: 'empty_access_secret' })
  } else if (accessHygiene === 'outer_whitespace') {
    issues.push({ level: 'error', code: 'whitespace_access_secret' })
  } else if (accessHygiene === 'control_chars') {
    issues.push({ level: 'error', code: 'control_access_secret' })
  } else if (isPlaceholderSecret(accessSecret)) {
    issues.push({ level: 'error', code: 'placeholder_access_secret' })
  } else if (accessSecret.length < 12) {
    issues.push({ level: 'warning', code: 'weak_access_secret' })
  }
  return nodeIdValid
}

function resolveProductionDomainTier(issues, { domainTier, portalHostPort, sandboxWildcardBase, sandboxFixedHostPort, sameSiteBase }) {
  const portalHost = splitHostAndPort(portalHostPort).host
  if (domainTier === 'tier1') {
    if (!isValidPublicDomainHostPort(sandboxWildcardBase)) {
      issues.push({ level: 'error', code: 'invalid_sandbox_domain' })
    }
    const sbxParts = splitHostAndPort(sandboxWildcardBase)
    if (approximateRegistrableDomain(portalHostPort) === approximateRegistrableDomain(sandboxWildcardBase)) {
      issues.push({ level: 'error', code: 'tier1_same_root_domain' })
    }
    return {
      sandboxOrigin: `https://*.${sandboxWildcardBase}`,
      allowSameSiteSandbox: false,
      sandboxServerName: `*.${sbxParts.host}`,
      sandboxPort: sbxParts.port,
      isWildcardSandbox: true,
      certRequirementCode: 'tier1_wildcard',
      dnsRecords: [
        { host: portalHost, type: 'A / AAAA', role: 'portal' },
        { host: `*.${sbxParts.host}`, type: 'A / AAAA', role: 'sandbox_wildcard' },
      ],
    }
  }

  if (domainTier === 'tier2_fixed') {
    if (!isValidPublicDomainHostPort(sandboxFixedHostPort)) {
      issues.push({ level: 'error', code: 'invalid_sandbox_domain' })
    }
    const sbxParts = splitHostAndPort(sandboxFixedHostPort)
    issues.push({ level: 'warning', code: 'tier2_fixed_notice' })
    if (approximateRegistrableDomain(portalHostPort) === approximateRegistrableDomain(sandboxFixedHostPort)) {
      issues.push({ level: 'error', code: 'tier2_fixed_same_root_domain' })
    }
    return {
      sandboxOrigin: `https://${sandboxFixedHostPort}`,
      allowSameSiteSandbox: false,
      sandboxServerName: sbxParts.host,
      sandboxPort: sbxParts.port,
      isWildcardSandbox: false,
      certRequirementCode: 'tier2_fixed',
      dnsRecords: [
        { host: portalHost, type: 'A / AAAA', role: 'portal' },
        { host: sbxParts.host, type: 'A / AAAA', role: 'sandbox_fixed' },
      ],
    }
  }

  if (!isValidPublicDomainHostPort(sameSiteBase)) {
    issues.push({ level: 'error', code: 'invalid_sandbox_domain' })
  } else if (
    isValidPublicDomainHostPort(portalHostPort) &&
    approximateRegistrableDomain(portalHostPort) !== approximateRegistrableDomain(sameSiteBase)
  ) {
    issues.push({ level: 'error', code: 'tier2_samesite_diff_root_domain' })
  }
  const sbxParts = splitHostAndPort(sameSiteBase)
  issues.push({ level: 'warning', code: 'tier2_samesite_notice' })
  return {
    sandboxOrigin: `https://*.${sameSiteBase}`,
    allowSameSiteSandbox: true,
    sandboxServerName: `*.${sbxParts.host}`,
    sandboxPort: sbxParts.port,
    isWildcardSandbox: true,
    certRequirementCode: 'tier2_samesite',
    dnsRecords: [
      { host: portalHost, type: 'A / AAAA', role: 'portal' },
      { host: `*.${sbxParts.host}`, type: 'A / AAAA', role: 'sandbox_samesite' },
    ],
  }
}

export function resolveOriginsAndDomains(issues, { scope, isLocal, localPort, input }) {
  const portalHostPort = cleanHostInput(input.portalDomain) || 'portal.example.com'
  const sandboxWildcardBase = cleanHostInput(input.sandboxBaseDomain) || 'sandbox.example.net'
  const sandboxFixedHostPort = cleanHostInput(input.sandboxFixedDomain) || 'app.example.net'
  const sameSiteBase = cleanHostInput(input.sameSiteSandboxBase) || deriveSameSiteSandboxBase(portalHostPort)

  if (scope === 'agent') {
    const parsedAgentPortal = parsePortalUrlStrict(input.agentPortalUrl)
    if (!parsedAgentPortal.valid) {
      issues.push({ level: 'error', code: 'invalid_agent_portal_url' })
    }
    return {
      portalHostPort,
      portalOrigin: parsedAgentPortal.valid ? parsedAgentPortal.origin : 'https://portal.example.com',
      portalOriginValid: parsedAgentPortal.valid,
      sandboxOrigin: '',
      allowSameSiteSandbox: false,
      sandboxServerName: '',
      sandboxPort: '',
      isWildcardSandbox: true,
      dnsRecords: [],
      certRequirementCode: 'agent_only',
      parsedAgentPortal,
    }
  }

  if (isLocal) {
    return {
      portalHostPort,
      portalOrigin: `http://localhost:${localPort}`,
      portalOriginValid: true,
      sandboxOrigin: '',
      allowSameSiteSandbox: false,
      sandboxServerName: '',
      sandboxPort: '',
      isWildcardSandbox: true,
      dnsRecords: [],
      certRequirementCode: 'local_none',
      parsedAgentPortal: null,
    }
  }

  const portalOriginValid = isValidPublicDomainHostPort(portalHostPort)
  if (!portalOriginValid) {
    issues.push({ level: 'error', code: 'invalid_portal_domain' })
  }
  const tier = resolveProductionDomainTier(issues, {
    domainTier: input.domainTier,
    portalHostPort,
    sandboxWildcardBase,
    sandboxFixedHostPort,
    sameSiteBase,
  })
  return {
    portalHostPort,
    portalOrigin: `https://${portalHostPort}`,
    portalOriginValid,
    ...tier,
    parsedAgentPortal: null,
  }
}

function isInvalidNodeSecretsPath(rawNodeSecretsFile, serverRuntime) {
  const trimmed = rawNodeSecretsFile.trim()
  return (
    !trimmed ||
    ASCII_CTL_RE.test(rawNodeSecretsFile) ||
    trimmed.endsWith('/') ||
    trimmed.endsWith('\\') ||
    /(?:^|[\\/])\.{1,2}$/.test(trimmed) ||
    (serverRuntime === 'systemd' && !trimmed.startsWith('/'))
  )
}

function validateServerLimitsAndLogs(issues, input) {
  let maxIpConnsVal
  const maxConnsRes = parseOptionalIntInRange(input.maxIpConns, 1, 10000)
  if (!maxConnsRes.valid) issues.push({ level: 'error', code: 'invalid_max_ip_conns', opsOnly: true })
  else if (!maxConnsRes.empty) maxIpConnsVal = maxConnsRes.value

  let maxIpMsgsVal
  const maxMsgsRes = parseOptionalIntInRange(input.maxIpMsgs, 1, 100000)
  if (!maxMsgsRes.valid) issues.push({ level: 'error', code: 'invalid_max_ip_msgs', opsOnly: true })
  else if (!maxMsgsRes.empty) maxIpMsgsVal = maxMsgsRes.value

  let serverLogLevel = 'info'
  const rawLevel = String(input.serverLogLevel ?? 'info').trim().toLowerCase()
  if (!VALID_LOG_LEVELS.has(rawLevel)) issues.push({ level: 'error', code: 'invalid_server_log_level', opsOnly: true })
  else serverLogLevel = rawLevel

  let serverLogFormat = 'text'
  const rawFmt = String(input.serverLogFormat ?? 'text').trim().toLowerCase()
  if (!VALID_LOG_FORMATS.has(rawFmt)) issues.push({ level: 'error', code: 'invalid_server_log_format', opsOnly: true })
  else serverLogFormat = rawFmt

  return { maxIpConnsVal, maxIpMsgsVal, serverLogLevel, serverLogFormat }
}

export function validateServerOps(
  issues,
  { scope, isLocal, serverIsDocker, directTls, useNodeSecrets, effectiveSignalAuthMode, input },
) {
  const rawNodeSecretsFile = String(input.nodeSecretsFile ?? '')
  const resolvedNodeSecretsFile = rawNodeSecretsFile.trim() || '/etc/webrtc-gateway/node-secrets.yaml'
  const serverYamlNodeSecretsPath = serverIsDocker
    ? '/etc/webrtc-gateway/node-secrets.yaml'
    : resolvedNodeSecretsFile

  const rawTlsCertPath = input.tlsCertPath === undefined ? DEFAULT_TLS_CERT_PATH : String(input.tlsCertPath)
  const rawTlsKeyPath = input.tlsKeyPath === undefined ? DEFAULT_TLS_KEY_PATH : String(input.tlsKeyPath)
  const tlsCertPath = rawTlsCertPath.trim() || DEFAULT_TLS_CERT_PATH
  const tlsKeyPath = rawTlsKeyPath.trim() || DEFAULT_TLS_KEY_PATH
  const sandboxTlsCertPath = String(input.sandboxTlsCertPath ?? '').trim()
  const sandboxTlsKeyPath = String(input.sandboxTlsKeyPath ?? '').trim()

  const allowForceRekeyEnabled =
    scope !== 'agent' && !isLocal && effectiveSignalAuthMode === 'shared_secret' && Boolean(input.allowForceRekey)

  let dockerTls = null
  let limits = { maxIpConnsVal: undefined, maxIpMsgsVal: undefined, serverLogLevel: 'info', serverLogFormat: 'text' }

  if (scope !== 'agent') {
    if (useNodeSecrets && !serverIsDocker && isInvalidNodeSecretsPath(rawNodeSecretsFile, input.serverRuntime)) {
      issues.push({ level: 'error', code: 'invalid_node_secrets_file', opsOnly: true })
    }
    if (directTls && serverIsDocker) {
      dockerTls = resolveDockerTlsMounts(rawTlsCertPath, rawTlsKeyPath)
      if (!dockerTls.certValid) issues.push({ level: 'error', code: 'invalid_tls_cert_path' })
      if (!dockerTls.keyValid) issues.push({ level: 'error', code: 'invalid_tls_key_path' })
    }
    if (allowForceRekeyEnabled) {
      issues.push({ level: 'warning', code: 'shared_secret_force_rekey_notice', opsOnly: true })
    }
    limits = validateServerLimitsAndLogs(issues, input)
  }

  return {
    resolvedNodeSecretsFile,
    serverYamlNodeSecretsPath,
    allowForceRekeyEnabled,
    ...limits,
    rawTlsCertPath,
    rawTlsKeyPath,
    tlsCertPath,
    tlsKeyPath,
    sandboxTlsCertPath,
    sandboxTlsKeyPath,
    dockerTls,
  }
}

export function resolveAgentSignalEndpoint(
  issues,
  { scope, isLocal, localPort, portalHostPort, parsedAgentPortal, effectiveAgentSignalAuthMode, input },
) {
  if (scope !== 'agent') {
    return isLocal ? `ws://127.0.0.1:${localPort}/ws` : `wss://${portalHostPort}/ws`
  }

  const derivedScheme = parsedAgentPortal.valid && parsedAgentPortal.scheme === 'http' ? 'ws' : 'wss'
  const derivedHostPort = parsedAgentPortal.valid ? parsedAgentPortal.hostPort : 'portal.example.com'
  const derivedHostname = parsedAgentPortal.valid ? parsedAgentPortal.hostname : 'portal.example.com'
  let signalUrl = `${derivedScheme}://${derivedHostPort}/ws`
  let effectiveSigScheme = derivedScheme
  let effectiveSigHostname = derivedHostname
  let signalFromOverride = false

  const sigOverrideRes = parseSignalUrlOverrideStrict(String(input.agentSignalUrlOverride ?? ''))
  if (!sigOverrideRes.empty) {
    signalFromOverride = true
    if (!sigOverrideRes.valid) {
      issues.push({ level: 'error', code: 'invalid_signal_url', opsOnly: true })
    } else {
      signalUrl = sigOverrideRes.url
      effectiveSigScheme = sigOverrideRes.scheme
      effectiveSigHostname = sigOverrideRes.hostname
      if (sigOverrideRes.customPathIgnored) {
        issues.push({ level: 'warning', code: 'signal_url_custom_path_ignored', opsOnly: true })
      }
    }
  }

  // Fail-Closed parity with pkg/agent/agent.go: refuse plaintext non-loopback ws:// with SIGNAL_SECRET.
  if (
    effectiveAgentSignalAuthMode === 'secret' &&
    effectiveSigScheme === 'ws' &&
    (signalFromOverride ? sigOverrideRes.valid : parsedAgentPortal.valid) &&
    !isExactLoopbackHost(effectiveSigHostname)
  ) {
    issues.push({
      level: 'error',
      code: 'insecure_signal_url_with_secret',
      ...(signalFromOverride ? { opsOnly: true } : {}),
    })
  }
  return signalUrl
}

function validateTurnAndVhost(issues, { scope, isReverseProxyTarget, enableTurn, turnUrl, turnUser, turnPass, upstreamHost, sni, rawProxyUrl }) {
  if (scope === 'signal') return
  if (enableTurn) {
    if (!isValidTurnUrl(turnUrl)) {
      issues.push({ level: 'error', code: 'invalid_turn_url', opsOnly: true })
    }
    const turnPassHygiene = validateSecretHygiene(turnPass)
    if (!turnUser || turnPassHygiene === 'empty') {
      issues.push({ level: 'error', code: 'incomplete_turn_credentials', opsOnly: true })
    } else if (turnPassHygiene === 'outer_whitespace') {
      issues.push({ level: 'error', code: 'whitespace_turn_pass', opsOnly: true })
    } else if (turnPassHygiene === 'control_chars') {
      issues.push({ level: 'error', code: 'control_turn_pass', opsOnly: true })
    } else if (isPlaceholderSecret(turnPass)) {
      issues.push({ level: 'error', code: 'placeholder_turn_pass', opsOnly: true })
    }
  }

  const vhostExtra = isReverseProxyTarget ? {} : { opsOnly: true }
  if (upstreamHost && !isValidHostPort(upstreamHost.toLowerCase())) {
    issues.push({ level: 'error', code: 'invalid_upstream_host', ...vhostExtra })
  }
  if (sni && !isValidHostnameOnly(sni.toLowerCase())) {
    issues.push({ level: 'error', code: 'invalid_sni', ...vhostExtra })
  }
  if (rawProxyUrl && !isValidProxyUrl(rawProxyUrl)) {
    issues.push({ level: 'error', code: 'invalid_proxy_url', opsOnly: true })
  }
}

function normalizeValidatedStun(issues, rawStun) {
  if (!isValidStunServers(rawStun)) {
    issues.push({ level: 'error', code: 'invalid_stun_servers', opsOnly: true })
    return ''
  }
  const trimmed = rawStun.trim()
  if (!trimmed) return ''
  const lower = trimmed.toLowerCase()
  if (lower === 'none' || lower === 'off') return lower
  return trimmed.split(',').map((s) => s.trim().toLowerCase()).filter(Boolean).join(',')
}

function resolveDefaultTargetUrl(kind, rawTargetUrl) {
  const trimmed = String(rawTargetUrl || '').trim()
  if (trimmed) return trimmed
  if (kind === 'https_selfsigned') return 'https://192.0.2.10:8006'
  if (kind === 'reverse_proxy') return 'http://127.0.0.1:18080'
  return 'http://127.0.0.1:8080'
}

function resolveAgentTargetConfig(issues, { scope, isLocal, input }) {
  const agentIsDocker = !isLocal && input.agentRuntime === 'docker'
  const isReverseProxyTarget = input.agentTargetKind === 'reverse_proxy'
  const isTargetMode =
    input.agentTargetKind === 'http' ||
    input.agentTargetKind === 'https_selfsigned' ||
    isReverseProxyTarget

  const resolvedTargetUrl = isTargetMode ? resolveDefaultTargetUrl(input.agentTargetKind, input.targetUrl) : ''
  if (scope !== 'signal' && isTargetMode && !/^https?:\/\/\S+$/i.test(resolvedTargetUrl)) {
    issues.push({ level: 'error', code: 'invalid_target_url' })
  }

  const targetIsHttps = /^https:\/\//i.test(resolvedTargetUrl)
  if (scope !== 'signal' && input.agentTargetKind === 'https_selfsigned' && !targetIsHttps) {
    issues.push({ level: 'error', code: 'selfsigned_requires_https_target' })
  }
  const insecureTarget =
    (input.agentTargetKind === 'https_selfsigned' && targetIsHttps) ||
    (isReverseProxyTarget && targetIsHttps && Boolean(input.agentProxyInsecureTarget))

  const dockerTargetUrl =
    agentIsDocker && input.dockerDesktopHost && isTargetMode
      ? resolvedTargetUrl.replace(/^(https?:\/\/)(?:127\.0\.0\.1|localhost)(?=[:/]|$)/i, '$1host.docker.internal')
      : resolvedTargetUrl

  const resolvedDirPath = String(input.dirPath || '/srv/share').trim() || '/srv/share'
  const resolvedFilePath = String(input.filePath || '/srv/share/release.tar.gz').trim() || '/srv/share/release.tar.gz'
  return {
    agentIsDocker,
    isReverseProxyTarget,
    isTargetMode,
    resolvedTargetUrl,
    targetIsHttps,
    insecureTarget,
    dockerTargetUrl,
    resolvedDirPath,
    resolvedFilePath,
    effectiveDirPath: agentIsDocker ? '/srv/share' : resolvedDirPath,
    effectiveFilePath: agentIsDocker ? `/srv/share/${safeDockerFileBasename(resolvedFilePath)}` : resolvedFilePath,
  }
}

function validateAgentRuntimeLimitsAndLogs(issues, { scope, input }) {
  if (scope === 'signal') {
    return { maxStreamsVal: undefined, normalizedStunServers: '', agentLogLevel: 'info', agentLogFormat: 'text' }
  }
  let maxStreamsVal
  const maxStreamsRes = parseOptionalIntInRange(input.maxStreams, 1, 16384)
  if (!maxStreamsRes.valid) issues.push({ level: 'error', code: 'invalid_max_streams', opsOnly: true })
  else if (!maxStreamsRes.empty) maxStreamsVal = maxStreamsRes.value

  const normalizedStunServers = normalizeValidatedStun(issues, String(input.stunServers ?? ''))

  let agentLogLevel = 'info'
  const rawLevel = String(input.agentLogLevel ?? 'info').trim().toLowerCase()
  if (!VALID_LOG_LEVELS.has(rawLevel)) issues.push({ level: 'error', code: 'invalid_agent_log_level', opsOnly: true })
  else agentLogLevel = rawLevel

  let agentLogFormat = 'text'
  const rawFmt = String(input.agentLogFormat ?? 'text').trim().toLowerCase()
  if (!VALID_LOG_FORMATS.has(rawFmt)) issues.push({ level: 'error', code: 'invalid_agent_log_format', opsOnly: true })
  else agentLogFormat = rawFmt

  return { maxStreamsVal, normalizedStunServers, agentLogLevel, agentLogFormat }
}

export function validateAgentOps(issues, { scope, isLocal, input, turnPass }) {
  const target = resolveAgentTargetConfig(issues, { scope, isLocal, input })
  const turnUrl = input.enableTurn ? String(input.turnUrl || '').trim() : ''
  const turnUser = input.enableTurn ? String(input.turnUser || '').trim() : ''
  const upstreamHost = target.isTargetMode ? String(input.upstreamHost || '').trim() : ''
  const sni = target.isTargetMode && target.targetIsHttps ? String(input.sni || '').trim() : ''
  const rawProxyUrl = target.isTargetMode ? String(input.proxyUrl ?? '') : ''

  validateTurnAndVhost(issues, {
    scope,
    isReverseProxyTarget: target.isReverseProxyTarget,
    enableTurn: Boolean(input.enableTurn),
    turnUrl,
    turnUser,
    turnPass,
    upstreamHost,
    sni,
    rawProxyUrl,
  })
  const limits = validateAgentRuntimeLimitsAndLogs(issues, { scope, input })

  return {
    ...target,
    turnUrl,
    turnUser,
    upstreamHost,
    sni,
    proxyUrl: rawProxyUrl.trim(),
    ...limits,
    iceMdnsDisabled: input.iceMdns === false,
    hideDotfilesDisabled: !target.isTargetMode && input.hideDotfiles === false,
    followSymlinksEnabled: !target.isTargetMode && Boolean(input.followSymlinks),
    fileInlineActiveEnabled: !target.isTargetMode && Boolean(input.fileInlineActive),
  }
}
