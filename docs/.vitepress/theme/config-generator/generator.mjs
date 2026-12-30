/**
 * Pure configuration generator core for WebRTC Gateway.
 *
 * Shared by the VitePress interactive UI (`ConfigGenerator.vue`) and automated
 * Node + Go strict schema (`KnownFields(true)`) cross-validation tests.
 * Zero DOM or Node.js runtime dependencies.
 */

import { buildAgentArtifacts } from './bundle_agent.mjs'
import { buildAgentTemplate, buildServerArtifacts } from './bundle_server.mjs'
import {
  resolveAgentSignalEndpoint,
  resolveOriginsAndDomains,
  validateAgentIdentityAndAccess,
  validateAgentOps,
  validateServerOps,
  validateSignalSecret,
} from './bundle_validate.mjs'
import {
  DEFAULT_TLS_CERT_PATH,
  DEFAULT_TLS_KEY_PATH,
  createDefaultInputWithTag,
} from './presets.mjs'
import { normalizeLocalPort, normalizeNodeId } from './validators.mjs'

export const DEFAULT_IMAGE_TAG = 'v5.1.1'

export { PRESETS, ROLE_PRESETS, buildAgentHandoffUrl, parseGeneratorQueryParams } from './presets.mjs'
export { shQuote, yamlQuote } from './formatters.mjs'
export {
  approximateRegistrableDomain,
  cleanHostInput,
  deriveSameSiteSandboxBase,
  isExactLoopbackHost,
  isPlaceholderSecret,
  isValidStunServers,
  parseOptionalIntInRange,
  parsePortalUrlStrict,
  parseSignalUrlOverrideStrict,
  splitHostAndPort,
  validateSecretHygiene,
} from './validators.mjs'

export function createDefaultInput(presetKey = 'tier1-dual-domain') {
  return createDefaultInputWithTag(presetKey, DEFAULT_IMAGE_TAG)
}

function normalizeBundleContext(rawInput) {
  const input = { ...createDefaultInput(), ...rawInput }
  const usesSingleDefaultCert =
    input.tlsMode === 'direct_tls' ||
    input.tlsMode === 'cdn' ||
    (input.tlsMode === 'nginx' && input.domainTier === 'tier2_samesite')
  if (rawInput.tlsCertPath === undefined && usesSingleDefaultCert) {
    input.tlsCertPath = DEFAULT_TLS_CERT_PATH
  }
  if (rawInput.tlsKeyPath === undefined && usesSingleDefaultCert) {
    input.tlsKeyPath = DEFAULT_TLS_KEY_PATH
  }
  const scope = input.scope === 'signal' || input.scope === 'agent' ? input.scope : 'both'
  const profile = input.profile === 'ops' ? 'ops' : 'simple'
  // Enforce local mode strictly for `scope === 'both'` so switching roles from `local-try` never leaks local state.
  const isLocal = scope === 'both' && input.mode === 'local'
  const imageTag = String(input.imageTag || DEFAULT_IMAGE_TAG).trim() || DEFAULT_IMAGE_TAG
  const localPort = normalizeLocalPort(input.localPort)
  const nodeId = scope === 'signal' ? 'my-app' : normalizeNodeId(input.nodeId) || 'my-app'
  const effectiveSignalAuthMode =
    isLocal || input.signalAuthMode !== 'node_secrets' ? 'shared_secret' : 'node_secrets'
  const effectiveAgentSignalAuthMode =
    scope === 'agent' && input.agentSignalAuthMode === 'anonymous' ? 'anonymous' : 'secret'

  return {
    input,
    scope,
    profile,
    isLocal,
    imageTag,
    localPort,
    nodeId,
    effectiveSignalAuthMode,
    effectiveAgentSignalAuthMode,
    signalSecret: String(input.signalSecret ?? ''),
    accessSecret: String(input.accessSecret ?? ''),
    turnPass: String(input.turnPass ?? ''),
    directTls: scope !== 'agent' && !isLocal && (input.tlsMode === 'direct_tls' || input.tlsMode === 'cdn'),
    serverIsDocker: !isLocal && input.serverRuntime === 'docker',
    useNodeSecrets: !isLocal && effectiveSignalAuthMode === 'node_secrets',
  }
}

/**
 * Generates validated, ready-to-use server + agent configurations, public & intranet
 * reverse-proxy snippets, DNS checklists, secret-free Agent handoff URLs, and pre-flight `-check` commands.
 */
export function generateConfigBundle(rawInput = {}) {
  const base = normalizeBundleContext(rawInput)
  const { input, scope, profile, isLocal, imageTag, localPort, nodeId } = base
  const issues = []

  if (scope !== 'agent' || base.effectiveAgentSignalAuthMode === 'secret') {
    validateSignalSecret(issues, base.signalSecret, scope === 'both')
  } else {
    issues.push({ level: 'warning', code: 'agent_anonymous_signal_notice', opsOnly: true })
  }

  const nodeIdValid = validateAgentIdentityAndAccess(issues, {
    scope, nodeId, accessMode: input.accessMode, accessSecret: base.accessSecret,
  })
  const origins = resolveOriginsAndDomains(issues, { scope, isLocal, localPort, input })
  const serverOps = validateServerOps(issues, { ...base })
  const { hasServerEnv, reverseProxyKind, server } = buildServerArtifacts(issues, {
    ...base, nodeIdValid, origins, serverOps,
  })

  const signalUrl = resolveAgentSignalEndpoint(issues, {
    scope, isLocal, localPort, portalHostPort: origins.portalHostPort,
    parsedAgentPortal: origins.parsedAgentPortal,
    effectiveAgentSignalAuthMode: base.effectiveAgentSignalAuthMode, input,
  })
  const agentOps = validateAgentOps(issues, { scope, isLocal, input, turnPass: base.turnPass })
  const { hasAgentEnv, agentReverseProxyKind, agent } = buildAgentArtifacts(issues, {
    ...base, portalOrigin: origins.portalOrigin, signalUrl, agentOps,
  })
  const { agentHandoffUrl, agentTemplate } = buildAgentTemplate({
    isLocal, portalOriginValid: origins.portalOriginValid, portalOrigin: origins.portalOrigin,
    portalHostPort: origins.portalHostPort, signalUrl, pageBaseUrl: input.pageBaseUrl,
    useNodeSecrets: base.useNodeSecrets, maskTemplateSecrets: input.maskTemplateSecrets,
    signalSecret: base.signalSecret, imageTag,
  })

  return {
    meta: {
      scope, profile, isLocal, portalOrigin: origins.portalOrigin, sandboxOrigin: origins.sandboxOrigin,
      signalUrl, visitorUrl: `${origins.portalOrigin}/#${nodeId}`, nodeId,
      certRequirementCode: origins.certRequirementCode, reverseProxyKind, agentReverseProxyKind,
      directTls: base.directTls, targetIsHttps: agentOps.targetIsHttps,
      signalAuthMode: base.effectiveSignalAuthMode, agentSignalAuthMode: base.effectiveAgentSignalAuthMode,
      hasServerEnv, hasAgentEnv, agentHandoffUrl,
    },
    issues, dnsRecords: origins.dnsRecords, server, agent, agentTemplate,
  }
}
