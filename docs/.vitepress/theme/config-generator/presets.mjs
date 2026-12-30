/**
 * Default inputs, built-in presets, query-parameter hydration, and secret-free
 * Agent handoff URL builder for the WebRTC Gateway configuration generator.
 * Zero DOM or Node.js runtime dependencies.
 */

import {
  ASCII_CTL_RE,
  parsePortalUrlStrict,
  parseSignalUrlOverrideStrict,
} from './validators.mjs'

export const DEFAULT_PAGE_BASE_URL = 'https://beingnoability.github.io/WebRTC-Gateway/guide/config-generator'
export const DEFAULT_TLS_CERT_PATH = '/etc/webrtc-gateway/certs/fullchain.pem'
export const DEFAULT_TLS_KEY_PATH = '/etc/webrtc-gateway/certs/privkey.pem'

const BASE_DEFAULTS = {
  scope: 'both',
  profile: 'simple',
  mode: 'production',
  domainTier: 'tier1',
  portalDomain: 'portal.example.com',
  sandboxBaseDomain: 'sandbox.example.net',
  sandboxFixedDomain: 'app.example.net',
  sameSiteSandboxBase: 'sbx.example.com',
  tlsMode: 'nginx',
  cdnHeader: 'CF-Connecting-IP',
  cdnTrustedProxies: '192.0.2.0/24,198.51.100.0/24',
  serverRuntime: 'docker',
  signalAuthMode: 'shared_secret',
  nodeSecretsFile: '/etc/webrtc-gateway/node-secrets.yaml',
  allowForceRekey: false,
  maxIpConns: '',
  maxIpMsgs: '',
  serverLogLevel: 'info',
  serverLogFormat: 'text',
  maskTemplateSecrets: true,
  agentRuntime: 'docker',
  agentPortalUrl: 'https://portal.example.com',
  agentSignalUrlOverride: '',
  agentSignalAuthMode: 'secret',
  agentTargetKind: 'http',
  targetUrl: 'http://127.0.0.1:8080',
  agentProxySoftware: 'nginx',
  agentProxyBackendUrl: 'http://127.0.0.1:8080',
  agentProxyInsecureTarget: false,
  agentProxyBackendInsecure: false,
  agentProxyForceHttpsProto: false,
  agentProxyWebsocket: true,
  agentProxyStripPrefix: '',
  dirPath: '/srv/share',
  filePath: '/srv/share/release.tar.gz',
  fileInlineActive: false,
  hideDotfiles: true,
  followSymlinks: false,
  nodeId: 'my-app',
  accessMode: 'password',
  enableTurn: false,
  turnUrl: 'turn:turn.example.com:3478?transport=udp',
  turnUser: 'relay-user',
  upstreamHost: '',
  sni: '',
  proxyUrl: '',
  maxStreams: '',
  stunServers: '',
  iceMdns: true,
  agentLogLevel: 'info',
  agentLogFormat: 'text',
  enableMetrics: false,
  crossOriginIsolated: false,
  includeShareLinkCmd: false,
  dockerDesktopHost: false,
}

export const PRESETS = {
  'tier1-dual-domain': {
    ...BASE_DEFAULTS,
    scope: 'both',
    mode: 'production',
    domainTier: 'tier1',
    tlsMode: 'nginx',
    serverRuntime: 'docker',
    agentRuntime: 'docker',
    agentTargetKind: 'http',
    targetUrl: 'http://127.0.0.1:8080',
    nodeId: 'my-app',
  },
  'tier2-single-domain': {
    ...BASE_DEFAULTS,
    scope: 'both',
    mode: 'production',
    domainTier: 'tier2_samesite',
    tlsMode: 'nginx',
    serverRuntime: 'docker',
    agentRuntime: 'docker',
    agentTargetKind: 'http',
    targetUrl: 'http://127.0.0.1:8080',
    nodeId: 'my-app',
  },
  'tier2-no-wildcard': {
    ...BASE_DEFAULTS,
    scope: 'both',
    mode: 'production',
    domainTier: 'tier2_fixed',
    tlsMode: 'caddy',
    serverRuntime: 'docker',
    agentRuntime: 'docker',
    agentTargetKind: 'http',
    targetUrl: 'http://127.0.0.1:8080',
    nodeId: 'my-app',
  },
  'file-share': {
    ...BASE_DEFAULTS,
    scope: 'both',
    mode: 'production',
    domainTier: 'tier1',
    tlsMode: 'direct_tls',
    serverRuntime: 'systemd',
    agentRuntime: 'systemd',
    agentTargetKind: 'dir',
    nodeId: 'team-files',
    includeShareLinkCmd: true,
  },
  'local-try': {
    ...BASE_DEFAULTS,
    scope: 'both',
    mode: 'local',
    serverRuntime: 'cli',
    agentRuntime: 'cli',
    agentTargetKind: 'http',
    targetUrl: 'http://127.0.0.1:8080',
    nodeId: 'my-app',
  },
}

export const ROLE_PRESETS = {
  'signal-tier1': {
    ...BASE_DEFAULTS,
    scope: 'signal',
    profile: 'ops',
    mode: 'production',
    domainTier: 'tier1',
    tlsMode: 'nginx',
    serverRuntime: 'docker',
    signalAuthMode: 'shared_secret',
  },
  'signal-tier2-samesite': {
    ...BASE_DEFAULTS,
    scope: 'signal',
    profile: 'ops',
    mode: 'production',
    domainTier: 'tier2_samesite',
    tlsMode: 'nginx',
    serverRuntime: 'docker',
    signalAuthMode: 'shared_secret',
  },
  'signal-multi-node': {
    ...BASE_DEFAULTS,
    scope: 'signal',
    profile: 'ops',
    mode: 'production',
    domainTier: 'tier1',
    tlsMode: 'nginx',
    serverRuntime: 'docker',
    signalAuthMode: 'node_secrets',
    enableMetrics: true,
  },
  'agent-web-app': {
    ...BASE_DEFAULTS,
    scope: 'agent',
    profile: 'simple',
    mode: 'production',
    agentRuntime: 'docker',
    agentTargetKind: 'http',
    targetUrl: 'http://127.0.0.1:8080',
    nodeId: 'my-app',
    accessMode: 'password',
  },
  'agent-reverse-proxy': {
    ...BASE_DEFAULTS,
    scope: 'agent',
    profile: 'simple',
    mode: 'production',
    agentRuntime: 'docker',
    agentTargetKind: 'reverse_proxy',
    agentProxySoftware: 'nginx',
    targetUrl: 'http://127.0.0.1:18080',
    agentProxyBackendUrl: 'http://127.0.0.1:8080',
    nodeId: 'my-app',
    accessMode: 'password',
  },
  'agent-file-share': {
    ...BASE_DEFAULTS,
    scope: 'agent',
    profile: 'simple',
    mode: 'production',
    agentRuntime: 'docker',
    agentTargetKind: 'dir',
    dirPath: '/srv/share',
    nodeId: 'team-files',
    accessMode: 'password',
    includeShareLinkCmd: true,
  },
}

function hasOwn(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key)
}

export function createDefaultInputWithTag(presetKey, defaultImageTag) {
  const base =
    (hasOwn(PRESETS, presetKey) && PRESETS[presetKey]) ||
    (hasOwn(ROLE_PRESETS, presetKey) && ROLE_PRESETS[presetKey]) ||
    PRESETS['tier1-dual-domain']
  const usesSingleDefaultCert =
    base.tlsMode === 'direct_tls' ||
    base.tlsMode === 'cdn' ||
    (base.tlsMode === 'nginx' && base.domainTier === 'tier2_samesite')
  return {
    ...base,
    // Never ship static placeholder secrets — browser UI populates high-entropy Web Crypto values on mount.
    signalSecret: '',
    accessSecret: '',
    turnPass: '',
    localPort: '8888',
    tlsCertPath: usesSingleDefaultCert ? DEFAULT_TLS_CERT_PATH : '',
    tlsKeyPath: usesSingleDefaultCert ? DEFAULT_TLS_KEY_PATH : '',
    sandboxTlsCertPath: '',
    sandboxTlsKeyPath: '',
    imageTag: defaultImageTag,
  }
}

/**
 * Parses URL query parameters with a strict public-parameter allowlist (`preset`, `scope`, `profile`,
 * `portal`, `signal`). Never reads or returns secrets, and validates `portal`/`signal` Fail-Closed.
 */
export function parseGeneratorQueryParams(search) {
  const out = {
    preset: undefined,
    scope: undefined,
    profile: undefined,
    portal: undefined,
    signal: undefined,
  }
  const raw = String(search ?? '').trim()
  if (!raw) return out

  const params = new URLSearchParams(raw.startsWith('?') ? raw.slice(1) : raw)
  const preset = params.get('preset')
  if (preset && (hasOwn(PRESETS, preset) || hasOwn(ROLE_PRESETS, preset))) {
    out.preset = preset
  }
  const scope = params.get('scope')
  if (scope === 'both' || scope === 'signal' || scope === 'agent') {
    out.scope = scope
  }
  const profile = params.get('profile')
  if (profile === 'simple' || profile === 'ops') {
    out.profile = profile
  }
  const portalRaw = params.get('portal')
  if (portalRaw) {
    const parsedPortal = parsePortalUrlStrict(portalRaw)
    if (parsedPortal.valid) out.portal = parsedPortal.origin
  }
  const signalRaw = params.get('signal')
  if (signalRaw) {
    const parsedSignal = parseSignalUrlOverrideStrict(signalRaw)
    if (parsedSignal.valid && !parsedSignal.empty) out.signal = parsedSignal.url
  }
  return out
}

/**
 * Builds a secret-free Agent handoff URL (`?scope=agent&portal=...`) for signaling server operators
 * to share with intranet Agent maintainers. Rejects non-http(s) base URLs and invalid portal origins.
 */
export function buildAgentHandoffUrl({
  pageBaseUrl = DEFAULT_PAGE_BASE_URL,
  portalOrigin = '',
  signalUrlOverride = '',
  profile = '',
} = {}) {
  const baseRaw = String(pageBaseUrl ?? '').trim()
  if (!baseRaw || ASCII_CTL_RE.test(baseRaw) || baseRaw.includes('\\') || !/^https?:\/\//i.test(baseRaw)) {
    return ''
  }
  const rawAuthority = baseRaw.replace(/^https?:\/\//i, '').split(/[/?#]/, 1)[0]
  if (!rawAuthority || rawAuthority.includes('@') || rawAuthority.endsWith(':') || /\s/.test(rawAuthority)) {
    return ''
  }
  const portalParsed = parsePortalUrlStrict(portalOrigin)
  if (!portalParsed.valid) return ''

  let urlObj
  try {
    urlObj = new URL(baseRaw)
  } catch {
    return ''
  }
  if ((urlObj.protocol !== 'http:' && urlObj.protocol !== 'https:') || urlObj.username || urlObj.password) {
    return ''
  }
  urlObj.search = ''
  urlObj.hash = ''
  urlObj.searchParams.set('scope', 'agent')
  urlObj.searchParams.set('portal', portalParsed.origin)

  if (signalUrlOverride) {
    const sigParsed = parseSignalUrlOverrideStrict(signalUrlOverride)
    if (sigParsed.valid && !sigParsed.empty) urlObj.searchParams.set('signal', sigParsed.url)
  }
  if (profile === 'simple' || profile === 'ops') {
    urlObj.searchParams.set('profile', profile)
  }
  return urlObj.toString()
}
