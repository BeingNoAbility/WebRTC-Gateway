import type { MESSAGES } from '../../config-generator/i18n.mjs'

export type ScopeKind = 'both' | 'signal' | 'agent'
export type ProfileKind = 'simple' | 'ops'
export type OutputTab = 'server' | 'agent' | 'template'
export type LocaleKind = 'zh' | 'en'

export interface ConfigIssue {
  level: 'error' | 'warning'
  code: string
  opsOnly?: boolean
}

export interface DnsRecord {
  host: string
  type: string
  role: string
}

export interface ConfigFormState {
  scope: ScopeKind
  profile: ProfileKind
  mode: string
  localPort: string
  domainTier: string
  portalDomain: string
  sandboxBaseDomain: string
  sandboxFixedDomain: string
  sameSiteSandboxBase: string
  tlsMode: string
  tlsCertPath: string
  tlsKeyPath: string
  sandboxTlsCertPath: string
  sandboxTlsKeyPath: string
  cdnHeader: string
  cdnTrustedProxies: string
  serverRuntime: string
  signalAuthMode: string
  nodeSecretsFile: string
  allowForceRekey: boolean
  maxIpConns: string
  maxIpMsgs: string
  serverLogLevel: string
  serverLogFormat: string
  maskTemplateSecrets: boolean
  signalSecret: string
  accessSecret: string
  turnPass: string
  agentRuntime: string
  agentPortalUrl: string
  agentSignalUrlOverride: string
  agentSignalAuthMode: string
  agentTargetKind: string
  targetUrl: string
  agentProxySoftware: string
  agentProxyBackendUrl: string
  agentProxyInsecureTarget: boolean
  agentProxyBackendInsecure: boolean
  agentProxyForceHttpsProto: boolean
  agentProxyWebsocket: boolean
  agentProxyStripPrefix: string
  dirPath: string
  filePath: string
  fileInlineActive: boolean
  hideDotfiles: boolean
  followSymlinks: boolean
  nodeId: string
  accessMode: string
  enableTurn: boolean
  turnUrl: string
  turnUser: string
  upstreamHost: string
  sni: string
  proxyUrl: string
  maxStreams: string
  stunServers: string
  iceMdns: boolean
  agentLogLevel: string
  agentLogFormat: string
  enableMetrics: boolean
  crossOriginIsolated: boolean
  includeShareLinkCmd: boolean
  dockerDesktopHost: boolean
  imageTag: string
}

export interface ConfigBundleMeta {
  scope: ScopeKind
  profile: ProfileKind
  isLocal: boolean
  portalOrigin: string
  sandboxOrigin: string
  signalUrl: string
  visitorUrl: string
  nodeId: string
  certRequirementCode: string
  reverseProxyKind: string
  agentReverseProxyKind: string
  directTls: boolean
  targetIsHttps: boolean
  signalAuthMode: string
  agentSignalAuthMode: string
  hasServerEnv: boolean
  hasAgentEnv: boolean
  agentHandoffUrl: string
}

export interface ConfigBundle {
  meta: ConfigBundleMeta
  issues: ConfigIssue[]
  dnsRecords: DnsRecord[]
  server: {
    yaml: string
    env: string
    nodeSecretsYaml: string
    dockerCompose: string
    dockerStartCmd: string
    systemd: string
    secretSetup: string
    cli: string
    checkCmd: string
    reverseProxyConfig: string
  }
  agent: {
    yaml: string
    env: string
    dockerCompose: string
    dockerStartCmd: string
    systemd: string
    secretSetup: string
    cli: string
    checkCmd: string
    shareLinkCmd: string
    reverseProxyConfig: string
  }
  agentTemplate: {
    yaml: string
    env: string
    dockerCompose: string
    cli: string
    handoffUrl: string
    masked: boolean
  }
}

export type ConfigMessages = (typeof MESSAGES)['zh'] &
  Partial<
    Record<
      | 'portalTlsCertPathLabel'
      | 'portalTlsKeyPathLabel'
      | 'sandboxTlsCertPathLabel'
      | 'sandboxTlsKeyPathLabel',
      string
    >
  >
