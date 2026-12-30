import type { ConfigFormState } from './types'

function isNonEmpty(val: unknown): boolean {
  return String(val ?? '').trim() !== ''
}

function countTrue(flags: readonly boolean[]): number {
  let total = 0
  for (const flag of flags) {
    if (flag) total++
  }
  return total
}

export function countServerOpsActive(form: ConfigFormState, isLocal: boolean): number {
  if (form.scope === 'agent') return 0
  return countTrue([
    !isLocal && form.signalAuthMode === 'node_secrets',
    !isLocal && form.signalAuthMode === 'shared_secret' && Boolean(form.allowForceRekey),
    isNonEmpty(form.maxIpConns),
    isNonEmpty(form.maxIpMsgs),
    form.serverLogLevel !== 'info',
    form.serverLogFormat !== 'text',
    form.scope === 'signal' && Boolean(form.enableMetrics),
  ])
}

function countAgentTargetOpsActive(form: ConfigFormState, targetIsHttps: boolean): number {
  const isStatic = form.agentTargetKind === 'dir' || form.agentTargetKind === 'file'
  const isHttp = form.agentTargetKind === 'http' || form.agentTargetKind === 'https_selfsigned'
  return countTrue([
    isStatic && form.hideDotfiles === false,
    isStatic && Boolean(form.followSymlinks),
    isHttp && isNonEmpty(form.upstreamHost),
    isHttp && targetIsHttps && isNonEmpty(form.sni),
    !isStatic && isNonEmpty(form.proxyUrl),
  ])
}

export function countAgentOpsActive(form: ConfigFormState, targetIsHttps: boolean): number {
  if (form.scope === 'signal') return 0
  const baseCount = countTrue([
    form.scope === 'agent' && isNonEmpty(form.agentSignalUrlOverride),
    form.scope === 'agent' && form.agentSignalAuthMode === 'anonymous',
    Boolean(form.enableTurn),
    isNonEmpty(form.maxStreams),
    isNonEmpty(form.stunServers),
    form.iceMdns === false,
    form.agentLogLevel !== 'info',
    form.agentLogFormat !== 'text',
    Boolean(form.enableMetrics),
    Boolean(form.crossOriginIsolated),
    Boolean(form.includeShareLinkCmd),
  ])
  return baseCount + countAgentTargetOpsActive(form, targetIsHttps)
}

export function countOpsActive(
  form: ConfigFormState,
  isLocal: boolean,
  targetIsHttps: boolean,
): number {
  return countServerOpsActive(form, isLocal) + countAgentOpsActive(form, targetIsHttps)
}
