/**
 * Intranet Agent artifact builders (YAML, `.env`, Docker Compose, systemd, CLI,
 * `-check`, `-mint-link`, and intranet reverse-proxy snippets) for `generateConfigBundle`.
 * Zero DOM or Node.js runtime dependencies.
 */

import { buildCliCommand, buildYamlLines, envValue, shQuote } from './formatters.mjs'
import {
  buildAgentApacheSnippet,
  buildAgentCaddySnippet,
  buildAgentNginxSnippet,
} from './templates_proxy.mjs'
import { buildAgentDockerCompose, buildAgentSystemd } from './templates_runtime.mjs'
import {
  PROXY_PREFIX_RE,
  normalizeStripPrefix,
  parseHttpUrlParts,
  splitHostAndPort,
} from './validators.mjs'

function buildAgentReverseProxy(issues, { scope, isReverseProxyTarget, input, resolvedTargetUrl, upstreamHost }) {
  if (scope === 'signal' || !isReverseProxyTarget) {
    return { agentReverseProxyConfig: '', agentReverseProxyKind: '' }
  }
  const sw = ['nginx', 'caddy', 'apache'].includes(input.agentProxySoftware)
    ? input.agentProxySoftware
    : 'nginx'

  const backendUrl = String(input.agentProxyBackendUrl || '').trim() || 'http://127.0.0.1:8080'
  if (!/^https?:\/\/\S+$/i.test(backendUrl)) {
    issues.push({ level: 'error', code: 'invalid_proxy_backend_url' })
  }
  const stripPrefix = normalizeStripPrefix(input.agentProxyStripPrefix)
  if (stripPrefix && !PROXY_PREFIX_RE.test(stripPrefix)) {
    issues.push({ level: 'error', code: 'invalid_proxy_strip_prefix' })
  }

  const listenParts = parseHttpUrlParts(resolvedTargetUrl, '18080')
  const backendHttps = /^https:\/\//i.test(backendUrl)
  const vhostName = upstreamHost ? splitHostAndPort(upstreamHost).host : ''
  const proxyParams = {
    listenHost: listenParts.host,
    listenPort: listenParts.port,
    listenHttps: listenParts.isHttps,
    vhostName,
    backendUrl,
    backendHttps,
    backendInsecure: backendHttps && Boolean(input.agentProxyBackendInsecure),
    forceHttpsProto: Boolean(input.agentProxyForceHttpsProto),
    websocket: input.agentProxyWebsocket !== false,
    stripPrefix,
  }

  const agentReverseProxyConfig =
    sw === 'nginx'
      ? buildAgentNginxSnippet(proxyParams)
      : sw === 'caddy'
        ? buildAgentCaddySnippet(proxyParams)
        : buildAgentApacheSnippet(proxyParams)
  return { agentReverseProxyConfig, agentReverseProxyKind: sw }
}

function buildAgentYamlEntries(ctx) {
  const { nodeId, signalUrl, identityKeyPath, portalOrigin, isLocal, input, agentOps, agentMetricsAddrYaml } = ctx
  return [
    ['node_id', nodeId],
    ['signal_url', signalUrl],
    ...(input.accessMode === 'public' ? [['allow_public', true]] : []),
    ...(identityKeyPath ? [['identity_key', identityKeyPath]] : []),
    ...(agentOps.isTargetMode ? [['target_url', agentOps.agentIsDocker ? agentOps.dockerTargetUrl : agentOps.resolvedTargetUrl]] : []),
    ...(input.agentTargetKind === 'dir' ? [['dir_path', agentOps.effectiveDirPath]] : []),
    ...(input.agentTargetKind === 'file' ? [['file_path', agentOps.effectiveFilePath]] : []),
    ...(agentOps.insecureTarget ? [['insecure_target', true]] : []),
    ...(agentOps.hideDotfilesDisabled ? [['hide_dotfiles', false]] : []),
    ...(agentOps.followSymlinksEnabled ? [['follow_symlinks', true]] : []),
    ...(agentOps.fileInlineActiveEnabled ? [['file_inline_active', true]] : []),
    ...(agentOps.upstreamHost ? [['upstream_host', agentOps.upstreamHost]] : []),
    ...(agentOps.sni ? [['sni', agentOps.sni]] : []),
    ...(agentOps.proxyUrl ? [['proxy_url', agentOps.proxyUrl]] : []),
    ...(agentOps.iceMdnsDisabled ? [['ice_mdns', false]] : []),
    ...(agentOps.normalizedStunServers ? [['stun_servers', agentOps.normalizedStunServers]] : []),
    ...(input.enableTurn ? [['turn_url', agentOps.turnUrl], ['turn_user', agentOps.turnUser]] : []),
    ...(agentOps.maxStreamsVal !== undefined ? [['max_streams', agentOps.maxStreamsVal]] : []),
    ...(input.enableMetrics ? [['metrics_addr', agentMetricsAddrYaml]] : []),
    ...(input.crossOriginIsolated ? [['cross_origin_isolated', true]] : []),
    ...(!isLocal ? [['portal_url', portalOrigin]] : []),
    ...(agentOps.agentLogLevel !== 'info' ? [['log_level', agentOps.agentLogLevel]] : []),
    ...(agentOps.agentLogFormat === 'json' ? [['log_format', 'json']] : []),
  ]
}

function buildAgentCliFlags(ctx) {
  const { nodeId, signalUrl, identityKeyPath, portalOrigin, isLocal, input, agentOps, agentMetricsAddrHost } = ctx
  return [
    ['-id', nodeId],
    ['-signal', signalUrl],
    ...(agentOps.isTargetMode ? [['-target', agentOps.resolvedTargetUrl]] : []),
    ...(input.agentTargetKind === 'dir' ? [['-dir', agentOps.resolvedDirPath]] : []),
    ...(input.agentTargetKind === 'file' ? [['-file', agentOps.resolvedFilePath]] : []),
    ...(input.accessMode === 'public' ? ['-allow-public'] : []),
    ...(agentOps.insecureTarget ? ['-insecure-target'] : []),
    ...(agentOps.hideDotfilesDisabled ? ['-hide-dotfiles=false'] : []),
    ...(agentOps.followSymlinksEnabled ? ['-follow-symlinks'] : []),
    ...(agentOps.fileInlineActiveEnabled ? ['-file-inline-active'] : []),
    ...(agentOps.upstreamHost ? [['-upstream-host', agentOps.upstreamHost]] : []),
    ...(agentOps.sni ? [['-sni', agentOps.sni]] : []),
    ...(agentOps.proxyUrl ? [['-proxy', agentOps.proxyUrl]] : []),
    ...(identityKeyPath ? [['-identity-key', identityKeyPath]] : []),
    ...(agentOps.iceMdnsDisabled ? ['-ice-mdns=false'] : []),
    ...(agentOps.normalizedStunServers ? [['-stun-servers', agentOps.normalizedStunServers]] : []),
    ...(input.enableTurn ? [['-turn-url', agentOps.turnUrl], ['-turn-user', agentOps.turnUser]] : []),
    ...(agentOps.maxStreamsVal !== undefined ? [['-max-streams', String(agentOps.maxStreamsVal)]] : []),
    ...(input.enableMetrics ? [['-metrics-addr', agentMetricsAddrHost]] : []),
    ...(input.crossOriginIsolated ? ['-cross-origin-isolated'] : []),
    ...(!isLocal ? [['-portal-url', portalOrigin]] : []),
    ...(agentOps.agentLogLevel !== 'info' ? [['-log-level', agentOps.agentLogLevel]] : []),
    ...(agentOps.agentLogFormat === 'json' ? [['-log-format', 'json']] : []),
  ]
}

function buildAgentCheckCmd({
  isLocal,
  agentIsDocker,
  agentNeedsSignalSecret,
  nodeId,
  accessMode,
  enableTurn,
  signalSecret,
  accessSecret,
  turnPass,
}) {
  const binPath = isLocal ? './agent' : '/usr/local/bin/agent'
  if (agentIsDocker) return { checkCmd: 'docker compose run --rm agent -check', binPath }

  const cfgPath = isLocal ? 'agent.yaml' : `/etc/webrtc-gateway/agent-${nodeId}.yaml`
  const envParts = isLocal
    ? [
        ...(agentNeedsSignalSecret ? [`SIGNAL_SECRET=${shQuote(signalSecret)}`] : []),
        ...(accessMode === 'password' ? [`ACCESS_SECRET=${shQuote(accessSecret)}`] : []),
        ...(enableTurn ? [`TURN_PASS=${shQuote(turnPass)}`] : []),
      ]
    : [
        ...(agentNeedsSignalSecret ? ['SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret'] : []),
        ...(accessMode === 'password' ? [`ACCESS_SECRET_FILE=/etc/webrtc-gateway/access-${nodeId}.secret`] : []),
        ...(enableTurn ? ['TURN_PASS_FILE=/etc/webrtc-gateway/turn.secret'] : []),
      ]
  const checkEnv = envParts.join(' ')
  if (isLocal) {
    return {
      checkCmd: checkEnv ? `${checkEnv} ${binPath} -config ${cfgPath} -check` : `${binPath} -config ${cfgPath} -check`,
      binPath,
    }
  }
  return {
    checkCmd: checkEnv
      ? `sudo -u p2pgw env ${checkEnv} ${binPath} -config ${cfgPath} -check`
      : `sudo -u p2pgw ${binPath} -config ${cfgPath} -check`,
    binPath,
  }
}

function buildAgentSecretSetup({
  agentNeedsSignalSecret,
  nodeId,
  accessMode,
  enableTurn,
  signalSecret,
  accessSecret,
  turnPass,
}) {
  const setupLines = [
    'id -u p2pgw >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin p2pgw',
    'install -d -m 0700 -o p2pgw -g p2pgw /etc/webrtc-gateway /var/lib/webrtc-gateway',
  ]
  const secretFiles = []
  const addSecret = (filePath, value) => {
    setupLines.push(`install -m 0600 /dev/null ${shQuote(filePath)}`)
    setupLines.push(`(umask 077 && printf '%s' ${shQuote(value)} > ${shQuote(filePath)})`)
    secretFiles.push(filePath)
  }
  if (agentNeedsSignalSecret) addSecret('/etc/webrtc-gateway/signal.secret', signalSecret)
  if (accessMode === 'password') addSecret(`/etc/webrtc-gateway/access-${nodeId}.secret`, accessSecret)
  if (enableTurn) addSecret('/etc/webrtc-gateway/turn.secret', turnPass)
  setupLines.push('chown -R p2pgw:p2pgw /etc/webrtc-gateway /var/lib/webrtc-gateway')
  if (secretFiles.length > 0) setupLines.push(`chmod 0600 ${secretFiles.map(shQuote).join(' ')}`)
  return setupLines.join('\n')
}

function buildAgentShareLinkCmd({ agentIsDocker, isLocal, agentRuntime, binPath, nodeId, identityKeyPath, portalOrigin }) {
  if (agentIsDocker) {
    return ['docker compose run --rm agent \\', '  -mint-link 24h \\', '  -mint-readonly'].join('\n')
  }
  const agentIsSystemd = !isLocal && agentRuntime === 'systemd'
  return buildCliCommand(agentIsSystemd ? `sudo -u p2pgw ${binPath}` : binPath, [
    ['-id', nodeId],
    ...(identityKeyPath ? [['-identity-key', identityKeyPath]] : []),
    ['-portal-url', portalOrigin],
    ['-mint-link', '24h'],
    '-mint-readonly',
  ])
}

export function buildAgentArtifacts(issues, ctx) {
  const {
    scope, isLocal, localPort, imageTag, nodeId, portalOrigin, signalUrl,
    effectiveAgentSignalAuthMode, signalSecret, accessSecret, turnPass, input, agentOps,
  } = ctx

  const { agentReverseProxyConfig, agentReverseProxyKind } = buildAgentReverseProxy(issues, {
    scope, isReverseProxyTarget: agentOps.isReverseProxyTarget, input,
    resolvedTargetUrl: agentOps.resolvedTargetUrl, upstreamHost: agentOps.upstreamHost,
  })
  const identityKeyPath = isLocal ? '' : `/var/lib/webrtc-gateway/${nodeId}.ed25519.key`
  const agentMetricsAddrHost = isLocal && localPort === '9091' ? '127.0.0.1:9093' : '127.0.0.1:9091'
  const agentMetricsAddrYaml =
    agentOps.agentIsDocker && Boolean(input.dockerDesktopHost) ? '0.0.0.0:9091' : agentMetricsAddrHost

  const entryCtx = {
    nodeId, signalUrl, identityKeyPath, portalOrigin, isLocal, input, agentOps,
    agentMetricsAddrHost, agentMetricsAddrYaml,
  }
  const agentYaml = [
    '# WebRTC Gateway Agent configuration',
    '# Pass secrets via SIGNAL_SECRET_FILE / ACCESS_SECRET_FILE (or .env in Docker) instead of storing them in YAML.',
    buildYamlLines(buildAgentYamlEntries(entryCtx)),
    '',
  ].join('\n')

  const agentNeedsSignalSecret = effectiveAgentSignalAuthMode === 'secret'
  const agentSecrets = [
    ...(agentNeedsSignalSecret ? [['SIGNAL_SECRET', signalSecret]] : []),
    ...(input.accessMode === 'password' ? [['ACCESS_SECRET', accessSecret]] : []),
    ...(input.enableTurn ? [['TURN_PASS', turnPass]] : []),
  ]
  const hasAgentEnv = agentSecrets.length > 0
  const agentEnv = hasAgentEnv ? `${agentSecrets.map(([k, v]) => `${k}=${envValue(v)}`).join('\n')}\n` : ''
  const agentCli = buildCliCommand('./agent', buildAgentCliFlags(entryCtx), agentSecrets)

  const secretParams = {
    isLocal, agentIsDocker: agentOps.agentIsDocker, agentNeedsSignalSecret, nodeId,
    accessMode: input.accessMode, enableTurn: Boolean(input.enableTurn),
    signalSecret, accessSecret, turnPass,
  }
  const { checkCmd: agentCheckCmd, binPath } = buildAgentCheckCmd(secretParams)
  const agentSecretSetup = buildAgentSecretSetup(secretParams)
  const agentDockerStartCmd = hasAgentEnv
    ? `chmod 600 .env\n${agentCheckCmd}\ndocker compose up -d`
    : `${agentCheckCmd}\ndocker compose up -d`

  return {
    hasAgentEnv,
    agentReverseProxyKind,
    agent: {
      yaml: agentYaml,
      env: agentEnv,
      dockerCompose: buildAgentDockerCompose({
        imageTag, nodeId, agentTargetKind: input.agentTargetKind,
        dirPath: agentOps.resolvedDirPath, filePath: agentOps.resolvedFilePath,
        dockerDesktopHost: Boolean(input.dockerDesktopHost), hasEnv: hasAgentEnv,
        enableMetrics: Boolean(input.enableMetrics),
      }),
      dockerStartCmd: agentDockerStartCmd,
      systemd: buildAgentSystemd({
        nodeId, accessMode: input.accessMode, enableTurn: Boolean(input.enableTurn),
        requireSignalSecret: agentNeedsSignalSecret,
      }),
      secretSetup: agentSecretSetup,
      cli: agentCli,
      checkCmd: agentCheckCmd,
      shareLinkCmd: buildAgentShareLinkCmd({
        agentIsDocker: agentOps.agentIsDocker, isLocal, agentRuntime: input.agentRuntime,
        binPath, nodeId, identityKeyPath, portalOrigin,
      }),
      reverseProxyConfig: agentReverseProxyConfig,
    },
  }
}
