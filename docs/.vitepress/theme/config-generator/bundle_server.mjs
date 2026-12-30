/**
 * Signaling Server artifact and Generic Agent Template builders for `generateConfigBundle`.
 * Zero DOM or Node.js runtime dependencies.
 */

import { buildCliCommand, buildYamlLines, envValue, shQuote, yamlQuote } from './formatters.mjs'
import { DEFAULT_PAGE_BASE_URL, buildAgentHandoffUrl } from './presets.mjs'
import { renderServerYaml, resolveServerProxyConfig } from './server_proxy_yaml.mjs'
import { buildServerCaddySnippet, buildServerNginxSnippet } from './templates_proxy.mjs'
import {
  buildAgentDockerCompose,
  buildServerDockerCompose,
  buildServerSystemd,
} from './templates_runtime.mjs'
import { posixDirname, splitHostAndPort } from './validators.mjs'

const PROTECTED_SECRET_DIRS = new Set([
  '/',
  '.',
  '/etc',
  '/etc/webrtc-gateway',
  '/var',
  '/var/lib',
  '/var/lib/webrtc-gateway',
  '/tmp',
  '/var/tmp',
  '/run',
  '/root',
])

function resolveServerAddr({ isLocal, localPort, directTls, serverIsDocker }) {
  if (isLocal) return `127.0.0.1:${localPort}`
  if (directTls) return serverIsDocker ? '0.0.0.0:8443' : '0.0.0.0:443'
  return serverIsDocker ? '0.0.0.0:8888' : '127.0.0.1:8888'
}

function buildServerYamlEntries(ctx) {
  const {
    isLocal,
    serverAddr,
    portalOrigin,
    sandboxOrigin,
    allowSameSiteSandbox,
    useNodeSecrets,
    serverYamlNodeSecretsPath,
    allowForceRekeyEnabled,
    directTls,
    serverYamlCertPath,
    serverYamlKeyPath,
    trustedProxies,
    clientIpHeader,
    maxIpConnsVal,
    maxIpMsgsVal,
    enableMetrics,
    serverMetricsAddrHost,
    serverMetricsAddrYaml,
    serverLogLevel,
    serverLogFormat,
  } = ctx

  const shared = [
    ...(maxIpConnsVal !== undefined ? [['max_ip_conns', maxIpConnsVal]] : []),
    ...(maxIpMsgsVal !== undefined ? [['max_ip_msgs', maxIpMsgsVal]] : []),
    ...(enableMetrics ? [['metrics_addr', isLocal ? serverMetricsAddrHost : serverMetricsAddrYaml]] : []),
    ...(serverLogLevel !== 'info' ? [['log_level', serverLogLevel]] : []),
    ...(serverLogFormat === 'json' ? [['log_format', 'json']] : []),
  ]
  if (isLocal) {
    return [['addr', serverAddr], ['dev', true], ...shared]
  }
  return [
    ['addr', serverAddr],
    ['portal_origin', portalOrigin],
    ['sandbox_origin', sandboxOrigin],
    ...(allowSameSiteSandbox ? [['allow_same_site_sandbox', true]] : []),
    ['bound_keys_file', '/var/lib/webrtc-gateway/bound-keys.json'],
    ...(useNodeSecrets ? [['node_secrets_file', serverYamlNodeSecretsPath]] : []),
    ...(allowForceRekeyEnabled ? [['allow_force_rekey', true]] : []),
    ...(directTls
      ? [
          ['tls_cert', serverYamlCertPath],
          ['tls_key', serverYamlKeyPath],
        ]
      : []),
    ...(trustedProxies ? [['trusted_proxies', trustedProxies]] : []),
    ...(clientIpHeader ? [['client_ip_header', clientIpHeader]] : []),
    ...shared,
  ]
}

function buildServerCliFlags(ctx) {
  const {
    isLocal,
    serverAddr,
    portalOrigin,
    sandboxOrigin,
    allowSameSiteSandbox,
    useNodeSecrets,
    resolvedNodeSecretsFile,
    allowForceRekeyEnabled,
    directTls,
    tlsCertPath,
    tlsKeyPath,
    trustedProxies,
    clientIpHeader,
    maxIpConnsVal,
    maxIpMsgsVal,
    enableMetrics,
    serverMetricsAddrHost,
    serverLogLevel,
    serverLogFormat,
  } = ctx

  const shared = [
    ...(maxIpConnsVal !== undefined ? [['-max-ip-conns', String(maxIpConnsVal)]] : []),
    ...(maxIpMsgsVal !== undefined ? [['-max-ip-msgs', String(maxIpMsgsVal)]] : []),
    ...(enableMetrics ? [['-metrics-addr', serverMetricsAddrHost]] : []),
    ...(serverLogLevel !== 'info' ? [['-log-level', serverLogLevel]] : []),
    ...(serverLogFormat === 'json' ? [['-log-format', 'json']] : []),
  ]
  if (isLocal) {
    return [['-addr', serverAddr], '-dev', ...shared]
  }
  return [
    ['-addr', serverAddr],
    ['-portal-origin', portalOrigin],
    ['-sandbox-origin', sandboxOrigin],
    ...(allowSameSiteSandbox ? ['-allow-same-site-sandbox'] : []),
    ['-bound-keys-file', '/var/lib/webrtc-gateway/bound-keys.json'],
    ...(useNodeSecrets ? [['-node-secrets-file', resolvedNodeSecretsFile]] : []),
    ...(allowForceRekeyEnabled ? ['-allow-force-rekey'] : []),
    ...(directTls
      ? [
          ['-tls-cert', tlsCertPath],
          ['-tls-key', tlsKeyPath],
        ]
      : []),
    ...(trustedProxies ? [['-trusted-proxies', trustedProxies]] : []),
    ...(clientIpHeader ? [['-client-ip-header', clientIpHeader]] : []),
    ...shared,
  ]
}

function buildServerCheckAndStart({ isLocal, serverIsDocker, useNodeSecrets, hasServerEnv, signalSecret }) {
  const checkCmd = isLocal
    ? `SIGNAL_SECRET=${shQuote(signalSecret)} ./signal -config server.yaml -check`
    : serverIsDocker
      ? 'docker compose run --rm signal -check'
      : useNodeSecrets
        ? 'sudo -u p2pgw /usr/local/bin/signal -config /etc/webrtc-gateway/server.yaml -check'
        : 'sudo -u p2pgw env SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret /usr/local/bin/signal -config /etc/webrtc-gateway/server.yaml -check'

  let dockerStartCmd
  if (useNodeSecrets) {
    dockerStartCmd = [
      'sudo chown 10001:10001 ./node-secrets.yaml',
      'sudo chmod 0600 ./node-secrets.yaml',
      checkCmd,
      'docker compose up -d',
    ].join('\n')
  } else if (hasServerEnv) {
    dockerStartCmd = `chmod 600 .env\n${checkCmd}\ndocker compose up -d`
  } else {
    dockerStartCmd = `${checkCmd}\ndocker compose up -d`
  }
  return { checkCmd, dockerStartCmd }
}

function buildServerSecretSetup({ useNodeSecrets, resolvedNodeSecretsFile, serverNodeSecretsYaml, signalSecret }) {
  if (!useNodeSecrets) {
    return [
      'id -u p2pgw >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin p2pgw',
      'install -d -m 0700 -o p2pgw -g p2pgw /etc/webrtc-gateway /var/lib/webrtc-gateway',
      'install -m 0600 /dev/null /etc/webrtc-gateway/signal.secret',
      `(umask 077 && printf '%s' ${shQuote(signalSecret)} > /etc/webrtc-gateway/signal.secret)`,
      'chown -R p2pgw:p2pgw /etc/webrtc-gateway /var/lib/webrtc-gateway',
      'chmod 0600 /etc/webrtc-gateway/signal.secret',
    ].join('\n')
  }

  const parentDir = posixDirname(resolvedNodeSecretsFile)
  const needsCustomDir = Boolean(parentDir) && !PROTECTED_SECRET_DIRS.has(parentDir)
  return [
    'id -u p2pgw >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin p2pgw',
    'install -d -m 0700 -o p2pgw -g p2pgw /etc/webrtc-gateway /var/lib/webrtc-gateway',
    ...(needsCustomDir
      ? [`[ -d ${shQuote(parentDir)} ] || (umask 022 && install -d -m 0755 ${shQuote(parentDir)})`]
      : []),
    `install -m 0600 /dev/null ${shQuote(resolvedNodeSecretsFile)}`,
    `(umask 077 && cat <<'EOF' > ${shQuote(resolvedNodeSecretsFile)}`,
    serverNodeSecretsYaml.trimEnd(),
    'EOF',
    ')',
    'chown -R p2pgw:p2pgw /etc/webrtc-gateway /var/lib/webrtc-gateway',
    `chown p2pgw:p2pgw ${shQuote(resolvedNodeSecretsFile)}`,
    `chmod 0600 ${shQuote(resolvedNodeSecretsFile)}`,
  ].join('\n')
}

function buildServerReverseProxy(issues, ctx) {
  const {
    scope,
    isLocal,
    tlsMode,
    portalHostPort,
    sandboxServerName,
    sandboxPort,
    rawTlsCertPath,
    rawTlsKeyPath,
    sandboxTlsCertPath,
    sandboxTlsKeyPath,
    allowSameSiteSandbox,
    isWildcardSandbox,
  } = ctx

  if (scope === 'agent' || isLocal) {
    return { reverseProxyConfig: '', reverseProxyKind: '' }
  }
  const portalParts = splitHostAndPort(portalHostPort)
  if (tlsMode === 'nginx') {
    return {
      reverseProxyKind: 'nginx',
      reverseProxyConfig: buildServerNginxSnippet({
        portalHost: portalParts.host,
        portalPort: portalParts.port,
        sandboxServerName,
        sandboxPort,
        tlsCertPath: rawTlsCertPath,
        tlsKeyPath: rawTlsKeyPath,
        sandboxTlsCertPath,
        sandboxTlsKeyPath,
        upstreamAddr: '127.0.0.1:8888',
        separateCerts: !allowSameSiteSandbox,
      }),
    }
  }
  if (tlsMode === 'caddy') {
    if (portalParts.port === '80' || sandboxPort === '80') {
      issues.push({ level: 'error', code: 'caddy_https_port_80' })
    }
    return {
      reverseProxyKind: 'caddy',
      reverseProxyConfig: buildServerCaddySnippet({
        portalHost: portalParts.host,
        portalPort: portalParts.port,
        sandboxServerName,
        sandboxPort,
        isWildcard: isWildcardSandbox,
        upstreamAddr: '127.0.0.1:8888',
      }),
    }
  }
  return { reverseProxyConfig: '', reverseProxyKind: '' }
}

export function buildAgentTemplate({
  isLocal,
  portalOriginValid,
  portalOrigin,
  portalHostPort,
  signalUrl,
  pageBaseUrl,
  useNodeSecrets,
  maskTemplateSecrets,
  signalSecret,
  imageTag,
}) {
  const agentHandoffUrl =
    !isLocal && portalOriginValid
      ? buildAgentHandoffUrl({
          pageBaseUrl: pageBaseUrl || DEFAULT_PAGE_BASE_URL,
          portalOrigin,
        })
      : ''

  const templateMasked = useNodeSecrets ? true : maskTemplateSecrets !== false
  const templateSignalSecret = templateMasked
    ? useNodeSecrets
      ? '<per-node-secret-from-node-secrets.yaml>'
      : '<ask-server-ops-for-SIGNAL_SECRET>'
    : signalSecret
  const templateAccessSecretPlaceholder = '<set-your-own-strong-visitor-password>'
  const templateNodeId = 'my-app'
  const templateSignalUrl = isLocal ? signalUrl : `wss://${portalHostPort}/ws`
  const templatePortalOrigin = isLocal ? portalOrigin : `https://${portalHostPort}`

  const yaml = [
    '# Generic Intranet Agent Template (paired with this Signaling Server)',
    '# Replace node_id and target_url (or switch to dir_path / file_path) for each intranet service.',
    '# Pass SIGNAL_SECRET and ACCESS_SECRET via .env or *_FILE — never commit secrets to Git.',
    buildYamlLines([
      ['node_id', templateNodeId],
      ['signal_url', templateSignalUrl],
      ['identity_key', `/var/lib/webrtc-gateway/${templateNodeId}.ed25519.key`],
      ['target_url', 'http://127.0.0.1:8080'],
      ['portal_url', templatePortalOrigin],
    ]),
    '',
  ].join('\n')

  const env = [
    `SIGNAL_SECRET=${templateMasked ? templateSignalSecret : envValue(templateSignalSecret)}`,
    `ACCESS_SECRET=${templateAccessSecretPlaceholder}`,
    '',
  ].join('\n')

  const dockerCompose = buildAgentDockerCompose({
    imageTag,
    nodeId: templateNodeId,
    agentTargetKind: 'http',
    dirPath: '/srv/share',
    filePath: '/srv/share/release.tar.gz',
    dockerDesktopHost: false,
    hasEnv: true,
    enableMetrics: false,
  })

  const cli = buildCliCommand(
    './agent',
    [
      ['-id', templateNodeId],
      ['-signal', templateSignalUrl],
      ['-target', 'http://127.0.0.1:8080'],
      ['-identity-key', `/var/lib/webrtc-gateway/${templateNodeId}.ed25519.key`],
      ['-portal-url', templatePortalOrigin],
    ],
    [
      ['SIGNAL_SECRET', templateSignalSecret],
      ['ACCESS_SECRET', templateAccessSecretPlaceholder],
    ],
  )

  return {
    agentHandoffUrl,
    agentTemplate: { yaml, env, dockerCompose, cli, handoffUrl: agentHandoffUrl, masked: templateMasked },
  }
}

function buildServerCommonParams(ctx, trustedProxies, clientIpHeader) {
  const { isLocal, localPort, directTls, serverIsDocker, useNodeSecrets, input, origins, serverOps } = ctx
  const serverAddr = resolveServerAddr({ isLocal, localPort, directTls, serverIsDocker })
  const serverMetricsAddrHost = isLocal && localPort === '9090' ? '127.0.0.1:9092' : '127.0.0.1:9090'
  const serverMetricsAddrYaml = serverIsDocker ? '0.0.0.0:9090' : serverMetricsAddrHost
  const serverYamlCertPath =
    serverIsDocker && serverOps.dockerTls ? serverOps.dockerTls.containerCertPath : serverOps.tlsCertPath
  const serverYamlKeyPath =
    serverIsDocker && serverOps.dockerTls ? serverOps.dockerTls.containerKeyPath : serverOps.tlsKeyPath
  return {
    isLocal, serverAddr, portalOrigin: origins.portalOrigin, sandboxOrigin: origins.sandboxOrigin,
    allowSameSiteSandbox: origins.allowSameSiteSandbox, useNodeSecrets,
    serverYamlNodeSecretsPath: serverOps.serverYamlNodeSecretsPath,
    resolvedNodeSecretsFile: serverOps.resolvedNodeSecretsFile,
    allowForceRekeyEnabled: serverOps.allowForceRekeyEnabled, directTls,
    serverYamlCertPath, serverYamlKeyPath, tlsCertPath: serverOps.tlsCertPath, tlsKeyPath: serverOps.tlsKeyPath,
    trustedProxies, clientIpHeader, maxIpConnsVal: serverOps.maxIpConnsVal, maxIpMsgsVal: serverOps.maxIpMsgsVal,
    enableMetrics: Boolean(input.enableMetrics), serverMetricsAddrHost, serverMetricsAddrYaml,
    serverLogLevel: serverOps.serverLogLevel, serverLogFormat: serverOps.serverLogFormat,
  }
}

function buildNodeSecretsYaml({ useNodeSecrets, scope, nodeIdValid, nodeId, signalSecret }) {
  if (!useNodeSecrets) return ''
  const exampleNode = scope === 'signal' || !nodeIdValid ? 'my-app' : nodeId
  return [
    '# Per-node signaling admission secrets (chmod 0600, never commit to Git)',
    '# Each node_id maps to an independent >= 16-byte secret; add one line per intranet Agent.',
    `${yamlQuote(exampleNode)}: ${yamlQuote(signalSecret)}`,
    '',
  ].join('\n')
}

export function buildServerArtifacts(issues, ctx) {
  const {
    scope, isLocal, imageTag, nodeId, nodeIdValid, signalSecret,
    directTls, serverIsDocker, useNodeSecrets, input, origins, serverOps,
  } = ctx

  const { trustedProxies, clientIpHeader } = resolveServerProxyConfig({
    isLocal, scope, tlsMode: input.tlsMode, serverIsDocker,
    cdnTrustedProxies: input.cdnTrustedProxies, cdnHeader: input.cdnHeader,
  })
  const common = buildServerCommonParams(ctx, trustedProxies, clientIpHeader)
  const serverYaml = renderServerYaml({ useNodeSecrets, entries: buildServerYamlEntries(common), trustedProxies, yamlQuote })
  const hasServerEnv = !useNodeSecrets
  const serverNodeSecretsYaml = buildNodeSecretsYaml({ useNodeSecrets, scope, nodeIdValid, nodeId, signalSecret })

  const { checkCmd, dockerStartCmd } = buildServerCheckAndStart({
    isLocal, serverIsDocker, useNodeSecrets, hasServerEnv, signalSecret,
  })
  const { reverseProxyConfig, reverseProxyKind } = buildServerReverseProxy(issues, {
    scope, isLocal, tlsMode: input.tlsMode, portalHostPort: origins.portalHostPort,
    sandboxServerName: origins.sandboxServerName, sandboxPort: origins.sandboxPort,
    rawTlsCertPath: serverOps.rawTlsCertPath, rawTlsKeyPath: serverOps.rawTlsKeyPath,
    sandboxTlsCertPath: serverOps.sandboxTlsCertPath, sandboxTlsKeyPath: serverOps.sandboxTlsKeyPath,
    allowSameSiteSandbox: origins.allowSameSiteSandbox, isWildcardSandbox: origins.isWildcardSandbox,
  })

  return {
    hasServerEnv,
    reverseProxyKind,
    server: {
      yaml: serverYaml,
      env: hasServerEnv ? `SIGNAL_SECRET=${envValue(signalSecret)}\n` : '',
      nodeSecretsYaml: serverNodeSecretsYaml,
      dockerCompose: buildServerDockerCompose({
        imageTag, directTls, tlsCertPath: serverOps.rawTlsCertPath, tlsKeyPath: serverOps.rawTlsKeyPath,
        dockerTls: serverOps.dockerTls, hasEnv: hasServerEnv, useNodeSecrets,
        enableMetrics: Boolean(input.enableMetrics),
      }),
      dockerStartCmd,
      systemd: buildServerSystemd({ bindLowPort: directTls, useNodeSecrets }),
      secretSetup: buildServerSecretSetup({
        useNodeSecrets, resolvedNodeSecretsFile: serverOps.resolvedNodeSecretsFile,
        serverNodeSecretsYaml, signalSecret,
      }),
      cli: buildCliCommand('./signal', buildServerCliFlags(common), useNodeSecrets ? [] : [['SIGNAL_SECRET', signalSecret]]),
      checkCmd,
      reverseProxyConfig,
    },
  }
}
