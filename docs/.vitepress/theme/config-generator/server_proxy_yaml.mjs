/**
 * Helper for resolving Signaling Server `trusted_proxies` / `client_ip_header`
 * and rendering `server.yaml` with Docker Compose bridge narrowing guidance.
 *
 * Pure ES module with zero DOM or Node.js runtime dependencies.
 */

export const DOCKER_BRIDGE_POOL_CIDR = '172.16.0.0/12'
export const DOCKER_BRIDGE_TRUSTED_PROXIES = `127.0.0.0/8,::1/128,${DOCKER_BRIDGE_POOL_CIDR}`

const DOCKER_TRUSTED_PROXIES_COMMENT = [
  '# Covers Docker default bridge pool (172.16.0.0/12); narrow to exact bridge gateway IP (`docker network inspect`)',
  '# if untrusted containers share the network, or match custom Docker default-address-pools (10.x/192.168.x).',
]

export function hasDockerBridgePoolCidr(trustedProxies) {
  return String(trustedProxies ?? '')
    .split(',')
    .some((cidr) => cidr.trim() === DOCKER_BRIDGE_POOL_CIDR)
}

export function resolveServerProxyConfig({
  isLocal,
  scope,
  tlsMode,
  serverIsDocker,
  cdnTrustedProxies,
  cdnHeader,
}) {
  if (isLocal || scope === 'agent') {
    return { trustedProxies: '', clientIpHeader: '' }
  }
  if (tlsMode === 'cdn') {
    return {
      trustedProxies: String(cdnTrustedProxies || '192.0.2.0/24,198.51.100.0/24').trim(),
      clientIpHeader: String(cdnHeader || 'CF-Connecting-IP').trim(),
    }
  }
  if ((tlsMode === 'nginx' || tlsMode === 'caddy') && serverIsDocker) {
    return { trustedProxies: DOCKER_BRIDGE_TRUSTED_PROXIES, clientIpHeader: '' }
  }
  return { trustedProxies: '', clientIpHeader: '' }
}

export function renderServerYaml({ useNodeSecrets, entries, trustedProxies, yamlQuote }) {
  const showBridgeComment = hasDockerBridgePoolCidr(trustedProxies)
  const lines = [
    '# WebRTC Gateway Signaling Server configuration',
    useNodeSecrets
      ? '# Per-node admission secrets are loaded from node_secrets_file (chmod 0600, never commit to Git).'
      : '# Pass SIGNAL_SECRET via SIGNAL_SECRET_FILE or environment variable (never store secrets in Git).',
  ]
  for (const [key, val] of entries) {
    if (val === undefined || val === null || val === '') continue
    if (key === 'trusted_proxies' && showBridgeComment) {
      lines.push(...DOCKER_TRUSTED_PROXIES_COMMENT)
    }
    if (typeof val === 'boolean' || typeof val === 'number') {
      lines.push(`${key}: ${val}`)
    } else {
      lines.push(`${key}: ${yamlQuote(val)}`)
    }
  }
  lines.push('')
  return lines.join('\n')
}
