/**
 * Pure configuration generator core for WebRTC Gateway.
 *
 * Shared by the VitePress interactive UI (`ConfigGenerator.vue`) and automated
 * Node + Go strict schema (`KnownFields(true)`) cross-validation tests.
 * Zero DOM or Node.js runtime dependencies.
 */

export const DEFAULT_IMAGE_TAG = 'v5.0.0-alpha.4'
export const DEFAULT_SIGNAL_SECRET_PLACEHOLDER = 'replace-with-random-secret-at-least-16-bytes'
export const DEFAULT_ACCESS_SECRET_PLACEHOLDER = 'replace-with-strong-visitor-password'
export const DEFAULT_TURN_PASS_PLACEHOLDER = 'replace-with-turn-password'

const NODE_ID_RE = /^[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?$/
const HOST_PORT_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[0-9]{1,5})?$/

export const PRESETS = {
  'nas-tier1-nginx': {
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
    agentRuntime: 'docker',
    agentTargetKind: 'http',
    targetUrl: 'http://127.0.0.1:8096',
    dirPath: '/srv/share',
    filePath: '/srv/share/release.tar.gz',
    fileInlineActive: false,
    nodeId: 'nas-media',
    accessMode: 'password',
    enableTurn: false,
    turnUrl: 'turn:turn.example.com:3478?transport=udp',
    turnUser: 'relay-user',
    upstreamHost: '',
    sni: '',
    proxyUrl: '',
    enableMetrics: false,
    includeShareLinkCmd: false,
    dockerDesktopHost: false,
  },
  'truenas-single-domain': {
    mode: 'production',
    domainTier: 'tier2_samesite',
    portalDomain: 'portal.example.com',
    sandboxBaseDomain: 'sandbox.example.net',
    sandboxFixedDomain: 'app.example.net',
    sameSiteSandboxBase: 'sbx.example.com',
    tlsMode: 'nginx',
    cdnHeader: 'CF-Connecting-IP',
    cdnTrustedProxies: '192.0.2.0/24,198.51.100.0/24',
    serverRuntime: 'docker',
    agentRuntime: 'systemd',
    agentTargetKind: 'https_selfsigned',
    targetUrl: 'https://192.0.2.10:8006',
    dirPath: '/srv/share',
    filePath: '/srv/share/release.tar.gz',
    fileInlineActive: false,
    nodeId: 'admin-panel',
    accessMode: 'password',
    enableTurn: false,
    turnUrl: 'turn:turn.example.com:3478?transport=udp',
    turnUser: 'relay-user',
    upstreamHost: '',
    sni: '',
    proxyUrl: '',
    enableMetrics: false,
    includeShareLinkCmd: false,
    dockerDesktopHost: false,
  },
  'no-wildcard-caddy': {
    mode: 'production',
    domainTier: 'tier2_fixed',
    portalDomain: 'portal.example.com',
    sandboxBaseDomain: 'sandbox.example.net',
    sandboxFixedDomain: 'app.example.net',
    sameSiteSandboxBase: 'sbx.example.com',
    tlsMode: 'caddy',
    cdnHeader: 'CF-Connecting-IP',
    cdnTrustedProxies: '192.0.2.0/24,198.51.100.0/24',
    serverRuntime: 'docker',
    agentRuntime: 'docker',
    agentTargetKind: 'http',
    targetUrl: 'http://127.0.0.1:8080',
    dirPath: '/srv/share',
    filePath: '/srv/share/release.tar.gz',
    fileInlineActive: false,
    nodeId: 'homeserver',
    accessMode: 'password',
    enableTurn: false,
    turnUrl: 'turn:turn.example.com:3478?transport=udp',
    turnUser: 'relay-user',
    upstreamHost: '',
    sni: '',
    proxyUrl: '',
    enableMetrics: false,
    includeShareLinkCmd: false,
    dockerDesktopHost: false,
  },
  'file-share': {
    mode: 'production',
    domainTier: 'tier1',
    portalDomain: 'portal.example.com',
    sandboxBaseDomain: 'sandbox.example.net',
    sandboxFixedDomain: 'app.example.net',
    sameSiteSandboxBase: 'sbx.example.com',
    tlsMode: 'direct_tls',
    cdnHeader: 'CF-Connecting-IP',
    cdnTrustedProxies: '192.0.2.0/24,198.51.100.0/24',
    serverRuntime: 'systemd',
    agentRuntime: 'systemd',
    agentTargetKind: 'dir',
    targetUrl: 'http://127.0.0.1:8080',
    dirPath: '/srv/share',
    filePath: '/srv/share/release.tar.gz',
    fileInlineActive: false,
    nodeId: 'team-files',
    accessMode: 'password',
    enableTurn: false,
    turnUrl: 'turn:turn.example.com:3478?transport=udp',
    turnUser: 'relay-user',
    upstreamHost: '',
    sni: '',
    proxyUrl: '',
    enableMetrics: false,
    includeShareLinkCmd: true,
    dockerDesktopHost: false,
  },
  'cdn-cloudflare': {
    mode: 'production',
    domainTier: 'tier1',
    portalDomain: 'portal.example.com',
    sandboxBaseDomain: 'sandbox.example.net',
    sandboxFixedDomain: 'app.example.net',
    sameSiteSandboxBase: 'sbx.example.com',
    tlsMode: 'cdn',
    cdnHeader: 'CF-Connecting-IP',
    cdnTrustedProxies: '192.0.2.0/24,198.51.100.0/24',
    serverRuntime: 'systemd',
    agentRuntime: 'systemd',
    agentTargetKind: 'http',
    targetUrl: 'http://127.0.0.1:8080',
    dirPath: '/srv/share',
    filePath: '/srv/share/release.tar.gz',
    fileInlineActive: false,
    nodeId: 'homeserver',
    accessMode: 'password',
    enableTurn: false,
    turnUrl: 'turn:turn.example.com:3478?transport=udp',
    turnUser: 'relay-user',
    upstreamHost: '',
    sni: '',
    proxyUrl: '',
    enableMetrics: true,
    includeShareLinkCmd: false,
    dockerDesktopHost: false,
  },
  'local-try': {
    mode: 'local',
    domainTier: 'tier1',
    portalDomain: 'portal.example.com',
    sandboxBaseDomain: 'sandbox.example.net',
    sandboxFixedDomain: 'app.example.net',
    sameSiteSandboxBase: 'sbx.example.com',
    tlsMode: 'nginx',
    cdnHeader: 'CF-Connecting-IP',
    cdnTrustedProxies: '192.0.2.0/24,198.51.100.0/24',
    serverRuntime: 'cli',
    agentRuntime: 'cli',
    agentTargetKind: 'http',
    targetUrl: 'http://127.0.0.1:8080',
    dirPath: '/srv/share',
    filePath: '/srv/share/release.tar.gz',
    fileInlineActive: false,
    nodeId: 'homeserver',
    accessMode: 'password',
    enableTurn: false,
    turnUrl: 'turn:turn.example.com:3478?transport=udp',
    turnUser: 'relay-user',
    upstreamHost: '',
    sni: '',
    proxyUrl: '',
    enableMetrics: false,
    includeShareLinkCmd: false,
    dockerDesktopHost: false,
  },
}

export function createDefaultInput(presetKey = 'nas-tier1-nginx') {
  const base = PRESETS[presetKey] || PRESETS['nas-tier1-nginx']
  return {
    ...base,
    signalSecret: DEFAULT_SIGNAL_SECRET_PLACEHOLDER,
    accessSecret: DEFAULT_ACCESS_SECRET_PLACEHOLDER,
    turnPass: DEFAULT_TURN_PASS_PLACEHOLDER,
    localPort: '8888',
    tlsCertPath: '/etc/webrtc-gateway/certs/fullchain.pem',
    tlsKeyPath: '/etc/webrtc-gateway/certs/privkey.pem',
    imageTag: DEFAULT_IMAGE_TAG,
  }
}

export function cleanHostInput(raw) {
  let s = String(raw ?? '').trim().toLowerCase()
  s = s.replace(/^https?:\/\//, '')
  s = s.replace(/^\*\./, '')
  s = s.replace(/\/.*$/, '')
  return s.trim()
}

export function splitHostAndPort(hostPort) {
  const cleaned = cleanHostInput(hostPort)
  const idx = cleaned.lastIndexOf(':')
  if (idx > 0 && /^\d+$/.test(cleaned.slice(idx + 1))) {
    return { host: cleaned.slice(0, idx), port: cleaned.slice(idx + 1) }
  }
  return { host: cleaned, port: '' }
}

/**
 * Best-effort registrable domain heuristic for UI hints (Go's publicsuffix enforces authoritatively).
 */
export function approximateRegistrableDomain(hostPort) {
  const { host } = splitHostAndPort(hostPort)
  const labels = host.split('.').filter(Boolean)
  if (labels.length <= 2) return host
  const twoLevelTlds = new Set([
    'co.uk', 'org.uk', 'gov.uk', 'ac.uk',
    'com.cn', 'net.cn', 'org.cn', 'gov.cn',
    'com.au', 'net.au', 'co.jp', 'ne.jp', 'com.tw', 'com.hk', 'com.sg',
  ])
  const lastTwo = labels.slice(-2).join('.')
  if (twoLevelTlds.has(lastTwo) && labels.length >= 3) {
    return labels.slice(-3).join('.')
  }
  return lastTwo
}

export function deriveSameSiteSandboxBase(portalDomain) {
  const root = approximateRegistrableDomain(portalDomain)
  if (!root || !root.includes('.')) return 'sbx.example.com'
  const { port } = splitHostAndPort(portalDomain)
  return port ? `sbx.${root}:${port}` : `sbx.${root}`
}

export function yamlQuote(value) {
  return JSON.stringify(String(value ?? ''))
}

export function shQuote(value) {
  const str = String(value ?? '')
  if (/^[a-zA-Z0-9_./:@%+=,-]+$/.test(str)) {
    return str
  }
  return `'${str.replace(/'/g, `'\\''`)}'`
}

function envValue(value) {
  const str = String(value ?? '')
  if (/[\s#"'`$]/.test(str)) {
    return JSON.stringify(str)
  }
  return str
}

function normalizeNodeId(raw) {
  return String(raw ?? '').trim().toLowerCase()
}

function buildYamlLines(entries) {
  const lines = []
  for (const [key, val] of entries) {
    if (val === undefined || val === null || val === '') continue
    if (typeof val === 'boolean' || typeof val === 'number') {
      lines.push(`${key}: ${val}`)
    } else {
      lines.push(`${key}: ${yamlQuote(val)}`)
    }
  }
  return lines.join('\n')
}

function buildCliCommand(binary, flags, envVars = []) {
  const parts = []
  for (const [k, v] of envVars) {
    if (v !== undefined && v !== '') {
      parts.push(`${k}=${shQuote(v)}`)
    }
  }
  const flagLines = []
  for (const item of flags) {
    if (!item) continue
    if (typeof item === 'string') {
      flagLines.push(`  ${item}`)
    } else if (item.length === 2 && item[1] !== '' && item[1] !== undefined) {
      flagLines.push(`  ${item[0]} ${shQuote(item[1])}`)
    }
  }
  const prefix = parts.length > 0 ? `${parts.join(' \\\n')} \\\n` : ''
  if (flagLines.length === 0) return `${prefix}${binary}`
  return `${prefix}${binary} \\\n${flagLines.join(' \\\n')}`
}

function normalizeLocalPort(raw) {
  const trimmed = String(raw ?? '').trim()
  const n = Number(trimmed)
  if (Number.isInteger(n) && n >= 1 && n <= 65535) return String(n)
  return '8888'
}

function buildNginxSnippet({ portalHost, sandboxServerName, tlsCertPath, tlsKeyPath, upstreamAddr }) {
  return [
    'map $http_upgrade $connection_upgrade {',
    '    default upgrade;',
    "    ''      close;",
    '}',
    '',
    'server {',
    '    listen 443 ssl http2;',
    `    server_name ${portalHost} ${sandboxServerName};`,
    '',
    `    ssl_certificate     ${tlsCertPath};`,
    `    ssl_certificate_key ${tlsKeyPath};`,
    '',
    '    location /ws/ {',
    `        proxy_pass http://${upstreamAddr};`,
    '        proxy_http_version 1.1;',
    '        proxy_set_header Upgrade $http_upgrade;',
    '        proxy_set_header Connection $connection_upgrade;',
    '        proxy_set_header Host $host;',
    '        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;',
    '        proxy_read_timeout 3600s;',
    '        proxy_send_timeout 3600s;',
    '    }',
    '',
    '    location / {',
    `        proxy_pass http://${upstreamAddr};`,
    '        proxy_http_version 1.1;',
    '        proxy_set_header Host $host;',
    '        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;',
    '    }',
    '}',
  ].join('\n')
}

function buildCaddySnippet({ portalHost, sandboxServerName, isWildcard, upstreamAddr }) {
  const lines = [`${portalHost}, ${sandboxServerName} {`]
  if (isWildcard) {
    lines.push('    tls {')
    lines.push('        # Replace with your DNS provider module for wildcard DNS-01 certificates')
    lines.push('        dns cloudflare {env.CF_API_TOKEN}')
    lines.push('    }')
  }
  lines.push(`    reverse_proxy ${upstreamAddr}`)
  lines.push('}')
  return lines.join('\n')
}

function buildServerDockerCompose({ imageTag, directTls, tlsCertPath, tlsKeyPath }) {
  const ports = directTls
    ? ['      # Map public 443 to non-root container port 8443 (UID 10001 + cap_drop: ALL)', '      - "443:8443"']
    : ['      # Bind loopback only so host Nginx/Caddy terminates TLS', '      - "127.0.0.1:8888:8888"']
  const extraVolumes = directTls
    ? [
        `      - ${tlsCertPath}:/etc/webrtc-gateway/certs/fullchain.pem:ro`,
        `      - ${tlsKeyPath}:/etc/webrtc-gateway/certs/privkey.pem:ro`,
      ]
    : []

  return [
    'services:',
    '  signal:',
    `    image: ghcr.io/beingnoability/webrtc-p2p-server:${imageTag}`,
    '    container_name: webrtc-p2p-signal',
    '    restart: unless-stopped',
    '    read_only: true',
    '    cap_drop:',
    '      - ALL',
    '    security_opt:',
    '      - no-new-privileges:true',
    '    tmpfs:',
    '      - /tmp:noexec,nosuid,size=16m',
    '    deploy:',
    '      resources:',
    '        limits:',
    '          memory: 256M',
    '          cpus: "1.0"',
    '    ports:',
    ...ports,
    '    environment:',
    '      - CONFIG_FILE=/etc/webrtc-gateway/server.yaml',
    '    env_file:',
    '      - .env',
    '    volumes:',
    '      - ./server.yaml:/etc/webrtc-gateway/server.yaml:ro',
    '      - signal_state:/var/lib/webrtc-gateway',
    ...extraVolumes,
    '',
    'volumes:',
    '  signal_state:',
  ].join('\n')
}

function buildAgentDockerCompose({ imageTag, nodeId, agentTargetKind, dirPath, filePath, dockerDesktopHost }) {
  const safeName = (nodeId || 'homeserver').replace(/[^a-z0-9-]/g, '-')
  const volumes = [
    '      - ./agent.yaml:/etc/webrtc-gateway/agent.yaml:ro',
    '      - agent_identity:/var/lib/webrtc-gateway',
  ]
  if (agentTargetKind === 'dir') {
    volumes.push(`      - ${dirPath || '/srv/share'}:/srv/share:ro`)
  } else if (agentTargetKind === 'file') {
    volumes.push(`      - ${filePath || '/srv/share/release.tar.gz'}:/srv/share/file:ro`)
  }

  const netLines = dockerDesktopHost
    ? [
        '    extra_hosts:',
        '      - "host.docker.internal:host-gateway"',
      ]
    : ['    network_mode: "host"']

  return [
    'services:',
    '  agent:',
    `    image: ghcr.io/beingnoability/webrtc-p2p-agent:${imageTag}`,
    `    container_name: webrtc-p2p-agent-${safeName}`,
    '    restart: unless-stopped',
    '    read_only: true',
    '    cap_drop:',
    '      - ALL',
    '    security_opt:',
    '      - no-new-privileges:true',
    '    tmpfs:',
    '      - /tmp:noexec,nosuid,size=16m',
    '    deploy:',
    '      resources:',
    '        limits:',
    '          memory: 512M',
    '          cpus: "2.0"',
    ...netLines,
    '    environment:',
    '      - CONFIG_FILE=/etc/webrtc-gateway/agent.yaml',
    '    env_file:',
    '      - .env',
    '    volumes:',
    ...volumes,
    '',
    'volumes:',
    '  agent_identity:',
  ].join('\n')
}

function buildServerSystemd({ bindLowPort }) {
  const capLines = bindLowPort
    ? ['AmbientCapabilities=CAP_NET_BIND_SERVICE', 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE']
    : []
  return [
    '[Unit]',
    'Description=WebRTC Gateway Signaling Server',
    'After=network-online.target',
    'Wants=network-online.target',
    '',
    '[Service]',
    'Type=simple',
    'User=p2pgw',
    'Group=p2pgw',
    'ExecStart=/usr/local/bin/signal -config /etc/webrtc-gateway/server.yaml',
    'Environment=SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret',
    ...capLines,
    'NoNewPrivileges=true',
    'ProtectSystem=strict',
    'ReadOnlyPaths=/etc/webrtc-gateway',
    'ReadWritePaths=/var/lib/webrtc-gateway',
    'Restart=always',
    'RestartSec=3',
    '',
    '[Install]',
    'WantedBy=multi-user.target',
  ].join('\n')
}

function buildAgentSystemd({ nodeId, accessMode, enableTurn }) {
  const envLines = [
    'Environment=SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret',
  ]
  if (accessMode === 'password') {
    envLines.push(`Environment=ACCESS_SECRET_FILE=/etc/webrtc-gateway/access-${nodeId}.secret`)
  }
  if (enableTurn) {
    envLines.push('Environment=TURN_PASS_FILE=/etc/webrtc-gateway/turn.secret')
  }
  return [
    '[Unit]',
    `Description=WebRTC Gateway Agent (${nodeId})`,
    'After=network-online.target',
    'Wants=network-online.target',
    '',
    '[Service]',
    'Type=simple',
    'User=p2pgw',
    'Group=p2pgw',
    `ExecStart=/usr/local/bin/agent -config /etc/webrtc-gateway/agent-${nodeId}.yaml`,
    ...envLines,
    'NoNewPrivileges=true',
    'ProtectSystem=strict',
    'ReadOnlyPaths=/etc/webrtc-gateway',
    'ReadWritePaths=/var/lib/webrtc-gateway',
    'Restart=always',
    'RestartSec=3',
    '',
    '[Install]',
    'WantedBy=multi-user.target',
  ].join('\n')
}

/**
 * Generates validated, ready-to-use server + agent configurations, reverse-proxy
 * snippets, DNS checklists, and pre-flight `-check` commands from plain-language inputs.
 */
export function generateConfigBundle(rawInput = {}) {
  const input = { ...createDefaultInput(), ...rawInput }
  const isLocal = input.mode === 'local'
  const imageTag = String(input.imageTag || DEFAULT_IMAGE_TAG).trim() || DEFAULT_IMAGE_TAG
  const localPort = normalizeLocalPort(input.localPort)
  const nodeId = normalizeNodeId(input.nodeId) || 'homeserver'

  const issues = [] // { level: 'error' | 'warning', code: string }
  const signalSecret = String(input.signalSecret ?? '')
  const accessSecret = String(input.accessSecret ?? '')
  const turnPass = String(input.turnPass ?? '')

  if (!NODE_ID_RE.test(nodeId) || nodeId.startsWith('sbx-')) {
    issues.push({ level: 'error', code: 'invalid_node_id' })
  }
  if (signalSecret.trim().length < 16) {
    issues.push({ level: 'error', code: 'short_signal_secret' })
  }
  if (input.accessMode === 'password' && accessSecret.trim().length === 0) {
    issues.push({ level: 'error', code: 'empty_access_secret' })
  }

  // ---- Resolve origins & server parameters ----
  const portalHostPort = cleanHostInput(input.portalDomain) || 'portal.example.com'
  const sandboxWildcardBase = cleanHostInput(input.sandboxBaseDomain) || 'sandbox.example.net'
  const sandboxFixedHostPort = cleanHostInput(input.sandboxFixedDomain) || 'app.example.net'
  const sameSiteBase = cleanHostInput(input.sameSiteSandboxBase) || deriveSameSiteSandboxBase(portalHostPort)

  let portalOrigin = `http://localhost:${localPort}`
  let sandboxOrigin = ''
  let allowSameSiteSandbox = false
  let sandboxServerName = ''
  let isWildcardSandbox = true
  let dnsRecords = []
  let certRequirementCode = 'local_none'

  if (!isLocal) {
    if (!HOST_PORT_RE.test(portalHostPort) || !portalHostPort.includes('.')) {
      issues.push({ level: 'error', code: 'invalid_portal_domain' })
    }
    portalOrigin = `https://${portalHostPort}`

    if (input.domainTier === 'tier1') {
      if (!HOST_PORT_RE.test(sandboxWildcardBase) || !sandboxWildcardBase.includes('.')) {
        issues.push({ level: 'error', code: 'invalid_sandbox_domain' })
      }
      sandboxOrigin = `https://*.${sandboxWildcardBase}`
      sandboxServerName = `*.${splitHostAndPort(sandboxWildcardBase).host}`
      isWildcardSandbox = true
      certRequirementCode = 'tier1_wildcard'
      if (approximateRegistrableDomain(portalHostPort) === approximateRegistrableDomain(sandboxWildcardBase)) {
        issues.push({ level: 'error', code: 'tier1_same_root_domain' })
      }
      dnsRecords = [
        { host: splitHostAndPort(portalHostPort).host, type: 'A / AAAA', role: 'portal' },
        { host: `*.${splitHostAndPort(sandboxWildcardBase).host}`, type: 'A / AAAA', role: 'sandbox_wildcard' },
      ]
    } else if (input.domainTier === 'tier2_fixed') {
      if (!HOST_PORT_RE.test(sandboxFixedHostPort) || !sandboxFixedHostPort.includes('.')) {
        issues.push({ level: 'error', code: 'invalid_sandbox_domain' })
      }
      sandboxOrigin = `https://${sandboxFixedHostPort}`
      sandboxServerName = splitHostAndPort(sandboxFixedHostPort).host
      isWildcardSandbox = false
      certRequirementCode = 'tier2_fixed'
      issues.push({ level: 'warning', code: 'tier2_fixed_notice' })
      if (approximateRegistrableDomain(portalHostPort) === approximateRegistrableDomain(sandboxFixedHostPort)) {
        issues.push({ level: 'error', code: 'tier2_fixed_same_root_domain' })
      }
      dnsRecords = [
        { host: splitHostAndPort(portalHostPort).host, type: 'A / AAAA', role: 'portal' },
        { host: splitHostAndPort(sandboxFixedHostPort).host, type: 'A / AAAA', role: 'sandbox_fixed' },
      ]
    } else {
      // tier2_samesite
      if (!HOST_PORT_RE.test(sameSiteBase) || !sameSiteBase.includes('.')) {
        issues.push({ level: 'error', code: 'invalid_sandbox_domain' })
      }
      sandboxOrigin = `https://*.${sameSiteBase}`
      sandboxServerName = `*.${splitHostAndPort(sameSiteBase).host}`
      allowSameSiteSandbox = true
      isWildcardSandbox = true
      certRequirementCode = 'tier2_samesite'
      issues.push({ level: 'warning', code: 'tier2_samesite_notice' })
      dnsRecords = [
        { host: splitHostAndPort(portalHostPort).host, type: 'A / AAAA', role: 'portal' },
        { host: `*.${splitHostAndPort(sameSiteBase).host}`, type: 'A / AAAA', role: 'sandbox_samesite' },
      ]
    }
  }

  const directTls = !isLocal && (input.tlsMode === 'direct_tls' || input.tlsMode === 'cdn')
  const serverIsDocker = !isLocal && input.serverRuntime === 'docker'
  const serverAddr = isLocal
    ? `127.0.0.1:${localPort}`
    : directTls
      ? serverIsDocker
        ? '0.0.0.0:8443'
        : '0.0.0.0:443'
      : serverIsDocker
        ? '0.0.0.0:8888'
        : '127.0.0.1:8888'

  const tlsCertPath = String(input.tlsCertPath || '/etc/webrtc-gateway/certs/fullchain.pem').trim()
  const tlsKeyPath = String(input.tlsKeyPath || '/etc/webrtc-gateway/certs/privkey.pem').trim()
  const serverYamlCertPath = serverIsDocker ? '/etc/webrtc-gateway/certs/fullchain.pem' : tlsCertPath
  const serverYamlKeyPath = serverIsDocker ? '/etc/webrtc-gateway/certs/privkey.pem' : tlsKeyPath

  let trustedProxies = ''
  let clientIpHeader = ''
  if (!isLocal) {
    if (input.tlsMode === 'cdn') {
      trustedProxies = String(input.cdnTrustedProxies || '192.0.2.0/24,198.51.100.0/24').trim()
      clientIpHeader = String(input.cdnHeader || 'CF-Connecting-IP').trim()
    } else if ((input.tlsMode === 'nginx' || input.tlsMode === 'caddy') && serverIsDocker) {
      trustedProxies = '127.0.0.0/8,::1/128,172.17.0.0/16'
    }
  }

  const serverEntries = isLocal
    ? [
        ['addr', serverAddr],
        ['dev', true],
        ...(input.enableMetrics ? [['metrics_addr', '127.0.0.1:9090']] : []),
      ]
    : [
        ['addr', serverAddr],
        ['portal_origin', portalOrigin],
        ['sandbox_origin', sandboxOrigin],
        ...(allowSameSiteSandbox ? [['allow_same_site_sandbox', true]] : []),
        ['bound_keys_file', '/var/lib/webrtc-gateway/bound-keys.json'],
        ...(directTls
          ? [
              ['tls_cert', serverYamlCertPath],
              ['tls_key', serverYamlKeyPath],
            ]
          : []),
        ...(trustedProxies ? [['trusted_proxies', trustedProxies]] : []),
        ...(clientIpHeader ? [['client_ip_header', clientIpHeader]] : []),
        ...(input.enableMetrics ? [['metrics_addr', '127.0.0.1:9090']] : []),
      ]

  const serverYaml = [
    '# WebRTC Gateway Signaling Server configuration',
    '# Pass SIGNAL_SECRET via SIGNAL_SECRET_FILE or environment variable (never store secrets in Git).',
    buildYamlLines(serverEntries),
    '',
  ].join('\n')

  const serverEnv = `SIGNAL_SECRET=${envValue(signalSecret)}\n`

  const serverCliFlags = isLocal
    ? [
        ['-addr', serverAddr],
        '-dev',
        ...(input.enableMetrics ? [['-metrics-addr', '127.0.0.1:9090']] : []),
      ]
    : [
        ['-addr', serverAddr],
        ['-portal-origin', portalOrigin],
        ['-sandbox-origin', sandboxOrigin],
        ...(allowSameSiteSandbox ? ['-allow-same-site-sandbox'] : []),
        ['-bound-keys-file', '/var/lib/webrtc-gateway/bound-keys.json'],
        ...(directTls
          ? [
              ['-tls-cert', tlsCertPath],
              ['-tls-key', tlsKeyPath],
            ]
          : []),
        ...(trustedProxies ? [['-trusted-proxies', trustedProxies]] : []),
        ...(clientIpHeader ? [['-client-ip-header', clientIpHeader]] : []),
        ...(input.enableMetrics ? [['-metrics-addr', '127.0.0.1:9090']] : []),
      ]

  const serverCli = buildCliCommand('./bin/signal', serverCliFlags, [['SIGNAL_SECRET', signalSecret]])
  const serverCheckCmd = isLocal
    ? `SIGNAL_SECRET=${shQuote(signalSecret)} ./bin/signal -config server.yaml -check`
    : serverIsDocker
      ? 'docker compose run --rm signal -check'
      : 'SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret ./bin/signal -config /etc/webrtc-gateway/server.yaml -check'

  const serverSecretSetup = [
    'install -d -m 0700 /etc/webrtc-gateway /var/lib/webrtc-gateway',
    `printf '%s' ${shQuote(signalSecret)} > /etc/webrtc-gateway/signal.secret`,
    'chmod 0600 /etc/webrtc-gateway/signal.secret',
  ].join('\n')

  let reverseProxyConfig = ''
  let reverseProxyKind = ''
  if (!isLocal && input.tlsMode === 'nginx') {
    reverseProxyKind = 'nginx'
    reverseProxyConfig = buildNginxSnippet({
      portalHost: splitHostAndPort(portalHostPort).host,
      sandboxServerName,
      tlsCertPath,
      tlsKeyPath,
      upstreamAddr: '127.0.0.1:8888',
    })
  } else if (!isLocal && input.tlsMode === 'caddy') {
    reverseProxyKind = 'caddy'
    reverseProxyConfig = buildCaddySnippet({
      portalHost: splitHostAndPort(portalHostPort).host,
      sandboxServerName,
      isWildcard: isWildcardSandbox,
      upstreamAddr: '127.0.0.1:8888',
    })
  }

  const serverDockerCompose = buildServerDockerCompose({
    imageTag,
    directTls,
    tlsCertPath,
    tlsKeyPath,
  })
  const serverSystemd = buildServerSystemd({ bindLowPort: directTls })

  // ---- Resolve Agent parameters ----
  const signalUrl = isLocal
    ? `ws://127.0.0.1:${localPort}/ws`
    : `wss://${portalHostPort}/ws`

  const agentIsDocker = !isLocal && input.agentRuntime === 'docker'
  const isTargetMode = input.agentTargetKind === 'http' || input.agentTargetKind === 'https_selfsigned'
  const insecureTarget = input.agentTargetKind === 'https_selfsigned'

  let resolvedTargetUrl = String(input.targetUrl || '').trim()
  if (isTargetMode && !resolvedTargetUrl) {
    resolvedTargetUrl = insecureTarget ? 'https://192.0.2.10:8006' : 'http://127.0.0.1:8080'
  }
  if (isTargetMode && !/^https?:\/\/\S+$/i.test(resolvedTargetUrl)) {
    issues.push({ level: 'error', code: 'invalid_target_url' })
  }
  let dockerTargetUrl = resolvedTargetUrl
  if (agentIsDocker && input.dockerDesktopHost && isTargetMode) {
    dockerTargetUrl = resolvedTargetUrl.replace(
      /^(https?:\/\/)(?:127\.0\.0\.1|localhost)(?=[:/]|$)/i,
      '$1host.docker.internal',
    )
  }

  const resolvedDirPath = String(input.dirPath || '/srv/share').trim() || '/srv/share'
  const resolvedFilePath = String(input.filePath || '/srv/share/release.tar.gz').trim() || '/srv/share/release.tar.gz'
  const effectiveDirPath = agentIsDocker ? '/srv/share' : resolvedDirPath
  const effectiveFilePath = agentIsDocker ? '/srv/share/file' : resolvedFilePath

  const identityKeyPath = isLocal
    ? ''
    : `/var/lib/webrtc-gateway/${nodeId}.ed25519.key`

  const turnUrl = input.enableTurn ? String(input.turnUrl || '').trim() : ''
  const turnUser = input.enableTurn ? String(input.turnUser || '').trim() : ''
  if (input.enableTurn) {
    if (!/^turns?:/i.test(turnUrl)) {
      issues.push({ level: 'error', code: 'invalid_turn_url' })
    }
    if (!turnUser || !turnPass.trim()) {
      issues.push({ level: 'error', code: 'incomplete_turn_credentials' })
    }
  }

  const upstreamHost = isTargetMode ? String(input.upstreamHost || '').trim() : ''
  const sni = isTargetMode ? String(input.sni || '').trim() : ''
  const proxyUrl = isTargetMode ? String(input.proxyUrl || '').trim() : ''

  const agentEntries = [
    ['node_id', nodeId],
    ['signal_url', signalUrl],
    ...(input.accessMode === 'public' ? [['allow_public', true]] : []),
    ...(identityKeyPath ? [['identity_key', identityKeyPath]] : []),
    ...(isTargetMode ? [['target_url', agentIsDocker ? dockerTargetUrl : resolvedTargetUrl]] : []),
    ...(input.agentTargetKind === 'dir' ? [['dir_path', effectiveDirPath]] : []),
    ...(input.agentTargetKind === 'file' ? [['file_path', effectiveFilePath]] : []),
    ...(insecureTarget ? [['insecure_target', true]] : []),
    ...(!isTargetMode && input.fileInlineActive ? [['file_inline_active', true]] : []),
    ...(upstreamHost ? [['upstream_host', upstreamHost]] : []),
    ...(sni ? [['sni', sni]] : []),
    ...(proxyUrl ? [['proxy_url', proxyUrl]] : []),
    ...(input.enableTurn
      ? [
          ['turn_url', turnUrl],
          ['turn_user', turnUser],
        ]
      : []),
    ...(input.enableMetrics ? [['metrics_addr', '127.0.0.1:9091']] : []),
    ...(!isLocal ? [['portal_url', portalOrigin]] : []),
  ]

  const agentYaml = [
    '# WebRTC Gateway Agent configuration',
    '# Pass secrets via SIGNAL_SECRET_FILE / ACCESS_SECRET_FILE (or .env in Docker) instead of storing them in YAML.',
    buildYamlLines(agentEntries),
    '',
  ].join('\n')

  const agentEnvLines = [`SIGNAL_SECRET=${envValue(signalSecret)}`]
  if (input.accessMode === 'password') {
    agentEnvLines.push(`ACCESS_SECRET=${envValue(accessSecret)}`)
  }
  if (input.enableTurn) {
    agentEnvLines.push(`TURN_PASS=${envValue(turnPass)}`)
  }
  const agentEnv = `${agentEnvLines.join('\n')}\n`

  const agentCliEnv = [['SIGNAL_SECRET', signalSecret]]
  if (input.accessMode === 'password') {
    agentCliEnv.push(['ACCESS_SECRET', accessSecret])
  }
  if (input.enableTurn) {
    agentCliEnv.push(['TURN_PASS', turnPass])
  }

  const agentCliFlags = [
    ['-id', nodeId],
    ['-signal', signalUrl],
    ...(isTargetMode ? [['-target', resolvedTargetUrl]] : []),
    ...(input.agentTargetKind === 'dir' ? [['-dir', resolvedDirPath]] : []),
    ...(input.agentTargetKind === 'file' ? [['-file', resolvedFilePath]] : []),
    ...(input.accessMode === 'public' ? ['-allow-public'] : []),
    ...(insecureTarget ? ['-insecure-target'] : []),
    ...(!isTargetMode && input.fileInlineActive ? ['-file-inline-active'] : []),
    ...(upstreamHost ? [['-upstream-host', upstreamHost]] : []),
    ...(sni ? [['-sni', sni]] : []),
    ...(proxyUrl ? [['-proxy', proxyUrl]] : []),
    ...(identityKeyPath ? [['-identity-key', identityKeyPath]] : []),
    ...(input.enableTurn
      ? [
          ['-turn-url', turnUrl],
          ['-turn-user', turnUser],
        ]
      : []),
    ...(input.enableMetrics ? [['-metrics-addr', '127.0.0.1:9091']] : []),
  ]

  const agentCli = buildCliCommand('./bin/agent', agentCliFlags, agentCliEnv)

  const agentCheckEnv = isLocal
    ? `SIGNAL_SECRET=${shQuote(signalSecret)}${input.accessMode === 'password' ? ` ACCESS_SECRET=${shQuote(accessSecret)}` : ''}`
    : [
        'SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret',
        ...(input.accessMode === 'password'
          ? [`ACCESS_SECRET_FILE=/etc/webrtc-gateway/access-${nodeId}.secret`]
          : []),
        ...(input.enableTurn ? ['TURN_PASS_FILE=/etc/webrtc-gateway/turn.secret'] : []),
      ].join(' ')
  const agentCheckCfgPath = isLocal ? 'agent.yaml' : `/etc/webrtc-gateway/agent-${nodeId}.yaml`
  const agentCheckCmd = agentIsDocker
    ? 'docker compose run --rm agent -check'
    : `${agentCheckEnv} ./bin/agent -config ${agentCheckCfgPath} -check`

  const agentSecretSetupLines = [
    'install -d -m 0700 /etc/webrtc-gateway /var/lib/webrtc-gateway',
    `printf '%s' ${shQuote(signalSecret)} > /etc/webrtc-gateway/signal.secret`,
  ]
  if (input.accessMode === 'password') {
    agentSecretSetupLines.push(
      `printf '%s' ${shQuote(accessSecret)} > /etc/webrtc-gateway/access-${nodeId}.secret`,
    )
  }
  if (input.enableTurn) {
    agentSecretSetupLines.push(`printf '%s' ${shQuote(turnPass)} > /etc/webrtc-gateway/turn.secret`)
  }
  agentSecretSetupLines.push('chmod 0600 /etc/webrtc-gateway/*.secret')
  const agentSecretSetup = agentSecretSetupLines.join('\n')

  const agentDockerCompose = buildAgentDockerCompose({
    imageTag,
    nodeId,
    agentTargetKind: input.agentTargetKind,
    dirPath: resolvedDirPath,
    filePath: resolvedFilePath,
    dockerDesktopHost: Boolean(input.dockerDesktopHost),
  })
  const agentSystemd = buildAgentSystemd({
    nodeId,
    accessMode: input.accessMode,
    enableTurn: Boolean(input.enableTurn),
  })

  const shareLinkCmd = agentIsDocker
    ? [
        'docker compose run --rm agent \\',
        '  -mint-link 24h \\',
        '  -mint-readonly',
      ].join('\n')
    : buildCliCommand('./bin/agent', [
        ['-id', nodeId],
        ...(identityKeyPath ? [['-identity-key', identityKeyPath]] : []),
        ['-portal-url', portalOrigin],
        ['-mint-link', '24h'],
        '-mint-readonly',
      ])

  const visitorUrl = `${portalOrigin}/#${nodeId}`

  return {
    meta: {
      isLocal,
      portalOrigin,
      sandboxOrigin,
      signalUrl,
      visitorUrl,
      nodeId,
      certRequirementCode,
      reverseProxyKind,
      directTls,
    },
    issues,
    dnsRecords,
    server: {
      yaml: serverYaml,
      env: serverEnv,
      dockerCompose: serverDockerCompose,
      systemd: serverSystemd,
      secretSetup: serverSecretSetup,
      cli: serverCli,
      checkCmd: serverCheckCmd,
      reverseProxyConfig,
    },
    agent: {
      yaml: agentYaml,
      env: agentEnv,
      dockerCompose: agentDockerCompose,
      systemd: agentSystemd,
      secretSetup: agentSecretSetup,
      cli: agentCli,
      checkCmd: agentCheckCmd,
      shareLinkCmd,
    },
  }
}
