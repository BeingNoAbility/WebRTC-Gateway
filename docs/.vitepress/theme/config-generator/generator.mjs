/**
 * Pure configuration generator core for WebRTC Gateway.
 *
 * Shared by the VitePress interactive UI (`ConfigGenerator.vue`) and automated
 * Node + Go strict schema (`KnownFields(true)`) cross-validation tests.
 * Zero DOM or Node.js runtime dependencies.
 */

export const DEFAULT_IMAGE_TAG = 'v5.0.5'

const NODE_ID_RE = /^[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?$/
const HOST_ONLY_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/
const HOST_PORT_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[0-9]{1,5})?$/
const RFC7065_TURN_URI_RE = /^turns?:(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?(?:\?transport=(udp|tcp))?$/i
const PROXY_PREFIX_RE = /^\/[^\s"'`\\;{}]*$/
const OUTER_ASCII_WS_RE = /^[ \t\r\n]|[ \t\r\n]$/
const ASCII_CTL_RE = /[\x00-\x1f\x7f]/
const PLACEHOLDER_SECRET_PATTERNS = [
  /^replace[-_ ]?with[-_ ]?/i,
  /^change[-_ ]?me$/i,
  /^your[-_ ]?(?:signal|access|turn)?[-_ ]?(?:secret|password|pass|token)$/i,
  /^(?:example|sample|demo|test|default)[-_ ]?(?:secret|password|pass|token)$/i,
  /^(?:password|passw0rd|secret|admin|123456|12345678|qwerty)$/i,
]

function isValidHostnameOnly(value) {
  return HOST_ONLY_RE.test(value) && !value.includes('..')
}

function isValidHostPort(value) {
  if (!HOST_PORT_RE.test(value)) return false
  const idx = value.lastIndexOf(':')
  if (idx < 0) return !value.includes('..')
  if (value.slice(0, idx).includes('..')) return false
  const portStr = value.slice(idx + 1)
  if (portStr.startsWith('0')) return false
  const port = Number(portStr)
  return Number.isInteger(port) && port >= 1 && port <= 65535
}

function isValidTurnUrl(raw) {
  const trimmed = String(raw ?? '').trim()
  if (!trimmed || trimmed.includes('//') || ASCII_CTL_RE.test(trimmed)) return false
  const m = RFC7065_TURN_URI_RE.exec(trimmed)
  if (!m) return false
  const host = m[1]
  if (
    !host ||
    host.replace(/\./g, '') === '' ||
    host.startsWith('.') ||
    host.endsWith('.') ||
    host.includes('..')
  ) {
    return false
  }
  if (host.startsWith('[') && host.endsWith(']')) {
    const inner = host.slice(1, -1)
    if (!inner.includes(':') || !/^[0-9a-fA-F:]+$/.test(inner)) return false
  }
  if (m[2]) {
    if (m[2].startsWith('0')) return false
    const p = Number(m[2])
    if (!Number.isInteger(p) || p < 1 || p > 65535) return false
  }
  return true
}

function isValidProxyUrl(raw) {
  const rawStr = String(raw ?? '')
  if (ASCII_CTL_RE.test(rawStr)) return false
  const trimmed = rawStr.trim()
  if (!trimmed) return true
  if (/\s/.test(trimmed)) return false
  // Reject malformed empty trailing port like `http://proxy.example.com:` before WHATWG normalization drops `:`.
  const authMatch = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(trimmed)
  if (!authMatch || authMatch[1].endsWith(':')) return false
  let parsed
  try {
    parsed = new URL(trimmed)
  } catch {
    return false
  }
  const scheme = parsed.protocol.toLowerCase()
  if (scheme !== 'http:' && scheme !== 'https:' && scheme !== 'socks5:' && scheme !== 'socks5h:') {
    return false
  }
  if (!parsed.hostname) return false
  if (parsed.port) {
    const p = Number(parsed.port)
    if (!Number.isInteger(p) || p < 1 || p > 65535) return false
  }
  return true
}

function safeDockerFileBasename(rawPath) {
  const normalized = String(rawPath ?? '').trim().replace(/\\/g, '/').replace(/\/+$/, '')
  const seg = normalized.split('/').pop() || ''
  if (!seg || seg === '.' || seg === '..' || /[\x00-\x1f\x7f:/\\]/.test(seg)) {
    return 'file'
  }
  return seg
}

function utf8ByteLength(value) {
  const s = String(value ?? '')
  if (typeof TextEncoder === 'function') {
    return new TextEncoder().encode(s).byteLength
  }
  let bytes = 0
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i)
    if (code <= 0x7f) {
      bytes += 1
    } else if (code <= 0x7ff) {
      bytes += 2
    } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < s.length) {
      const next = s.charCodeAt(i + 1)
      if (next >= 0xdc00 && next <= 0xdfff) {
        bytes += 4
        i++
      } else {
        bytes += 3
      }
    } else {
      bytes += 3
    }
  }
  return bytes
}

/**
 * Mirrors Go `pkg/config/loader.go` (`ValidateSecret` / `ValidateBearerSecret`) Fail-Closed
 * secret hygiene checks: rejects whitespace-only values, leading/trailing ASCII whitespace
 * (SP/HTAB/CR/LF), and ASCII control characters (< 0x20 or 0x7f), while allowing interior spaces
 * and UTF-8.
 */
export function validateSecretHygiene(value) {
  const s = String(value ?? '')
  // Include Unicode White_Space (notably U+0085 NEL, omitted by JS String.prototype.trim())
  // so whitespace-only detection matches Go strings.TrimSpace / unicode.IsSpace Fail-Closed.
  if (s.trim().length === 0 || /^\p{White_Space}*$/u.test(s)) return 'empty'
  if (OUTER_ASCII_WS_RE.test(s)) return 'outer_whitespace'
  if (ASCII_CTL_RE.test(s)) return 'control_chars'
  return ''
}

export function isPlaceholderSecret(value) {
  const trimmed = String(value ?? '').trim()
  if (!trimmed) return false
  return PLACEHOLDER_SECRET_PATTERNS.some((re) => re.test(trimmed))
}

const BASE_DEFAULTS = {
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
  nodeId: 'my-app',
  accessMode: 'password',
  enableTurn: false,
  turnUrl: 'turn:turn.example.com:3478?transport=udp',
  turnUser: 'relay-user',
  upstreamHost: '',
  sni: '',
  proxyUrl: '',
  enableMetrics: false,
  crossOriginIsolated: false,
  includeShareLinkCmd: false,
  dockerDesktopHost: false,
}

export const PRESETS = {
  'tier1-dual-domain': {
    ...BASE_DEFAULTS,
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
    mode: 'local',
    serverRuntime: 'cli',
    agentRuntime: 'cli',
    agentTargetKind: 'http',
    targetUrl: 'http://127.0.0.1:8080',
    nodeId: 'my-app',
  },
}

export function createDefaultInput(presetKey = 'tier1-dual-domain') {
  const base = PRESETS[presetKey] || PRESETS['tier1-dual-domain']
  return {
    ...base,
    // Never ship static placeholder secrets — browser UI populates high-entropy Web Crypto values on mount.
    signalSecret: '',
    accessSecret: '',
    turnPass: '',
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

function normalizeStripPrefix(raw) {
  const trimmed = String(raw ?? '').trim()
  if (!trimmed || trimmed === '/') return ''
  const withLead = trimmed.startsWith('/') ? trimmed : `/${trimmed}`
  return withLead.replace(/\/+$/, '')
}

function parseHttpUrlParts(rawUrl, fallbackPort = '18080') {
  try {
    const u = new URL(rawUrl)
    const isHttps = u.protocol === 'https:'
    const port = u.port || (isHttps ? '443' : '80')
    const host = u.hostname || '127.0.0.1'
    return { isHttps, host, port, origin: `${u.protocol}//${u.host}`, valid: true }
  } catch {
    return {
      isHttps: false,
      host: '127.0.0.1',
      port: fallbackPort,
      origin: `http://127.0.0.1:${fallbackPort}`,
      valid: false,
    }
  }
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

// ---- Public Signaling Reverse-Proxy Templates ----

function buildServerNginxSnippet({
  portalHost,
  portalPort = '',
  sandboxServerName,
  sandboxPort = '',
  tlsCertPath,
  tlsKeyPath,
  upstreamAddr,
  separateCerts = false,
}) {
  const effectivePortalPort = portalPort || '443'
  const effectiveSandboxPort = sandboxPort || '443'
  const wsLocation = [
    '    location /ws/ {',
    `        proxy_pass http://${upstreamAddr};`,
    '        proxy_http_version 1.1;',
    '        proxy_set_header Upgrade $http_upgrade;',
    '        proxy_set_header Connection $connection_upgrade;',
    '        proxy_set_header Host $http_host;',
    '        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;',
    '        proxy_read_timeout 3600s;',
    '        proxy_send_timeout 3600s;',
    '    }',
  ]
  const rootLocation = [
    '    location / {',
    `        proxy_pass http://${upstreamAddr};`,
    '        proxy_http_version 1.1;',
    '        proxy_set_header Host $http_host;',
    '        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;',
    '    }',
  ]

  if (separateCerts || effectivePortalPort !== effectiveSandboxPort) {
    const sandboxCertHost = sandboxServerName.replace(/^\*\./, '')
    const portalCert = separateCerts ? `/etc/letsencrypt/live/${portalHost}/fullchain.pem` : tlsCertPath
    const portalKey = separateCerts ? `/etc/letsencrypt/live/${portalHost}/privkey.pem` : tlsKeyPath
    const sandboxCert = separateCerts ? `/etc/letsencrypt/live/${sandboxCertHost}/fullchain.pem` : tlsCertPath
    const sandboxKey = separateCerts ? `/etc/letsencrypt/live/${sandboxCertHost}/privkey.pem` : tlsKeyPath
    return [
      'map $http_upgrade $connection_upgrade {',
      '    default upgrade;',
      "    ''      close;",
      '}',
      '',
      '# Portal domain (uses its own TLS certificate)',
      'server {',
      `    listen ${effectivePortalPort} ssl http2;`,
      `    server_name ${portalHost};`,
      '',
      `    ssl_certificate     ${portalCert};`,
      `    ssl_certificate_key ${portalKey};`,
      '',
      ...wsLocation,
      '',
      ...rootLocation,
      '}',
      '',
      '# Sandbox domain (separate root domain — uses its own wildcard or host TLS certificate)',
      'server {',
      `    listen ${effectiveSandboxPort} ssl http2;`,
      `    server_name ${sandboxServerName};`,
      '',
      `    ssl_certificate     ${sandboxCert};`,
      `    ssl_certificate_key ${sandboxKey};`,
      '',
      ...rootLocation,
      '}',
    ].join('\n')
  }

  return [
    'map $http_upgrade $connection_upgrade {',
    '    default upgrade;',
    "    ''      close;",
    '}',
    '',
    'server {',
    `    listen ${effectivePortalPort} ssl http2;`,
    `    server_name ${portalHost} ${sandboxServerName};`,
    '',
    `    ssl_certificate     ${tlsCertPath};`,
    `    ssl_certificate_key ${tlsKeyPath};`,
    '',
    ...wsLocation,
    '',
    ...rootLocation,
    '}',
  ].join('\n')
}

function buildServerCaddySnippet({
  portalHost,
  portalPort = '',
  sandboxServerName,
  sandboxPort = '',
  isWildcard,
  upstreamAddr,
}) {
  const hasCustomPortalPort = Boolean(portalPort && portalPort !== '443')
  const hasCustomSandboxPort = Boolean(sandboxPort && sandboxPort !== '443')
  // Prefix non-443 custom ports (e.g. :8443, :8080) with explicit `https://` so Caddy enables TLS on them.
  const portalAddr = hasCustomPortalPort ? `https://${portalHost}:${portalPort}` : portalHost
  const sandboxAddr = hasCustomSandboxPort ? `https://${sandboxServerName}:${sandboxPort}` : sandboxServerName
  const hasNon443Port = hasCustomPortalPort || hasCustomSandboxPort

  const lines = [`${portalAddr}, ${sandboxAddr} {`]
  if (isWildcard) {
    lines.push('    tls {')
    lines.push('        # Note: wildcard DNS-01 requires a Caddy build with your DNS plugin')
    lines.push('        # (e.g. `xcaddy build --with github.com/caddy-dns/cloudflare` or a custom Docker image)')
    lines.push('        dns cloudflare {env.CF_API_TOKEN}')
    lines.push('    }')
  }
  lines.push(`    reverse_proxy ${upstreamAddr} {`)
  if (hasNon443Port) {
    lines.push('        # Preserve non-443 host:port so signal Host allowlist does not return 421:')
    lines.push('        header_up Host {http.request.hostport}')
  } else {
    lines.push('        # On non-443 ports (e.g. :8443), explicitly preserve host:port:')
    lines.push('        # header_up Host {http.request.hostport}')
  }
  lines.push('    }')
  lines.push('}')
  return lines.join('\n')
}

// ---- Intranet Agent Reverse-Proxy Templates (Nginx / Caddy / Apache) ----

function buildAgentNginxSnippet({
  listenHost,
  listenPort,
  listenHttps,
  vhostName,
  backendUrl,
  backendHttps,
  backendInsecure,
  forceHttpsProto,
  websocket,
  stripPrefix,
}) {
  const lines = ['# /etc/nginx/conf.d/p2p-agent-proxy.conf']
  if (websocket) {
    lines.push(
      'map $http_upgrade $connection_upgrade {',
      '    default upgrade;',
      "    ''      close;",
      '}',
      '',
    )
  }

  const bindHost = listenHost === 'localhost' ? '127.0.0.1' : listenHost
  const listenDirective = listenHttps
    ? `    listen ${bindHost}:${listenPort} ssl;`
    : `    listen ${bindHost}:${listenPort};`
  const locationPath = stripPrefix ? `${stripPrefix}/` : '/'
  const proxyPassTarget = stripPrefix
    ? `${backendUrl.replace(/\/+$/, '')}/`
    : backendUrl.replace(/\/+$/, '')

  lines.push('server {', listenDirective, `    server_name ${vhostName || '_'};`)
  if (listenHttps) {
    lines.push(
      '',
      '    # Local TLS certificate for this intranet reverse proxy',
      '    ssl_certificate     /etc/ssl/certs/local-proxy.pem;',
      '    ssl_certificate_key /etc/ssl/private/local-proxy.key;',
    )
  }
  lines.push(
    '',
    `    location ${locationPath} {`,
    `        proxy_pass ${proxyPassTarget};`,
    '        proxy_http_version 1.1;',
    '        proxy_set_header Host $http_host;',
    '        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;',
    `        proxy_set_header X-Forwarded-Proto ${forceHttpsProto ? 'https' : '$scheme'};`,
  )
  if (websocket) {
    lines.push(
      '        proxy_set_header Upgrade $http_upgrade;',
      '        proxy_set_header Connection $connection_upgrade;',
      '        proxy_read_timeout 3600s;',
    )
  }
  if (backendHttps) {
    lines.push('        proxy_ssl_server_name on;')
    if (backendInsecure) {
      lines.push('        # Skip TLS verification only between this local proxy and a self-signed LAN backend')
      lines.push('        proxy_ssl_verify off;')
    }
  }
  lines.push(
    '        proxy_buffering off;',
    '    }',
    '}',
  )
  return lines.join('\n')
}

function buildAgentCaddySnippet({
  listenHost,
  listenPort,
  listenHttps,
  vhostName,
  backendUrl,
  backendHttps,
  backendInsecure,
  forceHttpsProto,
  websocket,
  stripPrefix,
}) {
  const bindHost = listenHost === 'localhost' ? '127.0.0.1' : listenHost
  const lines = ['# /etc/caddy/Caddyfile.p2p-agent']
  if (!listenHttps) {
    lines.push('{', '    auto_https off', '}', '')
  }

  const siteLabel = listenHttps
    ? vhostName
      ? `https://${vhostName}:${listenPort}`
      : `https://${bindHost}:${listenPort}`
    : vhostName
      ? `http://${vhostName}:${listenPort}`
      : `http://${bindHost}:${listenPort}`

  lines.push(`${siteLabel} {`, `    bind ${bindHost}`)
  if (listenHttps) {
    lines.push('    # Uses local self-signed internal CA (enable insecure_target on Agent or trust Caddy CA)')
    lines.push('    tls internal')
  }
  if (websocket) {
    lines.push('    # Caddy proxies HTTP/1.1 WebSocket upgrades automatically')
  }

  const rpBody = []
  if (forceHttpsProto) {
    rpBody.push('header_up X-Forwarded-Proto https')
  }
  if (backendHttps && backendInsecure) {
    rpBody.push('transport http {', '    tls_insecure_skip_verify', '}')
  }

  const renderReverseProxy = (indent) => {
    if (rpBody.length === 0) {
      lines.push(`${indent}reverse_proxy ${backendUrl}`)
    } else {
      lines.push(`${indent}reverse_proxy ${backendUrl} {`)
      for (const l of rpBody) {
        lines.push(`${indent}    ${l}`)
      }
      lines.push(`${indent}}`)
    }
  }

  if (stripPrefix) {
    lines.push(`    handle_path ${stripPrefix}/* {`)
    renderReverseProxy('        ')
    lines.push('    }')
  } else {
    renderReverseProxy('    ')
  }

  lines.push('}')
  return lines.join('\n')
}

function buildAgentApacheSnippet({
  listenHost,
  listenPort,
  listenHttps,
  vhostName,
  backendUrl,
  backendHttps,
  backendInsecure,
  forceHttpsProto,
  websocket,
  stripPrefix,
}) {
  const bindHost = listenHost === 'localhost' ? '127.0.0.1' : listenHost
  const mods = ['proxy', 'proxy_http', 'headers']
  if (websocket) mods.push('proxy_wstunnel')
  if (listenHttps || backendHttps) mods.push('ssl')

  const locationPath = stripPrefix ? `${stripPrefix}/` : '/'
  const backendNorm = `${backendUrl.replace(/\/+$/, '')}/`
  const wsOption = websocket ? ' upgrade=websocket' : ''

  const lines = [
    '# /etc/apache2/sites-available/p2p-agent-proxy.conf',
    `# Required Apache modules (Apache >= 2.4.47 for upgrade=websocket): a2enmod ${mods.join(' ')}`,
    `Listen ${bindHost}:${listenPort}`,
    '',
    `<VirtualHost ${bindHost}:${listenPort}>`,
    `    ServerName ${vhostName || 'localhost'}`,
    '    ProxyPreserveHost On',
    '    ProxyRequests Off',
    '    ProxyTimeout 3600',
  ]
  if (listenHttps) {
    lines.push(
      '',
      '    # Local TLS certificate for this intranet reverse proxy',
      '    SSLEngine on',
      '    SSLCertificateFile    /etc/ssl/certs/local-proxy.pem',
      '    SSLCertificateKeyFile /etc/ssl/private/local-proxy.key',
    )
  }
  if (backendHttps) {
    lines.push('', '    SSLProxyEngine on')
    if (backendInsecure) {
      lines.push(
        '    # Skip TLS verification only between this local proxy and a self-signed LAN backend',
        '    SSLProxyVerify none',
        '    SSLProxyCheckPeerCN off',
        '    SSLProxyCheckPeerName off',
      )
    }
  }
  if (forceHttpsProto) {
    lines.push('', '    RequestHeader set X-Forwarded-Proto "https"')
  }
  lines.push(
    '',
    `    ProxyPass        ${locationPath} ${backendNorm}${wsOption}`,
    `    ProxyPassReverse ${locationPath} ${backendNorm}`,
    '</VirtualHost>',
  )
  return lines.join('\n')
}

// ---- Docker Compose & systemd Builders ----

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
  const safeName = (nodeId || 'my-app').replace(/[^a-z0-9-]/g, '-')
  const volumes = [
    '      - ./agent.yaml:/etc/webrtc-gateway/agent.yaml:ro',
    '      - agent_identity:/var/lib/webrtc-gateway',
  ]
  if (agentTargetKind === 'dir') {
    volumes.push(`      - ${dirPath || '/srv/share'}:/srv/share:ro`)
  } else if (agentTargetKind === 'file') {
    const hostFile = filePath || '/srv/share/release.tar.gz'
    const containerFile = `/srv/share/${safeDockerFileBasename(hostFile)}`
    volumes.push(`      - ${hostFile}:${containerFile}:ro`)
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
 * Generates validated, ready-to-use server + agent configurations, public & intranet
 * reverse-proxy snippets, DNS checklists, and pre-flight `-check` commands.
 */
export function generateConfigBundle(rawInput = {}) {
  const input = { ...createDefaultInput(), ...rawInput }
  const isLocal = input.mode === 'local'
  const imageTag = String(input.imageTag || DEFAULT_IMAGE_TAG).trim() || DEFAULT_IMAGE_TAG
  const localPort = normalizeLocalPort(input.localPort)
  const nodeId = normalizeNodeId(input.nodeId) || 'my-app'

  const issues = [] // { level: 'error' | 'warning', code: string }
  const signalSecret = String(input.signalSecret ?? '')
  const accessSecret = String(input.accessSecret ?? '')
  const turnPass = String(input.turnPass ?? '')

  if (!NODE_ID_RE.test(nodeId) || nodeId.startsWith('sbx-') || nodeId.includes('..')) {
    issues.push({ level: 'error', code: 'invalid_node_id' })
  }

  // Secret Fail-Closed validation aligned with Go pkg/config/loader.go
  // (reject empty, leading/trailing ASCII whitespace, ASCII control chars, placeholders, and short machine secrets)
  const signalHygiene = validateSecretHygiene(signalSecret)
  if (signalHygiene === 'empty') {
    issues.push({ level: 'error', code: 'empty_signal_secret' })
  } else if (signalHygiene === 'outer_whitespace') {
    issues.push({ level: 'error', code: 'whitespace_signal_secret' })
  } else if (signalHygiene === 'control_chars') {
    issues.push({ level: 'error', code: 'control_signal_secret' })
  } else if (isPlaceholderSecret(signalSecret)) {
    issues.push({ level: 'error', code: 'placeholder_signal_secret' })
  } else if (utf8ByteLength(signalSecret) < 16) {
    issues.push({ level: 'error', code: 'short_signal_secret' })
  }

  if (input.accessMode === 'password') {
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
  let sandboxPort = ''
  let isWildcardSandbox = true
  let dnsRecords = []
  let certRequirementCode = 'local_none'

  if (!isLocal) {
    if (!isValidHostPort(portalHostPort) || !portalHostPort.includes('.')) {
      issues.push({ level: 'error', code: 'invalid_portal_domain' })
    }
    portalOrigin = `https://${portalHostPort}`

    if (input.domainTier === 'tier1') {
      if (!isValidHostPort(sandboxWildcardBase) || !sandboxWildcardBase.includes('.')) {
        issues.push({ level: 'error', code: 'invalid_sandbox_domain' })
      }
      sandboxOrigin = `https://*.${sandboxWildcardBase}`
      const sbxParts = splitHostAndPort(sandboxWildcardBase)
      sandboxServerName = `*.${sbxParts.host}`
      sandboxPort = sbxParts.port
      isWildcardSandbox = true
      certRequirementCode = 'tier1_wildcard'
      if (approximateRegistrableDomain(portalHostPort) === approximateRegistrableDomain(sandboxWildcardBase)) {
        issues.push({ level: 'error', code: 'tier1_same_root_domain' })
      }
      dnsRecords = [
        { host: splitHostAndPort(portalHostPort).host, type: 'A / AAAA', role: 'portal' },
        { host: `*.${sbxParts.host}`, type: 'A / AAAA', role: 'sandbox_wildcard' },
      ]
    } else if (input.domainTier === 'tier2_fixed') {
      if (!isValidHostPort(sandboxFixedHostPort) || !sandboxFixedHostPort.includes('.')) {
        issues.push({ level: 'error', code: 'invalid_sandbox_domain' })
      }
      sandboxOrigin = `https://${sandboxFixedHostPort}`
      const sbxParts = splitHostAndPort(sandboxFixedHostPort)
      sandboxServerName = sbxParts.host
      sandboxPort = sbxParts.port
      isWildcardSandbox = false
      certRequirementCode = 'tier2_fixed'
      issues.push({ level: 'warning', code: 'tier2_fixed_notice' })
      if (approximateRegistrableDomain(portalHostPort) === approximateRegistrableDomain(sandboxFixedHostPort)) {
        issues.push({ level: 'error', code: 'tier2_fixed_same_root_domain' })
      }
      dnsRecords = [
        { host: splitHostAndPort(portalHostPort).host, type: 'A / AAAA', role: 'portal' },
        { host: sbxParts.host, type: 'A / AAAA', role: 'sandbox_fixed' },
      ]
    } else {
      // tier2_samesite
      if (!isValidHostPort(sameSiteBase) || !sameSiteBase.includes('.')) {
        issues.push({ level: 'error', code: 'invalid_sandbox_domain' })
      } else if (
        isValidHostPort(portalHostPort) &&
        approximateRegistrableDomain(portalHostPort) !== approximateRegistrableDomain(sameSiteBase)
      ) {
        issues.push({ level: 'error', code: 'tier2_samesite_diff_root_domain' })
      }
      sandboxOrigin = `https://*.${sameSiteBase}`
      const sbxParts = splitHostAndPort(sameSiteBase)
      sandboxServerName = `*.${sbxParts.host}`
      sandboxPort = sbxParts.port
      allowSameSiteSandbox = true
      isWildcardSandbox = true
      certRequirementCode = 'tier2_samesite'
      issues.push({ level: 'warning', code: 'tier2_samesite_notice' })
      dnsRecords = [
        { host: splitHostAndPort(portalHostPort).host, type: 'A / AAAA', role: 'portal' },
        { host: `*.${sbxParts.host}`, type: 'A / AAAA', role: 'sandbox_samesite' },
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

  const serverCli = buildCliCommand('./signal', serverCliFlags, [['SIGNAL_SECRET', signalSecret]])
  const serverCheckCmd = isLocal
    ? `SIGNAL_SECRET=${shQuote(signalSecret)} ./signal -config server.yaml -check`
    : serverIsDocker
      ? 'docker compose run --rm signal -check'
      : 'sudo -u p2pgw env SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret /usr/local/bin/signal -config /etc/webrtc-gateway/server.yaml -check'

  const serverSecretSetup = [
    'id -u p2pgw >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin p2pgw',
    'install -d -m 0700 -o p2pgw -g p2pgw /etc/webrtc-gateway /var/lib/webrtc-gateway',
    `printf '%s' ${shQuote(signalSecret)} > /etc/webrtc-gateway/signal.secret`,
    'chown -R p2pgw:p2pgw /etc/webrtc-gateway /var/lib/webrtc-gateway',
    'chmod 0600 /etc/webrtc-gateway/signal.secret',
  ].join('\n')

  let reverseProxyConfig = ''
  let reverseProxyKind = ''
  if (!isLocal && input.tlsMode === 'nginx') {
    reverseProxyKind = 'nginx'
    const portalParts = splitHostAndPort(portalHostPort)
    reverseProxyConfig = buildServerNginxSnippet({
      portalHost: portalParts.host,
      portalPort: portalParts.port,
      sandboxServerName,
      sandboxPort,
      tlsCertPath,
      tlsKeyPath,
      upstreamAddr: '127.0.0.1:8888',
      separateCerts: !allowSameSiteSandbox,
    })
  } else if (!isLocal && input.tlsMode === 'caddy') {
    reverseProxyKind = 'caddy'
    const portalParts = splitHostAndPort(portalHostPort)
    if (portalParts.port === '80' || sandboxPort === '80') {
      issues.push({ level: 'error', code: 'caddy_https_port_80' })
    }
    reverseProxyConfig = buildServerCaddySnippet({
      portalHost: portalParts.host,
      portalPort: portalParts.port,
      sandboxServerName,
      sandboxPort,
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
  const isReverseProxyTarget = input.agentTargetKind === 'reverse_proxy'
  const isTargetMode =
    input.agentTargetKind === 'http' ||
    input.agentTargetKind === 'https_selfsigned' ||
    isReverseProxyTarget

  let resolvedTargetUrl = String(input.targetUrl || '').trim()
  if (isTargetMode && !resolvedTargetUrl) {
    if (input.agentTargetKind === 'https_selfsigned') {
      resolvedTargetUrl = 'https://192.0.2.10:8006'
    } else if (isReverseProxyTarget) {
      resolvedTargetUrl = 'http://127.0.0.1:18080'
    } else {
      resolvedTargetUrl = 'http://127.0.0.1:8080'
    }
  }
  if (isTargetMode && !/^https?:\/\/\S+$/i.test(resolvedTargetUrl)) {
    issues.push({ level: 'error', code: 'invalid_target_url' })
  }

  const targetIsHttps = /^https:\/\//i.test(resolvedTargetUrl)
  if (input.agentTargetKind === 'https_selfsigned' && !targetIsHttps) {
    issues.push({ level: 'error', code: 'selfsigned_requires_https_target' })
  }
  const insecureTarget =
    (input.agentTargetKind === 'https_selfsigned' && targetIsHttps) ||
    (isReverseProxyTarget && targetIsHttps && Boolean(input.agentProxyInsecureTarget))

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
  const effectiveFilePath = agentIsDocker
    ? `/srv/share/${safeDockerFileBasename(resolvedFilePath)}`
    : resolvedFilePath

  const identityKeyPath = isLocal
    ? ''
    : `/var/lib/webrtc-gateway/${nodeId}.ed25519.key`

  const turnUrl = input.enableTurn ? String(input.turnUrl || '').trim() : ''
  const turnUser = input.enableTurn ? String(input.turnUser || '').trim() : ''
  if (input.enableTurn) {
    if (!isValidTurnUrl(turnUrl)) {
      issues.push({ level: 'error', code: 'invalid_turn_url' })
    }
    const turnPassHygiene = validateSecretHygiene(turnPass)
    if (!turnUser || turnPassHygiene === 'empty') {
      issues.push({ level: 'error', code: 'incomplete_turn_credentials' })
    } else if (turnPassHygiene === 'outer_whitespace') {
      issues.push({ level: 'error', code: 'whitespace_turn_pass' })
    } else if (turnPassHygiene === 'control_chars') {
      issues.push({ level: 'error', code: 'control_turn_pass' })
    } else if (isPlaceholderSecret(turnPass)) {
      issues.push({ level: 'error', code: 'placeholder_turn_pass' })
    }
  }

  const upstreamHost = isTargetMode ? String(input.upstreamHost || '').trim() : ''
  const sni = isTargetMode && targetIsHttps ? String(input.sni || '').trim() : ''
  const rawProxyUrl = isTargetMode ? String(input.proxyUrl ?? '') : ''
  const proxyUrl = rawProxyUrl.trim()

  if (upstreamHost && !isValidHostPort(upstreamHost.toLowerCase())) {
    issues.push({ level: 'error', code: 'invalid_upstream_host' })
  }
  if (sni && !isValidHostnameOnly(sni.toLowerCase())) {
    issues.push({ level: 'error', code: 'invalid_sni' })
  }
  if (rawProxyUrl && !isValidProxyUrl(rawProxyUrl)) {
    issues.push({ level: 'error', code: 'invalid_proxy_url' })
  }

  // ---- Intranet Reverse Proxy Snippet (Nginx / Caddy / Apache) ----
  let agentReverseProxyConfig = ''
  let agentReverseProxyKind = ''
  if (isReverseProxyTarget) {
    const sw = ['nginx', 'caddy', 'apache'].includes(input.agentProxySoftware)
      ? input.agentProxySoftware
      : 'nginx'
    agentReverseProxyKind = sw

    const backendUrl = String(input.agentProxyBackendUrl || '').trim() || 'http://127.0.0.1:8080'
    if (!/^https?:\/\/\S+$/i.test(backendUrl)) {
      issues.push({ level: 'error', code: 'invalid_proxy_backend_url' })
    }

    const stripPrefix = normalizeStripPrefix(input.agentProxyStripPrefix)
    if (stripPrefix && !PROXY_PREFIX_RE.test(stripPrefix)) {
      issues.push({ level: 'error', code: 'invalid_proxy_strip_prefix' })
    }

    const listenParts = parseHttpUrlParts(resolvedTargetUrl, '18080')
    const backendIsHttps = /^https:\/\//i.test(backendUrl)
    const vhostName = upstreamHost ? splitHostAndPort(upstreamHost).host : ''
    const proxyParams = {
      listenHost: listenParts.host,
      listenPort: listenParts.port,
      listenHttps: listenParts.isHttps,
      vhostName,
      backendUrl,
      backendHttps: backendIsHttps,
      backendInsecure: backendIsHttps && Boolean(input.agentProxyBackendInsecure),
      forceHttpsProto: Boolean(input.agentProxyForceHttpsProto),
      websocket: input.agentProxyWebsocket !== false,
      stripPrefix,
    }

    if (sw === 'nginx') {
      agentReverseProxyConfig = buildAgentNginxSnippet(proxyParams)
    } else if (sw === 'caddy') {
      agentReverseProxyConfig = buildAgentCaddySnippet(proxyParams)
    } else {
      agentReverseProxyConfig = buildAgentApacheSnippet(proxyParams)
    }
  }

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
    ...(input.crossOriginIsolated ? [['cross_origin_isolated', true]] : []),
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
    ...(input.crossOriginIsolated ? ['-cross-origin-isolated'] : []),
  ]

  const agentCli = buildCliCommand('./agent', agentCliFlags, agentCliEnv)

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
  const agentBinPath = isLocal ? './agent' : '/usr/local/bin/agent'
  const agentCheckCmd = agentIsDocker
    ? 'docker compose run --rm agent -check'
    : isLocal
      ? `${agentCheckEnv} ${agentBinPath} -config ${agentCheckCfgPath} -check`
      : `sudo -u p2pgw env ${agentCheckEnv} ${agentBinPath} -config ${agentCheckCfgPath} -check`

  const agentSecretSetupLines = [
    'id -u p2pgw >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin p2pgw',
    'install -d -m 0700 -o p2pgw -g p2pgw /etc/webrtc-gateway /var/lib/webrtc-gateway',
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
  agentSecretSetupLines.push('chown -R p2pgw:p2pgw /etc/webrtc-gateway /var/lib/webrtc-gateway')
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
    : buildCliCommand(agentBinPath, [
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
      agentReverseProxyKind,
      directTls,
      targetIsHttps,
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
      reverseProxyConfig: agentReverseProxyConfig,
    },
  }
}
