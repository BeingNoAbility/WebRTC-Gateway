/**
 * Pure configuration generator core for WebRTC Gateway.
 *
 * Shared by the VitePress interactive UI (`ConfigGenerator.vue`) and automated
 * Node + Go strict schema (`KnownFields(true)`) cross-validation tests.
 * Zero DOM or Node.js runtime dependencies.
 */

export const DEFAULT_IMAGE_TAG = 'v5.1.0'

const DEFAULT_PAGE_BASE_URL = 'https://beingnoability.github.io/WebRTC-Gateway/guide/config-generator'
const NODE_ID_RE = /^[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?$/
const HOST_ONLY_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/
const HOST_PORT_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[0-9]{1,5})?$/
const RFC7064_STUN_URI_RE = /^stuns?:(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?$/i
const RFC7065_TURN_URI_RE = /^turns?:(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?(?:\?transport=(udp|tcp))?$/i
const PROXY_PREFIX_RE = /^\/[^\s"'`\\;{}]*$/
const OUTER_ASCII_WS_RE = /^[ \t\r\n]|[ \t\r\n]$/
const ASCII_CTL_RE = /[\x00-\x1f\x7f]/
const VALID_LOG_LEVELS = new Set(['debug', 'info', 'warn', 'error'])
const VALID_LOG_FORMATS = new Set(['text', 'json'])
const PLACEHOLDER_SECRET_PATTERNS = [
  /^replace[-_ ]?with[-_ ]?/i,
  /^change[-_ ]?me$/i,
  /^your[-_ ]?(?:signal|access|turn)?[-_ ]?(?:secret|password|pass|token)$/i,
  /^(?:example|sample|demo|test|default)[-_ ]?(?:secret|password|pass|token)$/i,
  /^(?:password|passw0rd|secret|admin|123456|12345678|qwerty)$/i,
]

function isValidIPv4(value) {
  const parts = String(value ?? '').split('.')
  if (parts.length !== 4) return false
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return false
    const n = Number(part)
    if (n < 0 || n > 255) return false
  }
  return true
}

function expandIPv6Groups(value) {
  const s = String(value ?? '').trim().toLowerCase()
  if (!s || !s.includes(':') || !/^[0-9a-f:.]+$/.test(s)) return null
  if (s.includes(':::')) return null
  const halves = s.split('::')
  if (halves.length > 2) return null

  const parseSide = (side, allowIPv4Tail) => {
    if (!side) return []
    const tokens = side.split(':')
    const out = []
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]
      if (!tok) return null
      if (tok.includes('.')) {
        if (!allowIPv4Tail || i !== tokens.length - 1 || !isValidIPv4(tok)) return null
        const octets = tok.split('.').map(Number)
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3])
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null
        out.push(parseInt(tok, 16))
      }
    }
    return out
  }

  if (halves.length === 1) {
    const groups = parseSide(halves[0], true)
    if (!groups || groups.length !== 8) return null
    return groups
  }

  const left = parseSide(halves[0], false)
  const right = parseSide(halves[1], true)
  if (!left || !right) return null
  const missing = 8 - (left.length + right.length)
  if (missing < 1) return null
  return [...left, ...new Array(missing).fill(0), ...right]
}

function isValidIPv6(value) {
  return expandIPv6Groups(value) !== null
}

function isValidPortStr(portStr) {
  if (!/^\d{1,5}$/.test(portStr) || portStr.startsWith('0')) return false
  const p = Number(portStr)
  return Number.isInteger(p) && p >= 1 && p <= 65535
}

function isValidHostnameOnly(value) {
  return HOST_ONLY_RE.test(value) && !value.includes('..')
}

function isValidHostPort(value) {
  if (!HOST_PORT_RE.test(value)) return false
  const idx = value.lastIndexOf(':')
  if (idx < 0) return !value.includes('..')
  if (value.slice(0, idx).includes('..')) return false
  return isValidPortStr(value.slice(idx + 1))
}

function hasReservedSandboxLabel(host) {
  return String(host ?? '')
    .toLowerCase()
    .split('.')
    .some((label) => label.startsWith('sbx-'))
}

/**
 * Mirrors Go `pkg/signaling/origin.go:parseConfiguredOrigin`: rejects non-domain hosts,
 * IPv4/numeric literals, and reserved `sbx-*` DNS labels in public portal/sandbox origins.
 */
function isValidPublicDomainHostPort(hostPort) {
  if (!isValidHostPort(hostPort)) return false
  const { host } = splitHostAndPort(hostPort)
  if (!host || !host.includes('.') || isValidIPv4(host) || /^\d+(?:\.\d+)*$/.test(host)) {
    return false
  }
  if (hasReservedSandboxLabel(host)) return false
  return true
}

function posixNormalize(filePath) {
  const raw = String(filePath ?? '').trim()
  if (!raw) return ''
  const isAbs = raw.startsWith('/')
  const parts = raw.split('/')
  const stack = []
  for (const part of parts) {
    if (!part || part === '.') continue
    if (part === '..') {
      if (stack.length > 0 && stack[stack.length - 1] !== '..') {
        stack.pop()
      } else if (!isAbs) {
        stack.push('..')
      }
    } else {
      stack.push(part)
    }
  }
  const joined = stack.join('/')
  if (isAbs) return `/${joined}`
  return joined || '.'
}

function posixDirname(filePath) {
  const normalized = String(filePath ?? '').trim().replace(/\/+$/, '')
  const idx = normalized.lastIndexOf('/')
  if (idx < 0) return ''
  const rawDir = idx === 0 ? '/' : normalized.slice(0, idx)
  return posixNormalize(rawDir)
}

/**
 * Mirrors Go `pkg/agent/agent.go:isLoopbackHost` and `pkg/signaling/origin.go:IsLoopbackBindAddr`.
 * Accepts ONLY exact `localhost`, IPv4 `127.0.0.0/8`, or IPv6 `::1` (rejecting `sub.localhost`,
 * `0.0.0.0`, `::`, and IPv4-mapped `::ffff:127.0.0.1`).
 */
export function isExactLoopbackHost(hostname) {
  let h = String(hostname ?? '').trim().toLowerCase()
  if (h.startsWith('[') && h.endsWith(']')) {
    h = h.slice(1, -1)
  }
  if (!h) return false
  if (h === 'localhost') return true
  if (isValidIPv4(h)) {
    return Number(h.split('.')[0]) === 127
  }
  if (h.includes(':') && !h.includes('.')) {
    const groups = expandIPv6Groups(h)
    if (!groups) return false
    for (let i = 0; i < 7; i++) {
      if (groups[i] !== 0) return false
    }
    return groups[7] === 1
  }
  return false
}

function parseAuthorityStrict(authority) {
  if (!authority || authority.includes('@') || authority.endsWith(':') || /[ \t\\;'"<>/?#]/.test(authority)) {
    return null
  }
  if (authority.startsWith('[')) {
    const m = /^\[([^\]]+)\](?::(.*))?$/.exec(authority)
    if (!m) return null
    const rawHost = m[1].toLowerCase()
    if (!isValidIPv6(rawHost)) return null
    const portStr = m[2]
    if (portStr !== undefined && !isValidPortStr(portStr)) return null
    const hostPort = portStr ? `[${rawHost}]:${portStr}` : `[${rawHost}]`
    return { hostname: rawHost, port: portStr || '', hostPort, isIPv6: true }
  }

  const colonIdx = authority.indexOf(':')
  if (colonIdx !== authority.lastIndexOf(':')) return null
  const rawHost = (colonIdx >= 0 ? authority.slice(0, colonIdx) : authority).toLowerCase()
  const portStr = colonIdx >= 0 ? authority.slice(colonIdx + 1) : undefined
  if (!rawHost) return null
  if (portStr !== undefined && !isValidPortStr(portStr)) return null

  if (/^\d+(?:\.\d+)*$/.test(rawHost)) {
    if (!isValidIPv4(rawHost)) return null
  } else if (!isValidHostnameOnly(rawHost)) {
    return null
  }

  const hostPort = portStr ? `${rawHost}:${portStr}` : rawHost
  return { hostname: rawHost, port: portStr || '', hostPort, isIPv6: false }
}

/**
 * Mirrors Go `cmd/agent/config.go:validatePortalURL` and `test/fixtures/config_validation_vectors.json`
 * (`portal_url` vectors) Fail-Closed: rejects control chars, whitespace, userinfo, non-http(s) schemes,
 * non-root paths, `?` queries, `#` fragments, trailing colons, leading-zero or out-of-range ports,
 * and malformed IPv6 hosts; strips a single trailing `/` to return a canonical origin.
 */
export function parsePortalUrlStrict(raw) {
  const rawStr = String(raw ?? '')
  if (ASCII_CTL_RE.test(rawStr)) return { valid: false }
  const trimmed = rawStr.trim()
  if (!trimmed || /\s/.test(trimmed)) return { valid: false }
  if (trimmed.includes('?') || trimmed.includes('#')) return { valid: false }

  const schemeMatch = /^(https?):\/\//i.exec(trimmed)
  if (!schemeMatch) return { valid: false }
  const scheme = schemeMatch[1].toLowerCase()
  const rest = trimmed.slice(schemeMatch[0].length)
  const slashIdx = rest.indexOf('/')
  let authority = rest
  if (slashIdx >= 0) {
    const pathPart = rest.slice(slashIdx)
    if (pathPart !== '/') return { valid: false }
    authority = rest.slice(0, slashIdx)
  }

  const auth = parseAuthorityStrict(authority)
  if (!auth) return { valid: false }

  try {
    const parsed = new URL(`${scheme}://${auth.hostPort}`)
    if (!parsed.hostname) return { valid: false }
  } catch {
    return { valid: false }
  }

  return {
    valid: true,
    scheme,
    hostname: auth.hostname,
    port: auth.port,
    hostPort: auth.hostPort,
    origin: `${scheme}://${auth.hostPort}`,
  }
}

/**
 * Mirrors Go `pkg/agent/signaling_client.go:BuildAgentSignalURL` Fail-Closed: accepts `ws:`, `wss:`,
 * `http:`, or `https:`, normalizes to `ws://` / `wss://` with `/ws`, and flags custom non-`/ws` paths
 * because Go always rewrites the WebSocket path to `/ws/agent/<node_id>`.
 */
export function parseSignalUrlOverrideStrict(raw) {
  const rawStr = String(raw ?? '')
  if (ASCII_CTL_RE.test(rawStr)) return { empty: false, valid: false }
  const trimmed = rawStr.trim()
  if (!trimmed) return { empty: true, valid: true }
  if (/\s/.test(trimmed) || trimmed.includes('?') || trimmed.includes('#')) {
    return { empty: false, valid: false }
  }

  const schemeMatch = /^(wss?|https?):\/\//i.exec(trimmed)
  if (!schemeMatch) return { empty: false, valid: false }
  const rawScheme = schemeMatch[1].toLowerCase()
  const normScheme = rawScheme === 'https' || rawScheme === 'wss' ? 'wss' : 'ws'
  const rest = trimmed.slice(schemeMatch[0].length)
  const slashIdx = rest.indexOf('/')
  const authority = slashIdx >= 0 ? rest.slice(0, slashIdx) : rest
  const pathPart = slashIdx >= 0 ? rest.slice(slashIdx) : ''

  const auth = parseAuthorityStrict(authority)
  if (!auth) return { empty: false, valid: false }

  try {
    const parsed = new URL(`${normScheme}://${auth.hostPort}${pathPart || '/ws'}`)
    if (!parsed.hostname) return { empty: false, valid: false }
  } catch {
    return { empty: false, valid: false }
  }

  const customPathIgnored = pathPart !== '' && pathPart !== '/' && pathPart !== '/ws' && pathPart !== '/ws/'
  return {
    empty: false,
    valid: true,
    scheme: normScheme,
    hostname: auth.hostname,
    port: auth.port,
    hostPort: auth.hostPort,
    url: `${normScheme}://${auth.hostPort}/ws`,
    customPathIgnored,
  }
}

/**
 * Strictly parses an optional integer input within `[min, max]`.
 * Only `undefined`, `null`, and empty/whitespace-only strings count as omitted;
 * rejects `0` when `min > 0`, negative numbers, floats, scientific notation, hex, and out-of-range values.
 */
export function parseOptionalIntInRange(raw, min, max) {
  if (raw === undefined || raw === null) {
    return { empty: true, valid: true, value: undefined }
  }
  const s = typeof raw === 'number' ? String(raw) : String(raw).trim()
  if (s === '') {
    return { empty: true, valid: true, value: undefined }
  }
  if (!/^\d+$/.test(s)) {
    return { empty: false, valid: false, value: undefined }
  }
  const n = Number(s)
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    return { empty: false, valid: false, value: undefined }
  }
  return { empty: false, valid: true, value: n }
}

/**
 * Mirrors Go `cmd/agent/config.go:parseSTUNServers` (RFC 7064 CSV or `none`/`off`).
 */
export function isValidStunServers(raw) {
  const rawStr = String(raw ?? '')
  if (ASCII_CTL_RE.test(rawStr)) return false
  const trimmed = rawStr.trim()
  if (!trimmed) return true
  const lower = trimmed.toLowerCase()
  if (lower === 'none' || lower === 'off') return true
  const parts = trimmed
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean)
  if (parts.length === 0) return false
  for (const s of parts) {
    if (s.includes('//')) return false
    const m = RFC7064_STUN_URI_RE.exec(s)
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
      if (!isValidIPv6(host.slice(1, -1))) return false
    }
    if (m[2] && !isValidPortStr(m[2])) {
      return false
    }
  }
  return true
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
    if (!isValidIPv6(host.slice(1, -1))) return false
  }
  if (m[2] && !isValidPortStr(m[2])) {
    return false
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

export function createDefaultInput(presetKey = 'tier1-dual-domain') {
  const base =
    (hasOwn(PRESETS, presetKey) && PRESETS[presetKey]) ||
    (hasOwn(ROLE_PRESETS, presetKey) && ROLE_PRESETS[presetKey]) ||
    PRESETS['tier1-dual-domain']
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
    if (parsedPortal.valid) {
      out.portal = parsedPortal.origin
    }
  }

  const signalRaw = params.get('signal')
  if (signalRaw) {
    const parsedSignal = parseSignalUrlOverrideStrict(signalRaw)
    if (parsedSignal.valid && !parsedSignal.empty) {
      out.signal = parsedSignal.url
    }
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
  const afterScheme = baseRaw.replace(/^https?:\/\//i, '')
  const rawAuthority = afterScheme.split(/[/?#]/, 1)[0]
  if (!rawAuthority || rawAuthority.includes('@') || rawAuthority.endsWith(':') || /\s/.test(rawAuthority)) {
    return ''
  }
  const portalParsed = parsePortalUrlStrict(portalOrigin)
  if (!portalParsed.valid) {
    return ''
  }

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
    if (sigParsed.valid && !sigParsed.empty) {
      urlObj.searchParams.set('signal', sigParsed.url)
    }
  }
  if (profile === 'simple' || profile === 'ops') {
    urlObj.searchParams.set('profile', profile)
  }
  return urlObj.toString()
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
  if (/[\s#"'`$\\]/.test(str)) {
    // Prefer single quotes for Docker Compose `.env` so `$VAR` / `${VAR}` stays literal.
    // Fall back to double quotes with escaped `\$` when the secret contains `'` or `\`,
    // because Docker Compose `.env` treats `\` as an escape inside single quotes (breaking trailing `\`).
    if (!str.includes("'") && !str.includes('\\')) {
      return `'${str}'`
    }
    return JSON.stringify(str).replace(/\$/g, '\\$')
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

function buildServerDockerCompose({
  imageTag,
  directTls,
  tlsCertPath,
  tlsKeyPath,
  hasEnv = true,
  useNodeSecrets = false,
  enableMetrics = false,
}) {
  const ports = directTls
    ? ['      # Map public 443 to non-root container port 8443 (UID 10001 + cap_drop: ALL)', '      - "443:8443"']
    : ['      # Bind loopback only so host Nginx/Caddy terminates TLS', '      - "127.0.0.1:8888:8888"']
  if (enableMetrics) {
    ports.push('      # Expose Prometheus /metrics & /healthz to host loopback only')
    ports.push('      - "127.0.0.1:9090:9090"')
  }
  const extraVolumes = []
  if (useNodeSecrets) {
    extraVolumes.push('      - ./node-secrets.yaml:/etc/webrtc-gateway/node-secrets.yaml:ro')
  }
  if (directTls) {
    extraVolumes.push(`      - ${tlsCertPath}:/etc/webrtc-gateway/certs/fullchain.pem:ro`)
    extraVolumes.push(`      - ${tlsKeyPath}:/etc/webrtc-gateway/certs/privkey.pem:ro`)
  }
  const envFileLines = hasEnv ? ['    env_file:', '      - .env'] : []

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
    ...envFileLines,
    '    volumes:',
    '      - ./server.yaml:/etc/webrtc-gateway/server.yaml:ro',
    '      - signal_state:/var/lib/webrtc-gateway',
    ...extraVolumes,
    '',
    'volumes:',
    '  signal_state:',
  ].join('\n')
}

function buildAgentDockerCompose({
  imageTag,
  nodeId,
  agentTargetKind,
  dirPath,
  filePath,
  dockerDesktopHost,
  hasEnv = true,
  enableMetrics = false,
}) {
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
        ...(enableMetrics
          ? [
              '    ports:',
              '      # Expose Prometheus /metrics & /healthz to host loopback only',
              '      - "127.0.0.1:9091:9091"',
            ]
          : []),
        '    extra_hosts:',
        '      - "host.docker.internal:host-gateway"',
      ]
    : ['    network_mode: "host"']
  const envFileLines = hasEnv ? ['    env_file:', '      - .env'] : []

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
    ...envFileLines,
    '    volumes:',
    ...volumes,
    '',
    'volumes:',
    '  agent_identity:',
  ].join('\n')
}

function buildServerSystemd({ bindLowPort, useNodeSecrets = false }) {
  const envLines = useNodeSecrets
    ? []
    : ['Environment=SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret']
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
    ...envLines,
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

function buildAgentSystemd({ nodeId, accessMode, enableTurn, requireSignalSecret = true }) {
  const envLines = []
  if (requireSignalSecret) {
    envLines.push('Environment=SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret')
  }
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

function validateSignalSecret(issues, signalSecret, opsOnly) {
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

/**
 * Generates validated, ready-to-use server + agent configurations, public & intranet
 * reverse-proxy snippets, DNS checklists, secret-free Agent handoff URLs, and pre-flight `-check` commands.
 */
export function generateConfigBundle(rawInput = {}) {
  const input = { ...createDefaultInput(), ...rawInput }
  const scope = input.scope === 'signal' || input.scope === 'agent' ? input.scope : 'both'
  const profile = input.profile === 'ops' ? 'ops' : 'simple'
  // Enforce local mode strictly for `scope === 'both'` so switching roles from `local-try` never leaks local state.
  const isLocal = scope === 'both' && input.mode === 'local'
  const imageTag = String(input.imageTag || DEFAULT_IMAGE_TAG).trim() || DEFAULT_IMAGE_TAG
  const localPort = normalizeLocalPort(input.localPort)
  const rawNodeId = normalizeNodeId(input.nodeId) || 'my-app'
  const nodeId = scope === 'signal' ? 'my-app' : rawNodeId

  const effectiveSignalAuthMode = isLocal
    ? 'shared_secret'
    : input.signalAuthMode === 'node_secrets'
      ? 'node_secrets'
      : 'shared_secret'
  const effectiveAgentSignalAuthMode =
    scope === 'agent' && input.agentSignalAuthMode === 'anonymous' ? 'anonymous' : 'secret'

  const issues = [] // { level: 'error' | 'warning', code: string, opsOnly?: boolean }
  const signalSecret = String(input.signalSecret ?? '')
  const accessSecret = String(input.accessSecret ?? '')
  const turnPass = String(input.turnPass ?? '')

  // ---- Signal Secret & Node ID Validation (Scope-Aware) ----
  const requireSignalSecret = scope !== 'agent' || effectiveAgentSignalAuthMode === 'secret'
  if (requireSignalSecret) {
    validateSignalSecret(issues, signalSecret, scope === 'both')
  } else {
    issues.push({ level: 'warning', code: 'agent_anonymous_signal_notice', opsOnly: true })
  }

  const nodeIdValid = NODE_ID_RE.test(nodeId) && !nodeId.startsWith('sbx-') && !nodeId.includes('..')
  if (scope !== 'signal') {
    if (!nodeIdValid) {
      issues.push({ level: 'error', code: 'invalid_node_id' })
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
  }

  // ---- Resolve Origins & Server Parameters ----
  const portalHostPort = cleanHostInput(input.portalDomain) || 'portal.example.com'
  const sandboxWildcardBase = cleanHostInput(input.sandboxBaseDomain) || 'sandbox.example.net'
  const sandboxFixedHostPort = cleanHostInput(input.sandboxFixedDomain) || 'app.example.net'
  const sameSiteBase = cleanHostInput(input.sameSiteSandboxBase) || deriveSameSiteSandboxBase(portalHostPort)

  let portalOrigin = `http://localhost:${localPort}`
  let portalOriginValid = true
  let sandboxOrigin = ''
  let allowSameSiteSandbox = false
  let sandboxServerName = ''
  let sandboxPort = ''
  let isWildcardSandbox = true
  let dnsRecords = []
  let certRequirementCode = 'local_none'
  let parsedAgentPortal = null

  if (scope !== 'agent') {
    if (!isLocal) {
      if (!isValidPublicDomainHostPort(portalHostPort)) {
        issues.push({ level: 'error', code: 'invalid_portal_domain' })
        portalOriginValid = false
      }
      portalOrigin = `https://${portalHostPort}`

      if (input.domainTier === 'tier1') {
        if (!isValidPublicDomainHostPort(sandboxWildcardBase)) {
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
        if (!isValidPublicDomainHostPort(sandboxFixedHostPort)) {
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
        if (!isValidPublicDomainHostPort(sameSiteBase)) {
          issues.push({ level: 'error', code: 'invalid_sandbox_domain' })
        } else if (
          isValidPublicDomainHostPort(portalHostPort) &&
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
  } else {
    // scope === 'agent': derive portalOrigin strictly from agentPortalUrl
    parsedAgentPortal = parsePortalUrlStrict(input.agentPortalUrl)
    if (!parsedAgentPortal.valid) {
      issues.push({ level: 'error', code: 'invalid_agent_portal_url' })
      portalOrigin = 'https://portal.example.com'
      portalOriginValid = false
    } else {
      portalOrigin = parsedAgentPortal.origin
      portalOriginValid = true
    }
    certRequirementCode = 'agent_only'
  }

  // ---- Server Ops Validation & Artifacts ----
  const directTls = scope !== 'agent' && !isLocal && (input.tlsMode === 'direct_tls' || input.tlsMode === 'cdn')
  const serverIsDocker = !isLocal && input.serverRuntime === 'docker'
  const useNodeSecrets = !isLocal && effectiveSignalAuthMode === 'node_secrets'

  const rawNodeSecretsFile = String(input.nodeSecretsFile ?? '')
  const trimmedNodeSecretsFile = rawNodeSecretsFile.trim()
  const resolvedNodeSecretsFile = trimmedNodeSecretsFile || '/etc/webrtc-gateway/node-secrets.yaml'
  const serverYamlNodeSecretsPath = serverIsDocker
    ? '/etc/webrtc-gateway/node-secrets.yaml'
    : resolvedNodeSecretsFile

  let maxIpConnsVal
  let maxIpMsgsVal
  let serverLogLevel = 'info'
  let serverLogFormat = 'text'
  const allowForceRekeyEnabled =
    scope !== 'agent' && !isLocal && effectiveSignalAuthMode === 'shared_secret' && Boolean(input.allowForceRekey)

  if (scope !== 'agent') {
    if (useNodeSecrets && !serverIsDocker) {
      if (
        !trimmedNodeSecretsFile ||
        ASCII_CTL_RE.test(rawNodeSecretsFile) ||
        trimmedNodeSecretsFile.endsWith('/') ||
        trimmedNodeSecretsFile.endsWith('\\') ||
        /(?:^|[\\/])\.{1,2}$/.test(trimmedNodeSecretsFile) ||
        (input.serverRuntime === 'systemd' && !trimmedNodeSecretsFile.startsWith('/'))
      ) {
        issues.push({ level: 'error', code: 'invalid_node_secrets_file', opsOnly: true })
      }
    }
    if (allowForceRekeyEnabled) {
      issues.push({ level: 'warning', code: 'shared_secret_force_rekey_notice', opsOnly: true })
    }
    const maxConnsRes = parseOptionalIntInRange(input.maxIpConns, 1, 10000)
    if (!maxConnsRes.valid) {
      issues.push({ level: 'error', code: 'invalid_max_ip_conns', opsOnly: true })
    } else if (!maxConnsRes.empty) {
      maxIpConnsVal = maxConnsRes.value
    }
    const maxMsgsRes = parseOptionalIntInRange(input.maxIpMsgs, 1, 100000)
    if (!maxMsgsRes.valid) {
      issues.push({ level: 'error', code: 'invalid_max_ip_msgs', opsOnly: true })
    } else if (!maxMsgsRes.empty) {
      maxIpMsgsVal = maxMsgsRes.value
    }
    const rawSrvLogLevel = String(input.serverLogLevel ?? 'info').trim().toLowerCase()
    if (!VALID_LOG_LEVELS.has(rawSrvLogLevel)) {
      issues.push({ level: 'error', code: 'invalid_server_log_level', opsOnly: true })
    } else {
      serverLogLevel = rawSrvLogLevel
    }
    const rawSrvLogFormat = String(input.serverLogFormat ?? 'text').trim().toLowerCase()
    if (!VALID_LOG_FORMATS.has(rawSrvLogFormat)) {
      issues.push({ level: 'error', code: 'invalid_server_log_format', opsOnly: true })
    } else {
      serverLogFormat = rawSrvLogFormat
    }
  }

  const serverAddr = isLocal
    ? `127.0.0.1:${localPort}`
    : directTls
      ? serverIsDocker
        ? '0.0.0.0:8443'
        : '0.0.0.0:443'
      : serverIsDocker
        ? '0.0.0.0:8888'
        : '127.0.0.1:8888'

  const serverMetricsAddrHost = isLocal && localPort === '9090' ? '127.0.0.1:9092' : '127.0.0.1:9090'
  const serverMetricsAddrYaml = serverIsDocker ? '0.0.0.0:9090' : serverMetricsAddrHost

  const tlsCertPath = String(input.tlsCertPath || '/etc/webrtc-gateway/certs/fullchain.pem').trim()
  const tlsKeyPath = String(input.tlsKeyPath || '/etc/webrtc-gateway/certs/privkey.pem').trim()
  const serverYamlCertPath = serverIsDocker ? '/etc/webrtc-gateway/certs/fullchain.pem' : tlsCertPath
  const serverYamlKeyPath = serverIsDocker ? '/etc/webrtc-gateway/certs/privkey.pem' : tlsKeyPath

  let trustedProxies = ''
  let clientIpHeader = ''
  if (!isLocal && scope !== 'agent') {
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
        ...(maxIpConnsVal !== undefined ? [['max_ip_conns', maxIpConnsVal]] : []),
        ...(maxIpMsgsVal !== undefined ? [['max_ip_msgs', maxIpMsgsVal]] : []),
        ...(input.enableMetrics ? [['metrics_addr', serverMetricsAddrHost]] : []),
        ...(serverLogLevel !== 'info' ? [['log_level', serverLogLevel]] : []),
        ...(serverLogFormat === 'json' ? [['log_format', 'json']] : []),
      ]
    : [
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
        ...(maxIpConnsVal !== undefined ? [['max_ip_conns', maxIpConnsVal]] : []),
        ...(maxIpMsgsVal !== undefined ? [['max_ip_msgs', maxIpMsgsVal]] : []),
        ...(input.enableMetrics ? [['metrics_addr', serverMetricsAddrYaml]] : []),
        ...(serverLogLevel !== 'info' ? [['log_level', serverLogLevel]] : []),
        ...(serverLogFormat === 'json' ? [['log_format', 'json']] : []),
      ]

  const serverYaml = [
    '# WebRTC Gateway Signaling Server configuration',
    useNodeSecrets
      ? '# Per-node admission secrets are loaded from node_secrets_file (chmod 0600, never commit to Git).'
      : '# Pass SIGNAL_SECRET via SIGNAL_SECRET_FILE or environment variable (never store secrets in Git).',
    buildYamlLines(serverEntries),
    '',
  ].join('\n')

  const hasServerEnv = !useNodeSecrets
  const serverEnv = hasServerEnv ? `SIGNAL_SECRET=${envValue(signalSecret)}\n` : ''

  const nodeSecretsExampleNode = scope === 'signal' || !nodeIdValid ? 'my-app' : nodeId
  const serverNodeSecretsYaml = useNodeSecrets
    ? [
        '# Per-node signaling admission secrets (chmod 0600, never commit to Git)',
        '# Each node_id maps to an independent >= 16-byte secret; add one line per intranet Agent.',
        `${yamlQuote(nodeSecretsExampleNode)}: ${yamlQuote(signalSecret)}`,
        '',
      ].join('\n')
    : ''

  const serverCliFlags = isLocal
    ? [
        ['-addr', serverAddr],
        '-dev',
        ...(maxIpConnsVal !== undefined ? [['-max-ip-conns', String(maxIpConnsVal)]] : []),
        ...(maxIpMsgsVal !== undefined ? [['-max-ip-msgs', String(maxIpMsgsVal)]] : []),
        ...(input.enableMetrics ? [['-metrics-addr', serverMetricsAddrHost]] : []),
        ...(serverLogLevel !== 'info' ? [['-log-level', serverLogLevel]] : []),
        ...(serverLogFormat === 'json' ? [['-log-format', 'json']] : []),
      ]
    : [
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
        ...(maxIpConnsVal !== undefined ? [['-max-ip-conns', String(maxIpConnsVal)]] : []),
        ...(maxIpMsgsVal !== undefined ? [['-max-ip-msgs', String(maxIpMsgsVal)]] : []),
        ...(input.enableMetrics ? [['-metrics-addr', serverMetricsAddrHost]] : []),
        ...(serverLogLevel !== 'info' ? [['-log-level', serverLogLevel]] : []),
        ...(serverLogFormat === 'json' ? [['-log-format', 'json']] : []),
      ]

  const serverCliEnv = useNodeSecrets ? [] : [['SIGNAL_SECRET', signalSecret]]
  const serverCli = buildCliCommand('./signal', serverCliFlags, serverCliEnv)
  const serverCheckCmd = isLocal
    ? `SIGNAL_SECRET=${shQuote(signalSecret)} ./signal -config server.yaml -check`
    : serverIsDocker
      ? 'docker compose run --rm signal -check'
      : useNodeSecrets
        ? 'sudo -u p2pgw /usr/local/bin/signal -config /etc/webrtc-gateway/server.yaml -check'
        : 'sudo -u p2pgw env SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret /usr/local/bin/signal -config /etc/webrtc-gateway/server.yaml -check'

  const serverDockerStartCmd = useNodeSecrets
    ? [
        'sudo chown 10001:10001 ./node-secrets.yaml',
        'sudo chmod 0600 ./node-secrets.yaml',
        serverCheckCmd,
        'docker compose up -d',
      ].join('\n')
    : hasServerEnv
      ? `chmod 600 .env\n${serverCheckCmd}\ndocker compose up -d`
      : `${serverCheckCmd}\ndocker compose up -d`

  const nodeSecretsParentDir = posixDirname(resolvedNodeSecretsFile)
  const needsCustomNodeSecretsDir =
    Boolean(nodeSecretsParentDir) &&
    ![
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
    ].includes(nodeSecretsParentDir)

  const serverSecretSetup = useNodeSecrets
    ? [
        'id -u p2pgw >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin p2pgw',
        'install -d -m 0700 -o p2pgw -g p2pgw /etc/webrtc-gateway /var/lib/webrtc-gateway',
        ...(needsCustomNodeSecretsDir
          ? [`[ -d ${shQuote(nodeSecretsParentDir)} ] || (umask 022 && install -d -m 0755 ${shQuote(nodeSecretsParentDir)})`]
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
    : [
        'id -u p2pgw >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin p2pgw',
        'install -d -m 0700 -o p2pgw -g p2pgw /etc/webrtc-gateway /var/lib/webrtc-gateway',
        'install -m 0600 /dev/null /etc/webrtc-gateway/signal.secret',
        `(umask 077 && printf '%s' ${shQuote(signalSecret)} > /etc/webrtc-gateway/signal.secret)`,
        'chown -R p2pgw:p2pgw /etc/webrtc-gateway /var/lib/webrtc-gateway',
        'chmod 0600 /etc/webrtc-gateway/signal.secret',
      ].join('\n')

  let reverseProxyConfig = ''
  let reverseProxyKind = ''
  if (scope !== 'agent' && !isLocal && input.tlsMode === 'nginx') {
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
  } else if (scope !== 'agent' && !isLocal && input.tlsMode === 'caddy') {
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
    hasEnv: hasServerEnv,
    useNodeSecrets,
    enableMetrics: Boolean(input.enableMetrics),
  })
  const serverSystemd = buildServerSystemd({ bindLowPort: directTls, useNodeSecrets })

  // ---- Resolve Agent Signal URL & Parameters ----
  let signalUrl = isLocal
    ? `ws://127.0.0.1:${localPort}/ws`
    : `wss://${portalHostPort}/ws`

  if (scope === 'agent') {
    const derivedScheme = parsedAgentPortal.valid && parsedAgentPortal.scheme === 'http' ? 'ws' : 'wss'
    const derivedHostPort = parsedAgentPortal.valid ? parsedAgentPortal.hostPort : 'portal.example.com'
    const derivedHostname = parsedAgentPortal.valid ? parsedAgentPortal.hostname : 'portal.example.com'
    let effectiveSigScheme = derivedScheme
    let effectiveSigHostname = derivedHostname
    let signalFromOverride = false
    signalUrl = `${derivedScheme}://${derivedHostPort}/ws`

    const rawSigOverride = String(input.agentSignalUrlOverride ?? '')
    const sigOverrideRes = parseSignalUrlOverrideStrict(rawSigOverride)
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

    // Fail-Closed parity with pkg/agent/agent.go:279: refuse plaintext non-loopback ws:// with SIGNAL_SECRET
    // regardless of whether ws:// came from http:// agentPortalUrl or an explicit agentSignalUrlOverride.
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
  }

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
  if (scope !== 'signal' && input.enableTurn) {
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

  const upstreamHost = isTargetMode ? String(input.upstreamHost || '').trim() : ''
  const sni = isTargetMode && targetIsHttps ? String(input.sni || '').trim() : ''
  const rawProxyUrl = isTargetMode ? String(input.proxyUrl ?? '') : ''
  const proxyUrl = rawProxyUrl.trim()

  if (scope !== 'signal') {
    const vhostOpsOnly = !isReverseProxyTarget
    if (upstreamHost && !isValidHostPort(upstreamHost.toLowerCase())) {
      issues.push({ level: 'error', code: 'invalid_upstream_host', ...(vhostOpsOnly ? { opsOnly: true } : {}) })
    }
    if (sni && !isValidHostnameOnly(sni.toLowerCase())) {
      issues.push({ level: 'error', code: 'invalid_sni', ...(vhostOpsOnly ? { opsOnly: true } : {}) })
    }
    if (rawProxyUrl && !isValidProxyUrl(rawProxyUrl)) {
      issues.push({ level: 'error', code: 'invalid_proxy_url', opsOnly: true })
    }
  }

  // ---- Agent Ops Validation (Scope-Aware) ----
  let maxStreamsVal
  let normalizedStunServers = ''
  const iceMdnsDisabled = input.iceMdns === false
  const hideDotfilesDisabled = !isTargetMode && input.hideDotfiles === false
  const followSymlinksEnabled = !isTargetMode && Boolean(input.followSymlinks)
  const fileInlineActiveEnabled = !isTargetMode && Boolean(input.fileInlineActive)
  let agentLogLevel = 'info'
  let agentLogFormat = 'text'

  if (scope !== 'signal') {
    const maxStreamsRes = parseOptionalIntInRange(input.maxStreams, 1, 16384)
    if (!maxStreamsRes.valid) {
      issues.push({ level: 'error', code: 'invalid_max_streams', opsOnly: true })
    } else if (!maxStreamsRes.empty) {
      maxStreamsVal = maxStreamsRes.value
    }

    const rawStun = String(input.stunServers ?? '')
    if (!isValidStunServers(rawStun)) {
      issues.push({ level: 'error', code: 'invalid_stun_servers', opsOnly: true })
    } else {
      const trimmedStun = rawStun.trim()
      if (trimmedStun) {
        const lowerStun = trimmedStun.toLowerCase()
        normalizedStunServers =
          lowerStun === 'none' || lowerStun === 'off'
            ? lowerStun
            : trimmedStun
                .split(',')
                .map((s) => s.trim().toLowerCase())
                .filter(Boolean)
                .join(',')
      }
    }

    const rawAgLogLevel = String(input.agentLogLevel ?? 'info').trim().toLowerCase()
    if (!VALID_LOG_LEVELS.has(rawAgLogLevel)) {
      issues.push({ level: 'error', code: 'invalid_agent_log_level', opsOnly: true })
    } else {
      agentLogLevel = rawAgLogLevel
    }

    const rawAgLogFormat = String(input.agentLogFormat ?? 'text').trim().toLowerCase()
    if (!VALID_LOG_FORMATS.has(rawAgLogFormat)) {
      issues.push({ level: 'error', code: 'invalid_agent_log_format', opsOnly: true })
    } else {
      agentLogFormat = rawAgLogFormat
    }
  }

  // ---- Intranet Reverse Proxy Snippet (Nginx / Caddy / Apache) ----
  let agentReverseProxyConfig = ''
  let agentReverseProxyKind = ''
  if (scope !== 'signal' && isReverseProxyTarget) {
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

  const agentMetricsAddrHost = isLocal && localPort === '9091' ? '127.0.0.1:9093' : '127.0.0.1:9091'
  const agentMetricsAddrYaml =
    agentIsDocker && Boolean(input.dockerDesktopHost) ? '0.0.0.0:9091' : agentMetricsAddrHost

  const agentEntries = [
    ['node_id', nodeId],
    ['signal_url', signalUrl],
    ...(input.accessMode === 'public' ? [['allow_public', true]] : []),
    ...(identityKeyPath ? [['identity_key', identityKeyPath]] : []),
    ...(isTargetMode ? [['target_url', agentIsDocker ? dockerTargetUrl : resolvedTargetUrl]] : []),
    ...(input.agentTargetKind === 'dir' ? [['dir_path', effectiveDirPath]] : []),
    ...(input.agentTargetKind === 'file' ? [['file_path', effectiveFilePath]] : []),
    ...(insecureTarget ? [['insecure_target', true]] : []),
    ...(hideDotfilesDisabled ? [['hide_dotfiles', false]] : []),
    ...(followSymlinksEnabled ? [['follow_symlinks', true]] : []),
    ...(fileInlineActiveEnabled ? [['file_inline_active', true]] : []),
    ...(upstreamHost ? [['upstream_host', upstreamHost]] : []),
    ...(sni ? [['sni', sni]] : []),
    ...(proxyUrl ? [['proxy_url', proxyUrl]] : []),
    ...(iceMdnsDisabled ? [['ice_mdns', false]] : []),
    ...(normalizedStunServers ? [['stun_servers', normalizedStunServers]] : []),
    ...(input.enableTurn
      ? [
          ['turn_url', turnUrl],
          ['turn_user', turnUser],
        ]
      : []),
    ...(maxStreamsVal !== undefined ? [['max_streams', maxStreamsVal]] : []),
    ...(input.enableMetrics ? [['metrics_addr', agentMetricsAddrYaml]] : []),
    ...(input.crossOriginIsolated ? [['cross_origin_isolated', true]] : []),
    ...(!isLocal ? [['portal_url', portalOrigin]] : []),
    ...(agentLogLevel !== 'info' ? [['log_level', agentLogLevel]] : []),
    ...(agentLogFormat === 'json' ? [['log_format', 'json']] : []),
  ]

  const agentYaml = [
    '# WebRTC Gateway Agent configuration',
    '# Pass secrets via SIGNAL_SECRET_FILE / ACCESS_SECRET_FILE (or .env in Docker) instead of storing them in YAML.',
    buildYamlLines(agentEntries),
    '',
  ].join('\n')

  const agentNeedsSignalSecret = effectiveAgentSignalAuthMode === 'secret'
  const agentEnvLines = []
  if (agentNeedsSignalSecret) {
    agentEnvLines.push(`SIGNAL_SECRET=${envValue(signalSecret)}`)
  }
  if (input.accessMode === 'password') {
    agentEnvLines.push(`ACCESS_SECRET=${envValue(accessSecret)}`)
  }
  if (input.enableTurn) {
    agentEnvLines.push(`TURN_PASS=${envValue(turnPass)}`)
  }
  const hasAgentEnv = agentEnvLines.length > 0
  const agentEnv = hasAgentEnv ? `${agentEnvLines.join('\n')}\n` : ''

  const agentCliEnv = []
  if (agentNeedsSignalSecret) {
    agentCliEnv.push(['SIGNAL_SECRET', signalSecret])
  }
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
    ...(hideDotfilesDisabled ? ['-hide-dotfiles=false'] : []),
    ...(followSymlinksEnabled ? ['-follow-symlinks'] : []),
    ...(fileInlineActiveEnabled ? ['-file-inline-active'] : []),
    ...(upstreamHost ? [['-upstream-host', upstreamHost]] : []),
    ...(sni ? [['-sni', sni]] : []),
    ...(proxyUrl ? [['-proxy', proxyUrl]] : []),
    ...(identityKeyPath ? [['-identity-key', identityKeyPath]] : []),
    ...(iceMdnsDisabled ? ['-ice-mdns=false'] : []),
    ...(normalizedStunServers ? [['-stun-servers', normalizedStunServers]] : []),
    ...(input.enableTurn
      ? [
          ['-turn-url', turnUrl],
          ['-turn-user', turnUser],
        ]
      : []),
    ...(maxStreamsVal !== undefined ? [['-max-streams', String(maxStreamsVal)]] : []),
    ...(input.enableMetrics ? [['-metrics-addr', agentMetricsAddrHost]] : []),
    ...(input.crossOriginIsolated ? ['-cross-origin-isolated'] : []),
    ...(!isLocal ? [['-portal-url', portalOrigin]] : []),
    ...(agentLogLevel !== 'info' ? [['-log-level', agentLogLevel]] : []),
    ...(agentLogFormat === 'json' ? [['-log-format', 'json']] : []),
  ]

  const agentCli = buildCliCommand('./agent', agentCliFlags, agentCliEnv)

  const agentCheckEnvParts = isLocal
    ? [
        ...(agentNeedsSignalSecret ? [`SIGNAL_SECRET=${shQuote(signalSecret)}`] : []),
        ...(input.accessMode === 'password' ? [`ACCESS_SECRET=${shQuote(accessSecret)}`] : []),
        ...(input.enableTurn ? [`TURN_PASS=${shQuote(turnPass)}`] : []),
      ]
    : [
        ...(agentNeedsSignalSecret ? ['SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret'] : []),
        ...(input.accessMode === 'password'
          ? [`ACCESS_SECRET_FILE=/etc/webrtc-gateway/access-${nodeId}.secret`]
          : []),
        ...(input.enableTurn ? ['TURN_PASS_FILE=/etc/webrtc-gateway/turn.secret'] : []),
      ]
  const agentCheckEnv = agentCheckEnvParts.join(' ')
  const agentCheckCfgPath = isLocal ? 'agent.yaml' : `/etc/webrtc-gateway/agent-${nodeId}.yaml`
  const agentBinPath = isLocal ? './agent' : '/usr/local/bin/agent'
  const agentCheckCmd = agentIsDocker
    ? 'docker compose run --rm agent -check'
    : isLocal
      ? agentCheckEnv
        ? `${agentCheckEnv} ${agentBinPath} -config ${agentCheckCfgPath} -check`
        : `${agentBinPath} -config ${agentCheckCfgPath} -check`
      : agentCheckEnv
        ? `sudo -u p2pgw env ${agentCheckEnv} ${agentBinPath} -config ${agentCheckCfgPath} -check`
        : `sudo -u p2pgw ${agentBinPath} -config ${agentCheckCfgPath} -check`

  const agentDockerStartCmd = hasAgentEnv
    ? `chmod 600 .env\n${agentCheckCmd}\ndocker compose up -d`
    : `${agentCheckCmd}\ndocker compose up -d`

  const agentSecretSetupLines = [
    'id -u p2pgw >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin p2pgw',
    'install -d -m 0700 -o p2pgw -g p2pgw /etc/webrtc-gateway /var/lib/webrtc-gateway',
  ]
  const agentSecretFiles = []
  if (agentNeedsSignalSecret) {
    agentSecretSetupLines.push('install -m 0600 /dev/null /etc/webrtc-gateway/signal.secret')
    agentSecretSetupLines.push(`(umask 077 && printf '%s' ${shQuote(signalSecret)} > /etc/webrtc-gateway/signal.secret)`)
    agentSecretFiles.push('/etc/webrtc-gateway/signal.secret')
  }
  if (input.accessMode === 'password') {
    const accessSecretPath = `/etc/webrtc-gateway/access-${nodeId}.secret`
    agentSecretSetupLines.push(`install -m 0600 /dev/null ${shQuote(accessSecretPath)}`)
    agentSecretSetupLines.push(`(umask 077 && printf '%s' ${shQuote(accessSecret)} > ${shQuote(accessSecretPath)})`)
    agentSecretFiles.push(accessSecretPath)
  }
  if (input.enableTurn) {
    agentSecretSetupLines.push('install -m 0600 /dev/null /etc/webrtc-gateway/turn.secret')
    agentSecretSetupLines.push(`(umask 077 && printf '%s' ${shQuote(turnPass)} > /etc/webrtc-gateway/turn.secret)`)
    agentSecretFiles.push('/etc/webrtc-gateway/turn.secret')
  }
  agentSecretSetupLines.push('chown -R p2pgw:p2pgw /etc/webrtc-gateway /var/lib/webrtc-gateway')
  if (agentSecretFiles.length > 0) {
    agentSecretSetupLines.push(`chmod 0600 ${agentSecretFiles.map(shQuote).join(' ')}`)
  }
  const agentSecretSetup = agentSecretSetupLines.join('\n')

  const agentDockerCompose = buildAgentDockerCompose({
    imageTag,
    nodeId,
    agentTargetKind: input.agentTargetKind,
    dirPath: resolvedDirPath,
    filePath: resolvedFilePath,
    dockerDesktopHost: Boolean(input.dockerDesktopHost),
    hasEnv: hasAgentEnv,
    enableMetrics: Boolean(input.enableMetrics),
  })
  const agentSystemd = buildAgentSystemd({
    nodeId,
    accessMode: input.accessMode,
    enableTurn: Boolean(input.enableTurn),
    requireSignalSecret: agentNeedsSignalSecret,
  })

  const agentIsSystemd = !isLocal && input.agentRuntime === 'systemd'
  const shareLinkCmd = agentIsDocker
    ? [
        'docker compose run --rm agent \\',
        '  -mint-link 24h \\',
        '  -mint-readonly',
      ].join('\n')
    : buildCliCommand(agentIsSystemd ? `sudo -u p2pgw ${agentBinPath}` : agentBinPath, [
        ['-id', nodeId],
        ...(identityKeyPath ? [['-identity-key', identityKeyPath]] : []),
        ['-portal-url', portalOrigin],
        ['-mint-link', '24h'],
        '-mint-readonly',
      ])

  const visitorUrl = `${portalOrigin}/#${nodeId}`

  // ---- Secret-Free Agent Handoff URL & Redacted Generic Agent Template (Signal Role) ----
  const agentHandoffUrl =
    !isLocal && portalOriginValid
      ? buildAgentHandoffUrl({
          pageBaseUrl: input.pageBaseUrl || DEFAULT_PAGE_BASE_URL,
          portalOrigin,
        })
      : ''

  const templateMasked = useNodeSecrets ? true : input.maskTemplateSecrets !== false
  const templateSignalSecret = templateMasked
    ? useNodeSecrets
      ? '<per-node-secret-from-node-secrets.yaml>'
      : '<ask-server-ops-for-SIGNAL_SECRET>'
    : signalSecret
  const templateAccessSecretPlaceholder = '<set-your-own-strong-visitor-password>'
  const templateNodeId = 'my-app'
  const templateSignalUrl = isLocal ? signalUrl : `wss://${portalHostPort}/ws`
  const templatePortalOrigin = isLocal ? portalOrigin : `https://${portalHostPort}`

  const agentTemplateYaml = [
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

  const agentTemplateEnv = [
    `SIGNAL_SECRET=${templateMasked ? templateSignalSecret : envValue(templateSignalSecret)}`,
    `ACCESS_SECRET=${templateAccessSecretPlaceholder}`,
    '',
  ].join('\n')

  const agentTemplateDockerCompose = buildAgentDockerCompose({
    imageTag,
    nodeId: templateNodeId,
    agentTargetKind: 'http',
    dirPath: '/srv/share',
    filePath: '/srv/share/release.tar.gz',
    dockerDesktopHost: false,
    hasEnv: true,
    enableMetrics: false,
  })

  const agentTemplateCli = buildCliCommand(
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

  const agentTemplate = {
    yaml: agentTemplateYaml,
    env: agentTemplateEnv,
    dockerCompose: agentTemplateDockerCompose,
    cli: agentTemplateCli,
    handoffUrl: agentHandoffUrl,
    masked: templateMasked,
  }

  return {
    meta: {
      scope,
      profile,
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
      signalAuthMode: effectiveSignalAuthMode,
      agentSignalAuthMode: effectiveAgentSignalAuthMode,
      hasServerEnv,
      hasAgentEnv,
      agentHandoffUrl,
    },
    issues,
    dnsRecords,
    server: {
      yaml: serverYaml,
      env: serverEnv,
      nodeSecretsYaml: serverNodeSecretsYaml,
      dockerCompose: serverDockerCompose,
      dockerStartCmd: serverDockerStartCmd,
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
      dockerStartCmd: agentDockerStartCmd,
      systemd: agentSystemd,
      secretSetup: agentSecretSetup,
      cli: agentCli,
      checkCmd: agentCheckCmd,
      shareLinkCmd,
      reverseProxyConfig: agentReverseProxyConfig,
    },
    agentTemplate,
  }
}
