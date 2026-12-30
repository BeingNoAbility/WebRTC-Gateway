/**
 * Pure validation, parsing, normalization, and POSIX path helpers for the
 * WebRTC Gateway configuration generator.
 * Zero DOM or Node.js runtime dependencies.
 */

export const NODE_ID_RE = /^[a-z0-9](?:[a-z0-9.-]{0,61}[a-z0-9])?$/
export const HOST_ONLY_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/
export const HOST_PORT_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?(?::[0-9]{1,5})?$/
export const RFC7064_STUN_URI_RE = /^stuns?:(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?$/i
export const RFC7065_TURN_URI_RE = /^turns?:(\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)(?::(\d{1,5}))?(?:\?transport=(udp|tcp))?$/i
export const PROXY_PREFIX_RE = /^\/[^\s"'`\\;{}]*$/
export const OUTER_ASCII_WS_RE = /^[ \t\r\n]|[ \t\r\n]$/
export const ASCII_CTL_RE = /[\x00-\x1f\x7f]/
export const VALID_LOG_LEVELS = new Set(['debug', 'info', 'warn', 'error'])
export const VALID_LOG_FORMATS = new Set(['text', 'json'])

const DOCKER_TLS_FORBIDDEN_RE = /[\x00-\x1f\x7f:\\'"`#]/
const PLACEHOLDER_SECRET_PATTERNS = [
  /^replace[-_ ]?with[-_ ]?/i,
  /^change[-_ ]?me$/i,
  /^your[-_ ]?(?:signal|access|turn)?[-_ ]?(?:secret|password|pass|token)$/i,
  /^(?:example|sample|demo|test|default)[-_ ]?(?:secret|password|pass|token)$/i,
  /^(?:password|passw0rd|secret|admin|123456|12345678|qwerty)$/i,
]
const TWO_LEVEL_TLDS = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'com.au', 'net.au', 'co.jp', 'ne.jp', 'com.tw', 'com.hk', 'com.sg',
])

export function isValidIPv4(value) {
  const parts = String(value ?? '').split('.')
  if (parts.length !== 4) return false
  for (const part of parts) {
    if (!/^(?:0|[1-9]\d{0,2})$/.test(part)) return false
    const n = Number(part)
    if (n < 0 || n > 255) return false
  }
  return true
}

function parseIPv6Side(side, allowIPv4Tail) {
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

export function expandIPv6Groups(value) {
  const s = String(value ?? '').trim().toLowerCase()
  if (!s || !s.includes(':') || !/^[0-9a-f:.]+$/.test(s) || s.includes(':::')) return null
  const halves = s.split('::')
  if (halves.length > 2) return null

  if (halves.length === 1) {
    const groups = parseIPv6Side(halves[0], true)
    return groups && groups.length === 8 ? groups : null
  }

  const left = parseIPv6Side(halves[0], false)
  const right = parseIPv6Side(halves[1], true)
  if (!left || !right) return null
  const missing = 8 - (left.length + right.length)
  if (missing < 1) return null
  return [...left, ...new Array(missing).fill(0), ...right]
}

export function isValidIPv6(value) {
  return expandIPv6Groups(value) !== null
}

export function isValidPortStr(portStr) {
  if (!/^\d{1,5}$/.test(portStr) || portStr.startsWith('0')) return false
  const p = Number(portStr)
  return Number.isInteger(p) && p >= 1 && p <= 65535
}

export function isValidHostnameOnly(value) {
  return HOST_ONLY_RE.test(value) && !value.includes('..')
}

export function isValidHostPort(value) {
  if (!HOST_PORT_RE.test(value)) return false
  const idx = value.lastIndexOf(':')
  if (idx < 0) return !value.includes('..')
  if (value.slice(0, idx).includes('..')) return false
  return isValidPortStr(value.slice(idx + 1))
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
  const lastTwo = labels.slice(-2).join('.')
  if (TWO_LEVEL_TLDS.has(lastTwo) && labels.length >= 3) {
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
export function isValidPublicDomainHostPort(hostPort) {
  if (!isValidHostPort(hostPort)) return false
  const { host } = splitHostAndPort(hostPort)
  if (!host || !host.includes('.') || isValidIPv4(host) || /^\d+(?:\.\d+)*$/.test(host)) {
    return false
  }
  return !hasReservedSandboxLabel(host)
}

export function posixNormalize(filePath) {
  const raw = String(filePath ?? '').trim()
  if (!raw) return ''
  const isAbs = raw.startsWith('/')
  const stack = []
  for (const part of raw.split('/')) {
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
  return isAbs ? `/${joined}` : joined || '.'
}

export function posixDirname(filePath) {
  const normalized = String(filePath ?? '').trim().replace(/\/+$/, '')
  const idx = normalized.lastIndexOf('/')
  if (idx < 0) return ''
  return posixNormalize(idx === 0 ? '/' : normalized.slice(0, idx))
}

export function posixBasename(filePath) {
  const normalized = String(filePath ?? '').trim().replace(/\/+$/, '')
  if (!normalized) return ''
  const idx = normalized.lastIndexOf('/')
  return idx < 0 ? normalized : normalized.slice(idx + 1)
}

/**
 * Fail-Closed validator for Docker direct-TLS host file paths: requires an absolute POSIX
 * file path inside a non-root directory (never `/`, relative paths, or `/cert.pem` directly under `/`).
 */
export function validateDockerTlsFilePath(rawPath) {
  const invalid = { valid: false, normalized: '', dir: '', base: '', isLetsEncrypt: false }
  const raw = String(rawPath ?? '')
  if (DOCKER_TLS_FORBIDDEN_RE.test(raw)) return invalid
  const trimmed = raw.trim()
  if (
    !trimmed ||
    /\s/.test(trimmed) ||
    !trimmed.startsWith('/') ||
    trimmed.endsWith('/') ||
    /(?:^|\/)\.{1,2}$/.test(trimmed) ||
    trimmed.split('/').includes('..')
  ) {
    return invalid
  }
  const normalized = posixNormalize(trimmed)
  const dir = posixDirname(normalized)
  const base = posixBasename(normalized)
  if (!dir || dir === '/' || dir === '.' || !base || base === '.' || base === '..') {
    return invalid
  }
  return {
    valid: true,
    normalized,
    dir,
    base,
    isLetsEncrypt: normalized.startsWith('/etc/letsencrypt/'),
  }
}

export function safeDockerFileBasename(rawPath) {
  const normalized = String(rawPath ?? '').trim().replace(/\\/g, '/').replace(/\/+$/, '')
  const seg = normalized.split('/').pop() || ''
  if (!seg || seg === '.' || seg === '..' || /[\x00-\x1f\x7f:/\\]/.test(seg)) {
    return 'file'
  }
  return seg
}

/**
 * Mirrors Go `pkg/agent/agent.go:isLoopbackHost` and `pkg/signaling/origin.go:IsLoopbackBindAddr`.
 */
export function isExactLoopbackHost(hostname) {
  let h = String(hostname ?? '').trim().toLowerCase()
  if (h.startsWith('[') && h.endsWith(']')) {
    h = h.slice(1, -1)
  }
  if (!h) return false
  if (h === 'localhost') return true
  if (isValidIPv4(h)) return Number(h.split('.')[0]) === 127
  if (!h.includes(':') || h.includes('.')) return false
  const groups = expandIPv6Groups(h)
  if (!groups) return false
  for (let i = 0; i < 7; i++) {
    if (groups[i] !== 0) return false
  }
  return groups[7] === 1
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
    if (m[2] !== undefined && !isValidPortStr(m[2])) return null
    const hostPort = m[2] ? `[${rawHost}]:${m[2]}` : `[${rawHost}]`
    return { hostname: rawHost, port: m[2] || '', hostPort, isIPv6: true }
  }

  const colonIdx = authority.indexOf(':')
  if (colonIdx !== authority.lastIndexOf(':')) return null
  const rawHost = (colonIdx >= 0 ? authority.slice(0, colonIdx) : authority).toLowerCase()
  const portStr = colonIdx >= 0 ? authority.slice(colonIdx + 1) : undefined
  if (!rawHost || (portStr !== undefined && !isValidPortStr(portStr))) return null

  const validHost = /^\d+(?:\.\d+)*$/.test(rawHost) ? isValidIPv4(rawHost) : isValidHostnameOnly(rawHost)
  if (!validHost) return null
  const hostPort = portStr ? `${rawHost}:${portStr}` : rawHost
  return { hostname: rawHost, port: portStr || '', hostPort, isIPv6: false }
}

/**
 * Mirrors Go `cmd/agent/config.go:validatePortalURL` and `config_validation_vectors.json`.
 */
export function parsePortalUrlStrict(raw) {
  const rawStr = String(raw ?? '')
  if (ASCII_CTL_RE.test(rawStr)) return { valid: false }
  const trimmed = rawStr.trim()
  if (!trimmed || /\s/.test(trimmed) || trimmed.includes('?') || trimmed.includes('#')) {
    return { valid: false }
  }
  const schemeMatch = /^(https?):\/\//i.exec(trimmed)
  if (!schemeMatch) return { valid: false }
  const scheme = schemeMatch[1].toLowerCase()
  const rest = trimmed.slice(schemeMatch[0].length)
  const slashIdx = rest.indexOf('/')
  let authority = rest
  if (slashIdx >= 0) {
    if (rest.slice(slashIdx) !== '/') return { valid: false }
    authority = rest.slice(0, slashIdx)
  }

  const auth = parseAuthorityStrict(authority)
  if (!auth) return { valid: false }
  try {
    if (!new URL(`${scheme}://${auth.hostPort}`).hostname) return { valid: false }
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
 * Mirrors Go `pkg/agent/signaling_client.go:BuildAgentSignalURL` Fail-Closed.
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
    if (!new URL(`${normScheme}://${auth.hostPort}${pathPart || '/ws'}`).hostname) {
      return { empty: false, valid: false }
    }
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

export function parseOptionalIntInRange(raw, min, max) {
  if (raw === undefined || raw === null) {
    return { empty: true, valid: true, value: undefined }
  }
  const s = typeof raw === 'number' ? String(raw) : String(raw).trim()
  if (s === '') return { empty: true, valid: true, value: undefined }
  if (!/^\d+$/.test(s)) return { empty: false, valid: false, value: undefined }
  const n = Number(s)
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    return { empty: false, valid: false, value: undefined }
  }
  return { empty: false, valid: true, value: n }
}

function isValidIceUriHostAndPort(host, port) {
  if (
    !host ||
    host.replace(/\./g, '') === '' ||
    host.startsWith('.') ||
    host.endsWith('.') ||
    host.includes('..')
  ) {
    return false
  }
  if (host.startsWith('[') && host.endsWith(']') && !isValidIPv6(host.slice(1, -1))) {
    return false
  }
  return !port || isValidPortStr(port)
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
  const parts = trimmed.split(',').map((p) => p.trim()).filter(Boolean)
  if (parts.length === 0) return false
  for (const s of parts) {
    if (s.includes('//')) return false
    const m = RFC7064_STUN_URI_RE.exec(s)
    if (!m || !isValidIceUriHostAndPort(m[1], m[2])) return false
  }
  return true
}

export function isValidTurnUrl(raw) {
  const trimmed = String(raw ?? '').trim()
  if (!trimmed || trimmed.includes('//') || ASCII_CTL_RE.test(trimmed)) return false
  const m = RFC7065_TURN_URI_RE.exec(trimmed)
  return Boolean(m && isValidIceUriHostAndPort(m[1], m[2]))
}

export function isValidProxyUrl(raw) {
  const rawStr = String(raw ?? '')
  if (ASCII_CTL_RE.test(rawStr)) return false
  const trimmed = rawStr.trim()
  if (!trimmed) return true
  if (/\s/.test(trimmed)) return false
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

export function utf8ByteLength(value) {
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
      bytes += next >= 0xdc00 && next <= 0xdfff ? 4 : 3
      if (next >= 0xdc00 && next <= 0xdfff) i++
    } else {
      bytes += 3
    }
  }
  return bytes
}

/**
 * Mirrors Go `pkg/config/loader.go` (`ValidateSecret` / `ValidateBearerSecret`) Fail-Closed checks.
 */
export function validateSecretHygiene(value) {
  const s = String(value ?? '')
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

export function normalizeNodeId(raw) {
  return String(raw ?? '').trim().toLowerCase()
}

export function normalizeStripPrefix(raw) {
  const trimmed = String(raw ?? '').trim()
  if (!trimmed || trimmed === '/') return ''
  const withLead = trimmed.startsWith('/') ? trimmed : `/${trimmed}`
  return withLead.replace(/\/+$/, '')
}

export function normalizeLocalPort(raw) {
  const n = Number(String(raw ?? '').trim())
  return Number.isInteger(n) && n >= 1 && n <= 65535 ? String(n) : '8888'
}

export function parseHttpUrlParts(rawUrl, fallbackPort = '18080') {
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
