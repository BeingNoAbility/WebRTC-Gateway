/**
 * Pure YAML, shell, Docker `.env`, and CLI formatting helpers.
 * Zero DOM or Node.js runtime dependencies.
 */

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

export function envValue(value) {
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

export function buildYamlLines(entries) {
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

export function buildCliCommand(binary, flags, envVars = []) {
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
