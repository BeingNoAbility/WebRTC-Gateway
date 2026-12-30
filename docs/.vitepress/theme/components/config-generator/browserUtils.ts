export function generateRandomHex(bytes = 24): string | null {
  if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto.getRandomValues) {
    return null
  }
  const buf = new Uint8Array(bytes)
  globalThis.crypto.getRandomValues(buf)
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('')
}

export function generateRandomPassword(bytes = 18): string | null {
  if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto.getRandomValues) {
    return null
  }
  const buf = new Uint8Array(bytes)
  globalThis.crypto.getRandomValues(buf)
  let bin = ''
  for (const b of buf) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export async function copyTextToClipboard(text: string): Promise<'clipboard' | 'fallback' | 'none'> {
  if (!text) return 'none'
  try {
    await navigator.clipboard.writeText(text)
    return 'clipboard'
  } catch {
    // Fallback for restricted contexts
    const ta = document.createElement('textarea')
    ta.value = text
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    try {
      document.execCommand('copy')
      return 'fallback'
    } finally {
      document.body.removeChild(ta)
    }
  }
}

export function downloadTextFile(filename: string, content: string): void {
  const blob = new Blob([content], { type: 'text/plain;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
}
