/**
 * Single-source W3C CSP3 §2.2.1 parser shared by the Service Worker (`fetch_router.ts`)
 * and runtime compatibility patches (`object_embed_patch.ts`).
 *
 * Semantics:
 * - Comma-separated policies (multiple `Content-Security-Policy` headers or `,`-joined values).
 * - `;`-delimited directives tokenized strictly on ASCII whitespace (`ASCII_WS_SPLIT_RE`).
 * - Directive names are ASCII-lowercased (`toAsciiLower`) so non-ASCII Kelvin sign U+212A never folds.
 * - First-directive-wins deduplication within each policy per W3C CSP3 §2.2.1.
 * - Directive value tokens preserve original case (required for base64 `'nonce-...'` tokens).
 */

import { ASCII_WS_SPLIT_RE, toAsciiLower, trimAscii } from './http_headers';

export interface CspDirective {
  name: string;
  tokens: string[];
  raw: string;
}

/**
 * Parses a single CSP policy string (without outer comma splitting) into deduplicated directives
 * honoring W3C CSP3 §2.2.1 first-directive-wins semantics.
 */
export function parseCspPolicy(rawPolicy: string): CspDirective[] {
  const dirs: CspDirective[] = [];
  const seen = new Set<string>();
  for (const rawDir of rawPolicy.split(';')) {
    const trimmed = trimAscii(rawDir);
    if (!trimmed) continue;
    const parts = trimmed.split(ASCII_WS_SPLIT_RE);
    const name = toAsciiLower(parts[0]);
    if (seen.has(name)) continue;
    seen.add(name);
    dirs.push({ name, tokens: parts.slice(1), raw: trimmed });
  }
  return dirs;
}

/**
 * Iterates over every comma-separated CSP policy across `cspValues`, invoking `cb` with the
 * parsed directives and raw policy slice. Returning `false` from `cb` stops iteration early.
 */
export function forEachCspPolicy(
  cspValues: readonly string[],
  cb: (dirs: CspDirective[], rawPolicy: string) => boolean | void
): void {
  for (const rawValue of cspValues) {
    if (!rawValue) continue;
    for (const rawPolicy of rawValue.split(',')) {
      if (cb(parseCspPolicy(rawPolicy), rawPolicy) === false) {
        return;
      }
    }
  }
}
