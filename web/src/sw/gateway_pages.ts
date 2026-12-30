/**
 * Service Worker Synthesized Gateway Pages (Error Cards, Cross-Origin Redirect Interstitial,
 * SW Eviction Recovery HTML & Filename Extraction Helpers).
 */

import { GATEWAY_INTERNAL_HEADERS } from '../shared/http_headers';
import { extractRawSearch } from '../shared/url_rewrite';
import {
  applyCoiIframeHeaders,
  decodeRFC5987FilenameValue,
  decodeUtf8ByteString,
  parseContentDispositionParams,
  standardStatusText,
} from './response_headers';

export const GATEWAY_ASSET_PREFIX = '/__p2p_gw__/';

export function escapeHtmlText(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function extractFilenameFromContentDisposition(cd: string): string {
  if (!cd) return '';
  const params = parseContentDispositionParams(cd);
  const star = params.find((p) => p.name === 'filename*');
  if (star) {
    const dec = decodeRFC5987FilenameValue(star.rawValue).replace(/[\x00-\x1f\x7f/\\]/g, '').trim();
    if (dec) return dec.slice(0, 180);
  }
  const plain = params.find((p) => p.name === 'filename');
  if (!plain) return '';
  return plain.value.replace(/[\x00-\x1f\x7f/\\"]/g, '').trim().slice(0, 180);
}

export function buildGatewayErrorResponse(
  body: string,
  status: number,
  coiIframe: boolean,
  transientUnavailable = false
): Response {
  const headers = new Headers({
    'content-type': 'text/plain; charset=utf-8',
    'cache-control': 'no-store',
  });
  if (transientUnavailable) {
    headers.set(GATEWAY_INTERNAL_HEADERS.TUNNEL_UNAVAILABLE, '1');
  }
  if (coiIframe) {
    applyCoiIframeHeaders(headers);
  }
  return new Response(body, { status, headers });
}

function sanitizeAllowedPortalOrigins(
  portalOrigin?: string | readonly string[]
): string[] {
  const rawList =
    typeof portalOrigin === 'string'
      ? [portalOrigin]
      : Array.isArray(portalOrigin)
        ? portalOrigin
        : [];
  const seen = new Set<string>();
  const origins: string[] = [];
  for (const rawOrigin of rawList) {
    if (typeof rawOrigin !== 'string' || !rawOrigin) continue;
    try {
      const u = new URL(rawOrigin);
      if (
        (u.protocol === 'http:' || u.protocol === 'https:') &&
        u.origin === rawOrigin &&
        !seen.has(u.origin)
      ) {
        seen.add(u.origin);
        origins.push(u.origin);
      }
    } catch {
      // ignore invalid origin
    }
  }
  return origins;
}

/**
 * Renders a zero-script, sandbox-CSP bilingual HTML card for navigation-mode (`request.mode === 'navigate'`)
 * gateway errors (`403`, `502`, `503`, `504`), avoiding raw `text/plain` developer messages in `appFrame`
 * while keeping non-navigate API/subresource responses as `text/plain`.
 */
export function buildGatewayNavErrorResponse(
  status: number,
  techDetail: string,
  coiIframe: boolean,
  portalOrigin?: string | readonly string[],
  retryPath?: string
): Response {
  const safeDetail = escapeHtmlText(techDetail.slice(0, 512));
  let titleZh = '连接暂时不可用';
  let titleEn = 'Connection Unavailable';
  let descZh = '无法从内网服务获取响应。请稍后重试，或检查目标服务是否正常运行。';
  let descEn = 'Could not get a response from the intranet service. Please retry or check whether the target service is running.';
  if (status === 403) {
    titleZh = '访问已拦截（安全沙箱限制）';
    titleEn = 'Access Blocked (Sandbox Policy)';
    descZh = '为保护隔离边界，请勿直接打开沙箱域名或跨站访问；请始终通过门户链接接入。';
    descEn = 'Direct sandbox access or cross-site navigation is blocked to preserve isolation. Please open the Portal link instead.';
  } else if (status === 503) {
    titleZh = '加密隧道正在恢复';
    titleEn = 'Encrypted Tunnel Reconnecting';
    descZh = 'P2P 连接暂时中断或正在恢复，等待几秒后点击重试即可继续。';
    descEn = 'The P2P tunnel is temporarily disconnected or recovering. Wait a moment and click Retry.';
  } else if (status === 504) {
    titleZh = '内网服务响应超时';
    titleEn = 'Upstream Service Timed Out';
    descZh = '内网目标服务长时间未响应，请检查服务负载后重试。';
    descEn = 'The intranet service did not respond in time. Please check the service and retry.';
  }

  let safeRetryHref = '';
  if (
    status !== 403 &&
    retryPath &&
    retryPath.startsWith('/') &&
    !/^\/[\\/]/.test(retryPath) &&
    !retryPath.startsWith(GATEWAY_ASSET_PREFIX)
  ) {
    try {
      if (new URL(retryPath, 'https://sandbox.invalid').origin === 'https://sandbox.invalid') {
        safeRetryHref = escapeHtmlText(retryPath.slice(0, 2048));
      }
    } catch {
      // ignore invalid retryPath
    }
  }
  const retryBtn = safeRetryHref
    ? `<div class="actions"><a class="btn primary" href="${safeRetryHref}">重试 / Retry</a></div>`
    : '';

  const html =
    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1">' +
    `<title>${status} ${titleEn} — WebRTC Gateway</title>` +
    '<style>' +
    'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;' +
    'background:#0b1020;color:#e6ecff;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:24px;box-sizing:border-box}' +
    '.card{max-width:520px;width:100%;background:#131b31;border:1px solid #2a375c;border-radius:14px;padding:24px;box-shadow:0 16px 40px rgba(0,0,0,.45)}' +
    '.code{display:inline-block;font-size:12px;font-weight:700;padding:2px 8px;border-radius:999px;background:rgba(239,68,68,.16);border:1px solid #ef4444;color:#fecaca;margin-bottom:10px}' +
    'h1{margin:0 0 10px;font-size:18px;color:#f8fafc}' +
    'p{margin:0 0 10px;font-size:14px;line-height:1.55;color:#cbd5e1}' +
    '.sub{color:#93a3c7;font-size:13px}' +
    'details{margin:14px 0 0;font-size:12px;color:#93a3c7}' +
    'summary{cursor:pointer;user-select:none}' +
    'code{display:block;margin-top:8px;padding:8px 10px;background:#0b1020;border:1px solid #2a375c;border-radius:8px;font-family:ui-monospace,monospace;word-break:break-word;color:#93c5fd}' +
    '.actions{margin-top:16px;display:flex;gap:10px;flex-wrap:wrap}' +
    '.btn{display:inline-block;padding:8px 16px;border-radius:8px;text-decoration:none;font-size:13px;font-weight:600;background:#3b82f6;color:#fff}' +
    '</style></head><body><main class="card">' +
    `<span class="code">HTTP ${status}</span>` +
    `<h1>${titleZh} · ${titleEn}</h1>` +
    `<p>${descZh}</p>` +
    `<p class="sub">${descEn}</p>` +
    retryBtn +
    `<details><summary>技术详情 / Technical details</summary><code>${safeDetail}</code></details>` +
    '</main></body></html>';

  const allowedOrigins = sanitizeAllowedPortalOrigins(portalOrigin);
  const frameAncestors =
    allowedOrigins.length > 0 ? `'self' ${allowedOrigins.join(' ')}` : "'none'";
  const headers = new Headers({
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
    'content-security-policy': `default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors ${frameAncestors}`,
  });
  if (coiIframe) {
    applyCoiIframeHeaders(headers);
  }
  return new Response(html, { status, statusText: standardStatusText(status), headers });
}

/**
 * Prevents root `appFrame` cross-origin 3xx redirects from hitting Portal's Fail-Closed
 * `CSP: frame-src <sandboxOrigin>` and wedging the iframe on `chrome-error://chromewebdata/`.
 * Returns `null` for same-origin redirects (which the browser follows normally inside `appFrame`),
 * or a zero-script sandbox-origin interstitial Response with safe `_blank noopener,noreferrer`
 * external link (HTTP(S) only) and a same-origin Return link.
 */
export function buildCrossOriginRedirectInterstitial(
  rawLocation: string,
  reqUrl: string,
  referrer: string,
  swOrigin: string,
  portalOrigin: string,
  originAgentCluster = false,
  coiMode = false
): Response | null {
  const cleaned = decodeUtf8ByteString(rawLocation).replace(/[\t\r\n]/g, '').trim();
  if (!cleaned) return null;

  let parsed: URL | null = null;
  let isSafeExternalHttp = false;
  try {
    parsed = new URL(cleaned, reqUrl);
    isSafeExternalHttp = parsed.protocol === 'http:' || parsed.protocol === 'https:';
    if (isSafeExternalHttp && parsed.origin === swOrigin) {
      return null;
    }
  } catch {
    // Malformed / unparseable Location — block cleanly instead of handing it to frame navigation.
    parsed = null;
  }

  let safeBackPath = '/';
  if (referrer && referrer !== 'about:client') {
    try {
      const refUrl = new URL(referrer);
      if (
        refUrl.origin === swOrigin &&
        refUrl.pathname.startsWith('/') &&
        !refUrl.pathname.startsWith('//') &&
        !refUrl.pathname.startsWith(GATEWAY_ASSET_PREFIX)
      ) {
        safeBackPath = `${refUrl.pathname}${extractRawSearch(refUrl)}` || '/';
      }
    } catch {
      safeBackPath = '/';
    }
  }

  const displayTarget = parsed ? parsed.href : cleaned;
  const escapedTarget = escapeHtmlText(displayTarget.slice(0, 2048));
  const escapedBack = escapeHtmlText(safeBackPath);
  const openBtn = isSafeExternalHttp && parsed
    ? `<a class="btn primary" href="${escapeHtmlText(parsed.href)}" target="_blank" rel="noopener noreferrer">Open External URL / 在新标签页打开</a>`
    : '';

  const html =
    '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1">' +
    '<title>External Redirect Blocked — WebRTC Gateway</title>' +
    '<style>' +
    'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;' +
    'background:#0b1020;color:#e6ecff;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:24px;box-sizing:border-box}' +
    '.card{max-width:560px;width:100%;background:#131b31;border:1px solid #2a375c;border-radius:14px;padding:24px;box-shadow:0 16px 40px rgba(0,0,0,.45)}' +
    'h1{margin:0 0 10px;font-size:18px;color:#f8fafc}' +
    'p{margin:0 0 10px;font-size:14px;line-height:1.55;color:#cbd5e1}' +
    '.sub{margin:0 0 14px;font-size:13px;color:#93a3c7}' +
    '.url{background:#0b1020;border:1px solid #2a375c;border-radius:8px;padding:10px 12px;font-family:ui-monospace,monospace;font-size:12px;word-break:break-all;color:#93c5fd;margin:0 0 18px}' +
    '.actions{display:flex;gap:10px;flex-wrap:wrap}' +
    '.btn{display:inline-block;padding:8px 14px;border-radius:8px;text-decoration:none;font-size:13px;font-weight:600;border:1px solid #2a375c;color:#e6ecff;background:#1a2442}' +
    '.btn.primary{background:#3b82f6;border-color:#3b82f6;color:#fff}' +
    '</style></head><body><main class="card">' +
    '<h1>外部跨域跳转已拦截 · External Redirect Blocked</h1>' +
    '<p>目标应用试图跳转到外部站点。为保障浏览器沙箱隔离，网关已阻止当前窗口直接跳转，你可以选择在新标签页中打开。</p>' +
    '<p class="sub">The proxied app redirected to an external origin outside this sandbox. To preserve isolation, WebRTC Gateway did not navigate this frame directly.</p>' +
    `<div class="url">${escapedTarget}</div>` +
    `<div class="actions">${openBtn}<a class="btn" href="${escapedBack}">返回应用 / Return to App</a></div>` +
    '</main></body></html>';

  const headers = new Headers({
    'content-type': 'text/html; charset=utf-8',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
    'x-content-type-options': 'nosniff',
    'content-security-policy': `default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'self' ${portalOrigin}`,
  });
  if (originAgentCluster) {
    headers.set('origin-agent-cluster', '?1');
  }
  if (coiMode) {
    applyCoiIframeHeaders(headers);
  }
  return new Response(html, { status: 200, statusText: 'OK', headers });
}

export function buildSwEvictedResponse(
  isNavigate: boolean,
  allowedPortalOrigins: readonly string[] = []
): Response {
  if (isNavigate) {
    const origins = sanitizeAllowedPortalOrigins(allowedPortalOrigins);
    const frameAncestors = origins.length > 0 ? `'self' ${origins.join(' ')}` : "'none'";
    const originsJson = JSON.stringify(origins).replace(/</g, '\\u003c');
    const html =
      '<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">' +
      '<meta name="viewport" content="width=device-width,initial-scale=1">' +
      '<title>正在恢复连接… · Reconnecting…</title>' +
      '<style>' +
      'body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;' +
      'background:#0b1020;color:#e6ecff;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:24px;box-sizing:border-box}' +
      '.card{max-width:420px;width:100%;background:#131b31;border:1px solid #2a375c;border-radius:14px;padding:24px;text-align:center}' +
      'h1{margin:0 0 8px;font-size:16px;color:#f8fafc}' +
      'p{margin:0 0 8px;font-size:13px;color:#cbd5e1;line-height:1.5}' +
      '.sub{margin:0;font-size:12px;color:#93a3c7}' +
      '</style></head><body><main class="card">' +
      '<h1>正在恢复加密连接… · Reconnecting…</h1>' +
      '<p>浏览器刚刚唤醒了后台沙箱，正在自动重新挂载应用页面。</p>' +
      '<p class="sub">The browser woke the background sandbox and is automatically re-mounting the app.</p>' +
      `<script>try{var t=window.top&&window.top!==window?window.top:window.parent,o=${originsJson};if(t&&t!==window){var p={type:"P2P_SW_EVICTED",path:location.pathname+location.search+location.hash};for(var i=0;i<o.length;i++){try{t.postMessage(p,o[i])}catch{}}}}catch{}</script>` +
      '</main></body></html>';
    return new Response(html, {
      status: 503,
      headers: {
        'content-type': 'text/html; charset=utf-8',
        'cache-control': 'no-store',
        'content-security-policy': `default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; frame-ancestors ${frameAncestors}`,
        'cross-origin-resource-policy': 'cross-origin',
        'cross-origin-embedder-policy': 'require-corp',
        [GATEWAY_INTERNAL_HEADERS.SW_EVICTED]: '1',
      },
    });
  }
  return new Response('Service Worker session evicted — reconnecting', {
    status: 503,
    headers: {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store',
      [GATEWAY_INTERNAL_HEADERS.SW_EVICTED]: '1',
    },
  });
}
