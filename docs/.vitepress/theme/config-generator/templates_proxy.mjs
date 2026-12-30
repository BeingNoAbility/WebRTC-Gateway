/**
 * Public signaling & intranet Agent reverse-proxy snippet generators
 * (Nginx 1.25.1+ with IPv6/http2, Caddy v2, Apache httpd).
 * Zero DOM or Node.js runtime dependencies.
 */

import { DEFAULT_TLS_CERT_PATH, DEFAULT_TLS_KEY_PATH } from './presets.mjs'

const NGINX_UPGRADE_MAP_LINES = [
  'map $http_upgrade $connection_upgrade {',
  '    default upgrade;',
  "    ''      close;",
  '}',
]

function buildNginxListenLines(port) {
  return [
    `    listen ${port} ssl;`,
    `    listen [::]:${port} ssl;`,
    '    # Nginx 1.25.1+ syntax (for Nginx < 1.25.1, remove `http2 on;` and append `http2` to `listen`)',
    '    http2 on;',
  ]
}

function resolveNginxSplitCertPaths({
  separateCerts,
  portalHost,
  sandboxCertHost,
  tlsCertPath,
  tlsKeyPath,
  sandboxTlsCertPath,
  sandboxTlsKeyPath,
}) {
  const customCert = String(tlsCertPath ?? '').trim()
  const customKey = String(tlsKeyPath ?? '').trim()
  if (!separateCerts) {
    const singleCert = customCert || DEFAULT_TLS_CERT_PATH
    const singleKey = customKey || DEFAULT_TLS_KEY_PATH
    return { portalCert: singleCert, portalKey: singleKey, sandboxCert: singleCert, sandboxKey: singleKey }
  }
  const customSbxCert = String(sandboxTlsCertPath ?? '').trim()
  const customSbxKey = String(sandboxTlsKeyPath ?? '').trim()
  const portalCert =
    customCert && customCert !== DEFAULT_TLS_CERT_PATH
      ? customCert
      : `/etc/letsencrypt/live/${portalHost}/fullchain.pem`
  const portalKey =
    customKey && customKey !== DEFAULT_TLS_KEY_PATH
      ? customKey
      : `/etc/letsencrypt/live/${portalHost}/privkey.pem`
  const sandboxCert = customSbxCert || `/etc/letsencrypt/live/${sandboxCertHost}/fullchain.pem`
  const sandboxKey = customSbxKey || `/etc/letsencrypt/live/${sandboxCertHost}/privkey.pem`
  return { portalCert, portalKey, sandboxCert, sandboxKey }
}

function buildNginxServerBlock({ comment = '', port, serverName, certPath, keyPath, locations }) {
  const lines = []
  if (comment) lines.push(comment)
  lines.push(
    'server {',
    ...buildNginxListenLines(port),
    `    server_name ${serverName};`,
    '',
    `    ssl_certificate     ${certPath};`,
    `    ssl_certificate_key ${keyPath};`,
    '    ssl_protocols       TLSv1.2 TLSv1.3;',
    '',
    ...locations,
    '}',
  )
  return lines
}

// ---- Public Signaling Reverse-Proxy Templates ----

export function buildServerNginxSnippet({
  portalHost,
  portalPort = '',
  sandboxServerName,
  sandboxPort = '',
  tlsCertPath,
  tlsKeyPath,
  sandboxTlsCertPath = '',
  sandboxTlsKeyPath = '',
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
    const { portalCert, portalKey, sandboxCert, sandboxKey } = resolveNginxSplitCertPaths({
      separateCerts, portalHost, sandboxCertHost, tlsCertPath, tlsKeyPath, sandboxTlsCertPath, sandboxTlsKeyPath,
    })
    return [
      ...NGINX_UPGRADE_MAP_LINES,
      '',
      ...buildNginxServerBlock({
        comment: '# Portal domain (uses its own TLS certificate)',
        port: effectivePortalPort,
        serverName: portalHost,
        certPath: portalCert,
        keyPath: portalKey,
        locations: [...wsLocation, '', ...rootLocation],
      }),
      '',
      ...buildNginxServerBlock({
        comment: '# Sandbox domain (separate root domain — uses its own wildcard or host TLS certificate)',
        port: effectiveSandboxPort,
        serverName: sandboxServerName,
        certPath: sandboxCert,
        keyPath: sandboxKey,
        locations: rootLocation,
      }),
    ].join('\n')
  }

  return [
    ...NGINX_UPGRADE_MAP_LINES,
    '',
    ...buildNginxServerBlock({
      port: effectivePortalPort,
      serverName: `${portalHost} ${sandboxServerName}`,
      certPath: String(tlsCertPath ?? '').trim() || DEFAULT_TLS_CERT_PATH,
      keyPath: String(tlsKeyPath ?? '').trim() || DEFAULT_TLS_KEY_PATH,
      locations: [...wsLocation, '', ...rootLocation],
    }),
  ].join('\n')
}

export function buildServerCaddySnippet({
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

export function buildAgentNginxSnippet({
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
    lines.push(...NGINX_UPGRADE_MAP_LINES, '')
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
  lines.push('        proxy_buffering off;', '    }', '}')
  return lines.join('\n')
}

export function buildAgentCaddySnippet({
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

  const scheme = listenHttps ? 'https' : 'http'
  const siteLabel = `${scheme}://${vhostName || bindHost}:${listenPort}`
  lines.push(`${siteLabel} {`, `    bind ${bindHost}`)
  if (listenHttps) {
    lines.push('    # Uses local self-signed internal CA (enable insecure_target on Agent or trust Caddy CA)')
    lines.push('    tls internal')
  }
  if (websocket) {
    lines.push('    # Caddy proxies HTTP/1.1 WebSocket upgrades automatically')
  }

  const rpBody = []
  if (forceHttpsProto) rpBody.push('header_up X-Forwarded-Proto https')
  if (backendHttps && backendInsecure) {
    rpBody.push('transport http {', '    tls_insecure_skip_verify', '}')
  }

  const indent = stripPrefix ? '        ' : '    '
  if (stripPrefix) lines.push(`    handle_path ${stripPrefix}/* {`)
  if (rpBody.length === 0) {
    lines.push(`${indent}reverse_proxy ${backendUrl}`)
  } else {
    lines.push(`${indent}reverse_proxy ${backendUrl} {`)
    for (const l of rpBody) lines.push(`${indent}    ${l}`)
    lines.push(`${indent}}`)
  }
  if (stripPrefix) lines.push('    }')
  lines.push('}')
  return lines.join('\n')
}

export function buildAgentApacheSnippet({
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
