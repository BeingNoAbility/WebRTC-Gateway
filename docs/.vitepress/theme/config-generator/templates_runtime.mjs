/**
 * Docker Compose & hardened systemd unit builders for Signaling Server and Agent.
 * Implements OA-03 (parent-directory TLS bind mounts for ACME atomic-rename hot-reload)
 * and OA-06 (least-privilege systemd hardening aligned with deploy/systemd/*.service).
 * Zero DOM or Node.js runtime dependencies.
 */

import { DEFAULT_TLS_CERT_PATH, DEFAULT_TLS_KEY_PATH } from './presets.mjs'
import { safeDockerFileBasename, validateDockerTlsFilePath } from './validators.mjs'

const DOCKER_TLS_MOUNT_COMMENT =
  '      # Mount parent dir (not single files) to preserve ACME atomic-rename hot-reload & symlinks; files must be readable by container UID 10001'

const DOCKER_LOGGING_LINES = [
  '    logging:',
  '      driver: "json-file"',
  '      options:',
  '        max-size: "10m"',
  '        max-file: "3"',
]

function buildDockerHealthcheckLines(role) {
  return [
    '    healthcheck:',
    `      test: ["CMD", "/app/healthcheck.sh", "${role}"]`,
    '      interval: 30s',
    '      timeout: 5s',
    '      retries: 3',
    '      start_period: 5s',
  ]
}

const SYSTEMD_HARDENING_LINES = [
  '# Security hardening (least privilege)',
  'NoNewPrivileges=true',
  'ProtectSystem=strict',
  'ProtectHome=true',
  'PrivateTmp=true',
  'PrivateDevices=true',
  'ProtectKernelTunables=true',
  'ProtectKernelModules=true',
  'ProtectControlGroups=true',
  'RestrictSUIDSGID=true',
  'LockPersonality=true',
  'ReadOnlyPaths=/etc/webrtc-gateway',
  'ReadWritePaths=/var/lib/webrtc-gateway',
]

/**
 * Resolves Docker Compose parent-directory read-only bind mounts and in-container
 * `server.yaml` TLS paths for direct-TLS / CDN modes (OA-03).
 *
 * Fail-Closed: rejects host `/`, relative paths, and files directly under `/`.
 * Never returns single-file bind mounts or `- /:/etc/webrtc-gateway/certs:ro`.
 */
export function resolveDockerTlsMounts(tlsCertPath, tlsKeyPath) {
  const cert = validateDockerTlsFilePath(tlsCertPath)
  const key = validateDockerTlsFilePath(tlsKeyPath)
  if (!cert.valid || !key.valid) {
    return {
      valid: false,
      certValid: cert.valid,
      keyValid: key.valid,
      volumes: [],
      containerCertPath: DEFAULT_TLS_CERT_PATH,
      containerKeyPath: DEFAULT_TLS_KEY_PATH,
    }
  }

  if (cert.isLetsEncrypt && key.isLetsEncrypt) {
    return {
      valid: true,
      certValid: true,
      keyValid: true,
      volumes: ['/etc/letsencrypt:/etc/letsencrypt:ro'],
      containerCertPath: cert.normalized,
      containerKeyPath: key.normalized,
    }
  }
  if (cert.isLetsEncrypt) {
    return {
      valid: true,
      certValid: true,
      keyValid: true,
      volumes: ['/etc/letsencrypt:/etc/letsencrypt:ro', `${key.dir}:/etc/webrtc-gateway/certs/key:ro`],
      containerCertPath: cert.normalized,
      containerKeyPath: `/etc/webrtc-gateway/certs/key/${key.base}`,
    }
  }
  if (key.isLetsEncrypt) {
    return {
      valid: true,
      certValid: true,
      keyValid: true,
      volumes: [`${cert.dir}:/etc/webrtc-gateway/certs/cert:ro`, '/etc/letsencrypt:/etc/letsencrypt:ro'],
      containerCertPath: `/etc/webrtc-gateway/certs/cert/${cert.base}`,
      containerKeyPath: key.normalized,
    }
  }
  if (cert.dir === key.dir) {
    return {
      valid: true,
      certValid: true,
      keyValid: true,
      volumes: [`${cert.dir}:/etc/webrtc-gateway/certs:ro`],
      containerCertPath: `/etc/webrtc-gateway/certs/${cert.base}`,
      containerKeyPath: `/etc/webrtc-gateway/certs/${key.base}`,
    }
  }
  return {
    valid: true,
    certValid: true,
    keyValid: true,
    volumes: [
      `${cert.dir}:/etc/webrtc-gateway/certs/cert:ro`,
      `${key.dir}:/etc/webrtc-gateway/certs/key:ro`,
    ],
    containerCertPath: `/etc/webrtc-gateway/certs/cert/${cert.base}`,
    containerKeyPath: `/etc/webrtc-gateway/certs/key/${key.base}`,
  }
}

export function buildServerDockerCompose({
  imageTag,
  directTls,
  tlsCertPath,
  tlsKeyPath,
  dockerTls = null,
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
    const resolved = dockerTls || resolveDockerTlsMounts(tlsCertPath, tlsKeyPath)
    if (resolved.valid && resolved.volumes.length > 0) {
      extraVolumes.push(DOCKER_TLS_MOUNT_COMMENT)
      for (const vol of resolved.volumes) {
        extraVolumes.push(`      - ${vol}`)
      }
    } else {
      extraVolumes.push(
        '      # Fix invalid TLS cert/key path (must be absolute paths inside a non-root directory) before deploying',
      )
    }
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
    ...buildDockerHealthcheckLines('server'),
    '    ports:',
    ...ports,
    '    environment:',
    '      - CONFIG_FILE=/etc/webrtc-gateway/server.yaml',
    ...envFileLines,
    '    volumes:',
    '      - ./server.yaml:/etc/webrtc-gateway/server.yaml:ro',
    '      - signal_state:/var/lib/webrtc-gateway',
    ...extraVolumes,
    ...DOCKER_LOGGING_LINES,
    '',
    'volumes:',
    '  signal_state:',
  ].join('\n')
}

export function buildAgentDockerCompose({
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
    ...buildDockerHealthcheckLines('agent'),
    ...netLines,
    '    environment:',
    '      - CONFIG_FILE=/etc/webrtc-gateway/agent.yaml',
    ...envFileLines,
    '    volumes:',
    ...volumes,
    ...DOCKER_LOGGING_LINES,
    '',
    'volumes:',
    '  agent_identity:',
  ].join('\n')
}

export function buildServerSystemd({ bindLowPort, useNodeSecrets = false }) {
  const envLines = useNodeSecrets
    ? []
    : ['Environment=SIGNAL_SECRET_FILE=/etc/webrtc-gateway/signal.secret']
  const capLines = bindLowPort
    ? ['AmbientCapabilities=CAP_NET_BIND_SERVICE', 'CapabilityBoundingSet=CAP_NET_BIND_SERVICE']
    : []
  return [
    '[Unit]',
    'Description=WebRTC Gateway Signaling Server',
    'Documentation=https://beingnoability.github.io/WebRTC-Gateway/guide/deployment',
    'After=network-online.target',
    'Wants=network-online.target',
    '',
    '[Service]',
    'Type=simple',
    'User=p2pgw',
    'Group=p2pgw',
    'StateDirectory=webrtc-gateway',
    'StateDirectoryMode=0700',
    ...envLines,
    'ExecStart=/usr/local/bin/signal -config /etc/webrtc-gateway/server.yaml',
    ...capLines,
    'Restart=on-failure',
    'RestartSec=5s',
    'TimeoutStopSec=15s',
    'LimitNOFILE=65536',
    '',
    ...SYSTEMD_HARDENING_LINES,
    '',
    '[Install]',
    'WantedBy=multi-user.target',
  ].join('\n')
}

export function buildAgentSystemd({ nodeId, accessMode, enableTurn, requireSignalSecret = true }) {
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
    'Documentation=https://beingnoability.github.io/WebRTC-Gateway/guide/configuration',
    'After=network-online.target',
    'Wants=network-online.target',
    '',
    '[Service]',
    'Type=simple',
    'User=p2pgw',
    'Group=p2pgw',
    'StateDirectory=webrtc-gateway',
    'StateDirectoryMode=0700',
    ...envLines,
    `ExecStart=/usr/local/bin/agent -config /etc/webrtc-gateway/agent-${nodeId}.yaml`,
    'Restart=on-failure',
    'RestartSec=5s',
    'TimeoutStopSec=15s',
    'LimitNOFILE=65536',
    '',
    ...SYSTEMD_HARDENING_LINES,
    '',
    '[Install]',
    'WantedBy=multi-user.target',
  ].join('\n')
}
