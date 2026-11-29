<script setup lang="ts">
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useData } from 'vitepress'
import docsPkg from '../../../package.json'
import {
  PRESETS,
  createDefaultInput,
  deriveSameSiteSandboxBase,
  generateConfigBundle,
} from '../config-generator/generator.mjs'
import { MESSAGES } from '../config-generator/i18n.mjs'

const { lang } = useData()
const locale = computed<'zh' | 'en'>(() => (lang.value?.startsWith('en') ? 'en' : 'zh'))
const t = computed(() => MESSAGES[locale.value])

const imageTag = `v${docsPkg.version}`
const activePreset = ref<string>('nas-tier1-nginx')
const activeTab = ref<'server' | 'agent'>('server')
const sameSiteEdited = ref(false)
const copiedKey = ref<string>('')

const form = reactive({
  ...createDefaultInput('nas-tier1-nginx'),
  imageTag,
})

function applyPreset(key: string) {
  if (!(key in PRESETS)) return
  activePreset.value = key
  const next = createDefaultInput(key)
  Object.assign(form, next, {
    imageTag,
    // Keep user-generated secrets across preset switches unless still placeholder
    signalSecret: form.signalSecret,
    accessSecret: form.accessSecret,
    turnPass: form.turnPass,
  })
  sameSiteEdited.value = false
}

watch(
  () => form.portalDomain,
  (val) => {
    if (!sameSiteEdited.value) {
      form.sameSiteSandboxBase = deriveSameSiteSandboxBase(val)
    }
  },
)

watch(
  () => form.agentTargetKind,
  (kind) => {
    if (kind === 'https_selfsigned' && form.targetUrl.startsWith('http://')) {
      form.targetUrl = 'https://192.0.2.10:8006'
    } else if (kind === 'http' && form.targetUrl === 'https://192.0.2.10:8006') {
      form.targetUrl = 'http://127.0.0.1:8080'
    }
  },
)

onMounted(() => {
  const params = new URLSearchParams(window.location.search)
  const preset = params.get('preset')
  if (preset && preset in PRESETS) {
    applyPreset(preset)
  }
})

const bundle = computed(() => generateConfigBundle({ ...form, imageTag }))
const errorIssues = computed(() => bundle.value.issues.filter((i) => i.level === 'error'))
const warnIssues = computed(() => bundle.value.issues.filter((i) => i.level === 'warning'))

function randomSecret(bytes = 24): string {
  if (typeof globalThis.crypto === 'undefined' || !globalThis.crypto.getRandomValues) {
    return 'replace-with-openssl-rand-hex-24'
  }
  const buf = new Uint8Array(bytes)
  globalThis.crypto.getRandomValues(buf)
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('')
}

function fillRandom(field: 'signalSecret' | 'accessSecret' | 'turnPass') {
  form[field] = randomSecret(field === 'signalSecret' ? 24 : 18)
}

let copyTimer: ReturnType<typeof setTimeout> | null = null
async function copyText(key: string, text: string) {
  try {
    await navigator.clipboard.writeText(text)
    copiedKey.value = key
    if (copyTimer) clearTimeout(copyTimer)
    copyTimer = setTimeout(() => {
      if (copiedKey.value === key) copiedKey.value = ''
    }, 1800)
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
      copiedKey.value = key
    } finally {
      document.body.removeChild(ta)
    }
  }
}

function downloadFile(filename: string, content: string) {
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

const serverDockerRunCmd = computed(
  () =>
    `chmod 600 .env\n${bundle.value.server.checkCmd}\ndocker compose up -d`,
)

const serverSystemdRunCmd = computed(
  () =>
    `${bundle.value.server.checkCmd}\nsystemctl daemon-reload\nsystemctl enable --now p2p-signal`,
)

const agentDockerRunCmd = computed(
  () =>
    `chmod 600 .env\n${bundle.value.agent.checkCmd}\ndocker compose up -d`,
)

const agentSystemdRunCmd = computed(
  () =>
    `${bundle.value.agent.checkCmd}\nsystemctl daemon-reload\nsystemctl enable --now p2p-agent`,
)
</script>

<template>
  <div class="wg-gen">
    <!-- Quick presets -->
    <section class="wg-presets">
      <div class="wg-section-label">{{ t.presetsTitle }}</div>
      <div class="wg-preset-row">
        <button
          v-for="p in t.presets"
          :key="p.key"
          type="button"
          class="wg-chip"
          :class="{ active: activePreset === p.key }"
          @click="applyPreset(p.key)"
        >
          {{ p.label }}
        </button>
      </div>
    </section>

    <div class="wg-layout">
      <!-- Left: Plain-language Wizard -->
      <div class="wg-form">
        <!-- Step 1: Mode -->
        <section class="wg-card">
          <h3 class="wg-card-title">{{ t.modeTitle }}</h3>
          <div class="wg-radio-grid">
            <label
              v-for="m in t.modes"
              :key="m.value"
              class="wg-option-card"
              :class="{ selected: form.mode === m.value }"
            >
              <input v-model="form.mode" type="radio" :value="m.value" />
              <div>
                <div class="wg-option-title">{{ m.title }}</div>
                <div class="wg-option-desc">{{ m.desc }}</div>
              </div>
            </label>
          </div>
          <div v-if="form.mode === 'local'" class="wg-field wg-mt">
            <label for="wg-local-port">{{ t.localPortLabel }}</label>
            <input id="wg-local-port" v-model="form.localPort" type="text" placeholder="8888" />
          </div>
        </section>

        <!-- Step 2: Domain Tier (Production only) -->
        <section v-if="form.mode === 'production'" class="wg-card">
          <h3 class="wg-card-title">{{ t.domainTitle }}</h3>
          <div class="wg-radio-stack">
            <label
              v-for="dt in t.domainTiers"
              :key="dt.value"
              class="wg-option-card"
              :class="{ selected: form.domainTier === dt.value }"
            >
              <input v-model="form.domainTier" type="radio" :value="dt.value" />
              <div>
                <div class="wg-option-title">{{ dt.title }}</div>
                <div class="wg-option-desc">{{ dt.desc }}</div>
              </div>
            </label>
          </div>

          <div class="wg-field-grid wg-mt">
            <div class="wg-field">
              <label for="wg-portal-domain">{{ t.portalDomainLabel }}</label>
              <input
                id="wg-portal-domain"
                v-model="form.portalDomain"
                type="text"
                placeholder="portal.example.com"
              />
            </div>

            <div v-if="form.domainTier === 'tier1'" class="wg-field">
              <label for="wg-sbx-base">{{ t.sandboxWildcardLabel }}</label>
              <input
                id="wg-sbx-base"
                v-model="form.sandboxBaseDomain"
                type="text"
                placeholder="sandbox.example.net"
              />
            </div>

            <div v-else-if="form.domainTier === 'tier2_fixed'" class="wg-field">
              <label for="wg-sbx-fixed">{{ t.sandboxFixedLabel }}</label>
              <input
                id="wg-sbx-fixed"
                v-model="form.sandboxFixedDomain"
                type="text"
                placeholder="app.example.net"
              />
            </div>

            <div v-else class="wg-field">
              <label for="wg-sbx-samesite">{{ t.sameSiteSandboxLabel }}</label>
              <input
                id="wg-sbx-samesite"
                v-model="form.sameSiteSandboxBase"
                type="text"
                placeholder="sbx.example.com"
                @input="sameSiteEdited = true"
              />
            </div>
          </div>
        </section>

        <!-- Step 3: Public Server HTTPS & Runtime -->
        <section v-if="form.mode === 'production'" class="wg-card">
          <h3 class="wg-card-title">{{ t.serverTitle }}</h3>

          <div class="wg-field">
            <label for="wg-tls-mode">{{ t.tlsModeLabel }}</label>
            <select id="wg-tls-mode" v-model="form.tlsMode">
              <option v-for="tm in t.tlsModes" :key="tm.value" :value="tm.value">
                {{ tm.label }}
              </option>
            </select>
          </div>

          <div v-if="form.tlsMode === 'direct_tls' || form.tlsMode === 'cdn' || form.tlsMode === 'nginx'" class="wg-field-grid wg-mt">
            <div class="wg-field">
              <label for="wg-cert-path">{{ t.tlsCertPathLabel }}</label>
              <input id="wg-cert-path" v-model="form.tlsCertPath" type="text" />
            </div>
            <div class="wg-field">
              <label for="wg-key-path">{{ t.tlsKeyPathLabel }}</label>
              <input id="wg-key-path" v-model="form.tlsKeyPath" type="text" />
            </div>
          </div>

          <div v-if="form.tlsMode === 'cdn'" class="wg-field-grid wg-mt">
            <div class="wg-field">
              <label for="wg-cdn-header">{{ t.cdnHeaderLabel }}</label>
              <select id="wg-cdn-header" v-model="form.cdnHeader">
                <option value="CF-Connecting-IP">CF-Connecting-IP (Cloudflare)</option>
                <option value="Fastly-Client-IP">Fastly-Client-IP (Fastly)</option>
                <option value="CloudFront-Viewer-Address">CloudFront-Viewer-Address (AWS CloudFront)</option>
                <option value="True-Client-IP">True-Client-IP (Akamai / Cloudflare Enterprise)</option>
                <option value="X-Real-IP">X-Real-IP</option>
              </select>
            </div>
            <div class="wg-field">
              <label for="wg-cdn-proxies">{{ t.cdnProxiesLabel }}</label>
              <input id="wg-cdn-proxies" v-model="form.cdnTrustedProxies" type="text" />
            </div>
          </div>

          <div class="wg-field wg-mt">
            <label>{{ t.serverRuntimeLabel }}</label>
            <div class="wg-segmented">
              <button
                v-for="rt in t.runtimes"
                :key="rt.value"
                type="button"
                class="wg-seg-btn"
                :class="{ active: form.serverRuntime === rt.value }"
                @click="form.serverRuntime = rt.value"
              >
                {{ rt.label }}
              </button>
            </div>
          </div>
        </section>

        <!-- Step 4: Intranet Agent -->
        <section class="wg-card">
          <h3 class="wg-card-title">{{ t.agentTitle }}</h3>

          <div class="wg-field">
            <label for="wg-target-kind">{{ t.targetKindLabel }}</label>
            <select id="wg-target-kind" v-model="form.agentTargetKind">
              <option v-for="tk in t.targetKinds" :key="tk.value" :value="tk.value">
                {{ tk.label }}
              </option>
            </select>
          </div>

          <div
            v-if="form.agentTargetKind === 'http' || form.agentTargetKind === 'https_selfsigned'"
            class="wg-field wg-mt"
          >
            <label for="wg-target-url">{{ t.targetUrlLabel }}</label>
            <input
              id="wg-target-url"
              v-model="form.targetUrl"
              type="text"
              placeholder="http://127.0.0.1:8080"
            />
            <p v-if="form.agentTargetKind === 'https_selfsigned'" class="wg-hint">
              {{ t.selfSignedNote }}
            </p>
          </div>

          <div v-else-if="form.agentTargetKind === 'dir'" class="wg-mt">
            <div class="wg-field">
              <label for="wg-dir-path">{{ t.dirPathLabel }}</label>
              <input id="wg-dir-path" v-model="form.dirPath" type="text" placeholder="/srv/share" />
            </div>
            <label class="wg-check wg-mt-sm">
              <input v-model="form.fileInlineActive" type="checkbox" />
              <span>{{ t.fileInlineLabel }}</span>
            </label>
          </div>

          <div v-else class="wg-field wg-mt">
            <label for="wg-file-path">{{ t.filePathLabel }}</label>
            <input
              id="wg-file-path"
              v-model="form.filePath"
              type="text"
              placeholder="/srv/share/release.tar.gz"
            />
          </div>

          <div class="wg-field-grid wg-mt">
            <div class="wg-field">
              <label for="wg-node-id">{{ t.nodeIdLabel }}</label>
              <input id="wg-node-id" v-model="form.nodeId" type="text" placeholder="homeserver" />
            </div>

            <div class="wg-field">
              <label for="wg-access-mode">{{ t.accessModeLabel }}</label>
              <select id="wg-access-mode" v-model="form.accessMode">
                <option v-for="am in t.accessModes" :key="am.value" :value="am.value">
                  {{ am.label }}
                </option>
              </select>
            </div>
          </div>

          <div v-if="form.accessMode === 'password'" class="wg-field wg-mt">
            <label for="wg-access-secret">{{ t.accessSecretLabel }}</label>
            <div class="wg-input-row">
              <input id="wg-access-secret" v-model="form.accessSecret" type="text" />
              <button type="button" class="wg-btn-sub" @click="fillRandom('accessSecret')">
                {{ t.generateSecretBtn }}
              </button>
            </div>
          </div>

          <div v-if="form.mode === 'production'" class="wg-field wg-mt">
            <label>{{ t.agentRuntimeLabel }}</label>
            <div class="wg-segmented">
              <button
                v-for="rt in t.runtimes"
                :key="rt.value"
                type="button"
                class="wg-seg-btn"
                :class="{ active: form.agentRuntime === rt.value }"
                @click="form.agentRuntime = rt.value"
              >
                {{ rt.label }}
              </button>
            </div>
            <label
              v-if="form.agentRuntime === 'docker' && (form.agentTargetKind === 'http' || form.agentTargetKind === 'https_selfsigned')"
              class="wg-check wg-mt-sm"
            >
              <input v-model="form.dockerDesktopHost" type="checkbox" />
              <span>{{ t.dockerDesktopLabel }}</span>
            </label>
          </div>
        </section>

        <!-- Step 5: Collapsible Advanced -->
        <details class="wg-card wg-advanced">
          <summary class="wg-adv-summary">{{ t.advancedToggle }}</summary>
          <div class="wg-adv-body">
            <div class="wg-field">
              <label for="wg-signal-secret">{{ t.signalSecretLabel }}</label>
              <div class="wg-input-row">
                <input id="wg-signal-secret" v-model="form.signalSecret" type="text" />
                <button type="button" class="wg-btn-sub" @click="fillRandom('signalSecret')">
                  {{ t.generateSecretBtn }}
                </button>
              </div>
              <p class="wg-hint">{{ t.secretLocalNote }}</p>
            </div>

            <label class="wg-check wg-mt">
              <input v-model="form.enableTurn" type="checkbox" />
              <span>{{ t.enableTurnLabel }}</span>
            </label>

            <div v-if="form.enableTurn" class="wg-field-grid wg-mt-sm">
              <div class="wg-field">
                <label for="wg-turn-url">{{ t.turnUrlLabel }}</label>
                <input id="wg-turn-url" v-model="form.turnUrl" type="text" />
              </div>
              <div class="wg-field">
                <label for="wg-turn-user">{{ t.turnUserLabel }}</label>
                <input id="wg-turn-user" v-model="form.turnUser" type="text" />
              </div>
              <div class="wg-field wg-col-span">
                <label for="wg-turn-pass">{{ t.turnPassLabel }}</label>
                <div class="wg-input-row">
                  <input id="wg-turn-pass" v-model="form.turnPass" type="text" />
                  <button type="button" class="wg-btn-sub" @click="fillRandom('turnPass')">
                    {{ t.generateSecretBtn }}
                  </button>
                </div>
              </div>
            </div>

            <div
              v-if="form.agentTargetKind === 'http' || form.agentTargetKind === 'https_selfsigned'"
              class="wg-field-grid wg-mt"
            >
              <div class="wg-field">
                <label for="wg-upstream-host">{{ t.upstreamHostLabel }}</label>
                <input
                  id="wg-upstream-host"
                  v-model="form.upstreamHost"
                  type="text"
                  placeholder="app.internal.example"
                />
              </div>
              <div class="wg-field">
                <label for="wg-sni">{{ t.sniLabel }}</label>
                <input
                  id="wg-sni"
                  v-model="form.sni"
                  type="text"
                  placeholder="app.internal.example"
                />
              </div>
              <div class="wg-field wg-col-span">
                <label for="wg-proxy">{{ t.proxyUrlLabel }}</label>
                <input
                  id="wg-proxy"
                  v-model="form.proxyUrl"
                  type="text"
                  placeholder="socks5://127.0.0.1:1080"
                />
              </div>
            </div>

            <label class="wg-check wg-mt">
              <input v-model="form.enableMetrics" type="checkbox" />
              <span>{{ t.enableMetricsLabel }}</span>
            </label>

            <label class="wg-check wg-mt-sm">
              <input v-model="form.includeShareLinkCmd" type="checkbox" />
              <span>{{ t.includeShareLinkLabel }}</span>
            </label>
          </div>
        </details>
      </div>

      <!-- Right: Linked Outputs -->
      <div class="wg-output">
        <!-- Validation banners -->
        <div v-if="errorIssues.length > 0" class="wg-alert wg-alert-error" role="alert">
          <div v-for="err in errorIssues" :key="err.code" class="wg-alert-item">
            {{ t.issues[err.code as keyof typeof t.issues] || err.code }}
          </div>
        </div>
        <div v-if="warnIssues.length > 0" class="wg-alert wg-alert-warn">
          <div v-for="w in warnIssues" :key="w.code" class="wg-alert-item">
            {{ t.issues[w.code as keyof typeof t.issues] || w.code }}
          </div>
        </div>

        <!-- Visitor preview bar -->
        <div class="wg-visitor-bar">
          <div class="wg-visitor-label">{{ t.visitorPreviewLabel }}</div>
          <div class="wg-visitor-url-row">
            <code class="wg-visitor-url">{{ bundle.meta.visitorUrl }}</code>
            <button
              type="button"
              class="wg-btn-mini"
              @click="copyText('visitorUrl', bundle.meta.visitorUrl)"
            >
              {{ copiedKey === 'visitorUrl' ? t.copiedBtn : t.copyBtn }}
            </button>
          </div>
          <div class="wg-visitor-note">
            {{ form.accessMode === 'password' ? t.visitorAuthPassword : t.visitorAuthPublic }}
          </div>
        </div>

        <!-- Output Tabs -->
        <div class="wg-tabs" role="tablist">
          <button
            type="button"
            role="tab"
            :aria-selected="activeTab === 'server'"
            class="wg-tab"
            :class="{ active: activeTab === 'server' }"
            @click="activeTab = 'server'"
          >
            {{ bundle.meta.isLocal ? t.tabServerLocal : t.tabServer }}
          </button>
          <button
            type="button"
            role="tab"
            :aria-selected="activeTab === 'agent'"
            class="wg-tab"
            :class="{ active: activeTab === 'agent' }"
            @click="activeTab = 'agent'"
          >
            {{ bundle.meta.isLocal ? t.tabAgentLocal : t.tabAgent }}
          </button>
        </div>

        <!-- Server Tab -->
        <div v-if="activeTab === 'server'" class="wg-tab-panel">
          <!-- DNS Checklist -->
          <div v-if="bundle.dnsRecords.length > 0" class="wg-checklist">
            <div class="wg-checklist-title">{{ t.dnsChecklistTitle }}</div>
            <table class="wg-dns-table">
              <thead>
                <tr>
                  <th>{{ t.dnsHostCol }}</th>
                  <th>{{ t.dnsTypeCol }}</th>
                  <th>{{ t.dnsPurposeCol }}</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="rec in bundle.dnsRecords" :key="rec.host">
                  <td><code>{{ rec.host }}</code></td>
                  <td><code>{{ rec.type }}</code></td>
                  <td>{{ t.dnsRoles[rec.role as keyof typeof t.dnsRoles] }}</td>
                </tr>
              </tbody>
            </table>
            <p class="wg-cert-note">
              {{ t.certHints[bundle.meta.certRequirementCode as keyof typeof t.certHints] }}
            </p>
          </div>

          <!-- Local CLI or Production CLI -->
          <template v-if="bundle.meta.isLocal || form.serverRuntime === 'cli'">
            <div class="wg-code-card">
              <div class="wg-code-head">
                <span>{{ t.blockServerCli }}</span>
                <div class="wg-code-actions">
                  <button
                    type="button"
                    class="wg-btn-mini"
                    @click="copyText('srvCli', bundle.server.cli)"
                  >
                    {{ copiedKey === 'srvCli' ? t.copiedBtn : t.copyBtn }}
                  </button>
                </div>
              </div>
              <pre><code>{{ bundle.server.cli }}</code></pre>
            </div>
          </template>

          <!-- Docker / systemd file blocks -->
          <template v-else>
            <div class="wg-code-card">
              <div class="wg-code-head">
                <span>{{ t.blockServerYaml }}</span>
                <div class="wg-code-actions">
                  <button
                    type="button"
                    class="wg-btn-mini"
                    @click="copyText('srvYaml', bundle.server.yaml)"
                  >
                    {{ copiedKey === 'srvYaml' ? t.copiedBtn : t.copyBtn }}
                  </button>
                  <button
                    type="button"
                    class="wg-btn-mini"
                    @click="downloadFile('server.yaml', bundle.server.yaml)"
                  >
                    {{ t.downloadBtn }}
                  </button>
                </div>
              </div>
              <pre><code>{{ bundle.server.yaml }}</code></pre>
            </div>

            <template v-if="form.serverRuntime === 'docker'">
              <div class="wg-code-card">
                <div class="wg-code-head">
                  <span>{{ t.blockServerCompose }}</span>
                  <div class="wg-code-actions">
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="copyText('srvCompose', bundle.server.dockerCompose)"
                    >
                      {{ copiedKey === 'srvCompose' ? t.copiedBtn : t.copyBtn }}
                    </button>
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="downloadFile('docker-compose.yml', bundle.server.dockerCompose)"
                    >
                      {{ t.downloadBtn }}
                    </button>
                  </div>
                </div>
                <pre><code>{{ bundle.server.dockerCompose }}</code></pre>
              </div>

              <div class="wg-code-card">
                <div class="wg-code-head">
                  <span>{{ t.blockServerEnv }}</span>
                  <div class="wg-code-actions">
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="copyText('srvEnv', bundle.server.env)"
                    >
                      {{ copiedKey === 'srvEnv' ? t.copiedBtn : t.copyBtn }}
                    </button>
                  </div>
                </div>
                <pre><code>{{ bundle.server.env }}</code></pre>
              </div>

              <div class="wg-code-card">
                <div class="wg-code-head">
                  <span>{{ t.blockServerStartDocker }}</span>
                  <div class="wg-code-actions">
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="copyText('srvDockerRun', serverDockerRunCmd)"
                    >
                      {{ copiedKey === 'srvDockerRun' ? t.copiedBtn : t.copyBtn }}
                    </button>
                  </div>
                </div>
                <pre><code>{{ serverDockerRunCmd }}</code></pre>
              </div>
            </template>

            <template v-else>
              <div class="wg-code-card">
                <div class="wg-code-head">
                  <span>{{ t.blockServerSecretSetup }}</span>
                  <div class="wg-code-actions">
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="copyText('srvSec', bundle.server.secretSetup)"
                    >
                      {{ copiedKey === 'srvSec' ? t.copiedBtn : t.copyBtn }}
                    </button>
                  </div>
                </div>
                <pre><code>{{ bundle.server.secretSetup }}</code></pre>
              </div>

              <div class="wg-code-card">
                <div class="wg-code-head">
                  <span>{{ t.blockServerSystemd }}</span>
                  <div class="wg-code-actions">
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="copyText('srvSysd', bundle.server.systemd)"
                    >
                      {{ copiedKey === 'srvSysd' ? t.copiedBtn : t.copyBtn }}
                    </button>
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="downloadFile('p2p-signal.service', bundle.server.systemd)"
                    >
                      {{ t.downloadBtn }}
                    </button>
                  </div>
                </div>
                <pre><code>{{ bundle.server.systemd }}</code></pre>
              </div>

              <div class="wg-code-card">
                <div class="wg-code-head">
                  <span>{{ t.blockServerStartSystemd }}</span>
                  <div class="wg-code-actions">
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="copyText('srvSysdRun', serverSystemdRunCmd)"
                    >
                      {{ copiedKey === 'srvSysdRun' ? t.copiedBtn : t.copyBtn }}
                    </button>
                  </div>
                </div>
                <pre><code>{{ serverSystemdRunCmd }}</code></pre>
              </div>
            </template>
          </template>

          <!-- Reverse Proxy Snippet (Nginx or Caddy) -->
          <div v-if="bundle.server.reverseProxyConfig" class="wg-code-card">
            <div class="wg-code-head">
              <span>
                {{
                  bundle.meta.reverseProxyKind === 'nginx'
                    ? t.blockReverseProxyNginx
                    : t.blockReverseProxyCaddy
                }}
              </span>
              <div class="wg-code-actions">
                <button
                  type="button"
                  class="wg-btn-mini"
                  @click="copyText('rpCfg', bundle.server.reverseProxyConfig)"
                >
                  {{ copiedKey === 'rpCfg' ? t.copiedBtn : t.copyBtn }}
                </button>
                <button
                  type="button"
                  class="wg-btn-mini"
                  @click="
                    downloadFile(
                      bundle.meta.reverseProxyKind === 'nginx'
                        ? 'webrtc-gateway.conf'
                        : 'Caddyfile',
                      bundle.server.reverseProxyConfig,
                    )
                  "
                >
                  {{ t.downloadBtn }}
                </button>
              </div>
            </div>
            <pre><code>{{ bundle.server.reverseProxyConfig }}</code></pre>
          </div>
        </div>

        <!-- Agent Tab -->
        <div v-else class="wg-tab-panel">
          <template v-if="bundle.meta.isLocal || form.agentRuntime === 'cli'">
            <div class="wg-code-card">
              <div class="wg-code-head">
                <span>{{ t.blockAgentCli }}</span>
                <div class="wg-code-actions">
                  <button
                    type="button"
                    class="wg-btn-mini"
                    @click="copyText('agCli', bundle.agent.cli)"
                  >
                    {{ copiedKey === 'agCli' ? t.copiedBtn : t.copyBtn }}
                  </button>
                </div>
              </div>
              <pre><code>{{ bundle.agent.cli }}</code></pre>
            </div>
          </template>

          <template v-else>
            <div class="wg-code-card">
              <div class="wg-code-head">
                <span>{{ t.blockAgentYaml }}</span>
                <div class="wg-code-actions">
                  <button
                    type="button"
                    class="wg-btn-mini"
                    @click="copyText('agYaml', bundle.agent.yaml)"
                  >
                    {{ copiedKey === 'agYaml' ? t.copiedBtn : t.copyBtn }}
                  </button>
                  <button
                    type="button"
                    class="wg-btn-mini"
                    @click="downloadFile('agent.yaml', bundle.agent.yaml)"
                  >
                    {{ t.downloadBtn }}
                  </button>
                </div>
              </div>
              <pre><code>{{ bundle.agent.yaml }}</code></pre>
            </div>

            <template v-if="form.agentRuntime === 'docker'">
              <div class="wg-code-card">
                <div class="wg-code-head">
                  <span>{{ t.blockAgentCompose }}</span>
                  <div class="wg-code-actions">
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="copyText('agCompose', bundle.agent.dockerCompose)"
                    >
                      {{ copiedKey === 'agCompose' ? t.copiedBtn : t.copyBtn }}
                    </button>
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="downloadFile('docker-compose.yml', bundle.agent.dockerCompose)"
                    >
                      {{ t.downloadBtn }}
                    </button>
                  </div>
                </div>
                <pre><code>{{ bundle.agent.dockerCompose }}</code></pre>
              </div>

              <div class="wg-code-card">
                <div class="wg-code-head">
                  <span>{{ t.blockAgentEnv }}</span>
                  <div class="wg-code-actions">
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="copyText('agEnv', bundle.agent.env)"
                    >
                      {{ copiedKey === 'agEnv' ? t.copiedBtn : t.copyBtn }}
                    </button>
                  </div>
                </div>
                <pre><code>{{ bundle.agent.env }}</code></pre>
              </div>

              <div class="wg-code-card">
                <div class="wg-code-head">
                  <span>{{ t.blockAgentStartDocker }}</span>
                  <div class="wg-code-actions">
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="copyText('agDockerRun', agentDockerRunCmd)"
                    >
                      {{ copiedKey === 'agDockerRun' ? t.copiedBtn : t.copyBtn }}
                    </button>
                  </div>
                </div>
                <pre><code>{{ agentDockerRunCmd }}</code></pre>
              </div>
            </template>

            <template v-else>
              <div class="wg-code-card">
                <div class="wg-code-head">
                  <span>{{ t.blockAgentSecretSetup }}</span>
                  <div class="wg-code-actions">
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="copyText('agSec', bundle.agent.secretSetup)"
                    >
                      {{ copiedKey === 'agSec' ? t.copiedBtn : t.copyBtn }}
                    </button>
                  </div>
                </div>
                <pre><code>{{ bundle.agent.secretSetup }}</code></pre>
              </div>

              <div class="wg-code-card">
                <div class="wg-code-head">
                  <span>{{ t.blockAgentSystemd }}</span>
                  <div class="wg-code-actions">
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="copyText('agSysd', bundle.agent.systemd)"
                    >
                      {{ copiedKey === 'agSysd' ? t.copiedBtn : t.copyBtn }}
                    </button>
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="downloadFile(`p2p-agent-${bundle.meta.nodeId}.service`, bundle.agent.systemd)"
                    >
                      {{ t.downloadBtn }}
                    </button>
                  </div>
                </div>
                <pre><code>{{ bundle.agent.systemd }}</code></pre>
              </div>

              <div class="wg-code-card">
                <div class="wg-code-head">
                  <span>{{ t.blockAgentStartSystemd }}</span>
                  <div class="wg-code-actions">
                    <button
                      type="button"
                      class="wg-btn-mini"
                      @click="copyText('agSysdRun', agentSystemdRunCmd)"
                    >
                      {{ copiedKey === 'agSysdRun' ? t.copiedBtn : t.copyBtn }}
                    </button>
                  </div>
                </div>
                <pre><code>{{ agentSystemdRunCmd }}</code></pre>
              </div>
            </template>
          </template>

          <div v-if="form.includeShareLinkCmd" class="wg-code-card">
            <div class="wg-code-head">
              <span>{{ t.blockShareLink }}</span>
              <div class="wg-code-actions">
                <button
                  type="button"
                  class="wg-btn-mini"
                  @click="copyText('shareCmd', bundle.agent.shareLinkCmd)"
                >
                  {{ copiedKey === 'shareCmd' ? t.copiedBtn : t.copyBtn }}
                </button>
              </div>
            </div>
            <pre><code>{{ bundle.agent.shareLinkCmd }}</code></pre>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.wg-gen {
  margin-top: 1rem;
  color: var(--vp-c-text-1);
}

.wg-presets {
  margin-bottom: 1.25rem;
}

.wg-section-label {
  font-size: 0.85rem;
  font-weight: 600;
  color: var(--vp-c-text-2);
  margin-bottom: 0.5rem;
}

.wg-preset-row {
  display: flex;
  flex-wrap: wrap;
  gap: 0.5rem;
}

.wg-chip {
  padding: 0.42rem 0.78rem;
  border-radius: 999px;
  border: 1px solid var(--vp-c-divider);
  background: var(--vp-c-bg-soft);
  color: var(--vp-c-text-1);
  font-size: 0.84rem;
  cursor: pointer;
  transition: border-color 0.15s, background-color 0.15s, color 0.15s;
}

.wg-chip:hover {
  border-color: var(--vp-c-brand-1);
}

.wg-chip.active {
  background: var(--vp-c-brand-soft);
  border-color: var(--vp-c-brand-1);
  color: var(--vp-c-brand-1);
  font-weight: 600;
}

.wg-layout {
  display: grid;
  grid-template-columns: minmax(0, 1.05fr) minmax(0, 1.15fr);
  gap: 1.25rem;
  align-items: start;
}

@media (max-width: 1024px) {
  .wg-layout {
    grid-template-columns: 1fr;
  }
}

.wg-form,
.wg-output {
  display: flex;
  flex-direction: column;
  gap: 1rem;
  min-width: 0;
}

.wg-card {
  background: var(--vp-c-bg-soft);
  border: 1px solid var(--vp-c-divider);
  border-radius: 12px;
  padding: 1rem 1.1rem;
}

.wg-card-title {
  margin: 0 0 0.75rem !important;
  padding: 0 !important;
  border: none !important;
  font-size: 1rem !important;
  font-weight: 600;
}

.wg-radio-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0.6rem;
}

@media (max-width: 640px) {
  .wg-radio-grid,
  .wg-field-grid {
    grid-template-columns: 1fr !important;
  }
}

.wg-radio-stack {
  display: flex;
  flex-direction: column;
  gap: 0.55rem;
}

.wg-option-card {
  display: flex;
  align-items: flex-start;
  gap: 0.55rem;
  padding: 0.65rem 0.75rem;
  border: 1px solid var(--vp-c-divider);
  border-radius: 10px;
  background: var(--vp-c-bg);
  cursor: pointer;
  transition: border-color 0.15s, background-color 0.15s;
}

.wg-option-card input {
  margin-top: 0.22rem;
  accent-color: var(--vp-c-brand-1);
}

.wg-option-card.selected {
  border-color: var(--vp-c-brand-1);
  background: var(--vp-c-brand-soft);
}

.wg-option-title {
  font-size: 0.9rem;
  font-weight: 600;
  line-height: 1.35;
}

.wg-option-desc {
  margin-top: 0.2rem;
  font-size: 0.8rem;
  line-height: 1.45;
  color: var(--vp-c-text-2);
}

.wg-field-grid {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0.75rem;
}

.wg-col-span {
  grid-column: 1 / -1;
}

.wg-field {
  display: flex;
  flex-direction: column;
  gap: 0.35rem;
}

.wg-field label {
  font-size: 0.82rem;
  font-weight: 600;
  color: var(--vp-c-text-2);
}

.wg-field input[type='text'],
.wg-field select {
  width: 100%;
  padding: 0.48rem 0.65rem;
  border-radius: 8px;
  border: 1px solid var(--vp-c-divider);
  background: var(--vp-c-bg);
  color: var(--vp-c-text-1);
  font-size: 0.88rem;
  line-height: 1.4;
}

.wg-field input[type='text']:focus,
.wg-field select:focus {
  outline: none;
  border-color: var(--vp-c-brand-1);
}

.wg-input-row {
  display: flex;
  gap: 0.45rem;
}

.wg-input-row input {
  flex: 1;
  min-width: 0;
}

.wg-btn-sub {
  flex-shrink: 0;
  padding: 0.45rem 0.72rem;
  border-radius: 8px;
  border: 1px solid var(--vp-c-brand-1);
  background: var(--vp-c-brand-soft);
  color: var(--vp-c-brand-1);
  font-size: 0.8rem;
  font-weight: 600;
  cursor: pointer;
}

.wg-btn-sub:hover {
  background: var(--vp-c-brand-1);
  color: var(--vp-c-bg);
}

.wg-segmented {
  display: flex;
  flex-wrap: wrap;
  gap: 0.4rem;
}

.wg-seg-btn {
  flex: 1 1 auto;
  padding: 0.45rem 0.65rem;
  border-radius: 8px;
  border: 1px solid var(--vp-c-divider);
  background: var(--vp-c-bg);
  color: var(--vp-c-text-1);
  font-size: 0.82rem;
  cursor: pointer;
}

.wg-seg-btn.active {
  border-color: var(--vp-c-brand-1);
  background: var(--vp-c-brand-soft);
  color: var(--vp-c-brand-1);
  font-weight: 600;
}

.wg-check {
  display: flex;
  align-items: flex-start;
  gap: 0.5rem;
  font-size: 0.84rem;
  line-height: 1.45;
  cursor: pointer;
}

.wg-check input {
  margin-top: 0.22rem;
  accent-color: var(--vp-c-brand-1);
}

.wg-hint {
  margin: 0.25rem 0 0 !important;
  font-size: 0.78rem;
  line-height: 1.45;
  color: var(--vp-c-text-2);
}

.wg-mt {
  margin-top: 0.75rem;
}

.wg-mt-sm {
  margin-top: 0.5rem;
}

.wg-adv-summary {
  cursor: pointer;
  font-size: 0.9rem;
  font-weight: 600;
  color: var(--vp-c-text-1);
  list-style: none;
}

.wg-adv-summary::-webkit-details-marker {
  display: none;
}

.wg-adv-summary::before {
  content: '▸ ';
  color: var(--vp-c-brand-1);
}

.wg-advanced[open] .wg-adv-summary::before {
  content: '▾ ';
}

.wg-adv-body {
  margin-top: 0.85rem;
  padding-top: 0.85rem;
  border-top: 1px solid var(--vp-c-divider);
}

.wg-alert {
  border-radius: 10px;
  padding: 0.75rem 0.9rem;
  font-size: 0.84rem;
  line-height: 1.5;
  display: flex;
  flex-direction: column;
  gap: 0.35rem;
}

.wg-alert-error {
  background: var(--vp-c-danger-soft);
  border: 1px solid var(--vp-c-danger-2);
  color: var(--vp-c-danger-1);
}

.wg-alert-warn {
  background: var(--vp-c-warning-soft);
  border: 1px solid var(--vp-c-warning-2);
  color: var(--vp-c-warning-1);
}

.wg-visitor-bar {
  border: 1px solid var(--vp-c-brand-1);
  background: var(--vp-c-brand-soft);
  border-radius: 12px;
  padding: 0.85rem 1rem;
}

.wg-visitor-label {
  font-size: 0.8rem;
  font-weight: 600;
  color: var(--vp-c-text-2);
}

.wg-visitor-url-row {
  margin-top: 0.35rem;
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
  flex-wrap: wrap;
}

.wg-visitor-url {
  font-size: 0.95rem;
  font-weight: 600;
  word-break: break-all;
  background: var(--vp-c-bg);
  padding: 0.25rem 0.55rem;
  border-radius: 6px;
}

.wg-visitor-note {
  margin-top: 0.35rem;
  font-size: 0.8rem;
  color: var(--vp-c-text-2);
}

.wg-tabs {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: 0.5rem;
}

.wg-tab {
  padding: 0.65rem 0.9rem;
  border-radius: 10px;
  border: 1px solid var(--vp-c-divider);
  background: var(--vp-c-bg-soft);
  color: var(--vp-c-text-2);
  font-size: 0.9rem;
  font-weight: 600;
  cursor: pointer;
}

.wg-tab.active {
  border-color: var(--vp-c-brand-1);
  background: var(--vp-c-brand-1);
  color: var(--vp-c-bg);
}

.wg-tab-panel {
  display: flex;
  flex-direction: column;
  gap: 0.85rem;
}

.wg-checklist {
  border: 1px solid var(--vp-c-divider);
  border-radius: 10px;
  background: var(--vp-c-bg-soft);
  padding: 0.85rem 1rem;
}

.wg-checklist-title {
  font-size: 0.88rem;
  font-weight: 600;
  margin-bottom: 0.55rem;
}

.wg-dns-table {
  width: 100%;
  border-collapse: collapse;
  margin: 0 !important;
  font-size: 0.82rem;
  display: table !important;
}

.wg-dns-table th,
.wg-dns-table td {
  padding: 0.4rem 0.5rem;
  border: 1px solid var(--vp-c-divider);
  text-align: left;
}

.wg-cert-note {
  margin: 0.55rem 0 0 !important;
  font-size: 0.8rem;
  line-height: 1.45;
  color: var(--vp-c-text-2);
}

.wg-code-card {
  border: 1px solid var(--vp-c-divider);
  border-radius: 10px;
  overflow: hidden;
  background: var(--vp-code-block-bg);
}

.wg-code-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 0.5rem;
  padding: 0.5rem 0.8rem;
  background: var(--vp-c-bg-soft);
  border-bottom: 1px solid var(--vp-c-divider);
  font-size: 0.82rem;
  font-weight: 600;
}

.wg-code-actions {
  display: flex;
  gap: 0.35rem;
  flex-shrink: 0;
}

.wg-btn-mini {
  padding: 0.22rem 0.55rem;
  border-radius: 6px;
  border: 1px solid var(--vp-c-divider);
  background: var(--vp-c-bg);
  color: var(--vp-c-text-1);
  font-size: 0.76rem;
  cursor: pointer;
}

.wg-btn-mini:hover {
  border-color: var(--vp-c-brand-1);
  color: var(--vp-c-brand-1);
}

.wg-code-card pre {
  margin: 0 !important;
  padding: 0.8rem 0.9rem !important;
  overflow-x: auto;
  font-size: 0.82rem;
  line-height: 1.5;
  background: transparent !important;
}

.wg-code-card code {
  color: var(--vp-c-text-1);
  background: transparent !important;
  padding: 0 !important;
}
</style>
