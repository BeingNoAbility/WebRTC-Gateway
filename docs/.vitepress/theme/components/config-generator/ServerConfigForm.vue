<script setup lang="ts">
import { computed, watch } from 'vue'
import { splitHostAndPort } from '../../config-generator/generator.mjs'
import { DEFAULT_TLS_CERT_PATH, DEFAULT_TLS_KEY_PATH } from '../../config-generator/presets.mjs'
import type { ConfigFormState, ConfigMessages, LocaleKind } from './types'

const props = defineProps<{
  form: ConfigFormState
  t: ConfigMessages
  locale: LocaleKind
  isLocal: boolean
  signalAuthMode: string
}>()

const emit = defineEmits<{
  sameSiteEdited: []
  signalSecretEdited: []
  fillRandom: [field: 'signalSecret']
}>()

const isSeparateNginxCerts = computed(
  () => props.form.tlsMode === 'nginx' && props.form.domainTier !== 'tier2_samesite',
)

const showSingleTlsInputs = computed(
  () =>
    props.form.tlsMode === 'direct_tls' ||
    props.form.tlsMode === 'cdn' ||
    (props.form.tlsMode === 'nginx' && props.form.domainTier === 'tier2_samesite'),
)

watch(showSingleTlsInputs, (show) => {
  if (!show) return
  if (!props.form.tlsCertPath.trim()) {
    props.form.tlsCertPath = DEFAULT_TLS_CERT_PATH
  }
  if (!props.form.tlsKeyPath.trim()) {
    props.form.tlsKeyPath = DEFAULT_TLS_KEY_PATH
  }
})

watch(isSeparateNginxCerts, (separate) => {
  if (!separate) return
  if (props.form.tlsCertPath.trim() === DEFAULT_TLS_CERT_PATH) {
    props.form.tlsCertPath = ''
  }
  if (props.form.tlsKeyPath.trim() === DEFAULT_TLS_KEY_PATH) {
    props.form.tlsKeyPath = ''
  }
})

const portalCertHost = computed(
  () => splitHostAndPort(props.form.portalDomain).host || 'portal.example.com',
)

const sandboxCertHost = computed(() => {
  const isFixed = props.form.domainTier === 'tier2_fixed'
  const raw = isFixed ? props.form.sandboxFixedDomain : props.form.sandboxBaseDomain
  const fallback = isFixed ? 'app.example.net' : 'sandbox.example.net'
  return splitHostAndPort(raw).host || fallback
})

const portalTlsCertLabel = computed(
  () => props.t.portalTlsCertPathLabel || props.t.tlsCertPathLabel,
)
const portalTlsKeyLabel = computed(
  () => props.t.portalTlsKeyPathLabel || props.t.tlsKeyPathLabel,
)
const sandboxTlsCertLabel = computed(
  () =>
    props.t.sandboxTlsCertPathLabel ||
    (props.locale === 'en'
      ? 'Sandbox TLS certificate path (fullchain.pem)'
      : '沙箱域名 TLS 证书文件路径（fullchain.pem）'),
)
const sandboxTlsKeyLabel = computed(
  () =>
    props.t.sandboxTlsKeyPathLabel ||
    (props.locale === 'en'
      ? 'Sandbox TLS private key path (privkey.pem)'
      : '沙箱域名 TLS 私钥文件路径（privkey.pem）'),
)

const portalTlsCertPlaceholder = computed(
  () => `/etc/letsencrypt/live/${portalCertHost.value}/fullchain.pem`,
)
const portalTlsKeyPlaceholder = computed(
  () => `/etc/letsencrypt/live/${portalCertHost.value}/privkey.pem`,
)
const sandboxTlsCertPlaceholder = computed(
  () => `/etc/letsencrypt/live/${sandboxCertHost.value}/fullchain.pem`,
)
const sandboxTlsKeyPlaceholder = computed(
  () => `/etc/letsencrypt/live/${sandboxCertHost.value}/privkey.pem`,
)
</script>

<template>
  <!-- Both-only Step 1: Production vs Local -->
  <section v-if="form.scope === 'both'" class="wg-card">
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
    <div v-if="isLocal" class="wg-field wg-mt">
      <label for="wg-local-port">{{ t.localPortLabel }}</label>
      <input id="wg-local-port" v-model="form.localPort" type="text" placeholder="8888" />
    </div>
  </section>

  <!-- Signal / Both (non-local): Domain Tier -->
  <section v-if="form.scope !== 'agent' && !isLocal" class="wg-card">
    <h3 class="wg-card-title">
      {{ form.scope === 'signal' ? t.signalDomainTitleOnly : t.domainTitle }}
    </h3>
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
          @input="emit('sameSiteEdited')"
        />
      </div>
    </div>
  </section>

  <!-- Signal / Both (non-local): Public Server HTTPS & Runtime -->
  <section v-if="form.scope !== 'agent' && !isLocal" class="wg-card">
    <h3 class="wg-card-title">
      {{ form.scope === 'signal' ? t.signalServerTitleOnly : t.serverTitle }}
    </h3>

    <div class="wg-field">
      <label for="wg-tls-mode">{{ t.tlsModeLabel }}</label>
      <select id="wg-tls-mode" v-model="form.tlsMode">
        <option v-for="tm in t.tlsModes" :key="tm.value" :value="tm.value">
          {{ tm.label }}
        </option>
      </select>
    </div>

    <template v-if="isSeparateNginxCerts">
      <div class="wg-field-grid wg-mt">
        <div class="wg-field">
          <label for="wg-cert-path">{{ portalTlsCertLabel }}</label>
          <input
            id="wg-cert-path"
            v-model="form.tlsCertPath"
            type="text"
            :placeholder="portalTlsCertPlaceholder"
          />
        </div>
        <div class="wg-field">
          <label for="wg-key-path">{{ portalTlsKeyLabel }}</label>
          <input
            id="wg-key-path"
            v-model="form.tlsKeyPath"
            type="text"
            :placeholder="portalTlsKeyPlaceholder"
          />
        </div>
      </div>

      <div class="wg-field-grid wg-mt">
        <div class="wg-field">
          <label for="wg-sandbox-cert-path">{{ sandboxTlsCertLabel }}</label>
          <input
            id="wg-sandbox-cert-path"
            v-model="form.sandboxTlsCertPath"
            type="text"
            :placeholder="sandboxTlsCertPlaceholder"
          />
        </div>
        <div class="wg-field">
          <label for="wg-sandbox-key-path">{{ sandboxTlsKeyLabel }}</label>
          <input
            id="wg-sandbox-key-path"
            v-model="form.sandboxTlsKeyPath"
            type="text"
            :placeholder="sandboxTlsKeyPlaceholder"
          />
        </div>
      </div>
    </template>

    <div v-else-if="showSingleTlsInputs" class="wg-field-grid wg-mt">
      <div class="wg-field">
        <label for="wg-cert-path">{{ t.tlsCertPathLabel }}</label>
        <input
          id="wg-cert-path"
          v-model="form.tlsCertPath"
          type="text"
          :placeholder="DEFAULT_TLS_CERT_PATH"
        />
      </div>
      <div class="wg-field">
        <label for="wg-key-path">{{ t.tlsKeyPathLabel }}</label>
        <input
          id="wg-key-path"
          v-model="form.tlsKeyPath"
          type="text"
          :placeholder="DEFAULT_TLS_KEY_PATH"
        />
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
          :aria-pressed="form.serverRuntime === rt.value"
          @click="form.serverRuntime = rt.value"
        >
          {{ rt.label }}
        </button>
      </div>
    </div>
  </section>

  <!-- Signal-only Step 3: Admission Auth (always visible in signal scope) -->
  <section v-if="form.scope === 'signal'" class="wg-card">
    <h3 class="wg-card-title">{{ t.signalAuthTitle }}</h3>

    <div v-if="form.profile === 'ops'" class="wg-field">
      <label for="wg-signal-auth-mode">{{ t.signalAuthModeLabel }}</label>
      <select id="wg-signal-auth-mode" v-model="form.signalAuthMode">
        <option v-for="am in t.signalAuthModes" :key="am.value" :value="am.value">
          {{ am.label }}
        </option>
      </select>
    </div>

    <div class="wg-field" :class="{ 'wg-mt': form.profile === 'ops' }">
      <label for="wg-signal-secret-only">
        {{
          signalAuthMode === 'node_secrets'
            ? t.nodeSecretsSampleLabel
            : t.signalSecretLabel
        }}
      </label>
      <div class="wg-input-row">
        <input
          id="wg-signal-secret-only"
          v-model="form.signalSecret"
          type="text"
          :placeholder="t.signalSecretPlaceholder"
          @input="emit('signalSecretEdited')"
        />
        <button type="button" class="wg-btn-sub" @click="emit('fillRandom', 'signalSecret')">
          {{ t.generateSecretBtn }}
        </button>
      </div>
      <p class="wg-hint">{{ t.secretLocalNote }}</p>
    </div>

    <div v-if="form.profile === 'ops' && signalAuthMode === 'node_secrets'" class="wg-field wg-mt">
      <template v-if="form.serverRuntime === 'docker'">
        <p class="wg-hint">{{ t.nodeSecretsDockerHint }}</p>
      </template>
      <template v-else>
        <label for="wg-node-secrets-file">{{ t.nodeSecretsFileLabel }}</label>
        <input
          id="wg-node-secrets-file"
          v-model="form.nodeSecretsFile"
          type="text"
          placeholder="/etc/webrtc-gateway/node-secrets.yaml"
        />
      </template>
    </div>

    <label
      v-if="form.profile === 'ops' && signalAuthMode === 'shared_secret'"
      class="wg-check wg-mt"
    >
      <input v-model="form.allowForceRekey" type="checkbox" />
      <span>{{ t.allowForceRekeyLabel }}</span>
    </label>
  </section>
</template>
