<script setup lang="ts">
import type { ConfigFormState, ConfigMessages, ProfileKind } from './types'

defineProps<{
  form: ConfigFormState
  t: ConfigMessages
  isLocal: boolean
  signalAuthMode: string
  isTargetKindHttp: boolean
  isTargetKindStatic: boolean
  targetIsHttps: boolean
  opsActiveCount: number
}>()

const emit = defineEmits<{
  setProfile: [profile: ProfileKind]
  signalSecretEdited: []
  fillRandom: [field: 'signalSecret' | 'turnPass']
}>()
</script>

<template>
  <!-- Simple view footer prompt to jump into Full Ops View -->
  <div v-if="form.profile === 'simple'" class="wg-ops-teaser">
    <span>{{ t.switchToOpsBannerText }}</span>
    <button type="button" class="wg-btn-sub" @click="emit('setProfile', 'ops')">
      {{ t.switchToOpsBannerBtn }}
      <template v-if="opsActiveCount > 0"> ({{ opsActiveCount }})</template>
    </button>
  </div>

  <!-- Ops View: Signaling Server Ops Card -->
  <section v-if="form.profile === 'ops' && form.scope !== 'agent'" class="wg-card">
    <h3 class="wg-card-title">{{ t.signalOpsTitle }}</h3>

    <!-- In `both` scope, auth mode + signalSecret live in Signal Ops card -->
    <template v-if="form.scope === 'both'">
      <div v-if="!isLocal" class="wg-field">
        <label for="wg-both-signal-auth-mode">{{ t.signalAuthModeLabel }}</label>
        <select id="wg-both-signal-auth-mode" v-model="form.signalAuthMode">
          <option v-for="am in t.signalAuthModes" :key="am.value" :value="am.value">
            {{ am.label }}
          </option>
        </select>
      </div>

      <div class="wg-field" :class="{ 'wg-mt': !isLocal }">
        <label for="wg-signal-secret">
          {{
            signalAuthMode === 'node_secrets'
              ? t.nodeSecretsSampleLabel
              : t.signalSecretLabel
          }}
        </label>
        <div class="wg-input-row">
          <input
            id="wg-signal-secret"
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

      <div v-if="!isLocal && signalAuthMode === 'node_secrets'" class="wg-field wg-mt">
        <template v-if="form.serverRuntime === 'docker'">
          <p class="wg-hint">{{ t.nodeSecretsDockerHint }}</p>
        </template>
        <template v-else>
          <label for="wg-both-node-secrets-file">{{ t.nodeSecretsFileLabel }}</label>
          <input
            id="wg-both-node-secrets-file"
            v-model="form.nodeSecretsFile"
            type="text"
            placeholder="/etc/webrtc-gateway/node-secrets.yaml"
          />
        </template>
      </div>

      <label v-if="!isLocal && signalAuthMode === 'shared_secret'" class="wg-check wg-mt">
        <input v-model="form.allowForceRekey" type="checkbox" />
        <span>{{ t.allowForceRekeyLabel }}</span>
      </label>
    </template>

    <div class="wg-field-grid" :class="{ 'wg-mt': form.scope === 'both' }">
      <div class="wg-field">
        <label for="wg-max-ip-conns">{{ t.maxIpConnsLabel }}</label>
        <input id="wg-max-ip-conns" v-model="form.maxIpConns" type="text" placeholder="64" />
      </div>
      <div class="wg-field">
        <label for="wg-max-ip-msgs">{{ t.maxIpMsgsLabel }}</label>
        <input id="wg-max-ip-msgs" v-model="form.maxIpMsgs" type="text" placeholder="120" />
      </div>
    </div>

    <div class="wg-field-grid wg-mt">
      <div class="wg-field">
        <label for="wg-srv-log-level">{{ t.logLevelLabel }}</label>
        <select id="wg-srv-log-level" v-model="form.serverLogLevel">
          <option v-for="lv in t.logLevels" :key="lv.value" :value="lv.value">
            {{ lv.label }}
          </option>
        </select>
      </div>
      <div class="wg-field">
        <label for="wg-srv-log-format">{{ t.logFormatLabel }}</label>
        <select id="wg-srv-log-format" v-model="form.serverLogFormat">
          <option v-for="fmt in t.logFormats" :key="fmt.value" :value="fmt.value">
            {{ fmt.label }}
          </option>
        </select>
      </div>
    </div>

    <label v-if="form.scope === 'signal'" class="wg-check wg-mt">
      <input v-model="form.enableMetrics" type="checkbox" />
      <span>{{ t.enableMetricsLabel }}</span>
    </label>
  </section>

  <!-- Ops View: Intranet Agent Ops Card -->
  <section v-if="form.profile === 'ops' && form.scope !== 'signal'" class="wg-card">
    <h3 class="wg-card-title">{{ t.agentOpsTitle }}</h3>

    <!-- Pure Agent ops-only signaling connection overrides -->
    <template v-if="form.scope === 'agent'">
      <div class="wg-field">
        <label for="wg-agent-signal-override">{{ t.agentSignalUrlOverrideLabel }}</label>
        <input
          id="wg-agent-signal-override"
          v-model="form.agentSignalUrlOverride"
          type="text"
          :placeholder="t.agentSignalUrlOverridePlaceholder"
        />
      </div>

      <div class="wg-field wg-mt">
        <label for="wg-agent-signal-auth">{{ t.agentSignalAuthModeLabel }}</label>
        <select id="wg-agent-signal-auth" v-model="form.agentSignalAuthMode">
          <option v-for="am in t.agentSignalAuthModes" :key="am.value" :value="am.value">
            {{ am.label }}
          </option>
        </select>
      </div>
    </template>

    <!-- Static security flags (for both dir and file targets) -->
    <template v-if="isTargetKindStatic">
      <label class="wg-check" :class="{ 'wg-mt': form.scope === 'agent' }">
        <input v-model="form.hideDotfiles" type="checkbox" />
        <span>{{ t.hideDotfilesLabel }}</span>
      </label>
      <label class="wg-check wg-mt-sm">
        <input v-model="form.followSymlinks" type="checkbox" />
        <span>{{ t.followSymlinksLabel }}</span>
      </label>
    </template>

    <!-- Virtual-host & outbound proxy for HTTP/HTTPS targets -->
    <div v-if="isTargetKindHttp" class="wg-field-grid" :class="{ 'wg-mt': form.scope === 'agent' }">
      <div class="wg-field">
        <label for="wg-upstream-host">{{ t.upstreamHostLabel }}</label>
        <input
          id="wg-upstream-host"
          v-model="form.upstreamHost"
          type="text"
          placeholder="app.internal.example"
        />
      </div>
      <div v-if="targetIsHttps" class="wg-field">
        <label for="wg-sni">{{ t.sniLabel }}</label>
        <input
          id="wg-sni"
          v-model="form.sni"
          type="text"
          placeholder="app.internal.example"
        />
      </div>
    </div>

    <div v-if="!isTargetKindStatic" class="wg-field wg-mt">
      <label for="wg-proxy">{{ t.proxyUrlLabel }}</label>
      <input
        id="wg-proxy"
        v-model="form.proxyUrl"
        type="text"
        placeholder="socks5://127.0.0.1:1080"
      />
    </div>

    <!-- ICE / STUN / Stream Limits -->
    <div class="wg-field-grid wg-mt">
      <div class="wg-field">
        <label for="wg-max-streams">{{ t.maxStreamsLabel }}</label>
        <input id="wg-max-streams" v-model="form.maxStreams" type="text" placeholder="512" />
      </div>
      <div class="wg-field">
        <label for="wg-stun-servers">{{ t.stunServersLabel }}</label>
        <input
          id="wg-stun-servers"
          v-model="form.stunServers"
          type="text"
          :placeholder="t.stunServersPlaceholder"
        />
      </div>
    </div>

    <label class="wg-check wg-mt-sm">
      <input v-model="form.iceMdns" type="checkbox" />
      <span>{{ t.iceMdnsLabel }}</span>
    </label>

    <!-- TURN Relay -->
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
          <input
            id="wg-turn-pass"
            v-model="form.turnPass"
            type="text"
            :placeholder="t.turnPassPlaceholder"
          />
          <button type="button" class="wg-btn-sub" @click="emit('fillRandom', 'turnPass')">
            {{ t.generateSecretBtn }}
          </button>
        </div>
      </div>
    </div>

    <!-- Logging -->
    <div class="wg-field-grid wg-mt">
      <div class="wg-field">
        <label for="wg-ag-log-level">{{ t.logLevelLabel }}</label>
        <select id="wg-ag-log-level" v-model="form.agentLogLevel">
          <option v-for="lv in t.logLevels" :key="lv.value" :value="lv.value">
            {{ lv.label }}
          </option>
        </select>
      </div>
      <div class="wg-field">
        <label for="wg-ag-log-format">{{ t.logFormatLabel }}</label>
        <select id="wg-ag-log-format" v-model="form.agentLogFormat">
          <option v-for="fmt in t.logFormats" :key="fmt.value" :value="fmt.value">
            {{ fmt.label }}
          </option>
        </select>
      </div>
    </div>

    <!-- Metrics / COI / Offline Share Link -->
    <label class="wg-check wg-mt">
      <input v-model="form.enableMetrics" type="checkbox" />
      <span>{{ t.enableMetricsLabel }}</span>
    </label>

    <label class="wg-check wg-mt-sm">
      <input v-model="form.crossOriginIsolated" type="checkbox" />
      <span>{{ t.crossOriginIsolatedLabel }}</span>
    </label>

    <label class="wg-check wg-mt-sm">
      <input v-model="form.includeShareLinkCmd" type="checkbox" />
      <span>{{ t.includeShareLinkLabel }}</span>
    </label>
  </section>
</template>
