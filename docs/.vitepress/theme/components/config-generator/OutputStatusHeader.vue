<script setup lang="ts">
import type {
  ConfigBundle,
  ConfigFormState,
  ConfigIssue,
  ConfigMessages,
  OutputTab,
  ProfileKind,
} from './types'

const props = defineProps<{
  form: ConfigFormState
  t: ConfigMessages
  bundle: ConfigBundle
  activeTab: OutputTab
  copiedKey: string
  isMounted: boolean
  cryptoAvailable: boolean
  showSecretAutoBanner: boolean
  secretBannerText: string
  secretBannerActionLabel: string
  visibleErrorIssues: ConfigIssue[]
  warnIssues: ConfigIssue[]
  hasHiddenOpsErrors: boolean
  hasPortalDomainError: boolean
}>()

const emit = defineEmits<{
  setProfile: [profile: ProfileKind]
  regenerateAllSecrets: []
  'update:activeTab': [tab: OutputTab]
  copy: [key: string, text: string]
}>()

function issueMessage(code: string): string {
  if (props.form.scope === 'agent' && code === 'empty_signal_secret') {
    return props.t.agentEmptySignalSecretIssue
  }
  return props.t.issues[code as keyof typeof props.t.issues] || code
}
</script>

<template>
  <!-- Error banner with 1-click jump when hidden ops-only errors exist in simple view -->
  <div v-if="visibleErrorIssues.length > 0" class="wg-alert wg-alert-error" role="alert">
    <div v-for="err in visibleErrorIssues" :key="err.code" class="wg-alert-item">
      {{ issueMessage(err.code) }}
    </div>
    <div v-if="hasHiddenOpsErrors" class="wg-alert-actions">
      <button type="button" class="wg-btn-sub" @click="emit('setProfile', 'ops')">
        {{ t.switchToOpsToFixBtn }}
      </button>
    </div>
  </div>

  <div v-if="isMounted && !cryptoAvailable" class="wg-alert wg-alert-warn">
    <div class="wg-alert-item">{{ t.secretNoCryptoBanner }}</div>
  </div>
  <div v-else-if="showSecretAutoBanner" class="wg-secret-bar">
    <span>{{ secretBannerText }}</span>
    <button type="button" class="wg-btn-mini" @click="emit('regenerateAllSecrets')">
      {{ secretBannerActionLabel }}
    </button>
  </div>

  <div v-if="warnIssues.length > 0" class="wg-alert wg-alert-warn">
    <div v-for="w in warnIssues" :key="w.code" class="wg-alert-item">
      {{ issueMessage(w.code) }}
    </div>
  </div>

  <!-- Top Preview Bar: Signal Handoff Bar OR Visitor URL Preview Bar -->
  <div v-if="form.scope === 'signal'" class="wg-visitor-bar">
    <div class="wg-visitor-label">{{ t.signalEndpointBarLabel }}</div>
    <div class="wg-visitor-url-row">
      <code class="wg-visitor-url">{{ bundle.meta.signalUrl }}</code>
      <button
        type="button"
        class="wg-btn-mini"
        :disabled="hasPortalDomainError"
        @click="emit('copy', 'signalUrl', bundle.meta.signalUrl)"
      >
        {{ copiedKey === 'signalUrl' ? t.copiedBtn : t.copyBtn }}
      </button>
    </div>
    <div class="wg-handoff-row">
      <div class="wg-visitor-label">{{ t.handoffUrlLabel }}</div>
      <div class="wg-visitor-url-row">
        <code v-if="bundle.meta.agentHandoffUrl" class="wg-visitor-url wg-handoff-url">
          {{ bundle.meta.agentHandoffUrl }}
        </code>
        <span v-else class="wg-visitor-note">{{ t.handoffDisabledNote }}</span>
        <button
          type="button"
          class="wg-btn-mini"
          :disabled="!bundle.meta.agentHandoffUrl"
          @click="emit('copy', 'handoffUrl', bundle.meta.agentHandoffUrl)"
        >
          {{ copiedKey === 'handoffUrl' ? t.copiedBtn : t.copyHandoffBtn }}
        </button>
      </div>
    </div>
  </div>

  <div v-else class="wg-visitor-bar">
    <div class="wg-visitor-label">{{ t.visitorPreviewLabel }}</div>
    <div class="wg-visitor-url-row">
      <code class="wg-visitor-url">{{ bundle.meta.visitorUrl }}</code>
      <button
        type="button"
        class="wg-btn-mini"
        @click="emit('copy', 'visitorUrl', bundle.meta.visitorUrl)"
      >
        {{ copiedKey === 'visitorUrl' ? t.copiedBtn : t.copyBtn }}
      </button>
    </div>
    <div class="wg-visitor-note">
      {{ form.accessMode === 'password' ? t.visitorAuthPassword : t.visitorAuthPublic }}
    </div>
  </div>

  <!-- Output Tabs (2 tabs for `both` and `signal`; single direct panel for `agent`) -->
  <div v-if="form.scope === 'both'" class="wg-tabs" role="tablist">
    <button
      type="button"
      role="tab"
      :aria-selected="activeTab === 'server'"
      class="wg-tab"
      :class="{ active: activeTab === 'server' }"
      @click="emit('update:activeTab', 'server')"
    >
      {{ bundle.meta.isLocal ? t.tabServerLocal : t.tabServer }}
    </button>
    <button
      type="button"
      role="tab"
      :aria-selected="activeTab === 'agent'"
      class="wg-tab"
      :class="{ active: activeTab === 'agent' }"
      @click="emit('update:activeTab', 'agent')"
    >
      {{ bundle.meta.isLocal ? t.tabAgentLocal : t.tabAgent }}
    </button>
  </div>

  <div v-else-if="form.scope === 'signal'" class="wg-tabs" role="tablist">
    <button
      type="button"
      role="tab"
      :aria-selected="activeTab === 'server'"
      class="wg-tab"
      :class="{ active: activeTab === 'server' }"
      @click="emit('update:activeTab', 'server')"
    >
      {{ t.tabServer }}
    </button>
    <button
      type="button"
      role="tab"
      :aria-selected="activeTab === 'template'"
      class="wg-tab"
      :class="{ active: activeTab === 'template' }"
      @click="emit('update:activeTab', 'template')"
    >
      {{ t.tabAgentTemplate }}
    </button>
  </div>
</template>
