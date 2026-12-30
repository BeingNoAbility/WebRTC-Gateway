<script setup lang="ts">
import CodeBlockCard from './CodeBlockCard.vue'
import type { ConfigBundle, ConfigFormState, ConfigMessages } from './types'

const props = defineProps<{
  form: ConfigFormState
  t: ConfigMessages
  bundle: ConfigBundle
  copiedKey: string
}>()

const emit = defineEmits<{
  copy: [key: string, text: string]
  download: [filename: string, content: string]
}>()

function onMaskChange(event: Event) {
  props.form.maskTemplateSecrets = (event.target as HTMLInputElement).checked
}
</script>

<template>
  <div class="wg-tab-panel">
    <div class="wg-checklist">
      <label class="wg-check">
        <input
          type="checkbox"
          :checked="bundle.agentTemplate.masked"
          :disabled="bundle.meta.signalAuthMode === 'node_secrets'"
          @change="onMaskChange"
        />
        <span>{{ t.templateMaskLabel }}</span>
      </label>
      <p v-if="bundle.meta.signalAuthMode === 'node_secrets'" class="wg-cert-note">
        {{ t.templateMaskNodeSecretsLocked }}
      </p>
    </div>

    <CodeBlockCard
      :title="t.blockTemplateYaml"
      :code="bundle.agentTemplate.yaml"
      copy-key="tplYaml"
      :copied-key="copiedKey"
      :copy-label="t.copyBtn"
      :copied-label="t.copiedBtn"
      :download-label="t.downloadBtn"
      download-filename="agent.yaml"
      @copy="(k, v) => emit('copy', k, v)"
      @download="(f, c) => emit('download', f, c)"
    />

    <CodeBlockCard
      :title="t.blockTemplateEnv"
      :code="bundle.agentTemplate.env"
      copy-key="tplEnv"
      :copied-key="copiedKey"
      :copy-label="t.copyBtn"
      :copied-label="t.copiedBtn"
      @copy="(k, v) => emit('copy', k, v)"
    />

    <CodeBlockCard
      :title="t.blockTemplateCompose"
      :code="bundle.agentTemplate.dockerCompose"
      copy-key="tplCompose"
      :copied-key="copiedKey"
      :copy-label="t.copyBtn"
      :copied-label="t.copiedBtn"
      :download-label="t.downloadBtn"
      download-filename="docker-compose.yml"
      @copy="(k, v) => emit('copy', k, v)"
      @download="(f, c) => emit('download', f, c)"
    />

    <CodeBlockCard
      :title="t.blockTemplateCli"
      :code="bundle.agentTemplate.cli"
      copy-key="tplCli"
      :copied-key="copiedKey"
      :copy-label="t.copyBtn"
      :copied-label="t.copiedBtn"
      @copy="(k, v) => emit('copy', k, v)"
    />
  </div>
</template>
