<script setup lang="ts">
import { computed } from 'vue'
import CodeBlockCard from './CodeBlockCard.vue'
import type { ConfigBundle, ConfigFormState, ConfigMessages, LocaleKind } from './types'

const props = defineProps<{
  form: ConfigFormState
  t: ConfigMessages
  bundle: ConfigBundle
  locale: LocaleKind
  copiedKey: string
}>()

const emit = defineEmits<{
  copy: [key: string, text: string]
  download: [filename: string, content: string]
}>()

const agentYamlFilename = computed(() =>
  !props.bundle.meta.isLocal && props.form.agentRuntime === 'systemd'
    ? `agent-${props.bundle.meta.nodeId}.yaml`
    : 'agent.yaml',
)

const agentYamlTitle = computed(() => {
  const open = props.locale === 'en' ? ' (' : '（'
  const close = props.locale === 'en' ? ')' : '）'
  const displayPath =
    props.form.agentRuntime === 'systemd'
      ? `/etc/webrtc-gateway/${agentYamlFilename.value}`
      : agentYamlFilename.value
  return `${props.t.blockAgentYaml}${open}${displayPath}${close}`
})

const agentSystemdUnitName = computed(() => `p2p-agent-${props.bundle.meta.nodeId}.service`)

const agentSystemdTitle = computed(() => {
  const open = props.locale === 'en' ? ' (' : '（'
  const close = props.locale === 'en' ? ')' : '）'
  return `${props.t.blockAgentSystemd}${open}/etc/systemd/system/${agentSystemdUnitName.value}${close}`
})

const agentSystemdRunCmd = computed(
  () =>
    `${props.bundle.agent.checkCmd}\nsystemctl daemon-reload\nsystemctl enable --now p2p-agent-${props.bundle.meta.nodeId}`,
)

const agentProxyBlockTitle = computed(() => {
  if (props.bundle.meta.agentReverseProxyKind === 'caddy') return props.t.blockAgentProxyCaddy
  if (props.bundle.meta.agentReverseProxyKind === 'apache') return props.t.blockAgentProxyApache
  return props.t.blockAgentProxyNginx
})

const agentProxyFilename = computed(() =>
  props.bundle.meta.agentReverseProxyKind === 'caddy'
    ? 'Caddyfile.p2p-agent'
    : 'p2p-agent-proxy.conf',
)
</script>

<template>
  <div class="wg-tab-panel">
    <template v-if="bundle.meta.isLocal || form.agentRuntime === 'cli'">
      <CodeBlockCard
        :title="t.blockAgentCli"
        :code="bundle.agent.cli"
        copy-key="agCli"
        :copied-key="copiedKey"
        :copy-label="t.copyBtn"
        :copied-label="t.copiedBtn"
        @copy="(k, v) => emit('copy', k, v)"
      />
    </template>

    <template v-else>
      <CodeBlockCard
        :title="agentYamlTitle"
        :code="bundle.agent.yaml"
        copy-key="agYaml"
        :copied-key="copiedKey"
        :copy-label="t.copyBtn"
        :copied-label="t.copiedBtn"
        :download-label="t.downloadBtn"
        :download-filename="agentYamlFilename"
        @copy="(k, v) => emit('copy', k, v)"
        @download="(f, c) => emit('download', f, c)"
      />

      <template v-if="form.agentRuntime === 'docker'">
        <CodeBlockCard
          :title="t.blockAgentCompose"
          :code="bundle.agent.dockerCompose"
          copy-key="agCompose"
          :copied-key="copiedKey"
          :copy-label="t.copyBtn"
          :copied-label="t.copiedBtn"
          :download-label="t.downloadBtn"
          download-filename="docker-compose.yml"
          @copy="(k, v) => emit('copy', k, v)"
          @download="(f, c) => emit('download', f, c)"
        />

        <CodeBlockCard
          v-if="bundle.meta.hasAgentEnv"
          :title="t.blockAgentEnv"
          :code="bundle.agent.env"
          copy-key="agEnv"
          :copied-key="copiedKey"
          :copy-label="t.copyBtn"
          :copied-label="t.copiedBtn"
          @copy="(k, v) => emit('copy', k, v)"
        />

        <CodeBlockCard
          :title="bundle.meta.hasAgentEnv ? t.blockAgentStartDocker : t.blockAgentStartDockerNoEnv"
          :code="bundle.agent.dockerStartCmd"
          copy-key="agDockerRun"
          :copied-key="copiedKey"
          :copy-label="t.copyBtn"
          :copied-label="t.copiedBtn"
          @copy="(k, v) => emit('copy', k, v)"
        />
      </template>

      <template v-else>
        <CodeBlockCard
          :title="t.blockAgentSecretSetup"
          :code="bundle.agent.secretSetup"
          copy-key="agSec"
          :copied-key="copiedKey"
          :copy-label="t.copyBtn"
          :copied-label="t.copiedBtn"
          @copy="(k, v) => emit('copy', k, v)"
        />

        <CodeBlockCard
          :title="agentSystemdTitle"
          :code="bundle.agent.systemd"
          copy-key="agSysd"
          :copied-key="copiedKey"
          :copy-label="t.copyBtn"
          :copied-label="t.copiedBtn"
          :download-label="t.downloadBtn"
          :download-filename="agentSystemdUnitName"
          @copy="(k, v) => emit('copy', k, v)"
          @download="(f, c) => emit('download', f, c)"
        />

        <CodeBlockCard
          :title="t.blockAgentStartSystemd"
          :code="agentSystemdRunCmd"
          copy-key="agSysdRun"
          :copied-key="copiedKey"
          :copy-label="t.copyBtn"
          :copied-label="t.copiedBtn"
          @copy="(k, v) => emit('copy', k, v)"
        />
      </template>
    </template>

    <CodeBlockCard
      v-if="bundle.agent.reverseProxyConfig"
      extra-class="wg-agent-proxy-card"
      :title="agentProxyBlockTitle"
      :code="bundle.agent.reverseProxyConfig"
      copy-key="agRpCfg"
      :copied-key="copiedKey"
      :copy-label="t.copyBtn"
      :copied-label="t.copiedBtn"
      :download-label="t.downloadBtn"
      :download-filename="agentProxyFilename"
      @copy="(k, v) => emit('copy', k, v)"
      @download="(f, c) => emit('download', f, c)"
    />

    <CodeBlockCard
      v-if="form.includeShareLinkCmd"
      :title="t.blockShareLink"
      :code="bundle.agent.shareLinkCmd"
      copy-key="shareCmd"
      :copied-key="copiedKey"
      :copy-label="t.copyBtn"
      :copied-label="t.copiedBtn"
      @copy="(k, v) => emit('copy', k, v)"
    />
  </div>
</template>
