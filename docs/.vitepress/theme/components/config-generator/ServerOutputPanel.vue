<script setup lang="ts">
import { computed } from 'vue'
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

const serverSystemdRunCmd = computed(
  () =>
    `${props.bundle.server.checkCmd}\nsystemctl daemon-reload\nsystemctl enable --now p2p-signal`,
)

const reverseProxyTitle = computed(() =>
  props.bundle.meta.reverseProxyKind === 'nginx'
    ? props.t.blockReverseProxyNginx
    : props.t.blockReverseProxyCaddy,
)

const reverseProxyFilename = computed(() =>
  props.bundle.meta.reverseProxyKind === 'nginx' ? 'webrtc-gateway.conf' : 'Caddyfile',
)
</script>

<template>
  <div class="wg-tab-panel">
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

    <template v-if="bundle.meta.isLocal || form.serverRuntime === 'cli'">
      <CodeBlockCard
        v-if="!bundle.meta.isLocal && bundle.server.nodeSecretsYaml"
        :title="t.blockServerNodeSecretsCli"
        :code="bundle.server.nodeSecretsYaml"
        copy-key="srvNodeSecCli"
        :copied-key="copiedKey"
        :copy-label="t.copyBtn"
        :copied-label="t.copiedBtn"
        :download-label="t.downloadBtn"
        download-filename="node-secrets.yaml"
        @copy="(k, v) => emit('copy', k, v)"
        @download="(f, c) => emit('download', f, c)"
      />

      <CodeBlockCard
        :title="t.blockServerCli"
        :code="bundle.server.cli"
        copy-key="srvCli"
        :copied-key="copiedKey"
        :copy-label="t.copyBtn"
        :copied-label="t.copiedBtn"
        @copy="(k, v) => emit('copy', k, v)"
      />
    </template>

    <template v-else>
      <CodeBlockCard
        :title="t.blockServerYaml"
        :code="bundle.server.yaml"
        copy-key="srvYaml"
        :copied-key="copiedKey"
        :copy-label="t.copyBtn"
        :copied-label="t.copiedBtn"
        :download-label="t.downloadBtn"
        download-filename="server.yaml"
        @copy="(k, v) => emit('copy', k, v)"
        @download="(f, c) => emit('download', f, c)"
      />

      <template v-if="form.serverRuntime === 'docker'">
        <CodeBlockCard
          :title="t.blockServerCompose"
          :code="bundle.server.dockerCompose"
          copy-key="srvCompose"
          :copied-key="copiedKey"
          :copy-label="t.copyBtn"
          :copied-label="t.copiedBtn"
          :download-label="t.downloadBtn"
          download-filename="docker-compose.yml"
          @copy="(k, v) => emit('copy', k, v)"
          @download="(f, c) => emit('download', f, c)"
        />

        <CodeBlockCard
          v-if="bundle.meta.hasServerEnv"
          :title="t.blockServerEnv"
          :code="bundle.server.env"
          copy-key="srvEnv"
          :copied-key="copiedKey"
          :copy-label="t.copyBtn"
          :copied-label="t.copiedBtn"
          @copy="(k, v) => emit('copy', k, v)"
        />

        <CodeBlockCard
          v-if="bundle.server.nodeSecretsYaml"
          :title="t.blockServerNodeSecrets"
          :code="bundle.server.nodeSecretsYaml"
          copy-key="srvNodeSec"
          :copied-key="copiedKey"
          :copy-label="t.copyBtn"
          :copied-label="t.copiedBtn"
          :download-label="t.downloadBtn"
          download-filename="node-secrets.yaml"
          @copy="(k, v) => emit('copy', k, v)"
          @download="(f, c) => emit('download', f, c)"
        />

        <CodeBlockCard
          :title="t.blockServerStartDocker"
          :code="bundle.server.dockerStartCmd"
          copy-key="srvDockerRun"
          :copied-key="copiedKey"
          :copy-label="t.copyBtn"
          :copied-label="t.copiedBtn"
          @copy="(k, v) => emit('copy', k, v)"
        />
      </template>

      <template v-else>
        <CodeBlockCard
          :title="
            bundle.meta.signalAuthMode === 'node_secrets'
              ? t.blockServerNodeSecretsSystemd
              : t.blockServerSecretSetup
          "
          :code="bundle.server.secretSetup"
          copy-key="srvSec"
          :copied-key="copiedKey"
          :copy-label="t.copyBtn"
          :copied-label="t.copiedBtn"
          @copy="(k, v) => emit('copy', k, v)"
        />

        <CodeBlockCard
          :title="t.blockServerSystemd"
          :code="bundle.server.systemd"
          copy-key="srvSysd"
          :copied-key="copiedKey"
          :copy-label="t.copyBtn"
          :copied-label="t.copiedBtn"
          :download-label="t.downloadBtn"
          download-filename="p2p-signal.service"
          @copy="(k, v) => emit('copy', k, v)"
          @download="(f, c) => emit('download', f, c)"
        />

        <CodeBlockCard
          :title="t.blockServerStartSystemd"
          :code="serverSystemdRunCmd"
          copy-key="srvSysdRun"
          :copied-key="copiedKey"
          :copy-label="t.copyBtn"
          :copied-label="t.copiedBtn"
          @copy="(k, v) => emit('copy', k, v)"
        />
      </template>
    </template>

    <CodeBlockCard
      v-if="bundle.server.reverseProxyConfig"
      :title="reverseProxyTitle"
      :code="bundle.server.reverseProxyConfig"
      copy-key="rpCfg"
      :copied-key="copiedKey"
      :copy-label="t.copyBtn"
      :copied-label="t.copiedBtn"
      :download-label="t.downloadBtn"
      :download-filename="reverseProxyFilename"
      @copy="(k, v) => emit('copy', k, v)"
      @download="(f, c) => emit('download', f, c)"
    />
  </div>
</template>
