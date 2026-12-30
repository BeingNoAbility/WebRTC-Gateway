<script setup lang="ts">
import type { ConfigFormState, ConfigMessages } from './types'

defineProps<{
  form: ConfigFormState
  t: ConfigMessages
  isLocal: boolean
  agentSignalAuthMode: string
  isTargetKindHttp: boolean
  isTargetKindStatic: boolean
  targetIsHttps: boolean
  proxyBackendIsHttps: boolean
}>()

const emit = defineEmits<{
  signalSecretEdited: []
  fillRandom: [field: 'accessSecret']
}>()
</script>

<template>
  <!-- Agent-only Step 1: Existing Portal URL & Admission Secret -->
  <section v-if="form.scope === 'agent'" class="wg-card">
    <h3 class="wg-card-title">{{ t.agentConnectTitle }}</h3>

    <div class="wg-field">
      <label for="wg-agent-portal-url">{{ t.agentPortalUrlLabel }}</label>
      <input
        id="wg-agent-portal-url"
        v-model="form.agentPortalUrl"
        type="text"
        placeholder="https://portal.example.com"
      />
      <p class="wg-hint">{{ t.agentPortalUrlHint }}</p>
    </div>

    <div v-if="agentSignalAuthMode === 'secret'" class="wg-field wg-mt">
      <label for="wg-agent-signal-secret">{{ t.agentSignalSecretLabel }}</label>
      <input
        id="wg-agent-signal-secret"
        v-model="form.signalSecret"
        type="text"
        :placeholder="t.agentSignalSecretPlaceholder"
        @input="emit('signalSecretEdited')"
      />
      <p class="wg-hint">{{ t.agentSignalSecretHint }}</p>
    </div>
  </section>

  <!-- Both / Agent: Intranet Target & Access Control -->
  <section v-if="form.scope !== 'signal'" class="wg-card">
    <h3 class="wg-card-title">
      {{ form.scope === 'agent' ? t.agentTargetTitleOnly : t.agentTitle }}
    </h3>

    <div class="wg-field">
      <label for="wg-target-kind">{{ t.targetKindLabel }}</label>
      <select id="wg-target-kind" v-model="form.agentTargetKind">
        <option v-for="tk in t.targetKinds" :key="tk.value" :value="tk.value">
          {{ tk.label }}
        </option>
      </select>
    </div>

    <div v-if="isTargetKindHttp" class="wg-field wg-mt">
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

    <div v-else-if="form.agentTargetKind === 'reverse_proxy'" class="wg-proxy-box wg-mt">
      <div class="wg-field">
        <label>{{ t.proxySoftwareLabel }}</label>
        <div class="wg-segmented">
          <button
            v-for="sw in t.proxySoftwares"
            :key="sw.value"
            type="button"
            class="wg-seg-btn"
            :class="{ active: form.agentProxySoftware === sw.value }"
            :aria-pressed="form.agentProxySoftware === sw.value"
            @click="form.agentProxySoftware = sw.value"
          >
            {{ sw.label }}
          </button>
        </div>
      </div>

      <div class="wg-field-grid wg-mt">
        <div class="wg-field">
          <label for="wg-target-url">{{ t.proxyTargetUrlLabel }}</label>
          <input
            id="wg-target-url"
            v-model="form.targetUrl"
            type="text"
            placeholder="http://127.0.0.1:18080"
          />
        </div>
        <div class="wg-field">
          <label for="wg-proxy-backend-url">{{ t.proxyBackendUrlLabel }}</label>
          <input
            id="wg-proxy-backend-url"
            v-model="form.agentProxyBackendUrl"
            type="text"
            placeholder="http://127.0.0.1:8080"
          />
        </div>
      </div>

      <div class="wg-field-grid wg-mt">
        <div class="wg-field">
          <label for="wg-proxy-upstream-host">{{ t.upstreamHostLabel }}</label>
          <input
            id="wg-proxy-upstream-host"
            v-model="form.upstreamHost"
            type="text"
            placeholder="app.internal.example"
          />
        </div>
        <div class="wg-field">
          <label for="wg-proxy-strip-prefix">{{ t.proxyStripPrefixLabel }}</label>
          <input
            id="wg-proxy-strip-prefix"
            v-model="form.agentProxyStripPrefix"
            type="text"
            placeholder="/app"
          />
        </div>
        <div v-if="targetIsHttps" class="wg-field wg-col-span">
          <label for="wg-proxy-sni">{{ t.sniLabel }}</label>
          <input
            id="wg-proxy-sni"
            v-model="form.sni"
            type="text"
            placeholder="app.internal.example"
          />
        </div>
      </div>

      <label v-if="targetIsHttps" class="wg-check wg-mt-sm">
        <input v-model="form.agentProxyInsecureTarget" type="checkbox" />
        <span>{{ t.proxyInsecureTargetLabel }}</span>
      </label>
      <p v-if="targetIsHttps && form.agentProxyInsecureTarget" class="wg-hint">
        {{ t.selfSignedNote }}
      </p>

      <label v-if="proxyBackendIsHttps" class="wg-check wg-mt-sm">
        <input v-model="form.agentProxyBackendInsecure" type="checkbox" />
        <span>{{ t.proxyBackendInsecureLabel }}</span>
      </label>

      <label class="wg-check wg-mt-sm">
        <input v-model="form.agentProxyForceHttpsProto" type="checkbox" />
        <span>{{ t.proxyForceHttpsProtoLabel }}</span>
      </label>

      <label class="wg-check wg-mt-sm">
        <input v-model="form.agentProxyWebsocket" type="checkbox" />
        <span>{{ t.proxyWebsocketLabel }}</span>
      </label>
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

    <div v-else class="wg-mt">
      <div class="wg-field">
        <label for="wg-file-path">{{ t.filePathLabel }}</label>
        <input
          id="wg-file-path"
          v-model="form.filePath"
          type="text"
          placeholder="/srv/share/release.tar.gz"
        />
      </div>
      <label class="wg-check wg-mt-sm">
        <input v-model="form.fileInlineActive" type="checkbox" />
        <span>{{ t.fileInlineLabel }}</span>
      </label>
    </div>

    <div class="wg-field-grid wg-mt">
      <div class="wg-field">
        <label for="wg-node-id">{{ t.nodeIdLabel }}</label>
        <input id="wg-node-id" v-model="form.nodeId" type="text" placeholder="my-app" />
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
        <input
          id="wg-access-secret"
          v-model="form.accessSecret"
          type="text"
          :placeholder="t.accessSecretPlaceholder"
        />
        <button type="button" class="wg-btn-sub" @click="emit('fillRandom', 'accessSecret')">
          {{ t.generateSecretBtn }}
        </button>
      </div>
    </div>

    <!-- In `both` scope, runtime stays inside Step 4 card -->
    <div v-if="form.scope === 'both' && !isLocal" class="wg-field wg-mt">
      <label>{{ t.agentRuntimeLabel }}</label>
      <div class="wg-segmented">
        <button
          v-for="rt in t.runtimes"
          :key="rt.value"
          type="button"
          class="wg-seg-btn"
          :class="{ active: form.agentRuntime === rt.value }"
          :aria-pressed="form.agentRuntime === rt.value"
          @click="form.agentRuntime = rt.value"
        >
          {{ rt.label }}
        </button>
      </div>
      <label
        v-if="form.agentRuntime === 'docker' && !isTargetKindStatic"
        class="wg-check wg-mt-sm"
      >
        <input v-model="form.dockerDesktopHost" type="checkbox" />
        <span>{{ t.dockerDesktopLabel }}</span>
      </label>
    </div>
  </section>

  <!-- Agent-only Step 3: Runtime card (keeps pure agent simple view to 3 clean cards) -->
  <section v-if="form.scope === 'agent'" class="wg-card">
    <h3 class="wg-card-title">{{ t.agentRuntimeTitleOnly }}</h3>
    <div class="wg-field">
      <label>{{ t.agentRuntimeLabel }}</label>
      <div class="wg-segmented">
        <button
          v-for="rt in t.runtimes"
          :key="rt.value"
          type="button"
          class="wg-seg-btn"
          :class="{ active: form.agentRuntime === rt.value }"
          :aria-pressed="form.agentRuntime === rt.value"
          @click="form.agentRuntime = rt.value"
        >
          {{ rt.label }}
        </button>
      </div>
      <label
        v-if="form.agentRuntime === 'docker' && !isTargetKindStatic"
        class="wg-check wg-mt-sm"
      >
        <input v-model="form.dockerDesktopHost" type="checkbox" />
        <span>{{ t.dockerDesktopLabel }}</span>
      </label>
    </div>
  </section>
</template>
