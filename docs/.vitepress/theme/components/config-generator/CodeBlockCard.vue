<script setup lang="ts">
defineProps<{
  title: string
  code: string
  copyKey: string
  copiedKey: string
  copyLabel: string
  copiedLabel: string
  downloadLabel?: string
  downloadFilename?: string
  extraClass?: string
}>()

const emit = defineEmits<{
  copy: [key: string, text: string]
  download: [filename: string, content: string]
}>()
</script>

<template>
  <div class="wg-code-card" :class="extraClass">
    <div class="wg-code-head">
      <span>{{ title }}</span>
      <div class="wg-code-actions">
        <button
          type="button"
          class="wg-btn-mini"
          @click="emit('copy', copyKey, code)"
        >
          {{ copiedKey === copyKey ? copiedLabel : copyLabel }}
        </button>
        <button
          v-if="downloadFilename && downloadLabel"
          type="button"
          class="wg-btn-mini"
          @click="emit('download', downloadFilename, code)"
        >
          {{ downloadLabel }}
        </button>
      </div>
    </div>
    <pre><code>{{ code }}</code></pre>
  </div>
</template>
