<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->
<script setup>
// An info button that shows the longer help text in a popover on hover (after a
// short delay) or on click, for touch screens.
// The text is plain: lines starting with "- " become a bulleted list, "1. "
// a numbered one, a blank line starts a new paragraph.
import { computed, ref } from 'vue'

const props = defineProps({
  text: { type: String, required: true },
  label: { type: String, default: 'More information' },
})

const open = ref(false)

const blocks = computed(() => {
  const out = []
  for (const raw of props.text.split('\n')) {
    const line = raw.trim()
    const bullet = line.match(/^- (.*)/)
    const num = line.match(/^\d+\. (.*)/)
    const kind = bullet ? 'ul' : num ? 'ol' : line ? 'p' : ''
    if (!kind) {
      out.push({ kind: '' })
      continue
    }
    const textOf = bullet ? bullet[1] : num ? num[1] : line
    const last = out[out.length - 1]
    if (last && last.kind === kind && kind !== 'p') last.items.push(textOf)
    else if (last && last.kind === 'p' && kind === 'p') last.items[0] += ' ' + textOf
    else out.push({ kind, items: [textOf] })
  }
  return out.filter((b) => b.kind)
})
</script>

<template>
  <UPopover
    v-model:open="open"
    mode="hover"
    :open-delay="700"
    :close-delay="150"
    :content="{ side: 'bottom', align: 'start' }"
  >
    <UButton
      size="xs"
      color="neutral"
      variant="ghost"
      icon="i-lucide-info"
      :aria-label="label"
      @click="open = true"
    />
    <template #content>
      <div class="max-w-md space-y-2 p-3 text-sm text-muted">
        <template v-for="(b, i) in blocks" :key="i">
          <p v-if="b.kind === 'p'">{{ b.items[0] }}</p>
          <ul v-else-if="b.kind === 'ul'" class="list-disc space-y-0.5 pl-5">
            <li v-for="(t, j) in b.items" :key="j">{{ t }}</li>
          </ul>
          <ol v-else class="list-decimal space-y-0.5 pl-5">
            <li v-for="(t, j) in b.items" :key="j">{{ t }}</li>
          </ol>
        </template>
      </div>
    </template>
  </UPopover>
</template>
