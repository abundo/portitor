<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// RuleBand: a full-width row of RulesGrid: a group's heading (its name, the
// chevron that folds it, how many rules it holds), a comment, the heading
// of the automatic rules or of the leading section, or the empty message.
// Groups and comments are dragged by their grip (the grid's row dragger).
// Everything comes from the grid's context (RulesGrid's `ctx`).
import { computed, onMounted, ref } from 'vue'

const props = defineProps({ params: { type: Object, required: true } })
const ctx = computed(() => props.params.context)
const it = computed(() => props.params.data)
const r = computed(() => it.value.r)

const handle = ref(null)
onMounted(() => {
  if (handle.value && !ctx.value.readOnly) props.params.registerRowDragger(handle.value, 4)
})
</script>

<template>
  <div v-if="it.type === 'autohead'" class="rb cursor-pointer" @click="ctx.toggleAuto">
    <span class="rb-handle" />
    <button
      type="button"
      class="rb-handle cursor-pointer hover:text-highlighted"
      :title="ctx.autoOpen ? 'Collapse automatic rules' : 'Expand automatic rules'"
      :aria-expanded="ctx.autoOpen"
    >
      <UIcon
        name="i-lucide-chevron-down"
        class="size-4 transition-transform"
        :class="{ '-rotate-90': !ctx.autoOpen }"
      />
    </button>
    <span class="rb-auto-name">Automatic rules</span>
    <span class="rb-size">{{ ctx.autoCount }} rule{{ ctx.autoCount > 1 ? 's' : '' }}</span>
  </div>

  <div v-else-if="it.type === 'leading'" class="rb">
    <span class="rb-handle" />
    <span class="rb-handle" />
    <div class="rb-name">
      <input
        :readonly="ctx.readOnly"
        placeholder="Name this section"
        title="Rules above the first group; a name makes this a group"
        @change="ctx.nameLeading"
      />
    </div>
    <span class="rb-size">{{ ctx.leadingSize }} rule{{ ctx.leadingSize === 1 ? '' : 's' }}</span>
  </div>

  <div v-else-if="it.type === 'group'" class="rb">
    <span
      ref="handle"
      class="rb-handle rb-drag"
      :class="{ invisible: ctx.readOnly || ctx.filtering }"
      title="Drag to reorder (the heading only)"
    >
      <UIcon name="i-lucide-grip-vertical" class="pointer-events-none size-3.5" />
    </span>
    <button
      type="button"
      class="rb-handle cursor-pointer hover:text-highlighted disabled:cursor-default disabled:hover:text-muted"
      :title="
        ctx.filtering
          ? 'Groups stay open while searching or filtering'
          : ctx.isOpen(r)
            ? 'Collapse group'
            : 'Expand group'
      "
      :aria-expanded="ctx.isOpen(r)"
      :disabled="ctx.filtering"
      @click="ctx.toggleGroup(r)"
    >
      <UIcon
        name="i-lucide-chevron-down"
        class="size-4 transition-transform"
        :class="{ '-rotate-90': !ctx.isOpen(r) }"
      />
    </button>
    <div class="rb-name">
      <div
        v-if="ctx.isHit(r, 'description')"
        class="search-mirror"
        aria-hidden="true"
        v-html="ctx.highlight(r.description)"
      />
      <input
        :readonly="ctx.readOnly"
        :value="ctx.cellText(r, 'description', r.description)"
        data-col="group"
        placeholder="Group name"
        :title="r.description"
        @input="ctx.onDraft(r, 'description', $event)"
        @change="ctx.setText(r, 'description', $event)"
        @blur="ctx.endDraft"
        @keydown="ctx.onKeydown($event, it.key)"
      />
    </div>
    <span class="rb-size">{{ ctx.groupSummary(r) }}</span>
  </div>

  <div v-else-if="it.type === 'comment'" class="rb">
    <span
      ref="handle"
      class="rb-handle rb-drag"
      :class="{ invisible: ctx.readOnly || ctx.filtering }"
      title="Drag to reorder"
    >
      <UIcon name="i-lucide-grip-vertical" class="pointer-events-none size-3.5" />
    </span>
    <div class="rb-name">
      <div
        v-if="ctx.isHit(r, 'description')"
        class="search-mirror"
        aria-hidden="true"
        v-html="ctx.highlight(r.description)"
      />
      <input
        :readonly="ctx.readOnly"
        :value="ctx.cellText(r, 'description', r.description)"
        data-col="comment"
        placeholder="Comment"
        :title="r.description"
        @input="ctx.onDraft(r, 'description', $event)"
        @change="ctx.setText(r, 'description', $event)"
        @blur="ctx.endDraft"
        @keydown="ctx.onKeydown($event, it.key)"
      />
    </div>
  </div>

  <div v-else class="rb justify-center text-muted">{{ it.text }}</div>
</template>
