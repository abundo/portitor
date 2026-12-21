<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// HelpToc: the Help page's table of contents: the book's parts, which fold
// (remembered by the browser), their numbered chapters, and the current
// chapter's sections, the one being read marked; while a search is typed,
// its results instead. Links emit open(slug, hash) for the page to follow;
// they are real links, so a middle click opens a tab.
import { computed, ref } from 'vue'
import { HELP, parts } from '@/docs'
import { search } from '@/utils/helpbook'
import { BASE } from '@/utils/base'

const props = defineProps({
  current: { type: String, default: '' },
  // The current chapter's headings (helpbook render), and the one read.
  headings: { type: Array, default: () => [] },
  active: { type: String, default: '' },
  query: { type: String, default: '' },
})
const emit = defineEmits(['open'])

const FOLD_KEY = 'help.folded'
const folded = ref(readFolded())
function readFolded() {
  try {
    return new Set(JSON.parse(localStorage.getItem(FOLD_KEY) ?? '[]'))
  } catch {
    return new Set()
  }
}
function toggle(label) {
  const s = new Set(folded.value)
  if (s.has(label)) s.delete(label)
  else s.add(label)
  folded.value = s
  try {
    localStorage.setItem(FOLD_KEY, JSON.stringify([...s]))
  } catch {
    // Not remembered.
  }
}
const isOpen = (part) =>
  !folded.value.has(part.label) || part.chapters.some((c) => c.slug === props.current)

const sections = computed(() => props.headings.filter((h) => h.depth === 2 || h.depth === 3))
const results = computed(() => search(props.query))

const href = (slug, hash = '') => `${BASE}${HELP}${slug}${hash ? '#' + hash : ''}`
function go(e, slug, hash = '') {
  if (e.ctrlKey || e.metaKey || e.shiftKey || e.button) return
  e.preventDefault()
  emit('open', slug, hash)
}
</script>

<template>
  <div v-if="query.trim()" class="text-sm">
    <div class="px-2 pb-2 text-xs text-muted">
      {{
        results.length
          ? `${results.length}${results.length === 50 ? '+' : ''} sections`
          : 'Nothing found'
      }}
    </div>
    <ul class="space-y-1">
      <li v-for="r in results" :key="r.slug + r.id">
        <a
          :href="href(r.slug, r.id)"
          class="block rounded px-2 py-1.5 hover:bg-elevated"
          @click="go($event, r.slug, r.id)"
        >
          <div class="text-xs text-muted">{{ r.chapter.number }} {{ r.chapter.title }}</div>
          <div class="font-medium">
            <span v-if="r.number && r.number !== String(r.chapter.number)" class="text-muted">{{
              r.number
            }}</span>
            {{ r.title }}
          </div>
          <!-- v-html: escaped by helpbook's snippet, the words marked -->
          <div class="help-snippet mt-0.5 text-xs text-muted" v-html="r.snippet" />
        </a>
      </li>
    </ul>
  </div>
  <nav v-else class="text-sm" aria-label="Contents">
    <div v-for="part in parts" :key="part.label" class="mb-2">
      <button
        type="button"
        class="flex w-full items-center gap-2 rounded px-2 py-1 text-left text-xs font-semibold tracking-wide text-muted uppercase hover:text-default"
        :aria-expanded="isOpen(part)"
        @click="toggle(part.label)"
      >
        <span class="w-6 shrink-0">{{ part.numeral }}</span>
        <span class="flex-1">{{ part.label }}</span>
        <UIcon
          :name="isOpen(part) ? 'i-lucide-chevron-down' : 'i-lucide-chevron-right'"
          class="size-3.5"
        />
      </button>
      <ul v-if="isOpen(part)">
        <li v-for="ch in part.chapters" :key="ch.slug">
          <a
            :href="href(ch.slug)"
            class="flex gap-2 rounded px-2 py-1 hover:bg-elevated"
            :class="ch.slug === current ? 'font-semibold text-primary' : ''"
            :data-active="ch.slug === current && !sections.some((s) => s.id === active) ? '' : null"
            @click="go($event, ch.slug)"
          >
            <span class="w-6 shrink-0 text-right text-muted tabular-nums">{{ ch.number }}</span>
            <span>{{ ch.title }}</span>
          </a>
          <ul
            v-if="ch.slug === current && sections.length"
            class="mb-1 ml-8 border-l border-default"
          >
            <li v-for="s in sections" :key="s.id">
              <a
                :href="href(ch.slug, s.id)"
                class="-ml-px flex gap-2 border-l-2 py-0.5 pr-2"
                :class="[
                  s.depth === 3 ? 'pl-7' : 'pl-3',
                  s.id === active
                    ? 'border-primary text-primary'
                    : 'border-transparent text-muted hover:text-default',
                ]"
                :data-active="s.id === active ? '' : null"
                @click="go($event, ch.slug, s.id)"
              >
                <span class="shrink-0 tabular-nums">{{ s.number }}</span>
                <span>{{ s.text }}</span>
              </a>
            </li>
          </ul>
        </li>
      </ul>
    </div>
  </nav>
</template>

<style scoped>
.help-snippet :deep(mark) {
  background: color-mix(in oklab, var(--ui-primary) 30%, transparent);
  color: inherit;
  border-radius: 0.15rem;
}
</style>
