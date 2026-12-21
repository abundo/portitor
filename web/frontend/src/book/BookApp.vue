<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// The online user guide's frame: the title, the release it documents, the
// other releases' guides (the site's versions.json, dev/book-publish.py),
// the PDF of the release, the source and the colour mode; under it the
// Help page.
import { computed, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { chapters } from '@/docs'
import { BASE } from '@/utils/base'

const REPO = 'https://github.com/abundo/portitor'
// The release (its tag), set by dev/book.sh; 'dev' in a local build.
const version = import.meta.env.VITE_BOOK_VERSION || 'dev'
const released = /^v\d/.test(version)
const pdf = released ? `${REPO}/releases/download/${version}/portitor-guide-${version}.pdf` : ''

// The site's folders: <root>/<folder>/, this one BASE.
const folder = BASE.replace(/\/$/, '').split('/').pop()
const root = BASE.replace(/[^/]+\/$/, '')
// versions: [{ folder, tag }], newest first, "latest" among them.
const versions = ref([])
onMounted(async () => {
  try {
    const r = await fetch(`${root}versions.json`, { cache: 'no-cache' })
    if (r.ok) versions.value = (await r.json()).versions ?? []
  } catch {
    // Not on the site (a local build): no other releases.
  }
})
const items = computed(() =>
  versions.value.map((v) => ({
    label: v.folder === 'latest' ? `Latest (${v.tag})` : `${v.folder} (${v.tag})`,
    value: v.folder,
  })),
)

// Another release's guide, at the same chapter.
const route = useRoute()
function pick(f) {
  if (!f || f === folder) return
  const doc = route.params.doc
  window.location.assign(`${root}${f}/${doc ? doc + '/' : ''}`)
}

// The tab's title follows the chapter.
watch(
  () => route.params.doc,
  (doc) => {
    const ch = chapters.find((c) => c.slug === doc)
    document.title = ch ? `${ch.title} · Portitor user guide` : 'Portitor user guide'
  },
  { immediate: true },
)
</script>

<template>
  <UApp>
    <div class="flex h-screen flex-col">
      <header
        class="no-print flex h-14 shrink-0 items-center gap-3 border-b border-default px-3 md:px-4"
      >
        <a :href="root + 'latest/'" class="flex items-center gap-2 font-semibold">
          <UIcon name="i-lucide-shield" class="size-6 text-primary" />
          <span>Portitor <span class="font-normal text-muted">user guide</span></span>
        </a>
        <USelect
          v-if="items.length"
          :model-value="folder"
          :items="items"
          size="sm"
          class="w-44"
          aria-label="Release"
          @update:model-value="pick"
        />
        <span v-else class="font-mono text-xs text-muted">{{ version }}</span>
        <div class="flex-1" />
        <UButton
          v-if="pdf"
          :to="pdf"
          icon="i-lucide-file-down"
          label="PDF"
          color="neutral"
          variant="ghost"
          size="sm"
          :title="`The guide of ${version} as a PDF`"
        />
        <UButton
          :to="REPO"
          target="_blank"
          icon="i-lucide-github"
          color="neutral"
          variant="ghost"
          aria-label="Source on GitHub"
          title="Source on GitHub"
        />
        <UColorModeButton />
      </header>
      <div class="min-h-0 flex-1">
        <router-view />
      </div>
    </div>
  </UApp>
</template>
