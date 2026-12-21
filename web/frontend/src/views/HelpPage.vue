<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// The Help page: docs/*.md as a book (docs.js, utils/helpbook.js). The
// contents with the search on the left, the chapter in the middle, its
// sections ("On this page") on the right, each scrolling on its own; the
// chapters in order by Previous and Next (or the arrow keys); /help/book the
// whole book on one page, to read or print. A figure opens in FigureViewer.
import { computed, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { BOOK, chapters, parts } from '@/docs'
import { render, search } from '@/utils/helpbook'
import { BASE } from '@/utils/base'
import HelpToc from '@/components/HelpToc.vue'
import FigureViewer from '@/components/FigureViewer.vue'
import SearchInput from '@/components/SearchInput.vue'

const route = useRoute()
const router = useRouter()

const isBook = computed(() => route.params.doc === BOOK)
const current = computed(
  () => chapters.find((c) => c.slug === route.params.doc) ?? (isBook.value ? null : chapters[0]),
)
const doc = computed(() => (current.value ? render(current.value) : { html: '', headings: [] }))
const book = computed(() =>
  isBook.value ? chapters.map((c) => ({ chapter: c, html: render(c, true).html })) : [],
)
const index = computed(() => chapters.indexOf(current.value))
const prev = computed(() => (index.value > 0 ? chapters[index.value - 1] : null))
const next = computed(() =>
  index.value >= 0 && index.value < chapters.length - 1 ? chapters[index.value + 1] : null,
)
// The rail's sections: the chapter's numbered headings but its title.
const outline = computed(() => doc.value.headings.filter((h) => h.depth === 2 || h.depth === 3))

const query = ref('')
const tocOpen = ref(false)
const scroller = ref(null)
const article = ref(null)
const tocEl = ref(null)
const searchEl = ref(null)

const WIDE_KEY = 'help.wide'
const wide = ref(readWide())
function readWide() {
  try {
    return localStorage.getItem(WIDE_KEY) === 'true'
  } catch {
    return false
  }
}
function toggleWide() {
  wide.value = !wide.value
  try {
    localStorage.setItem(WIDE_KEY, String(wide.value))
  } catch {
    // Not remembered.
  }
}

// open follows a link to a chapter and section; to the one already shown
// the route doesn't change, so it scrolls there itself.
async function open(slug, hash = '') {
  tocOpen.value = false
  const to = `/help/${slug}${hash ? '#' + hash : ''}`
  if (router.resolve(to).fullPath === route.fullPath) scrollTo(hash)
  else await router.push(to)
}

function scrollTo(id) {
  const box = scroller.value
  if (!box) return
  const el = id && document.getElementById(id)
  if (!el || !box.contains(el)) {
    box.scrollTo(0, 0)
    return
  }
  const top = el.getBoundingClientRect().top - box.getBoundingClientRect().top + box.scrollTop
  box.scrollTo(0, Math.max(0, top - 12))
}

// The section being read: the last heading above the top of the view, or
// the last one when the end is reached.
const active = ref('')
let spyFrame = 0
function spy() {
  spyFrame = 0
  const box = scroller.value
  if (!box || !article.value || isBook.value) return
  const hs = article.value.querySelectorAll('h2[id], h3[id]')
  let id = ''
  if (hs.length && box.scrollTop + box.clientHeight >= box.scrollHeight - 2) {
    id = hs[hs.length - 1].id
  } else {
    const top = box.getBoundingClientRect().top + 80
    for (const h of hs) {
      if (h.getBoundingClientRect().top > top) break
      id = h.id
    }
  }
  active.value = id
}
function onScroll() {
  if (!spyFrame) spyFrame = requestAnimationFrame(spy)
}

// Scroll to the #section of the URL once the chapter is rendered, or to the
// top when there is none.
watch(
  () => [route.params.doc, route.hash],
  async () => {
    await nextTick()
    scrollTo(decodeURIComponent(route.hash.slice(1)))
    spy()
  },
  { immediate: true },
)

// The contents keep the entry being read in view.
watch([() => current.value?.slug, active], async () => {
  await nextTick()
  tocEl.value?.querySelector('[data-active]')?.scrollIntoView({ block: 'nearest' })
})

// The figure viewer, with the figure's version for the colour mode.
const figure = ref({ open: false, src: '', caption: '' })

function onClick(e) {
  const fig = e.target.closest('[data-figure]')
  if (fig) {
    const dark = document.documentElement.classList.contains('dark') && fig.dataset.figureDark
    figure.value = { open: true, src: dark || fig.dataset.figure, caption: fig.dataset.caption }
    return
  }
  const a = e.target.closest('a[data-help]')
  if (!a || e.ctrlKey || e.metaKey || e.shiftKey || e.button) return
  e.preventDefault()
  const { help, hash } = a.dataset
  // In the whole book a link stays on the page.
  if (isBook.value) scrollTo(hash ? `${help}--${hash}` : `${BOOK}-${help}`)
  else open(help, hash)
}

// Keys: the arrows turn the page, / goes to the search.
function onKey(e) {
  if (e.ctrlKey || e.metaKey || e.altKey || figure.value.open) return
  const t = e.target
  if (t.closest?.('input, textarea, select, [contenteditable], [role="dialog"]')) return
  if (e.key === '/') {
    e.preventDefault()
    if (window.matchMedia('(min-width: 1024px)').matches)
      searchEl.value?.querySelector('input')?.focus()
    else tocOpen.value = true
  } else if (e.key === 'ArrowLeft' && prev.value) open(prev.value.slug)
  else if (e.key === 'ArrowRight' && next.value) open(next.value.slug)
}
onMounted(() => window.addEventListener('keydown', onKey))
onBeforeUnmount(() => {
  window.removeEventListener('keydown', onKey)
  cancelAnimationFrame(spyFrame)
})

// Enter in the search opens the first result.
function firstResult() {
  const r = search(query.value, 1)[0]
  if (r) open(r.slug, r.id)
}

const print = () => window.print()
</script>

<template>
  <div class="flex h-full min-h-0">
    <!-- The contents -->
    <aside class="hidden w-72 shrink-0 flex-col border-r border-default lg:flex">
      <div ref="searchEl" class="border-b border-default p-3" @keydown.enter="firstResult">
        <SearchInput v-model="query" placeholder="Search the guide  ( / )" class="w-full!" />
      </div>
      <div ref="tocEl" class="min-h-0 flex-1 overflow-y-auto p-2">
        <HelpToc
          :current="current?.slug ?? ''"
          :headings="doc.headings"
          :active="active"
          :query="query"
          @open="open"
        />
      </div>
      <div class="border-t border-default p-2">
        <UButton
          :to="`/help/${BOOK}`"
          icon="i-lucide-book-open"
          label="The whole book"
          color="neutral"
          variant="ghost"
          size="sm"
          block
          class="justify-start"
          :active="isBook"
        />
      </div>
    </aside>

    <!-- The chapter -->
    <div ref="scroller" class="min-w-0 flex-1 overflow-y-auto" @scroll="onScroll">
      <div
        class="help-print mx-auto px-4 py-5 md:px-8"
        :class="wide ? 'max-w-none' : 'max-w-[52rem]'"
      >
        <div class="no-print mb-4 flex items-center gap-2 text-sm text-muted">
          <UButton
            class="lg:hidden"
            icon="i-lucide-list"
            label="Contents"
            color="neutral"
            variant="outline"
            size="sm"
            @click="tocOpen = true"
          />
          <div v-if="current" class="min-w-0 flex-1 truncate">
            Part {{ current.part.numeral }} · {{ current.part.label }}
            <span class="mx-1">›</span>
            <span class="text-default">{{ current.number }} {{ current.title }}</span>
          </div>
          <div v-else class="min-w-0 flex-1 truncate text-default">The whole book</div>
          <UButton
            icon="i-lucide-printer"
            color="neutral"
            variant="ghost"
            size="sm"
            :title="isBook ? 'Print the whole book' : 'Print this chapter'"
            :aria-label="isBook ? 'Print the whole book' : 'Print this chapter'"
            @click="print"
          />
          <UButton
            :icon="wide ? 'i-lucide-minimize-2' : 'i-lucide-maximize-2'"
            color="neutral"
            variant="ghost"
            size="sm"
            class="hidden md:inline-flex"
            :title="wide ? 'Narrow text, easier to read' : 'Use the whole width'"
            :aria-label="wide ? 'Narrow text' : 'Whole width'"
            @click="toggleWide"
          />
        </div>

        <!-- On this page, where there is no rail -->
        <details
          v-if="current && outline.length"
          class="no-print mb-5 rounded-md border border-default px-3 py-2 text-sm xl:hidden"
        >
          <summary class="cursor-pointer font-medium">On this page</summary>
          <ul class="mt-2 space-y-0.5">
            <li v-for="h in outline" :key="h.id" :class="h.depth === 3 ? 'pl-5' : ''">
              <a
                :href="`#${h.id}`"
                class="flex gap-2 text-muted hover:text-default"
                @click.prevent="open(current.slug, h.id)"
              >
                <span class="tabular-nums">{{ h.number }}</span>
                <span>{{ h.text }}</span>
              </a>
            </li>
          </ul>
        </details>

        <!-- v-html: our own docs, bundled at build time -->
        <article
          v-if="current"
          ref="article"
          class="help-doc"
          :class="{ 'help-wide': wide }"
          @click="onClick"
          v-html="doc.html"
        />

        <div
          v-else-if="isBook"
          ref="article"
          class="help-doc"
          :class="{ 'help-wide': wide }"
          @click="onClick"
        >
          <header class="book-title">
            <h1>Portitor</h1>
            <p class="text-muted">User guide</p>
          </header>
          <nav class="book-contents" aria-label="Contents">
            <h2>Contents</h2>
            <div v-for="part in parts" :key="part.label" class="mb-3">
              <div class="font-semibold">Part {{ part.numeral }} · {{ part.label }}</div>
              <ul class="book-toc-list">
                <li v-for="ch in part.chapters" :key="ch.slug">
                  <a :href="`#${BOOK}-${ch.slug}`" @click.prevent="scrollTo(`${BOOK}-${ch.slug}`)">
                    <span class="tabular-nums">{{ ch.number }}</span> {{ ch.title }}
                  </a>
                </li>
              </ul>
            </div>
          </nav>
          <!-- v-html: our own docs, bundled at build time -->
          <section
            v-for="b in book"
            :id="`${BOOK}-${b.chapter.slug}`"
            :key="b.chapter.slug"
            class="book-chapter"
            v-html="b.html"
          />
        </div>

        <div v-else class="text-muted">No documentation in this build.</div>

        <!-- Previous and next chapter -->
        <nav v-if="current" class="no-print mt-10 grid gap-3 sm:grid-cols-2" aria-label="Chapters">
          <a
            v-if="prev"
            :href="`${BASE}help/${prev.slug}`"
            class="rounded-md border border-default px-4 py-3 hover:border-primary"
            @click.prevent="open(prev.slug)"
          >
            <div class="text-xs text-muted">← Previous</div>
            <div class="font-medium">{{ prev.number }} {{ prev.title }}</div>
          </a>
          <span v-else />
          <a
            v-if="next"
            :href="`${BASE}help/${next.slug}`"
            class="rounded-md border border-default px-4 py-3 text-right hover:border-primary"
            @click.prevent="open(next.slug)"
          >
            <div class="text-xs text-muted">Next →</div>
            <div class="font-medium">{{ next.number }} {{ next.title }}</div>
          </a>
        </nav>
      </div>
    </div>

    <!-- On this page -->
    <aside
      v-if="current && outline.length"
      class="hidden w-60 shrink-0 overflow-y-auto border-l border-default p-4 xl:block"
    >
      <div class="mb-2 text-xs font-semibold tracking-wide text-muted uppercase">On this page</div>
      <ul class="space-y-0.5 border-l border-default text-sm">
        <li v-for="h in outline" :key="h.id">
          <a
            :href="`#${h.id}`"
            class="-ml-px flex gap-2 border-l-2 py-0.5 pr-1"
            :class="[
              h.depth === 3 ? 'pl-6' : 'pl-3',
              h.id === active
                ? 'border-primary text-primary'
                : 'border-transparent text-muted hover:text-default',
            ]"
            @click.prevent="open(current.slug, h.id)"
          >
            <span class="shrink-0 tabular-nums">{{ h.number }}</span>
            <span>{{ h.text }}</span>
          </a>
        </li>
      </ul>
    </aside>

    <USlideover v-model:open="tocOpen" side="left" title="Contents">
      <template #body>
        <div class="mb-3" @keydown.enter="firstResult">
          <SearchInput v-model="query" placeholder="Search the guide" class="w-full!" />
        </div>
        <HelpToc
          :current="current?.slug ?? ''"
          :headings="doc.headings"
          :active="active"
          :query="query"
          @open="open"
        />
        <UButton
          :to="`/help/${BOOK}`"
          icon="i-lucide-book-open"
          label="The whole book"
          color="neutral"
          variant="ghost"
          size="sm"
          class="mt-3"
          @click="tocOpen = false"
        />
      </template>
    </USlideover>

    <FigureViewer v-model:open="figure.open" :src="figure.src" :caption="figure.caption" />
  </div>
</template>

<!-- Not scoped: the docs' HTML is v-html, and the print rules reach the
     page's frame. -->
<style>
.help-doc {
  font-size: 1rem;
  line-height: 1.7;
  max-width: 72ch;
}
.help-doc.help-wide {
  max-width: none;
}
.help-doc h1 {
  font-size: 1.85rem;
  line-height: 1.25;
  font-weight: 650;
  margin-bottom: 1.25rem;
}
.help-doc h2 {
  font-size: 1.3rem;
  font-weight: 600;
  margin: 2.5rem 0 0.75rem;
  padding-bottom: 0.3rem;
  border-bottom: 1px solid var(--ui-border);
}
.help-doc h3 {
  font-size: 1.05rem;
  font-weight: 600;
  margin: 1.75rem 0 0.5rem;
}
.help-doc h4 {
  font-weight: 600;
  margin: 1.25rem 0 0.4rem;
}
.help-doc .doc-num {
  color: var(--ui-text-muted);
  font-weight: 500;
  margin-right: 0.4em;
  font-variant-numeric: tabular-nums;
}
.help-doc h1,
.help-doc h2,
.help-doc h3,
.help-doc h4 {
  scroll-margin-top: 0.75rem;
}
.help-doc p,
.help-doc ul,
.help-doc ol,
.help-doc pre,
.help-doc table,
.help-doc blockquote {
  margin-bottom: 1rem;
}
.help-doc ul {
  list-style: disc;
  padding-left: 1.5rem;
}
.help-doc ol {
  list-style: decimal;
  padding-left: 1.5rem;
}
.help-doc li {
  margin-bottom: 0.3rem;
}
.help-doc li > p {
  margin-bottom: 0.4rem;
}
.help-doc a {
  color: var(--ui-primary);
}
.help-doc a:hover {
  text-decoration: underline;
}
.help-doc code {
  font-family: var(--font-mono);
  font-size: 0.85em;
  padding: 0.1rem 0.3rem;
  border-radius: 0.25rem;
  background: var(--ui-bg-elevated);
}
.help-doc pre {
  overflow-x: auto;
  padding: 0.75rem 1rem;
  border-radius: 0.375rem;
  background: var(--ui-bg-elevated);
  font-size: 0.8rem;
  line-height: 1.5;
}
.help-doc pre code {
  padding: 0;
  background: none;
  font-size: inherit;
}
.help-doc table {
  display: block;
  overflow-x: auto;
  border-collapse: collapse;
  font-size: 0.875rem;
  line-height: 1.5;
}
.help-doc th,
.help-doc td {
  padding: 0.35rem 0.75rem;
  border: 1px solid var(--ui-border);
  text-align: left;
  vertical-align: top;
}
.help-doc th {
  background: var(--ui-bg-elevated);
  font-weight: 600;
}
.help-doc blockquote {
  border-left: 3px solid var(--ui-border-accented);
  padding-left: 1rem;
  color: var(--ui-text-muted);
}

/* Callouts: GitHub's > [!NOTE] and the like. */
.help-doc .doc-callout {
  --c: var(--ui-info);
  border-left: 4px solid var(--c);
  background: color-mix(in oklab, var(--c) 8%, transparent);
  border-radius: 0 0.375rem 0.375rem 0;
  padding: 0.6rem 1rem 0.1rem;
  margin-bottom: 1rem;
}
.help-doc .doc-callout-tip {
  --c: var(--ui-success);
}
.help-doc .doc-callout-important {
  --c: var(--ui-primary);
}
.help-doc .doc-callout-warning {
  --c: var(--ui-warning);
}
.help-doc .doc-callout-caution {
  --c: var(--ui-error);
}
.help-doc .doc-callout-title {
  color: var(--c);
  font-weight: 600;
  font-size: 0.875rem;
  margin-bottom: 0.25rem;
}

/* Figures: the light or the dark version by the colour mode. */
.help-doc .doc-figure {
  margin: 1.5rem 0;
}
.help-doc .doc-figure-open {
  position: relative;
  display: block;
  width: 100%;
  cursor: zoom-in;
  border: 1px solid var(--ui-border);
  border-radius: 0.375rem;
  overflow: hidden;
  background: var(--ui-bg-elevated);
}
.help-doc .doc-figure-open img {
  display: block;
  width: 100%;
  height: auto;
}
.help-doc .doc-figure-hint {
  position: absolute;
  right: 0.5rem;
  bottom: 0.5rem;
  padding: 0.15rem 0.5rem;
  border-radius: 0.25rem;
  font-size: 0.75rem;
  background: var(--ui-bg-inverted);
  color: var(--ui-text-inverted);
  opacity: 0;
  transition: opacity 0.15s;
}
.help-doc .doc-figure-open:hover .doc-figure-hint,
.help-doc .doc-figure-open:focus-visible .doc-figure-hint {
  opacity: 0.85;
}
.help-doc .doc-figure figcaption {
  margin-top: 0.5rem;
  font-size: 0.875rem;
  color: var(--ui-text-muted);
}
.help-doc .doc-fignum {
  font-weight: 600;
  color: var(--ui-text);
  margin-right: 0.35em;
}
.help-doc .doc-dark {
  display: none !important;
}
.dark .help-doc .doc-dark {
  display: block !important;
}
.dark .help-doc .doc-light {
  display: none !important;
}

/* The whole book. */
.help-doc .book-title {
  margin: 2rem 0 3rem;
}
.help-doc .book-title h1 {
  font-size: 2.5rem;
  margin-bottom: 0.25rem;
}
.help-doc .book-toc-list {
  list-style: none;
  padding-left: 1.5rem;
}
.help-doc .book-chapter {
  margin-top: 4rem;
}

/* Print: the chapter or the book alone, black on white, the light figures,
   each chapter of the book on a new page. Every box around .help-print
   gives up its height and scrolling, so nothing is cut at the screen's
   edge; what is beside it is left out. */
@media print {
  body:has(.help-print) *:has(.help-print) {
    display: block !important;
    height: auto !important;
    max-height: none !important;
    min-height: 0 !important;
    overflow: visible !important;
    position: static !important;
    border: 0 !important;
    padding: 0 !important;
    margin: 0 !important;
  }
  body:has(.help-print) *:has(.help-print) > :not(:has(.help-print)):not(.help-print),
  .help-print .no-print {
    display: none !important;
  }
  .help-print {
    max-width: none !important;
    padding: 0 !important;
  }
  .help-doc {
    max-width: none;
    font-size: 11pt;
    color: #000;
  }
  .help-doc * {
    color: #000 !important;
  }
  .help-doc a {
    text-decoration: underline;
  }
  .help-doc pre,
  .help-doc code,
  .help-doc th {
    background: #f3f3f3 !important;
  }
  .help-doc pre {
    white-space: pre-wrap;
  }
  .help-doc .doc-dark,
  .dark .help-doc .doc-dark {
    display: none !important;
  }
  .help-doc .doc-light,
  .dark .help-doc .doc-light {
    display: block !important;
  }
  .help-doc .doc-figure-hint {
    display: none;
  }
  .help-doc .doc-figure,
  .help-doc pre,
  .help-doc table,
  .help-doc .doc-callout {
    break-inside: avoid;
  }
  .help-doc h1,
  .help-doc h2,
  .help-doc h3 {
    break-after: avoid;
  }
  .help-doc .book-chapter,
  .help-doc .book-contents {
    break-before: page;
    margin-top: 0;
  }
}
</style>
