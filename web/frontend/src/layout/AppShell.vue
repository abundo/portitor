<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// AppShell: the frame of a Portitor GUI, the firewall's (AppLayout) and the
// portal's own pages (portal/PortalLayout): the top bar with the menu button, the logo
// and the version, then the `topbar` slot; the menu (`menu` slot) as a
// sidebar on a wide screen, which the button hides and shows and the browser
// remembers, or a slideover on a narrow one; the page (default slot) and the
// `bottom` slot under both. It knows no store, so both GUIs share it.
import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'

// build is /api/version's answer (version, commit, date), or null.
const props = defineProps({
  build: { type: Object, default: null },
  home: { type: String, default: '/' },
  title: { type: String, default: 'Portitor' },
  // fill: the height of its parent, not the screen's.
  fill: { type: Boolean, default: false },
  // flush: the page without padding (a page that fills it).
  flush: { type: Boolean, default: false },
  // stateKey: where the browser remembers the menu, shown or hidden and its
  // width: the portal's and the firewalls' GUIs share an origin.
  stateKey: { type: String, default: 'menu' },
})

// goreleaser stamps the tag without its v (1.2.3), the Makefile `git describe`.
const version = computed(() => {
  const v = props.build?.version
  if (!v) return ''
  return /^\d/.test(v) ? `v${v}` : v
})

const mobileMenu = ref(false)
const MENU_KEY = `${props.stateKey}.open`
const wide = window.matchMedia('(min-width: 1024px)')
const sidebar = ref(readSidebar())

function readSidebar() {
  try {
    return localStorage.getItem(MENU_KEY) !== 'false'
  } catch {
    return true
  }
}

function toggleMenu() {
  if (!wide.matches) {
    mobileMenu.value = !mobileMenu.value
    return
  }
  sidebar.value = !sidebar.value
  try {
    localStorage.setItem(MENU_KEY, String(sidebar.value))
  } catch {
    // Not remembered; the toggle works without it.
  }
}

// The sidebar's width, dragged by its right edge (a double-click resets it),
// remembered by the browser. Pointer capture keeps the drag over an iframe.
const WIDTH_KEY = `${props.stateKey}.width`
const MIN_WIDTH = 160
const MAX_WIDTH = 480
const DEFAULT_WIDTH = 240
const clampWidth = (w) => Math.min(MAX_WIDTH, Math.max(MIN_WIDTH, Math.round(w)))
const width = ref(readWidth())
const dragging = ref(false)

function readWidth() {
  try {
    const w = Number(localStorage.getItem(WIDTH_KEY))
    return w ? clampWidth(w) : DEFAULT_WIDTH
  } catch {
    return DEFAULT_WIDTH
  }
}

function saveWidth() {
  try {
    localStorage.setItem(WIDTH_KEY, String(width.value))
  } catch {
    // Not remembered; the width holds until a reload.
  }
}

function startResize(e) {
  e.preventDefault()
  const startX = e.clientX
  const startW = width.value
  const el = e.currentTarget
  el.setPointerCapture(e.pointerId)
  dragging.value = true
  const move = (ev) => (width.value = clampWidth(startW + ev.clientX - startX))
  const up = () => {
    el.removeEventListener('pointermove', move)
    el.removeEventListener('pointerup', up)
    el.removeEventListener('pointercancel', up)
    dragging.value = false
    saveWidth()
  }
  el.addEventListener('pointermove', move)
  el.addEventListener('pointerup', up)
  el.addEventListener('pointercancel', up)
}

function resetWidth() {
  width.value = DEFAULT_WIDTH
  saveWidth()
}

const route = useRoute()
watch(
  () => route.path,
  () => (mobileMenu.value = false),
)
// closeMenu closes the slideover, for a menu item that is no route.
defineExpose({ closeMenu: () => (mobileMenu.value = false) })
</script>

<template>
  <div class="flex flex-col overflow-hidden" :class="fill ? 'h-full' : 'h-screen'">
    <header class="flex h-14 shrink-0 items-center gap-3 border-b border-default px-3 md:px-4">
      <UTooltip text="Show or hide the menu">
        <UButton
          icon="i-lucide-menu"
          color="neutral"
          variant="ghost"
          aria-label="Menu"
          @click="toggleMenu"
        />
      </UTooltip>
      <RouterLink :to="home" class="flex items-center gap-2 font-semibold">
        <UIcon name="i-lucide-shield" class="size-6 text-primary" />
        <span class="hidden sm:inline">{{ title }}</span>
      </RouterLink>
      <UTooltip
        v-if="version"
        :text="`commit ${(build.commit ?? '').slice(0, 12)}, ${build.date ?? ''}`"
      >
        <span class="hidden font-mono text-xs text-muted sm:inline">{{ version }}</span>
      </UTooltip>
      <slot name="topbar" />
    </header>
    <div class="flex min-h-0 flex-1">
      <aside
        v-if="sidebar"
        class="relative hidden shrink-0 border-r border-default lg:block"
        :style="{ width: `${width}px` }"
      >
        <div class="h-full overflow-y-auto p-3">
          <slot name="menu" />
        </div>
        <div
          class="absolute inset-y-0 -right-1 z-10 w-2 cursor-col-resize hover:bg-primary/30"
          :class="{ 'bg-primary/30': dragging }"
          role="separator"
          aria-orientation="vertical"
          aria-label="Resize the menu"
          title="Drag to resize the menu; double-click to reset"
          @pointerdown="startResize"
          @dblclick="resetWidth"
        />
      </aside>
      <main
        class="relative min-w-0 flex-1"
        :class="flush ? 'overflow-hidden' : 'overflow-auto p-4 md:p-6'"
      >
        <slot />
      </main>
    </div>
    <slot name="bottom" />
  </div>
  <USlideover v-model:open="mobileMenu" side="left" title="Menu">
    <template #body>
      <slot name="menu" />
    </template>
  </USlideover>
</template>
