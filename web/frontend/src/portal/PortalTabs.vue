<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// The portal's tab row: Manager, a tab per firewall opened (its X or a middle
// click closes it), and + with the firewalls to open.
import { computed, nextTick, ref, watch } from 'vue'
import { useToast } from '@nuxt/ui/composables'
import { portal } from './api'
import { canOpen, closeTab, known, openTab, setKnown, showManager, tabs } from './tabs'

const toast = useToast()
const row = ref(null)

async function refresh(open) {
  if (!open) return
  try {
    setKnown(await portal.firewalls())
  } catch (e) {
    toast.add({ title: 'Could not list the firewalls', description: e.message, color: 'error' })
  }
}

const items = computed(() => {
  const list = known.value
    .filter((r) => !r.this_host)
    .map((r) => ({
      label: r.name,
      description: r.error || r.description || undefined,
      icon: r.kind === 'ha' ? 'i-lucide-shield-half' : 'i-lucide-shield',
      disabled: !canOpen(r),
      onSelect: () => openTab(r.name, r.path),
    }))
  return list.length ? list : [{ label: 'No firewalls to open', disabled: true }]
})

// The tab shown is scrolled into view when the row is wider than the screen.
watch(
  () => tabs.active,
  async () => {
    await nextTick()
    row.value?.querySelector('.active')?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
  },
)
</script>

<template>
  <nav
    class="flex h-9 shrink-0 items-end gap-1 border-b border-default bg-elevated px-2"
    aria-label="Firewalls opened"
  >
    <div ref="row" class="flex min-w-0 items-end gap-1 overflow-x-auto [scrollbar-width:none]">
      <div class="tab" :class="{ active: tabs.active === '' }">
        <button
          type="button"
          class="name"
          :aria-current="tabs.active === '' ? 'page' : undefined"
          @click="showManager"
        >
          <UIcon name="i-lucide-layout-grid" class="size-4" />
          Manager
        </button>
      </div>
      <div
        v-for="t in tabs.open"
        :key="t.name"
        class="tab"
        :class="{ active: tabs.active === t.name }"
        @mousedown.middle.prevent
        @auxclick.middle="closeTab(t.name)"
      >
        <button
          type="button"
          class="name"
          :aria-current="tabs.active === t.name ? 'page' : undefined"
          @click="tabs.active = t.name"
        >
          <UIcon name="i-lucide-shield" class="size-4" />
          {{ t.name }}
        </button>
        <UButton
          icon="i-lucide-x"
          size="xs"
          color="neutral"
          variant="ghost"
          :aria-label="`Close ${t.name}`"
          @click="closeTab(t.name)"
        />
      </div>
    </div>
    <UDropdownMenu
      :items="items"
      :filter="{ placeholder: 'Search' }"
      :content="{ align: 'start' }"
      :ui="{ content: 'min-w-56 max-w-sm' }"
      @update:open="refresh"
    >
      <UButton
        icon="i-lucide-plus"
        size="xs"
        color="neutral"
        variant="ghost"
        class="mb-1 shrink-0"
        title="Open a firewall"
        aria-label="Open a firewall"
      />
    </UDropdownMenu>
  </nav>
</template>

<style scoped>
.tab {
  display: inline-flex;
  flex-shrink: 0;
  align-items: center;
  height: 2rem;
  padding: 0 0.25rem;
  border: 1px solid transparent;
  border-bottom: none;
  border-radius: 0.375rem 0.375rem 0 0;
  font-size: 0.875rem;
  white-space: nowrap;
  color: var(--ui-text-muted);
}
.name {
  display: inline-flex;
  align-items: center;
  gap: 0.375rem;
  height: 100%;
  padding: 0 0.5rem;
  cursor: pointer;
}
.tab:hover {
  color: var(--ui-text);
}
/* The tab shown: the primary colour's line on top, tint and text. */
.tab.active {
  background: color-mix(in oklab, var(--ui-primary) 18%, var(--ui-bg));
  border-color: color-mix(in oklab, var(--ui-primary) 45%, var(--ui-bg));
  box-shadow: inset 0 3px 0 var(--ui-primary);
  color: var(--ui-primary);
}
</style>
