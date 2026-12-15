<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// The portal's first page: a card per firewall and firewall cluster, as they
// answer now. A click opens its GUI from the menu (/fw/<name>/); adding, editing
// and deleting them is Admin → Firewalls.
import { computed, ref } from 'vue'
import { useToast } from '@nuxt/ui/composables'
import AutoRefreshButton from '@/components/AutoRefreshButton.vue'
import SearchInput from '@/components/SearchInput.vue'
import { useAutoRefresh } from '@/composables/useAutoRefresh'
import { portal } from './api'
import { openTab } from './tabs'

const toast = useToast()
const rows = ref([])
const loading = ref(false)
const loaded = ref(false)
const search = ref('')

async function load() {
  loading.value = true
  try {
    rows.value = await portal.firewalls()
    loaded.value = true
  } catch (e) {
    toast.add({ title: 'Could not list the firewalls', description: e.message, color: 'error' })
  } finally {
    loading.value = false
  }
}
const auto = useAutoRefresh(load, { seconds: 10 })

const shown = computed(() => {
  const words = search.value.toLowerCase().split(/\s+/).filter(Boolean)
  return rows.value.filter((r) => {
    const text = `${r.name} ${r.description ?? ''} ${r.version ?? ''}`.toLowerCase()
    return words.every((w) => text.includes(w))
  })
})

// health: ok, warn or error, with a short text.
function health(r) {
  if (r.kind === 'ha') {
    if (!r.hosts?.length) return { level: 'warn', text: 'No firewalls added yet' }
    if (r.error) return { level: 'error', text: r.error }
    if (r.hosts.length < 2) return { level: 'warn', text: `Only the ${r.hosts[0].role}` }
    if (!r.connected) return { level: 'error', text: 'Not clustered' }
    return { level: 'ok', text: `Active: ${r.active}` }
  }
  if (r.error) return { level: 'error', text: r.error }
  return { level: 'ok', text: 'Online' }
}
const dot = { ok: 'bg-success', warn: 'bg-warning', error: 'bg-error' }

function hostLevel(h) {
  return h.error ? 'error' : 'ok'
}

function open(r) {
  if (r.kind === 'ha' && !r.hosts?.length) return
  if (r.error && r.kind !== 'ha') return
  openTab(r.name, r.path)
}
</script>

<template>
  <div class="card">
    <div class="mb-4 flex flex-wrap items-start justify-between gap-3">
      <div>
        <div class="text-lg font-semibold">Firewalls</div>
        <p class="max-w-3xl text-sm text-muted">
          Click a firewall to open its GUI. Add, change and delete them under Admin → Firewalls.
        </p>
      </div>
      <div class="flex items-center gap-2">
        <SearchInput v-model="search" />
        <AutoRefreshButton :auto="auto" :loading="loading" />
      </div>
    </div>

    <div v-if="loaded && !rows.length" class="py-12 text-center text-muted">
      <UIcon name="i-lucide-shield-off" class="mb-2 size-10" />
      <p>No firewalls yet.</p>
      <UButton class="mt-3" icon="i-lucide-plus" to="/admin/firewalls">Add one</UButton>
    </div>

    <div class="grid gap-4 [grid-template-columns:repeat(auto-fill,minmax(16rem,1fr))]">
      <button
        v-for="r in shown"
        :key="r.name"
        type="button"
        class="fw-card group"
        :title="`Open ${r.name}'s GUI`"
        @click="open(r)"
      >
        <div class="flex items-start gap-3">
          <div
            class="flex size-10 shrink-0 items-center justify-center rounded-lg bg-primary/10 text-primary"
          >
            <UIcon
              :name="r.kind === 'ha' ? 'i-lucide-shield-half' : 'i-lucide-shield'"
              class="size-6"
            />
          </div>
          <div class="min-w-0 flex-1 text-left">
            <div class="truncate text-base font-semibold">{{ r.name }}</div>
            <div class="text-xs text-muted">
              {{ r.kind === 'ha' ? 'Firewall cluster' : 'Firewall' }}
              <template v-if="r.version"> · {{ r.version }}</template>
              <template v-if="r.this_host"> · this host</template>
            </div>
            <div v-if="r.behind && !r.error" class="text-xs text-warning">
              Older than {{ r.behind }}: update it under Updates
            </div>
          </div>
          <UIcon
            name="i-lucide-panel-top-open"
            class="size-5 text-muted opacity-0 transition group-hover:opacity-100"
          />
        </div>
        <p v-if="r.description" class="mt-2 line-clamp-2 text-left text-sm text-muted">
          {{ r.description }}
        </p>
        <div class="mt-auto pt-3">
          <div v-if="r.kind === 'ha' && r.hosts?.length" class="mb-2 flex flex-wrap gap-1.5">
            <UBadge
              v-for="h in r.hosts"
              :key="h.role"
              color="neutral"
              variant="subtle"
              size="sm"
              :title="h.error || h.url"
            >
              <span class="mr-1 inline-block size-2 rounded-full" :class="dot[hostLevel(h)]" />
              {{ h.role }}
            </UBadge>
          </div>
          <div class="flex items-center gap-2 text-left text-sm">
            <span
              class="inline-block size-2.5 shrink-0 rounded-full"
              :class="dot[health(r).level]"
            />
            <span
              class="truncate"
              :class="{ 'text-error': health(r).level === 'error' }"
              :title="health(r).text"
              >{{ health(r).text }}</span
            >
          </div>
        </div>
      </button>
    </div>
  </div>
</template>

<style scoped>
.fw-card {
  display: flex;
  flex-direction: column;
  min-height: 9rem;
  padding: 1rem;
  border: 1px solid var(--ui-border);
  border-radius: 0.75rem;
  background: var(--ui-bg-elevated);
  cursor: pointer;
  transition:
    border-color 0.15s,
    box-shadow 0.15s,
    transform 0.15s;
}
.fw-card:hover {
  border-color: var(--ui-primary);
  box-shadow: 0 4px 14px rgb(0 0 0 / 0.08);
  transform: translateY(-1px);
}
.fw-card:focus-visible {
  outline: 2px solid var(--ui-primary);
  outline-offset: 2px;
}
</style>
