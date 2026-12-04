<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<!-- Notifications → Events: one firewall's events from its journal, newest
     first, filtered by severity, kind, virtual firewall, time and text;
     older ones a page at a time. -->
<script setup>
import { computed, onMounted, reactive, ref, watch } from 'vue'
import AutoRefreshButton from '@/components/AutoRefreshButton.vue'
import SearchInput from '@/components/SearchInput.vue'
import { api } from '@/api'
import { errMsg } from '@/api/http'
import { useAutoRefresh } from '@/composables/useAutoRefresh'
import { severityColor } from '@/stores/alarms'
import { useInstanceStore } from '@/stores/instances'
import { datetime } from '@/utils/time'

const PAGE = 200
const instStore = useInstanceStore()

const f = reactive({
  firewall_id: null,
  severity: 'info',
  kind: [],
  instance: 'all',
  since: '',
  until: '',
  q: '',
})
const events = ref([])
const more = ref(false)
const loading = ref(false)
const error = ref(null)
const kinds = ref([])

const kindItems = computed(() =>
  kinds.value.map((k) => ({ label: k.name, value: k.name, description: k.description })),
)
const severityItems = ['info', 'warning', 'error', 'critical'].map((s) => ({
  label: s === 'info' ? 'Every severity' : `${s} and worse`,
  value: s,
}))
// host is the firewall's own events (instance ""), all every one.
const vfItems = computed(() => [
  { label: 'All', value: 'all' },
  { label: 'The firewall itself', value: 'host' },
  ...instStore.list.filter((v) => !v.is_default).map((v) => ({ label: v.name, value: v.name })),
])

function params(extra) {
  const p = { limit: PAGE, ...extra }
  if (f.firewall_id) p.firewall_id = f.firewall_id
  if (f.severity !== 'info') p.severity = f.severity
  if (f.kind.length) p.kind = f.kind
  if (f.instance !== 'all') p.instance = [f.instance === 'host' ? '' : f.instance]
  if (f.since) p.since = new Date(f.since).toISOString()
  if (f.until) p.until = new Date(f.until).toISOString()
  if (f.q.trim()) p.q = f.q.trim()
  return p
}

// load reads the newest page again.
async function load() {
  loading.value = true
  try {
    const r = await api.events(params())
    events.value = r.events ?? []
    more.value = events.value.length === PAGE
    error.value = null
  } catch (err) {
    error.value = errMsg(err)
  }
  loading.value = false
}

// newer adds what came since the newest shown (the auto refresh).
async function newer() {
  if (!events.value.length || f.until) return load()
  try {
    const r = await api.events(params({ after: events.value[0].id }))
    const add = (r.events ?? []).reverse()
    if (add.length) events.value = [...add, ...events.value]
    error.value = null
  } catch (err) {
    error.value = errMsg(err)
  }
}

async function older() {
  if (!events.value.length) return
  loading.value = true
  try {
    const r = await api.events(params({ before: events.value.at(-1).id }))
    const add = r.events ?? []
    events.value = [...events.value, ...add]
    more.value = add.length === PAGE
  } catch (err) {
    error.value = errMsg(err)
  }
  loading.value = false
}

const auto = useAutoRefresh(newer, { seconds: 10 })
let typing = null
watch(
  () => [f.firewall_id, f.severity, f.kind, f.instance, f.since, f.until],
  () => load(),
  { deep: true },
)
watch(
  () => f.q,
  () => {
    clearTimeout(typing)
    typing = setTimeout(load, 400)
  },
)
onMounted(async () => {
  try {
    kinds.value = (await api.eventKinds()).kinds ?? []
  } catch {
    // The kinds are only the filter's choices.
  }
})

const actionText = { raise: 'raised', clear: 'gone', ack: 'acknowledged' }
const columns = [
  { accessorKey: 'time', header: 'Time' },
  { accessorKey: 'severity', header: 'Severity' },
  { accessorKey: 'kind', header: 'Kind' },
  { accessorKey: 'action', header: 'Alarm' },
  { accessorKey: 'instance', header: 'VF' },
  { accessorKey: 'message', header: 'Message' },
]
const expanded = ref({})
</script>

<template>
  <div class="card">
    <div class="mb-4 flex flex-wrap items-start justify-between gap-3">
      <div>
        <div class="text-lg font-semibold">Events</div>
        <p class="max-w-3xl text-sm text-muted">
          What happened on the firewall, from its journal: alarms raised, gone and acknowledged, and
          events that need no answer. The same entries go to the syslog servers.
        </p>
      </div>
      <AutoRefreshButton :auto="auto" :loading="loading" />
    </div>
    <UAlert v-if="error" class="mb-2" color="error" variant="subtle" :title="error" />
    <div class="mb-2 flex flex-wrap items-center gap-2">
      <USelect
        v-if="instStore.firewalls.length > 1"
        :model-value="f.firewall_id ?? instStore.firewalls[0]?.id"
        :items="instStore.firewallItems"
        class="w-40"
        title="The firewall whose events show"
        @update:model-value="(v) => (f.firewall_id = v)"
      />
      <USelect v-model="f.severity" :items="severityItems" class="w-44" />
      <USelectMenu
        v-model="f.kind"
        :items="kindItems"
        value-key="value"
        multiple
        placeholder="Every kind"
        class="w-56"
      />
      <USelect v-model="f.instance" :items="vfItems" class="w-44" title="Virtual firewall" />
      <UInput v-model="f.since" type="datetime-local" class="w-52" title="From" />
      <UInput v-model="f.until" type="datetime-local" class="w-52" title="Until" />
      <SearchInput v-model="f.q" placeholder="Search the messages" />
    </div>
    <UTable
      v-model:expanded="expanded"
      :data="events"
      :columns="columns"
      :loading="loading && !events.length"
    >
      <template #time-cell="{ row }">
        <span class="whitespace-nowrap">{{ datetime(row.original.time) }}</span>
      </template>
      <template #severity-cell="{ row }">
        <UBadge
          :color="severityColor(row.original.severity)"
          variant="subtle"
          :label="row.original.severity"
        />
      </template>
      <template #action-cell="{ row }">{{ actionText[row.original.action] ?? '' }}</template>
      <template #instance-cell="{ row }">{{ row.original.instance || '—' }}</template>
      <template #message-cell="{ row }">
        <div class="flex items-start gap-1">
          <UButton
            v-if="row.original.details || row.original.key || row.original.user"
            size="xs"
            variant="ghost"
            color="neutral"
            :icon="row.getIsExpanded() ? 'i-lucide-chevron-down' : 'i-lucide-chevron-right'"
            aria-label="Details"
            @click="row.toggleExpanded()"
          />
          <span :title="row.original.message">{{ row.original.message }}</span>
        </div>
      </template>
      <template #expanded="{ row }">
        <dl class="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
          <template v-if="row.original.key"
            ><dt class="text-muted">About</dt>
            <dd>{{ row.original.key }}</dd></template
          >
          <template v-if="row.original.user"
            ><dt class="text-muted">User</dt>
            <dd>{{ row.original.user }}</dd></template
          >
          <template v-for="(v, k) in row.original.details ?? {}" :key="k">
            <dt class="text-muted">{{ k }}</dt>
            <dd>
              <pre class="whitespace-pre-wrap font-mono text-xs">{{ v }}</pre>
            </dd>
          </template>
        </dl>
      </template>
      <template #empty>
        <span class="text-muted">No events match.</span>
      </template>
    </UTable>
    <div v-if="more" class="mt-2">
      <UButton
        variant="outline"
        icon="i-lucide-chevrons-down"
        label="Older events"
        :loading="loading"
        @click="older"
      />
    </div>
  </div>
</template>
