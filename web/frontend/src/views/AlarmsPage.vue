<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<!-- Notifications → Alarms: every firewall's open alarms, worst first,
     with Acknowledge and Clear. An alarm closes when its kind's alarm mode
     is met (Notifications → Settings). -->
<script setup>
import { computed } from 'vue'
import { useToast } from '@nuxt/ui/composables'
import AutoRefreshButton from '@/components/AutoRefreshButton.vue'
import SearchInput from '@/components/SearchInput.vue'
import { errMsg } from '@/api/http'
import { useAutoRefresh } from '@/composables/useAutoRefresh'
import { useAuthStore } from '@/stores/auth'
import { useAlarmStore, severityColor } from '@/stores/alarms'
import { useSearch, valuesText } from '@/utils/search'
import { ago, datetime } from '@/utils/time'

const toast = useToast()
const auth = useAuthStore()
const alarms = useAlarmStore()
const auto = useAutoRefresh(() => alarms.refresh(), { seconds: 10 })

const modeText = {
  clear: 'until its condition is gone',
  ack: 'until acknowledged',
  'ack-and-clear': 'until gone and acknowledged',
}

// A global admin acts on every alarm, an instance admin on their VFs'.
const canAct = (a) =>
  !auth.replica && (auth.isAdmin || (!!a.instance && auth.levelOf(a.instance) === 'admin'))

function stateText(a) {
  const parts = []
  if (a.cleared) parts.push(`gone ${ago(a.cleared)}`)
  if (a.acked) parts.push(`acknowledged by ${a.acked_by} ${ago(a.acked)}`)
  return parts.join(', ') || 'active'
}

const { search, filtered } = useSearch(
  () => alarms.list,
  (a) => valuesText(a.severity, a.kind, a.firewall, a.instance, a.key, a.message, stateText(a)),
)

const multi = computed(() => new Set(alarms.list.map((a) => a.firewall)).size > 1)
const columns = computed(() => [
  { id: 'actions', header: '' },
  { accessorKey: 'severity', header: 'Severity' },
  { accessorKey: 'kind', header: 'Kind' },
  ...(multi.value ? [{ accessorKey: 'firewall', header: 'Firewall' }] : []),
  { accessorKey: 'instance', header: 'VF' },
  { accessorKey: 'message', header: 'Message' },
  { accessorKey: 'last', header: 'Last' },
  { accessorKey: 'count', header: 'Count' },
  { id: 'state', header: 'State' },
])

async function act(op, a) {
  try {
    await alarms.act(op, a)
  } catch (err) {
    toast.add({
      title: `Could not ${op === 'ack' ? 'acknowledge' : 'clear'} the alarm`,
      description: errMsg(err),
      color: 'error',
    })
  }
}
</script>

<template>
  <div class="card">
    <div class="mb-4 flex flex-wrap items-start justify-between gap-3">
      <div>
        <div class="text-lg font-semibold">Alarms</div>
        <p class="max-w-3xl text-sm text-muted">
          What needs attention on the firewalls now. An alarm stays until its condition is gone, it
          is acknowledged, or both, as its kind is set under
          <RouterLink to="/notifications/settings" class="text-primary">Settings</RouterLink>.
          Everything that happened is under
          <RouterLink to="/notifications/events" class="text-primary">Events</RouterLink>.
        </p>
      </div>
      <AutoRefreshButton :auto="auto" :loading="!alarms.loaded" />
    </div>
    <div class="mb-2 space-y-2">
      <UAlert v-if="alarms.error" color="error" variant="subtle" :title="alarms.error" />
      <UAlert
        v-for="e in alarms.errors"
        :key="e"
        color="warning"
        variant="subtle"
        :title="`Not answering: ${e}`"
      />
    </div>
    <div class="mb-2">
      <SearchInput v-model="search" />
    </div>
    <UTable :data="filtered" :columns="columns" :loading="!alarms.loaded">
      <template #actions-cell="{ row }">
        <div v-if="canAct(row.original)" class="flex gap-1">
          <UButton
            v-if="row.original.mode !== 'clear' && !row.original.acked"
            size="sm"
            variant="outline"
            icon="i-lucide-check"
            label="Acknowledge"
            @click="act('ack', row.original)"
          />
          <UButton
            v-if="!row.original.cleared"
            size="sm"
            variant="ghost"
            color="neutral"
            icon="i-lucide-x"
            label="Clear"
            title="Close it as if its condition were gone"
            @click="act('clear', row.original)"
          />
        </div>
      </template>
      <template #severity-cell="{ row }">
        <UBadge
          :color="severityColor(row.original.severity)"
          variant="subtle"
          :label="row.original.severity"
        />
      </template>
      <template #instance-cell="{ row }">{{ row.original.instance || '—' }}</template>
      <template #message-cell="{ row }">
        <span :title="row.original.message">{{ row.original.message }}</span>
      </template>
      <template #last-cell="{ row }">
        <span :title="`first ${datetime(row.original.first)}, last ${datetime(row.original.last)}`">
          {{ ago(row.original.last) }}
        </span>
      </template>
      <template #state-cell="{ row }">
        <span :title="modeText[row.original.mode]">{{ stateText(row.original) }}</span>
      </template>
      <template #empty>
        <span class="text-muted">No open alarms.</span>
      </template>
    </UTable>
  </div>
</template>
