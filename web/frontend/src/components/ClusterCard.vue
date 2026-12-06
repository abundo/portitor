<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// The dashboard's card per firewall cluster: the primary and the secondary,
// whether each answers, which one is active and whether the cluster can fail
// over (the agent status's ha_pairs, web/hasummary.go). The checks in full
// are on the Firewalls page.
import { computed } from 'vue'
import { useDeployStore } from '@/stores/deploy'

const deploy = useDeployStore()
const pairs = computed(() => deploy.status?.ha_pairs || [])

const dot = { ok: 'bg-success', warn: 'bg-warning', error: 'bg-error' }

function hostLevel(h) {
  if (!h.reachable) return 'error'
  if (h.state === 'active' || h.state === 'standby') return 'ok'
  return 'warn'
}
function hostText(h) {
  return h.reachable ? h.state || 'answers' : 'does not answer'
}
// The checks that aren't ok and are about the cluster, worst first; those
// about one host alone (hosts[].checks) are in its box.
const rank = { fail: 0, warn: 1 }
const perHost = new Set(['watchdog', 'standby'])
function problems(p) {
  return (p.checks || [])
    .filter((c) => c.status !== 'ok' && !perHost.has(c.name))
    .sort((a, b) => rank[a.status] - rank[b.status])
}
function hostProblems(h) {
  return [...(h.checks || [])].sort((a, b) => rank[a.status] - rank[b.status])
}
</script>

<template>
  <UCard v-for="p in pairs" :key="p.name" class="text-sm">
    <div class="mb-3 flex flex-wrap items-center gap-2">
      <UIcon name="i-lucide-shield-half" class="size-5" />
      <span class="font-semibold">Firewall cluster</span>
      <UBadge
        :color="p.active ? 'success' : 'error'"
        variant="subtle"
        :label="p.active ? `${p.active} active` : 'none active'"
      />
      <UBadge
        :color="p.failover_ready ? 'success' : 'error'"
        variant="subtle"
        :label="p.failover_ready ? 'can fail over' : 'cannot fail over'"
      />
      <UButton class="ms-auto" size="sm" variant="outline" label="Details" to="/firewalls" />
    </div>
    <div class="grid gap-2 sm:grid-cols-2">
      <div
        v-for="h in p.hosts || []"
        :key="h.role"
        class="rounded-md border border-default px-3 py-2"
      >
        <div class="flex items-center gap-2">
          <span class="inline-block size-2.5 shrink-0 rounded-full" :class="dot[hostLevel(h)]" />
          <div class="min-w-0">
            <div class="truncate font-mono">{{ h.name }}</div>
            <div class="text-xs text-muted">
              {{ h.role }} · <span :class="{ 'text-error': !h.reachable }">{{ hostText(h) }}</span>
              <template v-if="h.version"> · {{ h.version }}</template>
            </div>
          </div>
        </div>
        <ul v-if="h.checks?.length" class="mt-2 space-y-0.5 border-t border-default pt-2 text-xs">
          <li
            v-for="c in hostProblems(h)"
            :key="c.name"
            :class="c.status === 'fail' ? 'text-error' : 'text-warning'"
          >
            {{ c.message }}
          </li>
        </ul>
      </div>
    </div>
    <ul v-if="problems(p).length" class="mt-2 space-y-0.5">
      <li
        v-for="c in problems(p)"
        :key="c.name"
        :class="c.status === 'fail' ? 'text-error' : 'text-warning'"
      >
        {{ c.message }}
      </li>
    </ul>
  </UCard>
</template>
