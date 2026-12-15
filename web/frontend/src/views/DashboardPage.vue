<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import AutoRefreshButton from '@/components/AutoRefreshButton.vue'
import { useStatusRefresh } from '@/composables/useAutoRefresh'
import TrafficGraph from '@/components/TrafficGraph.vue'
import IntegrityCard from '@/components/IntegrityCard.vue'
import ClusterCard from '@/components/ClusterCard.vue'
import { api } from '@/api'
import { useAuthStore } from '@/stores/auth'
import { useDeployStore } from '@/stores/deploy'
import { useInstanceStore } from '@/stores/instances'
import { useInstanceRefs } from '@/composables/useInstanceRefs'
import { openServiceLogWindow } from '@/composables/useServiceLogWindow'
import { bytes } from '@/utils/bytes'

const deploy = useDeployStore()
const instances = useInstanceStore()
const auth = useAuthStore()
const { ifaceText } = useInstanceRefs()
const { auto, loading } = useStatusRefresh()

const st = computed(() => deploy.status)
const inst = computed(() => st.value?.instances?.find((i) => i.name === instances.current?.name))
const ifaces = computed(() =>
  [...(inst.value?.interfaces ?? [])].sort((a, b) =>
    a.name.localeCompare(b.name, undefined, { numeric: true }),
  ),
)
// On portitor-manager's host (no DNS, DHCP or routing) only the programs its
// configuration needs: the rest are left out there on purpose.
const missing = computed(() =>
  (st.value?.programs ?? []).filter((p) => !p.path && (p.needed || !web.value?.manager_host)),
)
const missingNeeded = computed(() => missing.value.some((p) => p.needed))

// The firewall the selected virtual firewall is on. Its host's memory and
// CPU are a global reader's only (the server leaves them out otherwise).
// On a replica (an HA secondary's GUI) the virtual firewalls are the
// primary's, but the host is the one the GUI runs on (`local`).
const firewallId = computed(
  () => st.value?.firewalls?.find((f) => f.local)?.id ?? instances.firewallId,
)
const fw = computed(() => {
  const list = st.value?.firewalls ?? []
  return list.find((f) => f.id === firewallId.value) ?? list[0] ?? null
})
const host = computed(() => fw.value?.host ?? null)
const cpuSamples = computed(() => (fw.value ? (deploy.cpu[fw.value.id] ?? []) : []))
const cpuNow = computed(() => cpuSamples.value.at(-1)?.usage ?? null)
const memUsed = computed(() => (host.value ? host.value.mem_total - host.value.mem_available : 0))

// The operating system and the Portitor releases (from the last check for
// updates), for System information and Announcements. Asking
// runs an apt simulation on the firewall, so it is asked now and then, not
// at every refresh.
const SYSTEM_MS = 5 * 60 * 1000
const sys = ref(null)
const sysError = ref('')
const web = ref(null)
let sysTimer = null
async function loadSystem() {
  clearTimeout(sysTimer)
  if (!auth.readsAll) return
  try {
    sys.value = await api.system(firewallId.value)
    sysError.value = ''
  } catch (err) {
    sysError.value = err.response?.data?.error ?? err.message
  }
  sysTimer = setTimeout(loadSystem, SYSTEM_MS)
}
onMounted(async () => {
  loadSystem()
  try {
    web.value = await api.version()
  } catch {
    // The card shows the agent's version alone.
  }
})
onUnmounted(() => clearTimeout(sysTimer))
// The host as the messages name it: portitor-manager's host is the manager.
const hostNoun = computed(() => (web.value?.manager_host ? 'the manager' : 'the firewall'))
watch(firewallId, () => {
  sys.value = null
  loadSystem()
})

const releases = computed(() => sys.value?.releases?.releases ?? [])
const announcements = computed(() => releases.value.slice(0, 3))

// Traffic graph: one interface's rates, the first one up by default.
const graphIface = ref(null)
const graphItems = computed(() =>
  ifaces.value.map((i) => ({ label: ifaceText(i.name), value: i.name })),
)
watch(
  ifaces,
  (list) => {
    if (!list.some((i) => i.name === graphIface.value))
      graphIface.value = (list.find((i) => i.state === 'up') ?? list[0])?.name ?? null
  },
  { immediate: true },
)
const graphSamples = computed(() =>
  inst.value && graphIface.value
    ? (deploy.rates[`${inst.value.name}/${graphIface.value}`] ?? [])
    : [],
)

// Following a service's log is a POST the server allows only an admin of
// the instance.
const units = computed(() => Object.keys(inst.value?.services ?? {}))

// A WireGuard peer is connected while its last handshake is recent: WireGuard
// does one at least every 2 minutes on a session that carries traffic.
const ACTIVE_S = 180
const connected = (p) =>
  !!p.latest_handshake && Date.now() - new Date(p.latest_handshake).getTime() < ACTIVE_S * 1000
// The OpenVPN servers are not in the status: asked for at each refresh of it.
const openvpn = ref([])
async function loadOpenvpn() {
  try {
    openvpn.value = (await api.agentOpenvpn()).servers ?? []
  } catch {
    openvpn.value = []
  }
}
// The IPsec SAs likewise, from each virtual firewall's charon.
const ipsec = ref([])
async function loadIpsec() {
  try {
    ipsec.value = (await api.agentIpsec()).instances ?? []
  } catch {
    ipsec.value = []
  }
}
watch(st, loadOpenvpn, { immediate: true })
watch(st, loadIpsec, { immediate: true })
const ipsecSAs = computed(() =>
  ipsec.value.filter((x) => x.instance === instances.current?.name).flatMap((x) => x.sas ?? []),
)

// The VPN interfaces: name, state and how many of their peers are connected.
// An OpenVPN server knows only its connected clients, one row per protocol.
// An IPsec tunnel (an xfrm device) is up while it has an established IKE SA;
// a remote-access one counts its clients.
const vpns = computed(() =>
  [
    ...(inst.value?.wireguard ?? []).map((w) => ({
      key: w.interface,
      name: ifaceText(w.interface),
      state: ifaces.value.find((i) => i.name === w.interface)?.state ?? 'unknown',
      count: `${w.peers.filter(connected).length} of ${w.peers.length} peers connected`,
    })),
    ...openvpn.value
      .filter((o) => o.instance === instances.current?.name)
      .map((o) => ({
        key: `${o.interface}/${o.proto}`,
        name: `${ifaceText(o.interface)} · ${o.proto}`,
        state: o.connected ? 'up' : 'down',
        count: `${o.clients?.length ?? 0} clients connected`,
      })),
    ...ifaces.value
      .filter((i) => i.kind === 'xfrm')
      .map((i) => {
        const up = ipsecSAs.value.filter(
          (sa) => sa.interface === i.name && sa.state === 'ESTABLISHED',
        )
        const users = up.filter((sa) => sa.user).length
        return {
          key: i.name,
          name: ifaceText(i.name),
          state: up.length ? 'up' : 'down',
          count: users
            ? `${users} clients connected`
            : up.length
              ? 'established'
              : 'not established',
        }
      }),
  ].sort((a, b) => a.key.localeCompare(b.key, undefined, { numeric: true })),
)

const stateColor = (s) =>
  s === 'up' || s === 'active' || s === 'unknown'
    ? 'success'
    : s === 'down' || s === 'failed'
      ? 'error'
      : 'neutral'
const pct = (f) => `${Math.round(f * 100)} %`
function duration(s) {
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  const m = Math.floor((s % 3600) / 60)
  return d ? `${d} d ${h} h` : h ? `${h} h ${m} min` : `${m} min`
}

// The CPU and memory graph: use over the store's 5 minutes, 0..100 %.
const CPU_W = 400
const CPU_H = 64
const CPU_WINDOW = 5 * 60 * 1000
function usagePath(key) {
  const s = cpuSamples.value
  const end = s.at(-1)?.t ?? 0
  return s
    .map((p, n) => {
      const x = CPU_W - ((end - p.t) / CPU_WINDOW) * CPU_W
      const y = CPU_H - 1 - p[key] * (CPU_H - 2)
      return `${n ? 'L' : 'M'}${x.toFixed(1)},${y.toFixed(1)}`
    })
    .join(' ')
}
const cpuPath = computed(() => usagePath('usage'))
const memPath = computed(() => usagePath('mem'))
</script>

<template>
  <div class="space-y-4">
    <div class="flex justify-end">
      <AutoRefreshButton :auto="auto" :loading="loading" />
    </div>
    <UAlert
      v-if="deploy.error"
      color="error"
      variant="subtle"
      icon="i-lucide-unplug"
      title="Cannot reach the firewall agent"
      :description="deploy.error"
      :actions="[{ label: 'Settings', to: '/settings' }]"
    />
    <UAlert
      v-if="deploy.missingNics.length"
      color="warning"
      variant="subtle"
      icon="i-lucide-cable"
      :title="`Interfaces not found on ${hostNoun}`"
      :actions="[{ label: 'Interfaces', to: '/interfaces' }]"
    >
      <template #description>
        <ul class="mt-1 space-y-0.5">
          <li v-for="n in deploy.missingNics" :key="n.instance + '/' + n.name">
            <span class="font-mono">{{ n.name }}</span> · instance {{ n.instance }}
          </li>
        </ul>
        <div class="mt-1 text-xs">
          Deploying a configuration with a physical interface {{ hostNoun }} does not have fails.
        </div>
      </template>
    </UAlert>
    <UAlert
      v-if="missing.length"
      :color="missingNeeded ? 'error' : 'warning'"
      variant="subtle"
      icon="i-lucide-package-x"
      :title="
        missingNeeded
          ? `Programs the configuration needs are not installed on ${hostNoun}`
          : `Some programs are not installed on ${hostNoun}`
      "
    >
      <template #description>
        <ul class="mt-1 space-y-0.5">
          <li v-for="p in missing" :key="p.name">
            <span class="font-mono">{{ p.name }}</span> · {{ p.purpose
            }}<span v-if="p.needed" class="font-semibold"> · in use</span>
          </li>
        </ul>
        <div class="mt-1 text-xs">Deploying a configuration that uses them fails.</div>
      </template>
    </UAlert>

    <IntegrityCard v-if="auth.readsAll" />

    <ClusterCard v-if="auth.readsAll" />

    <div v-if="auth.readsAll || host" class="grid gap-4 md:grid-cols-2">
      <div v-if="auth.readsAll" class="card text-sm">
        <div class="mb-2 flex items-center gap-2">
          <span class="font-semibold">System information</span>
          <UButton class="ms-auto" size="sm" variant="outline" label="Updates" to="/updates" />
        </div>
        <dl class="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5">
          <dt class="text-muted">Host name</dt>
          <dd class="font-mono">{{ fw?.hostname || sys?.hostname }}</dd>
          <dt class="text-muted">Portitor</dt>
          <dd>
            <span class="font-mono">{{ fw?.version }}</span>
            <span v-if="web && web.version !== fw?.version" class="text-muted">
              · web <span class="font-mono">{{ web.version }}</span></span
            >
            <div v-if="fw?.version_mismatch" class="text-xs text-warning">
              {{ fw.version_mismatch }}
            </div>
          </dd>
          <template v-if="sys">
            <dt class="text-muted">OS</dt>
            <dd>{{ sys.os }}</dd>
            <dt class="text-muted">Kernel</dt>
            <dd class="font-mono">{{ sys.kernel }}</dd>
          </template>
          <template v-if="host">
            <dt class="text-muted">Uptime</dt>
            <dd>{{ duration(host.uptime) }}</dd>
          </template>
        </dl>
        <div v-if="sysError" class="mt-1 text-xs text-error">{{ sysError }}</div>
      </div>

      <div v-if="host" class="card text-sm">
        <div class="mb-2 font-semibold">CPU and memory</div>
        <div class="mb-2 flex flex-wrap gap-x-6 gap-y-1">
          <span class="flex items-center gap-2">
            <span class="h-0.5 w-4 bg-(--ui-primary)" />
            CPU
            <span class="text-lg font-semibold">{{ cpuNow == null ? '…' : pct(cpuNow) }}</span>
          </span>
          <span class="flex items-center gap-2">
            <span class="h-0.5 w-4 bg-(--ui-info)" />
            Memory
            <span class="text-lg font-semibold">{{ pct(memUsed / host.mem_total) }}</span>
            <span class="text-muted">{{ bytes(memUsed) }} of {{ bytes(host.mem_total) }}</span>
          </span>
        </div>
        <svg :viewBox="`0 0 ${CPU_W} ${CPU_H}`" preserveAspectRatio="none" class="h-16 w-full">
          <line
            :x1="0"
            :x2="CPU_W"
            :y1="CPU_H - 0.5"
            :y2="CPU_H - 0.5"
            class="stroke-(--ui-border)"
            vector-effect="non-scaling-stroke"
          />
          <template v-if="cpuSamples.length > 1">
            <path
              :d="memPath"
              fill="none"
              stroke-width="2"
              class="stroke-(--ui-info)"
              vector-effect="non-scaling-stroke"
            />
            <path
              :d="cpuPath"
              fill="none"
              stroke-width="2"
              class="stroke-(--ui-primary)"
              vector-effect="non-scaling-stroke"
            />
          </template>
        </svg>
        <div class="mt-2 text-xs text-muted">
          {{ host.cpus }} CPUs · load {{ host.load.map((l) => l.toFixed(2)).join(' ') }}
          <template v-if="host.swap_total">
            · swap {{ bytes(host.swap_total - host.swap_free) }} of {{ bytes(host.swap_total) }}
          </template>
        </div>
      </div>
    </div>

    <template v-if="inst">
      <div class="card">
        <div class="mb-2 flex flex-wrap items-center gap-2">
          <span class="font-semibold">Traffic graph</span>
          <USelect
            v-if="graphItems.length"
            v-model="graphIface"
            :items="graphItems"
            size="sm"
            class="w-56"
          />
        </div>
        <TrafficGraph :samples="graphSamples" />
      </div>

      <div class="grid gap-4 xl:grid-cols-3">
        <div class="card rounded-lg border border-default p-3">
          <div class="mb-2 flex items-center gap-2">
            <span class="font-semibold">Services</span>
            <UButton
              v-if="auth.canEdit && units.length"
              icon="i-lucide-external-link"
              size="sm"
              variant="outline"
              label="Show logs"
              title="The services' logs in a window of their own, while you use the rest of the GUI"
              @click="openServiceLogWindow(instances.currentName)"
            />
          </div>
          <div v-if="!units.length" class="text-sm text-muted">
            No services run in this virtual firewall.
          </div>
          <div
            v-for="(state, unit) in inst.services"
            :key="unit"
            class="flex items-center justify-between py-1 text-sm"
          >
            <span class="font-mono">{{ unit }}</span>
            <UBadge :color="stateColor(state)" variant="subtle" :label="state" />
          </div>
        </div>

        <div class="card rounded-lg border border-default p-3">
          <div class="mb-2 flex items-center gap-2">
            <span class="font-semibold">VPN</span>
            <UButton
              class="ms-auto"
              size="sm"
              variant="outline"
              label="WireGuard"
              to="/wireguard"
            />
            <UButton size="sm" variant="outline" label="OpenVPN" to="/openvpn" />
            <UButton size="sm" variant="outline" label="IPsec" to="/ipsec" />
          </div>
          <div v-if="!vpns.length" class="text-sm text-muted">
            No VPN interfaces in this virtual firewall.
          </div>
          <div
            v-for="v in vpns"
            :key="v.key"
            class="flex items-center justify-between gap-2 py-1 text-sm"
          >
            <span class="font-mono">{{ v.name }}</span>
            <span class="flex items-center gap-2">
              <span class="text-xs text-muted">{{ v.count }}</span>
              <UBadge :color="stateColor(v.state)" variant="subtle" :label="v.state" />
            </span>
          </div>
        </div>
        <div v-if="auth.readsAll" class="card rounded-lg border border-default p-3 text-sm">
          <div class="mb-2 font-semibold">Announcements</div>
          <div v-if="!sys?.releases" class="text-muted">
            Check for updates on the
            <RouterLink class="text-primary" to="/updates">Updates</RouterLink> page to see the
            project's latest releases.
          </div>
          <div v-else-if="!announcements.length" class="text-muted">No releases yet.</div>
          <div
            v-for="r in announcements"
            :key="r.tag"
            class="mb-3 border-b border-default pb-2 last:mb-0 last:border-0 last:pb-0"
          >
            <div class="mb-1 flex flex-wrap items-center gap-2">
              <span class="font-mono font-semibold">{{ r.tag }}</span>
              <span class="text-xs text-muted">{{ r.date }}</span>
              <UBadge v-if="r.newer" color="info" variant="subtle" size="sm" label="new" />
              <UBadge v-if="r.broken" color="error" variant="subtle" size="sm" label="broken" />
            </div>
            <p class="line-clamp-4 whitespace-pre-line text-muted">
              {{ r.notes.replace(/\s*BROKEN:.*$/, '') }}
            </p>
          </div>
        </div>
      </div>
    </template>
    <div v-else-if="st && !deploy.error" class="card text-sm text-muted">
      This virtual firewall is not on the firewall yet. Configure it and
      <RouterLink class="text-primary" to="/deploy">deploy</RouterLink>.
    </div>
  </div>
</template>
