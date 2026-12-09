<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
import { computed, onMounted, onUnmounted, ref, watch } from 'vue'
import SearchInput from '@/components/SearchInput.vue'
import { config, fromEntry, instAt } from '@/api/config'
import { useLogPanel } from '@/composables/useLogPanel'
import { withLabel } from '@/composables/useInstanceRefs'
import { useInstanceStore } from '@/stores/instances'
import { logTime } from '@/utils/time'

// The agent's log, the logged packets, DNS queries and IDS alerts at the bottom of the layout. It
// takes its height out of the page (a flex item, not an overlay), so
// nothing ends up behind it.
const { state, close, clear, togglePause, setHeight, start, stop, setFirewall } = useLogPanel()
// embedded: shown as a page (Notifications → Logs), filling it, without
// the bottom panel's resize bar and close button.
const props = defineProps({ embedded: { type: Boolean, default: false } })
// The page's tab is its own: switching it leaves the bottom panel's alone.
const tabKey = props.embedded ? 'pageTab' : 'tab'
const tab = computed({
  get: () => state[tabKey],
  set: (v) => (state[tabKey] = v),
})
const kind = props.embedded ? 'page' : 'panel'

const tabs = [
  { value: 'log', label: 'Agent log', icon: 'i-lucide-terminal' },
  {
    value: 'packets',
    label: 'Logged packets',
    icon: 'i-lucide-list-filter',
    title: 'Packets of the rules with Log ticked on the Rules page, the locked rows included',
  },
  {
    value: 'dns',
    label: 'DNS queries',
    icon: 'i-lucide-globe',
    title: 'Queries to the DNS servers with Query logging on (DNS → DNS server)',
  },
  {
    value: 'ids',
    label: 'IDS alerts',
    icon: 'i-lucide-siren',
    title: 'What the intrusion detection matched (Firewall → IDS)',
  },
  {
    value: 'events',
    label: 'Events',
    icon: 'i-lucide-bell',
    title: "The Notification Center's events: alarms raised, gone and acknowledged",
  },
]

const body = ref(null)
// A filter per tab that has one.
const filters = ref({ log: '', packets: '', dns: '', ids: '', events: '' })
const filter = computed({
  get: () => filters.value[tab.value] ?? '',
  set: (v) => (filters.value[tab.value] = v),
})
const placeholders = {
  log: 'Filter: warn instance=office',
  packets: 'Filter: wan tcp 443',
  dns: 'Filter: 192.168.1.10 AAAA',
  ids: 'Filter: 192.168.1.10 trojan',
  events: 'Filter: warning link.down',
}

// Follow the tail unless paused. Watching the newest id (not the length)
// keeps following once the buffer is full; the filter and the tab change
// what is shown, so they scroll too.
watch(
  () => [tab.value, state[tab.value].lines.at(-1)?.id, filter.value],
  () => {
    if (!state.paused && body.value) body.value.scrollTop = body.value.scrollHeight
  },
  { flush: 'post' },
)

// Interface labels by instance and name, so a packet shows "WAN (ens18)".
// Loaded when the Logged packets tab is shown.
const instStore = useInstanceStore()
// With several firewalls the logs are one firewall's: the selected VF's,
// until another is picked here.
watch(
  () => instStore.firewallId,
  (id) => setFirewall(id),
  { immediate: true },
)
const ifaceLabels = ref(new Map())
async function loadIfaces() {
  try {
    // Each virtual firewall's interfaces, without their nested lists.
    const lists = await Promise.all(
      instStore.list.map(async (vf) => {
        const rows = await config.get(instAt(vf.name, 'interface'), 'candidate', {
          shallow: '',
        })
        return (rows ?? []).map(fromEntry).map((i) => ({ ...i, vf: vf.name }))
      }),
    )
    ifaceLabels.value = new Map(
      lists
        .flat()
        .filter((i) => i.label)
        .map((i) => [`${i.vf}/${i.name}`, i.label]),
    )
  } catch {
    // Bare names are fine.
  }
}
watch(
  () => tab.value === 'packets',
  (on) => on && loadIfaces(),
  { immediate: true },
)
const ifaceText = (p, name) => withLabel(ifaceLabels.value.get(`${p.instance}/${name}`), name)

// Logged packets are filtered by words, each of which must be part of
// some column ("wan tcp 443", "10.1.2.3", "forward policy").
const packetText = (p) =>
  [
    p.instance,
    p.chain,
    ruleLabel(p),
    p.action,
    ifaceText(p, p.in_interface),
    ifaceText(p, p.out_interface),
    p.family,
    p.protocol,
    p.src,
    p.src_port,
    p.dst,
    p.dst_port,
    p.dst_service,
    p.info,
  ]
    .join(' ')
    .toLowerCase()
// The lines whose text holds every word of the tab's filter.
function filtered(lines, text, f) {
  const words = f.toLowerCase().split(/\s+/).filter(Boolean)
  if (!words.length) return lines
  return lines.filter((l) => {
    const t = text(l)
    return words.every((w) => t.includes(w))
  })
}
// Every tab shows the selected VF's lines only; the default VF (the
// host) shows them all. An agent log line names its VF in its attrs, if any.
const vfName = computed(() =>
  instStore.current?.is_default ? '' : (instStore.current?.name ?? ''),
)
const ofVF = (lines, inst) => (vfName.value ? lines.filter((l) => inst(l) === vfName.value) : lines)
// The GUI's own messages (source=gui) show on every VF.
const logLines = computed(() =>
  ofVF(state.log.lines, (l) => (l.attrs?.source === 'gui' ? vfName.value : l.attrs?.instance)),
)
// Agent log lines by level, message and attrs ("error wg0", "instance=office").
const logText = (l) =>
  [l.level, l.message, ...attrs(l).map(([k, v]) => `${k}=${v}`)].join(' ').toLowerCase()
const logShown = computed(() => filtered(logLines.value, logText, filters.value.log))
const packetLines = computed(() => ofVF(state.packets.lines, (p) => p.instance))
const dnsLines = computed(() => ofVF(state.dns.lines, (q) => q.instance))

const packets = computed(() => filtered(packetLines.value, packetText, filters.value.packets))

const queryText = (q) =>
  [q.instance, q.client, q.name, q.class, q.type, q.flags, q.server].join(' ').toLowerCase()
const queries = computed(() => filtered(dnsLines.value, queryText, filters.value.dns))
const idsLines = computed(() => ofVF(state.ids.lines, (a) => a.instance))
const alertText = (a) =>
  [
    a.instance,
    severityLabel(a.severity),
    a.proto,
    a.app_proto,
    a.src,
    a.src_port,
    a.dst,
    a.dst_port,
    a.signature_id,
    a.signature,
    a.category,
  ]
    .join(' ')
    .toLowerCase()
const alerts = computed(() => filtered(idsLines.value, alertText, filters.value.ids))
const eventLines = computed(() => ofVF(state.events.lines, (e) => e.instance))
const eventText = (e) =>
  [e.severity, e.kind, e.action, e.instance, e.key, e.user, e.message].join(' ').toLowerCase()
const eventsShown = computed(() => filtered(eventLines.value, eventText, filters.value.events))
const eventClass = (s) =>
  ({ critical: 'text-error', error: 'text-error', warning: 'text-warning' })[s] ?? ''
const eventAction = { raise: 'raised', clear: 'gone', ack: 'acknowledged' }
const shown = computed(
  () =>
    ({
      log: logShown.value,
      packets: packets.value,
      dns: queries.value,
      ids: alerts.value,
      events: eventsShown.value,
    })[tab.value],
)
const total = computed(
  () =>
    ({
      log: logLines.value,
      packets: packetLines.value,
      dns: dnsLines.value,
      ids: idsLines.value,
      events: eventLines.value,
    })[tab.value].length,
)
// Suricata's severity: its rule's class priority, 1 the highest.
const severityLabel = (s) => ({ 1: 'high', 2: 'medium', 3: 'low' })[s] ?? 'info'
const severityClass = (s) => ({ 1: 'text-error', 2: 'text-warning' })[s] ?? 'text-muted'

// The row that logged: a rule by number, or a locked row (policy,
// invalid, or an auto rule by service), named as the Rules page names it.
function ruleLabel(p) {
  if (p.rule) return `rule ${p.rule}`
  if (p.builtin === 'policy') return 'default drop'
  return p.builtin === 'auto' ? `auto: ${p.service}` : p.builtin
}

// A destination port with its name from the agent's /etc/services:
// "443 (https)".
function dstPort(p) {
  if (!p.dst_port) return ''
  return p.dst_service ? `${p.dst_port} (${p.dst_service})` : String(p.dst_port)
}

const actionClasses = { accept: 'text-success', drop: 'text-error', reject: 'text-warning' }
const actionClass = (action) => actionClasses[action]

function startResize(event) {
  event.preventDefault()
  const startY = event.clientY
  const startHeight = state.height
  const onMove = (e) => setHeight(startHeight + (startY - e.clientY))
  const onUp = () => {
    window.removeEventListener('mousemove', onMove)
    window.removeEventListener('mouseup', onUp)
    setHeight(state.height, true)
  }
  window.addEventListener('mousemove', onMove)
  window.addEventListener('mouseup', onUp)
}

function levelClass(level) {
  if (level === 'ERROR') return 'text-error'
  if (level === 'WARN') return 'text-warning'
  if (level === 'DEBUG') return 'text-muted'
  return ''
}

function attrs(line) {
  return Object.entries(line.attrs ?? {}).filter(([, v]) => v !== '')
}

onMounted(() => {
  if (!props.embedded) setHeight(state.height)
  start(kind)
})
onUnmounted(() => stop(kind))
</script>

<template>
  <section
    class="flex w-full flex-col overflow-hidden bg-default"
    :class="
      embedded
        ? 'h-full min-h-0 rounded-md border border-default'
        : 'shrink-0 border-t border-default'
    "
    :style="embedded ? {} : { height: state.height + 'px' }"
  >
    <div
      v-if="!embedded"
      class="h-1 shrink-0 cursor-row-resize hover:bg-primary/30"
      @mousedown="startResize"
    ></div>
    <div class="flex shrink-0 items-center gap-2 border-b border-default px-3 py-1.5">
      <div class="flex items-center gap-1" role="tablist">
        <UButton
          v-for="t in tabs"
          :key="t.value"
          role="tab"
          :aria-selected="tab === t.value"
          :icon="t.icon"
          :label="t.label"
          :title="t.title"
          :variant="tab === t.value ? 'soft' : 'ghost'"
          :color="tab === t.value ? 'primary' : 'neutral'"
          size="xs"
          @click="tab = t.value"
        />
      </div>
      <USelect
        v-if="instStore.firewalls.length > 1"
        :model-value="state.firewallId ?? instStore.firewalls[0]?.id"
        :items="instStore.firewallItems"
        size="xs"
        class="w-36"
        title="The firewall whose logs show"
        @update:model-value="setFirewall"
      />
      <SearchInput v-model="filter" :placeholder="placeholders[tab]" size="xs" class="w-56" />
      <span v-if="filter" class="text-xs text-muted">{{ shown.length }} of {{ total }}</span>
      <UTooltip v-if="state.error" :text="state.error">
        <UBadge color="error" variant="subtle" size="sm" label="agent unreachable" />
      </UTooltip>
      <UBadge v-if="state.paused" color="neutral" variant="subtle" size="sm" label="paused" />
      <div class="ml-auto flex items-center gap-1">
        <UButton
          :icon="state.paused ? 'i-lucide-play' : 'i-lucide-pause'"
          variant="ghost"
          color="neutral"
          size="xs"
          :title="state.paused ? 'Follow new lines' : 'Stop following new lines'"
          @click="togglePause"
        />
        <UButton
          icon="i-lucide-trash-2"
          variant="ghost"
          color="neutral"
          size="xs"
          title="Clear"
          @click="clear(tab)"
        />
        <UButton
          v-if="!embedded"
          icon="i-lucide-x"
          variant="ghost"
          color="neutral"
          size="xs"
          title="Close"
          @click="close"
        />
      </div>
    </div>
    <div
      v-if="tab === 'packets'"
      ref="body"
      class="min-h-0 flex-1 overflow-auto font-mono text-xs [overflow-anchor:none]"
    >
      <table class="packet-log w-full">
        <thead>
          <tr>
            <th>Time</th>
            <th>VF</th>
            <th>Chain</th>
            <th>Rule</th>
            <th>Action</th>
            <th>In</th>
            <th>Out</th>
            <th>Proto</th>
            <th>Source</th>
            <th class="text-right">Port</th>
            <th>Destination</th>
            <th>Port</th>
            <th>Info</th>
            <th class="text-right">Bytes</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="p in packets" :key="p.id">
            <td class="text-muted">{{ logTime(p.time) }}</td>
            <td>{{ p.instance }}</td>
            <td>{{ p.chain }}</td>
            <td>{{ ruleLabel(p) }}</td>
            <td :class="actionClass(p.action)">{{ p.action }}</td>
            <td>{{ ifaceText(p, p.in_interface) }}</td>
            <td>{{ ifaceText(p, p.out_interface) }}</td>
            <td>{{ p.protocol }}</td>
            <td class="break-all">{{ p.src }}</td>
            <td class="text-right">{{ p.src_port || '' }}</td>
            <td class="break-all">{{ p.dst }}</td>
            <td class="whitespace-nowrap">{{ dstPort(p) }}</td>
            <td class="text-muted">{{ p.info }}</td>
            <td class="text-right">{{ p.length }}</td>
          </tr>
          <tr v-if="!packets.length">
            <td colspan="14" class="text-muted">
              {{
                packetLines.length
                  ? 'No packets match the filter'
                  : 'No packets logged yet. Tick Log on a row of the Rules page and deploy.'
              }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <div
      v-else-if="tab === 'dns'"
      ref="body"
      class="min-h-0 flex-1 overflow-auto font-mono text-xs [overflow-anchor:none]"
    >
      <table class="packet-log w-full">
        <thead>
          <tr>
            <th>Time</th>
            <th>VF</th>
            <th>Client</th>
            <th class="text-right">Port</th>
            <th>Name</th>
            <th>Class</th>
            <th>Type</th>
            <th title="+ recursion desired, E(n) EDNS, T TCP, D DO, C CD, S signed, K/V cookie">
              Flags
            </th>
            <th>Server</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="q in queries" :key="q.id">
            <td class="text-muted">{{ logTime(q.time) }}</td>
            <td>{{ q.instance }}</td>
            <td class="break-all">{{ q.client }}</td>
            <td class="text-right">{{ q.client_port || '' }}</td>
            <td class="break-all">{{ q.name }}</td>
            <td>{{ q.class }}</td>
            <td>{{ q.type }}</td>
            <td class="text-muted">{{ q.flags }}</td>
            <td class="break-all">{{ q.server }}</td>
          </tr>
          <tr v-if="!queries.length">
            <td colspan="9" class="text-muted">
              {{
                dnsLines.length
                  ? 'No queries match the filter'
                  : 'No DNS queries logged yet. Turn on Query logging under DNS → DNS server and deploy.'
              }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <div
      v-else-if="tab === 'ids'"
      ref="body"
      class="min-h-0 flex-1 overflow-auto font-mono text-xs [overflow-anchor:none]"
    >
      <table class="packet-log w-full">
        <thead>
          <tr>
            <th>Time</th>
            <th>VF</th>
            <th>Severity</th>
            <th>Protocol</th>
            <th>Source</th>
            <th class="text-right">Port</th>
            <th>Destination</th>
            <th class="text-right">Port</th>
            <th>Signature</th>
            <th>Category</th>
            <th class="text-right">SID</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="a in alerts" :key="a.id">
            <td class="text-muted">{{ logTime(a.time) }}</td>
            <td>{{ a.instance }}</td>
            <td :class="severityClass(a.severity)">{{ severityLabel(a.severity) }}</td>
            <td>
              {{ a.app_proto && a.app_proto !== 'failed' ? `${a.proto}/${a.app_proto}` : a.proto }}
            </td>
            <td class="break-all">{{ a.src }}</td>
            <td class="text-right">{{ a.src_port || '' }}</td>
            <td class="break-all">{{ a.dst }}</td>
            <td class="text-right">{{ a.dst_port || '' }}</td>
            <td class="break-all">{{ a.signature }}</td>
            <td class="text-muted">{{ a.category }}</td>
            <td class="text-right text-muted">{{ a.signature_id }}</td>
          </tr>
          <tr v-if="!alerts.length">
            <td colspan="11" class="text-muted">
              {{
                idsLines.length
                  ? 'No alerts match the filter'
                  : 'No IDS alerts yet. Turn on the IDS under Firewall → IDS and deploy.'
              }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <div
      v-else-if="tab === 'events'"
      ref="body"
      class="min-h-0 flex-1 overflow-auto font-mono text-xs [overflow-anchor:none]"
    >
      <table class="packet-log w-full">
        <thead>
          <tr>
            <th>Time</th>
            <th>Severity</th>
            <th>Kind</th>
            <th>Alarm</th>
            <th>VF</th>
            <th>Message</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="e in eventsShown" :key="e.id">
            <td class="text-muted">{{ logTime(e.time) }}</td>
            <td :class="eventClass(e.severity)">{{ e.severity }}</td>
            <td>{{ e.kind }}</td>
            <td>{{ eventAction[e.action] ?? '' }}</td>
            <td>{{ e.instance }}</td>
            <td class="break-all">{{ e.message }}</td>
          </tr>
          <tr v-if="!eventsShown.length">
            <td colspan="6" class="text-muted">
              {{ eventLines.length ? 'No events match the filter' : 'No events yet' }}
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <div
      v-else
      ref="body"
      class="min-h-0 flex-1 overflow-auto px-3 py-2 font-mono text-xs [overflow-anchor:none]"
    >
      <div v-if="!logShown.length" class="text-muted">
        {{ logLines.length ? 'No log lines match the filter' : 'No log lines yet' }}
      </div>
      <div
        v-for="line in logShown"
        :key="line.id"
        class="flex flex-wrap gap-x-2"
        :class="levelClass(line.level)"
      >
        <span class="text-muted">{{ logTime(line.time) }}</span>
        <span class="w-11 shrink-0 font-semibold">{{ line.level }}</span>
        <span class="break-all">{{ line.message }}</span>
        <span v-for="[k, v] in attrs(line)" :key="k" class="break-all text-muted"
          >{{ k }}={{ v }}</span
        >
      </div>
    </div>
  </section>
</template>

<style scoped>
.packet-log th {
  position: sticky;
  top: 0;
  background: var(--ui-bg);
  border-block-end: 1px solid var(--ui-border);
  font-weight: 600;
  text-align: left;
  white-space: nowrap;
}
.packet-log th,
.packet-log td {
  padding: 0.125rem 0.75rem 0.125rem 0;
  vertical-align: top;
}
.packet-log th:first-child,
.packet-log td:first-child {
  padding-inline-start: 0.75rem;
  white-space: nowrap;
}
</style>
