<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// OspfConfig: one OSPF version's configuration (2: OSPFv2, IPv4; 3:
// OSPFv3, IPv6) of the chosen VRF (useVrfChoice; the page keys it by the
// VRF): OSPF itself (one row per instance, version and VRF, made on the
// first save) and the interfaces it runs on, those in the VRF.
import InfoTip from '@/components/InfoTip.vue'
import { computed, reactive, ref, watch } from 'vue'
import { useToast } from '@nuxt/ui/composables'
import CrudPage from '@/components/CrudPage.vue'
import EntriesEditor from '@/components/EntriesEditor.vue'
import FormHeader from '@/components/FormHeader.vue'
import NameSelect from '@/components/NameSelect.vue'
import { routingBlocks, routingEntries, withLists } from '@/api/config'
import { errMsg } from '@/api/http'
import { usePageForm } from '@/composables/useFormGuard'
import { useInstanceRefs } from '@/composables/useInstanceRefs'
import { useRoutingObjects } from '@/composables/useRoutingObjects'
import { useVrfChoice } from '@/composables/useVrfChoice'
import { useAuthStore } from '@/stores/auth'
import { inlineField } from '@/utils/form'
import SecretInput from '@/components/SecretInput.vue'

const props = defineProps({
  version: { type: Number, required: true },
})

const toast = useToast()
const auth = useAuthStore()
const objects = useRoutingObjects()
const { store, ifaceList, ifaceNames, ifaceText } = useInstanceRefs()
const { vrfName, vrfKey, inVrfKey } = useVrfChoice()
// OSPF is in the configuration tree: routing ospf (OSPFv2) and ospf3
// (OSPFv3), the main table's, with a block per VRF (vrf <name>), each with
// its areas, ranges, ... as lists and its interfaces (those in its VRF).
const ospfConfig = withLists(routingBlocks(['ospf', 'ospf3'], ['interface']), {
  area: 'areas',
  range: 'ranges',
  summary: 'summaries',
  network: 'networks',
  redistribute: 'redistribute',
})
const ospfIfaceList = routingEntries(['ospf', 'ospf3'], 'interface', 'name', {
  vrfOf: (r) => ifaceList.value.find((i) => i.name === r.name)?.vrf,
})
const ospfInterfaces = {
  ...ospfIfaceList,
  list: async () => (await ospfIfaceList.list()).filter((i) => i.version === props.version),
}
// inVrf reports whether an interface (or link end, in none) is in the VRF.
const inVrf = (name) => (ifaceList.value.find((i) => i.name === name)?.vrf || '') === vrfName.value
const readOnly = computed(() => !auth.canEdit)
const v2 = computed(() => props.version === 2)
const name = computed(() => (v2.value ? 'OSPFv2' : 'OSPFv3'))
const example = computed(() => (v2.value ? '10.0.0.0/16' : '2001:db8::/48'))

// ----- OSPF itself.
const cfg = reactive({})
const cfgForm = usePageForm(cfg)
const saving = ref(false)
const defaults = () => ({
  version: props.version,
  enabled: false,
  router_id: '',
  reference_bandwidth: 0,
  log_adjacency_changes: true,
  maximum_paths: 0,
  default_originate: false,
  default_always: false,
  areas: [],
  ranges: [],
  summaries: [],
  networks: [],
  redistribute: [],
})
async function load() {
  if (!store.currentName) return
  try {
    const rows = await ospfConfig.list()
    const row = rows.find((r) => r.version === props.version && inVrfKey(r))
    for (const k of Object.keys(cfg)) delete cfg[k]
    Object.assign(cfg, defaults(), row ?? {})
    cfgForm.mark()
  } catch (err) {
    toast.add({ title: errMsg(err, `Failed to load ${name.value}`), color: 'error' })
  }
}
watch(() => store.currentName, load, { immediate: true })

async function save() {
  saving.value = true
  const body = { ...cfg, version: props.version, vrf: vrfKey.value }
  for (const k of ['reference_bandwidth', 'maximum_paths']) body[k] = Number(body[k]) || 0
  try {
    if (cfg.id) await ospfConfig.update(cfg.id, body)
    else await ospfConfig.create(body)
    await load()
    toast.add({ title: `${name.value} saved; commit to apply it.`, color: 'success' })
  } catch (err) {
    toast.add({ title: errMsg(err, 'Save failed'), color: 'error' })
  } finally {
    saving.value = false
  }
}

const areaTypes = [
  { label: 'normal', value: 'normal' },
  { label: 'stub', value: 'stub' },
  { label: 'NSSA', value: 'nssa' },
]
const areaColumns = [
  { key: 'id', label: 'Area', placeholder: '0.0.0.1' },
  { key: 'type', label: 'Type', type: 'select', items: areaTypes },
  { key: 'no_summary', label: 'No summary', type: 'switch' },
]
const rangeColumns = computed(() => [
  { key: 'area', label: 'Area', placeholder: '0.0.0.1' },
  { key: 'prefix', label: 'Prefix', placeholder: example.value },
  { key: 'not_advertise', label: 'Not advertised', type: 'switch' },
  { key: 'cost', label: 'Cost', type: 'number', placeholder: 'highest inside' },
])
const summaryColumns = computed(() => [
  { key: 'prefix', label: 'Prefix', placeholder: example.value },
  { key: 'not_advertise', label: 'Not advertised', type: 'switch' },
])
const networkColumns = [
  { key: 'prefix', label: 'Prefix', placeholder: '10.0.0.0/24' },
  { key: 'area', label: 'Area', placeholder: '0.0.0.0' },
]

// Redistribution: one row per source, kept in cfg.redistribute while on.
const sources = [
  { source: 'connected', label: 'Connected', hint: 'The networks of the interfaces.' },
  {
    source: 'static',
    label: 'Static',
    hint: 'The static routes (Network > Routing > Static).',
  },
  { source: 'bgp', label: 'BGP', hint: "BGP's routes (Network > Routing > BGP)." },
  { source: 'isis', label: 'IS-IS', hint: "IS-IS's routes (Routing > IS-IS)." },
]
const redist = (source) => cfg.redistribute?.find((r) => r.source === source)
function setRedist(source, on) {
  const list = (cfg.redistribute ?? []).filter((r) => r.source !== source)
  if (on) list.push({ source, route_map: '', metric: 0, metric_type: 2 })
  cfg.redistribute = sources.flatMap((s) => list.filter((r) => r.source === s.source))
}
const metricTypes = [
  { label: 'type 2', value: 2 },
  { label: 'type 1', value: 1 },
]

// ----- Interfaces.
const ifaceItems = computed(() =>
  ifaceNames.value.filter(inVrf).map((n) => ({ label: ifaceText(n), value: n })),
)
const ifColumns = computed(() => [
  { key: 'name', label: 'Interface', format: (i) => ifaceText(i.name) },
  { key: 'area', label: 'Area', class: 'font-mono' },
  { key: 'passive', label: 'Passive' },
  { key: 'bfd', label: 'BFD' },
  { key: 'cost', label: 'Cost', format: (i) => (i.cost ? String(i.cost) : 'auto') },
  {
    key: 'network_type',
    label: 'Network type',
    format: (i) => i.network_type || 'the interface’s',
  },
  ...(v2.value
    ? [{ key: 'auth', label: 'MD5', format: (i) => (i.has_auth_key ? 'yes' : '') }]
    : []),
])
const ifFields = computed(() => [
  { key: 'name', label: 'Interface', type: 'select', items: ifaceItems.value, required: true },
  {
    key: 'area',
    label: 'Area',
    placeholder: '0.0.0.0',
    required: !v2.value,
    hint: v2.value
      ? 'Runs OSPF on all the IPv4 networks of the interface. Empty: only sets the options, for an interface a network statement covers.'
      : 'Runs OSPFv3 on the interface.',
  },
  {
    key: 'passive',
    label: 'Passive',
    type: 'switch',
    hint: "Announces the interface's networks but sends no hellos: no neighbours there.",
  },
  { key: 'cost', label: 'Cost', type: 'number', hint: '0: from the reference bandwidth.' },
  {
    key: 'hello_interval',
    label: 'Hello interval (s)',
    type: 'number',
    hint: '0: 10 s. Must match the neighbours.',
  },
  {
    key: 'dead_interval',
    label: 'Dead interval (s)',
    type: 'number',
    hint: '0: 40 s. Must match the neighbours.',
  },
  { key: 'priority', label: 'Priority', type: 'custom' },
  {
    key: 'network_type',
    label: 'Network type',
    type: 'select',
    nullable: true,
    text: true,
    items: [
      { label: 'broadcast', value: 'broadcast' },
      { label: 'point-to-point', value: 'point-to-point' },
    ],
    hint: "Empty: the interface's. Point-to-point skips the DR election (links, tunnels).",
  },
  ...(v2.value ? [{ key: 'auth_key', label: 'MD5 key', type: 'custom' }] : []),
  {
    key: 'bfd',
    label: 'BFD',
    type: 'switch',
    hint: 'Detects a lost neighbour with BFD, in a fraction of the dead interval, when the interface has BFD (Routing → BFD).',
  },
])
const ifDefaults = computed(() => ({
  version: props.version,
  name: '',
  area: '0.0.0.0',
  passive: false,
  cost: 0,
  hello_interval: 0,
  dead_interval: 0,
  priority: null,
  network_type: '',
  auth_key_id: 0,
  bfd: false,
}))
</script>

<template>
  <div class="space-y-4">
    <div class="card">
      <FormHeader :title="name">
        <UButton
          v-if="!readOnly"
          label="Save"
          :loading="saving"
          :disabled="!cfgForm.dirty()"
          @click="save"
        />
      </FormHeader>
      <p class="mb-4 max-w-3xl text-sm text-muted">
        {{ name }} ({{ v2 ? 'IPv4' : 'IPv6' }}) in this virtual firewall. The firewall lets OSPF in
        and out on its interfaces by itself.
        <template v-if="vrfName">
          This is VRF {{ vrfName }}'s {{ name }}, on the VRF's interfaces; its routes go in the
          VRF's table.
        </template>
      </p>
      <fieldset :disabled="readOnly" class="max-w-3xl space-y-3">
        <UFormField label="Enabled" :ui="inlineField" help="Starts the daemon; off stops it.">
          <USwitch v-model="cfg.enabled" />
        </UFormField>
        <UFormField
          label="Router id"
          :ui="inlineField"
          :help="
            v2
              ? 'An IPv4 address; empty: one is picked.'
              : 'An IPv4 address, also for OSPFv3; empty: an IPv4 address of the firewall is picked.'
          "
        >
          <UInput v-model="cfg.router_id" class="w-48" :ui="{ base: 'font-mono' }" />
        </UFormField>
        <UFormField
          label="Reference bandwidth"
          :ui="inlineField"
          help="Mbit/s of cost 1; an interface's cost follows from its speed. 0: 100 Mbit/s. Use the same on all routers."
        >
          <UInput v-model="cfg.reference_bandwidth" type="number" class="w-36" />
        </UFormField>
        <UFormField label="Log adjacency changes" :ui="inlineField">
          <USwitch v-model="cfg.log_adjacency_changes" />
        </UFormField>
        <UFormField
          label="Maximum paths"
          :ui="inlineField"
          help="Equal-cost paths installed; 0: the default."
        >
          <UInput v-model="cfg.maximum_paths" type="number" class="w-28" />
        </UFormField>
        <UFormField
          label="Default originate"
          :ui="inlineField"
          help="Announces a default route while the routing table has one, or always."
        >
          <div class="flex items-center gap-4">
            <USwitch v-model="cfg.default_originate" />
            <USwitch v-if="cfg.default_originate" v-model="cfg.default_always" label="Always" />
          </div>
        </UFormField>

        <div class="border-b border-default pt-2 pb-1 text-sm font-semibold">Areas</div>
        <UFormField
          label="Area types"
          :ui="inlineField"
          help="An area named by an interface or network is a normal one unless listed here. A stub area gets no external routes; no summary also keeps the other areas' routes out (a default route instead)."
        >
          <EntriesEditor
            v-model="cfg.areas"
            :columns="areaColumns"
            :new-entry="() => ({ id: '', type: 'stub', no_summary: false })"
            :disabled="readOnly"
            add-label="Add area"
            empty="All areas are normal."
          />
        </UFormField>
        <UFormField
          v-if="v2"
          label="Networks"
          :ui="inlineField"
          help="Runs OSPF on the interfaces with an address in the prefix: the other way to enable it than an interface's area. Both are not allowed."
        >
          <EntriesEditor
            v-model="cfg.networks"
            :columns="networkColumns"
            :new-entry="() => ({ prefix: '', area: '0.0.0.0' })"
            :disabled="readOnly"
            add-label="Add network"
            empty="No network statements; the interfaces below name their areas."
          />
        </UFormField>

        <div class="border-b border-default pt-2 pb-1 text-sm font-semibold">Summary addresses</div>
        <UFormField
          label="Area ranges"
          :ui="inlineField"
          help="On an area border router: the area's networks inside the prefix are announced to the other areas as the prefix alone, or not at all."
        >
          <EntriesEditor
            v-model="cfg.ranges"
            :columns="rangeColumns"
            :new-entry="() => ({ area: '', prefix: '', not_advertise: false, cost: 0 })"
            :disabled="readOnly"
            add-label="Add range"
            empty="No area ranges."
          />
        </UFormField>
        <UFormField
          label="External summaries"
          :ui="inlineField"
          help="The redistributed routes inside the prefix are announced as the prefix alone, or not at all."
        >
          <EntriesEditor
            v-model="cfg.summaries"
            :columns="summaryColumns"
            :new-entry="() => ({ prefix: '', not_advertise: false })"
            :disabled="readOnly"
            add-label="Add summary"
            empty="No external summaries."
          />
        </UFormField>

        <div class="border-b border-default pt-2 pb-1 text-sm font-semibold">Redistribute</div>
        <p class="text-sm text-muted">
          Announces these routes into OSPF as external routes.
          <InfoTip
            text="- A route map filters or changes them.
- Metric: their cost (empty: 20).
- Type 2 keeps the metric. Type 1 adds the path cost to this router."
          />
        </p>
        <UFormField
          v-for="s in sources"
          :key="s.source"
          :label="s.label"
          :help="s.hint"
          :ui="inlineField"
        >
          <div class="flex w-full flex-wrap items-center gap-2">
            <USwitch
              :model-value="!!redist(s.source)"
              @update:model-value="(on) => setRedist(s.source, on)"
            />
            <template v-if="redist(s.source)">
              <NameSelect
                :model-value="redist(s.source).route_map"
                class="min-w-40 flex-1"
                :items="objects.routeMapItems.value"
                :disabled="readOnly"
                placeholder="no route map"
                @update:model-value="(v) => (redist(s.source).route_map = v)"
              />
              <UInput
                :model-value="redist(s.source).metric || ''"
                type="number"
                class="w-28"
                placeholder="metric"
                :disabled="readOnly"
                @update:model-value="(v) => (redist(s.source).metric = Number(v) || 0)"
              />
              <USelect
                :model-value="redist(s.source).metric_type || 2"
                :items="metricTypes"
                class="w-28"
                :disabled="readOnly"
                @update:model-value="(v) => (redist(s.source).metric_type = v)"
              />
            </template>
          </div>
        </UFormField>
      </fieldset>
    </div>

    <CrudPage
      :title="`${name} interfaces`"
      :description="`The interfaces ${name} runs on, and their options. Link ends between virtual firewalls are interfaces too.`"
      :api="ospfInterfaces"
      :params="{ _vf: store.currentName, version }"
      :row-filter="(i) => inVrf(i.name)"
      :columns="ifColumns"
      :fields="ifFields"
      :defaults="ifDefaults"
      noun="interface"
      new-label="Add interface"
      :item-name="(i) => `${name} on interface ${ifaceText(i.name)}`"
    >
      <template #field-priority="{ form }">
        <UInput
          :model-value="form.priority ?? ''"
          type="number"
          class="w-28"
          placeholder="1"
          @update:model-value="(v) => (form.priority = v === '' || v == null ? null : Number(v))"
        />
        <span class="ms-2 text-sm text-muted">In the DR election; 0 never becomes DR.</span>
      </template>
      <template #field-auth_key="{ form }">
        <div class="flex w-full flex-wrap items-center gap-2">
          <SecretInput
            v-model="form.new_auth_key"
            class="min-w-48 flex-1"
            :disabled="form.clear_auth_key"
            :cleared="!!form.clear_auth_key"
            :set="!!form.has_auth_key"
            placeholder="none"
          />
          <span class="text-sm text-muted">key id</span>
          <UInput
            v-model.number="form.auth_key_id"
            type="number"
            class="w-20"
            placeholder="1"
            :disabled="form.clear_auth_key"
          />
          <USwitch v-if="form.has_auth_key" v-model="form.clear_auth_key" label="Remove" />
        </div>
      </template>
    </CrudPage>
  </div>
</template>
