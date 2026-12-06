<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
import TagsInput from '@/components/TagsInput.vue'
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useToast } from '@nuxt/ui/composables'
import AddrInput from '@/components/AddrInput.vue'
import CrudPage from '@/components/CrudPage.vue'
import DnsBlocklists from '@/components/DnsBlocklists.vue'
import DnsTemplates from '@/components/DnsTemplates.vue'
import DyndnsClientForm from '@/components/DyndnsClientForm.vue'
import DyndnsState from '@/components/DyndnsState.vue'
import FormHeader from '@/components/FormHeader.vue'
import NeedInstance from '@/components/NeedInstance.vue'
import SearchInput from '@/components/SearchInput.vue'
import ServiceRateLimit from '@/components/ServiceRateLimit.vue'
import {
  config,
  dnsUpdates as dyndnsClients,
  dnsUpdatesShallow,
  dnsZones,
  fromEntry,
  toEntry,
  vfPath,
  vfWithGlobals,
} from '@/api/config'
import { errMsg } from '@/api/http'
import { withLabel } from '@/composables/useInstanceRefs'
import { usePageForm } from '@/composables/useFormGuard'
import { useAuthStore } from '@/stores/auth'
import { useDeployStore } from '@/stores/deploy'
import { useInstanceStore } from '@/stores/instances'
import { DYNAMIC_ZONE, dynamicZoneLabel, zoneTypes } from '@/utils/dns'
import { inlineField } from '@/utils/form'
import { useSearch } from '@/utils/search'

const toast = useToast()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const store = useInstanceStore()
const deploy = useDeployStore()
onMounted(() => deploy.refresh())
const readOnly = computed(() => !auth.canEdit)
const templates = ref([])

// The DNS templates a zone can use: the instance's own and the global ones.
async function loadTemplates() {
  templates.value = await vfWithGlobals('dns-server/template').list()
}
watch(() => store.currentName, loadTemplates, { immediate: true })

// The DNS server: the virtual firewall's dns-server container (query_log its
// query-log), and per interface whether BIND answers on it and whether its
// DHCP lease gives the upstream servers.
const upstreams = [
  { label: 'Forward to DNS servers', value: 'forward' },
  { label: 'DNS servers from the DHCP lease on an interface', value: 'dhcp' },
  { label: 'Root servers (resolve itself)', value: 'root' },
]
const server = reactive({
  upstream: 'root',
  forwarders: [],
  forward_mode: 'first',
  allow_recursion: [],
  dnssec_validation: 'auto',
  query_log: { enabled: false, clients: [], names: [], types: [] },
  rate_limit: false,
  ifaces: [], // { name, label, description, ipv4_mode, dns_listen, dns_from_dhcp }
})
const serverForm = usePageForm(server)
const saving = ref(false)
let loaded = null // the rows as loaded, to save only what changed

async function load() {
  const id = store.currentName
  if (!id) return
  const inst = fromEntry(await config.get(vfPath()))
  const ifs = inst.interface ?? []
  loaded = { inst, ifs }
  const d = inst.dns_server ?? {}
  const q = d.query_log ?? {}
  Object.assign(server, {
    upstream: d.upstream || 'root',
    forwarders: d.forwarders ?? [],
    forward_mode: d.forward_mode || 'first',
    allow_recursion: d.allow_recursion ?? [],
    dnssec_validation: d.dnssec_validation || 'auto',
    query_log: {
      enabled: q.enabled ?? false,
      clients: q.clients ?? [],
      names: q.names ?? [],
      types: q.types ?? [],
    },
    rate_limit: d.rate_limit ?? false,
    ifaces: ifs.map((i) => ({
      name: i.name,
      label: i.label,
      description: i.description,
      ipv4_mode: i.ipv4_mode,
      dns_listen: !!i.dns_listen,
      dns_from_dhcp: !!i.dns_from_dhcp,
    })),
  })
  serverForm.mark()
}
watch(() => store.currentName, load, { immediate: true })

const fallback = computed({
  get: () => server.forward_mode !== 'only',
  set: (v) => (server.forward_mode = v ? 'first' : 'only'),
})
const dnssecValidation = computed({
  get: () => server.dnssec_validation !== 'no',
  set: (v) => (server.dnssec_validation = v ? 'auto' : 'no'),
})
const dhcpUpstream = computed(() => server.upstream === 'dhcp')
const { search: ifaceSearch, filtered: shownIfaces } = useSearch(
  () => server.ifaces,
  (i) => `${withLabel(i.label, i.name)} ${i.description}`,
)

// The interfaces that are DHCP clients, which can give the upstream servers.
const dhcpIfaces = computed(() => server.ifaces.filter((i) => i.ipv4_mode === 'dhcp'))
const { search: dhcpSearch, filtered: shownDhcpIfaces } = useSearch(
  () => dhcpIfaces.value,
  (i) => `${withLabel(i.label, i.name)} ${i.description}`,
)

// Only one interface gives the upstream servers.
function setFromDhcp(ifc, on) {
  for (const i of server.ifaces) i.dns_from_dhcp = on && i === ifc
}

// Query types offered for the query log filter; others can be typed.
const queryTypes = [
  'A',
  'AAAA',
  'ANY',
  'CNAME',
  'DS',
  'DNSKEY',
  'HTTPS',
  'MX',
  'NS',
  'PTR',
  'SOA',
  'SRV',
  'SVCB',
  'TXT',
]
const queryTypeItems = computed(() => [...new Set([...queryTypes, ...server.query_log.types])])
function addQueryType(item) {
  const t = item.trim().toUpperCase()
  if (t && !server.query_log.types.includes(t)) {
    server.query_log.types = [...server.query_log.types, t]
  }
}

const noForwarders = computed(() => server.upstream === 'forward' && !server.forwarders.length)

async function save() {
  if (noForwarders.value) {
    toast.add({ title: 'Forwarders: enter at least one DNS server', color: 'error' })
    return
  }
  saving.value = true
  try {
    // One change of the virtual firewall and its changed interfaces.
    const { ifaces, ...dns } = server
    const changed = ifaces.filter((i) => {
      const o = loaded.ifs.find((x) => x.name === i.name)
      return o && (!!o.dns_listen !== i.dns_listen || !!o.dns_from_dhcp !== i.dns_from_dhcp)
    })
    await config.patch(
      vfPath(),
      toEntry({
        dns_server: dns,
        ...(changed.length
          ? {
              interface: changed.map((i) => ({
                name: i.name,
                dns_listen: i.dns_listen,
                dns_from_dhcp: i.dns_from_dhcp,
              })),
            }
          : {}),
      }),
    )
    toast.add({ title: 'DNS server saved', color: 'success' })
    await Promise.all([load(), store.load()])
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  } finally {
    saving.value = false
  }
}

const typeLabel = (t) =>
  t === DYNAMIC_ZONE ? dynamicZoneLabel : (zoneTypes.find((x) => x.value === t)?.label ?? t)
// A forward-only zone has no records: Edit opens its form.
const forwardOnly = (z) => z.type === 'forward-only'
const dynamic = (z) => z.type === DYNAMIC_ZONE
// A zone's name opens its records; a DNS update's Edit opens its settings
// form instead.
const recordsLink = (z) =>
  dynamic(z)
    ? `/dns/dynamic/${encodeURIComponent(z.client_id)}`
    : forwardOnly(z)
      ? null
      : `/dns/zones/${encodeURIComponent(z.name)}`
const zoneLink = (z) => (dynamic(z) ? null : recordsLink(z))
async function editDynamic(z) {
  if (!dynamic(z)) return false
  const client = await dyndnsClients.get(z.client_id)
  if (readOnly.value) dynamicForm.value.openView(client)
  else dynamicForm.value.openEdit(client)
  return true
}

// The zones of the instance's DNS update clients are listed too, as dynamic
// zones; they live on another nameserver and open their records' page.
const zonesPage = ref(null)
const dynamicForm = ref(null)
const zonesApi = {
  ...dnsZones,
  list: async (params) => {
    const [zones, clients] = await Promise.all([dnsZones.list(params), dnsUpdatesShallow.list()])
    return [
      ...zones,
      ...clients.map((c) => ({
        id: `dyndns-${c.name}`,
        client_id: c.name,
        name: c.zone,
        type: DYNAMIC_ZONE,
        client_name: c.name,
        description: c.description || `DNS update ${c.name}`,
      })),
    ]
  },
}
const zoneColumns = [
  { key: 'name', label: 'Zone', class: 'font-mono font-medium' },
  { key: 'type', label: 'Type', format: (r) => typeLabel(r.type) },
  {
    key: 'template',
    label: 'DNS template',
    format: (r) => (forwardOnly(r) || dynamic(r) ? '' : (r.dns_template ?? 'built-in')),
  },
  { key: 'forwarders', label: 'Forwarders', format: (r) => (r.forwarders ?? []).join(', ') },
  { key: 'state', label: 'State', format: () => '' },
  { key: 'description', label: 'Description' },
]
const zoneFields = [
  // Records belong to forward zones only, so a zone keeps its type; its name can change.
  {
    key: 'type',
    label: 'Type',
    type: 'select',
    items: zoneTypes,
    disabled: (f) => !!f.id,
    hint: 'Cannot change once the zone exists.',
  },
  {
    key: 'name',
    label: 'Name',
    required: true,
    placeholder: 'home.arpa, or 192.168.1.0/24 for reverse',
  },
  {
    key: 'dns_template',
    label: 'DNS template',
    type: 'select',
    nullable: true,
    items: () => templates.value.map((t) => ({ label: t.name, value: t.name })),
    hint: 'SOA, NS and default TTL come from the template. —: built-in (NS localhost).',
    show: (f) => !forwardOnly(f),
  },
  {
    key: 'forwarders',
    label: 'Forwarders',
    type: 'addrs',
    required: true,
    placeholder: '172.25.130.32',
    hint: 'The DNS servers the queries for this zone are sent to: addresses or named hosts.',
    show: forwardOnly,
  },
  { key: 'description', label: 'Description' },
]
const zoneDefaults = () => ({
  type: 'forward',
  dns_template: templates.value[0]?.name ?? null,
  forwarders: [],
})

const tabs = [
  { label: 'DNS zones', value: 'zones', slot: 'zones', icon: 'i-lucide-globe' },
  { label: 'DNS templates', value: 'templates', slot: 'templates', icon: 'i-lucide-file-cog' },
  { label: 'DNS server', value: 'server', slot: 'server', icon: 'i-lucide-server' },
  { label: 'Blocklists', value: 'blocklists', slot: 'blocklists', icon: 'i-lucide-shield-ban' },
]
// The tab is in the URL (?tab=server), so links can open one.
const tab = computed({
  get: () => (tabs.some((t) => t.value === route.query.tab) ? route.query.tab : 'zones'),
  set: (v) => router.replace({ query: { ...route.query, tab: v === 'zones' ? undefined : v } }),
})
</script>

<template>
  <NeedInstance>
    <UTabs v-model="tab" :items="tabs" :unmount-on-hide="false">
      <template #zones>
        <div class="space-y-4 pt-2">
          <CrudPage
            ref="zonesPage"
            title="DNS zones"
            noun="DNS zone"
            description="Zones served by this virtual firewall's DNS server (BIND). Names of IPAM addresses go into the matching forward zone; PTRs in reverse zones are generated. Open a zone to edit its records. A forward-only zone has no records: its queries go to its forwarders. A DNS update keeps the A and AAAA records of a name in a zone on another server following an interface's addresses, at the zone's primary server (RFC 2136) or through a DNS hosting provider's API."
            :api="zonesApi"
            :params="{ _vf: store.currentName }"
            :columns="zoneColumns"
            :fields="zoneFields"
            :defaults="zoneDefaults"
            :edit-to="zoneLink"
            :edit-row="(z) => dynamic(z) && (editDynamic(z), true)"
            new-label="New zone"
          >
            <template #toolbar>
              <UButton
                v-if="!readOnly"
                icon="i-lucide-plus"
                label="New DNS update"
                color="neutral"
                variant="outline"
                @click="dynamicForm.openCreate()"
              />
            </template>
            <template #cell-state="{ row }">
              <DyndnsState v-if="dynamic(row)" :name="row.client_name" />
            </template>
            <template #cell-name="{ row }">
              <RouterLink
                v-if="recordsLink(row)"
                class="font-mono font-medium text-primary"
                :to="recordsLink(row)"
              >
                {{ row.name }}
              </RouterLink>
              <span v-else class="font-mono font-medium">{{ row.name }}</span>
            </template>
          </CrudPage>
          <DyndnsClientForm ref="dynamicForm" @changed="zonesPage.reload()" />
        </div>
      </template>

      <template #templates>
        <DnsTemplates @changed="loadTemplates" />
      </template>

      <template #blocklists>
        <DnsBlocklists :active="tab === 'blocklists'" />
      </template>

      <template #server>
        <div class="pt-2">
          <div class="card">
            <form @submit.prevent="save">
              <FormHeader title="DNS server">
                <UButton v-if="!readOnly" type="submit" :loading="saving">Save</UButton>
              </FormHeader>

              <!-- Outside the form's fieldset, so a viewer can search too. -->
              <div class="pt-3">
                <div class="mb-2">
                  <SearchInput v-model="ifaceSearch" />
                </div>
                <fieldset :disabled="readOnly" class="min-w-0 overflow-x-auto">
                  <table class="w-full text-sm">
                    <thead>
                      <tr class="border-b border-default text-left text-xs text-muted">
                        <th class="py-1 pr-4 font-medium">Interface</th>
                        <th class="pr-4 font-medium">Description</th>
                        <th class="pr-4 font-medium">Respond to DNS queries</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr
                        v-for="i in shownIfaces"
                        :key="i.name"
                        class="border-b border-default last:border-0"
                      >
                        <td class="py-1 pr-4 font-mono">{{ withLabel(i.label, i.name) }}</td>
                        <td class="py-1 pr-4">{{ i.description }}</td>
                        <td class="py-1 pr-4">
                          <USwitch
                            v-model="i.dns_listen"
                            :aria-label="`Respond to DNS queries on ${i.name}`"
                          />
                        </td>
                      </tr>
                      <tr v-if="!shownIfaces.length">
                        <td colspan="3" class="py-2 text-muted">
                          {{
                            server.ifaces.length
                              ? 'No interface matches.'
                              : 'This virtual firewall has no interfaces.'
                          }}
                        </td>
                      </tr>
                    </tbody>
                  </table>
                </fieldset>
              </div>
              <fieldset :disabled="readOnly" class="mt-3 space-y-3">
                <ServiceRateLimit v-model="server.rate_limit" service="DNS server" />
              </fieldset>

              <h2 class="border-b border-default pb-1 mt-8 mb-2 text-xl font-semibold">
                DNS resolver
              </h2>
              <p class="mb-4 text-sm text-muted">
                Who resolves the names that are not in this virtual firewall's zones.
              </p>
              <fieldset :disabled="readOnly" class="space-y-3">
                <UFormField label="Upstream DNS" :ui="inlineField">
                  <URadioGroup v-model="server.upstream" :items="upstreams" />
                </UFormField>
              </fieldset>

              <!-- Outside the form's fieldset, so a viewer can search too. -->
              <div v-if="dhcpUpstream" class="pt-3">
                <div class="mb-2">
                  <SearchInput v-model="dhcpSearch" />
                </div>
                <fieldset :disabled="readOnly" class="min-w-0 overflow-x-auto">
                  <table class="w-full text-sm">
                    <thead>
                      <tr class="border-b border-default text-left text-xs text-muted">
                        <th class="py-1 pr-4 font-medium">Interface</th>
                        <th class="pr-4 font-medium">Description</th>
                        <th class="font-medium">Use DNS from DHCP</th>
                      </tr>
                    </thead>
                    <tbody>
                      <tr
                        v-for="i in shownDhcpIfaces"
                        :key="i.name"
                        class="border-b border-default last:border-0"
                      >
                        <td class="py-1 pr-4 font-mono">{{ withLabel(i.label, i.name) }}</td>
                        <td class="py-1 pr-4">{{ i.description }}</td>
                        <td class="py-1">
                          <USwitch
                            :model-value="i.dns_from_dhcp"
                            :aria-label="`Use DNS servers from the DHCP lease on ${i.name}`"
                            @update:model-value="(v) => setFromDhcp(i, v)"
                          />
                        </td>
                      </tr>
                      <tr v-if="dhcpIfaces.length && !shownDhcpIfaces.length">
                        <td colspan="3" class="py-2 text-muted">No interface matches.</td>
                      </tr>
                    </tbody>
                  </table>
                  <p v-if="dhcpUpstream && !dhcpIfaces.length" class="mt-2 text-sm text-warning">
                    No interface gets its IPv4 address from DHCP. Make one a DHCP client under
                    Interfaces, or pick another upstream.
                  </p>
                  <p
                    v-else-if="dhcpUpstream && !server.ifaces.some((i) => i.dns_from_dhcp)"
                    class="mt-2 text-sm text-warning"
                  >
                    Choose the interface whose DHCP lease gives the DNS servers.
                  </p>
                </fieldset>
              </div>

              <fieldset :disabled="readOnly" class="mt-3 space-y-3">
                <UFormField
                  v-if="server.upstream === 'forward'"
                  label="Forwarders"
                  required
                  :error="noForwarders && 'Enter at least one DNS server.'"
                  :ui="inlineField"
                >
                  <AddrInput v-model="server.forwarders" multiple placeholder="9.9.9.9" />
                </UFormField>
                <UFormField
                  v-if="server.upstream !== 'root'"
                  label="Fall back to the root servers"
                  help="When the upstream servers don't answer. Off: never ask anyone else."
                  :ui="inlineField"
                >
                  <USwitch v-model="fallback" />
                </UFormField>
                <UFormField
                  label="Allow recursion from"
                  help="Empty: the networks of the interfaces it Responds on."
                  :ui="inlineField"
                >
                  <AddrInput
                    v-model="server.allow_recursion"
                    multiple
                    placeholder="192.168.0.0/16"
                  />
                </UFormField>
                <UFormField
                  label="DNSSEC validation"
                  help="Check the signatures of signed zones, with the built-in root key. Off: answers are not validated; turn it off only if an upstream breaks DNSSEC."
                  :ui="inlineField"
                >
                  <USwitch v-model="dnssecValidation" />
                </UFormField>
              </fieldset>

              <h2 class="border-b border-default pb-1 mt-8 mb-2 text-xl font-semibold">
                Query logging
              </h2>
              <p class="mb-4 text-sm text-muted">
                Log the queries the DNS server answers, shown under DNS queries in the log panel.
                Each filter left empty matches any query; a query is shown when it matches all of
                them.
              </p>
              <fieldset :disabled="readOnly" class="space-y-3">
                <UFormField label="Log queries" :ui="inlineField">
                  <USwitch v-model="server.query_log.enabled" />
                </UFormField>
                <template v-if="server.query_log.enabled">
                  <UFormField
                    label="Clients"
                    help="Only queries from these addresses or prefixes."
                    :ui="inlineField"
                  >
                    <AddrInput
                      v-model="server.query_log.clients"
                      multiple
                      placeholder="192.168.1.0/24"
                    />
                  </UFormField>
                  <UFormField
                    label="Names"
                    help="Only queries for these domains and the names below them."
                    :ui="inlineField"
                  >
                    <TagsInput v-model="server.query_log.names" placeholder="example.com" />
                  </UFormField>
                  <UFormField
                    label="Query types"
                    help="Only queries of these types."
                    :ui="inlineField"
                  >
                    <UInputMenu
                      v-model="server.query_log.types"
                      multiple
                      create-item
                      class="w-full"
                      :items="queryTypeItems"
                      placeholder="A, AAAA"
                      @create="addQueryType"
                    />
                  </UFormField>
                </template>
              </fieldset>

              <h2 class="border-b border-default pb-1 mt-8 mb-2 text-xl font-semibold">
                DNS authoritative server
              </h2>
              <p class="text-sm text-muted">
                Will answer for the zones under the
                <RouterLink to="/dns" class="text-primary">DNS zones</RouterLink> tab.
              </p>
            </form>
          </div>
        </div>
      </template>
    </UTabs>
  </NeedInstance>
</template>
