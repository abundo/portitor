<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<!-- OpenVPN: the virtual firewall's OpenVPN servers (interfaces of kind
     openvpn, one picked at a time), their connected clients, and client
     configs. Users log in with
     their password, as to the GUI: the directory's (Admin → Directory), and
     with two-factor login on a code from their authenticator app. -->
<script setup>
import InfoTip from '@/components/InfoTip.vue'
import { computed, reactive, ref, watch } from 'vue'
import { useToast } from '@nuxt/ui/composables'
import { useRoute, useRouter } from 'vue-router'
import AutoRefreshButton from '@/components/AutoRefreshButton.vue'
import FormHeader from '@/components/FormHeader.vue'
import NameSelect from '@/components/NameSelect.vue'
import NeedInstance from '@/components/NeedInstance.vue'
import SearchInput from '@/components/SearchInput.vue'
import TagsInput from '@/components/TagsInput.vue'
import { api } from '@/api'
import {
  certificatesOf,
  config,
  saveVPNInterface,
  vfApi,
  vpnInterfaces,
  vpnPath,
} from '@/api/config'
import { errMsg } from '@/api/http'
import { withLabel } from '@/composables/useInstanceRefs'
import { useAutoRefresh } from '@/composables/useAutoRefresh'
import { confirmDiscard, useFormGuard, usePageForm } from '@/composables/useFormGuard'
import { useAuthStore } from '@/stores/auth'
import { useInstanceStore } from '@/stores/instances'
import { bytes } from '@/utils/bytes'
import { inlineField, wideModal } from '@/utils/form'
import { useSearch, valuesText } from '@/utils/search'
import { ago, datetime } from '@/utils/time'

const toast = useToast()
const auth = useAuthStore()
const store = useInstanceStore()
const route = useRoute()
const router = useRouter()
const readOnly = computed(() => !auth.canEdit)

const tabs = [
  { label: 'OpenVPN info', value: 'info', slot: 'info', icon: 'i-lucide-info' },
  { label: 'OpenVPN config', value: 'config', slot: 'config', icon: 'i-lucide-settings' },
]
const tab = computed({
  get: () => (tabs.some((t) => t.value === route.query.tab) ? route.query.tab : 'info'),
  set: (v) => router.replace({ query: { ...route.query, tab: v === 'info' ? undefined : v } }),
})

// ----- The servers: the instance's interfaces of kind openvpn; the page
// shows the one picked (selectedName).
const servers = ref([])
const selectedName = ref(null)
const server = computed(() => servers.value.find((s) => s.name === selectedName.value) ?? null)
const serverItems = computed(() =>
  servers.value.map((s) => ({
    label: withLabel(s.label, s.name) + (s.enabled ? '' : ' (disabled)'),
    value: s.name,
  })),
)
const ifaceRows = ref([])
const certs = ref([])
const roles = ref([])
const keys = [
  'label',
  'description',
  'enabled',
  'addresses',
  'ovpn_tcp_addresses',
  'mtu',
  'ovpn_mode',
  'ovpn_port',
  'ovpn_listen',
  'ovpn_certificate',
  'ovpn_host',
  'ovpn_role',
  'ovpn_routes',
  'ovpn_redirect_gateway',
  'ovpn_dns',
  'ovpn_dns_domain',
  'ovpn_client_to_client',
  'ovpn_two_factor',
]
const form = reactive({})
const pageForm = usePageForm(form)
const saving = ref(false)
const NONE = 0 // no certificate or role: the leaf unset
// The server is the virtual firewall's openvpn interface with its vpn
// openvpn entry's settings (ovpn_*); it names its certificate and role.
const interfaces = vfApi('interface')
const OFF = 'off' // no two-factor login, '' in the configuration (a select item can't be '')

async function load(select) {
  const id = store.currentName
  if (!id) return
  const [ifs, list, cs] = await Promise.all([
    interfaces.list(),
    vpnInterfaces('openvpn'),
    certificatesOf(() => id).list(),
  ])
  ifaceRows.value = ifs
  certs.value = cs.filter((c) => !c.is_ca)
  // The roles are a global admin's to see.
  roles.value = auth.isAdmin ? await api.roles().catch(() => []) : []
  servers.value = list
  if (select) selectedName.value = select
  if (!list.some((s) => s.name === selectedName.value)) selectedName.value = list[0]?.name ?? null
  fillForm()
}
// fillForm puts the picked server's settings in the form.
function fillForm() {
  for (const k of keys) delete form[k]
  if (server.value) {
    for (const k of keys) form[k] = JSON.parse(JSON.stringify(server.value[k] ?? null))
    form.addresses ??= []
    form.ovpn_tcp_addresses ??= []
    form.ovpn_routes ??= []
    form.ovpn_dns ??= []
    form.ovpn_certificate ??= NONE
    form.ovpn_role ??= NONE
    form.ovpn_two_factor ||= OFF
  }
  pageForm.mark()
}
watch(
  () => store.currentName,
  () => load(),
  { immediate: true },
)
// Another server: its settings, once the changes to this one are saved or
// discarded.
async function pick(name) {
  if (name === selectedName.value) return
  if (!(await confirmDiscard())) return
  selectedName.value = name
  fillForm()
}

// What a new server takes: the first free name, port and tunnel prefixes
// (10.8/10.9 for the first, 10.10/10.11 for the next, ...).
function nextFree() {
  const names = new Set(ifaceRows.value.map((i) => i.name))
  let n = 0
  while (names.has(`ovpn${n}`)) n++
  const ports = new Set(servers.value.map((s) => s.ovpn_port))
  let port = 1194
  while (ports.has(port)) port++
  const used = ifaceRows.value
    .flatMap((i) => [...(i.addresses ?? [])])
    .concat(servers.value.flatMap((s) => s.ovpn_tcp_addresses ?? []))
    .map((a) => a.split('.').slice(0, 2).join('.'))
  let b = 8
  while (used.includes(`10.${b}`) || used.includes(`10.${b + 1}`)) b += 2
  return { name: `ovpn${n}`, port, address: `10.${b}.0.1/24`, tcp_address: `10.${b + 1}.0.1/24` }
}

const modeItems = [
  { label: 'Adaptive: UDP, and TCP where UDP is blocked', value: 'adaptive' },
  { label: 'UDP only', value: 'udp' },
  { label: 'TCP only', value: 'tcp' },
]
// Adaptive: a UDP and a TCP process, each with its own tunnel addresses.
const adaptive = computed(() => form.ovpn_mode === 'adaptive')
const certItems = computed(() => [
  { label: '—', value: NONE },
  ...certs.value.map((c) => ({
    label: c.name,
    value: c.name,
    description: (c.domains ?? []).join(', '),
  })),
])
const twoFactorItems = [
  { label: 'Off: the password alone', value: OFF },
  { label: 'For the users with two-factor login on', value: 'user' },
  { label: 'Required: users without it are refused', value: 'required' },
]
const roleItems = computed(() => [
  { label: 'Any user of the directory', value: NONE },
  ...roles.value.map((r) => ({ label: r.name, value: r.name, description: r.description })),
])
const listenItems = computed(() =>
  ifaceRows.value
    .filter((i) => i.type !== 'openvpn')
    .map((i) => ({ label: withLabel(i.label, i.name), value: i.name })),
)

// ----- New VPN: the remote-access server, set up in one dialog. Users dial
// in with their GUI password; the clients get addresses of the tunnel prefixes.
const newOpen = ref(false)
const newSaving = ref(false)
const newForm = reactive({})
const newGuard = useFormGuard(newForm, newOpen)
async function openNewVPN() {
  if (!(await confirmDiscard())) return
  const free = nextFree()
  Object.assign(newForm, {
    name: free.name,
    label: '',
    mode: 'adaptive',
    port: free.port,
    address: free.address,
    tcp_address: free.tcp_address,
    certificate: certs.value[0]?.name ?? NONE,
    host: '',
    redirect_gateway: false,
    routes: [],
    dns: [],
  })
  newOpen.value = true
}
async function saveNewVPN() {
  newSaving.value = true
  const f = newForm
  const hasCert = f.certificate !== NONE
  try {
    await saveVPNInterface('openvpn', f.name, {
      type: 'openvpn',
      enabled: hasCert,
      label: f.label || 'Remote access',
      ipv4_mode: 'static',
      addresses: [f.address],
      ovpn_tcp_addresses: f.mode === 'adaptive' ? [f.tcp_address] : [],
      ovpn_mode: f.mode,
      ovpn_port: Number(f.port) || 1194,
      ...(hasCert ? { ovpn_certificate: f.certificate } : {}),
      ovpn_host: f.host,
      ovpn_redirect_gateway: f.redirect_gateway,
      ovpn_routes: [...f.routes],
      ovpn_dns: [...f.dns],
    })
    newOpen.value = false
    toast.add({
      title: `Created ${f.name}`,
      description:
        (hasCert ? '' : 'Choose its certificate and enable it on the OpenVPN config tab. ') +
        `Allow the clients' traffic with firewall rules on ${f.name}, commit, then hand out the client config.`,
      color: 'success',
    })
    await load(f.name)
  } catch (err) {
    toast.add({ title: errMsg(err, 'Create failed'), color: 'error' })
  } finally {
    newSaving.value = false
  }
}

// A server with the defaults, disabled, to fill in on this tab.
async function createBlank() {
  if (!(await confirmDiscard())) return
  saving.value = true
  const free = nextFree()
  try {
    await saveVPNInterface('openvpn', free.name, {
      type: 'openvpn',
      enabled: false,
      ipv4_mode: 'static',
      addresses: [free.address],
      ovpn_tcp_addresses: [free.tcp_address],
      ovpn_mode: 'adaptive',
      ovpn_port: free.port,
    })
    toast.add({
      title: `OpenVPN interface ${free.name} added; choose its certificate and enable it.`,
      color: 'success',
    })
    await load(free.name)
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  } finally {
    saving.value = false
  }
}

async function save() {
  saving.value = true
  try {
    const body = { ...form }
    if (body.ovpn_certificate === NONE) body.ovpn_certificate = null
    if (body.ovpn_role === NONE) body.ovpn_role = null
    if (body.ovpn_two_factor === OFF) body.ovpn_two_factor = ''
    // Merged: the form holds the server's leaves, not the interface's all.
    await saveVPNInterface('openvpn', server.value.name, body)
    toast.add({ title: 'OpenVPN saved; commit to apply it.', color: 'success' })
    await load(server.value.name)
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  } finally {
    saving.value = false
  }
}

// ----- Info: the processes and their clients, every 10 s.
const status = ref({ servers: [] })
const statusLoading = ref(false)
async function loadStatus() {
  statusLoading.value = true
  try {
    status.value = await api.agentOpenvpn()
  } catch {
    // shown as not running
  } finally {
    statusLoading.value = false
  }
}
const auto = useAutoRefresh(loadStatus, { seconds: 10, active: () => tab.value === 'info' })

const processes = computed(() =>
  (status.value.servers ?? []).filter(
    (s) => s.instance === store.current?.name && s.interface === server.value?.name,
  ),
)
const clients = computed(() =>
  processes.value.flatMap((p) => (p.clients ?? []).map((c) => ({ ...c, proto: p.proto }))),
)
const { search: clientSearch, filtered: shownClients } = useSearch(clients, (c) =>
  valuesText(c.user, c.real_address, c.address, c.address6, c.proto, c.source, c.cipher),
)
const certName = computed(() => server.value?.ovpn_certificate ?? '')
const infoRows = computed(() => {
  const s = server.value
  if (!s) return []
  const login = s.ovpn_role
    ? `members of role ${s.ovpn_role}, and of its groups`
    : s.ovpn_require_role
      ? 'no one: its required role is gone'
      : 'any user of the directory'
  return [
    ['Interface', withLabel(s.label, s.name)],
    ['Enabled', s.enabled ? 'yes' : 'no'],
    ['Mode', modeItems.find((m) => m.value === s.ovpn_mode)?.label ?? s.ovpn_mode],
    ['Port', String(s.ovpn_port)],
    ['Listens on', s.ovpn_listen || 'any interface'],
    ['Certificate', certName.value || '— (none chosen)'],
    ...(s.ovpn_mode === 'adaptive'
      ? [
          ['UDP tunnel addresses', (s.addresses ?? []).join(', ') || '—'],
          ['TCP tunnel addresses', (s.ovpn_tcp_addresses ?? []).join(', ') || '—'],
        ]
      : [['Addresses', (s.addresses ?? []).join(', ') || '—']]),
    ['Logins', login],
    [
      'Two-factor code',
      twoFactorItems.find((t) => t.value === (s.ovpn_two_factor || OFF))?.label ??
        s.ovpn_two_factor,
    ],
    ...processes.value.map((p) => [
      `Process (${p.proto.toUpperCase()})`,
      p.connected
        ? `running on ${p.device}, ${p.clients.length} client${p.clients.length === 1 ? '' : 's'}`
        : p.error || 'not running',
    ]),
  ]
})

// ----- The client config.
const cfgOpen = ref(false)
const cfg = ref({ config: '', filename: '', warnings: [] })
async function showConfig() {
  try {
    cfg.value = await config.view(vpnPath('openvpn', server.value.name), 'client-config')
    cfgOpen.value = true
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}
function copy(text) {
  navigator.clipboard?.writeText(text)
  toast.add({ title: 'Copied', color: 'success' })
}
function downloadConfig() {
  const url = URL.createObjectURL(
    new Blob([cfg.value.config], { type: 'application/x-openvpn-profile' }),
  )
  const a = document.createElement('a')
  a.href = url
  a.download = cfg.value.filename
  a.click()
  URL.revokeObjectURL(url)
}
</script>

<template>
  <NeedInstance>
    <UTabs v-model="tab" :items="tabs" :unmount-on-hide="false">
      <template #info>
        <div class="space-y-4 pt-2">
          <div v-if="!server" class="card">
            <UAlert
              icon="i-lucide-shield-check"
              title="No OpenVPN server in this virtual firewall"
              description="Create one on the OpenVPN config tab."
            />
          </div>
          <template v-else>
            <div class="card space-y-3">
              <div class="flex flex-wrap items-center justify-between gap-3">
                <div class="flex items-center gap-2">
                  <div class="text-lg font-semibold">OpenVPN server</div>
                  <USelect
                    v-if="servers.length > 1"
                    :model-value="selectedName"
                    :items="serverItems"
                    class="w-56"
                    @update:model-value="pick"
                  />
                </div>
                <div class="flex gap-2">
                  <UButton
                    v-if="auth.canEdit"
                    color="neutral"
                    variant="outline"
                    icon="i-lucide-file-down"
                    label="Client config"
                    @click="showConfig"
                  />
                  <AutoRefreshButton :auto="auto" :loading="statusLoading" />
                </div>
              </div>
              <table class="text-sm">
                <tbody>
                  <tr v-for="[k, v] in infoRows" :key="k">
                    <td class="py-1 pr-6 align-top text-muted">{{ k }}</td>
                    <td class="py-1">{{ v }}</td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div class="card">
              <div class="mb-2 text-lg font-semibold">Connected clients</div>
              <SearchInput v-model="clientSearch" class="mb-2" />
              <div class="overflow-x-auto">
                <table class="w-full text-sm">
                  <thead>
                    <tr class="text-left text-muted">
                      <th class="py-1 pr-3">User</th>
                      <th class="py-1 pr-3">From</th>
                      <th class="py-1 pr-3">Tunnel addresses</th>
                      <th class="py-1 pr-3">Protocol</th>
                      <th class="py-1 pr-3">Connected</th>
                      <th class="py-1 pr-3">Received</th>
                      <th class="py-1 pr-3">Sent</th>
                      <th class="py-1 pr-3">Checked by</th>
                      <th class="py-1 pr-3">Cipher</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr
                      v-for="c in shownClients"
                      :key="`${c.proto}-${c.id}`"
                      class="border-t border-default align-top"
                    >
                      <td class="py-1 pr-3 font-medium">{{ c.user }}</td>
                      <td class="py-1 pr-3 font-mono text-xs">{{ c.real_address }}</td>
                      <td class="py-1 pr-3 font-mono text-xs">
                        <div v-if="c.address">{{ c.address }}</div>
                        <div v-if="c.address6">{{ c.address6 }}</div>
                      </td>
                      <td class="py-1 pr-3 text-xs">{{ c.proto.toUpperCase() }}</td>
                      <td class="py-1 pr-3 text-xs" :title="datetime(c.since)">
                        {{ ago(c.since) }}
                      </td>
                      <td class="py-1 pr-3 text-xs">{{ bytes(c.rx_bytes) }}</td>
                      <td class="py-1 pr-3 text-xs">{{ bytes(c.tx_bytes) }}</td>
                      <td class="py-1 pr-3 text-xs">{{ c.source || '—' }}</td>
                      <td class="py-1 pr-3 text-xs">{{ c.cipher || '—' }}</td>
                    </tr>
                    <tr v-if="!shownClients.length">
                      <td colspan="9" class="py-2 text-muted">No clients.</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </template>
        </div>
      </template>

      <template #config>
        <div class="space-y-4 pt-2">
          <div v-if="server" class="card flex flex-wrap items-center gap-2">
            <span class="text-sm text-muted">Server</span>
            <USelect
              :model-value="selectedName"
              :items="serverItems"
              class="w-56"
              @update:model-value="pick"
            />
            <template v-if="auth.canEdit">
              <UButton
                class="ml-auto"
                icon="i-lucide-plus"
                label="New remote-access VPN"
                @click="openNewVPN"
              />
              <UButton
                color="neutral"
                variant="outline"
                icon="i-lucide-plus"
                label="New VPN (blank)"
                :loading="saving"
                @click="createBlank"
              />
            </template>
          </div>
          <div v-if="!server" class="card space-y-3">
            <UAlert
              icon="i-lucide-shield-check"
              title="No OpenVPN server in this virtual firewall"
              description="Create a remote-access VPN: users dial in with their name and password."
            />
            <div v-if="auth.canEdit" class="flex flex-wrap gap-2">
              <UButton icon="i-lucide-plus" label="New remote-access VPN" @click="openNewVPN" />
              <UButton
                color="neutral"
                variant="outline"
                icon="i-lucide-plus"
                label="New VPN (blank)"
                :loading="saving"
                @click="createBlank"
              />
            </div>
          </div>
          <div v-else class="card">
            <form @submit.prevent="save">
              <FormHeader :title="`OpenVPN server ${withLabel(server.label, server.name)}`">
                <UButton
                  v-if="!readOnly"
                  type="submit"
                  :loading="saving"
                  :disabled="!pageForm.dirty()"
                  >Save</UButton
                >
              </FormHeader>
              <p class="mb-4 text-sm text-muted">
                Remote users log in with their user name and password, over IPv4 or IPv6. The
                firewall opens the port automatically; what clients reach is up to the firewall
                rules on {{ server.name }}.
              </p>
              <fieldset :disabled="readOnly" class="space-y-3">
                <UFormField label="Enabled" :ui="inlineField">
                  <USwitch v-model="form.enabled" />
                </UFormField>
                <UFormField label="Label" :ui="inlineField">
                  <UInput v-model="form.label" class="w-full" placeholder="VPN" />
                </UFormField>
                <UFormField label="Description" :ui="inlineField">
                  <UInput v-model="form.description" class="w-full" />
                </UFormField>
                <UFormField label="Mode" :ui="inlineField">
                  <USelect v-model="form.ovpn_mode" :items="modeItems" class="w-full" />
                </UFormField>
                <UFormField
                  :label="adaptive ? 'UDP tunnel addresses' : 'Tunnel addresses'"
                  :help="`The firewall's address in the ${adaptive ? 'UDP clients’ ' : ''}tunnel, one IPv4 and/or one IPv6, with the prefix length: 10.8.0.1/24, fd00:8::1/64. Clients get the other addresses of the prefixes. IPv4 /16 to /30, IPv6 /64 is usual.`"
                  :ui="inlineField"
                >
                  <TagsInput
                    v-model="form.addresses"
                    class="w-full font-mono"
                    placeholder="10.8.0.1/24"
                    :disabled="readOnly"
                  />
                </UFormField>
                <UFormField
                  v-if="adaptive"
                  label="TCP tunnel addresses"
                  help="The firewall's address in the TCP clients' tunnel, as for UDP, in other prefixes: 10.9.0.1/24, fd00:9::1/64. Each side's clients get a route to the other's."
                  :ui="inlineField"
                >
                  <TagsInput
                    v-model="form.ovpn_tcp_addresses"
                    class="w-full font-mono"
                    placeholder="10.9.0.1/24"
                    :disabled="readOnly"
                  />
                </UFormField>
                <UFormField
                  label="Port"
                  help="UDP and TCP; opened automatically on the listen interface."
                  :ui="inlineField"
                >
                  <UInput v-model.number="form.ovpn_port" type="number" class="w-40" />
                </UFormField>
                <UFormField
                  label="Listen interface"
                  help="Where clients come in, the WAN; —: any interface."
                  :ui="inlineField"
                >
                  <NameSelect
                    v-model="form.ovpn_listen"
                    :items="listenItems"
                    :disabled="readOnly"
                  />
                </UFormField>
                <UFormField
                  label="Certificate"
                  help="The server's, from Certificates (an ACME certificate is renewed and OpenVPN restarted). Clients check it by its common name."
                  :ui="inlineField"
                >
                  <USelect v-model="form.ovpn_certificate" :items="certItems" class="w-full" />
                </UFormField>
                <UFormField
                  label="Public host"
                  help="The name or address clients connect to, in their config; empty: the certificate's name."
                  :ui="inlineField"
                >
                  <UInput
                    v-model="form.ovpn_host"
                    class="w-full font-mono"
                    placeholder="vpn.example.com"
                  />
                </UFormField>
              </fieldset>

              <h2 class="border-b border-default pb-1 mt-8 mb-2 text-xl font-semibold">Logins</h2>
              <fieldset :disabled="readOnly" class="space-y-3">
                <p class="text-sm text-muted">
                  Users log in with the same name and password as the GUI.
                  <InfoTip
                    text="- Local users are checked here.
- Directory users are checked at the directory servers (Admin → Directory). New ones are added to Users."
                  />
                </p>
                <UFormField
                  label="Two-factor code"
                  help="Asks for a code from the user's authenticator app after the password: the one they set up for the GUI (My settings → Two-factor login); recovery codes don't work here. Users need the client config again. A change of a user's two-factor login takes effect at the next commit."
                  :ui="inlineField"
                >
                  <USelect v-model="form.ovpn_two_factor" :items="twoFactorItems" class="w-full" />
                </UFormField>
                <UFormField
                  v-if="auth.isAdmin"
                  label="Required role"
                  help="Only the role's members may log in, and the directory users in a group mapped to it (Admin → Directory → Authorization)."
                  :ui="inlineField"
                >
                  <USelect v-model="form.ovpn_role" :items="roleItems" class="w-full" />
                </UFormField>
                <p v-else class="text-xs text-muted">
                  Only the members of this virtual firewall's role log in.
                </p>
              </fieldset>

              <h2 class="border-b border-default pb-1 mt-8 mb-2 text-xl font-semibold">Clients</h2>
              <fieldset :disabled="readOnly" class="space-y-3">
                <UFormField
                  label="Routes"
                  help="Networks the clients reach through the tunnel: 192.168.1.0/24, fd00:1::/64."
                  :ui="inlineField"
                >
                  <TagsInput
                    v-model="form.ovpn_routes"
                    class="w-full font-mono"
                    placeholder="192.168.1.0/24"
                    :disabled="readOnly"
                  />
                </UFormField>
                <UFormField
                  label="All traffic through the tunnel"
                  help="The clients' default route (and IPv6's, or IPv6 blocked without an IPv6 address here). Masquerade it with a NAT rule out of the WAN."
                  :ui="inlineField"
                >
                  <USwitch v-model="form.ovpn_redirect_gateway" />
                </UFormField>
                <UFormField
                  label="DNS servers"
                  help="Empty: this interface's addresses when the DNS server answers on it."
                  :ui="inlineField"
                >
                  <TagsInput
                    v-model="form.ovpn_dns"
                    class="w-full font-mono"
                    placeholder="10.8.0.1"
                    :disabled="readOnly"
                  />
                </UFormField>
                <UFormField label="DNS domain" :ui="inlineField">
                  <UInput v-model="form.ovpn_dns_domain" class="w-full" placeholder="home.arpa" />
                </UFormField>
                <UFormField
                  label="Client to client"
                  help="Clients reach each other inside OpenVPN, past the firewall rules."
                  :ui="inlineField"
                >
                  <USwitch v-model="form.ovpn_client_to_client" />
                </UFormField>
                <UFormField label="MTU" help="0 keeps the default." :ui="inlineField">
                  <UInput v-model.number="form.mtu" type="number" class="w-40" />
                </UFormField>
              </fieldset>
              <p class="mt-4 text-xs text-muted">
                The name is changed, and the interface deleted, under
                <ULink to="/interfaces" class="underline">Interfaces</ULink>.
              </p>
            </form>
          </div>
        </div>
      </template>
    </UTabs>

    <UModal
      :open="newOpen"
      title="New OpenVPN remote-access VPN"
      :ui="wideModal"
      :dismissible="false"
      @update:open="newGuard.onUpdateOpen"
    >
      <template #body>
        <form id="ovpn-new-form" class="space-y-3" @submit.prevent="saveNewVPN">
          <p class="text-sm text-muted">
            Phones and laptops dial in to this firewall. Users log in with their name and password,
            as to the GUI.
          </p>
          <UFormField :ui="inlineField" label="Interface name" required>
            <UInput v-model="newForm.name" class="w-40 font-mono" required />
          </UFormField>
          <UFormField :ui="inlineField" label="Label">
            <UInput v-model="newForm.label" class="w-full" placeholder="Remote access" />
          </UFormField>
          <UFormField :ui="inlineField" label="Mode">
            <USelect v-model="newForm.mode" :items="modeItems" class="w-full" />
          </UFormField>
          <UFormField
            :ui="inlineField"
            label="Port"
            help="The port clients connect to; opened automatically."
          >
            <UInput v-model.number="newForm.port" type="number" class="w-40" />
          </UFormField>
          <UFormField
            :ui="inlineField"
            :label="newForm.mode === 'adaptive' ? 'UDP tunnel address' : 'Tunnel address'"
            help="This firewall's address in the tunnel; clients get the free addresses of its prefix."
            required
          >
            <UInput v-model="newForm.address" class="w-56 font-mono" required />
          </UFormField>
          <UFormField
            v-if="newForm.mode === 'adaptive'"
            :ui="inlineField"
            label="TCP tunnel address"
            help="The same for clients that connect over TCP; another prefix."
            required
          >
            <UInput v-model="newForm.tcp_address" class="w-56 font-mono" required />
          </UFormField>
          <UFormField
            :ui="inlineField"
            label="Certificate"
            help="The server's, from Certificates. None: the server is created disabled until you choose one."
          >
            <USelect v-model="newForm.certificate" :items="certItems" class="w-full" />
          </UFormField>
          <UFormField
            :ui="inlineField"
            label="Public host"
            help="The name or address clients connect to; empty: the certificate's name."
          >
            <UInput v-model="newForm.host" class="w-full font-mono" placeholder="vpn.example.com" />
          </UFormField>
          <UFormField
            :ui="inlineField"
            label="All traffic through the VPN"
            help="Clients send everything through the tunnel (default route)."
          >
            <USwitch v-model="newForm.redirect_gateway" />
          </UFormField>
          <UFormField
            v-if="!newForm.redirect_gateway"
            :ui="inlineField"
            label="Routes"
            help="The networks clients reach through the tunnel."
          >
            <TagsInput
              v-model="newForm.routes"
              class="w-full font-mono"
              placeholder="192.168.1.0/24"
            />
          </UFormField>
          <UFormField :ui="inlineField" label="DNS servers" help="Given to the clients. Optional.">
            <TagsInput v-model="newForm.dns" class="w-full font-mono" placeholder="10.8.0.1" />
          </UFormField>
        </form>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton color="neutral" variant="ghost" @click="newGuard.close">Cancel</UButton>
          <UButton type="submit" form="ovpn-new-form" :loading="newSaving">Create</UButton>
        </div>
      </template>
    </UModal>

    <UModal
      v-model:open="cfgOpen"
      :title="`Client config: ${cfg.filename}`"
      :ui="{ content: 'max-w-2xl' }"
      :dismissible="false"
    >
      <template #body>
        <div class="space-y-3">
          <UAlert v-for="w in cfg.warnings" :key="w" color="warning" variant="subtle" :title="w" />
          <pre class="max-h-[60vh] overflow-auto rounded bg-elevated p-3 text-xs">{{
            cfg.config
          }}</pre>
          <p class="text-xs text-muted">
            One file for all users (OpenVPN Connect, OpenVPN GUI, NetworkManager). Each logs in with
            their own name and password<template v-if="server?.ovpn_two_factor"
              >, and the code from their authenticator app</template
            >. It contains the server's tls-crypt key: give it to your users only.
          </p>
        </div>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton
            color="neutral"
            variant="outline"
            icon="i-lucide-copy"
            label="Copy"
            @click="copy(cfg.config)"
          />
          <UButton
            color="neutral"
            variant="outline"
            icon="i-lucide-download"
            label="Download"
            @click="downloadConfig"
          />
          <UButton label="Close" @click="cfgOpen = false" />
        </div>
      </template>
    </UModal>
  </NeedInstance>
</template>
