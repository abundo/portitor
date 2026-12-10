<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
import InfoTip from '@/components/InfoTip.vue'
import AutoRefreshButton from '@/components/AutoRefreshButton.vue'
import { useConfirm } from '@/composables/useConfirm'
import { computed, onMounted, reactive, ref, watch } from 'vue'
import { useToast } from '@nuxt/ui/composables'
import QRCode from 'qrcode'
import CrudPage from '@/components/CrudPage.vue'
import NeedInstance from '@/components/NeedInstance.vue'
import { api } from '@/api'
import {
  config,
  path,
  saveVPNInterface,
  treeApi,
  vfApi,
  vpnInterfaces,
  vpnPath,
} from '@/api/config'
import { withLabel } from '@/composables/useInstanceRefs'
import { errMsg } from '@/api/http'
import { useInstanceStore } from '@/stores/instances'
import { useDeployStore } from '@/stores/deploy'
import { useStatusRefresh } from '@/composables/useAutoRefresh'
import { useAuthStore } from '@/stores/auth'
import { useFormGuard, usePageForm } from '@/composables/useFormGuard'
import TagsInput from '@/components/TagsInput.vue'
import { inlineField, wideModal } from '@/utils/form'
import SearchInput from '@/components/SearchInput.vue'
import { useSearch, valuesText } from '@/utils/search'
import { bytes } from '@/utils/bytes'
import { ago, datetime } from '@/utils/time'
import { useRoute, useRouter } from 'vue-router'

const { ask } = useConfirm()

const auth = useAuthStore()
const store = useInstanceStore()
const deploy = useDeployStore()
const toast = useToast()
const tunnels = ref([])
const selectedId = ref(null)
const route = useRoute()
const router = useRouter()

const tabs = [
  { label: 'WireGuard info', value: 'info', slot: 'info', icon: 'i-lucide-info' },
  { label: 'WireGuard config', value: 'config', slot: 'config', icon: 'i-lucide-settings' },
]
const tab = computed({
  get: () => (tabs.some((t) => t.value === route.query.tab) ? route.query.tab : 'info'),
  set: (v) => router.replace({ query: { ...route.query, tab: v === 'info' ? undefined : v } }),
})

// The tunnels are the virtual firewall's WireGuard interfaces, each with
// its vpn wireguard entry's settings (wg_*); one is chosen by name
// (selectedId), and its peers are its vpn entry's peer list.
const wgPath = (name) => vpnPath('wireguard', name)
const patchIface = async (name, body) => {
  await saveVPNInterface('wireguard', name, body)
  return (await vpnInterfaces('wireguard')).find((t) => t.name === name)
}
const wgPeers = treeApi(() => `${wgPath(selectedId.value)}/peer`)

async function load() {
  tunnels.value = await vpnInterfaces('wireguard')
  if (!tunnels.value.some((t) => t.id === selectedId.value))
    selectedId.value = tunnels.value[0]?.id ?? null
}
onMounted(load)

// The public endpoint host (a global setting, for global admins): the
// client configs' endpoint when an interface has none of its own.
const endpoint = ref({ wg_endpoint_host: '' })
const endpointForm = usePageForm(endpoint)
async function loadEndpoint() {
  if (!auth.isAdmin) return
  endpoint.value.wg_endpoint_host = (await api.settings()).wg_endpoint_host
  endpointForm.mark()
}
onMounted(loadEndpoint)
async function saveEndpoint() {
  try {
    const s = await api.saveSettings({ wg_endpoint_host: endpoint.value.wg_endpoint_host })
    endpoint.value.wg_endpoint_host = s.wg_endpoint_host
    endpointForm.mark()
    toast.add({ title: 'Saved', color: 'success' })
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}

const selected = computed(() => tunnels.value.find((t) => t.id === selectedId.value))

// Suggested tunnel addresses for the next new peer, one free address per
// address family of the interface.
const freeAddrs = ref([])
const freeWarnings = ref([])
async function loadFree() {
  freeAddrs.value = []
  freeWarnings.value = []
  if (!selectedId.value) return
  try {
    const r = await config.view(wgPath(selectedId.value), 'next-free')
    freeAddrs.value = r.addresses
    freeWarnings.value = r.warnings ?? []
  } catch {
    // no suggestion; the field stays empty
  }
}
watch(selectedId, loadFree)
// A peer is a remote-access client (a phone or laptop that dials in) or a
// site (a router with networks behind it). Nothing stores the kind: a peer
// with networks or an endpoint is a site. New peers take the kind of the
// button that made them.
const peerKind = ref('client')
const isSite = (p) => !!(p?.networks?.length || p?.endpoint)
const siteForm = (f) => (f.id == null ? peerKind.value === 'site' : isSite(f))
function peerDefaults() {
  return {
    enabled: true,
    allowed_ips: [...freeAddrs.value],
    networks: [],
    keepalive: peerKind.value === 'site' ? 25 : 0,
    public_key: '',
  }
}
const peersCrud = ref(null)
function newPeer(kind) {
  peerKind.value = kind
  peersCrud.value?.openCreate()
}
const tunnelItems = computed(() =>
  tunnels.value.map((t) => ({
    label: withLabel(t.label, t.name) + (t.enabled ? '' : ' (disabled)'),
    value: t.id,
  })),
)

// Enables or disables the selected tunnel (its interface); takes effect on
// the next deploy.
async function setEnabled(enabled) {
  const t = selected.value
  try {
    Object.assign(t, await patchIface(t.name, { enabled }))
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
    await load()
  }
}

// ----- edit the selected tunnel (its interface) -----
// The name, type and virtual firewall are changed under Interfaces.
const editKeys = [
  'label',
  'description',
  'enabled',
  'addresses',
  'wg_listen_port',
  'wg_endpoint',
  'wg_keepalive',
  'mtu',
]
const editOpen = ref(false)
const editSaving = ref(false)
const editForm = reactive({})
const editGuard = useFormGuard(editForm, editOpen)
function editTunnel() {
  const t = selected.value
  for (const k of editKeys) editForm[k] = JSON.parse(JSON.stringify(t[k] ?? null))
  editForm.addresses ??= []
  editOpen.value = true
}
async function saveTunnel() {
  editSaving.value = true
  try {
    const t = selected.value
    Object.assign(t, await patchIface(t.name, { ...editForm }))
    editOpen.value = false
    await loadFree()
  } catch (err) {
    toast.add({ title: errMsg(err, 'Save failed'), color: 'error' })
  } finally {
    editSaving.value = false
  }
}

// ----- new VPN: a WireGuard interface set up for one use -----
// Remote access: clients dial in and get an address of the tunnel prefix.
// Site-to-site: one remote router, its networks routed through the tunnel.
const newOpen = ref(false)
const newSaving = ref(false)
const newForm = reactive({})
const newGuard = useFormGuard(newForm, newOpen)
const vpnKinds = [
  {
    value: 'remote',
    label: 'Remote access',
    description: 'Phones and laptops dial in to this firewall (road warriors).',
  },
  {
    value: 'site',
    label: 'Site-to-site',
    description:
      'Connects this firewall to a router at another site and routes the networks behind it.',
  },
  {
    value: 'client',
    label: 'Outbound client',
    description:
      'This firewall dials out to a WireGuard server it does not manage, as a VPN provider.',
  },
]
const kindLabel = computed(() => vpnKinds.find((k) => k.value === newForm.kind)?.label ?? '')
const addressHelp = computed(
  () =>
    ({
      remote:
        "This firewall's address in the tunnel; clients get the free addresses of its prefix.",
      site: "This firewall's address in the tunnel; the remote router gets the next one.",
      client: 'The address the server gave this firewall, with its prefix length.',
    })[newForm.kind],
)
async function openNewVPN() {
  const names = new Set((await vfApi('interface').list()).map((i) => i.name))
  let n = 0
  while (names.has(`wg${n}`)) n++
  const ports = new Set(tunnels.value.map((t) => t.wg_listen_port))
  let port = 51820
  while (ports.has(port)) port++
  Object.assign(newForm, {
    kind: 'remote',
    name: `wg${n}`,
    label: '',
    address: `10.${99 - n}.0.1/24`,
    listen_port: port,
    client_endpoint: '',
    private_key: '',
    peer_name: '',
    peer_public_key: '',
    peer_endpoint: '',
    peer_networks: [],
    peer_allowed: ['0.0.0.0/0', '::/0'],
  })
  newOpen.value = true
}
// The address suggested for the kind: a /30 is enough for two routers, a
// dial-in prefix needs room, and a provider gives its own.
const suggested = ref('')
watch(
  () => newForm.kind,
  (k, old) => {
    if (!old) {
      suggested.value = newForm.address
      return
    }
    if (newForm.address && newForm.address !== suggested.value) return
    const [a] = (suggested.value || newForm.address || '').split('/')
    newForm.address = k === 'client' ? '' : `${a}/${k === 'site' ? 30 : 24}`
    suggested.value = newForm.address || suggested.value
  },
)
async function saveNewVPN() {
  newSaving.value = true
  const f = newForm
  const withPeer = f.kind !== 'remote'
  try {
    await saveVPNInterface('wireguard', f.name, {
      type: 'wireguard',
      enabled: true,
      label: f.label || kindLabel.value,
      addresses: [f.address],
      wg_listen_port: f.kind === 'client' ? 0 : Number(f.listen_port) || 0,
      wg_endpoint: f.kind === 'remote' ? f.client_endpoint : '',
      wg_keepalive: f.kind === 'remote' ? 25 : 0,
      ...(f.kind === 'client' && f.private_key ? { new_wg_private_key: f.private_key } : {}),
    })
    await load()
    selectedId.value = f.name
    await loadFree()
    newOpen.value = false
    if (withPeer) {
      const peer = {
        name: f.peer_name,
        enabled: true,
        public_key: f.peer_public_key,
        allowed_ips: f.kind === 'client' ? [...f.peer_allowed] : [...freeAddrs.value],
        networks: [...f.peer_networks],
        endpoint: f.peer_endpoint,
        keepalive: 25,
      }
      await wgPeers.create(peer)
      await loadFree()
      peersCrud.value?.reload()
      if (f.kind === 'site' && !f.peer_public_key) await showConfig(peer)
    }
    toast.add({
      title: `Created ${f.name}`,
      description: {
        remote: 'Add a client with New client, allow its traffic with firewall rules, then commit.',
        site: 'Allow the traffic between the sites with firewall rules, then commit.',
        client:
          (f.private_key ? '' : "Register this firewall's public key with the provider. ") +
          'Route what should go through it (routes, policy routes, a masquerade NAT rule), then commit.',
      }[f.kind],
      color: 'success',
    })
  } catch (err) {
    toast.add({ title: errMsg(err, 'Create failed'), color: 'error' })
    await load()
  } finally {
    newSaving.value = false
  }
}

// The agent's status, for the WireGuard info tab, refreshed every 5 s.
const { auto: autoStatus, loading: statusLoading } = useStatusRefresh()

// ----- Info: the selected interface as configured and as the agent sees
// it (wg show, ip addr), with its peers. Never a private or preshared key.
const peers = ref([])
async function loadPeers() {
  peers.value = selectedId.value ? await wgPeers.list() : []
}
watch([selectedId, tab], () => tab.value === 'info' && loadPeers().catch(() => {}), {
  immediate: true,
})
const live = computed(() => {
  const name = selected.value?.name
  const inst = deploy.status?.instances?.find((i) => i.name === store.current?.name)
  return {
    wg: inst?.wireguard?.find((w) => w.interface === name),
    iface: inst?.interfaces?.find((i) => i.name === name),
  }
})
// The configured peers by public key, with the live ones the configuration
// doesn't know (shown with their key only).
const peerRows = computed(() => {
  const livePeers = live.value.wg?.peers ?? []
  const byKey = Object.fromEntries(livePeers.map((p) => [p.public_key, p]))
  const rows = peers.value.map((p) => ({ cfg: p, live: byKey[p.public_key] }))
  const known = new Set(peers.value.map((p) => p.public_key))
  for (const p of livePeers) if (!known.has(p.public_key)) rows.push({ cfg: null, live: p })
  return rows
})
const { search: peerSearch, filtered: shownPeers } = useSearch(peerRows, (r) =>
  valuesText(
    r.cfg?.name,
    r.cfg?.description,
    r.live?.public_key ?? r.cfg?.public_key,
    r.cfg?.allowed_ips,
    r.cfg?.networks,
    r.live?.allowed_ips,
    r.live?.endpoint ?? r.cfg?.endpoint,
  ),
)
const infoRows = computed(() => {
  const t = selected.value
  if (!t) return []
  const { wg, iface } = live.value
  return [
    ['Name', t.name],
    ['Label', t.label || '—'],
    ['Description', t.description || '—'],
    ['Enabled', t.enabled ? 'yes' : 'no'],
    ['State', iface ? iface.state : 'not running'],
    ['Public key', wg?.public_key ?? t.wg_public_key, true],
    ...(wg && wg.public_key !== t.wg_public_key
      ? [['Public key (configured, not deployed)', t.wg_public_key, true]]
      : []),
    ['Listen port', String(wg?.listen_port ?? (t.wg_listen_port || '—'))],
    ['Firewall mark', wg?.fwmark || 'off'],
    ['Addresses', (iface?.addresses ?? t.addresses ?? []).join(', ') || '—'],
    ['MTU', String(iface?.mtu ?? (t.mtu || 'default'))],
    ['Client endpoint', t.wg_endpoint || '—'],
    ['Client keepalive', t.wg_keepalive ? `${t.wg_keepalive}s` : 'off'],
    ['Peers', `${peers.value.length} configured, ${wg?.peers?.length ?? 0} running`],
    ...(iface
      ? [
          ['Received', `${bytes(iface.rx_bytes)}, ${iface.rx_packets} packets`],
          ['Sent', `${bytes(iface.tx_bytes)}, ${iface.tx_packets} packets`],
          ['Errors (rx / tx)', `${iface.rx_errors} / ${iface.tx_errors}`],
          ['Dropped (rx / tx)', `${iface.rx_dropped} / ${iface.tx_dropped}`],
        ]
      : []),
  ]
})

async function rekey() {
  if (
    !(await ask({
      title: 'New key',
      message: `Generate a new key for ${withLabel(selected.value.label, selected.value.name)}? Every peer needs the new public key.`,
    }))
  )
    return
  try {
    await config.action(wgPath(selected.value.name), 'rekey')
    await load()
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}

const columns = [
  { key: 'name', label: 'Peer', class: 'font-medium' },
  { key: 'allowed_ips', label: 'Tunnel addresses', class: 'font-mono text-xs' },
  { key: 'networks', label: 'Networks', class: 'font-mono text-xs' },
  { key: 'endpoint', label: 'Endpoint', class: 'font-mono text-xs' },
  { key: 'enabled', label: 'Enabled' },
]
const fields = computed(() => [
  {
    key: 'name',
    label: 'Name',
    required: true,
    placeholder: peerKind.value === 'site' ? 'branch-office' : 'anna-phone',
  },
  { key: 'description', label: 'Description' },
  {
    key: 'public_key',
    label: "Peer's public key",
    placeholder: 'leave empty to generate a key pair here',
    hint: 'Empty: a key pair and preshared key are generated, and a ready client config can be downloaded.',
  },
  {
    key: 'allowed_ips',
    label: 'Allowed IPs',
    type: 'addrs',
    placeholder: '10.99.0.2/32',
    hint: "The peer's tunnel address. New peers get the next free addresses of the interface's prefixes.",
  },
  {
    key: 'networks',
    label: 'Remote networks',
    type: 'addrs',
    placeholder: '192.168.50.0/24',
    hint: 'The networks behind the remote router. They are allowed through the tunnel and routed to it.',
    show: siteForm,
  },
  {
    key: 'endpoint',
    label: 'Remote endpoint',
    placeholder: 'branch.example.org:51820',
    hint: "The remote router's public address and port. Empty: the firewall waits for the remote router to connect.",
    show: siteForm,
  },
  {
    key: 'keepalive',
    label: 'Keepalive (seconds)',
    type: 'number',
    hint: 'Keeps the tunnel open through NAT; 25 is usual, 0 sends none.',
    show: siteForm,
  },
  { key: 'enabled', label: 'Enabled', type: 'switch' },
])

// ----- import a wg-quick config file -----
// The interface is named after the file (wg0.conf → wg0).
const importInput = ref(null)
async function importFile(ev) {
  const file = ev.target.files?.[0]
  ev.target.value = ''
  if (!file) return
  const name = file.name.replace(/\.conf$/i, '')
  try {
    const config = await file.text()
    const existing = (await vfApi('interface').list()).find((i) => i.name === name)
    if (existing && existing.type !== 'wireguard') {
      toast.add({ title: `${name} exists and is not a WireGuard interface`, color: 'error' })
      return
    }
    const ok = await ask(
      existing
        ? {
            title: 'Overwrite interface',
            message: `WireGuard interface ${withLabel(existing.label, name)} exists. Overwrite its key, listen port, addresses and peers with ${file.name}?`,
          }
        : {
            title: 'Create interface',
            message: `WireGuard interface ${name} does not exist. Create it from ${file.name}?`,
          },
    )
    if (!ok) return
    const r = await api.wgImport({
      instance: store.currentName,
      name,
      config,
      overwrite: !!existing,
    })
    await load()
    selectedId.value = r.interface.name
    await loadFree()
    toast.add({
      title: `Imported ${name} with ${r.peers} peer${r.peers === 1 ? '' : 's'}`,
      description: r.warnings.join('; ') || undefined,
      color: r.warnings.length ? 'warning' : 'success',
    })
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}

// ----- client config -----
const cfgOpen = ref(false)
const cfg = ref({ config: '', warnings: [] })
const qr = ref('')
const split = ref(false)
const cfgPeer = ref(null)
async function showConfig(peer) {
  cfgPeer.value = peer
  await loadConfig()
  cfgOpen.value = true
}
async function loadConfig() {
  try {
    cfg.value = await config.view(
      `${wgPath(selectedId.value)}/${path(['peer', cfgPeer.value.name])}`,
      'client-config',
      split.value ? { split: 1 } : {},
    )
    qr.value = cfg.value.site
      ? ''
      : await QRCode.toDataURL(cfg.value.config, { margin: 1, width: 280 })
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}
function copy(text) {
  navigator.clipboard?.writeText(text)
  toast.add({ title: 'Copied', color: 'success' })
}
</script>

<template>
  <NeedInstance>
    <input ref="importInput" type="file" accept=".conf,text/plain" hidden @change="importFile" />
    <UTabs v-model="tab" :items="tabs" :unmount-on-hide="false">
      <template #info>
        <div class="space-y-4 pt-2">
          <div v-if="!tunnels.length" class="card">
            <UAlert
              icon="i-lucide-key-round"
              title="No WireGuard interface in this virtual firewall"
              description="Add one on the WireGuard config tab or under Interfaces."
            />
          </div>
          <template v-else>
            <div class="card space-y-3">
              <div class="flex flex-wrap items-center justify-between gap-3">
                <USelect v-model="selectedId" :items="tunnelItems" class="w-56" />
                <AutoRefreshButton :auto="autoStatus" :loading="statusLoading" />
              </div>
              <table v-if="selected" class="text-sm">
                <tbody>
                  <tr v-for="[k, v, key] in infoRows" :key="k">
                    <td class="py-1 pr-6 align-top text-muted">{{ k }}</td>
                    <td class="py-1" :class="key ? 'font-mono break-all' : ''">
                      {{ v }}
                      <UButton
                        v-if="key"
                        size="xs"
                        color="neutral"
                        variant="ghost"
                        icon="i-lucide-copy"
                        @click="copy(v)"
                      />
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
            <div class="card">
              <div class="mb-2 text-lg font-semibold">Peers</div>
              <SearchInput v-model="peerSearch" class="mb-2" />
              <div class="overflow-x-auto">
                <table class="w-full text-sm">
                  <thead>
                    <tr class="text-left text-muted">
                      <th class="py-1 pr-3">Peer</th>
                      <th class="py-1 pr-3">Public key</th>
                      <th class="py-1 pr-3">Allowed IPs</th>
                      <th class="py-1 pr-3">Endpoint</th>
                      <th class="py-1 pr-3">Last handshake</th>
                      <th class="py-1 pr-3">Received</th>
                      <th class="py-1 pr-3">Sent</th>
                      <th class="py-1 pr-3">Keepalive</th>
                      <th class="py-1 pr-3">Preshared key</th>
                      <th class="py-1 pr-3">Enabled</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr
                      v-for="r in shownPeers"
                      :key="r.cfg?.id ?? r.live.public_key"
                      class="border-t border-default align-top"
                    >
                      <td class="py-1 pr-3">
                        <div class="font-medium">{{ r.cfg?.name ?? '(not configured)' }}</div>
                        <div v-if="r.cfg?.description" class="text-xs text-muted">
                          {{ r.cfg.description }}
                        </div>
                      </td>
                      <td class="py-1 pr-3 font-mono text-xs break-all">
                        {{ r.live?.public_key ?? r.cfg?.public_key }}
                      </td>
                      <td class="py-1 pr-3 font-mono text-xs">
                        <div
                          v-for="a in r.live?.allowed_ips ?? [
                            ...(r.cfg?.allowed_ips ?? []),
                            ...(r.cfg?.networks ?? []),
                          ]"
                          :key="a"
                        >
                          {{ a }}
                        </div>
                      </td>
                      <td class="py-1 pr-3 font-mono text-xs">
                        {{ r.live?.endpoint || r.cfg?.endpoint || '—' }}
                      </td>
                      <td class="py-1 pr-3 text-xs" :title="datetime(r.live?.latest_handshake)">
                        {{ r.live ? ago(r.live.latest_handshake) : 'not running' }}
                      </td>
                      <td class="py-1 pr-3 text-xs">{{ r.live ? bytes(r.live.rx_bytes) : '—' }}</td>
                      <td class="py-1 pr-3 text-xs">{{ r.live ? bytes(r.live.tx_bytes) : '—' }}</td>
                      <td class="py-1 pr-3 text-xs">
                        {{
                          (r.live?.keepalive ?? r.cfg?.keepalive)
                            ? `${r.live?.keepalive ?? r.cfg.keepalive}s`
                            : 'off'
                        }}
                      </td>
                      <td class="py-1 pr-3 text-xs">
                        {{ r.live ? (r.live.preshared_key ? 'yes' : 'no') : '—' }}
                      </td>
                      <td class="py-1 pr-3 text-xs">
                        {{ r.cfg ? (r.cfg.enabled ? 'yes' : 'no') : '—' }}
                      </td>
                    </tr>
                    <tr v-if="!shownPeers.length">
                      <td colspan="10" class="py-2 text-muted">No peers.</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </div>
          </template>
        </div>
      </template>
      <template #config>
        <div class="pt-2">
          <form v-if="auth.isAdmin" class="card mb-4 space-y-3" @submit.prevent="saveEndpoint">
            <UFormField
              label="Public endpoint host"
              help="Name or address clients connect to; used in generated client configs when the interface has no client endpoint of its own."
            >
              <div class="flex flex-wrap gap-2">
                <UInput
                  v-model="endpoint.wg_endpoint_host"
                  class="w-full max-w-md font-mono"
                  placeholder="home.example.org"
                />
                <UButton type="submit">Save</UButton>
              </div>
            </UFormField>
          </form>
          <div v-if="!tunnels.length" class="card space-y-3">
            <UAlert
              icon="i-lucide-key-round"
              title="No WireGuard interface in this virtual firewall"
              description="Create a remote-access or site-to-site VPN, or import a wg-quick config."
            />
            <div class="flex flex-wrap gap-2">
              <UButton
                v-if="auth.canEdit"
                icon="i-lucide-plus"
                label="New VPN"
                @click="openNewVPN"
              />
              <UButton
                v-if="auth.canEdit"
                color="neutral"
                variant="outline"
                icon="i-lucide-file-up"
                label="Import config"
                @click="importInput.click()"
              />
            </div>
          </div>
          <div v-else class="space-y-4">
            <div class="card flex flex-wrap items-center gap-4">
              <USelect v-model="selectedId" :items="tunnelItems" class="w-40" />
              <USwitch
                v-if="selected"
                :model-value="selected.enabled"
                :disabled="!auth.canEdit"
                label="Enabled"
                @update:model-value="setEnabled"
              />
              <div v-if="selected?.description" class="min-w-0 text-sm">
                <div class="text-muted">Description</div>
                <div>{{ selected.description }}</div>
              </div>
              <div v-if="selected" class="min-w-0 text-sm">
                <div class="text-muted">Public key</div>
                <div class="flex items-center gap-1 font-mono break-all">
                  {{ selected.wg_public_key }}
                  <UButton
                    size="xs"
                    color="neutral"
                    variant="ghost"
                    icon="i-lucide-copy"
                    @click="copy(selected.wg_public_key)"
                  />
                </div>
              </div>
              <div v-if="selected" class="text-sm">
                <div class="text-muted">Listen port</div>
                <div class="font-mono">{{ selected.wg_listen_port || '—' }}</div>
              </div>
              <div v-if="selected" class="text-sm">
                <div class="text-muted">Client endpoint</div>
                <div class="font-mono">{{ selected.wg_endpoint || '—' }}</div>
              </div>
              <div v-if="selected" class="text-sm">
                <div class="text-muted">Client keepalive</div>
                <div class="font-mono">
                  {{ selected.wg_keepalive ? `${selected.wg_keepalive}s` : 'off' }}
                </div>
              </div>
              <UButton
                v-if="selected"
                class="ml-auto"
                color="neutral"
                variant="outline"
                :icon="auth.canEdit ? 'i-lucide-pencil' : 'i-lucide-eye'"
                :label="auth.canEdit ? 'Edit' : 'Details'"
                @click="editTunnel"
              />
              <UButton
                v-if="auth.canEdit"
                color="neutral"
                variant="outline"
                icon="i-lucide-plus"
                label="New VPN"
                @click="openNewVPN"
              />
              <UButton
                v-if="auth.canEdit"
                color="neutral"
                variant="outline"
                icon="i-lucide-file-up"
                label="Import config"
                @click="importInput.click()"
              />
              <UButton
                v-if="auth.canEdit"
                color="neutral"
                variant="outline"
                icon="i-lucide-refresh-cw"
                label="New key"
                @click="rekey"
              />
            </div>
            <UAlert
              v-for="w in freeWarnings"
              :key="w"
              color="warning"
              variant="subtle"
              icon="i-lucide-triangle-alert"
              :title="w"
            />
            <CrudPage
              v-if="selected"
              ref="peersCrud"
              :key="selected.id"
              :title="`Peers of ${withLabel(selected.label, selected.name)}`"
              noun="peer"
              description="Remote devices and sites. Changes take effect on the next commit."
              :api="wgPeers"
              :params="{ _vf: store.currentName, _iface: selected.id }"
              :columns="columns"
              :fields="fields"
              :defaults="peerDefaults"
              new-label=""
              @changed="loadFree"
            >
              <template v-if="auth.canEdit" #toolbar>
                <UButton icon="i-lucide-smartphone" label="New client" @click="newPeer('client')" />
                <UButton
                  color="neutral"
                  variant="outline"
                  icon="i-lucide-building-2"
                  label="New site"
                  @click="newPeer('site')"
                />
              </template>
              <template #row-actions="{ row }">
                <UButton
                  v-if="auth.canEdit"
                  size="xs"
                  color="neutral"
                  variant="ghost"
                  icon="i-lucide-qr-code"
                  :title="isSite(row) ? 'Site config' : 'Client config'"
                  @click="showConfig(row)"
                />
              </template>
            </CrudPage>
          </div>
        </div>
      </template>
    </UTabs>

    <UModal
      :open="editOpen"
      :title="`${auth.canEdit ? 'Edit' : 'Interface'} ${selected ? withLabel(selected.label, selected.name) : ''}`"
      :ui="wideModal"
      :dismissible="false"
      @update:open="editGuard.onUpdateOpen"
    >
      <template #body>
        <form id="wg-tunnel-form" @submit.prevent="saveTunnel">
          <fieldset :disabled="!auth.canEdit" class="space-y-3">
            <UFormField
              :ui="inlineField"
              label="Label"
              help="A short name shown before the interface name: VPN (wg0)."
            >
              <UInput v-model="editForm.label" class="w-full" placeholder="VPN" />
            </UFormField>
            <UFormField :ui="inlineField" label="Description">
              <UInput v-model="editForm.description" class="w-full" />
            </UFormField>
            <UFormField :ui="inlineField" label="Enabled">
              <USwitch v-model="editForm.enabled" />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="IP addresses"
              help="The firewall's tunnel addresses with their prefix length: 10.99.0.1/24, fd00:99::1/64. New peers get free addresses of these prefixes."
            >
              <TagsInput
                v-model="editForm.addresses"
                class="w-full font-mono"
                placeholder="10.99.0.1/24"
                :disabled="!auth.canEdit"
              />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="Listen port"
              help="Opened automatically in the firewall. 0 for outgoing-only tunnels."
            >
              <UInput v-model.number="editForm.wg_listen_port" type="number" class="w-40" />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="Public endpoint for clients"
              help="host:port written into generated client configs. Empty: the public endpoint host and the listen port."
            >
              <UInput
                v-model="editForm.wg_endpoint"
                class="w-full font-mono"
                placeholder="vpn.example.org:51820"
              />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="Client keepalive (seconds)"
              help="PersistentKeepalive in generated client configs; 0 disables it."
            >
              <UInput v-model.number="editForm.wg_keepalive" type="number" class="w-40" />
            </UFormField>
            <UFormField :ui="inlineField" label="MTU" help="0 keeps the default.">
              <UInput v-model.number="editForm.mtu" type="number" class="w-40" />
            </UFormField>
            <p class="text-xs text-muted">
              The name is changed, and the interface deleted, under
              <ULink to="/interfaces" class="underline">Interfaces</ULink>.
            </p>
          </fieldset>
        </form>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton color="neutral" variant="ghost" @click="editGuard.close">{{
            auth.canEdit ? 'Cancel' : 'Close'
          }}</UButton>
          <UButton v-if="auth.canEdit" type="submit" form="wg-tunnel-form" :loading="editSaving"
            >Save</UButton
          >
        </div>
      </template>
    </UModal>

    <UModal
      :open="newOpen"
      title="New WireGuard VPN"
      :ui="wideModal"
      :dismissible="false"
      @update:open="newGuard.onUpdateOpen"
    >
      <template #body>
        <form id="wg-new-form" class="space-y-3" @submit.prevent="saveNewVPN">
          <URadioGroup
            v-model="newForm.kind"
            :items="vpnKinds"
            variant="card"
            orientation="horizontal"
          />
          <UFormField :ui="inlineField" label="Interface name" required>
            <UInput v-model="newForm.name" class="w-40 font-mono" required />
          </UFormField>
          <UFormField :ui="inlineField" label="Label">
            <UInput v-model="newForm.label" class="w-full" :placeholder="kindLabel" />
          </UFormField>
          <UFormField :ui="inlineField" label="Tunnel address" :help="addressHelp" required>
            <UInput
              v-model="newForm.address"
              class="w-56 font-mono"
              :placeholder="newForm.kind === 'client' ? '10.64.12.34/32' : ''"
              required
            />
          </UFormField>
          <UFormField
            v-if="newForm.kind === 'client'"
            :ui="inlineField"
            label="Private key"
            help="The key the provider gave you. Empty: a key pair is generated; register its public key with the provider."
          >
            <UInput v-model="newForm.private_key" type="password" class="w-full font-mono" />
          </UFormField>
          <UFormField
            v-else
            :ui="inlineField"
            label="Listen port"
            :help="
              newForm.kind === 'site'
                ? 'UDP port the remote router connects to; 0 if only this firewall dials out.'
                : 'UDP port the clients connect to; opened automatically.'
            "
          >
            <UInput v-model.number="newForm.listen_port" type="number" class="w-40" />
          </UFormField>
          <UFormField
            v-if="newForm.kind === 'remote'"
            :ui="inlineField"
            label="Public endpoint"
            help="host:port the clients connect to. Empty: the public endpoint host and the listen port."
          >
            <UInput
              v-model="newForm.client_endpoint"
              class="w-full font-mono"
              placeholder="vpn.example.org:51820"
            />
          </UFormField>
          <template v-if="newForm.kind === 'site'">
            <div class="pt-2 font-semibold">Remote site</div>
            <UFormField :ui="inlineField" label="Name" required>
              <UInput
                v-model="newForm.peer_name"
                class="w-full"
                placeholder="branch-office"
                required
              />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="Remote networks"
              help="The networks behind the remote router, routed through the tunnel."
            >
              <TagsInput
                v-model="newForm.peer_networks"
                class="w-full font-mono"
                placeholder="192.168.50.0/24"
              />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="Remote endpoint"
              help="The remote router's public address and port. Empty: wait for it to connect."
            >
              <UInput
                v-model="newForm.peer_endpoint"
                class="w-full font-mono"
                placeholder="branch.example.org:51820"
              />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="Remote public key"
              help="Empty: a key pair is generated and the remote router's config is shown."
            >
              <UInput v-model="newForm.peer_public_key" class="w-full font-mono" />
            </UFormField>
          </template>
          <template v-if="newForm.kind === 'client'">
            <div class="pt-2 font-semibold">Server</div>
            <UFormField :ui="inlineField" label="Name" required>
              <UInput v-model="newForm.peer_name" class="w-full" placeholder="provider" required />
            </UFormField>
            <UFormField :ui="inlineField" label="Endpoint" required>
              <UInput
                v-model="newForm.peer_endpoint"
                class="w-full font-mono"
                placeholder="se1.vpn.example.com:51820"
                required
              />
            </UFormField>
            <UFormField :ui="inlineField" label="Public key" required>
              <UInput v-model="newForm.peer_public_key" class="w-full font-mono" required />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="Allowed IPs"
              help="What the server may send through the tunnel. Nothing is routed to it by this; add routes or policy routes for what should go out through it."
            >
              <TagsInput v-model="newForm.peer_allowed" class="w-full font-mono" />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="Routed networks"
              help="Networks reached through the server, routed to the tunnel. Optional; not a default route."
            >
              <TagsInput
                v-model="newForm.peer_networks"
                class="w-full font-mono"
                placeholder="10.20.0.0/16"
              />
            </UFormField>
          </template>
        </form>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton color="neutral" variant="ghost" @click="newGuard.close">Cancel</UButton>
          <UButton type="submit" form="wg-new-form" :loading="newSaving">Create</UButton>
        </div>
      </template>
    </UModal>

    <UModal
      v-model:open="cfgOpen"
      :title="`${cfg.site ? 'Site' : 'Client'} config: ${cfgPeer?.name}`"
      :ui="{ content: 'sm:max-w-5xl' }"
      :dismissible="false"
    >
      <template #body>
        <div class="space-y-3">
          <UAlert v-for="w in cfg.warnings" :key="w" color="warning" variant="subtle" :title="w" />
          <USwitch
            v-if="!cfg.site"
            v-model="split"
            label="Split tunnel (only this virtual firewall's networks)"
            @update:model-value="loadConfig"
          />
          <div class="flex flex-wrap gap-4">
            <img
              v-if="qr"
              :src="qr"
              alt="QR code of the client config"
              class="shrink-0 self-start rounded bg-white p-2"
              width="280"
              height="280"
            />
            <pre
              class="min-w-[24rem] flex-1 overflow-x-auto whitespace-pre rounded bg-elevated p-3 text-xs"
              >{{ cfg.config }}</pre
            >
          </div>
          <p v-if="cfg.site" class="text-xs text-muted">
            wg-quick config for the router at the other site.
            <InfoTip
              text="On another Portitor, enter the values instead:
1. A WireGuard interface with the address above.
2. This firewall as peer, with the public key and endpoint above.
3. This firewall's networks as its AllowedIPs."
            />
          </p>
          <p v-else class="text-xs text-muted">
            The config contains the client's private key. Scan it with the WireGuard app, or copy it
            into a .conf file.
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
          <UButton label="Close" @click="cfgOpen = false" />
        </div>
      </template>
    </UModal>
  </NeedInstance>
</template>
