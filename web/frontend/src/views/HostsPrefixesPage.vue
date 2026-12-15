<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// Hosts & prefixes: one tree of the named hosts and prefixes, the address
// lists, the IP lists and the instance's prefix tree (IPAM), each a
// top-level node. The prefix tree is main's, then one node per VRF with
// that VRF's tree (a VRF's prefixes and addresses are its own lists). Hosts and address and IP lists can be sorted into folders
// (object_folders), which only structure the page. A click on a row shows
// its form beside the tree, one form at a time.
import { computed, nextTick, onMounted, reactive, ref } from 'vue'
import { useRouter } from 'vue-router'
import { useToast } from '@nuxt/ui/composables'
import ObjectTree from '@/components/ObjectTree.vue'
import DhcpLeaseDetails from '@/components/DhcpLeaseDetails.vue'
import DhcpLeasePicker from '@/components/DhcpLeasePicker.vue'
import HostForm from '@/components/HostForm.vue'
import NameSelect from '@/components/NameSelect.vue'
import IpListForm from '@/components/IpListForm.vue'
import AddressListForm from '@/components/AddressListForm.vue'
import FolderForm from '@/components/FolderForm.vue'
import FormPane from '@/components/FormPane.vue'
import SearchInput from '@/components/SearchInput.vue'
import { api } from '@/api'
import {
  addressLists,
  config,
  hosts as addressObjects,
  ipamAddressesIn,
  ipamPrefixesIn,
  ipamRangesIn,
  ipLists,
  objectFolders,
  path,
  vfPath,
} from '@/api/config'
import { errMsg } from '@/api/http'
import { useInstanceRefs } from '@/composables/useInstanceRefs'
import { useAuthStore } from '@/stores/auth'
import { useDeployStore } from '@/stores/deploy'
import { useObjectStore } from '@/stores/objects'
import { ago } from '@/utils/time'
import { useConfirm } from '@/composables/useConfirm'
import { confirmDiscard, useFormGuard } from '@/composables/useFormGuard'
import { inlineField } from '@/utils/form'
import { formatMac } from '@/utils/mac'
import { matchesWords, searchWords, valuesText } from '@/utils/search'

const toast = useToast()
const router = useRouter()
const auth = useAuthStore()
const { confirmDelete } = useConfirm()
const { store, ifaceText, ifaceList, vrfList, vrfItems } = useInstanceRefs()
const deploy = useDeployStore()
const objects = useObjectStore()
const hosts = ref([])
const addrLists = ref([])
const lists = ref([])
const folders = ref([])
const tree = ref([])
// Keys of the collapsed nodes: the top-level nodes (group:*), the folders
// (folder:<id>), the VRFs (vrf:<name>) and the prefixes (<vrf>/prefix:<cidr>). Not reactive: the tree
// folds itself, this only keeps the state when the nodes are built again.
const collapsed = new Set()
// Search: a host, IP list, folder, prefix or address matches when its row
// has every word typed. While searching, the rows that match are shown with
// the folders and prefixes above them, all open (the folded ones fold again
// once the search is cleared); a folder or prefix that matches shows all it
// holds.
const search = ref('')
const words = computed(() => searchWords(search.value))
const searching = computed(() => words.value.length > 0)
const loading = ref(true)
const infoOpen = ref(false)

const byName = (a, b) => a.name.localeCompare(b.name)
async function loadHosts() {
  hosts.value = (await addressObjects.list()).sort(byName)
}
async function loadAddrLists() {
  addrLists.value = (await addressLists.list()).sort(byName)
}
async function loadLists() {
  lists.value = (await ipLists.list()).sort(byName)
}
async function loadFolders() {
  folders.value = (await objectFolders.list()).sort(byName)
}
// The DHCP clients' leases: the tree lists them next to the static addresses.
const clientLeases = ref([])
async function loadTree() {
  if (!store.currentName) return
  const [t, leases, auto] = await Promise.all([
    api.ipamTree(store.currentName),
    api.agentLeases().catch(() => null),
    api.autoRules(store.currentName).catch(() => []),
  ])
  tree.value = t
  clientLeases.value = leases?.client ?? []
  autoRules.value = auto
}

// The sources of the auto input rules of BGP (its neighbours, TCP 179) and
// OSPF (OSPFv2's networks): nftables sets of their own (AutoRule.SourceSet,
// render.AutoSetName), shown read-only among the address lists. They come
// from the current configuration and are not rows: rules can't name them.
const autoRules = ref([])
const autoListDescriptions = {
  bgp_neighbours: 'BGP neighbours, allowed to TCP port 179',
  ospf_networks: 'OSPFv2 networks, allowed to send OSPF',
  ospf6_networks: 'OSPFv3 networks, allowed to send OSPF',
  snmp_clients: 'SNMP allowed clients, allowed to UDP port 161',
}
// The HA pair's own sets (render.ConntrackSyncSet, HAConfigSet,
// HAAgentLinkSet): the peer's addresses, generated, not lists to show.
const hiddenAutoSets = new Set(['conntrack_sync', 'portitor_peer', 'portitor_agent_peer_link'])
// Several rules may share a set, so one list each, with the entries of all
// of them.
const autoLists = computed(() => {
  const byName = new Map()
  for (const r of autoRules.value) {
    if (!r.source_set || !r.source?.length || hiddenAutoSets.has(r.source_set)) continue
    let l = byName.get(r.source_set)
    if (!l) {
      l = {
        name: r.source_set,
        description: autoListDescriptions[r.source_set] ?? '',
        entries: [],
        auto: true,
      }
      byName.set(r.source_set, l)
    }
    for (const e of r.source) if (!l.entries.includes(e)) l.entries.push(e)
  }
  return [...byName.values()]
})

// IPv4 prefix arithmetic, for placing the DHCP leases in the tree.
const v4num = (a) => a.split('.').reduce((n, o) => n * 256 + Number(o), 0)
const v4str = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.')
function v4prefix(cidr) {
  const [a, bits] = cidr.split('/')
  const size = 2 ** (32 - Number(bits ?? 32))
  const start = Math.floor(v4num(a) / size) * size
  return { start, end: start + size - 1, cidr: `${v4str(start)}/${bits ?? 32}` }
}
const v4contains = (cidr, addr) => {
  if (cidr.includes(':')) return false
  const p = v4prefix(cidr)
  return addr >= p.start && addr <= p.end
}

// placeLease returns the deepest prefix of nodes that holds the address,
// null when none does, or 'listed' when the tree has the address already.
function placeLease(nodes, ip, n) {
  if (nodes.some((c) => c.kind === 'address' && c.cidr === ip)) return 'listed'
  const p = nodes.find((c) => c.kind === 'prefix' && v4contains(c.cidr, n))
  return p ? (placeLease(p.children, ip, n) ?? p) : null
}

// setVrf marks each node of a VRF's tree with the VRF ("" main).
function setVrf(nodes, vrf) {
  for (const n of nodes) {
    n.vrf = vrf
    setVrf(n.children, vrf)
  }
  return nodes
}

// The trees by VRF ("" main first, then the VRFs by name), with the DHCP
// client leases of the instance's interfaces: the address under the
// deepest prefix of its interface's VRF holding it, or under the lease's
// own prefix. These nodes (dhcp_lease) have no IPAM entry.
const shownTree = computed(() => {
  const byVrf = new Map([['', []]])
  for (const v of [...vrfList.value].sort((a, b) => a.name.localeCompare(b.name)))
    byVrf.set(v.name, [])
  for (const n of JSON.parse(JSON.stringify(tree.value))) {
    const vrf = n.vrf || ''
    if (!byVrf.has(vrf)) byVrf.set(vrf, [])
    if (n.kind !== 'vrf') byVrf.get(vrf).push(setVrf([n], vrf)[0])
  }
  for (const l of clientLeases.value) {
    if (l.instance !== store.current?.name || !l.address || l.address.includes(':')) continue
    const iface = ifaceList.value.find((i) => i.name === l.interface)
    if (!iface) continue
    const vrf = iface.vrf || ''
    const nodes = byVrf.get(vrf) ?? byVrf.get('')
    const [ip] = l.address.split('/')
    const n = v4num(ip)
    const addrNode = {
      kind: 'address',
      auto: true,
      dhcp_lease: true,
      cidr: ip,
      description: `DHCP lease (${l.state})`,
      interface: iface.name,
      vrf,
      used_frac: 0,
      children: [],
    }
    const place = placeLease(nodes, ip, n)
    if (place === 'listed') continue
    if (place) {
      place.children.push(addrNode)
      continue
    }
    const pfx = v4prefix(l.address)
    const prefixNode = {
      kind: 'prefix',
      auto: true,
      dhcp_lease: true,
      cidr: pfx.cidr,
      description: 'from a DHCP lease',
      interface: iface.name,
      vrf,
      used_frac: 0,
      children: [addrNode],
    }
    // Among the top-level IPv4 prefixes by address; IPv6 ones follow.
    const at = nodes.findIndex(
      (c) => c.cidr.includes(':') || (c.kind === 'prefix' && v4prefix(c.cidr).start > pfx.start),
    )
    nodes.splice(at < 0 ? nodes.length : at, 0, prefixNode)
  }
  return byVrf
})

// The tree as the search finds it: a node that matches, with all it
// holds, or one holding a node that matches.
function nodeText(n) {
  return valuesText(
    n.cidr,
    n.name,
    n.description,
    n.dns_name,
    n.interface ? ifaceText(n.interface) : '',
    formatMac(n.mac),
  )
}
function pruneTree(nodes) {
  return nodes.flatMap((n) => {
    if (matchesWords(nodeText(n), words.value)) return [n]
    const children = pruneTree(n.children)
    return children.length ? [{ ...n, children }] : []
  })
}
// The trees by VRF as the search finds them; a VRF whose name matches
// keeps all of its tree.
const foundTree = computed(() => {
  if (!searching.value) return shownTree.value
  const out = new Map()
  for (const [vrf, nodes] of shownTree.value) {
    if (vrf && matchesWords(valuesText('vrf', vrf), words.value)) out.set(vrf, nodes)
    else {
      const found = pruneTree(nodes)
      if (found.length || !vrf) out.set(vrf, found)
    }
  }
  return out
})
onMounted(async () => {
  deploy.refresh()
  try {
    await Promise.all([loadHosts(), loadAddrLists(), loadLists(), loadFolders(), loadTree()])
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  } finally {
    loading.value = false
  }
})

const showError = (err) => toast.add({ title: errMsg(err), color: 'error' })
// Hosts and address and IP lists are also offered in address fields (the
// object store).
function reloadHosts() {
  loadHosts().catch(showError)
  objects.load(true).catch(() => {})
}
function reloadAddrLists() {
  loadAddrLists().catch(showError)
  objects.load(true).catch(() => {})
}
function reloadLists() {
  loadLists().catch(showError)
  objects.load(true).catch(() => {})
}
function reloadFolders() {
  loadFolders().catch(showError)
}
function reloadTree() {
  loadTree().catch(showError)
}

const hostForm = ref(null)
const addrListForm = ref(null)
const listForm = ref(null)
const folderForm = ref(null)

// The pane beside the tree shows one form at a time. show() asks before
// discarding the changes of the one shown, hides it and then opens the next
// (a tick later, so the form guard records the new form, not the old one).
function hideForms() {
  for (const f of [hostForm, addrListForm, listForm, folderForm]) f.value?.hide()
  prefixOpen.value = false
  addrOpen.value = false
  rangeOpen.value = false
  leasesIface.value = null
}
// A row from a DHCP lease shows the DHCP client leases of its interface
// (by name), DHCPv4 and DHCPv6, in the pane.
const leasesIface = ref(null)
const ifaceLeases = computed(() =>
  clientLeases.value.filter(
    (l) => l.instance === store.current?.name && l.interface === leasesIface.value,
  ),
)
const noDefaultRoute = (l) =>
  !l.family && !!ifaceList.value.find((i) => i.name === leasesIface.value)?.dhcp_no_default_route

async function show(openForm) {
  if (!(await confirmDiscard())) return
  hideForms()
  await nextTick()
  try {
    await openForm()
  } catch (err) {
    showError(err)
  }
}
// Whether a form is shown (else the pane says how to open one).
const anyFormOpen = computed(
  () =>
    prefixOpen.value ||
    addrOpen.value ||
    rangeOpen.value ||
    leasesIface.value !== null ||
    [hostForm, addrListForm, listForm, folderForm].some((f) => f.value?.open),
)

// The nodes of the Hosts or IP lists group: in each folder its folders,
// then its items, both by name. count is the items a folder holds, those
// in its folders included. While searching, only the items that match
// (text(item)) and the folders holding them; a folder whose name matches
// keeps all it holds.
function folderNodes(kind, items, text, itemNode) {
  const parent = (x) => x.parent_id ?? 0
  const subfolders = (id) => folders.value.filter((f) => f.kind === kind && parent(f) === id)
  const count = (id) =>
    items.filter((i) => (i.folder_id ?? 0) === id).length +
    subfolders(id).reduce((n, f) => n + count(f.id), 0)
  const hit = (t) => matchesWords(t, words.value)
  const holdsHit = (id) =>
    items.some((i) => (i.folder_id ?? 0) === id && hit(text(i))) ||
    subfolders(id).some((f) => hit(f.name) || holdsHit(f.id))
  // all: show everything in the folder (not searching, or it matches).
  const walk = (id, all) => [
    ...subfolders(id).flatMap((f) => {
      const fAll = all || hit(f.name)
      if (!fAll && !holdsHit(f.id)) return []
      const key = `folder:${f.id}`
      return [
        {
          key,
          title: f.name,
          icon: icon('folder', 'text-primary'),
          expanded: isOpen(key),
          children: walk(f.id, fAll),
          cells: { description: badge(String(count(f.id))) },
          item: { type: 'folder', kind, obj: f },
        },
      ]
    }),
    ...items.filter((i) => (i.folder_id ?? 0) === id && (all || hit(text(i)))).map(itemNode),
  ]
  return walk(0, !searching.value)
}
const isOpen = (key) => searching.value || !collapsed.has(key)

// A host has only single addresses (/32, /128); anything else is a prefix.
const single = (a) => !a.includes('/') || a.endsWith('/32') || a.endsWith('/128')
const hostKind = (o) => (o.addresses?.length && o.addresses.every(single) ? 'host' : 'prefix')
const versions = (o) => {
  const v6 = o.addresses?.some((a) => a.includes(':'))
  const v4 = o.addresses?.some((a) => !a.includes(':'))
  return v4 && v6 ? 'IPv4 + IPv6' : v6 ? 'IPv6' : 'IPv4'
}

// What the agent reports for each deployed IP list, by name.
const states = computed(() =>
  Object.fromEntries((deploy.status?.ip_lists ?? []).map((s) => [s.name, s])),
)
const stateColor = { ok: 'success', error: 'error', fetching: 'info' }
const sourceLabel = { crowdsec: 'CrowdSec LAPI', url: 'URL', country: 'Countries' }
// ipListSource is what an IP list reads: its URL, or its countries.
const ipListSource = (l) => (l.source === 'country' ? (l.countries ?? []).join(' ') : l.url)

// Whether the DNS server listens on the interface's addresses.
function dnsListen(name) {
  return !!ifaceList.value.find((i) => i.name === name)?.dns_listen
}

// The addresses the interface gets as a client: DHCP (IPv4), SLAAC (IPv6).
function ifaceClient(name) {
  const i = ifaceList.value.find((i) => i.name === name)
  return [...(i?.ipv4_mode === 'dhcp' ? ['dhcp'] : []), ...(i?.ipv6_accept_ra ? ['slaac'] : [])]
}

async function refreshList(row) {
  try {
    await config.action(path('objects', ['ip-list', row.name]), 'update')
    toast.add({ title: `Downloading @${row.name}`, color: 'info' })
    setTimeout(() => deploy.refresh(), 2000)
  } catch (err) {
    toast.add({ title: errMsg(err, 'Download failed to start'), color: 'error' })
  }
}

// ----- the tree (ObjectTree): nodes with their cells as HTML -----
const esc = (v) =>
  String(v ?? '').replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
  )
// Lucide icons (@iconify-json/lucide), inline: the tree's cells are HTML.
const svgPath = {
  server:
    '<rect width="20" height="8" x="2" y="2" rx="2" ry="2"/><rect width="20" height="8" x="2" y="14" rx="2" ry="2"/><path d="M6 6h.01M6 18h.01"/>',
  network:
    '<rect width="6" height="6" x="16" y="16" rx="1"/><rect width="6" height="6" x="2" y="16" rx="1"/><rect width="6" height="6" x="9" y="2" rx="1"/><path d="M5 16v-3a1 1 0 0 1 1-1h12a1 1 0 0 1 1 1v3m-7-4V8"/>',
  list: '<path d="M3 5h.01M3 12h.01M3 19h.01M8 5h13M8 12h13M8 19h13"/>',
  'list-x': '<path d="M16 5H3m8 7H3m13 7H3m12.5-9.5l5 5m0-5l-5 5"/>',
  folder:
    '<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>',
  dot: '<circle cx="12" cy="12" r="1"/>',
  route:
    '<circle cx="6" cy="19" r="3"/><path d="M9 19h8.5a3.5 3.5 0 0 0 0-7h-11a3.5 3.5 0 0 1 0-7H15"/><circle cx="18" cy="5" r="3"/>',
}
const icon = (name, cls = 'text-muted') =>
  `<i class="wb-icon ${cls}"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${svgPath[name]}</svg></i>`
// A badge like UBadge's (subtle, or outline).
const badgeColor = {
  primary: 'bg-primary/10 text-primary ring-primary/25',
  success: 'bg-success/10 text-success ring-success/25',
  info: 'bg-info/10 text-info ring-info/25',
  error: 'bg-error/10 text-error ring-error/25',
  neutral: 'bg-elevated text-default ring-accented',
  outline: 'text-default ring-accented',
}
const badge = (label, color = 'neutral', title = '') =>
  `<span class="me-1 inline-flex items-center rounded-md px-1.5 py-0.5 text-xs font-medium ring ring-inset ${badgeColor[color]}"${title ? ` title="${esc(title)}"` : ''}>${esc(label)}</span>`
const muted = (text, cls = '') => `<span class="text-muted ${cls}">${esc(text)}</span>`

const columns = [
  { id: '*', title: 'Object', width: '320px', minWidth: '160px' },
  { id: 'description', title: 'Description', width: '*', minWidth: '120px' },
  { id: 'details', title: 'Addresses / source', width: '320px', minWidth: '100px' },
  { id: 'status', title: 'Status', width: '260px', minWidth: '100px' },
]

const empty = (key, text) => ({ key, title: text, icon: false, cells: {}, item: { type: 'empty' } })

function hostNode(o) {
  const kind = hostKind(o)
  return {
    key: `hosts:${o.id}`,
    title: o.name,
    icon: icon(kind === 'host' ? 'server' : 'network'),
    cells: {
      description: esc(o.description),
      details: `<span class="font-mono text-xs">${esc(o.addresses?.join(', '))}</span>`,
      status: badge(kind, kind === 'host' ? 'primary' : 'neutral') + muted(versions(o), 'text-xs'),
    },
    item: { type: 'host', obj: o },
  }
}

function addrListNode(l) {
  return {
    key: `address_lists:${l.id}`,
    title: l.name,
    icon: icon('list'),
    cells: {
      description: esc(l.description),
      details: `<span class="font-mono text-xs">${esc(l.entries?.join(', '))}</span>`,
      status: badge(`${l.entries?.length ?? 0} entries`, 'neutral'),
    },
    item: { type: 'addrlist', obj: l },
  }
}

function autoListNode(l) {
  return {
    key: `auto_lists:${l.name}`,
    title: l.name,
    icon: icon('lock'),
    cells: {
      description: esc(l.description),
      details: `<span class="font-mono text-xs">${esc(l.entries.join(', '))}</span>`,
      status:
        badge('auto', 'info', 'From the configuration; read-only') +
        badge(`${l.entries.length} entries`, 'neutral'),
    },
    item: { type: 'autolist', obj: l },
  }
}

function listStatus(l) {
  const s = states.value[l.name]
  if (!s) return muted('not deployed', 'text-xs')
  let html = badge(s.state, stateColor[s.state] ?? 'neutral', s.last_error)
  if (s.updated) {
    html += `<span class="text-xs">${s.ipv4} IPv4, ${s.ipv6} IPv6</span>`
    if (s.skipped) html += muted(` (${s.skipped} skipped)`, 'text-xs')
    html += muted(` · ${ago(s.updated)}`, 'text-xs')
  }
  if (s.last_error)
    html += ` <span class="text-xs text-error" title="${esc(s.last_error)}">${esc(s.last_error)}</span>`
  return html
}

function listNode(l) {
  return {
    key: `ip_lists:${l.id}`,
    title: `@${l.name}`,
    icon: icon('list'),
    cells: {
      description: esc(l.description),
      details: `<span class="text-xs">${esc(sourceLabel[l.source] ?? l.source)}</span> ${muted(ipListSource(l), 'font-mono text-xs')}`,
      status: listStatus(l),
    },
    item: { type: 'list', obj: l },
  }
}

// The badges of a prefix or address of the IPAM tree.
function ipamBadges(n) {
  let html = ''
  const name = n.interface
  if (name) html += badge(ifaceText(name), 'primary')
  if (n.kind === 'address' && name) {
    const dns = dnsListen(name)
    if (dns) html += badge('DNS', 'success', 'The DNS server listens on this address')
    const client = ifaceClient(name)
    if (client.includes('dhcp'))
      html += badge(
        'DHCP Client',
        'neutral',
        'The interface also gets an IPv4 address from a DHCP server',
      )
    if (client.includes('slaac'))
      html += badge(
        'SLAAC-C',
        'neutral',
        'The interface also takes an IPv6 address from router advertisements',
      )
  }
  if (n.zone)
    html += badge(
      n.cidr.includes(':') ? 'AAAA' : 'A',
      'neutral',
      'A DNS zone has an A or AAAA record for this address',
    )
  if (n.mac) html += badge(`reserved ${formatMac(n.mac)}`, 'outline')
  if (n.dhcp_enabled) {
    const on = !!store.current?.dhcp_server?.enabled
    html += badge(
      'DHCP server',
      on ? 'success' : 'neutral',
      (on ? '' : "Set to serve DHCP, but the virtual firewall's DHCP server is disabled. ") +
        (n.dhcp_range ? `Range ${n.dhcp_range}` : 'No range: fixed leases only'),
    )
  }
  if (n.ra_slaac)
    html += badge('SLAAC', 'info', 'Router advertisements let clients pick their own address')
  else if (n.ra_enabled)
    html += badge('RA', 'info', 'Router advertisements are sent for this prefix')
  return html
}

function ipamNode(n) {
  if (n.kind === 'range') return rangeNode(n)
  const key = `${n.vrf ?? ''}/${n.kind}:${n.cidr}`
  let description = esc(n.description)
  if (n.dns_name) description += ` ${muted(n.dns_name, 'font-mono text-xs')}`
  if (n.auto && !n.description && !n.dns_name)
    description = muted(
      n.kind === 'prefix' ? 'from an interface address' : 'interface address',
      'text-xs',
    )
  const pct = Math.round(n.used_frac * 100)
  return {
    key,
    title: n.cidr,
    icon: n.kind === 'prefix' ? icon('network', 'text-primary') : icon('dot'),
    expanded: isOpen(key),
    children: n.children.map(ipamNode),
    cells: {
      description,
      details: ipamBadges(n),
      status:
        n.kind === 'prefix'
          ? `<span class="inline-flex items-center gap-2"><span class="inline-block h-1.5 w-16 overflow-hidden rounded-full bg-accented"><span class="block h-full bg-primary" style="width:${pct}%"></span></span>${muted(`${pct}%`, 'text-xs tabular-nums')}</span>`
          : '',
    },
    item: { type: 'ipam', obj: n },
  }
}

// A named range of addresses inside a prefix: its addresses as the title,
// its name (which rules use) as a badge.
function rangeNode(n) {
  return {
    key: `${n.vrf ?? ''}/range:${n.name}`,
    title: `${n.start}-${n.end}`,
    icon: icon('arrow-left-right', 'text-primary'),
    children: [],
    cells: {
      description: esc(n.description),
      details: badge(n.name, 'outline', "The range's name, used in firewall rules") + ipamBadges(n),
      status: '',
    },
    item: { type: 'ipam', obj: n },
  }
}

function groupNode(key, title, iconName, count, description, children) {
  return {
    key,
    title,
    icon: icon(iconName, 'text-primary'),
    expanded: isOpen(key),
    children,
    cells: {
      description:
        (count !== undefined ? badge(String(count)) : '') + muted(description, 'text-xs'),
    },
    item: { type: 'group', key },
  }
}

// A VRF's node: its tree, and what the right click adds goes into it.
function vrfNode(vrf, nodes) {
  const key = `vrf:${vrf}`
  return {
    key,
    title: `VRF ${vrf}`,
    icon: icon('route', 'text-primary'),
    expanded: isOpen(key),
    children: nodes.length
      ? nodes.map(ipamNode)
      : [
          empty(
            `empty:${key}`,
            searching.value ? 'No prefix or address matches.' : 'No prefixes yet.',
          ),
        ],
    cells: { description: muted(`Prefixes and addresses in VRF ${vrf}`, 'text-xs') },
    item: { type: 'vrf', vrf },
  }
}

function ipamEmpty() {
  if (searching.value && shownTree.value.get('')?.length) return 'No prefix or address matches.'
  if (store.currentName) return 'No prefixes yet: give an interface an address, or add a prefix.'
  return 'No virtual firewall yet: create one under Virtual firewalls.'
}

// The top-level nodes of the tree.
const treeSource = computed(() => {
  const hostChildren = folderNodes(
    'hosts',
    hosts.value,
    (o) => valuesText(o.name, o.description, o.addresses, hostKind(o), versions(o)),
    hostNode,
  )
  const addrListChildren = folderNodes(
    'address_lists',
    addrLists.value,
    (l) => valuesText(l.name, l.description, l.entries),
    addrListNode,
  )
  addrListChildren.push(
    ...autoLists.value
      .filter(
        (l) =>
          !searching.value ||
          matchesWords(valuesText(l.name, l.description, l.entries, 'auto'), words.value),
      )
      .map(autoListNode),
  )
  const listChildren = folderNodes(
    'ip_lists',
    lists.value,
    (l) =>
      valuesText(
        `@${l.name}`,
        l.description,
        sourceLabel[l.source] ?? l.source,
        ipListSource(l),
        states.value[l.name]?.state ?? 'not deployed',
        states.value[l.name]?.last_error,
      ),
    listNode,
  )
  const ipamChildren = []
  for (const [vrf, nodes] of foundTree.value) {
    if (vrf) ipamChildren.push(vrfNode(vrf, nodes))
    else ipamChildren.push(...nodes.map(ipamNode))
  }
  return [
    groupNode(
      'group:hosts',
      'Hosts',
      'server',
      hosts.value.length,
      'Named addresses, usable wherever addresses are entered',
      hostChildren.length
        ? hostChildren
        : [empty('empty:hosts', searching.value ? 'No host matches.' : 'No hosts yet.')],
    ),
    groupNode(
      'group:addrlists',
      'Address lists',
      'list',
      addrLists.value.length + autoLists.value.length,
      'Addresses, prefixes and hosts by name; an nftables set in rules',
      addrListChildren.length
        ? addrListChildren
        : [
            empty(
              'empty:addrlists',
              searching.value ? 'No address list matches.' : 'No address lists yet.',
            ),
          ],
    ),
    groupNode(
      'group:lists',
      'IP lists',
      'list-x',
      lists.value.length,
      'Downloaded address lists, used as @name in rules',
      listChildren.length
        ? listChildren
        : [empty('empty:lists', searching.value ? 'No IP list matches.' : 'No IP lists yet.')],
    ),
    groupNode(
      'group:prefixes',
      'Prefixes & IP addresses',
      'network',
      undefined,
      store.current ? `The prefix tree of virtual firewall ${store.current.name}` : '',
      ipamChildren.length ? ipamChildren : [empty('empty:prefixes', ipamEmpty())],
    ),
  ]
})

// While searching, everything is unfolded; the folds come back after.
function onToggle(key, expanded) {
  if (searching.value) return
  if (expanded) collapsed.delete(key)
  else collapsed.add(key)
}

// A click on a row shows its form beside the tree; a row without one (a
// group, an empty line) hides the form shown.
function onOpen(data) {
  const r = data?.item
  if (r?.type === 'folder') show(() => folderForm.value.edit(r.obj))
  else if (r?.type === 'host') show(() => hostForm.value.edit(r.obj))
  else if (r?.type === 'addrlist') show(() => addrListForm.value.edit(r.obj))
  else if (r?.type === 'autolist') show(() => addrListForm.value.edit(r.obj, { readonly: true }))
  else if (r?.type === 'list') show(() => listForm.value.edit(r.obj))
  else if (r?.type === 'ipam') onEdit(r.obj)
  else show(() => {})
}

function rowMenu(data) {
  const r = data?.item
  if (r?.type === 'group') return groupMenu(r.key)
  if (r?.type === 'folder') return folderMenu(r.kind, r.obj.id)
  if (r?.type === 'host') return folderMenu('hosts', r.obj.folder_id)
  if (r?.type === 'addrlist') return folderMenu('address_lists', r.obj.folder_id)
  if (r?.type === 'list') return listMenu(r.obj)
  if (r?.type === 'ipam') return nodeMenu(r.obj)
  if (r?.type === 'vrf') return addMenu(r.vrf)
  return []
}

// ----- prefix modal -----
const prefixOpen = ref(false)
const prefix = reactive({})
const prefixGuard = useFormGuard(prefix, prefixOpen)
// The VRF of the prefix edited, as stored ('' none); null for a new one.
const prefixWas = ref(null)
function editPrefix(src) {
  Object.keys(prefix).forEach((k) => delete prefix[k])
  Object.assign(prefix, {
    vrf: '',
    prefix: '',
    description: '',
    ...src,
  })
  prefixWas.value = prefix.id ? prefix.vrf : null
  prefixOpen.value = true
}
// DHCP and router advertisements are set on the DHCP page; the generic PUT
// keeps them.
async function savePrefix() {
  try {
    const body = { prefix: prefix.prefix, description: prefix.description }
    await saveIn(ipamPrefixesIn, prefixWas.value, prefix.vrf, prefix.id, body)
    prefixOpen.value = false
    reloadTree()
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}

// saveIn saves an entry (id, null for a new one) of the VRF was, now in
// the VRF vrf ('' none) of the lists of apiIn: a move to another VRF makes
// it there, with all it holds (DHCP settings too), and deletes it here.
async function saveIn(apiIn, was, vrf, id, body) {
  if (!id) return apiIn(vrf).create(body)
  if (was === vrf) return apiIn(vrf).update(id, body)
  const old = await apiIn(was).get(id)
  delete old.id
  await apiIn(vrf).create({ ...old, ...body })
  await apiIn(was).remove(id)
}

// ----- range form -----
const rangeOpen = ref(false)
const range = reactive({})
const rangeGuard = useFormGuard(range, rangeOpen)
// The VRF and name of the range edited, as stored; null for a new one.
const rangeWas = ref(null)
// The prefix (of an interface address alone) to store before a new range
// in it: a range is inside a stored prefix.
let rangePrefix = null
function editRange(src, prefixFirst = null) {
  rangePrefix = prefixFirst
  Object.keys(range).forEach((k) => delete range[k])
  Object.assign(range, {
    vrf: '',
    name: '',
    start: '',
    end: '',
    description: '',
    dhcp_enabled: false,
    ...src,
  })
  rangeWas.value = src.id ? { vrf: range.vrf, name: range.name } : null
  rangeOpen.value = true
}
async function saveRange() {
  try {
    const { vrf, ...body } = range
    // A changed name renames the range (update): the rules naming it follow.
    const was = rangeWas.value
    if (!was && rangePrefix) {
      await ipamPrefixesIn(vrf).create({ prefix: rangePrefix, description: '' })
      rangePrefix = null
    }
    await saveIn(ipamRangesIn, was ? was.vrf : null, vrf, was ? was.name : null, body)
    rangeOpen.value = false
    reloadTree()
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}
async function removeRange() {
  const was = rangeWas.value
  const where = was.vrf ? ` in VRF ${was.vrf}` : ''
  if (!(await confirmDelete(`range ${was.name} (${range.start} – ${range.end})${where}`))) return
  try {
    await ipamRangesIn(was.vrf).remove(was.name)
    rangeOpen.value = false
    reloadTree()
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}

// ----- address modal -----
const addrOpen = ref(false)
const addr = reactive({})
const addrGuard = useFormGuard(addr, addrOpen)
// The VRF of the address edited, as stored ('' none); null for a new one.
const addrWas = ref(null)
// The interface the address is configured on (from the tree), if any.
const addrIface = ref(null)
const leasePickerOpen = ref(false)
function editAddress(src, iface = null) {
  Object.keys(addr).forEach((k) => delete addr[k])
  Object.assign(addr, {
    vrf: '',
    address: '',
    description: '',
    dns_name: '',
    mac: '',
    ...src,
  })
  addr.mac = formatMac(addr.mac)
  addrWas.value = addr.id ? addr.vrf : null
  addrIface.value = iface
  addrOpen.value = true
}
async function saveAddress() {
  try {
    const { vrf, ...body } = addr
    await saveIn(ipamAddressesIn, addrWas.value, vrf, addr.id, body)
    addrOpen.value = false
    reloadTree()
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}

async function onAddAddress(node) {
  let next = ''
  if (!node.auto) {
    try {
      next = (
        await config.view(
          `${vfPath()}/${node.vrf ? path('ipam', ['vrf', node.vrf], ['prefix', node.cidr]) : path('ipam', ['prefix', node.cidr])}`,
          'next-free',
        )
      ).address
    } catch {
      // full; leave empty
    }
  }
  editAddress({ vrf: node.vrf ?? '', address: next })
}
function onAddPrefix(node) {
  editPrefix({ vrf: node.vrf ?? '', prefix: node.cidr })
}
// The VRFs a prefix or address may be in.

// ----- context menu (right click on a row): the adds -----
const menuItems = ref([])
// The row's handler runs before the UContextMenu's: a row with nothing to
// add (or a viewer) stops the event and gets the browser's own menu.
function openMenu(event, items) {
  if (!items.length) {
    event.stopPropagation()
    return
  }
  menuItems.value = items
}
const addHost = (folderId) => ({
  label: 'Add host',
  icon: 'i-lucide-plus',
  onSelect: () => show(() => hostForm.value.edit({ folder_id: folderId })),
})
const addAddrList = (folderId) => ({
  label: 'Add address list',
  icon: 'i-lucide-plus',
  onSelect: () => show(() => addrListForm.value.edit({ folder_id: folderId })),
})
const addList = (folderId) => ({
  label: 'Add IP list',
  icon: 'i-lucide-plus',
  onSelect: () => show(() => listForm.value.edit({ folder_id: folderId })),
})
const addFolder = (kind, parentId) => ({
  label: 'Add folder',
  icon: 'i-lucide-folder-plus',
  onSelect: () => show(() => folderForm.value.edit({ kind, parent_id: parentId })),
})
// A folder's menu adds into it; an item's adds next to it (its folder).
function folderMenu(kind, folderId = null) {
  if (!auth.isAdmin) return []
  const add = { hosts: addHost, address_lists: addAddrList, ip_lists: addList }[kind]
  return [[add(folderId), addFolder(kind, folderId)]]
}
function listMenu(item) {
  if (!auth.isAdmin) return []
  const menu = folderMenu('ip_lists', item.folder_id)
  const s = states.value[item.name]
  menu.unshift([
    {
      label: 'Download now',
      icon: 'i-lucide-refresh-cw',
      disabled: !s || s.state === 'fetching',
      onSelect: () => refreshList(item),
    },
  ])
  return menu
}
function groupMenu(key) {
  if (key === 'group:hosts') return folderMenu('hosts')
  if (key === 'group:addrlists') return folderMenu('address_lists')
  if (key === 'group:lists') return folderMenu('ip_lists')
  return addMenu('')
}
// The adds of the prefix tree (vrf "") or a VRF's node, into that VRF.
function addMenu(vrf) {
  if (!store.currentName || !auth.canEdit) return []
  return [
    [
      {
        label: 'Add prefix',
        icon: 'i-lucide-git-branch-plus',
        onSelect: () => show(() => editPrefix({ vrf: vrf })),
      },
      {
        label: 'Add address',
        icon: 'i-lucide-plus',
        onSelect: () => show(() => editAddress({ vrf: vrf })),
      },
      {
        label: 'Add range',
        icon: 'i-lucide-arrow-left-right',
        onSelect: () => show(() => editRange({ vrf: vrf })),
      },
    ],
  ]
}
function nodeMenu(node) {
  if (node.kind !== 'prefix' || node.dhcp_lease || !auth.canEdit) return []
  return [
    [
      {
        label: 'Add address',
        icon: 'i-lucide-plus',
        onSelect: () => show(() => onAddAddress(node)),
      },
      {
        label: 'Add sub-prefix',
        icon: 'i-lucide-git-branch-plus',
        onSelect: () => show(() => onAddPrefix(node)),
      },
      {
        label: 'Add range',
        icon: 'i-lucide-arrow-left-right',
        onSelect: () =>
          show(() => editRange({ vrf: node.vrf ?? '' }, node.auto ? node.cidr : null)),
      },
    ],
  ]
}

// A node from a DHCP lease shows its interface's leases. An auto node has
// no IPAM entry yet: editing it creates one, for a
// description on a prefix, a DNS name or MAC on an address. An
// address that is there only for a zone's A/AAAA record opens the zone.
function onEdit(node) {
  if (node.dhcp_lease) show(() => (leasesIface.value = node.interface))
  else if (node.auto && node.zone && !node.interface)
    router.push(`/dns/zones/${encodeURIComponent(node.zone)}`)
  else if (node.kind === 'range')
    show(async () =>
      editRange({ ...(await ipamRangesIn(node.vrf).get(node.name)), vrf: node.vrf ?? '' }),
    )
  else if (node.kind === 'prefix')
    show(async () =>
      editPrefix(
        node.auto
          ? { vrf: node.vrf ?? '', prefix: node.cidr }
          : { ...(await ipamPrefixesIn(node.vrf).get(node.cidr)), vrf: node.vrf ?? '' },
      ),
    )
  else
    show(async () =>
      editAddress(
        node.auto
          ? { vrf: node.vrf ?? '', address: node.cidr }
          : { ...(await ipamAddressesIn(node.vrf).get(node.cidr)), vrf: node.vrf ?? '' },
        node.interface,
      ),
    )
}
async function removePrefix() {
  const ok = await confirmDelete(
    `prefix ${prefix.prefix}${prefixWas.value ? ` in VRF ${prefixWas.value}` : ''}`,
    'Addresses inside stay; a prefix of an interface address stays listed, without its settings.',
  )
  if (!ok) return
  try {
    await ipamPrefixesIn(prefixWas.value).remove(prefix.id)
    prefixOpen.value = false
    reloadTree()
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}
async function removeAddress() {
  const where = addrWas.value ? ` in VRF ${addrWas.value}` : ''
  if (!(await confirmDelete(`address ${addr.address}${where}`))) return
  try {
    await ipamAddressesIn(addrWas.value).remove(addr.id)
    addrOpen.value = false
    reloadTree()
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}
</script>

<template>
  <div>
    <div class="card">
      <div class="mb-4 flex flex-wrap items-start justify-between gap-3">
        <div>
          <div class="flex items-center gap-1.5">
            <div class="text-lg font-semibold">Hosts & prefixes</div>
            <UPopover
              v-model:open="infoOpen"
              mode="hover"
              :open-delay="100"
              :content="{ side: 'bottom', align: 'start' }"
            >
              <UButton
                size="xs"
                color="neutral"
                variant="ghost"
                icon="i-lucide-info"
                aria-label="About this page"
                @click="infoOpen = true"
              />
              <template #content>
                <div class="max-w-md space-y-2 p-3 text-sm text-muted">
                  <p>
                    <b>Hosts</b>: named addresses. Use the name in any address field (rules, NAT,
                    routes, DNS, DHCP, WireGuard). Renaming updates every use. A host in use cannot
                    be deleted.
                  </p>
                  <p>
                    <b>Address lists</b>: addresses, prefixes, hosts and other lists. They follow
                    changes to the names they hold.
                  </p>
                  <p>
                    <b>IP lists</b>: downloaded lists (CrowdSec decisions, or one address per line).
                    Use as @name in a rule. Downloaded at first commit and by scheduled tasks. A
                    failed download keeps the last list.
                  </p>
                  <p>
                    <b>Folders</b> sort hosts, address lists and IP lists; they mean nothing to the
                    firewall. Move an entry by choosing its folder in its form. Only an empty folder
                    can be deleted.
                  </p>
                  <p>
                    <b>Prefixes & IP addresses</b>: nested by containment, per VRF. Interface
                    addresses are listed automatically. An address with a DNS name gets an A/AAAA
                    record; with a MAC also a fixed DHCP lease.
                  </p>
                  <p>
                    <b>Ranges</b>: named address ranges inside a prefix, which don't overlap. With
                    DHCP on, the DHCP server gives out the range's addresses, with the prefix's
                    gateway and DNS servers. A firewall rule can match a range by its name.
                  </p>
                </div>
              </template>
            </UPopover>
          </div>
          <p class="max-w-3xl text-sm text-muted">
            Hosts, address lists, IP lists and IPAM. Click a row to edit it, right-click to add.
          </p>
        </div>
        <div v-if="auth.isAdmin || auth.canEdit" class="flex gap-2">
          <UButton
            v-if="auth.isAdmin"
            color="neutral"
            variant="outline"
            icon="i-lucide-plus"
            label="Host"
            @click="show(() => hostForm.edit())"
          />
          <UButton
            v-if="auth.isAdmin"
            color="neutral"
            variant="outline"
            icon="i-lucide-plus"
            label="Address list"
            @click="show(() => addrListForm.edit())"
          />
          <UButton
            v-if="auth.isAdmin"
            color="neutral"
            variant="outline"
            icon="i-lucide-plus"
            label="IP list"
            @click="show(() => listForm.edit())"
          />
          <UButton
            v-if="auth.canEdit"
            icon="i-lucide-plus"
            label="Prefix"
            :disabled="!store.currentName"
            @click="show(() => editPrefix({}))"
          />
        </div>
      </div>
      <div class="mb-2">
        <SearchInput v-model="search" />
      </div>
      <div v-if="loading" class="flex justify-center p-6">
        <UIcon name="i-lucide-loader-2" class="size-7 animate-spin" />
      </div>
      <div v-else class="grid gap-4 xl:grid-cols-[minmax(0,3fr)_minmax(26rem,2fr)]">
        <div class="min-w-0">
          <UContextMenu :items="menuItems">
            <ObjectTree
              :source="treeSource"
              :columns="columns"
              class="h-[calc(100vh-16rem)] min-h-96"
              @open="onOpen"
              @menu="(e, data) => openMenu(e, rowMenu(data))"
              @toggle="onToggle"
            />
          </UContextMenu>
        </div>

        <div
          class="min-w-0 rounded-md border border-default p-3 xl:h-[calc(100vh-16rem)] xl:min-h-96"
        >
          <HostForm ref="hostForm" :folders="folders" @changed="reloadHosts" />
          <AddressListForm ref="addrListForm" :folders="folders" @changed="reloadAddrLists" />
          <IpListForm ref="listForm" :folders="folders" @changed="reloadLists" />
          <FolderForm ref="folderForm" :folders="folders" @changed="reloadFolders" />
          <FormPane
            v-if="prefixOpen"
            :title="!auth.canEdit ? 'Prefix' : prefix.id ? 'Edit prefix' : 'Prefix settings'"
          >
            <template #actions>
              <UButton
                v-if="prefix.id && auth.canEdit"
                color="error"
                variant="ghost"
                icon="i-lucide-trash"
                label="Delete"
                @click="removePrefix"
              />
              <UButton
                v-if="auth.canEdit"
                color="neutral"
                variant="ghost"
                @click="prefixGuard.close"
                >Cancel</UButton
              >
              <UButton v-if="auth.canEdit" type="submit" form="prefix-form">Save</UButton>
            </template>
            <form id="prefix-form" @submit.prevent="savePrefix">
              <fieldset :disabled="!auth.canEdit" class="space-y-3">
                <UFormField :ui="inlineField" label="VRF" help="— is outside the VRFs."
                  ><NameSelect v-model="prefix.vrf" :items="vrfItems"
                /></UFormField>
                <UFormField :ui="inlineField" label="Prefix" required
                  ><UInput
                    v-model="prefix.prefix"
                    class="w-full font-mono"
                    placeholder="192.168.1.0/24 or fd00:1::/64"
                /></UFormField>
                <UFormField :ui="inlineField" label="Description"
                  ><UInput v-model="prefix.description" class="w-full"
                /></UFormField>
                <p class="text-sm text-muted">
                  DHCP and router advertisements are set per interface under
                  <RouterLink to="/dhcp?tab=server" class="text-primary">DHCP</RouterLink>.
                </p>
              </fieldset>
            </form>
          </FormPane>
          <FormPane
            v-if="rangeOpen"
            :title="!auth.canEdit ? 'Range' : rangeWas ? 'Edit range' : 'New range'"
          >
            <template #actions>
              <UButton
                v-if="rangeWas && auth.canEdit"
                color="error"
                variant="ghost"
                icon="i-lucide-trash"
                label="Delete"
                @click="removeRange"
              />
              <UButton v-if="auth.canEdit" color="neutral" variant="ghost" @click="rangeGuard.close"
                >Cancel</UButton
              >
              <UButton v-if="auth.canEdit" type="submit" form="range-form">Save</UButton>
            </template>
            <form id="range-form" @submit.prevent="saveRange">
              <fieldset :disabled="!auth.canEdit" class="space-y-3">
                <UFormField :ui="inlineField" label="VRF" help="— is outside the VRFs."
                  ><NameSelect v-model="range.vrf" :items="vrfItems"
                /></UFormField>
                <UFormField
                  :ui="inlineField"
                  label="Name"
                  required
                  help="Firewall rules match the range by this name."
                  ><UInput v-model="range.name" class="w-full" placeholder="iot"
                /></UFormField>
                <UFormField :ui="inlineField" label="First address" required
                  ><UInput
                    v-model="range.start"
                    class="w-full font-mono"
                    placeholder="192.168.1.20"
                /></UFormField>
                <UFormField :ui="inlineField" label="Last address" required
                  ><UInput v-model="range.end" class="w-full font-mono" placeholder="192.168.1.39"
                /></UFormField>
                <UFormField :ui="inlineField" label="Description"
                  ><UInput v-model="range.description" class="w-full"
                /></UFormField>
                <UFormField
                  :ui="inlineField"
                  label="DHCP"
                  help="Give out these addresses by DHCP, with the prefix's gateway and DNS servers."
                  ><USwitch v-model="range.dhcp_enabled"
                /></UFormField>
              </fieldset>
            </form>
          </FormPane>
          <FormPane
            v-if="addrOpen"
            :title="!auth.canEdit ? 'Address' : addr.id ? 'Edit address' : 'New address'"
          >
            <template #actions>
              <UButton
                v-if="addr.id && auth.canEdit"
                color="error"
                variant="ghost"
                icon="i-lucide-trash"
                label="Delete"
                @click="removeAddress"
              />
              <UButton v-if="auth.canEdit" color="neutral" variant="ghost" @click="addrGuard.close"
                >Cancel</UButton
              >
              <UButton v-if="auth.canEdit" type="submit" form="addr-form">Save</UButton>
            </template>
            <form id="addr-form" @submit.prevent="saveAddress">
              <fieldset :disabled="!auth.canEdit" class="space-y-3">
                <UFormField :ui="inlineField" label="VRF" help="— is outside the VRFs."
                  ><NameSelect v-model="addr.vrf" :items="vrfItems" :disabled="!!addrIface"
                /></UFormField>
                <UFormField :ui="inlineField" label="Address" required
                  ><UInput
                    v-model="addr.address"
                    class="w-full font-mono"
                    placeholder="192.168.1.10"
                    :disabled="!!addrIface"
                /></UFormField>
                <p v-if="addrIface" class="text-sm text-muted">
                  The firewall's address on {{ ifaceText(addrIface) }}; it is set under
                  <RouterLink to="/interfaces" class="text-primary">Interfaces</RouterLink>.
                </p>
                <UFormField
                  :ui="inlineField"
                  label="DNS name"
                  help="Fully qualified, inside one of the virtual firewall's DNS zones."
                >
                  <UInput
                    v-model="addr.dns_name"
                    class="w-full font-mono"
                    placeholder="nas.home.arpa"
                  />
                </UFormField>
                <UFormField :ui="inlineField" label="MAC address (DHCP reservation)">
                  <div class="flex items-center gap-1">
                    <UInput
                      v-model="addr.mac"
                      class="w-full font-mono"
                      placeholder="0200.0000.0010"
                      @blur="addr.mac = formatMac(addr.mac)"
                    />
                    <UButton
                      v-if="store.current?.dhcp_server?.enabled"
                      type="button"
                      color="neutral"
                      variant="ghost"
                      icon="i-lucide-list"
                      aria-label="Pick MAC from DHCP leases"
                      title="Pick MAC from DHCP leases"
                      @click="leasePickerOpen = true"
                    />
                  </div>
                </UFormField>
                <UFormField :ui="inlineField" label="Description"
                  ><UInput v-model="addr.description" class="w-full"
                /></UFormField>
              </fieldset>
            </form>
          </FormPane>

          <FormPane v-if="leasesIface !== null" :title="`DHCP leases on ${ifaceText(leasesIface)}`">
            <template #actions>
              <UButton color="neutral" variant="outline" to="/dhcp" label="DHCP page" />
            </template>
            <div class="space-y-4 text-sm">
              <div v-for="l in ifaceLeases" :key="l.family || 'ipv4'">
                <div class="mb-1 font-semibold">
                  {{ l.family === 'ipv6' ? 'DHCPv6 client' : 'DHCPv4 client' }}
                </div>
                <DhcpLeaseDetails :lease="l" :no-default-route="noDefaultRoute(l)" />
              </div>
              <p v-if="!ifaceLeases.length" class="text-muted">
                The interface's DHCP client holds no lease now.
              </p>
            </div>
          </FormPane>

          <p v-if="!anyFormOpen" class="p-3 text-sm text-muted">
            Click a row to show its form here; right-click it to add to it.
          </p>
        </div>
      </div>
    </div>

    <DhcpLeasePicker
      v-model:open="leasePickerOpen"
      :instance="store.current?.name ?? ''"
      :ip="addr.address"
      @select="(lease) => (addr.mac = formatMac(lease.mac))"
    />
  </div>
</template>
