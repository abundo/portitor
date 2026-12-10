<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<!-- IPsec: the virtual firewall's route-based IPsec tunnels (interfaces of
     kind ipsec, each with its vpn ipsec entry), and their SAs. What is
     routed to a tunnel's interface is encrypted; nothing else is touched. -->
<script setup>
import { computed, reactive, ref, watch } from 'vue'
import { useToast } from '@nuxt/ui/composables'
import { useRoute, useRouter } from 'vue-router'
import AutoRefreshButton from '@/components/AutoRefreshButton.vue'
import CrudPage from '@/components/CrudPage.vue'
import NeedInstance from '@/components/NeedInstance.vue'
import SearchInput from '@/components/SearchInput.vue'
import TagsInput from '@/components/TagsInput.vue'
import { api } from '@/api'
import {
  certificatesOf,
  config,
  fromEntry,
  path,
  staticRoutes,
  toEntry,
  treeApi,
  vfApi,
  vfPath,
  vpnPath,
} from '@/api/config'
import { errMsg } from '@/api/http'
import { withLabel } from '@/composables/useInstanceRefs'
import { useAutoRefresh } from '@/composables/useAutoRefresh'
import { useConfirm } from '@/composables/useConfirm'
import { useFormGuard } from '@/composables/useFormGuard'
import { useAuthStore } from '@/stores/auth'
import { useInstanceStore } from '@/stores/instances'
import { bytes } from '@/utils/bytes'
import { inlineField, wideModal } from '@/utils/form'
import { useSearch, valuesText } from '@/utils/search'

const toast = useToast()
const { ask } = useConfirm()
const auth = useAuthStore()
const store = useInstanceStore()
const route = useRoute()
const router = useRouter()

const tabs = [
  { label: 'IPsec info', value: 'info', slot: 'info', icon: 'i-lucide-info' },
  { label: 'IPsec tunnels', value: 'config', slot: 'config', icon: 'i-lucide-settings' },
]
const tab = computed({
  get: () => (tabs.some((t) => t.value === route.query.tab) ? route.query.tab : 'info'),
  set: (v) => router.replace({ query: { ...route.query, tab: v === 'info' ? undefined : v } }),
})

// ----- The tunnels: each an interface of kind ipsec and its vpn entry,
// the peer's and the server's leaves as peer_* and server_*, so the form is
// flat.
const IFACE = ['name', 'label', 'description', 'enabled', 'addresses', 'mtu']
const GROUPS = ['peer', 'server']

function rowOf(i, e) {
  const row = { id: i.name, mode: 'site-to-site' }
  for (const k of IFACE) row[k] = i[k]
  for (const [k, v] of Object.entries(e ?? {})) {
    if (k === 'interface') continue
    if (GROUPS.includes(k)) {
      for (const [gk, gv] of Object.entries(v ?? {})) {
        if (gk.startsWith('has_')) row[`has_${k}_${gk.slice(4)}`] = gv
        else row[`${k}_${gk}`] = gv
      }
    } else row[k] = v
  }
  row.server_two_factor ||= OFF
  row.server_role ||= ANY
  return row
}

function entryOf(row) {
  const iface = { type: 'ipsec', ipv4_mode: 'static' }
  for (const k of IFACE) if (k in row) iface[k] = row[k]
  const vpn = { interface: row.name, peer: {}, server: {} }
  for (const [k, v] of Object.entries(row)) {
    if (k === 'id' || IFACE.includes(k) || k.startsWith('has_') || k.startsWith('_')) continue
    const m = /^(new_|clear_)?(peer|server)_(.*)$/.exec(k)
    if (m) vpn[m[2]][(m[1] ?? '') + m[3]] = v === null || v === OFF || v === ANY ? '' : v
    else vpn[k] = v
  }
  return toEntry({ interface: [iface], vpn: { ipsec: [vpn] } })
}

const tunnels = {
  list: async () => {
    const inst = fromEntry(await config.get(vfPath()))
    const vpn = Object.fromEntries((inst.vpn?.ipsec ?? []).map((e) => [e.interface, e]))
    return (inst.interface ?? [])
      .filter((i) => i.type === 'ipsec')
      .map((i) => rowOf(i, vpn[i.name]))
  },
  create: async (row) => {
    await config.patch(vfPath(), entryOf(withRole(row)))
    return { ...row, id: row.name }
  },
  update: async (id, row) => {
    await config.patch(vfPath(), entryOf(withRole({ ...row, name: id })))
    return { ...row, id }
  },
  // The interface takes its settings along.
  remove: (id) => config.remove(`${vfPath()}/${path('interface', [id])}`),
}

// The choices: the underlay, this virtual firewall's certificates, the
// firewall's certificate authorities.
const ifaceRows = ref([])
const certs = ref([])
const cas = ref([])
const roles = ref([])
const users = ref([])
const interfaces = vfApi('interface')
async function loadChoices() {
  const id = store.currentName
  if (!id) return
  const [ifs, cs, ca] = await Promise.all([
    interfaces.list(),
    certificatesOf(() => id).list(),
    treeApi(() => 'certificates/authority')
      .list()
      .catch(() => []),
  ])
  ifaceRows.value = ifs
  certs.value = cs.filter((c) => !c.is_ca)
  cas.value = ca
  // The roles and users are a global admin's to see.
  roles.value = auth.isAdmin ? await api.roles().catch(() => []) : []
  users.value = auth.isAdmin ? await api.users().catch(() => []) : []
}
watch(() => store.currentName, loadChoices, { immediate: true })

const isRA = (f) => f.mode === 'remote-access'
const isS2S = (f) => !isRA(f)
const isCert = (f) => isS2S(f) && f.peer_auth === 'certificate'
// Unset leaves, as a select can't hold '': no two-factor login, any user.
const OFF = 'off'
const ANY = 'any'
// require-role follows the role.
const withRole = (row) => ({ ...row, server_require_role: isRA(row) && row.server_role !== ANY })
const certItems = computed(() =>
  certs.value.map((c) => ({
    label: c.name,
    value: c.name,
    description: (c.domains ?? []).join(', '),
  })),
)
const caItems = computed(() =>
  cas.value.map((c) => ({ label: c.name, value: c.name, description: c.description })),
)
const startItems = [
  { label: 'Always: kept up from this end', value: 'always' },
  { label: 'On demand: when traffic is routed into it', value: 'on-demand' },
  { label: 'Passive: only the peer sets it up', value: 'passive' },
]
const columns = [
  { key: 'name', label: 'Interface', class: 'font-mono font-medium' },
  { key: 'label', label: 'Label' },
  { key: 'enabled', label: 'Enabled', format: (r) => (r.enabled ? 'yes' : 'no') },
  {
    key: 'mode',
    label: 'Mode',
    format: (r) => (isRA(r) ? 'remote access' : 'site-to-site'),
  },
  {
    key: 'peer_address',
    label: 'Peer',
    class: 'font-mono',
    format: (r) => (isRA(r) ? 'clients' : r.peer_address),
  },
  { key: 'underlay', label: 'Underlay', class: 'font-mono' },
  {
    key: 'peer_auth',
    label: 'Authentication',
    format: (r) =>
      isRA(r)
        ? [
            r.server_password && 'password',
            r.server_mschapv2 && 'MS-CHAPv2',
            r.server_certificates && 'certificate',
          ]
            .filter(Boolean)
            .join(', ')
        : r.peer_auth === 'certificate'
          ? 'certificate'
          : 'pre-shared key',
  },
  { key: 'addresses', label: 'Addresses', format: (r) => (r.addresses ?? []).join(', ') },
  { key: 'peer_start', label: 'Start' },
]
const fields = computed(() => [
  {
    key: 'name',
    label: 'Interface',
    required: true,
    placeholder: 'ipsec0',
    disabled: (f) => !!f.id,
    hint: 'Rename it under Interfaces.',
  },
  { key: 'label', label: 'Label' },
  { key: 'description', label: 'Description' },
  { key: 'enabled', label: 'Enabled', type: 'switch' },
  {
    key: 'addresses',
    label: 'Tunnel addresses',
    type: 'tags',
    placeholder: '169.254.20.1/30',
    hint: "Site-to-site: this end's addresses in the tunnel, for routing protocols; may be empty. Remote access: the server's address, the first of its prefix (10.20.0.1/24); the clients get the rest.",
  },
  {
    key: 'underlay',
    label: 'Underlay',
    type: 'select',
    required: true,
    items: (f) =>
      ifaceRows.value
        .filter((i) => i.type !== 'ipsec' && i.name !== f.name)
        .map((i) => ({ label: withLabel(i.label, i.name), value: i.name })),
    hint: 'The interface the encrypted packets leave and arrive by, usually the WAN.',
  },
  {
    key: 'mode',
    label: 'Mode',
    type: 'select',
    disabled: (f) => !!f.id,
    items: [
      { label: 'Site-to-site: a tunnel to one peer', value: 'site-to-site' },
      { label: 'Remote access: a server for users', value: 'remote-access' },
    ],
  },
  {
    key: 'peer_address',
    label: 'Peer',
    required: true,
    show: isS2S,
    placeholder: '198.51.100.20 or vpn.example.org',
    hint: "The peer's address or DNS name.",
  },
  {
    key: 'peer_auth',
    label: 'Authentication',
    type: 'select',
    show: isS2S,
    items: [
      { label: 'Pre-shared key', value: 'psk' },
      { label: 'Certificates', value: 'certificate' },
    ],
  },
  {
    key: 'new_peer_psk',
    label: 'Pre-shared key',
    type: 'password',
    show: (f) => isS2S(f) && !isCert(f),
    hint: 'At least 16 characters; the peer needs the same. Or make one with the key button in the table.',
  },
  {
    key: 'peer_certificate',
    label: 'Certificate',
    type: 'select',
    show: isCert,
    items: certItems.value,
    hint: "This firewall's certificate, of this virtual firewall's (Certificates).",
  },
  {
    key: 'peer_ca',
    label: "Peer's CA",
    type: 'select',
    show: isCert,
    items: caItems.value,
    hint: "The certificate authority that signed the peer's certificate: one of the firewall's (Certificates → Authorities), imported without its key if it isn't yours.",
  },
  {
    key: 'peer_remote_id',
    label: "Peer's identity",
    show: isS2S,
    placeholder: 'empty: its address',
    hint: 'The IKE identity the peer presents: an address, a name, an email, or its certificate subject (CN=...).',
  },
  {
    key: 'server_certificate',
    label: 'Certificate',
    type: 'select',
    show: isRA,
    items: certItems.value,
    hint: 'The server’s, of the name clients connect to: they check it. One of this virtual firewall’s (Certificates).',
  },
  {
    key: 'server_password',
    label: 'Password logins',
    type: 'switch',
    show: isRA,
    hint: 'Users log in with their user name and password, as to the GUI (EAP-GTC: the strongSwan app and NetworkManager).',
  },
  {
    key: 'server_mschapv2',
    label: 'MS-CHAPv2 for AD users',
    type: 'switch',
    show: (f) => isRA(f) && f.server_password,
    hint: 'Active Directory users may log in with their password from the clients built into Windows and Android too, checked at the domain controller: give the directory server its computer account (Admin → Directory).',
  },
  {
    key: 'server_certificates',
    label: 'Certificate logins',
    type: 'switch',
    show: isRA,
    hint: 'Users log in with a certificate made here (the key button in the table), for every client.',
  },
  {
    key: 'server_client_ca',
    label: 'Users’ CA',
    type: 'select',
    show: (f) => isRA(f) && f.server_certificates,
    items: caItems.value,
    hint: 'The firewall’s certificate authority that signs the users’ certificates (Certificates → Authorities).',
  },
  {
    key: 'server_role',
    label: 'Who may log in',
    type: 'select',
    show: (f) => isRA(f) && auth.isAdmin,
    items: [
      { label: 'Any user of the directory', value: ANY },
      ...roles.value.map((r) => ({ label: r.name, value: r.name, description: r.description })),
    ],
    hint: 'A role: its members, and the directory groups mapped to it.',
  },
  {
    key: 'server_two_factor',
    label: 'Two-factor code',
    type: 'select',
    show: (f) => isRA(f) && f.server_password,
    items: [
      { label: 'Off: the password alone', value: OFF },
      { label: 'For the users with two-factor login on', value: 'user' },
      { label: 'Required: users without it are refused', value: 'required' },
    ],
    hint: 'The code from the authenticator app, typed right after the password.',
  },
  {
    key: 'server_routes',
    label: 'Networks',
    type: 'tags',
    show: (f) => isRA(f) && !f.server_redirect_gateway,
    placeholder: '192.168.1.0/24',
    hint: 'What the clients reach through the tunnel. Empty: everything.',
  },
  {
    key: 'server_redirect_gateway',
    label: 'All traffic through the tunnel',
    type: 'switch',
    show: isRA,
    hint: 'Add a NAT rule that masquerades the tunnel’s traffic out of the WAN.',
  },
  {
    key: 'server_dns',
    label: 'DNS servers',
    type: 'tags',
    show: isRA,
    placeholder: '10.20.0.1',
  },
  {
    key: 'server_host',
    label: 'Server name',
    show: isRA,
    placeholder: 'vpn.example.com',
    hint: 'The name clients connect to: its certificate’s.',
  },
  {
    key: 'local_id',
    label: 'Own identity',
    placeholder: 'empty: this end’s address',
    hint: 'The IKE identity this end presents.',
  },
  {
    key: 'local_address',
    label: 'Own address',
    placeholder: 'empty: the underlay’s',
    hint: "This end's address of the tunnel, when the underlay has several.",
  },
  { key: 'peer_start', label: 'Start', type: 'select', items: startItems, show: isS2S },
  {
    key: 'peer_local_ts',
    label: 'Own networks',
    type: 'tags',
    show: isS2S,
    placeholder: 'empty: everything',
    hint: 'Traffic selectors of this end. Empty, with the peer’s empty too, is route-based: the routes decide. A peer that wants its networks named needs them here.',
  },
  {
    key: 'peer_remote_ts',
    label: "Peer's networks",
    type: 'tags',
    show: isS2S,
    placeholder: 'empty: everything',
    hint: 'Traffic selectors of the peer. Route them to this interface as well.',
  },
  {
    key: 'ike_proposals',
    label: 'IKE proposals',
    type: 'tags',
    placeholder: 'empty: modern defaults',
    hint: 'strongSwan proposals, such as aes256gcm16-prfsha384-ecp384. Empty: AES-GCM with ECDH, and AES-256/SHA-256/MODP-2048 for older peers.',
  },
  {
    key: 'esp_proposals',
    label: 'ESP proposals',
    type: 'tags',
    placeholder: 'empty: modern defaults',
    hint: 'strongSwan proposals, such as aes256gcm16.',
  },
  { key: 'ike_lifetime', label: 'IKE rekeying (s)', type: 'number', hint: '0: 4 hours.' },
  { key: 'child_lifetime', label: 'IPsec rekeying (s)', type: 'number', hint: '0: 1 hour.' },
  { key: 'dpd_delay', label: 'Dead peer detection (s)', type: 'number', hint: '0: 30 s.' },
  {
    key: 'force_encap',
    label: 'Always UDP',
    type: 'switch',
    hint: 'Send ESP in UDP (port 4500) even without NAT, for networks that drop ESP.',
  },
  { key: 'mtu', label: 'MTU', type: 'number', hint: '0: 1400, room for ESP.' },
])

// A new random pre-shared key, shown once for the peer's side.
const pskOpen = ref(false)
const psk = ref({ name: '', key: '' })
async function generatePSK(row) {
  try {
    const out = await config.action(vpnPath('ipsec', row.name), 'generate-psk')
    psk.value = { name: row.name, key: out.psk }
    pskOpen.value = true
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}
// Ends a tunnel's SAs, or one user's sessions (who may connect again).
async function resetTunnel(name, user = '') {
  const yes = await ask({
    title: user ? 'End session' : 'Reset tunnel',
    message: user ? `End ${user}'s sessions on ${name}?` : `Reset the tunnel ${name}?`,
    detail: user
      ? 'The user may connect again; to keep them out, remove them or their role and commit.'
      : 'Its IPsec SAs end; a tunnel that starts always is set up again at once.',
  })
  if (!yes) return
  try {
    const out = await config.action(vpnPath('ipsec', name), 'reset', user ? { user } : {})
    toast.add({ title: `${out.ended ?? 0} IKE SA(s) ended`, color: 'success' })
    loadStatus()
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}
function copy(text) {
  navigator.clipboard?.writeText(text)
  toast.add({ title: 'Copied', color: 'success' })
}

// A user's certificate (remote access): made here, signed by the users' CA,
// downloaded as PKCS#12 with a passphrase shown once.
const userCertOpen = ref(false)
const userCert = ref({ tunnel: '', user: '', days: 365, format: 'p12', result: null })
const userItems = computed(() => users.value.map((u) => ({ label: u.username, value: u.username })))
const certFormats = [
  { label: 'PKCS#12 file (.p12), for any client', value: 'p12' },
  { label: 'strongSwan app profile (.sswan), with the certificate', value: 'sswan' },
  { label: 'macOS and iOS profile (.mobileconfig), with the certificate', value: 'apple' },
]
function openUserCert(row) {
  userCert.value = { tunnel: row.name, user: '', days: 365, format: 'p12', result: null }
  userCertOpen.value = true
}
// download saves an action's file answer: base64 content, its type and name.
function download(out) {
  const bin = Uint8Array.from(atob(out.content), (c) => c.charCodeAt(0))
  const url = URL.createObjectURL(new Blob([bin], { type: out.content_type }))
  const a = document.createElement('a')
  a.href = url
  a.download = out.filename
  a.click()
  URL.revokeObjectURL(url)
}
async function makeUserCert() {
  try {
    const { tunnel, user, days, format } = userCert.value
    const out = await config.view(vpnPath('ipsec', tunnel), 'user-certificate', {
      user,
      days,
      format,
    })
    download(out)
    userCert.value.result = out
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}

// A client profile for password logins: no secret in it.
const profileOpen = ref(false)
const profile = ref({ tunnel: '', format: 'windows', user: '', mschapv2: false })
const profileFormats = computed(() => [
  { label: 'Windows (PowerShell script, EAP-TTLS)', value: 'windows' },
  { label: 'strongSwan app (.sswan)', value: 'sswan' },
  ...(profile.value.mschapv2
    ? [
        {
          label: 'macOS and iOS (.mobileconfig, MS-CHAPv2: Active Directory users)',
          value: 'apple',
        },
      ]
    : []),
])
function openProfile(row) {
  profile.value = { tunnel: row.name, format: 'windows', user: '', mschapv2: !!row.server_mschapv2 }
  profileOpen.value = true
}
async function makeProfile() {
  try {
    const { tunnel, format, user } = profile.value
    download(await config.view(vpnPath('ipsec', tunnel), 'client-profile', { format, user }))
    profileOpen.value = false
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}

// ----- New VPN: an IPsec tunnel set up for one use, in one dialog.
// Remote access: users dial in with their GUI password and get addresses of
// the tunnel prefix. Site-to-site: one peer with a pre-shared key, its
// networks routed to the tunnel.
const crud = ref(null)
const newOpen = ref(false)
const newSaving = ref(false)
const newForm = reactive({})
const newGuard = useFormGuard(newForm, newOpen)
const NONE = 'none'
const vpnKinds = [
  {
    value: 'remote-access',
    label: 'Remote access',
    description: 'Phones and laptops dial in to this firewall (road warriors).',
  },
  {
    value: 'site-to-site',
    label: 'Site-to-site',
    description:
      'Connects this firewall to a router or cloud VPN gateway at another site and routes the networks behind it.',
  },
]
const kindLabel = computed(() => vpnKinds.find((k) => k.value === newForm.kind)?.label ?? '')
const underlayItems = computed(() =>
  ifaceRows.value
    .filter((i) => i.type !== 'ipsec')
    .map((i) => ({ label: withLabel(i.label, i.name), value: i.name })),
)
const newCertItems = computed(() => [{ label: 'None yet', value: NONE }, ...certItems.value])
async function openNewVPN() {
  await loadChoices()
  const names = new Set(ifaceRows.value.map((i) => i.name))
  let n = 0
  while (names.has(`ipsec${n}`)) n++
  // The WAN: the interface that takes its address by DHCP, else the first.
  const wan =
    ifaceRows.value.find((i) => i.type !== 'ipsec' && i.ipv4_mode === 'dhcp') ??
    ifaceRows.value.find((i) => i.type !== 'ipsec')
  Object.assign(newForm, {
    kind: 'remote-access',
    name: `ipsec${n}`,
    label: '',
    underlay: wan?.name ?? '',
    address: `10.${89 - n}.0.1/24`,
    certificate: certs.value[0]?.name ?? NONE,
    host: '',
    mschapv2: false,
    redirect_gateway: false,
    routes: [],
    dns: [],
    peer_address: '',
    peer_id: '',
    psk: '',
    networks: [],
  })
  suggested.value = newForm.address
  newOpen.value = true
}
// The suggested address follows the kind: a dial-in prefix for remote
// access, none for a site (optional there); a typed one stays.
const suggested = ref('')
watch(
  () => newForm.kind,
  (k, old) => {
    if (!old) {
      suggested.value = newForm.address
      return
    }
    if (k === 'site-to-site' && newForm.address === suggested.value) newForm.address = ''
    else if (k === 'remote-access' && !newForm.address) newForm.address = suggested.value
  },
)
async function saveNewVPN() {
  newSaving.value = true
  const f = newForm
  const ra = f.kind === 'remote-access'
  const hasCert = !ra || f.certificate !== NONE
  try {
    const row = {
      name: f.name,
      label: f.label || kindLabel.value,
      enabled: hasCert,
      addresses: f.address ? [f.address] : [],
      mtu: 0,
      underlay: f.underlay,
      mode: f.kind,
    }
    if (ra) {
      Object.assign(row, {
        server_certificate: hasCert ? f.certificate : null,
        server_host: f.host,
        server_password: true,
        server_mschapv2: f.mschapv2,
        server_certificates: false,
        server_redirect_gateway: f.redirect_gateway,
        server_routes: f.redirect_gateway ? [] : [...f.routes],
        server_dns: [...f.dns],
        server_two_factor: OFF,
        server_role: ANY,
      })
    } else {
      Object.assign(row, {
        peer_address: f.peer_address,
        peer_remote_id: f.peer_id,
        peer_auth: 'psk',
        peer_start: 'always',
        ...(f.psk ? { new_peer_psk: f.psk } : {}),
      })
    }
    await tunnels.create(row)
    // The peer's networks go to the tunnel by static routes.
    for (const destination of ra ? [] : f.networks)
      await staticRoutes.create({
        destination,
        interface: f.name,
        gateway: '',
        vrf: '',
        enabled: true,
      })
    newOpen.value = false
    crud.value?.reload()
    if (!ra && !f.psk) await generatePSK({ name: f.name })
    toast.add({
      title: `Created ${f.name}`,
      description: ra
        ? (hasCert ? '' : 'Choose its certificate and enable it. ') +
          `Allow the clients' traffic with firewall rules on ${f.name}, commit, then hand out a client profile.`
        : 'Give the peer the same key, allow the traffic between the sites with firewall rules, then commit.',
      color: 'success',
    })
  } catch (err) {
    toast.add({ title: errMsg(err, 'Create failed'), color: 'error' })
    crud.value?.reload()
  } finally {
    newSaving.value = false
  }
}

// ----- Info: the SAs, every 10 s.
const status = ref({ instances: [] })
const statusLoading = ref(false)
async function loadStatus() {
  statusLoading.value = true
  try {
    status.value = await api.agentIpsec()
  } catch {
    // shown as nothing up
  } finally {
    statusLoading.value = false
  }
}
const auto = useAutoRefresh(loadStatus, { seconds: 10, active: () => tab.value === 'info' })
const mine = computed(() =>
  (status.value.instances ?? []).filter((x) => x.instance === store.current?.name),
)
const errors = computed(() => mine.value.filter((x) => x.error).map((x) => x.error))
const sas = computed(() =>
  mine.value.flatMap((x) =>
    (x.sas ?? []).map((sa) => {
      const kids = sa.children ?? []
      const sum = (k) => kids.reduce((n, c) => n + (c[k] ?? 0), 0)
      return { ...sa, bytes_in: sum('bytes_in'), bytes_out: sum('bytes_out'), kids }
    }),
  ),
)
const { search, filtered: shownSAs } = useSearch(sas, (s) =>
  valuesText(s.interface, s.state, s.remote_host, s.remote_id, s.user, s.local_host, s.algorithms),
)
function duration(s) {
  if (!s && s !== 0) return '—'
  if (s < 60) return `${s} s`
  if (s < 3600) return `${Math.floor(s / 60)} min`
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`
  return `${Math.floor(s / 86400)} d ${Math.floor((s % 86400) / 3600)} h`
}
</script>

<template>
  <NeedInstance>
    <UTabs v-model="tab" :items="tabs" :unmount-on-hide="false">
      <template #info>
        <div class="space-y-4 pt-2">
          <div class="card">
            <div class="mb-2 flex flex-wrap items-center justify-between gap-3">
              <div class="text-lg font-semibold">Security associations</div>
              <AutoRefreshButton :auto="auto" :loading="statusLoading" />
            </div>
            <UAlert
              v-for="e in errors"
              :key="e"
              color="warning"
              variant="subtle"
              class="mb-2"
              :title="e"
            />
            <SearchInput v-model="search" class="mb-2" />
            <div class="overflow-x-auto">
              <table class="w-full text-sm">
                <thead>
                  <tr class="text-left text-muted">
                    <th v-if="auth.canEdit" class="py-1 pr-3"></th>
                    <th class="py-1 pr-3">Tunnel</th>
                    <th class="py-1 pr-3">State</th>
                    <th class="py-1 pr-3">Peer</th>
                    <th class="py-1 pr-3">Identity</th>
                    <th class="py-1 pr-3">User</th>
                    <th class="py-1 pr-3">Up</th>
                    <th class="py-1 pr-3">Rekeying in</th>
                    <th class="py-1 pr-3">Received</th>
                    <th class="py-1 pr-3">Sent</th>
                    <th class="py-1 pr-3">IPsec SAs</th>
                    <th class="py-1 pr-3">Algorithms</th>
                  </tr>
                </thead>
                <tbody>
                  <tr
                    v-for="s in shownSAs"
                    :key="`${s.interface}-${s.id}`"
                    class="border-t border-default align-top"
                  >
                    <td v-if="auth.canEdit" class="py-1 pr-3">
                      <UButton
                        icon="i-lucide-unplug"
                        variant="outline"
                        size="sm"
                        color="neutral"
                        :title="s.user ? `End ${s.user}'s sessions` : 'Reset the tunnel'"
                        @click="resetTunnel(s.interface, s.user)"
                      />
                    </td>
                    <td class="py-1 pr-3 font-mono font-medium">{{ s.interface }}</td>
                    <td class="py-1 pr-3 text-xs">{{ s.state }}</td>
                    <td class="py-1 pr-3 font-mono text-xs">{{ s.remote_host }}</td>
                    <td class="py-1 pr-3 text-xs">{{ s.remote_id }}</td>
                    <td class="py-1 pr-3 text-xs">
                      {{ s.user || '—' }}
                      <span v-if="s.virtual_ips?.length" class="font-mono text-muted">
                        {{ s.virtual_ips.join(', ') }}
                      </span>
                    </td>
                    <td class="py-1 pr-3 text-xs">{{ duration(s.established) }}</td>
                    <td class="py-1 pr-3 text-xs">{{ duration(s.rekey) }}</td>
                    <td class="py-1 pr-3 text-xs">{{ bytes(s.bytes_in) }}</td>
                    <td class="py-1 pr-3 text-xs">{{ bytes(s.bytes_out) }}</td>
                    <td class="py-1 pr-3 text-xs">
                      <div v-for="c in s.kids" :key="c.id">
                        {{ c.state }} {{ (c.remote_ts ?? []).join(', ') }}
                        <span v-if="c.encap" class="text-muted">(UDP)</span>
                      </div>
                    </td>
                    <td class="py-1 pr-3 text-xs">{{ s.algorithms }}</td>
                  </tr>
                  <tr v-if="!shownSAs.length">
                    <td colspan="12" class="py-2 text-muted">
                      No tunnel is up. One set to start always comes up within seconds of a commit;
                      check the peer's address, identity and key.
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </template>

      <template #config>
        <div class="pt-2">
          <CrudPage
            ref="crud"
            title="IPsec tunnels"
            description="Route-based IPsec (IKEv2) to other firewalls and cloud VPN gateways: what is routed to a tunnel's interface is encrypted to its peer."
            noun="IPsec tunnel"
            new-label="New tunnel (blank)"
            :api="tunnels"
            :params="{ _vf: store.currentName }"
            :columns="columns"
            :fields="fields"
            :item-name="(r) => `IPsec tunnel ${withLabel(r.label, r.name)}`"
            :defaults="{
              name: '',
              label: '',
              enabled: true,
              addresses: [],
              mtu: 0,
              underlay: '',
              peer_address: '',
              peer_auth: 'psk',
              peer_start: 'always',
              peer_local_ts: [],
              peer_remote_ts: [],
              ike_proposals: [],
              esp_proposals: [],
              ike_lifetime: 0,
              child_lifetime: 0,
              dpd_delay: 0,
              force_encap: false,
              mode: 'site-to-site',
              server_password: true,
              server_certificates: false,
              server_mschapv2: false,
              server_routes: [],
              server_dns: [],
              server_redirect_gateway: false,
              server_two_factor: OFF,
              server_role: ANY,
            }"
          >
            <template v-if="auth.canEdit" #toolbar>
              <UButton icon="i-lucide-plus" label="New VPN" @click="openNewVPN" />
            </template>
            <template #row-actions="{ row }">
              <UButton
                v-if="isRA(row) && row.server_password"
                icon="i-lucide-download"
                variant="outline"
                size="sm"
                color="neutral"
                title="Client profile"
                @click="openProfile(row)"
              />
              <UButton
                v-if="auth.isAdmin && isRA(row) && row.server_certificates"
                icon="i-lucide-id-card"
                variant="outline"
                size="sm"
                color="neutral"
                title="A user's certificate"
                @click="openUserCert(row)"
              />
              <UButton
                v-if="auth.canEdit && row.enabled"
                icon="i-lucide-rotate-ccw"
                variant="outline"
                size="sm"
                color="neutral"
                title="Reset the tunnel"
                @click="resetTunnel(row.name)"
              />
              <UButton
                v-if="auth.canEdit && isS2S(row)"
                icon="i-lucide-key-round"
                variant="outline"
                size="sm"
                color="neutral"
                title="New random pre-shared key"
                @click="generatePSK(row)"
              />
            </template>
          </CrudPage>
        </div>
      </template>
    </UTabs>

    <UModal
      :open="newOpen"
      title="New IPsec VPN"
      :ui="wideModal"
      :dismissible="false"
      @update:open="newGuard.onUpdateOpen"
    >
      <template #body>
        <form id="ipsec-new-form" class="space-y-3" @submit.prevent="saveNewVPN">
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
          <UFormField
            :ui="inlineField"
            label="Underlay"
            help="The interface the encrypted packets leave and arrive by, usually the WAN."
            required
          >
            <USelect v-model="newForm.underlay" :items="underlayItems" class="w-56" />
          </UFormField>
          <template v-if="newForm.kind === 'remote-access'">
            <UFormField
              :ui="inlineField"
              label="Tunnel address"
              help="This firewall's address in the tunnel; clients get the free addresses of its prefix."
              required
            >
              <UInput v-model="newForm.address" class="w-56 font-mono" required />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="Certificate"
              help="The server's, of the name clients connect to (Certificates). None yet: the tunnel is created disabled."
            >
              <USelect v-model="newForm.certificate" :items="newCertItems" class="w-56" />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="Server name"
              help="The name clients connect to: its certificate's."
            >
              <UInput
                v-model="newForm.host"
                class="w-full font-mono"
                placeholder="vpn.example.com"
              />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="MS-CHAPv2 for AD users"
              help="Active Directory users may log in from the clients built into Windows and Android too."
            >
              <USwitch v-model="newForm.mschapv2" />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="All traffic through the tunnel"
              help="Add a NAT rule that masquerades the tunnel's traffic out of the WAN."
            >
              <USwitch v-model="newForm.redirect_gateway" />
            </UFormField>
            <UFormField
              v-if="!newForm.redirect_gateway"
              :ui="inlineField"
              label="Networks"
              help="What the clients reach through the tunnel. Empty: everything."
            >
              <TagsInput
                v-model="newForm.routes"
                class="w-full font-mono"
                placeholder="192.168.1.0/24"
              />
            </UFormField>
            <UFormField :ui="inlineField" label="DNS servers">
              <TagsInput v-model="newForm.dns" class="w-full font-mono" placeholder="10.20.0.1" />
            </UFormField>
            <p class="text-xs text-muted">
              Users log in with their name and password, as to the GUI. Certificate logins,
              two-factor codes and who may log in are set in the tunnel afterwards.
            </p>
          </template>
          <template v-else>
            <div class="pt-2 font-semibold">Remote site</div>
            <UFormField
              :ui="inlineField"
              label="Peer"
              help="The peer's public address or DNS name."
              required
            >
              <UInput
                v-model="newForm.peer_address"
                class="w-full font-mono"
                placeholder="198.51.100.20 or vpn.example.org"
                required
              />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="Peer's identity"
              help="The IKE identity the peer presents. Empty: its address."
            >
              <UInput v-model="newForm.peer_id" class="w-full font-mono" />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="Pre-shared key"
              help="At least 16 characters; the peer needs the same. Empty: a random one is made and shown."
            >
              <UInput v-model="newForm.psk" type="password" class="w-full font-mono" />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="Remote networks"
              help="The networks behind the peer, routed to the tunnel by static routes."
            >
              <TagsInput
                v-model="newForm.networks"
                class="w-full font-mono"
                placeholder="192.168.50.0/24"
              />
            </UFormField>
            <UFormField
              :ui="inlineField"
              label="Tunnel address"
              help="Optional: this end's address in the tunnel, for routing protocols (169.254.20.1/30)."
            >
              <UInput v-model="newForm.address" class="w-56 font-mono" />
            </UFormField>
          </template>
        </form>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton color="neutral" variant="ghost" @click="newGuard.close">Cancel</UButton>
          <UButton type="submit" form="ipsec-new-form" :loading="newSaving">Create</UButton>
        </div>
      </template>
    </UModal>
    <UModal
      v-model:open="pskOpen"
      :title="`Pre-shared key of ${psk.name}`"
      :ui="{ content: 'max-w-xl' }"
      :dismissible="false"
    >
      <template #body>
        <div class="space-y-3">
          <pre class="overflow-auto rounded bg-elevated p-3 font-mono text-sm">{{ psk.key }}</pre>
          <p class="text-xs text-muted">
            Give the peer the same key. It is shown this once; commit to use it.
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
            @click="copy(psk.key)"
          />
          <UButton label="Close" @click="pskOpen = false" />
        </div>
      </template>
    </UModal>
    <UModal
      v-model:open="userCertOpen"
      :title="`A user's certificate for ${userCert.tunnel}`"
      :ui="{ content: 'max-w-xl' }"
      :dismissible="false"
    >
      <template #body>
        <div v-if="!userCert.result" class="space-y-3">
          <UFormField label="User">
            <USelect v-model="userCert.user" :items="userItems" class="w-64" />
          </UFormField>
          <UFormField label="Valid for (days)">
            <UInput v-model.number="userCert.days" type="number" class="w-40" />
          </UFormField>
          <UFormField label="File">
            <USelect v-model="userCert.format" :items="certFormats" class="w-full" />
          </UFormField>
          <p class="text-xs text-muted">
            Signed by the users' CA, for this user's logins. It is kept nowhere: a user removed, or
            no longer allowed to log in, can't log in with it.
          </p>
        </div>
        <div v-else class="space-y-3">
          <p class="text-sm">{{ userCert.result.filename }} is downloaded. Its passphrase:</p>
          <pre class="rounded bg-elevated p-3 font-mono text-sm">{{
            userCert.result.passphrase
          }}</pre>
          <p class="text-xs text-muted">Shown this once; the user needs it to import the file.</p>
        </div>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <template v-if="!userCert.result">
            <UButton
              color="neutral"
              variant="outline"
              label="Cancel"
              @click="userCertOpen = false"
            />
            <UButton label="Make and download" :disabled="!userCert.user" @click="makeUserCert" />
          </template>
          <template v-else>
            <UButton
              color="neutral"
              variant="outline"
              icon="i-lucide-copy"
              label="Copy"
              @click="copy(userCert.result.passphrase)"
            />
            <UButton label="Close" @click="userCertOpen = false" />
          </template>
        </div>
      </template>
    </UModal>
    <UModal
      v-model:open="profileOpen"
      :title="`Client profile for ${profile.tunnel}`"
      :ui="{ content: 'max-w-xl' }"
      :dismissible="false"
    >
      <template #body>
        <div class="space-y-3">
          <UFormField label="Client">
            <USelect v-model="profile.format" :items="profileFormats" class="w-full" />
          </UFormField>
          <UFormField label="User" hint="Optional: empty, the client asks">
            <UInput v-model="profile.user" class="w-64" />
          </UFormField>
          <p class="text-xs text-muted">
            Sets up the VPN on the user's device, for password logins. It holds no password: the
            client asks when connecting. The server's CA is in it when it isn't a public one.
          </p>
        </div>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton color="neutral" variant="outline" label="Cancel" @click="profileOpen = false" />
          <UButton label="Download" @click="makeProfile" />
        </div>
      </template>
    </UModal>
  </NeedInstance>
</template>
