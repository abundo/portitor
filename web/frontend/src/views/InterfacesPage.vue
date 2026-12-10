<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
import AutoRefreshButton from '@/components/AutoRefreshButton.vue'
import CrudPage from '@/components/CrudPage.vue'
import DhcpClientLease from '@/components/DhcpClientLease.vue'
import NeedInstance from '@/components/NeedInstance.vue'
import SearchInput from '@/components/SearchInput.vue'
import { computed, reactive, ref } from 'vue'
import { config, path, vfApi, vfPath } from '@/api/config'
import http, { errMsg } from '@/api/http'
import { useToast } from '@nuxt/ui/composables'
import { useStatusRefresh } from '@/composables/useAutoRefresh'
import { useInstanceRefs, withLabel } from '@/composables/useInstanceRefs'
import { useAuthStore } from '@/stores/auth'
import { useDeployStore } from '@/stores/deploy'
import { bytes } from '@/utils/bytes'
import { formatMac } from '@/utils/mac'
import { useSearch } from '@/utils/search'
import { useFormGuard } from '@/composables/useFormGuard'
import { useNicRename } from '@/composables/useNicRename'
import { inlineField, wideModal } from '@/utils/form'

const { store, ifaceList, vrfList, ifaceText, zonesOf, reload } = useInstanceRefs()
const deploy = useDeployStore()
const auth = useAuthStore()
const isMissing = (row) =>
  row.type === 'physical' &&
  deploy.missingNics.some((n) => n.name === row.name && n.instance === store.current?.name)
// The MAC address the firewall reports; a physical port not yet moved into
// the instance is looked up among all NICs.
function macOf(row) {
  const inst = deploy.status?.instances?.find((i) => i.name === store.current?.name)
  const mac = inst?.interfaces?.find((i) => i.name === row.name)?.mac
  if (mac || row.type !== 'physical') return mac ?? ''
  return deploy.status?.nics?.find((n) => n.name === row.name)?.mac ?? ''
}

const kinds = [
  { label: 'Physical', value: 'physical' },
  { label: 'VLAN', value: 'vlan' },
  { label: 'Bridge', value: 'bridge' },
  { label: 'WireGuard', value: 'wireguard' },
  { label: 'Loopback', value: 'loopback' },
  { label: '6in4 tunnel (Hurricane Electric)', value: '6in4' },
  { label: 'VXLAN', value: 'vxlan' },
  { label: 'OpenVPN server', value: 'openvpn' },
  { label: 'IPsec tunnel', value: 'ipsec' },
]
const is6in4 = (f) => f.type === '6in4'
const isVxlan = (f) => f.type === 'vxlan'
// LLDP runs on the ethernet kinds.
const lldpKinds = ['physical', 'vlan', 'bridge', 'vxlan']
const modes = [
  { label: 'Static', value: 'static' },
  { label: 'DHCP client', value: 'dhcp' },
  { label: 'None', value: 'none' },
]

const columns = [
  { key: 'name', label: 'Interface', class: 'font-mono font-medium' },
  { key: 'label', label: 'Label', class: 'font-medium' },
  {
    key: 'type',
    label: 'Type',
    format: (r) =>
      r.type === 'vlan'
        ? `vlan ${r.vlan_id} on ${ifaceText(r.parent)}`
        : r.type === '6in4'
          ? `6in4 to ${r.tunnel_remote}`
          : r.type === 'vxlan'
            ? `vxlan ${r.vxlan_vni}${r.vxlan_device ? ` on ${ifaceText(r.vxlan_device)}` : ''}`
            : r.type,
  },
  { key: 'mac', label: 'MAC', class: 'font-mono text-xs', format: (r) => formatMac(macOf(r)) },
  { key: 'zones', label: 'Zones', format: (r) => zonesOf(r.name).join(', ') },
  { key: 'vrf', label: 'VRF', class: 'font-mono' },
  { key: 'ipv4_mode', label: 'IPv4', format: (r) => (is6in4(r) ? '' : r.ipv4_mode) },
  { key: 'broker', label: 'Endpoint update' },
  // The DHCP clients' addresses (or states) too: the cell's tooltip, search
  // and sort read this text.
  { key: 'addresses', label: 'Addresses', format: addressesText },
  { key: 'enabled', label: 'Up' },
  { key: 'description', label: 'Description' },
]

// Other interfaces of the instance, as items that show their labels, for a
// VLAN's parent and a bridge's members; a name the form holds but the
// instance lacks stays listed.
function otherIfaces(f, keep = []) {
  const names = ifaceList.value.filter((i) => i.name !== f.id).map((i) => i.name)
  return [...new Set([...names, ...keep.filter(Boolean)])].map((n) => ({
    label: ifaceText(n),
    value: n,
  }))
}

// Interfaces are in the configuration tree, under their virtual firewall;
// _instance, the form's choice of it, moves one to another (move-to) once
// it is saved.
const ifaceApi = vfApi('interface')
const here = () => store.currentName
const interfaces = {
  ...ifaceApi,
  list: async () => (await ifaceApi.list()).map((r) => ({ ...r, _instance: here() })),
  create: async (r) => {
    const made = await ifaceApi.create(r)
    await moveTo(made, r._instance)
    return made
  },
  update: async (id, r) => {
    const saved = await ifaceApi.update(id, r)
    await moveTo(saved, r._instance)
    return saved
  },
}
async function moveTo(row, instance) {
  if (instance && instance !== here())
    await config.action(`${vfPath()}/${path(['interface', row.name])}`, 'move-to', { instance })
}

const fields = [
  {
    key: 'name',
    label: 'Name',
    required: true,
    placeholder: 'eth0',
    hint: "The Linux interface name. To give a physical NIC another name, use Rename NIC in the table: the NIC takes it at the firewall's next boot.",
  },
  {
    key: 'label',
    label: 'Label',
    placeholder: 'WAN',
    hint: 'A short name shown before the interface name wherever an interface is picked: WAN (ens18).',
  },
  {
    key: '_instance',
    label: 'Virtual firewall',
    type: 'select',
    items: () => store.list.map((i) => ({ label: i.name, value: i.name })),
    show: () => store.list.length > 1,
    hint: 'Changing it moves the interface to that virtual firewall, with its addresses. Its rules, routes and VLANs must go first; it leaves its interface zones.',
  },
  { key: 'type', label: 'Type', type: 'select', items: kinds, disabled: (f) => !!f.id },
  { key: 'description', label: 'Description' },
  { key: 'enabled', label: 'Enabled', type: 'switch' },
  {
    key: 'cluster_role',
    label: 'Cluster role',
    type: 'select',
    items: [
      { value: '', label: 'Traffic' },
      { value: 'cluster_link', label: 'Cluster link' },
      { value: 'management', label: 'Management' },
    ],
    show: (f) => f.type === 'physical' && !!store.current?.is_default,
    hint: 'A firewall cluster needs both: the cluster link, a direct cable between the two firewalls, and the management interface, on a network of its own with the witness. The management interface has an address for each firewall; the cluster link needs none. Traffic interfaces are the same on both firewalls; only the active one forwards on them.',
  },
  {
    key: 'cluster_monitor',
    label: 'Cluster monitor',
    type: 'switch',
    show: (f) => f.type === 'physical' && !f.cluster_role,
    hint: 'In a firewall cluster, watches this link: when the standby has more watched links up for 2 s, the traffic moves to it. Turn it off for an interface a failover would not help.',
  },
  {
    key: 'cluster_gateway',
    label: 'Management gateway',
    placeholder: '172.25.38.10 or peer',
    show: (f) => f.cluster_role === 'management',
    hint: 'What the standby firewall uses for its own traffic (updates, NTP, downloads). A router on the management network, or peer: the active firewall forwards it.',
  },
  {
    key: 'parent',
    label: 'Parent interface',
    type: 'select',
    items: (f) => otherIfaces(f, [f.parent]),
    show: (f) => f.type === 'vlan',
  },
  { key: 'vlan_id', label: 'VLAN id', type: 'number', show: (f) => f.type === 'vlan' },
  {
    key: 'members',
    label: 'Bridge members',
    type: 'multiselect',
    items: (f) => otherIfaces(f),
    show: (f) => f.type === 'bridge',
  },
  {
    key: 'vrf',
    label: 'VRF',
    type: 'select',
    nullable: true,
    text: true,
    items: (f) =>
      [...new Set([...vrfList.value.map((v) => v.name), f.vrf].filter(Boolean))].map((n) => ({
        label: n,
        value: n,
      })),
    hint: 'The VRF (Routing → VRF) whose table routes this interface; — : the main table. Changing it moves the interface to that VRF. A bridge’s member goes with its bridge.',
  },
  {
    key: 'ipv4_mode',
    label: 'IPv4',
    type: 'select',
    items: (f) =>
      f.type === 'wireguard' || f.type === 'loopback' || f.type === 'openvpn' || f.type === 'ipsec'
        ? modes.filter((m) => m.value !== 'dhcp')
        : modes,
    show: (f) => !is6in4(f) && f.cluster_role !== 'cluster_link',
    hint: 'Static: the addresses below. DHCP client: IPv4 from a DHCP server, and no addresses below.',
  },
  {
    key: 'dhcp_no_default_route',
    label: 'No default route from DHCP',
    type: 'switch',
    show: (f) => f.ipv4_mode === 'dhcp',
    hint: 'Ignore the router the DHCP server offers, e.g. on a LAN; the default route comes from the WAN.',
  },
  {
    key: 'addresses',
    label: 'IP addresses',
    type: 'tags',
    placeholder: '192.168.1.1/24',
    disabled: (f) => f.ipv4_mode === 'dhcp',
    show: (f) => !is6in4(f) && f.cluster_role !== 'cluster_link',
    hint: 'Addresses of the firewall on this interface with their prefix length, IPv4 and IPv6, as many as needed: 192.168.1.1/24, fd00:1::1/64. Their prefixes appear under Hosts & prefixes; DHCP and router advertisements are turned on for them under DHCP. An IPv6 address in the prefix delegated to another interface names it: <wan0>:2000::1/64 is subnet 2000 of the prefix wan0 gets, host ::1; its /64 is announced with router advertisements (SLAAC), and can get a DHCPv6 server under DHCP.',
  },
  {
    key: 'peer_addresses',
    label: 'Cluster peer addresses',
    type: 'tags',
    placeholder: '192.168.1.2/24',
    show: (f) => f.cluster_role === 'management',
    hint: "The secondary firewall's own addresses on this interface, one for each address above in the same prefix and order. Traffic interfaces have the same addresses on both firewalls.",
  },
  {
    key: 'addresses',
    label: 'IPv6 addresses',
    type: 'tags',
    placeholder: '2001:470:1f0a:12::2/64',
    show: is6in4,
    hint: "The firewall's end of the tunnel, with its prefix length (Client IPv6 Address). The routed prefixes go on LAN interfaces.",
  },
  {
    key: 'ipv6_accept_ra',
    label: 'IPv6 SLAAC (accept router advertisements)',
    type: 'switch',
    show: (f) => !is6in4(f),
  },
  {
    key: 'dhcpv6',
    label: 'DHCPv6 client',
    type: 'switch',
    show: (f) => !['wireguard', 'loopback', '6in4', 'openvpn', 'ipsec'].includes(f.type),
    hint: 'Ask a DHCPv6 server for an IPv6 address. Needs router advertisements accepted: the default route comes from them.',
  },
  {
    key: 'dhcpv6_pd',
    label: 'Prefix delegation',
    type: 'switch',
    show: (f) => f.dhcpv6,
    hint: 'Also ask for a delegated prefix, for the addresses of other interfaces written as <this interface>:subnet::host/64.',
  },
  {
    key: 'dhcpv6_pd_length',
    label: 'Delegated prefix length',
    type: 'number',
    show: (f) => f.dhcpv6 && f.dhcpv6_pd,
    hint: 'The prefix length to ask for, e.g. 56; 0 lets the server choose.',
  },
  {
    key: 'xlat464',
    label: '464XLAT',
    type: 'switch',
    show: (f) => f.type !== 'loopback' && !is6in4(f),
    hint: 'For clients with a CLAT (Android, iOS, macOS), which reach IPv4 over IPv6 only: router advertisements on this interface announce the NAT64 prefix (Network → NAT64; PREF64), and its DHCPv4 tells them IPv4 is not needed (option 108, IPv6-only preferred). Needs router advertisements on the interface (DHCP).',
  },
  {
    key: 'mtu',
    label: 'MTU',
    type: 'number',
    hint: '0 keeps the default (1480 for a 6in4 tunnel, which must match the MTU set at tunnelbroker.net, Advanced tab).',
  },
  {
    key: 'lldp',
    label: 'LLDP',
    type: 'switch',
    show: (f) => lldpKinds.includes(f.type),
    hint: 'Announce the firewall with LLDP on this interface and list the LLDP neighbours heard on it under Neighbours.',
  },
  {
    key: 'shape_egress',
    label: 'Shape upload (Mbit/s)',
    type: 'number',
    show: (f) => f.type !== 'loopback',
    hint: 'Outgoing line speed. Traffic is shaped at 95% of it so queues stay here, not in the modem. 0: off.',
  },
  {
    key: 'shape_ingress',
    label: 'Shape download (Mbit/s)',
    type: 'number',
    show: (f) => f.type !== 'loopback',
    hint: 'Incoming line speed, for shaping received traffic. 0: off.',
  },
  {
    key: 'mss_clamp',
    label: 'Clamp TCP MSS',
    type: 'switch',
    show: (f) => f.type !== 'loopback',
    hint: 'Lowers the maximum segment size in the TCP handshakes forwarded through this interface, so connections never send packets too big for it: for tunnels (WireGuard, 6in4, OpenVPN) and uplinks with a smaller MTU (PPPoE, 1492), where path MTU discovery fails when ICMP is filtered on the way. The MSS is only ever lowered.',
  },
  {
    key: 'mss_clamp_value',
    label: 'MSS',
    type: 'number',
    show: (f) => f.type !== 'loopback' && f.mss_clamp,
    hint: "0 takes it from the MTU of the route out (and, coming in, this interface's MTU, when set or a tunnel's). Otherwise the IPv4 MSS, e.g. 1452 for PPPoE (IPv6 gets 20 less); 536-65495.",
  },
  {
    key: 'rpf',
    label: 'Reverse path check',
    type: 'switch',
    show: (f) => f.type !== 'loopback',
    hint: "Drops packets that come in on this interface from a source the virtual firewall would not route back out of it (strict uRPF): spoofed sources. Leave it off where routing is asymmetric on purpose, such as a second uplink that isn't the default route or policy routes for incoming traffic. The Rules page shows what it dropped.",
  },
  { key: 'vxlan_heading', label: 'VXLAN', type: 'heading', show: isVxlan },
  {
    key: 'vxlan_vni',
    label: 'VNI',
    type: 'number',
    required: true,
    show: isVxlan,
    hint: 'The VXLAN network identifier (1-16777215), the same on every VTEP of the segment and unique in the virtual firewall.',
  },
  {
    key: 'vxlan_local',
    label: 'Local address',
    placeholder: '192.0.2.1',
    show: isVxlan,
    hint: "The firewall's VTEP address, the source of the VXLAN packets (an address of the virtual firewall, often a loopback's). EVPN and IPv6 remotes need it.",
  },
  {
    key: 'vxlan_device',
    label: 'Underlay interface',
    type: 'select',
    nullable: true,
    text: true,
    items: (f) => otherIfaces(f, [f.vxlan_device]),
    show: isVxlan,
    hint: 'The interface the VXLAN packets leave by, and the only one they are accepted on. — : as routed, accepted on any.',
  },
  {
    key: 'vxlan_port',
    label: 'UDP port',
    type: 'number',
    show: isVxlan,
    hint: '0 is the standard port, 4789.',
  },
  {
    key: 'vxlan_remotes',
    label: 'Remote VTEPs',
    type: 'tags',
    placeholder: '192.0.2.2',
    show: isVxlan,
    hint: "The other VTEPs' addresses: broadcast and unknown frames are sent to each. With EVPN (Routing → BGP) BGP finds the VTEPs, and this lists the ones allowed to send (empty: any). VXLAN packets from them are accepted automatically. Put the VXLAN in a bridge to join it to a LAN.",
  },
  { key: 'tunnel_heading', label: 'Tunnel', type: 'heading', show: is6in4 },
  {
    key: 'tunnel_remote',
    label: 'Server IPv4 address',
    required: true,
    placeholder: '216.66.80.90',
    show: is6in4,
    hint: "The tunnel server's IPv4 address (Server IPv4 Address on the tunnel's page at tunnelbroker.net). IPv6 in IPv4 (protocol 41) from and to it is accepted automatically.",
  },
  {
    key: 'tunnel_local',
    label: 'Local IPv4 address',
    placeholder: 'any',
    show: is6in4,
    hint: "The firewall's IPv4 address the tunnel uses. Empty (any) for an address from DHCP, or behind NAT, where the router in front must forward protocol 41 to the firewall.",
  },
  {
    key: 'tunnel_default_route',
    label: 'IPv6 default route',
    type: 'switch',
    show: is6in4,
    hint: 'Route IPv6 (::/0) through the tunnel, with metric 512: a static ::/0 under Routing → Static (metric 0) still wins, one from router advertisements (1024) loses.',
  },
  {
    key: 'broker_heading',
    label: 'Hurricane Electric tunnel broker',
    type: 'heading',
    show: is6in4,
  },
  {
    key: 'he_tunnel_id',
    label: 'Tunnel ID',
    placeholder: '123456',
    show: is6in4,
    hint: "Tells tunnelbroker.net the firewall's IPv4 address whenever it changes, so the tunnel follows a dynamic address. Empty turns it off. The Tunnel ID is on the tunnel's page.",
  },
  {
    key: 'he_username',
    label: 'User name',
    show: (f) => is6in4(f) && !!f.he_tunnel_id,
    hint: 'The tunnelbroker.net account’s user name.',
  },
  {
    key: 'new_he_update_key',
    label: 'Update key',
    type: 'password',
    show: (f) => is6in4(f) && !!f.he_tunnel_id,
    hint: "The tunnel's Update Key (Advanced tab).",
  },
  {
    key: 'wg_note',
    label: 'The WireGuard port, client endpoint and peers are set up under VPN → WireGuard.',
    type: 'heading',
    show: (f) => f.type === 'wireguard',
  },
  {
    key: 'ovpn_note',
    label: 'The OpenVPN server (port, certificate, logins) is set up under VPN → OpenVPN.',
    type: 'heading',
    show: (f) => f.type === 'openvpn',
  },
  {
    key: 'ipsec_note',
    label: 'The IPsec tunnel (underlay, peer, authentication) is set up under VPN → IPsec.',
    type: 'heading',
    show: (f) => f.type === 'ipsec',
  },
]

// The DHCP client's lease on the interface, if it runs one: DHCPv4
// (family '') or DHCPv6.
function addressesText(row) {
  const leases = ['', 'ipv6'].map((fam) => leaseOf(row, fam)).filter(Boolean)
  return [
    ...leases.flatMap((l) =>
      l.state === 'bound'
        ? [l.address, ...(l.prefixes ?? []).map((p) => `${p} delegated`)].filter(Boolean)
        : [l.state],
    ),
    ...(row.addresses ?? []),
  ].join(', ')
}

function leaseOf(row, family = '') {
  if (family === '' ? row.ipv4_mode !== 'dhcp' : !row.dhcpv6) return null
  return (
    deploy.status?.dhcp_client_leases?.find(
      (l) =>
        l.instance === store.current?.name &&
        l.interface === row.name &&
        (l.family ?? '') === family,
    ) ?? null
  )
}

// Asks the agent's DHCP (family '') or DHCPv6 client on the interface to
// renew its lease now; the new lease shows with the next status poll.
const toast = useToast()
const renewing = ref('')
async function renew(row, family = '') {
  const key = `${row.name}/${family}`
  renewing.value = key
  try {
    await http.post('/agent/dhcp/renew', {
      instance: store.current?.name,
      interface: row.name,
      family,
    })
    toast.add({
      title: `${family ? 'DHCPv6' : 'DHCP'} renew sent on ${withLabel(row.label, row.name)}`,
      color: 'info',
    })
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  } finally {
    if (renewing.value === key) renewing.value = ''
  }
}

// The agent's status (state, MAC, leases, statistics), refreshed every 5 s
// on the page and in the Statistics dialog.
const { auto, loading } = useStatusRefresh()

// Interface statistics as the firewall reports them, for the Statistics
// dialog.
const statsOpen = ref(false)
const statsRows = computed(() => {
  const inst = deploy.status?.instances?.find((i) => i.name === store.current?.name)
  return (inst?.interfaces ?? [])
    .map((i) => ({ ...i, label: ifaceText(i.name) }))
    .sort((a, b) => a.name.localeCompare(b.name))
})
// The counters, received then sent; bad ones show in warning colour when
// not zero.
const statsCols = [
  { key: 'rx_bytes', label: 'Bytes', bytes: true, first: true },
  { key: 'rx_packets', label: 'Packets' },
  { key: 'rx_errors', label: 'Errors', bad: true },
  { key: 'rx_dropped', label: 'Dropped', bad: true },
  { key: 'rx_over_errors', label: 'Overruns', bad: true },
  { key: 'rx_multicast', label: 'Multicast' },
  { key: 'tx_bytes', label: 'Bytes', bytes: true, first: true },
  { key: 'tx_packets', label: 'Packets' },
  { key: 'tx_errors', label: 'Errors', bad: true },
  { key: 'tx_dropped', label: 'Dropped', bad: true },
  { key: 'tx_carrier_errors', label: 'Carrier', bad: true },
  { key: 'tx_collisions', label: 'Collisions', bad: true },
]
// The agent's endpoint updating of a 6in4 tunnel, if it has an account.
function brokerOf(row) {
  return (
    deploy.status?.tunnel_broker?.find(
      (t) => t.instance === store.current?.name && t.interface === row.name,
    ) ?? null
  )
}
const stateColor = { ok: 'success', error: 'error', pending: 'neutral', 'dry-run': 'neutral' }

const count = (n) => (n ?? 0).toLocaleString()

// Rename NIC (dev/design-nic-names.md): the NIC takes the name at the
// firewall's next boot; the configuration is renamed now and frozen until
// the reboot's commit.
const nicRename = useNicRename()
const renameOpen = ref(false)
const renaming = ref(false)
const renameForm = reactive({ interface: '', name: '', secondary: '' })
const renameGuard = useFormGuard(renameForm, renameOpen)
const proposal = (row) => {
  const l = (row.label || '').toLowerCase().replace(/[^a-z0-9_.-]/g, '')
  return l && !/^(eth|en|wl)/.test(l) ? l.slice(0, 15) : ''
}
function openRename(row) {
  Object.assign(renameForm, { interface: row.name, name: proposal(row), secondary: '' })
  renameOpen.value = true
}
async function doRename() {
  renaming.value = true
  try {
    const res = await nicRename.rename(
      renameForm.interface,
      renameForm.name.trim(),
      renameForm.secondary.trim(),
    )
    toast.add({ title: 'NIC rename pending', description: res?.message, color: 'warning' })
    renameOpen.value = false
    reload()
    deploy.refresh()
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  } finally {
    renaming.value = false
  }
}
const { search: statsSearch, filtered: statsFiltered } = useSearch(statsRows)
</script>

<template>
  <NeedInstance>
    <CrudPage
      title="Interfaces"
      description="Ports, VLANs, bridges, loopbacks and tunnels of this virtual firewall."
      info="Kinds: physical, VLAN, bridge, loopback, WireGuard, 6in4 (such as Hurricane Electric's tunnel broker), VXLAN, OpenVPN and IPsec."
      :api="interfaces"
      :params="{ _vf: store.currentName }"
      :columns="columns"
      :fields="fields"
      :item-name="(r) => `interface ${withLabel(r.label, r.name)}`"
      :search-text="
        (r) => [brokerOf(r)?.address, brokerOf(r)?.last_error].filter(Boolean).join(' ')
      "
      :defaults="{
        _instance: store.currentName,
        type: 'physical',
        label: '',
        enabled: true,
        cluster_monitor: true,
        ipv4_mode: 'static',
        addresses: [],
        members: [],
        vrf: '',
        mtu: 0,
        vlan_id: 0,
        dhcpv6: false,
        dhcpv6_pd: false,
        dhcpv6_pd_length: 0,
        lldp: false,
        xlat464: false,
        shape_egress: 0,
        shape_ingress: 0,
        mss_clamp: false,
        mss_clamp_value: 0,
        rpf: false,
        tunnel_remote: '',
        tunnel_local: '',
        tunnel_default_route: true,
        he_tunnel_id: '',
        he_username: '',
        new_he_update_key: '',
        vxlan_vni: 0,
        vxlan_local: '',
        vxlan_device: '',
        vxlan_port: 0,
        vxlan_remotes: [],
      }"
      new-label="New interface"
      @changed="reload()"
    >
      <template #toolbar-end>
        <AutoRefreshButton :auto="auto" :loading="loading" />
        <UButton
          icon="i-lucide-chart-column"
          label="Statistics"
          color="neutral"
          variant="outline"
          @click="statsOpen = true"
        />
      </template>
      <template #row-actions="{ row }">
        <UButton
          v-if="auth.isAdmin && row.type === 'physical' && !auth.replica"
          size="xs"
          color="neutral"
          variant="ghost"
          icon="i-lucide-tag"
          title="Rename NIC"
          @click="openRename(row)"
        />
      </template>
      <template #cell-name="{ row }">
        <span class="font-mono font-medium">{{ row.name }}</span>
        <UTooltip v-if="isMissing(row)" text="Not found on the firewall">
          <UIcon name="i-lucide-triangle-alert" class="ml-1 align-middle text-warning" />
        </UTooltip>
      </template>
      <template #cell-addresses="{ row }">
        <div v-for="fam in ['', 'ipv6']" :key="fam" class="flex items-center gap-1">
          <DhcpClientLease
            :lease="leaseOf(row, fam)"
            :no-default-route="fam === '' && row.dhcp_no_default_route"
          />
          <UTooltip v-if="leaseOf(row, fam)" :text="fam ? 'Renew DHCPv6' : 'Renew DHCP'">
            <UButton
              icon="i-lucide-refresh-cw"
              color="neutral"
              variant="ghost"
              size="xs"
              :label="fam ? 'v6' : 'v4'"
              :loading="renewing === `${row.name}/${fam}`"
              :disabled="!auth.canEdit"
              @click.stop="renew(row, fam)"
            />
          </UTooltip>
        </div>
        <div v-for="a in row.addresses ?? []" :key="a" class="font-mono text-xs">
          {{ a }}
        </div>
      </template>
      <template #cell-broker="{ row }">
        <template v-if="is6in4(row)">
          <span v-if="!row.he_tunnel_id" class="text-muted">off</span>
          <span v-else-if="!brokerOf(row)" class="text-muted">not deployed</span>
          <div v-else class="space-y-0.5">
            <UBadge
              :label="brokerOf(row).state"
              :color="stateColor[brokerOf(row).state] ?? 'neutral'"
              variant="subtle"
              size="sm"
            />
            <span v-if="brokerOf(row).address" class="ml-1 font-mono text-xs">
              {{ brokerOf(row).address }}
            </span>
            <div v-if="brokerOf(row).last_error" class="text-xs text-error">
              {{ brokerOf(row).last_error }}
            </div>
          </div>
        </template>
      </template>
      <template #cell-enabled="{ row }">
        <UIcon
          :name="row.enabled ? 'i-lucide-circle-check' : 'i-lucide-circle-off'"
          :class="row.enabled ? 'text-success' : 'text-muted'"
        />
      </template>
    </CrudPage>
    <UModal
      :open="renameOpen"
      title="Rename NIC"
      :dismissible="false"
      :ui="wideModal"
      @update:open="renameGuard.onUpdateOpen"
    >
      <template #body>
        <form id="nic-rename" class="space-y-3 text-sm" @submit.prevent="doRename">
          <p>
            The NIC takes the new name at the firewall's next boot; the interface is renamed in the
            configuration now, with everything that names it. Until the firewall has rebooted and
            the rename is committed (by itself), the configuration takes no other change.
            <template v-if="nicRename.clustered.value">
              In a firewall cluster, both firewalls' NICs are renamed, and both reboot together.
            </template>
          </p>
          <UFormField label="Interface" :ui="inlineField">
            <span class="font-mono">{{ renameForm.interface }}</span>
          </UFormField>
          <UFormField
            label="New name"
            :ui="inlineField"
            hint="Up to 15 characters, not one the kernel gives (eth0, ens18): wan, lan, mgmt"
          >
            <UInput v-model="renameForm.name" class="w-full font-mono" placeholder="wan" required />
          </UFormField>
          <UFormField
            v-if="nicRename.clustered.value"
            label="On the secondary"
            :ui="inlineField"
            hint="The NIC's name on the secondary now, when it differs"
          >
            <UInput
              v-model="renameForm.secondary"
              class="w-full font-mono"
              :placeholder="renameForm.interface"
            />
          </UFormField>
        </form>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton color="neutral" variant="ghost" @click="renameGuard.close">Cancel</UButton>
          <UButton type="submit" form="nic-rename" :loading="renaming" icon="i-lucide-tag"
            >Rename</UButton
          >
        </div>
      </template>
    </UModal>
    <UModal
      v-model:open="statsOpen"
      title="Interface statistics"
      :dismissible="false"
      :ui="{
        content:
          'w-[calc(100vw-2rem)] max-w-none sm:max-w-none sm:w-[calc(100vw-4rem)] h-[calc(100dvh-2rem)] sm:h-[calc(100dvh-4rem)]',
        body: 'overflow-y-auto',
      }"
    >
      <template #body>
        <div class="space-y-3">
          <div class="flex items-center justify-between gap-3">
            <SearchInput v-model="statsSearch" />
            <AutoRefreshButton :auto="auto" :loading="loading" />
          </div>
          <div class="overflow-x-auto">
            <table class="w-full text-sm whitespace-nowrap">
              <thead class="text-muted">
                <tr>
                  <th colspan="4" />
                  <th colspan="6" class="border-l border-default px-2 py-1 text-center">
                    Received
                  </th>
                  <th colspan="6" class="border-l border-default px-2 py-1 text-center">Sent</th>
                </tr>
                <tr class="border-b border-default text-left">
                  <th class="px-2 py-1">Interface</th>
                  <th class="px-2 py-1">Kind</th>
                  <th class="px-2 py-1">State</th>
                  <th class="px-2 py-1">MTU</th>
                  <th
                    v-for="c in statsCols"
                    :key="c.key"
                    class="px-2 py-1 text-right"
                    :class="{ 'border-l border-default': c.first }"
                  >
                    {{ c.label }}
                  </th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="i in statsFiltered" :key="i.name" class="border-b border-default">
                  <td class="px-2 py-1 font-mono font-medium">{{ i.label }}</td>
                  <td class="px-2 py-1">{{ i.type }}</td>
                  <td class="px-2 py-1">
                    <span :class="i.state === 'up' ? 'text-success' : 'text-muted'">
                      {{ i.state }}
                    </span>
                  </td>
                  <td class="px-2 py-1">{{ i.mtu }}</td>
                  <td
                    v-for="c in statsCols"
                    :key="c.key"
                    class="px-2 py-1 text-right font-mono"
                    :class="{
                      'border-l border-default': c.first,
                      'text-warning': c.bad && i[c.key],
                      'text-muted': !i[c.key],
                    }"
                  >
                    {{ c.bytes ? bytes(i[c.key] ?? 0) : count(i[c.key]) }}
                  </td>
                </tr>
                <tr v-if="!statsFiltered.length">
                  <td colspan="16" class="px-2 py-3 text-center text-muted">
                    {{
                      statsRows.length ? 'No matching interfaces.' : 'No status from the firewall.'
                    }}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </template>
      <template #footer>
        <div class="flex w-full justify-end">
          <UButton label="Close" color="neutral" variant="outline" @click="statsOpen = false" />
        </div>
      </template>
    </UModal>
  </NeedInstance>
</template>
