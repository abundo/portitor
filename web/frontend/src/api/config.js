// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import http from './http'
import { useInstanceStore } from '@/stores/instances'

// The configuration on the datastore (web/configapi.go): RFC 8040 paths,
// "instance=main/interface=eth1/mtu", and RFC 7951 JSON (leaves by their
// YANG names) without its envelope. Writes go to the candidate.

// path joins steps into a configuration path; a step is a name, or
// [name, ...keys] for a list entry, each key percent-encoded.
export function path(...steps) {
  return steps
    .map((s) =>
      Array.isArray(s)
        ? `${encodeURIComponent(s[0])}=${s
            .slice(1)
            .map((k) => encodeURIComponent(String(k)))
            .join(',')}`
        : s,
    )
    .join('/')
}

// A path may start with "/": the host's lists are the top level's, so
// `${vfPath()}/rule` is "/rule" for the host.
const url = (ds, p) => `/config/${ds}/${String(p).replace(/^\/+/, '')}`

// atTop is whether p names the top level (the host's own leaves), whose
// members RFC 7951 names with their module, "portitor:dns-forwarders".
const atTop = (p) => String(p).replace(/^\/+/, '') === ''
const withModule = (p, body) =>
  atTop(p) && body && typeof body === 'object' && !Array.isArray(body)
    ? Object.fromEntries(
        Object.entries(body).map(([k, v]) => [
          k.includes(':') || k.startsWith('@') ? k : `portitor:${k}`,
          v,
        ]),
      )
    : body

export const config = {
  schema: () => http.get('/schema').then((r) => r.data),
  // Reads report the defaults of unset leaves, as a form shows them.
  get: (p, ds = 'candidate', params = {}) =>
    http
      .get(url(ds, p), { params: { 'with-defaults': 'report-all', ...params } })
      .then((r) => r.data),
  put: (p, body) => http.put(url('candidate', p), withModule(p, body)).then((r) => r.data),
  patch: (p, body) => http.patch(url('candidate', p), withModule(p, body)).then((r) => r.data),
  post: (p, body) => http.post(url('candidate', p), body).then((r) => r.data),
  remove: (p) => http.delete(url('candidate', p)),
  rename: (p, keys) =>
    http.post(url('candidate', p), { keys }, { params: { action: 'rename' } }).then((r) => r.data),
  move: (p, where, key) =>
    http
      .post(url('candidate', p), { where, key }, { params: { action: 'move' } })
      .then((r) => r.data),
  // action runs an entry's action: a view (GET) or an operation or change.
  view: (p, action, params = {}) =>
    http.get(url('candidate', p), { params: { ...params, action } }).then((r) => r.data),
  action: (p, action, body = {}) =>
    http.post(url('candidate', p), body, { params: { action } }).then((r) => r.data),
  // download is a view's whole response, its body a Blob (a file).
  download: (p, action, params = {}) =>
    http.get(url('candidate', p), { params: { ...params, action }, responseType: 'blob' }),
  changes: () => http.get('/config/changes').then((r) => r.data),
  discard: () => http.post('/config/discard', {}),
}

// snake and kebab rename an entry's members between the pages' names
// (the tables' columns, ha_gateway) and the leaves' (ha-gateway),
// nested entries too.
const rename = (fn) => {
  const walk = (v) => {
    if (Array.isArray(v)) return v.map(walk)
    if (v && typeof v === 'object')
      return Object.fromEntries(Object.entries(v).map(([k, x]) => [fn(k), walk(x)]))
    return v
  }
  return walk
}

export const snake = rename((k) => k.replaceAll('-', '_'))
export const kebab = rename((k) => (k.startsWith('_') ? k : k.replaceAll('_', '-')))

// Secret leaves are never read back; the API marks one that is set with
// an annotation, "@auth-password": {"portitor:set": true}. A page sees it
// as has_auth_password, and writes it as new_auth_password (empty keeps
// it) or clear_auth_password (true removes it), as the CRUD had them.
export function fromEntry(v) {
  if (Array.isArray(v)) return v.map(fromEntry)
  if (!v || typeof v !== 'object') return v
  const out = {}
  // The top level's members have their module's name: dropped.
  const local = (k) => k.replace(/^portitor:/, '')
  for (const [k, x] of Object.entries(v)) {
    if (k.startsWith('@')) {
      if (x?.['portitor:set']) out[`has_${local(k.slice(1)).replaceAll('-', '_')}`] = true
      continue
    }
    out[local(k).replaceAll('-', '_')] = fromEntry(x)
  }
  return out
}
function secretsOf(b) {
  for (const k of Object.keys(b)) {
    const m = /^(new|clear)_(.+)$/.exec(k)
    if (!m) continue
    if (m[1] === 'new' && b[k]) b[m[2]] = b[k]
    if (m[1] === 'clear' && b[k] && !b[`new_${m[2]}`]) b[m[2]] = null
    delete b[k]
  }
  return b
}

// toEntry is a page's object as the entry's JSON: kebab-case names,
// secrets as above, and the page's own members (_*, has_*) left out. The
// API takes '' (an empty field, a select's "—") as unset, but for a
// secret, which it keeps.
// A container's members (dns_server: {...}) are treated so too.
export function toEntry(row) {
  const walk = (r) => {
    const b = { ...r }
    for (const k of Object.keys(b)) {
      if (k.startsWith('_') || k.startsWith('has_')) delete b[k]
      else if (b[k] && typeof b[k] === 'object' && !Array.isArray(b[k])) b[k] = walk(b[k])
    }
    return secretsOf(b)
  }
  return kebab(walk(row))
}

// vfPath is the selected virtual firewall's entry: instance=<name>, or
// the top level ("") for the host, whose configuration it is.
export function vfPath() {
  return instPath(useInstanceStore().currentName)
}

// instPath is the path of the virtual firewall named name: "" for the
// host (the top level), else instance=<name>.
export function instPath(name) {
  const store = useInstanceStore()
  return name && name === store.hostName ? '' : path(['virtual-firewall', name])
}

// instAt is a path in the virtual firewall named name: instAt('blue',
// 'rule') is instance=blue/rule, the host's rule.
export const instAt = (name, ...rest) => [instPath(name), ...rest].filter(Boolean).join('/')

// treeApi is the list/create/update/remove CrudPage takes, of the entries
// of a YANG list: listPath() is the list's path (instance=main/syslog-server)
// and keys its key leaves. A row is the entry's JSON with `id`, its keys
// joined by ",", which CrudPage passes back to update and remove. A key
// changed in the form renames the entry first.
// Rows have the pages' member names (snake case, as the tables' columns);
// keys are named so too. With shallow, list reads the entries' own leaves
// alone, without their nested lists (a virtual firewall's rules), and
// update merges (PATCH) rather than replace, which would remove them; with
// merge, update merges too (a form that holds some of the entry's leaves).
export function treeApi(listPath, keys = ['name'], { shallow = false, merge = false } = {}) {
  // A row's id is its key's value (a number for an id), or its keys
  // joined by ",".
  const idOf = (row) => (keys.length === 1 ? row[keys[0]] : keys.map((k) => row[k]).join(','))
  const entry = (id) =>
    `${listPath()}=${(keys.length === 1 ? [String(id)] : String(id).split(','))
      .map(encodeURIComponent)
      .join(',')}`
  // Members starting with _ are the page's (CrudPage's params, which it
  // reloads on), not the entry's.
  const body = (row) => {
    const b = { ...row }
    if (!keys.includes('id')) delete b.id
    return toEntry(b)
  }
  return {
    list: async () => {
      const rows = await config.get(listPath(), 'candidate', shallow ? { shallow: '' } : {})
      return (rows ?? []).map(fromEntry).map((r) => ({ ...r, id: idOf(r) }))
    },
    get: async (id) => {
      const r = fromEntry(await config.get(entry(id)))
      return { ...r, id: idOf(r) }
    },
    create: async (row) => {
      const res = await config.post(listPath(), body(row))
      const made = {
        ...row,
        ...(res?.keys ? Object.fromEntries(keys.map((k, i) => [k, res.keys[i]])) : {}),
      }
      return { ...made, id: idOf(made) }
    },
    update: async (id, row) => {
      let target = id
      const now = idOf(row)
      if (now && now !== id) {
        await config.rename(
          entry(id),
          keys.map((k) => String(row[k])),
        )
        target = now
      }
      await (shallow || merge ? config.patch : config.put)(entry(target), body(row))
      return { ...row, id: target }
    },
    remove: (id) => config.remove(entry(id)),
    // reorder puts a user-ordered list's entries in the order of ids, with
    // the fewest moves walking it (one for a row dragged elsewhere).
    reorder: async (ids) => {
      const cur = ((await config.get(listPath())) ?? []).map(fromEntry).map(idOf)
      for (let i = 0; i < ids.length; i++) {
        if (cur[i] === ids[i]) continue
        await config.move(
          entry(ids[i]),
          'before',
          keys.length === 1 ? [String(cur[i])] : String(cur[i]).split(','),
        )
        cur.splice(cur.indexOf(ids[i]), 1)
        cur.splice(i, 0, ids[i])
      }
    },
  }
}

// vfApi is treeApi of a list of the selected virtual firewall (the top
// bar's): instance=<name>/<list>. A page passes { _vf: store.currentName }
// as CrudPage's params, which reloads it when another is chosen.
export function vfApi(list, keys = ['name'], opts = {}) {
  return treeApi(() => instAt(useInstanceStore().currentName, list), keys, opts)
}

// The shared objects' lists (not a virtual firewall's).

// services: a page's service has `ports`, the entries of its `port` list,
// whose leaves are all keys (0: any).
const serviceList = treeApi(() => 'objects/service')
const withPorts = (r) => ({ ...r, ports: r.port ?? [] })
const withPort = ({ ports, ...r }) => ({
  ...r,
  port:
    r.type === 'tcp/udp/sctp'
      ? (ports ?? []).map((p) => ({
          protocol: p.protocol,
          dst_lo: Number(p.dst_lo) || 0,
          dst_hi: Number(p.dst_hi) || 0,
          src_lo: Number(p.src_lo) || 0,
          src_hi: Number(p.src_hi) || 0,
        }))
      : [],
})
export const services = {
  ...serviceList,
  list: async () => (await serviceList.list()).map(withPorts),
  get: async (id) => withPorts(await serviceList.get(id)),
  create: async (r) => withPorts(await serviceList.create(withPort(r))),
  update: async (id, r) => withPorts(await serviceList.update(id, withPort(r))),
}
export const portNames = treeApi(() => 'objects/port-name')

// vfWithGlobals is vfApi of a list of DNS templates, whose rows are the
// selected virtual firewall's and the firewall's (the top-level list of
// the same name), each with global: true and the id fw/<name>. A create
// with global goes to the firewall's list; a row stays where it is.
export function vfWithGlobals(list) {
  const own = vfApi(list)
  const fw = treeApi(() => list)
  const FW = 'fw/'
  const isFW = (id) => String(id).startsWith(FW)
  const strip = ({ global: _global, ...r }) => r
  const mine = (r) => ({ ...r, global: false })
  const theirs = (r) => ({ ...r, global: true, id: FW + r.id })
  // The host's are the firewall's: one list, the top level's.
  const atHost = () => vfPath() === ''
  return {
    ...own,
    list: async () => {
      if (atHost()) return (await fw.list()).map(theirs)
      const [a, b] = await Promise.all([own.list(), fw.list()])
      return [...a.map(mine), ...b.map(theirs)]
    },
    get: async (id) =>
      isFW(id) ? theirs(await fw.get(String(id).slice(FW.length))) : mine(await own.get(id)),
    create: async (r) =>
      r.global ? theirs(await fw.create(strip(r))) : mine(await own.create(strip(r))),
    update: async (id, r) =>
      isFW(id)
        ? theirs(await fw.update(String(id).slice(FW.length), strip(r)))
        : mine(await own.update(id, strip(r))),
    remove: (id) => (isFW(id) ? fw.remove(String(id).slice(FW.length)) : own.remove(id)),
  }
}

// withLists renames an api's nested lists between the pages' names and
// the tree's: { area: 'areas' } shows the area list as areas.
export function withLists(api, names) {
  const toPage = (r) => {
    const o = { ...r }
    for (const [tree, page] of Object.entries(names)) {
      o[page] = o[tree] ?? []
      delete o[tree]
    }
    return o
  }
  const toTree = (r) => {
    const o = { ...r }
    for (const [tree, page] of Object.entries(names)) {
      if (page in o) o[tree] = o[page] ?? []
      delete o[page]
    }
    return o
  }
  return {
    ...api,
    list: async (p) => (await api.list(p)).map(toPage),
    get: async (id) => toPage(await api.get(id)),
    create: async (r) => toPage(await api.create(toTree(r))),
    update: async (id, r) => toPage(await api.update(id, toTree(r))),
  }
}

// The routing objects of the selected virtual firewall; their entries are
// the page's `entries`. Prefix-list and route-map entries are keyed by seq:
// one without (0) gets the next after the highest, in steps of 5 as FRR
// does, before it is written.
const numbered = (api) => {
  const number = (r) => {
    let high = Math.max(0, ...(r.entries ?? []).map((e) => Number(e.seq) || 0))
    const entries = (r.entries ?? []).map((e) => (Number(e.seq) ? e : { ...e, seq: (high += 5) }))
    return { ...r, entries: entries.sort((a, b) => a.seq - b.seq) }
  }
  return {
    ...api,
    create: (r) => api.create(number(r)),
    update: (id, r) => api.update(id, number(r)),
  }
}
const entries = { entry: 'entries' }
export const prefixLists = numbered(withLists(vfApi('routing/prefix-list'), entries))
export const asPathLists = withLists(vfApi('routing/as-path-list'), entries)
export const communityLists = withLists(vfApi('routing/community-list'), entries)
export const routeMaps = numbered(withLists(vfApi('routing/route-map'), entries))

// withNames renames an api's leaves between the pages' names and the
// tree's: { folder: 'folder_id' }. A page's 0 (a select's "none") is unset.
export function withNames(api, names) {
  const toPage = (r) => {
    const o = { ...r }
    for (const [tree, page] of Object.entries(names)) {
      if (tree in o) o[page] = o[tree]
      delete o[tree]
    }
    return o
  }
  const toTree = (r) => {
    const o = { ...r }
    for (const [tree, page] of Object.entries(names)) {
      if (page in o) o[tree] = o[page] || null
      delete o[page]
    }
    return o
  }
  return {
    ...api,
    list: async (p) => (await api.list(p)).map(toPage),
    get: async (id) => toPage(await api.get(id)),
    create: async (r) => toPage(await api.create(toTree(r))),
    update: async (id, r) => toPage(await api.update(id, toTree(r))),
  }
}

// Hosts, address lists, IP lists and the folders they are in (folder_id,
// parent_id: a folder's id, 0 none).
export const hosts = withNames(
  treeApi(() => 'objects/host'),
  { folder: 'folder_id' },
)
export const addressLists = withNames(
  treeApi(() => 'objects/address-list'),
  { folder: 'folder_id' },
)
export const ipLists = withNames(
  treeApi(() => 'objects/ip-list'),
  { folder: 'folder_id' },
)
export const objectFolders = withNames(
  treeApi(() => 'objects/folder', ['id']),
  {
    parent: 'parent_id',
  },
)
// The IPAM prefixes and addresses of the selected virtual firewall, merged
// on update: the DHCP page sets a prefix's DHCP settings. Those outside the
// VRFs; a VRF's are its own lists (ipamPrefixesIn).
export const ipamPrefixes = vfApi('ipam/prefix', ['prefix'], { merge: true })
export const ipamAddresses = vfApi('ipam/address', ['address'], { merge: true })
// The prefixes and addresses of the VRF vrf ('' outside the VRFs).
export const ipamPrefixesIn = (vrf) =>
  vrf ? vfApi(path('ipam', ['vrf', vrf], 'prefix'), ['prefix'], { merge: true }) : ipamPrefixes
export const ipamAddressesIn = (vrf) =>
  vrf ? vfApi(path('ipam', ['vrf', vrf], 'address'), ['address'], { merge: true }) : ipamAddresses
// The named address ranges inside the prefixes, of the VRF vrf ('' outside
// the VRFs).
export const ipamRanges = vfApi('ipam/range', ['name'], { merge: true })
export const ipamRangesIn = (vrf) =>
  vrf ? vfApi(path('ipam', ['vrf', vrf], 'range'), ['name'], { merge: true }) : ipamRanges

// DNS update clients of the selected virtual firewall (DNS updates):
// a page's provider_settings ({ key: value }) are the provider-setting
// list's entries, whose values are secrets (provider_secrets_set names
// those set; an empty one keeps it). Rows hold their records, so a form's
// save keeps them; dnsUpdatesShallow lists them without.
const dnsUpdateList = vfApi('dns-update')
const withSettings = ({ provider_setting: ps, ...r }) => ({
  ...r,
  provider_settings: Object.fromEntries((ps ?? []).map((s) => [s.name, s.value ?? ''])),
  provider_secrets_set: (ps ?? []).filter((s) => s.has_value).map((s) => s.name),
})

const withSetting = ({ provider_settings: ps, provider_secrets_set: _secretsSet, ...r }) => ({
  ...r,
  provider_setting: Object.entries(ps ?? {}).map(([name, value]) => ({ name, value })),
})
export const dnsUpdates = {
  ...dnsUpdateList,
  list: async () => (await dnsUpdateList.list()).map(withSettings),
  get: async (id) => withSettings(await dnsUpdateList.get(id)),
  create: async (r) => withSettings(await dnsUpdateList.create(withSetting(r))),
  update: async (id, r) => withSettings(await dnsUpdateList.update(id, withSetting(r))),
}
export const dnsUpdatesShallow = vfApi('dns-update', ['name'], { shallow: true })
export const dnsUpdatePath = (name) => `${vfPath()}/${path(['dns-update', name])}`
// The DNS zones of the selected virtual firewall, without their records
// (the zone's page edits them).
export const dnsZones = vfApi('dns-server/zone', ['name'], { shallow: true })

// certificateAuthorities is the firewall's CAs (the top-level list
// certificate-authority), as the certificates page has them: each row with
// what its chain says (the chain view), common_name its subject's, and
// has_privkey; fullchain and privkey for the chain and the (write-only)
// key. A create with generate makes the CA here (the generate action).
export function certificateAuthorities() {
  const listPath = () => 'certificates/authority'
  const entryPath = (name) => `${listPath()}=${encodeURIComponent(name)}`
  const base = treeApi(listPath, ['name'], { merge: true })
  const toTree = ({ fullchain, privkey, description, name }) => ({
    name,
    description,
    ...(fullchain !== undefined ? { full_chain: fullchain } : {}),
    new_priv_key: privkey || '',
  })
  const withChain = (r, info = {}) => {
    const { full_chain: fullchain, ...o } = r
    const i = fromEntry(info)
    return {
      ...o,
      ...i,
      common_name: i.chain?.[0] ?? '',
      fullchain: fullchain ?? '',
      is_ca: true,
      has_privkey: !!info['has-key'],
    }
  }
  return {
    ...base,
    list: async () => {
      const [rows, chains] = await Promise.all([
        base.list(),
        config.view(listPath(), 'chain').catch(() => ({})),
      ])
      return rows.map((r) => withChain(r, chains[r.name]))
    },
    get: async (name) =>
      withChain(await base.get(name), await config.view(entryPath(name), 'chain')),
    create: async (body) => {
      const { generate, ...rest } = body
      if (generate) {
        await config.action(entryPath(rest.name), 'generate', {
          'common-name': generate.common_name || '',
          ...(generate.key_type ? { 'key-type': generate.key_type } : {}),
          ...(Number(generate.days) ? { days: Number(generate.days) } : {}),
        })
        if (rest.description)
          await config.patch(entryPath(rest.name), toEntry({ description: rest.description }))
        return { ...rest, id: rest.name }
      }
      return base.create(toTree(rest))
    },
    update: (id, body) => base.update(id, toTree(body)),
    download: (name, format) => config.download(entryPath(name), 'download', { format }),
  }
}

// certificatesOf is the certificates of the virtual firewall instance()
// names, as the certificates page has them: each row with what its chain
// says (is_ca, issuer, chain, not_before, not_after; the chain view) and
// has_privkey; fullchain and privkey for the chain and the (write-only)
// key. A create with generate makes the certificate here (the generate
// action).
export function certificatesOf(instance) {
  const listPath = () => instAt(instance(), 'certificates/certificate')
  const entryPath = (name) => `${listPath()}=${encodeURIComponent(name)}`
  const base = treeApi(listPath, ['name'], { merge: true })
  const derived = ['is_ca', 'issuer', 'chain', 'not_before', 'not_after', 'has_key']
  const toTree = ({ fullchain, privkey, ...r }) => {
    for (const k of derived) delete r[k]
    return {
      ...r,
      ...(fullchain !== undefined ? { full_chain: fullchain } : {}),
      new_priv_key: privkey || '',
    }
  }
  const withChain = (r, info = {}) => {
    const { full_chain: fullchain, ...o } = r
    return { ...o, fullchain: fullchain ?? '', ...fromEntry(info), has_privkey: !!info['has-key'] }
  }
  return {
    ...base,
    list: async () => {
      const [rows, chains] = await Promise.all([
        base.list(),
        config.view(listPath(), 'chain').catch(() => ({})),
      ])
      return rows.map((r) => withChain(r, chains[r.name]))
    },
    get: async (name) =>
      withChain(await base.get(name), await config.view(entryPath(name), 'chain')),
    create: async (body) => {
      const { generate, ...rest } = body
      if (generate) {
        await config.action(entryPath(rest.name), 'generate', {
          domains: generate.domains ?? [],
          'common-name': generate.common_name || '',
          ...(generate.key_type ? { 'key-type': generate.key_type } : {}),
          ...(Number(generate.days) ? { days: Number(generate.days) } : {}),
          ...(generate.signed_by ? { 'signed-by': generate.signed_by } : {}),
        })
        await config.patch(
          entryPath(rest.name),
          toEntry({ description: rest.description, enabled: rest.enabled }),
        )
        return { ...rest, id: rest.name }
      }
      return base.create(toTree({ ...rest, source: 'import' }))
    },
    update: (id, body) => base.update(id, toTree(body)),
    download: (name, format) => config.download(entryPath(name), 'download', { format }),
    renew: (name) => config.action(entryPath(name), 'renew'),
  }
}

// ----- Routing: the protocols' blocks and their entries as rows -----
//
// A routing protocol is a block of the main table (routing bgp, ospf,
// ospf3, isis: a container) with a block per VRF inside it (vrf <name>),
// each holding its own entries (neighbor, peer-group, interface). The
// pages show them as rows with the block's vrf ('main' for the main
// table) and, for OSPF, its version (2: ospf, 3: ospf3).

const routingPath = () => `${vfPath()}/routing`
const enc = encodeURIComponent
const blockPath = (proto, vrf) =>
  vrf === 'main' || !vrf ? `${routingPath()}/${proto}` : `${routingPath()}/${proto}/vrf=${enc(vrf)}`
// The page's protocol of an OSPF version.
const ospfProto = (v) => (Number(v) === 3 ? 'ospf3' : 'ospf')
const getOr = async (p, dflt) => {
  try {
    return (await config.get(p)) ?? dflt
  } catch (err) {
    if (err?.response?.status === 404) return dflt
    throw err
  }
}
// blocksOf is a protocol's blocks: [vrf, its entry (snake case)].
async function blocksOf(proto) {
  const c = fromEntry(await getOr(`${routingPath()}/${proto}`, {}))
  const out = [['main', c]]
  for (const v of c.vrf ?? []) out.push([v.name, v])
  return out
}
// withoutKeys is r without the members named.
const withoutKeys = (r, names) =>
  Object.fromEntries(Object.entries(r).filter(([k]) => !names.includes(k)))

// routingBlocks is the CRUD of a protocol's blocks as rows { vrf, ...its
// leaves and lists } (OSPF's: of ospf and ospf3, with version). The
// entries' lists (children) are not the block's.
export function routingBlocks(protos, children) {
  const versioned = protos.includes('ospf')
  const idOf = (r) => (versioned ? `${r.version},${r.vrf}` : r.vrf)
  const parse = (id) => {
    if (!versioned) return { proto: protos[0], vrf: id }
    const [v, vrf] = String(id).split(',')
    return { proto: ospfProto(v), vrf }
  }
  const list = async () => {
    const out = []
    for (const proto of protos) {
      for (const [vrf, b] of await blocksOf(proto)) {
        const r = { ...withoutKeys(b, [...children, 'vrf', 'name']), vrf }
        if (versioned) r.version = proto === 'ospf3' ? 3 : 2
        out.push({ ...r, id: idOf(r) })
      }
    }
    return out
  }
  // write sets the block's leaves (a merge) and replaces its lists.
  const write = async (row, create) => {
    const { proto, vrf } = parse(idOf(row))
    const body = withoutKeys(row, ['id', 'vrf', 'version', ...children])
    const lists = {}
    for (const [k, v] of Object.entries(body)) {
      if (Array.isArray(v) && v.some((x) => x && typeof x === 'object')) {
        lists[k] = v
        delete body[k]
      }
    }
    const at = blockPath(proto, vrf)
    if (create && vrf !== 'main')
      await config.post(`${routingPath()}/${proto}/vrf`, toEntry({ ...body, name: vrf }))
    else await config.patch(at, toEntry(body))
    for (const [k, v] of Object.entries(lists)) {
      await config.put(`${at}/${k.replaceAll('_', '-')}`, v.map(toEntry))
    }
    return { ...row, id: idOf(row) }
  }
  return {
    list,
    get: async (id) => (await list()).find((r) => r.id === id),
    create: (row) => write(row, true),
    update: (_id, row) => write(row, false),
    remove: (id) => {
      const { proto, vrf } = parse(id)
      return config.remove(blockPath(proto, vrf))
    },
  }
}

// routingEntries is the CRUD of the entries of the list `list` of a
// protocol's blocks (neighbor, peer-group, interface) as rows with their
// block's vrf (and OSPF's version), keyed by key. With vrfOf a row's block
// is its VRF (an OSPF or IS-IS interface: its interface's).
export function routingEntries(protos, list, key, { vrfOf } = {}) {
  const versioned = protos.includes('ospf')
  const blockVrf = (r) => (vrfOf ? vrfOf(r) : r.vrf) || 'main'
  const idOf = (r) => [...(versioned ? [r.version] : []), blockVrf(r), r[key]].join(',')
  const parse = (id) => {
    const parts = String(id).split(',')
    const v = versioned ? parts.shift() : null
    const vrf = parts.shift()
    return { proto: versioned ? ospfProto(v) : protos[0], vrf, k: parts.join(',') }
  }
  const snake = list.replaceAll('-', '_')
  const listAll = async () => {
    const out = []
    for (const proto of protos) {
      for (const [vrf, b] of await blocksOf(proto)) {
        for (const e of b[snake] ?? []) {
          const r = { ...e, vrf }
          if (versioned) r.version = proto === 'ospf3' ? 3 : 2
          out.push({ ...r, id: idOf(r) })
        }
      }
    }
    return out
  }
  const at = (proto, vrf) => `${blockPath(proto, vrf)}/${list}`
  const bodyOf = (row) => toEntry(withoutKeys(row, ['id', 'vrf', 'version']))
  return {
    list: listAll,
    get: async (id) => (await listAll()).find((r) => r.id === id),
    create: async (row) => {
      const { proto, vrf } = parse(idOf(row))
      await config.post(at(proto, vrf), bodyOf(row))
      return { ...row, id: idOf(row) }
    },
    update: async (id, row) => {
      const was = parse(id)
      const now = parse(idOf(row))
      if (was.proto !== now.proto || was.vrf !== now.vrf) {
        // Another block: made there, taken out here.
        await config.post(at(now.proto, now.vrf), bodyOf(row))
        await config.remove(`${at(was.proto, was.vrf)}=${enc(was.k)}`)
        return { ...row, id: idOf(row) }
      }
      if (was.k !== now.k) await config.rename(`${at(was.proto, was.vrf)}=${enc(was.k)}`, [now.k])
      await config.put(`${at(now.proto, now.vrf)}=${enc(now.k)}`, bodyOf(row))
      return { ...row, id: idOf(row) }
    },
    remove: (id) => {
      const { proto, vrf, k } = parse(id)
      return config.remove(`${at(proto, vrf)}=${enc(k)}`)
    },
  }
}

// staticRoutes is the CRUD of the static routes as rows { destination,
// gateway, interface, vrf ('' the main table), metric, bfd, enabled,
// description }: each a next hop (a gateway, with an interface or not) or
// an interface alone of the route to its destination in its table
// (routing static [vrf <name>] route <prefix>).
export const staticRoutes = (() => {
  const tablePath = (vrf) =>
    vrf ? `${routingPath()}/static/vrf=${enc(vrf)}` : `${routingPath()}/static`
  const routePath = (vrf, dest) => `${tablePath(vrf)}/route=${enc(dest)}`
  const kindOf = (r) => (r.gateway ? 'next-hop' : 'interface')
  const keyOf = (r) => r.gateway || r.interface
  const idOf = (r) => JSON.stringify([r.vrf || '', r.destination, kindOf(r), keyOf(r)])
  const entryPath = (r) => `${routePath(r.vrf, r.destination)}/${kindOf(r)}=${enc(keyOf(r))}`
  const list = async () => {
    const st = fromEntry(await getOr(`${routingPath()}/static`, {}))
    const out = []
    const add = (vrf, routes) => {
      for (const rt of routes ?? []) {
        for (const h of rt.next_hop ?? []) out.push({ ...h, vrf, destination: rt.prefix })
        for (const i of rt.interface ?? [])
          out.push({ ...i, gateway: '', vrf, destination: rt.prefix })
      }
    }
    add('', st.route)
    for (const v of st.vrf ?? []) add(v.name, v.route)
    return out.map((r) => ({ ...r, id: idOf(r) }))
  }
  const bodyOf = (r) => {
    const b = withoutKeys(r, ['id', 'vrf', 'destination', 'gateway'])
    if (!r.gateway) delete b.interface // the key of an interface alone
    return toEntry(b)
  }
  const removeEntry = async (r) => {
    await config.remove(entryPath(r))
    // A route without a next hop or an interface is none: it goes too.
    const rt = fromEntry(await getOr(routePath(r.vrf, r.destination), null))
    if (rt && !(rt.next_hop ?? []).length && !(rt.interface ?? []).length) {
      await config.remove(routePath(r.vrf, r.destination))
    }
  }
  return {
    list,
    get: async (id) => (await list()).find((r) => r.id === id),
    create: async (row) => {
      if (!row.gateway && !row.interface) throw new Error('A route needs a gateway or an interface')
      await config.put(entryPath(row), bodyOf(row))
      return { ...row, id: idOf(row) }
    },
    update: async (id, row) => {
      const was = (await list()).find((r) => r.id === id)
      if (was && idOf(was) !== idOf(row)) {
        await config.put(entryPath(row), bodyOf(row))
        await removeEntry(was)
      } else {
        await config.put(entryPath(row), bodyOf(row))
      }
      return { ...row, id: idOf(row) }
    },
    remove: async (id) => {
      const r = (await list()).find((x) => x.id === id)
      if (r) await removeEntry(r)
    },
  }
})()

// ----- VPN interfaces: an interface with its vpn wireguard or openvpn
// entry's settings, as the WireGuard and OpenVPN pages show them -----

// vpnPrefix is the pages' prefix of a VPN's settings: wg_listen_port is
// vpn wireguard <interface> listen-port.
const vpnPrefix = { wireguard: 'wg_', openvpn: 'ovpn_' }

// vpnInterfaces lists the interfaces of the type (wireguard, openvpn) of
// the selected virtual firewall, each with its vpn entry's settings
// prefixed (wg_*, ovpn_*).
export async function vpnInterfaces(type) {
  const inst = fromEntry(await config.get(vfPath()))
  const pre = vpnPrefix[type]
  const vpn = Object.fromEntries((inst.vpn?.[type] ?? []).map((e) => [e.interface, e]))
  return (inst.interface ?? [])
    .filter((i) => i.type === type)
    .map((i) => {
      const out = { ...i, id: i.name }
      for (const [k, v] of Object.entries(vpn[i.name] ?? {})) {
        if (k === 'interface' || k === 'peer') continue
        out[k.startsWith('has_') ? `has_${pre}${k.slice(4)}` : pre + k] = v
      }
      return out
    })
}

// saveVPNInterface writes row (an interface of the type, its settings
// prefixed as vpnInterfaces has them) in one edit: the interface's leaves
// and its vpn entry's (merged).
export async function saveVPNInterface(type, name, row) {
  const pre = vpnPrefix[type]
  const iface = { name }
  const vpn = { interface: name }
  for (const [k, v] of Object.entries(row)) {
    if (k === 'id') continue
    const m = /^(new_|clear_|has_)?(.*)$/.exec(k)
    if (m[2].startsWith(pre)) vpn[(m[1] ?? '') + m[2].slice(pre.length)] = v
    else iface[k] = v
  }
  await config.patch(vfPath(), toEntry({ interface: [iface], vpn: { [type]: [vpn] } }))
}

// vpnPath is the path of the vpn entry of the interface name.
export const vpnPath = (type, name) => `${vfPath()}/${path('vpn', [type, name])}`
