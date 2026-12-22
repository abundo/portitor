<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// RulesGrid: the firewall rules of one chain as a data grid (AG Grid
// Community, on DataGrid's theme and gear menu), its cells edited in place.
// Each change saves its row (`save`); rows reorder by dragging the grip
// (`move`, with indexes into `rows`), not while searching or filtering.
// Comment rows (kind 'comment') hold one text across the row; a click on a
// rule's grip opens its details (`edit`). Group rows (kind 'group') head a
// section: the rows below them up to the next group, which their chevron
// folds away (remembered per browser).
// Right-click a row to insert a rule, comment or group above or below it
// (`insert(kind, index)`, resolving to a created comment or group row) or to
// delete it (`remove`); a rule can also be copied or cut, and pasted above
// or below another row of the chain, which may be far away: a pasted copy
// is a new rule, disabled (`copy(rule, index)`, resolving to the created
// row); a pasted cut is a move of the rule itself (`move`), which keeps its
// state and counters.
// Address cells take a comma-separated list of addresses, CIDRs, names or
// IP lists (@name); From/To cells a list of interfaces and interface zones,
// ticked in a menu; the Service cell a menu to tick services in (custom and
// predefined, such as ssh or ping), whose search can create a new one.
// Each of these offers "any" first, which empties the cell.
// The search box above the grid, and the funnel filters in the headers
// (GridValueFilter), show only the rows that match, with the groups they are
// in open; the search highlights its matches. The rows keep the order they
// are evaluated in: the columns don't sort. The columns are resized, moved,
// shown and hidden as in DataGrid, kept per chain in the browser.
// The cells are RuleCell, the full-width rows (groups, comments, section
// headings) RuleBand; both read the grid's context (`ctx`).
import { computed, markRaw, nextTick, onMounted, reactive, ref, shallowRef, watch } from 'vue'
import { AgGridVue } from 'ag-grid-vue3'
import { useServiceDialog } from '@/composables/useServiceDialog'
import GridColumnMenu from '@/components/GridColumnMenu.vue'
import GridValueFilter, { matchesFilter } from '@/components/GridValueFilter.vue'
import RuleBand from '@/components/RuleBand.vue'
import RuleCell from '@/components/RuleCell.vue'
import { gridTheme, resetGridState, restoreGridState, saveGridState } from './grid.js'
import { useObjectStore } from '@/stores/objects'
import { bytes } from '@/utils/bytes'
import { autoDescription, autoService, serviceMatches } from '@/utils/services'
import { applicationLabel, applications } from '@/utils/applications'

const props = defineProps({
  rows: { type: Array, required: true },
  // input, forward or output: input rules have no To column, output no From.
  chain: { type: String, required: true },
  // Rules the agent adds for configured services and its anti-lockout rule
  // (render.AutoRule), shown read-only above the others.
  auto: { type: Array, default: () => [] },
  // Interface zones and interfaces of the instance ({ label, value,
  // description }; label is "WAN (ens18)" for a labelled interface), for
  // suggestions and the cells' text.
  ifaces: { type: Array, required: true },
  // Traffic per rule id since the last deploy (agentapi.RuleCounters), or
  // null when unknown.
  counters: { type: Object, default: null },
  // What the chain dropped by itself since the last deploy
  // (agentapi.ChainDrops; {} when not deployed), or null when unknown.
  drops: { type: Object, default: null },
  // What the chain's built-in rows log: { policy, invalid } (the
  // virtual firewall's log drops and invalid hold the chain) and auto, the
  // services of the auto rules that log (log auto).
  logBuiltin: { type: Object, default: () => ({ policy: false, invalid: false, auto: [] }) },
  // insert(kind, index): add a 'rule', 'comment' or 'group' at index of rows.
  insert: { type: Function, required: true },
  // copy(rule, index): add a disabled copy of rule at index of rows.
  copy: { type: Function, required: true },
  // readOnly shows the rules without letting them change (a viewer).
  readOnly: { type: Boolean, default: false },
})
// log-builtin(builtin, service, on): a built-in row's Log box changed;
// builtin is 'policy', 'invalid' or 'auto' (with the auto rule's service).
// view(row): a locked row was clicked, to show it read-only: an auto rule,
// or { builtin } for 'rpf', 'ip_options', 'invalid', 'dnat' (port forwards) or 'policy'.
const emit = defineEmits(['save', 'move', 'edit', 'view', 'remove', 'log-builtin'])

const objects = useObjectStore()
onMounted(() => objects.load().catch(() => {}))

const wrap = ref(null)
const api = shallowRef(null)
// dragLabel is the text dragged with row i of rows.
function dragLabel(i) {
  const r = props.rows[i]
  if (isComment(r)) return `# ${r.description}`
  if (isGroup(r)) return `§ ${r.description}`
  return `${ruleNo.value.get(r.id)}. ${r.action} ${r.description || ''}`.trim()
}

const isComment = (r) => r.kind === 'comment'
const isGroup = (r) => r.kind === 'group'
const isNote = (r) => isComment(r) || isGroup(r)
// ruleNo numbers the rules, leaving out comment and group rows.
const ruleNo = computed(() => {
  const m = new Map()
  for (const r of props.rows) if (!isNote(r)) m.set(r.id, m.size + 1)
  return m
})

// Folded groups by id, kept in the browser (group ids are never reused).
const collapsedKey = 'rules-collapsed-groups'
const collapsed = ref(new Set())
try {
  collapsed.value = new Set(JSON.parse(localStorage.getItem(collapsedKey)) ?? [])
} catch {
  // No storage: every group starts open.
}
function setCollapsed(ids) {
  collapsed.value = new Set(ids)
  try {
    localStorage.setItem(collapsedKey, JSON.stringify([...collapsed.value]))
  } catch {
    // Folding still works for this page view.
  }
}
function toggleGroup(r) {
  if (filtering.value) return
  const ids = new Set(collapsed.value)
  if (!ids.delete(r.id)) ids.add(r.id)
  setCollapsed(ids)
}
const groups = computed(() => props.rows.filter(isGroup))

// The automatic rules (invalid drop, the services' accepts) sit in their own
// section above the user's rules, folded unless opened (kept in the browser).
const autoOpenKey = 'rules-auto-open'
const autoOpen = ref(false)
try {
  autoOpen.value = localStorage.getItem(autoOpenKey) === 'true'
} catch {
  // No storage: the section starts folded.
}
function toggleAuto() {
  autoOpen.value = !autoOpen.value
  try {
    localStorage.setItem(autoOpenKey, String(autoOpen.value))
  } catch {
    // Folding still works for this page view.
  }
}
// The rules above the first group form a section with no heading row of its
// own; naming it inserts a group row at the top.
const leadingSection = computed(() => !props.rows.length || !isGroup(props.rows[0]))
const leadingSize = computed(() => {
  let n = 0
  for (const r of props.rows) {
    if (isGroup(r)) break
    if (!isComment(r)) n++
  }
  return n
})
async function nameLeading(event) {
  const name = event.target.value.trim()
  event.target.value = ''
  if (props.readOnly || !name) return
  const created = await props.insert('group', 0)
  if (!created) return
  created.description = name
  emit('save', created)
}
function foldAll(fold) {
  const ids = new Set(collapsed.value)
  for (const g of groups.value) {
    if (fold) ids.add(g.id)
    else ids.delete(g.id)
  }
  setCollapsed(ids)
}
// groupAt is the group row that index i of list falls under, if any.
function groupAt(list, i) {
  for (let j = Math.min(i, list.length) - 1; j >= 0; j--) if (isGroup(list[j])) return list[j]
  return null
}
// expandAt opens the group that a row placed at index i of list falls under,
// so a row inserted or dropped into a folded group stays in sight.
function expandAt(list, i) {
  const g = groupAt(list, i)
  if (g && collapsed.value.has(g.id)) toggleGroup(g)
}

// Search: a row matches when one of its shown text cells contains the
// search text, in any case. While searching, every group is open (the folded
// ones fold again once the search is cleared), rows that don't match are
// hidden, and so are groups with no match; a group whose name matches shows
// all its rows.
const search = ref('')
const needle = computed(() => search.value.trim().toLowerCase())
const searching = computed(() => needle.value !== '')
const listText = (list) => (list ?? []).join(', ')
// appTitle explains a rule's applications.
const appTitle = (r) =>
  `Applications: ${r.application.map(applicationLabel).join(', ')}; not identified: ${r.on_unknown || 'drop'}. ` +
  'Any other application falls through to the rules below, and is dropped when none accepts it.'

// appText is a rule's applications by label, '' when it matches any.
const appText = (r) => (r.application ?? []).map(applicationLabel).join(', ')
// canApp tells whether a rule may match applications, as the rule's form
// shows the field: an input or forward accept, without its own match.
const canApp = (r) => !r.match && props.chain !== 'output' && r.action === 'accept'
// The Application menu: "any" first, which unticks them all.
const appItems = [{ label: 'any', value: 'any', description: 'clears the list' }, ...applications]
function setApps(r, list) {
  set(r, 'application', list.includes('any') ? [] : list)
}

function searchCells(r) {
  if (isNote(r)) return { description: r.description }
  const cells = {
    src_addrs: listText(r.src_addrs),
    dst_addrs: listText(r.dst_addrs),
    services: listText(r.services),
    action: [
      r.action,
      r.rate_limit,
      r.syn_proxy && 'syn proxy',
      r.ids && 'ids',
      ...(r.application ?? []),
    ]
      .filter(Boolean)
      .join(' '),
    description: r.description,
  }
  if (hasFrom.value) {
    cells.in_interfaces = listText(r.in_interfaces)
    cells.in_labels = ifaceLabels(r.in_interfaces)
  }
  if (hasTo.value) {
    cells.out_interfaces = listText(r.out_interfaces)
    cells.out_labels = ifaceLabels(r.out_interfaces)
  }
  return cells
}
// matches maps the id of each matching row to the keys of its matching cells.
const matches = computed(() => {
  const m = new Map()
  if (!searching.value) return m
  for (const r of props.rows) {
    const keys = new Set()
    for (const [key, text] of Object.entries(searchCells(r))) {
      if (text?.toLowerCase().includes(needle.value)) keys.add(key)
    }
    if (keys.size) m.set(r.id, keys)
  }
  return m
})
const isHit = (r, key) => !!matches.value.get(r.id)?.has(key)

// The header filters (GridValueFilter models by column id), applied here
// rather than by the grid so that a match keeps its group's heading.
const colFilters = ref({})
const hasColFilters = computed(() => Object.keys(colFilters.value).length > 0)
const filtering = computed(() => searching.value || hasColFilters.value)
// colText is a row's text in a column, as the filters list and match it;
// null where the row has no such cell.
function colText(r, col) {
  if (col === 'description') return r.description ?? ''
  if (isNote(r)) return null
  switch (col) {
    case 'enabled':
      return r.enabled ? 'on' : 'off'
    case 'log':
      return r.log ? 'on' : 'off'
    case 'in_interfaces':
    case 'out_interfaces':
      return r[col]?.length ? r[col].map(ifaceLabel).join(', ') : 'any'
    case 'src_addrs':
    case 'dst_addrs':
    case 'services':
      return r[col]?.length ? listText(r[col]) : 'any'
    case 'action':
      return searchCells(r).action
    case 'application':
      return appText(r) || 'any'
  }
  return null
}
// passes holds the ids of the rows the search and the filters leave.
const passes = computed(() => {
  const ok = new Set()
  if (!filtering.value) return ok
  const filters = Object.entries(colFilters.value)
  for (const r of props.rows) {
    if (searching.value && !matches.value.has(r.id)) continue
    const pass = filters.every(([col, model]) => {
      const text = colText(r, col)
      return text !== null && matchesFilter(model, text)
    })
    if (pass) ok.add(r.id)
  }
  return ok
})
const ruleHits = computed(() => {
  let n = 0
  for (const r of props.rows) if (!isNote(r) && passes.value.has(r.id)) n++
  return n
})
const escapeHtml = (text) =>
  text.replace(
    /[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c],
  )
// highlight is the cell text as HTML with the matches in <mark>s, drawn
// behind the (transparent) input showing the same text.
function highlight(text) {
  const lower = text.toLowerCase()
  const n = needle.value.length
  let out = ''
  let from = 0
  for (let at = lower.indexOf(needle.value); at >= 0; at = lower.indexOf(needle.value, from)) {
    out += escapeHtml(text.slice(from, at)) + `<mark>${escapeHtml(text.slice(at, at + n))}</mark>`
    from = at + n
  }
  return out + escapeHtml(text.slice(from))
}
const isOpen = (r) => filtering.value || !collapsed.value.has(r.id)

// hidden[i] tells whether row i is folded away or, while searching, doesn't
// match; groupSize counts the rules under each group.
const folding = computed(() => {
  const hidden = []
  const size = new Map()
  let group = null
  let head = -1
  props.rows.forEach((r, i) => {
    if (isGroup(r)) {
      group = r
      head = i
      size.set(r.id, 0)
      hidden.push(filtering.value && !passes.value.has(r.id))
      return
    }
    if (group && !isComment(r)) size.set(group.id, size.get(group.id) + 1)
    if (!filtering.value) {
      hidden.push(!!group && collapsed.value.has(group.id))
      return
    }
    const shown = passes.value.has(r.id) || (!!group && passes.value.has(group.id))
    hidden.push(!shown)
    if (shown && group) hidden[head] = false
  })
  return { hidden, size }
})
const noneShown = computed(() => props.rows.length > 0 && folding.value.hidden.every((h) => h))
function groupSummary(r) {
  const n = folding.value.size.get(r.id) ?? 0
  return `${n} rule${n === 1 ? '' : 's'}`
}

function onMove(from, to) {
  if (props.readOnly) return
  if (!isGroup(props.rows[from])) {
    const list = [...props.rows]
    const [item] = list.splice(from, 1)
    list.splice(to, 0, item)
    expandAt(list, to)
  }
  emit('move', from, to)
}

// The context menu acts on the right-clicked row; outside the rules (the
// header, the automatic rules, an empty table) it inserts at the top.
const menuIndex = ref(-1)
function captureMenuRow(event) {
  const id = event.target.closest('.ag-row')?.getAttribute('row-id')
  menuIndex.value = itemByKey.value.get(id)?.index ?? -1
}
const at = (below) => (menuIndex.value < 0 ? 0 : menuIndex.value + (below ? 1 : 0))
async function insertAt(kind, index) {
  // A new row matches no search or filter: clear them so the row shows.
  clearFilters()
  if (kind !== 'group') expandAt(props.rows, index)
  const created = await props.insert(kind, index)
  if (created) focusCell(`r${created.id}`, isGroup(created) ? 'group' : 'comment')
}
async function copyAt(r, index) {
  clearFilters()
  expandAt(props.rows, index)
  await props.copy(r, index)
}

// clipboard holds a copied rule (a snapshot, pasted as a new disabled rule)
// or a cut one (by id, pasted by moving it); the cut row is shown dashed.
const clipboard = ref(null)
function setClipboard(r, cut) {
  clipboard.value = cut ? { id: r.id, cut: true } : { rule: { ...r }, cut: false }
  api.value?.redrawRows()
}
const cutId = computed(() => (clipboard.value?.cut ? clipboard.value.id : null))
async function pasteAt(index, below) {
  const c = clipboard.value
  if (!c) return
  if (!c.cut) return copyAt(c.rule, index + (below ? 1 : 0))
  const from = props.rows.findIndex((x) => x.id === c.id)
  clipboard.value = null
  api.value?.redrawRows()
  if (from < 0 || from === index) return
  // The place it takes once taken out of the list.
  let to = index + (below ? 1 : 0)
  if (from < to) to--
  if (to === from) return
  clearFilters()
  onMove(from, to)
}
const insertItems = [
  [
    {
      label: 'Add rule above',
      icon: 'i-lucide-arrow-up-to-line',
      onSelect: () => insertAt('rule', at(false)),
    },
    {
      label: 'Add rule below',
      icon: 'i-lucide-arrow-down-to-line',
      onSelect: () => insertAt('rule', at(true)),
    },
  ],
  [
    {
      label: 'Add comment above',
      icon: 'i-lucide-message-square',
      onSelect: () => insertAt('comment', at(false)),
    },
    {
      label: 'Add comment below',
      icon: 'i-lucide-message-square',
      onSelect: () => insertAt('comment', at(true)),
    },
  ],
  [
    {
      label: 'Add group above',
      icon: 'i-lucide-folder-plus',
      onSelect: () => insertAt('group', at(false)),
    },
    {
      label: 'Add group below',
      icon: 'i-lucide-folder-plus',
      onSelect: () => insertAt('group', at(true)),
    },
  ],
]
// With groups, all of them can be folded or opened; a right-clicked row can
// also be deleted (a group only as a heading: its rows join the group above).
const contextItems = computed(() => {
  const items = props.readOnly ? [] : [...insertItems]
  if (groups.value.length) {
    items.push([
      {
        label: 'Collapse all groups',
        icon: 'i-lucide-chevrons-down-up',
        onSelect: () => foldAll(true),
      },
      {
        label: 'Expand all groups',
        icon: 'i-lucide-chevrons-up-down',
        onSelect: () => foldAll(false),
      },
    ])
  }
  const r = props.rows[menuIndex.value]
  if (r && !props.readOnly) {
    const i = menuIndex.value
    const clip = []
    if (!isNote(r)) {
      clip.push(
        {
          label: 'Duplicate rule',
          icon: 'i-lucide-copy-plus',
          onSelect: () => copyAt(r, i + 1),
        },
        { label: 'Copy rule', icon: 'i-lucide-copy', onSelect: () => setClipboard(r, false) },
        { label: 'Cut rule', icon: 'i-lucide-scissors', onSelect: () => setClipboard(r, true) },
      )
    }
    const c = clipboard.value
    if (c && !(c.cut && c.id === r.id)) {
      const what = c.cut ? 'cut rule' : 'copied rule (disabled)'
      clip.push(
        {
          label: `Paste ${what} above`,
          icon: 'i-lucide-clipboard-paste',
          onSelect: () => pasteAt(i, false),
        },
        {
          label: `Paste ${what} below`,
          icon: 'i-lucide-clipboard-paste',
          onSelect: () => pasteAt(i, true),
        },
      )
    }
    if (c) {
      clip.push({
        label: c.cut ? 'Cancel cut' : 'Clear clipboard',
        icon: 'i-lucide-x',
        onSelect: () => {
          clipboard.value = null
          api.value?.redrawRows()
        },
      })
    }
    if (clip.length) items.push(clip)
    items.push([
      {
        label: `Delete ${isNote(r) ? r.kind : 'rule'}`,
        icon: 'i-lucide-trash',
        color: 'error',
        onSelect: () => emit('remove', r),
      },
    ])
  }
  return items
})

// ifaceTitle lists a cell's interfaces with their labels and descriptions.
const ifaceItem = computed(() => new Map(props.ifaces.map((it) => [it.value, it])))
const ifaceLabel = (n) => ifaceItem.value.get(n)?.label || n
function ifaceTitle(list, empty) {
  if (!list?.length) return empty
  return list
    .map((n) => {
      const desc = ifaceItem.value.get(n)?.description
      return desc ? `${ifaceLabel(n)}: ${desc}` : ifaceLabel(n)
    })
    .join('\n')
}
// ifaceLabels shows a cell's interfaces as "WAN (ens18)" under the names
// the cell holds; '' when none of them has a label.
function ifaceLabels(list) {
  if (!(list ?? []).some((n) => ifaceLabel(n) !== n)) return ''
  return list.map(ifaceLabel).join(', ')
}

// A datalist only offers options that start with the input's text, so the
// suggestions for a list cell are built from the focused cell's text: the
// entries before the last one plus each name (completing the last entry),
// and, once the last entry is a whole name or followed by a comma, the whole
// text plus each name not yet in the list.
const typed = ref('')
function onFocus(event) {
  typed.value = event.target.value
}

// The text of the cell being edited, as typed. The table re-renders as a
// whole (suggestions, the port menu), and Vue then writes every input's
// bound value back into it, which would wipe what has not been saved yet;
// so the cell being edited is bound to its draft until it loses the focus.
const draft = ref(null) // { id, key, text }
function cellText(r, key, text) {
  return draft.value?.id === r.id && draft.value.key === key ? draft.value.text : text
}
function onDraft(r, key, event) {
  draft.value = { id: r.id, key, text: event.target.value }
}
// onType is onDraft for a cell with suggestions. Picking "any" from them
// (a replacement, not typing) empties the cell and saves it.
function onType(r, key, event) {
  const picked = !event.inputType || event.inputType === 'insertReplacementText'
  if (picked && splitList(event.target.value).includes('any')) {
    event.target.value = ''
    endDraft()
    onFocus(event)
    set(r, key, [])
    return
  }
  onDraft(r, key, event)
  onFocus(event)
}
function endDraft() {
  draft.value = null
}
function listSuggestions(names, text) {
  const parts = text.split(/[\s,]+/)
  const last = parts.pop()
  const head = parts.filter((s) => s)
  const used = new Set(head)
  const join = (list) => (list.length ? list.join(', ') + ', ' : '')
  const out = []
  for (const it of names) {
    if (!used.has(it.value)) out.push({ ...it, value: join(head) + it.value })
  }
  if (last && names.some((it) => it.value === last)) {
    used.add(last)
    for (const it of names) {
      if (!used.has(it.value)) out.push({ ...it, value: join([...head, last]) + it.value })
    }
  }
  return out
}
// "any" comes first in the suggestions; picking it empties the cell.
const anySuggestion = { value: 'any', description: 'clears the list' }
const nameSuggestions = computed(() =>
  listSuggestions(
    [anySuggestion, ...[...objects.names, ...objects.listRefs].map((n) => ({ value: n }))],
    typed.value,
  ),
)

// rowServiceItems adds the services a rule names that the list lacks, so
// they stay visible (and can be unticked), after "any", which unticks them
// all. The same list is returned until it changes: the page re-renders on
// every log line, and new items make an open menu scroll back to the top.
// "<create>" opens the New service dialog; it is no service name, as names
// can't hold angle brackets.
const createServiceValue = '<create>'
const baseServiceItems = computed(() => [
  { label: createServiceValue, value: createServiceValue, description: 'a new service' },
  { label: 'any', value: 'any', description: 'clears the list' },
  ...objects.serviceItems,
])
const knownServices = computed(() => new Set(objects.serviceItems.map((it) => it.value)))
let extraServiceItems = { base: null, byKey: new Map() }
function rowServiceItems(r) {
  const base = baseServiceItems.value
  const extra = (r.services ?? []).filter((n) => !knownServices.value.has(n))
  if (!extra.length) return base
  if (extraServiceItems.base !== base) extraServiceItems = { base, byKey: new Map() }
  const key = extra.join(',')
  let items = extraServiceItems.byKey.get(key)
  if (!items) {
    items = [...base, ...extra.map((n) => ({ label: n, value: n, description: 'unknown service' }))]
    extraServiceItems.byKey.set(key, items)
  }
  return items
}
// rowIfaceItems is the From/To menu: "any", then one row per interface
// ("WAN (ens18)") and zone, plus the names the list holds that the instance
// lacks; cached like rowServiceItems.
const baseIfaceItems = computed(() => [
  { label: 'any', value: 'any', description: 'clears the list' },
  ...props.ifaces.map((it) => ({ ...it, label: it.label || it.value })),
])
let extraIfaceItems = { base: null, byKey: new Map() }
function rowIfaceItems(list) {
  const base = baseIfaceItems.value
  const extra = (list ?? []).filter((n) => !ifaceItem.value.has(n))
  if (!extra.length) return base
  if (extraIfaceItems.base !== base) extraIfaceItems = { base, byKey: new Map() }
  const key = extra.join(',')
  let items = extraIfaceItems.byKey.get(key)
  if (!items) {
    items = [
      ...base,
      ...extra.map((n) => ({ label: n, value: n, description: 'unknown interface' })),
    ]
    extraIfaceItems.byKey.set(key, items)
  }
  return items
}
function setIfaces(r, key, list) {
  set(r, key, list.includes('any') ? [] : list)
}
const serviceFilterFields = ['label', 'description']
// Each menu item is one line: the label, then its description.
const serviceSelectUi = {
  content: 'min-w-96',
  itemWrapper: 'flex-row items-baseline gap-2',
  itemLabel: 'shrink-0',
  itemDescription: 'truncate',
}
function setServices(r, list) {
  if (list.includes(createServiceValue)) {
    createService(r, '')
    return
  }
  set(r, 'services', list.includes('any') ? [] : list)
}
// serviceTitle shows what the services in a cell match.
function serviceTitle(r) {
  const list = r.services ?? []
  if (!list.length) return 'Any protocol; tick services such as ssh or ping'
  return list
    .map((n) => {
      const svc = objects.serviceByName.get(n)
      return svc ? `${n}: ${serviceMatches(svc).join(', ')}` : `${n}: unknown`
    })
    .join('\n')
}
// createService opens the New service dialog with the name searched for,
// and adds the service it creates to the rule.
const serviceDialog = useServiceDialog()
async function createService(r, name) {
  const svc = await serviceDialog.create(name.trim().toLowerCase())
  if (svc) setServices(r, [...(r.services ?? []), svc.name])
}

const hasFrom = computed(() => props.chain !== 'output')
const hasTo = computed(() => props.chain !== 'input')
const actions = ['accept', 'drop', 'reject']
const actionClass = { accept: 'text-success', drop: 'text-error', reject: 'text-warning' }
const autoTitle = (a) =>
  a.service === 'anti-lockout'
    ? 'Added by portitor-agent so allow_from keeps reaching its API and SSH; set anti_lockout in agent.yaml to change it'
    : 'Added for a configured service; change the service to change this rule'

// The traffic cell shows In above Out. In is what the rule matched plus the
// rest of the connections it accepted in the same direction, sent by the
// side that opened them; Out the replies. Rules the agent has no counters
// for (not deployed, disabled) show nothing, and so do rules with counting
// off (counter false), whatever the agent still has.
const counter = (r) => (r.counter === false ? undefined : props.counters?.[r.id])
function counterTitle(r) {
  if (r.counter === false) return 'Not counted'
  const c = counter(r)
  if (!c) return props.counters ? 'Not deployed' : 'Agent not reachable'
  const line = (label, dir, what) =>
    `${label}: ${c[`${dir}_bytes`].toLocaleString()} bytes, ${c[`${dir}_packets`].toLocaleString()} packets ${what}`
  return [
    line('In', 'orig', 'from the side that opened the connection'),
    line('Out', 'reply', 'of replies'),
    c.app_drop_packets &&
      `Dropped by application: ${c.app_drop_packets.toLocaleString()} packets of connections of another application`,
    'since the last deploy',
  ]
    .filter(Boolean)
    .join('\n')
}

// Drop rows: invalid packets are dropped before the rules, what no rule
// decided on after them (the chain's policy).
function dropTitle(reason) {
  if (!props.drops) return 'Agent not reachable'
  const n = props.drops[`${reason}_packets`]
  if (n === undefined) return 'Not deployed'
  return `${props.drops[`${reason}_bytes`].toLocaleString()} bytes, ${n.toLocaleString()} packets dropped since the last deploy`
}
const dropCount = (reason) => props.drops?.[`${reason}_packets`]
// The deployed ruleset drops IPv4 packets with options in this chain
// (Settings; render.DropIPOptions): its counter is there.
const ipOptions = computed(() => dropCount('ip_options') !== undefined)
const ipOptionsMatch = computed(() =>
  props.chain === 'input' ? 'ip hdrlength > 5, not IGMP' : 'ip hdrlength > 5',
)
// The deployed ruleset checks the reverse path on some interfaces
// (render.RPFChain, in prerouting): its counter, shared by input and
// forward, is there.
const rpf = computed(() => dropCount('rpf') !== undefined)
const autoCount = computed(
  () => props.auto.length + 1 + (ipOptions.value ? 1 : 0) + (rpf.value ? 1 : 0),
)

// The built-in rows log rate limited (render.builtinLogLimit).
const builtinLogLimit = 'at most 10 packets a second'

function set(r, key, value) {
  if (props.readOnly) return
  r[key] = value
  emit('save', r)
}

function setText(r, key, event) {
  set(r, key, event.target.value.trim())
}

const splitList = (text) => text.split(/[\s,]+/).filter((s) => s)

// setList saves a comma-separated cell as a list; "any" in it empties it.
function setList(r, key, event) {
  const list = splitList(event.target.value)
  set(r, key, list.includes('any') ? [] : list)
}

// The grid's rows, in order: the automatic rules' heading and (opened) rows,
// the leading section's heading, the user's rows not folded away or filtered
// out (index: their place in rows), then the port forwards' accept and the
// policy. Groups, comments and headings are full-width rows (RuleBand).
// An item is kept while what it shows stays the same (same rule object,
// place and kind): the grid then leaves its row alone, and a menu open in it
// (Service, From/To, Application) stays open while each tick saves. Items
// are GridItems, not plain objects: AgGridVue deep-copies plain row data at
// each new array, which the grid takes for new rows, redrawing every cell;
// an instance of a class passes as it is, its rule the reactive row the
// cells follow (markRaw keeps Vue's deep watch of rowData out of it).
class GridItem {
  constructor(fields) {
    Object.assign(this, fields)
  }
}
let lastItems = new Map()
function same(item) {
  const old = lastItems.get(item.key)
  const kept =
    old &&
    Object.keys(old).length === Object.keys(item).length &&
    Object.keys(item).every((k) => old[k] === item[k])
  return kept ? old : markRaw(new GridItem(item))
}
const items = computed(() => {
  const out = rawItems().map(same)
  lastItems = new Map(out.map((it) => [it.key, it]))
  return out
})
function rawItems() {
  const out = [{ key: 'auto-head', type: 'autohead' }]
  if (autoOpen.value) {
    if (rpf.value) out.push({ key: 'b-rpf', type: 'builtin', builtin: 'rpf' })
    if (ipOptions.value) out.push({ key: 'b-ip_options', type: 'builtin', builtin: 'ip_options' })
    out.push({ key: 'b-invalid', type: 'builtin', builtin: 'invalid' })
    for (const a of props.auto) out.push({ key: `a-${a.service}`, type: 'auto', a })
  }
  if (leadingSection.value) out.push({ key: 'leading', type: 'leading' })
  props.rows.forEach((r, index) => {
    if (folding.value.hidden[index]) return
    const type = isGroup(r) ? 'group' : isComment(r) ? 'comment' : 'rule'
    out.push({ key: `r${r.id}`, type, r, index })
  })
  if (!props.rows.length) out.push({ key: 'empty', type: 'empty', text: 'Nothing here yet.' })
  else if (noneShown.value) out.push({ key: 'empty', type: 'empty', text: 'No rule matches.' })
  if (props.chain === 'forward') out.push({ key: 'b-dnat', type: 'builtin', builtin: 'dnat' })
  out.push({ key: 'b-policy', type: 'builtin', builtin: 'policy' })
  return out
}
const itemByKey = computed(() => new Map(items.value.map((it) => [it.key, it])))
const fullWidth = new Set(['autohead', 'leading', 'group', 'comment', 'empty'])
const isUserRow = (it) => it?.index !== undefined

// A rule whose counters show application drops has a third line.
const rowHeight = (it) =>
  it.type === 'rule' && counter(it.r)?.app_drop_packets ? 42 : it.type === 'empty' ? 56 : 28
const gridHeight = computed(() => {
  const rows = items.value.reduce((n, it) => n + rowHeight(it), 0)
  // The header, the borders and room for a horizontal scrollbar.
  return `min(${rows + 54}px, max(24rem, calc(100dvh - 14rem)))`
})
// Only when a row's height changes: resetting them redraws every row, which
// would close a menu open in a cell at each refresh of the counters.
watch(
  () => items.value.map(rowHeight).join(','),
  () => api.value?.resetRowHeights(),
)

// A built-in row's match text spans the match columns (From to Service)
// that stand side by side from the first of them shown.
const matchCols = new Set(['in_interfaces', 'out_interfaces', 'src_addrs', 'dst_addrs', 'services'])
function spanMatch(p) {
  if (p.data?.type !== 'builtin') return 1
  const cols = p.api.getAllDisplayedColumns()
  let n = 0
  for (let i = cols.indexOf(p.column); i < cols.length && matchCols.has(cols[i].getColId()); i++)
    n++
  return Math.max(n, 1)
}
// The funnel filters: the popup's values are the rules' texts (colText);
// the grid lets every row through, as the rows are filtered here.
const filterOf = (col) => ({
  filter: { component: GridValueFilter, doesFilterPass: () => true },
  filterParams: {
    values: () => props.rows.map((r) => colText(r, col)).filter((t) => t !== null),
  },
})
const columnDefs = computed(() =>
  [
    {
      colId: '_grip',
      headerName: '',
      width: 30,
      pinned: 'left',
      lockPosition: 'left',
      lockVisible: true,
      suppressMovable: true,
      resizable: false,
      rowDrag: (p) => isUserRow(p.data) && !props.readOnly && !filtering.value,
      cellClass: 'rg-grip',
    },
    {
      colId: 'no',
      headerName: '#',
      headerTooltip: 'Evaluated top to bottom',
      width: 40,
      pinned: 'left',
      lockPosition: 'left',
      lockVisible: true,
      suppressMovable: true,
    },
    {
      colId: 'enabled',
      headerName: 'On',
      headerTooltip: 'Enabled',
      width: 48,
      ...filterOf('enabled'),
    },
    {
      colId: 'description',
      headerName: 'Description',
      flex: 1,
      minWidth: 120,
      ...filterOf('description'),
    },
    hasFrom.value && {
      colId: 'in_interfaces',
      headerName: 'From',
      width: 150,
      colSpan: spanMatch,
      ...filterOf('in_interfaces'),
    },
    hasTo.value && {
      colId: 'out_interfaces',
      headerName: 'To',
      width: 150,
      colSpan: spanMatch,
      ...filterOf('out_interfaces'),
    },
    {
      colId: 'src_addrs',
      headerName: 'Source',
      flex: 1,
      minWidth: 120,
      colSpan: spanMatch,
      ...filterOf('src_addrs'),
    },
    {
      colId: 'dst_addrs',
      headerName: 'Destination',
      flex: 1,
      minWidth: 120,
      colSpan: spanMatch,
      ...filterOf('dst_addrs'),
    },
    {
      colId: 'services',
      headerName: 'Service',
      headerTooltip: 'Services the traffic must match one of; empty matches any protocol',
      width: 170,
      colSpan: spanMatch,
      ...filterOf('services'),
    },
    { colId: 'action', headerName: 'Action', width: 100, ...filterOf('action') },
    {
      colId: 'application',
      headerName: 'Application',
      headerTooltip:
        'The applications an accept rule lets through (Application matching); set in the rule',
      width: 160,
      hide: true,
      ...filterOf('application'),
    },
    {
      colId: 'log',
      headerName: 'Log',
      headerTooltip: 'Log matches',
      width: 52,
      ...filterOf('log'),
    },
    {
      colId: 'traffic',
      headerName: 'In / Out',
      headerTooltip:
        'Bytes since the last commit. In: sent by the side that opened the connections; out: the replies',
      width: 100,
    },
  ].filter(Boolean),
)
const defaultColDef = {
  sortable: false,
  resizable: true,
  filter: false,
  suppressHeaderMenuButton: true,
  suppressHeaderFilterButton: false,
  // The cells' inputs take their keys; the grid doesn't navigate.
  suppressKeyboardEvent: () => true,
  cellRenderer: RuleCell,
  minWidth: 28,
}
function rowClass(p) {
  const it = p.data
  return {
    'rg-group': it.type === 'group' || it.type === 'leading',
    'rg-comment': it.type === 'comment',
    'rg-auto': it.type === 'builtin' || it.type === 'auto' || it.type === 'autohead',
    'rg-auto-head': it.type === 'autohead',
    'rg-policy': it.key === 'b-dnat' || it.key === 'b-policy',
    'rg-locked': it.type === 'builtin' || it.type === 'auto',
    'rule-off': it.type === 'rule' && !it.r.enabled,
    'rule-cut': it.type === 'rule' && it.r.id === cutId.value,
  }
}

// The grid's callbacks are made once: a new function at each render is a
// changed option, for which the grid redraws every row (closing a menu
// open in a cell), and the page renders at each refresh of the counters.
const getRowId = (p) => p.data.key
const getRowHeight = (p) => rowHeight(p.data)
const isFullWidthRow = (p) => fullWidth.has(p.rowNode.data.type)
const onColumnChanged = (e) => e.finished && saveState()

const stateKey = computed(() => `rules-${props.chain}`)
function saveState() {
  saveGridState(api.value, stateKey.value)
}
function onGridReady(e) {
  api.value = e.api
  restoreGridState(e.api, stateKey.value)
  colFilters.value = e.api.getFilterModel() ?? {}
}
function onFilterChanged() {
  colFilters.value = api.value.getFilterModel() ?? {}
  saveState()
}
function resetLayout() {
  resetGridState(api.value, stateKey.value)
}
function clearFilters() {
  search.value = ''
  if (hasColFilters.value) api.value?.setFilterModel(null)
}

// A drop puts the row before the user's row now below it (or after the one
// above it): its place in rows (an index once the
// row is taken out). The grid's rows are then set back from rows, which the
// move changes.
function onRowDragEnd(e) {
  const moved = e.node.data
  const order = []
  e.api.forEachNode((n) => order.push(n.data))
  e.api.setGridOption('rowData', items.value)
  if (!isUserRow(moved)) return
  const at = order.indexOf(moved)
  const next = order.slice(at + 1).find(isUserRow)
  const prev = order.slice(0, at).reverse().find(isUserRow)
  const from = moved.index
  let to = from
  if (next) to = next.index > from ? next.index - 1 : next.index
  else if (prev) to = prev.index > from ? prev.index : prev.index + 1
  if (to !== from) onMove(from, to)
}
const rowDragText = (p) => (isUserRow(p.rowNode?.data) ? dragLabel(p.rowNode.data.index) : '')

// A click on a rule's grip opens it; on a locked row (not its Log box), shows it.
function onCellClicked(e) {
  if (e.colDef.colId === '_grip' && e.data.type === 'rule') emit('edit', e.data.r)
}
function onRowClicked(e) {
  if (e.event?.target?.closest('input, button, select')) return
  if (e.data.type === 'builtin') emit('view', { builtin: e.data.builtin })
  else if (e.data.type === 'auto') emit('view', e.data.a)
}

// Enter and the up/down arrows move to the same column in the next/previous
// shown row that has it (comment rows skip rules and the other way round),
// like a spreadsheet; leaving the cell saves it (change event).
function onKeydown(event, key) {
  const step = { Enter: 1, ArrowDown: 1, ArrowUp: -1 }[event.key]
  if (!step || event.isComposing) return
  const col = event.target.dataset.col
  const want = col === 'group' ? 'group' : col === 'comment' ? 'comment' : 'rule'
  const list = items.value
  event.preventDefault()
  const from = list.findIndex((it) => it.key === key)
  for (let i = from + step; i >= 0 && i < list.length; i += step) {
    if (list[i].type === want) return focusCell(list[i].key, col)
  }
  event.target.blur()
}
// focusCell scrolls the row of key into view and focuses its cell col, once
// the grid has drawn it (rows out of sight aren't drawn).
async function focusCell(key, col) {
  await nextTick()
  const pos = items.value.findIndex((it) => it.key === key)
  if (pos < 0 || !api.value) return
  api.value.ensureIndexVisible(pos)
  for (let tries = 0; tries < 10; tries++) {
    await new Promise((resolve) => requestAnimationFrame(resolve))
    const el = wrap.value?.querySelector(`.ag-row[row-id="${key}"] [data-col="${col}"]`)
    if (el) {
      if (el.disabled) document.activeElement?.blur()
      else el.focus()
      return
    }
  }
}

// What the cells (RuleCell) and full-width rows (RuleBand) read and call.
const ctx = reactive({
  get readOnly() {
    return props.readOnly
  },
  get chain() {
    return props.chain
  },
  get drops() {
    return props.drops
  },
  get logBuiltin() {
    return props.logBuiltin
  },
  emit,
  ruleNo,
  autoOpen,
  autoCount,
  leadingSize,
  filtering,
  searching,
  ipOptionsMatch,
  builtinLogLimit,
  actions,
  actionClass,
  serviceFilterFields,
  serviceSelectUi,
  bytes,
  autoDescription,
  autoService,
  autoTitle,
  appTitle,
  appText,
  canApp,
  appItems,
  setApps,
  listText,
  isHit,
  highlight,
  isOpen,
  toggleGroup,
  toggleAuto,
  groupSummary,
  nameLeading,
  cellText,
  onDraft,
  onType,
  onFocus,
  endDraft,
  set,
  setText,
  setList,
  setIfaces,
  setServices,
  createService,
  rowIfaceItems,
  rowServiceItems,
  ifaceTitle,
  ifaceLabel,
  ifaceLabels,
  serviceTitle,
  counter,
  counterTitle,
  dropTitle,
  dropCount,
  onKeydown,
})
// The grid gets ctx through an object Vue doesn't watch deeply (__v_skip,
// as markRaw): AgGridVue deep-watches its options, and a change anywhere in
// ctx (the counters, at each refresh) would set the context again and
// redraw every cell, closing a menu open in one. The cells still read ctx,
// so they follow its changes.
const gridContext = new Proxy({}, { get: (_, k) => (k === '__v_skip' ? true : ctx[k]) })
const theme = gridTheme.withParams({
  fontSize: 12,
  rowHeight: 28,
  headerHeight: 32,
  headerFontSize: 12,
  cellHorizontalPadding: 0,
  columnBorder: { color: 'var(--ui-border-accented)' },
})
</script>

<template>
  <div>
    <div class="mb-2 flex items-center gap-3">
      <UInput
        v-model="search"
        icon="i-lucide-search"
        placeholder="Search rules"
        size="sm"
        class="w-64"
        :ui="{ trailing: 'pe-1' }"
        @keydown.esc="search = ''"
      >
        <template v-if="search" #trailing>
          <UButton
            color="neutral"
            variant="link"
            size="sm"
            icon="i-lucide-x"
            aria-label="Clear search"
            title="Clear search"
            @click="search = ''"
          />
        </template>
      </UInput>
      <GridColumnMenu :api="api" :reset="resetLayout" />
      <span v-if="filtering" class="text-sm text-muted">
        {{ ruleHits }} rule{{ ruleHits === 1 ? '' : 's' }} match
      </span>
      <UButton
        v-if="hasColFilters"
        size="sm"
        color="neutral"
        variant="ghost"
        icon="i-lucide-filter-x"
        label="Clear filters"
        @click="api?.setFilterModel(null)"
      />
    </div>
    <UContextMenu :items="contextItems">
      <div ref="wrap" class="rules-grid" @contextmenu.capture="captureMenuRow">
        <AgGridVue
          :theme="theme"
          :style="{ height: gridHeight }"
          :row-data="items"
          :column-defs="columnDefs"
          :default-col-def="defaultColDef"
          :get-row-id="getRowId"
          :get-row-height="getRowHeight"
          :get-row-class="rowClass"
          :is-full-width-row="isFullWidthRow"
          :full-width-cell-renderer="RuleBand"
          :context="gridContext"
          :suppress-cell-focus="true"
          :suppress-row-hover-highlight="false"
          :row-drag-managed="true"
          :suppress-move-when-row-dragging="true"
          :suppress-row-drag="readOnly || filtering"
          :row-drag-text="rowDragText"
          :enable-filter-handlers="true"
          :animate-rows="false"
          :tooltip-show-delay="400"
          @grid-ready="onGridReady"
          @row-drag-end="onRowDragEnd"
          @cell-clicked="onCellClicked"
          @row-clicked="onRowClicked"
          @filter-changed="onFilterChanged"
          @column-resized="onColumnChanged"
          @column-moved="onColumnChanged"
          @column-visible="saveState"
        />
      </div>
    </UContextMenu>
    <datalist :id="`rules-grid-names-${chain}`">
      <option
        v-for="it in nameSuggestions"
        :key="it.value"
        :value="it.value"
        :label="it.description || undefined"
      />
    </datalist>
  </div>
</template>

<style>
.rules-grid .ag-cell {
  padding: 0;
}
/* The headers' text starts where the cells' does. */
.rules-grid .ag-header-cell {
  padding-inline: 0.375rem 0.125rem;
}
.rules-grid .ag-row.rg-locked {
  cursor: pointer;
}
.rules-grid .rg-grip .ag-drag-handle {
  margin: 0 auto;
  color: var(--ui-text-muted);
}
.rules-grid .rg-grip .ag-cell-wrapper {
  justify-content: center;
}
.rules-grid .rc {
  position: relative;
  width: 100%;
  height: 100%;
  min-width: 0;
  display: flex;
  align-items: center;
  overflow: hidden;
  white-space: nowrap;
}
.rules-grid .rc:focus-within {
  z-index: 1;
  background: var(--ui-bg);
  box-shadow: inset 0 0 0 2px var(--ui-primary);
}
.rules-grid .rc > select,
.rules-grid .rc > input:not([type='checkbox']),
.rules-grid .rb-name > input {
  position: relative;
  display: block;
  width: 100%;
  height: 1.75rem;
  padding-inline: 0.375rem;
  background: transparent;
  outline: none;
  text-overflow: ellipsis;
}
.rules-grid .rc > select {
  cursor: pointer;
}
.rules-grid .rc > input[type='checkbox'] {
  margin: 0 auto;
}
.rules-grid .rc-center {
  justify-content: center;
}
.rules-grid .rc-text {
  display: block;
  padding-inline: 0.375rem;
  overflow: hidden;
  text-overflow: ellipsis;
}
/* The search matches, drawn behind a transparent input with the same text
   and metrics; hidden while the cell is edited, as the input may scroll. */
.rules-grid .search-mirror {
  position: absolute;
  inset-block-start: 0;
  inset-inline: 0;
  height: 1.75rem;
  padding-inline: 0.375rem;
  line-height: 1.75rem;
  white-space: pre;
  overflow: hidden;
  text-overflow: ellipsis;
  color: transparent;
  pointer-events: none;
}
.rules-grid .search-mirror mark {
  color: transparent;
  border-radius: 0.125rem;
  background: color-mix(in oklab, var(--ui-warning) 45%, transparent);
}
.rules-grid :focus-within > .search-mirror {
  display: none;
}
.rules-grid .rg-group .search-mirror {
  font-weight: 600;
}
.rules-grid .rg-comment .search-mirror {
  font-style: italic;
}
.rules-grid .rc.search-hit {
  background: color-mix(in oklab, var(--ui-warning) 22%, transparent);
}
.rules-grid .rc > .service-select {
  width: 100%;
  height: 1.75rem;
  padding-inline: 0.375rem;
  font-size: inherit;
  cursor: pointer;
}
.rules-grid .rc > input:disabled {
  cursor: not-allowed;
}
.rules-grid option {
  background: var(--ui-bg);
  color: var(--ui-text);
}
.rules-grid .ag-row.rg-auto {
  background: color-mix(in oklab, var(--ui-bg-elevated) 50%, var(--ui-bg));
}
.rules-grid .ag-row.rg-auto-head {
  border-block-end: 2px solid var(--ui-border-accented);
}
.rules-grid .ag-row.rg-policy {
  border-block-start: 2px solid var(--ui-border-accented);
}
.rules-grid .rc-counter {
  display: block;
  padding-inline: 0.375rem;
  font-size: 0.6875rem;
  line-height: 0.875rem;
  text-align: end;
  font-variant-numeric: tabular-nums;
  color: var(--ui-text-muted);
}
.rules-grid .rc-counter .dir {
  float: inline-start;
  opacity: 0.7;
}
.rules-grid .ag-row.rg-comment {
  background: color-mix(in oklab, var(--ui-bg-elevated) 40%, var(--ui-bg));
}
.rules-grid .rg-comment input {
  font-style: italic;
  color: var(--ui-text-muted);
}
.rules-grid .ag-row.rg-group {
  background: color-mix(in oklab, var(--ui-bg-accented) 60%, var(--ui-bg));
}
.rules-grid .rb {
  display: flex;
  height: 100%;
  align-items: center;
}
.rules-grid .rb-handle {
  display: flex;
  width: 30px;
  height: 100%;
  flex: none;
  align-items: center;
  justify-content: center;
  color: var(--ui-text-muted);
}
.rules-grid .rb-handle.rb-drag {
  cursor: grab;
  touch-action: none;
}
.rules-grid .rb-name {
  position: relative;
  flex: 1;
  min-width: 0;
}
.rules-grid .rg-group .rb-name > input,
.rules-grid .rb-auto-name {
  font-weight: 600;
}
.rules-grid .rb-auto-name {
  padding-inline: 0.375rem;
}
.rules-grid .rg-group input::placeholder {
  font-weight: 400;
  font-style: italic;
}
.rules-grid .rb-size {
  padding-inline: 0.5rem;
  color: var(--ui-text-muted);
}
.rules-grid .rule-off .rc:not(.rc-keep) {
  opacity: 0.45;
}
.rules-grid .rule-cut {
  outline: 2px dashed var(--ui-primary);
  outline-offset: -2px;
}
</style>
