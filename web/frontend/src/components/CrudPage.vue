<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// CrudPage: a table of one REST resource with a create/edit modal, driven
// by column and field schemas.
//
// Field: { key, label, type: text|number|password|switch|select|multiselect|transfer|tags|addrs|addr|ports|textarea|custom|heading,
//          items (array or form => array), nullable, placeholder, hint,
//          required, show: form => bool, disabled: form => bool }
// nullable: a select with a "—" choice, saved as null, or as '' with
// `text: true` (a name; null would leave the stored value as it is).
// heading: a section title in the form (label), with no value.
// number with `zeroEmpty: true`: 0 shows as an empty field (its
// placeholder), and an empty field saves as 0.
// multiselect: an array of strings picked from items (strings, or
// { label, value, description } to show a description under each name).
// transfer: the same, picked in a dual listbox (TransferList).
// addrs/addr: address list / single address; names of hosts/prefixes are
// suggested and accepted, and with `lists: true` IP lists ("@name").
// ports: a port list, with port names and their ports suggested.
// mac: a MAC address, shown as 1122.3344.5566; colons and dashes are taken too.
// custom: the page's `field-<key>` slot ({ form }) edits the value.
// Column: { key, label, format: (row, rows) => string, class, inline }
// grid: the table is a DataGrid (resize, reorder, sort, filter per column).
// A column whose field (the same key) is text, number, select, switch, mac
// or textarea is edited in place (double-click), saved at once, where the
// field is shown and enabled for the row; `inline: false` leaves it to the
// form. A cell's text that doesn't fit ends in an ellipsis, all of it in its
// tooltip. A `cell-<key>` slot renders the grid's cell too; sorting and
// filtering use the column's text (format).
// Cells can be overridden with a `cell-<key>` slot, or the whole table with
// the `table` slot ({ rows, openCreate, openEdit, openView, remove, moveTo,
// saveRow, createAt }). openView shows a row read-only, for rows that can't
// be changed (the rules page's auto rules).
// Layout (AGENTS.md, GUI design rules): the row actions are the first
// column, a search field above the table filters its rows (by the columns'
// text, plus searchText(row)), Delete is in the form and asks Yes/No, and
// the form's labels sit beside their fields on a wide screen. The `table`
// slot brings its own search.
import {
  computed,
  defineAsyncComponent,
  defineComponent,
  h,
  nextTick,
  onMounted,
  reactive,
  ref,
  useSlots,
  watch,
} from 'vue'
import { useRouter } from 'vue-router'
import { useToast } from '@nuxt/ui/composables'
import AddrInput from '@/components/AddrInput.vue'
import PortMenu from '@/components/PortMenu.vue'
import SearchInput from '@/components/SearchInput.vue'
import SecretInput from '@/components/SecretInput.vue'
import TagsInput from '@/components/TagsInput.vue'
import TransferList from '@/components/TransferList.vue'
import { usePortMenu } from '@/composables/usePortMenu'
import { useRowDrag } from '@/composables/useRowDrag'
import { errMsg } from '@/api/http'
import { useAuthStore } from '@/stores/auth'
import { useObjectStore } from '@/stores/objects'
import { useConfirm } from '@/composables/useConfirm'
import { useFormGuard } from '@/composables/useFormGuard'
import { inlineField, wideModal, widerModal } from '@/utils/form'
import { formatMac } from '@/utils/mac'
import { useSearch, valuesText } from '@/utils/search'

// Loaded with the first grid: AG Grid is most of its size.
const DataGrid = defineAsyncComponent(() => import('@/components/DataGrid.vue'))

const props = defineProps({
  title: { type: String, required: true },
  description: { type: String, default: '' },
  // Longer help shown in a popover behind an info icon next to the title.
  info: { type: String, default: '' },
  api: { type: Object, required: true },
  // shared: the rows belong to no instance; only a global admin changes them.
  shared: { type: Boolean, default: false },
  params: { type: Object, default: () => ({}) },
  columns: { type: Array, required: true },
  fields: { type: Array, required: true },
  defaults: { type: [Object, Function], default: () => ({}) },
  // The header's create button; '' leaves it out (the page adds its own).
  newLabel: { type: String, default: 'Add' },
  // Enables drag-and-drop (any non-empty value); the api's reorder saves it.
  reorder: { type: String, default: '' },
  blockedReason: { type: String, default: '' },
  // One row in words ("interface", "DNS zone"), for the form's title and
  // the delete prompt; default: the title without its plural s.
  // noun: a string, or a function of the form (its title: "New Telegram target").
  noun: { type: [String, Function], default: '' },
  // itemName(row, rows) names a row in the delete prompt, with what it is
  // ("NAT rule 3"); default: the noun and the row's name.
  itemName: { type: Function, default: null },
  // editTo(row) is a route: Edit opens that page instead of the form (no
  // route: the form; the
  // page then holds the row's Delete).
  editTo: { type: Function, default: null },
  // editRow(row) opens the row its own way (another form) and returns true;
  // false leaves it to editTo or the form.
  editRow: { type: Function, default: null },
  // searchText(row) is more text the search finds a row by, for a column
  // whose cell slot shows what display() does not.
  searchText: { type: Function, default: null },
  // rowFilter(row) leaves out the rows the page doesn't show.
  rowFilter: { type: Function, default: null },
  // rowReadOnly(row): the row is shown, never changed (a global DNS
  // template in another virtual firewall); Edit opens it read-only.
  rowReadOnly: { type: Function, default: null },
  // wide: a wider form, for one with a table of entries (EntriesEditor).
  wide: { type: Boolean, default: false },
  // formOnly: no table, only the form, which the page opens through
  // openCreate/openEdit (the rows are listed elsewhere).
  formOnly: { type: Boolean, default: false },
  // bare: no card and no title, for a table inside another page's tab.
  bare: { type: Boolean, default: false },
  // grid: show the rows in a DataGrid; gridKey names its kept layout.
  grid: { type: Boolean, default: true },
  // actionsWidth: the grid's first column's width with `row-actions` (px).
  actionsWidth: { type: Number, default: 76 },
  gridKey: { type: String, default: '' },
})
const emit = defineEmits(['changed'])

const toast = useToast()
const slots = useSlots()
// A password field is a write-only secret: new_<leaf> (or <leaf>) is
// written, has_<leaf> says one is stored, clear_<leaf> removes it; a field
// may say otherwise with isSet(form).
const secretKey = (f, prefix) => `${prefix}_${f.key.replace(/(^|_)new_/, '$1')}`
const secretSet = (f, form) => (f.isSet ? !!f.isSet(form) : !!form[secretKey(f, 'has')])

const router = useRouter()
const { confirmDelete } = useConfirm()
const noun = computed(
  () =>
    (typeof props.noun === 'function' ? props.noun(form) : props.noun) ||
    props.title.replace(/s$/, '').toLowerCase(),
)
const describe = (row) =>
  props.itemName ? props.itemName(row, rows.value) : `${noun.value} ${row.name ?? `#${row.id}`}`
const formTitle = computed(() => {
  const t = (readOnly.value ? '' : editing.value ? 'Edit ' : 'New ') + noun.value
  return t.charAt(0).toUpperCase() + t.slice(1)
})
// A viewer sees the table and the form, read-only.
const auth = useAuthStore()
// Rows of an instance take its admin; shared ones (templates, services,
// tasks, links, instances) a global admin.
const viewing = ref(false)
const readOnly = computed(
  () => viewing.value || auth.replica || (props.shared ? !auth.isAdmin : !auth.canEdit),
)
const rows = ref([])
const shown = (list) => (props.rowFilter ? list.filter(props.rowFilter) : list)
const loading = ref(true)
const open = ref(false)
const saving = ref(false)
const editing = ref(null)
const form = reactive({})
// Index in rows where the row being created goes (with `reorder`); null
// appends it.
const insertAt = ref(null)
const NONE = 0
// The info popover opens on hover, and on a click for touch screens.
const infoOpen = ref(false)
const guard = useFormGuard(form, open)

// While searching, rows can't be dragged: the table's indices are then not
// those of rows.
const { search, filtered: shownRows } = useSearch(rows, (row) =>
  valuesText(
    props.columns.map((c) => display(c, row)),
    props.searchText?.(row),
  ),
)

const tableColumns = computed(() => [
  ...(props.reorder && !readOnly.value && !search.value.trim()
    ? [{ id: 'drag', header: '', meta: { class: { td: 'w-7 px-1' } } }]
    : []),
  { id: 'actions', header: '' },
  ...props.columns.map((c) => ({ accessorKey: c.key, header: c.label })),
])

// gridColumns turns the columns into DataGrid (AG Grid) column definitions.
const gridColumns = computed(() =>
  props.columns.map((c) => {
    const f =
      c.inline !== false && props.fields.find((x) => x.key === c.key && inlineTypes.has(x.type))
    const def = {
      colId: c.key,
      headerName: c.label,
      cellRenderer: gridCell(c),
      // The grid's tooltip, not the browser's title: a cell with buttons
      // and popovers in it (an interface's DHCP lease) loses that one.
      tooltipValueGetter: (p) => String(display(c, p.data)) || undefined,
    }
    if (!f) return { ...def, valueGetter: (p) => display(c, p.data) }
    Object.assign(def, {
      field: c.key,
      editable: (p) =>
        !viewOnly(p.data) && (f.show ? f.show(p.data) : true) && !f.disabled?.(p.data),
      valueFormatter: (p) => display(c, p.data),
      getQuickFilterText: (p) => display(c, p.data),
    })
    if (f.type === 'number')
      Object.assign(def, { cellDataType: 'number', cellEditor: 'agNumberCellEditor' })
    else if (f.type === 'switch')
      Object.assign(def, {
        cellDataType: 'boolean',
        cellEditor: 'agCheckboxCellEditor',
      })
    else if (f.type === 'select') {
      const items = itemsOf(f).map((it) => (typeof it === 'object' ? it : { label: it, value: it }))
      Object.assign(def, {
        cellEditor: 'agSelectCellEditor',
        cellEditorParams: {
          values: items.map((it) => it.value),
          formatValue: (v) => items.find((it) => it.value === v)?.label ?? v,
        },
      })
    } else if (f.type === 'textarea')
      Object.assign(def, {
        cellDataType: 'text',
        cellEditor: 'agLargeTextCellEditor',
        cellEditorPopup: true,
      })
    else
      Object.assign(def, {
        cellDataType: 'text',
        cellEditor: 'agTextCellEditor',
        valueParser: f.type === 'mac' ? (p) => formatMac(p.newValue) : undefined,
      })
    // Ours, not AG Grid's for the data type (a switch's checkbox).
    def.cellRenderer = gridCell(c)
    return def
  }),
)

const inlineTypes = new Set([undefined, 'text', 'number', 'select', 'switch', 'mac', 'textarea'])

// gridCell renders a column's cells in the grid: its cell-<key> slot or its
// text, on one line clipped with an ellipsis (all of the text is the
// column's tooltipValueGetter).
const gridCells = {}
function gridCell(col) {
  gridCells[col.key] ??= defineComponent({
    props: { params: Object },
    setup: (p) => () => {
      const row = p.params.data
      const slot = slots[`cell-${col.key}`]
      return h(
        'span',
        { class: ['dg-clip', col.class] },
        slot ? slot({ row }) : String(display(col, row)),
      )
    },
  })
  return gridCells[col.key]
}

// searchColumn is a hidden column the grid's search finds searchText in.
const gridAllColumns = computed(() =>
  props.searchText
    ? [
        ...gridColumns.value,
        {
          colId: '_search',
          hide: true,
          lockVisible: true,
          valueGetter: (p) => props.searchText(p.data) ?? '',
        },
      ]
    : gridColumns.value,
)

function openGridRow(row) {
  if (props.editRow?.(row)) return
  const to = props.editTo?.(row)
  if (to) router.push(to)
  else openRow(row)
}

async function onGridReorder(order) {
  rows.value = order
  try {
    await reorderTo(order.map((r) => r.id))
    emit('changed')
  } catch (err) {
    toast.add({ title: errMsg(err, 'Reorder failed'), color: 'error' })
    await load()
  }
}

async function onCellEdit({ row, revert }) {
  if (!(await saveRow({ ...row }))) revert()
}

function display(col, row) {
  if (col.format) return col.format(row, rows.value)
  const v = row[col.key]
  if (Array.isArray(v)) return v.join(', ')
  if (typeof v === 'boolean') return v ? 'yes' : ''
  return v ?? ''
}

function itemsOf(f) {
  const list = typeof f.items === 'function' ? f.items(form) : (f.items ?? [])
  return f.nullable ? [{ label: '—', value: NONE }, ...list] : list
}

// selectedItem returns the select item the form holds, to show its
// description next to the chosen name.
function selectedItem(f) {
  return itemsOf(f).find((it) => typeof it === 'object' && it.value === form[f.key])
}

// multiItems returns a multiselect's items as objects, plus values the form
// holds but items lack, so they stay visible.
function multiItems(f) {
  const list = itemsOf(f).map((it) => (typeof it === 'object' ? it : { label: it, value: it }))
  const known = new Set(list.map((it) => it.value))
  return [...list, ...form[f.key].filter((v) => !known.has(v)).map((v) => ({ label: v, value: v }))]
}

function visible(f) {
  return f.show ? f.show(form) : true
}

async function load() {
  if (props.formOnly) return
  loading.value = true
  try {
    rows.value = shown(await props.api.list(props.params))
  } catch (err) {
    toast.add({ title: errMsg(err, `Failed to load ${props.title}`), color: 'error' })
  } finally {
    loading.value = false
  }
}

function fill(src) {
  for (const k of Object.keys(form)) delete form[k]
  Object.assign(form, JSON.parse(JSON.stringify(src)))
  for (const f of props.fields) {
    if (f.nullable && (form[f.key] == null || (f.text && form[f.key] === ''))) form[f.key] = NONE
    if (
      ['tags', 'addrs', 'multiselect', 'transfer'].includes(f.type) &&
      !Array.isArray(form[f.key])
    )
      form[f.key] = []
    if (f.type === 'addr' && form[f.key] == null) form[f.key] = ''
    if (f.type === 'mac') form[f.key] = formatMac(form[f.key])
    if (f.zeroEmpty && !form[f.key]) form[f.key] = ''
  }
}

// openCreate opens the form for a new row; `extra` overrides the defaults
// and `at` is the index in rows to insert it at.
function openCreate(extra = {}, at = null) {
  viewing.value = false
  editing.value = null
  insertAt.value = at
  const d = typeof props.defaults === 'function' ? props.defaults() : props.defaults
  fill({ ...d, ...extra, ...props.params })
  open.value = true
}

function openEdit(row) {
  viewing.value = false
  editing.value = row
  fill(row)
  open.value = true
}

function openView(row) {
  openEdit(row)
  viewing.value = true
}

const viewOnly = (row) => readOnly.value || !!props.rowReadOnly?.(row)
const openRow = (row) => (props.rowReadOnly?.(row) ? openView(row) : openEdit(row))

async function save() {
  saving.value = true
  const body = { ...form }
  for (const f of props.fields) {
    if (f.type === 'heading') delete body[f.key]
    if (f.nullable && body[f.key] === NONE) body[f.key] = f.text ? '' : null
    if (f.zeroEmpty && (body[f.key] === '' || body[f.key] == null)) body[f.key] = 0
    if (f.type === 'number' && body[f.key] !== null && body[f.key] !== '')
      body[f.key] = Number(body[f.key] ?? 0)
  }
  try {
    if (editing.value) await props.api.update(editing.value.id, body)
    else {
      const created = await props.api.create(body)
      if (insertAt.value != null) await placeAt(created, insertAt.value)
    }
    open.value = false
    await load()
    emit('changed')
  } catch (err) {
    toast.add({ title: errMsg(err, 'Save failed'), color: 'error' })
  } finally {
    saving.value = false
  }
}

// remove deletes a row after asking; it resolves to true if it did.
async function remove(row) {
  if (!(await confirmDelete(describe(row)))) return false
  try {
    await props.api.remove(row.id)
    await load()
    emit('changed')
    return true
  } catch (err) {
    toast.add({ title: errMsg(err, 'Delete failed'), color: 'error' })
    return false
  }
}

async function removeEditing() {
  if (await remove(editing.value)) open.value = false
}

// Saves one row edited in place (a custom table); reloads on failure.
async function saveRow(row) {
  const body = { ...row }
  for (const f of props.fields)
    if (f.nullable && body[f.key] === NONE) body[f.key] = f.text ? '' : null
  try {
    const saved = await props.api.update(row.id, body)
    const cur = rows.value.find((r) => r.id === row.id)
    if (cur && saved) Object.assign(cur, saved)
    emit('changed')
    return true
  } catch (err) {
    toast.add({ title: errMsg(err, 'Save failed'), color: 'error' })
    await load()
    return false
  }
}

async function moveTo(from, to) {
  const list = [...rows.value]
  const [item] = list.splice(from, 1)
  list.splice(to, 0, item)
  rows.value = list
  try {
    await reorderTo(list.map((r) => r.id))
    emit('changed')
  } catch (err) {
    toast.add({ title: errMsg(err, 'Reorder failed'), color: 'error' })
    await load()
  }
}

// placeAt moves a just created row to index `at` of rows.
async function placeAt(created, at) {
  const ids = rows.value.map((r) => r.id)
  ids.splice(at, 0, created.id)
  await reorderTo(ids)
}

// reorderTo saves rows' order, by the api's reorder (moves in the tree).
const reorderTo = (ids) => props.api.reorder(ids)

// createAt creates a row without the form and inserts it at index `at` of
// rows; it resolves to the created row (null on failure) once the table
// shows it.
async function createAt(body, at) {
  try {
    const created = await props.api.create({ ...body, ...props.params })
    await placeAt(created, at)
    rows.value = shown(await props.api.list(props.params))
    emit('changed')
    await nextTick()
    return created
  } catch (err) {
    toast.add({ title: errMsg(err, 'Save failed'), color: 'error' })
    await load()
    return null
  }
}

const tableWrap = ref(null)
const { onPointerDown } = useRowDrag({
  wrap: tableWrap,
  label: (i) => props.itemName(rows.value[i], rows.value),
  onMove: moveTo,
})

watch(() => JSON.stringify(props.params), load)
const ports = usePortMenu()
const portMenu = ports.menu
const objects = useObjectStore()

onMounted(() => {
  load()
  if (props.fields.some((f) => f.type === 'ports')) objects.load().catch(() => {})
})
defineExpose({ reload: load, openEdit, openView, openCreate })
</script>

<template>
  <div v-if="!formOnly" :class="{ card: !bare }">
    <div
      class="flex flex-wrap items-start justify-between gap-3"
      :class="bare ? 'mb-2 items-end pt-2' : 'mb-4'"
    >
      <div>
        <div v-if="!bare" class="flex items-center gap-1.5">
          <div class="text-lg font-semibold">{{ title }}</div>
          <UPopover
            v-if="info"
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
              <p class="max-w-md p-3 text-sm text-muted">{{ info }}</p>
            </template>
          </UPopover>
        </div>
        <p v-if="description" class="max-w-3xl text-sm text-muted">{{ description }}</p>
      </div>
      <div class="flex items-center gap-2">
        <slot name="toolbar" />
        <UButton
          v-if="newLabel && !readOnly"
          icon="i-lucide-plus"
          :label="newLabel"
          :disabled="!!blockedReason"
          :title="blockedReason || undefined"
          @click="openCreate()"
        />
        <slot name="toolbar-end" />
      </div>
    </div>
    <UAlert
      v-if="blockedReason"
      color="neutral"
      variant="subtle"
      :title="blockedReason"
      class="mb-3"
    />

    <div v-if="loading" class="flex justify-center p-6">
      <UIcon name="i-lucide-loader-2" class="size-7 animate-spin" />
    </div>
    <slot
      v-else-if="$slots.table"
      name="table"
      :rows="rows"
      :open-create="openCreate"
      :open-edit="openEdit"
      :open-view="openView"
      :remove="remove"
      :move-to="moveTo"
      :save-row="saveRow"
      :create-at="createAt"
    />
    <DataGrid
      v-else-if="grid"
      :rows="rows"
      :columns="gridAllColumns"
      edit
      :reorder="!!reorder && !readOnly"
      :actions-width="$slots['row-actions'] ? actionsWidth : 0"
      :view-only="viewOnly"
      :state-key="gridKey || title"
      :empty-text="'Nothing here yet.'"
      @edit="openGridRow"
      @cell-edit="onCellEdit"
      @reorder="onGridReorder"
    >
      <template v-if="$slots['row-actions']" #row-actions="{ row }">
        <slot name="row-actions" :row="row" />
      </template>
    </DataGrid>
    <div v-else ref="tableWrap">
      <div class="mb-2">
        <SearchInput v-model="search" />
      </div>
      <UTable :data="shownRows" :columns="tableColumns" class="text-sm">
        <template #drag-cell="{ row }">
          <span
            class="inline-flex cursor-grab touch-none items-center text-muted select-none active:cursor-grabbing"
            title="Drag to reorder"
            @pointerdown="onPointerDown(row.index, $event)"
          >
            <UIcon name="i-lucide-grip-vertical" class="pointer-events-none size-3.5" />
          </span>
        </template>
        <template v-for="col in columns" :key="col.key" #[`${col.key}-cell`]="{ row }">
          <slot :name="`cell-${col.key}`" :row="row.original">
            <span :class="col.class">{{ display(col, row.original) }}</span>
          </slot>
        </template>
        <template #actions-cell="{ row }">
          <div class="flex gap-1">
            <UButton
              size="sm"
              variant="outline"
              :icon="viewOnly(row.original) ? 'i-lucide-eye' : 'i-lucide-pencil'"
              :aria-label="viewOnly(row.original) ? 'View' : 'Edit'"
              :title="viewOnly(row.original) ? 'View' : 'Edit'"
              :to="editTo?.(row.original)"
              @click="editRow?.(row.original) || editTo?.(row.original) || openRow(row.original)"
            />
            <slot name="row-actions" :row="row.original" />
          </div>
        </template>
        <template #empty>
          <div class="py-6 text-center text-muted">
            {{ rows.length ? 'Nothing matches the search.' : 'Nothing here yet.' }}
          </div>
        </template>
      </UTable>
    </div>
  </div>

  <UModal
    :open="open"
    :title="formTitle"
    :ui="wide ? widerModal : wideModal"
    :dismissible="false"
    @update:open="guard.onUpdateOpen"
  >
    <template #body>
      <form id="crud-form" class="space-y-3" @submit.prevent="save">
        <fieldset :disabled="readOnly" class="space-y-3">
          <template v-for="(f, i) in fields" :key="`${f.key}-${i}`">
            <div
              v-if="f.type === 'heading' && visible(f)"
              class="border-b border-default pt-2 pb-1 text-sm font-semibold"
            >
              {{ f.label }}
            </div>
            <UFormField
              v-else-if="visible(f)"
              :label="f.label"
              :hint="f.hintRight"
              :help="f.hint"
              :required="f.required"
              :ui="inlineField"
            >
              <slot v-if="f.type === 'custom'" :name="`field-${f.key}`" :form="form" />
              <USwitch
                v-else-if="f.type === 'switch'"
                v-model="form[f.key]"
                :disabled="f.disabled?.(form)"
              />
              <USelect
                v-else-if="f.type === 'select'"
                v-model="form[f.key]"
                :items="itemsOf(f)"
                class="w-full"
                :disabled="f.disabled?.(form)"
              >
                <template v-if="selectedItem(f)" #default>
                  <span class="truncate">
                    {{ selectedItem(f).label }}
                    <span v-if="selectedItem(f).description" class="text-muted">
                      — {{ selectedItem(f).description }}
                    </span>
                  </span>
                </template>
              </USelect>
              <USelectMenu
                v-else-if="f.type === 'multiselect'"
                v-model="form[f.key]"
                multiple
                :items="multiItems(f)"
                value-key="value"
                :filter-fields="['label', 'description']"
                class="w-full"
                :placeholder="f.placeholder"
                :disabled="f.disabled?.(form)"
              />
              <TransferList
                v-else-if="f.type === 'transfer'"
                v-model="form[f.key]"
                :items="itemsOf(f)"
                :disabled="!!f.disabled?.(form)"
              />
              <TagsInput
                v-else-if="f.type === 'tags'"
                v-model="form[f.key]"
                :placeholder="f.placeholder"
                :disabled="!!f.disabled?.(form)"
              />
              <AddrInput
                v-else-if="f.type === 'addrs' || f.type === 'addr'"
                v-model="form[f.key]"
                :multiple="f.type === 'addrs'"
                :lists="!!f.lists"
                :placeholder="f.placeholder"
                :disabled="f.disabled?.(form)"
              />
              <div v-else-if="f.type === 'ports'" class="relative">
                <UInput
                  v-model="form[f.key]"
                  class="w-full"
                  :ui="{ base: 'font-mono' }"
                  autocomplete="off"
                  :placeholder="f.placeholder"
                  :disabled="f.disabled?.(form)"
                  @click="ports.open"
                  @input="ports.open"
                  @blur="ports.close"
                  @keydown="ports.onKeydown"
                />
                <PortMenu :menu="portMenu" @pick="ports.pick" />
              </div>
              <SecretInput
                v-else-if="f.type === 'password'"
                v-model="form[f.key]"
                class="w-full"
                :set="secretSet(f, form)"
                :cleared="!!form[secretKey(f, 'clear')]"
                :placeholder="f.placeholder"
                :required="f.required"
                :disabled="f.disabled?.(form)"
              />
              <UTextarea
                v-else-if="f.type === 'textarea'"
                v-model="form[f.key]"
                class="w-full"
                :rows="3"
              />
              <UInput
                v-else
                v-model="form[f.key]"
                :type="f.type === 'number' ? 'number' : 'text'"
                class="w-full"
                :placeholder="f.placeholder"
                :required="f.required"
                :disabled="f.disabled?.(form)"
                @blur="f.type === 'mac' && (form[f.key] = formatMac(form[f.key]))"
              />
            </UFormField>
          </template>
          <slot name="form-extra" :form="form" :editing="editing" />
        </fieldset>
      </form>
    </template>
    <template #footer>
      <div class="flex w-full gap-2">
        <UButton
          v-if="editing && !readOnly"
          color="error"
          variant="ghost"
          icon="i-lucide-trash"
          label="Delete"
          @click="removeEditing"
        />
        <UButton class="ms-auto" color="neutral" variant="ghost" @click="guard.close">{{
          readOnly ? 'Close' : 'Cancel'
        }}</UButton>
        <UButton v-if="!readOnly" type="submit" form="crud-form" :loading="saving">Save</UButton>
      </div>
    </template>
  </UModal>
</template>
