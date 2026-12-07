<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// DataGrid: the data grid (AG Grid Community, MIT) for every table: columns
// resized and moved by dragging, sorted by a click on the header (shift-click
// adds a column to the sort), filtered per column by the funnel in its header
// (GridValueFilter: contains, does not contain, regex, or picked values),
// shown or hidden and fitted to their contents from the column menu (the
// gear), cells edited in place, rows and columns virtualized. A SearchInput
// above it filters by every column (AGENTS.md, GUI design rules). A column
// with `hide: true` starts hidden; the viewer shows it from the menu.
//
// columns are AG Grid column definitions (field, headerName, valueFormatter,
// editable, cellEditor, ...). With `edit`, an Edit button (an eye with
// `viewOnly(row)`) is the first column, pinned, and emits edit(row). An edit
// in place emits cell-edit({ row, field, value, oldValue, revert }); revert()
// puts the old value back when the save fails.
//
// The `row-actions` slot ({ row }) adds buttons after Edit (actionsWidth
// px wide in all). With `reorder`, rows are dragged by a grip in the first
// column (not while sorted or filtered) and reorder(rows) gives the new order.
//
// stateKey keeps each viewer's column widths, order, visibility, sort and filters in
// localStorage (a convenience: the grid works without it).
import { computed, defineComponent, h, ref, shallowRef, useSlots } from 'vue'
import { AgGridVue } from 'ag-grid-vue3'
import UButton from '@nuxt/ui/components/Button.vue'
import SearchInput from '@/components/SearchInput.vue'
import GridColumnMenu from '@/components/GridColumnMenu.vue'
import GridValueFilter, { doesFilterPass } from '@/components/GridValueFilter.vue'
import { gridTheme as theme, resetGridState, restoreGridState, saveGridState } from './grid.js'

const props = defineProps({
  rows: { type: Array, required: true },
  columns: { type: Array, required: true },
  edit: { type: Boolean, default: false },
  viewOnly: { type: Function, default: () => false },
  stateKey: { type: String, default: '' },
  rowId: { type: Function, default: (row) => String(row.id ?? row.name) },
  // Height of the grid; 'auto' grows with its rows (no inner scrolling,
  // fine up to a few hundred rows).
  height: { type: String, default: 'auto' },
  emptyText: { type: String, default: 'Nothing here yet.' },
  reorder: { type: Boolean, default: false },
  actionsWidth: { type: Number, default: 0 },
})
const emit = defineEmits(['edit', 'cell-edit', 'reorder'])
const slots = useSlots()

const search = ref('')
const api = shallowRef(null)

const EditCell = defineComponent({
  props: { params: Object },
  setup(p) {
    return () => {
      const ro = props.viewOnly(p.params.data)
      const btn = h(UButton, {
        size: 'xs',
        variant: 'outline',
        icon: ro ? 'i-lucide-eye' : 'i-lucide-pencil',
        title: ro ? 'View' : 'Edit',
        'aria-label': ro ? 'View' : 'Edit',
        onClick: () => emit('edit', p.params.data),
      })
      if (!slots['row-actions']) return btn
      return h('div', { class: 'flex items-center gap-1' }, [
        btn,
        slots['row-actions']({ row: p.params.data }),
      ])
    }
  },
})

const columnDefs = computed(() => [
  ...(props.edit || props.reorder
    ? [
        {
          colId: '_edit',
          headerName: '',
          width: (props.actionsWidth || (props.edit ? 44 : 0)) + (props.reorder ? 24 : 0),
          minWidth: 0,
          flex: 0,
          rowDrag: props.reorder,
          pinned: 'left',
          lockPosition: 'left',
          sortable: false,
          filter: false,
          resizable: false,
          suppressMovable: true,
          editable: false,
          suppressHeaderMenuButton: true,
          cellRenderer: props.edit ? EditCell : undefined,
          cellClass: 'dg-edit-cell',
        },
      ]
    : []),
  ...props.columns,
])

const defaultColDef = {
  sortable: true,
  resizable: true,
  filter: { component: GridValueFilter, doesFilterPass },
  floatingFilter: false,
  suppressHeaderMenuButton: true,
  suppressHeaderFilterButton: false,
  unSortIcon: true,
  minWidth: 70,
  flex: 1,
}

function saveState() {
  saveGridState(api.value, props.stateKey)
}

function onGridReady(e) {
  api.value = e.api
  restoreGridState(e.api, props.stateKey)
}

function onCellValueChanged(e) {
  if (e.oldValue === e.newValue) return
  emit('cell-edit', {
    row: e.data,
    field: e.colDef.field,
    value: e.newValue,
    oldValue: e.oldValue,
    revert: () => e.node.setDataValue(e.colDef.field, e.oldValue),
  })
}

function onRowDragEnd() {
  const order = []
  api.value.forEachNode((n) => order.push(n.data))
  emit('reorder', order)
}

function resetLayout() {
  resetGridState(api.value, props.stateKey)
}

defineExpose({ api, resetLayout })
</script>

<template>
  <div>
    <div class="mb-2 flex items-center gap-2">
      <SearchInput v-model="search" />
      <GridColumnMenu :api="api" :reset="resetLayout" />
    </div>
    <AgGridVue
      :class="{ 'dg-rows': rows.length }"
      :theme="theme"
      :row-data="rows"
      :column-defs="columnDefs"
      :default-col-def="defaultColDef"
      :get-row-id="(p) => rowId(p.data)"
      :quick-filter-text="search"
      :dom-layout="height === 'auto' ? 'autoHeight' : 'normal'"
      :style="height === 'auto' ? undefined : { height }"
      :single-click-edit="false"
      :stop-editing-when-cells-lose-focus="true"
      :enable-cell-text-selection="true"
      :tooltip-show-delay="400"
      :tooltip-interaction="true"
      :ensure-dom-order="true"
      :overlay-no-rows-template="`<span class='dg-empty'>${emptyText}</span>`"
      :animate-rows="false"
      :row-drag-managed="reorder"
      :include-hidden-columns-in-quick-filter="true"
      :enable-filter-handlers="true"
      @grid-ready="onGridReady"
      @row-drag-end="onRowDragEnd"
      @cell-value-changed="onCellValueChanged"
      @column-resized="(e) => e.finished && saveState()"
      @column-moved="(e) => e.finished && saveState()"
      @column-visible="saveState"
      @sort-changed="saveState"
      @filter-changed="saveState"
    />
  </div>
</template>
