<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// GridValueFilter: DataGrid's filter popup for a column, opened by the funnel
// in its header. Resize to contents; a text match (Contains, Does not contain,
// Regex; values separated by commas match any of them); and the column's
// values with their counts, a click on one keeping only the rows with it
// (several may be picked). Matches the cell's shown text.
//
// The model: { mode: 'contains' | 'not' | 'regex', text, values: [] }.
//
// A grid that filters its rows itself (RulesGrid) gives the column's
// colDef.filterParams.values(): the texts to list, one per row.
import { computed, ref, watch } from 'vue'

const props = defineProps({ params: { type: Object, required: true } })

const modes = [
  { value: 'contains', label: 'Contains' },
  { value: 'not', label: 'Does not contain' },
  { value: 'regex', label: 'Regex' },
]

const mode = ref(props.params.model?.mode ?? 'contains')
const text = ref(props.params.model?.text ?? '')
const picked = ref(new Set(props.params.model?.values ?? []))

watch(
  () => props.params.model,
  (m) => {
    mode.value = m?.mode ?? 'contains'
    text.value = m?.text ?? ''
    picked.value = new Set(m?.values ?? [])
  },
)

const badRegex = computed(() => {
  if (mode.value !== 'regex' || !text.value) return false
  try {
    new RegExp(text.value, 'i')
    return false
  } catch {
    return true
  }
})

function update() {
  if (badRegex.value) return
  const values = [...picked.value]
  props.params.onModelChange(
    text.value || values.length ? { mode: mode.value, text: text.value, values } : null,
  )
}

function setMode(m) {
  mode.value = m
  update()
}

function toggle(v) {
  const s = new Set(picked.value)
  if (s.has(v)) s.delete(v)
  else s.add(v)
  picked.value = s
  update()
}

function clear() {
  text.value = ''
  picked.value = new Set()
  update()
}

// The column's values over the rows the other filters (and the search)
// leave, with their counts, most common first. Recomputed when opened.
const values = ref([])
function countValues() {
  const { api, column } = props.params
  const counts = new Map()
  const add = (v) => counts.set(v, (counts.get(v) ?? 0) + 1)
  const given = column.getColDef().filterParams?.values
  if (given) given().forEach(add)
  else
    api.forEachNodeAfterFilter((node) => {
      if (node.data) add(shownText(api, column, node))
    })
  // The picked ones stay listed even when other filters hide them.
  for (const v of picked.value) if (!counts.has(v)) counts.set(v, 0)
  values.value = [...counts]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0], undefined, { numeric: true }))
    .slice(0, 500)
}

const input = ref(null)
defineExpose({
  afterGuiAttached() {
    countValues()
    input.value?.focus()
  },
})

function resize() {
  props.params.api.autoSizeColumns([props.params.column.getColId()])
}
</script>

<script>
// shownText is a cell's text as the grid shows it.
export function shownText(api, column, node) {
  const v = api.getCellValue({ rowNode: node, colKey: column, useFormatter: true })
  return v == null ? '' : String(v)
}

// doesFilterPass applies a GridValueFilter model to a row.
export function doesFilterPass({ model, node, handlerParams }) {
  return matchesFilter(model, shownText(handlerParams.api, handlerParams.column, node))
}

// matchesFilter tells whether a cell's text s passes a GridValueFilter model.
export function matchesFilter(model, s) {
  if (!model) return true
  if (model.values?.length && !model.values.includes(s)) return false
  if (!model.text) return true
  if (model.mode === 'regex') {
    try {
      return new RegExp(model.text, 'i').test(s)
    } catch {
      return true
    }
  }
  const low = s.toLowerCase()
  const terms = model.text
    .split(',')
    .map((t) => t.trim().toLowerCase())
    .filter(Boolean)
  const any = terms.some((t) => low.includes(t))
  return model.mode === 'not' ? !any : any
}
</script>

<template>
  <div class="dg-filter">
    <button type="button" class="dg-filter-item" @click="resize">
      <UIcon name="i-lucide-move-horizontal" class="size-4" />
      Resize to contents
    </button>
    <div class="dg-filter-title">Filter</div>
    <div class="flex gap-px p-2 pb-1">
      <button
        v-for="m in modes"
        :key="m.value"
        type="button"
        class="dg-filter-mode"
        :class="{ 'dg-filter-mode-on': mode === m.value }"
        @click="setMode(m.value)"
      >
        {{ m.label }}
      </button>
    </div>
    <div class="flex items-center gap-1 px-2 pb-2">
      <input
        ref="input"
        v-model="text"
        class="dg-filter-input"
        :class="{ 'dg-filter-bad': badRegex }"
        :placeholder="mode === 'regex' ? 'regular expression' : 'value1, value2, ...'"
        @input="update"
      />
      <button
        v-if="text || picked.size"
        type="button"
        class="dg-filter-clear"
        title="Clear the filter"
        aria-label="Clear the filter"
        @click="clear"
      >
        <UIcon name="i-lucide-x" class="size-4" />
      </button>
    </div>
    <div class="dg-filter-values">
      <button
        v-for="[v, n] in values"
        :key="v"
        type="button"
        class="dg-filter-value"
        :class="{ 'dg-filter-value-on': picked.has(v) }"
        @click="toggle(v)"
      >
        <UIcon
          name="i-lucide-check"
          class="size-3.5 shrink-0"
          :class="{ invisible: !picked.has(v) }"
        />
        <span class="min-w-0 flex-1 truncate text-left" :title="v">{{ v || '(empty)' }}</span>
        <span class="dg-filter-count">{{ n }}</span>
      </button>
      <div v-if="!values.length" class="px-3 py-2 text-(--ui-text-muted)">No values</div>
    </div>
  </div>
</template>

<style>
.dg-filter {
  width: 18rem;
  font-size: 13px;
  color: var(--ui-text);
}
.dg-filter-item {
  display: flex;
  width: 100%;
  align-items: center;
  gap: 0.5rem;
  padding: 0.4rem 0.75rem;
}
.dg-filter-item:hover,
.dg-filter-value:hover {
  background: color-mix(in oklab, var(--ui-primary) 8%, transparent);
}
.dg-filter-title {
  padding: 0.3rem 0.75rem;
  text-align: center;
  font-weight: 600;
  background: var(--ui-bg-accented);
}
.dg-filter-mode {
  flex: 1;
  padding: 0.25rem 0.4rem;
  border: 1px solid var(--ui-border-accented);
  white-space: nowrap;
}
.dg-filter-mode-on {
  background: var(--ui-primary);
  border-color: var(--ui-primary);
  color: var(--ui-bg);
}
.dg-filter-input {
  flex: 1;
  min-width: 0;
  padding: 0.25rem 0.5rem;
  border: 1px solid var(--ui-border-accented);
  border-radius: var(--ui-radius);
  background: var(--ui-bg);
}
.dg-filter-bad {
  border-color: var(--ui-error);
}
.dg-filter-values {
  max-height: 20rem;
  overflow-y: auto;
  border-top: 1px solid var(--ui-border);
}
.dg-filter-value {
  display: flex;
  width: 100%;
  align-items: center;
  gap: 0.5rem;
  padding: 0.3rem 0.75rem;
}
.dg-filter-value-on {
  color: var(--ui-primary);
}
.dg-filter-count {
  min-width: 1.5rem;
  padding: 0 0.4rem;
  border-radius: 999px;
  font-size: 11px;
  text-align: center;
  background: var(--ui-bg-accented);
  color: var(--ui-text-muted);
}
</style>
