<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// GridColumnMenu: a grid's gear menu: best fit all columns, reset the table
// (`reset`), and which columns show, applied with Apply (Cancel leaves them).
// The grid's own columns (an id starting with _, or lockVisible) aren't listed.
import { computed, ref } from 'vue'
import UButton from '@nuxt/ui/components/Button.vue'
import UPopover from '@nuxt/ui/components/Popover.vue'

const props = defineProps({
  api: { type: Object, default: null },
  reset: { type: Function, required: true },
})

const menuOpen = ref(false)
const menuColumns = ref([])
function openMenu(open) {
  menuOpen.value = open
  if (!open || !props.api) return
  menuColumns.value = props.api
    .getColumns()
    .filter((c) => !c.getColId().startsWith('_') && !c.getColDef().lockVisible)
    .map((c) => ({
      id: c.getColId(),
      label: c.getColDef().headerName || c.getColDef().headerTooltip || c.getColId(),
      visible: c.isVisible(),
    }))
}
const noneVisible = computed(() => !menuColumns.value.some((c) => c.visible))
function applyColumns() {
  const show = menuColumns.value.filter((c) => c.visible).map((c) => c.id)
  const hide = menuColumns.value.filter((c) => !c.visible).map((c) => c.id)
  props.api.setColumnsVisible(show, true)
  props.api.setColumnsVisible(hide, false)
  menuOpen.value = false
}
function bestFit() {
  props.api?.autoSizeAllColumns()
  menuOpen.value = false
}
function resetFromMenu() {
  props.reset()
  menuOpen.value = false
}
</script>

<template>
  <UPopover :open="menuOpen" :content="{ side: 'bottom', align: 'start' }" @update:open="openMenu">
    <UButton
      size="sm"
      color="neutral"
      variant="ghost"
      icon="i-lucide-settings"
      title="Columns: show and hide, best fit, reset"
      aria-label="Column menu"
    />
    <template #content>
      <div class="dg-menu">
        <button type="button" class="dg-menu-item" @click="bestFit">
          <UIcon name="i-lucide-columns-3" class="size-4" />
          Best fit all columns
        </button>
        <button type="button" class="dg-menu-item" @click="resetFromMenu">
          <UIcon name="i-lucide-rotate-ccw" class="size-4" />
          Reset table
        </button>
        <div class="dg-menu-title">Select columns</div>
        <div class="dg-menu-columns">
          <button
            v-for="c in menuColumns"
            :key="c.id"
            type="button"
            class="dg-menu-item"
            @click="c.visible = !c.visible"
          >
            <UIcon
              name="i-lucide-check"
              class="size-4 text-(--ui-primary)"
              :class="{ invisible: !c.visible }"
            />
            {{ c.label }}
          </button>
        </div>
        <div class="flex gap-2 border-t border-(--ui-border) p-2">
          <UButton
            size="sm"
            class="flex-1 justify-center"
            :disabled="noneVisible"
            @click="applyColumns"
          >
            Apply
          </UButton>
          <UButton
            size="sm"
            color="neutral"
            variant="outline"
            class="flex-1 justify-center"
            @click="menuOpen = false"
          >
            Cancel
          </UButton>
        </div>
      </div>
    </template>
  </UPopover>
</template>
