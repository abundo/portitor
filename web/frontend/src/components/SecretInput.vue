<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// A write-only secret (password, key, token): the server never sends it
// back, only whether one is stored (`set`). The field stays empty, so a
// badge at its end says what a save does: Stored (kept), Not set, Replaces
// the stored one, New, or Removed (`cleared`, the form's Remove switch).
import { computed } from 'vue'

const model = defineModel({ type: String, default: '' })
const props = defineProps({
  set: { type: Boolean, default: false },
  cleared: { type: Boolean, default: false },
  placeholder: { type: String, default: '' },
  disabled: { type: Boolean, default: false },
  required: { type: Boolean, default: false },
})

const state = computed(() => {
  if (model.value) return props.set ? ['Replaces stored', 'info'] : ['New', 'info']
  if (props.set && props.cleared) return ['Removed on save', 'warning']
  if (props.set) return ['Stored', 'success']
  return ['Not set', 'neutral']
})
const shownPlaceholder = computed(() =>
  props.set && !props.cleared ? '•••••••• stored, hidden; type to replace' : props.placeholder,
)
</script>

<template>
  <UInput
    v-model="model"
    type="password"
    autocomplete="new-password"
    :placeholder="shownPlaceholder"
    :disabled="disabled"
    :required="required && !set"
    :ui="{ trailing: 'pe-1' }"
  >
    <template #trailing>
      <UBadge :color="state[1]" variant="subtle" size="sm">{{ state[0] }}</UBadge>
    </template>
  </UInput>
</template>
