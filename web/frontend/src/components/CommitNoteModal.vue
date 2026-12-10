<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// The commit's comment and reference (Settings' "Ask for a comment at
// commit"). ask() opens it and resolves to { comment, reference }, or null
// when the commit is cancelled.
import { reactive, ref } from 'vue'
import { useFormGuard } from '@/composables/useFormGuard'
import { inlineField, wideModal } from '@/utils/form'

const open = ref(false)
const form = reactive({ comment: '', reference: '' })
let resolve = null

function finish(value) {
  open.value = false
  resolve?.(value)
  resolve = null
}
const guard = useFormGuard(form, open, () => finish(null))

function ask() {
  resolve?.(null)
  Object.assign(form, { comment: '', reference: '' })
  open.value = true
  return new Promise((r) => (resolve = r))
}

const submit = () => finish({ comment: form.comment.trim(), reference: form.reference.trim() })

defineExpose({ ask })
</script>

<template>
  <UModal
    :open="open"
    title="Commit"
    :ui="wideModal"
    :dismissible="false"
    @update:open="guard.onUpdateOpen"
  >
    <template #body>
      <form id="commit-note-form" class="space-y-3" @submit.prevent="submit">
        <UFormField :ui="inlineField" label="Comment" help="What was done." required>
          <UInput v-model="form.comment" class="w-full" maxlength="500" autofocus required />
        </UFormField>
        <UFormField :ui="inlineField" label="Reference" help="A ticket id or other reference.">
          <UInput v-model="form.reference" class="w-full" maxlength="100" placeholder="INC-1234" />
        </UFormField>
      </form>
    </template>
    <template #footer>
      <div class="flex w-full justify-end gap-2">
        <UButton color="neutral" variant="ghost" @click="guard.close">Cancel</UButton>
        <UButton type="submit" form="commit-note-form" icon="i-lucide-rocket">Commit</UButton>
      </div>
    </template>
  </UModal>
</template>
