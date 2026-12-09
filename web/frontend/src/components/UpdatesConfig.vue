<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// The automatic updates' settings (Settings' maintenance-* leaves), the
// Configuration tab of Admin → Updates.
import InfoTip from '@/components/InfoTip.vue'
import { onMounted, reactive } from 'vue'
import { useToast } from '@nuxt/ui/composables'
import { api } from '@/api'
import { errMsg } from '@/api/http'
import { useAuthStore } from '@/stores/auth'
import { usePageForm } from '@/composables/useFormGuard'
import FormHeader from '@/components/FormHeader.vue'

const toast = useToast()
const auth = useAuthStore()

const settings = reactive({
  maintenance_schedule: '',
  maintenance_reboot: 'if-required',
  maintenance_releases: 'patch',
})
const rebootItems = [
  { label: 'When an update asks for it', value: 'if-required' },
  { label: 'Always', value: 'always' },
  { label: 'Never', value: 'never' },
]
const releaseItems = [
  { label: 'Bug fix releases (1.4.0 → 1.4.1)', value: 'patch' },
  { label: 'None', value: 'none' },
]
const form = usePageForm(settings)

async function load() {
  const s = await api.settings()
  for (const k of Object.keys(settings)) if (k in s) settings[k] = s[k]
  form.mark()
}
onMounted(load)

async function save() {
  try {
    const s = await api.saveSettings({
      ...settings,
      maintenance_schedule: settings.maintenance_schedule.trim().split(/\s+/).join(' '),
    })
    for (const k of Object.keys(settings)) if (k in s) settings[k] = s[k]
    form.mark()
    toast.add({ title: 'Automatic updates saved', color: 'success' })
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}
</script>

<template>
  <form id="updates-config" class="pt-2" @submit.prevent="save">
    <FormHeader title="Automatic updates">
      <UButton type="submit" form="updates-config" label="Save" :disabled="auth.replica" />
    </FormHeader>
    <div class="card">
      <p class="mb-4 text-sm text-muted">
        Scheduled Debian upgrades, Portitor bug fix releases and reboots.
        <InfoTip
          text="- In a cluster, one firewall at a time: the standby first, then the other after it hands over.
- Takes effect at the next commit.
- Start and follow runs on the Updates tab."
        />
      </p>
      <div class="space-y-3">
        <UFormField
          label="Schedule"
          help="When, as a cron schedule in the firewall's local time: 0 3 * * 0 is Sundays at 03:00. Empty: only when started on the Updates tab."
        >
          <UInput
            v-model="settings.maintenance_schedule"
            placeholder="0 3 * * 0"
            class="w-60 font-mono"
          />
        </UFormField>
        <UFormField label="Reboot">
          <USelect v-model="settings.maintenance_reboot" :items="rebootItems" class="w-72" />
        </UFormField>
        <UFormField
          label="Portitor releases"
          help="A bug fix release of the installed one only; a new minor or major release is installed by hand."
        >
          <USelect v-model="settings.maintenance_releases" :items="releaseItems" class="w-72" />
        </UFormField>
      </div>
    </div>
  </form>
</template>
