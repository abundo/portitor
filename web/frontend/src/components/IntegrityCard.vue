<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<!-- The agents' integrity checks: the files a firewall's agent wrote that
     something else changed since, the packages' and Portitor's files and
     the installed packages (Settings → File integrity). Shown only when
     there is something to tell; a finding's dialog shows the diff and
     writes the files back (the firewall's reapply action), or accepts the
     change (acknowledge). -->
<script setup>
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useToast } from '@nuxt/ui/composables'
import SearchInput from '@/components/SearchInput.vue'
import { api } from '@/api'
import { config, path } from '@/api/config'
import { errMsg } from '@/api/http'
import { useAuthStore } from '@/stores/auth'
import { useConfirm } from '@/composables/useConfirm'
import { useSearch } from '@/utils/search'
import { when } from '@/utils/time'

const auth = useAuthStore()
const toast = useToast()
const { ask } = useConfirm()
const firewalls = ref([])
let timer = null

async function load() {
  clearTimeout(timer)
  try {
    firewalls.value = (await api.agentIntegrity()).firewalls ?? []
  } catch {
    // An agent away: the status shows that already.
  }
  timer = setTimeout(load, 60000)
}
onMounted(load)
onUnmounted(() => clearTimeout(timer))

const findings = computed(() =>
  firewalls.value.flatMap((f) => (f.findings ?? []).map((x) => ({ ...x, firewall: f.firewall }))),
)
const off = computed(() => firewalls.value.filter((f) => f.enabled === false && !f.error))
const pkgErrors = computed(() => firewalls.value.filter((f) => f.package_error))
const { search, filtered } = useSearch(findings, (r) =>
  [r.firewall, r.path, classLabel[r.class] ?? r.class, r.kind].join(' '),
)

const classLabel = {
  rendered: 'Written by the agent',
  packaged: 'Debian package',
  portitor: 'Portitor',
  packages: 'Installed packages',
  unowned: 'No package',
}
const comment = ref('')
async function acknowledge(f) {
  busy.value = true
  try {
    const r = await config.action(path('system', ['firewall', f.firewall]), 'acknowledge', {
      path: f.path,
      comment: comment.value,
    })
    toast.add({
      title: `Change to ${f.path} accepted`,
      description: r?.findings
        ? `${r.findings} ${r.findings === 1 ? 'finding' : 'findings'} left on ${f.firewall}`
        : undefined,
      color: 'success',
    })
    open.value = null
    load()
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  } finally {
    busy.value = false
  }
}
function show(f) {
  comment.value = ''
  open.value = f
}

const open = ref(null)
const busy = ref(false)
async function reapply(fw) {
  if (
    !(await ask({
      title: 'Write the files back',
      message: `Apply the running configuration of ${fw} again, writing every file its agent renders back as it should be?`,
      detail: 'The changes made to them are lost. Services whose files change are reloaded.',
    }))
  )
    return
  busy.value = true
  try {
    const r = await config.action(path('system', ['firewall', fw]), 'reapply')
    toast.add({
      title: `Files of ${fw} written back`,
      description: r?.findings
        ? `${r.findings} ${r.findings === 1 ? 'finding' : 'findings'} left`
        : undefined,
      color: 'success',
    })
    open.value = null
    load()
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div v-if="findings.length || off.length || pkgErrors.length" class="card text-sm">
    <div class="mb-2 flex items-center gap-2">
      <span class="font-semibold">File integrity</span>
      <UBadge
        v-if="findings.length"
        color="warning"
        variant="subtle"
        :label="`${findings.length} changed`"
      />
      <UButton class="ms-auto" size="sm" variant="outline" label="Settings" to="/settings" />
    </div>
    <p v-if="off.length" class="mb-2 text-muted">
      The check is off on {{ off.map((f) => f.firewall).join(', ') }}.
    </p>
    <p v-for="f in pkgErrors" :key="f.firewall" class="mb-2 text-muted">
      The package check failed on {{ f.firewall }}: {{ f.package_error }}
    </p>
    <template v-if="findings.length">
      <p class="mb-2 text-muted">
        Changes made since by something else than the firewall's agent or an update.
      </p>
      <SearchInput v-model="search" class="mb-2" />
      <table class="w-full">
        <thead>
          <tr class="border-b border-default text-left text-xs text-muted">
            <th class="w-8 py-1"></th>
            <th class="pr-4 font-medium">Firewall</th>
            <th class="pr-4 font-medium">File</th>
            <th class="pr-4 font-medium">Compared with</th>
            <th class="pr-4 font-medium">Change</th>
            <th class="pr-4 font-medium">Since</th>
          </tr>
        </thead>
        <tbody>
          <tr
            v-for="f in filtered"
            :key="f.firewall + f.path"
            class="border-b border-default last:border-0"
          >
            <td class="py-1 pr-2">
              <UButton icon="i-lucide-eye" variant="outline" size="sm" @click="show(f)" />
            </td>
            <td class="py-1 pr-4">{{ f.firewall }}</td>
            <td class="py-1 pr-4 font-mono">{{ f.path }}</td>
            <td class="py-1 pr-4">{{ classLabel[f.class] ?? f.class }}</td>
            <td class="py-1 pr-4">{{ f.kind }}</td>
            <td class="py-1 pr-4 whitespace-nowrap">{{ when(f.first_seen) }}</td>
          </tr>
          <tr v-if="!filtered.length">
            <td colspan="6" class="py-2 text-muted">Nothing matches.</td>
          </tr>
        </tbody>
      </table>
    </template>

    <UModal
      :open="!!open"
      :title="open ? `${open.path} (${open.firewall})` : ''"
      :ui="{ content: 'sm:max-w-5xl' }"
      :dismissible="false"
      @update:open="(v) => !v && (open = null)"
    >
      <template #body>
        <div v-if="open" class="space-y-3 text-sm">
          <p>
            <span class="font-semibold">{{ open.kind }}</span>
            <span class="text-muted"> since {{ when(open.first_seen) }}</span>
          </p>
          <pre
            v-if="open.detail"
            class="max-h-[60vh] overflow-auto rounded border border-default p-2 font-mono text-xs"
            >{{ open.detail }}</pre
          >
          <p v-if="open.class === 'rendered'" class="text-muted">
            Written back by applying the firewall's running configuration again, or by the next
            commit that changes this file.
          </p>
          <template v-else>
            <p class="text-muted">
              If the change is intended, accept it: it is then quiet until the file changes again
              ({{
                open.class === 'packaged'
                  ? 'kept with its checksum'
                  : 'what is there now becomes the baseline'
              }}).
            </p>
            <UFormField v-if="auth.isAdmin" label="Comment">
              <UInput v-model="comment" class="w-full" placeholder="Why the change is intended" />
            </UFormField>
          </template>
        </div>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton color="neutral" variant="outline" label="Close" @click="open = null" />
          <UButton
            v-if="auth.isAdmin && open && open.class !== 'rendered'"
            label="Accept the change"
            :loading="busy"
            @click="acknowledge(open)"
          />
          <UButton
            v-if="auth.isAdmin && open && open.class === 'rendered'"
            label="Write the files back"
            :loading="busy"
            @click="reapply(open.firewall)"
          />
        </div>
      </template>
    </UModal>
  </div>
</template>
