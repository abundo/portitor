<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<!-- The intrusion detection system (Suricata): whether it runs, the
     networks it protects and, on the host, the firewall's ruleset. What it
     inspects is chosen on the rules (Inspect (IDS)); its alerts are the log
     panel's IDS alerts tab. -->
<script setup>
import { computed, reactive, ref, watch } from 'vue'
import { useToast } from '@nuxt/ui/composables'
import AddrInput from '@/components/AddrInput.vue'
import AutoRefreshButton from '@/components/AutoRefreshButton.vue'
import FormHeader from '@/components/FormHeader.vue'
import NeedInstance from '@/components/NeedInstance.vue'
import { config, fromEntry, toEntry, vfPath } from '@/api/config'
import { errMsg } from '@/api/http'
import { useStatusRefresh } from '@/composables/useAutoRefresh'
import { usePageForm } from '@/composables/useFormGuard'
import { useLogPanel } from '@/composables/useLogPanel'
import { useAuthStore } from '@/stores/auth'
import { useDeployStore } from '@/stores/deploy'
import { useInstanceStore } from '@/stores/instances'
import { inlineField } from '@/utils/form'
import { ago, datetime } from '@/utils/time'

const toast = useToast()
const auth = useAuthStore()
const store = useInstanceStore()
const deploy = useDeployStore()
const logPanel = useLogPanel()
const readOnly = computed(() => !auth.canEdit)
// The ruleset is the firewall's: set on the host, by a global admin.
const isHost = computed(() => !!store.currentName && store.currentName === store.hostName)
const rulesetEditable = computed(() => isHost.value && auth.isAdmin)
const { auto, loading } = useStatusRefresh()

const DEFAULT_RULESET =
  'https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz'

// The virtual firewall's ids container.
const form = reactive({ enabled: false, home_net: [], ruleset_url: '', fail_closed: false })
const pageForm = usePageForm(form)
const saving = ref(false)
// The enabled rules with Inspect (IDS), which choose what the IDS sees.
const inspected = ref(0)
// The enabled rules with applications.
const appRules = ref(0)

async function load() {
  if (!store.currentName) return
  const inst = fromEntry(await config.get(vfPath()))
  const ids = inst.ids ?? {}
  Object.assign(form, {
    enabled: ids.enabled ?? false,
    home_net: ids.home_net ?? [],
    ruleset_url: ids.ruleset_url ?? '',
    fail_closed: inst.firewall?.application?.fail_closed ?? false,
  })
  appRules.value = (inst.firewall?.rules?.rule ?? []).filter(
    (r) => r.application?.length && r.enabled && r.action === 'accept',
  ).length
  inspected.value = (inst.firewall?.rules?.rule ?? []).filter(
    (r) => r.ids && r.enabled && r.action === 'accept',
  ).length
  pageForm.mark()
}
watch(() => store.currentName, load, { immediate: true })

async function save() {
  saving.value = true
  try {
    const { ruleset_url, fail_closed, ...ids } = form
    if (rulesetEditable.value) ids.ruleset_url = ruleset_url
    await config.patch(vfPath(), toEntry({ ids, firewall: { application: { fail_closed } } }))
    toast.add({ title: 'IDS saved; commit to apply it.', color: 'success' })
    await Promise.all([load(), store.load()])
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  } finally {
    saving.value = false
  }
}

// The ruleset's download, as the firewall's agent reports it.
const ruleset = computed(() => deploy.status?.ids_ruleset ?? null)
const stateColor = { ok: 'success', error: 'error', fetching: 'info', pending: 'neutral' }
// The tasks that download it again.
const rulesetTasks = computed(() =>
  (deploy.status?.tasks ?? []).filter((t) => t.kind === 'ids-ruleset'),
)

// This virtual firewall's Suricata as its agent reports it: the copies it
// lost (read too slowly), since it started.
const running = computed(() => {
  const inst = (deploy.status?.instances ?? []).find((i) => i.name === store.currentName)
  return inst?.ids ?? null
})

function showAlerts() {
  logPanel.state.tab = 'ids'
  logPanel.state.open = true
}
</script>

<template>
  <NeedInstance>
    <div class="space-y-4">
      <div class="card">
        <form @submit.prevent="save">
          <FormHeader title="Intrusion detection (IDS)">
            <UButton color="neutral" variant="outline" icon="i-lucide-siren" @click="showAlerts">
              Alerts
            </UButton>
            <UButton v-if="!readOnly" type="submit" :loading="saving" :disabled="!pageForm.dirty()"
              >Save</UButton
            >
          </FormHeader>
          <p class="mb-4 text-sm text-muted">
            Suricata inspects a copy of the connections that the firewall rules with
            <b>Inspect (IDS)</b> let in, and reports what the ruleset matches: attacks, malware,
            scans and policy violations. It never blocks anything; its alerts show in the log
            panel's IDS alerts tab. It takes CPU in proportion to the traffic inspected, and some
            500 MB of memory per virtual firewall.
          </p>
          <fieldset :disabled="readOnly" class="space-y-3">
            <UFormField label="Enabled" :ui="inlineField">
              <USwitch v-model="form.enabled" />
            </UFormField>
            <UFormField
              label="Home networks"
              help="The networks the rules protect (HOME_NET): prefixes, or hosts and prefixes by name. Empty: the prefixes of this virtual firewall's interfaces."
              :ui="inlineField"
            >
              <AddrInput v-model="form.home_net" multiple placeholder="192.168.0.0/16" />
            </UFormField>
            <UFormField label="Inspected rules" :ui="inlineField">
              <span class="text-sm">
                {{ inspected }} enabled accept rule(s) with Inspect (IDS).
                <RouterLink to="/rules" class="text-primary">Rules</RouterLink>
              </span>
            </UFormField>
          </fieldset>
          <p v-if="form.enabled && !inspected" class="mt-2 text-sm text-warning">
            No rule has Inspect (IDS): the IDS sees no traffic. Turn it on for the accept rules
            whose connections you want inspected.
          </p>

          <h2 class="border-b border-default pb-1 mt-8 mb-2 text-xl font-semibold">
            Application matching
          </h2>
          <p class="mb-4 text-sm text-muted">
            A rule with <b>Applications</b> matches a connection by its application protocol (TLS,
            SSH, DNS, ...) whatever the port. Its own Suricata, apart from the IDS, identifies the
            protocol from the first packets of each connection the rule accepts, which pass
            meanwhile. It runs whenever a rule has applications; the IDS need not be on.
          </p>
          <fieldset :disabled="readOnly" class="space-y-3">
            <UFormField label="Rules with applications" :ui="inlineField">
              <span class="text-sm">
                {{ appRules }} enabled accept rule(s).
                <RouterLink to="/rules" class="text-primary">Rules</RouterLink>
              </span>
            </UFormField>
            <UFormField
              label="Fail closed"
              help="While Suricata doesn't run (a restart, a crash), drop the new connections of the rules with applications. Off: they are accepted unidentified."
              :ui="inlineField"
            >
              <USwitch v-model="form.fail_closed" />
            </UFormField>
          </fieldset>

          <template v-if="isHost">
            <h2 class="border-b border-default pb-1 mt-8 mb-2 text-xl font-semibold">Ruleset</h2>
            <p class="mb-4 text-sm text-muted">
              Every virtual firewall's IDS uses the firewall's ruleset. The firewall downloads it
              when it changes here; to download new versions, add a scheduled task of the kind
              <b>Download the IDS ruleset</b>
              (<RouterLink to="/scheduled-tasks" class="text-primary">Scheduled tasks</RouterLink>,
              for example <code>@daily</code>).
            </p>
            <fieldset :disabled="!rulesetEditable || readOnly" class="space-y-3">
              <UFormField
                label="Ruleset URL"
                help="A .tar.gz of .rules files, or one .rules file. Empty: Emerging Threats Open."
                :ui="inlineField"
              >
                <UInput v-model="form.ruleset_url" class="w-full" :placeholder="DEFAULT_RULESET" />
              </UFormField>
            </fieldset>
          </template>
        </form>
      </div>

      <div v-if="running" class="card">
        <div class="mb-2 flex items-center justify-between gap-2">
          <h2 class="text-lg font-semibold">Inspection</h2>
          <AutoRefreshButton :auto="auto" :loading="loading" />
        </div>
        <dl class="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
          <dt class="text-muted">Lost copies</dt>
          <dd :class="running.lost ? 'text-warning' : ''">
            {{ running.lost.toLocaleString() }}
            <span class="text-muted">since Suricata started</span>
          </dd>
        </dl>
        <p v-if="running.lost" class="mt-2 text-sm text-muted">
          Suricata didn't keep up with the traffic it inspects, so it missed packets and may have
          missed attacks in them. Inspect fewer rules' connections, or give the firewall more CPU.
        </p>
      </div>

      <div v-if="ruleset" class="card">
        <div class="mb-2 flex items-center justify-between gap-2">
          <h2 class="text-lg font-semibold">Ruleset on the firewall</h2>
          <AutoRefreshButton :auto="auto" :loading="loading" />
        </div>
        <dl class="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
          <dt class="text-muted">State</dt>
          <dd>
            <UBadge :color="stateColor[ruleset.state] ?? 'neutral'" variant="subtle">
              {{ ruleset.state }}
            </UBadge>
          </dd>
          <dt class="text-muted">Rules</dt>
          <dd>{{ ruleset.rules }} enabled, from {{ ruleset.files }} file(s)</dd>
          <template v-if="ruleset.changed">
            <dt class="text-muted">Last new ruleset</dt>
            <dd :title="datetime(ruleset.changed)">{{ ago(ruleset.changed) }}</dd>
          </template>
          <template v-if="ruleset.updated">
            <dt class="text-muted">Last checked</dt>
            <dd :title="datetime(ruleset.updated)">{{ ago(ruleset.updated) }}</dd>
          </template>
          <template v-if="ruleset.last_error">
            <dt class="text-muted">Error</dt>
            <dd class="text-error break-all">{{ ruleset.last_error }}</dd>
          </template>
          <dt class="text-muted">Downloaded by</dt>
          <dd>
            <span v-if="rulesetTasks.length">{{ rulesetTasks.map((t) => t.name).join(', ') }}</span>
            <span v-else class="text-warning"
              >no scheduled task: the ruleset is not kept up to date</span
            >
          </dd>
        </dl>
      </div>
    </div>
  </NeedInstance>
</template>
