<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
import { computed, onMounted, reactive, ref } from 'vue'
import { useToast } from '@nuxt/ui/composables'
import { api } from '@/api'
import { certificatesOf } from '@/api/config'
import { errMsg } from '@/api/http'
import { useDeployStore } from '@/stores/deploy'
import { useInstanceStore } from '@/stores/instances'
import { useAuthStore } from '@/stores/auth'
import { usePageForm } from '@/composables/useFormGuard'
import FormHeader from '@/components/FormHeader.vue'

const toast = useToast()
const deploy = useDeployStore()
const instStore = useInstanceStore()
const auth = useAuthStore()
// NONE is the certificate select's "none" (a select item can't be '').
const NONE = 'none'
const settings = reactive({
  confirm_timeout: 120,
  capture_rate_kbps: 1000,
  keep_deployments: 500,
  keep_deployment_days: 365,
  web_cert: NONE,
  virtual_firewalls: false,
  totp_default: false,
  integrity_check: true,
  integrity_rendered_minutes: 5,
  integrity_package_hours: 24,
})
const settingsForm = usePageForm(settings)
const webTLS = ref(false)
const version = ref(null)

// Every virtual firewall's certificates, for the one portitor-web serves;
// a select item is "<virtual firewall>/<name>", NONE for none.
const certs = ref([])
const certItems = computed(() => [
  { label: 'None (tls_cert from web.yaml)', value: NONE },
  ...certs.value
    .filter((c) => !c.is_ca)
    .map((c) => ({
      label: `${c.vf}/${c.name} (${(c.domains ?? []).join(', ')})`,
      value: `${c.vf}/${c.name}`,
    })),
])
const certValue = (ref) => (ref ? `${ref.instance}/${ref.name}` : NONE)
function certRef(v) {
  if (v === NONE) return null
  const i = v.indexOf('/')
  return { instance: v.slice(0, i), name: v.slice(i + 1) }
}

async function load() {
  const { web_certificate, web_tls, ...s } = await api.settings()
  for (const k of Object.keys(settings)) if (k in s) settings[k] = s[k]
  Object.assign(settings, { web_cert: certValue(web_certificate) })
  webTLS.value = web_tls
  settingsForm.mark()
  version.value = await api.version()
  const lists = await Promise.all(
    instStore.list.map(async (vf) =>
      (await certificatesOf(() => vf.name).list()).map((c) => ({ ...c, vf: vf.name })),
    ),
  )
  certs.value = lists.flat()
}
onMounted(load)

async function saveSettings() {
  try {
    const { web_cert, ...rest } = settings
    const s = await api.saveSettings({
      ...rest,
      confirm_timeout: Number(settings.confirm_timeout),
      capture_rate_kbps: Number(settings.capture_rate_kbps),
      keep_deployments: Number(settings.keep_deployments),
      keep_deployment_days: Number(settings.keep_deployment_days),
      integrity_rendered_minutes: Number(settings.integrity_rendered_minutes),
      integrity_package_hours: Number(settings.integrity_package_hours),
      web_certificate: certRef(web_cert),
    })
    settings.web_cert = certValue(s.web_certificate)
    settings.virtual_firewalls = s.virtual_firewalls
    if (auth.user) auth.user.virtual_firewalls = s.virtual_firewalls
    settingsForm.mark()
    toast.add({ title: 'Settings saved', color: 'success' })
    deploy.refresh()
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}
</script>

<template>
  <form class="grid gap-4 xl:grid-cols-2" @submit.prevent="saveSettings">
    <FormHeader title="Settings" class="xl:col-span-2">
      <UButton type="submit">Save</UButton>
    </FormHeader>
    <div class="card xl:col-span-2">
      <div class="mb-1 text-lg font-semibold">Portitor web</div>
      <p class="mb-4 text-sm text-muted">
        The certificate the GUI serves HTTPS with, from Services → Certificates. The GUI fetches it
        from the agent, and again when it is renewed; until it has it, and when none is chosen, it
        serves <code class="font-mono">tls_cert</code>. Its domain must be the name you browse to.
      </p>
      <div class="space-y-3">
        <UFormField label="Certificate">
          <USelect
            v-model="settings.web_cert"
            :items="certItems"
            class="w-full max-w-xl"
            :disabled="!webTLS"
          />
        </UFormField>
        <UAlert
          v-if="!webTLS"
          color="neutral"
          variant="subtle"
          icon="i-lucide-info"
          title="The GUI does not serve HTTPS itself"
          description="Set tls_cert and tls_key in config.yaml (install.py and the ISO's setup do) and restart it to choose a certificate here; behind portitor-manager or a reverse proxy, give that the certificate instead."
        />
        <UFormField
          label="Virtual firewalls"
          help="Several virtual firewalls, connected by links. Shows the Virtual firewalls and Links pages. Can't be turned off while there are virtual firewalls besides the firewalls' hosts."
        >
          <USwitch
            v-model="settings.virtual_firewalls"
            :disabled="settings.virtual_firewalls && instStore.list.some((i) => !i.is_default)"
          />
        </UFormField>
        <UFormField
          label="Require two-factor login of new users"
          help="Where the new user form's Require two-factor login starts. Users already there keep theirs: change it under Users."
        >
          <USwitch v-model="settings.totp_default" />
        </UFormField>
      </div>
    </div>

    <div class="card">
      <div class="mb-1 text-lg font-semibold">Deploy</div>
      <p class="mb-4 text-sm text-muted">
        The agents of the firewalls are set up under
        <RouterLink to="/firewalls" class="text-primary">Firewalls</RouterLink>.
      </p>
      <div class="space-y-3">
        <UFormField
          label="Default auto-rollback (seconds)"
          help="After an apply, the agent restores the previous configuration unless you confirm within this time. 0 disables it."
        >
          <UInput v-model="settings.confirm_timeout" type="number" class="w-40" />
        </UFormField>
        <UFormField
          label="Packet capture rate (kbit/s)"
          help="The most a packet capture sends from the agent to the GUI. When it falls behind, the firewall drops captured packets rather than slow down. 0 is unlimited."
        >
          <UInput v-model="settings.capture_rate_kbps" type="number" min="0" class="w-40" />
        </UFormField>
        <UFormField
          label="Deployment history: newest to keep"
          help="How many of the newest deployments the history keeps. 0 keeps all. The deployment each firewall runs is never forgotten."
        >
          <UInput v-model="settings.keep_deployments" type="number" min="0" class="w-40" />
        </UFormField>
        <UFormField
          label="Deployment history: days to keep"
          help="Deployments older than this many days are forgotten. 0 keeps all."
        >
          <UInput v-model="settings.keep_deployment_days" type="number" min="0" class="w-40" />
        </UFormField>
        <div class="flex items-center gap-3">
          <UBadge v-if="deploy.error" color="error" variant="subtle" :label="deploy.error" />
          <UBadge
            v-else-if="deploy.status"
            color="success"
            variant="subtle"
            :label="`connected to ${deploy.status.hostname}`"
          />
        </div>
      </div>
    </div>

    <div class="card">
      <div class="mb-1 text-lg font-semibold">File integrity</div>
      <p class="mb-4 text-sm text-muted">
        Each firewall's agent checks the files it wrote (configuration files, rulesets) against what
        it last wrote, and the Debian packages' files, Portitor's own files and the installed
        packages against how the last update left them. It reports a change made by anything else
        once, on the Dashboard and in the journal, which Services → Syslog forwards.
      </p>
      <div class="space-y-3">
        <UFormField label="Check the files" help="Off: no checks, and no findings.">
          <USwitch v-model="settings.integrity_check" />
        </UFormField>
        <UFormField label="Check written files every (minutes)" help="1 to 1440.">
          <UInput
            v-model="settings.integrity_rendered_minutes"
            type="number"
            min="1"
            max="1440"
            class="w-40"
            :disabled="!settings.integrity_check"
          />
        </UFormField>
        <UFormField
          label="Check packages every (hours)"
          help="1 to 168. Reads every packaged file, at low priority. A changed file is checked within seconds anyway; this catches what happened while the agent wasn't watching."
        >
          <UInput
            v-model="settings.integrity_package_hours"
            type="number"
            min="1"
            max="168"
            class="w-40"
            :disabled="!settings.integrity_check"
          />
        </UFormField>
      </div>
    </div>

    <div class="xl:col-span-2">
      <p v-if="version" class="text-xs text-muted">
        Portitor {{ version.version }} ({{ version.commit.slice(0, 8) }}),
        {{ version.go_version }}
      </p>
    </div>
  </form>
</template>
