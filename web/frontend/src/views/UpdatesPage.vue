<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
import { useConfirm } from '@/composables/useConfirm'
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { useToast } from '@nuxt/ui/composables'
import SearchInput from '@/components/SearchInput.vue'
import UpdatesConfig from '@/components/UpdatesConfig.vue'
import { useRoute, useRouter } from 'vue-router'
import { api } from '@/api'
import { errMsg } from '@/api/http'
import { ago, when } from '@/utils/time'
import { useSearch } from '@/utils/search'
import { useInstanceStore } from '@/stores/instances'
import { useAuthStore } from '@/stores/auth'
import { config, path } from '@/api/config'

const { ask } = useConfirm()

const toast = useToast()
const sys = ref(null)
const error = ref('')
const web = ref(null)
// Polling runs while a job runs, and after starting one until it shows up
// (a Portitor update restarts the agent and portitor-web on the way).
const expecting = ref(0)
let timer = null
// A Portitor update in progress: the modal stays up until portitor-web is back
// with the new version, then reloads the page (the old GUI's code is stale).
const updating = ref(null)
const updateTimeout = 5 * 60 * 1000

const jobs = computed(() => Object.fromEntries((sys.value?.jobs ?? []).map((j) => [j.name, j])))
const running = computed(() => (sys.value?.jobs ?? []).some((j) => j.state === 'running'))
// The jobs' output is one card with a tab per job: the one picked, else the
// running one, else the one started last.
const jobList = computed(() =>
  [...(sys.value?.jobs ?? [])].sort((a, b) => (b.started ?? '').localeCompare(a.started ?? '')),
)
const pickedJob = ref('')
const shownJob = computed(
  () =>
    jobList.value.find((j) => j.name === pickedJob.value) ??
    jobList.value.find((j) => j.state === 'running') ??
    jobList.value[0],
)
const releases = computed(() => sys.value?.releases?.releases ?? [])
const installed = computed(() => sys.value?.releases?.installed ?? {})
const shownReleases = computed(() => {
  const newer = releases.value.filter((r) => r.newer)
  const rest = releases.value.filter((r) => !r.newer).slice(0, 5)
  return [...newer, ...rest]
})
const { search: releaseSearch, filtered: foundReleases } = useSearch(
  shownReleases,
  (r) => `${r.tag} ${r.date} ${r.notes} ${r.broken ? `broken ${r.broken}` : ''}`,
)
const { search: packageSearch, filtered: shownPackages } = useSearch(
  () => sys.value?.packages ?? [],
  (p) => `${p.name} ${p.security ? 'security' : ''} ${p.from || 'new'} ${p.to}`,
)
const security = computed(() => (sys.value?.packages ?? []).filter((p) => p.security).length)

const jobTitle = {
  check: 'Check for updates',
  upgrade: 'Debian upgrade',
  update: 'Portitor update',
}
// terminalText shows output as a terminal would: a carriage return (dpkg's
// "Reading database ... 5%" progress) starts the line over.
const terminalText = (s) =>
  s
    .split('\n')
    .map((l) => l.replace(/\r+$/, '').split('\r').pop())
    .join('\n')
// jobOutput ends a finished job's output with a line saying how it ended, so
// the end of a long output shows that nothing more is coming.
const jobOutput = (j) => {
  const text = terminalText(j.output ?? '').replace(/\n+$/, '')
  if (j.state === 'running') return text
  const end =
    j.state === 'succeeded'
      ? '=== Done ==='
      : j.state === 'failed'
        ? '=== Failed ==='
        : `=== ${j.state} ===`
  return text ? `${text}\n\n${end}` : end
}
const stateColor = (s) => (s === 'succeeded' ? 'success' : s === 'failed' ? 'error' : 'info')

// With several firewalls the page shows one: at first the one this GUI runs
// on (a cluster's secondary shows itself), else the first.
const instStore = useInstanceStore()
const firewallId = ref(null)
const shownName = computed(
  () => instStore.firewallName(firewallId.value ?? instStore.firewalls[0]?.id) || 'the firewall',
)
async function pickLocal() {
  try {
    const local = (await api.haStatus()).local
    const fw = instStore.firewalls.find((f) => f.name === local)
    if (fw) firewallId.value = fw.id
  } catch {
    // The first firewall, then.
  }
  await load()
}
function pickFirewall(id) {
  firewallId.value = id
  sys.value = null
  load()
}

async function load() {
  try {
    sys.value = await api.system(firewallId.value)
    error.value = ''
  } catch (err) {
    error.value = errMsg(err)
  }
  let webUp = false
  try {
    web.value = await api.version()
    webUp = true
  } catch {
    // portitor-web is restarting (an update); the next poll tells.
    if (updating.value) updating.value.sawDown = true
  }
  if (checkUpdate(webUp)) return
  schedule()
}

// checkUpdate follows a Portitor update; it returns true when the page reloads.
function checkUpdate(webUp) {
  const u = updating.value
  if (!u) return false
  if (webUp && u.webOnFirewall && (web.value.version !== u.from || u.sawDown)) {
    u.reloading = true
    window.location.reload()
    return true
  }
  const job = jobs.value.update
  if (job?.state === 'running') u.sawRunning = true
  else if (u.sawRunning && job?.state === 'failed') {
    updating.value = null
    toast.add({ title: 'Portitor update failed', color: 'error' })
  } else if (u.sawRunning && job?.state === 'succeeded' && !u.webOnFirewall) {
    // Only the agent was updated; this GUI is unchanged.
    updating.value = null
    toast.add({ title: 'Portitor update finished', color: 'success' })
  }
  if (updating.value && Date.now() - u.started > updateTimeout) u.timedOut = true
  return false
}

function schedule() {
  clearTimeout(timer)
  if (expecting.value > 0) expecting.value--
  if (running.value || expecting.value > 0 || (updating.value && !updating.value.timedOut))
    timer = setTimeout(load, 3000)
}

const reloadPage = () => window.location.reload()

onMounted(pickLocal)
onUnmounted(() => {
  clearTimeout(timer)
  clearTimeout(maintTimer)
})

// Maintenance runs: the Debian upgrade, the bug fix release and the reboot,
// on every firewall of the configuration, one at a time (the firewall's
// upgrade and upgrade-status actions). The run is the primary's: a
// cluster secondary's GUI shows none.
const auth = useAuthStore()
const maint = ref(null)
const maintStarting = ref(false)
let maintTimer = null
const maintPath = () => path('system', ['firewall', instStore.firewalls[0]?.name ?? ''])
const clustered = computed(() => instStore.firewalls.length > 1)
const phaseTitle = {
  pending: 'waiting',
  check: 'checking',
  handover: 'handing over',
  upgrade: 'upgrading Debian',
  update: 'installing Portitor',
  reboot: 'rebooting',
  settle: 'coming back',
  done: 'done',
  failed: 'failed',
}
async function loadMaint() {
  clearTimeout(maintTimer)
  if (!instStore.firewalls.length) return
  const was = maint.value?.state
  try {
    maint.value = await config.view(maintPath(), 'upgrade-status')
    // A run that just ended changed the packages and maybe the release.
    if (was === 'running' && maint.value?.state !== 'running') load()
  } catch {
    // Away while a firewall reboots or updates; the next poll tells.
  }
  maintTimer = setTimeout(loadMaint, maint.value?.state === 'running' ? 5000 : 60000)
}
onMounted(loadMaint)

async function startMaint() {
  const which = clustered.value
    ? 'every firewall of the cluster, one at a time: the standby first, then the other after it has handed over'
    : 'the firewall'
  if (
    !(await ask({
      title: 'Upgrade and reboot',
      message: `Upgrade the Debian packages, install the newest Portitor bug fix release and reboot where needed, as the Configuration tab says, on ${which}?${clustered.value ? '' : ' Traffic stops while it reboots.'}`,
    }))
  )
    return
  maintStarting.value = true
  try {
    await config.action(maintPath(), 'upgrade')
    toast.add({ title: 'Maintenance run started', color: 'info' })
    loadMaint()
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  } finally {
    maintStarting.value = false
  }
}

async function start(job, release) {
  try {
    await api.systemJob(job, release, firewallId.value)
    // Up to a minute of polls before the job must have shown up.
    expecting.value = 20
    toast.add({ title: `${jobTitle[job]} started`, color: 'info' })
    load()
    return true
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
    return false
  }
}

async function install(r) {
  const what = r.newer ? 'Install' : 'Go back to'
  const warning = r.broken ? `${r.tag} is marked broken: ${r.broken}. ` : ''
  if (
    !(await ask({
      title: r.broken ? 'Install a broken release' : 'Update',
      message: `${warning}${what} Portitor ${r.tag}${r.broken ? ' anyway' : ''}? The agent and the GUI restart; the GUI is away for a moment.`,
    }))
  )
    return
  updating.value = {
    tag: r.tag,
    from: web.value?.version,
    webOnFirewall: !!installed.value.web,
    started: Date.now(),
    sawDown: false,
    sawRunning: false,
    timedOut: false,
    reloading: false,
  }
  if (!(await start('update', r.tag))) updating.value = null
}

async function upgrade() {
  if (
    !(await ask({
      title: 'Upgrade',
      message: `Upgrade ${sys.value.packages.length} Debian packages on the firewall?`,
    }))
  )
    return
  start('upgrade')
}

async function reboot() {
  if (
    !(await ask({
      title: 'Reboot',
      message: `Reboot firewall ${shownName.value}? Traffic through it stops until it is back up.`,
    }))
  )
    return
  try {
    await api.systemReboot(firewallId.value)
    toast.add({ title: `Firewall ${shownName.value} is rebooting`, color: 'warning' })
    expecting.value = 60
    setTimeout(load, 10000)
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}

// The tab is in the URL (?tab=config), so links can open one.
const route = useRoute()
const router = useRouter()
const tabs = [
  { label: 'Updates', value: 'updates', slot: 'updates', icon: 'i-lucide-download' },
  { label: 'Configuration', value: 'config', slot: 'config', icon: 'i-lucide-settings' },
]
const tab = computed({
  get: () => (tabs.some((t) => t.value === route.query.tab) ? route.query.tab : 'updates'),
  set: (v) => router.replace({ query: { ...route.query, tab: v === 'updates' ? undefined : v } }),
})
</script>

<template>
  <UTabs v-model="tab" :items="tabs" :unmount-on-hide="false">
    <template #config>
      <UpdatesConfig />
    </template>
    <template #updates>
      <div class="space-y-4 pt-2">
        <UModal
          :open="!!updating"
          :dismissible="false"
          :close="false"
          :title="`Updating Portitor to ${updating?.tag ?? ''}`"
        >
          <template #body>
            <div v-if="updating?.timedOut" class="space-y-3">
              <UAlert
                color="warning"
                variant="subtle"
                icon="i-lucide-triangle-alert"
                title="Reload the page"
                description="The update has not finished after 5 minutes. Reload the page (Ctrl+R) and check the output below."
              />
            </div>
            <div v-else class="flex items-center gap-3 text-sm">
              <UIcon name="i-lucide-loader-circle" class="size-5 animate-spin" />
              <span v-if="updating?.reloading">Reloading…</span>
              <span v-else-if="updating?.webOnFirewall"
                >Installing; the agent and the GUI restart. The page reloads by itself once the GUI
                is back.</span
              >
              <span v-else>Installing; the agent restarts.</span>
            </div>
          </template>
          <template #footer>
            <div class="flex w-full justify-end gap-2">
              <UButton
                v-if="updating?.timedOut"
                color="neutral"
                variant="outline"
                @click="updating = null"
                >Close</UButton
              >
              <UButton icon="i-lucide-rotate-cw" @click="reloadPage">Reload now</UButton>
            </div>
          </template>
        </UModal>
        <div class="flex flex-wrap items-center gap-3">
          <USelect
            v-if="instStore.firewalls.length > 1"
            :model-value="firewallId ?? instStore.firewalls[0]?.id"
            :items="instStore.firewallItems"
            class="w-48"
            @update:model-value="pickFirewall"
          />
          <UButton
            icon="i-lucide-refresh-cw"
            variant="outline"
            :loading="jobs.check?.state === 'running'"
            :disabled="running"
            @click="start('check')"
            >Check for updates</UButton
          >
          <span v-if="jobs.check?.finished" class="text-sm text-muted"
            >last checked {{ ago(jobs.check.finished) }}</span
          >
          <span v-else-if="sys" class="text-sm text-muted"
            >not checked since the agent started</span
          >
          <div class="ml-auto flex flex-wrap gap-2">
            <UButton
              v-if="maint"
              icon="i-lucide-play"
              :loading="maintStarting"
              :disabled="maint.state === 'running' || running || auth.replica"
              @click="startMaint"
              >{{ clustered ? 'Upgrade cluster now' : 'Upgrade now' }}</UButton
            >
            <UButton
              color="neutral"
              variant="outline"
              icon="i-lucide-power"
              :disabled="running || !sys"
              @click="reboot"
              >Reboot</UButton
            >
          </div>
        </div>

        <UAlert
          v-if="error"
          color="error"
          variant="subtle"
          icon="i-lucide-unplug"
          :title="expecting ? 'Waiting for the firewall…' : 'Cannot reach the firewall agent'"
          :description="error"
        />
        <UAlert
          v-if="sys?.reboot_required"
          color="warning"
          variant="subtle"
          icon="i-lucide-rotate-ccw"
          :title="
            sys.hostname ? `Reboot required: firewall ${sys.hostname}` : 'Reboot required: firewall'
          "
          description="A new kernel or system library is installed. Reboot the firewall to use it."
          :actions="[{ label: 'Reboot now', color: 'warning', onClick: reboot }]"
        />

        <div v-if="sys" class="grid gap-4 xl:grid-cols-2">
          <section class="card rounded-lg border border-default p-4">
            <div class="mb-3">
              <h2 class="text-lg font-semibold">Portitor</h2>
              <div class="text-sm text-muted">
                <span v-if="web">GUI {{ web.version }}</span>
                <span v-for="(v, k) in installed" :key="k"> · portitor-{{ k }} {{ v }}</span>
              </div>
            </div>
            <UAlert
              v-if="!sys.installer"
              color="warning"
              variant="subtle"
              title="The firewall has no copy of install.py"
              description="Update once with install.py; from then on, updates can be installed from here."
            />
            <template v-else>
              <div v-if="sys.releases_error" class="text-sm text-error">
                {{ sys.releases_error }}
              </div>
              <div v-else-if="!sys.releases" class="text-sm text-muted">
                Check for updates to list the releases.
              </div>
              <div v-else-if="!releases.length" class="text-sm text-muted">
                No releases are published yet.
              </div>
              <template v-else>
                <div class="mb-2">
                  <SearchInput v-model="releaseSearch" />
                </div>
                <table class="w-full text-sm">
                  <thead>
                    <tr class="border-b border-default text-left text-xs text-muted">
                      <th class="py-1 pr-4 font-medium">Release</th>
                      <th class="pr-4 font-medium">Date</th>
                      <th class="pr-4 font-medium">Notes</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr
                      v-for="r in foundReleases"
                      :key="r.tag"
                      class="border-b border-default last:border-0"
                    >
                      <td class="py-1 pr-4 font-mono">{{ r.tag }}</td>
                      <td class="py-1 pr-4 whitespace-nowrap">{{ r.date }}</td>
                      <td class="py-1 pr-4 text-muted">
                        {{ r.notes.replace(/\s*BROKEN:.*$/, '') }}
                        <div v-if="r.broken" class="flex items-start gap-1 text-error">
                          <UBadge color="error" variant="subtle" size="sm" label="broken" />
                          <span>{{ r.broken }}</span>
                        </div>
                      </td>
                      <td class="py-1 text-right">
                        <UButton
                          v-if="r.installable && !r.notes.includes('current')"
                          size="xs"
                          :variant="r.newer ? 'solid' : 'outline'"
                          :color="r.broken ? 'error' : r.newer ? 'primary' : 'neutral'"
                          :disabled="running"
                          @click="install(r)"
                          >{{ r.newer || r.broken ? 'Install' : 'Go back' }}</UButton
                        >
                      </td>
                    </tr>
                    <tr v-if="!foundReleases.length">
                      <td colspan="4" class="py-1 text-muted">No release matches.</td>
                    </tr>
                  </tbody>
                </table>
                <p class="mt-3 text-xs text-muted">
                  This updates the firewall: its agent and its GUI. A portitor-manager that serves
                  this GUI from another host is updated with
                  <code class="font-mono">install.py</code> on its own host.
                </p>
              </template>
            </template>
          </section>

          <section class="card rounded-lg border border-default p-4">
            <div class="mb-3 flex flex-wrap items-start gap-3">
              <div class="min-w-0">
                <h2 class="flex items-center gap-2 text-lg font-semibold">
                  Debian
                  <UBadge
                    v-if="sys.packages.length"
                    color="neutral"
                    variant="subtle"
                    :label="`${sys.packages.length} upgrades`"
                  />
                  <UBadge
                    v-if="security"
                    color="warning"
                    variant="subtle"
                    :label="`${security} security`"
                  />
                </h2>
                <div class="text-sm text-muted">
                  {{ sys.os }} · kernel {{ sys.kernel }}
                  <span v-if="sys.boot_time"> · up since {{ when(sys.boot_time) }}</span>
                </div>
              </div>
              <UButton
                v-if="sys.packages.length"
                class="ml-auto"
                icon="i-lucide-download"
                variant="outline"
                :disabled="running"
                @click="upgrade"
                >Upgrade packages</UButton
              >
            </div>
            <div v-if="!sys.packages.length" class="text-sm text-muted">
              No package upgrades known. Check for updates to refresh the package lists.
            </div>
            <template v-else>
              <div class="mb-2">
                <SearchInput v-model="packageSearch" />
              </div>
              <div class="max-h-80 overflow-auto">
                <table class="w-full text-sm">
                  <thead class="sticky top-0 bg-default">
                    <tr class="border-b border-default text-left text-xs text-muted">
                      <th class="py-1 pr-4 font-medium">Package</th>
                      <th class="pr-4 font-medium">Installed</th>
                      <th class="pr-4 font-medium">New</th>
                      <th></th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr
                      v-for="p in shownPackages"
                      :key="p.name"
                      class="border-b border-default last:border-0"
                    >
                      <td class="py-1 pr-4 font-mono text-xs">{{ p.name }}</td>
                      <td class="py-1 pr-4 font-mono text-xs break-all text-muted">
                        {{ p.from || 'new' }}
                      </td>
                      <td class="py-1 pr-4 font-mono text-xs break-all">{{ p.to }}</td>
                      <td class="py-1 text-right">
                        <UBadge
                          v-if="p.security"
                          color="warning"
                          variant="subtle"
                          size="sm"
                          label="security"
                        />
                      </td>
                    </tr>
                    <tr v-if="!shownPackages.length">
                      <td colspan="4" class="py-1 text-muted">No package matches.</td>
                    </tr>
                  </tbody>
                </table>
              </div>
            </template>
          </section>
        </div>

        <section v-if="maint" class="card rounded-lg border border-default p-4">
          <div class="flex flex-wrap items-center gap-2">
            <h2 class="text-lg font-semibold">Automatic updates</h2>
            <UBadge
              v-for="h in maint.state ? maint.hosts : []"
              :key="h.name"
              :color="h.phase === 'done' ? 'success' : h.phase === 'failed' ? 'error' : 'info'"
              variant="subtle"
              :label="`${h.name}: ${phaseTitle[h.phase] ?? h.phase}${h.release ? ' → ' + h.release : ''}`"
            />
          </div>
          <p class="mt-1 text-sm text-muted">
            <template v-if="maint.next">Next run {{ when(maint.next) }}.</template>
            <template v-else>No schedule.</template>
            <template v-if="maint.state">
              Last run {{ when(maint.started) }} by {{ maint.user
              }}<template v-if="maint.finished"> , finished {{ when(maint.finished) }}</template
              >.
            </template>
            Schedule, reboot and releases under
            <RouterLink :to="{ query: { tab: 'config' } }" class="text-primary"
              >Configuration</RouterLink
            >.
            <template v-if="auth.replica">
              This is the cluster's secondary: runs are started and shown on the primary.</template
            >
          </p>
          <div v-if="maint.error" class="mt-2 text-sm text-error">{{ maint.error }}</div>
          <details
            v-if="maint.log?.length"
            class="mt-2"
            :open="maint.state === 'running' || maint.state === 'failed'"
          >
            <summary class="cursor-pointer text-sm text-muted select-none">Run log</summary>
            <pre
              class="mt-2 max-h-60 overflow-auto rounded bg-elevated p-3 font-mono text-xs whitespace-pre-wrap"
              >{{ maint.log.map((e) => `${when(e.time)}  ${e.message}`).join('\n') }}</pre
            >
          </details>
        </section>

        <section v-if="jobList.length" class="card rounded-lg border border-default p-4">
          <details :open="running || shownJob?.state === 'failed'">
            <summary class="flex cursor-pointer flex-wrap items-center gap-2 select-none">
              <h2 class="mr-2 text-lg font-semibold">Job output</h2>
              <UButton
                v-for="j in jobList"
                :key="j.name"
                size="sm"
                :variant="j.name === shownJob?.name ? 'soft' : 'ghost'"
                :color="j.name === shownJob?.name ? 'primary' : 'neutral'"
                @click.prevent="pickedJob = j.name"
              >
                {{ jobTitle[j.name] ?? j.name }}
                <UBadge :color="stateColor(j.state)" variant="subtle" size="sm" :label="j.state" />
              </UButton>
            </summary>
            <template v-if="shownJob">
              <div class="my-2 text-xs text-muted">
                <template v-if="shownJob.started">started {{ when(shownJob.started) }}</template>
                <template v-if="shownJob.finished">
                  · finished {{ when(shownJob.finished) }}</template
                >
              </div>
              <pre
                v-if="shownJob.output || shownJob.state !== 'running'"
                class="max-h-96 overflow-auto rounded bg-elevated p-3 font-mono text-xs whitespace-pre-wrap"
                >{{ jobOutput(shownJob) }}</pre
              >
              <div v-else class="text-sm text-muted">No output.</div>
            </template>
          </details>
        </section>
      </div>
    </template>
  </UTabs>
</template>
