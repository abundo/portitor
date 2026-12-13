<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// ReplicaBanner: on an HA secondary's portitor-config, whose configuration
// is a read-only copy of the primary's (web/replica.go). It names the
// primary and the last copy, and lets a global admin promote this host
// when the primary is lost (web/promote.go). On the primary's, it says so,
// and warns while the secondary has not copied its configuration
// (web/replication.go).
import { computed, ref } from 'vue'
import { useRouter } from 'vue-router'
import { useToast } from '@nuxt/ui/composables'
import { api } from '@/api'
import { errMsg } from '@/api/http'
import { useAuthStore } from '@/stores/auth'
import { useDeployStore } from '@/stores/deploy'
import { useConfirm } from '@/composables/useConfirm'
import { clock } from '@/utils/time'
import { inlineField, wideModal } from '@/utils/form'

const auth = useAuthStore()
const deploy = useDeployStore()
const router = useRouter()
const toast = useToast()
const { ask } = useConfirm()

const open = ref(false)
const ha = ref(null)
const busy = ref(false)
const force = ref(false)

// The cluster's two hosts as badges, on either host's GUI: each one's role
// and whether it is active or standby, from the deploy store's pair summary
// (web/hasummary.go; global admins and viewers only, the others see the
// roles alone). Green while all is well; orange while the secondary's copy
// of the configuration is not current or a host is neither active nor
// standby; red when a host's agent does not answer.
const isPrimary = computed(() => auth.user?.ha_primary && !auth.user?.replica)
const inCluster = computed(() => isPrimary.value || auth.user?.replica)
const pair = computed(() => deploy.status?.ha_pairs?.[0] || null)
const configCheck = computed(() =>
  pair.value?.checks?.find((c) => c.name === 'configuration' && c.status !== 'ok'),
)
const badges = computed(() =>
  ['Primary', 'Secondary'].map((role, i) => {
    const h = pair.value?.hosts?.[i]
    const local = (i === 0) === !!isPrimary.value
    const b = {
      role,
      icon: i === 0 ? 'i-lucide-crown' : 'i-lucide-copy',
      color: 'success',
      label: role,
      tip: [],
    }
    if (h) {
      b.tip.push(`${h.name}${local ? ' (this host)' : ''}: the cluster's ${role.toLowerCase()}`)
      if (!h.reachable) {
        b.color = 'error'
        b.icon = 'i-lucide-unplug'
        b.label += ' · not answering'
        b.tip.push('its agent does not answer')
      } else {
        b.label += ` · ${h.state}`
        if (h.state !== 'active' && h.state !== 'standby') b.color = 'warning'
        for (const c of h.checks || []) b.tip.push(c.message)
      }
    } else if (local) b.tip.push('This host')
    if (i === 0)
      b.tip.push(
        "the cluster's configuration is changed here; the secondary keeps a read-only copy",
      )
    if (i === 1 && configCheck.value && b.color !== 'error') {
      b.color = 'warning'
      b.icon = 'i-lucide-triangle-alert'
      b.label += ' · config not current'
      b.tip.push(configCheck.value.message)
    }
    return { ...b, tip: b.tip.join('. ') }
  }),
)

function badgeClick() {
  if (auth.user?.replica) show()
  else if (auth.isAdmin) router.push('/firewalls')
}

async function show() {
  try {
    ha.value = await api.haStatus()
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
    return
  }
  force.value = false
  open.value = true
}

async function promote() {
  const primary = ha.value?.primary || 'the primary'
  if (
    !(await ask({
      title: 'Promote',
      message: `Make ${ha.value?.local || 'this firewall'} the primary in place of ${primary}?`,
      detail: `Its copy of the configuration becomes the pair's and is committed here; ${primary} becomes the secondary and is caught up when it answers. Changes on ${primary} since the last copy are lost.`,
    }))
  )
    return
  busy.value = true
  try {
    const res = await api.haPromote(force.value)
    toast.add({ title: `Promoted: commit ${res.commit} ${res.status}`, color: 'success' })
    open.value = false
    await auth.fetchCurrentUser()
    deploy.refresh()
  } catch (err) {
    toast.add({ title: errMsg(err, 'Promotion failed'), color: 'error' })
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div v-if="inCluster" class="flex items-center gap-2">
    <UTooltip v-for="b in badges" :key="b.role" :text="b.tip">
      <UBadge
        :color="b.color"
        variant="subtle"
        :icon="b.icon"
        :label="b.label"
        :class="auth.user?.replica || auth.isAdmin ? 'cursor-pointer' : ''"
        @click="badgeClick"
      />
    </UTooltip>
    <UModal v-model:open="open" title="Cluster secondary" :dismissible="false" :ui="wideModal">
      <template #body>
        <div v-if="ha" class="space-y-3 text-sm">
          <p v-if="ha.stale">
            This host was the primary, and its secondary was promoted while it was away. Its
            configuration is now a copy of the new primary's, until that one catches it up as its
            secondary.
          </p>
          <p v-else>
            The configuration of this firewall cluster is kept on its primary; this firewall keeps a
            read-only copy, so that it can take over the configuration if the primary is lost.
          </p>
          <UFormField label="This host" :ui="inlineField">{{ ha.local || '?' }}</UFormField>
          <UFormField label="Primary" :ui="inlineField">{{ ha.primary || '?' }}</UFormField>
          <UFormField label="Primary heard" :ui="inlineField">
            {{ ha.peer_alive ? 'yes' : 'no: its agent does not answer this firewall' }}
          </UFormField>
          <UFormField label="Last copy" :ui="inlineField">
            {{ ha.last_copy ? clock(ha.last_copy) : 'none yet' }}
          </UFormField>
          <UFormField v-if="ha.copy_error" label="Copy" :ui="inlineField">
            <span class="text-error">{{ ha.copy_error }}</span>
          </UFormField>
          <template v-if="auth.isAdmin && !ha.stale">
            <p class="text-muted">
              Promote this firewall when the primary is lost: it becomes the primary, with its copy
              of the configuration.
            </p>
            <UFormField v-if="ha.peer_alive" label="Force" :ui="inlineField">
              <UCheckbox
                v-model="force"
                label="Promote though the primary answers (both then own the configuration until it is caught up)"
              />
            </UFormField>
          </template>
        </div>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton color="neutral" variant="outline" @click="open = false">Close</UButton>
          <UButton
            v-if="auth.isAdmin && ha && !ha.stale"
            color="warning"
            icon="i-lucide-crown"
            :loading="busy"
            :disabled="ha.peer_alive && !force"
            @click="promote"
            >Promote</UButton
          >
        </div>
      </template>
    </UModal>
  </div>
</template>
