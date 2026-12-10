<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// NicRenameBanner: while a NIC rename waits for the firewall's reboot
// (dev/design-nic-names.md), the configuration takes no other change. The
// badge says so; its dialog lists the NICs and each host, reboots a host,
// and cancels the rename before any host has rebooted.
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useToast } from '@nuxt/ui/composables'
import { api } from '@/api'
import { errMsg } from '@/api/http'
import { useAuthStore } from '@/stores/auth'
import { useInstanceStore } from '@/stores/instances'
import { useDeployStore } from '@/stores/deploy'
import { useConfirm } from '@/composables/useConfirm'
import { useNicRename } from '@/composables/useNicRename'
import { inlineField, wideModal } from '@/utils/form'

const auth = useAuthStore()
const instStore = useInstanceStore()
const deploy = useDeployStore()
const toast = useToast()
const { ask } = useConfirm()
const nic = useNicRename()
const open = ref(false)
const busy = ref(false)

onMounted(nic.start)
onBeforeUnmount(nic.stop)

const st = computed(() => nic.status.value)
const anyRebooted = computed(() => (st.value?.hosts ?? []).some((h) => h.rebooted || h.renamed))
const hostId = (name) => instStore.firewalls.find((f) => f.name === name)?.id

const shown = nic.pending
// When the rename is committed the badge goes; the configuration changed.
watch(shown, (now, before) => {
  if (before && !now) deploy.refresh()
})

async function reboot(host) {
  const both = (st.value?.hosts?.length ?? 0) > 1
  if (
    !(await ask({
      title: 'Reboot',
      message: `Reboot ${host}?`,
      detail: both
        ? 'Reboot both firewalls of the cluster together: the rename is committed once both are back with the new names. Traffic stops until then.'
        : 'Traffic stops while it reboots. The rename is committed when it is back.',
    }))
  )
    return
  try {
    await api.systemReboot(hostId(host))
    toast.add({ title: `${host} is rebooting`, color: 'info' })
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  }
}

async function cancel() {
  if (
    !(await ask({
      title: 'Cancel the rename',
      message: 'Cancel the NIC rename?',
      detail:
        "The NICs keep their names at boot, the configuration's renames are reverted, and it takes changes again.",
    }))
  )
    return
  busy.value = true
  try {
    const res = await nic.cancel()
    toast.add({ title: res?.message || 'The NIC rename was cancelled', color: 'success' })
    open.value = false
    deploy.refresh()
  } catch (err) {
    toast.add({ title: errMsg(err), color: 'error' })
  } finally {
    busy.value = false
  }
}
</script>

<template>
  <div v-if="shown" class="flex items-center">
    <UTooltip
      text="A NIC rename waits for the firewall's reboot: until it is committed, the configuration takes no other change"
    >
      <UBadge
        :color="st?.error ? 'error' : 'warning'"
        variant="subtle"
        icon="i-lucide-tag"
        label="NIC rename pending"
        class="cursor-pointer"
        @click="open = true"
      />
    </UTooltip>
    <UModal v-model:open="open" title="NIC rename" :dismissible="false" :ui="wideModal">
      <template #body>
        <div v-if="st" class="space-y-3 text-sm">
          <p>
            The NICs get their new names at the next boot. Once
            {{ st.hosts?.length > 1 ? 'both firewalls are' : 'the firewall is' }} back with them,
            the rename is committed by itself. Until then the configuration takes no other change
            (users, roles, the directory and the firewalls excepted).
          </p>
          <p v-if="st.hosts?.length > 1" class="text-warning">
            Reboot both firewalls of the cluster together: the cluster is down until both are back.
          </p>
          <UFormField v-for="n in st.nics" :key="n.interface" label="Interface" :ui="inlineField">
            <span class="font-mono">{{ n.interface }} → {{ n.name }}</span>
          </UFormField>
          <UFormField v-for="h in st.hosts" :key="h.name" :label="h.name" :ui="inlineField">
            <div class="flex items-center gap-2">
              <span v-if="h.error" class="text-error">{{ h.error }}</span>
              <span v-else-if="h.renamed">renamed</span>
              <span v-else-if="h.rebooted" class="text-warning">rebooted, NICs not renamed</span>
              <span v-else>waiting for its reboot</span>
              <UButton
                v-if="auth.isAdmin && !h.renamed"
                size="xs"
                color="warning"
                variant="outline"
                icon="i-lucide-power"
                label="Reboot"
                @click="reboot(h.name)"
              />
            </div>
          </UFormField>
          <UFormField v-if="st.error" label="Commit" :ui="inlineField">
            <span class="text-error">{{ st.error }} (tried again)</span>
          </UFormField>
          <UFormField label="Started" :ui="inlineField"
            >{{ st.started }} by {{ st.user }}</UFormField
          >
        </div>
      </template>
      <template #footer>
        <div class="flex w-full justify-end gap-2">
          <UButton color="neutral" variant="outline" @click="open = false">Close</UButton>
          <UButton
            v-if="auth.isAdmin && !anyRebooted"
            color="error"
            variant="outline"
            :loading="busy"
            @click="cancel"
            >Cancel the rename</UButton
          >
        </div>
      </template>
    </UModal>
  </div>
</template>
