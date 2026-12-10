// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The pending NIC rename (dev/design-nic-names.md): the firewall's
// rename-nic, cancel-nic-rename and nic-rename-status actions, run on the
// configuration's firewall (the cluster's primary). One state for the top
// bar's badge and the interface form.
import { computed, ref } from 'vue'
import { config, path } from '@/api/config'
import { useInstanceStore } from '@/stores/instances'

const status = ref(null)
let timer = null
let users = 0

export function useNicRename() {
  const instStore = useInstanceStore()
  // The firewall that holds the configuration: the one that is no
  // cluster's secondary.
  const primary = computed(() => instStore.firewalls.find((f) => !f.ha_primary_id) ?? null)
  const clustered = computed(() => instStore.firewalls.length > 1)
  const fwPath = () => path('system', ['firewall', primary.value?.name ?? ''])
  const pending = computed(() => !!status.value?.pending)

  async function load() {
    if (!primary.value) return
    try {
      status.value = await config.view(fwPath(), 'nic-rename-status')
    } catch {
      // Away while a firewall reboots; the next poll tells.
    }
  }
  function schedule() {
    clearTimeout(timer)
    timer = setTimeout(
      async () => {
        await load()
        if (users > 0) schedule()
      },
      pending.value ? 10000 : 60000,
    )
  }
  function start() {
    users++
    if (users === 1) load().then(schedule)
  }
  function stop() {
    users = Math.max(0, users - 1)
    if (users === 0) clearTimeout(timer)
  }
  async function rename(iface, name, secondaryDevice) {
    const body = { interface: iface, name }
    if (secondaryDevice) body['secondary-device'] = secondaryDevice
    const res = await config.action(fwPath(), 'rename-nic', body)
    await load()
    schedule()
    return res
  }
  async function cancel() {
    const res = await config.action(fwPath(), 'cancel-nic-rename')
    await load()
    return res
  }
  return { status, pending, primary, clustered, load, start, stop, rename, cancel }
}
