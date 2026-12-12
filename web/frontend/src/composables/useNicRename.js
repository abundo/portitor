// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// Renaming a physical NIC (dev/design-nic-names.md): the firewall's
// rename-nic action, run on the configuration's firewall (the cluster's
// primary). The commit renames the NIC on the hosts.
import { computed } from 'vue'
import { config, path } from '@/api/config'
import { useInstanceStore } from '@/stores/instances'

export function useNicRename() {
  const instStore = useInstanceStore()
  // The firewall that holds the configuration: the one that is no
  // cluster's secondary.
  const primary = computed(() => instStore.firewalls.find((f) => !f.ha_primary_id) ?? null)
  const clustered = computed(() => instStore.firewalls.length > 1)
  const fwPath = () => path('system', ['firewall', primary.value?.name ?? ''])

  async function rename(iface, name, secondaryDevice) {
    const body = { interface: iface, name }
    if (secondaryDevice) body['secondary-device'] = secondaryDevice
    return config.action(fwPath(), 'rename-nic', body)
  }
  return { primary, clustered, rename }
}
