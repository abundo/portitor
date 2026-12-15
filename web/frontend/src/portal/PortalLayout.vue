<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// The portal's frame: AppShell, as the firewall GUI's, with the portal's
// menu and user menu. Each firewall opened is in the menu's Firewalls: its GUI
// (/fw/<name>/) in an iframe in the page's place, kept loaded while another
// firewall or the portal's own pages show.
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { useToast } from '@nuxt/ui/composables'
import AppShell from '@/layout/AppShell.vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import { confirmDiscard } from '@/composables/useFormGuard'
import { portal, session } from './api'
import { closeAll, closeTab, frames, tabs } from './tabs'

const router = useRouter()
const toast = useToast()
const build = ref(null)
onMounted(async () => {
  try {
    build.value = await portal.version()
  } catch {
    // cosmetic
  }
})

// The session also ends while the page sits idle: look every minute.
const timer = setInterval(
  () => portal.session().then(() => session.user || router.push('/login')),
  60000,
)
watch(
  () => session.user,
  (u) => u || clearInterval(timer),
)

// A firewall's GUI found the portal's session gone: the portal's login.
function onMessage(e) {
  if (e.origin === window.location.origin && e.data?.portitor === 'portal-login')
    router.push('/login')
}
window.addEventListener('message', onMessage)
onBeforeUnmount(() => window.removeEventListener('message', onMessage))

function setFrame(name, el) {
  if (el) frames.set(name, el)
  else frames.delete(name)
}

// The menu: Firewalls first, portitor-manager's cards, then each firewall
// opened (its X closes it) under it; Admin, folded. A click on one of the
// portal's own pages shows them again, the same page too.
const own = () => (tabs.active = '')
const menu = computed(() => [
  {
    label: 'Firewalls',
    icon: 'i-lucide-layout-grid',
    to: '/',
    exact: true,
    active: tabs.active ? false : undefined,
    onSelect: own,
  },
  ...tabs.open.map((t) => ({
    label: t.name,
    icon: 'i-lucide-shield',
    class: 'ps-7',
    slot: 'opened',
    name: t.name,
    active: tabs.active === t.name,
    onSelect: () => (tabs.active = t.name),
  })),
  {
    label: 'Admin',
    icon: 'i-lucide-settings',
    value: 'admin',
    children: [
      {
        label: 'Firewalls',
        icon: 'i-lucide-server',
        to: '/admin/firewalls',
        active: tabs.active ? false : undefined,
        onSelect: own,
      },
      {
        label: 'Cluster witness',
        icon: 'i-lucide-scale',
        to: '/admin/witness',
        active: tabs.active ? false : undefined,
        onSelect: own,
      },
    ],
  },
])
// A page of the portal's own opened another way (a link, the back button).
watch(() => router.currentRoute.value.fullPath, own)

const userMenu = [
  [{ label: session.user, type: 'label' }],
  [
    {
      label: 'Log out',
      icon: 'i-lucide-log-out',
      onSelect: async () => {
        if (!(await confirmDiscard()) || !(await closeAll())) return
        await portal.logout()
        toast.clear?.()
        router.push('/login')
      },
    },
  ],
]
</script>

<template>
  <AppShell :build="build" :flush="tabs.active !== ''">
    <template #topbar>
      <UBadge
        color="neutral"
        variant="subtle"
        label="portitor-manager"
        class="hidden sm:inline-flex"
      />
      <div class="ml-auto flex items-center gap-2">
        <UTooltip text="Switch between dark and light mode">
          <UColorModeButton />
        </UTooltip>
        <UDropdownMenu :items="userMenu">
          <UButton icon="i-lucide-user" color="neutral" variant="ghost" aria-label="User menu" />
        </UDropdownMenu>
      </div>
    </template>
    <template #menu>
      <UNavigationMenu :items="menu" orientation="vertical" class="w-full">
        <template #opened-trailing="{ item }">
          <UButton
            icon="i-lucide-x"
            size="xs"
            color="neutral"
            variant="ghost"
            class="-my-1 ms-auto"
            :aria-label="`Close ${item.name}`"
            @click.stop.prevent="closeTab(item.name)"
          />
        </template>
      </UNavigationMenu>
    </template>
    <div v-show="tabs.active === ''" class="h-full">
      <router-view />
    </div>
    <iframe
      v-for="t in tabs.open"
      v-show="tabs.active === t.name"
      :key="t.name"
      :ref="(el) => setFrame(t.name, el)"
      :src="t.path"
      :title="`${t.name}'s GUI`"
      class="absolute inset-0 size-full border-0"
    />
  </AppShell>
  <ConfirmDialog />
</template>
