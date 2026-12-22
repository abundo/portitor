<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// The portal's frame: the tab row (PortalTabs) over what the tab shows: the
// portal's own pages in AppShell, as the firewall GUI's, with the portal's
// menu and user menu, or a firewall's whole GUI (/fw/<name>/) in an iframe,
// kept loaded while another shows. One menu and one top bar at a time.
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRouter } from 'vue-router'
import { useToast } from '@nuxt/ui/composables'
import AppShell from '@/layout/AppShell.vue'
import ConfirmDialog from '@/components/ConfirmDialog.vue'
import { confirmDiscard } from '@/composables/useFormGuard'
import { portal, session } from './api'
import PortalTabs from './PortalTabs.vue'
import { closeAll, frames, loaded, openTab, setKnown, showOwn, shown, tabs } from './tabs'

const router = useRouter()
const toast = useToast()
const build = ref(null)
onMounted(async () => {
  try {
    build.value = await portal.version()
  } catch {
    // cosmetic
  }
  try {
    setKnown(await portal.firewalls())
  } catch {
    // The page listing them says so.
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

// A firewall's GUI found the portal's session gone: the portal's login. The
// host's GUI asks for the portal's own pages (utils/base.js).
function onMessage(e) {
  if (e.origin !== window.location.origin) return
  if (e.data?.portitor === 'portal-login') router.push('/login')
  if (e.data?.portitor === 'portal-home') showOwn()
}
window.addEventListener('message', onMessage)
onBeforeUnmount(() => window.removeEventListener('message', onMessage))

function setFrame(name, el) {
  if (el) frames.set(name, el)
  else frames.delete(name)
}

const shell = ref(null)
const menu = computed(() => [
  [
    { label: 'Firewalls', icon: 'i-lucide-layout-grid', to: '/', exact: true },
    {
      label: 'Admin',
      icon: 'i-lucide-settings',
      value: 'admin',
      children: [
        { label: 'Firewalls', icon: 'i-lucide-server', to: '/admin/firewalls' },
        { label: 'Cluster witness', icon: 'i-lucide-scale', to: '/admin/witness' },
      ],
    },
  ],
  // The manager's own host: its GUI in the place of these pages.
  ...(tabs.host
    ? [
        [
          {
            label: 'This host',
            icon: 'i-lucide-shield',
            trailingIcon: 'i-lucide-arrow-right',
            title: `${tabs.host.name}'s own configuration`,
            onSelect: () => {
              shell.value?.closeMenu()
              openTab(tabs.host.name, tabs.host.path)
            },
          },
        ],
      ]
    : []),
])
// A page of the portal's own opened another way (a link, the back button).
watch(() => router.currentRoute.value.fullPath, showOwn)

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
  <div class="flex h-screen flex-col overflow-hidden">
    <PortalTabs />
    <div class="relative min-h-0 flex-1">
      <div v-show="shown === ''" class="h-full">
        <AppShell ref="shell" fill state-key="portal.menu" :build="build">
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
                <UButton
                  icon="i-lucide-user"
                  color="neutral"
                  variant="ghost"
                  aria-label="User menu"
                />
              </UDropdownMenu>
            </div>
          </template>
          <template #menu>
            <UNavigationMenu :items="menu" orientation="vertical" class="w-full" />
          </template>
          <router-view />
        </AppShell>
      </div>
      <iframe
        v-for="t in loaded"
        v-show="shown === t.name"
        :key="t.name"
        :ref="(el) => setFrame(t.name, el)"
        :name="t.name === tabs.host?.name ? 'portitor-host' : undefined"
        :src="t.path"
        :title="`${t.name}'s GUI`"
        class="absolute inset-0 size-full border-0"
      />
    </div>
  </div>
  <ConfirmDialog />
</template>
