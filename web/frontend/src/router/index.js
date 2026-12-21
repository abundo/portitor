// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { createRouter, createWebHistory } from 'vue-router'
import AppLayout from '@/layout/AppLayout.vue'
import { useAuthStore } from '@/stores/auth'
import { confirmDiscard } from '@/composables/useFormGuard'
import { BASE } from '@/utils/base'

const router = createRouter({
  history: createWebHistory(BASE),
  routes: [
    {
      path: '/login',
      name: 'login',
      component: () => import('@/views/LoginPage.vue'),
      meta: { public: true },
    },
    {
      path: '/',
      component: AppLayout,
      children: [
        { path: '', name: 'dashboard', component: () => import('@/views/DashboardPage.vue') },
        { path: 'virtual-firewalls', component: () => import('@/views/InstancesPage.vue') },
        { path: 'links', component: () => import('@/views/LinksPage.vue') },
        { path: 'interfaces', component: () => import('@/views/InterfacesPage.vue') },
        { path: 'neighbours', component: () => import('@/views/NeighboursPage.vue') },
        { path: 'routing', component: () => import('@/views/RoutingPage.vue') },
        { path: 'static-routes', component: () => import('@/views/RoutesPage.vue') },
        { path: 'policy-routes', component: () => import('@/views/PolicyRoutesPage.vue') },
        { path: 'routing-objects', component: () => import('@/views/RoutingObjectsPage.vue') },
        { path: 'vrf', component: () => import('@/views/VrfPage.vue') },
        { path: 'bgp', component: () => import('@/views/BgpPage.vue') },
        { path: 'isis', component: () => import('@/views/IsisPage.vue') },
        { path: 'ospf', component: () => import('@/views/OspfPage.vue') },
        { path: 'vrrp', component: () => import('@/views/VrrpPage.vue') },
        { path: 'bfd', component: () => import('@/views/BfdPage.vue') },
        { path: 'nat64', component: () => import('@/views/Nat64Page.vue') },
        { path: 'ntp', component: () => import('@/views/NtpPage.vue') },
        { path: 'snmp', component: () => import('@/views/SnmpPage.vue') },
        { path: 'ids', component: () => import('@/views/IdsPage.vue') },
        { path: 'notifications', component: () => import('@/views/AlarmsPage.vue') },
        { path: 'notifications/events', component: () => import('@/views/EventsPage.vue') },
        { path: 'notifications/logs', component: () => import('@/views/LogsPage.vue') },
        {
          path: 'notifications/settings',
          component: () => import('@/views/NotificationSettingsPage.vue'),
        },
        { path: 'syslog', component: () => import('@/views/SyslogPage.vue') },
        { path: 'hosts-prefixes', component: () => import('@/views/HostsPrefixesPage.vue') },
        { path: 'interface-zones', component: () => import('@/views/InterfaceZonesPage.vue') },
        { path: 'rules', component: () => import('@/views/RulesPage.vue') },
        { path: 'services', component: () => import('@/views/ServicesPage.vue') },
        {
          path: 'options',
          component: () => import('@/views/OptionsPage.vue'),
          meta: { admin: true },
        },
        { path: 'rate-limits', component: () => import('@/views/RateLimitsPage.vue') },
        { path: 'nat', redirect: '/rules' },
        {
          path: 'connections',
          component: () => import('@/views/ConnectionsPage.vue'),
          meta: { deployer: true },
        },
        { path: 'dns', component: () => import('@/views/DnsPage.vue') },
        { path: 'dns/zones/:id', component: () => import('@/views/DnsZoneDetailPage.vue') },
        { path: 'dns/dynamic/:id', component: () => import('@/views/DnsDynamicZonePage.vue') },
        { path: 'dns-templates', redirect: { path: '/dns', query: { tab: 'templates' } } },
        { path: 'dhcp', component: () => import('@/views/DhcpPage.vue') },
        { path: 'wireguard', component: () => import('@/views/WireguardPage.vue') },
        { path: 'openvpn', component: () => import('@/views/OpenvpnPage.vue') },
        { path: 'ipsec', component: () => import('@/views/IpsecPage.vue') },
        { path: 'dns-update', redirect: '/dns' },
        { path: 'certificates', component: () => import('@/views/CertificatesPage.vue') },
        { path: 'acme-proxy', redirect: { path: '/certificates', query: { tab: 'proxy' } } },
        { path: 'scheduled-tasks', component: () => import('@/views/TasksPage.vue') },
        { path: 'deploy', component: () => import('@/views/DeployPage.vue') },
        {
          path: 'console',
          component: () => import('@/views/ConsolePage.vue'),
          meta: { admin: true },
        },
        {
          path: 'capture',
          component: () => import('@/views/CapturePage.vue'),
          meta: { deployer: true },
        },
        {
          path: 'connectivity',
          component: () => import('@/views/ConnectivityPage.vue'),
          meta: { deployer: true },
        },
        {
          path: 'traceroute',
          component: () => import('@/views/TracePage.vue'),
          meta: { deployer: true },
        },
        {
          path: 'iperf3',
          component: () => import('@/views/IperfPage.vue'),
          meta: { deployer: true },
        },
        {
          path: 'updates',
          component: () => import('@/views/UpdatesPage.vue'),
          meta: { admin: true },
        },
        {
          path: 'backup',
          component: () => import('@/views/BackupPage.vue'),
          meta: { admin: true },
        },
        {
          path: 'settings',
          component: () => import('@/views/SettingsPage.vue'),
          meta: { admin: true },
        },
        {
          path: 'firewalls',
          component: () => import('@/views/FirewallsPage.vue'),
          meta: { admin: true },
        },
        {
          path: 'mail',
          component: () => import('@/views/MailPage.vue'),
          meta: { admin: true },
        },
        {
          path: 'directory',
          component: () => import('@/views/DirectoryPage.vue'),
          meta: { admin: true, audit: true },
        },
        // The users and roles are in the directory's tree.
        { path: 'users', redirect: '/directory' },
        { path: 'roles', redirect: '/directory' },
        // flush: the Help page's columns scroll on their own (AppShell).
        {
          path: 'help/:doc?',
          component: () => import('@/views/HelpPage.vue'),
          meta: { flush: true },
        },
        { path: 'profile', component: () => import('@/views/ProfilePage.vue') },
        { path: 'profile/password', component: () => import('@/views/ChangePasswordPage.vue') },
      ],
    },
    {
      path: '/console/window',
      component: () => import('@/views/ConsoleWindowPage.vue'),
      meta: { admin: true },
    },
    {
      path: '/capture/window',
      component: () => import('@/views/CaptureWindowPage.vue'),
      meta: { deployer: true },
    },
    {
      path: '/servicelog/window',
      component: () => import('@/views/ServiceLogWindowPage.vue'),
      meta: { deployer: true },
    },
    { path: '/:pathMatch(.*)*', redirect: '/' },
  ],
})

router.beforeEach((to) => {
  const auth = useAuthStore()
  if (!to.meta.public && !auth.isAuthenticated) {
    return { name: 'login', query: to.fullPath !== '/' ? { next: to.fullPath } : {} }
  }
  if (to.name === 'login' && auth.isAuthenticated) return { name: 'dashboard' }
  if (auth.mustSetupTotp && to.path !== '/profile' && !to.meta.public) return { path: '/profile' }
  if (to.matched.some((r) => r.meta.admin) && !auth.isAdmin) {
    // An auditor reads the directory (users and roles) too.
    if (!(auth.readsAdmin && to.matched.some((r) => r.meta.audit))) return { name: 'dashboard' }
  }
  // An instance admin captures on their instances.
  if (to.matched.some((r) => r.meta.deployer) && !auth.canDeploy) return { name: 'dashboard' }
})

// Leaving a page with unsaved changes asks first; a query change keeps the
// page, and the login page comes after a logout or an expired session.
router.beforeEach(async (to, from) => {
  if (to.name === 'login' || to.path === from.path) return
  if (!(await confirmDiscard())) return false
})

export default router
