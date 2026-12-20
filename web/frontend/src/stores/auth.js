// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { defineStore } from 'pinia'
import { api } from '@/api'
import { useInstanceStore } from '@/stores/instances'
import { dateFormat } from '@/utils/time'

export const useAuthStore = defineStore('auth', {
  state: () => ({ user: null, loaded: false }),
  getters: {
    isAuthenticated: (s) => s.user !== null,
    // A global admin changes everything. A global viewer reads everything;
    // a user with role 'none' only the instances their roles grant.
    isAdmin: (s) => s.user?.role === 'admin',
    // replica: an HA secondary's portitor-config, whose configuration is a
    // read-only copy of the primary's (ReplicaBanner).
    replica: (s) => !!s.user?.replica,
    // An auditor ('audit') reads what an admin reads, the users, roles and
    // directory too, and changes nothing.
    readsAll: (s) => ['admin', 'viewer', 'audit'].includes(s.user?.role),
    readsAdmin: (s) => s.user?.role === 'admin' || s.user?.role === 'audit',
    // levelOf(name): 'admin', 'viewer' or '' on a virtual firewall (access
    // is by name). The server checks the same; this only hides what would
    // be refused.
    levelOf: (s) => (name) => {
      if (s.user?.role === 'admin') return 'admin'
      const level = (name && s.user?.access?.[name]) ?? ''
      if (s.user?.role === 'audit') return 'viewer'
      return level || (s.user?.role === 'viewer' ? 'viewer' : '')
    },
    // canEdit: an admin of the instance selected in the top bar.
    canEdit() {
      return !this.replica && this.levelOf(useInstanceStore().currentName) === 'admin'
    },
    // canDeploy: a global admin, or the admin of an instance (who deploys
    // just their instances).
    // mustSetupTotp: an admin requires two-factor login of the user, who
    // has not set it up; the server refuses everything else until then.
    mustSetupTotp: (s) => !!s.user?.totp_required && !s.user?.totp_enabled,
    canDeploy: (s) =>
      !s.user?.replica &&
      (s.user?.role === 'admin' || Object.values(s.user?.access ?? {}).includes('admin')),
  },
  actions: {
    // setUser keeps the user and applies their date format.
    setUser(u) {
      this.user = u
      dateFormat.value = u?.date_format || 'locale'
    },
    async fetchCurrentUser() {
      try {
        this.setUser(await api.me())
      } catch {
        this.setUser(null)
      } finally {
        this.loaded = true
      }
    },
    async login(username, password, remember, code) {
      this.setUser(await api.login(username, password, remember, code))
    },
    async updateProfile(body) {
      this.setUser(await api.updateMe(body))
    },
    async logout() {
      try {
        await api.logout()
      } finally {
        this.setUser(null)
      }
    },
  },
})
