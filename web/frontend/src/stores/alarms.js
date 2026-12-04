// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { defineStore } from 'pinia'
import { api } from '@/api'
import { errMsg } from '@/api/http'

// The open alarms of every firewall the user sees (the Notification
// Center), polled for the top bar's bell and shared with the Alarms page.
const POLL_MS = 30000

const rank = { info: 0, warning: 1, error: 2, critical: 3 }

let timer = null

export const useAlarmStore = defineStore('alarms', {
  state: () => ({
    list: [],
    // Firewalls whose agent didn't answer.
    errors: [],
    error: null,
    loaded: false,
  }),
  getters: {
    // Unacknowledged: what the bell counts (a clear alarm is never
    // acknowledged, so it counts while open).
    unacked: (s) => s.list.filter((a) => !a.acked),
    // The worst severity of those.
    worst() {
      return this.unacked.reduce(
        (w, a) => ((rank[a.severity] ?? 0) > (rank[w] ?? -1) ? a.severity : w),
        null,
      )
    },
  },
  actions: {
    async refresh() {
      try {
        const r = await api.alarms()
        this.list = r.alarms ?? []
        this.errors = r.errors ?? []
        this.error = null
      } catch (err) {
        this.error = errMsg(err)
      }
      this.loaded = true
    },
    // act acknowledges (op ack) or clears (op clear) an alarm and takes
    // the alarms the answer lists.
    async act(op, alarm) {
      const r = await api.alarmAction(op, alarm)
      this.list = r.alarms ?? []
      this.errors = r.errors ?? []
    },
    start() {
      if (timer) return
      this.refresh()
      timer = setInterval(() => this.refresh(), POLL_MS)
    },
    stop() {
      clearInterval(timer)
      timer = null
    },
  },
})

// severityColor is a severity's colour in badges.
export function severityColor(s) {
  return { critical: 'error', error: 'error', warning: 'warning' }[s] ?? 'neutral'
}
