// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The portal's tabs: the Manager tab first ('' in active), then a tab per
// firewall opened, its GUI (/fw/<name>/) in an iframe that stays loaded while
// another tab shows. The manager's own host (this_host) has no tab: its GUI is
// the Manager tab's second view, in the place of the portal's own pages. Kept
// for the browser tab's session, so a reload opens them again.
import { computed, reactive, ref, watch } from 'vue'

const KEY = 'portal-tabs'

function restore() {
  const t = { open: [], active: '', host: null, hostOpened: false, hostShown: false }
  try {
    const kept = JSON.parse(sessionStorage.getItem(KEY) || '{}')
    if (Array.isArray(kept.open)) t.open = kept.open
    if (t.open.some((x) => x.name === kept.active)) t.active = kept.active
    if (kept.host?.name && kept.host?.path) {
      t.host = kept.host
      t.hostOpened = !!kept.hostOpened
      t.hostShown = t.hostOpened && !!kept.hostShown
    }
  } catch {
    // none kept
  }
  return t
}

// open: [{ name, path }]; active: a firewall's name, '' the Manager tab.
// host: the manager's own host { name, path }, null without one; hostOpened:
// its iframe is loaded; hostShown: the Manager tab shows it.
export const tabs = reactive(restore())

watch(
  tabs,
  () => {
    try {
      sessionStorage.setItem(KEY, JSON.stringify(tabs))
    } catch {
      // a convenience
    }
  },
  { deep: true },
)

// shown: the firewall whose GUI fills the page, '' the portal's own pages.
export const shown = computed(
  () => tabs.active || (tabs.hostShown && tabs.host ? tabs.host.name : ''),
)

// loaded: every iframe there is.
export const loaded = computed(() =>
  tabs.hostOpened && tabs.host ? [...tabs.open, tabs.host] : tabs.open,
)

// known: the portal's firewalls as last listed (/portal/v1/firewalls), set by
// whoever lists them. The manager's host is the one marked this_host.
export const known = ref([])

export function setKnown(rows) {
  known.value = rows
  const row = rows.find((r) => r.this_host)
  if (tabs.host?.name !== row?.name) {
    tabs.hostOpened = tabs.hostShown = false
    tabs.host = row ? { name: row.name, path: row.path } : null
  }
  if (!row) return
  // A tab of its own, kept from before it was known to be the host.
  const i = tabs.open.findIndex((t) => t.name === row.name)
  if (i < 0) return
  tabs.open.splice(i, 1)
  tabs.hostOpened = true
  if (tabs.active === row.name) show(row.name)
}

// canOpen: whether a listed firewall has a GUI to show now.
export function canOpen(r) {
  return r.kind === 'ha' ? !!r.hosts?.length : !r.error
}

function show(name) {
  if (tabs.host?.name === name) {
    tabs.active = ''
    tabs.hostShown = true
  } else {
    tabs.active = name
  }
}

// showManager shows the Manager tab as it was left, or its own pages when it
// is shown already: the way back from a host GUI that doesn't answer.
export function showManager() {
  if (tabs.active) tabs.active = ''
  else tabs.hostShown = false
}

// showOwn shows the portal's own pages.
export function showOwn() {
  tabs.active = ''
  tabs.hostShown = false
}

// openTab shows a firewall's GUI, loading it the first time; page is a page of
// it ('updates') to go to, asking about its unsaved changes first.
export async function openTab(name, path, page = '') {
  const isHost = tabs.host?.name === name
  const there = isHost ? tabs.hostOpened : tabs.open.some((t) => t.name === name)
  if (!there) {
    if (isHost) {
      tabs.host.path = path + page
      tabs.hostOpened = true
    } else {
      tabs.open.push({ name, path: path + page })
    }
  }
  show(name)
  if (there && page && (await mayClose(name)))
    frames.get(name)?.contentWindow?.location.assign(path + page)
}

// frames: the iframes by firewall name, set by the layout.
export const frames = new Map()

// mayClose asks a tab's GUI about its unsaved changes, shown first.
async function mayClose(name) {
  const w = frames.get(name)?.contentWindow
  if (!w?.portitorConfirmDiscard) return true
  show(name)
  try {
    return await w.portitorConfirmDiscard()
  } catch {
    return true
  }
}

export async function closeTab(name) {
  const before = tabs.active
  if (!(await mayClose(name))) return
  const i = tabs.open.findIndex((t) => t.name === name)
  if (i < 0) return
  tabs.open.splice(i, 1)
  if (tabs.active !== name) return
  // A tab closed from another one leaves that one shown.
  if (before !== name && (!before || tabs.open.some((t) => t.name === before))) tabs.active = before
  else tabs.active = tabs.open[Math.min(i, tabs.open.length - 1)]?.name ?? ''
}

// closeAll closes every tab (logout), false when one keeps its changes.
export async function closeAll() {
  // A copy: a tab may be closed while another's discard dialog is open.
  for (const t of loaded.value.slice()) if (!(await mayClose(t.name))) return false
  tabs.open.splice(0)
  tabs.hostOpened = false
  showOwn()
  return true
}
