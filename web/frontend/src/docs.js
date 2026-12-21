// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The user documentation in docs/*.md, bundled at build time for the Help
// page as a book: parts (TOPICS) of chapters, numbered in that order. Each
// chapter is shown under /help/<file name without .md> (HELP); /help/book is
// the whole book on one page (BOOK), so no doc may be named book.md.

const files = import.meta.glob('../../../docs/*.md', {
  query: '?raw',
  import: 'default',
  eager: true,
})

export const BOOK = 'book'

// HELP is the chapters' path under BASE: help/ in the GUI, nothing in the
// online book (book.html, its <meta name="portitor-book">).
export const HELP = document.querySelector('meta[name="portitor-book"]') ? '' : 'help/'

// TOPICS groups the docs as the main menu (AppMenu.vue) groups the pages;
// a doc not listed here goes under Other, by title.
const TOPICS = [
  {
    label: 'Get started',
    children: ['install', 'first-firewall', 'vpn', 'backup', 'updates', 'troubleshooting'],
  },
  { label: 'Firewall clusters', children: ['cluster', 'cluster-runbook'] },
  {
    label: 'Using Portitor',
    children: [
      'gui',
      'portitor-manager',
      'cli',
      'notifications',
      'directory',
      'integrity',
      'hardening',
    ],
  },
  { label: 'Firewall', children: ['rules', 'shaping', 'crowdsec', 'blocklists', 'ids'] },
  { label: 'VPN', children: ['openvpn', 'ipsec', 'tunnels'] },
  { label: 'Services', children: ['certificates', 'dns-blocklists', 'ntp', 'snmp', 'syslog'] },
  {
    label: 'Advanced networking',
    children: ['nat64', 'vxlan', 'vrf', 'policy-routing', 'bfd', 'vrrp', 'isis', 'ospf', 'bgp'],
  },
]

const ROMAN = ['I', 'II', 'III', 'IV', 'V', 'VI', 'VII', 'VIII', 'IX', 'X', 'XI', 'XII']

const all = Object.entries(files)
  .map(([path, markdown]) => {
    const slug = path.split('/').pop().replace(/\.md$/, '')
    const title = markdown.match(/^# (.+)$/m)?.[1] ?? slug
    return { slug, title, markdown }
  })
  .filter((d) => d.slug !== BOOK)
const bySlug = new Map(all.map((d) => [d.slug, d]))

// parts: [{ label, numeral, chapters }]; chapters: every chapter in book
// order, each { slug, title, markdown, number, part }.
export const parts = []
export const chapters = []
{
  const used = new Set()
  const groups = TOPICS.map((t) => ({ label: t.label, slugs: t.children }))
  const rest = all
    .filter((d) => !TOPICS.some((t) => t.children.includes(d.slug)))
    .sort((a, b) => a.title.localeCompare(b.title))
    .map((d) => d.slug)
  if (rest.length) groups.push({ label: 'Other', slugs: rest })
  for (const g of groups) {
    const part = { label: g.label, numeral: ROMAN[parts.length] ?? '', chapters: [] }
    for (const slug of g.slugs) {
      const d = bySlug.get(slug)
      if (!d || used.has(slug)) continue
      used.add(slug)
      const ch = { ...d, number: chapters.length + 1, part }
      part.chapters.push(ch)
      chapters.push(ch)
    }
    if (part.chapters.length) parts.push(part)
  }
}

// The docs' images (docs/*.svg), by file name: their URLs in the build. A
// diagram's dark version is <name>-dark.svg beside it (make docs-diagrams).
const images = import.meta.glob('../../../docs/*.svg', {
  query: '?url',
  import: 'default',
  eager: true,
})
export const docImages = Object.fromEntries(
  Object.entries(images).map(([path, url]) => [path.split('/').pop(), url]),
)
