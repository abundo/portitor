// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The user documentation in docs/*.md, bundled at build time for the Help
// page. Each document is shown under /help/<file name without .md>.

const files = import.meta.glob('../../../docs/*.md', {
  query: '?raw',
  import: 'default',
  eager: true,
})

// The installation guide first, then by title.
const FIRST = 'install'

export const docs = Object.entries(files)
  .map(([path, markdown]) => {
    const slug = path.split('/').pop().replace(/\.md$/, '')
    const title = markdown.match(/^# (.+)$/m)?.[1] ?? slug
    return { slug, title, markdown }
  })
  .sort((a, b) => (a.slug === FIRST ? -1 : b.slug === FIRST ? 1 : a.title.localeCompare(b.title)))

// The docs' images (docs/*.svg), by file name: their URLs in the build.
const images = import.meta.glob('../../../docs/*.svg', {
  query: '?url',
  import: 'default',
  eager: true,
})
export const docImages = Object.fromEntries(
  Object.entries(images).map(([path, url]) => [path.split('/').pop(), url]),
)
