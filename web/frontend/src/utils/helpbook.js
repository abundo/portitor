// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The Help page's book (docs.js) as HTML: a chapter's headings numbered
// (9, 9.1, 9.1.1), its images as numbered figures with their dark version,
// GitHub's callouts (> [!NOTE]) as boxes, links between the docs kept in the
// GUI; and the search over every chapter's sections. Rendering is a pure
// function of the bundled docs, so its results are kept.

import { Marked } from 'marked'
import { BOOK, HELP, chapters, docImages } from '@/docs'
import { BASE } from '@/utils/base'

// Links to the repository's other files: to the release's tag when the build
// names it (VITE_DOCS_REF, the online book), else to main.
const REPO = `https://github.com/abundo/portitor/blob/${import.meta.env.VITE_DOCS_REF || 'main'}/`
const bySlug = new Map(chapters.map((c) => [c.slug, c]))
export const esc = (s) =>
  String(s).replace(/&/g, '&amp;').replace(/"/g, '&quot;').replace(/</g, '&lt;')

// slug makes a heading's id the way GitHub does, so links to #sections
// work here as there.
const slug = (text) =>
  text
    .toLowerCase()
    .trim()
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s/g, '-')

const CALLOUTS = {
  NOTE: 'Note',
  TIP: 'Tip',
  IMPORTANT: 'Important',
  WARNING: 'Warning',
  CAUTION: 'Caution',
}

// ctx is the chapter being rendered: its numbering, figures and ids.
let ctx = null

const marked = new Marked({
  renderer: {
    heading({ tokens, depth }) {
      const text = this.parser.parseInline(tokens)
      const plain = this.parser.parseInline(tokens, this.parser.textRenderer)
      let id = slug(plain)
      const n = ctx.seen.get(id) ?? 0
      ctx.seen.set(id, n + 1)
      if (n) id += `-${n}`
      let number = ''
      if (depth === 1 && !ctx.titled) {
        ctx.titled = true
        number = String(ctx.chapter.number)
      } else if (depth === 2 || depth === 3) {
        if (depth === 2) ctx.counts = [ctx.counts[0] + 1, 0]
        else ctx.counts[1]++
        number = [ctx.chapter.number, ...ctx.counts.slice(0, depth - 1)].join('.')
      }
      ctx.headings.push({ id: ctx.prefix + id, text: plain, depth, number })
      const num = number ? `<span class="doc-num">${number}</span> ` : ''
      return `<h${depth} id="${esc(ctx.prefix + id)}">${num}${text}</h${depth}>\n`
    },
    link({ href, tokens }) {
      const text = this.parser.parseInline(tokens)
      const doc = href.match(/^(?:\.\/)?(?:\.\.\/docs\/)?([\w-]+)\.md(?:#(.*))?$/)
      const local = href.match(/^#(.*)$/)
      if ((doc && bySlug.has(doc[1])) || local) {
        const target = doc ? doc[1] : ctx.chapter.slug
        const hash = (doc ? doc[2] : local[1]) ?? ''
        return `<a href="${BASE}${HELP}${target}${hash ? '#' + esc(hash) : ''}" data-help="${target}" data-hash="${esc(hash)}">${text}</a>`
      }
      if (!/^[a-z]+:/i.test(href)) {
        href =
          REPO + new URL(href, 'http://x/docs/').pathname.slice(1) + (href.match(/#.*/)?.[0] ?? '')
      }
      return `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${text}</a>`
    },
    // A paragraph of an image alone is a figure (a <figure> can't be in a <p>).
    paragraph({ tokens }) {
      const t = tokens.filter((t) => !(t.type === 'text' && !t.raw.trim()))
      if (t.length === 1 && t[0].type === 'image') return this.parser.parseInline(t) + '\n'
      return `<p>${this.parser.parseInline(tokens)}</p>\n`
    },
    // An image of docs/ by its file name, numbered, its alt text the caption;
    // a click opens it in the figure viewer (data-figure).
    image({ href, text }) {
      const name = href.replace(/^(?:\.\/)?(?:\.\.\/docs\/)?/, '')
      const url = docImages[name]
      if (!url) return esc(text)
      const dark = docImages[name.replace(/\.svg$/, '-dark.svg')]
      const n = `${ctx.chapter.number}.${++ctx.figures}`
      const img = (src, cls) => `<img src="${esc(src)}" alt="${esc(text)}" class="${cls}">`
      const imgs = dark ? img(url, 'doc-light') + img(dark, 'doc-dark') : img(url, '')
      return (
        `<figure class="doc-figure" id="${ctx.prefix}figure-${n.replace('.', '-')}">` +
        `<button type="button" class="doc-figure-open" title="Click to zoom" data-figure="${esc(url)}"` +
        `${dark ? ` data-figure-dark="${esc(dark)}"` : ''} data-caption="Figure ${n}: ${esc(text)}">` +
        `${imgs}<span class="doc-figure-hint">Click to zoom</span></button>` +
        `<figcaption><span class="doc-fignum">Figure ${n}</span> ${esc(text)}</figcaption></figure>\n`
      )
    },
    // GitHub's alerts: a quote whose first line is [!NOTE] (TIP, IMPORTANT,
    // WARNING, CAUTION) is a box with that title.
    blockquote({ tokens }) {
      let body = this.parser.parse(tokens)
      const m = body.match(/^<p>\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*/)
      if (!m) return `<blockquote>\n${body}</blockquote>\n`
      body = ('<p>' + body.slice(m[0].length)).replace(/^<p><\/p>\n?/, '')
      const kind = m[1].toLowerCase()
      return `<div class="doc-callout doc-callout-${kind}"><div class="doc-callout-title">${CALLOUTS[m[1]]}</div>\n${body}</div>\n`
    },
  },
})

// render(chapter, inBook) gives { html, headings: [{ id, text, depth,
// number }] }; inBook prefixes the ids with the chapter's slug, for the
// whole book on one page.
const cache = new Map()
export function render(chapter, inBook = false) {
  const key = (inBook ? BOOK + ':' : '') + chapter.slug
  let r = cache.get(key)
  if (!r) {
    ctx = {
      chapter,
      prefix: inBook ? `${chapter.slug}--` : '',
      seen: new Map(),
      headings: [],
      counts: [0, 0],
      figures: 0,
      titled: false,
    }
    const html = marked.parse(chapter.markdown)
    r = { html, headings: ctx.headings }
    ctx = null
    cache.set(key, r)
  }
  return r
}

// The sections of every chapter, for the search: { chapter, id, number,
// title, text }, the text in lower case beside it. Made at the first search.
let index = null
function sections() {
  if (index) return index
  index = []
  const parser = new DOMParser()
  for (const chapter of chapters) {
    const body = parser.parseFromString(render(chapter).html, 'text/html').body
    let cur = null
    for (const el of body.children) {
      if (/^H[1-6]$/.test(el.tagName)) {
        const number = el.querySelector('.doc-num')?.textContent ?? ''
        const title = el.textContent.slice(number ? number.length + 1 : 0)
        cur = { chapter, id: el.id, number, title, text: '' }
        index.push(cur)
      } else if (cur) {
        cur.text += ' ' + el.textContent.replace(/\s+/g, ' ').trim()
      }
    }
  }
  for (const s of index) {
    s.text = s.text.trim()
    s.lower = (s.chapter.title + ' ' + s.title + ' ' + s.text).toLowerCase()
    s.lowerTitle = s.title.toLowerCase()
  }
  return index
}

// search(query) gives the sections that hold every word typed, the ones
// whose title holds them first, at most limit; each with a snippet of HTML
// that marks the words.
export function search(query, limit = 50) {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean)
  if (!words.length) return []
  const hits = []
  for (const s of sections()) {
    if (!words.every((w) => s.lower.includes(w))) continue
    const score = words.filter((w) => s.lowerTitle.includes(w)).length
    hits.push({ s, score })
  }
  hits.sort((a, b) => b.score - a.score)
  return hits.slice(0, limit).map(({ s }) => ({
    slug: s.chapter.slug,
    chapter: s.chapter,
    id: s.id,
    number: s.number,
    title: s.title,
    snippet: snippet(s.text, words),
  }))
}

function snippet(text, words) {
  const lower = text.toLowerCase()
  let at = -1
  for (const w of words) {
    at = lower.indexOf(w)
    if (at >= 0) break
  }
  const start = Math.max(0, at - 50)
  let part = text.slice(start, start + 160)
  part = (start ? '…' : '') + part + (start + 160 < text.length ? '…' : '')
  const re = new RegExp(
    `(${words.map((w) => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')).join('|')})`,
    'gi',
  )
  return part
    .split(re)
    .map((p, i) => (i % 2 ? `<mark>${esc(p)}</mark>` : esc(p)))
    .join('')
}
