// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

import { createReadStream, readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath, URL } from 'node:url'

import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'
import ui from '@nuxt/ui/vite'

// Wiregasm (Wireshark in WebAssembly, GPL-2.0-or-later, for the packet
// capture page) is copied as it is from the npm package into the build's
// wiregasm/<version>/, with its LICENSE and a SOURCE note in wiregasm/; the dev
// server serves the package's copy at the same path. The capture worker loads
// it from there (__WIREGASM_DIR__). The version in the path lets browsers keep
// the files (cacheControl in web/server.go).
const wiregasmPkg = fileURLToPath(new URL('./node_modules/@goodtools/wiregasm', import.meta.url))
const { version, license } = JSON.parse(readFileSync(join(wiregasmPkg, 'package.json')))
const wiregasmDir = `wiregasm/${version}/`
const wiregasmFiles = ['wiregasm.js', 'wiregasm.wasm.gz', 'wiregasm.data.gz']
function wiregasm() {
  return {
    name: 'portitor-wiregasm',
    configureServer(server) {
      server.middlewares.use(`/${wiregasmDir}`, (req, res, next) => {
        const name = req.url.replace(/^\//, '').split('?')[0]
        if (!wiregasmFiles.includes(name)) return next()
        res.setHeader(
          'Content-Type',
          name.endsWith('.js') ? 'text/javascript' : 'application/octet-stream',
        )
        createReadStream(join(wiregasmPkg, 'dist', name)).pipe(res)
      })
    },
    generateBundle() {
      for (const name of wiregasmFiles) {
        this.emitFile({
          type: 'asset',
          fileName: wiregasmDir + name,
          source: readFileSync(join(wiregasmPkg, 'dist', name)),
        })
      }
      this.emitFile({
        type: 'asset',
        fileName: 'wiregasm/LICENSE',
        source: readFileSync(join(wiregasmPkg, 'LICENSE')),
      })
      this.emitFile({
        type: 'asset',
        fileName: 'wiregasm/SOURCE',
        source:
          `Wiregasm ${version}, Wireshark compiled to WebAssembly, licensed under\n` +
          `${license} (LICENSE). Source: https://github.com/good-tools/wiregasm\n` +
          `(tag v${version}).\n`,
      })
    },
  }
}

// The online book (vite build --mode book, dev/book.sh): book.html alone,
// written as index.html and once more per chapter, <chapter>/index.html with
// the chapter's title, so a link to a chapter works on a host that serves
// files only (GitHub Pages). Each page's <base> is relative (./ or ../), so
// the same files work in any folder.
const docsDir = fileURLToPath(new URL('../../docs', import.meta.url))
function bookPages() {
  return {
    name: 'portitor-book-pages',
    // After vite's own HTML plugin, which emits book.html.
    enforce: 'post',
    generateBundle(_, bundle) {
      const page = bundle['book.html']
      if (!page) return
      delete bundle['book.html']
      const html = String(page.source)
      const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;')
      const at = (title, base) =>
        html
          .replace('<base href="./">', `<base href="${base}">`)
          .replace(
            /<title>([^<]*)<\/title>/,
            (_, t) => `<title>${esc(title ? `${title} · ${t}` : t)}</title>`,
          )
      this.emitFile({ type: 'asset', fileName: 'index.html', source: at('', './') })
      this.emitFile({ type: 'asset', fileName: 'book/index.html', source: at('', '../') })
      for (const f of readdirSync(docsDir).filter((f) => f.endsWith('.md'))) {
        const slug = f.replace(/\.md$/, '')
        if (slug === 'book') continue
        const title = readFileSync(join(docsDir, f), 'utf8').match(/^# (.+)$/m)?.[1] ?? slug
        this.emitFile({ type: 'asset', fileName: `${slug}/index.html`, source: at(title, '../') })
      }
    },
  }
}

export default defineConfig(({ mode }) => ({
  // Relative, under index.html's <base> (BASE in utils/base.js).
  base: './',
  define: { __WIREGASM_DIR__: JSON.stringify(wiregasmDir) },
  plugins: [
    vue(),
    mode === 'book' ? bookPages() : wiregasm(),
    ui({
      // Bundle every icon used in src/ at build time; main.js disables
      // Iconify's network API, so nothing is fetched at runtime.
      icon: { clientBundle: { scan: true } },
      ui: {
        colors: { primary: 'emerald', neutral: 'zinc' },
        // Compact tables, so more rows fit on the screen (AGENTS.md).
        table: { slots: { th: 'px-2 py-1.5', td: 'px-2 py-1' } },
      },
    }),
  ],
  resolve: {
    alias: { '@': fileURLToPath(new URL('./src', import.meta.url)) },
  },
  build:
    mode === 'book'
      ? {
          outDir: '../../build/book',
          emptyOutDir: true,
          rollupOptions: {
            input: { book: fileURLToPath(new URL('./book.html', import.meta.url)) },
          },
        }
      : {
          // Straight into the directory portitor-web serves (and embeds).
          outDir: '../static',
          emptyOutDir: true,
          // Two pages: the firewall's GUI (index.html, portitor-config) and
          // portitor-web's own (portal.html, the portal), sharing the chunks.
          rollupOptions: {
            input: {
              index: fileURLToPath(new URL('./index.html', import.meta.url)),
              portal: fileURLToPath(new URL('./portal.html', import.meta.url)),
            },
          },
        },
  server: {
    // The Help page bundles ../../docs (src/docs.js).
    fs: { allow: ['.', '../../docs'] },
    proxy: {
      '/api': { target: 'http://127.0.0.1:8080', changeOrigin: true, ws: true },
      // portitor-web's API, for portal.html under the dev server.
      '/portal/v1': { target: 'http://127.0.0.1:8080', changeOrigin: true },
    },
  },
}))
