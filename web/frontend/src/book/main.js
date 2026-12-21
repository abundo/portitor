// SPDX-FileCopyrightText: 2026 The Portitor contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

// The online user guide (book.html, published by dev/book-publish.py): the
// GUI's Help page in a frame of its own, with no login and no API. Its paths
// are the chapters' at BASE (HELP is empty here).
import { createApp } from 'vue'
import { createRouter, createWebHistory } from 'vue-router'
import { _api } from '@iconify/vue'
import ui from '@nuxt/ui/vue-plugin'

import BookApp from './BookApp.vue'
import { BASE } from '@/utils/base'

import '@/assets/tailwind.css'

// Icons are bundled at build time (vite.config.js); never fetch any.
_api.setFetch(async () => new Response('{}', { status: 404 }))

const router = createRouter({
  history: createWebHistory(BASE),
  routes: [{ path: '/:doc?', component: () => import('@/views/HelpPage.vue') }],
})

const app = createApp(BookApp)
app.use(router)
app.use(ui)
app.mount('#app')
