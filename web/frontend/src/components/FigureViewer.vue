<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// FigureViewer: a figure of the Help page's book on the whole screen, to
// read a wide diagram: the wheel or a pinch zooms where it points, a drag
// pans, a double-click zooms in; + and - zoom, 0 fits, Escape closes. The
// image is laid out at its zoomed size, not scaled, so an SVG stays sharp.
import { nextTick, onBeforeUnmount, ref, watch } from 'vue'

const open = defineModel('open', { type: Boolean, default: false })
const props = defineProps({
  src: { type: String, default: '' },
  caption: { type: String, default: '' },
})

const stage = ref(null)
const scale = ref(1)
const x = ref(0)
const y = ref(0)
// The image's own size: an SVG's width and height, else its viewBox's.
const size = ref({ w: 0, h: 0 })

async function measure(src) {
  try {
    const text = await (await fetch(src)).text()
    const tag = text.match(/<svg\b[^>]*>/)?.[0] ?? ''
    const attr = (n) => tag.match(new RegExp(`\\s${n}="([^"]*)"`))?.[1]
    const w = parseFloat(attr('width'))
    const h = parseFloat(attr('height'))
    if (w > 0 && h > 0 && !/%/.test(attr('width'))) return { w, h }
    const vb = attr('viewBox')
      ?.trim()
      .split(/[\s,]+/)
      .map(Number)
    if (vb?.length === 4 && vb[2] > 0 && vb[3] > 0) return { w: vb[2], h: vb[3] }
  } catch {
    // not an SVG we can read: the image's natural size below
  }
  return null
}

async function onLoad(e) {
  const img = e.target
  size.value = (await measure(props.src)) ?? {
    w: img.naturalWidth || 800,
    h: img.naturalHeight || 600,
  }
  fit()
}

function fit() {
  const el = stage.value
  if (!el || !size.value.w) return
  const { clientWidth: W, clientHeight: H } = el
  scale.value = Math.min(W / size.value.w, H / size.value.h) * 0.95
  x.value = (W - size.value.w * scale.value) / 2
  y.value = (H - size.value.h * scale.value) / 2
}

function actual() {
  const el = stage.value
  if (!el) return
  zoomAt(el.clientWidth / 2, el.clientHeight / 2, 1 / scale.value)
}

// zoomAt zooms by f keeping the point (px, py) of the stage where it is.
function zoomAt(px, py, f) {
  const s = Math.min(20, Math.max(0.05, scale.value * f))
  x.value = px - (px - x.value) * (s / scale.value)
  y.value = py - (py - y.value) * (s / scale.value)
  scale.value = s
}

function center(f) {
  const el = stage.value
  if (el) zoomAt(el.clientWidth / 2, el.clientHeight / 2, f)
}

function local(e) {
  const r = stage.value.getBoundingClientRect()
  return [e.clientX - r.left, e.clientY - r.top]
}

function onWheel(e) {
  e.preventDefault()
  const [px, py] = local(e)
  zoomAt(px, py, Math.exp(-e.deltaY * (e.deltaMode ? 0.05 : 0.0015)))
}

function onDblClick(e) {
  const [px, py] = local(e)
  zoomAt(px, py, 2)
}

// The pointers down: one pans, two pinch.
const pointers = new Map()
let pinch = null
function pinchOf() {
  const [a, b] = [...pointers.values()]
  return { d: Math.hypot(a.x - b.x, a.y - b.y), mx: (a.x + b.x) / 2, my: (a.y + b.y) / 2 }
}
function onDown(e) {
  stage.value.setPointerCapture(e.pointerId)
  const [px, py] = local(e)
  pointers.set(e.pointerId, { x: px, y: py })
  pinch = pointers.size === 2 ? pinchOf() : null
}
function onMove(e) {
  const p = pointers.get(e.pointerId)
  if (!p) return
  const [px, py] = local(e)
  if (pointers.size === 1) {
    x.value += px - p.x
    y.value += py - p.y
  }
  p.x = px
  p.y = py
  if (pointers.size === 2 && pinch) {
    const now = pinchOf()
    x.value += now.mx - pinch.mx
    y.value += now.my - pinch.my
    if (pinch.d > 0) zoomAt(now.mx, now.my, now.d / pinch.d)
    pinch = now
  }
}
function onUp(e) {
  pointers.delete(e.pointerId)
  pinch = pointers.size === 2 ? pinchOf() : null
}

function onKey(e) {
  if (!open.value || e.ctrlKey || e.metaKey || e.altKey) return
  if (e.key === 'Escape') open.value = false
  else if (e.key === '+' || e.key === '=') center(1.25)
  else if (e.key === '-') center(0.8)
  else if (e.key === '0') fit()
  else return
  e.preventDefault()
}

watch(open, async (o) => {
  if (o) {
    window.addEventListener('keydown', onKey)
    await nextTick()
    fit()
  } else {
    window.removeEventListener('keydown', onKey)
    pointers.clear()
  }
})
onBeforeUnmount(() => window.removeEventListener('keydown', onKey))
</script>

<template>
  <UModal
    v-model:open="open"
    fullscreen
    :dismissible="false"
    :title="caption"
    :close="false"
    :ui="{ body: 'p-0 sm:p-0 overflow-hidden' }"
  >
    <template #header>
      <div class="flex w-full items-center gap-2">
        <div class="min-w-0 flex-1 truncate text-sm font-medium" :title="caption">
          {{ caption }}
        </div>
        <UButton
          icon="i-lucide-zoom-out"
          color="neutral"
          variant="ghost"
          title="Zoom out (-)"
          aria-label="Zoom out"
          @click="center(0.8)"
        />
        <span class="w-12 text-center font-mono text-xs text-muted">
          {{ Math.round(scale * 100) }}%
        </span>
        <UButton
          icon="i-lucide-zoom-in"
          color="neutral"
          variant="ghost"
          title="Zoom in (+)"
          aria-label="Zoom in"
          @click="center(1.25)"
        />
        <UButton
          icon="i-lucide-shrink"
          color="neutral"
          variant="ghost"
          title="Fit to the screen (0)"
          aria-label="Fit to the screen"
          @click="fit"
        />
        <UButton label="1:1" color="neutral" variant="ghost" title="Actual size" @click="actual" />
        <UButton
          icon="i-lucide-x"
          color="neutral"
          variant="ghost"
          title="Close (Escape)"
          aria-label="Close"
          @click="open = false"
        />
      </div>
    </template>
    <template #body>
      <div
        ref="stage"
        class="relative h-full w-full cursor-grab touch-none overflow-hidden select-none active:cursor-grabbing"
        @wheel="onWheel"
        @dblclick="onDblClick"
        @pointerdown="onDown"
        @pointermove="onMove"
        @pointerup="onUp"
        @pointercancel="onUp"
      >
        <img
          v-if="src"
          :src="src"
          :alt="caption"
          draggable="false"
          class="absolute top-0 left-0 max-w-none"
          :style="{
            left: `${x}px`,
            top: `${y}px`,
            width: `${size.w * scale}px`,
            height: `${size.h * scale}px`,
          }"
          @load="onLoad"
        />
      </div>
    </template>
  </UModal>
</template>
