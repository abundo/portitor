<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<!-- Notifications → Logs: the log panel's logs (the agent's log, logged
     packets, DNS queries, IDS alerts and events) as a page, each with its
     filter. It shares the bottom panel's lines, with a tab of its own. -->
<script setup>
import AppLogPanel from '@/layout/AppLogPanel.vue'
</script>

<template>
  <div class="flex h-[calc(100vh-9rem)] min-h-96 flex-col">
    <AppLogPanel embedded />
  </div>
</template>
