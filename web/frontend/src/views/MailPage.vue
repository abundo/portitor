<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<!-- Admin → Mail: the SMTP servers email targets send through (the
     configuration's notifications mail-server list). Committed like the
     rest; global admins change them. -->
<script setup>
import CrudPage from '@/components/CrudPage.vue'
import { treeApi } from '@/api/config'

const mailServers = treeApi(() => 'notifications/mail-server')
const securityItems = [
  { label: 'STARTTLS (port 587)', value: 'starttls' },
  { label: 'TLS (port 465)', value: 'tls' },
  { label: 'None: a local relay only', value: 'none' },
]
const mailColumns = [
  { key: 'name', label: 'Name' },
  { key: 'server', label: 'Server', class: 'font-mono', format: (m) => `${m.server}:${m.port}` },
  { key: 'security', label: 'Security' },
  { key: 'from', label: 'Sender' },
]
const mailFields = [
  { key: 'name', label: 'Name', required: true, disabled: (f) => !!f.id },
  { key: 'server', label: 'Server', required: true, placeholder: 'smtp.example.org' },
  { key: 'port', label: 'Port', type: 'number' },
  { key: 'security', label: 'Security', type: 'select', items: securityItems },
  { key: 'username', label: 'Username', hint: 'Empty: no login.' },
  { key: 'new_password', label: 'Password', type: 'password' },
  { key: 'from', label: 'Sender address', required: true, placeholder: 'firewall@example.org' },
]
const mailDefaults = {
  name: '',
  server: '',
  port: 587,
  security: 'starttls',
  username: '',
  from: '',
}
</script>

<template>
  <CrudPage
    title="Mail servers"
    description="The SMTP servers email targets send through."
    :api="mailServers"
    :columns="mailColumns"
    :fields="mailFields"
    :defaults="mailDefaults"
    shared
    noun="mail server"
    new-label="Add mail server"
    :item-name="(m) => `mail server ${m.name}`"
  />
</template>
