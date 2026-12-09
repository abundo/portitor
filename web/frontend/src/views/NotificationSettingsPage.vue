<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<!-- Notifications → Settings: each kind of event's severity and alarm mode
     (the configuration's notifications event list), and where events are
     sent: targets and rules (notifications target, rule; the mail
     servers are Admin → Mail). Committed like the rest; global admins change them,
     viewers see them. -->
<script setup>
import InfoTip from '@/components/InfoTip.vue'
import { computed, onMounted, reactive, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import { useToast } from '@nuxt/ui/composables'
import CrudPage from '@/components/CrudPage.vue'
import FormHeader from '@/components/FormHeader.vue'
import SearchInput from '@/components/SearchInput.vue'
import TagsInput from '@/components/TagsInput.vue'
import TelegramWizard from '@/components/TelegramWizard.vue'
import { api } from '@/api'
import { config, toEntry, treeApi } from '@/api/config'
import { errMsg } from '@/api/http'
import { usePageForm } from '@/composables/useFormGuard'
import { useAuthStore } from '@/stores/auth'
import { useInstanceStore } from '@/stores/instances'
import { useSearch, valuesText } from '@/utils/search'

const toast = useToast()
const auth = useAuthStore()
const instStore = useInstanceStore()
const route = useRoute()
const router = useRouter()
const readOnly = computed(() => !auth.isAdmin || auth.replica)

const tabs = [
  { label: 'Event kinds', value: 'kinds', slot: 'kinds', icon: 'i-lucide-list' },
  { label: 'Rules', value: 'rules', slot: 'rules', icon: 'i-lucide-route' },
  { label: 'Targets', value: 'targets', slot: 'targets', icon: 'i-lucide-send' },
]
const tab = computed({
  get: () => (tabs.some((t) => t.value === route.query.tab) ? route.query.tab : 'kinds'),
  set: (v) => router.replace({ query: { ...route.query, tab: v === 'kinds' ? undefined : v } }),
})

// The mail servers' names, for an email target (Admin → Mail).
const mailServers = treeApi(() => 'notifications/mail-server')

// ----- Targets. The email, signal and telegram containers' leaves are the
// form's email_*, signal_* and telegram_*; via picks which one the target has.
// The bot token is a secret: written as new_bot_token, empty keeps it.
const targetTree = treeApi(() => 'notifications/target')
const flat = (t) => ({
  ...t,
  via: t.telegram ? 'telegram' : t.signal ? 'signal' : 'email',
  email_mail_server: t.email?.mail_server ?? '',
  email_from: t.email?.from ?? '',
  email_to: t.email?.to ?? [],
  signal_url: t.signal?.url ?? '',
  signal_number: t.signal?.number ?? '',
  signal_recipients: t.signal?.recipients ?? [],
  telegram_new_bot_token: '',
  has_telegram_bot_token: !!t.telegram?.has_bot_token,
  telegram_chats: t.telegram?.chats ?? [],
})
const nested = (r) => {
  const {
    via,
    email_mail_server,
    email_from,
    email_to,
    signal_url,
    signal_number,
    signal_recipients,
    telegram_new_bot_token,
    telegram_chats,
    ...rest
  } = r
  // The containers the target doesn't use are left out: a PUT replaces the
  // entry, which removes them.
  if (via === 'signal')
    return {
      ...rest,
      signal: { url: signal_url, number: signal_number, recipients: signal_recipients },
    }
  if (via === 'telegram')
    return {
      ...rest,
      telegram: { new_bot_token: telegram_new_bot_token, chats: telegram_chats },
    }
  return { ...rest, email: { mail_server: email_mail_server, from: email_from, to: email_to } }
}
const targets = {
  ...targetTree,
  list: async () => (await targetTree.list()).map(flat),
  get: async (id) => flat(await targetTree.get(id)),
  create: async (r) => flat(await targetTree.create(nested(r))),
  update: async (id, r) => flat(await targetTree.update(id, nested(r))),
}
const mailServerNames = ref([])
async function loadNames() {
  try {
    mailServerNames.value = (await mailServers.list()).map((m) => m.name)
    targetNames.value = (await targetTree.list()).map((t) => t.name)
  } catch {
    // The selects are empty.
  }
}
const isSignal = (f) => f.via === 'signal'
const isTelegram = (f) => f.via === 'telegram'
const isEmail = (f) => !isSignal(f) && !isTelegram(f)
const viaLabel = { email: 'Email', signal: 'Signal', telegram: 'Telegram' }
const targetColumns = [
  { key: 'name', label: 'Name' },
  { key: 'enabled', label: 'Enabled' },
  { key: 'via', label: 'Send by', format: (t) => viaLabel[t.via] ?? 'Email' },
  {
    key: 'to',
    label: 'To',
    format: (t) =>
      (isSignal(t)
        ? t.signal_recipients
        : isTelegram(t)
          ? t.telegram_chats
          : (t.email_to ?? [])
      ).join(', '),
  },
  { key: 'description', label: 'Description' },
]
const targetFields = [
  { key: 'name', label: 'Name', required: true, disabled: (f) => !!f.id },
  { key: 'enabled', label: 'Enabled', type: 'switch' },
  { key: 'description', label: 'Description' },
  {
    key: 'via',
    label: 'Send by',
    type: 'select',
    inline: false,
    // A new target's kind is picked by its Add button.
    show: (f) => !!f.id,
    items: [
      { label: 'Email', value: 'email' },
      { label: 'Signal', value: 'signal' },
      { label: 'Telegram', value: 'telegram' },
    ],
  },
  {
    key: 'email_mail_server',
    label: 'Mail server',
    type: 'select',
    required: true,
    show: isEmail,
    items: () => mailServerNames.value.map((n) => ({ label: n, value: n })),
  },
  {
    key: 'email_from',
    label: 'Email from',
    placeholder: "The mail server's sender",
    show: isEmail,
  },
  {
    key: 'email_to',
    label: 'Email to',
    type: 'tags',
    placeholder: 'ops@example.org',
    show: isEmail,
  },
  {
    key: 'signal_url',
    label: 'signal-cli REST server',
    required: true,
    placeholder: 'http://10.0.0.5:8080',
    show: isSignal,
  },
  {
    key: 'signal_number',
    label: 'From number',
    required: true,
    placeholder: '+46701234567',
    show: isSignal,
  },
  {
    key: 'signal_recipients',
    label: 'Recipients',
    type: 'tags',
    placeholder: '+46701234567 or group.<id>',
    show: isSignal,
  },
  {
    key: 'telegram_new_bot_token',
    label: 'Bot token',
    type: 'password',
    placeholder: '123456789:AA...',
    hint: 'From @BotFather.',
    show: isTelegram,
  },
  {
    key: 'telegram_chats',
    label: 'Chats',
    type: 'custom',
    hint: "Chat ids (a group's are negative) or a public channel's @name. The wizard makes the bot and finds the chats.",
    show: isTelegram,
  },
]
const targetDefaults = {
  name: '',
  enabled: true,
  description: '',
  via: 'email',
  email_mail_server: '',
  email_from: '',
  email_to: [],
  signal_url: '',
  signal_number: '',
  signal_recipients: [],
  telegram_new_bot_token: '',
  telegram_chats: [],
}
// The Telegram wizard's result goes into the form; an empty token keeps
// the saved one.
function onTelegramWizard(form, { token, chats }) {
  if (token) form.telegram_new_bot_token = token
  form.telegram_chats = chats
}
// Add target: a button per kind opens the form for that kind alone;
// Telegram starts with the wizard, whose result opens the form.
const targetsPage = ref(null)
const telegramWizard = ref(null)
const targetNoun = (f) => `${f.id ? '' : (viaLabel[f.via] ?? 'Email') + ' '}target`
const addTarget = (via) => targetsPage.value?.openCreate({ via })
function onNewTelegram({ token, chats }) {
  targetsPage.value?.openCreate({
    via: 'telegram',
    telegram_new_bot_token: token,
    telegram_chats: chats,
  })
}
const testing = ref('')
async function testTarget(t) {
  testing.value = t.name
  try {
    await config.action(`notifications/target=${encodeURIComponent(t.name)}`, 'test')
    toast.add({ title: `A test was sent to ${t.name}`, color: 'success' })
  } catch (err) {
    toast.add({ title: `The test of ${t.name} failed`, description: errMsg(err), color: 'error' })
  }
  testing.value = ''
}

// ----- Rules.
const rules = treeApi(() => 'notifications/rule')
const targetNames = ref([])
const severityChoice = ['info', 'warning', 'error', 'critical'].map((s) => ({
  label: s === 'info' ? 'Every severity' : `${s} and worse`,
  value: s,
}))
const ruleColumns = [
  { key: 'name', label: 'Name' },
  { key: 'enabled', label: 'Enabled' },
  { key: 'severity', label: 'Severity', format: (r) => `${r.severity} and worse` },
  {
    key: 'kind',
    label: 'Kinds',
    format: (r) => (r.kind?.length ? r.kind.join(', ') : 'every kind'),
  },
  {
    key: 'virtual_firewall',
    label: 'VFs',
    format: (r) => (r.virtual_firewall?.length ? r.virtual_firewall.join(', ') : 'every one'),
  },
  { key: 'target', label: 'Targets', format: (r) => (r.target ?? []).join(', ') },
]
const ruleFields = [
  { key: 'name', label: 'Name', required: true, disabled: (f) => !!f.id },
  { key: 'enabled', label: 'Enabled', type: 'switch' },
  { key: 'description', label: 'Description' },
  { key: 'severity', label: 'Severity', type: 'select', items: severityChoice },
  {
    key: 'kind',
    label: 'Kinds',
    type: 'multiselect',
    placeholder: 'Every kind',
    items: () =>
      kinds.value.map((k) => ({ label: k.name, value: k.name, description: k.description })),
  },
  {
    key: 'virtual_firewall',
    label: 'Virtual firewalls',
    type: 'multiselect',
    placeholder: 'Every one',
    hint: "The host's name is the firewall's own events.",
    items: () => instStore.list.map((v) => ({ label: v.name, value: v.name })),
  },
  {
    key: 'cleared',
    label: 'When gone too',
    type: 'switch',
    hint: 'Also send when an alarm is gone.',
  },
  {
    key: 'target',
    label: 'Targets',
    type: 'multiselect',
    required: true,
    items: () => targetNames.value.map((n) => ({ label: n, value: n })),
  },
]
const ruleDefaults = {
  name: '',
  enabled: true,
  description: '',
  severity: 'warning',
  kind: [],
  virtual_firewall: [],
  cleared: true,
  target: [],
}

const kinds = ref([])
// The overrides by kind: { severity, alarm }, DEF the kind's default (a
// select's item can't have the value '').
const DEF = 'default'
const form = reactive({})
const pageForm = usePageForm(form)
const saving = ref(false)

const modeLabels = {
  none: 'No alarm: an event',
  clear: 'Alarm until gone',
  ack: 'Alarm until acknowledged',
  'ack-and-clear': 'Alarm until gone and acknowledged',
}

async function load() {
  try {
    const r = await api.eventKinds()
    kinds.value = r.kinds ?? []
    for (const k of kinds.value) {
      form[k.name] = {
        severity: k.severity === k.default_severity ? DEF : k.severity,
        alarm: k.mode === k.default_mode ? DEF : k.mode,
      }
    }
    pageForm.mark()
  } catch (err) {
    toast.add({
      title: 'Could not read the kinds of events',
      description: errMsg(err),
      color: 'error',
    })
  }
}
onMounted(() => {
  load()
  loadNames()
})

const severityItems = (k) => [
  { label: `Default (${k.default_severity})`, value: DEF },
  ...['info', 'warning', 'error', 'critical'].map((s) => ({ label: s, value: s })),
]
const modeItems = (k) => [
  { label: `Default (${modeLabels[k.default_mode]})`, value: DEF },
  ...Object.entries(modeLabels).map(([value, label]) => ({ label, value })),
]

const { search, filtered } = useSearch(kinds, (k) => valuesText(k.name, k.description))
const columns = [
  { accessorKey: 'name', header: 'Kind' },
  { accessorKey: 'description', header: 'What it is' },
  { id: 'severity', header: 'Severity' },
  { id: 'alarm', header: 'Kept as' },
]

async function save() {
  saving.value = true
  try {
    const entries = kinds.value
      .map((k) => ({ kind: k.name, ...form[k.name] }))
      .filter((e) => e.severity !== DEF || e.alarm !== DEF)
      .map((e) => {
        const out = { kind: e.kind }
        if (e.severity !== DEF) out.severity = e.severity
        if (e.alarm !== DEF) out.alarm = e.alarm
        return toEntry(out)
      })
    await config.put('notifications/event', entries)
    pageForm.mark()
    toast.add({ title: 'Saved: commit to apply it', color: 'success' })
  } catch (err) {
    toast.add({ title: 'Could not save', description: errMsg(err), color: 'error' })
  }
  saving.value = false
}
</script>

<template>
  <UTabs v-model="tab" :items="tabs">
    <template #kinds>
      <form id="notification-settings" class="card" @submit.prevent="save">
        <FormHeader title="Notification settings">
          <UButton v-if="!readOnly" type="submit" :loading="saving">Save</UButton>
        </FormHeader>
        <p class="mb-4 max-w-3xl text-sm text-muted">
          How each kind of event is kept. Commit to apply.
          <InfoTip
            text="- Alarm: stays on the Alarms page until cleared, acknowledged, or both.
- No alarm: only in the history.
- Severity: the journal priority, also sent to syslog servers."
          />
        </p>
        <div class="mb-2">
          <SearchInput v-model="search" />
        </div>
        <UTable :data="filtered" :columns="columns">
          <template #name-cell="{ row }">
            <span class="font-mono text-xs">{{ row.original.name }}</span>
          </template>
          <template #severity-cell="{ row }">
            <USelect
              v-if="form[row.original.name]"
              v-model="form[row.original.name].severity"
              :items="severityItems(row.original)"
              :disabled="readOnly"
              class="w-40"
            />
          </template>
          <template #alarm-cell="{ row }">
            <USelect
              v-if="form[row.original.name]"
              v-model="form[row.original.name].alarm"
              :items="modeItems(row.original)"
              :disabled="readOnly"
              class="w-72"
            />
          </template>
        </UTable>
      </form>
    </template>
    <template #rules>
      <CrudPage
        title="Rules"
        description="Which events go to which targets."
        info="- An event goes to the targets of every rule it matches.
- Acknowledgements are never sent.
- Events for one target are batched for 30 seconds into one message.
- Commit to apply a change."
        :api="rules"
        :columns="ruleColumns"
        :fields="ruleFields"
        :defaults="ruleDefaults"
        shared
        reorder="yes"
        noun="rule"
        new-label="Add rule"
        :item-name="(r) => `rule ${r.name}`"
        @changed="loadNames"
      />
    </template>
    <template #targets>
      <CrudPage
        title="Targets"
        description="Where notifications are sent: email, Signal or Telegram."
        info="- Signal needs a signal-cli REST server that you run.
- Telegram needs a bot.
- Test sends a message now with the saved settings, even before a commit."
        :api="targets"
        :columns="targetColumns"
        :fields="targetFields"
        :defaults="targetDefaults"
        shared
        ref="targetsPage"
        :noun="targetNoun"
        new-label=""
        :item-name="(t) => `target ${t.name}`"
        :actions-width="140"
        @changed="loadNames"
      >
        <template v-if="!readOnly" #toolbar>
          <span class="text-sm font-medium">Add target</span>
          <UButton icon="i-lucide-mail" label="Email" @click="addTarget('email')" />
          <UButton icon="i-lucide-message-circle" label="Signal" @click="addTarget('signal')" />
          <UButton icon="i-lucide-send" label="Telegram" @click="telegramWizard?.start()" />
          <TelegramWizard ref="telegramWizard" :button="false" @done="onNewTelegram" />
        </template>
        <template #field-telegram_chats="{ form }">
          <div class="space-y-2">
            <TagsInput
              v-model="form.telegram_chats"
              placeholder="chat id (-100...) or @channel"
              :disabled="readOnly"
            />
            <TelegramWizard
              v-if="!readOnly"
              :target="form.id ? form.name : ''"
              :has-token="!!form.has_telegram_bot_token"
              :chats="form.telegram_chats"
              @done="(r) => onTelegramWizard(form, r)"
            />
          </div>
        </template>
        <template v-if="!readOnly" #row-actions="{ row }">
          <UButton
            size="sm"
            variant="ghost"
            icon="i-lucide-send"
            label="Test"
            :loading="testing === row.name"
            @click="testTarget(row)"
          />
        </template>
      </CrudPage>
    </template>
  </UTabs>
</template>
