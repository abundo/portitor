<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<!-- A Telegram target's wizard (Notifications → Settings → Targets): makes
     the bot with @BotFather, checks its token, has the chats write to it
     and finds them by the target list's telegram-discover action (the
     server asks the Bot API's getMe and getUpdates, so the token never
     goes from the browser to Telegram). Done hands the token and the
     chats picked to the target's form, which Save saves. -->
<script setup>
import { computed, reactive, ref } from 'vue'
import { config } from '@/api/config'
import { errMsg } from '@/api/http'
import { useFormGuard } from '@/composables/useFormGuard'
import { inlineField, wideModal } from '@/utils/form'

const props = defineProps({
  // target: the saved target's name, whose token is used when none is
  // typed; '' for a new one.
  target: { type: String, default: '' },
  hasToken: { type: Boolean, default: false },
  chats: { type: Array, default: () => [] },
  // button: show its own button; without, the page opens it (start).
  button: { type: Boolean, default: true },
})
const emit = defineEmits(['done'])

const open = ref(false)
const step = ref(1)
const w = reactive({ token: '', picked: [] })
const bot = ref(null)
const found = ref([])
const busy = ref(false)
const error = ref('')
const guard = useFormGuard(w, open)

const steps = ['Create the bot', 'Find the chats', 'Done']
const savedToken = computed(() => props.hasToken && !!props.target && !w.token)

function start() {
  step.value = 1
  w.token = ''
  w.picked = [...props.chats]
  bot.value = null
  found.value = []
  error.value = ''
  open.value = true
}

async function discover() {
  busy.value = true
  error.value = ''
  try {
    const r = savedToken.value
      ? await config.action(
          `notifications/target=${encodeURIComponent(props.target)}`,
          'telegram-discover',
        )
      : await config.action('notifications/target', 'telegram-discover', {
          'bot-token': w.token.trim(),
        })
    bot.value = r
    found.value = r.chat ?? []
    return true
  } catch (err) {
    error.value = errMsg(err)
    return false
  } finally {
    busy.value = false
  }
}

async function next() {
  if (step.value === 1) {
    if (await discover()) step.value = 2
  } else if (step.value === 2) step.value = 3
}

function toggle(id, on) {
  w.picked = on ? [...new Set([...w.picked, id])] : w.picked.filter((c) => c !== id)
}
const kindLabel = { private: 'person', group: 'group', supergroup: 'group', channel: 'channel' }
const titleOf = (id) => found.value.find((c) => c.id === id)?.title

defineExpose({ start })

// handFill skips the wizard: the form opens with what it has so far.
function handFill() {
  open.value = false
  emit('done', { token: w.token.trim(), chats: w.picked })
}

function finish() {
  emit('done', { token: w.token.trim(), chats: w.picked })
  open.value = false
}
</script>

<template>
  <UButton
    v-if="button"
    size="sm"
    variant="outline"
    icon="i-lucide-wand-sparkles"
    label="Set up with the wizard"
    @click="start"
  />
  <UModal
    :open="open"
    title="Telegram target"
    :description="`Step ${step} of 3: ${steps[step - 1]}`"
    :ui="wideModal"
    :dismissible="false"
    @update:open="guard.onUpdateOpen"
  >
    <template #body>
      <div v-if="step === 1" class="space-y-3 text-sm">
        <p>Notifications are sent by a Telegram bot of your own. To make one:</p>
        <ol class="list-decimal space-y-1 ps-5">
          <li>
            In Telegram, open
            <a
              href="https://t.me/BotFather"
              target="_blank"
              rel="noopener noreferrer"
              class="text-primary underline"
              >@BotFather</a
            >
            and send <code>/newbot</code>.
          </li>
          <li>
            Give it a name (shown in chats) and a username ending in <code>bot</code>, such as
            <code>myfirewall_alerts_bot</code>.
          </li>
          <li>BotFather answers with the bot's token. Copy it into the field below.</li>
        </ol>
        <p class="text-muted">
          <UIcon name="i-lucide-external-link" class="size-3.5 align-middle" />
          Clicking a link opens it in a new browser tab; from there, Telegram's page opens the chat
          in the Telegram app (or Telegram Web).
        </p>
        <UFormField label="Bot token" :ui="inlineField">
          <UInput
            v-model="w.token"
            type="password"
            autocomplete="off"
            :placeholder="
              hasToken && target ? 'Empty: the token saved with the target' : '123456789:AA...'
            "
            class="w-full"
          />
        </UFormField>
        <p class="text-muted">Next checks the token with Telegram.</p>
      </div>

      <div v-else-if="step === 2 && bot" class="space-y-3 text-sm">
        <p>
          The token belongs to <strong>{{ bot.name }}</strong> (@{{ bot.username }}). A bot can only
          write to a chat that has written to it first. Where should notifications go?
        </p>
        <ul class="list-disc space-y-1 ps-5">
          <li>
            <strong>To you:</strong> open
            <a
              :href="`https://t.me/${bot.username}`"
              target="_blank"
              rel="noopener noreferrer"
              class="text-primary underline"
              >t.me/{{ bot.username }}</a
            >
            and press <em>Start</em>. Everyone who should get them does the same.
          </li>
          <li>
            <strong>To a group:</strong>
            <a
              :href="`https://t.me/${bot.username}?startgroup=1`"
              target="_blank"
              rel="noopener noreferrer"
              class="text-primary underline"
              >add the bot to the group</a
            >, then send <code>/start@{{ bot.username }}</code> there.
          </li>
          <li>
            <strong>To a channel:</strong> add the bot as an administrator that may post, then post
            something in the channel.
          </li>
        </ul>
        <p class="text-muted">
          <UIcon name="i-lucide-external-link" class="size-3.5 align-middle" />
          Clicking a link opens it in a new browser tab; from there, Telegram's page opens the chat
          in the Telegram app (or Telegram Web).
        </p>
        <div class="flex items-center gap-2">
          <UButton
            size="sm"
            icon="i-lucide-search"
            label="Look for chats"
            :loading="busy"
            @click="discover"
          />
          <span class="text-muted"
            >Telegram keeps the messages to the bot for 24 hours, until someone reads them.</span
          >
        </div>
        <p v-if="!found.length" class="text-muted">
          No chats yet. Write to the bot as above, then look again.
        </p>
        <table v-else class="w-full">
          <tbody>
            <tr v-for="c in found" :key="c.id" class="border-b border-default">
              <td class="py-1 pe-2">
                <UCheckbox
                  :model-value="w.picked.includes(c.id)"
                  @update:model-value="(on) => toggle(c.id, on)"
                />
              </td>
              <td class="py-1 pe-2">{{ c.title || '(no name)' }}</td>
              <td class="py-1 pe-2 text-muted">{{ kindLabel[c.type] ?? c.type }}</td>
              <td class="py-1 font-mono text-muted">{{ c.id }}</td>
            </tr>
          </tbody>
        </table>
      </div>

      <div v-else-if="step === 3" class="space-y-3 text-sm">
        <p>
          Done puts the bot's token and these chats in the target's form. Save it, then use
          <em>Test</em> to send a message; commit to send notifications.
        </p>
        <ul v-if="w.picked.length" class="list-disc ps-5">
          <li v-for="id in w.picked" :key="id">
            <span class="font-mono">{{ id }}</span>
            <span v-if="titleOf(id)" class="text-muted"> ({{ titleOf(id) }})</span>
          </li>
        </ul>
        <p v-else class="text-warning">No chats are picked: the target sends nowhere.</p>
      </div>

      <p v-if="error" class="mt-3 text-sm text-error">{{ error }}</p>
    </template>
    <template #footer>
      <div class="flex w-full gap-2">
        <UButton v-if="step > 1" variant="outline" label="Back" @click="step--" />
        <UButton
          v-if="step < 3"
          label="Next"
          :loading="busy && step === 1"
          :disabled="step === 1 && !w.token.trim() && !savedToken"
          @click="next"
        />
        <UButton v-else label="Done" @click="finish" />
        <UButton
          v-if="!button"
          class="ms-auto"
          color="neutral"
          variant="ghost"
          label="Fill in by hand"
          @click="handFill"
        />
        <UButton
          :class="button ? 'ms-auto' : ''"
          color="neutral"
          variant="ghost"
          label="Cancel"
          @click="guard.close"
        />
      </div>
    </template>
  </UModal>
</template>
