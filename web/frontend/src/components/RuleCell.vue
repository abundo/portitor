<!-- SPDX-FileCopyrightText: 2026 The Portitor contributors -->
<!-- SPDX-License-Identifier: AGPL-3.0-or-later -->

<script setup>
// RuleCell: a cell of RulesGrid, by its column (colDef.colId) and its row
// (params.data: a rule `r`, an automatic rule `a` or a built-in row
// `builtin`). Everything it shows and does comes from the grid's context
// (RulesGrid's `ctx`).
import { computed } from 'vue'

const props = defineProps({ params: { type: Object, required: true } })
const ctx = computed(() => props.params.context)
const it = computed(() => props.params.data)
const col = computed(() => props.params.colDef.colId)
const matchCol = computed(() =>
  ['in_interfaces', 'out_interfaces', 'src_addrs', 'dst_addrs', 'services'].includes(col.value),
)

// The built-in rows: what each drops or accepts, the counter it has
// (reason in agentapi.ChainDrops), and the Log box it has (logBuiltin).
const builtins = {
  rpf: {
    name: 'auto: reverse path',
    match: () => 'fib saddr . iif oif missing (prerouting)',
    action: 'drop',
    counter: 'rpf',
    title:
      'Packets from a source not routed back by the interface they came in on, dropped before connection tracking (Interfaces → Reverse path check); counted once for input and forward',
  },
  ip_options: {
    name: 'auto: IP options',
    match: (c) => c.ipOptionsMatch,
    action: 'drop',
    counter: 'ip_options',
    title:
      'IPv4 packets with IP options, dropped before the rules and established connections (Firewall → Options)',
  },
  invalid: {
    name: 'auto: invalid packets',
    match: () => 'invalid: no known connection',
    action: 'drop',
    counter: 'invalid',
    log: 'invalid',
    logTitle: 'Log the invalid packets',
    title:
      'Packets that belong to no known connection, such as a stray TCP packet; dropped before the rules',
  },
  dnat: {
    name: 'auto: port forwards',
    match: () => 'to a port forward (NAT)',
    action: 'accept',
    title: 'Connections to a port forward (DNAT) that no rule above decided on',
  },
  policy: {
    name: 'default drop',
    match: () => 'no rule matched',
    action: 'drop',
    counter: 'policy',
    log: 'policy',
    logTitle: 'Log what no rule matched',
    title: "Traffic no rule accepted, dropped by the chain's policy",
  },
}
const b = computed(() => builtins[it.value.builtin])
const r = computed(() => it.value.r)
const a = computed(() => it.value.a)
// The grid draws the drag handle when the row can be dragged; else the
// grip shows, still a click away from the rule's details.
const draggable = computed(() => !ctx.value.readOnly && !ctx.value.filtering)
</script>

<template>
  <!-- A user's rule. -->
  <template v-if="it.type === 'rule'">
    <div
      v-if="col === '_grip'"
      class="rc rc-keep rc-center"
      title="Click for details, drag to reorder"
    >
      <UIcon
        v-if="!draggable"
        name="i-lucide-grip-vertical"
        class="size-3.5 cursor-pointer text-muted hover:text-highlighted"
      />
    </div>
    <div v-else-if="col === 'no'" class="rc rc-center text-muted tabular-nums">
      {{ ctx.ruleNo.get(r.id) }}
    </div>
    <div v-else-if="col === 'enabled'" class="rc rc-keep rc-center">
      <input
        :disabled="ctx.readOnly"
        type="checkbox"
        class="accent-primary"
        :checked="r.enabled"
        title="Enabled"
        @change="ctx.set(r, 'enabled', $event.target.checked)"
      />
    </div>
    <div v-else-if="col === 'description'" class="rc">
      <div
        v-if="ctx.isHit(r, 'description')"
        class="search-mirror"
        aria-hidden="true"
        v-html="ctx.highlight(r.description)"
      />
      <input
        :readonly="ctx.readOnly"
        :value="ctx.cellText(r, 'description', r.description)"
        data-col="description"
        :title="r.description"
        @input="ctx.onDraft(r, 'description', $event)"
        @change="ctx.setText(r, 'description', $event)"
        @blur="ctx.endDraft"
        @keydown="ctx.onKeydown($event, it.key)"
      />
    </div>
    <div
      v-else-if="col === 'in_interfaces' || col === 'out_interfaces'"
      class="rc"
      :class="{
        'search-hit':
          ctx.isHit(r, col) || ctx.isHit(r, col === 'in_interfaces' ? 'in_labels' : 'out_labels'),
      }"
    >
      <USelectMenu
        :disabled="ctx.readOnly"
        :model-value="r[col] ?? []"
        multiple
        :items="ctx.rowIfaceItems(r[col])"
        value-key="value"
        :filter-fields="ctx.serviceFilterFields"
        variant="none"
        size="xs"
        placeholder="any"
        :data-col="col"
        :title="
          ctx.ifaceTitle(
            r[col],
            col === 'in_interfaces'
              ? 'Incoming interfaces or interface zones'
              : 'Outgoing interfaces or interface zones',
          )
        "
        class="service-select"
        :ui="ctx.serviceSelectUi"
        @update:model-value="ctx.setIfaces(r, col, $event)"
      />
    </div>
    <div v-else-if="col === 'src_addrs' || col === 'dst_addrs'" class="rc">
      <div
        v-if="ctx.isHit(r, col)"
        class="search-mirror font-mono"
        aria-hidden="true"
        v-html="ctx.highlight(ctx.listText(r[col]))"
      />
      <input
        :readonly="ctx.readOnly"
        :value="ctx.cellText(r, col, (r[col] ?? []).join(', '))"
        :data-col="col"
        class="font-mono"
        :list="`rules-grid-names-${ctx.chain}`"
        placeholder="any"
        :title="(r[col] ?? []).join(', ')"
        @focus="ctx.onFocus"
        @input="ctx.onType(r, col, $event)"
        @change="ctx.setList(r, col, $event)"
        @blur="ctx.endDraft"
        @keydown="ctx.onKeydown($event, it.key)"
      />
    </div>
    <div
      v-else-if="col === 'services'"
      class="rc"
      :class="{ 'search-hit': ctx.isHit(r, 'services') }"
    >
      <USelectMenu
        :disabled="ctx.readOnly"
        :model-value="r.services ?? []"
        multiple
        :items="ctx.rowServiceItems(r)"
        value-key="value"
        :filter-fields="ctx.serviceFilterFields"
        :create-item="{ position: 'top', when: 'always' }"
        variant="none"
        size="xs"
        placeholder="any"
        data-col="services"
        :title="ctx.serviceTitle(r)"
        class="service-select font-mono"
        :ui="ctx.serviceSelectUi"
        @update:model-value="ctx.setServices(r, $event)"
        @create="ctx.createService(r, $event)"
      />
    </div>
    <div v-else-if="col === 'action'" class="rc" :class="{ 'search-hit': ctx.isHit(r, 'action') }">
      <select
        :disabled="ctx.readOnly"
        :value="r.action"
        data-col="action"
        class="w-auto! shrink-0 font-semibold"
        :class="ctx.actionClass[r.action]"
        @change="ctx.set(r, 'action', $event.target.value)"
      >
        <option v-for="x in ctx.actions" :key="x" :value="x">{{ x }}</option>
      </select>
      <UBadge
        v-if="r.rate_limit"
        color="neutral"
        variant="subtle"
        size="sm"
        icon="i-lucide-gauge"
        :label="r.rate_limit"
        class="ml-1"
        :title="`Rate limit ${r.rate_limit}`"
      />
      <UBadge
        v-if="r.application?.length"
        color="info"
        variant="subtle"
        size="sm"
        icon="i-lucide-scan-search"
        :label="r.application.join(', ')"
        class="ml-1"
        :title="ctx.appTitle(r)"
      />
      <UBadge
        v-if="r.ids"
        color="neutral"
        variant="subtle"
        size="sm"
        icon="i-lucide-siren"
        label="IDS"
        class="ml-1"
        title="Inspected by the IDS: its connections are copied to it, never blocked"
      />
      <UBadge
        v-if="r.syn_proxy"
        color="neutral"
        variant="subtle"
        size="sm"
        icon="i-lucide-shield"
        label="SYN proxy"
        class="ml-1"
        title="SYN proxy: the TCP handshakes are answered with SYN cookies before the server sees them"
      />
    </div>
    <div
      v-else-if="col === 'application' && ctx.canApp(r)"
      class="rc"
      :title="
        r.application?.length
          ? ctx.appTitle(r)
          : 'Any application; tick the applications this rule accepts'
      "
    >
      <USelectMenu
        :disabled="ctx.readOnly"
        :model-value="r.application ?? []"
        multiple
        :items="ctx.appItems"
        value-key="value"
        :filter-fields="ctx.serviceFilterFields"
        variant="none"
        size="xs"
        placeholder="any"
        data-col="application"
        class="service-select"
        :ui="ctx.serviceSelectUi"
        @update:model-value="ctx.setApps(r, $event)"
      />
    </div>
    <div
      v-else-if="col === 'application'"
      class="rc"
      :title="
        ctx.chain === 'output'
          ? 'Output rules match no applications'
          : r.match
            ? 'A rule with its own match matches no applications'
            : 'Only an accept rule matches applications'
      "
    >
      <span v-if="r.application?.length" class="rc-text text-muted">{{ ctx.appText(r) }}</span>
      <span v-else class="rc-text text-dimmed">—</span>
    </div>
    <div v-else-if="col === 'log'" class="rc rc-center">
      <input
        :disabled="ctx.readOnly"
        type="checkbox"
        class="accent-primary"
        :checked="r.log"
        title="Log matches"
        @change="ctx.set(r, 'log', $event.target.checked)"
      />
    </div>
    <div v-else-if="col === 'traffic'" class="rc" :title="ctx.counterTitle(r)">
      <div v-if="ctx.counter(r)" class="rc-counter w-full">
        <div><span class="dir">in</span>{{ ctx.bytes(ctx.counter(r).orig_bytes) }}</div>
        <div><span class="dir">out</span>{{ ctx.bytes(ctx.counter(r).reply_bytes) }}</div>
        <div v-if="ctx.counter(r).app_drop_packets" class="text-warning">
          <span class="dir">app</span>{{ ctx.counter(r).app_drop_packets.toLocaleString() }}
        </div>
      </div>
    </div>
  </template>

  <!-- A built-in row: the chain's own drops and accepts. -->
  <div
    v-else-if="it.type === 'builtin'"
    class="rc"
    :class="{ 'rc-center': col === '_grip' || col === 'log' }"
    :title="b.title"
  >
    <UIcon v-if="col === '_grip'" name="i-lucide-lock" class="size-3.5 text-muted" />
    <span v-else-if="col === 'description'" class="rc-text">
      <template v-if="b.name.startsWith('auto: ')"
        ><span class="text-muted">auto:</span> {{ b.name.slice(6) }}</template
      >
      <template v-else>{{ b.name }}</template>
    </span>
    <span v-else-if="matchCol" class="rc-text text-muted">{{ b.match(ctx) }}</span>
    <span
      v-else-if="col === 'action'"
      class="rc-text font-semibold"
      :class="b.action === 'accept' ? 'text-success' : 'text-error'"
      >{{ b.action }}</span
    >
    <input
      v-else-if="col === 'log' && b.log"
      :disabled="ctx.readOnly"
      type="checkbox"
      class="accent-primary"
      :checked="ctx.logBuiltin[b.log]"
      :title="`${b.logTitle} (${ctx.builtinLogLimit}) to the log panel's Logged packets`"
      @change="ctx.emit('log-builtin', b.log, '', $event.target.checked)"
    />
    <div
      v-else-if="col === 'traffic' && b.counter && ctx.dropCount(b.counter) !== undefined"
      class="rc-counter w-full"
      :title="ctx.dropTitle(b.counter)"
    >
      <div>{{ ctx.bytes(ctx.drops[`${b.counter}_bytes`]) }}</div>
      <div>{{ ctx.dropCount(b.counter).toLocaleString() }} pkt</div>
    </div>
  </div>

  <!-- An automatic rule: what the agent adds for a configured service. -->
  <div
    v-else-if="it.type === 'auto'"
    class="rc"
    :class="{ 'rc-center': ['_grip', 'enabled', 'log'].includes(col) }"
    :title="ctx.autoTitle(a)"
  >
    <UIcon v-if="col === '_grip'" name="i-lucide-lock" class="size-3.5 text-muted" />
    <input v-else-if="col === 'enabled'" type="checkbox" class="accent-primary" checked disabled />
    <span v-else-if="col === 'description'" class="rc-text">
      <span class="text-muted">auto:</span> {{ ctx.autoDescription(a) }}
    </span>
    <span
      v-else-if="col === 'in_interfaces'"
      class="rc-text"
      :class="{ 'text-muted': !a.in_interfaces?.length }"
      :title="ctx.ifaceTitle(a.in_interfaces, 'any')"
      >{{ a.in_interfaces?.length ? a.in_interfaces.map(ctx.ifaceLabel).join(', ') : 'any' }}</span
    >
    <span v-else-if="col === 'src_addrs'" class="rc-text" :title="a.source?.join(', ')">
      <span v-if="a.source_set" class="font-mono">{{ a.source_set }}</span>
      <span v-else-if="a.source?.length" class="font-mono">{{ a.source.join(', ') }}</span>
      <span v-else class="text-muted">any</span>
    </span>
    <span v-else-if="col === 'out_interfaces' || col === 'dst_addrs'" class="rc-text text-muted"
      >any</span
    >
    <span v-else-if="col === 'services'" class="rc-text font-mono">{{ ctx.autoService(a) }}</span>
    <template v-else-if="col === 'action'">
      <span class="rc-text shrink-0 font-semibold text-success">accept</span>
      <UBadge
        v-if="a.rate_limit"
        color="neutral"
        variant="subtle"
        size="sm"
        icon="i-lucide-gauge"
        :label="a.rate_limit"
        :title="`Rate limit ${a.rate_limit}: polices every packet to the service, before the established accept`"
      />
    </template>
    <input
      v-else-if="col === 'log'"
      :disabled="ctx.readOnly"
      type="checkbox"
      class="accent-primary"
      :checked="ctx.logBuiltin.auto?.includes(a.service)"
      :title="`Log what this rule accepts (${ctx.builtinLogLimit}) to the log panel's Logged packets`"
      @change="ctx.emit('log-builtin', 'auto', a.service, $event.target.checked)"
    />
  </div>
</template>
