<script setup lang="ts">
// B5.0 — reprise de l'annuaire de l'AD source dans le domaine hébergé : lecture de la source (mot de passe saisi à chaque fois, jamais
// conservé), APERÇU calculé par root sans rien écrire, puis APPLICATION de ce même plan après confirmation. Comptes créés désactivés,
// rien n'est supprimé, un objet que la reprise n'a pas créé n'est jamais modifié ; la reprise se rejoue tant que l'ancien AD est en service.
const { t } = useT(); const api = useApi(); const toast = useToast(); const fmt = useFmt()
const data = ref<any>(null), busy = ref(''), err = ref('')
const pw = ref(''), includeDisabled = ref(false)
const confirm = reactive({ open: false, read: false })
const imp = computed(() => data.value?.import ?? null)
const plan = computed(() => imp.value?.plan ?? null)
const result = computed(() => imp.value?.result ?? null)
const waiting = computed(() => !!busy.value || !!imp.value?.requestPending)
async function load() { try { data.value = await api.call('GET', '/samba/migration', undefined, { silent: true }) } catch (e: any) { err.value = e?.info?.message ?? '' } }
async function settle() {   // root traite la demande puis publie le résultat : 10 minutes au plus (gros annuaire)
  for (let i = 0; i < 400; i++) { await new Promise((r) => setTimeout(r, 1500)); await load(); if (!imp.value?.requestPending) return }
}
async function preview() {
  if (waiting.value) return
  busy.value = 'preview'; err.value = ''
  try {
    await api.call('POST', '/samba/migration/import/preview', { password: pw.value, includeDisabled: includeDisabled.value })
    pw.value = ''
    await settle()
    if (result.value?.ok === false) err.value = result.value.message
  } catch (e: any) { err.value = e?.info?.message ?? t('err.internal') } finally { busy.value = ''; pw.value = '' }
}
async function apply() {
  if (waiting.value || !plan.value) return
  confirm.open = false
  busy.value = 'apply'; err.value = ''
  try {
    await api.call('POST', '/samba/migration/import/apply', { sha256: plan.value.sha256 })
    await settle()
    if (result.value?.ok) toast.add({ title: t('aimp.applied'), color: 'success' }); else if (result.value) err.value = result.value.message
  } catch (e: any) { err.value = e?.info?.message ?? t('err.internal') } finally { busy.value = ''; confirm.read = false }
}
const sum = (op: string) => Object.values(result.value?.counts?.[op] ?? {}).reduce((a: number, b: any) => a + Number(b || 0), 0)
const cell = (op: string, kind: string) => Number(result.value?.counts?.[op]?.[kind] ?? 0)
const KINDS = ['ou', 'group', 'user'] as const
const OPS = ['create', 'update', 'move', 'unchanged', 'conflict', 'skipped', 'missing', 'error'] as const
const DETAILS = ['conflict', 'error', 'warning', 'skipped', 'missing', 'orphan', 'create', 'move', 'update', 'member_add', 'member_remove'] as const
const previewFresh = computed(() => !!result.value?.ok && result.value.mode === 'preview' && !!plan.value && result.value.sha256 === plan.value.sha256
  && Date.now() / 1000 - Number(result.value.at) < 24 * 3600)
const canApply = computed(() => previewFresh.value && !waiting.value)
const stats = computed(() => plan.value?.stats ?? null)
await load()
</script>

<template>
  <UCard data-test="aimp-card">
    <template #header><span class="font-medium">{{ t('aimp.title') }}</span></template>
    <div class="flex flex-col gap-3">
      <p class="text-sm text-muted">{{ t('aimp.intro') }}</p>
      <ul class="text-sm list-disc ps-5 text-muted">
        <li>{{ t('aimp.rule_disabled') }}</li>
        <li>{{ t('aimp.rule_owned') }}</li>
        <li>{{ t('aimp.rule_nodelete') }}</li>
        <li>{{ t('aimp.rule_privileged') }}</li>
      </ul>
      <UAlert v-if="imp && !imp.provisioned" color="warning" variant="subtle" icon="i-lucide-info" :title="t('aimp.no_domain')" data-test="aimp-no-domain" />
      <UAlert v-else-if="!data?.source" color="warning" variant="subtle" icon="i-lucide-info" :title="t('aimp.no_source')" />
      <template v-else>
        <div class="flex flex-wrap gap-3 items-end">
          <UFormField :label="t('admig.password')" class="flex-1 min-w-64"><UInput v-model="pw" type="password" class="w-full" autocomplete="off" data-test="aimp-password" /></UFormField>
          <UCheckbox v-model="includeDisabled" :label="t('aimp.include_disabled')" data-test="aimp-disabled" />
          <UButton icon="i-lucide-scan-eye" :label="t('aimp.preview')" :loading="busy === 'preview' || (!!imp?.requestPending && busy !== 'apply')" :disabled="waiting || !pw" data-test="aimp-preview" @click="preview" />
        </div>
        <p class="text-xs text-dimmed">{{ t('aimp.target', { realm: imp?.realm ?? '—' }) }}</p>
      </template>
      <p v-if="err" class="text-sm text-error" role="alert" data-test="aimp-error">{{ err }}</p>

      <div v-if="stats" class="text-sm" data-test="aimp-plan">
        <p>{{ t('aimp.plan_read', { date: fmt.dateTime(plan.at), server: plan.server, ous: stats.ous, groups: stats.groups, users: stats.users }) }}</p>
        <p class="text-xs text-muted mt-1">{{ t('aimp.plan_excluded', { system: stats.excluded.system, machine: stats.excluded.machine, disabled: stats.excluded.disabled, builtin: stats.excluded.builtinGroups, invalid: stats.excluded.invalid, dropped: stats.membersDropped }) }}</p>
        <p v-if="stats.defaultContainer" class="text-xs text-muted">{{ t('aimp.plan_default', { n: stats.defaultContainer }) }}</p>
      </div>

      <template v-if="result">
        <hr class="border-default">
        <div class="flex items-center justify-between gap-2">
          <span class="font-medium text-sm">{{ result.mode === 'preview' ? t('aimp.result_preview') : t('aimp.result_apply') }}</span>
          <UBadge :color="result.ok ? (result.mode === 'preview' ? 'info' : 'success') : 'error'" variant="subtle" :label="fmt.dateTime(result.at * 1000)" data-test="aimp-result-badge" />
        </div>
        <template v-if="result.ok">
          <table class="w-full text-sm" data-test="aimp-counts">
            <thead><tr class="text-left text-muted"><th class="py-1" /><th v-for="k in KINDS" :key="k" class="num">{{ t(`aimp.kind_${k}`) }}</th></tr></thead>
            <tbody>
              <tr v-for="op in OPS" v-show="sum(op) > 0 || op === 'create'" :key="op" class="border-t border-default">
                <td class="py-1">{{ t(`aimp.op_${op}`) }}</td>
                <td v-for="k in KINDS" :key="k" class="num" :class="{ 'text-error': (op === 'error' || op === 'conflict') && cell(op, k) > 0 }">{{ cell(op, k) }}</td>
              </tr>
            </tbody>
          </table>
          <p class="text-sm">{{ t('aimp.members', { add: result.counts?.members?.add ?? 0, remove: result.counts?.members?.remove ?? 0 }) }}</p>
          <p v-if="sum('orphan')" class="text-sm text-muted">{{ t('aimp.orphans', { n: sum('orphan') }) }}</p>
          <details v-for="op in DETAILS" v-show="result.items?.[op]?.length" :key="op" class="text-sm">
            <summary class="cursor-pointer">{{ t(`aimp.op_${op}`) }} ({{ sum(op) }})</summary>
            <ul class="mt-1 ps-4 flex flex-col gap-0.5">
              <li v-for="(it, i) in result.items[op]" :key="i" class="text-xs"><span class="font-mono">{{ it.name }}</span><span v-if="it.detail" class="text-muted"> — {{ it.detail }}</span></li>
            </ul>
          </details>
          <div v-if="result.mode === 'preview'" class="flex flex-wrap gap-2 items-center">
            <UButton icon="i-lucide-download" color="primary" :label="t('aimp.apply')" :loading="busy === 'apply' || (!!imp?.requestPending && busy === 'apply')" :disabled="!canApply" data-test="aimp-apply" @click="confirm.open = true" />
            <span v-if="!previewFresh" class="text-xs text-muted">{{ t('aimp.stale') }}</span>
          </div>
          <p v-else class="text-xs text-muted">{{ t('aimp.after_apply') }}</p>
        </template>
        <p v-else class="text-sm text-error" data-test="aimp-result-error">{{ result.message }}</p>
      </template>
    </div>

    <UModal v-model:open="confirm.open" :title="t('aimp.confirm_title')" :description="t('aimp.confirm_desc', { realm: imp?.realm ?? '' })">
      <template #body>
        <div class="flex flex-col gap-3">
          <p class="text-sm">{{ t('aimp.confirm_counts', { create: sum('create'), update: sum('update'), move: sum('move'), add: result?.counts?.members?.add ?? 0, remove: result?.counts?.members?.remove ?? 0 }) }}</p>
          <UAlert color="info" variant="subtle" icon="i-lucide-shield-check" :title="t('aimp.confirm_safe')" />
          <UCheckbox v-model="confirm.read" :label="t('aimp.confirm_read')" data-test="aimp-confirm-read" />
          <div class="flex justify-end gap-2">
            <UButton color="neutral" variant="outline" :label="t('common.cancel')" @click="confirm.open = false; confirm.read = false" />
            <UButton icon="i-lucide-download" :label="t('aimp.apply')" :disabled="!confirm.read" data-test="aimp-confirm" @click="apply" />
          </div>
        </div>
      </template>
    </UModal>
  </UCard>
</template>
