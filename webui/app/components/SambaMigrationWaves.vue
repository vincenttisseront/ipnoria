<script setup lang="ts">
// B5.1 — vagues d'activation des comptes repris : chaque utilisateur reçoit par courriel un mot de passe temporaire (à changer à la première
// ouverture de session). Prérequis : une adresse pour chaque membre, un serveur d'envoi chiffré au certificat vérifié (réglages des alertes).
// Les mots de passe ne passent que par la mémoire de la console, le temps de l'envoi : ils ne sont jamais affichés ni conservés.
const { t } = useT(); const api = useApi(); const toast = useToast(); const fmt = useFmt()
const data = ref<any>(null), busy = ref(''), err = ref('')
const edit = reactive({ open: false, id: '' as string, name: '', users: [] as string[], computers: [] as string[], filter: '', tab: 'users' as 'users' | 'computers' })
const confirm = reactive({ open: false, kind: '' as '' | 'activate' | 'deactivate' | 'resend' | 'open', wave: null as any, text: '', ids: [] as string[] })
const shown = reactive<Record<string, boolean>>({})
const active = computed(() => !!data.value?.requestPending || ['root', 'mail'].includes(data.value?.job?.phase))
async function load() { try { data.value = await api.call('GET', '/samba/migration/waves', undefined, { silent: true }) } catch (e: any) { err.value = e?.info?.message ?? '' } }
async function settle() { for (let i = 0; i < 600; i++) { await new Promise((r) => setTimeout(r, 1500)); await load(); if (!active.value) return } }
async function act(key: string, fn: () => Promise<unknown>, done?: string) {
  if (busy.value) return
  busy.value = key; err.value = ''
  try { await fn(); await settle(); if (done) toast.add({ title: done, color: 'success' }) } catch (e: any) { err.value = e?.info?.message ?? t('err.internal') } finally { busy.value = '' }
}
const refresh = () => act('refresh', () => api.call('POST', '/samba/migration/accounts/refresh', {}))
const refreshPcs = () => act('refresh-pcs', () => api.call('POST', '/samba/migration/computers/refresh', {}))
const closePcs = (w: any) => act(`act-${w.id}`, () => api.call('POST', `/samba/migration/waves/${w.id}/computers/close`, {}))
const allPcs = computed<any[]>(() => data.value?.computers ?? [])
const pcCandidates = computed(() => allPcs.value.filter((p) => !p.wave || p.wave === edit.id).filter((p) => !edit.filter || `${p.sam} ${p.os} ${p.dns}`.toLowerCase().includes(edit.filter.toLowerCase())))
const pcReady = computed(() => !!data.value?.bascule?.keytab && !!data.value?.bascule?.directory)
const accounts = computed<any[]>(() => data.value?.accounts?.list ?? [])
const byId = computed(() => new Map(accounts.value.map((a) => [a.id, a])))
const candidates = computed(() => accounts.value.filter((a) => !a.wave || a.wave === edit.id)
  .filter((a) => !edit.filter || `${a.sam} ${a.name} ${a.mail}`.toLowerCase().includes(edit.filter.toLowerCase())))
// adresse : une seule « @ », une partie locale, un domaine avec un point, aucun blanc (sans expression à retours arrière)
function noMail(a: any): boolean {
  const m = String(a?.mail ?? ''), at = m.indexOf('@'), dom = m.slice(at + 1)
  return /\s/.test(m) || at < 1 || m.indexOf('@', at + 1) !== -1 || dom.indexOf('.') < 1 || dom.endsWith('.')
}
const editMissing = computed(() => edit.users.filter((id) => noMail(byId.value.get(id))).length)
function openEdit(w?: any) { Object.assign(edit, { open: true, id: w?.id ?? '', name: w?.name ?? '', users: w ? w.users.map((u: any) => u.id) : [], computers: w ? (w.computers ?? []).map((p: any) => p.id) : [], filter: '', tab: 'users' }) }
function toggleAll() {
  const key = edit.tab, ids = (key === 'users' ? candidates.value : pcCandidates.value).map((a) => a.id), cur = edit[key], all = ids.every((i) => cur.includes(i))
  edit[key] = all ? cur.filter((i) => !ids.includes(i)) : [...new Set([...cur, ...ids])]
}
async function saveEdit() {
  const body = { name: edit.name, users: edit.users, computers: edit.computers }
  await act('edit', async () => { await (edit.id ? api.call('PUT', `/samba/migration/waves/${edit.id}`, body) : api.call('POST', '/samba/migration/waves', body)); edit.open = false })
}
const remove = (w: any) => act(`del-${w.id}`, () => api.call('DELETE', `/samba/migration/waves/${w.id}`))
function ask(kind: 'activate' | 'deactivate' | 'resend' | 'open', w: any, ids: string[] = []) { Object.assign(confirm, { open: true, kind, wave: w, text: '', ids }) }
async function run() {
  const w = confirm.wave, kind = confirm.kind, ids = confirm.ids
  confirm.open = false
  if (kind === 'activate') await act(`act-${w.id}`, () => api.call('POST', `/samba/migration/waves/${w.id}/activate`, { confirm: confirm.text }), t('awave.activated'))
  else if (kind === 'deactivate') await act(`act-${w.id}`, () => api.call('POST', `/samba/migration/waves/${w.id}/deactivate`, { confirm: confirm.text }), t('awave.deactivated'))
  else if (kind === 'open') await act(`act-${w.id}`, () => api.call('POST', `/samba/migration/waves/${w.id}/computers/open`, { confirm: confirm.text }), t('awave.pc_opened'))
  else await act(`act-${w.id}`, () => api.call('POST', `/samba/migration/waves/${w.id}/resend`, { ids }), t('awave.resent'))
}
const resendable = (w: any) => w.users.filter((u: any) => u.enabled && u.mustChange && !noMail(u)).map((u: any) => u.id)
const isActive = (w: any) => !!w.activatedAt && !w.deactivatedAt
const locked = (w: any) => isActive(w) || w.open
function pcState(p: any): { label: string; color: string } {
  if (!p.known) return { label: t('awave.u_unknown'), color: 'error' }
  if (p.joined) return { label: t('awave.pc_joined'), color: 'success' }
  if (p.error) return { label: t(`err.${p.error}`), color: 'error' }
  if (p.stagedAt) return { label: t('awave.pc_staged'), color: 'info' }
  if (p.contacts) return { label: t('awave.pc_contacted'), color: 'info' }
  return { label: t('awave.pc_waiting'), color: 'neutral' }
}
function stateOf(u: any): { label: string; color: string } {
  if (!u.known) return { label: t('awave.u_unknown'), color: 'error' }
  if (!u.enabled) return { label: t('awave.u_disabled'), color: 'neutral' }
  if (!u.mustChange) return { label: t('awave.u_signed_in'), color: 'success' }
  if (u.unused) return { label: t('awave.u_unused', { n: data.value?.unusedDays ?? 7 }), color: 'warning' }
  return { label: t('awave.u_waiting'), color: 'info' }
}
await load()
</script>

<template>
  <UCard data-test="awave-card">
    <template #header>
      <div class="flex items-center justify-between gap-2">
        <span class="font-medium">{{ t('awave.title') }}</span>
        <UButton size="sm" color="neutral" variant="outline" icon="i-lucide-refresh-cw" :label="t('awave.refresh')" :loading="busy === 'refresh'" :disabled="!!busy || active || !data?.provisioned" data-test="awave-refresh" @click="refresh" />
      </div>
    </template>
    <div class="flex flex-col gap-3">
      <p class="text-sm text-muted">{{ t('awave.intro') }}</p>
      <UAlert v-if="data && !data.provisioned" color="warning" variant="subtle" icon="i-lucide-info" :title="t('aimp.no_domain')" />
      <UAlert v-else-if="data && !data.smtp.ok" color="warning" variant="subtle" icon="i-lucide-mail-warning" :title="t(`awave.smtp_${data.smtp.reason}`)" data-test="awave-smtp">
        <template #description><NuxtLink to="/system#alerts" class="underline">{{ t('awave.smtp_link') }}</NuxtLink></template>
      </UAlert>
      <p v-if="data?.accounts" class="text-xs text-dimmed">{{ t('awave.accounts', { n: accounts.length, free: data.free, date: fmt.dateTime(data.accounts.at * 1000) }) }}</p>
      <p v-else-if="data?.provisioned" class="text-xs text-dimmed">{{ t('awave.accounts_none') }}</p>
      <p v-if="err" class="text-sm text-error" role="alert" data-test="awave-error">{{ err }}</p>
      <div v-if="data?.job && ['root', 'mail'].includes(data.job.phase)" class="flex items-center gap-2 text-sm" data-test="awave-job">
        <UIcon name="i-lucide-loader-circle" class="animate-spin" />
        <span>{{ t(`awave.job_${data.job.phase}`, { sent: data.job.sent, failed: data.job.failed, total: data.job.total }) }}</span>
      </div>
      <p v-else-if="data?.job?.phase === 'failed'" class="text-sm text-error">{{ t('awave.job_failed', { message: data.job.message }) }}</p>

      <div v-for="w in data?.waves ?? []" :key="w.id" class="border border-default rounded-md p-3 flex flex-col gap-2" :data-test="`awave-${w.name}`">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="flex items-center gap-2">
            <span class="font-medium">{{ w.name }}</span>
            <UBadge :color="isActive(w) ? 'success' : w.deactivatedAt ? 'neutral' : 'info'" variant="subtle" :label="isActive(w) ? t('awave.s_active', { date: fmt.dateTime(w.activatedAt) }) : w.deactivatedAt ? t('awave.s_deactivated') : t('awave.s_ready')" />
          </div>
          <div class="flex flex-wrap gap-2">
            <UButton v-if="!isActive(w) && w.users.length" size="sm" icon="i-lucide-send" :label="t('awave.activate')" :loading="busy === `act-${w.id}`" :disabled="!!busy || active || !data.smtp.ok || w.counts.missingMail > 0" :data-test="`awave-activate-${w.name}`" @click="ask('activate', w)" />
            <UButton v-if="isActive(w) && resendable(w).length" size="sm" color="neutral" variant="outline" icon="i-lucide-mail" :label="t('awave.resend', { n: resendable(w).length })" :disabled="!!busy || active || !data.smtp.ok" @click="ask('resend', w, resendable(w))" />
            <UButton v-if="isActive(w)" size="sm" color="error" variant="outline" icon="i-lucide-undo-2" :label="t('awave.deactivate')" :disabled="!!busy || active" :data-test="`awave-deactivate-${w.name}`" @click="ask('deactivate', w)" />
            <UButton v-if="!locked(w)" size="sm" color="neutral" variant="ghost" icon="i-lucide-pencil" :aria-label="t('common.edit')" :disabled="!!busy || active" @click="openEdit(w)" />
            <UButton v-if="!locked(w)" size="sm" color="error" variant="ghost" icon="i-lucide-trash-2" :aria-label="t('common.delete')" :loading="busy === `del-${w.id}`" :disabled="!!busy || active" @click="remove(w)" />
          </div>
        </div>
        <p v-if="w.users.length" class="text-xs text-muted">{{ t('awave.counts', w.counts) }}</p>
        <p v-if="w.counts.missingMail" class="text-xs text-error">{{ t('awave.missing_mail', { n: w.counts.missingMail }) }}</p>
        <button type="button" class="text-xs text-left underline text-muted" @click="shown[w.id] = !shown[w.id]">{{ shown[w.id] ? t('awave.hide') : t('awave.show') }}</button>
        <table v-if="shown[w.id]" class="w-full text-sm">
          <thead><tr class="text-left text-muted"><th class="py-1">{{ t('awave.c_user') }}</th><th>{{ t('awave.c_mail') }}</th><th>{{ t('awave.c_state') }}</th><th>{{ t('awave.c_sent') }}</th></tr></thead>
          <tbody>
            <tr v-for="u in w.users" :key="u.id" class="border-t border-default">
              <td class="py-1"><span class="font-mono text-xs">{{ u.sam || u.id }}</span> <span class="text-muted">{{ u.name }}</span></td>
              <td :class="noMail(u) ? 'text-error' : ''">{{ u.mail || t('awave.no_mail') }}</td>
              <td><UBadge :color="(stateOf(u).color as any)" variant="subtle" :label="stateOf(u).label" /></td>
              <td class="text-xs">{{ u.mailState ? (u.mailState.ok ? fmt.dateTime(u.mailState.at) : t('awave.mail_failed', { detail: u.mailState.detail })) : '—' }}</td>
            </tr>
          </tbody>
        </table>
        <template v-if="w.computers.length">
          <div class="flex flex-wrap items-center justify-between gap-2 border-t border-default pt-2" :data-test="`awave-pcs-${w.name}`">
            <span class="text-sm">{{ t('awave.pc_counts', w.computerCounts) }}</span>
            <div class="flex gap-2">
              <UBadge v-if="w.open" color="success" variant="subtle" :label="t('awave.pc_open_since', { date: fmt.dateTime(w.computersOpenedAt) })" />
              <UButton v-if="!w.open" size="sm" color="neutral" variant="outline" icon="i-lucide-monitor-up" :label="t('awave.pc_open')" :disabled="!!busy || active || !pcReady" :data-test="`awave-pc-open-${w.name}`" @click="ask('open', w)" />
              <UButton v-else size="sm" color="neutral" variant="outline" icon="i-lucide-monitor-x" :label="t('awave.pc_close')" :loading="busy === `act-${w.id}`" :disabled="!!busy" :data-test="`awave-pc-close-${w.name}`" @click="closePcs(w)" />
            </div>
          </div>
          <table v-if="shown[w.id]" class="w-full text-sm">
            <thead><tr class="text-left text-muted"><th class="py-1">{{ t('awave.c_pc') }}</th><th>{{ t('awave.c_os') }}</th><th>{{ t('awave.c_state') }}</th><th class="num">{{ t('awave.c_profiles') }}</th></tr></thead>
            <tbody>
              <tr v-for="p in w.computers" :key="p.id" class="border-t border-default">
                <td class="py-1 font-mono text-xs">{{ p.sam || p.id }}</td>
                <td class="text-xs text-muted">{{ p.newOs || p.os }}</td>
                <td><UBadge :color="(pcState(p).color as any)" variant="subtle" :label="pcState(p).label" /></td>
                <td class="num">{{ p.stagedAt ? p.profiles : '—' }}</td>
              </tr>
            </tbody>
          </table>
        </template>
      </div>
      <UAlert v-if="data?.computers?.length && !pcReady" color="info" variant="subtle" icon="i-lucide-info" :title="t('awave.pc_prereq')" data-test="awave-pc-prereq" />
      <div class="flex flex-wrap gap-2">
        <UButton v-if="data?.computers?.length" icon="i-lucide-refresh-cw" color="neutral" variant="outline" :label="t('awave.pc_refresh')" :loading="busy === 'refresh-pcs'" :disabled="!!busy || active || !data?.provisioned" data-test="awave-pc-refresh" @click="refreshPcs" />
      </div>
      <div><UButton icon="i-lucide-plus" color="neutral" variant="outline" :label="t('awave.new')" :disabled="!!busy || active || (!accounts.length && !allPcs.length)" data-test="awave-new" @click="openEdit()" /></div>
    </div>

    <UModal v-model:open="edit.open" :title="edit.id ? t('awave.edit_title') : t('awave.new_title')">
      <template #body>
        <div class="flex flex-col gap-3">
          <UFormField :label="t('awave.name')" required><UInput v-model="edit.name" class="w-full" data-test="awave-name" /></UFormField>
          <UTabs v-model="edit.tab" :items="[{ label: t('awave.tab_users', { n: edit.users.length }), value: 'users' }, { label: t('awave.tab_pcs', { n: edit.computers.length }), value: 'computers' }]" :content="false" />
          <div class="flex gap-2 items-end">
            <UFormField :label="t('awave.filter')" class="flex-1"><UInput v-model="edit.filter" icon="i-lucide-search" class="w-full" /></UFormField>
            <UButton color="neutral" variant="outline" :label="t('awave.toggle_all')" @click="toggleAll" />
          </div>
          <div v-if="edit.tab === 'computers'" class="max-h-72 overflow-auto border border-default rounded-md p-2 flex flex-col gap-1">
            <label v-for="p in pcCandidates" :key="p.id" class="flex items-center gap-2 text-sm">
              <input v-model="edit.computers" type="checkbox" :value="p.id" :data-test="`awave-pick-pc-${p.sam}`">
              <span class="font-mono text-xs">{{ p.sam }}</span><span class="text-muted truncate">{{ p.os }}</span>
              <span v-if="!p.enabled" class="ms-auto text-xs text-dimmed">{{ t('awave.u_disabled') }}</span>
            </label>
            <p v-if="!pcCandidates.length" class="text-xs text-muted">{{ t('awave.pc_none') }}</p>
          </div>
          <div v-else class="max-h-72 overflow-auto border border-default rounded-md p-2 flex flex-col gap-1">
            <label v-for="a in candidates" :key="a.id" class="flex items-center gap-2 text-sm">
              <input v-model="edit.users" type="checkbox" :value="a.id" :data-test="`awave-pick-${a.sam}`">
              <span class="font-mono text-xs">{{ a.sam }}</span><span class="text-muted truncate">{{ a.name }}</span>
              <span class="ms-auto text-xs" :class="noMail(a) ? 'text-error' : 'text-dimmed'">{{ a.mail || t('awave.no_mail') }}</span>
            </label>
          </div>
          <p class="text-xs text-muted">{{ t('awave.selected', { n: edit.users.length }) }}<span v-if="editMissing" class="text-error"> — {{ t('awave.missing_mail', { n: editMissing }) }}</span></p>
          <div class="flex justify-end gap-2">
            <UButton color="neutral" variant="outline" :label="t('common.cancel')" @click="edit.open = false" />
            <UButton icon="i-lucide-save" :label="t('common.save')" :loading="busy === 'edit'" :disabled="!edit.name.trim() || (!edit.users.length && !edit.computers.length) || !!busy" data-test="awave-save" @click="saveEdit" />
          </div>
        </div>
      </template>
    </UModal>

    <UModal v-model:open="confirm.open" :title="t(`awave.confirm_${confirm.kind}_title`, { name: confirm.wave?.name ?? '' })">
      <template #body>
        <div class="flex flex-col gap-3">
          <p class="text-sm">{{ t(`awave.confirm_${confirm.kind}`, { n: confirm.kind === 'resend' ? confirm.ids.length : confirm.kind === 'open' ? confirm.wave?.computers?.length ?? 0 : confirm.wave?.users?.length ?? 0 }) }}</p>
          <UFormField v-if="confirm.kind !== 'resend'" :label="t('awave.confirm_type', { name: confirm.wave?.name ?? '' })"><UInput v-model="confirm.text" class="w-full" autocomplete="off" data-test="awave-confirm-text" /></UFormField>
          <div class="flex justify-end gap-2">
            <UButton color="neutral" variant="outline" :label="t('common.cancel')" @click="confirm.open = false" />
            <UButton :color="confirm.kind === 'deactivate' ? 'error' : 'primary'" :label="t(`awave.confirm_${confirm.kind}_go`)" :disabled="confirm.kind !== 'resend' && confirm.text !== confirm.wave?.name" data-test="awave-confirm" @click="run" />
          </div>
        </div>
      </template>
    </UModal>
  </UCard>
</template>
