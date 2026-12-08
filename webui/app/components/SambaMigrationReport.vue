<script setup lang="ts">
// B1 — rapport de compatibilité de l'AD source, en LECTURE SEULE : serveurs LDAPS (certificat vérifié), compte de lecture dont le mot de passe
// est saisi à chaque rapport et jamais conservé. Le rapport propose un chemin (jonction ou domaine neuf), liste les constats et esquisse les
// vagues de bascule des postes ; l'administrateur décide. Aucune écriture dans la source.
const { t } = useT(); const api = useApi(); const toast = useToast(); const fmt = useFmt()
const data = ref<any>(null), busy = ref(''), err = ref('')
const src = reactive({ urls: '', bindDn: '', caPem: '' })
const pw = ref('')
async function load() {
  try {
    data.value = await api.call('GET', '/samba/migration', undefined, { silent: true })
    const s = data.value?.source
    if (s) Object.assign(src, { urls: s.urls.join(', '), bindDn: s.bindDn, caPem: s.caPem ?? '' })
  } catch (e: any) { err.value = e?.info?.message ?? '' }
}
async function saveSource() {
  busy.value = 'source'; err.value = ''
  try { await api.call('PUT', '/samba/migration/source', { urls: src.urls.split(/[\s,;]+/).filter(Boolean), bindDn: src.bindDn, ...(src.caPem.trim() ? { caPem: src.caPem.trim() } : {}) }); toast.add({ title: t('admig.source_saved'), color: 'success' }); await load() }
  catch (e: any) { err.value = e?.info?.message ?? t('err.internal') } finally { busy.value = '' }
}
async function run() {
  busy.value = 'report'; err.value = ''
  try { await api.call('POST', '/samba/migration/report', { password: pw.value }); toast.add({ title: t('admig.done'), color: 'success' }); await load() }
  catch (e: any) { err.value = e?.info?.message ?? t('err.internal') } finally { busy.value = ''; pw.value = '' }
}
const report = computed(() => data.value?.report ?? null)
const raw = computed(() => report.value?.raw ?? null)
const a = computed(() => report.value?.assessment ?? null)
const sevColor = (s: string) => (s === 'blocker' ? 'error' : s === 'warning' ? 'warning' : 'neutral')
const LEVELS: Record<number, string> = { 2: '2003', 3: '2008', 4: '2008 R2', 5: '2012', 6: '2012 R2', 7: '2016', 10: '2025' }
const lvl = (n: number | null) => (n == null ? '—' : LEVELS[n] ?? String(n))
const osRows = computed(() => Object.entries(raw.value?.computers?.byOs ?? {}).sort((x: any, y: any) => y[1] - x[1]))
await load()
</script>

<template>
  <div class="flex flex-col gap-3">
    <p class="text-sm text-muted">{{ t('admig.intro') }}</p>
    <UCard>
      <template #header><span class="font-medium">{{ t('admig.source') }}</span></template>
      <div class="grid gap-3 sm:grid-cols-2">
        <UFormField :label="t('admig.urls')" :help="t('admig.urls_hint')" required><UInput v-model="src.urls" class="w-full font-mono" placeholder="ldaps://dc1.ancien.example.test" data-test="mig-urls" /></UFormField>
        <UFormField :label="t('admig.bind')" :help="t('admig.bind_hint')" required><UInput v-model="src.bindDn" class="w-full font-mono" placeholder="lecture@ancien.example.test" data-test="mig-bind" /></UFormField>
        <UFormField :label="t('admig.ca')" :help="t('admig.ca_hint')" class="sm:col-span-2"><UTextarea v-model="src.caPem" :rows="3" class="w-full font-mono text-xs" placeholder="-----BEGIN CERTIFICATE-----" data-test="mig-ca" /></UFormField>
      </div>
      <div class="flex gap-2 mt-3"><UButton icon="i-lucide-save" :label="t('common.save')" :loading="busy === 'source'" :disabled="!!busy" data-test="mig-source-save" @click="saveSource" /></div>
    </UCard>

    <UCard>
      <template #header><span class="font-medium">{{ t('admig.run_title') }}</span></template>
      <p class="text-sm text-muted mb-3">{{ t('admig.run_help') }}</p>
      <div class="flex flex-wrap gap-2 items-end">
        <UFormField :label="t('admig.password')" class="flex-1 min-w-64"><UInput v-model="pw" type="password" class="w-full" autocomplete="off" data-test="mig-password" /></UFormField>
        <UButton icon="i-lucide-scan-search" :label="t('admig.run')" :loading="busy === 'report'" :disabled="!!busy || !pw || !data?.source" data-test="mig-run" @click="run" />
      </div>
      <p v-if="err" class="text-sm text-error mt-2" role="alert">{{ err }}</p>
    </UCard>

    <template v-if="report && a && raw">
      <UCard data-test="mig-path">
        <template #header>
          <div class="flex items-center justify-between gap-2">
            <span class="font-medium">{{ t('admig.path_title') }}</span>
            <UBadge color="primary" variant="subtle" :label="t(`admig.path_${a.path}`)" data-test="mig-path-badge" />
          </div>
        </template>
        <p class="text-sm">{{ t(`admig.path_${a.path}_body`) }}</p>
        <p v-if="a.alternatives.length" class="text-xs text-muted mt-2">{{ t('admig.alternatives', { list: a.alternatives.map((x: string) => t(`admig.path_${x}`)).join(', ') }) }}</p>
        <p class="text-xs text-dimmed mt-2">{{ t('admig.read_at', { date: fmt.dateTime(raw.at), server: raw.server, source: t(`admig.source_${raw.source}`) }) }}</p>
      </UCard>

      <UCard>
        <template #header><span class="font-medium">{{ t('admig.findings') }}</span></template>
        <ul class="flex flex-col gap-2" data-test="mig-findings">
          <li v-for="f in a.findings" :key="f.code" class="flex gap-2 items-start text-sm">
            <UBadge :color="(sevColor(f.severity) as any)" variant="subtle" :label="t(`admig.sev_${f.severity}`)" class="shrink-0" />
            <span>{{ t(`admig.f_${f.code}`, f.values ?? {}) }}</span>
          </li>
        </ul>
      </UCard>

      <UCard>
        <template #header><span class="font-medium">{{ t('admig.inventory') }}</span></template>
        <dl class="grid grid-cols-2 sm:grid-cols-3 gap-x-6 gap-y-3 text-sm">
          <div><dt class="text-muted">{{ t('admig.domain') }}</dt><dd class="font-mono text-xs">{{ raw.rootDse.defaultNamingContext }}</dd></div>
          <div><dt class="text-muted">{{ t('samba.levels') }}</dt><dd>{{ t('samba.levels_value', { d: lvl(raw.rootDse.domainLevel), f: lvl(raw.rootDse.forestLevel) }) }}</dd></div>
          <div><dt class="text-muted">{{ t('samba.schema') }}</dt><dd class="num">{{ raw.schemaVersion ?? '—' }}</dd></div>
          <div><dt class="text-muted">{{ t('admig.users') }}</dt><dd>{{ t('admig.users_value', { n: raw.users.total, sys: raw.users.system, off: raw.users.disabled, stale: raw.users.stale }) }}</dd></div>
          <div><dt class="text-muted">{{ t('admig.computers') }}</dt><dd>{{ t('admig.computers_value', { c: raw.computers.windowsClients, s: raw.computers.windowsServers, o: raw.computers.other }) }}</dd></div>
          <div><dt class="text-muted">{{ t('admig.groups') }}</dt><dd>{{ t('admig.groups_value', { n: raw.groups.total, d: raw.groups.maxDepth }) }}</dd></div>
          <div><dt class="text-muted">{{ t('admig.gpos') }}</dt><dd>{{ t('admig.gpos_value', { n: raw.gpos, l: raw.gpoLinks }) }}</dd></div>
          <div><dt class="text-muted">{{ t('admig.ous') }}</dt><dd class="num">{{ raw.ous }}</dd></div>
          <div><dt class="text-muted">{{ t('admig.zones') }}</dt><dd class="num">{{ raw.dnsZones }}</dd></div>
        </dl>
        <table v-if="osRows.length" class="w-full text-sm mt-4">
          <thead><tr class="text-left text-muted"><th class="py-1">{{ t('admig.os') }}</th><th class="num">{{ t('admig.count') }}</th></tr></thead>
          <tbody><tr v-for="[os, n] in osRows" :key="os" class="border-t border-default"><td class="py-1">{{ os }}</td><td class="num">{{ n }}</td></tr></tbody>
        </table>
      </UCard>

      <UCard data-test="mig-waves">
        <template #header><span class="font-medium">{{ t('admig.waves') }}</span></template>
        <p v-if="a.path === 'join'" class="text-sm" data-test="mig-waves-join">{{ t('admig.waves_join') }}</p>
        <template v-else>
          <p class="text-sm">{{ a.waves.clients ? t('admig.waves_body', { n: a.waves.clients, pilot: a.waves.pilot, waves: a.waves.waves, per: a.waves.perWave }) : t('admig.waves_none') }}</p>
          <p class="text-xs text-dimmed mt-2">{{ t('admig.waves_note') }}</p>
        </template>
      </UCard>
    </template>
  </div>
</template>
