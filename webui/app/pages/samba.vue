<script setup lang="ts">
// Annuaire — contrôleur de domaine Samba AD hébergé par CE nœud (B2.0 : un contrôleur, domaine neuf). Parcours en trois étapes :
// réserver le domaine et l'adresse dédiée du contrôleur, déployer la configuration DNS (le BIND d'Ipnoria cesse d'écouter cette adresse),
// créer le domaine. Le service est piloté par root (ddibuntu-samba) à partir d'une demande déposée par la console : après chaque action on
// attend la publication du résultat. Le mot de passe de l'administrateur du domaine n'est montré qu'une fois et n'est jamais conservé.
// B2.1 : depuis le leader, un contrôleur de plus est réservé sur un autre nœud de données ; la jonction se lance depuis la console de CE nœud.
const { t } = useT(); const api = useApi(); const toast = useToast(); const { ask } = useConfirm(); const fmt = useFmt()
const { isAdmin } = useRole()
const tab = useHashTab('controller', ['controller', 'migration'])
const tabs = computed(() => [{ label: t('samba.tab_controller'), value: 'controller', icon: 'i-lucide-landmark' }, { label: t('samba.tab_migration'), value: 'migration', icon: 'i-lucide-scan-search' }])

const data = ref<any>(null), busy = ref(''), err = ref('')
const status = computed(() => data.value?.status ?? null)
const settings = computed(() => data.value?.settings ?? null)
const result = computed(() => data.value?.result ?? null)
const provisioned = computed(() => !!status.value?.provisioned)
const mine = computed(() => data.value?.mine ?? null)
const isMember = computed(() => mine.value?.kind === 'member')
const canWriteDb = computed(() => data.value?.role !== 'replica')   // un secondaire du cluster ne réserve rien et ne déploie rien (base en lecture seule)
const waiting = computed(() => !!busy.value || !!data.value?.requestPending)
async function load() { try { data.value = await api.call('GET', '/samba', undefined, { silent: true }) } catch (e: any) { err.value = e?.info?.message ?? '' } }
async function settle() {   // attend que root ait traité la demande (le résultat est publié, la demande disparaît) : 4 minutes au plus
  for (let i = 0; i < 160; i++) { await new Promise((r) => setTimeout(r, 1500)); await load(); if (!data.value?.requestPending) return }
}
async function run(kind: string, fn: () => Promise<unknown>, wait = true) {
  if (waiting.value) return
  busy.value = kind; err.value = ''
  try { await fn(); if (wait) { toast.add({ title: t('samba.sent'), color: 'success' }); await settle() } else await load() }
  catch (e: any) { err.value = e?.info?.message ?? t('err.internal') } finally { busy.value = '' }
}

// ---- Étape 1 : réservation ----
const form = reactive({ realm: '', netbios: '', dc: '', address: '', nets: '', mode: 'existing' as 'existing' | 'new', server: '', account: 'Administrator' })
const split = (v: string) => v.split(/[\s,;]+/).map((x) => x.trim()).filter(Boolean)
// Réseaux clients : choisis parmi les sous-réseaux de l'IPAM (saisie libre possible pour un réseau qui n'y figure pas)
const { data: ipamSubnets } = useFetch<any>('/api/ipam/subnets')
const ipamNets = computed<{ cidr: string; name: string }[]>(() => {
  const seen = new Set<string>()
  return (ipamSubnets.value?.items ?? []).filter((s: any) => s.family === 4 && typeof s.cidr === 'string' && !seen.has(s.cidr) && seen.add(s.cidr)).map((s: any) => ({ cidr: s.cidr, name: s.name ?? '' }))
})
const ip4 = (a: string) => { const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(a.trim()); return m && m.slice(1).every((x) => +x < 256) ? ((+m[1]! << 24) | (+m[2]! << 16) | (+m[3]! << 8) | +m[4]!) >>> 0 : null }
const inCidr = (addr: string, cidr: string) => { const [n, l] = cidr.split('/'); const a = ip4(addr), b = ip4(n ?? ''), len = Number(l); return a !== null && b !== null && len >= 0 && len <= 32 && (len === 0 || (a >>> (32 - len)) === (b >>> (32 - len))) }
const netHas = (text: string, cidr: string) => split(text).includes(cidr)
const netToggle = (text: string, cidr: string) => (netHas(text, cidr) ? split(text).filter((x) => x !== cidr) : [...split(text), cidr]).join(', ')
// le réseau de l'adresse du contrôleur est coché d'office (le plus précis qui la contient), tant que rien n'a été choisi
watch([() => form.address, ipamNets], () => {
  if (settings.value || form.nets.trim()) return
  const best = ipamNets.value.filter((n) => inCidr(form.address, n.cidr)).sort((a, b) => Number(b.cidr.split('/')[1]) - Number(a.cidr.split('/')[1]))[0]
  if (best) form.nets = best.cidr
})
watch(settings, (s) => { if (s) Object.assign(form, { realm: s.realm, netbios: s.netbios, dc: s.dc, address: s.address, nets: s.nets.join(', '), mode: s.existing ? 'existing' : 'new', server: s.existing?.server ?? '', account: s.existing?.account ?? 'Administrator' }) }, { immediate: true })
const joinsExisting = computed(() => !!settings.value?.existing)
function suggestNetbios() { if (!form.netbios && form.realm) form.netbios = (form.realm.split('.')[0] ?? '').toUpperCase().slice(0, 15) }
const reserve = () => run('reserve', async () => {
  await api.call('PUT', '/samba/settings', { realm: form.realm, netbios: form.netbios, dc: form.dc, address: form.address, nets: split(form.nets), level: '2016',
    ...(form.mode === 'existing' ? { existing: { server: form.server, account: form.account || 'Administrator' } } : {}) })
  toast.add({ title: t('samba.reserved'), color: 'success' })
}, false)
async function release() {
  if (!(await ask(t('samba.release_title'), t('samba.release_body'), true))) return
  await run('release', () => api.call('DELETE', '/samba/settings'), false)
}

// ---- Étape 2 : déploiement DNS (toute la configuration en attente part avec) ----
async function deployDns() {
  if (!(await ask(t('samba.dns_title'), t('samba.dns_body'), false))) return
  await run('dns', async () => {
    const r: any = await api.call('POST', '/system/apply', { deploy: true })
    if (!r?.deployed) throw Object.assign(new Error('apply'), { info: { message: t('samba.dns_failed') } })
    await new Promise((res) => setTimeout(res, 3000))   // le rechargement de BIND par root est asynchrone
  }, false)
}

// ---- Étape 3 : création du domaine ----
const pw = reactive({ text: '', show: false })
const shown = reactive({ open: false, password: '' })
async function provision() {
  if (!(await ask(t('samba.provision_title'), t('samba.provision_body', { realm: settings.value?.realm ?? '', address: settings.value?.address ?? '' }), false))) return
  await run('provision', async () => {
    const r: any = await api.call('POST', '/samba/provision', { password: pw.text || null })
    pw.text = ''
    if (r?.password) Object.assign(shown, { open: true, password: r.password })
  })
}
async function copy(v: string) { try { await navigator.clipboard.writeText(v); toast.add({ title: t('common.copied'), color: 'success' }) } catch { /* presse-papiers indisponible */ } }

// ---- B2.1 : contrôleurs supplémentaires (réservés depuis le leader) ----
const mf = reactive({ node: '', dc: '', address: '' })
const addMember = () => run('member', async () => {
  await api.call('POST', '/samba/members', { node: mf.node, dc: mf.dc, address: mf.address })
  Object.assign(mf, { node: '', dc: '', address: '' }); toast.add({ title: t('samba.member_reserved'), color: 'success' })
}, false)
async function removeMember(n: string) {
  if (!(await ask(t('samba.member_remove_title'), t('samba.member_remove_body', { node: n }), true))) return
  await run('member', () => api.call('DELETE', `/samba/members/${encodeURIComponent(n)}`), false)
}
const jp = reactive({ text: '', show: false })
async function joinDomain() {
  const ex = joinsExisting.value && !isMember.value
  if (!(await ask(t(ex ? 'samba.joinx_title' : 'samba.join_title'), t(ex ? 'samba.joinx_body' : 'samba.join_body', { realm: settings.value?.realm ?? '', address: mine.value?.address ?? '', server: settings.value?.existing?.server ?? '' }), false))) return
  await run('join', async () => { try { await api.call('POST', '/samba/join', { password: jp.text }) } finally { jp.text = '' } })
}
const fs = reactive({ open: false, text: '' })
async function fsmo() { fs.open = false; await run('fsmo', async () => { try { await api.call('POST', '/samba/fsmo', { password: fs.text }) } finally { fs.text = '' } }) }
const otherDcs = computed(() => (status.value?.peers ?? []).filter((p: any) => p.name.toUpperCase() !== (status.value?.domain?.dc ?? '').toUpperCase()).length)
// B2.2 : contrôleurs du domaine qui ne sont pas à Ipnoria (contrôleurs Windows) : retrait une fois disparus
const foreignDcs = computed(() => (status.value?.directory?.dcs ?? []).map((x: string) => x.toUpperCase()).filter((x: string) => !ourDcs.value.has(x)))
const rd = reactive({ open: false, name: '', confirm: '' })
const rdRoles = computed(() => Object.entries(status.value?.directory?.fsmo ?? {}).filter(([, v]) => typeof v === 'string' && v.toUpperCase() === rd.name).map(([k]) => k))
async function removeDc() { const name = rd.name, confirm = rd.confirm; rd.open = false; await run('removedc', () => api.call('POST', '/samba/removedc', { name, confirm })) }
const replRows = computed(() => (status.value?.replication?.partitions ?? []).map((p: any) => ({ ...p, nc: p.nc.split(',')[0] })))

// ---- B3 : SYSVOL copié à sens unique depuis un autre contrôleur (contrôleur Windows : DFS-R absent de Samba) ----
const sysvol = computed(() => data.value?.sysvol ?? null)
const sv = reactive({ server: '', password: '', show: false, force: false })
watch(settings, (s) => { if (s?.existing?.server && !sv.server) sv.server = s.existing.server }, { immediate: true })
const ourDcs = computed(() => new Set([settings.value?.dc, ...(settings.value?.members ?? []).map((m: any) => m.dc)].filter(Boolean).map((x: string) => x.toUpperCase())))
const pdcHere = computed(() => { const p = status.value?.directory?.fsmo?.pdc; return !!p && ourDcs.value.has(String(p).toUpperCase()) })
const svAccount = computed(() => settings.value?.existing?.account ?? 'Administrator')
async function sysvolPull() {
  if (!(await ask(t('samba.sv_title'), t(sv.force ? 'samba.sv_body_force' : 'samba.sv_body', { server: sv.server }), sv.force))) return
  await run('sysvol', async () => { try { await api.call('POST', '/samba/sysvol', { password: sv.password, server: sv.server || null, force: sv.force }) } finally { sv.password = ''; sv.force = false } })
}
const sysvolCheck = () => run('sysvol_check', () => api.call('POST', '/samba/sysvol/check', {}))
async function sysvolRestore() {
  if (!(await ask(t('samba.sv_restore_title'), t('samba.sv_restore_body'), true))) return
  await run('sysvol_restore', () => api.call('POST', '/samba/sysvol/restore', {}))
}
const sysvolAuto = computed(() => data.value?.sysvolAuto ?? null)
const svAutoColor = computed(() => ({ source: 'info', uptodate: 'success', copied: 'success', conflict: 'warning', disabled: 'neutral', error: 'error' } as const)[sysvolAuto.value?.state as 'source'] ?? 'neutral')
async function sysvolAutoDo(action: 'now' | 'force' | 'on' | 'off') {
  if (action === 'force' && !(await ask(t('samba.sva_force_title'), t('samba.sva_force_body', { n: sysvolAuto.value?.localChangesCount ?? 0 }), true))) return
  if (action === 'off' && !(await ask(t('samba.sva_off_title'), t('samba.sva_off_body'), true))) return
  await run('sysvol_auto', () => api.call('POST', '/samba/sysvol/auto', { action }))
}
// B3d : conflit de SYSVOL résolu stratégie par stratégie (la source s'applique ; « garder les deux » restaure la version d'ici comme nouvelle stratégie)
const quarantine = computed<any[]>(() => data.value?.quarantine ?? [])
const rs = reactive<{ open: boolean; both: Record<string, boolean>; password: string; restore: { id: string; guid: string } | null }>({ open: false, both: {}, password: '', restore: null })
const rsBothCount = computed(() => Object.values(rs.both).filter(Boolean).length)
function resolveOpen() { rs.both = {}; rs.password = ''; rs.restore = null; rs.open = true }
function restoreOpen(id: string, guid: string) { rs.both = {}; rs.password = ''; rs.restore = { id, guid }; rs.open = true }
async function resolveRun() {
  const both = Object.keys(rs.both).filter((g) => rs.both[g])
  const r = rs.restore
  const pw = rs.password
  rs.open = false; rs.password = ''
  await run('sysvol_resolve', async () => {
    try {
      if (r) await api.call('POST', '/samba/sysvol/gpo-restore', { id: r.id, guid: r.guid, password: pw })
      else await api.call('POST', '/samba/sysvol/resolve', { both, password: both.length ? pw : null })
    } finally { rs.both = {} }
  })
}
// B3c : rôles de l'annuaire qui suivent le maître du cluster
const roles = computed(() => data.value?.roles ?? null)
const rolesOn = computed(() => !!roles.value?.enabled)
const pdcHolder = computed<string | null>(() => status.value?.directory?.fsmo?.pdc ?? null)
const rolesColor = computed(() => ({ held: 'success', ok: 'success', replica: 'neutral', settling: 'info', stopped: 'neutral', blocked: 'warning', holder_down: 'warning', error: 'error', disabled: 'neutral' } as const)[roles.value?.state as 'ok'] ?? 'neutral')
async function rolesDo(action: 'on' | 'off' | 'now') {
  if (action === 'off' && !(await ask(t('samba.roles_off_title'), t('samba.roles_off_body'), true))) return
  if (action === 'now' && !(await ask(t('samba.roles_now_title'), t('samba.roles_now_body'), true))) return
  await run('roles', () => api.call('POST', '/samba/roles', { action }))
}
const mib = (n: number) => (n / 1048576).toFixed(n < 10485760 ? 1 : 0)

// ---- Exploitation ----
async function stop() { if (await ask(t('samba.stop_title'), t('samba.stop_body'), true)) await run('stop', () => api.call('POST', '/samba/stop', {})) }
const start = () => run('start', () => api.call('POST', '/samba/start', {}))
const refresh = () => run('refresh', () => api.call('POST', '/samba/refresh', {}))
const netsEdit = ref('')
watch(status, (s) => { if (s?.domain && !netsEdit.value) netsEdit.value = s.domain.nets.join(', ') }, { immediate: true })
const saveNets = () => run('nets', () => api.call('PUT', '/samba/nets', { nets: split(netsEdit.value) }))
const un = reactive({ open: false, realm: '', password: '' })
async function uninstall() {
  un.open = false
  try { await run('uninstall', () => api.call('POST', '/samba/uninstall', { realm: un.realm, password: un.password || null })) } finally { Object.assign(un, { realm: '', password: '' }) }
}

const LEVELS: Record<number, string> = { 2: '2003', 3: '2008', 4: '2008 R2', 5: '2012', 6: '2012 R2', 7: '2016' }
const lvl = (n: number | null | undefined) => (n == null ? '—' : LEVELS[n] ?? String(n))
const rolesHere = computed(() => { const d = status.value?.directory; return d ? Object.values(d.fsmo).filter((v) => v === d.me).length : 0 })
const state = computed(() => {
  const s = status.value
  if (!s) return { color: 'neutral', label: t('samba.never') }
  if (!s.installed) return { color: 'warning', label: t('samba.absent') }
  if (!s.provisioned) return { color: 'neutral', label: t('samba.none') }
  if (s.active && s.listening.ldaps) return { color: 'success', label: t('samba.running') }
  if (s.active) return { color: 'warning', label: t('samba.starting') }
  return { color: 'neutral', label: t('samba.stopped') }
})
const ntpState = computed(() => {
  const n = status.value?.ntp
  if (!n) return { label: '—', warn: false }
  if (!n.chrony) return { label: t('samba.ntp_absent'), warn: true }
  if (!n.configured || !n.signd) return { label: t('samba.ntp_pending'), warn: true }
  return { label: n.listening ? t('samba.ntp_ok') : t('samba.ntp_not_listening'), warn: !n.listening }
})
const resultText = computed(() => (result.value ? `${result.value.ok ? '✔' : '✖'} ${result.value.message}` : ''))

await load()
let poll: ReturnType<typeof setInterval> | undefined
onMounted(() => { poll = setInterval(() => { if (!document.hidden && !busy.value) void load() }, 10000) })
onBeforeUnmount(() => { if (poll) clearInterval(poll) })
</script>

<template>
  <div class="flex flex-col gap-3">
    <UTabs v-model="tab" :items="tabs" :content="false" :aria-label="t('nav.samba')" />
    <div v-if="tab === 'migration' && isAdmin" class="flex flex-col gap-3">
      <SambaMigrationReport />
      <SambaMigrationImport />
      <SambaMigrationWaves />
    </div>
    <div v-else class="flex flex-col gap-3">
    <p class="text-sm text-muted">{{ t('samba.intro') }}</p>
    <UAlert v-if="!isAdmin" color="neutral" variant="subtle" icon="i-lucide-lock" :title="t('samba.admin_only')" />
    <UAlert v-if="data?.witness" color="neutral" variant="subtle" icon="i-lucide-scale" :title="t('samba.witness')" data-test="samba-witness" />
    <UAlert v-if="data?.otherNode" color="info" variant="subtle" icon="i-lucide-server" :title="t('samba.other_node', { node: settings?.node ?? '?' })" data-test="samba-other-node" />
    <UAlert v-if="isMember && !provisioned" color="info" variant="subtle" icon="i-lucide-git-merge" :title="t('samba.member_here', { dc: mine?.dc ?? '', realm: settings?.realm ?? '' })" data-test="samba-member-here" />
    <UAlert v-if="status && !status.installed" color="warning" variant="subtle" icon="i-lucide-package-x" :title="t('samba.absent_title')" :description="t('samba.absent_body')" data-test="samba-absent" />
    <UAlert v-if="status?.provisioned && status.cveFixed === false" color="error" variant="subtle" icon="i-lucide-shield-alert" :title="t('samba.cve_title')" :description="t('samba.cve_body', { version: status.version, min: status.cveMin })" data-test="samba-cve" />

    <UCard>
      <template #header>
        <div class="flex items-center justify-between gap-2">
          <span class="font-medium">{{ t('samba.state') }}</span>
          <UBadge :color="(state.color as any)" variant="subtle" :label="state.label" data-test="samba-state" />
        </div>
      </template>
      <dl v-if="status?.provisioned && status.domain" class="grid grid-cols-2 sm:grid-cols-3 gap-x-6 gap-y-3 text-sm" data-test="samba-domain">
        <div><dt class="text-muted">{{ t('samba.realm') }}</dt><dd class="font-mono">{{ status.domain.realm }}</dd></div>
        <div><dt class="text-muted">{{ t('samba.netbios') }}</dt><dd class="font-mono">{{ status.domain.netbios }}</dd></div>
        <div><dt class="text-muted">{{ t('samba.dc') }}</dt><dd class="font-mono">{{ status.domain.dc }}</dd></div>
        <div><dt class="text-muted">{{ t('samba.address') }}</dt><dd class="font-mono">{{ status.domain.address }} <span class="text-dimmed">({{ status.domain.iface }})</span></dd></div>
        <div><dt class="text-muted">{{ t('samba.levels') }}</dt><dd data-test="samba-levels">{{ t('samba.levels_value', { d: lvl(status.directory?.domainLevel), f: lvl(status.directory?.forestLevel) }) }}</dd></div>
        <div><dt class="text-muted">{{ t('samba.schema') }}</dt><dd class="num">{{ status.directory?.schema ?? '—' }}</dd></div>
        <div><dt class="text-muted">{{ t('samba.fsmo') }}</dt><dd>{{ t('samba.fsmo_value', { n: rolesHere }) }}</dd></div>
        <div><dt class="text-muted">{{ t('samba.objects') }}</dt><dd>{{ t('samba.objects_value', { u: status.directory?.users ?? 0, c: status.directory?.computers ?? 0, g: status.directory?.gpos ?? 0 }) }}</dd></div>
        <div><dt class="text-muted">{{ t('samba.version') }}</dt><dd class="font-mono text-xs">{{ status.version || '—' }}</dd></div>
        <div><dt class="text-muted">{{ t('samba.listening') }}</dt><dd>{{ ['ldaps', 'kerberos', 'dns'].filter((k) => status.listening[k]).map((k) => t(`samba.port_${k}`)).join(', ') || '—' }}</dd></div>
        <div><dt class="text-muted">{{ t('samba.ntp') }}</dt><dd :class="ntpState.warn ? 'text-warning' : ''" data-test="samba-ntp">{{ ntpState.label }}</dd></div>
        <div><dt class="text-muted">{{ t('samba.bind') }}</dt><dd>{{ status.bindExcluded === true ? t('samba.bind_ok') : status.bindExcluded === false ? t('samba.bind_ko') : '—' }}</dd></div>
        <div><dt class="text-muted">{{ t('samba.read_at') }}</dt><dd>{{ fmt.dateTime(status.at * 1000) }}</dd></div>
      </dl>
      <p v-else class="text-sm text-muted">{{ t('samba.none_hint') }}</p>
      <p v-if="result" class="text-xs mt-3" :class="result.ok ? 'text-muted' : 'text-error'" data-test="samba-result">{{ t('samba.last') }} {{ fmt.dateTime(result.at * 1000) }} — {{ resultText }}</p>
      <p v-if="data?.requestPending" class="text-xs text-muted mt-2" role="status"><UIcon name="i-lucide-loader-circle" class="animate-spin align-middle" /> {{ t('samba.pending') }}</p>
      <p v-if="err" class="text-sm text-error mt-2" role="alert">{{ err }}</p>
      <div v-if="isAdmin && provisioned" class="flex flex-wrap gap-2 mt-4">
        <UButton icon="i-lucide-play" :label="t('samba.start')" :loading="busy === 'start'" :disabled="waiting || status?.active" data-test="samba-start" @click="start" />
        <UButton icon="i-lucide-power" color="neutral" variant="outline" :label="t('samba.stop')" :loading="busy === 'stop'" :disabled="waiting || !status?.active" data-test="samba-stop" @click="stop" />
        <UButton icon="i-lucide-refresh-cw" color="neutral" variant="outline" :label="t('samba.refresh')" :loading="busy === 'refresh'" :disabled="waiting" data-test="samba-refresh" @click="refresh" />
        <UButton v-if="otherDcs > 0" icon="i-lucide-crown" color="neutral" variant="outline" :label="t('samba.fsmo_take')" :loading="busy === 'fsmo'" :disabled="waiting || !status?.active" data-test="samba-fsmo" @click="fs.open = true" />
        <UButton icon="i-lucide-trash-2" color="error" variant="outline" :label="t('samba.uninstall')" :disabled="waiting" data-test="samba-uninstall" @click="un.open = true" />
      </div>
    </UCard>

    <UCard v-if="isAdmin && provisioned && (status?.peers?.length ?? 0) > 1" data-test="samba-replication">
      <template #header>
        <div class="flex items-center justify-between gap-2">
          <span class="font-medium">{{ t('samba.repl') }}</span>
          <UBadge :color="status?.replication?.ok && !replRows.some((r: any) => r.failures) ? 'success' : 'warning'" variant="subtle" :label="status?.replication?.ok ? t('samba.repl_read') : t('samba.repl_unread')" />
        </div>
      </template>
      <p class="text-sm text-muted mb-2">{{ t('samba.repl_help', { dcs: (status?.peers ?? []).map((p: any) => `${p.name} (${p.addresses.join(', ') || '?'})`).join(', ') }) }}</p>
      <p v-if="status?.replication && !status.replication.ok" class="text-sm text-error">{{ status.replication.error }}</p>
      <table v-else class="w-full text-sm">
        <thead><tr class="text-left text-muted"><th class="py-1">{{ t('samba.repl_nc') }}</th><th>{{ t('samba.repl_last') }}</th><th class="num">{{ t('samba.repl_failures') }}</th></tr></thead>
        <tbody><tr v-for="r in replRows" :key="r.nc" class="border-t border-default"><td class="py-1 font-mono text-xs">{{ r.nc }}</td><td class="text-xs">{{ r.lastSuccess || '—' }}</td><td class="num" :class="r.failures ? 'text-warning' : ''">{{ r.failures }}</td></tr></tbody>
      </table>
      <p class="text-xs text-dimmed mt-2">{{ t('samba.repl_note') }}</p>
      <div v-if="foreignDcs.length" class="mt-4 border-t border-default pt-3" data-test="samba-removedc">
        <p class="text-sm text-muted mb-2">{{ t('samba.rd_help') }}</p>
        <div class="flex flex-wrap gap-2">
          <UButton v-for="n in foreignDcs" :key="n" size="sm" color="error" variant="outline" icon="i-lucide-server-off" :label="t('samba.rd_button', { name: n })"
            :disabled="waiting" :data-test="`samba-rd-${n}`" @click="Object.assign(rd, { open: true, name: n, confirm: '' })" />
        </div>
      </div>
    </UCard>

    <UCard v-if="isAdmin && provisioned && otherDcs > 0" data-test="samba-sysvol">
      <template #header>
        <div class="flex items-center justify-between gap-2">
          <span class="font-medium">{{ t('samba.sv') }}</span>
          <UBadge v-if="sysvol?.check" :color="sysvol.check.acl.ok && !sysvol.check.missingFolders.length ? 'success' : 'warning'" variant="subtle"
            :label="sysvol.check.acl.ok && !sysvol.check.missingFolders.length ? t('samba.sv_consistent') : t('samba.sv_inconsistent')" data-test="samba-sv-badge" />
        </div>
      </template>
      <div class="mb-4 rounded-md border border-default p-3" data-test="samba-sva">
        <div class="flex flex-wrap items-center gap-2 mb-1">
          <span class="font-medium text-sm">{{ t('samba.sva') }}</span>
          <UBadge v-if="sysvolAuto" :color="svAutoColor" variant="subtle" :label="t(`samba.sva_${sysvolAuto.state}`, { source: sysvolAuto.source ?? '' })" data-test="samba-sva-state" />
          <span v-if="sysvolAuto" class="text-xs text-dimmed">{{ fmt.dateTime(sysvolAuto.at * 1000) }}</span>
        </div>
        <p class="text-sm text-muted">{{ t('samba.sva_help') }}</p>
        <p v-if="sysvolAuto?.state === 'copied' && sysvolAuto.counts" class="text-sm mt-1">{{ t('samba.sva_copied_detail', { added: sysvolAuto.counts.added, changed: sysvolAuto.counts.changed, removed: sysvolAuto.counts.removed }) }}</p>
        <p v-if="sysvolAuto?.state === 'error'" class="text-sm text-error mt-1">{{ sysvolAuto.message }}</p>
        <template v-if="sysvolAuto?.state === 'conflict'">
          <p class="text-sm text-warning mt-1">{{ t('samba.sva_conflict_detail', { n: sysvolAuto.localChangesCount }) }}</p>
          <ul v-if="sysvolAuto.policies.length" class="text-sm mt-1" data-test="samba-sva-policies"><li v-for="p in sysvolAuto.policies" :key="p.guid"><span class="font-medium">{{ p.name || p.guid }}</span> <span class="text-xs text-dimmed">{{ t('samba.rs_files', { n: p.files }) }}</span></li></ul>
          <p v-if="sysvolAuto.other" class="text-xs text-dimmed mt-1">{{ t('samba.rs_other', { n: sysvolAuto.other }) }}</p>
          <details class="mt-1"><summary class="text-xs text-dimmed cursor-pointer">{{ t('samba.rs_files_all') }}</summary>
            <ul class="font-mono text-xs mt-1 max-h-32 overflow-auto" data-test="samba-sva-conflicts"><li v-for="p in sysvolAuto.localChanges" :key="p">{{ p }}</li></ul></details>
        </template>
        <template v-if="quarantine.length">
          <p class="text-sm font-medium mt-3">{{ t('samba.rs_quarantine') }}</p>
          <p class="text-xs text-dimmed">{{ t('samba.rs_quarantine_hint') }}</p>
          <ul class="text-sm mt-1" data-test="samba-quarantine">
            <li v-for="q in quarantine" :key="q.id" class="mt-1">
              <span class="text-xs text-dimmed">{{ fmt.dateTime(q.at * 1000) }}</span> · {{ t('samba.rs_q_files', { n: q.files }) }}
              <ul class="ml-4"><li v-for="g in q.gpos" :key="g.guid" class="flex flex-wrap items-center gap-2">
                <span>{{ g.name || g.guid }}</span>
                <UBadge v-if="g.restored" color="success" variant="subtle" :label="t('samba.rs_restored', { name: g.newName ?? '' })" />
                <UButton v-else size="xs" color="neutral" variant="outline" icon="i-lucide-archive-restore" :label="t('samba.rs_restore')" :disabled="waiting || !status?.active" data-test="samba-q-restore" @click="restoreOpen(q.id, g.guid)" />
              </li></ul>
            </li>
          </ul>
        </template>
        <p v-if="sysvolAuto?.check?.missingFolders.length" class="text-sm text-warning mt-1">{{ t('samba.sv_missing', { list: sysvolAuto.check.missingFolders.join(', ') }) }}</p>
        <div class="flex flex-wrap gap-2 mt-2">
          <UButton size="sm" icon="i-lucide-refresh-cw" color="neutral" variant="outline" :label="t('samba.sva_now')" :loading="busy === 'sysvol_auto'" :disabled="waiting || !status?.active || sysvolAuto?.state === 'disabled'" data-test="samba-sva-now" @click="sysvolAutoDo('now')" />
          <UButton v-if="sysvolAuto?.state === 'conflict'" size="sm" icon="i-lucide-git-compare" color="warning" :label="t('samba.rs_resolve')" :loading="busy === 'sysvol_resolve'" :disabled="waiting || !status?.active" data-test="samba-rs-open" @click="resolveOpen" />
          <UButton v-if="sysvolAuto?.state === 'conflict'" size="sm" icon="i-lucide-triangle-alert" color="warning" variant="outline" :label="t('samba.sva_force')" :disabled="waiting" data-test="samba-sva-force" @click="sysvolAutoDo('force')" />
          <UButton v-if="sysvolAuto?.state === 'disabled'" size="sm" icon="i-lucide-play" :label="t('samba.sva_on')" :disabled="waiting" data-test="samba-sva-on" @click="sysvolAutoDo('on')" />
          <UButton v-else size="sm" icon="i-lucide-pause" color="neutral" variant="ghost" :label="t('samba.sva_off')" :disabled="waiting" data-test="samba-sva-off" @click="sysvolAutoDo('off')" />
        </div>
      </div>
      <div class="mb-4 rounded-md border border-default p-3" data-test="samba-roles">
        <div class="flex flex-wrap items-center gap-2 mb-1">
          <span class="font-medium text-sm">{{ t('samba.roles') }}</span>
          <UBadge :color="rolesColor" variant="subtle" :label="t(`samba.roles_${roles?.state ?? 'disabled'}`)" data-test="samba-roles-state" />
          <span v-if="roles?.at" class="text-xs text-dimmed">{{ fmt.dateTime(roles.at * 1000) }}</span>
        </div>
        <p class="text-sm text-muted">{{ t('samba.roles_help') }}</p>
        <p v-if="pdcHolder" class="text-sm mt-1" data-test="samba-roles-pdc">{{ t('samba.roles_pdc', { dc: pdcHolder }) }}</p>
        <p v-if="roles?.message" class="text-sm text-warning mt-1" data-test="samba-roles-message">{{ roles.message }}</p>
        <p v-if="roles?.state === 'holder_down' && roles.waiting.length" class="text-sm mt-1">{{ t('samba.roles_waiting', { list: roles.waiting.join(', ') }) }}</p>
        <div class="flex flex-wrap gap-2 mt-2">
          <UButton v-if="!rolesOn" size="sm" icon="i-lucide-play" :label="t('samba.roles_on')" :loading="busy === 'roles'" :disabled="waiting || !status?.active" data-test="samba-roles-on" @click="rolesDo('on')" />
          <template v-else>
            <UButton size="sm" icon="i-lucide-crown" color="neutral" variant="outline" :label="t('samba.roles_now')" :loading="busy === 'roles'" :disabled="waiting || !status?.active" data-test="samba-roles-now" @click="rolesDo('now')" />
            <UButton size="sm" icon="i-lucide-pause" color="neutral" variant="ghost" :label="t('samba.roles_off')" :disabled="waiting" data-test="samba-roles-off" @click="rolesDo('off')" />
          </template>
        </div>
      </div>
      <p class="font-medium text-sm mb-1">{{ t('samba.sv_manual') }}</p>
      <p class="text-sm text-muted mb-3">{{ t('samba.sv_help') }}</p>
      <UAlert v-if="pdcHere" color="info" variant="subtle" icon="i-lucide-crown" class="mb-3" :title="t('samba.sv_pdc_here')" data-test="samba-sv-pdc" />
      <template v-else>
        <div class="grid gap-3 sm:grid-cols-3 items-end">
          <UFormField :label="t('samba.sv_server')" :help="t('samba.sv_server_hint')"><UInput v-model="sv.server" class="w-full font-mono" placeholder="192.0.2.10" data-test="samba-sv-server" /></UFormField>
          <UFormField :label="t('samba.existing_password', { account: svAccount })">
            <UInput v-model="sv.password" :type="sv.show ? 'text' : 'password'" class="w-full font-mono" autocomplete="off" data-test="samba-sv-password">
              <template #trailing><UButton size="xs" color="neutral" variant="link" :icon="sv.show ? 'i-lucide-eye-off' : 'i-lucide-eye'" :aria-label="t('samba.password_toggle')" @click="sv.show = !sv.show" /></template>
            </UInput>
          </UFormField>
          <UButton icon="i-lucide-folder-down" :label="t('samba.sv_pull')" :loading="busy === 'sysvol'" :disabled="waiting || !sv.password || !sv.server || !status?.active" data-test="samba-sv-pull" @click="sysvolPull" />
        </div>
        <UCheckbox v-if="sysvol?.reason === 'local_changes'" v-model="sv.force" class="mt-3" :label="t('samba.sv_force')" data-test="samba-sv-force" />
      </template>
      <div v-if="sysvol" class="mt-4 text-sm" data-test="samba-sv-result">
        <p class="text-xs text-dimmed mb-1">{{ t('samba.last') }} {{ fmt.dateTime(sysvol.at * 1000) }}</p>
        <template v-if="sysvol.reason === 'local_changes'">
          <p class="text-warning">{{ t(sysvol.firstPull ? 'samba.sv_local_first' : 'samba.sv_local', { n: sysvol.localChangesCount }) }}</p>
          <ul class="font-mono text-xs mt-1 max-h-40 overflow-auto" data-test="samba-sv-local"><li v-for="p in sysvol.localChanges" :key="p">{{ p }}</li></ul>
        </template>
        <p v-else-if="!sysvol.ok" class="text-error">{{ sysvol.message }}</p>
        <template v-else>
          <p v-if="sysvol.mode === 'pull' && sysvol.counts">{{ t('samba.sv_done', { source: sysvol.source, files: sysvol.counts.files, size: mib(sysvol.counts.bytes), added: sysvol.counts.added, changed: sysvol.counts.changed, removed: sysvol.counts.removed, s: sysvol.seconds }) }}</p>
          <p v-else-if="sysvol.mode === 'restore'">{{ t('samba.sv_restored') }}</p>
          <p v-if="sysvol.check">{{ t('samba.sv_check', { n: sysvol.check.directory, f: sysvol.check.folders }) }}</p>
          <p v-if="sysvol.check?.missingFolders.length" class="text-warning">{{ t('samba.sv_missing', { list: sysvol.check.missingFolders.join(', ') }) }}</p>
          <p v-if="sysvol.check?.orphanFolders.length" class="text-muted">{{ t('samba.sv_orphans', { list: sysvol.check.orphanFolders.join(', ') }) }}</p>
          <p v-if="sysvol.check && !sysvol.check.acl.ok" class="text-warning">{{ t('samba.sv_acl_ko', { msg: sysvol.check.acl.message }) }}</p>
          <p v-if="sysvol.reset && !sysvol.reset.ok" class="text-warning">{{ t('samba.sv_reset_ko', { msg: sysvol.reset.message }) }}</p>
        </template>
      </div>
      <div class="flex flex-wrap gap-2 mt-4">
        <UButton icon="i-lucide-list-checks" color="neutral" variant="outline" :label="t('samba.sv_check_run')" :loading="busy === 'sysvol_check'" :disabled="waiting" data-test="samba-sv-check" @click="sysvolCheck" />
        <UButton v-if="sysvol?.mode === 'pull' && sysvol.ok" icon="i-lucide-undo-2" color="neutral" variant="outline" :label="t('samba.sv_restore')" :loading="busy === 'sysvol_restore'" :disabled="waiting" data-test="samba-sv-restore" @click="sysvolRestore" />
      </div>
      <p class="text-xs text-dimmed mt-2">{{ t('samba.sv_note') }}</p>
    </UCard>

    <UCard v-if="isAdmin && mine?.kind === 'first' && data?.clustered && canWriteDb" data-test="samba-members">
      <template #header><span class="font-medium">{{ t('samba.members') }}</span></template>
      <p class="text-sm text-muted mb-3">{{ t('samba.members_help') }}</p>
      <ul v-if="settings?.members?.length" class="text-sm mb-3 space-y-1">
        <li v-for="m in settings.members" :key="m.node" class="flex items-center gap-2"><span class="font-mono">{{ m.dc }}</span><span class="text-muted">{{ t('samba.member_on', { node: m.node, address: m.address }) }}</span>
          <UButton size="xs" color="neutral" variant="ghost" icon="i-lucide-x" :aria-label="t('samba.member_remove_title')" :disabled="waiting" @click="removeMember(m.node)" /></li>
      </ul>
      <div v-if="data?.candidates?.length" class="grid gap-3 sm:grid-cols-4 items-end">
        <UFormField :label="t('samba.member_node')"><USelect v-model="mf.node" :items="data.candidates" class="w-full" data-test="samba-member-node" /></UFormField>
        <UFormField :label="t('samba.dc')"><UInput v-model="mf.dc" class="w-full font-mono" placeholder="dc2" data-test="samba-member-dc" /></UFormField>
        <UFormField :label="t('samba.address')"><UInput v-model="mf.address" class="w-full font-mono" placeholder="192.0.2.51" data-test="samba-member-address" /></UFormField>
        <UButton icon="i-lucide-bookmark-plus" :label="t('samba.member_add')" :loading="busy === 'member'" :disabled="waiting || !mf.node" data-test="samba-member-add" @click="addMember" />
      </div>
      <p v-else class="text-xs text-dimmed">{{ t('samba.members_none') }}</p>
      <p class="text-xs text-dimmed mt-2">{{ t('samba.members_dns') }}</p>
    </UCard>

    <UCard v-if="isAdmin && isMember && !provisioned" data-test="samba-join">
      <template #header>
        <div class="flex items-center justify-between gap-2">
          <span class="font-medium">{{ t('samba.join_step') }}</span>
          <UBadge :color="data?.dns?.reservationDeployed ? 'success' : 'warning'" variant="subtle" :label="data?.dns?.reservationDeployed ? t('samba.dns_done') : t('samba.dns_todo')" />
        </div>
      </template>
      <p class="text-sm text-muted mb-3">{{ t('samba.join_help', { address: mine?.address ?? '', server: settings?.address ?? '' }) }}</p>
      <p v-if="!data?.dns?.reservationDeployed" class="text-sm text-warning mb-3">{{ t('samba.join_needs_dns') }}</p>
      <UFormField :label="t('samba.join_password')" :help="t('samba.join_password_hint')">
        <UInput v-model="jp.text" :type="jp.show ? 'text' : 'password'" class="w-full font-mono" autocomplete="off" data-test="samba-join-password">
          <template #trailing><UButton size="xs" color="neutral" variant="link" :icon="jp.show ? 'i-lucide-eye-off' : 'i-lucide-eye'" :aria-label="t('samba.password_toggle')" @click="jp.show = !jp.show" /></template>
        </UInput>
      </UFormField>
      <div class="flex flex-wrap gap-2 mt-4">
        <UButton icon="i-lucide-git-merge" :label="t('samba.join')" :loading="busy === 'join'" :disabled="waiting || !jp.text || !data?.dns?.reservationDeployed || !status?.installed" data-test="samba-join-run" @click="joinDomain" />
      </div>
    </UCard>

    <UCard v-if="isAdmin && provisioned">
      <template #header><span class="font-medium">{{ t('samba.nets') }}</span></template>
      <p class="text-sm text-muted mb-3">{{ t('samba.nets_help') }}</p>
      <div class="flex flex-wrap gap-2 items-end">
        <UFormField :label="t('samba.nets_label')" class="flex-1 min-w-64"><UInput v-model="netsEdit" class="w-full font-mono" placeholder="10.10.0.0/16, 192.168.1.0/24" data-test="samba-nets" /><div v-if="ipamNets.length" class="mt-2 flex flex-wrap gap-x-4 gap-y-1" data-test="samba-nets-pick"><UCheckbox v-for="n in ipamNets" :key="n.cidr" :model-value="netHas(netsEdit, n.cidr)" :disabled="false" :label="n.cidr + (n.name ? ' — ' + n.name : '')" @update:model-value="netsEdit = netToggle(netsEdit, n.cidr)" /></div></UFormField>
        <UButton icon="i-lucide-save" :label="t('common.save')" :loading="busy === 'nets'" :disabled="waiting" data-test="samba-nets-save" @click="saveNets" />
      </div>
    </UCard>

    <template v-if="isAdmin && !provisioned && !data?.witness && !isMember && canWriteDb && (!settings || mine?.kind === 'first')">
      <UCard data-test="samba-step1">
        <template #header><span class="font-medium">{{ t('samba.step1') }}</span></template>
        <p class="text-sm text-muted mb-3">{{ t('samba.step1_help') }}</p>
        <URadioGroup v-model="form.mode" :disabled="!!settings" class="mb-3" orientation="horizontal" data-test="samba-mode"
          :items="[{ label: t('samba.mode_existing'), value: 'existing', description: t('samba.mode_existing_help') }, { label: t('samba.mode_new'), value: 'new', description: t('samba.mode_new_help') }]" />
        <div class="grid gap-3 sm:grid-cols-2">
          <UFormField :label="t('samba.realm')" :help="t('samba.realm_hint')" required><UInput v-model="form.realm" class="w-full font-mono" placeholder="corp.example.test" :disabled="!!settings" data-test="samba-realm" @blur="suggestNetbios" /></UFormField>
          <UFormField :label="t('samba.netbios')" :help="t('samba.netbios_hint')" required><UInput v-model="form.netbios" class="w-full font-mono" placeholder="CORP" :disabled="!!settings" data-test="samba-netbios" /></UFormField>
          <UFormField :label="t('samba.dc')" :help="t('samba.dc_hint')" required><UInput v-model="form.dc" class="w-full font-mono" placeholder="dc1" :disabled="!!settings" data-test="samba-dc" /></UFormField>
          <UFormField :label="t('samba.address')" :help="t('samba.address_hint')" required><UInput v-model="form.address" class="w-full font-mono" placeholder="192.0.2.50" :disabled="!!settings" data-test="samba-address" /></UFormField>
          <UFormField :label="t('samba.nets_label')" :help="t('samba.nets_hint')" required class="sm:col-span-2"><UInput v-model="form.nets" class="w-full font-mono" placeholder="192.0.2.0/24" :disabled="!!settings" data-test="samba-form-nets" /><div v-if="ipamNets.length" class="mt-2 flex flex-wrap gap-x-4 gap-y-1" data-test="samba-form-nets-pick"><UCheckbox v-for="n in ipamNets" :key="n.cidr" :model-value="netHas(form.nets, n.cidr)" :disabled="!!settings" :label="n.cidr + (n.name ? ' — ' + n.name : '')" @update:model-value="form.nets = netToggle(form.nets, n.cidr)" /></div></UFormField>
          <template v-if="form.mode === 'existing'">
            <UFormField :label="t('samba.existing_server')" :help="t('samba.existing_server_hint')" required><UInput v-model="form.server" class="w-full font-mono" placeholder="192.0.2.10" :disabled="!!settings" data-test="samba-existing-server" /></UFormField>
            <UFormField :label="t('samba.existing_account')" :help="t('samba.existing_account_hint')" required><UInput v-model="form.account" class="w-full font-mono" :disabled="!!settings" data-test="samba-existing-account" /></UFormField>
          </template>
        </div>
        <p class="text-xs text-dimmed mt-3">{{ t('samba.level_note') }}</p>
        <div class="flex flex-wrap gap-2 mt-4">
          <UButton v-if="!settings" icon="i-lucide-bookmark-check" :label="t('samba.reserve')" :loading="busy === 'reserve'" :disabled="waiting" data-test="samba-reserve" @click="reserve" />
          <UButton v-else icon="i-lucide-bookmark-x" color="neutral" variant="outline" :label="t('samba.release')" :loading="busy === 'release'" :disabled="waiting || data?.otherNode" data-test="samba-release" @click="release" />
        </div>
      </UCard>

      <UCard v-if="settings && !data?.otherNode" data-test="samba-step2">
        <template #header>
          <div class="flex items-center justify-between gap-2">
            <span class="font-medium">{{ t('samba.step2') }}</span>
            <UBadge :color="data?.dns?.reservationDeployed ? 'success' : 'warning'" variant="subtle" :label="data?.dns?.reservationDeployed ? t('samba.dns_done') : t('samba.dns_todo')" data-test="samba-dns-state" />
          </div>
        </template>
        <p class="text-sm text-muted mb-3">{{ t('samba.step2_help', { address: settings.address }) }}</p>
        <UAlert v-if="data?.dns?.forward?.ownForward && !data.dns.forward.conflict" color="info" variant="subtle" icon="i-lucide-info" class="mb-3" :title="t('samba.dns_own_forward', { realm: data.dns.forward.realm, list: data.dns.forward.forwarders.join(', ') })" data-test="samba-dns-own-forward" />
        <p v-else-if="data?.dns?.forward && !data.dns.forward.conflict" class="text-sm mb-3" data-test="samba-dns-forward">{{ t('samba.dns_forward', { realm: data.dns.forward.realm, list: data.dns.forward.forwarders.join(', ') }) }}</p>
        <UAlert v-else-if="data?.dns?.forward?.conflict" color="error" variant="subtle" icon="i-lucide-triangle-alert" class="mb-3" :title="t('samba.dns_forward_conflict', { realm: data.dns.forward.realm })" data-test="samba-dns-forward-conflict" />
        <UButton icon="i-lucide-rocket" :color="data?.dns?.reservationDeployed ? 'neutral' : 'primary'" :variant="data?.dns?.reservationDeployed ? 'outline' : 'solid'" :label="t('samba.dns_deploy')" :loading="busy === 'dns'" :disabled="waiting" data-test="samba-dns-deploy" @click="deployDns" />
      </UCard>

      <UCard v-if="settings && !data?.otherNode && joinsExisting" data-test="samba-step3-join">
        <template #header><span class="font-medium">{{ t('samba.step3_join') }}</span></template>
        <p class="text-sm text-muted mb-3">{{ t('samba.step3_join_help', { realm: settings.realm, server: settings.existing.server, account: settings.existing.account }) }}</p>
        <UAlert color="warning" variant="subtle" icon="i-lucide-flask-conical" class="mb-3" :title="t('samba.joinx_level')" />
        <UFormField :label="t('samba.existing_password', { account: settings.existing.account })" :help="t('samba.join_password_hint')">
          <UInput v-model="jp.text" :type="jp.show ? 'text' : 'password'" class="w-full font-mono" autocomplete="off" data-test="samba-joinx-password">
            <template #trailing><UButton size="xs" color="neutral" variant="link" :icon="jp.show ? 'i-lucide-eye-off' : 'i-lucide-eye'" :aria-label="t('samba.password_toggle')" @click="jp.show = !jp.show" /></template>
          </UInput>
        </UFormField>
        <div class="flex flex-wrap gap-2 mt-4">
          <UButton icon="i-lucide-git-merge" :label="t('samba.joinx')" :loading="busy === 'join'" :disabled="waiting || !jp.text || !data?.dns?.reservationDeployed || !status?.installed" data-test="samba-joinx-run" @click="joinDomain" />
        </div>
        <p v-if="!data?.dns?.reservationDeployed" class="text-xs text-warning mt-2">{{ t('samba.provision_needs_dns') }}</p>
      </UCard>
      <UCard v-if="settings && !data?.otherNode && !joinsExisting" data-test="samba-step3">
        <template #header><span class="font-medium">{{ t('samba.step3') }}</span></template>
        <p class="text-sm text-muted mb-3">{{ t('samba.step3_help') }}</p>
        <UFormField :label="t('samba.password')" :help="t('samba.password_hint')">
          <UInput v-model="pw.text" :type="pw.show ? 'text' : 'password'" class="w-full font-mono" autocomplete="new-password" data-test="samba-password">
            <template #trailing><UButton size="xs" color="neutral" variant="link" :icon="pw.show ? 'i-lucide-eye-off' : 'i-lucide-eye'" :aria-label="t('samba.password_toggle')" @click="pw.show = !pw.show" /></template>
          </UInput>
        </UFormField>
        <div class="flex flex-wrap gap-2 mt-4">
          <UButton icon="i-lucide-building-2" :label="t('samba.provision')" :loading="busy === 'provision'" :disabled="waiting || !data?.dns?.reservationDeployed || !status?.installed" data-test="samba-provision" @click="provision" />
        </div>
        <p v-if="!data?.dns?.reservationDeployed" class="text-xs text-warning mt-2">{{ t('samba.provision_needs_dns') }}</p>
      </UCard>
    </template>

    <UCard>
      <template #header><span class="font-medium">{{ t('samba.limits') }}</span></template>
      <ul class="text-sm text-muted list-disc ps-5 space-y-1">
        <li>{{ t('samba.limit_one') }}</li>
        <li>{{ t('samba.limit_failover') }}</li>
        <li>{{ t('samba.limit_sysvol') }}</li>
        <li>{{ t('samba.limit_dns') }}</li>
        <li>{{ t('samba.limit_windows') }}</li>
      </ul>
    </UCard>

    </div>

    <UModal v-model:open="shown.open" :title="t('samba.pw_title')" :description="t('samba.pw_desc')" :dismissible="false">
      <template #body>
        <div class="flex flex-col gap-3">
          <p class="text-sm">{{ t('samba.pw_account') }} <code>Administrator</code></p>
          <div class="flex gap-2 items-center"><code class="flex-1 break-all text-sm" data-test="samba-generated-password">{{ shown.password }}</code><UButton size="xs" icon="i-lucide-copy" color="neutral" variant="outline" :label="t('common.copy')" @click="copy(shown.password)" /></div>
          <UAlert color="warning" variant="subtle" icon="i-lucide-eye-off" :title="t('samba.pw_once')" />
          <div class="flex justify-end"><UButton color="neutral" variant="outline" :label="t('common.close')" data-test="samba-pw-close" @click="shown.open = false; shown.password = ''" /></div>
        </div>
      </template>
    </UModal>

    <UModal v-model:open="fs.open" :title="t('samba.fsmo_title')" :description="t('samba.fsmo_desc', { dc: status?.domain?.dc ?? '' })">
      <template #body>
        <div class="flex flex-col gap-3">
          <UFormField :label="t('samba.join_password')"><UInput v-model="fs.text" type="password" class="w-full font-mono" autocomplete="off" data-test="samba-fsmo-password" /></UFormField>
          <div class="flex justify-end gap-2">
            <UButton color="neutral" variant="outline" :label="t('common.cancel')" @click="fs.open = false; fs.text = ''" />
            <UButton icon="i-lucide-crown" :label="t('samba.fsmo_take')" :disabled="!fs.text" data-test="samba-fsmo-confirm" @click="fsmo" />
          </div>
        </div>
      </template>
    </UModal>

    <UModal v-model:open="rs.open" :title="t(rs.restore ? 'samba.rs_restore_title' : 'samba.rs_title')" :description="t(rs.restore ? 'samba.rs_restore_desc' : 'samba.rs_desc')" :dismissible="false">
      <template #body>
        <div class="flex flex-col gap-3">
          <template v-if="!rs.restore">
            <p class="text-sm">{{ t('samba.rs_source_rule', { pdc: pdcHolder ?? '' }) }}</p>
            <ul class="flex flex-col gap-2" data-test="samba-rs-list">
              <li v-for="p in sysvolAuto?.policies ?? []" :key="p.guid" class="flex items-center justify-between gap-3 rounded-md border border-default p-2">
                <span><span class="font-medium">{{ p.name || p.guid }}</span> <span class="text-xs text-dimmed">{{ t('samba.rs_files', { n: p.files }) }}</span></span>
                <UCheckbox v-model="rs.both[p.guid]" :label="t('samba.rs_both')" data-test="samba-rs-both" />
              </li>
            </ul>
            <p v-if="sysvolAuto?.other" class="text-xs text-dimmed">{{ t('samba.rs_other_rule', { n: sysvolAuto.other }) }}</p>
          </template>
          <template v-if="rs.restore || rsBothCount">
            <p class="text-sm">{{ t('samba.rs_both_hint', { account: svAccount }) }}</p>
            <UFormField :label="t('samba.rs_password', { account: svAccount })"><UInput v-model="rs.password" type="password" class="w-full font-mono" autocomplete="off" data-test="samba-rs-password" /></UFormField>
          </template>
          <div class="flex justify-end gap-2">
            <UButton color="neutral" variant="outline" :label="t('common.cancel')" @click="rs.open = false; rs.password = ''" />
            <UButton color="warning" icon="i-lucide-check" :label="t(rs.restore ? 'samba.rs_restore_run' : 'samba.rs_run')" :disabled="(rs.restore || rsBothCount > 0) && !rs.password" data-test="samba-rs-run" @click="resolveRun" />
          </div>
        </div>
      </template>
    </UModal>

    <UModal v-model:open="rd.open" :title="t('samba.rd_title', { name: rd.name })" :description="t('samba.rd_desc')">
      <template #body>
        <div class="flex flex-col gap-3">
          <UAlert color="error" variant="subtle" icon="i-lucide-triangle-alert" :title="t('samba.rd_warn')" />
          <p v-if="rdRoles.length" class="text-sm text-error">{{ t('samba.rd_roles', { roles: rdRoles.join(', ') }) }}</p>
          <UFormField :label="t('samba.rd_label')"><UInput v-model="rd.confirm" class="w-full font-mono" :placeholder="rd.name" data-test="samba-rd-confirm" /></UFormField>
          <div class="flex justify-end gap-2">
            <UButton color="neutral" variant="outline" :label="t('common.cancel')" @click="rd.open = false" />
            <UButton color="error" icon="i-lucide-server-off" :label="t('samba.rd_run')" :loading="busy === 'removedc'" :disabled="rd.confirm.trim().toUpperCase() !== rd.name || rdRoles.length > 0" data-test="samba-rd-run" @click="removeDc" />
          </div>
        </div>
      </template>
    </UModal>

    <UModal v-model:open="un.open" :title="t('samba.un_title')" :description="t('samba.un_desc', { realm: status?.domain?.realm ?? '' })">
      <template #body>
        <div class="flex flex-col gap-3">
          <UAlert color="error" variant="subtle" icon="i-lucide-triangle-alert" :title="t('samba.un_warn')" />
          <UFormField :label="t('samba.un_label')"><UInput v-model="un.realm" class="w-full font-mono" :placeholder="status?.domain?.realm ?? ''" data-test="samba-un-realm" /></UFormField>
          <UFormField v-if="otherDcs > 0" :label="t('samba.join_password')" :help="t('samba.un_password_hint')"><UInput v-model="un.password" type="password" class="w-full font-mono" autocomplete="off" data-test="samba-un-password" /></UFormField>
          <div class="flex justify-end gap-2">
            <UButton color="neutral" variant="outline" :label="t('common.cancel')" @click="un.open = false" />
            <UButton color="error" icon="i-lucide-trash-2" :label="t('samba.uninstall')" :disabled="un.realm.trim().toLowerCase() !== (status?.domain?.realm ?? '#') || (otherDcs > 0 && !un.password)" data-test="samba-un-confirm" @click="uninstall" />
          </div>
        </div>
      </template>
    </UModal>
  </div>
</template>
