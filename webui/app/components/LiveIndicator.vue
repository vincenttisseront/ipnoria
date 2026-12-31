<script setup lang="ts">
// Application en direct : suit chaque modification simple jusqu'à son résultat RÉEL (BIND ou Kea ont relu la configuration, ou l'ont refusée).
// useApi dépose ici la réponse « live » de toute écriture ; aucun écran n'a à s'en occuper. Un seul message, mis à jour en place.
const { t } = useT(); const toast = useToast(); const { isAdmin } = useRole()
const last = useState<any>('live-last', () => null)
const running = useState<number>('live-running', () => 0)
const rev = useState<number>('live-rev', () => 0)   // les écrans qui affichent « à déployer » se relisent quand une application se termine
const MAX_MS = 480_000   // des listes de plusieurs millions de domaines : contrôle, puis chargement par BIND
let newest = 0, alive = true
onBeforeUnmount(() => { alive = false })
watch(last, (r) => {
  if (!r) return
  last.value = null
  if (r.ticket) void follow(r.ticket)
  else show('live-info', 'pending', [{ reason: r.reason }], false)
})
const sleep = (ms: number) => new Promise((ok) => setTimeout(ok, ms))
const LOOK: Record<string, { color: 'success' | 'warning' | 'error' | 'info'; icon: string }> = {
  applied: { color: 'success', icon: 'i-lucide-zap' }, partial: { color: 'warning', icon: 'i-lucide-triangle-alert' }, pending: { color: 'warning', icon: 'i-lucide-clock' },
  failed: { color: 'error', icon: 'i-lucide-circle-x' }, unconfirmed: { color: 'warning', icon: 'i-lucide-circle-help' },
}
const uniq = (l: string[]) => [...new Set(l)]
function details(parts: any[], follows: boolean): string {
  const done = parts.filter((p) => p.state === 'applied')
  const zones = uniq(done.filter((p) => p.part === 'dns').map((p) => String(p.detail ?? '')).filter(Boolean))
  const what = [...(done.some((p) => p.part === 'filter') ? [t('live.part.filter')] : []), ...(done.some((p) => p.part === 'dhcp') ? [t('live.part.dhcp')] : []), ...(zones.length ? [t('live.part.dns', { z: zones.join(', ') })] : [])]
  const why = uniq(parts.filter((p) => p.state !== 'applied' && p.reason).map((p) => t(`live.why.${p.reason}`, { d: String(p.detail ?? '').split('\n').slice(-3).join(' ').slice(0, 220) })))
  return [what.length ? `${what.join(' · ')}.` : '', ...why, follows ? t('live.follows') : ''].filter(Boolean).join(' ')
}
function show(id: string, state: string, parts: any[], follows: boolean) {
  const bad = state !== 'applied'
  toast.add({ id, title: t(`live.${state}`), description: details(parts, follows), ...LOOK[state]!, ui: { icon: '' }, duration: bad ? 12000 : 3500, actions: bad && isAdmin.value ? [{ label: t('live.open'), color: 'neutral', variant: 'outline', onClick: () => { void navigateTo('/dns#deploy') } }] : [] } as any)
}
async function follow(ticket: number) {
  newest = Math.max(newest, ticket)
  running.value++
  const from = Date.now()
  let r: any = null, spinner = false
  try {
    while (alive && Date.now() - from < MAX_MS) {
      await sleep(300)
      r = await $fetch<any>(`/api/system/live/${ticket}`).catch(() => r)
      if (r && !['queued', 'applying'].includes(r.state)) break
      if (!spinner && ticket === newest) { spinner = true; toast.add({ id: 'live', title: t('live.running'), description: t('live.running_desc'), color: 'primary', icon: 'i-lucide-loader-circle', ui: { icon: 'animate-spin' }, duration: 0, actions: [], close: false } as any) }
    }
  } finally { running.value--; rev.value++ }
  if (!alive) return
  const state = !r || ['queued', 'applying'].includes(r.state) ? 'unconfirmed' : r.state
  // rien à publier (déjà en service) ou réussite suivie d'une modification plus récente : seul le dernier message compte
  if (state === 'none' || state === 'unknown') { if (ticket === newest) toast.remove('live'); return }
  if (state === 'applied') { if (ticket === newest) show('live', state, r.parts, !!r.follows); return }
  if (ticket === newest) toast.remove('live')
  show(`live-${ticket}`, state, r?.parts ?? [], false)
}
</script>

<template><span hidden /></template>
