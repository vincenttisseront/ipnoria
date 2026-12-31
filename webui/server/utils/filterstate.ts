// État du filtrage : modifications en attente de déploiement, déploiement automatique (optionnel), pause du blocage.
import type { PoolClient } from 'pg'
import { getSetting, query, setSetting } from './db'
import { applyConfig, configStateFast, loadDns } from './apply'
import type { ApplyOutcome } from './apply'
import { ancestors, isRedundant, stripWildcard } from './filterdedupe'
import { loadLive, requestLive } from './live'
import type { LiveActor, LiveReply } from './live'

/** « autoDeploy » : ancien réglage, gardé pour l'API ; il vaut désormais « application en direct du filtrage pour tout le monde » (voir utils/live.ts). */
export interface CockpitSettings { retentionDays: number; anonymize: 'none' | 'mask'; autoDeploy: boolean }
export const COCKPIT_DEFAULTS: CockpitSettings = { retentionDays: 7, anonymize: 'none', autoDeploy: false }
export const loadCockpit = async (): Promise<CockpitSettings> => ({ ...COCKPIT_DEFAULTS, ...(await getSetting<Partial<CockpitSettings>>('cockpit', {})), autoDeploy: (await loadLive()).filter === 'all' })

/**
 * Une règle bascule dans l'autre sens : « autoriser » remplace « bloquer » pour le même domaine, et inversement.
 * Une règle déjà couverte par un ancêtre (même action, sans exception plus spécifique entre les deux) n'est pas ajoutée : « covered ».
 * Le joker « *.d » est une écriture de « d » (le domaine et ses sous-domaines).
 */
export async function applyRule(cl: Pick<PoolClient, 'query'>, domain: string, action: 'block' | 'allow', comment: string | null): Promise<'created' | 'exists' | 'replaced' | 'covered'> {
  domain = stripWildcard(domain)
  const anc = ancestors(domain)
  const rules = (await cl.query('select domain, action from filter_rules where domain = any($1)', [anc])).rows as Array<{ domain: string; action: string }>
  const lists = (await cl.query('select distinct e.domain from block_entries e join block_lists l on l.id = e.list_id where l.enabled and e.domain = any($1)', [[domain, ...anc]])).rows as Array<{ domain: string }>
  if (action === 'block' && lists.some((l) => l.domain === domain)) return 'covered'   // déjà dans une liste active
  const blockSet = new Set([...rules.filter((r) => r.action === 'block').map((r) => r.domain), ...lists.map((l) => l.domain)])
  const allowSet = new Set(rules.filter((r) => r.action === 'allow').map((r) => r.domain))
  if (isRedundant(domain, action === 'block' ? blockSet : allowSet, action === 'block' ? allowSet : blockSet)) return 'covered'
  const opposite = (await cl.query('delete from filter_rules where domain = $1 and action <> $2 returning id', [domain, action])).rowCount ?? 0
  const ins = await cl.query('insert into filter_rules (domain, action, comment) values ($1,$2,$3) on conflict (domain, action) do nothing returning id', [domain, action, comment])
  return ins.rowCount ? (opposite ? 'replaced' : 'created') : 'exists'
}

let timer: ReturnType<typeof setTimeout> | null = null, running = false
/**
 * Compte une modification du filtrage et l'applique en direct si le réglage le permet (voir utils/live.ts) ; sinon elle reste à déployer.
 * « rules » : règles saisies ; « lists » : listes de blocage ou réponse aux domaines bloqués. « structural » : activer ou couper le blocage change named.conf, pas seulement la zone de filtrage ; ce n'est pas une modification simple. Elle attend un
 * déploiement, sauf si le filtrage s'applique en direct pour tout le monde (ancien « déploiement automatique ») : déploiement complet après quelques secondes.
 */
export async function touchFilter(actor: LiveActor | null, what: 'rules' | 'lists' | 'structural'): Promise<{ live?: LiveReply }> {
  await addPending(1)
  if (what !== 'structural') {
    const r = await requestLive(actor, { filter: what })
    // listes changées mais pas appliquées : la comparaison avec le dernier déploiement (quelques secondes) est faite maintenant, pas à l'ouverture d'une page
    if (what === 'lists' && !(r.live && 'ticket' in r.live)) void configStateFast().catch(() => undefined)
    return r
  }
  if ((await loadLive()).filter !== 'all') return {}
  if (timer) clearTimeout(timer)
  timer = setTimeout(async () => {
    timer = null
    if (running) return
    running = true
    try { await applyConfig({ deploy: true, username: 'cockpit (déploiement automatique)' }) } catch (e: any) { console.error('[cockpit] déploiement automatique impossible :', e?.message) } finally { running = false }
  }, 3000)
  timer.unref?.()
  return {}
}
/** Compteur de modifications du filtrage à déployer (jamais négatif). */
export const addPending = (n: number) => query(`insert into settings (key, value) values ('filter_changes', jsonb_build_object('n', greatest($1::int, 0)))
  on conflict (key) do update set value = jsonb_build_object('n', greatest(coalesce((settings.value->>'n')::int, 0) + $1::int, 0)), updated_at = now()`, [n])
export const pendingChanges = async (): Promise<number> => Number((await getSetting<{ n?: number }>('filter_changes', { n: 0 })).n ?? 0)
export const resetPending = () => query(`insert into settings (key, value) values ('filter_changes', '{"n":0}') on conflict (key) do update set value = '{"n":0}'::jsonb, updated_at = now()`)

/** Active ou coupe le blocage RPZ puis déploie (validé par les outils officiels, point de restauration compris). Annule le réglage si le déploiement échoue. */
export async function setBlocking(enabled: boolean, username: string): Promise<ApplyOutcome> {
  const before = await loadDns()
  await setSetting('dns', { ...before, rpzEnabled: enabled })
  const r = await applyConfig({ deploy: true, username })
  if (!r.deployed) await setSetting('dns', { ...before })
  return r
}
export interface Pause { until: string; by: string }
export const getPause = () => getSetting<Pause | null>('cockpit_pause', null)
/** Rétablit le blocage ; l'enregistrement de pause n'est effacé QU'APRÈS un déploiement réussi (sinon il reste, et on réessaie). */
export async function resumeBlocking(username: string): Promise<boolean> {
  const r = await setBlocking(true, username)
  if (r.deployed) await setSetting('cockpit_pause', null)
  return r.deployed
}
let lastResumeTry = 0
/** Fin de pause échue : le blocage est rétabli, même si la console a redémarré entre-temps ; nouvelle tentative toutes les 60 s en cas d'échec. */
export async function resumeIfExpired(): Promise<boolean> {
  const p = await getPause()
  if (!p || Date.parse(p.until) > Date.now() || Date.now() - lastResumeTry < 60_000) return false
  lastResumeTry = Date.now()
  const ok = await resumeBlocking('cockpit (fin de pause)')
  if (ok) lastResumeTry = 0
  else console.error('[cockpit] fin de pause : le déploiement a échoué, nouvelle tentative dans 60 s')
  return ok
}
