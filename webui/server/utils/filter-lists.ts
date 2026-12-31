// Listes de blocage : remplacement des entrées (dédoublonné) et mise à jour automatique quotidienne.
import { getSetting, query, setSetting, tx } from './db'
import { cfg } from './config'
import { fetchList, parseSteps } from './blocklist'
import type { ListFormat } from './blocklist'
import { pruneSteps } from './filterdedupe'
import { inSlices } from './coop'
import { touchFilter } from './filterstate'

/** Remplace les entrées d'une liste : une seule référence par domaine, aucun sous-domaine d'un domaine déjà présent dans la liste. */
export async function replaceEntries(id: number, text: string, fmt: ListFormat, sha: string | null) {
  const parsed = await inSlices(parseSteps(text, fmt))
  const { kept: domains, covered, duplicates } = await inSlices(pruneSteps(parsed.domains))
  await tx(async (cl) => {
    await cl.query('delete from block_entries where list_id = $1', [id])
    for (let i = 0; i < domains.length; i += 20000) {
      await cl.query('insert into block_entries (list_id, domain) select $1, unnest($2::text[]) on conflict do nothing', [id, domains.slice(i, i + 20000)])
    }
    await cl.query('update block_lists set entries = $2, sha256 = $3, updated_at = now(), last_error = null where id = $1', [id, domains.length, sha])
  })
  return { entries: domains.length, skipped: parsed.skipped, covered, duplicates }
}
const fetchErrorCode = (e: any): string => (typeof e?.code === 'string' && /^[a-z_]+$/.test(e.code) ? e.code : 'fetch_failed')
export const downloadOpts = () => ({ allowPrivate: cfg().allowPrivateFetch, maxBytes: 100 * 1024 * 1024, timeoutMs: 60_000 })
/** Mémorise l'échec d'un téléchargement sur la liste (ses entrées restent) et renvoie le code d'erreur. */
export async function failList(id: number, e: unknown): Promise<string> {
  const code = fetchErrorCode(e)
  await query('update block_lists set last_error = $2 where id = $1', [id, code])
  return code
}

export interface AutoUpdate { enabled: boolean; hour: number }
export const AUTO_DEFAULTS: AutoUpdate = { enabled: false, hour: 3 }
export interface LastAuto { at: number; updated: number; unchanged: number; failed: number; entries: number; covered: number; errors: Array<{ list: string; code: string }> }
export const getAutoUpdate = async (): Promise<AutoUpdate> => ({ ...AUTO_DEFAULTS, ...(await getSetting<Partial<AutoUpdate>>('filter_auto_update', {})) })
export const getLastAuto = (): Promise<LastAuto | null> => getSetting<LastAuto | null>('filter_auto_update_last', null)
export const saveAutoUpdate = (s: AutoUpdate) => setSetting('filter_auto_update', s)

const sameDay = (a: Date, b: Date) => a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate()
/** Une seule mise à jour par jour civil, à partir de l'heure choisie ; un passage manqué (machine éteinte) est rattrapé au démarrage suivant. */
export const isDue = (s: AutoUpdate, last: { at: number } | null, now: Date): boolean =>
  s.enabled && now.getHours() >= s.hour && !(last && sameDay(new Date(last.at * 1000), now))

export interface Deps { fetch: typeof fetchList; now: () => number }
const REAL_DEPS: Deps = { fetch: fetchList, now: () => Date.now() }
let running = false
export const autoUpdateRunning = () => running

/** Télécharge chaque liste active qui a une source ; ne réécrit que celles dont le contenu a changé (empreinte SHA-256). Une liste en échec garde ses entrées. */
export async function runAutoUpdate(deps: Deps = REAL_DEPS): Promise<LastAuto> {
  if (running) throw Object.assign(new Error('already_running'), { code: 'already_running' })
  running = true
  const res: LastAuto = { at: Math.floor(deps.now() / 1000), updated: 0, unchanged: 0, failed: 0, entries: 0, covered: 0, errors: [] }
  try {
    const lists = await query<any>('select id, name, format, source_url, sha256 from block_lists where enabled and source_url is not null order by id')
    for (const l of lists) {
      try {
        const f = await deps.fetch(l.source_url, downloadOpts())
        if (l.sha256 && f.sha256 === l.sha256) { res.unchanged++; await query('update block_lists set last_error = null where id = $1 and last_error is not null', [l.id]); continue }
        const r = await replaceEntries(l.id, f.text, l.format, f.sha256)
        res.updated++; res.entries += r.entries; res.covered += r.covered + r.duplicates
      } catch (e: any) {
        res.failed++; res.errors.push({ list: String(l.name).slice(0, 100), code: await failList(l.id, e) })
      }
    }
    await setSetting('filter_auto_update_last', res)
    if (res.updated) await touchFilter(null, 'lists')   // tâche planifiée : appliquée seule si le filtrage s'applique en direct pour tout le monde, sinon à déployer
    await query("insert into audit_log (user_id, username, action, entity, detail) values (null, 'planificateur', 'filter_lists_auto_update', 'block_list', $1::jsonb)", [JSON.stringify({ updated: res.updated, unchanged: res.unchanged, failed: res.failed, errors: res.errors })])
    return res
  } finally { running = false }
}
