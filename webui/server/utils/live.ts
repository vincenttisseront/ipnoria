// Application en direct (0.28.0) des modifications simples : règles et listes de filtrage, réservations DHCP, noms DNS d'une adresse IPAM.
//
// Seule la modification faite est publiée : on retouche les fichiers DÉJÀ déployés (voir live-patch.ts). Une vue, une étendue, une option ou un
// enregistrement que quelqu'un d'autre prépare reste « à déployer ». Le chemin reste celui d'un déploiement : validation par les outils officiels,
// dépôt, marqueur, puis ddibuntu-reload (root), dont on attend le résultat réel ; un refus remet les fichiers précédents.
import { promises as fs } from 'node:fs'
import { join } from 'node:path'
import { cfg } from './config'
import { getSetting, one, query, setSetting, tx } from './db'
import { ROLE_RANK } from './auth'
import type { Role } from './auth'
import { readClusterState } from './cluster'
import { awaitReload } from './reload-status'
import { recordLine, nextSerial } from './dns'
import { depositedSum, deployFiles, validateFiles, zoneBase, zoneFile } from './render'
import type { KeaScope, OutFile, ZoneRow } from './render'
import { buildRpzRules, checksOk, invalidateVerdict, lastDeployMarker, listsFile, loadDns, markZonePublished, scopeReservations, storeForFollowers, withApplyLock, writeMarker } from './apply'
import type { ZoneBump } from './apply'
import { patchKeaReservations, patchZone, zoneSerial } from './live-patch'
import { addPending } from './filterstate'
import { headOf, sumLike, workFile, writeListsZone } from './rpz-lists'

// ---- Réglage (administrateur, commun au cluster) ----
/** off : jamais ; admin : les modifications des administrateurs ; operator : aussi celles des opérateurs (un jeton d'API de rôle opérateur en est un) ;
 *  all : aussi celles que personne n'a faites (mise à jour planifiée des listes, téléchargées ailleurs). */
export const LIVE_LEVELS = ['off', 'admin', 'operator', 'all'] as const
export type LiveLevel = (typeof LIVE_LEVELS)[number]
export interface LiveSettings { filter: LiveLevel; addresses: LiveLevel }
const KEY = 'live_apply'
const level = (v: unknown, def: LiveLevel): LiveLevel => (LIVE_LEVELS.includes(v as LiveLevel) ? (v as LiveLevel) : def)
export async function loadLive(): Promise<LiveSettings> {
  const s = await getSetting<Partial<LiveSettings> | null>(KEY, null)
  // jamais réglé : « operator », sauf pour le filtrage si l'ancien « déploiement automatique » du cockpit était activé (il valait pour tout le monde)
  const legacy = s?.filter === undefined && (await getSetting<{ autoDeploy?: boolean }>('cockpit', {})).autoDeploy === true
  return { filter: level(s?.filter, legacy ? 'all' : 'operator'), addresses: level(s?.addresses, 'operator') }
}
export const saveLive = async (s: Partial<LiveSettings>): Promise<LiveSettings> => { const next = { ...(await loadLive()), ...s }; await setSetting(KEY, next); return next }
const allowed = (l: LiveLevel, role: Role | null): boolean => l === 'all' || (l !== 'off' && role !== null && ROLE_RANK[role] >= ROLE_RANK[l])

// ---- Modifications et suivi ----
export interface RecRef { zoneId: number; name: string; type: string; ttl: number | null; rdata: string }
/** Enregistrements touchés : « add » = identifiants présents en base, « del » = lignes telles qu'elles étaient. */
export interface DnsDelta { add: number[]; del: RecRef[] }
export const dnsDelta = (): DnsDelta => ({ add: [], del: [] })
/** « filter » : « rules » = règles saisies seulement ; « lists » = listes de blocage ou action aussi. */
export interface LiveChange { filter?: 'rules' | 'lists'; scopes?: number[]; dns?: DnsDelta }
export interface LiveActor { username: string; role: Role }

export type PartName = 'filter' | 'dhcp' | 'dns'
export type PartState = 'applied' | 'unchanged' | 'pending' | 'failed'
export interface PartResult { part: PartName; target: string; state: PartState; reason?: string; detail?: string }
/** none : rien à publier (déjà en service) ; pending : enregistré mais pas publié ; unconfirmed : déposé, root n'a pas encore répondu. */
export type TicketState = 'queued' | 'applying' | 'applied' | 'partial' | 'pending' | 'failed' | 'unconfirmed' | 'none' | 'unknown'
interface Ticket { id: number; state: TicketState; keys: Set<string>; parts: PartResult[]; at: number }
export type LiveReply = { ticket: number } | { state: 'pending'; reason: 'off' | 'role' | 'never_deployed' }

const tickets = new Map<number, Ticket>()
let nextTicket = Date.now()   // jamais réutilisé après un redémarrage de la console : un ancien ticket est « inconnu », pas confondu
/** « follows » : dans un cluster, le nœud secondaire relit la configuration de Kea dans la minute (les zones, elles, lui sont transférées aussitôt). */
export const ticketView = async (id: number): Promise<{ ticket: number; state: TicketState; parts: PartResult[]; follows: boolean }> => {
  const t = tickets.get(id), dhcp = !!t?.parts.some((p) => p.part === 'dhcp' && p.state === 'applied')
  return { ticket: id, state: t?.state ?? 'unknown', parts: t?.parts ?? [], follows: dhcp && ((await readClusterState())?.nodes ?? []).filter((n) => n.role === 'data').length > 1 }
}

interface Job { filter: 'rules' | 'lists' | null; filterChanges: number; scopes: Set<number>; add: Set<number>; del: RecRef[]; tickets: Ticket[]; actors: Set<string> }
let next: Job | null = null, working = false
const newJob = (): Job => ({ filter: null, filterChanges: 0, scopes: new Set(), add: new Set(), del: [], tickets: [], actors: new Set() })

/** À appeler APRÈS l'écriture en base. Rend de quoi suivre l'application, ou dit pourquoi la modification attend ; {} quand elle ne change aucun service. */
export async function requestLive(actor: LiveActor | null, ch: LiveChange): Promise<{ live?: LiveReply }> {
  const scopes = [...new Set(ch.scopes ?? [])], add = [...new Set(ch.dns?.add ?? [])], del = ch.dns?.del ?? []
  const addr = scopes.length > 0 || add.length > 0 || del.length > 0
  if (!ch.filter && !addr) return {}
  const lv = await loadLive(), l = ch.filter ? lv.filter : lv.addresses
  if (l === 'off') return { live: { state: 'pending', reason: 'off' } }
  if (!allowed(l, actor?.role ?? null)) return actor ? { live: { state: 'pending', reason: 'role' } } : {}
  if (!(await lastDeployment())) return { live: { state: 'pending', reason: 'never_deployed' } }
  const zones = add.length ? (await query<{ zone_id: number }>('select distinct zone_id from dns_records where id = any($1::int[])', [add])).map((r) => r.zone_id) : []
  const keys = new Set<string>([...(ch.filter ? ['filter'] : []), ...scopes.map((s) => `dhcp:${s}`), ...[...zones, ...del.map((d) => d.zoneId)].map((z) => `dns:${z}`)])
  const t: Ticket = { id: ++nextTicket, state: 'queued', keys, parts: [], at: Date.now() }
  tickets.set(t.id, t)
  while (tickets.size > 500) tickets.delete(tickets.keys().next().value!)
  const j = (next ??= newJob())
  if (ch.filter) { j.filterChanges++; if (j.filter !== 'lists') j.filter = ch.filter }
  scopes.forEach((s) => j.scopes.add(s)); add.forEach((a) => j.add.add(a)); j.del.push(...del)
  j.tickets.push(t); j.actors.add(actor?.username ?? 'planificateur')
  void work()
  return { live: { ticket: t.id } }
}

/** Un seul passage à la fois ; les modifications arrivées pendant un passage sont groupées dans le suivant. */
async function work(): Promise<void> {
  if (working) return
  working = true
  try {
    await new Promise((r) => setTimeout(r, 120))   // quelques clics rapprochés = une seule application
    while (next) {
      const j = next
      next = null
      let res: { parts: PartResult[]; confirmed: boolean }
      try {
        j.tickets.forEach((t) => { t.state = 'applying' })
        res = await withApplyLock(() => run(j))
      } catch (e: any) {
        console.error('[live] application en direct impossible :', e?.code ?? '', e?.message ?? e)
        res = { parts: [...new Set(j.tickets.flatMap((t) => [...t.keys]))].map((k) => ({ part: k.split(':')[0] as PartName, target: k, state: 'failed', reason: 'internal' })), confirmed: true }
      }
      for (const t of j.tickets) { t.parts = res.parts.filter((p) => t.keys.has(p.target)).map((p) => ({ ...p })); t.state = summary(t.parts, res.confirmed) }
      await trace(j, res.parts, res.confirmed)
    }
  } finally { working = false; if (next) void work() }
}
export function summary(parts: PartResult[], confirmed: boolean): TicketState {
  const n = (s: PartState) => parts.filter((p) => p.state === s).length
  if (n('failed')) return n('applied') ? 'partial' : 'failed'
  if (n('pending')) return n('applied') ? 'partial' : 'pending'
  if (!n('applied')) return 'none'
  return confirmed ? 'applied' : 'unconfirmed'
}
async function trace(j: Job, parts: PartResult[], confirmed: boolean): Promise<void> {
  if (!parts.some((p) => p.state === 'applied' || p.state === 'failed')) return
  await query("insert into audit_log (username, action, entity, detail) values ($1, 'config_live', 'config', $2::jsonb)",
    [[...j.actors].join(', ').slice(0, 200), JSON.stringify({ confirmed, parts: parts.map(({ part, target, state, reason, detail }) => ({ part, target, state, reason, detail })) })])
    .catch((e: any) => console.error('[live] journal d\'audit :', e?.message))
}

// ---- Un passage ----
const lastDeployment = () => one<{ id: number; files: Record<string, string>; generation: string }>('select id, files, generation::text as generation from deployments where ok and generation is not null order by id desc limit 1')
/** « back » : les mêmes fichiers tels qu'ils étaient, pour revenir en arrière ; « work » : fichiers de travail à effacer à la fin. */
interface Patch { key: string; part: PartName; label?: string; files: OutFile[]; back: OutFile[]; work?: string[]; bump?: ZoneBump & { complete: boolean }; group?: string[] }

/** Délai laissé à root. BIND charge quelques centaines de milliers de domaines en une vingtaine de secondes, plusieurs millions en une minute ou plus. */
async function waitLimit(): Promise<number> {
  const base = Math.max(0, Number(process.env.DDI_LIVE_WAIT_MS ?? 90_000) || 0), zones = join(cfg().generatedDir, 'zones')
  const sizes = await Promise.all((await fs.readdir(zones).catch(() => [])).filter((f) => f.startsWith('db.rpz')).map((f) => fs.stat(join(zones, f)).then((x) => x.size, () => 0)))
  return Math.max(0, ...sizes) > 40_000_000 ? base * 4 : base
}
async function run(j: Job): Promise<{ parts: PartResult[]; confirmed: boolean }> {
  const patches: Patch[] = []
  try { return await runPatches(j, patches) } finally { for (const f of patches.flatMap((p) => p.work ?? [])) await fs.rm(f, { force: true }).catch(() => undefined) }
}
async function runPatches(j: Job, patches: Patch[]): Promise<{ parts: PartResult[]; confirmed: boolean }> {
  // un déploiement complet vient peut-être d'être déposé : root doit l'avoir lu avant qu'on retouche les fichiers
  if (lastDeployMarker()) await awaitReload(lastDeployMarker(), await waitLimit())
  const parts: PartResult[] = []
  const say = (part: PartName, target: string, state: PartState, reason?: string, detail?: string) => { parts.push({ part, target, state, ...(reason ? { reason } : {}), ...(detail ? { detail: detail.slice(0, 400) } : {}) }) }
  const dep = await lastDeployment()
  const dir = cfg().generatedDir
  /** Fichier déployé, seulement s'il est bien celui du dernier déploiement (absent après une bascule de cluster : il faut alors un déploiement complet). */
  const deployed = async (path: string, kind: OutFile['kind']): Promise<string | null> => {
    const sum = dep?.files?.[path]
    if (!sum) return null
    const text = await fs.readFile(join(dir, path), 'utf8').catch(() => null)
    return text !== null && depositedSum(kind, text) === sum ? text : null
  }

  if (j.filter) await planFilter(j.filter === 'lists', dep?.files ?? {}, deployed, patches, say)
  if (j.scopes.size) await planDhcp([...j.scopes], deployed, patches, say)
  await planDns(j, dep?.files ?? {}, deployed, patches, say)

  // chaque retouche est validée seule : une zone refusée n'empêche pas une réservation de s'appliquer
  const good: Patch[] = []
  for (const p of patches) {
    if (!p.files.length) continue
    const checks = await validateFiles(p.files)
    if (checksOk(checks)) { good.push(p); continue }
    const bad = checks.find((c) => c.ok !== true && c.note !== 'deferred')
    for (const k of p.group ?? [p.key]) say(p.part, k, 'failed', bad?.ok === null ? 'tool_missing' : 'invalid', bad?.output)
  }
  if (!good.length) return { parts, confirmed: true }

  const files = good.flatMap((p) => p.files), hasFilter = good.some((p) => p.part === 'filter')
  const sums = await deployFiles(files, dir, cfg().zonesRuntimeDir || undefined)
  const gen = Number(dep!.generation)
  await tx(async (cl) => {
    for (const p of good) if (p.bump) await markZonePublished(cl, p.bump, p.bump.complete)
    await cl.query('update deployments set files = files || $2::jsonb where id = $1', [dep!.id, JSON.stringify(sums)])
    await storeForFollowers(cl, files, gen)
  })
  if (hasFilter) await addPending(-j.filterChanges)
  const st = await awaitReload(await writeMarker(), await waitLimit())
  if (st && !st.ok) {
    await undo(good, dep!, gen, dir, hasFilter ? j.filterChanges : 0)
    for (const p of good) for (const k of p.group ?? [p.key]) say(p.part, k, 'failed', 'reload_failed', st.message)
    invalidateVerdict()
    return { parts, confirmed: true }
  }
  for (const p of good) for (const k of p.group ?? [p.key]) say(p.part, k, 'applied', undefined, p.label)
  invalidateVerdict()
  return { parts, confirmed: !!st }
}

/** Root a refusé et remis l'ancienne configuration : les fichiers déposés et les empreintes reviennent aussi en arrière, la modification redevient « à déployer ». */
async function undo(good: Patch[], dep: { id: number; files: Record<string, string> }, gen: number, dir: string, filterChanges: number): Promise<void> {
  const back = good.flatMap((p) => p.back)
  const sums = await deployFiles(back, dir, cfg().zonesRuntimeDir || undefined)
  await tx(async (cl) => {
    const ids = good.flatMap((p) => (p.bump ? [p.bump.id] : []))
    if (ids.length) await cl.query('update dns_zones set dirty = true where id = any($1::int[])', [ids])
    await cl.query('update deployments set files = files || $2::jsonb where id = $1', [dep.id, JSON.stringify(sums)])
    await storeForFollowers(cl, back, gen)
  })
  if (filterChanges) await addPending(filterChanges)
}

type Deployed = (path: string, kind: OutFile['kind']) => Promise<string | null>
type Say = (part: PartName, target: string, state: PartState, reason?: string, detail?: string) => void

/** Une règle saisie ne réécrit que la zone des règles ; « lists » : une liste ou la réponse aux domaines bloqués a changé, les deux zones le sont. */
async function planFilter(lists: boolean, sums: Record<string, string>, deployed: Deployed, patches: Patch[], say: Say): Promise<void> {
  const rulesPaths = Object.keys(sums).filter((p) => /^zones\/db\.rpzr(-[a-z0-9-]+)?$/.test(p)), listPaths = Object.keys(sums).filter((p) => /^zones\/db\.rpz(-[a-z0-9-]+)?$/.test(p))   // un fichier par vue déployée
  if (!rulesPaths.length) return say('filter', 'filter', 'pending', listPaths.length ? 'old_layout' : 'blocking_off')   // déployé par une version antérieure à la 0.28.0 : une seule zone
  const dns = await loadDns(), patch: Patch = { key: 'filter', part: 'filter', files: [], back: [], work: [] }
  patches.push(patch)   // dès maintenant : ses fichiers de travail sont effacés quoi qu'il arrive
  const drop = () => { patch.files = []; patch.back = [] }
  // numéro de série toujours croissant, même pour deux applications dans la même seconde (sinon BIND et le secondaire ignorent la seconde)
  const after = (heads: string[]) => Math.max(Math.floor(Date.now() / 1000), ...heads.map((t) => zoneSerial(t) + 1))
  const same = (sum: string, paths: string[]) => paths.every((p) => sum === sums[p])

  const was: OutFile[] = []
  for (const path of rulesPaths) { const t = await deployed(path, 'rpz'); if (t === null) return say('filter', 'filter', 'pending', 'baseline'); was.push({ path, content: t, mode: 0o644, kind: 'rpz' }) }
  const content = await buildRpzRules(dns, after(was.map((f) => f.content)))
  if (!same(depositedSum('rpz', content), rulesPaths)) { patch.files.push(...rulesPaths.map((path) => ({ path, content, mode: 0o644, kind: 'rpz' as const }))); patch.back.push(...was) }

  // zone des listes : trop grosse pour être lue en mémoire ; l'ancien fichier est mis de côté sans être recopié
  if (lists) {
    const heads: string[] = [], old: OutFile[] = []
    for (const path of listPaths) {
      const aside = await workFile('db.rpz.old'), sum = sums[path]!
      patch.work!.push(aside)
      const head = await fs.link(join(cfg().generatedDir, path), aside).then(() => headOf(aside)).catch(() => null)
      if (head === null || (await sumLike(aside, sum)) !== sum) { drop(); return say('filter', 'filter', 'pending', 'baseline') }
      heads.push(head); old.push(listsFile(path, { sum, head, lines: 0, file: aside }))
    }
    const z = await writeListsZone(dns, after(heads))
    patch.work!.push(z.file)
    if (!same(z.sum, listPaths)) { patch.files.push(...listPaths.map((p) => listsFile(p, z))); patch.back.push(...old) }
  }
  if (!patch.files.length) return say('filter', 'filter', 'unchanged')
}

async function planDhcp(scopes: number[], deployed: Deployed, patches: Patch[], say: Say): Promise<void> {
  const path = 'kea-dhcp4.conf', key = (id: number) => `dhcp:${id}`
  const base = await deployed(path, 'kea')
  if (base === null) return scopes.forEach((s) => say('dhcp', key(s), 'pending', 'baseline'))
  const list = new Map<number, KeaScope['reservations']>()
  for (const id of scopes) {
    const sc = await one<{ enabled: boolean }>('select enabled from dhcp_scopes where id = $1', [id])
    if (!sc) { say('dhcp', key(id), 'unchanged'); continue }
    list.set(id, await scopeReservations(id))
  }
  const r = patchKeaReservations(base, list)
  for (const id of r.missing) say('dhcp', key(id), 'pending', 'scope_not_deployed')
  for (const id of list.keys()) if (!r.missing.includes(id) && !r.changed.includes(id)) say('dhcp', key(id), 'unchanged')
  if (r.changed.length) patches.push({ key: key(r.changed[0]!), group: r.changed.map(key), part: 'dhcp', files: [{ path, content: r.content, mode: 0o640, kind: 'kea' }], back: [{ path, content: base, mode: 0o640, kind: 'kea' }] })
}

async function planDns(j: Job, files: Record<string, string>, deployed: Deployed, patches: Patch[], say: Say): Promise<void> {
  const byZone = new Map<number, { add: string[]; del: string[] }>()
  const of = (z: number) => { let v = byZone.get(z); if (!v) byZone.set(z, (v = { add: [], del: [] })); return v }
  for (const d of j.del) of(d.zoneId).del.push(recordLine(d))
  if (j.add.size) for (const r of await query<any>('select zone_id, name, type, ttl, rdata from dns_records where id = any($1::int[]) and not disabled', [[...j.add]])) of(r.zone_id).add.push(recordLine(r))
  for (const [id, ch] of byZone) {
    const key = `dns:${id}`
    const z = await one<any>(`select z.id, z.name, z.type, z.disabled, z.soa_mname, z.soa_rname, z.soa_refresh, z.soa_retry, z.soa_expire, z.soa_minimum, z.default_ttl, z.serial::text as serial, z.updated_at::text as seen, v.name as view
      from dns_zones z left join dns_views v on v.id = z.view_id where z.id = $1`, [id])
    if (!z || z.type !== 'primary' || z.disabled) { say('dns', key, 'pending', 'zone_disabled', z?.name); continue }
    const path = `zones/${zoneBase(z)}`
    if (!files[path]) { say('dns', key, 'pending', 'zone_not_deployed', z.name); continue }
    const base = await deployed(path, 'zone')
    if (base === null) { say('dns', key, 'pending', 'baseline', z.name); continue }
    const serial = nextSerial(Math.max(Number(z.serial), zoneSerial(base)))
    const full = zoneFile({ ...z, serial } as ZoneRow, await query<any>('select name, type, ttl, rdata, disabled from dns_records where zone_id = $1', [id]))
    const r = patchZone(base, full.content, ch.add, ch.del, serial)
    if (!r.changed) { say('dns', key, 'unchanged'); continue }
    patches.push({ key, part: 'dns', label: z.name, files: [{ ...full, content: r.content }], back: [{ ...full, content: base }], bump: { id, serial, seen: z.seen, complete: r.complete } })
  }
}
