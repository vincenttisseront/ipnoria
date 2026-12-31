// Zone des listes de blocage (« db.rpz ») : elle peut dépasser trois millions de domaines (sept millions de lignes, 200 Mo).
// La construire en mémoire figeait la console une dizaine de secondes et lui prenait près de 3 Go. Elle est donc lue par blocs dans PostgreSQL, qui fait le
// tri, et écrite au fil de l'eau dans un fichier ; son empreinte est retenue, pour que savoir « y a-t-il quelque chose à déployer ? » ne la relise jamais.
import { createHash } from 'node:crypto'
import { spawn } from 'node:child_process'
import { createReadStream, createWriteStream, promises as fs } from 'node:fs'
import { pipeline } from 'node:stream/promises'
import { dirname, join } from 'node:path'
import type { PoolClient } from 'pg'
import { cfg } from './config'
import { getSetting, readTx, setSetting } from './db'
import { REVERSED_ORDER, sortedPruner } from './filterdedupe'
import { rpzHead, rpzLines } from './render'
import type { DnsSettings } from './render'

/** « sig » : ce dont dépend le contenu (listes actives et leur dernière mise à jour, réponse aux domaines bloqués) ; « sum » : empreinte du contenu ; « head » : premières lignes. */
export interface ListsZone { sig: string; sum: string; head: string; lines: number }
interface Known extends ListsZone { legacy?: string }

/** Empreinte calculée dans l'ordre du fichier. Sans ce préfixe : empreinte d'une version antérieure à la 0.28.1 (lignes triées). */
const FORMAT = 'b1:'
const HEAD_LINES = 4, PREVIEW_LINES = 400, BATCH = 5000
export const isLegacySum = (sum: string | undefined): boolean => !!sum && !sum.startsWith(FORMAT)
const options = (dns: DnsSettings, serial: number) => ({ zone: dns.rpzZone, serial, action: dns.rpzAction, sinkhole4: dns.sinkhole4, sinkhole6: dns.sinkhole6 })

// ---- Dossier de travail (même système de fichiers que le dépôt : le fichier fini est renommé, jamais recopié à moitié) ----
let ready: Promise<string> | null = null, n = 0
export async function workFile(name: string): Promise<string> {
  const dir = join(cfg().generatedDir, '.work')
  ready ??= fs.rm(dir, { recursive: true, force: true }).then(() => fs.mkdir(dir, { recursive: true })).then(() => dir)   // restes d'une console arrêtée en plein travail
  await ready.catch(() => { ready = null })
  await fs.mkdir(dir, { recursive: true })
  return join(dir, `${name}.${process.pid}.${++n}`)
}

// ---- Lecture ----
export interface ListsSource { ids: number[]; key: string }
/** Listes actives et leur état : change dès qu'une liste est activée, coupée, supprimée ou remplacée. Quelques lignes lues, jamais les domaines. */
export async function listsSource(cl: Pick<PoolClient, 'query'>): Promise<ListsSource> {
  const rows = (await cl.query('select id, entries, extract(epoch from updated_at)::text as at from block_lists where enabled order by id')).rows as Array<{ id: number; entries: number; at: string | null }>
  return { ids: rows.map((r) => r.id), key: JSON.stringify(rows.map((r) => [r.id, r.entries, r.at])) }
}
const signature = (src: ListsSource, dns: DnsSettings): string =>
  createHash('sha256').update(JSON.stringify([FORMAT, dns.rpzZone, dns.rpzAction, ...(dns.rpzAction === 'sinkhole' ? [dns.sinkhole4, dns.sinkhole6] : []), src.key])).digest('hex')

async function* listed(cl: PoolClient, ids: number[]): AsyncGenerator<string[]> {
  await cl.query("set local work_mem = '32MB'; set local cursor_tuple_fraction = 1; set local jit = off")   // tout sera lu : un tri d'un bloc, pas un parcours d'index ligne à ligne
  await cl.query(`declare listed no scroll cursor for select domain from block_entries where list_id = any($1::int[]) order by ${REVERSED_ORDER}`, [ids])
  for (;;) {
    const rows = (await cl.query({ text: `fetch forward ${BATCH} from listed`, rowMode: 'array' })).rows as unknown as string[][]
    if (!rows.length) return
    yield rows.map((r) => r[0]!)
  }
}

/** Lit toutes les listes actives, calcule l'empreinte et, si « out » est donné, écrit la zone. */
async function read(dns: DnsSettings, serial: number, out: string | null): Promise<ListsZone> {
  try {
    return await readTx(async (cl) => {
      const src = await listsSource(cl), keep = sortedPruner(), linesOf = rpzLines(options(dns, serial))
      const h = createHash('sha256').update(rpzHead(options(dns, 0))), preview = rpzHead(options(dns, 0)).trimEnd().split('\n')
      let lines = HEAD_LINES
      const text = async function* () {
        yield rpzHead(options(dns, serial))
        for await (const batch of listed(cl, src.ids)) {
          let part = ''
          for (const d of batch) {
            if (!keep(d)) continue
            const l = linesOf(d)
            part += `${l.join('\n')}\n`; lines += l.length
            if (preview.length < PREVIEW_LINES) preview.push(...l)
          }
          h.update(part)
          if (part) yield part
        }
      }
      if (out) await pipeline(text, createWriteStream(out, { mode: 0o644 }))
      else for await (const part of text()) void part
      return { sig: signature(src, dns), sum: FORMAT + h.digest('hex'), head: `${preview.slice(0, PREVIEW_LINES).join('\n')}\n`, lines }
    })
  } catch (e) { if (out) await fs.rm(out, { force: true }); throw e }
}

// ---- Empreintes retenues (en base : elles survivent au redémarrage de la console et suivent une bascule du cluster) ----
const KEY = 'rpz_lists_known'
let known: Known[] | null = null
async function recall(sig: string): Promise<Known | null> {
  known ??= await getSetting<Known[]>(KEY, []).then((v) => (Array.isArray(v) ? v : [])).catch(() => [])
  return known.find((k) => k.sig === sig) ?? null
}
async function remember(k: Known): Promise<void> {
  known = [k, ...(known ?? []).filter((x) => x.sig !== k.sig)].slice(0, 4)   // les dernières : couper puis réactiver une liste retrouve la sienne
  await setSetting(KEY, known).catch(() => undefined)   // secondaire : base en lecture seule, la mémoire suffit
}

const flights = new Map<string, Promise<Known>>()
const currentSig = (dns: DnsSettings) => readTx(async (cl) => signature(await listsSource(cl), dns))
/** La zone telle qu'elle serait déployée, sans l'écrire : empreinte connue → immédiat ; sinon les listes sont lues une fois, par blocs. */
export async function listsZone(dns: DnsSettings): Promise<ListsZone> {
  const sig = await currentSig(dns), k = await recall(sig)
  if (k) return k
  let f = flights.get(sig)
  if (!f) {
    f = read(dns, 0, null).then(async (z) => { await remember(z); return z }).finally(() => flights.delete(sig))
    flights.set(sig, f)
  }
  return f
}
/** Écrit la zone dans un fichier de travail (à supprimer par l'appelant). Toujours relue en entier : c'est ce qui part en service. */
export async function writeListsZone(dns: DnsSettings, serial: number): Promise<ListsZone & { file: string }> {
  const file = await workFile('db.rpz'), z = await read(dns, serial, file), k = await recall(z.sig)
  await remember({ ...z, ...(k?.sum === z.sum && k.legacy ? { legacy: k.legacy } : {}) })
  return { ...z, file }
}
/** Empreinte de la même zone au format des versions antérieures : sert une fois, après une mise à jour d'Ipnoria, à constater que rien n'a changé. */
export async function listsLegacySum(dns: DnsSettings): Promise<string> {
  const k = await recall(await currentSig(dns))
  if (k?.legacy) return k.legacy
  const z = await writeListsZone(dns, 0)
  try { const legacy = await sumLike(z.file, ''); await remember({ sig: z.sig, sum: z.sum, head: z.head, lines: z.lines, legacy }); return legacy } finally { await fs.rm(z.file, { force: true }) }
}

// ---- Empreinte d'un fichier déjà déposé ----
const zeroSerial = (head: string) => head.replace(/\(\s*\d+\s/, '( 0 ')
/** Empreinte du fichier, au même format que « like » (celle qu'on veut lui comparer). Lu par blocs. */
export async function sumLike(path: string, like: string): Promise<string> {
  const h = createHash('sha256')
  let head = Buffer.alloc(0), started = false
  /** Contenu après l'en-tête ; l'en-tête, numéro de série neutralisé, entre d'abord dans l'empreinte. */
  const body = async function* (): AsyncGenerator<Buffer> {
    for await (const chunk of createReadStream(path, { highWaterMark: 1 << 20 }) as AsyncIterable<Buffer>) {
      if (started) { yield chunk; continue }
      head = Buffer.concat([head, chunk])
      let end = 0
      for (let i = 0; i < HEAD_LINES && end >= 0; i++) { const at = head.indexOf(10, end); end = at < 0 ? -1 : at + 1 }
      if (end < 0) continue
      started = true
      h.update(zeroSerial(head.subarray(0, end).toString('latin1')))
      if (end < head.length) yield head.subarray(end)
    }
    if (!started) throw new Error('en-tête de zone incomplet')
  }
  if (like.startsWith(FORMAT)) { for await (const b of body()) h.update(b); return FORMAT + h.digest('hex') }

  // ancien format : lignes triées par octet, précédées d'une ligne vide. « sort » travaille hors de la console, avec une mémoire bornée
  const sort = spawn('sort', ['-S', '64M', '-T', dirname(await workFile('tri'))], { env: { PATH: process.env.PATH ?? '/usr/bin:/bin', LC_ALL: 'C' }, stdio: ['pipe', 'pipe', 'ignore'] })
  const exit = new Promise<void>((res, rej) => { sort.on('error', rej); sort.on('close', (code) => (code === 0 ? res() : rej(new Error(`« sort » : code ${code}`)))) })
  const hashed = (async () => {
    let held = '\n'   // sauts de ligne entre les lignes : un avant la première, aucun après la dernière
    for await (const c of sort.stdout.setEncoding('latin1') as AsyncIterable<string>) { const cut = c.endsWith('\n'); h.update(held + (cut ? c.slice(0, -1) : c), 'latin1'); held = cut ? '\n' : '' }
  })()
  try { await Promise.all([pipeline(body, sort.stdin), hashed, exit]) } catch (e) { sort.kill(); throw e }
  return h.digest('hex')
}
/** Numéro de série d'un fichier de zone, lu dans ses premières lignes seulement. */
export async function headOf(path: string): Promise<string> {
  const f = await fs.open(path, 'r')
  try { const b = Buffer.alloc(4096), { bytesRead } = await f.read(b, 0, b.length, 0); return b.subarray(0, bytesRead).toString('latin1').split('\n').slice(0, HEAD_LINES).join('\n') + '\n' } finally { await f.close() }
}

// ---- Entrées des listes sous un domaine autorisé (reprises dans la zone des règles) ----
let under: { key: string; by: Map<string, string[]> } | null = null
/** Domaines des listes actives strictement sous l'un de ces domaines. Retenu par domaine tant que les listes ne changent pas : la recherche parcourt toutes les entrées. */
export async function listedUnder(domains: string[]): Promise<string[]> {
  if (!domains.length) return []
  return readTx(async (cl) => {
    const src = await listsSource(cl)
    if (under?.key !== src.key) under = { key: src.key, by: new Map() }
    const by = under.by, missing = domains.filter((d) => !by.has(d))
    for (const d of [...by.keys()]) if (!domains.includes(d)) by.delete(d)
    if (missing.length) {
      const rows = (await cl.query(`with a as (select '.' || d as suffix from unnest($1::text[]) d)
        select distinct e.domain from block_entries e cross join (select distinct length(suffix) as n from a) k where e.list_id = any($2::int[]) and right(e.domain, k.n) in (select suffix from a)`, [missing, src.ids])).rows as Array<{ domain: string }>
      const found = new Map(missing.map((d) => [d, [] as string[]]))
      for (const { domain } of rows) for (let i = domain.indexOf('.'); i >= 0; i = domain.indexOf('.', i + 1)) found.get(domain.slice(i + 1))?.push(domain)
      for (const [d, l] of found) by.set(d, l)
    }
    return domains.flatMap((d) => by.get(d) ?? [])
  })
}
