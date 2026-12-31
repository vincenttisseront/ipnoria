// Construction, validation et déploiement de la configuration DNS/DHCP à partir de la base.
import { promises as fs } from 'node:fs'
import { createHash } from 'node:crypto'
import { join } from 'node:path'
import { readAdState } from './adkrb'
import { cfg } from './config'
import { decryptSecret } from './auth'
import { getSetting, one, query, tx } from './db'
import { nextSerial } from './dns'
import { captureSnapshot } from './snapshots'
import { resetPending } from './filterstate'
import { fail } from './router'
import { uncoveredLocal } from './views'
import type { ViewInfo } from './views'
import { keaClasses } from './dhcp-classes'
import { isLegacySum, listedUnder, listsLegacySum, listsZone, writeListsZone } from './rpz-lists'
import type { ListsZone } from './rpz-lists'
import { DNS_DEFAULTS, KEA_DEFAULTS, deployFiles, fileSums, renderKea, renderNamedOptions, renderNamedZones, renderRpz, rpzBase, rulesBase, rulesZone, validateFiles, zoneFile } from './render'
import type { CheckResult, DnsSettings, KeaScope, KeaSettings, OutFile, ZoneRow } from './render'
import { hostedForwarders, hostedNets, reservedAddresses } from './samba'
import type { SambaSettings } from './samba'

export async function loadDns(): Promise<DnsSettings> { return { ...DNS_DEFAULTS, ...(await getSetting<Partial<DnsSettings>>('dns', {})) } }
export async function loadKea(): Promise<any> { return { ...KEA_DEFAULTS, ...(await getSetting<any>('dhcp', {})) } }

export async function loadViews(): Promise<ViewInfo[]> {
  return (await query<any>('select id, name, position, match_clients, match_destinations, recursion from dns_views order by position, id')) as ViewInfo[]
}

/**
 * Zone des règles saisies, consultée AVANT les listes. La règle « le plus spécifique l'emporte » vaut entre les deux : une entrée de liste plus précise qu'une
 * règle « autoriser » (ads.exemple.fr bloqué, exemple.fr autorisé) est donc reprise ici, sinon l'autorisation la masquerait.
 */
export async function buildRpzRules(dns: DnsSettings, serial: number): Promise<string> {
  const rules = await query<{ domain: string; action: string }>('select domain, action from filter_rules')
  const allowed = rules.filter((r) => r.action === 'allow').map((r) => r.domain)
  const under = await listedUnder(allowed)
  return renderRpz({ zone: rulesZone(dns.rpzZone), serial, action: dns.rpzAction, sinkhole4: dns.sinkhole4, sinkhole6: dns.sinkhole6 }, new Set([...rules.filter((r) => r.action === 'block').map((r) => r.domain), ...under]), allowed)
}
export const scopeReservations = (scopeId: number) => query<any>('select mac::text as mac, host(ip) as ip, hostname from dhcp_reservations where scope_id = $1 order by ip', [scopeId])

/** La zone des listes, telle qu'un déploiement la manipule : jamais son contenu, seulement son fichier et son empreinte. */
export const listsFile = (path: string, z: { sum: string; head: string; lines: number; file?: string }): OutFile =>
  ({ path, content: z.head, mode: 0o644, kind: 'rpz', big: { sum: z.sum, lines: z.lines, ...(z.file ? { file: z.file } : {}) } })

/** « seen » : dernière modification de la zone au moment du rendu ; une modification arrivée depuis la laisse « à déployer ». */
export interface ZoneBump { id: number; serial: number; seen: string }
export interface Built { files: OutFile[]; bumps: ZoneBump[]; warnings: string[]; clean: () => Promise<void> }
/** « sums » : pour comparer ou montrer ; la zone des listes n'a que son empreinte et ses premières lignes. « files » : pour valider ou déployer ; elle est
 *  écrite dans un fichier de travail, à effacer ensuite par « clean ». */
export async function buildConfig(want: 'sums' | 'files' = 'sums'): Promise<Built> {
  let work: string | null = null
  const clean = async () => { if (work) await fs.rm(work, { force: true }).catch(() => undefined) }
  try { return { ...(await buildAll(want, (f) => { work = f })), clean } } catch (e) { await clean(); throw e }
}
async function buildAll(want: 'sums' | 'files', wrote: (file: string) => void): Promise<Omit<Built, 'clean'>> {
  // le domaine Kerberos vient de l'état publié par root, jamais d'un réglage de la console : le rendu ne peut pas diverger de ce que root acceptera
  // les adresses réservées aux contrôleurs de domaine hébergés (tous les nœuds) ne sont jamais écoutées par BIND (root refuse de démarrer un contrôleur sinon)
  const samba = await getSetting<SambaSettings | null>('samba', null)
  const listenExclude = reservedAddresses(samba)
  // B4 : la zone du domaine hébergé est renvoyée vers ses contrôleurs (tous ceux réservés : le premier et les membres)
  const hostedDomain = samba ? { realm: samba.realm, forwarders: hostedForwarders(samba) } : undefined
  const dns: DnsSettings = { ...(await loadDns()), kerberosRealm: (await readAdState())?.realm ?? '', listenExclude, hostedDomain }
  const warnings: string[] = []
  const views = await loadViews()
  const zones = await query<any>(`select z.id, z.name, z.type, z.masters, z.forwarders, z.allow_transfer, z.ddns_enabled, z.ddns_secure, z.disabled, z.soa_mname, z.soa_rname, z.soa_refresh, z.soa_retry, z.soa_expire,
    z.soa_minimum, z.default_ttl, z.serial::text as serial, z.dirty, z.updated_at::text as seen, v.name as view from dns_zones z left join dns_views v on v.id = z.view_id order by z.name, v.position`)
  // BIND n'admet pas de zone hors vue dès qu'une vue existe : l'API l'empêche, et le rendu le vérifie une seconde fois (base modifiée à la main, restauration…)
  if (views.length && zones.some((z) => !z.view)) fail(409, 'zones_without_view')
  if (!views.length && zones.some((z) => z.view)) fail(409, 'zones_without_view')
  if (views.length) for (const ip of uncoveredLocal(views)) warnings.push(`view_local_uncovered:${ip}`)
  const files: OutFile[] = []
  const bumps: ZoneBump[] = []
  for (const z of zones) {
    if (z.type !== 'primary' || z.disabled) continue
    const recs = await query<any>('select name, type, ttl, rdata, disabled from dns_records where zone_id = $1', [z.id])
    const serial = z.dirty ? nextSerial(Number(z.serial)) : Number(z.serial)
    if (z.dirty) bumps.push({ id: z.id, serial, seen: z.seen })
    if (!recs.some((r) => r.type === 'NS' && r.name === '@' && !r.disabled)) warnings.push(`zone_without_ns:${z.name}`)
    files.push(zoneFile({ ...z, serial } as ZoneRow, recs))
  }
  if (dns.rpzEnabled) {
    const serial = Math.floor(Date.now() / 1000), rulesContent = await buildRpzRules(dns, serial)
    const lists: ListsZone & { file?: string } = want === 'files' ? await writeListsZone(dns, serial) : await listsZone(dns)
    if (lists.file) wrote(lists.file)
    for (const v of views.length ? views.map((x) => x.name) : [undefined]) {
      files.push({ path: `zones/${rulesBase(v)}`, content: rulesContent, mode: 0o644, kind: 'rpz' }, listsFile(`zones/${rpzBase(v)}`, lists))
    }
  }
  const anyDdns = zones.some((z) => z.ddns_enabled && !z.disabled)
  files.push({ path: 'named.conf.options', content: renderNamedOptions(dns, anyDdns), mode: 0o644, kind: 'named' })
  files.push({ path: 'named.conf.zones', content: renderNamedZones(zones as ZoneRow[], dns, views), mode: 0o644, kind: 'named' })

  const ks: KeaSettings = await loadKea()
  const lease = { ...ks.lease }
  const enc = (ks.lease as any).passwordEnc
  if (lease.type === 'postgresql') lease.password = enc ? decryptSecret(enc) : cfg().keaDbPassword
  const scopes = await query<any>('select d.id, text(s.cidr) as cidr, d.enabled, d.lease_time, d.options from dhcp_scopes d join subnets s on s.id = d.subnet_id order by s.cidr')
  const kscopes: KeaScope[] = []
  for (const sc of scopes) {
    const pools = await query<any>('select host(start_ip) as start, host(end_ip) as "end" from dhcp_pools where scope_id = $1 order by start_ip', [sc.id])
    const res = await scopeReservations(sc.id)
    if (sc.enabled && !pools.length) warnings.push(`scope_without_pool:${sc.cidr}`)
    kscopes.push({ id: sc.id, cidr: sc.cidr, enabled: sc.enabled, leaseTime: sc.lease_time, options: sc.options, pools, reservations: res })
  }
  files.push({ path: 'kea-dhcp4.conf', content: renderKea({ ...ks, lease }, kscopes, keaClasses(await query<any>('select name, kind, match, action, option43, tftp_server, boot_file, enabled from dhcp_classes order by name')), samba ? { realm: samba.realm, nets: hostedNets(samba), controllers: reservedAddresses(samba) } : null), mode: 0o640, kind: 'kea' })
  return { files, bumps, warnings }
}

/** Génération de configuration : compteur monotone tenu par des déclencheurs en base (toute écriture qui change DNS/DHCP/filtrage l'incrémente). */
/** « checking » : la comparaison avec le dernier déploiement est en cours, « pending » est provisoire. */
export interface ConfigState { generation: number; deployed: number; pending: boolean; checking?: boolean; changed_at: string | null; deployed_at: string | null }
async function rawState(): Promise<ConfigState> {
  const r = await one<any>(`select (select generation::text from config_generation where id = 1) as g, (select changed_at from config_generation where id = 1) as at,
    coalesce((select max(generation) from deployments where ok and generation is not null), 0)::text as d,
    (select at from deployments where ok and generation is not null order by id desc limit 1) as dat`)
  const generation = Number(r?.g ?? 0), deployed = Number(r?.d ?? 0)
  return { generation, deployed, pending: generation > deployed, changed_at: r?.at ?? null, deployed_at: r?.dat ?? null }
}

// Le compteur de génération est incrémenté par des déclencheurs « par instruction » : il l'est aussi par une écriture qui ne change rien
// (insertion ignorée par « on conflict do nothing », mise à jour identique, tâche périodique…). La configuration n'est donc « à déployer »
// que si les fichiers rendus maintenant diffèrent de ceux du dernier déploiement ; le verdict est mémorisé par couple (génération, déploiement).
let verdict: { gen: number; dep: number; changed: boolean } | null = null
let epoch = 0   // avance à chaque application en direct : une comparaison commencée avant ne vaut plus rien
async function reallyChanged(gen: number, dep: number): Promise<boolean> {
  if (verdict && verdict.gen === gen && verdict.dep === dep) return verdict.changed
  const mine = epoch
  let changed = true
  try {
    const was = (await one<{ files: Record<string, string> | null }>('select files from deployments where ok and generation is not null order by id desc limit 1'))?.files ?? {}
    if (Object.keys(was).length) {
      const { files } = await buildConfig('sums')
      const now = fileSums(files, cfg().generatedDir, cfg().zonesRuntimeDir || undefined), differ = files.filter((f) => was[f.path] !== now[f.path])
      changed = files.length !== Object.keys(was).length || differ.length > 0
      // déployé par une version antérieure à la 0.28.1 : même zone, empreinte calculée autrement
      if (changed && files.length === Object.keys(was).length && differ.every((f) => f.big && isLegacySum(was[f.path]))) {
        const old = await listsLegacySum(await loadDns())
        changed = differ.some((f) => was[f.path] !== old)
      }
    }
  } catch (e: any) { changed = true; console.error('[config] comparaison avec le dernier déploiement impossible :', e?.message ?? e) }   // dans le doute : à déployer
  if (mine === epoch) verdict = { gen, dep, changed }
  return changed
}
let refreshing: Promise<unknown> | null = null
const refreshVerdict = (gen: number, dep: number): Promise<unknown> => {
  if (refreshing !== null) return refreshing
  const p = reallyChanged(gen, dep).catch(() => undefined).finally(() => { if (refreshing === p) refreshing = null })
  refreshing = p
  return p
}
/** Des fichiers viennent d'être appliqués en direct : le verdict mémorisé ne vaut plus. Il est recalculé tout de suite en arrière-plan. */
export function invalidateVerdict(): void {
  epoch++; refreshing = null
  if (verdict) verdict = { ...verdict, gen: -1 }
  void configStateFast().catch(() => undefined)
}
/** Variante pour les pages (interrogée souvent) : exacte dès que la comparaison est connue ou rapide, et jamais plus lente que « patience ». Au-delà
 *  (listes de blocage qui viennent de changer, premier affichage après une mise à jour), elle répond avec le dernier résultat connu et « checking ». */
export async function configStateFast(patience = 400): Promise<ConfigState> {
  const st = await rawState()
  if (!st.pending) return st
  const known = () => (verdict && verdict.gen === st.generation && verdict.dep === st.deployed ? verdict : null)
  if (!known()) {
    let timer: ReturnType<typeof setTimeout> | undefined
    await Promise.race([refreshVerdict(st.generation, st.deployed), new Promise((r) => { timer = setTimeout(r, patience) })])
    clearTimeout(timer)
  }
  const v = known()
  st.pending = v?.changed ?? verdict?.changed ?? true
  if (!v) st.checking = true
  return st
}
export async function configState(): Promise<ConfigState> {
  const st = await rawState()
  if (st.pending && !(await reallyChanged(st.generation, st.deployed))) st.pending = false
  return st
}

// Copie des configurations pour le(s) nœud(s) secondaire(s) : sans mot de passe, baux en fichier local (le bloc HA est ajouté par root sur chaque nœud).
// Les fichiers BIND servent à dériver la configuration du secondaire ; les zones, elles, sont transférées (AXFR/IXFR signé TSIG), jamais copiées ici.
export async function storeForFollowers(cl: { query: (t: string, p?: unknown[]) => Promise<unknown> }, files: OutFile[], generation: number): Promise<void> {
  const put = async (name: string, content: string) => {
    const sha = createHash('sha256').update(content).digest('hex')
    await cl.query(`insert into rendered_configs (name, content, generation, sha256) values ($1, $2, $3, $4)
      on conflict (name) do update set content = excluded.content, generation = excluded.generation, sha256 = excluded.sha256, deployed_at = now()`, [name, content, generation, sha])
  }
  const k = files.find((x) => x.kind === 'kea')
  if (k) {
    const d = JSON.parse(k.content)
    if (d?.Dhcp4) d.Dhcp4['lease-database'] = { type: 'memfile', persist: true, name: '/var/lib/kea/kea-leases4.csv', 'lfc-interval': 3600 }
    await put('kea-dhcp4.conf', JSON.stringify(d, null, 2) + '\n')
  }
  for (const f of files) if (f.kind === 'named' && (f.path === 'named.conf.options' || f.path === 'named.conf.zones')) await put(f.path, f.content)
}

// ---- Une seule écriture des fichiers déposés à la fois (déploiement complet ou application en direct) ----
let chain: Promise<unknown> = Promise.resolve()
export function withApplyLock<T>(fn: () => Promise<T>): Promise<T> {
  const p = chain.then(fn, fn)
  chain = p.catch(() => undefined)
  return p
}
let lastMarker = 0
export const lastDeployMarker = () => lastMarker
/** Le marqueur déclenche l'application privilégiée (unité systemd .path) : écrit en dernier. Toujours croissant : root le recopie dans son résultat,
 *  ce qui dit exactement QUELLE demande a été appliquée. */
export async function writeMarker(): Promise<number> {
  lastMarker = Math.max(Date.now(), lastMarker + 1)
  await fs.writeFile(join(cfg().generatedDir, '.deployed'), `${lastMarker}\n`)
  return lastMarker
}

/** Numéro de série publié ; « à déployer » n'est retiré que si le fichier publié contient tout et que la zone n'a pas bougé depuis sa lecture. */
export const markZonePublished = (cl: { query: (t: string, p?: unknown[]) => Promise<unknown> }, b: ZoneBump, complete: boolean) =>
  cl.query('update dns_zones set serial = $2, dirty = dirty and not ($3::boolean and updated_at::text = $4) where id = $1', [b.id, b.serial, complete, b.seen])

export interface ApplyOutcome { ok: boolean; deployed: boolean; results: CheckResult[]; warnings: string[]; files: string[]; generation: number }
export const applyConfig = (opts: { deploy: boolean; username: string | null }): Promise<ApplyOutcome> => (opts.deploy ? withApplyLock(() => runApply(opts)) : runApply(opts))
export const checksOk = (results: CheckResult[]): boolean => results.length > 0 && results.every((r) => r.ok === true || r.note === 'deferred')   // « différé » : ddibuntu-reload (root) tranche à l'application
async function runApply(opts: { deploy: boolean; username: string | null }): Promise<ApplyOutcome> {
  // lue AVANT le rendu : une modification survenue pendant le rendu laisse la configuration « en attente » (jamais l'inverse)
  const generation = (await rawState()).generation
  const built = await buildConfig('files')
  try { return await checkAndDeploy(opts, built, generation) } finally { await built.clean() }
}
async function checkAndDeploy(opts: { deploy: boolean; username: string | null }, { files, bumps, warnings }: Built, generation: number): Promise<ApplyOutcome> {
  const results = await validateFiles(files)
  // le serveur doit se résoudre lui-même : sans vue pour 127.0.0.1 / ::1, contrôles de santé et mises à jour locales échoueraient
  const unc = warnings.filter((w) => w.startsWith('view_local_uncovered:')).map((w) => w.split(':').slice(1).join(':'))
  if (unc.length) results.push({ name: 'vues DNS : couverture locale', ok: false, output: `aucune vue ne répond à ${unc.join(', ')} : ajoutez ces adresses (ou « localhost ») à la liste des clients d'une vue` })
  const ovl = await query<any>('select text(a.cidr) a, text(b.cidr) b from dhcp_scopes x join subnets a on a.id = x.subnet_id join dhcp_scopes y on y.id > x.id join subnets b on b.id = y.subnet_id where x.enabled and y.enabled and a.cidr && b.cidr limit 5')
  for (const o of ovl) results.push({ name: 'DHCP : réseaux qui se chevauchent', ok: false, output: `${o.a} et ${o.b} se chevauchent : Kea ne distingue pas les espaces IPAM, désactivez l'une des deux étendues` })
  const ok = checksOk(results)
  let deployed = false
  if (opts.deploy && ok) {
    const sums = await deployFiles(files, cfg().generatedDir, cfg().zonesRuntimeDir || undefined)
    await tx(async (cl) => {
      for (const b of bumps) await markZonePublished(cl, b, true)
      // point de restauration de l'état qui vient d'être déployé : « revenir à ce déploiement » est possible à tout moment
      const snap = await captureSnapshot('deploy', 'état déployé', opts.username, cl)
      await cl.query('insert into deployments (username, ok, files, results, snapshot_id, generation) values ($1,$2,$3::jsonb,$4::jsonb,$5,$6)', [opts.username, true, JSON.stringify(sums), JSON.stringify(results), snap, generation])
      await storeForFollowers(cl, files, generation)
    })
    await writeMarker()
    await resetPending()
    deployed = true
  } else if (opts.deploy) {
    await one('insert into deployments (username, ok, files, results) values ($1,$2,$3::jsonb,$4::jsonb) returning id', [opts.username, false, '{}', JSON.stringify(results)])
  }
  return { ok, deployed, results, warnings, files: files.map((f) => f.path), generation }
}

/** Fichier de zone tel qu'il serait déployé maintenant (numéro de série compris), pour l'aperçu d'une seule zone. */
export async function buildZoneFile(zoneId: number): Promise<{ file: OutFile; zone: string; dirty: boolean } | null> {
  const z = await one<any>(`select z.id, z.name, z.type, z.masters, z.forwarders, z.allow_transfer, z.ddns_enabled, z.ddns_secure, z.disabled, z.soa_mname, z.soa_rname, z.soa_refresh, z.soa_retry, z.soa_expire,
    z.soa_minimum, z.default_ttl, z.serial::text as serial, z.dirty, v.name as view from dns_zones z left join dns_views v on v.id = z.view_id where z.id = $1`, [zoneId])
  if (!z || z.type !== 'primary') return null
  const recs = await query<any>('select name, type, ttl, rdata, disabled from dns_records where zone_id = $1', [z.id])
  const serial = z.dirty ? nextSerial(Number(z.serial)) : Number(z.serial)
  return { file: zoneFile({ ...z, serial } as ZoneRow, recs), zone: z.name, dirty: !!z.dirty }
}
