// API d'intégration (0.25.0) : un outil externe (orchestrateur de déploiement…) enregistre un hôte — nom, adresse IP, PTR et alias (CNAME) —
// de façon atomique et idempotente. Jeton d'intégration seulement (voir utils/api-tokens.ts) ; le routeur lui interdit toute autre route.
//
// Cycle d'une « référence externe » (clé d'idempotence choisie par l'appelant) :
//   PUT  /registrations/:ref          réserve l'adresse (attribuée dans un réseau, ou déjà connue) ; « confirm: true » confirme dans le même appel
//   POST /registrations/:ref/confirm  crée A/AAAA, PTR et CNAME (un seul commit), l'adresse passe « utilisée »
//   POST /registrations/:ref/aliases  ajoute des alias (jamais de retrait)
//   DELETE /registrations/:ref        libère une réservation NON confirmée ; une confirmation ne se défait pas par cette API
// Rien n'est « résolu » tant que la zone n'est pas déployée : la réponse porte dns.state (not_published → pending_deploy → published).
import { z } from 'zod'
import { setResponseHeader, setResponseStatus } from 'h3'
import type { PoolClient } from 'pg'
import { audit, fail, qint, qstr, route } from '../utils/router'
import type { Ctx } from '../utils/router'
import { getSetting, inRecovery, one, query, setSetting, tx } from '../utils/db'
import { gatewayList, syncDns } from './ipam'
import { hostnameMatches, namingOfSubnet } from '../utils/smartddi'
import { applyConfig } from '../utils/apply'
import { installedVersion } from '../utils/selfupdate'
import { loadCnames } from '../utils/alias-db'
import { fqdnOf, stripDot } from '../utils/aliases'
import { normalizeRdata } from '../utils/dns'
import { cidrContainsIp, cidrToString, nextFree, normIp, parseCidr, parseIp, ptrName } from '../utils/net'
import type { IntegrationScope } from '../utils/api-tokens'
import type { ApiTokenInfo } from '../utils/auth'
import {
  MAX_ALIASES, REF_RE, RateLimiter, aliasesBody, dnsState, hostNameProblem, planAliases, registrationSpec, resolveZone, specHash, subnetFor,
} from '../utils/integration'
import type { AliasPlan, RecLite, RegistrationSpec, SubnetRef, ZoneRef } from '../utils/integration'
import { openApiDocument } from '../utils/integration-openapi'

export const registered = true

const RATE_PER_MINUTE = Math.max(10, Number(process.env.DDI_INTEGRATION_RATE ?? 240) || 240)
const limiter = new RateLimiter(RATE_PER_MINUTE, 60_000)
const SETTINGS_KEY = 'integration'
const loadSettings = async () => ({ autoApply: false, ...(await getSetting<{ autoApply?: boolean }>(SETTINGS_KEY, {})) })

// Codes de problème → statut HTTP. Les conflits avec l'existant sont des 409 ; une demande mal formée, un 400 ; hors portée du jeton, un 403.
const STATUS: Record<string, number> = {
  zone_not_allowed: 403, subnet_not_allowed: 403, ip_not_in_scope: 403, alias_zone_not_allowed: 403, protected_name: 403,
  zone_ambiguous: 400, ip_not_in_subnet: 400, hostname_rule: 400, name_invalid: 400, alias_wildcard: 400, cname_apex: 400, alias_duplicate: 400, cname_self: 400,
  ipv4_only: 400, container_no_addresses: 400, subnet_unknown: 400,
}
const statusOf = (code: string) => STATUS[code] ?? 409
interface Problem { code: string; field?: string; name?: string; pattern?: string }
function failProblems(problems: Problem[]): never {
  const first = problems[0]!
  fail(statusOf(first.code), first.code, first.code, { problems: problems.slice(0, 20) })
}

/** Droit nommé + limitation de débit, pour toute route de l'API : seul un jeton d'intégration passe. */
function guard(c: Ctx, scope: IntegrationScope): ApiTokenInfo & { integration: string } {
  const t = c.user?.apiToken
  if (!t?.integration) fail(403, 'integration_token_required')
  if (!t.scopes.includes(scope)) fail(403, 'scope_denied', 'scope_denied', { scope })
  const wait = limiter.hit(t.id)
  if (wait) { setResponseHeader(c.event, 'Retry-After', wait); fail(429, 'rate_limited', 'rate_limited', { retryAfter: wait }) }
  return t as ApiTokenInfo & { integration: string }
}
function refOf(c: Ctx): string {
  const ref = c.params.ref ?? ''
  if (!REF_RE.test(ref)) fail(400, 'invalid_ref')
  return ref
}

// ---- Portée du jeton ----
async function allowedZones(t: ApiTokenInfo, run: Run = (sql, p) => query(sql, p)): Promise<ZoneRef[]> {
  if (!t.zoneIds.length) return []
  return (await run("select id, name, view_id from dns_zones where id = any($1::int[]) and type = 'primary' and not disabled order by name", [t.zoneIds])).map((z: any) => ({ id: z.id, name: z.name as string, view: (z.view_id ?? null) as number | null }))
}
interface SubnetRow extends SubnetRef { space_id: number; name: string | null }
async function allowedSubnets(t: ApiTokenInfo, run: Run = (sql, p) => query(sql, p)): Promise<SubnetRow[]> {
  if (!t.spaceIds.length) return []
  return await run('select id, text(cidr) as cidr, kind, space_id, name from subnets where space_id = any($1::int[]) order by cidr', [t.spaceIds])
}
type Run = (sql: string, params?: unknown[]) => Promise<any[]>
const runOf = (cl: PoolClient): Run => async (sql, params) => (await cl.query(sql, params)).rows

// ---- Analyse d'une demande (lecture seule) : sert à l'aperçu et, sous verrou, à l'écriture ----
interface Analysis {
  problems: Problem[]
  zone?: ZoneRef; subnet?: SubnetRow; ip?: string; allocated: boolean
  fqdn?: string; rel?: string
  aliases: AliasPlan[]
  ptr?: 'will_create' | 'no_reverse_zone' | 'conflict'
}
async function allocateIp(run: Run, sid: number): Promise<{ ip?: string; problem?: string }> {
  // même règle que POST /ipam/subnets/:id/next : ni adresse prise, ni passerelle connue, ni plage DHCP
  const s = (await run('select text(cidr) as cidr, kind from subnets where id = $1', [sid]))[0]
  if (!s) return { problem: 'subnet_unknown' }
  if (s.kind === 'container') return { problem: 'container_no_addresses' }
  const cidr = parseCidr(s.cidr)!
  if (cidr.v !== 4) return { problem: 'ipv4_only' }
  const taken = new Set<bigint>((await run('select host(ip) as ip from addresses where subnet_id = $1', [sid])).map((r) => parseIp(r.ip)!.n))
  for (const g of await gatewayList(sid, async (sql, params) => await run(sql, params as unknown[]))) taken.add(parseIp(g.ip)!.n)
  const pools = await run('select host(p.start_ip) s, host(p.end_ip) e from dhcp_pools p join dhcp_scopes d on d.id = p.scope_id where d.subnet_id = $1', [sid])
  const ip = nextFree(cidr, taken, pools.map((p) => [parseIp(p.s)!.n, parseIp(p.e)!.n] as [bigint, bigint]))
  return ip ? { ip } : { problem: 'subnet_full' }
}

async function ptrState(run: Run, ip: string, fqdn: string): Promise<'will_create' | 'no_reverse_zone' | 'conflict'> {
  const owner = ptrName(parseIp(ip)!)
  const have = await run("select r.rdata from dns_records r join dns_zones z on z.id = r.zone_id where r.type = 'PTR' and z.type = 'primary' and (r.name || '.' || z.name = $1 or (r.name = '@' and z.name = $1))", [owner])
  if (have.some((r) => stripDot(String(r.rdata)) !== fqdn)) return 'conflict'
  const rz = await run("select 1 from dns_zones where type = 'primary' and not disabled and $1 like '%.' || lower(name) limit 1", [owner])
  return rz.length ? 'will_create' : 'no_reverse_zone'
}

async function planAliasesFor(run: Run, host: { fqdn: string; zone: ZoneRef }, aliases: Array<{ name: string; ttl?: number | null }>, zones: ZoneRef[], ttl: number | null, owned: ReadonlySet<number>) {
  // 1er passage : noms structurellement valides ; 2e : conflits avec ce qui existe déjà sous ces noms (une requête, pas toute la zone)
  const first = planAliases({ host, aliases, zones, defaultTtl: ttl, existing: () => [], cnames: [] })
  const names = [...new Set(first.plan.map((p) => p.name.toLowerCase()))], zids = [...new Set(first.plan.map((p) => p.zoneId))]
  const by = new Map<number, RecLite[]>()
  if (names.length) for (const r of await run('select id, zone_id, name, type from dns_records where zone_id = any($1::int[]) and lower(name) = any($2::text[])', [zids, names])) {
    if (owned.has(r.id)) continue
    by.set(r.zone_id, [...(by.get(r.zone_id) ?? []), { id: r.id, name: r.name, type: r.type }])
  }
  return planAliases({ host, aliases, zones, defaultTtl: ttl, existing: (z) => by.get(z) ?? [], cnames: await loadCnames() })
}

async function analyze(run: Run, t: ApiTokenInfo, spec: RegistrationSpec, o: { ownRecordIds?: ReadonlySet<number>; keepIp?: string } = {}): Promise<Analysis> {
  const out: Analysis = { problems: [], allocated: false, aliases: [] }
  const zones = await allowedZones(t, run)
  const z = resolveZone(spec.zone, zones)
  if (z === 'ambiguous') { out.problems.push({ code: 'zone_ambiguous', field: 'zone' }); return out }
  if (!z) { out.problems.push({ code: 'zone_not_allowed', field: 'zone' }); return out }
  out.zone = z
  const picked = pickSubnet(await allowedSubnets(t, run), spec)
  if (picked.problem) { out.problems.push(picked.problem); return out }
  const sub = picked.sub!
  if (spec.ip) {
    const ip = normIp(spec.ip)!
    out.ip = ip
    if (o.keepIp !== ip) {
      const taken = (await run('select 1 from addresses where subnet_id = $1 and ip = $2::inet', [sub.id, ip])).length > 0
      if (taken) out.problems.push({ code: 'ip_in_use', field: 'ip' })
    }
  } else {
    const a = await allocateIp(run, sub.id)
    if (a.problem) out.problems.push({ code: a.problem, field: 'subnet' }); else { out.ip = a.ip; out.allocated = true }
  }
  out.subnet = sub
  // règle de nommage du réseau (motif du VLAN, sinon du gabarit)
  const naming = await namingOfSubnet({ query: async (sql: string, p?: unknown[]) => ({ rows: await run(sql, p) }) } as any, sub.id)
  if (naming?.pattern && !hostnameMatches(naming.pattern, spec.hostname)) out.problems.push({ code: 'hostname_rule', field: 'hostname', pattern: naming.pattern })
  out.rel = spec.hostname
  out.fqdn = fqdnOf(spec.hostname, z.name)
  const same = await run('select id, name, type from dns_records where zone_id = $1 and lower(name) = lower($2)', [z.id, spec.hostname])
  const hp = hostNameProblem(same, spec.hostname, o.ownRecordIds ?? new Set())
  if (hp) out.problems.push({ code: hp, field: 'hostname' })
  if (out.ip) {
    out.ptr = await ptrState(run, out.ip, out.fqdn)
    if (out.ptr === 'conflict') out.problems.push({ code: 'ptr_taken', field: 'ip' })
  }
  const al = await planAliasesFor(run, { fqdn: out.fqdn, zone: z }, spec.aliases, zones, spec.ttl ?? null, o.ownRecordIds ?? new Set())
  out.aliases = al.plan
  for (const e of al.errors) out.problems.push({ code: e.code, field: 'aliases', name: e.name })
  return out
}
const cidrKey = (v: string): string => { const c = parseCidr(v); return c ? cidrToString(c) : v }
/** Réseau visé : désigné (identifiant ou CIDR), sinon celui qui contient l'adresse. Toujours parmi les réseaux permis au jeton. */
function pickSubnet(subnets: SubnetRow[], spec: RegistrationSpec): { sub?: SubnetRow; problem?: Problem } {
  if (spec.subnet !== undefined) {
    const sub = typeof spec.subnet === 'number' ? subnets.find((s) => s.id === spec.subnet) : subnets.find((s) => s.cidr === cidrKey(spec.subnet as string))
    if (!sub) return { problem: { code: 'subnet_not_allowed', field: 'subnet' } }
    if (spec.ip) {
      const c = parseCidr(sub.cidr)!, p = parseIp(spec.ip)!
      if (c.v !== p.v || !cidrContainsIp(c, p)) return { problem: { code: 'ip_not_in_subnet', field: 'ip' } }
    }
    return { sub }
  }
  const hit = subnetFor(normIp(spec.ip!)!, subnets)
  const sub = hit ? subnets.find((s) => s.id === hit.id) : undefined
  return sub ? { sub } : { problem: { code: 'ip_not_in_scope', field: 'ip' } }
}

// ---- Vue d'une réservation ----
async function viewOf(reg: any, extra: Record<string, unknown> = {}) {
  const z = reg.zone_id ? await one<any>('select id, name, dirty from dns_zones where id = $1', [reg.zone_id]) : null
  const sub = reg.subnet_id ? await one<any>('select text(cidr) as cidr from subnets where id = $1', [reg.subnet_id]) : null
  const recs = reg.record_ids?.length ? await query<any>('select r.id, r.type, r.name, r.rdata, r.ttl, z.id as zone_id, z.name as zone, z.dirty from dns_records r join dns_zones z on z.id = r.zone_id where r.id = any($1::int[])', [reg.record_ids]) : []
  const rank = (t: string) => (t === 'A' || t === 'AAAA' ? 0 : t === 'PTR' ? 1 : 2)
  recs.sort((a, b) => rank(a.type) - rank(b.type) || String(a.name).localeCompare(String(b.name)))
  const made = new Set(recs.filter((r) => r.type === 'CNAME').map((r) => fqdnOf(r.name, r.zone)))
  return {
    ref: reg.external_ref, state: reg.state,
    host: { fqdn: z ? fqdnOf(reg.hostname, z.name) : reg.hostname, ip: reg.ip_s ?? String(reg.ip), zone: z?.name ?? null, zoneId: reg.zone_id, subnet: sub?.cidr ?? null, subnetId: reg.subnet_id, addressId: reg.address_id },
    records: recs.map((r) => ({ id: r.id, type: r.type, fqdn: r.type === 'PTR' ? ptrOwner(r) : fqdnOf(r.name, r.zone), value: stripDot(String(r.rdata)), ttl: r.ttl ?? null, zone: r.zone })),
    aliases: (reg.aliases as AliasPlan[]).map((a) => ({ fqdn: a.fqdn, ttl: a.ttl ?? null, state: made.has(a.fqdn) ? 'created' : 'planned' })),
    ptr: reg.state === 'confirmed' ? (recs.some((r) => r.type === 'PTR') ? 'created' : 'no_reverse_zone') : null,
    dns: { state: dnsState(reg.state, recs.some((r) => r.dirty)), zones: [...new Set(recs.map((r) => r.zone as string))].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0)) },
    createdAt: reg.created_at, confirmedAt: reg.confirmed_at ?? null, releasedAt: reg.released_at ?? null,
    ...extra,
  }
}
const ptrOwner = (r: any): string => (r.name === '@' ? String(r.zone).toLowerCase() : `${r.name}.${r.zone}`.toLowerCase())

const REG_SQL = 'select r.*, host(r.ip) as ip_s from integration_registrations r where r.integration = $1 and r.external_ref = $2'
const aliasEntry = (a: AliasPlan) => ({ fqdn: a.fqdn, zoneId: a.zoneId, zone: a.zone, name: a.name, ttl: a.ttl })

// ---- Écriture : réservation ----
async function reserveIn(cl: PoolClient, t: ApiTokenInfo & { integration: string }, ref: string, hash: string, spec: RegistrationSpec) {
  const run = runOf(cl)
  // l'attribution se fait sous le verrou du réseau : deux demandes simultanées ne reçoivent jamais la même adresse
  const first = pickSubnet(await allowedSubnets(t, run), spec)
  if (first.sub) await cl.query('select 1 from subnets where id = $1 for update', [first.sub.id])
  const a = await analyze(run, t, spec)
  if (a.problems.length) failProblems(a.problems)
  const addr = (await cl.query("insert into addresses (subnet_id, ip, status, hostname, description, owner, source, external_id) values ($1,$2::inet,'reserved',$3,$4,$5,'integration',$6) returning id",
    [a.subnet!.id, a.ip, spec.hostname, spec.comment ?? null, `integration:${t.integration}`, ref])).rows[0].id as number
  const reg = (await cl.query(`insert into integration_registrations (integration, external_ref, request_hash, state, subnet_id, address_id, ip, hostname, zone_id, ttl, comment, aliases, token_id)
    values ($1,$2,$3,'reserved',$4,$5,$6::inet,$7,$8,$9,$10,$11::jsonb,$12) returning *, host(ip) as ip_s`,
    [t.integration, ref, hash, a.subnet!.id, addr, a.ip, spec.hostname, a.zone!.id, spec.ttl ?? null, spec.comment ?? null, JSON.stringify(a.aliases.map(aliasEntry)), t.id])).rows[0]
  return reg
}

// ---- Écriture : confirmation (A/AAAA, PTR, CNAME : tout ou rien) ----
async function confirmIn(cl: PoolClient, t: ApiTokenInfo & { integration: string }, regIn: any) {
  // une confirmation à la fois : elles touchent plusieurs zones, et deux ordres de verrouillage différents s'étreindraient (interblocage)
  await cl.query("select pg_advisory_xact_lock(hashtextextended('integration:confirm', 64))")
  const run = runOf(cl)
  const reg = (await cl.query('select r.*, host(r.ip) as ip_s from integration_registrations r where r.id = $1 for update', [regIn.id])).rows[0]
  if (reg.state === 'confirmed') return reg
  if (reg.state !== 'reserved') fail(409, 'invalid_state', 'invalid_state', { state: reg.state })
  const zones = await allowedZones(t, run)
  const zone = zones.find((z) => z.id === reg.zone_id)
  if (!zone) failProblems([{ code: 'zone_not_allowed', field: 'zone' }])
  const fqdn = fqdnOf(reg.hostname, zone!.name)
  const same = await run('select id, name, type from dns_records where zone_id = $1 and lower(name) = lower($2)', [zone!.id, reg.hostname])
  const problems: Problem[] = []
  const hp = hostNameProblem(same, reg.hostname); if (hp) problems.push({ code: hp, field: 'hostname' })
  if ((await ptrState(run, reg.ip_s, fqdn)) === 'conflict') problems.push({ code: 'ptr_taken', field: 'ip' })
  const al = await planAliasesFor(run, { fqdn, zone: zone! }, (reg.aliases as AliasPlan[]).map((a) => ({ name: a.fqdn, ttl: a.ttl })), zones, reg.ttl ?? null, new Set())
  for (const e of al.errors) problems.push({ code: e.code, field: 'aliases', name: e.name })
  if (problems.length) failProblems(problems)
  const ids: number[] = []
  const rtype = parseIp(reg.ip_s)!.v === 4 ? 'A' : 'AAAA'
  await syncDns(cl, reg.ip_s, reg.hostname, zone!.id)   // A/AAAA + PTR (zone inverse, y compris classless) ; marque les zones à déployer
  const host = (await cl.query('update dns_records set ttl = $5, comment = $6 where zone_id = $1 and lower(name) = lower($2) and type = $3 and rdata = $4 returning id', [zone!.id, reg.hostname, rtype, reg.ip_s, reg.ttl ?? null, note(t, reg)])).rows
  ids.push(...host.map((r) => r.id as number))
  // PTR de CETTE adresse : même cible, et premier nom du propriétaire inverse (dernier octet, ou quartet en IPv6)
  ids.push(...(await cl.query("select r.id from dns_records r join dns_zones z on z.id = r.zone_id where r.type = 'PTR' and z.type = 'primary' and lower(r.rdata) = lower($1) and split_part(r.name, '.', 1) = $2",
    [`${fqdn}.`, ptrName(parseIp(reg.ip_s)!).split('.')[0]])).rows.map((r) => r.id as number))
  ids.push(...await insertCnames(cl, t, reg, fqdn, al.plan))
  await cl.query("update addresses set status = 'used', updated_at = now() where id = $1 and status = 'reserved'", [reg.address_id])
  const done = (await cl.query("update integration_registrations set state = 'confirmed', record_ids = $2::int[], confirmed_at = now(), updated_at = now() where id = $1 returning *, host(ip) as ip_s", [reg.id, [...new Set(ids)]])).rows[0]
  return done
}
const note = (t: { integration: string }, reg: { external_ref: string }) => `Ipnoria · intégration ${t.integration} · ${reg.external_ref}`.slice(0, 250)
async function insertCnames(cl: PoolClient, t: { integration: string }, reg: any, hostFqdn: string, plan: AliasPlan[]): Promise<number[]> {
  const rd = normalizeRdata('CNAME', `${hostFqdn}.`)
  if (!rd.ok) fail(400, 'name_invalid')
  const out: number[] = []
  for (const p of plan) {
    out.push((await cl.query("insert into dns_records (zone_id, name, type, ttl, rdata, comment) values ($1,$2,'CNAME',$3,$4,$5) returning id", [p.zoneId, p.name, p.ttl, rd.value, note(t, reg)])).rows[0].id as number)
  }
  if (plan.length) await cl.query('update dns_zones set dirty = true, updated_at = now() where id = any($1::int[])', [[...new Set(plan.map((p) => p.zoneId))]])
  return out
}

/** Déploiement automatique (réglage d'un administrateur) : le résultat n'invalide jamais l'enregistrement, il se lit dans « apply » et « dns.state ». */
async function maybeApply(c: Ctx, t: { integration: string }, reg: any): Promise<{ attempted: boolean; deployed?: boolean; error?: string }> {
  if (reg.state !== 'confirmed' || !(await loadSettings()).autoApply) return { attempted: false }
  try {
    const r = await applyConfig({ deploy: true, username: c.user!.username })
    await audit(c, 'config_deploy', 'config', undefined, { ok: r.ok, deployed: r.deployed, integration: t.integration })
    return { attempted: true, deployed: r.deployed }
  } catch (e: any) { return { attempted: true, deployed: false, error: String(e?.data?.code ?? e?.statusMessage ?? 'apply_failed').slice(0, 60) } }
}
async function respond(c: Ctx, t: { integration: string }, regId: number, extra: Record<string, unknown>) {
  let reg = (await one<any>('select r.*, host(r.ip) as ip_s from integration_registrations r where r.id = $1', [regId]))!
  const apply = await maybeApply(c, t, reg)
  if (apply.attempted) reg = (await one<any>('select r.*, host(r.ip) as ip_s from integration_registrations r where r.id = $1', [regId]))!
  return await viewOf(reg, { ...extra, ...(apply.attempted ? { apply } : {}) })
}

const retry = async <T>(fn: () => Promise<T>): Promise<T> => {
  // deux demandes simultanées sous une même référence : la perdante (violation d'unicité) rejoue et lit alors la gagnante
  try { return await fn() } catch (e: any) { if (e?.code === '23505') return await fn(); throw e }
}

// ---- Routes ----
route('GET', '/integration/v1/capabilities', 'viewer', async (c) => {
  const t = guard(c, 'registrations:read')
  const tok = await one<any>('select expires_at from api_tokens where id = $1', [t.id])
  const zones = await allowedZones(t), subnets = await allowedSubnets(t)
  return {
    api: 'ipnoria-integration', apiVersion: 1, product: 'ipnoria', productVersion: installedVersion() || '0',
    integration: t.integration,
    token: { name: t.name, scopes: t.scopes, expiresAt: tok?.expires_at ?? null, allowedCidrs: t.allowedCidrs },
    scope: { zones: zones.map((z) => ({ id: z.id, name: z.name })), subnets: (subnets as SubnetRow[]).filter((s) => s.kind !== 'container').map((s) => ({ id: s.id, cidr: s.cidr, name: s.name, spaceId: s.space_id })) },
    features: { allocate: true, declare: true, preview: true, confirmInOneCall: true, aliases: 'additive', release: 'reserved-only', deleteRecords: false, autoApply: (await loadSettings()).autoApply },
    limits: { maxAliases: MAX_ALIASES, requestsPerMinute: RATE_PER_MINUTE, refPattern: REF_RE.source },
    cluster: { writable: !(await inRecovery()) },
  }
})

route('GET', '/integration/v1/zones', 'viewer', async (c) => {
  const t = guard(c, 'registrations:read')
  const ids = (await allowedZones(t)).map((z) => z.id)
  return { items: ids.length ? await query('select z.id, z.name, v.name as view, z.dirty as pending_deploy from dns_zones z left join dns_views v on v.id = z.view_id where z.id = any($1::int[]) order by z.name', [ids]) : [] }
})
route('GET', '/integration/v1/subnets', 'viewer', async (c) => {
  const t = guard(c, 'registrations:read')
  const ids = (await allowedSubnets(t)).filter((s) => s.kind !== 'container').map((s) => s.id)
  return { items: ids.length ? await query('select s.id, text(s.cidr) as cidr, s.name, s.space_id, sp.name as space, s.site, (select count(*)::int from addresses a where a.subnet_id = s.id) as used from subnets s join ipam_spaces sp on sp.id = s.space_id where s.id = any($1::int[]) order by s.cidr', [ids]) : [] }
})

const previewBody = z.looseObject({ ref: z.string().regex(REF_RE).optional() })
route('POST', '/integration/v1/preview', 'viewer', async (c) => {
  const t = guard(c, 'registrations:read')
  const raw = await c.body(previewBody)
  const { ref, ...rest } = raw as Record<string, unknown>
  const spec = registrationSpec.safeParse(rest)
  if (!spec.success) fail(400, 'validation', 'validation', { issues: spec.error.issues.slice(0, 10).map((i) => ({ path: i.path.join('.'), message: i.message })) })
  // aperçu : aucune écriture, aucun verrou ; l'adresse proposée peut changer d'ici l'écriture
  const existing = ref ? await one<any>(REG_SQL, [t.integration, ref]) : null
  const a = await analyze((sql, p) => query(sql, p), t, spec.data, { ownRecordIds: new Set(existing?.record_ids ?? []), keepIp: existing?.ip_s })
  const replay = existing ? { state: existing.state, sameRequest: existing.request_hash === specHash(spec.data) } : null
  return {
    ok: a.problems.length === 0 && (!replay || replay.sameRequest),
    problems: a.problems,
    plan: a.zone && a.ip ? {
      fqdn: a.fqdn, ip: a.ip, ipSource: a.allocated ? 'allocated' : 'given', subnet: a.subnet?.cidr, zone: a.zone.name, ptr: a.ptr,
      aliases: a.aliases.map((x) => ({ fqdn: x.fqdn, ttl: x.ttl })),
    } : null,
    replay, written: false,
  }
})

route('PUT', '/integration/v1/registrations/:ref', 'operator', async (c) => {
  const t = guard(c, 'registrations:write')
  const ref = refOf(c)
  const spec = await c.body(registrationSpec)
  const hash = specHash(spec)
  const r = await retry(() => tx(async (cl) => {
    // même référence en même temps : les demandes passent l'une après l'autre, la seconde lit alors la première (rejeu) au lieu d'entrer en conflit avec elle
    await cl.query('select pg_advisory_xact_lock(hashtextextended($1, 64))', [`integration:${t.integration}:${ref}`])
    const cur = (await cl.query(`${REG_SQL} for update`, [t.integration, ref])).rows[0]
    if (cur) {
      if (cur.request_hash !== hash) fail(409, 'ref_conflict')
      if (cur.state === 'released') fail(409, 'ref_released')
      return { reg: spec.confirm && cur.state === 'reserved' ? await confirmIn(cl, t, cur) : cur, created: false, confirmed: spec.confirm && cur.state === 'reserved' }
    }
    let reg = await reserveIn(cl, t, ref, hash, spec)
    if (spec.confirm) reg = await confirmIn(cl, t, reg)
    return { reg, created: true, confirmed: spec.confirm }
  }))
  if (r.created) await audit(c, 'integration.reserve', 'registration', r.reg.id, { integration: t.integration, ref, ip: r.reg.ip_s, host: spec.hostname, aliases: (r.reg.aliases as unknown[]).length })
  if (r.confirmed) await audit(c, 'integration.confirm', 'registration', r.reg.id, { integration: t.integration, ref, records: r.reg.record_ids.length })
  setResponseStatus(c.event, r.created ? 201 : 200)
  return await respond(c, t, r.reg.id, { replayed: !r.created })
})

route('POST', '/integration/v1/registrations/:ref/confirm', 'operator', async (c) => {
  const t = guard(c, 'registrations:write')
  const ref = refOf(c)
  const r = await tx(async (cl) => {
    const cur = (await cl.query(`${REG_SQL} for update`, [t.integration, ref])).rows[0]
    if (!cur) fail(404, 'not_found')
    if (cur.state === 'confirmed') return { reg: cur, changed: false }
    if (cur.state === 'released') fail(409, 'ref_released')
    return { reg: await confirmIn(cl, t, cur), changed: true }
  })
  if (r.changed) await audit(c, 'integration.confirm', 'registration', r.reg.id, { integration: t.integration, ref, records: r.reg.record_ids.length })
  return await respond(c, t, r.reg.id, { replayed: !r.changed })
})

route('POST', '/integration/v1/registrations/:ref/aliases', 'operator', async (c) => {
  const t = guard(c, 'registrations:write')
  const ref = refOf(c)
  const b = await c.body(aliasesBody)
  const r = await tx(async (cl) => {
    const run = runOf(cl)
    const reg = (await cl.query(`${REG_SQL} for update`, [t.integration, ref])).rows[0]
    if (!reg) fail(404, 'not_found')
    if (reg.state === 'released') fail(409, 'ref_released')
    const zones = await allowedZones(t, run)
    const zone = zones.find((z) => z.id === reg.zone_id)
    if (!zone) failProblems([{ code: 'zone_not_allowed', field: 'zone' }])
    const fqdn = fqdnOf(reg.hostname, zone!.name)
    const have = new Set((reg.aliases as AliasPlan[]).map((a) => a.fqdn))
    // un alias déjà connu de cette référence est un rejeu : ni erreur ni doublon ; les autres sont validés contre l'existant
    const fresh = b.aliases.filter((a) => { try { return !have.has(stripDot(a.name).includes('.') ? stripDot(a.name) : `${stripDot(a.name)}.${zone!.name.toLowerCase()}`) } catch { return true } })
    if (!fresh.length) return { reg, added: 0 }
    if (have.size + fresh.length > MAX_ALIASES) fail(400, 'too_many_aliases', 'too_many_aliases', { max: MAX_ALIASES })
    const al = await planAliasesFor(run, { fqdn, zone: zone! }, fresh, zones, reg.ttl ?? null, new Set())
    if (al.errors.length) failProblems(al.errors.map((e) => ({ code: e.code, field: 'aliases', name: e.name })))
    if (reg.state === 'confirmed') await cl.query("select pg_advisory_xact_lock(hashtextextended('integration:confirm', 64))")
    const ids = reg.state === 'confirmed' ? await insertCnames(cl, t, reg, fqdn, al.plan) : []
    const upd = (await cl.query('update integration_registrations set aliases = $2::jsonb, record_ids = $3::int[], updated_at = now() where id = $1 returning *, host(ip) as ip_s',
      [reg.id, JSON.stringify([...(reg.aliases as AliasPlan[]), ...al.plan.map(aliasEntry)]), [...(reg.record_ids as number[]), ...ids]])).rows[0]
    return { reg: upd, added: al.plan.length }
  })
  if (r.added) await audit(c, 'integration.aliases', 'registration', r.reg.id, { integration: t.integration, ref, added: r.added })
  return await respond(c, t, r.reg.id, { replayed: r.added === 0, added: r.added })
})

route('GET', '/integration/v1/registrations/:ref', 'viewer', async (c) => {
  const t = guard(c, 'registrations:read')
  const reg = await one<any>(REG_SQL, [t.integration, refOf(c)])
  if (!reg) fail(404, 'not_found')
  return await viewOf(reg)
})

route('GET', '/integration/v1/registrations', 'viewer', async (c) => {
  const t = guard(c, 'registrations:read')
  const st = qstr(c, 'state', 10), limit = qint(c, 'limit', 100, 1, 500), offset = qint(c, 'offset', 0)
  if (st && !['reserved', 'confirmed', 'released'].includes(st)) fail(400, 'invalid_query')
  const items = await query(`select r.external_ref as ref, r.state, host(r.ip) as ip, r.hostname, z.name as zone, r.created_at, r.confirmed_at, r.released_at
    from integration_registrations r left join dns_zones z on z.id = r.zone_id where r.integration = $1 and ($2::text is null or r.state = $2) order by r.id desc limit $3 offset $4`, [t.integration, st ?? null, limit, offset])
  return { items }
})

route('DELETE', '/integration/v1/registrations/:ref', 'operator', async (c) => {
  const t = guard(c, 'registrations:release')
  const ref = refOf(c)
  const r = await tx(async (cl) => {
    const reg = (await cl.query(`${REG_SQL} for update`, [t.integration, ref])).rows[0]
    if (!reg) fail(404, 'not_found')
    if (reg.state === 'released') return { reg, changed: false }
    // une confirmation ne se défait pas par cette API : les enregistrements DNS sont peut-être déjà servis ; un humain les retire dans la console
    if (reg.state === 'confirmed') fail(409, 'registration_confirmed')
    await cl.query("delete from addresses where id = $1 and status = 'reserved' and owner = $2", [reg.address_id, `integration:${t.integration}`])
    return { reg: (await cl.query("update integration_registrations set state = 'released', address_id = null, released_at = now(), updated_at = now() where id = $1 returning *, host(ip) as ip_s", [reg.id])).rows[0], changed: true }
  })
  if (r.changed) await audit(c, 'integration.release', 'registration', r.reg.id, { integration: t.integration, ref, ip: r.reg.ip_s })
  return await viewOf(r.reg, { replayed: !r.changed })
})

route('GET', '/integration/v1/openapi.json', 'viewer', async (c) => {
  if (c.user?.apiToken && !c.user.apiToken.integration) fail(403, 'integration_token_required')
  return openApiDocument(installedVersion() || '0')
})

// ---- Réglage (administrateur, session) ----
route('GET', '/integration/settings', 'admin', async () => await loadSettings())
route('PUT', '/integration/settings', 'admin', async (c) => {
  const b = await c.body(z.object({ autoApply: z.boolean() }).strict())
  await setSetting(SETTINGS_KEY, { autoApply: b.autoApply })
  await audit(c, 'integration.settings', 'settings', SETTINGS_KEY, { autoApply: b.autoApply })
  return { autoApply: b.autoApply }
})
