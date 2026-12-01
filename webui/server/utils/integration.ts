// API d'intégration (0.25.0) : logique PURE (aucune base, aucune entrée-sortie), testée sans serveur.
// Un outil externe (orchestrateur de déploiement…) enregistre un hôte : nom + adresse IP + PTR + alias (CNAME), de façon atomique et idempotente.
import { createHash } from 'node:crypto'
import { z } from 'zod'
import { cidrContainsIp, isHostname, normIp, parseCidr, parseIp } from './net'
import { isAdCritical, conflictError, toRelativeName } from './dns'
import { aliasProblem, stripDot, zoneForName } from './aliases'
import type { AliasRec } from './aliases'

export const MAX_ALIASES = 32
/** Référence externe : identifiant stable choisi par l'outil appelant (p. ex. « déploiement + machine »). C'est l'identité d'idempotence. */
export const REF_RE = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/

const ttl = z.number().int().min(0).max(2147483647)
const subnetRef = z.union([z.number().int().positive(), z.string().trim().refine((v) => !!parseCidr(v), 'cidr')])
const zoneRef = z.union([z.number().int().positive(), z.string().trim().min(1).max(253)])

export const aliasInput = z.object({
  name: z.string().trim().toLowerCase().min(1).max(253),
  ttl: ttl.nullable().optional(),
}).strict()

/** Corps d'un enregistrement : l'hôte, la zone, l'adresse (connue, ou à attribuer dans un réseau) et ses alias. */
export const registrationSpec = z.object({
  hostname: z.string().trim().toLowerCase().refine(isHostname, 'hostname'),
  zone: zoneRef,
  subnet: subnetRef.optional(),
  ip: z.string().trim().refine((v) => !!normIp(v), 'ip').optional(),
  aliases: z.array(aliasInput).max(MAX_ALIASES).default([]),
  ttl: ttl.nullable().optional(),
  comment: z.string().max(200).nullable().optional(),
  confirm: z.boolean().default(false),
}).strict().refine((v) => v.ip !== undefined || v.subnet !== undefined, { message: 'ip_or_subnet', path: ['ip'] })
export type RegistrationSpec = z.infer<typeof registrationSpec>

export const aliasesBody = z.object({ aliases: z.array(aliasInput).min(1).max(MAX_ALIASES) }).strict()

/** Empreinte de la demande d'origine, hors « confirm » : rejouer la même demande rend le même résultat, une autre demande sous la même référence est refusée. */
export function specHash(s: RegistrationSpec): string {
  const norm = {
    hostname: s.hostname,
    zone: typeof s.zone === 'string' ? stripDot(s.zone) : s.zone,
    subnet: s.subnet === undefined ? null : typeof s.subnet === 'string' ? s.subnet.trim() : s.subnet,
    ip: s.ip ? normIp(s.ip) : null,
    aliases: s.aliases.map((a) => ({ name: stripDot(a.name), ttl: a.ttl ?? null })).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0)),
    ttl: s.ttl ?? null,
    comment: s.comment ?? null,
  }
  return createHash('sha256').update(JSON.stringify(norm)).digest('hex')
}

// ---- Adresse source d'un jeton ----
/** Adresse vue par Node (peut être une IPv4 « mappée » ::ffff:a.b.c.d) ramenée à sa forme normale. */
export function peerIp(raw: string | null | undefined): string | null {
  if (!raw) return null
  const m = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(raw.trim())
  return normIp(m ? m[1]! : raw)
}
/** Liste vide = aucune restriction. Sinon l'adresse source doit figurer dans l'un des réseaux. */
export function ipAllowed(raw: string | null | undefined, cidrs: readonly string[]): boolean {
  if (!cidrs.length) return true
  const ip = peerIp(raw); const p = ip ? parseIp(ip) : null
  if (!p) return false
  return cidrs.some((c) => { const n = parseCidr(c); return !!n && cidrContainsIp(n, p) })
}

// ---- Limitation de débit : fenêtre fixe, par jeton, en mémoire du nœud ----
export class RateLimiter {
  private w = new Map<number, { start: number; n: number }>()
  constructor(private max: number, private windowMs: number, private now: () => number = Date.now) {}
  /** 0 si la requête passe, sinon le nombre de secondes à attendre. */
  hit(key: number): number {
    const t = this.now()
    if (this.w.size > 1000) for (const [k, v] of this.w) if (t - v.start >= this.windowMs) this.w.delete(k)
    const cur = this.w.get(key)
    if (!cur || t - cur.start >= this.windowMs) { this.w.set(key, { start: t, n: 1 }); return 0 }
    if (cur.n >= this.max) return Math.max(1, Math.ceil((cur.start + this.windowMs - t) / 1000))
    cur.n++
    return 0
  }
}

// ---- Zones, réseaux, adresses ----
export interface ZoneRef { id: number; name: string; view: number | null }
/** Zone désignée par son identifiant ou son nom, parmi les zones permises. « ambiguous » : deux vues portent ce nom. */
export function resolveZone(input: number | string, zones: readonly ZoneRef[]): ZoneRef | 'ambiguous' | null {
  if (typeof input === 'number') return zones.find((z) => z.id === input) ?? null
  const n = stripDot(input)
  const hit = zones.filter((z) => z.name.toLowerCase() === n)
  return hit.length > 1 ? 'ambiguous' : hit[0] ?? null
}
export interface SubnetRef { id: number; cidr: string; kind: string }
/** Réseau le plus précis qui contient l'adresse, parmi les réseaux permis (jamais un conteneur). */
export function subnetFor(ip: string, subnets: readonly SubnetRef[]): SubnetRef | null {
  const p = parseIp(ip); if (!p) return null
  let best: { s: SubnetRef; prefix: number } | null = null
  for (const s of subnets) {
    if (s.kind === 'container') continue
    const c = parseCidr(s.cidr); if (!c || !cidrContainsIp(c, p)) continue
    if (!best || c.prefix > best.prefix) best = { s, prefix: c.prefix }
  }
  return best?.s ?? null
}

// ---- Nom de l'hôte et alias ----
export interface RecLite { id: number; name: string; type: string }
/** L'hôte peut-il porter ce nom dans sa zone ? `owned` : enregistrements déjà créés par cette même référence (rejeu).
 *  Un A/AAAA existant sous ce nom ne se « complète » jamais, même à la même adresse : il n'appartient pas à cette référence. */
export function hostNameProblem(existing: readonly RecLite[], rel: string, owned: ReadonlySet<number> = new Set()): 'name_taken' | 'cname_conflict' | null {
  const same = existing.filter((r) => !owned.has(r.id) && r.name.toLowerCase() === rel.toLowerCase())
  if (same.some((r) => r.type === 'CNAME')) return 'cname_conflict'
  if (same.some((r) => r.type === 'A' || r.type === 'AAAA')) return 'name_taken'
  return null
}

export interface AliasPlan { fqdn: string; zoneId: number; zone: string; name: string; ttl: number | null }
export interface AliasError { name: string; code: string }
export interface PlanAliasesIn {
  host: { fqdn: string; zone: ZoneRef }
  aliases: ReadonlyArray<z.infer<typeof aliasInput>>
  /** Zones où le jeton peut écrire. Un alias n'en sort jamais, et reste dans la vue DNS de l'hôte. */
  zones: readonly ZoneRef[]
  defaultTtl: number | null
  /** Enregistrements existants d'une zone (hors ceux de cette référence, déjà posés). */
  existing: (zoneId: number) => readonly RecLite[]
  cnames: readonly AliasRec[]
}
/** Valide les alias d'un hôte : chacun devient un CNAME vers le nom de l'hôte. Rend tout ce qui est refusé, avec un code stable. */
export function planAliases(i: PlanAliasesIn): { plan: AliasPlan[]; errors: AliasError[] } {
  const plan: AliasPlan[] = [], errors: AliasError[] = [], seen = new Set<string>()
  const err = (name: string, code: string) => { errors.push({ name, code }) }
  for (const a of i.aliases) {
    const n = stripDot(a.name)
    // nom court : relatif à la zone de l'hôte ; nom pointé : zone la plus précise parmi les zones permises, dans la même vue
    const zone = n.includes('.') ? zoneForName(n, i.host.zone.view, i.zones as ZoneRef[]) : i.host.zone
    if (!zone) { err(n, 'alias_zone_not_allowed'); continue }
    const fqdn = n.includes('.') ? n : `${n}.${zone.name.toLowerCase()}`
    const rel = toRelativeName(fqdn, zone.name)
    if (!rel) { err(n, 'name_invalid'); continue }
    if (rel === '@') { err(n, 'cname_apex'); continue }
    if (rel.includes('*')) { err(n, 'alias_wildcard'); continue }
    if (isAdCritical(rel, 'CNAME')) { err(n, 'protected_name'); continue }
    const full = `${rel}.${zone.name.toLowerCase()}`
    if (seen.has(full)) { err(n, 'alias_duplicate'); continue }
    seen.add(full)
    const pb = aliasProblem(full, i.host.fqdn, zone.view, i.cnames as AliasRec[])
    if (pb) { err(n, pb); continue }
    const ce = conflictError(i.existing(zone.id) as RecLite[], { name: rel, type: 'CNAME' })
    if (ce) { err(n, ce); continue }
    plan.push({ fqdn: full, zoneId: zone.id, zone: zone.name, name: rel, ttl: a.ttl ?? i.defaultTtl })
  }
  return { plan, errors }
}

// ---- État de publication DNS ----
export type DnsState = 'not_published' | 'pending_deploy' | 'published'
/** Un enregistrement n'est servi qu'une fois sa zone déployée : « confirmé » ne veut pas dire « résolu ». */
export const dnsState = (state: string, anyZoneDirty: boolean): DnsState => (state !== 'confirmed' ? 'not_published' : anyZoneDirty ? 'pending_deploy' : 'published')
