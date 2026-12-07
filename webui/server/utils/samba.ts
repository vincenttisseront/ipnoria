// Contrôleur de domaine Samba AD hébergé (B2.0) : un contrôleur sur CE nœud, domaine neuf. La console ne démarre rien et n'écrit aucune
// configuration système : elle dépose samba-in/ (provision.json, admin.pw, nets.json, confirm.json) puis .samba-request, que root
// (ddibuntu-samba + samba-helper.py) revalide en totalité. Le mot de passe de l'administrateur du domaine n'est ni stocké ni journalisé :
// généré ici quand l'administrateur n'en saisit pas, il est rendu UNE fois et écrit dans un fichier 0600 que root efface après usage.
import { randomInt } from 'node:crypto'
import { promises as fs } from 'node:fs'
import { hostname } from 'node:os'
import { join } from 'node:path'
import { z } from 'zod'
import { cfg } from './config'

// ---- Validation : mêmes règles que samba-helper.py (root la refait de toute façon) ----
const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
const NETBIOS = /^[A-Z][A-Z0-9-]{0,14}$/
const DCNAME = /^[a-z][a-z0-9-]{0,14}$/
export const RESERVED_NETBIOS = new Set(['ANONYMOUS', 'AUTHENTICATED', 'BATCH', 'BUILTIN', 'DIALUP', 'DOMAIN', 'ENTERPRISE', 'INTERACTIVE', 'INTERNET', 'LOCAL',
  'LOCALHOST', 'NETWORK', 'NULL', 'PROXY', 'RESTRICTED', 'SELF', 'SERVER', 'SERVICE', 'SYSTEM', 'USERS', 'WORLD', 'WORKGROUP'])
export const LEVELS = ['2016'] as const

export function normRealm(v: string): string | null {
  const r = v.trim().toLowerCase().replace(/\.$/, '')
  if (r.length < 3 || r.length > 200 || !r.includes('.')) return null
  const l = r.split('.')
  if (l.length > 10 || l.some((x) => !LABEL.test(x)) || /^\d+$/.test(l[l.length - 1]!)) return null
  return r
}
export function normNetbios(v: string): string | null {
  const n = v.trim().toUpperCase()
  return NETBIOS.test(n) && !RESERVED_NETBIOS.has(n) && !n.endsWith('-') ? n : null
}
export function normDcName(v: string): string | null {
  const n = v.trim().toLowerCase()
  return DCNAME.test(n) && !n.endsWith('-') && !RESERVED_NETBIOS.has(n.toUpperCase()) ? n : null
}
function ip4(v: string): number[] | null {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(v.trim())
  if (!m) return null
  const o = m.slice(1).map(Number)
  if (o.some((x, i) => x > 255 || (m[i + 1]!.length > 1 && m[i + 1]!.startsWith('0')))) return null
  return o
}
/** Adresse IPv4 d'hôte : ni bouclage, ni lien local, ni multidiffusion, ni réservée (240/4), ni 0.0.0.0. */
export function normAddress(v: string): string | null {
  const o = ip4(v)
  if (!o) return null
  const [a, b] = o as [number, number, number, number]
  if (a === 0 || a === 127 || a >= 224 || (a === 169 && b === 254)) return null
  return o.join('.')
}
/** Réseau IPv4 normalisé (bits hôte remis à zéro), /8 au plus large. */
export function normSambaNet(v: string): string | null {
  const s = v.trim()
  const i = s.indexOf('/')
  const o = ip4(i < 0 ? s : s.slice(0, i))
  const p = i < 0 ? 32 : Number(s.slice(i + 1))
  if (!o || !/^\d{1,2}$/.test(i < 0 ? '32' : s.slice(i + 1)) || p < 8 || p > 32) return null
  const n = o.reduce((acc, x) => acc * 256 + x, 0)
  const mask = p === 0 ? 0 : (0xffffffff << (32 - p)) >>> 0
  const base = (n & mask) >>> 0
  const first = base >>> 24
  if (first === 0 || first === 127 || first >= 224) return null
  return `${[base >>> 24, (base >>> 16) & 255, (base >>> 8) & 255, base & 255].join('.')}/${p}`
}
export function normSambaNets(list: string[]): string[] | null {
  if (!Array.isArray(list) || list.length < 1 || list.length > 50) return null
  const out: string[] = []
  for (const x of list) { const n = typeof x === 'string' && x.length <= 18 ? normSambaNet(x) : null; if (!n) return null; if (!out.includes(n)) out.push(n) }
  return out
}

/** Mot de passe : 12 à 128 caractères, trois catégories sur quatre (règle de complexité par défaut de Samba), sans le nom du compte ni ceux du domaine. */
export function passwordProblem(pw: string, d?: { realm: string; netbios: string; dc: string }): string | null {
  if (pw.length < 12 || pw.length > 128) return 'length'
  if ([...pw].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127)) return 'control'
  const classes = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(pw)).length
  if (classes < 3) return 'complexity'
  const low = pw.toLowerCase()
  const banned = ['administrator', 'administrateur', ...(d ? [d.netbios.toLowerCase(), d.dc, ...d.realm.split('.').filter((x) => x.length >= 4)] : [])]
  if (banned.some((b) => b && low.includes(b))) return 'name'
  return null
}
const LOWER = 'abcdefghijkmnopqrstuvwxyz', UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ', DIGITS = '23456789', SYMBOLS = '-_.!@%+=:'
/** Mot de passe aléatoire de 24 caractères avec les quatre catégories (tirage uniforme, positions mélangées). */
export function genAdminPassword(len = 24): string {
  const all = LOWER + UPPER + DIGITS + SYMBOLS
  const c = [LOWER, UPPER, DIGITS, SYMBOLS].map((s) => s[randomInt(s.length)]!)
  while (c.length < len) c.push(all[randomInt(all.length)]!)
  for (let i = c.length - 1; i > 0; i--) { const j = randomInt(i + 1); [c[i], c[j]] = [c[j]!, c[i]!] }
  return c.join('')
}

export const provisionBody = z.object({
  realm: z.string().max(200), netbios: z.string().max(15), dc: z.string().max(15), address: z.string().max(15),
  nets: z.array(z.string().max(18)).min(1).max(50), level: z.enum(LEVELS).default('2016'),
  password: z.string().max(128).nullish(),
}).strict().transform((b, ctx) => {
  const realm = normRealm(b.realm), netbios = normNetbios(b.netbios), dc = normDcName(b.dc), address = normAddress(b.address), nets = normSambaNets(b.nets)
  if (!realm) ctx.addIssue({ code: 'custom', path: ['realm'], message: 'realm' })
  if (!netbios) ctx.addIssue({ code: 'custom', path: ['netbios'], message: 'netbios' })
  if (!dc) ctx.addIssue({ code: 'custom', path: ['dc'], message: 'dc' })
  if (dc && netbios && dc.toUpperCase() === netbios) ctx.addIssue({ code: 'custom', path: ['dc'], message: 'dc_same_as_domain' })
  if (!address) ctx.addIssue({ code: 'custom', path: ['address'], message: 'address' })
  if (!nets) ctx.addIssue({ code: 'custom', path: ['nets'], message: 'nets' })
  if (!realm || !netbios || !dc || !address || !nets || dc.toUpperCase() === netbios) return z.NEVER
  const password = b.password ? b.password : null
  if (password !== null) {
    const p = passwordProblem(password, { realm, netbios, dc })
    if (p) { ctx.addIssue({ code: 'custom', path: ['password'], message: `password_${p}` }); return z.NEVER }
  }
  return { realm, netbios, dc, address, nets, level: b.level, password }
})
export const netsBody = z.object({ nets: z.array(z.string().max(18)).min(1).max(50) }).strict().transform((b, ctx) => {
  const nets = normSambaNets(b.nets)
  if (!nets) { ctx.addIssue({ code: 'custom', path: ['nets'], message: 'nets' }); return z.NEVER }
  return { nets }
})

// ---- Réglage enregistré (table settings, répliquée) : sans secret ----
/** Ce que la console a réservé : l'adresse dédiée sert au rendu de named.conf.options (exclusion de « listen-on »). */
export interface SambaSettings { realm: string; netbios: string; dc: string; address: string; nets: string[]; level: string; node: string; at: number; generation: number
  /** B2.1 : contrôleurs supplémentaires réservés depuis le leader (un par nœud de données) ; chacun rejoint le domaine depuis SON nœud. */
  members?: SambaMember[] }
export interface SambaMember { node: string; dc: string; address: string; nets: string[]; at: number; generation: number }
/** Toutes les adresses réservées (premier contrôleur et membres) : exclues de « listen-on » du BIND d'Ipnoria sur tous les nœuds. */
export function reservedAddresses(s: SambaSettings | null): string[] {
  if (!s) return []
  return [...new Set([s.address, ...(s.members ?? []).map((m) => m.address)].filter((a) => typeof a === 'string' && normAddress(a) === a))]
}
export const memberBody = z.object({ node: z.string().max(63), dc: z.string().max(15), address: z.string().max(15), nets: z.array(z.string().max(18)).max(50).optional() }).strict().transform((b, ctx) => {
  const dc = normDcName(b.dc), address = normAddress(b.address), nets = b.nets && b.nets.length ? normSambaNets(b.nets) : null
  if (!/^[a-z][a-z0-9-]{1,30}$/.test(b.node)) ctx.addIssue({ code: 'custom', path: ['node'], message: 'node' })
  if (!dc) ctx.addIssue({ code: 'custom', path: ['dc'], message: 'dc' })
  if (!address) ctx.addIssue({ code: 'custom', path: ['address'], message: 'address' })
  if (b.nets && b.nets.length && !nets) ctx.addIssue({ code: 'custom', path: ['nets'], message: 'nets' })
  if (!dc || !address || !/^[a-z][a-z0-9-]{1,30}$/.test(b.node) || (b.nets && b.nets.length && !nets)) return z.NEVER
  return { node: b.node, dc, address, nets }
})
/** Mot de passe d'un compte EXISTANT (jonction, rôles, retrait) : aucune règle de complexité, seulement une forme sûre (comme root). */
export const existingPassword = z.string().min(1).max(128).refine((p) => ![...p].some((c) => c.charCodeAt(0) < 32 || c.charCodeAt(0) === 127), 'control')
export function localNodeName(clusterNode?: string | null): string { return (clusterNode || hostname() || 'local').slice(0, 63) }

// ---- État et résultat publiés par root ----
export interface SambaDirectory { domainLevel: number | null; forestLevel: number | null; dcLevel: number | null; schema: number | null; fsmo: Record<string, string | null>; dcs: string[]; me: string; users: number; computers: number; gpos: number }
export interface SambaStatus {
  at: number; installed: boolean; version: string; cveFixed: boolean | null; cveMin: string; provisioned: boolean
  domain: { realm: string; netbios: string; dc: string; address: string; nets: string[]; level: string; iface: string; at: number | null; mode: 'provision' | 'join'; server: string | null } | null
  directory: SambaDirectory | null; active: boolean; enabled: boolean; addressUp: boolean; bindExcluded: boolean | null
  listening: { ldap: boolean; ldaps: boolean; kerberos: boolean; dns: boolean }; removed: number; node: string
  peers: Array<{ name: string; fqdn: string; addresses: string[] }>
  replication: { ok: boolean; error: string | null; partitions: Array<{ nc: string; failures: number; lastSuccess: string; lastAttempt: string; result: string }> } | null
}
export interface SambaResult { at: number; action: string; ok: boolean; message: string }
const str = (v: unknown, n: number) => String(v ?? '').slice(0, n)
const intOrNull = (v: unknown) => (typeof v === 'number' && Number.isInteger(v) && v >= 0 && v < 1e9 ? v : null)
const FSMO_KEYS = ['pdc', 'rid', 'infrastructure', 'schema', 'naming', 'domaindns', 'forestdns']
/** Relecture bornée de samba-status.json : tout champ inattendu ou piégé est ramené à une valeur sûre. */
export function parseSambaStatus(text: string): SambaStatus | null {
  let j: any
  try { j = JSON.parse(text) } catch { return null }
  if (!j || typeof j !== 'object' || typeof j.at !== 'number') return null
  const d = j.domain && typeof j.domain === 'object' ? j.domain : null
  const domain = d ? { realm: str(d.realm, 200), netbios: str(d.netbios, 15), dc: str(d.dc, 15), address: str(d.address, 15), nets: (Array.isArray(d.nets) ? d.nets : []).slice(0, 50).map((x: unknown) => str(x, 18)),
    level: str(d.level, 8), iface: str(d.iface, 15), at: intOrNull(d.at), mode: d.mode === 'join' ? 'join' as const : 'provision' as const, server: typeof d.server === 'string' ? str(d.server, 15) : null } : null
  const peers = (Array.isArray(j.peers) ? j.peers : []).slice(0, 16).filter((p: any) => p && typeof p === 'object')
    .map((p: any) => ({ name: str(p.name, 15), fqdn: str(p.fqdn, 253), addresses: (Array.isArray(p.addresses) ? p.addresses : []).slice(0, 4).map((a: unknown) => str(a, 15)) }))
  const rp = j.replication && typeof j.replication === 'object' ? j.replication : null
  const replication = rp ? { ok: rp.ok === true, error: typeof rp.error === 'string' ? str(rp.error, 200) : null,
    partitions: (Array.isArray(rp.partitions) ? rp.partitions : []).slice(0, 32).filter((x: any) => x && typeof x === 'object')
      .map((x: any) => ({ nc: str(x.nc, 200), failures: intOrNull(x.failures) ?? 0, lastSuccess: str(x.lastSuccess, 64), lastAttempt: str(x.lastAttempt, 64), result: str(x.result, 120) })) } : null
  const r = j.directory && typeof j.directory === 'object' ? j.directory : null
  const fsmo: Record<string, string | null> = {}
  if (r) for (const k of FSMO_KEYS) fsmo[k] = typeof r.fsmo?.[k] === 'string' ? str(r.fsmo[k], 64) : null
  const directory = r ? { domainLevel: intOrNull(r.domain_level), forestLevel: intOrNull(r.forest_level), dcLevel: intOrNull(r.dc_level), schema: intOrNull(r.schema), fsmo,
    dcs: (Array.isArray(r.dcs) ? r.dcs : []).slice(0, 32).map((x: unknown) => str(x, 64)), me: str(r.me, 15), users: intOrNull(r.users) ?? 0, computers: intOrNull(r.computers) ?? 0, gpos: intOrNull(r.gpos) ?? 0 } : null
  const l = j.listening && typeof j.listening === 'object' ? j.listening : {}
  return {
    at: j.at, installed: j.installed === true, version: str(j.version, 64), cveFixed: typeof j.cveFixed === 'boolean' ? j.cveFixed : null, cveMin: str(j.cveMin, 64),
    provisioned: j.provisioned === true, domain, directory, active: j.active === true, enabled: j.enabled === true, addressUp: j.addressUp === true,
    bindExcluded: typeof j.bindExcluded === 'boolean' ? j.bindExcluded : null,
    listening: { ldap: l.ldap === true, ldaps: l.ldaps === true, kerberos: l.kerberos === true, dns: l.dns === true },
    removed: intOrNull(j.removed) ?? 0, node: ['standalone', 'leader', 'replica', 'witness', 'unknown'].includes(j.node) ? j.node : 'unknown', peers, replication,
  }
}
export async function readSambaStatus(): Promise<SambaStatus | null> {
  try {
    const st = await fs.stat(cfg().sambaStatusFile)
    if (!st.isFile() || st.size > 256 * 1024) return null
    return parseSambaStatus(await fs.readFile(cfg().sambaStatusFile, 'utf8'))
  } catch { return null }
}
export async function readSambaResult(): Promise<SambaResult | null> {
  try {
    const j = JSON.parse(await fs.readFile(cfg().sambaResultFile, 'utf8'))
    if (typeof j?.at !== 'number') return null
    return { at: j.at, action: str(j.action, 24), ok: j.ok === true, message: str(j.message, 400) }
  } catch { return null }
}
export async function sambaRequestPending(): Promise<boolean> {
  try { await fs.lstat(join(cfg().generatedDir, '.samba-request')); return true } catch { return false }
}

// ---- Dépôt de la demande ----
export type SambaRequest =
  | { action: 'provision'; provision: { realm: string; netbios: string; dc: string; address: string; nets: string[]; level: string }; password: string }
  | { action: 'join'; join: { realm: string; netbios: string; dc: string; address: string; nets: string[]; level: string; server: string }; password: string }
  | { action: 'fsmo'; password: string }
  | { action: 'nets'; nets: string[] } | { action: 'uninstall'; realm: string; password?: string | null } | { action: 'start' } | { action: 'stop' } | { action: 'status' }
export async function depositSambaRequest(req: SambaRequest): Promise<{ requestedAt: number }> {
  const dir = cfg().generatedDir, ind = join(dir, 'samba-in')
  // un dépôt ancien (non traité) ne doit jamais être relu : on repart d'un dossier propre
  await fs.rm(ind, { recursive: true, force: true })
  try {
    if (['provision', 'join', 'fsmo', 'nets', 'uninstall'].includes(req.action)) await fs.mkdir(ind, { recursive: true, mode: 0o750 })
    if (req.action === 'join') {
      await fs.writeFile(join(ind, 'join.json'), JSON.stringify(req.join) + '\n', { mode: 0o640 })
      await fs.writeFile(join(ind, 'admin.pw'), req.password, { mode: 0o600 })
    }
    if (req.action === 'fsmo') await fs.writeFile(join(ind, 'admin.pw'), req.password, { mode: 0o600 })
    if (req.action === 'provision') {
      await fs.writeFile(join(ind, 'provision.json'), JSON.stringify(req.provision) + '\n', { mode: 0o640 })
      await fs.writeFile(join(ind, 'admin.pw'), req.password, { mode: 0o600 })   // root l'écrase après usage, même en cas de refus
    }
    if (req.action === 'nets') await fs.writeFile(join(ind, 'nets.json'), JSON.stringify({ nets: req.nets }) + '\n', { mode: 0o640 })
    if (req.action === 'uninstall') {
      await fs.writeFile(join(ind, 'confirm.json'), JSON.stringify({ realm: req.realm }) + '\n', { mode: 0o640 })
      if (req.password) await fs.writeFile(join(ind, 'admin.pw'), req.password, { mode: 0o600 })   // retrait d'un contrôleur parmi plusieurs : rétrogradation
    }
    // la demande est écrite EN DERNIER : root est déclenché par sa modification, les fichiers déposés sont donc déjà en place
    await fs.writeFile(join(dir, '.samba-request'), JSON.stringify({ action: req.action }) + '\n', { mode: 0o640 })
  } catch (e) {
    await fs.rm(ind, { recursive: true, force: true })   // le mot de passe ne doit pas rester sur le disque si la demande n'a pas pu être écrite
    throw e
  }
  return { requestedAt: Math.floor(Date.now() / 1000) }
}
