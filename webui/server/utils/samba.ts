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

/** B2.2 : compte d'administration du domaine existant (nom de compte seul : « Administrator » peut avoir été renommé). */
export const normAdminAccount = (v: unknown): string | null => (typeof v === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$/.test(v.trim()) ? v.trim() : null)
export const provisionBody = z.object({
  realm: z.string().max(200), netbios: z.string().max(15), dc: z.string().max(15), address: z.string().max(15),
  nets: z.array(z.string().max(18)).min(1).max(50), level: z.enum(LEVELS).default('2016'),
  password: z.string().max(128).nullish(),
  // B2.2 : rejoindre un domaine EXISTANT (un contrôleur de ce domaine, de préférence le détenteur des rôles) au lieu d'en créer un
  existing: z.object({ server: z.string().max(15), account: z.string().max(20).default('Administrator') }).strict().nullish(),
}).strict().transform((b, ctx) => {
  const realm = normRealm(b.realm), netbios = normNetbios(b.netbios), dc = normDcName(b.dc), address = normAddress(b.address), nets = normSambaNets(b.nets)
  if (!realm) ctx.addIssue({ code: 'custom', path: ['realm'], message: 'realm' })
  if (!netbios) ctx.addIssue({ code: 'custom', path: ['netbios'], message: 'netbios' })
  if (!dc) ctx.addIssue({ code: 'custom', path: ['dc'], message: 'dc' })
  if (dc && netbios && dc.toUpperCase() === netbios) ctx.addIssue({ code: 'custom', path: ['dc'], message: 'dc_same_as_domain' })
  if (!address) ctx.addIssue({ code: 'custom', path: ['address'], message: 'address' })
  if (!nets) ctx.addIssue({ code: 'custom', path: ['nets'], message: 'nets' })
  let existing: { server: string; account: string } | null = null
  if (b.existing) {
    const server = normAddress(b.existing.server), account = normAdminAccount(b.existing.account)
    if (!server) ctx.addIssue({ code: 'custom', path: ['existing', 'server'], message: 'address' })
    if (!account) ctx.addIssue({ code: 'custom', path: ['existing', 'account'], message: 'account' })
    if (server && server === address) ctx.addIssue({ code: 'custom', path: ['existing', 'server'], message: 'same_address' })
    if (!server || !account || server === address) return z.NEVER
    existing = { server, account }
  }
  if (!realm || !netbios || !dc || !address || !nets || dc.toUpperCase() === netbios) return z.NEVER
  const password = b.password ? b.password : null
  if (password !== null) {
    const p = passwordProblem(password, { realm, netbios, dc })
    if (p) { ctx.addIssue({ code: 'custom', path: ['password'], message: `password_${p}` }); return z.NEVER }
  }
  // un domaine existant impose son niveau ; Samba 4.19 annonce au plus 2016 (mise en œuvre partielle), ce qui suffit pour rejoindre jusqu'à 2016
  return { realm, netbios, dc, address, nets, level: existing ? '2016' as const : b.level, password, existing }
})
export const netsBody = z.object({ nets: z.array(z.string().max(18)).min(1).max(50) }).strict().transform((b, ctx) => {
  const nets = normSambaNets(b.nets)
  if (!nets) { ctx.addIssue({ code: 'custom', path: ['nets'], message: 'nets' }); return z.NEVER }
  return { nets }
})

// ---- Réglage enregistré (table settings, répliquée) : sans secret ----
/** Ce que la console a réservé : l'adresse dédiée sert au rendu de named.conf.options (exclusion de « listen-on »). */
export interface SambaSettings { realm: string; netbios: string; dc: string; address: string; nets: string[]; level: string; node: string; at: number; generation: number
  /** B2.2 : le premier contrôleur d'Ipnoria rejoint ce domaine existant au lieu de le créer */
  existing?: { server: string; account: string } | null
  /** B2.1 : contrôleurs supplémentaires réservés depuis le leader (un par nœud de données) ; chacun rejoint le domaine depuis SON nœud. */
  members?: SambaMember[] }
export interface SambaMember { node: string; dc: string; address: string; nets: string[]; at: number; generation: number }
/** Toutes les adresses réservées (premier contrôleur et membres) : exclues de « listen-on » du BIND d'Ipnoria sur tous les nœuds. */
/** B4 / B2.2 : renvoi de la zone du domaine ; pour un domaine existant, son contrôleur d'abord (il répond avant la jonction), puis ceux d'Ipnoria. */
export function hostedForwarders(s: SambaSettings | null): string[] {
  const own = reservedAddresses(s)
  return s?.existing ? [...new Set([s.existing.server, ...own])] : own
}
/** Réseaux clients du domaine hébergé : ceux du premier contrôleur et des membres. */
export function hostedNets(s: SambaSettings | null): string[] {
  if (!s) return []
  return [...new Set([...(s.nets ?? []), ...(s.members ?? []).flatMap((m) => m.nets ?? [])])]
}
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
  /** heure signée (MS-SNTP) : chrony présent, bloc en place, socket de signature de Samba, port 123 sur l'adresse du contrôleur */
  ntp: { chrony: boolean; configured: boolean; signd: boolean; listening: boolean } | null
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
    ntp: j.ntp && typeof j.ntp === 'object' ? { chrony: j.ntp.chrony === true, configured: j.ntp.configured === true, signd: j.ntp.signd === true, listening: j.ntp.listening === true } : null,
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
  | { action: 'join'; join: { realm: string; netbios: string; dc: string; address: string; nets: string[]; level: string; server: string; account?: string }; password: string }
  | { action: 'fsmo'; password: string }
  | { action: 'nets'; nets: string[] } | { action: 'uninstall'; realm: string; password?: string | null } | { action: 'start' } | { action: 'stop' } | { action: 'status' }
  | { action: 'import'; plan: string; mode: 'preview' } | { action: 'import'; plan: string; mode: 'apply'; sha256: string }
  // B5.1 : comptes repris ; « accounts » (texte JSON, 0600) porte les mots de passe temporaires (activate) ou les identifiants (deactivate)
  | { action: 'import'; mode: 'accounts' | 'computers' } | { action: 'import'; mode: 'activate' | 'deactivate' | 'stage'; accounts: string }
  // B3 : SYSVOL copié à sens unique depuis un autre contrôleur du domaine (Windows : DFS-R absent de Samba) ; mot de passe en 0600, effacé par root
  | { action: 'sysvol'; mode: 'pull'; server: string; force: boolean; password: string } | { action: 'sysvol'; mode: 'resolve'; both: string[]; password?: string | null } | { action: 'sysvol'; mode: 'gpo-restore'; id: string; guid: string; password: string }
  | { action: 'sysvol'; mode: 'restore' | 'check' | 'auto' | 'auto-force' | 'auto-on' | 'auto-off' | 'roles-on' | 'roles-off' | 'roles-now' }
  // B2.2 : contrôleur disparu (dernier contrôleur Windows) retiré de l'annuaire local par root, sans compte ni mot de passe
  | { action: 'removedc'; name: string }
export async function depositSambaRequest(req: SambaRequest): Promise<{ requestedAt: number }> {
  const dir = cfg().generatedDir, ind = join(dir, 'samba-in')
  // un dépôt ancien (non traité) ne doit jamais être relu : on repart d'un dossier propre
  await fs.rm(ind, { recursive: true, force: true })
  try {
    if (['provision', 'join', 'fsmo', 'nets', 'uninstall', 'import', 'sysvol', 'removedc'].includes(req.action)) await fs.mkdir(ind, { recursive: true, mode: 0o750 })
    if (req.action === 'import' && (req.mode === 'preview' || req.mode === 'apply')) {   // B5.0 : plan de reprise (sans secret) ; root lie l'application à l'aperçu
      await fs.writeFile(join(ind, 'plan.json'), req.plan, { mode: 0o640 })
      await fs.writeFile(join(ind, 'import.json'), JSON.stringify(req.mode === 'apply' ? { mode: 'apply', sha256: req.sha256 } : { mode: 'preview' }) + '\n', { mode: 0o640 })
    } else if (req.action === 'import') {   // B5.1 : liste, activation ou désactivation de comptes repris ; mots de passe en 0600, effacés par root
      await fs.writeFile(join(ind, 'import.json'), JSON.stringify({ mode: req.mode }) + '\n', { mode: 0o640 })
      if ('accounts' in req) await fs.writeFile(join(ind, 'accounts.json'), req.accounts, { mode: 0o600 })
    }
    if (req.action === 'join') {
      await fs.writeFile(join(ind, 'join.json'), JSON.stringify(req.join) + '\n', { mode: 0o640 })
      await fs.writeFile(join(ind, 'admin.pw'), req.password, { mode: 0o600 })
    }
    if (req.action === 'fsmo') await fs.writeFile(join(ind, 'admin.pw'), req.password, { mode: 0o600 })
    if (req.action === 'removedc') await fs.writeFile(join(ind, 'removedc.json'), JSON.stringify({ name: req.name }) + '\n', { mode: 0o640 })
    if (req.action === 'sysvol') {
      const body = req.mode === 'pull' ? { mode: 'pull', server: req.server, force: req.force } : req.mode === 'resolve' ? { mode: 'resolve', both: req.both }
        : req.mode === 'gpo-restore' ? { mode: 'gpo-restore', id: req.id, guid: req.guid } : { mode: req.mode }
      await fs.writeFile(join(ind, 'sysvol.json'), JSON.stringify(body) + '\n', { mode: 0o640 })
      if ((req.mode === 'pull' || req.mode === 'gpo-restore' || (req.mode === 'resolve' && req.both.length)) && req.password) await fs.writeFile(join(ind, 'admin.pw'), req.password, { mode: 0o600 })
    }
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

// ---- B5.0 : reprise de l'annuaire ----
// Le plan lu dans l'AD source est gardé sur CE nœud (celui du contrôleur qui l'applique), sans secret, pour que l'application dépose
// exactement le texte dont root a publié l'aperçu. Résultat publié par root : compteurs et détail plafonné, jamais un mot de passe.
export interface SambaImportItem { kind: string; name: string; detail: string }
export interface SambaImportResult {
  at: number; mode: 'preview' | 'apply'; ok: boolean; message?: string; sha256?: string; source?: string; target?: string; planAt?: number
  objects?: { ous: number; groups: number; users: number }; counts?: Record<string, Record<string, number>>; items?: Record<string, SambaImportItem[]>; mapped?: number
}
const IMPORT_OPS = ['create', 'update', 'move', 'unchanged', 'conflict', 'skipped', 'missing', 'orphan', 'error', 'warning', 'member_add', 'member_remove', 'members']
const num = (v: unknown) => (typeof v === 'number' && Number.isFinite(v) ? v : 0)
export function parseSambaImport(text: string): SambaImportResult | null {
  let j: any
  try { j = JSON.parse(text) } catch { return null }
  if (!j || typeof j !== 'object' || (j.mode !== 'preview' && j.mode !== 'apply')) return null
  const out: SambaImportResult = { at: num(j.at), mode: j.mode, ok: j.ok === true }
  if (!out.ok) { out.message = str(j.message, 400); return out }
  out.sha256 = /^[0-9a-f]{64}$/.test(j.sha256) ? j.sha256 : undefined
  Object.assign(out, { source: str(j.source, 255), target: str(j.target, 255), planAt: num(j.planAt), mapped: num(j.mapped) })
  out.objects = { ous: num(j.objects?.ous), groups: num(j.objects?.groups), users: num(j.objects?.users) }
  out.counts = {}; out.items = {}
  for (const op of IMPORT_OPS) {
    const c = j.counts?.[op]
    if (c && typeof c === 'object') out.counts[op] = Object.fromEntries(Object.entries(c).filter(([k]) => /^[a-z_]{1,16}$/.test(k)).map(([k, v]) => [k, num(v)]))
    const it = j.items?.[op]
    if (Array.isArray(it)) out.items[op] = it.slice(0, 300).map((x: any) => ({ kind: str(x?.kind, 16), name: str(x?.name, 256), detail: str(x?.detail, 300) }))
  }
  return out
}
// ---- B3 : résultat de la copie de SYSVOL publié par root (/run/ddibuntu/samba-sysvol.json), relu comme hostile ----
export interface SambaSysvolCheck { directory: number; folders: number; missingFolders: string[]; orphanFolders: string[]; acl: { ok: boolean; message: string } }
export interface SambaSysvolResult {
  at: number; mode: 'pull' | 'restore' | 'check' | 'resolve' | 'gpo-restore'; ok: boolean; message?: string; reason?: 'local_changes'; localChanges?: string[]; localChangesCount?: number; firstPull?: boolean
  policies?: SambaConflictPolicy[]; other?: number
  server?: string; source?: string; account?: string; forced?: boolean; seconds?: number; removed?: string[]
  counts?: { files: number; dirs: number; bytes: number; added: number; changed: number; removed: number; overwrittenLocal: number }
  reset?: { ok: boolean; message: string }; check?: SambaSysvolCheck; lastPull?: { at: number; server: string } | null
}
export interface SambaConflictPolicy { guid: string; name: string; files: number }
export function parseConflictPolicies(v: unknown): SambaConflictPolicy[] {
  if (!Array.isArray(v)) return []
  return v.filter((x: any) => x && typeof x === 'object' && typeof x.guid === 'string' && GUID_DIR.test(x.guid.toUpperCase())).slice(0, 100)
    .map((x: any) => ({ guid: x.guid.toUpperCase(), name: str(x.name, 100), files: num(x.files) }))
}
const GUID_DIR = /^\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}$/
const strList = (v: unknown, n: number, max: number, re?: RegExp): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && (!re || re.test(x))).slice(0, n).map((x) => x.slice(0, max)) : [])
const addr = (v: unknown): string | undefined => (typeof v === 'string' ? normAddress(v) ?? undefined : undefined)
export function parseSambaSysvol(text: string): SambaSysvolResult | null {
  let j: any
  try { j = JSON.parse(text) } catch { return null }
  if (!j || typeof j !== 'object' || !['pull', 'restore', 'check', 'resolve', 'gpo-restore'].includes(j.mode)) return null
  const out: SambaSysvolResult = { at: num(j.at), mode: j.mode, ok: j.ok === true }
  if (j.reason === 'local_changes') {
    return { ...out, ok: false, reason: 'local_changes', localChanges: strList(j.localChanges, 100, 400), localChangesCount: num(j.localChangesCount), firstPull: j.firstPull === true, server: addr(j.server), policies: parseConflictPolicies(j.policies), other: num(j.other) }
  }
  if (!out.ok) { out.message = str(j.message, 400); return out }
  const ck = j.check
  if (ck && typeof ck === 'object') {
    out.check = { directory: num(ck.directory), folders: num(ck.folders), missingFolders: strList(ck.missingFolders, 100, 40, GUID_DIR), orphanFolders: strList(ck.orphanFolders, 100, 40, GUID_DIR),
      acl: { ok: ck.acl?.ok === true, message: str(ck.acl?.message, 300) } }
  }
  if (j.reset && typeof j.reset === 'object') out.reset = { ok: j.reset.ok === true, message: str(j.reset.message, 300) }
  if (j.mode === 'pull') {
    const c = j.counts ?? {}
    Object.assign(out, { server: addr(j.server), source: str(j.source, 64), account: normAdminAccount(j.account) ?? undefined, forced: j.forced === true, seconds: num(j.seconds),
      removed: strList(j.removed, 100, 400), counts: { files: num(c.files), dirs: num(c.dirs), bytes: num(c.bytes), added: num(c.added), changed: num(c.changed), removed: num(c.removed), overwrittenLocal: num(c.overwrittenLocal) } })
  }
  if (j.mode === 'check') out.lastPull = j.lastPull && typeof j.lastPull === 'object' ? { at: num(j.lastPull.at), server: addr(j.lastPull.server) ?? '' } : null
  return out
}
// ---- B3b : synchronisation automatique depuis l'émulateur PDC (samba-sysvol-auto.json, publié à chaque entretien) ----
export type SambaSysvolAutoState = 'source' | 'uptodate' | 'copied' | 'conflict' | 'disabled' | 'error'
export interface SambaSysvolAuto {
  at: number; state: SambaSysvolAutoState; source: string | null; server: string | null; message: string | null; lastCopy: number | null
  localChanges: string[]; localChangesCount: number; policies: SambaConflictPolicy[]; other: number; counts: { files: number; added: number; changed: number; removed: number } | null; check: SambaSysvolCheck | null
}
const AUTO_STATES: SambaSysvolAutoState[] = ['source', 'uptodate', 'copied', 'conflict', 'disabled', 'error']
export function parseSambaSysvolAuto(text: string): SambaSysvolAuto | null {
  let j: any
  try { j = JSON.parse(text) } catch { return null }
  if (!j || typeof j !== 'object' || j.mode !== 'auto' || !AUTO_STATES.includes(j.state)) return null
  const full = parseSambaSysvol(JSON.stringify({ ...j, mode: 'pull', ok: true }))
  const c = j.counts && typeof j.counts === 'object' ? j.counts : null
  return { at: num(j.at), state: j.state, source: typeof j.source === 'string' && /^[A-Za-z0-9-]{1,15}$/.test(j.source) ? j.source.toUpperCase() : null,
    server: addr(j.server) ?? null, message: j.state === 'error' ? str(j.message, 400) : null, lastCopy: typeof j.lastCopy === 'number' ? j.lastCopy : null,
    localChanges: strList(j.localChanges, 100, 400), localChangesCount: num(j.localChangesCount), policies: parseConflictPolicies(j.policies), other: num(j.other),
    counts: c ? { files: num(c.files), added: num(c.added), changed: num(c.changed), removed: num(c.removed) } : null, check: full?.check ?? null }
}
export async function readSambaSysvolAuto(): Promise<SambaSysvolAuto | null> {
  try {
    const st = await fs.stat(cfg().sambaSysvolAutoFile)
    if (!st.isFile() || st.size > 1024 * 1024) return null
    return parseSambaSysvolAuto(await fs.readFile(cfg().sambaSysvolAutoFile, 'utf8'))
  } catch { return null }
}
// ---- B3d : versions locales mises de côté lors d'une résolution de conflit (samba-sysvol-quarantine.json) ----
export interface SambaQuarantineGpo { guid: string; name: string; restored: boolean; newName: string | null }
export interface SambaQuarantineEntry { id: string; at: number; files: number; policies: SambaConflictPolicy[]; gpos: SambaQuarantineGpo[] }
export function parseSambaQuarantine(text: string): SambaQuarantineEntry[] {
  let j: any
  try { j = JSON.parse(text) } catch { return [] }
  if (!j || typeof j !== 'object' || !Array.isArray(j.entries)) return []
  return j.entries.filter((e: any) => e && typeof e.id === 'string' && /^\d{8}T\d{6}Z$/.test(e.id)).slice(0, 10).map((e: any) => ({
    id: e.id, at: num(e.at), files: num(e.files), policies: parseConflictPolicies(e.policies),
    gpos: (Array.isArray(e.gpos) ? e.gpos : []).filter((g: any) => g && typeof g.guid === 'string' && GUID_DIR.test(g.guid.toUpperCase())).slice(0, 20)
      .map((g: any) => ({ guid: g.guid.toUpperCase(), name: str(g.name, 100), restored: g.restored === true, newName: typeof g.newName === 'string' ? str(g.newName, 120) : null })) }))
}
export async function readSambaQuarantine(): Promise<SambaQuarantineEntry[]> {
  try {
    const st = await fs.stat(cfg().sambaSysvolQuarantineFile)
    if (!st.isFile() || st.size > 1024 * 1024) return []
    return parseSambaQuarantine(await fs.readFile(cfg().sambaSysvolQuarantineFile, 'utf8'))
  } catch { return [] }
}
// ---- B3c : rôles de l'annuaire qui suivent le maître du cluster (samba-roles.json, publié à chaque entretien) ----
export type SambaRolesState = 'disabled' | 'held' | 'ok' | 'replica' | 'settling' | 'stopped' | 'blocked' | 'holder_down' | 'error'
export interface SambaRoles { at: number; enabled: boolean; state: SambaRolesState; moved: string[]; seized: string[]; waiting: string[]; holders: string[]; message: string | null; mine: number | null }
const ROLES_STATES: SambaRolesState[] = ['disabled', 'held', 'ok', 'replica', 'settling', 'stopped', 'blocked', 'holder_down', 'error']
const ROLE_NAMES = ['pdc', 'rid', 'infrastructure', 'schema', 'naming', 'domaindns', 'forestdns']
export function parseSambaRoles(text: string): SambaRoles | null {
  let j: any
  try { j = JSON.parse(text) } catch { return null }
  if (!j || typeof j !== 'object' || !ROLES_STATES.includes(j.state)) return null
  const roles = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && ROLE_NAMES.includes(x)).slice(0, 7) : [])
  return { at: num(j.at), enabled: j.enabled === true, state: j.state, moved: roles(j.moved), seized: roles(j.seized), waiting: roles(j.waiting),
    holders: (Array.isArray(j.holders) ? j.holders : []).filter((x: unknown): x is string => typeof x === 'string' && /^[A-Za-z0-9-]{1,15}$/.test(x)).slice(0, 8).map((x: string) => x.toUpperCase()),
    message: typeof j.message === 'string' && j.message ? str(j.message, 400) : null, mine: typeof j.mine === 'number' ? Math.max(0, Math.min(7, Math.trunc(j.mine))) : null }
}
export async function readSambaRoles(): Promise<SambaRoles | null> {
  try {
    const st = await fs.stat(cfg().sambaRolesFile)
    if (!st.isFile() || st.size > 64 * 1024) return null
    return parseSambaRoles(await fs.readFile(cfg().sambaRolesFile, 'utf8'))
  } catch { return null }
}
export async function readSambaSysvol(): Promise<SambaSysvolResult | null> {
  try {
    const st = await fs.stat(cfg().sambaSysvolFile)
    if (!st.isFile() || st.size > 1024 * 1024) return null
    return parseSambaSysvol(await fs.readFile(cfg().sambaSysvolFile, 'utf8'))
  } catch { return null }
}
export async function readSambaImport(): Promise<SambaImportResult | null> {
  try {
    const st = await fs.stat(cfg().sambaImportFile)
    if (!st.isFile() || st.size > 4 * 1024 * 1024) return null
    return parseSambaImport(await fs.readFile(cfg().sambaImportFile, 'utf8'))
  } catch { return null }
}
const planFile = () => join(cfg().generatedDir, 'samba-import-plan.json')
const planMetaFile = () => join(cfg().generatedDir, 'samba-import-plan.meta.json')
export interface StoredPlanMeta { sha256: string; at: number; server: string; includeDisabled: boolean; stats: unknown }
export async function storePlan(text: string, meta: StoredPlanMeta): Promise<void> {
  for (const [f, body] of [[planFile(), text], [planMetaFile(), JSON.stringify(meta) + '\n']] as const) {
    const tmp = `${f}.tmp`
    await fs.writeFile(tmp, body, { mode: 0o640 })
    await fs.rename(tmp, f)
  }
}
export async function loadPlan(): Promise<{ text: string; meta: StoredPlanMeta } | null> {
  try {
    const [text, meta] = await Promise.all([fs.readFile(planFile(), 'utf8'), fs.readFile(planMetaFile(), 'utf8')])
    return { text, meta: JSON.parse(meta) }
  } catch { return null }
}
// B5.2 : postes Windows lus dans la source avec le plan (candidats à la bascule), sans secret
const computersFile = () => join(cfg().generatedDir, 'samba-import-computers.json')
export async function storeComputers(list: unknown[]): Promise<void> {
  const tmp = `${computersFile()}.tmp`
  await fs.writeFile(tmp, JSON.stringify(list) + '\n', { mode: 0o640 })
  await fs.rename(tmp, computersFile())
}
export async function loadComputers<T>(): Promise<T[]> { try { const j = JSON.parse(await fs.readFile(computersFile(), 'utf8')); return Array.isArray(j) ? j : [] } catch { return [] } }
export async function loadPlanMeta(): Promise<StoredPlanMeta | null> {
  try { return JSON.parse(await fs.readFile(planMetaFile(), 'utf8')) } catch { return null }
}
