// B5.0 — reprise de l'annuaire : lecture de l'AD source (LECTURE SEULE, LDAPS vérifié) et construction du PLAN déposé pour root.
// Le plan ne contient que des unités d'organisation, des groupes et des utilisateurs, identifiés par leur objectGUID dans la source, avec
// quelques attributs sans effet sur la sécurité. Sont écartés ici (et refusés par root s'ils arrivaient quand même) : les objets système
// (isCriticalSystemObject, RID < 1000), les comptes d'ordinateur et d'approbation, les groupes intégrés et de type inconnu, les noms
// invalides. L'appartenance aux groupes écartés (Domain Admins, Administrators…) n'est jamais reprise. Aucun secret n'est lu.
// Les règles de forme sont LES MÊMES que celles de samba-import.py : un plan construit ici n'est jamais refusé par root.
import { createHash } from 'node:crypto'
import type { LdapLike } from './ad'

export const USER_ATTRS: Record<string, number> = {
  givenName: 64, sn: 64, initials: 6, displayName: 256, description: 1024, mail: 256, telephoneNumber: 64, mobile: 64,
  title: 128, department: 64, company: 64, physicalDeliveryOfficeName: 128, employeeID: 16, scriptPath: 260, homeDirectory: 260, homeDrive: 3,
}
export const GROUP_ATTRS: Record<string, number> = { description: 1024, mail: 256 }
export const GROUP_TYPES = new Set([2, 4, 8, -2147483646, -2147483644, -2147483640])
const MAX_ENTRIES = 50_000
const CTRL = /[\x00-\x1f\x7f]/
const SAM_BAD = /["/\\[\]:;|=,+*?<>@\x00-\x1f\x7f]/

export interface PlanOu { id: string; name: string; parent: string | null; attrs: Record<string, string> }
export interface PlanGroup { id: string; sam: string; name: string; parent: string | null; groupType: number; members: string[]; attrs: Record<string, string> }
export interface PlanUser { id: string; sam: string; name: string; parent: string | null; upn: string; manager: string | null; sourceEnabled: boolean; attrs: Record<string, string> }
/** B5.2 : poste Windows de la source (bascule par vagues) ; gardé à part du plan (root n'accepte que OU, groupes, utilisateurs). */
export interface PlanComputer { id: string; sam: string; dns: string; os: string; parent: string | null; enabled: boolean }
export interface ImportPlan { version: 1; source: { domainDn: string; realm: string }; at: number; ous: PlanOu[]; groups: PlanGroup[]; users: PlanUser[] }
export interface PlanStats {
  ous: number; groups: number; users: number; usersDisabledInSource: number
  excluded: { system: number; machine: number; disabled: number; builtinGroups: number; criticalOus: number; invalid: number }
  defaultContainer: number; membersDropped: number; attrsDropped: number; upnDropped: number; truncated: boolean
}

const arr = (x: unknown): any[] => (x === undefined || x === null || x === '' ? [] : Array.isArray(x) ? x : [x])
const first = (x: unknown): string => String(arr(x)[0] ?? '')
const buf = (x: unknown): Buffer | null => { const v = arr(x)[0]; return Buffer.isBuffer(v) ? v : null }

/** objectSid binaire → « S-1-5-21-… » ; null si la forme est fausse. */
export function sidString(b: Buffer | null): string | null {
  if (!b || b.length < 8 || b[0] !== 1 || b.length !== 8 + 4 * b[1]!) return null
  let auth = 0
  for (let i = 2; i < 8; i++) auth = auth * 256 + b[i]!
  const subs: number[] = []
  for (let i = 0; i < b[1]!; i++) subs.push(b.readUInt32LE(8 + 4 * i))
  return `S-1-${auth}${subs.map((s) => `-${s}`).join('')}`
}
const ridOf = (sid: string | null): number | null => (sid ? Number(sid.split('-').pop()) : null)
const guidHex = (b: Buffer | null): string | null => (b && b.length === 16 ? b.toString('hex') : null)

/** Découpe d'un DN en RDN, en respectant les virgules échappées (« \, » et « \2C »). */
export function splitDn(dn: string): string[] {
  const out: string[] = []
  let cur = ''
  for (let i = 0; i < dn.length; i++) {
    const c = dn[i]!
    if (c === '\\' && i + 1 < dn.length) { cur += c + dn[i + 1]; i++; continue }
    if (c === ',') { out.push(cur.trim()); cur = ''; continue }
    cur += c
  }
  if (cur.trim()) out.push(cur.trim())
  return out
}
const normDn = (dn: string) => splitDn(dn).map((r) => r.toLowerCase()).join(',')
const parentOf = (dn: string) => splitDn(dn).slice(1).join(',')

const okText = (v: string, max: number) => v.length > 0 && v.length <= max && !CTRL.test(v)
const okName = (v: string) => okText(v, 64) && v.trim().length > 0
export const okSam = (v: string, max: number) => okText(v, max) && !SAM_BAD.test(v) && !v.endsWith('.') && !v.endsWith('$') && v.trim().length > 0
export const okUpnPrefix = (v: string) => okText(v, 64) && !/[\s@]/.test(v) && !v.startsWith('.') && !v.endsWith('.')

/** Recherche paginée ; au-delà de la limite, la liste est déclarée tronquée (la reprise refuse alors de construire un plan partiel). */
async function find(c: LdapLike, base: string, filter: string, attributes: string[], bin: string[] = []) {
  const r = await c.search(base, { scope: 'sub', filter, attributes, paged: true, sizeLimit: MAX_ENTRIES + 1, explicitBufferAttributes: bin })
  return r.searchEntries
}

/** Membres d'un groupe : un AD Microsoft découpe les longues listes (« member;range=0-1499 ») ; les tranches suivantes sont demandées. */
async function membersOf(c: LdapLike, e: any): Promise<string[]> {
  const key = Object.keys(e).find((k) => /^member;range=/i.test(k))
  if (!key) return arr(e.member).map(String)
  const out = arr(e[key]).map(String)
  let m = /range=(\d+)-(\d+|\*)$/i.exec(key)
  for (let guard = 0; m && m[2] !== '*' && guard < 1000; guard++) {
    const next = Number(m[2]) + 1
    const r = await c.search(String(e.dn), { scope: 'base', filter: '(objectClass=*)', attributes: [`member;range=${next}-*`] })
    const ent = r.searchEntries[0] ?? {}
    const k = Object.keys(ent).find((x) => /^member;range=/i.test(x))
    if (!k) break
    out.push(...arr(ent[k]).map(String))
    m = /range=(\d+)-(\d+|\*)$/i.exec(k)
  }
  return out
}

function pickAttrs(e: any, allowed: Record<string, number>, stats: PlanStats): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, max] of Object.entries(allowed)) {
    let v = first(e[k])
    if (!v) continue
    if (k === 'homeDrive') v = v.toUpperCase()
    if (!okText(v, max) || (k === 'homeDrive' && !/^[A-Z]:$/.test(v))) { stats.attrsDropped++; continue }
    out[k] = v
  }
  return out
}

export async function collectPlan(c: LdapLike, opts: { includeDisabled: boolean }, now = Date.now()): Promise<{ plan: ImportPlan; stats: PlanStats; computers: PlanComputer[] }> {
  const rd = (await c.search('', { scope: 'base', filter: '(objectClass=*)', attributes: ['defaultNamingContext'] })).searchEntries[0] ?? {}
  const domainDn = first(rd.defaultNamingContext)
  const rdns = splitDn(domainDn)
  if (!rdns.length || !rdns.every((r) => /^dc=[a-z0-9-]{1,63}$/i.test(r))) throw Object.assign(new Error('DN du domaine source inattendu'), { name: 'SourceShape' })
  const realm = rdns.map((r) => r.slice(3)).join('.').toLowerCase()
  const stats: PlanStats = { ous: 0, groups: 0, users: 0, usersDisabledInSource: 0, excluded: { system: 0, machine: 0, disabled: 0, builtinGroups: 0, criticalOus: 0, invalid: 0 },
    defaultContainer: 0, membersDropped: 0, attrsDropped: 0, upnDropped: 0, truncated: false }

  const ouE = await find(c, domainDn, '(objectClass=organizationalUnit)', ['objectGUID', 'ou', 'description', 'isCriticalSystemObject'], ['objectGUID'])
  const userE = await find(c, domainDn, '(&(objectCategory=person)(objectClass=user))',
    ['objectGUID', 'objectSid', 'sAMAccountName', 'cn', 'userPrincipalName', 'userAccountControl', 'primaryGroupID', 'isCriticalSystemObject', 'manager', ...Object.keys(USER_ATTRS)], ['objectGUID', 'objectSid'])
  const groupE = await find(c, domainDn, '(objectClass=group)', ['objectGUID', 'objectSid', 'sAMAccountName', 'cn', 'groupType', 'member', 'isCriticalSystemObject', ...Object.keys(GROUP_ATTRS)], ['objectGUID', 'objectSid'])
  const compE = await find(c, domainDn, '(objectCategory=computer)', ['objectGUID', 'sAMAccountName', 'dNSHostName', 'operatingSystem', 'userAccountControl', 'isCriticalSystemObject'], ['objectGUID'])
  if ([ouE, userE, groupE, compE].some((l) => l.length > MAX_ENTRIES)) { stats.truncated = true; throw Object.assign(new Error('annuaire trop volumineux'), { name: 'Truncated' }) }

  // unités d'organisation retenues, puis rattachement de chaque objet à l'unité retenue la plus proche (sinon : conteneur par défaut)
  const ouByDn = new Map<string, PlanOu>()
  for (const e of ouE) {
    const id = guidHex(buf(e.objectGUID)), name = first(e.ou) || (splitDn(String(e.dn))[0] ?? '').replace(/^ou=/i, '')
    if (first(e.isCriticalSystemObject).toUpperCase() === 'TRUE') { stats.excluded.criticalOus++; continue }
    if (!id || !okName(name)) { stats.excluded.invalid++; continue }
    ouByDn.set(normDn(String(e.dn)), { id, name, parent: null, attrs: pickAttrs(e, { description: 1024 }, stats) })
  }
  const nearestOu = (dn: string): string | null => {
    for (let p = parentOf(dn); p && normDn(p) !== normDn(domainDn); p = parentOf(p)) { const o = ouByDn.get(normDn(p)); if (o) return o.id }
    return null
  }
  for (const [dn, o] of ouByDn) o.parent = nearestOu(dn)
  const placed = (dn: string): string | null => {
    const p = nearestOu(dn)
    if (p === null && normDn(parentOf(dn)) !== normDn(`CN=Users,${domainDn}`)) stats.defaultContainer++   // venu d'ailleurs que du conteneur Users
    return p
  }

  const sams = new Set<string>(), upns = new Set<string>(), idByDn = new Map<string, string>(), idByRid = new Map<number, string>()
  const groups: PlanGroup[] = [], rawMembers = new Map<string, string[]>()
  for (const e of groupE) {
    const id = guidHex(buf(e.objectGUID)), sid = sidString(buf(e.objectSid)), rid = ridOf(sid), gt = Number(first(e.groupType))
    const sam = first(e.sAMAccountName), name = first(e.cn)
    if (first(e.isCriticalSystemObject).toUpperCase() === 'TRUE' || (rid !== null && rid < 1000)) { stats.excluded.system++; continue }
    if (!Number.isInteger(gt) || (gt & 1) !== 0 || !GROUP_TYPES.has(gt)) { stats.excluded.builtinGroups++; continue }
    if (!id || !okSam(sam, 64) || !okName(name) || sams.has(sam.toLowerCase())) { stats.excluded.invalid++; continue }
    sams.add(sam.toLowerCase())
    const g: PlanGroup = { id, sam, name, parent: placed(String(e.dn)), groupType: gt, members: [], attrs: pickAttrs(e, GROUP_ATTRS, stats) }
    groups.push(g)
    idByDn.set(normDn(String(e.dn)), id)
    if (rid !== null) idByRid.set(rid, id)
    rawMembers.set(id, await membersOf(c, e))
  }
  const users: PlanUser[] = [], managerDn = new Map<string, string>(), primary = new Map<string, number>()
  for (const e of userE) {
    const id = guidHex(buf(e.objectGUID)), rid = ridOf(sidString(buf(e.objectSid))), uac = Number(first(e.userAccountControl)) || 0
    const sam = first(e.sAMAccountName), name = first(e.cn)
    if (first(e.isCriticalSystemObject).toUpperCase() === 'TRUE' || (rid !== null && rid < 1000)) { stats.excluded.system++; continue }
    if (sam.endsWith('$') || (uac & (0x0800 | 0x1000 | 0x2000)) !== 0) { stats.excluded.machine++; continue }
    const enabled = (uac & 2) === 0
    if (!enabled && !opts.includeDisabled) { stats.excluded.disabled++; continue }
    if (!id || !okSam(sam, 20) || !okName(name) || sams.has(sam.toLowerCase())) { stats.excluded.invalid++; continue }
    sams.add(sam.toLowerCase())
    let upn = first(e.userPrincipalName).split('@')[0] ?? ''
    if (upn && (!okUpnPrefix(upn) || upns.has(upn.toLowerCase()))) { upn = ''; stats.upnDropped++ }
    if (upn) upns.add(upn.toLowerCase())
    if (!enabled) stats.usersDisabledInSource++
    users.push({ id, sam, name, parent: placed(String(e.dn)), upn, manager: null, sourceEnabled: enabled, attrs: pickAttrs(e, USER_ATTRS, stats) })
    idByDn.set(normDn(String(e.dn)), id)
    if (first(e.manager)) managerDn.set(id, first(e.manager))
    const pg = Number(first(e.primaryGroupID))
    if (Number.isInteger(pg) && pg !== 513) primary.set(id, pg)
  }
  const userIds = new Set(users.map((u) => u.id))
  for (const u of users) {
    const m = managerDn.has(u.id) ? idByDn.get(normDn(managerDn.get(u.id)!)) : undefined
    if (m && userIds.has(m) && m !== u.id) u.manager = m
  }
  for (const g of groups) {
    const set = new Set<string>()
    for (const dn of rawMembers.get(g.id) ?? []) {
      const m = idByDn.get(normDn(dn))
      if (m && m !== g.id) set.add(m); else stats.membersDropped++
    }
    g.members = [...set].sort((a, b) => a.localeCompare(b))
  }
  // groupe principal autre que « Domain Users » : l'appartenance n'apparaît pas dans « member », elle est reprise depuis primaryGroupID
  for (const [uid, rid] of primary) {
    const gid = idByRid.get(rid), g = gid ? groups.find((x) => x.id === gid) : undefined
    if (g && !g.members.includes(uid)) { g.members.push(uid); g.members.sort((a, b) => a.localeCompare(b)) }
  }
  // postes Windows (ni serveurs, ni contrôleurs, ni autres systèmes) : candidats à la bascule ; nom NetBIOS valide seulement
  const computers: PlanComputer[] = []
  for (const e of compE) {
    const id = guidHex(buf(e.objectGUID)), sam = first(e.sAMAccountName).replace(/\$$/, ''), os = first(e.operatingSystem), uac = Number(first(e.userAccountControl)) || 0
    if (!id || first(e.isCriticalSystemObject).toUpperCase() === 'TRUE' || (uac & 0x2000) !== 0 || !/windows/i.test(os) || /server/i.test(os)) continue
    if (!/^[A-Za-z0-9][A-Za-z0-9-]{0,14}$/.test(sam)) continue
    computers.push({ id, sam, dns: first(e.dNSHostName).toLowerCase().slice(0, 255), os: os.slice(0, 128), parent: nearestOu(String(e.dn)), enabled: (uac & 2) === 0 })
  }
  computers.sort((a, b) => a.sam.localeCompare(b.sam))
  const ous = [...ouByDn.values()].sort((a, b) => a.id.localeCompare(b.id))
  groups.sort((a, b) => a.id.localeCompare(b.id))
  users.sort((a, b) => a.id.localeCompare(b.id))
  Object.assign(stats, { ous: ous.length, groups: groups.length, users: users.length })
  return { plan: { version: 1, source: { domainDn: rdns.join(','), realm }, at: now, ous, groups, users }, stats, computers }
}

/** Texte exact déposé pour root ; son empreinte SHA-256 lie l'application à l'aperçu. */
export function planText(plan: ImportPlan): string { return JSON.stringify(plan) }
export const planSha256 = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex')
