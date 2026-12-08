// B1 — rapport de compatibilité d'un Active Directory source (Microsoft ou Samba), première étape de la migration vers le domaine hébergé.
// LECTURE SEULE : liaison LDAPS (certificat vérifié), recherches uniquement, aucune écriture dans la source. Le mot de passe du compte de
// lecture est fourni à chaque rapport et n'est jamais conservé ; seuls des COMPTEURS et des noms d'infrastructure (contrôleurs, autorités,
// partenaires de confiance) sont gardés, jamais un attribut secret (le mot de passe LAPS n'est jamais demandé : seule sa date d'expiration
// indique qu'il existe). Les règles de décision (chemin proposé, constats) sont pures et testées à part (assessReport).
import type { LdapLike } from './ad'

const arr = (x: unknown): any[] => (x === undefined || x === null || x === '' ? [] : Array.isArray(x) ? x : [x])
const first = (x: unknown): string => String(arr(x)[0] ?? '')
// valeur absente = null (et non 0 : « Number('') » vaut 0, ce qui faisait croire à un schéma Exchange ou à un niveau fonctionnel 0)
const int = (x: unknown): number | null => { const v = first(x).trim(); if (!/^-?\d+$/.test(v)) return null; const n = Number(v); return Number.isSafeInteger(n) ? n : null }
const clip = (s: string, n = 120) => s.slice(0, n)
const MAX_ENTRIES = 200_000
const DAY = 86_400_000

/** FILETIME (100 ns depuis 1601) → ms Unix ; null = jamais / illisible. */
function filetime(v: unknown): number | null {
  const s = first(v)
  if (!/^\d{1,20}$/.test(s)) return null
  const n = BigInt(s)
  if (n === 0n || n >= 0x7fffffffffffffffn) return null
  return Number(n / 10000n) - 11644473600000
}

export interface AdRawReport {
  at: number; server: string; source: 'microsoft' | 'samba'
  rootDse: { defaultNamingContext: string; dnsHostName: string; domainLevel: number | null; forestLevel: number | null; dcLevel: number | null; vendor: string }
  schemaVersion: number | null; exchangeSchema: number | null
  dcs: Array<{ name: string; os: string }>
  fsmo: Record<string, string | null>
  users: { total: number; system: number; disabled: number; neverExpire: number; stale: number; withSpn: number; privileged: number; truncated: boolean }
  computers: { total: number; windowsClients: number; activeClients?: number; windowsServers: number; other: number; disabled: number; stale: number; byOs: Record<string, number>; legacyLaps: number; windowsLaps: number; truncated: boolean }
  groups: { total: number; distribution: number; empty: number; maxDepth: number; truncated: boolean }
  ous: number; gpos: number; gpoLinks: number; bitlockerKeys: number; fgpp: number; sites: number; subnets: number
  trusts: Array<{ partner: string; direction: number | null }>
  adcs: { cas: string[]; templates: number }
  dnsZones: number
  unreadable: string[]
}

/** Recherche paginée tolérante : un conteneur absent compte zéro ; un refus est noté (droits insuffisants du compte de lecture). */
async function find(c: LdapLike, base: string, scope: 'sub' | 'base' | 'one', filter: string, attributes: string[], label: string, bad: string[]) {
  try {
    const r = await c.search(base, { scope, filter, attributes, paged: scope !== 'base', sizeLimit: MAX_ENTRIES })
    return r.searchEntries
  } catch (e: any) {
    const t = `${e?.name ?? ''} ${e?.code ?? ''} ${e?.message ?? ''}`
    if (/NoSuchObject|no such object|\b32\b/i.test(t)) return []
    if (/SizeLimit|\b4\b/i.test(t)) { bad.push(`${label}:tronqué`); return [] }
    bad.push(label)
    return []
  }
}

/** Profondeur maximale d'imbrication des groupes (chemins de groupes dans des groupes), avec garde contre les cycles. */
export function nestingDepth(groups: Map<string, string[]>): number {
  const memo = new Map<string, number>()
  const visit = (dn: string, stack: Set<string>): number => {
    if (memo.has(dn)) return memo.get(dn)!
    if (stack.has(dn)) return 0
    stack.add(dn)
    let d = 1
    for (const m of groups.get(dn) ?? []) if (groups.has(m)) d = Math.max(d, 1 + visit(m, stack))
    stack.delete(dn)
    memo.set(dn, d)
    return d
  }
  let max = 0
  for (const dn of groups.keys()) max = Math.max(max, visit(dn, new Set()))
  return max
}

export async function collectReport(c: LdapLike, server: string, now = Date.now()): Promise<AdRawReport> {
  const bad: string[] = []
  const rd = (await find(c, '', 'base', '(objectClass=*)', ['defaultNamingContext', 'configurationNamingContext', 'schemaNamingContext', 'dnsHostName', 'domainFunctionality', 'forestFunctionality', 'domainControllerFunctionality', 'vendorName'], 'rootDSE', bad))[0] ?? {}
  const base = first(rd.defaultNamingContext), conf = first(rd.configurationNamingContext), schema = first(rd.schemaNamingContext)
  if (!base || !conf || !schema) throw Object.assign(new Error('rootDSE illisible'), { name: 'RootDseError' })
  const vendor = clip(first(rd.vendorName))
  const stale = now - 90 * DAY
  const lower = (s: string) => s.toLowerCase()

  const schemaVersion = int((await find(c, schema, 'base', '(objectClass=*)', ['objectVersion'], 'schéma', bad))[0]?.objectVersion)
  const exchangeSchema = int((await find(c, `CN=ms-Exch-Schema-Version-Pt,${schema}`, 'base', '(objectClass=*)', ['rangeUpper'], 'schéma Exchange', bad))[0]?.rangeUpper)

  const owner = async (dn: string, label: string) => {
    const v = first((await find(c, dn, 'base', '(objectClass=*)', ['fSMORoleOwner'], label, bad))[0]?.fSMORoleOwner)
    const m = /CN=NTDS Settings,CN=([^,]+),/i.exec(v)
    return m ? clip(m[1]!, 64) : null
  }
  const fsmo: Record<string, string | null> = {
    pdc: await owner(base, 'rôle PDC'), rid: await owner(`CN=RID Manager$,CN=System,${base}`, 'rôle RID'), infrastructure: await owner(`CN=Infrastructure,${base}`, 'rôle infrastructure'),
    schema: await owner(schema, 'rôle schéma'), naming: await owner(`CN=Partitions,${conf}`, 'rôle d\'attribution des noms'),
  }

  const dcs = (await find(c, base, 'sub', '(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=8192))', ['cn', 'operatingSystem'], 'contrôleurs', bad))
    .slice(0, 64).map((e) => ({ name: clip(first(e.cn), 64), os: clip(first(e.operatingSystem), 80) }))

  // utilisateurs : les comptes système (krbtgt, invité, administrateur intégré…) sont comptés à part
  const users = { total: 0, system: 0, disabled: 0, neverExpire: 0, stale: 0, withSpn: 0, privileged: 0, truncated: false }
  const ue = await find(c, base, 'sub', '(&(objectCategory=person)(objectClass=user))', ['sAMAccountName', 'userAccountControl', 'lastLogonTimestamp', 'servicePrincipalName', 'adminCount', 'isCriticalSystemObject'], 'utilisateurs', bad)
  users.truncated = ue.length >= MAX_ENTRIES
  for (const e of ue) {
    users.total++
    if (first(e.isCriticalSystemObject).toUpperCase() === 'TRUE' || /^(krbtgt|guest|administrator)$/i.test(first(e.sAMAccountName))) users.system++
    const uac = int(e.userAccountControl) ?? 0
    if (uac & 0x2) users.disabled++
    if (uac & 0x10000) users.neverExpire++
    const ll = filetime(e.lastLogonTimestamp)
    if (!(uac & 0x2) && (ll === null || ll < stale)) users.stale++
    if (arr(e.servicePrincipalName).length) users.withSpn++
    if (first(e.adminCount) === '1') users.privileged++
  }

  const computers = { total: 0, windowsClients: 0, activeClients: 0, windowsServers: 0, other: 0, disabled: 0, stale: 0, byOs: {} as Record<string, number>, legacyLaps: 0, windowsLaps: 0, truncated: false }
  const ce = await find(c, base, 'sub', '(objectCategory=computer)', ['operatingSystem', 'userAccountControl', 'lastLogonTimestamp', 'ms-Mcs-AdmPwdExpirationTime', 'msLAPS-PasswordExpirationTime'], 'ordinateurs', bad)
  computers.truncated = ce.length >= MAX_ENTRIES
  for (const e of ce) {
    const uac = int(e.userAccountControl) ?? 0
    if (uac & 0x2000) continue                       // contrôleurs de domaine : listés à part
    computers.total++
    const os = clip(first(e.operatingSystem), 60) || '(inconnu)'
    computers.byOs[os] = (computers.byOs[os] ?? 0) + 1
    if (/windows/i.test(os) && /server/i.test(os)) computers.windowsServers++
    else if (/windows/i.test(os)) { computers.windowsClients++; if (!(uac & 0x2)) computers.activeClients++ }
    else computers.other++
    if (uac & 0x2) computers.disabled++
    const ll = filetime(e.lastLogonTimestamp)
    if (!(uac & 0x2) && (ll === null || ll < stale)) computers.stale++
    if (first(e['ms-Mcs-AdmPwdExpirationTime'])) computers.legacyLaps++
    if (first(e['msLAPS-PasswordExpirationTime'])) computers.windowsLaps++
  }
  if (Object.keys(computers.byOs).length > 30) {   // borne : les systèmes les moins fréquents sont regroupés
    const top = Object.entries(computers.byOs).sort((a, b) => b[1] - a[1])
    computers.byOs = Object.fromEntries([...top.slice(0, 29), ['(autres)', top.slice(29).reduce((n, x) => n + x[1], 0)]])
  }

  const groups = { total: 0, distribution: 0, empty: 0, maxDepth: 0, truncated: false }
  const ge = await find(c, base, 'sub', '(objectCategory=group)', ['distinguishedName', 'groupType', 'member'], 'groupes', bad)
  groups.truncated = ge.length >= MAX_ENTRIES
  const graph = new Map<string, string[]>()
  for (const e of ge) {
    groups.total++
    const gt = int(e.groupType) ?? 0
    if (!(gt & 0x80000000)) groups.distribution++
    const members = arr(e.member).map((m) => lower(String(m)))
    if (!members.length) groups.empty++
    graph.set(lower(first(e.distinguishedName) || String(e.dn ?? '')), members)
  }
  groups.maxDepth = nestingDepth(graph)

  const ous = await find(c, base, 'sub', '(objectCategory=organizationalUnit)', ['gPLink'], 'unités d\'organisation', bad)
  const root = (await find(c, base, 'base', '(objectClass=*)', ['gPLink'], 'domaine', bad))[0]
  const gpoLinks = [...ous, ...(root ? [root] : [])].reduce((n, e) => n + (first(e.gPLink).match(/\[LDAP:\/\//gi)?.length ?? 0), 0)
  const gpos = (await find(c, `CN=Policies,CN=System,${base}`, 'one', '(objectClass=groupPolicyContainer)', ['cn'], 'stratégies de groupe', bad)).length
  const bitlockerKeys = (await find(c, base, 'sub', '(objectClass=msFVE-RecoveryInformation)', ['cn'], 'clés BitLocker', bad)).length
  const fgpp = (await find(c, `CN=Password Settings Container,CN=System,${base}`, 'one', '(objectClass=msDS-PasswordSettings)', ['cn'], 'stratégies de mot de passe', bad)).length
  const trusts = (await find(c, `CN=System,${base}`, 'one', '(objectClass=trustedDomain)', ['trustPartner', 'trustDirection'], 'approbations', bad))
    .slice(0, 32).map((e) => ({ partner: clip(first(e.trustPartner), 253), direction: int(e.trustDirection) }))
  const sites = (await find(c, `CN=Sites,${conf}`, 'one', '(objectClass=site)', ['cn'], 'sites', bad)).length
  const subnets = (await find(c, `CN=Subnets,CN=Sites,${conf}`, 'one', '(objectClass=subnet)', ['cn'], 'sous-réseaux', bad)).length
  const pki = `CN=Public Key Services,CN=Services,${conf}`
  const cas = (await find(c, `CN=Enrollment Services,${pki}`, 'one', '(objectClass=pKIEnrollmentService)', ['cn'], 'autorités AD CS', bad)).slice(0, 16).map((e) => clip(first(e.cn), 64))
  const templates = (await find(c, `CN=Certificate Templates,${pki}`, 'one', '(objectClass=pKICertificateTemplate)', ['cn'], 'modèles de certificats', bad)).length
  let dnsZones = 0
  for (const nc of [`DC=DomainDnsZones,${base}`, `DC=ForestDnsZones,${base}`, `CN=MicrosoftDNS,CN=System,${base}`])
    dnsZones += (await find(c, nc, 'sub', '(objectClass=dnsZone)', ['name'], 'zones DNS', bad)).filter((e) => !/^(RootDNSServers|\.\.TrustAnchors)$/i.test(first(e.name))).length

  return {
    at: now, server: clip(server, 200), source: /samba/i.test(vendor) ? 'samba' : 'microsoft',
    rootDse: { defaultNamingContext: clip(base, 300), dnsHostName: clip(first(rd.dnsHostName), 253), domainLevel: int(rd.domainFunctionality), forestLevel: int(rd.forestFunctionality), dcLevel: int(rd.domainControllerFunctionality), vendor },
    schemaVersion, exchangeSchema, dcs, fsmo, users, computers, groups, ous: ous.length, gpos, gpoLinks, bitlockerKeys, fgpp, sites, subnets, trusts, adcs: { cas, templates }, dnsZones,
    unreadable: [...new Set(bad)].slice(0, 30),
  }
}

// ---- Évaluation (pure) ----
export type Path = 'join' | 'join_trial' | 'new_domain'
export type AdSeverity = 'blocker' | 'warning' | 'info'
export interface AdFinding { code: string; severity: AdSeverity; values?: Record<string, string | number> }
export interface AdAssessment { path: Path; alternatives: Path[]; levelName: string; findings: AdFinding[]; waves: { clients: number; pilot: number; waves: number; perWave: number } }
const LEVEL_NAMES: Record<number, string> = { 2: '2003', 3: '2008', 4: '2008 R2', 5: '2012', 6: '2012 R2', 7: '2016', 10: '2025' }

/** Chemin proposé et constats. Le chemin n'est qu'une PROPOSITION : l'administrateur décide (étude §3bis). */
export function assessReport(r: AdRawReport): AdAssessment {
  const lvl = Math.min(r.rootDse.domainLevel ?? 99, r.rootDse.forestLevel ?? 99)
  const f: AdFinding[] = []
  let path: Path, alternatives: Path[]
  if (r.source === 'samba') { path = 'join'; alternatives = ['new_domain']; f.push({ code: 'source_samba', severity: 'info' }) }
  else if (lvl <= 6) { path = 'join'; alternatives = ['new_domain']; f.push({ code: 'level_joinable', severity: 'info', values: { level: LEVEL_NAMES[lvl] ?? String(lvl) } }) }
  // niveau 2016 (Windows Server 2016 à 2022) : jonction avec « ad dc functional level = 2016 » (Samba 4.19 n'en met en œuvre qu'une partie)
  else if (lvl === 7) { path = 'join'; alternatives = ['new_domain']; f.push({ code: 'level_2016', severity: 'warning' }) }
  else { path = 'new_domain'; alternatives = []; f.push({ code: 'level_unsupported', severity: 'warning', values: { level: LEVEL_NAMES[lvl] ?? String(lvl) } }) }

  if (r.exchangeSchema !== null) f.push({ code: 'exchange', severity: 'blocker', values: { version: r.exchangeSchema } })
  if (r.trusts.length) f.push({ code: 'trusts', severity: 'warning', values: { n: r.trusts.length, partners: r.trusts.map((t) => t.partner).join(', ') } })
  if (r.computers.legacyLaps + r.computers.windowsLaps) f.push({ code: 'laps', severity: 'warning', values: { n: r.computers.legacyLaps + r.computers.windowsLaps } })
  if (r.bitlockerKeys) f.push({ code: 'bitlocker', severity: 'warning', values: { n: r.bitlockerKeys } })
  if (r.fgpp) f.push({ code: 'fgpp', severity: 'warning', values: { n: r.fgpp } })
  if (r.adcs.cas.length) f.push({ code: 'adcs', severity: 'info', values: { cas: r.adcs.cas.join(', '), templates: r.adcs.templates } })
  // jonction à un AD Microsoft : SYSVOL (DFS-R) n'est pas répliqué vers Samba ; le dernier contrôleur Windows ne se retire pas « proprement »
  // (Windows cherche un autre hôte des partitions DNS par le localisateur, et Samba ne s'y annonce pas) : retrait forcé puis nettoyage
  if (path === 'join' && r.source !== 'samba') {
    f.push({ code: 'dfsr_sysvol', severity: 'warning' })
    f.push({ code: 'last_dc_forced', severity: 'info' })
    if (r.adcs.cas.length) f.push({ code: 'adcs_on_dc', severity: 'warning' })
  }
  if (path !== 'join') f.push({ code: 'passwords_reset', severity: 'warning', values: { n: Math.max(0, r.users.total - r.users.system - r.users.disabled) } })
  if (path !== 'join' && r.gpos > 2) f.push({ code: 'gpos_recreate', severity: 'warning', values: { n: r.gpos, links: r.gpoLinks } })
  else if (r.gpos) f.push({ code: 'gpos', severity: 'info', values: { n: r.gpos, links: r.gpoLinks } })
  if (r.users.withSpn) f.push({ code: 'service_accounts', severity: 'warning', values: { n: r.users.withSpn } })
  if (r.groups.maxDepth > 5) f.push({ code: 'deep_nesting', severity: 'info', values: { depth: r.groups.maxDepth } })
  if (r.computers.other) f.push({ code: 'non_windows', severity: 'info', values: { n: r.computers.other } })
  if (r.computers.windowsServers) f.push({ code: 'member_servers', severity: 'warning', values: { n: r.computers.windowsServers } })
  if (r.computers.stale || r.users.stale) f.push({ code: 'stale', severity: 'info', values: { computers: r.computers.stale, users: r.users.stale } })
  if (r.sites > 1) f.push({ code: 'sites', severity: 'info', values: { n: r.sites } })
  if (r.dcs.length) f.push({ code: 'dcs', severity: 'info', values: { n: r.dcs.length, list: r.dcs.map((d) => `${d.name} (${d.os || '?'})`).join(', ') } })
  if (r.unreadable.length) f.push({ code: 'unreadable', severity: 'warning', values: { what: r.unreadable.join(', ') } })
  if (r.users.truncated || r.computers.truncated || r.groups.truncated) f.push({ code: 'truncated', severity: 'warning' })

  // bascule lissée : un groupe pilote (10 %, au moins 2 postes), puis des vagues de 10 postes au plus
  // postes Windows ACTIFS : un serveur ou une machine Linux désactivé ne retire aucun poste (rapports anciens : ancienne estimation)
  const clients = r.computers.activeClients ?? Math.max(0, r.computers.windowsClients - r.computers.disabled)
  const pilot = clients === 0 ? 0 : Math.min(clients, Math.max(2, Math.ceil(clients * 0.1)))
  const perWave = 10
  const waves = clients === 0 ? 0 : 1 + Math.ceil(Math.max(0, clients - pilot) / perWave)
  const order: Record<AdSeverity, number> = { blocker: 0, warning: 1, info: 2 }
  f.sort((a, b) => order[a.severity] - order[b.severity])
  return { path, alternatives, levelName: LEVEL_NAMES[lvl] ?? String(lvl), findings: f, waves: { clients, pilot, waves, perWave } }
}
