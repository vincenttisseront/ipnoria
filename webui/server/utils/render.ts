// Générateurs de configuration : BIND (options, zones, RPZ) et Kea DHCPv4, avec validation par les
// binaires réels (named-checkzone, named-checkconf, kea-dhcp4 -t) avant tout déploiement.
import { dedupeBlocked } from './filterdedupe'
import { byCodeUnit } from './text'
import { execFile } from 'node:child_process'
import { constants, promises as fs } from 'node:fs'
import { basename, dirname, join } from 'node:path'
import { tmpdir } from 'node:os'
import { createHash } from 'node:crypto'
import { cfg } from './config'
import { renderZone } from './dns'
import type { RecInfo, ZoneInfo } from './dns'
import { cidrContainsCidr, isValidDnsName, parseCidr } from './net'
import type { ViewInfo } from './views'

export const ZONES_DIR = '@ZONESDIR@'

export interface DnsSettings {
  listenOn: string[]; allowRecursion: string[]; allowQuery: string[]; forwarders: string[]
  dnssecValidation: 'auto' | 'no'; queryLog: boolean; ddnsKeyFile: string
  rpzEnabled: boolean; rpzZone: string; rpzAction: 'nxdomain' | 'nodata' | 'sinkhole'; sinkhole4: string; sinkhole6: string
  /** Limitation de débit des réponses (RRL) : désactivée par défaut ; « log-only » journalise sans rien bloquer (essai à blanc). */
  rrlEnabled: boolean; rrlResponsesPerSecond: number; rrlWindow: number; rrlSlip: number; rrlLogOnly: boolean; rrlExempt: string[]
  /** Domaine Kerberos configuré par root (ddibuntu-ad) : jamais saisi ici, relu de son état publié. Vide = aucune mise à jour sécurisée possible. */
  kerberosRealm?: string
  /** Adresses que le BIND ne doit pas écouter (adresse dédiée du contrôleur de domaine Samba AD, réservée dans la console) : jamais saisies ici. */
  listenExclude?: string[]
  /** B4 : domaine hébergé par les contrôleurs Samba AD réservés dans la console (jamais saisi ici) : zone de renvoi gérée vers eux. */
  hostedDomain?: { realm: string; forwarders: string[] }
}
export const DNS_DEFAULTS: DnsSettings = {
  listenOn: [], allowRecursion: ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'], allowQuery: [], forwarders: [],
  dnssecValidation: 'auto', queryLog: true, ddnsKeyFile: '/etc/bind/ddi-ddns.key',
  rpzEnabled: false, rpzZone: 'rpz.ddibuntu.local', rpzAction: 'nxdomain', sinkhole4: '0.0.0.0', sinkhole6: '::',
  rrlEnabled: false, rrlResponsesPerSecond: 20, rrlWindow: 15, rrlSlip: 2, rrlLogOnly: true, rrlExempt: ['127.0.0.0/8', '::1'],
}
const acl = (l: string[], fallback = 'any') => (l.length ? l.map((x) => `${x};`).join(' ') : `${fallback};`)

export interface ZoneRow extends ZoneInfo {
  type: 'primary' | 'secondary' | 'forward'; masters: string[]; forwarders: string[]; allow_transfer: string[]
  ddns_enabled: boolean; disabled: boolean; ddns_secure?: 'ms-self' | 'krb5-self' | 'both' | null
  /** Nom de la vue (null = pas de vue : tant qu'aucune vue n'existe, la configuration est celle d'avant les vues). */
  view?: string | null
}

export function renderNamedOptions(s: DnsSettings, anyDdns: boolean): string {
  const l = [
    '// Généré par Ipnoria — ne pas modifier à la main.',
    anyDdns ? `include "${s.ddnsKeyFile}";` : '',
    'options {',
    '  directory "/var/cache/bind";',
    // « !adresse; » en tête : le contrôleur de domaine hébergé garde le port 53 de son adresse (le premier élément qui correspond l'emporte)
    `  listen-on { ${(s.listenExclude ?? []).map((x) => `!${x}; `).join('')}${acl(s.listenOn)} };`,
    `  listen-on-v6 { any; };`,
    '  recursion yes;',
    `  allow-recursion { ${acl(s.allowRecursion, 'none')} };`,
    `  allow-query { ${acl(s.allowQuery)} };`,
    // BIND autorise par défaut le transfert de zone à tout le monde : refusé partout, sauf liste explicite par zone (et clé TSIG du cluster, ajoutée par root)
    '  allow-transfer { none; };',
    s.forwarders.length ? `  forwarders { ${acl(s.forwarders)} };` : '',
    `  dnssec-validation ${s.dnssecValidation};`,
    // la zone du domaine AD n'est pas signée et son nom n'existe pas (ou n'est pas délégué) dans le DNS public : sans cette exception, la
    // validation peut rejeter les réponses renvoyées par les contrôleurs (SERVFAIL). Limité au SEUL domaine hébergé.
    s.dnssecValidation === 'auto' && hostedFor(s) ? `  validate-except { "${hostedFor(s)!.realm}"; };` : '',
    '  check-names primary warn;',
    // sans « querylog yes », BIND n'écrit AUCUNE requête dans le canal de journalisation déclaré plus bas
    s.queryLog ? '  querylog yes;' : '  querylog no;',
    // une seule ligne : ddibuntu-reload (et la transformation du secondaire) relisent ce fichier ligne à ligne
    s.rrlEnabled ? `  rate-limit { responses-per-second ${s.rrlResponsesPerSecond}; window ${s.rrlWindow}; slip ${s.rrlSlip}; log-only ${s.rrlLogOnly ? 'yes' : 'no'};${s.rrlExempt.length ? ` exempt-clients { ${acl(s.rrlExempt)} };` : ''} };` : '',
    // les règles d'abord : BIND s'arrête à la première zone qui répond. « min-update-interval 1 » : sans lui, une nouvelle version n'est lue qu'une fois par minute
    s.rpzEnabled ? `  response-policy { zone "${rulesZone(s.rpzZone)}" policy given; zone "${s.rpzZone}" policy given; } min-update-interval 1 qname-wait-recurse no;` : '',
    '};',
    s.queryLog ? 'logging {\n  channel ddi_queries { file "/var/log/named/query.log" versions 3 size 50m; severity info; print-time iso8601-utc; };\n  category queries { ddi_queries; };\n  category rpz { ddi_queries; };\n  category rpz-passthru { ddi_queries; };\n};' : '',
  ]
  return l.filter(Boolean).join('\n') + '\n'
}

/** Octrois « update-policy » d'une zone : la clé DDNS (si activée) et, quand root a configuré un domaine Kerberos, les mises à jour sécurisées des clients. */
export function secureGrants(z: Pick<ZoneRow, 'ddns_enabled' | 'ddns_secure'>, realm: string): string[] {
  if (!z.ddns_secure || !/^[A-Z0-9]([A-Z0-9.-]{0,60}[A-Z0-9])?$/.test(realm)) return []
  const g: string[] = []
  if (z.ddns_enabled) g.push('grant ddi-ddns zonesub ANY')
  if (z.ddns_secure === 'ms-self' || z.ddns_secure === 'both') g.push(`grant ${realm} ms-self . A AAAA`)
  if (z.ddns_secure === 'krb5-self' || z.ddns_secure === 'both') g.push(`grant ${realm} krb5-self . A AAAA`)
  return g
}

/** Nom du fichier de zone : « db.<zone> » sans vue ; « db.<vue>.<zone> » avec vues (une même zone peut exister dans plusieurs vues ; un nom de vue ne contient pas de point). */
export const zoneBase = (z: Pick<ZoneRow, 'name' | 'view'>): string => `db.${z.view ? z.view + '.' : ''}${z.name.replace(/\.$/, '')}`

/**
 * Filtrage en deux zones de politique de réponse : les listes de blocage (des centaines de milliers de domaines) et, devant, les règles saisies.
 * Une règle ajoutée ne fait ainsi réécrire et relire qu'une petite zone. Fichiers : « db.rpz » / « db.rpzr » sans vue, « db.rpz-<vue> » / « db.rpzr-<vue> » avec vues.
 */
export const rpzBase = (view?: string): string => (view ? `db.rpz-${view}` : 'db.rpz')
export const rulesBase = (view?: string): string => (view ? `db.rpzr-${view}` : 'db.rpzr')
export const rulesZone = (rpzZone: string): string => `rules.${rpzZone}`

/** Domaine hébergé à renvoyer : nom valide et au moins une adresse de contrôleur (IPv4) ; sinon rien. */
function hostedFor(s: DnsSettings): { realm: string; forwarders: string[] } | null {
  const h = s.hostedDomain
  if (!h) return null
  const realm = h.realm.replace(/\.$/, '').toLowerCase(), fw = h.forwarders.filter((a) => /^\d{1,3}(\.\d{1,3}){3}$/.test(a))
  return isValidDnsName(realm, false) && fw.length ? { realm, forwarders: fw } : null
}
/** Zone de renvoi gérée vers les contrôleurs du domaine hébergé, sauf si une zone du même nom est déjà gérée dans Ipnoria (dans cette vue). */
export function hostedZoneLine(zones: Pick<ZoneRow, 'name' | 'view' | 'disabled'>[], s: DnsSettings, view?: string): string | null {
  const h = hostedFor(s)
  if (!h) return null
  if (zones.some((z) => !z.disabled && z.name.replace(/\.$/, '').toLowerCase() === h.realm && (view === undefined || z.view === view))) return null
  return `zone "${h.realm}" { type forward; forward only; forwarders { ${acl(h.forwarders)} }; };`
}

function zoneStatement(z: ZoneRow, s: DnsSettings): string | null {
  if (z.disabled) return null
  const n = z.name.replace(/\.$/, '')
  if (!isValidDnsName(n, false) && !/^[a-z0-9_-]+$/i.test(n)) return null
  const file = `${ZONES_DIR}/${zoneBase(z)}`
  if (z.type === 'primary') {
    const props = [`type primary;`, `file "${file}";`, 'notify yes;']
    if (z.allow_transfer.length) props.push(`allow-transfer { ${acl(z.allow_transfer)} };`)
    const grants = secureGrants(z, s.kerberosRealm ?? '')
    // « allow-update » et « update-policy » s'excluent dans BIND : la clé DDNS (Kea) devient alors un octroi de la politique
    if (grants.length) props.push(`update-policy { ${grants.join('; ')}; };`)
    else if (z.ddns_enabled) props.push('allow-update { key "ddi-ddns"; };')
    return `zone "${n}" { ${props.join(' ')} };`
  }
  if (z.type === 'secondary') return `zone "${n}" { type secondary; primaries { ${acl(z.masters)} }; file "${file}"; };`
  return `zone "${n}" { type forward; forward only; forwarders { ${acl(z.forwarders)} }; };`
}

/**
 * Sans vue : une zone par ligne. Avec vues : chaque vue ouvre un bloc dont l'en-tête tient sur des lignes de forme fixe (ddibuntu-reload les relit
 * ligne à ligne pour dériver le secondaire), les zones restent une par ligne, à la marge, et le bloc se ferme par « }; ».
 */
export function renderNamedZones(zones: ZoneRow[], s: DnsSettings, views: ViewInfo[] = []): string {
  const out: string[] = ['// Généré par Ipnoria — ne pas modifier à la main.']
  const rpzFor = (view?: string) => [[rulesZone(s.rpzZone), rulesBase(view)], [s.rpzZone, rpzBase(view)]].map(([z, f]) => `zone "${z}" { type primary; file "${ZONES_DIR}/${f}"; allow-query { none; }; };`)
  if (!views.length) {
    for (const z of zones) { const l = zoneStatement(z, s); if (l) out.push(l) }
    const h = hostedZoneLine(zones, s); if (h) out.push(h)
    if (s.rpzEnabled) out.push(...rpzFor())
    return out.join('\n') + '\n'
  }
  for (const v of [...views].sort((a, b) => a.position - b.position)) {
    out.push(`view "${v.name}" {`, `  match-clients { ${acl(v.match_clients, 'none')} };`)
    if (v.match_destinations.length) out.push(`  match-destinations { ${acl(v.match_destinations)} };`)
    // « recursion no » avec le « allow-recursion » global donne un avertissement de BIND : la liste est vidée pour cette vue
    out.push(v.recursion ? '  recursion yes;' : '  recursion no;', ...(v.recursion ? [] : ['  allow-recursion { none; };']))
    for (const z of zones) if (z.view === v.name) { const l = zoneStatement(z, s); if (l) out.push(l) }
    // renvoi du domaine hébergé : seulement dans les vues récursives (sans récursion, BIND ne renvoie rien)
    if (v.recursion) { const h = hostedZoneLine(zones, s, v.name); if (h) out.push(h) }
    // les zones de politique de réponse (filtrage) doivent exister dans CHAQUE vue ; un fichier par vue (le secondaire ne peut pas écrire deux zones dans le même fichier)
    if (s.rpzEnabled) out.push(...rpzFor(v.name))
    out.push('};')
  }
  return out.join('\n') + '\n'
}

export interface RpzOptions { zone: string; serial: number; action: 'nxdomain' | 'nodata' | 'sinkhole'; sinkhole4?: string; sinkhole6?: string }
/** En-tête d'une zone de filtrage : quatre lignes, le numéro de série dans la troisième. */
export const rpzHead = (o: RpzOptions): string => `$ORIGIN ${o.zone}.\n$TTL 300\n@ IN SOA localhost. root.localhost. ( ${o.serial} 3600 600 86400 300 )\n@ IN NS localhost.\n`
/** Lignes d'un domaine bloqué (lui et ses sous-domaines). */
export function rpzLines(o: RpzOptions): (d: string) => string[] {
  const a = o.sinkhole4 ?? '0.0.0.0', aaaa = o.sinkhole6 ?? '::', rhs = o.action === 'nodata' ? '*.' : '.'
  return o.action === 'sinkhole' ? (d) => [`${d} IN A ${a}`, `*.${d} IN A ${a}`, `${d} IN AAAA ${aaaa}`, `*.${d} IN AAAA ${aaaa}`] : (d) => [`${d} IN CNAME ${rhs}`, `*.${d} IN CNAME ${rhs}`]
}
/** Petite zone de filtrage, construite en mémoire (règles saisies). Celle des listes de blocage passe par rpz-lists.ts. */
export function renderRpz(opts: RpzOptions, blocked: Iterable<string>, allowed: Iterable<string>): string {
  const allow = new Set(allowed)
  const lines = [rpzHead(opts).trimEnd()], target = rpzLines(opts)
  for (const d of allow) lines.push(`${d} IN CNAME rpz-passthru.`, `*.${d} IN CNAME rpz-passthru.`)
  for (const d of dedupeBlocked(blocked, allow)) lines.push(...target(d))   // une seule référence par domaine ; un sous-domaine d'un domaine déjà bloqué n'a pas de ligne
  return lines.join('\n') + '\n'
}

export interface KeaScope {
  id: number; cidr: string; enabled: boolean; leaseTime: number
  options: { routers?: string[]; dnsServers?: string[]; domainName?: string; domainSearch?: string[]; ntpServers?: string[]; tftpServer?: string; bootFile?: string; custom?: Array<{ code: number; name: string; type: string; value: string }> }
  pools: Array<{ start: string; end: string }>
  reservations: Array<{ mac: string; ip: string; hostname: string | null }>
}
export interface KeaSettings { interfaces: string[]; ddns: boolean; socket: string; hostedDomain?: boolean; hostedNtp?: boolean; lease: { type: 'memfile' | 'postgresql'; name: string; user?: string; password?: string; host?: string }; globalOptions: KeaScope['options'] }
export const KEA_DEFAULTS: KeaSettings = { interfaces: ['*'], ddns: false, hostedDomain: false, hostedNtp: false, socket: '/run/kea/kea4-ctrl-socket', lease: { type: 'postgresql', name: 'ddibuntu', user: 'kea', host: '127.0.0.1' }, globalOptions: {} }

/** Domaine hébergé par Ipnoria : ses réseaux clients (ceux des contrôleurs) et les adresses des contrôleurs. */
export interface HostedDhcp { realm: string; nets: string[]; controllers: string[] }
const filled = (o: KeaScope['options']) => Object.fromEntries(Object.entries(o ?? {}).filter(([, v]) => v !== undefined && v !== '' && !(Array.isArray(v) && !v.length))) as KeaScope['options']
/** Valeurs par défaut d'une étendue incluse dans un réseau du domaine hébergé : nom de domaine et suffixe de recherche (et, au choix, l'heure des contrôleurs). Toujours sous les options globales et celles de l'étendue. */
export function hostedDhcpDefaults(h: HostedDhcp | null | undefined, cidr: string, ntp: boolean): KeaScope['options'] {
  if (!h) return {}
  const c = parseCidr(cidr)
  if (!c || !h.nets.some((n) => { const o = parseCidr(n); return !!o && o.v === c.v && cidrContainsCidr(o, c) })) return {}
  const realm = h.realm.toLowerCase()
  return { domainName: realm, domainSearch: [realm], ...(ntp && h.controllers.length ? { ntpServers: h.controllers.slice(0, 8) } : {}) }
}

/** Réservations d'une étendue au format de Kea ; seule forme utilisée (rendu complet et application en direct). */
export const keaReservations = (list: KeaScope['reservations']) => list.map((r) => ({ 'hw-address': r.mac, 'ip-address': r.ip, ...(r.hostname ? { hostname: r.hostname } : {}) }))

export function renderKea(s: KeaSettings, scopes: KeaScope[], classes: any[] = [], hosted?: HostedDhcp | null): string {
  const defs: any[] = []
  const subnets = scopes.filter((x) => x.enabled).map((sc) => {
    const o = { ...(s.hostedDomain ? hostedDhcpDefaults(hosted, sc.cidr, !!s.hostedNtp) : {}), ...filled(s.globalOptions), ...filled(sc.options) } as KeaScope['options']
    const od: any[] = []
    const add = (name: string, data: string | undefined) => { if (data) od.push({ name, data }) }
    add('routers', o.routers?.join(', ')); add('domain-name-servers', o.dnsServers?.join(', ')); add('domain-name', o.domainName)
    add('domain-search', o.domainSearch?.join(', ')); add('ntp-servers', o.ntpServers?.join(', '))
    add('tftp-server-name', o.tftpServer); add('boot-file-name', o.bootFile)
    for (const c of o.custom ?? []) {
      if (!defs.some((d) => d.code === c.code)) defs.push({ name: c.name, code: c.code, type: c.type, space: 'dhcp4' })
      od.push({ name: c.name, data: c.value })
    }
    return {
      id: sc.id, subnet: sc.cidr, 'valid-lifetime': sc.leaseTime,
      pools: sc.pools.map((p) => ({ pool: `${p.start} - ${p.end}` })),
      'option-data': od,
      reservations: keaReservations(sc.reservations),
    }
  })
  const lease: any = s.lease.type === 'memfile'
    ? { type: 'memfile', persist: true, name: s.lease.name }
    : { type: 'postgresql', name: s.lease.name, user: s.lease.user, password: s.lease.password ?? '', host: s.lease.host ?? '127.0.0.1' }
  const conf = {
    Dhcp4: {
      'interfaces-config': { interfaces: s.interfaces },
      'control-socket': { 'socket-type': 'unix', 'socket-name': s.socket },
      'lease-database': lease,
      'valid-lifetime': 86400,
      authoritative: true,
      ...(s.ddns ? { 'dhcp-ddns': { 'enable-updates': true } } : {}),
      ...(defs.length ? { 'option-def': defs } : {}),
      ...(classes.length ? { 'client-classes': classes } : {}),
      subnet4: subnets,
      loggers: [{ name: 'kea-dhcp4', output_options: [{ output: 'stdout' }], severity: 'INFO' }],
    },
  }
  return JSON.stringify(conf, null, 2) + '\n'
}

// ---- Fichiers, validation, déploiement ----
/** « big » : fichier trop gros pour être tenu en mémoire (zone des listes de blocage). « content » n'en a que les premières lignes ; « file » est le contenu
 *  complet, sur le disque, absent quand seule l'empreinte est demandée. */
export interface OutFile { path: string; content: string; mode: number; kind: 'zone' | 'named' | 'kea' | 'rpz'; big?: { sum: string; lines: number; file?: string } }
const bigFile = (f: OutFile): string => { if (!f.big?.file) throw new Error(`${f.path} : contenu non écrit`); return f.big.file }
/** « hints » : diagnostics lisibles tirés de la sortie de named-checkzone (la console les traduit). */
export interface CheckHint { code: 'ns_no_address'; names: string[] }
export interface CheckResult { name: string; ok: boolean | null; output: string; note?: 'deferred'; hints?: CheckHint[] }

/** NS dont la cible est dans la zone mais sans A/AAAA : BIND refuse alors de charger la zone (courant après une reprise depuis Active Directory : NS périmés). */
export function checkHints(output: string): CheckHint[] {
  const names = [...output.matchAll(/NS '([^']{1,255})' has no address records/g)].map((m) => m[1]!)
  return names.length ? [{ code: 'ns_no_address', names: [...new Set(names)].slice(0, 20) }] : []
}

export function zoneFile(z: ZoneRow, records: RecInfo[]): OutFile {
  return { path: `zones/${zoneBase(z)}`, content: renderZone(z, records), mode: 0o644, kind: 'zone' }
}

const sub = (t: string, zonesDir: string) => t.split(ZONES_DIR).join(zonesDir)
function run(bin: string, args: string[], timeout = 60_000): Promise<{ code: number | null; out: string; missing: boolean }> {
  return new Promise((resolve) => {
    execFile(bin, args, { timeout, maxBuffer: 4 * 1024 * 1024 }, (err: any, stdout, stderr) => {
      if (err?.code === 'ENOENT') return resolve({ code: null, out: 'binaire absent', missing: true })
      resolve({ code: err ? (typeof err.code === 'number' ? err.code : 1) : 0, out: `${stdout}${stderr}`.trim().slice(0, 4000), missing: false })
    })
  })
}

/** Valide l'ensemble des fichiers dans un dossier temporaire avec les outils officiels. */
export async function validateFiles(files: OutFile[]): Promise<CheckResult[]> {
  const c = cfg()
  const dir = await fs.mkdtemp(join(tmpdir(), 'ddi-check-'))
  const results: CheckResult[] = []
  try {
    const zdir = join(dir, 'zones')
    await fs.mkdir(zdir, { recursive: true })
    for (const f of files) {
      if (f.big) continue   // déjà sur le disque : contrôlé là où il est
      const p = join(dir, f.path)
      await fs.mkdir(dirname(p), { recursive: true })
      await fs.writeFile(p, sub(f.content, zdir))
    }
    const checked = new Set<string>()
    for (const f of files.filter((x) => x.kind === 'zone' || x.kind === 'rpz')) {
      const m = f.content.match(/^\$ORIGIN (\S+?)\.?$/m)
      const zone = m ? m[1]! : 'unknown'
      const p = f.big ? bigFile(f) : join(dir, f.path)
      const same = f.kind === 'rpz' && !f.big ? f.content : p   // filtrage : le même contenu pour chaque vue, contrôlé une fois
      if (checked.has(same)) continue
      checked.add(same)
      const r = await run(c.namedCheckzone, ['-k', 'warn', zone, p], f.big ? 600_000 : 60_000)   // plusieurs millions de domaines : 25 s sur une bonne machine, bien plus sur une petite
      const hints = r.code === 0 ? [] : checkHints(r.out)
      results.push({ name: `named-checkzone ${zone}`, ok: r.missing ? null : r.code === 0, output: r.out, ...(hints.length ? { hints } : {}) })
    }
    const named = files.filter((x) => x.kind === 'named')
    if (named.length) {
      const key = join(dir, 'ddi-ddns.key')
      await fs.writeFile(key, 'key "ddi-ddns" { algorithm hmac-sha256; secret "c2VjcmV0LWRlLXRlc3Qtc2VjcmV0LWRlLXRlc3Q="; };\n')
      const wrapper = join(dir, 'named.conf')
      const body = named.map((f) => sub(f.content, zdir).replace(/include "[^"]*\.key";/, `include "${key}";`).replace(/^([ \t]*directory )"[^"]*";/m, `$1"${dir}";`)).join('\n')
      await fs.writeFile(wrapper, body)
      const r = await run(c.namedCheckconf, [wrapper])
      results.push({ name: 'named-checkconf', ok: r.missing ? null : r.code === 0, output: r.out })
    }
    for (const f of files.filter((x) => x.kind === 'kea')) {
      const p = join(dir, f.path)
      // la validation n'ouvre pas la vraie base : on teste la même configuration avec un fichier de baux local
      const testConf = JSON.parse(f.content)
      testConf.Dhcp4['lease-database'] = { type: 'memfile', persist: false }
      testConf.Dhcp4['control-socket']['socket-name'] = join(dir, 'kea.sock')
      await fs.writeFile(p, JSON.stringify(testConf))
      const r = await run(c.keaDhcp4, ['-t', p])
      // Le profil AppArmor d'Ubuntu n'autorise Kea à lire que /etc/kea : hors de là, « -t » échoue sans juger la configuration.
      // Verdict inconnu (null) plutôt que faux : ddibuntu-reload (root) refait la vérification, depuis /etc/kea.
      const blocked = r.code !== 0 && /Unable to open file/.test(r.out)
      results.push({ name: 'kea-dhcp4 -t', ok: r.missing || blocked ? null : r.code === 0, output: blocked ? '' : r.out, ...(blocked ? { note: 'deferred' as const } : {}) })
    }
  } finally {
    await fs.rm(dir, { recursive: true, force: true })
  }
  return results
}

/** Écriture atomique (fichier temporaire puis renommage). Les fichiers de secrets sont en 0640. */
/** Contenu servant à l'empreinte : la zone RPZ porte un numéro de série tiré de l'horloge et son ordre n'est pas garanti, ils ne comptent pas comme un changement. */
function canonical(f: Pick<OutFile, 'kind'>, content: string): string {
  if (f.kind !== 'rpz') return content
  const l = content.split('\n')
  return [...l.slice(0, 4).map((x) => x.replace(/\(\s*\d+\s/, '( 0 ')), ...l.slice(4).sort(byCodeUnit)].join('\n')
}
/** Empreinte d'un fichier DÉJÀ déposé (chemins des zones remplacés) : même calcul que celle mémorisée au déploiement. */
export const depositedSum = (kind: OutFile['kind'], content: string) => createHash('sha256').update(canonical({ kind }, content)).digest('hex')
const sumOf = (f: OutFile, zdir: string) => depositedSum(f.kind, sub(f.content, zdir))
/** Empreinte (sha256) de chaque fichier tel qu'il serait déployé : sert à savoir si la configuration a réellement changé. */
export function fileSums(files: OutFile[], target: string, runtimeZonesDir?: string): Record<string, string> {
  const zdir = runtimeZonesDir || join(target, 'zones')
  return Object.fromEntries(files.map((f) => [f.path, f.big ? f.big.sum : sumOf(f, zdir)]))
}
export async function deployFiles(files: OutFile[], target: string, runtimeZonesDir?: string): Promise<Record<string, string>> {
  const sums: Record<string, string> = {}
  const zdir = runtimeZonesDir || join(target, 'zones')   // chemin écrit dans named.conf ; les fichiers restent déposés sous target/
  await fs.mkdir(join(target, 'zones'), { recursive: true })
  for (const f of files) {
    const p = join(target, f.path)
    await fs.mkdir(dirname(p), { recursive: true })
    const tmp = join(dirname(p), `.${basename(p)}.${process.pid}.tmp`)   // caché : ddibuntu-reload lit « zones/db.* », jamais un fichier en cours d'écriture
    if (f.big) { await fs.copyFile(bigFile(f), tmp, constants.COPYFILE_FICLONE); await fs.chmod(tmp, f.mode) }
    else await fs.writeFile(tmp, sub(f.content, zdir), { mode: f.mode })
    await fs.rename(tmp, p)
    sums[f.path] = f.big ? f.big.sum : sumOf(f, zdir)
  }
  return sums
}
