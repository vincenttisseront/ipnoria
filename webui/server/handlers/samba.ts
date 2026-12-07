// Annuaire — contrôleurs de domaine Samba AD hébergés. B2.0 : un contrôleur sur un nœud, domaine neuf, niveau 2016. B2.1 : un contrôleur de plus
// par nœud de données du cluster, qui rejoint le domaine.
// Parcours : 1) l'administrateur réserve le domaine et l'adresse dédiée du contrôleur (le BIND d'Ipnoria devra cesser de l'écouter :
// la configuration DNS passe « à déployer ») ; 2) il déploie la configuration DNS ; 3) il crée le domaine. B2.1 : depuis le leader, il réserve
// un contrôleur sur un autre nœud, déploie, puis lance la jonction DEPUIS LA CONSOLE DE CE NŒUD (secondaire : la base y est en lecture seule,
// d'où des routes qui ne font que déposer une demande pour root, autorisées sur un secondaire par le routeur). Root (ddibuntu-samba)
// revérifie chaque étape. Voir utils/samba.ts.
import { setResponseHeader } from 'h3'
import { audit, fail, route } from '../utils/router'
import { getSetting, query, setSetting } from '../utils/db'
import { configStateFast } from '../utils/apply'
import { readClusterState } from '../utils/cluster'
import { depositSambaRequest, existingPassword, loadPlan, loadPlanMeta, readSambaImport, storePlan, genAdminPassword, localNodeName, memberBody, netsBody, normDcName, provisionBody, readSambaResult, readSambaStatus, reservedAddresses, sambaRequestPending } from '../utils/samba'
import type { SambaMember, SambaSettings } from '../utils/samba'
import { z } from 'zod'
import { assessReport, collectReport } from '../utils/ad-report'
import { collectPlan, planSha256, planText } from '../utils/ad-import'
import { withService } from '../utils/radius-dir'
import { factoryFor } from '../utils/radius-dir-store'

export const registered = true
const bumpGeneration = () => query('update config_generation set generation = generation + 1, changed_at = now() where id = 1')
const currentGeneration = async () => Number((await query<{ generation: string }>('select generation::text as generation from config_generation where id = 1'))[0]?.generation ?? 0)
export const loadSambaSettings = () => getSetting<SambaSettings | null>('samba', null)

/** Réservation de CE nœud : le premier contrôleur (domaine) ou un membre (contrôleur supplémentaire). */
type Mine = { kind: 'first'; dc: string; address: string; nets: string[]; generation: number } | ({ kind: 'member' } & SambaMember)
function mine(s: SambaSettings | null, node: string): Mine | null {
  if (!s) return null
  if (s.node === node) return { kind: 'first', dc: s.dc, address: s.address, nets: s.nets, generation: s.generation }
  const m = (s.members ?? []).find((x) => x.node === node)
  return m ? { kind: 'member', ...m } : null
}
async function context() {
  const cl = await readClusterState()
  const node = localNodeName(cl?.node)
  if (cl && cl.nodeRole === 'witness') fail(409, 'samba_witness')
  return { node, cl }
}
/** Zones gérées dans Ipnoria qui portent le nom du domaine hébergé (toutes vues confondues). */
async function realmZones(realm: string): Promise<number> {
  const r = await query<{ n: string }>("select count(*)::text as n from dns_zones where lower(trim(trailing '.' from name)) = $1 and not disabled", [realm.toLowerCase()])
  return Number(r[0]?.n ?? 0)
}
async function guardPending() { if (await sambaRequestPending()) fail(409, 'samba_busy') }
/** La réservation figure dans une configuration DNS déployée quand le déploiement réussi le plus récent lui est postérieur. */
async function deployedFor(generation: number) { const c = await configStateFast(); return c.deployed >= generation && !c.pending }

route('GET', '/samba', 'admin', async () => {
  const [settings, status, result, pending, cfgState, cl] = await Promise.all([loadSambaSettings(), readSambaStatus(), readSambaResult(), sambaRequestPending(), configStateFast(), readClusterState()])
  const node = localNodeName(cl?.node)
  const me = mine(settings, node)
  const reservationDeployed = !!me && cfgState.deployed >= me.generation && !cfgState.pending
  // nœuds de données du cluster qui peuvent recevoir un contrôleur (ni l'arbitre, ni un nœud déjà réservé)
  const taken = new Set([settings?.node, ...(settings?.members ?? []).map((m) => m.node)])
  const candidates = cl ? cl.nodes.filter((n) => n.role === 'data' && !taken.has(n.name)).map((n) => n.name) : []
  return { settings, status, result, requestPending: pending, node, mine: me, otherNode: !!settings && !me, witness: cl?.nodeRole === 'witness',
    clustered: !!cl, role: cl?.localRole ?? null, candidates,
    // B4 : renvoi de la zone du domaine par le BIND d'Ipnoria vers les contrôleurs réservés (absent si une zone homonyme est gérée ici)
    dns: { pending: cfgState.pending, reservationDeployed,
      forward: settings ? { realm: settings.realm, forwarders: reservedAddresses(settings), conflict: (await realmZones(settings.realm)) > 0 } : null } }
})

// 1) Réservation du premier contrôleur : domaine, contrôleur, adresse et réseaux (sans mot de passe). Rien n'est créé ; le rendu de named.conf.options exclut l'adresse.
route('PUT', '/samba/settings', 'admin', async (c) => {
  const b = await c.body(provisionBody)
  const { node } = await context()
  await guardPending()
  const cur = await loadSambaSettings(), st = await readSambaStatus()
  if (cur && cur.node !== node) fail(409, 'samba_other_node', undefined, { node: cur.node })
  if (st?.provisioned) fail(409, 'samba_provisioned')
  if (b.password) fail(400, 'samba_password_not_here')
  if ((cur?.members ?? []).some((m) => m.address === b.address || m.dc === b.dc)) fail(409, 'samba_member_conflict')
  // B4 : la zone du domaine est renvoyée vers ses contrôleurs ; une zone homonyme gérée dans Ipnoria la masquerait (postes sans contrôleur)
  if (await realmZones(b.realm)) fail(409, 'samba_realm_zone_exists', undefined, { realm: b.realm })
  await bumpGeneration()
  const next: SambaSettings = { realm: b.realm, netbios: b.netbios, dc: b.dc, address: b.address, nets: b.nets, level: b.level, node, at: Math.floor(Date.now() / 1000), generation: await currentGeneration(), members: cur?.members ?? [] }
  await setSetting('samba', next)
  await audit(c, 'samba_reserve', 'samba', b.realm, { realm: b.realm, netbios: b.netbios, dc: b.dc, address: b.address, nets: b.nets })
  return next
})

// Libérer la réservation du premier contrôleur (aucun domaine sur ce nœud, aucun contrôleur supplémentaire réservé).
route('DELETE', '/samba/settings', 'admin', async (c) => {
  const { node } = await context(); await guardPending()
  const cur = await loadSambaSettings(), st = await readSambaStatus()
  if (!cur) return { ok: true }
  if (cur.node !== node) fail(409, 'samba_other_node', undefined, { node: cur.node })
  if (st?.provisioned) fail(409, 'samba_provisioned')
  if ((cur.members ?? []).length) fail(409, 'samba_members_left')
  await setSetting('samba', null)
  await bumpGeneration()
  await audit(c, 'samba_release', 'samba', cur.realm, { realm: cur.realm, address: cur.address })
  return { ok: true }
})

// B2.1 : réserver un contrôleur supplémentaire sur un autre nœud de données (depuis le leader : écriture en base).
route('POST', '/samba/members', 'admin', async (c) => {
  const b = await c.body(memberBody)
  const { cl } = await context()
  const s = await loadSambaSettings()
  if (!s) fail(409, 'samba_not_reserved')
  if (!cl) fail(409, 'samba_not_clustered')
  const target = cl.nodes.find((n) => n.name === b.node)
  if (!target || target.role !== 'data') fail(409, 'samba_member_node')
  if (b.node === s.node || (s.members ?? []).some((m) => m.node === b.node)) fail(409, 'samba_member_node')
  const dcs = [s.dc, ...(s.members ?? []).map((m) => m.dc)]
  if (dcs.includes(b.dc) || b.dc.toUpperCase() === s.netbios) fail(409, 'samba_member_conflict')
  if (reservedAddresses(s).includes(b.address)) fail(409, 'samba_member_conflict')
  await bumpGeneration()
  const m: SambaMember = { node: b.node, dc: b.dc, address: b.address, nets: b.nets ?? s.nets, at: Math.floor(Date.now() / 1000), generation: await currentGeneration() }
  await setSetting('samba', { ...s, members: [...(s.members ?? []), m] })
  await audit(c, 'samba_member_reserve', 'samba', s.realm, { node: m.node, dc: m.dc, address: m.address })
  return m
})
route('DELETE', '/samba/members/:node', 'admin', async (c) => {
  const n = c.params.node ?? ''
  if (!/^[a-z][a-z0-9-]{1,30}$/.test(n)) fail(400, 'invalid_id')
  const s = await loadSambaSettings()
  if (!s || !(s.members ?? []).some((m) => m.node === n)) fail(404, 'not_found')
  await setSetting('samba', { ...s, members: (s.members ?? []).filter((m) => m.node !== n) })
  await bumpGeneration()
  await audit(c, 'samba_member_release', 'samba', s.realm, { node: n })
  return { ok: true }
})

// 3) Création du domaine (premier contrôleur) : seul le mot de passe (facultatif) arrive ici, et il n'est rendu qu'une fois s'il est généré.
const provisionNow = z.object({ password: z.string().max(128).nullish() }).strict()
route('POST', '/samba/provision', 'admin', async (c) => {
  const b = await c.body(provisionNow)
  const { node } = await context()
  await guardPending()
  const s = await loadSambaSettings(), st = await readSambaStatus()
  if (!s) fail(409, 'samba_not_reserved')
  if (s.node !== node) fail(409, 'samba_other_node', undefined, { node: s.node })
  if (st?.provisioned) fail(409, 'samba_provisioned')
  if (!(await deployedFor(s.generation))) fail(409, 'samba_dns_not_deployed')
  // revalidation complète (réglage relu depuis la base : il peut avoir été modifié à la main)
  const v = provisionBody.safeParse({ realm: s.realm, netbios: s.netbios, dc: s.dc, address: s.address, nets: s.nets, level: s.level, password: b.password ?? null })
  if (!v.success) fail(400, 'validation', undefined, { issues: v.error.issues.map((i) => ({ path: i.path.join('.'), message: i.message })) })
  const generated = !v.data.password
  const password = v.data.password ?? genAdminPassword()
  await depositSambaRequest({ action: 'provision', provision: { realm: v.data.realm, netbios: v.data.netbios, dc: v.data.dc, address: v.data.address, nets: v.data.nets, level: v.data.level }, password })
  await audit(c, 'samba_provision', 'samba', v.data.realm, { realm: v.data.realm, netbios: v.data.netbios, dc: v.data.dc, address: v.data.address, generatedPassword: generated })
  // un mot de passe saisi par l'administrateur n'est jamais renvoyé ; un mot de passe généré n'est montré qu'ici
  setResponseHeader(c.event, 'Cache-Control', 'no-store')
  return { ok: true, password: generated ? password : null, user: 'Administrator' }
})

// B2.1 : jonction de CE nœud (contrôleur réservé depuis le leader). Le mot de passe du compte Administrator du domaine est transmis une fois à root.
const withPassword = z.object({ password: existingPassword }).strict()
route('POST', '/samba/join', 'admin', async (c) => {
  const b = await c.body(withPassword)
  const { node } = await context()
  await guardPending()
  const s = await loadSambaSettings(), st = await readSambaStatus()
  const me = mine(s, node)
  if (!s || !me) fail(409, 'samba_not_reserved')
  if (me.kind !== 'member') fail(409, 'samba_not_member')
  if (st?.provisioned) fail(409, 'samba_provisioned')
  if (!(await deployedFor(me.generation))) fail(409, 'samba_dns_not_deployed')
  if (!normDcName(me.dc)) fail(400, 'validation')
  await depositSambaRequest({ action: 'join', join: { realm: s.realm, netbios: s.netbios, dc: me.dc, address: me.address, nets: me.nets, level: s.level, server: s.address }, password: b.password })
  await audit(c, 'samba_join', 'samba', s.realm, { realm: s.realm, dc: me.dc, address: me.address, server: s.address })
  return { ok: true }
})
// B2.1 : les sept rôles FSMO vers le contrôleur de CE nœud (avant de retirer l'autre, ou après sa perte… si l'autre répond encore).
route('POST', '/samba/fsmo', 'admin', async (c) => {
  const b = await c.body(withPassword)
  await context(); await guardPending()
  if (!(await readSambaStatus())?.provisioned) fail(409, 'samba_not_provisioned')
  await depositSambaRequest({ action: 'fsmo', password: b.password }); await audit(c, 'samba_fsmo', 'samba')
  return { ok: true }
})

route('POST', '/samba/start', 'admin', async (c) => {
  await context(); await guardPending()
  if (!(await readSambaStatus())?.provisioned) fail(409, 'samba_not_provisioned')
  await depositSambaRequest({ action: 'start' }); await audit(c, 'samba_start', 'samba'); return { ok: true }
})
route('POST', '/samba/stop', 'admin', async (c) => {
  await context(); await guardPending()
  await depositSambaRequest({ action: 'stop' }); await audit(c, 'samba_stop', 'samba'); return { ok: true }
})
route('POST', '/samba/refresh', 'admin', async () => {
  await guardPending()
  await depositSambaRequest({ action: 'status' }); return { ok: true }
})
route('PUT', '/samba/nets', 'admin', async (c) => {
  const b = await c.body(netsBody)
  const { node } = await context(); await guardPending()
  const s = await loadSambaSettings(), me = mine(s, node)
  if (!s || !me) fail(409, 'samba_not_reserved')
  const next: SambaSettings = me.kind === 'first' ? { ...s, nets: b.nets } : { ...s, members: (s.members ?? []).map((m) => (m.node === node ? { ...m, nets: b.nets } : m)) }
  await setSetting('samba', next)
  if ((await readSambaStatus())?.provisioned) await depositSambaRequest({ action: 'nets', nets: b.nets })
  await audit(c, 'samba_nets', 'samba', s.realm, { node, nets: b.nets })
  return { ok: true, nets: b.nets }
})
// Désinstallation : confirmée en saisissant le nom du domaine (root le revérifie). Un contrôleur parmi plusieurs est d'abord rétrogradé (mot de passe).
route('POST', '/samba/uninstall', 'admin', async (c) => {
  const b = await c.body(z.object({ realm: z.string().max(200), password: existingPassword.nullish() }).strict())
  await context(); await guardPending()
  const st = await readSambaStatus()
  if (!st?.provisioned || !st.domain) fail(409, 'samba_not_provisioned')
  if (b.realm.trim().toLowerCase().replace(/\.$/, '') !== st.domain.realm) fail(400, 'samba_confirm_mismatch')
  const others = st.peers.filter((p) => p.name.toUpperCase() !== st.domain!.dc.toUpperCase()).length
  if (others > 0 && !b.password) fail(400, 'samba_password_needed')
  await depositSambaRequest({ action: 'uninstall', realm: st.domain.realm, password: others > 0 ? b.password : null })
  await audit(c, 'samba_uninstall', 'samba', st.domain.realm, { realm: st.domain.realm, demote: others > 0 })
  return { ok: true }
})

// ---- B1 : rapport de compatibilité de l'AD source (lecture seule) ----
// Source : serveurs LDAPS (certificat TOUJOURS vérifié : autorité de l'AD collée ici, ou chaîne connue du système), compte de lecture.
// Le mot de passe de ce compte est fourni à chaque rapport et n'est jamais conservé ; le rapport ne garde que des compteurs.
const SOURCE_KEY = 'samba_migration_source', REPORT_KEY = 'samba_migration_report'
const sourceBody = z.object({
  urls: z.array(z.string().regex(/^ldaps:\/\/[A-Za-z0-9._-]+(:\d{1,5})?$/, 'ldaps')).min(1).max(5),
  bindDn: z.string().trim().min(3).max(500).refine((v) => !/[\0\r\n]/.test(v), 'bindDn'),
  caPem: z.string().max(20000).regex(/^(?:-----BEGIN CERTIFICATE-----[\s\S]*-----END CERTIFICATE-----\s*)?$/).optional(),
}).strict()
let reportRunning = false
route('GET', '/samba/migration', 'admin', async () => {
  const [source, report, status, plan, result, pending] = await Promise.all([getSetting(SOURCE_KEY, null), getSetting(REPORT_KEY, null), readSambaStatus(), loadPlanMeta(), readSambaImport(), sambaRequestPending()])
  return { source, report, running: reportRunning, import: { provisioned: !!status?.provisioned, realm: status?.domain?.realm ?? null, plan, result, requestPending: pending, reading: planRunning } }
})
route('PUT', '/samba/migration/source', 'admin', async (c) => {
  const b = await c.body(sourceBody)
  const next = { urls: b.urls, bindDn: b.bindDn, ...(b.caPem ? { caPem: b.caPem.trim() + '\n' } : {}) }
  await setSetting(SOURCE_KEY, next)
  await audit(c, 'samba_migration_source', 'settings', SOURCE_KEY, { servers: b.urls, bindDn: b.bindDn, ca: !!b.caPem })
  return next
})
route('POST', '/samba/migration/report', 'admin', async (c) => {
  const b = await c.body(withPassword)
  const src = await getSetting<z.infer<typeof sourceBody> | null>(SOURCE_KEY, null)
  if (!src) fail(409, 'samba_migration_no_source')
  if (reportRunning) fail(409, 'samba_busy')
  reportRunning = true
  try {
    const dir = { urls: src.urls, baseDn: '', bindDn: src.bindDn, tlsRejectUnauthorized: true, ...(src.caPem ? { caPem: src.caPem } : {}) }
    const deadline = new Promise<never>((_r, rej) => setTimeout(() => rej(Object.assign(new Error('délai'), { name: 'TimeoutError' })), 180_000))
    const s = await Promise.race([withService(dir, b.password, factoryFor(dir), async (cl) => ({ raw: await collectReport(cl, '') })), deadline])
    if (!s.ok) {
      await audit(c, 'samba_migration_report', 'settings', REPORT_KEY, { ok: false, reason: s.reason })
      fail(502, `samba_migration_${s.reason}`, undefined, { attempts: s.attempts })
    }
    const raw = { ...s.value.raw, server: s.server }
    const report = { raw, assessment: assessReport(raw), bindDn: src.bindDn }
    await setSetting(REPORT_KEY, report)
    await audit(c, 'samba_migration_report', 'settings', REPORT_KEY, { ok: true, server: s.server, path: report.assessment.path, clients: raw.computers.windowsClients, users: raw.users.total })
    return report
  } catch (e: any) {
    if (e?.statusCode) throw e
    await audit(c, 'samba_migration_report', 'settings', REPORT_KEY, { ok: false, reason: e?.name === 'TimeoutError' ? 'timeout' : 'error' })
    fail(502, e?.name === 'TimeoutError' ? 'samba_migration_timeout' : 'samba_migration_failed')
  } finally { reportRunning = false }
})

// ---- B5.0 : reprise de l'annuaire de l'AD source dans le domaine hébergé ----
// 1) aperçu : la console relit la source (mot de passe du compte de lecture fourni à chaque fois, jamais conservé), garde le plan sur CE
//    nœud et le dépose ; root calcule ce que ferait l'application SANS RIEN ÉCRIRE et publie le résultat avec l'empreinte du plan ;
// 2) application : la console redépose le MÊME texte avec cette empreinte ; root refuse tout autre plan, ou un aperçu de plus de 24 h.
// Comptes créés désactivés (mot de passe inconnu, à changer) ; rien n'est supprimé ; un objet que la reprise n'a pas créé n'est jamais modifié.
// Ces deux routes ne font que déposer une demande pour root : elles sont permises sur un secondaire (contrôleur supplémentaire).
let planRunning = false
const previewBody = z.object({ password: existingPassword, includeDisabled: z.boolean().default(false) }).strict()
route('POST', '/samba/migration/import/preview', 'admin', async (c) => {
  const b = await c.body(previewBody)
  await context(); await guardPending()
  if (!(await readSambaStatus())?.provisioned) fail(409, 'samba_not_provisioned')
  const src = await getSetting<z.infer<typeof sourceBody> | null>(SOURCE_KEY, null)
  if (!src) fail(409, 'samba_migration_no_source')
  if (planRunning || reportRunning) fail(409, 'samba_busy')
  planRunning = true
  try {
    const dir = { urls: src.urls, baseDn: '', bindDn: src.bindDn, tlsRejectUnauthorized: true, ...(src.caPem ? { caPem: src.caPem } : {}) }
    const deadline = new Promise<never>((_r, rej) => setTimeout(() => rej(Object.assign(new Error('délai'), { name: 'TimeoutError' })), 300_000))
    const s = await Promise.race([withService(dir, b.password, factoryFor(dir), (cl) => collectPlan(cl, { includeDisabled: b.includeDisabled })), deadline])
    if (!s.ok) {
      await audit(c, 'samba_import_preview', 'samba', undefined, { ok: false, reason: s.reason })
      fail(502, `samba_migration_${s.reason}`, undefined, { attempts: s.attempts })
    }
    const text = planText(s.value.plan), sha256 = planSha256(text)
    const meta = { sha256, at: s.value.plan.at, server: s.server, includeDisabled: b.includeDisabled, stats: s.value.stats }
    await storePlan(text, meta)
    await depositSambaRequest({ action: 'import', plan: text, mode: 'preview' })
    await audit(c, 'samba_import_preview', 'samba', undefined, { ok: true, server: s.server, sha256, ous: meta.stats.ous, groups: meta.stats.groups, users: meta.stats.users })
    return { plan: meta }
  } catch (e: any) {
    if (e?.statusCode) throw e
    const code = e?.name === 'TimeoutError' ? 'samba_migration_timeout' : e?.name === 'Truncated' ? 'samba_import_too_large' : 'samba_migration_failed'
    await audit(c, 'samba_import_preview', 'samba', undefined, { ok: false, reason: code })
    fail(502, code)
  } finally { planRunning = false }
})
const applyBody = z.object({ sha256: z.string().regex(/^[0-9a-f]{64}$/) }).strict()
route('POST', '/samba/migration/import/apply', 'admin', async (c) => {
  const b = await c.body(applyBody)
  await context(); await guardPending()
  if (!(await readSambaStatus())?.provisioned) fail(409, 'samba_not_provisioned')
  const stored = await loadPlan(), last = await readSambaImport()
  // le plan gardé ici, l'empreinte confirmée par l'administrateur et le dernier aperçu réussi de root doivent tous désigner le même texte
  if (!stored || planSha256(stored.text) !== b.sha256 || stored.meta.sha256 !== b.sha256 || !last || last.mode !== 'preview' || !last.ok || last.sha256 !== b.sha256) fail(409, 'samba_import_stale')
  await depositSambaRequest({ action: 'import', plan: stored.text, mode: 'apply', sha256: b.sha256 })
  await audit(c, 'samba_import_apply', 'samba', undefined, { sha256: b.sha256 })
  return { ok: true }
})
