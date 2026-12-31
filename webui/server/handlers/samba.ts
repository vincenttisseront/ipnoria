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
import { configState, configStateFast } from '../utils/apply'
import { readClusterState } from '../utils/cluster'
import { depositSambaRequest, existingPassword, loadComputers, loadPlan, loadPlanMeta, readSambaImport, storeComputers, storePlan, genAdminPassword, localNodeName, memberBody, netsBody, normDcName, provisionBody, readSambaResult, readSambaStatus, readSambaSysvol, readSambaRoles, readSambaQuarantine, readSambaSysvolAuto, hostedForwarders, normAddress, reservedAddresses, sambaRequestPending } from '../utils/samba'
import type { SambaMember, SambaSettings } from '../utils/samba'
import { z } from 'zod'
import { assessReport, collectReport } from '../utils/ad-report'
import { collectPlan, planSha256, planText } from '../utils/ad-import'
import { loadConfig } from '../utils/alert-config'
import { computersOpen, currentJob, jobRunning, loadWaves, missingMail, newWave, readAccounts, readComputers, saveWaves, smtpForPasswords, startActivation, startDeactivation, type Account, type Wave } from '../utils/samba-waves'
import type { PlanComputer } from '../utils/ad-import'
import { loadKeytab } from '../utils/enroll'
import { dirComplete, loadDir } from '../utils/radius-dir-store'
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
async function realmZones(realm: string, kind?: 'forward' | 'other'): Promise<number> {
  const r = await query<{ n: string }>(`select count(*)::text as n from dns_zones where lower(trim(trailing '.' from name)) = $1 and not disabled${kind === 'forward' ? " and type = 'forward'" : kind === 'other' ? " and type <> 'forward'" : ''}`, [realm.toLowerCase()])
  return Number(r[0]?.n ?? 0)
}
async function guardPending() { if (await sambaRequestPending()) fail(409, 'samba_busy') }
/** La réservation figure dans une configuration DNS déployée quand le déploiement réussi le plus récent lui est postérieur. */
async function deployedFor(generation: number) { const c = await configState(); return c.deployed >= generation && !c.pending }

route('GET', '/samba', 'admin', async () => {
  const [settings, status, result, pending, cfgState, cl, sysvol, sysvolAuto, roles, quarantine] = await Promise.all([loadSambaSettings(), readSambaStatus(), readSambaResult(), sambaRequestPending(), configStateFast(), readClusterState(), readSambaSysvol(), readSambaSysvolAuto(), readSambaRoles(), readSambaQuarantine()])
  const node = localNodeName(cl?.node)
  const me = mine(settings, node)
  const reservationDeployed = !!me && cfgState.deployed >= me.generation && (!cfgState.pending || !!cfgState.checking)   // comparaison en cours : on n'annonce pas un déploiement à refaire
  // nœuds de données du cluster qui peuvent recevoir un contrôleur (ni l'arbitre, ni un nœud déjà réservé)
  const taken = new Set([settings?.node, ...(settings?.members ?? []).map((m) => m.node)])
  const candidates = cl ? cl.nodes.filter((n) => n.role === 'data' && !taken.has(n.name)).map((n) => n.name) : []
  return { settings, status, result, sysvol, sysvolAuto, roles, quarantine, requestPending: pending, node, mine: me, otherNode: !!settings && !me, witness: cl?.nodeRole === 'witness',
    clustered: !!cl, role: cl?.localRole ?? null, candidates,
    // B4 : renvoi de la zone du domaine par le BIND d'Ipnoria vers les contrôleurs réservés (absent si une zone homonyme est gérée ici)
    dns: { pending: cfgState.pending, reservationDeployed,
      forward: settings ? { realm: settings.realm, forwarders: hostedForwarders(settings), conflict: (await realmZones(settings.realm, 'other')) > 0, ownForward: (await realmZones(settings.realm, 'forward')) > 0, existing: !!settings.existing } : null } }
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
  // B2.2 : pour un domaine existant, la zone de renvoi déjà gérée ici (vers ses contrôleurs actuels) reste permise et n'est jamais modifiée
  if (await realmZones(b.realm, b.existing ? 'other' : undefined)) fail(409, 'samba_realm_zone_exists', undefined, { realm: b.realm })
  await bumpGeneration()
  const next: SambaSettings = { realm: b.realm, netbios: b.netbios, dc: b.dc, address: b.address, nets: b.nets, level: b.level, node, at: Math.floor(Date.now() / 1000), generation: await currentGeneration(), members: cur?.members ?? [],
    ...(b.existing ? { existing: b.existing } : {}) }
  await setSetting('samba', next)
  await audit(c, 'samba_reserve', 'samba', b.realm, { realm: b.realm, netbios: b.netbios, dc: b.dc, address: b.address, nets: b.nets, existing: b.existing ?? null })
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
  if (s.existing) fail(409, 'samba_join_mode')   // B2.2 : ce contrôleur rejoint le domaine existant, il ne le crée pas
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
  // B2.1 : un contrôleur supplémentaire rejoint le premier ; B2.2 : le premier rejoint le domaine EXISTANT (contrôleur réservé avec lui)
  if (me.kind !== 'member' && !s.existing) fail(409, 'samba_not_member')
  if (st?.provisioned) fail(409, 'samba_provisioned')
  if (!(await deployedFor(me.generation))) fail(409, 'samba_dns_not_deployed')
  if (!normDcName(me.dc)) fail(400, 'validation')
  const server = me.kind === 'member' ? s.address : s.existing!.server, account = s.existing?.account ?? 'Administrator'
  await depositSambaRequest({ action: 'join', join: { realm: s.realm, netbios: s.netbios, dc: me.dc, address: me.address, nets: me.nets, level: s.level, server, account }, password: b.password })
  await audit(c, 'samba_join', 'samba', s.realm, { realm: s.realm, dc: me.dc, address: me.address, server, account, existing: !!s.existing && me.kind !== 'member' })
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

// B3 : SYSVOL copié à sens unique depuis un autre contrôleur du domaine (contrôleur Windows : DFS-R absent de Samba). Le compte est celui de
// la jonction, son mot de passe est transmis une fois à root. Refus tant qu'un contrôleur d'Ipnoria détient l'émulateur PDC : les stratégies
// s'éditent alors chez Ipnoria, et une copie depuis Windows les écraserait.
const sysvolBody = z.object({ password: existingPassword, server: z.string().max(15).nullish(), force: z.boolean().default(false) }).strict()
async function sysvolGuard() {
  await context(); await guardPending()
  const s = await loadSambaSettings(), st = await readSambaStatus()
  if (!s || !st?.provisioned) fail(409, 'samba_not_provisioned')
  const ours = new Set([s.dc, ...(s.members ?? []).map((m) => m.dc)].map((x) => x.toUpperCase()))
  const pdc = st.directory?.fsmo?.pdc?.toUpperCase() ?? null
  return { s, ours, pdc }
}
route('POST', '/samba/sysvol', 'admin', async (c) => {
  const b = await c.body(sysvolBody)
  const { s, ours, pdc } = await sysvolGuard()
  if (pdc && ours.has(pdc)) fail(409, 'samba_sysvol_pdc_here', undefined, { pdc })
  const server = b.server ? normAddress(b.server.trim()) : (s.existing?.server ?? null)
  if (!server) fail(400, 'samba_sysvol_server')
  if (reservedAddresses(s).includes(server)) fail(409, 'samba_sysvol_server_ours')
  await depositSambaRequest({ action: 'sysvol', mode: 'pull', server, force: b.force, password: b.password })
  await audit(c, 'samba_sysvol_pull', 'samba', s.realm, { server, force: b.force })
  return { ok: true, server }
})
route('POST', '/samba/sysvol/restore', 'admin', async (c) => {
  const { s } = await sysvolGuard()
  await depositSambaRequest({ action: 'sysvol', mode: 'restore' }); await audit(c, 'samba_sysvol_restore', 'samba', s.realm)
  return { ok: true }
})
// B3b : synchronisation automatique (compte machine, aucun secret) : maintenant, forcer (écrase les fichiers changés ici), marche, arrêt
const autoBody = z.object({ action: z.enum(['now', 'force', 'on', 'off']) }).strict()
route('POST', '/samba/sysvol/auto', 'admin', async (c) => {
  const b = await c.body(autoBody)
  const { s } = await sysvolGuard()
  await depositSambaRequest({ action: 'sysvol', mode: ({ now: 'auto', force: 'auto-force', on: 'auto-on', off: 'auto-off' } as const)[b.action] })
  await audit(c, 'samba_sysvol_auto', 'samba', s.realm, { action: b.action })
  return { ok: true }
})
// B3c : les rôles de l'annuaire suivent le maître du cluster (aucun secret) : marche, arrêt, « maintenant » (sans délai de séjour)
const rolesBody = z.object({ action: z.enum(['on', 'off', 'now']) }).strict()
route('POST', '/samba/roles', 'admin', async (c) => {
  const b = await c.body(rolesBody)
  const { s } = await sysvolGuard()
  await depositSambaRequest({ action: 'sysvol', mode: ({ on: 'roles-on', off: 'roles-off', now: 'roles-now' } as const)[b.action] })
  await audit(c, 'samba_roles', 'samba', s.realm, { action: b.action })
  return { ok: true }
})
// B3d : conflit de SYSVOL résolu stratégie par stratégie. La version de la source s'applique ; la version d'ici est mise en quarantaine ; pour les
// stratégies de « both », elle est de plus restaurée comme NOUVELLE stratégie sur l'émulateur PDC (compte d'administration, mot de passe transmis une fois).
const guidRe = /^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$/
const resolveBody = z.object({ both: z.array(z.string().regex(guidRe)).max(50).default([]), password: existingPassword.nullish() }).strict()
route('POST', '/samba/sysvol/resolve', 'admin', async (c) => {
  const b = await c.body(resolveBody)
  const { s, ours, pdc } = await sysvolGuard()
  if (pdc && ours.has(pdc)) fail(409, 'samba_sysvol_pdc_here', undefined, { pdc })
  if (b.both.length && !b.password) fail(400, 'validation')
  await depositSambaRequest({ action: 'sysvol', mode: 'resolve', both: b.both.map((x) => x.toUpperCase()), password: b.both.length ? b.password : null })
  await audit(c, 'samba_sysvol_resolve', 'samba', s.realm, { both: b.both.length })
  return { ok: true }
})
const gpoRestoreBody = z.object({ id: z.string().regex(/^\d{8}T\d{6}Z$/), guid: z.string().regex(guidRe), password: existingPassword }).strict()
route('POST', '/samba/sysvol/gpo-restore', 'admin', async (c) => {
  const b = await c.body(gpoRestoreBody)
  const { s } = await sysvolGuard()
  await depositSambaRequest({ action: 'sysvol', mode: 'gpo-restore', id: b.id, guid: b.guid.toUpperCase(), password: b.password })
  await audit(c, 'samba_sysvol_gpo_restore', 'samba', s.realm, { id: b.id })
  return { ok: true }
})
route('POST', '/samba/sysvol/check', 'admin', async () => {
  await sysvolGuard()
  await depositSambaRequest({ action: 'sysvol', mode: 'check' })
  return { ok: true }
})

// B2.2 : retrait d'un contrôleur disparu (le dernier contrôleur Windows, après sa rétrogradation forcée ou son arrêt définitif). Confirmé par
// la saisie de son nom ; refusé pour un contrôleur d'Ipnoria, un nom inconnu de l'annuaire ou un contrôleur qui détient encore un rôle.
const removeDcBody = z.object({ name: z.string().max(15), confirm: z.string().max(15) }).strict()
route('POST', '/samba/removedc', 'admin', async (c) => {
  const b = await c.body(removeDcBody)
  const { s, ours } = await sysvolGuard()
  const name = b.name.trim().toUpperCase(), st = await readSambaStatus()
  if (!/^[A-Z0-9][A-Z0-9-]{0,14}$/.test(name)) fail(400, 'validation')
  if (b.confirm.trim().toUpperCase() !== name) fail(400, 'samba_confirm_mismatch')
  if (ours.has(name)) fail(409, 'samba_removedc_ours')
  const dcs = (st?.directory?.dcs ?? []).map((x) => x.toUpperCase())
  if (!dcs.includes(name)) fail(409, 'samba_removedc_unknown')
  const held = Object.entries(st?.directory?.fsmo ?? {}).filter(([, v]) => typeof v === 'string' && v.toUpperCase() === name).map(([k]) => k)
  if (held.length) fail(409, 'samba_removedc_roles', undefined, { roles: held.join(', ') })
  await depositSambaRequest({ action: 'removedc', name })
  await audit(c, 'samba_removedc', 'samba', s.realm, { name })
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
    await storeComputers(s.value.computers)   // B5.2 : postes Windows de la source, candidats aux vagues de bascule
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

// ---- B5.1 : vagues d'activation des comptes repris (mot de passe temporaire envoyé par courriel) ----
// Sur le nœud du contrôleur ; ces routes n'écrivent rien en base (état des vagues gardé sur le nœud, demandes déposées pour root) :
// elles sont permises sur un secondaire. Aucun mot de passe dans l'audit, la base, un fichier de la console ou un journal.
const MIG_DAYS_UNUSED = 7
async function accountsMap(): Promise<Map<string, Account>> { return new Map(((await readAccounts())?.accounts ?? []).map((a) => [a.id, a])) }
async function wavePre() {
  await context(); await guardPending()
  if (!(await readSambaStatus())?.provisioned) fail(409, 'samba_not_provisioned')
  if (jobRunning()) fail(409, 'samba_busy')
}
function waveView(w: Wave, acc: Map<string, Account>, pcs: Map<string, PlanComputer> = new Map(), staged: Map<string, { joined: boolean; os?: string; lastLogon?: number }> = new Map()) {
  const now = Date.now()
  const users = w.users.map((id) => {
    const a = acc.get(id), m = w.mail[id]
    const unused = !!(a?.enabled && a.mustChange && m?.ok && now - m.at > MIG_DAYS_UNUSED * 86_400_000)
    return { id, sam: a?.sam ?? '', name: a?.name ?? '', mail: a?.mail ?? '', known: !!a, enabled: !!a?.enabled, mustChange: !!a?.mustChange, lastLogon: a?.lastLogon ?? 0, mailState: m ?? null, unused }
  })
  const n = (f: (u: (typeof users)[number]) => boolean) => users.filter(f).length
  const computers = (w.computers ?? []).map((id) => {
    const p = pcs.get(id), st = staged.get(id), cs = w.comp?.[id]
    return { id, sam: p?.sam ?? '', os: p?.os ?? '', known: !!p, contacts: cs?.contacts ?? 0, lastContact: cs?.lastContact ?? 0, stagedAt: cs?.stagedAt ?? 0, profiles: cs?.profiles ?? 0,
      error: cs?.error ?? null, joined: !!st?.joined, newOs: st?.os ?? '', lastLogon: st?.lastLogon ?? 0 }
  })
  return { ...w, users, computers, open: computersOpen(w), computerCounts: { total: computers.length, contacted: computers.filter((x) => x.contacts > 0).length, staged: computers.filter((x) => x.stagedAt).length, joined: computers.filter((x) => x.joined).length, errors: computers.filter((x) => x.error).length }, counts: { total: users.length, enabled: n((u) => u.enabled), signedIn: n((u) => u.enabled && !u.mustChange), mailed: n((u) => !!u.mailState?.ok), mailFailed: n((u) => u.mailState?.ok === false), missingMail: missingMail(w, acc).length, unused: n((u) => u.unused) } }
}
route('GET', '/samba/migration/waves', 'admin', async () => {
  const [acc, store, c, status, pending, pcList, staged, kt, dir] = await Promise.all([readAccounts(), loadWaves(), loadConfig(), readSambaStatus(), sambaRequestPending(), loadComputers<PlanComputer>(), readComputers(), loadKeytab(), loadDir()])
  const map = new Map((acc?.accounts ?? []).map((a) => [a.id, a]))
  const pcs = new Map(pcList.map((p) => [p.id, p])), stagedMap = new Map((staged?.computers ?? []).map((x) => [x.id, x]))
  const pcInWave = new Set(store.waves.flatMap((w) => w.computers ?? []))
  const inWave = new Set(store.waves.flatMap((w) => w.users))
  return { provisioned: !!status?.provisioned, accounts: acc ? { at: acc.at, ok: acc.ok, message: acc.message, list: acc.accounts.map((a) => ({ ...a, wave: store.waves.find((w) => w.users.includes(a.id))?.id ?? null })) } : null,
    free: (acc?.accounts ?? []).filter((a) => !inWave.has(a.id)).length, waves: store.waves.map((w) => waveView(w, map, pcs, stagedMap)), smtp: smtpForPasswords(c), job: currentJob(), requestPending: pending, unusedDays: MIG_DAYS_UNUSED,
    // B5.2 : postes Windows de la source (lus avec le plan) et prérequis de la bascule
    computers: pcList.map((p) => ({ ...p, wave: store.waves.find((w) => (w.computers ?? []).includes(p.id))?.id ?? null })), computersAt: staged?.at ?? 0,
    bascule: { keytab: !!kt, directory: dirComplete(dir), keytabRealm: kt?.realm ?? null, free: pcList.filter((p) => !pcInWave.has(p.id)).length } }
})
route('POST', '/samba/migration/accounts/refresh', 'admin', async (c) => {
  await wavePre()
  await depositSambaRequest({ action: 'import', mode: 'accounts' })
  await audit(c, 'samba_accounts_refresh', 'samba', undefined, {})
  return { ok: true }
})
const waveBody = z.object({ name: z.string().trim().min(1).max(64).regex(/^[^\x00-\x1f\x7f]+$/), users: z.array(z.string().regex(/^[0-9a-f]{32}$/)).max(5000),
  computers: z.array(z.string().regex(/^[0-9a-f]{32}$/)).max(5000).default([]) }).strict().refine((b) => b.users.length + b.computers.length > 0, { message: 'empty' })
async function checkMembers(users: string[], computers: string[], except?: string) {
  const acc = await accountsMap(), store = await loadWaves(), pcs = new Set((await loadComputers<PlanComputer>()).map((p) => p.id))
  if (new Set(users).size !== users.length || users.some((u) => !acc.has(u))) fail(409, 'samba_wave_unknown_user')
  if (new Set(computers).size !== computers.length || computers.some((p) => !pcs.has(p))) fail(409, 'samba_wave_unknown_computer')
  if (store.waves.some((w) => w.id !== except && w.users.some((u) => users.includes(u)))) fail(409, 'samba_wave_user_taken')
  if (store.waves.some((w) => w.id !== except && (w.computers ?? []).some((p) => computers.includes(p)))) fail(409, 'samba_wave_computer_taken')
  return store
}
route('POST', '/samba/migration/waves', 'admin', async (c) => {
  const b = await c.body(waveBody)
  await context()
  const store = await checkMembers(b.users, b.computers)
  if (store.waves.some((w) => w.name.toLowerCase() === b.name.toLowerCase())) fail(409, 'samba_wave_name_taken')
  const w: Wave = { ...newWave(b.name, b.users), computers: b.computers }
  store.waves.push(w); await saveWaves(store)
  await audit(c, 'samba_wave_create', 'samba', undefined, { wave: w.name, users: w.users.length, computers: b.computers.length })
  return { id: w.id }
})
async function waveOr404(id: string) { const s = await loadWaves(), w = s.waves.find((x) => x.id === id); if (!w) fail(404, 'not_found'); return { s, w: w! } }
route('PUT', '/samba/migration/waves/:id', 'admin', async (c) => {
  const b = await c.body(waveBody)
  await context()
  const { w } = await waveOr404(c.params.id!)
  if ((w.activatedAt && !w.deactivatedAt) || computersOpen(w)) fail(409, 'samba_wave_active')
  const store = await checkMembers(b.users, b.computers, w.id)
  if (store.waves.some((x) => x.id !== w.id && x.name.toLowerCase() === b.name.toLowerCase())) fail(409, 'samba_wave_name_taken')
  const t = store.waves.find((x) => x.id === w.id)!
  Object.assign(t, { name: b.name, users: b.users, computers: b.computers })
  await saveWaves(store)
  await audit(c, 'samba_wave_update', 'samba', undefined, { wave: b.name, users: b.users.length })
  return { ok: true }
})
route('DELETE', '/samba/migration/waves/:id', 'admin', async (c) => {
  await context()
  const { s, w } = await waveOr404(c.params.id!)
  if ((w.activatedAt && !w.deactivatedAt) || computersOpen(w)) fail(409, 'samba_wave_active')
  s.waves = s.waves.filter((x) => x.id !== w.id); await saveWaves(s)
  await audit(c, 'samba_wave_delete', 'samba', undefined, { wave: w.name })
  return { ok: true }
})
const auditJob = (c: any, w: Wave) => async (j: { kind: string; phase: string; sent: number; failed: number; total: number }) =>
  audit(c, `samba_wave_${j.kind}`, 'samba', undefined, { wave: w.name, phase: j.phase, total: j.total, sent: j.sent, failed: j.failed })
route('POST', '/samba/migration/waves/:id/activate', 'admin', async (c) => {
  const b = await c.body(z.object({ confirm: z.string() }).strict())
  await wavePre()
  const { w } = await waveOr404(c.params.id!)
  if (b.confirm !== w.name) fail(400, 'samba_confirm_mismatch')
  if (!w.users.length) fail(409, 'samba_wave_no_users')
  const smtp = smtpForPasswords(await loadConfig())
  if (!smtp.ok) fail(409, `samba_wave_${smtp.reason}`)
  const acc = await accountsMap(), missing = missingMail(w, acc)
  if (missing.length) fail(409, 'samba_wave_mail_missing', undefined, { users: missing.map((id) => acc.get(id)?.sam ?? id).slice(0, 50), count: missing.length })
  const users = w.users.map((id) => acc.get(id)!)
  if (users.some((u) => u.enabled)) fail(409, 'samba_wave_already_enabled')
  // nom du domaine et nom NetBIOS : ceux du domaine lui-même (publiés par root), à défaut ceux de la réservation
  const st = await loadSambaSettings(), ra = await readAccounts(), realm = ra?.realm || st?.realm || '', netbios = ra?.netbios || st?.netbios || ''
  startActivation(w, 'activate', users, realm, netbios, auditJob(c, w))
  return { ok: true, total: users.length }
})
route('POST', '/samba/migration/waves/:id/resend', 'admin', async (c) => {
  const b = await c.body(z.object({ ids: z.array(z.string().regex(/^[0-9a-f]{32}$/)).min(1).max(5000) }).strict())
  await wavePre()
  const { w } = await waveOr404(c.params.id!)
  const smtp = smtpForPasswords(await loadConfig())
  if (!smtp.ok) fail(409, `samba_wave_${smtp.reason}`)
  const acc = await accountsMap()
  // seulement des membres de la vague, actifs, qui n'ont jamais ouvert de session (mot de passe encore « à changer »)
  if (b.ids.some((id) => !w.users.includes(id))) fail(409, 'samba_wave_unknown_user')
  const users = b.ids.map((id) => acc.get(id))
  if (users.some((u) => !u || !u.enabled || !u.mustChange)) fail(409, 'samba_wave_resend_refused')
  if (users.some((u) => !/^[^@\s]+@[^@\s]+$/.test(u!.mail))) fail(409, 'samba_wave_mail_missing')
  const st = await loadSambaSettings(), ra = await readAccounts(), realm = ra?.realm || st?.realm || '', netbios = ra?.netbios || st?.netbios || ''
  startActivation(w, 'resend', users as Account[], realm, netbios, auditJob(c, w))
  return { ok: true, total: users.length }
})
route('POST', '/samba/migration/waves/:id/deactivate', 'admin', async (c) => {
  const b = await c.body(z.object({ confirm: z.string() }).strict())
  await wavePre()
  const { w } = await waveOr404(c.params.id!)
  if (b.confirm !== w.name) fail(400, 'samba_confirm_mismatch')
  startDeactivation(w, auditJob(c, w))
  return { ok: true }
})

// ---- B5.2 : bascule des postes d'une vague (le point de bascule /migrate/v1/machine ne sert que les vagues ouvertes de ce nœud) ----
route('POST', '/samba/migration/computers/refresh', 'admin', async (c) => {
  await wavePre()
  await depositSambaRequest({ action: 'import', mode: 'computers' })
  await audit(c, 'samba_computers_refresh', 'samba', undefined, {})
  return { ok: true }
})
route('POST', '/samba/migration/waves/:id/computers/open', 'admin', async (c) => {
  const b = await c.body(z.object({ confirm: z.string() }).strict())
  await context()
  if (!(await readSambaStatus())?.provisioned) fail(409, 'samba_not_provisioned')
  const { s, w } = await waveOr404(c.params.id!)
  if (b.confirm !== w.name) fail(400, 'samba_confirm_mismatch')
  if (!(w.computers ?? []).length) fail(409, 'samba_wave_no_computers')
  // le poste s'authentifie par son compte de l'ancien domaine (keytab du service, comme l'enrôlement) ; l'ancien annuaire sert à vérifier
  // son compte et à retrouver les utilisateurs de ses profils ; il faut des comptes repris pour qu'il y ait des profils à reprendre
  if (!(await loadKeytab())) fail(409, 'samba_bascule_no_keytab')
  if (!dirComplete(await loadDir())) fail(409, 'samba_bascule_no_directory')
  if (!((await readAccounts())?.accounts.length)) fail(409, 'samba_bascule_no_accounts')
  const t = s.waves.find((x) => x.id === w.id)!
  t.computersOpenedAt = Date.now(); delete t.computersClosedAt
  await saveWaves(s)
  await audit(c, 'samba_bascule_open', 'samba', undefined, { wave: w.name, computers: (w.computers ?? []).length })
  return { ok: true }
})
route('POST', '/samba/migration/waves/:id/computers/close', 'admin', async (c) => {
  await context()
  const { s, w } = await waveOr404(c.params.id!)
  const t = s.waves.find((x) => x.id === w.id)!
  t.computersClosedAt = Date.now()
  await saveWaves(s)
  await audit(c, 'samba_bascule_close', 'samba', undefined, { wave: w.name })
  return { ok: true }
})
