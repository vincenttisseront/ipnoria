// Annuaire — contrôleur de domaine Samba AD hébergé (B2.0) : un contrôleur sur CE nœud, domaine neuf, niveau 2016.
// Parcours : 1) l'administrateur réserve le domaine et l'adresse dédiée du contrôleur (le BIND d'Ipnoria devra cesser de l'écouter :
// la configuration DNS passe « à déployer ») ; 2) il déploie la configuration DNS ; 3) il crée le domaine. Root (ddibuntu-samba) revérifie
// chaque étape et refuse de démarrer le contrôleur tant que le BIND déployé écoute encore son adresse. Voir utils/samba.ts.
import { setResponseHeader } from 'h3'
import { audit, fail, route } from '../utils/router'
import { getSetting, query, setSetting } from '../utils/db'
import { configStateFast } from '../utils/apply'
import { readClusterState } from '../utils/cluster'
import { depositSambaRequest, genAdminPassword, localNodeName, netsBody, provisionBody, readSambaResult, readSambaStatus, sambaRequestPending } from '../utils/samba'
import type { SambaSettings } from '../utils/samba'
import { z } from 'zod'

export const registered = true
const bumpGeneration = () => query('update config_generation set generation = generation + 1, changed_at = now() where id = 1')
export const loadSambaSettings = () => getSetting<SambaSettings | null>('samba', null)

async function context() {
  const cl = await readClusterState()
  const node = localNodeName(cl?.node)
  if (cl && cl.nodeRole === 'witness') fail(409, 'samba_witness')
  return { node, clustered: !!cl }
}
async function guardPending() { if (await sambaRequestPending()) fail(409, 'samba_busy') }

route('GET', '/samba', 'admin', async () => {
  const [settings, status, result, pending, cfgState, cl] = await Promise.all([loadSambaSettings(), readSambaStatus(), readSambaResult(), sambaRequestPending(), configStateFast(), readClusterState()])
  const node = localNodeName(cl?.node)
  // la réservation figure dans une configuration DNS déployée quand le déploiement réussi le plus récent est postérieur à la réservation
  const dnsDeployed = !!settings && cfgState.deployed >= settings.generation && !cfgState.pending
  return { settings, status, result, requestPending: pending, node, otherNode: !!settings && settings.node !== node, witness: cl?.nodeRole === 'witness',
    dns: { pending: cfgState.pending, reservationDeployed: dnsDeployed } }
})

// 1) Réservation : domaine, contrôleur, adresse et réseaux (sans mot de passe). Rien n'est créé ; le rendu de named.conf.options exclut désormais l'adresse.
route('PUT', '/samba/settings', 'admin', async (c) => {
  const b = await c.body(provisionBody)
  const { node } = await context()
  await guardPending()
  const cur = await loadSambaSettings(), st = await readSambaStatus()
  if (cur && cur.node !== node) fail(409, 'samba_other_node', undefined, { node: cur.node })
  if (st?.provisioned) fail(409, 'samba_provisioned')
  if (b.password) fail(400, 'samba_password_not_here')
  await bumpGeneration()
  const g = (await query<{ generation: string }>('select generation::text as generation from config_generation where id = 1'))[0]
  const next: SambaSettings = { realm: b.realm, netbios: b.netbios, dc: b.dc, address: b.address, nets: b.nets, level: b.level, node, at: Math.floor(Date.now() / 1000), generation: Number(g?.generation ?? 0) }
  await setSetting('samba', next)
  await audit(c, 'samba_reserve', 'samba', b.realm, { realm: b.realm, netbios: b.netbios, dc: b.dc, address: b.address, nets: b.nets })
  return next
})

// Libérer la réservation (aucun domaine sur ce nœud) : l'adresse redevient libre pour le BIND au prochain déploiement.
route('DELETE', '/samba/settings', 'admin', async (c) => {
  await context(); await guardPending()
  const cur = await loadSambaSettings(), st = await readSambaStatus()
  if (!cur) return { ok: true }
  if (st?.provisioned) fail(409, 'samba_provisioned')
  await setSetting('samba', null)
  await bumpGeneration()
  await audit(c, 'samba_release', 'samba', cur.realm, { realm: cur.realm, address: cur.address })
  return { ok: true }
})

// 3) Création du domaine : les valeurs sont celles de la réservation ; seul le mot de passe (facultatif) arrive ici, et il n'est rendu qu'une fois s'il est généré.
const provisionNow = z.object({ password: z.string().max(128).nullish() }).strict()
route('POST', '/samba/provision', 'admin', async (c) => {
  const b = await c.body(provisionNow)
  const { node } = await context()
  await guardPending()
  const s = await loadSambaSettings(), st = await readSambaStatus(), cfgState = await configStateFast()
  if (!s) fail(409, 'samba_not_reserved')
  if (s.node !== node) fail(409, 'samba_other_node', undefined, { node: s.node })
  if (st?.provisioned) fail(409, 'samba_provisioned')
  if (cfgState.pending || cfgState.deployed < s.generation) fail(409, 'samba_dns_not_deployed')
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
  const s = await loadSambaSettings()
  if (!s) fail(409, 'samba_not_reserved')
  if (s.node !== node) fail(409, 'samba_other_node', undefined, { node: s.node })
  await setSetting('samba', { ...s, nets: b.nets })
  if ((await readSambaStatus())?.provisioned) await depositSambaRequest({ action: 'nets', nets: b.nets })
  await audit(c, 'samba_nets', 'samba', s.realm, { nets: b.nets })
  return { ok: true, nets: b.nets }
})
// Désinstallation : confirmée en saisissant le nom du domaine (root le revérifie). Le domaine est mis de côté 14 jours sur ce nœud.
route('POST', '/samba/uninstall', 'admin', async (c) => {
  const b = await c.body(z.object({ realm: z.string().max(200) }).strict())
  await context(); await guardPending()
  const st = await readSambaStatus()
  if (!st?.provisioned || !st.domain) fail(409, 'samba_not_provisioned')
  if (b.realm.trim().toLowerCase().replace(/\.$/, '') !== st.domain.realm) fail(400, 'samba_confirm_mismatch')
  await depositSambaRequest({ action: 'uninstall', realm: st.domain.realm })
  await audit(c, 'samba_uninstall', 'samba', st.domain.realm, { realm: st.domain.realm })
  return { ok: true }
})
