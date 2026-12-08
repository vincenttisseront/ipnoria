// B5.2 — point de bascule des postes : POST /migrate/v1/machine, PUBLIC (pas de session) ; seule l'authentification Kerberos « Negotiate »
// du compte machine dans l'ANCIEN domaine l'ouvre (même keytab de service que l'enrôlement 0.18). Le poste doit appartenir à une vague dont
// la bascule est ouverte, sur CE nœud (celui qui pilote la migration et dont le script donne l'adresse).
// Réponse : le compte du poste est préparé dans le domaine hébergé avec un mot de passe de jonction à usage unique, généré à l'instant et
// jamais conservé (ni base, ni fichier, ni audit, ni journal) ; plus la correspondance ancien SID → nouveau SID des utilisateurs dont le poste a
// un profil (reprise des profils). Le poste ne reçoit que ce qui le concerne.
import { setResponseHeader } from 'h3'
import { z } from 'zod'
import { audit, fail, route } from '../utils/router'
import type { Ctx } from '../utils/router'
import { acceptNegotiate, loadKeytab, machineFromPrincipal, negotiateToken, preAuthAuditOk, principalAllowed, principalAuditOk } from '../utils/enroll'
import { lookupAccount, withService } from '../utils/radius-dir'
import { dirComplete, dirPassword, factoryFor, loadDir } from '../utils/radius-dir-store'
import { getSetting } from '../utils/db'
import { depositSambaRequest, loadComputers, reservedAddresses, sambaRequestPending, type SambaSettings } from '../utils/samba'
import type { PlanComputer } from '../utils/ad-import'
import { computersOpen, genJoinPassword, loadWaves, readAccounts, sidFilter, stageSerial, updateWave, waitComputers } from '../utils/samba-waves'

export const registered = true

const refuse = async (c: Ctx, status: number, code: string, who: string | undefined, extra: Record<string, unknown> = {}): Promise<never> => {
  if (who !== undefined ? principalAuditOk(who) : preAuthAuditOk()) await audit(c, 'migrate.refused', 'machine', who ?? '-', { ...extra, reason: code })
  fail(status, code)
}
// limite par poste : une bascule ne demande normalement qu'une préparation ; quelques reprises après échec suffisent
const perMachine = new Map<string, number[]>()
function machineRate(sam: string, now = Date.now()): boolean {
  const list = (perMachine.get(sam) ?? []).filter((t) => now - t < 3_600_000)
  if (list.length >= 6) { perMachine.set(sam, list); return false }
  list.push(now); perMachine.set(sam, list)
  return true
}
const SID_RE = /^S-1-5-21-\d{1,10}-\d{1,10}-\d{1,10}-\d{1,10}$/

route('POST', '/migrate/v1/machine', 'public', async (c) => {
  const store = await loadWaves()
  if (!store.waves.some(computersOpen)) fail(404, 'not_found')   // aucune bascule ouverte : rien ne la distingue d'une route absente
  const header = c.event.node.req.headers.authorization
  const token = negotiateToken(Array.isArray(header) ? header[0] : header)
  if (!token) { setResponseHeader(c.event, 'WWW-Authenticate', 'Negotiate'); fail(401, 'migrate_negotiate') }
  const kt = await loadKeytab()
  if (!kt) return refuse(c, 503, 'migrate_no_keytab', undefined)
  const acc = await acceptNegotiate(token!, kt)
  if (!acc.ok) {
    if (acc.error === 'busy') fail(429, 'migrate_busy')
    if (['gssapi_missing', 'helper_failed', 'no_keytab'].includes(acc.error)) return refuse(c, 503, 'migrate_unavailable', undefined, { error: acc.error })
    return refuse(c, 401, 'migrate_kerberos', undefined, { error: acc.error })
  }
  if (!principalAllowed(acc.principal)) fail(429, 'migrate_busy')
  const sam = machineFromPrincipal(acc.principal, kt.realm)
  if (!sam) return refuse(c, 403, 'migrate_not_machine', acc.principal.slice(0, 80))
  const name = sam.replace(/\$$/, '')

  // le poste doit être dans une vague ouverte (identité = compte machine authentifié, jamais une donnée de la demande)
  const pc = (await loadComputers<PlanComputer>()).find((x) => x.sam.toLowerCase() === name.toLowerCase())
  const wave = pc ? store.waves.find((w) => computersOpen(w) && w.computers!.includes(pc.id)) : undefined
  if (!pc || !wave) return refuse(c, 403, 'migrate_not_in_wave', sam)
  // et toujours actif dans l'ancien annuaire
  const dir = await loadDir()
  if (!dirComplete(dir)) return refuse(c, 503, 'migrate_no_directory', sam)
  const lk = await lookupAccount(dir, dirPassword(dir), factoryFor(dir), 'computer', sam)
  if (!lk.ok) return refuse(c, 503, 'migrate_directory', sam, { directory: lk.reason })
  if (!lk.value.found || lk.value.kind !== 'computer' || !lk.value.state.usable || lk.value.sam.toLowerCase() !== sam.toLowerCase()) return refuse(c, 403, 'migrate_account_unusable', sam)

  const b = await c.body(z.object({ profiles: z.array(z.string().regex(SID_RE)).max(64).default([]) }).strict())
  if (!machineRate(name.toLowerCase())) return refuse(c, 429, 'migrate_rate', sam)
  await updateWave(wave.id, (w) => { const st = (w.comp ??= {})[pc.id] ?? { contacts: 0, lastContact: 0 }; st.contacts++; st.lastContact = Date.now(); w.comp[pc.id] = st })

  // préparation « juste à temps » par root : un mot de passe de jonction neuf, en mémoire seulement
  const staged = stageSerial(async () => {
    for (let i = 0; i < 120 && await sambaRequestPending(); i++) await new Promise((r) => setTimeout(r, 500))
    if (await sambaRequestPending()) return { busy: true as const }
    const otp = genJoinPassword(), since = Date.now()
    await depositSambaRequest({ action: 'import', mode: 'stage', accounts: JSON.stringify({ computers: [{ id: pc.id, sam: pc.sam, parent: pc.parent, password: otp }] }) })
    const r = await waitComputers('stage', since, 120_000)
    return { r, otp }
  })
  if (staged === null) { setResponseHeader(c.event, 'Retry-After', 300); return refuse(c, 503, 'migrate_busy_retry', sam) }
  const out = await staged
  if ('busy' in out) { setResponseHeader(c.event, 'Retry-After', 300); return refuse(c, 503, 'migrate_busy_retry', sam) }
  const res = out.r?.ok ? out.r.results?.find((x) => x.id === pc.id) : undefined
  if (!res?.ok) {
    const code = res?.error === 'already_joined' ? 'migrate_already_joined' : res?.error === 'conflict' ? 'migrate_conflict' : 'migrate_stage_failed'
    await updateWave(wave.id, (w) => { w.comp![pc.id]!.error = code })
    return refuse(c, code === 'migrate_stage_failed' ? 503 : 409, code, sam)
  }

  // correspondance des profils : seuls les SID d'utilisateurs de l'ancien domaine REPRIS dans le domaine hébergé
  const accounts = new Map(((await readAccounts())?.accounts ?? []).map((a) => [a.id, a]))
  const profiles: { old: string; new: string; sam: string }[] = []
  const sids = [...new Set(b.profiles)]
  if (sids.length) {
    const found = await withService(dir, dirPassword(dir), factoryFor(dir), async (cl) => {
      const m: Record<string, string> = {}
      for (const sid of sids) {
        const f = sidFilter(sid)
        if (!f) continue
        const r = await cl.search(dir.baseDn, { scope: 'sub', filter: `(&(objectCategory=person)(objectClass=user)${f})`, attributes: ['objectGUID'], sizeLimit: 2, explicitBufferAttributes: ['objectGUID'] })
        const g = r.searchEntries.length === 1 ? r.searchEntries[0]!.objectGUID : null
        if (Buffer.isBuffer(g) && g.length === 16) m[sid] = g.toString('hex')
      }
      return m
    })
    if (found.ok) for (const [old, id] of Object.entries(found.value)) { const a = accounts.get(id); if (a?.sid) profiles.push({ old, new: a.sid, sam: a.sam }) }
  }
  const st = await getSetting<SambaSettings | null>('samba', null)
  await updateWave(wave.id, (w) => { Object.assign(w.comp![pc.id]!, { stagedAt: Date.now(), profiles: profiles.length }); delete w.comp![pc.id]!.error })
  await audit(c, 'migrate.staged', 'machine', sam, { wave: wave.name, dn: res.dn, created: res.created === true, profiles: profiles.length, asked: sids.length })
  if (acc.token) setResponseHeader(c.event, 'WWW-Authenticate', `Negotiate ${acc.token}`)
  setResponseHeader(c.event, 'Cache-Control', 'no-store')
  return { realm: out.r!.realm, netbios: out.r!.netbios, computer: pc.sam.toUpperCase(), dn: res.dn, password: out.otp, controllers: reservedAddresses(st), profiles }
})
