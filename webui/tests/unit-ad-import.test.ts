// B5.0 — construction du plan de reprise depuis un AD source simulé : objets système, ordinateurs, groupes intégrés et comptes désactivés
// écartés ; rattachement à l'unité d'organisation la plus proche (virgule échappée, conteneur ordinaire) ; membres découpés en tranches
// (« member;range=… » d'un AD Microsoft) ; groupe principal ; responsable ; attributs invalides retirés ; empreinte stable. Chaque plan
// produit passe aussi par le validateur de root (samba-import.py check) : la console ne doit jamais construire un plan que root refuse.
import { spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { afterAll, describe, expect, it } from 'vitest'
import { collectPlan, planSha256, planText, sidString, splitDn } from '../server/utils/ad-import'
import type { LdapLike } from '../server/utils/ad'

const TMP = mkdtempSync(join(tmpdir(), 'ddi-ad-import-'))
const IMPORTER = join(resolve(__dirname, '../..'), 'src/rootfs/usr/local/lib/ddibuntu/samba-import.py')
afterAll(() => rmSync(TMP, { recursive: true, force: true }))
const rootCheck = (text: string) => {
  const f = join(TMP, 'plan.json'); writeFileSync(f, text)
  return spawnSync('python3', ['-I', IMPORTER, 'check', f], { encoding: 'utf8', env: { ...process.env, DDI_SAMBA_HELPER_ROOTS: TMP } })
}

const D = 'DC=old,DC=example,DC=test'
const DOMAIN_SID = [21, 1111, 2222, 3333]
function sid(rid: number): Buffer {
  const subs = [...DOMAIN_SID, rid], b = Buffer.alloc(8 + 4 * subs.length)
  b[0] = 1; b[1] = subs.length; b.writeUIntBE(5, 2, 6)
  subs.forEach((s, i) => b.writeUInt32LE(s, 8 + 4 * i))
  return b
}
let n = 0
const guid = () => { const b = Buffer.alloc(16); b.writeUInt32BE(++n, 12); return b }
const ou = (dn: string, extra: Record<string, unknown> = {}) => ({ dn, objectGUID: guid(), ou: splitDn(dn)[0]!.slice(3), ...extra })
const user = (dn: string, sam: string, rid: number, extra: Record<string, unknown> = {}) =>
  ({ dn, objectGUID: guid(), objectSid: sid(rid), sAMAccountName: sam, cn: splitDn(dn)[0]!.slice(3).replace(/\\,/g, ','), userAccountControl: '512', primaryGroupID: '513', ...extra })
const group = (dn: string, sam: string, rid: number, groupType: number, extra: Record<string, unknown> = {}) =>
  ({ dn, objectGUID: guid(), objectSid: sid(rid), sAMAccountName: sam, cn: splitDn(dn)[0]!.slice(3), groupType: String(groupType), ...extra })

function fixture() {
  n = 0
  const ous = [ou(`OU=Siege,${D}`, { description: 'Siège' }), ou(`OU=Compta,OU=Siege,${D}`), ou(`OU=Domain Controllers,${D}`, { isCriticalSystemObject: 'TRUE' }),
    ou(`OU=Sous,CN=Conteneur,${D}`)]
  const alice = user(`CN=Alice Dupont,OU=Compta,OU=Siege,${D}`, 'adupont', 1201, { userPrincipalName: 'alice.dupont@old.example.test', manager: `CN=Bob Martin,CN=Users,${D}`, title: 'Comptable' })
  const bob = user(`CN=Bob Martin,CN=Users,${D}`, 'bmartin', 1202, { userPrincipalName: 'bob@corp.example.test' })
  const users = [
    user(`CN=Administrator,CN=Users,${D}`, 'Administrator', 500, { isCriticalSystemObject: 'TRUE' }),
    user(`CN=krbtgt,CN=Users,${D}`, 'krbtgt', 502, { userAccountControl: '514' }),
    alice, bob,
    user(`CN=Carole Ancienne,OU=Siege,${D}`, 'cancienne', 1203, { userAccountControl: '514' }),
    user(`CN=Machine,CN=Users,${D}`, 'svc-poste$', 1204),
    user(`CN=Trust,CN=Users,${D}`, 'trust', 1205, { userAccountControl: '2080' }),
    user(`CN=Dave Special,CN=Special,${D}`, 'dspecial', 1206),
    user(`CN=Eve Invalide,OU=Siege,${D}`, 'e@ve', 1207),
    user(`CN=Frank Primaire,OU=Siege,${D}`, 'fprimaire', 1208, { primaryGroupID: '1105' }),
    user(`CN=Martin\\, Paul,OU=Siege,${D}`, 'pmartin', 1209, { homeDrive: 'h:', description: 'ligne1\nligne2', userPrincipalName: 'paul martin@old.example.test' }),
    user(`CN=Gina Sous,OU=Sous,CN=Conteneur,${D}`, 'gsous', 1210, { manager: `CN=Inconnu,CN=Users,${D}` }),
  ]
  const groups = [
    group(`CN=Domain Admins,CN=Users,${D}`, 'Domain Admins', 512, -2147483646, { isCriticalSystemObject: 'TRUE', member: [alice.dn] }),
    group(`CN=Administrators,CN=Builtin,${D}`, 'Administrators', 544, -2147483643),
    group(`CN=G-Compta,OU=Compta,OU=Siege,${D}`, 'G-Compta', 1105, -2147483646, { member: [alice.dn, `CN=Domain Admins,CN=Users,${D}`, `cn=martin\\, paul,ou=siege,${D.toLowerCase()}`], description: 'Comptables' }),
    group(`CN=G-Big,CN=Users,${D}`, 'G-Big', 1106, -2147483640, { 'member;range=0-1': [alice.dn, bob.dn] }),
    group(`CN=App,CN=Users,${D}`, 'App', 1107, 32),
  ]
  const pcs = [
    { dn: `CN=PC1,OU=Compta,OU=Siege,${D}`, objectGUID: guid(), sAMAccountName: 'PC1$', dNSHostName: 'PC1.old.example.test', operatingSystem: 'Windows 11 Pro', userAccountControl: '4096' },
    { dn: `CN=PC2,CN=Computers,${D}`, objectGUID: guid(), sAMAccountName: 'PC2$', operatingSystem: 'Windows 10 Enterprise', userAccountControl: '4098' },
    { dn: `CN=SRV1,CN=Computers,${D}`, objectGUID: guid(), sAMAccountName: 'SRV1$', operatingSystem: 'Windows Server 2022 Standard', userAccountControl: '4096' },
    { dn: `CN=DC1,OU=Domain Controllers,${D}`, objectGUID: guid(), sAMAccountName: 'DC1$', operatingSystem: 'Windows Server 2022', userAccountControl: '532480', isCriticalSystemObject: 'TRUE' },
    { dn: `CN=LNX1,CN=Computers,${D}`, objectGUID: guid(), sAMAccountName: 'LNX1$', operatingSystem: 'Ubuntu', userAccountControl: '4096' },
    { dn: `CN=TROP-LONG,CN=Computers,${D}`, objectGUID: guid(), sAMAccountName: 'NOM-BIEN-TROP-LONG$', operatingSystem: 'Windows 11 Pro', userAccountControl: '4096' },
  ]
  const c: LdapLike & { calls: string[] } = {
    calls: [],
    async bind() { return undefined }, async unbind() { return undefined },
    async search(base, o) {
      this.calls.push(`${base}|${o.filter}|${(o.explicitBufferAttributes ?? []).join(',')}`)
      if (base === '') return { searchEntries: [{ defaultNamingContext: D }] }
      if (o.filter === '(objectClass=organizationalUnit)') return { searchEntries: ous }
      if (o.filter.includes('objectCategory=person')) return { searchEntries: users }
      if (o.filter === '(objectClass=group)') return { searchEntries: groups }
      if (o.filter === '(objectCategory=computer)') return { searchEntries: pcs }
      if (base === `CN=G-Big,CN=Users,${D}` && o.attributes[0] === 'member;range=2-*') return { searchEntries: [{ dn: base, 'member;range=2-*': [users[9]!.dn] }] }
      return { searchEntries: [] }
    },
  }
  return { c, alice, bob }
}

describe('plan de reprise', () => {
  it('objets système, ordinateurs, approbations, groupes intégrés et comptes désactivés écartés', async () => {
    const { c } = fixture()
    const { plan, stats } = await collectPlan(c, { includeDisabled: false }, 1_765_000_000_000)
    expect(plan.users.map((u) => u.sam).sort()).toEqual(['adupont', 'bmartin', 'dspecial', 'fprimaire', 'gsous', 'pmartin'])
    expect(plan.groups.map((g) => g.sam).sort()).toEqual(['G-Big', 'G-Compta'])
    expect(plan.ous.map((o) => o.name).sort()).toEqual(['Compta', 'Siege', 'Sous'])
    expect(stats.excluded).toEqual({ system: 4, machine: 2, disabled: 1, builtinGroups: 1, criticalOus: 1, invalid: 1 })
    expect(plan.source).toEqual({ domainDn: D, realm: 'old.example.test' })
    expect(c.calls.filter((x) => x.includes('objectCategory=person'))[0]).toMatch(/\|objectGUID,objectSid$/)
  })
  it('comptes désactivés repris sur demande, marqués comme tels', async () => {
    const { plan, stats } = await collectPlan(fixture().c, { includeDisabled: true })
    const carole = plan.users.find((u) => u.sam === 'cancienne')!
    expect(carole.sourceEnabled).toBe(false)
    expect(stats.usersDisabledInSource).toBe(1)
  })
  it('rattachement à l\'OU la plus proche ; conteneur ordinaire = conteneur par défaut ; virgule échappée', async () => {
    const { plan, stats } = await collectPlan(fixture().c, { includeDisabled: false })
    const id = (name: string) => plan.ous.find((o) => o.name === name)!.id
    expect(plan.ous.find((o) => o.name === 'Compta')!.parent).toBe(id('Siege'))
    expect(plan.ous.find((o) => o.name === 'Sous')!.parent).toBeNull()
    expect(plan.users.find((u) => u.sam === 'adupont')!.parent).toBe(id('Compta'))
    expect(plan.users.find((u) => u.sam === 'pmartin')).toMatchObject({ parent: id('Siege'), name: 'Martin, Paul' })
    expect(plan.users.find((u) => u.sam === 'bmartin')!.parent).toBeNull()
    expect(plan.users.find((u) => u.sam === 'gsous')!.parent).toBe(id('Sous'))
    expect(stats.defaultContainer).toBe(1)   // dspecial (CN=Special) ; CN=Users est le conteneur par défaut lui-même
  })
  it('membres : groupes système écartés, DN insensibles à la casse, tranches suivantes demandées, groupe principal', async () => {
    const { c } = fixture()
    const { plan, stats } = await collectPlan(c, { includeDisabled: false })
    const uid = (sam: string) => plan.users.find((u) => u.sam === sam)!.id
    const g = (sam: string) => plan.groups.find((x) => x.sam === sam)!
    expect(g('G-Compta').members).toEqual([uid('adupont'), uid('pmartin'), uid('fprimaire')].sort())
    expect(g('G-Big').members).toEqual([uid('adupont'), uid('bmartin'), uid('fprimaire')].sort())
    expect(c.calls.some((x) => x.startsWith(`CN=G-Big,CN=Users,${D}|`))).toBe(true)
    expect(stats.membersDropped).toBe(1)
  })
  it('responsable, UPN et attributs', async () => {
    const { plan, stats } = await collectPlan(fixture().c, { includeDisabled: false })
    const u = (sam: string) => plan.users.find((x) => x.sam === sam)!
    expect(u('adupont')).toMatchObject({ upn: 'alice.dupont', manager: u('bmartin').id, attrs: { title: 'Comptable' } })
    expect(u('bmartin').upn).toBe('bob')            // suffixe d'UPN quelconque : seul le préfixe est repris, dans le domaine cible
    expect(u('pmartin').upn).toBe('')               // préfixe avec espace : écarté
    expect(u('pmartin').attrs).toEqual({ homeDrive: 'H:' })   // description multiligne retirée, lecteur normalisé
    expect(u('gsous').manager).toBeNull()           // responsable hors du plan
    expect(stats.upnDropped).toBe(1)
    expect(stats.attrsDropped).toBe(1)
  })
  it('empreinte stable pour une même source ; root accepte le plan', async () => {
    const a = await collectPlan(fixture().c, { includeDisabled: true }, 42), b = await collectPlan(fixture().c, { includeDisabled: true }, 42)
    expect(planSha256(planText(a.plan))).toBe(planSha256(planText(b.plan)))
    const r = rootCheck(planText(a.plan))
    expect(r.stderr).toBe('')
    expect(JSON.parse(r.stdout)).toMatchObject({ sha256: planSha256(planText(a.plan)), ous: 3, groups: 2, users: 7 })
  })
  it('SID binaire', () => {
    expect(sidString(sid(1105))).toBe('S-1-5-21-1111-2222-3333-1105')
    expect(sidString(Buffer.from([1, 2, 0]))).toBeNull()
  })
  it('DN du domaine inattendu : refus', async () => {
    const { c } = fixture()
    const bad: LdapLike = { ...c, async search(base, o) { return base === '' ? { searchEntries: [{ defaultNamingContext: 'O=Exemple' }] } : c.search(base, o) } }
    await expect(collectPlan(bad, { includeDisabled: false })).rejects.toThrow(/inattendu/)
  })
  it('B5.2 : postes Windows de la source (ni serveurs, ni contrôleurs, ni autres systèmes, ni noms NetBIOS invalides), rattachés à leur OU', async () => {
    const { computers, plan } = await collectPlan(fixture().c, { includeDisabled: false })
    const compta = plan.ous.find((o) => o.name === 'Compta')!.id
    expect(computers.map((x) => [x.sam, x.parent, x.enabled, x.dns])).toEqual([['PC1', compta, true, 'pc1.old.example.test'], ['PC2', null, false, '']])
    expect(JSON.stringify(plan)).not.toContain('PC1')   // jamais dans le plan déposé pour root
  })
})
